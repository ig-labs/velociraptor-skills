"""Offline checks for the packaged, fixed-scope Linux disk review queries."""
import json
import os
import re
import shutil
import subprocess

import pytest
import yaml

from vraptor.artifacts import linux_disk
from vraptor.resources import resource_root


DEFINITIONS = resource_root() / "artifacts"
PATHS = {
    "Monitoring": {
        "/opt/monitor/etc/**4/*.cfg", "/etc/op5/**4/*.cfg", "/etc/nagios/**4/*.cfg",
        "/usr/local/nagios/etc/**4/*.cfg", "/etc/naemon/**4/*.cfg", "/etc/nrpe.cfg",
        "/etc/nrpe.d/*.{cfg,conf}", "/etc/nagios/nrpe.d/*.conf",
    },
    "Persistence": {
        "/etc/pam.d/*", "/etc/ld.so.preload",
        "/{etc,usr/lib,usr/local/lib}/systemd/{system,user}/{*.timer,*.timer.d/*.conf,timer.d/*.conf}",
        "/{root,home/*}/.config/systemd/user/{*.timer,*.timer.d/*.conf,timer.d/*.conf}",
    },
    "PackageHistory": {
        "/var/log/{dnf.rpm,dnf,yum}.log*", "/var/lib/dnf/history.sqlite",
        "/var/lib/yum/history/history-*.sqlite", "/var/lib/rpm/{Packages,Packages.db,rpmdb.sqlite}",
        "/usr/lib/sysimage/rpm/{Packages,Packages.db,rpmdb.sqlite}",
    },
}
COLUMNS = {
    "Monitoring": "OSPath Mtime Size Kind HostName Address Service CheckName Plugin "
                  "CheckInterval RetryInterval CheckPeriod ActiveChecksEnabled",
    "Persistence": "OSPath Size Mtime Ctime Kind Directive Value",
    "PackageHistory": "OSPath Size MTime Review SourceTime Action PackageName Package",
}


@pytest.mark.parametrize("family", PATHS)
def test_fixed_linux_disk_definition(family):
    name = f"Custom.Linux.Disk.{family}"
    artifact = yaml.safe_load((DEFINITIONS / f"{name}.yaml").read_text(encoding="utf-8"))
    assert set(artifact) == {"name", "type", "description", "precondition", "sources"}
    assert artifact["name"] == name and artifact["type"] == "CLIENT"
    assert artifact["precondition"] == "SELECT OS FROM info() WHERE OS = 'linux'"
    source, = artifact["sources"]
    assert set(source) == {"query"}
    query = source["query"]
    # Reproduce the reviewed server defaults. A final newline on the YAML
    # document must not change the executable query when installed via the UI.
    limits = ("timeout ops_per_second cpu_limit iops_limit max_rows max_upload_bytes "
              "max_batch_wait max_batch_rows max_batch_rows_buffer").split()
    row = {
        "name": name, "type": "client", "aliases": [], "is_alias": False, "impersonate": "",
        "required_permissions": [], "implied_permissions": [], "tools": [], "imports": [], "export": "",
        "precondition": artifact["precondition"], "parameters": [], "resources": dict.fromkeys(limits, 0),
        "sources": [{"name": "", "precondition": "", "query": query, "queries": []}],
    }
    assert linux_disk.execution_sha256(row) == linux_disk._REVIEWED_DISK_REVIEW[name]
    assert set(re.findall(r"""['"](/[^'"]+)['"]""", query)) == PATHS[family]
    assert "nosymlink=TRUE" in query and "Mode.IsRegular AND NOT IsLink" in query
    reads = re.findall(r"\b(?:glob|read_file|parse_lines|parse_records_with_regex)\(", query)
    assert len(reads) == len(re.findall(r"""accessor=['"]file['"]""", query)) >= 2
    assert not re.search(r"(?i)\b(artifact\.|execve|upload|http_client|environ|pslist|netstat|remap)\b", query)

    # Check the output projections, allowing raw parser fields in intermediate LETs only.
    projections = re.findall(r"SELECT\s+(.*?)\s+FROM\s+(\w+)", query, re.S)
    outputs = [cols for cols, table in projections if table in {
        "checks", "pam", "preload", "timers", "ParsedLogs", "Files"
    }]
    projected = set()
    for fields in outputs:
        assert not re.search(r"\b(Line|Record|Settings|NRPEBody|_value)\b|\*", fields)
        # Each selected column ends in a name or alias. Ignore commas inside if(...).
        projected.update(re.findall(r"\b(\w+)\s*(?:,|$)", re.sub(r"if\([^()]+\)", "", fields)))
    assert projected == set(COLUMNS[family].split())


@pytest.fixture
def review(tmp_path):
    binary = shutil.which("velociraptor")
    if not binary:
        pytest.skip("Optional offline Velociraptor CLI is not on PATH")
    root = tmp_path / "image"
    remap = tmp_path / "remap.yaml"
    remap.write_text(yaml.safe_dump({"remappings": [
        {"type": "mount", "from": {"accessor": "file", "prefix": str(root.resolve())},
         "on": {"accessor": "file", "prefix": "/", "path_type": "linux"}},
        {"type": "impersonation", "os": "linux", "hostname": "fixture"},
        # Local Artifact.* dispatch checks COLLECT_CLIENT even without a server.
        {"type": "permissions", "permissions": ["FILESYSTEM_READ", "COLLECT_CLIENT"]},
    ]}), encoding="utf-8")

    def run(family, files):
        for path, data in files.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(data, encoding="utf-8")
        if os.name == "posix" and family == "Persistence":
            # A matching link must never appear as a second source.
            (root / "etc/pam.d/linked").symlink_to("login")
        name = f"Custom.Linux.Disk.{family}"
        result = subprocess.run([
            binary, "query", f"--remap={remap}", f"--definitions={DEFINITIONS}",
            "--format=jsonl", f"SELECT * FROM Artifact.{name}()",
        ], cwd=tmp_path, env={"HOME": str(tmp_path)}, capture_output=True, text=True, timeout=20, check=True)
        assert "CANARY" not in result.stdout + result.stderr
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        assert rows, result.stderr
        for row in rows:
            assert row.pop("_Source", name) == name
            assert set(row) == set(COLUMNS[family].split())
            assert row["OSPath"].removeprefix("/") in files
        return rows

    return run


def test_monitoring_projection(review):
    rows = review("Monitoring", {
        "etc/nagios/checks.cfg": "define service {\n host_name demo\n check_command check_demo!CANARY\n"
                                 " check_interval 5\n service_description free text CANARY\n}\n",
        "etc/nagios/resource.cfg": "define host {\n host_name CANARY\n}\n",
        "etc/nrpe.cfg": "command[probe]=/plugins/check_demo --password CANARY\n",
    })
    assert {(r["Kind"], r["CheckName"], r["Plugin"] or "", r["CheckInterval"] or "") for r in rows} == {
        ("service", "check_demo", "", "5"), ("nrpe", "probe", "check_demo", ""),
    }


def test_persistence_projection(review):
    rows = review("Persistence", {
        "etc/pam.d/login": "auth required /security/pam_demo.so key=CANARY\n",
        "etc/pam.d/large": "auth required CANARY.so\n" + "x" * 65536,
        "etc/ld.so.preload": "/lib/libdemo.so.2 # CANARY.so\n",
        "etc/systemd/system/demo.timer.d/test.conf": "[Timer]\nUnit=demo.service\nExecStart=CANARY\n",
        "home/test/.config/systemd/user/demo.timer": "[Timer]\nOnCalendar=daily\n",
    })
    assert {(r["Kind"], r["Value"]) for r in rows} == {
        ("PAM", "pam_demo.so"), ("Preload", "libdemo.so.2"), ("Timer", "demo.service"), ("Timer", "daily"),
    }


def test_package_history_projection(review):
    rows = review("PackageHistory", {
        "var/log/dnf.rpm.log.1": "2025-01-02T03:04:05Z SUBDEBUG Installed: demo-1.0-1.x86_64\n",
        "var/log/yum.log": "Jan 02 04:05:06 Updated: old-2-1.noarch\nJan 02 04:05:07 Installed: CANARY\n",
        "var/log/yum.log.gz": "Jan 02 04:05:06 Updated: CANARY-1-1.noarch\n",
        "var/lib/dnf/history.sqlite": "CANARY",
    })
    assert {(r["SourceTime"], r["PackageName"]) for r in rows if r["Review"] == "Package action"} == {
        ("2025-01-02T03:04:05Z", "demo"), ("Jan 02 04:05:06", "old"),
    }
    assert {r["OSPath"] for r in rows if r["Review"] == "Metadata only"} == {
        "/var/log/yum.log.gz", "/var/lib/dnf/history.sqlite",
    }
