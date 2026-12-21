"""Read-only local VM verification, no VM, network or endpoint calls."""
from datetime import datetime, timezone
import json
import os
import plistlib
from types import SimpleNamespace
import time

import pytest
import yaml

from vraptor import mapped_linux
from vraptor.common.hashing import sha256_file


pytestmark = pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX VM host")
HOST = "disk-one"
CLIENT = "C.abc"


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
    path.chmod(0o600)
    return path


@pytest.fixture
def vm(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    case = home / "case"
    directory = case / "runtime/velociraptor/mappings" / HOST
    system = case / "systems" / HOST
    credentials = home / "config"
    identity = credentials / f"lab_mapped_{HOST}"
    image = save(case / "images/whole disk.vmdk", b"x" * 4096)
    digest = sha256_file(image)
    save(directory / "source.sha256", f"SHA2-256({image})= {digest}\n".encode())
    save(system / "mapping.md", f"Mapped client {CLIENT}\nImage SHA256 {digest}\n| / | XFS | 512 | 3584 |".encode())
    save(system / "system.json", {"hostname": HOST, "velociraptor_client_ids": [CLIENT]})
    base = {"ca_certificate": "test CA", "server_urls": ["https://example.invalid/"], "nonce": "test"}
    config = save(credentials / "client.yaml", {"Client": base})
    api = save(credentials / "api.yaml", {"ca_certificate": "test CA"})
    endpoint = dict(base, prevent_execve=True, writeback_linux="/state/lab.writeback.yaml")
    save(identity / "endpoint.yaml", {"Client": endpoint})
    save(identity / "lab.writeback.yaml", {"client_id": CLIENT})
    identity.chmod(0o700)
    state = {"engagement_id": case.name, "status": "ready", "mode": "live_remote",
             "server": {"org_id": "root", "fingerprint": "test"},
             "setup": {"api_client": str(api), "client_config": str(config)},
             "connection": {"server_profile": "lab"}, "api": {"credential_sha256": sha256_file(api)}}
    kernel = save(home / "kernel", b"kernel")
    program = save(directory / "map-vm", b"".join(os.fsencode(p) + b"\0" for p in (image, identity, kernel)))
    save(directory / "guest.iso", b"ISO")
    save(directory / "root/velociraptor", b"executable")
    remap = [
        {"type": "permissions", "permissions": ["FILESYSTEM_READ"]},
        {"type": "impersonation", "hostname": HOST, "os": "linux",
         "disabled_plugins": ["execve", "http_client", "pslist", "netstat"], "disabled_functions": ["sysinfo", "remap"]},
        *[{"type": "mount", "from": {"accessor": "file", "prefix": "/evidence"},
           "on": {"accessor": name, "prefix": "/"}} for name in ("file", "auto")],
        *[{"type": "shadow", "from": {"accessor": name}, "on": {"accessor": name}} for name in ("data", "zip")],
    ]
    plist = save(directory / "mapping.plist", plistlib.dumps({
        "Label": "test.disk", "ProgramArguments": [str(program), "online"],
        "WorkingDirectory": str(directory), "StandardOutPath": str(directory / "client.log"),
    }))

    def pin():
        save(directory / "root/remap.yaml", yaml.safe_dump({"remappings": remap}).encode())
        files = ["guest.iso", "root/remap.yaml", "map-vm", "root/velociraptor", "mapping.plist", str(kernel)]
        data = "".join(f"{sha256_file(directory / name)}  {name}\n" for name in files)
        save(directory / "runtime.sha256", data.encode())

    pin()
    started = int(time.time()) + 1
    seen = started + 30
    stamp = datetime.fromtimestamp(started, timezone.utc).isoformat()
    row = {"Hostname": HOST.upper(), "client_id": CLIENT, "OSType": "Linux", "LastSeenAt": seen * 1_000_000}
    monkeypatch.setattr(mapped_linux.time, "time", lambda: float(seen + 1))
    probe = {"Hostname": HOST, "DiskHost": HOST + "\n", "OS": "linux", "FileSize": len(HOST) + 1,
             "AutoSize": len(HOST) + 1, "VMInit": None, "VMEndpoint": None}
    log = save(directory / "client.log", (
        f"SOURCE /dev/vda RO=1 sectors=8 UTC={stamp}\n"
        "READY /dev/loop0 /evidence 512 3584 xfs read-only\n"
        "/dev/loop0 /evidence xfs ro,nodev,nosuid,noexec,nosymfollow,norecovery 0 0\n"
        f"VQL {json.dumps(probe)}\nPROBE_OK\nStarting read-only client\n"
    ).encode())
    save(directory / "vm.log", b"map-vm[42:1] Started online.\n")
    vm_status = [
        f"path = {plist}\nprogram = {program}\nstate = running\n"
        f"arguments = {{\n{program}\nonline\n}}\nworking directory = {directory}\nstdout path = {log}\npid = 42\n"
    ]

    def run(argv, **kwargs):
        if argv[0] == "/bin/launchctl":
            assert argv == ["/bin/launchctl", "print", f"gui/{os.getuid()}/test.disk"]
            return SimpleNamespace(stdout=vm_status[0])
        assert argv == ["/bin/ps", "-p", "42", "-o", "lstart="]
        assert kwargs["env"]["TZ"] == "UTC"
        return SimpleNamespace(stdout=datetime.fromtimestamp(started, timezone.utc).strftime("%a %b %d %H:%M:%S %Y"))

    monkeypatch.setattr(mapped_linux.subprocess, "run", run)
    return SimpleNamespace(directory=directory, system=system, image=image, digest=digest, log=log, vm_status=vm_status,
                           row=row, remap=remap, pin=pin, identity=identity, state=state,
                           verify=lambda: mapped_linux.verify(case, hostname=HOST, client_id=CLIENT, row=row, state=state))


def test_current_verified_mapping_is_stable_and_read_only(vm, monkeypatch):
    def file_hash(path):
        assert path != vm.image
        return sha256_file(path)

    monkeypatch.setattr(mapped_linux, "sha256_file", file_hash)
    result = vm.verify()
    assert result["image_sha256"] == vm.digest
    assert result["client_id"] == CLIENT and result["accessors"] == ["file", "auto"] and result["mounts"] == ["/"]
    assert result["source_verified_at_us"] == (vm.directory / "source.sha256").stat().st_mtime_ns // 1000
    assert set(result) == {"client_id", "hostname", "image_sha256", "runtime_sha256", "source_verified_at_us", "server_fingerprint",
                           "org_id", "mounts", "accessors"}
    vm.row["LastSeenAt"] += 1_000_000
    save(vm.system / "mapping.md", b"Operator review complete\nKernel SHA-256 " + b"b" * 64)
    assert result == vm.verify()
    assert "mapped_client" not in (vm.system / "system.json").read_text()


@pytest.mark.parametrize("key,value", [("client_id", "C.old"), ("Hostname", "other"),
                                      ("OSType", "Windows"), ("LastSeenAt", 1)])
def test_server_identity_and_freshness(vm, key, value):
    vm.row[key] = value
    with pytest.raises(RuntimeError):
        vm.verify()


@pytest.mark.parametrize("issue", ["pid", "stopped", "offline", "boot", "writable", "probe", "xfs", "extents"])
def test_stale_or_unsafe_mount_cannot_borrow_an_old_success(vm, issue):
    if issue == "pid":
        vm.vm_status[0] = vm.vm_status[0].replace("pid = 42", "pid = 43")
    elif issue == "stopped":
        vm.vm_status[0] = vm.vm_status[0].replace("running", "stopped")
    elif issue == "offline":
        vm.vm_status[0] = vm.vm_status[0].replace("online", "probe")
    elif issue == "boot":
        vm.log.write_text(vm.log.read_text() + "SOURCE /dev/vda RO=1 sectors=8 UTC=2000-01-01T00:00:00Z\n")
    else:
        changes = {"writable": ("ro,nodev", "rw,nodev"), "probe": ('"VMInit": null', '"VMInit": true'),
                   "xfs": ("norecovery", "recovery"), "extents": ("512 3584", "512 1024")}
        vm.log.write_text(vm.log.read_text().replace(*changes[issue]))
    with pytest.raises(RuntimeError):
        vm.verify()


@pytest.mark.parametrize("change", ["execve", "remap", "permissions", "shadow"])
def test_unsafe_remap_fails_even_with_a_matching_manifest(vm, change):
    if change == "execve":
        vm.remap[1]["disabled_plugins"].remove("execve")
    elif change == "remap":
        vm.remap[2]["from"]["prefix"] = "/"
    elif change == "permissions":
        vm.remap[0]["permissions"].append("EXECVE")
    else:
        vm.remap.append({"type": "shadow", "from": {"accessor": "file"}, "on": {"accessor": "raw"}})
    vm.pin()
    with pytest.raises(RuntimeError):
        vm.verify()


def test_secondary_mount_must_also_pass_the_accessor_probe(vm):
    log = vm.log.read_text().replace("512 3584", "512 2048")
    log = log.replace("VQL ", "READY /dev/loop1 /evidence/home 2560 1536 xfs read-only\n"
                      "/dev/loop1 /evidence/home xfs ro,nodev,nosuid,noexec,nosymfollow,norecovery 0 0\nVQL ")
    vm.log.write_text(log)
    note = vm.system / "mapping.md"
    note.write_text(note.read_text().replace("3584", "2048"))
    with pytest.raises(RuntimeError, match="partition probe"):
        vm.verify()
    vm.log.write_text(log.replace("VQL {", 'VQL {"Home":true,'))
    assert vm.verify()["mounts"] == ["/", "/home"]


def test_source_pin_must_predate_launch_and_match_operator_hash(vm):
    note = vm.system / "mapping.md"
    original = note.read_text()
    note.write_text(original.replace(vm.digest, "b" * 64))
    with pytest.raises(RuntimeError, match="conflicting image hash"):
        vm.verify()
    note.write_text(original)
    pin = vm.directory / "source.sha256"
    os.utime(pin, (time.time(), time.time()))
    with pytest.raises(RuntimeError, match="source pin"):
        vm.verify()


@pytest.mark.parametrize("issue", ["image", "client", "runtime", "writeback", "config", "state", "endpoint", "invalid"])
def test_recheck_binding_after_verification(vm, issue):
    vm.verify()
    if issue == "image":
        os.utime(vm.image, (time.time(), time.time()))
    elif issue == "client":
        save(vm.system / "mapping.md", b"Mapped client C.other")
    elif issue == "runtime":
        save(vm.directory / "guest.iso", b"new disk")
    elif issue == "writeback":
        save(vm.identity / "lab.writeback.yaml", {"client_id": "C.other"})
    elif issue == "config":
        vm.state["api"]["credential_sha256"] = "0" * 64
    elif issue == "state":
        vm.identity.chmod(0o755)
    elif issue == "endpoint":
        path = vm.identity / "endpoint.yaml"
        path.write_text(path.read_text().replace("true", "false"))
    else:
        save(vm.identity / "endpoint.yaml", b"invalid: [private-content")
    with pytest.raises(RuntimeError) as raised:
        vm.verify()
    assert "private-content" not in str(raised.value)
