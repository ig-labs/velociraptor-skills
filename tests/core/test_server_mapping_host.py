"""Contract tests for remotely owned systemd mapping resources."""
from argparse import Namespace
import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess

import pytest
from vraptor import server_mapping_host as host


def config(tmp_path):
    args = Namespace(operation="start", mapping_id="map-1", id="example", org_id="root")
    for name in ("evidence", "api_client", "client_config", "vraptor_bin", "velociraptor_bin", "python"):
        path = tmp_path / name
        path.write_bytes(b"test")
        path.chmod(0o700)
        setattr(args, name, str(path))
    args.expected_api_sha256 = hashlib.sha256(b"test").hexdigest()
    return args


def test_credentials_and_input_binding(tmp_path):
    args = config(tmp_path)
    assert host.binding(args)["api_sha256"] == args.expected_api_sha256
    args.client_name = "HOST01.EXAMPLE.COM"
    assert host.binding(args)["client_name"] == "host01.example.com"
    args.client_name = "not a hostname"
    with pytest.raises(ValueError, match="hostname"):
        host.binding(args)
    args.client_name = None
    args.expected_api_sha256 = "0" * 64
    with pytest.raises(ValueError, match="credential"):
        host.binding(args)
    with pytest.raises(ValueError, match="identifier"):
        host.identifier("../escape")


def test_private_api_copy_keeps_digest_and_owner_only_mode(tmp_path):
    source = tmp_path / "api.yaml"
    source.write_bytes(b"protected api credential")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    target = tmp_path / "mapping" / "credentials" / "api_client.yaml"

    assert host._private_api_copy(source, target, digest) == target
    assert target.stat().st_mode & 0o777 == 0o600
    assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
    target.write_bytes(b"tampered")
    target.chmod(0o600)
    with pytest.raises(ValueError, match="Saved protected API copy changed"):
        host._private_api_copy(source, target, digest)


def test_retry_and_stop_only_owned_unit(tmp_path, monkeypatch):
    args = config(tmp_path)
    args.client_name = "host01.example.com"
    monkeypatch.setattr(host, "ROOT", tmp_path / "root")
    props = {}
    starts, stops = [], []

    def launch(receipt, workspace):
        starts.append(receipt["unit"])
        props["ActiveState"] = "active"

    def stop(*argv):
        stops.append(argv)
        props.clear()

    monkeypatch.setattr(host, "validate_connection", lambda config, session: "a" * 64)
    monkeypatch.setattr(host, "launch", launch)
    monkeypatch.setattr(host, "properties", lambda receipt: props.copy())
    monkeypatch.setattr(host, "checked", stop)
    assert host.operate(args)["status"] == "starting"
    record = json.loads((tmp_path / "root" / "example" / "map-1" / "receipt.json").read_text())
    assert record["client_name"] == "host01.example.com"
    assert host.operate(args)["status"] == "starting"
    assert len(starts) == 1
    args.operation = "stop"
    assert host.operate(args)["status"] == "stopped"
    assert host.operate(args)["status"] == "stopped"
    assert stops == [("systemctl", "stop", starts[0])]
    assert Path(args.evidence).is_file()


def test_foreign_unit_refused(monkeypatch):
    monkeypatch.setattr(host, "command", lambda *args: CompletedProcess(args, 0,
                        "LoadState=loaded\nActiveState=active\nDescription=unrelated\n", ""))
    with pytest.raises(ValueError, match="ownership"):
        host.properties({"unit": "test.service", "owner": "our-description"})


def test_launch_sets_service_home_for_noninteractive_shell(tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr(host.pwd, "getpwuid", lambda uid: Namespace(pw_dir="/root"))
    monkeypatch.setattr(host, "checked", lambda *args: commands.append(args))
    receipt = {"unit": "vraptor-map-test.service", "owner": "vraptor-mapping-test",
               "client_name": "offline-test",
               "binding": {"org_id": "root",
                            "vraptor_bin": str(tmp_path / "venv" / "bin" / "vraptor"),
                            "client_name": "offline-test", "api_client": "/secure/api.yaml",
                            "client_config": "/secure/client.yaml",
                            "velociraptor_bin": "/usr/local/bin/velociraptor",
                            "evidence": "/evidence/collection.zip"}}

    host.launch(receipt, tmp_path)

    assert "--setenv=HOME=/root" in commands[0]
    assert "--property=KillMode=control-group" in commands[0]
    assert "--foreground" in commands[0]
    assert receipt["unit"] in commands[0]


def test_native_identity_and_org(monkeypatch):
    client_id = "C.1234567890abcdef"
    record = dict(client_id=client_id, last_seen_at=123, hostname="offline-host")

    def api(*args, **kwargs):
        assert "--org=O.111" in args
        return CompletedProcess(args, 0, json.dumps([record]), "")

    monkeypatch.setattr(host, "command", api)
    bound = dict(velociraptor_bin="velociraptor", api_client="api.yml", org_id="O.111")
    assert host.native_identity(bound, client_id, "offline-host") == record
    assert host.native_identity(bound, client_id, "wrong-host") == {}


def test_connection_preflight_uses_venv_and_sanitizes(tmp_path, monkeypatch):
    args = config(tmp_path)
    bound = host.binding(args)

    def fail(*argv, timeout):
        assert argv[:3] == (str(tmp_path / "python"), "-m", "vraptor.lifecycle")
        return CompletedProcess(argv, 1, "", "different or missing CA certificate: secret")

    monkeypatch.setattr(host, "command", fail)
    with pytest.raises(ValueError) as exc:
        host.validate_connection(bound, tmp_path / "session.env")
    assert str(exc.value) == "Connection binding preflight failed: API and endpoint CA mismatch"


def test_saved_session_identity(tmp_path):
    api = "/root/temp dir/api.yaml"
    bound = dict(api_client=api, client_config="/secure/config", evidence="/data/a.zip")
    session = tmp_path / "session.env"
    session.write_text("API_CLIENT_CONFIG=/root/temp\\ dir/api.yaml\n"
                       "SOURCE_CLIENT_CONFIG=/secure/config\nEVIDENCE_PATH=/data/a.zip\n"
                       "CLIENT_NAME=offline-1\n")
    host.validate_session_paths(bound, session, "offline-1")
    with pytest.raises(ValueError, match="session path"):
        host.validate_session_paths(dict(bound, client_config="/new/config"), session, "offline-1")
    session.with_name("client.id").write_text("C.0000000000000000\n")
    with pytest.raises(ValueError, match="writeback"):
        host.validate_session_paths(bound, session, "offline-1")


def test_stage_both_credentials(tmp_path, monkeypatch):
    args = config(tmp_path)
    bound = host.binding(args)
    monkeypatch.setattr(host.os, "geteuid", lambda: -1)
    copies = []
    monkeypatch.setattr(host, "_private_api_copy", lambda *args: copies.append(args))
    effective = host._service_binding(bound, tmp_path)
    assert {Path(args[0]).name for args in copies} == {"api_client", "client_config"}
    assert Path(effective["client_config"]).parent == Path(effective["api_client"]).parent


def test_failed_state_sanitizes_unexpected_unit_fields(tmp_path):
    receipt = dict(mapping_id="example", unit="example.service", client_name="host",
                   binding={"evidence": "/input.zip"}, desired="running")
    props = {"ActiveState": "failed", "Result": "private log data", "ExecMainStatus": "12"}
    result = host.health(receipt, tmp_path, props)
    assert result["systemd_result"] == "unknown"
    assert result["exec_main_status"] == 12
    assert "private" not in result["reason"]


@pytest.mark.parametrize("condition, expected", [
    ("healthy", "online"), ("stale", "degraded"), ("foreign_group", "degraded"),
])
def test_online_health_requires_fresh_identity_and_owned_processes(tmp_path, monkeypatch, condition, expected):
    import datetime

    client_dir = tmp_path / "mapped-clients" / "offline-host"
    client_dir.mkdir(parents=True)
    (client_dir / "remapping.export.json").write_text(json.dumps({"inventory_sha256": "a" * 64}))
    (client_dir / "client-status.env").touch()
    source = tmp_path / "evidence.zip"
    source.write_bytes(b"evidence")
    stat = source.stat()
    receipt = dict(mapping_id="map-1", client_name="offline-host", unit="map.service",
                   binding={"evidence": str(source), "vraptor_bin": "/bin/vraptor",
                            "evidence_stat": [stat.st_dev, stat.st_ino, stat.st_size,
                                              stat.st_mtime_ns, stat.st_ctime_ns]},
                   desired="running")
    now = datetime.datetime.now(datetime.timezone.utc)
    row = dict(state="online", client_id="C.1234567890abcdef", updated_at=now.isoformat(),
               client_pid="100", supervisor_pid="101",
               client_process_running=True, supervisor_process_running=True)
    monkeypatch.setattr(host, "checked", lambda *args: json.dumps([row]))
    last_seen = int((now.timestamp() - (700 if condition == "stale" else 1)) * 1_000_000)
    monkeypatch.setattr(host, "native_identity", lambda *args: {"last_seen_at": last_seen})
    proc = tmp_path / "proc"
    for pid in ("100", "101"):
        (proc / pid).mkdir(parents=True)
        group = "/other.service" if condition == "foreign_group" and pid == "100" else "/map.service"
        (proc / pid / "cgroup").write_text("0::" + group + "\n")
    monkeypatch.setattr(host, "Path", lambda value: proc if str(value) == "/proc" else Path(value))
    result = host.health(receipt, tmp_path, {"ActiveState": "active", "ControlGroup": "/map.service"})
    assert result["status"] == expected
