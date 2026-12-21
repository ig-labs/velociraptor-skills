import json
import shlex
import subprocess
from types import SimpleNamespace

import pytest

from vraptor import server_mapping as cli


@pytest.fixture
def operation(tmp_path, monkeypatch):
    (tmp_path / "case123").mkdir()
    binding = {"case_id": "case123", "profile": "lab", "host": "lab.test",
               "org_id": "root", "server": "fingerprint"}
    values = {"remote_api_config": "/secure/api.yaml", "remote_client_config": "/secure/client.yaml"}
    monkeypatch.setattr(cli.settings, "current", lambda: SimpleNamespace(values={}))
    monkeypatch.setattr(cli, "_connection", lambda *args: (
        ["ssh", "lab.test"], binding, values, {"api": {"credential_sha256": "a" * 64}}))
    calls = []
    def run(argv, **kwargs):
        args = shlex.split(argv[-1])
        calls.append(args)
        return subprocess.CompletedProcess(argv, 0, json.dumps({
            "mapping_id": args[args.index("--mapping-id") + 1], "status": "starting"}), "")
    monkeypatch.setattr(cli.subprocess, "run", run)
    return ["--id", "case123", "--case-root", str(tmp_path)], calls, binding


def test_retry_preserves_identity_and_quotes_paths(operation, capsys):
    shared, calls, _ = operation
    evidence = "/evidence/collection '$ sample.zip"
    args = ["start", *shared, "--evidence", evidence]
    assert cli.main(args) == 0
    initial = json.loads(capsys.readouterr().out)
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["mapping_id"] == initial["mapping_id"]
    assert calls[0] == calls[1]
    assert calls[0][calls[0].index("--evidence") + 1] == evidence
    assert calls[0][calls[0].index("--expected-api-sha256") + 1] == "a" * 64
    assert cli.main(["stop", *shared, "--mapping-id", initial["mapping_id"]]) == 0
    assert calls[-1][:3] == ["python3", "-", "stop"]
    assert "--api-client" not in calls[-1]


def test_explicit_hostname_uses_separate_stable_mapping_identity(operation, capsys):
    shared, calls, _ = operation
    assert cli.main(["start", *shared, "--evidence", "/evidence/collection.zip"]) == 0
    default = json.loads(capsys.readouterr().out)
    calls.clear()
    args = ["start", *shared, "--evidence", "/evidence/collection.zip",
            "--hostname", "HOST01.EXAMPLE.COM"]
    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["mapping_id"] != default["mapping_id"]
    assert calls[0][calls[0].index("--client-name") + 1] == "host01.example.com"

    assert cli.main(args) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["mapping_id"] == first["mapping_id"]
    assert calls[0] == calls[1]


def test_invalid_explicit_hostname_is_rejected(operation):
    shared, calls, _ = operation
    with pytest.raises(ValueError, match="hostname"):
        cli.main(["start", *shared, "--evidence", "/evidence/collection.zip",
                  "--hostname", "not a hostname"])
    assert calls == []


def test_uncertain_start_recoverable_and_rebound_host_refused(operation, capsys, monkeypatch):
    shared, _, binding = operation
    def fail(*args, **kwargs):
        raise subprocess.TimeoutExpired("ssh", 120)
    monkeypatch.setattr(cli.subprocess, "run", fail)
    assert cli.main(["start", *shared, "--evidence", "/evidence/a.zip"]) == 1
    response = json.loads(capsys.readouterr().err)
    record = json.loads(cli.Path(response["receipt"]).read_text())
    assert record["request_state"] == "unconfirmed"
    assert record["mapping_id"] == response["mapping_id"]
    binding["host"] = "another.test"
    with pytest.raises(ValueError, match="binding"):
        cli.main(["stop", *shared, "--mapping-id", record["mapping_id"]])


def test_reject_case_path_escape_before_loading_case():
    with pytest.raises(ValueError, match="identifier"):
        cli.main(["status", "--id", "../case", "--mapping-id", "safe"])


def test_wait_reconnects_using_status(operation, capsys, monkeypatch):
    shared, _, _ = operation
    calls = []
    def run(argv, **kwargs):
        args = shlex.split(argv[-1])
        calls.append(args)
        state = "starting" if len(calls) == 1 else "online"
        return subprocess.CompletedProcess(argv, 0, json.dumps({
            "mapping_id": args[args.index("--mapping-id") + 1], "status": state}), "")
    monkeypatch.setattr(cli.subprocess, "run", run)
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: None)
    assert cli.main(["start", *shared, "--evidence", "/data/offline.zip", "--wait", "20"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "online"
    assert [call[2] for call in calls] == ["start", "status"]
    assert "--api-client" not in calls[1]


@pytest.mark.parametrize("state", ["failed", "unreachable", "error"])
def test_terminal_status_is_nonzero(operation, capsys, monkeypatch, state):
    shared, _, _ = operation
    def run(argv, **kwargs):
        args = shlex.split(argv[-1])
        return subprocess.CompletedProcess(argv, 0, json.dumps({
            "mapping_id": args[args.index("--mapping-id") + 1], "status": state}), "")
    monkeypatch.setattr(cli.subprocess, "run", run)
    assert cli.main(["start", *shared, "--evidence", "/data/offline.zip", "--wait", "15"]) == 1
    assert json.loads(capsys.readouterr().err)["status"] == state


def test_wait_timeout_retains_mapping(operation, capsys, monkeypatch):
    shared, _, _ = operation
    now = [100.0]
    monkeypatch.setattr(cli.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    assert cli.main(["start", *shared, "--evidence", "/data/offline.zip", "--wait", "2"]) == 1
    reply = json.loads(capsys.readouterr().out)
    assert reply["wait_timed_out"]
    assert reply["status"] == "starting"
    assert json.loads(cli.Path(reply["receipt"]).read_text())["mapping_id"] == reply["mapping_id"]


def test_hostname_length_matches_native_mapper():
    from vraptor import server_mapping_host as host
    longest = "a" * 63 + "." + "b" * 63 + ".c"
    assert len(longest) == 129
    for validate in (cli._hostname, host.hostname):
        with pytest.raises(ValueError, match="hostname"):
            validate(longest)
        valid = "a" * 63 + "." + "b" * 62 + ".c"
        assert len(valid) == 128
        assert validate(valid) == valid
