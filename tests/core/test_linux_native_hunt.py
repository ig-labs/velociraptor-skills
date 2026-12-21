"""The native Linux launch and exact paused-hunt path share a live cohort guard."""

import json

import pytest

from test_hunt_activation import CASE, HUNT, api  # noqa: F401 - shared fixture
from test_linux_target import autoruns_tools
from vraptor import linux_target
from vraptor.hunt import activation, command, operations as native


ARTIFACT = linux_target.AUTORUNS
SELECT = ["--artifact", ARTIFACT, "--env", "All=Y", "--env", "CalculateHashes=Y"]
LABEL = ["--linux-live-label", CASE]


def _compile(row, *, root=None):
    env = [{"key": name, "value": "Y"} for name in ("All", "CalculateHashes")]
    start = row["start_request"]
    start["specs"] = [{"artifact": ARTIFACT, "parameters": {"env": env}}]
    start["compiled_collector_args"] = [{
        "env": env + ([{"key": "Root", "value": root}] if root else []),
        "Query": [{"Name": ARTIFACT, "VQL": "SELECT All, CalculateHashes FROM scope()"}],
    }]


@pytest.fixture
def server(api, monkeypatch):
    api.clients[0].update(OSType="linux", Machine="x86_64")
    api.rows[HUNT] = api.hunt(HUNT, [ARTIFACT])
    _compile(api.rows[HUNT])
    monkeypatch.setattr(linux_target, "_readiness", lambda *_: {"mode": "live_remote"})
    original = api.query

    def query(vql, env=None, **options):
        if "artifact_definitions()" in vql:
            return [{"name": ARTIFACT, "tools": autoruns_tools(),
                     "parameters": [{"name": key} for key in ("All", "CalculateHashes", "Root")]}]
        result = original(vql, env, **options)
        if " AS HuntResult" in vql:
            _compile(api.rows["H.new"])
        return result

    monkeypatch.setattr(api, "query", query)
    return api


@pytest.mark.parametrize("conflict", [
    ["--include-label", CASE], ["--exclude-label", "x"], ["--target", "windows"],
    ["--host-label", "y"], ["--label", "z"], LABEL,
])
def test_linux_scope_rejects_mixed_conditions(conflict):
    with pytest.raises(SystemExit):
        native.parse_args(["ensure", *SELECT, *LABEL, *conflict], finalize=False)


@pytest.mark.parametrize("client_id", ["", "C.1"])
def test_cohort_rejects_missing_or_duplicate_ids(server, client_id):
    server.clients[1].update(client_id=client_id, Labels=[CASE], OSType="linux")
    args = native.parse_args(["ensure", "--id", CASE, *SELECT, *LABEL])
    with pytest.raises(RuntimeError, match="missing or duplicate"):
        native.command_ensure(args)
    assert not server.started and not server.created


def test_profile_uses_current_arguments_after_linux_preflight(server):
    native.parse_args(["check", "--id", CASE, *SELECT, *LABEL])
    assert native.current_target_os() == "linux"
    windows = "DetectRaptor.Windows.Detection.Webhistory"
    argv = ["check", "--id", CASE, "--profile", "detectraptor", "--artifact", windows]
    args = native.parse_args(argv, forced_target="windows", finalize=False)
    assert native.build_request_from_args(args).expected_specs[0].artifact == windows
    with pytest.raises(RuntimeError, match="Windows-only"):
        native.build_request_from_args(native.parse_args(argv, forced_target="linux", finalize=False))


def test_native_discovery_still_works_but_submission_needs_an_explicit_cohort(server):
    discovery = native.parse_args(["check", "--id", CASE, "--target", "linux", *SELECT])
    assert native.command_check(discovery)["action"] == "checked_existing_hunts"
    for scope in (["--target", "linux"], ["--include-label", CASE]):
        args = native.parse_args(["ensure", "--id", CASE, *scope, *SELECT])
        with pytest.raises(RuntimeError, match="--linux-live-label"):
            native.command_ensure(args)
    assert not server.started and not server.created


@pytest.mark.parametrize("change", ["linux", "Windows", "mapped", "server"])
def test_label_roster_is_revalidated_before_submission(server, change):
    args = native.parse_args(["ensure", "--id", CASE, *SELECT, *LABEL])
    check = native.command_check(args)
    assert (check["target_os"], check["server_target_os"], check["host_include_labels"]) == ("linux", "", [CASE])
    if change == "server":
        server.server_identity = "other"
    elif change == "mapped":
        server.clients[0]["Labels"].append("mapped")
    else:
        server.clients[1].update(OSType=change, Machine="arm64", Labels=[CASE])
    with pytest.raises(RuntimeError):
        native.command_ensure(args)
    assert not server.started and not server.created


def test_live_creation_with_one_membership_condition(server, capsys):
    server.rows.clear()
    server.allow_creation = True
    code = native.main(["ensure", "--id", CASE, *SELECT, *LABEL])
    captured = capsys.readouterr()
    assert code == 0, captured.err or captured.out
    result = json.loads(captured.out)
    assert result["linux_live_label"] == CASE and result["linux_scope_sha256"]
    assert server.started == ["H.new"] and len(server.created) == 1
    assert json.loads(server.created[0]["IncludeLabelsJson"]) == [CASE]
    assert "TargetOS" not in server.created[0]


def test_resume_requires_cohort_and_rechecks_live_status(server):
    def resume(label, digest=None):
        args = command.parse_args(["resume", "--id", CASE, "--hunt-id", HUNT, *label,
                                   *(["--approve-sha256", digest] if digest else [])])
        return activation.resume(args, server.root, server.root / "client.yaml", "root")

    assert resume([])["action"] == "activation_blocked"
    assert resume(["--linux-live-label", "other"])["action"] == "activation_blocked"
    preview = resume(LABEL)
    assert preview["action"] == "preview_hunt_activation"
    server.clients[0]["OSType"] = "Windows"
    assert resume(LABEL, preview["approval_sha256"])["action"] == "activation_blocked"
    assert not server.started
    server.clients[0]["OSType"] = "Linux"
    assert resume(LABEL, preview["approval_sha256"])["action"] == "activated_paused_hunt"
    assert server.started == [HUNT]


def test_alternate_root_rejected_before_submission_and_in_compiled_readback(server):
    args = native.parse_args(["ensure", "--id", CASE, *SELECT, *LABEL, "--env", "Root=/mnt"])
    with pytest.raises(RuntimeError, match="Root"):
        native.command_ensure(args)
    _compile(server.rows[HUNT], root="/mnt")
    with pytest.raises(RuntimeError, match="alternate Root"):
        activation.validate(server.rows[HUNT], CASE, HUNT)
    assert not server.started and not server.created
