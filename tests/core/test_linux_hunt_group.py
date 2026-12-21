"""Linux group orchestration through the native paused-hunt workflow, offline."""
import json
from pathlib import Path

import pytest

from test_hunt_activation import CASE, api  # noqa: F401 - shared fixture
from test_linux_target import autoruns_tools
from vraptor import linux_target
from vraptor.hunt import command, linux_profiles, operations, status_view


@pytest.fixture
def fleet(api, monkeypatch):
    api.rows.clear()
    api.clients[0].update(OSType="linux", Machine="x86_64")
    api.allow_creation = True
    api.inventory = {name: {"name": name, "parameters": [{"name": k} for k in params]}
                     for profile in linux_profiles.PROFILES for name, params in linux_profiles.members(profile).items()}
    api.inventory[linux_target.AUTORUNS]["tools"] = autoruns_tools()
    monkeypatch.setattr(linux_target, "_readiness", lambda *_: {"mode": "live_remote"})
    original = api.query

    def query(vql, env=None, **kwargs):
        if "artifact_definitions()" in vql:
            return [api.inventory[name] for name in json.loads(env["Artifacts"]) if name in api.inventory]
        if "FROM hunt_results(" in vql:
            return []
        result = original(vql, env, **kwargs)
        if " AS HuntResult" in vql:
            name = "H.member" + str(len(api.created))
            result[0]["HuntResult"]["HuntId"] = name
            row = api.rows[name] = api.rows.pop("H.new")
            row["hunt_id"] = name
            request = row["start_request"]
            spec, = request["specs"]
            parameters = spec["parameters"]["env"]
            if parameters:
                fields = ", ".join(p["key"] for p in parameters)
                request["compiled_collector_args"] = [{
                    "env": parameters,
                    "Query": [{"Name": spec["artifact"], "VQL": f"SELECT {fields} FROM scope()"}],
                }]
        return result

    monkeypatch.setattr(api, "query", query)
    return api


def args(api, *extra, profile="linux-persistence", label=CASE):
    return command.parse_args([
        "run", "--id", CASE, "--api-client", str(api.root / "client.yaml"),
        "--case-root", str(api.root), "--profile", profile, "--question", "Investigate persistence",
        *(["--linux-live-label", label] if label else []), *extra,
    ])


@pytest.mark.parametrize(("profile", "count"), [
    ("linux-triage", 6), ("linux-persistence", 3), ("linux-authentication", 3),
])
def test_linux_run_via_native_group_binds_and_reuses_members(fleet, profile, count):
    first = command.command_run(args(fleet, profile=profile))
    assert first.get("hunt_count") == count, first
    assert len(fleet.started) == len(fleet.created) == count
    manifest = json.loads(Path(first["group_manifest"]).read_text())
    assert manifest["server_identity"] == fleet.server_identity and manifest["org_id"] == "root"
    assert manifest["linux_live_label"] == CASE and manifest["target_os"] == "linux"
    assert manifest["linux_scope_sha256"] and not manifest["pending_artifacts"]
    monitor_args = command.parse_args(first["monitor_argv"][2:])
    assert monitor_args.initial_review and monitor_args.expected_group_sha256 == command.sha256_json(manifest)
    assert all("TargetOS" not in env and json.loads(env["IncludeLabelsJson"]) == [CASE] for env in fleet.created)
    specs = [json.loads(env["SpecsJson"])[0] for env in fleet.created]
    effective = {s["artifact"]: {k["key"]: k["value"] for k in s["parameters"]["env"]} for s in specs}
    assert effective == linux_profiles.members(profile, defaults_only=True)
    assert "Linux.Sys.Crontab" not in effective
    if profile != "linux-authentication":
        assert effective[linux_target.AUTORUNS] == {"All": "Y", "CalculateHashes": "Y"}
    if profile != "linux-triage":
        assert effective["Linux.Ssh.AuthorizedKeys"] == {"AlsoUpload": "N"}
    again = command.command_run(args(fleet, profile=profile))
    assert again["group"] == first["group"]
    assert len(fleet.started) == len(fleet.created) == count
    rows = command.discover_hunt_rows(
        fleet, case_root=fleet.root, investigation_id=CASE, group=first["group"], hunt_id=None,
    )
    assert len(rows) == count and all(r[command.LINUX_GROUP_KEY]["profile"] == profile for r in rows)
    assert all(operations.LINUX_LIVE_TAG in operations.hunt_tags(r) for r in rows)


@pytest.mark.parametrize("extra", [
    ["--artifact", "Windows.System.Pslist"], ["--env", "All=N"], ["--date-before", "2026-01-01"],
    ["--include-label", "other"], ["--exclude-label", "other"],
])
def test_linux_profiles_reject_conflicting_parameters(fleet, extra):
    with pytest.raises(RuntimeError):
        command.command_run(args(fleet, *extra))
    assert not fleet.created


def test_linux_preflights_every_selected_source_before_creation(fleet):
    fleet.inventory["Linux.Ssh.AuthorizedKeys"]["parameters"] = []
    with pytest.raises(RuntimeError, match="AlsoUpload"):
        command.command_run(args(fleet))
    assert not fleet.created


def test_linux_gap_disclosed_unless_explicitly_required(fleet):
    del fleet.inventory[linux_target.AUTORUNS]
    with pytest.raises(RuntimeError, match=linux_target.AUTORUNS):
        command.command_run(args(fleet, "--artifact", linux_target.AUTORUNS))
    assert not fleet.created
    result = command.command_run(args(fleet))
    assert result["hunt_count"] == 2 and result["inventory_gaps"] == {linux_target.AUTORUNS: "missing artifact"}


def test_linux_incompatible_tool_cannot_start_an_unverified_hunt(fleet):
    fleet.clients[0]["Machine"] = "i686"
    with pytest.raises(RuntimeError, match="architecture"):
        command.command_run(args(fleet))
    assert not fleet.created
    fleet.inventory[linux_target.AUTORUNS]["tools"][0]["invalid_hash"] = "c" * 64
    result = command.command_run(args(fleet))
    assert result["hunt_count"] == 2
    assert "SHA-256" in result["inventory_gaps"][linux_target.AUTORUNS]


def test_linux_live_cohort_and_retry_guards(fleet):
    with pytest.raises(RuntimeError, match="--linux-live-label"):
        command.command_run(args(fleet, label=None))
    with pytest.raises(SystemExit):
        args(fleet, "--retry-missing-after-hours", "4")
    result = command.command_run(args(fleet, "--artifact", "Linux.Sys.Crontab"))
    assert "upload" in result["preflight"][0]["warning"]
    retry = command.parse_args(["retry-missing", "--id", CASE, "--case-root", str(fleet.root),
                                "--group", result["group"], "--after-hours", "2"])
    with pytest.raises(RuntimeError, match="automatic"):
        command.command_retry_missing(retry)
    hunt_id = result["hunts"][0]["hunt_id"]
    baseline = command.load_cached_baseline(fleet.root, hunt_id, investigation_id=CASE)
    attempted = command.retry_missing_clients(
        fleet, hunt_id=hunt_id, hunt_root=fleet.root, baseline=baseline, policy={"enabled": True},
    )
    assert attempted["status"] == "disabled" and attempted["queued_count"] == 0


def test_linux_preflight_rejects_drift_before_first_creation(fleet, monkeypatch):
    check = operations.command_check

    def changed(args):
        result = check(args)
        fleet.clients[1].update(OSType="linux", Machine="arm64", Labels=[CASE])
        return result

    monkeypatch.setattr(operations, "command_check", changed)
    with pytest.raises(RuntimeError, match="roster"):
        command.command_run(args(fleet))
    assert not fleet.created


def test_linux_partial_group_preserves_verified_ids_on_resume(fleet, monkeypatch):
    ensure = operations.command_ensure

    def interrupted(args):
        if len(fleet.created) == 1:
            raise RuntimeError("interrupted")
        return ensure(args)

    group = "linux-persist-test"
    monkeypatch.setattr(operations, "command_ensure", interrupted)
    command.command_run(args(fleet, "--group", group))
    manifest, _ = command.load_group_manifest(fleet.root, group, investigation_id=CASE)
    assert len(manifest["hunts"]) == 1
    assert manifest["pending_artifacts"] == ["Linux.Ssh.AuthorizedKeys", linux_target.AUTORUNS]
    monkeypatch.setattr(operations, "command_ensure", ensure)
    result = command.command_run(args(fleet, "--group", group))
    assert len(fleet.created) == 3 and not result["pending_artifacts"]
    assert result["hunts"][0]["hunt_id"] == manifest["hunts"][0]["hunt_id"]


def test_linux_group_discovery_revalidates_authority_label_and_source(fleet):
    result = command.command_run(args(fleet, "--artifact", linux_target.AUTORUNS))

    def discover():
        return command.discover_hunt_rows(
            fleet, case_root=fleet.root, investigation_id=CASE, group=result["group"], hunt_id=None,
        )

    fleet.org_id = "other"
    with pytest.raises(RuntimeError, match="authority"):
        discover()
    fleet.org_id = "root"
    row = fleet.rows[result["hunts"][0]["hunt_id"]]
    row["start_request"]["include_labels"] = [CASE]
    row["condition"]["labels"]["label"] = ["other"]
    with pytest.raises(RuntimeError):
        discover()
    row["condition"]["labels"]["label"] = [CASE]
    request = row["start_request"]
    all_arg = next(arg for arg in request["specs"][0]["parameters"]["env"] if arg["key"] == "All")
    all_arg["value"] = "N"
    with pytest.raises(RuntimeError, match="saved"):
        discover()
    all_arg["value"] = "Y"
    path = Path(result["group_manifest"])
    changed = json.loads(path.read_text())
    changed["hunts"][0]["request_signature"] = "invalid"
    path.write_text(json.dumps(changed))
    with pytest.raises(RuntimeError, match="saved"):
        discover()
    changed["hunts"][0]["artifact"] = "Windows.System.Pslist"
    path.write_text(json.dumps(changed))
    with pytest.raises(RuntimeError, match="artifact selection"):
        discover()


def test_linux_group_preflight_resumes_paused_members(fleet):
    result = command.command_run(args(fleet, "--start-paused"))
    assert not fleet.started and len(fleet.created) == 3
    resumed = command.command_run(args(fleet, "--group", result["group"], "--activate-paused"))
    assert resumed.get("hunt_count") == 3, resumed
    assert len(fleet.created) == len(fleet.started) == 3


def test_linux_group_rejects_changed_question(fleet):
    result = command.command_run(args(fleet))
    before = Path(result["group_manifest"]).read_bytes()
    for flags in ([], ["--group", result["group"]]):
        changed = args(fleet, *flags)
        changed.question = "A different investigation"
        with pytest.raises(RuntimeError, match="question"):
            command.command_run(changed)
    assert len(fleet.created) == 3
    assert Path(result["group_manifest"]).read_bytes() == before


def test_linux_compact_group_status_discloses_pending_and_unavailable(fleet, monkeypatch):
    del fleet.inventory[linux_target.AUTORUNS]
    ensure = operations.command_ensure

    def interrupted(args):
        if fleet.created:
            raise RuntimeError("interrupted")
        return ensure(args)

    monkeypatch.setattr(operations, "command_ensure", interrupted)
    command.command_run(args(fleet, "--group", "interrupted"))
    status = command.parse_args([
        "status", "--id", CASE, "--group", "interrupted", "--case-root", str(fleet.root),
        "--api-client", str(fleet.root / "client.yaml"), "--format", "text",
    ])
    summary = status_view.project(command.command_status(status), status)
    assert summary["pending_artifacts"] == ["Linux.Ssh.AuthorizedKeys"]
    assert summary["inventory_gaps"] == {linux_target.AUTORUNS: "missing artifact"}
    text = status_view.render(summary)
    assert "Pending submissions | Linux.Ssh.AuthorizedKeys" in text
    assert f"Unavailable sources | {linux_target.AUTORUNS}" in text
