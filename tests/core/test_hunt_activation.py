"""Exercise command paths against a fake native API. No external calls or credentials."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vraptor.hunt import activation, command, operations as native
from vraptor.hunt.submission import Submission
from vraptor.results import operation_policy


CASE = "IR1234"
HUNT = "H.example"
BUNDLE = ["DetectRaptor.Windows.Detection.Webhistory", "DetectRaptor.Windows.Detection.ZoneIdentifier"]


class Server:
    server_identity = "server-a"
    org_id = "root"

    def __init__(self, root):
        self.root = root
        self.rows = {HUNT: self.hunt(HUNT, BUNDLE)}
        self.clients = [{"client_id": "C.1", "Labels": [CASE]}, {"client_id": "C.2", "Labels": []}]
        self.started = []
        self.created = []
        self.start_error = None
        self.allow_creation = False
        self.create_fault = None

    @staticmethod
    def hunt(hunt_id, artifacts):
        return {
            "hunt_id": hunt_id, "state": "PAUSED", "create_time": 42,
            "hunt_description": f"{CASE} example",
            "artifacts": artifacts, "artifact_sources": artifacts,
            "condition": {"labels": {"label": [CASE]}},
            "start_request": {"artifacts": artifacts, "specs": [{"artifact": name} for name in artifacts]},
        }

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def query(self, vql, env=None, **_):
        if "FROM hunts()" in vql:
            return copy.deepcopy(list(self.rows.values()))
        if "FROM hunts(hunt_id=" in vql:
            return [copy.deepcopy(self.rows[env["HuntId"]])]
        if "FROM hunt_flows(" in vql:
            return []
        if "FROM clients()" in vql:
            return self.clients
        if "hunt_update(" in vql:
            hunt_id = env["HuntId"]
            assert (self.root / CASE / "hunts" / hunt_id / "baseline-targets.json").exists()
            pending = self.root / CASE / "hunts/submissions/pending.json"
            assert json.loads(pending.read_text())["requests"][-1]["hunt_id"] == hunt_id
            self.started.append(hunt_id)
            self.rows[hunt_id]["state"] = "RUNNING"
            self.rows[hunt_id]["start_time"] = 123
            if self.start_error:
                raise self.start_error
            return []
        if " AS HuntResult" in vql:
            self.created.append(env)
            if not self.allow_creation:
                raise AssertionError("Unintended creation")
            row = self.rows["H.new"] = self.hunt("H.new", json.loads(env["ArtifactsJson"]))
            row.update(tags=json.loads(env["TagsJson"]), hunt_description=env["Description"])
            row["start_request"]["specs"] = json.loads(env["SpecsJson"])
            if self.create_fault == "timeout":
                raise TimeoutError
            if self.create_fault == "tag":
                row.pop("tags")
            if self.create_fault == "bundle":
                row["start_request"]["artifacts"] = BUNDLE
                row["start_request"]["specs"].append({"artifact": BUNDLE[1]})
            return [{"HuntResult": {"HuntId": "H.new"}}]
        raise AssertionError(vql)


@pytest.fixture
def api(tmp_path, monkeypatch):
    api = Server(tmp_path)
    path = tmp_path / "client.yaml"
    path.touch()
    monkeypatch.setattr(native.collection, "VeloApiClient", lambda *a, **kw: api)
    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **kw: api)
    monkeypatch.setattr(native.operation_log, "bind_case", lambda *_: None)
    monkeypatch.setattr(native.engagement_context, "resolve", lambda **kw: SimpleNamespace(
        case_root=tmp_path, engagement_id=CASE, server_profile="fixture", api_client=path,
        state_path=tmp_path / CASE / "engagement.json",
    ))
    for field in ("CASE_ROOT", "CURRENT_SERVER_PROFILE", "CURRENT_HUNT_GROUP", "CURRENT_HUNT_QUESTION", "GENERIC_HUNT_TARGET"):
        monkeypatch.setattr(native, field, getattr(native, field))
    return api


def resume(api, approve=None):
    args = command.parse_args(["resume", "--id", CASE, "--hunt-id", HUNT] +
                              (["--approve-sha256", approve] if approve else []))
    return activation.resume(args, api.root, api.root / "client.yaml", "root")


def group(api, labels=True, artifacts=BUNDLE, explicit=True, activate=True):
    args = command.parse_args([
        "run", "--id", CASE, "--case-root", str(api.root), "--api-client", str(api.root / "client.yaml"),
        *(["--group", "DR-test"] if explicit else []),
        "--profile", "detectraptor", "--question", "test", *(["--activate-paused"] if activate else []),
        *(["--include-label", CASE] if labels else []),
        *(word for name in artifacts for word in ["--artifact", name]),
    ])
    return command.command_run(args)


def test_resume_binds_whole_request_and_target_and_is_idempotent(api):
    preview = resume(api)
    assert preview["action"] == "preview_hunt_activation"
    assert preview["target_count"] == 1
    assert [s["artifact"] for s in preview["artifacts"]] == BUNDLE
    assert not api.started
    committed = resume(api, preview["approval_sha256"])
    assert committed["action"] == "activated_paused_hunt"
    baseline = json.loads(Path(committed["baseline_targets_file"]).read_text())
    assert [item["client_id"] for item in baseline["targets"]] == ["C.1"]
    receipt = json.loads(Path(committed["submission_file"]).read_text())
    assert receipt["outcome"] == "verified"
    assert receipt["observed"] == {HUNT: "RUNNING"} and receipt["observed_at_by_id"][HUNT]
    assert resume(api, preview["approval_sha256"])["action"] == "already_running"
    assert api.started == [HUNT] and not api.created


def test_start_pause_cycle_needs_fresh_approval_and_retains_previous_baseline(api):
    approval = resume(api)["approval_sha256"]
    result = resume(api, approval)
    previous = Path(result["baseline_targets_file"]).read_bytes()
    api.rows[HUNT]["state"] = "PAUSED"
    assert resume(api, approval)["action"] == "activation_blocked"
    assert api.started == [HUNT]
    api.clients[1]["Labels"].append(CASE)
    new_token = resume(api)["approval_sha256"]
    assert resume(api, new_token)["action"] == "activated_paused_hunt"
    history = Path(result["baseline_targets_file"]).parent / "baseline-history"
    assert [file.read_bytes() for file in history.glob("*.json")] == [previous]


def test_one_more_matching_windows_target_during_last_read_blocks_start(api, monkeypatch):
    api.rows[HUNT]["condition"] = {"os": {"os": "WINDOWS"}}
    api.clients[0]["OSType"] = "windows"
    preview = resume(api)
    assert preview["target_count"] == 1
    original = native.query_scope_clients
    calls = 0

    def read(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            api.clients[1]["OSType"] = "Windows"
        return original(*args)

    monkeypatch.setattr(native, "query_scope_clients", read)
    assert resume(api, preview["approval_sha256"])["action"] == "activation_blocked"
    assert not api.started and not api.created


def test_preview_validation_failure_never_echoes_parameters(api):
    start = api.rows[HUNT]["start_request"]
    start["specs"][0]["parameters"] = {"env": [{"key": "Sensitive", "value": "private-value"}]}
    start["compiled_collector_args"] = [{"env": [], "Query": []}]
    result = resume(api)
    assert result["action"] == "activation_blocked"
    assert "private-value" not in json.dumps(result)


def test_resume_checks_missing_flow_index_before_commit(api, monkeypatch):
    def absent(*_):
        raise native.HuntFlowsNotFoundError()

    monkeypatch.setattr(native, "query_hunt_flows", absent)
    row = api.rows[HUNT]
    assert resume(api)["action"] == "activation_blocked"
    row.update(start_time=0, stats={
        "total_clients_scheduled": 0, "total_finished_clients": 0, "total_clients_with_results": 0,
        "total_clients_without_results": 0, "total_clients_with_errors": 0, "total_collected_rows": 0,
        "total_uploaded_bytes": 0, "last_client_table_scan": 0, "stopped": False,
    })
    preview = resume(api)
    assert preview["flow_inventory_status"] == "missing_index_unstarted_zero_counters"
    row["stats"]["total_clients_scheduled"] = 1
    assert resume(api, preview["approval_sha256"])["action"] == "activation_blocked"
    assert not api.started and not api.created
    row["stats"]["total_clients_scheduled"] = 0
    assert resume(api, preview["approval_sha256"])["action"] == "activated_paused_hunt"
    assert resume(api, preview["approval_sha256"])["action"] == "already_running"


def test_existing_only_reports_a_saved_retry_policy_without_invoking_it(api, monkeypatch):
    from vraptor.analyze import preparation
    args = command.parse_args([
        "analyze", "--id", CASE, "--hunt-id", HUNT, "--case-root", str(api.root),
        "--api-client", str(api.root / "client.yaml"), "--skip-ai",
    ])
    args.existing_only = True
    policy = command.retry_policy_path(api.root / CASE / "hunts" / HUNT)
    policy.parent.mkdir(parents=True)
    policy.write_text('{"retry_after_hours": 1}')
    monkeypatch.setattr(command, "retry_missing_clients", lambda *a, **kw: pytest.fail("unexpected retry"))
    monkeypatch.setattr(command, "discover_hunt_rows", lambda *a, **kw: [api.rows[HUNT]])
    monkeypatch.setattr(command, "analysis_status_for_row", lambda api, row, *a, **kw: row)
    monkeypatch.setattr(preparation, "prepare_hunt", lambda *a, **kw: {"status": "prepared", "hunt_id": HUNT})
    result = command.command_analyze(args)
    assert result["missing_client_retries"][0]["saved_policy_present"]
    assert result["missing_client_retries"][0]["requested_count"] == 0


@pytest.mark.parametrize("change", ["org", "server", "roster", "scope", "artifact", "timeout", "parameter",
                                    "missing-target", "foreign", "mixed"])
def test_stale_approval_does_not_mutate(api, change):
    token = resume(api)["approval_sha256"]
    row = api.rows[HUNT]
    if change == "org":
        api.org_id = "other"
    elif change == "server":
        api.server_identity = "other"
    elif change == "roster":
        api.clients[1]["Labels"].append(CASE)
    elif change == "scope":
        row["condition"] = {"os": {"os": "windows"}}
    elif change == "artifact":
        row["start_request"]["specs"].pop()
    elif change == "timeout":
        row["start_request"]["specs"][0]["timeout"] = 120
    elif change == "parameter":
        row["start_request"]["specs"][0]["parameters"] = {"env": [{"key": "Glob", "value": "*"}]}
    elif change == "missing-target":
        row.pop("condition")
    elif change == "foreign":
        row["hunt_description"] = "IR9876"
    else:
        row["condition"]["os"] = {"os": "windows"}
    assert resume(api, token)["action"] == "activation_blocked"
    assert not api.started and not api.created


def test_existing_only_blocks_activation(api):
    token = resume(api)["approval_sha256"]
    with operation_policy(existing_only=True), pytest.raises(RuntimeError, match="forbids"):
        resume(api, token)
    assert not api.started


def test_group_activates_bundle_once_and_no_creation_on_mismatch(api):
    assert group(api, labels=False)["action"] == "activation_blocked"
    assert group(api, artifacts=BUNDLE[:1])["action"] == "activation_blocked"
    assert not api.started and not api.created
    payload = group(api)
    assert payload["action"] == "hunt_group_ensured"
    assert [h["hunt_id"] for h in payload["hunts"]] == [HUNT, HUNT]
    assert group(api)["action"] == "hunt_group_ensured"
    assert api.started == [HUNT] and not api.created


@pytest.mark.parametrize("mode", ["ambiguous", "missing", "template", "subset", "force", "start", "authorize"])
def test_native_ensure_never_creates_during_activation(api, mode):
    if mode == "ambiguous":
        api.rows["H.other"] = api.hunt("H.other", BUNDLE)
    elif mode == "missing":
        api.rows.clear()
    elif mode == "template":
        api.rows[HUNT]["hunt_description"] = "generic"
        api.rows[HUNT]["condition"] = {"os": {"os": "windows"}}
    flags = {"force": "--force-run", "start": "--start-paused", "authorize": "--authorize-template-create"}
    args = native.parse_args(["ensure", "--id", CASE, "--artifact", BUNDLE[0], "--include-label", CASE,
                              "--activate-paused"] + ([flags[mode]] if mode in flags else []))
    if mode in flags:
        with pytest.raises(ValueError, match="cannot create"):
            native.command_ensure(args)
    else:
        assert native.command_ensure(args)["action"] == "activation_blocked"
    assert not api.created and not api.started


def test_crash_after_activation_only_reconciles_on_restart(api):
    token = resume(api)["approval_sha256"]
    api.start_error = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        resume(api, token)
    result = resume(api, token)
    assert result["action"] == "submission_reconciled"
    assert result["submission"]["observed"] == {HUNT: "RUNNING"}
    assert api.started == [HUNT]


def test_lost_reply_stops_group_and_reconciles_all_members(api):
    api.rows = {name: api.hunt(name, [artifact]) for name, artifact in zip((HUNT, "H.other"), BUNDLE)}
    api.start_error = TimeoutError()
    result = group(api)
    assert result["action"] == "submission_reconciled"
    assert result["submission"]["observed"] == {HUNT: "RUNNING", "H.other": "PAUSED"}
    assert api.started == [HUNT] and not api.created


def test_lost_create_reply_binds_id_to_requested_member_and_stops_group(api):
    api.rows.clear()
    api.allow_creation = True
    api.create_fault = "timeout"
    result = group(api, activate=False)
    assert result["action"] == "submission_reconciled"
    members = result["submission"]["members"]
    assert [(m["artifact"], m["hunt_id"]) for m in members] == [(BUNDLE[0], "H.new"), (BUNDLE[1], "")]
    assert len(api.created) == 1 and not api.started


def test_corrupt_saved_request_returns_structured_refusal_in_both_wrappers(api, capsys):
    api.rows[HUNT]["start_request"]["specs"] = []
    assert group(api)["action"] == "activation_blocked"
    assert native.main(["ensure", "--id", CASE, "--artifact", BUNDLE[0], "--include-label", CASE,
                        "--activate-paused"]) == 2
    assert json.loads(capsys.readouterr().out)["action"] == "activation_blocked"
    assert not api.created and not api.started


@pytest.mark.parametrize("verb", ["status", "snapshot", "analyze"])
def test_group_commands_do_not_read_a_sibling_case_manifest(api, monkeypatch, verb):
    command.write_group_manifest(
        case_root=api.root, investigation_id="IR4321", group="DR-one", profile="detectraptor",
        question="foreign context", hunts=[{"hunt_id": HUNT, "artifact": BUNDLE[0]}],
    )
    monkeypatch.setattr(native, "query_single_hunt", lambda *args: pytest.fail("foreign ID read"))
    args = command.parse_args([
        verb, "--id", CASE, "--case-root", str(api.root), "--api-client", str(api.root / "client.yaml"),
        "--group", "DR-one", *(["--skip-ai"] if verb == "analyze" else []),
    ])
    with pytest.raises(RuntimeError, match="No Velociraptor hunts"):
        getattr(command, f"command_{verb}")(args)


@pytest.mark.parametrize("mismatch", ["group", "case", "native"])
def test_invalid_local_group_identity_stops_before_fallback(api, mismatch):
    path = command.write_group_manifest(
        case_root=api.root, investigation_id=CASE, group="DR-one", profile="detectraptor",
        question="current context", hunts=[{"hunt_id": HUNT, "artifact": BUNDLE[0]}],
    )
    if mismatch == "native":
        api.rows[HUNT]["hunt_description"] = "IR4321 dfir-group=DR-one"
    else:
        payload = json.loads(path.read_text())
        payload.update({"group": "DR-other"} if mismatch == "group" else {"investigation_id": "IR4321"})
        path.write_text(json.dumps(payload))
    with pytest.raises(RuntimeError, match="manifest collision|unverifiable current-case"):
        command.discover_hunt_rows(api, hunt_id=None, group="DR-one", investigation_id=CASE, case_root=api.root)
    assert command.discover_hunt_rows(api, hunt_id=HUNT, group=None, investigation_id=CASE)[0]["hunt_id"] == HUNT


def test_group_name_alone_is_not_case_proof(api):
    api.rows[HUNT] = {"hunt_id": HUNT, "hunt_description": f"dfir-group={CASE}", "tags": [f"dfir-group:{CASE}"]}
    with pytest.raises(RuntimeError, match="No Velociraptor hunts"):
        command.discover_hunt_rows(api, hunt_id=None, group=CASE, investigation_id=CASE)


@pytest.mark.parametrize("invalid", [
    None, {}, {"hunt_id": "H.two"}, {"hunt_id": "../foreign", "artifact": BUNDLE[1]},
    {"hunt_id": "H.two", "artifact": "  "}, {"hunt_id": 42, "artifact": BUNDLE[1]},
])
def test_mixed_manifest_is_rejected_before_reading_a_single_member(api, monkeypatch, invalid):
    path = command.write_group_manifest(
        case_root=api.root, investigation_id=CASE, group="DR-one", profile="detectraptor",
        question="current context", hunts=[{"hunt_id": HUNT, "artifact": BUNDLE[0]}],
    )
    data = json.loads(path.read_text())
    data["hunts"].append(invalid)
    path.write_text(json.dumps(data))
    monkeypatch.setattr(native, "query_single_hunt", lambda *args: pytest.fail("partial group read"))
    with pytest.raises(RuntimeError, match="malformed members"):
        command.discover_hunt_rows(api, hunt_id=None, group="DR-one", investigation_id=CASE, case_root=api.root)


def test_request_tag_finds_created_hunt_after_lost_reply(api):
    def create(journal):
        request = native.resolve_request_from_hunt_row(api.rows[HUNT])
        signature = activation.creation_identity(request, native.hunt_target_scope(api.rows[HUNT]))
        marker = journal.before(api, "create", signature)
        api.rows[HUNT]["tags"] = [marker]
        raise TimeoutError
    result = Submission(api.root, CASE, "group").run(None, "root", create)
    assert result["submission"]["observed"] == {HUNT: "PAUSED"}
    assert result["action"] == "submission_reconciled"
    assert not api.started


def test_unresolved_creation_blocks_blind_retry(api):
    def lost(journal):
        journal.before(api, "create", "digest")
        raise TimeoutError
    initial = Submission(api.root, CASE, "group").run(None, "root", lost)
    assert initial["action"] == "reconciliation_required"
    assert group(api)["action"] == "reconciliation_required"
    assert not api.created and not api.started


def test_native_label_matching_and_universal_label(api):
    row = api.rows[HUNT]
    row["condition"]["labels"]["label"] = [CASE.lower(), "Other"]
    api.clients[1]["Labels"] = ["OTHER"]
    assert resume(api)["target_count"] == 2
    row["condition"]["excluded_labels"] = {"label": ["other"]}
    assert resume(api)["target_count"] == 1
    row["condition"]["labels"]["label"] = ["ALL"]
    assert resume(api)["action"] == "activation_blocked"
    assert len(native.query_scope_clients(api, "", ["ALL"], [])) == 2
    assert not native.query_scope_clients(api, "", ["ALL"], ["all"])


def test_exact_label_scope_accepts_native_empty_exclusions(api):
    row = api.rows[HUNT]
    row["condition"].update(excluded_labels={"label": []}, os={"os": "ALL"})
    preview = resume(api)
    assert preview["target_count"] == 1
    assert resume(api, preview["approval_sha256"])["action"] == "activated_paused_hunt"
    assert api.started == [HUNT] and not api.created


@pytest.mark.parametrize("field", [None, {}, {"label": None}, {"label": [""]}, {"label": [], "other": True}])
def test_bad_excluded_label_shape_blocks_preview(api, field):
    api.rows[HUNT]["condition"]["excluded_labels"] = field
    assert resume(api)["action"] == "activation_blocked"
    assert not api.started


@pytest.mark.parametrize("condition", [
    None, {}, {"labels": {"label": ["other"]}}, {"excluded_labels": {"label": []}},
    {"labels": {"label": []}, "excluded_labels": {"label": []}},
])
def test_missing_or_conflicting_native_condition_never_uses_descriptive_scope(api, condition):
    row = api.rows[HUNT]
    row["condition"] = condition
    row["start_request"]["include_labels"] = [CASE]
    assert resume(api)["action"] == "activation_blocked"
    assert group(api)["action"] == "activation_blocked"
    assert not api.started and not api.created


def test_competing_activation_returns_idempotently_but_authority_drift_blocks(api, monkeypatch):
    token = resume(api)["approval_sha256"]
    original = native.query_single_hunt
    reads = 0

    def compete(*args):
        nonlocal reads
        reads += 1
        if reads == 2:
            api.rows[HUNT].update(state="RUNNING", start_time=123)
        return original(*args)

    monkeypatch.setattr(native, "query_single_hunt", compete)
    assert resume(api, token)["action"] == "already_running"
    api.server_identity = "changed"
    assert resume(api, token)["action"] == "activation_blocked"
    assert not api.started and not api.created


def test_second_invalid_member_prevents_any_activation(api):
    api.rows = {name: api.hunt(name, [artifact]) for name, artifact in zip((HUNT, "H.other"), BUNDLE)}
    api.rows["H.other"]["start_request"]["specs"][0]["parameters"] = {"env": [{}]}
    assert group(api)["action"] == "activation_blocked"
    assert not api.started and not api.created


def test_preflight_change_of_authority_blocks_all_writes(api, monkeypatch):
    original = native.command_check

    def change_authority(*args):
        check = original(*args)
        api.org_id = "different"
        return check

    monkeypatch.setattr(native, "command_check", change_authority)
    assert group(api)["action"] == "activation_blocked"
    assert not api.started and not api.created


@pytest.mark.parametrize("changed", ["state", "request", "unknown", "missing"])
def test_retry_without_group_checks_every_member_before_discovery(api, monkeypatch, changed):
    api.rows = {name: api.hunt(name, [artifact]) for name, artifact in zip((HUNT, "H.other"), BUNDLE)}
    api.start_error = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        group(api)
    if changed == "state":
        api.rows[HUNT]["state"] = "PAUSED"
    elif changed == "request":
        api.rows[HUNT]["condition"]["labels"]["label"].append("extra")
    elif changed == "unknown":
        api.rows["H.other"]["state"] = "UNKNOWN"
    else:
        api.rows.pop("H.other")
    monkeypatch.setattr(command, "find_reusable_group", lambda *a, **kw: pytest.fail("rediscovered before recovery"))
    result = group(api, explicit=False)
    assert result["action"] == "reconciliation_required"
    assert set(result["submission"]["observed"]) == {HUNT, "H.other"}
    assert api.started == [HUNT] and not api.created


def test_native_retry_reconciles_interrupted_activation(api, capsys):
    api.rows[HUNT] = api.hunt(HUNT, BUNDLE[:1])
    api.start_error = KeyboardInterrupt()
    argv = ["ensure", "--id", CASE, "--artifact", BUNDLE[0], "--include-label", CASE, "--activate-paused"]
    with pytest.raises(KeyboardInterrupt):
        native.main(argv)
    assert native.main(argv) == 2
    assert json.loads(capsys.readouterr().out)["action"] == "submission_reconciled"
    assert api.started == [HUNT] and not api.created


@pytest.mark.parametrize("fault", [None, "timeout", "tag", "bundle"])
def test_explicit_creation_uses_unique_tag_and_exact_identity_before_start(api, capsys, fault):
    api.rows.clear()
    api.allow_creation = True
    api.create_fault = fault
    argv = ["ensure", "--id", CASE, "--artifact", BUNDLE[0], "--include-label", CASE]
    code = native.main(argv)
    captured = capsys.readouterr()
    assert code == (2 if fault else 0), captured.err
    result = json.loads(captured.out)
    receipt = json.loads(Path(result["submission_file"]).read_text())
    assert len(api.created) == 1
    if not fault:
        assert [item["action"] for item in receipt["requests"]] == ["create", "activate"]
        assert receipt["outcome"] == "verified"
        assert api.started == ["H.new"]
    else:
        assert result["action"] == ("submission_reconciled" if fault == "timeout" else "reconciliation_required")
        assert receipt["observed"] == {"H.new": "PAUSED"}
        assert not api.started
