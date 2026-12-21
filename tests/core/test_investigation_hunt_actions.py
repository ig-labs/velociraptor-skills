"""B1 hunt and analysis actions: real parser shapes, scope growth, reconciliation and existing-only analysis."""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import sys
from unittest.mock import Mock

import pytest

from vraptor.analyze import command as analyze_command
from vraptor.collect import requests as collection
from vraptor.hunt import command as hunt_workflow
from vraptor.hunt import operations as hunt_operations
from vraptor.investigate import actions, authority
from vraptor.investigate.store import RunStore

ENGAGEMENT = "synthetic-case"
CLIENT = "C.1234"
HUNT = "H.CASE1"
SCOPE = {"server_identity": "server-1", "org_id": "root", "clients": [{"client_id": CLIENT, "hostname": "host01"}],
         "hunts": [HUNT]}
CREATE = {"artifact": "Windows.System.Pslist", "target_os": "windows"}
CREATE_GRANT = ["os:windows", "Windows.System.Pslist"]
LABELLED = {**CREATE, "include_labels": ["pilot"]}
OPERATOR_ONLY = {"--force-run", "--authorize-template-create", "--activate-paused", "--start-paused"}


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="Scope lateral movement", scope=SCOPE,
                            skill_version="test-1", actor="operator")
    api = Mock(org_id="root", server_identity="server-1")
    ctx = actions.Context(actor="planner", case_root=tmp_path, api_factory=lambda: nullcontext(api),
                          connection=lambda store: {})
    return store, ctx


class Command:
    """A fake operator entry point: records argv, prints one JSON document, returns an exit code."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, argv, **kwargs):
        from vraptor.results import require_remote_mutation

        try:
            require_remote_mutation("probe")
            existing_only = False
        except RuntimeError:
            existing_only = True
        self.calls.append({"argv": list(argv), "kwargs": kwargs, "existing_only": existing_only})
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(response, BaseException):
            raise response
        code, payload = response
        if payload is not None:
            print(json.dumps(payload, indent=2))
        else:
            print("error: command failed", file=sys.stderr)
        return code


def grant(store, **kwargs):
    return authority.add_grant(store, granted_by="operator", **kwargs)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked(decision="create_new_hunt", matches=(), count=None, best=None, **extra):
    """A hunt check payload: every listed match, the full match count and the selection decision."""
    matches = [dict(item) for item in matches]
    return 0, {"action": "checked_matching_hunts", "selection_decision": decision, "matching_hunts": matches,
               "matching_hunt_count": len(matches) if count is None else count, "best_match": best, **extra}


def commands(fake):
    return [call["argv"][2] for call in fake.calls]


def created(hunt_id="H.NEW1", action="created_new_hunt"):
    return 0, {"action": action, "hunt_id": hunt_id, "hunt_description": "case hunt", "state": "RUNNING",
               "selection_decision": "create_new_hunt", "reuse_decision": "created_missing_exact_hunt",
               "baseline_target_count": 12, "host_execution": {"denominator_basis": "baseline_targets",
                                                               "target_count": 12, "flow_diagnostics": {"count": 0}},
               "start_request": {"large": "slimmed away"}}


def test_wrapped_argv_is_accepted_by_the_real_parsers(run):
    store, ctx = run
    ctx.connection = lambda store: {"api_client": "/configs/api.yaml", "server_profile": "lab"}
    ops = [
        actions.hunt_lookup_argv(ctx, store, {"artifacts": ["Windows.System.Pslist"], "artifact_regex": "Pslist",
                                              "target_os": "linux", "limit": 5}),
        actions.hunt_status_argv(ctx, store, {"hunt_id": HUNT}),
        actions.hunt_create_argv(ctx, store, {**LABELLED, "profile": "autoruns", "exclude_labels": ["vip"]}),
        actions.hunt_create_argv(ctx, store, {**LABELLED, "target_os": "macos"}, command="check"),
    ]
    for argv in ops:
        parsed = hunt_operations.parse_args(argv, finalize=False)
        assert parsed.org_id == "root" and parsed.case_root == str(ctx.case_root)
        assert parsed.investigation_id == ENGAGEMENT and not OPERATOR_ONLY & set(argv)
    hunt = hunt_workflow.parse_args(actions.analyze_hunt_argv(ctx, store, {
        "hunt_id": HUNT, "task_mode": "targeted-hunt", "response_depth": "standard"}))
    assert (hunt.command, hunt.hunt_id, hunt.output_format, hunt.no_progress) == ("analyze", HUNT, "json", True)
    autoruns = actions.analyze_hunt_argv(ctx, store, {
        "hunt_id": HUNT, "profile": "autoruns", "artifact": "Windows.Sysinternals.Autoruns"})
    parsed = hunt_workflow.parse_args(autoruns)  # applies the command's own Autoruns option rules
    assert (parsed.profile, parsed.artifact) == ("autoruns", ["Windows.Sysinternals.Autoruns"])
    parser = analyze_command.build_parser()
    parser.add_argument("--flow-id", "--flow", dest="flow_id")  # added by async_main for existing-only runs
    saved = parser.parse_args(actions.analyze_request_argv(ctx, store, {
        "client_id": CLIENT, "request_id": "REQ1", "question": "Was it run?", "task_mode": "incident-response"}))
    assert (saved.client_id, saved.request_id, saved.output_format, saved.poll_timeout_seconds) == (
        CLIENT, "REQ1", "json", 0)
    flow = parser.parse_args(actions.analyze_request_argv(ctx, store, {"client_id": CLIENT, "flow_id": "F.ABC1"}))
    assert flow.flow_id == "F.ABC1" and flow.request_id is None


def test_hunt_create_records_the_hunt_in_scope(run, monkeypatch, capsys):
    store, ctx = run
    grant(store, tier="expanding", actions=["hunt_create"],
          artifacts=["os:windows", "Windows.System.Pslist"], max_uses=1)
    ensure = Command(checked(), created())
    monkeypatch.setattr(hunt_operations, "main", ensure)
    receipt = actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
    assert receipt["status"] == "completed" and receipt["result"]["hunt_id"] == "H.NEW1"
    assert receipt["result"]["host_execution"] == {"denominator_basis": "baseline_targets", "target_count": 12}
    assert "start_request" not in receipt["result"]
    assert "H.NEW1" in store.run()["scope"]["hunts"]
    assert [event["data"] for event in store.events() if event["type"] == "scope_extended"] == [
        {"hunt_id": "H.NEW1", "source": "hunt_create"}]
    assert commands(ensure) == ["check", "ensure"], "a read-only check precedes every submission"
    assert ensure.calls[0]["existing_only"] is True and ensure.calls[1]["existing_only"] is False
    argv = ensure.calls[1]["argv"]
    assert argv[:3] == ["--org-id", "root", "ensure"] and "--target" in argv and not OPERATOR_ONLY & set(argv)
    assert capsys.readouterr().out == "", "the wrapped command's stdout never reaches the driver's stdout"

    other_os = actions.execute(store, "hunt_create", {**CREATE, "target_os": "linux"}, key="hunt-2", ctx=ctx)
    assert other_os["status"] == "authorization_required", "the grant names the OS scope"
    labelled = actions.execute(store, "hunt_create", LABELLED, key="hunt-3", ctx=ctx)
    assert labelled["status"] == "authorization_required", "include labels replace the OS condition"


def test_label_scoped_hunts_need_a_grant_naming_each_label(run, monkeypatch):
    store, ctx = run
    target = actions.CATALOGUE["hunt_create"].target
    assert target(store, LABELLED).artifacts == ("label:pilot", "os:any", "Windows.System.Pslist")
    assert target(store, {**LABELLED, "exclude_labels": ["vip"]}).artifacts == \
        ("label:pilot", "os:any", "Windows.System.Pslist"), "exclude labels only narrow the hunt"
    grant(store, tier="expanding", actions=["hunt_create"],
          artifacts=["label:pilot", "os:any", "Windows.System.Pslist"], max_uses=2)
    monkeypatch.setattr(hunt_operations, "main", Command(checked(), created()))
    assert actions.execute(store, "hunt_create", LABELLED, key="hunt-1", ctx=ctx)["status"] == "completed"
    for other, key in (({**LABELLED, "include_labels": ["pilot", "servers"]}, "hunt-2"), (CREATE, "hunt-3")):
        assert actions.execute(store, "hunt_create", other, key=key, ctx=ctx)["status"] == \
            "authorization_required"


@pytest.mark.parametrize("decision, message", [
    ("template_authorization_required", "--authorize-template-create"),
    ("force_run_required", "--force-run"),
])
def test_operator_only_hunt_decisions_submit_nothing(run, monkeypatch, decision, message):
    store, ctx = run
    grant(store, tier="expanding", actions=["hunt_create"], artifacts=CREATE_GRANT, max_uses=1)
    best = {"hunt_id": "H.CASEOLD", "candidate_classification": "exact_case", "reuse_allowed": False,
            "state": "STOPPED"}
    check = Command(checked(decision, best=best, recommended_template={"hunt_id": "H.OTHERCASE"}))
    monkeypatch.setattr(hunt_operations, "main", check)
    with pytest.raises(actions.NotSubmitted, match=message):
        actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
    assert commands(check) == ["check"] and store.read_intent("hunt-1")["status"] == "not_submitted"
    assert store.run()["scope"]["hunts"] == [HUNT]

    # The ensure command itself can still decide a template is needed; that also creates nothing.
    late = Command(checked(), (0, {"action": "template_authorization_required", "mutation_performed": False,
                                   "selection_decision": "template_authorization_required",
                                   "recommended_template": {"hunt_id": "H.OTHERCASE"}}), checked(), created())
    monkeypatch.setattr(hunt_operations, "main", late)
    with pytest.raises(actions.NotSubmitted, match="H.OTHERCASE"):
        actions.execute(store, "hunt_create", CREATE, key="hunt-2", ctx=ctx)
    assert actions.execute(store, "hunt_create", CREATE, key="hunt-3", ctx=ctx)["status"] == "completed", \
        "decisions that created nothing do not use up the single-use grant"


def test_a_paused_hunt_is_never_reported_as_collecting(run, monkeypatch):
    store, ctx = run
    grant(store, tier="expanding", actions=["hunt_create"], artifacts=CREATE_GRANT, max_uses=1)
    paused = {"hunt_id": "H.PAUSED", "candidate_classification": "exact_case", "reuse_allowed": True,
              "state": "PAUSED", "is_paused": True, "matches_case_scope": True}
    check = Command(checked("reuse_exact_case_hunt", [paused], best=paused))
    monkeypatch.setattr(hunt_operations, "main", check)
    with pytest.raises(actions.NotSubmitted, match="--activate-paused"):
        actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
    assert commands(check) == ["check"] and "H.PAUSED" not in store.run()["scope"]["hunts"]

    # The ensure command can also pick the paused hunt; reusing it unstarted creates nothing either.
    late = Command(checked(), (0, {"action": "reused_existing_hunt", "hunt_id": "H.PAUSED", "state": "PAUSED"}))
    monkeypatch.setattr(hunt_operations, "main", late)
    with pytest.raises(actions.NotSubmitted, match="paused"):
        actions.execute(store, "hunt_create", CREATE, key="hunt-2", ctx=ctx)
    assert store.ledger.use("hunt-2")["status"] == "released" and "H.PAUSED" not in store.run()["scope"]["hunts"]


CASE_HUNT = {"hunt_id": "H.CASEOLD", "matches_case_scope": True, "candidate_classification": "exact_case",
             "reuse_allowed": False}
GENERIC_HUNT = {"hunt_id": "H.GENERIC", "matches_case_scope": False, "candidate_classification": "generic"}
REUSABLE = {"hunt_id": "H.NEW1", "candidate_classification": "exact_case", "reuse_allowed": True, "state": "RUNNING"}
PAUSED = {**REUSABLE, "state": "PAUSED", "is_paused": True}


@pytest.mark.parametrize("check_payload, outcome", [
    (checked("reuse_exact_case_hunt", [{**REUSABLE, "matches_case_scope": True}], best=REUSABLE), "completed"),
    (checked("reuse_exact_case_hunt", [{**PAUSED, "matches_case_scope": True}], best=PAUSED), "reconcile_required"),
    (checked("create_new_hunt", [GENERIC_HUNT]), "not_submitted"),
    (checked("template_authorization_required", [GENERIC_HUNT]), "not_submitted"),
    (checked("force_run_required", [CASE_HUNT], best=CASE_HUNT), "reconcile_required"),
    (checked("create_new_hunt", [GENERIC_HUNT, {**CASE_HUNT, "scope_compatible": False}]), "reconcile_required"),
    (checked("create_new_hunt", [GENERIC_HUNT], count=11), "reconcile_required"),
    (checked("create_new_hunt", [{"hunt_id": "H.UNKNOWN"}]), "reconcile_required"),
], ids=["reusable", "paused", "generic-only", "template-only", "force-run", "case-hunt-listed", "list-cut-short",
        "case-scope-unknown"])
def test_failed_hunt_create_is_reconciled_before_any_retry(run, monkeypatch, check_payload, outcome):
    store, ctx = run
    grant(store, tier="expanding", actions=["hunt_create"], artifacts=CREATE_GRANT)
    monkeypatch.setattr(hunt_operations, "main", Command(checked(), (1, None)))
    with pytest.raises(actions.CommandFailed):
        actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
    assert store.read_intent("hunt-1")["status"] == "uncertain", "exit 1 does not prove nothing was created"

    template = check_payload[1]["selection_decision"] == "template_authorization_required"
    # The server keeps answering the same check; a proven no-op is executed once more, check first.
    check = Command(check_payload, check_payload, created()) if outcome == "not_submitted" else Command(check_payload)
    monkeypatch.setattr(hunt_operations, "main", check)
    if template:
        with pytest.raises(actions.NotSubmitted, match="--authorize-template-create"):
            actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
        assert commands(check) == ["check", "check"] and store.read_intent("hunt-1")["status"] == "not_submitted"
        return
    result = actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
    assert commands(check)[0] == "check" and check.calls[0]["existing_only"] is True, "reconciliation never mutates"
    if outcome == "completed":
        assert result["reconciled"] is True and result["result"]["hunt_id"] == "H.NEW1"
        assert commands(check) == ["check"] and "H.NEW1" in store.run()["scope"]["hunts"]
    elif outcome == "not_submitted":
        assert commands(check) == ["check", "check", "ensure"] and result["status"] == "completed"
        assert check.calls[2]["existing_only"] is False
    else:
        assert result["status"] == "reconcile_required" and commands(check) == ["check"]
        question = store.questions()[result["question_id"]]
        assert question["kind"] == "clarification"
        assert ("--activate-paused" in question["text"]) == bool((check_payload[1]["best_match"] or {}).get("is_paused"))
        assert store.ledger.use("hunt-1")["status"] == "reserved", "an unknown outcome keeps its grant use"
        again = actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
        assert again["question_id"] == result["question_id"] and "ensure" not in commands(check)


def test_rejected_arguments_and_invalid_profiles_are_not_submitted(run, monkeypatch):
    store, ctx = run
    grant(store, tier="expanding", actions=["hunt_create"], max_uses=1, artifacts=[
        *CREATE_GRANT, "hunt_profile:autoruns", "hunt_profile:detectraptor", "Windows.EventLogs.EvtxHunter"])
    monkeypatch.setattr(hunt_operations, "main", Command(SystemExit(2)))
    with pytest.raises(actions.NotSubmitted):
        actions.execute(store, "hunt_create", CREATE, key="hunt-1", ctx=ctx)
    assert store.read_intent("hunt-1")["status"] == "not_submitted"
    monkeypatch.setattr(hunt_operations, "main", Command((1, None)))
    with pytest.raises(actions.NotSubmitted, match="Hunt check failed before any server call"):
        actions.execute(store, "hunt_create", CREATE, key="hunt-1b", ctx=ctx)
    never = Command(AssertionError("validation happens before the command"))
    monkeypatch.setattr(hunt_operations, "main", never)
    for inputs, message in (({"profile": "autoruns", "target_os": "linux"}, "Windows-only"),
                            ({**CREATE, "exclude_labels": ["vip"]}, "give include_labels with them"),
                            ({**CREATE, "target_os": "macos"}, "scope a macOS hunt with include_labels"),
                            ({"target_os": "windows"}, "needs a profile or an artifact")):
        with pytest.raises(actions.ActionError, match=message):
            actions.execute(store, "hunt_create", inputs, key="hunt-2", ctx=ctx)
        assert store.read_intent("hunt-2") is None and store.ledger.use("hunt-2") is None, "refused before authority"
    # The hunt command's own request rules run before authority: a request it rejects asks for no grant.
    impossible = (
        ({"profile": "autoruns", "artifact": "Windows.System.Pslist", "target_os": "windows"}, "not part of profile"),
        ({"profile": "detectraptor", "target_os": "windows"}, "one artifact each"),
        ({"artifact": "Windows.EventLogs.EvtxHunter", "target_os": "windows"}, "broad high-volume hunt"),
        ({"artifact": "Windows.NTFS.MFT", "target_os": "windows"}, "broad high-volume hunt"),
    )
    for inputs, message in impossible:
        with pytest.raises(actions.ActionError, match=message):
            actions.execute(store, "hunt_create", inputs, key="hunt-4", ctx=ctx)
        assert store.read_intent("hunt-4") is None and store.ledger.use("hunt-4") is None, inputs
    assert not store.questions(), "an impossible request never asks the operator for a grant"
    with pytest.raises(actions.ActionError, match="artifact_regex"):
        actions.execute(store, "hunt_lookup", {"artifact_regex": "("}, key="lookup-1", ctx=ctx)
    assert not never.calls
    monkeypatch.setattr(hunt_operations, "main", Command(checked(), created()))
    assert actions.execute(store, "hunt_create", CREATE, key="hunt-3", ctx=ctx)["status"] == "completed", \
        "uses not submitted do not consume the single-use grant"


def test_read_only_hunt_actions_respect_scope(run, monkeypatch):
    store, ctx = run
    lookup = Command((0, {"match_count": 1, "hunts": [{"hunt_id": "H.ANY", "state": "RUNNING", "Request": {}}]}))
    monkeypatch.setattr(hunt_operations, "main", lookup)
    found = actions.execute(store, "hunt_lookup", {"artifacts": ["Windows.System.Pslist"]}, key="lookup-1", ctx=ctx)
    assert found["result"] == {"match_count": 1, "hunts": [{"hunt_id": "H.ANY", "state": "RUNNING"}]}
    assert lookup.calls[0]["existing_only"] is True
    outside = actions.execute(store, "hunt_status", {"hunt_id": "H.OTHER"}, key="status-1", ctx=ctx)
    assert outside["status"] == "out_of_scope"
    monkeypatch.setattr(hunt_operations, "main", Command((0, {"action": "refreshed_hunt_status", "hunt_id": HUNT,
                                                             "state": "RUNNING", "baseline_target_count": 4})))
    status = actions.execute(store, "hunt_status", {"hunt_id": HUNT}, key="status-2", ctx=ctx)
    assert status["result"]["baseline_target_count"] == 4


def test_hunt_retry_missing_reschedules_from_the_saved_baseline(run, monkeypatch):
    store, ctx = run
    retry = {"hunt_id": HUNT, "after_hours": 4}
    assert actions.execute(store, "hunt_retry_missing", {**retry, "hunt_id": "H.OTHER"}, key="r0",
                           ctx=ctx)["status"] == "out_of_scope"
    assert actions.execute(store, "hunt_retry_missing", retry, key="r1", ctx=ctx)["status"] == \
        "authorization_required"
    grant(store, tier="bounded_remote", actions=["hunt_retry_missing"], hunt_ids=[HUNT], max_uses=1)
    monkeypatch.setattr(hunt_workflow, "load_cached_baseline", lambda *args, **kwargs: None)
    queue = Mock(side_effect=AssertionError("no baseline, no submission"))
    monkeypatch.setattr(hunt_workflow, "retry_missing_clients", queue)
    with pytest.raises(actions.NotSubmitted, match="baseline"):
        actions.execute(store, "hunt_retry_missing", retry, key="r1", ctx=ctx)
    assert store.read_intent("r1")["status"] == "not_submitted"

    monkeypatch.setattr(hunt_workflow, "load_cached_baseline", lambda *args, **kwargs: {"captured_at": "x"})
    monkeypatch.setattr(hunt_workflow, "retry_missing_clients", Mock(return_value={
        "status": "not_due", "hunt_id": HUNT, "queued_count": 0}))
    with pytest.raises(actions.NotSubmitted, match="not_due"):
        actions.execute(store, "hunt_retry_missing", retry, key="r2", ctx=ctx)
    assert store.read_intent("r2")["status"] == "not_submitted"

    queue = Mock(return_value={"status": "queued", "hunt_id": HUNT, "queued_count": 2, "missing_client_count": 3})
    monkeypatch.setattr(hunt_workflow, "retry_missing_clients", queue)
    receipt = actions.execute(store, "hunt_retry_missing", retry, key="r2", ctx=ctx)
    assert receipt["status"] == "completed", "the same key runs once due; unsent attempts kept the single use"
    assert receipt["result"]["queued_count"] == 2
    assert receipt["result"]["policy"] == {"retry_after_hours": 4, "max_attempts": 1, "batch_size": 100}
    policy = queue.call_args.kwargs["policy"]
    assert (policy["enabled"], policy["retry_after_hours"], policy["max_attempts"], policy["batch_size"]) == (
        True, 4, 1, 100)
    assert queue.call_args.kwargs["hunt_id"] == HUNT
    assert not list(ctx.case_root.rglob("retry-policy.json")), "no saved policy outlives the grant"


def test_analysis_actions_run_existing_only_and_return_references(run, monkeypatch, tmp_path, capsys):
    store, ctx = run
    report = tmp_path / "analysis-host.md"
    report.write_text("# Host report\n")
    checkpoint = tmp_path / "request-checkpoint.json"
    checkpoint.write_text("{}")
    artifact_report = tmp_path / "artifact-services.md"
    artifact_report.write_text("# Services\n")
    seen = {}

    async def analyze(argv, *, existing_only=False):
        from vraptor.results import require_remote_mutation

        seen.update(argv=argv, existing_only=existing_only)
        with pytest.raises(RuntimeError, match="forbids remote mutation"):
            require_remote_mutation("ensure_collection")
        print(json.dumps({"status": "complete_with_failures", "request_id": "REQ1", "client_id": CLIENT,
                          "host_report_file": str(report), "request_checkpoint_file": str(checkpoint),
                          "artifact_report_files": {"Windows.System.Services": str(artifact_report)},
                          "analysis_result": {
                              "finding_count": 2, "coverage": {"planned_chunks": 4, "accepted_chunks": 3},
                              "troubleshooting": {"failed_stages": ["synthesis"]}, "findings": ["omitted"]},
                          "token_usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}}))
        return 2

    monkeypatch.setattr(analyze_command, "async_main", analyze)
    receipt = actions.execute(store, "analyze_request", {"client_id": CLIENT, "request_id": "REQ1"},
                              key="analyze-1", ctx=ctx)
    result = receipt["result"]
    assert seen["existing_only"] is True and "--request-id" in seen["argv"]
    assert (result["exit_code"], result["status"], result["finding_count"]) == (2, "complete_with_failures", 2)
    assert result["failed_stages"] == ["synthesis"] and result["host_report_sha256"] == sha256(report)
    assert result["request_checkpoint_sha256"] == sha256(checkpoint)
    assert result["artifact_report_files"] == {"Windows.System.Services": str(artifact_report)}
    assert result["artifact_report_sha256"]["Windows.System.Services"] == sha256(artifact_report)
    assert result["token_usage"]["total_tokens"] == 15 and "findings" not in json.dumps(result)
    assert capsys.readouterr().out == ""
    assert actions.execute(store, "analyze_flow", {"client_id": "C.9999", "flow_id": "F.1"}, key="analyze-2",
                           ctx=ctx)["status"] == "out_of_scope"

    hunt_report = tmp_path / "analysis-hunt.md"
    hunt_report.write_text("# Hunt report\n")
    hunt_state = tmp_path / "analysis-state.json"
    hunt_state.write_text("{}")
    hunt_main = Command((0, {"action": "live_hunt_group_analysis", "analyses": [{
        "hunt_id": HUNT, "status": "complete", "analysis_memory_file": str(hunt_report),
        "analysis_state_file": str(hunt_state), "target_execution_coverage": "complete", "reviewed_row_count": 40,
        "analysis_result": {"x": 1}}]}))
    monkeypatch.setattr(hunt_workflow, "main", hunt_main)
    receipt = actions.execute(store, "analyze_hunt", {"hunt_id": HUNT}, key="analyze-3", ctx=ctx)
    assert hunt_main.calls[0]["kwargs"] == {"existing_only": True} and hunt_main.calls[0]["existing_only"] is True
    entry = receipt["result"]["analyses"][0]
    assert entry["status"] == "complete" and "analysis_result" not in entry
    assert entry["analysis_memory_file"] == str(hunt_report) and entry["analysis_memory_sha256"] == sha256(hunt_report)
    assert entry["analysis_state_file"] == str(hunt_state) and entry["analysis_state_sha256"] == sha256(hunt_state)

    # One stream of a mixed hunt: the general path with the artifact selected.
    actions.execute(store, "analyze_hunt", {"hunt_id": HUNT, "artifact": "Windows.System.Pslist"}, key="analyze-5",
                    ctx=ctx)
    argv = hunt_main.calls[-1]["argv"]
    assert argv[argv.index("--artifact") + 1] == "Windows.System.Pslist" and "--profile" not in argv

    monkeypatch.setattr(hunt_workflow, "main", Command((1, None)))
    with pytest.raises(actions.CommandFailed, match="exited 1: error: command failed"):
        actions.execute(store, "analyze_hunt", {"hunt_id": HUNT}, key="analyze-4", ctx=ctx)
    assert [event["data"]["error_class"] for event in store.events() if event["type"] == "action_failed"] == [
        "CommandFailed"]


def test_autoruns_hunt_analysis_returns_counts_and_references_only(run, monkeypatch, tmp_path):
    store, ctx = run
    review = tmp_path / "autoruns-review.csv"
    review.write_text("entry,verdict\n")
    report = tmp_path / "autoruns-report.md"
    report.write_text("# Autoruns\n")
    payload = {
        "action": "autoruns", "status": "complete", "ai_review_status": "complete", "review_complete": True,
        "result_review": {"status": "complete"}, "hunt_id": HUNT, "artifact": "Windows.Sysinternals.Autoruns",
        "counts": {"rows": 900, "groups": 40}, "cache_hit": False, "cache_status": "miss",
        "manifest": {"reviewed_group_count": 40, "suspicious_count": 2, "rows": ["never copied"]},
        "suspicious_rows": [{"Entry": "evil.exe", "ImagePath": "C:\\Users\\Public\\evil.exe"}] * 2,
        "potential_golden_rows": [{"Entry": "vendor.exe"}],
        "analysis_review_csv": str(review), "report_file": str(report), "potential_golden_csv": "",
    }
    hunt_main = Command((0, payload))
    monkeypatch.setattr(hunt_workflow, "main", hunt_main)
    inputs = {"hunt_id": HUNT, "profile": "autoruns", "artifact": "Windows.Sysinternals.Autoruns"}
    result = actions.execute(store, "analyze_hunt", inputs, key="autoruns-1", ctx=ctx)["result"]
    argv = hunt_main.calls[0]["argv"]
    assert argv[argv.index("--profile") + 1] == "autoruns" and hunt_main.calls[0]["existing_only"] is True
    assert (result["suspicious_row_count"], result["potential_golden_row_count"]) == (2, 1)
    assert result["manifest"] == {"reviewed_group_count": 40, "suspicious_count": 2}
    assert result["analysis_review_csv_sha256"] == sha256(review) and result["report_sha256"] == sha256(report)
    assert "potential_golden_csv" not in result, "empty references are left out"
    text = json.dumps(result) + (store.root / "events.jsonl").read_text()
    assert "evil.exe" not in text and "vendor.exe" not in text and "never copied" not in text

    for bad, message in (({"hunt_id": HUNT, "profile": "autoruns"}, "Autoruns hunt analysis needs one of"),
                         ({"hunt_id": HUNT, "profile": "autoruns", "artifact": "Windows.System.Pslist"},
                          "Autoruns hunt analysis needs one of"),
                         ({"hunt_id": HUNT, "artifact": "Windows.Sysinternals.Autoruns"}, "with profile autoruns"),
                         ({**inputs, "task_mode": "targeted-hunt"}, "task_mode")):
        with pytest.raises(actions.ActionError, match=message):
            actions.execute(store, "analyze_hunt", bad, key=f"bad-{len(bad)}-{sorted(bad)[-1]}", ctx=ctx)
    assert len(hunt_main.calls) == 1, "invalid combinations never reach the command"


def test_macos_hunts_must_be_label_scoped():
    actions._validate_hunt_create({"artifact": "MacOS.System.Users", "target_os": "macos",
                                   "include_labels": ["mac"]})
    with pytest.raises(actions.ActionError, match="include_labels"):
        actions._validate_hunt_create({"artifact": "MacOS.System.Users", "target_os": "macos"})
