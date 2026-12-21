"""Host investigation actions share the parser, selection and submission path with host analysis."""
from __future__ import annotations

from contextlib import nullcontext
import json
from unittest.mock import Mock

import pytest

from vraptor.analyze import command
from vraptor.collect import requests as collection
from vraptor.investigate import actions, authority, host_action, host_pool
from vraptor.investigate.store import RunStore, RunStoreError

CLIENT = collection.ClientRecord("C.1234", "host01", "")
SCOPE = {"server_identity": "server-1", "org_id": "root",
         "clients": [{"client_id": CLIENT.client_id, "hostname": CLIENT.hostname}]}
NORMAL, URGENT = "Windows.System.DNSCache", "Windows.System.Pslist"
INPUTS = {"client_id": CLIENT.client_id, "artifacts": [NORMAL, URGENT], "urgent_artifacts": [URGENT]}
CASE = "synthetic-case"


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, CASE, goal="Assess the host", scope=SCOPE,
                            skill_version="test-1", actor="operator", budgets={"max_remote_actions": 1})
    api = Mock(org_id="root", server_identity="server-1")
    monkeypatch.setattr(collection, "query_available_artifacts", lambda api, names: list(names))
    ctx = actions.Context(actor="native", case_root=tmp_path, api_factory=lambda: nullcontext(api))
    return store, ctx, api


def approve(store, plan):
    return authority.add_grant(store, tier="bounded_remote", actions=["host_analysis"], granted_by="operator",
                               client_ids=[CLIENT.client_id], artifacts=plan["grant_labels"], max_uses=1)


@pytest.mark.parametrize("selection", [
    {"collection_type": "triage"},
    {"collection_type": "all"},
    {"bundle": "ir-fast-live", "group_review": "progress"},
    {"bundle": "ir-standard-disk"},
    {"collection_groups": ["execution-history", "persistence-state"], "target_mode": "live"},
    {"artifacts": [URGENT], "env": ["Name=original"], "flow_timeout_seconds": 34},
    {"collection_type": "exfiltration", "date_after": "2026-05-01T00:00:00Z",
     "date_before": "2026-05-02T00:00:00Z", "mft_file_regex": "report"},
])
def test_authorised_plan_matches_regular_host_command(run, selection):
    store, ctx, api = run
    inputs = {"client_id": CLIENT.client_id, **selection, "question": "--force-run"}
    plan = actions.host_plan(ctx, store, inputs)
    args = command.build_parser().parse_args(host_action.argv(ctx, store, inputs))
    assert args.question == "--force-run" and not args.force_run
    normal = collection.resolve_policy_request_for_api(api, collection.build_request_from_args(args))
    assert plan["request_id"] == collection.request_id_for_request(normal)
    assert plan["artifacts"] == sorted({s.artifact for s in normal.expected_specs})
    assert plan["urgent_artifacts"] == sorted(normal.urgent_artifacts)
    assert not api.mock_calls


@pytest.mark.parametrize("case_type", ["bundle", "malformed_id", "changed_server", "changed_host", "changed_spec"])
def test_retry_preview_uses_read_only_pinned_bundle(run, monkeypatch, case_type):
    from vraptor.results import require_remote_mutation

    store, ctx, api = run
    inputs = {"client_id": CLIENT.client_id, "bundle": "ir-fast-live"}
    plan = actions.host_plan(ctx, store, inputs)
    inputs["selection_sha256"] = plan["selection_sha256"]
    actual = CLIENT
    if case_type == "changed_server":
        api.server_identity = "other"
    if case_type == "changed_host":
        actual = collection.ClientRecord(CLIENT.client_id, "other", "")
    if case_type == "changed_spec":
        inputs["flow_timeout_seconds"] = 123
    monkeypatch.setattr(collection, "get_client_by_id", lambda *_: actual)

    def inventory(*args):
        with pytest.raises(RuntimeError, match="forbids remote mutation"):
            require_remote_mutation("queue_single_artifact")
        assert not case_type.startswith("changed")
        return [collection.flow_from_row({"session_id": "private-text", "state": "ERROR",
                                          "RequestedArtifacts": plan["artifacts"]})] if case_type == "malformed_id" else []

    monkeypatch.setattr(collection, "get_all_flows", inventory)
    if case_type.startswith("changed"):
        with pytest.raises(actions.ActionError, match="changed"):
            host_action.check_baseline(ctx, store, inputs, plan)
    else:
        rows = host_action.check_baseline(ctx, store, inputs, plan)
        assert len(rows) == len(plan["artifacts"]) and "private-text" not in str(rows)
        assert ("unresolved" if case_type == "malformed_id" else "missing") in {kind for _, kind, _ in rows}
    assert not store.ledger.uses() and not api.mock_calls


def test_grant_cannot_widen_or_replace_approved_targets(run):
    store, ctx, api = run
    inputs = {"client_id": CLIENT.client_id, "artifacts": [URGENT], "env": ["Name=original"]}
    plan = actions.host_plan(ctx, store, inputs)
    with pytest.raises(RunStoreError, match="selection"):
        approve(store, {"grant_labels": [URGENT]})
    approve(store, plan)
    for change in ({"env": ["Name=other"]}, {"urgent_artifacts": [URGENT]}, {"flow_timeout_seconds": 120}):
        receipt = actions.execute(store, "host_analysis", {**inputs, **change}, key="test", ctx=ctx)
        assert receipt["status"] == "authorization_required"
        assert receipt["required_grant"]["artifacts"] != plan["grant_labels"]
        assert "Name=" not in json.dumps(receipt)
    with pytest.raises(actions.ActionError, match="changed"):
        actions.execute(store, "host_analysis", {**inputs, "selection_sha256": "0"*64}, key="pinned", ctx=ctx)
    outside = actions.execute(store, "host_analysis", {**inputs, "client_id": "C.2345"}, key="outside", ctx=ctx)
    assert outside["status"] == "out_of_scope" and not api.mock_calls and not store.ledger.uses()


@pytest.fixture
def workflow(run, monkeypatch):
    """Real host queue and server readback with synthetic API rows and a fake final analysis."""
    store, ctx, api = run
    flows = {key: collection.flow_from_row({"session_id": key, "state": "RUNNING",
                                           "RequestedArtifacts": [artifact], "RequestUrgent": artifact == URGENT})
             for key, artifact in (("F.old", NORMAL), ("F.new", URGENT))}
    api.query_file.return_value = [{"flow_id": "F.new"}]
    monkeypatch.setattr(collection, "get_all_flows", lambda *a: [flows["F.old"]])
    monkeypatch.setattr(collection, "get_flow", lambda api, client, flow: flows[flow])
    monkeypatch.setattr(collection, "get_saved_client", lambda *a, **kw: CLIENT)
    monkeypatch.setattr(collection, "get_flows_by_id", lambda *a, **kw: flows)
    options = {}

    async def analyze(argv, *, existing_only):
        assert not existing_only
        args = command.build_parser().parse_args(argv)
        request = collection.build_request_from_args(args)
        if options.get("drift"):
            request.expected_specs[0].env["Changed"] = "true"
        result = collection.ensure_collection(api, CASE, CLIENT.hostname, request, 60, False, client=CLIENT)
        if options.get("interrupted"):
            raise RuntimeError("lost analysis worker")
        print(json.dumps({"status": "partial", "request_id": result["request_id"], "client_id": CLIENT.client_id,
                          "review_complete": False, "next_check_in_seconds": 32, "pending_flow_ids": ["F.new"]}))
        return 2

    monkeypatch.setattr(command, "async_main", analyze)
    plan = actions.host_plan(ctx, store, INPUTS)
    approve(store, plan)
    inputs = {**INPUTS, "selection_sha256": plan["selection_sha256"]}

    def execute():
        return actions.execute(store, "host_analysis", inputs, key="first", ctx=ctx)

    return execute, options


def test_single_action_reuses_flows_charges_once_and_pins_partial_resume(run, workflow):
    store, _, api = run
    execute, _ = workflow
    receipt = execute()
    assert receipt["status"] == "completed"
    summary = receipt["result"]
    assert summary["exit_code"] == 2 and summary["review_complete"] is False
    assert summary["artifact_flows"] == {NORMAL: "F.old", URGENT: "F.new"}
    assert summary["submission_count"] == 1 and summary["submitted_artifacts"] == [URGENT]
    assert summary["next_check_in_seconds"] == 32 and len(summary["expected_flow_set"]) == 64
    assert execute()["replayed"] and api.query_file.call_count == 1 and store.ledger.use_count() == 1
    assert collection.submission_guard.get() is None and collection.submission_meter.get() is None
    assert collection.submission_recovery.get() is None


@pytest.mark.parametrize("changed", ["RUNNING", "ERROR", "UNKNOWN"])
def test_retry_rechecks_exact_flow_inventory_before_each_write(run, workflow, monkeypatch, changed):
    store, ctx, api = run
    execute, _ = workflow
    ctx.retry_flow_ids = ("F.old.H",)

    def flow(key, state):
        return collection.flow_from_row({"session_id": key, "state": state,
                                         "RequestedArtifacts": [URGENT], "RequestUrgent": True})

    inventory = iter([[flow("F.old.H", "ERROR")], [flow("F.changed.H", changed)]])
    monkeypatch.setattr(collection, "get_all_flows", lambda *a: next(inventory))
    with pytest.raises(actions.NotSubmitted) as failed:
        execute()
    assert failed.value.recovery["reason"] == "inventory_changed"
    assert failed.value.recovery["artifact"] == URGENT
    assert not api.query_file.called and store.ledger.use_count() == 0


@pytest.mark.parametrize("state,flow_id", [("UNKNOWN", "F.old.H"), ("ERROR", "bad-id private-text")])
def test_retry_never_replaces_unresolved_or_unparseable_flow(run, workflow, monkeypatch, state, flow_id):
    store, ctx, api = run
    execute, _ = workflow
    ctx.retry_flow_ids = ("F.old.H",)
    prior = collection.flow_from_row({"session_id": flow_id, "state": state, "RequestedArtifacts": [URGENT]})
    monkeypatch.setattr(collection, "get_all_flows", lambda *a: [prior])
    with pytest.raises(actions.NotSubmitted) as failed:
        execute()
    assert failed.value.recovery["reason"] == "unresolved_prior_flow"
    assert "private-text" not in json.dumps(failed.value.recovery)
    assert not api.query_file.called and store.ledger.use_count() == 0


@pytest.mark.parametrize("reason", ["drift", "paused", "server_identity", "org_id"])
def test_guard_stops_before_unapproved_submission(run, workflow, monkeypatch, reason):
    store, _, api = run
    execute, options = workflow
    if reason == "paused":
        monkeypatch.setattr(host_pool, "stop_reason", lambda: "time_limit")
    elif reason == "drift":
        options["drift"] = True
    else:
        setattr(api, reason, "different")
    with pytest.raises(actions.NotSubmitted):
        execute()
    assert api.query_file.call_count == store.ledger.use_count() == 0


@pytest.mark.parametrize("partial", [False, True])
def test_interruption_reconciles_against_exact_saved_flows_and_never_replays(run, workflow, partial):
    store, _, api = run
    execute, options = workflow
    options["interrupted"] = True
    with pytest.raises(actions.CommandFailed, match="interrupted"):
        execute()
    use = store.ledger.use("first")
    assert use["recovery_inputs"]["client_id"] == CLIENT.client_id and use["status"] == "reserved"
    if partial:
        path = collection.get_request_state_path(CASE, CLIENT.hostname, use["baseline"]["request_id"])
        state = json.loads(path.read_text())
        state["queue_progress"]["status"] = "failed"
        path.write_text(json.dumps(state))
        assert execute()["status"] == "reconcile_required"
    else:
        with store.writer():
            store.write_intent("first", {**store.read_intent("first"), "key": "other", "grant_id": "wrong"})
        receipt = execute()
        assert receipt["reconciled"] and receipt["result"]["status"] == "analysis_pending"
        assert receipt["result"]["review_complete"] is False
        assert receipt["grant_id"] == use["grant_id"] and store.read_intent("first")["key"] == "first"
        assert store.ledger.use("first")["status"] == "spent"
    assert api.query_file.call_count == 1


def test_revocation_during_preflight_prevents_submission(run, workflow, monkeypatch):
    store, _, api = run
    execute, _ = workflow
    grant_id, = store.grants()

    def revoke(api, labels):
        authority.revoke_grant(store, grant_id, actor="operator")
        return list(labels)

    monkeypatch.setattr(collection, "query_available_artifacts", revoke)
    with pytest.raises(actions.NotSubmitted, match="no longer authorised"):
        execute()
    assert api.query_file.call_count == 0


def test_saved_request_sizing_and_retry_are_read_only(run, monkeypatch):
    from vraptor.results import require_remote_mutation

    store, ctx, api = run
    inputs = {"client_id": CLIENT.client_id, "request_id": "my-request", "expected_flow_set": "a"*64,
              "time_after": "2026-06-01T12:00:00Z", "time_before": "2026-06-02T12:00:00Z", "time_fields": ["event"]}
    seen = []

    async def analyze(argv, *, existing_only):
        assert existing_only
        with pytest.raises(RuntimeError, match="forbids remote mutation"):
            require_remote_mutation("queue_single_artifact")
        args = command.build_parser().parse_args(argv)
        seen.append(args)
        extra = {}
        if args.plan_only:
            plan = command.analysis_paths(case_root=ctx.case_root, hostname=CLIENT.hostname,
                                          investigation_id=CASE, request_id=args.request_id)["plan_only"]
            plan.parent.mkdir(parents=True, exist_ok=True)
            plan.write_text(json.dumps({"request_id": args.request_id, "client_id": CLIENT.client_id,
                                        "investigation_id": CASE, "hostname": CLIENT.hostname, "total_rows": 34,
                                        "total_evidence_tokens": 987, "time_filter": {"coverage": "partial"},
                                        "sensitive": "must not leak"}))
            extra["analysis_plan_file"] = str(plan)
        print(json.dumps({"request_id": args.request_id, "status": "planned" if args.plan_only else "complete",
                          **extra,
                          "analysis_result": {"coverage": {"reviewed_rows": 34},
                                              "chunk_review": {"reused_chunk_count": 2},
                                              "assessment_review_counts": {"reused": 1}}}))
        return 2 if args.plan_only else 0

    monkeypatch.setattr(command, "async_main", analyze)
    plan = actions.execute(store, "analyze_request", {**inputs, "plan_only": True}, ctx=ctx, key="plan")
    assert plan["result"]["status"] == "planned" and seen[0].plan_only
    assert plan["result"]["total_rows"] == 34 and plan["result"]["total_evidence_tokens"] == 987
    assert plan["result"]["time_filter"]["coverage"] == "partial" and "sensitive" not in json.dumps(plan)
    resumed = actions.execute(store, "analyze_request", {**inputs, "plan_only": False, "retry_failed": True},
                              ctx=ctx, key="resume")
    assert seen[1].retry_failed and not seen[1].plan_only and seen[1].expected_flow_set == "a"*64
    assert all(item.time_after == inputs["time_after"] and item.time_field == ["event"] for item in seen)
    assert resumed["result"]["chunk_review"]["reused_chunk_count"] == 2
    assert resumed["result"]["assessment_review_counts"]["reused"] == 1
    assert not store.ledger.uses() and not api.mock_calls
    for invalid in ({"time_before": inputs["time_after"]}, {"plan_only": True, "retry_failed": True}):
        with pytest.raises(actions.ActionError):
            actions.execute(store, "analyze_request", {**inputs, **invalid}, ctx=ctx, key="invalid")
    assert len(seen) == 2


def test_default_followup_grant_is_exact_and_cannot_be_parameterised(run):
    store, ctx, api = run
    inputs = {"client_id": CLIENT.client_id, "artifacts": [URGENT]}
    labels = actions.standard_host_labels(CLIENT.client_id, URGENT)
    assert labels == actions.host_plan(ctx, store, inputs)["grant_labels"]
    assert labels != actions.standard_host_labels("C.5678", URGENT)
    approve(store, {"grant_labels": labels})
    for index, change in enumerate(({}, {"env": ["Parameter=value"]}, {"urgent_artifacts": [URGENT]})):
        preview = actions.execute(store, "host_analysis", {**inputs, **change}, ctx=ctx,
                                  key=f"preview{index}", dry_run=True)
        assert preview["status"] == ("dry_run" if not change else "authorization_required")
    assert not api.mock_calls and not store.ledger.uses()
