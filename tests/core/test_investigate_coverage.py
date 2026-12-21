"""Goal evidence gates use native offline host publications and the action ledger."""
import asyncio
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.agent.runtime import AgentResult
from vraptor.analyze import checkpoints, command, flow_runtime
from vraptor.collect import layout
from vraptor.collect.monitor_handoff import flow_set_fingerprint
from vraptor.investigate import actions, authority
from vraptor.investigate.coverage import check_review, pin_review
from vraptor.investigate.store import RunStore


@pytest.fixture
def host(tmp_path, monkeypatch, request):
    identity = {"client_id": "C.abc", "hostname": "host01"}
    origin = {"org_id": "root", "server_identity": "test-server"}
    store = RunStore.create(tmp_path, "case", goal="Review execution", actor="operator",
                            skill_version="test", scope={**origin, "clients": [identity]})
    targets = {"Artifact.Exec": 1, "Artifact.Empty": 0}
    flows = [{"artifact": name, "artifact_name": name, "flow_id": f"F.{i}", "flow_state": "FINISHED",
              "total_rows": count, "available_result_components": [f"{name}/Events"] if count else [],
              "matching_flow_found": True, "is_finished": True} for i, (name, count) in enumerate(targets.items())]
    payload = {**identity, "request_id": "req", "investigation_id": "case", "target_collection_type": "triage",
               "artifact_preflight": origin, "requested_artifacts": list(targets), "effective_arguments_valid": True,
               "all_artifacts_expected_complete": True, "artifact_flows": flows}
    state_path = layout.request_state_path(tmp_path, "case", identity["hostname"], "req")
    state_path.parent.mkdir(parents=True)
    state_path.write_text(json.dumps({**payload, "artifact_flows": {r["artifact"]: r for r in flows}}))
    spec = ResolvedAgentExecution(ResolvedAgentRoute("openai", "fixture", "responses"))

    def execute(task, **kwargs):
        output = "END" if task.metadata["stage"] == "triage" else (
            "ANSWER\nNo findings.\nFINDINGS\nNone.\nRELEVANT_CONTEXT\nNone.\nLIMITATIONS\nNone."
            "\nFOLLOW_UP\nNone.\nDISPOSITIONS\nNone.\nEND"
        )
        return AgentResult(task_id=task.task_id, status="succeeded", output=output, output_file="",
                           events_file="", manifest_file="", elapsed_seconds=0.01)

    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(command, "resolve_agent_execution", lambda: spec)
    monkeypatch.setattr(command, "create_agent_runner", lambda *_a, **_kw: SimpleNamespace(run=execute, close=lambda: None))
    monkeypatch.setattr(command, "start_collection", lambda *_a, **_kw: (
        identity["hostname"], payload, "resumed_saved_request", None))
    time_filter = {"default_roles": ["event"], "roles": {
        "event": {"semantics": "event occurrence", "expressions": ["EventTime"]}}}
    policy = command.artifact_policy.build_artifact_policy(profiles={
        name: {"enabled": True, "review": {"analysis_fields": ["Command"], "time_filter": time_filter}}
        for name in targets})
    row = {"Command": "synthetic row", "EventTime": "2026-01-02T00:00:00Z"}

    def segments(*args, native_envelope, **kwargs):
        data = ({"_AnalysisNativeRow": row, "_AnalysisReviewRow": row, "_AnalysisSourceRowNumber": 42}
                if native_envelope else row)
        yield SimpleNamespace(rows=[data])

    monkeypatch.setattr(flow_runtime, "iter_flow_segments", segments)
    api = SimpleNamespace(**origin, query=None)
    args = command.build_parser().parse_args([
        "--id", "case", "--client", "C.abc", "--request-id", "req", "--question", "Review execution",
        "--synthesis", "full", "--no-autoruns-golden", *getattr(request, "param", [])])

    def analyze(question, key):
        args.question = question
        report = asyncio.run(command.run_analysis_async(api, args, policy=policy,
                                                        limits=command.analysis_limits.resolve_analysis_limits({})))
        assert report["status"] == "complete"
        binding = {"key": key, "action": "analyze_request", "input_sha256": sha256(question.encode()).hexdigest()}
        store.ledger.start(**binding)
        return {**binding, "status": "completed",
                "result": actions._host_analysis_summary({"payload": report, "exit_code": 0})}

    receipt = analyze("Review execution", "host")
    return SimpleNamespace(store=store, receipt=receipt, checkpoint=Path(receipt["result"]["request_checkpoint_file"]),
                           state=state_path, analyze=analyze)


def test_review_pins_sources_not_mutable_host_summary(host):
    Path(host.receipt["result"]["host_report_file"]).write_text("Next host request")
    result = check_review(host.store, host.receipt)
    assert result["verified"], result
    assert result["coverage"]["reviewed_rows"] == 1
    assert "C.abc/req/F.1/Artifact.Empty" in result["refs"]
    assert any(ref.startswith("C.abc/req/F.0/Artifact.Exec/S") for ref in result["refs"])
    assert "synthetic row" not in json.dumps(result)


@pytest.mark.parametrize("host", [["--time-after", "2026-01-01T00:00:00Z", "--time-field", "event"]], indirect=True)
def test_review_retains_verified_time_scope(host):
    bounds = {"time_after": "2026-01-01T00:00:00Z", "time_fields": ["event"]}
    with host.store.writer():
        host.store.update_run(workflow={"bounds": bounds})
    result = check_review(host.store, host.receipt)
    assert result["verified"], result
    assert result["time_filter"]["time_after"] == "2026-01-01T00:00:00Z"
    assert result["time_filter"]["requested_time_fields"] == ["event"]
    for override in ({"time_after": "2026-01-02T00:00:00Z"}, {"time_fields": ["execution"]}):
        with host.store.writer():
            host.store.update_run(workflow={"bounds": {**bounds, **override}})
        assert "goal_time_scope_mismatch" in check_review(host.store, host.receipt)["reasons"]


def test_unbounded_review_cannot_satisfy_a_bounded_goal(host):
    with host.store.writer():
        host.store.update_run(workflow={"bounds": {"time_before": "2026-01-02T00:00:00Z"}})
    assert not check_review(host.store, host.receipt)["verified"]


@pytest.mark.parametrize("change", [
    {"exit_code": 2}, {"status": "partial"}, {"pending_flow_ids": ["F.0"]},
    {"review_complete": False}, {"failed_stages": ["artifact"]}, {"ai_review_status": "skipped"},
    {"client_id": "C.beef"}, {"hostname": "other"}, {"request_checkpoint_file": "other"},
    {"request_checkpoint_sha256": "0" * 64},
])
def test_outer_completion_cannot_clear_unverified_review(host, change):
    host.receipt["result"].update(change)
    assert not check_review(host.store, host.receipt)["verified"]


@pytest.mark.parametrize("change", [
    {"artifact_preflight": {"org_id": "other", "server_identity": "test-server"}},
    {"artifact_preflight": {"org_id": "root", "server_identity": "different-server"}},
    {"artifact_flows": {"Artifact.Exec": {"flow_id": "F.replacement"}, "Artifact.Empty": {"flow_id": "F.1"}}},
    {"requested_artifacts": ["Artifact.Exec", "Artifact.Empty", "Artifact.Missing"]},
    {"effective_arguments_valid": False}, {"collection_resolution": {"missing_core": ["required"]}},
])
def test_current_collection_must_still_match_review(host, change):
    host.state.write_text(json.dumps({**json.loads(host.state.read_text()), **change}))
    assert not check_review(host.store, host.receipt)["verified"]


@pytest.mark.parametrize("change", [
    lambda cp: cp["result"]["coverage"].update(reviewed_rows=0),
    lambda cp: cp["result"]["coverage"].update(accepted_chunks=0),
    lambda cp: cp["result"]["chunk_review"].update(waived_chunk_count=1),
    lambda cp: cp["result"]["final_review"].update(status="failed"),
    lambda cp: cp["source_observation"].update(all_artifacts_expected_complete=False),
    lambda cp: cp["artifact_summaries"].pop(),
    lambda cp: cp["artifact_summaries"][1]["plan_summary"]["artifacts"][0]["components"][0].update(state="failed"),
    lambda cp: cp["artifact_summaries"][1]["plan_summary"]["artifacts"][0]["components"][0].update(source_alias="S9999"),
    lambda cp: cp["artifact_summaries"][1]["plan_summary"]["artifacts"][0].update(row_count=0),
    lambda cp: cp["artifact_summaries"][0].update(velociraptor_state="ERROR"),
    lambda cp: cp["time_filter"].update(coverage="unsupported"),
    lambda cp: cp["time_filter"].update(coverage="complete", time_after="2026-01-01T00:00:00Z"),
])
def test_valid_hashes_alone_cannot_establish_complete_coverage(host, change):
    cp = json.loads(host.checkpoint.read_text())
    change(cp)
    cp["result"]["time_filter"] = cp["time_filter"]
    cp["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(cp)
    host.checkpoint.write_text(json.dumps(cp))
    host.receipt["result"].update(coverage=cp["result"]["coverage"], time_filter=cp["time_filter"],
                                  request_checkpoint_sha256=sha256(host.checkpoint.read_bytes()).hexdigest())
    review = check_review(host.store, host.receipt)
    assert not review["verified"] and not review["refs"] and review["reasons"]


def test_ledger_and_artifact_reports_are_part_of_the_verification(host):
    assert not check_review(host.store, {**host.receipt, "key": "other"})["verified"]
    assert not check_review(host.store, {**host.receipt, "input_sha256": "f" * 64})["verified"]
    assert not check_review(host.store, {**host.receipt, "action": "render_report"})["verified"]
    report = Path(json.loads(host.checkpoint.read_text())["artifact_summaries"][0]["report_file"])
    report.write_text("edited")
    assert not check_review(host.store, host.receipt)["verified"]


def test_host_analysis_binds_granted_selection_and_confirmed_flows(host):
    result = host.receipt["result"]
    plan = {"client_id": "C.abc", "request_id": "req", "selection_sha256": "1" * 64}
    flows = {"Artifact.Exec": "F.0", "Artifact.Empty": "F.1"}
    result.update(**plan, artifact_flows=flows, flow_ids=["F.0", "F.1"], expected_flow_set=flow_set_fingerprint(flows))
    grant = authority.add_grant(host.store, tier="bounded_remote", actions=["host_analysis"],
                                granted_by="operator", client_ids=["C.abc"], max_uses=1,
                                artifacts=[*flows, "selection:" + plan["selection_sha256"]])
    binding = {"key": "baseline", "action": "host_analysis", "input_sha256": "a" * 64}
    host.store.ledger.start(**binding)
    host.store.ledger.reserve(**binding, grant_id=grant["grant_id"], baseline=plan)
    receipt = {**binding, "result": result, "grant_id": grant["grant_id"], "status": "completed"}
    assert not check_review(host.store, receipt)["verified"]
    host.store.ledger.settle("baseline", "spent")
    assert check_review(host.store, receipt)["verified"]
    for change in ({"selection_sha256": "2" * 64}, {"expected_flow_set": "3" * 64}, {"flow_ids": ["F.1"]}):
        assert not check_review(host.store, {**receipt, "result": {**result, **change}})["verified"]


def test_second_host_question_preserves_pinned_first_review_only_for_same_flows(host):
    digest = pin_review(host.store, host.receipt)
    assert digest == host.receipt["result"]["request_checkpoint_sha256"]
    path = host.checkpoint.with_name(f"request-analysis.{digest}.json")
    assert path.stat().st_mode & 0o777 == 0o600
    assert pin_review(host.store, host.receipt) == digest
    second = host.analyze("Did the task run on startup?", "startup")
    assert check_review(host.store, second)["verified"]
    assert not check_review(host.store, host.receipt)["verified"]
    assert not check_review(host.store, second, pinned=digest)["verified"]
    baseline = check_review(host.store, host.receipt, pinned=digest)
    assert baseline["verified"] and baseline["question"] == "Review execution"
    state = json.loads(host.state.read_text())
    state["artifact_flows"]["Artifact.Exec"]["flow_id"] = "F.replacement"
    host.state.write_text(json.dumps(state))
    assert not check_review(host.store, host.receipt, pinned=digest)["verified"]


def test_pinned_copy_tampering_is_not_repaired_or_hidden_by_an_active_record(host):
    digest = pin_review(host.store, host.receipt)
    path = host.checkpoint.with_name(f"request-analysis.{digest}.json")
    path.write_text("{}")
    assert pin_review(host.store, host.receipt) is None
    assert not check_review(host.store, host.receipt, pinned=digest)["verified"]
    assert path.read_text() == "{}"
