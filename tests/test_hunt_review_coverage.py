"""Publication, review and endpoint coverage have different denominators."""

import json
from unittest import mock

import pytest
import test_flow_analysis as fixture
from test_collection_analysis_runtime import TEST_LIMITS
from vraptor.analyze import coordinator, hunt_recovery
from vraptor.hunt import coverage, live, monitor


def test_none_publication_preserves_successful_processing_without_claiming_review(tmp_path):
    harness = fixture.FlowAnalysisTest()
    api = fixture.FakeFlowApi(
        [fixture.flow_row("C.1", "F.1"), fixture.flow_row("C.2", "F.2", state="ERROR")],
        {("C.1", "F.1"): [{"Value": "test"}], ("C.2", "F.2"): [{"Value": "partial"}]},
    )
    with (
        mock.patch.object(coordinator, "execute_streaming_chunks_async", side_effect=harness.accepted_streaming_chunks),
        mock.patch.object(coordinator, "create_agent_runner", side_effect=AssertionError("unexpected synthesis")),
    ):
        run = coordinator.analyze_hunt_flows(
            api, org_id="root", hunt_id="H.1", hunt_state="STOPPED",
            baseline_client_ids={"C.1", "C.2"}, reported_result_rows=2,
            question="Assess", hunt_root=tmp_path, selected_artifacts=["Artifact.Test"],
            limits=TEST_LIMITS, spec=harness.spec(), debug_validation=True, synthesis_mode="none",
        )
    path = tmp_path / "analysis" / coordinator.STATE_FILENAME
    state = json.loads(path.read_text())
    assert run["processing_status"] == state["runs"][-1]["status"] == "complete"
    assert run["synthesis_status"] == state["runs"][-1]["synthesis_status"] == "not_requested"
    assert state["synthesis"]["status"] == "not_requested"
    review = run["checkpoint_coverage"]
    assert review == hunt_recovery.status(state, path)["checkpoint_coverage"]
    assert review["final_review_status"] == "not_requested"
    assert review["target_execution"] == "incomplete"
    assert review["overall"] == "partial"
    for summary in (run["chat_summary"], (tmp_path / "analysis-hunt.md").read_text()):
        assert "Completion rate 1/2 endpoints" in summary
        assert "1 failed" in summary
        assert "Hunt-reported rows before analysis filtering: 2" in summary
        assert "Scoped review (model rows/groups): 2/2" in summary
        assert "Scoped chunks accepted: 1/1" in summary
        assert "Synthesis: `not_requested`" in summary
        assert "Caller review is not verified" in summary
    # No new source rows does not imply that final review was requested.
    with (
        mock.patch.object(monitor.operations, "query_single_hunt", return_value={"hunt_id": "H.1", "state": "STOPPED"}),
        mock.patch.object(monitor.flow_runtime, "enumerate_hunt_flows", return_value=api.inventory),
    ):
        snapshot, work = monitor.inspect_hunt(api, mock.Mock(), None, "H.1", None, tmp_path, None)
    assert work is None
    assert snapshot["review"]["status"] == "up_to_date"
    assert snapshot["review"]["verification"] == "unverified"
    assert snapshot["review"]["checkpoint_coverage"] == review


@pytest.mark.parametrize(
    ("mode", "result", "expected", "final"),
    [
        ("none", {"review_status": "complete"}, "not_requested", "not_requested"),
        ("full", {"review_status": "not_requested"}, "not_requested", "not_requested"),
        ("full", {"review_status": "complete", "result_role": "preliminary_candidates"}, "unverified", "unverified"),
        ("full", {"final_review": {"status": "failed"}}, "failed", "failed"),
        ("full", {}, "complete", "unknown"),
        ("full", {"final_review": {"status": "complete"}}, "complete", "unverified"),
        ("full", {"status": "complete", "final_review": {"status": "complete"}}, "complete", "complete"),
    ],
)
def test_saved_checkpoint_distinguishes_synthesis_from_verified_review(tmp_path, mode, result, expected, final):
    state = {
        "inventory": {"reported_result_rows": 250},
        "synthesis": {"status": "complete", "mode": mode},
        "checkpoint": {
            "result": result, "row_count": 40, "generation": 2,
            "accepted_result": {"coverage": {"reviewed_rows": 5, "planned_rows": 5}},
        },
    }
    status = hunt_recovery.status(state, tmp_path)
    review = status["checkpoint_coverage"]
    assert review["acquired_source_rows"] == 40
    assert review["reviewed_rows"] == 5
    assert review["accepted_chunks"] is None
    assert review["synthesis_status"] == expected
    assert review["final_review_status"] == final
    assert status["verification"] == ("verified" if final == "complete" else "unverified")
    report = coordinator.render_hunt_report(state, question="Assess")
    assert f"Synthesis: `{expected}`" in report
    assert "Acquired source rows in this checkpoint: 40" in report
    assert "Cumulative reviewed rows: 5" in report
    assert ("## Preliminary hunt analysis" in report) == (expected in {"not_requested", "unverified"})
    if final == "complete":
        state["checkpoint"]["result_sha256"] = "0" * 64
        assert hunt_recovery.status(state, tmp_path)["verification"] == "unverified"
        del state["checkpoint"]["result_sha256"]

    state.update(
        active_analysis={"status": "failed", "failure_stage": "cumulative_synthesis"},
        partial_candidates={"accepted_result": {"coverage": {"reviewed_rows": 20}}},
        synthesis_recovery={"payload": {"inventory": {"reported_result_rows": 350}}},
    )
    failed = hunt_recovery.status(state, tmp_path)
    assert failed["checkpoint_coverage"] == review
    assert failed["verification"] == "pending"
    assert failed["latest_collection"]["reported_rows"] == 350
    assert "prior checkpoint" in coordinator.render_hunt_report(state, question="Assess")


def test_failed_rows_are_counted_across_attempts_and_targets_only_once():
    attempts = [
        fixture.flow_row("C.1", "F.1", state="ERROR"),
        fixture.flow_row("C.1", "F.2"),
        fixture.flow_row("C.2", "F.3", state="ERROR"),
        fixture.flow_row("C.extra", "F.4", state="ERROR"),
    ]
    attempts[0]["Flow"]["total_collected_rows"] = 10
    attempts[1]["Flow"]["total_collected_rows"] = 0
    attempts[-1]["Flow"]["total_collected_rows"] = 0
    targets = {"C.1", "C.2"}
    execution = coverage.execution_for_flows(attempts, targets)
    assert execution["failed_flows_with_rows"] == 2
    assert execution["failed_flow_reported_rows"] == 11
    assert execution["terminal_count"] == 2
    assert execution["failed_count"] == execution["completed_count"] == 1
    assert "11 unfiltered rows" in coverage.summary_line(execution)
    row = {"strict_complete": True, "baseline_scope_available": True, "host_execution": execution}
    assert live.target_execution_coverage(row, hunt_state="STOPPED") == "incomplete"
    assert live.target_execution_coverage(row, hunt_state="RUNNING") == "provisional"
    saved = {
        "coverage": {"target_execution": "complete", "overall": "complete"},
        "inventory": {"hunt_state": "STOPPED", "host_execution": execution},
    }
    assert hunt_recovery.review_coverage(saved)["overall"] == "partial"
    execution["completion_scope_verified"] = False
    assert live.target_execution_coverage(row, hunt_state="STOPPED") == "unknown"
    attempts.append(fixture.flow_row("C.2", "F.5"))
    row["host_execution"] = coverage.execution_for_flows(attempts, targets)
    assert live.target_execution_coverage(row, hunt_state="STOPPED") == "complete"
    del row["host_execution"]
    assert live.target_execution_coverage(row, hunt_state="STOPPED") == "unknown"
    row.update(baseline_target_count=2, baseline_completed_client_count=1)
    assert live.target_execution_coverage(row, hunt_state="STOPPED") == "incomplete"
