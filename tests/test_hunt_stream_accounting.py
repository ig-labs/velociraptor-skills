"""An interrupted hunt must retain its failure and its last accepted generation."""

import asyncio
import json

import pytest

import test_flow_analysis as fixture
from vraptor.analyze import coordinator, hunt_offsets, summary


def _case(tmp_path):
    api = fixture.FakeFlowApi(
        [fixture.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "old"}]},
    )
    runner = fixture.FlowAnalysisTest()
    runner.run_analysis(api, tmp_path)
    path = tmp_path / "analysis" / coordinator.STATE_FILENAME
    before = json.loads(path.read_text())
    api.cutoff = "2026-08-13T11:00:00Z"
    api.inventory.append(fixture.flow_row("C.2", "F.2"))
    api.inventory[-1]["Flow"]["total_collected_rows"] = 6
    api.rows["C.2", "F.2"] = [{"Value": f"row {i} " + "alpha " * 550} for i in range(6)]
    return runner, api, path, before


def _unchanged(path, before):
    after = json.loads(path.read_text())
    assert after["checkpoint"] == before["checkpoint"]
    assert after["inventory"] == before["inventory"]
    assert after["active_analysis"]["status"] == "failed"
    assert after["runs"][-1]["synthesis_status"] == "not_run"
    return after, after["runs"][-1]


def test_failed_assessment_stops_before_native_totals(tmp_path):
    runner, api, path, before = _case(tmp_path)

    def fail_early(*, work_items, **_):
        work = iter(work_items)
        first = next(runner.accepted_streaming_chunks(work_items=[next(work)]))
        yield {**first, "reused": True, "stage_recovery": {"triage_reused": 1, "assessment_reused": 1}}
        yield {
            "chunk_id": next(work)["manifest"]["chunk_id"], "status": "failed", "attempts": 3,
            "stage_recovery": {"triage_reused": 1, "assessment_failed": 1},
            "attempt_failures": [{"status": "failed", "attempt": 3, "failure_type": "assessment_failed",
                                  "diagnostic_codes": ["invalid_source_reference"]}],
        }

    with pytest.raises(RuntimeError, match="1 chunk"):
        runner.run_analysis(api, tmp_path, update=True, streaming=fail_early)
    after, run = _unchanged(path, before)
    assert run["failure_stage"] == "chunk_analysis"
    assert "assessment_failed" in run["failure_reason"]
    assert run["source_exhausted"] is False and run["unread_row_count"] is None
    assert (run["acquired_row_count"], run["reviewed_row_count"]) == (6, 1)
    assert (run["acquired_unreviewed_row_count"], run["outstanding_chunk_count"]) == (5, 1)
    assert run["streaming_chunk_review"]["reused_chunk_count"] == 1
    assert run["streaming_chunk_review"]["stage_recovery"] == {
        "triage_reused": 2, "assessment_reused": 1, "assessment_failed": 1,
    }
    assert run["chunk_attempt_failures"][0]["failure_type"] == "assessment_failed"
    assert after["partial_candidates"]["accepted_result"]["coverage"]["reviewed_rows"] == 2
    ledger = json.loads((path.parent / coordinator.FAILED_CHUNKS_FILENAME).read_text())
    assert set(ledger["chunks"]) == set(run["failed_chunk_ids"])


@pytest.mark.parametrize("cause", [ConnectionError, asyncio.CancelledError])
def test_admitted_outcomes_survive_producer_exception(tmp_path, cause):
    runner, api, path, before = _case(tmp_path)

    async def transport_failure(*, work_items, outcome_callback=None, **_):
        result = next(runner.accepted_streaming_chunks(work_items=[next(iter(work_items))]))
        if outcome_callback:
            outcome_callback(result)
        raise cause("PRIVATE transport content")

    with pytest.raises(cause):
        runner.run_analysis(api, tmp_path, update=True, streaming=transport_failure)
    after, run = _unchanged(path, before)
    assert "PRIVATE" not in path.read_text()
    assert run["failure_stage"] == ("cancelled" if cause is asyncio.CancelledError else "acquisition_or_chunk_planning")
    assert run["source_exhausted"] is False and run["unread_row_count"] is None
    assert run["accepted_chunk_count"] == run["reviewed_row_count"] == 1
    partial = after["partial_candidates"]["accepted_result"]
    assert partial["findings"] and partial["coverage"]["result_review"] == "incomplete"
    assert run["stop_requested"] == (cause is asyncio.CancelledError)


def test_partial_success_without_source_exhaustion_cannot_publish(tmp_path):
    runner, api, path, before = _case(tmp_path)

    def stop_after_one(*, work_items, **_):
        yield from runner.accepted_streaming_chunks(work_items=[next(iter(work_items))])

    with pytest.raises(RuntimeError, match="source exhaustion"):
        runner.run_analysis(api, tmp_path, update=True, streaming=stop_after_one)
    _, run = _unchanged(path, before)
    assert run["source_exhausted"] is False and run["failure_stage"] == "acquisition_or_chunk_planning"


@pytest.mark.parametrize("fault", ["stopped_pool", "duplicate_outcome"])
def test_emitted_rows_alone_cannot_prove_completion(tmp_path, fault):
    runner, api, path, before = _case(tmp_path)

    def finish_all(*, work_items, status_callback, **_):
        results = list(runner.accepted_streaming_chunks(work_items=work_items))
        yield from results
        if fault == "stopped_pool":
            status_callback(coordinator.AnalysisPoolStatus(stop_requested=True, source_exhausted=False))
        else:
            yield results[-1]

    with pytest.raises(RuntimeError, match="source exhaustion|Duplicate"):
        runner.run_analysis(api, tmp_path, update=True, streaming=finish_all)
    _, run = _unchanged(path, before)
    assert run["reviewed_row_count"] == 6


def test_exhausted_short_read_retains_failure_and_prior_generation(tmp_path):
    runner, api, path, before = _case(tmp_path)
    api.inventory[-1]["Flow"]["total_collected_rows"] = 7
    with pytest.raises(RuntimeError, match="reports 7 rows"):
        runner.run_analysis(api, tmp_path, update=True)
    after, run = _unchanged(path, before)
    assert run["failure_stage"] == "row_accounting" and run["source_exhausted"]
    assert "reports 7 rows" in run["failure_reason"]
    assert run["reviewed_row_count"] == 6
    assert after["partial_candidates"]["accepted_result"]["findings"]


def test_source_totals_respect_single_source_query_scope():
    row = fixture.flow_row("C.1", "F.1", artifact="A")
    row["Flow"].update(
        artifacts_with_results=["A", "B"], total_collected_rows=7,
        query_stats=[{"query_id": 1, "names_with_response": ["A"], "result_rows": 2}],
    )
    positions = {"sources": {"a": {"client_id": "C.1", "flow_id": "F.1", "artifact": "A", "row_count": 1}}}
    with pytest.raises(RuntimeError, match="query 1.*reports 2 rows"):
        hunt_offsets.check_source_totals(positions, [row], selected={"A"}, bounded=False)
    # Multi-source query totals cannot be assigned to A. Nor can time-bounded rows be compared.
    hunt_offsets.check_source_totals(positions, [row], selected={"A"}, bounded=True)
    row["Flow"]["query_stats"][0].update(Artifact="A", names_with_response=["A", "B"])
    hunt_offsets.check_source_totals(positions, [row], selected={"A"}, bounded=False)


def test_stage_totals_keep_uncached_as_subset_of_new_acceptances():
    counts = summary.chunk_review_counts([
        {"status": "accepted", "checkpoint_skipped": True, "stage_recovery": {"assessment_new": 2}},
        {"status": "accepted", "stage_recovery": {"assessment_new": 1}},
    ])
    assert counts["newly_accepted_chunk_count"] == 2 and counts["uncached_chunk_count"] == 1
    assert counts["stage_recovery"]["assessment_new"] == 3


def test_identical_cutoff_attempts_pause_and_clear_after_explicit_recovery(tmp_path):
    from vraptor.analyze import hunt_replay

    runner, api, path, _ = _case(tmp_path)

    def stopped(*, work_items, **_):
        yield from runner.accepted_streaming_chunks(work_items=[next(iter(work_items))])

    with hunt_replay.automatic_analysis():
        for _ in range(2):
            with pytest.raises(RuntimeError, match="source exhaustion"):
                runner.run_analysis(api, tmp_path, update=True, streaming=stopped)
        state = json.loads(path.read_text())
        assert hunt_replay.estimate(state, path)["consecutive_failures"] == 2
        with pytest.raises(RuntimeError, match="without progress"):
            runner.run_analysis(api, tmp_path, update=True, streaming=stopped)
        assert json.loads(path.read_text()) == state
    runner.run_analysis(api, tmp_path, update=True)
    recovered = json.loads(path.read_text())
    assert "failure_stage" not in recovered["runs"][-1]
    assert "previous_failed_attempt" not in recovered
    assert not hunt_replay.hold_reason(recovered, method="update")


def test_latest_attempt_retains_chronology_with_intervening_method():
    attempts = coordinator._deduplicate_runs([
        {"run_id": "full", "status": "failed", "failure_stage": "acquisition"},
        {"run_id": "update", "status": "failed"},
        {"run_id": "full", "status": "complete"},
    ])
    assert [record["run_id"] for record in attempts] == ["update", "full"]
    assert attempts[-1]["observation_count"] == 2
    assert "failure_stage" not in attempts[-1]
