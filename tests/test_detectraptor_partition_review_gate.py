"""Exercise required P2 final reviews through native hunt checkpoint publication."""

import json

import pytest
import test_flow_analysis as fixture
from vraptor.analyze import coordinator, triage_mode


def failed_final_review(results):
    run = fixture.FlowAnalysisTest.fallback_synthesis(results=results)
    run["host_result"].update(
        findings=[], review_status="failed",
        final_review={"status": "failed", "candidate_count": len(results), "dispositions": []},
    )
    return run


@pytest.mark.parametrize("retry_succeeds", [True, False])
def test_failed_partition_review_retries_same_assessments(tmp_path, monkeypatch, retry_succeeds):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    artifact = coordinator.flow_analysis_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    harness = fixture.FlowAnalysisTest()
    api = fixture.FlakyDetectionApi(
        [fixture.flow_row("C.1", "F.1", artifact=artifact)],
        {("C.1", "F.1"): [
            {"Detection": {"Name": "Rule"}, "Message": f"{i}-" + "x" * 2500} for i in range(20)
        ]},
    )
    attempts = []

    def review(*, scope_id, results, **_):
        if scope_id != "H.1":
            assert len(results) > 1 and all(row["findings"] for row in results)
            attempts.append(json.dumps(results, sort_keys=True))
            if len(attempts) == 1 or not retry_succeeds:
                return failed_final_review(results)
        return harness.accepted_synthesis(results=results)

    if retry_succeeds:
        run = harness.run_analysis(api, tmp_path, artifact=artifact, synthesis=review)
        assert run["synthesis_status"] == "complete"
        assert run["analysis_result"]["findings"]
    else:
        with pytest.raises(RuntimeError, match="synthesis failed"):
            harness.run_analysis(api, tmp_path, artifact=artifact, synthesis=review)
        state = json.loads((tmp_path / "analysis" / coordinator.STATE_FILENAME).read_text())
        partition, = state["detectraptor_recovery"]["partitions"]
        assert partition["status"] == "failed"
        assert "result" not in partition and "initial_result" not in partition
        assert "result" not in state["checkpoint"]
        assert not state.get("inventory", {}).get("last_successful_check_at")
    assert len(attempts) == 2 and attempts[0] == attempts[1]
    assert api.attempts["direct:Rule"] == 1

    if not retry_succeeds:
        recovered = harness.run_analysis(api, tmp_path, artifact=artifact)
        assert recovered["synthesis_status"] == "complete"
        assert recovered["analysis_result"]["findings"]


@pytest.mark.parametrize("update", [False, True])
def test_failed_cumulative_review_preserves_generation_and_cursor(tmp_path, monkeypatch, update):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    harness = fixture.FlowAnalysisTest()
    rows = [{"Value": f"value-{i} " * 95} for i in range(20)]
    inventory = fixture.flow_row("C.1", "F.1")
    inventory["Flow"]["total_collected_rows"] = len(rows)
    api = fixture.FakeFlowApi([inventory], {("C.1", "F.1"): rows})
    path = tmp_path / "analysis" / coordinator.STATE_FILENAME
    if update:
        harness.run_analysis(api, tmp_path)
        previous = json.loads(path.read_text())
        previous_report = (tmp_path / "analysis-hunt.md").read_bytes()
        api.cutoff = "2026-08-13T11:00:00Z"
        api.inventory.append(fixture.flow_row("C.2", "F.2", active_time="2026-08-13T10:30:00Z"))
        api.rows["C.2", "F.2"] = [{"Value": "new row"}]

    input_counts = []

    def review(*, results, **_):
        input_counts.append(len(results))
        return failed_final_review(results)

    with pytest.raises(RuntimeError, match="synthesis failed closed"):
        harness.run_analysis(api, tmp_path, update=update, synthesis=review)
    assert len(input_counts) == 1 and input_counts[0] > 1
    state = json.loads(path.read_text())
    assert state["active_analysis"]["failure_stage"] == "cumulative_synthesis"
    assert state["partial_candidates"]["accepted_result"]["findings"]
    if update:
        assert state["checkpoint"] == previous["checkpoint"]
        assert state["inventory"] == previous["inventory"]
        assert (tmp_path / "analysis-hunt.md").read_bytes() == previous_report
    else:
        assert "result" not in state["checkpoint"]
        assert not state.get("inventory", {}).get("last_successful_check_at")


def test_partial_hunt_without_failed_mandatory_review_still_publishes(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    harness = fixture.FlowAnalysisTest()
    api = fixture.FakeFlowApi([fixture.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "one"}]})
    run = harness.run_analysis(api, tmp_path, synthesis=harness.fallback_synthesis)
    assert run["synthesis_status"] == "complete_with_failures"
    assert run["analysis_result"]["findings"]
    state = json.loads((tmp_path / "analysis" / coordinator.STATE_FILENAME).read_text())
    assert state["checkpoint"]["row_count"] == 1
    assert state["inventory"]["last_successful_check_at"] == api.cutoff


def test_completed_partition_with_failed_review_is_not_reused(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    harness = fixture.FlowAnalysisTest()
    artifact = coordinator.flow_analysis_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    inventory = [fixture.flow_row("C.1", "F.1", artifact=artifact)]
    rows = {("C.1", "F.1"): [
        {"Detection": {"Name": "Small"}, "Message": "one"},
        *({"Detection": {"Name": "Large"}, "Message": f"{i}-" + "x" * 2500} for i in range(20)),
    ]}

    def review(*, scope_id, results, **_):
        if scope_id == "H.1":
            return failed_final_review(results)
        return harness.accepted_synthesis(results=results)

    with pytest.raises(RuntimeError, match="synthesis failed closed"):
        harness.run_analysis(fixture.FlakyDetectionApi(inventory, rows), tmp_path, artifact=artifact, synthesis=review)

    # Reproduce a previously accepted empty partition with valid state and stage hashes.
    path = tmp_path / "analysis" / coordinator.STATE_FILENAME
    state = json.loads(path.read_text())
    partitions = {p["detection"]: p for p in state["detectraptor_recovery"]["partitions"]}
    assert all(p["status"] == "completed" for p in partitions.values())
    large = partitions["Large"]
    key = large["partition_synthesis_key"]
    assert key and large["result"]["findings"] and partitions["Small"]["result"]["findings"]
    large["result"].update(failed_final_review([large["result"]])["host_result"])
    coordinator.write_state(path, state)
    persisted = json.loads(path.read_text())["detectraptor_recovery"]["partitions"]
    old = next(p for p in persisted if p["detection"] == "Large")
    assert old["result_sha256"] == coordinator._sha256_json(old["result"])
    assert old["partition_synthesis_key"] == key

    assessed = []

    def record_chunks(*, work_items, **kwargs):
        for work in work_items:
            assessed.append(work["partition_scope"]["detection"])
            yield from harness.accepted_streaming_chunks(work_items=[work], **kwargs)

    retry = fixture.FlakyDetectionApi(inventory, rows)
    run = harness.run_analysis(retry, tmp_path, artifact=artifact, streaming=record_chunks)
    assert run["synthesis_status"] == "complete"
    assert retry.attempts["direct:Large"] == 1 and retry.attempts["direct:Small"] == 0
    assert len(assessed) > 1 and set(assessed) == {"Large"}
