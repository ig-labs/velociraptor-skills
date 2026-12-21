"""Split synthesis routing and cache invalidation against local saved inputs."""

import asyncio
import json
from dataclasses import replace

import pytest
import test_collection_analysis_runtime as runtime_fixture
import test_flow_analysis as flow_fixture
from test_routed_host_cache import host_runner
from test_synthesis_modes import make_checkpoint
from vraptor.analyze import checkpoints, coordinator, saved, synthesis, triage_mode


@pytest.mark.parametrize("routed", [False, True])
def test_live_host_synthesis_version_change_reuses_triage_and_assessments(tmp_path, monkeypatch, routed):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    monkeypatch.setattr(runtime_fixture, "TEST_LIMITS", replace(runtime_fixture.TEST_LIMITS, maximum_evidence_tokens_per_item=140))
    run, _ = host_runner(tmp_path, monkeypatch, 4)
    first = run(routed=routed)
    assert sum(count for (stage, _), count in first.items() if stage == "assessment") > 1
    assert run(routed=routed) == {}
    monkeypatch.setattr(synthesis, "SPLIT_PRIORITY_CONTRACT", "synthetic-next-revision")
    rerun = run(routed=routed)
    assert [stage for stage, _ in rerun] == ["artifact-synthesis", "host-synthesis"]
    assert run(routed=routed) == {}


@pytest.mark.parametrize("routed", [False, True])
def test_hunt_synthesis_version_changes_only_split_keys(monkeypatch, routed):
    fixture = flow_fixture.FlowAnalysisTest()
    execution = fixture.routed_spec() if routed else fixture.spec()
    args = {"limits": {}, "mode": "full"}
    legacy = synthesis.hunt_stage_key(execution, **args)
    split = synthesis.hunt_stage_key(execution, split=True, **args)
    assert split and split != legacy
    monkeypatch.setattr(synthesis, "SPLIT_PRIORITY_CONTRACT", "synthetic-next-revision")
    assert synthesis.hunt_stage_key(execution, **args) == legacy
    assert synthesis.hunt_stage_key(execution, split=True, **args) != split


@pytest.mark.parametrize("scope", ["host", "hunt", "partial-hunt"])
def test_saved_inputs_select_their_own_synthesis_contract(tmp_path, monkeypatch, scope):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    if scope == "host":
        path = make_checkpoint(tmp_path)
        checkpoint = json.loads(path.read_text())
        checkpoint["analysis_contract"] = triage_mode.P2
        checkpoint["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(checkpoint)
    else:
        accepted = synthesis.preliminary([runtime_fixture.artifact_result(0)], question="Assess", scope="hunt")
        generation = {"accepted_result": accepted, "accepted_fingerprint": synthesis.fingerprint(accepted)}
        path = tmp_path / "hunt-analysis-state.json"
        checkpoint = {"question": "Assess", "checkpoint": generation}
        current = {**generation, "analysis_contract": triage_mode.P2}
        checkpoint["checkpoint" if scope == "hunt" else "partial_candidates"] = current
    path.write_text(json.dumps(checkpoint))
    _, _, plan = saved.load_accepted(path)
    assert plan["analysis_contract"] == triage_mode.P2


def test_transient_hunt_passes_split_contract_to_scope_runtime(tmp_path, monkeypatch):
    captured = []
    async def capture(*, plan, **_kwargs):
        captured.append(plan.get("analysis_contract"))
        return {"status": "complete", "tasks": [], "host_result": {}}

    monkeypatch.setattr(coordinator.collection_analysis_runtime, "execute_host_synthesis_from_artifact_results_async", capture)
    for split in [False, True]:
        asyncio.run(coordinator._synthesize_transient_results(
            scope_id="H.1", results=[runtime_fixture.artifact_result(0)], question="Assess",
            spec=flow_fixture.FlowAnalysisTest().spec(), limits=runtime_fixture.TEST_LIMITS.as_dict(),
            workdir=tmp_path, runtime_dir=tmp_path, shared_execute=lambda *_: pytest.fail("unexpected inference"),
            split_assessment=split,
        ))
    assert captured == [None, triage_mode.P2]


def test_unversioned_split_detectraptor_recovery_replays_only_synthesized_partitions(tmp_path, monkeypatch):
    fixture = flow_fixture.FlowAnalysisTest()
    artifact = coordinator.flow_analysis_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    inventory = [flow_fixture.flow_row("C.1", "F.1", artifact=artifact)]
    rows = {("C.1", "F.1"): [
        {"Detection": {"Name": "Small"}, "Message": "one"},
        *({"Detection": {"Name": "Large"}, "Message": f"{i}-" + "x" * 2500} for i in range(20)),
    ]}
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)

    def accept_chunks(**kwargs):
        for outcome in fixture.accepted_streaming_chunks(**kwargs):
            outcome["result"]["format"] = "artifact-analysis-v2"
            yield outcome

    def preserve_partitions(*, scope_id, results, **_kwargs):
        if scope_id == "H.1":
            return fixture.fallback_synthesis(results=results)
        assert len(results) > 1
        run = fixture.accepted_synthesis(results=results)
        run["host_result"]["format"] = "hunt-analysis-v2"
        return run

    # The previous contract did not write a stage key for unrouted hunts.
    with monkeypatch.context() as previous:
        previous.setattr(synthesis, "hunt_stage_key", lambda *_args, **_kwargs: None)
        first = fixture.run_analysis(flow_fixture.FlakyDetectionApi(inventory, rows), tmp_path, artifact=artifact,
                                     streaming=accept_chunks, synthesis=preserve_partitions)
    assert first["synthesis_status"] == "complete_with_failures"
    state = json.loads((tmp_path / "analysis" / "hunt-analysis-state.json").read_text())
    partitions = state["detectraptor_recovery"]["partitions"]
    assert all("partition_synthesis_key" not in part for part in partitions)
    assert {p["detection"]: p["result"]["format"] for p in partitions} == {
        "Small": "artifact-analysis-v2", "Large": "hunt-analysis-v2",
    }
    retry = flow_fixture.FlakyDetectionApi(inventory, rows)
    second = fixture.run_analysis(retry, tmp_path, artifact=artifact)
    assert second["synthesis_status"] == "complete"
    assert retry.attempts["direct:Large"] == 1
    assert retry.attempts["direct:Small"] == 0
