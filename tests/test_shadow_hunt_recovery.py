"""Shadow capture accounts for previously reviewed hunt input without reacquiring it."""

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from test_flow_analysis import FakeFlowApi, FakeTransportError, FlakyDetectionApi, flow_row
from test_p2_hunt_runtime import SIGNAL, install_model, routed
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.analyze import coordinator, flow_runtime
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import build_artifact_policy


def run_hunt(api, artifact, hunt_root, execution, *, update=False):
    return coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id=hunt_root.name, hunt_state="RUNNING",
        reported_result_rows=sum(len(rows) for rows in api.rows.values()),
        target_execution_coverage="complete", selected_artifacts=[artifact],
        question="Review the supplied records.", hunt_root=hunt_root, spec=execution,
        limits=resolve_analysis_limits({}, execution=execution),
        policy_snapshot=build_artifact_policy(profiles={}), synthesis_mode="none", update=update,
    )


def start_capture(monkeypatch, path):
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(path))
    return path


def captured_records(path):
    return [json.loads(file.read_bytes()) for file in (path / "batches").glob("*.json")]


def assert_unavailable(record, artifact, hunt_id, reason):
    assert record["status"] == "unavailable"
    assert record["artifact"] == artifact and record["rows"] == []
    assert record.get("response") is None
    assert record["source"]["unavailable_reason"] == reason
    assert record["source"]["hunt_id"] == hunt_id
    assert record["source"]["org_id"] == "root"


@routed
def test_evtx_resume_marks_previously_completed_partition(model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.delenv("AI_SKILLS_SHADOW_CAPTURE_DIR", raising=False)
    monkeypatch.setattr(coordinator, "_detectraptor_transport_retry_wait", AsyncMock())
    artifact = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    root = tmp_path / "H.resume"
    inventory = flow_row("C.1", "F.1", artifact=artifact)
    inventory["Flow"]["total_collected_rows"] = 2
    rows = [{"Detection": {"Name": name}, "Message": SIGNAL} for name in ("complete", "interrupted")]
    api = FlakyDetectionApi([inventory], {("C.1", "F.1"): rows},
                            failures={"direct:interrupted": ["before"] * 4})
    calls, _ = install_model(monkeypatch, "finding")
    with pytest.raises(FakeTransportError):
        run_hunt(api, artifact, root, execution)
    state = json.loads((root / "analysis" / "hunt-analysis-state.json").read_text())
    completed, = (p for p in state["detectraptor_recovery"]["partitions"] if p["status"] == "completed")
    evidence, = completed["result"]["findings"][0]["evidence"]
    calls.clear()
    capture_dir = start_capture(monkeypatch, tmp_path / "capture")
    result = run_hunt(api, artifact, root, execution)
    marker, = (r for r in captured_records(capture_dir) if r["status"] == "unavailable")
    assert_unavailable(marker, artifact, root.name, "completed_partition_reused")
    assert marker["source"]["partition_id"] == completed["partition_id"]
    assert api.attempts["direct:complete"] == 1 and api.attempts["direct:interrupted"] > 1
    assert [stage for stage, _, _ in calls] == ["triage", "assessment"]
    final = json.loads(Path(result["analysis_state_file"]).read_text())["checkpoint"]["result"]
    refs = {row["ref"] for finding in final["findings"] for row in finding["evidence"]}
    assert len(refs) == 2 and evidence["ref"] in refs


@routed
def test_evtx_resume_marks_reused_initial_accepted_result(model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.delenv("AI_SKILLS_SHADOW_CAPTURE_DIR", raising=False)
    artifact = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    root = tmp_path / "H.initial"
    inventory = flow_row("C.1", "F.1", artifact=artifact)
    rows = [{"Detection": {"Name": "rule"}, "Message": SIGNAL}]
    api = FlakyDetectionApi([inventory], {("C.1", "F.1"): rows})
    calls, _ = install_model(monkeypatch, "finding")
    write_state = coordinator.write_state

    def interrupt_after_initial_result(path, state):
        write_state(path, state)
        partitions = state.get("detectraptor_recovery", {}).get("partitions", [])
        if any(p["stage"] == "initial_accepted" and p["status"] == "running" for p in partitions):
            raise OSError("fixture interrupted after the persisted initial result")

    with monkeypatch.context() as interrupted:
        interrupted.setattr(coordinator, "write_state", interrupt_after_initial_result)
        with pytest.raises(OSError, match="fixture interrupted"):
            run_hunt(api, artifact, root, execution)
    calls.clear()
    capture_dir = start_capture(monkeypatch, tmp_path / "capture")
    result = run_hunt(api, artifact, root, execution)
    marker, = captured_records(capture_dir)
    assert_unavailable(marker, artifact, root.name, "initial_partition_review_reused")
    assert marker["source"]["model_unit_count"] == 1
    assert api.attempts["direct:rule"] == 1 and not calls
    assert result["accounted_row_count"] == 1
    state = json.loads(Path(result["analysis_state_file"]).read_text())
    assert len(state["checkpoint"]["result"]["findings"]) == 1


@routed
def test_unchanged_update_marks_existing_nonempty_prefix(model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.delenv("AI_SKILLS_SHADOW_CAPTURE_DIR", raising=False)
    artifact = "Artifact.Test"
    root = tmp_path / "H.incremental"
    inventory = flow_row("C.1", "F.1", artifact=artifact)
    api = FakeFlowApi([inventory], {("C.1", "F.1"): [{"Message": SIGNAL}]})
    calls, _ = install_model(monkeypatch, "finding")
    first = run_hunt(api, artifact, root, execution)
    state_path = Path(first["analysis_state_file"])
    original = json.loads(state_path.read_text())
    calls.clear()
    query_count = len(api.result_queries)
    api.cutoff = "2026-08-13T11:00:00Z"
    capture_dir = start_capture(monkeypatch, tmp_path / "capture")
    updated = run_hunt(api, artifact, root, execution, update=True)
    marker, = captured_records(capture_dir)
    assert_unavailable(marker, artifact, root.name, "checkpoint_prefix_reused")
    assert marker["source"]["checkpoint_generation"] == original["checkpoint"]["generation"]
    assert not calls and len(api.result_queries) == query_count
    assert updated["accounted_row_count"] == 0
    current = json.loads(state_path.read_text())
    assert current["inventory"]["source_positions"] == original["inventory"]["source_positions"]
    assert current["checkpoint"]["row_count"] == original["checkpoint"]["row_count"] == 1
    assert current["checkpoint"]["accepted_fingerprint"] == original["checkpoint"]["accepted_fingerprint"]
