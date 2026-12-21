"""Exercise the P2 priority handoff from assessment through publication."""

import hashlib

import pytest

from test_collection_analysis_runtime import successful
from test_tiered_host_workload import run, workload
from vraptor.analyze import report_priority, runtime, triage_mode


def test_legacy_synthesis_prompt_stays_byte_identical():
    inputs = dict(task="host-analysis", question="Assess urgency.", accepted_chunks={}, failures={})
    legacy = runtime.render_synthesis_prompt(**inputs)
    # Frozen from the pre-split synthesis renderer.
    assert hashlib.sha256(legacy.encode()).hexdigest() == (
        "bdbd0c74f996900b79d58ac14d78fa615166c6e2b229cb040134e39203c39090"
    )
    assert runtime.render_synthesis_prompt(**inputs, analysis_contract=triage_mode.LEGACY) == legacy


@pytest.mark.parametrize("scope", ["host", "hunt"])
def test_assessed_priority_survives_artifact_and_scope_synthesis(tmp_path, monkeypatch, scope):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    inputs = workload(2, evidence_tokens=65)
    assert len(inputs["plan"]["chunks"]) == 2
    inputs["chunk_csv"][0] = inputs["chunk_csv"][0].replace(
        "SYNTHETIC_ROW_VALUE_0", "Local audit history cleared after sensor copy verified",
    )
    inputs["plan"].update(synthesis_mode="full", scope_type=scope, force_hunt_synthesis=True)
    ref = "S0001-R1"
    rationale = "The successful sensor copy preserves the evidence needed for review."
    stages = []

    def execute(task):
        stage = task.metadata["stage"]
        stages.append(stage)
        if stage == "triage":
            lines = ([f"SUSPICIOUS\t{ref}\tCheck log retention."]
                     if task.metadata["chunk"]["task_chunk_index"] == 0 else [])
        elif stage == "assessment":
            lines = ["RESULT\tfindings", "FINDING\tF1\thigh\tExecution\tAudit history cleared.",
                     "PRIORITY\tF1\thigh\tLocal history loss requires prompt review.", f"EVIDENCE\tF1\t{ref}"]
        else:
            assert report_priority.ASSESSMENT_PRIORITY_GUIDANCE in task.prompt
            assert "why the previous level no longer fits" in task.prompt
            lines = ["ANSWER", "Audit history was cleared.", "FINDINGS",
                     "FINDING\tM1\thigh\tExecution\tAudit history cleared."]
            if stage == "artifact-synthesis":
                lines.append(f"PRIORITY\tM1\tmedium\t{rationale}")
            lines.extend([f"EVIDENCE\tM1\t{ref}", "RELEVANT_CONTEXT", "None.",
                          "LIMITATIONS", "None.", "FOLLOW_UP", "None."])
            candidate = "C0001:F1" if stage == "artifact-synthesis" else "A0001:M1"
            lines.extend(["DISPOSITIONS",
                          f"DISPOSITION\t{candidate}\tsupported_finding\tM1\t{ref}\tHost history cleared."])
        return successful(task, "\n".join([*lines, "END"]))

    result = run(inputs, tmp_path, execute)
    assert result["status"] == "complete", result["tasks"]
    assert sorted(stages) == sorted(["triage", "triage", "assessment", "artifact-synthesis", f"{scope}-synthesis"])
    artifact_finding, = result["artifact_results"][0]["findings"]
    final_finding, = result["host_result"]["findings"]
    assert final_finding["report_priority"] == artifact_finding["report_priority"] == "medium"
    assert final_finding["priority_overrides"] == artifact_finding["priority_overrides"]
    change, = final_finding["priority_overrides"]
    assert (change["from"], change["to"], change["refs"], change["rationale"]) == ("high", "medium", [ref], rationale)
