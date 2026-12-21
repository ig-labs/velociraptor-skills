"""Bind native hunt assessment decisions to saved items before synthesis."""

import pytest

from test_p2_hunt_runtime import install_model, run_hunt
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.analyze import flagged_items


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("partition", ["generic", "direct", "exact_stack"])
def test_fresh_hunt_assessment_binds_exact_item_and_execution(
    model_profile, monkeypatch, tmp_path, partition,
):
    from vraptor.analyze import escalation_source

    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    calls, refs = install_model(monkeypatch, "finding")
    receipts = []

    def record(directory, item_ids, spec, task, result):
        ref, = task.metadata["assessment_refs"]
        item = flagged_items.load_item(directory, item_ids[ref])
        finding, = result["findings"]
        assert item["ref"] == ref == finding["rows"][0]["ref"]
        assert item["scope"]["hunt_id"] == "H.1"
        assert "flagged_item_id" not in item["scope"]
        assert finding["confidence"] == "high" and finding["report_priority"] == "critical"
        receipts.append((item["item_id"], spec.model, task.task_id))

    monkeypatch.setattr(escalation_source, "record_assessment", record)
    result = run_hunt(tmp_path, execution, partition)
    receipt, = receipts
    assert receipt[1] == "fixture-assess" and receipt[2].endswith("-assessment-1")
    assert [stage for stage, _, _ in calls] == ["triage", "assessment"]
    assert len(refs) == 1 and result["analysis_result"]["finding_count"] == 1
