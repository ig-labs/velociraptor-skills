from copy import deepcopy

import pytest

from vraptor.analyze import assessment_join, coordinator, synthesis, triage_assessment


def chunk(start):
    row = {"ref": f"S0001-R{start}", "source": {"flagged_item_id": str(start) * 64}}
    return {
        "artifact": "Example.Artifact", "status": "complete", "question": "Any leads?",
        "assessment_contract": triage_assessment.ASSESSMENT_CONTRACT,
        "coverage": {"planned_chunks": 1, "accepted_chunks": 1, "planned_rows": 4, "reviewed_rows": 4},
        "findings": [{"id": "P1-F1", "summary": "lead", "evidence": [row], "report_priority": "medium"}],
        "relevant_context": [{**row, "finding_id": "P1-F1", "summary": "identity"}],
        "assessment_dismissals": [{"ref": f"S0001-R{start + 1}", "reason": "expected"}],
        "uplift_candidates": [{"ref": f"S0001-R{start + 2}", "summary": "candidate", "scope": "site"}],
        "limitations": ["no hashes"], "bounded_follow_up": [f"check {start}"],
    }


@pytest.fixture
def partial():
    original = chunk(1)
    accepted = coordinator._compact_synthesis_result(synthesis.preliminary(
        [original], question=original["question"], scope="hunt",
        failures=["2 chunk(s) were not accepted; coverage is incomplete."],
    ))
    accepted.update(coordinator._hunt_assessment_decisions([original]))
    accepted["coverage"].update(planned_chunks=3, planned_rows=12, acquired_source_rows=12,
                                target_execution="not_assessed", source_hunt_state="RUNNING", result_review="incomplete")
    return accepted


def test_join_is_an_independent_preliminary_input_with_original_ids(partial):
    repairs = [chunk(5), chunk(9)]
    repairs[0]["findings"].clear()
    repairs[0]["relevant_context"].clear()
    repairs[0]["limitations"].append("missing source")
    before = deepcopy((partial, repairs))
    joined = assessment_join.join(partial, repairs)
    assert (partial, repairs) == before
    assert joined["groups"][0] == partial["groups"][0]
    assert joined["findings"][0] == partial["findings"][0]
    assert [item["id"] for item in joined["findings"]] == ["A0001:F1", "A0003:F1"]
    assert [item["finding_id"] for item in joined["relevant_context"]] == ["A0001:F1", "A0003:F1"]
    assert joined["findings"][1]["evidence"][0]["source"]["flagged_item_id"] == "9" * 64
    assert joined["finding_count"] == 2
    assert joined["coverage"] == {**partial["coverage"], "reviewed_rows": 12, "accepted_chunks": 3,
                                  "result_review": "complete"}
    assert joined["status"] == "complete" and joined["review_status"] == "not_requested"
    assert joined["result_role"] == "preliminary_candidates"
    assert joined["limitations"] == ["no hashes", "missing source"]
    assert joined["bounded_follow_up"] == ["check 1", "check 5", "check 9"]
    assert [item["ref"] for item in joined["assessment_dismissals"]] == ["S0001-R2", "S0001-R6", "S0001-R10"]
    assert [item["ref"] for item in joined["uplift_candidates"]] == ["S0001-R3", "S0001-R7", "S0001-R11"]


def test_two_findings_can_cite_one_decision(partial):
    repair = chunk(5)
    repair["findings"].append({**repair["findings"][0], "id": "P1-F2", "summary": "second lead"})
    repair["relevant_context"][0]["finding_id"] = "P1-F2"
    joined = assessment_join.join(partial, [repair, chunk(9)])
    assert joined["finding_count"] == 4
    assert joined["relevant_context"][1]["finding_id"] == "A0002:F2"
    assert len(assessment_join.decision_refs(joined)) == 9


@pytest.mark.parametrize("mutate", [
    lambda repairs: repairs.pop(),
    lambda repairs: repairs[0].update(status="failed"),
    lambda repairs: repairs[0].update(artifact="other"),
    lambda repairs: repairs[0].update(assessment_contract="old"),
    lambda repairs: repairs[0].update(question="other"),
    lambda repairs: repairs[0]["coverage"].update(reviewed_rows=3),
    lambda repairs: repairs[0]["coverage"].update(reviewed_rows=5, planned_rows=5),
    lambda repairs: repairs[0]["relevant_context"][0].update(ref="S0001-R8"),
    lambda repairs: repairs[0]["uplift_candidates"][0].update(ref="S0001-R2"),
    lambda repairs: repairs[0]["assessment_dismissals"][0].update(ref="S0001-R5"),
    lambda repairs: repairs[1]["assessment_dismissals"][0].update(ref="S0001-R5"),
])
def test_incomplete_mismatched_or_overlapping_repairs_fail_closed(partial, mutate):
    repairs = [chunk(5), chunk(9)]
    mutate(repairs)
    with pytest.raises(ValueError):
        assessment_join.join(partial, repairs)
