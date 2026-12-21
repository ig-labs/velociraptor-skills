"""Split synthesis traces deliberate changes back to assessed evidence."""

from copy import deepcopy

import pytest

from vraptor.analyze import host, triage_mode


R1, R2, R3 = "S0001-R1", "S0001-R2", "S0001-R3"
RATIONALE = "The two cited observations show immediate containment is warranted."


def source(identifier, priority, *refs):
    return {
        "id": identifier, "domains": ["Execution"],
        "rows": [{"ref": ref, "fields": {"observed": ref}} for ref in refs],
        "report_priority": priority, "priority_rationale": f"Assessed {priority} for {identifier}.",
    }


def synthesize(sources, refs, level=None, contract=triage_mode.P2, candidates=None):
    lines = ["ANSWER", "Reviewed.", "FINDINGS", "FINDING\tM1\thigh\tExecution\tObserved activity."]
    if level is not None:
        lines.append(f"PRIORITY\tM1\t{level}\t{RATIONALE}")
    lines.extend(f"EVIDENCE\tM1\t{ref}" for ref in refs)
    lines.extend(["RELEVANT_CONTEXT", "None.", "LIMITATIONS", "None.", "FOLLOW_UP", "None.", "END"])
    worker = {"artifact": "Test.Record", "chunk_index": 0, "chunk_count": 1, "row_count": 3,
              "findings": sources}
    kwargs = {} if contract is None else {"analysis_contract": contract}
    return host.validate_analysis_story(
        "\n".join(lines), task="Synthesis", question="What happened?",
        expected_chunks=[worker], accepted_chunks={"chunk": worker},
        priority_candidates_by_finding=candidates, **kwargs,
    )["findings"][0]


def test_missing_priority_inherits_strongest_cited_assessment_and_its_rationale():
    result = synthesize([source("A", "low", R1), source("B", "high", R3),
                         source("C", "critical", R2)], [R1, R3])
    assert result["report_priority"] == "high"
    assert result["priority_rationale"] == "Assessed high for B."
    assert "priority_overrides" not in result


def test_merging_mixed_priorities_at_existing_strongest_level_is_not_a_change():
    result = synthesize([source("A", "low", R1), source("B", "high", R2)], [R1, R2], "high")
    assert result["priority_rationale"] == RATIONALE
    assert "priority_overrides" not in result


@pytest.mark.parametrize("level", ["critical", "medium"])
def test_genuine_change_tracks_assessed_sources_and_all_cited_evidence(level):
    result = synthesize([source("A", "low", R1), source("B", "high", R2)], [R2, R1], level)
    assert result["priority_overrides"] == [{
        "from": "high", "to": level, "from_refs": [R2], "refs": [R1, R2], "rationale": RATIONALE,
    }]


def test_row_shared_by_conflicting_source_assessments_requires_candidate_mapping():
    sources = [source("A", "low", R1, R2), source("B", "high", R1)]
    assert "priority_overrides" not in synthesize(sources, [R1], "medium")
    assert synthesize(sources, [R1])["report_priority"] == "unranked"
    assert "priority_overrides" not in synthesize(sources, [R1, R2], "high")
    mapped = synthesize(sources, [R1], "medium", candidates={"M1": {"A"}})
    assert mapped["priority_overrides"][0]["from"] == "low"
    merged = synthesize(sources, [R1], candidates={"M1": {"A", "B"}})
    assert merged["report_priority"] == "high"


def test_previous_linked_changes_survive_once_and_remain_independent_of_source():
    prior = {"from": "medium", "to": "high", "from_refs": [R1], "refs": [R1, R2],
             "rationale": "Two independent observations warrant prompt action."}
    unrelated = {**prior, "refs": [R3]}
    assessed = source("A", "high", R1, R2, R3)
    assessed["priority_overrides"] = [prior, unrelated]
    original = deepcopy(assessed)
    inherited = synthesize([assessed], [R1, R2])
    assert inherited["priority_overrides"] == [prior]
    changed = synthesize([assessed], [R1, R2], "critical")
    assert changed["priority_overrides"][0] == prior
    assert changed["priority_overrides"][1]["from"] == "high"
    inherited["priority_overrides"][0]["refs"].clear()
    assert assessed == original


@pytest.mark.parametrize("contract", [None, triage_mode.LEGACY])
def test_legacy_does_not_inherit_rank_or_record_overrides(contract):
    sources = [source("A", "high", R1)]
    assert synthesize(sources, [R1], contract=contract)["report_priority"] == "unranked"
    assert "priority_overrides" not in synthesize(sources, [R1], "medium", contract=contract)


def test_context_or_unrelated_reference_cannot_supply_an_assessment():
    with pytest.raises(host.WorkerResultError, match="unavailable_source"):
        synthesize([source("A", "high", R1)], [R3], "medium")
    result = synthesize([source("A", "unranked", R1)], [R1], "medium")
    assert result["report_priority"] == "medium"
    assert "priority_overrides" not in result
