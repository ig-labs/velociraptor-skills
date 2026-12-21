"""Publication decisions for an assessed fact with an unverified ATT&CK attribution."""

import hashlib

import pytest

from test_collection_analysis_runtime import artifact_result, successful
from test_host_final_review import autoruns, review_output, run_review
from test_tiered_host_workload import run as run_workload, workload
from vraptor.analyze import synthesis, triage_mode


def assessed_file():
    result = artifact_result(0, artifact="Windows.NTFS.MFT")
    result["findings"] = [{
        "id": "F1", "confidence": "high", "domains": ["Discovery"],
        "summary": "Inventory tool performed host discovery.",
        "report_priority": "high", "priority_rationale": "Check scope of possible discovery.",
        "evidence": [{"ref": "S0001-R1", "fields": {"Path": r"C:\Staging\inventory.exe"},
                      "source": {"flow_id": "F.synthetic", "source_row_number": 1}}],
    }]
    return result


def file_review(disposition, *, tactic="-", rationale="The MFT establishes the inventory tool's presence."):
    supported = disposition == "supported_finding"
    summary = "The inventory tool was present in the staging directory."
    return "\n".join([
        "ANSWER", summary if supported else "File provenance remains unresolved.", "FINDINGS",
        *([f"FINDING\tM1\thigh\t{tactic}\t{summary}", "EVIDENCE\tM1\tS0001-R1"] if supported else ["None."]),
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Execution and intent remain unobserved.",
        "FOLLOW_UP", "Check process records for the exact path.", "DISPOSITIONS",
        f"DISPOSITION\tA0001:F1\t{disposition}\t{'M1' if supported else '-'}\tS0001-R1\t{rationale}", "END",
    ])


def test_split_can_publish_an_observed_fact_without_the_assessed_tactic():
    item = assessed_file()
    report = run_review([item], file_review("supported_finding"), plan={"analysis_contract": triage_mode.P2})
    assert report["status"] == "complete"
    finding, = report["host_result"]["findings"]
    assert finding["domains"] == []
    assert finding["confidence"] == "high"
    assert finding["report_priority"] == "high"
    assert finding["evidence"][0]["source"] == item["findings"][0]["evidence"][0]["source"]
    assert report["host_result"]["final_review"]["dispositions"][0]["refs"] == ["S0001-R1"]


@pytest.mark.parametrize(("contract", "tactic"), [
    (triage_mode.LEGACY, "-"), (triage_mode.LEGACY, ""), (triage_mode.P2, ""),
    (triage_mode.P2, "-,Discovery"), (triage_mode.P2, "Persistence"),
])
def test_absent_or_unassessed_tactics_fail_review(contract, tactic):
    report = run_review([assessed_file()], file_review("supported_finding", tactic=tactic),
                        plan={"analysis_contract": contract})
    assert report["host_result"]["final_review"]["status"] == "failed"


def test_dismissed_interpretation_cannot_supply_a_tactic_on_a_shared_row():
    result = assessed_file()
    observation = result["findings"][0]
    interpretation = dict(observation, id="F2", domains=["Discovery"])
    observation["domains"] = []
    result["findings"].append(interpretation)
    output = file_review("supported_finding", tactic="Discovery").removesuffix("END")
    output += "DISPOSITION\tA0001:F2\tomit\t-\tS0001-R1\tThe record describes presence only.\nEND"
    report = run_review([result], output, plan={"analysis_contract": triage_mode.P2})
    assert report["host_result"]["final_review"]["status"] == "failed"


@pytest.mark.parametrize("disposition", ["investigative_lead", "relevant_context", "omit"])
def test_split_demotion_records_original_assessment_and_reviewer_decision(disposition):
    item = assessed_file()
    reason = "The file record shows presence only. Its name also fits an inventory utility."
    report = run_review([item], file_review(disposition, rationale=reason), plan={"analysis_contract": triage_mode.P2})
    assert report["status"] == "complete"
    assert report["host_result"]["findings"] == []
    decision, = report["host_result"]["final_review"]["dispositions"]
    original, = item["findings"]
    assert decision["assessed_candidate"] == {
        key: original[key] for key in ("summary", "confidence", "report_priority", "priority_rationale")
    }
    assert (decision["disposition"], decision["refs"], decision["rationale"]) == (disposition, ["S0001-R1"], reason)


@pytest.mark.parametrize("contract", [None, triage_mode.LEGACY])
def test_legacy_final_review_prompt_and_cache_identity_remain_byte_identical(contract):
    # Frozen against ea32a65 using these synthetic artifact results.
    plan = {"task_mode": "incident_response"}
    if contract:
        plan["analysis_contract"] = contract
    calls = []
    items = [autoruns()]
    run = run_review(items, review_output(), plan=plan, calls=calls)
    call, = calls
    assert hashlib.sha256(call.prompt.encode()).hexdigest() == (
        "08f176b1a0f46117879fa12d2b9b13cfbb460de5bce2c31a291a4629f7ed45ef"
    )
    key = synthesis.cache_key(results=items, question="Does this persistence affect incident containment?",
                              plan=plan, execution={})
    assert key == "9457e709af6e3c458063327ccc967d9816b239e0d4dee9ef8d2ad613863635b8"
    assert all("assessed_candidate" not in row for row in run["host_result"]["final_review"]["dispositions"])


def test_single_input_split_hunt_preserves_assessment_without_a_model_call():
    item = assessed_file()
    calls = []
    result = run_review([item], "", calls=calls, plan={"analysis_contract": triage_mode.P2, "scope_type": "hunt"})
    assert calls == []
    assert result["status"] == "complete"
    assert result["host_result"]["findings"] == item["findings"]


@pytest.mark.parametrize("forced_single_input", [True, False], ids=["forced-single", "multiple-inputs"])
@pytest.mark.parametrize("with_decision", [True, False], ids=["accounted", "missing-decision"])
def test_split_hunt_requires_a_decision_for_a_dropped_candidate(forced_single_input, with_decision):
    items = [assessed_file()]
    if not forced_single_input:
        items.append(artifact_result(1))
    output = file_review("omit", rationale="Only the inventory tool's presence is established.")
    if not with_decision:
        output = output.partition("\nDISPOSITIONS")[0] + "\nEND"
    plan = {"scope_type": "hunt", "force_hunt_synthesis": forced_single_input, "analysis_contract": triage_mode.P2}
    result = run_review(items, output, plan=plan)
    if not with_decision:
        assert result["status"] == "complete_with_failures"
        assert result["host_result"]["final_review"]["status"] == "failed"
        return
    assert result["status"] == "complete"
    decision, = result["host_result"]["final_review"]["dispositions"]
    assert (decision["candidate_id"], decision["disposition"], decision["refs"]) == ("A0001:F1", "omit", ["S0001-R1"])
    assert decision["assessed_candidate"]["report_priority"] == "high"


@pytest.mark.parametrize("with_decisions", [True, False], ids=["accounted", "missing-decisions"])
def test_split_artifact_synthesis_retains_or_accounts_for_each_chunk_candidate(tmp_path, monkeypatch, with_decisions):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    inputs = workload(2, evidence_tokens=65)
    assert len(inputs["plan"]["chunks"]) == 2
    inputs["plan"].update(scope_type="hunt", synthesis_mode="full")
    inputs["chunk_csv"][1] = inputs["chunk_csv"][1].replace("SYNTHETIC_ROW_VALUE_1", "inventory --list")
    reason = "The inventory command is routine, but the row does not identify the requesting account."

    def execute(task):
        stage = task.metadata["stage"]
        if stage in {"triage", "assessment"}:
            ref = f"S0001-R{task.metadata['chunk']['task_chunk_index'] + 1}"
            if stage == "triage":
                output = f"SUSPICIOUS\t{ref}\tCheck source command.\nEND"
            else:
                output = (f"RESULT\tfindings\nFINDING\tF1\thigh\tExecution\tObserved source command.\n"
                          f"PRIORITY\tF1\tmedium\tConfirm command authorization.\nEVIDENCE\tF1\t{ref}\nEND")
        else:
            assert stage == "artifact-synthesis"
            output = ("ANSWER\nOne command warrants review.\nFINDINGS\nFINDING\tM1\thigh\tExecution\tObserved command.\n"
                      "EVIDENCE\tM1\tS0001-R1\nRELEVANT_CONTEXT\nNone.\nLIMITATIONS\nNone.\nFOLLOW_UP\nNone.\n")
            if with_decisions:
                output += ("DISPOSITIONS\nDISPOSITION\tC0001:F1\tsupported_finding\tM1\tS0001-R1\tSource command observed.\n"
                           f"DISPOSITION\tC0002:F1\tinvestigative_lead\t-\tS0001-R2\t{reason}\n")
            output += "END"
        return successful(task, output)

    result = run_workload(inputs, tmp_path, execute)
    artifact, = result["artifact_results"]
    if not with_decisions:
        assert artifact["status"] == "complete_with_failures"
        assert {row["ref"] for f in artifact["findings"] for row in f["evidence"]} == {"S0001-R1", "S0001-R2"}
        return
    assert artifact["status"] == "complete"
    published, = artifact["findings"]
    assert (published["evidence"][0]["ref"], published["report_priority"]) == ("S0001-R1", "medium")
    supported, lead = artifact["assessment_review"]["dispositions"]
    assert (supported["candidate_id"], supported["disposition"], supported["refs"]) == (
        "C0001:F1", "supported_finding", ["S0001-R1"],
    )
    assert (lead["candidate_id"], lead["disposition"], lead["refs"], lead["rationale"]) == (
        "C0002:F1", "investigative_lead", ["S0001-R2"], reason,
    )
    assert lead["assessed_candidate"]["report_priority"] == "medium"


def two_source_review(evidence):
    output = review_output().replace("EVIDENCE\tM1\tS0001-R5", evidence)
    return output.replace(
        "A0001:F4\tinvestigative_lead\t-\tS0001-R4",
        "A0001:F4\tsupported_finding\tM1\tS0001-R4",
    )


def test_split_grouped_evidence_resolves_each_accepted_source_and_candidate():
    records = ["EVIDENCE\tM1\tS0001-R4", "EVIDENCE\tM1\tS0001-R5"]
    plan = {"analysis_contract": triage_mode.P2}
    canonical = run_review([autoruns()], two_source_review("\n".join(records)), plan=plan)
    grouped = run_review([autoruns()], two_source_review("EVIDENCE\tM1\tS0001-R4\tS0001-R5"), plan=plan)
    assert canonical["status"] == grouped["status"] == "complete"
    assert canonical["host_result"] == grouped["host_result"]
    finding, = grouped["host_result"]["findings"]
    assert [(row["ref"], row["source"]["source_row_number"]) for row in finding["evidence"]] == [
        ("S0001-R4", 4), ("S0001-R5", 5),
    ]
    assert {
        (item["candidate_id"], item["finding_id"], tuple(item["refs"]))
        for item in grouped["host_result"]["final_review"]["dispositions"]
        if item["disposition"] == "supported_finding"
    } == {("A0001:F4", "M1", ("S0001-R4",)), ("A0001:F5", "M1", ("S0001-R5",))}


@pytest.mark.parametrize(("contract", "refs", "tactic"), [
    (triage_mode.LEGACY, "S0001-R4\tS0001-R5", "Persistence"),
    (triage_mode.P2, "S0001-R4\tS0001-R5\tS0001-R5", "Persistence"),
    (triage_mode.P2, "S0001-R4\tS0001-R5\tS0001-R99", "Persistence"),
    (triage_mode.P2, "S0001-R4\tS0001-R5\tS0001-R1", "Persistence"),
    (triage_mode.P2, "S0001-R4,S0001-R5", "Persistence"),
    (triage_mode.P2, "S0001-R4\tS0001-R5", "Discovery"),
], ids=["legacy", "duplicate", "unavailable", "other-candidate", "comma", "unassessed-tactic"])
def test_grouped_evidence_preserves_contract_and_attribution_checks(contract, refs, tactic):
    output = two_source_review(f"EVIDENCE\tM1\t{refs}").replace("\thigh\tPersistence\t", f"\thigh\t{tactic}\t")
    review = run_review([autoruns()], output, plan={"analysis_contract": contract})
    assert review["host_result"]["final_review"]["status"] == "failed"
    assert review["host_result"]["findings"] == []
