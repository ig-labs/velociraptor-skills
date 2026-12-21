"""Replay frozen DetectRaptor direct and exact-stack hunts at the provider boundary."""
import csv
import io
import json
import re
from pathlib import Path

import pytest

from p2_matrix_support import record_case
from test_flow_analysis import FakeFlowApi, flow_row
from test_tiered_routing_parity import model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import coordinator, flow, flow_runtime
from vraptor.analyze.limits import resolve_analysis_limits


ARTIFACT = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
CLIENT = "C.matrix"
FLOW = "F.matrix"
HUNT = "H.matrix"
SIGNAL = "Unapproved staging followed by execution in the synthetic fixture."
DECOY = "Synthetic unsigned maintenance job with a validated change."
ROUTINE = "Fixture-approved recurring inventory collection."


def event(rule, message):
    return {
        "Detection": {"Name": rule}, "EventTime": "2026-08-13T09:20:00Z",
        "Message": message, "Evidence": message, "EventData": {"ScriptBlockText": message},
    }


def finding_lines(finding_id, ref, priority):
    return [
        f"FINDING\t{finding_id}\thigh\tExecution\tSynthetic staged execution.",
        f"PRIORITY\t{finding_id}\t{priority}\tUnexpected execution warrants prompt review.",
        f"EVIDENCE\t{finding_id}\t{ref}",
    ]


@pytest.mark.parametrize(("arm", "model_profile"), [("baseline", False), ("candidate", True)], indirect=["model_profile"], ids=["baseline", "candidate"])
@pytest.mark.parametrize("path", ["direct", "exact_stack"])
def test_detectraptor_hunt_recall(arm, path, model_profile, tmp_path, monkeypatch):
    _, execution, _, _ = model_profile
    rule = "T1197 Synthetic BITS job" if path == "direct" else "Synthetic PowerShell long script"
    if path == "direct":
        rows = [event(rule, ROUTINE), event(rule, SIGNAL), event(rule, DECOY), event("Synthetic quiet rule", ROUTINE)]
        seed_row, priority = 2, "critical"
    else:
        # The census orders by group population. Seed, decoy and routine groups
        # have 1, 2 and 1,100 events so the planted group's ordinal is fixed.
        rows = [event(rule, ROUTINE)] * 1_100 + [event(rule, DECOY)] * 2 + [event(rule, SIGNAL)]
        seed_row, priority = 1, "high"
    partition_id = flow.sha256_identity("detectraptor-evtx-detection-partition", {"detection": rule})
    anchor = {
        "client_id": "", "flow_id": HUNT,
        "artifact": ARTIFACT, "source": f"hunt_results:detection:{partition_id}", "row": seed_row,
    }

    if arm == "candidate":
        monkeypatch.delenv("AI_SKILLS_ANALYSIS_CONTRACT", raising=False)
    else:
        monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
    calls = []
    selected = {}

    async def respond(adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        prompt = request.prompt
        if stage in {"chunk", "triage"}:
            # Read coordinator-assigned native refs from the visible CSV.
            table = prompt.split("--- CSV EVIDENCE START ---\n", 1)[1].split("\n--- CSV EVIDENCE END ---", 1)[0]
            for row in csv.DictReader(io.StringIO(table)):
                for marker in (SIGNAL, DECOY):
                    if any(marker in str(value) for value in row.values()):
                        selected[marker] = row["_SourceRef"]
            if SIGNAL in table:
                if stage == "triage":
                    assert ("BITS triage:" if path == "direct" else "PowerShell triage:") in prompt
                    assert all(token not in prompt for token in ("UPLIFT", "POTENTIAL_GOLDEN", "PRIORITY<TAB>", "FINDING<TAB>"))
                    lines = [
                        f"SUSPICIOUS\t{selected[SIGNAL]}\tUnapproved staging observed.",
                        f"SUSPICIOUS\t{selected[DECOY]}\tUnusual maintenance execution.",
                    ]
                else:
                    lines = ["RESULT\tfindings", *finding_lines("F1", selected[SIGNAL], priority)]
            else:
                lines = [] if stage == "triage" else ["RESULT\tno_reportable_findings"]
        elif stage == "assessment":
            assert all(marker in prompt and ref in prompt for marker, ref in selected.items())
            assert ROUTINE not in prompt
            lines = ["RESULT\tfindings", *finding_lines("F1", selected[SIGNAL], priority),
                     f"DISMISS\t{selected[DECOY]}\tApproved maintenance change."]
        else:
            assert stage == "hunt-synthesis"
            assert f"\t{selected[SIGNAL]}" in prompt
            lines = ["ANSWER", "Synthetic staged execution observed.", "FINDINGS",
                     *finding_lines("M1", selected[SIGNAL], priority), "RELEVANT_CONTEXT", "None.",
                     "LIMITATIONS", "None.", "FOLLOW_UP", "None."]
            if arm == "candidate":
                rows = json.loads(prompt.split("Exact selected evidence/context: ", 1)[1].splitlines()[0])
                row, = [item for item in rows if item["ref"] == selected[SIGNAL]]
                assert row["source"]["native_scope_fields"]["EventTime"] == "2026-08-13T09:20:00Z"
                lines.extend(["DISPOSITIONS", f"DISPOSITION\t{row['candidate']}\tsupported_finding\tM1\t"
                              f"{row['ref']}\tThe cited event records the staged execution."])
        output = "\n".join([*lines, "END"])
        calls.append((stage, adapter.configuration.model, output))
        return ProviderResponse(output=output)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    inventory = flow_row(CLIENT, FLOW, artifact=ARTIFACT)
    inventory["Flow"]["total_collected_rows"] = len(rows)
    api = FakeFlowApi([inventory], {(CLIENT, FLOW): rows})
    native = coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id=HUNT, hunt_state="FINISHED", reported_result_rows=len(rows),
        target_execution_coverage="complete", selected_artifacts=[ARTIFACT], question="Assess execution",
        hunt_root=tmp_path / arm / HUNT, spec=execution, limits=resolve_analysis_limits({}, execution=execution),
    )
    partition, = [part for part in native["detectraptor_stack"]["partitions"] if part["detection"] == rule]
    assert partition["mode"] == path
    assert native["accounted_row_count"] == len(rows)
    assert native["synthesis_status"] == "complete", native
    state_path = Path(native["analysis_state_file"])
    state = json.loads(state_path.read_text())
    finding, = state["checkpoint"]["result"]["findings"]
    assert finding["report_priority"] == priority
    assert selected[SIGNAL].endswith(f"-R{seed_row}")
    assert finding["evidence"][0]["ref"] == selected[SIGNAL]
    alias = selected[SIGNAL].split("-", 1)[0]
    source, = [item for item in state["source_aliases"].values() if item["alias"] == alias]
    assert all(source[key] == anchor[key] for key in ("artifact", "client_id", "flow_id", "source"))
    assert source["hunt_id"] == HUNT
    if path == "exact_stack":
        selected_payloads = [item["env"]["SelectedStackEvidenceJson"] for item in api.result_queries
                             if "SelectedStackEvidenceJson" in item["env"]]
        assert [json.loads(value) for value in selected_payloads] == [[SIGNAL]]
    if arm == "candidate":
        triage_outputs = [output for stage, model, output in calls if stage == "triage" and model == "fixture-model"]
        assert len(triage_outputs) == (2 if path == "direct" else 1)
        if path == "direct":
            assert "END" in triage_outputs
        assert all(line == "END" or re.fullmatch(r"SUSPICIOUS\tS\d+-R\d+\t[^\t]+", line)
                   for output in triage_outputs for line in output.splitlines())
        assert [(stage, model) for stage, model, _ in calls if stage == "assessment"] == [("assessment", "fixture-assess")]
    record_case(tmp_path, capability="detectraptor-hunt", arm=arm, result=state_path, source_rows=rows,
                labels=[{"id": "staged-execution", "priority": priority, "evidence": [anchor]}],
                case_id=f"detectraptor-hunt-{path}", hunt_id=HUNT)
