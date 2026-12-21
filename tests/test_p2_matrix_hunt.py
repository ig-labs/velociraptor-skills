"""Compare published generic hunt findings against independent synthetic row labels."""

import csv
import io
import json
from pathlib import Path

import pytest

from p2_matrix_support import record_case
from test_flow_analysis import FakeFlowApi, flow_row
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import coordinator
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import build_artifact_policy


EVENTS = ["Scheduled synthetic maintenance", "Synthetic privileged account takeover",
          "Expected synthetic deployment", "Synthetic bulk destructive change"]
SEEDS = {EVENTS[1]: ("takeover", "high", 2), EVENTS[3]: ("destructive", "critical", 4)}


def findings(refs):
    lines = ["RESULT\tfindings"]
    for event, (name, priority, _row) in SEEDS.items():
        lines += [f"FINDING\t{name}\tmedium\tImpact\t{event}.",
                  f"PRIORITY\t{name}\t{priority}\tIncident impact in the synthetic exercise.",
                  f"EVIDENCE\t{name}\t{refs[event]}"]
    return lines


@pytest.mark.parametrize(("arm", "model_profile"), [("baseline", False), ("candidate", True)],
                         indirect=["model_profile"], ids=["baseline", "candidate"])
def test_generic_hunt_publication(tmp_path, model_profile, monkeypatch, arm):
    _, execution, _, _ = model_profile
    if arm == "candidate":
        monkeypatch.delenv("AI_SKILLS_ANALYSIS_CONTRACT", raising=False)
    else:
        monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
    calls = []

    async def respond(adapter, request, **kwargs):
        stage = request.metadata["stage"]
        calls.append((stage, adapter.configuration.model))
        if stage in {"chunk", "triage"}:
            data = request.prompt.split("--- CSV EVIDENCE START ---\n", 1)[1].split("\n--- CSV EVIDENCE END ---")[0]
            refs = {row["Message"]: row["_SourceRef"] for row in csv.DictReader(io.StringIO(data))}
            assert set(refs) == set(EVENTS)
            if stage == "triage":
                records = [f"SUSPICIOUS\t{refs[event]}\tReview the synthetic change." for event in EVENTS[1:]]
            else:
                records = findings(refs)
        elif stage == "assessment":
            packets = [json.loads(row) for row in request.prompt.split("Flagged evidence (one JSON object per row):\n")[1].splitlines()]
            refs = {row["fields"]["Message"]: row["ref"] for row in packets}
            assert set(refs) == set(EVENTS[1:])
            records = findings(refs) + [f"DISMISS\t{refs[EVENTS[2]]}\tApproved synthetic deployment."]
        else:
            raise AssertionError(stage)
        return ProviderResponse(output="\n".join([*records, "END"]))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    artifact = "Example.Synthetic.Events"
    inventory = flow_row("C.example", "F.example", artifact=artifact)
    rows = [{"Message": value} for value in EVENTS]
    inventory["Flow"]["total_collected_rows"] = len(rows)
    api = FakeFlowApi([inventory], {("C.example", "F.example"): rows})
    question = "Identify material synthetic incident activity."
    hunt_id = "H.example"
    result = coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id=hunt_id, hunt_state="STOPPED", reported_result_rows=len(rows),
        selected_artifacts=[artifact], target_execution_coverage="complete", question=question,
        hunt_root=tmp_path / hunt_id, synthesis_mode="none", spec=execution,
        limits=resolve_analysis_limits({}, execution=execution), policy_snapshot=build_artifact_policy(profiles={}),
    )
    assert calls == ([("chunk", "fixture-model")] if arm == "baseline"
                     else [("triage", "fixture-model"), ("assessment", "fixture-assess")])
    path = Path(result["analysis_state_file"])
    state = json.loads(path.read_text())
    assert state["coverage"]["result_review"] == "complete"
    saved_findings = state["checkpoint"]["result"]["findings"]
    assert {f["summary"]: (f["report_priority"], [r["ref"] for r in f["evidence"]]) for f in saved_findings} == {
        f"{event}.": (priority, [f"S0001-R{row}"]) for event, (_, priority, row) in SEEDS.items()
    }
    coordinate = {"client_id": "C.example", "flow_id": "F.example", "artifact": artifact, "source": "hunt_results"}
    record_case(tmp_path, arm=arm, capability="generic-hunt", hunt_id=hunt_id, result=path,
                source_rows={"inventory": [inventory], "hunt_id": hunt_id, "question": question,
                             "cutoff": api.cutoff, "rows": rows, "synthesis_mode": "none"},
                labels=[{"id": name, "priority": priority, "evidence": [{**coordinate, "row": row}]}
                        for name, priority, row in SEEDS.values()])
