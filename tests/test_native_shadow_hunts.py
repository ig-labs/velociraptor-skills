"""Exercise native sparse hunt review through its stored shadow population."""
import asyncio
import csv
import io
import json
import subprocess
import sys

import pytest

from test_p2_hunt_runtime import CONTROL, NOTE, SIGNAL, SIGNAL_DETAILS, install_model, routed, run_hunt
from test_tier_shadow import SCRIPT
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import flow_runtime, limits
from vraptor.common.hashing import sha256_bytes, sha256_json
from vraptor.logging.operations import OperationLogger


def plan(directory):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(directory), "--seed", "hunt-test",
         "--review-profile", "independent", "--percent", "100"],
        capture_output=True, text=True, check=True,
    )
    return json.loads(result.stdout)


def reviewed_refs(prompt):
    table = prompt.split("--- CSV EVIDENCE START ---\n", 1)[1].split("\n--- CSV EVIDENCE END ---", 1)[0]
    return [row["_SourceRef"] for row in csv.DictReader(io.StringIO(table))]


def batch_in(directory):
    path, = (directory / "batches").glob("*.json")
    return json.loads(path.read_text())


@pytest.mark.parametrize(("partition", "response"), [
    ("generic", "clean"), ("direct", "finding"), ("exact_stack", "clean"),
])
@routed
def test_native_hunt_capture_preserves_the_review_unit(partition, response, model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    directory = tmp_path / "shadow"
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(directory))

    def check_before_assessment(ref):
        assert batch_in(directory)["response"] == f"SUSPICIOUS\t{ref}\t{NOTE}\nEND"

    calls, matches = install_model(monkeypatch, response, before_assessment=check_before_assessment)
    with OperationLogger("hunt.analyze") as operation:
        operation.bind_case(tmp_path / "case", "fixture")
        run_hunt(tmp_path, execution, partition)

    batch = batch_in(directory)
    assert batch["status"] == "accepted" and batch["profile"] == "triage"
    assert batch["capability"] == ("generic-hunt" if partition == "generic" else "detectraptor-hunt")
    assert batch["artifact"] == ("Artifact.Test" if partition == "generic" else flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT)
    assert batch["question"] == "Assess synthetic events." and not batch["allow_golden"]
    scope = batch["source"]
    assert (scope["org_id"], scope["hunt_id"]) == ("root", "H.1")
    assert scope["operation_id"] == operation.operation_id
    assert scope["prompt_sha256"] == scope["accepted_prompt_sha256"] == sha256_bytes(calls[0][2].encode())
    assert scope["route_sha256"] == limits.execution_for_stage(execution, "triage").route.identity()
    if partition != "generic":
        assert scope["mode"] == partition and scope["detection"] == "Synthetic rule" and scope["partition_id"]
    rows = batch["rows"]
    assert batch["rows_sha256"] == sha256_json(rows)
    assert [row["ref"] for row in rows] == reviewed_refs(calls[0][2])
    assert len(rows) == 2
    evidence = {row["ref"]: row["evidence"] for row in rows}
    signal = evidence[matches[0]]
    locator = scope["row_sources"][matches[0]]
    assert set(scope["row_sources"]) == set(evidence)
    assert locator["source_row_number"] == int(matches[0].split("-R")[1])
    control, = [row for ref, row in evidence.items() if ref != matches[0]]
    if partition == "exact_stack":
        assert locator["client_id"] == locator["flow_id"] == ""
        assert (control["Payload"], control["OccurrenceCount"]) == (CONTROL, 1100)
        assert (signal["Payload"], signal["OccurrenceCount"]) == (SIGNAL, 1)
        assert signal["PayloadField"] == "Message" and {"Detection", "FirstSeen", "LastSeen"} <= signal.keys()
    else:
        assert (locator["client_id"], locator["flow_id"]) == ("C.1", "F.1")
        assert control["Message"] == CONTROL and signal["Message"] == SIGNAL
        assert signal["Details"] == SIGNAL_DETAILS and signal["Detection"] == {"Name": "Synthetic rule"}
        assert (signal["ClientId"], signal["FlowId"], signal["Fqdn"]) == ("C.1", "F.1", "fixture.example")
    assert batch["response"] == ("END" if response == "clean" else f"SUSPICIOUS\t{matches[0]}\t{NOTE}\nEND")
    totals = plan(directory)["totals"]
    assert totals["batches"] == 1
    assert totals["eligible"] == totals["selected"] == int(response == "clean")
    assert totals["flagged"] == int(response == "finding")


@pytest.mark.parametrize("corrected", [False, True])
@routed
def test_native_hunt_capture_saves_only_the_terminal_triage_outcome(corrected, model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    directory = tmp_path / "shadow"
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(directory))
    replies = []
    prompts = []

    async def respond(_adapter, request, **_kwargs):
        assert request.metadata["stage"] == "triage"
        output = "END" if corrected and replies else "SUSPICIOUS\tINVALID\tUnbound row.\nEND"
        replies.append(output)
        prompts.append(request.prompt)
        return ProviderResponse(output=output)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)

    def analyze():
        with OperationLogger("hunt.analyze") as operation:
            operation.bind_case(tmp_path / "case", "fixture")
            run_hunt(tmp_path, execution, "generic")

    if corrected:
        analyze()
    else:
        with pytest.raises(RuntimeError, match="failed closed"):
            analyze()
    assert len(replies) >= 2
    batch = batch_in(directory)
    assert batch["source"]["prompt_sha256"] == sha256_bytes(prompts[0].encode())
    assert batch["status"] == ("accepted" if corrected else "failed")
    if corrected:
        assert batch["response"] == replies[-1]
        assert batch["source"]["accepted_prompt_sha256"] == sha256_bytes(prompts[-1].encode())
        assert prompts[-1] != prompts[0]
    else:
        assert "response" not in batch
    assert [(row["ref"], row["evidence"]["Message"]) for row in batch["rows"]] == [
        ("S0001-R1", CONTROL), ("S0001-R2", SIGNAL)]
    totals = plan(directory)["totals"]
    assert totals["batches"] == 1 and totals["triage_failed"] == int(not corrected)
    assert totals["eligible"] == int(corrected)


@routed
def test_interrupted_hunt_triage_is_unavailable_for_shadow_review(model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    directory = tmp_path / "shadow"
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(directory))

    async def cancel(_adapter, request, **_kwargs):
        assert request.metadata["stage"] == "triage"
        raise asyncio.CancelledError

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", cancel)
    with pytest.raises(asyncio.CancelledError), OperationLogger("hunt.analyze") as operation:
        operation.bind_case(tmp_path / "case", "fixture")
        run_hunt(tmp_path, execution, "generic")
    batch = batch_in(directory)
    assert batch["source"]["operation_id"] == operation.operation_id
    assert batch["source"]["unavailable_reason"] == "interrupted"
    assert batch["status"] == "unavailable" and batch["rows"] == [] and "response" not in batch
    report = plan(directory)
    assert report["capture"][0]["status"] == "interrupted"
    assert report["totals"]["unavailable_scopes"] == 1 and report["totals"]["eligible"] == 0


@pytest.mark.parametrize("split", [True, False], ids=["capture-unset", "legacy-contract"])
@routed
def test_native_hunt_capture_is_opt_in(split, model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    directory = tmp_path / "shadow"
    if split:
        monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
        monkeypatch.delenv("AI_SKILLS_SHADOW_CAPTURE_DIR", raising=False)
    else:
        monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
        monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(directory))
    from vraptor.analyze import shadow_capture
    monkeypatch.setattr(shadow_capture, "write_batch", lambda **_kwargs: pytest.fail("disabled capture wrote evidence"))
    calls, _ = install_model(monkeypatch, "clean")
    run_hunt(tmp_path, execution, "direct")
    assert [stage for stage, _, _ in calls] == ["triage" if split else "chunk"]
    assert not directory.exists()
