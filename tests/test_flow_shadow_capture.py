"""Verify native flow triage capture with the public shadow sampler and scripted inference."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from test_collection_analysis_runtime import synthesis_output
from test_p2_matrix_flows import ARTIFACTS, CLIENT, FLOW, ExactFlowAPI, provider_reply, run_exact_flow, source_fixture
from test_tier_shadow import SCRIPT
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import command, limits, triage
from vraptor.common.hashing import sha256_bytes, sha256_json
from vraptor.logging.operations import OperationLogger


@pytest.fixture
def capture_dir(monkeypatch, tmp_path):
    directory = tmp_path / "shadow"
    monkeypatch.setenv("TEST_KEY", "synthetic-only")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(directory))
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")
    return directory


def read_batch(directory):
    path, = (directory / "batches").glob("*.json")
    return json.loads(path.read_text(encoding="utf-8"))


def logged_flow(tmp_path, execution, capability, rows, **kwargs):
    with OperationLogger("collect.analyze") as op:
        op.bind_case(tmp_path / "case", "fixture")
        result = run_exact_flow(tmp_path, execution, capability, rows, **kwargs)
    return result, op.operation_id


def sample(directory):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(directory), "--seed", "fixture",
         "--review-profile", "assess", "--percent", "100"],
        check=True, capture_output=True, text=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("capability", ARTIFACTS)
@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_flow_captures_flagged_batch_with_all_native_rows(
    capability, model_profile, capture_dir, monkeypatch, tmp_path,
):
    _, execution, _, _ = model_profile
    rows = source_fixture(capability)
    visible = list(rows[0])
    for number, row in enumerate(rows):
        row["FixtureNativeOnly"] = {"nested": [False, None, number]}
    triage_prompts = []
    triage_replies = []

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        output = provider_reply(stage, request.prompt, autoruns=capability == "autoruns-flow")
        if stage == "triage":
            assert "FixtureNativeOnly" not in request.prompt
            # The accepted producer text differs from its parsed/canonical flags.
            output = output.replace("\tReview ", "\t  Review ")
            triage_prompts.append(request.prompt)
            triage_replies.append(output)
        return ProviderResponse(output=output)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    result, op_id = logged_flow(tmp_path, execution, capability, rows, sample_fields=visible)
    assert result["status"] == "complete"
    batch = read_batch(capture_dir)
    assert batch["rows"] == [{"ref": f"S0001-R{n}", "evidence": row} for n, row in enumerate(rows, 1)]
    assert batch["rows_sha256"] == sha256_json(batch["rows"])
    assert batch["capability"] == capability and batch["artifact"] == ARTIFACTS[capability]
    source = batch["source"]
    assert (source["client_id"], source["flow_id"], source["operation_id"]) == (CLIENT, FLOW, op_id)
    assert source["prompt_sha256"] == sha256_bytes(triage_prompts[0].encode())
    assert source["route_sha256"] == limits.execution_for_stage(execution, "triage").route.identity()
    alias, = source["source_aliases"].values()
    assert (alias["alias"], alias["source"]) == ("S0001", ARTIFACTS[capability])
    assert batch["allow_golden"] == (capability == "autoruns-flow")
    assert batch["status"] == "accepted" and [batch["response"]] == triage_replies
    assert batch["contract"] == triage.TRIAGE_CONTRACT and batch["profile"] == "triage"
    assert batch["question"] and f"Question: {batch['question']}\n" in triage_prompts[0]
    counts = sample(capture_dir)["totals"]
    assert counts["batches"] == counts["flagged"] == 1 and counts["eligible"] == 0


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("corrected", [True, False], ids=["accepted_after_correction", "exhausted"])
def test_flow_capture_records_one_terminal_outcome_after_retry(
    corrected, model_profile, capture_dir, monkeypatch, tmp_path,
):
    _, execution, _, _ = model_profile
    stages = []
    triage_prompts = []
    rows = [{"Command": "RoutineHealth", "When": "2026-08-01"}]

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        stages.append(stage)
        if stage == "triage":
            triage_prompts.append(request.prompt)
            if corrected and stages.count(stage) > 1:
                return ProviderResponse(output="END")
            return ProviderResponse(output="SUSPICIOUS\tS9999-R1\tUnassigned reference.\nEND")
        assert stage == "host-synthesis"
        return ProviderResponse(output=synthesis_output(request))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    result, _ = logged_flow(tmp_path, execution, "generic-flow", rows)
    assert (result["status"] == "complete") == corrected
    assert stages.count("triage") > 1
    batch = read_batch(capture_dir)
    assert batch["rows"] == [{"ref": "S0001-R1", "evidence": rows[0]}]
    assert batch["source"]["prompt_sha256"] == sha256_bytes(triage_prompts[0].encode())
    counts = sample(capture_dir)["totals"]
    assert counts["batches"] == 1
    if corrected:
        assert batch["status"] == "accepted" and batch["response"] == "END"
        assert batch["source"]["accepted_prompt_sha256"] == sha256_bytes(triage_prompts[-1].encode())
        assert counts["eligible"] == 1 and counts["triage_failed"] == 0
    else:
        assert batch["status"] == "failed" and "response" not in batch
        assert counts["eligible"] == 0 and counts["triage_failed"] == 1


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("cache_kind", ["artifact", "triage"])
def test_enabling_capture_after_completed_flow_records_unavailable_coverage(
    cache_kind, model_profile, capture_dir, monkeypatch, tmp_path,
):
    _, execution, _, _ = model_profile
    stages = []
    rows = source_fixture("generic-flow")

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        stages.append(stage)
        return ProviderResponse(output=provider_reply(stage, request.prompt, autoruns=False))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    monkeypatch.delenv("AI_SKILLS_SHADOW_CAPTURE_DIR")
    first, _ = logged_flow(tmp_path, execution, "generic-flow", rows, sample_fields=["Command"])
    assert first["status"] == "complete"
    assert not capture_dir.exists()
    if cache_kind == "triage":
        # Reconstruct one missing flagged item from the saved T1 decision.
        directory = Path(first["flagged_items_dir"])
        next(directory.glob("*.json")).unlink()
    else:
        def unexpected_source_read(*_args, **_kwargs):
            pytest.fail("Enabled capture re-read a completed artifact to fill the shadow population")

        monkeypatch.setattr(ExactFlowAPI, "query_batches_with_metadata", unexpected_source_read)
    stages.clear()
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(capture_dir))
    second, op_id = logged_flow(tmp_path, execution, "generic-flow", rows, sample_fields=["Command"])
    assert second["status"] == "complete"
    assert "triage" not in stages
    if cache_kind == "artifact":
        assert not stages
    batch = read_batch(capture_dir)
    assert batch["source"]["operation_id"] == op_id
    assert batch["status"] == "unavailable" and batch["rows"] == []
    assert "response" not in batch and batch["source"]["unavailable_reason"]
    if cache_kind == "triage":
        assert batch["source"]["unavailable_reason"] == "cached"
    counts = sample(capture_dir)["totals"]
    assert counts["eligible"] == counts["selected"] == 0
