"""Native aggregate triage capture, including terminal retries and checkpoint coverage."""

import json
import subprocess
import sys

import pytest

from test_flagged_stack_items import StackApi, stack_params as stack_params
from test_generic_stack_review import (
    DynamicStackApi, GENERIC_STACK_ARTIFACT, PSLIST_ARTIFACT, artifact_request, pslist_rows,
    recommendation_response,
)
from test_tier_shadow import SCRIPT
from vraptor.analyze import shadow_capture, stack_review
from vraptor.common.hashing import sha256_bytes, sha256_json
from vraptor.hunt import live


def captured(directory):
    return [json.loads(path.read_bytes()) for path in (directory / "batches").glob("*.json")]


def test_clean_stack_saves_complete_aggregate_and_marks_checkpoint_unavailable(stack_params, tmp_path, monkeypatch):
    directory = tmp_path / "shadow"
    monkeypatch.setenv(shadow_capture.ENV_KEY, str(directory))
    prompts = []

    def model(*, prompt, stage, **_):
        assert stage == "stack-aggregate"
        prompts.append(prompt)
        return "END\n", {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    api = StackApi(group_count=2)
    live.analyze_live_hunt(api, **stack_params)
    record, = captured(directory)
    assert record["response"] == "END\n" and record["status"] == "accepted"
    assert record["artifact"] == GENERIC_STACK_ARTIFACT and record["capability"] == "detectraptor-hunt"
    assert record["question"] == stack_params["question"] and record["profile"] == "test-model"
    assert record["source"]["prompt_sha256"] == sha256_bytes(prompts[0].encode())
    assert record["source"]["workflow"] == "generic-stack" and record["source"]["hunt_id"] == "H.saved"
    assert record["rows_sha256"] == sha256_json(record["rows"])
    assert [r["ref"] for r in record["rows"]] == ["1", "2"]
    assert [r["evidence"]["aggregate"]["Extra"] for r in record["rows"]] == [
        {"sample": 0, "typed": True}, {"sample": 1, "typed": True},
    ]
    assert all(r["evidence"]["group"]["accounting_id"] for r in record["rows"])
    assert "Extra" not in prompts[0]
    live.analyze_live_hunt(api, **stack_params)
    assert len(prompts) == 1
    cache, = (r for r in captured(directory) if r["status"] == "unavailable")
    assert cache["rows"] == [] and "response" not in cache
    assert cache["source"]["part_count"] == 1 and cache["source"]["reviewed_group_count"] == 2
    plan = subprocess.run(
        [sys.executable, str(SCRIPT), str(directory), "--seed", "test", "--review-profile", "reviewer", "--percent", "100"],
        capture_output=True, text=True, check=True,
    )
    totals = json.loads(plan.stdout)["totals"]
    assert (totals["eligible"], totals["selected"], totals["unavailable_scopes"]) == (1, 1, 1)


@pytest.mark.parametrize("success", (True, False))
def test_stack_records_one_terminal_outcome_after_retry(stack_params, tmp_path, monkeypatch, success):
    directory = tmp_path / "shadow"
    monkeypatch.setenv(shadow_capture.ENV_KEY, str(directory))
    stages = []
    flag = "SUSPICIOUS\t1\tThe returned family merits an original-row check.\nEND"

    def model(*, stage, **_):
        stages.append(stage)
        if stage == "stack-followup":
            # Raw evidence and the accepted response must be durable before T2.
            record, = captured(directory)
            assert record["response"] == flag and record["rows"][0]["ref"] == "1"
            group = record["rows"][0]["evidence"]["group"]["accounting_id"]
            return f"DISMISS\t{group}\tThe original row explains the family.\nEND", {}
        return (flag if len(stages) == 2 and success else "bad decision"), {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    if success:
        live.analyze_live_hunt(StackApi(group_count=1), **stack_params)
    else:
        with pytest.raises(stack_review.GenericStackReviewError, match="failed after retry"):
            live.analyze_live_hunt(StackApi(group_count=1), **stack_params)
    assert stages.count("stack-aggregate") == 2
    record, = captured(directory)
    assert record["status"] == ("accepted" if success else "failed")
    assert record.get("response") == (flag if success else None)
    assert record["rows"][0]["evidence"]["aggregate"]["Count"] == 1


def test_generic_dynamic_stack_captures_only_the_native_triage_stage(stack_params, tmp_path, monkeypatch):
    directory = tmp_path / "shadow"
    monkeypatch.setenv(shadow_capture.ENV_KEY, str(directory))
    reply = recommendation_response({
        "scope": None, "signatures": [{"field": "Name", "rationale": "Process image prevalence."}], "rejected": [],
    })
    stages = []

    def model(*, stage, **_):
        stages.append(stage)
        return (reply if stage == "stack-field-recommendation" else "END"), {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    api = DynamicStackApi(pslist_rows(), [{"Pivot1": "fixture.exe", "Count": 20, "Additional": [False, None]}])
    live.analyze_live_hunt(api, **dict(stack_params, request=artifact_request(PSLIST_ARTIFACT), direct_row_limit=1))
    assert stages == ["stack-field-recommendation", "stack-aggregate"]
    record, = captured(directory)
    assert record["capability"] == "generic-hunt" and record["artifact"] == PSLIST_ARTIFACT
    assert record["rows"][0]["evidence"]["aggregate"]["Additional"] == [False, None]
