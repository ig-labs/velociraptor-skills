"""Exercise recorded source verdicts through fresh, operation-bound native assessments."""

from dataclasses import replace
from pathlib import Path

import pytest

import test_p2_hunt_runtime as hunts
import test_p2_matrix_flows as flows
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import command, escalation_source, escalation_verdict, flagged_items, flow_runtime
from vraptor.artifacts.policy import build_artifact_policy
from vraptor.logging.operations import OperationLogger


def configure_source(monkeypatch, module, artifact, *, source=None, identity="ObjectId", verdict="Trust", bad="blocked"):
    mapping = {"source": source or artifact, "identity_field": identity, "verdict_field": verdict,
               "known_good": ["approved"], "known_bad": [bad]}

    def policy(*, profiles):
        profile = profiles.get(artifact, {})
        review = {**profile.get("review", {}), "source_verdict": mapping}
        return build_artifact_policy(profiles={**profiles, artifact: {**profile, "enabled": True, "review": review}})

    monkeypatch.setattr(module, "build_artifact_policy", policy)
    return mapping


def with_usage(result, request):
    stage = request.metadata["stage"]
    return replace(result, observed_model=f"fixture-observed-{stage}", request_id=f"resp_fixture_{stage}",
                   usage=AgentUsage(input_tokens=600, output_tokens=200))


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("wrong_component", [False, True], ids=["matching-source", "different-component"])
def test_exact_flow_verdict_replays_from_whole_row_after_projection(model_profile, monkeypatch, tmp_path, wrong_component):
    _, execution, *_ = model_profile
    source = flows.ARTIFACTS["generic-flow"]
    mapping = configure_source(monkeypatch, flows, source, source=f"{source}/OtherResults" if wrong_component else source)
    rows = flows.source_fixture("generic-flow")
    for i, (row, verdict) in enumerate(zip(rows, ["approved", True, "blocked", "", ""], strict=True)):
        row.update(ObjectId=f"fixture-object-{i}", Trust=verdict)
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("TEST_KEY", "synthetic-test-only")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")

    async def respond(_adapter, request, **_kwargs):
        output = flows.provider_reply(request.metadata["stage"], request.prompt, autoruns=False)
        return with_usage(ProviderResponse(output=output), request)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    with OperationLogger("collect.analyze") as log:
        log.bind_case(tmp_path / "case", "fixture")
        result = flows.run_exact_flow(tmp_path, execution, "generic-flow", rows, sample_fields=["Command", "When"])
    assert result["status"] == "complete"
    store = Path(result["flagged_items_dir"])
    saved = {item["ref"]: flagged_items.load_item(store, item["item_id"]) for item in flagged_items.list_items(store)}
    plan = escalation_source.discover(store, operation_id=log.operation_id)
    assert not plan["issues"] and plan["source_tokens"] == 1600
    by_ref = {item["ref"]: item for item in plan["items"]}
    assert set(by_ref) == set(saved) == {"S0001-R1", "S0001-R2", "S0001-R3"}
    if wrong_component:
        assert all("native_verdict_policy" not in item["scope"] for item in saved.values())
        assert all(item["status"] == "ineligible" and "source_verdict" not in item for item in by_ref.values())
        return
    for ref, verdict in (("S0001-R1", "known_good"), ("S0001-R3", "known_bad")):
        candidate = by_ref[ref]
        assert saved[ref]["evidence"] == rows[int(ref.split("-R")[1]) - 1]
        assert saved[ref]["scope"]["native_verdict_policy"] == mapping
        assert candidate["status"] == "eligible" and candidate["triggers"] == ["source_verdict_conflict"]
        assert candidate["source_verdict"]["verdict"] == verdict
        assert candidate["source_verdict"]["source"] == source
    assert saved["S0001-R2"]["evidence"]["Trust"] is True
    assert escalation_verdict.source_verdict(store, saved["S0001-R2"]) is None
    assert by_ref["S0001-R2"]["status"] == "ineligible" and "source_verdict" not in by_ref["S0001-R2"]


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("partition", ["generic", "direct", "exact_stack"])
def test_hunt_binds_only_native_rows_before_assessment(partition, model_profile, monkeypatch, tmp_path):
    _, execution, *_ = model_profile
    source = "Artifact.Test" if partition == "generic" else flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    if partition == "exact_stack":
        # Both fields and the configured literal are present on the aggregate itself.
        configure_source(monkeypatch, hunts, source, identity="Payload", verdict="PayloadField", bad="Message")
    else:
        configure_source(monkeypatch, hunts, source)
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    routine = {"Detection": {"Name": "Synthetic rule"}, "Message": hunts.CONTROL}
    signal = {**routine, "Message": hunts.SIGNAL, "ObjectId": "fixture-id", "Trust": "blocked"}
    rows = [routine] * (1100 if partition == "exact_stack" else 1) + [signal]
    store = tmp_path / "H.1" / "analysis" / "flagged-items"
    witnessed = []

    def read_before_assessment(ref):
        item, = flagged_items.list_items(store)
        assert item["ref"] == ref
        evidence = flagged_items.load_item(store, item["item_id"])["evidence"]
        if partition == "exact_stack":
            assert evidence["Payload"] == hunts.SIGNAL and evidence["PayloadField"] == "Message"
        else:
            assert evidence["ObjectId"] == "fixture-id" and evidence["Trust"] == "blocked"
        witnessed.append(escalation_verdict.source_verdict(store, item))

    hunts.install_model(monkeypatch, "dismiss", before_assessment=read_before_assessment)
    respond = OpenAIResponsesAdapter.execute

    async def observed(adapter, request, **kwargs):
        return with_usage(await respond(adapter, request, **kwargs), request)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", observed)
    with OperationLogger("hunt.analyze") as log:
        log.bind_case(tmp_path, "fixture")
        result = hunts.run_hunt(tmp_path, execution, partition, rows_override=rows)
    assert Path(result["flagged_items_dir"]) == store
    plan = escalation_source.discover(store, operation_id=log.operation_id)
    assert not plan["issues"] and plan["source_tokens"] == 800
    candidate, = plan["items"]
    witness, = witnessed
    if partition == "exact_stack":
        assert witness is None
        assert candidate["status"] == "ineligible" and candidate["reason"] == "dismissed"
    else:
        assert witness["source"] == source and witness["verdict"] == "known_bad"
        assert candidate["source_verdict"] == witness
        assert candidate["status"] == "eligible" and candidate["triggers"] == ["source_verdict_conflict"]
