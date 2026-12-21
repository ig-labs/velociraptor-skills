"""Bind each fresh native flow assessment to its original immutable flagged items."""

from pathlib import Path

import pytest

from test_flagged_flow_items import stored_rows
from test_p2_matrix_flows import provider_reply, run_exact_flow, source_fixture
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import command, escalation_source
from vraptor.logging.operations import OperationLogger


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_flow_binds_accepted_packet_once_across_recovery(model_profile, monkeypatch, tmp_path):
    _, execution, _, _ = model_profile
    rows = source_fixture("generic-flow")
    monkeypatch.setenv("TEST_KEY", "synthetic-test-only")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")
    stages = []

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        stages.append(stage)
        output = provider_reply(stage, request.prompt, autoruns=False)
        attempt = stages.count(stage)
        model = f"fixture-observed-{stage}-{attempt}"
        if stage == "assessment":
            output = "END" if attempt == 1 else output.replace("FINDING\tF1\thigh", "FINDING\tF1\tlow")
        if stage == "host-synthesis":
            output = output.replace("FINDING\tM1\thigh", "FINDING\tM1\tlow")
        return ProviderResponse(output=output, observed_model=model, request_id=f"resp_fixture_{stage}_{attempt}",
                                usage=AgentUsage(input_tokens=600, output_tokens=200))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    with OperationLogger("collect.analyze") as first_log:
        first_log.bind_case(tmp_path / "case", "fixture")
        first = run_exact_flow(tmp_path, execution, "generic-flow", rows)
    assert first["status"] == "complete" and stages.count("assessment") == 2
    directory = Path(first["flagged_items_dir"])
    originals = stored_rows(directory)
    plan = escalation_source.discover(directory, operation_id=first_log.operation_id)
    assert not plan["issues"] and plan["source_tokens"] == 2400
    by_ref = {item["ref"]: item for item in plan["items"]}
    assert set(by_ref) == set(originals) == {"S0001-R1", "S0001-R2", "S0001-R3"}
    for ref, item in by_ref.items():
        assert item["item_id"] == originals[ref]["item_id"]
        assert originals[ref]["evidence"] == rows[int(ref.split("-R")[1]) - 1]
        assert item["source_execution"]["model"] == "fixture-assess"
        assert item["source_execution"]["observed_model"] == "fixture-observed-assessment-2"
        assert item["source_request_id"] == "resp_fixture_assessment_2"
        assert item["source_task_id"].endswith("-assessment-1")
    assert (by_ref["S0001-R1"]["status"], by_ref["S0001-R1"]["priority"]) == ("eligible", "critical")
    assert by_ref["S0001-R2"]["status"] == "ineligible" and by_ref["S0001-R3"]["reason"] == "dismissed"
    # Rebuild one missing packet to exercise native per-stage cache revalidation.
    (directory / f'{originals["S0001-R1"]["item_id"]}.json').unlink()
    stages.clear()
    with OperationLogger("collect.analyze") as second_log:
        second_log.bind_case(tmp_path / "case", "fixture")
        again = run_exact_flow(tmp_path, execution, "generic-flow", rows)
    assert again["status"] == "complete" and stored_rows(directory) == originals
    assert "assessment" not in stages
    assert escalation_source.discover(directory) == plan
    repeated = escalation_source.discover(directory, operation_id=second_log.operation_id)
    assert repeated["source_tokens"] is None and {item["status"] for item in repeated["items"]} == {"unbound"}
