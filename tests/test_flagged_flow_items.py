"""Host flow evidence is durable and independently addressable before reasoning."""

import json
from pathlib import Path

import pytest

from test_p2_matrix_flows import ARTIFACTS, CLIENT, FLOW, provider_reply, run_exact_flow, source_fixture
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import command


def stored_rows(directory):
    result = {}
    for path in directory.glob("*.json"):
        record = json.loads(path.read_text())
        assert record["item_id"] == path.stem and record["ref"] not in result
        result[record["ref"]] = record
    return result


@pytest.fixture
def split_flow(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_KEY", "synthetic-test-only")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    case_root = tmp_path / "case"
    monkeypatch.setattr(command.collection, "CASE_ROOT", case_root)
    return case_root


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("capability", ARTIFACTS)
def test_host_saves_complete_flagged_rows_before_reasoning(capability, model_profile, split_flow, monkeypatch, tmp_path):
    _, execution, _, _ = model_profile
    rows = source_fixture(capability)
    visible = list(rows[0])
    for position, row in enumerate(rows, 1):
        row["OriginalFields"] = {
            "owner": None, "ordinals": [0, position, False], "detail": f"source-canary-{position}", "empty": "",
        }
        row["_NativeRecordID"] = position
        row["Fqdn"] = f"fixture-source-{position}.example"
        row["Timestamp"] = f"2026-09-12T09:00:0{position}Z"
    expected = {f"S0001-R{index}": row for index, row in enumerate(rows, 1)
                if index <= 3 or (index == 5 and capability == "autoruns-flow")}
    at_assessment = []

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        if stage == "triage":
            assert "OriginalFields" not in request.prompt
        if stage == "assessment":
            directory, = split_flow.rglob("flagged-items")
            items = stored_rows(directory)
            assert set(items) == set(expected)
            packet = request.prompt.split("\nFlagged evidence (one JSON object per row):\n", 1)[1]
            sent = [json.loads(line) for line in packet.splitlines()]
            assert all(entry["field_scope"] == "returned_source_row" for entry in sent)
            sent_fields = {entry["ref"]: entry["fields"] for entry in sent}
            assert json.dumps(sent_fields, sort_keys=True) == json.dumps(expected, sort_keys=True)
            for ref, source in expected.items():
                item = items[ref]
                assert item["evidence"] == source
                assert item["kind"] == ("POTENTIAL_GOLDEN" if ref == "S0001-R5" else "SUSPICIOUS")
                assert item["question"].strip() and item["notes"].strip()
                locator = item["scope"]
                assert locator["client_id"] == CLIENT and locator["flow_id"] == FLOW
                assert locator["artifact"] == locator["source"] == ARTIFACTS[capability]
                assert locator["source_row_number"] == int(ref.split("-R")[1])
            at_assessment.append(directory)
        if stage == "host-synthesis":
            assert rows[0]["Fqdn"] in request.prompt and rows[0]["Timestamp"] in request.prompt
            assert "OriginalFields" not in request.prompt and "source-canary" not in request.prompt
        return ProviderResponse(output=provider_reply(stage, request.prompt, autoruns=capability == "autoruns-flow"))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    receipt = run_exact_flow(tmp_path, execution, capability, rows, sample_fields=visible)
    assert receipt["status"] == "complete", receipt["analysis_result"]
    directory, = at_assessment
    assert directory == Path(receipt["flagged_items_dir"]) == Path(receipt["request_checkpoint_file"]).parent / "flagged-items"
    assert receipt["flagged_item_count"] == len(expected) and receipt["evidence_persisted"]
    assert not any("source-canary-4" in path.read_text() for path in split_flow.rglob("*.json"))
    if capability == "autoruns-flow":
        assert not any("--fixture-golden-only-7cad" in path.read_text()
                       for path in split_flow.rglob("*.json") if directory not in path.parents)


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_host_keeps_flagged_item_after_assessment_failure(model_profile, split_flow, monkeypatch, tmp_path):
    _, execution, _, _ = model_profile
    rows = source_fixture("generic-flow")

    async def reject(_adapter, request, **_kwargs):
        if request.metadata["stage"] == "triage":
            return ProviderResponse(output="SUSPICIOUS\tS0001-R1\tUnusual executable.\nEND")
        if request.metadata["stage"] == "assessment":
            directory, = split_flow.rglob("flagged-items")
            assert stored_rows(directory)["S0001-R1"]["evidence"] == rows[0]
            return ProviderResponse(output="END")
        raise AssertionError(request.metadata["stage"])

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", reject)
    receipt = run_exact_flow(tmp_path, execution, "generic-flow", rows)
    assert receipt["status"] in {"failed", "complete_with_failures"}
    assert receipt["flagged_item_count"] == 1 and receipt["evidence_persisted"]
    record, = stored_rows(Path(receipt["flagged_items_dir"])).values()
    assert record["evidence"] == rows[0]


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_host_reconstructs_missing_flagged_item_on_repeat(model_profile, split_flow, monkeypatch, tmp_path):
    _, execution, _, _ = model_profile
    rows = source_fixture("generic-flow")
    calls = []

    async def respond(_adapter, request, **_kwargs):
        calls.append(request.metadata["stage"])
        return ProviderResponse(output=provider_reply(request.metadata["stage"], request.prompt, autoruns=False))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    first = run_exact_flow(tmp_path, execution, "generic-flow", rows)
    assert first["status"] == "complete"
    directory = Path(first["flagged_items_dir"])
    original = stored_rows(directory)
    (directory / f'{original["S0001-R1"]["item_id"]}.json').unlink()
    calls.clear()
    repeated = run_exact_flow(tmp_path, execution, "generic-flow", rows)
    assert repeated["status"] == "complete"
    assert stored_rows(directory) == original
    assert "triage" not in calls


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_reread_with_changed_native_only_field_invalidates_assessment(model_profile, split_flow, monkeypatch, tmp_path):
    _, execution, _, _ = model_profile
    rows = source_fixture("generic-flow")
    visible = list(rows[0])
    rows[0]["PrivateCounter"] = 1
    stages = []
    seen_values = []

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        stages.append(stage)
        if stage == "triage":
            assert "PrivateCounter" not in request.prompt
        if stage == "assessment":
            packet = request.prompt.split("\nFlagged evidence (one JSON object per row):\n", 1)[1]
            first, *_ = map(json.loads, packet.splitlines())
            seen_values.append(first["fields"]["PrivateCounter"])
        return ProviderResponse(output=provider_reply(stage, request.prompt, autoruns=False))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    first = run_exact_flow(tmp_path, execution, "generic-flow", rows, sample_fields=visible)
    assert first["status"] == "complete"
    directory = Path(first["flagged_items_dir"])
    item = stored_rows(directory)["S0001-R1"]
    # A missing archive forces a new source read even with stable terminal flow metadata.
    (directory / f'{item["item_id"]}.json').unlink()
    rows[0]["PrivateCounter"] = 2
    stages.clear()
    repeated = run_exact_flow(tmp_path, execution, "generic-flow", rows, sample_fields=visible)
    assert repeated["status"] == "complete" and seen_values == [1, 2]
    assert "triage" not in stages and stages.count("assessment") == 1
    assert stored_rows(directory)["S0001-R1"]["evidence"]["PrivateCounter"] == 2
