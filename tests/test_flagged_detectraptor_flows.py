"""Check the persisted and replayed native row for each non-EVTX DetectRaptor source."""

import asyncio
import csv
import io
import json
import re
from types import SimpleNamespace
from pathlib import Path

import pytest

from test_hunt_flagged_source_vql import execute_vql
from test_p2_matrix_flows import CLIENT, FLOW, ExactFlowAPI
from test_tiered_routing_parity import model_profile as model_profile
from vraptor import cli
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import command, flow_runtime, host
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import load_artifact_policy


@pytest.mark.parametrize("source", [
    name for name, profile in load_artifact_policy(environ={}).profiles.items()
    if name.startswith("DetectRaptor.") and name != flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT and profile.get("enabled", True)
])
@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_non_evtx_flow_flags_and_replays_native_row(source, model_profile, tmp_path, monkeypatch, capsys):
    base = source.split("/")[0]
    policy = load_artifact_policy(environ={})
    review = policy.profiles[source]["review"]
    preferred = review["sample_fields"] or ["OSPath"]
    field = next((field for field in preferred if "." in field), preferred[0])
    rows = []
    for index, marker in enumerate(("ordinary-row", "selected-observation"), 1):
        parent, _, nested = field.partition(".")
        row = {expression.split(" AS ", 1)[0].split(".", 1)[0]: None
               for expression in review["live_vql_select"]}
        row[parent] = {nested: marker} if nested else marker
        row["PrivateOriginal"] = {"source": source, "values": [None, index, False]}
        rows.append(row)

    class SourceAPI(ExactFlowAPI):
        def query_file(self, name, env, **kwargs):
            inventory = super().query_file(name, env, **kwargs)
            inventory[0]["artifacts_with_results"] = [source]
            return inventory

        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            assert env["ArtifactName"] == source
            self.result_queries.append(dict(env))
            query = re.sub(r"source\([^)]*\)", "foreach(row=parse_json_array(data=FixtureRows))", vql)
            assert query != vql
            native_batch = execute_vql(tmp_path, query, {**env, "FixtureRows": json.dumps(rows)})
            sizes = [len(json.dumps(row).encode()) for row in native_batch]
            yield SimpleNamespace(rows=native_batch, row_count=len(native_batch),
                                  payload_bytes=sum(sizes), max_row_bytes=max(sizes))

    _, execution, _, _ = model_profile
    monkeypatch.setenv("TEST_KEY", "synthetic-only")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    case = tmp_path / "case"
    monkeypatch.setattr(command.collection, "CASE_ROOT", case)
    stages = []
    saved_before_assessment = {}

    async def respond(_adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        stages.append(stage)
        if stage == "triage":
            text = request.prompt.split("--- CSV EVIDENCE START ---\n")[1].split("\n--- CSV EVIDENCE END ---")[0]
            ordinary, selected = csv.DictReader(io.StringIO(text))
            assert "ordinary-row" in ordinary.values() and "selected-observation" in selected.values()
            if review["live_vql_select"]:
                assert "PrivateOriginal" not in text
            return ProviderResponse(output=f"SUSPICIOUS\t{selected['_SourceRef']}\tFlagged source observation.\nEND")
        assert stage == "assessment"
        if "\nSaved item:\n" in request.prompt:
            packet = json.loads(request.prompt.split("\nSaved item:\n")[1])
            assert packet["evidence"] == rows[1] and packet["scope"] == saved_before_assessment["scope"]
            return ProviderResponse(output=json.dumps({
                "disposition": "finding", "priority": "high", "rationale": "Prompt investigation is warranted.",
                "detail": "The saved row includes the original nested values.",
            }))
        path, = case.rglob("flagged-items/*.json")
        item = json.loads(path.read_bytes())
        assert item["evidence"] == rows[1] and item["kind"] == "SUSPICIOUS"
        packet = request.prompt.split("\nFlagged evidence (one JSON object per row):\n", 1)[1]
        assigned, = map(json.loads, packet.splitlines())
        assert assigned["ref"] == item["ref"] and assigned["fields"] == rows[1]
        locator = item["scope"]
        assert (locator["client_id"], locator["flow_id"], locator["artifact"], locator["source"],
                locator["source_row_number"]) == (CLIENT, FLOW, base, source, 2)
        saved_before_assessment.update(item)
        ref = item["ref"]
        return ProviderResponse(output="\n".join([
            "RESULT\tfindings", "FINDING\tF1\thigh\tExecution\tObserved selected detection.",
            "PRIORITY\tF1\thigh\tPrompt investigation is warranted.", f"EVIDENCE\tF1\t{ref}", "END",
        ]))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    api = SourceAPI(base, rows)
    config = execution.route.config_file
    args = command.build_parser().parse_args(["--id", "fixture", "--client", CLIENT,
                                              "--synthesis", "none", "--ai-config-file", config])
    args.existing_only = True
    args.flow_id = FLOW
    result = asyncio.run(command.run_analysis_async(api, args, policy=policy, limits=resolve_analysis_limits({})))
    assert stages == ["triage", "assessment"], result["analysis_result"]["limitations"]
    directory = Path(result["flagged_items_dir"])
    source_files = list(directory.glob("*.json"))
    assert len(source_files) == 1 and source_files[0].stem == saved_before_assessment["item_id"]
    original = source_files[0].read_bytes()
    query_count = len(api.result_queries)
    assert query_count == 1
    assert cli.main(["reassess", "--from", str(directory), "--item", source_files[0].stem,
                     "--ai-config-file", config, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    replay, = report["results"]
    assert replay["assessment"]["priority"] == "high" and replay["item_id"] == source_files[0].stem
    assert stages == ["triage", "assessment", "assessment"]
    assert len(api.result_queries) == query_count and source_files[0].read_bytes() == original


def test_split_projection_resolves_only_present_fields_without_changing_source_rows():
    row = {"Rule": {"Name": "native"}, "Empty": None, "Values": {"Zero": 0, "Enabled": False},
           "Literal.Key": "literal", "Literal": {"Key": "nested"}, "Other": "out of scope"}
    fields = ["Rule.Name", "Rule.Missing", "Data.Value", "Values.Zero", "Values.Enabled", "Literal.Key"]
    projected, = host.triage_projection_rows([row], fields, ["Data.Value AS Empty"])
    assert projected == {**row, "Rule.Name": "native", "Data.Value": None, "Values.Zero": 0, "Values.Enabled": False}
    assert "Rule.Missing" not in projected and projected["Literal.Key"] == "literal"
    assert "Rule.Name" not in row and "Data.Value" not in row
