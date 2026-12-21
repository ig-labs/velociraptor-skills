"""Verify native non-EVTX DetectRaptor records through hunt triage and selected replay."""
import json
from types import SimpleNamespace

import pytest

from test_flow_analysis import FakeFlowApi, flow_row
from test_hunt_flagged_source_vql import execute_vql
from test_p2_hunt_runtime import CONTROL, SIGNAL, install_model
from test_tiered_routing_parity import model_profile as model_profile
from vraptor import cli
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import coordinator, flagged_items, flow_runtime
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.api import VeloApiClient
from vraptor.artifacts.policy import load_artifact_policy


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_non_evtx_hunt_sources_persist_before_assessment_and_replay(model_profile, monkeypatch, tmp_path, capsys):
    _, execution, *_ = model_profile
    monkeypatch.setenv("TEST_KEY", "synthetic")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    policy = load_artifact_policy(environ={})
    sources = sorted(artifact for artifact in policy.profiles
                     if artifact.startswith("DetectRaptor.") and artifact != flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT)
    selected = sorted({artifact.split("/")[0] for artifact in sources})
    expected = {}
    inventory = []
    rows = {}
    for artifact in sources:
        flow = f"F.{len(inventory) + 1}"
        target = ("C.fixture", flow)
        native = flow_row(*target, artifact=artifact)
        native["Flow"]["total_collected_rows"] = 2
        inventory.append(native)
        expressions = policy.profiles[artifact]["review"]["live_vql_select"]
        field = {
            "DetectRaptor.Windows.Detection.LolRMM/Processes": "Event.ProcessName",
            "DetectRaptor.Windows.Detection.LolRMM/ResolvedDomains": "Event.DNSName",
            "DetectRaptor.Windows.Detection.BinaryRename": "VersionInformation.OriginalFilename",
            "DetectRaptor.Windows.Detection.Webhistory": "ArtifactData.URL",
        }.get(artifact, next(iter(expressions), "OSPath").split(" AS ")[0])
        rows[artifact] = []
        for label in (CONTROL, SIGNAL):
            columns = {expr.split(" AS ")[0].split(".")[0]: None for expr in expressions}
            parent, _, nested = field.partition(".")
            columns[parent] = {nested: label, "Tags": [False, None]} if nested else label
            row = {**columns, "NativeExtra": {"scope": artifact, "order": [0, None, False]}}
            rows[artifact].append({**row, "ClientId": target[0], "FlowId": flow})
        expected[artifact] = rows[artifact][-1]

    class SourceAPI(FakeFlowApi):
        def query_batches_with_metadata(self, vql, env, **kwargs):
            artifact = env["ArtifactName"]
            if policy.profiles[artifact]["review"]["live_vql_select"]:
                assert "_value AS _AnalysisNativeRow" in vql
            query = vql.replace("hunt_results(hunt_id=HuntId, artifact=ArtifactName)",
                                "foreach(row=parse_json_array(data=FixtureRows))")
            assert query != vql
            self.result_queries.append(artifact)
            batch = execute_vql(tmp_path, query, {**env, "FixtureRows": json.dumps(rows[artifact])})
            sizes = [len(json.dumps(row).encode()) for row in batch]
            yield SimpleNamespace(rows=batch, row_count=len(batch), payload_bytes=sum(sizes), max_row_bytes=max(sizes))

    api = SourceAPI(inventory, {})
    root = tmp_path / "H.detectors"
    directory = root / "analysis" / "flagged-items"
    saved = {}

    def before_assessment(ref):
        entry, = (item for item in flagged_items.list_items(directory) if item["ref"] == ref)
        item = flagged_items.load_item(directory, entry["item_id"])
        scope = item["scope"]
        artifact = scope["artifact"]
        assert item["evidence"] == expected[artifact]
        assert (scope["org_id"], scope["hunt_id"], scope["source"], scope["source_row_number"]) == (
            "root", root.name, "hunt_results", 2,
        )
        assert (scope["client_id"], scope["flow_id"]) == (expected[artifact]["ClientId"], expected[artifact]["FlowId"])
        assert item["kind"] == "SUSPICIOUS"
        assert artifact not in saved
        saved[artifact] = item

    calls, _ = install_model(monkeypatch, "dismiss", before_assessment=before_assessment)
    receipt = coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id=root.name, hunt_state="FINISHED", selected_artifacts=selected,
        reported_result_rows=len(inventory) * 2, target_execution_coverage="complete",
        question="Review the supplied records.", hunt_root=root, synthesis_mode="none",
        spec=execution, limits=resolve_analysis_limits({}, execution=execution), policy_snapshot=policy,
    )
    assert receipt["accounted_row_count"] == len(inventory) * 2
    assert saved.keys() == expected.keys()
    assert len(list(directory.glob("*.json"))) == len(expected)
    for artifact, record in saved.items():
        prompts = {stage: prompt for stage, _, prompt in calls if record["ref"] in prompt}
        assert prompts.keys() == {"triage", "assessment"}
        if policy.profiles[artifact]["review"]["live_vql_select"]:
            assert "NativeExtra" not in prompts["triage"]
        packet = json.loads(prompts["assessment"].split("Flagged evidence (one JSON object per row):\n")[1])
        assert packet["field_scope"] == "returned_source_row"
        assert packet["ref"] == record["ref"]
        assert packet["fields"] == record["evidence"] == expected[artifact]
        assert CONTROL not in prompts["assessment"]
    assert sorted(api.result_queries) == sorted(expected)

    # Use a named source: the sibling Processes record is also in this store,
    # so this exercises isolation as well as exact source and data retention.
    selected_item = saved["DetectRaptor.Windows.Detection.LolRMM/ResolvedDomains"]
    replayed = []

    async def replay(adapter, request, **kwargs):
        assert (adapter.configuration.model, request.metadata["stage"]) == ("fixture-assess", "assessment")
        record = json.loads(request.prompt.split("\nSaved item:\n")[1])
        assert record["evidence"] == selected_item["evidence"] and record["scope"] == selected_item["scope"]
        replayed.append(record["item_id"])
        return ProviderResponse(output=json.dumps({"disposition": "finding", "priority": "high",
                                                  "rationale": "Review the recorded event.", "detail": "Inspect its source."}))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", replay)
    monkeypatch.setattr(VeloApiClient, "__init__", lambda *a, **kw: pytest.fail("Replay queried Velociraptor"))
    assert cli.main(["reassess", "--from", str(directory), "--item", selected_item["item_id"],
                     "--ai-config-file", execution.route.config_file, "--format", "json"]) == 0
    assert replayed == [selected_item["item_id"]]
    result, = json.loads(capsys.readouterr().out)["results"]
    assert result["assessment"]["priority"] == "high"
