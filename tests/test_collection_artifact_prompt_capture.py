"""Unlimited prompt inspection across real Autoruns and DetectRaptor collection routes."""

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from vraptor import cli
from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.agent.runtime import AgentResult
from vraptor.analyze import command, triage_mode
from vraptor.analyze import limits as analysis_limits
from vraptor.autoruns import golden


@pytest.mark.parametrize(("stage", "output"), [
    ("triage", "END\n"),
    ("chunk", "RESULT\tno_reportable_findings\nEND\n"),
])
def test_collect_analyze_zero_captures_all_autoruns_residual_and_detectraptor_chunks(
    tmp_path, monkeypatch, capsys, stage, output,
):
    if stage == "chunk":
        monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    else:
        monkeypatch.delenv(triage_mode.ENV_KEY, raising=False)
    autoruns = "IG.Windows.Sysinternals.Autoruns"
    detectraptor = "DetectRaptor.Windows.Detection.Evtx"
    known = {"Category": "Services", "ImagePath": r"C:\Vendor\golden-fixture.exe",
             "LaunchString": "golden-fixture.exe /service", "Signer": "Fixture"}
    database = tmp_path / "golden.sqlite"
    golden.promote_records(database, [known])
    rows = {
        autoruns: [known] + [
            {"Category": "Services", "ImagePath": rf"C:\Temp\residual-{i:02d}.exe",
             "LaunchString": f"residual-{i:02d}.exe /service", "Signer": ""}
            for i in range(12)
        ],
        detectraptor: [
            {"EventTime": "2026-01-01T00:00:00Z", "Channel": "Security", "EventID": 4624,
             "Detection": "Synthetic detection", "Evidence": f"evtx-fixture-{i:02d}"}
            for i in range(12)
        ],
    }
    flows = {autoruns: "F.autoruns", detectraptor: "F.detectraptor"}
    payload = {
        "investigation_id": "FIXTURE", "hostname": "fixture-host", "client_id": "C.fixture",
        "request_id": "fixture-request", "target_collection_type": "custom",
        "requested_artifacts": list(rows), "all_artifacts_expected_complete": True,
        "artifact_flows": [
            {"artifact": artifact, "artifact_name": artifact, "flow_id": flow_id,
             "flow_state": "FINISHED", "total_rows": len(rows[artifact]),
             "available_result_components": [artifact], "matching_flow_found": True, "is_finished": True}
            for artifact, flow_id in flows.items()
        ],
    }

    def query(_file, env, **_kwargs):
        assert env["ClientId"] == payload["client_id"]
        assert env["FlowId"] == flows[env["ArtifactName"]]
        return rows[env["ArtifactName"]]

    exchanges = {}

    def execute(task, **_kwargs):
        assert task.metadata["stage"] == stage
        exchanges[task.task_id] = task.prompt.encode()
        return AgentResult(task_id=task.task_id, status="succeeded", output=output, output_file="",
                           events_file="", manifest_file="", elapsed_seconds=0.01)

    context = SimpleNamespace(case_root=tmp_path, engagement_id="FIXTURE", server_profile="fixture",
                              api_client=tmp_path / "api.yaml", state_path=tmp_path / "engagement.json")
    api = MagicMock()
    api.__enter__.return_value = SimpleNamespace(org_id="root", query_file=query)
    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **kw: api)
    monkeypatch.setattr(command.engagement_context, "resolve", lambda *a, **kw: context)
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(command, "start_collection", lambda *a, **kw: ("fixture-host", payload, "reused_existing_flows", None))
    limits = replace(analysis_limits.resolve_analysis_limits({}), maximum_evidence_tokens_per_item=220)
    monkeypatch.setattr(command.analysis_limits, "resolve_analysis_limits", lambda *a, **kw: limits)
    spec = ResolvedAgentExecution(route=ResolvedAgentRoute(
        provider="openai", model="fixture-model", protocol="responses", max_concurrency=2,
    ))
    monkeypatch.setattr(command, "resolve_agent_execution", lambda *a, **kw: spec)
    runner = Mock()
    runner.run.side_effect = execute
    monkeypatch.setattr(command, "create_agent_runner", lambda *a, **kw: runner)

    code = cli.main(["collect", "analyze", "--artifact", autoruns, "--artifact", detectraptor,
                     "--id", "FIXTURE", "--case-root", str(tmp_path), "--client", "C.fixture",
                     "--autoruns-golden-db", str(database), "--debug-chunk-prompts", "0",
                     "--synthesis", "none", "--format", "json", "--no-progress"])
    captured = capsys.readouterr()
    assert code == 0, captured
    summary = json.loads(captured.out)["debug_chunk_prompts"]
    assert summary["capture_all"] is True and summary["requested_limit"] == 0
    assert summary["rendered_count"] == summary["saved_count"] == summary["response_count"] == len(exchanges)
    directory = Path(summary["directory"])
    manifest = json.loads((directory / "manifest.json").read_bytes())
    assert {p["task_id"] for p in manifest["prompts"]} == set(exchanges)
    for artifact, flow_id in flows.items():
        parts = [part for part in manifest["prompts"] if part["artifact"] == artifact]
        assert len(parts) > 1
        assert sum(part["row_count"] for part in parts) == 12
        for part in parts:
            aliases = list(part["source_aliases"].values())
            assert [(item["client_id"], item["flow_id"], item["artifact"]) for item in aliases] == [
                ("C.fixture", flow_id, artifact)
            ]
            attempt, = part["attempts"]
            assert attempt["validation_status"] == "accepted"
            prompt = (directory / attempt["prompt_file"]).read_bytes()
            assert prompt == exchanges[part["task_id"]]
            assert b"golden-fixture.exe" not in prompt
            assert (b"residual-" if artifact == autoruns else b"evtx-fixture-") in prompt
            assert (directory / attempt["response_file"]).read_bytes() == output.encode()
