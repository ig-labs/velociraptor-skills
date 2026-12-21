"""Legacy analysis contract from bb281f8, with explicit hunt review coverage."""

import argparse
import asyncio
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_collection_analysis_runtime import payload, profiles, synthesis_output
from test_flow_analysis import FakeFlowApi, flow_row
from vraptor.agent.config import resolve_agent_execution
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import command, coordinator, host, runtime
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import build_artifact_policy

pytestmark = pytest.mark.usefixtures("legacy_analysis")


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def json_digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def assert_route_metadata(analyst):
    routes = analyst["analysis_routes"]
    assert {name: row["model"] for name, row in routes.items()} == {
        "high-volume": "fixture-model",
        "reasoning": "fixture-assess",
        "synthesis": "fixture-final",
        "planner": "fixture-model",
    }
    for row in routes.values():
        assert not ({"api_key", "default_headers", "credential_variable", "credential_binding"} & row.keys())
    assert "synthetic-key-for-parity" not in json.dumps(routes)


@pytest.fixture
def model_profile(tmp_path, monkeypatch, request):
    routed = request.param
    profile = tmp_path / "analyst.toml"
    settings = (
        'schema_version = 2\n[selection]\ndefault_profile = "triage"\n'
        '[profiles.triage]\nprovider = "openai"\nmodel = "fixture-model"\n'
        'transport = "api"\napi_key_env = "TEST_KEY"\nmax_concurrency = 2\n'
    )
    if routed:
        settings += 'max_input_tokens = 160000\nmax_output_tokens = 36000\n'
        for name, budget in (("assess", 40000), ("final", 44000)):
            settings += (
                f'[profiles.{name}]\nprovider = "openai"\nmodel = "fixture-{name}"\n'
                f'transport = "api"\napi_key_env = "TEST_KEY"\nmax_input_tokens = 160000\n'
                f'max_output_tokens = {budget}\nmax_concurrency = 2\n'
            )
        settings += '[routing]\nhigh-volume = "triage"\nreasoning = "assess"\nsynthesis = "final"\n'
    profile.write_text(settings)
    execution = resolve_agent_execution(
        repo_root=tmp_path,
        cli_values={"config_file": str(profile)},
        process_environment={"TEST_KEY": "synthetic-key-for-parity"},
    )
    prompts = {}
    targets = {}

    async def respond(adapter, request, **kwargs):
        stage = request.metadata["stage"]
        targets.setdefault(stage, set()).add((adapter.configuration.model, request.max_output_tokens))
        prompts.setdefault(stage, []).append(sha256(request.prompt.encode()))
        if stage == "chunk":
            output = "RESULT\tno_reportable_findings\nEND"
            if "\nArtifact: Artifact.One\n" in request.prompt:
                output = (
                    "RESULT\tfindings\nFINDING\tF1\thigh\tExecution\tSynthetic execution.\n"
                    "EVIDENCE\tF1\tS0001-R1\nEND"
                )
        elif stage == "hunt-synthesis":
            output = (
                "ANSWER\nSynthetic execution observed.\nFINDINGS\n"
                "FINDING\tM1\thigh\tExecution\tSynthetic execution.\nEVIDENCE\tM1\tS0001-R1\n"
                "RELEVANT_CONTEXT\nNone.\nLIMITATIONS\nNone.\nFOLLOW_UP\nNone.\nEND"
            )
        else:
            output = synthesis_output(request)
        return ProviderResponse(output=output)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    return routed, execution, prompts, targets


@pytest.mark.parametrize("model_profile", [False, True], indirect=True, ids=["legacy", "routed"])
def test_host_execution_parity(model_profile, tmp_path, monkeypatch):
    routed, execution, prompts, targets = model_profile
    limits = replace(resolve_analysis_limits({}, execution=execution), maximum_evidence_tokens_per_item=150)
    policy = build_artifact_policy(profiles=profiles(1))
    rows = [{"When": f"2026-08-10T00:0{i}:00Z", "Command": "x " * 90} for i in range(2)]
    plan, chunks = host.build_analysis_workload(
        object(), payload(1, len(rows)), limits=limits, collection_type="triage",
        profiles=profiles(1), query_rows=lambda *_: rows,
    )
    run = asyncio.run(runtime.execute_analysis_workload_async(
        plan=plan, chunk_csv=chunks, question="Assess", spec=execution,
        workdir=tmp_path, output_dir=tmp_path / "agent",
    ))
    assert run["status"] == "complete"
    if routed:
        assert_route_metadata(run["analyst_agent"])
        assert targets == {
            "chunk": {("fixture-model", 36000)},
            "artifact-synthesis": {("fixture-assess", 40000)},
            "host-synthesis": {("fixture-final", 44000)},
        }
        return
    # Isolate the identity algorithm from unrelated updates to bundled resources.
    resource = tmp_path / "synthetic-resource"
    resource.write_bytes(b"synthetic profile")
    monkeypatch.setattr(command.collection_analysis_profiles, "RESOURCE_PATH", resource)
    cache_key = command.analysis_cache_identity(
        argparse.Namespace(autoruns_golden_db=tmp_path / "missing.db"), question="Assess",
        spec=execution, limits=limits, policy=policy,
    )
    observed = {
        "prompts": {stage: sorted(digests) for stage, digests in prompts.items()},
        "artifact_results": json_digest(run["artifact_results"]),
        "host_result": json_digest(run["host_result"]),
        "cache_key": cache_key,
    }
    assert observed == {
        "prompts": {
            "chunk": [
                "3a32967a752203e29b930e6cce56c1adf6dd15ba62e51a38326f221c7fba40a1",
                "70a8996e9f95e99be32375286c885aec26290e6b708f7d65238ec94109ac89f5",
            ],
            "artifact-synthesis": ["454f1b2d4ef18e99acf5bf1f9c8cfe7c812ac820d8eb9e3a8d2870eb9b5602b2"],
            "host-synthesis": ["f481cb45173c0cb05c28a9927254e32a4c2badf949a1564f008b63b82ec9e26b"],
        },
        "artifact_results": "95466133472c96c918a06af5674fbaa55ee7ca8109c833bf710430af496ca9c2",
        "host_result": "34a86f605494607cb007784b4f611fe260759ee433fb7029018349b29e7ce01f",
        "cache_key": "0aa3e5e369cce385511fa78c4918b7a7c68c40e14fde9c7dd4a3f620b37e74be",
    }


@pytest.mark.parametrize("model_profile", [False, True], indirect=True, ids=["legacy", "routed"])
def test_hunt_execution_parity(model_profile, tmp_path, monkeypatch):
    monkeypatch.setattr(coordinator.flow_analysis, "now_utc", lambda: "2026-08-13T10:00:01Z")
    routed, execution, prompts, targets = model_profile
    names = ["Artifact.One", "Artifact.Two"]
    api = FakeFlowApi(
        [flow_row("C.1", "F.1", artifact=names[0]), flow_row("C.2", "F.2", artifact=names[1])],
        {("C.1", "F.1"): [{"Value": "first"}], ("C.2", "F.2"): [{"Value": "second"}]},
    )
    result = coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id="H.1", hunt_state="STOPPED", reported_result_rows=2,
        target_execution_coverage="complete", selected_artifacts=names, question="Assess",
        response_depth="standard", hunt_root=tmp_path / "H.1", spec=execution,
        limits=resolve_analysis_limits({}, execution=execution),
        policy_snapshot=build_artifact_policy(profiles={}),
    )
    state = json.loads(Path(result["analysis_state_file"]).read_bytes())
    assert result["synthesis_status"] == "complete"
    if routed:
        assert_route_metadata(state["analyst_agent"])
        assert targets == {
            "chunk": {("fixture-model", 36000)},
            "hunt-synthesis": {("fixture-final", 44000)},
        }
        return
    observed = {
        "prompts": {stage: sorted(digests) for stage, digests in prompts.items()},
        "hunt_result": json_digest(state["checkpoint"]["result"]),
        "analysis_id": state["analysis_id"],
        "report": sha256(Path(result["analysis_memory_file"]).read_bytes()),
    }
    assert observed == {
        "prompts": {
            "chunk": [
                "63c10459ef4052c92ba6622f2fda271a2bec92ebb3546b584cfe578ef94a7a25",
                "ab6c71f4338c3849191803623b999018c53667f6ab0c57e4df3e8ec8f459c40b",
            ],
            "hunt-synthesis": ["fa9d2c454cb3c72c7c2fb9c23260000d8a0cf040798d1aaab6dbd5912a08e8ee"],
        },
        "hunt_result": "8e38d0646f3e7bfa2d2f964c1248f0d98035bf026c986ce4fed2da77fc7b5147",
        "analysis_id": "analysis-v1-00ad64528811d5a2931d0d75182c5fc2",
        # Reports separate hunt rows, scoped rows/chunks and automated review from endpoint coverage.
        "report": "608ba05a0c87a2d11fa9db26ce76bc2dae1c526f7779c036005356262eac2643",
    }


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_host_operation_dispatches_with_configured_limits(model_profile, tmp_path, monkeypatch):
    _routed, execution, _prompts, targets = model_profile
    rows = [{"When": str(i), "Command": "fixture process " * 32} for i in range(4)]
    observation = payload(rows=len(rows))
    observation.update(target_collection_type="triage", all_artifacts_expected_complete=True)
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(command, "start_collection", lambda *_a, **_kw: (
        observation["hostname"], observation, "resumed_saved_request", None
    ))
    monkeypatch.setenv("TEST_KEY", "synthetic-key-for-parity")
    monkeypatch.setenv("AI_SKILLS_MAX_ANALYSIS_ITEM_TOKENS", "140")
    args = command.build_parser().parse_args([
        "--id", observation["investigation_id"], "--client", observation["client_id"],
        "--request-id", observation["request_id"], "--synthesis", "full", "--no-autoruns-golden",
        "--ai-config-file", execution.route.config_file,
    ])
    result = asyncio.run(command.run_analysis_async(
        SimpleNamespace(query_file=lambda *_a, **_kw: rows), args,
        policy=build_artifact_policy(profiles=profiles(1)), limits=resolve_analysis_limits({}),
    ))
    assert result["status"] == "complete", result["analysis_result"]
    assert targets == {
        "chunk": {("fixture-model", 36000)},
        "artifact-synthesis": {("fixture-assess", 40000)},
        "host-synthesis": {("fixture-final", 44000)},
    }
