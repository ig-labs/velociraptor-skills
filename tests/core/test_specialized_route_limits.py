"""Synthetic stack and Autoruns reviews exercise both routed passes."""

import csv
import io
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet, resolve_agent_execution
from vraptor.analyze import coordinator, stack_review, triage_mode
from vraptor.autoruns import ai_review
from vraptor.common import token_budget


@pytest.fixture
def execution():
    def profile(model, input_tokens, concurrency):
        return ResolvedAgentExecution(route=ResolvedAgentRoute(
            provider="openai", protocol="responses", model=model,
            max_concurrency=concurrency,
            analysis_profile={"max_input_tokens": input_tokens, "max_output_tokens": 128},
        ))

    triage = profile("fixture-triage", 200, 3)
    assess = profile("fixture-assess", 4000, 1)
    bindings = {"high-volume": triage, "reasoning": assess, "synthesis": assess, "planner": assess}
    return replace(assess, route_set=RouteSet(assess, bindings, configured=True))


def test_stack_review_uses_each_pass_budget_and_model(execution, tmp_path):
    groups = [{"group_id": f"g{i}", "artifact": "Fixture.Artifact", "count": 1} for i in range(35)]
    sizes = []

    def respond(*, prompt, **_):
        payload = prompt.rsplit("CSV:\n", 1)[1]
        sizes.append(token_budget.estimate_tokens(payload, "o200k_base"))
        rows = list(csv.DictReader(io.StringIO(payload)))
        lines = []
        if "GroupId" in rows[0]:
            lines = [f"ASSESSMENT\t{row['GroupId']}\tnotable\tlow\tFixture.\tReview source."
                     for row in rows]
        return "\n".join([*lines, "END"]), {}

    options = dict(execution=execution, workdir=tmp_path, question="Review", executor=respond,
                   maximum_evidence_tokens=1500)
    first = stack_review.review_streaming_groups(groups, **options)["manifest"]
    assert first["model"] == "fixture-triage"
    assert first["maximum_evidence_tokens"] == 140
    assert first["max_concurrency"] == 3
    assert first["part_count"] > 1 and max(sizes) <= 140

    sizes.clear()
    second = stack_review.review_enriched_groups(groups, **options)["manifest"]
    assert second["model"] == "fixture-assess"
    assert 140 < max(sizes) <= 1500
    assert second["part_count"] < first["part_count"]


@pytest.mark.parametrize(("stage", "legacy"), [
    ("autoruns-classification", False),
    ("autoruns-focused-review", False),
    ("autoruns-focused-review", True),
])
def test_autoruns_parts_use_selected_profile(execution, tmp_path, stage, legacy, monkeypatch):
    if legacy:
        monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    rows = [{"ImagePath": f"tool-{i}.exe", "LaunchString": f"tool-{i}.exe -x",
             "Signer": "fixture", "ExampleCategory": "Logon", "Total": 1} for i in range(30)]
    manifest = ai_review.classify_streaming_rows(
        rows, workdir=tmp_path, stage=stage, execution=execution,
        maximum_evidence_tokens=1000, executor=lambda **_: ("END", {}),
    )["manifest"]
    if legacy:
        assert manifest["model"] == "fixture-assess"
        assert manifest["maximum_evidence_tokens"] == 1000
        assert manifest["max_concurrency"] == 1
        assert manifest["part_count"] == 1
    else:
        assert manifest["model"] == "fixture-triage"
        assert manifest["maximum_evidence_tokens"] == 140
        assert manifest["max_concurrency"] == 3
        assert manifest["part_count"] > 1
        assert manifest["assessment_model"] == "fixture-assess"
        assert manifest["assessment_maximum_evidence_tokens"] == 1000
        assert manifest["assessment_max_concurrency"] == 1


def test_consolidation_cache_tracks_effective_reasoning_limits(tmp_path):
    config = tmp_path / "agents.toml"
    config.write_text(
        'schema_version = 2\n[selection]\ndefault_profile = "assess"\n'
        '[routing]\nreasoning = "assess"\n'
        '[profiles.assess]\nprovider = "openai"\nmodel = "fixture-assess"\n'
        '[profiles.summary]\nprovider = "openai"\nmodel = "fixture-summary"\n'
    )
    execute = Mock(return_value=SimpleNamespace(
        status="succeeded", output="GROUP\tG1\tExample\nSOURCE\tG1\tS1\nEND", error="",
    ))
    state = {"findings": [{"artifact": "Fixture.Test", "summary": "Example"}]}

    def consolidate(output_limit, synthesis_profile="summary"):
        spec = resolve_agent_execution(
            cli_values={"config_file": str(config)}, repo_root=tmp_path,
            process_environment={
                "HOME": str(tmp_path), "OPENAI_API_KEY": "fixture-key",
                "AI_SKILLS_MAX_OUTPUT_TOKENS": str(output_limit),
                "AI_SKILLS_ROUTE_SYNTHESIS_PROFILE": synthesis_profile,
            },
        )
        assert spec.route_set.analysis_limits.for_route("reasoning").maximum_output_tokens == output_limit
        manager = coordinator.consolidate_specialized_findings(
            state, question="Review", execute=execute, spec=spec,
        )["manager"]
        return manager["cache_hit"]

    assert not consolidate(4000)
    assert not consolidate(8000)
    assert consolidate(8000)
    assert consolidate(8000, synthesis_profile="assess")
    assert execute.call_count == 2


def test_unrouted_split_consolidation_cache_tracks_question(monkeypatch):
    spec = ResolvedAgentExecution(route=ResolvedAgentRoute(
        provider="openai", protocol="responses", model="fixture-assess",
    ))
    execute = Mock(return_value=SimpleNamespace(
        status="succeeded", output="GROUP\tG1\tExample\nSOURCE\tG1\tS1\nEND", error="",
    ))
    state = {"findings": [{"artifact": "Fixture.Test", "summary": "Example"}]}

    def consolidate(question):
        return coordinator.consolidate_specialized_findings(
            state, question=question, execute=execute, spec=spec,
        )["manager"]

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    legacy = consolidate("Review execution")
    assert legacy["identity"] == "3c32afedacaa2f5a7fcf95e15add1fbba1359d1f4cd65491be8500ea30d7ba75"
    assert consolidate("Review persistence")["cache_hit"]

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    assert not consolidate("Review execution")["cache_hit"]
    assert consolidate(" Review execution ")["cache_hit"]
    assert not consolidate("Review persistence")["cache_hit"]
    assert execute.call_count == 3
