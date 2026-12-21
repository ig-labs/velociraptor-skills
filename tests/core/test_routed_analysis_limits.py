from dataclasses import replace
from types import SimpleNamespace

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet
from vraptor.analyze import limits as policy
from vraptor.paths import EnvironmentLayer, RepositoryEnvironment


def profile(name, input_tokens, output_tokens, evidence_tokens):
    return ResolvedAgentExecution(ResolvedAgentRoute(
        provider="openai", protocol="responses", model="synthetic", execution_profile=name,
        analysis_profile={"max_input_tokens": input_tokens, "max_output_tokens": output_tokens,
                          "max_analysis_item_tokens": evidence_tokens},
    ))


def test_distinct_route_envelopes_preserve_chunk_identity(monkeypatch):
    empty = EnvironmentLayer("synthetic", "", {})
    monkeypatch.setattr(policy, "repository_environment", lambda _: pytest.fail("reread the operation environment"))
    chunk = profile("triage", 120_000, 32_000, 70_000)
    assess = profile("assessment", 180_000, 45_000, 130_000)
    final = profile("report", 240_000, 60_000, 170_000)
    default = profile("fallback", 170_000, 32_000, 95_000)
    routes = {"high-volume": chunk, "reasoning": assess, "synthesis": final, "planner": final}
    process = EnvironmentLayer("process", "", {"AI_SKILLS_MAX_ANALYSIS_ITEM_ROWS": "15"})
    environment = RepositoryEnvironment(process, empty, empty)
    operation = replace(default, route_set=RouteSet(default, routes, True, budget_environment=environment))

    limits = policy.AnalysisLimits().with_routes(operation)
    assert limits.with_routes(operation) is limits
    assert limits.as_dict() == policy.resolve_analysis_limits(environment_layers=environment, execution=chunk).as_dict()
    assert limits.for_route("synthesis").maximum_analysis_item_rows == 15
    assert limits.identity() == limits.for_route("high-volume").identity()
    assert limits.for_route("planner") is limits.for_route("synthesis")
    assert limits.for_route("").maximum_evidence_tokens_per_item == 95_000
    assert limits.for_route("reasoning").maximum_evidence_tokens_per_item == 130_000
    assert limits.runtime_limits_by_route()["reasoning"].maximum_output_tokens == 45_000
    assert limits.runtime_limits_by_route()["synthesis"].maximum_input_tokens == 240_000

    revised = replace(operation, route_set=replace(operation.route_set, routes={**routes, "synthesis": assess}))
    assert policy.AnalysisLimits().with_routes(revised).identity() == limits.identity()
    assert not policy.AnalysisLimits().with_routes(default).by_route


def test_artifact_groups_agree_on_limits_within_each_route():
    observed = {}
    chunk = policy.AnalysisLimits().runtime_limits()
    synthesis = replace(chunk, maximum_output_tokens=32_000)
    for name, expected in [("high-volume", chunk), ("reasoning", synthesis), ("reasoning", synthesis)]:
        task = SimpleNamespace(metadata={"analysis_routing": {"route": name}})
        policy.check_shared_runtime_limits(observed, task, expected, routed=True, scope="Hunt")
    with pytest.raises(RuntimeError, match="incompatible analyst runtime limits for route 'reasoning'"):
        policy.check_shared_runtime_limits(observed, task, chunk, routed=True, scope="Hunt")


def test_resolved_route_budgets_snapshot_allowlisted_environment(tmp_path, monkeypatch):
    from vraptor.agent.config import resolve_route_set

    path = tmp_path / "analysts.toml"
    path.write_text(
        'schema_version = 2\n[selection]\ndefault_profile = "fast"\n'
        '[routing]\nsynthesis = "review"\n'
        '[profiles.fast]\nprovider = "openai"\nmodel = "triage-fixture"\n'
        '[profiles.review]\nprovider = "openai"\nmodel = "review-fixture"\n'
    )
    variable = "AI_SKILLS_MAX_ANALYSIS_ITEM_ROWS"
    routes = resolve_route_set(
        cli_values={"config_file": str(path)}, repo_root=tmp_path,
        process_environment={
            "HOME": str(tmp_path), variable: "7", "OPENAI_API_KEY": "private-fixture",
        },
    )
    assert dict(routes.budget_environment.process.values) == {variable: "7"}
    monkeypatch.setenv(variable, "9")
    first = routes.analysis_limits
    assert first.for_route("reasoning").maximum_analysis_item_rows == 7
    assert routes.analysis_limits is first
