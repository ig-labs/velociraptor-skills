"""Route dispatch, shared clients, runtime budgets and provider concurrency."""

import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock, Mock

import pytest

from vraptor.agent import factory, runtime
from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet
from vraptor.analyze.limits import AnalysisLimits


def bindings():
    def member(profile):
        return ResolvedAgentExecution(ResolvedAgentRoute(
            "openai", profile, "responses", execution_profile=profile, max_concurrency=1,
        ))

    default = member("default")
    triage = member("triage")
    assessment = member("assessment")
    return RouteSet(default=default, configured=True, routes={
        "high-volume": triage, "reasoning": assessment, "synthesis": assessment,
        "planner": assessment,
    })


def request(route):
    metadata = {"analysis_routing": {"route": route}} if route else {}
    return runtime.AgentRequest("example", "Synthetic prompt", "output.txt", metadata)


def test_dispatch_reuse_capability_intersection_and_close(tmp_path):
    routes = bindings()
    created = {}

    def build(execution):
        runner = AsyncMock()
        runner.run.return_value = execution.model
        runner.capabilities = Mock(return_value=runtime.ProviderCapabilities(
            json_mode=execution is not routes.default, structured_output=True,
            request_output_token_limit=execution.model != "assessment",
        ))
        created[execution.model] = runner
        return runner

    async def run():
        runner = factory.RoutedRunner(routes, build, strict_routes=True)
        assert not created
        kwargs = dict(
            workdir=tmp_path, output_dir=tmp_path, progress_callback=Mock(),
            cancellation=runtime.CancellationToken(), replace_existing=True,
        )
        for route in ("reasoning", "synthesis", "planner"):
            task = request(route)
            assert await runner.run(task, **kwargs) == "assessment"
            created["assessment"].run.assert_awaited_with(task, **kwargs)
        assert list(created) == ["assessment"]
        assert await runner.run(request("high-volume"), **kwargs) == "triage"
        caps = runner.capabilities()
        assert caps.structured_output and not caps.json_mode and not caps.request_output_token_limit
        created["triage"].close.side_effect = ValueError("close failed")
        with pytest.raises(ValueError, match="close failed"):
            await runner.close()
        await runner.close()
        for backend in created.values():
            backend.close.assert_awaited_once()
        with pytest.raises(RuntimeError, match="closed"):
            await runner.run(request("reasoning"), **kwargs)

    asyncio.run(run())


@pytest.mark.parametrize("route", [None, "unrecognized", ["malformed"]])
def test_invalid_route_rejected_by_strict_runner_and_logged_on_fallback(route, tmp_path, caplog):
    routes = bindings()
    task = request(route)
    backend = AsyncMock()

    async def run():
        build = Mock(return_value=backend)
        strict = factory.RoutedRunner(routes, build, strict_routes=True)
        with pytest.raises(ValueError, match="missing or unknown"):
            await strict.run(task, workdir=tmp_path, output_dir=tmp_path)
        build.assert_not_called()
        runner = factory.RoutedRunner(routes, build)
        await runner.run(task, workdir=tmp_path, output_dir=tmp_path)
        build.assert_called_once_with(routes.default)
        await runner.close()

    asyncio.run(run())
    assert "using the default profile" in caplog.text


@pytest.fixture
def adapters(monkeypatch):
    created = []

    def build(execution, **_kwargs):
        adapter = AsyncMock(configuration=execution)
        adapter.capabilities = Mock(return_value=runtime.ProviderCapabilities(request_output_token_limit=True))
        adapter.execute.return_value = runtime.ProviderResponse(output="OK")
        created.append(adapter)
        return adapter

    monkeypatch.setattr(factory, "adapter_for", build)
    return created


def test_factory_applies_different_request_limits_to_shared_backend(tmp_path, adapters):
    routes = bindings()
    operation = replace(routes.default, route_set=routes)
    caps = AnalysisLimits().runtime_limits()
    small = replace(caps, maximum_output_tokens=48)
    large = replace(caps, maximum_output_tokens=128)
    runner = factory.create_agent_runner(
        operation, route_limits={"reasoning": small, "synthesis": large}, persist_runtime_files=False,
    )

    async def run():
        for route, output_limit in (("reasoning", 48), ("synthesis", 128)):
            result = await runner.run(request(route), workdir=tmp_path, output_dir=tmp_path)
            assert result.status == "succeeded"
            assert result.model == "assessment"
            assert result.max_output_tokens_requested == output_limit
            assert adapters[0].execute.await_args.args[0].max_output_tokens == output_limit
        assert len(adapters) == 1
        await runner.close()

    asyncio.run(run())


@pytest.mark.parametrize("override_synthesis", [False, True])
def test_factory_uses_caller_limits_for_routes_without_an_override(tmp_path, adapters, override_synthesis):
    routes = bindings()
    review = routes.routes["synthesis"]
    capped_review = replace(review, route=replace(review.route, model_max_output_tokens=96))
    routes = replace(routes, routes={
        name: capped_review if member is review else member for name, member in routes.routes.items()
    })
    caller_limits = replace(AnalysisLimits().runtime_limits(), maximum_output_tokens=48)
    overrides = {"synthesis": replace(caller_limits, maximum_output_tokens=128)} if override_synthesis else None
    runner = factory.create_agent_runner(
        replace(routes.default, route_set=routes), limits=caller_limits, route_limits=overrides,
        persist_runtime_files=False,
    )

    async def run():
        for route, model, expected in (
            ("reasoning", "assessment", 48),
            ("synthesis", "assessment", 96 if override_synthesis else 48),
            (None, "default", 48),
            (["malformed"], "default", 48),
        ):
            result = await runner.run(request(route), workdir=tmp_path, output_dir=tmp_path)
            assert result.status == "succeeded"
            assert result.model == model
            adapter = next(adapter for adapter in adapters if adapter.configuration.model == model)
            assert adapter.execute.await_args.args[0].max_output_tokens == expected
        await runner.close()

    asyncio.run(run())


def test_configured_deployments_have_independent_provider_limits_and_cooldowns():
    routes = bindings()
    fast = routes.routes["high-volume"]
    slow = routes.routes["reasoning"]
    assert fast.base_url == slow.base_url

    async def check():
        first = await runtime._provider_gate(fast, routed_profile=True)
        second = await runtime._provider_gate(slow, routed_profile=True)
        assert first is not second
        alias = replace(slow, route=replace(slow.route, execution_profile="alias"))
        shared = await runtime._provider_gate(alias, routed_profile=True)
        assert second is shared
        await shared.rate_limited(shared.generation, 30)
        assert second.cooldown_until > first.cooldown_until
        assert second is await runtime._provider_gate(routes.routes["synthesis"], routed_profile=True)
        assert await runtime._provider_gate(fast) is await runtime._provider_gate(slow)
        await first.rate_limited(first.generation, 60)
        assert first.cooldown_until > second.cooldown_until

    asyncio.run(check())
