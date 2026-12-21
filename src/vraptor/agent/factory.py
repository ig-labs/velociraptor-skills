"""Application bootstrap for provider-neutral analyst runners."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from dataclasses import asdict, fields, replace
from pathlib import Path
from typing import Any

from vraptor.agent.config import ResolvedAgentExecution, RouteSet
from vraptor.agent.providers import adapter_for
from vraptor.agent.runtime import (
    AgentRequest,
    AgentResult,
    AgentRunner,
    AgentRuntimeLimits,
    ApiAgentRunner,
    CancellationToken,
    ProgressCallback,
    ProviderCapabilities,
    request_analysis_route,
    RetryPolicy,
    TimeoutPolicy,
    validate_spec,
)


class RoutedRunner:
    """Share one backend per named profile within an operation."""

    def __init__(
        self, route_set: RouteSet, build: Callable[[ResolvedAgentExecution], AgentRunner],
        *, strict_routes: bool = False,
    ):
        self._route_set = route_set
        self._build = build
        self._strict_routes = strict_routes
        self._runners: dict[str, AgentRunner] = {}
        self._closed = False

    def _runner(self, execution: ResolvedAgentExecution) -> AgentRunner:
        if self._closed:
            raise RuntimeError("Routed analyst runner is closed")
        profile = execution.route.execution_profile
        if profile not in self._runners:
            self._runners[profile] = self._build(execution)
        return self._runners[profile]

    async def run(
        self, request: AgentRequest, *, workdir: Path, output_dir: Path,
        progress_callback: ProgressCallback | None = None,
        cancellation: CancellationToken | None = None, replace_existing: bool = False,
    ) -> AgentResult:
        route = request_analysis_route(request)
        execution = self._route_set.routes.get(route) if route else None
        if execution is None:
            message = "Analyst request has a missing or unknown analysis route"
            if self._strict_routes:
                raise ValueError(message)
            logging.getLogger(__name__).warning("%s; using the default profile", message)
            execution = self._route_set.default
        return await self._runner(execution).run(
            request, workdir=workdir, output_dir=output_dir, progress_callback=progress_callback,
            cancellation=cancellation, replace_existing=replace_existing,
        )

    def capabilities(self) -> ProviderCapabilities:
        # An explicit capabilities query inspects every possible backend, including fallback.
        self._runner(self._route_set.default)
        for member in self._route_set.routes.values():
            self._runner(member)
        available = [runner.capabilities() for runner in self._runners.values()]
        return ProviderCapabilities(**{
            field.name: all(backend.supports(field.name) for backend in available)
            for field in fields(ProviderCapabilities)
        })

    async def close(self) -> None:
        self._closed = True
        active = tuple(self._runners.values())
        self._runners.clear()
        outcomes = await asyncio.gather(*(runner.close() for runner in active), return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                raise outcome


def _bounded_limits(
    execution: ResolvedAgentExecution, limits: AgentRuntimeLimits | None,
) -> AgentRuntimeLimits:
    from vraptor.analyze.limits import AnalysisLimits, resolve_analysis_limits

    policy = (
        AnalysisLimits(**asdict(limits))
        if limits is not None
        else resolve_analysis_limits({}, execution=execution)
    )
    bounded = policy.for_execution(execution).runtime_limits()
    if limits is not None:
        bounded = replace(
            bounded,
            model_context_tokens=min(
                limits.model_context_tokens, bounded.model_context_tokens
            ),
        )
    return bounded


def _api_runner(
    execution: ResolvedAgentExecution, *, limits: AgentRuntimeLimits,
    route_limits: Mapping[str, AgentRuntimeLimits] | None,
    persist_runtime_files: bool, client: Any,
) -> ApiAgentRunner:
    read_seconds = min(
        float(execution.route.read_timeout_seconds), float(execution.timeout_seconds)
    )
    timeout_policy = TimeoutPolicy(
        connect_seconds=min(10.0, float(execution.timeout_seconds)),
        read_seconds=read_seconds,
        total_seconds=float(execution.timeout_seconds),
        idle_stream_seconds=read_seconds,
    )
    adapter = adapter_for(
        execution,
        timeout_policy=timeout_policy,
        client=client,
    )
    return ApiAgentRunner(
        adapter,
        limits=limits,
        route_limits=route_limits,
        retry_policy=RetryPolicy(max_retries=execution.max_retries),
        timeout_policy=timeout_policy,
        persist_runtime_files=persist_runtime_files,
    )


def create_agent_runner(
    execution: ResolvedAgentExecution,
    *,
    limits: AgentRuntimeLimits | None = None,
    route_limits: Mapping[str, AgentRuntimeLimits] | None = None,
    persist_runtime_files: bool = True,
    client: Any = None,
) -> AgentRunner:
    """Construct an operation runner from its already-resolved profile bindings."""
    validate_spec(execution)
    route_set = getattr(execution, "route_set", None)
    if route_set is None:
        return _api_runner(
            execution, limits=_bounded_limits(execution, limits), route_limits=None,
            persist_runtime_files=persist_runtime_files, client=client,
        )
    profiles = {
        member.route.execution_profile: member
        for member in (route_set.default, *route_set.routes.values())
    }
    if client is not None and len(profiles) > 1:
        raise ValueError("An injected provider client must belong to a single analyst profile")
    supplied = dict(route_limits or {})
    unknown = supplied.keys() - route_set.routes.keys()
    if unknown:
        raise ValueError("Unexpected runtime limits for unknown analysis routes")
    for member in profiles.values():
        validate_spec(member)

    def budget(route: str, member: ResolvedAgentExecution, requested: AgentRuntimeLimits | None) -> AgentRuntimeLimits:
        if requested is not None:
            return _bounded_limits(member, requested)
        return route_set.analysis_limits.for_route(route).runtime_limits()

    bounded = {
        route: budget(route, member, supplied.get(route, limits))
        for route, member in route_set.routes.items()
    }
    fallback = budget("", route_set.default, limits)

    def build(member: ResolvedAgentExecution) -> ApiAgentRunner:
        # Only the default profile receives untagged requests. Tagged calls always select
        # their exact cap even when two routes reuse the same underlying client.
        return _api_runner(
            member, limits=fallback, route_limits=bounded,
            persist_runtime_files=persist_runtime_files, client=client,
        )

    return RoutedRunner(route_set, build)
