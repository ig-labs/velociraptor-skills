"""Build the optional Deep Agents model from vraptor's planner route."""
from __future__ import annotations

from typing import Any

from vraptor.agent.config import resolve_route_set
from vraptor.agent.registry import PROVIDERS
from vraptor.agent.runtime import validate_spec


def create_planner_model(profile: str | None = None, *, budgeted: bool = False) -> Any:
    """Select a planner without changing the execution profiles used by evidence analysis."""
    try:
        from langchain_openai import ChatOpenAI
    except ImportError:
        raise RuntimeError("Install vraptor[deepagents] to use the investigation planner.") from None

    # A per-invocation binding preserves the resolver's region and credential checks.
    overrides = {"route_profile": [f"planner={profile}"]} if profile is not None else {}
    try:
        routes = resolve_route_set(cli_values=overrides)
        execution = routes.routes["planner"]
        validate_spec(execution)
        limits = routes.analysis_limits.for_route("planner")
    except (ValueError, RuntimeError, OSError):
        raise RuntimeError(
            "Cannot resolve the investigation planner. Check --planner-profile and run vraptor ai doctor."
        ) from None

    if (execution.provider not in {"openai", "azure_openai"}
            or execution.protocol != "responses" or execution.auth_mode != "api_key"):
        raise ValueError("The planner requires an OpenAI or Azure OpenAI Responses profile with API key auth.")
    # Never allow ChatOpenAI to select a different key or endpoint from its own environment.
    base_url = execution.base_url or PROVIDERS[execution.provider].base_url
    if not base_url or not execution.inputs.api_key:
        raise RuntimeError("The planner profile requires an endpoint and a configured API key.")
    query = dict(execution.default_query)
    if execution.provider == "azure_openai" and execution.api_version:
        query["api-version"] = execution.api_version
    try:
        model = ChatOpenAI(
            model=execution.model,
            metadata={"vraptor_provider": execution.provider, "vraptor_context_tokens": limits.model_context_tokens},
            api_key=execution.inputs.api_key,
            base_url=base_url,
            default_headers=dict(execution.inputs.default_headers) or None,
            default_query=query or None,
            timeout=execution.timeout_seconds,
            max_retries=0 if budgeted else execution.max_retries,
            max_tokens=limits.maximum_output_tokens,
            temperature=None,
            use_responses_api=True,
            store=False,
            reasoning_effort=execution.reasoning_effort or None,
            # Stateless tool turns need encrypted reasoning for replay.
            include=["reasoning.encrypted_content"] if execution.reasoning_effort not in {"", "none"} else None,
        )
        # Both SDK clients already hold these values. Remove LangChain's duplicate
        # fields so repr(), tracing metadata and model serialization omit them.
        model.default_headers = None
        model.default_query = None
        return model
    except Exception:
        # Client validation errors can echo raw constructor arguments, including credentials.
        raise RuntimeError("Failed to initialise the investigation planner client.") from None
