"""Measure and run one independent saved-item assessment on an explicit profile."""

from __future__ import annotations

import argparse
import asyncio
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory

from vraptor.agent.config import ResolvedAgentExecution
from vraptor.agent.factory import create_agent_runner
from vraptor.agent.model_budgets import load_model_catalog, model_aliases
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentRequest, validate_spec
from vraptor.analyze import limits, model_options, reassess
from vraptor.common import token_budget


def _canonical_model(provider: str, model: str) -> tuple[str, str]:
    # A deployment nickname cannot prove that two configured profiles run
    # different models. Accept catalogued IDs, snapshots and known aliases.
    vendor = "openai" if provider == "azure_openai" else provider
    if not isinstance(model, str) or not model:
        raise ValueError("Escalation needs a provider-reported model identity.")
    name = model.casefold()
    target = model_aliases(provider).get(name, name)
    # On Responses a stable model name can resolve to a dated provider
    # snapshot. Strip only a valid date suffix from an otherwise exact ID.
    version = re.fullmatch(r"(.+)-(\d{4}-\d{2}-\d{2})", target)
    if version:
        try:
            date.fromisoformat(version[2])
        except ValueError:
            pass
        else:
            target = version[1]
    for entry in load_model_catalog()["providers"].get(vendor, {}).get("models", ()):
        if target == entry["id"] or target in entry.get("snapshots", ()):
            return vendor, entry["id"]
    raise ValueError("Escalation needs identifiable model IDs for the source and review profiles.")


def destination(args, *, profile: str, original: Mapping) -> PreparedDestination:
    """Resolve a named profile directly. Planning permits missing credentials."""
    if not isinstance(profile, str) or not profile or profile != profile.strip():
        raise ValueError("Select a named escalation review profile.")
    if any(getattr(args, field, None) is not None for field in
           (*model_options.BUDGET_FIELDS, "model", "reasoning_effort", "execution_profile", "route_profile")):
        raise ValueError("Use the explicit review profile without model, route or budget overrides.")
    selected = argparse.Namespace(execution_profile=profile, ai_config_file=getattr(args, "ai_config_file", None))
    configured, budget = model_options.resolve(selected, allow_missing_credentials=True)
    route = configured.route
    if route.execution_profile != profile:
        raise ValueError("The selected review profile could not be resolved exactly.")
    if original.get("profile") == profile:
        raise ValueError("Select a different profile from the original assessment.")
    if not original.get("region") or not route.region or original["region"] != route.region:
        raise ValueError("Escalation requires matching explicit source and review profile regions.")
    if (route.provider not in {"openai", "azure_openai"} or route.protocol != "responses"
            or not original.get("provider") or not original.get("model") or not original.get("protocol")):
        raise ValueError("Escalation requires an identifiable source and a token-counting Responses API reviewer.")
    original_model = _canonical_model(original["provider"], original["model"])
    if original_model != _canonical_model(original["provider"], original.get("observed_model")):
        raise ValueError("The original assessment returned a different model than its configured profile.")
    if original_model == _canonical_model(route.provider, route.model):
        raise ValueError("The selected review profile must identify a different model from the source reasoning profile.")
    bounded = replace(configured, route=replace(route, max_retries=0, max_concurrency=1), route_set=None)
    validate_spec(bounded)
    return PreparedDestination(bounded, budget.for_execution(bounded))


@dataclass(frozen=True)
class RequestPlan:
    request: AgentRequest
    kind: str

    @property
    def minimum_tokens(self) -> int:
        # A nonempty user message has at least one token. Do not send even a
        # counting request when this lower bound exceeds the remaining budget.
        return self.request.max_output_tokens + 1


@dataclass(frozen=True)
class PreparedDestination:
    execution: ResolvedAgentExecution
    budget: limits.AnalysisLimits

    @property
    def identity(self) -> dict:
        route = self.execution.route
        return {"profile": route.execution_profile, "provider": route.provider, "protocol": route.protocol,
                "region": route.region, "model": route.model, "reasoning_effort": route.reasoning_effort,
                "execution_route_identity": route.identity()}

    def prepare(self, item: dict, output_limit: int) -> RequestPlan:
        if type(output_limit) is not int or not 1 <= output_limit <= self.budget.maximum_output_tokens:
            raise ValueError("Escalation output limit is outside the saved review profile budget.")
        decision_kind = item["kind"]
        prompt_options = {}
        if decision_kind == "POTENTIAL_GOLDEN":
            # An independent second opinion must be able to challenge a curation nomination.
            decision_kind = "independent_autoruns_nomination"
            prompt_options["independent_nomination"] = True
        prompt = reassess._prompt(item, item["question"] or reassess.DEFAULT_QUESTION, self.budget, **prompt_options)
        if token_budget.estimate_tokens(prompt, self.budget.token_encoding) > self.budget.maximum_input_tokens:
            raise ValueError("Escalation evidence exceeds the review profile input budget.")
        task = f"escalate-{item['item_id']}"
        return RequestPlan(AgentRequest(
            task_id=task, output_name=task + ".txt", prompt=prompt, stream=False, max_output_tokens=output_limit,
            metadata={"stage": "escalation", "analysis_routing": limits.analysis_routing("planner"),
                      "contract": reassess.CONTRACT},
            required_capabilities=frozenset({"stateless_operation", "request_output_token_limit"}),
        ), decision_kind)

    def _runner(self):
        if self.execution.auth_mode == "api_key" and not self.execution.inputs.credential_present:
            raise ValueError("Missing credential for the explicit escalation profile.")
        return create_agent_runner(self.execution, limits=self.budget.runtime_limits(), persist_runtime_files=False)

    async def quote(self, plan: RequestPlan) -> int:
        """Obtain a server-side count for the exact stateless input; never infer here."""
        runner = self._runner()
        try:
            adapter = runner.adapter
            if not isinstance(adapter, OpenAIResponsesAdapter) or not adapter.capabilities().request_output_token_limit:
                raise ValueError("Escalation requires a Responses API with token counting and an output ceiling.")
            options = adapter._request_options(plan.request)
            # store and max_output_tokens do not change the input. Any new
            # adapter fields must be assessed before accepting a budget quote.
            if set(options) - {"model", "input", "reasoning", "store", "max_output_tokens"}:
                raise ValueError("The Responses input cannot be quoted for this request shape.")
            adapter.client = adapter._build_client()
            async with asyncio.timeout(self.execution.timeout_seconds):
                count = await adapter.client.responses.input_tokens.count(
                    **{key: value for key, value in options.items() if key in {"model", "input", "reasoning"}}
                )
            measured = count.input_tokens
            if type(measured) is not int or not 0 < measured <= self.budget.maximum_input_tokens:
                raise ValueError("The provider input count is missing or exceeds the configured input budget.")
            return measured + plan.request.max_output_tokens
        except Exception as exc:
            # HTTP errors may echo evidence and credentials. Persist only the
            # exception type; the caller retains its single inspection receipt.
            raise RuntimeError(f"Escalation input count failed ({type(exc).__name__}).") from None
        finally:
            await runner.close()

    async def assess(self, plan: RequestPlan) -> dict:
        """Run exactly one inference. The caller owns the durable budget reservation."""
        runner = self._runner()
        try:
            with TemporaryDirectory(prefix="vraptor-escalation-") as temporary:
                scratch = Path(temporary)
                result = await runner.run(plan.request, workdir=scratch, output_dir=scratch)
            if (result.status != "succeeded" or result.finish_reason != "completed" or result.attempt_count != 1
                    or not result.max_output_tokens_sent or result.max_output_tokens_requested != plan.request.max_output_tokens):
                raise RuntimeError("Escalation did not complete one output-limited assessment.")
            configured = _canonical_model(self.execution.provider, self.execution.model)
            if _canonical_model(self.execution.provider, result.observed_model) != configured:
                raise ValueError("The provider returned a different model than the selected review profile.")
            decision = reassess._validate(result.output, plan.kind)
            usage = _provider_usage(result.raw_usage)
            return {"assessment": decision, "request_id": result.request_id, "observed_model": result.observed_model, "usage": usage,
                    "actual_tokens": usage["total_tokens"] if usage is not None else None}
        finally:
            await runner.close()


def _provider_usage(raw) -> dict | None:
    # AgentResult.usage normalizes missing counters to zero. Only release
    # capacity on complete raw counters from the terminal, nonstreamed response.
    if not isinstance(raw, Mapping):
        return None
    counts = {key: raw.get(key) for key in ("input_tokens", "output_tokens", "total_tokens")}
    if any(type(n) is not int or n <= 0 for n in counts.values()):
        return None
    if counts["total_tokens"] != counts["input_tokens"] + counts["output_tokens"]:
        return None
    return counts
