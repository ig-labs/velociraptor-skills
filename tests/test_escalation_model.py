"""A scripted Responses API verifies escalation quotes and the actual inference wire input."""

import argparse
import asyncio
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from vraptor.agent import config
from vraptor.agent.config import HydratedProviderInputs, ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.agent.providers import AzureOpenAIResponsesAdapter, OpenAIResponsesAdapter
from vraptor.analyze import escalation_model as model
from vraptor.analyze.limits import AnalysisLimits
from vraptor.logging.operations import OperationLogger


ORIGINAL = {"provider": "azure_openai", "model": "gpt-6-luna", "protocol": "responses",
            "region": "fixture-region", "profile": "source", "observed_model": "gpt-6-luna-2026-01-09"}
ITEM = {"scope": {"artifact": "Synthetic"}, "evidence": {"Field": "native record"},
        "kind": "SUSPICIOUS", "question": "Check that synthetic record.",
        "item_id": "a" * 64, "ref": "S0001-R1", "notes": "Observed value.",
        "old_decision": "PRIOR-VERDICT-MUST-BE-ABSENT"}
DECISION = '{"disposition":"finding","priority":"medium","rationale":"Supported.","detail":"Field."}'


@pytest.fixture
def configured(monkeypatch):
    route = ResolvedAgentRoute(provider="openai", protocol="responses", model="gpt-6-sol",
                               reasoning_effort="high", region="fixture-region", execution_profile="review",
                               max_concurrency=8, max_retries=4)
    execution = ResolvedAgentExecution(route, HydratedProviderInputs(api_key="fixture", credential_present=True))

    def resolve(**changes):
        def resolver(args, *, allow_missing_credentials):
            assert allow_missing_credentials
            assert args.execution_profile == "review"
            return replace(execution, route=replace(route, **changes)), AnalysisLimits()
        monkeypatch.setattr(model.model_options, "resolve", resolver)

    resolve()
    return resolve


@pytest.fixture
def destination(configured):
    return model.destination(argparse.Namespace(), profile="review", original=ORIGINAL)


def test_resolves_explicit_profile_with_routing_configured(tmp_path, monkeypatch):
    path = tmp_path / "analyst-agents.toml"
    path.write_text("""
schema_version = 2
[selection]
default_profile = "source"
[routing]
planner = "source"
[profiles.source]
provider = "openai"
model = "gpt-6-luna"
region = "fixture-region"
[profiles.review]
provider = "openai"
model = "gpt-6-sol"
region = "fixture-region"
""")
    monkeypatch.setattr(model.model_options, "resolve_agent_execution", lambda **kw:
                        config.resolve_agent_execution(**kw, repo_root=tmp_path, process_environment={}))
    dest = model.destination(argparse.Namespace(ai_config_file=str(path)), profile="review", original=ORIGINAL)
    assert dest.execution.route_set is None
    assert dest.execution.max_retries == 0
    assert dest.execution.max_concurrency == 1
    assert dest.identity["model"] == "gpt-6-sol"
    plan = dest.prepare(ITEM, 512)
    with pytest.raises(ValueError, match="credential"):
        asyncio.run(dest.quote(plan))


@pytest.mark.parametrize(("overrides", "source", "message"), [
    ({"execution_profile": "source"}, {}, "exactly"),
    ({}, {"profile": "review"}, "different profile"),
    ({"model": "gpt-6-luna"}, {}, "different model"),
    ({"model": "unknown-deployment"}, {}, "identifiable model IDs"),
    ({}, {"model": "unknown-deployment"}, "identifiable model IDs"),
    ({}, {"observed_model": "gpt-6-sol"}, "returned a different model"),
    ({}, {"observed_model": ""}, "provider-reported model"),
    ({}, {"observed_model": "gpt-6-luna-2026-99-99"}, "identifiable model IDs"),
    ({"protocol": "codex_app_server"}, {}, "Responses API"),
    ({"region": "other"}, {}, "regions"),
    ({}, {"region": ""}, "regions"),
    ({"region": ""}, {}, "regions"),
])
def test_ambiguous_unsafe_or_same_source_rejected(configured, overrides, source, message):
    configured(**overrides)
    with pytest.raises(ValueError, match=message):
        model.destination(argparse.Namespace(), profile="review", original={**ORIGINAL, **source})


@pytest.mark.parametrize("field", ["model", "route_profile", "execution_profile", "max_output_tokens"])
def test_rejects_overrides_before_resolution(monkeypatch, field):
    monkeypatch.setattr(model.model_options, "resolve", lambda *a, **k: pytest.fail("must not resolve"))
    with pytest.raises(ValueError, match="without"):
        model.destination(argparse.Namespace(**{field: "extra"}), profile="review", original=ORIGINAL)


def fake_endpoint(monkeypatch, *, count=712, response=None):
    create = AsyncMock(return_value=response or {"model": "gpt-6-sol-2026-01-21", "id": "response1", "status": "completed", "output_text": DECISION,
                                                 "usage": {"input_tokens": 712, "output_tokens": 34,
                                                           "total_tokens": 746}})
    count_method = AsyncMock(return_value=SimpleNamespace(input_tokens=count))
    client = SimpleNamespace(responses=SimpleNamespace(input_tokens=SimpleNamespace(count=count_method), create=create),
                             close=AsyncMock())
    monkeypatch.setattr(OpenAIResponsesAdapter, "_build_client", lambda self: client)
    return count_method, create


def test_quote_and_inference_use_identical_input_and_one_attempt(destination, monkeypatch):
    count, create = fake_endpoint(monkeypatch)
    plan = destination.prepare(ITEM, 512)
    assert plan.minimum_tokens == 513
    assert ITEM["old_decision"] not in plan.request.prompt
    assert ITEM["question"] in plan.request.prompt and ITEM["evidence"]["Field"] in plan.request.prompt
    assert plan.request.metadata["stage"] == "escalation"
    assert plan.request.metadata["analysis_routing"]["route"] == "planner"
    count.assert_not_called()
    create.assert_not_called()
    assert asyncio.run(destination.quote(plan)) == 712 + 512
    create.assert_not_called()
    result = asyncio.run(destination.assess(plan))
    assert result["assessment"]["priority"] == "medium"
    assert result["actual_tokens"] == 746
    assert result["request_id"] == "response1"
    assert result["observed_model"] == "gpt-6-sol-2026-01-21"
    expected = dict(count.call_args.kwargs, store=False, max_output_tokens=512)
    create.assert_awaited_once_with(**expected)
    count.assert_awaited_once()


@pytest.mark.parametrize("missing", [None, False, -1, 0, 10_000_000])
def test_bad_count_fails_closed_without_inference(destination, monkeypatch, missing):
    count, create = fake_endpoint(monkeypatch, count=missing)
    with pytest.raises(RuntimeError, match="input count failed"):
        asyncio.run(destination.quote(destination.prepare(ITEM, 512)))
    count.assert_awaited_once()
    create.assert_not_called()


@pytest.mark.parametrize("raw", [None, {"input_tokens": 44}, {"total_tokens": 10},
                                 {"input_tokens": 30, "output_tokens": 10, "total_tokens": 39}])
def test_valid_response_without_complete_counters_cannot_refund(destination, monkeypatch, raw):
    _, create = fake_endpoint(monkeypatch, response={"model": "gpt-6-sol", "id": "response", "status": "completed",
                                                      "output_text": DECISION, "usage": raw})
    result = asyncio.run(destination.assess(destination.prepare(ITEM, 512)))
    assert result["assessment"]["disposition"] == "finding"
    assert result["actual_tokens"] is None and result["usage"] is None
    create.assert_awaited_once()


@pytest.mark.parametrize("marker", [{"stage": "assessment"},
                                    {"stage": "autoruns-assessment", "record_assessment_response": True},
                                    {"stage": "chunk"}])
def test_wire_refusal_is_distinct_from_rejected_assessment_output(destination, monkeypatch, tmp_path, marker):
    # Mixed content exercises both the SDK output_text shortcut and the typed refusal.
    _, create = fake_endpoint(monkeypatch, response={
        "model": "gpt-6-sol", "id": "refused", "status": "completed", "output_text": "END",
        "output": [{"type": "message", "content": [{"type": "output_text", "text": "END"},
                                                  {"type": "refusal", "refusal": "private reason"}]}],
        "usage": {"input_tokens": 30, "output_tokens": 2},
    })

    async def run():
        runner = destination._runner()
        try:
            return await runner.run(replace(destination.prepare(ITEM, 128).request, metadata=marker),
                                    workdir=tmp_path, output_dir=tmp_path)
        finally:
            await runner.close()

    result = asyncio.run(run())
    assert result.request_id == "refused" and result.usage["total_tokens"] == 32
    if marker["stage"] == "chunk":
        assert result.status == "succeeded" and result.output == "END"
    else:
        assert result.status == "failed" and result.error_classification == "refusal"
        assert result.finish_reason == "refusal" and not result.observed_model
        assert "private reason" not in result.error
    create.assert_awaited_once()


@pytest.mark.parametrize("status,output", [("incomplete", DECISION), ("completed", "{}"), ("failed", "")])
def test_failed_or_invalid_output_never_retries(destination, monkeypatch, status, output):
    _, create = fake_endpoint(monkeypatch, response={"id": "response", "status": status, "output_text": output})
    with pytest.raises((ValueError, RuntimeError)):
        asyncio.run(destination.assess(destination.prepare(ITEM, 512)))
    create.assert_awaited_once()


def test_counter_failure_does_not_leak_evidence_or_dispatch(destination, monkeypatch):
    count, create = fake_endpoint(monkeypatch)
    count.side_effect = RuntimeError("provider echoed synthetic secret")
    with pytest.raises(RuntimeError) as error:
        asyncio.run(destination.quote(destination.prepare(ITEM, 512)))
    assert "synthetic secret" not in str(error.value)
    count.assert_awaited_once()
    create.assert_not_called()


def test_unknown_wire_option_is_rejected_before_count(destination, monkeypatch):
    count, create = fake_endpoint(monkeypatch)
    old = OpenAIResponsesAdapter._request_options
    monkeypatch.setattr(OpenAIResponsesAdapter, "_request_options",
                        lambda self, request: {**old(self, request), "new_input_option": "unmeasured"})
    with pytest.raises(RuntimeError, match="input count failed"):
        asyncio.run(destination.quote(destination.prepare(ITEM, 512)))
    count.assert_not_called()
    create.assert_not_called()


def test_oversize_saved_items_fail_before_network(destination, monkeypatch):
    count, create = fake_endpoint(monkeypatch)
    dest = replace(destination, budget=replace(destination.budget, maximum_analysis_item_bytes=6))
    with pytest.raises(ValueError, match="evidence budget"):
        dest.prepare(ITEM, 512)
    count.assert_not_called()
    create.assert_not_called()


@pytest.mark.parametrize("observed", [None, "gpt-6-luna", "api-internal", "bad\nvalue"])
def test_missing_or_mapped_actual_reviewer_cannot_publish(destination, monkeypatch, observed):
    _, create = fake_endpoint(monkeypatch, response={"model": observed, "id": "response", "status": "completed",
                                                      "output_text": DECISION})
    with pytest.raises(ValueError):
        asyncio.run(destination.assess(destination.prepare(ITEM, 512)))
    create.assert_awaited_once()


@pytest.mark.parametrize("stage", ["assessment", "chunk"])
def test_only_source_assessments_record_the_actual_model_of_a_stream(destination, monkeypatch, tmp_path, stage):
    async def stream():
        yield {"type": "response.completed", "response": {"model": "gpt-6-sol-2026-02-03", "id": "fixture",
                                                          "status": "completed", "output_text": "done"}}

    client = SimpleNamespace(responses=SimpleNamespace(create=AsyncMock(return_value=stream())))
    monkeypatch.setattr(OpenAIResponsesAdapter, "_build_client", lambda self: client)
    request = replace(destination.prepare(ITEM, 128).request, stream=True,
                      metadata=model.limits.stage_metadata(stage))

    async def run():
        runner = destination._runner()
        try:
            return await runner.run(request, workdir=tmp_path, output_dir=tmp_path)
        finally:
            await runner.close()

    result = asyncio.run(run())
    assert result.status == "succeeded"
    assert result.observed_model == ("gpt-6-sol-2026-02-03" if stage == "assessment" else "")
    assert ("observed_model" in result.attempt_usage[0]) == (stage == "assessment")


@pytest.mark.parametrize(("provider", "streamed"), [("openai", False), ("azure_openai", True)])
@pytest.mark.parametrize(("status", "text", "failure"), [
    ("incomplete", "discard partial output", "output_limit_reached"),
    ("completed", "   ", "malformed_response"),
    ("completed", "word " * 100, "output_too_large"),
])
def test_terminal_assessment_binds_failed_attempt_and_usage(
    configured, monkeypatch, tmp_path, provider, streamed, status, text, failure,
):
    configured(provider=provider)
    dest = model.destination(argparse.Namespace(), profile="review", original=ORIGINAL)
    body = {"id": "terminal-id", "model": "wire-model", "status": status, "output_text": text,
            "incomplete_details": {"reason": "max_output_tokens"},
            "usage": {"input_tokens": 20, "output_tokens": 4, "total_tokens": 24}}

    async def stream():
        yield {"type": "response.created", "response": {"id": "initial-id"}}
        yield {"type": f"response.{status}", "response": body}
        yield {"type": "response.created", "response": {"id": "unrelated-id"}}

    create = AsyncMock(return_value=stream() if streamed else body)
    client = SimpleNamespace(responses=SimpleNamespace(create=create), close=AsyncMock())
    adapter = AzureOpenAIResponsesAdapter if streamed else OpenAIResponsesAdapter
    monkeypatch.setattr(adapter, "_build_client", lambda self: client)
    request = replace(dest.prepare(ITEM, 8).request, stream=streamed,
                      metadata=model.limits.stage_metadata("assessment"))

    async def run():
        runner = dest._runner()
        try:
            return await runner.run(request, workdir=tmp_path, output_dir=tmp_path)
        finally:
            await runner.close()

    with OperationLogger("collect.analyze") as logger:
        logger.bind_path(tmp_path / "progress.log")
        result = asyncio.run(run())
    attempt, = result.attempt_usage
    assert result.status == attempt["status"] == "failed"
    assert result.error_classification == failure
    assert result.request_id == attempt["request_id"] == "terminal-id"
    assert result.observed_model == attempt["observed_model"] == "wire-model"
    assert not replace(result, status="timeout").observed_model
    assert not replace(result, request_id="unrelated-id").observed_model
    log = [json.loads(line) for line in logger.token_usage_path.read_text().splitlines()]
    usage, = [r for r in log if r["event"] == "request_usage"]
    assert (usage["request_id"], usage["status"], usage["usage_status"], usage["total_tokens"]) == (
        "terminal-id", "failed", "reported", 24)
    create.assert_awaited_once()


@pytest.mark.parametrize(("metadata", "body", "expected"), [
    ({"stage": "autoruns-assessment", "record_assessment_response": True},
     {"status": "failed", "id": "real"}, "wire-model"),
    ({"stage": "chunk"}, {"status": "failed", "id": "real"}, ""),
    ({"stage": "assessment"}, {"status": "incomplete", "id": None}, ""),
    ({"stage": "assessment"}, {"status": "queued", "id": "real"}, ""),
])
def test_failed_model_needs_opt_in_and_identified_terminal_response(
    destination, monkeypatch, tmp_path, metadata, body, expected,
):
    _, create = fake_endpoint(monkeypatch, response={**body, "model": "wire-model",
                                                     "usage": {"input_tokens": 5, "output_tokens": 0}})
    async def run():
        runner = destination._runner()
        try:
            return await runner.run(replace(destination.prepare(ITEM, 128).request, metadata=metadata),
                                    workdir=tmp_path, output_dir=tmp_path)
        finally:
            await runner.close()

    with OperationLogger("collect.analyze") as logger:
        logger.bind_path(tmp_path / "progress.log")
        result = asyncio.run(run())
    assert result.status == "failed"
    assert result.observed_model == expected
    assert ("observed_model" in result.attempt_usage[0]) == bool(expected)
    assert result.request_id == (body["id"] or "")
    if body["status"] == "queued":
        rows = [json.loads(line) for line in logger.token_usage_path.read_text().splitlines()]
        attempt, = [row for row in rows if row["event"] == "request_usage"]
        assert attempt["usage_status"] == "partial"
    create.assert_awaited_once()


@pytest.mark.parametrize("stage", ["assessment", "chunk"])
def test_incomplete_stream_without_body_status_preserves_legacy_behavior(destination, monkeypatch, tmp_path, stage):
    async def stream():
        yield {"type": "response.created", "response": {"id": "body-id", "_request_id": "http-id"}}
        yield {"type": "response.incomplete", "response": {
            "model": "unbound", "output_text": "END", "incomplete_details": {"reason": "max_output_tokens"},
            "usage": {"input_tokens": 4, "output_tokens": 1},
        }}

    client = SimpleNamespace(responses=SimpleNamespace(create=AsyncMock(return_value=stream())), close=AsyncMock())
    monkeypatch.setattr(OpenAIResponsesAdapter, "_build_client", lambda self: client)

    async def run():
        runner = destination._runner()
        try:
            return await runner.run(replace(destination.prepare(ITEM, 128).request, stream=True,
                                            metadata=model.limits.stage_metadata(stage)),
                                    workdir=tmp_path, output_dir=tmp_path)
        finally:
            await runner.close()

    result = asyncio.run(run())
    assert result.request_id == "body-id" and not result.observed_model
    if stage == "chunk":
        assert result.status == "succeeded" and result.output == "END"
    else:
        assert result.status == "failed" and result.error_classification == "output_limit_reached"



def test_independent_review_can_challenge_a_saved_golden_nomination(destination):
    item = {**ITEM, "kind": "POTENTIAL_GOLDEN"}
    plan = destination.prepare(item, 512)
    assert plan.kind == "independent_autoruns_nomination"
    assert '"kind":"POTENTIAL_GOLDEN"' in plan.request.prompt
    assert "Use finding" in plan.request.prompt
    answer = '{"disposition":"finding","priority":"high","rationale":"Host exposure.","detail":"Handler needs review."}'
    assert model.reassess._validate(answer, plan.kind)["priority"] == "high"
    with pytest.raises(ValueError, match="Disposition"):
        model.reassess._validate(answer, "POTENTIAL_GOLDEN")
