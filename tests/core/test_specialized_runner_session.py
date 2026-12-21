"""Specialized review passes share loop-bound provider clients within a live operation."""
import asyncio
import hashlib
from dataclasses import replace
from types import SimpleNamespace

import pytest

from vraptor.agent import factory
from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet
from vraptor.analyze import stack_review
from vraptor.autoruns import ai_review
from vraptor.hunt import live


@pytest.fixture
def routed_passes(monkeypatch, tmp_path):
    profile = ResolvedAgentExecution(ResolvedAgentRoute(
        provider="openai", protocol="responses", model="fixture-model", execution_profile="shared",
    ))
    bindings = dict.fromkeys(("high-volume", "reasoning", "synthesis", "planner"), profile)
    execution = replace(profile, route_set=RouteSet(profile, bindings, configured=True))
    backends = []
    cancel_second_pass = False

    class Backend:
        def __init__(self):
            self.calls = []

        async def run(self, task, **kwargs):
            stage = task.metadata["stage"]
            self.calls.append((stage, asyncio.get_running_loop()))
            if stage == "stack-field-recommendation" and cancel_second_pass:
                raise asyncio.CancelledError("scope interrupted")
            output = {
                "autoruns-classification": "END",
                "stack-field-recommendation": "SCOPE\tNONE\tGlobal.\nSIGNATURE\tName\tProcess prevalence.\nEND",
            }[stage]
            return SimpleNamespace(status="succeeded", output=output, usage={})

        async def close(self):
            self.calls.append(("close", asyncio.get_running_loop()))

    def build(selected, **kwargs):
        assert selected is profile
        backend = Backend()
        backends.append(backend)
        return backend

    monkeypatch.setattr(factory, "_api_runner", build)

    def review(*, cancel=False):
        nonlocal cancel_second_pass
        cancel_second_pass = cancel
        ai_review.classify_streaming_rows(
            [{"ImagePath": "fixture.exe", "Total": 1}], execution=execution, workdir=tmp_path,
        )
        result = stack_review.recommend_runtime_stack_fields(
            [{"Name": name} for name in ("one", "one", "two")], artifact="Fixture.Processes",
            question="Review", execution=execution, workdir=tmp_path,
        )
        assert result["signature_fields"] == ["Name"]

    return review, backends, execution


@pytest.mark.parametrize("failure", [None, RuntimeError, asyncio.CancelledError])
def test_live_reviews_close_one_backend_on_its_loop(routed_passes, failure, monkeypatch, tmp_path):
    review, backends, execution = routed_passes

    def analyze_artifact(api, *, artifact_state, analyst_execution, **kwargs):
        assert analyst_execution is execution
        review(cancel=failure is asyncio.CancelledError)
        [backend] = backends
        assert len(backend.calls) == 2
        if failure is RuntimeError:
            raise RuntimeError("scope interrupted")
        artifact_state["status"] = "complete"
        return []

    monkeypatch.setattr(live, "analyze_artifact", analyze_artifact)
    request = SimpleNamespace(expected_specs=[SimpleNamespace(artifact="Fixture.Processes")])
    args = dict(investigation_id="test", hunt_row={"hunt_id": "H.fixture", "state": "FINISHED"},
                request=request, hunt_root=tmp_path / "hunt", finding_consolidation_spec=execution,
                autoruns_ai_review_enabled=True)
    if failure:
        with pytest.raises(failure, match="scope interrupted"):
            live.analyze_live_hunt(object(), **args)
    else:
        assert live.analyze_live_hunt(object(), **args)["result_review_coverage"] == "complete"

    [backend] = backends
    assert [stage for stage, _ in backend.calls] == ["autoruns-classification", "stack-field-recommendation", "close"]
    [loop] = {loop for _, loop in backend.calls}
    assert loop.is_closed()


def test_standalone_reviews_each_close_their_backend(routed_passes):
    review, backends, _ = routed_passes
    review()
    assert [[stage for stage, _ in backend.calls] for backend in backends] == [
        ["autoruns-classification", "close"], ["stack-field-recommendation", "close"],
    ]
    for backend in backends:
        [loop] = {loop for _, loop in backend.calls}
        assert loop.is_closed()


@pytest.mark.parametrize("encoding,cap,expected_tokens", [
    ("o200k_base", 116, 116), ("o200k_base", 115, 116), ("cl100k_base", 116, 119),
])
def test_field_discovery_checks_exact_statistics_with_reasoning_profile(encoding, cap, expected_tokens, tmp_path):
    default = ResolvedAgentExecution(ResolvedAgentRoute(
        provider="openai", protocol="responses", model="fixture-default",
    ))
    reasoning = replace(default, route=replace(
        default.route, model="fixture-reasoning", execution_profile="fields",
        analysis_profile={"max_analysis_item_tokens": cap, "token_encoding": encoding},
    ))
    routes = dict.fromkeys(("high-volume", "synthesis", "planner"), default)
    routes["reasoning"] = reasoning
    routed = replace(default, route_set=RouteSet(default, routes, configured=True))
    rows = [{"State": value} for value in ("予約", "予約", "済")]
    prompts = []

    def execute(**kwargs):
        prompts.append(kwargs["prompt"])
        return "SCOPE\tNONE\tNo scope.\nSIGNATURE\tState\tRepeated.\nEND", {}

    args = dict(artifact="Fixture.Fields", question="Which fields repeat?", workdir=tmp_path, executor=execute)
    legacy = stack_review.recommend_runtime_stack_fields(rows, execution=reasoning, **args)
    [legacy_prompt] = prompts
    assert hashlib.sha256(legacy_prompt.encode()).hexdigest() == (
        "ecc2c95af76713482daad52fe38b06151025d8d1b730d7921bb30a76d6df76cf"
    )
    evidence = legacy_prompt.split("Field statistics:\n", 1)[1]
    assert stack_review.token_budget.estimate_tokens(evidence, encoding) == expected_tokens
    prompts.clear()

    result = stack_review.recommend_runtime_stack_fields(rows, execution=routed, **args)
    assert result["statistics_sha256"] == legacy["statistics_sha256"]
    assert result["selected_model"] == "fixture-reasoning"
    if expected_tokens <= cap:
        assert prompts == [legacy_prompt]
        assert result["signature_fields"] == ["State"]
    else:
        assert prompts == []
        assert result["attempt_count"] == 0
        assert result["signature_fields"] == []
        assert result["fallback_reason"] == "field_statistics_exceed_evidence_budget"
        assert f"{expected_tokens} tokens with {encoding}" in result["operator_question"]
