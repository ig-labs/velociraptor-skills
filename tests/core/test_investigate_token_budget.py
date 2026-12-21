"""Model admission uses the private grant ledger across actions and processes."""
from __future__ import annotations

import asyncio
from concurrent.futures import ProcessPoolExecutor
import json
import multiprocessing
from types import SimpleNamespace

import pytest

from vraptor.investigate import token_budget
from vraptor.investigate.store import RunStore


def run(tmp_path, limit=100):
    scope = {"server_identity": "synthetic", "org_id": "root",
             "clients": [{"client_id": "C.1", "hostname": "host01"}]}
    return RunStore.create(tmp_path, "case", goal="Check execution", scope=scope, skill_version="test",
                           actor="operator", budgets={} if limit is None else {"max_model_tokens": limit})


def interrupted_worker(root, run_id):
    store = RunStore.open(root, "case", run_id)
    with token_budget.enforce(store):
        try:
            # Simulate death between inference dispatch and usage settlement.
            token_budget._reserve(store, 60)
        except token_budget.BudgetExhausted:
            return False
        return True


def test_parallel_admission_survives_worker_loss_and_case_edits(tmp_path):
    store = run(tmp_path)
    public = store.run()
    public["budgets"] = {}
    (store.root / "run.json").write_text(json.dumps(public))
    with ProcessPoolExecutor(max_workers=2, mp_context=multiprocessing.get_context("spawn")) as pool:
        results = list(pool.map(interrupted_worker, [tmp_path] * 2, [store.root.name] * 2))
    assert sorted(results) == [False, True]
    reopened = RunStore.open(tmp_path, "case", store.root.name)
    assert token_budget.usage(reopened) == {
        "model_tokens": 0, "model_tokens_reserved": 60, "model_tokens_unknown": 0,
        "model_tokens_remaining": 40, "model_tokens_denied": 1,
    }
    with token_budget.enforce(reopened):
        with pytest.raises(token_budget.BudgetExhausted):
            asyncio.run(token_budget.reserve_analysis(41))
        asyncio.run(token_budget.reserve_analysis(40)).settle({"input_tokens": 5, "output_tokens": 2, "total_tokens": 3})
    assert token_budget.usage(reopened)["model_tokens_remaining"] == 33


def test_planner_shares_analysis_budget_and_cannot_bypass_with_sdk_retries(tmp_path):
    store = run(tmp_path)
    model = SimpleNamespace(metadata={"vraptor_context_tokens": 100}, max_retries=2)
    with pytest.raises(token_budget.BudgetExhausted), token_budget.planner_attempt(store, model):
        pytest.fail("untracked retries")
    model.max_retries = 0
    with token_budget.planner_attempt(store, model) as attempt:
        attempt.settle({"input_tokens": 3, "output_tokens": 2, "total_tokens": 7})
    with token_budget.enforce(store):
        asyncio.run(token_budget.reserve_analysis(50)).settle({"input_tokens": 3})
    with pytest.raises(token_budget.BudgetExhausted), token_budget.planner_attempt(store, model):
        pytest.fail("insufficient funds")
    model.metadata["vraptor_context_tokens"] = 43
    with pytest.raises(TimeoutError), token_budget.planner_attempt(store, model):
        raise TimeoutError
    assert token_budget.usage(store) == {
        "model_tokens": 7, "model_tokens_reserved": 0, "model_tokens_unknown": 93,
        "model_tokens_remaining": 0, "model_tokens_denied": 2,
    }


def test_uncapped_and_nested_run_isolation(tmp_path):
    capped = run(tmp_path, 0)
    uncapped = run(tmp_path, None)
    with token_budget.enforce(capped):
        with token_budget.enforce(uncapped):
            assert asyncio.run(token_budget.reserve_analysis(None)) is None
        with pytest.raises(token_budget.BudgetExhausted):
            asyncio.run(token_budget.reserve_analysis(1))
    assert asyncio.run(token_budget.reserve_analysis(None)) is None
    assert token_budget.usage(uncapped) == {}
    assert not (uncapped.ledger.root / "model_tokens.json").exists()


@pytest.mark.parametrize("limit, calls, expected_reported, unknown", [
    (99, 0, 0, 0), (100, 1, 0, 100), (200, 2, 11, 100),
])
def test_saved_analysis_retries_use_separate_reservations(
        tmp_path, monkeypatch, limit, calls, expected_reported, unknown):
    from unittest.mock import AsyncMock, Mock

    from vraptor.agent import runtime
    from vraptor.agent.config import HydratedProviderInputs, ResolvedAgentExecution, ResolvedAgentRoute
    from vraptor.analyze import command
    from vraptor.investigate import actions

    store = run(tmp_path, limit)
    adapter = Mock(configuration=ResolvedAgentExecution(
        route=ResolvedAgentRoute(provider="openai", model="test", protocol="responses"),
        inputs=HydratedProviderInputs(api_key="synthetic")))
    adapter.capabilities.return_value = runtime.ProviderCapabilities(request_output_token_limit=True)
    adapter.execute = AsyncMock(side_effect=[
        runtime.AgentProviderException(runtime.AgentError(
            "connection", "test interruption", retryable=True, usage=runtime.AgentUsage(1, 2, availability="partial"))),
        runtime.ProviderResponse("ok", "req-1", runtime.AgentUsage(9, 2)),
    ])
    runner = runtime.ApiAgentRunner(
        adapter, limits=runtime.AgentRuntimeLimits(100, 90, 60, 30, "o200k_base"),
        retry_policy=runtime.RetryPolicy(max_retries=1, initial_backoff_seconds=0),
        persist_runtime_files=False)
    request = runtime.AgentRequest("task", "synthetic", "result.json", {})

    async def analyze(_argv, **kwargs):
        result = await runner.run(request, workdir=tmp_path, output_dir=tmp_path / "out")
        if calls < 2:
            assert result.error_classification == "budget_exhausted"
        print(json.dumps({"status": result.status}))
        return 0 if result.status == "succeeded" else 2

    monkeypatch.setattr(command, "async_main", analyze)
    ctx = actions.Context(actor="test", case_root=tmp_path, connection=lambda *_: {})
    receipt = actions.execute(store, "analyze_request", {"client_id": "C.1", "request_id": "req"},
                              key="analysis", ctx=ctx)
    assert receipt["result"]["exit_code"] == (0 if calls == 2 else 2)
    assert adapter.execute.await_count == calls
    usage = token_budget.usage(store)
    assert usage["model_tokens"] == expected_reported
    assert usage["model_tokens_unknown"] == unknown
    assert usage["model_tokens_reserved"] == 0
    assert usage["model_tokens_denied"] == (1 if calls < 2 else 0)


def test_busy_analysis_waits_until_competing_reservation_settles(tmp_path):
    store = run(tmp_path)

    async def compete():
        first = await token_budget.reserve_analysis(100)
        second = asyncio.create_task(token_budget.reserve_analysis(90))
        await asyncio.sleep(0)
        assert not second.done()
        first.settle({"input_tokens": 5, "output_tokens": 5})
        reservation = await asyncio.wait_for(second, timeout=2)
        reservation.settle({"input_tokens": 2, "output_tokens": 1})

    with token_budget.enforce(store):
        asyncio.run(compete())
    assert token_budget.usage(store)["model_tokens_remaining"] == 87
    assert token_budget.usage(store)["model_tokens_denied"] == 0


@pytest.mark.parametrize("lost", ["model_tokens.json", "run.json"])
def test_missing_account_and_invalid_planner_counters_fail_closed(tmp_path, lost):
    store = run(tmp_path)
    model = SimpleNamespace(metadata={"vraptor_context_tokens": 100}, max_retries=0)
    with token_budget.planner_attempt(store, model) as attempt:
        attempt.settle({"input_tokens": 0, "output_tokens": 5, "total_tokens": 5})
    assert token_budget.usage(store)["model_tokens_unknown"] == 100
    (store.ledger.root / lost).unlink()
    with pytest.raises(token_budget.BudgetExhausted), token_budget.planner_attempt(store, model):
        pytest.fail("missing ledger must not reset the budget")


def test_provider_overrun_is_visible_and_blocks_future_attempts(tmp_path):
    store = run(tmp_path)
    with token_budget.enforce(store):
        with pytest.raises(token_budget.BudgetExhausted, match="bounded provider"):
            asyncio.run(token_budget.reserve_analysis(None))
        asyncio.run(token_budget.reserve_analysis(100)).settle({"input_tokens": 95, "output_tokens": 10})
        with pytest.raises(token_budget.BudgetExhausted):
            asyncio.run(token_budget.reserve_analysis(1))
    usage = token_budget.usage(store)
    assert usage["model_tokens_remaining"] == 0
    assert usage["model_tokens_overrun"] == 5
