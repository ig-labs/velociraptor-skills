"""Offline process-level checks for the shared investigation driver."""
import asyncio
from dataclasses import replace
import json
import multiprocessing as mp
import os
import time

import pytest

from vraptor import results, settings
from vraptor.analyze import reporting
from vraptor.investigate import actions, driver, host_pool, token_budget
from vraptor.investigate.store import RunStore, RunStoreError
from vraptor.logging import operations


@pytest.fixture
def store(tmp_path):
    return RunStore.create(tmp_path, "case", goal="Review hosts", actor="operator", skill_version="test",
                           budgets={"max_model_tokens": 100},
                           scope={"server_identity": "test-server", "org_id": "root", "clients": [
                               {"client_id": "C.a", "hostname": "host01"},
                               {"client_id": "C.b", "hostname": "host02"},
                               {"client_id": "C.c", "hostname": "HOST01"},
                           ]})


def job(client, key):
    return {"action": "collection_status", "key": key,
            "inputs": {"client_id": client, "request_id": key}}


def _observed(ctx, store, inputs):
    """Both first actions must be running before either one can finish."""
    work = inputs["request_id"]
    if work in {"first", "second"}:
        (ctx.case_root / work).touch()
        other = "first" if work == "second" else "second"
        deadline = time.monotonic() + 10
        while not (ctx.case_root / other).exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("Host work did not overlap")
            time.sleep(0.02)
    if work == "alias":
        assert store.read_receipt("first")["status"] == "completed"
    if work == "fail":
        raise ValueError("sensitive evidence")
    if work == "crash" and mp.parent_process() is not None:
        os._exit(17)  # Simulate a crashed synthetic worker before the batch response.
    if work.startswith("budget"):
        reservation = asyncio.run(token_budget.reserve_analysis(80))
        reservation.settle({"input_tokens": 50, "output_tokens": 10})
    return {"pid": os.getpid(), "actor": ctx.actor,
            "grpc": settings.active_value("grpc_max_message_bytes"),
            "preview": reporting.current_policy().preview_chars,
            "persist": operations.current_session().options.persist,
            "operation": operations.current_operation_id()}


class _OfflineBinding(driver.Binding):
    """Replace only the external action handler inside each new interpreter."""

    def context(self, store, *, actor):
        assert mp.parent_process() is not None
        actions.CATALOGUE["collection_status"] = replace(actions.CATALOGUE["collection_status"], handler=_observed)
        return actions.Context(actor=actor, case_root=self.case_root)


def test_hosts_overlap_with_shared_ledger_and_saved_settings(store, tmp_path):
    jobs = [{**job("C.a", "first"), "plan": {"ignored": True}}, job("C.b", "second"), job("C.c", "alias"),
            job("C.b", "fail"), job("C.a", "first"), job("C.b", "last")]
    selected = settings.resolve("lab", {"grpc_max_message_bytes": 123456}, repo_root=tmp_path)
    with (settings.activate(selected), reporting.reporting_scope(reporting.ReportingPolicy(preview_chars=165)),
          operations.OperationLogger("test", options=operations.LogOptions(persist=False))):
        receipts = host_pool.execute_hosts(_OfflineBinding("case", tmp_path), store, jobs, workers=2)
    assert [r["key"] for r in receipts] == [j["key"] for j in jobs]
    assert [r["status"] for r in receipts] == ["completed"] * 3 + ["action_failed", "completed", "completed"]
    assert receipts[3]["error_class"] == "ValueError"
    assert "sensitive evidence" not in json.dumps(receipts)
    assert receipts[4] == receipts[0]
    first, second, alias, last = (receipts[i]["result"] for i in (0, 1, 2, 5))
    assert first["pid"] == alias["pid"] != second["pid"] == last["pid"]
    assert os.getpid() not in {first["pid"], second["pid"]}
    assert len({r["operation"] for r in (first, second, alias, last)}) == 4
    assert all((r["actor"], r["grpc"], r["preview"], r["persist"]) == ("native", 123456, 165, False)
               for r in (first, second, alias, last))
    assert set(store.action_keys()) == {"first", "second", "alias", "fail", "last"}
    assert not any(event["type"] == "action_replayed" for event in store.events())


def test_busy_host_survives_coordinator_restart_and_conflicting_keys_do_not_run(store, tmp_path, monkeypatch):
    binding = driver.Binding("case", tmp_path)
    called = []

    def act(*args, key, **kwargs):
        called.append(key)
        return {"key": key, "status": "completed"}

    monkeypatch.setattr(driver, "act", act)
    with store.key_lock(host_pool._host_key("host01")) as held:
        assert held
        receipts = host_pool.execute_hosts(binding, binding.open(store.root.name), [
            job("C.c", "busy"), job("C.b", "free"), job("C.a", "conflict"), job("C.b", "conflict"),
            job("C.d", "outside")], workers=1)
    assert [r["status"] for r in receipts] == [
        "in_progress", "completed", "action_failed", "action_failed", "out_of_scope"]
    assert called == ["free"]
    assert host_pool.execute_hosts(binding, store, [job("C.c", "busy")], workers=2)[0]["status"] == "completed"
    assert called == ["free", "busy"]


def test_remote_grant_and_uncertain_submission_use_original_driver(store, tmp_path, monkeypatch):
    def submit(ctx, store, inputs):
        results.require_remote_mutation("fake")
        raise RuntimeError("uncertain response")

    spec = actions.CATALOGUE["ensure_collection"]
    monkeypatch.setitem(actions.CATALOGUE, spec.name, replace(spec, baseline=None, handler=submit))
    driver.grant(store, granted_by="operator", tier="bounded_remote", actions=[spec.name],
                 client_ids=["C.a"], max_uses=1)
    jobs = [{"action": spec.name, "key": key, "inputs": {"client_id": client, "collection_type": "triage"}}
            for key, client in [("allowed", "C.a"), ("missing", "C.b"), ("replacement", "C.a")]]
    monkeypatch.setitem(actions.CATALOGUE, "collection_status", replace(
        actions.CATALOGUE["collection_status"], handler=lambda *args: {"status": "observed"}))
    jobs.append(job("C.a", "observe"))
    receipts = host_pool.execute_hosts(driver.Binding("case", tmp_path), store, jobs, workers=1)
    assert [r["status"] for r in receipts] == [
        "reconcile_required", "authorization_required", "reconcile_required", "completed"]
    assert receipts[2]["blocked_by"] == "allowed" and "replacement" not in store.action_keys()
    assert store.read_intent("allowed")["status"] == "uncertain"
    assert store.ledger.use_count() == 1
    assert store.read_intent("missing") is None
    # Restarting the coordinator with a different key cannot bypass reconciliation.
    monkeypatch.setitem(actions.CATALOGUE, spec.name, replace(
        spec, baseline=None, handler=submit, reconcile=lambda *a, **kw: {"outcome": "completed"}))
    retry, original = host_pool.execute_hosts(driver.Binding("case", tmp_path), store,
                                               [jobs[2], jobs[0]], workers=1)
    assert retry["blocked_by"] == "allowed"
    assert original["reconciled"] and original["status"] == "completed"
    assert store.ledger.use_count() == 1


def test_worker_loss_keeps_only_committed_results(store, tmp_path):
    receipts = host_pool.execute_hosts(_OfflineBinding("case", tmp_path), store, [
        job("C.a", "committed"), job("C.a", "crash"), job("C.b", "independent")], workers=2)
    assert receipts[0]["status"] == "completed" and receipts[0]["replayed"]
    assert receipts[1]["status"] == "action_failed"
    assert store.read_receipt("crash") is None
    with store.key_lock("crash") as held:
        assert held


def test_wrong_case_fails_even_for_one_job(store, tmp_path):
    with pytest.raises(RunStoreError):
        host_pool.execute_hosts(driver.Binding("other", tmp_path), store, [job("C.a", "cross")], workers=1)
    assert not store.action_keys()


def test_workers_share_one_token_limit(store, tmp_path):
    receipts = host_pool.execute_hosts(_OfflineBinding("case", tmp_path), store,
                                       [job("C.a", "budget1"), job("C.b", "budget2")], workers=2)
    assert sorted(r["status"] for r in receipts) == ["budget_exhausted", "completed"]
    assert token_budget.usage(store)["model_tokens_remaining"] == 40


def test_single_host_console_remains_responsive_until_worker_receipt(store, tmp_path):
    # The worker will time out unless the foreground driver can service the console.
    def console_tick():
        if (tmp_path / "first").exists():
            (tmp_path / "second").touch()

    receipt, = host_pool.execute_hosts(_OfflineBinding("case", tmp_path), store, [job("C.a", "first")],
                                       workers=1, on_wait=console_tick)
    assert receipt["status"] == "completed" and receipt["result"]["pid"] != os.getpid()
    assert store.read_receipt("first")["status"] == "completed"


def test_expired_deadline_blocks_later_same_host_and_other_hosts(store, tmp_path, monkeypatch):
    times = iter([0.1, 1.0, 1.2])
    monkeypatch.setattr(host_pool, "monotonic", lambda: next(times))
    called = []

    def act(*args, key, **kwargs):
        called.append(key)
        return {"key": key, "status": "completed"}

    monkeypatch.setattr(driver, "act", act)
    receipts = host_pool.execute_hosts(driver.Binding("case", tmp_path), store, [
        job("C.a", "early"), job("C.a", "same"), job("C.b", "later")], workers=1, deadline=1.0)
    assert [r["status"] for r in receipts] == ["completed", "time_limit", "time_limit"]
    assert called == ["early"]


@pytest.mark.parametrize("workers", [0, True, host_pool.MAX_WORKERS + 1])
def test_invalid_worker_limits_fail_before_dispatch(store, tmp_path, workers):
    with pytest.raises(ValueError):
        host_pool.execute_hosts(driver.Binding("case", tmp_path), store, [job("C.a", "bad")], workers=workers)
    assert not store.action_keys()
