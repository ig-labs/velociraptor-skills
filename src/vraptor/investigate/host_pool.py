"""Run tracked host actions in isolated processes. Only the driver can submit work."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from contextlib import contextmanager, nullcontext, suppress
from contextvars import ContextVar
from dataclasses import fields, is_dataclass, replace
import hashlib
import multiprocessing as mp
from time import monotonic
from types import MappingProxyType
import unicodedata

from vraptor import results, settings
from vraptor.analyze import reporting
from vraptor.investigate import actions, driver, live_progress as progress, token_budget
from vraptor.investigate.store import RunStore, RunStoreError, check_key
from vraptor.logging import operations

MAX_WORKERS = 16
_limits = ContextVar("host_pool_limits", default=(None, None))


@contextmanager
def _admission(deadline, stop):
    token = _limits.set((deadline, stop))
    try:
        yield
    finally:
        _limits.reset(token)


def stop_reason() -> str | None:
    """Check before each action and before each individual remote submission."""
    deadline, stop = _limits.get()
    if stop is not None and (stop.is_set() or not mp.parent_process().is_alive()):
        return "interrupted"
    if deadline is not None and monotonic() >= deadline:
        return "time_limit"
    return None


def _host_key(hostname: str) -> str:
    # Host state is stored by hostname. Different client IDs can share the same directory.
    name = unicodedata.normalize("NFC", hostname.strip().casefold())
    return "host-" + hashlib.sha256(name.encode()).hexdigest()


def _status(job: dict, status: str, **extra) -> dict:
    return {"key": job["key"], "action": job["action"], "status": status, **extra}


def _failure(store: RunStore, job: dict, error: Exception, *, lost_worker=False) -> dict:
    """Never send an exception message (possibly command output or credentials) to the planner."""
    status = "budget_exhausted" if isinstance(error, token_budget.BudgetExhausted) else "action_failed"
    if isinstance(error, actions.NotSubmitted):
        status = stop_reason() or status
    remote = actions.CATALOGUE[job["action"]].remote
    key = job["key"]
    try:
        use = store.ledger.use(key) or {}
        intent = store.read_intent(key) or {}
        if use.get("status") == "reserved" or intent.get("status") in {"pending", "uncertain"}:
            status = "reconcile_required"
        elif lost_worker:
            # A worker can fail after dispatching several actions. Recover only exact
            # committed results, and never turn an uncertain write into a replay.
            receipt = store.read_receipt(key) or {}
            proof = {"action": job["action"], "input_sha256": actions.input_digest(job["action"], job["inputs"])}
            started = store.ledger.started().get(key) or {}
            if (receipt.get("key") == key and receipt.get("status") == "completed"
                    and all(receipt.get(k) == started.get(k) == v for k, v in proof.items())
                    and (not remote or (use.get("status") == "spent" and intent.get("status") == "completed"))):
                return dict(receipt, replayed=True)
            if remote and use.get("status") == "spent":
                status = "reconcile_required"
    except (OSError, ValueError, RunStoreError, AttributeError):
        if remote:
            status = "reconcile_required"
    failure = _status(job, status, error_class=type(error).__name__)
    if status == "action_failed" and isinstance(error, actions.NotSubmitted) and error.recovery:
        failure["recovery"] = error.recovery
    return failure


def _unsettled(store, host, key):
    """A different key cannot bypass a reservation left by an earlier batch."""
    uses = store.ledger.uses()
    if uses.get(key, {}).get("status") == "reserved":
        return None  # Only the original key can enter driver reconciliation.
    clients = {item["client_id"] for item in store.run()["scope"]["clients"]
               if _host_key(item["hostname"]) == host}
    for old_key, use in uses.items():
        if use.get("status") != "reserved":
            continue
        client = (use.get("recovery_inputs") or {}).get("client_id")
        if client in clients:
            return old_key
        if client is None:
            grant = store.grants().get(use["grant_id"], {})
            if clients.intersection(grant.get("client_ids", [])):
                return old_key
    return None


def _run_host(binding, store, host, jobs, deadline, *, options=None, stop=None, publish=None) -> list[dict]:
    # The child, not the parent, owns this lock. A restarted coordinator sees a live
    # worker even if its original parent has died. driver.act also locks each action key.
    receipts = []
    blocked = None
    with store.key_lock(host) as held, _admission(deadline, stop):
        if not held:
            return [_status(job, "in_progress") for job in jobs]
        for job in jobs:
            if reason := stop_reason():
                receipts.append(_status(job, reason))
                continue
            remote = actions.CATALOGUE[job["action"]].remote
            if remote and blocked:
                receipts.append(_status(job, blocked["status"], blocked_by=blocked["key"]))
                continue
            try:
                if remote and (pending := _unsettled(store, host, job["key"])):
                    receipts.append(_status(job, "reconcile_required", blocked_by=pending))
                    continue
                with progress.observe(job["key"], publish) if publish else nullcontext():
                    receipt = driver.act(binding, store, actor="native", log_options=options, **job)
            except Exception as exc:
                receipt = _failure(store, job, exc)
            if remote and receipt["status"] in {"reconcile_required", "in_progress"}:
                blocked = receipt
            receipts.append(receipt)
    return receipts


def _snapshot(value, mapping):
    """Freeze child settings from the parent snapshot. MappingProxyType cannot be pickled."""
    if is_dataclass(value):
        return replace(value, **{f.name: _snapshot(getattr(value, f.name), mapping) for f in fields(value)})
    if isinstance(value, Mapping):
        return mapping({k: _snapshot(v, mapping) for k, v in value.items()})
    return value


def _bound_store(binding, root, ledger):
    store = binding.open(root.name)
    if store.root != root or store.ledger.root != ledger:
        raise RunStoreError("Host worker opened a different run or authority ledger")
    return store


def _initialize(binding, root, ledger, snapshot, policy, options, existing_only, stop, slots):
    # Spawn does not inherit context variables. Send the resolved settings once over
    # a private pipe, preserving CLI overrides and avoiding another dotenv lookup.
    global _worker
    try:
        store = _bound_store(binding, root, ledger)
        if policy is not None:
            policy = reporting.ReportingPolicy(**policy["effective"], sources=policy["sources"])
        _worker = (binding, store, _snapshot(snapshot, MappingProxyType), policy, options, existing_only, stop, slots)
    except Exception:
        # ProcessPoolExecutor otherwise logs the raw traceback to stderr.
        raise RuntimeError("Host worker initialization failed") from None


def _child(host, jobs, deadline):
    binding, store, snapshot, policy, options, existing_only, stop, slots = _worker
    with (settings.activate(snapshot), results.operation_policy(existing_only=existing_only),
          reporting.reporting_scope(policy) if policy is not None else nullcontext()):
        return _run_host(binding, store, host, jobs, deadline, options=options, stop=stop, publish=slots)


def execute_hosts(binding: driver.Binding, store: RunStore, jobs: list[dict], *, workers: int,
                  deadline: float | None = None, on_wait=None, live_progress=False) -> list[dict]:
    """Return one receipt or failure per job in input order.

    A monotonic deadline stops new admissions. Already running actions finish or
    checkpoint on their own timeouts. Never resubmit a lost worker's job.
    """
    if type(workers) is not int or not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Host workers must be between 1 and {MAX_WORKERS}")
    _bound_store(binding, store.root, store.ledger.root)
    clients = {}
    for client in store.run()["scope"]["clients"]:
        clients.setdefault(client["client_id"], _host_key(client["hostname"]))
    receipts, unique = {}, {}
    for source in jobs:
        # A saved job can also carry a plan. It is preview metadata, never
        # executable arguments or a substitute for the driver's grant check.
        job = {k: source[k] for k in ("key", "action", "inputs", "lead_id", "dry_run") if k in source}
        key = check_key(job["key"])
        if unique.setdefault(key, job) != job:
            receipts[key] = _status(job, "action_failed", error_class="IdempotencyConflict")
    groups = defaultdict(list)
    for key, job in unique.items():
        if key in receipts:
            continue
        spec = actions.CATALOGUE.get(job["action"])
        if not spec or "client_id" not in spec.schema.get("required", ()):
            receipts[key] = _status(job, "action_failed", error_class="ActionError")
            continue
        host = clients.get(job["inputs"].get("client_id"))
        if host is None:
            receipts[key] = _status(job, "out_of_scope")
            continue
        groups[host].append(job)

    def save(group, batch):
        for job, receipt in zip(group, batch, strict=True):
            receipts[job["key"]] = receipt

    limit = min(workers, len(groups))
    display = progress.Display(groups.values()) if live_progress else None
    if not limit or (limit == 1 and on_wait is None):
        for host, group in groups.items():
            save(group, _run_host(binding, store, host, group, deadline, publish=display))
    else:
        # Host analysis redirects stdio and uses process-wide CLI state. Threads
        # would mix results, and forking would inherit open locks and gRPC handles.
        ctx = mp.get_context("spawn")
        stop = ctx.Event()
        slots = None
        if display:
            with suppress(OSError):
                slots = progress.Slots(ctx, unique)
        logger = operations.current_session()
        policy = reporting.active_policy()
        initargs = (binding, store.root, store.ledger.root, _snapshot(settings.current(), dict),
                    policy.public_dict() if policy else None, logger.options if logger else None,
                    results._existing_only.get(), stop, slots)
        with ProcessPoolExecutor(max_workers=limit, mp_context=ctx, initializer=_initialize, initargs=initargs) as pool:
            try:
                pending = {}
                for host, group in groups.items():
                    try:
                        pending[pool.submit(_child, host, group, deadline)] = group
                    except (OSError, RuntimeError) as exc:
                        save(group, [_failure(store, job, exc, lost_worker=True) for job in group])
                while pending:
                    done, _ = wait(pending, timeout=0.25 if on_wait or slots else None, return_when=FIRST_COMPLETED)
                    if slots:
                        # Optional progress must never interrupt receipt collection.
                        with suppress(Exception):
                            slots.poll(display, pending.values())
                    for future in done:
                        group = pending.pop(future)
                        try:
                            batch = future.result()
                        except Exception as exc:
                            batch = [_failure(store, job, exc, lost_worker=True) for job in group]
                        save(group, batch)
                    if pending and on_wait:
                        on_wait()
            finally:
                stop.set()
    return [dict(receipts[job["key"]], action=job["action"]) for job in jobs]
