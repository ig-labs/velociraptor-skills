"""Admission control shared by planner and analysis attempts, including retries.

Hold the configured model context before dispatch. This covers request framing,
schemas and tools missing from local prompt estimates. Settle against final
provider usage only. The private ledger survives crashes and parallel processes.
"""
from __future__ import annotations

import asyncio
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import os
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from vraptor.common import atomic_io

if TYPE_CHECKING:
    from vraptor.investigate.store import RunStore

_active: ContextVar[RunStore | None] = ContextVar("investigation_token_budget", default=None)
_FILE = "model_tokens.json"


class BudgetExhausted(RuntimeError):
    """The next inference cannot fit the approved run budget."""


def _limit(store: RunStore) -> int | None:
    budgets = store.ledger.run_state().get("budgets", {})
    if "max_model_tokens" not in budgets:
        if (store.ledger.root / _FILE).exists() or "max_model_tokens" in store.run().get("budgets", {}):
            raise BudgetExhausted("Missing max_model_tokens in the investigation ledger")
        return None
    limit = budgets["max_model_tokens"]
    if type(limit) is not int or limit < 0:
        raise BudgetExhausted("Invalid max_model_tokens in the investigation ledger")
    return limit


def initialize(store: RunStore) -> None:
    """Create the capped account once, before the public run record appears."""
    with store.ledger._locked():
        path = store.ledger.root / _FILE
        if path.exists():
            raise BudgetExhausted("This investigation already has a model token account")
        atomic_io.write_json_atomic(path, {"reported": 0, "unknown": 0, "denied": 0, "pending": {}})


def _account(store: RunStore) -> dict[str, Any]:
    account = store.ledger._read(_FILE)
    if (not isinstance(account.get("pending"), dict)
            or any(type(value) is not int or value < 0 for value in (
                account.get("reported"), account.get("unknown"), account.get("denied"),
                *account["pending"].values()))):
        raise BudgetExhausted("Invalid model token accounting in the investigation ledger")
    return account


def _usage(account: dict, limit: int) -> dict[str, int]:
    held = sum(account["pending"].values())
    available = limit - held - account["reported"] - account["unknown"]
    return {
        "model_tokens": account["reported"],
        "model_tokens_reserved": held,
        "model_tokens_unknown": account["unknown"],
        "model_tokens_denied": account["denied"],
        "model_tokens_remaining": max(0, available),
        **({"model_tokens_overrun": -available} if available < 0 else {}),
    }


def usage(store: RunStore) -> dict[str, int]:
    limit = _limit(store)
    return {} if limit is None else _usage(_account(store), limit)


@dataclass
class Reservation:
    store: RunStore | None
    key: str

    def settle(self, counters: Mapping[str, int] | None) -> None:
        """Unknown or partial usage consumes the full reservation, never a free retry."""
        if self.store is None:
            return
        with self.store.ledger._locked():
            account = _account(self.store)
            held = account["pending"].pop(self.key)
            counts = counters or {}
            values = (counts.get("input_tokens"), counts.get("output_tokens"), counts.get("total_tokens", 0))
            # LangChain normalises absent fields to zero, including partial
            # Responses usage. A zero input or output is not proof of free work.
            if all(type(n) is int and n >= 0 for n in values) and values[0] and values[1]:
                account["reported"] += max(values[0] + values[1], values[2])
            else:
                account["unknown"] += held
            atomic_io.write_json_atomic(self.store.ledger.root / _FILE, account)
        self.store = None


def _live(key: str) -> bool:
    """Only used to decide whether to wait. A dead worker's hold stays charged."""
    try:
        pid = int(key.split(".", 1)[0])
        if pid <= 0:
            return False
        os.kill(pid, 0)
    except (OSError, ValueError, OverflowError):
        return False
    return True


def _reserve(store: RunStore, ceiling: int | None, *, defer: bool = False) -> Reservation | None:
    with store.ledger._locked():
        account = _account(store)
        limit = _limit(store)
        if limit is None:
            raise BudgetExhausted("The investigation token limit disappeared")
        available = _usage(account, limit)["model_tokens_remaining"]
        if type(ceiling) is not int or not 0 < ceiling <= available:
            if defer and type(ceiling) is int and ceiling > available:
                releasable = sum(n for key, n in account["pending"].items() if _live(key))
                if ceiling <= available + releasable:
                    return None
            account["denied"] += 1
            atomic_io.write_json_atomic(store.ledger.root / _FILE, account)
            if type(ceiling) is not int or ceiling <= 0:
                raise BudgetExhausted("max_model_tokens requires a bounded provider and model context")
            raise BudgetExhausted(f"max_model_tokens cannot reserve {ceiling} tokens ({available} available)")
        key = f"{os.getpid()}.{uuid4().hex}"
        account["pending"][key] = ceiling
        atomic_io.write_json_atomic(store.ledger.root / _FILE, account)
        return Reservation(store, key)


@contextmanager
def enforce(store: RunStore) -> Iterator[None]:
    """Bind an action's async tasks to this run only."""
    token = _active.set(store if _limit(store) is not None else None)
    try:
        yield
    finally:
        _active.reset(token)


async def reserve_analysis(ceiling: int | None) -> Reservation | None:
    """Wait for competing attempts within the runner's existing cancellation deadline."""
    store = _active.get()
    if store is None:
        return None
    while (reservation := _reserve(store, ceiling, defer=True)) is None:
        await asyncio.sleep(0.25)
    return reservation


@contextmanager
def planner_attempt(store: RunStore, model: Any) -> Iterator[Reservation]:
    if _limit(store) is None:
        yield Reservation(None, "")
        return
    # LangChain normally retries below the middleware. A capped invocation
    # must use the no-retry client so every request has its own reservation.
    ceiling = (getattr(model, "metadata", None) or {}).get("vraptor_context_tokens")
    if getattr(model, "max_retries", None) != 0:
        ceiling = None
    reservation = _reserve(store, ceiling)
    assert reservation is not None  # No deferred admission for a synchronous planner turn.
    try:
        yield reservation
    finally:
        reservation.settle(None)
