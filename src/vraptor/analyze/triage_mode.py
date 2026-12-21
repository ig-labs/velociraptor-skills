"""Select one analysis contract for the entire operation."""

from __future__ import annotations

import os
from contextlib import contextmanager
from contextvars import ContextVar

from vraptor import settings

ENV_KEY = "AI_SKILLS_ANALYSIS_CONTRACT"
LEGACY = "legacy"
P2 = "triage-assessment"
DEFAULT = P2

_saved_contract = ContextVar("saved_analysis_contract", default=DEFAULT)


@contextmanager
def resume(saved_contract: str | None):
    """Inherit the exact verified request contract unless explicitly overridden."""
    if saved_contract is not None and saved_contract not in (LEGACY, P2):
        raise ValueError("Unknown saved analysis contract")
    token = _saved_contract.set(saved_contract or DEFAULT)
    try:
        selected()  # Validate the effective setting before collection or retries.
        yield
    finally:
        _saved_contract.reset(token)


def selected() -> str:
    snapshot = settings.current()
    environment = snapshot.environment if snapshot is not None else os.environ
    value = environment.get(ENV_KEY, "").strip() or _saved_contract.get()
    if value not in {LEGACY, P2}:
        raise ValueError(f"{ENV_KEY} must be {LEGACY} or {P2}")
    return value


def enabled() -> bool:
    return selected() == P2
