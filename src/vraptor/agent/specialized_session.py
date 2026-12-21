"""Runner ownership for synchronous live hunts that invoke multiple async review passes."""

import asyncio
from collections.abc import Callable, Coroutine, Iterator
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from typing import Any, TypeVar

from vraptor.agent.config import ResolvedAgentExecution
from vraptor.agent.runtime import AgentRunner

T = TypeVar("T")


@dataclass
class _ReviewSession:
    # asyncio.Runner creates its event loop on first use.
    loop: asyncio.Runner = field(default_factory=asyncio.Runner)
    execution: ResolvedAgentExecution | None = None
    runner: AgentRunner | None = None


_active: ContextVar[_ReviewSession | None] = ContextVar("live_hunt_review_session", default=None)


@contextmanager
def specialized_review_scope() -> Iterator[None]:
    session = _ReviewSession()
    token = _active.set(session)
    try:
        yield
    finally:
        _active.reset(token)
        try:
            if session.runner is not None:
                session.loop.run(session.runner.close(), context=copy_context())
        finally:
            session.loop.close()


def run_stage(coro: Coroutine[Any, Any, T], execution: ResolvedAgentExecution | None) -> T:
    session = _active.get()
    if session is None or getattr(execution, "route_set", None) is None:
        return asyncio.run(coro)
    if session.execution is not None and session.execution is not execution:
        coro.close()
        raise RuntimeError("Live review stages must share the operation's resolved execution")
    session.execution = execution
    # Each pass inherits the caller's current progress, capture and diagnostic contexts.
    return session.loop.run(coro, context=copy_context())


def acquire_runner(
    execution: ResolvedAgentExecution, build: Callable[[], AgentRunner],
) -> tuple[AgentRunner, bool]:
    """Return the pass's runner and whether this pass owns its cleanup."""
    session = _active.get()
    if (session is not None and session.execution is execution
            and asyncio.get_running_loop() is session.loop.get_loop()):
        if session.runner is None:
            session.runner = build()
        return session.runner, False
    return build(), True
