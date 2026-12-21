"""The argument list the `vraptor` command line received, for commands whose approval rules match prefixes.

It lives in its own module because the repository launchers run ``python -m vraptor.cli``: the
entry point then runs as ``__main__``, a different module object from an imported ``vraptor.cli``,
and state kept there is invisible to the commands it dispatches.
"""
from __future__ import annotations

from contextlib import contextmanager
import contextvars
from typing import Iterator

_ARGV: contextvars.ContextVar[tuple[str, ...] | None] = contextvars.ContextVar("vraptor_invocation", default=None)


@contextmanager
def recorded(argv: list[str]) -> Iterator[None]:
    """Record ``argv`` as the command line for the calls made inside this block."""
    token = _ARGV.set(tuple(argv))
    try:
        yield
    finally:
        _ARGV.reset(token)


def current() -> tuple[str, ...] | None:
    """The argv `vraptor` received before any option was moved or removed, or None outside the command line."""
    return _ARGV.get()
