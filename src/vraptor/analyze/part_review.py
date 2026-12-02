"""Run and validate one native stack-review part with its bounded retry."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import TypeVar

from vraptor.analyze import prompt_debug

T = TypeVar("T")


class PartCallError(RuntimeError):
    """A runner failure may still return text for the operator's export."""

    def __init__(self, message: str, status: str, output: str | None):
        super().__init__(message)
        self.status = status
        self.output = output


async def review_text_part(
    *,
    prompt: str,
    fields: dict,
    source_ids: list[str],
    execute: Callable[[str], Awaitable[tuple[str, dict[str, int]]]],
    validate: Callable[[str], T],
    failure: Callable[[Exception], Exception],
) -> tuple[T, dict[str, int], int]:
    """Keep the first call and its retry in the same capture slot."""
    index = prompt_debug.capture_part(prompt, fields=fields, source_ids=source_ids)
    for attempt in (1, 2):
        output = None
        runner_status = "failed"
        validation_status = "not_run"
        try:
            output, usage = await execute(prompt)
            runner_status = "succeeded"
            validation_status = "rejected"
            result = validate(output)
            validation_status = "accepted"
            return result, usage, attempt
        except asyncio.CancelledError:
            runner_status = "cancelled"
            raise
        except Exception as exc:
            if isinstance(exc, PartCallError):
                runner_status, output = exc.status, exc.output
            if attempt == 2:
                raise failure(exc) from exc
        finally:
            # Capture I/O errors must propagate outside the model retry boundary.
            if index is not None:
                prompt_debug.response(index, attempt=attempt, prompt=prompt, output=output, status=runner_status)
                prompt_debug.validation(index, attempt, validation_status)
