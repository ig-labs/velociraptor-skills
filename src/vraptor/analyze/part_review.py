"""Run and validate one native stack-review part with its bounded retry."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, TypeVar

from vraptor.analyze import line_protocol, prompt_debug, recovery

T = TypeVar("T")


@dataclass(frozen=True)
class PartTask:
    task_id: str
    prompt: str

    @classmethod
    def for_part(cls, stage: str, number: int, prompt: str) -> PartTask:
        return cls(recovery.fingerprint(["part-v1", stage, number]), prompt)


@dataclass(frozen=True)
class DecisionFormat:
    """A review adapter's row reference and validated output columns."""

    reference: str
    columns: dict[str, tuple[str, ...]]
    numeric_reference: bool = False

    def records(self, output: str, name: str) -> list[tuple[int, list[str]]]:
        return line_protocol.tab_records(
            output, output_name=name, allowed_records=self.columns,
            trailing_text_fields={kind: len(keys) + 1 for kind, keys in self.columns.items()},
        )

    def checkpoint(
        self, store: recovery.ChunkStore | None, stage: str, number: int,
        prompt: str, rows: list[dict],
    ) -> PartDecisions:
        return PartDecisions(store, PartTask.for_part(stage, number, prompt), rows, self)


@dataclass
class PartDecisions:
    store: recovery.ChunkStore | None
    task: PartTask
    rows: list[dict]
    format: DecisionFormat

    def _retain(self, decision: dict) -> bool:
        if set(decision) != {"decisions"} or not isinstance(decision["decisions"], list):
            return False
        prose: list[str] = []
        for item in decision["decisions"]:
            if not isinstance(item, dict) or not isinstance(item.get("kind"), str):
                return False
            keys = self.format.columns.get(item["kind"])
            if keys is None or set(item) != {"kind", "position", *keys}:
                return False
            if not all(isinstance(item[key], str) for key in keys):
                return False
            prose.extend(item[key] for key in ("summary", "reason") if key in item)
        return recovery.prose_retainable(prose, (("", self.rows),))

    def _restore_text(self, saved: dict) -> str:
        lines = []
        for item in saved["decisions"]:
            kind = item["kind"]
            position = item["position"]
            if type(position) is not int or not 0 <= position < len(self.rows):
                raise ValueError("Invalid saved row position")
            fields = [item[key] for key in self.format.columns[kind]]
            lines.append("\t".join([kind, str(self.rows[position][self.format.reference]), *fields]))
        return "\n".join([*lines, "END"])

    def _compact(self, accepted_output: str) -> dict:
        positions = {str(row[self.format.reference]): i for i, row in enumerate(self.rows)}
        decisions = []
        records = self.format.records(accepted_output, "accepted part")
        for _, (kind, ref, *fields) in records:
            keys = self.format.columns[kind]
            if self.format.numeric_reference:
                ref = str(int(ref))
            decision = dict(zip(keys, (v.strip() for v in fields), strict=True))
            decisions.append(dict(decision, kind=kind, position=positions[ref]))
        return {"decisions": decisions}

    async def review(
        self, validate: Callable[[str], T],
        submit: Callable[[], Awaitable[tuple[T, dict[str, int], int, str]]],
    ) -> tuple[T, dict[str, int], int]:
        async def reuse(accepted: T):
            return accepted, {}, 0

        async def submit_and_save(save):
            try:
                accepted, usage, attempt, output = await submit()
                if self.store is not None:
                    save(self._compact(output))
                return accepted, usage, attempt
            except (Exception, asyncio.CancelledError):
                if self.store is not None:
                    self.store.failed = True
                raise

        return await recovery.review_chunk(
            self.store, self.task, lambda saved: validate(self._restore_text(saved)),
            retain=self._retain, reuse=reuse, submit=submit_and_save,
        )


class PartCallError(RuntimeError):
    """A runner failure may still return text for the operator's export."""

    def __init__(self, message: str, status: str, output: str | None, *, rate_limited: bool = False):
        super().__init__(message)
        self.status = status
        self.output = output
        self.rate_limited = rate_limited


async def review_text_part(
    *,
    prompt: str,
    fields: dict,
    source_ids: list[str],
    execute: Callable[[str], Awaitable[tuple[str, dict[str, int]]]],
    validate: Callable[[str], T],
    failure: Callable[[Exception], Exception],
    decisions: PartDecisions | None = None,
) -> tuple[T, dict[str, int], int]:
    """Keep the first call and its retry in the same capture slot."""
    async def submit():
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
            except asyncio.CancelledError:
                runner_status = "cancelled"
                raise
            except Exception as exc:
                if isinstance(exc, PartCallError):
                    runner_status, output = exc.status, exc.output
                if attempt == 2 or (isinstance(exc, PartCallError) and exc.rate_limited):
                    raise failure(exc) from exc
            finally:
                # Capture I/O errors must propagate outside the model retry boundary.
                if index is not None:
                    prompt_debug.response(index, attempt=attempt, prompt=prompt, output=output, status=runner_status)
                    prompt_debug.validation(index, attempt, validation_status)
            if validation_status == "accepted":
                return result, usage, attempt, output

    if decisions is None:
        result, usage, attempt, _ = await submit()
        return result, usage, attempt
    return await decisions.review(validate, submit)
