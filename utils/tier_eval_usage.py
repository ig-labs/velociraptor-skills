"""Score known provider tokens from one saved CLI operation."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from vraptor.logging.operations import MAX_LOG_FILES
from vraptor.logging.usage_report import check_routing_attribution, summary_routing_groups, token_counts

_COUNTERS = ("attempts", "input_tokens", "output_tokens", "total_tokens")
_DIMENSIONS = ("stage", "route")


def _count(row: dict, field: str) -> int:
    value = row.get(field)
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid usage counter {field}")
    return value


def _token_totals(row: dict, *, partial: bool) -> tuple[int | None, int | None, int]:
    counts = token_counts(row, partial=partial)
    inputs, outputs, total = (counts[name] for name in _COUNTERS[1:])
    return inputs, outputs, total if total is not None else (inputs or 0) + (outputs or 0)


def _records(ledger: Path, operation: str) -> Iterator[dict]:
    for index in reversed(range(MAX_LOG_FILES)):
        path = ledger.with_name(f"{ledger.name}.{index}") if index else ledger
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("expected a regular usage ledger")
        try:
            stream = path.open(encoding="utf-8")
        except FileNotFoundError:
            continue
        with stream:
            for number, line in enumerate(stream, 1):
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError(f"invalid usage record on line {number}")
                if row.get("operation_id") == operation:
                    yield row


def operation_usage(receipt: dict, ledger: Path | None) -> tuple[list[dict], bool]:
    """Reconcile one operation's attempts with native receipt and ledger totals."""
    operation = receipt.get("operation_id")
    if not isinstance(operation, str) or not operation.strip():
        raise ValueError("missing receipt operation_id")
    summary = receipt.get("token_usage")
    if summary is not None and (
        not isinstance(summary, dict) or summary.get("operation_id", operation) != operation
    ):
        raise ValueError("token usage does not belong to the receipt operation")

    groups: dict[tuple[str, str], dict] = {}
    routing_groups = None
    attempts: dict[tuple[str, int], tuple] = {}
    all_reported = summary is None or (summary.get("usage_complete") is True
                                       and summary.get("log_complete") is True)
    missing_input = missing_output = False

    def add(stage: str, route: str, count: int, inputs: int, outputs: int, total: int) -> None:
        group = groups.setdefault((stage, route), {
            "stage": stage, "route": route, "attempts": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
        })
        group["attempts"] += count
        group["input_tokens"] += inputs
        group["output_tokens"] += outputs
        group["total_tokens"] += total

    for row in _records(ledger, operation) if ledger else ():
        if row.get("event") == "operation_summary":
            if summary is not None and (
                row.get("attempts") != summary.get("attempts")
                or _token_totals(row, partial=row.get("usage_complete") is False)
                != _token_totals(summary, partial=summary.get("usage_complete") is False)
            ):
                raise ValueError("conflicting operation usage totals")
            breakdown = summary_routing_groups(row, _DIMENSIONS)
            if breakdown is not None:
                if routing_groups is not None and routing_groups != breakdown:
                    raise ValueError("conflicting operation routing groups")
                routing_groups = breakdown
            all_reported &= row.get("usage_complete") is True and row.get("log_complete") is True
            summary = row
            continue
        if row.get("event") != "request_usage":
            continue
        invocation, attempt = row.get("invocation_id"), _count(row, "attempt")
        if not isinstance(invocation, str) or not invocation or not attempt:
            raise ValueError("missing usage attempt identity")
        stage, route = row.get("stage") or "unknown", row.get("route") or "unknown"
        if not isinstance(stage, str) or not isinstance(route, str):
            raise ValueError("invalid usage stage or route")
        status = row.get("usage_status")
        inputs, outputs, total = _token_totals(row, partial=status == "partial")
        signature = (stage, route, inputs, outputs, total, status)
        key = (invocation, attempt)
        if key in attempts:
            if attempts[key] != signature:
                raise ValueError("conflicting usage records for one attempt")
            continue
        attempts[key] = signature
        add(stage, route, 1, inputs or 0, outputs or 0, total)
        missing_input |= inputs is None
        missing_output |= outputs is None
        all_reported &= status == "reported" and inputs is not None and outputs is not None

    complete = False
    if summary is not None:
        inputs, outputs, total = _token_totals(summary, partial=summary.get("usage_complete") is False)
        if inputs is None or outputs is None:
            raise ValueError("missing summary token counters")
        expected = (_count(summary, "attempts"), inputs, outputs, total)
        observed = [sum(group[k] for group in groups.values()) for k in _COUNTERS]
        missing = tuple(n - used for n, used in zip(expected, observed))
        absent_attempts, extra_input, extra_output, extra_total = missing
        contradictory_totals = ((extra_input and not missing_input) or (extra_output and not missing_output)
                                or (extra_total and not (missing_input or missing_output)))
        if min(missing) < 0 or (absent_attempts == 0 and contradictory_totals):
            raise ValueError("usage attempts disagree with operation totals")
        if routing_groups is not None:
            observed_groups = {
                key: {"requests": g["attempts"], **{field: g[field] for field in _COUNTERS[1:]}}
                for key, g in groups.items()
            }
            check_routing_attribution(observed_groups, routing_groups, _DIMENSIONS)
            groups.clear()
            for (stage, route), counts in routing_groups.items():
                add(stage, route, counts["requests"], counts["input_tokens"], counts["output_tokens"],
                    counts["total_tokens"])
        elif any(missing):
            # Older attempts may have rotated out. Preserve their known totals.
            add("unknown", "unknown", *missing)
        complete = ((routing_groups is not None or not any(missing)) and all_reported
                    and summary.get("usage_complete") is True and summary.get("log_complete") is True)
    return [groups[key] for key in sorted(groups)], complete
