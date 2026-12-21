"""Verify attributable reasoning and synthesis usage before a bounded escalation."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from vraptor.analyze.limits import ANALYSIS_ROUTE_BY_STAGE
from vraptor.logging import operations, token_usage, usage_report


# Counting a reasoning route alone would include stack field selection before triage.
_BUDGET_STAGES = {
    "assessment", "autoruns-assessment", "autoruns-focused-review", "stack-followup", "group-specialist",
    "artifact-synthesis", "specialized-finding-consolidation", "host-synthesis", "hunt-synthesis",
}


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field in native token ledger")
    return result


def _ledger_rows(path: Path, operation_id: str):
    # Use the same read limits, permission and concurrent-change checks as logs usage.
    # Rotation evicting any part of this operation fails reconciliation below.
    for index in range(operations.MAX_LOG_FILES - 1, -1, -1):
        segment = path.with_name(f"{path.name}.{index}") if index else path
        try:
            lines = usage_report._read(segment)
        except FileNotFoundError:
            if not index or segment.is_symlink():
                raise
            continue
        for line in lines:
            row = json.loads(line, object_pairs_hook=_unique_fields)
            if not isinstance(row, dict):
                raise ValueError("Invalid native token ledger record")
            if row.get("operation_id") == operation_id:
                yield row


AssessmentRequest = tuple[str, str, str, str, str]
StagedRequest = tuple[str, str, str, str, str, str]
_ASSESSMENT_STAGES = {"assessment", "autoruns-assessment", "autoruns-focused-review", "stack-followup"}


def read_usage(
    path: Path,
    operation_id: str,
    *,
    terminal_requests: set[AssessmentRequest] | None = None,
    source_requests: set[StagedRequest] | None = None,
) -> tuple[int, set[AssessmentRequest]]:
    """Reconcile all measured tokens and bind any claimed terminal T2 requests to their final attempts."""
    if (not isinstance(operation_id, str) or not operations.OPERATION_ID_RE.fullmatch(operation_id) or not path.is_absolute()
            or not (path.name == token_usage.LOG_FILENAME or path.name.endswith("-token-usage.jsonl"))):
        raise ValueError("Invalid source operation or token ledger path")
    terminal = set() if terminal_requests is None else terminal_requests
    selected = set() if source_requests is None else source_requests
    for requests, size in ((terminal, 5), (selected, 6)):
        if not isinstance(requests, (set, frozenset)) or any(
                not isinstance(req, tuple) or len(req) != size
                or not all(isinstance(s, str) and operations.SAFE_IDENTIFIER_RE.fullmatch(s) for s in req)
                for req in requests):
            raise ValueError("Invalid assessment request identity")
    if any(req[0] not in _ASSESSMENT_STAGES for req in selected):
        raise ValueError("Invalid assessment request stage")
    # Older native row signals bound to 'assessment' implicitly. New signals
    # include their actual assessment stage even when the task ids happen to match.
    terminal_stages = {req for req in selected if req[1:] in terminal}
    terminal_stages.update(("assessment", *req) for req in terminal - {r[1:] for r in terminal_stages})
    terminal_tasks = {req[:2] for req in terminal_stages}
    selected_tasks = {req[:2] for req in selected} | terminal_tasks
    witnessed = set()
    last_by_task = {}
    command = None
    seen = set()
    responses = set()
    grouped: dict[tuple[str, str], Counter] = {}
    assessed = set()
    summary = None
    for row in _ledger_rows(path, operation_id):
        if type(row.get("schema_version")) is not int or row["schema_version"] != 1:
            raise ValueError("Unsupported source token ledger schema")
        event = row.get("event")
        if command is None:
            command = row.get("command")
            if (event != "operation_started" or row.get("status") != "running"
                    or command not in ("analyze", "collect.analyze", "hunt.analyze")):
                raise ValueError("Missing start of the native source analysis")
            continue
        if row.get("command") != command or summary is not None:
            raise ValueError("Conflicting source operation token records")
        if event == "operation_summary":
            summary = row
            continue
        if (event != "request_usage" or row.get("usage_status") != "reported"
                or row.get("status") not in ("succeeded", "failed", "timeout", "cancelled")):
            raise ValueError("Incomplete native model attempt accounting")
        key = (row.get("invocation_id"), row.get("attempt"))
        response = row.get("request_id")
        has_response = isinstance(response, str) and operations.SAFE_IDENTIFIER_RE.fullmatch(response)
        if (not isinstance(key[0], str) or not key[0] or type(key[1]) is not int or key[1] < 1
                or key in seen or has_response and response in responses):
            raise ValueError("Duplicate or invalid native model attempt identity")
        seen.add(key)
        if has_response:
            responses.add(response)
        stage, route = row.get("stage"), row.get("route")
        if not isinstance(stage, str) or not route or ANALYSIS_ROUTE_BY_STAGE.get(stage) != route:
            raise ValueError("Unrecognized native stage or route in source operation")
        counts = usage_report.token_counts(row)
        if any(value is None for value in counts.values()):
            raise ValueError("Missing source request token counts")
        group = grouped.setdefault((route, stage), Counter())
        group.update(counts)
        group["requests"] += 1
        task_id = row.get("task_id")
        task = (stage, task_id) if isinstance(task_id, str) else None
        if (stage == "assessment" and row["status"] == "succeeded") or task in selected_tasks:
            identity = tuple(row.get(name) for name in ("task_id", "provider", "model", "protocol"))
            if not all(isinstance(s, str) and operations.SAFE_IDENTIFIER_RE.fullmatch(s) for s in identity):
                raise ValueError("Missing native assessment execution identity")
            # Successful corrections share their task id. Only a provider response id
            # identifies which attempt the native validator ultimately accepted.
            request = (stage, *identity, response) if has_response else None
            if request and row["status"] == "succeeded":
                if stage == "assessment":
                    assessed.add(request[1:])
                if request in selected:
                    witnessed.add(request)
            if task in terminal_tasks:
                # Do not fund a rejected attempt that was subsequently corrected, or
                # fall back to an earlier response if the last attempt has no identity.
                last_by_task[task] = request if row["status"] != "cancelled" else None

    if not terminal_stages.issubset(last_by_task.values()):
        raise ValueError("Terminal assessment request does not match its final native attempt")
    if not selected.issubset(witnessed | terminal_stages):
        raise ValueError("Missing matching assessment stage and request in source operation ledger")
    exits = {("complete", 0)}
    if terminal:
        exits.update({("failed", 1), ("failed", 2), ("partial", 2)})
    if (summary is None or summary.get("scope") != "command" or type(summary.get("exit_code")) is not int
            or (summary.get("status"), summary["exit_code"]) not in exits
            or summary.get("usage_complete") is not True or summary.get("log_complete") is not True
            or summary.get("persistence_enabled") is not True or summary.get("persistence_error") is not False
            or summary.get("log_file") != str(path)):
        raise ValueError("No verifiable completed source operation in its original token ledger")
    expected = {"records_dropped": 0, "unavailable_requests": 0, "partial_requests": 0,
                "attempts": len(seen), "reported_requests": len(seen)}
    if any(type(summary.get(k)) is not int or summary[k] != n for k, n in expected.items()):
        raise ValueError("Incomplete source operation request coverage")
    if usage_report.summary_routing_groups(summary, ("route", "stage")) != grouped:
        raise ValueError("Source request token attribution disagrees with the terminal summary")
    total = sum(group["total_tokens"] for (_, stage), group in grouped.items() if stage in _BUDGET_STAGES)
    return total, assessed | terminal | {req[1:] for req in witnessed}
