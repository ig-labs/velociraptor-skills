"""Bounded native hunt execution diagnostics, independent of analyst coverage."""
from __future__ import annotations

from html import escape
import json
import re
from typing import Any, Iterator, Mapping

from vraptor.analyze import flow
from vraptor.autoruns import linux as linux_autoruns
from vraptor.logging.operations import sanitize_server_message

SAMPLE_LIMIT = 20
LOG_FLOW_LIMIT = 5
LOG_CACHE_LIMIT = 256
# Keyed by the selected hunt plus the native client and flow identity.
LogCache = dict[tuple[str, str, str], tuple[tuple, str, tuple[str, ...]]]
# Cap the rows read even when a large flow produces no qualifying log messages.
_LOG_QUERY = """
SELECT ClientId, FlowId, level, message
FROM foreach(row=parse_json_array(data=DiagnosticFlows), query={
    SELECT ClientId, FlowId, level, message
    FROM foreach(row={
        SELECT level, message FROM flow_logs(client_id=ClientId, flow_id=FlowId)
        LIMIT 200
    })
    WHERE level =~ '^(ERROR|WARN|WARNING|ALERT)$'
       OR message =~ '(?i)(skipp|exclud|not mounted|cannot open|permission denied|no such file)'
    LIMIT 3
})
"""
_SOURCE_SUBJECT = re.compile(r"\b(filesystem|mount(?:point)?|tmpfs|journal|log file|event log|input source|source path)\b", re.I)
_SOURCE_LIMIT = re.compile(
    r"\b(skipp(?:ing|ed)|exclud(?:ing|ed)|unavailable|unmounted|not mounted|"
    r"cannot (?:read|open)|could not (?:read|open)|permission denied|no such file or directory)\b",
    re.I,
)


def _rows(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    try:
        count = int(value)
    except ValueError:
        return None
    return count if count >= 0 else None


def _flow_rows(context: Mapping[str, Any]) -> int | None:
    for key in ("total_collected_rows", "total_rows", "TotalCollectedRows", "TotalRows"):
        if (count := _rows(context.get(key))) is not None:
            return count
    return None


def _message(value: Any) -> str:
    return sanitize_server_message(value)[0][:320] if isinstance(value, str) and value.strip() else ""


def _read_logs(api: Any, identities, *, timeout: int) -> list[dict[str, Any]] | None:
    env = {"DiagnosticFlows": json.dumps([{"ClientId": c, "FlowId": f} for c, f in identities])}
    try:
        return api.query(_LOG_QUERY, env, max_wait=min(10, timeout), max_row=15, timeout=timeout)
    except Exception:
        return None


def linux_autoruns_scan(api: Any, client_id: str, flow_id: str) -> str:
    """A finished Autoruns flow can have exit-code 3 warnings despite returning rows."""
    if not client_id or not flow_id:
        return "unavailable"
    identity = (client_id, flow_id)
    logs = _read_logs(api, [identity], timeout=5)
    if logs is None:
        return "unavailable"
    for log in logs:
        if flow.flow_identifiers(log) == identity:
            if status := linux_autoruns.scan_warning(str(log.get("message") or "")):
                return status
    return "sampled"


def _requested(context: Mapping[str, Any]) -> Any:
    request = context.get("request") or {}
    return context.get("requested_artifacts") or (request.get("artifacts") if isinstance(request, Mapping) else [])


def attach_flow_logs(
    api: Any, rows: list[dict[str, Any]], *, hunt_id: str = "", cache: LogCache | None = None,
) -> None:
    """Bounded log sample, prioritizing failed and empty flows before Linux Autoruns."""
    candidates = []
    for row in rows:
        ctx = flow.nested_flow(row)
        # Native status text also appears in the retained status sample.
        if isinstance(ctx, dict) and ctx.get("status"):
            ctx["status"] = _message(ctx["status"])
        for stat in ctx.get("query_stats") or []:
            if isinstance(stat, dict) and stat.get("error_message"):
                stat["error_message"] = _message(stat["error_message"])
        state = flow.classify_flow(row)
        if state == flow.FLOW_FAILED_TERMINAL:
            priority = 0
        elif state == flow.FLOW_SUCCESSFUL_TERMINAL and _flow_rows(ctx) == 0:
            priority = 1
        elif state == flow.FLOW_SUCCESSFUL_TERMINAL and linux_autoruns.matches(
            _single_name(_requested(ctx) or flow.flow_result_sources(row))
        ):
            priority = 2
        else:
            continue
        identity = flow.flow_identifiers(row)
        if all(identity) and (_rows(ctx.get("total_logs")) or 0) > 0:
            candidates.append((priority, identity, row))
    selected = {key: row for _, key, row in sorted(candidates, key=lambda c: c[:2])[:LOG_FLOW_LIMIT]}
    versions = {}
    if cache is not None:
        for identity, row in list(selected.items()):
            context = flow.nested_flow(row)
            version = (flow.flow_state(row), _rows(context.get("total_logs")), str(context.get("active_time") or ""))
            key = (hunt_id, *identity)
            versions[key] = version
            previous = cache.get(key)
            if previous and previous[0] == version:
                row.update(diagnostic_log_status=previous[1], diagnostic_log_sample=list(previous[2]))
                del selected[identity]
    if not selected:
        return
    for row in selected.values():
        row.pop("diagnostic_log_sample", None)
    logs = _read_logs(api, selected, timeout=15)
    outcome = "unavailable" if logs is None else "sampled"
    for row in selected.values():
        row["diagnostic_log_status"] = outcome
    for log in logs or []:
        row = selected.get(flow.flow_identifiers(log))
        if row is not None and (msg := _message(log.get("message"))):
            messages = row.setdefault("diagnostic_log_sample", [])
            if msg not in messages and len(messages) < 3:
                messages.append(msg)
    if cache is not None:
        for identity, row in selected.items():
            key = (hunt_id, *identity)
            if key not in cache and len(cache) >= LOG_CACHE_LIMIT:
                del cache[next(iter(cache))]
            cache[key] = versions[key], outcome, tuple(row.get("diagnostic_log_sample") or ())


def _single_name(values: Any) -> str:
    if isinstance(values, (list, tuple)) and len(values) == 1 and isinstance(values[0], str):
        return values[0]
    return ""


def records(row: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    """Keep query counts at their native scope. A flow total cannot be split by source."""
    context = flow.nested_flow(row)
    client, flow_id = flow.flow_identifiers(row)
    if not client or not flow_id:
        return
    state = flow.flow_state(row)
    stats = [s for s in context.get("query_stats") or [] if isinstance(s, Mapping)]
    requested = _requested(context)
    sole_artifact = _single_name(requested)
    # One emitting source cannot establish the requested scope of a whole
    # flow. Use it only to recognise Linux Autoruns scan diagnostics.
    autoruns_source = not requested and linux_autoruns.matches(_single_name(flow.flow_result_sources(row)))
    flow_rows = _flow_rows(context)
    flow_reason = _message(context.get("status"))
    logs = row.get("diagnostic_log_sample") or []
    for stat in stats or [{}]:
        artifact = stat.get("Artifact") if isinstance(stat.get("Artifact"), str) else ""
        artifact = artifact or _single_name(stat.get("names_with_response")) or sole_artifact
        query_reason = _message(stat.get("error_message"))
        count = _rows(stat.get("result_rows")) if stat else flow_rows
        # A query can span several named sources, and a flow can span several queries.
        # This field always describes the scope named in row_count_scope.
        scope = "query" if stat else "flow"
        limitation_scope = next((unit for unit, text in (
            ("query", query_reason), ("flow", flow_reason), *(("flow", entry) for entry in logs)
        ) if (_SOURCE_LIMIT.search(text) and _SOURCE_SUBJECT.search(text))
           or ((linux_autoruns.matches(artifact) or (not artifact and autoruns_source))
               and linux_autoruns.scan_warning(text))), None)
        yield {
            "client_id": client, "flow_id": flow_id, "artifact": artifact or None,
            "query_id": stat.get("query_id"), "flow_state": state or "unknown",
            "query_state": stat.get("status"), "row_count": count, "row_count_scope": scope,
            "query_error": query_reason, "flow_status_message": flow_reason,
            "flow_log_sample": list(logs), "flow_log_status": row.get("diagnostic_log_status", "not_sampled"),
            "source_visibility": "limitation_reported" if limitation_scope else "unverified",
            "source_visibility_scope": limitation_scope,
            "review_status": "not_assessed",
        }


def rank(record: Mapping[str, Any]) -> tuple:
    failure = (
        flow.classify_flow(record["flow_state"]) == flow.FLOW_FAILED_TERMINAL
        or bool(record["query_error"]) or record.get("query_state") in ("GENERIC_ERROR", "UNKNOWN_FLOW", 10, 11)
    )
    return (not failure, record["source_visibility"] != "limitation_reported",
            record["row_count"] != 0, record["client_id"], record["flow_id"],
            record["artifact"] or "", str(record["query_id"] or ""))


def apply_accepted_positions(records: list[dict[str, Any]], positions: Mapping[str, Any] | None) -> None:
    """Attach an accepted source position only on an exact source identity match."""
    if not positions or positions.get("complete") is not True:
        return
    matched: dict[tuple[str, str, str], list] = {}
    for record in records:
        key = (record["client_id"], record["flow_id"], record.get("artifact"))
        if all(key):
            matched.setdefault(key, []).append(record)
    for source in (positions.get("sources") or {}).values():
        if isinstance(source, Mapping) and (count := _rows(source.get("row_count"))) is not None:
            key = (source.get("client_id"), source.get("flow_id"), source.get("artifact"))
            for record in matched.get(key, []):
                record.update(review_status="accepted_source_position", accepted_source_position=count)


def report_lines(execution: Mapping[str, Any], positions: Mapping[str, Any] | None = None) -> list[str]:
    diagnostic = execution.get("flow_diagnostics") or {}
    sample = [dict(record) for record in (diagnostic.get("sample") or [])[:5]]
    if not sample:
        return []
    apply_accepted_positions(sample, positions)
    lines = [f"- Flow diagnostics (showing {len(sample)} of {diagnostic['count']} query/flow records):"]
    for record in sample:
        key = (record["client_id"], record["flow_id"], record.get("artifact"))
        identity = " / ".join(escape(str(v)).replace("`", "'") for v in key if v)
        count = record["row_count"]
        position = record.get("accepted_source_position")
        review = f"accepted source position {position}" if position is not None else "review not assessed"
        evidence = dict.fromkeys(filter(None, (record.get("query_error"), record.get("flow_status_message"),
                                               *(record.get("flow_log_sample") or []))))
        text = "; ".join(escape(s).replace("`", "'") for s in evidence)
        visibility = ""
        if record["source_visibility"] == "limitation_reported":
            visibility = f", source limitation reported at {record['source_visibility_scope']} scope"
        elif count == 0:
            visibility = ", source visibility unverified"
        query_state = record.get("query_state")
        state = (f"{record['flow_state']}, query {query_state}" if query_state is not None else record["flow_state"])
        detail = f" Native diagnostic: `{text}`" if text else ""
        if not detail and flow.classify_flow(record["flow_state"]) == flow.FLOW_FAILED_TERMINAL:
            detail = f" Native reason unavailable (flow logs {record['flow_log_status'].replace('_', ' ')})."
        lines.append(f"  - `{identity}` — {state}, {record['row_count_scope']} rows "
                     f"{count if count is not None else 'unknown'}, {review}{visibility}.{detail}")
    return lines
