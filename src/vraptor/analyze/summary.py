"""Compact human-facing summaries for Velociraptor analysis results."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping

from vraptor.analyze import references as evidence_references
from vraptor.analyze.reporting import current_policy
from vraptor.analyze.report_priority import display_priority, priority_key, priority_metadata, rank_findings
from vraptor.common.hashing import canonical_json


SUPPLEMENT_VALUE_CHARS = 600


def review_outcome(outcome: Mapping[str, Any]) -> str | None:
    """Classify one terminal task, independent of its attempt history."""
    status = outcome.get("status")
    if status == "accepted":
        return "reused" if outcome.get("reused") else "newly_accepted"
    return status if status in {"failed", "waived"} else None


def count_chunk_outcome(counts: dict[str, Any], outcome: Mapping[str, Any]) -> None:
    if label := review_outcome(outcome):
        counts[f"{label}_chunk_count"] += 1
        if label == "newly_accepted" and outcome.get("checkpoint_skipped"):
            counts["uncached_chunk_count"] += 1
        if stages := outcome.get("stage_recovery"):
            totals = counts.setdefault("stage_recovery", {})
            for stage, count in stages.items():
                totals[stage] = totals.get(stage, 0) + count


def chunk_review_counts(outcomes: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    counts = dict.fromkeys(("reused_chunk_count", "newly_accepted_chunk_count", "uncached_chunk_count",
                            "failed_chunk_count", "waived_chunk_count"), 0)
    for outcome in outcomes:
        count_chunk_outcome(counts, outcome)
    return counts


def host_review_counts(*, split_triage: bool) -> dict[str, dict[str, int]]:
    reviews = {"chunk_review": chunk_review_counts()}
    if split_triage:
        reviews["assessment_review_counts"] = dict.fromkeys(("reused", "newly_accepted", "failed", "waived"), 0)
    return reviews


def format_chunk_review(counts: Mapping[str, Any], *, show_waived: bool = False) -> str:
    uncached = counts.get("uncached_chunk_count") or 0
    retention = f" ({uncached} uncached)" if uncached else ""
    text = (
        f"{counts.get('reused_chunk_count', 0)} reused, {counts['newly_accepted_chunk_count']} new{retention}, "
        f"{counts.get('failed_chunk_count', 0)} failed"
    )
    return text + (f", {counts['waived_chunk_count']} waived" if show_waived else "")


def flow_chunk_review_lines(result: Mapping[str, Any]) -> list[str]:
    counts = result.get("chunk_review")
    if not counts:
        return []
    lines = [f"- Chunk review (this run): {format_chunk_review(counts, show_waived=True)}"]
    if assessments := result.get("assessment_review_counts"):
        lines.append(
            f"- Assessment tasks (this run): {assessments['reused']} reused, "
            f"{assessments['newly_accepted']} new, {assessments['failed']} failed, {assessments['waived']} waived"
        )
    return lines


def unique_limitations(values: Iterable[str]) -> list[str]:
    """Remove protocol prefixes and exact normalized duplicates without losing caveats."""
    result = []
    seen = set()
    for value in values:
        text = re.sub(r"^(?:-\s+)?LIMITATION\s*\t\s*", "", str(value).strip())
        key = " ".join(text.casefold().split()).rstrip(".")
        if key and key not in seen:
            result.append(text)
            seen.add(key)
    return result

_TIMESTAMP_FIELDS = (
    "timestamp",
    "eventtime",
    "eventtimestamp",
    "datetime",
    "starttime",
    "endtime",
    "created",
    "creationtime",
    "modified",
    "lastmodified",
    "lastactive",
    "lastruntime",
    "mtime",
    "atime",
    "ctime",
)
_HOST_FIELDS = ("hostname", "fqdn", "computer", "host", "clientid")
_NATIVE_TIME_FIELDS = (*_TIMESTAMP_FIELDS, "time", "timecreated", "systemtimecreatedsystemtime",
                       "keymtime", "keylastwritetimestamp", "lastwritetime", "filemtime", "compiletime",
                       "lastexecution", "created0x10", "created0x30", "lastmodified0x10", "lastmodified0x30")
_ACTOR_FIELDS = (
    "username",
    "user",
    "accountname",
    "targetusername",
    "subjectusername",
    "sid",
    "usersid",
    "logonid",
    "sessionid",
)
_ACTION_FIELDS = (
    "commandline",
    "processname",
    "process",
    "imagepath",
    "image",
    "executable",
    "action",
    "eventid",
    "description",
    "path",
    "name",
)


def safe_artifact_name(value: str) -> str:
    raw = str(value).strip() or "unknown-artifact"
    token = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-.")
    readable = (token or "unknown-artifact")[:120].rstrip("-.")
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]
    return f"{readable}--{digest}"


def artifact_report_file(root: Path, artifact: str) -> Path:
    return root / f"{safe_artifact_name(artifact)}.md"


def _visible_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    return {
        str(name): value
        for name, value in fields.items()
        if re.sub(r"[^a-z0-9]", "", str(name).casefold())
        not in {"evidencesha256", "evidencehash", "deduphash"}
    }


def _preview(value: Any, *, limit: int | None = None) -> str:
    limit = current_policy().preview_chars if limit is None else limit
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    text = re.sub(r"\s+", " ", text)
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def compress_refs(values: Iterable[Any]) -> str:
    by_alias: dict[str, set[int]] = {}
    for value in values:
        reference = str(value or "").strip()
        if not reference:
            continue
        alias, row_number = evidence_references.parse_source_reference(reference)
        by_alias.setdefault(alias, set()).add(row_number)
    ranges: list[str] = []
    for alias in sorted(by_alias, key=evidence_references.parse_source_alias):
        start: int | None = None
        end: int | None = None
        for row_number in sorted(by_alias[alias]):
            if start is None or end is None:
                start = end = row_number
                continue
            if row_number == end + 1:
                end = row_number
                continue
            ranges.append(
                f"{alias}-R{start}"
                if start == end
                else f"{alias}-R{start}–R{end}"
            )
            start = end = row_number
        if start is not None and end is not None:
            ranges.append(
                f"{alias}-R{start}"
                if start == end
                else f"{alias}-R{start}–R{end}"
            )
    return ", ".join(ranges) or "-"


def _source_group_key(evidence: Mapping[str, Any]) -> tuple[str, ...]:
    source = dict(evidence.get("source") or {})
    has_source_row = bool(source.get("source_row_number"))
    return (
        str(source.get("hostname") or source.get("fqdn") or ""),
        str(source.get("client_id") or ""),
        str(source.get("flow_id") or ""),
        str(source.get("artifact") or evidence.get("artifact") or ""),
        str(source.get("source_alias") or ""),
        str(source.get("source") or ""),
        "" if has_source_row else str(int(evidence.get("chunk_index") or 0) + 1),
        "" if has_source_row else str(int(evidence.get("chunk_count") or 0)),
    )


def grouped_sources(evidence_rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for raw in evidence_rows:
        evidence = dict(raw)
        key = _source_group_key(evidence)
        group = groups.setdefault(
            key,
            {
                "hostname": key[0],
                "client_id": key[1],
                "flow_id": key[2],
                "artifact": key[3],
                "source_alias": key[4],
                "source": key[5],
                "chunk": f"{key[6]}/{key[7]}" if key[7] not in {"", "0"} else "",
                "refs": [],
            },
        )
        group["refs"].append(evidence.get("ref"))
    rendered: list[dict[str, Any]] = []
    for group in groups.values():
        group["refs"] = compress_refs(group["refs"])
        rendered.append(group)
    return rendered


def _example_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    """Keep selected review fields and the exact native host/time fields attached to this ref."""
    fields = _visible_fields(dict(row.get("fields") or {}))
    source = row.get("source")
    scope = source.get("native_scope_fields") if isinstance(source, Mapping) else None
    scope = scope or row.get("native_scope_fields")
    return {"fields": fields, **({"native_scope_fields": dict(scope)} if isinstance(scope, Mapping) and scope else {})}


def representative_examples(
    evidence_rows: Iterable[Mapping[str, Any]],
    *,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    limit = current_policy().examples_per_finding if limit is None else limit
    examples: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in sorted(
        evidence_rows, key=lambda row: canonical_json(row, ensure_ascii=False)
    ):
        evidence = dict(raw)
        payload = _example_payload(evidence)
        if not any(payload.values()):
            continue
        identity = canonical_json(payload, ensure_ascii=False)
        if identity in seen:
            continue
        seen.add(identity)
        examples.append(
            {
                "ref": str(evidence.get("ref") or ""),
                "label": (
                    f"{evidence.get('artifact', '')}:{evidence.get('ref', '')}"
                    if evidence.get("artifact")
                    else str(evidence.get("ref") or "")
                ),
                "artifact": str(evidence.get("artifact") or ""),
                **payload,
                "fields": preview_fields(payload["fields"]),
            }
        )
        if len(examples) >= limit:
            break
    return examples


def preview_fields(fields: Mapping[str, Any], *, limit: int | None = None) -> dict[str, str]:
    return {
        name: _preview(value, limit=limit)
        for name, value in _visible_fields(fields).items()
    }


def compact_result(
    result: Mapping[str, Any],
    *,
    artifact_reports: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build the compact JSON contract returned to chat, GUI, and CLI."""
    payload = copy.deepcopy(dict(result))
    payload["limitations"] = unique_limitations(payload.get("limitations") or [])
    compact_findings: list[dict[str, Any]] = []
    policy = current_policy()
    all_findings = rank_findings(payload.get("findings") or [])
    declared_finding_count = (
        len(all_findings)
        if payload.get("final_review")
        else max(len(all_findings), int(payload.get("finding_count") or 0))
    )
    for index, finding in enumerate(all_findings):
        evidence = list(finding.get("evidence") or [])
        has_source_evidence = bool(evidence)
        compact_findings.append(
            {
                "id": str(finding.get("id") or ""),
                **priority_metadata(finding),
                **({"priority_overrides": finding["priority_overrides"]} if finding.get("priority_overrides") else {}),
                "confidence": str(finding.get("confidence") or "unknown"),
                "domains": list(finding.get("domains") or []),
                "summary": str(finding.get("summary") or ""),
                "occurrence_count": (
                    len(evidence)
                    if has_source_evidence
                    else int(finding.get("occurrence_count") or 0)
                ),
                "sources": (
                    grouped_sources(evidence)
                    if has_source_evidence
                    else copy.deepcopy(list(finding.get("sources") or []))
                ),
                "example_coverage": (
                    "selected_source_rows" if has_source_evidence else
                    str(finding.get("example_coverage") or ("retained_examples_only" if finding.get("examples") else "unavailable"))
                ),
                "available_example_count": (
                    len({canonical_json(example, ensure_ascii=False) for example in map(_example_payload, evidence)
                         if any(example.values())})
                    if has_source_evidence else int(finding.get("available_example_count", len(finding.get("examples") or [])))
                ),
                "examples": (
                    representative_examples(evidence)
                    if has_source_evidence
                    else [
                        {**copy.deepcopy(example), "fields": preview_fields(example.get("fields") or {})}
                        for example in list(finding.get("examples") or [])[:policy.examples_per_finding]
                    ]
                ),
            }
        )
    payload["findings"] = compact_findings
    payload["finding_count"] = declared_finding_count
    payload["primary_finding_count"] = min(
        len(compact_findings), policy.detailed_findings
    )
    payload["indexed_finding_count"] = max(
        0, len(compact_findings) - policy.detailed_findings
    )
    payload["findings_omitted_from_summary"] = max(
        0, declared_finding_count - len(compact_findings)
    )
    payload["relevant_context"] = [
        {
            "summary": str(item.get("summary") or "Relevant context"),
            "finding_id": str(item.get("finding_id") or ""),
            "context_type": str(item.get("context_type") or "general"),
            "artifact": str(item.get("artifact") or ""),
            "ref": str(item.get("ref") or ""),
            **_example_payload(item),
            "fields": preview_fields(item.get("fields") or {}),
        }
        if isinstance(item, Mapping)
        else str(item)
        for item in prioritized_context(payload.get("relevant_context") or [], all_findings)
    ]
    by_priority: dict[str, dict[str, int]] = {}
    for index, finding in enumerate(compact_findings):
        group = by_priority.setdefault(finding["report_priority"], {
            "total": 0, "detailed": 0, "indexed": 0, "omitted_examples": 0,
        })
        detailed = index < policy.detailed_findings
        group["total"] += 1
        group["detailed" if detailed else "indexed"] += 1
        available = finding["available_example_count"]
        group["omitted_examples"] += max(0, available - (len(finding["examples"]) if detailed else 0))
    payload["reporting"] = {
        "total_findings": len(compact_findings),
        "detailed_findings": payload["primary_finding_count"],
        "indexed_findings": payload["indexed_finding_count"],
        "omitted_examples": sum(item["omitted_examples"] for item in by_priority.values()),
        "priority_counts": by_priority,
        "context_omitted": max(0, len(result.get("relevant_context") or []) - policy.context_items),
    }
    if "investigative_leads" in payload:
        leads = list(payload["investigative_leads"] or [])
        payload["investigative_lead_count"] = len({item["candidate_id"] for item in leads})
        payload["investigative_leads"] = [
            {
                **{key: value for key, value in item.items() if key != "_full_fields"},
                "fields": preview_fields(item.get("fields") or {}),
            }
            for item in leads
        ]
    if artifact_reports:
        payload["artifact_reports"] = dict(sorted(artifact_reports.items()))
    payload["evidence_persisted"] = False
    return payload


def prioritized_context(items: Iterable[Any], findings: Iterable[Mapping[str, Any]]) -> list[Any]:
    """Rank finding-linked context without assigning an inferred severity."""
    by_id = {str(item.get("id") or ""): item for item in findings}
    return sorted(items, key=lambda item: (
        priority_key(by_id.get(str(item.get("finding_id") or ""), item))
        if isinstance(item, Mapping) else priority_key({}),
        canonical_json(item, ensure_ascii=False),
    ))


def source_group_text(group: Mapping[str, Any]) -> str:
    identity = str(group.get("hostname") or group.get("client_id") or "unknown host")
    client_id = str(group.get("client_id") or "")
    if client_id and client_id != identity:
        identity += f" ({client_id})"
    components = [identity]
    if group.get("flow_id"):
        components.append(str(group["flow_id"]))
    if group.get("artifact"):
        components.append(str(group["artifact"]))
    if group.get("source") and group.get("source") != group.get("artifact"):
        components.append(str(group["source"]))
    if group.get("refs"):
        components.append(str(group["refs"]))
    elif group.get("chunk"):
        components.append(f"chunk {group['chunk']} {group.get('refs', '-')}".strip())
    return " / ".join(components)


def _priority_change_lines(finding: Mapping[str, Any]) -> list[str]:
    lines = []
    for change in finding.get("priority_overrides") or []:
        refs = compress_refs(change["refs"])
        from_refs = compress_refs(change["from_refs"])
        prior = f" on `{from_refs}`" if from_refs != refs else ""
        lines.append(
            f"- Priority changed from `{change['from']}`{prior} to `{change['to']}` "
            f"based on `{refs}`. {change['rationale']}"
        )
    return lines


def render_compact_findings(result: Mapping[str, Any], *, _compacted: bool = False) -> list[str]:
    summary = result if _compacted else compact_result(result)
    findings = list(summary.get("findings") or [])
    if not findings:
        if result.get("review_status") == "not_requested":
            return ["No preliminary candidates were returned; final review was not requested. This is not a benign verdict."]
        if dict(result.get("final_review") or {}).get("status") == "failed":
            return ["Supported findings unavailable: final AI review failed."]
        return ["No reportable findings were identified."]
    primary_count = min(
        len(findings),
        max(
            0,
            int(summary.get("primary_finding_count", current_policy().detailed_findings)),
        ),
    )
    lines: list[str] = []
    for finding in findings[:primary_count]:
        finding_id = str(finding.get("id") or "Finding")
        lines.extend(
            [
                f"### {finding_id}: {finding.get('summary', '')}",
                "",
                f"- Confidence: `{finding.get('confidence', 'unknown')}`",
                f"- Report priority: `{display_priority(finding)}`",
                *_priority_change_lines(finding),
                "- ATT&CK tactics: "
                + (", ".join(finding.get("domains") or []) or "not specified"),
                f"- Selected supporting rows: {int(finding.get('occurrence_count') or 0)}",
            ]
        )
        for source in finding.get("sources") or []:
            lines.append(f"- Source: `{source_group_text(source)}`")
        examples = list(finding.get("examples") or [])
        if examples:
            lines.extend(["", "Representative examples:", ""])
            for example in examples:
                fields = "; ".join(
                    f"{name}={value}"
                    for name, value in dict(example.get("fields") or {}).items()
                )
                lines.append(f"- `{example.get('label') or example.get('ref') or '-'}` {fields}")
        lines.append("")
    indexed_findings = findings[primary_count:]
    if indexed_findings:
        lines.extend(["### Additional findings index", ""])
        for finding in indexed_findings:
            finding_id = str(finding.get("id") or "Finding")
            confidence = str(finding.get("confidence") or "unknown")
            finding_summary = _preview(str(finding.get("summary") or ""))
            occurrence_count = int(finding.get("occurrence_count") or 0)
            lines.append(
                f"- `{finding_id}` [{display_priority(finding)}; confidence={confidence}] {finding_summary} "
                f"(selected supporting rows: {occurrence_count})"
            )
            lines.extend("  " + line for line in _priority_change_lines(finding))
        lines.append("")
    omitted = int(summary.get("findings_omitted_from_summary") or 0)
    if omitted:
        lines.append(
            f"{omitted} additional finding group(s) were not available in this "
            "compact result; consult linked detailed reports when present."
        )
    lines.append(
        f"Finding representation: {primary_count} detailed, "
        f"{len(indexed_findings)} indexed, {omitted} unavailable."
    )
    return lines


def render_final_review(
    result: Mapping[str, Any], *, compact: bool = False,
) -> list[str]:
    review = dict(result.get("final_review") or {})
    if not review:
        return []
    lines = ["", "### Final AI review", "",
             f"- Status: `{review.get('status')}`; candidates: {review.get('candidate_count', 0)}; "
             f"supported findings: {len(result.get('findings') or [])}."]
    leads = list(result.get("investigative_leads") or [])
    if leads:
        lines.extend(["", "### Unresolved investigative leads", ""])
        for item in rank_findings(leads)[:current_policy().context_items] if compact else rank_findings(leads):
            text = _preview(item.get("summary")) if compact else item.get("summary")
            lines.append(f"- `{item.get('candidate_id')}` `{item.get('ref')}`: {text}")
        if compact and len(leads) > current_policy().context_items:
            lines.append(f"- {len(leads) - current_policy().context_items} additional source-linked lead entries in the report.")
    if review.get("dispositions"):
        lines.extend(["", "### Candidate dispositions", ""])
        if compact:
            lines.append(f"- All {len(review['dispositions'])} dispositions and source references "
                         "are retained in the report and structured result.")
            return lines
        for item in review["dispositions"]:
            lines.append(f"- `{item['candidate_id']}` → `{item['disposition']}` "
                         f"{('→ `' + item['finding_id'] + '` ') if item.get('finding_id') else ''}"
                         f"({compress_refs(item['refs'])}): {item['rationale']}")
    return lines


def render_follow_up(result: Mapping[str, Any]) -> list[str]:
    values = [str(value).strip() for value in result.get("bounded_follow_up") or [] if str(value).strip()]
    limit = current_policy().follow_up_actions
    lines = [f"- {value}" for value in values[:limit]]
    if len(values) > limit:
        lines.append(f"- {len(values) - limit} additional action(s) retained in the structured result.")
    return lines or ["- No bounded follow-up was returned."]


def render_relevant_context(result: Mapping[str, Any], *, _compacted: bool = False) -> list[str]:
    """Render bounded context with its finding and semantic relationship."""
    summary = result if _compacted else compact_result(result)
    items = list(summary.get("relevant_context") or [])
    if not items:
        return ["No additional finding-linked context was retained."]
    lines: list[str] = []
    for raw in items[:current_policy().context_items]:
        if not isinstance(raw, Mapping):
            lines.append(f"- {raw}")
            continue
        finding_id = str(raw.get("finding_id") or "environment")
        context_type = str(raw.get("context_type") or "general")
        ref = str(raw.get("ref") or "-")
        artifact = str(raw.get("artifact") or "")
        fields = "; ".join(
            f"{name}={value}"
            for name, value in dict(raw.get("fields") or {}).items()
        )
        source = " / ".join(value for value in (artifact, ref) if value) or "unknown source"
        suffix = f" — {fields}" if fields else ""
        lines.append(
            f"- `{finding_id}` `{context_type}` `{source}`: "
            f"{raw.get('summary') or 'Relevant context'}{suffix}"
        )
    return lines


def _normalized_field_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).casefold())


def _normalized_field_map(fields: Mapping[str, Any]) -> dict[str, tuple[str, Any]]:
    return {_normalized_field_name(name): (str(name), value) for name, value in fields.items()}


def _utc_timestamp(value: Any) -> str:
    """Return an unambiguous UTC timestamp or an empty value.

    Naive timestamps are deliberately omitted because labelling them UTC would
    strengthen the source evidence beyond what the row establishes.
    """
    raw = str(value or "").strip()
    parsed: datetime | None = None
    if re.fullmatch(r"\d{10}(?:\.\d+)?", raw):
        parsed = datetime.fromtimestamp(float(raw), tz=timezone.utc)
    elif re.fullmatch(r"\d{13}", raw):
        parsed = datetime.fromtimestamp(int(raw) / 1_000, tz=timezone.utc)
    elif re.fullmatch(r"\d{16}", raw):
        parsed = datetime.fromtimestamp(int(raw) / 1_000_000, tz=timezone.utc)
    elif re.fullmatch(r"\d{19}", raw):
        parsed = datetime.fromtimestamp(int(raw) / 1_000_000_000, tz=timezone.utc)
    else:
        candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return ""
        if parsed.tzinfo is None:
            return ""
    return parsed.astimezone(timezone.utc).isoformat(
        timespec="microseconds" if parsed.microsecond else "seconds"
    ).replace("+00:00", "Z")


def _timeline_values(
    normalized: Mapping[str, tuple[str, Any]],
    names: Iterable[str],
    *,
    limit: int,
) -> str:
    values: list[str] = []
    for name in names:
        if name not in normalized:
            continue
        original_name, value = normalized[name]
        preview = _preview(value, limit=160)
        if preview:
            values.append(f"{original_name}={preview}")
        if len(values) >= limit:
            break
    return "; ".join(values)


def _timeline_rows(
    *,
    fields: Mapping[str, Any],
    native_scope_fields: Mapping[str, Any],
    default_host: str,
    evidence_source: str,
    interpretation: str,
    confidence: str,
) -> Iterable[tuple[str, str, str, str, str, str, str]]:
    native = _normalized_field_map(native_scope_fields)
    normalized = {**_normalized_field_map(fields), **native}
    host = default_host
    host_fields = ("hostname", "fqdn", "computer", "computername", "systemcomputer", "host", "clientid") if native else _HOST_FIELDS
    for name in host_fields:
        if name not in normalized:
            continue
        value = normalized[name][1]
        if native and not isinstance(value, str):
            continue
        if str(value).strip():
            host = _preview(value, limit=120)
            break
    actor = _timeline_values(normalized, _ACTOR_FIELDS, limit=3) or "-"
    action = _timeline_values(normalized, _ACTION_FIELDS, limit=3)
    selected = []
    # Preserve the original keys when multiple time fields have the same lookup name.
    for name, value in native_scope_fields.items():
        if _normalized_field_name(name) in _NATIVE_TIME_FIELDS and (utc := _utc_timestamp(value)):
            selected.append((utc, f"Source field: {name}"))
    if not selected:
        for name in _TIMESTAMP_FIELDS:
            if name in normalized and (utc := _utc_timestamp(normalized[name][1])):
                selected.append((utc, action or _preview(interpretation, limit=240) or "-"))
                break
    for timestamp, recorded_action in selected:
        yield (timestamp, host or "-", actor, recorded_action, evidence_source or "-",
               _preview(interpretation, limit=240) or "-", confidence or "unknown")


def _timeline_cell(value: Any) -> str:
    return _preview(value, limit=320).replace("|", "\\|") or "-"


def render_utc_timeline(
    result: Mapping[str, Any],
    *,
    default_host: str = "",
    limit: int | None = None,
) -> list[str]:
    """Render a bounded evidence-linked timeline from time-bearing examples.

    Only timezone-aware ISO values or recognizable Unix epochs are accepted, so
    every timestamp displayed in this table can safely be normalized to UTC.
    """
    summary = compact_result(result)
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    row_priorities: dict[tuple, tuple] = {}
    findings_by_id = {str(item.get("id") or ""): item for item in summary.get("findings") or []}
    confidence_by_finding: dict[str, str] = {}
    for finding in summary.get("findings") or []:
        if not isinstance(finding, Mapping):
            continue
        finding_id = str(finding.get("id") or "")
        confidence = str(finding.get("confidence") or "unknown")
        confidence_by_finding[finding_id] = confidence
        interpretation = str(finding.get("summary") or "Material host activity")
        for example in finding.get("examples") or []:
            if not isinstance(example, Mapping):
                continue
            source = str(example.get("label") or example.get("ref") or "")
            for row in _timeline_rows(
                fields=dict(example.get("fields") or {}),
                native_scope_fields=example.get("native_scope_fields") or {},
                default_host=default_host,
                evidence_source=source,
                interpretation=interpretation,
                confidence=confidence,
            ):
                rows.append(row)
                row_priorities[row] = min(row_priorities.get(row, priority_key(finding)), priority_key(finding))
    for context in summary.get("relevant_context") or []:
        if not isinstance(context, Mapping):
            continue
        finding_id = str(context.get("finding_id") or "")
        artifact = str(context.get("artifact") or "")
        ref = str(context.get("ref") or "")
        source = " / ".join(value for value in (artifact, ref) if value)
        for row in _timeline_rows(
            fields=dict(context.get("fields") or {}),
            native_scope_fields=context.get("native_scope_fields") or {},
            default_host=default_host,
            evidence_source=source,
            interpretation=str(context.get("summary") or "Relevant context"),
            confidence=confidence_by_finding.get(finding_id, "context"),
        ):
            rows.append(row)
            ranking = priority_key(findings_by_id.get(finding_id, context))
            row_priorities[row] = min(row_priorities.get(row, ranking), ranking)
    unique_rows = sorted(set(rows), key=lambda row: (row_priorities[row], row))
    if not unique_rows:
        return [
            "No unambiguous time-bearing material entries were retained in the "
            "compact result; source-local or timezone-unknown values were not "
            "relabelled as UTC."
        ]
    lines = [
        "| Timestamp (UTC) | Host | User/session | Process/action | Evidence source | Interpretation | Confidence |",
        "|---|---|---|---|---|---|---|",
    ]
    effective_limit = current_policy().timeline_rows if limit is None else max(1, int(limit))
    lines.extend(
        "| " + " | ".join(_timeline_cell(value) for value in row) + " |"
        for row in sorted(unique_rows[:effective_limit])
    )
    if len(unique_rows) > effective_limit:
        lines.append(
            f"\n{len(unique_rows) - effective_limit} additional timeline row(s) omitted."
        )
    return lines


def analysis_stage(result: Mapping[str, Any], status: str = "") -> str:
    """Explain completion without upgrading missing or failed final review."""
    status = str(status or result.get("status") or "unknown")
    review = str(dict(result.get("final_review") or {}).get("status") or "")
    if result.get("review_status") == "not_requested":
        return "preliminary analysis " + status + "; final synthesis not requested"
    if result.get("ai_review_status") == "skipped" or status in {"planned", "prepared"}:
        return "prepared only; AI analysis not run"
    if review == "failed":
        return "blocked: final review failed; assessment remains provisional"
    if status == "failed":
        return "blocked: analysis failed"
    if status in {"running", "pending"}:
        return "analysis " + status + "; final review pending"
    if review == "complete":
        return "final review complete" + ("; coverage limitations remain" if status != "complete" else "")
    return "final review not recorded; completion unverified"


def hunt_execution_lines(execution: Mapping[str, Any]) -> list[str]:
    """Render endpoint execution independently of the analyst's row coverage."""
    if not execution:
        return []
    counts = {key: value for key, value in execution.items() if value is not None}
    target = counts.get("target_count")
    completed = counts.get("completed_count")
    if execution.get("completion_scope_verified") and target and completed is not None:
        completion = f"Completion rate {completed}/{target} endpoints (saved target baseline)"
    elif execution.get("denominator_basis") == "baseline_targets":
        completion = f"Baseline targets: {counts.get('target_count', 'unknown')}. Completion rate unavailable."
    else:
        completion = f"Total targeted hosts: unknown. Responding hosts: {counts.get('responded_count', 'unknown')}."
    observed = (
        f"Completed: {completed if completed is not None else 'unknown'}; "
        f"Failed: {counts.get('failed_count', 'unknown')}; "
        f"open: {counts.get('open_count', 'unknown')}; "
        f"terminal: {counts.get('terminal_count', 'unknown')}"
    )
    if counts.get("unknown_count"):
        observed += f"; unknown state: {counts['unknown_count']}"
    if execution.get("denominator_basis") == "baseline_targets" and execution.get("pending_count") is not None:
        observed += f"; pending (includes open): {execution['pending_count']}"
    lines = [completion, observed]
    if execution.get("observed_at"):
        lines.append(f"Execution observed: {execution['observed_at']}")
    if execution.get("baseline_captured_at"):
        lines.append(f"Baseline captured: {execution['baseline_captured_at']}")
    return lines


def render_flow_freshness(flows: Iterable[Mapping[str, Any]]) -> list[str]:
    """Render existing flow metadata, never treating acquisition as event coverage."""
    flows = list(flows)
    if not flows:
        return ["- Collection dates and reuse: unavailable in this checkpoint."]
    lines = ["", "| Flow | Created (UTC) | Last active (UTC) | Selection |",
             "|---|---|---|---|"]
    for flow in flows[:20]:
        values = [str(flow.get("flow_id") or "unknown"),
                  _utc_timestamp(flow.get("created")) or "unknown",
                  _utc_timestamp(flow.get("last_active")) or "unknown",
                  str(flow.get("reuse_decision") or "unknown")]
        lines.append("| " + " | ".join(value.replace("|", "\\|").replace("\n", " ") for value in values) + " |")
    if len(flows) > 20:
        lines.append(f"- {len(flows) - 20} additional flow records omitted; see the request checkpoint.")
    lines.append("- Flow dates describe acquisition, not the event period reviewed. "
                 "A newer analysis does not refresh reused evidence or establish current host state.")
    return lines


def failed_chunk_line(chunk: Mapping[str, Any]) -> str:
    """One review line for a chunk that exhausted its attempts, was repaired or was waived."""
    position = (
        f" chunk {int(chunk['task_chunk_index']) + 1}/{chunk['task_chunk_count']}"
        if "task_chunk_index" in chunk and "task_chunk_count" in chunk
        else ""
    )
    rows = (
        f" rows {int(chunk['row_start']) + 1}-{chunk['row_end']}"
        if "row_start" in chunk and "row_end" in chunk
        else ""
    )
    refs = (
        f" ({chunk['first_reference']}..{chunk['last_reference']})"
        if chunk.get("first_reference") and chunk.get("last_reference")
        else ""
    )
    where = f"`{chunk.get('artifact') or 'unknown'}`{position}{rows}{refs}"
    if chunk.get("status") == "waived":
        return f"{where} waived by operator, not analysed: {chunk.get('reason', '')}"
    repair = dict(chunk.get("repair") or {})
    causes = ", ".join(
        f"{item['cause']}" + (f" at {item['location']}" if item.get("location", "-") != "-" else "")
        for item in repair.get("causes") or []
    )
    key = f" Key `{chunk['key']}`." if chunk.get("key") else ""
    if repair.get("outcome") == "repaired":
        before, after = int(repair.get("findings_before") or 0), int(repair.get("findings_after") or 0)
        drop = (
            f" The rejected answers had {before} finding(s); the accepted answer has {after}."
            if after < before else ""
        )
        return (
            f"{where} accepted after AI repair ({causes or 'no cause given'}); "
            f"verify these rows in Velociraptor.{drop}{key}"
        )
    codes = ", ".join(str(code) for code in chunk.get("defect_codes") or []) or "no defect codes"
    skipped = {
        "repair_limit_reached": "per-run repair limit reached",
        "repair_prompt_too_large": "the repair prompt would exceed the input limit",
    }
    tried = (
        f" An AI repair call also failed ({causes or repair.get('category') or 'no cause given'})."
        if repair.get("outcome") in {"failed", "unrepairable"}
        else f" AI repair was skipped: {skipped[repair['reason']]}."
        if repair.get("reason") in skipped
        else ""
    )
    lapsed = (
        " An earlier waiver lapsed: the chunk input changed." if chunk.get("waiver") == "lapsed" else ""
    )
    return (
        f"{where} failed after {chunk.get('attempts', 0)} attempts: "
        f"{chunk.get('category', 'analysis_error')}; {codes}.{tried}{lapsed} Key `{chunk.get('key', '')}`."
    )


def render_resume(result: Mapping[str, Any], status: str = "") -> list[str]:
    """Expose saved recovery even when no detailed failed-stage diagnostics exist."""
    effective_status = str(status or result.get("status") or "")
    failed_review = dict(result.get("final_review") or {}).get("status") == "failed"
    command = str(dict(result.get("troubleshooting") or {}).get("resume_command") or "")
    if not command or (effective_status not in {"failed", "complete_with_failures"} and not failed_review):
        return []
    return ["", "Check for an active runner or monitor for this request before resuming.",
            "Resume using the same configuration (collection failures may still require separate recovery):",
            "", "```sh", command, "```"]


def linux_disk_lines(result: Mapping[str, Any]) -> list[str]:
    """Keep mapper identity and exclusions visible even for empty or partial reviews."""
    disk = result.get("linux_disk_scope")
    if not disk:
        return []
    image = disk.get("image_sha256") or "unavailable in the saved mapping"
    lines = [
        f"- Mapped Linux disk for `{disk['hostname']}` via client `{disk['client_id']}`. "
        f"Image SHA-256 `{image}`.",
        "- Check-in, architecture and uptime describe the mapper. Collection times do not establish "
        "the original acquisition date or event times. Coverage is limited to the mapped files and retained records.",
    ]
    for artifact, role in disk.get("configuration_sources", {}).items():
        lines.append(f"- `{artifact}` covers {role}.")
    if disk.get("configuration_sources"):
        lines.append("- Configuration records alone cannot establish execution or use of privileges.")
    excluded = [name for name in disk.get("excluded_artifacts", [])
                if not any(name in note for note in disk.get("selection_notes", []))]
    if excluded:
        lines.append("- Excluded from disk review: " + ", ".join(excluded) + ".")
    lines.extend(f"- {note}" for note in disk.get("selection_notes") or [])
    if timeline := result.get("linux_disk_timeline"):
        lines.extend(_linux_timeline_lines(timeline))
    return lines


def _linux_timeline_lines(timeline: Mapping[str, Any]) -> list[str]:
    """Render a bounded chronology with enough information to resolve the original row."""
    def literal(value: str) -> str:
        return "".join(char if char.isprintable() and char != "`" else "?" for char in value)

    lines = [
        "", "### Linux disk timeline (UTC)", "",
        f"File scope `{literal(timeline['path_glob'])}`. Open interval "
        f"`{timeline['date_after']}` to `{timeline['date_before']}`. "
        f"{timeline['event_count']} matching timestamps.",
        "A file can contribute multiple timestamps. Ctime records inode changes. "
        "FileFinder does not supply birth time or deleted entries.",
    ]
    for source in timeline["sources"]:
        missing = sum(source["invalid_or_missing"].values())
        lines.append(
            f"- `{source['artifact']}` / `{source['flow_id']}` — {source['rows_matched']} of "
            f"{source['rows_examined']} rows matched, {source['outside_window']} timestamps outside the "
            f"interval, {missing} missing or invalid."
        )
        if source.get("row_count_mismatch"):
            lines.append(f"  Native flow reported {source['reported_rows']} rows. Coverage is partial.")
    if timeline["counts"].get("logout"):
        lines.append("WTMP logout times are inferred from later terminal and PID matches. Verify possible reuse.")
    if timeline["omitted_from_display"]:
        lines.append(f"Showing the earliest {len(timeline['events'])} timestamps. "
                     f"{timeline['omitted_from_display']} more are omitted from this display.")
    for event in timeline["events"]:
        role = "possible logout" if event["role"] == "logout" else event["role"]
        lines.append(f"- `{event['utc']}` {role} `{literal(event['subject']) or 'unknown'}` "
                     f"(`{event['flow_id']}`, `{event['ref']}`)")
    return lines


def render_chat_summary(
    result: Mapping[str, Any],
    *,
    title: str = "Analysis summary",
    status: str = "",
    coverage: Mapping[str, Any] | None = None,
    flow_metadata: Iterable[Mapping[str, Any]] | None = None,
    analysis_completed_at: str = "",
    collection_complete: bool | None = None,
    request_coverage: dict | None = None,
) -> str:
    """Render the bounded Markdown contract that callers surface to chat."""
    payload = compact_result(result)
    effective_coverage = dict(coverage or payload.get("coverage") or {})
    effective_status = str(status or payload.get("status") or "unknown")
    lines = [f"## {title}", "", f"- Status: `{effective_status}`"]
    lines.extend(linux_disk_lines(payload))
    if request_coverage is not None or (flow_metadata is not None and collection_complete is not None):
        from vraptor.analyze import request_report

        if request_coverage is not None:
            lines.extend(request_report.coverage_lines(request_coverage))
        else:
            # Preparation has a live inventory, but no artifact reviews yet.
            flow_metadata = list(flow_metadata)
            if flow_metadata:
                observed = {"source_observation": {"all_artifacts_expected_complete": collection_complete}}
                projection = request_report.request_coverage(observed, flow_metadata, active=True)
                lines.append(request_report.coverage_lines(projection)[0])
            else:
                lines.append("- Collection: " + ("complete" if collection_complete else "incomplete or failed"))
    elif collection_complete is not None:
        lines.append("- Collection: " + ("complete" if collection_complete else "incomplete or failed"))
    # Hunt summaries have their own review contract; do not require host synthesis there.
    if flow_metadata is not None or payload.get("final_review") or payload.get("review_status"):
        lines.append(f"- Analysis: {analysis_stage(payload, effective_status)}")
    lines.extend(flow_chunk_review_lines(payload))
    if analysis_completed_at:
        lines.append(f"- Analysis completed: `{analysis_completed_at}`")
    if flow_metadata is not None:
        lines.extend(render_flow_freshness(flow_metadata))
    troubleshooting = dict(payload.get("troubleshooting") or {})
    failed_chunks = list(troubleshooting.get("failed_chunks") or [])
    repaired_chunks = list(troubleshooting.get("repaired_chunks") or [])
    if troubleshooting.get("failed_stages"):
        lines.append(f"- Troubleshooting: `{troubleshooting.get('diagnostics_file', '')}`")
        stages = [
            item for item in troubleshooting["failed_stages"]
            if not (failed_chunks and item.get("stage") == "chunk")
        ]
        for item in stages[:10]:
            last = (item.get("attempt_history") or [{}])[-1]
            codes = ", ".join(str(d.get("code") or "") for d in last.get("defects") or [])
            lines.append(f"- Failed `{item.get('stage')}` / `{item.get('task_id')}` after {item.get('attempts', 0)} attempts: {last.get('category', item.get('category', 'analysis_error'))}; {codes or last.get('message', item.get('message', 'See diagnostics.'))}")
    if failed_chunks or repaired_chunks:
        lines.append(f"- Failed chunk record: `{troubleshooting.get('failed_chunks_file', '')}`")
        # Lines already listed under Limitations are not repeated here.
        listed = {str(value).strip() for value in payload.get("limitations") or []}
        lines.extend(
            f"- {line}"
            for line in [failed_chunk_line(chunk) for chunk in [*failed_chunks, *repaired_chunks][:10]]
            if line not in listed
        )
        if any(chunk.get("status") == "failed" for chunk in failed_chunks):
            lines.append(
                "- After review, retry with the resume command below, or accept a gap by "
                "adding `--waive-failed-chunk KEY --waive-reason TEXT` to it."
            )
    lines.extend(render_resume(payload, effective_status))
    if effective_coverage:
        for label, key in (
            ("Result review", "result_review"),
            ("Target execution", "target_execution"),
            ("Analysis time filter", "time_filter"),
            ("Overall coverage", "overall"),
        ):
            value = str(effective_coverage.get(key) or "").strip()
            if value:
                lines.append(f"- {label}: `{value}`")
    lines.extend(
        [
            "",
            "### Assessment",
            "",
            str(payload.get("answer") or "No assessment text was returned."),
            "",
            "### Preliminary candidates" if payload.get("review_status") == "not_requested" else "### Findings",
            "",
            *render_compact_findings(payload, _compacted=True),
            "",
            "### Relevant context",
            "",
            *render_relevant_context(payload, _compacted=True),
            *render_final_review(payload, compact=True),
            "",
            "### Limitations",
            "",
        ]
    )
    limitations = [
        str(value).strip()
        for value in payload.get("limitations") or []
        if str(value).strip()
    ]
    lines.extend(f"- {value}" for value in limitations)
    if not limitations:
        lines.append("- None identified.")
    lines.extend(["", "### Next action", ""])
    lines.extend(render_follow_up(payload))
    rendered = "\n".join(lines).rstrip() + "\n"
    return bound_chat_markdown(rendered)


def bound_chat_markdown(rendered: str, *, limit: int | None = None) -> str:
    """Reserve coverage, caveats and a concise urgent-finding inventory on overflow.

    No accepted finding is removed from the structured result or full report.
    The fallback explicitly counts shortened caveats and undisplayed priority
    entries, rather than silently dropping the tail of the Markdown document.
    """
    limit = current_policy().chat_chars if limit is None else limit
    if len(rendered) <= limit:
        return rendered
    blocks = [block for block in re.split(r"(?=^#{2,4} )", rendered, flags=re.M) if block.strip()]
    inventory: dict[str, tuple[str, str]] = {}
    caveats: list[str] = []
    statuses: list[str] = []
    links = list(dict.fromkeys(re.findall(r"\[[^\]\n]+\]\([^\)\n]+\)", rendered)))
    for block in blocks:
        lines = block.splitlines()
        heading = lines[0].casefold()
        if "limitations" in heading:
            caveats.extend(line.removeprefix("- ").strip() for line in lines[1:] if line.strip())
        statuses.extend(line for line in lines if line.startswith((
            "- Status:", "- Collection:", "- Analysis:", "- Result review:", "- Artifact reviews:",
            "- Assessment tasks (this run):", "- Analysis time filter:",
            "- Target execution:", "- Overall coverage:", "- Failure", "- Failed ", "- Chunk review (this run):",
        )))
        matched = re.search(r"^- Report priority: `(critical|high|medium|low|informational|unranked|Not assessed)`", block, flags=re.M)
        if matched:
            entry = re.match(r"^#{2,4} ([^:\n]+):\s*(.*)", lines[0])
            if entry:
                inventory[entry[1]] = (matched[1], entry[2])
            else:
                identity = "entry-" + hashlib.sha256(lines[0].encode()).hexdigest()[:8]
                inventory[identity] = (matched[1], " ".join(line for line in lines[:4] if line.strip()))
        for line in lines:
            indexed = re.match(r"^- `([^`]+)` \[(critical|high|medium|low|informational|unranked|Not assessed);[^\]]*\] (.*)", line)
            if indexed:
                inventory[indexed[1]] = (indexed[2], indexed[3])
            specialized = re.match(r"^- (?:Indexed )?\[(critical|high|medium|low|informational|unranked|Not assessed)\]:? (.*)", line)
            if specialized:
                identity = "entry-" + hashlib.sha256(specialized[2].encode()).hexdigest()[:8]
                inventory[identity] = (specialized[1], specialized[2])
            autoruns = re.match(r"^- (CRITICAL|HIGH|MEDIUM|LOW) \| (.*)", line)
            if autoruns:
                identity = "entry-" + hashlib.sha256(autoruns[2].encode()).hexdigest()[:8]
                inventory[identity] = (autoruns[1].lower(), autoruns[2])
    ordered_all = sorted(inventory.items(), key=lambda item: priority_key({
        "id": item[0], "report_priority": item[1][0],
    }))
    ordered = [item for item in ordered_all if item[1][0] in {"critical", "high"}]
    lower = [item for item in ordered_all if item[1][0] not in {"critical", "high"}]
    notice = (f"\nSummary shortened at the {limit:,}-character guard. "
              "All findings and full caveats remain in the complete analysis report and structured result.\n")
    if links and len(links[0]) <= min(limit // 4, 300):
        notice += "Report: " + links[0] + "\n"
    # Reserve explicit accounting even for pathological numbers of protected items.
    reserved = len(notice) + 160
    if reserved >= limit:
        return notice.strip()[:limit]
    budget = limit - reserved
    header = blocks[0].splitlines()[0] if blocks else "## Analysis summary"
    statuses = list(dict.fromkeys(statuses))
    prefix = header + "\n" + "\n".join(statuses) + "\n"
    if len(prefix) > budget // 3:
        prefix = header[:100] + "\n" + "\n".join(statuses[:2]) + "\n"
    if len(prefix) > budget // 3:
        prefix = prefix[:max(0, budget // 3 - 40)] + "\n[Additional status in full report.]\n"
    budget -= len(prefix)
    chosen_caveats: list[str] = []
    shortened_caveats = 0
    omitted_caveats = 0
    caveat_budget = budget // 2 if ordered else budget
    caveat_width = max(20, caveat_budget // max(1, len(caveats)) - 3)
    for value in caveats:
        line = "- " + _preview(value, limit=caveat_width) + "\n"
        if len(line) <= caveat_budget:
            chosen_caveats.append(line)
            caveat_budget -= len(line)
            shortened_caveats += len(value) > caveat_width
        else:
            omitted_caveats += 1
    caveat_text = "### Limitations\n" + "".join(chosen_caveats) if caveats else ""
    budget -= len(caveat_text)
    priority_text = "### Priority findings\n" if ordered else ""
    budget -= len(priority_text)
    omitted_priority = {"critical": 0, "high": 0}
    width = max(0, budget // max(1, len(ordered)) - 24)
    for identity, (priority, value) in ordered:
        preview = _preview(value, limit=width) if width >= 4 else ""
        line = f"- [{display_priority({'report_priority': priority})}] {identity}" + (": " + preview if preview else "") + "\n"
        if len(line) <= budget:
            priority_text += line
            budget -= len(line)
        else:
            omitted_priority[priority] += 1
    other_text = ""
    for heading in ("### Assessment", "### Next action"):
        matches = [block for block in blocks if block.startswith(heading + "\n")]
        if not matches or budget < len(heading) + 40:
            continue
        content = " ".join(matches[0].splitlines()[1:]).strip()
        width = min(512, max(20, budget // 8))
        section = heading + "\n" + _preview(content, limit=width) + "\n"
        if len(section) <= budget:
            other_text += section
            budget -= len(section)
    omitted_lower: dict[str, int] = {}
    if lower and budget > 30:
        other_text += "### Additional findings\n"
        budget -= len("### Additional findings\n")
    for identity, (priority, value) in lower:
        line = f"- [{display_priority({'report_priority': priority})}] {identity}: " + _preview(value, limit=min(current_policy().preview_chars, 160)) + "\n"
        if len(line) <= budget:
            other_text += line
            budget -= len(line)
        else:
            omitted_lower[priority] = omitted_lower.get(priority, 0) + 1
    lower_notice = ""
    if omitted_lower:
        lower_notice = "Unshown other entries: " + ", ".join(f"{count} {display_priority({'report_priority': priority})}" for priority, count in omitted_lower.items()) + ".\n"
    accounting = (f"Shortened limitations: {shortened_caveats}; unshown limitations: {omitted_caveats}. "
                  f"Unshown priority entries: {omitted_priority['critical']} critical, {omitted_priority['high']} high.\n")
    answer = prefix + caveat_text + priority_text + other_text + accounting + lower_notice + notice
    # The reserve covers accounting; shrinking only the notice is a final guard
    # for unexpectedly long decimal counters, not finding/caveat truncation.
    if len(answer) > limit:
        answer = prefix + caveat_text + priority_text + other_text + accounting + lower_notice
        return answer + notice[:max(0, limit - len(answer))]
    return answer

def _full_evidence_groups(
    findings: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in rank_findings(findings):
        finding_id = str(finding.get("id") or "Finding")
        for raw in finding.get("evidence") or []:
            evidence = dict(raw)
            selected_fields = _visible_fields(dict(evidence.get("fields") or {}))
            full_fields = _visible_fields(
                dict(evidence.get("_full_fields") or selected_fields)
            )
            if not selected_fields or not full_fields:
                continue
            artifact = str(evidence.get("artifact") or "")
            key = (artifact, canonical_json(selected_fields, ensure_ascii=False))
            group = groups.setdefault(
                key,
                {
                    "artifact": artifact,
                    "fields": full_fields,
                    "finding_ids": [],
                    "evidence": [],
                },
            )
            group["finding_ids"].append(finding_id)
            group["evidence"].append(evidence)
    return list(groups.values())


def _result_full_evidence_groups(
    result: Mapping[str, Any], *, artifact_report: bool = False,
) -> list[dict[str, Any]]:
    findings = [
        dict(item)
        for item in result.get("findings") or []
        if isinstance(item, Mapping)
    ]
    by_id = {str(item.get("id") or ""): item for item in findings}
    for raw in [*(result.get("relevant_context") or []), *(result.get("investigative_leads") or [])]:
        if not isinstance(raw, Mapping):
            continue
        # Accepted CONTEXT rows can carry just the selected fields.
        if not raw.get("_full_fields") and not (artifact_report and raw.get("ref") and raw.get("fields")):
            continue
        finding = by_id.get(str(raw.get("finding_id") or ""), raw)
        findings.append({
            "id": raw.get("finding_id") or raw.get("candidate_id") or "Selected review context",
            **priority_metadata(finding),
            "evidence": [{
                "artifact": raw.get("artifact"), "ref": raw.get("ref"),
                "source": raw.get("source"), "fields": raw.get("fields"),
                "_full_fields": raw.get("_full_fields"),
            }],
        })
    return _full_evidence_groups(findings)


def _projection_differences(group: Mapping[str, Any]) -> Iterable[tuple[str, str]]:
    """Preserve distinct projected values when the selected fields repeat."""
    first = group["fields"]
    for row in group["evidence"][1:]:
        fields = _visible_fields(row.get("_full_fields") or row.get("fields") or {})
        changed = {k: v for k, v in fields.items() if k not in first or first[k] != v}
        absent = sorted(first.keys() - fields.keys())
        if changed or absent:
            diff = {"fields": changed, **({"absent_fields": absent} if absent else {})}
            yield row["ref"], json.dumps(diff, ensure_ascii=False, indent=2, default=str)


def _render_full_groups(groups: Iterable[Mapping[str, Any]], *, artifact_report: bool = False) -> list[str]:
    lines: list[str] = []
    retained = 0
    omitted = 0
    used_chars = 0
    for group in groups:
        field_json = json.dumps(
            group["fields"],
            ensure_ascii=False,
            indent=2,
            default=str,
        )
        if used_chars + len(field_json) > current_policy().evidence_chars:
            omitted += 1
            continue
        retained += 1
        used_chars += len(field_json)
        lines.extend(
            [
                f"### Evidence {retained}",
                "",
                "- Supports: " + ", ".join(dict.fromkeys(group["finding_ids"])),
                f"- Repeated selected rows represented: {len(group['evidence'])}",
            ]
        )
        for source in grouped_sources(group["evidence"]):
            lines.append(f"- Source: `{source_group_text(source)}`")
        lines.extend(["", "````json", field_json, "````", ""])
        if artifact_report:
            first_ref = group["evidence"][0].get("ref")
            skipped = []
            for ref, diff in _projection_differences(group):
                if used_chars + len(diff) > current_policy().evidence_chars:
                    skipped.append(ref)
                    continue
                used_chars += len(diff)
                lines.extend([f"Fields in `{ref}` that differ from `{first_ref}`",
                              "", "````json", diff, "````", ""])
            if skipped:
                lines.extend([f"Field differences for `{compress_refs(skipped)}` exceeded the report "
                              "budget. Review the original rows in Velociraptor.", ""])
    if omitted:
        lines.extend(
            [
                f"{omitted} additional selected full-row group(s) exceeded the "
                f"{current_policy().evidence_chars:,}-character report guard and remain authoritative in "
                "Velociraptor.",
                "",
            ]
        )
    return lines


def discard_full_rows(value: Any) -> Any:
    """Remove transient selected-row payloads before durable JSON persistence."""
    if isinstance(value, list):
        return [discard_full_rows(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        str(key): discard_full_rows(item)
        for key, item in value.items()
        if str(key) != "_full_fields"
    }


def render_time_filter_provenance(value: Mapping[str, Any] | None) -> list[str]:
    """Render compact, value-free analysis-time filter provenance."""
    time_filter = dict(value or {})
    if not time_filter:
        return []
    lines = [
        f"- Coverage: `{time_filter.get('coverage', 'not_requested')}`",
        f"- Application: `{time_filter.get('application_stage', 'not_applied')}`",
    ]
    if time_filter.get("time_after"):
        lines.append(f"- After (exclusive): `{time_filter['time_after']}`")
    if time_filter.get("time_before"):
        lines.append(f"- Before (exclusive): `{time_filter['time_before']}`")
    requested_roles = list(time_filter.get("requested_time_fields") or [])
    if requested_roles:
        lines.append("- Requested roles: " + ", ".join(f"`{v}`" for v in requested_roles))
    for artifact, raw_resolution in sorted(
        dict(time_filter.get("resolved_artifacts") or {}).items()
    ):
        resolution = dict(raw_resolution)
        expressions = [
            expression
            for role in resolution.get("roles") or []
            for expression in dict(resolution.get("expressions") or {}).get(role, [])
        ]
        lines.append(
            f"- Filtered `{artifact}` using "
            + ", ".join(f"`{expression}`" for expression in expressions)
        )
    unsupported = list(time_filter.get("unsupported_artifacts") or [])
    if unsupported:
        lines.append(
            "- Unfiltered without a verified role: "
            + ", ".join(f"`{artifact}`" for artifact in unsupported)
        )
    validation = dict(time_filter.get("artifact_validation") or {})
    if validation:
        lines.append(
            "- Server validation: "
            + ", ".join(
                f"`{artifact}={dict(status).get('validation', 'unknown')}`"
                for artifact, status in sorted(validation.items())
            )
        )
    return lines


def render_artifact_report(result: Mapping[str, Any]) -> str:
    display = compact_result(result)
    artifact = str(result.get("artifact") or "unknown")
    coverage = dict(result.get("coverage") or {})
    lines = [
        f"# Artifact analysis: {artifact}",
        "",
        f"- Review status: `{result.get('status', 'unknown')}`",
        *linux_disk_lines(result),
        f"- Review coverage: {int(coverage.get('reviewed_rows') or 0)}/{int(coverage.get('planned_rows') or 0)} exposed rows",
        *(
            [
                f"- Chunk coverage: {int(coverage.get('accepted_chunks') or 0)}/{int(coverage['planned_chunks'])} chunks accepted"
                + (f" ({int(coverage['repaired_chunks'])} after AI repair)" if coverage.get("repaired_chunks") else "")
            ]
            if int(coverage.get("planned_chunks") or 0) > int(coverage.get("accepted_chunks") or 0)
            or coverage.get("repaired_chunks")
            else []
        ),
        f"- Collection coverage: `{dict(result.get('collection_coverage') or {}).get('status', 'not_assessed')}`; flow `{dict(result.get('collection_coverage') or {}).get('flow_state', 'UNKNOWN')}`",
        "- Restricted customer evidence may include exact credential values.",
        "- Rows sharing selected fields use one representative with source-linked differences.",
        f"- Analysis time filter: `{coverage.get('time_filter', 'not_requested')}`",
        "",
        "## Analysis time filter",
        "",
        *(
            render_time_filter_provenance(result.get("time_filter"))
            or ["- Not requested."]
        ),
        "",
        "## Analysis",
        "",
        str(result.get("answer") or "No artifact answer was produced."),
        "",
        "## Preliminary candidates — caller review required"
        if result.get("result_role") in {"provisional_candidates", "preliminary_candidates"} else "## Findings",
        "",
        *render_compact_findings(display, _compacted=True),
        "",
        "## Relevant context",
        "",
        *render_relevant_context(display, _compacted=True),
        *render_final_review(result),
        "",
        "## Selected full evidence",
        "",
    ]
    groups = _result_full_evidence_groups(result, artifact_report=True)
    if not groups:
        lines.append("No full evidence values were selected by the analysis manager.")
    lines.extend(_render_full_groups(groups, artifact_report=True))
    if result.get("assessment_contract") and result.get("uplift_candidates"):
        lines.extend(["", "## Autoruns GoldenDB candidates for review", ""])
        candidates = result["uplift_candidates"]
        displayed = candidates[:current_policy().context_items]
        for candidate in displayed:
            source = candidate.get("source") or {}
            location = " / ".join(str(source[key]) for key in ("client_id", "flow_id") if source.get(key))
            lines.append(
                f"- `{candidate['ref']}` ({candidate['scope']})"
                + (f" on `{location}`" if location else "") + f" — {candidate['summary']}"
            )
        if len(candidates) > len(displayed):
            lines.append(f"- {len(candidates) - len(displayed)} additional candidate(s) in the structured artifact result.")
        lines.append("")
    for heading, key in (("Limitations", "limitations"), ("Bounded follow-up", "bounded_follow_up")):
        lines.extend([f"## {heading}", ""])
        values = unique_limitations(result.get(key) or []) if key == "limitations" else list(result.get(key) or [])
        lines.extend(render_follow_up(result) if key == "bounded_follow_up" else [f"- {value}" for value in values])
        if not values and key != "bounded_follow_up":
            lines.append("- None.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def needs_finding_supplement(result: Mapping[str, Any]) -> bool:
    for group in _result_full_evidence_groups(result):
        fields = dict(group.get("fields") or {})
        artifact = str(group.get("artifact") or "").casefold()
        if "evtx" in artifact or "powershell" in artifact:
            return True
        if any(len(str(value)) > SUPPLEMENT_VALUE_CHARS for value in fields.values()):
            return True
    return False


def render_finding_supplement(result: Mapping[str, Any], *, title: str) -> str:
    lines = [
        f"# {title}",
        "",
        "This contains only manager-selected full values supporting findings or "
        "selected ambiguous review context. "
        "Rows with identical manager-selected fields are consolidated around one "
        "full projected representative; Velociraptor remains authoritative.",
        "",
    ]
    groups = _result_full_evidence_groups(result)
    lines.extend(_render_full_groups(groups))
    return "\n".join(lines).rstrip() + "\n"


def consolidate_exact_findings(
    findings: Iterable[Mapping[str, Any]], *, id_prefix: str
) -> list[dict[str, Any]]:
    """Merge only deterministic exact repeats; semantic grouping belongs to AI."""
    grouped: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    order: list[tuple[str, str, tuple[str, ...]]] = []
    for raw in findings:
        finding = copy.deepcopy(dict(raw))
        original_evidence = copy.deepcopy(list(finding.get("evidence") or []))
        summary = re.sub(r"\s+", " ", str(finding.get("summary") or "")).strip()
        key = (
            summary.casefold(),
            str(finding.get("confidence") or "unknown"),
            tuple(sorted(str(value) for value in finding.get("domains") or [])),
        )
        if key not in grouped:
            grouped[key] = finding
            grouped[key]["summary"] = summary
            grouped[key]["evidence"] = []
            order.append(key)
        target = grouped[key]
        if priority_key(finding) < priority_key(target):
            target.update(priority_metadata(finding))
        for change in finding.get("priority_overrides") or []:
            history = target.setdefault("priority_overrides", [])
            if change not in history:
                history.append(change)
        seen = {
            canonical_json(
                {
                    "artifact": item.get("artifact"),
                    "chunk_index": item.get("chunk_index"),
                    "ref": item.get("ref"),
                    "source": item.get("source"),
                    "fields": item.get("fields"),
                },
                ensure_ascii=False,
            )
            for item in target["evidence"]
        }
        for evidence in original_evidence:
            identity = canonical_json(
                {
                    "artifact": evidence.get("artifact"),
                    "chunk_index": evidence.get("chunk_index"),
                    "ref": evidence.get("ref"),
                    "source": evidence.get("source"),
                    "fields": evidence.get("fields"),
                },
                ensure_ascii=False,
            )
            if identity not in seen:
                target["evidence"].append(copy.deepcopy(evidence))
                seen.add(identity)
    consolidated = rank_findings(grouped[key] for key in order)
    for index, finding in enumerate(consolidated, start=1):
        finding["id"] = f"{id_prefix}{index}"
    return consolidated
