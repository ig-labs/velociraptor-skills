"""Synthesis policy and lossless preliminary handoffs shared by host and hunt review."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from typing import Any

from vraptor.agent.config import ResolvedAgentExecution
from vraptor.analyze import triage_mode
from vraptor.analyze.stage_identity import stage_execution_identity
from vraptor.common.hashing import sha256_json

MODES = ("none", "full")
VERSION = 1
SPLIT_PRIORITY_CONTRACT = "synthesis-assessed-priority-v4"
HUNT_OUTPUT_CONTRACT = "validated-hunt-analysis-summary-v3"


def cache_key(
    *, results: Sequence[Mapping], question: str, plan: Mapping, execution: Mapping
) -> str:
    from vraptor.analyze.final_review import VERSION as review_version

    return fingerprint(
        {
            "version": SPLIT_PRIORITY_CONTRACT if plan.get("analysis_contract") == triage_mode.P2 else VERSION,
            "review_version": review_version,
            **({"recover_hunt": True} if plan.get("recover_hunt") else {}),
            **({"force_hunt_synthesis": True} if plan.get("force_hunt_synthesis") else {}),
            "results": results,
            "question": question,
            "execution": execution,
            **({"assessment_inputs": plan["assessment_inputs"]} if plan.get("assessment_inputs") else {}),
            **({"group_review_context": plan["group_review_context"]} if plan.get("group_review_context") else {}),
            "plan": {
                key: plan.get(key)
                for key in (
                    "scope_type",
                    "task_mode",
                    "response_depth",
                    "analysis_limits",
                    "analysis_profile",
                    "analysis_objectives",
                    "artifacts",
                    "time_filter",
                    "collection_failures",
                )
            },
        }
    )


def cached_result(cache: Mapping, key: str) -> dict | None:
    result = cache.get("result")
    if (
        cache.get("input_fingerprint") == key
        and isinstance(result, dict)
        and (
            result.get("status") == "complete"
            or (
                result.get("status") == "complete_with_failures"
                and result.get("review_status") == "complete"
            )
        )
        and cache.get("result_fingerprint") == fingerprint(result)
    ):
        return copy.deepcopy(result)
    return None


def source_fingerprint(results: Sequence[Mapping], *, question: str, scope: str, plan: Mapping | None = None) -> str:
    """Bind a derived review to accepted inputs independently of the synthesis model."""
    semantics = plan or {}
    return fingerprint({"version": 1, "results": results, "question": question, "scope": scope,
                        **({"assessment_inputs": semantics["assessment_inputs"]} if semantics.get("assessment_inputs") else {}),
                        "plan": {key: semantics.get(key) for key in (
                            "task_mode", "response_depth", "analysis_profile", "analysis_objectives",
                            "time_filter", "collection_failures", "artifacts",
                        )}})


def cache_record(result: Mapping, key: str, *, source_identity: str = "") -> dict:
    record = {
        "input_fingerprint": key,
        "result_fingerprint": fingerprint(result),
        "result": copy.deepcopy(dict(result)),
    }
    if source_identity:
        record["source_fingerprint"] = source_identity
    return record


def mode(value: str = "full") -> str:
    if value not in MODES:
        raise ValueError("synthesis must be none or full")
    return value


fingerprint = sha256_json


def preliminary(
    results: Sequence[Mapping[str, Any]],
    *,
    question: str,
    scope: str = "host",
    failures: Sequence[str] = (),
) -> dict[str, Any]:
    """Combine accepted candidates without semantic merging or another model call.

    Candidate namespaces and context links remain local to each input. Exact
    duplicate records within that input are collapsed; host/source provenance is
    part of identity. A caller must perform the final evidential assessment.
    """
    findings, context, limitations, follow_up = [], [], list(failures), []
    coverage = dict.fromkeys(
        ("planned_chunks", "accepted_chunks", "planned_rows", "reviewed_rows"), 0
    )
    statuses = {str(r.get("status") or "failed") for r in results}
    if failures:
        statuses.add("failed")
    status = (
        "complete"
        if not statuses or statuses <= {"complete"}
        else "failed"
        if statuses == {"failed"}
        else "complete_with_failures"
    )
    groups = []
    for index, result in enumerate(results, 1):
        mapping, seen = {}, {}
        artifact = str(result.get("artifact") or "multiple")
        for finding in result.get("findings") or []:
            item = copy.deepcopy(finding)
            old_id = str(item.pop("id", ""))
            item.setdefault("artifact", artifact)
            key = fingerprint(item)
            if key not in seen:
                new_id = f"A{index:04d}:F{len(seen) + 1}"
                seen[key] = new_id
                findings.append({"id": new_id, **item})
            mapping[old_id] = seen[key]
        for record in result.get("relevant_context") or []:
            if isinstance(record, Mapping):
                record = copy.deepcopy(dict(record))
                record["finding_id"] = mapping.get(
                    str(record.get("finding_id") or ""), ""
                )
                record.setdefault("artifact", artifact)
                context.append(record)
        for name in coverage:
            coverage[name] += int(dict(result.get("coverage") or {}).get(name) or 0)
        limitations.extend(result.get("limitations") or [])
        follow_up.extend(result.get("bounded_follow_up") or [])
        groups.append(
            {
                "artifact": artifact,
                "candidate_count": len(seen),
                "status": result.get("status", "failed"),
                "coverage": copy.deepcopy(result.get("coverage") or {}),
            }
        )
    return {
        "format": f"{scope}-analysis-v2",
        "task": f"{scope}-analysis",
        "question": question,
        "status": status,
        "analysis_status": status,
        "synthesis_mode": "none",
        "review_status": "not_requested",
        "result_role": "preliminary_candidates",
        "coverage": coverage,
        "answer": f"{len(findings)} preliminary candidate(s); final synthesis was not requested. "
        "Candidates require evidence review and cross-artifact correlation by the caller.",
        "findings": findings,
        "finding_count": len(findings),
        "relevant_context": context,
        "limitations": list(dict.fromkeys(limitations)),
        "bounded_follow_up": list(dict.fromkeys(follow_up)),
        "groups": groups,
    }


def hunt_stage_key(
    spec: ResolvedAgentExecution, *, limits: Mapping[str, Any], mode: str, split: bool = False
) -> str | None:
    if spec.route_set is None and not split:
        return None
    from vraptor.analyze.final_review import VERSION as review_version

    return fingerprint({
        "execution": stage_execution_identity(spec, "hunt-synthesis", HUNT_OUTPUT_CONTRACT),
        "limits": dict(limits),
        "mode": mode,
        "synthesis_version": SPLIT_PRIORITY_CONTRACT if split else VERSION,
        "review_version": review_version,
    })


def hunt_model_required(accepted: Mapping, previous: Mapping) -> bool:
    """A saved aggregate can represent several independent synthesis inputs."""
    groups = accepted.get("groups") or []
    # An older zero-row update could wrap a whole prior hunt as one group.
    nested = groups[0] if len(groups) == 1 and groups[0].get("artifact") == "multiple" else {}
    return bool(
        len(groups) > 1
        or ((nested.get("coverage") or {}).get("accepted_chunks") or 0) > 1
        or previous.get("model_required")
        or (previous.get("input_result_count") or 0) > 1
        or "recovery_analyst" in previous
        or previous.get("verification_required")
    )


def preliminary_hunt_result(result: Mapping) -> bool:
    # Older saved summaries could copy the candidate handoff and overwrite
    # its review_status with "complete" without dispatching synthesis.
    return result.get("result_role") == "preliminary_candidates" or result.get("review_status") == "not_requested"


def incomplete_hunt_candidates(state: Mapping) -> bool:
    """Only a failed final synthesis may hand off complete, unpublished candidate inputs."""
    partial = state.get("partial_candidates")
    if not partial:
        return False
    active = state.get("active_analysis") or {}
    accepted = partial.get("accepted_result") or {}
    coverage = accepted.get("coverage") or {}
    return bool(
        active.get("failure_stage") != "cumulative_synthesis"
        or active.get("source_exhausted") is False
        or active.get("failed_chunk_count")
        or active.get("outstanding_chunk_count")
        or active.get("acquired_unreviewed_row_count")
        or accepted.get("status") in {"failed", "complete_with_failures"}
        or coverage.get("result_review") == "incomplete"
        or any(coverage.get(left) != coverage.get(right)
               for left, right in (("accepted_chunks", "planned_chunks"), ("reviewed_rows", "planned_rows"))
               if left in coverage and right in coverage)
    )


def hunt_checkpoint_input(checkpoint: Mapping) -> dict:
    """Validate and adapt compact accepted candidates for another hunt synthesis."""
    accepted = checkpoint.get("accepted_result")
    if (
        accepted is None
        and dict(checkpoint.get("result") or {}).get("review_status")
        == "not_requested"
    ):
        accepted = checkpoint["result"]
    if not isinstance(accepted, dict):
        raise ValueError(
            "This older hunt checkpoint has no retained preliminary candidates; no analysis was rerun"
        )
    if checkpoint.get("accepted_fingerprint") != fingerprint(accepted):
        raise ValueError("Saved hunt candidates failed integrity validation")
    accepted = copy.deepcopy(accepted)
    accepted.setdefault("artifact", "hunt-evidence")
    for finding in accepted.get("findings", []):
        for row in finding.get("evidence", []):
            row.setdefault("chunk_index", 0)
            row.setdefault("chunk_count", 1)
    return accepted


def page(
    result: Mapping[str, Any],
    *,
    offset: int = 0,
    limit: int = 50,
    artifact: str = "",
    host: str = "",
    candidate: str = "",
    reference: str = "",
    evidence_offset: int = 0,
    context_offset: int = 0,
) -> dict:
    """Bounded, deterministic retrieval; filters never imply complete coverage."""
    if min(offset, evidence_offset, context_offset) < 0 or not 1 <= limit <= 200:
        raise ValueError("offset must be nonnegative; limit must be 1..200")

    def row_matches(row):
        return (
            (not artifact or row.get("artifact") == artifact)
            and (
                not host
                or host
                in {
                    str(row.get("source", {}).get(k) or "")
                    for k in ("hostname", "client_id")
                }
            )
            and (not reference or row.get("ref") == reference)
        )

    def bounded(record):
        item = copy.deepcopy(record)
        clipped = []
        for key, value in list(item.items()):
            if key == "fields":
                # Evidence remains source-addressable; retrieval is a preview.
                encoded = json.dumps(value, ensure_ascii=False)
                if len(encoded.encode()) > 4096:
                    item[key] = {"_preview": encoded[:1000]}
                    clipped.append(key)
            elif isinstance(value, str) and len(value) > 2048:
                item[key] = value[:2048]
                clipped.append(key)
        if clipped:
            item["truncated_fields"] = clipped
        return item

    matches = []
    for finding in result.get("findings") or []:
        evidence = finding.get("evidence") or []
        if artifact and not (
            finding.get("artifact") == artifact
            or any(e.get("artifact") == artifact for e in evidence)
        ):
            continue
        if host and not any(
            host
            in {
                str(e.get("source", {}).get(k) or "") for k in ("hostname", "client_id")
            }
            for e in evidence
        ):
            continue
        if candidate and finding.get("id") != candidate:
            continue
        if reference and not any(e.get("ref") == reference for e in evidence):
            continue
        matches.append(finding)
    selected, used_bytes = [], 0
    for finding in matches[offset : offset + limit]:
        item = bounded({k: v for k, v in finding.items() if k != "evidence"})
        rows = finding.get("evidence") or []
        if reference or host:
            rows = [row for row in rows if row_matches(row)]
        item["evidence"] = [
            bounded(row) for row in rows[evidence_offset : evidence_offset + 10]
        ]
        item["evidence_total"] = len(rows)
        item["evidence_next_offset"] = (
            evidence_offset + 10 if evidence_offset + 10 < len(rows) else None
        )
        size = len(json.dumps(item, ensure_ascii=False).encode())
        if selected and used_bytes + size > 96_000:
            break
        selected.append(item)
        used_bytes += size
    contexts = [
        row
        for row in result.get("relevant_context") or []
        if isinstance(row, Mapping)
        and row_matches(row)
        and (not candidate or row.get("finding_id") == candidate)
    ]
    context_page, context_bytes = [], 0
    for row in contexts[context_offset : context_offset + 20]:
        item = bounded(row)
        size = len(json.dumps(item, ensure_ascii=False).encode())
        if context_page and context_bytes + size > 32_000:
            break
        context_page.append(item)
        context_bytes += size
    next_context = context_offset + len(context_page)
    next_candidate = offset + len(selected)
    return {
        "status": result.get("status"),
        "review_status": result.get("review_status", "unknown"),
        "coverage": result.get("coverage", {}),
        "total_candidates": len(result.get("findings") or []),
        "matching_candidates": len(matches),
        "returned_candidates": len(selected),
        "undisplayed_candidates": max(0, len(matches) - len(selected)),
        "next_offset": next_candidate if next_candidate < len(matches) else None,
        "matching_context": len(contexts),
        "returned_context": len(context_page),
        "context_next_offset": next_context if next_context < len(contexts) else None,
        "relevant_context": context_page,
        "findings": selected,
        "preview_only": True,
    }
