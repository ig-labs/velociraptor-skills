"""Project one saved collection policy and its observed artifact review progress."""

from __future__ import annotations

from collections import Counter
from typing import Any, Mapping

from vraptor.analyze import checkpoints
from vraptor.analyze.host import artifact_state
from vraptor.analyze.summary import grouped_sources


def _outcome(
    selection: str, acquisition: str, analysis: str, evidence: Mapping[str, Any],
    *, review_partial: bool, plan_only: bool,
) -> str:
    if selection == "not_applicable":
        return selection
    if selection not in {"selected", "availability_unchecked"}:
        return "unavailable"
    if plan_only:
        return "planned"
    if acquisition == "missing":
        return "missing"
    if acquisition == "failed" or analysis in {"failed", "source_failed"}:
        return "failed"
    if acquisition == "running":
        return "pending"
    if evidence.get("artifact_state") == "failed":
        return "failed"
    if review_partial or acquisition == "partial" or evidence.get("artifact_state") == "partial":
        return "partial"
    if acquisition == "empty" or evidence.get("artifact_state") == "empty":
        return "empty"
    if analysis == "prepared":
        return "prepared"
    if analysis == "complete":
        return "accepted"
    return "pending"


def _physical_progress(
    flow: Mapping[str, Any], entry: Mapping[str, Any], evidence: Mapping[str, Any],
    selection: str, *, plan_only: bool,
) -> dict[str, Any]:
    flow_id = str(flow.get("flow_id") or "")
    acquisition = artifact_state({**flow, "matching_flow_found": flow.get("matching_flow_found", bool(flow_id))})
    if flow.get("matching_flow_matches_expected_arguments") is False and flow_id:
        acquisition = "failed"

    analysis = str(entry.get("analysis_status") or "waiting")
    if plan_only:
        analysis = "planned"
    elif evidence and not entry:
        analysis = "prepared" if evidence.get("artifact_state") in {"success", "partial", "empty"} else "waiting"
    result = entry.get("result") or {}
    if selection not in {"selected", "availability_unchecked"}:
        acquisition = analysis = "not_applicable" if selection == "not_applicable" else "unavailable"
    accepted = analysis == "complete" and acquisition in {"success", "partial", "empty"}
    outcome = _outcome(
        selection, acquisition, analysis, evidence,
        review_partial=accepted and entry.get("result_status") == "complete_with_failures",
        plan_only=plan_only,
    )
    findings = [
        {
            "id": finding.get("id", ""),
            "summary": finding.get("summary", ""),
            "sources": finding.get("sources") or grouped_sources(finding.get("evidence") or []),
        }
        for finding in result.get("findings") or [] if accepted
    ]
    return {
        "flow_id": flow_id,
        "flow_state": flow.get("flow_state", ""),
        "acquisition_status": acquisition,
        "analysis_status": analysis,
        "outcome": outcome,
        "result_components": sorted(flow.get("available_result_components") or []),
        "component_outcomes": [
            {key: component[key] for key in ("component", "source_id", "source_alias", "state", "row_count") if key in component}
            for component in evidence.get("components") or []
        ],
        "flow_reported_rows": flow.get("total_rows"),
        "rows_prepared": evidence.get("row_count"),
        "rows_reviewed": (result.get("coverage") or {}).get("reviewed_rows") if accepted else None,
        "finding_count": len(findings),
        "finding_role": (entry.get("result_role") or "provisional_candidates") if findings else "",
        "findings": findings,
    }


def group_progress(
    payload: Mapping[str, Any],
    state: Mapping[str, Any],
    *,
    prepared: bool = False,
    plan_only: bool = False,
) -> dict[str, Any]:
    """Read an in-memory reconciled host state or preparation plan. No I/O."""
    resolution = payload.get("collection_resolution") or {}
    logical_sources = resolution.get("logical_sources") or []
    physical_sources = resolution.get("physical_sources") or []
    groups: list[dict[str, Any]] = []
    projection = {
        "schema_version": 1,
        "mode": "progress",
        "status": "available",
        "request_id": payload.get("request_id", ""),
        "org_id": payload.get("org_id", ""),
        "client_id": payload.get("client_id", ""),
        "target_mode": resolution.get("target_mode", ""),
        "bundle": resolution.get("bundle", ""),
        "policy": resolution.get("policy") or {},
        "logical_source_count": len(logical_sources),
        "physical_source_count": len(physical_sources),
        "groups": groups,
    }
    if not logical_sources:
        return {
            **projection, "status": "unavailable",
            "reason": "Group coverage is unavailable because the request has no saved collection policy membership.",
        }

    flows = {checkpoints.artifact_name(item): item for item in payload.get("artifact_flows") or []}
    same_scope = all(
        payload.get(key) and state.get(key) == payload[key] for key in ("request_id", "client_id")
    ) and all(
        not state.get(key) or state[key] == payload.get(key) for key in ("org_id", "investigation_id")
    )
    artifacts = state.get("artifacts") if same_scope else None
    entries = artifacts if isinstance(artifacts, Mapping) and not (prepared or plan_only) else {}
    plan_rows = artifacts if isinstance(artifacts, list) and prepared else []
    evidence_by_flow = {(row["artifact"], row["flow_id"]): row for row in plan_rows}
    observations = {}
    for name, flow in flows.items():
        entry = entries.get(name, {})
        if entry and (
            entry.get("flow_id") != flow.get("flow_id")
            or entry.get("source_fingerprint") != checkpoints.artifact_source_fingerprint(
                flow, analysis_identity=str(state.get("analysis_identity") or "")
            )
            or entry.get("analysis_status") in checkpoints.TERMINAL_ANALYSIS_STATUSES and not entry.get("report_sha256")
        ):
            entry = {}
        key = (name, flow.get("flow_id"))
        evidence = evidence_by_flow.get(key, {})
        for row in (entry.get("plan_summary") or {}).get("artifacts") or []:
            if (row.get("artifact"), row.get("flow_id")) == key:
                evidence = row
                break
        observations[name] = _physical_progress(flow, entry, evidence, "selected", plan_only=plan_only)

    by_group = {
        group["group"]: {
            "group": group["group"], "policy_status": group["status"], "members": [],
        }
        for group in resolution.get("group_statuses") or []
    }
    for logical in logical_sources:
        group = by_group.setdefault(logical["group"], {
            "group": logical["group"], "policy_status": "unknown", "members": [],
        })
        member = {
            key: logical[key] for key in (
                "source_key", "logical_id", "requirement", "alternatives", "applicability", "selected_artifact",
            )
        }
        selection = logical["status"]
        observed = observations.get(member["selected_artifact"])
        if observed is None:
            observed = _physical_progress({}, {}, {}, selection, plan_only=plan_only)
            if payload.get("submission_in_progress") and member["selected_artifact"]:
                observed.update(acquisition_status="pending_submission", outcome="pending")
        group["members"].append({**member, "selection_status": selection, **observed})
    for group in by_group.values():
        members = group["members"]
        outcomes = Counter(member["outcome"] for member in members)
        group["counts"] = {
            "members": len(members),
            "selected": sum(bool(member["selected_artifact"]) for member in members),
            **{key: outcomes[key] for key in (
                "accepted", "partial", "empty", "pending", "failed", "missing", "unavailable",
                "not_applicable", "prepared", "planned",
            )},
        }
        groups.append(group)
    return projection


def verify_historical_groups(record: dict[str, Any], summaries: list[dict[str, Any]]) -> None:
    """Filter an in-memory history view against its verified artifact reports."""
    projection = record.get("group_progress") or {}
    reviews = record.get("group_reviews") or {}
    if not projection and not reviews:
        return
    verified = {checkpoints.artifact_name(summary): summary for summary in summaries}
    missing: set[str] = set()
    for group in projection.get("groups") or []:
        for member in group["members"]:
            if member["analysis_status"] not in checkpoints.TERMINAL_ANALYSIS_STATUSES and not member["findings"]:
                continue
            name = member["selected_artifact"]
            summary = verified.get(name)
            if summary and summary.get("flow_id") == member["flow_id"]:
                continue
            missing.add(name)
            counts = group["counts"]
            counts[member["outcome"]] -= 1
            counts["unverified"] = counts.get("unverified", 0) + 1
            member.update(
                analysis_status="unverified", outcome="unverified", findings=[], finding_count=0,
                finding_role="", rows_reviewed=None, rows_prepared=None, component_outcomes=[],
            )
    withheld = []
    for group, revisions in list(reviews.items()):
        for revision in revisions:
            generation = revision.get("generation") or {}
            invalid = {
                name for name, digest in generation.items()
                if not digest or name not in verified or verified[name].get("source_fingerprint") != digest
            }
            if invalid or not generation:
                # Removing one revision could promote a superseded early conclusion to current.
                missing.update(invalid)
                withheld.append(group)
                del reviews[group]
                break
    limitations = []
    if missing:
        limitations.append("Artifact report integrity could not be verified for " + ", ".join(sorted(missing)) + ".")
    if withheld:
        limitations.append("Specialist relationships withheld for " + ", ".join(sorted(withheld)) + ".")
    if limitations:
        if not projection:
            record["group_progress"] = {"status": "unavailable", "reason": " ".join(limitations), "groups": []}
        else:
            projection["integrity_limitations"] = limitations


def render_group_progress(projection: Mapping[str, Any]) -> str:
    """Render group coverage and the checkpointed findings available to the operator."""
    lines = ["## Collection group progress"]
    if projection.get("status") != "available":
        return "\n".join([*lines, "", str(projection.get("reason") or "Group coverage unavailable.")])
    lines.extend(projection.get("integrity_limitations") or [])
    for group in projection["groups"]:
        counts = group["counts"]
        lines.extend(["", f"### {group['group']}", "", ", ".join(
            f"{count} {name.replace('_', ' ')}"
            for name, count in counts.items() if name != "members" and count
        ), ""])
        for member in group["members"]:
            source = member["selected_artifact"] or member["logical_id"]
            flow = f" · `{member['flow_id']}`" if member["flow_id"] else ""
            rows = member["rows_prepared"]
            row_text = f" · {rows} prepared rows" if rows is not None else ""
            lines.append(f"- `{source}` ({member['requirement']}) · {member['outcome']}{flow}{row_text}")
            for finding in member["findings"]:
                refs = ", ".join(str(source.get("refs") or "") for source in finding["sources"] if source.get("refs"))
                role = "Final review" if member["finding_role"] == "final_publication" else "Provisional"
                lines.append(f"  - {role} · {finding['summary']}" + (f" ({refs})" if refs else ""))
    return "\n".join(lines)
