"""Offline projection of saved host observations and accepted artifact reviews."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from vraptor.analyze import checkpoints, synthesis
from vraptor.common.hashing import sha256_file


def _acquisition(entry: dict, native: str, received: int | None) -> str:
    """Classify native execution, independently of eligibility for partial review."""
    if not entry.get("flow_id"):
        return "missing"
    if native in {"ERROR", "FAILED", "CANCELED", "CANCELLED", "TIMED_OUT", "TIMEOUT"}:
        return "partial" if received else "failed"
    if native in {"RUNNING", "IN_PROGRESS", "WAITING", "PENDING", "QUEUED"}:
        return "open"
    if native not in {"FINISHED", "COMPLETED"} or received is None:
        return "unknown"
    if entry.get("source_status", "successful_terminal") != "successful_terminal":
        return "unknown"
    plan = entry.get("plan_summary") or {}
    if plan.get("collection_failures") or any(
        source.get("query_error") or source.get("artifact_state") not in {"success", "empty", None}
        for source in plan.get("artifacts") or []
    ):
        return "partial"
    for result in (entry.get("accepted_result"), entry.get("result")):
        observation = (result or {}).get("collection_coverage") or {}
        if observation.get("status", "complete") != "complete" or (
            observation.get("flow_state", native) not in {"FINISHED", "COMPLETED"}
        ):
            return "partial"
    return "finished" if received else "empty"


def checkpoint_coverage(checkpoint: dict) -> dict:
    entries = list(checkpoint.get("artifact_summaries") or []) + list(checkpoint.get("unreviewed_artifact_flows") or [])
    entries.extend(checkpoint.get("unverified_artifact_flows") or [])
    return request_coverage(checkpoint, entries, active=False)


def request_coverage(state: dict, entries: list[dict], *, active: bool) -> dict:
    flows = []
    reviews = Counter()
    outcomes: dict[str, set[str]] = {}
    for entry in entries:
        result = entry.get("accepted_result") or entry.get("result") or {}
        coverage = result.get("coverage") or {}
        status = entry.get("analysis_status") or "pending_or_running"
        result_status = entry.get("result_status") or result.get("status")
        time_filter = coverage.get("time_filter") or (entry.get("time_filter") or {}).get("coverage")
        diagnostics = entry.get("diagnostics") or []
        failed = sorted({
            record["stage"] for record in diagnostics
            if record.get("status") == "failed" and record.get("stage")
        })
        waived = any(record.get("status") == "waived" for record in diagnostics)
        if status == "failed" or result_status == "failed" or failed:
            review = "failed"
        elif status == "waived" or result_status == "waived" or waived:
            review = "waived"
        elif status == "complete" and result:
            review = "accepted" if result_status in {"complete", None} else "partial"
        else:
            review = "pending"
        reviews[review] += 1
        native = str(entry.get("velociraptor_state") or entry.get("flow_state") or "UNKNOWN").upper()
        received = entry.get("total_rows") if entry.get("flow_id") else None
        if type(received) is not int or received < 0:
            received = None
        acquisition = _acquisition(entry, native, received)
        if entry.get("flow_id"):
            outcomes.setdefault(entry["flow_id"], set()).add(acquisition)
        reviewed_rows, planned_rows = coverage.get("reviewed_rows"), coverage.get("planned_rows")
        row_coverage = "unknown"
        if type(reviewed_rows) is int and type(planned_rows) is int and 0 <= reviewed_rows <= planned_rows:
            row_coverage = "empty" if not planned_rows else "complete" if reviewed_rows == planned_rows else "partial"
        flows.append({
            "artifact": entry.get("artifact") or entry.get("artifact_name"),
            "flow_id": entry.get("flow_id"),
            "collection_state": native, "acquisition": acquisition,
            "source_status": entry.get("source_status"),
            "analysis_status": status,
            "result_status": result_status, "review_outcome": review,
            "received_rows": received,
            "triaged_rows": coverage.get("triaged_rows"),
            "reviewed_rows": reviewed_rows, "planned_rows": planned_rows, "row_coverage": row_coverage,
            "time_filter": time_filter,
            "failed_stages": failed or (["unknown"] if review == "failed" else []),
            "failed_attempts": sum(d.get("attempts", 0) for d in diagnostics if d.get("status") == "failed"),
            "recorded_accepted_triage": sum(
                d.get("stage") == "triage" and d.get("status") == "accepted" for d in diagnostics
            ),
        })
    observation = state.get("source_observation") or {}
    reviewed = [item for item in flows if item["reviewed_rows"] is not None]
    # Velociraptor's total_collected_rows belongs to the entire flow. Several
    # requested artifacts can share that flow and repeat its counter.
    counts_by_flow: dict[str, set[int]] = {}
    for item in flows:
        if item["received_rows"] is not None:
            counts_by_flow.setdefault(item["flow_id"], set()).add(item["received_rows"])
    received, conflicts = [], {}
    for flow_id, counts in counts_by_flow.items():
        if len(counts) == 1:
            count, = counts
            received.append(count)
        else:
            conflicts[flow_id] = sorted(counts)
    counts = dict.fromkeys(("finished", "empty", "failed", "partial", "open", "unknown"), 0)
    for flow_id, states in outcomes.items():
        disposition = next(iter(states)) if len(states) == 1 and flow_id not in conflicts else "unknown"
        counts[disposition] += 1
    missing = sum(not item["flow_id"] for item in flows)
    inventory = active or isinstance(state.get("unreviewed_artifact_flows"), list)
    # An empty terminal flow can have a valid zero-row review. Keep it visible
    # alongside other finished sources, but never call an empty request covered.
    complete = (
        observation.get("all_artifacts_expected_complete") is True and inventory
        and not missing and counts["finished"] > 0
        and counts["finished"] + counts["empty"] == len(outcomes)
    )
    return {
        "known_received_rows": sum(received), "flows_with_received_counts": len(received),
        "conflicting_flow_row_counts": conflicts,
        "known_reviewed_rows": sum(item["reviewed_rows"] for item in reviewed),
        "flows_with_reviewed_counts": len({item["flow_id"] for item in reviewed if item["flow_id"]}),
        "artifacts_with_reviewed_counts": len(reviewed),
        "hostname": state.get("hostname"), "client_id": state.get("client_id"),
        "request_id": state.get("request_id"), "observed_at": observation.get("observed_at"),
        "artifact_count": len(flows),
        **{f"{kind}_reviews": reviews[kind] for kind in ("accepted", "failed", "waived", "pending", "partial")},
        "collection_complete": complete, "native_flow_counts": counts, "missing_artifacts": missing,
        "inventory": "observed_flows" if inventory else "retained_terminal_summaries",
        "flows": flows,
    }


def coverage_lines(coverage: dict, *, saved: bool = False) -> list[str]:
    """Keep acquisition and review denominators visible even with full scoped row counts."""
    counts = coverage["native_flow_counts"]
    if coverage["collection_complete"]:
        label = "finished with empty sources" if counts["empty"] else "complete"
    elif counts["empty"] and counts["empty"] == sum(counts.values()) and not coverage["missing_artifacts"]:
        label = "empty"
    else:
        label = "incomplete or unverified"
    breakdown = ", ".join(f"{count} {kind}" for kind, count in counts.items() if count)
    missing = coverage["missing_artifacts"]
    # Saved reports also supply these two lines to the bounded planner excerpt.
    complete = (f"All expected artifacts complete: {coverage['collection_complete']}"
                if saved else f"Collection: {label}")
    accepted = (f"Accepted artifact reviews: {coverage['accepted_reviews']} of {coverage['artifact_count']}"
                if saved else f"Artifact reviews: {coverage['accepted_reviews']}/{coverage['artifact_count']} accepted")
    return [
        f"- {complete} ({breakdown or 'no observed flows'}"
        + (f", {missing} artifacts without flow IDs" if missing else "") + ")",
        f"- {accepted}, {coverage['failed_reviews']} failed, {coverage['waived_reviews']} waived, "
        f"{coverage['partial_reviews']} partial, {coverage['pending_reviews']} pending or unverified",
    ]


def partial_result(state: dict, *, report_root: Path) -> tuple[dict, list[dict]]:
    """Select hash-bound results; failed and open components stay in coverage."""
    if state.get("schema_version") != checkpoints.SCHEMA_VERSION:
        raise ValueError("Unsupported active host analysis state version")
    results, reports, partial = [], [], []
    for name, entry in sorted(state["artifacts"].items()):
        if entry.get("analysis_status") != "complete":
            continue
        result = entry.get("accepted_result") or entry.get("result")
        report = Path(str(entry.get("report_file") or "")).resolve()
        if (report.parent != report_root.resolve() or not report.is_file()
                or sha256_file(report) != entry.get("report_sha256") or not isinstance(result, dict)):
            raise ValueError(f"Accepted report missing, changed or outside the selected request: {name}")
        if entry.get("result_status") == "complete_with_failures" or any(
            record.get("status") == "failed" for record in entry.get("diagnostics") or []
        ):
            partial.append(name)
        results.append(result)
        reports.append({"artifact": name, "path": str(report), "sha256": entry["report_sha256"]})
    result = synthesis.preliminary(results, question=next(
        (str(item["question"]) for item in results if item.get("question")), ""
    ))
    result.update(status="provisional", review_status="pending",
                  answer=f"{len(result['findings'])} retained candidate(s) from the current host analysis snapshot.")
    # Coverage generated from complete results alone can omit failed/open work.
    # Display saved per-flow measurements instead of imputing zero for absent rows.
    result.pop("coverage", None)
    if partial:
        result["limitations"].append("Partial artifact candidates retained from reviews with failed stages: "
                                     + ", ".join(partial))
    return result, reports


def render_coverage(coverage: dict) -> list[str]:
    def show(value):
        return "unknown" if value is None else str(value)

    lines = [
        f"- Host / client / request: {coverage['hostname']} / {coverage['client_id']} / {coverage['request_id']}",
        f"- Collection observed at: {show(coverage['observed_at'])}",
        *coverage_lines(coverage, saved=True),
        f"- Flow-wide received rows with saved counts: {coverage['known_received_rows']} across {coverage['flows_with_received_counts']} distinct flows",
        f"- Reviewed rows with saved counts: {coverage['known_reviewed_rows']} across {coverage['artifacts_with_reviewed_counts']} artifact entries",
    ]
    if coverage["inventory"] == "retained_terminal_summaries":
        lines.append("- This checkpoint retains terminal summaries only; additional open or missing flows may be absent.")
    for flow_id, counts in sorted(coverage["conflicting_flow_row_counts"].items()):
        lines.append(f"- Flow {flow_id} has inconsistent received-row counts {counts}; excluded from the received total.")
    for flow in coverage["flows"]:
        stages = ", ".join(flow["failed_stages"])
        lines.append(
            f"- {flow['artifact']} ({show(flow['flow_id'])}): collection {show(flow['collection_state'])}, "
            f"analysis {flow['analysis_status']}, result {show(flow['result_status'])}, review {flow['review_outcome']}, "
            f"flow-wide rows received {show(flow['received_rows'])}, artifact rows reviewed {show(flow['reviewed_rows'])}"
            f"/{show(flow['planned_rows'])}"
            + (f", artifact rows triaged {flow['triaged_rows']}" if flow.get("triaged_rows") is not None else "")
            + f", time filter {show(flow['time_filter'])}"
            + (f", failed stages: {stages}" if stages else "")
        )
    return lines
