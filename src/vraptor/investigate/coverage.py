"""Validate a host review against its saved acquisition and immutable, request-local reports.

This gate establishes review coverage. A complete review, including a zero-row review,
does not by itself answer a forensic question.
"""
from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import re
from uuid import uuid4

from vraptor.analyze import request_report
from vraptor.collect.monitor_handoff import flow_set_fingerprint
from vraptor.investigate import planner_context
from vraptor.investigate.store import RunStore

_COUNTS = ("planned_rows", "reviewed_rows", "planned_chunks", "accepted_chunks")
_HOST_ACTIONS = {"host_analysis", "analyze_request", "analyze_flow"}


def _counts(result: dict) -> dict:
    coverage = result["coverage"]
    counts = {key: coverage[key] for key in _COUNTS}
    if (any(type(value) is not int or value < 0 for value in counts.values())
            or counts["planned_rows"] != counts["reviewed_rows"]
            or counts["planned_chunks"] != counts["accepted_chunks"]
            or coverage.get("overall", "complete") != "complete"
            or coverage.get("time_filter", "not_requested") not in {"not_requested", "complete"}):
        raise ValueError("incomplete coverage")
    return counts


def _source_refs(checkpoint: dict, entry: dict, org_id: str, counts: dict) -> list[str]:
    """Bind the prepared components to the source aliases validated by verified_checkpoint."""
    artifact, flow_id = entry["artifact"], entry["flow_id"]
    plan = entry["plan_summary"]
    source, = plan["artifacts"]
    result = entry.get("accepted_result") or entry["result"]
    if (result["status"] != "complete" or entry["result"]["status"] != "complete"
            or counts != _counts(result) or source["artifact"] != artifact or source["flow_id"] != flow_id
            or source["artifact_state"] not in {"success", "empty"} or source.get("query_error")
            or (result.get("collection_coverage") or {}).get("status", "complete") != "complete"
            or plan.get("collection_failures") or counts["planned_rows"] != plan["total_rows"]
            or counts["planned_rows"] != source["row_count"] or counts["planned_chunks"] != plan["chunk_count"]):
        raise ValueError("inconsistent artifact plan")
    if any(plan["time_filter"].get(k) != checkpoint["time_filter"].get(k)
           for k in ("coverage", "time_after", "time_before", "requested_time_fields")):
        raise ValueError("inconsistent time scope")
    prefix = f"{checkpoint['client_id']}/{checkpoint['request_id']}/{flow_id}/{artifact}"
    refs = []
    rows = 0
    for component in source["components"]:
        name, alias = component["component"], component["source_alias"]
        binding = plan["source_aliases"][component["source_id"]]
        if (not name or component["state"] not in {"success", "empty"} or component.get("query_error")
                or binding["source"] != name or binding["org_id"] != org_id or binding["alias"] != alias
                or type(component["row_count"]) is not int or component["row_count"] < 0):
            raise ValueError("unverified source component")
        rows += component["row_count"]
        refs.append(f"{prefix}/{alias}")
    if (rows != source["row_count"] or (not refs and entry["total_rows"] != 0)
            or len(set(refs)) != len(refs) or len(refs) != len(plan["source_aliases"])):
        raise ValueError("incomplete component rows")
    return refs or [prefix]


def _inspect(checkpoint: dict, state: dict, result: dict, review: dict, bounds: dict) -> None:
    host = checkpoint["result"]
    entries = checkpoint["artifact_summaries"]
    coverage = request_report.request_coverage(checkpoint, entries, active=False)
    reasons = review["reasons"]
    if (checkpoint["status"] != "complete" or host.get("status") != "complete"
            or host.get("review_status") != "complete" or host.get("synthesis_mode") != "full"
            or (host.get("final_review") or {}).get("status") != "complete"):
        reasons.append("final_review_incomplete")
    if (not entries or not state.get("requested_artifacts")
            or checkpoint.get("unreviewed_artifact_flows") or coverage["collection_complete"] is not True
            or coverage["conflicting_flow_row_counts"] or coverage["accepted_reviews"] != len(entries)
            or any(row["collection_state"] not in {"FINISHED", "COMPLETED"}
                   or row["source_status"] != "successful_terminal" for row in coverage["flows"])
            or state.get("effective_arguments_valid") is not True or state.get("effective_argument_validation_failures")
            or (state.get("collection_resolution") or {}).get("missing_core")):
        reasons.append("collection_incomplete")
    diagnostics = host.get("troubleshooting") or {}
    chunks = host.get("chunk_review") or {}
    if (diagnostics.get("failed_stages") or diagnostics.get("failed_chunks")
            or chunks.get("failed_chunk_count") or chunks.get("waived_chunk_count")):
        reasons.append("failed_or_waived")
    time_filter = checkpoint["time_filter"]
    review["time_filter"] = {k: time_filter.get(k) for k in (
        "time_after", "time_before", "requested_time_fields", "coverage")}
    # Automation normalises both timestamps and logical roles before recording them.
    if bounds and (any(time_filter.get(k, "") != bounds.get(k, "") for k in ("time_after", "time_before"))
                   or time_filter.get("requested_time_fields", []) != bounds.get("time_fields", [])):
        reasons.append("goal_time_scope_mismatch")
    bounded = bool(time_filter.get("time_after") or time_filter.get("time_before"))
    if (time_filter["coverage"] != ("complete" if bounded else "not_requested") or time_filter != host["time_filter"]
            or result.get("time_filter", time_filter) != time_filter
            or time_filter.get("unsupported_artifacts")
            or (bounded and any(time_filter["artifact_validation"][e["artifact"]]["validation"] != "passed"
                                for e in entries if e["total_rows"]))):
        reasons.append("time_coverage_incomplete")
    if reasons:
        return
    counts = _counts(host)
    totals = dict.fromkeys(_COUNTS, 0)
    refs: list[str] = []
    for entry in entries:
        observed = _counts(entry["result"])
        refs.extend(_source_refs(checkpoint, entry, state["artifact_preflight"]["org_id"], observed))
        for k, count in observed.items():
            totals[k] += count
    if (counts != totals or coverage["known_reviewed_rows"] != counts["reviewed_rows"]
            or result["coverage"] != host["coverage"]):
        reasons.append("coverage_mismatch")
        return
    review.update(verified=True, refs=refs, coverage=counts, question=checkpoint["question"])


def _host_binding(store: RunStore, receipt: dict, state: dict) -> bool:
    """The grant's approved selection and the observed flow IDs must still match."""
    use = store.ledger.use(receipt["key"]) or {}
    plan = use.get("baseline") or {}
    result = receipt["result"]
    flows = {name: entry["flow_id"] for name, entry in state["artifact_flows"].items()}
    return (use.get("status") == "spent"
            and all(use[k] == receipt[k] for k in ("action", "grant_id", "input_sha256"))
            and all(plan[k] == result[k] for k in ("client_id", "request_id", "selection_sha256"))
            and result["artifact_flows"] == flows and result["flow_ids"] == sorted(set(flows.values()))
            and result["expected_flow_set"] == flow_set_fingerprint(flows))


def check_review(store: RunStore, receipt: dict, *, pinned: str | None = None,
                 on_verified: Callable[[dict], None] | None = None) -> dict:
    """Recheck the exact review and optionally project its verified result without reopening the file."""
    review = dict(verified=False, reasons=[], refs=[], coverage={}, time_filter={}, question="",
                  client_id="", request_id="", checkpoint_sha256="")
    try:
        result = receipt.get("result") or {}
        review.update(client_id=result.get("client_id"), request_id=result.get("request_id"),
                      checkpoint_sha256=result.get("request_checkpoint_sha256"))
        started = store.ledger.started().get(receipt["key"])
        if (receipt["action"] not in _HOST_ACTIONS or receipt["status"] != "completed"
                or not started or started["action"] != receipt["action"]
                or started["input_sha256"] != receipt["input_sha256"]
                or result.get("exit_code") != 0 or result.get("status") != "complete"
                or result.get("review_complete") is False or result.get("failed_stages")
                or result.get("ai_review_status", "complete") != "complete"
                or result.get("pending_flow_ids") or not re.fullmatch("[0-9a-f]{64}", review["checkpoint_sha256"] or "")):
            review["reasons"].append("incomplete_receipt")
            return review
        run = store.run()
        scope = run["scope"]
        client = next((c for c in scope["clients"] if c["client_id"] == review["client_id"]), None)
        if not client or result.get("hostname") != client["hostname"]:
            review["reasons"].append("client_mismatch")
            return review
        folder = planner_context._request(store, client, review["request_id"])
        if result["request_checkpoint_file"] != str(folder / "analysis" / "request-analysis.json"):
            review["reasons"].append("checkpoint_path_mismatch")
            return review
        state = planner_context._saved_state(folder, store.root.parent.parent.name, scope, client)
        if receipt["action"] == "host_analysis" and not _host_binding(store, receipt, state):
            review["reasons"].append("selection_mismatch")
            return review
        if pinned is not None and pinned != review["checkpoint_sha256"]:
            review["reasons"].append("review_digest_mismatch")
            return review
        checkpoint = planner_context.verified_checkpoint(folder, state, digest=review["checkpoint_sha256"],
                                                        pinned=pinned is not None)
        _inspect(checkpoint, state, result, review, (run.get("workflow") or {}).get("bounds", {}))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
        # An unreadable, replaced or legacy record cannot establish coverage.
        review["reasons"].append("invalid_or_stale_review")
    if on_verified and review["verified"]:
        on_verified(checkpoint)
    return review


def pin_review(store: RunStore, receipt: dict) -> str | None:
    """Retain a verified publication before another question reuses this request.

    The run ledger stores the digest only. Keep the derived checkpoint alongside the
    request's content-addressed reports, without moving the active analysis pointer.
    """
    review = check_review(store, receipt)
    if not review["verified"]:
        return None
    digest = review["checkpoint_sha256"]
    path = Path(receipt["result"]["request_checkpoint_file"])
    target = path.with_name(f"request-analysis.{digest}.json")
    try:
        raw = planner_context._read(path, digest, max_bytes=planner_context._MAX_CHECKPOINT)
        with planner_context._directory(path.parent) as directory:
            # Like flagged_items.save_item, publish only a fully flushed, private
            # file. Never replace an existing revision, including an altered one.
            temporary = f".{uuid4().hex}.tmp"
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temporary, target.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
                except FileExistsError:
                    pass
            finally:
                os.unlink(temporary, dir_fd=directory)
            os.fsync(directory)
        planner_context._read(target, digest, max_bytes=planner_context._MAX_CHECKPOINT)
    except (OSError, ValueError):
        return None
    return digest
