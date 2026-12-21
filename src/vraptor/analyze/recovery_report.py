"""Inventory saved host reviews without starting a coordinator or loading credentials."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import shlex

from vraptor.analyze import checkpoints, group_resume, recovery, request_report, saved, triage_mode
from vraptor.analyze.report_command import select_saved_result
from vraptor.collect.monitor_handoff import flow_set_fingerprint


def _local(path: Path) -> Path:
    if path.resolve() != path:
        raise ValueError("Redirected case path")
    return path


def _settings_match(folder: Path, state: dict, checkpoint: dict) -> bool:
    """A contract-only receipt cannot pin the original question or time window."""
    group = group_resume.settings_path(folder, policy_backed=True)
    path = group if group.exists() or state.get("collection_resolution") else group_resume.settings_path(
        folder, policy_backed=False,
    )
    identity = {**(state.get("artifact_preflight") or {}),
                **{key: state[key] for key in ("investigation_id", "hostname", "client_id", "request_id")}}
    try:
        receipt = group_resume.read_verified_settings(_local(path), identity, source_verified=False)
    except (RuntimeError, ValueError):
        return False
    settings = receipt["settings"]
    scope = checkpoint.get("time_filter") or {}
    mode = (checkpoint["result"].get("synthesis_metrics") or {}).get("mode")
    return bool(
        settings and receipt.get("execution_fingerprint")
        and receipt.get("analysis_contract", triage_mode.LEGACY) == checkpoint.get("analysis_contract", triage_mode.LEGACY)
        and not settings.get("skip_ai") and not settings.get("plan_only")
        and settings.get("question") == checkpoint.get("question")
        and settings.get("synthesis") == mode
        and all(str(settings.get(k) or "").replace("-", "_") == checkpoint.get(k) for k in ("task_mode", "response_depth"))
        and all((settings.get(k) or "") == (scope.get(k) or "") for k in ("time_after", "time_before"))
        and (settings.get("time_field") or []) == (scope.get("requested_time_fields") or [])
    )


def _inspect(path: Path, case: Path) -> dict:
    folder = path.parents[1]
    original = _local(path).read_bytes()
    checkpoint, artifacts, plan = saved.load_accepted(
        path, snapshot=original, report_root=_local(path.parent / "artifact-analysis"), allow_empty_host=True,
    )
    state_path = _local(folder / "state.json")
    state_bytes = state_path.read_bytes()
    state = json.loads(state_bytes)
    identity = {"hostname": path.parents[4].name, "request_id": folder.name, "client_id": state["client_id"]}
    if (plan["scope_type"] != "host" or checkpoint.get("schema_version") != checkpoints.REQUEST_CHECKPOINT_SCHEMA_VERSION
            or not identity["client_id"] or state["investigation_id"] != case.name
            or any(state.get(k) != v or checkpoint.get(k) != v for k, v in identity.items())):
        raise ValueError("Request identity mismatch")
    coverage = request_report.checkpoint_coverage(checkpoint)
    flows = coverage["flows"]
    digest = flow_set_fingerprint(flows)
    labels = [item["artifact"] for item in flows]
    if (not labels or len(set(labels)) != len(labels) or digest != flow_set_fingerprint(state["artifact_flows"])
            or len(labels) != len(state["artifact_flows"])
            or ("requested_artifacts" in state and set(labels) != set(state["requested_artifacts"]))):
        raise ValueError("Request flow set mismatch")

    result, selection = select_saved_result(checkpoint, artifacts, plan)
    final = (result.get("final_review") or {}).get("status", result.get("review_status", "unknown"))
    if (result.get("synthesis_mode") == "none" or result.get("review_status") == "not_requested"
            or (result.get("synthesis_metrics") or {}).get("mode") == "none"):
        final = "not_requested"
    scope = checkpoint.get("time_filter") or {}
    question = checkpoint.get("question") or ""
    gaps = [key for key, present in (
        ("question_missing", not question),
        ("acquisition", not coverage["collection_complete"]),
        ("empty_sources", coverage["native_flow_counts"]["empty"]),
        ("time_scope", scope.get("coverage") not in ("complete", "not_requested")
         or any(i["time_filter"] not in ("complete", "not_requested") for i in flows)),
        ("row_counts", any(i["row_coverage"] in {"unknown", "partial"} for i in flows)),
        ("artifact_review", coverage["accepted_reviews"] != coverage["artifact_count"]),
        ("final_review", final != "complete"),
    ) if present]
    action = "inspect_coverage" if gaps else "none"
    command = []
    if coverage["failed_reviews"]:
        action = "verify_original_scope"
        if (question and _settings_match(folder, state, checkpoint) and all(item["flow_id"] for item in flows)
                and not coverage["conflicting_flow_row_counts"]):
            action = "retry_failed_stages"
            command = ["vraptor", "analyze", "--case-root", str(case.parent), "--id", case.name,
                       "--client", identity["client_id"], "--request-id", folder.name,
                       "--expected-flow-set", digest, "--retry-failed"]
    elif (final == "failed" and artifacts and not (coverage["pending_reviews"] or coverage["waived_reviews"])
          and question):
        action = "retry_final_review"
        command = ["vraptor", "summarize", "--checkpoint", str(path)]
    if path.read_bytes() != original or state_path.read_bytes() != state_bytes:
        raise ValueError("Request changed during inspection")
    return {**identity, "checkpoint_sha256": hashlib.sha256(original).hexdigest(), "flow_set_sha256": digest,
            "question_sha256": hashlib.sha256(question.encode()).hexdigest() if question else None,
            "coverage_gaps": gaps, "caller_review_status": "unverified",
            "status": checkpoint.get("status"), "selected_result": selection, "final_review": final, "coverage": coverage,
            "time_scope": {key: scope.get(key) for key in ("time_after", "time_before", "requested_time_fields", "coverage")},
            "failed_final_attempts": sum(d.get("attempts", 0) for d in recovery.final_failures(checkpoint)),
            "next_action": action, "suggested_argv": command}


def inspect_case(case: Path, *, host=None, request_id=None, client_id=None) -> dict:
    """Count observations per saved request. Overlapping requests can share native flows."""
    _local(case)
    reviews, invalid, without_checkpoint = [], [], []
    for folder in sorted(case.glob("systems/*/collection/requests/*")):
        hostname = folder.parents[2].name
        if (host and hostname != host) or (request_id and folder.name != request_id):
            continue
        path = folder / "analysis" / "request-analysis.json"
        state_path = folder / "state.json"
        try:
            if not path.is_file() and not path.is_symlink():
                if not state_path.is_file():
                    continue
                path = state_path
                state = json.loads(_local(path).read_bytes())
                if (state["investigation_id"] != case.name or state["request_id"] != folder.name
                        or state["hostname"] != hostname or not state["client_id"]):
                    raise ValueError("Request identity mismatch")
                if not client_id or state["client_id"] == client_id:
                    without_checkpoint.append({"hostname": hostname, "client_id": state["client_id"],
                                               "request_id": folder.name})
                continue
            row = _inspect(path, case)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError):
            # Never pass through provider text, source values or a saved resume command.
            invalid.append(str(path.relative_to(case)))
            continue
        if not client_id or row["client_id"] == client_id:
            reviews.append(row)
    if not reviews and not invalid and not without_checkpoint:
        raise ValueError("No matching saved host request checkpoints")
    if request_id and len(reviews) + len(without_checkpoint) > 1:
        raise ValueError("Multiple saved requests match. Specify --host or --client-id.")
    flows = [flow for row in reviews for flow in row["coverage"]["flows"]]
    return {
        "scope": "saved_host_requests", "investigation_id": case.name, "request_count": len(reviews),
        "client_count": len({row["client_id"] for row in reviews}), "artifact_count": len(flows),
        "question_count": len({row["question_sha256"] for row in reviews if row["question_sha256"]}),
        "review_counts": dict(Counter(flow["review_outcome"] for flow in flows)),
        "failed_stages": dict(Counter(stage for flow in flows for stage in flow["failed_stages"])),
        "final_review_counts": dict(Counter(row["final_review"] for row in reviews)),
        "requests_without_checkpoint": without_checkpoint,
        "invalid_checkpoints": invalid, "requests": reviews, "model_calls": 0, "acquisition_calls": 0,
    }


def render_text(report: dict) -> str:
    lines = [f"Saved reviews for {report['client_count']} clients, {report['question_count']} questions, {report['request_count']} requests, "
             f"{report['artifact_count']} artifact observations. No acquisition or model calls.",
             f"Excluded {len(report['requests_without_checkpoint'])} requests without a saved review checkpoint. Their review status is unknown.",
             "Caller decisions are unverified. This inventory does not establish endpoint clearance.",
             "Accepted triage counts are historical. Reuse requires validation against the original sources."]
    for row in report["requests"]:
        c = row["coverage"]
        lines.append(f"{row['hostname']} {row['client_id']} {row['request_id']} | question {(row['question_sha256'] or 'unknown')[:12]} | "
                     f"collection {'complete' if c['collection_complete'] else 'incomplete or unknown'} | "
                     f"{c['accepted_reviews']} accepted, {c['partial_reviews']} partial, {c['failed_reviews']} failed, "
                     f"{c['pending_reviews']} pending, {c['waived_reviews']} waived | "
                     f"time {row['time_scope']['coverage'] or 'unknown'} | final {row['final_review']} | {row['next_action']}")
        if row["coverage_gaps"]:
            lines.append("  Check " + ", ".join(row["coverage_gaps"]))
        for item in c["flows"]:
            if item["failed_stages"]:
                lines.append(f"  {item['artifact']} {item['flow_id']} | {', '.join(item['failed_stages'])} | "
                             f"{item['failed_attempts']} attempts | {item['recorded_accepted_triage']} accepted triage tasks")
        if row["suggested_argv"]:
            lines.append("  Suggested after authorization and source verification  " + shlex.join(row["suggested_argv"]))
    lines.extend(f"Review checkpoint unavailable  {row['hostname']} {row['client_id']} {row['request_id']}"
                 for row in report["requests_without_checkpoint"])
    lines.extend(f"Unverified request file skipped  {path}" for path in report["invalid_checkpoints"])
    return "\n".join(lines)
