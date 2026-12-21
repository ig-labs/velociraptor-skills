"""Compact operator views derived exclusively from completed hunt reads."""
from __future__ import annotations

import argparse
from typing import Any

from vraptor.analyze import flow
from vraptor.api import resolve_org_id
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_json
from vraptor.hunt import coverage, diagnostics
from vraptor.logging.operations import sanitize_server_message


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--view", choices=("full", "summary"),
                        help="Full JSON by default. Summary omits raw requests, parameter values and flow samples.")
    parser.add_argument("--format", dest="status_format", choices=("json", "text"), default="json",
                        help="Text selects a readable summary. Use JSON for automation.")


def validate_options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.status_format == "text" and args.view == "full":
        parser.error("--view full requires --format json")
    args.view = args.view or ("summary" if args.status_format == "text" else "full")


def _select(record: dict, fields: tuple[str, ...]) -> dict:
    return {name: record[name] for name in fields if name in record}


def _execution(execution: dict, secrets: set[str]) -> dict:
    result = _select(execution, (
        "denominator_basis", "completion_scope_verified", "target_count", "recorded_target_count",
        "responded_count", "completed_count", "failed_count", "open_count", "unknown_count",
        "terminal_count", "pending_count", "no_observed_flow_count", "outside_baseline_count",
        "unidentified_flow_count", "failed_flows_with_rows", "failed_flow_reported_rows",
        "observed_at", "baseline_captured_at",
    ))
    diagnostic = execution.get("flow_diagnostics") or {}
    sample = []
    for record in diagnostic.get("sample") or []:
        # A normal query is not an error. The native sample is already ranked by severity.
        if not (record.get("flow_status_message") or record.get("query_error") or record.get("flow_log_sample")
                or record.get("source_visibility") == "limitation_reported"
                or record.get("query_state") in ("GENERIC_ERROR", "UNKNOWN_FLOW", 10, 11)
                or flow.classify_flow(record.get("flow_state")) == flow.FLOW_FAILED_TERMINAL):
            continue
        item = _select(record, (
            "client_id", "flow_id", "artifact", "query_id", "query_state", "flow_state",
            "row_count", "row_count_scope", "source_visibility", "source_visibility_scope", "flow_log_status",
        ))
        for key in ("query_error", "flow_status_message"):
            if message := record.get(key):
                item[key] = sanitize_server_message(message, secrets=secrets)[0][:240]
        if logs := record.get("flow_log_sample"):
            item["flow_log_sample"] = [sanitize_server_message(logs[0], secrets=secrets)[0][:240]]
        sample.append(item)
        if len(sample) == 3:
            break
    result["flow_diagnostics"] = {"count": diagnostic.get("count"), "sample": sample}
    return result


def _hunt(row: dict) -> dict:
    from vraptor.hunt import operations as native

    request = row.get("start_request") if isinstance(row.get("start_request"), dict) else {}
    specs = request.get("specs") if isinstance(request.get("specs"), list) else []
    result = _select(row, (
        "hunt_id", "state", "is_open", "is_paused", "created_raw", "started_raw", "expires_raw",
        "server_hunt_stats", "requested_artifacts", "artifact_sources", "matched_artifacts",
        "target_scope_mode", "server_target_os", "host_include_labels", "host_exclude_labels",
        "flow_count", "reported_result_row_count", "review_readiness", "flow_inventory_status",
    ))
    result["group"] = row.get("group") or native.extract_group(row.get("hunt_description"))
    result["request_timeout_seconds"] = native.recorded_target_count(request.get("timeout"))
    parameters = []
    secrets = set()
    # Only native specs attest the parameters. Generated defaults for a missing
    # spec must not make it look like the server confirmed an empty environment.
    for spec in specs:
        if not isinstance(spec, dict) or not spec.get("artifact"):
            continue
        config = spec.get("parameters", {})
        fields = config.get("env", []) if isinstance(config, dict) else None
        known = native.unique_env_keys(fields) and all(isinstance(item["key"], str) for item in fields)
        env = native.collection.spec_env_from_parameters(config) if known else {}
        if isinstance(fields, list):
            secrets.update(item["value"] for item in fields
                           if isinstance(item, dict) and isinstance(item.get("value"), str))
        parameters.append({
            "artifact": spec["artifact"], "parameters": sorted(env) if known else None,
            "parameter_sha256": sha256_json(env) if known else None,
            "timeout_seconds": native.recorded_target_count(spec.get("timeout")),
        })
    result["specs"] = parameters
    if description := row.get("hunt_description"):
        result["hunt_description"] = sanitize_server_message(description, secrets=secrets)[0]
    if execution := row.get("host_execution"):
        result["host_execution"] = _execution(execution, secrets)
        result["target_execution"] = coverage.baseline_coverage(execution, row.get("state", ""))
    if review := row.get("analysis_review"):
        result["analysis_review"] = _select(review, (
            "verification", "failure_stage", "accepted_review", "latest_collection", "checkpoint_coverage",
        ))
    return result


def project(payload: dict, args: argparse.Namespace) -> dict[str, Any]:
    rows = payload["hunts"] if "hunts" in payload else [payload]
    result = {
        **_select(payload, ("action", "selector", "match_count", "hunt_count", "exported_results", "saved_state_updated")),
        **_select(payload, ("profile", "linux_live_label", "pending_artifacts", "inventory_gaps")),
        "view": "summary", "generated_at": now_utc(),
        "investigation_id": args.investigation_id, "server_profile": args.server_profile,
        "org_id": resolve_org_id(args.org_id), "hunts": [_hunt(row) for row in rows],
    }
    if args.command == "lookup":
        result.update(limit=args.limit, limit_reached=bool(args.limit and len(rows) >= args.limit))
    return result


def render(payload: dict) -> str:
    lines = [f"{payload['investigation_id']} | {payload['server_profile']} | {payload['org_id']} | "
             f"{len(payload['hunts'])} hunts | {payload['generated_at']}"]
    if payload.get("linux_live_label"):
        lines.append(f"{payload['profile']} | live Linux label {payload['linux_live_label']}")
    if pending := payload.get("pending_artifacts"):
        lines.append("Pending submissions | " + ", ".join(pending))
    if gaps := payload.get("inventory_gaps"):
        lines.append("Unavailable sources | " + ", ".join(f"{name} ({reason})" for name, reason in gaps.items()))
    if "match_count" in payload:
        lines.append("Server inventory only. No flow or target coverage checked.")
        if payload["limit_reached"]:
            lines.append("Lookup limit reached. Additional hunts may match.")
    if payload.get("operation_id"):
        lines.append(f"Operation {payload['operation_id']}")
    for row in payload["hunts"]:
        header = [row["hunt_id"], row["state"], row.get("group"), row.get("hunt_description")]
        lines.extend(["", " | ".join(filter(None, header))])
        scope = [row.get("target_scope_mode"), row.get("server_target_os")]
        for key, label in (("host_include_labels", "include"), ("host_exclude_labels", "exclude")):
            if row.get(key):
                scope.append(f"{label} {', '.join(row[key])}")
        lines.append("Scope " + " | ".join(filter(None, scope)))
        lines.append("Artifacts " + (", ".join(row.get("requested_artifacts") or []) or "unknown"))
        if row.get("artifact_sources") and row["artifact_sources"] != row.get("requested_artifacts"):
            lines.append("Sources " + ", ".join(row["artifact_sources"]))
        if row["request_timeout_seconds"] is not None:
            lines.append(f"Request timeout {row['request_timeout_seconds']}s")
        for spec in row["specs"]:
            params = spec["parameters"]
            if params is None:
                lines.append(f"{spec['artifact']} parameters unverified")
            elif params:
                lines.append(f"{spec['artifact']} parameters {', '.join(params)} | SHA-256 {spec['parameter_sha256']}")
            if spec["timeout_seconds"] is not None:
                lines.append(f"{spec['artifact']} timeout {spec['timeout_seconds']}s")
        lines.append(coverage.server_stats_line(row.get("server_hunt_stats")) or "Server counters unavailable.")
        if execution := row.get("host_execution"):
            lines.append(coverage.summary_line(execution))
            lines.append(f"Flow metadata reports {row.get('reported_result_row_count', 'unknown')} rows. "
                         f"Target execution {row['target_execution']}.")
            if row.get("flow_inventory_status"):
                lines.append(row["flow_inventory_status"])
            lines.extend(diagnostics.report_lines(execution))
        if review := row.get("analysis_review"):
            published = review.get("accepted_review") or {}
            cutoff = published.get("cutoff") or "unknown"
            reviewed = (review.get("checkpoint_coverage") or {}).get("reviewed_rows")
            if latest := (review.get("latest_collection") or {}).get("cutoff"):
                lines.append(f"Latest saved collection cutoff {latest}")
            lines.append(f"Saved review cutoff {cutoff} | reviewed rows or groups "
                         f"{reviewed if reviewed is not None else 'unknown'} | {review.get('verification', 'unknown')}")
            if review.get("failure_stage"):
                lines.append(f"Failed stage {review['failure_stage']}")
    return "\n".join("".join(c if c.isprintable() else " " for c in line) for line in lines)
