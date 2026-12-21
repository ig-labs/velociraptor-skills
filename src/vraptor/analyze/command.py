"""Canonical collection-and-analysis CLI for one Velociraptor host."""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import inspect
import json
import shutil
import shlex
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from contextvars import ContextVar, copy_context
from dataclasses import asdict
from functools import partial
from pathlib import Path
from queue import SimpleQueue
from typing import Any, Callable, Iterable

from vraptor.analyze import final_review as host_final_review
from vraptor.analyze import group_review
from vraptor.analyze import group_specialist
from vraptor.analyze.stage_identity import stage_execution_identity
from vraptor.analyze import synthesis as synthesis_policy
from vraptor.analyze import group_resume
from vraptor.analyze import prompt_debug
from vraptor.analyze import request_report
from vraptor.analyze.report_publication import publish_report

from vraptor.agent import diagnostics as agent_diagnostics
from vraptor.analyze import limits as analysis_limits
from vraptor.common import atomic_io
from vraptor.agent.config import ResolvedAgentExecution
from vraptor.agent.config import analyst_execution_identity
from vraptor.agent.config import analyst_execution_metadata
from vraptor.agent.config import resolve_agent_execution
from vraptor.agent.config import resolved_route_profiles
from vraptor.agent.factory import create_agent_runner
from vraptor.agent.runtime import request_analysis_route
from vraptor.agent.profiles import normalize_profile_name
from vraptor.analyze.scheduler import DynamicAnalysisQueue
from vraptor.analyze.scheduler import SchedulerStatus
from vraptor.common.hashing import sha256_bytes, sha256_file
from vraptor.paths import add_case_root_arg
from vraptor.paths import resolve_autoruns_golden_db
from vraptor.analyze import time_scope as analysis_time_scope
from vraptor.analyze import cli_arguments as analysis_cli_arguments
from vraptor.analyze import partial as partial_analysis
from vraptor.analyze import linux_timeline, model_options
from vraptor.analyze import cli_output as analysis_cli_output
from vraptor.analyze import summary as analysis_summary
from vraptor.artifacts import policy as artifact_policy
from vraptor.artifacts import profiles as artifact_profiles
from vraptor.autoruns import linux as linux_autoruns
from vraptor.collect import requests as collection
from vraptor.analyze import host as collection_analysis
from vraptor.analyze import profiles as collection_analysis_profiles
from vraptor.analyze import runtime as collection_analysis_runtime
from vraptor import context as engagement_context
from vraptor.analyze import references as evidence_references
from vraptor.analyze import coordinator as flow_analysis_coordinator
from vraptor.analyze import checkpoints as host_analysis_state
from vraptor.collect import layout
from vraptor.logging import operations as operation_log
from vraptor.analyze import chunk_repair
from vraptor.analyze import recovery
from vraptor.hunt.checkpoint_lock import analysis_writer_lock
from vraptor.analyze import escalation_source, escalation_verdict, flagged_items, shadow_capture, triage, triage_assessment, triage_mode
from vraptor.api import VeloApiClient
from vraptor.api import resolve_org_id


from vraptor.resources import repository_root
REPO_ROOT = repository_root()
PARTIAL_DRAIN_SECONDS = 2.0
# In-process callers can observe the existing host coordinator while the CLI
# streams are redirected. No extra server watcher or evidence fetch is needed.
host_observer: ContextVar[Callable[[dict[str, Any]], None] | None] = ContextVar("host_observer", default=None)
DEFAULT_ANALYSIS_QUESTION = (
    "What activity is malicious, security-relevant, or useful host context?"
)


async def _await_if_needed(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Ensure exact host flows, query each result once, and run flat "
            "artifact-scoped provider API analysis."
        )
    )
    parser.add_argument(
        "--engagement-id",
        "--investigation-id",
        "--id",
        dest="investigation_id",
        help="Local engagement folder; defaults to --server-profile.",
    )
    add_case_root_arg(parser)
    collection.add_client_target_args(parser, action="collect or analyze")
    collection.add_connection_args(parser)
    collection.add_target_args(parser)
    collection.add_timeline_args(parser)
    collection.add_request_id_arg(parser)
    parser.add_argument("--question", default=DEFAULT_ANALYSIS_QUESTION)
    parser.add_argument(
        "--task-mode",
        choices=(
            "incident-response",
            "targeted-hunt",
            "host-forensics",
            "compromise-assessment",
        ),
        default="host-forensics",
        help="Explicit analysis intent. Defaults to host-forensics for this one-host workflow.",
    )
    parser.add_argument(
        "--response-depth",
        choices=("rapid", "standard", "deep"),
        default="",
        help="Presentation and synthesis depth. Defaults to the selected task mode.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=60,
        help="Maximum wait for each newly queued flow id.",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=int,
        default=collection.HOST_MONITOR_INTERVAL_SECONDS,
        help=(
            "Maximum reconciliation interval while waiting for flow completion; "
            "System.Flow.Completion events may wake the manager earlier."
        ),
    )
    parser.add_argument("--poll-timeout-seconds", type=int, default=collection.HOST_MONITOR_TIMEOUT_SECONDS)
    parser.add_argument(
        "--group-review", choices=("off", "progress", "specialist"),
        help="Show policy-backed group progress or run early Windows persistence and execution "
             "reviews. Defaults to progress for --linux-plan and off for other new requests.",
    )
    parser.add_argument(
        "--expected-flow-set", metavar="SHA256",
        help="Verify the saved artifact and flow bindings before continuing the exact request.",
    )
    parser.add_argument(
        "--review-ready", action="store_true",
        help="Check an exact saved request once and review available artifacts while other flows continue.",
    )
    collection.add_flow_recovery_args(parser)
    parser.add_argument(
        "--reset-artifact",
        action="append",
        default=[],
        help=(
            "Discard the selected request's accepted local checkpoint for one "
            "artifact and reanalyze its existing Velociraptor flow. Repeatable."
        ),
    )
    parser.add_argument(
        "--reset-analysis",
        action="store_true",
        help=(
            "Discard all local analysis checkpoints for the selected request. "
            "This never queues or recollects evidence."
        ),
    )
    parser.add_argument(
        "--retry-failed", action="store_true",
        help="Retry failed analysis stages from the exact saved request, reusing validated chunks and artifacts. Requires --request-id.",
    )
    parser.add_argument(
        "--waive-failed-chunk", action="append", default=[], metavar="KEY",
        help=(
            "Accept a reviewed coverage gap: do not send this failed chunk again and "
            "publish its artifact from the accepted chunks, naming the unanalysed rows. "
            "KEY comes from analysis/failed-chunks.json. Repeatable; implies --retry-failed; "
            "requires --waive-reason."
        ),
    )
    parser.add_argument(
        "--waive-reason", default="",
        help="Operator reason recorded with every --waive-failed-chunk in this run.",
    )
    parser.add_argument(
        "--retry-waived", action="store_true",
        help="Revoke this request's chunk waivers and retry those chunks; implies --retry-failed.",
    )
    parser.add_argument(
        "--rebuild-host-summary",
        action="store_true",
        help=(
            "Rebuild the cumulative host report from completed request "
            "checkpoints and exit without launching analysis agents."
        ),
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help=(
            "Persist bounded, value-free provider, timing, retry, validation, "
            "and synthesis diagnostics in the request analysis directory."
        ),
    )
    parser.add_argument(
        "--readiness-manifest",
        type=Path,
        help=(
            "Explicit engagement-state override. Defaults to "
            "<case-root>/<id>/engagement.json."
        ),
    )
    parser.add_argument("--autoruns-golden-db")
    parser.add_argument("--no-autoruns-golden", action="store_true")
    analysis_time_scope.add_arguments(parser)
    analysis_cli_arguments.add_skip_ai_argument(parser)
    parser.add_argument(
        "--no-skip-ai", dest="skip_ai", action="store_false",
        help="Enable AI on an exact request previously saved with --skip-ai.",
    )
    analysis_cli_arguments.add_prompt_debug_argument(parser)
    analysis_cli_arguments.add_chunk_repair_argument(parser)
    analysis_cli_arguments.add_query_timeout_argument(parser)
    model_options.add_arguments(parser)
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Build and persist the no-evidence analysis plan without launching agents.",
    )
    parser.add_argument(
        "--no-plan-only", dest="plan_only", action="store_false",
        help="Run an exact request previously saved with --plan-only.",
    )
    analysis_cli_output.add_analysis_output_args(parser)
    return parser


def analysis_paths(
    *,
    case_root: Path,
    investigation_id: str,
    hostname: str,
    request_id: str,
) -> dict[str, Path]:
    request_root = layout.request_dir(
        case_root,
        investigation_id,
        hostname,
        request_id,
    )
    request_analysis = request_root / "analysis"
    host_root = layout.system_dir(case_root, investigation_id, hostname)
    return {
        "request_dir": request_analysis,
        "runtime_dir": request_analysis / ".api-runtime",
        "plan_only": request_analysis / "analysis-plan.json",
        "group_preparation": request_analysis / "group-preparation.md",
        "request_checkpoint": request_analysis / "request-analysis.json",
        "validation_debug": request_analysis / "host-analysis-validation-debug.json",
        "diagnostics": request_analysis / "analysis-diagnostics.json",
        "failed_chunks": request_analysis / "failed-chunks.json",
        "chunk_recovery": request_analysis / "artifact-recovery",
        "artifact_reports_dir": request_analysis / "artifact-analysis",
        "host_artifact_reports_dir": host_root / "analysis",
        "host_report": host_root / "analysis-host.md",
        "host_state": host_root / "host-analysis-state.json",
    }


def _host_report_checkpoints(
    paths: dict[str, Path],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read hash-validated request history for host report rendering/publication."""
    host_root = paths["host_state"].parent
    checkpoints: list[dict[str, Any]] = []
    expected_hostname = ""
    expected_client_id = ""
    try:
        current_state = json.loads(paths["host_state"].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        current_state = {}
    if isinstance(current_state, dict):
        expected_hostname = str(current_state.get("hostname") or "")
        expected_client_id = str(current_state.get("client_id") or "")
    for checkpoint_path in sorted(
        (host_root / "collection" / "requests").glob(
            "*/analysis/request-analysis.json"
        )
    ):
        try:
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(checkpoint, dict):
            continue
        if checkpoint.get("schema_version") != host_analysis_state.REQUEST_CHECKPOINT_SCHEMA_VERSION:
            continue
        if checkpoint.get("request_id") != checkpoint_path.parent.parent.name:
            continue
        if str(checkpoint.get("status") or "") not in {
            "complete",
            "complete_with_failures",
            "failed",
        }:
            continue
        if not host_analysis_state.request_checkpoint_valid(checkpoint):
            continue
        if expected_hostname and str(checkpoint.get("hostname") or "") != expected_hostname:
            continue
        if expected_client_id and str(checkpoint.get("client_id") or "") != expected_client_id:
            continue
        valid_artifact_summaries: list[dict[str, Any]] = []
        unverified = []
        for raw_summary in checkpoint.get("artifact_summaries") or []:
            summary = dict(raw_summary)
            report_path = Path(str(summary.get("report_file") or ""))
            expected_hash = str(summary.get("report_sha256") or "")
            try:
                verified = (
                    expected_hash and report_path.is_file()
                    and report_path.resolve().parent == (checkpoint_path.parent / "artifact-analysis").resolve()
                    and sha256_file(report_path) == expected_hash
                )
            except OSError:
                verified = False
            if verified:
                valid_artifact_summaries.append(summary)
            else:
                # Missing report bytes invalidate review credit. Keep source
                # failures and diagnostic state from the verified checkpoint.
                unverified.append({
                    key: summary[key] for key in (
                        "artifact", "artifact_name", "flow_id", "velociraptor_state", "total_rows", "source_status",
                        "plan_summary", "analysis_status", "result_status", "diagnostics",
                    )
                    if key in summary
                })
        group_review.verify_historical_groups(checkpoint, valid_artifact_summaries)
        checkpoint["artifact_summaries"] = valid_artifact_summaries
        if unverified:
            # Keep older terminal-only inventories distinguishable from complete ones.
            checkpoint["unverified_artifact_flows"] = unverified
        checkpoint["checkpoint_file"] = str(checkpoint_path)
        checkpoints.append(checkpoint)
    records = sorted(
        checkpoints,
        key=lambda item: (
            str(item.get("completed_at") or ""),
            str(item.get("request_id") or ""),
        ),
        reverse=True,
    )
    return current_state, records


def _prior_request_index(paths: dict[str, Path], *, hostname: str, client_id: str, request_id: str) -> str:
    """Reference earlier scopes without folding their counts into a provisional request."""
    _, records = _host_report_checkpoints(paths)
    lines = []
    for record in records:
        if (record.get("client_id") != client_id or record.get("hostname") != hostname
                or record.get("request_id") == request_id):
            continue
        coverage = request_report.checkpoint_coverage(record)
        lines.extend([
            f"- [{record['request_id']}]({record['checkpoint_file']}) — {record['status']}, "
            f"analysis at {record.get('completed_at') or 'unknown'}",
            *("  " + line for line in request_report.coverage_lines(coverage)),
        ])
    if not lines:
        return ""
    return "\n\n## Earlier requests on this client (separate scopes)\n\n" + "\n".join(lines)


def publish_host_artifact_reports(
    *, paths: dict[str, Path], entries: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """Publish current artifact reports without changing hashed request history."""
    if entries is None:
        _, records = _host_report_checkpoints(paths)
        latest = {}
        for record in records:
            for entry in record["artifact_summaries"]:
                latest.setdefault(str(entry.get("artifact") or entry.get("artifact_name") or ""), entry)
        entries = list(latest.values())
    request_root = paths["host_state"].parent / "collection" / "requests"
    published = {}
    for entry in entries:
        artifact = str(entry.get("artifact") or entry.get("artifact_name") or "")
        source = Path(str(entry.get("report_file") or "")).resolve()
        relative = source.relative_to(request_root.resolve())
        if len(relative.parts) != 4 or relative.parts[1:3] != ("analysis", "artifact-analysis"):
            raise ValueError(f"Artifact report is outside request history: {source}")
        content = source.read_bytes()
        if not artifact or hashlib.sha256(content).hexdigest() != entry.get("report_sha256"):
            raise ValueError(f"Artifact report integrity check failed: {source}")
        destination = analysis_summary.artifact_report_file(
            paths["host_artifact_reports_dir"], artifact
        )
        if not destination.is_file() or destination.read_bytes() != content:
            atomic_io.write_text_atomic(destination, content.decode("utf-8"), newline="")
        published[artifact] = str(destination)
    return published


def render_group_report(record: dict[str, Any]) -> str:
    sections = []
    if record.get("group_progress"):
        sections.append(group_review.render_group_progress(record["group_progress"]))
    if record.get("group_reviews"):
        sections.append(group_specialist.render_reviews(record["group_reviews"]))
    return "\n\n".join(sections)


def render_cumulative_host_memory(
    *, paths: dict[str, Path],
) -> str:
    """Render validated request history without writing files or calling a model."""
    current_state, records = _host_report_checkpoints(paths)
    latest = records[0] if records else current_state
    lines = [
        "# Velociraptor host analysis",
        "",
        "## Host memory",
        "",
        f"- Host: `{latest.get('hostname', '')}`",
        f"- Client: `{latest.get('client_id', '')}`",
        f"- Updated: `{collection.now_utc()}`",
        f"- Completed analysis requests: {len(records)}",
    ]
    for record in records:
        result = dict(record.get("result") or {})
        acquisition = request_report.checkpoint_coverage(record)
        coverage = dict(result.get("coverage") or {})
        coverage_text = (
            f"{coverage.get('accepted_chunks', 'unknown')}/{coverage.get('planned_chunks', 'unknown')} chunks, "
            f"{coverage.get('reviewed_rows', 'unknown')}/{coverage.get('planned_rows', 'unknown')} rows"
        )
        time_filter = result.get("time_filter") if result.get("linux_disk_timeline") else record.get("time_filter")
        time_filter_coverage = str((time_filter or {}).get("coverage", "not_requested"))
        lines.extend(
            [
                "",
                f"## Request {record.get('request_id', '')}",
                "",
                f"- Question: {record.get('question', '')}",
                f"- Task mode: `{record.get('task_mode') or 'unspecified'}`",
                f"- Response depth: `{record.get('response_depth') or 'unspecified'}`",
                f"- Status: `{record.get('status', 'failed')}`",
                *analysis_summary.linux_disk_lines(result),
                f"- Completed: `{record.get('completed_at', '')}` (analysis, not collection)",
                *request_report.coverage_lines(acquisition),
                f"- Analysis: {analysis_summary.analysis_stage(result, str(record.get('status') or ''))}",
                f"- Planned review scope: {coverage_text}",
                *analysis_summary.flow_chunk_review_lines(result),
                f"- Analysis time filter: `{time_filter_coverage}`",
                f"- Request checkpoint: `{record.get('checkpoint_file', '')}`",
                "",
                str(result.get("answer") or "No answer was accepted."),
            ]
        )
        lines.extend(analysis_summary.render_flow_freshness(record.get("artifact_summaries") or []))
        lines.extend(analysis_summary.render_resume(result, str(record.get("status") or "")))
        if (
            str(record.get("task_mode") or "") == "host_forensics"
            and str(record.get("response_depth") or "") == "deep"
            and not result.get("linux_disk_timeline")
        ):
            lines.extend(
                [
                    "",
                    "### UTC timeline",
                    "",
                    *analysis_summary.render_utc_timeline(
                        result,
                        default_host=str(record.get("hostname") or ""),
                    ),
                ]
            )
        lines.extend(
            [
                "",
                "### Analysis time filter",
                "",
                *(
                    analysis_summary.render_time_filter_provenance(time_filter)
                    or ["- Not requested."]
                ),
                "",
                "### Findings",
                "",
            ]
        )
        lines.extend(analysis_summary.render_compact_findings(result))
        lines.extend(["", "### Relevant context", ""])
        lines.extend(analysis_summary.render_relevant_context(result))
        lines.extend(analysis_summary.render_final_review(result))
        if section := render_group_report(record):
            lines.extend(["", section])
        reports = list(record.get("artifact_summaries") or [])
        unreviewed = list(record.get("unreviewed_artifact_flows") or []) + list(record.get("unverified_artifact_flows") or [])
        if reports or unreviewed:
            lines.extend(["", "### Artifact analysis", ""])
        if reports:
            for artifact_record in sorted(
                reports, key=lambda item: str(item.get("artifact") or "")
            ):
                report_file = str(artifact_record.get("report_file") or "")
                current_report = analysis_summary.artifact_report_file(
                    paths["host_artifact_reports_dir"],
                    str(artifact_record.get("artifact") or ""),
                )
                if current_report.is_file() and sha256_file(current_report) == artifact_record.get("report_sha256"):
                    report_file = str(current_report)
                lines.append(
                    f"- [{artifact_record.get('artifact', '')}]"
                    f"({report_file}) — "
                    f"`{artifact_record.get('analysis_status', 'unknown')}`, "
                    f"flow `{artifact_record.get('flow_id') or 'unknown'}` "
                    f"`{artifact_record.get('velociraptor_state') or 'UNKNOWN'}`"
                )
        for pending in unreviewed:
            lines.append(
                f"- {pending.get('artifact') or pending.get('artifact_name') or 'unknown artifact'} — unreviewed or unverified, "
                f"flow `{pending.get('flow_id') or 'missing'}` `{pending.get('velociraptor_state') or 'UNKNOWN'}`"
            )
        lines.extend(["", "### Limitations", ""])
        limitations = list(result.get("limitations") or [])
        lines.extend(f"- {value}" for value in limitations)
        if not limitations:
            lines.append("- None identified.")
        lines.extend(["", "### Bounded follow-up", ""])
        if result.get("bounded_follow_up"):
            lines.extend(analysis_summary.render_follow_up(result))
        else:
            lines.append("- No bounded follow-up recorded; retain unresolved leads and coverage limitations above.")
    return "\n".join(lines).rstrip() + "\n"


def _target_arguments_present(args: argparse.Namespace) -> bool:
    return bool(
        getattr(args, "bundle", None)
        or getattr(args, "linux_plan", None)
        or getattr(args, "collection_group", None)
        or getattr(args, "target_mode", None)
        or args.collection_type
        or args.artifact
        or getattr(args, "urgent_artifact", None)
        or getattr(args, "supersedes_request_id", None)
        or getattr(args, "unavailable_artifact", None)
        or args.env
        or args.analysis_input
        or args.flow_timeout_seconds is not None
        or collection.timeline_options_present(collection.timeline_options_from_args(args))
    )


def _missing_saved_flow_ids(payload: dict[str, Any]) -> list[str]:
    artifact_flows = list(payload.get("artifact_flows") or [])
    missing = [
        str(item.get("artifact") or item.get("artifact_name") or "<unknown>")
        for item in artifact_flows
        if not str(item.get("flow_id") or "").strip()
    ]
    if artifact_flows:
        return sorted(set(missing))
    return sorted(
        {
            str(artifact)
            for artifact in payload.get("requested_artifacts") or []
            if str(artifact).strip()
        }
    )


def _raise_for_unresumable_saved_request(payload: dict[str, Any]) -> None:
    missing = _missing_saved_flow_ids(payload)
    if not missing:
        return
    queue_progress = dict(payload.get("queue_progress") or {})
    original_error = str(queue_progress.get("error") or "").strip()
    detail = f" Original queue error: {original_error}" if original_error else ""
    raise RuntimeError(
        f"Saved request {payload.get('request_id') or '<unknown>'} cannot be "
        "resumed or polled because it contains no flow ID for: "
        + ", ".join(missing)
        + ". Inspect collect check with the original target and parameters. For a pending submission, "
        "use an authorized collect ensure without --force-run to reconcile server state. Resolve any "
        "artifact-availability failure before submitting a corrected scope."
        + detail
    )


def _group_resume_identity(args, api, hostname, client_id, request_id):
    return {
        "investigation_id": args.investigation_id, "hostname": hostname,
        "client_id": client_id, "request_id": request_id,
        "org_id": resolve_org_id(str(getattr(api, "org_id", "") or "")),
        **group_resume.source_identity(api),
    }


def _restore_group_resume(args, api):
    expected_flow_set = getattr(args, "expected_flow_set", None)
    if not getattr(args, "request_id", None) or not args.investigation_id:
        if expected_flow_set:
            raise RuntimeError("--expected-flow-set requires an exact saved request.")
        return
    engagement_dir = layout.engagement_dir(collection.CASE_ROOT, args.investigation_id)
    local = group_resume.find_saved_request(engagement_dir, args)
    if expected_flow_set and not local:
        raise RuntimeError("Cannot verify the expected flow set: the saved request was not found.")
    if local:
        hostname, saved, path = local
        if expected_flow_set:
            collection.validate_flow_set(saved, expected_flow_set)
        identity = _group_resume_identity(args, api, hostname, saved["client_id"], args.request_id)
        if saved.get("request_id") != args.request_id or (saved.get("hostname") and saved["hostname"] != hostname):
            raise RuntimeError("Group request identity differs from its saved request directory.")
        source_verified = group_resume.validate_origin(saved, identity, identity["org_id"])
        if path.exists():
            group_resume.restore(path, args, identity, build_parser(), source_verified=source_verified)
        elif not source_verified:
            raise RuntimeError("Saved group request has no verified Velociraptor server identity.")
        else:
            args._saved_analysis_contract = group_resume.checkpoint_contract(
                path.with_name("request-analysis.json"), identity,
            )
        args._group_resume_hostname = hostname
        args._group_resume_origin = identity
    args._group_resume_checked = True


def _save_host_resume_settings(args, api, hostname, payload, *, contract_only=False):
    if getattr(args, "group_review", None) in {"progress", "specialist"}:
        return  # The group settings were saved when the collection was resolved.
    identity = _group_resume_identity(args, api, hostname, payload["client_id"], payload["request_id"])
    if identity["server_identity"] or identity["api_client_sha256"]:
        source_verified = group_resume.validate_origin(payload, identity, identity["org_id"])
        request_dir = collection.get_request_dir(args.investigation_id, hostname, payload["request_id"])
        path = group_resume.settings_path(request_dir, policy_backed=bool(payload.get("collection_resolution")))
        group_resume.write(path, args, identity, source_verified=source_verified, contract_only=contract_only)


def resume_analysis_command(
    args: argparse.Namespace, payload: dict[str, Any], *, retry_failed: bool = False, check_once: bool = False,
) -> str:
    """Build an exact-request continuation command without collection selectors."""
    question = str(getattr(args, "question", "") or "")
    prefix = ["vraptor", "analyze"] if getattr(args, "existing_only", False) else ["vraptor", "collect", "analyze"]
    resume_argv = [*prefix, "--id", str(args.investigation_id),
                   "--case-root", str(collection.CASE_ROOT),
                   "--client", str(payload.get("client_id") or ""),
                   "--request-id", str(payload.get("request_id") or ""),
                   "--question", question, "--task-mode", str(getattr(args, "task_mode", "host-forensics"))]
    if payload.get("artifact_flows"):
        digest = collection.saved_flow_set_digest(payload)
        if digest:
            resume_argv.extend(["--expected-flow-set", digest])
    if getattr(args, "response_depth", ""):
        resume_argv.extend(["--response-depth", str(args.response_depth)])
    resume_argv.extend(["--synthesis", getattr(args, "synthesis", "full")])
    for option in ("server_profile", "api_client", "org_id", "time_after", "time_before", "autoruns_golden_db", "query_timeout_seconds"):
        if getattr(args, option, None):
            resume_argv.extend(["--" + option.replace("_", "-"), str(getattr(args, option))])
    for field in getattr(args, "time_field", []) or []:
        resume_argv.extend(["--time-field", str(field)])
    if getattr(args, "no_autoruns_golden", False):
        resume_argv.append("--no-autoruns-golden")
    # Model and budget options are part of the cache identity; dropping them would re-review accepted chunks.
    for option in (*model_options.ROUTE_FIELDS, *model_options.BUDGET_FIELDS):
        value = getattr(args, option, None)
        if value is not None:
            for entry in value if option == "route_profile" else [value]:
                resume_argv.extend(["--" + option.replace("_", "-"), str(entry)])
    if getattr(args, "chunk_repair_limit", None) is not None:
        resume_argv.extend(["--chunk-repair-limit", str(args.chunk_repair_limit)])
    group_mode = getattr(args, "group_review", None)
    if group_mode in {"progress", "specialist"}:
        resume_argv.extend(["--group-review", group_mode])
        if not getattr(args, "org_id", None) and getattr(args, "_group_org_id", None):
            resume_argv.extend(["--org-id", args._group_org_id])
    for field in ("poll_timeout_seconds", "poll_interval_seconds"):
        value = 0 if check_once and field == "poll_timeout_seconds" else getattr(args, field, None)
        if value is not None:
            resume_argv.extend(["--" + field.replace("_", "-"), str(value)])
    if check_once and not (getattr(args, "skip_ai", False) or getattr(args, "plan_only", False)):
        resume_argv.append("--review-ready")
    for field in ("skip_ai", "plan_only"):
        if getattr(args, field, False):
            resume_argv.append("--" + field.replace("_", "-"))
    if retry_failed and not (getattr(args, "skip_ai", False) or getattr(args, "plan_only", False)):
        resume_argv.append("--retry-failed")
    if triage_mode.enabled():
        resume_argv = ["env", f"{triage_mode.ENV_KEY}={triage_mode.P2}", *resume_argv]
    return shlex.join(resume_argv)


def resolve_collection(
    api: Any,
    args: argparse.Namespace,
    *,
    policy: artifact_policy.ArtifactPolicySnapshot,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    emit_progress: bool = True,
    analysis_owner: ExitStack | None = None,
) -> tuple[str, dict[str, Any], str]:
    hostname, payload, action, selected_client = start_collection(
        api,
        args,
        policy=policy,
        analysis_owner=analysis_owner,
    )
    request_id = str(payload.get("request_id") or "")
    if not payload.get("all_artifacts_expected_complete"):
        payload = collection.poll_collection(
            api,
            args.investigation_id,
            hostname,
            args.poll_interval_seconds,
            args.poll_timeout_seconds,
            request_id=request_id,
            client=selected_client,
            initial_payload=payload,
            deadline=getattr(args, "_poll_deadline", None),
            progress_callback=progress_callback,
            emit_progress=emit_progress,
            expected_flow_set=getattr(args, "expected_flow_set", None),
        )
    bounded_preparation = getattr(args, "plan_only", False) or getattr(args, "skip_ai", False)
    if payload.get("poll_timed_out") and not bounded_preparation:
        raise RuntimeError(
            "Collection polling timed out; analysis is incomplete. "
            "Check for an active runner or monitor before resuming the same exact flows:\n"
            + resume_analysis_command(args, payload)
        )
    return hostname, payload, action


def _streaming_ensure(owner: ExitStack, args: argparse.Namespace, *params, **options):
    """One synchronous submission writer, joined before the host writer lock is released."""
    snapshots: SimpleQueue[dict[str, Any] | None] = SimpleQueue()
    stopping = threading.Event()
    pool = owner.enter_context(ThreadPoolExecutor(max_workers=1, thread_name_prefix="host-queue"))
    owner.callback(stopping.set)

    def submit():
        meter = collection.submission_meter.get()

        def check_submission(client, spec):
            if stopping.is_set():
                raise RuntimeError("Host analysis stopped before the next collection submission.")
            if meter is not None:
                meter(client, spec)

        # The thread has a private copy of the action's authority context.
        collection.submission_meter.set(check_submission)
        try:
            return collection.ensure_collection(*params, **options, submission_observer=snapshots.put)
        finally:
            snapshots.put(None)

    result = pool.submit(copy_context().run, submit)

    def observe():
        snapshot = snapshots.get()
        return result.result() if snapshot is None else snapshot

    first = observe()
    if first.get("submission_in_progress"):
        args._submission_next = observe
        args._submission_stop = stopping.set
        owner.callback(delattr, args, "_submission_next")
        owner.callback(delattr, args, "_submission_stop")
    return first


def _linux_group_review(args: argparse.Namespace) -> None:
    if getattr(args, "group_review", None) == "specialist":
        raise RuntimeError("Linux host plans support --group-review progress or off. Specialist reviews require Windows.")
    if getattr(args, "group_review", None) is None:
        args.group_review = "progress"


def _record_linux_gaps(plan: dict[str, Any], payload: dict[str, Any]) -> None:
    """Carry limitations that cannot be inferred from terminal flow states."""
    if (payload.get("collection_policy") or {}).get("policy_id") != "linux-host":
        return
    resolution = payload["collection_resolution"]
    gaps = plan.setdefault("collection_failures", [])
    if disk := collection_analysis.linux_disk_scope(payload):
        # Restored artifact plan summaries retain only selected planning fields.
        plan["linux_disk_scope"] = disk
        for gap in resolution["linux_plan"].get("optional_gaps") or []:
            if gap.startswith("journal:"):
                gaps.append({"artifact": "Linux.Forensics.Journal", "state": "omitted", "error": gap})
    unresolved = {
        item["logical_id"]: item for item in resolution["logical_sources"]
        if item["status"] == "unavailable_recommended"
    }
    for capability, item in unresolved.items():
        skipped = capability == "autoruns" and resolution["linux_plan"].get("skip_autoruns")
        reason = "explicitly skipped" if skipped else "unavailable"
        gaps.append({
            "artifact": " or ".join(item["alternatives"]) or capability,
            "state": "skipped_recommended" if skipped else "unavailable_recommended",
            "error": f"Recommended Linux source for {capability} was {reason}. Coverage is incomplete.",
        })
    for source in resolution["physical_sources"]:
        inputs = source.get("analysis_inputs") or {}
        if disk.get("timeline") and source["artifact"] == linux_timeline.FINDER:
            inputs = {key: value for key, value in inputs.items() if key not in {"date_after", "date_before"}}
        if not inputs:
            continue
        notice = "The Linux plan retains " + ", ".join(sorted(inputs)) + " for manual review only."
        if {"date_after", "date_before"}.intersection(inputs):
            notice += " The plan's time window was not enforced. Rows may fall outside the requested interval."
        gaps.append({"artifact": source["artifact"], "state": "analysis_scope_unverified", "error": notice})


def start_collection(
    api: Any,
    args: argparse.Namespace,
    *,
    policy: artifact_policy.ArtifactPolicySnapshot,
    analysis_owner: ExitStack | None = None,
) -> tuple[str, dict[str, Any], str, Any]:
    linux_plan = getattr(args, "linux_plan", None)
    if linux_plan:
        if args.request_id or getattr(args, "existing_only", False):
            raise RuntimeError("--linux-plan cannot be combined with --request-id or existing-only analysis.")
        _linux_group_review(args)
    if not getattr(args, "_group_resume_checked", False):
        _restore_group_resume(args, api)
    elif getattr(args, "_group_resume_origin", None):
        origin = args._group_resume_origin
        if origin["org_id"] != resolve_org_id(str(getattr(api, "org_id", "") or "")):
            raise RuntimeError("Group request belongs to a different Velociraptor organization.")
        group_resume.validate_source(origin, group_resume.source_identity(api))
    if getattr(args, "group_review", None) in {"progress", "specialist"} and not (
        args.request_id or linux_plan or getattr(args, "bundle", None) or getattr(args, "collection_group", None)
    ):
        raise RuntimeError("--group-review requires --collection-group, --bundle, --linux-plan or an exact --request-id")
    args._poll_deadline = (
        collection.poll_deadline(args.poll_timeout_seconds) if args.request_id else None
    )
    if args._poll_deadline is None:
        hostname, selected_client = collection.resolve_cli_collection_target(api, args)
    else:
        with collection.initial_poll_observation():
            hostname, selected_client = collection.resolve_cli_collection_target(api, args, args._poll_deadline)
    if getattr(args, "_group_resume_hostname", hostname) != hostname:
        raise RuntimeError("The selected client hostname differs from its saved group request.")
    if analysis_owner is not None:
        host_dir = layout.system_dir(collection.CASE_ROOT, args.investigation_id, hostname)
        analysis_owner.enter_context(analysis_writer_lock(host_dir))
    if getattr(args, "existing_only", False) and getattr(args, "flow_id", None):
        from vraptor.analyze.existing import adopt_flow
        adopted = adopt_flow(api, args, hostname, selected_client)
        _resolve_time_scopes(args, list(adopted[1].get("requested_artifacts") or []), policy=policy)
        return adopted
    if getattr(args, "existing_only", False) and not args.request_id:
        raise RuntimeError("Existing analysis requires --flow or --request-id")
    if args.request_id:
        if getattr(args, "existing_only", False) and not getattr(args, "_group_resume_hostname", None):
            from vraptor.analyze.existing import validate_saved_connection
            saved = collection.read_state(collection.get_state_path(args.investigation_id, hostname, args.request_id))
            validate_saved_connection(api, saved)
        if args.force_run:
            raise RuntimeError("--force-run cannot be combined with --request-id")
        if getattr(args, "retry_failed_flows", False):
            raise RuntimeError("--retry-failed-flows cannot be combined with --request-id")
        if _target_arguments_present(args):
            raise RuntimeError(
                "--request-id cannot be combined with collection target arguments"
            )
        with collection.initial_poll_observation():
            payload = collection.status_payload(
                api, args.investigation_id, hostname, request_id=args.request_id,
                client=selected_client, deadline=args._poll_deadline,
                expected_flow_set=getattr(args, "expected_flow_set", None),
            )
        if (payload.get("collection_policy") or {}).get("policy_id") == "linux-host":
            _linux_group_review(args)
            if (analysis_time_scope.from_args(args).bounded
                    and linux_timeline.window(payload["collection_resolution"])):
                raise RuntimeError("Use the saved Linux disk timeline bounds without additional time filters.")
        _resolve_time_scopes(
            args,
            list(payload.get("requested_artifacts") or []),
            policy=policy,
        )
        _raise_for_unresumable_saved_request(payload)
        action = "resumed_saved_request"
    else:
        request = collection.build_request_from_args(args)
        if analysis_time_scope.from_args(args).bounded:
            if linux_plan and linux_timeline.window(request.collection_resolution):
                raise RuntimeError("Use the saved Linux disk timeline bounds without additional time filters.")
            _resolve_time_scopes(
                args,
                request.requested_artifacts,
                policy=policy,
            )
        collection.validate_request_supersession(
            args.investigation_id,
            hostname,
            request,
            api=api,
            client=selected_client,
        )
        ensure = collection.ensure_collection
        if (analysis_owner is not None and not getattr(args, "expected_flow_set", None)
                and not any(getattr(args, key, False) for key in ("skip_ai", "plan_only", "rebuild_host_summary"))
                and len(request.expected_specs) > 1):
            ensure = partial(_streaming_ensure, analysis_owner, args)
        payload = ensure(
            api,
            args.investigation_id,
            hostname,
            request,
            args.timeout_seconds,
            bool(args.force_run),
            retry_failed_flows=bool(getattr(args, "retry_failed_flows", False)),
            client=selected_client,
            update_current_pointer=True,
            **({"progress_callback": observer} if (observer := host_observer.get()) else {}),
        )
        action = str(payload.get("action") or "")
    if (getattr(args, "group_review", None) in {"progress", "specialist"}
            and payload.get("collection_resolution") and not getattr(args, "rebuild_host_summary", False)):
        identity = _group_resume_identity(args, api, hostname, payload["client_id"], payload["request_id"])
        path = collection.get_request_dir(args.investigation_id, hostname, payload["request_id"])
        if not (identity["server_identity"] or identity["api_client_sha256"]):
            raise RuntimeError("Group review requires an authenticated Velociraptor server identity.")
        source_verified = group_resume.validate_origin(payload, identity, identity["org_id"])
        args._group_org_id = identity["org_id"]
        group_resume.write(path / "analysis" / group_resume.FILE_NAME, args, identity, source_verified=source_verified)
    return hostname, payload, action, selected_client


def _resolve_time_scopes(
    args: argparse.Namespace,
    artifacts: list[str],
    *,
    policy: artifact_policy.ArtifactPolicySnapshot,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, analysis_time_scope.ResolvedTimeScope],
]:
    profiles = policy.profiles
    resolved = analysis_time_scope.resolve_all(
        artifacts,
        profiles,
        analysis_time_scope.from_args(args),
        profile_resolver=artifact_profiles.resolve_profile,
    )
    return profiles, resolved


def _reserve_observed_sources(
    api: Any,
    paths: dict[str, Path],
    payload: dict[str, Any],
    *,
    initial: dict[str, Any],
    existing: dict[str, dict[str, Any]] | None = None,
    artifact_entries: Iterable[dict[str, Any]] = (),
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    organizations = {
        str(value) for snapshot in (initial, payload)
        for value in (snapshot.get("org_id"), (snapshot.get("artifact_preflight") or {}).get("org_id"))
        if value
    }
    api_org = getattr(api, "org_id", None)
    if isinstance(api_org, str) and api_org:
        organizations.add(api_org)
    if len(organizations) > 1 or any(
        initial.get(key) != payload.get(key) for key in ("client_id", "request_id")
    ):
        raise ValueError("Collection observation belongs to another request, client, or organization.")
    payload = {**payload, "org_id": next(iter(organizations), "")}
    descriptors = collection_analysis.collection_source_descriptors(payload)
    if existing is not None and all(source["source_id"] in existing for source in descriptors):
        return payload, existing
    return payload, evidence_references.reserve_collection_aliases(
        paths["request_dir"] / "source-aliases.json", descriptors,
        request_id=str(payload.get("request_id") or ""),
        client_id=str(payload.get("client_id") or ""), org_id=payload["org_id"],
        accepted_maps=(
            (entry.get("plan_summary") or {}).get("source_aliases", {}) for entry in artifact_entries
        ),
    )


def build_workload(
    api: Any,
    args: argparse.Namespace,
    payload: dict[str, Any],
    *,
    limits: analysis_limits.AnalysisLimits,
    policy: artifact_policy.ArtifactPolicySnapshot,
    source_aliases: dict[str, dict[str, Any]] | None = None,
    native_rows: collection_analysis.NativeRowBuffer | None = None,
    request_time_scopes: dict[str, analysis_time_scope.ResolvedTimeScope] | None = None,
) -> tuple[dict[str, Any], dict[int, str]]:
    collection_type = str(payload.get("target_collection_type") or "")
    artifacts = list(payload.get("requested_artifacts") or [])
    requested_time_scope = analysis_time_scope.from_args(args)
    if request_time_scopes is None:
        profiles, resolved_time_scopes = _resolve_time_scopes(args, artifacts, policy=policy)
    else:
        # Explicit roles were validated across the entire request. A single
        # unsupported sibling can legitimately have no applicable role.
        profiles = policy.profiles
        resolved_time_scopes = (
            {name: request_time_scopes[name] for name in artifacts} if requested_time_scope.bounded else {}
        )
    time_filter_provenance = analysis_time_scope.provenance(
        artifacts,
        profiles,
        requested_time_scope,
        resolved_time_scopes,
        profile_resolver=artifact_profiles.resolve_profile,
    )
    profile = collection_analysis_profiles.profile_contract(
        collection_type,
        artifacts,
    )
    relevance = collection_analysis_profiles.question_relevance_policy(
        args.question,
        task_mode=getattr(args, "task_mode", "host-forensics"),
    )
    depth = collection_analysis_profiles.response_depth_policy(
        getattr(args, "response_depth", ""),
        task_mode=getattr(args, "task_mode", "host-forensics"),
    )
    strategies = (
        {}
        if args.no_autoruns_golden
        else dict(profile.get("artifact_strategies") or {})
    )
    golden_db: Path | None = None
    if strategies:
        golden_db = resolve_autoruns_golden_db(args.autoruns_golden_db, REPO_ROOT)
        if not golden_db.is_file():
            raise RuntimeError(
                f"Autoruns GoldenDB not found at {golden_db}; restore it or pass "
                "--no-autoruns-golden for explicit raw review."
            )
    return collection_analysis.build_analysis_workload(
        api,
        payload,
        collection_type=collection_type,
        source_aliases=source_aliases,
        limits=limits,
        analysis_profile_contract={
            **profile,
            "task_mode": relevance["mode"],
            "response_depth": depth["depth"],
            "question_relevance": relevance,
            **({"triage_objectives": collection_analysis_profiles.triage_objectives(profile["analysis_profile"])}
               if triage_mode.enabled() else {}),
            "analysis_objectives": [
                *list(profile.get("analysis_objectives") or []),
                relevance["include"],
                relevance["context"],
                relevance["exclude"],
                depth["output"],
            ],
            "artifact_strategies": strategies,
            "time_scope": requested_time_scope.canonical(),
            "resolved_time_scopes": {
                artifact: resolved.canonical()
                for artifact, resolved in resolved_time_scopes.items()
            },
            "time_filter": time_filter_provenance,
            "artifact_policy": policy.metadata(),
        },
        artifact_strategies=strategies,
        autoruns_golden_db=golden_db,
        **({"native_rows": native_rows} if native_rows is not None else {}),
        profiles=profiles,
        time_scopes=resolved_time_scopes,
    )


ANALYSIS_CACHE_IDENTITY_SCHEMA_VERSION = 4


def semantic_file_identity(path: Path) -> dict[str, str]:
    source = path.expanduser().resolve()
    return {
        "state": "present" if source.is_file() else "missing",
        "sha256": (
            sha256_file(source)
            if source.is_file()
            else ""
        ),
    }


def _analysis_cache_policy(
    args: argparse.Namespace,
    *,
    question: str,
    limits: analysis_limits.AnalysisLimits,
    policy: artifact_policy.ArtifactPolicySnapshot,
) -> dict:
    """Bind chunk recovery to its source policy, contract, limits and model."""
    resources = [
        {
            "role": "collection_analysis_profiles",
            **semantic_file_identity(collection_analysis_profiles.RESOURCE_PATH),
        },
    ]
    golden_path = resolve_autoruns_golden_db(
        getattr(args, "autoruns_golden_db", None),
        REPO_ROOT,
    )
    return {
        "schema_version": ANALYSIS_CACHE_IDENTITY_SCHEMA_VERSION,
        "question": question.strip(),
        "task_mode": normalize_profile_name(
            getattr(args, "task_mode", "host-forensics")
        ),
        "response_depth": collection_analysis_profiles.response_depth_policy(
            getattr(args, "response_depth", ""),
            task_mode=getattr(args, "task_mode", "host-forensics"),
        )["depth"],
        "analysis_limits_identity": limits.identity(),
        "time_scope": analysis_time_scope.from_args(args).canonical(),
        "no_autoruns_golden": bool(
            getattr(args, "no_autoruns_golden", False)
        ),
        "autoruns_golden_db": semantic_file_identity(golden_path),
        "context_worker_protocol": collection_analysis.CONTEXT_WORKER_PROTOCOL,
        "analysis_plan_schema": collection_analysis.ANALYSIS_PLAN_SCHEMA_VERSION,
        "artifact_policy": policy.portable_identity(),
        "resources": resources,
    }


def _analysis_cache_digest(policy: dict, spec: ResolvedAgentExecution, source_scope: str) -> str:
    identity = {
        **policy,
        "agent": spec.route.part_recovery_identity() if source_scope else stage_execution_identity(spec, "chunk", collection_analysis.CONTEXT_WORKER_PROTOCOL),
        **({"source_scope": source_scope} if source_scope else {}),
    }
    if spec.route_set is None:
        identity["runtime_schema"] = collection_analysis_runtime.RUN_SCHEMA_VERSION
    if triage_mode.enabled():
        identity["triage_projection"] = collection_analysis.TRIAGE_PROJECTION_VERSION
        identity["context_worker_protocol"] = triage.TRIAGE_CONTRACT
        identity["agent"] = stage_execution_identity(spec, "triage", triage.TRIAGE_CONTRACT)
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def analysis_cache_identity(
    args: argparse.Namespace,
    *,
    question: str,
    spec: ResolvedAgentExecution,
    limits: analysis_limits.AnalysisLimits,
    policy: artifact_policy.ArtifactPolicySnapshot,
    source_scope: str = "",
) -> str:
    return _analysis_cache_digest(
        _analysis_cache_policy(args, question=question, limits=limits, policy=policy), spec, source_scope,
    )


def _host_source_authority(api: Any, args: argparse.Namespace, payload: dict) -> tuple[str, bool]:
    collection.validate_saved_authority(api, payload)
    connection = collection.connection_identity(api)
    preflight = payload.get("artifact_preflight") or {}
    legacy_verified = bool(
        connection["api_client_sha256"] and connection["org_id"]
        and all(preflight.get(key) == connection[key] for key in ("api_client_sha256", "org_id"))
    )
    server = str(getattr(api, "server_identity", "") or connection["api_client_sha256"])
    if not server:
        # Unidentified adapters must not share persistent decisions across processes.
        server = getattr(api, "_vraptor_recovery_instance", "") or uuid.uuid4().hex
        try:
            api._vraptor_recovery_instance = server
        except AttributeError:
            pass
    scope = [
        server, connection["org_id"], getattr(args, "investigation_id", ""),
        payload.get("client_id"), payload.get("request_id"),
    ]
    if disk := collection_analysis.linux_disk_scope(payload):
        # Checkpoints from live analysis and legacy unscoped decisions cannot
        # establish a review of this image, even for the same native flow ID.
        scope.extend([disk, collection_analysis.linux_disk_guidance(disk)])
        legacy_verified = False
    return recovery.fingerprint(scope), legacy_verified


def artifact_analysis_key(item: dict[str, Any]) -> str:
    identity = {
        "artifact": str(item.get("artifact") or item.get("artifact_name") or ""),
        "flow_id": str(item.get("flow_id") or ""),
        "analysis_identity": "",
    }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]


def artifact_analysis_run_is_cacheable(run: dict[str, Any]) -> bool:
    """Reuse only terminal runs with no retryable analysis-task failures."""
    status = str(run.get("status") or "")
    if status == "complete":
        return True
    if status != "complete_with_failures":
        return False
    if any(
        str(result.get("status") or "") == "failed"
        for result in run.get("artifact_results") or []
    ):
        return False
    return not any(
        str(task.get("status") or "") == "failed"
        for task in run.get("tasks") or []
    )


def empty_artifact_result(
    *,
    artifact: str,
    question: str,
    plan: dict[str, Any],
) -> dict[str, Any]:
    """Return a durable complete result for a terminal successful zero-row flow."""
    if (plan.get("linux_disk_scope") or {}).get("timeline"):
        return {
            "artifact": artifact, "status": "complete", "question": question,
            "answer": "No valid event timestamps fell inside the selected Linux disk interval.",
            "coverage": {"planned_rows": 0, "reviewed_rows": 0, "planned_chunks": 0, "accepted_chunks": 0},
            "findings": [], "relevant_context": [], "bounded_follow_up": [],
            "limitations": ["Check source coverage and missing timestamps before inferring inactivity."],
        }
    return {
        "artifact": artifact,
        "status": "complete",
        "question": question,
        "answer": (
            "The terminal Velociraptor flow reported zero rows; no evidence was "
            "available for artifact analysis."
        ),
        "coverage": {
            "planned_rows": int(plan.get("total_rows") or 0),
            "reviewed_rows": 0,
            "planned_chunks": int(plan.get("chunk_count") or 0),
            "accepted_chunks": 0,
        },
        "findings": [],
        "relevant_context": [],
        "limitations": [
            "The terminal Velociraptor flow returned zero rows. This is not "
            "evidence of absence unless artifact applicability and adjacent "
            "source coverage support that conclusion."
        ],
        "bounded_follow_up": [],
    }


def apply_time_filter_result(
    result: dict[str, Any],
    plan: dict[str, Any],
) -> dict[str, Any]:
    """Attach deterministic source and analysis-time provenance and coverage."""
    payload = copy.deepcopy(result)
    if disk := plan.get("linux_disk_scope"):
        payload["linux_disk_scope"] = copy.deepcopy(disk)
        if timeline := linux_timeline.summarize(plan):
            payload["linux_disk_timeline"] = timeline
            coverage = payload.setdefault("coverage", {})
            invalid = any(source["invalid_or_missing"] for source in timeline["sources"])
            if invalid:
                payload.setdefault("limitations", []).append(
                    "Some timestamps were missing or invalid. These clocks were excluded from the Linux disk timeline."
                )
            mismatch = any(source.get("row_count_mismatch") for source in timeline["sources"])
            if mismatch:
                payload.setdefault("limitations", []).append(
                    "The number of rows examined differs from the native Linux disk flow total. Verify source coverage."
                )
            partial = mismatch or invalid or plan.get("collection_failures") or not timeline["sources"] or any(
                source["state"] not in {"success", "empty"} or not source["rows_examined"]
                for source in timeline["sources"]
            )
            if partial and coverage.get("overall") not in {"failed", "incomplete"}:
                coverage["overall"] = "partial"
            coverage["time_filter"] = "partial" if partial else "complete"
            payload["time_filter"] = {
                "coverage": coverage["time_filter"], "application_stage": "local_per_event",
                "time_after": timeline["date_after"], "time_before": timeline["date_before"],
            }
            return payload
    time_filter = copy.deepcopy(dict(plan.get("time_filter") or {}))
    if not time_filter:
        return payload
    coverage_state = str(time_filter.get("coverage") or "not_requested")
    payload["time_filter"] = time_filter
    coverage = dict(payload.get("coverage") or {})
    coverage["time_filter"] = coverage_state
    if coverage_state in {"partial", "unsupported", "failed"} and str(
        coverage.get("overall") or ""
    ) not in {"failed", "incomplete"}:
        coverage["overall"] = (
            "incomplete" if coverage_state == "failed" else "partial"
        )
    payload["coverage"] = coverage
    if coverage_state in {"partial", "unsupported", "failed"}:
        validation_failed = any(
            str(dict(item).get("validation") or "") in {"failed", "partial"}
            for item in dict(time_filter.get("artifact_validation") or {}).values()
        )
        if coverage_state == "failed" or validation_failed:
            limitation = (
                "Server-side analysis-time filtering failed defensive validation; "
                "only components explicitly marked passed retain filtered coverage."
            )
        else:
            unsupported = ", ".join(
                str(value)
                for value in time_filter.get("unsupported_artifacts") or []
            ) or "the selected artifact"
            limitation = (
                "Requested analysis-time bounds were not applied to "
                f"{unsupported} because no verified requested/default time role "
                "was available; those rows were analyzed unfiltered."
            )
        payload["limitations"] = list(
            dict.fromkeys([*list(payload.get("limitations") or []), limitation])
        )
        if str(payload.get("status") or "") == "complete":
            payload["status"] = "complete_with_failures"
    return payload


def single_artifact_payload(
    payload: dict[str, Any],
    item: dict[str, Any],
) -> dict[str, Any]:
    artifact = str(item.get("artifact") or item.get("artifact_name") or "")
    return {
        **payload,
        "requested_artifacts": [artifact],
        "artifact_flows": [dict(item)],
        "all_artifacts_expected_complete": bool(item.get("is_finished")),
    }


def combine_incremental_plans(
    plans: list[dict[str, Any]],
    payload: dict[str, Any],
) -> dict[str, Any]:
    if not plans:
        raise RuntimeError("No artifact analysis plans were produced.")
    for child_plan in plans:
        if (
            int(child_plan.get("schema_version") or 0)
            != collection_analysis.ANALYSIS_PLAN_SCHEMA_VERSION
            or str(child_plan.get("reference_protocol") or "")
            != evidence_references.REFERENCE_PROTOCOL
        ):
            raise RuntimeError(
                "Incremental artifact plan uses an obsolete evidence-reference contract."
            )
    first = dict(plans[0])
    source_aliases: dict[str, dict[str, Any]] = {}
    source_ids_by_alias: dict[str, str] = {}
    for child_plan in plans:
        for source_id, raw_metadata in dict(
            child_plan.get("source_aliases") or {}
        ).items():
            metadata = dict(raw_metadata)
            alias = str(metadata.get("alias") or "")
            evidence_references.parse_source_alias(alias)
            existing_source_id = source_ids_by_alias.get(alias)
            if existing_source_id is not None and existing_source_id != source_id:
                raise RuntimeError(
                    f"Incremental plans assign source alias {alias} to multiple sources."
                )
            existing = source_aliases.get(source_id)
            if existing is not None and existing != metadata:
                raise RuntimeError(
                    f"Incremental plans disagree on source metadata for {source_id}."
                )
            source_ids_by_alias[alias] = source_id
            source_aliases[source_id] = metadata
    artifacts = [
        dict(item)
        for plan in plans
        for item in plan.get("artifacts") or []
    ]
    chunks: list[dict[str, Any]] = []
    expected_chunk_headers: list[dict[str, Any]] = []
    artifact_tasks: list[dict[str, Any]] = []
    for child_plan in plans:
        index_map: dict[int, int] = {}
        for child_chunk in child_plan.get("chunks") or []:
            chunk = dict(child_chunk)
            old_index = int(chunk["chunk_index"])
            new_index = len(chunks)
            index_map[old_index] = new_index
            chunk["chunk_index"] = new_index
            chunks.append(chunk)
        for child_header in child_plan.get("expected_chunk_headers") or []:
            header = dict(child_header)
            header["chunk_index"] = index_map[int(header["chunk_index"])]
            expected_chunk_headers.append(header)
        for child_task in child_plan.get("artifact_tasks") or []:
            task = dict(child_task)
            task["chunk_indices"] = [
                index_map[int(index)] for index in task.get("chunk_indices") or []
            ]
            artifact_tasks.append(task)
    collection_failures = [
        dict(item)
        for plan in plans
        for item in plan.get("collection_failures") or []
    ]
    source_fingerprints = sorted(
        str(plan.get("source_fingerprint") or "") for plan in plans
    )
    source_fingerprint = hashlib.sha256(
        json.dumps(source_fingerprints, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    plan_fingerprint = hashlib.sha256(
        json.dumps(
            {
                "reference_protocol": evidence_references.REFERENCE_PROTOCOL,
                "source_fingerprint": source_fingerprint,
                "request_id": str(payload.get("request_id") or ""),
                "artifact_tasks": artifact_tasks,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return {
        **first,
        "hostname": str(payload.get("hostname") or first.get("hostname") or ""),
        "client_id": str(payload.get("client_id") or first.get("client_id") or ""),
        "request_id": str(payload.get("request_id") or ""),
        "collection_type": str(payload.get("target_collection_type") or ""),
        "supersedes_request_id": str(
            payload.get("supersedes_request_id") or ""
        ),
        "unavailable_artifacts": list(
            payload.get("unavailable_artifacts") or []
        ),
        "analysis_mode": "incremental",
        "reference_protocol": evidence_references.REFERENCE_PROTOCOL,
        "source_aliases": source_aliases,
        "total_rows": sum(int(plan.get("total_rows") or 0) for plan in plans),
        "chunk_count": sum(int(plan.get("chunk_count") or 0) for plan in plans),
        "chunks": chunks,
        "expected_chunk_headers": expected_chunk_headers,
        "artifact_task_count": len(artifact_tasks),
        "artifact_tasks": artifact_tasks,
        "artifacts": artifacts,
        "collection_failures": collection_failures,
        "direct_input_tokens": max(
            (int(plan.get("direct_input_tokens") or 0) for plan in plans),
            default=0,
        ),
        "total_evidence_tokens": sum(
            int(plan.get("total_evidence_tokens") or 0) for plan in plans
        ),
        "source_fingerprint": source_fingerprint,
        "plan_fingerprint": plan_fingerprint,
        "incremental_analysis": True,
        "evidence_persisted": False,
    }


def artifact_failure_result(
    *,
    artifact: str,
    question: str,
    item: dict[str, Any],
    request_id: str,
    error_class: str,
    failure_reason: str = "",
    chunk_counts: dict[str, int] | None = None,
    failed_chunks: list[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Build one bounded terminal failure summary without persisting exceptions."""
    counts = dict(chunk_counts or {})
    return {
        "artifact": artifact,
        "status": "failed",
        "question": question,
        "answer": "Local analysis failed; the Velociraptor result remains authoritative.",
        "coverage": {
            "planned_rows": int(item.get("total_rows") or 0),
            "reviewed_rows": 0,
            "planned_chunks": int(counts.get("planned_chunks") or 0),
            "accepted_chunks": int(counts.get("accepted_chunks") or 0),
        },
        "findings": [],
        "relevant_context": [],
        "limitations": [
            f"Artifact analysis ended with {error_class or 'AnalysisError'}; "
            "no clean result is claimed.",
            *([failure_reason] if failure_reason else []),
            *(analysis_summary.failed_chunk_line(chunk) for chunk in failed_chunks),
        ],
        "bounded_follow_up": [
            f"Retry {artifact} with --retry-failed --request-id {request_id}; accepted "
            "chunks are reused. "
            + (
                "After reviewing analysis/failed-chunks.json, --waive-failed-chunk KEY "
                "--waive-reason TEXT publishes the accepted chunks with the gap named."
                if failed_chunks
                else f"--reset-artifact {artifact} discards accepted chunks."
            )
        ],
    }


def analysis_failures_from_state(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Translate terminal local/source failures into synthesis coverage gaps."""
    failures: list[dict[str, Any]] = []
    for name, raw_entry in sorted(dict(state.get("artifacts") or {}).items()):
        entry = dict(raw_entry)
        status = str(entry.get("analysis_status") or "")
        if status not in {"failed", "source_failed"}:
            continue
        failures.append(
            {
                "artifact": name,
                "state": status,
                "error": (
                    "local artifact analysis failed; use --retry-failed to retry"
                    if status == "failed"
                    else "Velociraptor flow ended without analyzable output"
                ),
            }
        )
    return failures


def failure_only_incremental_plan(
    payload: dict[str, Any],
    failures: list[dict[str, Any]],
) -> dict[str, Any]:
    """Create the minimal plan required to publish terminal failure coverage."""
    source_fingerprint = host_analysis_state.canonical_hash(
        {
            "request_id": str(payload.get("request_id") or ""),
            "failures": failures,
        }
    )
    return {
        "schema_version": collection_analysis.ANALYSIS_PLAN_SCHEMA_VERSION,
        "reference_protocol": evidence_references.REFERENCE_PROTOCOL,
        "scope_type": "host",
        "hostname": str(payload.get("hostname") or ""),
        "client_id": str(payload.get("client_id") or ""),
        "request_id": str(payload.get("request_id") or ""),
        "collection_type": str(payload.get("target_collection_type") or ""),
        "analysis_mode": "incremental",
        "total_rows": 0,
        "chunk_count": 0,
        "chunks": [],
        "expected_chunk_headers": [],
        "artifact_task_count": 0,
        "artifact_tasks": [],
        "artifacts": [],
        "collection_failures": failures,
        "source_fingerprint": source_fingerprint,
        "plan_fingerprint": host_analysis_state.canonical_hash(
            {"source_fingerprint": source_fingerprint, "failures": failures}
        ),
        "incremental_analysis": True,
        "evidence_persisted": False,
    }


def _poll_progress_event(snapshot: dict[str, Any]) -> dict[str, Any]:
    artifacts = snapshot.get("poll_progress") or collection.poll_progress_items(snapshot)
    return {
        "phase": "polling",
        "status": "running",
        "work_unit": "artifacts",
        "submitted": len(artifacts),
        "completed": sum(1 for item in artifacts if item.get("is_finished")),
        "total": len(artifacts),
        "rows": sum(int(item.get("total_rows") or 0) for item in artifacts),
        "request_id": str(snapshot.get("request_id") or ""),
    }


async def execute_incremental_analysis_async(
    *,
    api: Any,
    args: argparse.Namespace,
    hostname: str,
    initial_payload: dict[str, Any],
    selected_client: Any,
    question: str,
    spec: ResolvedAgentExecution,
    limits: analysis_limits.AnalysisLimits,
    policy: artifact_policy.ArtifactPolicySnapshot,
    paths: dict[str, Path],
    update_progress: Any,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Run one in-process polling coordinator with a bounded artifact pool."""
    limits = limits.with_routes(spec)
    route = spec.route
    operation_log.emit("analysis_configuration", stage="analysis", provider=route.provider,
                       model=route.model, reasoning_effort=route.reasoning_effort,
                       mode=getattr(args, "synthesis", "full"))
    shared_runner: Any = None
    route_limits = limits.runtime_limits_by_route()
    shared_limits = route_limits.copy()
    fallback_limits = limits.for_route("").runtime_limits()
    runner_lock = asyncio.Lock()

    def queue_status(status: SchedulerStatus) -> None:
        update_progress(
            {
                "phase": "scheduler",
                "status": "running",
                "scheduler": {
                    "produced": status.produced,
                    "queued": status.queued,
                    "active": status.active,
                    "completed": status.completed,
                    "failed": status.failed,
                    "production_credit_limit": status.production_credit_limit,
                    "production_credits_in_use": status.production_credits_in_use,
                    "production_weight_limit": status.production_weight_limit,
                    "production_weight_in_use": status.production_weight_in_use,
                    "lane_count": status.source_count,
                },
            }
        )

    queue: DynamicAnalysisQueue[Any, Any] = DynamicAnalysisQueue.for_execution(
        spec, limits,
        on_status_change=queue_status,
    )

    async def shared_execute(
        task: Any,
        *,
        limits: Any,
        progress_callback: Any,
    ) -> Any:
        nonlocal shared_runner
        async with runner_lock:
            analysis_limits.check_shared_runtime_limits(
                shared_limits, task, limits, routed=bool(route_limits), scope="Host",
            )
            if shared_runner is None:
                shared_runner = create_agent_runner(
                    spec,
                    limits=fallback_limits if route_limits else limits,
                    persist_runtime_files=False,
                    **({"route_limits": route_limits} if route_limits else {}),
                )
            runner = shared_runner
        return await _await_if_needed(
            runner.run(
                task,
                workdir=paths["request_dir"],
                output_dir=paths["runtime_dir"],
                progress_callback=progress_callback,
            )
        )

    try:
        await queue.start()
        value = _execute_incremental_analysis(
            api=api,
            args=args,
            hostname=hostname,
            initial_payload=initial_payload,
            selected_client=selected_client,
            question=question,
            spec=spec,
            limits=limits,
            policy=policy,
            paths=paths,
            update_progress=update_progress,
            analysis_queue=queue,
            shared_execute=shared_execute,
        )
        return await _await_if_needed(value)
    finally:
        await queue.close()
        if shared_runner is not None:
            await _await_if_needed(shared_runner.close())


async def _execute_incremental_analysis(
    *,
    api: Any,
    args: argparse.Namespace,
    hostname: str,
    initial_payload: dict[str, Any],
    selected_client: Any,
    question: str,
    spec: ResolvedAgentExecution,
    limits: analysis_limits.AnalysisLimits,
    policy: artifact_policy.ArtifactPolicySnapshot,
    paths: dict[str, Path],
    update_progress: Any,
    analysis_queue: DynamicAnalysisQueue[Any, Any],
    shared_execute: Any,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Analyze terminal flows with one durable checkpoint per logical artifact."""
    state_lock = threading.RLock()
    debug_lock = threading.Lock()
    debug_enabled = bool(getattr(args, "debug", False))
    debug_attempts: dict[tuple[str, int], dict[str, Any]] = {}
    debug_base = {
        "schema_version": 1,
        "operation_id": operation_log.current_operation_id(),
        "scope_type": "host",
        "scope_id": str(initial_payload.get("client_id") or hostname),
        "request_id": str(initial_payload.get("request_id") or ""),
        "created_at": collection.now_utc(),
        "retention": "bounded_value_free_validation_failures",
    }
    source_scope, legacy_source_verified = _host_source_authority(api, args, initial_payload)
    initial_disk = collection_analysis.linux_disk_scope(initial_payload)
    cache_policy = _analysis_cache_policy(args, question=question, limits=limits, policy=policy)
    legacy_identity = _analysis_cache_digest(cache_policy, spec, "") if legacy_source_verified else ""
    chunk_identity = _analysis_cache_digest(cache_policy, spec, source_scope)
    split_triage = triage_mode.enabled()
    capture_route = (analysis_limits.execution_for_stage(spec, "triage").route
                     if split_triage and shadow_capture.enabled() else None)
    assessment_identity = chunk_identity
    if split_triage:
        origin = group_resume.source_identity(api)
        chunk_identity = host_analysis_state.canonical_hash([
            chunk_identity, origin["server_identity"] or origin["api_client_sha256"],
            initial_payload.get("org_id") or str(getattr(api, "org_id", "") or ""),
            initial_payload.get("request_id"), initial_payload.get("client_id"), initial_payload.get("run_identity_sha256"),
        ])
        assessment_identity = host_analysis_state.canonical_hash([
            chunk_identity, triage_assessment.ASSESSMENT_CONTRACT,
            stage_execution_identity(spec, "assessment", triage_assessment.ASSESSMENT_CONTRACT),
            limits.for_route("reasoning").identity(),
        ])
    cache_identity = assessment_identity
    if (split_triage or spec.route_set is not None) and getattr(args, "synthesis", "full") == "full":
        # Full artifact checkpoints also include their synthesis contract and model.
        cache_identity = host_analysis_state.canonical_hash([
            assessment_identity,
            *([synthesis_policy.SPLIT_PRIORITY_CONTRACT] if split_triage else []),
            stage_execution_identity(spec, "artifact-synthesis", collection_analysis.ANALYSIS_STORY_PROTOCOL),
            limits.for_route("reasoning").identity(),
        ])
    scheduled: dict[str, asyncio.Task[Any]] = {}
    artifact_results: dict[str, dict[str, Any]] = {}
    artifact_plans: dict[str, dict[str, Any]] = {}
    state = host_analysis_state.load_or_initialize(
        paths["host_state"],
        hostname=hostname,
        client_id=str(initial_payload.get("client_id") or ""),
        request_id=str(initial_payload.get("request_id") or ""),
        analysis_identity=cache_identity,
        request_checkpoint=paths["request_checkpoint"],
        legacy_identity=legacy_identity,
        legacy_items=initial_payload.get("artifact_flows") or [],
        report_root=paths["artifact_reports_dir"],
    )
    group_review_enabled = getattr(args, "group_review", None) in {"progress", "specialist"}
    working_file = partial_analysis.work_file(paths, group_review=group_review_enabled)
    state = partial_analysis.restore_work(
        working_file, state, binding={
            "server": str(getattr(api, "server_identity", "") or ""),
            "org": str(getattr(api, "org_id", "") or ""),
            "run_identity": str(initial_payload.get("run_identity_sha256") or ""),
        },
    )
    if split_triage:
        state["analysis_contract"] = triage_mode.P2
        host_analysis_state.restore_flagged_items(state, paths["request_dir"] / "flagged-items", question)
    requested_artifacts = list(initial_payload.get("requested_artifacts") or [])
    if not requested_artifacts:
        requested_artifacts = [
            str(item.get("artifact") or item.get("artifact_name") or "")
            for item in initial_payload.get("artifact_flows") or []
        ]
    request_profiles, request_time_scopes = _resolve_time_scopes(
        args,
        requested_artifacts,
        policy=policy,
    )
    requested_time_scope = analysis_time_scope.from_args(args)
    request_time_filter = analysis_time_scope.provenance(
        requested_artifacts,
        request_profiles,
        requested_time_scope,
        request_time_scopes,
        profile_resolver=artifact_profiles.resolve_profile,
    )
    request_time_filter["application_stage"] = (
        "server_source_where"
        if request_time_filter.get("filtered_artifacts")
        else "not_applied"
    )
    request_time_filter["artifact_validation"] = {}
    state["time_filter"] = copy.deepcopy(request_time_filter)
    state["artifact_policy"] = policy.metadata()
    state["status"] = "running"
    if not debug_enabled and isinstance(state.get("last_validation_debug"), dict):
        state["last_validation_debug"] = {
            **dict(state["last_validation_debug"]),
            "current_run": False,
        }
    reset_pending = True
    diagnostics: dict[str, dict[str, Any]] = {}
    retry_diagnostics: dict[tuple[str, str], list[dict]] = {}
    ledger_scope = {
        "kind": "host", "client_id": str(initial_payload.get("client_id") or ""),
        "request_id": str(initial_payload.get("request_id") or ""),
    }
    chunk_ledger = recovery.FailedChunkLedger(
        paths["failed_chunks"], {**ledger_scope, "source_scope": source_scope},
        legacy_scope=ledger_scope if legacy_source_verified else None,
    )
    if getattr(args, "retry_waived", False):
        chunk_ledger.revoke_waivers()
    for value in getattr(args, "waive_failed_chunk", []) or []:
        key = chunk_ledger.find(str(value))
        if key is None:
            raise RuntimeError(
                f"--waive-failed-chunk {value} is not a chunk recorded in {paths['failed_chunks']}"
            )
        try:
            chunk_ledger.waive(key, str(getattr(args, "waive_reason", "") or ""))
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
    review_counts = analysis_summary.host_review_counts(split_triage=split_triage)
    retry_command = ("" if initial_payload.get("submission_in_progress")
                     else resume_analysis_command(args, initial_payload, retry_failed=True))

    repaired_keys: list[str] = []

    def chunk_evidence(
        key: str, source_aliases: dict[str, dict[str, Any]], task: Any,
        record: dict[str, Any], prompts: list[str] | None,
    ) -> dict[str, Any] | None:
        if prompts is None:
            return None
        aliases = set(task.metadata.get("source_aliases") or [])
        return prompt_debug.capture_failed_chunk(
            key=key,
            prompts=prompts,
            record=record,
            source_ids=[
                source_id
                for source_id, entry in source_aliases.items()
                if str(dict(entry).get("alias") or "") in aliases
            ],
        )

    def record_repaired_chunk(
        name: str, source_aliases: dict[str, dict[str, Any]], task: Any,
        record: dict[str, Any], prompts: list[str],
    ) -> None:
        key = f"{name}:{task.task_id}"
        repaired_keys.append(key)
        chunk_ledger.resolve(
            key, repair=record.get("repair"),
            evidence=chunk_evidence(key, source_aliases, task, record, prompts),
        )

    def record_failed_chunk(
        name: str,
        flow_id: str,
        source_aliases: dict[str, dict[str, Any]],
        task: Any,
        record: dict[str, Any],
        prompts: list[str] | None,
    ) -> None:
        """``prompts`` is None for the record written before a repair call."""
        key = f"{name}:{task.task_id}"
        stage = task.metadata.get("stage", "chunk")
        route = analysis_limits.stage_routing(stage)["route"]
        chunk_ledger.record_failure(
            key,
            recovery.task_diagnostics(record),
            identity={"artifact": name, "flow_id": flow_id,
                      "source_binding": str(task.metadata.get("recovery_source_digest") or "")},
            budget={
                "validation_correction_attempts": limits.for_route(route).validation_correction_attempts,
                "provider_max_retries": analysis_limits.execution_for_stage(spec, stage).max_retries,
            },
            next_steps={
                "retry": retry_command,
                "waive": retry_command + " " + shlex.join(
                    ["--waive-failed-chunk", key, "--waive-reason", "REASON"]
                ),
            } if retry_command else {"instruction": "Reconcile the full request before retrying failed stages."},
            evidence=chunk_evidence(key, source_aliases, task, record, prompts),
        )

    def save_diagnostics(run: dict[str, Any], artifact: str) -> None:
        for record in run.get("tasks") or []:
            safe = recovery.task_diagnostics(record)
            safe["artifact"] = artifact
            diagnostics[f"{artifact}:{safe['task_id']}"] = safe
        selected_diagnostics = sorted(diagnostics.values(), key=lambda item: item.get("status") != "failed")
        atomic_io.write_json_atomic(paths["diagnostics"], {
            "schema_version": 1, "request_id": initial_payload.get("request_id"),
            "client_id": initial_payload.get("client_id"),
            **({"analysis_routes": resolved_route_profiles(spec)} if getattr(spec, "route_set", None)
               else {"model": spec.model, "provider": spec.provider}),
            "correction_settings": {
                "validation_correction_attempts": limits.validation_correction_attempts,
                "synthesis_correction_attempts": limits.synthesis_correction_attempts,
            },
            "tasks": selected_diagnostics[:200],
            "omitted_task_count": max(0, len(selected_diagnostics) - 200),
            "retention": "bounded_diagnostics_without_source_values_or_model_output",
        }, sort_keys=True)

    def debug_reference() -> dict[str, Any]:
        path = paths["validation_debug"]
        payload = json.loads(path.read_text(encoding="utf-8"))
        return {
            "path": str(path),
            "sha256": sha256_file(path),
            "retention": "bounded_validation_debug",
            "run_id": str(payload.get("run_id") or ""),
            "status": str(payload.get("status") or ""),
            "current_run": True,
        }

    def write_debug(*, status: str, completed_at: str = "") -> None:
        if not debug_enabled:
            return
        flow_analysis_coordinator.write_validation_debug(
            paths["validation_debug"],
            debug_base,
            debug_attempts.values(),
            status=status,
            completed_at=completed_at,
        )
        state["last_validation_debug"] = debug_reference()

    def capture_debug_records(
        run: dict[str, Any],
        *,
        artifact_key: str,
        artifact: str,
        row_count: int,
    ) -> None:
        if not debug_enabled:
            return
        with debug_lock:
            for record in run.get("tasks") or []:
                task_id = str(record.get("task_id") or "unknown")
                stage = str(record.get("stage") or "analysis")
                for history in record.get("attempt_history") or []:
                    if str(history.get("status") or "") == "accepted":
                        continue
                    attempt = max(1, int(history.get("attempt") or 1))
                    diagnostics = list(history.get("diagnostics") or [])
                    agent_run = dict(history.get("run") or {})
                    response = str(agent_run.get("output") or "")
                    event = {
                        "chunk_id": f"{artifact_key}:{task_id}",
                        "stage": stage,
                        "attempt": attempt,
                        "status": str(history.get("status") or "failed"),
                        "failure_type": (
                            "synthesis_validation_failed"
                            if diagnostics and "synthesis" in stage
                            else "worker_validation_failed"
                            if diagnostics
                            else "executor_error"
                        ),
                        "error": str(history.get("error") or "analysis failed"),
                        "diagnostics": diagnostics,
                        "response_sha256": (
                            hashlib.sha256(response.encode("utf-8")).hexdigest()
                            if response
                            else ""
                        ),
                        "exit_code": agent_run.get("exit_code"),
                        "error_class": "AgentExecutionError" if not diagnostics else "",
                    }
                    manifest = {
                        "artifact": artifact,
                        "row_count": row_count,
                        "input_tokens": 0,
                        "ordinal": 0,
                    }
                    debug_attempts[(event["chunk_id"], attempt)] = (
                        flow_analysis_coordinator.validation_debug_attempt(
                            event,
                            manifest,
                        )
                    )
            write_debug(status="running")

    write_debug(status="running")

    def persist_state() -> None:
        host_analysis_state.persist(paths["host_state"], state)
        if group_review_enabled or initial_payload.get("submission_in_progress"):
            partial_analysis.persist_work(working_file, state)

    # Run group reviews from the coordinator so a waiting group never holds a worker.
    observed_payload = initial_payload
    group_tasks: dict[str, asyncio.Task[Any]] = {}
    group_admission_open = True
    group_view_published = False
    specialist_enabled = getattr(args, "group_review", None) == "specialist" and args.synthesis == "full"
    saved_reviews = state.pop("group_reviews", None) or state.get("group_review_cache", {})
    state.pop("group_review_cache", None)
    history = saved_reviews if specialist_enabled else {}
    if specialist_enabled:
        state["group_reviews"] = history
    elif saved_reviews:
        state["group_review_cache"] = saved_reviews
    if not group_review_enabled:
        state.pop("group_progress", None)
    execution_identity = (stage_execution_identity(spec, "group-specialist", group_specialist.VERSION)
                          if specialist_enabled else {})
    attempted_group_phases: set[tuple[str, str]] = set()

    def ready_groups() -> list[group_specialist.GroupReviewInput]:
        return group_specialist.ready_reviews(
            payload=observed_payload, state=state, question=question,
            execution_identity=execution_identity, history=history,
            **({"limits": limits.for_route("reasoning")} if limits.by_route else {}),
        )

    def publish_groups(*, revised: bool = False, artifact_committed: bool = False) -> None:
        nonlocal group_view_published
        with state_lock:
            projection = group_review.group_progress(observed_payload, state) if group_review_enabled else None
            changed = projection is not None and (
                not group_view_published or revised or state.get("group_progress") != projection
            )
            if changed:
                state["group_progress"] = projection
                group_view_published = True
            if changed or artifact_committed:
                persist_state()
        if not changed:
            return
        update_progress({
            "phase": "group_progress",
            "groups": len(projection["groups"]),
            "group_progress": projection,
            "group_reviews": copy.deepcopy(history),
        })

    async def run_group(review: group_specialist.GroupReviewInput) -> None:
        runtime_limits = collection_analysis_runtime.limits_from_plan(review.plan)

        async def execute(task: Any) -> Any:
            return await shared_execute(
                task, limits=runtime_limits,
                progress_callback=lambda event: update_progress(analysis_cli_output.agent_event_progress(event)),
            )

        async def enqueue(task: Any, worker: Any) -> Any:
            return await analysis_queue.enqueue(
                review.group, task, execute=worker, weight=max(1, len(str(task.prompt)) // 4),
                route=request_analysis_route(task),
            )

        try:
            record = await group_specialist.run_review(review, execute=execute, schedule=enqueue)
        except Exception as exc:
            record = {"group": review.group, "phase": review.phase, "fingerprint": review.fingerprint,
                      "analysis_identity": review.analysis_identity, "review_identity": review.review_identity,
                      "accepted_digests": review.accepted_digests, "generation": review.generation,
                      "status": "failed", "error_class": type(exc).__name__, "relationships": [],
                      "gaps": list(review.gaps)}
        if any(r.fingerprint == review.fingerprint for r in ready_groups()):
            if group_specialist.commit_review(history, review, record):
                publish_groups(revised=True)
        group_tasks.pop(review.group)
        schedule_group_reviews()

    def schedule_group_reviews() -> None:
        if not specialist_enabled or not group_admission_open or observed_payload.get("submission_in_progress"):
            return
        for review in ready_groups():
            key = (review.group, review.phase)
            if review.group in group_tasks or key in attempted_group_phases:
                continue
            attempted_group_phases.add(key)
            group_tasks[review.group] = asyncio.create_task(run_group(review), name=f"group:{review.group}")

    def refresh_cached_results() -> None:
        artifact_results.clear()
        artifact_plans.clear()
        for entry in host_analysis_state.completed_artifacts(state):
            name = str(entry.get("artifact") or "")
            if name and isinstance(entry.get("result"), dict) and isinstance(
                entry.get("plan_summary"), dict
            ):
                artifact_results[name] = copy.deepcopy(entry.get("accepted_result") or entry["result"])
                artifact_plans[name] = copy.deepcopy(entry["plan_summary"])

    def capture_flow_batch(*, artifact, item, source, chunk_id, status, rows=(), response=None, allow_golden=False):
        shadow_capture.write_batch(
            capability=shadow_capture.capability(artifact, "flow"), artifact=artifact,
            profile=capture_route.execution_profile or capture_route.model,
            source={
                "server_identity": origin["server_identity"] or origin["api_client_sha256"],
                "org_id": initial_payload.get("org_id") or str(getattr(api, "org_id", "") or ""),
                "request_id": initial_payload["request_id"], "client_id": initial_payload["client_id"],
                "flow_id": item["flow_id"], "route_sha256": capture_route.identity(), **source,
            },
            chunk_id=chunk_id, question=question, rows=rows, status=status, response=response,
            allow_golden=allow_golden,
        )

    async def review_artifact(
        name: str,
        item: dict[str, Any],
        payload_snapshot: dict[str, Any],
        source_aliases: dict[str, dict[str, Any]],
        native_rows: collection_analysis.NativeRowBuffer | None,
        failure_scope: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any], str, Path, int]:
        artifact_plan, chunk_csv = await asyncio.to_thread(
            build_workload,
            api,
            args,
            single_artifact_payload(payload_snapshot, item),
            limits=limits,
            policy=policy,
            request_time_scopes=request_time_scopes,
            source_aliases=source_aliases,
            **({"native_rows": native_rows} if native_rows is not None else {}),
        )
        saved_ids: list[str] = []
        item_ids_by_ref: dict[str, str] = {}
        flagged_directory = paths["request_dir"] / "flagged-items"
        if native_rows is not None:
            artifact_plan["analysis_contract"] = triage_mode.P2
            state["artifacts"][name]["flagged_item_ids"] = saved_ids

        def archive_flags(flags: list[dict[str, str]], projected_rows: dict) -> None:
            assert native_rows is not None
            for flag in flags:
                ref = flag["ref"]
                source = evidence_references.source_provenance(projected_rows[ref], reference=ref)
                scope = {
                    **source,
                    "surface": "flow",
                    "request_id": initial_payload["request_id"],
                    "case_id": args.investigation_id,
                    "server_identity": origin["server_identity"] or origin["api_client_sha256"],
                }
                evidence = native_rows[ref]
                item_id = flagged_items.save_item(
                    flagged_directory, scope=escalation_verdict.bind_source(scope, policy.profiles),
                    ref=ref, kind=flag["kind"], notes=flag["notes"], evidence=evidence, question=question,
                )
                with state_lock:
                    saved_ids.append(item_id)
                    item_ids_by_ref[ref] = item_id
                    state["artifacts"][name]["flagged_item_ids"] = saved_ids

        def capture_triage(task, final_task, status, response, projected_rows):
            chunk = task.metadata["chunk"]
            aliases = set(task.metadata["source_aliases"])
            sources = {key: value for key, value in artifact_plan["source_aliases"].items()
                       if value["alias"] in aliases}
            scope = {"source_aliases": sources, "row_count": len(projected_rows),
                     "prompt_sha256": sha256_bytes(task.prompt.encode("utf-8")),
                     "source_fingerprint": artifact_plan.get("source_fingerprint"),
                     "plan_fingerprint": artifact_plan.get("plan_fingerprint")}
            if status == "accepted":
                scope["accepted_prompt_sha256"] = sha256_bytes(final_task.prompt.encode("utf-8"))
            if status in {"cached", "waived", "interrupted"}:
                scope["unavailable_reason"] = status
                status = "unavailable"
            capture_flow_batch(
                artifact=chunk["artifact"], item=item, source=scope, chunk_id=task.task_id, status=status,
                rows=({"ref": ref, "evidence": native_rows[ref]} for ref in projected_rows)
                if status != "unavailable" else (),
                response=response, allow_golden=collection_analysis_runtime.triage_allows_golden(artifact_plan, chunk),
            )

        if (
            list(artifact_plan.get("collection_failures") or [])
            and int(artifact_plan.get("total_rows") or 0) == 0
        ):
            failure_text = " ".join(
                str(item.get("error") or "")
                for item in artifact_plan.get("collection_failures") or []
            )
            time_validation_failure = (
                "The server-side time filter returned out-of-window rows; "
                "the component was rejected and no clean result is claimed."
                if "server-side time filter validation failed" in failure_text
                else ""
            )
            raise RuntimeError(
                f"Artifact evidence acquisition failed for {name}; no rows "
                "were accepted for analysis. "
                f"{time_validation_failure}"
            )

        # Keep only this attempt's bounded plan measurements if a later stage fails.
        failure_scope["time_filter"] = artifact_plan.get("time_filter") or {}
        failure_scope["coverage"] = {
            "planned_rows": artifact_plan["total_rows"],
            "planned_chunks": artifact_plan["chunk_count"],
        }

        def artifact_progress(event: dict[str, Any]) -> None:
            # Publish completion only after the coordinator accepts the result.
            if event.get("phase") != "complete":
                update_progress({**event, "artifact": name})

        if int(artifact_plan.get("total_rows") or 0) == 0:
            full_result = apply_time_filter_result(
                empty_artifact_result(
                    artifact=name,
                    question=question,
                    plan=artifact_plan,
                ),
                artifact_plan,
            )
            linux_autoruns.annotate_result(full_result, artifact_plan)
            report_path = analysis_summary.artifact_report_file(
                paths["artifact_reports_dir"], name
            )
            atomic_io.write_text_atomic(
                report_path,
                analysis_summary.render_artifact_report(full_result),
            )
            return (
                host_analysis_state.plan_summary(artifact_plan),
                analysis_summary.discard_full_rows(full_result),
                str(full_result.get("status") or "complete"),
                report_path,
                0,
            )

        runtime_limits = collection_analysis_runtime.limits_from_plan(artifact_plan)
        artifact_plan = collection_analysis_runtime.with_route_limits(artifact_plan, limits)
        reset_artifact = bool(getattr(args, "reset_analysis", False)) or name in (
            getattr(args, "reset_artifact", []) or [])
        recovery_dir = paths["chunk_recovery"]
        checkpoint_name = f"{analysis_summary.safe_artifact_name(name)}.json"
        source_inputs = [artifact_plan.get("source_fingerprint"), artifact_plan.get("plan_fingerprint")]
        reuse_stages = (split_triage or spec.route_set is not None or bool(getattr(args, "retry_failed", False))
                        or bool(args.request_id)) and not reset_artifact
        assessment_checkpoint = None
        if split_triage:
            source_inputs.append(host_analysis_state.artifact_source_fingerprint(item, analysis_identity=chunk_identity))
            assessment_checkpoint = recovery.ChunkRecovery(
                recovery_dir / triage_assessment.ASSESSMENT_CONTRACT / checkpoint_name,
                recovery.fingerprint([assessment_identity, *source_inputs]), reuse=reuse_stages,
            )
            recovery_dir = recovery_dir / triage.TRIAGE_CONTRACT
        legacy_path = recovery_dir / checkpoint_name
        part_identity = recovery.fingerprint([chunk_identity, *source_inputs]) if split_triage else chunk_identity
        chunk_checkpoint = recovery.FlowChunkRecovery(
            legacy_path,
            scope={"analysis": part_identity, "artifact": name, "flow_id": str(item.get("flow_id") or "")},
            legacy_identity=recovery.fingerprint([
                legacy_identity, artifact_plan.get("source_fingerprint"), artifact_plan.get("plan_fingerprint"),
            ]),
            allow_legacy=legacy_source_verified and not split_triage,
            reuse=reuse_stages,
        )

        async def bounded_execute(task: Any) -> Any:
            route = request_analysis_route(task) or ""
            return await shared_execute(
                task,
                limits=(
                    limits.for_route(route).runtime_limits()
                    if limits.by_route and route != analysis_limits.DEFAULT_ANALYSIS_ROUTE
                    else runtime_limits
                ),
                progress_callback=lambda event: artifact_progress(
                    analysis_cli_output.agent_event_progress(event)
                ),
            )

        async def schedule_worker(task: Any, worker: Any) -> Any:
            chunk_metadata = dict(task.metadata.get("chunk") or {})
            return await analysis_queue.enqueue(
                name,
                task,
                execute=worker,
                route=request_analysis_route(task),
                weight=max(
                    1,
                    int(
                        chunk_metadata.get("input_tokens")
                        or max(1, len(str(task.prompt)) // 4)
                    ),
                ),
            )

        artifact_plan["synthesis_mode"] = getattr(args, "synthesis", "full")
        prior_failures = retry_diagnostics.get((name, state["artifacts"][name]["source_fingerprint"]))
        run = await _await_if_needed(collection_analysis_runtime.execute_analysis_workload_async(
                plan=artifact_plan,
                chunk_csv=chunk_csv,
                question=question,
                spec=spec,
                agent_metadata=analyst_execution_metadata(spec),
                workdir=paths["request_dir"],
                output_dir=paths["runtime_dir"],
                execute=bounded_execute,
                progress_callback=artifact_progress,
                schedule=schedule_worker,
                perform_scope_synthesis=False,
                chunk_recovery=chunk_checkpoint,
                **({"prior_failures": prior_failures} if prior_failures else {}),
                **({
                    "assessment_recovery": assessment_checkpoint,
                    "assessment_accepted": lambda task, result: escalation_source.record_assessment(
                        flagged_directory, item_ids_by_ref, analysis_limits.execution_for_stage(spec, "assessment"),
                        task, result,
                    ),
                    "assessment_failed": lambda task, record: escalation_source.record_terminal(
                        flagged_directory, item_ids_by_ref, analysis_limits.execution_for_stage(spec, "assessment"),
                        task, record,
                    ),
                    **({"capture_triage": capture_triage} if capture_route is not None else {}),
                    "archive_flags": archive_flags,
                    "native_assessment_rows": native_rows,
                } if split_triage else {}),
                chunk_failed=lambda task, record, prompts: record_failed_chunk(
                    name, str(item.get("flow_id") or ""),
                    dict(artifact_plan.get("source_aliases") or {}), task, record, prompts,
                ),
                chunk_exhausted=lambda task, record: record_failed_chunk(
                    name, str(item.get("flow_id") or ""),
                    dict(artifact_plan.get("source_aliases") or {}), task, record, None,
                ),
                chunk_repaired=lambda task, record, prompts: record_repaired_chunk(
                    name, dict(artifact_plan.get("source_aliases") or {}), task, record, prompts,
                ),
                chunk_waiver=lambda task: chunk_ledger.waiver(
                    f"{name}:{task.task_id}", recovery.fingerprint(task.prompt),
                    source_binding=str(task.metadata.get("recovery_source_digest") or ""),
                ),
            ))
        chunk_stages = {"triage", "assessment"} if split_triage else {"chunk"}
        stage_records = [record for record in run.get("tasks") or [] if record.get("stage") in chunk_stages]
        chunk_records = [record for record in stage_records if record.get("stage") != "assessment"]
        accepted = [record for record in chunk_records if record.get("status") == "accepted"]
        failure_scope["coverage"]["accepted_chunks"] = sum(
            record.get("assessment_status") not in {"failed", "waived"} for record in accepted
        )
        if split_triage:
            # Both new and reused tasks carry the current input positions.
            rows = [(record.get("coverage") or {}).get("row_count") for record in accepted]
            if all(type(count) is int and count >= 0 for count in rows):
                failure_scope["coverage"]["triaged_rows"] = sum(rows)
        for record in stage_records:
            if record["stage"] == "assessment":
                if outcome := analysis_summary.review_outcome(record):
                    review_counts["assessment_review_counts"][outcome] += 1
            else:
                analysis_summary.count_chunk_outcome(review_counts["chunk_review"], record)
            if record.get("status") == "accepted":
                chunk_ledger.resolve(f"{name}:{record['task_id']}")
        chunk_ledger.supersede(name, {f"{name}:{record['task_id']}" for record in stage_records})
        save_diagnostics(run, name)
        state["artifacts"][name]["diagnostics"] = [
            recovery.task_diagnostics(record) for record in run.get("tasks") or []
        ]
        capture_debug_records(
            run,
            artifact_key=host_analysis_state.canonical_hash(name)[:16],
            artifact=str(item.get("artifact") or item.get("artifact_name") or "unknown"),
            row_count=int(artifact_plan.get("total_rows") or 0),
        )
        if not artifact_analysis_run_is_cacheable(run):
            raise RuntimeError(
                f"Artifact analysis did not produce a reusable result for {name}: "
                f"{run.get('status') or 'failed'}"
            )
        results = list(run.get("artifact_results") or [])
        if len(results) != 1:
            raise RuntimeError(
                f"Artifact analysis for {name} returned {len(results)} results; expected one."
            )
        full_result = apply_time_filter_result(dict(results[0]), artifact_plan)
        full_result["collection_coverage"] = {
            "status": "complete" if str(item.get("flow_state") or "").upper() in {"FINISHED", "COMPLETED"} else "partial",
            "flow_state": str(item.get("flow_state") or "UNKNOWN"),
            "exposed_rows": int(item.get("total_rows") or 0),
        }
        linux_autoruns.annotate_result(full_result, artifact_plan)
        full_result["result_role"] = "provisional_candidates"
        report_path = analysis_summary.artifact_report_file(
            paths["artifact_reports_dir"], name
        )
        atomic_io.write_text_atomic(
            report_path,
            analysis_summary.render_artifact_report(full_result),
        )
        compact_result = analysis_summary.discard_full_rows(full_result)
        retry_count = sum(
            max(0, int(task.get("attempts") or 0) - 1)
            for task in run.get("tasks") or []
        )
        return (
            host_analysis_state.plan_summary(artifact_plan),
            compact_result,
            str(full_result.get("status") or run.get("status") or "complete"),
            report_path,
            retry_count,
        )

    async def execute_and_record(
        name: str,
        item: dict[str, Any],
        payload_snapshot: dict[str, Any],
        source_aliases: dict[str, dict[str, Any]],
    ) -> None:
        failure_scope: dict[str, Any] = {}
        try:
            with (collection_analysis.NativeRowBuffer() if split_triage else nullcontext()) as native_rows:
                artifact_plan, artifact_result, artifact_status, report_path, retry_count = await review_artifact(
                    name, item, payload_snapshot, source_aliases, native_rows, failure_scope,
                )
        except Exception as exc:
            failed_chunks = [
                recovery.failed_chunk_summary(key, entry)
                for key, entry in chunk_ledger.entries("failed").items()
                if entry.get("artifact") == name
            ]
            failure_diagnostic = {
                "task_id": name, "stage": "artifact", "status": "failed", "attempts": 0,
                "category": "artifact_execution_failed", "exception_type": type(exc).__name__,
                "message": (
                    "One or more chunks failed after every attempt. Review failed-chunks.json, then use --retry-failed or --waive-failed-chunk; no negative finding is inferred."
                    if failed_chunks
                    else "Artifact acquisition, planning or execution failed. Check flow status and analysis-diagnostics.json; no negative finding is inferred."
                ),
            }
            # Preserve detailed validator diagnostics when execution finished before publication failed.
            state["artifacts"][name].setdefault("diagnostics", [failure_diagnostic])
            diagnostics.setdefault(f"{name}:artifact", failure_diagnostic)
            save_diagnostics({}, name)
            failure_reason = (
                "The server-side time filter returned out-of-window rows; the "
                "component was rejected and the filter must be corrected."
                if "server-side time filter returned out-of-window rows"
                in str(exc)
                else ""
            )
            failure_result = artifact_failure_result(
                artifact=name,
                question=question,
                item=item,
                request_id=str(payload_snapshot.get("request_id") or ""),
                error_class=type(exc).__name__,
                failure_reason=failure_reason,
                failed_chunks=failed_chunks,
            )
            failure_result["coverage"].update(failure_scope.get("coverage") or {})
            failure_time_filter = copy.deepcopy(request_time_filter)
            observed_filter = failure_scope.get("time_filter") or {}
            if name in (observed_filter.get("artifact_validation") or {}):
                failure_time_filter = observed_filter
            elif name in set(request_time_filter.get("filtered_artifacts") or []):
                failure_time_filter["coverage"] = "failed"
                failure_time_filter["artifact_validation"] = {
                    name: {
                        "application": "server_source_where",
                        "validation": "failed",
                    }
                }
            elif name in set(
                request_time_filter.get("unsupported_artifacts") or []
            ):
                failure_time_filter["coverage"] = "unsupported"
                failure_time_filter["artifact_validation"] = {
                    name: {
                        "application": "not_applied",
                        "validation": "not_required",
                    }
                }
            failure_result = apply_time_filter_result(
                failure_result,
                {"time_filter": failure_time_filter},
            )
            report_path = analysis_summary.artifact_report_file(
                paths["artifact_reports_dir"], name
            )
            atomic_io.write_text_atomic(
                report_path,
                analysis_summary.render_artifact_report(failure_result),
            )
            with state_lock:
                host_analysis_state.mark_artifact_failed(
                    state,
                    name,
                    error_class=type(exc).__name__,
                    result=failure_result,
                    report_file=report_path,
                )
            publish_groups(artifact_committed=True)
            publish_host_artifact_reports(paths=paths, entries=[state["artifacts"][name]])
            update_progress(
                {
                    "phase": "artifact_complete",
                    "status": "failed",
                    "artifact": name,
                    "error_class": type(exc).__name__,
                }
            )
            schedule_group_reviews()
            return
        with state_lock:
            host_analysis_state.mark_artifact_complete(
                state,
                name,
                status=artifact_status,
                result=artifact_result,
                plan_summary=artifact_plan,
                report_file=report_path,
            )
            state["artifacts"][name]["retry_count"] = retry_count
            artifact_plans[name] = artifact_plan
            artifact_results[name] = artifact_result
        publish_groups(artifact_committed=True)
        update_progress({
            "phase": "artifact_complete", "status": "accepted", "artifact": name,
            "accepted_artifacts": dict(artifact_results),
        })
        publish_host_artifact_reports(paths=paths, entries=[state["artifacts"][name]])
        schedule_group_reviews()

    captured_cached_sources = set()

    def schedule_ready(payload_snapshot: dict[str, Any], *, admit: bool = True) -> None:
        nonlocal reset_pending, request_source_aliases, observed_payload
        if collection_analysis.linux_disk_scope(payload_snapshot) != initial_disk:
            raise RuntimeError("Mapped Linux evidence changed while monitoring the request. Reconcile before review.")
        if expected_flow_set := getattr(args, "expected_flow_set", None):
            collection.validate_flow_set(payload_snapshot, expected_flow_set)
        payload_snapshot, request_source_aliases = _reserve_observed_sources(
            api, paths, payload_snapshot, initial=initial_payload, existing=request_source_aliases,
            artifact_entries=state["artifacts"].values(),
        )
        observed_payload = payload_snapshot
        with state_lock:
            requested_resets = (
                list(getattr(args, "reset_artifact", []) or [])
                if reset_pending
                else []
            )
            reset_all = (
                bool(getattr(args, "reset_analysis", False))
                if reset_pending
                else False
            )
            runnable = host_analysis_state.reconcile(
                state,
                payload=payload_snapshot,
                analysis_identity=cache_identity,
                reset_artifacts=requested_resets,
                reset_all=reset_all,
                report_root=paths["artifact_reports_dir"],
                retry_failed=reset_pending and bool(getattr(args, "retry_failed", False)),
                retry_diagnostics=retry_diagnostics,
            )
            if reset_pending and (requested_resets or reset_all):
                paths["request_checkpoint"].unlink(missing_ok=True)
                reset_names = (
                    set(state["artifacts"])
                    if reset_all
                    else {str(value).strip() for value in requested_resets}
                )
                artifact_root = paths["artifact_reports_dir"].resolve()
                for reset_name in reset_names:
                    recovery.FlowChunkRecovery.reset(
                        paths["chunk_recovery"] / f"{analysis_summary.safe_artifact_name(reset_name)}.json",
                    )
                    report_path = analysis_summary.artifact_report_file(
                        artifact_root, reset_name
                    ).resolve()
                    if report_path.parent == artifact_root:
                        report_path.unlink(missing_ok=True)
            if saved_reviews:
                invalidated_groups = group_specialist.invalidate_stale_reviews(
                    saved_reviews, state, retry_failed=reset_pending and bool(getattr(args, "retry_failed", False))
                )
            else:
                invalidated_groups = False
            reset_pending = False
            for active_name, active_future in scheduled.items():
                if (
                    not active_future.done()
                    and active_name in state["artifacts"]
                ):
                    state["artifacts"][active_name]["analysis_status"] = "running"
            previous_artifacts = set(artifact_results)
            refresh_cached_results()
        if observer := host_observer.get():
            observer({"phase": "host_inventory", "artifacts": payload_snapshot.get("artifact_flows") or [],
                      "failed": [name for name, entry in state["artifacts"].items()
                                 if entry.get("analysis_status") == "failed"]})
        if previous_artifacts != artifact_results.keys():
            update_progress({"phase": "analysis", "status": "running", "accepted_artifacts": dict(artifact_results)})
        if capture_route is not None:
            for name, entry in state["artifacts"].items():
                binding = (name, entry["source_fingerprint"])
                if (name in scheduled or binding in captured_cached_sources
                        or entry["analysis_status"] not in host_analysis_state.REUSABLE_ANALYSIS_STATUSES):
                    continue
                plan_summary = entry.get("plan_summary") or {}
                if plan_summary.get("chunk_count") != 0:
                    capture_flow_batch(
                        artifact=name, item=entry, chunk_id="cached-artifact", status="unavailable",
                        source={"unavailable_reason": "cached_artifact", "source_fingerprint": entry["source_fingerprint"],
                                "row_count": entry.get("total_rows"), "chunk_count": plan_summary.get("chunk_count")},
                    )
                captured_cached_sources.add(binding)
        publish_groups(revised=invalidated_groups)
        if not admit:
            return
        schedule_group_reviews()
        for item_value in runnable:
            item = dict(item_value)
            name = str(
                item.get("artifact") or item.get("artifact_name") or ""
            ).strip()
            if not name:
                continue
            with state_lock:
                if name in scheduled:
                    continue
                host_analysis_state.mark_artifact_started(state, name)
                scheduled[name] = asyncio.create_task(
                    execute_and_record(
                        name,
                        item,
                        dict(payload_snapshot),
                        request_source_aliases,
                    ),
                    name=f"artifact:{name}",
                )

    request_source_aliases: dict[str, dict[str, Any]] | None = None
    latest = dict(initial_payload)
    if latest.get("submission_in_progress"):
        try:
            schedule_ready(latest)
            while latest.get("submission_in_progress"):
                latest = await asyncio.to_thread(args._submission_next)
                schedule_ready(latest)
            retry_command = resume_analysis_command(args, latest, retry_failed=True)
            update_progress({"phase": "collection_ready", "resume_command": retry_command})
        except BaseException:
            # A late queue failure cannot authorise polling a partial request
            # or publishing a final conclusion. Save already accepted work.
            group_admission_open = False
            args._submission_stop()
            active = [*scheduled.values(), *group_tasks.values()]
            for task in active:
                task.cancel()
            await analysis_queue.abort()
            await asyncio.gather(*active, return_exceptions=True)
            raise
    else:
        schedule_ready(latest)
    if not latest.get("all_artifacts_expected_complete"):
        loop = asyncio.get_running_loop()
        poll_updates: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1)

        def on_poll(payload_snapshot: dict[str, Any]) -> None:
            update = asyncio.run_coroutine_threadsafe(
                poll_updates.put(dict(payload_snapshot)),
                loop,
            )
            update.result()

        def publish_poll_progress(payload_snapshot: dict[str, Any]) -> None:
            update_progress(_poll_progress_event(payload_snapshot))

        publish_poll_progress(latest)
        poll_task = asyncio.create_task(
            asyncio.to_thread(
                collection.poll_collection,
                api,
                args.investigation_id,
                hostname,
                args.poll_interval_seconds,
                args.poll_timeout_seconds,
                request_id=str(latest.get("request_id") or ""),
                client=selected_client,
                initial_payload=latest,
                deadline=getattr(args, "_poll_deadline", None),
                progress_callback=on_poll,
                emit_progress=False,
                expected_flow_set=getattr(args, "expected_flow_set", None),
            ),
            name="collection-poller",
        )
        while not poll_task.done():
            next_update = asyncio.create_task(poll_updates.get())
            done, _pending = await asyncio.wait(
                {poll_task, next_update},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if next_update in done:
                latest = next_update.result()
                publish_poll_progress(latest)
                schedule_ready(latest)
            else:
                next_update.cancel()
                await asyncio.gather(next_update, return_exceptions=True)
        latest = await poll_task
        while not poll_updates.empty():
            schedule_ready(poll_updates.get_nowait())
    schedule_ready(latest, admit=not latest.get("poll_timed_out"))
    if latest.get("poll_timed_out"):
        # The ordinary cutoff drains briefly. A one-observation analysis resume
        # can finish ready artifacts and their eligible group reviews without
        # opening another watcher for the remaining native flows.
        ready_deadline = getattr(args, "_ready_review_deadline", None)
        group_admission_open = ready_deadline is not None
        drain_until = ready_deadline if ready_deadline is not None else time.monotonic() + PARTIAL_DRAIN_SECONDS
        admitted = set(scheduled.values()) | set(group_tasks.values())
        pending = {task for task in admitted if not task.done()}
        while pending:
            remaining = drain_until - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.wait(pending, timeout=remaining)
            admitted.update(group_tasks.values())
            pending = {task for task in admitted if not task.done()}
        group_admission_open = False
        if pending:
            for task in pending:
                task.cancel()
            if getattr(args, "_owns_api", False):
                # Closing the invocation-owned channel unblocks synchronous
                # result reads running in worker threads. Native flows continue.
                api.close()
            await analysis_queue.abort()
        outcomes = await asyncio.gather(*admitted, return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome, Exception):
                raise outcome
        with state_lock:
            for entry in state["artifacts"].values():
                if entry.get("analysis_status") == "running":
                    entry["analysis_status"] = "pending"
            state["status"] = "partial"
            state["synthesis"] = {"status": "pending"}
            publish_groups(revised=True)
            result = partial_analysis.resume_details(latest, state)
            result.update(
                resume_command=resume_analysis_command(args, latest, check_once=True),
                check_command=collection.host_monitor_check_command(args, latest),
                partial_checkpoint_file=str(working_file),
            )
            state["monitor_handoff"] = dict(result)
            host_analysis_state.persist(paths["host_state"], state)
            partial_analysis.persist_work(working_file, state)
            result["provisional_findings"] = [
                {"artifact": name, "flow_id": entry["flow_id"], **finding}
                for name, entry in sorted(state["artifacts"].items())
                if entry.get("analysis_status") == "complete"
                for finding in analysis_summary.compact_result(entry.get("accepted_result") or entry["result"])["findings"]
            ]
            for key in ("group_progress", "group_reviews"):
                if key in state:
                    result[key] = copy.deepcopy(state[key])
        report_plan = {
            "hostname": hostname, "client_id": state["client_id"], "request_id": state["request_id"],
            "collection_type": latest.get("target_collection_type", ""),
            "artifact_tasks": [{"artifact": name} for name in state["artifacts"]],
            "total_rows": sum(int(item.get("total_rows") or 0) for item in latest.get("artifact_flows") or []),
        }
        if initial_disk:
            report_plan["linux_disk_scope"] = result["linux_disk_scope"] = initial_disk
            if initial_disk.get("timeline"):
                report_plan["artifacts"] = [
                    item for child in artifact_plans.values() for item in child.get("artifacts", [])
                ]
                result["linux_disk_timeline"] = linux_timeline.summarize(report_plan)
        flag_receipt = host_analysis_state.flagged_item_receipt(state)
        if flag_receipt:
            result.update(flag_receipt, evidence_persisted=bool(flag_receipt["flagged_item_count"]))
        return report_plan, result, state
    artifact_outcomes = await asyncio.gather(
        *scheduled.values(),
        return_exceptions=True,
    )
    for outcome in artifact_outcomes:
        if isinstance(outcome, BaseException):
            raise outcome
    # Finishing an early review can enqueue its settled revision.
    while group_tasks:
        await asyncio.gather(*tuple(group_tasks.values()))
    with state_lock:
        refresh_cached_results()
    ordered_keys = sorted(artifact_plans)
    analysis_failures = analysis_failures_from_state(state)
    if ordered_keys:
        combined_plan = combine_incremental_plans(
            [artifact_plans[key] for key in ordered_keys],
            latest,
        )
        combined_plan["collection_failures"] = [
            *list(combined_plan.get("collection_failures") or []),
            *analysis_failures,
        ]
    else:
        combined_plan = failure_only_incremental_plan(latest, analysis_failures)
    _record_linux_gaps(combined_plan, latest)
    artifact_time_validation: dict[str, dict[str, Any]] = {}
    if requested_time_scope.bounded:
        artifact_time_validation = {
            str(artifact): copy.deepcopy(
                dict(dict(artifact_plans[artifact]).get("time_filter") or {}).get(
                    "artifact_validation", {}
                ).get(artifact, {})
            )
            for artifact in ordered_keys
        }
        for artifact in request_time_filter.get("filtered_artifacts") or []:
            if artifact in artifact_time_validation:
                continue
            entry = dict(dict(state.get("artifacts") or {}).get(artifact) or {})
            validation = ((entry.get("time_filter") or {}).get("artifact_validation") or {}).get(artifact, {})
            if entry.get("analysis_status") == "failed" and validation.get("validation") in {"passed", "partial"}:
                artifact_time_validation[artifact] = copy.deepcopy(validation)
                continue
            artifact_time_validation[str(artifact)] = {
                "application": "server_source_where",
                "validation": (
                    "failed"
                    if str(entry.get("analysis_status") or "")
                    in {"failed", "source_failed"}
                    else "not_completed"
                ),
            }
    combined_time_filter = {
        **copy.deepcopy(request_time_filter),
        "artifact_validation": artifact_time_validation,
    }
    validation_states = {
        str(item.get("validation") or "")
        for item in artifact_time_validation.values()
    }
    if "partial" in validation_states:
        combined_time_filter["coverage"] = "partial"
    elif "failed" in validation_states:
        combined_time_filter["coverage"] = (
            "partial" if "passed" in validation_states else "failed"
        )
    combined_plan["time_filter"] = combined_time_filter
    state["time_filter"] = copy.deepcopy(combined_time_filter)
    combined_plan["synthesis_mode"] = getattr(args, "synthesis", "full")
    if history:
        combined_plan["group_review_context"] = group_specialist.final_group_context(history)
    ordered_results = [copy.deepcopy(artifact_results[key]) for key in ordered_keys]
    if ordered_results and limits.by_route:
        combined_plan = collection_analysis_runtime.plan_for_stage(
            collection_analysis_runtime.with_route_limits(combined_plan, limits), "host-synthesis",
        )
    final_limits = (
        collection_analysis_runtime.limits_from_plan(combined_plan)
        if ordered_results
        else None
    )

    async def bounded_final_execute(task: Any) -> Any:
        if final_limits is None:
            raise RuntimeError("host synthesis executor is unavailable without results")
        return await shared_execute(
            task,
            limits=final_limits,
            progress_callback=lambda event: update_progress(
                analysis_cli_output.agent_event_progress(event)
            ),
        )

    async def schedule_final_worker(task: Any, worker: Any) -> Any:
        return await analysis_queue.enqueue(
            "host-synthesis",
            task,
            execute=worker,
            route=request_analysis_route(task),
            weight=max(1, len(str(task.prompt)) // 4),
        )

    with state_lock:
        state["synthesis"] = {
            "status": "running",
            "input_fingerprint": host_analysis_state.canonical_hash(
                [state["artifacts"][key]["source_fingerprint"] for key in ordered_keys]
            ),
            "started_at": collection.now_utc(),
        }
        persist_state()
    if split_triage:
        combined_plan["analysis_contract"] = triage_mode.P2
        combined_plan["scope_type"] = "host"
        combined_plan["assessment_inputs"] = state["assessment_inputs"] = {
            "identity": cache_identity,
            "sources": [state["artifacts"][key]["source_fingerprint"] for key in ordered_keys],
            "collection_failures": combined_plan.get("collection_failures", []),
            "group_review_context": combined_plan.get("group_review_context", []),
        }
    summary_key = synthesis_policy.cache_key(
        results=ordered_results, question=question, plan=combined_plan,
        execution=stage_execution_identity(spec, "host-synthesis", synthesis_policy.VERSION),
    )
    saved_cache = {}
    final_failures = []
    if paths["request_checkpoint"].is_file():
        try:
            saved = json.loads(paths["request_checkpoint"].read_text())
            if host_analysis_state.request_checkpoint_valid(saved) and saved.get("analysis_identity") == cache_identity:
                saved_cache = saved.get("synthesis_cache") or {}
                if getattr(args, "retry_failed", False):
                    final_failures = recovery.final_failures(saved)
        except (ValueError, OSError):
            pass
    cached = (synthesis_policy.cached_result(saved_cache, summary_key)
              if combined_plan["synthesis_mode"] == "full" else None)
    if cached is not None:
        host_run = {"status": cached["status"], "host_result": cached, "tasks": [], "reused": True}
        operation_log.emit("synthesis_cache_hit", stage="host_synthesis", status="complete")
    else:
        host_run = await _await_if_needed(
            collection_analysis_runtime.execute_host_synthesis_from_artifact_results_async(
                plan=combined_plan,
                artifact_results=ordered_results,
                question=question,
                execute=bounded_final_execute if ordered_results else None,
                progress_callback=update_progress,
                schedule=schedule_final_worker if ordered_results else None,
                **({"prior_failures": final_failures} if final_failures else {}),
            )
        )
    if combined_plan["synthesis_mode"] == "full":
        state["synthesis_cache"] = synthesis_policy.cache_record(
            host_run["host_result"], summary_key,
            source_identity=(synthesis_policy.source_fingerprint(
                ordered_results, question=question, scope="host", plan=combined_plan,
            ) if split_triage else ""),
        )
    elif saved_cache:
        state["synthesis_cache"] = saved_cache
    capture_debug_records(
        host_run,
        artifact_key="host-synthesis",
        artifact="host-analysis",
        row_count=int(combined_plan.get("total_rows") or 0),
    )
    analysis_queue.mark_sources_exhausted()
    host_result = dict(host_run["host_result"])
    host_result.update(review_counts)
    host_result["synthesis_metrics"] = {
        "mode": combined_plan["synthesis_mode"],
        "cache_hit": bool(host_run.get("reused")),
        "task_attempts": sum(int(task.get("attempts") or 0) for task in host_run.get("tasks") or []),
        "input_artifacts": len(ordered_results),
    }
    save_diagnostics(host_run, "host-analysis")
    host_result["troubleshooting"] = {
        "diagnostics_file": str(paths["diagnostics"]),
        "failed_stages": [item for item in diagnostics.values() if item["status"] == "failed"][:200],
        **(
            {
                "failed_chunks_file": str(paths["failed_chunks"]),
                "failed_chunks": [
                    recovery.failed_chunk_summary(key, entry)
                    for key, entry in chunk_ledger.entries("failed", "waived").items()
                ][:50],
                "repaired_chunks": [
                    recovery.failed_chunk_summary(key, entry)
                    for key, entry in chunk_ledger.entries("resolved").items()
                    if key in repaired_keys
                ][:50],
            }
            if chunk_ledger.entries("failed", "waived") or repaired_keys
            else {}
        ),
        "resume_command": retry_command,
        "resume": {
            "command": "vraptor analyze" if getattr(args, "existing_only", False) else "vraptor collect analyze", "request_id": str(initial_payload.get("request_id") or ""),
            "client_id": str(initial_payload.get("client_id") or ""),
            "retry_failed": True, "question": question,
            "instruction": "Use the same case, request, question and analysis settings with --retry-failed.",
        },
    }
    host_result.setdefault("status", str(host_run["status"]))
    host_result = apply_time_filter_result(host_result, combined_plan)
    host_result["limitations"] = analysis_summary.unique_limitations(host_result.get("limitations") or [])
    host_status = str(host_result.get("status") or host_run["status"])
    final_run = {
        "schema_version": collection_analysis_runtime.RUN_SCHEMA_VERSION,
        "status": host_status,
        "question": question,
        "plan_fingerprint": str(combined_plan["plan_fingerprint"]),
        "source_fingerprint": str(combined_plan["source_fingerprint"]),
        "analyst_agent": analyst_execution_metadata(spec),
        "artifact_results": ordered_results,
        "host_result": host_result,
        "tasks": list(host_run.get("tasks") or []),
        **host_analysis_state.flagged_item_receipt(state),
        "evidence_persisted": any(entry.get("flagged_item_ids") for entry in state["artifacts"].values()),
        "incremental_analysis": True,
    }
    if group_review_enabled:
        final_run["group_observation"] = observed_payload
    with state_lock:
        state.pop("monitor_handoff", None)
        state["status"] = str(final_run["status"])
        state["completed_at"] = collection.now_utc()
        state["scheduler"] = asdict(analysis_queue.status)
        write_debug(status=str(final_run["status"]), completed_at=state["completed_at"])
        if debug_enabled:
            final_run["validation_debug"] = debug_reference()
        state["synthesis"].update(
            {
                "status": str(final_run["status"]),
                "completed_at": state["completed_at"],
                "result": analysis_summary.compact_result(
                    dict(final_run["host_result"])
                ),
            }
        )
        persist_state()
    return combined_plan, final_run, state


def cleanup_transient_runtime(paths: dict[str, Path]) -> None:
    """Remove only the request-owned transient API worker directory."""
    request_root = paths["request_dir"].resolve()
    runtime_root = paths["runtime_dir"].resolve()
    if runtime_root.parent != request_root or runtime_root.name != ".api-runtime":
        raise RuntimeError(f"refusing to remove unexpected runtime path: {runtime_root}")
    if runtime_root.exists():
        shutil.rmtree(runtime_root)


async def run_analysis_async(
    api: Any,
    args: argparse.Namespace,
    *,
    policy: artifact_policy.ArtifactPolicySnapshot,
    limits: analysis_limits.AnalysisLimits,
) -> dict[str, Any]:
    if not getattr(args, "_group_resume_checked", False):
        _restore_group_resume(args, api)
    with triage_mode.resume(getattr(args, "_saved_analysis_contract", None)), ExitStack() as analysis_owner:
        return await _run_analysis(api, args, policy=policy, limits=limits, analysis_owner=analysis_owner)


async def _run_analysis(
    api: Any, args: argparse.Namespace, *, policy: artifact_policy.ArtifactPolicySnapshot,
    limits: analysis_limits.AnalysisLimits, analysis_owner: ExitStack,
) -> dict[str, Any]:
    progress_reporter = getattr(args, "_progress_reporter", None)
    skip_ai = bool(getattr(args, "skip_ai", False))
    prepare_only = args.plan_only or skip_ai
    question = str(args.question or "").strip()
    if not question:
        raise RuntimeError("--question cannot be empty")
    reset_requested = bool(
        getattr(args, "reset_analysis", False)
        or list(getattr(args, "reset_artifact", []) or [])
    )
    waivers = list(getattr(args, "waive_failed_chunk", []) or [])
    if waivers and not str(getattr(args, "waive_reason", "") or "").strip():
        raise RuntimeError("--waive-failed-chunk requires --waive-reason")
    if waivers or getattr(args, "retry_waived", False):
        args.retry_failed = True
    retry_failed = bool(getattr(args, "retry_failed", False))
    if retry_failed and (reset_requested or prepare_only or bool(getattr(args, "force_run", False))):
        raise RuntimeError("--retry-failed cannot be combined with reset, --force-run, --plan-only or --skip-ai")
    if retry_failed and not getattr(args, "request_id", None):
        raise RuntimeError("--retry-failed requires --request-id")
    if skip_ai and reset_requested:
        raise RuntimeError("--skip-ai cannot be combined with analysis reset options")
    if reset_requested and not getattr(args, "request_id", None):
        raise RuntimeError(
            "--reset-artifact and --reset-analysis require --request-id so reset "
            "cannot queue or select a different collection."
        )
    if reset_requested and bool(getattr(args, "force_run", False)):
        raise RuntimeError("analysis reset cannot be combined with --force-run")
    if bool(getattr(args, "rebuild_host_summary", False)) and (
        reset_requested or retry_failed or bool(getattr(args, "force_run", False)) or prepare_only
    ):
        raise RuntimeError(
            "--rebuild-host-summary cannot be combined with reset, --force-run, "
            "or --plan-only/--skip-ai"
        )
    selected_client: Any = None
    rebuild_only = bool(getattr(args, "rebuild_host_summary", False))
    if getattr(args, "review_ready", False):
        if not args.request_id or prepare_only or rebuild_only:
            raise RuntimeError("--review-ready requires an exact --request-id in analysis mode.")
        if "poll_timeout_seconds" in getattr(args, "_explicit_resume_fields", ()) and args.poll_timeout_seconds != 0:
            raise RuntimeError("--review-ready uses one observation and requires --poll-timeout-seconds 0 when specified.")
        args.poll_timeout_seconds = 0
        args._ready_review_deadline = time.monotonic() + collection.HOST_MONITOR_TIMEOUT_SECONDS
    if model_options.supplied(args):
        selected = getattr(args, "_cli_model_execution", None)
        if selected is None:
            selected = model_options.resolve(
                args, resolver=resolve_agent_execution,
                allow_missing_credentials=prepare_only or rebuild_only,
            )
        spec, limits = selected
        if prepare_only or rebuild_only:
            limits = limits.with_routes(spec)
            spec = None
    else:
        spec = None if prepare_only or rebuild_only else resolve_agent_execution()
        if prepare_only:
            limits = analysis_limits.resolve_planning_limits(legacy=limits)
    if spec is not None:
        limits = limits.with_routes(spec) if spec.route_set else limits.for_execution(spec)
        if spec.route_set is None:
            execution_policy = [analyst_execution_identity(spec), limits.identity()]
        else:
            # Resume receipts pin the effective model configuration of the host.
            execution_policy = {
                name: [analyst_execution_identity(spec.route_set.routes[name]), limits.for_route(name).identity()]
                for name in ("high-volume", "reasoning", "synthesis")
            }
        args._group_execution_fingerprint = host_analysis_state.canonical_hash(execution_policy)
        expected = getattr(args, "_expected_group_execution", "")
        if expected and expected != args._group_execution_fingerprint:
            raise RuntimeError("The saved host review model configuration changed. Restore the original profile or select an explicit model override.")
    if progress_reporter is not None:
        progress_reporter.emit(phase="ensuring_flows", status="running", force=True)
    if prepare_only or rebuild_only:
        def report_resolve_poll(payload_snapshot: dict[str, Any]) -> None:
            if progress_reporter is not None:
                progress_reporter.update(_poll_progress_event(payload_snapshot))

        hostname, payload, action = resolve_collection(
            api,
            args,
            policy=policy,
            progress_callback=report_resolve_poll,
            emit_progress=progress_reporter is None,
            analysis_owner=analysis_owner,
        )
        preparation_aliases = None
        if prepare_only and getattr(args, "group_review", None) in {"progress", "specialist"}:
            paths = analysis_paths(case_root=collection.CASE_ROOT, investigation_id=args.investigation_id,
                                   hostname=hostname, request_id=payload["request_id"])
            accepted_entries = []
            if not (paths["request_dir"] / "source-aliases.json").exists() and paths["request_checkpoint"].is_file():
                saved = json.loads(paths["request_checkpoint"].read_text(encoding="utf-8"))
                if not host_analysis_state.request_checkpoint_valid(saved) or any(
                    saved.get(key) != payload.get(key) for key in ("request_id", "client_id")
                ) or saved.get("hostname") != hostname:
                    raise ValueError("Existing request checkpoint cannot supply aliases for this preparation.")
                accepted_entries = saved.get("artifact_summaries") or []
            payload, preparation_aliases = _reserve_observed_sources(
                api, paths, payload, initial=payload, artifact_entries=accepted_entries,
            )
        if prepare_only and payload.get("poll_timed_out"):

            paths = analysis_paths(case_root=collection.CASE_ROOT, investigation_id=args.investigation_id,
                                   hostname=hostname, request_id=payload["request_id"])
            resume = resume_analysis_command(args, payload, check_once=True)
            result = partial_analysis.resume_details(payload, {})
            result.update(
                schema_version=1, hostname=hostname, client_id=payload["client_id"], request_id=payload["request_id"],
                collection_action=action, check_command=collection.host_monitor_check_command(args, payload),
                resume_command=resume, ai_review_status="skipped",
                preparation_status="waiting_for_collections", evidence_persisted=False,
                unfinished_artifacts=list(payload.get("requested_artifacts") or []),
            )
            checkpoint = paths["request_dir"] / "preparation-progress.json"
            result["partial_checkpoint_file"] = str(checkpoint)
            result["chat_summary"] = partial_analysis.render_handoff(result)
            if getattr(args, "group_review", None) in {"progress", "specialist"}:
                projection = group_review.group_progress(payload, {})
                result["group_progress"] = projection
                result["group_report_file"] = str(paths["group_preparation"])
                publish_report(paths["group_preparation"], result["chat_summary"] + "\n\n" + group_review.render_group_progress(projection))
            _save_host_resume_settings(args, api, hostname, payload)
            atomic_io.write_json_atomic(checkpoint, result, sort_keys=True)
            return result
        if prepare_only:
            plan, _chunk_csv = build_workload(
                api,
                args,
                payload,
                limits=limits,
                policy=policy,
                source_aliases=preparation_aliases,
            )
            if triage_mode.enabled():
                plan["analysis_contract"] = triage_mode.P2
            # Explicit prompt inspection is also useful without model execution.
            limit = analysis_cli_arguments.prompt_capture_limit(args)
            chunks = plan.get("chunks", [])
            if limit is not None:
                chunks = chunks[:limit]
            for chunk in chunks:
                collection_analysis_runtime.render_chunk_prompt(
                    plan=plan, chunk=chunk, question=question,
                    csv_evidence=_chunk_csv[int(chunk["chunk_index"])],
                )
        else:
            plan = {}
    else:
        hostname, payload, action, selected_client = start_collection(
            api,
            args,
            policy=policy,
            analysis_owner=analysis_owner,
        )
        plan = {
            "hostname": hostname,
            "client_id": str(payload.get("client_id") or ""),
            "request_id": str(payload.get("request_id") or ""),
            "collection_type": str(payload.get("target_collection_type") or ""),
            "total_rows": sum(
                int(item.get("total_rows") or 0)
                for item in payload.get("artifact_flows") or []
            ),
            "artifact_tasks": [
                {
                    "task_id": "pending-" + artifact_analysis_key(dict(item)),
                    "artifact": str(
                        item.get("artifact") or item.get("artifact_name") or ""
                    ),
                }
                for item in payload.get("artifact_flows") or []
            ],
            "supersedes_request_id": str(
                payload.get("supersedes_request_id") or ""
            ),
            "unavailable_artifacts": list(
                payload.get("unavailable_artifacts") or []
            ),
        }
        if disk := collection_analysis.linux_disk_scope(payload):
            plan["linux_disk_scope"] = disk
        if payload.get("submission_in_progress"):
            known = {item["artifact"] for item in plan["artifact_tasks"]}
            plan["artifact_tasks"].extend(
                {"artifact": name} for name in payload["requested_artifacts"] if name not in known
            )
    paths = analysis_paths(
        case_root=collection.CASE_ROOT,
        investigation_id=args.investigation_id,
        hostname=hostname,
        request_id=str(payload["request_id"]),
    )
    if progress_reporter is not None:
        progress_reporter.emit(
            phase="ensuring_flows" if payload.get("submission_in_progress") else "collection_ready",
            status="running",
            force=True,
            hostname=hostname,
            client_id=str(payload.get("client_id") or ""),
            request_id=str(payload.get("request_id") or ""),
        )
    if rebuild_only:
        publish_host_artifact_reports(paths=paths)
        report = render_cumulative_host_memory(paths=paths)
        publish_report(paths["host_report"], report)
        return {
            "schema_version": 1,
            "status": "rebuilt",
            "collection_action": action,
            "hostname": hostname,
            "client_id": str(payload.get("client_id") or ""),
            "request_id": str(payload["request_id"]),
            "host_report_file": str(paths["host_report"]),
            "evidence_persisted": False,
        }
    # An explicit legacy invocation must also survive a later bare continuation.
    _save_host_resume_settings(args, api, hostname, payload, contract_only=True)
    if prepare_only:
        plan.update(ai_review_status="skipped", review_complete=False)
        _record_linux_gaps(plan, payload)
        if timeline := linux_timeline.summarize(plan):
            plan["linux_disk_timeline"] = timeline
        if getattr(args, "group_review", None) in {"progress", "specialist"}:
            plan["group_progress"] = group_review.group_progress(
                payload, plan, prepared=skip_ai, plan_only=args.plan_only,
            )
            publish_report(paths["group_preparation"], group_review.render_group_progress(plan["group_progress"]))
        atomic_io.write_json_atomic(paths["plan_only"], plan, sort_keys=True)
        (paths["request_dir"] / "preparation-progress.json").unlink(missing_ok=True)
        return {
            "schema_version": 1,
            "status": "planned",
            "ai_review_status": "skipped",
            "review_complete": False,
            "collection_action": action,
            "hostname": hostname,
            "client_id": str(payload.get("client_id") or ""),
            "request_id": str(payload["request_id"]),
            "analysis_mode": plan["analysis_mode"],
            "artifact_task_count": plan["artifact_task_count"],
            "chunk_count": plan["chunk_count"],
            "analysis_plan_file": str(paths["plan_only"]),
            **({"group_progress": plan["group_progress"], "group_report_file": str(paths["group_preparation"])}
               if "group_progress" in plan else {}),
            "chat_summary": analysis_summary.render_chat_summary(
                {"ai_review_status": "skipped", "answer": "Evidence preparation only; no AI assessment was requested."},
                title=f"Host {hostname} preparation summary",
                status="planned",
                flow_metadata=payload.get("artifact_flows") or [],
                collection_complete=bool(payload.get("artifact_flows") and payload.get("all_artifacts_expected_complete")),
            ),
            "evidence_persisted": False,
        }
    assert spec is not None
    diagnostics_session: agent_diagnostics.DebugSession | None = None
    if bool(getattr(args, "debug", False)):
        diagnostics_session = agent_diagnostics.DebugSession(
            paths["validation_debug"],
            scope_type="host",
            scope_id=str(payload.get("client_id") or hostname),
            lane=str(payload.get("target_collection_type") or "host_analysis"),
            request_id=str(payload.get("request_id") or ""),
        )
        diagnostics_session.__enter__()
    progress: dict[str, Any] = {
        "phase": "analysis",
        "status": "running",
        "tasks": {},
        "artifacts": {},
        "resume_command": ("" if payload.get("submission_in_progress")
                           else resume_analysis_command(args, payload, retry_failed=True)),
    }
    progress_lock = threading.Lock()
    previous_requests = _prior_request_index(
        paths, hostname=hostname, client_id=str(payload.get("client_id") or ""), request_id=str(payload["request_id"]),
    )

    def publish(text: str) -> None:
        if section := progress.get("group_report_text"):
            text = text.rstrip() + "\n\n" + section + "\n"
        publish_report(paths["host_report"], text.rstrip() + previous_requests + "\n")

    def update_progress(event: dict[str, Any]) -> None:
        if (observer := host_observer.get()) and event.get("phase") in {"analysis", "artifact_complete", "scheduler"}:
            observer(event)
        with progress_lock:
            if "resume_command" in event:
                progress["resume_command"] = event["resume_command"]
            if "group_progress" in event:
                progress["group_progress"] = event["group_progress"]
                progress["group_reviews"] = event.get("group_reviews", {})
                progress["group_report_text"] = render_group_report(progress)
            progress["phase"] = str(event.get("phase") or progress["phase"])
            event_status = str(event.get("status") or "")
            progress["status"] = (
                event_status
                if progress["phase"] == "complete" and event_status
                else "running"
            )
            task_id = str(event.get("task_id") or "")
            if task_id:
                progress["tasks"][task_id] = dict(event)
            if "accepted_artifacts" in event:
                progress["artifacts"] = event["accepted_artifacts"]
            publish(
                collection_analysis_runtime.render_running_host_report(
                    plan=plan,
                    question=question,
                    progress=progress,
                )
            )
        if progress_reporter is not None:
            progress_reporter.update(event)

    update_progress({"phase": "analysis", "status": "running"})
    try:
        plan, run, state = await execute_incremental_analysis_async(
            api=api,
            args=args,
            hostname=hostname,
            initial_payload=payload,
            selected_client=selected_client,
            question=question,
            spec=spec,
            limits=limits,
            policy=policy,
            paths=paths,
            update_progress=update_progress,
        )
    except Exception as exc:
        if bool(getattr(args, "debug", False)):
            debug_path = paths["validation_debug"]
            try:
                existing_debug = (
                    json.loads(debug_path.read_text(encoding="utf-8"))
                    if debug_path.is_file()
                    else {
                        "schema_version": 1,
                        "scope_type": "host",
                        "scope_id": str(payload.get("client_id") or hostname),
                        "request_id": str(payload.get("request_id") or ""),
                        "created_at": collection.now_utc(),
                        "retention": "bounded_value_free_validation_failures",
                    }
                )
                attempts = list(existing_debug.get("attempt_failures") or [])
                attempts.append(
                    flow_analysis_coordinator.validation_debug_attempt(
                        {
                            "chunk_id": "analysis-runtime",
                            "stage": "host-runtime",
                            "attempt": 1,
                            "status": "failed",
                            "failure_type": "executor_error",
                            "error": str(exc),
                            "error_class": type(exc).__name__,
                        },
                        {
                            "artifact": "host-analysis",
                            "row_count": int(plan.get("total_rows") or 0),
                            "input_tokens": 0,
                            "ordinal": 0,
                        },
                    )
                )
                flow_analysis_coordinator.write_validation_debug(
                    debug_path,
                    existing_debug,
                    attempts,
                    status="failed",
                    completed_at=collection.now_utc(),
                )
            except (OSError, ValueError, TypeError):
                pass
        update_progress(
            {
                "phase": "failed",
                "status": "failed",
                "task_id": "analysis-runtime",
                "error": str(exc),
            }
        )
        progress["status"] = "failed"
        publish(
            collection_analysis_runtime.render_running_host_report(
                plan=plan,
                question=question,
                progress=progress,
            )
        )
        try:
            failed_state = json.loads(paths["host_state"].read_text(encoding="utf-8"))
            if (
                isinstance(failed_state, dict)
                and int(failed_state.get("schema_version") or 0)
                == host_analysis_state.SCHEMA_VERSION
                and failed_state.get("hostname") == hostname
                and all(failed_state.get(key) == payload.get(key) for key in ("client_id", "request_id"))
            ):
                interrupted = payload.get("submission_in_progress") and not progress["resume_command"]
                failed_state["synthesis"] = {
                    "status": "failed",
                    "failed_at": collection.now_utc(),
                    "last_error": ("collection submission incomplete; reconcile before resuming"
                                   if interrupted else "host synthesis failed; rerun to retry"),
                    "error_class": type(exc).__name__,
                }
                failed_state["status"] = "failed"
                host_analysis_state.persist(paths["host_state"], failed_state)
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        if diagnostics_session is not None:
            diagnostics_session.__exit__(type(exc), exc, exc.__traceback__)
            diagnostics_session = None
        raise
    finally:
        try:
            cleanup_transient_runtime(paths)
        except Exception as cleanup_exc:
            if diagnostics_session is not None:
                diagnostics_session.__exit__(
                    type(cleanup_exc),
                    cleanup_exc,
                    cleanup_exc.__traceback__,
                )
                diagnostics_session = None
            raise
    if diagnostics_session is not None:
        diagnostics_session.finalize(str(run.get("status") or "complete"))
        diagnostics_session.__exit__(None, None, None)
        diagnostics_session = None
    flag_receipt = host_analysis_state.flagged_item_receipt(state)
    has_flagged_items = bool(flag_receipt.get("flagged_item_count"))
    if run.get("status") == "partial":
        _save_host_resume_settings(args, api, hostname, payload)
        continuation = partial_analysis.render_handoff(run)
        progress.update(phase="foreground_timeout", status="partial", handoff_summary=continuation)
        progress["artifacts"] = {
            name: entry.get("accepted_result") or entry["result"] for name, entry in state["artifacts"].items()
            if entry.get("analysis_status") == "complete" and isinstance(entry.get("result"), dict)
        }
        for key in ("group_progress", "group_reviews"):
            if key in run:
                progress[key] = run[key]
        # Preserve operator-visible provisional evidence while making the
        # foreground cutoff and exact continuation explicit.
        report = collection_analysis_runtime.render_running_host_report(
            plan=plan, question=question, progress=progress,
        )
        publish(report)
        return dict(run, schema_version=1, collection_action=action, hostname=hostname,
                    client_id=state["client_id"], request_id=state["request_id"],
                    host_report_file=str(paths["host_report"]), host_state_file=str(paths["host_state"]),
                    chat_summary=continuation, evidence_persisted=has_flagged_items, **flag_receipt)
    unavailable_artifacts = list(plan.get("unavailable_artifacts") or [])
    if unavailable_artifacts:
        superseded = str(plan.get("supersedes_request_id") or "<unknown>")
        limitation = (
            f"Request {superseded} was superseded after failed artifact "
            "preflight; unavailable artifacts were omitted: "
            + ", ".join(unavailable_artifacts)
            + ". Full baseline coverage is not claimed."
        )
        host_result = dict(run.get("host_result") or {})
        if str(host_result.get("status") or "") == "complete":
            host_result["status"] = "complete_with_failures"
        host_result["limitations"] = list(
            dict.fromkeys(
                [*list(host_result.get("limitations") or []), limitation]
            )
        )
        run["host_result"] = host_result
        run["status"] = str(host_result.get("status") or run.get("status") or "")
    reviewed = dict(run.get("host_result") or {})
    if reviewed.get("final_review") and reviewed.get("review_status") != "not_requested":
        for candidate_result in run.get("artifact_results") or []:
            name = candidate_result["artifact"]
            entry = state["artifacts"].get(name)
            if not entry or not entry.get("report_file"):
                continue
            publication = host_final_review.artifact_publication(candidate_result, reviewed)
            # Keep accepted candidate analysis for final-review-only resume.
            entry["accepted_result"] = copy.deepcopy(candidate_result)
            entry["accepted_result_role"] = "provisional_candidates"
            entry["result"] = analysis_summary.compact_result(publication)
            entry["result_role"] = "final_publication"
            report_text = analysis_summary.render_artifact_report(publication)
            report_hash = hashlib.sha256(report_text.encode("utf-8")).hexdigest()
            # Never overwrite a report referenced by an accepted checkpoint:
            # an interruption before state commit must not invalidate resume.
            report_path = paths["artifact_reports_dir"] / (
                f"{analysis_summary.safe_artifact_name(name)}--review-{report_hash[:16]}.md"
            )
            if not report_path.is_file() or sha256_file(report_path) != report_hash:
                atomic_io.write_text_atomic(report_path, report_text, newline="")
            entry["report_file"] = str(report_path.resolve())
            entry["report_sha256"] = report_hash
    artifact_report_files = publish_host_artifact_reports(
        paths=paths, entries=[
            dict(entry) for _, entry in sorted(state.get("artifacts", {}).items())
            if entry.get("analysis_status") in host_analysis_state.TERMINAL_ANALYSIS_STATUSES
            and Path(str(entry.get("report_file") or "")).is_file()
        ],
    )
    run["artifact_report_files"] = artifact_report_files
    selected_finding_context_persisted = any(
        evidence.get("fields")
        for artifact_result in run.get("artifact_results") or []
        for finding in artifact_result.get("findings") or []
        for evidence in finding.get("evidence") or []
    )
    compact_host_result = analysis_summary.compact_result(
        dict(run.get("host_result") or {}),
        artifact_reports=artifact_report_files,
    )
    if observation := run.pop("group_observation", None):
        state["group_progress"] = group_review.group_progress(observation, state)
    checkpoint = host_analysis_state.write_request_checkpoint(
        paths["request_checkpoint"],
        state=state,
        question=question,
        host_result=compact_host_result,
        status=str(run.get("status") or "failed"),
        task_mode=str(plan.get("task_mode") or ""),
        response_depth=str(plan.get("response_depth") or ""),
    )
    state["synthesis"]["request_checkpoint_file"] = str(
        paths["request_checkpoint"]
    )
    state["synthesis"]["request_checkpoint_sha256"] = hashlib.sha256(
        paths["request_checkpoint"].read_bytes()
    ).hexdigest()
    host_analysis_state.persist(paths["host_state"], state)
    cumulative_report = render_cumulative_host_memory(paths=paths)
    publish_report(paths["host_report"], cumulative_report)
    result = {
        "schema_version": 1,
        "status": run["status"],
        **({"analysis_contract": triage_mode.P2} if triage_mode.enabled() else {}),
        "collection_action": action,
        "hostname": hostname,
        "client_id": str(payload.get("client_id") or ""),
        "request_id": str(payload["request_id"]),
        "artifact_policy": policy.metadata(),
        "analysis_mode": plan["analysis_mode"],
        "task_mode": str(plan.get("task_mode") or ""),
        "response_depth": str(plan.get("response_depth") or ""),
        "artifact_task_count": plan["artifact_task_count"],
        "chunk_count": plan["chunk_count"],
        "request_checkpoint_file": str(paths["request_checkpoint"]),
        "host_report_file": str(paths["host_report"]),
        "host_state_file": str(paths["host_state"]),
        **(
            {"validation_debug_file": str(paths["validation_debug"])}
            if bool(getattr(args, "debug", False))
            else {}
        ),
        "artifact_report_files": artifact_report_files,
        "selected_finding_context_persisted": bool(
            selected_finding_context_persisted
        ),
        "analysis_result": checkpoint["result"],
        **{key: checkpoint[key] for key in ("group_progress", "group_reviews") if key in checkpoint},
        "chat_summary": analysis_summary.render_chat_summary(
            checkpoint["result"],
            title=f"Host {hostname} analysis summary",
            status=str(run["status"]),
            flow_metadata=checkpoint.get("artifact_summaries") or [],
            analysis_completed_at=str(checkpoint.get("completed_at") or ""),
            request_coverage=request_report.checkpoint_coverage(checkpoint),
        ),
        **flag_receipt,
        "evidence_persisted": has_flagged_items,
    }
    partial_analysis.work_file(paths, group_review=getattr(args, "group_review", None) in {"progress", "specialist"}).unlink(missing_ok=True)
    return result


async def async_main(argv: list[str] | None = None, *, existing_only: bool = False) -> int:
    parser = build_parser()
    if existing_only:
        parser.add_argument("--flow-id", "--flow", dest="flow_id")
    global_args = group_resume.parse_args(parser, argv)
    global_args.existing_only = existing_only
    global_args._owns_api = True
    if existing_only:
        if bool(global_args.request_id) == bool(global_args.flow_id):
            parser.error("Select exactly one of --flow or --request-id")
        if global_args.force_run or global_args.retry_failed_flows:
            parser.error("analyze does not accept collection retry or force options")
    policy = artifact_policy.load_artifact_policy()
    if model_options.supplied(global_args) and not global_args.request_id:
        global_args._cli_model_execution = model_options.resolve(
            global_args, resolver=resolve_agent_execution,
            allow_missing_credentials=bool(
                global_args.plan_only or global_args.skip_ai or global_args.rebuild_host_summary
            ),
        )
        _, limits = global_args._cli_model_execution
    else:
        limits = analysis_limits.resolve_analysis_limits()
    progress_reporter = analysis_cli_output.ProgressReporter(
        scope="host",
        scope_id=str(global_args.host or global_args.client_id or ""),
        enabled=not bool(global_args.no_progress),
        heartbeat_seconds=float(global_args.progress_interval_seconds),
    )
    progress_reporter.start(phase="preflight")
    global_args._progress_reporter = progress_reporter
    try:
        org_id = resolve_org_id(
            global_args.org_id
        )
        context = engagement_context.resolve(
            repo_root=REPO_ROOT,
            engagement_id=global_args.investigation_id,
            server_profile=global_args.server_profile,
            api_client=global_args.api_client,
            case_root=global_args.case_root,
            readiness_manifest=global_args.readiness_manifest,
            expected_org_id=org_id,
            requested_client_id=str(global_args.client_id or ""),
            requested_hostname=str(global_args.host or ""),
        )
        global_args.investigation_id = context.engagement_id
        global_args.server_profile = context.server_profile
        case_root = context.case_root
        operation_log.bind_case(context.case_root, context.engagement_id)
        operation_log.emit(
            "readiness_validated",
            component="host_analysis",
            stage="preflight",
            status="complete",
            scope="host",
            scope_id=context.engagement_id,
            org_id=org_id,
        )
        collection.CASE_ROOT = case_root
        api_client = context.api_client
        readiness_manifest = context.state_path
        with VeloApiClient(
            api_client, org_id=org_id,
            query_timeout_seconds=global_args.query_timeout_seconds,
        ) as api:
            initial_query_timeout = global_args.query_timeout_seconds
            _restore_group_resume(global_args, api)
            global_args._group_resume_checked = True
            if global_args.query_timeout_seconds != initial_query_timeout:
                api.query_timeout_seconds = global_args.query_timeout_seconds
            with prompt_debug.session(
                context.case_root / context.engagement_id,
                analysis_cli_arguments.prompt_capture_limit(global_args),
                keep_failed=global_args.keep_failed_chunk_evidence,
            ) as prompt_dump, chunk_repair.session(
                0 if global_args.plan_only or global_args.skip_ai or global_args.rebuild_host_summary
                else chunk_repair.resolve_limit(getattr(global_args, "chunk_repair_limit", None))
            ):
                result = await run_analysis_async(
                    api,
                    global_args,
                    policy=policy,
                    limits=limits,
                )
            if global_args.debug_chunk_prompts is not None:
                result["debug_chunk_prompts"] = prompt_dump.summary()
        result["readiness_manifest"] = str(readiness_manifest)
        result.update(operation_log.correlation_metadata())
        progress_reporter.close(status=str(result.get("status") or "complete"))
        analysis_cli_output.emit_final_result(
            result,
            output_format=str(global_args.output_format),
        )
        if result.get("reason") == "foreground_poll_timeout":
            operation_log.finalize_partial(exit_code=2)
            return 2
        if existing_only and result.get("status") not in {"complete", "completed", "prepared", "prepared_without_ai"}:
            return 2
        if analysis_cli_output.has_unfinished_status(result):
            return 2
        return 0
    except (RuntimeError, ValueError, OSError) as exc:
        operation_log.record_exception(exc, stage="host_analysis")
        progress_reporter.close(status="failed", phase="failed")
        print(str(exc), file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(async_main(argv))


if __name__ == "__main__":
    raise SystemExit(main())
