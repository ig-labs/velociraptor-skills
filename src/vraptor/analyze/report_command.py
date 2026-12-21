"""Render saved, integrity-checked analysis without inference or acquisition."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path

from vraptor.analyze import flow, hunt_recovery, request_report, saved, summary, synthesis
from vraptor.collect import layout
from vraptor.paths import add_case_root_arg, resolve_case_root
from vraptor.resources import repository_root
from vraptor.analyze.report_publication import publish_report
from vraptor.analyze.reporting import current_policy
from vraptor.common import atomic_io
from vraptor.common.hashing import sha256_file
from vraptor.hunt.coverage import server_stats_line
from vraptor.hunt.saved_coverage import render_saved_execution
from vraptor.logging import operations


def select_saved_result(checkpoint: dict, artifacts: list[dict], plan: dict) -> tuple[dict, str]:
    cache = checkpoint.get("synthesis_cache") or {}
    incomplete = plan["scope_type"] == "hunt" and synthesis.incomplete_hunt_candidates(checkpoint)
    prior = {} if checkpoint.get("partial_candidates") else checkpoint.get("synthesis") or {}
    hunt_needs_verification = plan["scope_type"] == "hunt" and (
        "recovery_analyst" in prior or prior.get("verification_required")
        or (not checkpoint.get("partial_candidates") and hunt_recovery.demoted_review(checkpoint))
        or (checkpoint.get("partial_candidates")
            and (checkpoint.get("active_analysis") or {}).get("failure_stage") == "cumulative_synthesis")
    )
    hunt_needs_model = hunt_needs_verification or (
        plan["scope_type"] == "hunt" and synthesis.hunt_model_required(artifacts[0], prior)
    )
    warning = ""
    if cache and not incomplete:
        result = cache.get("result")
        if not isinstance(result, dict) or cache.get("result_fingerprint") != synthesis.fingerprint(result):
            raise ValueError("Saved synthesis result failed integrity validation")
        expected_source = synthesis.source_fingerprint(
            artifacts, question=str(checkpoint.get("question") or next((a.get("question") for a in artifacts), "") or "").strip(),
            scope=plan["scope_type"], plan=plan,
        )
        if cache.get("source_fingerprint") == expected_source:
            if hunt_needs_verification and not hunt_recovery.verified_review(result):
                warning = "The saved summary lacks a verified final review of the hunt candidates."
            elif hunt_needs_model and synthesis.preliminary_hunt_result(result):
                warning = "The saved summary contains preliminary hunt candidates. Its final synthesis is unverified."
            else:
                return copy.deepcopy(result), "synthesis_cache"
        else:
            warning = "Saved synthesis cache has no matching accepted-source fingerprint; this report uses the current checkpoint result instead of treating that cached review as current."
    if plan["scope_type"] == "host":
        result = checkpoint.get("result")
    elif checkpoint.get("partial_candidates"):
        # load_accepted selected the failed update's current candidates. The
        # published checkpoint may still describe an older successful run.
        result = None
        warning = "A newer hunt update has partial accepted candidates; the older published assessment is not treated as current."
    else:
        published = dict(checkpoint.get("checkpoint") or {})
        result = published.get("result")
        expected_hash = published.get("result_sha256")
        if result and expected_hash:
            actual_hash = hashlib.sha256(flow.canonical_json(result).encode("utf-8")).hexdigest()
            if actual_hash != expected_hash:
                raise ValueError("Saved hunt result failed integrity validation")
        elif result:
            result = None
            warning = "Saved hunt result has no integrity fingerprint; this report uses the retained accepted candidates."
        if (result and hunt_needs_model and synthesis.preliminary_hunt_result(result)
                and result.get("review_status") != "not_requested"):
            candidates = copy.deepcopy(artifacts[0])
            candidates.setdefault("limitations", []).append(
                "The published result contains preliminary hunt candidates. Its final synthesis is unverified."
            )
            return candidates, "accepted_candidates"
    if isinstance(result, dict) and result:
        result, selection = copy.deepcopy(result), "saved_result"
    else:
        result, selection = synthesis.preliminary(artifacts, question=checkpoint.get("question", ""), scope=plan["scope_type"]), "accepted_candidates"
        if incomplete:
            result.update(status="complete_with_failures", analysis_status="complete_with_failures",
                          review_status="pending", answer="Partial candidates only. Acquisition or review remains incomplete.")
            result["coverage"]["result_review"] = "incomplete"
    if warning:
        result["limitations"] = [*(result.get("limitations") or []), warning]
    return result, selection


def render_saved_report(result: dict, *, checkpoint: Path, checkpoint_hash: str, scope: str, source_reports=(), model_calls: int = 0, request_coverage=None, hunt_coverage=()) -> str:
    """Unclipped Markdown; only the shared per-section presentation policy applies."""
    lines = [f"# Saved {scope} analysis report", "",
             f"- Status: `{result.get('status', 'unknown')}`",
             f"- Review: {summary.analysis_stage(result)}",
             f"- Source checkpoint: `{checkpoint}`",
             f"- Source SHA-256: `{checkpoint_hash}`",
             (f"- Report generation: {model_calls} synthesis model call(s); no evidence acquisition."
              if model_calls else "- Re-render only: no model calls or evidence acquisition."), "",
             "## Coverage", ""]
    if request_coverage is not None:
        lines.extend(request_report.render_coverage(request_coverage))
    lines.extend(summary.flow_chunk_review_lines(result))
    for key, value in dict(result.get("coverage") or {}).items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(hunt_coverage)
    lines += ["", "## Question", "", str(result.get("question") or "Not retained."),
              "", "## Assessment", "", str(result.get("answer") or "No accepted assessment text."),
              "", "## Findings", "", *summary.render_compact_findings(result),
              "", "## Relevant context", "", *summary.render_relevant_context(result),
              *summary.render_final_review(result), "", "## Limitations", ""]
    limitations = summary.unique_limitations(result.get("limitations") or [])
    lines += [f"- {item}" for item in limitations] or ["- None recorded."]
    lines += ["- Older compact checkpoints may not retain every example. Re-rendering cannot recover discarded evidence values; use the linked accepted artifact reports and authoritative source.",
              "", "## Follow-up", ""]
    lines += summary.render_follow_up(result)
    if source_reports:
        lines += ["", "## Accepted artifact reports", ""]
        lines += [f"- [{item['artifact']}]({item['path']}) — SHA-256 `{item['sha256']}`" for item in source_reports]
    return "\n".join(lines).rstrip() + "\n"


def render_checkpoint(path: Path, *, output_dir: Path | None = None, expected_identity: dict | None = None,
                      current_host: tuple[Path, bytes, dict] | None = None) -> dict:
    path = Path(path).expanduser().resolve()
    original = path.read_bytes()
    checkpoint, artifacts, plan = saved.load_accepted(
        path, snapshot=original, report_root=path.parent / "artifact-analysis" if expected_identity else None,
        allow_empty_host=True,
    )
    if expected_identity:
        _verify_identity(checkpoint, expected_identity)
    entries = checkpoint.get("artifact_summaries") or []
    if current_host:
        host, host_snapshot, state = current_host
        active_reviews = {name: entry.get("report_sha256") for name, entry in state["artifacts"].items()
                          if entry.get("analysis_status") in {"complete", "failed"}}
        saved_reviews = {entry.get("artifact"): entry.get("report_sha256") for entry in entries}
        if (state.get("source_observation") != checkpoint.get("source_observation")
                or active_reviews != saved_reviews):
            return _render_active(host, host_snapshot, state, path.parent, output_dir)
    result, selection = select_saved_result(checkpoint, artifacts, plan)
    if plan["scope_type"] == "host":
        for key in ("chunk_review", "assessment_review_counts"):
            if key in (checkpoint.get("result") or {}):
                result[key] = checkpoint["result"][key]
    reports = [{"artifact": entry.get("artifact") or entry.get("artifact_name") or "artifact",
                "path": entry["report_file"], "sha256": entry.get("report_sha256") or ""}
               for entry in entries if entry.get("report_file")]
    coverage = request_report.checkpoint_coverage(checkpoint) if plan["scope_type"] == "host" else None
    if current_host:
        coverage = request_report.request_coverage(state, list(state["artifacts"].values()), active=True)
        coverage["observation_checkpoint"] = str(host)
        coverage["observation_checkpoint_sha256"] = hashlib.sha256(host_snapshot).hexdigest()
    return _publish(path, original, result, selection, plan["scope_type"], reports, coverage,
                    output_dir, default_root=path.parent, host_guard=current_host[:2] if current_host else None,
                    hunt_checkpoint=checkpoint if plan["scope_type"] == "hunt" else None)


def _verify_identity(state, expected):
    if any(state.get(key) != value for key, value in expected.items()):
        raise ValueError("Saved state does not match the selected host, request or client")


def _render_active(host, original, state, analysis, output_dir):
    result, reports = request_report.partial_result(state, report_root=analysis / "artifact-analysis")
    coverage = request_report.request_coverage(state, list(state["artifacts"].values()), active=True)
    return _publish(host, original, result, "active_request", "host", reports, coverage,
                    output_dir, default_root=analysis)


def render_request(args) -> dict:
    root = resolve_case_root(args.case_root, repository_root()).resolve()
    request_dir = layout.request_dir(root, args.investigation_id, args.host, args.request_id)
    analysis = request_dir / "analysis"
    final = analysis / "request-analysis.json"
    host = layout.system_dir(root, args.investigation_id, args.host) / "host-analysis-state.json"
    # A case selector must identify this request even if another case has an
    # identical host, client and request ID.
    for source_path in (host, final, analysis / "artifact-analysis"):
        if source_path.resolve() != source_path:
            raise ValueError("Saved state path is redirected outside the selected request layout")
    identity = {"hostname": args.host, "request_id": args.request_id}
    if args.client_id:
        identity["client_id"] = args.client_id
    if host.is_file():
        original = host.read_bytes()
        state = json.loads(original)
        if state.get("request_id") == args.request_id:
            _verify_identity(state, identity)
            final_hash = (state.get("synthesis") or {}).get("request_checkpoint_sha256")
            if not final_hash:
                return _render_active(host, original, state, analysis, args.output_dir)
            # Saved synthesis may legitimately refresh the final checkpoint.
            # Validate its current fingerprint and originating analysis identity.
            identity["analysis_identity"] = state.get("analysis_identity")
            identity["client_id"] = state.get("client_id")
            return render_checkpoint(final, output_dir=args.output_dir, expected_identity=identity,
                                     current_host=(host, original, state))
    return render_checkpoint(final, output_dir=args.output_dir, expected_identity=identity)


def _publish(path, original, result, selection, scope, source_reports, coverage, output_dir, *, default_root,
             host_guard=None, hunt_checkpoint=None):
    checkpoint_hash = hashlib.sha256(original).hexdigest()
    policy = current_policy()
    inputs = {"source_sha256": checkpoint_hash, "reporting": policy.as_dict()}
    if host_guard:
        inputs["observation_sha256"] = coverage["observation_checkpoint_sha256"]
    hunt_lines: list[str] = []
    status_sources: dict[str, str] = {}
    if hunt_checkpoint is not None:
        from vraptor.analyze.coordinator import hunt_host_coverage_lines, hunt_review_coverage_lines

        inventory = hunt_checkpoint.get("inventory") or {}
        latest = hunt_checkpoint.get("active_analysis") or {}
        if latest.get("status") in {"failed", "interrupted"}:
            inputs["latest_attempt"] = {
                key: latest.get(key) for key in ("status", "failure_stage", "server_cutoff", "source_exhausted")
            }
        hunt_lines = hunt_host_coverage_lines(inventory)
        if not hunt_checkpoint.get("partial_candidates") and selection != "synthesis_cache":
            hunt_lines.extend(hunt_review_coverage_lines(hunt_checkpoint))
            inputs["hunt_review_coverage"] = hunt_recovery.review_coverage(hunt_checkpoint)
        stats = server_stats_line(inventory.get("server_hunt_stats"))
        if stats:
            hunt_lines.append("- " + stats)
        hunt_id = str(hunt_checkpoint.get("scope_id") or "")
        hunt_root = path.parent.parent
        if not inventory.get("host_execution") and path.parent.name == "analysis" and hunt_root.name == hunt_id:
            hunt_lines.extend(render_saved_execution(hunt_root, hunt_id, source_hashes=status_sources))
        if "latest_attempt" in inputs:
            hunt_lines.append(f"- Latest attempt {latest['status']} at `{latest.get('failure_stage') or 'unknown'}` "
                              f"for cutoff `{latest.get('server_cutoff') or 'unknown'}`. "
                              "A separate saved summary cannot advance the published checkpoint.")
        inputs["hunt_coverage"] = hunt_lines
        if status_sources:
            inputs["hunt_status_sources"] = status_sources
    identity = synthesis.fingerprint(inputs)[:20]
    destination = (output_dir.expanduser().resolve() if output_dir else default_root / "rendered-reports" / identity)
    if output_dir is None and destination.resolve() != destination:
        raise ValueError("Default report destination is redirected; choose an explicit output directory")
    report_path = destination / "saved-analysis.md"
    manifest_path = destination / "report-manifest.json"
    protected = {path, *(Path(item["path"]).expanduser().resolve() for item in source_reports)}
    if report_path in protected or manifest_path in protected:
        raise ValueError("Re-render destination conflicts with an accepted source file")
    if report_path.exists() and not manifest_path.is_file():
        raise ValueError("Output contains an unrelated saved-analysis.md; choose another output directory")
    if manifest_path.exists():
        previous = json.loads(manifest_path.read_text(encoding="utf-8"))
        if previous.get("format") != "vraptor-derived-report-v1":
            raise ValueError("Output contains an unrelated report manifest")
    report = render_saved_report(result, checkpoint=path, checkpoint_hash=checkpoint_hash, scope=scope,
                                 source_reports=source_reports, request_coverage=coverage, hunt_coverage=hunt_lines)
    if path.read_bytes() != original or (host_guard and host_guard[0].read_bytes() != host_guard[1]):
        raise RuntimeError("Source checkpoint changed during report rendering; retry against the current snapshot")
    for source in source_reports:
        report_file = Path(source["path"])
        if not report_file.is_file() or sha256_file(report_file) != source["sha256"]:
            raise RuntimeError("Artifact report changed during rendering; retry against the current snapshot")
    if status_sources:
        current_sources: dict[str, str] = {}
        render_saved_execution(hunt_root, hunt_id, source_hashes=current_sources)
        if current_sources != status_sources:
            raise RuntimeError("Saved hunt status or baseline changed during report rendering; no report was published")
    publication = publish_report(report_path, report)
    compact = summary.compact_result(result)
    manifest = {"format": "vraptor-derived-report-v1", "checkpoint": str(path),
                "checkpoint_sha256": checkpoint_hash, "selected_result": selection,
                "source_status": result.get("status", "unknown"),
                "source_review_status": result.get("review_status", "unknown"),
                "coverage": copy.deepcopy(result.get("coverage") or {}),
                **({"hunt_status_sources": status_sources} if status_sources else {}),
                **({"hunt_review_coverage": inputs["hunt_review_coverage"]} if "hunt_review_coverage" in inputs else {}),
                **({"latest_attempt": inputs["latest_attempt"]} if "latest_attempt" in inputs else {}),
                "source_reports": source_reports,
                "request_coverage": coverage,
                "reporting": policy.public_dict(), "selection": compact.get("reporting", {}),
                "finding_count": len(result.get("findings") or []),
                "model_calls": 0, "acquisition_calls": 0,
                "legacy_examples": "Only retained examples can be rendered; no omitted values are reconstructed.",
                "publication": publication}
    atomic_io.write_json_atomic(manifest_path, manifest, sort_keys=True)
    return {"status": "rendered", "report": str(report_path), "manifest": str(manifest_path),
            "source_status": manifest["source_status"], "model_calls": 0, "publication": publication,
            **operations.correlation_metadata()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="vraptor reports")
    commands = parser.add_subparsers(dest="command", required=True)
    hunts = commands.add_parser("hunts", help="Inspect local hunt coverage and reconcile the case report offline")
    hunts.add_argument("--id", "--engagement-id", "--investigation-id", dest="investigation_id", required=True)
    add_case_root_arg(hunts)
    mode = hunts.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check the saved coverage block and current claims")
    mode.add_argument("--update", action="store_true", help="Refresh only the generated block in threat-hunt.md")
    hunts.add_argument("--require-audit", action="store_true", help="Require an independent audit for --check")
    hunts.add_argument("--hunt-id", action="append", help="Preview this saved hunt ID (repeatable)")
    hunts.add_argument("--compare-to", metavar="H.BASELINE", help="Compare saved rosters against this hunt")
    hunts.add_argument("--client-id", metavar="C.ID", help="Show exact saved roster membership and flow observations")
    hunts.add_argument("--format", choices=("json", "text"), default="text")
    recovery = commands.add_parser("recovery", help="Inspect saved host request coverage and failed stages offline")
    recovery.add_argument("--id", "--engagement-id", "--investigation-id", dest="investigation_id", required=True)
    recovery.add_argument("--host", "--hostname")
    recovery.add_argument("--client-id")
    recovery.add_argument("--request-id")
    add_case_root_arg(recovery)
    recovery.add_argument("--format", choices=("json", "text"), default="text")
    render = commands.add_parser("render", help="Re-render saved accepted analysis without inference")
    source = render.add_mutually_exclusive_group(required=True)
    source.add_argument("--checkpoint", type=Path)
    source.add_argument("--request-id", help="Render the current or archived exact host request")
    render.add_argument("--id", "--engagement-id", "--investigation-id", dest="investigation_id")
    render.add_argument("--host", "--hostname")
    render.add_argument("--client-id", help="Require this exact saved client ID")
    add_case_root_arg(render)
    render.add_argument("--output-dir", type=Path)
    render.add_argument("--ai-config-file", "--config-file", dest="config_file", help="Reporting configuration selected by the CLI wrapper")
    render.add_argument("--execution-profile", help="Reporting profile selected by the CLI wrapper")
    render.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)
    if args.command == "hunts":
        from vraptor.analyze import hunt_report

        if args.require_audit and not args.check:
            parser.error("--require-audit requires --check")
        if (args.check or args.update) and any(v is not None for v in (args.hunt_id, args.compare_to, args.client_id)):
            parser.error("--hunt-id, --compare-to and --client-id are preview only. Check or update the full case.")
        root = resolve_case_root(args.case_root, repository_root()).resolve()
        return hunt_report.run(layout.engagement_dir(root, args.investigation_id), args)
    if args.command == "recovery":
        from vraptor.analyze.recovery_report import inspect_case, render_text
        root = resolve_case_root(args.case_root, repository_root()).resolve()
        payload = inspect_case(layout.engagement_dir(root, args.investigation_id),
                               host=args.host, request_id=args.request_id, client_id=args.client_id)
        print(json.dumps(payload, ensure_ascii=False, indent=2) if args.format == "json" else render_text(payload))
        return 2 if payload["invalid_checkpoints"] else 0
    if args.request_id:
        if not args.host or not args.investigation_id:
            parser.error("--request-id requires --id and --host")
        payload = render_request(args)
    else:
        if any((args.investigation_id, args.host, args.client_id, args.case_root)):
            parser.error("Host request selectors require --request-id")
        payload = render_checkpoint(args.checkpoint, output_dir=args.output_dir)
    print(json.dumps(payload, ensure_ascii=False, indent=2) if args.format == "json" else f"Report: {payload['report']}\nManifest: {payload['manifest']}\nModel calls: 0")
    return 0
