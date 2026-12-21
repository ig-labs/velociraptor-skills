"""Read accepted candidates or synthesize them without collection/chunk execution."""

from __future__ import annotations

import argparse
import asyncio
import copy
import inspect
import json
import re
import time
from pathlib import Path
from functools import wraps

from vraptor.agent.config import execution_for_route
from vraptor.analyze.stage_identity import stage_execution_identity
from vraptor.agent.factory import create_agent_runner
from vraptor.analyze import (
    checkpoints,
    hunt_recovery,
    cli_output,
    model_options,
    recovery,
    runtime,
    summary,
    synthesis,
    triage_mode,
)
from vraptor.common import atomic_io
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_file
from vraptor.hunt.checkpoint_lock import analysis_writer_lock, hunt_lock
from vraptor.logging import operations
from vraptor.paths import add_case_root_arg, resolve_case_root
from vraptor.resources import repository_root


def resolve_checkpoint(args) -> Path:
    if args.checkpoint:
        return Path(args.checkpoint).expanduser().resolve()
    if not args.investigation_id:
        raise ValueError("--id is required with --request-id or --hunt")
    for value in (args.investigation_id, args.hunt_id, args.request_id):
        if value and (
            value in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]+", value)
        ):
            raise ValueError("Use an exact investigation, hunt or request ID")
    root = resolve_case_root(args.case_root, repository_root()) / args.investigation_id
    if args.hunt_id:
        paths = list(
            (root / "hunts").glob(f"{args.hunt_id}/analysis/hunt-analysis-state.json")
        )
    else:
        paths = list(
            (root / "systems").glob(
                f"*/collection/requests/{args.request_id}/analysis/request-analysis.json"
            )
        )
        if args.client_id:
            paths = [
                p
                for p in paths
                if json.loads(p.read_text()).get("client_id") == args.client_id
            ]
    if len(paths) != 1:
        raise ValueError(
            "Expected one saved checkpoint; specify --checkpoint or an exact client/request"
        )
    return paths[0]


def load_accepted(path: Path, *, snapshot: bytes | None = None, report_root: Path | None = None,
                  allow_empty_host: bool = False, for_synthesis: bool = False) -> tuple[dict, list[dict], dict]:
    saved = json.loads(snapshot if snapshot is not None else path.read_bytes())
    if "artifact_summaries" in saved:
        if not checkpoints.request_checkpoint_valid(saved):
            raise ValueError("Saved request checkpoint failed integrity validation")
        contract = saved.get("analysis_contract")
        assessment_inputs = saved.get("assessment_inputs")
        artifacts, plans = [], []
        for item in saved["artifact_summaries"]:
            report = Path(str(item.get("report_file") or ""))
            if report_root is not None and report.resolve().parent != report_root:
                raise ValueError("Saved artifact report is outside the selected request")
            if not report.is_file() or sha256_file(report) != item.get("report_sha256"):
                raise ValueError("Accepted artifact report is missing or changed")
            if assessment_inputs and item.get("analysis_status") != "complete":
                continue  # Failed sources enter P2 synthesis through collection_failures.
            result = item.get("accepted_result") or item.get("result")
            if result:
                artifacts.append(copy.deepcopy(result))
            plans.append(item.get("plan_summary") or {})
        plan = dict(plans[0]) if plans else {}
        plan.update(
            scope_type="host",
            task_mode=saved.get("task_mode", "host_forensics"),
            response_depth=saved.get("response_depth", "standard"),
            time_filter=saved.get("time_filter", {}),
            artifacts=[a for p in plans for a in p.get("artifacts", [])],
            collection_failures=[
                f for p in plans for f in p.get("collection_failures", [])
            ],
        )
        if assessment_inputs:
            plan["assessment_inputs"] = assessment_inputs
            plan["collection_failures"] = assessment_inputs["collection_failures"]
            if assessment_inputs.get("group_review_context"):
                plan["group_review_context"] = assessment_inputs["group_review_context"]
    elif isinstance(saved.get("checkpoint"), dict):
        checkpoint = saved.get("partial_candidates") or saved["checkpoint"]
        contract = checkpoint.get("analysis_contract")
        accepted = synthesis.hunt_checkpoint_input(checkpoint)
        if for_synthesis and synthesis.incomplete_hunt_candidates(saved):
            raise ValueError(
                "Hunt acquisition or chunk review is incomplete. Inspect partial candidates with "
                "analysis-results and resume the source review before final synthesis."
            )
        if for_synthesis and contract == triage_mode.P2:
            hunt_recovery.restore_flagged_scope(
                accepted, directory=path.parent / "flagged-items", hunt_id=saved.get("scope_id"),
                source_aliases=saved.get("source_aliases") or {},
            )
        artifacts = [accepted]
        plan = {
            "scope_type": "hunt",
            "task_mode": saved.get("task_mode", "targeted_hunt"),
            "response_depth": saved.get("response_depth", "standard"),
            "time_filter": saved.get("time_filter", {}),
            "collection_failures": [],
        }
    else:
        raise ValueError("Expected a saved host request or hunt analysis checkpoint")
    if contract == triage_mode.P2:
        plan["analysis_contract"] = contract
    if not artifacts and not (allow_empty_host and plan["scope_type"] == "host") and not (plan.get("assessment_inputs") and saved.get("question") and saved.get("result")):
        raise ValueError(
            "No accepted artifact candidates are available; no analysis was rerun"
        )
    return saved, artifacts, plan


def _lock_saved_analysis(function):
    @wraps(function)
    async def guarded(path, **kwargs):
        path = path.resolve(strict=True)
        if path.name == "hunt-analysis-state.json" and path.parent.name == "analysis":
            lock = hunt_lock(path.parent.parent)
        else:
            host_request = path.match("systems/*/collection/requests/*/analysis/request-analysis.json")
            directory = path.parents[4] if host_request else path.parent
            lock = analysis_writer_lock(directory)
        with lock:
            return await function(path, **kwargs)
    return guarded


@_lock_saved_analysis
async def summarize(
    path: Path, *, execution, limits, execute=None, force=False, progress=None, recover_hunt=False
) -> dict:
    started = time.monotonic()
    started_at = now_utc()
    original = path.read_bytes()
    saved, artifacts, plan = load_accepted(path, snapshot=original, for_synthesis=True)
    if not artifacts:
        raise ValueError("No accepted artifact candidates are available; no analysis was rerun")
    question = str(saved.get("question") or artifacts[0].get("question") or "").strip()
    if not question:
        raise ValueError("Saved analysis has no original question")
    if recover_hunt:
        if plan["scope_type"] != "hunt":
            raise ValueError("--recover-hunt requires a hunt checkpoint")
        if not saved.get("synthesis_recovery") and saved.get("synthesis_recovery_receipt"):
            report = hunt_recovery.render_committed(saved, path, question)
            return {
                "status": "complete", "recovery": saved["synthesis_recovery_receipt"],
                "reused": True, "model_calls": 0, "report": str(report), "checkpoint": str(path),
                "analysis_result": saved["checkpoint"]["result"],
            }
        hunt_recovery.validate_pending(saved, path)
    if recover_hunt or (
        saved.get("partial_candidates")
        and (saved.get("active_analysis") or {}).get("failure_stage") == "cumulative_synthesis"
    ):
        # One saved aggregate still requires a real final review. Older failed
        # checkpoints lack the publication receipt and can only produce a sidecar.
        plan["recover_hunt"] = True
    operation_limits = limits.with_routes(execution)
    synthesis_limits = operation_limits.for_route("synthesis")
    synthesis_route = execution_for_route(execution, "synthesis").route
    plan.update(analysis_limits=synthesis_limits.as_dict(), synthesis_mode="full")
    published = None
    stage_key = None
    model_required = False
    if plan["scope_type"] == "hunt":
        stage_key = synthesis.hunt_stage_key(
            execution, limits=plan["analysis_limits"], mode="full", split=plan.get("analysis_contract") == triage_mode.P2,
        )
        # The published synthesis may belong to an older generation than the
        # partial handoff chosen by load_accepted.
        previous = {} if saved.get("partial_candidates") else saved.get("synthesis") or {}
        if "recovery_analyst" in previous:
            hunt_recovery.validate_committed(saved)
        demoted_review = not saved.get("partial_candidates") and hunt_recovery.demoted_review(saved)
        if "recovery_analyst" in previous or previous.get("verification_required") or demoted_review:
            plan["recover_hunt"] = True
        model_required = demoted_review or synthesis.hunt_model_required(artifacts[0], previous)
        if model_required and stage_key is not None:
            plan["force_hunt_synthesis"] = True
            if not demoted_review and previous.get("status") == "complete" and previous.get("stage_key") == stage_key:
                checkpoint = saved["checkpoint"]
                result = checkpoint.get("result")
                if not isinstance(result, dict) or checkpoint.get("result_sha256") != synthesis.fingerprint(
                    result, ensure_ascii=False
                ):
                    raise ValueError("Saved hunt result failed integrity validation")
                if not synthesis.preliminary_hunt_result(result) and (
                    not plan.get("recover_hunt") or hunt_recovery.verified_review(result)
                ):
                    published = result
    synthesis_execution = stage_execution_identity(
        execution, f"{plan['scope_type']}-synthesis", synthesis.VERSION,
    )
    if plan["scope_type"] == "hunt":
        plan.update(packet_directory=path.parent, scope_id=saved.get("scope_id") or path.parent.parent.name,
                    packet_execution=synthesis_execution, force_packets=force)
    key = synthesis.cache_key(
        results=artifacts,
        question=question,
        plan=plan,
        execution=synthesis_execution,
    )
    # Keep the established unrouted key so valid older reviews remain reusable.
    if model_required:
        plan["force_hunt_synthesis"] = True
    cached = None
    if not force and not recover_hunt:
        cached = synthesis.cached_result(saved.get("synthesis_cache") or {}, key)
        if cached and (
            (plan.get("force_hunt_synthesis") and synthesis.preliminary_hunt_result(cached))
            or (plan.get("recover_hunt") and not hunt_recovery.verified_review(cached))
        ):
            cached = None
        cached = cached or published
    diagnostics_path = path.parent / "synthesis-diagnostics.json"
    diagnostics = {
        "schema_version": 1,
        "scope": "saved_synthesis",
        "operation_id": operations.current_operation_id(),
        "started_at": started_at,
        "completed_at": None,
        "status": "running",
        "reused": cached is not None,
        "provider": synthesis_route.provider,
        "model": synthesis_route.model,
        "correction_settings": {
            "synthesis_correction_attempts": synthesis_limits.synthesis_correction_attempts,
        },
        "retention": "latest_synthesis_without_source_values_or_model_output",
        "provider_calls": [],
        "model_calls": 0,
        "tasks": [],
        "omitted_task_count": 0,
    }

    def persist_diagnostics(status, *, completed=False):
        diagnostics["status"] = status
        diagnostics["updated_at"] = now_utc()
        if completed:
            diagnostics["completed_at"] = now_utc()
            diagnostics["elapsed_seconds"] = round(time.monotonic() - started, 3)
        atomic_io.write_json_atomic(diagnostics_path, diagnostics, sort_keys=True)

    def publish_summary(result, *, model_calls=0):
        from vraptor.analyze.report_command import render_saved_report
        from vraptor.analyze.report_publication import publish_report
        from vraptor.analyze.request_report import checkpoint_coverage

        report = path.parent / "synthesis-summary.md"
        publish_report(report, render_saved_report(
            result, checkpoint=path, checkpoint_hash=sha256_file(path), scope=plan["scope_type"],
            request_coverage=checkpoint_coverage(saved) if plan["scope_type"] == "host" else None,
            model_calls=model_calls,
        ))
        return str(report)

    persist_diagnostics("running")
    if cached is not None:
        operations.emit("synthesis_cache_hit", stage="synthesis", status="complete")
        if plan["scope_type"] == "host":
            cached.update(summary.host_review_counts(split_triage=plan.get("analysis_contract") == triage_mode.P2))
        try:
            if path.read_bytes() != original:
                diagnostics["error_category"] = "checkpoint_changed"
                raise RuntimeError("Checkpoint changed during synthesis; accepted analysis was left untouched")
            report = publish_summary(cached)
        except Exception:
            diagnostics.setdefault("error_category", "report_publication_failed")
            persist_diagnostics("failed", completed=True)
            raise
        persist_diagnostics(cached["status"], completed=True)
        return {
            "status": cached["status"],
            "reused": True,
            "model_calls": 0,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "analysis_result": cached,
            "checkpoint": str(path),
            "report": report,
            "diagnostics_file": str(diagnostics_path),
            **operations.correlation_metadata(),
        }
    runner = None
    attempt_results = {}
    attempt_records = {}
    if execute is None:
        try:
            runner = create_agent_runner(
                execution,
                limits=(operation_limits.default_limits or limits).runtime_limits(),
                route_limits={name: value.runtime_limits() for name, value in operation_limits.by_route.items()},
                persist_runtime_files=False,
            )
        except Exception:
            diagnostics["error_category"] = "runner_initialization_failed"
            persist_diagnostics("failed", completed=True)
            raise

        async def execute(task):
            return await runner.run(
                task,
                workdir=path.parent,
                output_dir=path.parent,
                progress_callback=(
                    lambda event: progress(cli_output.agent_event_progress(event))
                )
                if progress
                else None,
            )

    def record_progress(event):
        task_id, attempt = event.get("task_id"), event.get("attempt")
        if task_id and attempt and event.get("status") in {"accepted", "retrying", "failed"}:
            key = (task_id, attempt)
            if key in attempt_records or len(attempt_records) < 200:
                attempt_records[key] = {
                    "attempt": attempt,
                    "status": event["status"],
                    "diagnostics": event.get("diagnostics") or [],
                    "run": attempt_results.get(key, {}),
                }
                diagnostic = recovery.task_diagnostics({
                    "task_id": task_id, "stage": event.get("phase"),
                    "status": "accepted" if event["status"] == "accepted" else "failed",
                    "attempts": attempt,
                    "attempt_history": [value for (identifier, _), value in attempt_records.items()
                                        if identifier == task_id],
                })
                diagnostics["tasks"] = [t for t in diagnostics["tasks"] if t["task_id"] != task_id]
                diagnostics["tasks"].append(diagnostic)
                persist_diagnostics("running")
        if progress is not None:
            progress(event)

    async def recording_execute(task):
        call = {
            "task_id": task.task_id,
            "attempt": task.metadata.get("attempt", 1),
            "stage": task.metadata.get("stage", "synthesis"),
            "started_at": now_utc(),
            "completed_at": None,
            "status": "running",
        }
        if len(diagnostics["provider_calls"]) < 200:
            diagnostics["provider_calls"].append(call)
        else:
            diagnostics["omitted_provider_call_count"] = diagnostics.get("omitted_provider_call_count", 0) + 1
        diagnostics["model_calls"] += 1
        persist_diagnostics("running")
        try:
            value = execute(task)
            result = await value if inspect.isawaitable(value) else value
            call["status"] = result.status
            call["provider"] = result.provider or synthesis_route.provider
            call["model"] = result.model or synthesis_route.model
            if len(attempt_results) < 200:
                attempt_results[(task.task_id, call["attempt"])] = {
                    "status": result.status, "output": result.output,
                    "elapsed_seconds": result.elapsed_seconds,
                    "attempt_count": result.attempt_count,
                    "error_classification": result.error_classification,
                }
            return result
        except BaseException as exc:
            call["status"] = "interrupted" if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)) else "failed"
            raise
        finally:
            call["completed_at"] = now_utc()
            persist_diagnostics("running")

    try:
        final_failures = recovery.final_failures(saved) if plan["scope_type"] == "host" else []
        run = await runtime.execute_host_synthesis_from_artifact_results_async(
            plan=plan,
            artifact_results=artifacts,
            question=question,
            execute=recording_execute,
            progress_callback=record_progress,
            **({"prior_failures": final_failures} if final_failures else {}),
        )
        tasks = list(run.get("tasks") or [])
        selected = sorted(tasks, key=lambda task: task.get("status") != "failed")
        diagnostics["tasks"] = [recovery.task_diagnostics(task) for task in selected[:200]]
        diagnostics["omitted_task_count"] = max(0, len(tasks) - 200)
        diagnostics["model_calls"] = sum(int(t.get("attempts", 0)) for t in tasks)
        result = summary.discard_full_rows(run["host_result"])
        # Never overwrite analysis that changed while a model was running.
        if path.read_bytes() != original:
            diagnostics["error_category"] = "checkpoint_changed"
            raise RuntimeError(
                "Checkpoint changed during synthesis; accepted analysis was left untouched"
            )
        if recover_hunt:
            recovery_result = hunt_recovery.promote(
                saved, path, result, analyst=synthesis_execution, question=question, stage_key=stage_key,
            )
            published = recovery_result["status"] == "published"
            report = str(path.parent.parent / "analysis-hunt.md") if published else publish_summary(
                result, model_calls=diagnostics["model_calls"],
            )
            status = "complete" if published else "verification_pending"
            persist_diagnostics(status, completed=True)
            return {
                "status": status, "reused": False, "recovery": recovery_result,
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "model_calls": diagnostics["model_calls"], "analysis_result": result,
                "checkpoint": str(path), "report": report, "diagnostics_file": str(diagnostics_path),
                **operations.correlation_metadata(),
            }
        status = result["status"]
        if plan.get("recover_hunt") and not hunt_recovery.verified_review(result):
            status = "verification_pending"
        else:
            saved["synthesis_cache"] = synthesis.cache_record(result, key, source_identity=synthesis.source_fingerprint(
                artifacts, question=question, scope=plan["scope_type"], plan=plan
            ))
            if plan["scope_type"] == "host":
                # A standalone summary owns its latest attempt and preserves the original request history.
                saved["synthesis_cache"]["failed_stages"] = [
                    task for task in diagnostics["tasks"] if task.get("status") == "failed"
                ]
            if "checkpoint_fingerprint" in saved:
                saved["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(saved)
            atomic_io.write_json_atomic(path, saved, sort_keys=True)
        if plan["scope_type"] == "host":
            result.update(summary.host_review_counts(split_triage=plan.get("analysis_contract") == triage_mode.P2))
        report = publish_summary(result, model_calls=diagnostics["model_calls"])
        persist_diagnostics(status, completed=True)
        return {
            "status": status,
            "reused": False,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "model_calls": diagnostics["model_calls"],
            "analysis_result": result,
            "checkpoint": str(path),
            "report": str(report),
            "diagnostics_file": str(diagnostics_path),
            **operations.correlation_metadata(),
        }
    except BaseException as exc:
        diagnostics["error_category"] = diagnostics.get("error_category", "synthesis_execution_failed")
        status = "interrupted" if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)) else "failed"
        persist_diagnostics(status, completed=True)
        raise
    finally:
        if runner is not None:
            await runner.close()



def main(argv=None, *, results_only=False) -> int:
    parser = argparse.ArgumentParser(
        prog="vraptor analysis-results" if results_only else "vraptor summarize",
        description=(
            "Read accepted candidates without inference."
            if results_only
            else "Synthesize saved candidates only; never recollect or rerun chunk analysis."
        ),
    )
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--checkpoint", type=Path)
    sources.add_argument("--request-id")
    sources.add_argument("--hunt", "--hunt-id", dest="hunt_id", action="append" if results_only else "store")
    parser.add_argument("--id", "--investigation-id", dest="investigation_id")
    parser.add_argument("--client", "--client-id", dest="client_id")
    parser.add_argument(
        "--server-profile",
        help="Use saved profile defaults; no server connection is made.",
    )
    add_case_root_arg(parser)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    if results_only:
        parser.add_argument("--flagged", action="store_true",
                            help="Read local triage flags for an exact --client. Repeat --hunt to compare stores.")
        parser.add_argument("--item-id", help="With --flagged, select one full flagged item SHA-256.")
        parser.add_argument("--offset", type=int, default=0)
        parser.add_argument("--limit", type=int, default=50)
        parser.add_argument("--evidence-offset", type=int, default=0)
        parser.add_argument("--context-offset", type=int, default=0)
        for name in ("artifact", "host", "candidate", "reference"):
            parser.add_argument("--" + name, default="")
    else:
        parser.add_argument(
            "--force-synthesis",
            action="store_true",
            help="Regenerate an otherwise reusable summary; accepted analysis stays unchanged.",
        )
        parser.add_argument("--recover-hunt", action="store_true",
                            help="Verify saved candidates and publish a recovered hunt generation.")
        model_options.add_arguments(parser)
        parser.add_argument("--no-progress", action="store_true")
    args = parser.parse_args(argv)
    if results_only:
        client_guidance = ("Use --host C.ID for saved hunt candidates or "
                           "--hunt H.ID --flagged --client C.ID for source flags")
        if args.flagged:
            from vraptor.analyze import flagged_results
            return flagged_results.run(args)
        if args.item_id is not None:
            parser.error("--item-id requires --flagged")
        if args.hunt_id:
            if len(args.hunt_id) > 1:
                parser.error("Repeating --hunt requires --flagged")
            if args.client_id is not None:
                parser.error(client_guidance)
            args.hunt_id = args.hunt_id[0]
    path = resolve_checkpoint(args)
    if results_only:
        saved, artifacts, plan = load_accepted(path)
        if plan["scope_type"] == "hunt" and args.client_id is not None:
            parser.error(client_guidance)
        if not artifacts:
            result = saved["result"]
        elif plan["scope_type"] == "hunt":
            result = artifacts[0]
        else:
            result = synthesis.preliminary(
                artifacts, question=saved.get("question", ""), scope=plan["scope_type"]
            )
        payload = synthesis.page(
            result,
            **{
                k: getattr(args, k)
                for k in (
                    "offset",
                    "limit",
                    "artifact",
                    "host",
                    "candidate",
                    "reference",
                    "evidence_offset",
                    "context_offset",
                )
            },
        )
        payload.update(
            checkpoint=str(path),
            question=result["question"],
            limitations=result["limitations"][:20],
            group_count=len(result.get("groups", [])),
        )
        if saved.get("detectraptor_stack"):
            payload["context_ledger"] = saved["detectraptor_stack"].get(
                "interesting_context_file", ""
            )
    else:
        execution, limits = model_options.resolve(args)
        if args.investigation_id:
            operations.bind_case(
                resolve_case_root(args.case_root, repository_root()),
                args.investigation_id,
            )
        reporter = cli_output.ProgressReporter(
            scope="synthesis", scope_id=path.parent.name, enabled=not args.no_progress
        )
        selected_route = execution_for_route(execution, "synthesis").route
        reporter.start(
            phase="synthesis",
            provider=selected_route.provider,
            model=selected_route.model,
            reasoning_effort=selected_route.reasoning_effort,
        )
        status = "failed"
        try:
            payload = asyncio.run(
                summarize(
                    path,
                    execution=execution,
                    limits=limits,
                    force=args.force_synthesis,
                    recover_hunt=args.recover_hunt,
                    progress=reporter.update,
                )
            )
            status = payload["status"]
        finally:
            reporter.close(status=status)
    if args.format == "json" or results_only:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(summary.render_chat_summary(payload["analysis_result"]))
        print(f"Model calls: {payload['model_calls']}; reused: {payload['reused']}")
        if payload.get("recovery"):
            print(f"Recovery: {payload['recovery']['status']}; report: {payload['report']}")
        if payload.get("diagnostics_file"):
            print(f"Diagnostics: {payload['diagnostics_file']}")
    return 0 if payload.get("status") == "complete" else 2
