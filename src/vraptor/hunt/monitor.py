"""Bounded completion monitoring of existing hunts with checkpoint-bound updates."""

from __future__ import annotations

import argparse
import concurrent.futures
from contextlib import contextmanager
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from threading import Event
from pathlib import Path
from typing import Any

import grpc

from vraptor.analyze import flow_runtime, hunt_offsets, hunt_recovery, hunt_replay
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_json
from vraptor.hunt import checkpoint_lock, coverage, diagnostics, linux_profiles, operations

POLL_SECONDS = 30
WATCH_SECONDS = 300
FOREGROUND_SECONDS = 600


class _BudgetedQueries:
    """Apply the same remaining foreground budget to each page of inventory."""

    def __init__(self, api, deadline):
        self.api = api
        self.deadline = deadline
        self.diagnostic_cache = {}

    def query(self, *args, **kwargs):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Hunt inventory foreground budget expired.")
        kwargs["timeout"] = min(remaining, kwargs.get("timeout") or remaining)
        return self.api.query(*args, **kwargs)


def wait_for_completion(api, hunt_ids: list[str], timeout: float):
    # Hunt participants, including late enrollees, get F.<hunt token>.H.
    # Attached flows with other IDs are found by the next inventory refresh.
    pattern = r"^F\.(?:" + "|".join(re.escape(h[2:]) for h in hunt_ids) + r")\.H(?:\.|$)"
    try:
        rows = api.query(
            "SELECT ClientId, FlowId FROM watch_monitoring(artifact='System.Flow.Completion') "
            "WHERE FlowId =~ HuntFlows LIMIT 1",
            {"HuntFlows": pattern}, timeout=timeout, max_wait=1, max_row=1,
            query_name="watch_flow_completions",
        )
    except grpc.RpcError as exc:
        if exc.code() == grpc.StatusCode.DEADLINE_EXCEEDED:
            return None
        raise
    if rows and rows[0].get("ClientId") and re.match(pattern, str(rows[0].get("FlowId") or "")):
        return rows[0]
    return None


def _connection_options(args):
    argv = []
    for name, option in (("investigation_id", "--id"), ("case_root", "--case-root"),
                         ("server_profile", "--server-profile"), ("org_id", "--org-id"),
                         ("api_client", "--api-client")):
        value = getattr(args, name, None)
        if value:
            argv.extend((option, str(value)))
    return argv


def update_arguments(args, hunt_id, state, selected, *, initial=False):
    # The existing-evidence CLI disables automatic missing-client retries.
    argv = ["analyze", "--hunt-id", hunt_id, "--analysis-mode", "stream",
            "--format", "json", *_connection_options(args)]
    if not initial:
        argv.append("--update")
    positions = (state.get("inventory") or {}).get("source_positions") or {}
    prior = (state.get("checkpoint") or {}).get("result") or {}
    argv.extend(("--synthesis", positions.get("synthesis_mode") or prior.get("synthesis_mode") or "full"))
    for source in (state.get("artifact_policy") or {}).get("sources") or []:
        if source.get("category") == "artifact_profiles" and source.get("role") == "overlay":
            argv.extend(("--artifact-reference", str(source["path"])))
    for artifact in sorted(selected):
        argv.extend(("--artifact", artifact))
    scope = state.get("time_filter") or {}
    for key in ("time_after", "time_before"):
        if scope.get(key):
            argv.extend(("--" + key.replace("_", "-"), scope[key]))
    for field in scope.get("requested_time_fields", []):
        argv.extend(("--time-field", field))
    for key in ("task_mode", "response_depth"):
        if state.get(key):
            argv.extend(("--" + key.replace("_", "-"), state[key].replace("_", "-")))
    return argv


def dispatch_update(argv: list[str], timeout: float, cancelled: Event | None = None) -> dict[str, Any]:
    """Run the ordinary coordinator in a cancellable process with its own API channel."""
    worker = subprocess.Popen(
        [sys.executable, "-m", "vraptor.cli", *argv], stdout=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancelled is not None and cancelled.is_set():
                return {"status": "interrupted"}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired("hunt update", timeout)
            try:
                code = worker.wait(timeout=min(remaining, 0.5) if cancelled is not None else remaining)
                break
            except subprocess.TimeoutExpired:
                if cancelled is None:
                    raise
    finally:
        if worker.poll() is None:
            # Also release provider subprocesses owned by this review.
            try:
                os.killpg(worker.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            worker.wait()
    return {"status": {0: "reviewed", 2: "review_incomplete"}.get(code, "review_failed"),
            "exit_code": code}


def _selection(args, workflow, case_root):
    manifest = None
    if args.initial_review and (not args.group or args.status_only):
        raise ValueError("--initial-review requires a saved Linux --group and cannot use --status-only.")
    if args.group:
        manifest, _ = workflow.load_group_manifest(case_root, args.group, investigation_id=args.investigation_id)
        if manifest is None:
            raise ValueError("No saved hunt-group manifest in this case; supply the exact --hunt-id values.")
        selected = {}
        for item in manifest.get("hunts") or []:
            selected.setdefault(str(item["hunt_id"]), set()).add(str(item["artifact"]))
    else:
        selected = dict.fromkeys(args.hunt_id or [])
    if not selected or any(not re.fullmatch(r"H\.[\w-]+", hunt, re.ASCII) for hunt in selected):
        raise ValueError("Monitoring requires exact native H.<token> hunt IDs.")
    if args.expected_group_sha256 and (not manifest or sha256_json(manifest) != args.expected_group_sha256):
        raise ValueError("Saved group changed since monitor handoff. Check the current members before continuing.")
    profile = (manifest or {}).get("profile")
    if args.initial_review or profile in linux_profiles.PROFILES or (manifest or {}).get("target_os") == "linux":
        if (profile not in linux_profiles.PROFILES or manifest.get("target_os") != "linux"
                or not manifest.get("linux_live_label")):
            raise ValueError("Linux group monitoring requires a saved Linux profile with a live cohort.")
        allowed = set(linux_profiles.members(profile))
        if any(not artifacts <= allowed for artifacts in selected.values()):
            raise ValueError("Saved group contains an artifact outside its Linux profile.")
    return selected, manifest


def _initial_review(args, row, summary, baseline, manifest, group_artifacts, hunt_root, view):
    """Bootstrap the existing-evidence coordinator only for a new, ready group member."""
    hunt_id = view["hunt_id"]
    review = view["review"]
    if (hunt_root / "analysis" / "analysis-preparation.json").is_file():
        review["reason"] = "Preparation-only results exist. Review this hunt explicitly."
        return None
    readiness = operations.evaluate_hunt_readiness(
        {**operations.hunt_summary_from_row(row), **summary}, baseline,
    )
    if view["hunt_state"] not in coverage.TERMINAL_HUNT_STATES | operations.OPEN_HUNT_STATES:
        review.update(status="waiting_for_initial_review", reason="Hunt is paused or its state is unknown.")
        return None
    if readiness["review_readiness"] != "ready_for_review":
        review.update(status="waiting_for_initial_review", reason=readiness["completion_reason"])
        return None
    # The single-hunt CLI resolves the question from the native collection record.
    # A reused hunt can belong to several groups with different questions.
    state_path = hunt_root / "state.json"
    saved = operations.read_json(state_path) if state_path.is_file() else {}
    if (not isinstance(saved, dict) or saved.get("hunt_id") != hunt_id
            or saved.get("investigation_id") != args.investigation_id
            or not saved.get("question") or saved["question"] != manifest.get("question")):
        review.update(status="scope_mismatch", reason="Saved hunt and Linux group have different review scopes.")
        return None
    review.update(status="initial_review_ready", reason="")
    task = {key: manifest[key] for key in ("task_mode", "response_depth") if manifest.get(key)}
    return update_arguments(args, hunt_id, task, group_artifacts, initial=True), ("initial", hunt_id)


def inspect_hunt(api, queries, args, hunt_id, group_artifacts, hunt_root: Path, baseline, *, linux_manifest=None):
    row = operations.query_single_hunt(queries, hunt_id)
    if not row or (row.get("hunt_id") or row.get("HuntId")) != hunt_id:
        raise ValueError(f"Exact hunt metadata unavailable for {hunt_id}.")
    flows = flow_runtime.enumerate_hunt_flows(
        queries, hunt_id, include_unidentified=True, diagnostic_cache=queries.diagnostic_cache,
    )
    summary = coverage.flow_summary(flows, baseline_client_ids=operations.baseline_roster_ids(baseline))
    execution = summary["host_execution"]
    view = {"hunt_id": hunt_id, "hunt_state": operations.normalize_hunt_state(row.get("state")),
            "host_execution": execution, "server_hunt_stats": operations.native_hunt_stats(row)}
    path = hunt_root / "analysis" / "hunt-analysis-state.json"
    if linux_manifest:
        from vraptor.hunt.command import validate_linux_member

        try:
            validate_linux_member(row, linux_manifest, group_artifacts)
        except RuntimeError as exc:
            view["review"] = {"status": "scope_mismatch", "reason": str(exc)[:512]}
            return view, None
    if not path.is_file():
        view["review"] = {"status": "full_review_required", "reason": "No accepted streaming checkpoint."}
        if linux_manifest and args.initial_review:
            return view, _initial_review(args, row, summary, baseline, linux_manifest, group_artifacts,
                                         hunt_root, view)
        return view, None
    state = operations.read_json(path)
    if not isinstance(state, dict) or state.get("scope_id") != hunt_id:
        view["review"] = {"status": "scope_mismatch", "reason": "Checkpoint does not identify this hunt."}
        return view, None
    positions = (state.get("inventory") or {}).get("source_positions") or {}
    if positions and not _positions_match(positions, api, hunt_id):
        view["review"] = {"status": "scope_mismatch", "reason": "Checkpoint belongs to another server, organization or hunt."}
        return view, None
    if linux_manifest and positions and positions.get("question") != linux_manifest.get("question"):
        view["review"] = {"status": "scope_mismatch", "reason": "Checkpoint and group questions differ."}
        return view, None
    _apply_positions(view, positions)
    recovery = hunt_recovery.status(state, path)
    if recovery.get("failure_stage") == "cumulative_synthesis":
        view["review"] = {"status": "synthesis_recovery_required", **recovery}
        return view, None
    selected = set(positions.get("selected_artifacts") or [])
    if group_artifacts and positions:
        available = operations.hunt_result_artifact_sources(row)
        requested = {source for artifact in group_artifacts
                     for source in operations.result_sources_for_artifact(artifact, available)}
        reviewed = {source for artifact in selected
                    for source in operations.result_sources_for_artifact(artifact, available)}
        if requested != reviewed:
            view["review"] = {"status": "scope_mismatch", "reason": "Saved review and group artifact selections differ."}
            return view, None
    try:
        changed = hunt_offsets.changed_sources(state, flows, org_id=api.org_id, hunt_id=hunt_id,
                                               selected=selected, server_identity=api.server_identity)
    except ValueError as exc:
        view["review"] = {"status": "full_review_required", "reason": str(exc)}
        return view, None
    view["review"] = {"status": "new_results" if changed else "up_to_date",
                      "checkpoint_coverage": recovery["checkpoint_coverage"], "verification": recovery["verification"],
                      "changed_sources": len(changed), "accepted_generation": (state.get("checkpoint") or {}).get("generation"),
                      "accepted_rows": (state.get("checkpoint") or {}).get("row_count")}
    if not changed:
        return view, None
    if reason := hunt_replay.hold_reason(state, method="update"):
        view["review"].update(status="automatic_replay_paused", reason=reason)
        return view, None
    work = (state.get("checkpoint", {}).get("generation"),
            tuple(sorted((item.source_id, item.watermark) for item in changed)))
    # Offsets identify result sources. The CLI selects native artifacts before
    # expanding each to the exact result sources compared above.
    return view, (update_arguments(args, hunt_id, state, group_artifacts or selected), work)


def _positions_match(positions, api, hunt_id):
    return isinstance(positions, dict) and (
        positions.get("hunt_id"), positions.get("org_id"), positions.get("server_identity")
    ) == (hunt_id, api.org_id, api.server_identity)


def _apply_positions(hunt_view, positions):
    diagnostic = (hunt_view.get("host_execution") or {}).get("flow_diagnostics") or {}
    diagnostics.apply_accepted_positions(diagnostic.get("sample") or [], positions)


def _updated_review(view, path, hunt_view, api):
    """Read the durable outcome even if the child exited after partial publication."""
    if not path.is_file():
        return
    state = operations.read_json(path)
    positions = (state.get("inventory") or {}).get("source_positions") or {}
    if state.get("scope_id") != hunt_view["hunt_id"] or not _positions_match(positions, api, hunt_view["hunt_id"]):
        view.update(status="scope_mismatch", reason="Checkpoint identity changed during review.")
        return
    _apply_positions(hunt_view, positions)
    info = hunt_recovery.status(state, path)
    view.update(info)
    if info.get("failure_stage") == "cumulative_synthesis":
        view["status"] = "synthesis_recovery_required"
    elif (view["status"] in {"reviewed", "review_incomplete"} and not info.get("failure_stage")
          and (info.get("accepted_review") or {}).get("generation") != view.get("accepted_generation")
          and (state.get("inventory", {}).get("source_positions") or {}).get("complete")):
        view["status"] = "reviewed"
    elif info.get("failure_stage") and view["status"] == "reviewed":
        view["status"] = "review_incomplete"
    view["accepted_rows"] = (state.get("checkpoint") or {}).get("row_count")
    view["accepted_generation"] = (state.get("checkpoint") or {}).get("generation")


@contextmanager
def _update_pool():
    cancelled = Event()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        try:
            yield pool, cancelled
        finally:
            cancelled.set()


def _review_before_deadline(argv, deadline, cancelled, initial_root=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0 or cancelled.is_set():
        return {"status": "deferred"}
    try:
        if initial_root:
            # The child takes the ordinary hunt writer lock itself. Reserve this first
            # pass before spawning so another monitor or a restart cannot repeat it.
            with checkpoint_lock.hunt_lock(initial_root):
                receipt = initial_root / "initial-review.json"
                if receipt.exists():
                    return {
                        "status": "initial_review_held",
                        "reason": "Initial review already requested. Check for an active writer before manual recovery.",
                        "command": shlex.join(["vraptor", *argv]),
                    }
                if any((initial_root / "analysis" / name).exists()
                       for name in ("hunt-analysis-state.json", "analysis-preparation.json")):
                    return {"status": "deferred"}
                operations.write_json(receipt, {"requested_at": now_utc(), "request_sha256": sha256_json(argv)})
        return dispatch_update(argv, remaining, cancelled)
    except checkpoint_lock.HuntPublicationBusy:
        return {"status": "review_in_progress"}
    except subprocess.TimeoutExpired:
        return {"status": "foreground_timeout"}
    except OSError as exc:
        return {"status": "review_failed", "reason": str(exc)[:512]}


def _drain(futures, views, held, hunts_root, api, *, wait=False):
    for hunt, (future, work, submitted_view) in list(futures.items()):
        if not wait and not future.done():
            continue
        review = dict(submitted_view)
        review.update(future.result())
        try:
            _updated_review(review, hunts_root / hunt / "analysis" / "hunt-analysis-state.json", views[hunt], api)
        except (OSError, ValueError) as exc:
            review.update(status="checkpoint_read_failed", reason=str(exc)[:512])
        views[hunt]["review"] = review
        held[hunt] = work, review
        del futures[hunt]


def command_monitor(args: argparse.Namespace, workflow) -> dict[str, Any]:
    root = workflow.resolve_case_root(args)
    selected, manifest = _selection(args, workflow, root)
    linux_manifest = manifest if manifest and manifest.get("target_os") == "linux" else None
    hunt_ids = list(selected)
    baselines = {h: workflow.load_cached_baseline(root, h, investigation_id=args.investigation_id)
                 for h in hunt_ids}
    resume = ["vraptor", "hunt", "monitor", *_connection_options(args)]
    if args.group:
        resume += ["--group", args.group]
    else:
        for h in hunt_ids:
            resume += ["--hunt-id", h]
    if args.status_only:
        resume.append("--status-only")
    if args.initial_review:
        resume.append("--initial-review")
    if linux_manifest:
        resume += ["--expected-group-sha256", sha256_json(manifest)]
    resume += ["--timeout-seconds", str(args.timeout_seconds)]
    deadline = time.monotonic() + (args.timeout_seconds or FOREGROUND_SECONDS)
    views, held, futures = {}, {}, {}
    hunts_root = workflow.resolved_hunts_root(args)
    idle_since = time.monotonic()
    wakeups = reconciliations = 0
    watcher_error = ""
    reason = "foreground_timeout"
    with workflow.VeloApiClient(workflow.resolve_api_client(args, args.investigation_id),
                                org_id=workflow.resolve_org_id(args)) as api, _update_pool() as (pool, cancelled):
        if linux_manifest and (
            not api.server_identity or not api.org_id
            or (manifest.get("server_identity"), manifest.get("org_id")) != (api.server_identity, api.org_id)
        ):
            raise ValueError("The saved Linux group belongs to another server or organization.")
        queries = _BudgetedQueries(api, deadline)
        while time.monotonic() < deadline:
            _drain(futures, views, held, hunts_root, api)
            for hunt in hunt_ids:
                try:
                    view, pending = inspect_hunt(api, queries, args, hunt, selected[hunt],
                                                 hunts_root / hunt, baselines[hunt],
                                                 linux_manifest=linux_manifest)
                except (OSError, ValueError, RuntimeError, grpc.RpcError) as exc:
                    view = {"hunt_id": hunt, "review": {"status": "inventory_failed", "reason": str(exc)[:512]}}
                    pending = None
                views[hunt] = view
                if hunt in futures:
                    view["review"]["status"] = "review_in_progress"
                elif pending and not args.status_only:
                    argv, work = pending
                    if hunt in held and held[hunt][0] == work:
                        view["review"].update(held[hunt][1])
                    else:
                        initial_root = hunts_root / hunt if work[0] == "initial" else None
                        future = pool.submit(_review_before_deadline, argv, deadline, cancelled, initial_root)
                        futures[hunt] = future, work, dict(view["review"])
                        view["review"]["status"] = "review_in_progress"
            progress = getattr(args, "_monitor_progress", None)
            if progress:
                for view in views.values():
                    progress(view)
            reconciliations += 1
            if not args.timeout_seconds:
                reason = "one_shot"
                break
            if all(v.get("hunt_state") in coverage.TERMINAL_HUNT_STATES and
                   not (v["host_execution"]["open_count"] or v["host_execution"]["unknown_count"])
                   for v in views.values()):
                if futures:
                    # The last client may have arrived during a preceding review.
                    # Reconcile once more after that review publishes its positions.
                    _drain(futures, views, held, hunts_root, api, wait=True)
                    continue
                reason = "hunts_terminal"
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            watch_left = WATCH_SECONDS - (time.monotonic() - idle_since)
            if watch_left > 0 and not watcher_error:
                wait = min(POLL_SECONDS, remaining, watch_left)
                started = time.monotonic()
                try:
                    event = wait_for_completion(api, hunt_ids, wait)
                except (grpc.RpcError, OSError, RuntimeError) as exc:
                    watcher_error = str(exc)[:512]
                    event = None
                if event:
                    wakeups += 1
                    idle_since = time.monotonic()
                # A closed stream may return immediately. Throttle repeated reconnects.
                elif not watcher_error:
                    idle = wait - (time.monotonic() - started)
                    if idle > 0:
                        time.sleep(idle)
            else:
                time.sleep(min(POLL_SECONDS, remaining))
        _drain(futures, views, held, hunts_root, api, wait=True)
        if getattr(args, "_monitor_progress", None):
            for view in views.values():
                args._monitor_progress(view)
    result = {"action": "hunt_monitor", "handoff_reason": reason, "reconciliations": reconciliations,
              "completion_wakeups": wakeups, "hunts": list(views.values()), "resume_command": shlex.join(resume)}
    if watcher_error:
        result["watcher_error"] = watcher_error
    for key in ("pending_artifacts", "inventory_gaps"):
        if manifest and manifest.get(key):
            result[key] = manifest[key]
    return result
