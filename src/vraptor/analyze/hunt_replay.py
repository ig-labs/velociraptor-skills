"""Plan a retry from local receipts. Only replay against live rows proves reuse."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
import json
from pathlib import Path
import re

from vraptor.analyze import recovery
from vraptor.common.hashing import sha256_json
from vraptor.logging import operations

_automatic = ContextVar("automatic_hunt_analysis", default=False)


@contextmanager
def automatic_analysis():
    """Mark planner-initiated work without changing explicit CLI replay semantics."""
    token = _automatic.set(True)
    try:
        yield
    finally:
        _automatic.reset(token)


def _count(record, field):
    value = record.get(field)
    return value if type(value) is int and value >= 0 else 0


def _failure_history(state):
    """One analysis identity, method and time scope. Stop at the last success."""
    active = state.get("active_analysis") or {}
    if active.get("status") not in ("failed", "interrupted"):
        return []
    history = [active]
    if "previous_failed_attempt" in state:
        previous = state["previous_failed_attempt"]
        if (isinstance(previous, dict) and previous.get("status") in ("failed", "interrupted")
                and previous.get("method") == active.get("method")
                and previous.get("time_scope") == active.get("time_scope")):
            history.append(previous)
        return history
    for run in reversed(state.get("runs") or []):
        if not isinstance(run, dict):
            break
        if run.get("run_id") and run["run_id"] == active.get("run_id"):
            history[0] = {**run, **active}
            continue
        if (run.get("status") not in ("failed", "interrupted")
                or run.get("method") != active.get("method")
                or run.get("time_scope") != active.get("time_scope")):
            break
        history.append(run)
    return history


def _failure_count(history):
    if len(history) == 2:
        return 1 + max(1, _count(history[1], "consecutive_failures"))
    return len(history)


def begin_attempt(state):
    """Keep one comparison even when the server cutoff and run ID repeat."""
    history = _failure_history(state)
    previous = {}
    if history:
        last = history[0]
        previous = {k: last[k] for k in (
            "method", "time_scope", "status", "failure_stage", "acquired_row_count",
            "accepted_chunk_count", "completed_partition_count", "failed_chunk_count",
        ) if k in last}
        previous["completed_batches"] = _completed_batches(last)
        previous["consecutive_failures"] = _failure_count(history)
    state["previous_failed_attempt"] = previous


def _completed_batches(record):
    discovery = record.get("discovery")
    return _count(discovery if isinstance(discovery, dict) else record, "completed_batches")


def _stalled(history):
    if len(history) < 2:
        return False
    current, previous = history[:2]
    if not current.get("failure_stage") or current["failure_stage"] != previous.get("failure_stage"):
        return False
    if _completed_batches(current) > _completed_batches(previous):
        return False
    # Growth in any dimension can justify further automatic work. A shrinking
    # prefix on successive failed reads is not progress.
    for key in ("acquired_row_count", "accepted_chunk_count", "completed_partition_count"):
        if _count(current, key) > _count(previous, key):
            return False
    return _count(current, "failed_chunk_count") >= _count(previous, "failed_chunk_count")


def hold_reason(state, *, method):
    history = _failure_history(state)
    if not history or history[0].get("method") != method:
        return ""
    if history[0].get("failure_stage") == "cumulative_synthesis" and state.get("partial_candidates"):
        return "Saved candidates are available. Inspect synthesis recovery before another automatic acquisition."
    if _stalled(history):
        return ("Automatic replay paused after consecutive failures without progress. "
                "Inspect reports hunts, resolve the failure and run an explicit existing-evidence analysis.")
    return ""


def check_automatic(state, *, method):
    if _automatic.get() and (reason := hold_reason(state, method=method)):
        raise RuntimeError(reason)


def usage():
    """Only numeric counters for this analysis, excluding earlier work in the command."""
    session = operations.current_session()
    if session is None:
        return {}
    summary = session.token_usage_summary()
    return {k: _count(summary, k) for k in ("attempts", "total_tokens", "unavailable_requests")}


def usage_since(start):
    if not start:
        return {}
    current = usage()
    return {k: max(0, current[k] - start[k]) for k in current}


def _receipt_kinds(state, root):
    for key, folder, generation in (
        ("streaming_chunk_recovery", "streaming-chunk-recovery", "generation"),
        ("detectraptor_recovery", "detectraptor-chunk-recovery", "chunk_generation"),
    ):
        entry = state.get(key) or {}
        if not isinstance(entry, dict) or not entry.get("contract_sha256") or not entry.get(generation):
            continue
        digest = sha256_json([entry["contract_sha256"], entry[generation]], ensure_ascii=False)
        directory = root / folder / digest
        if directory.parent.is_symlink() or directory.is_symlink() or not directory.is_dir():
            continue
        # The detection generation has one subdirectory per partition.
        stores = [directory] if key == "streaming_chunk_recovery" else directory.iterdir()
        for store in stores:
            if store.is_symlink() or not store.is_dir() or not re.fullmatch("[a-f0-9]{64}", store.name):
                continue
            identity = recovery.ChunkStore(store).identity
            for path in store.glob("*.json"):
                if path.is_symlink() or not path.is_file() or not re.fullmatch("[a-f0-9]{64}", path.stem):
                    continue
                try:
                    receipt = json.loads(path.read_bytes())
                    item = receipt["accepted"][path.stem]
                    result = item["result"]
                    if (receipt["identity"] != identity or receipt["schema_version"] != 1
                            or not isinstance(result, dict) or item["result_sha256"] != recovery.fingerprint(result)
                            or not re.fullmatch("[a-f0-9]{64}", item["input_sha256"])):
                        yield "invalid"
                    elif "triage_items" in result:
                        yield "triage"
                    elif "assessment_text" in result:
                        yield "assessment"
                    else:
                        yield "worker"
                except (OSError, ValueError, KeyError, TypeError):
                    yield "invalid"


def estimate(state: dict, checkpoint_path: Path) -> dict:
    """Report the observed prefix and a same-volume replay scenario, never a bill or budget."""
    history = _failure_history(state)
    if not history:
        return {}
    last = history[0]
    counts = Counter(_receipt_kinds(state, checkpoint_path.parent))
    prior = last.get("attempt_usage") or {}
    accepted = _count(last, "accepted_chunk_count")
    # One generic chunk can have any number of assessment receipts. Never
    # count them as independently reusable chunks or add uncached to accepted.
    candidates = counts["worker"] + counts["triage"]
    review = last.get("streaming_chunk_review") or {}
    stages = review.get("stage_recovery") or {}
    return {
        "previous_accepted_chunks": accepted,
        "previous_emitted_chunks": _count(last, "emitted_chunk_count"),
        "previous_review": {
            key: _count(review, key) for key in (
                "reused_chunk_count", "newly_accepted_chunk_count", "uncached_chunk_count",
                "failed_chunk_count", "waived_chunk_count",
            ) if key in review
        },
        "previous_stage_lookups": {
            key: _count(stages, key) for stage in ("triage", "assessment")
            for kind in ("reused", "changed", "missing", "invalid", "uncached")
            if (key := f"{stage}_{kind}") in stages
        },
        "prefix_reuse": {
            "possible_accepted_chunks": [0, min(accepted, candidates)],
            "minimum_without_chunk_receipt": max(0, accepted - candidates),
            "changed_inputs": None,
            "unread_rows": last.get("unread_row_count"),
        },
        "triage_receipts": counts["triage"],
        "assessment_receipts": counts["assessment"],
        "worker_receipts": counts["worker"],
        "invalid_receipts": counts["invalid"],
        "consecutive_failures": _failure_count(history),
        "unchanged_progress": _stalled(history),
        "automatic_hold": hold_reason(state, method=last.get("method")),
        "same_volume_scenario": {
            "model_calls": [0, prior["attempts"]] if "attempts" in prior else None,
            "known_tokens": [0, prior["total_tokens"]] if "total_tokens" in prior else None,
            "unreported_requests": prior.get("unavailable_requests"),
            "basis": "Full reuse to repeat of prior observed usage. Changed inputs, retries and unread work can add cost.",
        },
        "validation": "Receipt counts only. Recheck source rows, policy and rendered inputs before reuse.",
    }
