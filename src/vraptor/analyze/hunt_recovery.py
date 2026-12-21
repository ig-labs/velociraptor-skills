"""Recover a fully acquired hunt generation after cumulative synthesis fails."""

from __future__ import annotations

import copy
import json
import shlex
from collections.abc import Mapping
from pathlib import Path

from vraptor.analyze import flagged_items, synthesis, triage_assessment
from vraptor.common.clock import now_utc
from vraptor.hunt import coverage as hunt_coverage


def evidence_rows(result):
    for finding in result.get("findings") or ():
        yield from finding.get("evidence") or ()
    yield from (row for row in result.get("relevant_context") or () if isinstance(row, dict))
    yield from (row for row in result.get("investigative_leads") or () if isinstance(row, dict))


def failed_final_review(result):
    return (result.get("final_review") or {}).get("status") == "failed"


def restore_flagged_scope(result, *, directory, hunt_id, source_aliases, partition_id=None):
    """Resolve only redacted source metadata against the exact immutable item."""
    restored = False
    for row in evidence_rows(result):
        pointer = row.get("source") or {}
        if set(pointer) != {"flagged_item_id"}:
            continue
        item = flagged_items.load_item(directory, pointer["flagged_item_id"])
        scope = item["scope"]
        binding = source_aliases.get(scope.get("source_id")) or {}
        if (item["kind"] != "SUSPICIOUS" or item["ref"] != row["ref"]
                or scope.get("scope_type") != "hunt" or scope.get("hunt_id") != hunt_id
                or binding.get("alias") != scope.get("source_alias")
                or not binding or any(binding.get(key) != scope.get(key) for key in ("org_id", "artifact", "source"))
                or (row.get("artifact") and scope.get("artifact") != row["artifact"])
                or (partition_id is not None and scope.get("partition_id") != partition_id)):
            raise ValueError("Saved flagged item does not match the recovered hunt evidence")
        row["source"] = {key: scope[key] for key in (
            "scope_type", "scope_id", "hunt_id", "org_id", "client_id", "hostname", "fqdn",
            "flow_id", "artifact", "source", "source_id", "flow_source_id", "source_alias", "source_row_number",
        ) if key in scope}
        row["source"].update(pointer)
        native_fields = triage_assessment.native_scope_fields(item["evidence"])
        if native_fields:
            row["source"]["native_scope_fields"] = native_fields
        restored = True
    if restored:
        limit = ("Recovered evidence fields are checkpoint projections. Bound source and host/time fields "
                 "come from the referenced flagged items. Additional event details may be in the context ledger.")
        if limit not in result.setdefault("limitations", []):
            result["limitations"].append(limit)


def _base(state):
    checkpoint = state.get("checkpoint") or {}
    return {
        key: checkpoint.get(key)
        for key in ("generation", "accepted_fingerprint", "result_sha256", "row_count")
    }


def _analysis_inputs(state):
    return synthesis.fingerprint(
        {
            key: state.get(key)
            for key in (
                "question",
                "time_filter",
                "source_aliases",
                "task_mode",
                "response_depth",
            )
        }
    )


def make_record(
    state,
    *,
    run,
    inventory,
    method,
    row_count,
    artifacts,
    review_scope,
    target_execution,
    policy,
    limits,
    limits_identity,
    analyst_agent,
):
    payload = {
        **({"analysis_contract": run["analysis_contract"]} if "analysis_contract" in run else {}),
        "run_id": run["run_id"],
        "hunt_id": state["scope_id"],
        "analysis_id": state["analysis_id"],
        "base": _base(state),
        "input_identity": _analysis_inputs(state),
        "run_fingerprint": synthesis.fingerprint(run),
        "accepted_fingerprint": state["partial_candidates"]["accepted_fingerprint"],
        "inventory": inventory,
        "artifacts": list(artifacts),
        "method": method,
        "row_count": row_count,
        "review_scope": review_scope,
        "target_execution": target_execution,
        "artifact_policy": policy,
        "analysis_limits": limits,
        "analysis_limits_identity": limits_identity,
        "analyst_agent": analyst_agent,
    }
    return {"version": 1, "payload": payload, "sha256": synthesis.fingerprint(payload)}


def _published_target(target, inventory):
    """Old checkpoints could promote an all-terminal inventory with failed hosts."""
    execution = inventory.get("host_execution") or {}
    if target == "complete" and execution.get("denominator_basis") == "baseline_targets":
        return hunt_coverage.baseline_coverage(execution, inventory.get("hunt_state"))
    return target


def review_coverage(state: Mapping) -> dict:
    """Summarize the last published generation, independently of a newer failure."""
    checkpoint = state.get("checkpoint") or {}
    result = checkpoint.get("result") or {}
    inventory = state.get("inventory") or {}
    stage = state.get("synthesis") or {}
    status = stage.get("status", "unknown")
    final = (result.get("final_review") or {}).get("status", "unknown")
    if (stage.get("mode") == "none" or result.get("synthesis_mode") == "none"
            or result.get("review_status") == "not_requested" or status == "not_requested"):
        # Older checkpoints recorded successful candidate processing as synthesis.
        status = final = "not_requested"
    elif synthesis.preliminary_hunt_result(result):
        status = final = "unverified"
    elif final == "failed" or result.get("review_status") == "failed":
        final = "failed"
        if status == "complete":
            status = "failed"
    elif final == "complete" and (
        not verified_review(result)
        or status != "complete"
        or (checkpoint.get("result_sha256")
            and checkpoint["result_sha256"] != synthesis.fingerprint(result, ensure_ascii=False))
    ):
        final = "unverified"
    # Accepted input counts retain scoped row/group accounting across updates.
    # Do not use the latest attempted run's counters for the prior publication.
    counts = (checkpoint.get("accepted_result") or {}).get("coverage") or result.get("coverage") or {}
    coverage = state["coverage"] if isinstance(state.get("coverage"), Mapping) else {}
    target = _published_target(coverage.get("target_execution", "unknown"), inventory)
    overall = coverage.get("overall", "unknown")
    if overall == "complete" and (
        target not in {"complete", "not_assessed"} or final in {"unverified", "failed"}
    ):
        overall = "partial"
    return {
        "generation": checkpoint.get("generation"),
        "reported_result_rows": inventory.get("reported_result_rows"),
        "acquired_source_rows": checkpoint.get("row_count"),
        **{key: counts.get(key) for key in ("planned_rows", "reviewed_rows", "planned_chunks", "accepted_chunks")},
        "result_review": coverage.get("result_review", "unknown"),
        "time_filter": coverage.get("time_filter", (state.get("time_filter") or {}).get("coverage", "not_requested")),
        "target_execution": target,
        "overall": overall,
        "synthesis_status": status,
        "final_review_status": final,
        "caller_review_status": "unverified",
    }


def status(state: dict, path: Path) -> dict:
    checkpoint = state.get("checkpoint") or {}
    active = state.get("active_analysis") or {}
    stage = active.get("failure_stage", "") if active.get("status") == "failed" else ""
    record = (state.get("synthesis_recovery") or {}).get("payload") or {}
    inventory = record.get("inventory") or state.get("inventory") or {}
    command = ""
    if stage == "cumulative_synthesis" and state.get("partial_candidates"):
        args = ["vraptor", "summarize", "--checkpoint", str(path.resolve())]
        if record and record.get("run_id") == active.get("run_id"):
            args.append("--recover-hunt")
        command = shlex.join(args)
    published = review_coverage(state)
    return {
        "failure_stage": stage,
        "command": command,
        "checkpoint_coverage": published,
        "latest_collection": {
            "cutoff": active.get("server_cutoff")
            or inventory.get("terminal_observed_through"),
            "reported_rows": inventory.get("reported_result_rows")
            if record or not active
            else None,
        },
        "accepted_review": {
            "generation": checkpoint.get("generation"),
            "row_count": checkpoint.get("row_count"),
            "cutoff": (state.get("inventory") or {}).get("last_successful_check_at"),
        },
        "verification": "pending"
        if stage
        else (
            "verified"
            if published["final_review_status"] == "complete"
            else "unverified"
        ),
    }


def local_status(hunt_root: Path) -> dict:
    """Read the review's dated cutoff independently of the latest server status."""
    path = hunt_root / "analysis" / "hunt-analysis-state.json"
    if not path.exists():
        return {}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"verification": "unavailable"}
    if not isinstance(state, dict) or state.get("scope_id") != hunt_root.name:
        return {"verification": "unavailable"}
    return status(state, path)


def failure_summary(state, path):
    info = status(state, path)
    observed, accepted = info["latest_collection"], info["accepted_review"]
    return (
        f"Latest collection cutoff {observed['cutoff'] or 'unknown'} "
        f"({observed['reported_rows'] if observed['reported_rows'] is not None else 'unknown'} reported rows). "
        f"Last accepted review: {accepted['row_count'] or 0} rows. "
        f"Final verification pending.\n{info['command']}"
    )


def validate_pending(state, path):
    record = state.get("synthesis_recovery") or {}
    pending = record.get("payload") or {}
    active = state.get("active_analysis") or {}
    partial = state.get("partial_candidates") or {}
    if not pending:
        raise ValueError(
            "No publication-ready recovery record. Use ordinary summarize for a sidecar summary."
        )
    run = next(
        (
            item
            for item in reversed(state.get("runs") or [])
            if item.get("run_id") == pending.get("run_id")
        ),
        {},
    )
    if not (
        path.name == "hunt-analysis-state.json"
        and path.parent.name == "analysis"
        and state.get("scope_id") == pending.get("hunt_id") == path.parent.parent.name
        and state.get("analysis_id") == pending.get("analysis_id")
        and active.get("status") == "failed"
        and active.get("failure_stage") == "cumulative_synthesis"
        and active.get("run_id") == pending.get("run_id") == run.get("run_id")
        and run.get("status") == "failed"
        and run.get("failed_chunk_count") == 0
        and run.get("accepted_chunk_count") == run.get("emitted_chunk_count")
        and run.get("server_cutoff")
        == pending["inventory"].get("terminal_observed_through")
        and record.get("version") == 1
        and synthesis.fingerprint(pending) == record.get("sha256")
        and pending.get("base") == _base(state)
        and pending.get("input_identity") == _analysis_inputs(state)
        and pending.get("run_fingerprint") == synthesis.fingerprint(run)
        and pending.get("accepted_fingerprint") == partial.get("accepted_fingerprint")
        and synthesis.fingerprint(partial.get("accepted_result"))
        == partial.get("accepted_fingerprint")
    ):
        raise ValueError(
            "Hunt recovery identity, acquisition accounting or integrity validation failed"
        )
    return pending, run


def verified_review(result):
    return result.get("status") == "complete" and (result.get("final_review") or {}).get("status") == "complete"


def promote(state, path, result, *, analyst, question, stage_key=None):
    from vraptor.analyze import coordinator

    pending, failed_run = validate_pending(state, path)
    if not verified_review(result):
        return {"status": "verification_pending", **status(state, path)}
    generation = int((state.get("checkpoint") or {}).get("generation") or 0) + 1
    next_state = copy.deepcopy(state)
    next_state.update(
        {
            k: pending[k]
            for k in (
                "inventory",
                "review_scope",
                "artifact_policy",
                "analysis_limits",
                "analysis_limits_identity",
            )
        }
    )
    stamp = now_utc()
    target = _published_target(pending["target_execution"], pending["inventory"])
    time_filter = (state.get("time_filter") or {}).get("coverage", "not_requested")
    coverage = {
        "result_review": "complete",
        "target_execution": target,
        "time_filter": time_filter,
        "overall": "complete"
        if target in {"complete", "not_assessed"}
        and time_filter in {"complete", "not_requested"}
        else "partial",
    }
    contract = {"analysis_contract": pending["analysis_contract"]} if "analysis_contract" in pending else {}
    next_state.update(
        analysis_method=pending["method"],
        analyst_agent=pending["analyst_agent"],
        checkpoint={
            **contract,
            "generation": generation,
            "completed_at": stamp,
            "method": pending["method"],
            "artifacts": pending["artifacts"],
            "row_count": pending["row_count"],
            "last_update_row_count": failed_run["acquired_row_count"]
            if pending["method"] == "update"
            else 0,
            "result": {**result, **coordinator._hunt_assessment_decisions(
                [next_state["partial_candidates"]["accepted_result"]]
            )},
            **next_state.pop("partial_candidates"),
        },
        coverage=coverage,
        synthesis={
            "status": "complete",
            "completed_at": stamp,
            "failure_count": 0,
            "input_result_count": 1,
            "recovery_analyst": analyst,
            **({"stage_key": stage_key, "mode": "full", "model_required": True} if stage_key else {}),
        },
    )
    next_state.pop("active_analysis")
    next_state.pop("previous_failed_attempt", None)
    next_state.pop("synthesis_recovery")
    # Summary recovery has only compact candidate evidence for this generation.
    # Supplemental evidence and partition ledgers belong to their original run.
    for key in (
        "finding_evidence_file",
        "detectraptor_stack",
        "detectraptor_recovery",
        "synthesis_cache",
    ):
        next_state.pop(key, None)
    recovered = next(
        r for r in reversed(next_state["runs"]) if r["run_id"] == pending["run_id"]
    )
    for key in ("failure_stage", "failure_reason", "resumable"):
        recovered.pop(key, None)
    recovered.update(
        status="complete",
        synthesis_status="complete",
        completed_at=stamp,
        recovered_from="cumulative_synthesis",
    )
    coordinator.compact_persisted_evidence(next_state)
    coordinator._verify_hunt_publication_state(
        next_state,
        {
            "analysis_method": pending["method"],
            "run_id": pending["run_id"],
            "synthesis_status": "complete",
            "accounted_row_count": recovered["acquired_row_count"],
            "reviewed_row_count": recovered["model_input_row_count"],
            **{
                k: recovered[k]
                for k in (
                    "emitted_chunk_count",
                    "accepted_chunk_count",
                    "failed_chunk_count",
                )
            },
            "status": coverage["overall"],
            "result_review_coverage": "complete",
            "target_execution_coverage": target,
        },
        debug_validation=False,
    )
    receipt = {
        **contract,
        "status": "published",
        "run_id": pending["run_id"],
        "generation": generation,
        "candidate_fingerprint": pending["accepted_fingerprint"],
    }
    # The verified checkpoint is the commit point. Repeating recovery repairs a
    # missing report if the process stopped between the two atomic replacements.
    next_state["synthesis_recovery_receipt"] = receipt
    coordinator.write_state(path, next_state)
    render_committed(next_state, path, question)
    return {**receipt, **status(next_state, path)}


def demoted_review(state):
    """Recognize older zero-row updates that mislabeled a retained verified review."""
    previous = state.get("synthesis") or {}
    checkpoint = state.get("checkpoint") or {}
    receipt = state.get("synthesis_recovery_receipt") or {}
    result = checkpoint.get("result") or {}
    return bool(
        receipt.get("status") == "published"
        and previous.get("model_required") is False
        and previous.get("mode") == "full"
        and checkpoint.get("method") == "update"
        and checkpoint.get("last_update_row_count") == 0
        and 0 < (receipt.get("generation") or 0) < (checkpoint.get("generation") or 0)
        and receipt.get("candidate_fingerprint") == checkpoint.get("accepted_fingerprint")
        and verified_review(result)
        and checkpoint.get("result_sha256") == synthesis.fingerprint(result, ensure_ascii=False)
    )


def validate_committed(state, *, require_idle=True):
    checkpoint = state.get("checkpoint") or {}
    receipt = state.get("synthesis_recovery_receipt") or {}
    if not (
        receipt
        and (not require_idle or not state.get("active_analysis"))
        and receipt.get("generation") == checkpoint.get("generation")
        and receipt.get("candidate_fingerprint")
        == checkpoint.get("accepted_fingerprint")
        and verified_review(checkpoint.get("result") or {})
        and synthesis.fingerprint(checkpoint.get("accepted_result"))
        == receipt["candidate_fingerprint"]
        and checkpoint.get("result_sha256")
        == synthesis.fingerprint(checkpoint["result"], ensure_ascii=False)
    ):
        raise ValueError(
            "No verified recovered generation available for report publication"
        )


def render_committed(state, path, question):
    from vraptor.analyze import coordinator

    if (path.name != "hunt-analysis-state.json" or path.parent.name != "analysis"
            or state.get("scope_id") != path.parent.parent.name):
        raise ValueError("No verified recovered generation available for report publication")
    validate_committed(state)
    return coordinator._write_canonical_hunt_report(
        path.parent.parent,
        question=question,
        flow_state=state,
        specialized_state=state.get("specialized_analysis") or {},
    )
