"""Reassess only failed saved hunt packets and build a separate candidate file."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from vraptor.agent.factory import create_agent_runner
from vraptor.analyze import (
    assessment_inputs, assessment_join, coordinator, host, limits,
    model_options, recovery, runtime, synthesis, triage_assessment, triage_mode,
)
from vraptor.artifacts import policy, profiles
from vraptor.common import atomic_io
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_file
from vraptor.hunt.checkpoint_lock import hunt_lock
from vraptor.logging import operations
from vraptor.paths import add_case_root_arg, resolve_case_root
from vraptor.resources import repository_root


def _ordered(row, order, path=""):
    # Flag files are key sorted. Hints may restore ordering only. Unknown
    # fields stay in the prompt and the original ledger hash must match.
    if not isinstance(row, dict):
        return row
    keys = dict.fromkeys([*order.get(path, []), *row])
    return {k: _ordered(row[k], order, f"{path}.{k}" if path else k) for k in keys if k in row}


def _project(native, artifact, alias, profile):
    # These are raw items, not the live VQL projection. A live alias like
    # "Detection.Name AS Detection" can collide with the native parent object.
    fields = profiles.analysis_fields(profile)
    projected = host.triage_projection_rows([dict(r) for r in native.values()], fields, [])
    # Preserve the actual, potentially sparse references of the retained flags.
    for ref, row in zip(native, projected, strict=True):
        row[host.SOURCE_ROW_NUMBER_FIELD] = int(ref.split("-R")[1])
    rows, _ = host.project_rows(
        projected, source_alias=alias, artifact=artifact,
        component="hunt_results", flow_id="", preferred_fields=fields, field_sources=host.profile_field_sources(profile),
    )
    return {row["_SourceRef"]: row for row in rows}


def _prepare(part, question, budget, order, profile):
    items = part["items"]
    flags = [{k: i[k] for k in ("kind", "ref", "notes")} for i in items]
    native = {i["ref"]: _ordered(i["evidence"], order) for i in items}
    provenance = {i["ref"]: {**i["scope"], "flagged_item_id": i["item_id"]} for i in items}
    source_rows = _project(native, part["artifact"], items[0]["scope"]["source_alias"], profile)
    task_id = "artifact-task-" + part["chunk_id"]
    chunk = dict(task_id=task_id, artifact=part["artifact"], row_count=len(items), row_start=0,
                 row_end=len(items), task_chunk_index=0, task_chunk_count=1)
    plan = {**coordinator.streaming_objectives(), "analysis_limits": budget.as_dict()}
    scope_fields = {}
    kwargs = dict(chunk=chunk, plan=plan, question=question, source_rows=source_rows,
                  flags=flags, task_id=task_id + "-chunk-0", native=native,
                  bound_provenance=provenance, scope_fields=scope_fields)
    original = triage_assessment.make_tasks(**kwargs)
    if len(original) != 1 or recovery.fingerprint(original[0].prompt) != part["ledger_input_sha256"]:
        raise ValueError(f"Cannot verify original single assessment packet for {part['chunk_id']}. "
                         "Check native field order and the original analysis configuration.")
    # Limit the number of individual decisions that can fail together.
    envelope = plan["analysis_limits"]
    envelope["maximum_analysis_item_rows"] = min(32, envelope["maximum_analysis_item_rows"])
    tasks = triage_assessment.make_tasks(**kwargs)
    if [r for t in tasks for r in t.metadata["assessment_refs"]] != list(native):
        raise ValueError("Recovery packets changed the assessment scope")
    return dict(tasks=tasks, chunk=chunk, flags=flags, source_rows=source_rows,
                scope_fields=scope_fields, provenance=provenance, plan=plan)


def _combine(part, work, packets, question):
    worker = triage_assessment.combine(
        chunk=work["chunk"], flags=work["flags"], source_rows=work["source_rows"],
        results=[packets[t.task_id] for t in work["tasks"]],
    )
    result = runtime._direct_artifact_result(task=work["chunk"], worker=worker)
    result["question"] = question
    coordinator._add_provenance(result, work["provenance"])
    if assessment_join.decision_refs(result) != set(work["provenance"]):
        raise ValueError("Assessment did not reconcile to the retained flags")
    # The parent covers all source rows via its verified original triage
    # receipt plus a decision for every retained flag. No invented rows.
    result["coverage"].update(planned_rows=part["row_count"], reviewed_rows=part["row_count"])
    return result


async def _assess(works, spec, budget):
    requests = {t.task_id: w for w in works for t in w["tasks"]}
    tasks = [t for w in works for t in w["tasks"]]

    def validate(task, text):
        work = requests[task.task_id]
        return triage_assessment.validate(task, text, chunk=work["chunk"],
                                          source_rows=work["source_rows"], scope_fields=work["scope_fields"])

    def progress(event):
        if event.get("status") in ("accepted", "retrying", "failed"):
            print(event["task_id"], event["status"], file=sys.stderr, flush=True)

    runner = create_agent_runner(spec, limits=budget.runtime_limits(), persist_runtime_files=False)
    try:
        with TemporaryDirectory(prefix="vraptor-assessment-") as scratch:
            packets, records = await runtime._validated_pool_async(
                tasks, max_concurrency=spec.max_concurrency,
                execute=lambda task: runner.run(task, workdir=Path(scratch), output_dir=Path(scratch)),
                validate=validate, on_progress=progress, correction_attempts=budget.validation_correction_attempts,
                retry_prompt_error=lambda prompt: runtime._stage_input_error(prompt, plan=works[0]["plan"]),
            )
    finally:
        await runner.close()
    if set(packets) != set(requests):
        raise RuntimeError(f"Validated {len(packets)} of {len(tasks)} packets. No joined review written.")
    return packets, [recovery.task_diagnostics(records[t.task_id]) for t in tasks]


def _run(path, args):
    digest = sha256_file(path)
    ledger = path.parents[3] / "hunt-failed-chunks.json"
    ledger_digest = sha256_file(ledger)
    state, accepted, parts = assessment_inputs.load_inputs(path, args.chunk)
    question = accepted["question"]
    prior = assessment_join.decision_refs(accepted)
    execution, budgets = model_options.resolve(args, allow_missing_credentials=not args.execute)
    spec = limits.execution_for_stage(execution, "assessment")
    budget = budgets.with_routes(execution).for_route("reasoning")
    profile = coordinator._profile_for_artifact(parts[0]["artifact"], policy.load_artifact_policy().profiles)
    works = [_prepare(p, question, budget, args.field_order, profile) for p in parts]
    receipt = {
        "checkpoint": str(path), "checkpoint_sha256": digest, "failure_ledger_sha256": ledger_digest,
        "run_id": state["active_analysis"]["run_id"], "server_cutoff": state["active_analysis"]["server_cutoff"],
        "accepted_fingerprint": state["partial_candidates"]["accepted_fingerprint"],
        "reused_groups": len(accepted["groups"]), "reused_decisions": len(prior),
        "reused_rows": accepted["coverage"]["reviewed_rows"], "triage_calls": 0,
        "assessment_profile": spec.route.execution_profile, "assessment_identity": spec.route.identity(),
        "chunks": [{**{k: p[k] for k in ("chunk_id", "ordinal", "artifact", "row_count", "first_reference",
                                           "last_reference", "slot", "triage_digest", "ledger_input_sha256")},
                    "flags": len(p["items"]), "packets": len(w["tasks"])} for p, w in zip(parts, works, strict=True)],
    }
    if not args.execute:
        return {"status": "verified_plan", "model_calls": 0, **receipt}
    directory = path.parent / "assessment-recovery"
    if directory.exists() or directory.is_symlink():
        raise ValueError(f"Recovery already exists. Inspect {directory} before retrying.")
    receipt.update(started_at=now_utc(), operation_id=operations.current_operation_id())
    packets, diagnostics = asyncio.run(_assess(works, spec, budget))
    results = [_combine(p, w, packets, question) for p, w in zip(parts, works, strict=True)]
    joined = assessment_join.join(accepted, results)
    total = len(assessment_join.decision_refs(joined))
    if total != len(prior) + sum(len(p["items"]) for p in parts):
        raise ValueError("Joined flag decisions do not reconcile")
    if (sha256_file(path) != digest or sha256_file(ledger) != ledger_digest
            or assessment_inputs.load_inputs(path, args.chunk)[2] != parts):
        raise ValueError("Archived assessment inputs changed during review")
    receipt.update(completed_at=now_utc(), tasks=diagnostics, total_decisions=total)
    sidecar = {
        **{k: state[k] for k in ("scope_type", "scope_id", "time_filter", "source_aliases", "task_mode", "response_depth")},
        "assessment_recovery": receipt, "synthesis": {"verification_required": True},
        "checkpoint": {"accepted_fingerprint": synthesis.fingerprint(joined), "analysis_contract": triage_mode.P2,
                       "accepted_result": joined},
    }
    output = directory / "joined-candidates.json"
    directory.mkdir(mode=0o700)
    atomic_io.write_json_atomic(output, sidecar, sort_keys=True)
    return {"status": "pending_synthesis", "path": str(output), "coverage": joined["coverage"],
            "candidates": len(joined["findings"]), "decisions": total,
            "assessment_calls": sum(t["attempts"] for t in diagnostics), "triage_calls": 0}


def main(argv):
    parser = argparse.ArgumentParser(prog="vraptor reassess failed-chunks", description=__doc__)
    parser.add_argument("--checkpoint", type=Path, required=True, help="Archived streaming hunt checkpoint")
    parser.add_argument("--chunk", action="append", required=True, help="Repeat for every failed assessment chunk ID")
    parser.add_argument("--field-order", type=json.loads, default={},
                        help='Original field ordering as JSON mapping nested paths to key lists. Use "" for the root.')
    parser.add_argument("--execute", action="store_true", help="Run verified assessments. Default only checks inputs.")
    parser.add_argument("--id", dest="investigation_id", required=True)
    parser.add_argument("--server-profile")
    add_case_root_arg(parser)
    model_options.add_arguments(parser)
    args = parser.parse_args(argv)
    if not isinstance(args.field_order, dict) or not all(
        isinstance(keys, list) and all(isinstance(key, str) for key in keys) for keys in args.field_order.values()
    ):
        parser.error("Expected a JSON object of ordered field names")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", args.investigation_id):
        parser.error("Expected an exact case ID")
    path = args.checkpoint.expanduser().resolve(strict=True)
    root = resolve_case_root(args.case_root, repository_root())
    if len(path.parents) < 7 or path.parents[5] != (root / args.investigation_id / "hunts").resolve():
        parser.error("Archived checkpoint does not belong to this case")
    operations.bind_case(root, args.investigation_id)
    with hunt_lock(path.parents[4]):
        result = _run(path, args)
    print(json.dumps(result, indent=2))
    return 0
