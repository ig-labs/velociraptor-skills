"""Read-only validation of an archived, single-source hunt assessment join.

Receipts prove membership in a saved generation. They cannot establish that
the live source is unchanged or advance the live hunt cursor.
"""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re

from vraptor.analyze import (
    assessment_join, flagged_items, flow, hunt_recovery, recovery, references,
    synthesis, time_scope, triage_assessment, triage_mode,
)
from vraptor.common.hashing import sha256_bytes, sha256_json


def _require(ok, reason):
    if not ok:
        raise ValueError(f"Cannot join saved assessments: {reason}")


def _read(path):
    _require(path.is_file() and path.resolve() == path, "missing file or redirected path")
    raw = path.read_bytes()
    return json.loads(raw, object_pairs_hook=flagged_items._unique_keys), sha256_bytes(raw)


def _source(saved, run):
    (source_id, source), = saved["source_aliases"].items()
    hunt = saved["scope_id"]
    fields = {k: source[k] for k in ("org_id", "client_id", "flow_id", "artifact", "source")}
    _require(source["scope_type"] == "hunt" and source["scope_id"] == source["hunt_id"] == source["flow_id"] == hunt
             and source["source"] == "hunt_results" and source["client_id"] == ""
             and source["flow_source_id"] == flow.source_identifier(**fields)
             and source_id == source["source_id"] == references.evidence_source_id(
                 scope_type="hunt", scope_id=hunt, **fields), "source identity mismatch")
    window = saved["time_filter"]
    scope = time_scope.TimeScope.from_values(after=window["time_after"], before=window["time_before"],
                                             roles=window["requested_time_fields"])
    _require(run["time_scope"] == scope.canonical() and window["mode"] == scope.mode, "time scope mismatch")
    if not scope.bounded:
        return source, None
    artifact = source["artifact"]
    spec = window["resolved_artifacts"][artifact]
    resolved = time_scope.ResolvedTimeScope(artifact, scope, tuple(spec["roles"]), spec["expressions"], spec["semantics"])
    _require(window["coverage"] == "complete" and window["filtered_artifacts"] == [artifact]
             and resolved.predicate() == spec["predicate"], "incomplete time filter")
    return source, resolved


def _check_counts(saved, run, accepted, chunks, artifact):
    active = saved["active_analysis"]
    groups = accepted["groups"]
    sizes = Counter()
    for group in groups:
        counts = group["coverage"]
        size = counts["reviewed_rows"]
        _require(group["status"] == "complete" and group["artifact"] == artifact
                 and counts["accepted_chunks"] == counts["planned_chunks"] == 1
                 and size == counts["planned_rows"] and size > 0, "incomplete accepted group")
        sizes[size] += 1
    reviewed = sum(size * count for size, count in sizes.items())
    rows = run["acquired_row_count"]
    planned = len(groups) + len(chunks)
    coverage = accepted["coverage"]
    _require(groups and coverage["accepted_chunks"] == len(groups) and coverage["reviewed_rows"] == reviewed
             and coverage["planned_chunks"] == planned and coverage["planned_rows"] == coverage["acquired_source_rows"] == rows
             and sum(g["candidate_count"] for g in groups) == len(accepted["findings"]), "accepted totals mismatch")
    expected = dict(method="full", status="failed", failure_stage="chunk_analysis", source_exhausted=True,
                    unread_row_count=0, abandoned_chunk_count=0, outstanding_chunk_count=len(chunks),
                    failed_chunk_count=len(chunks), accepted_chunk_count=len(groups), reviewed_row_count=reviewed,
                    acquired_row_count=rows, acquired_unreviewed_row_count=rows - reviewed,
                    planned_chunk_count=planned, emitted_chunk_count=planned, completed_chunk_count=planned,
                    time_scope=run["time_scope"], server_cutoff=run["server_cutoff"])
    _require(all(data.get(k) == v for data in (run, active) for k, v in expected.items())
             and run["accounted_row_count"] == run["model_input_row_count"] == rows
             and not run.get("detectraptor_evtx_detection_partitions")
             and run["streaming_chunk_review"]["waived_chunk_count"] == 0, "unsupported or incomplete run")
    return sizes


def _failures(root, source, run, chunks):
    ledger_path = root / "hunt-failed-chunks.json"
    _require(run["failed_chunks_file"] == str(ledger_path), "wrong failure ledger")
    ledger, _ = _read(ledger_path)
    failures = [m for m in run["chunk_attempt_failures"] if m["status"] == "failed"]
    requested = sorted(chunks)
    _require(ledger["schema_version"] == 1 and ledger["scope"] == {
        "kind": "hunt", "hunt_id": source["hunt_id"], "org_id": source["org_id"],
    } and requested and requested == sorted(set(chunks)) == sorted(run["failed_chunk_ids"])
             == sorted(m["chunk_id"] for m in failures)
             == sorted(k for k, v in ledger["chunks"].items() if v["status"] == "failed"),
             "select exactly the outstanding failed chunks")
    selected = {}
    for manifest in failures:
        cid = manifest["chunk_id"]
        entry = ledger["chunks"][cid]
        inputs = entry["inputs"]
        _require(manifest["failure_type"] == "assessment_failed" and entry["stage"] == "assessment"
                 and entry["chunk_id"] == cid and entry["hunt_id"] == source["hunt_id"]
                 and entry["artifact"] == manifest["artifact"] == source["artifact"]
                 and entry["last_failed_at"] == run["completed_at"]
                 and entry["task_id"] == f"artifact-task-{cid}-chunk-0-assessment-1"
                 and inputs["row_count"] == manifest["row_count"] > 0
                 and re.fullmatch("[a-f0-9]{64}", inputs["input_sha256"]), "failed assessment identity mismatch")
        selected[manifest["ordinal"]] = (manifest, inputs)
    _require(len(selected) == len(chunks) and sum(m["row_count"] for m in failures) == run["acquired_unreviewed_row_count"],
             "failed row totals mismatch")
    return selected


def _slots(source, sizes, failures, store):
    """Groups were stored by chunk ID, not ordinal. Reconstruct the exact
    contiguous source ranges from their lengths and the ordered-ref hashes.
    """
    slots = {path.stem for path in store.directory.glob("*.json")}
    count = sizes.total() + len(failures)
    _require(len(slots) == count, "unexpected generation receipt count")
    first = 1
    for ordinal in range(count):
        failed = failures.get(ordinal)
        matches = []
        for length in ([failed[0]["row_count"]] if failed else sizes):
            refs = [f"{source['alias']}-R{i}" for i in range(first, first + length)]
            key = recovery.fingerprint(["hunt-triage-v1", {}, source["artifact"], refs])
            if key in slots:
                matches.append((key, refs))
        _require(len(matches) == 1, f"missing or ambiguous triage slot at ordinal {ordinal}")
        key, refs = matches[0]
        slots.remove(key)
        if failed:
            manifest, _ = failed
            _require((refs[0], refs[-1]) == (manifest["first_reference"], manifest["last_reference"]),
                     "failed source range mismatch")
        else:
            sizes[len(refs)] -= 1
            if not sizes[len(refs)]:
                del sizes[len(refs)]
        first += len(refs)
        yield key, set(refs), failed


def _load(path, chunks):
    saved, _ = _read(path)
    active = saved["active_analysis"]
    root = path.parents[3]
    _require(root.name == "analysis" and root.parent.name == saved["scope_id"] and root.parent.parent.name == "hunts"
             and path.parts[-4:] == ("runs", saved["analysis_id"], active["run_id"], "hunt-analysis-state.json")
             and saved["scope_type"] == "hunt" and saved["schema_version"] == flow.SCHEMA_VERSION,
             "expected an archived hunt checkpoint")
    run, = (r for r in saved["runs"] if r["run_id"] == active["run_id"])
    partial = saved["partial_candidates"]
    accepted = synthesis.hunt_checkpoint_input(partial)
    source, window = _source(saved, run)
    flags = root / "flagged-items"
    _require(run["flagged_items_dir"] == saved["flagged_items_dir"] == str(flags)
             and run["analysis_contract"] == partial["analysis_contract"] == triage_mode.P2
             and accepted["assessment_contract"] == triage_assessment.ASSESSMENT_CONTRACT
             and accepted["result_role"] == "preliminary_candidates", "unsupported assessment contract or flag directory")
    sizes = _check_counts(saved, run, accepted, chunks, source["artifact"])
    failures = _failures(root, source, run, chunks)
    generation = saved["streaming_chunk_recovery"]
    _require(generation["method"] == "full" and re.fullmatch("[0-9a-f]{64}", generation["contract_sha256"])
             and re.fullmatch("[0-9a-f]{32}", generation["generation"]), "invalid generation")
    key = sha256_json([generation["contract_sha256"], generation["generation"]], ensure_ascii=False)
    store = recovery.ChunkStore(root / "streaming-chunk-recovery" / key)
    hunt_recovery.restore_flagged_scope(accepted, directory=flags, hunt_id=saved["scope_id"],
                                        source_aliases=saved["source_aliases"])
    citations = {}
    for row in hunt_recovery.evidence_rows(accepted):
        citations.setdefault(row["ref"], []).append(row["source"])
    decided = assessment_join.decision_refs(accepted)
    prior, pending = set(), []
    for slot, refs, failed in _slots(source, sizes, failures, store):
        receipt, digest = _read(store.directory / f"{slot}.json")
        record = receipt["accepted"][slot]
        result = record["result"]
        _require(receipt["identity"] == store.identity and receipt["schema_version"] == 1
                 and set(receipt["accepted"]) == {slot} and record["result_sha256"] == recovery.fingerprint(result)
                 and re.fullmatch("[0-9a-f]{64}", record["input_sha256"])
                 and isinstance(result["triage_items"], list), "invalid triage receipt")
        items = []
        for item_id in result["triage_items"]:
            item = flagged_items.load_item(flags, item_id)
            scope, ref, evidence = item["scope"], item["ref"], item["evidence"]
            _require(ref in refs and item["question"] == accepted["question"] and not scope.get("partition_id")
                     and scope["source_alias"] == source["alias"] and evidence
                     and all(scope[k] == source[k] for k in (
                         "source_id", "scope_type", "scope_id", "hunt_id", "org_id", "artifact", "source", "flow_source_id"))
                     and scope["client_id"] == evidence["ClientId"] and scope["flow_id"] == evidence["FlowId"]
                     and (window is None or window.includes(evidence)), "unbound or repeated flagged item")
            refs.remove(ref)
            if failed:
                items.append(item)
            else:
                prior.add(ref)
                for pointer in citations.pop(ref, []):
                    _require(pointer["flagged_item_id"] == item_id and all(pointer[k] == scope[k] for k in (
                        "source_id", "source_row_number", "hunt_id", "client_id", "flow_id", "artifact")),
                        "accepted evidence points to another flagged item")
        if failed:
            manifest, inputs = failed
            _require(items and (items[0]["ref"], items[-1]["ref"]) == (inputs["first_reference"], inputs["last_reference"]),
                     "failed assessment flag endpoints mismatch")
            pending.append({**manifest, "items": items, "slot": slot, "triage_digest": digest,
                            "ledger_input_sha256": inputs["input_sha256"]})
    _require(not citations and prior == decided and len(pending) == len(chunks), "unreconciled accepted decisions")
    return saved, accepted, pending


def load_inputs(path: Path, chunks: list[str]) -> tuple[dict, dict, list[dict]]:
    """Validate the entire saved generation before dispatching any assessment."""
    try:
        return _load(path.absolute(), chunks)
    except (KeyError, IndexError, AttributeError, TypeError, OSError, time_scope.TimeScopeError) as exc:
        raise ValueError("Missing or malformed archived assessment inputs") from exc
