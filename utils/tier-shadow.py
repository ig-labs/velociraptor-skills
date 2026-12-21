#!/usr/bin/env python3
"""Sample accepted no-flag triage batches, run optional reasoning reviews, and score coverage."""
from __future__ import annotations

import argparse
import asyncio
import heapq
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from vraptor.analyze import shadow_capture, triage
from vraptor.common.hashing import sha256_bytes, sha256_json

from tier_eval_compare import CAPABILITIES, artifact_family


SCHEMA = "triage-shadow-v1"
COUNTS = ("batches", "triage_failed", "flagged", "eligible", "selected", "reviewed", "unreviewed",
          "review_failed", "reviewed_clean", "missed_batches", "missed_refs", "golden_refs")


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("invalid JSON constant")


def decode_record(line):
    record = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    return record


def located_records(path, validate):
    with path.open(encoding="utf-8") as stream:
        index = 0
        while True:
            offset = stream.tell()
            line = stream.readline()
            if not line:
                return
            index += 1
            try:
                yield offset, validate(decode_record(line))
            except ValueError as error:
                raise ValueError(f"{path.name} line {index}: {error}") from error


def read_records(path, validate=lambda record: record):
    for _, record in located_records(path, validate):
        yield record


def string(record, field):
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} requires nonempty text")
    return value


@dataclass
class Batch:
    key: tuple[str, str, str]
    locator: tuple
    state: str
    digest: str
    refs: tuple[str, ...]
    allow_golden: bool
    summary: dict
    offset: int = 0
    native_path: Path | None = None


def read_batch(record):
    capability, artifact, profile = (string(record, field) for field in ("capability", "artifact", "profile"))
    if capability not in CAPABILITIES or artifact_family(artifact) != capability.split("-")[0]:
        raise ValueError("capability and artifact must match a supported flow or hunt")
    source = record.get("source")
    if not isinstance(source, dict):
        raise ValueError("source must identify a native flow or hunt")
    for field in (("hunt_id",) if capability.endswith("-hunt") else ("client_id", "flow_id")):
        string(source, field)
    source_hash = sha256_json(source)
    chunk_id = string(record, "chunk_id")
    question = string(record, "question")
    rows = record.get("rows")
    unavailable = record.get("status") == "unavailable"
    if not isinstance(rows, list) or (not rows and not unavailable):
        raise ValueError("rows requires at least one original review unit")
    refs = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("evidence"), dict):
            raise ValueError("each row requires a native ref and evidence object")
        ref = string(row, "ref")
        if not ref.isprintable() or ref != ref.strip():
            raise ValueError("invalid native ref")
        refs.append(ref)
    if len(set(refs)) != len(refs):
        raise ValueError("duplicate native ref")
    rows_hash = sha256_json(rows)
    if rows_hash != record.get("rows_sha256"):
        raise ValueError("rows_sha256 disagrees with the supplied rows")
    if record.get("contract") != triage.TRIAGE_CONTRACT:
        raise ValueError("expected native sparse triage contract")
    allow_golden = record.get("allow_golden", False)
    if type(allow_golden) is not bool or (allow_golden and not triage.artifact_allows_golden(artifact)):
        raise ValueError("allow_golden requires general Autoruns triage")
    if record.get("status") == "accepted":
        flags = triage.parse_flags(record.get("response"), refs, allow_golden=allow_golden)
        state = "flagged" if flags else "eligible"
    elif unavailable and not rows and "response" not in record and source.get("unavailable_reason"):
        state = "unavailable_scopes"
    elif record.get("status") == "failed" and "response" not in record:
        state = "triage_failed"
    else:
        raise ValueError("expected accepted with a valid response, or failed without a response")
    key = (capability, artifact, profile)
    locator = (*key, source_hash, chunk_id)
    digest = sha256_json([SCHEMA, locator, question, rows_hash, triage.TRIAGE_CONTRACT,
                          allow_golden, state, record.get("response")])
    summary = dict(capability=capability, artifact=artifact, profile=profile, chunk_id=chunk_id,
                   rows_sha256=rows_hash, source_sha256=source_hash, batch_sha256=digest, row_count=len(refs))
    return Batch(key, locator, state, digest, tuple(refs), allow_golden, summary)


def original_record(path, batch):
    if batch.native_path is not None:
        record = decode_record(shadow_capture.read_bytes(batch.native_path))
    else:
        with path.open(encoding="utf-8") as stream:
            stream.seek(batch.offset)
            record = decode_record(stream.readline())
    if read_batch(record).digest != batch.digest:
        raise ValueError("Selected input changed since sampling")
    return record


def review_outcome(record, selected, sample_hash, review_profile):
    if record.get("sample_sha256") != sample_hash or record.get("review_profile") != review_profile:
        raise ValueError("review does not match this sample and reviewer profile")
    batch = selected.get(string(record, "batch_sha256"))
    if batch is None:
        raise ValueError("review does not identify a selected batch")
    status = record.get("status")
    if status == "failed" and "response" not in record and "reviewed_refs" not in record:
        return {"review_status": "failed"}
    if status != "reviewed":
        raise ValueError("expected reviewed or failed without an outcome")
    reviewed_refs = record.get("reviewed_refs")
    if (not isinstance(reviewed_refs, list) or not all(isinstance(ref, str) for ref in reviewed_refs)
            or len(reviewed_refs) != len(batch.refs) or set(reviewed_refs) != set(batch.refs)):
        raise ValueError("reviewed_refs must cover every selected native ref exactly once")
    flags = triage.parse_flags(record.get("response"), batch.refs, allow_golden=batch.allow_golden)
    return dict(review_status="reviewed",
                missed_refs=[flag["ref"] for flag in flags if flag["kind"] == "SUSPICIOUS"],
                golden_refs=[flag["ref"] for flag in flags if flag["kind"] == "POTENTIAL_GOLDEN"])


def counts(counter):
    return {**{key: counter[key] for key in COUNTS},
            **({"unavailable_scopes": counter["unavailable_scopes"]} if counter["unavailable_scopes"] else {}),
            "observed_batch_miss_rate": counter["missed_batches"] / counter["reviewed"] if counter["reviewed"] else None}


def native_batches(root, operation_id, coverage):
    """Reconcile sealed operation inventories before any selected batch can be dispatched."""
    operations_dir, files_dir = root / "operations", root / "batches"
    if any(p.is_symlink() or not p.is_dir() for p in (operations_dir, files_dir)):
        raise ValueError("Expected a native capture root with operations and batches directories")
    manifests = sorted(operations_dir.glob("*.json"))
    if operation_id:
        if not shadow_capture.OP_ID.fullmatch(operation_id):
            raise ValueError("Invalid capture operation ID")
        manifests = [p for p in manifests if p.stem == operation_id]
    if not manifests:
        raise ValueError("No sealed native capture operation found")
    expected = set()
    for path in manifests:
        op = decode_record(shadow_capture.read_bytes(path))
        if (not shadow_capture.OP_ID.fullmatch(path.stem) or op.get("operation_id") != path.stem
                or op.get("schema") != shadow_capture.SCHEMA):
            raise ValueError("Invalid native capture operation identity")
        status = op.get("status")
        if status not in {"complete", "failed", "partial", "interrupted", "observed"}:
            raise ValueError(f"Cannot score unsealed or failed capture {path.stem} ({status})")
        files = op.get("batch_files")
        if not isinstance(files, dict):
            raise ValueError("Missing native capture inventory")
        coverage.append({"operation_id": path.stem, "command": string(op, "command"), "status": status,
                         "record_count": len(files)})
        for batch_id, checksum in files.items():
            if (not shadow_capture.DIGEST.fullmatch(batch_id) or not isinstance(checksum, str)
                    or not shadow_capture.DIGEST.fullmatch(checksum) or batch_id in expected):
                raise ValueError("Invalid native batch inventory")
            expected.add(batch_id)
            source_path = files_dir / (batch_id + ".json")
            content = shadow_capture.read_bytes(source_path)
            if sha256_bytes(content) != checksum:
                raise ValueError("Native batch differs from its sealed operation")
            record = decode_record(content)
            batch = read_batch(record)
            locator = [record[k] for k in ("capability", "artifact", "profile", "source", "chunk_id")]
            if record["source"].get("operation_id") != path.stem or sha256_json(locator) != batch_id:
                raise ValueError("Native batch belongs to a different operation or source")
            batch.native_path = source_path
            yield 0, batch
    if not operation_id and ({p.stem for p in files_dir.glob("*.json")} != expected
                             or sorted(operations_dir.glob("*.json")) != manifests):
        raise ValueError("Native capture inventory changed or contains unaccounted batches")


def plan_sample(args):
    if not 0 <= args.percent <= 100 or args.limit < 0 or not args.seed.strip() or not args.review_profile.strip():
        raise ValueError("expected percent in 0..100, nonnegative limit, a seed and a reviewer profile")
    groups = defaultdict(Counter)
    population = {}
    coverage = []

    def candidates():
        records = (native_batches(args.batches, args.capture_operation, coverage)
                   if args.batches.is_dir() else located_records(args.batches, read_batch))
        for offset, batch in records:
            batch.offset = offset
            if batch.locator in population:
                raise ValueError("duplicate source chunk in the same artifact and profile")
            population[batch.locator] = batch.digest
            group = groups[batch.key]
            if batch.state != "unavailable_scopes":
                group["batches"] += 1
            group[batch.state] += 1
            if batch.state == "eligible":
                rank = int(sha256_json([SCHEMA, args.seed, batch.digest]), 16)
                if rank * 100 < args.percent * (1 << 256):
                    yield rank, batch.digest, batch

    # nsmallest holds at most the configured limit of row-reference lists.
    # A zero quota still scans and validates the full population.
    ranked = heapq.nsmallest(max(1, args.limit), candidates())[:args.limit]
    selected = {digest: batch for _, digest, batch in ranked}
    settings = dict(seed=args.seed, percent=args.percent, limit=args.limit, review_profile=args.review_profile)
    sample_hash = sha256_json([SCHEMA, settings, sorted(population.values()), sorted(selected)])
    for batch in selected.values():
        batch.summary["review_status"] = "unreviewed"
    return settings, groups, selected, sample_hash, coverage


def shadow_report(args):
    settings, groups, selected, sample_hash, coverage = plan_sample(args)
    def validate(record):
        return review_outcome(record, selected, sample_hash, args.review_profile)

    def score(record):
        outcome = validate(record)
        batch = selected[record["batch_sha256"]]
        if batch.summary["review_status"] != "unreviewed":
            raise ValueError("duplicate batch review")
        batch.summary.update(outcome)

    if args.run_reviews:
        from tier_shadow_reasoning import run_reviews

        reviews = asyncio.run(run_reviews(args, selected, sample_hash, original_record, read_records, validate))
        for record in reviews:
            score(record)
    elif args.reviews:
        for _ in read_records(args.reviews, score):
            pass
    for batch in selected.values():
        group = groups[batch.key]
        group["selected"] += 1
        status = batch.summary["review_status"]
        if status == "reviewed":
            missed = len(batch.summary["missed_refs"])
            golden = len(batch.summary["golden_refs"])
            group.update(reviewed=1, reviewed_clean=int(not (missed or golden)), missed_batches=int(bool(missed)),
                         missed_refs=missed, golden_refs=golden)
        else:
            group["review_failed" if status == "failed" else "unreviewed"] += 1
    totals = Counter()
    for group in groups.values():
        totals.update(group)
    return {"schema": SCHEMA, **({"capture": coverage} if coverage else {}), **settings, "sample_sha256": sample_hash, "totals": counts(totals),
            "groups": [dict(capability=c, artifact=a, profile=p, **counts(group))
                       for (c, a, p), group in sorted(groups.items())],
            "selected": [batch.summary for batch in selected.values()]}


def main(argv=None):
    from vraptor.analyze import model_options

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batches", type=Path, help="Manual batch JSONL or native shadow capture directory.")
    parser.add_argument("--capture-operation", help="Limit a native capture directory to one sealed operation.")
    parser.add_argument("--seed", required=True)
    parser.add_argument("--review-profile", required=True)
    parser.add_argument("--percent", type=int, default=2)
    parser.add_argument("--limit", type=int, default=20)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--reviews", type=Path, help="Score existing reviewer JSONL offline.")
    mode.add_argument("--run-reviews", type=Path, metavar="JSONL",
                      help="Send selected batches to the reasoning profile and save resumable receipts.")
    parser.add_argument("--retry-failed", action="store_true",
                        help="Retry failed or interrupted reviews in the same JSONL.")
    parser.add_argument("--review-output-tokens", type=int, metavar="TOKENS",
                        help="Maximum output tokens per review request (default 4096).")
    model_options.add_arguments(parser)
    args = parser.parse_args(argv)
    if args.capture_operation and not args.batches.is_dir():
        parser.error("--capture-operation requires a native capture directory")
    if not args.run_reviews and (args.retry_failed or args.review_output_tokens is not None or model_options.supplied(args)):
        parser.error("model and retry options require --run-reviews")
    if args.review_output_tokens is not None and args.review_output_tokens < 1:
        parser.error("--review-output-tokens must be positive")
    try:
        result = shadow_report(args)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    json.dump(result, sys.stdout, indent=2)
    print()
    return int(bool(args.run_reviews and result["totals"]["review_failed"]))


if __name__ == "__main__":
    raise SystemExit(main())
