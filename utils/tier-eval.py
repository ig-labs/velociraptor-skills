#!/usr/bin/env python3
"""Score analyst labels against retained vraptor analysis, without model calls."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from vraptor.analyze import checkpoints, flow, report_priority, summary
from vraptor.logging.operations import OPERATION_ID_RE

from tier_eval_compare import capture_pair_input, compare
from tier_eval_usage import operation_usage

LEVELS = ("informational", "low", "medium", "high", "critical")
SOURCE_FIELDS = ("client_id", "flow_id", "artifact", "source")
REF_RANGE = re.compile(r"(S[0-9]{4,})-R([1-9][0-9]*)(?:–R([1-9][0-9]*))?")


def string(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} requires a nonempty string")
    return value


def array(value, name):
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{name} requires an array of objects")
    return value


def private_path(base, name, root):
    path = (base / string(name, "path")).resolve()
    if not path.is_relative_to(root):
        raise ValueError("eval inputs must be inside the labels' .local directory")
    return path


def published_result(payload):
    if not isinstance(payload, dict):
        raise ValueError("expected a native saved result object")
    if "artifact_summaries" in payload:
        if not checkpoints.request_checkpoint_valid(payload):
            raise ValueError("host checkpoint fingerprint mismatch")
        return payload.get("result"), "host checkpoint", None, payload
    if "checkpoint" in payload:
        if payload.get("partial_candidates") or payload.get("active_analysis"):
            raise ValueError("hunt has a newer partial or active analysis")
        checkpoint = payload["checkpoint"]
        if not isinstance(checkpoint, dict):
            raise ValueError("invalid hunt checkpoint")
        result = checkpoint.get("result")
        digest = hashlib.sha256(flow.canonical_json(result).encode()).hexdigest()
        if digest != checkpoint.get("result_sha256"):
            raise ValueError("hunt result fingerprint mismatch")
        from tier_eval_hunt_sources import restore_detectraptor_sources

        result = restore_detectraptor_sources(result, payload)
        return result, "hunt checkpoint", payload.get("scope_id"), payload
    if "analyses" in payload:
        analyses = array(payload["analyses"], "analyses")
        if len(analyses) != 1:
            raise ValueError("capture each hunt in a separate operation")
        native = analyses[0]
        return native.get("analysis_result"), "hunt receipt", native.get("hunt_id"), native
    return payload.get("analysis_result"), "analysis receipt", payload.get("hunt_id"), payload


def coverage_object(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("expected a native coverage or time-filter object")
    return value


def run_coverage(result, source, native, hunt_id):
    """Read publication coverage independently of the synthesis result."""
    hunt = bool(hunt_id) or source.startswith("hunt ")
    status = native.get("status")
    time_filter = coverage_object(native.get("time_filter")).get("coverage")
    if hunt:
        if source == "hunt checkpoint":
            saved = coverage_object(native.get("coverage"))
            status = saved.get("overall")
            review, target = saved.get("result_review"), saved.get("target_execution")
            time_filter = saved.get("time_filter")
        else:
            review, target = native.get("result_review_coverage"), native.get("target_execution_coverage")
        dimensions = {"target_execution": target, "result_review": review, "time_filter": time_filter}
        complete = (status == "complete" and review == "complete" and target in ("complete", "not_assessed")
                    and time_filter in ("complete", "not_requested"))
        states = [status, *dimensions.values()]
    else:
        saved = coverage_object(result.get("coverage"))
        time_filter = saved.get("time_filter") or time_filter or coverage_object(result.get("time_filter")).get("coverage")
        dimensions = {"result_review": result.get("review_status"), "time_filter": time_filter}
        complete = (status == "complete" and saved.get("overall") in (None, "complete"))
        states = [status, saved.get("overall"), *dimensions.values()]
    if any(value is not None and not isinstance(value, str) for value in states):
        raise ValueError("expected a string native coverage status")
    limitations = {"partial", "incomplete", "failed", "provisional", "unsupported", "not_reviewed",
                   "complete_with_failures", "complete_with_limitations"}
    overall = "partial" if limitations.intersection(states) else "complete" if complete else "unknown"
    return status or "unknown", {"overall": overall, **{k: v or "unknown" for k, v in dimensions.items()}}


def cohort_coverage(cases):
    counts = dict.fromkeys(("complete", "partial", "unknown"), 0)
    for case in cases:
        counts[case["coverage"]["overall"]] += 1
    overall = "partial" if counts["partial"] else "unknown" if counts["unknown"] else "complete"
    return {"overall": overall, "case_counts": counts}


def check_hunt(item, hunt_id):
    identities = [item.get("hunt_id")]
    if item.get("scope_type") == "hunt":
        identities.append(item.get("scope_id"))
    if any(value and value != hunt_id for value in identities):
        raise ValueError("evidence hunt identity disagrees with the saved result")


def source_key(item, hunt_id, *, labelled=False, case_hunt=None):
    values = tuple(item.get(field) for field in SOURCE_FIELDS)
    if not all(isinstance(value, str) for value in values) or not values[2]:
        raise ValueError("row identity requires client_id, flow_id, artifact and source")
    client, flow_id, _, source = values
    check_hunt(item, hunt_id)
    if source == "targeted_exact_payload_context":
        raise ValueError("transient targeted payload context cannot anchor a finding")
    partition = source.removeprefix("hunt_results:detection:")
    if source in ("hunt_results", "autoruns_review.csv") or (partition != source and partition):
        if not hunt_id or (flow_id.startswith("H.") and flow_id != hunt_id):
            raise ValueError("aggregate source requires its original hunt identity")
        if labelled and flow_id != hunt_id and not (case_hunt or item.get("hunt_id")):
            raise ValueError("include hunt_id with aggregate labels whose flow_id is not the hunt ID")
    elif not client or not flow_id:
        raise ValueError("flow evidence requires nonempty client_id and flow_id")
    return values


def finding_ranges(finding, hunt_id):
    ranges = {}
    groups = finding.get("sources")
    if groups is None and "evidence" in finding:
        rows = array(finding["evidence"], "evidence")
        for row in rows:
            native_source = row.get("source")
            if not isinstance(native_source, dict):
                raise ValueError("finding lacks native source provenance")
            check_hunt(native_source, hunt_id)
        groups = summary.grouped_sources(rows)
    if not array(groups, "finding sources"):
        raise ValueError("finding lacks source-qualified evidence")
    for group in groups:
        if hunt_id and group.get("source") == "targeted_exact_payload_context":
            continue
        intervals = ranges.setdefault(source_key(group, hunt_id), [])
        for value in string(group.get("refs"), "source refs").split(","):
            match = REF_RANGE.fullmatch(value.strip())
            if not match or (group.get("source_alias") and group["source_alias"] != match[1]):
                raise ValueError("invalid source reference or alias mismatch")
            lower, upper = int(match[2]), int(match[3] or match[2])
            if lower > upper:
                raise ValueError("source reference range is reversed")
            intervals.append((lower, upper))
    if not ranges:
        raise ValueError("finding has only transient context and lacks stable primary evidence")
    return ranges


def read_adjudication(path, result_digest):
    def unique_keys(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate adjudication key")
        return obj

    raw = path.read_bytes()
    review = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(review, dict) or review.get("result_sha256") != result_digest:
        raise ValueError("adjudication result_sha256 differs from the saved result")
    assignments = review.get("matches")
    if not isinstance(assignments, dict):
        raise ValueError("adjudication requires a matches object")
    return assignments, hashlib.sha256(raw).hexdigest()


def match_findings(labels, result, hunt_id, case_hunt, assignments):
    if not isinstance(result, dict):
        raise ValueError("expected a host or streaming hunt analysis result")
    findings = array(result.get("findings"), "result findings")
    if result.get("findings_omitted_from_summary") or result.get("finding_count", len(findings)) != len(findings):
        raise ValueError("saved result omits findings")
    if case_hunt is not None and string(case_hunt, "label hunt_id") != hunt_id:
        raise ValueError("label hunt_id disagrees with the saved result")
    predictions = [finding_ranges(finding, hunt_id) for finding in findings]
    reserved = set()
    for index in assignments.values():
        if index is None:
            continue
        if type(index) is not int or not 1 <= index <= len(findings) or index in reserved:
            raise ValueError("adjudicated finding index must be unique, one-based and within the saved report")
        reserved.add(index)
    used = set()
    outcomes = {}
    for label in array(labels, "labelled findings"):
        identifier = string(label.get("id"), "label id")
        if identifier in outcomes:
            raise ValueError("duplicate label id")
        priority = label.get("priority")
        if priority not in LEVELS:
            raise ValueError("invalid label priority")
        anchors = []
        for row in array(label.get("evidence"), "label evidence"):
            number = row.get("row")
            if type(number) is not int or number < 1:
                raise ValueError("label row must be a positive integer")
            anchors.append((source_key(row, hunt_id, labelled=True, case_hunt=case_hunt), number))
        if not anchors:
            raise ValueError("each labelled finding needs at least one evidence row")
        if identifier in assignments:
            index = assignments[identifier]
        else:
            matches = [
                i for i, ranges in enumerate(predictions, 1) if i not in reserved
                and all(any(lo <= row <= hi for lo, hi in ranges.get(key, [])) for key, row in anchors)
            ]
            if len(matches) > 1 or (matches and matches[0] in used):
                raise ValueError(f"ambiguous evidence match for {identifier}; supply an analyst adjudication")
            index = matches[0] if matches else None
            if index is not None:
                used.add(index)
        predicted = report_priority.priority_metadata(findings[index - 1])["report_priority"] if index else None
        outcomes[identifier] = (priority, predicted)
    if assignments.keys() - outcomes.keys():
        raise ValueError("adjudication contains an unknown label ID")
    return outcomes


def matching_method(label_count, reviewed):
    automatic = label_count - reviewed
    basis = "primary_evidence_anchors"
    if reviewed:
        basis = "mixed" if automatic else "analyst_adjudication"
    return {"matching_basis": basis,
            "matching_counts": {"primary_evidence_anchors": automatic, "analyst_adjudication": reviewed}}


def metrics(outcomes):
    recall = {}
    for name, selected in (("all", LEVELS), ("critical", ["critical"]), ("high", ["high"]),
                           ("critical_high", ["critical", "high"])):
        values = [pred for truth, pred in outcomes if truth in selected]
        matched = sum(pred is not None for pred in values)
        recall[name] = {"labelled": len(values), "matched": matched,
                        "recall": matched / len(values) if values else None}
    pairs = [(LEVELS.index(a), LEVELS.index(b)) for a, b in outcomes if b in LEVELS]
    n = len(pairs)
    actual, predicted = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    observed = sum((a - b) ** 2 for a, b in pairs)
    expected = sum(na * nb * (a - b) ** 2 for a, na in actual.items() for b, nb in predicted.items())
    return {"recall": recall, "priority": {
        "paired": n, "unranked": sum(b == "unranked" for _, b in outcomes),
        "quadratic_weighted_kappa": 1 - n * observed / expected if expected else None,
    }}


def score(path, paired_inputs=None):
    path = path.resolve()
    root = next((parent for parent in path.parents if parent.name == ".local"), None)
    if root is None:
        raise ValueError("labels must be kept under .local")
    cases, case_ids, inputs, operations = [], set(), set(), set()
    outcomes, totals, complete = [], {}, True
    reviewed = 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("expected one case object per line")
            case_id = string(item.get("case_id"), "case_id")
            result_path = private_path(path.parent, item.get("result"), root)
            raw = result_path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if case_id in case_ids or digest in inputs:
                raise ValueError("duplicate case or result")
            case_ids.add(case_id)
            inputs.add(digest)
            payload = json.loads(raw)
            labels = item.get("findings")
            specialized = payload.get("specialized_analysis") if isinstance(payload, dict) else None
            if isinstance(specialized, dict) and "autoruns_review" in specialized and (
                    item.get("capability") == "autoruns-hunt" or not payload.get("checkpoint")):
                from tier_eval_autoruns import read_checkpoint

                csv_file = private_path(result_path.parent, "autoruns_review.csv", root)
                result, source, hunt_id, native, labels = read_checkpoint(payload, csv_file, labels)
            else:
                result, source, hunt_id, native = published_result(payload)
            assignments, review_digest = {}, None
            if "adjudication" in item:
                review_path = private_path(path.parent, item["adjudication"], root)
                assignments, review_digest = read_adjudication(review_path, digest)
            matches = match_findings(labels, result, hunt_id, item.get("hunt_id"), assignments)
            status, coverage = run_coverage(result, source, native, hunt_id)
            operation = payload.get("operation_id")
            groups, known = [], False
            if source.endswith("receipt"):
                if not isinstance(operation, str) or not OPERATION_ID_RE.fullmatch(operation) or operation in operations:
                    raise ValueError("missing, invalid or duplicate receipt operation_id")
                operations.add(operation)
                receipt_usage = payload.get("token_usage")
                if not isinstance(receipt_usage, dict):
                    raise ValueError("missing receipt token_usage")
                name = item.get("ledger") or receipt_usage.get("log_file")
                ledger = private_path(path.parent, name, root) if name else None
                groups, known = operation_usage(payload, ledger)
            elif "ledger" in item:
                raise ValueError("use the CLI operation receipt to bind a token ledger")
            for group in groups:
                key = (group["stage"], group["route"])
                bucket = totals.setdefault(key, Counter())
                bucket.update({field: group[field] for field in ("input_tokens", "output_tokens", "total_tokens", "attempts")})
            pairs = list(matches.values())
            outcomes.extend(pairs)
            reviewed += len(assignments)
            complete &= known
            cases.append({
                "case_id": case_id, "source": source, "result_sha256": digest,
                **({"adjudication_sha256": review_digest} if review_digest else {}),
                **matching_method(len(matches), len(assignments)),
                "operation_id": operation, "status": status, "coverage": coverage,
                "analysis_status": result.get("status"), "review_status": result.get("review_status"),
                "missed": [key for key, (_, pred) in matches.items() if pred is None],
                **metrics(pairs), "tokens": {"groups": groups, "complete": known},
            })
            if paired_inputs is not None:
                scope_path = private_path(path.parent, item["scope"], root) if "scope" in item else None
                native_marker = payload.get("analysis_contract") or (payload.get("checkpoint") or {}).get("analysis_contract")
                if native_marker and native.get("analysis_contract", native_marker) != native_marker:
                    raise ValueError("conflicting native contract markers")
                if native_marker:
                    native = {**native, "analysis_contract": native_marker}
                paired_inputs[case_id] = capture_pair_input(item, matches, cases[-1], native, result, hunt_id, scope_path)
        except (ValueError, OSError) as exc:
            raise ValueError(f"labels line {number}: {exc}") from exc
    if not cases and paired_inputs is None:
        raise ValueError("empty label file")
    return {"schema_version": 1, **matching_method(len(outcomes), reviewed), "coverage": cohort_coverage(cases),
            **metrics(outcomes), "tokens": {
        "groups": [dict(stage=stage, route=route, **counts) for (stage, route), counts in sorted(totals.items())],
        "complete": complete,
    }, "cases": cases}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", type=Path, help="private case-label JSONL under .local")
    parser.add_argument("--compare", type=Path, metavar="P2_LABELS", help="compare a candidate to the baseline labels")
    parser.add_argument("--synthetic", action="store_true", help="mark a paired fixture smoke test using anchor matches")
    args = parser.parse_args()
    try:
        if args.compare:
            baseline, candidate = {}, {}
            score(args.labels, baseline)
            score(args.compare, candidate)
            output = compare(baseline, candidate, metrics, synthetic=args.synthetic)
        elif args.synthetic:
            parser.error("--synthetic requires --compare")
        else:
            output = score(args.labels)
        print(json.dumps(output, indent=2, allow_nan=False))
        if args.compare and output["status"] != "pass":
            raise SystemExit(1)
    except (ValueError, OSError) as exc:
        parser.exit(2, f"tier-eval: {exc}\n")
