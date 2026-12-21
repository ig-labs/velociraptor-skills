"""Pair independently scored captures on frozen source scope and analyst labels."""
from __future__ import annotations

from vraptor.analyze import triage_mode
from vraptor.autoruns import SUPPORTED_AUTORUNS_ARTIFACTS
from vraptor.common.hashing import canonical_json, sha256_file, sha256_json

from tier_eval_hunt_sources import partition_scope


CAPABILITIES = tuple(f"{family}-{scope}" for family in ("generic", "autoruns", "detectraptor")
                     for scope in ("flow", "hunt"))
CRITICAL_HIGH_THRESHOLD = 0.98


def artifact_family(artifact):
    if artifact.split("/", 1)[0] in SUPPORTED_AUTORUNS_ARTIFACTS:
        return "autoruns"
    return "detectraptor" if artifact.lower().startswith("detectraptor.") else "generic"


def capture_pair_input(item, matches, case, native, result, hunt_id, scope_path):
    capability = item.get("capability")
    if capability not in CAPABILITIES:
        raise ValueError(f"paired case requires a capability from {', '.join(CAPABILITIES)}")
    family, kind = capability.split("-")
    if (kind == "hunt") != bool(hunt_id):
        raise ValueError("capability disagrees with native flow/hunt scope")
    if native.get("artifact") and artifact_family(native["artifact"]) != family:
        raise ValueError("capability disagrees with native artifact")
    labels = []
    for label in item["findings"]:
        anchors = sorted(label["evidence"], key=canonical_json)
        if any(artifact_family(anchor["artifact"]) != family for anchor in anchors):
            raise ValueError("capability disagrees with analyst evidence artifact")
        if kind == "flow" and native.get("client_id") and any(
                anchor["client_id"] != native["client_id"] for anchor in anchors):
            raise ValueError("label client_id disagrees with native flow scope")
        labels.append({**label, "evidence": anchors})
    labels.sort(key=lambda label: label["id"])
    # Analysis and cache fingerprints include the model or output contract.
    # Compare native evidence identities and source row counts independently.
    identity = {key: native[key] for key in ("client_id", "org_id", "artifact", "question", "review_scope",
                "task_mode", "response_depth", "database_sha256", "query_environment_sha256", "review_csv_sha256",
                "source_contract", "max_total_rows", "acquisition_scope") if key in native}
    if hunt_id:
        identity["hunt_id"] = hunt_id
    if "artifact_summaries" in native:
        identity["flows"] = sorted(({key: item[key] for key in ("artifact", "flow_id", "total_rows")
                                    if key in item} for item in native["artifact_summaries"]), key=canonical_json)
    if "checkpoint" in native:
        checkpoint = native["checkpoint"]
        identity["hunt_inputs"] = {key: checkpoint[key] for key in ("artifacts", "row_count") if key in checkpoint}
    if native.get("detectraptor_stack"):
        identity["detectraptor_partitions"] = partition_scope(native)
    contract = native.get("analysis_contract")
    if case["source"] == "autoruns hunt checkpoint":
        from vraptor.autoruns import dedup_ai

        identity["source_stack_sha256"] = native["manifest"]["source_stack_sha256"]
        contract = triage_mode.P2 if native["contract"] == dedup_ai.SPLIT_CONTRACT else triage_mode.LEGACY
    elif not contract and any(group["stage"] in {"triage", "assessment", "autoruns-assessment"}
                              for group in case["tokens"]["groups"]):
        contract = triage_mode.P2
    cached = native.get("cache_hit") or (result.get("synthesis_metrics") or {}).get("cache_hit")
    if case["source"].endswith("receipt") and case["tokens"]["complete"] and not case["tokens"]["groups"]:
        cached = True
    if scope_path is not None and (not scope_path.is_file() or not scope_path.stat().st_size):
        raise ValueError("scope must name a nonempty saved source snapshot or capture manifest")
    return {"capability": capability, "labels_sha256": sha256_json(labels),
            "scope_sha256": sha256_file(scope_path) if scope_path is not None else None,
            "native_scope": identity, "contract": contract, "cache_hit_or_no_attempts": bool(cached),
            "matches": matches, "case": case}


def compare_capability(case_ids, baseline, candidate, metrics, synthetic):
    case_results, previous, current = [], [], []
    incomplete, failures = [], []
    if not case_ids:
        incomplete.append("No paired cases for this capability.")
    for case_id in sorted(case_ids):
        if case_id not in baseline or case_id not in candidate:
            incomplete.append(f"{case_id}: missing {'baseline' if case_id not in baseline else 'candidate'} capture.")
            continue
        before, after = baseline[case_id], candidate[case_id]
        if before["labels_sha256"] != after["labels_sha256"] or before["capability"] != after["capability"]:
            raise ValueError(f"{case_id}: analyst labels or capability changed")
        if before["native_scope"] != after["native_scope"]:
            raise ValueError(f"{case_id}: native analysis scopes differ")
        case_issues = []
        if not before["scope_sha256"] or not after["scope_sha256"]:
            case_issues.append("missing source snapshot or capture-scope manifest.")
        elif before["scope_sha256"] != after["scope_sha256"]:
            raise ValueError(f"{case_id}: source snapshots or capture-scope manifests differ")
        left, right = before["case"], after["case"]
        if left["coverage"]["overall"] != "complete" or left["coverage"] != right["coverage"]:
            case_issues.append("coverage must be complete and comparable in both captures.")
        if not synthetic and any(c["matching_counts"]["primary_evidence_anchors"] for c in (left, right)):
            case_issues.append("both captures need full analyst adjudication.")
        if not synthetic and any(record["cache_hit_or_no_attempts"] for record in (before, after)):
            case_issues.append("capture records cache reuse or zero provider attempts.")
        if before["contract"] not in (None, triage_mode.LEGACY) or after["contract"] != triage_mode.P2:
            case_issues.append("expected a legacy baseline and a candidate with a recorded P2 contract or stage.")
        incomplete.extend(f"{case_id}: {issue}" for issue in case_issues)
        groups = {"retained": [], "lost": [], "gained": [], "missed_both": [], "newly_unranked": []}
        priority_changes = []
        for label_id in sorted(before["matches"]):
            old, new = before["matches"][label_id], after["matches"][label_id]
            previous.append(old)
            current.append(new)
            if old[1] is None:
                outcome = "missed_both" if new[1] is None else "gained"
            else:
                outcome = "lost" if new[1] is None else "retained"
                if outcome == "retained" and old[1] != new[1]:
                    priority_changes.append({"label_id": label_id, "expected_priority": old[0],
                                             "baseline_priority": old[1], "candidate_priority": new[1]})
                if new[1] == "unranked" and old[1] != "unranked":
                    groups["newly_unranked"].append(label_id)
            groups[outcome].append(label_id)
        if groups["lost"] and not case_issues:
            failures.append(f"{case_id}: candidate lost a previously matched finding.")
        if groups["newly_unranked"] and not case_issues:
            failures.append(f"{case_id}: candidate omitted a previously assessed priority.")
        case_results.append({
            "case_id": case_id, "scope_sha256": before["scope_sha256"], "labels_sha256": before["labels_sha256"],
            "baseline": left, "candidate": right,
            "baseline_contract": before["contract"], "candidate_contract": after["contract"],
            "priority_changes": priority_changes, **groups,
        })
    first, second = metrics(previous), metrics(current)
    comparable = not incomplete
    recall = second["recall"]["critical_high"]["recall"]
    if recall is None:
        incomplete.append("No critical/high labels.")
    elif comparable and recall < CRITICAL_HIGH_THRESHOLD:
        failures.append("Critical/high recall below threshold.")
    kappa = "quadratic_weighted_kappa"
    if first["priority"][kappa] is None or second["priority"][kappa] is None:
        incomplete.append("Undefined priority agreement.")
    elif comparable and second["priority"][kappa] < first["priority"][kappa]:
        failures.append("Priority agreement below baseline.")
    relative = {}
    for stratum, old in first["recall"].items():
        new = second["recall"][stratum]["recall"]
        retained = sum(before is not None and after is not None
                       for (truth, before), (_, after) in zip(previous, current)
                       if stratum == "all" or truth == stratum or stratum == "critical_high" and truth in {"critical", "high"})
        relative[stratum] = {
            "retained": retained, "baseline_matched": old["matched"],
            "retention": retained / old["matched"] if old["matched"] else None,
            "recall_delta": new - old["recall"] if new is not None else None,
        }
    status = "fail" if failures else "inconclusive" if incomplete else "pass"
    return {"status": status, "reasons": incomplete + failures, "baseline": first, "candidate": second,
            "relative": relative, "cases": case_results}


def compare(baseline, candidate, metrics, *, synthetic):
    for binding in ("result_sha256", "operation_id"):
        left = {record["case"][binding] for record in baseline.values()}
        right = {record["case"][binding] for record in candidate.values()}
        if (left & right) - {None}:
            raise ValueError(f"baseline and candidate reuse a {binding}")
    capabilities = {}
    for name in CAPABILITIES:
        cases = {case_id for arm in (baseline, candidate) for case_id, record in arm.items()
                 if record["capability"] == name}
        capabilities[name] = compare_capability(cases, baseline, candidate, metrics, synthetic)
    states = {record["status"] for record in capabilities.values()}
    status = "fail" if "fail" in states else "inconclusive" if "inconclusive" in states else "pass"
    return {"schema_version": 1, "mode": "synthetic" if synthetic else "analyst", "status": status,
            "critical_high_threshold": CRITICAL_HIGH_THRESHOLD, "capabilities": capabilities}
