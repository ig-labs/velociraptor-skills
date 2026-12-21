"""Resolve compact DetectRaptor checkpoint references to native hunt partition rows."""
from __future__ import annotations

import json

from vraptor.analyze import flow, references
from vraptor.analyze.flow_runtime import (
    DETECTRAPTOR_EVTX_ARTIFACT, DIRECT_PARTITION_ENVELOPE, direct_partition_query,
)


def _verified_review_query(part, hunt_id):
    """Accept a direct native-row envelope only when both exact query digests reproduce."""
    proof = part["review_query_proof"]
    if (not isinstance(proof, dict) or proof.get("contract") != DIRECT_PARTITION_ENVELOPE
            or part.get("mode") not in {"direct", "direct_fallback"}):
        raise ValueError("invalid DetectRaptor review query proof")
    fields, predicate, env = proof.get("projection"), proof.get("predicate"), proof.get("environment")
    if (not isinstance(fields, list) or not fields or not all(isinstance(f, str) and f.strip() for f in fields)
            or not isinstance(predicate, str) or not isinstance(env, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
            or env.get("HuntId") != hunt_id or env.get("ArtifactName") != DETECTRAPTOR_EVTX_ARTIFACT
            or env.get("PartitionDetection") != part.get("detection")):
        raise ValueError("invalid DetectRaptor review query inputs")
    _, wire = direct_partition_query(fields, predicate, env, native_envelope=True)
    _, review = direct_partition_query(fields, predicate, env, native_envelope=False)
    if wire != part.get("analysis_query_sha256") or review != proof.get("review_query_sha256"):
        raise ValueError("DetectRaptor review or acquisition query digest mismatch")
    return review


def partition_scope(native):
    """Describe the query, reduction and primary-row coordinates used by this run."""
    stack = native.get("detectraptor_stack") or {}
    try:
        scope = {k: stack[k] for k in (
            "schema_version", "artifact", "analysis_mode", "detection_regex", "discovery_query_sha256",
            "time_scope", "time_predicate", "stack_key_version", "policy",
        ) if k in stack}
        parts = {}
        for part in stack.get("partitions") or []:
            identity = part["partition_id"]
            if identity in parts:
                raise ValueError("duplicate DetectRaptor partition in evaluation scope")
            parts[identity] = {k: part[k] for k in (
                "detection", "mode", "model_row_count", "source_row_count", "represented_row_count",
                "exact_group_count", "analysis_query_sha256", "census_query_sha256",
            ) if k in part}
            if "review_query_proof" in part:
                parts[identity]["analysis_query_sha256"] = _verified_review_query(part, native.get("scope_id"))
        # The native source ID includes org, hunt and partition. The run-local
        # alias may change if the coordinator assigns aliases in another order.
        scope["partitions"] = parts
        scope["source_ids"] = sorted(key for key, entry in (native.get("source_aliases") or {}).items()
                                     if entry.get("source", "").removeprefix("hunt_results:detection:") in parts)
        return scope
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("invalid DetectRaptor comparison scope") from exc


def _partition_sources(state):
    hunt = state.get("scope_id")
    stack = state.get("detectraptor_stack") or {}
    if (not hunt or state.get("scope_type") != "hunt" or not isinstance(stack, dict)
            or stack.get("artifact") != DETECTRAPTOR_EVTX_ARTIFACT):
        raise ValueError("compact DetectRaptor evidence requires the native hunt partition state")
    partitions = {}
    for part in stack.get("partitions") or []:
        identity = flow.sha256_identity("detectraptor-evtx-detection-partition", {"detection": part["detection"]})
        if part.get("partition_id") != identity or identity in partitions:
            raise ValueError("invalid or repeated DetectRaptor partition identity")
        partitions[identity] = part

    sources = {}
    used_aliases = set()
    for source_id, entry in state.get("source_aliases", {}).items():
        alias = entry["alias"]
        if alias != references.format_source_alias(references.parse_source_alias(alias)) or alias in used_aliases:
            raise ValueError("ambiguous or noncanonical hunt source alias")
        used_aliases.add(alias)
        if entry.get("artifact") != DETECTRAPTOR_EVTX_ARTIFACT:
            continue
        partition_id = entry["source"].removeprefix("hunt_results:detection:")
        if partition_id == entry["source"]:
            continue
        keys = {key: entry[key] for key in ("org_id", "client_id", "flow_id", "artifact", "source")}
        expected = references.evidence_source_id(scope_type="hunt", scope_id=hunt, **keys)
        if (entry.get("scope_type") != "hunt" or entry.get("scope_id") != hunt or entry.get("hunt_id") != hunt
                or keys["flow_id"] != hunt or keys["client_id"] != "" or not isinstance(keys["org_id"], str)
                or source_id != expected or entry.get("source_id") != expected
                or entry.get("flow_source_id") != flow.source_identifier(**keys)):
            raise ValueError("DetectRaptor alias disagrees with its native hunt source identity")
        if partition_id in partitions:
            sources[alias] = (entry, partitions[partition_id])
    return sources


def _source_for_row(row, sources):
    alias, ordinal = references.parse_source_reference(row["ref"])
    if alias not in sources:
        raise ValueError("compact DetectRaptor reference lacks a matching native partition alias")
    entry, part = sources[alias]
    # DetectRaptor retains Detection in the digest-bound result. Cross-check it
    # against the partition so swapped source alias assignments cannot gain hits.
    detection = row["fields"]["Detection"]
    if isinstance(detection, str) and detection.startswith("{") and detection != part["detection"]:
        detection = json.loads(detection)
    if isinstance(detection, dict):
        detection = detection.get("Name")
    if (detection or None) != part["detection"]:
        raise ValueError("compact DetectRaptor evidence disagrees with the partition detection")
    limit = part["model_row_count"]
    if type(limit) is not int or limit < 1 or part["mode"] not in {"exact_stack", "direct", "direct_fallback"}:
        raise ValueError("invalid DetectRaptor partition row bounds")
    if part["mode"] == "exact_stack" and part["exact_group_count"] != limit:
        raise ValueError("inconsistent exact-group and reviewed row counts")
    if ordinal > limit:
        # Hydration numbers its events immediately after the primary groups.
        # These ordinals can be reassigned between runs and cannot anchor recall.
        extra = part.get("evidence_followup_row_count")
        if (part["mode"] == "exact_stack" and type(extra) is int and ordinal <= limit + extra
                and "chunk_index" not in row):
            return None
        raise ValueError("DetectRaptor reference is outside its published partition")
    return {**entry, "source_alias": alias, "source_row_number": ordinal}


def restore_detectraptor_sources(result, state):
    """After result hash verification, resolve only missing DetectRaptor coordinates."""
    if not isinstance(result, dict) or not isinstance(result.get("findings"), list):
        return result
    sources = None
    findings = []
    try:
        for finding in result["findings"]:
            if "evidence" not in finding:
                findings.append(finding)
                continue
            evidence = []
            for row in finding["evidence"]:
                if row.get("artifact") == DETECTRAPTOR_EVTX_ARTIFACT and "source" not in row:
                    if sources is None:
                        sources = _partition_sources(state)
                    source = _source_for_row(row, sources)
                    if source is None:
                        continue
                    row = {**row, "source": source}
                evidence.append(row)
            findings.append({**finding, "evidence": evidence})
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("incomplete native DetectRaptor checkpoint evidence or partition metadata") from exc
    return {**result, "findings": findings}
