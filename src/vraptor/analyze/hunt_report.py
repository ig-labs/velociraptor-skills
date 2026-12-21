"""Offline case reporting. Only a checksum-delimited coverage block is writer-owned."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

from vraptor.analyze import hunt_recovery, hunt_roster
from vraptor.analyze.hunt_replay import estimate
from vraptor.common import atomic_io
from vraptor.common.clock import parse_utc
from vraptor.common.hashing import sha256_bytes, sha256_file, sha256_json
from vraptor.hunt.checkpoint_lock import analysis_writer_lock
from vraptor.hunt.coverage import TERMINAL_HUNT_STATES, baseline_coverage
from vraptor.hunt.operations import recorded_target_count

_REPORT = "threat-hunt.md"
_REGISTER = "threat-hunt-leads.json"
_AUDIT = "threat-hunt-audit.json"
_CHECKPOINT = "analysis/hunt-analysis-state.json"
_START = "<!-- vraptor-hunts:v1 "
_END = "<!-- /vraptor-hunts -->"
_CREATED = {"created_new_hunt", "forced_new_hunt", "captured_new_hunt"}
_HUNT = re.compile(r"H\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_UTC_STAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d\d:\d\d(?::\d\d(?:\.\d+)?)?Z\b")


def _local(path: Path) -> Path:
    if path.resolve() != path:
        raise ValueError(f"Redirected report input or destination: {path.name}")
    return path


def _read(path: Path) -> bytes:
    return path.read_bytes() if _local(path).exists() else b""


def _object(raw: bytes | None, name: str) -> dict:
    if raw is None:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {name}")
    return data


def _inputs(case: Path) -> tuple[set[str], list[Path]]:
    root = _local(case / "hunts")
    paths = [case / _REGISTER, case / "engagement.json"]
    folders = set()
    for directory in ("groups", "submissions"):
        paths.extend(_local(root / directory).glob("*.json"))
    for folder in root.glob("H.*"):
        if _local(folder).is_dir():
            folders.add(folder.name)
            paths.extend(folder / name for name in (
                "state.json", "baseline-targets.json", _CHECKPOINT, "assessment-hunt.md",
                "analysis/synthesis-summary.md", "analysis/synthesis-diagnostics.json",
            ))
    return folders, sorted(p for p in paths if _local(p).is_file())


def _metadata(case, folders, paths, digests, *, groups=None):
    """Keep the hash set bounded to canonical files, never trust paths from a receipt."""
    ids = set(folders)
    changes = set()
    observed = {}
    dates = []
    pending = False
    for path in paths:
        if path.parent not in {case / "hunts/groups", case / "hunts/submissions"}:
            continue
        raw = path.read_bytes()
        digests[str(path.relative_to(case))] = sha256_bytes(raw)
        data = _object(raw, path.name)
        if (data.get("investigation_id") or data.get("case")) != case.name:
            raise ValueError(f"Case mismatch in {path.name}")
        pending |= path.name == "pending.json" and path.parent.name == "submissions"
        dates.extend(data.get(k) for k in ("started_at", "updated_at", "observed_at", "finished_at"))
        unverified = set(data.get("unverified_ids") or ())
        if path.parent.name == "submissions":
            for hunt, state in (data.get("observed") or {}).items():
                ids.add(hunt)
                at = (data.get("observed_at_by_id") or {}).get(hunt) or data.get("observed_at")
                dates.append(at)
                stamp = parse_utc(at)
                if hunt in unverified or state not in {"PAUSED", "RUNNING", "STOPPED", "FINISHED", "COMPLETED"}:
                    continue
                if stamp and (hunt not in observed or stamp > observed[hunt][0]):
                    observed[hunt] = (stamp, state)
        for item in [*data.get("hunts", []), *data.get("requests", []), *data.get("members", [])]:
            hunt = item.get("hunt_id")
            dates.extend((item.get("at"), item.get("returned_at")))
            if hunt:
                ids.add(hunt)
                if groups is not None and path.parent.name == "groups":
                    groups.setdefault(hunt, []).append({
                        "group": data.get("group"), "artifact": item.get("artifact"),
                        "action": item.get("action"), "updated_at": data.get("updated_at"),
                        "source": str(path.relative_to(case)),
                    })
                action = item.get("action")
                if hunt in unverified:
                    continue
                if action in _CREATED or action == "activated_paused_hunt":
                    changes.add((hunt, "create" if action in _CREATED else "activate"))
                if action in {"activate", "create"} and data.get("outcome") in {"verified", "reconciled"}:
                    changes.add((hunt, action))
    if any(not _HUNT.fullmatch(hunt) for hunt in ids):
        raise ValueError("Invalid saved hunt ID")
    return sorted(ids), changes, pending, observed, dates


def _saved_readiness(case, paths, digests):
    """Project the last recorded verification without resolving credentials or contacting a server."""
    path = case / "engagement.json"
    if path not in paths:
        return None
    raw = path.read_bytes()
    record = _object(raw, path.name)
    if record.get("engagement_id") != case.name:
        raise ValueError("Case mismatch in engagement.json")
    digests[path.name] = sha256_bytes(raw)
    setup = record.get("setup") or {}
    server = record.get("server") or {}
    readiness = record.get("readiness") or {}
    fields = {
        "status": record.get("status"), "verified_at": record.get("verified_at"),
        "mode": record.get("mode") or setup.get("mode"),
        "server_profile": (record.get("connection") or {}).get("server_profile") or setup.get("server_profile"),
        "org_id": server.get("org_id") or setup.get("org_id"),
        "server_fingerprint": server.get("fingerprint"),
        "server_reachable": readiness.get("server_reachable"), "target_visible": readiness.get("target_visible"),
    }
    return {key: value if isinstance(value, (str, bool)) else None for key, value in fields.items()}


def _summary(state, path, raw, summary):
    if not summary:
        return "absent"
    if not state.get("synthesis_cache") or "artifact_summaries" in state:
        return "unverified"
    from vraptor.analyze import saved
    from vraptor.analyze.report_command import select_saved_result

    try:
        checked, artifacts, plan = saved.load_accepted(path, snapshot=raw)
        result, source = select_saved_result(checked, artifacts, plan)
    except ValueError:
        return "unverified"
    if source == "synthesis_cache" and hunt_recovery.verified_review(result):
        return "verified cache" if sha256_bytes(raw).encode() in summary else "summary hash mismatch"
    return "unverified"


def _latest_attempt(state):
    active = state.get("active_analysis") or {}
    run = (state.get("runs") or [{}])[-1]
    attempt = {**(run if not active or run.get("run_id") == active.get("run_id") else {}), **active}
    counts = attempt.get("streaming_chunk_review") or {}
    return {
        "status": attempt.get("status"),
        **{key: attempt.get(key) for key in (
            "run_id", "operation_id", "method", "phase", "started_at", "heartbeat_at", "completed_at",
            "active_agent_count", "submitted_chunk_count", "completed_chunk_count", "emitted_chunk_count",
            "planned_chunk_count", "acquisition_paused", "stop_requested", "completed_partition_count",
        )},
        "failure": attempt.get("failure_stage") if attempt.get("status") != "complete" else None,
        "cutoff": attempt.get("server_cutoff"), "acquired_rows": attempt.get("acquired_row_count"),
        "reviewed_rows": attempt.get("reviewed_row_count"), "accepted_chunks": attempt.get("accepted_chunk_count"),
        "failed_chunks": attempt.get("failed_chunk_count"), "source_exhausted": attempt.get("source_exhausted"),
        "outstanding_chunks": attempt.get("outstanding_chunk_count"), "unread_rows": attempt.get("unread_row_count"),
        **{k: attempt.get(k, counts.get(k)) for k in (
            "reused_chunk_count", "newly_accepted_chunk_count", "waived_chunk_count", "uncached_chunk_count")},
    }


def _review_complete(publication):
    """Review units can be model groups. Compare only counts within the same unit."""
    reviewed = recorded_target_count(publication["reviewed_rows"])
    planned = publication["planned_rows"]
    chunks = publication["planned_chunks"]
    accepted = publication["accepted_chunks"]
    return bool(
        publication["overall"] == "complete" and publication["result_review"] == "complete"
        and publication["time_filter"] in ("complete", "not_requested")
        and reviewed and (planned is None or recorded_target_count(planned) == reviewed)
        and ((chunks is None and accepted is None) or (
            recorded_target_count(chunks) and recorded_target_count(chunks) == recorded_target_count(accepted)
        ))
    )


def _hunt(case, hunt, paths, digests, changes, readback=None, *, groups=None, scope=None):
    root = case / "hunts" / hunt
    files = {}
    for path in paths:
        if root in path.parents:
            raw = path.read_bytes()
            digests[str(path.relative_to(case))] = sha256_bytes(raw)
            files[str(path.relative_to(root))] = raw
    status = _object(files.get("state.json"), "state.json")
    baseline = _object(files.get("baseline-targets.json"), "baseline-targets.json")
    raw = files.get(_CHECKPOINT)
    state = _object(raw, _CHECKPOINT)
    for name, record in (("state.json", status), ("baseline-targets.json", baseline)):
        if name in files and (record.get("investigation_id") != case.name or record.get("hunt_id") != hunt):
            raise ValueError(f"{hunt} {name} identity mismatch")
    if raw is not None and (state.get("scope_type") != "hunt" or state.get("scope_id") != hunt
                            or state.get("investigation_id", case.name) != case.name):
        raise ValueError(f"{hunt} checkpoint identity mismatch")
    created = ((hunt, "create") in changes or status.get("action") in _CREATED
               or baseline.get("capture_reason") == "captured_new_hunt")
    activated = (hunt, "activate") in changes or status.get("action") == "activated_paused_hunt"
    path = root / _CHECKPOINT
    publication = hunt_recovery.review_coverage(state)
    checkpoint = state.get("checkpoint") or {}
    if ((checkpoint.get("result") and checkpoint.get("result_sha256") != sha256_json(checkpoint["result"], ensure_ascii=False))
            or ("accepted_result" in checkpoint and (not isinstance(checkpoint["accepted_result"], dict) or
                checkpoint.get("accepted_fingerprint") != sha256_json(checkpoint["accepted_result"])))):
        publication["final_review_status"] = "unverified"
    inventory = state.get("inventory") or {}
    cutoff = inventory.get("last_successful_check_at")
    if state.get("synthesis_recovery"):
        pending, _ = hunt_recovery.validate_pending(state, path)
        inventory = pending["inventory"]
    if scope:
        scope.collect(hunt, baseline, status, state, inventory, digests)
    latest = _latest_attempt(state)
    inventory_date = (inventory.get("host_execution") or {}).get("observed_at") or inventory.get("scan_started_at") or cutoff
    observed = parse_utc(status.get("updated_at"))
    scanned = parse_utc(inventory_date)
    use_status = status and (not scanned or (observed and observed >= scanned) or not inventory.get("hunt_state"))
    observation = observed if use_status else scanned
    counter_source = "state.json" if use_status else "analysis inventory" if scanned else "unavailable"
    source = status if use_status else inventory
    execution = source.get("host_execution") or {}
    counter_time = parse_utc(execution.get("observed_at")) or observation
    hunt_state = source.get("state" if use_status else "hunt_state", "unknown")
    newer = bool(readback and (not observation or readback[0] > observation
                               or (readback[0] == observation and readback[1] != hunt_state)))
    if newer:
        observation, hunt_state = readback
    stats = source.get("server_hunt_stats") or {}
    targets = hunt_roster.verified_ids(baseline)
    captured = parse_utc(baseline.get("captured_at"))
    outcome_counts = [recorded_target_count(execution.get(k + "_count")) for k in
                      ("completed", "failed", "open", "unknown", "no_observed_flow")]
    verified = (targets is not None and len(targets) == execution.get("target_count")
                and captured and counter_time and captured <= counter_time
                and None not in outcome_counts and sum(outcome_counts) == len(targets)
                and captured == parse_utc(execution.get("baseline_captured_at"))
                and baseline_coverage(execution, hunt_state) != "unknown")
    assessment = files.get("assessment-hunt.md")
    caller = "absent" if not assessment else "unverified"
    if assessment and raw and hunt in _HUNT.findall(assessment.decode()) and sha256_bytes(raw).encode() in assessment:
        caller = "hash matched"
    server_rows = recorded_target_count(stats.get("total_collected_rows"))
    started = activated or bool(created and (hunt_state == "RUNNING" or server_rows
                                            or recorded_target_count(stats.get("total_clients_scheduled"))))
    published_rows = publication.get("acquired_source_rows")
    gaps = [name for name, flag in (
        ("execution", not verified or baseline_coverage(execution, hunt_state) != "complete"),
        ("outside baseline", execution.get("outside_baseline_count") or execution.get("unidentified_flow_count")),
        ("hunt open or unknown", hunt_state not in TERMINAL_HUNT_STATES),
        ("attempt", latest["status"] != "complete" or latest["failed_chunks"] or latest["outstanding_chunks"]
         or latest["source_exhausted"] is False or latest["waived_chunk_count"]),
        ("review", not _review_complete(publication)),
        ("counters predate submission or disagree", newer),
        ("publication", not publication["generation"] or not parse_utc(cutoff)
         or publication["final_review_status"] != "complete" or publication["target_execution"] != "complete"),
        ("no acquired source rows", not recorded_target_count(published_rows)),
        ("server rows unknown", server_rows is None),
        ("server vs published rows", server_rows is not None and published_rows is not None and server_rows != published_rows),
        ("assessment", caller != "hash matched"),
    ) if flag]
    last_run = (state.get("runs") or [{}])[-1]
    latest_evidence = max(filter(None, map(parse_utc, (
        observation, counter_time, observed, scanned, captured, cutoff, latest["cutoff"], last_run.get("completed_at"),
        inventory.get("scan_completed_at"), (state.get("active_analysis") or {}).get("completed_at"),
        checkpoint.get("completed_at"), state.get("updated_at"), (state.get("synthesis") or {}).get("completed_at"),
    ))), default=None)
    return {
        "hunt_id": hunt, "hunt_state": hunt_state, "creation_receipt": created, "collection_receipt": started,
        "groups": (groups or {}).get(hunt, []),
        "artifacts": status.get("requested_artifacts") or checkpoint.get("artifacts") or [],
        "selection": {key: status.get(key) for key in (
            "action", "selection_decision", "selection_reason", "reuse_decision", "reuse_classification",
            "run_identity_sha256", "force_run_requested", "host_include_labels", "host_exclude_labels",
            "server_target_os", "flow_count", "reported_result_row_count",
        )},
        "scope": baseline.get("target_scope_mode") or status.get("target_scope_mode"),
        "source": "submission" if newer else counter_source,
        "counters_source": counter_source,
        "counters_observed_at": counter_time.isoformat().replace("+00:00", "Z") if counter_time else None,
        "latest_evidence_at": latest_evidence.isoformat().replace("+00:00", "Z") if latest_evidence else None,
        "observed_at": observation.isoformat().replace("+00:00", "Z") if observation else None,
        "baseline_at": baseline.get("captured_at"), "baseline_targets": len(targets) if targets is not None else None,
        "server": {k: recorded_target_count(stats.get("total_" + k)) for k in (
            "clients_scheduled", "finished_clients", "clients_with_errors", "collected_rows")},
        "execution": {k: recorded_target_count(execution.get(k + "_count")) for k in (
            "completed", "failed", "open", "unknown", "no_observed_flow", "outside_baseline")},
        "completion": f"{execution['completed_count']}/{len(targets)}" if verified else None,
        "latest": latest, "publication": {**publication, "cutoff": cutoff},
        "saved_summary": _summary(state, path, raw, files.get("analysis/synthesis-summary.md")),
        "assessment": caller, "gaps": gaps, "replay_estimate": estimate(state, path) if state else {},
    }


def _table(header, rows):
    def row(values):
        return "| " + " | ".join(
            "?" if v in (None, "") else " ".join(str(v).split()).replace("|", "\\|").replace("<", "&lt;")
            for v in values
        ) + " |"
    return [row(header), row(["---"] * len(header)), *(row(values) for values in rows), ""]


def _block(rows, fingerprint, pending, *, filtered=False):
    targets, reviews, generations = [], [], []
    for h in rows:
        name, s, e, a, p = h["hunt_id"], h["server"], h["execution"], h["latest"], h["publication"]
        targets.append([name, h["hunt_state"], h["source"], h["observed_at"],
                        h["counters_source"], h["counters_observed_at"], h["scope"], h["baseline_at"],
                        h["baseline_targets"], s["clients_scheduled"], s["finished_clients"], s["clients_with_errors"],
                        e["completed"], e["failed"], e["open"], e["unknown"], e["no_observed_flow"], h["completion"]])
        reviews.append([name, s["collected_rows"], a["cutoff"], a["failure"] or a["status"], a["acquired_rows"],
                        a["reviewed_rows"], a["accepted_chunks"], a["failed_chunks"], a["outstanding_chunks"], a["reused_chunk_count"],
                        a["newly_accepted_chunk_count"], a["waived_chunk_count"], a["uncached_chunk_count"]])
        generations.append([name, p["generation"], p["cutoff"], p["acquired_source_rows"], p["reviewed_rows"],
                            p["synthesis_status"], p["final_review_status"], h["saved_summary"], h["assessment"],
                            ", ".join(h["gaps"]) or "none recorded"])
    body = [
        "## Saved hunt coverage", "", f"Source SHA-256 `{fingerprint}`. A question mark indicates an unknown value. "
        "Server counters overlap. The completion rate counts successful endpoints in a verified roster. "
        "Missing flows do not establish endpoint availability.", "",
        "Submission reconciliation pending." if pending else "No pending submission receipt found.", "",
        *_table(["Hunt", "State", "Source", "Observed UTC", "Counters source", "Counters UTC",
                 "Scope", "Roster UTC", "Targets", "Scheduled", "Finished",
                 "Errors", "Succeeded", "Failed", "Open", "Unknown", "No flow", "Completion rate"], targets),
        "### Latest attempts", "", "Server rows use the observation above. Reviewed rows may be groups. "
        "Uncached chunks are a subset of accepted work.", "",
        *_table(["Hunt", "Server rows", "Cutoff UTC", "Stage", "Acquired", "Reviewed", "Accepted", "Failed",
                 "Outstanding", "Reused", "New", "Waived", "Uncached"], reviews),
        "### Published checkpoints", "", "A separate summary cannot advance a published cutoff. "
        "Check the independent audit against this exact report revision.", "",
        *_table(["Hunt", "Generation", "Cutoff UTC", "Acquired", "Reviewed", "Synthesis", "Final review", "Summary",
                 "Analyst file", "Gaps"], generations),
    ]
    text = "\n".join(body)
    if filtered:
        return "Filtered preview only. Case closure has not been evaluated.\n\n" + text
    return f"{_START}{sha256_bytes(text.encode())} -->\n{text}{_END}"


def _merge(original, block):
    if _START not in original and _END not in original:
        prefix = original + "\n\n" if original else "# Threat hunt\n\n"
        return original, prefix + block + "\n"
    before, _, suffix = original.partition(_START)
    prior, _, after = suffix.partition(_END)
    digest, _, content = prior.partition(" -->\n")
    if (original.count(_START) != 1 or original.count(_END) != 1 or
            digest != sha256_bytes(content.encode())):
        raise ValueError("Edited or malformed coverage block. Preserve analyst edits outside the generated markers.")
    return before + "\n" + after, before + block + after


def _audit(receipt, author, report_hash, sources_hash, latest_evidence):
    if not receipt:
        return "pending"
    reviewer = receipt.get("reviewer")
    reviewed = parse_utc(receipt.get("reviewed_at"))
    if not (author and isinstance(reviewer, str) and reviewer.strip()
            and reviewer.strip().casefold() != author.casefold()
            and receipt.get("status") == "complete" and receipt.get("role") == "audit-agent"
            and receipt.get("available", True) is True and not receipt.get("fallback")
            and _UTC_STAMP.fullmatch(str(receipt.get("reviewed_at"))) and reviewed
            and reviewed <= datetime.now(timezone.utc)):
        return "unverified"
    if (receipt.get("report_sha256") != report_hash or receipt.get("sources_sha256") != sources_hash
            or (latest_evidence and reviewed < latest_evidence)):
        return "stale"
    return "complete"


def _current_prose(text, issues):
    """Ignore only explicit, dated history. Every other section is checked."""
    current = []
    for section in re.split(r"(?m)(?=^## )", text):
        heading = section.partition("\n")[0].strip().lower()
        if heading == "## history":
            if not any(parse_utc(stamp) for stamp in _UTC_STAMP.findall(section)):
                issues.append("History requires an ISO 8601 UTC timestamp")
            continue
        if ("superseded" in heading or "historical" in heading) and _UTC_STAMP.search(section.partition("\n")[0]):
            continue
        # Older reports label one historical table within a current section.
        # Skip only that table, not the current assessment that follows it.
        historical_table = False
        for paragraph in re.split(r"\r?\n\s*\r?\n", section):
            table = paragraph.lstrip().startswith("|")
            if not (historical_table and table):
                current.append(paragraph)
            historical_table = (not table and bool(_UTC_STAMP.search(paragraph))
                                and bool(re.search(r"(?i)\btable\b.*\b(older|historical|superseded)\b", paragraph)))
    return "\n".join(current).replace("`", "").replace("*", "")


def _claims(current, row):
    """Only bind direct status assertions to an ID, not nearby analyst jobs or flow counters."""
    key = row["hunt_id"]
    states = set()
    publication_claimed = False
    synthesis_claimed = False
    for line in current.splitlines():
        matches = list(_HUNT.finditer(line))
        for i, match in enumerate(matches):
            if match[0] != key:
                continue
            tail = line[match.end():matches[i + 1].start() if i + 1 < len(matches) else None]
            for state in re.finditer(
                r"(?i)(?:^\s*(?:is |remains |state |status )?|\bhunt (?:is |remains )|\|\s*|\band )"
                r"[:= ]*(PAUSED|RUNNING|STOPPED|FINISHED)\b", tail,
            ):
                states.add(state[1].upper())
            if re.search(r"(?i)\bsynthesis\s*(?:is|:)?\s*completed?\b", tail):
                synthesis_claimed = True
            if re.search(r"(?i)\b(?:checkpoint|final review)\s*(?:is|:)?\s*"
                         r"(?:completed?|published|verified)\b", tail):
                publication_claimed = True
            if re.search(r"(?i)\bsynthesis\s*(?:is|:)?\s*(?:published|verified)\b", tail):
                publication_claimed = True
    if len(states) > 1 or (states and row["hunt_state"] not in states | {"unknown"}):
        yield f"{key} has conflicting current hunt states"
    published = row["publication"]
    if synthesis_claimed and (not published["generation"] or published["synthesis_status"] != "complete"):
        yield f"{key} lacks a completed synthesis in the published checkpoint"
    if publication_claimed and (not published["generation"] or published["final_review_status"] != "complete"):
        yield f"{key} lacks a published verified review"


def _validate(rows, register, prose, audit, pending):
    issues, blockers = [], [row["hunt_id"] for row in rows if row["gaps"]]
    current = _current_prose(prose, issues)
    if not rows:
        blockers.append("no saved hunts")
    if pending:
        blockers.append("unresolved submission")
    if audit != "complete":
        blockers.append(f"audit {audit}")
    if not register:
        blockers.append("no lead register")
    if register and (not register.get("author", "").strip() or not isinstance(register.get("leads"), list)):
        issues.append("Lead register requires an author and leads array")
    known = set()
    for item in register.get("leads", []):
        key = item.get("id")
        if (not all(isinstance(item.get(k), str) and item[k].strip() for k in (
                "id", "evidence", "alternative", "corroboration", "owner"))
                or key in known or item.get("status") not in ("resolved", "open")
                or item.get("hunt_id") not in {row["hunt_id"] for row in rows}):
            issues.append(f"Invalid or duplicate lead {key}")
            continue
        known.add(key)
        if not re.search(r"(?<![\w-])" + re.escape(key) + r"(?![\w-])", current):
            issues.append(f"Current report omits registered lead {key}")
        if item["status"] == "open":
            blockers.append(f"open lead {key}")
    if blockers and re.search(r"(?i)\b(environment|fleet|endpoints?|systems?|case|hosts?)(?:\s+|:\s*)"
                              r"(?:(?:is|are|declared|considered)\s+)*(?:clean|cleared|closed)\b", current):
        issues.append("Closure claim with outstanding coverage, leads or audit")
    if audit != "complete" and re.search(r"(?i)\baudit\s*(?:is|:)?\s*(?:complete[d]?|passed|verified)\b", current):
        issues.append("Independent audit claim lacks a matching receipt")
    collection = pending or any(row["collection_receipt"] for row in rows)
    creation = pending or any(row["creation_receipt"] for row in rows)
    if (collection and re.search(
            r"(?i)\bno (?:new |additional )?(?:collections?\b(?! (?:is |are )?(?:authorized|approved|allowed|needed))"
            r"|hunts? (?:were |was )?started)", current)
            or creation and re.search(r"(?i)\bno (?:new |additional )?hunts? (?:were |was )?created", current)):
        issues.append("No-collection claim conflicts with a saved receipt")
    for row in rows:
        issues.extend(_claims(current, row))
    return issues, blockers


def _verify_inputs(case, original, digests, folders, audit):
    current, inputs = _inputs(case)
    if (current != folders or digests != {str(p.relative_to(case)): sha256_file(p) for p in inputs}
            or _read(case / _AUDIT) != audit or _read(case / _REPORT) != original):
        raise RuntimeError("Report or inputs changed while preparing coverage")


def _publish(case, original, rendered, digests, folders, audit):
    path = case / _REPORT
    staging = atomic_io.sibling_work_path(path)
    try:
        atomic_io.write_bytes_atomic(staging, rendered)
        if _read(staging) != rendered:
            raise RuntimeError("Coverage readback failed before replacement")
        _verify_inputs(case, original, digests, folders, audit)
        os.replace(staging, path)
        if _read(path) != rendered:
            raise RuntimeError("Published report could not be verified")
    finally:
        staging.unlink(missing_ok=True)


def reconcile(case, *, check=False, update=False, require_audit=False, selected=None, compare_to=None, client_id=None):
    folders, paths = _inputs(case)
    digests = {}
    groups = {}
    ids, changes, pending, observed, dates = _metadata(case, folders, paths, digests, groups=groups)
    readiness = _saved_readiness(case, paths, digests)
    if readiness:
        dates.append(readiness["verified_at"])
    scope = None
    if any(v is not None for v in (selected, compare_to, client_id)):
        if check or update or require_audit:
            raise ValueError("Filtered hunts support preview only")
        scope = hunt_roster.RosterPreview(ids, selected=selected, compare_to=compare_to, client_id=client_id)
        ids = scope.required
    rows = [_hunt(case, hunt, paths, digests, changes, observed.get(hunt), groups=groups, scope=scope) for hunt in ids]
    if scope:
        scope.compare()
        rows = [row for row in rows if row["hunt_id"] in scope.selected]
        fingerprint = sha256_json({"case": case.name, "hunts": ids, "inputs": digests})
        return {
            "status": "preview", "sources": digests, "sources_sha256": fingerprint, "saved_readiness": readiness,
            "submission_pending": pending, "hunts": rows, "coverage": _block(rows, fingerprint, pending, filtered=True),
            "rosters": scope.rosters, "issues": scope.issues, "audit": "not_evaluated",
            "closure_blockers": ["Filtered preview cannot establish case closure"],
        }
    register = _read(case / _REGISTER)
    if case / _REGISTER in paths:
        digests[_REGISTER] = sha256_bytes(register)
    registry = _object(register if _REGISTER in digests else None, _REGISTER)
    fingerprint = sha256_json({"case": case.name, "folders": sorted(folders), "inputs": digests})
    block = _block(rows, fingerprint, pending)
    original = _read(case / _REPORT)
    prose, proposed = _merge(original.decode(), block)
    rendered = proposed.encode()
    audit_raw = _read(case / _AUDIT)
    report_hash = sha256_bytes(rendered if update else original)
    receipt = _object(audit_raw or None, _AUDIT)
    author = registry.get("author", "").strip()
    dates.extend(row["latest_evidence_at"] for row in rows)
    dates.append(registry.get("updated_at"))
    latest_evidence = max(filter(None, map(parse_utc, dates)), default=None)
    audit = _audit(receipt, author, report_hash, fingerprint, latest_evidence)
    issues, blockers = _validate(rows, registry, prose, audit, pending)
    if not rows:
        issues.append("No local hunt records found")
    if check and rendered != original:
        issues.append("Missing or stale generated coverage")
    if require_audit and audit != "complete":
        issues.append(f"Independent audit {audit}")
    if update and not issues and rendered != original:
        _publish(case, original, rendered, digests, folders, audit_raw)
    elif check or update:
        _verify_inputs(case, original, digests, folders, audit_raw)
    if update and issues:
        report_hash = sha256_bytes(original)
        audit = _audit(receipt, author, report_hash, fingerprint, latest_evidence)
    return {
        "status": "update_pending" if issues else "updated" if update else "checked" if check else "preview",
        "report": str(case / _REPORT), "report_sha256": report_hash, "sources_sha256": fingerprint,
        "sources": digests, "audit": audit, "submission_pending": pending, "hunts": rows,
        "saved_readiness": readiness,
        "coverage": block, "issues": issues, "closure_blockers": blockers + issues,
    }


def _preview_lines(payload):
    """Keep changing progress and operator context outside the publishable Markdown."""
    if setup := payload.get("saved_readiness"):
        yield (f"Saved readiness {setup['status'] or '?'} at {setup['verified_at'] or '?'} | "
               f"profile {setup['server_profile'] or '?'} | organization {setup['org_id'] or '?'}")
    for row in payload["hunts"]:
        last = row["latest"]
        if "rosters" in payload:
            groups = sorted({entry["group"] for entry in row["groups"] if entry.get("group")})
            artifacts = row["artifacts"] or sorted({
                entry["artifact"] for entry in row["groups"] if entry.get("artifact")
            })
            selection = row["selection"]
            yield (f"{row['hunt_id']} | groups {', '.join(groups) or '?'} | artifacts {', '.join(artifacts) or '?'} | "
                   f"selection {selection['selection_decision'] or '?'} | last action {selection['action'] or '?'}")
        if last["status"] == "running":
            def value(key):
                return "?" if last[key] is None else last[key]
            yield (f"{row['hunt_id']} | saved heartbeat {value('heartbeat_at')} | phase {value('phase')} | "
                   f"submitted {value('submitted_chunk_count')} | completed {value('completed_chunk_count')} | "
                   f"active {value('active_agent_count')}")


def run(case, args):
    try:
        if not _local(case).is_dir():
            raise ValueError("Case directory not found")
        with analysis_writer_lock(case) if args.update else nullcontext():
            payload = reconcile(case, check=args.check, update=args.update, require_audit=args.require_audit,
                                selected=args.hunt_id, compare_to=args.compare_to, client_id=args.client_id)
    except (OSError, RuntimeError, ValueError, AttributeError, TypeError, KeyError) as exc:
        payload = {"status": "update_pending", "issues": [str(exc)]}
    if args.format == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if "coverage" in payload:
            print(payload["coverage"])
            if "rosters" in payload:
                print(hunt_roster.render(payload["rosters"]))
            else:
                print(f"Report SHA-256 {payload['report_sha256']}\nIndependent audit {payload['audit']}")
            if payload["closure_blockers"]:
                print("Closure blockers", ", ".join(payload["closure_blockers"]))
            for line in _preview_lines(payload):
                print("".join(c if c.isprintable() else " " for c in line))
            for row in payload["hunts"]:
                r = row["replay_estimate"]
                if r:
                    print(f"{row['hunt_id']} prior accepted {r['previous_accepted_chunks']}, "
                          f"triage receipts {r['triage_receipts']}, assessment receipts {r['assessment_receipts']}, "
                          f"consecutive failures {r['consecutive_failures']}, unchanged progress {r['unchanged_progress']}")
        print(payload["status"], *payload["issues"], sep="\n")
    return 2 if payload["issues"] else 0
