"""Provisional, exact-request specialist reviews on the existing bounded analyst pool."""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import PureWindowsPath

from vraptor.analyze import final_review, host, runtime, synthesis, triage_mode
from vraptor.analyze.limits import AnalysisLimits
from vraptor.analyze.references import parse_source_reference
from vraptor.common.hashing import sha256_json

VERSION = 1
QUESTIONS = {
    "persistence-state": "Identify configured persistence mechanisms that point to the same binary. "
    "Service or task configuration alone cannot establish creation time, execution or authorization.",
    "execution-history": "Identify execution-history artifacts that corroborate a binary identity. "
    "Amcache inventory alone cannot establish execution time or user.",
}
TERMINAL = {"complete", "failed", "source_failed"}
PATH_FIELDS = {
    "path", "imagepath", "image", "binary", "binarypath", "binarypathname", "filepath", "fullpath",
    "filename", "executable", "executablepath", "command", "commandline", "execute", "launchstring",
    "ospath", "applicationpath", "targetpath", "absoluteexepath", "pathname", "normalizedpath",
}


@dataclass(frozen=True)
class GroupReviewInput:
    group: str
    phase: str
    fingerprint: str
    question: str
    plan: dict
    results: list[dict]
    generation: dict[str, str]
    accepted_digests: dict[str, str]
    coverage_digests: dict[str, str]
    review_identity: str
    analysis_identity: str
    gaps: list[str]


def _bound_result(entry: dict, sources: dict) -> dict | None:
    """Exclude candidates with unavailable or foreign coordinates before rendering a prompt."""
    result = entry.get("accepted_result") or entry.get("result") or {}
    if entry.get("analysis_status") != "complete" or result.get("artifact") != entry["artifact"]:
        return None
    aliases = (entry.get("plan_summary") or {}).get("source_aliases") or {}
    valid_findings = []
    for finding in result.get("findings") or ():
        evidence = finding.get("evidence") or []
        for row in evidence:
            source = row.get("source") or {}
            source_id = source.get("source_id")
            native = sources.get(source_id)
            try:
                alias, number = parse_source_reference(row.get("ref", ""))
            except ValueError:
                break
            if (not native or native["artifact"] != entry["artifact"]
                    or native["flow_id"] != entry.get("flow_id")
                    or any(source.get(k) != v for k, v in native.items())
                    or aliases.get(source_id, {}).get("alias") != alias
                    or source.get("source_alias") != alias or source.get("source_row_number") != number):
                break
        else:
            if evidence:
                valid_findings.append(finding)
    if valid_findings:
        return {**result, "findings": valid_findings, "answer": "", "relevant_context": []}
    return None


def _coverage_gaps(members: list[dict], entries: dict, flows: dict) -> list[str]:
    """Collect material limitations even when a terminal source supplied no candidate."""
    gaps = set()
    for member in members:
        name = member.get("selected_artifact")
        if not name:
            if member.get("status") != "not_applicable":
                gaps.add(f"{member['source_key']} {member['status']}")
            continue
        entry = entries.get(name, {})
        if entry.get("analysis_status") not in TERMINAL:
            continue
        result = entry.get("accepted_result") or entry.get("result") or {}
        native = flows.get(name, {})
        native_state = native.get("flow_state") or entry.get("velociraptor_state")
        if entry["analysis_status"] in {"failed", "source_failed"}:
            gaps.add(f"{name} {entry['analysis_status']}")
        if native_state and native_state not in {"FINISHED", "COMPLETED"}:
            gaps.add(f"{name} native flow {native_state}")
        partial = "complete_with_failures" in (entry.get("result_status"), result.get("status"))
        if partial:
            gaps.add(f"{name} analysis has partial coverage")
        # A successful, optional zero-row result updates the progress counters. It does
        # not justify an extra specialist call for the runtime's generic empty-row warning.
        clean_empty = (native_state in {"FINISHED", "COMPLETED"} and native.get("total_rows") == 0
                       and entry["analysis_status"] == "complete" and not partial and not result.get("findings"))
        if clean_empty and member.get("requirement") == "core":
            gaps.add(f"{name} core source returned zero rows")
        for issue in result.get("limitations") or []:
            if clean_empty and str(issue).startswith("The terminal Velociraptor flow returned zero rows."):
                continue
            gaps.add(f"{name}: {issue}")
        for artifact in (entry.get("plan_summary") or {}).get("artifacts") or []:
            if artifact.get("artifact") != name:
                continue
            for component in artifact.get("components") or []:
                if component.get("query_error") or component.get("state") in {"failed", "partial"}:
                    gaps.add(f"{name}: {component.get('component') or 'result component'} "
                             f"{component.get('state') or 'failed'}")
    return sorted(gaps)


def ready_reviews(*, payload: dict, state: dict, question: str, execution_identity: Mapping,
                  history: dict, limits: AnalysisLimits | None = None) -> list[GroupReviewInput]:
    """Return one eligible generation per group. The coordinator owns in-flight admission."""
    resolution = payload.get("collection_resolution") or {}
    if not payload.get("request_id") or not payload.get("client_id") or any(
        state.get(k) != payload.get(k) for k in ("request_id", "client_id")
    ) or any(state.get(k) and state[k] != payload.get(k) for k in ("org_id", "investigation_id")):
        return []
    flows = {item.get("artifact"): item for item in payload.get("artifact_flows") or []}
    sources = {x["source_id"]: x for x in host.collection_source_descriptors(payload)}
    reviews = []
    split = state.get("analysis_contract") == triage_mode.P2
    if split:
        execution_identity = {**execution_identity, "synthesis_contract": synthesis.SPLIT_PRIORITY_CONTRACT}
    identity = [VERSION, final_review.VERSION, question, execution_identity,
                state.get("analysis_identity"), resolution.get("policy")]
    if limits is not None:
        identity.append(limits.identity())
    review_identity = sha256_json(identity)
    for group, objective in QUESTIONS.items():
        members = [m for m in resolution.get("logical_sources", []) if m.get("group") == group]
        if not members:
            continue
        entries = state.get("artifacts") or {}
        selected = sorted({m["selected_artifact"] for m in members if m.get("selected_artifact")})
        core = [m["selected_artifact"] for m in members if m.get("selected_artifact")
                and m.get("requirement") == "core"]
        if not core or any(entries.get(name, {}).get("analysis_status") not in TERMINAL for name in core):
            continue
        phase = ("settled" if all(entries.get(k, {}).get("analysis_status") in TERMINAL
                                  for k in selected) else "early")
        prior = [item for item in history.get(group, []) if item.get("review_identity") == review_identity]
        if any(r["phase"] in {phase, "settled"} for r in prior):
            continue
        results = [r for k in selected if k in entries and (r := _bound_result(entries[k], sources))]
        if len(results) < 2:
            continue
        # Independent old artifact checkpoints can reuse a short alias for different native sources.
        alias_pairs = {(row["source"]["source_alias"], row["source"]["source_id"])
                       for result in results for f in result["findings"] for row in f["evidence"]}
        if len({alias for alias, _ in alias_pairs}) != len(alias_pairs):
            continue
        gaps = _coverage_gaps(members, entries, flows)
        names = [r["artifact"] for r in results]
        generation = {k: entries[k]["source_fingerprint"] for k in names}
        base = entries[names[0]]["plan_summary"]
        effective_limits = limits.as_dict() if limits is not None else base["analysis_limits"]
        plan = {**base, "scope_type": "host", "synthesis_mode": "full",
                "analysis_limits": {**effective_limits, "synthesis_correction_attempts": 0}}
        if split:
            plan["analysis_contract"] = triage_mode.P2
        if limits is not None:
            plan["analysis_limits_identity"] = sha256_json(plan["analysis_limits"])
        # Fingerprint evidence by native coordinate rather than transient aliases or presentation order.
        identities = []
        for result in results:
            for finding in result["findings"]:
                rows = sorted(((row["source"]["source_id"], row["source"]["source_row_number"],
                                sha256_json(row.get("fields") or {})) for row in finding["evidence"]))
                identities.append((result["artifact"], finding["id"], finding["summary"],
                                   finding.get("confidence"), sorted(finding.get("domains") or []), rows))
        fingerprint = sha256_json([VERSION, final_review.VERSION, group, objective, question,
                                   payload["request_id"], state.get("analysis_identity"), execution_identity,
                                   resolution.get("policy"), generation, sorted(identities), gaps,
                                   base.get("time_filter"), plan.get("analysis_limits")])
        if any(item["fingerprint"] == fingerprint for item in prior):
            continue
        prompt_question = (f"{objective} Operator question: {question}. Review provisional links between "
                           "distinct artifacts. Merge candidates only when the cited fields corroborate "
                           "the same absolute executable path or SHA256 digest. A basename alone is insufficient. "
                           "Use the final-review protocol below for this group only.")
        pending = [name for name in selected if entries.get(name, {}).get("analysis_status") not in TERMINAL]
        if pending:
            prompt_question += " Still awaiting results from: " + ", ".join(pending) + "."
        if gaps:
            prompt_question += " Known coverage gaps: " + "; ".join(gaps)
        accepted_digests = {k: _accepted_digest(entries[k]) for k in names}
        coverage_digests = {name: _coverage_digest(entries[name]) for name in selected if name not in names
                            and entries.get(name, {}).get("analysis_status") in TERMINAL}
        reviews.append(GroupReviewInput(group, phase, fingerprint, prompt_question, plan, results, generation,
                                        accepted_digests, coverage_digests, review_identity, str(state.get("analysis_identity", "")), gaps))
    return reviews


def _join_keys(fields: dict) -> set[tuple[str, str]]:
    keys = set()
    for key, value in fields.items():
        key = str(key).casefold().replace("_", "")
        if not isinstance(value, str):
            continue
        value = value.strip()
        if key in {"sha256", "hash", "hashsha256"} and re.fullmatch(r"[0-9a-fA-F]{64}", value):
            keys.add(("sha256", value.lower()))
        elif key in PATH_FIELDS:
            # Keep command arguments in the match when present. Distinct shell invocations
            # can use the same interpreter executable while running entirely different code.
            match = re.fullmatch(r'(?:"([^"]+)"|(.+?\.(?:exe|sys|dll|com|bat|cmd|ps1|vbs|js)))(?:\s+(.*))?',
                                 value, flags=re.I)
            if match:
                path = PureWindowsPath(match[1] or match[2])
                if path.is_absolute() and ".." not in path.parts:
                    normalized = str(path).casefold()
                    keys.add(("command", normalized + " " + match[3]) if match[3] else ("path", normalized))
    return keys


def _relationships(review: GroupReviewInput, story: dict) -> list[dict]:
    dispositions = story["final_review"]["dispositions"]
    relationships = []
    for finding in story.get("findings") or []:
        supported = [d for d in dispositions if d["finding_id"] == finding["id"]]
        if len({d["artifact"] for d in supported}) < 2:
            continue
        rows = {row["ref"]: row for row in finding["evidence"]}
        evidence = {}
        candidates = []
        bindings = []
        accounts = []
        arguments = []
        for item in supported:
            local = item["candidate_id"].split(":", 1)[1]
            candidates.append({"artifact": item["artifact"], "id": local,
                               "source_fingerprint": review.generation[item["artifact"]]})
            row_keys = []
            candidate_accounts = set()
            candidate_args = set()
            for ref in item["refs"]:
                row = rows[ref]
                fields = row.get("fields") or {}
                source = row["source"]
                evidence[(source["source_id"], source["source_row_number"])] = {
                    "ref": ref, "source": source,
                }
                row_keys.append(_join_keys(fields))
                candidate_args.update(v.strip() for k, v in fields.items()
                                      if k.casefold() in {"args", "arguments", "action.arguments"} and isinstance(v, str))
                candidate_accounts.update(str(v).strip().casefold() for k, v in fields.items()
                                          if k.casefold() in {"user", "username", "useraccount", "account", "accountname", "sid"}
                                          and isinstance(v, str) and v.strip())
            bindings.extend(row_keys)
            candidates[-1]["rows"] = sorted((rows[ref]["source"]["source_id"],
                                             rows[ref]["source"]["source_row_number"]) for ref in item["refs"])
            if candidate_args:
                arguments.append(candidate_args)
            if candidate_accounts:
                accounts.append(candidate_accounts)
        common = set.intersection(*bindings)
        if not common or (accounts and not set.intersection(*accounts)) or (arguments and not set.intersection(*arguments)):
            continue
        kind, value = sorted(common)[0]
        relationships.append({"summary": f"Selected {', '.join(sorted({c['artifact'] for c in candidates}))} "
                              f"records share {kind} {value}.",
                              "candidates": candidates, "evidence": list(evidence.values())})
    return relationships


async def run_review(review: GroupReviewInput, *, execute: Callable, schedule: Callable | None = None) -> dict:
    """Execute a single tool-free validation pass through the caller's bounded executor."""
    name = f"group-{review.group}-{review.fingerprint[:16]}"
    async def dispatch(task):
        value = execute(replace(task, task_id=name, output_name=f"{name}.txt",
                                metadata={**task.metadata, "group": review.group}))
        return await value if inspect.isawaitable(value) else value

    run = await runtime.execute_host_synthesis_from_artifact_results_async(
        plan=review.plan, artifact_results=list(review.results), question=review.question,
        execute=dispatch, schedule=schedule, request_stage="group-specialist",
    )
    result = run["host_result"]
    accepted = (result.get("final_review") or {}).get("status") == "complete"
    return {"version": VERSION, "group": review.group, "phase": review.phase,
            "fingerprint": review.fingerprint, "status": "accepted" if accepted else "failed",
            "analysis_identity": review.analysis_identity, "review_identity": review.review_identity,
            "generation": review.generation, "accepted_digests": review.accepted_digests,
            "coverage_digests": review.coverage_digests,
            "gaps": review.gaps, "relationships": _relationships(review, result) if accepted else []}


def commit_review(history: dict, review: GroupReviewInput, record: dict) -> bool:
    """Append at most one early and one settled revision for the current request."""
    if any(record.get(k) != getattr(review, k) for k in ("group", "fingerprint", "phase")):
        return False
    prior = [r for r in history.get(review.group, []) if r.get("review_identity") == review.review_identity]
    if any(r["fingerprint"] == review.fingerprint or r["phase"] in {review.phase, "settled"} for r in prior):
        return False
    history[review.group] = [*prior, record]
    return True


def _accepted_digest(entry: dict) -> str:
    result = entry.get("accepted_result") or entry.get("result") or {}
    return sha256_json([result.get("findings"), result.get("limitations"), result.get("status")])


def _coverage_digest(entry: dict) -> str:
    return sha256_json([entry.get("source_fingerprint"), entry.get("analysis_status"), entry.get("result_status"),
                        _accepted_digest(entry), (entry.get("plan_summary") or {}).get("source_fingerprint")])


def invalidate_stale_reviews(history: dict, state: dict, *, retry_failed: bool = False) -> bool:
    """Remove revisions whose accepted source was changed or reset before reusing the history."""
    changed = False
    entries = state.get("artifacts") or {}
    for group, revisions in list(history.items()):
        valid = []
        for record in revisions:
            generation = record.get("generation") or {}
            if (not generation or record.get("analysis_identity") != state.get("analysis_identity")
                    or (retry_failed and record.get("status") == "failed")):
                continue
            if any(_coverage_digest(entries.get(k, {})) != digest
                   for k, digest in record.get("coverage_digests", {}).items()):
                continue
            if all(entries.get(k, {}).get("analysis_status") == "complete"
                   and entries[k].get("source_fingerprint") == fingerprint
                   and _accepted_digest(entries[k]) == record["accepted_digests"].get(k)
                   for k, fingerprint in generation.items()):
                valid.append(record)
        if len(valid) < len(revisions):
            changed = True
            if valid:
                history[group] = valid
            else:
                del history[group]
    return changed


def final_group_context(history: dict) -> list[dict]:
    """Retain only the latest validated advisory relationships for each pilot group."""
    return [
        {"group": group, "phase": revisions[-1]["phase"], "relationships": revisions[-1]["relationships"]}
        for group, revisions in sorted(history.items())
        if group in QUESTIONS and revisions and revisions[-1].get("status") == "accepted"
        and revisions[-1].get("relationships")
    ]



def render_reviews(history: dict) -> str:
    """Render accepted observations with the references seen in each provisional revision."""
    if not history:
        return ""
    lines = ["## Provisional specialist review", ""]
    for group, revisions in sorted(history.items()):
        for index, record in enumerate(revisions):
            current = index == len(revisions) - 1
            label = record["status"] if current else "superseded"
            lines.extend([f"### {group} · {record['phase']} · {label}", ""])
            if record["status"] == "failed":
                lines.append("Group validation failed. Original artifact assessments remain available.")
            elif not record["relationships"]:
                if index and revisions[index - 1].get("relationships"):
                    lines.append("Previous provisional relationships withdrawn after review.")
                else:
                    lines.append("No corroborated relationship among the reviewed candidates.")
            for gap in record.get("gaps") or []:
                lines.append(f"- Coverage gap: {gap}")
            for relation in record["relationships"]:
                cited = ", ".join(row["ref"] for row in relation["evidence"])
                lines.append(f"- {relation['summary']} ({cited})")
            lines.append("")
    return "\n".join(lines).rstrip()
