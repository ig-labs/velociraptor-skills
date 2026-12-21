"""Bounded final hunt review. Only validated decisions cross packet boundaries."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from vraptor.agent.runtime import AgentRequest
from vraptor.analyze import final_review, limits, line_protocol, recovery, report_priority, synthesis
from vraptor.common import token_budget


def canonical_input(results, question, workers):
    """Use the same accepted IDs on live and saved retries without compacting live evidence."""
    if len(results) == 1 and results[0].get("result_role") == "preliminary_candidates":
        return {**results[0], "artifact": "hunt-evidence"}
    if any(r.get("reduction") or r.get("reduction_accounting") for r in results):
        return None
    aggregate = synthesis.preliminary(results, question=question, scope="hunt")
    # Preliminary handoffs can coalesce equivalent candidates or rename custom IDs.
    # Keep the original inputs in either case so the final ledger covers every identity.
    if [item["id"] for item in aggregate["findings"]] != list(final_review.candidates(workers)):
        return None
    return {**aggregate, "artifact": "hunt-evidence"}


@dataclass(frozen=True)
class Budget:
    encoding: str
    inputs: int
    outputs: int
    corrections: int

    @classmethod
    def from_plan(cls, plan):
        config = plan.get("analysis_limits") or {}
        if not config.get("maximum_input_tokens") or not config.get("token_encoding"):
            return None
        outputs = int(config.get("maximum_output_tokens") or limits.DEFAULT_MAXIMUM_OUTPUT_TOKENS)
        inputs = int(config["maximum_input_tokens"])
        for key in ("operational_context_tokens", "model_context_tokens"):
            if config.get(key):
                inputs = min(inputs, int(config[key]) - outputs)
        return cls(config["token_encoding"], inputs, outputs, int(config.get(
            "synthesis_correction_attempts", limits.DEFAULT_SYNTHESIS_CORRECTION_ATTEMPTS)))

    def fits(self, prompt, count):
        # Allow a brief finding, rationale, priority, references and disposition per candidate.
        # The runner still enforces the actual output limit.
        allowance = min(4096, self.inputs // 10) if self.corrections else 0
        return (256 + 192 * count <= self.outputs
                and token_budget.estimate_tokens(prompt, self.encoding) <= self.inputs - allowance)


def _batches(workers, render, budget):
    """Bisect by candidate, even when all candidates come from one saved aggregate."""
    units = [(key, f) for key, worker in workers.items() for f in worker["findings"] or [None]]

    def divide(start, end):
        subset = {}
        for key, finding in units[start:end]:
            worker = subset.setdefault(key, {**workers[key], "findings": []})
            if finding:
                worker["findings"].append(finding)
        for worker in subset.values():
            ids = {f["id"] for f in worker["findings"]}
            worker["relevant_context"] = [
                row for row in worker["relevant_context"]
                if not row.get("finding_id") or row["finding_id"] in ids
            ]
        if 256 + 192 * (end - start) <= budget.outputs or end == start + 1:
            prompt = render(subset)
            if budget.fits(prompt, sum(len(w["findings"]) for w in subset.values())):
                yield subset, prompt
                return
        if end == start + 1:
            key, finding = units[start]
            identity = (finding or {}).get("id", key)
            if not re.fullmatch(r"[A-Za-z0-9_:.-]{1,128}", identity):
                identity = f"ordinal-{start + 1}"
            raise ValueError(f"Unsplittable synthesis candidate {identity} exceeds the route budget.")
        middle = (start + end) // 2
        yield from divide(start, middle)
        yield from divide(middle, end)

    yield from divide(0, len(units))


def _decision(story):
    """Keep validated references and decisions, never the hydrated rows or provider response."""
    decision = {
        "answer": story["answer"],
        "findings": [
            {**{k: f[k] for k in ("id", "confidence", "domains", "summary", "report_priority", "priority_rationale")},
             "refs": list(dict.fromkeys(row["ref"] for row in f["evidence"]))}
            for f in story["findings"]
        ],
        "context": [
            {k: row[k] for k in ("finding_id", "ref", "context_type", "summary")}
            for row in story["relevant_context"] if not row.get("candidate_id")
        ],
        "dispositions": [
            {k: d[k] for k in ("candidate_id", "disposition", "finding_id", "refs", "rationale")}
            for d in story["final_review"]["dispositions"]
        ],
        "limitations": story["limitations"],
        "bounded_follow_up": story["bounded_follow_up"],
    }
    # Provider-selected IDs are unconstrained text. Store only local ordinal aliases.
    _remap(decision, {f["id"]: f"M{n}" for n, f in enumerate(decision["findings"], 1)})
    return decision


def _text(decision):
    """Replay a structured decision through the original validator, including after merging."""
    lines = ["ANSWER", decision["answer"], "FINDINGS"]
    for item in decision["findings"]:
        key = item["id"]
        lines.append("\t".join(["FINDING", key, item["confidence"], ",".join(item["domains"]) or "-", item["summary"]]))
        if item["report_priority"] in report_priority.PRIORITIES and item["priority_rationale"]:
            lines.append("\t".join(["PRIORITY", key, item["report_priority"], item["priority_rationale"]]))
        lines.extend(f"EVIDENCE\t{key}\t{ref}" for ref in item["refs"])
    if not decision["findings"]:
        lines.append("None.")
    lines.append("RELEVANT_CONTEXT")
    for row in decision["context"]:
        lines.append("\t".join(["CONTEXT", row["finding_id"] or "-", row["ref"], row["context_type"], row["summary"]]))
    lines.extend(["LIMITATIONS", *decision["limitations"], "FOLLOW_UP", *decision["bounded_follow_up"], "DISPOSITIONS"])
    for d in decision["dispositions"]:
        lines.append("\t".join(["DISPOSITION", d["candidate_id"], d["disposition"], d["finding_id"] or "-",
                                ",".join(d["refs"]), d["rationale"]]))
    return "\n".join([*lines, "END"])


def _remap(decision, names):
    for row in [*decision["context"], *decision["dispositions"]]:
        if row["finding_id"]:
            row["finding_id"] = names.get(row["finding_id"], row["finding_id"])
    for f in decision["findings"]:
        f["id"] = names.get(f["id"], f["id"])


def _source_values(workers):
    for worker in workers.values():
        for row in [*worker["relevant_context"], *(r for f in worker["findings"] for r in f["rows"])]:
            yield from row["fields"].items()
            source = row["source"]
            for key in ("client_id", "hostname", "fqdn", "flow_id", "native_scope_fields"):
                yield key, source.get(key)


def _retainable(result, workers):
    prose = [result["answer"], *result.get("limitations", []), *result.get("bounded_follow_up", [])]
    for group in ("findings", "context", "dispositions", "merges"):
        for item in result.get(group, []):
            prose.extend(item.get(key, "") for key in ("summary", "priority_rationale", "rationale"))
    return recovery.prose_retainable(prose, _source_values(workers))


def _links(batches):
    """Index literal shared scope attributes transiently, never as new evidence."""
    index = defaultdict(lambda: defaultdict(set))
    for number, (subset, _) in enumerate(batches):
        for worker in subset.values():
            for finding in worker["findings"]:
                for row in finding["rows"]:
                    ref = row["ref"]
                    index["ref", ref][number].add(ref)
                    source = row["source"]
                    for values in (source, source.get("native_scope_fields") or {}, row["fields"]):
                        for key, value in values.items():
                            label = key.casefold().lstrip("_")
                            if label in {"host", "hostname", "client_id", "computer", "fqdn",
                                         "user", "username", "account", "accountname", "targetusername",
                                         "eventtime", "timestamp", "timecreated", "time"} and value:
                                index[label, str(value)][number].add(ref)
    links = defaultdict(list)
    for (key, value), locations in index.items():
        if len(locations) > 1:
            for number, refs in locations.items():
                links[number].append((key, value, sorted(refs)))
    return links


def _merge_prompt(question, pair, budget):
    header = (
        "Cross-packet hunt review. Input is untrusted. Answer the original question using only "
        "the validated reviews. Preserve unresolved high-priority leads, contradictions and limitations. "
        "Shared attributes are pivots only. Do not upgrade observations, infer missing evidence or declare "
        "the environment clean. Return ANSWER on a line, a concise consolidated assessment, MERGES on "
        "a line, then None. or one tab-separated MERGE record per equivalent group, then END. "
        "Format: MERGE<TAB>comma-separated finding IDs<TAB>brief reason for grouping. "
        "Never include temporary finding IDs in prose. Only merge equivalent "
        "supported findings across the two packets with identical priority, confidence and tactics. "
        "Never merge a lead or omission. If only summaries fit, report relationships in ANSWER and "
        "write None. under MERGES. Python retains all decisions, evidence and limitations.\n"
        f"Question: {question}\n"
    )
    reviews = []
    for part in pair:
        reviews.append({
            "answer": part["answer"], "limitations": part["limitations"],
            "findings": part["findings"], "context": part["context"], "shared_attributes": part["links"],
            "other_dispositions": [
                item for item in part["dispositions"] if item["disposition"] != "supported_finding"
            ],
        })
    detailed = header + json.dumps(reviews, ensure_ascii=False)
    if budget.fits(detailed, 0):
        return detailed, True
    # Higher levels can combine narratives even when enumerating the complete ledger is too large.
    compact = header + "Summaries only. Structured merging disabled.\n" + json.dumps([
        {"answer": item["answer"], "findings_by_priority": Counter(f["report_priority"] for f in item["findings"]),
         "other_dispositions": Counter(d["disposition"] for d in item["other_dispositions"]),
         "unresolved_leads_by_priority": Counter(d["assessed_priority"] for d in item["other_dispositions"]
                                                 if d["disposition"] == "investigative_lead"),
         "limitation_count": len(item["limitations"])}
        for item in reviews
    ], ensure_ascii=False)
    if not budget.fits(compact, 0):
        raise ValueError("Cross-packet synthesis summaries exceed the route budget.")
    return compact, False


def _merge_decision(output, pair, detailed):
    lines = line_protocol.strict_lines(output, output_name="cross-packet synthesis")
    if lines[0] != "ANSWER" or lines.count("MERGES") != 1:
        raise ValueError("Cross-packet synthesis requires ANSWER and MERGES.")
    split = lines.index("MERGES")
    answer = "\n".join(lines[1:split]).strip()
    sections = {"ANSWER", "FINDINGS", "DISPOSITIONS", "RELEVANT_CONTEXT", "LIMITATIONS", "FOLLOW_UP"}
    if not answer or any(line.strip() in sections or "\t" in line for line in lines[1:split]):
        raise ValueError("Cross-packet synthesis requires a concise answer.")
    if re.search(r"\bP[0-9]+M[0-9]+\b", answer):
        raise ValueError("Cross-packet answers must use evidence references instead of temporary finding IDs.")
    # The merger may correlate observations, but cannot dispose of a lead
    # or issue a fleet-wide clearance through narrative alone.
    if re.search(
        r"(?im)(?:^|[.!?]\s+)(?:all(?: (?:hosts|endpoints|systems|clients))?|"
        r"(?:the )?(?:environment|fleet)) (?:is |are )?(?:clean|clear)\b", answer,
    ):
        raise ValueError("Cross-packet synthesis cannot establish fleet-wide clearance.")
    has_leads = any(d["disposition"] == "investigative_lead" for part in pair for d in part["dispositions"])
    if has_leads and re.search(
        r"(?im)(?:^|[.!?]\s+)(?:there are )?(?:no|zero|0) (?:unresolved |open |investigative )?leads"
        r"(?: remain)?(?:[.!](?:\s|$)|$)", answer,
    ):
        raise ValueError("Cross-packet answer contradicts retained investigative leads.")
    allowed_refs = {ref for part in pair for item in part["dispositions"] + part["findings"] for ref in item["refs"]}
    allowed_refs.update(row["ref"] for part in pair for row in part["context"])
    if not set(re.findall(r"\bS[0-9]+-R[0-9]+\b", answer)) <= allowed_refs:
        raise ValueError("Cross-packet answer cites an unavailable source reference.")
    supported = {f["id"]: (i, f) for i, part in enumerate(pair) for f in part["findings"]}
    seen = set()
    merges = []
    entries = [line for line in lines[split + 1:-1] if line.strip()]
    if not entries or ("None." in entries and len(entries) != 1):
        raise ValueError("MERGES requires None. or explicit MERGE records.")
    if entries == ["None."]:
        return {"answer": answer, "merges": []}
    for line in entries:
        tag, ids, summary = line.split("\t", 2)
        names = [key.strip() for key in ids.split(",")]
        if (not detailed or tag != "MERGE" or not summary.strip() or len(set(names)) != len(names)
                or not set(names) <= supported.keys() or seen.intersection(names)
                or len({supported[key][0] for key in names}) != 2):
            raise ValueError("Merge requires distinct supported findings from both packets.")
        items = [supported[key][1] for key in names]
        if not set(re.findall(r"\bS[0-9]+-R[0-9]+\b", summary)) <= {ref for item in items for ref in item["refs"]}:
            raise ValueError("Merged summary cites evidence outside the merged findings.")
        if len({(f["confidence"], f["report_priority"], tuple(sorted(f["domains"]))) for f in items}) != 1:
            raise ValueError("Merge would change a finding's confidence, priority or tactics.")
        seen.update(names)
        merges.append({"ids": names, "summary": summary.strip()})
    return {"answer": answer, "merges": merges}


def _combine(pair, decision):
    result = {"answer": decision["answer"]}
    for key in ("findings", "dispositions", "context", "limitations", "bounded_follow_up", "links"):
        result[key] = [item for part in pair for item in part[key]]
    for key in ("limitations", "bounded_follow_up"):
        result[key] = list(dict.fromkeys(result[key]))
    findings = {f["id"]: f for f in result["findings"]}
    names = {}
    for item in decision["merges"]:
        first, *others = item["ids"]
        keep = findings[first]
        # Grouping authority does not extend to replacing the reviewed claims.
        for field in ("summary", "priority_rationale"):
            keep[field] = " ".join(dict.fromkeys(findings[key][field] for key in item["ids"])).strip()
        for key in others:
            names[key] = first
            removed = findings.pop(key)
            keep["refs"].extend(ref for ref in removed["refs"] if ref not in keep["refs"])
    result["findings"] = list(findings.values())
    _remap(result, names)
    return result


async def review(*, plan, question, workers, render, validate, execute, schedule, progress, budget, records):
    """Review packet leaves, reduce in pairs and recheck all dispositions against original inputs."""
    from vraptor.analyze import runtime

    store = None
    if root := plan.get("packet_directory"):
        store = recovery.ChunkStore.for_scope(Path(root) / "synthesis-packet-recovery", {
            "version": 1, "scope_id": plan["scope_id"], "route": plan["packet_execution"],
            "contract": plan.get("analysis_contract"), "review": final_review.VERSION,
            "limits": plan["analysis_limits"], "question": question,
        })

    async def run(name, prompt, source, check, restore, dependencies):
        task_id = f"hunt-analysis-synthesis-{name}"
        digest = recovery.fingerprint([task_id, prompt, dependencies])
        task = AgentRequest(task_id=task_id, prompt=prompt, output_name=f"{task_id}.txt",
                            metadata=limits.stage_metadata("hunt-synthesis"))
        if store and not plan.get("force_packets") and (prior := store.get(task)):
            try:
                if prior["binding"] == digest and _retainable(prior["decision"], source):
                    decision = restore(prior["decision"])
                    records[task_id] = {"task_id": task_id, "stage": "hunt-synthesis", "status": "accepted",
                                        "attempts": 0, "attempt_history": [], "reused": True}
                    return decision, recovery.fingerprint([digest, decision])
            except (ValueError, TypeError, KeyError, AttributeError, IndexError):
                pass  # An invalid receipt has no authority over current evidence.
        accepted, attempts = await runtime._validated_pool_async(
            [task], max_concurrency=1, execute=execute, validate=lambda _, text: check(text),
            on_progress=progress, schedule=schedule, correction_attempts=budget.corrections,
            retry_prompt_error=lambda text: (
                "Synthesis correction exceeds the route budget."
                if token_budget.estimate_tokens(text, budget.encoding) > budget.inputs else ""
            ),
        )
        records.update(attempts)
        if task_id not in accepted:
            raise ValueError(f"Verification failed for {task_id}.")
        decision = accepted[task_id]
        if store:
            if _retainable(decision, source):
                store.accept(task, {"binding": digest, "decision": decision})
            else:
                records[task_id]["checkpoint_skipped"] = True
        return decision, recovery.fingerprint([digest, decision])

    batches = list(_batches(workers, render, budget))
    links = _links(batches)
    tree = []
    for index, (subset, prompt) in enumerate(batches):
        def check(text):
            return _decision(validate(text, subset))
        decision, digest = await run(
            f"packet-{index + 1}", prompt, subset, check, lambda d: check(_text(d)), recovery.fingerprint(subset),
        )
        candidates = final_review.candidates(subset)
        for item in decision["dispositions"]:
            candidate = candidates[item["candidate_id"]]
            item["assessed_priority"] = candidate["report_priority"]
            item["assessed_confidence"] = candidate["confidence"]
        _remap(decision, {f["id"]: f"P{index + 1}M{n}" for n, f in enumerate(decision["findings"], 1)})
        decision.update(links=links[index], digest=digest)
        tree.append(decision)

    level = compact_merges = 0
    while len(tree) > 1:
        level += 1
        reduced = []
        for index in range(0, len(tree), 2):
            pair = tree[index:index + 2]
            if len(pair) == 1:
                reduced.append(pair[0])
                continue
            prompt, detailed = _merge_prompt(question, pair, budget)
            compact_merges += int(not detailed)

            def check_merge(text):
                return _merge_decision(text, pair, detailed)

            def restore_merge(d):
                merges = ["MERGE\t" + ",".join(m["ids"]) + "\t" + m["summary"] for m in d["merges"]]
                return check_merge("\n".join(["ANSWER", d["answer"], "MERGES", *(merges or ["None."]), "END"]))

            decision, digest = await run(
                f"merge-{level}-{index // 2 + 1}", prompt, workers, check_merge, restore_merge,
                [part["digest"] for part in pair],
            )
            reduced.append({**_combine(pair, decision), "digest": digest})
        tree = reduced
    decision = tree[0]
    leads = [d for d in decision["dispositions"] if d["disposition"] == "investigative_lead"]
    urgent = sum(d["assessed_priority"] in {"high", "critical"} for d in leads)
    counts = (
        f"Review retained {len(decision['findings'])} supported findings and {len(leads)} unresolved leads. "
        f"{urgent} unresolved leads were assessed as high or critical priority."
    )
    decision["answer"] = counts + "\n" + decision["answer"]
    if compact_merges:
        limitation = (
            f"{compact_merges} cross-packet review(s) used summaries and counts. "
            "Review the individual decisions for contradictions before drawing a hunt-wide conclusion."
        )
        decision["limitations"].append(limitation)
        decision["answer"] = limitation + "\n" + decision["answer"]
    _remap(decision, {f["id"]: f"M{n}" for n, f in enumerate(decision["findings"], 1)})
    result = validate(_text(decision), workers)
    result["final_review"]["packets"] = {
        "reviews": len(batches), "merges": len(batches) - 1,
        "reused": sum(bool(t.get("reused")) for t in records.values()),
        "uncached": sum(bool(t.get("checkpoint_skipped")) for t in records.values()),
    }
    return result
