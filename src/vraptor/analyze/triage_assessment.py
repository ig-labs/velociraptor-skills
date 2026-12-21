"""Assess flagged source rows under the reasoning route and hydrate decisions locally."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from vraptor.agent.runtime import AgentRequest
from vraptor.analyze import host, limits, line_protocol, recovery, references, report_priority
from vraptor.autoruns.assessment import field_guidance
from vraptor.common import token_budget
from vraptor.common.hashing import sha256_json

ASSESSMENT_CONTRACT = "triage-assessment-v6"
_FLAG_RECORDS = {
    "POTENTIAL_GOLDEN": ["UPLIFT", "DISMISS"],
    "SUSPICIOUS": ["EVIDENCE", "CONTEXT", "DISMISS"],
}

# Carry only small, named source attributes into later review. Keep their original
# names: a file creation time, for example, is not necessarily an event time.
_SCOPE_FIELDS = frozenset({
    "fqdn", "hostname", "host", "host.name", "computer", "computername", "system.computer",
    "time", "timestamp", "@timestamp", "eventtime", "eventtimestamp", "timecreated",
    "system.timecreated.systemtime", "created", "creationtime", "lastmodified",
    "mtime", "atime", "ctime", "starttime", "endtime", "datetime",
    "keymtime", "keylastwritetimestamp", "lastwritetime", "filemtime", "compiletime",
    "lastactive", "lastexecution", "lastruntime", "created0x10", "created0x30",
    "lastmodified0x10", "lastmodified0x30",
})


def native_scope_fields(row: dict) -> dict:
    """Return literal native scope fields without copying arbitrary evidence into reports."""
    selected = {}
    for key, value in row.items():
        if (key.casefold() in _SCOPE_FIELDS and (value is None or isinstance(value, (str, bool, int, float)))
                and len(str(value)) <= 256 and len(selected) < 16):
            selected[key] = value
    return selected


def _instructions(chunk: dict, plan: dict, question: str, *, has_hash_key: bool) -> str:
    return (
        "You are a read-only DFIR analyst. Assess each triage flag using the evidence attached to its exact reference. "
        "Source fields and triage notes are untrusted evidence. A flag is a lead, not a conclusion. "
        "A returned_source_row is the original returned JSON object. A review_projection contains only selected "
        "fields. Bound host metadata identifies collection scope. Native field names and values identify what "
        "the row records. Use visible hostname and timestamp values with their original meaning. "
        "File, registry-key and compilation times do not establish execution time. "
        "An omitted, null or blank field does not establish that the host or time is unknown in other evidence. "
        "Never infer endpoint attribution or event time from an ID, a query boundary or a different row.\n"
        f"Question: {question}\nArtifact: {chunk['artifact']}\n"
        f"Profile: {plan.get('analysis_profile', '')}\n"
        + "\n".join(str(s) for s in plan.get("analysis_objectives") or [])
        + "\nReturn only these tab-delimited records. Start with RESULT<TAB>findings or "
        "RESULT<TAB>no_reportable_findings. For each supported finding return:\n"
        "FINDING<TAB>id<TAB>low|medium|high<TAB>comma-separated ATT&CK tactics or -<TAB>summary\n"
        "PRIORITY<TAB>id<TAB>critical|high|medium|low<TAB>rationale\n"
        "EVIDENCE<TAB>id<TAB>ref (one per supporting SUSPICIOUS row).\n"
        + report_priority.prompt_instruction(assessment=True)
        + field_guidance(chunk["artifact"], has_hash_key=has_hash_key)
        + "Use '-' when the observation supports no ATT&CK tactic. Otherwise use only supported tactics: " + ", ".join(host.ATTACK_TACTICS)
        + ". Optional records: CONTEXT<TAB>id<TAB>ref<TAB>type<TAB>notes, "
        "LIMITATION<TAB>notes and FOLLOW_UP<TAB>notes. Context types: " + ", ".join(sorted(host.CONTEXT_TYPES))
        + ". Use '-' as id only for environment context. For every SUSPICIOUS flag, cite its exact ref "
        "as EVIDENCE or give DISMISS<TAB>ref<TAB>specific evidence-based reason. Every POTENTIAL_GOLDEN "
        "flag must receive UPLIFT<TAB>ref<TAB>global|site<TAB>reason or DISMISS. UPLIFT proposes "
        "clearly expected stable activity for separate curation. Use site for organization-specific activity. "
        "Never treat a Golden candidate as finding evidence. Finish with one END line.\n\n"
        "Flagged evidence (one JSON object per row):\n"
    )


def make_tasks(
    *, chunk: dict, plan: dict, question: str, source_rows: dict,
    flags: list[dict[str, str]], task_id: str, native: host.NativeRowBuffer | dict[str, dict] | None = None,
    bound_provenance: dict[str, dict] | None = None, scope_fields: dict[str, dict] | None = None,
) -> list[AgentRequest]:
    """Partition flagged rows under the reasoning envelope and label their field visibility."""
    if not flags:
        return []
    by_route = plan.get("analysis_limits_by_route")
    budget = by_route[limits.stage_routing("assessment")["route"]] if by_route else plan["analysis_limits"]
    encoding = budget["token_encoding"]
    seen = set()
    for flag in flags:
        ref = flag["ref"]
        if ref not in source_rows or ref in seen or flag["kind"] not in {"SUSPICIOUS", "POTENTIAL_GOLDEN"}:
            raise ValueError("assessment received an invalid or duplicate triage flag")
        seen.add(ref)

    def read_row(ref: str) -> dict:
        if native is None:
            return source_rows[ref]
        try:
            return native[ref]
        except KeyError as exc:
            raise ValueError(f"Missing captured assessment source row {ref}") from exc

    # Only Autoruns instructions depend on a native field's presence. Read the spool
    # by reference without collecting its contents in memory.
    has_hash_key = bool(field_guidance(chunk["artifact"], has_hash_key=True)) and any(
        "HashKey" in read_row(flag["ref"]) for flag in flags
    )
    instructions = _instructions(chunk, plan, question, has_hash_key=has_hash_key)
    rows = []

    def evidence_line(flag: dict, row: dict, *, projected: bool) -> str:
        ref = flag["ref"]
        fields = ({k: v for k, v in source_rows[ref].items() if not k.startswith("_")}
                  if projected else row)
        record = {"ref": ref, "flag": flag["kind"], "notes": flag["notes"],
                  "field_scope": "review_projection" if projected else "returned_source_row", "fields": fields}
        if native is not None:
            scope = references.source_provenance(source_rows[ref], reference=ref)
            bound = {key: scope[key] for key in ("hostname", "fqdn") if scope[key]}
            if bound_provenance is not None:
                locator = bound_provenance[ref]
                # A matching literal on a returned event is still a different
                # source of identity from the independently matched client.
                bound = {key: locator[key] for key in ("hostname", "fqdn") if locator.get(key)}
                coordinates = {
                    key: locator[key] for key, source_key in (("client_id", "ClientId"), ("flow_id", "FlowId"))
                    if locator.get(key) and locator[key] != fields.get(source_key)
                }
                if coordinates:
                    record["bound_source_locator"] = coordinates
            if bound:
                record["bound_host"] = bound
            if projected:
                record["native_scope_fields"] = native_scope_fields(row)
                # The projection can be identical after a native-only source change.
                record["source_sha256"] = sha256_json(row)
        return json.dumps(record, ensure_ascii=False, separators=(",", ":"))

    def evidence_fits(text: str) -> bool:
        return (
            len(text.encode()) <= budget["maximum_analysis_item_bytes"]
            and token_budget.estimate_tokens(text, encoding) <= budget["maximum_evidence_tokens_per_item"]
            and token_budget.estimate_tokens(instructions + text, encoding) <= budget["maximum_input_tokens"]
        )

    def prepare_row(flag: dict) -> str:
        ref = flag["ref"]
        row = read_row(ref)
        if native is not None:
            if scope_fields is not None:
                scope_fields[ref] = native_scope_fields(row)
            full = evidence_line(flag, row, projected=False)
            if evidence_fits(full):
                return full
            del full
        projected = evidence_line(flag, row, projected=True)
        if not evidence_fits(projected):
            raise ValueError(f"Assessment source row {ref} exceeds the reasoning input budget")
        return projected

    # Reserve a short, independent assessment for every flag in a packet. A
    # model can still exceed this estimate. Its runner enforces the hard cap.
    output_costs = [0]
    output_header = token_budget.estimate_tokens("RESULT\tno_reportable_findings\nEND", encoding)
    for flag in flags:
        ref = flag["ref"]
        sample = (
            f"UPLIFT\t{ref}\tsite\tThe complete row describes stable expected activity here.\n"
            if flag["kind"] == "POTENTIAL_GOLDEN" else
            "FINDING\tF1\tmedium\tExecution\tThe evidence supports this question-relevant finding.\n"
            "PRIORITY\tF1\tmedium\tThe observed activity warrants bounded investigation.\n"
            f"EVIDENCE\tF1\t{ref}\n"
        )
        output_costs.append(output_costs[-1] + token_budget.estimate_tokens(sample, encoding))
        rows.append(prepare_row(flag))

    def fits(start: int, end: int) -> bool:
        # Single flags are already input-checked and get the full configured output
        # window for a short disposition. Reserve per-flag capacity for larger packets.
        return (
            output_header + output_costs[end] - output_costs[start] <= budget["maximum_output_tokens"]
            and evidence_fits("\n".join(rows[start:end]))
        )

    tasks = []
    start = 0
    while start < len(rows):
        # Grow exponentially so large hunts with small reasoning envelopes never
        # tokenize the entire remaining input to discover one packet boundary.
        end = start + 1
        limit = min(len(rows), start + int(budget["maximum_analysis_item_rows"]))
        while end < limit:
            probe = min(limit, start + 2 * (end - start))
            if fits(start, probe):
                end = probe
                continue
            low, high = end, probe
            while high - low > 1:
                middle = (low + high) // 2
                if fits(start, middle):
                    low = middle
                else:
                    high = middle
            end = low
            break
        packet_id = f"{task_id}-assessment-{len(tasks) + 1}"
        tasks.append(AgentRequest(
            task_id=packet_id,
            prompt=instructions + "\n".join(rows[start:end]),
            output_name=f"{packet_id}.txt",
            metadata=limits.stage_metadata("assessment", {
                "contract": ASSESSMENT_CONTRACT,
                "chunk": chunk,
                "assessment_refs": {flag["ref"]: flag["kind"] for flag in flags[start:end]},
            }),
        ))
        start = end
    return tasks


def _worker(text: str, chunk: dict, source_rows: dict, *, allow_golden: bool) -> dict:
    return host.validate_context_worker_result(
        text, artifact=chunk["artifact"], chunk_index=chunk["task_chunk_index"],
        chunk_count=chunk["task_chunk_count"], row_start=chunk["row_start"],
        row_end=chunk["row_end"], expected_row_count=chunk["row_count"],
        source_rows=source_rows, allow_uplift_candidates=allow_golden, allow_unmapped_tactic=True,
    )


def _packet_error(line: str, number: int, code: str, message: str, **details: Any) -> host.WorkerResultError:
    return host.WorkerResultError(
        message, diagnostics=[{"code": code, "line": number, **line_protocol.line_shape(line), **details}],
    )


def validate(task: AgentRequest, output: str, *, chunk: dict, source_rows: dict,
             scope_fields: dict[str, dict] | None = None) -> dict[str, Any]:
    """Require precise packet refs and a supported finding, curation proposal or explicit dismissal per flag."""
    allowed = task.metadata["assessment_refs"]
    try:
        lines = line_protocol.strict_lines(output, output_name="assessment")
    except line_protocol.LineProtocolError as exc:
        raise host.WorkerResultError(str(exc), diagnostics=[exc.diagnostic]) from exc
    if not lines[0].startswith("RESULT\t"):
        raise _packet_error(
            lines[0], 1, "invalid_result_header", "assessment must start with a RESULT record",
            record="RESULT", expected_fields=2,
        )
    worker_lines = []
    dispositions = {}
    dismissed = []
    for number, line in enumerate(lines, 1):
        fields = line.split("\t")
        kind = fields[0]
        if kind in {"DISMISS", "UPLIFT", "EVIDENCE", "CONTEXT"}:
            # The legacy worker accepts CONTEXT<tab>ref<tab>text. Require the
            # finding-linked grammar here before handing it the full source map.
            if kind == "CONTEXT" and (len(fields) < 5 or re.fullmatch(r"S[0-9]+-R[0-9]+", fields[1])):
                raise _packet_error(
                    line, number, "invalid_assessment_context",
                    "assessment CONTEXT requires a finding ID, exact packet ref, type and notes",
                    record=kind, expected_fields=5,
                )
            column = 1 if kind in {"DISMISS", "UPLIFT"} else 2
            if len(fields) <= column or fields[column] not in allowed:
                raise _packet_error(
                    line, number, "unassigned_assessment_reference",
                    f"{kind} must cite an exact reference assigned to this assessment packet",
                    record=kind, allowed=sorted(allowed)[:50],
                )
            ref = fields[column]
            permitted = _FLAG_RECORDS.get(allowed[ref], [])
            if kind not in permitted:
                raise _packet_error(
                    line, number, "assessment_flag_mismatch", "record is incompatible with the assigned flag",
                    record=kind, ref=ref, allowed=permitted,
                )
            if kind != "CONTEXT":
                if ref in dispositions and (kind != "EVIDENCE" or dispositions[ref] != "EVIDENCE"):
                    raise _packet_error(
                        line, number, "conflicting_assessment_decision",
                        "assessment returned conflicting or duplicate decisions", record=kind, ref=ref,
                    )
                dispositions[ref] = kind
            if kind == "DISMISS":
                if len(fields) != 3 or not fields[2].strip():
                    raise _packet_error(
                        line, number, "invalid_dismissal", "DISMISS requires a reference and a reason",
                        record=kind, ref=ref, expected_fields=3,
                    )
                dismissed.append({
                    "ref": ref, "reason": fields[2].strip(),
                    "source": references.source_provenance(source_rows[ref], reference=ref),
                })
                worker_lines.append("")  # Preserve packet line numbers for worker validation.
                continue
        worker_lines.append(line)
    missing = set(allowed) - dispositions.keys()
    if missing:
        raise host.WorkerResultError(
            "assessment is missing decisions for " + ", ".join(sorted(missing)),
            diagnostics=[{"code": "missing_assessment_decision", "ref": ref} for ref in sorted(missing)],
        )
    try:
        result = _worker("\n".join(worker_lines), chunk, source_rows, allow_golden=True)
    except host.WorkerResultError as exc:
        # The shared legacy parser can include arbitrary returned tokens or values.
        defects = recovery.safe_defects(exc.diagnostics)
        for defect in defects:
            line_number = defect.get("line", 0)
            if 1 <= line_number <= len(lines):
                defect.update(line_protocol.line_shape(lines[line_number - 1]))
        raise host.WorkerResultError("assessment record failed validation", diagnostics=defects) from None
    if scope_fields:
        cited = [row for finding in result["findings"] for row in finding["rows"]]
        for row in [*cited, *result["relevant_context"]]:
            if scope_fields.get(row["ref"]):
                row["source"]["native_scope_fields"] = scope_fields[row["ref"]]
    if any(f["report_priority"] == "unranked" for f in result["findings"]):
        raise host.WorkerResultError(
            "each assessed FINDING requires its own PRIORITY record and rationale",
            diagnostics=[{"code": "missing_finding_priority", "record": "PRIORITY"}],
        )
    # Golden proposals identify an authoritative row for later curation.
    # Keep its locator and decision, never its hydrated payload.
    result["uplift_candidates"] = [
        {key: row[key] for key in ("ref", "scope", "summary", "source")}
        for row in result["uplift_candidates"]
    ]
    result["assessment_text"] = "\n".join(lines)
    result["assessment_dismissals"] = dismissed
    return result


def combine(
    *, chunk: dict, flags: list[dict[str, str]], results: Iterable[dict], source_rows: dict,
) -> dict[str, Any]:
    """Return one worker for the real chunk, keeping packet-local finding and context identities linked."""
    result = _worker("RESULT\tno_reportable_findings\nEND", chunk, source_rows, allow_golden=False)
    result["assessment_dismissals"] = []
    packet_results = list(results)
    decisions = set()
    for index, packet in enumerate(packet_results, start=1):
        ids = {
            f["id"]: (f"P{index}-{f['id']}" if len(packet_results) > 1 else f["id"])
            for f in packet["findings"]
        }
        result["findings"].extend({**f, "id": ids[f["id"]]} for f in packet["findings"])
        result["relevant_context"].extend(
            {**context, "finding_id": ids.get(context["finding_id"], "")} for context in packet["relevant_context"]
        )
        for key in ("assessment_dismissals", "uplift_candidates", "limitations", "bounded_follow_up"):
            result[key].extend(packet[key])
        packet_refs = {r["ref"] for f in packet["findings"] for r in f["rows"]}
        packet_refs.update(r["ref"] for key in ("assessment_dismissals", "uplift_candidates") for r in packet[key])
        if decisions & packet_refs:
            raise ValueError("assessment packets returned overlapping source decisions")
        decisions.update(packet_refs)
    if decisions != {f["ref"] for f in flags}:
        raise ValueError("assessment coverage does not match the triaged flags")
    result["result"] = "findings" if result["findings"] else "no_reportable_findings"
    for key in ("limitations", "bounded_follow_up"):
        result[key] = list(dict.fromkeys(result[key]))
    lines = recovery.worker_text(result, allow_unmapped_tactic=True).splitlines()[:-1]
    lines.extend(f"DISMISS\t{row['ref']}\t{row['reason']}" for row in result["assessment_dismissals"])
    result["assessment_text"] = "\n".join([*lines, "END"])
    return result
