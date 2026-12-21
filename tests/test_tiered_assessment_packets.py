"""Source binding, dispositions and reasoning-route limits for flagged evidence."""

import json

import pytest

from vraptor.analyze import host, limits, recovery, report_priority, runtime
from vraptor.analyze import triage_assessment as assessment
from vraptor.autoruns import HASH_KEY_GUIDANCE, SIGNER_GUIDANCE


FIRST, SECOND, GOLDEN, CLEAN = "S0001-R1", "S0001-R2", "S0002-R1", "S0002-R2"
CHUNK = {
    "artifact": "Windows.Sysinternals.Autoruns",
    "task_chunk_index": 1,
    "task_chunk_count": 3,
    "chunk_index": 1,
    "row_start": 4,
    "row_end": 8,
    "row_count": 4,
}
ROWS = {
    ref: {
        "_SourceRef": ref, "_FlowId": "F.packet.test", "_Hostname": "provenance-only",
        "_Artifact": CHUNK["artifact"], "Entry": value,
    }
    for ref, value in zip((FIRST, SECOND, GOLDEN, CLEAN), ("first-entry", "second-entry", "baseline-entry", "clean-entry"))
}
FLAGS = [
    {"ref": FIRST, "kind": "SUSPICIOUS", "notes": "Investigate the first entry."},
    {"ref": SECOND, "kind": "SUSPICIOUS", "notes": "Investigate the second entry."},
    {"ref": GOLDEN, "kind": "POTENTIAL_GOLDEN", "notes": "Review for curation."},
]


def tasks(flags=FLAGS, *, chunk=CHUNK, rows=ROWS, native=None, scope_fields=None, **reasoning_overrides):
    budget = limits.AnalysisLimits().as_dict()
    return assessment.make_tasks(
        chunk=chunk, question="Which entries need further investigation?", source_rows=rows,
        flags=flags, task_id="workers-1", native=native, scope_fields=scope_fields,
        plan={
            "analysis_limits": {**budget, "maximum_input_tokens": 1},
            "analysis_limits_by_route": {
                "high-volume": {**budget, "maximum_input_tokens": 1},
                "reasoning": {**budget, **reasoning_overrides},
            },
        },
    )


def finding(ref=FIRST):
    return [
        "FINDING\tF1\tmedium\tPersistence\tStartup entry warrants investigation.",
        "PRIORITY\tF1\thigh\tThis entry permits repeated execution.",
        f"EVIDENCE\tF1\t{ref}",
    ]


def review(task, *records):
    kind = "findings" if any(line.startswith("FINDING\t") for line in records) else "no_reportable_findings"
    return assessment.validate(task, "\n".join([f"RESULT\t{kind}", *records, "END"]), chunk=CHUNK, source_rows=ROWS)


def combine(flags, packets):
    return assessment.combine(chunk=CHUNK, source_rows=ROWS, flags=flags, results=packets)


def test_pack_only_flagged_rows_then_hydrate_each_disposition():
    task, = tasks()
    assert task.metadata["stage"] == "assessment"
    assert task.metadata["analysis_routing"]["route"] == "reasoning"
    for flag in FLAGS:
        assert flag["ref"] in task.prompt and flag["notes"] in task.prompt
        assert ROWS[flag["ref"]]["Entry"] in task.prompt
    for hidden in (CLEAN, "clean-entry", "_Hostname", "provenance-only"):
        assert hidden not in task.prompt
    result = review(task, *finding(), f"DISMISS\t{SECOND}\tApproved local entry.",
                    f"UPLIFT\t{GOLDEN}\tsite\tConsider for the approved baseline.")
    finding_result, = result["findings"]
    evidence, = finding_result["rows"]
    assert (finding_result["report_priority"], finding_result["confidence"]) == ("high", "medium")
    assert (evidence["ref"], evidence["fields"]) == (FIRST, {"Entry": "first-entry"})
    assert evidence["source"]["flow_id"] == "F.packet.test"
    assert result["assessment_dismissals"][0]["ref"] == SECOND
    assert result["uplift_candidates"][0]["ref"] == GOLDEN
    assert result["uplift_candidates"][0]["source"]["source_alias"] == "S0002"


@pytest.mark.parametrize("flags,records", [
    (FLAGS[:2], finding()),
    (FLAGS[:1], [*finding(), f"DISMISS\t{FIRST}\tAlso reject."]),
    (FLAGS[:1], [f"DISMISS\t{FIRST}\tReviewed.", f"DISMISS\t{FIRST}\tReviewed twice."]),
    (FLAGS[:1], [f"DISMISS\t{FIRST}\t"]),
    (FLAGS[:1], [finding()[0], finding()[2]]),
    (FLAGS[:1], finding(CLEAN)),
    (FLAGS[:1], finding("S9999-R999")),
    (FLAGS[:1], finding("S0001-R01")),
    (FLAGS[:1], [*finding(), f"CONTEXT\tF1\t{CLEAN}\tgeneral\tClean row."]),
    (FLAGS[:1], [f"UPLIFT\t{FIRST}\tsite\tApproved entry."]),
    (FLAGS[2:], finding(GOLDEN)),
    (FLAGS[2:], [f"DISMISS\t{GOLDEN}\tRejected.", f"CONTEXT\t-\t{GOLDEN}\tenvironment\tContext."]),
], ids=[
    "missing-second-decision", "finding-also-dismissed", "duplicate-dismissal", "empty-dismissal",
    "missing-priority", "unflagged-row", "invented-ref", "nonexact-ref", "unflagged-context",
    "suspicious-marked-golden", "golden-finding", "golden-investigative-context",
])
def test_reject_wrong_reference_or_disposition(flags, records):
    task, = tasks(flags)
    with pytest.raises(ValueError):
        review(task, *records)


@pytest.mark.parametrize(("record", "code", "count"), [
    ("DISMISS\tPRIVATE_REF\tPRIVATE_REASON", "unassigned_assessment_reference", 3),
    (f"CONTEXT\t{FIRST}\tPRIVATE_CONTEXT", "invalid_assessment_context", 3),
    (f"DISMISS\t{GOLDEN}\t", "invalid_dismissal", 3),
    (f"UPLIFT\t{FIRST}\tsite\tPRIVATE_NOTE", "assessment_flag_mismatch", 4),
    (f"DISMISS\t{SECOND}\tPRIVATE_DUPLICATE", "conflicting_assessment_decision", 3),
    ("PRIVATE_TOKEN\tPRIVATE_TEXT", "unsupported_record", 2),
])
def test_assessment_failure_keeps_packet_position_without_rejected_text(record, code, count):
    task, = tasks(FLAGS if code == "invalid_dismissal" else FLAGS[:2])
    with pytest.raises(host.WorkerResultError) as caught:
        review(task, f"DISMISS\t{SECOND}\tApproved entry.", *finding(), record)
    defects = caught.value.diagnostics
    assert defects == recovery.safe_defects(defects)
    assert defects[0]["code"] == code
    assert defects[0]["line"] == 6
    assert defects[0]["field_count"] == count
    assert defects[0]["line_class"] == "tab_record"
    correction = runtime.render_retry_prompt("", error=str(caught.value), diagnostics=defects, stage="assessment")
    assert "PRIVATE" not in str(caught.value) + json.dumps(defects) + correction
    assert "DISMISS" in correction and code in correction
    assert "DISPOSITION" not in correction


def test_clean_chunk_requires_zero_assessment_packets():
    assert tasks([]) == []
    result = combine([], [])
    assert result["result"] == "no_reportable_findings"
    assert result["row_count"] == len(ROWS)
    assert not result["findings"] and not result["uplift_candidates"]


@pytest.mark.parametrize(("artifact", "fields", "explain_signer", "explain_hash_key"), [
    ("Windows.Sysinternals.Autoruns", {"HashKey": "a" * 40, "Signer": ""}, True, True),
    ("Windows.Sysinternals.Autoruns", {"ImageSHA1": "a" * 40}, True, False),
    ("Windows.Sysinternals.Autoruns.Filtered", {"Signer": "(Not verified) Example"}, True, False),
    ("Windows.Sysinternals.Autoruns/Entries", {"HashKey": "named-source-entry"}, True, True),
    ("DetectRaptor.Windows.Detection.Evtx", {"HashKey": "a" * 40}, False, False),
    ("Example.Rows", {"Entry": "reviewed"}, False, False),
])
def test_assessment_rubric_and_autoruns_field_semantics(artifact, fields, explain_signer, explain_hash_key):
    # An unselected row may also have a HashKey. It must not change the input for this flag.
    rows = {FIRST: fields, CLEAN: {"HashKey": "unselected"}}
    task, = tasks(FLAGS[:1], chunk={**CHUNK, "artifact": artifact}, rows=rows)
    instructions, evidence = task.prompt.split("Flagged evidence (one JSON object per row):\n")
    assert report_priority.ASSESSMENT_PRIORITY_GUIDANCE in instructions
    assert (SIGNER_GUIDANCE in instructions) == explain_signer
    assert (HASH_KEY_GUIDANCE in instructions) == explain_hash_key
    assert json.loads(evidence)["fields"] == fields


@pytest.mark.parametrize("packet_bound", ["maximum_analysis_item_rows", "maximum_output_tokens"])
def test_multi_packet_finding_and_context_ids_remain_source_bound(packet_bound):
    packets = tasks(FLAGS[:2], **{packet_bound: 1})
    assert len(packets) == 2
    outputs = [
        review(task, *finding(ref), f"CONTEXT\tF1\t{ref}\tprocess\tProcess is material.")
        for task, ref in zip(packets, (FIRST, SECOND))
    ]
    merged = combine(FLAGS[:2], outputs)
    finding_refs = {f["id"]: f["rows"][0]["ref"] for f in merged["findings"]}
    assert len(finding_refs) == 2 and set(finding_refs.values()) == {FIRST, SECOND}
    assert [(context["finding_id"], context["ref"]) for context in merged["relevant_context"]] == list(finding_refs.items())
    assert merged["row_count"] == len(ROWS)
    assert merged["chunk_index"] == CHUNK["task_chunk_index"]
    assert merged["row_start"] == CHUNK["row_start"]
    whole, = tasks(FLAGS[:2])
    replayed = assessment.validate(whole, merged["assessment_text"], chunk=CHUNK, source_rows=ROWS)
    assert replayed["findings"] == merged["findings"]
    assert replayed["relevant_context"] == merged["relevant_context"]
    for incomplete_or_overlapping in (outputs[:1], [*outputs, outputs[0]]):
        with pytest.raises(ValueError):
            combine(FLAGS[:2], incomplete_or_overlapping)
    with pytest.raises(ValueError):
        review(packets[0], *finding(SECOND))


@pytest.mark.parametrize("bound", ["maximum_input_tokens", "maximum_evidence_tokens_per_item", "maximum_analysis_item_bytes"])
def test_single_row_that_exceeds_reasoning_budget_is_reported(bound):
    with pytest.raises(ValueError, match=FIRST):
        tasks(FLAGS[:1], **{bound: 1})


@pytest.mark.parametrize("invalid", [
    [FLAGS[0], FLAGS[0]],
    [{**FLAGS[0], "ref": "S9999-R999"}],
    [{**FLAGS[0], "kind": "OTHER"}],
])
def test_invalid_flag_cannot_enter_an_assessment_packet(invalid):
    with pytest.raises(ValueError):
        tasks(invalid)


def packet_row(task):
    return json.loads(task.prompt.split("Flagged evidence (one JSON object per row):\n")[1])


def test_oversize_native_item_preserves_reference_scope_and_binds_projection_to_source():
    source = {"ComputerName": None, "Timestamp": 0, "Hostname": "", "TimeCreated": False,
              "Opaque": "omitted-private-detail" * 100, "_SourceRef": "S9999-R5"}
    packet, = tasks(FLAGS[:1], native={FIRST: source}, maximum_analysis_item_bytes=600)
    row = packet_row(packet)
    assert row["ref"] == FIRST
    assert row["field_scope"] == "review_projection"
    assert row["fields"] == {"Entry": "first-entry"}
    assert row["bound_host"] == {"hostname": "provenance-only"}
    assert row["native_scope_fields"] == {"ComputerName": None, "Timestamp": 0, "Hostname": "", "TimeCreated": False}
    assert "omitted-private-detail" not in packet.prompt and "S9999-R5" not in packet.prompt
    updated, = tasks(FLAGS[:1], native={FIRST: {**source, "Opaque": source["Opaque"] + "!"}},
                     maximum_analysis_item_bytes=600)
    assert packet_row(updated)["source_sha256"] != row["source_sha256"]
    assert "contains only selected fields" in packet.prompt


def test_native_key_time_and_record_time_keep_their_distinct_meanings():
    row = {"KeyMTime": "2024-12-18", "TimeCreated": "2024-12-19", "OtherTimestamp": "unrelated",
           "Timestamp": ["not a scalar"], "Host": "x" * 257}
    assert assessment.native_scope_fields(row) == {"KeyMTime": "2024-12-18", "TimeCreated": "2024-12-19"}


def test_oversized_native_rows_pack_their_projections_together_from_the_spool():
    refs = [f"S0001-R{index}" for index in range(1, 25)]
    flags = [{"ref": ref, "kind": "SUSPICIOUS", "notes": "Review entry."} for ref in refs]
    rows = {ref: {"Entry": ref} for ref in refs}
    scope = {}
    reads = []

    class IndexOnlyRows:
        def __getitem__(self, ref):
            reads.append(ref)
            return {"Host": ref, "Opaque": "x" * (1024 * 1024)}

    packet, = tasks(flags, chunk={**CHUNK, "artifact": "Example.Rows"}, rows=rows, native=IndexOnlyRows(),
                    scope_fields=scope, maximum_analysis_item_bytes=16_384)
    body = packet.prompt.split("Flagged evidence (one JSON object per row):\n")[1]
    assert len(body.encode()) <= 16_384 and "Opaque" not in body
    projected = [json.loads(line) for line in body.splitlines()]
    assert [row["ref"] for row in projected] == reads == refs
    assert all(row["fields"] == rows[row["ref"]] and row["field_scope"] == "review_projection" for row in projected)
    assert len({row["source_sha256"] for row in projected}) == len(refs)
    assert scope == {ref: {"Host": ref} for ref in refs}


@pytest.mark.parametrize(("limit", "value"), [("maximum_input_tokens", 1800), ("maximum_evidence_tokens_per_item", 350)])
def test_token_oversize_fallback_packs_using_native_hash_guidance(limit, value):
    large = {"Details": "native evidence words " * 5000}
    native = {FIRST: large, SECOND: {**large, "HashKey": "native-key"}}
    packet, = tasks(FLAGS[:2], native=native, **{limit: value})
    instructions, evidence = packet.prompt.split("Flagged evidence (one JSON object per row):\n")
    assert HASH_KEY_GUIDANCE in instructions
    assert [json.loads(line)["field_scope"] for line in evidence.splitlines()] == ["review_projection"] * 2
    assert "native evidence words" not in evidence


def test_missing_captured_row_cannot_be_assessed_from_a_projection():
    with pytest.raises(ValueError, match=f"Missing captured assessment source row {SECOND}"):
        tasks(FLAGS[:2], native={FIRST: {"Entry": "only captured row"}})


def test_assessment_distinguishes_a_supported_observation_from_an_attack_tactic():
    packet, = tasks(FLAGS[:1])
    records = finding()
    records[0] = records[0].replace("Persistence", "-")
    result = review(packet, *records)
    assert result["findings"][0]["domains"] == []
    assert "\t-\t" in combine(FLAGS[:1], [result])["assessment_text"]
    with pytest.raises(host.WorkerResultError, match="unsupported ATT&CK tactic"):
        host.validate_context_worker_result(
            "\n".join(["RESULT\tfindings", *records, "END"]), artifact=CHUNK["artifact"],
            chunk_index=1, chunk_count=3, row_start=4, row_end=8, expected_row_count=4, source_rows=ROWS,
        )
