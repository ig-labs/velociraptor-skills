"""Restricted customer artifact reports use synthetic, reference-bound evidence."""

import json

from vraptor.analyze import final_review, runtime, summary, triage_mode
from vraptor.analyze.reporting import ReportingPolicy, reporting_scope


def _candidate():
    artifact = "Example.History"
    rows = [
        {"ref": f"S0001-R{i}", "artifact": artifact, "fields": {"Account": "example"},
         "_full_fields": {"Account": "example", "Value": f"synthetic-{i}",
                          **({"Target": "example.invalid"} if i == 1 else {})},
         "source": {"client_id": "C.test", "flow_id": "F.test", "source_row_number": i}}
        for i in (1, 2)
    ]
    return {"artifact": artifact, "coverage": {"reviewed_rows": 2},
            "findings": [{"id": "F1", "confidence": "high", "domains": ["Credential Access"],
                          "summary": "Credential exposure", "evidence": rows}]}


def test_restricted_artifact_projection_retains_distinct_values_by_reference(monkeypatch):
    monkeypatch.setenv("EXAMPLE_OPERATOR_API_KEY", "unrelated-config-value")
    candidate = _candidate()
    worker = runtime._artifact_as_host_worker(candidate, index=0, count=1, retain_projection=True)
    workers = {"artifact-0": worker}
    prompt = final_review.prompt_suffix(
        workers=workers, plan={}, artifact_results=[candidate], analysis_contract=triage_mode.P2,
    )
    assert "distinct customer credential exposure" in prompt
    assert "answer to the incident question" in prompt
    assert "Exclude operator and tooling credentials used to run this investigation" in prompt
    assert "Never claim the report redacts cited values" in prompt
    assert "synthetic-1" not in prompt
    assert "distinct customer credential exposure" not in final_review.prompt_suffix(
        workers=workers, plan={"scope_type": "hunt"}, artifact_results=[candidate], analysis_contract=triage_mode.P2,
    )
    output = "\n".join([
        "ANSWER", "Account values were exposed.", "FINDINGS",
        "FINDING\tM1\thigh\tCredential Access\tCredential exposure.",
        "EVIDENCE\tM1\tS0001-R1", "EVIDENCE\tM1\tS0001-R2",
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Use is unknown.",
        "FOLLOW_UP", "Check rotation.", "DISPOSITIONS",
        "DISPOSITION\tA0001:F1\tsupported_finding\tM1\tS0001-R1,S0001-R2\tDistinct values.",
        "END",
    ])
    reviewed = final_review.validate(
        output, task="host-analysis", question="Which credentials were exposed?",
        expected_chunks=[{"row_count": 2, "chunk_index": 0, "chunk_count": 1}], accepted_chunks=workers,
    )
    publication = final_review.artifact_publication(candidate, reviewed)
    text = summary.render_artifact_report(publication)
    assert "Restricted customer evidence" in text and "C.test / F.test" in text
    assert text.count("### Evidence ") == 1
    assert '"Value": "synthetic-1"' in text and '"Value": "synthetic-2"' in text
    assert "Fields in `S0001-R2` that differ from `S0001-R1`" in text
    assert '"absent_fields"' in text and "unrelated-config-value" not in text
    assert "synthetic-1" not in json.dumps(summary.compact_result(publication))


def test_selected_context_survives_preview_limits_and_budget_exclusions_are_explicit():
    candidate = _candidate()
    value = "synthetic-context-" * 25
    candidate["relevant_context"] = [{
        "ref": "S0001-R3", "finding_id": "F1", "fields": {"Command": value},
        "artifact": candidate["artifact"], "summary": "Exposure context.", "context_type": "identity",
    }]
    rendered = summary.render_artifact_report(candidate)
    assert value in rendered and "S0001-R3" in rendered
    with reporting_scope(ReportingPolicy(evidence_chars=100)):
        limited = summary.render_artifact_report(candidate)
    assert "synthetic-1" in limited and "synthetic-2" not in limited
    assert "Field differences for `S0001-R2` exceeded" in limited
    assert "additional selected full-row group" in limited and value not in limited
