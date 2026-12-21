"""Sparse aggregate flags retain their exact evidence until reasoning or deferral."""

import csv
import io

import pytest

from vraptor.analyze import stack_review, triage


def test_stack_flags_bind_evidence_and_only_reasoning_sets_priority(tmp_path, monkeypatch):
    monkeypatch.setattr(stack_review.triage_mode, "enabled", lambda: True)
    groups = [
        dict(artifact="Fixture.Events", scope={"Family": "example"}, stack_id="command",
             values=[value], count=1, accounting_id=f"group-{index}", query=f"query-{index}", env={})
        for index, value in enumerate(("unknown-binary", "expected", "rare-script", "opaque"), start=1)
    ]
    options = dict(workdir=tmp_path, question="Review", maximum_evidence_tokens=2000)

    def classify(*, prompt, **_):
        rules, data = prompt.rsplit("CSV:\n", 1)
        assert "SUSPICIOUS<TAB>ref<TAB>notes" in rules and "FLAG<TAB>" not in rules
        assert [row["RowId"] for row in csv.DictReader(io.StringIO(data))] == ["1", "2", "3", "4"]
        return "SUSPICIOUS\t4\tOpaque identifier.\nSUSPICIOUS\t3\tRare script.\nSUSPICIOUS\t1\tUnknown binary.\nEND", {}

    result = stack_review.review_streaming_groups(groups, **options, executor=classify, max_flagged_groups=1)
    first, = result["flagged_groups"]
    assert first["accounting_id"] == "group-1" and first["notes"] == "Unknown binary."
    assert not {"severity", "disposition", "priority", "confidence"} & first.keys()
    assert [(flag["ref"], flag["accounting_id"], flag["notes"]) for flag in result["pending_flags"]] == [
        ("3", "group-3", "Rare script."), ("4", "group-4", "Opaque identifier."),
    ]
    assert all("query" not in flag and "env" not in flag for flag in result["pending_flags"])
    assert result["manifest"]["triage_contract"] == triage.TRIAGE_CONTRACT
    assert result["manifest"]["flagged_group_count"] == 3
    assert result["manifest"]["pending_flag_count"] == 2

    def assess(*, prompt, **_):
        row, = csv.DictReader(io.StringIO(prompt.rsplit("CSV:\n", 1)[1]))
        assert row["GroupId"] == "group-1" and row["TriageNotes"] == "Unknown binary."
        assert row["SourceRows"] == '[{"Name":"native.exe"}]'
        return "ASSESSMENT\tgroup-1\tnotable\tmedium\tUnknown binary.\tConfirm signer.\nEND", {}

    enriched = dict(first, group_id=first["accounting_id"], source_rows=[{"Name": "native.exe"}])
    assessment, = stack_review.review_enriched_groups([enriched], **options, executor=assess)["assessments"]
    assert assessment["group_id"] == first["accounting_id"] and assessment["severity"] == "medium"


def test_stack_rejects_out_of_batch_flags_after_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(stack_review.triage_mode, "enabled", lambda: True)
    replies = iter(("SUSPICIOUS\t2\tUnknown row.\nEND", "POTENTIAL_GOLDEN\t1\tWrong capability.\nEND"))
    with pytest.raises(stack_review.GenericStackReviewError, match="unsupported_record"):
        stack_review.review_streaming_groups(
            [{"artifact": "Fixture", "count": 1}], workdir=tmp_path, question="Review",
            executor=lambda **_: (next(replies), {}),
        )
    assert list(replies) == []


def test_reasoning_dismissal_and_oversized_evidence_are_accounted(tmp_path, monkeypatch):
    monkeypatch.setattr(stack_review.triage_mode, "enabled", lambda: True)
    group = dict(kind="SUSPICIOUS", notes="Unusual script", count=1, artifact="Fixture.Scripts")
    groups = [
        dict(group, ref="1", group_id="g1", accounting_id="g1", source_rows=[{"Name": "known.cmd"}]),
        dict(group, ref="2", group_id="g2", accounting_id="g2", source_rows=[{"Text": "large " * 800}]),
    ]

    def assess(*, prompt, **_):
        assert "DISMISS<TAB>GroupId<TAB>" in prompt
        rows = list(csv.DictReader(io.StringIO(prompt.rsplit("CSV:\n", 1)[1])))
        assert [row["GroupId"] for row in rows] == ["g1"]
        return "DISMISS\tg1\tKnown maintenance script.\nEND", {}

    result = stack_review.review_enriched_groups(groups, workdir=tmp_path, question="Review",
                                                maximum_evidence_tokens=200, executor=assess)
    assert result["assessments"] == []
    dismissed, = result["omitted"]
    assert dismissed["ref"] == "1" and dismissed["reason"] == "Known maintenance script."
    assert "severity" not in dismissed
    pending, = result["pending_flags"]
    assert pending["accounting_id"] == "g2" and pending["pending_reason"] == "reasoning_evidence_token_limit"
    assert result["manifest"]["reviewed_group_count"] == result["manifest"]["pending_flag_count"] == 1
    assert result["manifest"]["omitted_group_count"] == 1

    # Deferring the first occurrence must never release its identity for reassignment.
    with pytest.raises(stack_review.GenericStackReviewError, match="unique non-empty GroupId"):
        stack_review.review_enriched_groups([groups[1], groups[1]], workdir=tmp_path, question="Review",
                                            maximum_evidence_tokens=200, executor=assess)
