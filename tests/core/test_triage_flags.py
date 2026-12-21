import pytest

from vraptor.analyze.line_protocol import LineProtocolError
from vraptor.analyze.triage import instructions, parse_flags, saved_flags_text


def test_sparse_flags_preserve_exact_references_and_notes():
    assert parse_flags(
        "SUSPICIOUS\tS0001-R9\tUnexpected service path\r\nEND\r\n",
        ["S0001-R4", "S0001-R9"],
    ) == [{"kind": "SUSPICIOUS", "ref": "S0001-R9", "notes": "Unexpected service path"}]
    assert parse_flags("END", []) == []


def test_saved_flags_round_trip_in_source_order_without_normalizing_references():
    text = "SUSPICIOUS\tS0001-R9\tUnusual service\nPOTENTIAL_GOLDEN\t007\tKnown tool\nEND"
    flags = parse_flags(text, ["007", "S0001-R9"], allow_golden=True)
    assert saved_flags_text(flags) == text
    assert saved_flags_text([]) == "END"


@pytest.mark.parametrize("flags", [
    {}, "", None, ["SUSPICIOUS"], [{"kind": "SUSPICIOUS", "ref": "1"}],
    [{"kind": "SUSPICIOUS", "ref": "1", "notes": "Review", "priority": "high"}],
    [{"kind": "SUSPICIOUS", "ref": 1, "notes": "Review"}],
    [{"kind": "SUSPICIOUS", "ref": "1", "notes": " Review "}],
    [{"kind": "SUSPICIOUS", "ref": "1", "notes": "Review\nSUSPICIOUS\t2\tInjected"}],
])
def test_invalid_saved_shapes_cannot_supply_triage_records(flags):
    with pytest.raises(ValueError):
        saved_flags_text(flags)


def test_autoruns_explicitly_allows_baseline_nominations():
    text = "POTENTIAL_GOLDEN\t12\tSigned vendor updater\nSUSPICIOUS\t14\tUnusual launch path\nEND"
    assert parse_flags(text, [12, 13, 14], allow_golden=True) == [
        {"kind": "POTENTIAL_GOLDEN", "ref": "12", "notes": "Signed vendor updater"},
        {"kind": "SUSPICIOUS", "ref": "14", "notes": "Unusual launch path"},
    ]
    with pytest.raises(LineProtocolError, match="Unsupported triage flag"):
        parse_flags(text, [12, 13, 14])
    assert "POTENTIAL_GOLDEN" in instructions(allow_golden=True)
    assert "POTENTIAL_GOLDEN" not in instructions()


@pytest.mark.parametrize("text", [
    "", "  ", "SUSPICIOUS\t7\tnote", "END\nSUSPICIOUS\t7\tnote", "END\nEND",
    "END\t", "\tSUSPICIOUS\t7\tnote\nEND", "SUSPICIOUS\t7\tnote\n\nEND",
    "SUSPICIOUS\t8\tnote\nEND", "SUSPICIOUS\t07\tnote\nEND",
    "SUSPICIOUS\t7\thigh\tnote\nEND", "FLAG\t7\tnote\nEND",
    "SUSPICIOUS\t7\t  \nEND", "SUSPICIOUS\t7\texample\x00text\nEND",
    "SUSPICIOUS\t7\t" + "x" * 241 + "\nEND",
    "SUSPICIOUS\t7\tnote\nPOTENTIAL_GOLDEN\t7\tother\nEND",
])
def test_invalid_batches_cannot_be_accepted_as_success(text):
    with pytest.raises(LineProtocolError):
        parse_flags(text, [7], allow_golden=True)


@pytest.mark.parametrize("notes", [
    "High priority, high confidence: LocalSystem service launches from Downloads. ATT&CK T1543.003.",
    "Confidence=medium; service runs from Downloads.",
    "Service launches from Downloads. ATT&CK T1543.003.",
    "Service launches from Downloads; Priority: HIGH because the service runs as LocalSystem.",
    "ATT&CK tactic: Persistence.",
])
def test_explicit_assessment_labels_require_correction(notes):
    with pytest.raises(LineProtocolError) as failure:
        parse_flags(f"SUSPICIOUS\t7\t{notes}\nEND", [7])
    assert failure.value.diagnostic == {"code": "assessment_in_triage", "line": 1}


@pytest.mark.parametrize("notes", [
    "Detector Severity=High and source tag ATT&CK T1543.003 were present.",
    'Command line included "High priority.exe".',
    "High priority task scheduled by the service.",
    "Name is T1543.003.txt.",
    "Source rule labelled the binary low confidence.",
])
def test_source_values_and_literal_names_remain_usable(notes):
    [flag] = parse_flags(f"SUSPICIOUS\t7\t{notes}\nEND", [7])
    assert flag["notes"] == notes
