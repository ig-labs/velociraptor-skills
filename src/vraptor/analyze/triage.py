"""Sparse high-volume flags, shared by flow and hunt reviewers."""

import re
from collections.abc import Iterable

from vraptor.analyze.line_protocol import LineProtocolError, strict_lines, tab_fields
from vraptor.autoruns import SUPPORTED_AUTORUNS_ARTIFACTS


TRIAGE_CONTRACT = "triage-flags-v2"
_SUSPICIOUS = "SUSPICIOUS"
_GOLDEN = "POTENTIAL_GOLDEN"
_MAX_NOTES = 240

# Standalone assessment labels, e.g. "High priority: ..." or "...; Confidence=low".
# A source field such as "Detector Severity=High" or a filename remains evidence.
_LEVEL = r"(?:critical|high|medium|moderate|low|informational)"
_ASSESSMENT_LABEL = re.compile(
    rf"""
    (?:^|[.;]\s+)\[?(?:
        (?:priority|confidence) \s* [:=] \s* {_LEVEL}\b
      | {_LEVEL} [\s-] (?:priority|confidence) (?=\s*(?:$|[:,;\]]|\.(?:\s|$)))
      | (?:MITRE\s+)? ATT&CK \s+ (?:tactic|technique|mapping) \s* [:=]
      | (?:MITRE\s+)? ATT&CK [\s:=]+ TA?\d{{4}} (?:\.\d{{3}})? (?=\s*(?:$|[:,;\]]|\.(?:\s|$)))
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)


def artifact_allows_golden(artifact: str) -> bool:
    """Recognize an Autoruns artifact, including a named result under it."""
    return artifact.split("/", 1)[0] in SUPPORTED_AUTORUNS_ARTIFACTS


def saved_flags_text(flags: object) -> str:
    """Restore canonical JSON flags for revalidation against the current batch."""
    if not isinstance(flags, list):
        raise ValueError("Saved triage flags must be a list")
    records = []
    for flag in flags:
        if (not isinstance(flag, dict) or flag.keys() != {"kind", "ref", "notes"}
                or any(not isinstance(value, str) or not value.isprintable() for value in flag.values())
                or flag["notes"] != flag["notes"].strip()):
            raise ValueError("Invalid saved triage flag")
        records.append("\t".join((flag["kind"], flag["ref"], flag["notes"])))
    return "\n".join([*records, "END"])


def instructions(*, allow_golden: bool = False) -> str:
    """Render the model-facing record grammar for the active review."""
    records = [f"{_SUSPICIOUS}<TAB>ref<TAB>notes"]
    if allow_golden:
        records.append(f"{_GOLDEN}<TAB>ref<TAB>notes")
    return (
        f"Output contract {TRIAGE_CONTRACT}. Review every supplied row or group. "
        "Flag evidence that warrants further assessment. "
        + ("Use POTENTIAL_GOLDEN for an Autoruns item worth baseline review. " if allow_golden else "")
        + "Return one record per flagged reference using literal tabs:\n"
        + "\n".join(records)
        + f"\nCopy each ref exactly from this batch. Give one concrete observation in at most {_MAX_NOTES} "
        "characters on one line. Describe the observed source fields that led to the flag. "
        "Leave priority, confidence, and ATT&CK assignments out of your notes, even if the question "
        "requests them. The reasoning pass supplies these. Attribute any existing detector rating "
        "or tag to its source field. "
        "Finish with END on its own line. Return just END when there are no flags."
    )


def parse_flags(
    text: str,
    allowed_refs: Iterable[str | int],
    *,
    allow_golden: bool = False,
) -> list[dict[str, str]]:
    """Validate the whole batch before returning any flags, retaining native reference spellings."""
    lines = strict_lines(text, output_name=TRIAGE_CONTRACT)
    # strict_lines trims outer whitespace for legacy grammars. A leading or
    # trailing tab in this grammar is an additional field, including on END.
    if text.splitlines() != lines:
        raise LineProtocolError("Unexpected whitespace outside triage records", "invalid_envelope")
    allowed = {str(ref) for ref in allowed_refs}
    kinds = {_SUSPICIOUS, _GOLDEN} if allow_golden else {_SUSPICIOUS}
    flags = []
    seen = set()
    for number, line in enumerate(lines[:-1], 1):
        fields = tab_fields(line)
        if len(fields) != 3:
            raise LineProtocolError("Expected flag, reference and notes", "invalid_field_count", line=number)
        kind, ref, notes = fields
        if kind not in kinds:
            raise LineProtocolError("Unsupported triage flag", "unsupported_record", line=number)
        if not ref or ref not in allowed:
            raise LineProtocolError("Reference is absent from this batch", "unknown_reference", line=number)
        if ref in seen:
            raise LineProtocolError("Reference was flagged twice", "duplicate_reference", line=number)
        notes = notes.strip()
        if not notes or len(notes) > _MAX_NOTES or not notes.isprintable():
            raise LineProtocolError("Expected short single-line notes", "invalid_notes", line=number)
        if _ASSESSMENT_LABEL.search(notes):
            raise LineProtocolError(
                "Triage notes require source observations; leave assessment labels to reasoning",
                "assessment_in_triage", line=number,
            )
        seen.add(ref)
        flags.append({"kind": kind, "ref": ref, "notes": notes})
    return flags
