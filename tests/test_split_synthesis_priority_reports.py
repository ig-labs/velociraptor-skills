"""Report projections retain source-bound synthesis priority changes."""

import json
from pathlib import Path

from vraptor.analyze import report_command, summary


def test_priority_change_survives_consolidation_and_report_replay():
    finding = {"id": "F1", "summary": "Copied security log.", "report_priority": "medium"}
    change = {
        "from": "high", "to": "medium", "from_refs": ["S0001-R4"],
        "refs": ["S0001-R4", "S0002-R7"],
        "rationale": "The verified second copy preserves the audit trail.",
    }
    updated = {**finding, "priority_overrides": [change]}
    [merged] = summary.consolidate_exact_findings([finding, updated, updated], id_prefix="M")
    compact = summary.compact_result({"findings": [merged]})
    saved = json.loads(json.dumps(compact))
    assert saved["findings"][0]["priority_overrides"] == [change]
    expected = (
        "Priority changed from `high` on `S0001-R4` to `medium` "
        "based on `S0001-R4, S0002-R7`. " + change["rationale"]
    )
    assert expected in summary.render_artifact_report(saved)
    assert expected in report_command.render_saved_report(
        saved, checkpoint=Path("checkpoint.json"), checkpoint_hash="digest", scope="hunt",
    )
    assert expected in "\n".join(summary.render_compact_findings(
        {**saved, "primary_finding_count": 0}, _compacted=True,
    ))


def test_missing_or_empty_history_preserves_compact_output():
    finding = {"id": "M1", "summary": "Confirmed source.", "report_priority": "high"}
    previous = {"findings": [finding]}
    unchanged = {"findings": [{**finding, "priority_overrides": []}]}
    compact = summary.compact_result(unchanged)
    assert "priority_overrides" not in compact["findings"][0]
    assert compact == summary.compact_result(previous)
    assert summary.render_artifact_report(unchanged) == summary.render_artifact_report(previous)
