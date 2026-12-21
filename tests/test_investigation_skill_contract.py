"""A5 contract checks for agent-applied investigation rules in the skills.

These rules are applied by the operator's agent, not by vraptor code. The
tests pin the wording and routing that the agent reads. They do not evaluate
an agent's behaviour; the live smoke checklist covers that.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"


def _text(relative: str) -> str:
    return " ".join((SKILLS / relative).read_text().split())


def _section(relative: str, heading: str) -> str:
    raw = (SKILLS / relative).read_text()
    body = raw.split(f"## {heading}\n", 1)[1]
    return " ".join(re.split(r"\n## ", body, maxsplit=1)[0].split())


def _anchors(relative: str) -> set[str]:
    headings = re.findall(r"^#+ (.+)$", (SKILLS / relative).read_text(), re.M)
    return {re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-") for h in headings}


def _assert_link(source: str, target: str, anchor: str) -> None:
    link = f"{target}#{anchor}"
    assert link in (SKILLS / source).read_text(), f"{source} does not link {link}"
    resolved = (SKILLS / source).parent / target
    assert resolved.is_file()
    assert anchor in _anchors(str(resolved.resolve().relative_to(SKILLS.resolve())))


def test_triage_ranking_orders_indicator_exposure_then_availability_pilot():
    section = _section("velociraptor-hunting/references/task-intent-and-output.md",
                       "Coverage and triage candidates")
    order = [
        "direct host indicator or incident behavior",
        "independently verified exposure",
        "availability alone to select an explicitly labelled pilot",
    ]
    positions = [section.find(phrase) for phrase in order]
    assert -1 not in positions and positions == sorted(positions)
    assert "Availability breaks ties within evidence groups" in section
    assert "carry both source assignments" in section
    assert "name match alone cannot establish the conflicting hash" in section
    assert "only when Y is a verified target baseline" in section
    assert "say the target denominator is unknown" in section
    _assert_link("velociraptor-hunting/SKILL.md", "references/task-intent-and-output.md",
                 "coverage-and-triage-candidates")


def test_unchanged_progress_is_not_reported_unsolicited():
    collection = _text("velociraptor-collection/SKILL.md")
    assert "Reply to status requests from the latest observation" in collection
    assert "Send unsolicited updates when a finding, coverage, failure or required decision changes" in collection
    host = _text("velociraptor-host-analysis/SKILL.md")
    assert "Notify the operator when findings, review dispositions, coverage or decisions change" in host
    assert "Answer explicit status requests from the latest saved state" in host
    assert "Report changed findings, coverage, failures or decisions" in _text("velociraptor-hunting/SKILL.md")


def test_relevant_filename_routes_to_upload_inventory_before_content():
    host = _text("velociraptor-host-analysis/SKILL.md")
    assert "If a selected filename bears directly on an open question" in host
    assert "flow upload inventory" in host
    _assert_link("velociraptor-host-analysis/SKILL.md",
                 "../velociraptor-collection/references/export-and-state.md", "review-uploaded-files")
    _assert_link("velociraptor-collection/SKILL.md", "references/export-and-state.md", "review-uploaded-files")
    workflow = _section("velociraptor-collection/references/export-and-state.md", "Review uploaded files")
    assert workflow.find("--inventory-only") < workflow.find("For an authorized content review")
    assert "selected, present, verified and actually reviewed" in workflow


def test_current_findings_request_routes_to_partial_report():
    host = _text("velociraptor-host-analysis/SKILL.md")
    assert "If asked for current findings during an existing request, render its saved reviews immediately" in host
    assert "vraptor reports render --case-root PATH --id CASE --host HOST --request-id REQUEST" in host


def test_handoff_requires_summary_timeline_limitations_and_decision_owners():
    """A6: the handoff draft rule names every required content element."""
    if not (SKILLS / "slack-outgoing-message").is_dir():
        pytest.skip("Slack skills are not part of this checkout")
    section = _section("slack-outgoing-message/SKILL.md", "Investigation handoffs")
    for element in (
        "current assessment with evidence references",
        "a UTC timeline",
        "coverage and limitations",
        "outstanding decisions with their owners (or owner unknown)",
    ):
        assert element in section, element
    _assert_link("slack-user-actions/SKILL.md", "../slack-outgoing-message/SKILL.md", "investigation-handoffs")
    _assert_link("slack-outgoing-message/SKILL.md", "../slack-user-actions/SKILL.md",
                 "investigation-handoff-delivery")
    delivery = _section("slack-user-actions/SKILL.md", "Investigation handoff delivery")
    assert "summary, timeline and outstanding decisions" in delivery
