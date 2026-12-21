"""Operator output for the foreground hunt monitor."""
from __future__ import annotations

import sys

from vraptor.hunt import coverage, diagnostics


def _review_line(view: dict) -> str:
    review = view["review"]
    details = [review["status"].replace("_", " ")]
    if review.get("accepted_rows") is not None:
        details.append(f"{review['accepted_rows']} rows accepted")
    if review.get("changed_sources"):
        details.append(f"{review['changed_sources']} changed sources")
    if review.get("reason"):
        details.append(" ".join(str(review["reason"]).split())[:512])
    return " | ".join([view["hunt_id"], *details])


class Progress:
    """Emit a line when collection or review progress changes for a hunt."""

    def __init__(self):
        self.last_by_hunt: dict[str, str] = {}

    def __call__(self, view: dict) -> None:
        line = _review_line(view)
        stats = coverage.server_stats_line(view.get("server_hunt_stats"))
        if stats:
            line += " | " + stats
        if self.last_by_hunt.get(view["hunt_id"]) != line:
            print(line, file=sys.stderr, flush=True)
            self.last_by_hunt[view["hunt_id"]] = line


def render(result: dict) -> str:
    lines = [f"Hunt monitor finished ({result['handoff_reason'].replace('_', ' ')})."]
    if result.get("pending_artifacts"):
        lines.append("Group members still pending: " + ", ".join(result["pending_artifacts"]))
    for name, reason in (result.get("inventory_gaps") or {}).items():
        lines.append(f"Unavailable: {name} ({reason})")
    for view in result["hunts"]:
        lines.extend(["", _review_line(view)])
        execution = view.get("host_execution")
        if execution:
            lines.append(coverage.summary_line(execution))
            stats = coverage.server_stats_line(view.get("server_hunt_stats"))
            if stats:
                lines.append(stats)
            lines.extend(diagnostics.report_lines(execution))
        review = view["review"]
        if review.get("command"):
            lines.append(review["command"])
    if result.get("watcher_error"):
        lines.append("Completion watcher unavailable. " + " ".join(result["watcher_error"].split()))
    lines.extend(["", result["resume_command"]])
    return "\n".join(lines)


def exit_code(result: dict, *, status_only: bool) -> int:
    statuses = {view["review"]["status"] for view in result["hunts"]}
    if not statuses or statuses == {"inventory_failed"}:
        return 1
    if "inventory_failed" in statuses or result.get("pending_artifacts") or result.get("inventory_gaps"):
        return 2
    if status_only or statuses <= {"reviewed", "up_to_date"}:
        return 0
    return 2
