"""Request-scoped working state for bounded host reviews."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from vraptor.analyze import checkpoints
from vraptor.collect.monitor_handoff import attach_handoff
from vraptor.common import atomic_io


def work_file(paths: Mapping[str, Path], *, group_review: bool = True) -> Path:
    name = "group-review-state.json" if group_review else "host-review-state.json"
    return paths["request_dir"] / name


def persist_work(path: Path, state: dict[str, Any]) -> None:
    atomic_io.write_json_atomic(
        path, {"fingerprint": checkpoints.canonical_hash(state), "state": state},
        sort_keys=True,
    )


def restore_work(
    path: Path, current: dict[str, Any], *, binding: dict[str, str],
) -> dict[str, Any]:
    if path.is_file() and not path.is_symlink():
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            state = saved["state"]
            identity_fields = ("schema_version", "hostname", "client_id", "request_id", "analysis_identity")
            if (
                isinstance(state, dict)
                and all(state.get(key) == current.get(key) for key in identity_fields)
                and state.get("group_work_binding") == binding
                and saved.get("fingerprint") == checkpoints.canonical_hash(state)
            ):
                return state
        except (ValueError, OSError, KeyError, TypeError):
            pass
    if "group_work_binding" in current and current["group_work_binding"] != binding:
        current = checkpoints.new_state(
            hostname=current["hostname"], client_id=current["client_id"],
            request_id=current["request_id"], analysis_identity=current["analysis_identity"],
        )
    current["group_work_binding"] = binding
    return current


def resume_details(payload: Mapping[str, Any], state: Mapping[str, Any]) -> dict[str, Any]:
    artifacts = state.get("artifacts", {})
    # A one-observation resume can spend minutes reviewing the ready sources.
    # Keep the observed native state and anchor its follow-up advice to handoff.
    payload = attach_handoff(payload)
    return {
        "status": "partial",
        "reason": "foreground_poll_timeout",
        "review_complete": False,
        "pending_flows": list(payload.get("pending_flows") or []),
        "next_check_at": payload.get("next_check_at"),
        "next_check_in_seconds": payload.get("next_check_in_seconds"),
        "pending_flow_ids": list(payload["pending_flow_ids"]),
        "unfinished_artifacts": sorted(
            name for name, entry in artifacts.items()
            if entry.get("analysis_status") in {"waiting", "pending", "running"}
        ),
        "artifact_report_files": {
            name: entry["report_file"] for name, entry in sorted(artifacts.items())
            if entry.get("analysis_status") in checkpoints.TERMINAL_ANALYSIS_STATUSES
            and entry.get("report_file")
        },
    }


def render_handoff(details: Mapping[str, Any]) -> str:
    lines = ["The foreground wait expired.", ""]
    for row in details.get("pending_flows") or []:
        configured = row.get("configured_timeout_seconds")
        limit = f"{configured}s" if configured is not None else "unknown"
        artifacts = ", ".join(row.get("artifacts") or [])
        lines.append(
            f"- {row['flow_id']} ({artifacts}) — {row['flow_state']}, "
            f"{row['total_rows']} flow rows, configured timeout {limit}. "
            f"Next check {row['next_check_at']}."
        )
    if not details.get("pending_flows") and details.get("pending_flow_ids"):
        lines.append("Pending flows: " + ", ".join(details["pending_flow_ids"]) + ".")
    if details.get("next_check_at"):
        lines.extend(["", f"Check the saved flows at {details['next_check_at']}."])
    if details.get("check_command"):
        lines.extend(["", "To check collection status once, run", "", "```sh", details["check_command"], "```"])
    lines.extend(["", "To resume the exact analysis with one status check, run", "", "```sh", details["resume_command"], "```"])
    return "\n".join(lines)
