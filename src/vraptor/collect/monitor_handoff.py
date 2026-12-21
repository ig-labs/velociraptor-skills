"""Plan the next read of pending native flows after a foreground handoff."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

from vraptor.common.hashing import sha256_json


OPEN_STATES = frozenset({"RUNNING", "IN_PROGRESS", "WAITING", "QUEUED"})
MIN_RECHECK_SECONDS = 30
MAX_RECHECK_SECONDS = 300
UNKNOWN_TIMEOUT_RECHECK_SECONDS = 60


def flow_set_fingerprint(artifact_flows: Mapping | list) -> str:
    """Identify exact artifact-label and flow-ID pairs across all flow states."""
    if isinstance(artifact_flows, Mapping):
        pairs = (
            (label, item.get("flow_id") if isinstance(item, Mapping) else item)
            for label, item in artifact_flows.items()
        )
    else:
        pairs = (
            (row.get("artifact") or row.get("artifact_name"), row.get("flow_id"))
            for row in artifact_flows
        )
    bindings = set()
    for label, flow_id in pairs:
        if not isinstance(label, str) or not label:
            raise ValueError("Cannot fingerprint a flow without an artifact label")
        if flow_id is not None and not isinstance(flow_id, str):
            raise ValueError("Cannot fingerprint a non-string flow ID")
        bindings.add((label, flow_id or ""))
    return sha256_json(sorted(bindings))


def _positive_seconds(value: Any) -> int | None:
    try:
        seconds = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return seconds if seconds > 0 else None


def _pending(row: Mapping[str, Any]) -> bool:
    if row.get("is_finished") or row.get("matching_flow_found") is False:
        return False
    if row.get("flow_state"):
        return row["flow_state"] in OPEN_STATES
    # Legacy status observations may have only the explicit completion flag.
    return row.get("is_finished") is False


def attach_handoff(
    payload: Mapping[str, Any], *, observed_at: datetime | None = None,
) -> dict[str, Any]:
    """Return per-flow check times based on recorded limits and one UTC observation.

    A native flow can serve multiple requested artifacts. Its timeout and total
    row count apply to the flow as a whole. Creation and activity timestamps do
    not identify when execution began on the endpoint.
    """
    now = observed_at if observed_at is not None else datetime.now(timezone.utc)
    if now.utcoffset() is None:
        raise ValueError("observed_at must include a time zone")
    now = now.astimezone(timezone.utc)
    grouped = defaultdict(list)
    entries = payload.get("artifact_flows") or []
    if isinstance(entries, Mapping):
        entries = [
            {**entry, "artifact": entry.get("artifact") or label}
            for label, entry in entries.items() if isinstance(entry, Mapping)
        ]
    for entry in entries:
        if isinstance(entry, Mapping) and entry.get("flow_id"):
            grouped[entry["flow_id"]].append(entry)

    pending = []
    for flow_id, rows in sorted(grouped.items()):
        # Only observed, still-open flows are actionable. In particular, a saved
        # request without fresh native state does not establish that it is running.
        if not all(_pending(row) for row in rows):
            continue
        timeouts = {
            _positive_seconds(row.get("matched_flow_request_timeout_seconds"))
            for row in rows
        }
        timeouts.discard(None)
        timeout = timeouts.pop() if len(timeouts) == 1 else None
        delay = UNKNOWN_TIMEOUT_RECHECK_SECONDS
        if timeout is not None:
            delay = min(MAX_RECHECK_SECONDS, max(MIN_RECHECK_SECONDS, (timeout + 3) // 4))
        artifacts = {
            row.get("artifact") or row.get("artifact_name") for row in rows
        }
        pending.append({
            "flow_id": flow_id,
            "artifacts": sorted(name for name in artifacts if name),
            "flow_state": rows[0].get("flow_state") or "UNKNOWN",
            "total_rows": max(int(row.get("total_rows") or 0) for row in rows),
            "configured_timeout_seconds": timeout,
            "next_check_reason": "configured_timeout" if timeout is not None else "unknown_timeout",
            "next_check_in_seconds": delay,
            "next_check_at": (now + timedelta(seconds=delay)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
    earliest = min(pending, key=lambda flow: flow["next_check_in_seconds"], default={})
    return {
        **payload,
        "pending_flow_ids": [flow["flow_id"] for flow in pending],
        "pending_flows": pending,
        "next_check_in_seconds": earliest.get("next_check_in_seconds"),
        "next_check_at": earliest.get("next_check_at"),
    }
