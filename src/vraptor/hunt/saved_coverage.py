"""Read the independently saved host coverage for older hunt reports."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from vraptor.analyze.flow import flow_identifiers
from vraptor.common.clock import parse_utc
from vraptor.hunt.coverage import execution_for_flows, summary_line
from vraptor.hunt.operations import baseline_roster_ids, recorded_target_count


def _saved_object(path: Path, source_hashes: dict[str, str]) -> dict[str, Any]:
    # Status files can include unrelated collector requests. Keep optional
    # report rendering bounded even with a damaged or oversized checkpoint.
    limit = 8 * 1024 * 1024
    try:
        if not path.is_file():
            return {}
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
        payload = json.loads(raw) if len(raw) <= limit else None
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(payload, dict):
        return {}
    source_hashes[str(path)] = hashlib.sha256(raw).hexdigest()
    return payload


def render_saved_execution(
    hunt_root: Path, hunt_id: str, *, source_hashes: dict[str, str] | None = None,
) -> list[str]:
    """Recover a separately dated status only from a complete, same-hunt inventory."""
    receipts: dict[str, str] = {}
    state = _saved_object(hunt_root / "state.json", receipts)
    if not hunt_id or state.get("hunt_id") != hunt_id or state.get("baseline_scope_available") is not True:
        return []
    # Match the count against the sample before opening the roster. Native
    # status usually stores the first 20 flows, including for much larger hunts.
    flows = state.get("flows_sample")
    if not isinstance(flows, list) or recorded_target_count(state.get("flow_count")) != len(flows):
        return []

    seen: set[tuple[str, str]] = set()
    for row in flows:
        if not isinstance(row, dict):
            return []
        identity = flow_identifiers(row)
        if not all(identity) or identity in seen:
            return []
        if isinstance(row.get("Flow"), dict):
            nested = flow_identifiers(row["Flow"])
            if any(inner and inner != outer for inner, outer in zip(nested, identity)):
                return []
        seen.add(identity)
    client_count = len({client_id for client_id, _ in seen})
    if state.get("client_count") is not None and recorded_target_count(state["client_count"]) != client_count:
        return []

    baseline = _saved_object(hunt_root / "baseline-targets.json", receipts)
    if baseline.get("hunt_id") != hunt_id or not state.get("investigation_id") or (
        baseline.get("investigation_id") != state["investigation_id"]
    ):
        return []
    captured = parse_utc(baseline.get("captured_at"))
    updated = parse_utc(state.get("updated_at"))
    if not updated or not captured or captured > updated or parse_utc(state.get("baseline_scope_captured_at")) != captured:
        return []
    targets = baseline_roster_ids(baseline)
    if targets is None or recorded_target_count(state.get("baseline_target_count")) != len(targets):
        return []

    execution = execution_for_flows(flows, targets)
    label = updated.isoformat().replace("+00:00", "Z")
    lines = [f"- Independently saved hunt status updated at `{label}`. {summary_line(execution)}"]
    missing = execution["no_observed_flow_client_id_sample"]
    if missing:
        names = {str(item["client_id"]).strip(): item.get("hostname") or item.get("fqdn") for item in baseline["targets"]}
        shown = []
        for client_id in missing:
            name = str(names.get(client_id) or "")
            value = f"{name} ({client_id})" if name else client_id
            shown.append("`" + " ".join(value.replace("`", "'").split())[:256] + "`")
        lines.append(
            f"- Baseline hosts without an identified flow in that status "
            f"(showing {len(shown)} of {execution['no_observed_flow_count']}): " + ", ".join(shown)
        )
    if source_hashes is not None:
        source_hashes.update(receipts)
    return lines
