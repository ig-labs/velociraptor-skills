"""Compare dated local hunt rosters and inspect exact saved client/flow bindings."""

from __future__ import annotations

import re

from vraptor.analyze import flow, hunt_offsets, hunt_recovery
from vraptor.collect.requests import CLIENT_ID_RE
from vraptor.common.clock import parse_utc
from vraptor.common.hashing import sha256_json
from vraptor.hunt.operations import baseline_roster_ids, matches_label_rule, recorded_target_count

_FLOW_ID = re.compile(r"F\.[A-Za-z0-9_-]+(?:\.H)?")
_REF = re.compile(r"S[0-9]{4,}-R[1-9][0-9]*")


def verified_ids(snapshot):
    ids = baseline_roster_ids(snapshot)
    if (ids is None or len(ids) != len(snapshot["targets"])
            or any(not CLIENT_ID_RE.fullmatch(row["client_id"]) for row in snapshot["targets"])):
        return None
    return ids


def _labels(value):
    if isinstance(value, list) and all(isinstance(v, str) and v.strip() == v and v for v in value):
        return {v.lower() for v in value}
    return None


def _roster(snapshot, path, digests):
    captured = parse_utc(snapshot.get("captured_at"))
    details = {
        "path": path, "sha256": digests.get(path),
        "captured_at": captured.isoformat().replace("+00:00", "Z") if captured else None,
        "target_count": None, "roster_sha256": None,
    }
    ids = verified_ids(snapshot)
    if path not in digests:
        details["status"] = "missing"
    elif not captured:
        details["status"] = "undated"
    elif ids is None:
        details["status"] = "invalid_roster"
    else:
        details.update(status="available", target_count=len(ids), roster_sha256=sha256_json(sorted(ids)))
        return details, ids
    return details, None


def _observations(hunt, client, status, state, inventory):
    """Each assertion cites one source. Samples cannot establish a negative."""
    prefix = "synthesis_recovery.payload.inventory." if state.get("synthesis_recovery") else "inventory."
    for name, record, path in (("state.json", status, ""), ("analysis/hunt-analysis-state.json", inventory, prefix)):
        if record.get("hunt_id", hunt) != hunt:
            raise ValueError(f"{hunt} inventory belongs to another hunt")
        execution = record.get("host_execution") or {}
        stamp = execution.get("observed_at") or record.get("updated_at") or record.get("scan_started_at")
        for key in ("flows_sample", "flows"):
            for index, item in enumerate(record.get(key) or []):
                saved_client, flow_id = flow.flow_identifiers(item)
                context = flow.nested_flow(item)
                if saved_client != client or not _FLOW_ID.fullmatch(flow_id):
                    continue
                if any(row.get(k) not in (None, "", expected) for row in (item, context)
                       for k, expected in (("ClientId", client), ("client_id", client), ("FlowId", flow_id),
                                           ("flow_id", flow_id), ("session_id", flow_id), ("hunt_id", hunt),
                                           ("HuntId", hunt))):
                    raise ValueError(f"{hunt} has contradictory saved flow identifiers")
                count = next((context[k] for k in ("total_collected_rows", "total_rows", "TotalCollectedRows", "TotalRows")
                              if k in context), None)
                yield {"source": name, "record": f"{path}{key}[{index}]", "observed_at": stamp,
                       "flow_id": flow_id, "outcome": flow.classify_flow(item),
                       "flow_reported_rows": recorded_target_count(count)}
        diagnostics = (execution.get("flow_diagnostics") or {}).get("sample") or []
        for index, item in enumerate(diagnostics):
            if item.get("client_id") == client and _FLOW_ID.fullmatch(item.get("flow_id") or ""):
                if item.get("hunt_id", hunt) != hunt or item.get("HuntId", hunt) != hunt:
                    raise ValueError(f"{hunt} diagnostic belongs to another hunt")
                yield {"source": name, "record": f"{path}host_execution.flow_diagnostics.sample[{index}]",
                       "observed_at": stamp, "flow_id": item["flow_id"],
                       "outcome": flow.classify_flow(item.get("flow_state")),
                       "flow_reported_rows": (recorded_target_count(item.get("row_count"))
                                              if item.get("row_count_scope") == "flow" else None)}

    positions = inventory.get("source_positions") or {}
    if positions.get("complete") is True:
        # Share the incremental reader's checks for exact source IDs and prefix digests.
        hunt_offsets.changed_sources(
            {"inventory": inventory}, [], org_id=positions.get("org_id"), hunt_id=hunt,
            selected=set(positions.get("selected_artifacts") or []), server_identity=positions.get("server_identity"),
        )
        for key, item in sorted(positions["sources"].items()):
            if item["client_id"] == client and _FLOW_ID.fullmatch(item["flow_id"]):
                yield {"source": "analysis/hunt-analysis-state.json", "record": f"{prefix}source_positions.sources.{key}",
                       "observed_at": inventory.get("terminal_observed_through"), "flow_id": item["flow_id"],
                       "source_rows": item["row_count"], "artifact": item["artifact"]}

    for section, field in (("checkpoint", "result"), ("checkpoint", "accepted_result"),
                           ("partial_candidates", "accepted_result")):
        container = state.get(section) or {}
        result = container.get(field)
        if not result:
            continue
        digest = "result_sha256" if field == "result" else "accepted_fingerprint"
        if container.get(digest) != sha256_json(result, ensure_ascii=field != "result"):
            raise ValueError(f"{hunt} cannot verify the saved {section} evidence")
        for row in hunt_recovery.evidence_rows(result):
            source = row.get("source") or {}
            if source.get("client_id") != client or not _FLOW_ID.fullmatch(source.get("flow_id") or ""):
                continue
            if (source.get("hunt_id", hunt) != hunt or source.get("scope_id", hunt) != hunt
                    or source.get("scope_type", "hunt") != "hunt" or not _REF.fullmatch(row.get("ref") or "")):
                raise ValueError(f"{hunt} has conflicting client evidence scope or reference")
            yield {"source": "analysis/hunt-analysis-state.json", "record": f"{section}.{field}",
                   "observed_at": container.get("completed_at") or state.get("updated_at"),
                   "ref": row["ref"], "flow_id": source["flow_id"]}


class RosterPreview:
    """Keep full rosters transient. Only requested differences and exact client matches leave the reader."""

    def __init__(self, ids, *, selected, compare_to, client_id):
        if client_id is not None and not CLIENT_ID_RE.fullmatch(client_id):
            raise ValueError("Expected an exact client ID such as C.1234")
        self.reference = compare_to
        self.client_id = client_id
        self.selected = list(dict.fromkeys(selected or [h for h in ids if h != compare_to]))
        self.required = list(dict.fromkeys(self.selected + ([] if compare_to is None else [compare_to])))
        if not self.selected or set(self.required).difference(ids):
            raise ValueError("Select existing saved hunt IDs within this case")
        self.rosters = {}
        self.members = {}
        self.labels = {}
        self.rule = None
        self.issues = []

    def collect(self, hunt, baseline, status, state, inventory, digests):
        root = f"hunts/{hunt}/"
        roster, ids = _roster(baseline, root + "baseline-targets.json", digests)
        self.members[hunt] = ids
        self.rosters[hunt] = roster
        if self.reference and ids is None:
            self.issues.append(f"{hunt} baseline {roster['status']}. Comparison unavailable")
        if self.client_id:
            if ids and self.client_id in ids:
                target = next(row for row in baseline["targets"] if row["client_id"] == self.client_id)
                self.labels[hunt] = _labels(target.get("labels"))
            if hunt == self.reference and ids is not None:
                include, exclude = (_labels(baseline.get(k)) for k in ("host_include_labels", "host_exclude_labels"))
                if include is not None and exclude is not None and (include or exclude):
                    self.rule = (include, exclude)
            matches = list(_observations(hunt, self.client_id, status, state, inventory))
            for match in matches:
                match["source"] = root + match["source"]
            roster["client"] = {
                "client_id": self.client_id, "in_baseline": self.client_id in ids if ids is not None else None,
                "flow_ids": sorted({item["flow_id"] for item in matches}),
                "flow_attribution": "recorded" if matches else "unknown", "observations": matches,
            }

    def compare(self):
        if self.reference is None:
            return
        reference = self.members[self.reference]
        for hunt in self.selected:
            ids = self.members[hunt]
            if self.client_id:
                labels = self.labels.get(hunt)
                self.rosters[hunt]["client"]["matches_reference_labels"] = (
                    matches_label_rule(labels, *self.rule) if self.rule and labels is not None else None
                )
            result = None
            if ids is not None and reference is not None:
                extra = ids - reference
                missing = reference - ids
                result = {"reference_hunt_id": self.reference, "common_count": len(ids & reference),
                          "selected_only_count": len(extra), "reference_only_count": len(missing)}
                if not self.client_id:
                    result.update(selected_only=sorted(extra), reference_only=sorted(missing))
            self.rosters[hunt]["comparison"] = result


def render(rosters):
    lines = ["Saved roster comparison and client scope. Missing flow records leave execution unknown.",
             "Verify the native flow inventory before deciding scope. Use --format json for all retained observations."]
    for hunt, roster in rosters.items():
        lines.append(f"{hunt} roster {roster['status']} at {roster['captured_at'] or '?'} "
                     f"({roster['target_count'] if roster['target_count'] is not None else '?'} targets)")
        lines.append(f"  {roster['path']} SHA-256 {roster['sha256'] or '?'}")
        if diff := roster.get("comparison"):
            lines.append(f"  Compared to {diff['reference_hunt_id']}, {diff['common_count']} in common")
            for key in ("selected_only", "reference_only"):
                names = ", ".join(diff.get(key, [])[:20])
                more = " (first 20, all IDs in JSON)" if len(diff.get(key, [])) > 20 else ""
                lines.append(f"  {key.replace('_', ' ')} {diff[key + '_count']} {names}{more}".rstrip())
        if client := roster.get("client"):
            membership = {True: "yes", False: "no", None: "unknown"}[client["in_baseline"]]
            lines.append(f"  {client['client_id']} in baseline {membership}, saved flow attribution "
                         f"{client['flow_attribution']} {', '.join(client['flow_ids'])}".rstrip())
            if "matches_reference_labels" in client:
                match = {True: "yes", False: "no", None: "unknown"}[client["matches_reference_labels"]]
                lines.append(f"  Captured client labels match the reference label rule {match}")
            for item in client["observations"][:20]:
                fields = " ".join(f"{k}={v}" for k, v in item.items() if v is not None)
                lines.append(f"    {fields}")
            if len(client["observations"]) > 20:
                lines.append("  First 20 observations shown. Use --format json for all.")
    return "\n".join(lines)
