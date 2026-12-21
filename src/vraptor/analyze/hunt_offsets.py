"""Source positions for an accepted generic streaming hunt review."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import replace
from itertools import groupby
import re
from typing import Any, Iterable, Mapping

from vraptor.analyze import flow


def inventory_sources(rows, *, org_id: str, hunt_id: str, selected: set[str]):
    sources = {}
    for row in rows:
        client, flow_id = flow.flow_identifiers(row)
        if not client or not flow_id:
            continue
        for artifact in flow.flow_result_sources(row):
            if selected and not any(
                artifact == name or artifact.startswith(name + "/") for name in selected
            ):
                continue
            source = flow.FlowSource(
                org_id=org_id,
                hunt_id=hunt_id,
                client_id=client,
                flow_id=flow_id,
                artifact=artifact,
                state=flow.flow_state(row),
                watermark=flow.flow_watermark(row),
            )
            sources[source.source_id] = source
    return sources


def changed_sources(
    state,
    rows,
    *,
    org_id: str,
    hunt_id: str,
    selected: set[str],
    server_identity: str = "",
):
    positions = state.get("inventory", {}).get("source_positions", {})
    if (
        not isinstance(positions, dict)
        or positions.get("version") != 1
        or positions.get("complete") is not True
    ):
        raise ValueError(
            "This checkpoint lacks proven per-source positions. Run a full hunt analysis once before incremental review."
        )
    if (
        positions.get("org_id"),
        positions.get("hunt_id"),
        positions.get("selected_artifacts"),
        positions.get("server_identity"),
    ) != (org_id, hunt_id, sorted(selected), server_identity):
        raise ValueError(
            "Saved hunt source positions do not match the selected hunt, organization, server or artifact scope."
        )
    saved = positions.get("sources")
    if not isinstance(saved, dict):
        raise ValueError("Invalid saved hunt source positions.")
    for key, entry in saved.items():
        if (
            not isinstance(entry, dict)
            or type(entry.get("row_count")) is not int
            or entry["row_count"] < 0
        ):
            raise ValueError("Invalid saved hunt source position.")
        if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256") or "")):
            raise ValueError("Invalid accepted source prefix fingerprint.")
        if (
            not all(
                isinstance(entry.get(field), str) and entry[field]
                for field in ("client_id", "flow_id", "artifact", "watermark")
            )
            or flow.source_identifier(
                org_id=org_id,
                client_id=entry["client_id"],
                flow_id=entry["flow_id"],
                artifact=entry["artifact"],
            )
            != key
        ):
            raise ValueError("Saved source position has inconsistent identity.")
    sources = inventory_sources(rows, org_id=org_id, hunt_id=hunt_id, selected=selected)
    return [
        src
        for key, src in sources.items()
        if key not in saved or saved[key]["watermark"] != src.watermark
    ]


def observe_segments(
    segments: Iterable,
    sources: Mapping[str, flow.FlowSource],
    positions: dict[str, Any],
    *,
    updating: bool,
):
    """Count rows actually acquired. Changed sources alone may replay a prefix over transport.

    Source result sets are append-only. The checkpoint owns query-relative row
    counts, so time predicates must be identical across the full and update passes.
    """
    saved = positions["sources"]
    identities = {
        (s.client_id, s.flow_id, s.artifact): key for key, s in sources.items()
    }
    digests = {key: hashlib.sha256() for key in sources}
    # hunt_results() adds these source identity fields over the underlying
    # artifact values; exact source() queries carry their descriptors separately.
    context_fields = {
        "ClientId",
        "FlowId",
        "_OrgId",
        "Fqdn",
        "_SourceClientId",
        "_SourceFlowId",
        "_SourceArtifact",
    }
    observed = Counter()
    for segment in segments:
        retained = []
        for ordinal, row in enumerate(segment.rows, start=segment.row_start + 1):
            client = str(row.get("_SourceClientId" if updating else "ClientId") or "")
            flow_id = str(row.get("_SourceFlowId" if updating else "FlowId") or "")
            artifact = segment.source.artifact
            key = identities.get((client, flow_id, artifact))
            if not key:
                if updating:
                    raise RuntimeError(
                        "Hunt update returned a row outside its exact source inventory."
                    )
                positions["complete"] = False
            else:
                observed[key] += 1
                digest = digests[key]
                native = segment.native_rows[ordinal - segment.row_start - 1] if segment.native_rows is not None else row
                payload = {
                    field: value
                    for field, value in native.items()
                    if field not in context_fields
                }
                digest.update(
                    json.dumps(
                        payload,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode()
                )
                digest.update(b"\n")
                previous = saved.get(key, {})
                if updating and observed[key] <= previous.get("row_count", 0):
                    if (
                        observed[key] == previous["row_count"]
                        and digest.hexdigest() != previous["sha256"]
                    ):
                        raise RuntimeError(
                            "Hunt source changed within its accepted prefix. Run a full review."
                        )
                    continue
            retained.append(
                {
                    **row,
                    "_AnalysisSourceRowNumber": ordinal,
                    "_AnalysisFlowRowNumber": observed[key],
                }
                if key
                else row
            )
        if len(retained) == segment.row_count:
            yield replace(segment, rows=retained)
        elif retained:
            # Split at gaps before chunk planning: manifest ranges, source
            # aliases and evidence references must agree on the native ordinals.
            for _, run in groupby(
                enumerate(retained),
                lambda item: item[1]["_AnalysisSourceRowNumber"] - item[0],
            ):
                rows = [row for _, row in run]
                start, end = (
                    rows[0]["_AnalysisSourceRowNumber"] - 1,
                    rows[-1]["_AnalysisSourceRowNumber"],
                )
                yield replace(
                    segment,
                    segment_id=flow.segment_identifier(
                        segment.source.source_id, start, end
                    ),
                    row_start=start,
                    row_end=end,
                    rows=rows,
                    native_rows=(segment.native_rows[start - segment.row_start:end - segment.row_start]
                                 if segment.native_rows is not None else None),
                )
    for key, source in sources.items():
        count = observed[key]
        if updating and count < saved.get(key, {}).get("row_count", 0):
            raise RuntimeError(
                "Hunt source shrank below its accepted row position. Run a full review."
            )
        saved[key] = {
            "client_id": source.client_id,
            "flow_id": source.flow_id,
            "artifact": source.artifact,
            "watermark": source.watermark,
            "row_count": count,
            "sha256": digests[key].hexdigest(),
        }


def check_source_totals(positions, rows, *, selected: set[str], bounded: bool):
    """After stream exhaustion, compare only counts bound to the acquired scope."""
    if bounded:
        return
    per_flow = Counter()
    per_source = Counter()
    for record in positions["sources"].values():
        per_flow[record["client_id"], record["flow_id"]] += record["row_count"]
        per_source[record["client_id"], record["flow_id"], record["artifact"]] += record["row_count"]
    for row in rows:
        client, flow_id = flow.flow_identifiers(row)
        artifacts = flow.flow_result_sources(row)
        if not client or not flow_id or not artifacts:
            continue
        in_scope = {
            name for name in artifacts
            if not selected or any(name == s or name.startswith(s + "/") for s in selected)
        }
        # A flow can contain many queries and a query can emit several named
        # sources. Only an unambiguous source is a lower bound for that source.
        for stat in flow.nested_flow(row).get("query_stats") or ():
            if not isinstance(stat, Mapping):
                continue
            names = stat.get("names_with_response") or [stat.get("Artifact")]
            if not isinstance(names, (list, tuple)) or len(names) != 1 or not isinstance(names[0], str):
                continue
            artifact = names[0]
            if artifact not in in_scope or (
                not stat.get("names_with_response") and any(name.startswith(artifact + "/") for name in artifacts)
            ):
                continue
            count = stat.get("result_rows")
            if not isinstance(count, (int, str)) or isinstance(count, bool):
                continue
            try:
                reported = int(count)
            except ValueError:
                continue
            acquired = per_source[client, flow_id, artifact]
            if acquired < reported:
                query_id = stat.get("query_id")
                label = f" {query_id}" if type(query_id) is int else ""
                raise RuntimeError(
                    f"Hunt query{label} for {client}/{flow_id}/{artifact} reports {reported} rows, "
                    f"but the review acquired {acquired}. Source positions were not advanced."
                )
        if len(in_scope) != len(artifacts):
            continue
        reported = flow.flow_reported_rows(row)
        if per_flow[client, flow_id] < reported:
            raise RuntimeError(
                f"Hunt source inventory for {client}/{flow_id} reports {reported} rows, "
                f"but the review acquired {per_flow[client, flow_id]}. Source positions were not advanced."
            )
