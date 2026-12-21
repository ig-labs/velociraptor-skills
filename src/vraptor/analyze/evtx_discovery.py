"""Opt-in bounded discovery for large native EVTX hunts.

Read only aggregates and a digest of each ordered *source page*. Detection
analysis and exact payload grouping still operate across the whole hunt.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from itertools import islice

from vraptor.analyze import flow, flow_runtime
from vraptor.common import atomic_io

MINIMUM_ROWS = 1_000_000
PAGE_ROWS = 1024
BATCH_PAGES = 32
MAX_PAGE_BYTES = 1 << 30
RECEIPT_VERSION = 1
PILOT_ENV = "AI_SKILLS_DETECTRAPTOR_PAGED_DISCOVERY"

# array(a={...})[0] preserves an empty array and a singleton row. A bare VQL
# subselect flattens them to NULL and a dict. Bind the native page once so the
# aggregate and its revalidation digest refer to exactly the same input.
_PAGE_QUERY = """
LET Pages = SELECT PageToken, Prior,
  array(a={{
    SELECT * FROM source(client_id=ClientId, flow_id=FlowId, artifact=ArtifactName,
                         start_row=PageStart, count=PageLimit)
  }})[0] AS Page
FROM foreach(row=parse_json_array(data=SourcesJson))
LET EncodedPages = SELECT PageToken, Prior, Page, serialize(item=Page, format="json") AS Encoded
FROM Pages
LET Checked = SELECT PageToken, Prior, Page, len(list=Encoded) AS SourceBytes,
  if(condition=len(list=Encoded) >= 2 AND len(list=Encoded) <= {max_bytes},
     then=hash(accessor="data", hashselect="SHA256", max_size={max_bytes}, path=Encoded).SHA256,
     else=NULL) AS Digest
FROM EncodedPages
LET Scoped = SELECT *, {evidence_expression} AS EvidencePayload
FROM foreach(row=Page)
{where_clause}
SELECT PageToken, Digest, SourceBytes, len(list=Page) AS PageRows, {scoped_rows} AS ScopedRows,
  if(condition=Digest = Prior, then=NULL, else=array(a={{
    SELECT Detection.Name AS Detection, count() AS RowCount,
       sum(item=len(list=EvidencePayload)) AS TotalEvidenceChars,
       max(item=len(list=EvidencePayload)) AS MaxEvidenceChars,
       sum(item=if(condition=len(list=EvidencePayload) > 4096, then=1, else=0)) AS RowsOverPreview
    FROM Scoped GROUP BY Detection
  }})[0]) AS Metrics
FROM Checked
""".strip()


def _digest(value):
    return hashlib.sha256(flow.canonical_json(value).encode()).hexdigest()


def _inventory(rows):
    """Only single-artifact flows have a directly comparable native row floor."""
    sources = {}
    for row in rows:
        key = flow.flow_identifiers(row)
        artifacts = flow.flow_result_sources(row)
        count = flow.flow_reported_rows(row)
        # A missing per-flow object can emit "source: Not found" alongside
        # a plausible empty page. Never infer an empty result from absent
        # metadata. Use the authoritative query for the entire population.
        if not all(key) or key in sources or artifacts != (flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT,):
            return None
        sources[key] = count
    return sources


def _matches_hunt_results(api, sources, hunt_id, timeout):
    # hunt_results reads the basic population. GetFlowDetails can silently
    # omit a flow in the detailed population, and pagination deduplicates it.
    seen = set()
    for batch in api.query_batches_with_metadata(
        "SELECT ClientId, FlowId FROM hunt_flows(hunt_id=HuntId, basic_info=TRUE)",
        {"HuntId": hunt_id}, timeout=timeout, max_wait=30, max_row=5000, strict_diagnostics=True,
    ):
        for row in batch.rows:
            key = flow.flow_identifiers(row)
            if key in seen or key not in sources:
                return False
            seen.add(key)
    return seen == sources.keys()


def for_hunt(api, rows, *, reported_rows, **kwargs):
    """Keep hunt_results authoritative outside an explicitly enabled pilot."""
    stats = kwargs["stats"]
    stats["mode"] = "hunt_results"
    pilot = os.environ.get(PILOT_ENV, "").strip()
    if pilot in {"", "0"}:
        return None
    if pilot != "1":
        raise ValueError(f"{PILOT_ENV} must be 0 or 1.")
    stats["pilot_requested"] = True
    server = getattr(api, "server_identity", "")
    sources = _inventory(rows)
    if max(reported_rows, sum((sources or {}).values())) < MINIMUM_ROWS:
        stats["fallback_reason"] = "below_page_threshold"
        return None
    if not server or not sources:
        stats["fallback_reason"] = "ambiguous_sources" if server else "missing_server_identity"
        return None
    # Older servers reject count/start_row. Never try to emulate a bounded
    # read using offsets on a changing hunt_results stream.
    capabilities = api.query(
        'SELECT args.name AS Parameters FROM help() WHERE type =~ "Plugin" AND name = "source"',
        timeout=kwargs["timeout"],
    )
    if not any({"client_id", "flow_id", "artifact", "start_row", "count"}.issubset(
        row.get("Parameters") or []
    ) for row in capabilities):
        stats["fallback_reason"] = "source_paging_unavailable"
        return None
    if not _matches_hunt_results(api, sources, kwargs["hunt_id"], kwargs["timeout"]):
        stats["fallback_reason"] = "inconsistent_flow_inventory"
        return None
    return Discovery(server, sources, **kwargs)


def _load(path, batch_id):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if (data["schema_version"] == RECEIPT_VERSION and isinstance(data["pages"], dict)
                and data["checksum"] == _digest([batch_id, data["cutoff"], data["pages"]])):
            return data["pages"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {}


def _metrics(page):
    metrics = page.get("Metrics")
    if not isinstance(metrics, list):
        raise RuntimeError("EVTX discovery returned an incomplete page aggregate.")
    for metric in metrics:
        if (not isinstance(metric, dict) or set(metric) != {
            "Detection", "RowCount", "TotalEvidenceChars", "MaxEvidenceChars", "RowsOverPreview"
        } or (metric["Detection"] is not None and not isinstance(metric["Detection"], str))
                or any(type(v) is not int or v < 0 for k, v in metric.items() if k != "Detection")
                or not metric["RowCount"] or metric["RowsOverPreview"] > metric["RowCount"]
                or metric["MaxEvidenceChars"] > metric["TotalEvidenceChars"]):
            raise RuntimeError("EVTX discovery returned invalid page metrics.")
    count = sum(metric["RowCount"] for metric in metrics)
    if count != page["ScopedRows"]:
        raise RuntimeError("EVTX discovery returned an incomplete detection census.")
    return metrics


class Discovery:
    def __init__(self, server, sources, *, root, hunt_id, org_id, cutoff, time_predicate,
                 time_environment, detection_regex, stats, timeout):
        self.server = server
        self.sources = sources
        self.hunt_id = hunt_id
        self.cutoff = cutoff
        self.timeout = timeout
        where = flow_runtime._combined_predicate(
            time_predicate, "Detection.Name =~ RequestedDetection" if detection_regex else "",
        )
        self.query = _PAGE_QUERY.format(
            max_bytes=MAX_PAGE_BYTES,
            scoped_rows="len(list=array(a={ SELECT 1 AS Hit FROM Scoped })[0])" if where else "len(list=Page)",
            where_clause=f"WHERE {where}" if where else "",
            evidence_expression=flow_runtime.DETECTRAPTOR_EVTX_EVIDENCE_EXPRESSION,
        )
        self.bounded = bool(where)
        # Do not pass HuntId to an exact source query. The source plugin can
        # infer a different read mode from variables in the caller's scope.
        self.env = {
            **(time_environment if time_predicate else {}),
            "ArtifactName": flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT,
            **({"RequestedDetection": detection_regex} if detection_regex else {}),
        }
        contract = _digest(["evtx-pages", RECEIPT_VERSION, self.query, self.env, server, org_id, hunt_id, PAGE_ROWS])
        self.directory = root / "detectraptor-discovery" / contract
        self.stats = stats
        stats.update(mode="exact_source_pages", query_sha256=contract, time_predicate=time_predicate,
                     detection_regex=detection_regex, source_count=len(sources), server_cutoff=cutoff,
                     source_inventory_rows=sum(sources.values()), inventory_verified=False,
                     query_count=0, completed_batches=0, reused_pages=0, aggregated_pages=0, source_rows=0)
        self._pending = self._descriptors()
        self._current = []
        self._receipts = []
        self._observed = Counter()
        self.partition_digests = {}

    def _descriptors(self):
        for (client, flow_id), count in sorted(self.sources.items()):
            # An exactly full final page needs a trailing empty-page proof.
            for start in range(0, count + 1, PAGE_ROWS):
                yield {"PageToken": _digest([client, flow_id, start]), "ClientId": client,
                       "FlowId": flow_id, "PageStart": start, "PageLimit": PAGE_ROWS}

    def _read_batch(self, api):
        descriptors = {q["PageToken"]: q for q in self._current}
        batch_id = _digest([self.stats["query_sha256"], sorted(descriptors)])
        self.stats["active_batch_sha256"] = batch_id
        path = self.directory / (batch_id + ".json")
        previous = _load(path, batch_id)
        requests = [{**q, "Prior": previous.get(token, {}).get("Digest", "")}
                    for token, q in descriptors.items()]
        pages = {}
        reused = 0
        self.stats["response_rows"] = 0
        self.stats["query_count"] += 1
        for batch in api.query_batches_with_metadata(
            self.query, {**self.env, "SourcesJson": flow.canonical_json(requests)},
            timeout=self.timeout, max_wait=30, max_row=BATCH_PAGES, query_name="evtx_discovery_pages",
            strict_diagnostics=True,
        ):
            self.stats["response_rows"] += len(batch.rows)
            for raw in batch.rows:
                token, digest, count = raw.get("PageToken"), raw.get("Digest"), raw.get("PageRows")
                size, scoped = raw.get("SourceBytes"), raw.get("ScopedRows")
                if (not isinstance(token, str) or token not in descriptors or token in pages
                        or type(count) is not int or not 0 <= count <= PAGE_ROWS
                        or type(scoped) is not int or not 0 <= scoped <= count or (not self.bounded and scoped != count)
                        or type(size) is not int or not 2 <= size <= MAX_PAGE_BYTES
                        or (size == 2) != (count == 0)
                        or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
                    raise RuntimeError("EVTX discovery returned an invalid source page identity.")
                page = {"Digest": digest, "SourceBytes": size, "PageRows": count,
                        "ScopedRows": scoped, "Metrics": raw.get("Metrics")}
                if page["Metrics"] is None:
                    cached = previous.get(token, {})
                    if (cached.get("Digest") != digest or cached.get("PageRows") != count
                            or cached.get("SourceBytes") != size or cached.get("ScopedRows") != scoped):
                        raise RuntimeError("EVTX discovery cannot verify cached source content.")
                    page = cached
                    reused += 1
                _metrics(page)
                pages[token] = page
        if pages.keys() != descriptors.keys():
            raise RuntimeError("EVTX discovery returned an incomplete source batch.")
        # Validate every page, including empty and filtered sources, before commit.
        for token, request in descriptors.items():
            key = request["ClientId"], request["FlowId"]
            offset = request["PageStart"]
            count = pages[token]["PageRows"]
            if offset + count < self.sources[key] and count < PAGE_ROWS:
                raise RuntimeError("EVTX discovery returned fewer rows than the source inventory.")
            if count == PAGE_ROWS and offset + count > self.sources[key]:
                raise RuntimeError("EVTX discovery outgrew its source window. Refresh the inventory and resume.")
        if pages != previous:
            atomic_io.write_json_atomic(path, {
                "schema_version": RECEIPT_VERSION, "cutoff": self.cutoff, "pages": pages,
                "checksum": _digest([batch_id, self.cutoff, pages]),
            }, sort_keys=True)
        self._receipts.append((path, batch_id, _digest(pages)))
        for token, request in descriptors.items():
            self._observed[request["ClientId"], request["FlowId"]] += pages[token]["PageRows"]
        self.stats["source_rows"] += sum(page["PageRows"] for page in pages.values())
        self.stats["completed_batches"] += 1
        self.stats["aggregated_pages"] += len(pages) - reused
        self.stats["reused_pages"] += reused
        self.stats.pop("active_batch_sha256")

    def _merge(self):
        # Bind every detection to the pages contributing to it. A changed
        # page invalidates all dependent partitions, even at the same count.
        digests = {}
        for path, batch_id, checksum in self._receipts:
            pages = _load(path, batch_id)
            if not pages or _digest(pages) != checksum:
                raise RuntimeError("EVTX discovery receipt changed before reconciliation.")
            for token, page in sorted(pages.items()):
                for metric in page["Metrics"]:
                    name = metric["Detection"] or None
                    digest = digests.setdefault(name, hashlib.sha256())
                    digest.update((token + page["Digest"]).encode())
                    yield metric
        self.partition_digests = {name: value.hexdigest() for name, value in digests.items()}

    def run(self, api):
        """An in-process transport retry repeats only the uncommitted query."""
        while True:
            if not self._current:
                self._current = list(islice(self._pending, BATCH_PAGES))
                if not self._current:
                    break
            if api.server_identity != self.server:
                raise RuntimeError("EVTX discovery server identity changed during recovery.")
            self._read_batch(api)
            self._current = []
        self.stats["source_growth_rows"] = self.stats["source_rows"] - self.stats["source_inventory_rows"]
        return flow_runtime.merge_detection_metrics(self._merge())

    def verify_inventory(self, api):
        try:
            fresh = _inventory(flow_runtime.enumerate_hunt_flows(api, self.hunt_id, include_unidentified=True))
            matches = fresh and _matches_hunt_results(api, fresh, self.hunt_id, self.timeout)
        except Exception as exc:
            raise RuntimeError("EVTX source re-inventory failed before publication.") from exc
        if (api.server_identity != self.server or not matches or fresh.keys() != self.sources.keys()
                or any(not self.sources[k] <= value <= self._observed[k] for k, value in fresh.items())):
            raise RuntimeError("EVTX discovery inventory changed after acquisition. Resume before publication.")
        self.stats["inventory_verified"] = True
