"""Bounded local context for the planner. All returned text is untrusted data."""
from __future__ import annotations

from contextlib import contextmanager, suppress
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
from typing import Iterator

from vraptor.collect import layout
from vraptor.common.hashing import sha256_json
from vraptor.investigate.store import RECORD_ID_RE, RunStore

_MAX_FILE = 2 * 1024 * 1024
_MAX_CHECKPOINT = 64 * 1024 * 1024
_MAX_REQUESTS = 12
_MAX_PAGE_CHARS = 4400
_ARTIFACT = re.compile(r"[A-Za-z0-9_.-]{1,128}(?:/[A-Za-z0-9_. -]{1,128})?|Windows\.Registry\.Hunter\[[a-z-]{1,64}\]")
_FLOW = re.compile(r"F\.[A-Za-z0-9]{1,80}(?:\.H)?")
_INVALID = (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError)


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    """Pin every directory by descriptor, including during concurrent case edits."""
    path = path.absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            if part == "..":
                raise ValueError("Relative traversal in case layout")
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read(path: Path, digest: str | None = None, *, max_bytes: int = _MAX_FILE) -> bytes:
    with _directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > max_bytes:
                raise ValueError("Invalid planner source")
            data = source.read(max_bytes + 1)
    if len(data) > max_bytes or (digest is not None and hashlib.sha256(data).hexdigest() != digest):
        raise ValueError("Planner source changed")
    return data


def _request(store: RunStore, client: dict, request_id: str) -> Path:
    if not RECORD_ID_RE.fullmatch(request_id):
        raise ValueError("Invalid request ID")
    case = store.root.parent.parent
    return layout.request_dir(case.parent, case.name, client["hostname"], request_id)


def _saved_state(folder: Path, case_id: str, scope: dict, client: dict) -> dict:
    state = json.loads(_read(folder / "state.json"))
    identity = {**client, "investigation_id": case_id, "request_id": folder.name}
    if not isinstance(state, dict) or any(state.get(k) != v for k, v in identity.items()):
        raise ValueError("Saved request identity mismatch")
    for field in ("hostname", "client_id"):
        if state.get("resolved_" + field, client[field]) != client[field]:
            raise ValueError("Saved request target mismatch")
    run = state.get("run_identity", {})
    target = run.get("target", {}) if isinstance(run, dict) else None
    if not isinstance(target, dict) or any(target.get(k, v) != v for k, v in client.items()):
        raise ValueError("Saved run target mismatch")
    if state.get("run_identity_sha256") and state["run_identity_sha256"] != sha256_json(run):
        raise ValueError("Saved run identity changed")
    authority = state.get("artifact_preflight")
    if not isinstance(authority, dict) or any(
        authority.get(k) != scope[k] or state.get(k, scope[k]) != scope[k] for k in ("server_identity", "org_id")
    ):
        raise ValueError("Saved request authority mismatch")
    return state


def saved_request_state(store: RunStore, client_id: str, request_id: str) -> dict:
    """Read one exact saved collection at the run's trusted case and authority binding."""
    scope = store.run()["scope"]
    client = next((c for c in scope["clients"] if c["client_id"] == client_id), None)
    if client is None:
        raise ValueError("Client outside investigation scope")
    try:
        folder = _request(store, client, request_id)
        return _saved_state(folder, store.root.parent.parent.name, scope, client)
    except (TypeError, KeyError, RecursionError, OverflowError) as exc:
        raise ValueError("Malformed saved request") from exc


def _references(state: dict) -> dict[str, str]:
    flows = state.get("artifact_flows")
    if not isinstance(flows, dict):
        return {}
    refs = {}
    for name, row in flows.items():
        flow = row.get("flow_id") if isinstance(row, dict) else None
        if _ARTIFACT.fullmatch(name) and isinstance(flow, str) and _FLOW.fullmatch(flow):
            refs[name] = flow
    return refs


def _verify_reviews(folder: Path, state: dict, snapshot: dict, *, active: bool) -> list[dict]:
    """Refuse stale reviews even when a fresh collection has reused the same request ID."""
    from vraptor.analyze import checkpoints, references

    expected = {k: state[k] for k in ("hostname", "client_id", "request_id")}
    version = checkpoints.SCHEMA_VERSION if active else checkpoints.REQUEST_CHECKPOINT_SCHEMA_VERSION
    if snapshot.get("schema_version") != version or any(snapshot.get(k) != v for k, v in expected.items()):
        raise ValueError("Analysis identity mismatch")
    authority = state["artifact_preflight"]
    if any(snapshot.get(k, authority[k]) != authority[k] for k in ("server_identity", "org_id")):
        raise ValueError("Analysis authority mismatch")
    if active:
        entries = list(snapshot["artifacts"].values())
        if any(k != v["artifact"] for k, v in snapshot["artifacts"].items()):
            raise ValueError("Active artifact name mismatch")
    else:
        if any(item.get("analysis_status") not in checkpoints.TERMINAL_ANALYSIS_STATUSES
               for item in snapshot["artifact_summaries"]):
            raise ValueError("Unexpected nonterminal artifact summary")
        entries = snapshot["artifact_summaries"] + snapshot.get("unreviewed_artifact_flows", [])
    refs = _references(state)
    names = set()
    report_root = folder / "analysis" / "artifact-analysis"
    aliases = {}
    for item in entries:
        name, flow = item["artifact"], item.get("flow_id") or ""
        reviewed = item.get("analysis_status") in checkpoints.TERMINAL_ANALYSIS_STATUSES
        if (name in names or name not in state["artifact_flows"] or flow != refs.get(name, "")
                or (reviewed and not flow)):
            raise ValueError("Saved review does not match its collection flow")
        names.add(name)
        expected_name = state["artifact_flows"][name].get("artifact_name")
        if expected_name and item.get("artifact_name") and item["artifact_name"] != expected_name:
            raise ValueError("Saved review refers to a different artifact")
        for key, source in (item.get("plan_summary") or {}).get("source_aliases", {}).items():
            coords = {"scope_type": "collection", "scope_id": state["request_id"], "client_id": state["client_id"],
                      "org_id": source["org_id"], "artifact": name, "flow_id": flow, "source": source["source"]}
            alias = source["alias"]
            if (source["org_id"] not in ("", authority["org_id"]) or any(source[k] != v for k, v in coords.items())
                    or source["source_id"] != key or key != references.evidence_source_id(**coords)
                    or alias != references.format_source_alias(references.parse_source_alias(alias))
                    or aliases.setdefault(alias, key) != key):
                raise ValueError("Analysis source binding mismatch")
        if not reviewed or (active and item.get("analysis_status") != "complete"):
            continue
        report = Path(item["report_file"])
        if (report.parent != report_root or not item["report_sha256"]
                or not isinstance(item.get("accepted_result") or item.get("result"), dict)):
            raise ValueError("Invalid artifact report binding")
        _read(report, item["report_sha256"], max_bytes=_MAX_CHECKPOINT)
    if not active and (names != set(state["artifact_flows"]) or names != set(state.get("requested_artifacts", names))):
        raise ValueError("Request artifact set changed")
    return entries


def verified_checkpoint(folder: Path, state: dict, *, digest: str | None = None, pinned: bool = False) -> dict:
    """Verify the selected final request checkpoint and every retained artifact report."""
    from vraptor.analyze import checkpoints

    if pinned and (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("Pinned checkpoint requires its SHA-256 digest")
    filename = f"request-analysis.{digest}.json" if pinned else "request-analysis.json"
    raw = _read(folder / "analysis" / filename, digest, max_bytes=_MAX_CHECKPOINT)
    try:
        snapshot = json.loads(raw)
        if not checkpoints.request_checkpoint_valid(snapshot):
            raise ValueError("Invalid checkpoint fingerprint")
        cache = snapshot.get("synthesis_cache")
        if cache and (not isinstance(cache.get("result"), dict)
                      or cache.get("result_fingerprint") != sha256_json(cache["result"])):
            raise ValueError("Invalid synthesis fingerprint")
        _verify_reviews(folder, state, snapshot, active=False)
    except _INVALID as exc:
        raise ValueError("Unverified request checkpoint or source reports") from exc
    return snapshot


def _host_snapshot(folder: Path) -> dict:
    try:
        host = folder.parents[2] / "host-analysis-state.json"
        snapshot = json.loads(_read(host, max_bytes=_MAX_CHECKPOINT))
        if not isinstance(snapshot, dict):
            raise ValueError("Invalid host analysis state")
        return snapshot
    except FileNotFoundError:
        return {}


def _analysis(folder: Path, state: dict, host: dict | None = None) -> tuple[dict, list[dict]]:
    """Follow the active/final selection in reports render, without generating output."""
    from vraptor.analyze import request_report

    try:
        if host is None:
            host = _host_snapshot(folder)
        active = host if host.get("request_id") == folder.name else {}
        if active and not (active.get("synthesis") or {}).get("request_checkpoint_sha256"):
            entries = _verify_reviews(folder, state, active, active=True)
            selected = active
        else:
            selected = verified_checkpoint(folder, state)
            entries = selected["artifact_summaries"] + selected.get("unreviewed_artifact_flows", [])
            if active:
                if active.get("analysis_identity") != selected.get("analysis_identity"):
                    raise ValueError("Active analysis differs from the saved checkpoint")
                observed = _verify_reviews(folder, state, active, active=True)
                hashes = {e["artifact"]: e["report_sha256"] for e in selected["artifact_summaries"]}
                current = {e["artifact"]: e.get("report_sha256") for e in observed
                           if e.get("analysis_status") in {"complete", "failed"}}
                if current == hashes and active.get("source_observation") == selected.get("source_observation"):
                    active = {}
                else:
                    selected, entries = active, observed
        coverage = request_report.request_coverage(selected, entries, active=bool(active))
        summary = {"analysis_state": "active" if active else "checkpoint",
                   "report_ready": any(e.get("analysis_status") == "complete" for e in entries),
                   "accepted_reviews": coverage["accepted_reviews"]}
        if type(coverage["collection_complete"]) is bool:
            summary["collection_complete"] = coverage["collection_complete"]
        time = (selected.get("time_filter") or {}).get("coverage")
        if time in ("complete", "partial", "failed", "unsupported", "not_requested"):
            summary["time_coverage"] = time
        return summary, entries
    except FileNotFoundError:
        return {"analysis_state": "invalid" if active else "unreviewed", "report_ready": False}, []
    except _INVALID:
        return {"analysis_state": "invalid", "report_ready": False}, []


def report_ready(store: RunStore, inputs: dict) -> bool:
    """A preview request ID alone is never a source of accepted findings."""
    if "output_dir" not in inputs:
        with suppress(*_INVALID):
            state = saved_request_state(store, inputs["client_id"], inputs["request_id"])
            folder = _request(store, state, inputs["request_id"])
            return _analysis(folder, state)[0]["report_ready"]
    return False


def _details(state: dict, refs: dict, status: dict, entries: list[dict]) -> Iterator[dict]:
    by_name = {e["artifact"]: e for e in entries}
    for name, flow in refs.items():
        saved = state["artifact_flows"][name]
        entry = by_name.get(name, {})
        metadata = {**status, "client_id": state["client_id"], "request_id": state["request_id"],
                    "artifact": name, "flow_id": flow,
                    "parameters_sha256": sha256_json([saved.get("expected_env"), saved.get("expected_timeout_seconds")])}
        # The underlying mismatch strings can contain environment values.
        if isinstance(saved.get("near_match_mismatches"), list) and saved["near_match_mismatches"]:
            metadata["rejected_parameter_matches"] = len(saved["near_match_mismatches"])
        if entry.get("analysis_status") in ("waiting", "source_failed", "pending", "running", "failed", "complete"):
            metadata["analysis_status"] = entry["analysis_status"]
        if entry.get("report_sha256") and entry.get("analysis_status") == "complete":
            metadata["report_sha256"] = entry["report_sha256"]
        result = entry.get("accepted_result") or entry.get("result") or {}
        for key, count in (("received_flow_rows", entry.get("total_rows")),
                           ("reviewed_artifact_rows", (result.get("coverage") or {}).get("reviewed_rows"))):
            if type(count) is int and 0 <= count < 2**63:
                metadata[key] = count
        plan = entry.get("plan_summary") or {}
        sources = plan.get("source_aliases") or {}
        components = {component.get("source_id"): component for source in plan.get("artifacts") or []
                      if isinstance(source, dict) for component in source.get("components") or []
                      if isinstance(component, dict) and isinstance(component.get("source_id"), str)}
        if not sources:
            yield metadata
        for source in sorted(sources.values(), key=lambda s: s["alias"]):
            component = source["source"]
            detail = {**metadata, "source_alias": source["alias"],
                      "component": component if isinstance(component, str) and _ARTIFACT.fullmatch(component) else None}
            item = components.get(source["source_id"], {})
            if (item.get("component") == component and item.get("source_alias") == source["alias"]
                    and item.get("state") in ("success", "empty", "failed")):
                detail["component_state"] = item["state"]
                count = item.get("row_count")
                if item["state"] != "failed" and type(count) is int and 0 <= count < 2**63:
                    detail["component_rows"] = count
            yield detail


def inventory_page(store: RunStore, *, offset: int = 0, client_id: str | None = None,
                   request_id: str | None = None) -> dict:
    """Page exact scoped requests or one request's sources. Counts describe local records only."""
    case = store.root.parent.parent
    scope = store.run()["scope"]
    clients = [c for c in scope["clients"] if client_id is None or c["client_id"] == client_id]
    if type(offset) is not int or offset < 0:
        raise ValueError("Inventory offset must be a non-negative integer")
    if (request_id and not client_id) or (client_id and not clients):
        raise ValueError("Inventory requires an in-scope client ID")
    items = []
    total = skipped = 0
    remaining = _MAX_PAGE_CHARS

    def add(item):
        nonlocal remaining
        remaining -= len(json.dumps(item)) + 2
        if remaining >= 0:
            items.append(item)
        elif not items:
            raise ValueError("Inventory item exceeds the bounded context")

    for client in clients:
        host = None
        try:
            if request_id:
                names = [request_id]
            else:
                parent = layout.requests_dir(case.parent, case.name, client["hostname"])
                with _directory(parent) as fd, os.scandir(fd) as directory:
                    names = sorted(entry.name for entry in directory)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            skipped += 1
            continue
        for name in names:
            try:
                folder = _request(store, client, name)
                state = _saved_state(folder, case.name, scope, client)
                refs = dict(sorted(_references(state).items()))
            except _INVALID:
                refs = {}
            if not refs:
                skipped += 1
                continue
            if request_id:
                status, entries = _analysis(folder, state)
                for detail in _details(state, refs, status, entries):
                    total += 1
                    if total > offset and remaining > 0 and len(items) < _MAX_REQUESTS:
                        add(detail)
            else:
                total += 1
                if total > offset and remaining > 0 and len(items) < _MAX_REQUESTS:
                    try:
                        if host is None:
                            host = _host_snapshot(folder)
                        status, _ = _analysis(folder, state, host)
                    except _INVALID:
                        status = {"analysis_state": "invalid", "report_ready": False}
                    expected = state.get("requested_artifacts")
                    count = len(expected) if isinstance(expected, list) else len(state["artifact_flows"])
                    add({**client, "request_id": name, **status, "artifact_count": count, "bound_artifacts": len(refs),
                         "artifact_flows": dict(islice(refs.items(), 8))})
    end = offset + len(items)
    return {"requests": items, "offset": offset, "total": total, "remaining": max(0, total - end),
            "next_offset": end if end < total else None, "skipped": skipped}


def saved_requests(store: RunStore) -> list[dict]:
    """Compact references for callers using the original first-page interface."""
    return [{k: row[k] for k in ("client_id", "hostname", "request_id", "artifact_flows")}
            for row in inventory_page(store)["requests"]]


def report_excerpt(store: RunStore, result: dict, inputs: dict) -> str:
    """Extract summary lines from a fresh render_report only. Never follow paths in a report."""
    scope = store.run()["scope"]
    client = next((item for item in scope["clients"] if item["client_id"] == inputs.get("client_id")), None)
    if not client or "output_dir" in inputs:
        return ""
    try:
        folder = _request(store, client, inputs["request_id"])
        directory = Path(result["report"]).parent
        if (directory.parent != folder / "analysis" / "rendered-reports"
                or not re.fullmatch("[0-9a-f]{20}", directory.name)):
            return ""
        files = {}
        for key, filename in (("report", "saved-analysis.md"), ("manifest", "report-manifest.json")):
            path = directory / filename
            digest = result[key + "_sha256"]
            if result[key] != str(path) or not digest:
                return ""
            files[key] = _read(path, digest)
        manifest = json.loads(files["manifest"])
        identity = {**client, "request_id": folder.name}
        if (manifest["format"] != "vraptor-derived-report-v1"
                or any(manifest["request_coverage"][k] != v for k, v in identity.items())
                or manifest["publication"]["content_sha256"] != result["report_sha256"]):
            return ""
        report = files["report"].decode("utf-8")
        if not report.startswith("# Saved host analysis report\n"):
            return ""
        state = _saved_state(folder, store.root.parent.parent.name, scope, client)
        status, _ = _analysis(folder, state)
        checkpoint = (folder.parents[2] / "host-analysis-state.json" if status["analysis_state"] == "active"
                      else folder / "analysis" / "request-analysis.json")
        if not status["report_ready"] or manifest["checkpoint"] != str(checkpoint) or not manifest["checkpoint_sha256"]:
            return ""
        _read(checkpoint, manifest["checkpoint_sha256"], max_bytes=_MAX_CHECKPOINT)
    except _INVALID:
        return ""
    # Keep row references and review limits, never the representative example field values.
    top, _, body = report.partition("\n## Coverage\n")
    assessment, _, findings = body.partition("\n## Assessment\n")[2].partition("\n## Findings\n")
    lines = [line[:150] for line in top.splitlines()[2:4] if line.startswith(("- Status:", "- Review:"))]
    lines.extend(line[:150] for line in body.splitlines()[:10]
                 if line.startswith(("- All expected artifacts complete:", "- Accepted artifact reviews:")))
    lines.append(assessment.strip().partition("\n")[0][:800])
    for block in findings.partition("\n## ")[0].split("### ", 12)[1:]:
        heading, _, metadata = block.partition("\n\n- Confidence: ")
        if not metadata or "\n" in heading:
            continue
        lines.append(heading[:300])
        refs = (line for line in metadata.partition("\n\n")[0].splitlines()
                if line.startswith("- Source: ") and len(line) <= 240)
        lines.extend(islice(refs, 2))
    return "\n".join(lines)[:2048]
