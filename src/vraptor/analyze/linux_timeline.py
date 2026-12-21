"""Bounded UTC correlation for mapped Linux files, persistent journals and WTMP."""

from __future__ import annotations

from bisect import insort
from collections import Counter
from datetime import datetime, timezone
import re

from vraptor.analyze.references import format_source_reference

FINDER = "Linux.Search.FileFinder"
JOURNAL = "Linux.Forensics.Journal"
WTMP = "Linux.Sys.LastUserLogin"
DISPLAY_LIMIT = 20

# The saved request preserves the original bounds. Compare fixed-width UTC
# timestamps so that a nanosecond just inside the open interval is not lost.
_TIME = re.compile(
    r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
    re.ASCII,
)


def _utc(value):
    match = _TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        return None
    base, fraction, zone = match.groups()
    try:
        instant = datetime.fromisoformat(base + zone.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    if instant.year == 1:
        return None  # Velociraptor's zero time
    return instant.replace(tzinfo=None).isoformat() + "." + (fraction or "").ljust(9, "0") + "Z"


def _display(utc):
    return utc[:-1].rstrip("0").rstrip(".") + "Z"


def window(resolution):
    """Only the explicit disk-timeline plan opts into local event filtering."""
    plan = (resolution or {}).get("linux_plan") or {}
    if plan.get("mode") != "disk-timeline":
        if "timeline" in plan:
            raise RuntimeError("Linux disk timeline bounds require a disk-timeline plan.")
        return {}
    scope = plan.get("timeline") or {}
    after, before = _utc(scope.get("date_after")), _utc(scope.get("date_before"))
    if (resolution.get("target_mode") != "mapped-disk" or not scope.get("path_glob")
            or not after or not before or after >= before):
        raise RuntimeError("Invalid mapped Linux disk timeline scope. Regenerate the plan.")
    return {"date_after": after, "date_before": before, "path_glob": scope["path_glob"]}


def _fields(artifact, row):
    if artifact == FINDER:
        for key in ("MTime", "ATime", "CTime"):
            yield key.lower(), key, row.get(key), row.get("OSPath")
    elif artifact == JOURNAL:
        system, data = row.get("System"), row.get("EventData")
        subject = data.get("SYSLOG_IDENTIFIER") if isinstance(data, dict) else None
        yield "journal", "System.Timestamp", system.get("Timestamp") if isinstance(system, dict) else None, subject
    else:
        kind = row.get("login_Type")
        role = "login" if kind == "USER_PROCESS" else "wtmp"
        yield role, "login_time", row.get("login_time"), row.get("login_User") if role == "login" else kind
        # LastUserLogin returns a subquery with LIMIT 1. Do not pick a
        # candidate if malformed output contains multiple possible matches.
        logout = row.get("logout_time")
        if role == "login" and logout not in (None, "", []):
            if isinstance(logout, list) and len(logout) == 1:
                logout = logout[0]
            if isinstance(logout, dict):
                logout = logout.get("logout_time")
            yield "logout", "logout_time", logout, row.get("login_User")


def _order(event):
    return event["utc"][:-1], event["artifact"], event["component"], event["row_number"], event["role"]


def filter_component(rows, scope, *, artifact, component, flow_id, alias):
    """Use the native ordinal, retain one row per match and count every matching clock."""
    if artifact not in {FINDER, JOURNAL, WTMP}:
        raise RuntimeError("Unsupported Linux disk timeline source.")
    counts = Counter()
    invalid = Counter()
    events, selected = [], []
    outside = 0
    for row in rows:
        ordinal = row["_AnalysisSourceRowNumber"]
        matches = {}
        for role, field, raw, subject in _fields(artifact, row):
            utc = _utc(raw)
            if role == "logout":
                login = _utc(row.get("login_time"))
                if not login or (utc and utc <= login):
                    utc = None
            if not utc:
                invalid[field] += 1
                continue
            if not scope["date_after"] < utc < scope["date_before"]:
                outside += 1
                continue
            counts[role] += 1
            matches[role] = _display(utc)
            event = {
                "utc": matches[role], "role": role, "field": field, "source_time": raw,
                "subject": str(subject or "")[:240], "artifact": artifact, "component": component,
                "flow_id": flow_id, "row_number": ordinal, "ref": format_source_reference(alias, ordinal),
            }
            insort(events, event, key=_order)
            if len(events) > DISPLAY_LIMIT:
                events.pop()
        if matches:
            # _ts is server capture metadata. Never include it in the event
            # projection or let source fields override coordinator identity.
            review = {key: value for key, value in row.items() if not key.startswith("_")}
            selected.append({**review, "_AnalysisSourceRowNumber": ordinal, "TimelineUTC": matches})
    return selected, {
        "rows_examined": len(rows), "rows_matched": len(selected), "outside_window": outside,
        "invalid_or_missing": dict(invalid), "counts": dict(counts), "events": events,
    }


def summarize(plan):
    """Merge the earliest per-component events from retained plans, including on resume."""
    scope = (plan.get("linux_disk_scope") or {}).get("timeline")
    if not scope:
        return {}
    sources, events = [], []
    counts = Counter()
    for item in plan.get("artifacts", []):
        source = {
            "artifact": item["artifact"], "flow_id": item["flow_id"], "state": item["artifact_state"],
            "rows_examined": 0, "rows_matched": 0, "outside_window": 0,
        }
        missing = Counter()
        for part in item.get("components", []):
            stats = part.get("disk_timeline")
            if not stats:
                continue
            for key in ("rows_examined", "rows_matched", "outside_window"):
                source[key] += stats[key]
            missing.update(stats["invalid_or_missing"])
            counts.update(stats["counts"])
            events.extend(stats["events"])
        source["invalid_or_missing"] = dict(missing)
        if item.get("reported_row_count_scope") == "artifact":
            source["reported_rows"] = item["reported_row_count"]
            source["row_count_mismatch"] = source["reported_rows"] != source["rows_examined"]
        sources.append(source)
    count = sum(counts.values())
    return {
        **scope, "sources": sources, "event_count": count, "counts": dict(counts),
        "retained_preview_count": min(count, DISPLAY_LIMIT),
        "events": sorted(events, key=_order)[:DISPLAY_LIMIT], "omitted_from_display": max(count - DISPLAY_LIMIT, 0),
    }
