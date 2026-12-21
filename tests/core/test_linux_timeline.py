"""Independent Linux clock filtering and compact chronology coverage."""

import json

import pytest

from vraptor.analyze import linux_timeline as timeline, summary


def _scope(**values):
    return timeline.window({
        "target_mode": "mapped-disk",
        "linux_plan": {"mode": "disk-timeline", "timeline": {
            "date_after": "2026-01-01T00:00:00Z", "date_before": "2026-01-01T01:00:00Z",
            "path_glob": "/etc/**", **values,
        }},
    })


def _filter(rows, artifact=timeline.FINDER):
    numbered = [dict(row, _AnalysisSourceRowNumber=index) for index, row in enumerate(rows, 1)]
    return timeline.filter_component(
        numbered, _scope(), artifact=artifact, component=artifact, flow_id="F.example", alias="S0001",
    )


def _plan(stats):
    return {
        "linux_disk_scope": {"timeline": _scope()},
        "artifacts": [{"artifact": timeline.FINDER, "flow_id": "F.example", "artifact_state": "success",
                       "components": [{"disk_timeline": stats}]}],
    }


def test_three_file_clocks_one_ordinal_and_nanosecond_edges():
    row = {
        "OSPath": "/etc/a", "MTime": "2026-01-01T00:59:59.999999999Z", "ATime": "2026-01-01T00:00:00.000000001Z",
        "CTime": "2025-12-31T23:30:00-01:00", "BTime": "2026-01-01T00:30:00Z",
        "_ts": "2026-01-01T00:00:01Z", "_SourceRef": "S9999-R3",
    }
    selected, stats = _filter([row])
    assert len(selected) == 1 and stats["rows_matched"] == stats["rows_examined"] == 1
    assert "_ts" not in selected[0] and "_SourceRef" not in selected[0]
    assert selected[0]["TimelineUTC"] == {
        "mtime": row["MTime"], "atime": row["ATime"], "ctime": "2026-01-01T00:30:00Z",
    }
    assert [e["role"] for e in stats["events"]] == ["atime", "ctime", "mtime"]
    assert {e["ref"] for e in stats["events"]} == {"S0001-R1"}
    assert stats["events"][1]["source_time"] == row["CTime"]


def test_no_fallback_to_collection_clock_for_bad_or_missing_journal_time():
    values = [None, {}, "0001-01-01T00:00:00Z", "2026-01-01T00:01:00", "2026-01-01T02:01:00+01:60",
              "2026-01-01T00:01:00.1234567890Z", "2026-02-29T00:00:00Z"]
    rows = [{"System": {"Timestamp": x}, "_ts": "2026-01-01T00:13:10Z"} for x in values]
    selected, stats = _filter(rows, timeline.JOURNAL)
    assert not selected and not stats["events"]
    assert stats["invalid_or_missing"] == {"System.Timestamp": len(values)}


def test_session_types_and_ambiguous_logout():
    time = "2026-01-01T00:30:00Z"
    selected, stats = _filter([
        {"login_Type": "BOOT_TIME", "login_time": time, "logout_time": "2026-01-01T00:40:00Z"},
        {"login_Type": "USER_PROCESS", "login_time": time, "logout_time": [time, time]},
        {"login_Type": "USER_PROCESS", "login_time": "2025-12-31T23:55:00Z", "logout_time": [time]},
        {"login_Type": "USER_PROCESS", "login_time": "2026-01-01T01:10:00Z", "logout_time": time},
    ], timeline.WTMP)
    assert [r["TimelineUTC"] for r in selected] == [{"wtmp": time}, {"login": time}, {"logout": time}]
    assert stats["invalid_or_missing"] == {"logout_time": 2}
    assert stats["events"][0]["subject"] == "BOOT_TIME"


def test_display_limit_does_not_limit_review_or_copy_logs():
    rows = [{"OSPath": "/etc/\n`unsafe", "MTime": f"2026-01-01T00:{i:02}:00Z",
             "ATime": "2025-12-01T00:00:00Z", "CTime": "2025-12-31T22:10:00Z",
             "message": "secret-not-in-summary"} for i in range(30, 0, -1)]
    selected, stats = _filter(rows)
    result = timeline.summarize(_plan(stats))
    assert result["event_count"] == len(selected) == result["counts"]["mtime"] == 30
    assert result["omitted_from_display"] == 10
    assert result["events"][0]["ref"] == "S0001-R30"
    assert result["events"][-1]["utc"] == "2026-01-01T00:20:00Z"
    assert "secret-not-in-summary" not in json.dumps(result)
    rendered = "\n".join(summary._linux_timeline_lines(result))
    assert "10 more" in rendered and "\n`unsafe" not in rendered


@pytest.mark.parametrize("changes", [
    {"date_after": "2026-01-01T01:00:00Z"}, {"date_before": "2026-01-01T01:00:00+02:00"},
    {"date_after": ""}, {"date_before": "2026-01-01T01:00:00"}, {"path_glob": ""},
])
def test_invalid_saved_window_cannot_drop_filter(changes):
    with pytest.raises(RuntimeError, match="timeline scope"):
        _scope(**changes)


@pytest.mark.parametrize("scope,expected", [("shared_flow", "complete"), ("artifact", "partial")])
def test_only_reconcile_an_exact_native_count(scope, expected):
    from vraptor.analyze.command import apply_time_filter_result

    utc = "2026-01-01T00:20:00Z"
    _, stats = _filter([{"MTime": utc, "ATime": utc, "CTime": utc}])
    plan = _plan(stats)
    plan["artifacts"][0].update(reported_row_count_scope=scope, reported_row_count=2)
    result = apply_time_filter_result({}, plan)
    assert result["time_filter"]["coverage"] == expected
    assert result["linux_disk_timeline"]["event_count"] == 3
    assert bool(result.get("limitations")) == (scope == "artifact")
