"""Replay mapped disk timeline collection, partial handoff and saved review offline."""

from collections import Counter
import json
from pathlib import Path

import pytest

from test_host_group_workflow import CLIENT, FLOW_IDS
from test_linux_host_analysis import FINDER, linux_replay
from vraptor.analyze import triage_mode


JOURNAL = "Linux.Forensics.Journal"
WTMP = "Linux.Sys.LastUserLogin"


@pytest.mark.parametrize("contract", [triage_mode.P2, triage_mode.LEGACY])
def test_disk_timeline_merges_late_journal_with_original_ordinals(tmp_path, monkeypatch, contract):
    monkeypatch.setenv(triage_mode.ENV_KEY, contract)
    rows = {
        FINDER: [
            # Neither edge belongs to the interval. The next row must retain ordinal 2.
            {"OSPath": "/etc/edge", "MTime": "2026-08-01T10:00:00Z", "ATime": "2026-08-01T11:00:00Z",
             "CTime": "2026-08-01T09:00:00Z", "_ts": "2026-08-01T10:01:00Z"},
            {"OSPath": "/etc/changed", "MTime": "2026-07-01T01:02:03Z", "ATime": "2026-08-02T01:02:03Z",
             "CTime": "2026-08-01T12:20:00+02:00"},
            {"OSPath": "/etc/bad-times", "MTime": "invalid", "ATime": "2026-08-01T10:21:00",
             "CTime": None, "_ts": "2026-08-01T10:21:01Z"},
        ],
        WTMP: [{"OSPath": "/var/log/wtmp", "login_Type": "USER_PROCESS", "login_User": "sample",
                "login_time": "2026-08-01T10:10:00Z", "logout_time": [{"logout_time": "2026-08-01T10:40:00Z"}]}],
        JOURNAL: [{"System": {"Timestamp": "2026-08-01T10:30:00Z"},
                   "EventData": {"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "NO_RAW_JOURNAL_IN_TIMELINE"}}],
    }
    api, plan = linux_replay(tmp_path, monkeypatch, mode="mapped-disk", timeline_rows=rows)
    prompts = []
    run = api.run

    def capture(task, **kwargs):
        prompts.append(task.prompt)
        return run(task, **kwargs)

    monkeypatch.setattr(api, "run", capture)
    api.ready.remove(JOURNAL)
    partial = api.invoke("--linux-plan", str(plan), "--poll-timeout-seconds", "0",
                         "--task-mode", "host-forensics", "--response-depth", "deep", expected_exit=2)
    assert partial["pending_flow_ids"] == [FLOW_IDS[JOURNAL]]
    assert Counter(api.reads) == Counter([FINDER, WTMP])
    provisional = partial["linux_disk_timeline"]["events"]
    assert [e["role"] for e in provisional] == ["login", "ctime", "logout"]
    files_prompt, = [p for p in prompts if "/etc/changed" in p]
    assert "TimelineUTC" in files_prompt and "2026-08-01T10:20:00Z" in files_prompt
    assert all("/etc/edge" not in p and "/etc/bad-times" not in p for p in prompts)

    api.ready.add(JOURNAL)
    plan.unlink()
    result = api.invoke("--request-id", partial["request_id"])
    assert result["request_id"] == partial["request_id"]
    saved = json.loads(Path(result["request_checkpoint_file"]).read_text())
    timeline = saved["result"]["linux_disk_timeline"]
    assert result["analysis_result"]["linux_disk_timeline"] == timeline
    assert [e for e in timeline["events"] if e["artifact"] != JOURNAL] == provisional
    assert timeline["event_count"] == len(timeline["events"]) == 4
    source_stats = {source["artifact"]: source for source in timeline["sources"]}
    assert set(source_stats) == set(rows)
    files = source_stats[FINDER]
    assert (files["rows_examined"], files["rows_matched"], files["outside_window"]) == (3, 1, 5)
    assert files["invalid_or_missing"] == {"MTime": 1, "ATime": 1, "CTime": 1}
    assert "NO_RAW_JOURNAL_IN_TIMELINE" not in json.dumps(timeline)
    expected = [
        ("login", WTMP, 1, 10),
        ("ctime", FINDER, 2, 20),
        ("journal", JOURNAL, 1, 30),
        ("logout", WTMP, 1, 40),
    ]
    aliases = {}
    for summary in saved["artifact_summaries"]:
        source, = summary["plan_summary"]["source_aliases"].values()
        assert source["scope_id"] == result["request_id"] and source["client_id"] == CLIENT
        aliases[source["artifact"]] = source["alias"]
    for event, (role, artifact, ordinal, minute) in zip(timeline["events"], expected, strict=True):
        assert event["role"] == role
        assert event["artifact"] == event["component"] == artifact
        assert event["flow_id"] == FLOW_IDS[artifact]
        assert event["ref"] == f"{aliases[artifact]}-R{ordinal}"
        assert event["utc"] == f"2026-08-01T10:{minute}:00Z"

    report = Path(result["host_report_file"]).read_text()
    assert "Linux disk timeline" in report and "### UTC timeline" not in report
    assert "local_per_event" in report and "possible logout" in report
    assert "time window was not enforced" not in report
    prior_calls = list(api.calls)
    replay = api.invoke("--request-id", result["request_id"])
    restored = json.loads(Path(replay["request_checkpoint_file"]).read_text())
    assert restored["result"]["linux_disk_timeline"] == timeline
    assert Counter(api.reads) == Counter(rows.keys())
    assert api.calls == prior_calls


def test_outside_window_differs_from_empty_journal_and_wtmp(tmp_path, monkeypatch):
    old = "2026-07-01T00:00:00Z"
    rows = {
        FINDER: [{"OSPath": "/etc/old", "MTime": old, "ATime": old, "CTime": old}],
        JOURNAL: [],
        WTMP: [],
    }
    api, plan = linux_replay(tmp_path, monkeypatch, mode="mapped-disk", timeline_rows=rows)
    api.components[JOURNAL] = []
    api.components[WTMP] = []
    result = api.invoke("--linux-plan", str(plan))["analysis_result"]
    timeline = result["linux_disk_timeline"]
    assert api.reads == [FINDER]
    assert timeline["event_count"] == 0 and not timeline["events"]
    assert {s["artifact"]: (s["rows_examined"], s["outside_window"]) for s in timeline["sources"]} == {
        FINDER: (1, 3), JOURNAL: (0, 0), WTMP: (0, 0),
    }
    assert any("coverage" in text.lower() for text in result["limitations"])
