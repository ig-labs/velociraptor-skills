"""Exercise exact-source handoff and one-shot continuation for ordinary host analysis."""
import asyncio
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import shlex
from unittest.mock import patch

import pytest

from test_host_group_workflow import CLIENT, FLOW_IDS, PILOT, SERVICES, STARTUP, TASKS, HostReplay, host
from vraptor.analyze import triage_mode
from vraptor.collect import monitor_handoff


def resume_argv(result):
    """Replay the generated arguments under the same contract as the first invocation."""
    words = shlex.split(result["resume_command"])
    if triage_mode.enabled():
        assert words[:2] == ["env", f"{triage_mode.ENV_KEY}={triage_mode.P2}"]
        words = words[2:]
    assert words[:3] == ["vraptor", "collect", "analyze"]
    return words[3:]


class SlowTasksReplay(HostReplay):
    """Services is complete. TaskScheduler has returned rows but is still running."""

    def __init__(self, root, terminal_state):
        super().__init__(root, (SERVICES, TASKS))
        self.ready.remove(TASKS)
        self.terminal_state = terminal_state

    def flow_row(self, artifact):
        row = super().flow_row(artifact)
        if artifact == TASKS:
            row.update(RequestTimeoutSeconds=1800, total_collected_rows=7, artifacts_with_results=[TASKS])
            if artifact in self.ready:
                row["state"] = self.terminal_state
        return row

    def query_file(self, name, env, **kwargs):
        rows = super().query_file(name, env, **kwargs)
        if name == "export_source.vql" and env["ArtifactName"] == TASKS:
            return [dict(rows[0], TaskName=f"FixtureTask{i}") for i in range(7)]
        return rows


@pytest.mark.parametrize(("mode", "terminal_state", "expected"), [
    pytest.param(None, "FINISHED", "complete", id="review"),
    pytest.param(None, "COMPLETED", "complete", id="completed-state"),
    pytest.param(None, "ERROR", "complete_with_failures", id="error-with-rows"),
    pytest.param("--skip-ai", "FINISHED", "planned", id="skip-ai"),
    pytest.param("--plan-only", "FINISHED", "planned", id="plan-only"),
])
def test_explicit_host_artifacts_hand_back_and_resume_the_same_flows(tmp_path, mode, terminal_state, expected):
    api = SlowTasksReplay(tmp_path, terminal_state)
    args = ["--artifact", SERVICES, "--artifact", TASKS, "--poll-timeout-seconds", "0"]
    if mode:
        args.append(mode)

    partial = api.invoke(*args, expected_exit=2)
    assert partial["status"] == "partial"
    assert partial["pending_flow_ids"] == [FLOW_IDS[TASKS]]
    pending, = partial["pending_flows"]
    assert pending["flow_id"] == FLOW_IDS[TASKS]
    assert pending["artifacts"] == [TASKS]
    assert pending["flow_state"] == "RUNNING"
    assert pending["total_rows"] == 7
    assert pending["configured_timeout_seconds"] == 1800
    assert partial["next_check_in_seconds"] == pending["next_check_in_seconds"] == 300
    assert partial["next_check_at"] == pending["next_check_at"]
    assert datetime.fromisoformat(partial["next_check_at"]).utcoffset().total_seconds() == 0
    assert "group_progress" not in partial
    assert "group_report_file" not in partial
    checkpoint = Path(partial["partial_checkpoint_file"])
    assert checkpoint.is_file()
    assert not list(checkpoint.parent.glob("group-*"))
    if mode:
        assert mode in partial["resume_command"]
        assert api.reads == api.calls == []
    else:
        assert api.reads == [SERVICES]
        assert api.calls == ["triage"]

    resume = resume_argv(partial)
    assert resume[resume.index("--request-id") + 1] == partial["request_id"]
    assert resume[resume.index("--poll-timeout-seconds") + 1] == "0"
    assert "--artifact" not in resume
    initial_work = (list(api.reads), list(api.calls))
    with patch.object(host.collection, "ensure_collection", side_effect=AssertionError("Unexpected collection")):
        waiting = api.invoke(*resume, expected_exit=2)
        assert waiting["pending_flow_ids"] == [FLOW_IDS[TASKS]]
        assert waiting["status"] == "partial"
        assert (api.reads, api.calls) == initial_work
        api.ready.add(TASKS)
        complete = api.invoke(*resume, expected_exit=2 if expected == "complete_with_failures" else 0)

    assert complete["request_id"] == partial["request_id"]
    assert complete["collection_action"] == "resumed_saved_request"
    assert complete["status"] == expected
    if mode is None:
        state = json.loads(Path(complete["host_state_file"]).read_text())
        result = state["artifacts"][TASKS]["accepted_result"]
        assert result["collection_coverage"] == {
            "flow_state": terminal_state, "exposed_rows": 7,
            "status": "partial" if terminal_state == "ERROR" else "complete",
        }
        assert result["coverage"]["reviewed_rows"] == 7
    assert Counter(api.reads) == {SERVICES: 1, TASKS: 1}
    assert Counter(api.calls) == ({} if mode else {"triage": 2, "host-synthesis": 1})
    assert api.watches == 0
    assert not checkpoint.exists()


def test_one_shot_resume_finishes_ready_review_while_another_flow_is_pending(tmp_path):
    api = HostReplay(tmp_path)
    api.ready = {SERVICES}
    first = api.invoke("--artifact", SERVICES, "--artifact", TASKS, "--artifact", STARTUP,
                       "--poll-timeout-seconds", "0", expected_exit=2)
    assert set(first["artifact_report_files"]) == {SERVICES}
    resume = resume_argv(first)
    assert "--review-ready" in resume
    assert resume[resume.index("--poll-timeout-seconds") + 1] == "0"

    api.ready.add(TASKS)
    original_run = api.run

    async def slow_review(task, **kwargs):
        assert task.metadata["chunk"]["artifact"] == TASKS
        # A real analyst can take longer than the drain at a foreground deadline.
        await asyncio.sleep(0.05)
        return original_run(task, **kwargs)

    with (
        patch.object(host, "PARTIAL_DRAIN_SECONDS", 0.001),
        patch.object(api, "run", new=slow_review),
        patch.object(api, "query_file", wraps=api.query_file) as queries,
        patch.object(host.collection, "ensure_collection", side_effect=AssertionError("Unexpected collection")),
    ):
        checked = api.invoke(*resume, expected_exit=2)

    assert checked["status"] == "partial"
    assert checked["pending_flow_ids"] == [FLOW_IDS[STARTUP]]
    assert checked["unfinished_artifacts"] == [STARTUP]
    assert set(checked["artifact_report_files"]) == {SERVICES, TASKS}
    assert api.calls == ["triage", "triage"]
    assert Counter(api.reads) == {SERVICES: 1, TASKS: 1}
    assert api.watches == 0
    status_query, = [call for call in queries.call_args_list if call.args[0] == "get_flow.vql"]
    assert status_query.args[1]["client_id"] == CLIENT
    assert set(json.loads(status_query.args[1]["flow_ids"])) == {FLOW_IDS[a] for a in (SERVICES, TASKS, STARTUP)}


@pytest.mark.usefixtures("legacy_analysis")
def test_provisional_report_counts_each_accepted_artifact_once_across_handoff(tmp_path):
    pending = (TASKS, "Windows.Fixture.Pending")
    ready = (*(name for name in PILOT if name != TASKS), "Windows.Fixture.Ready")
    artifacts = (*ready, *pending)
    api = HostReplay(tmp_path, artifacts)
    api.ready = set(ready)
    api.report_candidates = True
    selection = [arg for name in artifacts for arg in ("--artifact", name)]
    with patch.dict(FLOW_IDS, {name: f"F.replay{i}" for i, name in enumerate(artifacts)}):
        with (
            patch.object(host.analysis_cli_output.ProgressReporter, "update") as progress,
            patch.object(host, "publish_report", wraps=host.publish_report) as published,
        ):
            first = api.invoke(*selection, "--poll-timeout-seconds", "0", expected_exit=2)
        first_report = Path(first["host_report_file"]).read_text()
        resume = resume_argv(first)
        again = api.invoke(*resume, expected_exit=2)
        resumed_report = Path(again["host_report_file"]).read_text()

    for result, report in ((first, first_report), (again, resumed_report)):
        assert set(result["artifact_report_files"]) == set(ready)
        assert set(result["unfinished_artifacts"]) == set(pending)
        finding, = result["provisional_findings"]
        assert finding["artifact"] == SERVICES
        assert "Completed artifact results: 5/7" in report
        assert report.count(finding["summary"]) == 1
        assert "Coverage: 5/5 rows" in report
    assert Counter(api.reads) == Counter(ready)
    poll_events = [call.args[0] for call in progress.call_args_list if call.args[0].get("phase") == "polling"]
    assert poll_events
    assert all((event["completed"], event.get("total")) == (5, 7) for event in poll_events)
    running = [call.args[1] for call in published.call_args_list if "- Status: `running`" in call.args[1]]
    assert any("Completed artifact results: 5/7" in report for report in running)
    assert all(report.count(finding["summary"]) <= 1 for report in running)


def test_review_ready_rejects_new_collection_before_ensuring_a_flow(tmp_path):
    api = HostReplay(tmp_path)
    with patch.object(host.collection, "ensure_collection", side_effect=AssertionError("Unexpected collection")):
        error = api.invoke("--review-ready", "--artifact", SERVICES, expected_exit=1)
    assert "--request-id" in error
    assert api.watches == 0
    assert api.reads == api.calls == []


def test_old_resume_rejects_a_rebound_flow_set_before_remote_lookup(tmp_path):
    api = HostReplay(tmp_path, (SERVICES, TASKS))
    api.ready = {SERVICES}
    # The saved request ID identifies a collection specification shared by both runs.
    args = ("--artifact", SERVICES, "--artifact", TASKS, "--poll-timeout-seconds", "0")
    old = api.invoke(*args, expected_exit=2)
    resume = resume_argv(old)

    # Rebind a completed member; checking only outstanding IDs misses this change.
    with patch.dict(FLOW_IDS, {SERVICES: "F.replacement"}):
        new = api.invoke(*args, expected_exit=2)
        assert new["request_id"] == old["request_id"]
        assert new["pending_flow_ids"] == old["pending_flow_ids"] == [FLOW_IDS[TASKS]]
        new_resume = resume_argv(new)
        old_pin = resume[resume.index("--expected-flow-set") + 1]
        new_pin = new_resume[new_resume.index("--expected-flow-set") + 1]
        assert re.fullmatch("[0-9a-f]{64}", old_pin)
        assert re.fullmatch("[0-9a-f]{64}", new_pin)
        assert old_pin != new_pin
        assert resume[resume.index("--poll-timeout-seconds") + 1] == "0"
        request_root = Path(new["partial_checkpoint_file"]).parent.parent

        def request_files():
            return {p.relative_to(request_root): p.read_bytes() for p in request_root.rglob("*") if p.is_file()}

        replacement_files = request_files()
        with (
            patch.object(host.collection, "resolve_cli_collection_target", side_effect=AssertionError("Client lookup")),
            patch.object(api, "query_file", side_effect=AssertionError("Flow query")),
            patch.object(api, "run", side_effect=AssertionError("Analyst call")),
        ):
            error = api.invoke(*resume, expected_exit=1)
        assert "native flow set has changed" in error
        assert request_files() == replacement_files


@pytest.mark.parametrize("mode", [[], ["--skip-ai"]], ids=["review", "prepare"])
def test_generated_one_shot_preserves_original_monitor_budget(tmp_path, mode):
    api = HostReplay(tmp_path, (TASKS,))
    api.ready.clear()
    poll = host.collection.poll_collection

    def expire_first_wait(api, case, hostname, interval, budget, **kwargs):
        assert budget == 41
        return poll(api, case, hostname, interval, 0, **kwargs)

    with patch.object(host.collection, "poll_collection", side_effect=expire_first_wait):
        first = api.invoke("--artifact", TASKS, *mode, "--poll-timeout-seconds", "41", expected_exit=2)
    settings = Path(first["partial_checkpoint_file"]).parent / "host-review-settings.json"
    assert json.loads(settings.read_text())["settings"]["poll_timeout_seconds"] == 41
    resume = resume_argv(first)
    assert resume[resume.index("--poll-timeout-seconds") + 1] == "0"
    again = api.invoke(*resume, expected_exit=2)
    assert again["pending_flow_ids"] == [FLOW_IDS[TASKS]]
    assert json.loads(settings.read_text())["settings"]["poll_timeout_seconds"] == 41
    assert api.watches == 0


def test_check_time_uses_analysis_handoff_time_after_reviewing_a_ready_source():
    observed_at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    snapshot = monitor_handoff.attach_handoff({"artifact_flows": [{
        "artifact": TASKS, "flow_id": FLOW_IDS[TASKS], "is_finished": False,
        "flow_state": "RUNNING", "total_rows": 7, "matched_flow_request_timeout_seconds": 1800,
    }]}, observed_at=observed_at)
    handoff_at = observed_at + timedelta(minutes=8)
    with patch.object(monitor_handoff, "datetime") as clock:
        clock.now.return_value = handoff_at
        handoff = host.partial_analysis.resume_details(snapshot, {})
    assert snapshot["next_check_at"] == "2026-12-01T00:05:00Z"
    assert handoff["next_check_at"] == "2026-12-01T00:13:00Z"
    row, = handoff["pending_flows"]
    assert row["next_check_at"] == handoff["next_check_at"]
    assert row["next_check_in_seconds"] == handoff["next_check_in_seconds"] == 300
    assert (row["flow_state"], row["total_rows"]) == ("RUNNING", 7)
