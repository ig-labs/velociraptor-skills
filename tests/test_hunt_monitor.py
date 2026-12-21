from argparse import Namespace
from pathlib import Path
import re
import subprocess
from contextlib import nullcontext
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

import grpc
import pytest

from vraptor.hunt import command, monitor


def test_watch_filters_selected_hunts_including_late_enrollees():
    api = Mock()
    event = {"FlowId": "F.A.H.2", "ClientId": "C.new"}
    api.query.return_value = [event]
    assert monitor.wait_for_completion(api, ["H.A", "H.Abc"], 1.25) == event
    (vql, env), options = api.query.call_args
    assert "watch_monitoring(artifact='System.Flow.Completion')" in vql
    assert "LIMIT 1" in vql and options["timeout"] == 1.25
    assert re.match(env["HuntFlows"], "F.Abc.H")
    for value in ("F.Abc1.H", "F.Abc.Hunt", "F.other.H"):
        assert not re.match(env["HuntFlows"], value)
        api.query.return_value = [{"FlowId": value, "ClientId": "C.new"}]
        assert monitor.wait_for_completion(api, ["H.A", "H.Abc"], 1.25) is None


def test_idle_watcher_deadline_is_normal():
    class Quiet(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.DEADLINE_EXCEEDED

    api = Mock()
    api.query.side_effect = Quiet()
    assert monitor.wait_for_completion(api, ["H.A"], 3) is None


def test_native_inventory_pages_share_deadline():
    api = Mock()
    with patch.object(monitor.time, "monotonic", side_effect=[10, 15, 16]):
        queries = monitor._BudgetedQueries(api, 16)
        queries.query("page 1")
        queries.query("page 2")
        with pytest.raises(TimeoutError):
            queries.query("page 3")
    assert [call.kwargs["timeout"] for call in api.query.call_args_list] == [6, 1]


def test_timed_out_review_releases_child_process_group():
    with patch.object(monitor.subprocess, "Popen") as spawn, patch.object(monitor.os, "killpg") as kill:
        worker = spawn.return_value
        worker.wait.side_effect = [subprocess.TimeoutExpired("analyze", 5), -9]
        worker.poll.return_value = None
        with pytest.raises(subprocess.TimeoutExpired):
            monitor.dispatch_update(["analyze", "--hunt-id", "H.A"], 5)
        kill.assert_called_once_with(worker.pid, monitor.signal.SIGKILL)
        assert worker.wait.call_count == 2


def test_update_reconstructs_bounded_preliminary_scope(tmp_path):
    args = Namespace(investigation_id="IR", server_profile="lab", case_root=tmp_path)
    state = {"inventory": {"source_positions": {"synthesis_mode": "none"}},
             "artifact_policy": {"sources": [{"category": "artifact_profiles", "role": "overlay", "path": "/tmp/fixture.json"}]},
             "task_mode": "targeted_hunt", "response_depth": "deep",
             "time_filter": {"time_after": "2026-01-01T00:00:00Z",
                             "time_before": "2026-01-02T00:00:00Z", "requested_time_fields": ["event_time"]}}
    child = command.parse_args(monitor.update_arguments(args, "H.A", state, {"Linux.A"}))
    assert (child.task_mode, child.response_depth, child.synthesis) == ("targeted-hunt", "deep", "none")
    assert child.artifact == ["Linux.A"] and child.time_field == ["event_time"]
    assert str(child.time_after).startswith("2026-01-01") and str(child.time_before).startswith("2026-01-02")
    assert list(map(Path, child.artifact_reference)) == [Path("/tmp/fixture.json")]



def test_another_hunts_late_rows_start_during_slow_review(tmp_path, monkeypatch):
    first_started, second_started, release = Event(), Event(), Event()
    arrived = False
    elapsed = 0
    attempts = []

    def inspect(_api, _queries, _args, hunt, *_rest, **_kw):
        pending = ([hunt], (1, hunt)) if hunt == "H.A" or arrived else None
        return {"hunt_id": hunt, "hunt_state": "RUNNING", "review": {"status": "ready"}}, pending

    def dispatch(argv, _timeout, _cancelled):
        hunt, = argv
        attempts.append(hunt)
        if hunt == "H.A":
            first_started.set()
            assert release.wait(2)
        else:
            assert first_started.is_set() and not release.is_set()
            second_started.set()
        return {"status": "reviewed"}

    def watch(_api, _hunts, timeout):
        nonlocal arrived, elapsed
        if not arrived:
            assert first_started.wait(1)
            arrived = True
            elapsed += 1
            return {"ClientId": "C.late", "FlowId": "F.B.H"}
        try:
            assert second_started.wait(1), "H.B should start before the slower H.A finishes."
        finally:
            release.set()
        elapsed += timeout
        return None

    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **kw: nullcontext(object()))
    monkeypatch.setattr(command, "resolve_api_client", lambda *a: tmp_path / "fixture")
    monkeypatch.setattr(monitor, "inspect_hunt", inspect)
    monkeypatch.setattr(monitor, "dispatch_update", dispatch)
    monkeypatch.setattr(monitor, "wait_for_completion", watch)
    monkeypatch.setattr(monitor, "time", SimpleNamespace(monotonic=lambda: elapsed))
    args = command.parse_args(["monitor", "--id", "IR", "--case-root", str(tmp_path), "--hunt-id", "H.A",
                               "--hunt-id", "H.B", "--timeout-seconds", "10"])
    monitor.command_monitor(args, command)
    assert attempts == ["H.A", "H.B"]

def test_interrupt_cancels_owned_child_group():
    cancelled = Event()
    cancelled.set()
    with patch.object(monitor.subprocess, "Popen") as spawn, patch.object(monitor.os, "killpg") as kill:
        worker = spawn.return_value
        worker.poll.return_value = None
        assert monitor.dispatch_update(["analyze"], 600, cancelled)["status"] == "interrupted"
        kill.assert_called_once_with(worker.pid, monitor.signal.SIGKILL)
