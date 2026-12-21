"""Worker telemetry is a projection of the existing coordinator, never evidence or a second poller."""
from contextlib import redirect_stderr
from dataclasses import replace
import io
import json
import multiprocessing as mp
import sys
from threading import Event
from time import monotonic, sleep

import pytest

from test_host_group_workflow import CLIENT
from test_investigate_automation import native_baseline  # noqa: F401
from test_investigate_host_pool import job, store  # noqa: F401
from test_host_submission_overlap import SERVICES, TASKS, SubmittingHost
from vraptor import cli
from vraptor.analyze import command
from vraptor.investigate import actions, automation, coverage, driver, host_pool, live_progress, planner


def test_review_progress_counts_every_eligible_job_once_without_expanding_planner(store, tmp_path, monkeypatch, capsys):
    with store.writer():
        store.update_run(workflow={"baseline": "existing", "required": [], "bounds": {}})
    binding = driver.Binding("case", tmp_path)
    state = automation._initialize(binding, store)
    keys = [f"review-{i:02d}" for i in range(43)]
    state["jobs"] = {k: {**job("C.a", k), "status": "completed", "pinned": k} for k in keys}
    state["jobs"]["plan"] = {"inputs": {"client_id": "C.a", "plan_only": True}, "status": "completed", "key": "plan"}
    cycle = automation.Cycle(binding, store, state, 1, monotonic() + 60)
    checked = []

    def check(_store, receipt, *, pinned):
        checked.append(pinned)
        return {"client_id": "C.a", "request_id": pinned, "verified": pinned != keys[0], "reasons": [],
                "private": "secret"}

    def inspect(session, model, context):
        assert list(json.loads(context)["objective"]["reviews"]) == keys[-40:]
        assert "secret" not in context
        raise planner._Stop("interrupted")

    monkeypatch.setattr(coverage, "check_review", check)
    monkeypatch.setattr(planner, "for_run", lambda *args: object())
    monkeypatch.setattr(planner, "_invoke", inspect)
    with pytest.raises(planner._Stop, match="interrupted"):
        automation._run(cycle, None, 12, True)
    assert checked == keys
    assert "Verified reviews 42/43" in capsys.readouterr().err


def test_worker_projects_only_numeric_native_progress_and_resets(monkeypatch):
    now = 0
    monkeypatch.setattr(live_progress, "monotonic", lambda: now)
    screen = io.StringIO()
    monkeypatch.setattr(sys, "stderr", screen)
    sink = live_progress.Display([[job("C.a", "a")]])
    with pytest.raises(RuntimeError), redirect_stderr(io.StringIO()), live_progress.observe("a", sink):
        emit = command.host_observer.get()
        emit({"phase": "preflight", "total": 3})
        emit({"phase": "checking-existing", "status": "reused", "flow_id": "private-id"})
        emit({"phase": "queue", "status": "queued"})
        emit({"phase": "queue", "status": "submission_timed_out", "error": "private-data"})
        emit({"phase": "host_inventory", "artifacts": [
            {"flow_state": "FINISHED"}, {"flow_state": "ERROR"}, {"flow_state": "UNKNOWN"}]})
        emit({"phase": "artifact_complete", "status": "failed", "artifact": "private-failure"})
        emit({"phase": "artifact_complete", "status": "accepted",
              "accepted_artifacts": {"private-name": {"findings": ["private-evidence"]}}})
        emit({"phase": "scheduler", "scheduler": {"active": "private-message", "completed": 1}})
        assert "2/3 terminal, 1 failed" in screen.getvalue()
        assert "1 reused, 1 queued" in screen.getvalue()
        assert "Analysis 1/3 accepted, 1 failed" in screen.getvalue()
        assert "Provisional findings 1" in screen.getvalue()
        assert "private" not in screen.getvalue()
        before = screen.getvalue()
        for i in range(200):
            emit({"phase": "scheduler", "scheduler": {"active": i, "completed": 1}})
        assert screen.getvalue() == before
        now += 1
        task = {"phase": "scheduler", "scheduler": {"active": 2, "completed": 1}}
        emit(task)
        emit(task)
        assert screen.getvalue().count("2 active") == 1
        now += 20
        emit(task)
        assert screen.getvalue().count("2 active") == 2
        raise RuntimeError("offline")
    assert command.host_observer.get() is None


def test_accepted_analysis_can_appear_before_last_native_submission(tmp_path):
    server = SubmittingHost(tmp_path)
    observed = Event()
    snapshots = []
    query = server.query_file

    def wait_for_observation(name, *args, **kwargs):
        if name == "queue_collect_client.vql":
            assert observed.wait(timeout=5), "No progress for the already accepted source"
        return query(name, *args, **kwargs)

    def collect(key, counts):
        snapshots.append(counts)
        if counts.accepted:
            observed.set()

    server.query_file = wait_for_observation
    with live_progress.observe("queued", collect):
        result = server.invoke("--artifact", SERVICES, "--artifact", TASKS)
    assert result["status"] == "complete"
    assert any(c.total == 2 and c.accepted == c.reused == 1 and c.queued == 0 for c in snapshots)
    assert snapshots[-1].accepted == snapshots[-1].terminal == 2
    assert snapshots[-1].queued == 1 and server.queued == [TASKS]
    assert server.watches == 0 and server.reads == [SERVICES, TASKS]


def test_dead_lock_and_broken_sink_cannot_change_action_or_mask_failure():
    slots = live_progress.Slots(mp.get_context("spawn"), ["one"])
    emitted = []

    def broken(*args):
        emitted.append(args)
        raise OSError("closed")

    with slots.lock:
        # An abandoned worker lock must never stall its siblings or their parent.
        slots("one", live_progress.Counts(stage=1))
        slots.poll(broken, [[job("C.a", "one")]])
    assert not emitted
    with pytest.raises(RuntimeError, match="host action"), live_progress.observe("one", broken):
        command.host_observer.get()({"phase": "preflight", "total": 5})
        raise RuntimeError("host action")
    assert len(emitted) == 3 and command.host_observer.get() is None


def _wait_for_parent(ctx, store, inputs):
    emit = command.host_observer.get()
    cid = inputs["client_id"]
    emit({"phase": "host_inventory", "artifacts": [{"flow_state": "FINISHED"}]})
    emit({"phase": "analysis", "accepted_artifacts": {"private": {"findings": ["secret"] * (1 if cid == "C.a" else 2)}}})
    until = monotonic() + 10
    while not (ctx.case_root / "visible").exists():
        if monotonic() >= until:
            raise TimeoutError("Waiting for live counter readback")
        sleep(0.02)
    return {"status": "complete"}


class _TelemetryBinding(driver.Binding):
    def context(self, store, *, actor):
        actions.CATALOGUE["collection_status"] = replace(
            actions.CATALOGUE["collection_status"], handler=_wait_for_parent)
        return actions.Context(actor=actor, case_root=self.case_root)


def test_spawn_delivers_host_bound_counts_before_receipts(store, tmp_path, monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)

    def poll():
        lines = stream.getvalue().splitlines()
        if all(any(line.startswith(cid) and f"Provisional findings {number}" in line for line in lines)
               for cid, number in [("C.a", 1), ("C.b", 2)]):
            (tmp_path / "visible").touch()

    batch = host_pool.execute_hosts(_TelemetryBinding("case", tmp_path), store,
                                    [job("C.a", "one"), job("C.b", "two")], workers=2,
                                    on_wait=poll, live_progress=True)
    assert [r["status"] for r in batch] == ["completed", "completed"]
    assert "secret" not in stream.getvalue() and "private" not in stream.getvalue()
    assert store.ledger.use_count() == 0


@pytest.mark.parametrize("mode", ["--chat", "--interactive", "--json"])
def test_real_native_baseline_projects_the_same_observations(native_baseline, capsys, monkeypatch, mode):
    server, _ = native_baseline
    monkeypatch.setattr(sys, "stdin", io.StringIO("/exit\n"))
    code = cli.main(["investigate", "run", "--id", "case", "--case-root", str(server.root), "--auto",
                     "--client", CLIENT, "--goal", "Review host", mode, "--no-log-file"])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    if mode != "--chat":
        assert json.loads(out)["goal_satisfied"]
    if mode == "--json":
        assert "terminal" not in err and "Provisional findings" not in err
    else:
        assert CLIENT in err and "12/12 terminal" in err and "12 reused" in err
        assert "Analysis 12/12 accepted" in err and "Provisional findings" in err
    assert server.watches == 0 and sorted(server.reads) == sorted(server.inventory)
    assert command.host_observer.get() is None
