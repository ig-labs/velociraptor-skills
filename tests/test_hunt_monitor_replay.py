"""Replay shared hunt notification loss/duplication against the streaming review path."""
from __future__ import annotations

from collections import Counter
from contextlib import nullcontext
import json
import re
from types import SimpleNamespace

import pytest

import test_flow_analysis as streaming
from vraptor.analyze import coordinator
from vraptor.hunt import command


ARTIFACTS = {"H.A": "Linux.Sysinternals.Autoruns", "H.B": "Linux.Sys.Users"}
CASE = "IR-test"


class ReplayServer:
    """Route the ordinary read-only Velociraptor API calls to two synthetic hunts."""

    org_id = "root"
    server_identity = "fixture-server"

    def __init__(self):
        self.hunts = {hunt: streaming.FakeFlowApi([], {}) for hunt in ARTIFACTS}
        for index in range(19):
            self.add_flow("H.A", index, rows=1101)
        self.add_flow("H.B", 0, rows=1)

    def add_flow(self, hunt, client, *, rows=0, error=""):
        api = self.hunts[hunt]
        client_id = f"C.{client}"
        flow_id = f"F.{hunt[2:]}.H"
        flow = streaming.flow_row(
            client_id, flow_id, state="ERROR" if error else "FINISHED",
            artifact=ARTIFACTS[hunt], active_time=api.cutoff,
        )
        flow["Flow"].update(total_collected_rows=rows, status=error)
        if error:
            flow["Flow"]["artifacts_with_results"] = []
        api.inventory.append(flow)
        api.rows[client_id, flow_id] = [{"Value": i} for i in range(rows)]

    def query(self, vql, env=None, **kwargs):
        env = env or {}
        hunt = env.get("HuntId")
        if "FROM watch_monitoring(" in vql:
            return self.watch(env["HuntFlows"], kwargs["timeout"])
        if "FROM hunts(hunt_id=HuntId)" in vql:
            artifact = ARTIFACTS[hunt]
            return [{
                "hunt_id": hunt, "state": "RUNNING", "artifacts": [artifact],
                "artifact_sources": [artifact], "start_request": {"artifacts": [artifact]},
            }]
        if "FROM hunt_flows(" in vql and "StartRow" not in env:
            return self.hunts[hunt].inventory
        return self.hunts[hunt or "H.A"].query(vql, env, **kwargs)

    def query_batches_with_metadata(self, vql, env=None, **kwargs):
        env = env or {}
        if "SourcesJson" in env:
            descriptor = json.loads(env["SourcesJson"])[0]
            hunt = next(h for h, artifact in ARTIFACTS.items() if artifact == descriptor["ArtifactName"])
        else:
            hunt = env["HuntId"]
        return self.hunts[hunt].query_batches_with_metadata(vql, env, **kwargs)


@pytest.fixture
def replay(tmp_path, monkeypatch, capsys):
    server = ReplayServer()
    fixture = streaming.FlowAnalysisTest()
    api_path = tmp_path / "fixture.yaml"
    api_path.touch()
    common = ["--id", CASE, "--case-root", str(tmp_path), "--api-client", str(api_path)]
    monkeypatch.setattr(command, "validate_live_engagement", lambda args: None)
    monkeypatch.setattr(command, "VeloApiClient", lambda *_args, **_kw: nullcontext(server))
    monkeypatch.setattr(command, "resolve_agent_execution", fixture.spec)
    monkeypatch.setattr(coordinator, "execute_streaming_chunks_async", fixture.accepted_streaming_chunks)
    monkeypatch.setattr(coordinator, "_synthesize_transient_results", fixture.accepted_synthesis)
    roots = {}
    for hunt, count in (("H.A", 20), ("H.B", 3)):
        root = tmp_path / CASE / "hunts" / hunt
        root.mkdir(parents=True)
        roots[hunt] = root
        (root / "baseline-targets.json").write_text(json.dumps({
            "hunt_id": hunt, "investigation_id": CASE, "target_count": count,
            "targets": [{"client_id": f"C.{i}"} for i in range(count)],
        }))
        code = command.main(["analyze", *common, "--hunt-id", hunt, "--no-progress", "--format", "json"],
                            existing_only=True)
        output = capsys.readouterr()
        assert code in (0, 2), output.err
        assert json.loads(output.out)["analyses"][0]["reviewed_row_count"] == (20919 if hunt == "H.A" else 1)
        server.hunts[hunt].result_queries.clear()
    return server, common, roots


def run_child_in_process(monkeypatch):
    from vraptor.hunt import monitor

    observed = []
    monkeypatch.setattr(command.analysis_cli_output, "emit_final_result",
                        lambda payload, **_kw: observed.append(payload))

    def dispatch(argv, timeout, cancelled):
        from vraptor import cli

        assert argv[0] == "analyze"
        assert not cancelled.is_set()
        assert timeout > 0
        code = cli.analyze(argv[1:])
        return {"status": {0: "reviewed", 2: "review_incomplete"}.get(code, "review_failed"),
                "exit_code": code}

    monkeypatch.setattr(monitor, "dispatch_update", dispatch)
    return observed


def test_one_watcher_submits_only_new_rows_from_both_hunts(replay, monkeypatch):
    from vraptor.hunt import monitor

    server, common, roots = replay
    observed = run_child_in_process(monkeypatch)
    # This harness supplies only the external event stream and a virtual clock.
    # The coordinator still reads the inventory and persists the actual checkpoints.
    elapsed = 0.0
    windows = []

    def watch(flow_regex, timeout):
        nonlocal elapsed
        assert re.match(flow_regex, "F.A.H") and re.match(flow_regex, "F.B.H")
        assert not re.match(flow_regex, "F.OTHER.H")
        windows.append(timeout)
        if len(windows) == 1:
            for api_hunt in server.hunts.values():
                api_hunt.cutoff = "2026-08-13T11:00:00Z"
            server.add_flow("H.A", 19, rows=1051)
            server.add_flow("H.A", 20, rows=1015)
            server.add_flow("H.A", 21, error="DNS timeout downloading fixture tool")
            server.add_flow("H.B", 1, rows=2)
        if len(windows) <= 2:
            elapsed += 1
            return [{"ClientId": "C.19", "FlowId": "F.A.H"}]
        elapsed += timeout
        return []

    def sleep(seconds):
        nonlocal elapsed
        elapsed += seconds

    monkeypatch.setattr(monitor, "time", SimpleNamespace(monotonic=lambda: elapsed, sleep=sleep))
    server.watch = watch
    argv = ["monitor", "--format", "json", *common, "--hunt-id", "H.A", "--hunt-id", "H.B"]
    command.main([*argv, "--timeout-seconds", "600"])
    assert windows and all(0 < window <= 300 for window in windows)
    assert elapsed == 600
    # A new process doing a one-shot resume must also preserve accepted positions.
    command.main([*argv, "--timeout-seconds", "0"])

    ledger = Counter()
    for hunt, api_hunt in server.hunts.items():
        for query in api_hunt.result_queries:
            assert query["type"] == "batched_source", "A monitor update reacquired a full result set"
            for source in json.loads(query["env"]["SourcesJson"]):
                ledger[hunt, source["ClientId"], source["FlowId"]] += 1
    assert ledger == {("H.A", "C.19", "F.A.H"): 1, ("H.A", "C.20", "F.A.H"): 1,
                      ("H.B", "C.1", "F.B.H"): 1}
    for hunt, expected in (("H.A", 22985), ("H.B", 3)):
        state = json.loads((roots[hunt] / "analysis/hunt-analysis-state.json").read_text())
        assert state["checkpoint"]["row_count"] == expected
        assert state["checkpoint"]["generation"] == 2
    assert sorted(item["analyses"][0]["reviewed_row_count"] for item in observed) == [2, 2066]

    report = (roots["H.A"] / "analysis-hunt.md").read_text()
    assert "20 baseline targets" in report
    assert "C.21" in report and "DNS timeout" in report


def test_monitor_hands_synthesis_failure_to_saved_candidate_recovery(replay, monkeypatch, capsys):
    server, common, roots = replay
    run_child_in_process(monkeypatch)
    monkeypatch.setattr(coordinator, "_synthesize_transient_results", lambda **kwargs: {"status": "failed"})
    report = roots["H.A"] / "analysis-hunt.md"
    checkpoint = roots["H.A"] / "analysis/hunt-analysis-state.json"
    accepted = json.loads(checkpoint.read_text())["checkpoint"]
    previous_report = report.read_bytes()

    server.hunts["H.A"].cutoff = "2026-08-13T11:00:00Z"
    server.add_flow("H.A", 19, rows=7)
    argv = ["monitor", "--format", "json", *common, "--hunt-id", "H.A", "--timeout-seconds", "0"]
    assert command.main(argv) == 2
    assert json.loads(checkpoint.read_text())["checkpoint"] == accepted
    assert report.read_bytes() == previous_report
    assert len(server.hunts["H.A"].result_queries) == 1
    first_view = json.loads(capsys.readouterr().out)["hunts"][0]["review"]
    assert first_view["status"] == "synthesis_recovery_required"
    assert "--recover-hunt" in first_view["command"]

    command.main(argv)
    snapshot = json.loads(capsys.readouterr().out)
    review = snapshot["hunts"][0]["review"]
    assert review["status"] == "synthesis_recovery_required"
    assert "--recover-hunt" in review["command"]
    assert len(server.hunts["H.A"].result_queries) == 1


def test_status_only_monitor_reports_handoff_in_default_text(replay, capsys):
    _, common, _ = replay
    assert command.main(["monitor", *common, "--hunt-id", "H.A", "--timeout-seconds", "0", "--status-only"]) == 0
    output = capsys.readouterr().out
    assert "H.A | up to date | 20919 rows accepted" in output
    assert "20 baseline targets" in output
    assert "--timeout-seconds 0" in output and "--status-only" in output


def test_monitor_holds_repeated_failed_updates(replay, monkeypatch, capsys):
    server, common, roots = replay
    observed = run_child_in_process(monkeypatch)
    checkpoint = roots["H.A"] / "analysis/hunt-analysis-state.json"
    state = json.loads(checkpoint.read_text())
    failed = {"method": "update", "status": "failed", "failure_stage": "chunk_analysis", "accepted_chunk_count": 9}
    state["runs"].extend([{**failed, "run_id": n} for n in ("test-first", "test-second")])
    state["active_analysis"] = state["runs"][-1]
    checkpoint.write_text(json.dumps(state))
    server.hunts["H.A"].cutoff = "2026-08-13T11:00:00Z"
    server.add_flow("H.A", 19, rows=7)
    command.main(["monitor", "--format", "json", *common, "--hunt-id", "H.A", "--timeout-seconds", "0"])
    assert json.loads(capsys.readouterr().out)["hunts"][0]["review"]["status"] == "automatic_replay_paused"
    assert not observed
