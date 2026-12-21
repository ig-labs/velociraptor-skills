"""Offline host polling against native flow states and a monotonic clock."""
import json
import shlex
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from vraptor.collect import requests


class MonitorReplay:
    def __init__(self, monkeypatch, completions, events=()):
        self.now = 0.0
        self.completions = completions
        self.events = list(events)
        self.watches = []
        self.reads = []
        self.sleeps = []
        clock = SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep)
        monkeypatch.setattr(requests, "time", clock)
        monkeypatch.setattr(requests, "status_payload", self.status)
        monkeypatch.setattr(requests, "wait_for_flow_completion_event", self.watch)

    def sleep(self, duration):
        assert duration > 0
        self.sleeps.append((self.now, duration))
        self.now += duration

    def watch(self, api, flow_ids, timeout_seconds, *, client_id):
        assert client_id == "C.1"
        self.watches.append((self.now, timeout_seconds, tuple(flow_ids)))
        until = self.now + timeout_seconds
        if self.events and self.events[0][0] <= until:
            self.now, flow_id = self.events.pop(0)
            return {"ClientId": client_id, "FlowId": flow_id}
        self.now = until
        return None

    def status(self, *args, **kwargs):
        self.reads.append(self.now)
        rows = []
        for flow_id, finished_at in self.completions.items():
            finished = self.now >= finished_at
            rows.append({
                "artifact": "Test." + flow_id, "flow_id": flow_id,
                "matching_flow_found": True, "matching_flow_matches_expected_arguments": True,
                "is_finished": finished, "flow_state": "FINISHED" if finished else "RUNNING",
                "total_rows": int(self.now), "matched_flow_request_timeout_seconds": 1800,
            })
        return {
            "client_id": "C.1", "request_id": "test", "artifact_flows": rows,
            "all_artifacts_expected_complete": all(row["is_finished"] for row in rows),
        }

    def run(self, interval=30, timeout=600):
        return requests.poll_collection(Mock(), "IR1", "host", interval, timeout, "test", emit_progress=False)


def test_quiet_monitor_rolls_over_despite_growing_rows_and_hands_back(monkeypatch):
    replay = MonitorReplay(monkeypatch, {"F.slow": 1800})
    result = replay.run()
    assert [start for start, _, _ in replay.watches] == list(range(0, 300, 30))
    assert replay.sleeps == [(start, 30) for start in range(300, 600, 30)]
    assert replay.reads == list(range(0, 600, 30))
    assert replay.now == 600
    assert result["poll_monitor_mode"] == "polling"
    assert result["poll_timed_out"] and result["pending_flow_ids"] == ["F.slow"]
    assert "poll_status_error" not in result
    assert result["pending_flows"][0]["configured_timeout_seconds"] == 1800


def test_only_confirmed_new_completions_reset_window_and_never_extend_foreground(monkeypatch):
    replay = MonitorReplay(monkeypatch, {"F.a": 240, "F.b": 240, "F.slow": 900},
                           events=[(100, "F.a"), (240, "F.a")])
    result = replay.run()
    # The early notification produced no terminal flow. The later one exposed two.
    assert (240, 30, ("F.slow",)) in replay.watches
    assert max(start + wait for start, wait, _ in replay.watches) == 540
    assert replay.now == 600 and result["pending_flow_ids"] == ["F.slow"]
    assert result["poll_finished_artifact_count"] == 2


def test_rollover_clamps_long_interval_and_remains_in_status_mode(monkeypatch):
    replay = MonitorReplay(monkeypatch, {"F.one": 370, "F.two": 500})
    result = replay.run(interval=125)
    assert [(start, wait) for start, wait, _ in replay.watches] == [(0, 125), (125, 125), (250, 50)]
    assert replay.reads == [0, 125, 250, 300, 425, 550]
    assert result["all_artifacts_expected_complete"] and result["poll_monitor_mode"] == "polling"


def test_first_refresh_confirms_completion_after_spending_some_foreground_budget(monkeypatch):
    replay = MonitorReplay(monkeypatch, {"F.fast": 150, "F.slow": 1800})
    initial = replay.status()
    replay.now = 160
    result = requests.poll_collection(
        Mock(), "IR1", "host", 30, 600, "test", deadline=600,
        initial_payload=initial, emit_progress=False,
    )
    assert replay.watches[0] == (160, 30, ("F.slow",))
    assert max(start + wait for start, wait, _ in replay.watches) == 460
    assert replay.now == 600 and "poll_status_error" not in result


@pytest.mark.parametrize("command", ["queue", "ensure", "poll"])
def test_default_interval_and_deadline_across_host_collection_commands(command):
    args = requests.parse_args([command, "--id", "case", "--client-id", "C.1234"])
    if command == "poll":
        assert (args.interval_seconds, args.timeout_seconds) == (30, 600)
    else:
        assert (args.poll_interval_seconds, args.poll_timeout_seconds, args.no_poll) == (30, 600, False)


def test_one_shot_check_uses_exact_request_and_original_connection(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path / "my cases")
    args = SimpleNamespace(investigation_id="an id", api_client="/path with space/api.yml",
                           server_profile="production", org_id=None)
    cmd = requests.host_monitor_check_command(args, {
        "client_id": "C.1234", "request_id": "exact request", "artifact_preflight": {"org_id": "orgs/test"},
    })
    argv = shlex.split(cmd)
    assert argv[:3] == ["vraptor", "collect", "poll"]
    parsed = requests.parse_args(argv[2:])
    assert parsed.client_id == "C.1234" and parsed.request_id == "exact request"
    assert parsed.case_root == str(tmp_path / "my cases") and parsed.investigation_id == "an id"
    assert parsed.api_client == args.api_client and parsed.server_profile == args.server_profile
    assert parsed.org_id == "orgs/test" and parsed.timeout_seconds == 0


def test_coverage_replaces_saved_handoff_after_exact_request_finishes(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    replay = MonitorReplay(monkeypatch, {"F.slow": 1800})
    payload = {**replay.run(), "investigation_id": "IR1", "hostname": "host",
               "check_command": "vraptor collect poll --id IR1 --client-id C.1 --request-id test --timeout-seconds 0"}
    path = Path(requests.write_coverage_manifest(payload)["request_coverage_manifest_file"])
    saved = json.loads(path.read_text())["monitor_handoff"]
    assert saved["check_command"] == payload["check_command"]
    assert saved["pending_flow_ids"] == ["F.slow"]
    assert saved["next_check_at"] == saved["pending_flows"][0]["next_check_at"]
    replay.now = 1800
    refreshed = {**replay.run(timeout=0), "investigation_id": "IR1", "hostname": "host"}
    requests.write_coverage_manifest(refreshed)
    assert "monitor_handoff" not in json.loads(path.read_text())
    assert json.loads(path.read_text())["host_coverage_complete"]


def test_followup_rejects_changed_server_before_exact_flow_lookup(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    path = requests.get_request_state_path("IR1", "host", "test")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"artifact_preflight": {"server_identity": "original", "org_id": "root"}}))
    api = Mock(server_identity="different", org_id="root")
    with pytest.raises(RuntimeError, match="different Velociraptor server"):
        requests.status_payload(api, "IR1", "host", request_id="test")
    api.query.assert_not_called()
    api.query_file.assert_not_called()


def test_collection_cli_revisits_pending_exact_flow_without_starting_a_watcher(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    context = SimpleNamespace(engagement_id="IR1", case_root=tmp_path, api_client=tmp_path / "fixture",
                              server_profile="fixture")
    monkeypatch.setattr(requests.engagement_context, "resolve", lambda **_: context)
    api = MagicMock(org_id="root", server_identity="fixture")
    api.__enter__.return_value = api
    api.query.return_value = [{"client_id": "C.1", "Hostname": "host"}]
    monkeypatch.setattr(requests, "VeloApiClient", lambda *args, **kwargs: api)
    native_flow = {"session_id": "F.1", "state": "RUNNING", "total_collected_rows": 7,
                   "RequestedArtifacts": ["Test.A"], "RequestTimeoutSeconds": 1800}

    def query(filename, env, **kwargs):
        assert filename == "get_flow.vql"
        assert env["client_id"] == "C.1" and json.loads(env["flow_ids"]) == ["F.1"]
        return [native_flow]

    api.query_file.side_effect = query
    spec = requests.ArtifactSpec("Test.A", "Test.A", {})
    selection = requests.CollectionRequest("custom", [], ["Test.A"], [spec])
    request_id = requests.request_id_for_request(selection)
    requests.write_state("IR1", "host", {
        "request_id": request_id, "client_id": "C.1", "requested_artifacts": ["Test.A"],
        "hostname": "host", "target_collection_type": "custom", "expected_spec_arguments": requests.serialize_specs([spec]),
        "artifact_flows": {"Test.A": {"flow_id": "F.1"}},
        "artifact_preflight": {"org_id": "root", "server_identity": "fixture"},
    })
    entry = ["poll", "--id", "IR1", "--client-id", "C.1", "--request-id", request_id, "--timeout-seconds", "0"]
    assert requests.main(entry) == 0
    partial = json.loads(capsys.readouterr().out)
    assert partial["pending_flows"][0]["configured_timeout_seconds"] == 1800
    assert partial["pending_flows"][0]["total_rows"] == 7
    assert partial["poll_monitor_mode"] == "status"
    coverage = Path(partial["request_coverage_manifest_file"])
    assert json.loads(coverage.read_text())["monitor_handoff"]["check_command"] == partial["check_command"]

    native_flow.update(state="ERROR", total_collected_rows=11)
    assert requests.main(shlex.split(partial["check_command"])[2:]) == 0
    final = json.loads(capsys.readouterr().out)
    assert final["request_id"] == request_id and "check_command" not in final
    assert final["poll_progress"][0]["state"] == "partial-from-error"
    assert "monitor_handoff" not in json.loads(coverage.read_text())
    assert api.query_file.call_count == 2
