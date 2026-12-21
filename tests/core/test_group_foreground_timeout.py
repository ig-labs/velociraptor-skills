"""Offline foreground cutoff, accepted evidence, and exact-request continuation."""

import asyncio
import json
from unittest.mock import Mock

from vraptor.analyze import command, partial

from test_core_collection_analysis_cli import (
    TEST_LIMITS, TEST_POLICY, args, collection_payload, execution_spec, plan,
)


def test_partial_checkpoint_restores_after_switch_and_rejects_modified_scope(tmp_path):
    paths = {"request_dir": tmp_path}
    original = command.host_analysis_state.new_state(
        hostname="host01", client_id="C.1", request_id="R.1", analysis_identity="policy",
    )
    scope = {"org": "org-X", "server": "server-1", "run_identity": "run-1"}
    working = partial.restore_work(partial.work_file(paths), original.copy(), binding=scope)
    working["artifacts"] = {"Artifact.A": {"analysis_status": "pending"}}
    partial.persist_work(partial.work_file(paths), working)
    assert partial.restore_work(partial.work_file(paths), original.copy(), binding=scope) == working
    assert not partial.restore_work(partial.work_file(paths), original.copy(), binding={**scope, "org": "org-Y"})["artifacts"]
    receipt = json.loads(partial.work_file(paths).read_text())
    receipt["state"]["artifacts"]["Artifact.B"] = {}
    partial.work_file(paths).write_text(json.dumps(receipt))
    assert not partial.restore_work(partial.work_file(paths), original.copy(), binding=scope)["artifacts"]


def test_one_accepted_one_inflight_one_running_survive_foreground_timeout(tmp_path, monkeypatch):
    payload = collection_payload(complete=False)
    artifacts = ["Artifact.Accepted", "Artifact.InFlight", "Artifact.Collecting"]
    payload.update(
        requested_artifacts=artifacts,
        artifact_flows=[
            {"artifact": name, "flow_id": f"F.{i}", "matching_flow_found": True,
             "flow_state": "FINISHED" if i != 2 else "RUNNING", "is_finished": i != 2,
             "total_rows": 1 if i == 1 else 0}
            for i, name in enumerate(artifacts)
        ],
    )
    ns = args(group_review="progress", synthesis="none")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    paths = command.analysis_paths(case_root=tmp_path, investigation_id="IR1", hostname="host01",
                                   request_id="request-1")
    monkeypatch.setattr(command, "PARTIAL_DRAIN_SECONDS", 0.02)
    monkeypatch.setattr(command, "start_collection", lambda *a, **kw: ("host01", payload, "test", None))
    monkeypatch.setattr(command, "resolve_agent_execution", lambda: execution_spec(True, "openai", "fixture", "high", 60, 0, 2))
    import threading
    in_flight = threading.Event()

    def build(_api, _args, snapshot, **_kwargs):
        name = snapshot["requested_artifacts"][0]
        return {**plan(), "total_rows": int(name == artifacts[1]),
                "artifacts": [{"artifact": name}], "artifact_tasks": [{"task_id": "task-" + name,
                                                                         "artifact": name}]}, {}

    async def slow_artifact(**_kwargs):
        in_flight.set()
        await asyncio.Event().wait()

    def poll(*_args, **_kwargs):
        assert in_flight.wait(2)
        return {**payload, "poll_timed_out": True}

    monkeypatch.setattr(command, "build_workload", build)
    monkeypatch.setattr(command.collection_analysis_runtime, "execute_host_synthesis_from_artifact_results_async",
                        Mock(side_effect=AssertionError("premature final synthesis")))
    monkeypatch.setattr(command.collection_analysis_runtime, "execute_analysis_workload_async", slow_artifact)
    monkeypatch.setattr(command.collection, "poll_collection", poll)
    result = asyncio.run(command.run_analysis_async(object(), ns, policy=TEST_POLICY, limits=TEST_LIMITS))
    assert result["status"] == "partial"
    assert result["pending_flow_ids"] == ["F.2"]
    assert set(result["unfinished_artifacts"]) == set(artifacts[1:])
    assert list(result["artifact_report_files"]) == artifacts[:1]
    assert "--request-id request-1" in result["resume_command"]
    assert not paths["request_checkpoint"].exists()
    saved = json.loads(partial.work_file(paths).read_text())["state"]
    assert saved["artifacts"][artifacts[0]]["report_sha256"]
    assert saved["artifacts"][artifacts[1]]["analysis_status"] == "pending"
    assert paths["host_report"].is_file()
    report = paths["host_report"].read_text()
    assert "The foreground wait expired." in report
    assert "Completed artifact results: 1/3" in report


def test_partial_preparation_keeps_no_ai_and_missing_flow_coverage(tmp_path, monkeypatch):
    ns = args(group_review="progress", plan_only=False, skip_ai=True, synthesis="none")
    payload = collection_payload(complete=False)
    payload["artifact_flows"] = [{"artifact": "Artifact.Test", "flow_id": "F.1", "is_finished": False}]
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(command, "resolve_collection",
                        lambda *a, **kw: ("host01", dict(payload, poll_timed_out=True), "resume"))
    for name in ("build_workload", "resolve_agent_execution"):
        monkeypatch.setattr(command, name, Mock(side_effect=AssertionError(name)))
    result = asyncio.run(command.run_analysis_async(object(), ns, policy=TEST_POLICY, limits=TEST_LIMITS))
    assert result["status"] == "partial"
    assert result["preparation_status"] == "waiting_for_collections"
    assert result["pending_flow_ids"] == ["F.1"]
    assert "--skip-ai" in result["resume_command"]
    assert "--group-review progress" in result["resume_command"]


def test_cutoff_closes_owned_api_and_releases_blocked_result_read(tmp_path, monkeypatch):
    import threading

    started, read_closed, returned = threading.Event(), threading.Event(), threading.Event()
    api = command.VeloApiClient(tmp_path / "unopened.yaml", org_id="root")
    api._channel = Mock()
    api._channel.close.side_effect = read_closed.set
    payload = collection_payload(complete=False)
    payload["artifact_flows"] = [
        {"artifact": "Artifact.Test", "flow_id": "F.ready", "is_finished": True, "matching_flow_found": True,
         "flow_state": "FINISHED", "total_rows": 1},
        {"artifact": "Artifact.Pending", "flow_id": "F.pending", "is_finished": False},
    ]

    def blocked_read(*_args, **_kwargs):
        started.set()
        if not read_closed.wait(2):
            raise AssertionError("Native query outlived its owning invocation")
        returned.set()
        raise RuntimeError("Disconnected")

    def poll(*_args, **_kwargs):
        assert started.wait(2)
        return {**payload, "poll_timed_out": True}

    monkeypatch.setattr(command, "PARTIAL_DRAIN_SECONDS", 0.001)
    monkeypatch.setattr(command, "build_workload", blocked_read)
    monkeypatch.setattr(command.collection, "poll_collection", poll)
    paths = command.analysis_paths(case_root=tmp_path, investigation_id="IR1", hostname="host01",
                                   request_id="request-1")
    _, result, state = asyncio.run(command.execute_incremental_analysis_async(
        api=api, args=args(group_review="progress", synthesis="none", _owns_api=True),
        hostname="host01", initial_payload=payload, selected_client=None, question="What ran?",
        spec=execution_spec(True, "openai", "fixture", "high", 60, 0, 1),
        limits=TEST_LIMITS, policy=TEST_POLICY, paths=paths, update_progress=lambda event: None,
    ))
    assert returned.is_set()
    assert result["status"] == "partial"
    assert state["artifacts"]["Artifact.Test"]["analysis_status"] == "pending"
