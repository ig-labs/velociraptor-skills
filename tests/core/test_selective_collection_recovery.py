from unittest.mock import Mock

import pytest

from vraptor.analyze import command as analyze
from vraptor.collect import requests as collection


def server_flow(spec, state, flow_id):
    return collection.FlowRecord(
        session_id=flow_id, state=state, total_rows=0, created="1", last_active="",
        request_timeout_seconds=None, artifacts_with_results=[], requested_specs=[spec],
    )


def test_selective_retry_keeps_reusable_flows(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    api = Mock()
    client = collection.ClientRecord("C.1234", "host01", "")
    artifacts = [f"Example.Artifact{i}" for i in range(41)]
    request = collection.build_request(None, artifacts, [])
    specs = request.expected_specs
    failed_names = {spec.label for spec in specs[:5]}
    old_flows = [
        server_flow(spec, "ERROR" if spec.label in failed_names else "FINISHED", f"F.{i}")
        for i, spec in enumerate(specs)
    ]
    # One retained live scan remains open through the first local timeout.
    old_flows[-1].state = "RUNNING"
    server = list(old_flows)
    monkeypatch.setattr(collection, "get_all_flows", lambda *_: list(server))
    monkeypatch.setattr(collection, "preflight_artifact_availability", lambda *_: {"status": "ready"})

    def queue(_api, _client, _case, _host, spec, _timeout, **kwargs):
        flow = server_flow(spec, "FINISHED", f"F.new.{spec.label}")
        server.append(flow)
        return collection.artifact_status_from_flow(spec, flow)

    submit = Mock(side_effect=queue)
    monkeypatch.setattr(collection, "queue_single_artifact", submit)
    preview = collection.check_collection(api, "case", "host01", request, client=client)
    assert set(preview["recovery_plan"]["failed"]) == failed_names
    assert len(preview["recovery_plan"]["reusable"]) == 36
    assert preview["recovery_plan"]["missing"] == []
    submit.assert_not_called()

    cli = ["--id", "case", "--host", "host01", "--retry-failed-flows"]
    args = collection.parse_args(["ensure", *cli, "--artifact", artifacts[0]])
    assert analyze.build_parser().parse_args([*cli, "--question", "Review"]).retry_failed_flows
    result = collection.ensure_collection(
        api, "case", "host01", request, 60, False, client=client,
        retry_failed_flows=args.retry_failed_flows,
    )
    assert submit.call_count == 5
    replaced = [row for row in result["artifact_flows"] if row["reuse_decision"] == "replaced_failed_exact_flow"]
    assert {row["artifact"] for row in replaced} == failed_names
    assert {row["flow_id"] for row in result["artifact_flows"] if row["reuse_decision"] == "reused_exact_flow"} == {
        flow.session_id for flow in old_flows[5:]
    }
    assert {row["exact_match_candidates"][0]["flow_id"] for row in replaced} == {
        flow.session_id for flow in old_flows[:5]
    }

    monkeypatch.setattr(collection, "get_client_by_id", lambda *_args, **_kwargs: client)
    path = collection.get_request_state_path("case", "host01", result["request_id"])
    original_queued_at = collection.read_state(path)["queued_at"]
    monkeypatch.setattr(collection, "now_utc", lambda: "2026-12-12T12:00:00Z")
    def get_owned(_api, _client, ids, **kwargs):
        assert set(ids).issubset({record.session_id for record in server})
        return {record.session_id: record for record in server if record.session_id in ids}
    monkeypatch.setattr(collection, "get_flows_by_id", get_owned)
    poll = collection.poll_collection(
        api, "case", "host01", 1, 0, request_id=result["request_id"], client=client, emit_progress=False,
    )
    assert collection.read_state(path)["queued_at"] == original_queued_at
    for row in poll["artifact_flows"]:
        if row["artifact"] in failed_names:
            original = next(item for item in replaced if item["artifact"] == row["artifact"])
            assert row["exact_match_candidates"] == original["exact_match_candidates"]
            assert row["reuse_classification"] == original["reuse_classification"]
    assert poll["poll_timed_out"]
    assert collection.pending_poll_flow_ids(poll) == [old_flows[-1].session_id]
    def unavailable_inventory(*_):
        raise RuntimeError("inventory unavailable")
    with monkeypatch.context() as fail:
        fail.setattr(collection, "get_all_flows", unavailable_inventory)
        with pytest.raises(RuntimeError, match="inventory unavailable"):
            collection.ensure_collection(api, "case", "host01", request, 60, False, client=client)

    args = analyze.build_parser().parse_args(
        ["--id", "case", "--host", "host01", "--request-id", result["request_id"], "--question", "Review"]
    )
    monkeypatch.setattr(collection, "resolve_cli_collection_target", lambda *_: ("host01", client))
    _, resumed, action, _ = analyze.start_collection(api, args, policy=Mock(profiles={}))
    assert action == "resumed_saved_request"
    assert {row["flow_id"] for row in resumed["artifact_flows"]} == {
        row["flow_id"] for row in result["artifact_flows"]
    }
    assert submit.call_count == 5


def test_selective_retry_excludes_unknown_exact_flow_and_lists_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    request = collection.build_request(None, ["Example.Observed", "Example.Missing"], [])
    observed = next(spec for spec in request.expected_specs if spec.artifact == "Example.Observed")
    flows = [server_flow(observed, state, f"F.{index}") for index, state in enumerate(["ERROR", "UNKNOWN"])]
    monkeypatch.setattr(collection, "get_all_flows", lambda *_: flows)
    monkeypatch.setattr(collection, "preflight_artifact_availability", lambda *_: {"status": "ready"})
    submit = Mock()
    monkeypatch.setattr(collection, "queue_single_artifact", submit)
    client = collection.ClientRecord("C.1234", "host01", "")
    preview = collection.check_collection(Mock(), "case", "host01", request, client=client)
    assert preview["recovery_plan"] == {
        "reusable": [], "failed": [], "unresolved": ["Example.Observed"], "missing": ["Example.Missing"],
    }
    with pytest.raises(RuntimeError, match="F.1 is UNKNOWN"):
        collection.ensure_collection(Mock(), "case", "host01", request, 60, False, client=client, retry_failed_flows=True)
    submit.assert_not_called()


@pytest.mark.parametrize("entry", ["status", "ensure"])
def test_saved_authority_checked_before_refresh_or_requeue(tmp_path, monkeypatch, entry):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    api = Mock(org_id="root", server_identity="server-1")
    client = collection.ClientRecord("C.1234", "host01", "")
    request = collection.build_request(None, ["Example.Observed"], [])
    bound = {"status": "ready", "org_id": "root", "server_identity": "server-1"}
    preflight = Mock(return_value=bound)
    flow = server_flow(request.expected_specs[0], "FINISHED", "F.1")
    inventory = Mock(return_value=[flow])
    monkeypatch.setattr(collection, "get_all_flows", inventory)
    monkeypatch.setattr(collection, "get_client_by_id", lambda *args, **kwargs: client)
    monkeypatch.setattr(collection, "preflight_artifact_availability", preflight)
    state = collection.ensure_collection(api, "case", "host01", request, 60, False, client=client)
    path = collection.get_state_path("case", "host01", state["request_id"])
    original = path.read_bytes()
    api.server_identity = "server-2"
    preflight.reset_mock()
    inventory.reset_mock()
    with pytest.raises(RuntimeError, match="different Velociraptor server"):
        if entry == "status":
            collection.status_payload(api, "case", "host01", state["request_id"], client=client)
        else:
            collection.ensure_collection(api, "case", "host01", request, 60, False,
                                         client=client, retry_failed_flows=True)
    assert path.read_bytes() == original
    preflight.assert_not_called()
    inventory.assert_not_called()


def test_local_timeout_with_open_flow_resumes_exact_request_without_replacement(tmp_path, monkeypatch):
    """A3: a local poll timeout leaves one flow open; exact-request resume adopts it unchanged."""
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    api = Mock()
    client = collection.ClientRecord("C.1234", "host01", "")
    artifacts = [f"Example.Artifact{i}" for i in range(41)]
    request = collection.build_request(None, artifacts, [])
    server = [
        server_flow(spec, "RUNNING" if i == 40 else "FINISHED", f"F.{i}")
        for i, spec in enumerate(request.expected_specs)
    ]
    open_flow = server[-1]
    monkeypatch.setattr(collection, "get_all_flows", lambda *_: list(server))
    monkeypatch.setattr(collection, "preflight_artifact_availability", lambda *_: {"status": "ready"})
    monkeypatch.setattr(collection, "get_client_by_id", lambda *_args, **_kwargs: client)
    monkeypatch.setattr(collection, "resolve_cli_collection_target", lambda *_: ("host01", client))
    monkeypatch.setattr(
        collection, "get_flows_by_id",
        lambda _api, _client, ids, **_kw: {f.session_id: f for f in server if f.session_id in ids},
    )
    submit = Mock(side_effect=AssertionError("resume must not submit a replacement"))
    monkeypatch.setattr(collection, "queue_single_artifact", submit)

    state = collection.ensure_collection(api, "case", "host01", request, 60, False, client=client)
    request_id = state["request_id"]
    saved_ids = {row["flow_id"] for row in state["artifact_flows"]}
    assert saved_ids == {flow.session_id for flow in server}

    timed_out = collection.poll_collection(
        api, "case", "host01", 1, 0, request_id=request_id, client=client, emit_progress=False,
    )
    assert timed_out["poll_timed_out"]
    assert collection.pending_poll_flow_ids(timed_out) == [open_flow.session_id]

    # The server finishes the open flow after the local process gave up.
    open_flow.state = "FINISHED"
    open_flow.total_rows = 35
    args = analyze.build_parser().parse_args(
        ["--id", "case", "--host", "host01", "--request-id", request_id, "--question", "Review"]
    )
    _, resumed, action, _ = analyze.start_collection(api, args, policy=Mock(profiles={}))
    assert action == "resumed_saved_request"
    assert resumed["request_id"] == request_id
    assert {row["flow_id"] for row in resumed["artifact_flows"]} == saved_ids
    assert not [row for row in resumed["artifact_flows"] if "replaced" in str(row.get("reuse_decision"))]

    finished = collection.poll_collection(
        api, "case", "host01", 1, 0, request_id=request_id, client=client, emit_progress=False,
    )
    assert not finished["poll_timed_out"]
    assert collection.pending_poll_flow_ids(finished) == []
    row = next(r for r in finished["artifact_flows"] if r["flow_id"] == open_flow.session_id)
    assert row["flow_state"] == "FINISHED"
    submit.assert_not_called()
