"""An interrupted ensure must reconcile server state before submitting anything else."""

from dataclasses import replace
from unittest import mock

import pytest

from vraptor.collect import requests as collection


@pytest.fixture
def interrupted_ensure(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    client = collection.ClientRecord("C.1234", "host01", "")
    request = collection.build_request(None, ["Artifact.Test"], [])
    spec = request.expected_specs[0]
    old = collection.FlowRecord("F.old", "FINISHED", 1, "", "", None, [], [spec])
    accepted = collection.FlowRecord("F.accepted", "RUNNING", 0, "", "", None, [], [spec])
    inventory = [old]
    api = mock.Mock(server_identity="server-A", org_id="root")
    monkeypatch.setattr(collection, "get_all_flows", lambda *_: list(inventory))
    monkeypatch.setattr(collection, "preflight_artifact_availability", lambda *_: {})

    def submit_then_interrupt(*args, **kwargs):
        assert args[0] == "queue_collect_client.vql"
        inventory.append(accepted)
        raise KeyboardInterrupt()

    api.query_file.side_effect = submit_then_interrupt

    def ensure(force=False):
        return collection.ensure_collection(api, "case", "host01", request, 30, force, client=client)

    def queue():
        return collection.queue_collection(api, "case", "host01", request, 30, client=client)

    with pytest.raises(KeyboardInterrupt):
        ensure(force=True)
    preview = collection.check_collection(api, "case", "host01", request, client=client)
    assert preview["recovery_plan"]["unresolved"] == ["Artifact.Test"]
    assert preview["artifact_flows"][0]["reuse_decision"] == "reconcile_pending_submission"
    return ensure, queue, api, inventory


def test_recover_one_new_exact_flow_after_crash(interrupted_ensure):
    ensure, _, api, inventory = interrupted_ensure
    recovered = ensure()["artifact_flows"][0]
    assert recovered["flow_id"] == inventory[1].session_id
    assert recovered["reuse_decision"] == "reconciled_pending_submission"
    assert "ownership unconfirmed" in recovered["reuse_reason"]
    assert api.query_file.call_count == 1


@pytest.mark.parametrize("candidate_count", [0, 2])
def test_uncertain_submission_is_preserved_when_attribution_ambiguous(interrupted_ensure, candidate_count):
    ensure, queue, api, inventory = interrupted_ensure
    accepted = inventory.pop()
    for index in range(candidate_count):
        inventory.append(replace(accepted, session_id=f"F.new{index}"))
    with pytest.raises(RuntimeError, match=f"{candidate_count} new exact matches"):
        ensure()
    with pytest.raises(RuntimeError, match="Resume ensure without --force-run"):
        ensure(force=True)
    with pytest.raises(RuntimeError, match="Resume ensure without --force-run"):
        queue()
    assert api.query_file.call_count == 1
    inventory[1:] = [accepted]
    assert ensure()["artifact_flows"][0]["flow_id"] == accepted.session_id
    assert api.query_file.call_count == 1


def test_saved_ack_recovers_explicit_queue_when_inventory_is_ambiguous(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    client = collection.ClientRecord("C.1234", "host01", "")
    request = collection.build_request(None, ["Artifact.Test"], [])
    spec = request.expected_specs[0]
    flow = collection.FlowRecord("F.ack", "RUNNING", 2, "", "", None, [], [spec])
    inventory = []
    monkeypatch.setattr(collection, "get_all_flows", lambda *_: list(inventory))
    monkeypatch.setattr(collection, "preflight_artifact_availability", lambda *_: {})
    get_flow = mock.Mock(side_effect=[KeyboardInterrupt(), flow])
    monkeypatch.setattr(collection, "get_flow", get_flow)
    api = mock.Mock(server_identity="server-A", org_id="root")
    api.query_file.return_value = [{"flow_id": flow.session_id}]
    with pytest.raises(KeyboardInterrupt):
        collection.queue_collection(api, "case", "host01", request, 30, client=client)
    inventory.extend([flow, replace(flow, session_id="F.concurrent")])
    recovered = collection.ensure_collection(api, "case", "host01", request, 30, False, client=client)
    assert recovered["artifact_flows"][0]["flow_id"] == "F.ack"
    assert "server-acknowledged" in recovered["artifact_flows"][0]["reuse_reason"]
    assert api.query_file.call_count == 1

@pytest.mark.parametrize("field", ["server_identity", "org_id"])
def test_pending_intent_rejects_different_authority(interrupted_ensure, field):
    ensure, _, api, _ = interrupted_ensure
    setattr(api, field, "different")
    with pytest.raises(RuntimeError, match="authority or target"):
        ensure()
    assert api.query_file.call_count == 1


@pytest.mark.parametrize("mismatch", ["spec", "urgency"])
def test_acknowledged_flow_readback_must_match(tmp_path, monkeypatch, mismatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    client = collection.ClientRecord("C.1234", "host01", "")
    request = collection.build_request(None, ["Artifact.Test"], [])
    expected = request.expected_specs[0]
    other = replace(expected, env={"Changed": "1"}) if mismatch == "spec" else expected
    flow = collection.FlowRecord("F.ack", "RUNNING", 0, "", "", None, [], [other], urgent=mismatch == "urgency")
    monkeypatch.setattr(collection, "get_all_flows", lambda *_: [])
    monkeypatch.setattr(collection, "preflight_artifact_availability", lambda *_: {})
    monkeypatch.setattr(collection, "get_flow", mock.Mock(side_effect=[KeyboardInterrupt(), flow]))
    api = mock.Mock(server_identity="server-A", org_id="root")
    api.query_file.return_value = [{"flow_id": flow.session_id}]
    with pytest.raises(KeyboardInterrupt):
        collection.queue_collection(api, "case", "host01", request, 30, client=client)
    with pytest.raises(RuntimeError, match="readback differs"):
        collection.ensure_collection(api, "case", "host01", request, 30, False, client=client)
    assert api.query_file.call_count == 1
