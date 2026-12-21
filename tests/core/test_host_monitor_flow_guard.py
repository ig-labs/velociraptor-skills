"""An exact host monitor must reject a replacement native flow mapping."""
import json
import shlex
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vraptor.collect import requests


@pytest.fixture
def collection(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    names = ["Test.Inventory", "Test.History"]
    specs = [requests.ArtifactSpec(name, name, {}) for name in names]
    request = requests.CollectionRequest("custom", [], names, specs)
    request_id = requests.request_id_for_request(request)

    def save(active="F.running", history="F.finished", client_id="C.1"):
        requests.write_state("IR1", "host", {
            "request_id": request_id, "hostname": "host", "client_id": client_id,
            "target_collection_type": "custom", "requested_artifacts": names,
            "expected_spec_arguments": requests.serialize_specs(specs),
            "artifact_flows": {names[0]: {"flow_id": active}, names[1]: {"flow_id": history}},
        })

    def status(query_file, env, **kwargs):
        assert env["client_id"] == "C.1" and query_file == "get_flow.vql"
        return [
            {"session_id": flow_id, "RequestedArtifacts": names,
             "state": "RUNNING" if flow_id == "F.running" else "FINISHED"}
            for flow_id in json.loads(env["flow_ids"])
        ]

    save()
    api = Mock(org_id="root")
    api.query.return_value = [{"client_id": "C.1", "Hostname": "host"}]
    api.query_file.side_effect = status
    return api, request_id, save


def test_check_command_pins_even_the_finished_sibling(collection):
    api, request_id, save = collection
    observation = requests.status_payload(api, "IR1", "host", request_id)
    args = SimpleNamespace(investigation_id="IR1", server_profile="fixture")
    command = requests.host_monitor_check_command(args, observation)
    pin = requests.parse_args(shlex.split(command)[2:]).expected_flow_set
    assert pin and pin == requests.saved_flow_set_digest(observation)
    # A forced collection reused the saved request ID and replaced an already
    # completed sibling. A guard that pins only pending IDs misses this change.
    save(history="F.replacement")
    api.reset_mock()
    with pytest.raises(RuntimeError, match="(?i)flow set"):
        requests.poll_collection(api, "IR1", "host", 30, 0, request_id,
                                 expected_flow_set=pin, emit_progress=False)
    api.query_file.assert_not_called()


def test_flow_set_pin_covers_artifact_assignment_and_survives_status_changes(collection):
    api, request_id, _ = collection
    snapshot = requests.status_payload(api, "IR1", "host", request_id)
    saved = requests.read_state(requests.get_request_state_path("IR1", "host", request_id))
    pin = requests.saved_flow_set_digest(saved)
    assert pin == requests.saved_flow_set_digest(snapshot)
    refreshed = [{**row, "total_rows": 42, "flow_state": "FINISHED", "is_finished": True}
                 for row in reversed(snapshot["artifact_flows"])]
    assert requests.saved_flow_set_digest({**snapshot, "artifact_flows": refreshed}) == pin
    # The same two native IDs are present but their artifact assignments changed.
    refreshed[0]["flow_id"], refreshed[1]["flow_id"] = refreshed[1]["flow_id"], refreshed[0]["flow_id"]
    assert requests.saved_flow_set_digest({**snapshot, "artifact_flows": refreshed}) != pin


def test_warm_poll_rejects_replacement_before_its_first_native_status_read(collection):
    api, request_id, save = collection
    observation = requests.status_payload(api, "IR1", "host", request_id)
    save(active="F.replacement")
    api.reset_mock()
    with pytest.raises(RuntimeError, match="(?i)flow set"):
        requests.poll_collection(api, "IR1", "host", 30, 600, request_id,
                                 initial_payload=observation, emit_progress=False)
    api.query_file.assert_not_called()


def test_active_poll_rechecks_native_flow_ownership_after_completion_event(collection, monkeypatch):
    api, request_id, save = collection

    def replace_on_wake(_api, flow_ids, _budget, *, client_id):
        assert client_id == "C.1" and flow_ids == ["F.running"]
        save(active="F.replacement")
        return {"ClientId": client_id, "FlowId": "F.running"}

    monkeypatch.setattr(requests, "wait_for_flow_completion_event", replace_on_wake)
    with pytest.raises(RuntimeError, match="(?i)flow set"):
        requests.poll_collection(api, "IR1", "host", 30, 600, request_id, emit_progress=False)
    reads = [json.loads(call.args[1]["flow_ids"]) for call in api.query_file.call_args_list]
    assert reads == [["F.finished", "F.running"]]


def test_hostname_monitor_pins_client_when_native_flow_ids_overlap(collection, monkeypatch):
    api, request_id, save = collection
    api.query.side_effect = lambda _vql, env, **_: [{"client_id": env["ClientId"], "Hostname": "host"}]
    observation = requests.status_payload(api, "IR1", "host", request_id)
    api.reset_mock()

    def replace_client(_api, _flow_ids, _budget, *, client_id):
        assert client_id == "C.1"
        save(client_id="C.2")
        return {"ClientId": client_id, "FlowId": "F.running"}

    monkeypatch.setattr(requests, "wait_for_flow_completion_event", replace_client)
    with pytest.raises(RuntimeError, match="(?i)client|C\\.2"):
        requests.poll_collection(api, "IR1", "host", 30, 600, request_id,
                                 initial_payload=observation, emit_progress=False)
    assert [call.args[1]["client_id"] for call in api.query_file.call_args_list] == ["C.1"]


def test_warm_zero_observation_must_match_supplied_flow_set(collection):
    api, request_id, save = collection
    original = requests.status_payload(api, "IR1", "host", request_id)
    pin = requests.saved_flow_set_digest(original)
    save(active="F.replacement")
    replacement = requests.status_payload(api, "IR1", "host", request_id)
    api.reset_mock()
    with pytest.raises(RuntimeError, match="(?i)flow set"):
        requests.poll_collection(api, "IR1", "host", 30, 0, request_id,
                                 initial_payload=replacement, expected_flow_set=pin, emit_progress=False)
    api.query_file.assert_not_called()
