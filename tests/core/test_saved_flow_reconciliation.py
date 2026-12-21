"""Offline transport and saved-state regressions for scoped flow reconciliation."""
import json
from unittest.mock import Mock

import pytest

from vraptor.collect import requests


def test_poll_scopes_status_and_watcher_to_owned_flows(tmp_path, monkeypatch):
    names = ["Windows.Test.Services", "Windows.Test.Tasks", "Windows.Test.Slow"]
    grouped, slow = "F.group", "F.slow"
    specs = [requests.ArtifactSpec(name, name, {}) for name in names]
    request = requests.CollectionRequest("test", [], names, specs)
    request_id = requests.request_id_for_request(request)
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    client = requests.ClientRecord("C.1", "host01", "")
    requests.write_state("IR1", "host01", {
        "hostname": "host01", "client_id": client.client_id, "request_id": request_id,
        "target_collection_type": "test", "requested_artifacts": names,
        "expected_spec_arguments": requests.serialize_specs(specs),
        "artifact_flows": {name: {"flow_id": flow_id} for name, flow_id
                           in zip(names, [grouped, grouped, slow])},
        "artifact_preflight": {"org_id": "orgs/demo"},
    })
    fast_components = [f"{names[0]}/Config", f"{names[0]}/Users", names[1]]
    reads = []

    def query_file(filename, env, **kwargs):
        assert env["client_id"] == client.client_id
        if filename == "watch_flow_completions.vql":
            assert env["flow_id_regex"] == r"^(?:F\.slow)$"
            return [{"ClientId": client.client_id, "FlowId": slow}]
        assert filename == "get_flow.vql"
        ids = json.loads(env["flow_ids"])
        reads.append(ids)
        return [
            {"session_id": flow_id, "state": "RUNNING" if flow_id == slow and len(reads) == 1 else "FINISHED",
             "RequestedArtifacts": names[:2] if flow_id == grouped else names[2:],
             "artifacts_with_results": fast_components if flow_id == grouped else []}
            for flow_id in ids
        ]

    api = Mock(org_id="demo", query_file=query_file)
    api.query.return_value = [{"client_id": client.client_id, "Hostname": client.hostname}]
    updates = []
    result = requests.poll_collection(api, "IR1", "host01", 30, 300, request_id,
                                      progress_callback=updates.append, emit_progress=False)
    assert reads == [[grouped, slow], [slow]]
    assert all(0 < call.kwargs["timeout"] <= 300 for call in api.query.call_args_list)
    assert result["all_artifacts_expected_complete"]
    assert result["poll_watcher_event_count"] == 1
    assert updates[0]["artifacts_finished"] == names[:2]
    assert [item["available_result_components"] for item in result["artifact_flows"]] == [
        fast_components[:2], fast_components[2:], [],
    ]
    # Resuming is a fresh observation from the native server.
    requests.status_payload(api, "IR1", "host01", request_id)
    assert reads[-1] == [grouped, slow]
    api.org_id = "another"
    with pytest.raises(RuntimeError, match="organization"):
        requests.status_payload(api, "IR1", "host01", request_id)
    assert len(reads) == 3


def test_batch_lookup_bounds_rpc_size_and_rejects_wrong_or_missing_ids(monkeypatch):
    api = Mock()
    monkeypatch.setattr(requests, "FLOW_STATUS_BATCH_SIZE", 2)
    ids = ["F.a", "F.b", "F.c"]
    api.query_file.side_effect = [
        [{"session_id": value} for value in reversed(ids[:2])], [{"session_id": ids[2]}],
    ]
    result = requests.get_flows_by_id(api, "C.1", [*ids, "F.a"], timeout_seconds=7)
    assert set(result) == set(ids)
    assert [json.loads(call.args[1]["flow_ids"]) for call in api.query_file.call_args_list] == [
        ids[:2], ids[2:],
    ]
    assert all(call.kwargs["timeout"] == 7 for call in api.query_file.call_args_list)
    api.query_file.side_effect = [[{"session_id": "F.a"}], [{"session_id": "F.other"}],
                                  [{"session_id": "F.a"}, {"session_id": "F.a"}]]
    with pytest.raises(RuntimeError, match="Flow F.b not found for client C.1"):
        requests.get_flows_by_id(api, "C.1", ids[:2])
    for _ in range(2):
        with pytest.raises(RuntimeError, match="Unexpected flow"):
            requests.get_flows_by_id(api, "C.1", ids[:2])


def test_completion_event_rejects_same_flow_id_on_another_client():
    api = Mock()
    api.query_file.return_value = [{"ClientId": "C.other", "FlowId": "F.same"}]
    assert requests.wait_for_flow_completion_event(api, ["F.same"], 1, client_id="C.1") is None


def test_legacy_shared_flow_keeps_each_effective_spec_and_refreshes_mismatches(tmp_path, monkeypatch):
    names = ["Test.Inventory", "Test.History"]
    specs = [requests.ArtifactSpec(names[0], names[0], {}),
             requests.ArtifactSpec(names[1], names[1], {"Filter": "expected"})]
    request = requests.CollectionRequest("legacy", [], names, specs)
    request_id = requests.request_id_for_request(request)
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    requests.write_state("IR1", "host01", {
        "hostname": "host01", "client_id": "C.1", "request_id": request_id,
        "target_collection_type": "legacy", "requested_artifacts": names,
        "expected_spec_arguments": requests.serialize_specs(specs), "flow_id": "F.old",
    })
    row = {
        "session_id": "F.old", "state": "FINISHED",
        "RequestSpecsJson": json.dumps([{"artifact": name} for name in names]),
        "artifacts_with_results": names,
    }
    api = Mock()
    api.query.return_value = [{"client_id": "C.1", "Hostname": "host01"}]
    api.query_file.return_value = [row]
    cache = {}
    first = requests.status_payload(api, "IR1", "host01", request_id, terminal_flow_cache=cache)
    assert [item["effective_argument_validation"]["status"] for item in first["artifact_flows"]] == [
        "validated", "mismatch",
    ]
    assert cache == {}
    row["RequestSpecsJson"] = json.dumps([
        {"artifact": names[0]}, {"artifact": names[1], "parameters": {"env": [{"key": "Filter", "value": "expected"}]}},
    ])
    second = requests.status_payload(api, "IR1", "host01", request_id, terminal_flow_cache=cache)
    assert all(item["effective_argument_validation"]["validated"] for item in second["artifact_flows"])
    assert list(cache) == [("C.1", "F.old")]
    assert api.query_file.call_count == 2
