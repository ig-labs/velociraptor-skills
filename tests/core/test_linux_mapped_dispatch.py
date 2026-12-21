"""Recheck disk provenance, current server scope and effective flow arguments."""

from dataclasses import replace
import json
from unittest.mock import Mock

import pytest

from test_linux_target import CLIENT, USERS, _host, api  # noqa: F401 - shared fixture
from vraptor import linux_target, mapped_linux
from vraptor.artifacts import linux_disk
from vraptor.collect import requests


def _mapping(root):
    case = root / "IR1"
    path = case / "systems/node"
    path.mkdir(parents=True)
    (path / "system.json").write_text(json.dumps({"hostname": "node", "velociraptor_client_ids": [CLIENT]}))
    (path / "mapping.md").write_text("A note is not a registration.")
    return case


def test_mapping_hints_veto_live_but_cannot_authorize_a_disk(api, tmp_path):
    case = _mapping(tmp_path)
    for artifact in ("Linux.Users.RootUsers", "Generic.Client.Info", "Linux.Sys.Users"):
        with pytest.raises(RuntimeError, match="--linux-plan"):
            _host(api, tmp_path, spec=replace(USERS, artifact=artifact))
    with pytest.raises(RuntimeError, match="mapped client"):
        _host(api, tmp_path)
    with pytest.raises(RuntimeError, match="exact mapped client"):
        _host(api, tmp_path, spec=USERS, mode="mapped-disk")
    (case / "runtime/velociraptor/mappings/node").mkdir(parents=True)
    with pytest.raises(RuntimeError, match="disk VM"):
        _host(api, tmp_path, spec=USERS, mode="mapped-disk")


def test_active_server_mapping_must_match_case_and_current_identity(api, tmp_path):
    case = _mapping(tmp_path)
    directory = case / "server-mappings"
    directory.mkdir()
    record = {"mapping_id": "one", "request_state": "answered",
              "binding": {"server": "server", "profile": "lab", "case_id": "IR1", "org_id": "root"},
              "last_response": {"client_id": CLIENT, "status": "online", "client_name": "node"}}
    receipt = directory / "one.json"
    receipt.write_text(json.dumps(record))
    _host(api, tmp_path, spec=USERS, mode="mapped-disk")
    for key, change in [
        ("last_response", {"status": "stopped"}), ("last_response", {"health": {"client_id": "C.2"}}),
        ("binding", {"profile": "other"}), ("binding", {"case_id": "IR2"}), ("binding", {"server": "other"}),
        ("binding", {"org_id": "other"}),
    ]:
        receipt.write_text(json.dumps({**record, key: {**record[key], **change}}))
        with pytest.raises(RuntimeError, match="server mapping"):
            _host(api, tmp_path, spec=USERS, mode="mapped-disk")


@pytest.mark.parametrize("drift", ["image", "definition"])
def test_vm_verified_again_before_submission_and_no_write_on_drift(api, tmp_path, monkeypatch, drift):
    case = _mapping(tmp_path)
    (case / "runtime/velociraptor/mappings/node").mkdir(parents=True)
    binding = {"hostname": "node", "client_id": CLIENT, "image_sha256": "b" * 64}
    verify = Mock(side_effect=lambda *a, **kw: binding.copy())
    monkeypatch.setattr(mapped_linux, "verify", verify)
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(requests, "get_all_flows", lambda *_: [])
    definitions = {USERS.artifact: "a" * 64}
    monkeypatch.setattr(linux_disk, "validate_definitions", lambda *_: definitions.copy())
    request = requests.CollectionRequest(
        "linux-standard", ["linux-standard"], [USERS.label], [USERS], target_mode="mapped-disk",
        collection_policy={"policy_id": "linux-host"},
        collection_resolution={"linux_plan": {"client_id": CLIENT, "investigation_id": "IR1", "inventory_binding": {}}},
    )
    client = requests.ClientRecord(CLIENT, "node", "")
    before = requests.request_id_for_request(request)
    result = requests.check_collection(api, "IR1", client.hostname, request, client=client)
    assert result["request_id"] != before
    assert result["collection_resolution"]["mapped_evidence"]["image_sha256"] == "b" * 64
    assert verify.call_args.kwargs["row"]["client_id"] == CLIENT
    if drift == "image":
        binding["image_sha256"] = "c" * 64
    else:
        definitions[USERS.artifact] = "c" * 64
    intent = tmp_path / "submission.json"
    with pytest.raises(RuntimeError, match="changed before submission"):
        requests.queue_single_artifact(api, client, "IR1", "node", USERS, 30,
                                       linux_scope=request, submission_path=intent)
    assert verify.call_count == 2
    api.query_file.assert_not_called()
    assert not intent.exists()


def test_skip_flows_older_than_source_image_proof():
    older = requests.FlowRecord("F.old", "FINISHED", 22, "2026-06-01T00:00:00Z", "", None, [], [USERS])
    later = replace(older, session_id="F.new", created="2026-06-03T00:00:00Z")
    result = requests.select_matching_flow_for_spec(
        None, CLIENT, USERS, flows=[older, later, replace(older, session_id="F.unknown", created="")],
        source_verified_at_us=int(requests.flow_created_sort_value(older) * 1e6) + 1,
    )
    assert result["selected_flow"] == later and result["exact_match_count"] == 1
    assert {record["flow_id"] for record in result["near_match_mismatches"]} == {"F.old", "F.unknown"}


@pytest.mark.parametrize(("request_timeout", "spec_timeout", "expected_match"), [
    (90, 0, True), (90, 90, True), (91, 90, False), (90, 91, False), (91, 0, False),
])
def test_request_timeout_inherited_only_by_one_matching_artifact(request_timeout, spec_timeout, expected_match):
    name = "System.VFS.ListDirectory"
    expected = requests.ArtifactSpec(name, name, {"Path": "/"}, timeout_seconds=90)
    flow = requests.flow_from_row({
        "session_id": "F.mount", "state": "FINISHED", "RequestTimeoutSeconds": request_timeout,
        "RequestSpecsJson": json.dumps([{"artifact": name, "timeout": spec_timeout,
                                         "parameters": {"env": [{"key": "Path", "value": "/"}]}}]),
    })
    assert requests.flow_matches_spec(flow, expected) == expected_match
    assert requests.effective_argument_validation(expected, flow)["validated"] == expected_match
    selection = requests.select_matching_flow_for_spec(None, CLIENT, expected, flows=[flow])
    assert bool(selection["selected_flow"]) == expected_match
    assert not requests.flow_matches_spec(flow, replace(expected, env={"Path": "/other"}))
    if not spec_timeout:
        assert flow.requested_specs[0].timeout_seconds is None
        assert not requests.flow_matches_spec(replace(flow, requested_specs=flow.requested_specs + [USERS]), expected)
