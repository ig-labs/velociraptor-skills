"""Acquisition scope, mapping provenance and live-only Linux Autoruns guards."""
from __future__ import annotations

import json
from unittest.mock import Mock

import pytest

from vraptor import linux_target, readiness_state
from vraptor.collect import requests


CLIENT = "C.abc1"
AUTORUNS = requests.ArtifactSpec("autoruns", linux_target.AUTORUNS, {"All": "Y", "CalculateHashes": "Y"})
USERS = requests.ArtifactSpec("users", "Linux.Sys.Users", {})
LABEL = "live-linux-pilot"


def autoruns_tools():
    return [{"name": "AutorunsLinux_" + arch, "expected_hash": "b" * 64} for arch in ("amd64", "arm64")]


def _save_case(root, mode="live_remote"):
    data = readiness_state.build_state(
        engagement_id="IR1", engagement_id_source="explicit", server_profile="lab",
        mode=mode, source_skill="velociraptor-live-api-client" if mode == "live_remote"
        else "velociraptor-mapped-client", api_client_path=root / "api.yaml",
        verification={
            "server_reachable": True, "target_visible": True, "client_id": CLIENT,
            "api_user_provisioning": {
                "status": "verified", "api_user": "analyst", "roles": ["api", "investigator"],
                "role_profile": "investigation",
                "effective_permissions": ["ANY_QUERY", "READ_RESULTS", "COLLECT_CLIENT", "START_HUNT"],
            },
        }, next_step_hint="",
    )
    readiness_state.publish(readiness_state.state_path(root, "IR1"), data)


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(readiness_state, "api_metadata", lambda path: {
        "identity": "analyst", "server_fingerprint": "server", "org_id": "root",
        "credential_sha256": "sha256", "credential_security": {
            "certificate_identity": "analyst", "certificate_status": "valid",
            "private_key_present": True, "owner_matches_current_user": True,
        },
    })
    _save_case(tmp_path)
    client = Mock(api_config=tmp_path / "api.yaml", org_id="root")
    client.query.return_value = [{"client_id": CLIENT, "Hostname": "node", "OSType": "Linux", "Machine": "x86_64"}]
    client.definition = {"name": linux_target.AUTORUNS, "tools": autoruns_tools(),
                         "parameters": [{"name": "All"}, {"name": "CalculateHashes"}]}
    client.query.side_effect = lambda query, *args, **kwargs: (
        [client.definition] if "artifact_definitions()" in query else client.query.return_value
    )
    return client


def _host(api, root, *, client_id=CLIENT, spec=AUTORUNS, mode=""):
    linux_target.validate_host(api, case_root=root, investigation_id="IR1", client_id=client_id,
                               specs=[spec], target_mode=mode)


def _fleet(api, root, clients, labels=(LABEL,), specs=(USERS, AUTORUNS)):
    linux_target.validate_fleet(api, case_root=root, investigation_id="IR1", clients=clients,
                                specs=specs, include_labels=labels)


def test_exact_client_and_org_are_rechecked_at_dispatch(api, tmp_path):
    _host(api, tmp_path, mode="live")
    assert api.query.call_args.args[1] == {"ClientId": CLIENT}
    _host(api, tmp_path)  # explicit artifact
    row = api.query.return_value[0]
    for rows in ([], [row, row], [dict(row, client_id="C.0")],
                 [dict(row, OSType="")], [dict(row, OSType="Windows")]):
        api.query.return_value = rows
        with pytest.raises(RuntimeError, match="Linux"):
            _host(api, tmp_path)
    api.org_id = "other"
    with pytest.raises(RuntimeError, match="org"):
        _host(api, tmp_path)


@pytest.mark.parametrize("mode", ["local_dead_disk", "remote_dead_disk"])
def test_disk_plans_do_not_admit_autoruns_or_live_overrides(api, tmp_path, mode):
    _save_case(tmp_path, mode)
    for declared in ("", "mapped-disk", "live"):
        with pytest.raises(RuntimeError, match="live"):
            _host(api, tmp_path, mode=declared)
    api.query.assert_not_called()
    _host(api, tmp_path, spec=USERS, mode="mapped-disk")
    with pytest.raises(RuntimeError, match="verified clients"):
        _host(api, tmp_path, client_id="C.2", spec=USERS, mode="mapped-disk")


def test_system_mapping_survives_identity_update_and_remap(api, tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    path = tmp_path / "IR1/systems/node/system.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"hostname": "node", "source_mode": "remote_dead_disk",
                                "velociraptor_client_ids": [CLIENT],
                                "mapped_client": {"client_id": CLIENT}, "evidence_path": "evidence"}))
    requests.write_system_identity("IR1", "node", {"client_id": "C.abc2"})
    record = json.loads(path.read_text())
    assert record["source_mode"] == "remote_dead_disk"
    assert record["mapped_client"]["client_id"] == CLIENT and record["evidence_path"] == "evidence"
    for client in (CLIENT, "C.abc2"):
        api.query.return_value = [{"client_id": client, "Hostname": "renamed", "OSType": "Linux", "Machine": "x86_64"}]
        with pytest.raises(RuntimeError, match="mapped client"):
            _host(api, tmp_path, client_id=client)


def test_server_mapping_blocks_only_affected_targets_even_after_stop(api, tmp_path):
    path = tmp_path / "IR1/server-mappings/map-1.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"last_response": {"client_id": "C.2", "client_name": "mapped",
                                                   "status": "stopped"}}))
    _host(api, tmp_path)
    roster = [{"client_id": CLIENT, "hostname": "node", "os_type": "linux", "machine": "aarch64", "labels": [LABEL]}]
    _fleet(api, tmp_path, roster)
    with pytest.raises(RuntimeError, match="mapped client"):
        _fleet(api, tmp_path, [*roster, dict(roster[0], client_id="C.2")])
    api.query.return_value[0]["Hostname"] = "Mapped"
    with pytest.raises(RuntimeError, match="mapped client"):
        _host(api, tmp_path)
    path.write_text(json.dumps({"request_state": "unconfirmed"}))
    with pytest.raises(RuntimeError, match="Unresolved"):
        _host(api, tmp_path)


def test_controlled_live_cohort_rejects_scope_drift(api, tmp_path):
    row = {"client_id": CLIENT, "os_type": "linux", "machine": "aarch64", "labels": [LABEL]}
    _fleet(api, tmp_path, [row])
    for labels in ([], ["*"], ["all"], [LABEL, "another"]):
        with pytest.raises(RuntimeError, match="label"):
            _fleet(api, tmp_path, [row], labels)
    for targets in ([], [row, dict(row, client_id="C.2", os_type="Windows")],
                    [dict(row, labels=["other"])], [dict(row, labels=[LABEL, "mapped-client"])]):
        with pytest.raises(RuntimeError, match="Linux"):
            _fleet(api, tmp_path, targets)


def test_no_alternate_root_and_no_guard_reads_for_unrelated_artifact(tmp_path):
    spec = requests.ArtifactSpec("auto", linux_target.AUTORUNS.lower(), {"rOoT": "/alternate"})
    with pytest.raises(RuntimeError, match="Root"):
        _host(None, tmp_path, spec=spec)
    with pytest.raises(RuntimeError, match="Root"):
        _fleet(None, tmp_path, [], specs=[spec])
    _host(None, tmp_path, spec=requests.ArtifactSpec("win", "Windows.Sysinternals.Autoruns", {}))


def test_default_root_changed_between_plan_and_submit(api, tmp_path):
    _host(api, tmp_path, mode="live")
    api.definition["parameters"].append({"name": "Root", "default": "/mnt"})
    with pytest.raises(RuntimeError, match="empty Root"):
        _host(api, tmp_path)


@pytest.mark.parametrize("machine", ["", "armv7l", "i386"])
def test_autoruns_requires_supported_architecture_on_every_client(api, tmp_path, machine):
    api.query.return_value[0]["Machine"] = machine
    target = {"client_id": CLIENT, "os_type": "linux", "labels": [LABEL], "machine": machine}
    with pytest.raises(RuntimeError, match="architecture"):
        _host(api, tmp_path, mode="live")
    with pytest.raises(RuntimeError, match="architecture"):
        _fleet(api, tmp_path, [target])
    _host(api, tmp_path, mode="live", spec=USERS)
    _fleet(api, tmp_path, [target], specs=(USERS,))


@pytest.mark.parametrize("change", [{"hash": "c" * 64}, {"expected_hash": ""}, {"invalid_hash": "d" * 64}])
def test_autoruns_rejects_changed_or_unpinned_tool(api, tmp_path, change):
    api.definition["tools"][0].update(change)
    with pytest.raises(RuntimeError, match="SHA-256"):
        _host(api, tmp_path)
    api.definition.pop("tools")
    with pytest.raises(RuntimeError, match="tool definitions"):
        _host(api, tmp_path)


def test_compiled_arguments_keep_alternate_roots_out_of_live_reuse():
    clean = {"env": [{"key": "Root", "value": ""}]}
    mapped = {"env": [{"key": "ROOT", "value": "/mnt"}]}
    assert not linux_target.has_alternate_root(AUTORUNS.artifact, [clean])
    assert linux_target.has_alternate_root(AUTORUNS.artifact + "/Rows", [clean, mapped])
    assert linux_target.has_alternate_root(AUTORUNS.artifact, [{"env": "malformed"}])
    assert not linux_target.has_alternate_root("Windows.Sysinternals.Autoruns", [mapped])


def test_conflicting_live_readiness_and_mapping_receipt_block_submission(api, tmp_path):
    path = readiness_state.state_path(tmp_path, "IR1")
    state = readiness_state.load(path)
    state["readiness"]["mapped_client"] = {"client_id": CLIENT}
    readiness_state.publish(path, state)
    with pytest.raises(RuntimeError, match="conflicts"):
        _host(api, tmp_path)
    api.query.assert_not_called()
