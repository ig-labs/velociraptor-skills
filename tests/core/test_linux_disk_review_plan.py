"""Explicit mapped-disk review planning and per-flow dispatch."""
import json
from unittest.mock import Mock

import pytest

from test_linux_host_request import CLIENT, build_plan, build_request
from vraptor.artifacts import linux, linux_disk
from vraptor.collect import linux_request, requests
from vraptor.common.hashing import sha256_json
from vraptor import linux_target
from vraptor.hunt import operations


FOCUSES = {
    "monitoring": "Custom.Linux.Disk.Monitoring",
    "persistence": "Custom.Linux.Disk.Persistence",
    "package-history": "Custom.Linux.Disk.PackageHistory",
}
INVENTORY = {name: {"name": name, "type": "client", "parameter_names": []} for name in FOCUSES.values()}
BINDING = {
    "investigation_id": "IR1234", "client_id": CLIENT.client_id,
    "connection": {"org_id": "root", "api_client_sha256": "a" * 64},
    "mapped_evidence": {"client_id": CLIENT.client_id, "image": "original"},
}


def _plan(tmp_path, *focuses):
    options = [arg for focus in focuses for arg in ("--focus", focus)]
    return build_plan(tmp_path, INVENTORY, *options, mode="disk-review", target="mapped-disk")


def _server(monkeypatch, names):
    rows = [{
        "name": name, "type": "client", "aliases": [], "is_alias": False, "impersonate": "",
        "required_permissions": [], "implied_permissions": [], "tools": [], "imports": [],
        "export": "", "precondition": "", "resources": {}, "parameters": [],
        "sources": [{"query": "SELECT * FROM scope()"}],
    } for name in names]
    for row in rows:
        monkeypatch.setitem(linux_disk._REVIEWED_DISK_REVIEW, row["name"], linux_disk.execution_sha256(row))
    api = Mock()
    api.query.return_value = rows
    return api, rows


def test_disk_review_does_not_change_earlier_policy_hashes(tmp_path):
    original = json.loads(linux.CONTRACT_PATH.read_text())
    del original["disk_review"]
    prior = tmp_path / "prior.json"
    prior.write_text(json.dumps(original))
    for mode in ("", "deep", "disk-timeline"):
        assert linux.load_contract(prior, mode=mode) == linux.load_contract(mode=mode)
    with pytest.raises(RuntimeError, match="disk_review"):
        linux.load_contract(prior, mode="disk-review")
    assert set(linux_disk._REVIEWED_DISK_REVIEW) == set(FOCUSES.values())
    assert all(len(bytes.fromhex(pin)) == 32 for pin in linux_disk._REVIEWED_DISK_REVIEW.values())
    assert not linux_disk._REVIEWED.keys() & linux_disk._REVIEWED_DISK_REVIEW.keys()


@pytest.mark.parametrize("name", FOCUSES.values())
@pytest.mark.parametrize("mode", ["", "live"])
def test_disk_sources_cannot_bypass_planning_or_be_hunted(tmp_path, name, mode):
    spec = requests.ArtifactSpec(name, name.upper() + "/source", {})
    with pytest.raises(RuntimeError, match="verified --linux-plan"):
        linux_target.validate_host(None, case_root=tmp_path, investigation_id="IR1234",
                                   client_id=CLIENT.client_id, specs=[spec], target_mode=mode)
    with pytest.raises(RuntimeError, match="verified --linux-plan"):
        operations.linux_live_binding(None, None, None, Mock(expected_specs=[spec]))


@pytest.mark.parametrize("focus", list(FOCUSES))
def test_only_the_requested_focus_is_required_once(tmp_path, focus):
    path = _plan(tmp_path, focus, focus)
    request = build_request(path)
    assert request.target_collection_type == "linux-disk-review"
    assert request.target_mode == "mapped-disk"
    assert request.requested_artifacts == [FOCUSES[focus]]
    assert request.expected_specs == [requests.ArtifactSpec(FOCUSES[focus], FOCUSES[focus], {})]
    assert request.collection_resolution["logical_sources"][0]["applicability"] == ["mapped-disk"]
    assert request.collection_resolution["linux_plan"]["focuses"] == [focus]
    assert request == build_request(path, command="ensure")
    with pytest.raises(RuntimeError, match="not a reviewed"):
        linux_disk.validate_definitions(Mock(), request.expected_specs)


@pytest.mark.parametrize("change", [
    {"target_mode": "live"}, {"target_mode": None}, {"focuses": []}, {"focuses": ["execution"]},
    {"include_optional": ["all"]}, {"include_optional": ["autoruns"]}, {"distro": "rhel"},
    {"inputs": {"path_glob": "/var/log/**"}}, {"mode": "deep"},
])
def test_requires_explicit_and_exclusive_scope(change):
    options = {"target_mode": "mapped-disk", "mode": "disk-review", "focuses": ["monitoring"]}
    with pytest.raises(RuntimeError):
        linux.build_plan(inventory_rows=list(INVENTORY.values()), inventory_sha256="", **(options | change))


@pytest.mark.parametrize("change", [
    {"type": "SERVER"}, {"type": ""}, {"parameter_names": ["Override"]}, {"is_alias": True},
    {"parameters_json": '[{"name":"Override"}]'}, {"parameter_count": 1}, "missing", "duplicate",
])
def test_unusable_inventory_blocks_the_selection(change):
    row = INVENTORY[FOCUSES["monitoring"]]
    rows = [] if change == "missing" else [row, row] if change == "duplicate" else [row | change]
    result = linux.build_plan(inventory_rows=rows, inventory_sha256="", target_mode="mapped-disk",
                              mode="disk-review", focuses=["monitoring"])
    assert result["status"] == "incomplete"
    assert result["blockers"] and not result["selected"]


def test_rehashed_plan_cannot_add_another_focus(tmp_path):
    path = _plan(tmp_path, "monitoring")
    plan = json.loads(path.read_text())
    del plan["plan_file"], plan["plan_sha256"]
    plan["selected"].append(dict(plan["selected"][0], artifact=FOCUSES["persistence"]))
    plan["plan_sha256"] = sha256_json(plan, default=None)
    path.write_text(json.dumps(plan))
    with pytest.raises(RuntimeError, match="differs"):
        build_request(path)


def test_exact_dispatch_and_saved_identity_survive_inventory_refresh(monkeypatch, tmp_path):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    identity = {"org_id": "root", "api_client_fingerprint": "sha256:" + "a" * 64}
    (tmp_path / "artifact_definitions_inventory_summary.json").write_text(
        json.dumps({"org_id": "root", "cache_identity": identity}))
    path = _plan(tmp_path, *FOCUSES)
    request = build_request(path)
    assert request.requested_artifacts == list(FOCUSES.values())
    api, rows = _server(monkeypatch, request.requested_artifacts)
    linux_request.validate_selection(api, request, **BINDING)
    state = requests.build_state_payload(CLIENT, "IR1234", request, [])
    (tmp_path / "artifact_definitions_inventory.json").write_text("[]")
    with pytest.raises(RuntimeError, match="differs"):
        build_request(path)
    path.unlink()
    replay = requests.request_from_state(json.loads(json.dumps(state)), [])
    assert requests.request_id_for_request(replay) == state["request_id"]
    assert replay.collection_resolution["linux_plan"]["inventory_binding"] == identity
    with pytest.raises(RuntimeError, match="different server"):
        linux_request.validate_selection(api, replay, **(BINDING | {"connection": {"org_id": "other"}}))
    for spec, row in zip(replay.expected_specs, rows, strict=True):
        api.query.return_value = [row]
        linux_request.validate_selection(api, replay, **BINDING, dispatch=spec)
        assert json.loads(api.query.call_args.args[1]["Artifacts"]) == [spec.artifact]
    changed = dict(BINDING["mapped_evidence"], image="other")
    with pytest.raises(RuntimeError, match="changed before submission"):
        linux_request.validate_selection(api, replay, **(BINDING | {"mapped_evidence": changed}), dispatch=spec)
    row["sources"][0]["query"] = "SELECT * FROM info()"
    with pytest.raises(RuntimeError, match="Unreviewed"):
        linux_request.validate_selection(api, replay, **BINDING, dispatch=spec)


@pytest.mark.parametrize("field", ["live", "role", "focus", "parameters", "profile", "dispatch"])
def test_dispatch_rejects_drift_before_query(tmp_path, field):
    request = build_request(_plan(tmp_path, "monitoring"))
    dispatch = request.expected_specs[0]
    if field == "live":
        request.target_mode = "live"
    elif field == "role":
        request.collection_resolution["logical_sources"][0]["logical_id"] = "disk_persistence"
    elif field == "focus":
        request.collection_resolution["linux_plan"]["focuses"] = ["package-history"]
    elif field == "parameters":
        dispatch.env["Root"] = "/tmp"
    elif field == "profile":
        request.collection_policy["sha256"] = "0" * 64
    else:
        other = FOCUSES["persistence"]
        dispatch = requests.ArtifactSpec(other, other, {})
    api = Mock()
    with pytest.raises(RuntimeError, match="disk-review"):
        linux_request.validate_selection(api, request, **BINDING, dispatch=dispatch)
    api.query.assert_not_called()
