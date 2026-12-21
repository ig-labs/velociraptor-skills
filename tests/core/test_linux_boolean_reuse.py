"""Typed false values in saved and pending mapped Linux collections."""
from copy import deepcopy
import json

import pytest

from test_linux_host_analysis import FINDER, linux_replay
from vraptor.artifacts import linux_disk
from vraptor.collect import requests as collection


SSH = "Linux.Ssh.AuthorizedKeys"
JOURNAL = "Linux.Forensics.Journal"


def _state(name=SSH, key="AlsoUpload"):
    spec = collection.ArtifactSpec(name, name, {key: "N"}, timeout_seconds=45)
    return {
        "target_collection_type": "linux-standard", "requested_artifacts": [name],
        "expected_spec_arguments": collection.serialize_specs([spec]), "target_mode": "mapped-disk",
        "collection_policy": {"policy_id": "linux-host"},
        "collection_resolution": {"target_mode": "mapped-disk", "mapped_definitions": {name: linux_disk._REVIEWED[name]}},
    }


def _flow(env, name=SSH, *, compiled=None, timeout=45):
    return collection.flow_from_row({
        "session_id": "F.test", "state": "FINISHED", "total_collected_rows": 1,
        "artifacts_with_results": [name], "RequestTimeoutSeconds": timeout,
        "RequestSpecsJson": json.dumps([{"artifact": name, "parameters": {"env": env}}]),
        "CompiledCollectorArgsJson": json.dumps([{"env": compiled if compiled is not None else env}]),
    })


def _check(spec, flow, valid):
    validation = collection.effective_argument_validation(spec, flow)
    assert validation["validated"] is valid
    assert collection.flow_matches_spec(flow, spec) is valid
    match = collection.select_matching_flow_for_spec(None, "C.test", spec, flows=[flow])
    assert match["selected_flow"] is (flow if valid else None)
    assert collection.new_submission_candidates([flow], spec, set()) == ([flow] if valid else [])
    assert not collection.new_submission_candidates([flow], spec, {flow.session_id})
    return validation


@pytest.mark.parametrize("name,key", [(SSH, "AlsoUpload"), (JOURNAL, "AlsoUpload"),
                                       (FINDER, "Calculate_Hash"), (FINDER, "Upload_File")])
@pytest.mark.parametrize("fields", [{}, {"value": ""}, {"value": "N"}])
def test_present_typed_false_preserves_both_receipts(name, key, fields):
    state = _state(name, key)
    spec, = collection.request_from_state(state, []).expected_specs
    flow = _flow([{"key": key, **fields}], name)
    before = deepcopy(flow)
    validation = _check(spec, flow, True)
    assert validation["expected_env"] == {key: "N"}
    assert validation["effective_env"] == {key: fields.get("value", "")}
    assert collection.serialize_specs([spec]) == state["expected_spec_arguments"]
    assert flow == before and flow.requested_specs[0].env == validation["effective_env"]
    assert not flow.requested_specs[0].timeout_seconds


@pytest.mark.parametrize("change", ["missing", "unreviewed", "live", "policy", "mode", "string", "true"])
def test_false_is_not_a_generic_alias(change):
    state = _state()
    resolution = state["collection_resolution"]
    key = "AlsoUpload"
    if change == "missing":
        del resolution["mapped_definitions"]
    elif change == "unreviewed":
        resolution["mapped_definitions"][SSH] = "0" * 64
    elif change == "live":
        state["target_mode"] = "live"
    elif change == "mode":
        resolution["target_mode"] = "live"
    elif change == "policy":
        state["collection_policy"] = {}
    elif change == "string":
        key = "sshKeyFilesGlob"
        state["expected_spec_arguments"][0]["env"] = {key: "N"}
    else:
        state["expected_spec_arguments"][0]["env"] = {key: "Y"}
    spec, = collection.request_from_state(state, []).expected_specs
    _check(spec, _flow([{"key": key}]), False)


@pytest.mark.parametrize("change", ["absent", "null", "enabled", "duplicate", "compiled", "compiled_duplicate",
                                    "malformed", "multiple", "timeout", "other"])
def test_ambiguous_or_conflicting_parameters_fail_closed(change):
    spec, = collection.request_from_state(_state(), []).expected_specs
    key = {"key": "AlsoUpload"}
    enabled = {**key, "value": "Y"}
    env = {"absent": [], "null": [{**key, "value": None}], "enabled": [enabled],
           "duplicate": [enabled, key], "other": [key, {"key": "sshKeyFilesGlob", "value": "/tmp/*"}]}
    compiled = {"compiled": [enabled], "compiled_duplicate": [key, key], "malformed": [{"key": []}]}
    flow = _flow(env.get(change, [key]), compiled=compiled.get(change), timeout=46 if change == "timeout" else 45)
    if change == "multiple":
        flow.requested_specs.append(collection.ArtifactSpec("other", "other", {}))
    _check(spec, flow, False)


@pytest.mark.parametrize("start,end,valid", [
    ("2026-08-01 10:00:00 +0000 UTC", "2026-08-01 11:00:00.123 +0000 UTC", True),
    ("2026-08-01 10:00:01 +0000 UTC", "2026-08-01 11:00:00.123 +0000 UTC", False),
    ("2026-08-01 10:00:00 +0100 UTC", "2026-08-01 11:00:00.123 +0000 UTC", False),
    ("2026-08-01 10:00:00 +0000 UTC", "2026-08-01 11:00:00.1230001 +0000 UTC", False),
    ("2026-08-01 10:00:00 +0000 UTC", "", False),
])
def test_journal_bounds_require_the_same_instants(start, end, valid):
    state = _state(JOURNAL)
    state["expected_spec_arguments"][0]["env"].update(
        DateAfter="2026-08-01T12:00:00+02:00", DateBefore="2026-08-01T11:00:00.123000Z",
    )
    spec, = collection.request_from_state(state, []).expected_specs
    env = [{"key": "DateAfter", "value": start}, {"key": "DateBefore", "value": end}, {"key": "AlsoUpload"}]
    result = _check(spec, _flow(env, JOURNAL), valid)
    assert result["effective_env"]["DateAfter"] == start
    assert result["expected_env"]["DateAfter"] == "2026-08-01T12:00:00+02:00"
    _check(spec, _flow(env, JOURNAL, compiled=[{"key": "DateAfter", "value": end}]), False)
    state["collection_resolution"]["mapped_definitions"] = {}
    unverified, = collection.request_from_state(state, []).expected_specs
    _check(unverified, _flow([*env[:2], {"key": "AlsoUpload", "value": "N"}], JOURNAL), False)


def test_mapped_timeline_resumes_with_server_boolean_encoding(tmp_path, monkeypatch):
    rows = {FINDER: [{"OSPath": "/etc/fixture", "MTime": "2026-08-01T10:12:00Z"}],
            JOURNAL: [{"System": {"Timestamp": "2026-08-01T10:22:00Z"}}],
            "Linux.Sys.LastUserLogin": [{"login_Type": "USER_PROCESS", "login_time": "2026-08-01T10:32:00Z"}]}
    api, plan = linux_replay(tmp_path, monkeypatch, mode="mapped-disk", timeline_rows=rows)
    monkeypatch.setattr(linux_disk, "validate_definitions", lambda _, specs, *_args: {
        s.artifact: linux_disk._REVIEWED[s.artifact] for s in specs
    })
    original = api.flow_row

    def native_row(label):
        row = original(label)
        specs = json.loads(row["RequestSpecsJson"])
        for param in specs[0]["parameters"]["env"]:
            if param["value"] == "N" and param["key"] in ("Upload_File", "Calculate_Hash", "AlsoUpload"):
                del param["value"]
            elif param["key"] in ("DateAfter", "DateBefore"):
                param["value"] = param["value"].replace("T", " ").replace("Z", " +0000 UTC")
        row["RequestSpecsJson"] = json.dumps(specs)
        return row

    monkeypatch.setattr(api, "flow_row", native_row)
    initial = api.invoke("--linux-plan", str(plan))
    plan.unlink()
    calls = list(api.calls)
    replay = api.invoke("--request-id", initial["request_id"])
    assert replay["request_id"] == initial["request_id"]
    assert set(api.reads) == rows.keys() and len(api.reads) == len(rows)
    assert api.calls == calls
