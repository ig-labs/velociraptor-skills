"""Exercise disk timeline planning, independent time scope and mapped dispatch."""
import json
from unittest.mock import Mock

import pytest

from test_linux_disk import FINDER, _server
from test_linux_host_request import CLIENT, build_plan, build_request
from vraptor.artifacts import linux
from vraptor.collect import linux_request, requests
from vraptor.common.hashing import sha256_json


JOURNAL = "Linux.Forensics.Journal"
WTMP = "Linux.Sys.LastUserLogin"
AFTER = "2026-08-01T10:00:00.123456+02:00"
BEFORE = "2026-08-01T10:00:00Z"
GLOB = "/var/log/example/**"
DATES = {"date_after": AFTER, "date_before": BEFORE}
SCOPE = {"path_glob": GLOB, **DATES}
ENV = {
    "SearchFilesGlob": GLOB, "SearchFilesGlobTable": "Glob\n",
    "Calculate_Hash": "N", "Upload_File": "N", "DoNotFollowSymlinks": "Y", "LocalFilesystemOnly": "Y",
}
INVENTORY = {
    FINDER: {"name": FINDER, "parameter_names": list(ENV)},
    JOURNAL: {"name": JOURNAL, "parameter_names": ["JournalGlob", "DateAfter", "DateBefore", "AlsoUpload"]},
    WTMP: {"name": WTMP, "parameter_names": ["LoginType", "MaxCount", "excluded_users", "recent_x_days"]},
}
BINDING = {"investigation_id": "IR1234", "client_id": CLIENT.client_id,
           "connection": {}, "mapped_evidence": {"client_id": CLIENT.client_id}}


def _plan(tmp_path, *extra, before=BEFORE):
    return build_plan(tmp_path, INVENTORY, "--date-after", AFTER, "--date-before", before,
                      "--path-glob", GLOB, *extra, mode="disk-timeline", target="mapped-disk")


def test_disk_profile_does_not_invalidate_existing_plans(tmp_path):
    base = json.loads(linux.CONTRACT_PATH.read_text())
    del base["disk_timeline"]
    prior = tmp_path / "prior.json"
    prior.write_text(json.dumps(base))
    assert linux.load_contract(prior) == linux.load_contract()
    assert "disk-timeline" in linux.load_contract(mode="disk-timeline")["modes"]


def test_time_bound_changes_only_analysis_request_for_disk_metadata(tmp_path):
    first = build_request(_plan(tmp_path))
    assert first.target_collection_type == "linux-disk-timeline"
    assert first.requested_artifacts == [FINDER]
    assert first.expected_specs[0].env == ENV
    assert first.analysis_inputs == {FINDER: DATES}
    assert first.collection_resolution["linux_plan"]["timeline"] == SCOPE
    assert first.collection_resolution["logical_sources"][0]["applicability"] == ["mapped-disk"]
    second = build_request(_plan(tmp_path, before="2026-08-01T11:30:00Z"))
    assert first.expected_specs == second.expected_specs
    assert requests.request_id_for_request(first) != requests.request_id_for_request(second)


def test_optional_sources_revalidate_after_roundtrip_without_plan(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    path = _plan(tmp_path, "--include-optional", "journal", "--include-optional", "recent_logins")
    original = build_request(path)
    assert original.requested_artifacts == [FINDER, JOURNAL, WTMP]
    assert original.expected_specs[1].env == {
        "JournalGlob": "/var/log/journal/*/*.journal{,~}",
        "DateAfter": AFTER, "DateBefore": BEFORE, "AlsoUpload": "N",
    }
    assert original.expected_specs[2].env["LoginType"] == "All Sessions"
    api, rows = _server(monkeypatch, FINDER, JOURNAL, WTMP)
    linux_request.validate_selection(api, original, **BINDING)
    state = requests.build_state_payload(CLIENT, "IR1234", original, [])
    path.unlink()
    (tmp_path / "artifact_definitions_inventory.json").unlink()
    replay = requests.request_from_state(json.loads(json.dumps(state)), [])
    assert requests.request_id_for_request(replay) == state["request_id"]
    for spec, row in zip(replay.expected_specs, rows, strict=True):
        api.query.return_value = [row]
        linux_request.validate_selection(api, replay, **BINDING, dispatch=spec)


@pytest.mark.parametrize("path", [
    "", "/", "/**", "/**/*", "/*/*.log", "/**10/etc", "/p?oc/**", "/[ab]*/x", "/{etc,tmp}/**",
    "/var/../**", "/etc/./*", "//etc/*", "/etc/**,/home/**", "/etc/**\n/home/**", "/etc/{x,y}/*", "/etc/**\n",
    "/proc/**", "/dev/*", "/sys/kernel/*", "/run/log/**", "/snap/bin/*", "/var/log/[ab].log",
    "/Proc/**", "/RUN/**", "/var/**/log/**", "/etc/**1000", "/etc/**.log",
])
def test_reject_ambiguous_unbounded_and_pseudo_paths(path):
    with pytest.raises(RuntimeError, match="--path-glob"):
        linux.build_plan(inventory_rows=[], inventory_sha256="", mode="disk-timeline",
                         target_mode="mapped-disk", inputs={**SCOPE, "path_glob": path})


@pytest.mark.parametrize("changes", [
    {"target_mode": "live"}, {"target_mode": None}, {"inputs": {"path_glob": GLOB}},
    {"inputs": {**SCOPE, "date_before": "2026-08-01T08:00:00.123456Z"}},
    {"inputs": {**SCOPE, "date_after": "2026-08-01T12:00:00Z"}},
    {"inputs": {**SCOPE, "date_before": "2026-08-01T11:00:00.0000001Z"}},
    {"inputs": {**SCOPE, "date_after": "2026-08-01T08:00:00"}},
    {"inputs": {**SCOPE, "date_after": "2026-08-01T08:00:00+00:90"}},
    {"inputs": {**SCOPE, "date_after": "0001-01-01T00:00:00Z"}},
    {"inputs": {**SCOPE, "date_after": "0001-01-01T00:00:00+01:00"}},
    {"include_optional": ["file_timeline"]}, {"include_optional": ["autoruns"]},
])
def test_requires_disk_scope_and_ordered_unambiguous_bounds(changes):
    with pytest.raises(RuntimeError):
        linux.build_plan(inventory_rows=[], inventory_sha256="", mode="disk-timeline",
                         **({"target_mode": "mapped-disk", "inputs": SCOPE} | changes))


def test_repeated_path_cannot_silently_change_a_disk_timeline():
    args = ["--inventory", "unused", "--path-glob", "/etc/**", "--path-glob", "/tmp/**"]
    with pytest.raises(RuntimeError, match="exactly one --path-glob"):
        linux.parse_args(["--mode", "disk-timeline", *args])
    assert linux.parse_args(["--mode", "timeline", *args]).path_glob == "/tmp/**"


def test_rehash_cannot_enable_hashing_or_substitute_a_legacy_mtime_source(tmp_path):
    path = _plan(tmp_path)
    plan = json.loads(path.read_text())
    del plan["plan_file"], plan["plan_sha256"]
    plan["selected"][0]["env"].update(Calculate_Hash="Y", MoreRecentThan=AFTER, ModifiedBefore=BEFORE)
    plan["plan_sha256"] = sha256_json(plan, default=None)
    path.write_text(json.dumps(plan))
    with pytest.raises(RuntimeError, match="differs"):
        build_request(path)


@pytest.mark.parametrize("changes", [
    {"SearchFilesGlob": "/etc/**"}, {"SearchFilesGlob": "/proc/**"}, {"Calculate_Hash": "Y"},
    {"MoreRecentThan": AFTER}, {"Upload_File": "Y"}, {"SearchFilesGlobTable": "Glob\n/home/**"},
    {"DoNotFollowSymlinks": "N"}, {"ROOT": "/other"}, {"ACCESSOR": "ext4"},
])
def test_dispatch_pins_timeline_parameters_before_server_access(tmp_path, changes):
    request = build_request(_plan(tmp_path))
    finder = request.expected_specs[0]
    finder.env.update(changes)
    api = Mock()
    with pytest.raises(RuntimeError, match="disk-timeline parameters"):
        linux_request.validate_selection(api, request, **BINDING, dispatch=finder)
    api.query.assert_not_called()


@pytest.mark.parametrize("field", ["role", "bounds", "path", "journal", "live"])
def test_timeline_cannot_fall_back_to_other_reviewed_scopes(tmp_path, field):
    request = build_request(_plan(tmp_path, "--include-optional", "journal"))
    selection = request.collection_resolution
    if field == "role":
        selection["logical_sources"][0]["logical_id"] = "web_log_inventory"
    elif field == "bounds":
        request.analysis_inputs[FINDER]["date_after"] = "2026-08-01T01:00:00Z"
    elif field == "path":
        selection["linux_plan"]["timeline"]["path_glob"] = "/tmp/**"
    elif field == "journal":
        request.expected_specs[1].env.update(DateBefore="2026-08-01T11:00:00Z")
    else:
        request.target_mode = "live"
    api = Mock()
    with pytest.raises(RuntimeError, match="disk-timeline"):
        linux_request.validate_selection(api, request, **BINDING)
    api.query.assert_not_called()
