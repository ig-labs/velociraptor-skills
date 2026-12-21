"""Compact lookup and status consume the ordinary server reads and preserve the full API."""
import copy
import json
from types import SimpleNamespace

import pytest

from vraptor.common.hashing import sha256_json
from vraptor.hunt import command, operations as native


CASE = "case-x"
HUNT = "H.example"
ARTIFACT = "Windows.Example"
SECRET = "do-not-disclose"


@pytest.fixture
def api(tmp_path, monkeypatch):
    client = tmp_path / "client.yaml"
    client.touch()
    data = {
        "hunt_id": HUNT, "state": "RUNNING", "create_time": 100,
        "hunt_description": f"{CASE} dfir-group=testing", "artifacts": [ARTIFACT],
        "artifact_sources": [ARTIFACT + "/Inventory"],
        "stats": {"total_clients_scheduled": 3, "total_finished_clients": 2,
                  "total_clients_with_errors": 1, "total_collected_rows": 19},
        "condition": {"labels": {"label": [CASE]}, "excluded_labels": {"label": ["skip"]}},
        "start_request": {
            "artifacts": [ARTIFACT], "timeout": 45, "specs": [
                {"artifact": ARTIFACT, "parameters": {"env": [{"key": "Filter", "value": SECRET}]},
                 "timeout": 35},
            ], "compiled_collector_args": [{
                "env": [{"key": "Filter", "value": SECRET}],
                "Query": [{"Name": ARTIFACT, "VQL": "SELECT * FROM scope() WHERE Name =~ Filter"}],
            }],
        },
    }

    class Server:
        queries = []
        row = data

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def query(self, vql, env=None, **kwargs):
            self.queries.append(vql)
            if "FROM hunts(" in vql:
                return [copy.deepcopy(self.row)]
            if "FROM hunt_flows(" in vql:
                return [
                    {"ClientId": "C.1", "FlowId": "F.1", "Flow": {"state": "FINISHED", "total_collected_rows": 8}},
                    {"ClientId": "C.2", "FlowId": "F.2", "Flow": {
                        "state": "ERROR", "total_collected_rows": 1,
                        "status": f"Invalid glob {SECRET}", "requested_artifacts": [ARTIFACT]}},
                    {"ClientId": "C.3", "FlowId": "F.3", "Flow": {"state": "RUNNING", "total_collected_rows": 0}},
                ]
            raise AssertionError(vql)

    server = Server()
    monkeypatch.setattr(native.collection, "VeloApiClient", lambda *a, **kw: server)
    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **kw: server)
    monkeypatch.setattr(native.operation_log, "bind_case", lambda *_: None)
    monkeypatch.setattr(native.operation_log, "correlation_metadata", lambda: {"operation_id": "op-test"})
    monkeypatch.setattr(native.engagement_context, "resolve", lambda **kw: SimpleNamespace(
        case_root=tmp_path, engagement_id=CASE, server_profile="fixture", api_client=client,
        state_path=tmp_path / CASE / "engagement.json",
    ))
    for field in ("CASE_ROOT", "CURRENT_SERVER_PROFILE", "CURRENT_HUNT_GROUP", "CURRENT_HUNT_QUESTION", "GENERIC_HUNT_TARGET"):
        monkeypatch.setattr(native, field, getattr(native, field))
    return server


def test_native_lookup_summary_keeps_full_request_private_without_more_queries(api, capsys):
    args = ["lookup", "--id", CASE, "--artifact-regex", "Example", "--limit", "1"]
    assert native.main(args) == 0
    full = json.loads(capsys.readouterr().out)
    assert full["hunts"][0]["start_request"] == api.row["start_request"]
    assert "view" not in full
    assert native.main([*args, "--view", "summary"]) == 0
    raw = capsys.readouterr().out
    assert SECRET not in raw and "start_request" not in raw
    result = json.loads(raw)
    assert result["limit_reached"] and result["match_count"] == 1
    assert result["operation_id"] == "op-test" and result["org_id"] == "root"
    assert result["investigation_id"] == CASE and result["server_profile"] == "fixture"
    row, = result["hunts"]
    assert row["server_hunt_stats"] == api.row["stats"]
    assert row["group"] == "testing" and row["target_scope_mode"] == "label"
    assert row["host_include_labels"] == [CASE] and row["host_exclude_labels"] == ["skip"]
    assert row["artifact_sources"] == [ARTIFACT + "/Inventory"]
    assert row["matched_artifacts"] == [ARTIFACT] and row["requested_artifacts"] == [ARTIFACT]
    assert row["specs"] == [{"artifact": ARTIFACT, "parameters": ["Filter"],
                             "parameter_sha256": sha256_json({"Filter": SECRET}), "timeout_seconds": 35}]
    assert row["request_timeout_seconds"] == 45
    assert "host_execution" not in row
    assert native.main([*args, "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "No flow or target coverage checked" in text and "limit reached" in text
    assert SECRET not in text and "3 clients scheduled" in text
    assert api.queries == ["SELECT * FROM hunts()"] * 3


@pytest.mark.parametrize("cli", [native, command])
def test_status_summary_distinguishes_server_flow_and_review_counters(cli, api, tmp_path, monkeypatch, capsys):
    baseline = {"hunt_id": HUNT, "target_count": 4, "targets": [{"client_id": f"C.{i}"} for i in range(1, 5)]}
    monkeypatch.setattr(command, "load_cached_baseline", lambda *a, **kw: baseline)
    monkeypatch.setattr(native, "resolve_saved_or_explicit_hunt", lambda *a, **kw: {
        "saved_state": {}, "baseline_snapshot": baseline, "hunt_id": HUNT,
        "profile": "demo", "request": native.resolve_request_from_hunt_row(api.row),
    })
    args = ["status", "--id", CASE, "--hunt-id", HUNT, "--case-root", str(tmp_path)]
    assert cli.main([*args, "--view", "summary", "--format", "json"]) == 0
    raw = capsys.readouterr().out
    assert SECRET not in raw and "flows_sample" not in raw and "compiled_collector_args" not in raw
    result = json.loads(raw)
    row, = result["hunts"]
    assert row["hunt_id"] == HUNT and row["target_execution"] == "provisional"
    assert row["server_hunt_stats"]["total_collected_rows"] == 19
    assert row["reported_result_row_count"] == 9
    execution = row["host_execution"]
    assert execution["target_count"] == 4 and execution["no_observed_flow_count"] == 1
    assert execution["completed_count"] == execution["failed_count"] == execution["open_count"] == 1
    assert execution["observed_at"].endswith("Z") and result["generated_at"].endswith("Z")
    assert execution["flow_diagnostics"]["sample"][0]["flow_id"] == "F.2"
    reads = api.queries.copy()
    api.queries.clear()
    assert cli.main([*args, "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "Completion rate 1/4 endpoints" in text and "1 without an identified flow" in text
    assert "Invalid glob" in text and SECRET not in text
    assert api.queries == reads
    api.queries.clear()
    assert cli.main(args) == 0
    assert "flows_sample" in capsys.readouterr().out and api.queries == reads


def test_unknown_baseline_is_not_replaced_with_scheduled_count(api, capsys, tmp_path):
    assert command.main(["status", "--id", CASE, "--hunt-id", HUNT, "--case-root", str(tmp_path),
                         "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "total targeted hosts unknown" in text and "Completion rate" not in text
    assert "3 clients scheduled" in text


@pytest.mark.parametrize("cli", [native, command])
def test_reject_ambiguous_format_before_read(cli, api):
    with pytest.raises(SystemExit):
        cli.main(["status", "--id", CASE, "--hunt-id", HUNT, "--format", "text", "--view", "full"])
    assert not api.queries


def test_lookup_missing_or_ambiguous_specs_are_unverified(api, capsys):
    args = ["lookup", "--id", CASE, "--artifact", ARTIFACT, "--view", "summary"]
    api.row.pop("stats")
    api.row["start_request"]["specs"] = []
    assert native.main(args) == 0
    row, = json.loads(capsys.readouterr().out)["hunts"]
    assert row["specs"] == [] and row["server_hunt_stats"] == {}
    api.row["hunt_description"] = f"{CASE} {SECRET}"
    api.row["start_request"]["specs"] = [{
        "artifact": ARTIFACT, "parameters": {"env": [{"key": "Filter", "value": SECRET},
                                                      {"key": "Filter", "value": "another-value"}]},
    }]
    assert native.main(args) == 0
    raw = capsys.readouterr().out
    assert SECRET not in raw and "another-value" not in raw
    spec, = json.loads(raw)["hunts"][0]["specs"]
    assert spec["parameters"] is None and spec["parameter_sha256"] is None


def test_new_attempt_does_not_replace_accepted_cutoff(api, capsys, tmp_path):
    path = tmp_path / CASE / "hunts" / HUNT / "analysis" / "hunt-analysis-state.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "scope_id": HUNT,
        "checkpoint": {"generation": 1, "row_count": 3, "result": {"coverage": {"reviewed_rows": 3}}},
        "inventory": {"last_successful_check_at": "2026-01-02T03:00:00Z"},
        "active_analysis": {"server_cutoff": "2026-01-02T04:00:00Z", "status": "failed",
                            "failure_stage": "chunk_analysis"},
    }))
    before = path.read_bytes()
    assert command.main(["status", "--id", CASE, "--hunt-id", HUNT, "--case-root", str(tmp_path),
                         "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "Latest saved collection cutoff 2026-01-02T04:00:00Z" in text
    assert "Saved review cutoff 2026-01-02T03:00:00Z" in text
    assert "reviewed rows or groups 3" in text and "Failed stage chunk_analysis" in text
    assert path.read_bytes() == before
