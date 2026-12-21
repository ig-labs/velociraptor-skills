"""Exercise Linux selections against the common host collection and recovery paths."""

from __future__ import annotations

import json
from unittest.mock import Mock

import pytest

from test_linux_target import autoruns_tools
from vraptor.artifacts import linux
from vraptor.collect import requests


CLIENT = requests.ClientRecord("C.1234", "server", "")
TARGET = ["--id", "IR1234", "--client-id", CLIENT.client_id]
AUTORUNS = "Linux.Sysinternals.Autoruns"
WEB_OPTIONS = (
    "--focus", "web-server", "--date-after", "2026-08-01T10:00:00Z",
    "--date-before", "2026-08-01T12:00:00Z", "--log-glob", "/var/log/nginx/*.log",
    "--search-regex", "wp-login|xmlrpc|cmd=", "--server-role", "nginx-php",
    "--application-context", "vhost=app.example app=wordpress", "--document-root", "/var/www/html",
    "--log-timezone", "UTC", "--log-format", "nginx-combined-xff", "--estimated-log-bytes", "25000",
    "--max-log-bytes", "100000", "--web-root", "/var/www/html/**",
)


@pytest.fixture
def profile(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    definitions = {}
    for capability in linux.load_contract()["capabilities"].values():
        for candidate in capability["candidates"]:
            parameters = definitions.setdefault(candidate["artifact"], set())
            parameters.update(candidate.get("fixed_env", {}))
            parameters.update(candidate.get("mapped_env", {}))
            parameters.update(candidate.get("parameter_map", {}).values())
    rows = {name: {"name": name, "parameter_names": sorted(values)} for name, values in definitions.items()}
    rows[AUTORUNS]["tools"] = autoruns_tools()
    return rows


def build_plan(tmp_path, profile, *options, mode="triage", target="live"):
    source = tmp_path / "artifact_definitions_inventory.json"
    source.write_text(json.dumps(list(profile.values())))
    path = tmp_path / "plan.json"
    assert linux.main(["--inventory", str(source), "--output", str(path), "--mode", mode,
                       "--target-mode", target, *TARGET, *options]) == 0
    return path


def build_request(path, *options, command="check"):
    args = requests.parse_args([command, *TARGET, "--linux-plan", str(path), *options])
    return requests.build_request_from_args(args)


def test_skip_autoruns_is_an_explicit_coverage_gap(tmp_path, profile):
    plan = build_plan(tmp_path, profile, "--skip-autoruns")
    request = build_request(plan)
    assert AUTORUNS not in [spec.artifact for spec in request.expected_specs]
    assert "Linux.Sys.Users" in [spec.artifact for spec in request.expected_specs]
    assert request.collection_resolution["status"] == "degraded"
    assert request.collection_resolution["linux_plan"]["optional_gaps"] == ["autoruns: explicitly skipped"]
    for options in ({"include_optional": ["autoruns"]}, {"target_mode": "mapped-disk"}):
        with pytest.raises(RuntimeError, match="--skip-autoruns"):
            linux.build_plan(inventory_rows=list(profile.values()), inventory_sha256="abc", mode="triage",
                             skip_autoruns=True, **{"target_mode": "live", **options})


def test_plan_keeps_scopes_distinct_and_roundtrips_without_inputs(tmp_path, profile):
    plan = build_plan(tmp_path, profile, *WEB_OPTIONS, mode="deep")
    request = build_request(plan, "--flow-timeout-seconds", "450")
    finders = [spec for spec in request.expected_specs if spec.artifact == "Linux.Search.FileFinder"]
    assert len({spec.label for spec in finders}) == 2
    assert {spec.env["SearchFilesGlob"] for spec in finders} == {"/var/log/nginx/*.log", "/var/www/html/**"}
    assert request.analysis_inputs["Linux.Sys.LogHunter"]["date_before"] == "2026-08-01T12:00:00Z"
    assert all(spec.timeout_seconds == 450 for spec in request.expected_specs)
    for spec in request.expected_specs:
        assert "date_before" not in spec.env
    state = requests.build_state_payload(CLIENT, "IR1234", request, [])
    plan.unlink()
    (tmp_path / "artifact_definitions_inventory.json").unlink()
    recovered = requests.request_from_state(json.loads(json.dumps(state)), [])
    assert recovered.expected_specs == request.expected_specs
    assert recovered.collection_resolution == request.collection_resolution
    assert requests.request_id_for_request(recovered) == state["request_id"]


def test_live_groups_and_optional_coverage(tmp_path, profile):
    request = build_request(build_plan(tmp_path, profile, "--focus", "authentication",
                                       "--focus", "persistence", mode="deep"))
    resolution = request.collection_resolution
    keys = next(s for s in resolution["physical_sources"] if s["artifact"] == "Linux.Ssh.AuthorizedKeys")
    assert set(keys["groups"]) == {"linux-authentication", "linux-persistence"}
    assert request.requested_artifacts.count(AUTORUNS) == 1
    assert "Linux.Sys.Crontab" not in request.requested_artifacts
    assert "Linux.Sys.Crontab excluded" in resolution["linux_plan"]["selection_notes"][0]
    assert resolution["status"] == "ready"
    missing = dict(profile)
    del missing[AUTORUNS]
    without = build_request(build_plan(tmp_path, missing))
    assert without.collection_resolution["unavailable_recommended"] == ["linux-triage:autoruns"]
    assert without.collection_resolution["status"] == "degraded"
    disk = build_request(build_plan(tmp_path, profile, target="mapped-disk"))
    assert AUTORUNS not in disk.requested_artifacts
    assert "autoruns" in disk.collection_resolution["not_applicable"]
    assert disk.collection_resolution["status"] == "ready"


def test_standard_disk_uses_file_backed_sources_with_scoped_arguments(tmp_path, profile):
    plan = build_plan(tmp_path, profile, target="mapped-disk", mode="standard")
    request = build_request(plan)
    specs = {spec.artifact: spec.env for spec in request.expected_specs}
    assert set(specs) == {"Linux.Sys.Users", "Linux.Sys.Groups", "Linux.Sys.LastUserLogin",
                          "Linux.Ssh.AuthorizedKeys", "Linux.Sys.BashHistory", "Linux.Users.InteractiveUsers",
                          "Linux.Sys.SUID", "Linux.Sys.LogHunter"}
    loghunters = {s.label: s.env["TargetFiles"] for s in request.expected_specs if s.artifact == "Linux.Sys.LogHunter"}
    assert set(loghunters) == {f"Linux.Sys.LogHunter[disk_{name}]" for name in ("identity", "sudoers", "cron", "systemd")}
    assert len(set(loghunters.values())) == 4
    assert specs["Linux.Ssh.AuthorizedKeys"] == {
        "AlsoUpload": "N", "sshKeyFilesGlob": "/{root,home/*}/.ssh/authorized_keys*"
    }
    assert {"identity", "root_users", "cron", "autoruns"} <= set(request.collection_resolution["not_applicable"])


def test_historical_autoruns_compiled_root_cannot_be_reused():
    expected = requests.build_request(None, [AUTORUNS], []).expected_specs[0]
    flow = requests.FlowRecord("F.disk", "FINISHED", 100, "", "", None, [], [expected],
                               compiled_collector_args=[{"env": [{"key": "Root", "value": "/mnt"}]}])
    assert not requests.flow_matches_spec(flow, expected)
    assert not requests.effective_argument_validation(expected, flow)["validated"]
    assert not requests.new_submission_candidates([flow], expected, set())
    history = requests.select_matching_flow_for_spec(Mock(), CLIENT.client_id, expected, flows=[flow])
    assert history["selected_flow"] is None
    assert "compiled Root" in history["near_match_mismatches"][0]["mismatches"][0]


def test_saved_autoruns_with_disk_root_blocks_review(tmp_path, monkeypatch):
    monkeypatch.setattr(requests, "CASE_ROOT", tmp_path)
    request = requests.build_request(None, [AUTORUNS], [])
    request_id = requests.request_id_for_request(request)
    requests.write_state("IR1234", CLIENT.hostname, {
        "hostname": CLIENT.hostname, "client_id": CLIENT.client_id, "request_id": request_id,
        "target_collection_type": request.target_collection_type, "requested_artifacts": [AUTORUNS],
        "expected_spec_arguments": requests.serialize_specs(request.expected_specs),
        "artifact_flows": {AUTORUNS: {"flow_id": "F.disk"}},
    })
    api = Mock()
    api.query.return_value = [{"client_id": CLIENT.client_id, "Hostname": CLIENT.hostname}]
    api.query_file.return_value = [{
        "session_id": "F.disk", "state": "FINISHED", "RequestedArtifacts": [AUTORUNS],
        "CompiledCollectorArgsJson": json.dumps([{"env": [{"key": "Root", "value": "/mnt"}]}]),
    }]
    with pytest.raises(RuntimeError, match="compiled Root"):
        requests.status_payload(api, "IR1234", CLIENT.hostname, request_id)


@pytest.mark.parametrize("options", [
    ["--artifact", "Linux.Sys.Users"], ["--bundle", "ir-fast-live"], ["--target-mode", "live"],
    ["--env", "Root=/mnt"], ["--date-after", "2026-08-01T01:00:00Z"], ["--analysis-input", "flag=Y"],
])
def test_reject_overrides(tmp_path, options):
    with pytest.raises(RuntimeError, match="--linux-plan cannot"):
        build_request(tmp_path / "unused", *options)


def test_revalidate_linux_inventory_before_work(tmp_path, profile, monkeypatch):
    request = build_request(build_plan(tmp_path, profile), command="ensure")
    api = Mock(org_id="root")
    guard = Mock()
    monkeypatch.setattr("vraptor.linux_target.validate_host", guard)
    api.query.return_value = [{**row, "parameter_names": []} for row in profile.values()]
    with pytest.raises(RuntimeError, match="missing parameters"):
        requests.ensure_collection(api, "IR1234", CLIENT.hostname, request, 30, False, client=CLIENT)
    assert guard.call_args.kwargs["target_mode"] == "live"
    api.query_file.assert_not_called()
    with pytest.raises(RuntimeError, match="does not belong"):
        requests.check_collection(api, "OTHER", CLIENT.hostname, request, client=CLIENT)
    request.collection_resolution["linux_plan"]["inventory_binding"] = {
        "org_id": "other", "api_client_fingerprint": "sha256:" + "a" * 64,
    }
    with pytest.raises(RuntimeError, match="different server"):
        requests.plan_collection(api, "IR1234", CLIENT.hostname, request, client=CLIENT)


def test_live_request_reuses_existing_flows_and_checks_autoruns_before_submission(tmp_path, profile, monkeypatch):
    request = build_request(build_plan(tmp_path, profile, "--include-optional", "live_process"))
    assert request.urgent_artifacts == ["Linux.Sys.Pslist"]
    api = Mock(org_id="root", server_identity="lab")
    monkeypatch.setattr("vraptor.linux_target._readiness", lambda *_: {"mode": "live_remote"})

    def query(vql, env, **kwargs):
        if "FROM clients()" in vql:
            return [{"client_id": env["ClientId"], "Hostname": CLIENT.hostname, "OSType": "Linux", "Machine": "amd64"}]
        assert "FROM artifact_definitions()" in vql
        return [profile[name] for name in json.loads(env["Artifacts"])]

    api.query.side_effect = query
    flows = {}
    for spec in request.expected_specs:
        state = "RUNNING" if spec.urgent else "FINISHED"
        flows[spec.artifact] = requests.FlowRecord("F." + spec.label, state, 0, "", "", None, [], [spec])
    inventory = [flow for name, flow in flows.items() if name != AUTORUNS]
    monkeypatch.setattr(requests, "get_all_flows", lambda *_: inventory)
    monkeypatch.setattr(requests, "get_flow", lambda *_: flows[AUTORUNS])

    def query_file(path, env, **kwargs):
        if path == "list_artifact_availability.vql":
            return list(profile.values())
        assert path == "queue_collect_client.vql"
        assert json.loads(env["Artifacts"]) == [AUTORUNS]
        assert json.loads(env["Spec"])[AUTORUNS] == flows[AUTORUNS].requested_specs[0].env
        inventory.append(flows[AUTORUNS])
        return [{"flow_id": flows[AUTORUNS].session_id}]

    api.query_file.side_effect = query_file
    result = requests.ensure_collection(api, "IR1234", CLIENT.hostname, request, 30, False, client=CLIENT)
    assert result["action"] == "reused_and_queued_flows"
    assert any(c.args[1].get("Artifacts") == json.dumps([AUTORUNS]) for c in api.query.call_args_list)
    repeat = requests.ensure_collection(api, "IR1234", CLIENT.hostname, request, 30, False, client=CLIENT)
    assert repeat["action"] == "reused_existing_flows"
    assert len([c for c in api.query_file.call_args_list if c.args[0] == "queue_collect_client.vql"]) == 1


def test_remap_before_explicit_autoruns_write_blocks_queue(tmp_path, profile, monkeypatch):
    request = requests.build_request(None, [AUTORUNS], [])
    api = Mock(org_id="root", server_identity="lab")
    monkeypatch.setattr("vraptor.linux_target._readiness", lambda *_: {"mode": "live_remote"})
    monkeypatch.setattr(requests, "get_all_flows", lambda *_: [])
    api.query_file.return_value = [profile[AUTORUNS]]
    row = {"client_id": CLIENT.client_id, "Hostname": CLIENT.hostname, "OSType": "Linux", "Machine": "amd64"}
    api.query.side_effect = [[row], [profile[AUTORUNS]], [{**row, "Labels": ["mapped-disk"]}]]
    with pytest.raises(RuntimeError, match="mapped client"):
        requests.queue_collection(api, "IR1234", CLIENT.hostname, request, 30, client=CLIENT)
    assert [c.args[0] for c in api.query_file.call_args_list] == ["list_artifact_availability.vql"]
    assert not any(p.exists() for p in requests.pending_submission_paths("IR1234", CLIENT.hostname, CLIENT, request).values())
