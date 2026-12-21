"""Exercise Linux group first review and late results through the normal coordinator."""
from contextlib import nullcontext
import json
import shlex

import pytest

import test_hunt_monitor_replay as replay
from vraptor.hunt import command, monitor, monitor_output


class LinuxServer(replay.ReplayServer):
    label = "linux-lab"
    description = "IR-test Linux triage"
    hashes = "Y"
    sources = ()

    def add_flow(self, hunt, client, **kwargs):
        super().add_flow(hunt, client, **kwargs)
        if self.sources and hunt == "H.A":
            self.hunts[hunt].inventory[-1]["Flow"]["artifacts_with_results"] = [self.sources[client % 2]]

    def query(self, vql, env=None, **kwargs):
        rows = super().query(vql, env, **kwargs)
        if "FROM hunts(hunt_id=HuntId)" in vql:
            rows[0].update(hunt_description=self.description, condition={"labels": {"label": [self.label]}})
            start = rows[0]["start_request"]
            artifact, = start["artifacts"]
            spec = {"artifact": artifact}
            start["specs"] = [spec]
            if artifact == "Linux.Sysinternals.Autoruns":
                params = [{"key": "All", "value": "Y"}, {"key": "CalculateHashes", "value": self.hashes}]
                spec["parameters"] = {"env": params}
                start["compiled_collector_args"] = [{
                    "env": params,
                    "Query": [{"Name": artifact, "VQL": "SELECT All, CalculateHashes FROM scope()"}],
                }]
                if self.sources:
                    rows[0]["artifact_sources"] = list(self.sources)
        return rows

    def query_batches_with_metadata(self, vql, env=None, **kwargs):
        if "SourcesJson" in (env or {}) and json.loads(env["SourcesJson"])[0]["ArtifactName"] in self.sources:
            return self.hunts["H.A"].query_batches_with_metadata(vql, env, **kwargs)
        return super().query_batches_with_metadata(vql, env, **kwargs)


@pytest.fixture
def group(tmp_path, monkeypatch):
    server = LinuxServer()
    fixture = replay.streaming.FlowAnalysisTest()
    api_file = tmp_path / "fixture.yaml"
    api_file.touch()
    monkeypatch.setattr(command, "validate_live_engagement", lambda args: None)
    monkeypatch.setattr(command, "VeloApiClient", lambda *_args, **_kw: nullcontext(server))
    monkeypatch.setattr(command, "resolve_agent_execution", fixture.spec)
    monkeypatch.setattr(command, "retry_missing_clients", lambda *_a, **_kw: pytest.fail("Unexpected retry"))
    monkeypatch.setattr(replay.coordinator, "execute_streaming_chunks_async", fixture.accepted_streaming_chunks)
    monkeypatch.setattr(replay.coordinator, "_synthesize_transient_results", fixture.accepted_synthesis)
    question = "Check startup registrations"
    roots = {}
    members = []
    for hunt, count in (("H.A", 5), ("H.B", 3)):
        artifact = replay.ARTIFACTS[hunt]
        env = ["All=Y", "CalculateHashes=Y"] if hunt == "H.A" else []
        request = command.collection.build_request(None, [artifact], env)
        members.append({"artifact": artifact, "hunt_id": hunt,
                        "request_signature": command.generic.request_signature(request, "linux", [server.label], [])})
        server.hunts[hunt] = replay.streaming.FakeFlowApi([], {})
        for index in range(4 if hunt == "H.A" else 1):
            server.add_flow(hunt, index, rows=2)
        root = tmp_path / replay.CASE / "hunts" / hunt
        root.mkdir(parents=True)
        roots[hunt] = root
        (root / "state.json").write_text(json.dumps({
            "hunt_id": hunt, "investigation_id": replay.CASE, "question": question,
        }))
        (root / "baseline-targets.json").write_text(json.dumps({
            "hunt_id": hunt, "investigation_id": replay.CASE, "target_count": count,
            "targets": [{"client_id": f"C.{i}"} for i in range(count)],
        }))
    manifest = command.write_group_manifest(
        case_root=tmp_path, investigation_id=replay.CASE, group="pilot", profile="linux-triage",
        hunts=members,
        question=question, response_depth="deep",
        linux_scope={"target_os": "linux", "server_identity": server.server_identity, "org_id": server.org_id,
                     "linux_live_label": server.label},
    )
    argv = ["monitor", "--id", replay.CASE, "--case-root", str(tmp_path), "--api-client", str(api_file),
            "--group", "pilot", "--timeout-seconds", "0"]
    return server, argv, manifest, roots


def run(argv):
    return monitor.command_monitor(command.parse_args(argv), command)


def test_first_review_uses_group_scope_then_only_reviews_late_rows(group, monkeypatch):
    server, argv, manifest, roots = group
    observed = replay.run_child_in_process(monkeypatch)
    assert run(argv)["hunts"][0]["review"]["status"] == "full_review_required"
    assert run([*argv, "--status-only"])["hunts"][0]["review"]["status"] == "full_review_required"
    assert not observed
    first = run([*argv, "--initial-review"])
    assert first["hunts"][0]["review"]["accepted_rows"] == 8
    assert first["hunts"][1]["review"]["status"] == "waiting_for_initial_review"
    assert len(observed) == 1
    checkpoint = json.loads((roots["H.A"] / "analysis" / "hunt-analysis-state.json").read_text())
    assert checkpoint["inventory"]["source_positions"]["question"] == "Check startup registrations"
    assert checkpoint["response_depth"] == "deep"
    resume = shlex.split(first["resume_command"])[2:]
    assert "--initial-review" in resume
    assert run(resume)["hunts"][0]["review"]["status"] == "up_to_date"
    assert len(observed) == 1
    server.add_flow("H.A", 4, rows=1)
    server.add_flow("H.B", 1, rows=2)
    server.add_flow("H.B", 2, rows=2)
    later = run(resume)
    assert [hunt["review"]["accepted_rows"] for hunt in later["hunts"]] == [9, 6]
    assert sorted(record["analyses"][0]["reviewed_row_count"] for record in observed) == [1, 6, 8]
    updated = json.loads(manifest.read_text())
    updated["hunts"].pop()
    manifest.write_text(json.dumps(updated))
    with pytest.raises(ValueError, match="changed since monitor handoff"):
        run(resume)


def test_multisource_group_update_expands_the_native_artifact_only_once(group, monkeypatch):
    server, argv, _, roots = group
    server.sources = tuple(f"{replay.ARTIFACTS['H.A']}/{suffix}" for suffix in ("Startup", "Services"))
    server.hunts["H.A"] = replay.streaming.FakeFlowApi([], {})
    for index in range(4):
        server.add_flow("H.A", index, rows=2)
    observed = replay.run_child_in_process(monkeypatch)
    first = run([*argv, "--initial-review"])
    assert first["hunts"][0]["review"]["accepted_rows"] == 8
    checkpoint = json.loads((roots["H.A"] / "analysis" / "hunt-analysis-state.json").read_text())
    assert set(checkpoint["inventory"]["source_positions"]["selected_artifacts"]) == set(server.sources)
    server.add_flow("H.A", 4, rows=1)
    assert run(argv)["hunts"][0]["review"]["accepted_rows"] == 9
    assert run(argv)["hunts"][0]["review"]["status"] == "up_to_date"
    assert [record["analyses"][0]["reviewed_row_count"] for record in observed] == [8, 1]


def test_refuse_changed_native_scope_and_preparation_only(group, monkeypatch):
    server, argv, _, roots = group
    monkeypatch.setattr(monitor, "dispatch_update", lambda *_: pytest.fail("Unexpected review"))
    with pytest.raises(ValueError, match="--status-only"):
        run([*argv, "--initial-review", "--status-only"])
    server.label = "other-lab"
    assert run([*argv, "--initial-review"])["hunts"][0]["review"]["status"] == "scope_mismatch"
    server.label = "linux-lab"
    prepared = roots["H.A"] / "analysis"
    prepared.mkdir()
    (prepared / "analysis-preparation.json").write_text("{}")
    assert run([*argv, "--initial-review"])["hunts"][0]["review"]["status"] == "full_review_required"
    server.org_id = "another-org"
    with pytest.raises(ValueError, match="server or organization"):
        run([*argv, "--initial-review"])


def test_ordinary_monitor_holds_late_rows_after_linux_scope_drift(group, monkeypatch):
    server, argv, manifest, _ = group
    observed = replay.run_child_in_process(monkeypatch)
    run([*argv, "--initial-review"])
    server.add_flow("H.A", 4, rows=1)
    server.label = "other-lab"
    assert run(argv)["hunts"][0]["review"]["status"] == "scope_mismatch"
    server.label = "linux-lab"
    server.description = f"Linux triage dfir-group={replay.CASE}"
    assert run(argv)["hunts"][0]["review"]["status"] == "scope_mismatch"
    server.description = LinuxServer.description
    server.hashes = "N"
    assert run(argv)["hunts"][0]["review"]["status"] == "scope_mismatch"
    server.hashes = "Y"
    data = json.loads(manifest.read_text())
    data["question"] = "Investigate another topic"
    manifest.write_text(json.dumps(data))
    review = run(argv)["hunts"][0]["review"]
    assert review["status"] == "scope_mismatch" and "questions" in review["reason"]
    assert len(observed) == 1


def test_group_gaps_survive_status_only_monitor(group):
    _, argv, manifest, _ = group
    data = json.loads(manifest.read_text())
    data.update(pending_artifacts=["Linux.Sys.Groups"], inventory_gaps={"Linux.Sys.Services": "not available"})
    manifest.write_text(json.dumps(data))
    status = run([*argv, "--status-only"])
    assert monitor_output.exit_code(status, status_only=True) == 2
    rendered = monitor_output.render(status)
    assert "Linux.Sys.Groups" in rendered and "Linux.Sys.Services" in rendered


def test_restart_cannot_repeat_failed_initial_analysis(group, monkeypatch):
    _, argv, _, _ = group
    calls = []

    def failed(child, *_):
        calls.append(child)
        return {"status": "review_failed", "exit_code": 1}

    monkeypatch.setattr(monitor, "dispatch_update", failed)
    first = run([*argv, "--initial-review"])
    assert first["hunts"][0]["review"]["status"] == "review_failed"
    resumed = run(shlex.split(first["resume_command"])[2:])
    held = resumed["hunts"][0]["review"]
    assert len(calls) == 1 and held["status"] == "initial_review_held"
    assert shlex.split(held["command"]) == ["vraptor", *calls[0]]
    assert calls[0][:3] == ["analyze", "--hunt-id", "H.A"] and "--update" not in calls[0]
