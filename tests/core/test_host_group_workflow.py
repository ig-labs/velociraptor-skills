"""Replay one Windows policy request through the public CLI with offline native flows."""
from __future__ import annotations

from collections import Counter
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import re
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from group_analyst_fixture import successful
from test_core_collection_analysis_cli import execution_spec
from vraptor import cli
from vraptor.analyze import command as host


SERVICES = "Windows.System.Services"
TASKS = "Windows.System.TaskScheduler"
STARTUP = "Windows.Sys.StartupItems"
ARTIFACTS = (SERVICES, TASKS, STARTUP)
PILOT = (*ARTIFACTS, "Windows.Detection.Amcache", "Windows.Forensics.Prefetch")
FLOW_IDS = {name: f"F.fixture{index}" for index, name in enumerate(PILOT)}
CLIENT = "C.f1a"
HOSTNAME = "fixture-windows"
ENGAGEMENT = "fixture-group"
SCOPE = ["--collection-group", "persistence-state", "--target-mode", "live"]


class HostReplay:
    """Synthetic native transport and deterministic analyst. All state I/O is real."""

    org_id = "root"
    server_identity = "synthetic-server-a"

    def __init__(self, root, inventory=ARTIFACTS):
        self.root = root
        self.inventory = inventory
        self.ready = set(inventory)
        self.components = {name: [name] for name in inventory}
        self.reads = []
        self.calls = []
        self.watches = 0
        self.early_report = ""
        self.report_accepted = Event()
        self.hold_sibling = False
        self.wait_for_specialist = False
        self.report_candidates = False

    def flow_row(self, artifact):
        finished = artifact in self.ready
        return {
            "session_id": FLOW_IDS[artifact],
            "state": "FINISHED" if finished else "RUNNING",
            "RequestedArtifacts": [artifact],
            "RequestSpecsJson": json.dumps([{"artifact": artifact}]),
            "artifacts_with_results": self.components[artifact] if finished else [],
            "total_collected_rows": len(self.components[artifact]) if finished else 0,
        }

    def query_file(self, name, env, **kwargs):
        if name == "list_artifact_availability.vql":
            return [{"name": a} for a in self.inventory if a in json.loads(env["Artifacts"])]
        if name in {"list_flows.vql", "get_flow.vql"}:
            assert env["client_id"] == CLIENT
            owned = json.loads(env["flow_ids"]) if "flow_ids" in env else FLOW_IDS.values()
            return [self.flow_row(a) for a in self.inventory if FLOW_IDS[a] in owned]
        if name == "watch_flow_completions.vql":
            self.watches += 1
            if self.watches == 1:
                self.ready.update([SERVICES, TASKS])
                return [{"ClientId": CLIENT, "FlowId": FLOW_IDS[SERVICES]}]
            if self.hold_sibling:
                self.report_accepted.wait(timeout=3)
            self.ready.update(self.inventory)
            return [{"ClientId": CLIENT, "FlowId": FLOW_IDS[STARTUP]}]
        if name == "export_source.vql":
            component = env["ArtifactName"]
            artifact = component.split("/", 1)[0]
            assert component in self.components[artifact]
            assert (env["ClientId"], env["FlowId"]) == (CLIENT, FLOW_IDS[artifact])
            assert artifact in self.ready
            self.reads.append(component)
            path = r"C:\ProgramData\Fixture\test.exe"
            if artifact == SERVICES:
                return [{"Name": "FixtureService", "PathName": path, "AbsoluteExePath": path}]
            if artifact == TASKS:
                return [{"TaskName": "FixtureTask", "Command": path}]
            return [{"Name": artifact, "Path": path}]
        raise AssertionError(f"Unexpected transport call {name!r}")

    def close(self):
        pass

    def run(self, task, **kwargs):
        stage = task.metadata["stage"]
        self.calls.append(stage)
        if stage == "triage":
            assert not self.report_candidates
            return successful(task, "END")
        if stage == "chunk":
            chunk = task.metadata["chunk"]
            if self.report_candidates and chunk["artifact"] in (SERVICES, TASKS):
                source, = task.metadata["source_aliases"]
                return successful(task, (
                    f"RESULT\tfindings\nFINDING\tF1\tmedium\tPersistence\tFixture configuration in {chunk['artifact']}.\n"
                    f"EVIDENCE\tF1\t{source}-R1\nEND"))
            return successful(task, "RESULT\tno_reportable_findings\nEND")
        if self.report_candidates and stage in ("group-specialist", "host-synthesis"):
            return successful(task, self.review_output(task))
        assert stage == "host-synthesis"
        return successful(task, (
            "ANSWER\nNo reportable findings were identified.\nFINDINGS\nNone.\n"
            "RELEVANT_CONTEXT\nNone.\nLIMITATIONS\nNone.\nFOLLOW_UP\nNone.\nDISPOSITIONS\nNone.\nEND"
        ))

    def review_output(self, task):
        # Use the candidates and native row aliases actually sent to this specialist.
        candidates = re.findall(r"^EVIDENCE\t(A\d+:F\d+)\t(S\d+-R\d+)$", task.prompt, re.M)
        assert len(candidates) == 2
        lines = ["ANSWER", "A service and task reference the same executable.", "FINDINGS",
                 "FINDING\tM1\tmedium\tPersistence\tService and task reference the same full executable path."]
        dispositions = []
        for candidate, ref in candidates:
            lines.append(f"EVIDENCE\tM1\t{ref}")
            dispositions.append(f"DISPOSITION\t{candidate}\tsupported_finding\tM1\t{ref}\tFull path agrees.")
        return "\n".join([*lines, "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "None.",
                           "FOLLOW_UP", "None.", "DISPOSITIONS", *dispositions, "END"])

    def invoke(self, *args, expected_exit=0):
        context = SimpleNamespace(case_root=self.root, engagement_id=ENGAGEMENT,
                                  server_profile="fixture", api_client=self.root / "mock.yaml",
                                  state_path=self.root / "engagement.json")
        client = host.collection.ClientRecord(CLIENT, HOSTNAME, "", "client_id", CLIENT)
        stdout, stderr = StringIO(), StringIO()
        real_publish = host.publish_report

        def publish(path, report):
            real_publish(path, report)
            if self.hold_sibling and STARTUP not in self.ready:
                if "--group-review" in args:
                    visible = report.partition("### persistence-state")[2]
                else:
                    visible = report
                specialists_ready = not self.wait_for_specialist or "records share" in report
                if specialists_ready and all(f"Fixture configuration in {a}" in visible for a in (SERVICES, TASKS)):
                    self.early_report = report
                    self.report_accepted.set()

        with (
            patch.object(host.engagement_context, "resolve", return_value=context),
            patch.object(host, "VeloApiClient", return_value=nullcontext(self)),
            patch.object(host.collection, "CASE_ROOT", self.root),
            patch.object(host.collection, "get_client_by_id", return_value=client),
            patch.object(host, "resolve_agent_execution", return_value=execution_spec(
                enabled=True, provider="openai", model="gpt-5.6-luna", reasoning_effort="high",
                timeout_seconds=600, max_retries=2, max_concurrency=1)),
            patch.object(host, "create_agent_runner", return_value=self),
            patch.object(host, "publish_report", side_effect=publish),
            redirect_stdout(stdout), redirect_stderr(stderr),
        ):
            code = cli.main(["collect", "analyze", "--id", ENGAGEMENT, "--client", CLIENT,
                             "--case-root", str(self.root), "--format", "json", "--no-progress",
                             "--no-autoruns-golden", *args])
        assert code == expected_exit, stderr.getvalue() + stdout.getvalue()
        if expected_exit == 1:
            assert not stdout.getvalue()
            return stderr.getvalue()
        return json.loads(stdout.getvalue())


@pytest.mark.usefixtures("legacy_analysis")
def test_progress_replays_one_completion_burst_without_extra_analyst_calls(tmp_path):
    scope = [*SCOPE, "--collection-group", "execution-history"]
    baseline = HostReplay(tmp_path / "baseline", PILOT)
    baseline.ready.clear()
    baseline.hold_sibling = baseline.report_candidates = True
    original = baseline.invoke(*scope)
    assert "group_progress" not in original

    replay = HostReplay(tmp_path / "progress", PILOT)
    replay.ready.clear()
    replay.hold_sibling = replay.report_candidates = True
    result = replay.invoke(*scope, "--group-review", "progress")

    assert replay.report_accepted.is_set() and replay.watches == 2
    assert "persistence-state" in replay.early_report
    assert all(f"Fixture configuration in {a}" in replay.early_report for a in (SERVICES, TASKS))
    assert STARTUP in replay.early_report
    assert "persistence-state" in Path(result["host_report_file"]).read_text()
    assert [g["group"] for g in result["group_progress"]["groups"]] == ["persistence-state", "execution-history"]
    assert Counter(replay.reads) == Counter(baseline.reads) == Counter(PILOT)
    assert Counter(replay.calls) == Counter(baseline.calls) == {"chunk": 5, "host-synthesis": 1}
    assert result["analysis_result"]["finding_count"] == original["analysis_result"]["finding_count"] == 1


@pytest.mark.parametrize(("mode", "review"), [("--skip-ai", "specialist"), ("--plan-only", "progress")])
def test_preparation_exposes_group_without_analyst_calls(tmp_path, mode, review):
    replay = HostReplay(tmp_path)
    result = replay.invoke(*SCOPE, "--group-review", review, mode)
    assert [g["group"] for g in result["group_progress"]["groups"]] == ["persistence-state"]
    assert replay.calls == []


def test_deadline_resume_reuses_exact_request_and_group_mode(tmp_path):
    replay = HostReplay(tmp_path)
    replay.ready = {SERVICES, TASKS}
    partial = replay.invoke(*SCOPE, "--group-review", "progress", "--poll-timeout-seconds", "0",
                            expected_exit=2)
    assert partial["status"] == "partial"
    assert FLOW_IDS[STARTUP] in json.dumps(partial)
    replay.ready.add(STARTUP)
    with patch.object(host.collection, "ensure_collection", side_effect=AssertionError("Unexpected new request")):
        resumed = replay.invoke("--request-id", partial["request_id"])
    assert resumed["request_id"] == partial["request_id"]
    assert resumed["collection_action"] == "resumed_saved_request"
    assert [g["group"] for g in resumed["group_progress"]["groups"]] == ["persistence-state"]
    assert Counter(replay.reads) == Counter(ARTIFACTS)
    assert Counter(replay.calls) == {"triage": 3, "host-synthesis": 1}


def test_named_sources_are_kept_distinct_in_group_progress(tmp_path):
    replay = HostReplay(tmp_path)
    named = [f"{TASKS}/{name}" for name in ("Tasks", "Actions")]
    replay.components[TASKS] = named
    result = replay.invoke(*SCOPE, "--group-review", "progress", "--skip-ai")
    group, = result["group_progress"]["groups"]
    member, = [m for m in group["members"] if m.get("selected_artifact") == TASKS]
    assert member["flow_id"] == FLOW_IDS[TASKS]
    assert sorted(member["result_components"]) == sorted(named)
    assert Counter(replay.reads) == Counter([SERVICES, STARTUP, *named])
    assert len({component["source_alias"] for component in member["component_outcomes"]}) == 2


@pytest.mark.usefixtures("legacy_analysis")
def test_caller_only_review_keeps_candidates_without_invoking_specialist(tmp_path):
    replay = HostReplay(tmp_path)
    replay.report_candidates = True
    result = replay.invoke(*SCOPE, "--group-review", "specialist", "--synthesis", "none")
    assert "group_progress" in result
    assert Counter(replay.calls) == {"chunk": 3}


@pytest.mark.usefixtures("legacy_analysis")
def test_specialist_correlates_two_native_candidates_with_single_worker(tmp_path):
    replay = HostReplay(tmp_path)
    replay.ready.clear()
    replay.hold_sibling = replay.wait_for_specialist = replay.report_candidates = True
    result = replay.invoke(*SCOPE, "--group-review", "specialist")
    assert replay.report_accepted.is_set()
    assert "records share" in replay.early_report
    assert replay.calls.count("group-specialist") == 1
    assert replay.calls.count("host-synthesis") == 1
    review = result["group_reviews"]["persistence-state"]
    assert all(FLOW_IDS[a] in json.dumps(review) for a in (SERVICES, TASKS))
    before_resume = (Counter(replay.reads), Counter(replay.calls))
    resumed = replay.invoke("--request-id", result["request_id"])
    assert resumed["group_reviews"] == result["group_reviews"]
    assert (Counter(replay.reads), Counter(replay.calls)) == before_resume


@pytest.mark.usefixtures("legacy_analysis")
def test_progress_mode_preserves_accepted_specialist_review_for_resume(tmp_path):
    replay = HostReplay(tmp_path)
    replay.report_candidates = True
    original = replay.invoke(*SCOPE, "--group-review", "specialist")
    request = ("--request-id", original["request_id"])
    read_count = Counter(replay.reads)
    specialist_calls = replay.calls.count("group-specialist")
    assert specialist_calls == 1
    progress = replay.invoke(*request, "--group-review", "progress")
    assert "group_reviews" not in progress
    resumed = replay.invoke(*request, "--group-review", "specialist")
    assert resumed["group_reviews"] == original["group_reviews"]
    assert replay.calls.count("group-specialist") == specialist_calls
    assert Counter(replay.reads) == read_count


@pytest.mark.parametrize("mode", ["--plan-only", "--skip-ai"])
@pytest.mark.parametrize("pending", [False, True], ids=["settled", "deadline"])
def test_group_preparation_preserves_completed_host_report(tmp_path, mode, pending):
    replay = HostReplay(tmp_path)
    previous = replay.invoke("--artifact", SERVICES)
    final_report = Path(previous["host_report_file"])
    before = final_report.read_bytes()
    prior_calls = list(replay.calls)

    if pending:
        replay.ready.remove(STARTUP)
    prepared = replay.invoke(*SCOPE, "--group-review", "progress", mode,
                             "--poll-timeout-seconds", "0", expected_exit=2 if pending else 0)
    group_report = Path(prepared["group_report_file"])
    assert group_report.name == "group-preparation.md"
    assert group_report.parent == host.analysis_paths(
        case_root=tmp_path, investigation_id=ENGAGEMENT, hostname=HOSTNAME,
        request_id=prepared["request_id"],
    )["request_dir"]
    assert "persistence-state" in group_report.read_text()
    assert final_report.read_bytes() == before
    assert replay.calls == prior_calls

@pytest.mark.parametrize("overrides", [[], ["--group-review", "off"]])
def test_wrong_server_resume_leaves_request_and_analysis_untouched(tmp_path, overrides):
    first = HostReplay(tmp_path)
    first.ready = {SERVICES, TASKS}
    partial = first.invoke(*SCOPE, "--group-review", "progress", "--poll-timeout-seconds", "0",
                           expected_exit=2)
    request_dir = Path(partial["partial_checkpoint_file"]).parent.parent
    before = {p: p.read_bytes() for p in request_dir.rglob("*") if p.is_file()}
    other = HostReplay(tmp_path)
    other.server_identity = "synthetic-server-b"
    with (
        patch.object(host.collection, "resolve_cli_collection_target", side_effect=AssertionError("wrong server client lookup")),
        patch.object(other, "query_file", side_effect=AssertionError("wrong server flow query")),
    ):
        error = other.invoke("--request-id", partial["request_id"], *overrides, expected_exit=1)
    assert "different Velociraptor server" in error
    assert other.reads == other.calls == []
    assert before == {p: p.read_bytes() for p in request_dir.rglob("*") if p.is_file()}


def test_rotated_client_credential_can_resume_same_authenticated_server(tmp_path):
    api = HostReplay(tmp_path)
    config = tmp_path / "fixture.yaml"
    config.write_text("synthetic-client-credential-one")
    api.api_config = config
    api.ready = {SERVICES, TASKS}
    partial = api.invoke(*SCOPE, "--group-review", "progress", "--poll-timeout-seconds", "0", expected_exit=2)
    config.write_text("synthetic-client-credential-two")
    api.ready.add(STARTUP)
    result = api.invoke("--request-id", partial["request_id"])
    assert result["status"] == "complete"
    assert result["request_id"] == partial["request_id"]
