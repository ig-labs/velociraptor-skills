"""Exercise stage-specific cache reuse through the host analysis coordinator."""

import asyncio
import csv
import io
import json
from collections import Counter
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import test_collection_analysis_runtime as fixtures
from vraptor.agent import factory
from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet
from vraptor.agent.runtime import ApiAgentRunner
from vraptor.analyze import command, triage_mode
from vraptor.paths import repository_environment


def host_runner(tmp_path, monkeypatch, row_count, *, api=None, time_after=""):
    rows = [{"When": str(i), "Command": "fixture process " * 32} for i in range(row_count)]
    observation = fixtures.payload(rows=len(rows))
    observation.update(target_collection_type="triage", all_artifacts_expected_complete=True)
    profiles = fixtures.profiles(1)
    if time_after:
        profiles["Artifact.0"]["review"]["time_filter"] = {
            "default_roles": ["event"],
            "roles": {"event": {"semantics": "event time", "expressions": ["When"]}},
        }
    policy = command.artifact_policy.build_artifact_policy(profiles=profiles)
    budget_env = repository_environment(tmp_path, process_environment={"AI_SKILLS_MAX_ANALYSIS_ITEM_TOKENS": "140"})
    api = api or SimpleNamespace(query_file=lambda *_args, **_kwargs: rows)
    calls = []
    reject_assessment = False

    async def answer(runner, task, **_kwargs):
        stage = task.metadata["stage"]
        model = runner.adapter.model
        calls.append((stage, model))
        if stage == "chunk":
            output = fixtures.chunk_output(task)
        elif stage == "triage":
            evidence = task.prompt.split("--- CSV EVIDENCE START ---\n")[1].split("--- CSV EVIDENCE END ---")[0]
            source_ref = next(csv.DictReader(io.StringIO(evidence)))["_SourceRef"]
            output = f"SUSPICIOUS\t{source_ref}\tUnusual fixture process.\nEND"
        elif stage == "assessment":
            source_ref, = task.metadata["assessment_refs"]
            output = f"RESULT\tno_reportable_findings\nDISMISS\t{source_ref}\tConfirmed fixture process.\nEND"
            if reject_assessment:
                output = "END"
        else:
            # Changed assessments reach the real synthesis-input fingerprint.
            output = fixtures.synthesis_output(task).replace(
                "No reportable findings were identified.", f"No findings reported by {model}."
            )
        return fixtures.successful(task, output)

    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(command, "start_collection", lambda *_args, **_kwargs: (
        observation["hostname"], observation, "resumed_saved_request", None
    ))
    monkeypatch.setattr(factory, "adapter_for", lambda execution, **_kwargs: execution)
    monkeypatch.setattr(ApiAgentRunner, "run", answer)

    def run(triage="triage", assessment="assessment", synthesis="summary", planner="planner", *,
            routed=True, mode="full", reset=False, retry=False, fail_assessment=False):
        nonlocal reject_assessment
        reject_assessment = fail_assessment
        routes = {
            route: ResolvedAgentExecution(ResolvedAgentRoute(
                "openai", model, "responses", execution_profile=model,
            ))
            for route, model in {
                "high-volume": triage, "reasoning": assessment,
                "synthesis": synthesis, "planner": planner,
            }.items()
        }
        default = routes["high-volume"]
        spec = replace(default, route_set=RouteSet(default, routes, configured=True, budget_environment=budget_env))
        monkeypatch.setattr(command, "resolve_agent_execution", lambda: spec if routed else default)
        args = command.build_parser().parse_args([
            "--id", observation["investigation_id"], "--client", observation["client_id"],
            "--request-id", observation["request_id"], "--synthesis", mode, "--no-autoruns-golden",
            *(["--time-after", time_after] if time_after else []),
            *(["--reset-artifact", "Artifact.0"] if reset else []),
            *(["--retry-failed"] if retry else []),
        ])
        calls.clear()
        result = asyncio.run(command.run_analysis_async(api, args, policy=policy, limits=fixtures.TEST_LIMITS))
        if fail_assessment:
            assert result["status"] in {"failed", "complete_with_failures"}
        else:
            assert result["status"] == "complete", result["analysis_result"]
        if triage_mode.enabled():
            assert result["analysis_contract"] == triage_mode.P2
            checkpoint = json.loads(Path(result["request_checkpoint_file"]).read_text())
            assert checkpoint["analysis_contract"] == triage_mode.P2
            assert command.host_analysis_state.request_checkpoint_valid(checkpoint)
        return Counter(calls)
    return run, observation


@pytest.mark.usefixtures("legacy_analysis")
def test_routed_host_reuses_only_matching_stages(tmp_path, monkeypatch):
    run, _ = host_runner(tmp_path, monkeypatch, 4)
    first = run()
    chunks = first["chunk", "triage"]
    assert chunks > 1
    assert first == {("chunk", "triage"): chunks, ("artifact-synthesis", "assessment"): 1,
                     ("host-synthesis", "summary"): 1}
    assert run() == {}
    assert run(planner="other-planner") == {}
    assert run(synthesis="new-summary") == {("host-synthesis", "new-summary"): 1}
    assert run(assessment="new-assessment", synthesis="new-summary") == {
        ("artifact-synthesis", "new-assessment"): 1, ("host-synthesis", "new-summary"): 1,
    }
    final = run(triage="new-triage", assessment="new-assessment", synthesis="new-summary")
    assert final["chunk", "new-triage"] == chunks


@pytest.mark.parametrize("mode", ["none", "full"])
@pytest.mark.usefixtures("legacy_analysis")
def test_p2_single_chunk_invalidates_only_changed_stage(tmp_path, monkeypatch, mode):
    run, observation = host_runner(tmp_path, monkeypatch, 1)
    assert run(mode=mode)["chunk", "triage"] == 1
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)

    first = run(mode=mode)
    assert first["triage", "triage"] == first["assessment", "assessment"] == 1
    assert ("chunk", "triage") not in first
    assert run(mode=mode) == {}
    assert run(mode=mode, planner="other") == {}
    changed = run(mode=mode, assessment="new-review")
    assert changed["assessment", "new-review"] == 1
    assert ("triage", "triage") not in changed
    assert run(mode=mode, assessment="new-review") == {}

    observation["artifact_flows"][0]["last_active"] = "2026-01-01T10:00:00Z"
    changed = run(mode=mode, assessment="new-review")
    assert changed["triage", "triage"] == changed["assessment", "new-review"] == 1
    reset = run(mode=mode, assessment="new-review", reset=True)
    assert reset["triage", "triage"] == reset["assessment", "new-review"] == 1


@pytest.mark.usefixtures("legacy_analysis")
def test_unbound_p2_isolated_from_legacy_with_identical_profile(tmp_path, monkeypatch):
    run, _ = host_runner(tmp_path, monkeypatch, 1)
    assert run(routed=False)["chunk", "triage"] == 1
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    split = run(routed=False)
    assert split["triage", "triage"] == split["assessment", "triage"] == 1
    assert run(routed=False) == {}
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    legacy = run(routed=False)
    assert not any(stage in {"triage", "assessment"} for stage, _ in legacy)


def test_failed_assessment_retry_reuses_triage_and_resolves_packet(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    run, _ = host_runner(tmp_path, monkeypatch, 1)
    failed = run(fail_assessment=True)
    assert failed["triage", "triage"] == 1 and failed["assessment", "assessment"] > 0
    checkpoint, = tmp_path.rglob("request-analysis.json")
    result = json.loads(checkpoint.read_text())["result"]
    assert result["chunk_review"]["newly_accepted_chunk_count"] == 1
    assert result["chunk_review"]["failed_chunk_count"] == 0
    assert result["assessment_review_counts"] == {"reused": 0, "newly_accepted": 0, "failed": 1, "waived": 0}
    ledger_path, = tmp_path.rglob("failed-chunks.json")
    entries = json.loads(ledger_path.read_text())["chunks"]
    packet, = entries
    assert entries[packet]["stage"] == "assessment" and entries[packet]["status"] == "failed"
    original = json.loads(checkpoint.read_text())["artifact_summaries"][0]["diagnostics"]
    triage, = [d for d in original if d["stage"] == "triage"]
    resumed = run(retry=True)
    assert resumed["triage", "triage"] == 0 and resumed["assessment", "assessment"] == 1
    diagnostics = json.loads(checkpoint.read_text())["artifact_summaries"][0]["diagnostics"]
    assert [d.get("prior_feedback") for d in diagnostics if d["stage"] == "assessment"] == [True]
    reused, = [d for d in diagnostics if d["stage"] == "triage"]
    assert reused["reused"] is True and reused["attempts"] == 0
    assert reused["inputs"] == triage["inputs"] and reused["coverage"] == triage["coverage"]
    result = json.loads(checkpoint.read_text())["result"]
    assert result["chunk_review"]["reused_chunk_count"] == 1
    assert result["chunk_review"]["newly_accepted_chunk_count"] == 0
    assert result["assessment_review_counts"] == {"reused": 0, "newly_accepted": 1, "failed": 0, "waived": 0}
    assert json.loads(ledger_path.read_text())["chunks"][packet]["status"] == "resolved"


@pytest.mark.parametrize("inside", [True, False])
def test_failed_artifact_preserves_scope_and_accepted_triage(tmp_path, monkeypatch, inside):
    from test_collection_analysis import CollectionAnalysisTest

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    row = {"When": "2026-01-02T00:00:00Z" if inside else "2025-12-01T00:00:00Z", "Command": "fixture"}
    api = CollectionAnalysisTest.ExactSourceApi([{
        "_AnalysisNativeRow": row, "_AnalysisReviewRow": row, "_AnalysisSourceRowNumber": 7,
    }])
    run, _ = host_runner(tmp_path, monkeypatch, 10, api=api, time_after="2026-01-01T00:00:00Z")
    for retry in (False, True):
        calls = run(fail_assessment=True, retry=retry)
        checkpoint, = tmp_path.rglob("request-analysis.json")
        saved = json.loads(checkpoint.read_text())
        entry, = saved["artifact_summaries"]
        assert entry["analysis_status"] == "failed"
        coverage = entry["result"]["coverage"]
        assert coverage["reviewed_rows"] == 0
        for source in (entry, saved):
            scope = source["time_filter"]
            assert scope["coverage"] == ("complete" if inside else "failed")
            assert scope["artifact_validation"]["Artifact.0"]["validation"] == ("passed" if inside else "failed")
        if inside:
            assert calls["triage", "triage"] == int(not retry)
            assert calls["assessment", "assessment"] > 0
            assert entry["total_rows"] == 10
            assert coverage["planned_rows"] == coverage["triaged_rows"] == 1
            assert coverage["accepted_chunks"] == 0
        else:
            assert not calls
            assert "triaged_rows" not in coverage


def test_split_host_counts_source_chunks_separately_from_assessments(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    run, _ = host_runner(tmp_path, monkeypatch, 4)
    first = run()
    checkpoint, = tmp_path.rglob("request-analysis.json")
    result = json.loads(checkpoint.read_text())["result"]
    chunk_count = first["triage", "triage"]
    assessment_count = first["assessment", "assessment"]
    assert chunk_count > 1 and assessment_count > 1
    assert result["chunk_review"]["newly_accepted_chunk_count"] == chunk_count
    assert result["assessment_review_counts"]["newly_accepted"] == assessment_count
    state, = tmp_path.rglob("host-analysis-state.json")
    saved = json.loads(state.read_text())["synthesis"]["result"]
    for key in ("chunk_review", "assessment_review_counts"):
        assert saved[key] == result[key]
    assert run() == {}
    cached = json.loads(checkpoint.read_text())["result"]
    assert set(cached["chunk_review"].values()) == set(cached["assessment_review_counts"].values()) == {0}


@pytest.mark.parametrize("stage", ["artifact-synthesis", "host-synthesis"])
def test_split_host_resume_after_synthesis_interruption(tmp_path, monkeypatch, stage):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    run, _ = host_runner(tmp_path, monkeypatch, 4)
    answer = ApiAgentRunner.run
    before = Counter()

    async def interrupt(runner, task, **kwargs):
        if task.metadata["stage"] == stage:
            raise asyncio.CancelledError
        before[task.metadata["stage"]] += 1
        return await answer(runner, task, **kwargs)

    with monkeypatch.context() as interrupted:
        interrupted.setattr(ApiAgentRunner, "run", interrupt)
        with pytest.raises(asyncio.CancelledError):
            run()
    assert before["triage"] > 1 and before["assessment"] > 1
    resumed = run(retry=True)
    assert resumed["triage", "triage"] == resumed["assessment", "assessment"] == 0
    assert resumed["host-synthesis", "summary"] == 1
    assert resumed["artifact-synthesis", "assessment"] == int(stage == "artifact-synthesis")
    checkpoint, = tmp_path.rglob("request-analysis.json")
    result = json.loads(checkpoint.read_text())["result"]
    assert result["chunk_review"]["newly_accepted_chunk_count"] == 0
    assert result["assessment_review_counts"]["newly_accepted"] == 0
    # Whole-artifact reuse skips both stage caches.
    assert result["chunk_review"]["reused_chunk_count"] == (before["triage"] if stage == "artifact-synthesis" else 0)
    assert result["assessment_review_counts"]["reused"] == (before["assessment"] if stage == "artifact-synthesis" else 0)
