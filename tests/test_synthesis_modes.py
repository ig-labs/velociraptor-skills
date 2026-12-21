"""No live services: synthesis selection, saved-result reuse and reference repair."""

import asyncio
import json
from dataclasses import replace
from pathlib import Path
from unittest import mock

import pytest
import test_collection_analysis_runtime as runtime_fixture
import test_flow_analysis as flow_fixture
from test_collection_analysis_runtime import (
    TEST_LIMITS,
    chunk_output,
    spec,
    successful,
    synthesis_output,
)
from test_flow_analysis import FakeFlowApi, flow_row
from test_host_final_review import autoruns, review_output, run_review
from vraptor.agent.config import RouteSet
from vraptor.analyze import (
    checkpoints,
    coordinator,
    final_review,
    report_command,
    runtime,
    saved,
    summary,
    synthesis,
)
from vraptor.analyze.references import normalize_response_references


@pytest.mark.parametrize("scope", ["host", "hunt"])
@pytest.mark.parametrize("artifacts", [1, 2])
def test_none_does_not_invoke_scope_model(scope, artifacts):
    inputs = [autoruns() for _ in range(artifacts)]

    def forbidden(_task):
        pytest.fail("preliminary mode dispatched synthesis")

    run = asyncio.run(
        runtime.execute_host_synthesis_from_artifact_results_async(
            plan={"scope_type": scope, "synthesis_mode": "none"},
            artifact_results=inputs,
            question="Assess",
            execute=forbidden,
        )
    )
    result = run["host_result"]
    assert result["review_status"] == "not_requested"
    assert result["status"] == "complete"
    assert len({f["id"] for f in result["findings"]}) == 5 * artifacts
    assert result["coverage"]["reviewed_rows"] == 5 * artifacts
    assert not run["tasks"]
    assert "final synthesis not requested" in summary.analysis_stage(result)


def test_none_preserves_partial_coverage_and_context_links():
    first = autoruns()
    first["relevant_context"] = [
        {"finding_id": "F1", "ref": "S0001-R1", "fields": {"Name": "x"}}
    ]
    failed = {
        "artifact": "failed",
        "status": "failed",
        "coverage": {"planned_rows": 10, "planned_chunks": 1},
        "limitations": ["source failed"],
    }
    result = synthesis.preliminary([first, failed], question="Assess")
    assert result["status"] == "complete_with_failures"
    assert result["coverage"]["planned_rows"] == 15
    assert result["coverage"]["reviewed_rows"] == 5
    assert result["relevant_context"][0]["finding_id"] == result["findings"][0]["id"]


def test_large_result_paging_keeps_exact_provenance():
    result = synthesis.preliminary([autoruns()], question="Assess")
    page = synthesis.page(result, limit=2)
    assert page["matching_candidates"] == 5
    assert page["undisplayed_candidates"] == 3
    assert page["next_offset"] == 2
    assert synthesis.page(result, reference="S0001-R5")["returned_candidates"] == 1
    assert synthesis.page(result, host="unknown")["returned_candidates"] == 0


def make_checkpoint(tmp_path):
    report = tmp_path / "artifact.md"
    report.write_text("synthetic accepted report")
    state = checkpoints.new_state(
        hostname="test",
        client_id="C.test",
        request_id="test",
        analysis_identity="identity",
    )
    state["artifacts"] = {
        "test": {
            "artifact": "test",
            "analysis_status": "complete",
            "accepted_result": autoruns(),
            "report_file": str(report),
            "report_sha256": saved.sha256_file(report),
        }
    }
    path = tmp_path / "request-analysis.json"
    checkpoints.write_request_checkpoint(
        path,
        state=state,
        question="Assess",
        host_result={},
        status="complete",
        task_mode="incident_response",
        response_depth="standard",
    )
    return path


def test_saved_summary_reuses_without_reanalyzing_and_invalidates_only_review(tmp_path):
    path = make_checkpoint(tmp_path)
    before = json.loads(path.read_text())["artifact_summaries"]
    calls = []

    def execute(task):
        calls.append(task.metadata["stage"])
        return successful(task, review_output())

    async def run(execution):
        return await saved.summarize(
            path, execution=execution, limits=TEST_LIMITS, execute=execute
        )

    first = asyncio.run(run(spec()))
    assert first["status"] == "complete"
    assert calls == ["host-synthesis"]
    second = asyncio.run(run(spec()))
    assert second["reused"] and second["model_calls"] == 0
    altered = replace(spec(), route=replace(spec().route, reasoning_effort="medium"))
    assert not asyncio.run(run(altered))["reused"]
    assert calls == ["host-synthesis", "host-synthesis"]
    assert json.loads(path.read_text())["artifact_summaries"] == before


def test_saved_summary_uses_only_the_current_synthesis_profile(tmp_path):
    path = make_checkpoint(tmp_path)
    original = spec()
    changed = replace(original, route=replace(original.route, reasoning_effort="medium"))

    def run(triage, synthesis):
        routes = {"high-volume": triage, "reasoning": triage, "synthesis": synthesis, "planner": synthesis}
        execution = replace(triage, route_set=RouteSet(default=triage, routes=routes, configured=True))
        return asyncio.run(saved.summarize(
            path, execution=execution, limits=TEST_LIMITS, execute=lambda task: successful(task, review_output()),
        ))

    assert run(original, original)["model_calls"] == 1
    assert run(changed, original)["reused"]
    assert run(changed, changed)["model_calls"] == 1


def test_saved_p2_host_reuses_live_review_for_matching_assessments_only(tmp_path):
    path = make_checkpoint(tmp_path)
    legacy = json.loads(path.read_text())
    accepted = legacy["artifact_summaries"][0]
    inputs = {
        "identity": "assessment-policy", "sources": ["flow-digest"],
        "collection_failures": [{"artifact": "incomplete", "reason": "chunk failure"}],
        "group_review_context": [{"group": "execution"}],
    }
    live_plan = {
        "scope_type": "host", "task_mode": "incident_response", "response_depth": "standard",
        "analysis_limits": TEST_LIMITS.as_dict(), "time_filter": legacy["time_filter"], "artifacts": [],
        "collection_failures": inputs["collection_failures"], "group_review_context": inputs["group_review_context"],
        "assessment_inputs": inputs, "analysis_contract": "triage-assessment",
    }
    model = spec()
    key_args = dict(results=[accepted["accepted_result"]], question="Assess",
                    execution=saved.stage_execution_identity(model, "host-synthesis", synthesis.VERSION))
    live_key = synthesis.cache_key(**key_args, plan=live_plan)
    legacy_plan = {k: v for k, v in live_plan.items() if k not in {"assessment_inputs", "analysis_contract"}}
    assert live_key != synthesis.cache_key(**key_args, plan=legacy_plan)
    state = checkpoints.new_state(
        hostname="test", client_id="C.test", request_id="test", analysis_identity=inputs["identity"],
    )
    state.update(
        time_filter=legacy["time_filter"], assessment_inputs=inputs, analysis_contract="triage-assessment",
        artifacts={"test": accepted, "incomplete": {**accepted, "artifact": "incomplete", "analysis_status": "failed"}},
        synthesis_cache=synthesis.cache_record({"status": "complete", "answer": "Live review."}, live_key),
    )

    def write_checkpoint():
        return checkpoints.write_request_checkpoint(path, state=state, question="Assess", host_result={},
                                                    status="complete_with_failures", task_mode="incident_response",
                                                    response_depth="standard")

    checkpoint = write_checkpoint()
    assert checkpoint["assessment_inputs"] == inputs
    assert checkpoint["analysis_contract"] == "triage-assessment"
    receipt = asyncio.run(saved.summarize(path, execution=model, limits=TEST_LIMITS,
                                          execute=lambda _: pytest.fail("expected the saved live review")))
    assert receipt["reused"] and receipt["model_calls"] == 0
    assert receipt["analysis_result"]["answer"] == "Live review."

    state["assessment_inputs"] = {**inputs, "sources": ["changed-flow-digest"]}
    write_checkpoint()
    receipt = asyncio.run(saved.summarize(path, execution=model, limits=TEST_LIMITS,
                                          execute=lambda task: successful(task, review_output())))
    assert not receipt["reused"] and receipt["model_calls"] == 1


def test_saved_summary_rejects_modified_report(tmp_path):
    path = make_checkpoint(tmp_path)
    (tmp_path / "artifact.md").write_text("modified")
    with pytest.raises(ValueError, match="report"):
        saved.load_accepted(path)


def test_p2_failed_only_host_retains_its_native_report(tmp_path):
    path = make_checkpoint(tmp_path)
    payload = json.loads(path.read_text())
    payload["artifact_summaries"][0]["analysis_status"] = "failed"
    payload["assessment_inputs"] = {"identity": "assessment", "sources": [], "collection_failures": [{"artifact": "test"}]}
    payload["result"] = {"status": "failed", "question": "Assess", "answer": "Artifact assessment failed."}
    payload["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(payload)
    path.write_text(json.dumps(payload))
    assert saved.load_accepted(path)[1] == []
    report = report_command.render_checkpoint(path)
    assert "Artifact assessment failed." in Path(report["report"]).read_text()
    with pytest.raises(ValueError, match="No accepted artifact candidates"):
        asyncio.run(saved.summarize(path, execution=spec(), limits=TEST_LIMITS))


@pytest.mark.parametrize("origin,routed,good_cache", [
    ("legacy", True, False), ("none", True, False),
    ("legacy", False, False), ("legacy", False, True),
])
def test_saved_hunt_migrates_only_unreviewed_multi_input_summaries(tmp_path, origin, routed, good_cache):
    fixture = flow_fixture.FlowAnalysisTest()
    execution = fixture.routed_spec() if routed else fixture.spec()
    inputs = [runtime_fixture.artifact_result(i) for i in (1, 2)]
    accepted = synthesis.preliminary(inputs, question="Assess", scope="hunt")
    canonical = accepted if origin == "none" else {**inputs[0], "question": "Assess", "answer": "Original review."}
    checkpoint = {
        "generation": 3, "result": canonical, "result_sha256": synthesis.fingerprint(canonical, ensure_ascii=False),
        "accepted_fingerprint": synthesis.fingerprint(accepted),
    }
    prior = {"status": "complete", "input_result_count": 2}
    if origin == "none":
        prior.update(mode="none", model_required=False, stage_key="prior-none")
    else:
        checkpoint["accepted_result"] = accepted
    state = {"checkpoint": checkpoint, "synthesis": prior, "question": "Assess"}
    path = tmp_path / "hunt-analysis-state.json"
    path.write_text(json.dumps(state))
    _, artifacts, plan = saved.load_accepted(path)
    plan.update(synthesis_mode="full", analysis_limits=TEST_LIMITS.with_routes(execution).for_route("synthesis").as_dict())
    old_key = synthesis.cache_key(
        results=artifacts, question="Assess", plan=plan,
        execution=saved.stage_execution_identity(execution, "hunt-synthesis", synthesis.VERSION),
    )
    cached = ({**canonical, "answer": "Genuine cached review."} if good_cache else
              {**artifacts[0], "review_status": "complete", "synthesis_mode": "full"})
    state["synthesis_cache"] = synthesis.cache_record(cached, old_key, source_identity=synthesis.source_fingerprint(
        artifacts, question="Assess", scope="hunt", plan=plan,
    ))
    path.write_text(json.dumps(state))
    rendered = report_command.render_checkpoint(path)
    manifest = json.loads(Path(rendered["manifest"]).read_text())
    assert manifest["selected_result"] == ("synthesis_cache" if good_cache else "saved_result")
    if origin == "none":
        assert manifest["source_review_status"] == "not_requested"
    execute = mock.Mock(side_effect=lambda task: successful(task, synthesis_output(task)))

    def summarize(*, force=False):
        return asyncio.run(saved.summarize(path, execution=execution, limits=TEST_LIMITS, execute=execute, force=force))

    before = path.read_bytes()
    first = summarize()
    assert first["model_calls"] == (0 if good_cache else 1)
    if good_cache:
        assert path.read_bytes() == before
    else:
        assert first["analysis_result"]["answer"] == "No reportable findings were identified."
    assert summarize()["reused"]
    assert summarize(force=True)["model_calls"] == 1
    assert summarize()["model_calls"] == 0
    assert execute.call_count == (1 if good_cache else 2)
    assert json.loads(path.read_text())["checkpoint"] == checkpoint


def test_saved_hunt_preliminary_marker_overrides_matching_keys_on_read(tmp_path):
    execution = flow_fixture.FlowAnalysisTest().routed_spec()
    policy = TEST_LIMITS.with_routes(execution).for_route("synthesis").as_dict()
    inputs = [runtime_fixture.artifact_result(i) for i in (1, 2)]
    accepted = synthesis.preliminary(inputs, question="Assess", scope="hunt")
    false_review = {**accepted, "review_status": "complete", "synthesis_mode": "full"}
    path = tmp_path / "hunt-analysis-state.json"
    state = {"question": "Assess", "synthesis": {
        "model_required": True, "status": "complete",
        "stage_key": synthesis.hunt_stage_key(execution, limits=policy, mode="full"),
    }, "checkpoint": {
        "accepted_result": accepted, "accepted_fingerprint": synthesis.fingerprint(accepted),
        "result": false_review, "result_sha256": synthesis.fingerprint(false_review, ensure_ascii=False),
    }}
    path.write_text(json.dumps(state))
    _, artifacts, plan = saved.load_accepted(path)
    plan.update(analysis_limits=policy, force_hunt_synthesis=True, synthesis_mode="full")
    key = synthesis.cache_key(results=artifacts, question="Assess", plan=plan,
                              execution=saved.stage_execution_identity(execution, "hunt-synthesis", synthesis.VERSION))
    state["synthesis_cache"] = synthesis.cache_record(false_review, key, source_identity=synthesis.source_fingerprint(
        artifacts, question="Assess", scope="hunt", plan=plan,
    ))
    path.write_text(json.dumps(state))
    rendered = report_command.render_checkpoint(path)
    manifest = json.loads(Path(rendered["manifest"]).read_text())
    assert manifest["selected_result"] == "accepted_candidates"
    assert manifest["source_review_status"] == "not_requested"
    result = asyncio.run(saved.summarize(path, execution=execution, limits=TEST_LIMITS,
                                        execute=lambda task: successful(task, synthesis_output(task))))
    assert result["model_calls"] == 1
    assert result["analysis_result"]["answer"] == "No reportable findings were identified."


@pytest.mark.usefixtures("legacy_analysis")
def test_saved_hunt_legacy_update_with_nested_multi_input_group(tmp_path):
    harness = flow_fixture.FlowAnalysisTest()
    rows = [{"Value": f"value-{i} " * 95} for i in range(20)]
    inventory = flow_row("C.1", "F.1")
    inventory["Flow"]["total_collected_rows"] = len(rows)
    api = FakeFlowApi([inventory], {("C.1", "F.1"): rows})
    first = harness.run_analysis(api, tmp_path)
    path = Path(first["analysis_state_file"])
    sources = json.loads(path.read_text())["checkpoint"]["accepted_result"]["groups"]
    assert len(sources) > 1
    api.cutoff = "2026-08-13T11:00:00Z"
    harness.run_analysis(api, tmp_path, update=True)
    checkpoint, artifacts, _ = saved.load_accepted(path)
    assert checkpoint["synthesis"]["input_result_count"] == 1
    group, = artifacts[0]["groups"]
    assert group["artifact"] == "multiple" and group["coverage"]["accepted_chunks"] == len(sources)
    execution = harness.routed_spec()
    for force, expected_calls in ((False, 1), (False, 0), (True, 1)):
        result = asyncio.run(saved.summarize(path, execution=execution, limits=TEST_LIMITS, force=force,
                                            execute=lambda task: successful(task, synthesis_output(task))))
        assert result["model_calls"] == expected_calls
        assert result["analysis_result"]["answer"] == "No reportable findings were identified."


@pytest.mark.parametrize("routed", [True, False])
def test_saved_hunt_single_input_keeps_deterministic_passthrough(tmp_path, routed):
    fixture = flow_fixture.FlowAnalysisTest()
    execution = fixture.routed_spec() if routed else fixture.spec()
    accepted = synthesis.preliminary([runtime_fixture.artifact_result(1)], question="Assess", scope="hunt")
    path = tmp_path / "hunt-analysis-state.json"
    path.write_text(json.dumps({"question": "Assess", "checkpoint": {
        "result": accepted, "accepted_fingerprint": synthesis.fingerprint(accepted),
    }}))
    execute = mock.Mock(side_effect=AssertionError("a single original input needs no synthesis"))
    for force in (False, True):
        result = asyncio.run(saved.summarize(path, execution=execution, limits=TEST_LIMITS, execute=execute, force=force))
        assert result["model_calls"] == 0
    execute.assert_not_called()


def test_reference_repairs_do_not_guess_or_cross_sources():
    text, repairs = normalize_response_references(
        "S1-R01 S001-R0001 S2-R01 S1-R3", ["S0001-R1", "S0002-R1"]
    )
    assert text == "S0001-R1 S0001-R1 S0002-R1 S1-R3"
    assert repairs == 3
    assert (
        normalize_response_references("S1-R1", ["S0001-R1", "S00001-R1"])[0] == "S1-R1"
    )


def test_final_review_repairs_padding_and_duplicate_evidence_without_retry():
    output = review_output().replace("S0001-R5", "S1-R0005")
    output = output.replace("\tS0001-R1\tPolicy", "\tS1-R1,S0001-R01\tPolicy")
    calls = []
    run = run_review([autoruns()], output, calls=calls)
    assert run["status"] == "complete"
    assert len(calls) == 1
    assert run["host_result"]["local_reference_repairs"] > 0


def test_wrong_candidate_reference_still_fails_with_received_ids():
    run = run_review(
        [autoruns()],
        review_output().replace("\tS0001-R1\tPolicy", "\tS0001-R2\tPolicy"),
    )
    defect = run["tasks"][0]["attempt_history"][0]["diagnostics"][0]
    assert defect["reason"] == "wrong_candidate_reference"
    assert defect["received"] == ["S0001-R2"]
    assert run["status"] != "complete"


@pytest.mark.parametrize("artifact_count", [1, 2])
@pytest.mark.parametrize("row_count", [1, 8])
@pytest.mark.usefixtures("legacy_analysis")
def test_call_budget_for_single_and_multiple_artifacts(artifact_count, row_count):
    rows = [
        {"When": f"2026-08-10T00:{i:02d}:00Z", "Command": "x " * 80}
        for i in range(row_count)
    ]
    plan, chunks = runtime_fixture.CollectionAnalysisRuntimeTest().build(
        artifact_count=artifact_count, rows=rows, limit=150
    )
    counts = {}
    for mode in ("full", "none"):
        calls = []

        def execute(task, calls=calls):
            calls.append(task.metadata["stage"])
            return successful(
                task,
                chunk_output(task) if calls[-1] == "chunk" else synthesis_output(task),
            )

        run = asyncio.run(
            runtime.execute_analysis_workload_async(
                plan={**plan, "synthesis_mode": mode},
                chunk_csv=chunks,
                question="Assess",
                spec=spec(),
                workdir=Path("/synthetic"),
                output_dir=Path("/synthetic"),
                execute=execute,
            )
        )
        assert run["status"] == "complete"
        counts[mode] = calls
        assert calls.count("chunk") == plan["chunk_count"]
        if mode == "none":
            assert set(calls) == {"chunk"}
            assert (
                run["host_result"]["coverage"]["reviewed_rows"]
                == artifact_count * row_count
            )
    assert len(counts["full"]) - len(counts["none"]) == 1 + (
        artifact_count if row_count > 1 else 0
    )


def test_hunt_none_preserves_retrievable_candidates_and_avoids_synthesis(tmp_path):
    fixture = flow_fixture.FlowAnalysisTest()
    api = FakeFlowApi([flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "one"}]})
    with (
        mock.patch.object(
            coordinator,
            "execute_streaming_chunks_async",
            side_effect=fixture.accepted_streaming_chunks,
        ),
        mock.patch.object(
            coordinator,
            "create_agent_runner",
            side_effect=AssertionError("unexpected synthesis"),
        ),
    ):
        coordinator.analyze_hunt_flows(
            api,
            org_id="root",
            hunt_id="H.1",
            hunt_state="RUNNING",
            reported_result_rows=1,
            question="Assess",
            hunt_root=tmp_path,
            selected_artifacts=["Artifact.Test"],
            limits=TEST_LIMITS,
            spec=fixture.spec(),
            synthesis_mode="none",
        )
    path = tmp_path / "analysis" / "hunt-analysis-state.json"
    stored, accepted, _ = saved.load_accepted(path)
    assert accepted[0]["review_status"] == "not_requested"
    assert accepted[0]["findings"]
    assert (
        stored["checkpoint"]["result"]["findings"][0]["id"]
        == accepted[0]["findings"][0]["id"]
    )


def test_candidate_preview_is_bounded_and_more_evidence_is_addressable():
    result = synthesis.preliminary([autoruns()], question="Assess")
    finding = result["findings"][0]
    row = finding["evidence"][0]
    finding["evidence"] = [
        {**row, "ref": f"S0001-R{i}", "fields": {"Blob": "x" * 50_000}}
        for i in range(1, 31)
    ]
    page = synthesis.page(result, candidate=finding["id"])
    assert len(json.dumps(page).encode()) < 128_000
    assert page["findings"][0]["evidence_next_offset"] == 10
    assert page["findings"][0]["evidence"][0]["truncated_fields"] == ["fields"]
    assert (
        synthesis.page(result, reference="S0001-R30")["findings"][0]["evidence"][0][
            "ref"
        ]
        == "S0001-R30"
    )


def test_summary_refuses_concurrent_checkpoint_change(tmp_path):
    path = make_checkpoint(tmp_path)

    def execute(task):
        changed = json.loads(path.read_text())
        changed["concurrent_change"] = True
        path.write_text(json.dumps(changed))
        return successful(task, review_output())

    with pytest.raises(RuntimeError, match="changed during"):
        asyncio.run(
            saved.summarize(path, execution=spec(), limits=TEST_LIMITS, execute=execute)
        )
    assert json.loads(path.read_text())["concurrent_change"]


def test_reviewed_artifact_no_longer_carries_preliminary_labels():
    candidate = autoruns()
    candidate.update(review_status="not_requested", synthesis_mode="none")
    reviewed = run_review([autoruns()], review_output())["host_result"]
    published = final_review.artifact_publication(candidate, reviewed)
    assert published["review_status"] == "complete"
    assert published["synthesis_mode"] == "full"


def test_summary_cache_checks_policy_evidence_and_result_integrity():
    inputs = {
        "results": [autoruns()],
        "question": "Assess",
        "plan": {},
        "execution": {},
    }
    key = synthesis.cache_key(**inputs)
    record = synthesis.cache_record({"status": "complete", "answer": "test"}, key)
    assert synthesis.cached_result(record, key)
    for field, value in (
        ("question", "Different question"),
        ("plan", {"artifacts": [{"strategy": "changed"}]}),
        ("execution", {"model": "changed"}),
    ):
        assert synthesis.cache_key(**{**inputs, field: value}) != key
    record["result"]["answer"] = "modified"
    assert synthesis.cached_result(record, key) is None


def test_failed_hunt_partial_candidates_do_not_replace_published_checkpoint(tmp_path):
    partial = synthesis.preliminary(
        [autoruns()], question="Assess", scope="hunt", failures=["One chunk failed"]
    )
    path = tmp_path / "hunt-analysis-state.json"
    path.write_text(
        json.dumps(
            {
                "checkpoint": {"generation": 7, "result": {"answer": "old"}},
                "partial_candidates": {
                    "accepted_result": partial,
                    "accepted_fingerprint": synthesis.fingerprint(partial),
                },
            }
        )
    )
    before = path.read_bytes()
    _, artifacts, _ = saved.load_accepted(path)
    assert artifacts[0]["status"] == "complete_with_failures"
    assert artifacts[0]["findings"]
    assert path.read_bytes() == before


@pytest.mark.parametrize("selected", [None, "none", "full"])
def test_host_and_hunt_cli_default_to_full(selected):
    from vraptor.analyze.command import build_parser, resume_analysis_command
    from vraptor.hunt.command import parse_args

    option = [] if selected is None else ["--synthesis", selected]
    host = build_parser().parse_args(["--client-id", "C.test", *option])
    hunt = parse_args(["analyze", "--id", "test", "--hunt-id", "H.test", *option])
    assert host.synthesis == hunt.synthesis == (selected or "full")
    resume = resume_analysis_command(host, {"client_id": "C.test", "request_id": "r1"})
    assert f"--synthesis {selected or 'full'}" in resume

    # Exercise the parsed host default through final review, not just argparse.
    calls = []
    run = run_review([autoruns()], review_output(),
                     plan={"synthesis_mode": host.synthesis}, calls=calls)
    if selected == "none":
        assert not calls
        assert run["host_result"]["review_status"] == "not_requested"
    else:
        assert len(calls) == 1
        assert run["host_result"]["final_review"]["status"] == "complete"


@pytest.mark.parametrize("selected", [None, "none", "full"])
def test_skip_ai_is_preserved_with_default_and_explicit_synthesis(selected):
    from vraptor.analyze.command import build_parser
    from vraptor.hunt.command import parse_args

    option = [] if selected is None else ["--synthesis", selected]
    host = build_parser().parse_args(["--client-id", "C.test", "--skip-ai", *option])
    hunt = parse_args(["analyze", "--id", "test", "--hunt-id", "H.test", "--skip-ai", *option])
    assert host.skip_ai and hunt.skip_ai
    assert host.synthesis == hunt.synthesis == (selected or "full")


def test_correction_retry_retains_defects_from_earlier_attempts():
    from vraptor.agent.runtime import AgentRequest
    from vraptor.analyze.host import WorkerResultError

    prompts = []
    task = AgentRequest(task_id="accumulated", prompt="ORIGINAL", output_name="out.txt", metadata={"stage": "chunk"})

    def execute(current):
        prompts.append(current.prompt)
        return successful(current, str(len(prompts)))

    def validate(_task, output):
        if output != "3":
            raise WorkerResultError("invalid", diagnostics=[{"code": "defect_" + output}])
        return {"status": "complete"}

    accepted, records = runtime_fixture.validated_pool(
        [task], max_concurrency=1, execute=execute, validate=validate,
        correction_attempts=2,
    )
    assert accepted["accumulated"]["status"] == "complete"
    assert records["accumulated"]["attempts"] == 3
    assert '"code":"defect_1"' in prompts[1]
    assert '"code":"defect_1"' in prompts[2]
    assert '"code":"defect_2"' in prompts[2]
    assert prompts[2].count("RETRY CORRECTION") == 1
