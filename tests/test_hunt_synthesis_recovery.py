"""Recover a failed cumulative synthesis against a previously accepted hunt report."""

import asyncio
import json
import shlex
from pathlib import Path
from unittest import mock

import pytest

import test_flow_analysis as flow_fixture
from test_collection_analysis_runtime import TEST_LIMITS, spec, successful
from vraptor.analyze import coordinator, hunt_recovery, saved


def attempt_update(tmp_path):
    harness = flow_fixture.FlowAnalysisTest()
    api = flow_fixture.FakeFlowApi(
        [flow_fixture.flow_row("C.1", "F.1")],
        {("C.1", "F.1"): [{"Value": "original row"}]},
    )
    root = tmp_path / "case with space" / "hunts" / "H.1"
    first = harness.run_analysis(api, root)
    path = Path(first["analysis_state_file"])
    accepted = json.loads(path.read_text())
    report = root / "analysis-hunt.md"
    original_report = report.read_bytes()

    api.cutoff = "2026-08-13T11:00:00Z"
    api.inventory.append(flow_fixture.flow_row("C.2", "F.2", active_time="2026-08-13T10:30:00Z"))
    api.rows["C.2", "F.2"] = [{"Value": "late row"}]

    with pytest.raises(RuntimeError, match="synthesis failed") as failure:
        harness.run_analysis(api, root, update=True, synthesis=lambda **_: {"status": "failed"})

    failed = json.loads(path.read_text())
    assert failed["checkpoint"] == accepted["checkpoint"]
    assert failed["inventory"]["last_successful_check_at"] == accepted["inventory"]["last_successful_check_at"]
    assert report.read_bytes() == original_report
    assert failed["partial_candidates"]["accepted_result"]["coverage"]["reviewed_rows"] == 2
    return path, api.cutoff, str(failure.value)


def test_failed_update_gives_copyable_recovery_command(tmp_path):
    path, _, failure = attempt_update(tmp_path)
    start = failure.index("vraptor summarize")
    command = shlex.split(failure[start:].splitlines()[0])
    assert command[:2] == ["vraptor", "summarize"]
    assert command[command.index("--checkpoint") + 1] == str(path)
    assert "--recover-hunt" in command
    info = hunt_recovery.local_status(path.parent.parent)
    assert info["latest_collection"] == {"cutoff": "2026-08-13T11:00:00Z", "reported_rows": 2}
    assert info["accepted_review"] == {"cutoff": "2026-08-13T10:00:00Z", "generation": 1, "row_count": 1}
    assert info["verification"] == "pending"


@pytest.mark.parametrize("interrupted", [False, True], ids=["normal", "report-write-interrupted"])
def test_only_verified_candidate_review_advances_hunt_checkpoint(tmp_path, monkeypatch, capsys, interrupted):
    path, cutoff, _ = attempt_update(tmp_path)
    report = path.parent.parent / "analysis-hunt.md"
    canonical = report.read_bytes()
    failed = json.loads(path.read_text())
    candidates = failed["partial_candidates"]["accepted_result"]["findings"]
    assert len(candidates) == 2
    output = [
        "ANSWER", "No independently supported findings.", "FINDINGS", "None.",
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Scope is limited to the hunt.",
        "FOLLOW_UP", "None.", "DISPOSITIONS",
        *[
            f"DISPOSITION\tA0001:{f['id']}\tomit\t-\t{f['evidence'][0]['ref']}\tThe observed row needs independent corroboration."
            for f in candidates
        ], "END",
    ]

    runner = mock.Mock(close=mock.AsyncMock())
    monkeypatch.setattr(saved.model_options, "resolve", lambda _args: (spec(), TEST_LIMITS))
    monkeypatch.setattr(saved, "create_agent_runner", lambda *_a, **_kw: runner)
    cli_args = ["--checkpoint", str(path), "--recover-hunt", "--no-progress", "--format", "json"]

    async def unverified(task, **_):
        # A well-formed narrative can still omit one accepted candidate.
        return successful(task, "\n".join(output[:-2] + ["END"]))

    runner.run = unverified
    assert saved.main(cli_args) == 2
    assert json.loads(capsys.readouterr().out)["recovery"]["status"] == "verification_pending"
    assert json.loads(path.read_text())["checkpoint"] == failed["checkpoint"]
    assert report.read_bytes() == canonical

    async def reviewed(task, **_):
        assert task.metadata["stage"] == "hunt-synthesis"
        return successful(task, "\n".join(output))

    runner.run = reviewed
    if interrupted:
        with mock.patch.object(coordinator, "_write_canonical_hunt_report", side_effect=OSError("interrupted")):
            with pytest.raises(OSError, match="interrupted"):
                saved.main(cli_args)
        assert report.read_bytes() == canonical
        assert json.loads(path.read_text())["checkpoint"]["generation"] == 2
        monkeypatch.setattr(saved, "create_agent_runner", mock.Mock(side_effect=AssertionError("Repeated inference")))

    assert saved.main(cli_args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["recovery"]["status"] == "published"
    assert payload["model_calls"] == (0 if interrupted else 1)
    recovered = json.loads(path.read_text())
    assert recovered["checkpoint"]["generation"] == failed["checkpoint"]["generation"] + 1
    assert recovered["checkpoint"]["row_count"] == 2
    assert recovered["inventory"]["last_successful_check_at"] == cutoff
    assert recovered["runs"][-1]["recovered_from"] == "cumulative_synthesis"
    assert not {"failure_stage", "resumable"}.intersection(recovered["runs"][-1])
    assert recovered["checkpoint"]["result"]["final_review"]["status"] == "complete"
    assert "No independently supported findings." in report.read_text()


@pytest.mark.parametrize("mutation", ["candidate", "accepted_generation", "active_run"])
def test_stale_or_tampered_recovery_cannot_replace_prior_report(tmp_path, monkeypatch, mutation):
    path, _, _ = attempt_update(tmp_path)
    report = path.parent.parent / "analysis-hunt.md"
    previous_report = report.read_bytes()
    state = json.loads(path.read_text())
    if mutation == "candidate":
        state["partial_candidates"]["accepted_result"]["answer"] = "tampered"
    elif mutation == "accepted_generation":
        state["checkpoint"]["generation"] += 1
    else:
        state["active_analysis"]["run_id"] = "superseding-run"
    path.write_text(json.dumps(state))

    monkeypatch.setattr(saved.model_options, "resolve", lambda _args: (spec(), TEST_LIMITS))
    runner = mock.Mock(side_effect=AssertionError("Unexpected inference on tampered input"))
    monkeypatch.setattr(saved, "create_agent_runner", runner)
    with pytest.raises(ValueError, match="integrity"):
        saved.main(["--checkpoint", str(path), "--recover-hunt", "--no-progress"])
    runner.assert_not_called()
    assert json.loads(path.read_text())["checkpoint"] == state["checkpoint"]
    assert report.read_bytes() == previous_report


def test_legacy_synthesis_failure_reviews_candidates_without_moving_cutoff(tmp_path, monkeypatch, capsys):
    path, _, _ = attempt_update(tmp_path)
    state = json.loads(path.read_text())
    state.pop("synthesis_recovery")
    path.write_text(json.dumps(state))
    report = path.parent.parent / "analysis-hunt.md"
    accepted_report = report.read_bytes()
    findings = state["partial_candidates"]["accepted_result"]["findings"]
    output = [
        "ANSWER", "Scoped review complete.", "FINDINGS", "None.",
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Only retained candidates were reviewed.",
        "FOLLOW_UP", "None.", "DISPOSITIONS",
        *[f"DISPOSITION\tA0001:{f['id']}\tomit\t-\t{f['evidence'][0]['ref']}\tNo corroboration."
          for f in findings], "END",
    ]
    async def review(task, **_):
        return successful(task, "\n".join(output))

    runner = mock.Mock(close=mock.AsyncMock(), run=mock.AsyncMock(side_effect=review))
    monkeypatch.setattr(saved.model_options, "resolve", lambda _args: (spec(), TEST_LIMITS))
    monkeypatch.setattr(saved, "create_agent_runner", lambda *_a, **_kw: runner)
    assert saved.main(["--checkpoint", str(path), "--no-progress", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["analysis_result"]["final_review"]["status"] == "complete"
    assert payload["model_calls"] == runner.run.await_count == 1
    assert Path(payload["report"]).name == "synthesis-summary.md"
    assert report.read_bytes() == accepted_report
    assert json.loads(path.read_text())["checkpoint"] == state["checkpoint"]


@pytest.mark.parametrize("routed_promotion", [True, False], ids=["current", "legacy"])
def test_saved_synthesis_after_single_input_hunt_recovery(tmp_path, routed_promotion, monkeypatch):
    if not routed_promotion:
        monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
    harness = flow_fixture.FlowAnalysisTest()
    root = tmp_path / "H.1"
    routed = harness.routed_spec()
    api = flow_fixture.FakeFlowApi(
        [flow_fixture.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "one"}]},
    )
    with pytest.raises(RuntimeError, match="synthesis failed"):
        harness.run_analysis(api, root, spec=routed if routed_promotion else harness.spec(),
                             synthesis=lambda **_: {"status": "failed"})
    path = root / "analysis" / "hunt-analysis-state.json"
    handoff = json.loads(path.read_text())["partial_candidates"]["accepted_result"]
    assert len(handoff["groups"]) == 1
    finding = handoff["findings"][0]
    output = "\n".join([
        "ANSWER", "Reviewed the recovered candidates.", "FINDINGS", "None.",
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Limited to saved evidence.", "FOLLOW_UP", "None.",
        "DISPOSITIONS", f"DISPOSITION\tA0001:{finding['id']}\tomit\t-\t{finding['evidence'][0]['ref']}\tNo corroboration.",
        "END",
    ])
    execute = mock.Mock(side_effect=lambda task: successful(task, output))

    def summarize(execution, **options):
        return asyncio.run(saved.summarize(path, execution=execution, limits=TEST_LIMITS, execute=execute, **options))

    promoted = summarize(routed if routed_promotion else harness.spec(), recover_hunt=True)
    assert promoted["recovery"]["status"] == "published"
    state = json.loads(path.read_text())
    assert bool(state["synthesis"].get("stage_key")) == routed_promotion
    canonical = (root / "analysis-hunt.md").read_bytes()
    assert summarize(harness.routed_spec(synthesis="different"), recover_hunt=True)["model_calls"] == 0
    assert summarize(routed)["model_calls"] == (0 if routed_promotion else 1)
    changed = harness.routed_spec(synthesis="updated")
    fresh = summarize(changed)
    assert fresh["model_calls"] == 1
    assert fresh["analysis_result"]["final_review"]["status"] == "complete"
    assert summarize(changed)["model_calls"] == 0
    assert summarize(changed, force=True)["model_calls"] == 1
    assert json.loads(path.read_text())["checkpoint"] == state["checkpoint"]
    assert (root / "analysis-hunt.md").read_bytes() == canonical

    stale = json.loads(path.read_text())
    stale["synthesis_recovery_receipt"]["generation"] += 1
    path.write_text(json.dumps(stale))
    calls = execute.call_count
    with pytest.raises(ValueError, match="verified recovered generation"):
        summarize(changed)
    assert execute.call_count == calls

    if routed_promotion:
        api.cutoff = "2026-08-13T11:00:00Z"
        with pytest.raises(ValueError, match="verified recovered generation"):
            harness.run_analysis(api, root, spec=changed, update=True)
        assert (root / "analysis-hunt.md").read_bytes() == canonical
        path.write_text(json.dumps(state))
        real_synthesis = coordinator._synthesize_transient_results

        async def synthesize(**kwargs):
            return await real_synthesis(**{**kwargs, "shared_execute": lambda task, **_: execute(task)})

        for hour, execution, expected_calls in ((11, routed, 0), (12, changed, 1), (13, changed, 0)):
            api.cutoff = f"2026-08-13T{hour}:00:00Z"
            calls = execute.call_count
            updated = harness.run_analysis(api, root, spec=execution, update=True, synthesis=synthesize)
            assert updated["reviewed_row_count"] == 0
            assert execute.call_count - calls == expected_calls
            current = json.loads(path.read_text())
            assert current["synthesis"]["model_required"]
            assert current["synthesis"]["verification_required"]
            assert current["checkpoint"]["result"]["final_review"]["status"] == "complete"
            assert "synthesis_recovery_receipt" not in current
            assert summarize(execution)["model_calls"] == 0
            forced = summarize(execution, force=True)
            assert forced["model_calls"] == 1
            assert forced["analysis_result"]["final_review"]["status"] == "complete"
            if hour == 11:
                # Pre-fix no-row updates copied the prior result, advertised
                # the replacement stage key, and kept the old generation's receipt.
                current["synthesis"].pop("verification_required")
                current["synthesis"].update(model_required=False, stage_key=saved.synthesis.hunt_stage_key(
                    changed, limits=TEST_LIMITS.with_routes(changed).for_route("synthesis").as_dict(), mode="full",
                ))
                current["synthesis_recovery_receipt"] = state["synthesis_recovery_receipt"]
                assert hunt_recovery.demoted_review(current)
                path.write_text(json.dumps(current))
                migrated = summarize(changed)
                assert migrated["model_calls"] == 1
                assert migrated["analysis_result"]["final_review"]["status"] == "complete"
                assert summarize(changed)["model_calls"] == 0
                # Leave the old misattributed record for the next live update.
                path.write_text(json.dumps(current))

        verified_checkpoint = path.read_bytes()
        execute.side_effect = lambda task: successful(task, "ANSWER\nMissing dispositions.\nEND")
        unverified = summarize(changed, force=True)
        assert unverified["status"] == "verification_pending"
        assert unverified["analysis_result"]["final_review"]["status"] == "failed"
        assert path.read_bytes() == verified_checkpoint

        api.cutoff = "2026-08-13T14:00:00Z"
        api.inventory.append(flow_fixture.flow_row("C.2", "F.2", active_time="2026-08-13T13:30:00Z"))
        api.rows["C.2", "F.2"] = [{"Value": "new evidence"}]
        updated = harness.run_analysis(api, root, spec=changed, update=True)
        assert updated["reviewed_row_count"] == 1
        assert "verification_required" not in json.loads(path.read_text())["synthesis"]


def test_packet_review_is_binding_even_without_split_limits(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
    harness = flow_fixture.FlowAnalysisTest()
    api = flow_fixture.FakeFlowApi(
        [flow_fixture.flow_row("C.1", "F.1")],
        {("C.1", "F.1"): [{"Value": "synthetic"}]},
    )
    root = tmp_path / "hunts" / "H.1"

    def reviewed(**kwargs):
        response = harness.accepted_synthesis(**kwargs)
        result = response["host_result"]
        result["findings"][0]["id"] = "M1"
        result["final_review"] = {
            "status": "complete",
            "dispositions": [{"finding_id": "M1", "refs": [result["findings"][0]["evidence"][0]["ref"]]}],
        }
        return response

    def rejected(**kwargs):
        response = harness.fallback_synthesis(**kwargs)
        response["host_result"]["final_review"] = {"status": "failed"}
        return response

    run = harness.run_analysis(api, root, synthesis=reviewed)
    path = Path(run["analysis_state_file"])
    checkpoint = json.loads(path.read_text())["checkpoint"]
    result = checkpoint["result"]
    assert result["findings"][0]["id"] == result["final_review"]["dispositions"][0]["finding_id"] == "M1"
    with pytest.raises(RuntimeError, match="synthesis failed"):
        harness.run_analysis(api, root, synthesis=rejected)
    failed = json.loads(path.read_text())
    assert failed["checkpoint"] == checkpoint
    assert failed["active_analysis"]["failure_stage"] == "cumulative_synthesis"
