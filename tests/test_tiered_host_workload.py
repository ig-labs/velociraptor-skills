"""Regression coverage for independently retried host triage and assessment stages."""

import json
from dataclasses import replace

import pytest

import test_collection_analysis
from test_collection_analysis_runtime import (
    TEST_LIMITS, execute_analysis_workload, payload, profiles, spec, successful, synthesis_output,
)
from vraptor.analyze import host, recovery, time_scope, triage_mode


@pytest.fixture(autouse=True)
def tiered(monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)


def workload(row_count=1, *, artifact="Artifact.0", retries=0, evidence_tokens=1000):
    request = payload(rows=row_count)
    request["requested_artifacts"] = [artifact]
    request["artifact_flows"][0].update(artifact=artifact, artifact_name=artifact, available_result_components=[artifact])
    rows = [{"When": str(i), "Command": f"SYNTHETIC_ROW_VALUE_{i}"} for i in range(row_count)]
    plan, csv = host.build_analysis_workload(
        object(), request, collection_type="triage",
        limits=replace(TEST_LIMITS, maximum_evidence_tokens_per_item=evidence_tokens, validation_correction_attempts=retries),
        profiles={artifact: profiles(1)["Artifact.0"]}, query_rows=lambda *_: rows,
    )
    return {"plan": {**plan, "synthesis_mode": "none"}, "chunk_csv": csv}


def run(inputs, directory, execute, **kwargs):
    return execute_analysis_workload(**inputs, question="Which entries warrant review?", spec=spec(),
                                     workdir=directory, output_dir=directory, execute=execute, **kwargs)


def no_findings(*records):
    return "\n".join(["RESULT\tno_reportable_findings", *records, "END"])


def test_unflagged_artifact_uses_validated_chunks_and_still_requires_host_review(tmp_path):
    inputs = workload(3, evidence_tokens=65)
    inputs["plan"]["synthesis_mode"] = "full"
    calls = []

    def execute(task):
        stage = task.metadata["stage"]
        calls.append(stage)
        return successful(task, "END" if stage == "triage" else synthesis_output(task))

    def attempt():
        checkpoints = recovery.ChunkRecovery(tmp_path / "triage.json", "triage-model-1", reuse=True)
        return run(inputs, tmp_path, execute, chunk_recovery=checkpoints)

    result = attempt()
    assert calls == ["triage"] * 3 + ["host-synthesis"]
    artifact, = result["artifact_results"]
    assert artifact["synthesis_method"] == "deterministic_no_flags"
    assert artifact["coverage"] == {
        "planned_chunks": 3, "accepted_chunks": 3, "planned_rows": 3, "reviewed_rows": 3,
    }
    assert artifact["status"] == "complete" and not artifact["findings"]
    assert result["host_result"]["review_status"] == "complete"
    calls.clear()
    assert attempt()["artifact_results"] == [artifact]
    assert calls == ["host-synthesis"]


@pytest.mark.parametrize("case", [
    "shared", "bounded", "single_bounded", "ambiguous", "unmatched", "reduced", "incomplete", "unvalidated",
    "missing_specs",
])
def test_unflagged_artifact_distinguishes_shared_flow_totals_and_scoped_rows(tmp_path, case):
    request = payload(rows=12)
    source = request["artifact_flows"][0]
    selected = source["artifact_name"]
    specs = [{"artifact": selected}, {"artifact": "Artifact.1"}]
    if case == "ambiguous":
        specs.append({"artifact": selected})
    source.update(matching_flow_matches_expected_arguments=case != "unmatched",
                  matched_flow_requested_specs=specs[:1] if case == "single_bounded" else specs)
    if case == "missing_specs":
        source.pop("matched_flow_requested_specs")
    bounded = case in {"bounded", "single_bounded", "unvalidated", "missing_specs"}
    scopes, contract = {}, {}
    if bounded:
        window = time_scope.TimeScope.from_values(after="2026-01-01T00:00:00Z")
        scopes[selected] = time_scope.ResolvedTimeScope(
            selected, window, ("event",), {"event": ("When",)}, {"event": "event time"},
        )
        contract = {
            "resolved_time_scopes": {selected: scopes[selected].canonical()},
            "time_filter": {"coverage": "complete", "filtered_artifacts": [selected]},
        }
    api = test_collection_analysis.CollectionAnalysisTest.ExactSourceApi([
        {"When": "2026-01-02T00:00:00Z", "Command": "synthetic", host.SOURCE_ROW_NUMBER_FIELD: ordinal}
        for ordinal in (2, 5, 8)
    ])
    plan, chunks = host.build_analysis_workload(
        api, request, collection_type="triage", profiles=profiles(1), time_scopes=scopes,
        analysis_profile_contract=contract, limits=replace(TEST_LIMITS, maximum_evidence_tokens_per_item=80),
    )
    artifact = plan["artifacts"][0]
    assert artifact["reported_row_count"] == 12 and artifact["row_count"] == 3
    assert len(chunks) > 1
    if case == "reduced":
        artifact["analysis_strategy"] = "autoruns-goldendb"
    elif case == "incomplete":
        artifact["components"][0]["query_row_count"] += 1
    elif case == "unvalidated":
        artifact["components"][0]["time_filter_validation"] = "failed"
    calls = []

    def execute(task):
        stage = task.metadata["stage"]
        calls.append(stage)
        return successful(task, "END" if stage == "triage" else synthesis_output(task))

    result = run({"plan": plan, "chunk_csv": chunks}, tmp_path, execute)
    reviewed, = result["artifact_results"]
    if case in {"shared", "bounded", "single_bounded"}:
        assert reviewed["synthesis_method"] == "deterministic_no_flags"
        assert reviewed["coverage"]["reviewed_rows"] == reviewed["coverage"]["planned_rows"] == 3
        assert calls == ["triage"] * len(chunks) + ["host-synthesis"]
    else:
        assert "synthesis_method" not in reviewed
        assert "artifact-synthesis" in calls


@pytest.mark.parametrize("case", [
    "waiver", "failed_chunk", "partial", "reported_count", "time_filter", "dismissal", "overlap", "none",
])
def test_unflagged_shortcut_never_hides_gaps_dispositions_or_preliminary_status(tmp_path, case):
    inputs = workload(3, evidence_tokens=65)
    plan = inputs["plan"]
    plan["synthesis_mode"] = "none" if case == "none" else "full"
    if case == "partial":
        plan["artifacts"][0]["artifact_state"] = "partial"
    elif case == "reported_count":
        plan["artifacts"][0]["reported_row_count"] += 1
    elif case == "time_filter":
        plan["time_filter"] = {"coverage": "partial"}
    elif case == "overlap":
        inputs["chunk_csv"][1] = inputs["chunk_csv"][0]
    calls = []

    def execute(task):
        stage = task.metadata["stage"]
        calls.append(stage)
        if stage == "triage":
            if case == "dismissal" and task.metadata["chunk"]["task_chunk_index"] == 0:
                return successful(task, "SUSPICIOUS\tS0001-R1\tReview startup entry.\nEND")
            if case == "failed_chunk" and task.metadata["chunk"]["task_chunk_index"] == 0:
                return successful(task, "INVALID")
            return successful(task, "END")
        if stage == "assessment":
            return successful(task, no_findings("DISMISS\tS0001-R1\tApproved startup entry."))
        return successful(task, synthesis_output(task))

    def waive(task):
        return "Reviewed separately" if case == "waiver" and task.task_id.endswith("-chunk-0") else None

    result = run(inputs, tmp_path, execute, chunk_waiver=waive)
    artifact, = result["artifact_results"]
    assert "synthesis_method" not in artifact
    if case == "none":
        assert calls == ["triage"] * 3
        assert artifact["result_role"] == "preliminary_candidates"
        assert result["host_result"]["review_status"] == "not_requested"
    else:
        assert "artifact-synthesis" in calls
        if case in {"waiver", "failed_chunk"}:
            assert artifact["coverage"]["reviewed_rows"] == 2
        if case == "dismissal":
            assert artifact["assessment_dismissals"][0]["ref"] == "S0001-R1"


def test_invalid_triage_reference_gets_sparse_retry_and_clean_response_skips_assessment(tmp_path):
    calls = []

    def execute(task):
        calls.append(task)
        return successful(task, "SUSPICIOUS\tS9999-R1\tUnexpected entry.\nEND" if len(calls) == 1 else "END")

    result = run(workload(retries=1), tmp_path, execute)
    assert [task.metadata["stage"] for task in calls] == ["triage", "triage"]
    assert all(task.metadata["analysis_routing"]["route"] == "high-volume" for task in calls)
    assert calls[1].prompt.startswith(calls[0].prompt) and "RETRY CORRECTION" in calls[1].prompt
    assert "unknown_reference" in calls[1].prompt and "S9999-R1" not in calls[1].prompt
    assert all(record not in calls[1].prompt for record in ("FINDING<TAB>", "EVIDENCE<TAB>", "PRIORITY<TAB>", "REPAIRED"))
    task, = result["tasks"]
    assert (task["attempts"], task["assessment_status"], task["flag_count"]) == (2, "no_flags", 0)
    assert result["status"] == "complete"
    assert result["artifact_results"][0]["coverage"]["reviewed_rows"] == 1


def test_assessment_validation_retries_only_bad_packet(tmp_path):
    calls = []

    def execute(task):
        calls.append(task)
        if task.metadata["stage"] == "triage":
            return successful(task, "SUSPICIOUS\tS0001-R1\tReview startup entry.\nEND")
        decision = ("DISMISS\tPRIVATE_BAD\tPRIVATE_TEXT" if len(calls) == 2
                    else "DISMISS\tS0001-R1\tApproved startup entry.")
        return successful(task, no_findings(decision))

    result = run(workload(retries=1), tmp_path, execute)
    assert [task.metadata["stage"] for task in calls] == ["triage", "assessment", "assessment"]
    correction = calls[-1].prompt.split("RETRY CORRECTION", 1)[1]
    assert "unassigned_assessment_reference" in correction and "CONTEXT alone" in correction
    packet, = (task for task in result["tasks"] if task["stage"] == "assessment")
    assert "PRIVATE" not in correction + json.dumps(recovery.task_diagnostics(packet))
    assert result["status"] == "complete" and result["artifact_results"][0]["coverage"]["reviewed_rows"] == 1


def test_assessment_failure_waiver_and_resume_keep_separate_checkpoints(tmp_path):
    inputs = workload()
    calls = []
    failures = []
    ref = "S0001-R1"

    def execute(task):
        calls.append(task.metadata["stage"])
        if task.metadata["stage"] == "triage":
            return successful(task, f"SUSPICIOUS\t{ref}\tReview startup entry.\nEND")
        return successful(task, no_findings() if not failures else no_findings(f"DISMISS\t{ref}\tApproved startup entry."))

    def attempt(*, waiver=None, assessment_identity="assessment-model-1"):
        return run(
            inputs, tmp_path, execute,
            chunk_recovery=recovery.ChunkRecovery(tmp_path / "triage.json", "triage-model-1", reuse=True),
            assessment_recovery=recovery.ChunkRecovery(tmp_path / "assessment.json", assessment_identity, reuse=True),
            chunk_failed=lambda task, record, _prompts: failures.append((task.task_id, record["stage"])),
            chunk_waiver=waiver,
        )

    failed = attempt()
    assert calls == ["triage", "assessment"]
    assert failed["artifact_results"][0]["coverage"]["reviewed_rows"] == 0
    assert failed["status"] != "complete"
    assert len(failures) == 1 and failures[0][1] == "assessment"
    assert (tmp_path / "triage.json").is_file() and not (tmp_path / "assessment.json").exists()

    calls.clear()
    waived = attempt(waiver=lambda task: "Reviewed separately" if task.task_id == failures[0][0] else None)
    assert calls == []
    assert waived["status"] != "complete"
    waived_packet, = (record for record in waived["tasks"] if record["stage"] == "assessment")
    assert waived_packet["status"] == "waived" and ref in waived_packet["error"]

    completed = attempt()
    assert calls == ["assessment"]
    assert completed["status"] == "complete"
    dismissal, = completed["artifact_results"][0]["assessment_dismissals"]
    assert (dismissal["ref"], dismissal["source"]["flow_id"]) == (ref, "F.0")
    assert all("SYNTHETIC_ROW_VALUE" not in (tmp_path / name).read_text() for name in ("triage.json", "assessment.json"))
    calls.clear()
    assert all(task.get("reused") for task in attempt()["tasks"])
    assert calls == []
    attempt(assessment_identity="assessment-model-2")
    assert calls == ["assessment"]


@pytest.mark.parametrize("invalid_flags", [
    {},
    [{"kind": "SUSPICIOUS", "ref": "S0001-R1", "notes": "Review service", "priority": "high"}],
])
def test_malformed_cached_flags_trigger_fresh_triage(tmp_path, invalid_flags):
    inputs = workload()
    path = tmp_path / "triage.json"
    calls = []

    def execute(task):
        calls.append(task.metadata["stage"])
        return successful(task, "END")

    def attempt():
        return run(inputs, tmp_path, execute, chunk_recovery=recovery.ChunkRecovery(path, "profile-a", reuse=True))

    assert attempt()["status"] == "complete"
    state = json.loads(path.read_text())
    entry, = state["accepted"].values()
    entry["result"]["flags"] = invalid_flags
    entry["result_sha256"] = recovery.fingerprint(entry["result"])
    path.write_text(json.dumps(state))

    assert attempt()["status"] == "complete"
    assert attempt()["tasks"][0]["reused"]
    assert calls == ["triage", "triage"]


def test_multichunk_autoruns_none_preserves_curation_and_dismissal_across_clean_chunk(tmp_path):
    artifact = "Windows.Sysinternals.Autoruns"
    inputs = workload(3, artifact=artifact, evidence_tokens=65)
    assert [chunk["row_count"] for chunk in inputs["plan"]["chunks"]] == [1, 1, 1]
    calls = []

    def execute(task):
        stage = task.metadata["stage"]
        index = task.metadata["chunk"]["task_chunk_index"]
        calls.append((stage, index))
        ref = f"S0001-R{index + 1}"
        if stage == "triage":
            records = [f"POTENTIAL_GOLDEN\t{ref}\tConsider for baseline.\nEND",
                       f"SUSPICIOUS\t{ref}\tUnusual entry.\nEND", "END"]
            return successful(task, records[index])
        if stage == "assessment" and index < 2:
            disposition = (f"UPLIFT\t{ref}\tsite\tExpected site startup entry." if index == 0 else
                           f"DISMISS\t{ref}\tSigned expected service.")
            return successful(task, no_findings(disposition))
        pytest.fail(f"Unexpected call {stage} for chunk {index}")

    result = run(inputs, tmp_path, execute)
    assert sorted(calls) == [("assessment", 0), ("assessment", 1), ("triage", 0), ("triage", 1), ("triage", 2)]
    artifact_result, = result["artifact_results"]
    assert artifact_result["coverage"]["reviewed_rows"] == 3
    assert artifact_result["status"] == "complete" and artifact_result["findings"] == []
    golden, = artifact_result["uplift_candidates"]
    dismissed, = artifact_result["assessment_dismissals"]
    assert (golden["ref"], golden["scope"], golden["summary"]) == ("S0001-R1", "site", "Expected site startup entry.")
    assert "fields" not in golden and "fields" not in dismissed
    assert "SYNTHETIC_ROW_VALUE" not in str(artifact_result)
    assert (dismissed["ref"], dismissed["reason"]) == ("S0001-R2", "Signed expected service.")
    assert all(row["source"]["flow_id"] == "F.0" and row["source"]["artifact"] == artifact for row in (golden, dismissed))
    assert result["host_result"]["review_status"] == "not_requested"
