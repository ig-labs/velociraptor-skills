"""Offline recovery projections and exact-input retry feedback."""

import asyncio
import json

import pytest

from vraptor import cli, settings
from vraptor.agent.runtime import AgentRequest, AgentResult
from vraptor.analyze import checkpoints, group_resume, recovery, recovery_report, runtime, saved, synthesis
from vraptor.common.hashing import sha256_file, sha256_json


def _fixture(tmp_path, *, failure=True, final="complete", contract_only=False):
    case = tmp_path / "case"
    folder = case / "systems/node/collection/requests/request"
    root = folder / "analysis"
    report = root / "artifact-analysis/events.md"
    report.parent.mkdir(parents=True)
    report.write_text("Private report")
    identity = {"hostname": "node", "client_id": "C.1", "request_id": "request"}
    origin = {"org_id": "root", "server_identity": "test-server"}
    state = {**identity, "investigation_id": "case", "artifact_preflight": origin,
             "requested_artifacts": ["Events"], "artifact_flows": {"Events": {"flow_id": "F.1"}}}
    (folder / "state.json").write_text(json.dumps(state))
    params = dict.fromkeys(group_resume.FIELDS)
    params.update(question="Private question", time_after="2025-01-01T00:00:00Z", time_field=["event"],
                  task_mode="host-forensics", response_depth="rapid", synthesis="full")
    receipt = {"identity": {**identity, "investigation_id": "case", **origin}, "schema_version": 1,
               "execution_fingerprint": "" if contract_only else "test-execution",
               "settings": {} if contract_only else params, "analysis_contract": "triage-assessment"}
    (root / "host-review-settings.json").write_text(json.dumps({**receipt, "fingerprint": sha256_json(receipt)}))
    entry = {"artifact": "Events", "flow_id": "F.1", "velociraptor_state": "FINISHED", "total_rows": 12,
             "report_file": str(report), "report_sha256": sha256_file(report),
             "analysis_status": "failed" if failure else "complete",
             "result": {"status": "failed" if failure else "complete"},
             "diagnostics": [{"stage": "triage", "status": "accepted"}]}
    if failure:
        entry["diagnostics"].append({"stage": "assessment", "status": "failed", "attempts": 3})
    checkpoint = {**identity, "schema_version": checkpoints.REQUEST_CHECKPOINT_SCHEMA_VERSION,
                  "source_observation": {"all_artifacts_expected_complete": True},
                  "artifact_summaries": [entry], "unreviewed_artifact_flows": [],
                  "analysis_contract": receipt["analysis_contract"], "question": params["question"],
                  "task_mode": "host_forensics", "response_depth": "rapid",
                  "time_filter": {"time_after": params["time_after"], "requested_time_fields": ["event"]},
                  "result": {"synthesis_metrics": {"mode": "full"}, "final_review": {"status": final},
                             "troubleshooting": {"resume_command": "Private untrusted command"}}}
    path = root / "request-analysis.json"
    _save(path, checkpoint)
    return case, path


def _save(path, checkpoint):
    checkpoint["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(checkpoint)
    path.write_text(json.dumps(checkpoint))


def test_recovery_command_is_offline_and_pins_existing_flows(tmp_path, monkeypatch, capsys):
    case, _ = _fixture(tmp_path, final="failed")
    monkeypatch.setattr(settings, "resolve", lambda *a, **kw: pytest.fail("loaded credentials"))
    before = {p: sha256_file(p) for p in case.rglob("*") if p.is_file()}
    assert cli.main(["reports", "recovery", "--id", "case", "--case-root", str(tmp_path),
                     "--host", "node", "--client", "C.1", "--request-id", "request", "--format", "json"]) == 0
    output = capsys.readouterr().out
    assert "Private" not in output
    data = json.loads(output)
    assert data["model_calls"] == data["acquisition_calls"] == 0
    assert data["failed_stages"] == {"assessment": 1} and data["final_review_counts"] == {"failed": 1}
    row, = data["requests"]
    assert data["question_count"] == 1 and len(row["question_sha256"]) == 64
    assert row["caller_review_status"] == "unverified"
    assert {"artifact_review", "final_review", "row_counts"} <= set(row["coverage_gaps"])
    item, = row["coverage"]["flows"]
    assert item["failed_attempts"] == 3 and item["recorded_accepted_triage"] == 1
    assert row["suggested_argv"] == [
        "vraptor", "analyze", "--case-root", str(tmp_path), "--id", "case", "--client", "C.1",
        "--request-id", "request", "--expected-flow-set", row["flow_set_sha256"], "--retry-failed",
    ]
    assert before == {p: sha256_file(p) for p in case.rglob("*") if p.is_file()}
    assert "Private" not in recovery_report.render_text(data)


@pytest.mark.parametrize("change", ["contract_only", "time", "scope", "receipt"])
def test_incomplete_settings_withhold_retry(tmp_path, change):
    case, path = _fixture(tmp_path, contract_only=change == "contract_only")
    checkpoint = json.loads(path.read_bytes())
    if change == "time":
        checkpoint["time_filter"]["time_after"] = ""
    elif change == "scope":
        checkpoint["time_filter"]["requested_time_fields"] = []
    elif change == "receipt":
        path.with_name("host-review-settings.json").write_text("{}")
    _save(path, checkpoint)
    row, = recovery_report.inspect_case(case)["requests"]
    assert row["next_action"] == "verify_original_scope" and not row["suggested_argv"]


@pytest.mark.parametrize("change", ["report", "flow", "schema", "checkpoint", "client", "redirect", "duplicate"])
def test_unverified_checkpoints_excluded_from_coverage(tmp_path, change):
    case, path = _fixture(tmp_path)
    state = path.parents[1] / "state.json"
    if change == "report":
        (path.parent / "artifact-analysis/events.md").write_text("edited")
    elif change in {"flow", "client"}:
        state.write_text(state.read_text().replace("F.1" if change == "flow" else "C.1", "other"))
    elif change == "checkpoint":
        path.write_text(path.read_text().replace("Private question", "changed"))
    elif change == "redirect":
        path.rename(tmp_path / "outside")
        path.symlink_to(tmp_path / "outside")
    else:
        record = json.loads(path.read_bytes())
        if change == "schema":
            record["schema_version"] = -1
        else:
            record["artifact_summaries"] *= 2
        _save(path, record)
    data = recovery_report.inspect_case(case)
    assert data["invalid_checkpoints"] == [str(path.relative_to(case))]
    assert not data["requests"] and data["artifact_count"] == 0


def test_request_without_checkpoint_never_inherits_another_review(tmp_path):
    case, path = _fixture(tmp_path)
    folder = path.parents[2] / "later"
    folder.mkdir()
    (folder / "state.json").write_text(json.dumps({
        "investigation_id": "case", "request_id": "later", "hostname": "node", "client_id": "C.1",
    }))
    report = recovery_report.inspect_case(case)
    assert report["request_count"] == report["artifact_count"] == 1
    assert report["requests_without_checkpoint"] == [{"hostname": "node", "client_id": "C.1", "request_id": "later"}]
    exact = recovery_report.inspect_case(case, request_id="later")
    assert not exact["requests"] and exact["requests_without_checkpoint"]


def test_summarize_only_for_current_failed_final(tmp_path):
    case, path = _fixture(tmp_path, failure=False, final="failed")
    row, = recovery_report.inspect_case(case)["requests"]
    assert row["suggested_argv"] == ["vraptor", "summarize", "--checkpoint", str(path)]
    checkpoint, artifacts, plan = saved.load_accepted(path)
    source = synthesis.source_fingerprint(artifacts, question=checkpoint["question"], scope="host", plan=plan)
    result = {"status": "complete", "final_review": {"status": "complete"}}
    checkpoint["synthesis_cache"] = synthesis.cache_record(result, "key", source_identity=source)
    _save(path, checkpoint)
    row, = recovery_report.inspect_case(case)["requests"]
    assert row["final_review"] == "complete" and not row["suggested_argv"]
    checkpoint["question"] = "changed"
    _save(path, checkpoint)
    row, = recovery_report.inspect_case(case)["requests"]
    assert row["final_review"] == "failed" and row["next_action"] == "retry_final_review"


@pytest.mark.parametrize("change", ["none", "input", "stage", "task", "provider", "budget", "accepted"])
def test_exact_validation_feedback_does_not_change_identity_or_retry_limit(change):
    task = AgentRequest(task_id="host-analysis-synthesis", prompt="base", output_name="test",
                        metadata={"stage": "host-synthesis"})
    attempt = {"category": "validation_failed", "defects": [
        {"code": "unsupported_record", "record": "FINDINGS", "message": "private", "ref": "private"},
    ]}
    record = {"status": "failed", "task_id": task.task_id, "stage": "host-synthesis",
              "inputs": {"input_sha256": recovery.fingerprint("base")}, "attempt_history": [attempt]}
    if change == "stage":
        record["stage"] = "assessment"
    if change == "input":
        record["inputs"]["input_sha256"] = recovery.fingerprint("other")
    if change == "task":
        record["task_id"] = "other"
    if change == "provider":
        attempt["category"] = "timeout"
    if change == "accepted":
        record["status"] = "accepted"
    seen = []

    def execute(current):
        seen.append(current.prompt)
        return AgentResult(task_id=current.task_id, status="succeeded", output="ok", elapsed_seconds=0,
                           output_file="", events_file="", manifest_file="")

    failures = recovery.final_failures({"result": {"troubleshooting": {"failed_stages": [record]}}})
    _, records = asyncio.run(runtime._validated_pool_async(
        [task], max_concurrency=1, execute=execute, prior_failures=failures, correction_attempts=0,
        validate=lambda current, output: {"status": "complete"}, retry_prompt_error=lambda prompt: change == "budget",
    ))
    actual = recovery.task_diagnostics(records[task.task_id])
    assert len(seen) == 1 and "private" not in seen[0]
    assert actual["inputs"]["input_sha256"] == recovery.fingerprint("base")
    assert bool(actual.get("prior_feedback")) == (change == "none")
    if change == "none":
        assert "Inside FINDINGS" in seen[0]
    else:
        assert seen == ["base"]
