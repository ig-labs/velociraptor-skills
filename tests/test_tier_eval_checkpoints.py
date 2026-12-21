"""Integrity and coverage of the native offline checkpoint inputs."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from vraptor.analyze import checkpoints, coordinator
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import build_artifact_policy
from vraptor.common.hashing import sha256_json

from test_tier_eval import HOST_OP, HUNT_OP, capture, host_finding, label, score
from test_tiered_routing_parity import model_profile

SCORER = Path(__file__).resolve().parents[1] / "utils/tier-eval.py"


@pytest.mark.parametrize("scope", ["host", "hunt"])
def test_published_checkpoint_integrity_and_unbound_usage(tmp_path, scope):
    folder = tmp_path / ".local"
    folder.mkdir()
    source = {"client_id": "C.syn", "flow_id": "F.syn", "artifact": "Example.Rows",
              "source": "Items", "source_alias": "S0001", "source_row_number": 9}
    finding = {"id": "F1", "report_priority": "high", "evidence": [
        {"ref": "S0001-R9", "source": source, "artifact": source["artifact"]}]}
    result = {"findings": [finding], "status": "complete"}
    if scope == "host":
        checkpoint = {"artifact_summaries": [], "result": result}
        checkpoint["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(checkpoint)
    else:
        checkpoint = {"checkpoint": {"result": result, "result_sha256": sha256_json(result, ensure_ascii=False)}}
    path = folder / "native.json"
    path.write_text(json.dumps(checkpoint))
    label = {"case_id": "example", "result": path.name, "findings": [
        {"id": "item", "priority": "high", "evidence": [
            {key: source[key] for key in ("client_id", "flow_id", "artifact", "source")} | {"row": 9}]}]}
    labels = folder / "labels.jsonl"
    labels.write_text(json.dumps(label) + "\n")
    command = [sys.executable, str(SCORER), str(labels)]
    valid = subprocess.run(command, capture_output=True, text=True, check=True)
    report = json.loads(valid.stdout)
    assert report["recall"]["high"] == {"labelled": 1, "matched": 1, "recall": 1.0}
    assert report["tokens"] == {"groups": [], "complete": False}
    assert report["cases"][0]["coverage"]["overall"] == "unknown"
    assert report["coverage"] == {"overall": "unknown", "case_counts": {"complete": 0, "partial": 0, "unknown": 1}}
    if scope == "hunt":
        checkpoint["partial_candidates"] = {"status": "partial"}
        path.write_text(json.dumps(checkpoint))
        assert subprocess.run(command, capture_output=True).returncode != 0
        del checkpoint["partial_candidates"]
    result["findings"] = []
    path.write_text(json.dumps(checkpoint))
    invalid = subprocess.run(command, capture_output=True, text=True)
    assert invalid.returncode == 2 and "fingerprint" in invalid.stderr


@pytest.mark.parametrize("target,expected", [("complete", "complete"), ("incomplete", "partial"), ("not_assessed", "complete")])
@pytest.mark.parametrize("model_profile", [False], indirect=True)
def test_generated_hunt_receipt_and_checkpoint_keep_target_coverage(
    tmp_path, model_profile, target, expected, legacy_analysis
):
    from test_flow_analysis import FakeFlowApi, flow_row

    folder = tmp_path / ".local"
    folder.mkdir()
    _, execution, _, _ = model_profile
    api = FakeFlowApi([flow_row("C.1", "F.1", artifact="Artifact.One")], {("C.1", "F.1"): [{"Value": "example"}]})
    native = coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id="H.1", hunt_state="STOPPED", reported_result_rows=1,
        target_execution_coverage=target, selected_artifacts=["Artifact.One"], question="Assess",
        hunt_root=folder / "H.1", spec=execution, limits=resolve_analysis_limits({}, execution=execution),
        policy_snapshot=build_artifact_policy(profiles={}),
    )
    usage = capture(folder, "operation.json", {}, HUNT_OP, hunt=True)
    (folder / "operation.json").write_text(json.dumps({
        "operation_id": HUNT_OP, "token_usage": usage, "analyses": [native],
    }))
    cases = []
    for name, path in {"receipt": "operation.json", "checkpoint": native["analysis_state_file"]}.items():
        cases.append({"case_id": name, "result": path, "hunt_id": "H.1", "findings": [
            label("reported", "high", 1, artifact="Artifact.One", client_id="C.1", flow_id="F.1", source="hunt_results"),
        ]})
    run = score(folder, cases)
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["coverage"]["overall"] == expected
    assert report["coverage"]["case_counts"][expected] == 2
    assert report["recall"]["high"] == {"labelled": 2, "matched": 2, "recall": 1.0}
    for case in report["cases"]:
        assert case["analysis_status"] == "complete"
        assert case["status"] == expected
        assert case["coverage"] == {
            "overall": expected, "result_review": "complete", "target_execution": target, "time_filter": "not_requested",
        }


def test_historical_hunt_success_with_missing_coverage_and_mixed_host_outcomes(tmp_path):
    folder = tmp_path / ".local"
    folder.mkdir()
    findings = [host_finding("X", "high", "S0001-R1"), host_finding("Y", "low", "S0001-R2")]
    result = {"status": "complete", "review_status": "complete", "findings": findings}
    labels = [label("high", "high", 1), label("low", "low", 2)]
    capture(folder, "old.json", result, HUNT_OP, hunt=True)
    old_path = folder / "old.json"
    receipt = json.loads(old_path.read_text())
    receipt["analyses"][0]["status"] = "complete"
    old_path.write_text(json.dumps(receipt))
    cases = [{"case_id": "old", "result": "old.json", "findings": labels}]
    capture(folder, "host.json", result, HOST_OP)
    cases.append({"case_id": "host", "result": "host.json", "findings": labels})

    run = score(folder, cases)
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["coverage"] == {"overall": "unknown", "case_counts": {"complete": 1, "partial": 0, "unknown": 1}}
    assert report["cases"][0]["coverage"] == dict.fromkeys(("overall", "result_review", "target_execution", "time_filter"), "unknown")

    host = {"artifact_summaries": [], "status": "complete_with_failures", "result": result,
            "time_filter": {"coverage": "unsupported"}}
    host["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(host)
    (folder / "partial.json").write_text(json.dumps(host))
    cases.append({"case_id": "partial", "result": "partial.json", "findings": labels})
    run = score(folder, cases)
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["coverage"] == {"overall": "partial", "case_counts": {"complete": 1, "partial": 1, "unknown": 1}}
    assert report["cases"][2]["status"] == "complete_with_failures"
    assert report["cases"][2]["coverage"] == {"overall": "partial", "result_review": "complete", "time_filter": "unsupported"}
    assert report["recall"]["all"] == {"labelled": 6, "matched": 6, "recall": 1.0}
    assert report["priority"]["quadratic_weighted_kappa"] == 1.0


def test_host_receipt_filter_limitation_and_invalid_native_coverage(tmp_path):
    folder = tmp_path / ".local"
    folder.mkdir()
    result = {"status": "complete", "findings": [], "coverage": {"overall": "incomplete", "time_filter": "failed"}}
    capture(folder, "host.json", result, HOST_OP)
    case = {"case_id": "host", "result": "host.json", "findings": []}
    run = score(folder, [case])
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["coverage"]["overall"] == "partial"
    assert report["cases"][0]["coverage"]["time_filter"] == "failed"

    result["coverage"] = "invalid"
    capture(folder, "host.json", result, HOST_OP)
    invalid = score(folder, [case])
    assert invalid.returncode == 2 and "labels line 1" in invalid.stderr and not invalid.stdout
