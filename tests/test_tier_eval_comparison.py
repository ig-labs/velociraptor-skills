"""Exercise P0/P2 pairing and regression gates with synthetic offline receipts."""
import copy
import hashlib
import json
import subprocess
import sys

import pytest

from test_tier_eval import SCORER, capture, request, write_jsonl
from vraptor.analyze.flow_runtime import DETECTRAPTOR_EVTX_ARTIFACT
from vraptor.autoruns import BASE_AUTORUNS_ARTIFACT


ARTIFACTS = {"generic": "Example.Events", "autoruns": BASE_AUTORUNS_ARTIFACT,
             "detectraptor": DETECTRAPTOR_EVTX_ARTIFACT}
CAPABILITIES = [f"{family}-{kind}" for family in ARTIFACTS for kind in ("flow", "hunt")]
PRIORITIES = ("high", "critical")


def save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def review(arm, case, matches):
    digest = hashlib.sha256((arm / case["result"]).read_bytes()).hexdigest()
    save(arm / case["adjudication"], {"result_sha256": digest, "matches": matches})


def make_arm(arm, operation_start):
    arm.mkdir(parents=True)
    cases, usage = [], []
    for index, capability in enumerate(CAPABILITIES, operation_start):
        family, kind = capability.split("-")
        artifact = ARTIFACTS[family]
        source = {"client_id": "C.synthetic", "flow_id": "F.synthetic", "artifact": artifact, "source": "Events"}
        labels = [{"id": f"label-{row}", "priority": priority, "evidence": [{**source, "row": row}]}
                  for row, priority in enumerate(PRIORITIES, 1)]
        findings = [{"id": f"F{row}", "report_priority": priority, "summary": f"Finding {row}",
                     "sources": [{**source, "source_alias": "S0001", "refs": f"S0001-R{row}"}]}
                    for row, priority in enumerate(PRIORITIES, 1)]
        scope = f"{capability}.scope.json"
        save(arm / scope, {"question": "Review all synthetic rows", "evidence": [source],
                           "source_rows": [{"event": row} for row in (1, 2)]})
        case = {"case_id": capability, "capability": capability, "scope": scope,
                "result": f"{capability}.json", "findings": labels, "adjudication": f"{capability}.review.json"}
        operation = f"op-v1-{index:016x}"
        attempt = request(operation, f"{operation}-request", 10, 2, stage="chunk", route="high-volume")
        result = {"status": "complete", "review_status": "complete", "findings": findings}
        receipt = capture(arm, case["result"], result, operation, [attempt], hunt=kind == "hunt")
        path = arm / case["result"]
        payload = json.loads(path.read_text())
        native = payload["analyses"][0] if kind == "hunt" else payload
        native.update(status="complete", artifact=artifact, time_filter={"coverage": "not_requested"})
        if arm.name == "candidate":
            native["analysis_contract"] = "triage-assessment"
        if kind == "hunt":
            native.update(result_review_coverage="complete", target_execution_coverage="complete")
            case["hunt_id"] = native["hunt_id"]
        save(path, payload)
        review(arm, case, {"label-1": 1, "label-2": 2})
        cases.append(case)
        usage.extend([attempt, receipt])
    write_jsonl(arm / "token-usage.jsonl", usage)
    return cases


@pytest.fixture
def runs(tmp_path):
    root = tmp_path / ".local"
    return [(root / name, make_arm(root / name, start))
            for name, start in (("baseline", 1), ("candidate", 101))]


def compare(runs, *extra):
    for arm, cases in runs:
        write_jsonl(arm / "labels.jsonl", cases)
    baseline, candidate = (arm / "labels.jsonl" for arm, _ in runs)
    return subprocess.run([sys.executable, str(SCORER), str(baseline), "--compare", str(candidate), *extra],
                          capture_output=True, text=True, check=False)


def scored(runs, expected_code, *extra):
    proc = compare(runs, *extra)
    assert proc.stdout, proc.stderr
    report = json.loads(proc.stdout)
    code = proc.returncode
    reasons = {cap: result["reasons"] for cap, result in report["capabilities"].items() if result["reasons"]}
    assert code == expected_code, {"status": report["status"], "reasons": reasons}
    return report


def test_complete_pair_scores_each_capability(runs):
    result = scored(runs, 0)
    assert result["status"] == "pass"
    assert result["mode"] == "analyst"
    assert set(result["capabilities"]) == set(CAPABILITIES)
    for capability, scores in result["capabilities"].items():
        assert scores["status"] == "pass"
        for arm in ("baseline", "candidate"):
            assert scores[arm]["recall"]["critical_high"] == {"labelled": 2, "matched": 2, "recall": 1}
            assert scores[arm]["priority"]["quadratic_weighted_kappa"] == 1
        assert scores["relative"]["critical_high"] == {
            "retained": 2, "baseline_matched": 2, "retention": 1.0, "recall_delta": 0.0}
        pair, = scores["cases"]
        assert pair["case_id"] == capability
        assert sorted(pair["retained"]) == ["label-1", "label-2"]
        assert pair["lost"] == pair["gained"] == pair["missed_both"] == []
        assert pair["priority_changes"] == []


def test_new_gain_does_not_hide_a_lost_baseline_finding(runs):
    # Two high-priority labels are captured by different arms. Another 50 matched
    # high labels keep both aggregate recalls above 98% with defined kappa.
    for side, (arm, cases) in enumerate(runs):
        case = cases[0]
        payload = json.loads((arm / case["result"]).read_text())
        findings = payload["analysis_result"]["findings"]
        for row in range(3, 54):
            label = copy.deepcopy(case["findings"][0])
            label.update(id=f"label-{row}")
            label["evidence"][0]["row"] = row
            case["findings"].append(label)
            finding = copy.deepcopy(findings[0])
            finding.update(id=f"F{row}")
            finding["sources"][0]["refs"] = f"S0001-R{row}"
            findings.append(finding)
        save(arm / case["result"], payload)
        snapshot = json.loads((arm / case["scope"]).read_text())
        snapshot["source_rows"] = [{"event": row} for row in range(1, 54)]
        save(arm / case["scope"], snapshot)
        assignments = {f"label-{row}": row for row in range(1, 54)}
        assignments["label-3" if side == 0 else "label-1"] = None
        review(arm, case, assignments)
    result = scored(runs, 1)
    scores = result["capabilities"]["generic-flow"]
    assert result["status"] == scores["status"] == "fail"
    assert scores["baseline"]["recall"]["all"] == scores["candidate"]["recall"]["all"]
    assert scores["candidate"]["recall"]["critical_high"]["recall"] >= 0.98
    assert scores["relative"]["critical_high"] == {
        "retained": 51, "baseline_matched": 52, "retention": pytest.approx(51 / 52), "recall_delta": 0.0}
    assert scores["relative"]["high"]["retention"] == pytest.approx(50 / 51)
    assert scores["relative"]["critical"]["retention"] == 1.0
    pair, = scores["cases"]
    assert pair["lost"] == ["label-1"]
    assert pair["gained"] == ["label-3"]
    assert pair["priority_changes"] == []


def test_missing_capability_is_visible_and_inconclusive(runs):
    for _, cases in runs:
        cases.pop()
    result = scored(runs, 1)
    missing = result["capabilities"][CAPABILITIES[-1]]
    assert result["status"] == missing["status"] == "inconclusive"
    assert missing["relative"]["critical_high"] == {
        "retained": 0, "baseline_matched": 0, "retention": None, "recall_delta": None}


def test_empty_baseline_makes_every_capability_inconclusive(runs):
    runs[0][1].clear()
    result = scored(runs, 1)
    assert result["status"] == "inconclusive"
    for capability in result["capabilities"].values():
        assert capability["status"] == "inconclusive"
        assert capability["relative"]["all"]["retention"] is None


def test_semantic_gate_needs_adjudication_in_both_arms(runs):
    candidate = runs[1][1][0]
    del candidate["adjudication"]
    scores = scored(runs, 1)
    assert scores["capabilities"][candidate["capability"]]["status"] == "inconclusive"
    smoke = scored(runs, 0, "--synthetic")
    assert smoke["mode"] == "synthetic"
    assert smoke["capabilities"][candidate["capability"]]["status"] == "pass"


def test_undefined_priority_agreement_is_inconclusive(runs):
    for arm, cases in runs:
        case = cases[0]
        case["findings"].pop()
        review(arm, case, {"label-1": 1})
    scores = scored(runs, 1)["capabilities"]["generic-flow"]
    assert scores["candidate"]["priority"]["quadratic_weighted_kappa"] is None
    assert scores["status"] == "inconclusive"


@pytest.mark.parametrize(("dimension", "value"), [
    ("result_review_coverage", "partial"),
    ("target_execution_coverage", "not_assessed"),
])
def test_changed_hunt_coverage_cannot_establish_recall(runs, dimension, value):
    arm, cases = runs[1]
    case = next(c for c in cases if c["capability"] == "generic-hunt")
    path = arm / case["result"]
    payload = json.loads(path.read_text())
    payload["analyses"][0][dimension] = value
    save(path, payload)
    review(arm, case, {"label-1": 1, "label-2": 2})
    scores = scored(runs, 1)["capabilities"]["generic-hunt"]
    assert scores["status"] == "inconclusive"


@pytest.mark.parametrize("change", ["anchor", "priority", "scope"])
def test_changed_ground_truth_or_evidence_rejected(runs, change):
    arm, cases = runs[1]
    case = cases[0]
    if change == "anchor":
        case["findings"][0]["evidence"][0]["row"] += 100
    elif change == "priority":
        case["findings"][0]["priority"] = "medium"
    else:
        save(arm / case["scope"], {"source_rows": []})
    proc = compare(runs)
    assert proc.returncode == 2
    assert proc.stderr and not proc.stdout


def test_missing_snapshot_keeps_result_inconclusive(runs):
    case = runs[1][1][0]
    del case["scope"]
    scores = scored(runs, 1)
    assert scores["status"] == scores["capabilities"][case["capability"]]["status"] == "inconclusive"


def test_case_missing_from_one_arm_keeps_capability_inconclusive(runs):
    baseline_only = runs[1][1].pop(0)
    scores = scored(runs, 1)
    assert scores["status"] == scores["capabilities"][baseline_only["capability"]]["status"] == "inconclusive"


@pytest.mark.parametrize("reuse", ["digest", "operation"])
def test_same_run_cannot_serve_both_arms(runs, reuse):
    baseline, candidate = runs
    arm, cases = candidate
    case = cases[0]
    original_path = baseline[0] / baseline[1][0]["result"]
    if reuse == "digest":
        (arm / case["result"]).write_bytes(original_path.read_bytes())
    else:
        original_op = json.loads(original_path.read_text())["operation_id"]
        path = arm / case["result"]
        payload = json.loads(path.read_text())
        payload["operation_id"] = original_op
        payload["token_usage"]["operation_id"] = original_op
        # Route this case to the original operation ledger so each receipt
        # independently satisfies usage accounting before the pair is checked.
        payload["token_usage"]["log_file"] = str(baseline[0] / "token-usage.jsonl")
        save(path, payload)
    review(arm, case, {"label-1": 1, "label-2": 2})
    proc = compare(runs)
    assert proc.returncode == 2
    assert proc.stderr and not proc.stdout


@pytest.mark.parametrize("declared", ["autoruns-flow", "generic-hunt"])
def test_receipt_kind_and_evidence_restrict_capability(runs, declared):
    for _, cases in runs:
        cases[0]["capability"] = declared
    proc = compare(runs)
    assert proc.returncode == 2
    assert proc.stderr and not proc.stdout


@pytest.mark.parametrize("capability", ["detectraptor-flow", "detectraptor-hunt"])
def test_detectraptor_priority_changes_remain_visible_with_equal_kappa(runs, capability):
    for (arm, cases), priority in zip(runs, ("high", "medium")):
        case = next(case for case in cases if case["capability"] == capability)
        case["findings"].reverse()
        path = arm / case["result"]
        payload = json.loads(path.read_text())
        native = payload["analyses"][0] if "analyses" in payload else payload
        for finding in native["analysis_result"]["findings"]:
            finding["report_priority"] = priority
        save(path, payload)
        review(arm, case, {"label-1": 1, "label-2": 2})

    scores = scored(runs, 0)["capabilities"][capability]
    assert scores["status"] == "pass"
    assert scores["baseline"]["priority"]["quadratic_weighted_kappa"] == 0
    assert scores["candidate"]["priority"]["quadratic_weighted_kappa"] == 0
    pair, = scores["cases"]
    assert pair["retained"] == ["label-1", "label-2"]
    assert pair["priority_changes"] == [
        {"label_id": "label-1", "expected_priority": "high", "baseline_priority": "high",
         "candidate_priority": "medium"},
        {"label_id": "label-2", "expected_priority": "critical", "baseline_priority": "high",
         "candidate_priority": "medium"},
    ]


def test_priority_regression_is_visible_with_unchanged_recall(runs):
    arm, cases = runs[1]
    case = cases[0]
    path = arm / case["result"]
    payload = json.loads(path.read_text())
    for finding, priority in zip(payload["analysis_result"]["findings"], reversed(PRIORITIES)):
        finding["report_priority"] = priority
    save(path, payload)
    review(arm, case, {"label-1": 1, "label-2": 2})
    scores = scored(runs, 1)["capabilities"][case["capability"]]
    assert scores["baseline"]["recall"] == scores["candidate"]["recall"]
    assert scores["baseline"]["priority"]["quadratic_weighted_kappa"] == 1
    assert scores["candidate"]["priority"]["quadratic_weighted_kappa"] == -1
    assert scores["status"] == "fail"


def test_zero_recall_fails_even_when_kappa_is_undefined(runs):
    arm, cases = runs[1]
    case = cases[0]
    review(arm, case, {"label-1": None, "label-2": None})
    scores = scored(runs, 1)["capabilities"][case["capability"]]
    assert scores["candidate"]["recall"]["all"]["recall"] == 0
    assert scores["candidate"]["priority"]["quadratic_weighted_kappa"] is None
    assert scores["status"] == "fail"


def test_newly_unranked_finding_cannot_disappear_from_agreement(runs):
    for side, (arm, cases) in enumerate(runs):
        case = cases[0]
        path = arm / case["result"]
        payload = json.loads(path.read_text())
        finding = copy.deepcopy(payload["analysis_result"]["findings"][0])
        finding.update(id="F3", report_priority="high" if side == 0 else "unranked")
        finding["sources"][0]["refs"] = "S0001-R3"
        payload["analysis_result"]["findings"].append(finding)
        save(path, payload)
        label = copy.deepcopy(case["findings"][0])
        label["id"] = "label-3"
        label["evidence"][0]["row"] = 3
        case["findings"].append(label)
        snapshot = json.loads((arm / case["scope"]).read_text())
        snapshot["source_rows"].append({"event": 3})
        save(arm / case["scope"], snapshot)
        review(arm, case, {"label-1": 1, "label-2": 2, "label-3": 3})
    scores = scored(runs, 1)["capabilities"]["generic-flow"]
    assert scores["baseline"]["priority"]["quadratic_weighted_kappa"] == 1
    assert scores["candidate"]["priority"]["quadratic_weighted_kappa"] == 1
    assert scores["candidate"]["priority"]["unranked"] == 1
    assert scores["cases"][0]["newly_unranked"] == ["label-3"]
    assert scores["cases"][0]["priority_changes"] == [
        {"label_id": "label-3", "expected_priority": "high", "baseline_priority": "high",
         "candidate_priority": "unranked"}]
    assert scores["status"] == "fail"


@pytest.mark.parametrize("reuse", ["zero_attempts", "synthesis_hit"])
def test_reused_analysis_cannot_prove_model_recall(runs, reuse):
    arm, cases = runs[1]
    case = cases[0]
    path = arm / case["result"]
    payload = json.loads(path.read_text())
    if reuse == "synthesis_hit":
        payload["analysis_result"]["synthesis_metrics"] = {"mode": "full", "cache_hit": True, "task_attempts": 0}
    else:
        usage = payload["token_usage"]
        usage.update(attempts=0, input_tokens=0, output_tokens=0, log_file=None)
    save(path, payload)
    review(arm, case, {"label-1": 1, "label-2": 2})
    scores = scored(runs, 1)["capabilities"][case["capability"]]
    assert scores["status"] == "inconclusive"


def test_two_distinct_legacy_runs_cannot_establish_p2_recall(runs):
    arm, cases = runs[1]
    case = cases[0]
    path = arm / case["result"]
    payload = json.loads(path.read_text())
    del payload["analysis_contract"]
    save(path, payload)
    review(arm, case, {"label-1": 1, "label-2": 2})
    scores = scored(runs, 1)["capabilities"][case["capability"]]
    assert scores["candidate"]["recall"]["all"]["recall"] == 1
    assert scores["status"] == "inconclusive"
