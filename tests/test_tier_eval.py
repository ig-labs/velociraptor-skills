"""Synthetic cross-case checks through the public tier evaluation entry point."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest
from vraptor.analyze import flow, flow_runtime
from vraptor.common.hashing import sha256_json


SCORER = Path(__file__).resolve().parents[1] / "utils" / "tier-eval.py"
HOST_OP = "op-v1-1111111111111111"
HUNT_OP = "op-v1-2222222222222222"
OTHER_OP = "op-v1-3333333333333333"
SOURCE = {"client_id": "C.synthetic", "flow_id": "F.synthetic",
          "artifact": "Synthetic.Events", "source": "Events"}


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def score(directory, cases):
    labels_file = directory / "labels.jsonl"
    write_jsonl(labels_file, cases)
    return subprocess.run(
        [sys.executable, str(SCORER), str(labels_file)], cwd=directory,
        capture_output=True, text=True, check=False,
    )


@pytest.fixture
def directory(tmp_path):
    root = tmp_path / ".local" / "baseline"
    root.mkdir(parents=True)
    return root


def label(identity, priority, row, **source):
    return {"id": identity, "priority": priority, "evidence": [{**SOURCE, **source, "row": row}]}


def host_finding(identity, priority, refs):
    return {"id": identity, "report_priority": priority, "summary": "Synthetic result",
            "sources": [{**SOURCE, "source_alias": "S0001", "refs": refs}]}


def hunt_finding(identity, priority, row):
    return {"id": identity, "report_priority": priority,
            "evidence": [{"ref": f"S0002-R{row}", "artifact": SOURCE["artifact"],
                          "source": {**SOURCE, "source_alias": "S0002", "source_row_number": row}}]}


def request(operation, invocation, input_tokens, output_tokens, **fields):
    return {"schema_version": 1, "event": "request_usage", "operation_id": operation,
            "invocation_id": invocation, "attempt": 1, "provider": "openai",
            "model": "synthetic", "status": "complete", "usage_status": "reported",
            "input_tokens": input_tokens, "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens, "cached_input_tokens": 0, **fields}


def capture(directory, name, report, operation, requests=(), *, hunt=False):
    receipt = {
        "event": "operation_summary", "operation_id": operation,
        "log_file": str(directory / "token-usage.jsonl"), "attempts": len(requests),
        "input_tokens": sum(r["input_tokens"] for r in requests),
        "output_tokens": sum(r["output_tokens"] for r in requests),
        "log_complete": True, "usage_complete": True,
    }
    payload = {"operation_id": operation, "token_usage": receipt, "status": "complete"}
    if hunt:
        payload["analyses"] = [{"hunt_id": "H.synthetic", "analysis_result": report}]
    else:
        payload.update(client_id=SOURCE["client_id"], request_id="R.synthetic", analysis_result=report)
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")
    return receipt


def test_finding_and_ordinal_metrics_across_native_host_and_hunt_receipts(directory):
    host_usage = [request(HOST_OP, "h1", 18, 2, stage="chunk", route="high-volume")]
    hunt_usage = [request(HUNT_OP, "q1", 21, 3, stage="hunt-synthesis", route="synthesis"),
                  request(HUNT_OP, "q2", 10, 1)]
    host = {
        "status": "complete",
        "findings": [host_finding("F90", "low", "S0001-R1–R3, S0001-R18"),
                     host_finding("F80", "high", "S0001-R4"),
                     host_finding("F70", "unranked", "S0001-R6")],
        "relevant_context": [host_finding("context", "high", "S0001-R9")],
    }
    hunt = {"status": "complete", "findings": [hunt_finding("F3", "medium", 7),
                                              hunt_finding("F1", "critical", 15)]}
    host_receipt = capture(directory, "host.json", host, HOST_OP, host_usage)
    hunt_receipt = capture(directory, "hunt.json", hunt, HUNT_OP, hunt_usage, hunt=True)
    # Both inputs point at one ledger. Unrelated requests and summary totals
    # must not be added to per-attempt usage.
    write_jsonl(directory / "token-usage.jsonl",
                [*host_usage, request(OTHER_OP, "q1", 9999, 8888), *hunt_usage,
                 host_receipt, hunt_receipt])
    run = score(directory, [
        {"case_id": "host", "result": "host.json", "ledger": "token-usage.jsonl",
         "findings": [label("low", "low", 2), label("medium", "medium", 4),
                      label("unranked-by-model", "medium", 6), label("context-only", "high", 9)]},
        {"case_id": "hunt", "result": "hunt.json",
         "findings": [label("high", "high", 7), label("critical", "critical", 15),
                      label("wrong-flow", "critical", 15, flow_id="F.other")]},
    ])
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    for cohort, (matched, labelled) in {
        "all": (5, 7), "critical": (1, 2), "high": (1, 2), "critical_high": (2, 4),
    }.items():
        result = report["recall"][cohort]
        assert (result["matched"], result["labelled"]) == (matched, labelled)
        assert result["recall"] == pytest.approx(matched / labelled)
    # Two adjacent swaps in four equally frequent priority classes have
    # observed squared disagreement 1/2 and chance disagreement 5/2.
    assert report["priority"]["quadratic_weighted_kappa"] == pytest.approx(0.8)
    assert report["priority"]["paired"] == 4
    assert report["priority"]["unranked"] == 1
    assert {item["case_id"] for item in report["cases"]} == {"host", "hunt"}
    groups = {(g["stage"], g["route"]): (g["input_tokens"], g["output_tokens"], g["attempts"])
              for g in report["tokens"]["groups"]}
    assert groups == {("chunk", "high-volume"): (18, 2, 1),
                      ("hunt-synthesis", "synthesis"): (21, 3, 1),
                      ("unknown", "unknown"): (10, 1, 1)}
    assert report["tokens"]["complete"] is True


def test_single_priority_is_undefined_for_kappa_and_empty_recall_cohorts(directory):
    receipt = capture(directory, "host.json", {"findings": [host_finding("F1", "low", "S0001-R2")]}, HOST_OP)
    write_jsonl(directory / "token-usage.jsonl", [receipt])
    run = score(directory, [{"case_id": "one", "result": "host.json", "findings": [label("a", "low", 2)]}])
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["priority"]["quadratic_weighted_kappa"] is None
    assert report["recall"]["all"]["recall"] == 1
    assert report["recall"]["critical_high"]["recall"] is None


@pytest.mark.parametrize("predicted, labels", [
    ([host_finding("F1", "low", "S0001-R1"), host_finding("F2", "low", "S0001-R1")],
     [label("one", "low", 1)]),
    ([host_finding("F1", "high", "S0001-R1–R3")],
     [label("one", "high", 1), label("two", "low", 2)]),
    ([], [label("duplicate", "low", 1), label("duplicate", "high", 2)]),
    ([], [label("invalid", "extreme", 1)]),
    ([], [label("invalid", "low", 0)]),
])
def test_invalid_or_ambiguous_labels_never_produce_a_score(directory, predicted, labels):
    receipt = capture(directory, "host.json", {"findings": predicted}, HOST_OP)
    write_jsonl(directory / "token-usage.jsonl", [receipt])
    run = score(directory, [{"case_id": "bad", "result": "host.json", "findings": labels}])
    assert run.returncode != 0
    assert run.stderr
    assert not run.stdout


def test_each_label_requires_all_its_evidence_in_the_same_finding(directory):
    findings = [host_finding("F1", "critical", "S0001-R1"),
                host_finding("F2", "critical", "S0001-R2")]
    receipt = capture(directory, "host.json", {"findings": findings}, HOST_OP)
    write_jsonl(directory / "token-usage.jsonl", [receipt])
    both = label("two-distinct-observations", "critical", 1)
    both["evidence"].append({**SOURCE, "row": 2})
    run = score(directory, [{"case_id": "two", "result": "host.json", "findings": [both]}])
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["recall"]["critical"]["matched"] == 0
    assert result["cases"][0]["missed"] == ["two-distinct-observations"]


def test_missing_attempts_report_known_totals_with_incomplete_attribution(directory):
    rows = [
        request(HOST_OP, "first", 8, 2, stage="chunk", route="high-volume"),
        request(HOST_OP, "rotated-away", 20, 4, stage="host-synthesis", route="synthesis"),
    ]
    receipt = capture(directory, "host.json", {"findings": []}, HOST_OP, rows)
    write_jsonl(directory / "token-usage.jsonl", [rows[0], receipt])
    run = score(directory, [{"case_id": "partial", "result": "host.json", "findings": []}])
    assert run.returncode == 0, run.stderr
    tokens = json.loads(run.stdout)["tokens"]
    assert tokens["complete"] is False
    assert {(g["stage"], g["input_tokens"], g["output_tokens"]) for g in tokens["groups"]} == {
        ("chunk", 8, 2), ("unknown", 20, 4),
    }


HUNT = "H.synthetic"
PARTITION = flow.sha256_identity("detectraptor-evtx-detection-partition", {"detection": "Synthetic signal"})
DETECTION_SOURCE = {
    "client_id": "", "flow_id": HUNT, "artifact": flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT,
    "source": f"hunt_results:detection:{PARTITION}",
}
CONTEXT_SOURCE = {
    **DETECTION_SOURCE, "client_id": "C.synthetic", "flow_id": "", "source": "targeted_exact_payload_context",
}


def hunt_row(source, row, **provenance):
    return {"artifact": source["artifact"], "ref": f"S0001-R{row}",
            "source": {**source, "source_alias": "S0001", "source_row_number": row,
                       "scope_type": "hunt", "scope_id": HUNT, "hunt_id": HUNT, **provenance}}


def publish_hunt(directory, kind, result):
    if kind == "receipt":
        receipt = capture(directory, "hunt.json", result, HUNT_OP, hunt=True)
        write_jsonl(directory / "token-usage.jsonl", [receipt])
        return
    checkpoint = {"scope_type": "hunt", "scope_id": HUNT,
                  "checkpoint": {"result": result, "result_sha256": sha256_json(result, ensure_ascii=False)}}
    (directory / "hunt.json").write_text(json.dumps(checkpoint), encoding="utf-8")


@pytest.mark.parametrize("kind", ["receipt", "checkpoint"])
def test_detectraptor_aggregate_is_matched_by_partition_hunt_and_row(directory, kind):
    generic = {**DETECTION_SOURCE, "source": "hunt_results"}
    other_id = flow.sha256_identity("detectraptor-evtx-detection-partition", {"detection": "Another signal"})
    other = {**DETECTION_SOURCE, "source": f"hunt_results:detection:{other_id}"}
    if kind == "receipt":
        detection_evidence = {"sources": [
            {**DETECTION_SOURCE, "source_alias": "S0001", "refs": "S0001-R17–R18"},
            {**CONTEXT_SOURCE, "source_alias": "S0001", "refs": "S0001-R73"},
        ]}
    else:
        detection_evidence = {"evidence": [hunt_row(DETECTION_SOURCE, 17), hunt_row(DETECTION_SOURCE, 18),
                                           hunt_row(CONTEXT_SOURCE, 73)]}
    result = {"status": "complete", "findings": [
        {"id": "F1", "report_priority": "high", **detection_evidence},
        {"id": "F2", "report_priority": "low", "evidence": [hunt_row(generic, 18)]},
    ]}
    publish_hunt(directory, kind, result)
    run = score(directory, [{"case_id": "aggregate", "result": "hunt.json", "findings": [
        label("partition", "high", 18, **DETECTION_SOURCE),
        label("generic", "low", 18, **generic),
        label("different-partition", "high", 18, **other),
    ]}])
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["recall"]["all"]["matched"] == 2
    assert report["cases"][0]["missed"] == ["different-partition"]


@pytest.mark.parametrize("client", ["C.synthetic", ""])
def test_generic_hunt_row_with_unavailable_flow_uses_explicit_hunt_id(directory, client):
    generic = {**DETECTION_SOURCE, "source": "hunt_results", "flow_id": "", "client_id": client}
    publish_hunt(directory, "checkpoint", {"findings": [
        {"id": "F1", "report_priority": "medium", "evidence": [hunt_row(generic, 5)]},
    ]})
    case = {"case_id": "generic", "result": "hunt.json", "findings": [
        label("generic-source", "medium", 5, **generic, hunt_id=HUNT),
    ]}
    run = score(directory, [case])
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["recall"]["all"]["matched"] == 1
    del case["findings"][0]["evidence"][0]["hunt_id"]
    assert score(directory, [case]).returncode != 0


@pytest.mark.parametrize("error", [
    "wrong-label-hunt", "wrong-predicted-hunt", "wrong-nested-scope", "wrong-nested-hunt",
    "context-anchor", "only-context", "unknown-empty-client-source",
])
def test_aggregate_scope_conflicts_and_unstable_sources_require_adjudication(directory, error):
    anchor = dict(DETECTION_SOURCE)
    primary = hunt_row(DETECTION_SOURCE, 8)
    evidence = [primary, hunt_row(CONTEXT_SOURCE, 70)]
    label_row = 8
    if error == "wrong-label-hunt":
        anchor["flow_id"] = "H.other"
    elif error == "wrong-predicted-hunt":
        primary["source"]["flow_id"] = "H.other"
    elif error == "wrong-nested-scope":
        primary["source"]["scope_id"] = "H.other"
    elif error == "wrong-nested-hunt":
        primary["source"]["hunt_id"] = "H.other"
    elif error == "context-anchor":
        anchor, label_row = CONTEXT_SOURCE, 70
    elif error == "only-context":
        evidence = [hunt_row(CONTEXT_SOURCE, 70)]
    elif error == "unknown-empty-client-source":
        primary["source"]["source"] = "unrecognized-aggregate"
    publish_hunt(directory, "checkpoint", {"findings": [{"id": "F1", "report_priority": "high", "evidence": evidence}]})
    run = score(directory, [{"case_id": "invalid", "result": "hunt.json",
                             "findings": [label("expected", "high", label_row, **anchor)]}])
    assert run.returncode != 0
    assert run.stderr
    assert not run.stdout


def host_case(directory, findings, labels):
    receipt = capture(directory, "host.json", {"status": "complete", "findings": findings}, HOST_OP)
    write_jsonl(directory / "token-usage.jsonl", [receipt])
    return {"case_id": "host", "result": "host.json", "findings": labels}


def add_adjudication(directory, case, matches):
    case["adjudication"] = "review.json"
    source = directory / case["result"]
    review = {"result_sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "matches": matches}
    (directory / case["adjudication"]).write_text(json.dumps(review), encoding="utf-8")


def test_adjudication_supersedes_row_overlap_and_preserves_unreviewed_labels(directory):
    case = host_case(directory, [
        host_finding("F1", "low", "S0001-R1"),
        host_finding("F7", "low", "S0001-R9"),
        host_finding("F2", "high", "S0001-R9"),
    ], [
        label("automatic", "low", 9), label("opposite-verdict", "critical", 1),
        label("alternate-evidence", "high", 7), label("unreported", "high", 12),
    ])
    # An analyst rejected one anchor overlap and recognized the same behaviour
    # on alternate evidence. Reserve original index 3 before matching label 1.
    add_adjudication(directory, case, {"opposite-verdict": None, "alternate-evidence": 3})
    review_file = directory / case["adjudication"]
    review_before = review_file.read_bytes()
    run = score(directory, [case])
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert (directory / "labels.jsonl").read_text() == json.dumps(case) + "\n"
    assert review_file.read_bytes() == review_before
    for record in [report, report["cases"][0]]:
        assert record["recall"]["all"] == {"matched": 2, "labelled": 4, "recall": 0.5}
        assert record["recall"]["critical"]["matched"] == 0
        assert record["recall"]["high"]["matched"] == 1
        assert record["priority"]["quadratic_weighted_kappa"] == 1
        assert record["matching_basis"] == "mixed"
        assert record["matching_counts"] == {"analyst_adjudication": 2, "primary_evidence_anchors": 2}
    assert set(report["cases"][0]["missed"]) == {"opposite-verdict", "unreported"}


def test_matching_basis_accounts_for_separately_scored_cases(directory):
    case = host_case(directory, [host_finding("F1", "medium", "S0001-R1")],
                     [label("first", "medium", 10)])
    add_adjudication(directory, case, {"first": 1})
    single = score(directory, [case])
    assert single.returncode == 0, single.stderr
    assert json.loads(single.stdout)["matching_basis"] == "analyst_adjudication"

    hunt = {"status": "complete", "findings": [hunt_finding("F8", "low", 11)]}
    capture(directory, "hunt.json", hunt, HUNT_OP, hunt=True)
    automatic_case = {"case_id": "hunt", "result": "hunt.json", "findings": [label("observed", "low", 11)]}
    run = score(directory, [case, automatic_case])
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert {c["case_id"]: c["matching_basis"] for c in report["cases"]} == {
        "host": "analyst_adjudication", "hunt": "primary_evidence_anchors",
    }
    assert report["matching_basis"] == "mixed"
    assert report["matching_counts"] == {"analyst_adjudication": 1, "primary_evidence_anchors": 1}


@pytest.mark.parametrize("matches", [
    {"not-a-label": None}, {"first": True}, {"first": 0}, {"first": -1}, {"first": 3},
    {"first": "1"}, {"first": 1.5}, {"first": 1, "second": 1},
])
def test_adjudication_requires_known_labels_and_unique_valid_indices(directory, matches):
    case = host_case(directory, [host_finding("F3", "high", "S0001-R1"), host_finding("F2", "low", "S0001-R2")],
                     [label("first", "high", 1), label("second", "low", 2)])
    add_adjudication(directory, case, matches)
    run = score(directory, [case])
    assert run.returncode != 0
    assert run.stderr and not run.stdout


@pytest.mark.parametrize("corruption", ["different-bytes", "duplicate-label-key", "duplicate-envelope-key"])
def test_adjudication_requires_exact_result_bytes_and_unambiguous_json(directory, corruption):
    case = host_case(directory, [host_finding("F1", "high", "S0001-R1")], [label("first", "high", 1)])
    add_adjudication(directory, case, {"first": 1})
    if corruption == "different-bytes":
        path = directory / case["result"]
        path.write_bytes(path.read_bytes() + b"\n")
    else:
        path = directory / case["adjudication"]
        review = path.read_text()
        if corruption == "duplicate-label-key":
            review = review.replace('"first": 1', '"first": null, "first": 1')
        else:
            review = review.replace('"matches":', '"matches": {}, "matches":')
        path.write_text(review)
    run = score(directory, [case])
    assert run.returncode != 0
    assert run.stderr and not run.stdout


def test_partial_adjudication_keeps_ambiguity_among_remaining_findings(directory):
    findings = [host_finding(f"F{n}", "high", "S0001-R1") for n in range(1, 4)]
    case = host_case(directory, findings, [label("first", "high", 2), label("unreviewed", "high", 1)])
    add_adjudication(directory, case, {"first": 2})
    run = score(directory, [case])
    assert run.returncode != 0
    assert run.stderr and not run.stdout
