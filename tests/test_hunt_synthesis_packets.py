"""Large hunt synthesis must conserve evidence without reacquiring source rows."""

import asyncio
import json
import re
from dataclasses import replace

import pytest

from test_collection_analysis_runtime import TEST_LIMITS, artifact_result, spec, successful
from vraptor.analyze import coordinator, saved, synthesis, triage_mode
from vraptor.analyze.limits import derive_profile_budgets
from vraptor.artifacts import persistence
from vraptor.common import token_budget


SMALL = replace(TEST_LIMITS, maximum_output_tokens=512, synthesis_correction_attempts=0)


def tiny_route(tokens):
    return replace(SMALL, maximum_input_tokens=tokens, **derive_profile_budgets(
        tokens, SMALL.maximum_output_tokens, SMALL.maximum_evidence_tokens_per_item))


def inputs(count, fields="sensitive-payload"):
    result = artifact_result(0, artifact="Synthetic.Services")
    result["findings"] = [
        {"id": f"F{i}", "domains": [], "confidence": "medium", "summary": "Service registration.",
         "report_priority": "high", "priority_rationale": "Correlate urgently.",
         "evidence": [{"ref": f"S0001-R{i}", "fields": {"Detail": fields, "User": "sample-account"},
                       "source": {"client_id": "C.example", "hostname": "private-host"}}]}
        for i in range(1, count + 1)
    ]
    return result


def checkpoint(root, data):
    path = root / "H.test" / "analysis" / "hunt-analysis-state.json"
    path.parent.mkdir(parents=True)
    accepted = synthesis.preliminary([data], question="Review services.", scope="hunt")
    path.write_text(json.dumps({
        "scope_id": "H.test", "checkpoint": {}, "active_analysis": {"failure_stage": "cumulative_synthesis"},
        "partial_candidates": {
            "accepted_result": accepted, "accepted_fingerprint": synthesis.fingerprint(accepted),
            "analysis_contract": triage_mode.P2,
        },
    }))
    return path


def review(task, *, merge="None.", disposition="supported_finding"):
    assert task.metadata["stage"] == "hunt-synthesis"
    if "-merge-" in task.task_id:
        return "\n".join(["ANSWER", "Reconcile deployments. Authorization remains unresolved.",
                          "MERGES", merge, "END"])
    candidates = re.findall(r"^EVIDENCE\t([^\t\n]+)\t(S\d+-R\d+)$", task.prompt, re.M)
    assert candidates
    records, dispositions = [], []
    for number, (candidate, ref) in enumerate(candidates):
        key = "-"
        if disposition == "supported_finding":
            key = f"M{number + 1}"
            records.extend([f"FINDING\t{key}\tmedium\t-\tService registered.",
                            f"EVIDENCE\t{key}\t{ref}"])
        dispositions.append(f"DISPOSITION\t{candidate}\t{disposition}\t{key}\t{ref}\tRegistration observed.")
    return "\n".join([
        "ANSWER", "Review deployment.", "FINDINGS", *(records or ["None."]),
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Authorization unknown.",
        "FOLLOW_UP", "Verify deployment.", "DISPOSITIONS", *dispositions, "END",
    ])


def summarize(path, execute, limits=SMALL, **options):
    return asyncio.run(saved.summarize(path, execute=execute, limits=limits, execution=spec(), **options))


def test_failed_cross_packet_merge_replays_only_merge_and_preserves_references(tmp_path):
    path = checkpoint(tmp_path, inputs(2))
    calls = []

    def execute(task):
        calls.append(task.task_id)
        if "-merge-" in task.task_id:
            assert "sample-account" in task.prompt and "private-host" in task.prompt
        return successful(task, review(task, merge="MERGE\tP1M1,UNKNOWN\tInvalid."))

    failed = summarize(path, execute)
    assert failed["model_calls"] == 3
    assert failed["analysis_result"]["final_review"]["status"] == "failed"
    assert not failed["analysis_result"]["findings"]
    files = list(path.parent.glob("synthesis-packet-recovery/*/*.json"))
    assert len(files) == 2
    for f in files:
        assert not any(secret in f.read_text() for secret in ("private-host", "sample-account", "sensitive-payload"))
    persistence.preflight_analysis_tree(path.parent, ["synthetic"])
    calls.clear()

    def merge(task):
        calls.append(task.task_id)
        return successful(task, review(task, merge="MERGE\tP1M1,P2M1\tTwo registrations."))

    complete = summarize(path, merge)
    assert len(calls) == complete["model_calls"] == 1
    assert "-merge-" in calls[0]
    result = complete["analysis_result"]
    finding, = result["findings"]
    assert finding["report_priority"] == "high"
    assert {e["ref"] for e in finding["evidence"]} == {"S0001-R1", "S0001-R2"}
    assert all(e["source"]["hostname"] == "private-host" for e in finding["evidence"])
    assert {item["finding_id"] for item in result["final_review"]["dispositions"]} == {finding["id"]}
    assert result["coverage"] == inputs(2)["coverage"]
    assert result["final_review"]["packets"] == {"reviews": 2, "merges": 1, "reused": 2, "uncached": 0}
    assert json.loads(path.read_text())["checkpoint"] == {}
    assert summarize(path, merge, force=True)["model_calls"] == 3


@pytest.mark.parametrize("mutation", ["changed", "duplicate_ref", "bad_disposition", "tampered", "repaired"])
def test_live_reuse_rechecks_changed_candidates_and_global_identity(tmp_path, mutation):
    data = inputs(2)
    calls = []

    def execute(task, **kwargs):
        calls.append(task.task_id)
        text = review(task)
        if mutation == "bad_disposition" and len(calls) == 1:
            text = text.replace("DISPOSITION\tA0001:F1", "DISPOSITION\tA0001:F2")
        if mutation == "repaired" and task.task_id.endswith("packet-2") and len(calls) == 1:
            text = text.replace("Registration observed.", "Reviewed registration.")
        return successful(task, text)

    def run():
        return asyncio.run(coordinator._synthesize_transient_results(
            scope_id="H.test", results=[data], question="Review services.", spec=spec(),
            limits=SMALL.as_dict(), workdir=tmp_path, runtime_dir=tmp_path / "runtime",
            split_assessment=True, force_hunt_synthesis=True, shared_execute=execute,
        ))

    if mutation == "bad_disposition":
        assert run()["host_result"]["final_review"]["status"] == "failed"
        return
    assert run()["status"] == "complete"
    calls.clear()
    if mutation == "duplicate_ref":
        data["findings"][1]["evidence"][0].update(ref="S0001-R1", fields={"Detail": "conflicting"})
        assert run()["host_result"]["final_review"]["status"] == "failed"
        return
    if mutation == "changed":
        data["findings"][1]["evidence"][0]["fields"]["Detail"] = "different"
    else:
        for f in tmp_path.glob("synthesis-packet-recovery/*/*.json"):
            if "packet-2" in f.read_text():
                f.write_text("{}")
    assert run()["status"] == "complete"
    assert len(calls) == (1 if mutation == "tampered" else 2)
    assert calls[0].endswith("packet-2")


def test_single_candidate_exceeding_input_bound_blocks_without_call(tmp_path):
    path = checkpoint(tmp_path, inputs(1, fields=" large" * 10_000))
    result = summarize(path, lambda task: pytest.fail("unexpected execution"),
                       limits=tiny_route(5_000))
    assert result["model_calls"] == 0
    assert result["analysis_result"]["final_review"]["status"] == "failed"
    assert "Unsplittable synthesis candidate A0001:F1" in str(result["analysis_result"]["limitations"])


def test_checkpoint_changed_during_packet_review_never_publishes(tmp_path):
    path = checkpoint(tmp_path, inputs(2))

    def execute(task):
        if "-merge-" in task.task_id:
            path.write_text('{"newer":true}')
        return successful(task, review(task))

    with pytest.raises(RuntimeError, match="Checkpoint changed"):
        summarize(path, execute)
    assert path.read_text() == '{"newer":true}'
    assert not (path.parent / "synthesis-summary.md").exists()


def test_service_scale_review_preserves_all_dispositions_and_counts_rows_once(tmp_path):
    data = inputs(1093, fields=" synthetic" * 1800)
    data["coverage"] = dict(planned_chunks=309, accepted_chunks=309, planned_rows=154203, reviewed_rows=154203)
    path = checkpoint(tmp_path, data)
    sizes = []

    def execute(task):
        sizes.append(token_budget.estimate_tokens(task.prompt, TEST_LIMITS.token_encoding))
        return successful(task, review(task, disposition="investigative_lead"))

    result = summarize(path, execute, limits=TEST_LIMITS)["analysis_result"]
    assert result["final_review"]["status"] == "complete"
    assert len(sizes) > 2 and sum(sizes) > 2_000_000 and max(sizes) <= 272_000
    assert result["coverage"] == data["coverage"]
    assert {d["candidate_id"] for d in result["final_review"]["dispositions"]} == {
        f"A0001:F{i}" for i in range(1, 1094)}
    assert len(result["investigative_leads"]) == 1093


@pytest.mark.parametrize("active", [
    {}, {"failure_stage": "row_accounting"}, {"failure_stage": "cumulative_synthesis", "failed_chunk_count": 1},
    {"failure_stage": "cumulative_synthesis", "source_exhausted": False},
])
def test_partial_acquisition_preserves_paging_and_blocks_synthesis(tmp_path, active):
    path = checkpoint(tmp_path, inputs(2))
    state = json.loads(path.read_text())
    state["active_analysis"] = active
    path.write_text(json.dumps(state))
    assert len(saved.load_accepted(path)[1][0]["findings"]) == 2
    with pytest.raises(ValueError, match="is incomplete"):
        summarize(path, lambda task: pytest.fail("unexpected execution"))
    assert not (path.parent / "synthesis-summary.md").exists()


@pytest.mark.parametrize("bad_text", [
    "ANSWER\nSee S0001-R3.\nMERGES\nNone.\nEND",
    "ANSWER\nCheck.\nFOLLOW_UP\nReview.\nMERGES\nNone.\nEND",
    "ANSWER\nSee P99M1.\nMERGES\nNone.\nEND",
    "ANSWER\nCheck.\nMERGES\nMERGE\tP1M1,P2M1\tSee S0001-R3.\nEND",
])
def test_invalid_merge_never_poisoned_live_to_saved_retry(tmp_path, bad_text):
    data = inputs(2)
    path = checkpoint(tmp_path, data)

    def execute(task, **kwargs):
        if "-merge-" in task.task_id:
            return successful(task, bad_text)
        return successful(task, review(task).replace("M1", "private-host"))

    result = asyncio.run(coordinator._synthesize_transient_results(
        scope_id="H.test", results=[data], question="Review services.", spec=spec(),
        limits=SMALL.as_dict(), workdir=path.parent, runtime_dir=tmp_path / "runtime",
        split_assessment=True, force_hunt_synthesis=True, shared_execute=execute,
    ))
    assert result["status"] == "failed"
    receipts = list(path.parent.glob("synthesis-packet-recovery/*/*.json"))
    assert len(receipts) == 2
    assert all("private-host" not in file.read_text() for file in receipts)
    calls = []

    def retry(task):
        calls.append(task.task_id)
        return successful(task, review(task))

    result = summarize(path, retry)
    assert result["analysis_result"]["final_review"]["status"] == "complete"
    assert len(calls) == 1 and "-merge-" in calls[0]


def test_oversized_fourth_evidence_row_blocks_before_execution(tmp_path):
    data = inputs(1)
    data["findings"][0]["evidence"].extend(
        {"ref": f"S0001-R{i}", "fields": {"Contradiction": " long" * (10000 if i == 4 else 1)}, "source": {}}
        for i in range(2, 5)
    )
    result = summarize(checkpoint(tmp_path, data), lambda task: pytest.fail("unexpected execution"),
                       limits=tiny_route(5_000))
    assert result["status"] == "verification_pending"
    assert result["analysis_result"]["final_review"]["status"] == "failed"
    assert "Unsplittable synthesis candidate A0001:F1" in str(result["analysis_result"]["limitations"])


def test_contradictory_lead_survives_reconciliation(tmp_path):
    path = checkpoint(tmp_path, inputs(2))

    def execute(task):
        if task.task_id.endswith("packet-2"):
            text = review(task, disposition="investigative_lead").replace(
                "Registration observed.", "Contradictory deployment record. Activity remains unresolved.")
        else:
            if "-merge-" in task.task_id:
                assert "Contradictory deployment record" in task.prompt
            text = review(task)
        return successful(task, text)

    result = summarize(path, execute)["analysis_result"]
    assert "1 unresolved lead" in result["answer"]
    assert "Contradictory" in result["investigative_leads"][0]["summary"]
    assert result["investigative_leads"][0]["ref"] == "S0001-R2"
    assert len(result["findings"]) == 1


def test_summary_only_merge_reports_limits_and_retains_urgent_leads(tmp_path):
    prompts = []
    limits = tiny_route(4500)

    def execute(task, **kwargs):
        assert token_budget.estimate_tokens(task.prompt, limits.token_encoding) <= limits.maximum_input_tokens
        if "Summaries only." in task.prompt:
            prompts.append(task.prompt)
        return successful(task, review(task, disposition="investigative_lead"))

    result = asyncio.run(coordinator._synthesize_transient_results(
        scope_id="H.test", results=[inputs(64)], question="Review services.", spec=spec(),
        limits=limits.as_dict(), workdir=tmp_path, runtime_dir=tmp_path / "runtime",
        split_assessment=True, force_hunt_synthesis=True, shared_execute=execute,
    ))["host_result"]
    assert prompts and "unresolved_leads_by_priority" in prompts[-1]
    assert "used summaries and counts" in result["answer"]
    assert "64 unresolved leads were assessed as high" in result["answer"]
    assert len(result["investigative_leads"]) == 64


def test_source_value_in_review_prose_skips_receipt(tmp_path):
    path = checkpoint(tmp_path, inputs(2))

    def execute(task):
        return successful(task, review(task).replace("Review deployment.", "Review private-host."))

    result = summarize(path, execute)["analysis_result"]
    assert result["final_review"]["packets"]["uncached"] == 2
    receipt, = path.parent.glob("synthesis-packet-recovery/*/*.json")
    assert "private-host" not in receipt.read_text()


def test_packet_carries_every_limitation_once_with_all_evidence(tmp_path):
    data = inputs(2)
    data["limitations"] = ["Distinctive scope warning " + " note" * 1200]
    calls = []

    def execute(task):
        if "-packet-" in task.task_id:
            assert task.prompt.count("Distinctive scope warning") == 1
            assert "sensitive-payload" in task.prompt and "sample-account" in task.prompt
            calls.append(task.task_id)
        return successful(task, review(task))

    result = summarize(checkpoint(tmp_path, data), execute)
    assert result["analysis_result"]["final_review"]["status"] == "complete"
    assert len(calls) == 2


@pytest.mark.parametrize("claim", ["All hosts clean.", "All clean.", "No unresolved leads.", "No leads."])
def test_cross_packet_claim_cannot_clear_unresolved_leads(tmp_path, claim):
    path = checkpoint(tmp_path, inputs(2))

    def execute(task):
        if "-merge-" in task.task_id:
            return successful(task, f"ANSWER\n{claim}\nMERGES\nNone.\nEND")
        return successful(task, review(task, disposition="investigative_lead"))

    failed = summarize(path, execute)
    assert failed["analysis_result"]["final_review"]["status"] == "failed"
    assert claim not in failed["analysis_result"]["answer"]
    calls = []

    def repair(task):
        calls.append(task.task_id)
        return successful(task, review(task))

    fixed = summarize(path, repair)
    assert len(calls) == 1 and "-merge-" in calls[0]
    assert len(fixed["analysis_result"]["investigative_leads"]) == 2
