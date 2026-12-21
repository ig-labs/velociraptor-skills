"""Exercise native hunt partitioning, two-stage model calls and persisted evidence."""

import asyncio
import csv
import io
import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from test_flow_analysis import FakeFlowApi, FakeTransportError, FlakyDetectionApi, flow_row
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import coordinator, flagged_items, flow_runtime, saved
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import build_artifact_policy
from vraptor.autoruns import BASE_AUTORUNS_ARTIFACT


routed = pytest.mark.parametrize("model_profile", [True], indirect=True)

SIGNAL = "Synthetic event requiring review"
CONTROL = "Routine synthetic event"
NOTE = "The reviewed row contains the synthetic signal."
GOLDEN_ENTRY = "Synthetic fleet updater"
GOLDEN_SUMMARY = "Stable signed fleet updater."
SIGNAL_DETAILS = {"Ids": [117, 901], "Enabled": False, "Auxiliary": None}


def run_hunt(tmp_path, execution, partition, *, synthesis_mode="none", rows_override=None):
    if partition == "autoruns":
        artifact = BASE_AUTORUNS_ARTIFACT
        rows = [{"Entry": GOLDEN_ENTRY, "Category": "Logon", "Signer": "(Verified) Fixture Publisher"}]
    else:
        artifact = "Artifact.Test" if partition == "generic" else flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
        routine = {"Detection": {"Name": "Synthetic rule"}, "Message": CONTROL}
        signal = {**routine, "Message": SIGNAL, "Fqdn": "fixture.example", "Details": SIGNAL_DETAILS}
        rows = [routine] * (1100 if partition == "exact_stack" else 1) + [signal]
    if rows_override is not None:
        rows = rows_override
    inventory = flow_row("C.1", "F.1", artifact=artifact)
    inventory["Flow"]["total_collected_rows"] = len(rows)
    api = FakeFlowApi([inventory], {("C.1", "F.1"): rows})
    return coordinator.analyze_hunt_flows(
        api, org_id="root", hunt_id="H.1", hunt_state="STOPPED",
        reported_result_rows=len(rows), target_execution_coverage="complete",
        selected_artifacts=[artifact], question="Assess synthetic events.",
        hunt_root=tmp_path / "H.1", spec=execution,
        limits=resolve_analysis_limits({}, execution=execution),
        policy_snapshot=build_artifact_policy(profiles={}), synthesis_mode=synthesis_mode,
    )


def install_model(monkeypatch, response, *, before_assessment=None):
    calls = []
    flags = []

    def finding_output(ref):
        return (
            "RESULT\tfindings\nFINDING\tF1\thigh\tExecution\tSynthetic event warrants review.\n"
            "PRIORITY\tF1\tcritical\tSynthetic event requires prompt review.\n"
            f"EVIDENCE\tF1\t{ref}\nEND"
        )

    async def respond(adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        calls.append((stage, adapter.configuration.model, request.prompt))
        if stage in {"chunk", "triage"}:
            data = request.prompt.split("--- CSV EVIDENCE START ---\n", 1)[1].split(
                "\n--- CSV EVIDENCE END ---", 1
            )[0]
            target = GOLDEN_ENTRY if response == "golden" else SIGNAL
            selected, = (row for row in csv.DictReader(io.StringIO(data)) if target in row.values())
            ref = selected["_SourceRef"]
            flags.append(ref)
            if stage == "chunk":
                output = finding_output(ref)
            elif response == "clean":
                output = "END"
            elif response == "golden":
                output = f"POTENTIAL_GOLDEN\t{ref}\tVerified signer for fleet updater.\nEND"
            elif response == "invalid_flag":
                output = f"SUSPICIOUS\t{ref}\t{NOTE}\nSUSPICIOUS\tS9999-R77\tUnknown row.\nEND"
            else:
                output = f"SUSPICIOUS\t{ref}\t{NOTE}\nEND"
        elif stage == "assessment":
            ref, = request.metadata["assessment_refs"]
            if before_assessment is not None:
                before_assessment(ref)
            if response == "dismiss":
                output = f"RESULT\tno_reportable_findings\nDISMISS\t{ref}\tApproved synthetic event.\nEND"
            elif response == "golden":
                output = f"RESULT\tno_reportable_findings\nUPLIFT\t{ref}\tsite\t{GOLDEN_SUMMARY}\nEND"
            elif response == "missing_disposition":
                output = "RESULT\tno_reportable_findings\nEND"
            else:
                evidence = "S9999-R77" if response == "invalid_evidence" else ref
                output = finding_output(evidence)
        else:
            raise AssertionError(f"Unexpected model stage: {stage}")
        return ProviderResponse(output=output)

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    return calls, flags


@pytest.mark.parametrize("partition", ["generic", "direct", "exact_stack"])
@routed
def test_hunt_assesses_only_flagged_evidence(partition, model_profile, tmp_path, monkeypatch):
    _routed, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
    baseline_calls, baseline_refs = install_model(monkeypatch, "finding")
    baseline = run_hunt(tmp_path / "baseline", execution, partition)
    saved = json.loads(Path(baseline["analysis_state_file"]).read_text())
    assert "flagged_items_dir" not in baseline
    assert not (tmp_path / "baseline" / "H.1" / "analysis" / "flagged-items").exists()
    assert "analysis_contract" not in baseline
    assert "analysis_contract" not in saved["checkpoint"]
    baseline_finding, = saved["checkpoint"]["result"]["findings"]
    assert [stage for stage, _, _ in baseline_calls] == ["chunk"]
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")

    store = tmp_path / "candidate" / "H.1" / "analysis" / "flagged-items"

    def assert_item_saved(ref):
        entry, = flagged_items.list_items(store)
        record = flagged_items.load_item(store, entry["item_id"])
        assert (record["kind"], record["notes"], record["ref"]) == ("SUSPICIOUS", NOTE, ref)
        assert record["question"] == "Assess synthetic events."
        scope = record["scope"]
        assert (scope["scope_type"], scope["hunt_id"]) == ("hunt", "H.1")
        artifact = "Artifact.Test" if partition == "generic" else flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
        assert scope["artifact"] == artifact and scope["org_id"] == "root"
        assert scope["source_row_number"] == int(ref.split("-R")[-1])
        evidence = record["evidence"]
        if partition == "exact_stack":
            assert evidence["OccurrenceCount"] == 1 and evidence["Payload"] == SIGNAL
            assert scope["client_id"] == scope["flow_id"] == ""
            assert evidence["PayloadField"] == "Message"
            assert {"FirstSeen", "LastSeen", "Detection"} <= evidence.keys()
        else:
            assert evidence["Message"] == SIGNAL and evidence["Details"] == SIGNAL_DETAILS
            assert evidence["Detection"] == {"Name": "Synthetic rule"}
            assert evidence["Fqdn"] == "fixture.example"
            assert (scope["client_id"], scope["flow_id"]) == ("C.1", "F.1")
        if partition != "generic":
            assert scope["partition_id"] and scope["detection"] == "Synthetic rule"
            assert scope["mode"] == partition
        assert CONTROL not in json.dumps(record)

    calls, flags = install_model(monkeypatch, "finding", before_assessment=assert_item_saved)
    result = run_hunt(tmp_path / "candidate", execution, partition)
    assert Path(result["flagged_items_dir"]) == store
    state = json.loads(Path(result["analysis_state_file"]).read_text())

    assert result["analysis_contract"] == state["checkpoint"]["analysis_contract"] == "triage-assessment"
    assert [(stage, model) for stage, model, _ in calls] == [
        ("triage", "fixture-model"), ("assessment", "fixture-assess"),
    ]
    triage_prompt, assessment_prompt = (prompt for _, _, prompt in calls)
    assert "SUSPICIOUS<TAB>ref<TAB>notes" in triage_prompt
    assert "PRIORITY\t" not in triage_prompt
    assert "POTENTIAL_GOLDEN" not in triage_prompt
    assert SIGNAL in assessment_prompt and NOTE in assessment_prompt
    assert CONTROL not in assessment_prompt
    packet = json.loads(assessment_prompt.split("Flagged evidence (one JSON object per row):\n")[1])
    entry, = flagged_items.list_items(store)
    assert packet["ref"] == flags[0] and packet["field_scope"] == "returned_source_row"
    assert packet["fields"] == flagged_items.load_item(store, entry["item_id"])["evidence"]
    finding, = state["checkpoint"]["result"]["findings"]
    assert finding["report_priority"] == baseline_finding["report_priority"] == "critical"
    assert finding["evidence"][0]["ref"] == baseline_finding["evidence"][0]["ref"] == flags[0]
    assert flags == baseline_refs
    if partition != "generic":
        native_partition, = state["detectraptor_stack"]["partitions"]
        assert native_partition["mode"] == partition
    if partition == "exact_stack":
        assert "bound_source_locator" not in packet
        context = json.loads(Path(result["detectraptor_interesting_context_file"]).read_text())
        group, = context["groups"]
        assert group["report_priority"] == "critical"
        assert group["events"][0]["fqdn"] == "fixture.example"


@pytest.mark.parametrize("response", ["clean", "dismiss"])
@routed
def test_hunt_accepts_clean_or_explicitly_dismissed_flags(response, model_profile, tmp_path, monkeypatch):
    _routed, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    calls, refs = install_model(monkeypatch, response)
    result = run_hunt(tmp_path, execution, "generic")
    state = json.loads(Path(result["analysis_state_file"]).read_text())
    expected = ["triage"] if response == "clean" else ["triage", "assessment"]
    assert [stage for stage, _, _ in calls] == expected
    assert state["checkpoint"]["result"]["findings"] == []
    assert state["checkpoint"]["row_count"] == 2
    if response == "clean":
        assert not flagged_items.list_items(Path(result["flagged_items_dir"]))
    if response == "dismiss":
        dismissal, = state["checkpoint"]["result"]["assessment_dismissals"]
        assert dismissal["ref"] == refs[0]
        assert dismissal["reason"] == "Approved synthetic event."


@routed
def test_native_autoruns_hunt_retains_assessed_golden_candidate(model_profile, tmp_path, monkeypatch):
    _routed, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    calls, refs = install_model(monkeypatch, "golden")
    result = run_hunt(tmp_path, execution, "autoruns", synthesis_mode="full")
    state = json.loads(Path(result["analysis_state_file"]).read_text())
    assert [stage for stage, _, _ in calls] == ["triage", "assessment"]
    assert "POTENTIAL_GOLDEN<TAB>ref<TAB>notes" in calls[0][2]
    entry, = flagged_items.list_items(Path(result["flagged_items_dir"]))
    record = flagged_items.load_item(Path(result["flagged_items_dir"]), entry["item_id"])
    assert record["kind"] == "POTENTIAL_GOLDEN" and record["evidence"]["Entry"] == GOLDEN_ENTRY
    for key in ("result", "accepted_result"):
        checkpoint_result = state["checkpoint"][key]
        candidate, = checkpoint_result["uplift_candidates"]
        assert (candidate["ref"], candidate["scope"], candidate["summary"]) == (refs[0], "site", GOLDEN_SUMMARY)
        assert checkpoint_result["findings"] == []


@pytest.mark.parametrize("response", ["invalid_flag", "missing_disposition", "invalid_evidence"])
@routed
def test_hunt_rejects_invalid_or_unaccounted_flags(response, model_profile, tmp_path, monkeypatch):
    _routed, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    calls, flags = install_model(monkeypatch, response)
    with pytest.raises(RuntimeError, match="failed closed"):
        run_hunt(tmp_path, execution, "generic")
    assert flags
    expected = {"triage"} if response == "invalid_flag" else {"triage", "assessment"}
    assert {stage for stage, _, _ in calls} == expected
    state = json.loads((tmp_path / "H.1" / "analysis" / coordinator.STATE_FILENAME).read_text())
    store = tmp_path / "H.1" / "analysis" / "flagged-items"
    persisted = flagged_items.list_items(store)
    if response == "invalid_flag":
        assert not persisted
    else:
        entry, = persisted
        assert flagged_items.load_item(store, entry["item_id"])["evidence"]["Details"] == SIGNAL_DETAILS
    assert state["active_analysis"]["status"] == "failed"
    assert not (state.get("checkpoint") or {}).get("row_count")
    assert not (state.get("checkpoint") or {}).get("result", {}).get("findings")


@pytest.mark.parametrize("model_profile", [False], indirect=True)
def test_hunt_completes_both_stages_on_one_unrouted_worker(model_profile, tmp_path, monkeypatch):
    _routed, execution, *_ = model_profile
    assert execution.route_set is None
    execution = replace(execution, route=replace(execution.route, max_concurrency=1))
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    calls, refs = install_model(monkeypatch, "finding")
    analyze = coordinator._analyze_hunt_flows_locked

    async def bounded(*args, **kwargs):
        return await asyncio.wait_for(analyze(*args, **kwargs), timeout=5)

    monkeypatch.setattr(coordinator, "_analyze_hunt_flows_locked", bounded)
    result = run_hunt(tmp_path, execution, "generic")
    state = json.loads(Path(result["analysis_state_file"]).read_text())
    assert [(stage, model) for stage, model, _ in calls] == [
        ("triage", execution.model), ("assessment", execution.model),
    ]
    finding, = state["checkpoint"]["result"]["findings"]
    assert finding["evidence"][0]["ref"] == refs[0]


@routed
def test_detectraptor_keeps_same_row_number_from_independent_partitions(tmp_path, model_profile, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    install_model(monkeypatch, "dismiss")
    rules = ["First synthetic detector", "Another synthetic detector"]
    rows = [{"Message": SIGNAL, "Detection": {"Name": rule}} for rule in rules]
    result = run_hunt(tmp_path, execution, "direct", rows_override=rows)
    store = Path(result["flagged_items_dir"])
    records = [flagged_items.load_item(store, item["item_id"]) for item in flagged_items.list_items(store)]
    assert len(records) == 2
    assert {record["scope"]["source_row_number"] for record in records} == {1}
    assert len({record["scope"]["partition_id"] for record in records}) == 2
    assert {record["evidence"]["Detection"]["Name"] for record in records} == set(rules)


@routed
def test_cumulative_hunt_preserves_the_finding_ids_used_by_reviewed_dispositions(tmp_path, model_profile, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    install_model(monkeypatch, "finding")
    assess = OpenAIResponsesAdapter.execute

    async def respond(adapter, request, **kwargs):
        if request.metadata["stage"] != "hunt-synthesis":
            return await assess(adapter, request, **kwargs)
        evidence = json.loads(request.prompt.split("Exact selected evidence/context: ", 1)[1])
        assert len(evidence) == 2
        findings, dispositions = [], []
        for number, row in enumerate(evidence, 1):
            finding_id = f"M{number}"
            findings.extend([f"FINDING\t{finding_id}\thigh\tExecution\tSynthetic event warrants review.",
                             f"EVIDENCE\t{finding_id}\t{row['ref']}"])
            dispositions.append(f"DISPOSITION\t{row['candidate']}\tsupported_finding\t{finding_id}\t"
                                f"{row['ref']}\tThe cited detection supports independent review.")
        return ProviderResponse(output="\n".join([
            "ANSWER", "M1 and M2 cover different detections.", "FINDINGS", *findings,
            "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "None.", "FOLLOW_UP", "None.",
            "DISPOSITIONS", *dispositions, "END",
        ]))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    rows = [{"Message": SIGNAL, "Detection": {"Name": rule}} for rule in ["First rule", "Second rule"]]
    run = run_hunt(tmp_path, execution, "direct", rows_override=rows, synthesis_mode="full")
    result = json.loads(Path(run["analysis_state_file"]).read_text())["checkpoint"]["result"]
    assert result["final_review"]["status"] == "complete"
    findings = {finding["id"]: finding["evidence"][0]["ref"] for finding in result["findings"]}
    assert set(findings) == {"M1", "M2"}
    assert findings == {row["finding_id"]: row["refs"][0] for row in result["final_review"]["dispositions"]}


@routed
def test_failed_hunt_item_write_prevents_assessment(tmp_path, model_profile, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    calls, _ = install_model(monkeypatch, "finding")

    def failed_write(*args, **kwargs):
        raise OSError("synthetic flagged item write failure")

    monkeypatch.setattr(flagged_items, "save_item", failed_write)
    with pytest.raises((RuntimeError, OSError), match="failed|failure"):
        run_hunt(tmp_path, execution, "generic")
    assert [stage for stage, _, _ in calls] == ["triage"]


class ProjectedHuntApi(FakeFlowApi):
    """Return distinct typed native data and the aliased columns selected by VQL."""

    def projected_hunt_row(self, vql, row):
        assert "Detection.Name AS Detection" in vql
        assert "_SourceOnly" not in vql
        return {**{k: row[k] for k in ("Message", "ClientId", "FlowId") if k in row},
                "Detection": row["Detection"]["Name"]}


@pytest.mark.parametrize("partition", ["generic", "direct"])
@routed
def test_hunt_preserves_preprojection_evidence_for_selected_replay(partition, model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    artifact = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT if partition == "direct" else "Artifact.Test"
    profile = {"review": {
        "analysis_fields": ["Message", "Detection"],
        "live_vql_select": ["Message", "Detection.Name AS Detection"],
    }}
    monkeypatch.setattr(flow_runtime, "query_client_identity_map", lambda _api, _ids: {
        "C.1": {"fqdn": "collector-one.example", "hostname": "collector-one"},
        "C.2": {"fqdn": "collector-two.example", "hostname": "collector-two"},
    })
    rule = {"Name": "Synthetic projected detector", "Metadata": {"Version": 3, "Enabled": False}}
    canary = "fixture-only-native-replay-value"
    raw = {"Detection": rule, "Message": SIGNAL, "Fqdn": "native.example", "EventTime": "2026-01-02T03:04:05Z",
           "_SourceRef": "untrusted-source-ref", "_SourceOnly": {"Details": [canary, 9], "Optional": None}}
    inventory = flow_row("C.1", "F.1", artifact=artifact)
    api = ProjectedHuntApi([inventory], {("C.1", "F.1"): [raw]})
    hunt_root = tmp_path / "H.1"
    store = hunt_root / "analysis" / "flagged-items"
    policy = build_artifact_policy(profiles={artifact: profile})
    synthesis_inputs = []
    synthesize = coordinator._synthesize_transient_results

    async def capture_synthesis_input(**kwargs):
        synthesis_inputs.extend(kwargs["results"])
        return await synthesize(**kwargs)

    monkeypatch.setattr(coordinator, "_synthesize_transient_results", capture_synthesis_input)

    def run(*, update=False):
        return coordinator.analyze_hunt_flows(
            api, org_id="root", hunt_id="H.1", hunt_state="RUNNING", reported_result_rows=len(api.inventory),
            target_execution_coverage="complete", selected_artifacts=[artifact], question="Review the evidence.",
            hunt_root=hunt_root, spec=execution, limits=resolve_analysis_limits({}, execution=execution),
            policy_snapshot=policy, update=update, synthesis_mode="none",
        )

    def assert_frozen_at_assessment(ref):
        records = [flagged_items.load_item(store, i["item_id"]) for i in flagged_items.list_items(store)]
        record, = (r for r in records if r["ref"] == ref)
        assert record["evidence"]["Detection"] == rule
        assert record["evidence"]["_SourceOnly"] == raw["_SourceOnly"]

    calls, _ = install_model(monkeypatch, "finding", before_assessment=assert_frozen_at_assessment)
    receipt = run()
    assert len([q for q in api.result_queries if "_AnalysisReviewRow" in q["VQL"]]) == 1
    assert [stage for stage, _, _ in calls] == ["triage", "assessment"]
    assert canary not in calls[0][2] and "_SourceOnly" not in calls[0][2]
    csv_data = calls[0][2].split("--- CSV EVIDENCE START ---\n", 1)[1].split("\n--- CSV EVIDENCE END ---")[0]
    review_row, = csv.DictReader(io.StringIO(csv_data))
    assert review_row["Detection"] == rule["Name"]
    packet = json.loads(calls[1][2].split("Flagged evidence (one JSON object per row):\n", 1)[1])
    assert packet["ref"] == review_row["_SourceRef"] and packet["ref"] != raw["_SourceRef"]
    assert packet["fields"] == {**raw, "ClientId": "C.1", "FlowId": "F.1"}
    assert packet["bound_host"] == {"fqdn": "collector-one.example", "hostname": "collector-one"}
    assert packet["field_scope"] == "returned_source_row"
    result, = synthesis_inputs
    finding, = result["findings"]
    evidence, = finding["evidence"]
    assert evidence["source"]["native_scope_fields"] == {key: raw[key] for key in ("Fqdn", "EventTime")}
    assert (evidence["source"]["client_id"], evidence["source"]["flow_id"]) == ("C.1", "F.1")
    assert canary not in json.dumps(result)
    state = json.loads(Path(receipt["analysis_state_file"]).read_text())
    assert canary not in json.dumps(state["checkpoint"]["result"])

    if partition == "direct":
        # A plain result read keeps identities redacted. Synthesis can restore
        # the exact scoped metadata without a source query or a triage call.
        path = Path(receipt["analysis_state_file"])
        checkpoint = saved.load_accepted(path)[1][0]
        redacted = checkpoint["findings"][0]["evidence"][0]["source"]
        assert redacted == {"flagged_item_id": evidence["source"]["flagged_item_id"]}
        restored = saved.load_accepted(path, for_synthesis=True)[1][0]
        assert restored["findings"][0]["evidence"][0]["source"] == evidence["source"]
        assert any("checkpoint projections" in note for note in restored["limitations"])
        assert canary not in json.dumps(restored)
        original_state = path.read_text()
        state["source_aliases"][evidence["source"]["source_id"]]["org_id"] = "other-org"
        path.write_text(json.dumps(state))
        with pytest.raises(ValueError, match="does not match the recovered hunt"):
            saved.load_accepted(path, for_synthesis=True)
        path.write_text(original_state)
        item_path = store / f"{redacted['flagged_item_id']}.json"
        bad = json.loads(item_path.read_text())
        bad["evidence"]["Fqdn"] = "other.example"
        item_path.write_text(json.dumps(bad))
        with pytest.raises(ValueError, match="does not match|do not match"):
            saved.load_accepted(path, for_synthesis=True)
        item_path.unlink()
        with pytest.raises(FileNotFoundError):
            saved.load_accepted(path, for_synthesis=True)

    if partition == "generic":
        # An update reopens new exact-flow sources by their descriptor, with source columns in the payload.
        api.cutoff = "2026-08-13T11:00:00Z"
        api.inventory.append(flow_row("C.2", "F.2", active_time="2026-08-13T10:30:00Z", artifact=artifact))
        api.rows[("C.2", "F.2")] = [{**raw, "ClientId": "artifact-client", "FlowId": "artifact-flow"}]
        run(update=True)
        query, = (q for q in api.result_queries if q["type"] == "batched_source")
        assert "_AnalysisReviewRow" in query["VQL"]
        records = [flagged_items.load_item(store, i["item_id"]) for i in flagged_items.list_items(store)]
        assert len(records) == 2
        item, = (r for r in records if r["scope"]["client_id"] == "C.2")
        assert item["scope"]["flow_id"] == "F.2" and item["scope"]["source_row_number"] == 1
        assert (item["evidence"]["ClientId"], item["evidence"]["FlowId"]) == ("artifact-client", "artifact-flow")
        assert all(canary not in prompt for stage, _, prompt in calls if stage == "triage")
        update_packet = json.loads(calls[-1][2].split("Flagged evidence (one JSON object per row):\n")[1])
        assert update_packet["ref"] == item["ref"]
        assert update_packet["fields"] == item["evidence"]
        assert update_packet["bound_source_locator"] == {"client_id": "C.2", "flow_id": "F.2"}
        assert update_packet["bound_host"] == {"fqdn": "collector-two.example", "hostname": "collector-two"}


@routed
def test_resumed_evtx_partition_uses_original_flagged_scope(model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setattr(coordinator, "_detectraptor_transport_retry_wait", AsyncMock())
    artifact = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    root = tmp_path / "H.resume"
    inventory = flow_row("C.1", "F.1", artifact=artifact)
    inventory["Flow"]["total_collected_rows"] = 2
    native = [{"Detection": {"Name": rule}, "Message": SIGNAL, "Fqdn": f"{rule}.example", "EventTime": 42}
              for rule in ("complete", "interrupted")]
    api = FlakyDetectionApi([inventory], {("C.1", "F.1"): native}, failures={"direct:interrupted": ["before"] * 4})
    calls, _ = install_model(monkeypatch, "finding")

    def run():
        return coordinator.analyze_hunt_flows(
            api, org_id="root", hunt_id=root.name, hunt_state="RUNNING", reported_result_rows=2,
            target_execution_coverage="complete", selected_artifacts=[artifact], question="Review the records.",
            hunt_root=root, spec=execution, limits=resolve_analysis_limits({}, execution=execution),
            policy_snapshot=build_artifact_policy(profiles={}), synthesis_mode="none",
        )

    with pytest.raises(FakeTransportError):
        run()
    state = json.loads((root / "analysis" / "hunt-analysis-state.json").read_text())
    completed, = [p for p in state["detectraptor_recovery"]["partitions"] if p["status"] == "completed"]
    evidence, = completed["result"]["findings"][0]["evidence"]
    assert set(evidence["source"]) == {"flagged_item_id"}
    assert "complete.example" not in json.dumps(completed)
    calls.clear()
    # A different value in the fake source must never replace the accepted row.
    native[0]["Fqdn"] = "changed.example"
    synthesis_inputs = []
    synthesize = coordinator._synthesize_transient_results

    async def capture(**kwargs):
        synthesis_inputs.extend(kwargs["results"])
        return await synthesize(**kwargs)

    monkeypatch.setattr(coordinator, "_synthesize_transient_results", capture)
    receipt = run()
    assert receipt["accounted_row_count"] == 2 and api.attempts["direct:complete"] == 1
    assert [stage for stage, _, _ in calls] == ["triage", "assessment"]
    rows = [row for result in synthesis_inputs for finding in result["findings"] for row in finding["evidence"]]
    restored, = [row for row in rows if row["ref"] == evidence["ref"]]
    assert restored["source"]["native_scope_fields"] == {"EventTime": 42, "Fqdn": "complete.example"}


def test_time_filter_keeps_review_and_native_row_together_after_aliasing():
    from vraptor.analyze import time_scope

    artifact = "Artifact.Time"
    source = flow_runtime.aggregate_hunt_source(org_id="root", hunt_id="H.1", artifact=artifact, watermark="cutoff")
    original = [
        {"Event": {"At": "2026-01-01T00:00:00Z", "Value": 1}},
        {"Event": {"At": "2026-01-02T00:00:00Z", "Value": 2}},
    ]
    segment = flow_runtime.AcquiredSegment(
        source=source, segment_id="sample", row_start=10, row_end=12, flow_state="terminal",
        rows=[{"Event": "first"}, {"Event": "second"}], native_rows=original,
    )
    bound = time_scope.ResolvedTimeScope(
        artifact, time_scope.TimeScope.from_values(after="2026-01-01T12:00:00Z"),
        ("event",), {"event": ("Event.At",)}, {},
    )
    filtered, = coordinator._time_filter_segments([segment], {artifact: bound})
    assert filtered.native_rows == [original[1]]
    assert filtered.rows == [{"Event": "second", "_AnalysisSourceRowNumber": 12}]
