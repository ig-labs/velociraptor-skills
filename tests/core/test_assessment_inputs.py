"""A saved assessment join must reconcile the whole generation before inference."""
import json
from types import SimpleNamespace

import pytest

from vraptor.analyze import (
    assessment_inputs, flagged_items, flow, recovery, references, synthesis,
    time_scope, triage_assessment, triage_mode,
)
from vraptor.common.hashing import sha256_file, sha256_json


@pytest.fixture
def archive(tmp_path):
    hunt, artifact, cid = "H.TEST", "Windows.Example", "streaming-chunk-v1-" + "c" * 32
    root = tmp_path.resolve() / "hunts" / hunt / "analysis"
    path = root / "runs" / "analysis-v1-test" / "run-v1-test" / "hunt-analysis-state.json"
    path.parent.mkdir(parents=True)
    flags, ledger = root / "flagged-items", root / "hunt-failed-chunks.json"
    source = dict(org_id="root", client_id="", flow_id=hunt, artifact=artifact, source="hunt_results")
    binding = dict(source, scope_type="hunt", scope_id=hunt)
    alias = dict(binding, source_id=references.evidence_source_id(**binding), alias="S0001",
                 flow_source_id=flow.source_identifier(**source), hunt_id=hunt)
    scope = dict(alias, source_alias=alias["alias"], client_id="C.A", flow_id="F.A")
    window = time_scope.TimeScope.from_values(after="2025-01-01T00:00:00Z")
    resolved = time_scope.ResolvedTimeScope(artifact, window, ("mtime",), {"mtime": ("Time",)}, {"mtime": "modified"})
    generation = dict(contract_sha256="a" * 64, generation="b" * 32, method="full")
    store = recovery.ChunkStore(root / "streaming-chunk-recovery" / sha256_json(["a" * 64, "b" * 32]))
    refs = [f"S0001-R{i}" for i in range(1, 7)]
    # Groups in the saved aggregate are ordered by chunk ID, not by source row.
    # The middle chunk's sole flag has neither the first nor the last source ref.
    ids = []
    for assigned, ref in ((refs[:2], refs[0]), (refs[2:5], refs[3]), (refs[5:], refs[5])):
        item = flagged_items.save_item(
            flags, ref=ref, kind="SUSPICIOUS", notes="inspect", question="Question?",
            evidence=dict(ClientId="C.A", FlowId="F.A", Time="2025-02-01T00:00:00Z"),
            scope=dict(scope, source_row_number=1),
        )
        ids.append(item)
        slot = recovery.fingerprint(["hunt-triage-v1", {}, artifact, assigned])
        store.accept(SimpleNamespace(task_id=slot, prompt="test"), {"triage_items": [item]})

    accepted = dict(
        assessment_contract=triage_assessment.ASSESSMENT_CONTRACT, result_role="preliminary_candidates",
        question="Question?", findings=[dict(evidence=[dict(ref=refs[0], source=dict(
            scope, source_row_number=1, flagged_item_id=ids[0]))])],
        assessment_dismissals=[dict(ref=refs[5])],
        coverage=dict(accepted_chunks=2, planned_chunks=3, reviewed_rows=3, planned_rows=6, acquired_source_rows=6),
        groups=[dict(artifact=artifact, status="complete", candidate_count=i, coverage=dict(
            accepted_chunks=1, planned_chunks=1, reviewed_rows=n, planned_rows=n)) for i, n in enumerate([1, 2])],
    )
    manifest = dict(chunk_id=cid, ordinal=1, status="failed", failure_type="assessment_failed",
                    artifact=artifact, first_reference=refs[2], last_reference=refs[4], row_count=3)
    run = dict(run_id="run-v1-test", status="failed", method="full", failure_stage="chunk_analysis",
               time_scope=window.canonical(), server_cutoff="2025-02-02T00:00:00Z", completed_at="2025-02-02T00:10:00Z",
               source_exhausted=True, unread_row_count=0, abandoned_chunk_count=0, outstanding_chunk_count=1,
               failed_chunk_count=1, accepted_chunk_count=2, reviewed_row_count=3, acquired_row_count=6,
               acquired_unreviewed_row_count=3, planned_chunk_count=3, emitted_chunk_count=3, completed_chunk_count=3,
               accounted_row_count=6, model_input_row_count=6, streaming_chunk_review=dict(waived_chunk_count=0),
               failed_chunk_ids=[cid], chunk_attempt_failures=[manifest], failed_chunks_file=str(ledger),
               flagged_items_dir=str(flags), analysis_contract=triage_mode.P2)
    state = dict(
        scope_type="hunt", scope_id=hunt, schema_version=flow.SCHEMA_VERSION, analysis_id="analysis-v1-test",
        active_analysis=run, runs=[run], flagged_items_dir=str(flags), streaming_chunk_recovery=generation,
        source_aliases={alias["source_id"]: alias},
        time_filter=time_scope.provenance([artifact], {}, window, {artifact: resolved}, profile_resolver=lambda *_: {}),
        partial_candidates=dict(accepted_fingerprint=synthesis.fingerprint(accepted), accepted_result=accepted,
                                analysis_contract=triage_mode.P2),
    )
    path.write_text(json.dumps(state))
    entry = dict(
        chunk_id=cid, hunt_id=hunt, artifact=artifact, status="failed", stage="assessment",
        task_id=f"artifact-task-{cid}-chunk-0-assessment-1", last_failed_at=run["completed_at"],
        inputs=dict(first_reference=refs[3], last_reference=refs[3], row_count=3, input_sha256="f" * 64),
    )
    ledger.write_text(json.dumps(dict(schema_version=1, scope=dict(kind="hunt", hunt_id=hunt, org_id="root"),
                                      chunks={cid: entry})))
    return path, cid, root, ids


def test_exact_nonoverlapping_saved_flags_in_source_order(archive):
    path, cid, root, ids = archive
    before = {p: sha256_file(p) for p in root.rglob("*.json")}
    _, accepted, (chunk,) = assessment_inputs.load_inputs(path, [cid])
    assert len(accepted["groups"]) == 2
    assert [i["item_id"] for i in chunk["items"]] == [ids[1]]
    assert chunk["row_count"] == 3 and chunk["ledger_input_sha256"] == "f" * 64
    assert before == {p: sha256_file(p) for p in root.rglob("*.json")}
    for selection in ([], [cid, cid], ["other"]):
        with pytest.raises(ValueError):
            assessment_inputs.load_inputs(path, selection)


@pytest.mark.parametrize("defect", ["fingerprint", "decision", "scope", "coverage", "range",
                                     "generation", "receipt", "flag", "ledger"])
def test_saved_join_rejects_inconsistent_records(archive, defect):
    path, cid, root, ids = archive
    state = json.loads(path.read_bytes())
    partial = state["partial_candidates"]
    if defect == "fingerprint":
        partial["accepted_fingerprint"] = "0" * 64
    elif defect == "decision":
        partial["accepted_result"]["assessment_dismissals"][0]["ref"] = "S0001-R4"
        partial["accepted_fingerprint"] = synthesis.fingerprint(partial["accepted_result"])
    elif defect == "scope":
        state["time_filter"]["time_after"] = "2025-03-01T00:00:00Z"
    elif defect == "coverage":
        state["active_analysis"]["source_exhausted"] = False
    elif defect == "range":
        state["runs"][0]["chunk_attempt_failures"][0]["last_reference"] = "S0001-R4"
    elif defect == "generation":
        state["streaming_chunk_recovery"]["generation"] = "0" * 32
    elif defect == "receipt":
        receipt = next(root.glob("streaming-chunk-recovery/*/*.json"))
        body = json.loads(receipt.read_bytes())
        body["accepted"][receipt.stem]["result"]["triage_items"] = []
        receipt.write_text(json.dumps(body))
    elif defect == "flag":
        item = root / "flagged-items" / f"{ids[1]}.json"
        item.write_text(item.read_text().replace("inspect", "changed"))
    elif defect == "ledger":
        ledger = root / "hunt-failed-chunks.json"
        ledger.write_text(ledger.read_text().replace("assessment-1", "assessment-2"))
    path.write_text(json.dumps(state))
    with pytest.raises(ValueError):
        assessment_inputs.load_inputs(path, [cid])


def test_recovery_joins_only_the_missing_flags_and_preserves_original(archive, monkeypatch):
    from vraptor.agent.runtime import AgentResult
    from vraptor.analyze import assessment_recovery as repair, coordinator, limits, saved

    path, cid, root, _ = archive
    state, accepted, (part,) = assessment_inputs.load_inputs(path, [cid])
    state.update(task_mode="incident_response", response_depth="deep")
    accepted.update(status="complete_with_failures", limitations=[], bounded_follow_up=[], relevant_context=[])
    accepted["findings"][0]["id"] = "A0002:F1"
    state["partial_candidates"].update(accepted_result=accepted, accepted_fingerprint=synthesis.fingerprint(accepted))
    path.write_text(json.dumps(state))

    budget = limits.AnalysisLimits()
    item, = part["items"]
    ref = item["ref"]
    task, = triage_assessment.make_tasks(
        chunk={"artifact": part["artifact"]}, task_id="original", question=accepted["question"],
        flags=[{key: item[key] for key in ("kind", "notes", "ref")}],
        source_rows={ref: {}}, native={ref: item["evidence"]}, bound_provenance={ref: item["scope"]},
        plan={**coordinator.streaming_objectives(), "analysis_limits": budget.as_dict()},
    )
    route = SimpleNamespace(execution_profile="test", identity=lambda: "identity")
    spec = SimpleNamespace(max_concurrency=1, route=route)
    monkeypatch.setattr(repair.model_options, "resolve", lambda *a, **kw: (spec, budget))
    monkeypatch.setattr(limits, "execution_for_stage", lambda *a: spec)
    calls = []

    class Runner:
        async def run(self, request, **kwargs):
            assert list(request.metadata["assessment_refs"]) == [ref]
            calls.append(request.task_id)
            text = f"RESULT\tno_reportable_findings\nDISMISS\t{ref}\tExpected action\nEND"
            return AgentResult(request.task_id, "succeeded", text, "", "", "", 0)

        async def close(self):
            pass

    monkeypatch.setattr(repair, "create_agent_runner", lambda *a, **kw: Runner())
    args = SimpleNamespace(chunk=[cid], execute=True, field_order={})
    with pytest.raises(ValueError, match="Cannot verify original"):
        repair._run(path, args)
    ledger = root / "hunt-failed-chunks.json"
    ledger.write_text(ledger.read_text().replace("f" * 64, recovery.fingerprint(task.prompt)))
    before = {p: sha256_file(p) for p in root.rglob("*.json")}
    args.execute = False
    assert repair._run(path, args)["status"] == "verified_plan"
    assert not calls and not (path.parent / "assessment-recovery").exists()
    args.execute = True
    result = repair._run(path, args)
    assert result["status"] == "pending_synthesis" and result["decisions"] == 3
    assert len(calls) == 1 and result["assessment_calls"] == 1 and result["triage_calls"] == 0
    assert before == {p: sha256_file(p) for p in before}
    sidecar, (joined,), plan = saved.load_accepted(
        path.parent / "assessment-recovery" / "joined-candidates.json", for_synthesis=True,
    )
    assert plan["analysis_contract"] == triage_mode.P2 and sidecar["synthesis"]["verification_required"]
    assert joined["coverage"]["reviewed_rows"] == 6 and joined["coverage"]["accepted_chunks"] == 3
    assert joined["assessment_dismissals"][-1]["ref"] == ref
    with pytest.raises(ValueError, match="already exists"):
        repair._run(path, args)
    assert len(calls) == 1


def test_field_order_never_substitutes_or_removes_native_values():
    from vraptor.analyze.assessment_recovery import _ordered

    row = {"Nested": {"a": "first", "b": "second"}, "Path": "example", "Extra": 42}
    ordered = _ordered(row, {"": ["Path", "Nested", "absent"], "Nested": ["b", "b"]})
    assert ordered == row and list(ordered) == ["Path", "Nested", "Extra"]
    assert list(ordered["Nested"]) == ["b", "a"]


def test_native_projection_preserves_sparse_refs_and_nested_values():
    from vraptor.analyze.assessment_recovery import _project

    profile = {"review": {
        "analysis_fields": ["Detection.Name", "Detection.Criticality"],
        "live_vql_select": ["Detection.Name AS Detection", "Detection.Criticality AS Criticality"],
    }}
    row = {"Detection": {"Name": "example", "Criticality": "medium"}, "Criticality": "other"}
    native = {"S0001-R7": row, "S0001-R103": row}
    projected = _project(native, "Windows.Example", "S0001", profile)
    assert list(projected) == list(native)
    assert all(r["Detection.Name"] == "example" and r["Detection.Criticality"] == "medium"
               for r in projected.values())
    assert set(row) == {"Detection", "Criticality"}
