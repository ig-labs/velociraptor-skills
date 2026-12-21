import csv
import io
import json
from dataclasses import replace
from pathlib import Path

from test_generic_stack_review import (
    GENERIC_STACK_ARTIFACT, StreamingStackApi, _test_execution, artifact_request, followup_response,
)
from vraptor.analyze import stack_review, triage_mode
from vraptor.agent.config import RouteSet
from vraptor.hunt import live


def test_live_stack_traces_all_flags_through_reasoning_or_pending(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    monkeypatch.setattr(live, "resolve_agent_execution", lambda **_: _test_execution())
    triage_refs, assessed_notes = [], []

    def model(**kwargs):
        rows = list(csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1])))
        if "GroupId" in rows[0]:
            assessed_notes.extend(row["TriageNotes"] for row in rows)
            assert all(json.loads(row["SourceRows"]) for row in rows)
            return followup_response([
                {"group_id": row["GroupId"], "disposition": "notable", "severity": "high",
                 "summary": "Needs review.", "reason": "The source row corroborates the flag."}
                for row in rows
            ]), {}
        triage_refs.extend(row["RowId"] for row in rows)
        return "\n".join([*(f"SUSPICIOUS\t{row['RowId']}\tCheck family {row['RowId']}."
                             for row in rows), "END"]), {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    params = dict(investigation_id="fixture", hunt_row={"hunt_id": "H.stack", "state": "FINISHED"},
                  request=artifact_request(GENERIC_STACK_ARTIFACT), hunt_root=tmp_path / "H.stack",
                  autoruns_ai_review_enabled=True, max_stack_groups=1, synthesis_mode="none")
    api = StreamingStackApi(group_count=3)
    result = live.analyze_live_hunt(api, **params)
    stack = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
    assert triage_refs == ["1", "2", "3"]
    assert assessed_notes == ["Check family 1."]
    assert result["review_items"][0]["triage_flag"]["ref"] == "1"
    assert result["review_items"][0]["ai_review"]["severity"] == "high"
    assert stack["flagged_group_count"] == 3 and stack["followup"]["reviewed_group_count"] == 1
    assert [flag["ref"] for flag in stack["pending_flags"]] == ["2", "3"]
    assert all(flag["accounting_id"] and flag["values"] and flag["notes"] for flag in stack["pending_flags"])
    assert result["result_review_coverage"] == "incomplete" and not result["stack_analysis_complete"]
    assert "2 triage flags await reasoning" in result["chat_summary"]

    # Rerun from the saved checkpoint. A superseded automatic finding with the
    # same ID as an operator's finding must never cause that decision to vanish.
    state_file = Path(result["state_file"])
    checkpoint = json.loads(state_file.read_text())
    state = checkpoint["specialized_analysis"]
    operator_finding = {**state["findings"][0], "review_id": "operator", "reason": "Corroborated."}
    state["findings"].append(operator_finding)
    state_file.write_text(json.dumps(checkpoint))
    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", lambda **_: ("END", {}))
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    clean = live.analyze_live_hunt(api, **params)
    assert clean["result_review_coverage"] == "complete"
    clean_state = json.loads(state_file.read_text())["specialized_analysis"]
    assert clean_state["findings"] == [operator_finding]
    assert clean_state["artifacts"][GENERIC_STACK_ARTIFACT]["preserve_operator_findings"] is True
    assert "triage_contract" not in clean["streaming_stacks"][GENERIC_STACK_ARTIFACT]


def test_no_route_stack_cache_changes_with_contract_model_and_encoding(tmp_path, monkeypatch):
    spec = _test_execution()
    monkeypatch.setattr(live, "resolve_agent_execution", lambda **_: spec)
    calls = []

    def model(**kwargs):
        calls.append(kwargs["prompt"])
        return "END", {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    params = dict(investigation_id="fixture", hunt_row={"hunt_id": "H.cache", "state": "FINISHED"},
                  request=artifact_request(GENERIC_STACK_ARTIFACT), hunt_root=tmp_path / "H.cache",
                  autoruns_ai_review_enabled=True, synthesis_mode="none")
    api = StreamingStackApi(group_count=1)
    for contract, model_name, encoding, expected_calls in (
        (triage_mode.LEGACY, "original", "cl100k_base", 1),
        (triage_mode.P2, "original", "cl100k_base", 2),
        (triage_mode.P2, "original", "cl100k_base", 2),
        (triage_mode.P2, "different", "cl100k_base", 3),
        (triage_mode.P2, "different", "o200k_base", 4),
        (triage_mode.LEGACY, "different", "o200k_base", 5),
    ):
        monkeypatch.setenv(triage_mode.ENV_KEY, contract)
        spec = replace(spec, route=replace(spec.route, model=model_name))
        result = live.analyze_live_hunt(api, token_encoding=encoding, **params)
        assert len(calls) == expected_calls
        stack = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
        assert ("execution_key" in stack) == (contract == triage_mode.P2)


def test_reasoning_dismissal_preserves_receipt_and_uses_reasoning_cache_key(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    base = _test_execution()
    reasoning_model = "first-assessor"

    def execution(**kwargs):
        routes = {
            name: replace(base, route=replace(base.route, model=reasoning_model if name == "reasoning" else name))
            for name in ("high-volume", "reasoning", "synthesis", "planner")
        }
        return replace(base, route_set=RouteSet(default=base, routes=routes, configured=True))

    monkeypatch.setattr(live, "resolve_agent_execution", execution)
    calls = []

    def model(**kwargs):
        row, = csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1]))
        calls.append(tuple(row))
        if "GroupId" in row:
            return f"DISMISS\t{row['GroupId']}\tExact row explains the family.\nEND", {}
        return f"SUSPICIOUS\t{row['RowId']}\tNeeds context.\nEND", {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    params = dict(investigation_id="fixture", hunt_row={"hunt_id": "H.dismiss", "state": "FINISHED"},
                  request=artifact_request(GENERIC_STACK_ARTIFACT), hunt_root=tmp_path / "H.dismiss",
                  autoruns_ai_review_enabled=True, synthesis_mode="none")
    api = StreamingStackApi(group_count=1)
    for reasoning_model, expected_calls in (("first-assessor", 2), ("first-assessor", 2), ("new-assessor", 4)):
        result = live.analyze_live_hunt(api, **params)
        assert len(calls) == expected_calls
        assert result["result_review_coverage"] == "complete" and result["review_item_count"] == 0
        stack = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
        receipt, = stack["omitted_by_assessment"]
        assert receipt["ref"] == "1" and receipt["values"] == ["family-00000"]
        assert receipt["accounting_id"] and receipt["reason"] == "Exact row explains the family."
        assert stack["followup_source_row_count"] == 1
        assert not json.loads(Path(result["state_file"]).read_text())["specialized_analysis"]["findings"]


def test_reasoning_evidence_budget_keeps_flag_pending(tmp_path, monkeypatch):
    class WideEvidence(StreamingStackApi):
        def query_batches(self, vql, env=None, **kwargs):
            if "FROM ReviewRows" in vql:
                yield [{"Evidence": "wide fixture token " * 6000}]
            else:
                yield from super().query_batches(vql, env, **kwargs)

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    monkeypatch.setattr(live, "resolve_agent_execution", lambda **_: _test_execution())
    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async",
                        lambda **_: ("SUSPICIOUS\t1\tCheck original row.\nEND", {}))
    result = live.analyze_live_hunt(
        WideEvidence(group_count=1), investigation_id="fixture",
        hunt_row={"hunt_id": "H.wide", "state": "FINISHED"},
        request=artifact_request(GENERIC_STACK_ARTIFACT), hunt_root=tmp_path / "H.wide",
        autoruns_ai_review_enabled=True, synthesis_mode="none", max_review_tokens=2000,
    )
    stack = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
    flag, = stack["pending_flags"]
    assert flag["pending_reason"] == "reasoning_evidence_token_limit" and flag["accounting_id"]
    assert flag["notes"] == "Check original row." and stack["followup"]["part_count"] == 0
    packet_path = Path(result["flagged_items_dir"]) / (flag["item_id"] + ".json")
    packet = json.loads(packet_path.read_text())
    assert packet["ref"] == flag["ref"]
    assert packet["evidence"]["source_rows"] == [{"Evidence": "wide fixture token " * 6000}]
    assert result["result_review_coverage"] == "incomplete" and not result["stack_analysis_complete"]


def test_canonical_checkpoint_keeps_older_operator_and_assessed_findings():
    operator = {"review_id": "operator", "summary": "Previously corroborated."}
    native = {"finding_id": "generic-stack:old", "triage_flag": {"ref": "1"}}
    recent = [{"finding_id": f"finding-{i}"} for i in range(live.REPORT_MAX_NARRATIVE_ITEMS)]
    state = {"findings": [operator, native, *recent], "artifacts": {}}
    assert live.compact_specialized_state_for_persistence(state)["findings"] == recent
    state["artifacts"][GENERIC_STACK_ARTIFACT] = {"preserve_operator_findings": True}
    assert live.compact_specialized_state_for_persistence(state)["findings"] == [operator, native, *recent]
