"""Exercise fresh RMM native recommendation receipts through the hunt and provider boundaries."""

import csv
import io
import json
from pathlib import Path

import pytest

from test_autoruns_focused_items import RmmApi
from test_tiered_routing_parity import model_profile as model_profile
from tests.test_live_hunt_analysis import UPSTREAM_AUTORUNS_ARTIFACT, request
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import escalation_source, flagged_items, triage_mode
from vraptor.hunt import live
from vraptor.logging.operations import OperationLogger


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("disposition,severity", [
    ("suspicious", "high"), ("notable", "high"), ("expected", "info"), ("invalid", "low"),
])
def test_rmm_escalation_uses_exact_durable_item_and_final_attempt(
    model_profile, tmp_path, monkeypatch, disposition, severity,
):
    _, execution, *_ = model_profile
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    monkeypatch.setenv("TEST_KEY", "fixture")
    hunt = tmp_path / "H.rmm-binding"
    directory = hunt / "analysis" / "flagged-items"
    attempts = []
    packets = []

    async def respond(adapter, task, **kwargs):
        assert task.metadata["stage"] == "autoruns-focused-review"
        assert adapter.configuration.model == "fixture-assess"
        csv_row, = csv.DictReader(io.StringIO(task.prompt.rsplit("CSV:\n", 1)[1]))
        saved, = flagged_items.list_items(directory)
        assert saved["ref"] == csv_row["ReviewId"]
        item = flagged_items.load_item(directory, saved["item_id"])
        assert item["evidence"]["fields"] == csv_row and item["scope"]["review_mode"] == "autoruns-rmm"
        assert item["evidence"]["aggregate"]["ProviderMetadata"] == {"variant": False, "examples": ["fixture", None]}
        packets.append((directory / (saved["item_id"] + ".json")).read_bytes())
        attempts.append(task.task_id)
        number = len(attempts)
        output = ("END" if number == 1 or disposition == "invalid" else
                  f"RECOMMENDATION\t{saved['ref']}\t{disposition}\t{severity}\tlow\tfalse\tCheck inventory.\nEND")
        return ProviderResponse(output=output, request_id=f"rmm-response-{number}",
                                observed_model=f"fixture-observed-rmm-{number}",
                                usage=AgentUsage(input_tokens=600, output_tokens=200))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    with OperationLogger("hunt.analyze") as session:
        session.bind_case(tmp_path / "case", "fixture")
        result = live.analyze_live_hunt(
            RmmApi(), investigation_id="IR1", hunt_row={"hunt_id": hunt.name, "state": "FINISHED"},
            request=request(UPSTREAM_AUTORUNS_ARTIFACT), hunt_root=hunt, use_case="autoruns-rmm",
            question="Which remote administration entries warrant review?", autoruns_ai_review_enabled=True,
            finding_consolidation_spec=execution, synthesis_mode="none",
        )

    assert len(set(attempts)) == 2 and packets[0] == packets[1]
    item = json.loads(packets[0])
    assert (directory / (item["item_id"] + ".json")).read_bytes() == packets[0]
    entry, = json.loads(Path(result["review_items_file"]).read_text())["review_items"]
    assert (entry["review_id"], entry["flagged_item_id"]) == (item["ref"], item["item_id"])
    signal_path, = (directory / "assessment-signals" / session.operation_id).glob("*.json")
    signal = json.loads(signal_path.read_bytes())
    assert signal["item_id"] == item["item_id"] and signal["stage"] == "autoruns-focused-review"
    assert signal["disposition"] == {"suspicious": "finding", "expected": "dismissed", "notable": "context",
                                     "invalid": "terminal_failure"}[disposition]
    if disposition in {"notable", "expected"}:
        assert signal["findings"] == [] and signal["decision_class"] == disposition
    plan = escalation_source.discover(directory, operation_id=session.operation_id)
    assert not plan["issues"] and plan["source_tokens"] == 1600
    row, = plan["items"]
    assert (row["ref"], row["item_id"]) == (item["ref"], item["item_id"])
    assert row["source_request_id"] == "rmm-response-2" and row["source_task_id"] == attempts[-1]
    assert row["source_execution"]["observed_model"] == "fixture-observed-rmm-2"
    if disposition == "invalid":
        assert not entry.get("ai_review") and row["status"] == "eligible"
    else:
        assert entry["ai_review"]["disposition"] == disposition
        if disposition == "suspicious":
            assert (row["status"], row["priority"], row["confidence"]) == ("eligible", "high", "low")
        else:
            assert row["status"] == "ineligible"
            if disposition == "expected":
                assert row["reason"] == "dismissed"

    if disposition == "suspicious":
        class EmptyApi(RmmApi):
            def query(self, vql, env=None, **kwargs):
                return [{"RowCount": 0}] if "count() AS RowCount" in vql else []

        # The native advisory may use the retained row to answer a new question.
        # A later escalation of the original item is bound to its original question.
        with OperationLogger("hunt.analyze") as later:
            later.bind_case(tmp_path / "case", "fixture")
            live.analyze_live_hunt(
                EmptyApi(), investigation_id="IR1", hunt_row={"hunt_id": hunt.name, "state": "FINISHED"},
                request=request("Windows.System.Pslist"), hunt_root=hunt, question="Who owns this software?",
                autoruns_ai_review_enabled=True, finding_consolidation_spec=execution, synthesis_mode="none",
            )
        assert len(attempts) == 3
        assert escalation_source.discover(directory, operation_id=session.operation_id) == plan
        assert not any(p["status"] == "eligible"
                       for p in escalation_source.discover(directory, operation_id=later.operation_id)["items"])
