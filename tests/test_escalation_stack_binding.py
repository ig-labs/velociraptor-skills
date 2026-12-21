"""Bind native stack assessment signals to enriched items and physical review attempts."""

import csv
import io
import json
from contextlib import nullcontext

import pytest

from test_flagged_stack_items import StackApi, packets, stack_params as stack_params
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import escalation_source, stack_review
from vraptor.hunt import live
from vraptor.logging.operations import OperationLogger


pytestmark = pytest.mark.parametrize("model_profile", [True], indirect=True)


@pytest.fixture
def review(stack_params, model_profile, tmp_path, monkeypatch):
    _, execution, *_ = model_profile
    directory = stack_params["hunt_root"] / "analysis" / "flagged-items"
    calls = []
    group_refs = {}
    api = StackApi(group_count=2)
    monkeypatch.setenv("TEST_KEY", "synthetic-test-only")
    monkeypatch.setattr(live, "resolve_agent_execution", lambda **kwargs: execution)

    def run(*, exhaust=False, dismiss_all=False):
        async def respond(adapter, request, **kwargs):
            stage = request.metadata["stage"]
            calls.append((stage, request.task_id))
            rows = list(csv.DictReader(io.StringIO(request.prompt.rsplit("CSV:\n", 1)[1])))
            if stage == "stack-aggregate":
                assert [row["RowId"] for row in rows] == ["1", "2"]
                output = "SUSPICIOUS\t1\tCheck group one.\nSUSPICIOUS\t2\tCheck group two.\nEND"
            else:
                assert stage == "stack-followup"
                by_group = {item["scope"]["accounting_id"]: item for item in packets(directory)}
                group_refs.update({row["GroupId"]: by_group[row["GroupId"]]["ref"] for row in rows})
                assert len(group_refs) == 2 and set(group_refs.values()) == {"1", "2"}
                assert all(by_group[row["GroupId"]]["evidence"]["source_rows"] for row in rows)
                output = "END"
                if sum(name == stage for name, _ in calls) == 2 and not exhaust:
                    records = []
                    for group, ref in group_refs.items():
                        if ref == "1" and not dismiss_all:
                            records.append(f"ASSESSMENT\t{group}\tsuspicious\thigh\tUnexpected group.\tInvestigate.")
                        else:
                            records.append(f"DISMISS\t{group}\tExpected group for this host.")
                    output = "\n".join([*records, "END"])
            return ProviderResponse(
                output=output, observed_model=f"wire-model-{len(calls)}",
                request_id=f"stack-response-{len(calls)}",
                usage=AgentUsage(input_tokens=600, output_tokens=200),
            )

        monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
        operation = OperationLogger("hunt.analyze")
        expected = nullcontext()
        if exhaust:
            expected = pytest.raises(stack_review.GenericStackReviewError, match="failed after retry")
        with expected:
            with operation:
                operation.bind_case(tmp_path / "case", "fixture")
                live.analyze_live_hunt(api, **stack_params)
        return operation.operation_id

    return directory, calls, group_refs, run


def read_signals(directory, operation_id):
    files = (directory / "assessment-signals" / operation_id).glob("*.json")
    signals = [json.loads(path.read_bytes()) for path in files]
    assert len(signals) == 2
    return {signal["ref"]: signal for signal in signals}


def test_stack_correction_binds_only_accepted_decisions(review):
    directory, calls, group_refs, run = review
    operation_id = run()
    assert [stage for stage, _ in calls] == ["stack-aggregate", "stack-followup", "stack-followup"]
    stored = {item["ref"]: item for item in packets(directory)}
    signals = read_signals(directory, operation_id)
    plan = escalation_source.discover(directory, operation_id=operation_id)
    assert plan["issues"] == []
    assert plan["source_tokens"] == 1600
    for group_id, ref in group_refs.items():
        item, signal = stored[ref], signals[ref]
        assert signal["stage"] == "stack-followup"
        assert signal["item_id"] == item["item_id"] != item["scope"]["triage_item_id"]
        assert group_id == item["scope"]["accounting_id"] != ref
        assert signal["task_id"] == calls[2][1] and signal["request_id"] == "stack-response-3"
        assert signal["execution"]["observed_model"] == "wire-model-3"
    assert signals["1"]["disposition"] == "finding"
    assert signals["1"]["decision_class"] == "suspicious"
    assert signals["1"]["findings"] == [{"priority": "high", "confidence": None}]
    assert signals["2"]["disposition"] == "dismissed" and not signals["2"]["findings"]


def test_stack_cache_hit_preserves_source_receipts_and_has_no_fresh_decisions(review):
    directory, calls, _, run = review
    operation_id = run(dismiss_all=True)
    assert {row["disposition"] for row in read_signals(directory, operation_id).values()} == {"dismissed"}
    first_bytes = {path: path.read_bytes() for path in directory.rglob("*.json")}
    repeated = run(dismiss_all=True)
    assert repeated != operation_id and len(calls) == 3
    assert {path: path.read_bytes() for path in directory.rglob("*.json")} == first_bytes
    assert escalation_source.discover(directory, operation_id=repeated)["source_tokens"] is None


def test_stack_exhaustion_binds_only_terminal_attempt_and_charges_both(review):
    directory, calls, _, run = review
    operation_id = run(exhaust=True)
    assert [stage for stage, _ in calls] == ["stack-aggregate", "stack-followup", "stack-followup"]
    signals = read_signals(directory, operation_id)
    assert {item["item_id"] for item in packets(directory)} == {row["item_id"] for row in signals.values()}
    for signal in signals.values():
        assert signal["disposition"] == "terminal_failure" and signal["failure"] == "validation_exhausted"
        assert signal["task_id"] == calls[-1][1] and signal["request_id"] == "stack-response-3"
        assert signal["execution"]["observed_model"] == "wire-model-3"
    plan = escalation_source.discover(directory, operation_id=operation_id)
    assert plan["issues"] == []
    assert plan["source_tokens"] == 1600
    assert {row["ref"]: (row["status"], row["reason"]) for row in plan["items"]} == {
        ref: ("eligible", "terminal_assessment_failure") for ref in ("1", "2")
    }
