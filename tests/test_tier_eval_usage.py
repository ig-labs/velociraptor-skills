import json

import pytest

from utils.tier_eval_usage import operation_usage
from vraptor.agent.providers import _usage
from vraptor.logging.operations import OperationLogger


def receipt(attempts, inputs, outputs):
    return {"operation_id": "op-a", "token_usage": {
        "operation_id": "op-a", "attempts": attempts,
        "input_tokens": inputs, "output_tokens": outputs,
        "usage_complete": True, "log_complete": True,
    }}


def attempt(number, inputs, outputs, **fields):
    return dict(event="request_usage", operation_id="op-a", invocation_id="inv",
                attempt=number, input_tokens=inputs, output_tokens=outputs,
                usage_status="reported", **fields)


def write(path, *rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_rotations_filter_and_deduplicate_attempts(tmp_path):
    ledger = tmp_path / "run-token-usage.jsonl"
    first = attempt(1, 5, 2, stage="chunk")
    second = attempt(2, 7, 3, stage="host-synthesis", route="synthesis")
    run = receipt(2, 12, 5)
    write(ledger.with_suffix(".jsonl.1"), first, dict(second, operation_id="op-b"))
    write(ledger, first, second, dict(run["token_usage"], event="operation_summary"))
    assert operation_usage(run, ledger) == ([
        {"stage": "chunk", "route": "unknown", "attempts": 1,
         "input_tokens": 5, "output_tokens": 2, "total_tokens": 7},
        {"stage": "host-synthesis", "route": "synthesis", "attempts": 1,
         "input_tokens": 7, "output_tokens": 3, "total_tokens": 10},
    ], True)


def test_unretained_attempts_use_only_summary_difference(tmp_path):
    ledger = tmp_path / "usage.jsonl"
    write(ledger, attempt(1, 5, 2, stage="chunk"))
    groups, complete = operation_usage(receipt(2, 12, 5), ledger)
    assert not complete
    assert groups[-1] == {"stage": "unknown", "route": "unknown", "attempts": 1,
                          "input_tokens": 7, "output_tokens": 3, "total_tokens": 10}
    assert operation_usage(receipt(0, 0, 0), None) == ([], True)
    assert operation_usage({"operation_id": "op-a"}, None) == ([], False)


def test_conflicting_attempts_and_summary_rejected(tmp_path):
    path = tmp_path / "usage.jsonl"
    run = receipt(1, 5, 2)
    write(path, attempt(1, 5, 2), attempt(1, 5, 3))
    with pytest.raises(ValueError, match="conflicting usage records"):
        operation_usage(run, path)
    write(path, attempt(1, 5, 3))
    with pytest.raises(ValueError, match="disagree"):
        operation_usage(run, path)
    write(path, dict(run["token_usage"], event="operation_summary", attempts=3))
    with pytest.raises(ValueError, match="conflicting operation"):
        operation_usage(run, path)
    with pytest.raises(ValueError, match="does not belong"):
        operation_usage(dict(run, operation_id="op-b"), path)


def test_unavailable_attempt_is_incomplete_even_with_summary(tmp_path):
    ledger = tmp_path / "usage.jsonl"
    write(ledger, dict(attempt(1, None, None), usage_status="unavailable"))
    groups, complete = operation_usage(receipt(1, 0, 0), ledger)
    assert groups == [{"stage": "unknown", "route": "unknown", "attempts": 1,
                       "input_tokens": 0, "output_tokens": 0, "total_tokens": 0}]
    assert not complete


def test_routing_summary_restores_rotated_attempt_attribution(tmp_path):
    path = tmp_path / "usage.jsonl"
    run = receipt(2, 12, 5)
    retained = attempt(2, 7, 3, stage="host-synthesis", route="synthesis")
    summary = dict(run["token_usage"], total_tokens=17, cached_input_tokens=1,
                   event="operation_summary", routing_groups=[
                       dict(stage="chunk", route="high-volume", attempts=1, input_tokens=5,
                            output_tokens=2, total_tokens=7, cached_input_tokens=0),
                       dict(stage="host-synthesis", route="synthesis", attempts=1, input_tokens=7,
                            output_tokens=3, total_tokens=10, cached_input_tokens=1),
                   ])
    write(path, retained, summary)
    groups, complete = operation_usage(run, path)
    assert complete
    assert groups == [
        dict(stage="chunk", route="high-volume", attempts=1, input_tokens=5, output_tokens=2, total_tokens=7),
        dict(stage="host-synthesis", route="synthesis", attempts=1, input_tokens=7, output_tokens=3, total_tokens=10),
    ]
    write(path, retained, dict(summary, usage_complete=False))
    assert operation_usage(run, path) == (groups, False)
    write(path, dict(retained, stage="chunk"), summary)
    with pytest.raises(ValueError, match="routing_group_request_mismatch"):
        operation_usage(run, path)


def test_score_total_only_native_usage_with_and_without_retained_attempt(tmp_path):
    usage = _usage({"total_tokens": 7})
    with OperationLogger("analyze") as log:
        log.bind_case(tmp_path, "example")
        log.record_token_usage(invocation_id="inv", task_id="test", request_id="r", provider="test",
                               model="test", protocol="responses", attempt=1, status="succeeded",
                               elapsed_seconds=1, usage=usage.as_dict(), usage_status=usage.status,
                               stage="chunk", route="high-volume")
        run = {"operation_id": log.operation_id, "token_usage": log.token_usage_summary()}
    expected = ([dict(stage="chunk", route="high-volume", attempts=1,
                      input_tokens=0, output_tokens=0, total_tokens=7)], False)
    path = log.token_usage_path
    assert operation_usage(run, path) == expected
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    write(path, rows[-1])
    assert operation_usage(run, path) == expected
    write(path, dict(rows[1], usage_status="reported"), rows[-1])
    with pytest.raises(ValueError, match="inconsistent_token_total"):
        operation_usage(run, path)
