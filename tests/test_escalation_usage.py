"""A stronger reviewer can spend only tokens attributed to a verified native operation."""

import json

import pytest

from test_token_usage_log import _record
from vraptor.analyze.escalation_usage import read_usage
from vraptor.logging import operations


def generate_ledger(tmp_path, command="collect.analyze"):
    with operations.OperationLogger(command) as logger:
        logger.bind_path(tmp_path / "progress.log")
        _record(logger, 0, stage="triage", route="high-volume")
        _record(logger, 1, task_id="old-task", stage="assessment", route="reasoning", status="failed")
        _record(logger, 2, stage="assessment", route="reasoning")
        _record(logger, 3, stage="host-synthesis", route="synthesis")
        _record(logger, 4, stage="stack-field-recommendation", route="reasoning")
        _record(logger, 5, stage="autoruns-focused-review", route="reasoning")
        logger.finalize(status="complete", exit_code=0)
        return logger.token_usage_path, logger.operation_id


def write_rows(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    path.chmod(0o600)


@pytest.mark.parametrize("command", ["analyze", "collect.analyze", "hunt.analyze"])
def test_complete_native_ledger_counts_retries_and_joins_only_successes(tmp_path, command):
    path, op = generate_ledger(tmp_path, command)
    assert read_usage(path, op) == (60, {("task-1", "openai", "test-model", "responses", "request-2")})


def test_retained_rotation_and_other_operation(tmp_path):
    path, op = generate_ledger(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    write_rows(path.with_name(path.name + ".1"), rows[:2])
    write_rows(path, rows[2:])
    generate_ledger(tmp_path, "hunt.analyze")
    assert read_usage(path, op)[0] == 60
    path.with_name(path.name + ".1").unlink()
    with pytest.raises(ValueError):
        read_usage(path, op)


@pytest.mark.parametrize("target, change", [
    (2, {"usage_status": "partial"}), (3, {"request_id": "request-1"}),
    (3, {"invocation_id": "invocation-1"}), (3, {"protocol": ""}),
    (3, {"stage": "unknown"}), (3, {"route": "high-volume"}),
    (3, {"total_tokens": 900}), (3, {"input_tokens": True}),
    (-1, {"log_complete": False}), (-1, {"usage_complete": False}),
    (-1, {"status": "partial"}), (-1, {"records_dropped": 1}),
    (-1, {"reported_requests": 3}), (-1, {"attempts": 100}),
    (-1, {"log_file": "unrelated/token-usage.jsonl"}),
])
def test_incomplete_conflicting_or_stale_usage_rejected(tmp_path, target, change):
    path, op = generate_ledger(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[target].update(change)
    write_rows(path, rows)
    with pytest.raises(ValueError):
        read_usage(path, op)


def test_misattributed_terminal_budget_rejected_even_if_aggregate_matches(tmp_path):
    path, op = generate_ledger(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[-1]["routing_groups"][0]["route"] = "synthesis"
    write_rows(path, rows)
    with pytest.raises(ValueError):
        read_usage(path, op)


def test_unrelated_operation_and_unsafe_source_file_are_rejected(tmp_path):
    path, op = generate_ledger(tmp_path, command="reassess")
    with pytest.raises(ValueError):
        read_usage(path, op)
    with pytest.raises(ValueError):
        read_usage(path, "op-v1-0000000000000000")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="unsafe_log_file"):
        read_usage(path, op)


@pytest.mark.parametrize("missing_response", ["", None, [], "not a valid provider ID"])
def test_successful_request_without_identity_contributes_cost_only(tmp_path, missing_response):
    path, op = generate_ledger(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[3]["request_id"] = missing_response
    write_rows(path, rows)
    assert read_usage(path, op) == (60, set())


def terminal_ledger(directory, command_status, exit_code, *, final_status="succeeded", stage="assessment"):
    with operations.OperationLogger("collect.analyze") as logger:
        logger.bind_path(directory / "progress.log")
        _record(logger, 0, stage="triage", route="high-volume")
        _record(logger, 1, stage=stage, route="reasoning")
        _record(logger, 2, stage=stage, route="reasoning", status=final_status, correction_attempt=1)
        logger.finalize(status=command_status, exit_code=exit_code)
        return logger.token_usage_path, logger.operation_id


@pytest.mark.parametrize("command_status,exit_code", [("failed", 1), ("failed", 2), ("partial", 2)])
@pytest.mark.parametrize("final_status", ["succeeded", "failed", "timeout"])
def test_terminal_assessment_verifies_exact_last_attempt_and_cost(tmp_path, command_status, exit_code, final_status):
    path, op = terminal_ledger(tmp_path, command_status, exit_code, final_status=final_status)
    final = ("task-1", "openai", "test-model", "responses", "request-2")
    earlier = (*final[:-1], "request-1")
    with pytest.raises(ValueError):
        read_usage(path, op)
    with pytest.raises(ValueError, match="final native attempt"):
        read_usage(path, op, terminal_requests={earlier})
    assert read_usage(path, op, terminal_requests={final}) == (30, {earlier, final})


@pytest.mark.parametrize("command_status,exit_code,final_status", [
    ("partial", 0, "succeeded"), ("running", 0, "succeeded"), ("interrupted", 130, "failed"),
    ("failed", 0, "succeeded"), ("failed", 1, "cancelled"),
])
def test_interrupted_or_inconsistent_source_operation_cannot_fund_replay(tmp_path, command_status, exit_code, final_status):
    path, op = terminal_ledger(tmp_path, command_status, exit_code, final_status=final_status)
    final = ("task-1", "openai", "test-model", "responses", "request-2")
    with pytest.raises(ValueError):
        read_usage(path, op, terminal_requests={final})


@pytest.mark.parametrize("field,value", [
    ("request_id", ""), ("model", "another-model"), ("protocol", "chat_completions"),
    ("task_id", "other-task"), ("usage_status", "partial"), ("input_tokens", None),
])
def test_missing_or_misattributed_final_attempt_rejected(tmp_path, field, value):
    path, op = terminal_ledger(tmp_path, "failed", 1)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[-2][field] = value
    write_rows(path, rows)
    final = ("task-1", "openai", "test-model", "responses", "request-2")
    with pytest.raises(ValueError):
        read_usage(path, op, terminal_requests={final})


@pytest.mark.parametrize("stage", ["autoruns-assessment", "autoruns-focused-review", "stack-followup"])
def test_explicit_specialized_requests_bind_stage_on_both_accepted_and_terminal_paths(tmp_path, stage):
    path, op = terminal_ledger(tmp_path, "complete", 0, stage=stage)
    final = ("task-1", "openai", "test-model", "responses", "request-2")
    assert read_usage(path, op) == (30, set())
    assert read_usage(path, op, source_requests={(stage, *final)}) == (30, {final})
    with pytest.raises(ValueError, match="matching assessment stage"):
        read_usage(path, op, source_requests={("assessment", *final)})
    path, op = terminal_ledger(tmp_path, "failed", 2, stage=stage, final_status="failed")
    with pytest.raises(ValueError):
        read_usage(path, op, source_requests={(stage, *final)})
    with pytest.raises(ValueError, match="final native attempt"):
        read_usage(path, op, terminal_requests={final})
    assert read_usage(path, op, terminal_requests={final}, source_requests={(stage, *final)}) == (30, {final})


def test_triage_request_cannot_be_used_as_assessment(tmp_path):
    path, op = terminal_ledger(tmp_path, "failed", 1)
    triage = ("task-1", "openai", "test-model", "responses", "request-0")
    with pytest.raises(ValueError, match="Invalid assessment request stage"):
        read_usage(path, op, source_requests={("triage", *triage)}, terminal_requests={triage})
