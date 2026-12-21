"""Terminal assessment signals are attached to the dispatched attempt that failed."""

import pytest

from vraptor.analyze.escalation_terminal import terminal_response


def terminal_record(status="succeeded", classification=""):
    attempt = {"status": status, "request_id": "resp-terminal", "observed_model": "wire-model"}
    run = {"status": status, "error_classification": classification, "request_id": "resp-terminal",
           "attempt_usage": (attempt,)}
    return {"stage": "assessment", "status": "failed", "correction_attempts": 0,
            "attempt_history": [{"status": "failed", "run": run}]}


@pytest.mark.parametrize("status,classification,reason", [
    ("succeeded", "", "validation_exhausted"),
    ("failed", "output_limit_reached", "output_incomplete"),
    ("failed", "incomplete_response", "output_incomplete"),
    ("failed", "malformed_response", "output_incomplete"),
    ("failed", "server_error", "provider_failed"),
    ("timeout", "timeout", "provider_timeout"),
])
def test_native_terminal_response_is_exact(status, classification, reason):
    assert terminal_response(terminal_record(status, classification)) == {
        "failure": reason, "request_id": "resp-terminal", "model": "wire-model",
    }


def test_undispatched_correction_and_cancellation_do_not_escalate():
    record = terminal_record()
    record["correction_attempts"] = 1
    assert terminal_response(record) is None
    assert terminal_response(terminal_record("cancelled", "cancelled")) is None
    assert terminal_response({**terminal_record(), "stage": "triage"}) is None
    no_attempt = terminal_record("failed", "input_limit")
    no_attempt["attempt_history"][0]["run"]["attempt_usage"] = ()
    assert terminal_response(no_attempt) is None


def test_timeout_does_not_borrow_previous_request_id_or_model():
    record = terminal_record("timeout", "timeout")
    record["attempt_history"][-1]["run"]["request_id"] = "earlier-response"
    assert terminal_response(record) == {"failure": "provider_timeout", "request_id": "", "model": ""}
    record["attempt_history"][-1]["run"]["attempt_usage"][-1]["status"] = "failed"
    assert terminal_response(record) is None


@pytest.mark.parametrize("field,value", [("finish_reason", "content_filter"), ("finish_reason", "cancelled"),
                                        ("error_classification", "refusal"),
                                        ("provider_error_code", "content_policy_violation")])
def test_provider_policy_stop_or_cancellation_is_not_a_terminal_escalation(field, value):
    record = terminal_record("failed", "incomplete_response")
    record["attempt_history"][0]["run"][field] = value
    assert terminal_response(record) is None
