"""Identify a terminal assessment outcome from its native provider attempt."""

from __future__ import annotations

from vraptor.agent.runtime import is_output_limit_failure

FAILURE_REASONS = frozenset({"validation_exhausted", "output_incomplete", "provider_failed", "provider_timeout"})
_EXCLUDED_STOPS = frozenset({"refusal", "model_refusal", "content_filter", "content_policy_violation",
                             "policy_violation", "safety", "blocked", "cancelled", "canceled"})


def failure_reason(status: str, error_classification: str, *, finish_reason: str = "",
                   provider_error_code: str = "") -> str | None:
    """Classify the last dispatched attempt after a native T2 workflow has ended."""
    if any(str(code or "").casefold() in _EXCLUDED_STOPS for code in
           (error_classification, finish_reason, provider_error_code)):
        return None
    if status == "succeeded":
        return "validation_exhausted"
    if status == "timeout":
        return "provider_timeout"
    if status == "failed":
        if is_output_limit_failure(error_classification) or error_classification in {
            "incomplete_response", "malformed_response",
        }:
            return "output_incomplete"
        return "provider_failed"
    return None


def terminal_response(record: dict) -> dict | None:
    """Reduce a failed, dispatched T2 packet to a typed reason and its last response identity."""
    if record.get("stage") != "assessment" or record.get("status") != "failed":
        return None
    history = record.get("attempt_history") or []
    if not history or history[-1].get("status") != "failed":
        return None
    run = history[-1]["run"]
    attempts = run.get("attempt_usage") or []
    if not attempts:
        return None  # No native provider attempt, e.g. local input planning or a waiver.
    attempt = attempts[-1]
    if attempt.get("status") != run.get("status"):
        return None
    reason = failure_reason(run["status"], run.get("error_classification") or "",
                            finish_reason=run.get("finish_reason", ""),
                            provider_error_code=run.get("provider_error_code", ""))
    # A correction prompt can fail locally before the configured attempts run.
    if reason == "validation_exhausted" and len(history) != record["correction_attempts"] + 1:
        return None
    if reason is None:
        return None  # Operator cancellation is not a request for a new review.
    request_id = run.get("request_id", "")
    if request_id != attempt.get("request_id"):
        request_id = ""
    return {"failure": reason, "request_id": request_id, "model": attempt.get("observed_model", "") if request_id else ""}
