"""Escalation reservations survive interrupted invocations and concurrent operators."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from vraptor.analyze import escalation, flagged_items


@pytest.fixture
def example(tmp_path, monkeypatch):
    store = tmp_path / "flagged-items"
    rows = []
    for n in range(3):
        item_id = flagged_items.save_item(store, scope={"artifact": "Example", "source": n},
                                          ref=str(n), kind="SUSPICIOUS", notes="Review", question="Why?",
                                          evidence={"number": n})
        rows.append({"item_id": item_id, "ref": str(n), "status": "eligible", "reason": "high_priority_low_confidence",
                     "confidence": "low", "priority": "critical" if n == 0 else "high",
                     "source_execution": {"profile": "source"}, "source_signal_sha256": str(n) * 64,
                     "source_task_id": "source-0"})
    source = {"operation_id": "source-op", "source_tokens": 2000, "ledger_path": str(tmp_path / "token-usage.jsonl"),
              "issues": [], "items": rows}
    monkeypatch.setattr(escalation.escalation_source, "discover", lambda *a, **kw: source)
    args = SimpleNamespace(source_operation=None, review_token_cap=None, review_max_calls=3,
                           escalate_plan=False, review_profile="second", review_output_tokens=30)
    calls = []
    fake = SimpleNamespace(identity={"profile": "second"}, quote_tokens=200, usage=(170, 15), fail=None)
    fake.prepare = lambda item, output: SimpleNamespace(minimum_tokens=output + 1, item_id=item["item_id"],
                                                         request=SimpleNamespace(max_output_tokens=output, prompt=item["question"]))

    async def quote(plan):
        calls.append(("count", plan.item_id))
        if fake.fail == "inspection":
            raise RuntimeError("unavailable")
        return fake.quote_tokens

    async def assess(plan):
        calls.append(("assess", plan.item_id))
        if fake.fail == "interrupt":
            raise asyncio.CancelledError()
        if fake.fail == "infer":
            raise RuntimeError("fail")
        usage = None if fake.usage is None else dict(input_tokens=fake.usage[0], output_tokens=fake.usage[1],
                                                      total_tokens=sum(fake.usage))
        return {"assessment": {"disposition": "finding", "priority": "medium", "detail": "Measured", "rationale": "Evidence"},
                "request_id": "second", "usage": usage, "actual_tokens": usage["total_tokens"] if usage else None}

    fake.quote, fake.assess = quote, assess
    monkeypatch.setattr(escalation.escalation_model, "destination", lambda *a, **kw: fake)
    return SimpleNamespace(store=store, args=args, source=source, rows=rows, fake=fake, calls=calls,
                           run=lambda: asyncio.run(escalation.run(store, args)))


def test_budget_counts_measured_tokens_and_rejects_higher_caps_on_resume(example):
    e = example
    e.args.review_max_calls = 2
    result = e.run()
    assert result["budget"] == {"source_tokens": 2000, "token_cap": 400, "charged_tokens": 370,
                                "max_calls": 2, "admitted": 2, "reserved_inferences": 2}
    assert e.calls[:2] == [("count", e.rows[0]["item_id"]), ("assess", e.rows[0]["item_id"])]
    assert len(e.calls) == 4
    e.args.review_max_calls = 10
    e.args.review_token_cap = 1000
    updated = e.run()
    assert updated["status"] == "partial" and updated["budget"] == result["budget"]
    assert len(e.calls) == 4


@pytest.mark.parametrize(("mode", "expected", "charged", "counts"), [
    ("inspection", "inspection_failed", 0, 1), ("infer", "failed", 200, 2), ("unknown", "complete", 200, 2),
    ("too_large", "token_limit", 0, 1), ("no_room", "token_limit", 0, 0),
])
def test_failures_and_unknown_usage_keep_their_reservation(example, mode, expected, charged, counts):
    e = example
    del e.rows[1:]
    e.fake.fail = mode
    if mode == "unknown":
        e.fake.usage = None
    elif mode == "too_large":
        e.fake.quote_tokens = 902
    elif mode == "no_room":
        e.args.review_token_cap = 22
    for _ in range(2):
        result = e.run()
        assert result["results"][0]["review"]["state"] == expected
        assert result["budget"]["charged_tokens"] == charged
        assert len(e.calls) == counts


def test_interrupt_after_reserve_cannot_dispatch_again(example):
    e = example
    del e.rows[1:]
    e.fake.fail = "interrupt"
    with pytest.raises(asyncio.CancelledError):
        e.run()
    e.fake.fail = None
    result = e.run()
    assert result["budget"]["charged_tokens"] == 200
    assert result["results"][0]["review"]["state"] == "reserved"
    assert result["status"] == "partial"
    assert len(e.calls) == 2


def test_source_operation_lock_prevents_competing_calls(example):
    with escalation._operation_lock(escalation._budget_path(example.source)):
        with pytest.raises(RuntimeError, match="Another escalation"):
            example.run()
    assert not example.calls


def test_changed_reviewer_or_signal_never_reuses_a_different_result(example):
    e = example
    del e.rows[1:]
    assert e.run()["status"] == "complete"
    e.fake.identity = {"profile": "other", "model": "different"}
    result = e.run()
    assert result["results"][0]["review"]["state"] == "prior_reviewer_differs"
    assert result["status"] == "partial"
    e.fake.identity = {"profile": "second"}
    e.args.review_output_tokens = 20
    assert e.run()["results"][0]["review"]["state"] == "prior_request_differs"
    e.rows[0]["source_signal_sha256"] = "a" * 64
    with pytest.raises(ValueError, match="signal"):
        e.run()
    assert len(e.calls) == 2


def test_measurement_mismatch_consumes_reservation_and_prevents_other_reviews(example):
    e = example
    e.fake.usage = (171, 3)
    for _ in range(2):
        result = e.run()
        assert len(e.calls) == 2
        assert result["budget"]["charged_tokens"] == 200
        assert result["results"][0]["review"]["state"] == "usage_overrun"
        assert result["results"][1]["review"]["state"] == "prior_usage_overrun"


@pytest.mark.parametrize("tamper", ["delete", "alter", "charge", "signal"])
def test_tampered_or_missing_published_outcome_blocks_additional_spend(example, tamper):
    from pathlib import Path

    e = example
    e.args.review_max_calls = 1
    report = e.run()
    path = Path(report["budget_file"])
    state = json.loads(path.read_text())
    entry = state["admissions"][e.rows[0]["item_id"]]
    outcome = Path(entry["assessment_file"])
    if tamper == "delete":
        outcome.unlink()
    elif tamper == "alter":
        receipt = json.loads(outcome.read_text())
        receipt["assessment"]["priority"] = "critical"
        outcome.write_text(json.dumps(receipt))
    elif tamper == "charge":
        entry["charged_tokens"] = 1
        path.write_text(json.dumps(state))
    else:
        del entry["source_signal_sha256"]
        path.write_text(json.dumps(state))
    for plan in (True, False):
        e.args.escalate_plan = plan
        with pytest.raises(ValueError):
            e.run()
    assert len(e.calls) == 2


def test_no_candidate_or_no_completed_operation_has_no_model_or_budget_writes(example):
    e = example
    for row in e.rows:
        row.update(status="unsupported", reason="no_structured_signal")
    assert e.run()["status"] == "no_eligible_items"
    e.source.update(source_tokens=None, issues=["Missing original operation."])
    assert e.run()["status"] == "unavailable"
    assert not e.calls
    assert not escalation._budget_path(e.source).exists()
