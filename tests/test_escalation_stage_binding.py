"""A matched specialty request cannot authorize another assessment stage."""

import json

import pytest

from test_token_usage_log import _record
from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.analyze import escalation_source, flagged_items
from vraptor.common.hashing import sha256_json
from vraptor.logging.operations import OperationLogger


@pytest.mark.parametrize("version,terminal", [(1, False), (2, False), (2, True)])
def test_mixed_stage_claims_on_one_physical_request_disable_escalation(tmp_path, version, terminal):
    directory = tmp_path / "flagged-items"
    ids = {
        ref: flagged_items.save_item(
            directory, ref=ref, kind="SUSPICIOUS", notes="Fixture", question="Review the service.",
            evidence={"ServiceName": ref}, scope={"scope_type": "hunt", "source_id": "S1", "source_row_number": n},
        )
        for n, ref in enumerate(("A", "B"), start=1)
    }
    spec = ResolvedAgentExecution(ResolvedAgentRoute(
        provider="openai", model="test-model", protocol="responses", region="fixture", execution_profile="fixture",
    ))
    with OperationLogger("hunt.analyze") as logger:
        logger.bind_path(tmp_path / "progress.log")
        _record(logger, 0, stage="stack-followup", route="reasoning")
        escalation_source.record_native_decisions(
            directory, ids, spec, "task-1", {"model": spec.model, "request_id": "request-0"},
            {"A": {"kind": "SUSPICIOUS", "disposition": "finding",
                   "findings": [{"priority": "high", "confidence": "low"}]}}, stage="stack-followup",
        )
        logger.finalize(status="complete", exit_code=0)
    operation = logger.operation_id
    baseline = escalation_source.discover(directory, operation_id=operation)
    assert not baseline["issues"] and baseline["source_tokens"] == 15
    assert [r["ref"] for r in baseline["items"] if r["status"] == "eligible"] == ["A"]

    signals = directory / "assessment-signals" / operation
    original, = signals.glob("*.json")
    claim = json.loads(original.read_text())
    claim.update(schema_version=version, item_id=ids["B"], ref="B")
    if version == 1:
        del claim["stage"]  # Original schema implicitly declares stage=assessment.
    else:
        claim["stage"] = "assessment"
    if terminal:
        claim.update(disposition="terminal_failure", failure="validation_exhausted", findings=[])
    path = signals / f"{ids['B']}.{sha256_json(claim)}.json"
    path.write_text(json.dumps(claim))
    path.chmod(0o600)

    report = escalation_source.discover(directory, operation_id=operation)
    assert report["source_tokens"] is None
    assert all(row["status"] != "eligible" for row in report["items"])
    assert "request" in report["issues"][0].lower()
