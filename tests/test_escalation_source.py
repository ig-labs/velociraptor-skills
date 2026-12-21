from types import SimpleNamespace
from unittest.mock import patch

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.analyze import escalation_source as source, flagged_items

OP = "op-v1-0123456789abcdef"
NEXT = "op-v1-1123456789abcdef"
TASK = "native-chunk-0-assessment-1"


@pytest.fixture
def setup_source(tmp_path):
    directory = tmp_path / "flagged-items"
    execution = ResolvedAgentExecution(ResolvedAgentRoute(
        provider="azure_openai", model="fixture-review", protocol="responses", region="fixture-region",
        execution_profile="source-profile",
    ))
    ledger = tmp_path / "token-usage.jsonl"
    session = SimpleNamespace(operation_id=OP, token_usage_path=ledger)
    ids = {}
    for i, kind in enumerate(("SUSPICIOUS", "SUSPICIOUS", "POTENTIAL_GOLDEN", "SUSPICIOUS"), start=1):
        ref = f"S0001-R{i}"
        ids[ref] = flagged_items.save_item(
            directory, ref=ref, kind=kind, notes="Fixture triage", evidence={"native": i}, question="Fixture question?",
            scope={"scope_type": "hunt", "source_id": "native-source", "source_row_number": i},
        )
    task = SimpleNamespace(task_id=TASK, metadata={"assessment_refs": {
        "S0001-R1": "SUSPICIOUS", "S0001-R2": "SUSPICIOUS", "S0001-R3": "POTENTIAL_GOLDEN",
    }, "accepted_response": {"model": "response-model", "request_id": "response-id"}})
    result = {"findings": [
        {"confidence": "low", "report_priority": "high", "rows": [{"ref": "S0001-R1"}]},
        {"confidence": "high", "report_priority": "critical", "rows": [{"ref": "S0001-R1"}]},
    ], "assessment_dismissals": [{"ref": "S0001-R2", "reason": "not persisted here"}],
        "uplift_candidates": [{"ref": "S0001-R3"}]}
    return directory, execution, session, ids, task, result


def record(setup):
    directory, execution, session, ids, task, result = setup
    with patch.object(source.operations, "current_session", return_value=session):
        source.record_assessment(directory, ids, execution, task, result)


def discover(setup, **kwargs):
    directory, execution, session, *_ = setup
    with patch("vraptor.analyze.escalation_usage.read_usage", return_value=(
        10000, {(TASK, execution.provider, execution.model, execution.protocol, "response-id")},
    )) as bound:
        report = source.discover(directory, **kwargs)
    if report["source_tokens"] is not None:
        assert bound.call_args.args == (session.token_usage_path, report["operation_id"])
        assert all(r[0] == "assessment" for r in bound.call_args.kwargs.get("source_requests", ()))
    return report


def test_validated_priority_and_confidence_stay_paired(setup_source):
    directory = setup_source[0]
    record(setup_source)
    record(setup_source)
    report = discover(setup_source)
    assert report["issues"] == []
    assert report["operation_id"] == OP
    assert report["source_tokens"] == 10000
    rows = {r["ref"]: r for r in report["items"]}
    assert rows["S0001-R1"]["priority"] == "high"
    assert rows["S0001-R1"]["confidence"] == "low"
    assert rows["S0001-R1"]["source_execution"]["region"] == "fixture-region"
    assert rows["S0001-R1"]["source_execution"]["observed_model"] == "response-model"
    assert rows["S0001-R1"]["source_request_id"] == "response-id"
    assert rows["S0001-R2"]["reason"] == "dismissed"
    assert rows["S0001-R3"]["reason"] == "golden"
    assert rows["S0001-R4"]["reason"] == "no_fresh_bound_assessment"
    signals = list((directory / "assessment-signals" / OP).glob("*.json"))
    assert len(signals) == 3
    for f in signals:
        assert "not persisted here" not in f.read_text()
        assert "Fixture question" not in f.read_text()
        assert "Fixture triage" not in f.read_text()
        assert f.stat().st_mode & 0o077 == 0


def test_unsupported_and_early_items_are_reported_without_model_use(setup_source):
    directory = setup_source[0]
    flagged_items.save_item(directory, scope={"workflow": "generic-stack"}, ref="G1",
                            kind="SUSPICIOUS", notes="flag", evidence={"group": {}}, question="question")
    report = discover(setup_source)
    assert report["source_tokens"] is None
    assert {r["status"] for r in report["items"]} == {"unsupported", "unbound"}


def test_multiple_operations_require_explicit_choice(setup_source):
    record(setup_source)
    setup_source[2].operation_id = NEXT
    record(setup_source)
    with pytest.raises(ValueError, match="Select one source operation"):
        discover(setup_source)
    assert discover(setup_source, operation_id=OP)["operation_id"] == OP
    assert discover(setup_source, operation_id="op-v1-2223456789abcdef")["source_tokens"] is None


def test_conflicting_decisions_never_overwrite_original(setup_source):
    record(setup_source)
    setup_source[-1]["findings"][0]["report_priority"] = "critical"
    record(setup_source)
    report = discover(setup_source)
    row = next(r for r in report["items"] if r["ref"] == "S0001-R1")
    assert row["status"] == "unbound"
    assert row["reason"] == "multiple_original_assessments"


@pytest.mark.parametrize("tamper", ["contents", "symlink", "foreign_store", "wrong_model"])
def test_unverifiable_source_disables_all_spending(setup_source, tmp_path, tamper):
    from shutil import copytree

    record(setup_source)
    directory = setup_source[0]
    signals = directory / "assessment-signals" / OP
    path = next(signals.glob("*.json"))
    if tamper == "contents":
        path.write_text(path.read_text().replace("fixture-review", "another-model"))
    elif tamper == "symlink":
        replace = tmp_path / "target.json"
        path.rename(replace)
        path.symlink_to(replace)
    elif tamper == "foreign_store":
        other = tmp_path / "copy"
        copytree(directory, other)
        directory = other
    with patch("vraptor.analyze.escalation_usage.read_usage", return_value=(10000, set())):
        report = source.discover(directory)
    assert report["issues"]
    assert report["source_tokens"] is None
    assert all(row["status"] != "eligible" for row in report["items"])


def test_no_persistent_operation_skips_signal(setup_source):
    directory, execution, _, ids, task, result = setup_source
    with patch.object(source.operations, "current_session", return_value=None):
        source.record_assessment(directory, ids, execution, task, result)
    assert not (directory / "assessment-signals").exists()


@pytest.mark.parametrize("field", ["model", "request_id"])
def test_missing_or_invalid_provider_identity_keeps_items_unbound(setup_source, field):
    setup_source[4].metadata["accepted_response"][field] = "invalid identity with spaces"
    record(setup_source)
    report = discover(setup_source)
    assert report["source_tokens"] == 10000
    assert {row["status"] for row in report["items"]} == {"unbound"}
    assert {row["reason"] for row in report["items"]} == {
        "missing_accepted_model_identity", "no_fresh_bound_assessment",
    }
