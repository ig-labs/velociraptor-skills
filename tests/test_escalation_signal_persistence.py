"""Native hunt publication accepts only source-bound, compact T2 signals."""

import json
from types import SimpleNamespace

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.analyze import escalation_source, flagged_items
from vraptor.artifacts import persistence
from vraptor.common.hashing import sha256_json

SOURCE = "hunt:H.1234:Example.Rows"
OPERATION = "op-v1-0123456789abcdef"


@pytest.fixture
def signal(tmp_path, monkeypatch):
    directory = tmp_path / "flagged-items"
    ref = "1"
    item_id = flagged_items.save_item(
        directory, kind="SUSPICIOUS", ref=ref, notes="Review", question="Which group?",
        scope={"scope_type": "hunt", "hunt_id": "H.1234", "artifact": "Example.Rows"},
        evidence={"group": {"TotalRows": 2}},
    )
    session = SimpleNamespace(operation_id=OPERATION, token_usage_path=tmp_path / "usage.jsonl")
    execution = ResolvedAgentExecution(ResolvedAgentRoute(provider="azure_openai", model="fixture-review",
                                                          protocol="responses", region="fixture-region"))
    with monkeypatch.context() as patch:
        patch.setattr(escalation_source.operations, "current_session", lambda: session)
        escalation_source.record_native_decisions(
            directory, {ref: item_id}, execution, "stack-followup-1", {"request_id": "req-1", "model": "fixture-model"},
            {ref: {"kind": "SUSPICIOUS", "decision_class": "notable", "disposition": "finding",
                   "findings": [{"priority": "high", "confidence": None}]}}, stage="stack-followup",
        )
    path, = (directory / "assessment-signals" / OPERATION).glob("*.json")
    return path


def test_signal_is_compact_and_bound_to_its_hunt(tmp_path, signal):
    result = persistence.classify_analysis_file(signal, analysis_root=tmp_path, source_ids=[SOURCE])
    assert result["classification"] == "compact_state"
    assert result["content_profile"] == "flagged_item_assessment_signal"
    assert result["source_ids"] == [SOURCE]
    assert result["item_id"] == signal.name.split(".")[0]
    assert result["raw_rows"] is False
    with pytest.raises(persistence.PersistencePolicyError, match="audited source"):
        persistence.classify_analysis_file(signal, analysis_root=tmp_path, source_ids=["hunt:H.other"])


@pytest.mark.parametrize("change", ["top-level", "finding", "execution", "digest", "symlink", "wrong-operation"])
def test_invalid_signals_cannot_pass_publication(tmp_path, signal, change):
    body = json.loads(signal.read_text())
    if change == "symlink":
        target = tmp_path / "external"
        signal.parent.rename(target)
        signal.parent.symlink_to(target, target_is_directory=True)
    elif change == "wrong-operation":
        other = signal.parent.with_name("op-v1-fedcba9876543210")
        signal.parent.rename(other)
        signal = other / signal.name
    else:
        if change == "digest":
            body["task_id"] = "another-task"
        else:
            containers = {"top-level": body, "finding": body["findings"][0], "execution": body["execution"]}
            containers[change]["rows"] = [{"source": 1}]
            signal = signal.rename(signal.with_name(f"{body['item_id']}.{sha256_json(body)}.json"))
        signal.write_text(json.dumps(body))
    with pytest.raises(persistence.PersistencePolicyError):
        persistence.classify_analysis_file(signal, analysis_root=tmp_path, source_ids=[SOURCE])


@pytest.mark.parametrize("location", ["store", "operation", "dangling"])
def test_preflight_rejects_symlinks_even_when_tree_walk_skips_the_target(tmp_path, tmp_path_factory, signal, location):
    external = tmp_path_factory.mktemp("separate-store") / "target"
    if location == "dangling":
        (signal.parent / "another.json").symlink_to(external)
    else:
        directory = signal.parent if location == "operation" else tmp_path / "flagged-items"
        directory.rename(external)
        directory.symlink_to(external, target_is_directory=True)
    with pytest.raises(persistence.PersistencePolicyError, match="Unexpected symlink in saved flagged items"):
        persistence.preflight_analysis_tree(tmp_path, [SOURCE])
