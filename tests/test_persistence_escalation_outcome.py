"""The live audit classifies second opinions using only their saved native inputs."""

from copy import deepcopy
import json

import pytest

from test_escalation_cli import native_source
from test_escalation_model import fake_endpoint
from test_reassess_flagged_items import run
from vraptor.analyze import escalation_source, flagged_items
from vraptor.artifacts.persistence import PersistencePolicyError, classify_analysis_file
from vraptor.common.hashing import sha256_json


@pytest.fixture
def saved_review(native_source, monkeypatch, capsys):
    profile, directory, op = native_source
    monkeypatch.setenv("FIXTURE_REVIEW_KEY", "fixture")
    count, create = fake_endpoint(monkeypatch)
    assert run(directory, "--escalate", "--source-operation", op, "--review-max-calls", "1",
               "--review-output-tokens", "200", "--review-profile", "review", "--ai-config-file", str(profile)) == 0
    capsys.readouterr()
    count.assert_awaited_once()
    create.assert_awaited_once()
    path, = (directory / "assessments" / "escalations").glob("*.json")
    receipt = json.loads(path.read_bytes())
    item = flagged_items.load_item(directory, receipt["item_id"])
    scope = item["scope"]
    source = f"flow:{scope['client_id']}:{scope['flow_id']}:{scope['source'] or scope['artifact']}"

    def classify(file=path, source_id=source):
        return classify_analysis_file(file, analysis_root=directory.parent, source_ids=[source_id])

    def no_ledger(*args, **kwargs):
        pytest.fail("classifying a historical receipt must not open its external ledger")

    monkeypatch.setattr(escalation_source, "_operation_tokens", no_ledger)
    return path, receipt, classify


def test_published_paid_outcome_requires_bound_evidence_and_exact_review_fields(saved_review):
    path, receipt, classify = saved_review
    assert classify()["content_profile"] == "flagged_item_escalation"
    assert classify()["item_id"] == receipt["item_id"]
    with pytest.raises(PersistencePolicyError):
        classify(source_id="flow:C.other:F.other:Other")
    for fields, replacement in (
        (("execution", "rows"), [{"Secret": "unbounded"}]),
        (("assessment", "detail"), {"rows": [{"Secret": "unbounded"}]}),
        (("usage", "raw"), {"text": "unbounded"}),
        (("actual_tokens",), True),
        (("ref",), "unrelated row"),
        (("source_execution", "profile"), "someone-else"),
        (("source_task_id",), "other-task"), (("source_signal_sha256",), "f" * 64),
        (("source_operation_id",), "op-v1-0000000000000000"),
        (("execution", "region"), "other-region"), (("observed_model",), "gpt-6-luna"),
        (("triggers",), ["terminal_assessment_failure"]), (("failure",), "validation_exhausted"),
        (("source_verdict",), {"verdict": "known_bad"}),
    ):
        altered = deepcopy(receipt)
        target = altered
        for key in fields[:-1]:
            target = target[key]
        target[fields[-1]] = replacement
        path.write_text(json.dumps(altered))
        with pytest.raises(PersistencePolicyError):
            classify()
    path.write_text(json.dumps(receipt))
    moved = path.rename(path.with_name("f" * 64 + ".json"))
    with pytest.raises(PersistencePolicyError):
        classify(moved)
    path.symlink_to(moved)
    with pytest.raises(PersistencePolicyError):
        classify()


def test_compound_outcome_requires_each_local_source_and_its_verified_position(saved_review):
    path, receipt, classify = saved_review
    directory = path.parents[2]
    root = directory / "assessment-signals" / receipt["source_operation_id"]
    key, positive = receipt["item_id"], receipt["source_signal_sha256"]
    first = json.loads((root / f"{key}.{positive}.json").read_bytes())
    other = dict(first, task_id="other-task", request_id="other-request", disposition="dismissed", findings=[])
    negative = sha256_json(other)
    other_path = root / f"{key}.{negative}.json"
    other_path.write_text(json.dumps(other))
    hashes = sorted([positive, negative])
    receipt.update(conflict={"representative_item_id": key, "representative_signal_sha256": positive,
                             "item_ids": [key], "signal_sha256": hashes}, source_signal_sha256=sha256_json(hashes))
    receipt["triggers"].append("conflicting_assessments")
    path.write_text(json.dumps(receipt))
    assert classify()["item_id"] == key
    receipt["conflict"]["representative_signal_sha256"] = negative
    path.write_text(json.dumps(receipt))
    with pytest.raises(PersistencePolicyError):
        classify()
    receipt["conflict"]["representative_signal_sha256"] = positive
    path.write_text(json.dumps(receipt))
    other_path.unlink()
    with pytest.raises(PersistencePolicyError):
        classify()
