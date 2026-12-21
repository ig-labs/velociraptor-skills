"""Only opposing accepted assessments of the same source evidence can share a review."""
from copy import deepcopy

import pytest

from vraptor.analyze.escalation_conflicts import conflicts_by_item
from vraptor.common.hashing import sha256_json


def native(item_id="a", *, ordinal=1):
    return {
        "item_id": item_id, "kind": "SUSPICIOUS", "question": "Review this service",
        "notes": "Unusual entry", "ref": f"S0001-R{ordinal}",
        "scope": {"scope_type": "hunt", "scope_id": "H.test", "hunt_id": "H.test", "org_id": "root",
                  "source_id": "native-source", "source": "hunt_results", "client_id": "C.one", "flow_id": "F.one",
                  "artifact": "Windows.System.Services", "source_row_number": ordinal},
        "evidence": {"ServiceName": "Example", "ImagePath": "C:/Users/Public/run.exe"},
    }


def signal(item_id="a", verdict="finding", *, task="part-A", request="response-A"):
    return {
        "item_id": item_id, "task_id": task, "request_id": request, "operation_id": "operation-1",
        "store": "/store", "disposition": verdict,
        "findings": [{"priority": "high", "confidence": "high"}] if verdict == "finding" else [],
        "execution": {"provider": "azure_openai", "model": "fixture", "protocol": "responses",
                      "region": "fixture-region", "observed_model": "fixture", "execution_route_identity": "0" * 64},
    }


def run(rows, signals):
    items = {r["item_id"]: {k: v for k, v in r.items() if k != "evidence"} for r in rows}
    bodies = {item_id: [b for b in signals if b["item_id"] == item_id] for item_id in items}
    lookup = {r["item_id"]: r for r in rows}
    reads = []
    def load(item_id):
        reads.append(item_id)
        return lookup[item_id]
    return conflicts_by_item(items, bodies, load_item=load), reads


def test_repeated_immutable_item_replay_anchors_both_signals_and_works_without_native_coordinates():
    row = native()
    row["scope"] = {"source_id": "insufficient"}
    first = signal()
    second = signal(verdict="dismissed", task="part-B", request="response-B")
    expected = {"representative_item_id": "a", "representative_signal_sha256": sha256_json(first),
                "item_ids": ["a"], "signal_sha256": sorted([sha256_json(first), sha256_json(second)])}
    assert run([row], [second, first]) == ({"a": expected}, [])


def test_repeated_service_record_in_different_packets_is_reviewed_once():
    first, second = native("a"), native("b", ordinal=8)
    first["notes"] = "Triage 1"
    second["notes"] = "Triage 2"
    finding, dismissed = signal(), signal("b", "dismissed", task="B", request="R2")
    groups, reads = run([second, first], [dismissed, finding])
    assert sorted(reads) == ["a", "b"]
    assert groups["a"] == groups["b"]
    assert groups["b"]["representative_item_id"] == "a"
    assert groups["b"]["item_ids"] == ["a", "b"]
    assert run([first, second], [finding, dismissed])[0] == groups


@pytest.mark.parametrize(("key", "alternate"), [
    ("org_id", "other"), ("scope_id", "H.other"), ("source", "different_component"), ("client_id", "C.two"),
    ("flow_id", "F.two"), ("artifact", "Example.Other"), ("source_id", "source-from-another-run"),
    ("partition_id", "partition2"), ("server_identity", "another-server"),
])
def test_identical_ref_and_native_data_in_other_source_never_conflict(key, alternate):
    a, b = native("a"), native("b")
    b["scope"][key] = alternate
    assert run([a, b], [signal(), signal("b", "dismissed", task="B", request="R2")]) == ({}, [])


@pytest.mark.parametrize("mismatch", ["question", "evidence", "kind", "ambiguous_ordinal", "unbound_endpoint"])
def test_repeated_native_row_must_be_the_same_evidence_under_the_same_question(mismatch):
    a, b = native("a"), native("b")
    if mismatch == "question":
        b["question"] = "A different investigation?"
    if mismatch == "evidence":
        b["evidence"]["ObservedState"] = "different"
    if mismatch == "kind":
        b["kind"] = "POTENTIAL_GOLDEN"
    if mismatch == "ambiguous_ordinal":
        a["scope"]["artifact"] = b["scope"]["artifact"] = "Example.Events"
        a["evidence"] = b["evidence"] = {"Action": "Start"}
        b["scope"]["source_row_number"] += 1
    if mismatch == "unbound_endpoint":
        a["scope"]["client_id"] = b["scope"]["client_id"] = ""
        b["scope"]["source_row_number"] += 1
    assert not run([a, b], [signal(), signal("b", "dismissed", task="B", request="R2")])[0]


def test_identical_untyped_event_only_groups_on_same_source_row_number():
    a, b = native("a"), native("b")
    a["scope"]["artifact"] = b["scope"]["artifact"] = "Example.Events"
    a["evidence"] = b["evidence"] = {"Action": "Start"}
    assert set(run([a, b], [signal(), signal("b", "dismissed", task="B", request="R2")])[0]) == {"a", "b"}


@pytest.mark.parametrize("identity", ["file", "exact_stack"])
def test_fully_matching_native_file_or_exact_stack_can_group_across_packet_ordinals(identity):
    a, b = native("a"), native("b", ordinal=8)
    for row in (a, b):
        row["scope"]["artifact"] = "Example.Files"
        if identity == "file":
            row["evidence"] = {"Path": "/test/file", "SHA256": "a1" * 32}
        else:
            row["scope"].update(mode="exact_stack", partition_id="partition1", client_id="", flow_id="")
            row["evidence"] = {"Detection": "match", "PayloadField": "event", "Payload": {"event": "value"}}
    assert set(run([a, b], [signal(), signal("b", "dismissed", task="B", request="R2")])[0]) == {"a", "b"}


@pytest.mark.parametrize("mismatch", ["task", "request", "invalid_request", "region", "model", "attested", "profile", "op", "store"])
def test_independent_compatible_accepted_responses_required(mismatch):
    first = signal()
    other = signal(verdict="dismissed", task="part-B", request="response-B")
    if mismatch in {"task", "request"}:
        key = mismatch + "_id"
        other[key] = first[key]
    elif mismatch == "invalid_request":
        other["request_id"] = "unverified id"
    elif mismatch == "op":
        other["operation_id"] = "operation-2"
    elif mismatch == "store":
        other["store"] = "/other"
    else:
        attr = {"attested": "observed_model", "profile": "execution_route_identity"}.get(mismatch, mismatch)
        other["execution"][attr] = ""
    assert run([native()], [first, other]) == ({}, [])


def test_incompatible_versions_of_one_request_are_ambiguous_even_if_other_packet_opposes_it():
    first = signal()
    mutated = deepcopy(first)
    mutated["findings"][0]["priority"] = "low"
    other = signal(verdict="dismissed", task="part-B", request="response-B")
    assert run([native()], [first, mutated, other]) == ({}, [])


def test_different_priority_findings_do_not_establish_a_contradiction_or_read_full_evidence():
    a, b = native("a"), native("b", ordinal=2)
    first, other = signal(), signal("b", task="B", request="R2")
    other["findings"][0]["priority"] = "low"
    assert run([a, b], [first, other]) == ({}, [])


@pytest.mark.parametrize("outcome", ["context", "terminal_failure"])
def test_neutral_outcome_on_another_immutable_item_does_not_suppress_confirmed_conflict(outcome):
    rows = [native("a"), native("b", ordinal=3), native("c", ordinal=6)]
    finding = signal()
    dismissed = signal("b", "dismissed", task="B", request="R2")
    neutral = signal("c", outcome, task="C", request="R3")
    groups, _ = run(rows, [neutral, finding, dismissed])
    assert set(groups) == {"a", "b"}
    assert groups["a"]["signal_sha256"] == sorted([sha256_json(finding), sha256_json(dismissed)])
    assert groups["a"]["representative_item_id"] == "a"
    neutral["item_id"] = "a"
    assert not run(rows, [neutral, finding, dismissed])[0]


def test_notable_advisory_with_high_severity_is_not_a_suspicious_verdict():
    notable = signal()
    notable["decision_class"] = "notable"
    dismissed = signal("b", "dismissed", task="B", request="R2")
    dismissed["decision_class"] = "expected"
    assert run([native(), native("b")], [notable, dismissed]) == ({}, [])
