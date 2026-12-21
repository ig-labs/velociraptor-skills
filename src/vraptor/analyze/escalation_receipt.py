"""Inspect a compact independent review against its saved, local source evidence."""

from __future__ import annotations

import json
import os
import re
import stat
from collections import defaultdict
from pathlib import Path

from vraptor.analyze import escalation, escalation_model, escalation_source, flagged_items, reassess
from vraptor.analyze.escalation_conflicts import conflicts_by_item
from vraptor.analyze.escalation_verdict import source_verdict
from vraptor.logging.operations import OPERATION_ID_RE, SAFE_IDENTIFIER_RE

_DIGEST = re.compile("[0-9a-f]{64}")
_REQUIRED = {
    "contract", "source_operation_id", "source_task_id", "source_signal_sha256", "item_id", "ref",
    "source_execution", "execution", "prompt_sha256", "review_output_tokens", "assessment",
    "request_id", "observed_model", "usage", "actual_tokens",
}
_TRIGGER_FIELDS = {"triggers", "failure", "source_verdict", "conflict"}


def _conflict_source(directory, operation, root, item_id, declared):
    if (not isinstance(declared, dict) or set(declared) != {
            "representative_item_id", "representative_signal_sha256", "item_ids", "signal_sha256"}
            or declared["representative_item_id"] != item_id):
        raise ValueError("Invalid escalation conflict representative")
    for field in ("item_ids", "signal_sha256"):
        values = declared[field]
        if (not isinstance(values, list) or not values or any(
                not isinstance(v, str) or not _DIGEST.fullmatch(v) for v in values)
                or sorted(set(values)) != values):
            raise ValueError("Invalid escalation conflict identifiers")
    item_ids = set(declared["item_ids"])
    wanted = set(declared["signal_sha256"])
    if item_id not in item_ids or declared["representative_signal_sha256"] not in wanted:
        raise ValueError("Missing escalation conflict representative")
    # Historical receipts bind the precise signals used at admission. Another
    # assessment appended later must not change the meaning of that receipt.
    items = {}
    signals = defaultdict(list)
    by_digest = {}
    for path in root.iterdir():
        parts = path.name.split(".")
        if len(parts) != 3 or parts[2] != "json" or parts[0] not in item_ids or parts[1] not in wanted:
            continue
        member, digest = parts[:2]
        if member not in items:
            native = flagged_items.load_item(directory, member)
            items[member] = {k: native[k] for k in ("item_id", "ref", "scope", "kind", "question")}
        body = escalation_source.validate_signal(path, directory, operation, items)
        signals[member].append(body)
        by_digest[digest] = body
    if set(items) != item_ids or set(by_digest) != wanted:
        raise ValueError("Missing escalation conflict sources")
    verified = conflicts_by_item(items, signals, load_item=lambda key: flagged_items.load_item(directory, key))
    if verified.get(item_id) != declared:
        raise ValueError("Saved assessment signals do not establish the claimed conflict")
    return by_digest[declared["representative_signal_sha256"]]


def _validate_review(receipt, item):
    execution = receipt["execution"]
    source = receipt["source_execution"]
    if (not isinstance(execution, dict) or set(execution) != {
            "profile", "provider", "protocol", "model", "region", "reasoning_effort", "execution_route_identity"}
            or any(not isinstance(v, str) or not v.isprintable() and v != "" for v in execution.values())
            or not _DIGEST.fullmatch(execution["execution_route_identity"])
            or not isinstance(receipt["request_id"], str)
            or receipt["request_id"] and not SAFE_IDENTIFIER_RE.fullmatch(receipt["request_id"])
            or execution["provider"] not in {"openai", "azure_openai"} or execution["protocol"] != "responses"
            or not execution["region"] or execution["region"] != source["region"]
            or not execution["profile"] or execution["profile"] == source["profile"]):
        raise ValueError("Invalid independent review execution identity")
    reviewer = escalation_model._canonical_model(execution["provider"], execution["model"])
    original = escalation_model._canonical_model(source["provider"], source["model"])
    if (reviewer != escalation_model._canonical_model(execution["provider"], receipt["observed_model"])
            or original != escalation_model._canonical_model(source["provider"], source["observed_model"])
            or reviewer == original):
        raise ValueError("Independent review model identity does not match the recorded executions")
    usage, actual = receipt["usage"], receipt["actual_tokens"]
    if not (usage is None and actual is None):
        if (not isinstance(usage, dict) or usage != escalation_model._provider_usage(usage)
                or type(actual) is not int or actual != usage["total_tokens"]):
            raise ValueError("Invalid independent review token usage")
    kind = "independent_autoruns_nomination" if item["kind"] == "POTENTIAL_GOLDEN" else item["kind"]
    reassess._validate(json.dumps(receipt["assessment"]), kind)


def validate_outcome(path: Path, directory: Path) -> dict:
    """Return the verified source item. Read only files under the native item store."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected a regular independent review receipt")
        receipt = json.load(stream, object_pairs_hook=reassess._unique_fields)
    if (not isinstance(receipt, dict) or not _REQUIRED <= receipt.keys()
            or receipt.keys() - (_REQUIRED | _TRIGGER_FIELDS) or receipt["contract"] != escalation.CONTRACT
            or not OPERATION_ID_RE.fullmatch(receipt["source_operation_id"])
            or any(not _DIGEST.fullmatch(receipt[k]) for k in ("item_id", "source_signal_sha256", "prompt_sha256"))
            or type(receipt["review_output_tokens"]) is not int or receipt["review_output_tokens"] < 1):
        raise ValueError("Invalid independent review receipt")
    operation, item_id = receipt["source_operation_id"], receipt["item_id"]
    if path != escalation._outcome_path(directory, operation, item_id):
        raise ValueError("Independent review does not match its filename")
    item = flagged_items.load_item(directory, item_id)
    if receipt["ref"] != item["ref"]:
        raise ValueError("Independent review source reference differs from the saved item")
    root = escalation_source._signal_directory(directory, operation, create=False)
    conflict = receipt.get("conflict")
    if "conflict" in receipt:
        body = _conflict_source(directory, operation, root, item_id, conflict)
    else:
        source_path = root / f"{item_id}.{receipt['source_signal_sha256']}.json"
        body = escalation_source.validate_signal(source_path, directory, operation, {item_id: item})
    expected = {"item_id": item_id}
    escalation_source._apply_triggers(expected, body, conflict=conflict, verdict=source_verdict(directory, item))
    if (expected["status"] != "eligible" or any(expected[k] != receipt[k] for k in (
            "source_task_id", "source_signal_sha256", "source_execution"))
            or any(receipt[k] != expected.get(k) or k not in expected for k in _TRIGGER_FIELDS & receipt.keys())
            or (_TRIGGER_FIELDS - {"triggers"}) & (expected.keys() - receipt.keys())):
        raise ValueError("Independent review source differs from its native assessment signals")
    _validate_review(receipt, item)
    return item
