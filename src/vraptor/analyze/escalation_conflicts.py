"""Find opposed native T2 verdicts on the same source-bound evidence within an operation."""

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
import re

from vraptor.analyze import report_priority
from vraptor.common.hashing import sha256_json
from vraptor.logging.operations import SAFE_IDENTIFIER_RE

_DIGEST = re.compile(r"[0-9a-fA-F]{64}")


def _source_key(item: dict) -> str:
    # Keep every operator/source qualifier (including org, artifact component, query,
    # partition and snapshot) except the ordinal, which is checked against the evidence below.
    scope = dict(item["scope"])
    if scope.get("scope_type") in {"hunt", "collection"} and all(
        scope.get(key) for key in ("scope_id", "org_id", "source_id", "source", "artifact")
    ) and type(scope.get("source_row_number")) is int and scope["source_row_number"] > 0:
        del scope["source_row_number"]
    elif not (scope.get("scope_type") == "hunt" and scope.get("hunt_id") and scope.get("org_id")
              and scope.get("artifact") and scope.get("source") and (
                  (scope.get("review_family") == "autoruns-dedup" and scope.get("identity_id"))
                  or (scope.get("workflow") == "generic-stack" and scope.get("accounting_id")
                      and scope.get("stack_id") and scope.get("query_sha256")))):
        # The content-derived immutable ID still binds the entire saved item.
        return item["item_id"]
    return sha256_json([item["question"], item["kind"], scope])


def _evidence_key(item: dict) -> str:
    scope, evidence = item["scope"], item["evidence"]
    ordinal = scope.get("source_row_number")
    if scope.get("mode") == "exact_stack" and scope.get("partition_id") and all(
        evidence.get(key) for key in ("Detection", "PayloadField", "Payload")
    ):
        ordinal = None
    elif scope.get("client_id") and scope.get("flow_id"):
        # Different native ordinals can describe the same entity. For these typed
        # records require both its identifying field and the complete unchanged input.
        digest = evidence.get("SHA256")
        named_file = isinstance(digest, str) and bool(_DIGEST.fullmatch(digest)) and any(
            isinstance(evidence.get(k), str) and evidence[k].strip() for k in ("OSPath", "FullPath", "ImagePath", "Path")
        )
        service = scope["artifact"] == "Windows.System.Services" and any(
            isinstance(evidence.get(k), str) and evidence[k].strip() for k in ("Name", "ServiceName")
        )
        if named_file or service:
            ordinal = None
    return sha256_json([ordinal, evidence])


def _position(body: dict) -> str | None:
    disposition, decision = body["disposition"], body.get("decision_class")
    if disposition == "finding" and decision in (None, "suspicious", "reportable"):
        return "positive"
    if disposition == "dismissed" and decision in (None, "dismissed", "expected", "omit"):
        return "negative"
    return None


def _match(bodies: Sequence[dict]) -> dict | None:
    verdicts = [b for b in bodies if _position(b)]
    if {_position(b) for b in verdicts} != {"positive", "negative"}:
        return None
    # A separate advisory or failed item supplies no verdict. Overlapping
    # item or attempt identities would make choosing its original ambiguous.
    for field in ("item_id", "request_id", "task_id"):
        participating = {b.get(field) for b in verdicts}
        if any(b.get(field) in participating for b in bodies if not _position(b)):
            return None
    # Every member must be independently attributable in the same source operation.
    # Opposing verdicts within one physical or logical response are ambiguous.
    if len({(b["operation_id"], b["store"], b.get("stage", "assessment"), sha256_json(b["execution"]))
            for b in verdicts}) != 1:
        return None
    execution = verdicts[0]["execution"]
    model = execution.get("observed_model")
    if not isinstance(model, str) or not SAFE_IDENTIFIER_RE.fullmatch(model) or not execution.get("region"):
        return None
    requests = {}
    tasks = {}
    observations = {}
    for body in verdicts:
        task, request, disposition = body["task_id"], body.get("request_id"), body["disposition"]
        if not isinstance(request, str) or not SAFE_IDENTIFIER_RE.fullmatch(request) or not task:
            return None
        if requests.setdefault(request, (task, disposition)) != (task, disposition):
            return None
        if tasks.setdefault(task, request) != request:
            return None
        key = (request, body["item_id"])
        if observations.setdefault(key, body) != body:
            return None
    findings = [b for b in verdicts if b["disposition"] == "finding"]
    representative = min(findings, key=lambda b: (
        min(report_priority.PRIORITIES.index(f["priority"]) for f in b["findings"]),
        b["item_id"], b["task_id"], b["request_id"],
    ))
    return {
        "representative_item_id": representative["item_id"],
        "representative_signal_sha256": sha256_json(representative),
        "item_ids": sorted({b["item_id"] for b in verdicts}),
        "signal_sha256": sorted({sha256_json(b) for b in verdicts}),
    }


def conflicts_by_item(
    items: Mapping[str, dict], signals: Mapping[str, Sequence[dict]], *, load_item: Callable[[str], dict],
) -> dict[str, dict]:
    """Use validated source signals; return one deterministic review per conflicting entity."""
    by_source = defaultdict(list)
    for item_id in signals:
        if items[item_id]["kind"] == "SUSPICIOUS":
            by_source[_source_key(items[item_id])].append(item_id)

    conflicts = {}
    for ids in by_source.values():
        candidates = [body for i in ids for body in signals[i]]
        if not {"positive", "negative"}.issubset(_position(body) for body in candidates):
            continue
        by_evidence = defaultdict(list)
        if len(ids) == 1:
            by_evidence[ids[0]] = candidates
        else:
            for item_id in ids:
                # Discard each full verified row before opening the next. Only hash
                # groups that could actually contain an opposing assessment.
                by_evidence[_evidence_key(load_item(item_id))].extend(signals[item_id])
        for bodies in by_evidence.values():
            conflict = _match(bodies)
            if conflict:
                conflicts.update((item_id, conflict) for item_id in conflict["item_ids"])
    return conflicts
