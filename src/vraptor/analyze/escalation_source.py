"""Connect fresh, validated assessment decisions to their original items and operation."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections import defaultdict
from pathlib import Path

from vraptor.analyze import escalation_terminal, flagged_items, report_priority
from vraptor.common.hashing import canonical_json, sha256_json
from vraptor.logging import operations

_SIGNALS = "assessment-signals"
_HEX = re.compile(r"[0-9a-f]{64}")
_CONFIDENCE = {"low", "medium", "high"}
_SOURCE_STAGES = {"assessment", "autoruns-assessment", "autoruns-focused-review", "stack-followup"}


def _signal_directory(directory: Path, operation_id: str, *, create: bool) -> Path:
    if not operations.OPERATION_ID_RE.fullmatch(operation_id):
        raise ValueError("Invalid source operation ID")
    for path in (directory, directory / _SIGNALS, directory / _SIGNALS / operation_id):
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or not path.is_dir():
            raise ValueError("Invalid native assessment signal directory")
    return path


def _provider_id(value: object) -> str:
    return value if isinstance(value, str) and operations.SAFE_IDENTIFIER_RE.fullmatch(value) else ""


def record_assessment(directory: Path, item_ids: dict, spec, task, result: dict) -> None:
    """Called only on a fresh accepted packet, prior to any subsequent synthesis."""
    assigned = task.metadata["assessment_refs"]
    decisions = {ref: [] for ref in assigned}
    for finding in result["findings"]:
        for row in finding["rows"]:
            decision = {"priority": finding["report_priority"], "confidence": finding["confidence"]}
            if decision not in decisions[row["ref"]]:
                decisions[row["ref"]].append(decision)
    dispositions = {rec["ref"]: "dismissed" for rec in result.get("assessment_dismissals", ())}
    dispositions.update({rec["ref"]: "golden" for rec in result.get("uplift_candidates", ())})
    record_native_decisions(directory, item_ids, spec, task.task_id, task.metadata.get("accepted_response") or {}, {
        ref: {"kind": kind, "findings": decisions[ref],
              "disposition": "finding" if decisions[ref] else dispositions[ref]} for ref, kind in assigned.items()
    }, stage="assessment")


def record_terminal(directory: Path, item_ids: dict, spec, task, record: dict) -> None:
    response = escalation_terminal.terminal_response(record)
    if response is not None:
        record_native_decisions(directory, item_ids, spec, task.task_id, response, {
            ref: {"kind": kind, "disposition": "terminal_failure", "failure": response["failure"], "findings": []}
            for ref, kind in task.metadata["assessment_refs"].items()
        }, stage="assessment")


def record_native_decisions(directory: Path, item_ids: dict, spec, task_id: str, response: dict,
                            decisions: dict, *, stage: str) -> None:
    """Persist independently identifiable decisions from a native materialized assessment."""
    session = operations.current_session()
    if session is None or not session.token_usage_path or not decisions:
        return
    if stage not in _SOURCE_STAGES:
        raise ValueError("Expected an assessment stage")
    root = _signal_directory(directory, session.operation_id, create=True)
    execution = {
        "provider": spec.provider, "model": spec.model, "protocol": spec.protocol,
        "region": spec.route.region, "profile": spec.route.execution_profile,
        "execution_route_identity": spec.route.identity(), "observed_model": _provider_id(response.get("model")),
    }
    for ref, outcome in decisions.items():
        item_id = item_ids[ref]
        body = {
            "schema_version": 2, "operation_id": session.operation_id, "stage": stage,
            "ledger_path": str(session.token_usage_path), "store": str(directory.resolve()),
            "task_id": task_id, "request_id": _provider_id(response.get("request_id")),
            "item_id": item_id, "ref": ref, "kind": outcome["kind"], "execution": execution,
            "disposition": outcome["disposition"], "findings": outcome["findings"],
            **{key: outcome[key] for key in ("failure", "decision_class") if key in outcome},
        }
        if not _HEX.fullmatch(item_id):
            raise ValueError("Invalid saved assessment item ID")
        # A second assessment of the same item never overwrites its predecessor.
        path = root / f"{item_id}.{sha256_json(body)}.json"
        with tempfile.NamedTemporaryFile(dir=root, prefix=".signal-") as temporary:
            temporary.write(canonical_json(body).encode("utf-8"))
            temporary.flush()
            os.fsync(temporary.fileno())
            try:
                os.link(temporary.name, path)
            except FileExistsError:
                if _read_signal(path) != body:
                    raise ValueError("Existing assessment signal differs from the accepted packet")


def _read_signal(path: Path) -> dict:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "r", encoding="utf-8") as f:
        meta = os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 128 * 1024:
            raise ValueError("Invalid native signal file")
        body = json.load(f)
    if not isinstance(body, dict) or path.name != f"{body.get('item_id')}.{sha256_json(body)}.json":
        raise ValueError("Native assessment signal digest mismatch")
    return body


def validate_signal(path: Path, directory: Path, operation: str, items: dict) -> dict:
    body = _read_signal(path)
    item = items.get(body["item_id"])
    if (type(body["schema_version"]) is not int or body["schema_version"] not in (1, 2)
            or item is None or body["store"] != str(directory.resolve()) or body["operation_id"] != operation
            or item["kind"] != body["kind"] or item["ref"] != body["ref"]):
        raise ValueError("Native assessment signal belongs to different evidence")
    required = {"schema_version", "operation_id", "ledger_path", "store", "task_id", "request_id",
                "item_id", "ref", "kind", "execution", "findings", "disposition"}
    if body["schema_version"] == 2:
        required.add("stage")
    if set(body) - (required | {"decision_class", "failure"}) or not required <= body.keys():
        raise ValueError("Unexpected native assessment signal fields")
    execution = body["execution"]
    if (not isinstance(execution, dict) or set(execution) != {
            "profile", "region", "provider", "model", "protocol", "execution_route_identity", "observed_model"}
            or any(not isinstance(value, str) for value in execution.values())
            or type(body["request_id"]) is not str or body["request_id"] != _provider_id(body["request_id"])
            or execution["observed_model"] != _provider_id(execution["observed_model"])
            or not all(isinstance(execution.get(k), str) for k in ("region", "profile"))
            or not all(isinstance(execution.get(k), str) and execution[k] for k in ("provider", "model", "protocol"))
            or not _HEX.fullmatch(execution["execution_route_identity"])
            or not isinstance(body["task_id"], str) or not body["task_id"]):
        raise ValueError("Missing native assessment execution identity")
    stage = body.get("stage", "assessment")
    if stage not in _SOURCE_STAGES or (body["schema_version"] == 1 and stage != "assessment"):
        raise ValueError("Invalid native assessment stage")
    findings = body["findings"]
    if (not isinstance(findings, list) or any(
        not isinstance(f, dict) or set(f) != {"priority", "confidence"}
        or (f["confidence"] not in _CONFIDENCE and not (f["confidence"] is None and stage != "assessment"))
        or f.get("priority") not in report_priority.PRIORITIES for f in findings
    )):
        raise ValueError("Invalid original assessment priority or confidence")
    if (body["disposition"] not in {"finding", "dismissed", "golden", "terminal_failure", "context"}
            or bool(findings) != (body["disposition"] == "finding")
            or (findings and item["kind"] != "SUSPICIOUS")
            or (body["disposition"] == "golden" and item["kind"] != "POTENTIAL_GOLDEN")):
        raise ValueError("Conflicting original assessment disposition")
    if body["disposition"] == "terminal_failure":
        if body.get("failure") not in escalation_terminal.FAILURE_REASONS:
            raise ValueError("Unrecognized native terminal assessment outcome")
    elif "failure" in body:
        raise ValueError("Native assessment has both accepted and failed outcomes")
    if "decision_class" in body and body["decision_class"] not in {
        "suspicious", "expected", "notable", "dismissed", "reportable", "omit", "golden",
    }:
        raise ValueError("Unrecognized native assessment class")
    if not isinstance(body["ledger_path"], str) or not Path(body["ledger_path"]).is_absolute():
        raise ValueError("Missing original operation usage path")
    return body


def _unbound(item: dict) -> dict:
    scope = item["scope"]
    supported = bool(scope.get("source_id") and scope.get("source_row_number")
                     and scope.get("scope_type") in {"collection", "hunt"})
    return {
        "item_id": item["item_id"], "ref": item["ref"],
        "status": "unbound" if supported else "unsupported",
        "reason": ("no_fresh_bound_assessment" if supported else "workflow_lacks_structured_signal"),
    }


def _operation_tokens(ledger: Path, operation_id: str, signals: dict) -> int:
    from vraptor.analyze.escalation_usage import read_usage

    expected, terminal, staged = set(), set(), set()
    for group in signals.values():
        for body in group:
            if not _provider_id(body.get("request_id")):
                continue
            identity = (body["task_id"], *(body["execution"][k] for k in ("provider", "model", "protocol")),
                        body["request_id"])
            expected.add(identity)
            if body["disposition"] == "terminal_failure":
                terminal.add(identity)
            staged.add((body.get("stage", "assessment"), *identity))
    options = {}
    if terminal:
        options["terminal_requests"] = terminal
    if staged:
        options["source_requests"] = staged
    tokens, attempts = read_usage(ledger, operation_id, **options)
    if not expected <= attempts:
        raise ValueError("Missing matching assessment request in source operation ledger")
    return tokens


def _apply_triggers(row: dict, body: dict, *, conflict: dict | None, verdict: dict | None) -> None:
    row.update(source_execution=body["execution"], source_task_id=body["task_id"],
               source_request_id=body.get("request_id"), source_signal_sha256=sha256_json(body))
    if body["disposition"] == "terminal_failure":
        row["failure"] = body["failure"]
    if not _provider_id(body.get("request_id")) or not _provider_id(body["execution"].get("observed_model")):
        row.update(status="unbound", reason="missing_accepted_model_identity")
        return
    triggers = []
    high = [f for f in body["findings"] if f["priority"] in {"critical", "high"}]
    low_confidence = [f for f in high if f["confidence"] == "low"]
    if low_confidence:
        triggers.append("high_priority_low_confidence")
    if high:
        selected = min(low_confidence or high, key=lambda f: report_priority.PRIORITIES.index(f["priority"]))
        row.update(selected)
    if body["disposition"] == "terminal_failure":
        triggers.append("terminal_assessment_failure")
    if verdict and ((verdict["verdict"] == "known_good" and high)
                    or (verdict["verdict"] == "known_bad" and body["disposition"] in {"dismissed", "golden"})):
        triggers.append("source_verdict_conflict")
        row["source_verdict"] = verdict
    if conflict:
        triggers.append("conflicting_assessments")
        row["conflict"] = conflict
        row["source_signal_sha256"] = sha256_json(conflict["signal_sha256"])
        if row["item_id"] != conflict["representative_item_id"]:
            row.update(status="covered", reason="same_conflicting_evidence", triggers=triggers)
            return
    if triggers:
        row.update(status="eligible", reason=triggers[0], triggers=triggers)
    else:
        row.update(status="ineligible", reason=(body["disposition"] if not body["findings"] else
                                               "original_assessment_outside_trigger"))


def discover(directory: Path, *, operation_id: str | None = None) -> dict:
    """Return verified coverage and bounded-budget inputs. Never use T3 as a T2 decision."""
    from vraptor.analyze.escalation_conflicts import conflicts_by_item
    from vraptor.analyze.escalation_verdict import source_verdict

    directory = Path(directory)
    items = {item["item_id"]: item for item in flagged_items.list_items(directory)}
    rows = {key: _unbound(item) for key, item in items.items()}
    report = {"operation_id": operation_id, "source_tokens": None, "ledger_path": None,
              "issues": [], "items": list(rows.values())}
    if operation_id is not None and not operations.OPERATION_ID_RE.fullmatch(operation_id):
        raise ValueError("Invalid source operation ID")
    parent = directory / _SIGNALS
    if parent.is_symlink():
        raise ValueError("Invalid native assessment signal directory")
    if not parent.exists():
        report["issues"].append("No operation-bound native assessment signals are available.")
        return report
    available = sorted(p.name for p in parent.iterdir() if operations.OPERATION_ID_RE.fullmatch(p.name))
    if operation_id is None:
        if len(available) > 1:
            raise ValueError("Select one source operation: " + ", ".join(available))
        operation_id = available[0] if available else None
        report["operation_id"] = operation_id
    if operation_id not in available:
        report["issues"].append("The selected source operation has no bound assessment signals.")
        return report
    root = _signal_directory(directory, operation_id, create=False)
    signals = defaultdict(list)
    ledgers = set()
    try:
        for path in sorted(root.glob("*.json")):
            body = validate_signal(path, directory, operation_id, items)
            signals[body["item_id"]].append(body)
            ledgers.add(body["ledger_path"])
        if len(ledgers) != 1:
            raise ValueError("No unique native operation ledger")
        ledger = Path(ledgers.pop())
        tokens = _operation_tokens(ledger, operation_id, signals)
        conflicts = conflicts_by_item(items, signals, load_item=lambda key: flagged_items.load_item(directory, key))
        for item_id, group in signals.items():
            row = rows[item_id]
            conflict = conflicts.get(item_id)
            if len(group) == 1:
                body = group[0]
            elif conflict:
                # For a shared native item, use the physical positive decision selected
                # by the conflict resolver. All implicated signal digests stay bound.
                body = next((b for b in group if sha256_json(b) == conflict["representative_signal_sha256"]), group[0])
            else:
                row.update(status="unbound", reason="multiple_original_assessments")
                continue
            _apply_triggers(row, body, conflict=conflict, verdict=source_verdict(directory, items[item_id]))
    except (ValueError, KeyError, OSError, TypeError) as exc:
        report["items"] = [_unbound(item) for item in items.values()]
        report["issues"].append(f"Cannot verify original assessment and usage: {exc}")
        return report
    report.update(ledger_path=str(ledger), source_tokens=tokens)
    return report
