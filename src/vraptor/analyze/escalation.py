"""Budgeted second opinions for verified native P2 decisions and terminal failures."""

from __future__ import annotations

import fcntl
import json
import os
import re
from contextlib import contextmanager
from pathlib import Path

from vraptor.analyze import escalation_model, escalation_source, flagged_items
from vraptor.common import atomic_io
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_bytes, sha256_json
from vraptor.logging import operations

CONTRACT = "uncertain-assessment-escalation-v1"
DEFAULT_CALLS = 3
DEFAULT_OUTPUT_TOKENS = 512
_DIGEST = re.compile(r"[a-f0-9]{64}")
_PENDING = {"inspecting", "inspection_failed", "token_limit"}
_CHARGED = {"reserved", "failed", "complete", "usage_overrun"}


def _verify_charge(row):
    status, charged = row["state"], row.get("charged_tokens")
    if type(charged) is not int or charged < 0:
        raise ValueError("Invalid escalation charge.")
    if status in _PENDING:
        if charged != 0 or "reserved_tokens" in row:
            raise ValueError("Invalid inspection charge.")
        return
    reserved = row.get("reserved_tokens")
    if status not in _CHARGED or type(reserved) is not int or reserved < 1:
        raise ValueError("Missing escalation reservation.")
    actual = row.get("actual_tokens")
    if actual is not None and (type(actual) is not int or actual < 1):
        raise ValueError("Invalid measured escalation usage.")
    if status in {"reserved", "failed"}:
        valid = charged == reserved and actual is None
    elif status == "complete":
        valid = charged == (actual or reserved) and charged <= reserved
    else:
        valid = actual is not None and charged >= max(actual, reserved)
    if not valid:
        raise ValueError("The escalation charge disagrees with its reservation or measurement.")


def _verify_receipt(row, op_id):
    if row["state"] not in {"complete", "usage_overrun"}:
        return
    outcome = _outcome_path(Path(row["store"]), op_id, row["item_id"])
    if (str(outcome) != row.get("assessment_file") or outcome.is_symlink()
            or outcome.resolve() != outcome or not outcome.is_file()):
        raise ValueError("The completed escalation assessment file is missing or misplaced.")
    receipt = json.loads(outcome.read_text(encoding="utf-8"))
    if (sha256_json(receipt) != row.get("receipt_sha256")
            or receipt.get("contract") != CONTRACT or receipt.get("source_operation_id") != op_id
            or receipt.get("item_id") != row["item_id"] or receipt.get("source_signal_sha256") != row["source_signal_sha256"]
            or receipt.get("execution") != row["execution"] or receipt.get("actual_tokens") != row.get("actual_tokens")
            or receipt.get("prompt_sha256") != row["prompt_sha256"]
            or receipt.get("review_output_tokens") != row["review_output_tokens"]):
        raise ValueError("The saved escalation assessment differs from its budget receipt.")


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _private_directory(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        if path.is_symlink() or not path.is_dir():
            raise ValueError("Invalid escalation receipt directory.") from None
    else:
        _sync_directory(path.parent)


@contextmanager
def _operation_lock(path):
    _private_directory(path.parent)
    _private_directory(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another escalation holds this source operation's budget.") from exc
        yield descriptor
    finally:
        os.close(descriptor)


def _save(path, value, descriptor):
    atomic_io.write_json_atomic(path, value)
    os.fsync(descriptor)


def _previous(path, op_id, source_tokens):
    """An unreadable or inconsistent reservation blocks further dispatch."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Invalid escalation reservation file.")
    if not path.exists():
        return None
    state = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(state, dict) or state.get("contract") != CONTRACT
            or state.get("operation_id") != op_id or state.get("source_tokens") != source_tokens
            or type(state.get("token_cap")) is not int or not 0 < state["token_cap"] <= source_tokens // 5
            or type(state.get("max_calls")) is not int or state["max_calls"] < 1
            or not isinstance(state.get("admissions"), dict)):
        raise ValueError("Escalation budget does not match the completed source operation.")
    for key, row in state["admissions"].items():
        if (not _DIGEST.fullmatch(key) or not isinstance(row, dict) or row.get("item_id") != key
                or type(row.get("review_output_tokens")) is not int or row["review_output_tokens"] <= 0
                or not isinstance(row.get("prompt_sha256"), str) or not _DIGEST.fullmatch(row["prompt_sha256"])
                or not isinstance(row.get("state"), str) or row["state"] not in _PENDING | _CHARGED
                or not isinstance(row.get("execution"), dict)
                or not isinstance(row.get("store"), str) or not Path(row["store"]).is_absolute()
                or not isinstance(row.get("source_signal_sha256"), str) or not _DIGEST.fullmatch(row["source_signal_sha256"])):
            raise ValueError("Invalid escalation reservation. Review the source operation's budget file.")
        _verify_charge(row)
        _verify_receipt(row, op_id)
    return state


def _budget(state):
    admissions = state["admissions"].values()
    return {"source_tokens": state["source_tokens"], "token_cap": state["token_cap"],
            "charged_tokens": sum(entry["charged_tokens"] for entry in admissions),
            "max_calls": state["max_calls"], "admitted": len(admissions),
            "reserved_inferences": sum("reserved_tokens" in entry for entry in admissions)}


def _outcome_path(directory, operation_id, item_id):
    return directory / "assessments" / "escalations" / (sha256_json([operation_id, item_id]) + ".json")


def _new_outcome(directory, operation_id, item_id):
    path = _outcome_path(directory.resolve(), operation_id, item_id)
    _private_directory(path.parent.parent)
    _private_directory(path.parent)
    if path.exists() or path.is_symlink():
        raise ValueError("An assessment already exists without its escalation reservation.")
    return path


async def _infer(reviewer, plan, *, row, item, entry, outcome, operation_id):
    response = await reviewer.assess(plan)
    actual = response["actual_tokens"]
    if actual is not None and (type(actual) is not int or actual <= 0):
        raise ValueError("Invalid measured token usage.")
    receipt = {"contract": CONTRACT, "source_operation_id": operation_id,
               "source_task_id": row["source_task_id"], "source_signal_sha256": row["source_signal_sha256"],
               "item_id": item["item_id"], "ref": item["ref"], "source_execution": row["source_execution"],
               **{k: row[k] for k in ("triggers", "failure", "conflict", "source_verdict") if k in row},
               "execution": reviewer.identity, "prompt_sha256": entry["prompt_sha256"],
               "review_output_tokens": entry["review_output_tokens"], **response}
    atomic_io.write_json_atomic(outcome, receipt)
    _sync_directory(outcome.parent)
    reserved = entry["reserved_tokens"]
    # Quoted inputs and provider receipts must describe the same bounded call.
    # Retain the reservation if the provider reports a different tokenization.
    mismatch = actual is not None and (
        response["usage"]["input_tokens"] != reserved - plan.request.max_output_tokens
        or response["usage"]["output_tokens"] > plan.request.max_output_tokens)
    entry.update(state="usage_overrun" if mismatch else "complete",
                 charged_tokens=max(actual, reserved) if mismatch else actual or reserved,
                 actual_tokens=actual, assessment_file=str(outcome), receipt_sha256=sha256_json(receipt))


async def _review(directory, row, state, state_path, descriptor, args):
    item_id = row["item_id"]
    admissions = state["admissions"]
    previous = admissions.get(item_id)
    if previous is not None:
        if previous["source_signal_sha256"] != row["source_signal_sha256"]:
            raise ValueError("The source signal for a previously admitted item has changed.")
        reviewer = escalation_model.destination(args, profile=args.review_profile, original=row["source_execution"])
        if reviewer.identity != previous["execution"]:
            return {"state": "prior_reviewer_differs", "previous_review": previous}
        item = flagged_items.load_item(directory, item_id)
        current = reviewer.prepare(item, args.review_output_tokens)
        if (args.review_output_tokens != previous["review_output_tokens"]
                or sha256_bytes(current.request.prompt.encode()) != previous["prompt_sha256"]):
            return {"state": "prior_request_differs", "previous_review": previous}
        return previous
    used = _budget(state)
    if any(entry["state"] == "usage_overrun" for entry in admissions.values()):
        return {"state": "prior_usage_overrun"}
    if used["admitted"] >= state["max_calls"]:
        return {"state": "call_limit"}
    remaining = state["token_cap"] - used["charged_tokens"]
    if remaining <= args.review_output_tokens:
        return {"state": "token_limit"}
    item = flagged_items.load_item(directory, item_id)
    reviewer = escalation_model.destination(args, profile=args.review_profile, original=row["source_execution"])
    plan = reviewer.prepare(item, args.review_output_tokens)
    if remaining < plan.minimum_tokens:
        return {"state": "token_limit"}
    outcome = _new_outcome(directory, state["operation_id"], item_id)
    # Save admission before even the provider's token-count inspection. An
    # interrupted process must never repeat a request whose delivery is unknown.
    entry = {"item_id": item_id, "state": "inspecting", "charged_tokens": 0,
             "store": str(directory.resolve()), "source_signal_sha256": row["source_signal_sha256"], "execution": reviewer.identity,
             "prompt_sha256": sha256_bytes(plan.request.prompt.encode()), "review_output_tokens": args.review_output_tokens,
             "started_at": now_utc(), "escalation_operation_id": operations.current_operation_id()}
    admissions[item_id] = entry
    _save(state_path, state, descriptor)
    try:
        quoted = await reviewer.quote(plan)
        if type(quoted) is not int or quoted < plan.minimum_tokens:
            raise ValueError("Provider token count is unavailable.")
    except (OSError, RuntimeError, ValueError) as exc:
        entry.update(state="inspection_failed", error_class=type(exc).__name__)
    else:
        entry["quoted_tokens"] = quoted
        if quoted > remaining:
            entry.update(state="token_limit")
        else:
            entry.update(state="reserved", reserved_tokens=quoted, charged_tokens=quoted)
            _save(state_path, state, descriptor)
            try:
                await _infer(reviewer, plan, row=row, item=item, entry=entry, outcome=outcome,
                             operation_id=state["operation_id"])
            except (OSError, RuntimeError, ValueError) as exc:
                entry.update(state="failed", error_class=type(exc).__name__)
    entry["finished_at"] = now_utc()
    _save(state_path, state, descriptor)
    return entry


def _display(row):
    fields = ("item_id", "ref", "status", "reason", "confidence", "priority", "source_task_id",
              "triggers", "failure", "conflict", "source_verdict")
    return {key: row[key] for key in fields if key in row}


def _budget_path(source):
    ledger = Path(source["ledger_path"])
    return ledger.with_name(ledger.name + ".escalations") / sha256_json(source["operation_id"])


async def run(directory: Path, args) -> dict:
    source = escalation_source.discover(directory, operation_id=args.source_operation)
    rows = source["items"]
    source_tokens = source["source_tokens"]
    cap = source_tokens // 5 if type(source_tokens) is int and source_tokens > 0 else 0
    if args.review_token_cap is not None:
        cap = min(cap, args.review_token_cap)
    report = {"contract": CONTRACT, "operation_id": source["operation_id"], "issues": source["issues"],
              "budget": {"source_tokens": source_tokens, "token_cap": cap, "max_calls": args.review_max_calls},
              "results": [_display(row) for row in rows]}
    eligible = sorted((i for i, row in enumerate(rows) if row["status"] == "eligible"),
                      key=lambda i: (rows[i].get("priority") != "critical", rows[i]["item_id"]))
    if source["issues"] or not (source["operation_id"] and source["ledger_path"] and source_tokens):
        return dict(report, status="unavailable")
    root = _budget_path(source)
    state_path = root / "budget.json"
    if args.escalate_plan or not eligible or cap == 0:
        if root.is_symlink() or root.parent.is_symlink():
            raise ValueError("Invalid escalation budget path.")
        prior = _previous(state_path, source["operation_id"], source_tokens)
        if prior:
            report["budget"] = _budget(prior)
            report["budget"]["token_cap"] = min(cap, prior["token_cap"])
            report["budget"]["max_calls"] = min(args.review_max_calls, prior["max_calls"])
            for index in eligible:
                previous = prior["admissions"].get(rows[index]["item_id"])
                if previous:
                    if previous["source_signal_sha256"] != rows[index]["source_signal_sha256"]:
                        raise ValueError("The source signal for a previously admitted item has changed.")
                    report["results"][index]["review"] = previous
        return dict(report, status="planned" if args.escalate_plan else "partial" if eligible else "no_eligible_items")
    with _operation_lock(root) as descriptor:
        state = _previous(state_path, source["operation_id"], source_tokens) or {
            "contract": CONTRACT, "operation_id": source["operation_id"], "source_tokens": source_tokens,
            "token_cap": cap, "max_calls": args.review_max_calls, "admissions": {},
        }
        # A later invocation may tighten but cannot increase the original ceiling.
        state["token_cap"] = min(state["token_cap"], cap)
        state["max_calls"] = min(state["max_calls"], args.review_max_calls)
        _save(state_path, state, descriptor)
        for index in eligible:
            review = await _review(directory, rows[index], state, state_path, descriptor, args)
            report["results"][index]["review"] = review
        report["budget"] = _budget(state)
        report["budget_file"] = str(state_path)
    complete = all(report["results"][i]["review"]["state"] == "complete" for i in eligible)
    return dict(report, status="complete" if complete else "partial")


def print_text(report):
    print("Escalation", report["status"], report["operation_id"] or "unknown", sep="\t")
    for issue in report["issues"]:
        print("Limitation", issue, sep="\t")
    for row in report["results"]:
        review = row.get("review", {})
        reasons = ",".join(row.get("triggers") or [row.get("reason", "")])
        detail = row.get("failure") or (row.get("source_verdict") or {}).get("verdict") or ""
        print(row["item_id"], row["ref"], row["status"], reasons, detail,
              review.get("state", ""), review.get("assessment_file", ""), sep="\t")
    print("Budget", json.dumps(report["budget"], sort_keys=True), sep="\t")
