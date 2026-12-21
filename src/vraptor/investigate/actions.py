"""Typed, idempotent and authority-checked investigation actions over the run store."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import secrets
from typing import Any, Callable, Iterator

import jsonschema

from vraptor.autoruns import SUPPORTED_AUTORUNS_ARTIFACTS
from vraptor.collect.catalog import COLLECTION_TYPE_CHOICES, IR_COLLECTION_BUNDLES, IR_COLLECTION_GROUPS, IR_TARGET_MODES
from vraptor.common.hashing import sha256_file
from vraptor.investigate import authority, host_action, token_budget
from vraptor.investigate.authority import Target
from vraptor.investigate.store import RunStore, check_key, now_utc
from vraptor.results import operation_policy


class ActionError(RuntimeError):
    """An action request is invalid for this run."""


class IdempotencyConflict(ActionError):
    """The idempotency key was already used with different inputs."""


class NotSubmitted(RuntimeError):
    """A remote handler failed before any remote change was submitted."""

    recovery: dict[str, Any] | None = None


@dataclass
class Context:
    """Driver-supplied execution context.

    ``api_factory`` returns a context manager yielding an API client. ``connection`` returns the
    validated ``api_client`` path and ``server_profile`` that wrapped operator commands must use; it
    raises ``NotSubmitted`` when the engagement no longer points at the run's server.
    """

    actor: str
    case_root: Path
    api_factory: Callable[[], Any] | None = None
    connection: Callable[..., dict[str, str]] | None = None
    host_selection: dict[str, Any] | None = None
    grant_id: str | None = None
    retry_flow_ids: tuple[str, ...] = ()
    retry_preview: host_action.RetryPreview | None = None


@dataclass(frozen=True)
class ActionSpec:
    """One catalogue action.

    ``validate`` checks inputs offline before authority, so an impossible request never asks for a
    grant. ``reconcile(ctx, store, inputs, intent=...)`` proves the outcome of an intent left without
    a receipt, or returns None. ``target_fields`` are the Target fields this action's targets can carry and
    ``named_fields`` those every target carries; a grant is checked against both. ``grant_check``
    returns an error for grant labels the action can never use. ``baseline(ctx, store, inputs)``
    records, in the ledger use, server-side traces that exist before the request is sent, so
    reconciliation can tell them from this key's submission. ``closes`` marks actions that wind a
    run down; ``max_actions`` never blocks them.
    """

    name: str
    tier: str
    schema: dict[str, Any]
    handler: Callable[[Context, RunStore, dict[str, Any]], dict[str, Any]]
    target: Callable[[RunStore, dict[str, Any]], Target] = field(default=lambda store, inputs: Target())
    reconcile: Callable[..., dict[str, Any] | None] | None = None
    description: str = ""
    validate: Callable[[dict[str, Any]], None] | None = None
    target_fields: frozenset[str] = frozenset()
    named_fields: frozenset[str] = frozenset()
    grant_check: Callable[[dict[str, list[str]]], str | None] | None = None
    baseline: Callable[..., dict[str, Any]] | None = None
    closes: bool | Callable[[dict[str, Any]], bool] = False

    @property
    def remote(self) -> bool:
        return self.tier in {"bounded_remote", "expanding", "destructive"}


CATALOGUE: dict[str, ActionSpec] = {}
host_plan = host_action.host_plan
standard_host_labels = host_action.standard_host_labels


def register(spec: ActionSpec) -> ActionSpec:
    jsonschema.Draft202012Validator.check_schema(spec.schema)
    CATALOGUE[spec.name] = spec
    return spec


def catalogue() -> list[dict[str, Any]]:
    return [{"name": spec.name, "tier": spec.tier, "description": spec.description, "input_schema": spec.schema}
            for spec in sorted(CATALOGUE.values(), key=lambda item: item.name)]


def input_digest(name: str, inputs: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps({"action": name, "inputs": inputs}, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _event_logged(store: RunStore, event_type: str, key: str) -> bool:
    return any(event["type"] == event_type and event["data"].get("key") == key for event in store.events())


def _deny(store: RunStore, ctx: Context, spec: ActionSpec, key: str, decision, lead_id: str | None) -> dict[str, Any]:
    """Record a denial, link or open its authorization question and park the lead."""
    question_id = None
    if decision.reason == "authorization_required":
        questions = store.questions()
        question_id = next(
            (qid for qid, question in questions.items()
             if question["kind"] == "authorization" and question["status"] == "open"
             and question.get("required_grant") == decision.required),
            None,
        )
        if question_id is None:
            question_id = authority.new_question_id()
            store.put_record("questions.json", question_id, {
                "question_id": question_id, "kind": "authorization", "status": "open",
                "text": f"Grant {decision.required['tier']} authority for {spec.name}",
                "required_grant": decision.required, "lead_ids": [], "answer": None,
                "opened_at": now_utc(), "resolved_at": None,
            })
            store.append_event("question_opened", "store", {
                "question_id": question_id, "kind": "authorization", "required_grant": decision.required})
        if lead_id:
            question = store.questions()[question_id]
            if lead_id not in question["lead_ids"]:
                question["lead_ids"].append(lead_id)
                store.put_record("questions.json", question_id, question)
            lead = store.leads().get(lead_id)
            if lead and lead["status"] == "open":
                lead.update(status="parked", parked_on=question_id, updated_at=now_utc())
                store.put_record("leads.json", lead_id, lead)
                store.append_event("lead_updated", "store", {"lead_id": lead_id, "status": "parked",
                                                             "parked_on": question_id})
    store.append_event("authorization_required", ctx.actor, {
        "key": key, "action": spec.name, "tier": spec.tier, "reason": decision.reason,
        "required_grant": decision.required, "question_id": question_id})
    return {"key": key, "action": spec.name, "status": decision.reason, "question_id": question_id,
            "required_grant": decision.required}


def _budget_denial(store: RunStore, spec: ActionSpec, key: str, inputs: dict[str, Any]) -> str | None:
    budgets = store.run().get("budgets") or {}
    closes = spec.closes(inputs) if callable(spec.closes) else spec.closes
    # Actions still running count: their receipts come later, outside the writer lock.
    if not closes and "max_actions" in budgets and len(store.action_keys() - {key}) >= budgets["max_actions"]:
        return "max_actions"
    if spec.remote and "max_remote_actions" in budgets and store.ledger.use_count() >= budgets["max_remote_actions"]:
        return "max_remote_actions"
    return None


def _complete(store, ctx, spec, key, digest, result, *, grant_id, started_at, reconciled=False):
    receipt = {
        "key": key, "action": spec.name, "input_sha256": digest, "status": "completed",
        "started_at": started_at, "completed_at": now_utc(), "result": result,
        "grant_id": grant_id, "reconciled": reconciled,
    }
    store.write_receipt(key, receipt)
    if spec.remote:
        intent = store.read_intent(key) or {}
        intent.update(key=key, action=spec.name, input_sha256=digest, grant_id=grant_id,
                      status="completed", completed_at=receipt["completed_at"])
        store.write_intent(key, intent)
        store.ledger.settle(key, "spent", artifact_flows=result.get("artifact_flows") if spec.name == "host_analysis" else None)
    store.append_event("action_completed", ctx.actor, {
        "key": key, "action": spec.name, "input_sha256": digest, "reconciled": reconciled})
    return receipt


def _validate_schema(spec: ActionSpec, inputs: dict[str, Any]) -> None:
    try:
        jsonschema.Draft202012Validator(spec.schema).validate(inputs)
    except jsonschema.ValidationError as exc:
        raise ActionError(f"Invalid input for {spec.name}: {exc.message}") from None


def execute(
    store: RunStore,
    name: str,
    inputs: dict[str, Any],
    *,
    key: str,
    ctx: Context,
    dry_run: bool = False,
    lead_id: str | None = None,
) -> dict[str, Any]:
    """Run one action exactly once per idempotency key; see the investigation run contract."""
    spec = CATALOGUE.get(name)
    if spec is None:
        raise ActionError(f"Unknown action {name!r}")
    _validate_schema(spec, inputs)
    check_key(key)
    digest = input_digest(name, inputs)
    with store.key_lock(key) as held:
        if not held:
            # Another call is executing this key. Its intent is live, so it is never reconciled here.
            return {"key": key, "action": name, "status": "in_progress", "input_sha256": digest}
        if name == "host_analysis":
            # Resolve server alternatives outside the writer lock. Replay and recovery
            # always use the original reservation, even after a catalogue change.
            use = store.ledger.use(key) or {}
            selection = None
            run = store.run()
            if (run["status"] == "open" and use.get("status") in (None, "released") and store.read_receipt(key) is None
                    and (store.read_intent(key) or {}).get("status") not in {"pending", "uncertain"}
                    and inputs["client_id"] in {c["client_id"] for c in run["scope"]["clients"]}):
                selection = host_plan(ctx, store, inputs)
            ctx = replace(ctx, host_selection=selection)
        return _execute(store, spec, inputs, key=key, digest=digest, ctx=ctx, dry_run=dry_run, lead_id=lead_id)


def _execute(store, spec, inputs, *, key, digest, ctx, dry_run=False, lead_id=None):
    """Execute under the key lock: replay, authority, intent, handler, receipt."""
    name = spec.name
    with store.writer():
        authority.sync_grant_events(store)
        existing = store.read_receipt(key)
        if existing is not None:
            if existing["input_sha256"] != digest:
                raise IdempotencyConflict(f"Key {key} was used for different inputs")
            _repair_completion(store, ctx, spec, key, digest, existing)
            store.append_event("action_replayed", ctx.actor, {"key": key, "action": name})
            return {**existing, "replayed": True}
        if lead_id is not None and lead_id not in store.leads():
            raise ActionError(f"Unknown lead {lead_id}")
        # Every action reads the key's intent, ledger use and start record: a key is bound to its inputs.
        intent, use = store.read_intent(key), store.ledger.use(key)
        started = store.ledger.started().get(key)
        for record in (intent, use, started):
            if record is not None and record.get("input_sha256") != digest:
                raise IdempotencyConflict(f"Key {key} was recorded for different inputs")
        if any(event["type"] == "action_started" and event["data"].get("key") == key
               and event["data"].get("input_sha256") != digest for event in store.events()):
            raise IdempotencyConflict(f"Key {key} was recorded for different inputs")
        if use is not None and use.get("status") != "released" and (
                intent is None or intent.get("status") not in {"pending", "uncertain"}):
            # The ledger, outside the run folder, outranks the intent: this use is not proven unsubmitted.
            intent = {**(intent or {}), "key": key, "action": name, "input_sha256": digest, "status": "uncertain",
                      "grant_id": use.get("grant_id"), "recorded_at": (intent or {}).get("recorded_at") or use.get("at")}
            store.write_intent(key, intent)
            store.append_event("intent_restored", ctx.actor, {"key": key, "action": name,
                                                              "ledger_status": use.get("status")})
        pending = intent is not None and intent.get("status") in {"pending", "uncertain"}
        if pending and name == "host_analysis":
            # A case-side intent cannot redirect recovery to another ledger
            # reservation, even if its embedded key or grant was edited.
            intent = {**intent, "key": key, "grant_id": (use or {}).get("grant_id")}
        if spec.validate and not pending:
            # Offline rules apply to new work only: a key whose outcome is open goes to reconciliation.
            spec.validate(inputs)
        target = spec.target(store, inputs)
        if name == "host_analysis" and ctx.host_selection:
            target = replace(target, artifacts=tuple(ctx.host_selection["grant_labels"]))
        preview = ctx.retry_preview
        retry_of = preview.retry_of if preview and preview.automatic else ""
        decision = authority.check(store, action=name, tier=spec.tier, target=target, replacement_for=retry_of)
        if preview:
            # A separate driver may have changed the attempt since the terminal prompt.
            origin = store.ledger.use(retry_of) if retry_of else use
            if (pending or not origin or origin["status"] != ("spent" if retry_of else "released")
                    or (retry_of and use) or origin["at"] != preview.attempt_at
                    or preview.run_id != store.root.name or preview.key != key or preview.input_sha256 != digest
                    or preview.grant_id != decision.grant_id or preview.flow_ids != ctx.retry_flow_ids):
                raise ActionError("The approved retry is stale. Review the baseline again.")
            if preview.automatic:
                from vraptor.investigate import baseline_retry
                baseline_retry.validate(store, ctx, preview, origin)
        if not decision.allowed and not pending:
            return _deny(store, ctx, spec, key, decision, lead_id)
        if name == "host_analysis" and not pending and not ctx.host_selection:
            raise ActionError("Missing resolved host selection")
        if name == "host_analysis":
            ctx = replace(ctx, grant_id=decision.grant_id)
        if dry_run:
            return {"key": key, "action": name, "status": "dry_run", "tier": spec.tier,
                    "authority": decision.reason, "grant_id": decision.grant_id,
                    "pending_intent": pending, "input_sha256": digest}
        if not pending:
            budget = _budget_denial(store, spec, key, inputs)
            if budget:
                store.append_event("budget_exhausted", ctx.actor, {"key": key, "action": name, "budget": budget})
                return {"key": key, "action": name, "status": "budget_exhausted", "budget": budget}
        started_at = now_utc()
        if not pending:
            store.ledger.start(key, action=name, input_sha256=digest)
        if spec.tier == "local":
            store.append_event("action_started", ctx.actor, {"key": key, "action": name, "input_sha256": digest})
            try:
                with operation_policy(existing_only=True):
                    result = spec.handler(ctx, store, inputs)
            except Exception as exc:
                store.append_event("action_failed", ctx.actor, {"key": key, "action": name,
                                                                "error_class": type(exc).__name__})
                raise
            return _complete(store, ctx, spec, key, digest, result, grant_id=None, started_at=started_at)
        if not pending and spec.remote:
            # The ledger use comes first: a crash before the intent leaves a reservation, never a free use.
            store.ledger.reserve(key, grant_id=str(decision.grant_id), action=name, input_sha256=digest, retry_of=retry_of,
                                 max_remote_actions=(store.run().get("budgets") or {}).get("max_remote_actions"),
                                 recovery_inputs=inputs if ctx.actor in {"deepagents", "native"} and "env" not in inputs else None,
                                 baseline=_baseline(ctx, store, spec, inputs))
            store.write_intent(key, {"key": key, "action": name, "input_sha256": digest, "status": "pending",
                                     "grant_id": decision.grant_id, "recorded_at": started_at})
            store.append_event("intent_recorded", ctx.actor, {"key": key, "action": name,
                                                              "grant_id": decision.grant_id})
        if not pending:
            store.append_event("action_started", ctx.actor, {"key": key, "action": name, "input_sha256": digest})

    if pending:
        return _reconcile(store, ctx, spec, key, digest, inputs, intent, lead_id)

    policy = nullcontext() if spec.remote else operation_policy(existing_only=True)
    try:
        with policy, token_budget.enforce(store):
            result = spec.handler(ctx, store, inputs)
    except Exception as exc:  # noqa: BLE001 - every failure is recorded before re-raising
        with store.writer():
            if spec.remote:
                intent = store.read_intent(key) or {}
                intent.update(status="not_submitted" if isinstance(exc, NotSubmitted) else "uncertain",
                              error_class=type(exc).__name__, failed_at=now_utc())
                store.write_intent(key, intent)
                if isinstance(exc, NotSubmitted):
                    store.ledger.settle(key, "released")
            store.append_event("action_failed", ctx.actor, {
                "key": key, "action": name, "error_class": type(exc).__name__,
                "intent_status": (store.read_intent(key) or {}).get("status") if spec.remote else None})
        raise
    with store.writer():
        return _complete(store, ctx, spec, key, digest, result, grant_id=decision.grant_id, started_at=started_at)


def _baseline(ctx, store, spec, inputs) -> dict[str, Any]:
    """Server-side traces before submission; an empty record when they cannot be read."""
    if spec.baseline is None:
        return {}
    try:
        with operation_policy(existing_only=True):
            return spec.baseline(ctx, store, inputs) or {}
    except Exception:  # noqa: BLE001 - no baseline means reconciliation counts every trace
        return {}


def _repair_completion(store, ctx, spec, key, digest, receipt):
    """A receipt is the proof of completion: close the event, intent and ledger use a crash left open."""
    if not _event_logged(store, "action_completed", key):
        store.append_event("action_completed", ctx.actor, {
            "key": key, "action": spec.name, "input_sha256": digest, "repaired": True})
    if not spec.remote:
        return
    intent = store.read_intent(key)
    if intent is not None and intent.get("status") != "completed":
        intent.update(status="completed", completed_at=receipt.get("completed_at"))
        store.write_intent(key, intent)
        store.append_event("intent_repaired", ctx.actor, {"key": key, "action": spec.name, "status": "completed"})
    store.ledger.settle(key, "spent")


def _reconcile(store, ctx, spec, key, digest, inputs, intent, lead_id):
    """An intent without a receipt: prove the outcome before anything is resubmitted."""
    outcome, failure = None, None
    if spec.reconcile:
        try:
            with operation_policy(existing_only=True):
                outcome = spec.reconcile(ctx, store, inputs, intent=intent)
        except Exception as exc:  # noqa: BLE001 - a check that cannot run proves nothing
            failure = type(exc).__name__
    status = (outcome or {}).get("outcome", "unknown")
    with store.writer():
        if status == "not_submitted" and (store.ledger.use(key) or {}).get("status") == "spent":
            # Only a completed action spends a use, and spent is final: server state that no longer
            # shows the result cannot make the key submittable again.
            status, outcome = "unknown", {"detail": "The grant ledger records this key as completed, but its "
                                                    "receipt is missing from the run folder"}
        store.append_event("intent_reconciled", ctx.actor, {
            "key": key, "action": spec.name, "outcome": status, **({"error_class": failure} if failure else {})})
        if status == "completed":
            return _complete(store, ctx, spec, key, digest, outcome.get("result") or {},
                             grant_id=intent.get("grant_id"), started_at=intent.get("recorded_at"),
                             reconciled=True)
        if status == "not_submitted":
            intent.update(status="not_submitted", reconciled_at=now_utc())
            store.write_intent(key, intent)
            store.ledger.settle(key, "released")
        else:
            questions = store.questions()
            question_id = next((qid for qid, question in questions.items()
                                if question["kind"] == "clarification" and question["status"] == "open"
                                and question.get("key") == key), None)
            if question_id is None:
                question_id = authority.new_question_id()
                store.put_record("questions.json", question_id, {
                    "question_id": question_id, "kind": "clarification", "status": "open", "key": key,
                    "text": (f"Outcome of {spec.name} ({key}) is unknown; inspect server state before any retry"
                             + (f". {outcome['detail']}" if (outcome or {}).get("detail") else "")),
                    "required_grant": None, "lead_ids": [lead_id] if lead_id else [], "answer": None,
                    "opened_at": now_utc(), "resolved_at": None,
                })
                store.append_event("question_opened", "store", {"question_id": question_id, "kind": "clarification",
                                                                "key": key})
            elif lead_id and lead_id not in questions[question_id]["lead_ids"]:
                questions[question_id]["lead_ids"].append(lead_id)
                store.put_record("questions.json", question_id, questions[question_id])
            return {"key": key, "action": spec.name, "status": "reconcile_required", "question_id": question_id}
    # Proven not submitted: execute once more under current authority, still holding the key.
    return _execute(store, spec, inputs, key=key, digest=digest, ctx=ctx, lead_id=lead_id)


# Local actions --------------------------------------------------------------------------

def _id(prefix: str) -> str:
    return f"{prefix}.{secrets.token_hex(6)}"


def _revise_goal(ctx, store, inputs):
    run = store.run()
    revision = {"revision": len(run["goal_revisions"]) + 1, "text": inputs["text"], "at": now_utc(),
                "actor": ctx.actor}
    store.update_run(goal_revisions=[*run["goal_revisions"], revision])
    store.append_event("goal_revised", ctx.actor, {"revision": revision["revision"]})
    return {"revision": revision["revision"]}


def _record_lead(ctx, store, inputs):
    lead_id = _id("L")
    lead = {"lead_id": lead_id, "title": inputs["title"], "question": inputs["question"], "status": "open",
            "scope": inputs.get("scope") or {}, "evidence_refs": inputs.get("evidence_refs") or [],
            "parked_on": None, "disposition": None, "created_at": now_utc(), "updated_at": now_utc()}
    store.put_record("leads.json", lead_id, lead)
    store.append_event("lead_recorded", ctx.actor, {"lead_id": lead_id})
    return {"lead_id": lead_id}


def _update_lead(ctx, store, inputs):
    lead = store.leads().get(inputs["lead_id"])
    if lead is None:
        raise ActionError(f"Unknown lead {inputs['lead_id']}")
    if inputs.get("status") == "closed" and not inputs.get("disposition"):
        raise ActionError("Closing a lead requires a disposition")
    for field_name in ("status", "disposition"):
        if field_name in inputs:
            lead[field_name] = inputs[field_name]
    lead["evidence_refs"] = sorted(set(lead["evidence_refs"]) | set(inputs.get("add_evidence_refs") or []))
    lead["updated_at"] = now_utc()
    store.put_record("leads.json", lead["lead_id"], lead)
    store.append_event("lead_updated", ctx.actor, {"lead_id": lead["lead_id"], "status": lead["status"]})
    return {"lead_id": lead["lead_id"], "status": lead["status"]}


def _open_question(ctx, store, inputs):
    question_id = authority.new_question_id()
    store.put_record("questions.json", question_id, {
        "question_id": question_id, "kind": "clarification", "status": "open", "text": inputs["text"],
        "required_grant": None, "lead_ids": inputs.get("lead_ids") or [], "answer": None,
        "opened_at": now_utc(), "resolved_at": None})
    store.append_event("question_opened", ctx.actor, {"question_id": question_id, "kind": "clarification"})
    return {"question_id": question_id}


def _answer_question(ctx, store, inputs):
    question = store.questions().get(inputs["question_id"])
    if question is None or question["status"] != "open":
        raise ActionError("Only an open question can be answered")
    # An answer is data. It never creates or widens a grant, even for an authorization question.
    question.update(answer={"text": inputs["answer"], "actor": ctx.actor, "at": now_utc()},
                    status="open" if question["kind"] == "authorization" else "answered",
                    resolved_at=None if question["kind"] == "authorization" else now_utc())
    store.put_record("questions.json", question["question_id"], question)
    store.append_event("question_answered", ctx.actor, {"question_id": question["question_id"],
                                                        "grants_created": 0})
    return {"question_id": question["question_id"], "status": question["status"]}


def _close_run(ctx, store, inputs):
    leads = store.leads().values()
    unfinished = sorted(lead["lead_id"] for lead in leads if lead["status"] == "open")
    if unfinished:
        raise ActionError(f"Open leads remain: {unfinished}")
    if inputs["criterion"] not in store.run()["closure"]["criteria"]:
        raise ActionError(f"Closure criterion {inputs['criterion']!r} is not declared for this run")
    closure = {**store.run()["closure"], "closed": {"at": now_utc(), "actor": ctx.actor,
                                                    "criterion": inputs["criterion"], "reason": inputs["reason"]}}
    store.update_run(status="closed", closure=closure)
    store.append_event("run_closed", ctx.actor, {"criterion": inputs["criterion"]})
    return {"status": "closed"}


def _object(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


TEXT = {"type": "string", "minLength": 1, "maxLength": 4000}
RECORD_ID = {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}

register(ActionSpec("revise_goal", "local", _object({"text": TEXT}, ["text"]), _revise_goal))
register(ActionSpec("record_lead", "local", _object({
    "title": TEXT, "question": TEXT, "scope": {"type": "object"},
    "evidence_refs": {"type": "array", "items": TEXT}}, ["title", "question"]), _record_lead))
register(ActionSpec("update_lead", "local", _object({
    "lead_id": RECORD_ID, "status": {"enum": ["open", "closed"]}, "disposition": TEXT,
    "add_evidence_refs": {"type": "array", "items": TEXT}}, ["lead_id"]), _update_lead,
    closes=lambda inputs: inputs.get("status") == "closed"))
register(ActionSpec("open_question", "local", _object({
    "text": TEXT, "lead_ids": {"type": "array", "items": RECORD_ID}}, ["text"]), _open_question))
register(ActionSpec("answer_question", "local", _object({
    "question_id": RECORD_ID, "answer": TEXT}, ["question_id", "answer"]), _answer_question))
register(ActionSpec("close_run", "local", _object({
    "criterion": TEXT, "reason": TEXT}, ["criterion", "reason"]), _close_run, closes=True))


# Collection and report actions ---------------------------------------------------------------

CLIENT_ID = {"type": "string", "pattern": r"^C\.[0-9A-Fa-f]+$"}
ARTIFACTS = {"type": "array", "items": {"type": "string", "pattern": r"^[A-Za-z0-9_.]+(/[A-Za-z0-9_. -]+)?$"},
             "uniqueItems": True}
# Timeline and exfiltration need date and scope options this action does not take.
COLLECTION_TYPES = sorted(set(COLLECTION_TYPE_CHOICES) - {"timeline", "exfiltration"})
COLLECTION_INPUT = {
    "client_id": CLIENT_ID, "artifacts": ARTIFACTS,
    "collection_type": {"enum": COLLECTION_TYPES},
    "env": {"type": "array", "items": {"type": "string", "pattern": r"^[^=\s]+=.*$"}, "uniqueItems": True},
}


@contextmanager
def _offline(what: str) -> Iterator[None]:
    """Local steps before the first remote request: any failure here submitted nothing."""
    try:
        yield
    except NotSubmitted:
        raise
    except Exception as exc:  # noqa: BLE001 - nothing has reached the server yet
        raise NotSubmitted(f"{what} failed before any server call: {type(exc).__name__}: {exc}") from None


def _scope_client(store: RunStore, client_id: str):
    from vraptor.collect import requests as collection

    client = next((item for item in store.run()["scope"]["clients"] if item["client_id"] == client_id), None)
    if client is None:
        raise ActionError(f"Client {client_id} is outside the run scope")
    return collection.ClientRecord(client["client_id"], client["hostname"], "")


def _collection_target(store, inputs) -> Target:
    """Grant labels: each artifact, ``collection:<type>`` and ``env:<NAME>=<value>`` per parameter.

    A grant that lists labels covers only requests whose every label it lists, parameters included.
    """
    artifacts = tuple(inputs.get("artifacts") or ())
    if inputs.get("collection_type"):
        artifacts += (f"collection:{inputs['collection_type']}",)
    artifacts += tuple(f"env:{assignment}" for assignment in inputs.get("env") or ())
    return Target(client_ids=(inputs["client_id"],), artifacts=artifacts)


def _collection_request(inputs):
    from vraptor.collect import requests as collection

    if not inputs.get("artifacts") and not inputs.get("collection_type"):
        raise ActionError("A collection needs artifacts or a collection type")
    try:
        return collection.build_request(inputs.get("collection_type"), list(inputs.get("artifacts") or []),
                                        list(inputs.get("env") or []))
    except (RuntimeError, ValueError) as exc:
        raise ActionError(f"Collection request rejected: {exc}") from None


def _validate_collection(inputs):
    _collection_request(inputs)


def _api(ctx: Context):
    if ctx.api_factory is None:
        raise NotSubmitted("No Velociraptor API is configured for this driver")
    return ctx.api_factory()


def _bind_case_root(ctx: Context) -> None:
    from vraptor.collect import requests as collection

    if Path(collection.CASE_ROOT).resolve() != Path(ctx.case_root).resolve():
        raise NotSubmitted("The collection case root differs from the run's case root")


def _collection_summary(payload: dict[str, Any]) -> dict[str, Any]:
    flows = payload.get("artifact_flows") or []
    return {
        "request_id": payload.get("request_id"),
        "client_id": payload.get("client_id"),
        "flow_ids": sorted({str(row.get("flow_id")) for row in flows if row.get("flow_id")}),
        "reuse_decisions": {str(row.get("artifact")): row.get("reuse_decision") for row in flows},
        "recovery_plan": payload.get("recovery_plan"),
        "all_complete": payload.get("all_artifacts_expected_complete"),
    }


def _check_collection(ctx, store, inputs):
    from vraptor.collect import requests as collection

    _bind_case_root(ctx)
    client = _scope_client(store, inputs["client_id"])
    request = _collection_request(inputs)
    with _api(ctx) as api:
        payload = collection.check_collection(api, store.run()["engagement_id"], client.hostname, request,
                                              client=client)
    return _collection_summary(payload)


def _ensure_collection(ctx, store, inputs):
    from vraptor.collect import requests as collection

    with _offline("Collection request"):
        _bind_case_root(ctx)
        client = _scope_client(store, inputs["client_id"])
        request = _collection_request(inputs)
    with _api(ctx) as api:
        payload = collection.ensure_collection(
            api, store.run()["engagement_id"], client.hostname, request, int(inputs.get("timeout_seconds", 60)),
            False, retry_failed_flows=bool(inputs.get("retry_failed_flows")), client=client,
        )
    return _collection_summary(payload)


# Server and workstation clocks can differ: a flow created this close to the intent may be its submission.
CLOCK_SKEW_SECONDS = 900


def _epoch(value: Any) -> float | None:
    """Seconds since the epoch from an ISO 8601 time or an epoch number in s, ms or us."""
    text = str(value or "").strip()
    try:
        number = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(number):
            return None
        while number > 1e11:
            number /= 1000
        return number
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    try:
        number = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _collection_since(store: RunStore, key: str, intent: dict[str, Any] | None) -> float | None:
    """When this key's submission could have started: the earlier of the ledger reservation and the intent.

    The ledger time cannot be moved by the run folder; an intent time can only widen the window.
    """
    times = [_epoch((store.ledger.use(key) or {}).get("at")), _epoch((intent or {}).get("recorded_at"))]
    times = [value for value in times if value is not None]
    return min(times) if times else None


def _collection_activity(store: RunStore, key: str, payload: dict[str, Any],
                         intent: dict[str, Any] | None) -> str | None:
    """Evidence that a collection may have been sent for this request, or None.

    The server lists a flow it recorded with other arguments as a near match, and the check then calls
    the artifact missing: a near match created since the reservation (allowing for clock skew; any near
    match when the time is unknown) may be this request's submission. The request state that
    ``ensure`` saves names every flow the server acknowledged, before it checks the flow's arguments.
    Both the state the reservation saw and the one the current policy selects are read; flows the
    reservation's baseline already named belong to earlier requests.
    """
    from vraptor.collect import requests as collection

    since = _collection_since(store, key, intent)
    for item in payload.get("artifact_flows") or []:
        for near in item.get("near_match_mismatches") or []:
            created = _epoch(near.get("created"))
            if since is None or created is None or created >= since - CLOCK_SKEW_SECONDS:
                return f"flow {near.get('flow_id')} of {item.get('artifact')} was recorded with other arguments"
    baseline = (store.ledger.use(key) or {}).get("baseline") or {}
    known = baseline.get("state_flows")
    known = set(map(str, known)) if isinstance(known, list) else set()
    paths = {str(value) for value in (payload.get("state_file"), baseline.get("state_file")) if value}
    for path in sorted(paths):
        try:
            state = collection.read_state(Path(path))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RuntimeError):
            return "the saved request state cannot be read"
        flows = state.get("artifact_flows") if isinstance(state, dict) else None
        if not isinstance(flows, dict):
            return "the saved request state cannot be read"
        named = sorted({str(entry["flow_id"]) for entry in flows.values()
                        if isinstance(entry, dict) and entry.get("flow_id")} - known)
        if named:
            return f"the saved request state names flow {named[0]}"
    return None


def _collection_baseline(ctx, store, inputs):
    """The request state path and the flows it already names, before this key submits anything."""
    from vraptor.collect import requests as collection

    client = _scope_client(store, inputs["client_id"])
    request = _collection_request(inputs)
    path = collection.get_request_state_path(store.run()["engagement_id"], client.hostname,
                                             collection.request_id_for_request(request))
    try:
        state = collection.read_state(path)
    except FileNotFoundError:
        return {"state_file": str(path), "state_flows": []}
    flows = state.get("artifact_flows") if isinstance(state, dict) else None
    if not isinstance(flows, dict):
        return {"state_file": str(path)}  # unreadable: every flow it names counts later
    return {"state_file": str(path), "state_flows": sorted(
        {str(entry["flow_id"]) for entry in flows.values() if isinstance(entry, dict) and entry.get("flow_id")})}


def _reconcile_collection(ctx, store, inputs, intent=None):
    """Use exact server state: all present is completed. None present, none pending and no trace of a
    submission since the intent is not submitted."""
    from vraptor.collect import requests as collection

    _bind_case_root(ctx)
    client = _scope_client(store, inputs["client_id"])
    try:
        request = _collection_request(inputs)
    except ActionError:
        # The rules that build a request can change after a submission: nothing here proves the outcome.
        return None
    with _api(ctx) as api, operation_policy(existing_only=True):
        payload = collection.check_collection(api, store.run()["engagement_id"], client.hostname, request,
                                              client=client)
    plan = payload.get("recovery_plan") or {}
    expected = len(request.expected_specs)
    candidates = collection.pending_submission_paths(store.run()["engagement_id"], client.hostname, client, request)
    pending = [path for path in candidates.values() if path.exists()]
    if plan.get("unresolved") or pending:
        return None
    if not plan.get("missing") and not plan.get("failed"):
        return {"outcome": "completed", "result": _collection_summary(payload)}
    if len(plan.get("missing") or []) == expected:
        activity = _collection_activity(store, intent.get("key") if intent else "", payload, intent)
        if activity is None:
            return {"outcome": "not_submitted"}
        return {"outcome": "unknown", "detail": f"Nothing proves the collection was not sent: {activity}"}
    return None


def _collection_status(ctx, store, inputs):
    from vraptor.collect import requests as collection

    _bind_case_root(ctx)
    client = _scope_client(store, inputs["client_id"])
    with _api(ctx) as api:
        payload = collection.status_payload(api, store.run()["engagement_id"], client.hostname,
                                            request_id=inputs["request_id"], client=client)
    return _collection_summary(payload)


def _render_report(ctx, store, inputs):
    from vraptor.analyze import report_command

    client = _scope_client(store, inputs["client_id"])
    args = argparse.Namespace(
        case_root=str(ctx.case_root), investigation_id=store.run()["engagement_id"], host=client.hostname,
        request_id=inputs["request_id"], client_id=client.client_id,
        output_dir=Path(inputs["output_dir"]) if inputs.get("output_dir") else None,
    )
    payload = report_command.render_request(args)
    result = {key: payload.get(key) for key in ("report", "manifest", "source_status")}
    for key in ("report", "manifest"):
        if result.get(key):
            result[f"{key}_sha256"] = hashlib.sha256(Path(result[key]).read_bytes()).hexdigest()
    return result


REQUEST_ID = {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}
register(ActionSpec("check_collection", "read_only", _object(COLLECTION_INPUT, ["client_id"]), _check_collection,
                    target=_collection_target, validate=_validate_collection))
register(ActionSpec("ensure_collection", "bounded_remote", _object({
    **COLLECTION_INPUT, "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400},
    "retry_failed_flows": {"type": "boolean"}}, ["client_id"]), _ensure_collection,
    target=_collection_target, reconcile=_reconcile_collection, validate=_validate_collection,
    baseline=_collection_baseline,
    target_fields=frozenset({"client_ids", "artifacts"}), named_fields=frozenset({"client_ids"})))
register(ActionSpec("collection_status", "read_only", _object({"client_id": CLIENT_ID, "request_id": REQUEST_ID},
                                                               ["client_id", "request_id"]), _collection_status,
                    target=lambda store, inputs: Target(client_ids=(inputs["client_id"],))))
register(ActionSpec("render_report", "read_only", _object({
    "client_id": CLIENT_ID, "request_id": REQUEST_ID, "output_dir": {"type": "string", "minLength": 1}},
    ["client_id", "request_id"]), _render_report,
    target=lambda store, inputs: Target(client_ids=(inputs["client_id"],))))



# Hunt and analysis actions ------------------------------------------------------------------
#
# Operator commands run in process with an explicit argv: the same parser, readiness
# validation, reuse rules and saved state as the CLI. Their one JSON document on stdout is
# captured, so a caller's own stdout (a JSON stream) is never written. Operator-only switches
# (--force-run, --authorize-template-create, --activate-paused) are never passed.

HUNT_ID = {"type": "string", "pattern": r"^H\.[A-Za-z0-9]+$"}
FLOW_ID = {"type": "string", "pattern": r"^F\.[A-Za-z0-9]+(?:\.H)?$"}
TARGET_OS = {"enum": ["windows", "linux", "macos"]}
# Velociraptor's hunt() OS condition takes darwin, not macos: a macOS hunt must be label-scoped.
CREATE_TARGET_OS = TARGET_OS
HUNT_PROFILE = {"enum": ["autoruns", "detectraptor", "lateral-movement"]}
ARTIFACT = {"type": "string", "pattern": r"^[A-Za-z0-9_.]+(/[A-Za-z0-9_. -]+)?$"}
LABELS = {"type": "array", "items": {"type": "string", "pattern": r"^[A-Za-z0-9_.:-]+$"}, "uniqueItems": True}
QUESTION = {"type": "string", "minLength": 1, "maxLength": 2000}
TASK_MODE = {"enum": ["incident-response", "targeted-hunt", "host-forensics", "compromise-assessment"]}
RESPONSE_DEPTH = {"enum": ["rapid", "standard", "deep"]}
CREATED_OR_REUSED = {"created_new_hunt", "forced_new_hunt", "reused_existing_hunt", "activated_paused_hunt"}


class CommandFailed(RuntimeError):
    """A wrapped operator command exited with an error after it may have done I/O."""


def _last_line(text: str) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return lines[-1][:300] if lines else "no error text"


def _run_command(main: Callable[..., Any], argv: list[str], **kwargs: Any) -> dict[str, Any]:
    """Run one operator entry point; return its exit code and its single JSON document."""
    import asyncio
    from contextlib import redirect_stderr, redirect_stdout
    import inspect
    import io

    out, err = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv), **kwargs)
            if inspect.isawaitable(code):
                code = asyncio.run(code)
    except SystemExit as exc:
        # argparse rejects arguments before any I/O.
        raise NotSubmitted(f"Command arguments rejected ({exc.code}): {_last_line(err.getvalue())}") from None
    if code not in (0, 2):
        raise CommandFailed(f"Command exited {code}: {_last_line(err.getvalue())}")
    text = out.getvalue().strip()
    try:
        payload = json.loads(text) if text else {}
    except ValueError as exc:
        raise CommandFailed("Command output was not one JSON document") from exc
    if not isinstance(payload, dict):
        raise CommandFailed("Command output was not a JSON object")
    return {"exit_code": code, "payload": payload}


def _connection(ctx: Context, store: RunStore) -> list[str]:
    """Connection flags; the driver resolves and verifies them before any command runs."""
    argv = ["--org-id", store.run()["scope"]["org_id"]]
    resolved = ctx.connection(store) if ctx.connection else {}
    if resolved.get("api_client"):
        argv += ["--api-client", resolved["api_client"]]
    if resolved.get("server_profile"):
        argv += ["--server-profile", resolved["server_profile"]]
    return argv


def _case(ctx: Context, store: RunStore) -> list[str]:
    return ["--id", store.run()["engagement_id"], "--case-root", str(ctx.case_root)]


def _pick(payload: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {key: payload[key] for key in keys if key in payload}


def _sha256(path: Any) -> str | None:
    candidate = Path(str(path)) if path else None
    return sha256_file(candidate) if candidate and candidate.is_file() else None


def _digests(source: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    """Path references with their SHA-256, so a receipt pins the file version it refers to."""
    refs: dict[str, Any] = {}
    for key in keys:
        if source.get(key):
            refs[key] = str(source[key])
            refs[f"{key.removesuffix('_file')}_sha256"] = _sha256(source[key])
    return refs


def _hunt_operations():
    from vraptor.hunt import operations

    return operations


def _hunt_workflow():
    from vraptor.hunt import command

    return command


HUNT_SUMMARY = (
    "hunt_id", "hunt_description", "state", "is_open", "is_paused", "responded_client_count",
    "completed_client_count", "failed_client_count", "terminal_client_count", "open_client_count",
    "baseline_completed_client_count", "baseline_failed_client_count", "baseline_terminal_client_count",
    "baseline_pending_client_count", "baseline_target_count", "baseline_scope_available", "baseline_scope_reason",
    "baseline_scope_captured_at", "review_readiness", "strict_complete", "completion_ratio", "server_hunt_stats",
    "target_os", "server_target_os", "target_scope_mode", "host_include_labels", "host_exclude_labels",
    "saved_state_updated",
)
HOST_EXECUTION = (
    "denominator_basis", "target_count", "pending_count", "responded_count", "completed_count", "failed_count",
    "terminal_count", "open_count", "completion_scope_verified", "baseline_captured_at", "observed_at",
)


def _hunt_summary(payload: dict[str, Any]) -> dict[str, Any]:
    summary = {**_pick(payload, HUNT_SUMMARY), **_digests(payload, ("state_file",))}
    if isinstance(payload.get("host_execution"), dict):
        summary["host_execution"] = _pick(payload["host_execution"], HOST_EXECUTION)
    return summary


def hunt_lookup_argv(ctx, store, inputs):
    argv = [*_connection(ctx, store), "lookup", *_case(ctx, store)]
    for artifact in inputs.get("artifacts") or []:
        argv += ["--artifact", artifact]
    if inputs.get("artifact_regex"):
        argv += ["--artifact-regex", inputs["artifact_regex"]]
    if inputs.get("target_os"):
        argv += ["--target", inputs["target_os"]]
    return argv + ["--limit", str(inputs.get("limit", 50))]


def _validate_hunt_lookup(inputs):
    if not inputs.get("artifacts") and not inputs.get("artifact_regex"):
        raise ActionError("hunt_lookup needs artifacts or artifact_regex")
    if inputs.get("artifact_regex"):
        try:
            re.compile(inputs["artifact_regex"])
        except re.error as exc:
            raise ActionError(f"Invalid artifact_regex: {exc}") from None


def _hunt_lookup(ctx, store, inputs):
    payload = _run_command(_hunt_operations().main, hunt_lookup_argv(ctx, store, inputs))["payload"]
    keys = ("hunt_id", "hunt_description", "state", "is_open", "is_paused", "created_raw", "matched_artifacts",
            "target_os", "server_target_os", "target_scope_mode", "host_include_labels", "server_hunt_stats")
    return {"match_count": payload.get("match_count"),
            "hunts": [_pick(hunt, keys) for hunt in payload.get("hunts") or []]}


def hunt_status_argv(ctx, store, inputs):
    return [*_connection(ctx, store), "status", *_case(ctx, store), "--hunt-id", inputs["hunt_id"]]


def _hunt_status(ctx, store, inputs):
    payload = _run_command(_hunt_operations().main, hunt_status_argv(ctx, store, inputs))["payload"]
    return {"action": payload.get("action"), **_hunt_summary(payload)}


def _hunt_request_argv(inputs) -> list[str]:
    argv = []
    if inputs.get("profile"):
        argv += ["--profile", inputs["profile"]]
    if inputs.get("artifact"):
        argv += ["--artifact", inputs["artifact"]]
    argv += ["--target", inputs["target_os"]]
    for label in inputs.get("include_labels") or []:
        argv += ["--include-label", label]
    for label in inputs.get("exclude_labels") or []:
        argv += ["--exclude-label", label]
    return argv


def hunt_create_argv(ctx, store, inputs, command="ensure"):
    return [*_connection(ctx, store), command, *_case(ctx, store), *_hunt_request_argv(inputs)]


def _hunt_target(store, inputs) -> Target:
    """Grant labels for the hunt the server will run.

    Include labels take precedence over the OS: the server hunt then has no OS condition, so the
    target is ``os:any`` plus one ``label:<name>`` per include label. Exclude labels, allowed only
    with include labels, narrow that hunt and need no grant.
    """
    include = list(inputs.get("include_labels") or [])
    labels = [f"label:{name}" for name in include] + [f"os:{'any' if include else inputs['target_os']}"]
    if inputs.get("profile"):
        labels.append(f"hunt_profile:{inputs['profile']}")
    if inputs.get("artifact"):
        labels.append(inputs["artifact"])
    return Target(artifacts=tuple(labels))


def _extend_scope_with_hunt(ctx: Context, store: RunStore, hunt_id: str, key_source: str) -> None:
    if not re.fullmatch(r"H\.[A-Za-z0-9]+", hunt_id or ""):
        return
    with store.writer():
        run = store.run()
        if hunt_id not in run["scope"]["hunts"]:
            store.update_run(scope={**run["scope"], "hunts": [*run["scope"]["hunts"], hunt_id]})
            store.append_event("scope_extended", ctx.actor, {"hunt_id": hunt_id, "source": key_source})


def _hunt_create_result(payload: dict[str, Any]) -> dict[str, Any]:
    result = {**_pick(payload, ("action", "selection_decision", "reuse_decision", "reuse_classification",
                                "mutation_performed")), **_hunt_summary(payload)}
    template = payload.get("recommended_template")
    if isinstance(template, dict) and template.get("hunt_id"):
        result["recommended_template_hunt_id"] = template["hunt_id"]
    return result


def _validate_hunt_request(argv: list[str]) -> None:
    """Run the operator command's own request rules offline; a rejection here submits nothing."""
    import io
    from contextlib import redirect_stderr

    operations = _hunt_operations()
    errors, previous = io.StringIO(), operations.GENERIC_HUNT_TARGET
    try:
        with redirect_stderr(errors):
            args = operations.parse_args(argv, finalize=False)
        # The command's own argument finalization sets this before it builds the request.
        operations.GENERIC_HUNT_TARGET = operations.normalize_target_os(
            getattr(args, "target", "") or getattr(args, "os", ""))
        operations.build_request_from_args(args)
    except SystemExit:
        raise NotSubmitted(f"Command arguments rejected: {_last_line(errors.getvalue())}") from None
    except (RuntimeError, ValueError) as exc:
        raise NotSubmitted(f"Hunt request rejected before any server call: {exc}") from None
    finally:
        operations.GENERIC_HUNT_TARGET = previous


def _hunt_check(ctx, store, inputs) -> dict[str, Any]:
    with operation_policy(existing_only=True):
        return _run_command(_hunt_operations().main, hunt_create_argv(ctx, store, inputs, command="check"))["payload"]


def _validate_hunt_create(inputs):
    if not inputs.get("artifact") and not inputs.get("profile"):
        raise ActionError("hunt_create needs a profile or an artifact")
    if inputs.get("profile") and inputs["target_os"] != "windows":
        raise ActionError("Hunt profiles are Windows-only")
    if inputs["target_os"] == "macos" and not inputs.get("include_labels"):
        raise ActionError("The server's OS condition cannot select macOS clients; scope a macOS hunt with "
                          "include_labels")
    if inputs.get("exclude_labels") and not inputs.get("include_labels"):
        # The server replaces an OS condition with the OS alone, dropping the exclusion.
        raise ActionError("exclude_labels narrow a label-scoped hunt; give include_labels with them")
    # The command's request rules read only the request and static tables: a request they reject
    # can never run, so it asks for no grant. The handler applies them again with the real case.
    try:
        _validate_hunt_request(["ensure", "--id", "request-check", *_hunt_request_argv(inputs)])
    except NotSubmitted as exc:
        raise ActionError(str(exc)) from None


HUNT_REACH = frozenset({"os:windows", "os:linux"})


def _hunt_grant_check(values):
    """A hunt_create grant names the hunt's reach and what it runs; any other OS label never matches."""
    labels = set(values["artifacts"])
    unknown = sorted(label for label in labels if label.startswith("os:") and label not in HUNT_REACH | {"os:any"})
    if unknown:
        return f"hunt_create never targets {unknown[0]}; use os:windows, os:linux, or os:any with label:NAME"
    if not (labels & HUNT_REACH or ("os:any" in labels and any(label.startswith("label:") for label in labels))):
        return ("A grant for hunt_create must name the hunt's reach: --artifact os:windows or os:linux, "
                "or os:any with one --artifact label:NAME per include label")
    if all(label.startswith(("os:", "label:")) for label in labels):
        return "A grant for hunt_create must name what the hunt runs: --artifact ARTIFACT or hunt_profile:NAME"
    return None


def _paused(hunt: dict[str, Any]) -> bool:
    return bool(hunt.get("is_paused")) or str(hunt.get("state") or "").upper() == "PAUSED"


def _paused_message(hunt: dict[str, Any]) -> str:
    return (f"Hunt {hunt.get('hunt_id')} is paused. Preview the saved scope with "
            f"vraptor hunt resume --hunt-id {hunt.get('hunt_id')} in the same case. "
            "Activation requires an operator decision. Never pass --activate-paused to the planner.")


def _hunt_create(ctx, store, inputs):
    with _offline("Hunt check"):
        _validate_hunt_request(hunt_create_argv(ctx, store, inputs))
        check = _hunt_check(ctx, store, inputs)
    decision, best = check.get("selection_decision"), check.get("best_match")
    best = best if isinstance(best, dict) else {}
    if decision == "force_run_required":
        raise NotSubmitted(f"Hunt {best.get('hunt_id')} of this case matches but cannot be reused "
                           f"({best.get('state') or 'UNKNOWN'}); a fresh hunt needs the operator's --force-run")
    if decision == "template_authorization_required":
        raise NotSubmitted(_template_message(check))
    if decision == "reuse_exact_case_hunt" and _paused(best):
        raise NotSubmitted(_paused_message(best))
    payload = _run_command(_hunt_operations().main, hunt_create_argv(ctx, store, inputs))["payload"]
    if payload.get("action") == "template_authorization_required" and payload.get("mutation_performed") is False:
        raise NotSubmitted(_template_message(payload))
    if payload.get("action") == "reused_existing_hunt" and _paused(payload):
        raise NotSubmitted(_paused_message(payload))
    result = _hunt_create_result(payload)
    if result.get("action") in CREATED_OR_REUSED:
        _extend_scope_with_hunt(ctx, store, str(result.get("hunt_id") or ""), "hunt_create")
    return result


def _template_message(payload: dict[str, Any]) -> str:
    template = payload.get("recommended_template") if isinstance(payload.get("recommended_template"), dict) else {}
    return (f"Only template hunt {template.get('hunt_id')} matches; a current-case hunt needs the operator's "
            "--authorize-template-create")


def _reconcile_hunt_create(ctx, store, inputs, intent=None):
    """A running reusable exact hunt of this case proves completion; no hunt of this case proves nothing
    was created.

    The check lists every server hunt holding the requested artifact. A hunt this action created
    names the engagement, so any listed hunt of this case that is not running and reusable leaves
    the outcome unknown, as does a list cut short. A paused one is named in the question.
    """
    payload = _hunt_check(ctx, store, inputs)
    decision = payload.get("selection_decision")
    best = payload.get("best_match") if isinstance(payload.get("best_match"), dict) else {}
    if (decision == "reuse_exact_case_hunt" and best.get("candidate_classification") == "exact_case"
            and best.get("reuse_allowed") and best.get("hunt_id") and not _paused(best)):
        _extend_scope_with_hunt(ctx, store, str(best["hunt_id"]), "hunt_create_reconcile")
        return {"outcome": "completed", "result": {"action": "reconciled_existing_hunt",
                                                   "selection_decision": decision, **_hunt_summary(best)}}
    matches = payload.get("matching_hunts")
    if (isinstance(matches, list) and payload.get("matching_hunt_count") == len(matches)
            and all(isinstance(item, dict) and item.get("matches_case_scope") is False for item in matches)):
        return {"outcome": "not_submitted"}
    if _paused(best):
        # Possibly this intent's hunt, created paused for validation and never started: it collects nothing.
        return {"outcome": "unknown", "detail": _paused_message(best)}
    return None


RETRY_NOT_QUEUED = frozenset({"not_due", "disabled", "baseline_unavailable"})


def _hunt_retry_missing(ctx, store, inputs):
    """Reschedule baseline clients with no flow; the hunt's saved target baseline is the roster.

    The retry policy applies to this call only. The hunt's saved policy file, which later live
    hunt analysis follows, is never written, so no requeue outlives the grant.
    """
    from vraptor import case_layout

    workflow = _hunt_workflow()
    engagement, hunt_id = store.run()["engagement_id"], inputs["hunt_id"]
    with _offline("Missing-client retry"):
        hunt_root = case_layout.hunt_dir(Path(ctx.case_root), engagement, hunt_id)
        baseline = workflow.load_cached_baseline(Path(ctx.case_root), hunt_id, investigation_id=engagement)
        if baseline is None:
            raise NotSubmitted("Missing-client retry needs the hunt's saved target baseline")
        policy = workflow.build_retry_policy(retry_after_hours=inputs["after_hours"],
                                             max_attempts=inputs.get("max_attempts", 1),
                                             batch_size=inputs.get("batch_size", workflow.DEFAULT_RETRY_BATCH_SIZE))
    with _api(ctx) as api:
        result = workflow.retry_missing_clients(api, hunt_id=hunt_id, hunt_root=hunt_root, baseline=baseline,
                                                policy=policy)
    if result.get("status") in RETRY_NOT_QUEUED:
        # Nothing reached the server, so the grant use is released and the same key can run later.
        raise NotSubmitted(f"Missing-client retry {result['status']}: baseline captured at "
                           f"{baseline.get('captured_at')}, retry delay {inputs['after_hours']} hours")
    kept = {key: value for key, value in result.items() if key not in {"state_file", "policy_file"}}
    return {**kept, **_digests(result, ("state_file",)),
            "policy": _pick(policy, ("retry_after_hours", "max_attempts", "batch_size"))}


def _analysis_options(inputs):
    argv = []
    for key in ("question", "task_mode", "response_depth", "time_after", "time_before",
                "group_review", "expected_flow_set"):
        if inputs.get(key):
            flag, value = "--" + key.replace("_", "-"), inputs[key]
            argv.extend([f"{flag}={value}"] if value.startswith("-") else [flag, value])
    argv.extend(f"--time-field={role}" for role in inputs.get("time_fields", []))
    if "plan_only" in inputs:
        argv.append("--plan-only" if inputs["plan_only"] else "--no-plan-only")
    for option in ("retry_failed", "review_ready"):
        if inputs.get(option):
            argv.append("--" + option.replace("_", "-"))
    return argv


def _validate_analysis(inputs):
    from vraptor.analyze.time_scope import TimeScope, TimeScopeError

    if inputs.get("plan_only") and (inputs.get("retry_failed") or inputs.get("review_ready")):
        raise ActionError("plan_only cannot be combined with retry_failed or review_ready")
    if inputs.get("review_ready") and inputs.get("poll_timeout_seconds"):
        raise ActionError("review_ready requires poll_timeout_seconds 0")
    if "question" in inputs and not inputs["question"].strip():
        raise ActionError("The analysis question cannot be blank")
    try:
        return TimeScope.from_values(after=inputs.get("time_after", ""), before=inputs.get("time_before", ""),
                                     roles=inputs.get("time_fields"))
    except TimeScopeError as exc:
        raise ActionError(str(exc)) from exc


def analyze_request_argv(ctx, store, inputs):
    selector = ["--request-id", inputs["request_id"]] if inputs.get("request_id") else ["--flow", inputs["flow_id"]]
    selector.extend(f"--artifact={item}" for item in inputs.get("artifacts", []))
    return [*_case(ctx, store), *_connection(ctx, store), "--client-id", inputs["client_id"], *selector,
            *_analysis_options(inputs), "--poll-timeout-seconds", str(inputs.get("poll_timeout_seconds", 0)),
            "--no-progress", "--format", "json"]


def _token_totals(payload):
    usage = payload.get("token_usage") if isinstance(payload.get("token_usage"), dict) else {}
    return _pick(usage, ("input_tokens", "output_tokens", "total_tokens", "usage_complete"))


def _host_analysis_summary(result):
    payload = result["payload"]
    analysis = payload.get("analysis_result") if isinstance(payload.get("analysis_result"), dict) else {}
    troubleshooting = analysis.get("troubleshooting") if isinstance(analysis.get("troubleshooting"), dict) else {}
    summary = {"exit_code": result["exit_code"], **_pick(payload, (
        "status", "reason", "review_complete", "collection_action", "request_id", "client_id", "hostname",
        "pending_flow_ids", "next_check_at", "next_check_in_seconds", "unfinished_artifacts", "ai_review_status",
        "artifact_task_count", "chunk_count")), **_digests(payload, (
            "host_report_file", "request_checkpoint_file", "analysis_plan_file", "partial_checkpoint_file")),
        **_pick(analysis, ("finding_count", "coverage", "time_filter", "ai_review_status", "review_complete",
                           "chunk_review", "assessment_review_counts")),
        "failed_stages": troubleshooting.get("failed_stages") or []}
    if payload.get("review_complete") is False:
        summary["review_complete"] = False
    reports = payload.get("artifact_report_files")
    if isinstance(reports, dict):
        summary["artifact_report_files"] = {str(name): str(path) for name, path in reports.items() if path}
        summary["artifact_report_sha256"] = {name: _sha256(path)
                                             for name, path in summary["artifact_report_files"].items()}
    if _token_totals(payload):
        summary["token_usage"] = _token_totals(payload)
    return summary


def _analyze_saved(ctx, store, inputs):
    from vraptor.analyze import command as analyze_command, time_scope
    from vraptor.collect import requests as collection
    from vraptor.investigate import planner_context

    client = _scope_client(store, inputs["client_id"])
    with time_scope.require_filter((store.run().get("workflow") or {}).get("bounds")):
        result = _run_command(analyze_command.async_main, analyze_request_argv(ctx, store, inputs), existing_only=True)
    summary = _host_analysis_summary(result)
    if store.run().get("workflow") and summary.get("request_id") and not inputs.get("plan_only"):
        state = planner_context.saved_request_state(store, client.client_id, summary["request_id"])
        flow_set = collection.saved_flow_set_digest(state)
        if (inputs.get("expected_flow_set", flow_set) != flow_set
                or inputs.get("request_id", state["request_id"]) != state["request_id"]
                or inputs.get("flow_id") and {s.get("flow_id") for s in state["artifact_flows"].values()}
                != {inputs["flow_id"]}):
            raise ActionError("Saved evidence changed while reviewing this request")
        summary["expected_flow_set"] = flow_set
    if summary.get("status") == "planned" and summary.get("analysis_plan_file"):
        identity = {"investigation_id": store.run()["engagement_id"], "client_id": client.client_id,
                    "hostname": client.hostname, "request_id": inputs.get("request_id") or summary["request_id"]}
        path = Path(summary["analysis_plan_file"])
        expected = analyze_command.analysis_paths(case_root=ctx.case_root, **{
            k: v for k, v in identity.items() if k != "client_id"})["plan_only"]
        if path != expected or not summary["analysis_plan_sha256"]:
            raise ActionError("Missing or unbound analysis plan")
        plan = json.loads(planner_context._read(path, summary["analysis_plan_sha256"],
                                                max_bytes=planner_context._MAX_CHECKPOINT))
        if any(plan.get(key) != value for key, value in identity.items()):
            raise ActionError("Analysis plan identity changed")
        summary.update(_pick(plan, ("time_filter", "total_rows", "total_evidence_tokens", "direct_input_tokens",
                                    "token_estimator", "plan_fingerprint", "source_fingerprint")))
    return summary


def _inventory(ctx, store, inputs):
    from vraptor.investigate.planner_context import inventory_page

    return inventory_page(store, **inputs)


def analyze_hunt_argv(ctx, store, inputs):
    argv = ["analyze", *_connection(ctx, store), *_case(ctx, store), "--hunt-id", inputs["hunt_id"]]
    if inputs.get("profile") == "autoruns":
        argv += ["--profile", "autoruns"]
    if inputs.get("artifact"):
        argv += ["--artifact", inputs["artifact"]]
    for field_name, flag in (("task_mode", "--task-mode"), ("response_depth", "--response-depth")):
        if inputs.get(field_name):
            argv += [flag, inputs[field_name]]
    return argv + ["--format", "json", "--no-progress"]


HUNT_ANALYSIS = (
    "hunt_id", "status", "target_execution_coverage", "result_review_coverage", "synthesis_status",
    "synthesis_failure_count", "completion_warning", "reviewed_row_count", "planned_chunk_count",
    "accepted_chunk_count", "failed_chunk_count", "terminal_observed_through", "analysis_mode",
)
HUNT_ANALYSIS_FILES = ("analysis_memory_file", "analysis_file", "analysis_state_file", "state_file")
AUTORUNS_ANALYSIS = (
    "action", "status", "ai_review_status", "review_complete", "result_review", "hunt_id", "artifact", "counts",
    "cache_hit", "cache_status", "canonical_analysis_written",
)
AUTORUNS_MANIFEST = ("reviewed_group_count", "model_reviewed_group_count", "script_excluded_group_count",
                     "represented_row_count", "suspicious_count", "potential_golden_count")


def _autoruns_summary(payload: dict[str, Any]) -> dict[str, Any]:
    """Counts and file references only; suspicious and candidate rows stay in the hunt's analysis files."""
    manifest = payload.get("manifest") if isinstance(payload.get("manifest"), dict) else {}
    return {**_pick(payload, AUTORUNS_ANALYSIS), "manifest": _pick(manifest, AUTORUNS_MANIFEST),
            "suspicious_row_count": len(payload.get("suspicious_rows") or []),
            "potential_golden_row_count": len(payload.get("potential_golden_rows") or []),
            **_digests(payload, ("report_file", "state_file", "analysis_review_csv", "potential_golden_csv"))}


def _validate_analyze_hunt(inputs):
    autoruns = inputs.get("profile") == "autoruns"
    artifact = inputs.get("artifact")
    if autoruns and artifact not in SUPPORTED_AUTORUNS_ARTIFACTS:
        raise ActionError(f"An Autoruns hunt analysis needs one of {sorted(SUPPORTED_AUTORUNS_ARTIFACTS)}")
    if autoruns and (inputs.get("task_mode") or inputs.get("response_depth")):
        raise ActionError("An Autoruns hunt analysis takes no task_mode or response_depth")
    if not autoruns and artifact in SUPPORTED_AUTORUNS_ARTIFACTS:
        raise ActionError("Analyze an Autoruns artifact with profile autoruns")


def _analyze_hunt(ctx, store, inputs):
    from vraptor.analyze.hunt_replay import automatic_analysis

    with automatic_analysis():
        result = _run_command(_hunt_workflow().main, analyze_hunt_argv(ctx, store, inputs), existing_only=True)
    payload = result["payload"]
    if payload.get("action") == "autoruns":
        summary = {"exit_code": result["exit_code"], **_autoruns_summary(payload)}
    else:
        analyses = []
        for item in payload.get("analyses") or []:
            analyses.append({**_pick(item, HUNT_ANALYSIS), **_digests(item, HUNT_ANALYSIS_FILES)})
        summary = {"exit_code": result["exit_code"],
                   **_pick(payload, ("action", "review_complete", "ai_review_status")), "analyses": analyses}
    if _token_totals(payload):
        summary["token_usage"] = _token_totals(payload)
    return summary


hunt_target = lambda store, inputs: Target(hunt_ids=(inputs["hunt_id"],))  # noqa: E731
client_target = lambda store, inputs: Target(client_ids=(inputs["client_id"],))  # noqa: E731
ANALYSIS_OPTIONS = {"question": QUESTION, "task_mode": TASK_MODE, "response_depth": RESPONSE_DEPTH,
                    "time_after": {"type": "string", "minLength": 1, "maxLength": 64},
                    "time_before": {"type": "string", "minLength": 1, "maxLength": 64},
                    "time_fields": {"type": "array", "items": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
                                    "uniqueItems": True},
                    "poll_timeout_seconds": {"type": "integer", "minimum": 0, "maximum": 3600}}
SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
GROUP_REVIEW = {"enum": ["off", "progress", "specialist"]}
HOST_SELECTION = {
    **COLLECTION_INPUT, "collection_type": {"enum": list(COLLECTION_TYPE_CHOICES)},
    "selection_sha256": SHA256, "urgent_artifacts": ARTIFACTS, "bundle": {"enum": list(IR_COLLECTION_BUNDLES)},
    "collection_groups": {"type": "array", "items": {"enum": list(IR_COLLECTION_GROUPS)}, "uniqueItems": True},
    "target_mode": {"enum": list(IR_TARGET_MODES)},
    "flow_timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400},
    "date_after": ANALYSIS_OPTIONS["time_after"], "date_before": ANALYSIS_OPTIONS["time_before"],
    "mft_path_regex": QUESTION, "mft_file_regex": QUESTION, "evtx_ioc_regex": QUESTION,
}


def _host_grant_check(values):
    if not any(re.fullmatch(r"selection:[0-9a-f]{64}", label) for label in values["artifacts"]):
        return "A host_analysis grant needs the resolved artifacts and selection:<sha256> from its plan"


register(ActionSpec("host_analysis", "bounded_remote", _object({
    **HOST_SELECTION, **ANALYSIS_OPTIONS, "group_review": GROUP_REVIEW}, ["client_id"]),
    host_action.run, target=client_target, reconcile=host_action.reconcile,
    baseline=lambda ctx, store, inputs: ctx.host_selection,
    target_fields=frozenset({"client_ids", "artifacts"}), named_fields=frozenset({"client_ids", "artifacts"}),
    grant_check=_host_grant_check))
register(ActionSpec("request_inventory", "read_only", _object({
    "client_id": CLIENT_ID, "request_id": REQUEST_ID, "offset": {"type": "integer", "minimum": 0}}, []),
    _inventory, target=lambda store, inputs: client_target(store, inputs) if inputs.get("client_id") else Target()))

register(ActionSpec("hunt_lookup", "read_only", _object({
    "artifacts": {"type": "array", "items": ARTIFACT, "uniqueItems": True},
    "artifact_regex": {"type": "string", "minLength": 1, "maxLength": 200}, "target_os": TARGET_OS,
    "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, []), _hunt_lookup, validate=_validate_hunt_lookup))
register(ActionSpec("hunt_status", "read_only", _object({"hunt_id": HUNT_ID}, ["hunt_id"]), _hunt_status,
                    target=hunt_target))
register(ActionSpec("hunt_create", "expanding", _object({
    "artifact": ARTIFACT, "profile": HUNT_PROFILE, "target_os": CREATE_TARGET_OS, "include_labels": LABELS,
    "exclude_labels": LABELS}, ["target_os"]), _hunt_create, target=_hunt_target, reconcile=_reconcile_hunt_create,
    validate=_validate_hunt_create, target_fields=frozenset({"artifacts"}), grant_check=_hunt_grant_check))
register(ActionSpec("hunt_retry_missing", "bounded_remote", _object({
    "hunt_id": HUNT_ID, "after_hours": {"type": "integer", "minimum": 1, "maximum": 720},
    "max_attempts": {"type": "integer", "minimum": 1, "maximum": 10},
    "batch_size": {"type": "integer", "minimum": 1, "maximum": 1000}}, ["hunt_id", "after_hours"]),
    _hunt_retry_missing, target=hunt_target, target_fields=frozenset({"hunt_ids"}),
    named_fields=frozenset({"hunt_ids"})))
register(ActionSpec("analyze_request", "read_only", _object({
    "client_id": CLIENT_ID, "request_id": REQUEST_ID, **ANALYSIS_OPTIONS, "plan_only": {"type": "boolean"},
    "expected_flow_set": SHA256, "group_review": GROUP_REVIEW,
    "retry_failed": {"type": "boolean"}, "review_ready": {"type": "boolean"}}, ["client_id", "request_id"]),
    _analyze_saved, target=client_target, validate=_validate_analysis))
register(ActionSpec("analyze_flow", "read_only", _object({
    "client_id": CLIENT_ID, "flow_id": FLOW_ID, **ANALYSIS_OPTIONS,
    "artifacts": ARTIFACTS, "plan_only": {"type": "boolean"}}, ["client_id", "flow_id"]),
    _analyze_saved, target=client_target, validate=_validate_analysis))
register(ActionSpec("analyze_hunt", "read_only", _object({
    "hunt_id": HUNT_ID, "task_mode": TASK_MODE, "response_depth": RESPONSE_DEPTH, "profile": {"enum": ["autoruns"]},
    "artifact": ARTIFACT}, ["hunt_id"]), _analyze_hunt, target=hunt_target, validate=_validate_analyze_hunt))


DESCRIPTIONS = {
    "host_analysis": "Run the shared host workflow for one approved selection. Reuse or collect and analyze.",
    "request_inventory": ("Page scoped saved requests with report readiness. Supply client_id and request_id "
                          "together to page artifact details. Use next_offset as offset."),
    "revise_goal": "Append a goal revision; the last revision is the current goal.",
    "record_lead": "Record a lead: a question the investigation must answer, with scope and evidence references.",
    "update_lead": "Change a lead's status or add evidence references; closing needs a disposition.",
    "open_question": "Open a clarification question for the operator, linked to leads.",
    "answer_question": "Record an answer. Answers are data and never create or widen a grant.",
    "close_run": "Close the run under a declared closure criterion once no lead is open.",
    "check_collection": "Preview reusable, failed, missing and unresolved flows for an in-scope client. No submission.",
    "collection_status": "Read a saved collection request for an in-scope client.",
    "render_report": "Render the saved request report (findings, sources, status, coverage) with no live calls.",
    "ensure_collection": "Queue or exactly reuse a collection on an in-scope client.",
    "hunt_lookup": "Find server hunts by artifact name or pattern, across all engagements. No submission.",
    "hunt_status": "Refresh an in-scope hunt: state, client counts and the verified target baseline.",
    "hunt_create": ("Create or exactly reuse a hunt for one artifact or profile on Windows or Linux, or on "
                    "include labels, which replace the OS condition. A created or reused hunt joins the run "
                    "scope. Never forces a run, creates from a template or starts a paused hunt."),
    "hunt_retry_missing": ("Reschedule an in-scope hunt on baseline clients that have no flow yet, once the "
                           "retry delay after the baseline capture has passed."),
    "analyze_request": "Analyze a saved collection request from existing evidence only. Uses models; no collection.",
    "analyze_flow": "Analyze one existing flow for an in-scope client. Uses models; no collection.",
    "analyze_hunt": ("Analyze an in-scope hunt from existing results only. Uses models; no collection or retry. "
                     "For an Autoruns artifact pass profile autoruns; artifact selects one stream of a mixed "
                     "hunt."),
}
for _name, _text in DESCRIPTIONS.items():
    CATALOGUE[_name] = replace(CATALOGUE[_name], description=_text)
