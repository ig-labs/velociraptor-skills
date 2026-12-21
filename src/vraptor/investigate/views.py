"""Read-only views of a run for the CLI and in-process callers. They never take the writer lock."""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

from vraptor.investigate import authority, token_budget
from vraptor.investigate.store import (
    RUN_ID_RE, RunStore, RunStoreError, check_run_record, engagement_folder, read_run_record, runs_dir)

MAX_EVENTS = 500


def _active_grant(store: RunStore, grant: dict[str, Any], now: datetime) -> dict[str, Any] | None:
    if not authority.usable(store, grant, now):
        return None
    uses = authority._uses(store, grant["grant_id"])
    return {key: grant.get(key) for key in (
        "grant_id", "tier", "actions", "client_ids", "hunt_ids", "artifacts", "max_uses", "expires_at",
        "envelope", "granted_by")} | {"uses": uses}


def active_grants(store: RunStore) -> list[dict[str, Any]]:
    """Grants that can still authorize an action: unrevoked, unexpired and with uses left."""
    if store.run()["status"] != "open":
        return []
    now = datetime.now(timezone.utc)
    grants = (_active_grant(store, grant, now) for grant in store.grants().values())
    return sorted((grant for grant in grants if grant), key=lambda grant: grant["grant_id"])


def status(store: RunStore) -> dict[str, Any]:
    run = store.run()
    leads = store.leads()
    questions = store.questions()
    intents = store.intents()
    events = store.events()
    operator_leads = {e["data"]["lead_id"] for e in events
                      if e["type"] == "lead_recorded" and e["actor"] == "operator" and "lead_id" in e["data"]}
    budgets = run.get("budgets") or {}
    pending = {intent["key"]: {key: intent.get(key) for key in ("key", "action", "status", "grant_id")}
               for intent in intents if intent.get("status") in {"pending", "uncertain"} and intent.get("key")}
    for key, use in store.ledger.uses().items():
        if use.get("status") == "reserved" and key not in pending:
            # A ledger reservation with no open intent: the next act on this key reconciles it.
            pending[key] = {"key": key, "action": use.get("action"), "status": "uncertain",
                            "grant_id": use.get("grant_id"), "ledger_only": True}
    return {
        "run_id": run["run_id"],
        "engagement_id": run["engagement_id"],
        "status": run["status"],
        "goal": run["goal_revisions"][-1]["text"],
        "goal_revision": run["goal_revisions"][-1]["revision"],
        "scope": run["scope"],
        "budgets": budgets,
        "usage": {
            "actions": len(store.action_keys()),
            "remote_actions": store.ledger.use_count(),
            **token_budget.usage(store),
        },
        "leads": [{key: lead.get(key) for key in ("lead_id", "title", "status", "parked_on", "disposition",
                                                  "question") if key != "question" or lead["lead_id"] in operator_leads}
                  for lead in sorted(leads.values(), key=lambda item: item["created_at"])],
        "open_questions": [{key: question.get(key) for key in (
            "question_id", "kind", "text", "required_grant", "lead_ids")}
            for question in sorted(questions.values(), key=lambda item: item["opened_at"])
            if question["status"] == "open"],
        "active_grants": active_grants(store),
        "pending_intents": [pending[key] for key in sorted(pending)],
        "closure": run["closure"],
        "last_event_seq": events[-1]["seq"] if events else 0,
        **_automation(store, run),
    }


def _automation(store, run, *, report=False):
    if not run.get("workflow"):
        return {}
    from vraptor.investigate import automation
    return {"workflow": run["workflow"], "automation": automation.summary(store, report=report)}


def events(store: RunStore, *, after_seq: int = 0, limit: int = 200) -> dict[str, Any]:
    limit = max(1, min(int(limit), MAX_EVENTS))
    selected = [event for event in store.events() if event["seq"] > after_seq][:limit]
    return {"run_id": store.root.name, "events": selected,
            "next_after_seq": selected[-1]["seq"] if selected else after_seq}


def report(store: RunStore) -> dict[str, Any]:
    """The run record: what was asked, decided, granted and done. No evidence rows."""
    run = store.run()
    receipts = sorted(store.receipts(), key=lambda item: (item.get("completed_at") or "", item["key"]))
    return {
        "run_id": run["run_id"],
        "engagement_id": run["engagement_id"],
        "status": run["status"],
        "created_at": run["created_at"],
        "skill_version": run.get("skill_version"),
        "goal_revisions": run["goal_revisions"],
        **_automation(store, run, report=True),
        "scope": run["scope"],
        "leads": sorted(store.leads().values(), key=lambda item: item["created_at"]),
        "questions": sorted(store.questions().values(), key=lambda item: item["opened_at"]),
        "grants": sorted(store.grants().values(), key=lambda item: item["granted_at"]),
        "actions": [{key: receipt.get(key) for key in (
            "key", "action", "status", "started_at", "completed_at", "grant_id", "reconciled", "input_sha256",
            "result")} for receipt in receipts],
        "closure": run["closure"],
    }


def list_runs(case_root: Path, engagement_id: str) -> dict[str, Any]:
    engagement_id = engagement_folder(case_root, engagement_id)
    parent = runs_dir(case_root, engagement_id)
    try:
        paths = sorted(parent.iterdir()) if parent.is_dir() else []
    except OSError as exc:
        raise RunStoreError(f"Cannot list runs in {parent}: {exc}") from None
    runs, unreadable = [], []
    for path in paths:
        if not RUN_ID_RE.fullmatch(path.name):
            continue
        try:
            run = read_run_record(path / "run.json")
        except FileNotFoundError:
            if os.path.lexists(path / "run.json") or any(
                    os.path.lexists(path / name) for name in ("events.jsonl", "intents", "receipts")):
                unreadable.append(path.name)  # a dangling run.json or a run with records but no record file
            continue  # otherwise a run still being created: run.json is published last
        except Exception:  # noqa: BLE001 - a run.json that exists but cannot be read is listed, never trusted
            unreadable.append(path.name)
            continue
        try:
            check_run_record(run, run_id=path.name, engagement_id=engagement_id)
            runs.append({"run_id": run["run_id"], "status": run["status"], "created_at": run["created_at"],
                         "goal": run["goal_revisions"][-1]["text"]})
        except Exception:  # noqa: BLE001 - one damaged run never hides the others
            unreadable.append(path.name)  # listed by name so a damaged run is visible, never trusted
    return {"engagement_id": engagement_id, "runs": runs, **({"unreadable_runs": unreadable} if unreadable else {})}
