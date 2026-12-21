"""Machine-checked grants for investigation actions.

Grants and their uses are kept in the run's grant ledger (``RunStore.ledger``), outside the case
root. Only ``add_grant`` creates authority; nothing in the run folder can.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import secrets
from typing import Any

from vraptor.investigate.store import RunStore, RunStoreError, now_utc

TIERS = ("local", "read_only", "bounded_remote", "expanding", "destructive")
GRANTED_TIERS = {"bounded_remote", "expanding", "destructive"}


@dataclass(frozen=True)
class Target:
    """What one action touches; every listed ID must be covered by a grant."""

    client_ids: tuple[str, ...] = ()
    hunt_ids: tuple[str, ...] = ()
    artifacts: tuple[str, ...] = ()


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    grant_id: str | None = None
    required: dict[str, Any] = field(default_factory=dict)


def _parse_time(value: Any) -> datetime | None:
    """A UTC time from an ISO 8601 string with a zone, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return moment.astimezone(timezone.utc) if moment.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def normalize_expiry(value: str | None) -> str | None:
    """Store expiry as UTC ``YYYY-MM-DDTHH:MM:SSZ``. Only an absent value means no expiry; a blank,
    zone-less or out-of-range value is rejected, so an operator's time bound is never dropped."""
    if value is None:
        return None
    moment = _parse_time(value)
    if moment is None:
        raise RunStoreError(f"expires_at must be an ISO 8601 time with a zone, such as 2026-01-01T18:00:00Z: "
                            f"{value!r}")
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _expired(grant: dict[str, Any], now: datetime) -> bool:
    if grant.get("expires_at") is None:
        return False
    moment = _parse_time(grant["expires_at"])
    return moment is None or moment <= now  # an unreadable expiry never authorizes


def _uses(store: RunStore, grant_id: str) -> int:
    """Uses recorded in the ledger, except those proven unsubmitted."""
    return store.ledger.use_count(grant_id)


def usable(store: RunStore, grant: dict[str, Any], now: datetime, *, uses: int | None = None) -> bool:
    """An operator grant that is unrevoked, unexpired and has uses left."""
    if grant.get("source") != "operator" or grant.get("revoked") or _expired(grant, now):
        return False
    if grant.get("max_uses") is None:
        return True
    return (_uses(store, grant["grant_id"]) if uses is None else uses) < grant["max_uses"]


GRANT_EVENT_FIELDS = ("grant_id", "tier", "actions", "client_ids", "hunt_ids", "artifacts", "max_uses",
                      "expires_at", "envelope")


GRANT_FIELDS = (("client_ids", "--client-id"), ("hunt_ids", "--hunt-id"), ("artifacts", "--artifact"))


def _check_targets(actions: list[str], specs: dict[str, Any], values: dict[str, list[str]]) -> None:
    """A grant names only what its actions' targets carry, and everything they always carry.

    A field no target carries would not narrow the grant, so listing it would mislead the operator.
    """
    carried = set().union(*(specs[name].target_fields for name in actions))
    for field_name, flag in GRANT_FIELDS:
        if values[field_name] and field_name not in carried:
            raise RunStoreError(f"{flag} does not narrow a grant for {', '.join(sorted(actions))}; "
                                "their targets never name it")
    for name in actions:
        for field_name, flag in GRANT_FIELDS:
            if field_name in specs[name].named_fields and not values[field_name]:
                raise RunStoreError(f"A grant for {name} must name {flag}: every {name} target names it")
        if specs[name].grant_check:
            message = specs[name].grant_check(values)
            if message:
                raise RunStoreError(message)


def add_grant(
    store: RunStore,
    *,
    tier: str,
    actions: list[str],
    granted_by: str,
    client_ids: list[str] | None = None,
    hunt_ids: list[str] | None = None,
    artifacts: list[str] | None = None,
    max_uses: int | None = None,
    expires_at: str | None = None,
    envelope: bool = False,
) -> dict[str, Any]:
    """Record an operator grant. This is the only path that creates authority."""
    if tier not in GRANTED_TIERS:
        raise RunStoreError(f"Grants apply only to {sorted(GRANTED_TIERS)}")
    if not actions:
        raise RunStoreError("A grant must name its actions")
    if tier == "destructive" and (envelope or max_uses != 1 or not (client_ids or hunt_ids)):
        raise RunStoreError("Destructive grants are single-use, name a target and are never envelope grants")
    if not granted_by:
        raise RunStoreError("A grant needs the operator who approved it")
    if max_uses is not None and max_uses < 1:
        raise RunStoreError("max_uses must be at least 1")
    from vraptor.investigate.actions import CATALOGUE

    for name in actions:
        spec = CATALOGUE.get(name)
        if spec is None:
            raise RunStoreError(f"Unknown action {name!r}")
        if spec.tier != tier:
            raise RunStoreError(f"{name} is a {spec.tier} action; grant it with tier {spec.tier}")
    values = {"client_ids": sorted(set(client_ids or [])), "hunt_ids": sorted(set(hunt_ids or [])),
              "artifacts": sorted(set(artifacts or []))}
    _check_targets(actions, CATALOGUE, values)
    expires_at = normalize_expiry(expires_at)
    if expires_at is not None and _expired({"expires_at": expires_at}, datetime.now(timezone.utc)):
        raise RunStoreError(f"expires_at {expires_at} has already passed")
    run = store.run()
    scope_clients = {client["client_id"] for client in run["scope"]["clients"]}
    if tier == "bounded_remote" and not set(client_ids or []) <= scope_clients:
        raise RunStoreError("Bounded remote grants cover only clients in the run scope")
    grant = {
        "grant_id": f"G.{secrets.token_hex(6)}",
        "tier": tier,
        "actions": sorted(set(actions)),
        "server_identity": run["scope"]["server_identity"],
        "org_id": run["scope"]["org_id"],
        **values,
        "max_uses": max_uses,
        "expires_at": expires_at,
        "granted_by": granted_by,
        "granted_at": now_utc(),
        "source": "operator",
        "envelope": envelope,
        "revoked": False,
    }
    with store.writer():
        sync_grant_events(store)
        store.ledger.put_grant(grant)
        store.append_event("grant_added", granted_by, {key: grant[key] for key in GRANT_EVENT_FIELDS})
        _satisfy_questions(store, grant)
    return grant


def revoke_grant(store: RunStore, grant_id: str, *, actor: str) -> None:
    with store.writer():
        grant = store.grants().get(grant_id)
        if grant is None:
            raise RunStoreError(f"Unknown grant {grant_id}")
        sync_grant_events(store, skip=grant_id)
        if grant.get("revoked"):
            return  # the first revocation, its operator and time, stand
        grant.update(revoked=True, revoked_by=actor, revoked_at=now_utc())
        store.ledger.put_grant(grant)
        store.append_event("grant_revoked", actor, {"grant_id": grant_id})


def sync_grant_events(store: RunStore, *, skip: str | None = None) -> None:
    """Bring the run's events and questions level with the ledger; called under the writer lock.

    A grant takes effect when the ledger records it. A crash before its ``grant_added`` or
    ``grant_revoked`` event leaves the ledger ahead of the event log: the missing event is appended,
    marked ``repaired``, before any action can use the grant. Open authorization questions that a
    repaired, usable grant covers are satisfied, as ``add_grant`` would have done; ``skip`` names a
    grant being revoked, which satisfies nothing.
    """
    grants = store.grants()
    if not grants:
        return
    added, revoked = set(), set()
    for event in store.events():
        if event["type"] == "grant_added":
            added.add(event["data"].get("grant_id"))
        elif event["type"] == "grant_revoked":
            revoked.add(event["data"].get("grant_id"))
    now = datetime.now(timezone.utc)
    counts = Counter(use.get("grant_id") for use in store.ledger.uses().values() if use.get("status") != "released")
    for grant_id, grant in sorted(grants.items()):
        if grant_id not in added:
            store.append_event("grant_added", str(grant.get("granted_by") or "operator"),
                               {**{key: grant.get(key) for key in GRANT_EVENT_FIELDS}, "repaired": True})
            if grant_id != skip and usable(store, grant, now, uses=counts[grant_id]):
                _satisfy_questions(store, grant)
        if grant.get("revoked") and grant_id not in revoked:
            store.append_event("grant_revoked", str(grant.get("revoked_by") or "operator"),
                               {"grant_id": grant_id, "repaired": True})


def _replacement_grant(store, key, target):
    """Only the original spent standard baseline can supply a replacement allowance."""
    state = store.ledger._read("automation.json")
    job = state.get("jobs", {}).get(key, {})
    use = store.ledger.use(key) or {}
    baseline = use.get("baseline") or {}
    if (key not in state.get("baseline", ()) or not job.get("retry_grant_id")
            or job.get("manual_retry") or job.get("automatic_retry", {}).get("key") == key
            or use.get("grant_id") != job["retry_grant_id"]
            or use.get("status") != "spent" or use.get("action") != "host_analysis"
            or not use.get("artifact_flows") or store.ledger.use(key + "-retry")
            or target.client_ids != (baseline.get("client_id"),) or target.hunt_ids
            or sorted(target.artifacts) != sorted(baseline.get("grant_labels", ()))):
        return None
    return job["retry_grant_id"]


def check(store: RunStore, *, action: str, tier: str, target: Target, replacement_for: str = "") -> Decision:
    """Decide one action against the run scope and the ledger's operator grants."""
    if tier not in TIERS:
        raise RunStoreError(f"Unknown tier {tier!r}")
    run = store.run()
    if run["status"] != "open":
        return Decision(False, f"run_{run['status']}")
    scope = run["scope"]
    scope_clients = {client["client_id"] for client in scope["clients"]}
    in_scope = set(target.client_ids) <= scope_clients and set(target.hunt_ids) <= set(scope["hunts"])
    required = {
        "tier": tier, "action": action, "client_ids": sorted(target.client_ids),
        "hunt_ids": sorted(target.hunt_ids), "artifacts": sorted(target.artifacts),
    }
    if tier == "local":
        return Decision(True, "local")
    if tier == "read_only":
        return Decision(True, "read_only_in_scope") if in_scope else Decision(False, "out_of_scope", required=required)
    if tier == "bounded_remote" and not in_scope:
        return Decision(False, "out_of_scope", required=required)
    replacement_grant = None
    if replacement_for:
        if action == "host_analysis" and tier == "bounded_remote":
            replacement_grant = _replacement_grant(store, replacement_for, target)
        if not replacement_grant:
            return Decision(False, "authorization_required", required=required)
    now = datetime.now(timezone.utc)
    for grant in store.grants().values():
        if replacement_grant and grant["grant_id"] != replacement_grant:
            continue
        if grant.get("source") != "operator" or grant.get("revoked") or grant["tier"] != tier:
            continue
        if tier == "destructive" and grant.get("envelope"):
            continue
        if action not in grant["actions"]:
            continue
        if grant["server_identity"] != scope["server_identity"] or grant["org_id"] != scope["org_id"]:
            continue
        if not set(target.client_ids) <= set(grant["client_ids"]):
            continue
        if not set(target.hunt_ids) <= set(grant["hunt_ids"]):
            continue
        if grant["artifacts"] and not set(target.artifacts) <= set(grant["artifacts"]):
            continue
        if _expired(grant, now):
            continue
        if not replacement_grant and grant.get("max_uses") is not None and _uses(store, grant["grant_id"]) >= grant["max_uses"]:
            continue
        return Decision(True, "granted", grant_id=grant["grant_id"])
    return Decision(False, "authorization_required", required=required)


def _satisfy_questions(store: RunStore, grant: dict[str, Any]) -> None:
    """Mark open authorization questions the new grant covers; unpark their leads."""
    for question_id, question in store.questions().items():
        need = question.get("required_grant") or {}
        if question.get("kind") != "authorization" or question.get("status") != "open":
            continue
        if not (need.get("tier") == grant["tier"] and need.get("action") in grant["actions"]
                and set(need.get("client_ids") or []) <= set(grant["client_ids"])
                and set(need.get("hunt_ids") or []) <= set(grant["hunt_ids"])
                and (not grant["artifacts"] or set(need.get("artifacts") or []) <= set(grant["artifacts"]))):
            continue
        question.update(status="satisfied", resolved_at=now_utc(), satisfied_by=grant["grant_id"])
        store.put_record("questions.json", question_id, question)
        store.append_event("question_resolved", "store", {"question_id": question_id,
                                                         "status": "satisfied", "grant_id": grant["grant_id"]})
        leads = store.leads()
        for lead_id in question.get("lead_ids") or []:
            lead = leads.get(lead_id)
            if lead and lead.get("status") == "parked" and lead.get("parked_on") == question_id:
                lead.update(status="open", parked_on=None, updated_at=now_utc())
                store.put_record("leads.json", lead_id, lead)
                store.append_event("lead_updated", "store", {"lead_id": lead_id, "status": "open"})


def new_question_id() -> str:
    return f"Q.{secrets.token_hex(6)}"
