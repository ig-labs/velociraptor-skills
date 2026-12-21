"""Crash-safe receipts for hunt creation and activation, never a retry queue."""

from __future__ import annotations

from pathlib import Path
import uuid

from vraptor import case_layout
from vraptor.collect import requests as collection
from vraptor.common.atomic_io import write_json_atomic
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_json
from vraptor.hunt import operations as native
from vraptor.hunt.checkpoint_lock import analysis_writer_lock


class Submission:
    """Record each remote intent before sending it and each returned ID before readback."""

    def __init__(self, root: Path, case: str, group: str):
        self.directory = case_layout.hunts_dir(root, case) / "submissions"
        self.path = self.directory / "pending.json"
        self.member_index = None
        self.record = {
            "id": uuid.uuid4().hex, "case": case, "group": group,
            "started_at": now_utc(), "members": [], "requests": [],
        }

    def before(self, api, action, identity, hunt_id="", *, binding_sha256=None, previous_start=None):
        authority = collection.submission_authority(api)
        if self.record.setdefault("authority", authority) != authority:
            raise RuntimeError("Hunt submission authority changed during the group operation.")
        item = {"action": action, "identity_sha256": identity, "hunt_id": hunt_id, "at": now_utc()}
        if self.member_index is not None:
            item["member_index"] = self.member_index
        if action == "create":
            item["tag"] = f"dfir-request:{uuid.uuid4().hex}"
        elif not binding_sha256:
            raise ValueError("Missing activation request binding.")
        else:
            item["binding_sha256"] = binding_sha256
            if previous_start is not None:
                item["previous_start"] = previous_start
        self.record["requests"].append(item)
        write_json_atomic(self.path, self.record)
        return item.get("tag")

    def verified_activation(self, approved, digest):
        """Accept the prior timestamp only for an already-running, otherwise identical request."""
        for path in self.directory.glob("*.json"):
            try:
                receipt = native.read_json(path)
            except (ValueError, OSError):
                continue
            if (not isinstance(receipt, dict) or receipt.get("outcome") not in {"verified", "reconciled"}
                    or receipt.get("case") != self.record["case"]
                    or not isinstance(receipt.get("observed"), dict)
                    or receipt["observed"].get(approved["hunt_id"]) != "RUNNING"):
                continue
            for item in receipt.get("requests") or []:
                if (isinstance(item, dict) and item.get("action") == "activate" and item.get("hunt_id") == approved["hunt_id"]
                        and item.get("identity_sha256") == digest and "previous_start" in item
                        and sha256_json({**approved, "last_start": item["previous_start"]}) == digest):
                    return True
        return False

    @staticmethod
    def match_tag(api, tag):
        return {row["hunt_id"] for row in native.query_hunts(api)
                if tag in native.hunt_tags(row) and row.get("hunt_id")}

    def _bind_id(self, item, hunt_id):
        item["hunt_id"] = hunt_id
        if "member_index" in item:
            self.record["members"][item["member_index"]]["hunt_id"] = hunt_id

    def returned(self, hunt_id):
        item = self.record["requests"][-1]
        self._bind_id(item, hunt_id)
        item["returned_at"] = now_utc()
        write_json_atomic(self.path, self.record)

    def observed(self, api, hunt_id, state):
        if collection.submission_authority(api) != self.record["authority"]:
            raise RuntimeError("Server or organization changed during readback.")
        timestamp = now_utc()
        self.record["observed_at"] = timestamp
        self.record.setdefault("observed", {})[hunt_id] = state
        self.record.setdefault("observed_at_by_id", {})[hunt_id] = timestamp
        write_json_atomic(self.path, self.record)

    def _archive(self, outcome):
        self.record.update(outcome=outcome, finished_at=now_utc())
        write_json_atomic(self.path, self.record)
        self.path.replace(self.directory / f"{self.record['id']}.json")

    def _reconcile(self, client, org, cause):
        # Even if one read fails, try all other known IDs. Never infer ownership
        # from an artifact, description or a near match after a lost reply.
        from vraptor.hunt import activation
        record = self.record
        all_items = record["members"] + record["requests"]
        ids = {item["hunt_id"] for item in all_items if item.get("hunt_id")}
        observed = {}
        timestamps = {}
        unverified = set()
        record.pop("reconciliation_error", None)
        try:
            with collection.VeloApiClient(client, org_id=org) as api:
                if collection.submission_authority(api) != record["authority"]:
                    raise RuntimeError("Server or organization changed")
                for item in record["requests"]:
                    if not item["hunt_id"] and item.get("tag"):
                        try:
                            matches = self.match_tag(api, item["tag"])
                        except Exception:
                            continue
                        ids.update(matches)
                        if len(matches) == 1:
                            self._bind_id(item, next(iter(matches)))
                for hunt_id in sorted(ids):
                    try:
                        row = native.query_single_hunt(api, hunt_id)
                        if row and row.get("hunt_id") == hunt_id:
                            observed[hunt_id] = native.normalize_hunt_state(row.get("state"))
                            timestamps[hunt_id] = now_utc()
                            classification, _, _ = native.classify_hunt_candidate(
                                row, record["case"], parameters_compatible=True,
                            )
                            if classification != native.HUNT_CANDIDATE_EXACT_CASE:
                                unverified.add(hunt_id)
                            for item in all_items:
                                if item["hunt_id"] != hunt_id:
                                    continue
                                if item.get("action") == "create":
                                    activation.validate_creation(row, record["case"], item, recovery=True)
                                if item.get("binding_sha256") and item["binding_sha256"] != activation.binding(row):
                                    unverified.add(hunt_id)
                    except Exception:
                        unverified.add(hunt_id)
        except Exception as error:
            record["reconciliation_error"] = type(error).__name__
        known = {"PAUSED", "RUNNING", "STOPPED", "FINISHED", "COMPLETED"}
        unverified.update(hunt_id for hunt_id in ids if observed.get(hunt_id) not in known)
        pending = bool(unverified) or any(
            not item["hunt_id"]
            or (item["action"] == "activate" and observed.get(item["hunt_id"]) == "PAUSED")
            for item in record["requests"]
        )
        record.update(observed_at=now_utc(), observed_at_by_id=timestamps,
                      observed={key: observed.get(key, "unknown") for key in sorted(ids)},
                      unverified_ids=sorted(unverified))
        if pending:
            write_json_atomic(self.path, record)
        else:
            self._archive("reconciled")
        return {
            "action": "reconciliation_required" if pending else "submission_reconciled",
            "status": "incomplete", "cause": cause, "submission": record,
            "submission_file": str(self.path if pending else self.directory / f"{record['id']}.json"),
            "human_summary": "Submission interrupted. Inspect all member states before any further action.",
        }

    def run(self, client, org, execute):
        with analysis_writer_lock(self.directory, busy_error=RuntimeError("A hunt submission is in progress.")):
            if self.path.exists():
                previous = native.read_json(self.path)
                if (previous.get("case") != self.record["case"] or not previous.get("requests")
                        or uuid.UUID(previous["id"]).hex != previous["id"]):
                    raise RuntimeError("Invalid pending hunt receipt. Inspect it before further submission.")
                self.record = previous
                return self._reconcile(client, org, "interrupted_submission")
            try:
                payload = execute(self)
            except Exception as error:
                if not self.path.exists():
                    raise
                return self._reconcile(client, org, type(error).__name__)
            if self.path.exists():
                if payload.get("status") == "incomplete":
                    return self._reconcile(client, org, payload["action"])
                self._archive("verified")
                payload["submission_file"] = str(self.directory / f"{self.record['id']}.json")
            return payload
