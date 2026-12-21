"""Durable investigation run store: run record, append-only events, leads and questions.

Operator grants, their uses and the run's locks live in a separate ledger outside the case root, so
a driver that may write case files can neither write authority nor break mutual exclusion.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from typing import Any, Iterator

from vraptor import case_layout
from vraptor.common import atomic_io

SCHEMA_VERSION = 1
RUN_ID_RE = re.compile(r"R\.\d{8}T\d{6}\.[0-9a-f]{8}")
RECORD_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# Lower case only: keys name files, and keys that differ only in case would share them on a
# case-insensitive volume.
KEY_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
RUN_STATUSES = {"open", "paused", "closed"}
# Run fields that gate authority: the ledger keeps the copy actions trust.
AUTHORITY_FIELDS = ("status", "scope", "budgets", "workflow")


class RunStoreError(RuntimeError):
    """A run store invariant was violated."""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"R.{stamp}.{secrets.token_hex(4)}"


def runs_dir(case_root: Path, engagement_id: str) -> Path:
    return case_layout.engagement_dir(Path(case_root), engagement_id) / "runs"


def _check_id(value: str, *, label: str) -> str:
    if not isinstance(value, str) or not RECORD_ID_RE.fullmatch(value):
        raise RunStoreError(f"Invalid {label}: {value!r}")
    return value


def check_key(value: str) -> str:
    if not isinstance(value, str) or not KEY_RE.fullmatch(value):
        raise RunStoreError(f"Invalid idempotency key {value!r}: use 1-128 lower-case letters, digits, "
                            "'.', '_' or '-', starting with a letter or digit")
    return value


def engagement_folder(case_root: Path, engagement_id: str) -> str:
    """The engagement as its folder is spelled on disk, so a case-insensitive volume yields one name.

    The ledger and the case log follow this name; a run record must name it.
    """
    engagement_id = case_layout.safe_component(engagement_id, label="engagement ID")
    try:
        names = os.listdir(case_root)
    except OSError:
        return engagement_id
    if engagement_id in names:
        return engagement_id
    matches = [name for name in names if name.casefold() == engagement_id.casefold()]
    return matches[0] if len(matches) == 1 else engagement_id


def read_run_record(path: Path) -> dict[str, Any]:
    """A run.json that is a regular file holding a run object; never blocks on a FIFO or device."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise RunStoreError(f"{path} cannot be read: {exc}") from None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise RunStoreError(f"{path} is not a regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            text = handle.read()
    finally:
        os.close(descriptor)
    try:
        record = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise RunStoreError(f"{path} is not valid JSON: {type(exc).__name__}") from None
    if not isinstance(record, dict):
        raise RunStoreError(f"{path} is not a run record")
    return record


def check_run_record(run: dict[str, Any], *, run_id: str, engagement_id: str) -> None:
    """One validity rule for opening and listing a run."""
    try:
        goal = run["goal_revisions"][-1]["text"]
        valid = (run.get("schema_version") == SCHEMA_VERSION and run.get("run_id") == run_id
                 and run.get("engagement_id") == engagement_id and run.get("status") in RUN_STATUSES
                 and isinstance(run.get("created_at"), str) and isinstance(goal, str)
                 and isinstance(run.get("scope"), dict))
    except (KeyError, IndexError, TypeError):
        valid = False
    if not valid:
        # The ledger and the case log follow the folder; actions follow run.json. They must agree.
        raise RunStoreError(f"Run {run_id} has an unsupported or mismatched record")


def authority_root() -> Path:
    """The grant ledger root: vraptor's user state folder, never a case root."""
    configured = os.environ.get("XDG_STATE_HOME", "")
    root = Path(configured).expanduser() if configured else Path.home() / ".local" / "state"
    if not root.is_absolute():
        root = Path.home() / ".local" / "state"
    return root / "vraptor" / "authority"


class GrantLedger:
    """Operator grants, grant uses and lock files for one run, under ``authority_root()``.

    The run folder may be writable by the driver (an agent sandbox that writes case files);
    this ledger must not be. A use is reserved for an idempotency key before its remote request,
    released only when the store proves that nothing was submitted, and final once spent.
    """

    def __init__(self, engagement_id: str, run_id: str):
        self.root = (authority_root() / case_layout.safe_component(engagement_id, label="engagement ID")
                     / case_layout.safe_component(run_id, label="run ID"))

    def lock_path(self, name: str) -> Path:
        """A lock file in the ledger folder (``run.lock``, ``keys/<key>.lock``), created private."""
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        for folder in {self.root, path.parent}:
            os.chmod(folder, 0o700)
        return path

    @contextmanager
    def _locked(self) -> Iterator[None]:
        descriptor = os.open(self.lock_path(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def _read(self, name: str) -> dict[str, Any]:
        path = self.root / name
        records = json.loads(path.read_text()) if path.is_file() else {}
        if not isinstance(records, dict):
            raise RunStoreError(f"Grant ledger {name} is not a JSON object")
        return records

    def grants(self) -> dict[str, Any]:
        return self._read("grants.json")

    def uses(self) -> dict[str, Any]:
        return self._read("uses.json")

    def put_grant(self, grant: dict[str, Any]) -> None:
        with self._locked():
            records = self.grants()
            records[_check_id(grant["grant_id"], label="grant ID")] = grant
            atomic_io.write_json_atomic(self.root / "grants.json", records, sort_keys=True)

    def reserve(self, key: str, *, grant_id: str, action: str, input_sha256: str,
                max_remote_actions: int | None = None, baseline: dict[str, Any] | None = None,
                recovery_inputs: dict[str, Any] | None = None, retry_of: str = "") -> None:
        """Reserve one use of ``grant_id`` for ``key``, re-checking the bounds under the ledger lock."""
        with self._locked():
            records = self.uses()
            held = records.get(check_key(key))
            if held is not None and held.get("status") != "released":
                raise RunStoreError(f"Key {key} already holds a grant use ({held.get('status')})")
            grant = self.grants().get(grant_id) or {}
            live = [use for use in records.values() if use.get("status") != "released"]
            if retry_of:
                # Only the pre-approved, one-shot replacement child can follow a spent baseline.
                parent = records.get(retry_of, {})
                job = self._read("automation.json").get("jobs", {}).get(retry_of, {})
                if (held or key != retry_of + "-retry" or action != "host_analysis"
                        or parent.get("status") != "spent" or parent.get("action") != action
                        or parent.get("grant_id") != grant_id or parent.get("input_sha256") != input_sha256
                        or not baseline or parent.get("baseline") != baseline
                        or job.get("retry_grant_id") != grant_id or job.get("automatic_retry", {}).get("key") != key):
                    raise RunStoreError("Invalid or previously attempted baseline replacement")
            elif grant.get("max_uses") is not None and sum(
                    use.get("grant_id") == grant_id for use in live) >= grant["max_uses"]:
                raise RunStoreError(f"Grant {grant_id} has no uses left")
            if max_remote_actions is not None and len(live) >= max_remote_actions:
                raise RunStoreError("The run's remote action budget is used up")
            records[key] = {"key": key, "grant_id": grant_id, "action": action,
                            "input_sha256": input_sha256, "status": "reserved", "at": now_utc(),
                            **({"retry_of": retry_of} if retry_of else {}),
                            **({"baseline": baseline} if baseline else {}),
                            **({"recovery_inputs": recovery_inputs} if recovery_inputs else {})}
            atomic_io.write_json_atomic(self.root / "uses.json", records, sort_keys=True)

    def settle(self, key: str, status: str, *, artifact_flows=None) -> None:
        """``released`` when nothing was submitted; ``spent`` once the action completed. Spent is final."""
        if status not in {"released", "spent"}:
            raise RunStoreError(f"Invalid grant use status {status!r}")
        with self._locked():
            records = self.uses()
            current = (records.get(check_key(key)) or {}).get("status")
            if current == "spent" and status == "released":
                raise RunStoreError(f"Key {key} completed: its spent grant use cannot be released")
            if key in records and current != status:
                records[key] = {**records[key], "status": status, "settled_at": now_utc()}
                if artifact_flows:
                    records[key]["artifact_flows"] = artifact_flows
                records[key].pop("recovery_inputs", None)
                atomic_io.write_json_atomic(self.root / "uses.json", records, sort_keys=True)

    def use(self, key: str) -> dict[str, Any] | None:
        return self.uses().get(key)

    def run_state(self) -> dict[str, Any]:
        """The authority copy of the run's status, scope and budgets; empty for a run older than it."""
        return self._read("run.json")

    def put_run_state(self, state: dict[str, Any]) -> None:
        with self._locked():
            current = self.run_state()
            if current.get("status") == "closed" and state.get("status") != "closed":
                raise RunStoreError("The run is closed; closing is final")
            atomic_io.write_json_atomic(self.root / "run.json", state, sort_keys=True)

    def started(self) -> dict[str, Any]:
        """Keys that started an action, with the input digest each is bound to."""
        return self._read("started.json")

    def start(self, key: str, *, action: str, input_sha256: str) -> None:
        with self._locked():
            records = self.started()
            held = records.get(check_key(key))
            if held is not None and held.get("input_sha256") != input_sha256:
                raise RunStoreError(f"Key {key} started an action with different inputs")
            if held is None:
                records[key] = {"action": action, "input_sha256": input_sha256, "at": now_utc()}
                atomic_io.write_json_atomic(self.root / "started.json", records, sort_keys=True)

    def use_count(self, grant_id: str | None = None) -> int:
        """Uses not proven unsubmitted, of one grant or of all grants."""
        return sum(1 for use in self.uses().values()
                   if use.get("status") != "released" and grant_id in (None, use.get("grant_id")))


class RunStore:
    """One run directory. All writes hold an exclusive flock on the ledger's ``run.lock``."""

    def __init__(self, root: Path):
        self._local = threading.local()
        self.root = Path(root)
        if not RUN_ID_RE.fullmatch(self.root.name):
            raise RunStoreError(f"Invalid run ID: {self.root.name!r}")
        # <case_root>/<engagement>/runs/<run_id>
        self.ledger = GrantLedger(self.root.parent.parent.name, self.root.name)

    # Construction -----------------------------------------------------------------

    @classmethod
    def create(
        cls,
        case_root: Path,
        engagement_id: str,
        *,
        goal: str,
        scope: dict[str, Any],
        skill_version: str,
        actor: str,
        budgets: dict[str, int] | None = None,
        closure_criteria: list[str] | None = None,
        workflow: dict[str, Any] | None = None,
        run_id: str | None = None,
    ) -> "RunStore":
        run_id = run_id or new_run_id()
        # The folder name is the engagement every reader checks run.json against.
        engagement_id = engagement_folder(case_root, engagement_id)
        parent = runs_dir(case_root, engagement_id)
        parent.mkdir(parents=True, exist_ok=True)
        root = parent / run_id
        store = cls(root)
        root.mkdir()
        (root / "intents").mkdir()
        (root / "receipts").mkdir()
        created = now_utc()
        run = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "engagement_id": engagement_id,
            "created_at": created,
            "status": "open",
            "goal_revisions": [{"revision": 1, "text": goal, "at": created, "actor": actor}],
            "scope": normalize_scope(scope),
            "skill_version": skill_version,
            "budgets": dict(budgets or {}),
            "workflow": workflow,
            "closure": {"criteria": list(closure_criteria or ["all_leads_closed_or_parked"])},
        }
        with store.writer():
            store._write("leads.json", {})
            store._write("questions.json", {})
            store.ledger.put_run_state({key: run[key] for key in AUTHORITY_FIELDS})
            if "max_model_tokens" in run["budgets"]:
                from vraptor.investigate import token_budget
                token_budget.initialize(store)
            store.append_event("run_created", actor, {"scope": run["scope"], "skill_version": skill_version})
            # Readers take no lock and treat run.json as the run's existence: publish it last.
            store._write("run.json", run)
        return store

    @classmethod
    def open(cls, case_root: Path, engagement_id: str, run_id: str) -> "RunStore":
        if not RUN_ID_RE.fullmatch(run_id):
            raise RunStoreError(f"Invalid run ID: {run_id!r}")
        engagement_id = engagement_folder(case_root, engagement_id)
        store = cls(runs_dir(case_root, engagement_id) / run_id)
        try:
            run = read_run_record(store.root / "run.json")
        except FileNotFoundError:
            raise RunStoreError(f"Run {run_id} does not exist") from None
        check_run_record(run, run_id=run_id, engagement_id=engagement_id)
        if not store.ledger.root.is_dir():
            # Every process must agree on the ledger, or they share no lock and no grant.
            raise RunStoreError(f"Run {run_id} has no grant ledger at {store.ledger.root}; run vraptor with the "
                                "same HOME and XDG_STATE_HOME that created the run")
        return store

    # Locking and records -------------------------------------------------------------

    @contextmanager
    def writer(self) -> Iterator[None]:
        """Serialize writers across threads and processes; re-entrant per instance.

        The lock file is in the grant ledger, so deleting files in the run folder cannot let two
        writers in. Lock order: key lock, then this lock, then the ledger's own lock.
        """
        depth = getattr(self._local, "depth", 0)
        if depth:
            self._local.depth = depth + 1
            try:
                yield
            finally:
                self._local.depth -= 1
            return
        descriptor = os.open(self.ledger.lock_path("run.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            self._local.depth = 1
            try:
                yield
            finally:
                self._local.depth = 0
        finally:
            os.close(descriptor)

    @contextmanager
    def key_lock(self, key: str) -> Iterator[bool]:
        """Hold one idempotency key for a whole execution; yields False while another holder runs it.

        The lock is a non-blocking flock in the grant ledger, so a crashed holder releases it and its
        intent can be reconciled, and deleting files in the run folder cannot let a second holder in.
        """
        descriptor = os.open(self.ledger.lock_path(f"keys/{check_key(key)}.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            yield True
        finally:
            os.close(descriptor)

    def _require_lock(self) -> None:
        if not getattr(self._local, "depth", 0):
            raise RunStoreError("Run store write without the writer lock")

    def _read(self, name: str) -> Any:
        return json.loads((self.root / name).read_text())

    def _write(self, name: str, payload: Any) -> None:
        self._require_lock()
        atomic_io.write_json_atomic(self.root / name, payload, sort_keys=True)

    def run(self) -> dict[str, Any]:
        """The run record, with status, scope and budgets from the ledger: run.json may be driver-writable."""
        run = self._read("run.json")
        run.update({"workflow": None, **self.ledger.run_state()})
        return run

    def leads(self) -> dict[str, Any]:
        return self._read("leads.json")

    def questions(self) -> dict[str, Any]:
        return self._read("questions.json")

    def grants(self) -> dict[str, Any]:
        return self.ledger.grants()

    def update_run(self, **fields: Any) -> dict[str, Any]:
        self._require_lock()
        run = self.run()
        run.update(fields)
        if run["status"] not in RUN_STATUSES:
            raise RunStoreError(f"Invalid run status {run['status']!r}")
        if any(key in fields for key in AUTHORITY_FIELDS):
            self.ledger.put_run_state({key: run[key] for key in AUTHORITY_FIELDS})
        self._write("run.json", run)
        return run

    def put_record(self, collection: str, record_id: str, record: dict[str, Any]) -> None:
        if collection not in {"leads.json", "questions.json"}:
            raise RunStoreError(f"Unknown record collection {collection}")
        _check_id(record_id, label="record ID")
        self._require_lock()
        records = self._read(collection)
        records[record_id] = record
        self._write(collection, records)

    # Events -------------------------------------------------------------------------------

    def events(self) -> list[dict[str, Any]]:
        path = self.root / "events.jsonl"
        if not path.exists():
            return []
        data = path.read_bytes()
        complete = data[: data.rfind(b"\n") + 1]
        return [json.loads(line) for line in complete.splitlines() if line.strip()]

    def append_event(self, event_type: str, actor: str, data: dict[str, Any]) -> dict[str, Any]:
        self._require_lock()
        path = self.root / "events.jsonl"
        repaired = 0
        if path.exists():
            raw = path.read_bytes()
            keep = raw.rfind(b"\n") + 1
            if keep != len(raw):
                repaired = len(raw) - keep
                with open(path, "r+b") as handle:
                    handle.truncate(keep)
                    handle.flush()
                    os.fsync(handle.fileno())
        events = self.events()
        seq = events[-1]["seq"] + 1 if events else 1
        if events and [event["seq"] for event in events] != list(range(1, seq)):
            raise RunStoreError("Event log sequence is not contiguous")
        records = []
        if repaired:
            records.append({"seq": seq, "at": now_utc(), "type": "event_log_repaired", "actor": "store",
                            "data": {"discarded_bytes": repaired}})
            seq += 1
        event = {"seq": seq, "at": now_utc(), "type": event_type, "actor": actor, "data": data}
        records.append(event)
        with open(path, "ab") as handle:
            for record in records:
                handle.write(json.dumps(record, sort_keys=True).encode() + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        return event

    # Intents and receipts ---------------------------------------------------------------

    def intent_path(self, key: str) -> Path:
        return self.root / "intents" / f"{check_key(key)}.json"

    def receipt_path(self, key: str) -> Path:
        return self.root / "receipts" / f"{check_key(key)}.json"

    def read_receipt(self, key: str) -> dict[str, Any] | None:
        path = self.receipt_path(key)
        return json.loads(path.read_text()) if path.is_file() else None

    def read_intent(self, key: str) -> dict[str, Any] | None:
        path = self.intent_path(key)
        return json.loads(path.read_text()) if path.is_file() else None

    def write_receipt(self, key: str, receipt: dict[str, Any]) -> None:
        self._require_lock()
        atomic_io.write_json_atomic(self.receipt_path(key), receipt, sort_keys=True)

    def write_intent(self, key: str, intent: dict[str, Any]) -> None:
        self._require_lock()
        atomic_io.write_json_atomic(self.intent_path(key), intent, sort_keys=True)

    def intents(self) -> list[dict[str, Any]]:
        return [json.loads(path.read_text()) for path in sorted((self.root / "intents").glob("*.json"))]

    def receipts(self) -> list[dict[str, Any]]:
        return [json.loads(path.read_text()) for path in sorted((self.root / "receipts").glob("*.json"))]

    def action_keys(self) -> set[str]:
        """Keys that started an action, running and failed ones included: what ``max_actions`` counts.

        The ledger records each started key, so deleting run files cannot lower the count.
        """
        keys = set(self.ledger.started())
        keys.update(str(event["data"].get("key")) for event in self.events() if event["type"] == "action_started")
        keys.update(path.stem for path in (self.root / "receipts").glob("*.json"))
        return keys


def normalize_scope(scope: dict[str, Any]) -> dict[str, Any]:
    allowed = {"server_identity", "org_id", "clients", "hunts"}
    unknown = set(scope) - allowed
    if unknown:
        raise RunStoreError(f"Unknown scope fields: {sorted(unknown)}")
    clients = []
    for client in scope.get("clients") or []:
        client_id = str(client.get("client_id") or "")
        if not re.fullmatch(r"C\.[0-9A-Fa-f]+", client_id) or not client.get("hostname"):
            raise RunStoreError("Scope clients need an exact client_id and hostname")
        clients.append({"client_id": client_id, "hostname": str(client["hostname"])})
    hunts = [str(hunt) for hunt in scope.get("hunts") or []]
    if any(not re.fullmatch(r"H\.[A-Za-z0-9]+", hunt) for hunt in hunts):
        raise RunStoreError("Scope hunts need exact hunt IDs")
    if not scope.get("server_identity") or not scope.get("org_id"):
        raise RunStoreError("Scope needs a server identity and organization")
    return {"server_identity": str(scope["server_identity"]), "org_id": str(scope["org_id"]),
            "clients": clients, "hunts": hunts}
