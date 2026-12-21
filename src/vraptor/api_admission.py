"""Workstation-local admission for expensive result streams.

One kernel lease per waiting or active reader. Only short queue transitions
are serialized. No lock on a status read and no server or case data on disk.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import re
import stat
import threading
import time
from uuid import uuid4

from .common.atomic_io import write_json_atomic


_RESULT_SOURCE = re.compile(r"\b(?:hunt_results|flow_results|source)\s*\(", re.I)
_RETRY_DELAYS = (2, 5, 15, 30)
_RECOVERY_WAIT_SECONDS = 90
_POLL_SECONDS = 0.2


def bulk_query(vql: str) -> bool:
    """Classify by source, even for named or nested result queries."""
    return bool(_RESULT_SOURCE.search(vql))


@dataclass
class Admission:
    queue_ms: float = 0
    probe: bool = False
    transport_failed: bool = False
    complete: bool = False


def _directory(server_identity: str) -> Path:
    root = Path(os.environ.get("XDG_CACHE_HOME") or "~/.cache").expanduser()
    if not root.is_absolute():
        root = Path.home() / ".cache"
    key = hashlib.sha256(server_identity.encode()).hexdigest()
    directory = root / "vraptor" / "readers" / key
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("API admission directory must be private to the current user")
    return directory


@contextmanager
def _guard(directory: Path):
    """The directory lock covers only ticket registration and health updates."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _members(directory: Path):
    active, pending = [], []
    for path in directory.glob("*.lease"):
        # An unlocked ticket belonged to an interrupted process. The kernel
        # releases the lock on exit, independent of timestamps and PID reuse.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                phase, order, org, limit, _, _ = path.name.split(".")
                (active if phase == "active" else pending).append((org, int(order), int(limit), path))
            else:
                path.unlink()
        finally:
            os.close(fd)
    return active, pending


def _state(directory: Path) -> dict:
    try:
        return json.loads((directory / "health.json").read_text())
    except FileNotFoundError:
        return {}


def _admit(ticket: Path, admission: Admission, state: dict, now: float) -> Path | None:
    active, pending = _members(ticket.parent)
    limit = min(member[2] for member in active + pending)
    # Time is monotonic and shared by local processes. Ignore an old boot's
    # stale cooldown. The first reader after a failure owns the only probe.
    delay = state.get("after", 0) - now
    if 0 < delay <= max(_RETRY_DELAYS) * 1.25 or len(active) >= min(limit, state.get("capacity", limit)):
        return None
    turns = state.get("turns", {})
    org, _, _, winner = min(pending, key=lambda item: (turns.get(item[0], 0), item[1]))
    if ticket != winner:
        return None
    if len(pending) > 1 or turns:
        # Round-robin between waiting organizations, FIFO within one org.
        turns[org] = now
        state["turns"] = {o: turns[o] for o, _, _, p in pending if p != ticket and o in turns}
        write_json_atomic(ticket.parent / "health.json", state)
    admission.probe = bool(state.get("failures"))
    return ticket.rename(ticket.with_name("active." + ticket.name.split(".", 1)[1]))


def _finish(directory: Path, admission: Admission, limit: int) -> None:
    state = _state(directory)
    if admission.transport_failed:
        failures = min(len(_RETRY_DELAYS), state.get("failures", 0) + 1)
        delay = _RETRY_DELAYS[failures - 1] * random.uniform(1.0, 1.25)
        state.update(failures=failures, capacity=1, after=time.monotonic() + delay)
    elif admission.complete and (admission.probe or ("capacity" in state and not state.get("failures"))):
        # A reader already in flight when another failed cannot clear that outage.
        state.pop("failures", None)
        state.pop("after", None)
        capacity = state.get("capacity", 1) + 1
        if capacity >= limit:
            state.pop("capacity", None)
        else:
            state["capacity"] = capacity
    else:
        return
    write_json_atomic(directory / "health.json", state)


_local = threading.local()


@contextmanager
def admit(server_identity: str, org_id: str, limit: int, *, timeout: float = 0, waiting=None):
    """Hold a reader through stream exhaustion, consumer close or exception."""
    admission = Admission()
    if not server_identity:
        yield admission
        return
    directory = _directory(server_identity)
    # A second iterator on the same thread cannot wait for its own suspended
    # producer. Fail before dispatch instead of silently exceeding capacity.
    held = _local.held = getattr(_local, "held", set())
    key = (os.getpid(), directory)
    if key in held:
        raise RuntimeError("Close the active bulk result stream before opening another on this thread")
    start = time.monotonic()
    org = hashlib.sha256(org_id.encode()).hexdigest()
    ticket = directory / f"waiting.{time.monotonic_ns()}.{org}.{limit}.{uuid4().hex}.lease"
    with _guard(directory):
        fd = os.open(ticket, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            ticket.unlink(missing_ok=True)
            raise
    held.add(key)
    try:
        recovery_deadline = None
        announced = False
        while True:
            with _guard(directory):
                now = time.monotonic()
                if timeout > 0 and now - start >= timeout:
                    raise TimeoutError("Velociraptor bulk read admission timed out")
                state = _state(directory)
                if not state.get("failures"):
                    recovery_deadline = None
                elif recovery_deadline is None:
                    recovery_deadline = now + _RECOVERY_WAIT_SECONDS
                elif now >= recovery_deadline:
                    raise TimeoutError("Velociraptor bulk read recovery budget exhausted")
                selected = _admit(ticket, admission, state, now)
                if selected:
                    ticket = selected
                    break
            if waiting is not None and not announced:
                waiting()
                announced = True
            delay = _POLL_SECONDS * random.uniform(0.8, 1.2)
            time.sleep(min(delay, timeout - (now - start)) if timeout > 0 else delay)
        admission.queue_ms = (time.monotonic() - start) * 1000
        yield admission
    finally:
        held.discard(key)
        try:
            with _guard(directory):
                ticket.unlink(missing_ok=True)
                if admission.transport_failed or admission.complete:
                    _finish(directory, admission, limit)
        finally:
            os.close(fd)
