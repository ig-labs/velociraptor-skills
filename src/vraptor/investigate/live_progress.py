"""Best-effort console progress from the same host workers that own the evidence."""
from __future__ import annotations

from contextlib import contextmanager, suppress
import sys
from threading import Lock
from time import monotonic
from typing import NamedTuple

from vraptor.analyze import flow

_RUNNING, _ENDED = 1, 2


class Counts(NamedTuple):
    # The worker boundary carries only fixed-size integers. No evidence,
    # paths, prompts, provider diagnostics or free-form messages cross it.
    stage: int = 0
    total: int = 0
    reused: int = 0
    queued: int = 0
    terminal: int = 0
    errors: int = 0
    accepted: int = 0
    failed: int = 0
    provisional: int = 0
    running: int = 0
    finished: int = 0


class Slots:
    """One latest snapshot per action. A slow terminal cannot back up workers."""

    def __init__(self, ctx, keys):
        self.width = len(Counts())
        self.offsets = {key: i * self.width for i, key in enumerate(keys)}
        self.values = ctx.RawArray("q", self.width * len(self.offsets))
        self.lock = ctx.Lock()

    def __call__(self, key, counts):
        start = self.offsets[key]
        if self.lock.acquire(False):
            try:
                self.values[start:start + self.width] = counts
            finally:
                self.lock.release()

    def poll(self, display, pending):
        # Never wait for a dead worker or hold the lock across terminal I/O.
        if self.lock.acquire(False):
            try:
                data = self.values[:]
            finally:
                self.lock.release()
            for group in pending:
                for job in group:
                    key = job["key"]
                    start = self.offsets[key]
                    if data[start]:
                        display(key, Counts(*data[start:start + self.width]))


class Display:
    """Only the foreground process renders, including during inline redirection."""

    def __init__(self, jobs):
        self.clients = {job["key"]: job["inputs"]["client_id"] for group in jobs for job in group}
        self.stream = sys.stderr
        self.last = {}

    def __call__(self, key, counts):
        now = monotonic()
        if self.stream is None:
            return
        old, at = self.last.get(key, (Counts(), float("-inf")))
        unchanged = old._replace(stage=counts.stage) == counts
        if unchanged and (counts.stage == _ENDED or now - at < 20):
            return
        milestone = any(bool(n) and not o for n, o in (
            (counts.total, old.total), (counts.terminal, old.terminal), (counts.errors, old.errors),
            (counts.accepted, old.accepted), (counts.failed, old.failed), (counts.provisional, old.provisional)))
        if counts.stage == _RUNNING and now - at < 1 and not milestone:
            return
        self.last[key] = counts, now
        client = "".join(c if c.isprintable() else " " for c in self.clients[key])
        parts = [client]
        if counts.total:
            parts.append(f"Collection {counts.terminal}/{counts.total} terminal, {counts.errors} failed")
            if counts.reused or counts.queued:
                parts.append(f"{counts.reused} reused, {counts.queued} queued")
            parts.append(f"Analysis {counts.accepted}/{counts.total} accepted, {counts.failed} failed")
            parts.append(f"Provisional findings {counts.provisional}")
        else:
            parts.append("Checking host evidence")
        if counts.running or counts.finished:
            parts.append(f"Tasks {counts.running} active, {counts.finished} finished")
        try:
            print("  |  ".join(parts), file=self.stream, flush=True)
        except Exception:
            # A disconnected operator terminal must not affect the host worker.
            self.stream = None


@contextmanager
def observe(key, publish):
    """Aggregate native queue, flow observation and accepted analysis events per action."""
    from vraptor.analyze import command

    lock = Lock()
    counts = Counts(stage=_RUNNING)
    failures = set()

    def number(value):
        if type(value) is not int or not 0 <= value < 2**63:
            raise ValueError("Invalid progress count")
        return value

    def update(event):
        nonlocal counts
        # Telemetry is optional. A broken channel cannot turn an acknowledged
        # submission or a complete receipt into a worker failure.
        with lock, suppress(Exception):
            phase = event.get("phase")
            if phase == "preflight":
                counts = counts._replace(total=number(event["total"]))
            elif phase == "checking-existing" and event.get("status") == "reused":
                counts = counts._replace(reused=counts.reused + 1)
            elif phase == "queue" and event.get("status") == "queued":
                counts = counts._replace(queued=counts.queued + 1)
            elif phase == "host_inventory":
                states = [flow.classify_flow(item.get("flow_state")) for item in event["artifacts"]]
                errors = states.count(flow.FLOW_FAILED_TERMINAL)
                failures.clear()
                failures.update(event.get("failed", []))
                counts = counts._replace(total=max(counts.total, len(states)), errors=errors,
                                         terminal=errors + states.count(flow.FLOW_SUCCESSFUL_TERMINAL),
                                         failed=len(failures))
            elif phase == "scheduler":
                work = event["scheduler"]
                counts = counts._replace(running=number(work["active"]), finished=number(work["completed"]))
            elif phase == "artifact_complete" and event.get("status") == "failed":
                failures.add(event["artifact"])
                counts = counts._replace(failed=len(failures))
            elif phase in {"analysis", "artifact_complete"} and "accepted_artifacts" in event:
                accepted = event["accepted_artifacts"]
                failures.difference_update(accepted)
                counts = counts._replace(accepted=len(accepted), failed=len(failures),
                                         provisional=sum(max(number(r.get("finding_count", 0)),
                                                             len(r.get("findings") or []))
                                                         for r in accepted.values()))
            else:
                return
            publish(key, counts)

    token = command.host_observer.set(update)
    try:
        with suppress(Exception):
            publish(key, counts)
        yield
    finally:
        command.host_observer.reset(token)
        with suppress(Exception):
            publish(key, counts._replace(stage=_ENDED))
