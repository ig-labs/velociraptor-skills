"""Capture native sparse triage batches for independent, offline source selection."""
from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import threading
import uuid
from collections.abc import Iterable
from pathlib import Path

from vraptor import settings
from vraptor.analyze import triage, triage_mode
from vraptor.common.atomic_io import write_json_atomic
from vraptor.common.hashing import canonical_json, sha256_bytes, sha256_json

ENV_KEY = "AI_SKILLS_SHADOW_CAPTURE_DIR"
SCHEMA = "native-triage-shadow-v1"
OP_ID = re.compile(r"op-v1-[a-f0-9]{16}")
DIGEST = re.compile(r"[a-f0-9]{64}")


class CaptureError(RuntimeError):
    """The requested native capture could not account for its evidence."""


def _configured_path() -> str:
    snapshot = settings.current()
    environment = snapshot.environment if snapshot is not None else os.environ
    return environment.get(ENV_KEY, "").strip()


def enabled() -> bool:
    return bool(_configured_path()) and triage_mode.enabled()


def capability(artifact: str, scope: str) -> str:
    if scope not in {"flow", "hunt"}:
        raise ValueError("Unknown triage capture scope")
    family = "autoruns" if triage.artifact_allows_golden(artifact) else (
        "detectraptor" if artifact.lower().startswith("detectraptor.") else "generic"
    )
    return f"{family}-{scope}"


def _private_subdir(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    attrs = path.lstat()
    if not stat.S_ISDIR(attrs.st_mode) or attrs.st_mode & 0o077 or attrs.st_uid != os.geteuid():
        raise CaptureError(f"Expected private capture directory: {path}")


def read_bytes(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CaptureError("Expected a regular capture file")
        return handle.read()


def _publish(path: Path, body: bytes) -> None:
    """Link a complete receipt only once, allowing an identical concurrent writer."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".capture-")
    temporary = Path(temp)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if read_bytes(path) != body:
                raise CaptureError("A native capture identity already has a different outcome")
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


class OperationCapture:
    def __init__(self, root: Path, operation_id: str, command: str):
        if not OP_ID.fullmatch(operation_id):
            raise CaptureError("Invalid native capture operation ID")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root.is_symlink() or not root.is_dir():
            raise CaptureError("Expected native capture root directory")
        _private_subdir(root / "batches")
        _private_subdir(root / "operations")
        self.root = root
        self.operation_id = operation_id
        self.command = command
        self.files: dict[str, str] = {}
        self.lock = threading.RLock()
        self.closed = False
        self.failed = False
        self.path = root / "operations" / f"{operation_id}.json"
        _publish(self.path, (canonical_json(self._manifest("running")) + "\n").encode("ascii"))

    def _manifest(self, status):
        return {"schema": SCHEMA, "operation_id": self.operation_id, "command": self.command,
                "status": status, "batch_files": self.files}

    def write(self, record: dict) -> str:
        locator = [record[key] for key in ("capability", "artifact", "profile", "source", "chunk_id")]
        batch_id = sha256_json(locator)
        data = (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
        with self.lock:
            if self.closed:
                raise CaptureError("Cannot add a batch to a sealed capture operation")
            _publish(self.root / "batches" / f"{batch_id}.json", data)
            self.files[batch_id] = sha256_bytes(data)
        return batch_id

    def finish(self, *, status: str) -> None:
        with self.lock:
            if not self.closed:
                write_json_atomic(self.path, self._manifest("capture_failed" if self.failed else status))
                self.closed = True
                if self.failed and status == "complete":
                    raise CaptureError("A requested native shadow batch could not be captured")


def start_operation(operation_id: str, command: str, *, force: bool = False) -> OperationCapture | None:
    directory = _configured_path()
    if not directory or not triage_mode.enabled():
        return None
    if not force and command not in {"analyze", "hunt.analyze", "collect.analyze"}:
        return None
    return OperationCapture(Path(directory).expanduser().absolute(), operation_id, command)


def write_batch(*, capability: str, artifact: str, profile: str, source: dict, chunk_id: str,
                question: str, rows: Iterable[dict], status: str, response: str | None = None,
                allow_golden: bool = False) -> str | None:
    """Commit the terminal result for this original operation, chunk and native row set."""
    if not enabled():
        return None
    from vraptor.logging import operations

    session = operations.current_session()
    if session is None:
        # Embedded callers without a command lifecycle attest only the single observed batch.
        op = start_operation(f"op-v1-{uuid.uuid4().hex[:16]}", "embedded", force=True)
    else:
        op = session.shadow_capture_for_write()
    try:
        if op is None:
            raise CaptureError("Missing native capture operation")
        if status not in {"accepted", "failed", "unavailable"}:
            raise ValueError("Unknown native capture state")
        snapshot = list(rows)
        if status == "unavailable":
            if snapshot or not source.get("unavailable_reason"):
                raise ValueError("Unavailable capture requires an explained scope and no rows")
        elif not snapshot:
            raise ValueError("Native triage batch has no source rows")
        refs = [row["ref"] for row in snapshot]
        if len(set(refs)) != len(refs) or any(not isinstance(ref, str) or not ref.strip() for ref in refs):
            raise ValueError("Native capture requires unique string row references")
        record = {"capability": capability, "artifact": artifact, "profile": profile,
                  "source": dict(source, operation_id=op.operation_id), "chunk_id": chunk_id,
                  "question": question, "rows": snapshot, "rows_sha256": sha256_json(snapshot),
                  "contract": triage.TRIAGE_CONTRACT, "allow_golden": allow_golden, "status": status}
        if status == "accepted":
            if not isinstance(response, str):
                raise ValueError("Missing accepted native triage response")
            triage.parse_flags(response, refs, allow_golden=allow_golden)
            record["response"] = response
        elif response is not None:
            raise ValueError("Failed or unavailable capture cannot have an accepted response")
        return op.write(record)
    except Exception as exc:
        if op is not None:
            op.failed = True
        raise CaptureError(f"Cannot record native triage capture: {exc}") from exc
    finally:
        if session is None and op is not None:
            op.finish(status="observed")
