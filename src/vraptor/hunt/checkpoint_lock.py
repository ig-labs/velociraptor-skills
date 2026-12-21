"""Coordinate writers of the canonical hunt checkpoint and its reports."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
from functools import wraps
import os
from pathlib import Path


class HuntPublicationBusy(RuntimeError):
    """Another process owns this hunt while reading, updating or publishing."""


@contextmanager
def analysis_writer_lock(directory: Path, *, busy_error: RuntimeError | None = None):
    """Claim the stable output directory inode across atomic replacements."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise (busy_error or RuntimeError(f"Another analysis writer is using this directory: {directory}")) from exc
        yield
    finally:
        os.close(descriptor)


def hunt_lock(hunt_root: Path):
    return analysis_writer_lock(hunt_root, busy_error=HuntPublicationBusy(
        f"Another publisher is using hunt {Path(hunt_root).name}."
    ))


def locked_hunt_writer(function):
    """Hold the lock across inventory, model work, final verification and cleanup."""
    @wraps(function)
    def guarded(*args, hunt_root, **kwargs):
        with hunt_lock(hunt_root):
            return function(*args, hunt_root=hunt_root, **kwargs)
    return guarded
