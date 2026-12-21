"""Private, immutable JSON evidence packets for reassessing selected triage flags."""

from __future__ import annotations

import json
import os
import re
import stat
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from vraptor.common.hashing import sha256_bytes, sha256_json


SCHEMA_VERSION = 1
_ITEM_ID = re.compile(r"[0-9a-f]{64}")
_FIELDS = {"schema_version", "scope", "ref", "kind", "notes", "evidence", "question"}


def _encoded_body(body: dict) -> bytes:
    if set(body) != _FIELDS or type(body["schema_version"]) is not int or body["schema_version"] != SCHEMA_VERSION:
        raise ValueError("Unknown flagged item schema")
    if body["kind"] not in ("SUSPICIOUS", "POTENTIAL_GOLDEN"):
        raise ValueError("Invalid flagged item kind")
    if not isinstance(body["scope"], dict) or not body["scope"] or not isinstance(body["evidence"], dict):
        raise ValueError("Expected flagged item scope and evidence objects")
    for field in ("ref", "notes"):
        if not isinstance(body[field], str) or not body[field].strip():
            raise ValueError(f"Expected flagged item {field}")
    if not isinstance(body["question"], str):
        raise ValueError("Expected a flagged item question string")
    return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key in flagged item JSON")
        result[key] = value
    return result


@contextmanager
def _directory_handle(directory: Path) -> Iterator[int]:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _read(descriptor: int, item_id: str) -> dict:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(f"{item_id}.json", flags, dir_fd=descriptor)
    with os.fdopen(fd, "r", encoding="utf-8") as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular flagged item file")
        record = json.load(source, object_pairs_hook=_unique_keys)
    if not isinstance(record, dict) or record.pop("item_id", None) != item_id:
        raise ValueError("Flagged item identity does not match its filename")
    if sha256_bytes(_encoded_body(record)) != item_id:
        raise ValueError("Flagged item contents do not match its identity")
    return {"item_id": item_id, **record}


def save_item(
    directory: Path, *, scope: dict, ref: str, kind: str, notes: str, evidence: dict, question: str,
) -> str:
    """Publish a complete flagged input before assessment, reusing an identical packet."""
    body = dict(schema_version=SCHEMA_VERSION, scope=scope, ref=ref, kind=kind,
                notes=notes, evidence=evidence, question=question)
    encoded = _encoded_body(body)
    snapshot = json.loads(encoded)
    if snapshot != body:
        raise ValueError("Flagged item contains values that cannot round-trip through JSON")
    item_id = sha256_bytes(encoded)
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _directory_handle(directory) as descriptor:
        try:
            _read(descriptor, item_id)
            return item_id
        except FileNotFoundError:
            pass
        temporary = f".{uuid.uuid4().hex}.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=descriptor)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                # Serialize from the same snapshot used for the ID.
                json.dump({"item_id": item_id, **snapshot}, stream, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            # Two writers may publish the same ID. Link only if absent; never replace evidence.
            try:
                os.link(temporary, f"{item_id}.json", src_dir_fd=descriptor, dst_dir_fd=descriptor)
            except FileExistsError:
                _read(descriptor, item_id)
            os.fsync(descriptor)
        finally:
            os.unlink(temporary, dir_fd=descriptor)
    return item_id


def load_item(directory: Path, item_id: str) -> dict:
    """Load a selected item and verify its content and source binding."""
    if not isinstance(item_id, str) or not _ITEM_ID.fullmatch(item_id):
        raise ValueError("Expected a 64-character lowercase flagged item ID")
    with _directory_handle(Path(directory)) as descriptor:
        return _read(descriptor, item_id)


def _stack_origin(item: dict) -> str:
    """Bind a richer version to the original aggregate and source-specific flag."""
    group = item["evidence"]["group"]
    return sha256_json({
        "scope": {k: v for k, v in item["scope"].items() if k != "triage_item_id"},
        **{key: item[key] for key in ("kind", "ref", "notes", "question")},
        "aggregate": item["evidence"]["aggregate"],
        # A drill-down can establish the distinct host count from client IDs.
        "group": {k: v for k, v in group.items() if k not in {
            "host_count", "host_denominator", "host_prevalence_percent",
        }},
    })


def list_items(directory: Path) -> list[dict]:
    """List selection metadata, preferring verified enrichments of a stack aggregate."""
    directory = Path(directory)
    if not directory.exists() and not directory.is_symlink():
        return []
    with _directory_handle(directory) as descriptor:
        summaries = []
        stack_bases = {}
        stack_links = []
        for name in sorted(os.listdir(descriptor)):
            item_id = name.removesuffix(".json")
            if name.endswith(".json") and _ITEM_ID.fullmatch(item_id):
                item = _read(descriptor, item_id)
                summaries.append({key: item[key] for key in ("item_id", "kind", "ref", "scope", "notes", "question")})
                scope, evidence = item["scope"], item["evidence"]
                if (scope.get("workflow") == "generic-stack" and isinstance(evidence.get("aggregate"), dict)
                        and isinstance(evidence.get("group"), dict)):
                    if "triage_item_id" in scope:
                        parent = scope["triage_item_id"]
                        if isinstance(parent, str) and _ITEM_ID.fullmatch(parent):
                            stack_links.append((parent, _stack_origin(item)))
                    elif not (evidence.get("source_rows") or evidence.get("impacted_machines")
                              or evidence.get("rows_exhaustive")):
                        stack_bases[item_id] = _stack_origin(item)
    superseded = {parent for parent, origin in stack_links if stack_bases.get(parent) == origin}
    return [summary for summary in summaries if summary["item_id"] not in superseded]
