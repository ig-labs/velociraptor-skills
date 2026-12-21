"""Stable source-qualified evidence references for Velociraptor analysis."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from vraptor.common.atomic_io import write_json_atomic
from vraptor.common.hashing import canonical_json


REFERENCE_PROTOCOL = "source-row-v1"
_ALIAS_RE = re.compile(r"S([0-9]{4,})")
_REFERENCE_RE = re.compile(r"(S[0-9]{4,})-R([1-9][0-9]*)")


def normalize_response_references(text: str, available: Iterable[str]) -> tuple[str, int]:
    """Repair padding only when an existing source-qualified identity is unique."""
    token = re.compile(r"\bS([0-9]{1,20})-R([0-9]{1,20})\b")
    identities: dict[tuple[int, int], set[str]] = {}
    for ref in available:
        match = token.fullmatch(ref)
        if match:
            identities.setdefault((int(match[1]), int(match[2])), set()).add(ref)
    repairs = 0

    def replace(match):
        nonlocal repairs
        values = identities.get((int(match[1]), int(match[2])), set())
        if len(values) == 1 and match[0] not in values:
            repairs += 1
            return next(iter(values))
        return match[0]

    return token.sub(replace, text), repairs


def evidence_source_id(
    *,
    scope_type: str,
    scope_id: str,
    org_id: str,
    client_id: str,
    flow_id: str,
    artifact: str,
    source: str,
) -> str:
    """Return an immutable identity for one terminal result source."""
    identity = {
        "protocol": REFERENCE_PROTOCOL,
        "scope_type": str(scope_type),
        "scope_id": str(scope_id),
        "org_id": str(org_id),
        "client_id": str(client_id),
        "flow_id": str(flow_id),
        "artifact": str(artifact),
        "source": str(source),
    }
    digest = hashlib.sha256(canonical_json(identity, ensure_ascii=False).encode("utf-8")).hexdigest()
    return f"evidence-source-v1-{digest[:32]}"


def format_source_alias(number: int) -> str:
    if number <= 0:
        raise ValueError("source alias number must be positive")
    return f"S{number:04d}"


def parse_source_alias(value: str) -> int:
    match = _ALIAS_RE.fullmatch(str(value).strip())
    if match is None:
        raise ValueError("source alias must use Sxxxx with a positive number")
    number = int(match.group(1))
    if number <= 0:
        raise ValueError("source alias number must be positive")
    return number


def format_source_reference(alias: str, row_number: int) -> str:
    parse_source_alias(alias)
    if row_number <= 0:
        raise ValueError("source row number must be positive")
    return f"{alias}-R{row_number}"


def parse_source_reference(value: str) -> tuple[str, int]:
    match = _REFERENCE_RE.fullmatch(str(value).strip())
    if match is None:
        raise ValueError("source reference must use Sxxxx-Rn with positive numbers")
    alias = match.group(1)
    parse_source_alias(alias)
    return alias, int(match.group(2))


def ensure_source_aliases(
    existing: Mapping[str, Mapping[str, Any]] | None,
    sources: Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Preserve existing aliases and allocate monotonic aliases for new sources."""
    aliases: dict[str, dict[str, Any]] = {}
    used: dict[str, str] = {}
    highest = 0
    for source_id, raw in dict(existing or {}).items():
        entry = {str(key): value for key, value in dict(raw).items()}
        alias = str(entry.get("alias") or "")
        number = parse_source_alias(alias)
        if alias in used and used[alias] != str(source_id):
            raise ValueError(f"source alias {alias} is assigned more than once")
        used[alias] = str(source_id)
        highest = max(highest, number)
        aliases[str(source_id)] = {**entry, "alias": alias}

    normalized_sources: dict[str, dict[str, Any]] = {}
    for raw in sources:
        source = {str(key): value for key, value in dict(raw).items()}
        source_id = str(source.get("source_id") or "")
        if not source_id:
            raise ValueError("evidence source metadata requires source_id")
        normalized_sources[source_id] = source

    for source_id in sorted(normalized_sources):
        metadata = normalized_sources[source_id]
        if source_id in aliases:
            aliases[source_id] = {**metadata, **aliases[source_id]}
            continue
        highest += 1
        alias = format_source_alias(highest)
        aliases[source_id] = {**metadata, "alias": alias}
        used[alias] = source_id
    return aliases


def reserve_collection_aliases(
    path: Path,
    sources: list[dict[str, Any]],
    *,
    request_id: str,
    client_id: str,
    org_id: str,
    accepted_maps: Iterable[Mapping[str, Mapping[str, Any]]] = (),
) -> dict[str, dict[str, Any]]:
    """Commit alias reservations before workers can emit references to those rows."""
    binding = {"scope_type": "collection", "scope_id": request_id, "client_id": client_id}
    identity = {**binding, "org_id": org_id}
    path.parent.mkdir(parents=True, exist_ok=True)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        # Serialise only this local read/merge/replace. The directory inode stays
        # stable when the metadata file is atomically replaced.
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            saved = {"protocol": REFERENCE_PROTOCOL, "scope": identity, "aliases": {}}
        if (
            not isinstance(saved, dict) or saved.get("protocol") != REFERENCE_PROTOCOL
            or saved.get("scope") != identity or not isinstance(saved.get("aliases"), dict)
        ):
            raise ValueError("Saved source aliases do not match this collection request.")
        aliases = dict(saved["aliases"])
        for source_map in accepted_maps:
            for source_id, entry in source_map.items():
                if source_id in aliases and aliases[source_id] != entry:
                    raise ValueError("Accepted artifact disagrees with its source alias reservation.")
                aliases[source_id] = entry
        if any(not isinstance(entry, dict) for entry in aliases.values()):
            raise ValueError("Saved source alias metadata must contain native source coordinates.")
        if any(source.get(key) != value for source in sources for key, value in identity.items()):
            raise ValueError("Observed source refers to another collection request, client, or organization.")
        aliases = ensure_source_aliases(aliases, sources)
        for source_id, entry in aliases.items():
            # Older accepted plans can omit the organization value. Retain the
            # original identifier and reserve its number when adding a bound source.
            if not isinstance(entry, dict) or any(entry.get(k) != v for k, v in binding.items()):
                raise ValueError("Saved alias refers to another collection request or client.")
            original_org = str(entry.get("org_id") or "")
            expected = evidence_source_id(
                **binding, org_id=original_org, flow_id=str(entry.get("flow_id") or ""),
                artifact=str(entry.get("artifact") or ""), source=str(entry.get("source") or ""),
            )
            if (
                original_org not in ("", org_id) or source_id != expected
                or entry.get("source_id") != expected
                or entry.get("alias") != format_source_alias(parse_source_alias(entry.get("alias", "")))
            ):
                raise ValueError("Saved alias disagrees with its native source coordinates.")
        if aliases != saved["aliases"]:
            write_json_atomic(path, {"protocol": REFERENCE_PROTOCOL, "scope": identity, "aliases": aliases})
        return aliases
    finally:
        os.close(directory)


def source_provenance(
    row: Mapping[str, Any],
    *,
    reference: str | None = None,
) -> dict[str, Any]:
    """Extract coordinator-owned provenance from an ephemeral projected row."""
    alias, reference_row = parse_source_reference(
        str(reference or row.get("_SourceRef") or "")
    )
    return {
        "scope_type": str(row.get("_ScopeType") or ""),
        "scope_id": str(row.get("_ScopeId") or ""),
        "hunt_id": str(row.get("_HuntId") or ""),
        "org_id": str(row.get("_OrgId") or ""),
        "client_id": str(row.get("_ClientId") or ""),
        "hostname": str(row.get("_Hostname") or ""),
        "fqdn": str(row.get("_Fqdn") or ""),
        "flow_id": str(row.get("_FlowId") or ""),
        "artifact": str(row.get("_Artifact") or ""),
        "source": str(row.get("_Component") or ""),
        "source_id": str(row.get("_SourceId") or ""),
        "source_alias": str(row.get("_SourceAlias") or alias),
        "source_row_number": int(
            row.get("_SourceRowNumber")
            or row.get("_FlowRowNumber")
            or row.get("_RowNumber")
            or reference_row
        ),
    }
