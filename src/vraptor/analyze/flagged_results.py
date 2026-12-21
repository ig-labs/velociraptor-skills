"""Inspect immutable, client-attributed hunt flags without starting assessment."""

from __future__ import annotations

import json
import re

from vraptor import case_layout
from vraptor.analyze import flagged_items
from vraptor.common.hashing import sha256_json
from vraptor.paths import resolve_case_root
from vraptor.resources import repository_root


def _validate(args):
    if not args.hunt_id or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", args.investigation_id or ""):
        raise ValueError("--flagged requires an exact --id and at least one --hunt")
    if not re.fullmatch(r"C\.[A-Za-z0-9_-]+", args.client_id or ""):
        raise ValueError("--flagged requires an exact --client C.ID")
    if len(set(args.hunt_id)) != len(args.hunt_id) or not all(
        re.fullmatch(r"H\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", hunt) for hunt in args.hunt_id
    ):
        raise ValueError("Specify each exact --hunt H.ID once")
    if args.item_id is not None and not re.fullmatch(r"[a-f0-9]{64}", args.item_id):
        raise ValueError("--item-id requires a full lowercase SHA-256")
    if args.candidate or args.host or args.context_offset or args.evidence_offset:
        raise ValueError("Candidate, hostname and context or evidence paging options do not apply to --flagged")
    if args.offset < 0 or not 1 <= args.limit <= 200:
        raise ValueError("Use a nonnegative --offset and --limit 1..200")


def _client_evidence(item, client_id):
    """Only native source attribution or an explicitly enumerated stack member counts."""
    scope = item["scope"]
    if scope.get("client_id"):
        if scope["client_id"] == client_id:
            return "source_client", item["evidence"]
        return "other_client", None
    if scope.get("workflow") == "generic-stack":
        members = item["evidence"].get("impacted_machines") or []
        if not isinstance(members, list) or not all(isinstance(m, dict) for m in members):
            raise ValueError("Invalid stack membership")
        selected = [member for member in members if member.get("client_id") == client_id]
        if selected:
            return "stack_member", {"impacted_machines": selected}
        if members and all(member.get("client_id") for member in members):
            return "other_client", None
    return "unattributed", None


def _preview(item, attribution, evidence):
    source = {key: item["scope"][key] for key in (
        "hunt_id", "org_id", "client_id", "flow_id", "artifact", "source", "source_alias",
        "source_row_number", "partition_id", "accounting_id", "chunk_sha256", "snapshot_sha256",
    ) if key in item["scope"]}
    record = {key: item[key] for key in ("item_id", "ref", "kind", "notes")}
    record.update(scope=source, attribution=attribution)
    clipped = []
    if len(record["notes"]) > 2048:
        record["notes"] = record["notes"][:2048]
        clipped.append("notes")
    encoded = json.dumps(evidence, ensure_ascii=False)
    if len(encoded.encode()) > 4096:
        evidence = {"_preview": encoded[:1000]}
        clipped.append("evidence")
    record.update(evidence=evidence, truncated_fields=clipped)
    return record


def _scan(directory, hunt_id, args, counts):
    if directory.resolve() != directory:
        raise ValueError(f"Redirected flagged item store for {hunt_id}")
    if not directory.is_dir():
        counts["status"] = "missing_store"
        return
    names = sorted(path.name for path in directory.iterdir() if path.suffix == ".json")
    counts.update(files=len(names), inventory_sha256=sha256_json(names))
    for name in names:
        try:
            item = flagged_items.load_item(directory, name[:-5])
            scope = item["scope"]
            if (scope.get("hunt_id") != hunt_id or scope.get("scope_type") != "hunt"
                    or scope.get("investigation_id", args.investigation_id) != args.investigation_id):
                raise ValueError("Unexpected flagged item scope")
            attribution, evidence = _client_evidence(item, args.client_id)
        except (OSError, ValueError, TypeError):
            counts["invalid"] += 1
            continue
        counts["verified"] += 1
        if attribution == "unattributed":
            counts["unattributed"] += 1
        if (evidence is None or (args.artifact and args.artifact != scope.get("artifact"))
                or (args.reference and args.reference != item["ref"])
                or (args.item_id and args.item_id != item["item_id"])):
            continue
        counts["matching"] += 1
        yield item, attribution, evidence
    if names != sorted(path.name for path in directory.iterdir() if path.suffix == ".json"):
        counts["status"] = "inventory_changed"
    elif counts["invalid"]:
        counts["status"] = "invalid_items"


def run(args):
    _validate(args)
    root = resolve_case_root(args.case_root, repository_root())
    stores, items = [], []
    matched = page_bytes = 0
    full = False
    for hunt_id in args.hunt_id:
        directory = case_layout.hunt_dir(root, args.investigation_id, hunt_id) / "analysis" / "flagged-items"
        counts = dict(hunt_id=hunt_id, status="complete", files=0, verified=0, invalid=0, unattributed=0, matching=0)
        stores.append(counts)
        for item, attribution, evidence in _scan(directory, hunt_id, args, counts):
            matched += 1
            if matched <= args.offset or full:
                continue
            record = _preview(item, attribution, evidence)
            size = len(json.dumps(record, ensure_ascii=False).encode())
            if items and page_bytes + size > 96_000:
                full = True
                continue
            page_bytes += size
            items.append(record)
            full = len(items) == args.limit
    complete = all(store["status"] == "complete" for store in stores)
    end = args.offset + len(items)
    payload = dict(
        status="complete" if complete else "partial", investigation_id=args.investigation_id, client_id=args.client_id,
        coverage=stores, matching_items=matched, returned_items=len(items), undisplayed_items=matched - len(items),
        next_offset=end if end < matched else None, items=items, preview_only=True,
        limitation="Coverage counts saved flag files only. A flag can precede assessment. No match cannot rule out activity.",
    )
    if args.format == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{args.client_id} | {len(items)} of {matched} matching saved flags | next offset {payload['next_offset']}")
        for store in stores:
            print("{hunt_id} | {status} | {verified}/{files} verified | {invalid} invalid | "
                  "{unattributed} unattributed | {matching} matching".format(**store))
        for item in items:
            print(json.dumps(item, ensure_ascii=False))
        print(payload["limitation"])
    return 0 if complete else 2
