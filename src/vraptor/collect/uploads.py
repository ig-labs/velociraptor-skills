"""Reconcile and retrieve exact FileFinder uploads using binary filestore reads."""

from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from time import time_ns
import uuid
import zlib

from vraptor import context
from vraptor.api import VeloApiClient, grpc, grpc_max_message_bytes, resolve_org_id
from vraptor.common.atomic_io import write_json_atomic
from vraptor.common.clock import now_utc
from vraptor.common.hashing import sha256_file, sha256_json
from vraptor.logging import operations
from vraptor.resources import repository_root

BLOCK_SIZE = 1024 * 1024
ROW_LIMIT = 100000
# Linux FileFinder projects numeric Go FileMode (ModeDir = 1 << 31)
# without IsDir. Other sources can expose IsDir or a textual mode.
METADATA = """SELECT str(str=OSPath) AS Path, Size, Hash.SHA256 AS SHA256,
   Upload.sha256 AS UploadHash, (get(field='IsDir', default=FALSE) OR Mode =~ '^d'
     OR (str(str=Mode) =~ '^[0-9]+$' AND int(int=Mode) >= 2147483648)) AS Directory
FROM source(client_id=ClientId, flow_id=FlowId, artifact=ArtifactName)"""
INVENTORY = """SELECT client_path AS Path, _Components AS Components, file_size AS Size,
   uploaded_size AS StoredSize, Type
FROM uploads(client_id=ClientId, flow_id=FlowId)"""


# Direct VFSGetBuffer org selection depends on the credential. Route non-root
# reads through VQL Query, whose request carries the same org as the inventory.
ORG_BUFFER = """SELECT _Components AS Components,
    base64encode(string=read_file(filename=vfs_path, accessor='fs_sparse',
      offset=atoi(string=ReadOffset), length=atoi(string=ReadLength))) AS Encoded
FROM uploads(client_id=ClientId, flow_id=FlowId)
WHERE Type != 'idx'
  AND serialize(item=_Components, format='json') =
      serialize(item=parse_json_array(data=ReadComponents), format='json')
  AND stat(filename=vfs_path, accessor='fs_sparse')
LIMIT 2"""


def _read_buffer(api, components, offset, length):
    available = (grpc_max_message_bytes() - 4096) // 2
    if available < 1:
        raise ValueError("gRPC message limit too small for upload retrieval")
    length = min(length, available)
    if api.org_id == "root":
        return api.read_file_buffer(components, offset, length)
    rows = api.query(ORG_BUFFER, {
        "ClientId": components[1], "FlowId": components[3],
        "ReadComponents": json.dumps(components), "ReadOffset": str(offset), "ReadLength": str(length),
    }, timeout=60, query_name="org_flow_upload_buffer")
    if len(rows) != 1 or rows[0].get("Components") != components:
        raise ValueError("Upload component binding failed")
    data = rows[0].get("Encoded")
    if not isinstance(data, str) or len(data) > ((length + 2) // 3) * 4:
        raise ValueError("Invalid binary response")
    return base64.b64decode(data, validate=True)


def _index(rows):
    by_path = defaultdict(list)
    for row in rows:
        by_path[row.get("Path")].append(row)
    return by_path


def _gzip_valid(blob: Path, size: int) -> bool:
    if size == 0:
        return False
    try:
        with gzip.open(blob, "rb") as compressed:
            while compressed.read(BLOCK_SIZE):
                pass
        return True
    except (gzip.BadGzipFile, EOFError, zlib.error):
        return False


def _retrieve(api, entry, directory, previous):
    """Never overwrite a prior result, even when its bytes fail revalidation."""
    size = entry["source_size"]
    expected = entry["source_sha256"]
    old_name = previous.get("blob", "")
    if (expected and previous.get("components") == entry["components"]
            and re.fullmatch(r"blob-[a-zA-Z0-9_-]+", old_name)):
        old = directory / old_name
        if (not old.is_symlink() and old.is_file() and old.stat().st_size == size
                and sha256_file(old) == expected and previous.get("status") == "verified"):
            entry.update(status="verified", blob=old_name, sha256=expected,
                         retrieved_size=size, reused=True)
            if entry["source_path"].lower().endswith(".gz"):
                entry["gzip_valid"] = _gzip_valid(old, size)
            return

    digest = hashlib.sha256()
    offset = 0
    with tempfile.NamedTemporaryFile(dir=directory, prefix="blob-", delete=False) as output:
        blob = Path(output.name)
        try:
            while True:
                length = min(BLOCK_SIZE, size - offset + 1)
                block = _read_buffer(api, entry["components"], offset, length)
                if not block:
                    break
                if len(block) > length or offset + len(block) > size:
                    entry.update(status="size_mismatch")
                    return
                output.write(block)
                digest.update(block)
                offset += len(block)
            output.flush()
            os.fsync(output.fileno())
            entry.update(retrieved_size=offset, sha256=digest.hexdigest())
            if size != offset:
                entry.update(status="size_mismatch")
                return
            if expected and expected != digest.hexdigest():
                entry.update(status="hash_mismatch")
                return
            if entry["source_path"].lower().endswith(".gz"):
                entry["gzip_valid"] = _gzip_valid(blob, size)
            entry.update(status="verified" if expected else "size_only", blob=blob.name)
        except grpc.RpcError as exc:
            entry.update(status="read_failed", error_code=exc.code().name)
        except (ValueError, RuntimeError):
            entry.update(status="read_failed")
        except OSError:
            entry.update(status="local_io_failed")
        finally:
            if "blob" not in entry:
                blob.unlink(missing_ok=True)


def _describe(path, metadata, inventory, prefix, sparse_components):
    entry = {"source_path": path, "metadata_rows": len(metadata), "upload_rows": len(inventory)}
    if not inventory:
        entry["status"] = "missing_metadata" if not metadata else "missing_upload"
        return entry
    components = inventory[0].get("Components")
    if (not isinstance(components, list) or components[:5] != prefix or len(components) <= 5
            or any(not isinstance(part, str) or part in {"", ".", ".."} or "\x00" in part
                   for part in components)
            or any(row.get("Components") != components for row in inventory)):
        entry["status"] = "ambiguous_upload_identity"
        return entry
    entry["components"] = components
    if not metadata:
        entry["status"] = "missing_metadata"
        return entry
    sizes = [row.get("Size") for row in [*metadata, *inventory]]
    if any(type(size) is not int or size < 0 or size != sizes[0] for size in sizes):
        entry["status"] = "invalid_or_conflicting_sizes"
        return entry
    sparse = tuple(components) in sparse_components or any(
        type(row.get("StoredSize")) is int and 0 <= row["StoredSize"] < sizes[0] for row in inventory
    )
    source_hashes = {str(row["SHA256"]).lower() for row in metadata if row.get("SHA256")}
    upload_hashes = {str(row["UploadHash"]).lower() for row in metadata if row.get("UploadHash")}
    # Sparse upload digests cover only stored extents. Source digests cover logical bytes.
    if not sparse:
        source_hashes.update(upload_hashes)
    if (len(source_hashes) > 1 or len(upload_hashes) > 1
            or any(not re.fullmatch(r"[a-f0-9]{64}", h) for h in source_hashes | upload_hashes)):
        entry["status"] = "invalid_or_conflicting_hashes"
    else:
        entry.update(status="present", source_size=sizes[0], sparse=sparse,
                     upload_sha256=next(iter(upload_hashes), None), source_sha256=next(iter(source_hashes), None))
    return entry


def export_uploads(api, scope, paths, output_dir, *, inventory_only=False, prior_receipt=None):
    env = {"ClientId": scope["client_id"], "FlowId": scope["flow_id"], "ArtifactName": scope["artifact"]}
    def query(statement, name):
        try:
            rows = api.query(statement + f" LIMIT {ROW_LIMIT + 1}", env, timeout=120, query_name=name)
        except grpc.RpcError as exc:
            raise RuntimeError(f"Upload inventory query failed ({exc.code().name})") from None
        if len(rows) > ROW_LIMIT:
            raise ValueError("Flow inventory exceeds supported row limit; partial results discarded")
        return rows

    metadata = query(METADATA, "filefinder_metadata")
    inventory = query(INVENTORY, "flow_upload_inventory")
    selected = set(paths)
    by_path = _index(metadata)
    uploads = _index(row for row in inventory if row.get("Type") != "idx")
    sparse_components = {
        tuple(parts) for row in inventory if row.get("Type") == "idx"
        and isinstance(parts := row.get("Components"), list) and all(isinstance(part, str) for part in parts)
    }
    directory = output_dir / sha256_json(scope)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise ValueError("Invalid evidence directory")
    # Receipts are immutable and published atomically. Independent attempts can coexist.
    previous_entries = {}
    parents = []
    for previous in sorted(directory.glob("receipt-*.json"), reverse=True):
        if previous.is_symlink():
            raise ValueError("Invalid prior receipt path")
        record = json.loads(previous.read_text())
        if record.get("scope") != scope:
            raise ValueError("Prior receipt scope mismatch")
        if not parents:
            parents.append({"file": previous.name, "sha256": sha256_file(previous)})
        for item in record["files"]:
            if item.get("status") == "verified":
                previous_entries.setdefault(item["source_path"], item)
    if prior_receipt:
        parents.append({"file": str(prior_receipt.resolve()), "sha256": sha256_file(prior_receipt),
                        "kind": "operator_supplied"})
    prefix = ["clients", scope["client_id"], "collections", scope["flow_id"], "uploads"]
    entries = []
    for path in paths:
        item = _describe(path, by_path.get(path, []), uploads.get(path, []), prefix, sparse_components)
        if not inventory_only and item["status"] == "present":
            # A batch may stop after one verified file and before publishing its receipt.
            # Index the verified copy by exact source identity for crash-safe selective retry.
            saved = directory / ("verified-" + sha256_json([
                scope, path, item["components"], item["source_size"], item["source_sha256"],
            ]) + ".json")
            if saved.is_symlink():
                raise ValueError("Invalid verification checkpoint path")
            previous = json.loads(saved.read_text()) if saved.is_file() else previous_entries.get(path, {})
            _retrieve(api, item, directory, previous)
            if item["status"] == "verified" and (not item.get("reused") or not saved.is_file()):
                write_json_atomic(saved, item)
        entries.append(item)
    statuses = Counter(item["status"] for item in entries)
    summary = {
        "selected": len(paths), "metadata_rows": len(metadata), "unique_metadata_paths": len(by_path),
        "unique_metadata_files": sum(any(r.get("Directory") is not True for r in rows)
                                     for path, rows in by_path.items() if path),
        "directory_rows": sum(row.get("Directory") is True for row in metadata),
        "upload_inventory_rows": len(inventory), "present": sum("components" in item for item in entries),
        "verified": statuses["verified"], "reviewed": 0, "statuses": dict(statuses),
        "invalid_gzip": sum(entry.get("gzip_valid") is False for entry in entries),
    }
    # Preserve duplicate and extra paths and their multiplicity for reconciliation.
    exceptions = [{"source_path": path, "rows": len(rows),
                   "directory_rows": sum(r.get("Directory") is True for r in rows)}
                  for path, rows in by_path.items() if path not in selected or len(rows) != 1]
    timestamp = now_utc()
    receipt = directory / f"receipt-{time_ns()}-{uuid.uuid4().hex}.json"
    write_json_atomic(receipt, {"version": 1, "timestamp": timestamp, "scope": scope,
                                "inventory_only": inventory_only, "parents": parents,
                                "metadata_exceptions": exceptions, "files": entries, "summary": summary})
    return {**summary, "receipt": str(receipt)}


def main(argv):
    parser = argparse.ArgumentParser(prog="vraptor export uploads")
    parser.add_argument("--id", "--engagement-id", "--investigation-id", required=True, help="Engagement ID")
    parser.add_argument("--case-root")
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--flow-id", required=True)
    parser.add_argument("--artifact", required=True, help="Exact FileFinder artifact/source result name")
    parser.add_argument("--paths-file", type=Path, required=True, help="JSON list of exact source path strings")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--prior-receipt", type=Path, help="Link the digest of an earlier retrieval receipt")
    parser.add_argument("--inventory-only", action="store_true")
    parser.add_argument("--server-profile")
    parser.add_argument("--api-client")
    parser.add_argument("--org-id")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"C\.[A-Fa-f0-9]+", args.client_id) or not re.fullmatch(r"F\.[A-Za-z0-9_-]+", args.flow_id):
        raise ValueError("Exact client and flow IDs are required")
    paths = json.loads(args.paths_file.read_text())
    if not isinstance(paths, list) or not paths or any(not isinstance(p, str) or not p for p in paths):
        raise ValueError("--paths-file must be a nonempty JSON array of exact source paths")
    if len(set(paths)) != len(paths):
        raise ValueError("Duplicate requested source path")
    org = resolve_org_id(args.org_id)
    case = context.resolve(repo_root=repository_root(), engagement_id=args.id, server_profile=args.server_profile,
                           case_root=args.case_root, api_client=args.api_client, requested_client_id=args.client_id,
                           expected_org_id=org)
    operations.bind_case(case.case_root, case.engagement_id)
    with VeloApiClient(case.api_client, org_id=org) as api:
        scope = {"engagement": args.id, "org": org, "server_identity": api.server_identity,
                 "client_id": args.client_id, "flow_id": args.flow_id, "artifact": args.artifact}
        summary = export_uploads(api, scope, paths, args.output_dir, inventory_only=args.inventory_only,
                                 prior_receipt=args.prior_receipt)
    print(json.dumps(summary))
    complete = summary["statuses"].get("present", 0) if args.inventory_only else summary["verified"]
    return 0 if complete == len(paths) else 2
