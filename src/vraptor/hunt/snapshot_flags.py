"""Save selected canonical hunt snapshot records for source-bound reasoning replay."""

import argparse
import hashlib
import io
import json
import re
from pathlib import Path

from vraptor.analyze import flagged_items, triage
from vraptor.artifacts.profiles import artifact_base_name
from vraptor.hunt import analysis


def _source_file(snapshot_dir, value):
    path = analysis.snapshot_result_path(snapshot_dir, value)
    if not path.is_relative_to(snapshot_dir) or path.suffix.lower() != ".csv" or not path.is_file():
        raise ValueError("Expected an immutable CSV chunk inside the snapshot directory")
    return path


def _destination(manifest, hunt_id, output_dir):
    snapshot_dir = manifest.parent
    if output_dir is None:
        hunt_root = snapshot_dir.parent.parent
        if snapshot_dir.parent.name != "snapshots" or hunt_root.name != hunt_id:
            raise ValueError("A detached snapshot requires an explicit --output-dir for flagged items")
        output_dir = hunt_root / "analysis" / "flagged-items"
        if not output_dir.resolve().is_relative_to(hunt_root):
            raise ValueError("The hunt analysis directory resolves outside the hunt")
    directory = output_dir.expanduser().absolute()
    if directory.resolve().is_relative_to(snapshot_dir):
        raise ValueError("Choose a flagged-items directory outside the immutable snapshot")
    return directory


def save_flags(*, manifest_path, artifact, chunk_hash, chunk_path, response, question, output_dir=None):
    if not re.fullmatch(r"[0-9a-f]{64}", chunk_hash):
        raise ValueError("--chunk must be a SHA-256 from the snapshot manifest")
    if not question.strip():
        raise ValueError("The original triage question is required")
    manifest = manifest_path.expanduser().resolve(strict=True)
    content = manifest.read_bytes()
    raw_snapshot = json.loads(content)
    if not isinstance(raw_snapshot, dict):
        raise ValueError("Expected a snapshot manifest object")
    snapshot = analysis.normalize_snapshot_manifest(raw_snapshot)
    hunt_id = snapshot.get("hunt_id")
    if not hunt_id or not analysis.snapshot_uses_canonical_csv_chunks(snapshot):
        raise ValueError("Expected a canonical CSV hunt snapshot with a hunt ID")
    directory = _destination(manifest, hunt_id, output_dir)
    sources = []
    for result in snapshot["results"]:
        if artifact != result["artifact"]:
            continue
        for file in result["files"]:
            if chunk_hash != (file.get("chunk_hash") or file.get("sha256")):
                continue
            source = _source_file(manifest.parent, file["file"])
            if chunk_path is None or source.relative_to(manifest.parent).as_posix() == chunk_path:
                sources.append((result, file, source))
    if not sources:
        raise ValueError("Chunk was not found for the supplied snapshot and artifact")
    if len(sources) > 1:
        raise ValueError("Ambiguous chunk identity. Supply the manifest-relative --chunk-path")
    result, file, source = sources[0]
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != chunk_hash or len(data) != file["size_bytes"]:
        raise ValueError("Chunk bytes differ from the snapshot manifest")
    expected_rows = file["row_count"]
    if not isinstance(expected_rows, int) or not 0 <= expected_rows <= len(data):
        raise ValueError("Invalid snapshot chunk row count")
    artifact_name = result.get("artifact_name") or artifact
    base = artifact_base_name(artifact_name)
    flags = triage.parse_flags(response, range(1, expected_rows + 1),
                               allow_golden=triage.artifact_allows_golden(base))
    wanted = {int(flag["ref"]) for flag in flags}
    rows = {}
    row_count = 0
    with io.StringIO(data.decode("utf-8"), newline="") as handle:
        for row_count, row in analysis.canonical_csv_records(handle, source, keep_empty=True):
            if row_count in wanted:
                rows[row_count] = row
    if row_count != expected_rows:
        raise ValueError("Chunk record count differs from the snapshot manifest")
    common = {
        "scope_type": "hunt",
        "hunt_id": hunt_id,
        "artifact": artifact,
        **({"artifact_name": artifact_name} if artifact_name != artifact else {}),
        "source": "snapshot",
        "snapshot_sha256": hashlib.sha256(content).hexdigest(),
        "chunk_sha256": chunk_hash,
        "chunk_path": source.relative_to(manifest.parent).as_posix(),
        "partition": file.get("partition", ""),
    }
    saved = []
    for flag in flags:
        ordinal = int(flag["ref"])
        row = rows[ordinal]
        scope = {**common, "chunk_record_number": ordinal,
                 "client_id": row.get("ClientId") or row.get("client_id") or "",
                 "flow_id": row.get("FlowId") or row.get("flow_id") or ""}
        item_id = flagged_items.save_item(directory, scope=scope, evidence=row, question=question, **flag)
        saved.append({"item_id": item_id, "ref": flag["ref"], "kind": flag["kind"]})
    return {"flagged_items_dir": str(directory), "flagged_item_count": len(saved), "items": saved}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vraptor hunt save-flags", description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True, help="Immutable snapshot manifest")
    parser.add_argument("--artifact", required=True, help="Exact artifact label in the snapshot")
    parser.add_argument("--chunk", required=True, help="SHA-256 of the assigned CSV chunk")
    parser.add_argument("--chunk-path", help="Manifest-relative CSV path when the digest occurs more than once")
    parser.add_argument("--flags", type=Path, required=True, help="Validated triage response with CSV record refs")
    parser.add_argument("--question", required=True, help="Original triage question")
    parser.add_argument("--output-dir", type=Path, help="Destination store for a detached snapshot")
    args = parser.parse_args(argv)
    result = save_flags(manifest_path=args.snapshot, artifact=args.artifact, chunk_hash=args.chunk,
                        chunk_path=args.chunk_path, response=args.flags.read_text(encoding="utf-8"),
                        question=args.question, output_dir=args.output_dir)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0
