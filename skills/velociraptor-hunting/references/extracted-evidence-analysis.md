# Explicitly Extracted Hunt Evidence

Use this lane only after an operator explicitly requested a snapshot, export,
or download. Routine hunt analysis stays live and server-authoritative.

## Boundaries

- Do not create a snapshot or export merely because file-based analysis is
  easier to implement.
- `hunt analyze --hunt-id` and `hunt analyze --group` never resolve a latest
  snapshot and never create one.
- Treat the selected snapshot or extraction manifest as immutable evidence.
- Write evidence once. Derived stacks, caches, summaries, and manifests must
  reference the original chunks rather than copy raw rows.
- Keep chunk-reference review non-persistent. Derived output may write products,
  but not another raw evidence copy.
- Default review is exhaustive. Selective review requires an explicit total
  token ceiling and must report omitted coverage.

## Create and Analyze a Snapshot

```bash
vraptor hunt snapshot \
  --id IR1234 \
  --hunt-id H.1234

vraptor hunt analyze \
  --snapshot ~/cases/IR1234/hunts/H.1234/snapshots/<utc>-<fingerprint>/snapshot.json \
  --artifact-reference /path/to/site/artifact-profiles.json
```

Use the exact `snapshots[].snapshot` path that `hunt snapshot` returns;
`~/cases/IR1234/hunts/H.1234/latest.json` records the newest one.

Chunk output is the default. It normalizes, deduplicates, accounts for evidence,
and returns canonical token-bounded CSV chunk paths without writing derived
analysis files. Snapshot analysis never runs AI: results report
`status: prepared`, `ai_review_status: skipped` and `review_complete: false`,
and `vraptor analyze --from` exits 2.

Request derived output only when reusable derived products are required:

```bash
vraptor hunt analyze \
  --snapshot /path/to/snapshot.json \
  --snapshot-output derived
```

Derived output may write artifact-aware stacks, cache records, analysis-route
manifests, and summaries under the versioned `analysis-v8` directory. Cache
reuse is valid only when the snapshot, artifact profile, analysis version, and
canonical limit identity match.

Under the default `triage-assessment` contract, each artifact summary
and derived artifact review manifest contains a `triage_handoff`. Pass those
instructions and one selected CSV chunk to each triage reviewer. The reference
is the one-based CSV data record number within that chunk. The header is
excluded and a quoted multiline field belongs to one record. A worker flags
each suspicious record with `SUSPICIOUS<TAB>ref<TAB>notes`. Autoruns also
accepts `POTENTIAL_GOLDEN` for baseline review. Each response ends with `END`.
A response containing only `END` means the worker found no flags in its chunk.

Keep each response paired with the artifact, partition, immutable CSV path
and chunk SHA-256. Save the returned flags before the reasoning pass. The command checks the
chunk digest and record count and writes each flagged projected CSV record
with its source scope into the hunt's `analysis/flagged-items/` directory.

```bash
vraptor hunt save-flags --snapshot "$snapshot" --artifact "$artifact" \
  --chunk "$chunk_sha256" --flags "$response_file" --question "$question"
vraptor reassess --from "$flagged_items_dir" --item "$item_id"
```

Use the returned `flagged_items_dir` and `item_id` values. For a detached
snapshot, supply `--output-dir` outside its immutable directory. If the
same digest occurs twice for one artifact, use `--chunk-path` to select the
manifest-relative CSV file assigned to the reviewer. The saved item contains
the selected record's complete CSV fields, including empty columns. Report selected and omitted
coverage from the plan. A chunk that has no worker response is still pending.
The P2 derived cache also binds the handoff instructions, source path and
analysis route.

Snapshot preparation takes the chunk-review route from the artifact profile
unless `--analysis-route` selects one explicitly. The route selects the
profile used for planning budgets. See
[analysis route profiles](../../../docs/model-execution.md#analysis-route-profiles).
Lower the effective ceiling before re-snapshotting when needed; never split one
CSV row across chunks.

Selective review is explicit and incomplete by design:

```bash
vraptor hunt analyze \
  --snapshot /path/to/snapshot.json \
  --review-mode selective \
  --max-total-analysis-tokens 120000 \
  --review-term suspicious.exe
```

## Saved Export or Download Review

Use the saved-analysis manifest path only for evidence that was already
extracted:

```bash
vraptor hunt analyze-saved \
  --export-manifest /path/to/exports/velociraptor-hunting-export.json \
  --download-manifest /path/to/downloads/velociraptor-hunting-download.json
```

A saved state file or explicit hunt directory may also identify the durable
manifests. Do not use transient latest-action fields as evidence identity.
A relative `output_file` resolves from the manifest's folder. Export-manifest
files must stay under that hunt's `exports/` folder and download-manifest files
under its `downloads/` folder.

## Review Method

1. Verify the immutable manifest, source hunt ID, artifact inventory, chunk
   hashes, extraction consistency, and coverage state.
2. Resolve the canonical artifact profile and any ordered site overlays.
3. Preserve natural artifact and host/client partitions.
4. Review default low-noise stacks before secondary stacks or raw detail.
5. Dispatch bounded chunks independently and assign stable evidence IDs with
   source-file and line-range provenance.
6. Remove empty fields and collapse exact duplicates without changing source
   order.
7. Retrieve exact source chunks for suspicious or ambiguous groups.
8. Report complete, filtered, sampled, token-limited, group-truncated, or
   provisional coverage accurately.

For large exported EVTX rows, use the shared bounded snippet helper:

```bash
./.venv/bin/python utils/review_evtx_csv.py \
  --input /path/to/Windows.EventLogs.EvtxHunter_full.csv \
  --output /path/to/review/evtx-keyword-snippets.csv \
  --literal "powershell -enc" \
  --regex "IEX|DownloadString|FromBase64String" \
  --field Message \
  --field EventData \
  --context-chars 180
```

The helper writes compact matched snippets and a provenance manifest. It does
not replace the immutable source export.

## Outputs

Here `<hunt_root>` is `<case_root>/<id>/hunts/<hunt_id>` and `<snapshot_dir>`
is `<hunt_root>/snapshots/<utc>-<fingerprint>`. Snapshot evidence remains under:

```text
<snapshot_dir>/chunks/<artifact>/<client-or-host>/<sha256>.csv
```

Derived products may be written under:

```text
<snapshot_dir>/analysis-v8/
<hunt_root>/analysis-cache/by-chunk/v8/
```

Saved-manifest compatibility review writes under `<hunt_root>/review/`.
Unknown artifacts remain reviewable as chunks but receive
`no_artifact_profile`; do not invent generic stack fields.
