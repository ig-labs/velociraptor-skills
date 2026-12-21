# Linux Timeline and Filesystem Analysis

## Time semantics

Use a bounded interval and record timezone/clock assumptions. Keep these claims
separate:

- journal event time;
- WTMP login/logout time;
- auth/syslog parsed time;
- file mtime, ctime, atime, and birth time when supported;
- package install time;
- process start time when actually emitted; and
- collection time for live snapshots.

Do not substitute collection time for event time. Do not treat ctime as file
creation time. Birth time may be unavailable. FileFinder's `MoreRecentThan`
and `ModifiedBefore` constrain mtime only.

For deterministic local correlation, use a strict open interval:
`date_after < normalized_event_time < date_before`. Preserve the source value
and document any different inclusion behavior enforced by the artifact.

## Mapped disk timeline

Use `disk-timeline` for a path on a [verified mapped Linux image](linux-host-analysis.md#mapped-linux-disks).
Use the case, inventory and client variables from [inventory and plan](linux-host-analysis.md#inventory-and-plan).
Replace the example path and times with an interval supported by the investigation.

```bash
plan="$inventory/linux-disk-timeline-$client.json"
vraptor artifacts linux-plan --inventory "$inventory/artifact_definitions_inventory.json" \
  --id "$case_id" --client-id "$client" --mode disk-timeline --target-mode mapped-disk \
  --path-glob '/etc/systemd/system/**' \
  --date-after 2026-08-01T10:00:00Z --date-before 2026-08-01T11:00:00Z \
  --include-optional journal --include-optional recent_logins --output "$plan"
vraptor collect check --id "$case_id" --case-root "$case_root" --server-profile "$server" \
  --client-id "$client" --linux-plan "$plan"
```

The two optional flags are independent. Omit both for metadata alone.
After approval, use the [monitored host workflow](linux-host-analysis.md#run-an-approved-host-plan)
with the same `--linux-plan`. Resume the exact request ID after handoff.
Do not add separate analysis time filters. Use a new plan to change the interval.

| Source | Acquisition | Interpretation |
| --- | --- | --- |
| `Linux.Search.FileFinder` | Every matching entry in the path, with hashing, uploads and symlink traversal disabled | Compare MTime, ATime and CTime separately. FileFinder omits birth time. Deleted entries are outside scope. |
| `Linux.Forensics.Journal` | Persistent journal files under `/var/log/journal`, with both dates and no uploads | Use `System.Timestamp`. Missing persistent logs and rotation can leave gaps. |
| `Linux.Sys.LastUserLogin` | All supported session types within the configured lookback, up to 10,000 records per file | Separate user sessions from boot and other records. Verify inferred logouts against PID and terminal reuse. |

Choose a narrow directory. FileFinder and WTMP can return rows from outside the
window. The runtime evaluates each timestamp before sending matched rows to
review. FileFinder's local-device filter, glob depth and case-insensitive
matching can affect coverage. Preserve the original path spelling. Use a
single standalone `**` for recursion. Check other mounts separately.
Do not substitute a raw `ext4` accessor on a mapper verified for `file` and `auto`.

The saved `linux_disk_timeline` counts every matching timestamp. The first 20
per component and the earliest 20 overall are retained as bounded previews
with time, role, subject, flow, component and original row reference. A subject
can reveal a path, account or service. Keep reports in the case. Only matching
clocks appear in `TimelineUTC`. Other fields on the same row are context.
Missing, invalid and timezone-free clocks do not become events. Check the
per-source counts and missing sources before interpreting an empty interval.

## Journal-led timeline workflow

1. Require both `DateAfter` and `DateBefore` for
   `Linux.Forensics.Journal`.
2. Verify the effective flow arguments match the requested interval.
3. Preserve timestamp, unit/identifier, priority, executable, command line,
   PID, message, source journal path, client, and flow.
4. Add a bounded `Linux.Search.FileFinder` path only when filesystem change is
   part of the question.
5. Add auth, package, web/application, or shell-history lanes only when they
   can answer the bounded hypothesis.
6. Normalize times without discarding original values and source timezone.
7. Merge independent source references; do not copy bulk rows into one local
   CSV merely to build a timeline.

## File review

For suspicious paths preserve when available:

- original and normalized path;
- owner UID/name and group GID/name;
- inode, filesystem, file type, octal mode, size;
- atime, mtime, ctime, and birth time;
- SHA-256 and package/vendor provenance;
- symlink target and whether traversal was disabled;
- exact search glob, exclusions, accessor, and one-filesystem behavior.

For a targeted content review keep `Calculate_Hash=Y`, `Upload_File=N`, `LocalFilesystemOnly=Y`, and
`DoNotFollowSymlinks=Y` as safe planning defaults. Change them only for an
explicit evidence question.

Directory-mtime anomalies do not enumerate deleted children. Use filesystem
journal, low-level filesystem parsing, backups, package databases, or other
deleted-entry evidence when available.

## Closure

Do not close a Linux timeline when:

- journal retention or persistent-journal coverage is unknown;
- logs were post-filtered without reproducible counts;
- any source is sampled, truncated, token-limited, or non-terminal;
- time parameters were not enforced by the effective flow;
- required paths, namespaces, containers, or forwarded logs are out of scope;
  or
- one timestamp type is being used as a substitute for another.

Return source coverage, interval coverage, clock/timezone limitations,
correlated events, unresolved gaps, and the next exact pivot.

Export becomes mandatory only when the case requires immutable chain-of-
custody preservation, source expiry/rotation makes server retention
insufficient, exact content is needed, offline/interoperability handoff is
required, or the operator explicitly requests it. Otherwise preserve compact
live-analysis state and exact finding-linked context.
