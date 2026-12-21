# Linux Host Analysis

Use the inventory-validated Linux profile instead of a hard-coded named
collection bundle. The connected Velociraptor server inventory and saved flows
remain authoritative.

`Generic.*` artifacts are eligible cross-platform candidates when their live
definition, precondition, parameters, and result sources support Linux. Do not
infer portability from the prefix alone. The current validated profile uses
`Generic.Client.Info`; add other Generic candidates only after inventory and
schema validation.

The executable mode and capability contract is
[`velociraptor-linux-host-profile.json`](../../../src/vraptor/resources/contracts/velociraptor-linux-host-profile.json).

## Inventory and plan

Use a configured server profile and the parent directory of the case. Replace
the example values with the approved target. Export or reuse the matching
artifact inventory. The following commands have no endpoint side effects.

```bash
case_root="$HOME/cases"
case_id=IR1234
client=C.1234abcd
server=lab
inventory="$case_root/$case_id/.cache/velociraptor/artifacts"
plan="$inventory/linux-triage-$client.json"

vraptor artifacts inventory --server-profile "$server" --output-dir "$inventory"
vraptor artifacts linux-plan --inventory "$inventory/artifact_definitions_inventory.json" \
  --id "$case_id" --client-id "$client" --mode triage --target-mode live \
  --output "$plan"
vraptor collect check --id "$case_id" --case-root "$case_root" --server-profile "$server" \
  --client-id "$client" --linux-plan "$plan"
```

Inspect the plan, exclusions, tool use, matching flows and missing sources.
Use `--target-mode mapped-disk` on the planner for a mapped client. Omitting
target mode preserves the individual command preview only. Keep the original
inventory and generated JSON together until submission. Regenerate the plan
after an inventory, target or policy change. A failed or incomplete plan
cannot authorise a narrower collection.

### Run an approved host plan

Only after approval, submit one tracked request. The coordinator reuses
compatible completed or running flows and submits the remaining specifications.
Keep each artifact's parameters with its own flow. Avoid running the individual
commands as well as the plan.

```bash
vraptor collect analyze --id "$case_id" --case-root "$case_root" --server-profile "$server" \
  --client-id "$client" --linux-plan "$plan" --group-review progress \
  --question 'Which accounts, logins and persistence entries need investigation?'
```

Use `collect plan` or `collect check` for preview. `collect analyze --plan-only`
and `--skip-ai` can still submit flows. The shared [host monitor](../../../docs/reference/analysis-recovery.md#host-flow-monitoring-and-handoff)
checks all pending flows on completion signals and every 30 seconds by default.
After five minutes without a new terminal flow it switches to polling. At ten
minutes, follow the exact check and resume commands if work remains. Reuse
the saved request ID and expected flow set. Do not restart the plan.

### Mapped Linux disks

The evidence mode belongs to the client. A live server can host a mapped
image alongside live endpoints. Keep the current connection, choose the
exact client ID and regenerate older plans using the current inventory.
With the variables from [Inventory and plan](#inventory-and-plan), preview
the standard disk selection without submitting flows.

```bash
plan="$inventory/linux-standard-mapped-$client.json"
vraptor artifacts linux-plan --inventory "$inventory/artifact_definitions_inventory.json" \
  --id "$case_id" --client-id "$client" --mode standard --target-mode mapped-disk \
  --output "$plan"
vraptor collect check --id "$case_id" --case-root "$case_root" --server-profile "$server" \
  --client-id "$client" --linux-plan "$plan"
```

Review `collection_resolution.mapped_evidence`, `mapped_definitions` and
the selected parameters before [running the approved plan](#run-an-approved-host-plan).
The planner checks inventory compatibility. The server preflight checks the
actual executable definitions, defaults and nested artifacts against reviewed
versions. Changes require a review of the affected definitions. Preserve
separate flow labels when several searches share one artifact name.

**Supported bindings.** Native local and remote dead-disk readiness select
the exact mapped client. For a server-hosted mapping on a live connection,
check its current online receipt, case, server and organisation. Existing
macOS Linux disk VMs under `runtime/velociraptor/mappings/<hostname>/`
can be verified in place when their launch service, source and runtime
manifests, private client identity, remap rules and current boot probes
agree. This check uses the recorded image digest and file metadata. It
does not rehash the image. Keep `systems/<hostname>/system.json` and
`mapping.md` with the case. Neither a note nor a historical ID proves the
binding. If verification fails, check the existing mapper and evidence
records. Never substitute live mode or create a synthetic mapping record.

**Standard coverage.** With a compatible catalog, 11 selections use eight
definitions. The file parsers cover passwd, groups, WTMP, authorised keys
under root and home directories, shell history, interactive users and SUID
metadata. Four independent `Linux.Sys.LogHunter` searches read selected
identity files, sudoers rules, cron schedules and local systemd directives.
These are filtered lines. The searches omit long or potentially sensitive
values and cannot establish complete configuration coverage. Treat returned
rows as sensitive. Keep the actual path, timestamp role and exact flow ID.
WTMP retains its record limit and SUID coverage depends on the configured glob.

The disk workflow excludes helper identity, command-based privilege checks,
live services, volatile state, package commands, upload-based cron, private
key discovery and Linux Autoruns. It cannot establish execution from static
configuration. Treat VM architecture, uptime, check-ins and collection time
as mapper metadata. A missing journal window in deep execution leaves a
documented gap while other eligible evidence remains reviewable.

### Additional disk evidence

Select only the focuses that address the case question. The reviewed
[client definitions](../../../src/vraptor/resources/artifacts)
require separate authorization for server installation. Check for name
collisions and compare the server readback with the packaged definitions.
Use a new inventory snapshot if replacing the original would invalidate
plans still in use. A saved request retains its own source binding.

```bash
vraptor artifacts linux-plan --inventory "$inventory/artifact_definitions_inventory.json" \
  --id "$case_id" --client-id "$client" --target-mode mapped-disk --mode disk-review \
  --focus monitoring --focus persistence --focus package-history --output "$plan"
vraptor collect check --id "$case_id" --case-root "$case_root" --server-profile "$server" \
  --client-id "$client" --linux-plan "$plan"
```

Each selected focus has one parameterless, pinned client artifact. Keep the
mapping and definitions unchanged. Review missing flows before dispatch and
use the same monitoring and polling workflow as other Linux plans.

| Focus | Artifact | Interpretation |
| --- | --- | --- |
| `monitoring` | `Custom.Linux.Disk.Monitoring` | Relate static OP5, Nagios, Naemon and NRPE identifiers to targets and schedules. Templates, command arguments and dynamic checks can be missing. Corroborate execution, identity and timing with logs. |
| `persistence` | `Custom.Linux.Disk.Persistence` | Review PAM modules, preload libraries and timer directives. Verify referenced files and effective settings separately. |
| `package-history` | `Custom.Linux.Disk.PackageHistory` | Separate recognized DNF and YUM actions from file metadata. Preserve timestamps, including missing years or offsets. Databases and compressed logs are inventoried only. |

All three sources use fixed file paths and skip links. Document size limits,
retention and missing paths. A source projection cannot establish that omitted
fields were absent on disk. Preserve relevant evidence already collected under
the [restricted report contract](report-contract.md).

### Live Linux Autoruns

Live triage, standard and deep persistence recommend
`Linux.Sysinternals.Autoruns` with all categories and SHA-256 calculation.
The tool runs on the live endpoint and uses temporary files. Preflight
checks the client architecture and the definition's SHA-256 pins for both
`AutorunsLinux_amd64` and `AutorunsLinux_arm64`.
Confirm the approved tool is available, the client permits `EXECVE` and
`FILESYSTEM_WRITE`, and the bundled build has glibc 2.28 or later and
`xz_decompress()` or `xz`. A declaration alone cannot establish these facts.
For a missing or incompatible tool, replan with `--skip-autoruns` to keep
independent sources and record a gap. Use `--include-optional autoruns` to
make it required.
Never run this artifact against a mapped disk or supply an alternate root.
Review cron, service definitions and other captured evidence separately.

Treat an Autoruns row as registration evidence. Corroborate execution with
process, service state or journal records. Separate unsupported category
markers from partial scan diagnostics. Preserve original field names and
case-sensitive Linux paths. Keep Windows GoldenDB out of Linux review.

For multiple clients see [Linux hunt groups](../../../docs/reference/velociraptor-hunt-flow-analysis.md#linux-hunt-groups).

## Modes

| Mode | Rule |
| --- | --- |
| `triage` | Collect identity, users, groups and recent logins. On live hosts include services and recommend Autoruns. Add SSH, process and network snapshots with `--include-optional` when relevant. |
| `standard` | Add authorized keys, shell history, interactive users and SUID. Live hosts include privilege and mount checks. Add live distro package state with `--include-optional packages --distro ...`. Disk review uses the file sources above. |
| `deep` | Require at least one focus: `persistence`, `execution`, `authentication`, `web-server`, `container`, or `filesystem`. |
| `timeline` | Require both time bounds and bounded journal review; add a path-bounded file-mtime lane when requested. |
| [`disk-timeline`](linux-timeline-filesystem.md#mapped-disk-timeline) | Mapped Linux only. Require both bounds and a path. Check file modification, access and inode changes independently. Optionally correlate journal and WTMP. |

Use `--include-optional CAPABILITY` to require a specific optional capability.
In live mode, `--include-optional cron` requires
approval to upload raw files. The upstream `Linux.Sys.Crontab` artifact
uploads cron files and scripts. Bulk selection excludes this capability,
private-key discovery and process YARA. Legacy previews can still list cron
among the individual commands. Check upload scope before running them.
An analysis-only input changes the saved review
context while preserving the native raw-flow reuse identity.

Do not interpret optional unavailable capabilities as negative evidence. Record
them as collection gaps or not-applicable for the distro, init system, server
role, or acquisition mode.

## Deep examples

Bounded web-server planning:

```bash
vraptor artifacts linux-plan \
  --inventory <case_root>/<id>/.cache/velociraptor/artifacts/artifact_definitions_inventory.json \
  --mode deep \
  --target-mode live \
  --focus web-server \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --date-after 2026-08-01T10:00:00Z \
  --date-before 2026-08-01T12:00:00Z \
  --log-glob '/var/log/nginx/*.log' \
  --search-regex 'wp-login|xmlrpc|cmd=' \
  --web-root '/var/www/html/**' \
  --server-role nginx-php \
  --application-context 'vhost=app.example app=wordpress' \
  --document-root /var/www/html \
  --log-timezone UTC \
  --log-format nginx-combined-xff \
  --estimated-log-bytes 25000000 \
  --max-log-bytes 100000000 \
  --include-optional journal
```

For the first pass, omit the byte values. The incomplete plan still emits the
`web_log_inventory` FileFinder slice but withholds LogHunter. Analyze that
metadata flow, sum the retained log-file sizes, choose an explicit maximum,
then rerun with `--estimated-log-bytes` and `--max-log-bytes`. The planner
refuses LogHunter when the estimate exceeds the maximum.
LogHunter receives the glob and search expression. Its plan dates and
timezone are review context. Verify the timestamps on the returned rows
before making time-bounded claims. The report flags the unenforced window.

Run separate planner requests for materially different log families or search
terms so access, error, WAF/proxy, PHP-FPM, and application coverage remain
independently reusable and auditable. Do not use a common proxy IP, `/`, HTTP
method, or status code as the sole search term.

Bounded timeline planning:

```bash
vraptor artifacts linux-plan \
  --inventory <case_root>/<id>/.cache/velociraptor/artifacts/artifact_definitions_inventory.json \
  --mode timeline \
  --target-mode live \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --date-after 2026-08-01T10:00:00Z \
  --date-before 2026-08-01T12:00:00Z \
  --path-glob '/var/www/**' \
  --include-optional file_timeline
```

## Reference routing

- Read [linux-persistence-execution.md](linux-persistence-execution.md) for
  cron, services, shell history, process, package, SUID, and execution claims.
- Read [linux-authentication.md](linux-authentication.md) for accounts, WTMP,
  SSH logs, authorized keys, and privilege interpretation.
- Read
  [linux-web-container-analysis.md](linux-web-container-analysis.md) for
  bounded web-server, webshell, proxy/WAF, and Docker analysis.
- Read
  [linux-timeline-filesystem.md](linux-timeline-filesystem.md) for journal,
  file timestamps, metadata, path bounds, and timeline closure.
