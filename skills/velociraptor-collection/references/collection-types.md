# Velociraptor Collection Types

## Contents

- Capability-aware IR bundles
- IR evidence groups
- Lightweight urgent candidates
- Fast live follow-ups
- Resolution and coverage semantics
- Legacy Windows baseline
- Focused collection types
- Heavy follow-ups
- Cross-platform use

## Capability-aware IR bundles

Use the versioned IR policy for new Windows incident-response collection:

- `ir-standard-live` selects all eight evidence groups for a running endpoint.
- `ir-standard-disk` selects the disk-applicable portions of the same groups and
  records volatile-only sources as `not_applicable`.
- `ir-fast-live` covers all eight evidence groups, submits volatile state and
  execution history first, and leaves five targeted sources for follow-up.

Resolve the collection against the connected server without finding, queueing,
or persisting any flows:

```bash
./vraptor collect plan \
  --id IR1234 \
  --client-id C.0123456789abcdef \
  --bundle ir-standard-live
```

Run the same exact capability-aware request with safe reuse:

```bash
./vraptor collect ensure \
  --id IR1234 \
  --client-id C.0123456789abcdef \
  --bundle ir-standard-live
```

Custom lane combinations use repeated `--collection-group` and require an
explicit `--target-mode live|mapped-disk`. For a live request containing
`persistence-state`, `--artifact Windows.Sysinternals.Autoruns.Filtered` pins
only the Autoruns source. Other group members follow their usual selection rules.
Use either form with `collect plan` or `collect ensure`:

```text
--bundle ir-standard-live --artifact Windows.Sysinternals.Autoruns.Filtered
--collection-group persistence-state --target-mode live --artifact Windows.Sysinternals.Autoruns.Filtered
```

Preflight blocks an explicit pin if the server lacks the wrapper or its
`Windows.Sysinternals.Autoruns` dependency. Mapped-disk requests and groups
without Autoruns reject the pin. Other explicit artifact selectors, legacy
`--collection-type` and artifact parameter flags remain incompatible with bundles
and groups.

## IR evidence groups

| Group | Evidence objective |
| --- | --- |
| `signal-triage` | Fast DetectRaptor-led lead finding across event logs, execution, browser/download, remote-tool, and selected process-memory signals. |
| `volatile-state` | Live processes, connections, DNS cache, and logged-in users. |
| `execution-history` | Corroborated Amcache, Prefetch, BAM, PCA, SRUM, UserAssist, and supporting execution traces. |
| `identity-state` | Local users, local administrators, hidden users, and active sessions. |
| `persistence-state` | Services, tasks, startup items, WMI persistence, and live Autoruns alternatives. |
| `authentication-lateral` | RDP, explicit logons, remote mounts, service-mediated execution, and optional site authentication summaries. |
| `script-execution` | PSReadLine, PowerShell script-block, and module evidence. |
| `defense-evasion` | Event-log tampering, boot changes, risky drivers, and library-search manipulation. |

Exact artifact alternatives, applicability, cost, and follow-up routing live in
`src/vraptor/resources/collection-groups.json`.
An explicit `VRAPTOR_COLLECTION_POLICY` file overrides this shared default.
Every candidate has a selection and interpretation profile in
`preferred-artifacts.json`; field projections remain conservative where no
representative server schema has been validated.

## Lightweight urgent candidates

Use `--urgent-artifact` for the smallest set of live Windows checks that can
answer the immediate question. These candidates are based on collection policy
cost and scope. Actual runtime depends on the endpoint and artifact parameters.
Urgent flows can run concurrently beyond the normal endpoint limit.

Named profiles automatically mark the relevant sources from the policy's
`urgent_sources` list. Use `collect plan` to see the exact `urgent_artifacts`
for the target. Context-specific candidates that require narrowing remain
explicit selections. An explicit artifact list uses normal priority unless
the request specifies `--urgent-artifact`. Use that flag explicitly when
an artifact has custom `--env` parameters.

| Evidence group | First-pass candidates | Keep at normal priority |
| --- | --- | --- |
| `volatile-state` | `Windows.Network.NetstatEnriched`, `Windows.System.Pslist`, `Windows.System.DNSCache`. Add `Windows.Sys.LoggedInUsers` when active sessions matter. | — |
| `execution-history` | `Windows.Forensics.Prefetch`, `Windows.Forensics.Bam`, `Windows.Detection.Amcache` or the resolved `DetectRaptor.Windows.Detection.Amcache`. For a specific execution question, add `Windows.Registry.UserAssist`, `Windows.System.AppCompatPCA`, or `Windows.Forensics.RecentFileCache` as applicable. | `Windows.Forensics.SRUM` and `Windows.Forensics.Timeline`. |
| `signal-triage` | `DetectRaptor.Windows.Detection.Webhistory` for a browser lead, `DetectRaptor.Windows.Detection.LolRMM` for remote tooling, or `DetectRaptor.Generic.Detection.BrowserExtensions` for an extension lead. Use `DetectRaptor.Windows.Detection.Amcache` and `DetectRaptor.Windows.Detection.BinaryRename` for execution leads. Use `Windows.Detection.PublicIP` only when current public IP context matters. | Bulk EVTX, MFT and application detections, process YARA, and unbounded ZoneIdentifier. |
| `identity-state` | `Windows.Sys.AllUsers`, `Windows.System.LocalAdmins`, and `Windows.Registry.HiddenUsers`. Reuse the volatile-state session flow when both groups select it. | — |
| `persistence-state` | `Windows.System.Services` with hashing disabled, `Windows.System.TaskScheduler` and `Windows.Sys.StartupItems` with uploads disabled. For a targeted lead, select the resolved hidden-task artifact (`IG.Windows.Registry.HiddenTasks` or `Windows.Registry.TaskCache.HiddenTasks`) or `Windows.Persistence.PermanentWMIEvents` with a limited namespace scope. | Autoruns, wider WMI enumeration, and collections that upload or hash files. |
| `authentication-lateral` | `Windows.Registry.MountPoints2`, or `Windows.EventLogs.RDPAuth` and `Windows.EventLogs.ExplicitLogon` with a short incident window. | Unbounded event-log scans, service-mediated execution review and broader authentication summaries. |
| `script-execution` | `DetectRaptor.Windows.Detection.Powershell.PSReadline` for recorded command history. | Script-block and module log scans. |
| `defense-evasion` | `Windows.EventLogs.Cleared` or `Windows.EventLogs.Modifications` with a short incident window. Use `DetectRaptor.Windows.Detection.HijackLibsEnv` for a search-path lead, or `Windows.System.Bootloaders` for a boot-change lead when available. | Driver scans and file-system searches for library hijacking. |

For legacy types, the same choices apply to `network`, `execution`,
`triage`, `detectraptor`, `persistence-expanded`, and `lateral-movement`.
In `evtx`, PublicIP is the only lightweight candidate when relevant.
Standalone `persistence`, `mft`, `timeline`, and `registry` stay normal.
For `exfiltration`, Prefetch can run first when execution of a suspected
transfer tool is the immediate question. Keep the other sources normal.

Use [`collect plan`](#capability-aware-ir-bundles) to confirm the selected
artifact names for a group or bundle. Choose time- or scope-dependent
candidates only when the endpoint-side parameters are actually set.
The analysis question and analysis time filters apply after collection.
The [mixed-priority CLI example](../../../docs/dfir-cli.md#mixed-priority-host-collection)
shows the explicit flags.

## Fast live follow-ups

The following sources are excluded from new `ir-fast-live` requests and still
available through explicit `--artifact` collection. Existing saved requests
retain their original flow lists.

| Evidence lead | Follow-up artifacts |
| --- | --- |
| Suspicious or vulnerable driver path, load, or hash | `DetectRaptor.Windows.Detection.LolDriversMalicious`, `DetectRaptor.Windows.Detection.LolDriversVulnerable` |
| Suspicious DLL or library search path | `DetectRaptor.Windows.Detection.HijackLibsEnv`, `DetectRaptor.Windows.Detection.HijackLibsMFT` |
| Suspect download with a path or URL | `DetectRaptor.Windows.Detection.ZoneIdentifier` scoped with `TargetGlob` or `HostUrlRegex` |

`collect plan` reports these sources as `excluded_by_bundle` in the logical
source list. The standard bundles and custom groups retain their existing
memberships.

## Resolution and coverage semantics

- `core`: absence blocks an explicitly requested lane. In a standard bundle,
  that lane is marked `core_missing` while other resolvable lanes continue.
- `recommended`: collect when available; otherwise continue with a named
  coverage limitation.
- `optional`: collect when available; otherwise retain a lower-priority gap.
- target-inapplicable sources are `not_applicable`, never clean absence.
- alternatives are selected in policy order from the actual server inventory.
- one physical artifact is collected once even when it serves multiple logical
  groups; the resolution retains every group membership.

Collection state, export manifests, and coverage manifests retain the policy
id, schema version, canonical policy hash, selected alternatives, group status,
missing sources, and target applicability. The policy hash affects the saved
request id, while exact-flow reuse remains based on client, physical artifact,
effective parameters, and timeout.

## Legacy Windows baseline

`all` covers the five legacy collection scopes and a live process list
(`Windows.System.Pslist`). The analysis runtime regroups returned components by
source artifact before creating analyst tasks:

### triage

- DetectRaptor baseline excluding `DetectRaptor.Generic.Detection.YaraWebshell`
- `Windows.Detection.PublicIP`

The standalone `detectraptor` type retains the complete 12-artifact bundle, including
YaraWebshell, and excludes PublicIP. Direct `--artifact` collection also remains
available for YaraWebshell. Standalone `evtx` contains DetectRaptor EVTX plus PublicIP.
Standalone `mft` contains only DetectRaptor MFT, not the raw Windows MFT artifact.

The explicit `detectraptor` bundle is:

- `DetectRaptor.Windows.Detection.Evtx`
- `DetectRaptor.Windows.Detection.MFT`
- `DetectRaptor.Windows.Detection.Powershell.PSReadline`
- `DetectRaptor.Windows.Detection.Applications`
- `DetectRaptor.Windows.Detection.LolRMM`
- `DetectRaptor.Windows.Detection.Amcache`
- `DetectRaptor.Windows.Detection.BinaryRename`
- `DetectRaptor.Windows.Detection.Webhistory`
- `DetectRaptor.Windows.Detection.YaraProcessWin`
- `DetectRaptor.Generic.Detection.YaraWebshell`
- `DetectRaptor.Generic.Detection.BrowserExtensions`
- `DetectRaptor.Windows.Detection.ZoneIdentifier`

### network

- `Windows.Network.NetstatEnriched`
- `Windows.System.DNSCache`
- `Windows.System.Pslist`

This is live-only and not applicable to an offline or mapped-disk client.

### execution

- `Windows.Detection.Amcache`
- `Windows.Forensics.Bam`
- `Windows.Forensics.RecentFileCache`
- `Windows.Forensics.Timeline`
- `Windows.Forensics.SRUM`
- `Windows.System.AppCompatPCA`
- `Windows.Forensics.Prefetch`

### persistence-expanded

- `Windows.Sys.StartupItems`
- `Windows.System.Services`
- `Windows.System.TaskScheduler`
- `Windows.Registry.TaskCache.HiddenTasks`
- `Windows.Persistence.PermanentWMIEvents`
- `Windows.Sysinternals.Autoruns`

Standalone `persistence` contains only Autoruns. Both legacy persistence types
use `Windows.Sysinternals.Autoruns` by default. Add
`--artifact Windows.Sysinternals.Autoruns.Filtered` to either type to select
the filtered collector while retaining the other members. The filtered
collector requires the base artifact in the server catalog. See
[Autoruns source selection](../../velociraptor-hunting/references/windows-persistence-autoruns.md#autoruns-source-selection).

### lateral-movement

- `Windows.EventLogs.RDPAuth`
- `Windows.EventLogs.ExplicitLogon`
- `Windows.Registry.MountPoints2`
- `Windows.EventLogs.ServiceCreationComspec`

## Focused collection types

`timeline`:

- `Windows.NTFS.MFT`
- `Windows.EventLogs.EvtxHunter`

`exfiltration`:

- `Windows.EventLogs.EvtxHunter`
- `Windows.NTFS.MFT`
- `Windows.Forensics.SRUM`
- `Windows.Forensics.Prefetch`

This focused type now requires both `--date-after` and `--date-before`, plus at
least one concrete `--mft-path-regex`, `--mft-file-regex`, or
`--evtx-ioc-regex`. The bounds are passed to raw MFT and EVTX Hunter; SRUM and
Prefetch remain supporting sources whose native collection parameters do not
use those generic bounds.

`registry`:

- `Windows.Registry.Hunter[all]`

## Heavy follow-ups

Keep raw MFT, broad EVTX Hunter, full Registry Hunter, Binary Hunter, FileFinder, and
wide YARA out of the standard baseline. Add only the smallest artifact and bounds that
answer the established question.

## Cross-platform use

Named groups are Windows-oriented. For Linux, run `artifacts linux-plan` against the
connected server inventory and execute its emitted explicit-artifact checks. For macOS,
select explicit server-supported artifacts. Do not assume Windows groups are portable.
