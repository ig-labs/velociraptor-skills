---
name: velociraptor-collection
description: Queue or exactly reuse (ensure), monitor, analyze through collect analyze, and explicitly export one-host Velociraptor flows, including collection groups such as run execution, focused artifacts, bounded timelines and saved-request recovery. Use for one-host collection and collect analyze runs and immutable exports. Not for open-ended host investigation; use velociraptor-host-analysis.
---

# Velociraptor Collection

**Server prerequisite:** complete the [DetectRaptor bootstrap](../../docs/reference/detectraptor-bootstrap.md) for each new local or connected live/remote server before server work; a failed import blocks the workflow.

Use this skill for one-host collection mechanics. Use `velociraptor-host-analysis`
for investigations and `velociraptor-hunting` for cross-host questions. For
existing evidence only, `vraptor analyze --flow F.ID --client C.ID --id ID`
never collects; see the [shared CLI contract](../../docs/contracts/cli.md).

The CLI defaults to `--synthesis full`; use it for normal analysis, including
when Codex is the caller. Add `--synthesis none` only when preliminary-only
analysis or caller-only final review is requested, then review the validated
candidates in the caller. Use `--skip-ai` when only deterministic preparation is
requested; it takes precedence and prevents all model calls, and a prepared
result is not an AI assessment. Save caller-reviewed host conclusions as
`assessment-host.md` and hunt conclusions as `assessment-hunt.md`. Before using
these modes, read the shared
[synthesis contract](../../docs/reference/analysis-synthesis.md)
(candidate/context pagination, saved-summary-only execution, coverage, and the
[caller assessment files](../../docs/reference/analysis-synthesis.md#caller-assessment-files)
provenance and freshness rules) or the
[no-AI preparation contract](../../docs/reference/analysis-skip-ai.md)
(outputs, limitations and review status).

Use `--debug-chunk-prompts [N]` with `collect analyze`, `analyze --flow` or
`analyze --request`. Use 0 for every rendered chunk, including Autoruns and
DetectRaptor. A positive N caps the total across all artifacts and flows in one
invocation. The flag alone saves one chunk. Each selected chunk retains its
responses and retries. Host `--skip-ai` saves prompts only.
Use `--debug` to inspect provider status, request IDs and retries in the validation report.
See the [prompt export contract](../../docs/reference/chunk-prompt-debug.md).

Read the shared [authorization policy](../../docs/reference/velociraptor-operation-authorization.md)
before `--force-run`, retries, cancellation or any action beyond normal
collection, reuse, monitoring and explicit export; the
[analysis reduction contract](../../docs/reference/analysis-reduction-contract.md)
before scoping a question, judging coverage or handing results to another
workflow; and the [server-profile/engagement context](../../docs/reference/velociraptor-engagement-context.md)
when choosing `--server-profile`, case paths or readiness.

## Core rules

1. Reuse valid `engagement.json`; use `velociraptor-engagement-setup` only when
   readiness is missing, invalid, or affected by connection/credential/mapping
   changes or failures. Do not rerun setup/doctor for every collection; keep
   automatic CLI validation enabled.
2. Prefer exact client ID and reject ambiguous hostname resolution.
3. Treat Velociraptor flow state and result rows as authoritative.
4. Match prior flows by client, artifact, effective parameters, bounds, and timeout.
5. Reuse terminal-success or in-flight exact matches.
6. Require operator authority for replacement collections. Preview
   `recovery_plan` and `recovery_counts` with `collect check` and the original
   arguments. For an automated investigation, keep [recovery](../../docs/contracts/investigation-run.md#selective-baseline-recovery)
   in the same run. New standard approvals include one automatic selective
   retry per client baseline unless disabled with `--no-auto-retry`. Check
   the receipt before further work. For an eligible unsubmitted baseline
   the operator can preview with `/retry` in `investigate run --chat`.
   For authorized standalone retries, add `--retry-failed-flows` to
   `collect ensure` or `collect analyze` with those arguments. Successful or
   open exact flows are reused, failed ones replaced and missing ones queued.
   Unresolved state blocks the plan. Use a saved request ID for analysis
   recovery or polling; selective replacement uses the original selection.
   Polling retains the original queue time, candidate flow IDs and reuse
   decision. If another analysis owns the host, read the saved partial report
   and resume the same request after that writer finishes.
7. Keep ordinary evidence server-side and in process memory.
8. Query every successful artifact result component exactly once per analysis run.
9. Never export as a fallback for failed analysis.
10. Treat an explicit export command as authorization; do not ask twice.

## Canonical workflow

"Run execution" or another collection group means collect/reuse **and analyze**
unless the user explicitly requests collection-only, planning, or no AI. Use
`collect analyze` even when all exact flows are already complete; do not stop at
`collect ensure` or wait for a second analysis request. Existing-evidence-only
requests retain the `analyze` route. Follow the shared
[intent, continuation, and completion rules](../../docs/reference/velociraptor-operation-authorization.md#collection-intent-and-completion):
keep monitoring unfinished flows, analyze terminal artifacts as they arrive, and
verify the saved analysis checkpoint, final review, and coverage before closing.

Run one command:

```bash
vraptor collect analyze \
  --investigation-id IR1234 \
  --server-profile lab7 \
  --client-id C.1234abcd \
  --question "What activity is malicious, security-relevant, or useful host context?"
```

`collect analyze` performs the complete deterministic workflow:

1. fail closed unless setup readiness verifies the site/API identity, hash and provisioning; readiness has no age expiry;
2. resolve one exact client;
3. verify server artifacts, then ensure or exactly reuse per-artifact flows;
4. pass confirmed terminal artifacts to analysis during submission when available,
   then manage one batched poll cycle for all saved Flow IDs.
5. Dispatch each newly terminal artifact once while other flows continue.
6. project preferred fields and query each result component through repeatable 100,000-row `source()` windows, streamed in 5,000-row gRPC packets (packet growth and size fallback: [export-and-state.md](references/export-and-state.md#state-paths));
7. create one logical task per artifact;
8. send a fitting artifact as one review batch, including entry-level Autoruns and DetectRaptor flows;
9. split only oversized artifacts into contiguous token-bounded chunks;
10. schedule chunk/direct tasks within the selected profile's limits. New analyses default to [split triage and assessment](../../docs/reference/analysis-synthesis.md#triage-and-assessment). The runtime saves each flagged item before reasoning assigns priority. Check the saved row when a report describes a field as missing. [Reassess selected items](../../docs/reference/analysis-synthesis.md#reassess-selected-flagged-items) for follow-up questions. To check for missed rows, [capture the native batches](../../docs/reference/analysis-synthesis.md#capture-triage-batches-for-shadow-review) when starting analysis;
11. validate request-wide `Sxxxx-R<number>` component-row references and field selections, hydrate evidence in Python, and apply the configured correction budget (two extra attempts by default);
12. synthesize chunked artifacts, then synthesize multiple artifact results once;
13. atomically write one terminal `complete` or `failed` artifact summary/component
    and one `request-analysis.json` checkpoint per completed request;
14. refresh cumulative `analysis-host.md`, then publish compact JSON and current-request `host-analysis-state.json`.

Collection analysis returns material findings to the owning host coordinator.
That coordinator applies the bounded
[finding enrichment workflow](../../docs/reference/indicator-enrichment-workflow.md)
and merges the result; collection workers and CTI workers do not compete to write
`analysis-host.md`.

The standard readiness state is `<case-root>/<id>/engagement.json`; use `--readiness-manifest PATH` only for an explicit diagnostic override. One coordinator owns the event watcher and dispatches ready artifacts. After five minutes without a new terminal flow, it switches to status checks. At ten minutes of monitoring it hands back the pending flows with suggested next-check times. On the next AI pass, check the exact request once and resume analysis when evidence is ready. See [host flow monitoring and handoff](../../docs/reference/analysis-recovery.md#host-flow-monitoring-and-handoff).
Supply one exact client ID. The default Windows collection type is `all`.
For [automated host analysis](../../docs/contracts/investigation-run.md#automated-host-investigations),
the tracked `host_analysis` action uses this same workflow. A new automated
run authorizes eligible standard work. Check the resolved selection and leave
exceptional requests and collection retries to the operator.
For a blocked automated baseline, report the failed IDs, reusable sources
and missing sources from `collect check`. The operator can [resume with
named failed flows](../../docs/contracts/investigation-run.md#selective-baseline-recovery).
Use repeated `--urgent-artifact ARTIFACT` for specific first-pass artifacts in
the request. Unselected artifacts use normal dispatch. Reused flows retain
their original priority. See the [mixed-priority CLI example](../../docs/dfir-cli.md#mixed-priority-host-collection).
Use `--bundle ir-fast-live` for live Windows triage. Use the
[targeted workflow](references/collection-types.md#fast-live-follow-ups) for
driver, library hijacking, and ZoneIdentifier collections. Named profiles
including `all` select urgent first-pass artifacts automatically.
Choose artifacts using the [lightweight candidates by evidence group](references/collection-types.md#lightweight-urgent-candidates).
Use the saved request to continue analysis after that check when the flow IDs are present.

```bash
vraptor collect analyze \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --request-id REQUEST_ID \
  --question "Was malicious execution observed?"
```

For a missing flow ID, run `collect check` with the original target and
collection arguments. If it reports `reconcile_pending_submission`, repeat
the authorized `collect ensure` selection without forcing. If attribution
remains ambiguous, inspect the intent and server flow history. For a
confirmed pre-submission failure, resolve its cause and check the corrected
selection before submitting it within the authorized scope.

Missing non-terminal local analysis is reconstructed from the saved Velociraptor
flows. The summary reports reused, newly accepted, failed and waived chunks for
this pass. Count split assessment tasks separately from source chunks.
Inspect saved coverage with `vraptor reports recovery --case-root PATH --id CASE`.
Partial native flows remain incomplete after review of all returned rows.
Use `--retry-failed --request-id REQUEST_ID` to resume failed stages
while reusing accepted chunks and artifact candidates. Only the legacy protocol
can make an extra AI repair call after a chunk exhausts its corrections.
`--chunk-repair-limit N` defaults to 4 per run and 0 disables repair.
Review failed chunks in the summary and the request's `analysis/failed-chunks.json`.
After operator review, `--waive-failed-chunk KEY --waive-reason TEXT` publishes
the accepted chunks with that gap. `--reset-artifact NAME` and
`--reset-analysis` explicitly discard accepted local work. These options require
the exact request and never recollect evidence. Read the shared
[correction and recovery contract](../../docs/reference/analysis-recovery.md)
for separate correction settings, default failure diagnostics and retention.
Use `--rebuild-host-summary` to rebuild the cumulative host report from completed request checkpoints without analyst execution.

Inspect sizing without launching analyst agents:

```bash
vraptor collect analyze \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --collection-type execution \
  --question "Was malicious execution observed?" \
  --plan-only
```

## Analyst settings

**AI analyst settings:** inspect with `vraptor ai config` and `vraptor ai doctor`; run-only overrides include `--model`, `--reasoning-effort`, `--execution-profile`, `--ai-config-file`, `--max-input-tokens` and `--max-output-tokens` ([full list](../../docs/model-execution.md#analysis-model-overrides)). Setup: [AI analyst configuration](../velociraptor-engagement-setup/references/configuration.md#ai-analyst-configuration). Budgets and execution: [model execution](../../docs/model-execution.md).

`collect analyze` accepts `--max-input-tokens max --max-output-tokens max`; see
[analysis model overrides](../../docs/model-execution.md#analysis-model-overrides)
for precedence, deployment ceilings and the input/output minimums. Chunk,
artifact-correlation, and final synthesis stages use the code-owned
`high-volume`, `reasoning`, and `synthesis` routes. Saved bindings apply automatically.
Unbound routes use the selected profile. Override with `--route-profile ROUTE=PROFILE`.
See [analysis route profiles](../../docs/model-execution.md#analysis-route-profiles). The stdin runner disables
user config, persists no prompts/CSV, and hydrates values in Python. Transports,
credential boundaries and the read-only, no-network Codex app-server turn are in
[provider analyst execution](../../docs/reference/provider-api-execution.md).

## Collection routing

- For [one Linux host](../velociraptor-host-analysis/references/linux-host-analysis.md#inventory-and-plan),
  pass the validated `--linux-plan PATH` to `collect check` and, after approval,
  to `collect analyze`. Use the handoff for subsequent checks and analysis.
  Linux Sysinternals Autoruns requires a live Linux target.
  For a [mapped Linux disk](../velociraptor-host-analysis/references/linux-host-analysis.md#mapped-linux-disks),
  keep the verified disk plan through dispatch. Run each search with its
  own parameters. Never fall back to unscoped artifact commands.
  For [Linux disk timelines](../velociraptor-host-analysis/references/linux-timeline-filesystem.md#mapped-disk-timeline)
  use the saved Linux plan. The separate `--collection-type timeline` selects Windows sources.
  Use [disk-review](../velociraptor-host-analysis/references/linux-host-analysis.md#additional-disk-evidence)
  for selected custom disk sources. Recheck saved flows before any new dispatch.
  A present empty value can represent `N` for a verified boolean. See the
  [comparison rules](../../docs/contracts/cli.md#linux-investigations).
- `--bundle ir-standard-live`: capability-aware running-endpoint IR baseline.
- `--bundle ir-standard-disk`: capability-aware mapped-disk IR baseline with
  volatile sources recorded as `not_applicable`.
- repeated `--collection-group`: custom combinations of `signal-triage`,
  `volatile-state`, `execution-history`, `identity-state`,
  `persistence-state`, `authentication-lateral`, `script-execution`, and
  `defense-evasion`; requires explicit `--target-mode`.
- `triage`: DetectRaptor plus PublicIP leads.
- `network`: live Netstat and DNS cache.
- `execution`: focused execution artifacts.
- `persistence-expanded`: startup, services, tasks, WMI, and Autoruns.
- `lateral-movement`: remote access, explicit logon, mounted resources, services.
- `all`: the legacy Windows baseline plus a live process list, with urgent
  scheduling for selected first-pass artifacts.
- `timeline`: bounded MFT and EVTX correlation.
- `exfiltration`: concrete staging or transfer hypothesis.
- `registry`: explicit full Registry Hunter request only.
- `--artifact`: exact server-supported artifacts.

Pin `--artifact Windows.Sysinternals.Autoruns.Filtered` in a live persistence group
or bundle to change only its Autoruns source. See [collection types](references/collection-types.md).

For one Windows host with multiple policy groups, use `--group-review progress`
to publish group coverage as each artifact returns. One completion notification
can expose several finished flows. The coordinator processes their requested
result components and credits each accepted artifact to every group that uses it. See the
[single-host group review example](../../docs/reference/analysis-synthesis.md#single-host-group-review).

Before a new IR bundle, use the read-only resolution command when the operator
needs to inspect capability and applicability without flow lookup or mutation:

```bash
vraptor collect plan \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --bundle ir-standard-live
```

The resolved policy records core, recommended, optional, alternative,
applicability, and cost state. A missing core source blocks an explicitly
requested lane. In a standard bundle it marks that lane `core_missing` while
other resolvable lanes continue with degraded coverage. Recommended and
optional gaps never become clean absence. One selected physical artifact may
serve multiple logical groups and is collected only once.

For one explicit artifact, use `--env KEY=VALUE` for collection parameters and
`--analysis-input KEY=VALUE` for analysis constraints. Use `--flow-timeout-seconds`
for endpoint collection and `--poll-timeout-seconds` for local waiting.
For `collect analyze`, `--query-timeout-seconds N` caps each API query, including
client/flow lookup, polling queries, result acquisition and drill-down. The
default `0` adds no ceiling; shorter internal query limits remain effective.
It also works with `--request-id` and does not change collection parameters or
flow reuse identity. Streamed deadlines include pauses for AI capacity. This
option does not change endpoint execution, overall polling or model timeouts.

## Bounded timeline

Use only after evidence identifies an interval:

```bash
vraptor collect analyze \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --collection-type timeline \
  --date-after 2026-08-07T07:00:00Z \
  --date-before 2026-08-07T08:00:00Z \
  --question "What changed in the suspicious interval?"
```

## Low-level collection and export

For selected file contents, follow the [uploaded-file workflow](references/export-and-state.md#review-uploaded-files).

Use `collect check`, `ensure`, `queue`, `status`, and `poll` for explicit collection
operations. Their output explicitly notes that they do not run analysis or final
review. Do not interpret a collection command completing as analysis completion. `queue` and `ensure` poll by default. Pass the exact `--request-id` when
recovering saved state.

Progress: these commands, `export`, `export-registry-hunter`, and `hydrate` emit
flushed, evidence-free `DFIR-STATUS v=1 scope=collection` markers on stderr and
append the same `op-v1-*` correlation id to
`<case-root>/<id>/logs/velociraptor-progress.log`, keeping their JSON result on
stdout. Inspect with `vraptor logs show|follow|status --id <id>`; `show` and
`follow` filter by `--operation`, `--level`, `--since`, `--scope`, `--hunt-id`,
and `--task-id`. Use `--no-progress` when stderr is not drained and
`--progress-interval-seconds N` to adjust heartbeat frequency. Progress is
transient visibility: durable request state, coverage, and export manifests stay
authoritative, and silence is not proof of a remote stall. Reply to status
requests from the latest observation. Send unsolicited updates when a
finding, coverage, failure or required decision changes. Details:
[logging reference](../../docs/reference/velociraptor-logging.md#progress-logging)
and the collection [progress log](references/export-and-state.md#progress-log).

Inventory validation precedes flow lookup. Submission/discovery are bounded to 60
seconds; `artifact_preflight` and `queue_progress` expose failures and provenance.
When preflight reports unavailable artifacts, follow
[server-capability recovery](../velociraptor-artifact-selection/SKILL.md#server-capability-recovery).

Export only for immutable preservation, offline review, or interoperability:

```bash
vraptor collect export \
  --investigation-id IR1234 \
  --client-id C.1234abcd \
  --request-id REQUEST_ID \
  --collection-type execution
```

Read [export-and-state.md](references/export-and-state.md) and
[registry-hunter.md](references/registry-hunter.md) when needed.

## Failure behavior
- Preserve success, empty, partial, failed, missing, and timed-out states separately.
- Fail closed on stale/mismatched readiness; resolve live targets dynamically and retain exact-target binding for local dead-disk and legacy manifests.
- Fail before queueing when a selected physical artifact disappears or an
  explicitly requested IR lane has no available core source. Standard bundles
  continue other lanes while recording missing core, recommended, optional,
  and inapplicable sources.
- Never poll a saved request whose required artifact flow ID was not recorded.
- Do not infer absence from zero rows without applicability and adjacent evidence.
- Fail if effective server arguments differ from the request.
- Fail closed when the analyst runner is disabled, missing, or exceeds token limits.
- A chunk that exhausts its correction budget and any eligible repair remains a coverage gap. Do not sample around it. Report `accepted after AI repair` labels with any finding from those rows.
- Do not write evidence, prompts, model output, or review decisions under `/tmp`.
- Raw analyst output, stderr and execution manifests are transient, except explicitly requested prompt exports. Durable summaries, checkpoints and current state contain compact results, provenance, failures, retry counts and coverage. Reference-only accepted chunk decisions support failed-stage recovery; bounded value-free diagnostics are saved normally. Source aliases bind request, organization, client, Flow, artifact and result component; chunking never renumbers source rows. Derived host-state snapshots are no longer archived on request switching.
