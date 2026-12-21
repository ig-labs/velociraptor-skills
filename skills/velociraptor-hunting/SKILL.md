---
name: velociraptor-hunting
description: Velociraptor cross-host hunt workflow for Windows, Linux, and macOS. Discover, classify, create, or safely reuse hunts, run grouped Windows and live Linux hunts, retry missing clients, analyze live results, review DetectRaptor, correlate artifacts, extract evidence only on request, analyze explicit snapshots or saved exports, and verify operator-requested stops while Velociraptor remains authoritative. Review candidate Autoruns CSVs offline and prepare approved GoldenDB updates. For one endpoint use velociraptor-host-analysis; to choose artifacts use velociraptor-artifact-selection.
---

# Velociraptor Hunting

Use [`vraptor investigate run`](../../docs/contracts/investigation-run.md#deep-agents-cli)
with an exact hunt ID or saved run ID (Deep Agents, `planner` route).
Use `--json` unattended. Relay questions to the operator, who alone grants authority.
`--auto` and console `/retry` apply only to clients.
Run `utils/link-codex-agents.sh --check` offline, then verify role availability in the case session. Keep one analyzer per hunt.

## Prefer existing hunt evidence

Use [native views](references/windows-hunt-orchestration.md#native-hunt-views) first for status, rosters and flags. Avoid ad hoc Python or jq parsing. Identify any missing field.

Search case hunts by question or artifact first. Check target, parameters,
time and rows. A subset may suffice. Report stopped or partial coverage.

Before collection, check `hunt native check` → `evidence_overlap`, explain
coverage or freshness gaps and get approval. A missing local baseline alone
is insufficient. Explicitly select other-case or template evidence.

## Analyze an existing hunt

For H.ID, review RUNNING or STOPPED results. Check live metadata and flow
status even without local state.

1. Reuse verified server profile, case root, investigation ID, same-server
   readiness and analyst settings. Ask only for connection or scope gaps
   left after checking saved settings.
2. Analyze existing evidence once. `--case-root` is the case folder's parent.

   ```bash
   vraptor analyze --hunt H.EXAMPLE --id IR1234 --case-root ~/cases \
     --server-profile lab
   ```

   Omit `--artifact` to review the hunt's declared artifacts. Preserve requested
   artifact/time filters and saved task policy; do not invent new bounds or model
   overrides. Windows Autoruns review needs `--profile autoruns` plus one exact
   Autoruns `--artifact`; use its specialized reference below for mixed hunts.
   Monitor to completion. Report changed findings, coverage, failures or decisions.
   Answer status requests from the latest observation.
3. Review `analysis-hunt.md`. For standard streaming results, retrieve retained
   candidates without inference (specialized Autoruns/stack review uses its native
   report and classification state):

   ```bash
   vraptor analysis-results --checkpoint \
     ~/cases/IR1234/hunts/H.EXAMPLE/analysis/hunt-analysis-state.json --limit 25
   ```

   Page through the selected candidates using the returned next offset. Correlate findings and evidence, make the bounded enrichment decision,
   then save `hunts/<hunt-id>/assessment-hunt.md` under the case directory using
   the [caller assessment contract](../../docs/reference/analysis-synthesis.md#caller-assessment-files).
   Label counts by hunt ID and scope (target roster, native counters or filtered artifact).
   Without a baseline, target execution is `not_assessed`. Keep result review separate.
   Use [triage criteria](references/task-intent-and-output.md#coverage-and-triage-candidates).
   Caller assessment does not require another analysis run.

If synthesis fails, use the checkpoint's recovery command. See
[existing hunts](references/existing-hunt-analysis.md) for refresh, paging
and specialized results. Check installed help for version differences.

For a failed-assessments-only request on an exhausted streaming hunt, check the
[archived run and exact failed chunk IDs](../../docs/reference/analysis-synthesis.md#recover-failed-hunt-assessments)
with `reassess failed-chunks`. Keep the original scope and run separate synthesis
on the joined candidates. A failed check leaves the request partial. Never expand
that request into a full rerun.

**Server prerequisite:** complete the [DetectRaptor bootstrap](../../docs/reference/detectraptor-bootstrap.md) for each new local or connected live/remote server before server work; a failed import blocks the workflow.

Use `vraptor analyze` for existing evidence. Collection, retries and GoldenDB uploads
remain explicit. See the [shared CLI contract](../../docs/contracts/cli.md).
`--synthesis full` is the default. Use `--synthesis none` only for preliminary-only
or caller-only review. Use `vraptor summarize --checkpoint PATH` for later synthesis.
Verify final review before calling a multi-input hunt complete.
`--skip-ai` disables all model calls for
deterministic preparation without an AI assessment; follow the
[shared output and status contract](../../docs/reference/analysis-skip-ai.md) and see the
[synthesis contract](../../docs/reference/analysis-synthesis.md) for saved-summary execution and
specialized-path limits.

Use `--debug-chunk-prompts 0` for every rendered part across selected hunts,
including DetectRaptor and Autoruns, with responses and retries. A positive N
captures the first N parts. The flag alone captures one.
For a cached Autoruns profile add `--fresh-autoruns-review` to preserve saved hunt
files. `--debug` is metadata-only. See [prompt exports and failed evidence](../../docs/reference/chunk-prompt-debug.md).

New analyses default to `triage-assessment`. Reasoning assigns priority.
Unbound routes use the selected profile. Check `vraptor ai config`.
Override with `--route-profile ROUTE=PROFILE`.
[Capture batches](../../docs/reference/analysis-synthesis.md#capture-triage-batches-for-shadow-review) or [reassess groups](../../docs/reference/analysis-synthesis.md#reassess-selected-flagged-items).
See [budgets](../../docs/model-execution.md#analysis-model-overrides)
and [setup](../velociraptor-engagement-setup/references/configuration.md#ai-analyst-configuration).

Use `velociraptor-artifact-selection` for unknown artifacts, parameters or
pivots, and `velociraptor-host-analysis` for one endpoint.

Follow the shared [Velociraptor operation authorization policy](../../docs/reference/velociraptor-operation-authorization.md)
and use the shared [server-profile and engagement context](../../docs/reference/velociraptor-engagement-context.md).
Apply the shared [finding enrichment workflow](../../docs/reference/indicator-enrichment-workflow.md)
to every material result before final publication. Read the
[analysis reduction contract](../../docs/reference/analysis-reduction-contract.md) before custom
reduction, filtering, or closure decisions.

## Linux hunt groups

Use [Linux hunt groups](../../docs/reference/velociraptor-hunt-flow-analysis.md#linux-hunt-groups)
for `linux-triage`, `linux-authentication` or `linux-persistence`.
`--linux-live-label` requires a controlled label reserved for live Linux clients,
including future members. Use `hunt monitor --group GROUP --initial-review`
for initial and incremental review. Linux Autoruns is live-only.
`Custom.Linux.Disk.*` requires a verified single-client disk plan.

## Autoruns and GoldenDB

Windows Autoruns hunt AI review (`--profile autoruns`, one hunt, one exact
Autoruns `--artifact`) needs a schema-10 GoldenDB (schema 9 remains readable).
Use `hunt run --profile autoruns --artifact Windows.Sysinternals.Autoruns.Filtered`
for filtered collection. Output paths are automatic. See the
[dedup AI and regex-only GoldenDB workflow](references/windows-persistence-autoruns.md#dedup-ai-review-and-regex-only-goldendb).
The retired `autoruns_test` and `autoruns_dedup` profile names are rejected. For
mixed hunts, select other artifacts separately. For focused stack count changes,
request-byte batching, and exact-identity rules, follow the
[accounting and identity contract](references/goldendb-maintenance.md#accounting-and-identity-diagnostics).

Potential GoldenDB rows never update trust automatically. GoldenDB changes
follow [goldendb-maintenance.md](references/goldendb-maintenance.md):

- For repository GoldenDB updates, review prospects, update the canonical
  `src/vraptor/resources/golden/autoruns-golden.csv`, then
  generate the complete database with `regex-build`. Follow the
  [CSV-first maintenance workflow](references/goldendb-maintenance.md#regex-only-database-migration-and-updates).
  Direct `regex-import` is for standalone databases, not repository
  maintenance; legacy exact/promotion writes are disabled for schema 10.
- For a supplied candidate Autoruns CSV targeting schema 6, use the
  [offline GoldenDB review workflow](references/goldendb-maintenance.md#offline-csv-review-and-repository-update):
  propose CSV updates, present them for review, and import approved additions
  locally. This branch needs no live readiness, case state, or API access; the
  live workflow below does not apply. The user can distribute the repository
  database update through a PR.

## Operating Contract

- Select exact incident/hunt intent or declared assessment discovery before scoping work; apply [task-intent and output policy](references/task-intent-and-output.md). Velociraptor server hunt state, flows, and result rows are authoritative.
- Before creating anything, enumerate every server hunt containing all requested artifacts. Artifact matching is case-insensitive and a request may be a subset of an existing multi-artifact bundle.
- Classify candidates as exact current case, generic template, different-IR template, or unrelated. Engagement identifiers and IR labels compare case-insensitively.
- Reuse only exact current-case hunts with matching parameters and scope. Prefer compatible multi-artifact hunts over duplicate single-artifact hunts. Disclose coverage.
- Calculate canonical run identity from source mode, artifact, effective parameters, timeout, OS or label scope, and available source-version data.
- Parameterized hunts validate the server start request and compiled collector
  before activation. Standard server-generated Boolean coercions do not change
  the requested values. Directly invoked embedded client dependencies and
  the native empty exclusion list are supported. Verify the full native
  request and positive scope of a held hunt before recovery. Avoid creating
  a duplicate. See [parameter binding](../../docs/reference/velociraptor-hunt-flow-analysis.md#parameter-binding-and-validation).
- A missing flow index on a verified, never-started paused hunt is reported as an
  inference, not result or target coverage. All validation still applies; see
  [paused hunt recovery](../../docs/reference/velociraptor-hunt-flow-analysis.md#paused-hunt-with-no-flow-index).
- Prefer successful terminal matches, then active or paused ones.
  Stopped and failed hunts remain reviewable without `--force-run`.
- For generic or other-IR templates, report all artifacts and parameters.
  Never reuse their results or change their state automatically.
- Require explicit `--authorize-template-create` after template review before
  creating a separate current-case hunt. Require `--force-run` before bypassing
  an exact prior current-case hunt. Record both decisions.
- Treat the local collection state as a pointer to the authoritative server
  hunt. Retain an original target baseline only when point-in-time fleet
  coverage or missing-client retry is required.
- Query live results with bounded server-side VQL. Keep ordinary returned rows
  in process memory.
- Persist compact state, filters, decisions, summaries, complete required
  aggregates, suspicious drill-down evidence and P2 flagged items.
- Regenerate `analysis-hunt.md` from `analysis/hunt-analysis-state.json`.
  Save findings, coverage, watermarks or query hashes, limitations and note
  references first. Attach context to the finding it explains.
- Treat snapshot, CSV export, and JSONL download as explicit evidence
  extraction. Never extract only to simplify implementation.
- Never stage prompts, API responses, review rows, decisions, databases, or
  model output in `/tmp`. Use stdin/stdout or private case-owned sibling paths.
- When the task requests a stop, execute it without a second prompt and verify server
  readback.

Targeting and case rules:

- `--target windows|linux` scopes by OS without include labels; use labels
  for macOS.
- `--include-label` or `--host-label` takes precedence over OS.
- `--exclude-label` narrows only a label-scoped hunt.
- No OS or include label means all eligible clients.
- `--engagement-id` selects local storage and defaults to `--server-profile`. Labels are independent.

## Collection lifecycle and advanced review

For an explicitly named hunt analysis, follow the existing-hunt branch above.
Steps 2–6 below concern collection selection/lifecycle; stacking, decisions and
manual review-memory publication apply only when those operations are needed.

1. Inspect saved readiness at session start and reuse valid `engagement.json`;
   it does not expire by age. Live commands validate
   `<case-root>/<id>/engagement.json` against the current API credential, server
   fingerprint and org before querying. Use `velociraptor-engagement-setup` only
   when it is missing, invalid, or affected by connection/credential/mapping
   changes or failures, then resume the existing hunt. Reuse successful session
   analyst checks instead of repeating setup/doctor for each hunt.
2. Select the smallest artifact and parameter set that answers the question.
3. Run `hunt native check`, then `hunt native ensure` or the public `hunt run`
   wrapper. Both paths discover candidates server-wide before mutation; grouped
   runs preflight every artifact before creating the first hunt.
4. Inspect the candidate classification/rank, source artifact set and parameters,
   human summary, run-identity hash, reuse decision, force decision, and mismatch rationale.
5. Reuse terminal-success or in-flight/paused exact current-case matches. If only
   a compatible generic or different-IR template exists, review it and obtain
   explicit `--authorize-template-create` permission. Its results remain out of scope.
6. Run `status` for target execution coverage and result availability.
   If the hunt has no local collection state or baseline, automatically use
   `ad_hoc_review`: review the complete server-reported result set and mark
   target execution `not_assessed` without blocking review completion.
7. Run `hunt analyze --hunt-id|--group` against live results. Use the explicit
   `--profile autoruns` workflow above for general Autoruns review. Other
   artifacts stream every row Velociraptor exposes, including rows already
   available from open flows, through token-bounded transient chunks; see
   [acquisition and transport sizing](references/live-analysis.md#acquisition-and-transport-sizing).
   Use text with `chat_summary` for operators and `--format json` for integrations.
8. Rerun to rebuild from Velociraptor. After a successful full run, `--update`
   merges flows completed since the saved cutoff. Publishing validated synthesis
   (`full`), preliminary candidates (`none`) or a grounded `complete_with_failures`
   fallback advances the cursor. Failed chunks or hard synthesis failures preserve
   the checkpoint and cursor. Retries revalidate decisions against current rows.
   Separate endpoint completion from scoped rows and chunks reviewed.
   `--synthesis none` leaves final review `not_requested`.
   See [recovery](../../docs/reference/analysis-recovery.md) and
   [`hunt monitor`](../../docs/reference/velociraptor-hunt-flow-analysis.md#monitor-existing-hunts) for multiple hunts.
9. Live analysis streams results. Use `--analysis-mode stack` for server-side
   prevalence or structured reduction. Only flagged groups are requeried for
   impacted machines and original rows before a second AI assessment.
   Declared Autoruns workflows select
   their specialized streaming stacks automatically; indicators, filters, and
   decisions require explicit stacking. Without a curated signature the runtime
   derives a validated ephemeral rare-first stack; never update
   `preferred-artifacts.json`. Chat-derived `--stack-field-preference` and
   `--stack-field-guidance` inputs are advisory, and a guided selection with no
   safe result stops for operator clarification. See
   [adaptive reduction](references/live-analysis.md#adaptive-reduction).
   Do not invoke generic `--analysis-mode stack` for DetectRaptor, and analyze
   mixed DetectRaptor/Autoruns selections separately; see
   [DetectRaptor requirements](#detectraptor-requirements).
10. Use bounded rows only to propose filters or select exact normalized groups.
   Sampling never accounts for unseen rows.
11. Requery suspicious groups for original rows and hosts. Submit decisions by
   `review_id`; every suppression requires an exact match count, disposition,
   and reason.
12. For structured or bounded reviews intended for harness publication, persist findings and
    coverage in `analysis/hunt-analysis-state.json`. For manual review outside
    `review_id`, append
    compact `analyst_review_memory`, then rerun `hunt analyze` to regenerate
    `analysis-hunt.md`.
    Ordinary caller review of accepted candidates instead writes
    `assessment-hunt.md`; it neither edits the harness checkpoint nor reruns
    analysis just to publish the caller's conclusions.
13. Verify the regenerated analysis contains the new memory and still exposes
    any unresolved structured-accounting or target-coverage blockers.
14. Repeat until no review items remain, result review is complete at the
    current aggregate watermark, and target execution has the required
    coverage; otherwise report the exact provisional/incomplete state.
15. Send every material finding through the bounded CTI enrichment decision,
    merge the returned context into that finding, and record `complete`,
    `partial`, or `not_applicable` before final publication.
16. Use `hunt snapshot`, `hunt native export-results`, or
    `hunt native download-results` only when durable evidence is required.

Use the shared `analyst-agent` only as a separate read-only semantic-review lane over bounded evidence. Hunt creation, retries, stops, and analysis checkpoint updates stay with the hunt workflow.

## Reference Routing

Read a reference only before work on its branch:

- [existing-hunt-analysis.md](references/existing-hunt-analysis.md): saved review versus refresh, candidate paging, or failure recovery for an exact hunt.
- [live-analysis.md](references/live-analysis.md): stacking, filters, decisions, drill-down, closure, or acquisition diagnosis.
- [windows-hunt-orchestration.md](references/windows-hunt-orchestration.md): grouped DetectRaptor, targeted Windows hunts, exact reuse, or missing-client retry.
- [windows-live-analysis.md](references/windows-live-analysis.md): Windows path, signer, PowerShell, DLL/.NET, normalization, and drill-down controls.
- [detectraptor-analysis.md](references/detectraptor-analysis.md): DetectRaptor fleet review (shared priority, correlation, disposition, and uplift).
- [extracted-evidence-analysis.md](references/extracted-evidence-analysis.md): explicit snapshot/export/download review.
- [windows-persistence-autoruns.md](references/windows-persistence-autoruns.md): live or focused Autoruns review.
- [goldendb-maintenance.md](references/goldendb-maintenance.md): GoldenDB updates, candidate CSV review, promotion, or publication.

Contracts: [ownership matrix](../../src/vraptor/resources/contracts/velociraptor-hunting-capabilities.json),
[output and closure policy](../../src/vraptor/resources/contracts/velociraptor-persistence-policy.json),
and [full/update transport behavior](../../docs/reference/velociraptor-hunt-flow-analysis.md).

## Public Commands

### Grouped or Targeted Windows Hunt

```bash
vraptor hunt run --id IR1234 --profile detectraptor \
  --task-mode compromise-assessment --response-depth standard \
  --question "Find Windows compromise leads"

vraptor hunt run --id IR1234 --artifact Windows.Search.FileFinder \
  --env 'Glob=C:\\ProgramData\\Vendor\\beacon.dll' --question "Find the known file"
```

Add `--force-run` only when a fresh exact collection is desired after reviewing
prior-match details. `run` stores `--task-mode` and the resolved
`--response-depth` in the group manifest. A later live `analyze` inherits them
when those flags are omitted; explicit analysis flags take precedence.

If discovery returns a generic or different-IR template, review the reported
source artifact set and parameters. To create a separate current-case hunt after
explicit authorization:

```bash
vraptor hunt run --id IR1234 --artifact IG.Windows.Sysinternals.Autoruns \
  --question "Review persistence" --authorize-template-create
```

This flag never retargets or mutates the source template and never reuses its results.

### Native Cross-Platform Check and Ensure

```bash
vraptor hunt native check --investigation-id IR1234 --target linux \
  --artifact Linux.Sys.Users
vraptor hunt native ensure --investigation-id IR1234 --target linux \
  --artifact Linux.Sys.Users
```

For a paused ID, [preview the whole saved bundle](references/windows-hunt-orchestration.md#resume-a-saved-hunt)
with `vraptor hunt resume --hunt-id H.ID` before approved activation.
`--activate-paused` is reuse-only. Reconcile every ID after errors.

### Status and Live Analysis

```bash
vraptor hunt status --id IR1234 --group DR-20260725T120000Z
vraptor hunt analyze --id IR1234 --group DR-20260725T120000Z
vraptor hunt analyze --id IR1234 --hunt-id H.1234 \
  --artifact DetectRaptor.Windows.Detection.Evtx
```

The ordinary command requires no chunking option. A full rerun rebuilds from
authoritative `hunt_results()`; `--update` resumes from the last successfully
published server cutoff, except detection-partitioned EVTX analysis, which
rejects `--update` and requires a full rerun. Strict `--time-after`/`--time-before`
bounds and repeatable logical `--time-field` roles filter server-side before
transport. Use the `event` role for EVTX. Bounded hunts require stream mode.
The verified matrix, default
mappings and source-specific roles are in
[analysis-time-filter-support.md](references/analysis-time-filter-support.md).
Bounded mixed-artifact runs persist exact expressions and `complete`, `partial`,
or `unsupported` time-filter coverage; partial filtering keeps overall coverage
partial.

To use fleet-prevalence stacking explicitly:

```bash
vraptor hunt analyze --id IR1234 --hunt-id H.1234 --analysis-mode stack
```

Apply a command-line indicator or approved filter reference when needed:

```bash
vraptor hunt analyze --id IR1234 --hunt-id H.1234 --analysis-mode stack \
  --indicator 'Evidence=beacon\\.dll|rundll32' \
  --filter-reference /path/to/hunt-filters.json
```

Live `hunt analyze --query-timeout-seconds N` caps each API query including
streaming waits. Default 0 preserves internal deadlines. See the
[query deadline contract](../../docs/reference/velociraptor-logging.md#optional-live-analysis-query-deadline).

### Missing-Client Retry

```bash
vraptor hunt retry-missing --id IR1234 --hunt-id H.1234 \
  --after-hours 24 --max-attempts 1 --batch-size 100
```

This writes policy only. A later live analysis pass requeues only original
baseline clients with no flow. Retry state stores client IDs and attempt
timestamps, not result rows.

### Explicit Evidence Extraction and Offline Review

```bash
vraptor hunt snapshot --id IR1234 --hunt-id H.1234
vraptor hunt analyze --snapshot /path/to/snapshot.json
vraptor hunt native export-results --investigation-id IR1234 --hunt-id H.1234
vraptor hunt native download-results --investigation-id IR1234 --hunt-id H.1234
```

`hunt analyze --hunt-id` and `hunt analyze --group` never resolve
`latest.json` and never create a snapshot. Use `hunt analyze-saved` only for an
explicit existing export/download manifest.

### Stop and Verify

```bash
vraptor hunt native stop --investigation-id IR1234 --hunt-id H.1234
```

## DetectRaptor Requirements

Use the [fleet adapter](references/detectraptor-analysis.md) and the
[DetectRaptor contract](../../docs/reference/detectraptor-analysis-contract.md).
DetectRaptor defaults to stream-only review: use accounted streaming rather than
generic stack analysis, and do not sample, generate filters, or apply
exclusions. EVTX automatically groups exact payloads only for large, materially
reducible detections, without hash equivalence or a signature-count ceiling;
group review receives the complete exact payload. Write compact uplift-review
candidates to `analysis/detectraptor_whitelist_candidates.csv`, never generated
ignore rules. Follow machine-validated priority, use prevalence only as context,
retrieve exact host rows, perform cross-artifact correlation, and require
fleet/replay validation for reusable rule-uplift proposals.

Before replay, inspect `vraptor reports hunts --id CASE --case-root PATH` offline.
Revalidate compatible decisions. Use `--check --require-audit` for required independent review.

## Persistence and Output Contract

Normal live analysis writes compact control products under:

```text
<case_root>/<id>/hunts/<hunt_id>/
  analysis-hunt.md
  analysis/
    hunt-analysis-state.json
    finding-evidence.md  # optional, manager-selected full projected rows
    filters.json         # only when filter records exist
```

Read the [persistence and output details](references/live-analysis.md#persistence-and-output-details)
for checkpoint bounds, persistence classification, debug/logging controls,
recovery/reference semantics, aggregate review, and report-rendering limits
before operating those lanes. Transient source rows, prompts, model
transcripts, aggregate parts, and failed chunk payloads are not persisted by
default.

`analysis-hunt.md` is the cumulative hunt assessment and task memory. The
generic flow-analysis coordinator is its sole writer and atomically composes
generic and compact specialized state after every pass. Do not edit it directly.
A custom review that must enter the harness report persists compact
`analyst_review_memory` (step 12) with the artifact, review time, source row
count, source watermark or query hash, coverage statement, assessment,
limitations, and case-note reference. Caller-owned `assessment-hunt.md` keeps
its checkpoint provenance and coverage without modifying harness state.

`hunt-analysis-state.json` holds compact watermarks, coverage, reviewed
branches, findings, review memory, run identity, query metadata, source
identifiers, closure blockers, and the persistence manifest; ordinary result rows
are never stored as bulk evidence in state, analysis memory, or command
responses. Incompatible existing analysis files fail before processing and are
preserved: move unrelated historical files into the case reviews directory
outside the analysis tree, or correct their format/classification, then rerun.

Allowed evidence-bearing exceptions are:

- explicit immutable snapshots, exports, or downloads;
- the attested Autoruns `autoruns_potential_golden.csv` candidate set;
- exact suspicious drill-down outputs tied to a finding outside the streaming
  Autoruns lanes; and
- explicit interoperability outputs requested by the operator.

Explicit export and download manifests include persistence authorization tied
to their hunt and artifact source identifiers.

Autoruns focused and GoldenDB outputs are defined in
[windows-persistence-autoruns.md](references/windows-persistence-autoruns.md).

## Closure Guardrails

- A sampled, token-limited, or group-truncated result branch cannot be reported
  as complete.
- In `managed_collection`, preserve target-execution coverage separately and
  require the necessary point-in-time scope before making fleet-wide closure or
  missing-client claims.
- In `ad_hoc_review`, accept the selected Velociraptor hunt as authoritative,
  mark target execution `not_assessed`, and allow complete result-set review.
  Do not translate result-set completion into a claim about nonresponding hosts.
- A pass returns up to 1,000 raw/direct/sample/drill-down rows. Generic stacks
  review all aggregates. Split review assesses up to `--max-stack-groups` flags
  per pass. Legacy retains up to 100. Manual and specialized queues keep their
  configured group and 200,000-token limits.
- Known-bad matches remain visible through approved suppressions.
- Detection names define analyst scope; suppress the profile-approved
  evidence-bearing field, not the detection name.
- Validate candidate filters server-side before they remove rows.
- Normalized groups are pivots unless the artifact reference explicitly allows
  closure and all hidden-variant and hijack-risk checks are recorded.
- Requery suspicious normalized groups against original hunt rows.
- Running-hunt result-review coverage and target-execution coverage are
  separate. Row-count changes invalidate prior closure watermarks.
- A nonzero aggregate result count with zero acquired aggregate rows fails
  closed. Never publish zero-row completion for that contradiction.
- Flow inventory and result acquisition are separate: open and unknown flows
  remain visible in target-execution coverage while any rows already exposed by
  `hunt_results()` are reviewed.
