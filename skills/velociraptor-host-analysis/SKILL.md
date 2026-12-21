---
name: velociraptor-host-analysis
description: Perform evidence-backed investigation of one Velociraptor endpoint on Windows, Linux, or macOS by client ID, hostname, collection scope, or explicit artifact, through exact-flow reuse and the configurable artifact-scoped analyst pool. Not for cross-host questions; use velociraptor-hunting.
---

# Velociraptor Host Analysis

**Server prerequisite:** complete the [DetectRaptor bootstrap](../../docs/reference/detectraptor-bootstrap.md) for each new local or connected live/remote server before server work; a failed import blocks the workflow.

Analyze one endpoint. Use `velociraptor-hunting` for cross-host questions and
`velociraptor-artifact-selection` when the required artifact is unknown. For
existing evidence only, `vraptor analyze --flow F.ID --client C.ID --id ID`
never collects; see the [shared CLI contract](../../docs/contracts/cli.md).

For automated host analysis, follow the [native host workflow](../../docs/contracts/investigation-run.md#automated-host-investigations).
Use `investigate run --auto` with the exact client and goal. A new automated
run authorizes standard collection, one automatic selective retry of confirmed
baseline failures and bounded follow-ups on that client. Use `--no-auto-retry`
to opt out at creation or suppress the retry for one resume.
Leave any additional `investigate grant` decision to the operator.
Use `--baseline existing` for existing evidence only. Resume with
`investigate run --run RUN_ID --json` using the same case and connection.
For a human operator who wants readable results and follow-ups, use
[`--chat`](../../docs/contracts/investigation-run.md#investigation-console) in place of `--json`.
Chat shows live progress. Use `/ask QUESTION` for immediate read-only
answers from saved work and `/lead TEXT` to queue further investigation
under the existing permissions.
The runtime calls the shared host workflow. Never launch a second collection
to advance the same run. Check `automation.plans[].automatic_retry` and the
resulting receipt. If still blocked with `NotSubmitted`, inspect `actions[].recovery`
when available and preview the original selection with `collect check`.
In the console, direct the operator to `/retry` at `You >` for the same
read-only check. Leave [manual retry](../../docs/contracts/investigation-run.md#selective-baseline-recovery)
approval to the operator. Review the saved assessment, required questions,
evidence references and coverage before closure. Report blocked leads and
their exact next steps.

When the operator requests a standalone Deep Agents investigation, use
[`vraptor investigate run`](../../docs/contracts/investigation-run.md#deep-agents-cli)
with the exact client ID and goal, or resume the saved run ID. The `planner`
route controls Deep Agents. Use `--planner-profile NAME` to override it for one
invocation. For existing evidence only, start with `--max-remote-actions 0`
and check the terminal confirmation. Server reads and model calls still use
the network. Operators can answer clarifications in the terminal. Use `--json` for unattended runs and
surface questions with their IDs. Check pending actions before resuming and
leave grants to the operator. Verify the underlying
host report and coverage before treating the provisional assessment as final.

The CLI defaults to `--synthesis full`; use it for normal analysis. Only add
`--synthesis none` when preliminary-only analysis or caller-only final review is
requested. In that mode, retrieve bounded candidates with
`vraptor analysis-results` and perform the final evidence review and
cross-artifact correlation here. Use `--skip-ai` when only deterministic
preparation is requested; it takes precedence and prevents all model calls, and
a prepared result is not an AI assessment. Save caller-reviewed host conclusions
as `assessment-host.md` and hunt conclusions as `assessment-hunt.md`. Before
using these modes, read the shared
[synthesis contract](../../docs/reference/analysis-synthesis.md)
(saved-summary reuse, pagination, partial coverage, preliminary labels, and the
[caller assessment files](../../docs/reference/analysis-synthesis.md#caller-assessment-files)
provenance and freshness rules) or the
[no-AI preparation contract](../../docs/reference/analysis-skip-ai.md)
(outputs, limitations and review status).

Read only what the task needs, before the step it governs:

- [operating-contract.md](references/operating-contract.md) before a
  `--force-run` decision, resume, reset or forward validation, or when worker,
  flow-ranking or saved-state boundaries matter.
- The shared [authorization policy](../../docs/reference/velociraptor-operation-authorization.md)
  before `--force-run`, retries, cancellation or any action beyond normal
  collection, reuse, monitoring and explicit export.
- The [analysis reduction contract](../../docs/reference/analysis-reduction-contract.md)
  before scoping a question, judging coverage or handing results to another
  workflow.
- The [finding enrichment workflow](../../docs/reference/indicator-enrichment-workflow.md)
  for each material finding (workflow step 12).
- The [server-profile/engagement context](../../docs/reference/velociraptor-engagement-context.md)
  when choosing `--server-profile`, case paths or readiness.

## Non-negotiable rules

1. Resolve one exact client, preferring client ID.
2. Execute normal workflow actions without another approval prompt.
3. Treat Velociraptor as authoritative and keep ordinary evidence server-side.
4. Reuse exact terminal-success or in-flight flows.
5. Confirm authority before replacing failed flows or forcing fresh collection.
6. Use only `collect analyze` for automatic collection and analysis.
7. Let the CLI schedule artifact and chunk agents within the configured concurrency limits.
8. Require validated line-oriented analyst results; models select source references
   and field names, while Python hydrates exact evidence values.
9. Publish supported findings only after final review: caller review with
   `--synthesis none`, or validated harness dispositions with `--synthesis full`,
   including one artifact/chunk.
10. Export only on explicit request or evidential need, never to rescue analysis.
11. Use skill contracts and documented `vraptor --help`; do not inspect Python
    implementation to discover investigation workflow or CLI semantics.
12. Never manually construct readiness manifests or poll a saved request without
    every required flow ID.

## Workflow

Requests to investigate a host or run a collection group imply collection/reuse
through analysis and final review, unless explicitly limited to collection-only,
planning, no AI, or existing evidence. Completed collections alone do not finish
the task. Follow the shared
[intent, continuation, and completion rules](../../docs/reference/velociraptor-operation-authorization.md#collection-intent-and-completion)
for long-running monitoring, exact-request resume, and completion checks. An
already validated matching analysis checkpoint may be reused.

1. Inspect saved readiness at session start and reuse valid `engagement.json`.
   Use `velociraptor-engagement-setup` only when missing, invalid, or affected by
   connection/credential/mapping changes or failures. Reuse successful session
   analyst checks; do not rerun setup/doctor for every collection. Automatic CLI
   validation remains enabled.
   Readiness has no age expiry and is bound to setup provenance,
   API identity/hash, server fingerprint, org, and live provisioning at `<case-root>/<id>/engagement.json`.
2. Resolve the exact client and case directory. If asked for current findings
   during an existing request, render its saved reviews immediately:
   `vraptor reports render --case-root PATH --id CASE --host HOST --request-id REQUEST`.
   Use the returned report and its as-of coverage. Keep the active coordinator
   running. Defer resume, synthesis retry and fresh collection to requests for
   further work. To inspect [saved recovery options](../../docs/reference/analysis-recovery.md#inspect-saved-host-reviews-offline),
   use `vraptor reports recovery --case-root PATH --id CASE`. Separate native
   execution, triaged rows, scoped review, time validation and final review.
   A zero-flag artifact still requires the final host review in full mode.
3. Select `--task-mode host-forensics` for incident and machine deep dives.
   Select response depth independently: `rapid` for high-signal triage,
   `standard` for normal review, or `deep` for full bounded forensic chronology.
   Use `--task-mode compromise-assessment` only when environment discovery is
   explicitly requested.
4. For Linux, use the [Linux plan workflow](references/linux-host-analysis.md#inventory-and-plan).
   For a [mapped Linux disk](references/linux-host-analysis.md#mapped-linux-disks)
   verify the disk plan and use its file-based selections. Keep the VM's
   architecture, uptime and check-in separate from historical host evidence.
   Use [`--mode disk-timeline`](references/linux-timeline-filesystem.md#mapped-disk-timeline)
   for file timestamps with optional WTMP and persistent journal correlation.
   Use [disk-review](references/linux-host-analysis.md#additional-disk-evidence)
   for explicit monitoring, persistence or package history evidence.
   Pass `--linux-plan PATH` to `collect analyze`. Linux Sysinternals Autoruns
   is live-only and uses Linux registration fields. Keep Windows GoldenDB
   separate. For macOS, use inventory-validated explicit artifacts.
5. For Windows, run the canonical command once:

   ```bash
   vraptor collect analyze \
     --investigation-id IR1234 \
     --server-profile lab7 \
     --client-id C.1234abcd \
     --task-mode host-forensics \
     --response-depth deep \
     --question "What activity is malicious, security-relevant, or useful host context?"
   ```

   Optionally add `--query-timeout-seconds 1800` for a 30-minute ceiling on each
   API query. Default `0` adds no limit and preserves shorter internal deadlines.
   This applies to fresh and saved-request analysis, including result queries
   and drill-downs. Streamed deadlines include waiting for downstream AI capacity;
   endpoint collection and polling timeouts remain separate.

6. Add `--artifact Windows.Forensics.Prefetch` for one artifact or
   `--collection-type execution` for a focused bundle.
   For concurrent Windows persistence and execution triage, use the policy groups
   `persistence-state` and `execution-history`. Select `--group-review progress`
   for source coverage, or `--group-review specialist` with full synthesis for
   provisional relationships between accepted findings. See the
   [CLI example](../../docs/reference/analysis-synthesis.md#single-host-group-review).
7. Let the CLI verify server artifacts, ensure/reuse flows, and manage one batched
   poll cycle. One in-process coordinator tracks queued/running artifact keys in
   memory. It can start reviewing confirmed terminal artifacts during submission
   and dispatches each ready artifact once while polling continues.
8. Monitor flushed `DFIR-STATUS` markers on stderr; request `state.json` remains
   the durable fallback. Submission and flow-ID discovery are bounded.
   Claude managed execution and Codex app-server report completed assistant
   messages rather than individual streaming fragments. While waiting, both use
   the shared heartbeat (20 seconds by default; override with
   `--progress-interval-seconds`). Request lifecycle and retry events remain visible.
9. Monitor the atomically refreshed current host report at
   `<case_root>/<id>/systems/<host>/analysis-host.md`, then review the final
   request checkpoint and linked per-artifact reports. Read the running report's
   completion fraction as distinct reviewed artifacts out of the artifacts in the
   request. An artifact already reviewed before a timeout or resume counts once.
   In split analysis, report source chunks from `chunk_review` separately
   from reasoning tasks in `assessment_review_counts`.
   Default stdout is a bounded
   text result containing `chat_summary`. Keep text output for interactive and
   operator-initiated runs. Use `--format json` only when an explicit downstream
   integration will parse the structured response.
   Notify the operator when findings, review dispositions, coverage or decisions
   change. Answer explicit status requests from the latest saved state.
10. At the ten-minute foreground handoff, show available findings, pending flows
    and the earliest suggested check time. On the next AI pass, make one status
    check of the exact saved request. Resume analysis when more evidence is
    ready. For a missing flow ID, check the original collection selection and
    reconcile any pending submission before requesting a replacement. See
    [host flow monitoring and handoff](../../docs/reference/analysis-recovery.md#host-flow-monitoring-and-handoff).
11. For follow-up, ask one exact question and choose the smallest relevant
    artifact. If a selected filename bears directly on an open question, inspect
    the exact client's flow upload inventory and review available verified
    content using the [uploaded-file workflow](../velociraptor-collection/references/export-and-state.md#review-uploaded-files).
    Cite any unresolved filename/hash conflict beside the finding: identify
    each source's assignment, the independently verified host value if
    available, and the attribution that remains open.
12. Send every material finding through the bounded CTI enrichment decision,
    then merge the returned identity, session, process, file, network,
    prevalence, or chronology context into the finding. The CTI worker must not
    write `analysis-host.md` directly.

## Server-capability recovery

- When collection preflight reports unavailable artifacts (`artifact_preflight.missing_artifacts` in the request `state.json`), do not add `--force-run`, retry the failed request, or inspect implementation code; follow [server-capability recovery](../velociraptor-artifact-selection/SKILL.md#server-capability-recovery).
- Preserve the same question, keep the disposable inventory cache out of `evidence/`, cap the replacement report at `complete_with_failures`, and report a skill-documentation gap when the skills and documented CLI do not define the required operation.

## Analyst pool and settings

The manager checks the request's flow IDs together and dispatches each newly ready artifact once. Completion events can wake it early. After five minutes without a new terminal flow it switches to status checks every 30 seconds by default.
The runtime reviews a fitting artifact as one batch and splits oversized artifacts into contiguous chunks. New analyses default to [split triage and assessment](../../docs/reference/analysis-synthesis.md#triage-and-assessment). Triage flags exact references with notes. Reasoning assesses the flagged rows and assigns priority by the urgency of the justified response, including for Autoruns and DetectRaptor. A file or registry observation can support a finding even when execution remains unverified or no ATT&CK tactic applies. For a later priority review or follow-up question, use [selected-item reassessment](../../docs/reference/analysis-synthesis.md#reassess-selected-flagged-items) on the request’s saved flags. The host scheduler bounds concurrency and in-flight tokens per execution profile. By default all stages share one profile. With `codex_app_server` transport, the requests are ephemeral turns on a shared Codex daemon connection.
For a recall evaluation, [capture the native triage batches](../../docs/reference/analysis-synthesis.md#capture-triage-batches-for-shadow-review) when starting the analysis. This preserves unflagged rows for independent review.
No nested agent holds a worker slot. With `--synthesis full`, chunked artifacts
receive one synthesis pass and completed host runs receive final AI review, including
one artifact with one chunk. With `--synthesis none`, the caller reviews the
validated candidates. See [final-review.md](references/final-review.md).

**AI analyst settings:** inspect with `vraptor ai config` and `vraptor ai doctor`; run-only overrides include `--model`, `--reasoning-effort`, `--execution-profile`, `--ai-config-file`, `--max-input-tokens` and `--max-output-tokens` ([full list](../../docs/model-execution.md#analysis-model-overrides)). Setup: [AI analyst configuration](../velociraptor-engagement-setup/references/configuration.md#ai-analyst-configuration). Budgets and execution: [model execution](../../docs/model-execution.md).

Custom Codex provider IDs with `base_url` and `wire_api = "responses"` use
the OpenAI adapter; display labels do not select adapters. Reserved `azure`
and `azure_openai` IDs retain the Azure adapter and `/openai/v1/` endpoint
normalization. Inspect the effective route with `vraptor ai config` before
analysis; see [model execution](../../docs/model-execution.md) for routing details.

Saved routes apply automatically. Other stages use the selected profile.
Override with `--route-profile ROUTE=PROFILE`. Check profiles with
`vraptor ai config`. See [analysis route profiles](../../docs/model-execution.md#analysis-route-profiles).

For diagnosis, `--debug` writes schema-2 bounded, value-free `analysis/host-analysis-validation-debug.json`. It covers every collection type and explicit artifact run; records provider/model/protocol selection and provenance, request-option presence, timing, usage, retries, HTTP status, error classification, provider request ID, validation failures, and synthesis status; and excludes prompts, model output, raw provider payloads, stderr, runtime files, raw rows, and evidence values.

Each terminal result component uses profile-projected, repeatable 100,000-row `source()` windows with 5,000-row packets, 32 MiB logical segment bounds, guarded 20,000-row promotion, and one-row size fallback.
Transport cannot alter request-wide `Sxxxx-R<number>` identities: aliases bind request, organization, client, Flow, artifact, and component; suffixes are actual component rows. Multi-component Flows get separate monotonic aliases; old local references/state rebuild from authoritative saved Flows.

Optional `--time-after`, `--time-before`, and repeatable `--time-field` arguments
filter analysis of existing exact flows without recollection. Bounds are
timezone-aware and strict `(after,before)`. Logical fields resolve from each
artifact profile before a new collection can be queued. Use a logical role
such as `--time-field event` for EVTX. The column name `EventTime` is invalid.
Repeated roles use OR across the roles supported by each artifact.
Artifact names containing
`EventLogs` default to `event=EventTime` unless explicitly overridden or disabled;
`Windows.Detection.PublicIP` is explicitly mapped to `EventTime`. A bounded mixed request
filters artifacts with a known requested/default role and analyzes other
artifacts normally without a time filter. The resolved predicate runs in a
numbered exact `source()` query before preferred-field projection and transport;
the local evaluator rejects any returned out-of-window row. Source ordinals are
assigned before filtering, so evidence references remain actual component rows.
When a profile has no preferred live projection, retain all source fields after
the server filter rather than reducing the result to timestamp fields alone.
The profile's live projection may include `Fqdn` or `Hostname` for live hunt
attribution. Exact-client host analysis removes those simple expressions before
querying because the workflow already resolved the authoritative hostname.
Retain `ClientId` for source provenance and artifact-native fields such as EVTX
`Computer`, which can describe event origin rather than workflow host identity.

## Analysis contract
Review every row once, but return only content that answers the question, changes
confidence or priority, or supports a specific follow-up. Omit routine inventory;
retain RMM, greyware, or administration only when it changes interpretation.

In host-forensics mode, organize material events as a UTC timeline and link
context to the finding it explains. Retain available username/account/SID,
logon/session, parent-child process, path/hash/signer, source/destination network
tuple, timestamp, and exact source reference. Omit unavailable values rather than
infer them.

Use ephemeral CSV, line-oriented exact references, Python-owned hydration and JSON
state, and Markdown for humans. Analysts never serialize evidence values, return
field names, or build a raw evidence catalogue.
See [analysis-output-contract.md](references/analysis-output-contract.md).

## Interpretation routing
Read only the relevant reference:

- Windows mode selection: [windows-host-analysis.md](references/windows-host-analysis.md)
- Windows execution: [windows-artifact-analysis.md](references/windows-artifact-analysis.md)
- [Autoruns and GoldenDB](references/windows-autoruns-analysis.md) for full or filtered flow results.
- DetectRaptor: [detectraptor-host-analysis.md](references/detectraptor-host-analysis.md)
- Linux: run `artifacts linux-plan`, then read
  [linux-host-analysis.md](references/linux-host-analysis.md) and one specialist.
  - [linux-persistence-execution.md](references/linux-persistence-execution.md)
  - [linux-authentication.md](references/linux-authentication.md)
  - [linux-web-container-analysis.md](references/linux-web-container-analysis.md)
  - [linux-timeline-filesystem.md](references/linux-timeline-filesystem.md)
- macOS: [macos-host-analysis.md](references/macos-host-analysis.md)
- Explicit exports: [extracted-host-evidence.md](references/extracted-host-evidence.md)
- Source verification only: use an operator-approved incident-response guidebook when available.

Do not infer execution from presence-only artifacts. Do not infer absence from zero
rows without applicability and adjacent evidence. Keep presence, execution,
persistence, authentication, and network claims distinct.

## Output and state

The canonical run writes:

```text
<case_root>/<id>/systems/<host>/collection/requests/<request-id>/analysis/request-analysis.json
<case_root>/<id>/systems/<host>/collection/requests/<request-id>/analysis/artifact-analysis/<readable-artifact>--<short-hash>.md
<case_root>/<id>/systems/<host>/analysis/<readable-artifact>--<short-hash>.md
<case_root>/<id>/systems/<host>/analysis-host.md
<case_root>/<id>/systems/<host>/host-analysis-state.json
```

`request-analysis.json` covers that exact request. The host-root report runs provisionally,
then regenerates from all completed request checkpoints. `host-analysis-state.json` contains
only current/latest selected-request state, compact artifact checkpoints, and the
final value-free scope scheduler counters. The host `analysis/` folder contains
current artifact reports for easy review. Request-specific copies preserve
historical content and checkpoint hashes; rebuilding the host summary refreshes
current reports from validated request history.

Request `state.json` retains `artifact_preflight` time, API path/hash and org, plus
`queue_progress` status, current artifact, counts, errors, and update time.

Each terminal artifact gets one atomically replaced Markdown summary and a matching
terminal component in `host-analysis-state.json`: `complete` or `failed`. A usable
result with coverage loss keeps `result_status: complete_with_failures` inside the
component. Prompts, CSV, detailed task/chunk records, analyst files, provider events,
and `.api-runtime` are transient by default. Use `--debug-chunk-prompts 0` to
export every rendered chunk to the case debug directory, including its evidence,
raw responses and correction retries. A positive N exports the first N chunks.
The flag alone exports one. Host `--skip-ai` saves prompts only. Follow the shared
[prompt export contract](../../docs/reference/chunk-prompt-debug.md).
Queued and running status is transient. Each eligible accepted chunk is
checkpointed independently. A chunk excluded by the prose retention check
still counts toward coverage. The flow summary counts reused, newly accepted,
failed and waived chunks for the current pass. A failed component does not block sibling artifacts and
remains terminal until explicitly selected for reanalysis. Use
`--retry-failed --request-id REQUEST_ID` to resume it with revalidated chunks reused,
or repeatable `--reset-artifact NAME --request-id REQUEST_ID` or
`--reset-analysis --request-id REQUEST_ID` to discard accepted work; none of these
recollects evidence. Only the legacy protocol offers one extra AI repair call
after failed validation corrections (at most 4 per run;
`--chunk-repair-limit 0` disables). A repaired chunk is published but labelled
`accepted after AI repair ... verify these rows in Velociraptor`; report that
label with any finding from those rows. A chunk that still fails is named in the summary
(for example `chunk 71/71 rows 6901-7000 ... failed after 3 attempts`) and recorded
value-free in the request's `analysis/failed-chunks.json`. After the operator reviews
those rows, `--waive-failed-chunk KEY --waive-reason TEXT` publishes the accepted
chunks with the gap named; never waive a chunk without that review. See
[chunk repair](../../docs/reference/analysis-recovery.md#repair-a-chunk-after-its-correction-attempts) and
[failed-chunk review](../../docs/reference/analysis-recovery.md#review-chunks-that-fail-every-attempt).

The response includes structured `analysis_result` for automation and a bounded Markdown `chat_summary` with status, assessment, findings, finding-linked context, limitations, and next action; chat/GUI callers surface it without another model call.

The report is question-first:

1. analysis metadata and coverage;
2. exact question and direct answer;
3. consolidated findings with grouped references and bounded representative examples;
4. links to collision-resistant readable-plus-hash per-artifact reports;
5. relevant context;
6. limitations;
7. bounded follow-up.

Follow the [report contract](references/report-contract.md). Lead with the
case question and competing explanations. Preserve incident context and
source-linked customer credential values in the restricted report.

## Failure behavior
- Provider-resolution errors happen before collection; resolve the effective provider route before continuing and do not report them as Velociraptor collection failures.
- Stop if the configured read-only analyst runner is unavailable.
- Mark failed collection or analysis tasks as coverage failures.
- Use the configured validation-correction budget (two extra attempts by default),
  separately from transport retries. Only the legacy protocol can make an
  extra repair call. Do not add further attempts by hand. Follow
  the shared [recovery contract](../../docs/reference/analysis-recovery.md)
  to resume failed work without discarding accepted results.
- Distinguish completed candidate analysis from final review. Claim a completed
  assessment only after required coverage and the harness or caller review validate.
- Use `complete_with_failures` when defensible results exist with coverage loss.
- Use `failed` when no defensible analysis is possible.
