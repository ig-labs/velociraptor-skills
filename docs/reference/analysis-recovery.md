# Analysis correction and recovery

## Normal analysis

Run the usual hunt or saved-flow analysis command. As chunks pass validation,
vraptor saves eligible decisions and their input hashes. API workers reduce
concurrency on repeated provider rate limits and gradually restore it after
successful requests.

Generic hunts, DetectRaptor EVTX, stack review, Autoruns and single-client
flow review use `ChunkStore` for per-task checkpoints. The caller supplies
the directory and task identity. The shared `review_chunk()` function in
`analyze/recovery.py` checks retention and runs the capability's validator.
It returns a reusable decision to the caller or submits the work with a
checkpoint writer that enforces the same retention rule. Each capability
owns its acquisition, prompts, model queue, output format and final publication.

If the analysis stops, the recovery path depends on the last completed stage.

| Last outcome | How to continue |
| --- | --- |
| Hunt analysis failed | Rerun the same hunt analysis command. The workflow checks its checkpoints against the current evidence. |
| A saved flow's artifact analysis reached terminal failure | Use the resume command in the summary. It selects the exact request and rereads the existing flow. |
| Only final host synthesis failed | Run `vraptor summarize --checkpoint /path/to/request-analysis.json` to use the accepted artifact results directly. |

## Inspect saved host reviews offline

```bash
vraptor reports recovery --case-root /cases --id IR1234
vraptor reports recovery --case-root /cases --id IR1234 --client-id C.1234abcd --request-id REQUEST_ID --format json
```

This reads saved request checkpoints, including earlier requests on a host.
It does not contact a server or a model, write case logs or run the proposed
commands. It verifies request and client identity, checkpoint and artifact
report hashes, and the saved artifact-to-flow mapping. Invalid checkpoints
are excluded and listed with exit 2. `requests_without_checkpoint` lists
request state files outside the saved review counts. They may be active or
collection-only. Their review status is unknown. Use `reports render` for an active
request that has no saved request checkpoint yet. A provisional host report
links earlier verified reviews for the same client and keeps their scopes separate.

Use `question_sha256` to match the exact saved question without printing its
text. Check the client, time scope, request ID and `coverage_gaps` for each
match. Caller decisions remain unverified by these automated checkpoints.
Count native flows once per request. A single flow may hold several artifacts.
Compare each artifact's reviewed rows to its scoped plan. Counts can overlap
across requests. An error with returned rows means partial acquisition even
when every returned row has been reviewed. An empty source, a waived chunk,
an unsupported time field and a failed model task have separate meanings.
Neither successful processing nor a completed final review establishes that
the endpoint is clean.

Inspect `next_action` and `suggested_argv` before any authorized retry.

| Action | Interpretation |
| --- | --- |
| `retry_failed_stages` | The verified settings receipt matches the review scope. The suggested existing-flow command pins the client, request and flow-set digest. It will reread existing results and may call a model. Select the original server and organization. |
| `verify_original_scope` | Check the original question, time bounds, field selection, source and execution settings. A missing or contract-only receipt cannot restore them. No command is supplied. |
| `retry_final_review` | Only final review needs a retry. Summarize from the saved artifact results. This can call a model. |
| `inspect_coverage` | Check incomplete acquisition, limitations, waivers or omitted review. No collection is scheduled. |
| `none` | No retry was identified in this saved request. |

## Automatic correction

Analysis correction is distinct from provider/transport retry. A provider call
must succeed before an output-validation defect can trigger correction. Failed
authentication, cancellation, deterministic token-limit failures and exhausted
transport retries do not receive another call from the correction loop.

The shared analyst TOML supports:

```toml
[analysis_defaults]
validation_correction_attempts = 2
synthesis_correction_attempts = 2
```

Each value counts **extra attempts**, so the defaults permit three total attempts
per chunk or synthesis stage. The range is 0–5; zero disables correction. Non-empty
`AI_SKILLS_ANALYST_AGENT_VALIDATION_CORRECTION_ATTEMPTS` and
`AI_SKILLS_ANALYST_AGENT_SYNTHESIS_CORRECTION_ATTEMPTS` override TOML values.
`vraptor ai config` reports effective values and provenance. Corrections remain
inside the existing scheduler and model token/deadline guards. Provider retries
continue to use `AI_SKILLS_ANALYST_AGENT_MAX_RETRIES` separately.

## Before replaying a hunt

Inspect `vraptor reports hunts --id CASE --case-root PATH --format json`.
On an interrupted or failed attempt, `replay_estimate` counts stage receipts in
the current recovery generation. The prefix range starts at zero and caps
potential chunk reuse at the smaller of accepted chunks and triage or worker
receipts. Multiple assessment receipts can belong to one chunk. Previous
stage lookups describe earlier invalidations. Current changed inputs and
unread rows stay unknown until measured. Only an exact replay validates current row contents, rendered
inputs, scope and retention. Flagged evidence by itself conveys no approval.
With available usage counters, the same-volume scenario compares full reuse
with repeating the observed model calls and known tokens. Unread rows, missing
telemetry, changed evidence and retries can raise the total. Older checkpoints
may lack counters. Use `logs usage` for retained operation totals.

After two consecutive failures at the same stage without progress in a
matching review, the investigation planner and automatic monitor updates hold
further replay. Attempts at the same server cutoff count separately. More
completed discovery batches or partitions, more acquired rows or accepted
chunks, or fewer failed chunks count as progress. Inspect the cause and use an explicit existing-evidence
`vraptor analyze --hunt H.ID` with the original scope and settings after
correction. Preserve `--update` for compatible incremental work. If acquisition
finished and cumulative synthesis failed, follow the saved recovery command
instead. Only a matching recovery record permits `summarize --recover-hunt`
to publish. Ordinary summaries remain separate.

A stopped producer can leave unread rows. Reconcile whole-source counts only
after exhaustion, while retaining identity checks on the prefix. The failure
record reports the primary stage and outstanding work. Unknown unread counts
stay unknown. A real deficit on an exhausted source still fails the review.

## Resume hunt analysis

Hunt analysis fails closed when a required chunk exhausts its attempts. Its
error names the record file and chunk IDs, and the run record carries
`failed_chunks_file` and `failed_chunk_ids`; rerun the same command after review.
Legacy hunt chunks get the same repair call. The record is written when the analysis
run ends, and a run with repaired chunks lists them in `repaired_chunk_ids`. A
failed DetectRaptor EVTX partition chunk ends the run with `failure_stage`
`detectraptor_partition` and the same error, record and run fields. The run
names the partition that holds the chunk; when several partitions failed,
`failed_partition_ids` lists them and the error also names another partition's
own failure. Rerun the same full EVTX analysis command. It reuses completed
detections and reconstructs chunks from Velociraptor for the unfinished
detection. Each accepted chunk decision is written atomically and bound to the
partition recovery identity, task and rendered input digest. The runner
revalidates each matching decision against the source rows and submits missing,
changed or incompatible chunks to the model. An older partial run can reuse its
completed detections but must acquire decisions for chunks that predate this
checkpoint format.
If a decision's prose contains a detected source identity or literal payload,
the runner skips its chunk checkpoint. The chunk still counts as accepted on
that pass and may need a new model request if the partition fails. The hunt
report lists reused, newly accepted, uncached and failed chunks for the last
chunk pass. Unread rows or groups are measured against discovery or census.
An incomplete stream can contain additional rows beyond that count.
Chunk checkpoints live under `analysis/detectraptor-chunk-recovery/` for the
unfinished run. Successful publication retires that generation. A later fresh
full analysis reads and reviews the evidence again.

Generic full and incremental hunts use the same chunk store and source
revalidation. Generic streaming checkpoints live under
`analysis/streaming-chunk-recovery/`. Incremental recovery also binds to the
prior published update cursor. Inspect `streaming_chunk_review` in the run
record for reused, newly accepted, uncached and failed chunks. Mixed-artifact
hunts retain the separate EVTX detection accounting.

For split hunt analysis, each accepted triage decision records its ordered
flagged-item IDs, including an empty list when no row was flagged. Each accepted
assessment packet has its own receipt. A retry reads current evidence, verifies
the generation, source rows, provenance, stage contract, model route and prompt,
then revalidates flags and dispositions. A newer cutoff alone permits reuse
when these inputs match. Missing or invalid receipts require fresh work.
Flagged items alone cannot certify that a chunk was reviewed.

The `stage_recovery` counters distinguish reused, new and failed work for
triage and assessment. Missing, changed, invalid and uncached counts explain
why work was submitted or could require another call. Reuse of a whole
chunk requires accepted triage and every required assessment from cache.
For example, if triage and one packet were accepted before a second packet
failed, the retry can reuse the first two decisions and submit just the
second packet. The completed chunk counts once as newly accepted.

Native stack and Autoruns review use their own VQL, row selection, prompts
and decision validation. Accepted parts use the shared atomic store under
`<hunt-root>/hunt-part-recovery/`. On rerun the workflow rebuilds the input
and validates the saved decision against the current part. Stack field
selection, group review, enriched follow-up, Autoruns classification, and
RMM advisory review participate. Published Autoruns classifications keep
their existing cache. Explicit `--fresh-autoruns-review` bypasses both caches.
Skipped-AI runs and deterministic snapshot planning issue no model requests.
Concurrent model-backed analyses targeting the same hunt directory share a
writer lock so one publisher cannot retire another publisher's checkpoints.
Different hunt directories can run concurrently.

API-backed workers share the adaptive provider gate within their event loop.
Repeated rate limits reduce concurrent admissions, and successful requests
gradually restore capacity up to the configured ceiling.

## Host flow monitoring and handoff

`collect ensure`, `collect queue`, `collect poll` and `collect analyze` use
one `System.Flow.Completion` watcher for an exact client's pending flows.
An event wakes a status check across the request. This picks up several
completions in one check and handles missed events. Completed exact matches
can go straight to analysis. In-flight matches join the watcher.

| Default | Monitor behavior |
| --- | --- |
| 300 seconds without a newly observed terminal flow | Close the watcher and use status polling for the rest of this foreground wait. A new completion during the watch restarts the inactivity timer. Duplicate events and growing row counts leave the timer running. |
| 30 seconds between status checks | Reconcile pending flow IDs. Completion events can wake a check early while the watcher is active. |
| 600 seconds from the start of monitoring | Return the last observed collection state and pending flow IDs. Analysis also checkpoints unfinished work and returns available findings. Completions never extend the foreground deadline. |

Override the foreground interval and budget with `--poll-interval-seconds`
and `--poll-timeout-seconds`. Standalone `collect poll` spells these
`--interval-seconds` and `--timeout-seconds`. For queue-and-return, use
`collect ensure --no-poll` or `collect queue --no-poll`. Endpoint flows
continue under their original collection timeouts after the local monitor
returns. A running flow may have zero or more rows. Use the server's terminal
state to establish success or failure and report rows from failed flows as
partial coverage.

Use `pending_flows` in the handoff to decide when to revisit a request. Each
distinct native flow has a suggested check time based on its recorded
`request.timeout`. Take one quarter of a positive timeout, round up to whole
seconds and limit the delay to 30–300 seconds. An unknown or zero timeout
gives a 60-second delay. For example, a 600-second flow gives 150 seconds
and a 1,800-second flow gives 300 seconds. `next_check_at` (UTC) and
`next_check_in_seconds` give the earliest suggested check for the request.
These delays begin at handoff and estimate when another status query is
worthwhile. Only Velociraptor can confirm that the endpoint timed out.

On the next AI pass, run the returned `check_command` for **one status check**
with the original case root and connection. Generated handoff commands also
carry `--expected-flow-set`, a fingerprint of the saved artifact-to-flow
assignments. A second collection can reuse the same request ID with different
flows. If that happens, the earlier handoff stops so the operator can inspect
the replacement. A manually selected request can also be checked directly:

```sh
vraptor collect poll --id IR1234 --client-id C.1234abcd \
  --request-id REQUEST_ID --timeout-seconds 0
```

When more sources are terminal or outstanding local work needs review, run
the returned analysis `resume_command`. It uses `--review-ready` and
`--poll-timeout-seconds 0` to observe the saved request once and process the
sources that are ready. If any native flows are still pending at that check,
the command returns when the ready reviews finish or their 600-second allowance
expires. If every native flow is terminal, ordinary analysis and final synthesis
run under their configured analyst limits.
`--review-ready` requires an exact `--request-id` in analysis mode. If a poll
budget is supplied with it, use zero. Preparation-only continuations use
their saved mode and a zero-second poll.
They build the preparation plan once the requested sources are terminal.
If the same flows are still pending with no new work, carry their refreshed
next-check times into the next pass. A collection-only request stays
collection-only. The recommendation is for the next AI or operator pass.
The handoff ends foreground monitoring.

<a id="resume-a-partial-group-review"></a>

## Resume a partial host analysis

When `collect analyze` has a native observation and exhausts its foreground
budget on pending flows, it returns `partial` with exit code 2. The result
includes `pending_flow_ids`, `unfinished_artifacts`, `partial_checkpoint_file`
and `resume_command`. Read `analysis-host.md` for available findings and
coverage. For preparation-only runs, inspect the returned partial checkpoint.
Policy-backed preparation also links `group_report_file` to the request's
`analysis/group-preparation.md`. A collection-only handoff returns its last
status with exit code 0, or 2 when that status is failed or partial.
`vraptor logs status` shows `PARTIAL` for both handoffs.

With `--poll-timeout-seconds 0`, the coordinator returns its existing native
observation immediately. If it has none, it makes one status check with a
30-second cap shared across client lookup and flow batches. With a positive
budget, expiry before the first observation returns an error. If a later
refresh expires, the partial result uses the last observed state and exact
outstanding IDs. The coordinator allows up to two seconds for admitted local
analysis to finish before saving unfinished work for resume.

The request's `analysis/source-aliases.json` reserves each source alias before
artifact workers use it. Resume validates its binding to the request, org,
client, flow, artifact and result component. Newly discovered components get
new aliases, so an earlier `S0001-R3` still identifies the same source row.

Run the continuation command printed with the result. It selects the saved
request by ID. Group, bundle, artifact and target-mode selectors belong only on
the original collection command. Resume follows the recorded client and flow
IDs, reuses valid accepted work, and retrieves newly ready sources. The saved
organization, server endpoint and certificate authority must match before
results are adopted. When the request records that server identity, a rotated
client certificate for the same server and organization can be used. Older
preflight records can verify the original API configuration by SHA-256.
An unverified origin stops recovery.

The saved run supplies the question, synthesis mode, preparation flags and
model settings unless explicitly overridden. For an intentional change from saved
`--skip-ai` or `--plan-only`, pass `--no-skip-ai` or `--no-plan-only`
respectively. Restore the original model profile or explicitly select an override
if the configured profile has changed.

## Resume failed host analysis

```bash
vraptor analyze --id IR1234 --client C.1234abcd \
  --request-id REQUEST_ID --question 'Was malicious execution observed?' \
  --synthesis full --retry-failed
```

Use the original question, evidence scope and case connection.
The exact request is required; the option cannot be combined with reset, force,
preparation or report-only rebuilding. It never recollects evidence.
Generated continuation commands preserve `--synthesis none|full`. When recovering
final synthesis, keep `--synthesis full` (also the default). Explicit
`--synthesis none` skips final review; `--skip-ai` disables all model work.

vraptor checks completed artifact reports and rereads the existing flow rows for
failed artifacts. Within each reread artifact, it validates saved decisions and
hydrates their references from the current rows. A change to one chunk triggers
fresh review of that chunk. If the change moves row references or chunk
boundaries, those affected chunks also need review.

On an explicit retry, matching failed tasks can use bounded validator feedback
on their first attempt. The stage, task ID and original input hash must match.
Only protocol diagnostics that fit the stage budget are appended. Provider
errors and rejected response bodies are excluded. Correction limits and the
base task identity stay unchanged. Diagnostics mark `prior_feedback` when
applied. Reused tasks retain input hashes and scoped positions with zero
attempts. Historical accepted counts alone cannot establish reuse.

For split host review in full mode, vraptor can combine multiple validated
triage chunks with zero flags as `deterministic_no_flags`. This requires
complete scoped source counts and references, successful execution, validated
time predicates where applicable, and no reductions, waivers or missing work.
Shared-flow totals remain separate from per-component query counts.
The host still requires final review. On a downstream failure, new checkpoints
retain verified time scope, planned rows and triaged rows separately from
fully reviewed rows. Older missing measurements remain unknown.

The flow summary and the request entry in the host report show chunk outcomes
for the current analysis pass, for example `96 reused, 4 new, 0 failed, 0 waived`.
JSON exposes the same counts in `analysis_result.chunk_review`. Each chunk
counts once. `new` includes accepted repairs, and `uncached` is the subset
of new acceptances excluded from checkpoint storage. A waiver counts only
when applied to a chunk in this pass. Reusing an entire artifact or running
only final synthesis adds no chunk outcomes. Report-only rendering shows the
saved pass counts when the checkpoint contains them.

With split triage and assessment, `chunk_review` counts source chunks only.
The separate `analysis_result.assessment_review_counts` object reports
`reused`, `newly_accepted`, `failed` and `waived` assessment tasks. A source
chunk can produce zero or several assessment tasks. For example, when a
single assessment fails after triage succeeds, the pass records one new
chunk and one failed assessment. Coverage remains incomplete. If the same
request successfully retries that assessment, the next pass records one
reused chunk and one new assessment. Checkpoints written before the split
counters were added can include assessments in their saved chunk totals.

Lowering concurrency or adjusting the provider retry budget on the same
execution profile preserves compatible per-chunk decisions. A different model, prompt or question requires fresh
review of the affected inputs. A mismatch with the saved API configuration
hash or organization stops the request. An older per-artifact checkpoint can
supply decisions when vraptor verifies the original connection, analysis
settings, artifact plan and task prompt. It validates each legacy decision
against the current rows before saving it in the per-chunk store.

`--reset-artifact` and `--reset-analysis` still explicitly discard accepted work.
Ordinary reruns keep terminal failed artifacts held; use `--retry-failed` to
resume them, or waive reviewed chunks as described below. Final synthesis can also be resumed by rerunning the saved request.
For a synthesis-only failure with accepted checkpoints, `vraptor summarize
--checkpoint /path/to/request-analysis.json` validates the retained inputs and
runs only final synthesis, without querying flows or rerunning artifact analysis.
Both forms review the saved request's scope. `--reset-artifact` invalidates an
artifact's accepted work; it does not narrow a multi-artifact request to that artifact.

## Repair a chunk after its correction attempts

This additional repair call applies to the `legacy` chunk protocol.
The default `triage-assessment` protocol uses its validation and correction
attempts. A triage or assessment batch that still fails remains incomplete.
Use the saved evidence and failure records to investigate before retrying.

When a chunk's last correction attempt still fails output validation, the chunk
is recorded first (below, with repair `pending`), then gets one repair call in
the same run. It goes to the same model with the original chunk prompt
unchanged, the last answer's defects (`DEFECT`, with line numbers), the earlier
answers' defects (`EARLIER_DEFECT`, without line numbers), and the last answer
quoted between fences as untrusted, line-numbered (`L<n>`) data. The reply must
start with 1-5 lines `DIAGNOSIS<TAB>cause<TAB>location<TAB>explanation`, where
the cause is a defect code or one of `reference_confusion`, `record_grammar`,
`format_drift`, `context_link`, `tactic_or_confidence`, `missing_evidence`,
`instruction_conflict`, `output_too_long`, `ambiguous_evidence`, `other`, and the
location is `L<n>`, a source reference of the chunk's rows, or `-`; any other
location is recorded as `-`. A
`REPAIRED` line and one complete answer follow, or `UNREPAIRABLE<TAB>cause`.

The answer passes the same validator as any other attempt; the diagnosis never
decides acceptance. A repaired chunk is published and labelled in the chunk
coverage line (`2/2 chunks accepted (1 after AI repair)`), the artifact
limitations and the chat summary, for example ``Artifact chunk 2/2 rows 4-7
(S0001-R4..S0003-R3) accepted after AI repair (format_drift at L1); verify these
rows in Velociraptor. Key `Artifact:artifact-task-1-chunk-1`.`` The line adds
``The rejected answers had 2 finding(s); the accepted answer has 1.`` when the
repaired answer reports fewer findings. The label is kept with the chunk
checkpoint, so a resumed run still shows it. Hunt labels name the reference
range and streaming chunk ID instead of a row position, and are added to the
published hunt result after synthesis, with `coverage.repaired_chunks`.

Only validation failures are repaired: provider failures, cancellation, input
and output token limits are not. At most 4 repair calls are made per run,
whether or not they succeed; set `--chunk-repair-limit N` (0-20, 0 disables) on
`analyze`, `collect analyze` or `hunt analyze`, or
`AI_SKILLS_ANALYST_AGENT_CHUNK_REPAIR_LIMIT`. Chunks past the cap stay failed
with `AI repair was skipped: per-run repair limit reached`. The continuation
command keeps the flag. Runs that make no model call (`--skip-ai`,
`--plan-only`, `--rebuild-host-summary`, snapshot replay) do not read the
setting, and `--snapshot` or `--from` rejects the flag. The repair prompt is
checked against the input token limit before it is sent: an answer that does
not fit is cut to the lines the defects cite (at most 120,000 characters are
quoted in any case), and if even that does not fit the repair is skipped (`the
repair prompt would exceed the input limit`) without using a slot. A failed
repair call adds one attempt to the entry; the entry's final category stays the
validation failure and the repair call's own category (for example `timeout`)
is kept in its `repair` object.

## Review chunks that fail every attempt

A chunk that still fails after its correction and provider retry budgets is
recorded in a durable, value-free review file:

- host: `analysis/failed-chunks.json` under the request, scoped to client and request;
- hunt: `hunt-failed-chunks.json` beside `hunt-analysis-state.json`, scoped to hunt and org.

Host entries are keyed `ARTIFACT:TASK_ID`; hunt entries use the streaming chunk
ID. Each entry holds the artifact and flow or hunt ID, the chunk position (row
range, chunk index/count, first and last `Sxxxx-R<number>` reference), the
input hash (`input_sha256`, the SHA-256 of the JSON-encoded rendered chunk
prompt), attempts used and the configured budget, per-attempt category, defect
codes, timestamps and response hashes, a failure count across runs, and the next
commands. A `repair` object holds the repair outcome (`pending`, `repaired`,
`failed`, `unrepairable` or `skipped`), cause codes and locations, finding counts
before and after, and a SHA-256 of the explanations; the explanations
themselves are kept only in the explicit raw exports (failed-chunk evidence and
`--debug-chunk-prompts`). Reruns merge into the file; the record written before
a repair call and the result of that call count as one failure, and any other
record, including one after an interrupted repair, counts as a new failure. A later accepted chunk marks its entry `resolved` with `resolution`
`{"by": "acceptance"}`, or `{"by": "repair", ...}` after a repair call, and a host re-plan that no longer has
the chunk marks it `superseded`. At most 500 entries are kept, dropping closed
entries first, with an omitted count. The file is `compact_state`:
prompts, model output, validator free text and source values are excluded.

The host result, artifact report and chat summary name each failed chunk, for
example ``Artifact chunk 71/71 rows 6901-7000 (S0003-R6901..S0003-R7000) failed
after 3 attempts: validation_failed; invalid_reference``, report
`Chunk coverage: 70/71 chunks accepted`, and give the resume command. Inspect the
referenced rows in Velociraptor, then choose one action:

```bash
# Retry: accepted chunks are reused; only failed chunks are sent.
vraptor analyze --id IR1234 --client C.1234abcd --request-id REQUEST_ID \
  --question 'Was malicious execution observed?' --retry-failed

# Accept the gap after manual review (repeat the key option per chunk).
vraptor analyze --id IR1234 --client C.1234abcd --request-id REQUEST_ID \
  --question 'Was malicious execution observed?' \
  --waive-failed-chunk 'Artifact:artifact-task-1-chunk-70' \
  --waive-reason 'Rows reviewed manually in Velociraptor'
```

`--waive-failed-chunk KEY` accepts a recorded key or unique task ID, requires
`--waive-reason` (1-500 characters) and implies `--retry-failed`. A waived chunk
is not analysed: the artifact publishes its accepted chunks as
`complete_with_failures`, the waived rows and reason are passed to synthesis as a
coverage gap, and summaries show `waived by operator, not analysed: REASON`. The
entry records the reason, time and input hash. A flow waiver follows a changed
planner key when the rendered input and source rows still match uniquely. The
old key is marked `superseded`. A change to the waived rows, their provenance
or the rendered prompt requires another review. A lapsed
chunk is sent again; if it fails, the entry is `failed` again, its decision gains
`lapsed_at`, and summaries add `An earlier waiver lapsed: the chunk input
changed.` Review the rows again before a new waiver. Use
`--retry-waived` to revoke the request's waivers and send those chunks again. An
artifact with no accepted chunk still fails. `--reset-artifact NAME` discards the
artifact's accepted chunks instead.

To inspect the raw material, add `--keep-failed-chunk-evidence` to `analyze`,
`collect analyze` or live `hunt analyze`. Only chunks that fail every attempt,
including those a repair call then recovered, are exported with the repair
prompt and reply, under `<case-root>/<id>/debug/failed-chunks/<UTC timestamp>-<suffix>/`
as `failed-NNN.attempt-NNN.prompt.txt`, `.response.txt` and `.error.txt` with a
`manifest.json`. Files are mode `0600` in `0700` directories. This is an explicit
`interoperability_export` containing evidence and untrusted model output; the
review entry references it by path and SHA-256, with `failure` set to the
`failure_count` it was exported for. A later failure without the option keeps
that reference; only a new export replaces it. The `next` commands do not repeat
the option: add it again to export the next failure. Remove the export explicitly
when no longer needed; the reference is not removed with it.

## Troubleshooting and retention

`FINDING` confidence accepts only `low`, `medium`, or `high`; chunk and synthesis
validators normalize surrounding whitespace and casing. Confidence measures
evidence certainty, separately from report priority. Priority-only labels such as
`critical` are rejected, as are numeric scores and unknown labels; no confidence
is inferred or silently substituted. `invalid_confidence` diagnostics include the
allowed values and a safe reason code. Recognized priority-only labels can be
retained as `received`; arbitrary rejected text is excluded from diagnostics.

Every host analysis writes `analysis/analysis-diagnostics.json` under its request.
It records stage/task identity, attempts, provider category, elapsed time,
affected chunk row ranges, structured validator defects, allowed references and
response hashes. Up to 200 task records are retained, prioritizing failures, with
an explicit omitted count. The normal result and report include failed stages,
the diagnostic path and a shell-quoted resume command. Model output, provider
bodies, credentials and source values are excluded. `--debug` adds the existing
provider diagnostics; `--debug-chunk-prompts` explicitly retains evidence-bearing
prompts/responses.

Synthesis distinguishes candidate evidence references from accepted context
references. A context-only row cannot be promoted to `EVIDENCE`, and a candidate
row cannot be emitted as `CONTEXT` unless it was also accepted as context.
Downgraded candidates use `DISPOSITION`; Python creates their lead/context rows.
Wrong-role, unknown-source and wrong-candidate errors include structured defects
and bounded allowed references in correction prompts and diagnostics. If there
are no accepted context references, `RELEVANT_CONTEXT` must contain `None.`.
References are never guessed, silently reassigned or dropped to make review pass.

Supported-candidate mapping errors distinguish `missing_mapped_finding` from
`mapped_finding_evidence_mismatch`. The latter includes the candidate ID, output
finding ID, selected disposition references, missing evidence references and the
allowed intersection of candidate evidence with that output finding. Every
selected disposition reference must appear as an `EVIDENCE` record under the same
output finding ID. Merged findings include the union of selected references from
their supported candidate dispositions; candidate rows are never silently added.

`summarize` writes a separate `synthesis-diagnostics.json` beside its checkpoint.
This is the latest synthesis invocation, including cache hits, not a replacement
for the original `analysis-diagnostics.json`. It records operation ID, provider,
model, timestamps, status, bounded provider-call timing and per-attempt validation
diagnostics. It retains at most 200 task/call records, seven correction attempts
per task and 50 defects/references per diagnostic list; omissions are counted.
No raw source values, response bodies or credentials are retained. The file is
updated before dispatch and after each call so an interrupted run is identifiable.
Cache hits show zero model calls. JSON and text output expose the diagnostics path.
Cache hits regenerate the derived summary using current reporting limits without
changing the accepted checkpoint or calling a model. Diagnostic identifiers are
restricted to protocol references and known vocabulary; arbitrary model-supplied
IDs and labels are excluded even when they contain only letters or spaces.
Checkpoint conflicts preserve the changed checkpoint and retain failure diagnostics.

`artifact-recovery/` retains accepted flow chunk decisions in separate files.
The request, case connection, client, flow and artifact scope each decision.
Each entry retains hashes, row references and validated analyst prose for
revalidation against the current chunk. Row fields are stripped before writing.
If the prose check finds a copied source value, the chunk still counts toward
current coverage and may need model review on a later retry. The same check
applies before reusing or migrating older decisions. Request
checkpoints retain accepted artifact candidates, plans, report hashes and final
dispositions, permitting recovery after switching requests. Current host state
and `analysis-host.md` remain atomically replaced derived views. Request switching
or schema mismatch no longer creates `previous-analysis/state-*` snapshots.
Existing historical snapshots and standalone `run_analyst_agent --replace`
bundles are unaffected. Finder `.DS_Store` metadata is ignored by tree validation.

Artifact reports distinguish review completion over exposed rows from collection
completion. Final review checks the evidence-to-claim link, tactics, confidence
and benign explanations, and cannot promote confidence beyond supporting input
candidates. Deterministic checks enforce references and confidence bounds;
semantic accuracy still requires model qualification. Exact normalized duplicate
limitations are removed, while the final reviewer is instructed to consolidate
equivalent prose without losing distinct coverage gaps.

## Offline validation

```bash
.venv/bin/python -m pytest -q tests/test_analysis_recovery.py tests/test_failed_chunk_review.py tests/test_host_final_review.py tests/test_synthesis_reference_recovery.py tests/test_saved_synthesis_diagnostics.py tests/test_analysis_operator_status.py tests/test_agent_analysis_defaults.py tests/core/test_core_collection_analysis_integration.py tests/core/test_core_host_analysis_state.py
```

Synthetic tests cover correction budgets, terminal failures, failed-chunk reuse,
failed-chunk records, in-run repair and its cap, waivers, opt-in failed-chunk evidence,
source/configuration invalidation, corruption, request switching, retained
diagnostics, confidence validation, coverage labels and atomic state publication.
