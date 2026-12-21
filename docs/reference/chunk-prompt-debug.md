# Inspect chunk prompts and AI responses

Use `--debug-chunk-prompts 0` to export **every evidence-review chunk rendered**
by a live collection or hunt analysis command. A positive N exports the first
N chunks in render order across all artifacts, flows, stack stages and hunts in
the invocation. The flag alone exports the first chunk. Omit it to leave prompt
capture off. Each selected chunk includes the exact prompt, returned responses
and review retries. Retries use the original chunk's slot.

With `--debug`, the validation JSON records the provider status, error classification,
request ID and retry details when available. It omits the provider's free-text error
message, which can echo evidence submitted for analysis. This applies to collection
analysis, streaming hunts and specialized analyses such as Autoruns and DetectRaptor.
If the local input guard rejects a rendered prompt, `local_input_limit_failures`
records its task, stage, local token estimate (`actual_prompt_tokens`) and
configured ceiling (`maximum_input_tokens`). Rejection happens before dispatch
and contributes zero provider attempts or billed tokens.

Without route bindings, validation debug records keep the historical
`autoruns-ai-review` stage for calls through the shared Autoruns and stack
reviewer. With route bindings, those records name the specific stage, such as
`stack-aggregate`. Token usage identifies the specific stage in both modes.

To keep raw material only for chunks that fail every attempt, use
`--keep-failed-chunk-evidence`. See
[failed-chunk review](analysis-recovery.md#review-chunks-that-fail-every-attempt). Prompt exports contain the exact question, instructions,
output grammar and projected evidence in the analysis prompt. Treat them as
case evidence. Responses are saved exactly as returned by the analyst runner,
before any validation or normalization, including malformed responses. Provider
credentials, configuration files, conversation history, raw HTTP payloads and
provider-specific system messages are not added to the dump.

Replace `<SERVER REFERENCE>` with the saved connection name for the server that
owns the referenced flow or hunt.

```bash
# Inspect one prompt from an existing flow without making model calls.
vraptor analyze --id IR1234 --case-root ~/cases --server-profile "<SERVER REFERENCE>" \
  --client C.EXAMPLE --flow F.EXAMPLE --skip-ai --debug-chunk-prompts

# Save up to five prompt/response pairs during normal existing-flow analysis.
vraptor analyze --id IR1234 --case-root ~/cases --server-profile "<SERVER REFERENCE>" \
  --client C.EXAMPLE --flow F.EXAMPLE --debug-chunk-prompts 5

# Standard streaming hunt analysis uses the same per-command limit.
vraptor analyze --id IR1234 --server-profile "<SERVER REFERENCE>" --hunt H.EXAMPLE \
  --debug-chunk-prompts 3

# Capture every part from a fresh diagnostic review of an existing Autoruns hunt.
vraptor analyze --id IR1234 --server-profile "<SERVER REFERENCE>" --hunt H.EXAMPLE \
  --profile autoruns --artifact IG.Windows.Sysinternals.Autoruns \
  --fresh-autoruns-review --debug-chunk-prompts 0 --keep-failed-chunk-evidence
```

| Command | What shares the limit |
| --- | --- |
| `vraptor collect analyze` | All artifact chunks in the collection analysis. |
| `vraptor analyze --flow` or `--request` | All reviewed chunks of the named flow or saved collection request. |
| `vraptor analyze --hunt` or `vraptor hunt analyze --hunt-id` | Standard chunks, DetectRaptor detection partitions, or the selected stack review. |
| `vraptor hunt analyze --group` | All selected hunts and artifacts in the group combined. |

Zero works for **both Autoruns and DetectRaptor** in collection and hunt analysis.
Collection analysis captures the standard host evidence chunks for these
artifacts. Hunt analysis captures the parts its reviewer renders, including
DetectRaptor direct and exact-stack partitions and dedicated Autoruns classifications.
Generic stack reviews share the limit between aggregate parts and model-backed
original-row follow-up. Focused Autoruns reviews use the same limit for LOLBin,
unverified and RMM parts. The dedicated `--profile autoruns` cache behavior is
described below. Use `analyze --flow`, `--request` or `--hunt` for existing
evidence. Capture does not change the command's collection or reuse behavior.

For standard chunks, the manifest binds the task to its source aliases.
In split review, inspect both the high-volume prompt and the reasoning prompt for
flagged evidence. A positive capture limit can be exhausted during triage.
An empty triage result needs no assessment prompt.
Native stack entries identify the review stage, hunt, artifact, part number
and first and last review IDs. Two sources can render identical prompt bytes.
Their responses remain linked to the originating work item.

## Files and provenance

Outputs are retained under:

```text
<case-root>/<id>/debug/chunk-prompts/<UTC timestamp>-<unique suffix>/
  chunk-001.prompt.txt
  chunk-001.attempt-001.response.txt
  chunk-001.attempt-002.prompt.txt       # only when a correction retry runs
  chunk-001.attempt-002.response.txt     # only when that retry returns text
  chunk-001.attempt-003.response.txt     # second correction, if needed (default ceiling)
  manifest.json
```

Prompt and response files preserve exact UTF-8 text without truncation or added newlines.
Files are mode `0600`; newly created debug directories are mode `0700`.
Runs never overwrite earlier exports. The manifest records the requested limit,
saved count, artifact, request and chunk identity, row count, first/last source
references, applicable source aliases, byte counts and SHA-256 hashes. Schema 2
also records each attempt's prompt/response paths and hashes, runner status and
validation status (`accepted`, `rejected` or `not_run`). An empty successful
response has a zero-byte file; a failed call with no returned text has no
response file and a null response byte count. This is
an explicit `interoperability_export` under the persistence policy, stored
outside the ordinary analysis/checkpoint tree. Remove unneeded debug runs
explicitly; there is no automatic cross-run retention or rotation.

The CLI reports saved versus rendered parts and the capture directory on stderr.
When requested, JSON output includes `debug_chunk_prompts`. For zero, the summary
and manifest record `requested_limit: 0` and `capture_all: true`. Compare
`saved_count` with `rendered_count` to verify coverage. `attempt_count` and
`response_count` count the actual exchanges for the selected parts. A cache hit
or planning step may generate fewer calls than rendered prompts. An early stop
can leave additional source data unrendered.
Already saved prompts, responses and their manifest survive ordinary analysis exceptions.
An output filesystem error is reported rather than silently claiming the dump
succeeded.

## Specialized Autoruns parts

With `--profile autoruns`, the limit counts distinct rendered parts. Both attempts
of a selected part fit in its single slot. The native reviewer retries once on
a runner or validation failure. Each attempt references the exact prompt it used,
including when both attempts use identical text. An exhausted part is also
exported to `debug/failed-chunks/` when `--keep-failed-chunk-evidence` is set,
even if it falls outside the first N. Failed-only capture retains validator
messages and returned text and creates files only after both attempts fail.

The prompt manifest and CLI summary give the saved part count, requested
limit, attempted calls and response count for the selected parts. The
`autoruns` section records the total and started parts, cache decision,
hunt, artifact, review contract, cutoff and source CSV, database and query
hashes. Part records identify the first and last CSV RowId. On early failure,
`total_parts` is null if the source was not fully partitioned. On a cache hit,
the total comes from the saved review and zero new parts start.

Ordinary capture honors the saved classification cache. To capture a new
exchange, add `--fresh-autoruns-review` and either capture flag. This mode runs
the live source query with the selected cutoff and local GoldenDB, skips
GoldenDB synchronization, bypasses classification reuse and validates the new
responses. It publishes only diagnostic outputs. The saved classifications,
CSVs, report and caller assessment survive success, failure or interruption.
With `--debug` the fresh run writes separate metadata in a private
`debug/autoruns-metadata/<run>/` directory. Fresh review requires AI execution.
A running hunt can return different evidence between reviews.

## Scope and limitations

- Standard `reference-line-v3` review retains each selected chunk's initial
  attempt, validation corrections and any repair call. Native stack and Autoruns
  reviewers retain each selected part's review attempts. Provider-internal
  transport retries, stack-field selection, synthesis and final review are
  outside this evidence-chunk export.
- Host `--skip-ai` and `--plan-only` render all prepared chunks with
  `--debug-chunk-prompts 0`, or up to N with a positive count. The plan’s
  `chunk_count` gives the total prepared workload. `rendered_count` counts the
  chunks rendered for the preview. Planning still reads the selected evidence
  under its normal shared budget. A model-free preview writes only prompts and
  their manifest.
- Hunt `--skip-ai`, deterministic processing and fully reused checkpoints may render
  no prompts. They report zero saved; the flag never forces a review,
  bypasses a checkpoint or initiates a model call.
- Offline snapshot analysis rejects this option.
- Capturing a rendered prompt or response does not prove completed evidence
  review. A prompt may be captured before admission fails. Raw AI text remains
  untrusted even when saved; consult validation status and the final analysis.
- Each prompt has the normal chunk bounds. The count limits exported chunks,
  not the total workload. Failed runs can retain fewer than N prompts.

## Validation

```bash
.venv/bin/python -m pytest -q tests/test_chunk_prompt_debug.py tests/test_autoruns_dedup_ai.py \
  tests/test_analysis_skip_ai.py tests/test_collection_analysis_runtime.py \
  tests/core/test_core_collection_analysis_integration.py \
  tests/test_flow_analysis.py tests/test_generic_stack_review.py tests/test_live_hunt_analysis.py \
  tests/test_collection_artifact_prompt_capture.py
```

Tests cover exact prompt bytes and hashes, opt-in defaults, zero for all, positive limits,
concurrent writers, context cleanup, private permissions, source mapping,
repeat-run preservation, model-free host preparation, exact response pairing,
malformed-response retention and correction retries. Public CLI fixtures cover
collection, flow, request, single-hunt and grouped-hunt limits. Additional
fixtures cover DetectRaptor exact stacks, generic stack follow-up and focused
Autoruns, plus identical prompt text across independent sources.
