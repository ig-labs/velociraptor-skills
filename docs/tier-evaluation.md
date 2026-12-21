# Score saved host and hunt analysis

Run the scorer in the repository's editable vraptor environment. It reads local JSON and prints one JSON document. It makes zero model or Velociraptor calls.

**Default recall measures primary evidence-anchor matches.** A report can cite the expected rows and reach the opposite verdict, or correctly describe a finding using different supporting rows. Use analyst adjudication to score those interpretations. Adjudicating every label produces a semantic finding-recall score.

## Capture a baseline

Select three to five analyst-labelled cases, including critical and high findings. Record the exact source scope, question, model profile, synthesis mode, artifact policy, and runtime revision for each. Keep the baseline and all later runs under the git-ignored `.local/` directory. Give each run a fresh evidence-analysis workspace so a previous analysis cache cannot satisfy the measurement. Preserve each operation's stdout, usage ledger with any rotations, and capture directory.

For an authorized existing host flow, using a private case root prepared with its server connection, run from the repository root:

```sh
umask 077
mkdir -p .local/eval/baseline
vraptor analyze --case-root "$PWD/.local/eval/baseline/cases" --id "$CASE_ID" \
  --server-profile "$SERVER_PROFILE" --client "$CLIENT_ID" --flow "$FLOW_ID" \
  --question "$QUESTION" --synthesis full --debug-chunk-prompts 0 --format json \
  > ".local/eval/baseline/$CASE_ID.json"
```

For an existing streaming hunt, replace `--client "$CLIENT_ID" --flow "$FLOW_ID"` with `--hunt "$HUNT_ID"`. Capture one host or hunt per operation. Use separate receipt filenames for each case.

In the receipt's `debug_chunk_prompts`, verify `capture_all` and `saved_count == rendered_count`. Check that chunks actually rendered, the manifest contains their prompt hashes, and returned responses and correction attempts have the expected files and validation statuses. Record any failed calls. Provider-internal retries, synthesis, and final review fall outside this capture. A cached run with zero model calls has a valid zero token total but provides no fresh model baseline. Check the receipt's `token_usage.attempts` and the manifest's response count. [Chunk prompt and response capture](../docs/reference/chunk-prompt-debug.md)

## Analyst labels

Use one JSON object per line in `labels.jsonl`. This synthetic example names one labelled finding in an operation. Paths are relative to the label file, or absolute within the same `.local/` tree.

```json
{"case_id":"synthetic-host","result":"synthetic-host.json","findings":[{"id":"service-change","priority":"high","evidence":[{"client_id":"C.synthetic","flow_id":"F.synthetic","artifact":"Example.Services","source":"Services","row":12}]}]}
```

- `case_id` uniquely identifies the case in the evaluation. `result` is the unmodified JSON output of a host analysis or single streaming-hunt analysis. A saved host `request-analysis.json` or streaming `hunt-analysis-state.json` also works. The scorer checks the saved checkpoint fingerprint or published hunt result hash. Bare checkpoints have no command usage binding. The dedicated Autoruns hunt uses the native publication described below. Capture each hunt separately.
- `findings` lists expected analyst findings, including missed findings. An empty list represents a labelled case with zero expected findings. Use a unique analyst `id` within the case and one of `informational`, `low`, `medium`, `high`, or `critical` for `priority`.
- `evidence` contains the exact native primary evidence rows that identify the finding. Use the stored client ID, flow ID, artifact, component name (`source`, including an empty string if recorded), and one-based source row number. Choose distinctive rows based on the original evidence before inspecting the model's answer. All rows for a label must occur on the same reported finding. Context rows do not count. Generated finding IDs, chunk indices, source aliases and example text may change between runs. Inspect a hit's interpretation separately when the same rows could support different claims. Ambiguous one-to-many or many-to-one matches require adjudication before scoring.
- `ledger` optionally overrides the receipt's `token_usage.log_file` when moving an evaluation bundle. Preserve the token ledger and its rotated siblings under `.local/`. Only the original receipt's `operation_id` is counted.

For aggregate `hunt_results` rows, copy the retained `client_id` and `flow_id` exactly, including empty values. Include `hunt_id` at case or evidence-row level if `flow_id` differs from the hunt ID. The scorer checks the hunt against the enclosing receipt or checkpoint. A DetectRaptor partition anchor can have `client_id=""`, `flow_id="H.synthetic"`, and `source="hunt_results:detection:<partition-id>"`. Use the full native partition identifier and its original one-based reference ordinal. An aggregate ordinal identifies a row within that hunt or partition. Compare the same source snapshot, cutoff, reduction mode and ordering. Targeted payload context ordinals are assigned during enrichment and can change between runs. The scorer skips those context rows and requires stable primary evidence on each finding.

## Record analyst adjudication

Review the saved report against the original labelled findings. Add an optional `"adjudication":"review.json"` field to the case record and put the review under the same private `.local/` directory. Keep the ground-truth priorities and primary evidence rows unchanged. The review's `result_sha256` is the SHA-256 of the entire saved input file, including its original whitespace. Obtain it with `shasum -a 256` or from the score's per-case `result_sha256`.

```json
{"result_sha256":"<64 lowercase hex digits>","matches":{"service-change":2,"expected-persistence":null}}
```

Each key is an analyst label ID from that case. A positive integer selects the one-based position in the saved result's `findings` array. Use `null` for a reviewed miss. In this example the second reported finding correctly describes the service change, even if its evidence references differ. The expected persistence finding was missed, even if a report finding cited the same row with the opposite interpretation.

Each reported finding can satisfy one label. Adjudicated assignments reserve their findings first. Remaining labels use anchor matching against the available findings. Results include the review file digest, the matching method, and counts of adjudicated and anchor-matched labels, including misses. A score with partial adjudication uses `matching_basis="mixed"`.

## Compare runs

```sh
.venv/bin/python utils/tier-eval.py .local/eval/baseline/labels.jsonl \
  > .local/eval/baseline/scores.json
```

Place a second capture in a sibling directory with the same filenames and labels, then run the command on that label file. Preserve the source flow, row ordering, analysis scope, and question. The per-case result SHA-256 identifies the exact saved input used.

Check `coverage.overall` and `coverage.case_counts` before comparing recall across runs. Any partial case makes the cohort partial. Otherwise, a case with unknown coverage makes the cohort unknown. Recall and priority agreement still include labels from every case.

Each case retains the publication `status`, the inner report's `analysis_status` and `review_status`, and its assessed `coverage`. Hunt receipts and checkpoints report result review, target execution and time-filter coverage separately. A complete review can score full recall even when the hunt reached only some targets. A complete hunt score requires explicit overall and review completion, target execution of `complete` or `not_assessed`, and time-filter coverage of `complete` or `not_requested`. The native `not_assessed` value remains visible for reviews limited to returned results. Older successful hunt publications with missing dimensions have unknown coverage. Host coverage uses the publication status and records available review and time-filter information. A host publication or time-filter limitation makes that case partial.

Recall is matched labels divided by all labelled findings, pooled across cases. The scorer also reports critical, high, and combined critical/high recall using the **analyst's** priority. Every rate includes a denominator. An empty stratum yields `null`.

Priority agreement uses quadratic-weighted Cohen's kappa on the five ordered levels above. It pairs one analyst priority with one matched report priority. A missing finding reduces recall. A matched finding with unassessed priority counts toward recall and `unranked` and is excluded from the kappa pairs. Kappa is `null` when no pairs exist or both marginal distributions concentrate on the same priority. Read kappa alongside paired, unranked and missed counts.

Token groups sum known input, output and total tokens across provider attempts, including retries. Each group has a stage, a route and an attempt count. Providers can report a total with an incomplete input/output split. The scorer preserves the total and marks `tokens.complete` false. If attempts have rotated out, a retained operation summary with `routing_groups` supplies their attribution. Historical records can have an `unknown` dimension. Inspect `tokens.complete` along with the groups before comparing spend. Partial counters are lower bounds, and missing command attribution on a bare checkpoint is unknown usage. Use the private JSON scores, per-case misses, and capture coverage to review recall and priority changes before changing analysis contracts.

## Check P2 against P0 per capability

Freeze the source snapshot, question, time cutoff, artifact policy, row selection and order, model profiles and synthesis mode. Capture the baseline with the P0 runtime or set `AI_SKILLS_ANALYSIS_CONTRACT=legacy` for the baseline command only. In a fresh workspace rerun the same inputs with the new default `triage-assessment` (P2). Set `AI_SKILLS_ANALYSIS_CONTRACT=triage-assessment` explicitly if an inherited setting selects legacy review. Retain the runtime revisions, actual settings, debug logs and request counts from both operations. For a bare checkpoint, verify fresh model calls in the accompanying operation log. Prefer a full command receipt when it contains all finding evidence and token attribution.

Add two fields to each baseline and candidate case. `capability` is one of `generic-flow`, `generic-hunt`, `autoruns-flow`, `autoruns-hunt`, `detectraptor-flow` or `detectraptor-hunt`. `scope` names a private file with the frozen source snapshot or an acquisition manifest containing immutable source hashes and the capture parameters. The scorer hashes its actual bytes and checks the native scope fields available on both publications. The evaluator supplies the binding between that file and the run. Give each distinct use case, direct route or exact-stack route its own case ID within the relevant capability. Keep both publications in the same native format.

```sh
.venv/bin/python utils/tier-eval.py .local/eval/baseline/labels.jsonl \
  --compare .local/eval/candidate/labels.jsonl > .local/eval/comparison.json
```

Direct DetectRaptor hunt partitions that save complete flagged rows retain the actual acquisition query digest and the inputs to the review projection. The scorer reconstructs both query digests before comparing that projection to P0. Changed source predicates, projection fields or partition identities still invalidate the pair.

The comparison requires identical label IDs, priorities, primary evidence and any label descriptions, with separate result-bound analyst reviews. It rejects reused receipts, different source snapshots and changed ground truth. An absent legacy marker is supported. The candidate must record the P2 contract or a P2-only stage. Incomplete review coverage, inconsistent target coverage, known cache hits, zero-attempt receipts or missing adjudications cannot establish an analyst gate. Hunt coverage explicitly marked `not_assessed` limits the comparison to returned results.

Each capability shows its P0 and P2 recall by priority, weighted priority agreement, denominators and per-case label IDs retained, lost, gained or missed by both. The gate requires at least 98% candidate critical/high recall, retention of every previously detected labelled finding, no previously ranked finding becoming unranked and weighted priority agreement at least as high as P0. Each capability needs critical/high labels and enough variation for defined kappa. Missing capabilities or unmeasurable metrics yield `inconclusive`. A confirmed regression yields `fail`. Exit code 0 indicates a pass, 1 a failed or inconclusive comparison, and 2 invalid inputs.

For each retained finding whose report priority changed, the case's `priority_changes` lists `label_id`, `expected_priority`, `baseline_priority` and `candidate_priority`. This includes transitions to or from `unranked`. Inspect these changes alongside weighted kappa. Two reports can have the same kappa even when both findings move from high to medium.

For a new use case, freeze benign controls alongside the positive labels and
record which controls reach the final report. Track GoldenDB nominations,
RMM requests for business context and specialist correlations as separate
outcomes. A recorded priority is comparable only when both workflows assign
one. For a manually reviewed snapshot, record native preparation, reviewer
output and selected-item reassessment separately. A replay verifies what
reasoning can do with a selected item. Finding recall requires a fresh pass
through triage on the full frozen input.

To diagnose a missing final finding, trace its frozen evidence reference through
the saved flag, assessment and final disposition. Replay final synthesis on the
original accepted assessment to isolate that stage. Then run the complete
candidate on the frozen input and score the published findings. Record leads
and omissions separately. When a baseline publication failed validation,
retain that failure in the original comparison. Report any fresh baseline
retry as a separate comparison against the same candidate.

For a deterministic mocked-run check, add `--synthetic`. This records `mode="synthetic"` and allows evidence-anchor matches without analyst adjudications. A synthetic pass verifies that the labelled fixtures survived the runtime path. Private incident recall requires the analyst comparison above.

### Dedicated hunt publications

For the dedicated Autoruns hunt, supply the published `hunt-analysis-state.json` containing `specialized_analysis.autoruns_review`, with its original `autoruns_review.csv` beside it. The capture must include completed classifications. Use one evidence object with `hunt_id`, `artifact`, and `identity_id` (the native `IdentityId` digest of the four normalized Autoruns identity fields). The scorer checks the residual CSV digest, source counts, selected scope and classification manifest. It matches the exact identity to its CSV record. Review indices refer to one-based positions in `classifications.suspicious_rows`. Potential Golden proposals are outside finding recall. Keep the GoldenDB, query environment and row cutoff identical across arms.

For DetectRaptor EVTX hunt partitions, use the full source and original partition ordinal described above. Keep the native hunt state and its source-alias metadata together. A reference-only compact finding needs a verifiable primary source binding. A targeted context row cannot stand in for its partition's primary evidence.

## Sample no-flag batches for independent review

Run `utils/tier-shadow.py` against saved triage batches to measure how often a second reviewer finds suspicious evidence in a batch originally accepted with `END`. Planning and scoring saved outcomes run offline. You can also send the selected batches to a configured reasoning profile. The utility accepts the same six flow and hunt capabilities as the paired evaluator. The result describes only the supplied batch population.

For a fresh native flow or hunt using the default `triage-assessment` contract,
set a private capture directory before the usual analysis command.

```sh
export AI_SKILLS_SHADOW_CAPTURE_DIR="$PWD/.local/eval/shadow/capture"
```

After analysis, pass the capture directory directly to the sampler. This
command plans the sample locally. The reviewer profile identifies the reviewer
to use when scoring or running that plan.

```sh
.venv/bin/python utils/tier-shadow.py "$AI_SKILLS_SHADOW_CAPTURE_DIR" \
  --seed fixture-1 --review-profile "$REVIEW_PROFILE"
```

Use `--capture-operation OPERATION_ID` to limit a shared directory to one
finished operation. Read `unavailable_scopes` alongside the sampled and
reviewed counts. A cached analysis may have findings and still lack a fresh
triage batch for sampling. The capture contains native evidence even when
the normal analysis produced zero flags.

For an independently prepared input, supply a private JSONL file. Freeze one record per original batch in the evaluation window, including flagged batches and final failures. Use one record for the final outcome of a logical chunk after any corrections. Replace the digest placeholder with the canonical SHA-256 of the supplied rows.

```json
{"capability":"generic-flow","artifact":"Example.Services","profile":"triage-small-v1","source":{"client_id":"C.fixture","flow_id":"F.fixture"},"chunk_id":"chunk-4","question":"Review service changes.","contract":"triage-flags-v2","allow_golden":false,"rows":[{"ref":"S0001-R4","evidence":{"Service":"Example"}}],"rows_sha256":"<canonical SHA-256 of the rows array>","status":"accepted","response":"END"}
```

- Copy the original question, resolved triage profile identity, native artifact and source identities. For hunts, `source` requires `hunt_id`. Preserve organization, source component, partition, cutoff and snapshot digest when applicable. Use the partition or stack group's actual review unit and stable chunk identity. Record the full original evidence object for each unit, in original input order, with its exact native ref as a string. Include the original projection or prompt digest in `source` when the model saw a projected view. Use `vraptor.common.hashing.sha256_json(rows)` to verify its canonical digest.
- Copy the accepted model response verbatim, including its terminating `END`. Both `SUSPICIOUS` and `POTENTIAL_GOLDEN` exclude a batch. Set `allow_golden` only if the original Autoruns question allowed Golden candidates. Set `status` to `failed` and omit `response` when triage never produced an accepted outcome.
- Reconcile the supplied batches with the native capture. The utility validates the supplied bindings and protocol. It cannot detect a batch omitted from the input file. Flag archives contain only selected items, and prompt-debug captures can contain projections. An absent archive or a truncated debug capture does not establish a clean batch.

```sh
.venv/bin/python utils/tier-shadow.py .local/eval/shadow/batches.jsonl \
  --seed fixture-1 --review-profile reviewer-v1 > .local/eval/shadow/plan.json
```

The default sampling rate is 2%, with a maximum of 20 batches. A seeded hash assigns each eligible batch a rank. The sampler takes ranks below the percentage cutoff and retains the lowest ranks up to the limit. `--percent 100 --limit 6` selects up to six batches for a small rehearsal. The same input and parameters reproduce the same selection regardless of line order. The plan lists the selected source and row digests, chunk and profile. Use these to retrieve the exact question and evidence from the private batch file.

For model review, use a private output path and name the actual configured
reasoning profile. Each selected batch sends its original question and rows.
The reviewer must decide every supplied reference before the batch can count
as reviewed. Inspect the private receipts for failures and measured usage.

```sh
.venv/bin/python utils/tier-shadow.py .local/eval/shadow/batches.jsonl \
  --seed fixture-1 --review-profile "$REVIEW_PROFILE" \
  --route-profile "reasoning=$REVIEW_PROFILE" \
  --run-reviews .local/eval/shadow/model-reviews.jsonl \
  > .local/eval/shadow/model-report.json
```

Rerunning the same selection resumes from its receipts. Use `--retry-failed`
to authorize another attempt for a failed or interrupted review. A sampled miss
is a flag for follow-up. Measure final finding recall with the paired P0 runs.

Independently review every ref of each selected batch against its original question. Record one outcome per reviewed batch in a separate JSONL file. Copy both digests from the plan. Use the actual reviewer identity or resolved reviewer profile for `review_profile`. A reviewer who examined the entire batch and found nothing returns `END`.

```json
{"sample_sha256":"<plan digest>","batch_sha256":"<selected batch digest>","review_profile":"reviewer-v1","status":"reviewed","reviewed_refs":["S0001-R4"],"response":"SUSPICIOUS\tS0001-R4\tUnexpected service executable in the supplied row.\nEND"}
```

A failed review records the same digests and reviewer profile, sets `status` to `failed`, and omits `response` and `reviewed_refs`. Leave a batch without a review record while it is waiting. Use the same sampling parameters when scoring the reviews.

```sh
.venv/bin/python utils/tier-shadow.py .local/eval/shadow/batches.jsonl \
  --seed fixture-1 --review-profile reviewer-v1 --reviews .local/eval/shadow/reviews.jsonl \
  > .local/eval/shadow/report.json
```

Read `eligible`, `selected`, `reviewed`, `review_failed` and `unreviewed` alongside `observed_batch_miss_rate`, overall and by capability, artifact and triage profile. The rate is reviewed batches containing a `SUSPICIOUS` ref divided by all fully reviewed batches. Without a completed review the rate is `null`. The report lists the affected native refs and counts Golden refs separately. It excludes original rows, questions, responses and notes. Use the paired P0 evaluation above to measure finding recall.
