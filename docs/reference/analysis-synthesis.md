# Preliminary analysis and optional synthesis

Host, collection and live hunt analysis accept `--synthesis none|full`.
The CLI default is `full` for host, collection and live hunt analysis. The harness
performs final review and writes its analysis report unless `--synthesis none`
explicitly disables synthesis. In `none` mode, calling analysts review the returned
preliminary candidates; artifact/chunk analysis still uses AI. `--skip-ai` disables
all model work, including synthesis, regardless of this setting. Full synthesis does
not create the caller-owned `assessment-host.md` or `assessment-hunt.md`.
The switch affects only this invocation; it does not change saved AI settings.

| Mode | Model work | Result |
| --- | --- | --- |
| `none` | Analysis including assessment of flagged evidence under the default contract, plus applicable specialized classification | Validated preliminary candidates, selected evidence references, context and coverage. No artifact or scope synthesis. |
| `full` | Analysis plus required artifact and host/hunt synthesis | Existing standalone report and final-review behavior. |
| `--skip-ai` | No model calls | Deterministic preparation only; it takes precedence over synthesis selection. |

Snapshot and saved-export preparation remain preparation-only workflows. Selecting
`full` on those paths does not introduce model review. Use live source analysis or
a retained accepted analysis checkpoint for AI synthesis.

For full analysis, omit the switch. To request preliminary candidates explicitly:

```sh
vraptor analyze --id IR1234 --client C.EXAMPLE --flow F.EXAMPLE --synthesis none
vraptor analyze --id IR1234 --hunt H.EXAMPLE --synthesis none
```

Under the default contract, one fitting artifact uses one triage batch.
Flagged evidence goes to reasoning before final review. Larger artifacts use
deterministic chunks and the chunk profile's concurrency limit. Multiple artifacts retain
their separate provenance and candidate namespaces; `none` performs no semantic
merge across artifacts. The caller correlates candidates by host, user, time and
evidence, and distinguishes malicious activity, security observations and context.
Source-qualified references remain essential because row 1 can occur in many
artifacts, flows and hosts.

`analysis_status` describes accepted analysis coverage. `review_status=not_requested`
means no final synthesis was requested, even when analysis is complete. Zero
candidates are not a benign verdict. Failed sources, chunks, omitted context and
target-execution gaps remain explicit. A failed hunt leaves its prior cursor and
published checkpoint intact; accepted partial candidates are separately retrievable.

## Triage and assessment

New host flows, collection requests and live hunts default to `triage-assessment`
when `AI_SKILLS_ANALYSIS_CONTRACT` is unset or empty. This includes ordinary
artifacts, stacked hunts, Autoruns and DetectRaptor. Route bindings select
models independently of the contract, so both passes can use the same model.

Leave the setting unset to resume verified saved work under its original
contract. Older checkpoints without a contract marker use `legacy` on resume.
An explicit setting overrides the saved choice and can invalidate cached
analysis. To select the earlier protocol for one invocation, put
`AI_SKILLS_ANALYSIS_CONTRACT=legacy` before the command. Compare the modes
locally without making a model call.

```sh
vraptor ai config --format summary
AI_SKILLS_ANALYSIS_CONTRACT=legacy vraptor ai config --format summary
```

The `high-volume` pass reviews each supplied row or group. It emits a flag,
an exact reference from the batch and a short observation, separated by tabs.
The valid flags are `SUSPICIOUS` and, for general Autoruns GoldenDB review,
`POTENTIAL_GOLDEN`. Each reply ends with `END`. A lone `END` records a
successfully reviewed batch with zero flags. A GoldenDB flag is a candidate
for operator review. Triage notes describe source observations. Attribute a
detector’s severity or tags to the detector. The validator rejects explicit
analyst priority, confidence and ATT&CK assessments in triage notes.

The `reasoning` pass receives suspicious references, their source evidence and
triage notes. It assigns priority to supported findings and explains dismissals.
Critical priority applies when observed severe harm requires immediate response
on the affected assets, even while wider scope remains unknown.
High priority can be warranted when a concrete exposure calls for prompt
validation or action because delay could increase harm. Medium fits material
work that can proceed at normal priority. Record the observation behind the
urgency and name any unconfirmed execution, intent or impact. In Autoruns the
GoldenDB `HashKey` identifies the normalized entry. A file-content digest must
come from a separate file hash field. A blank or missing `Signer` leaves the
signature status unknown. Preserve any recorded verification result and
describe a file as unsigned only when a source field explicitly reports it.
In ordinary host and streaming hunt analysis, reasoning also supplies confidence.
It can report an observed artifact without assigning an ATT&CK tactic. For
example, Amcache can record a tool path. Its registry key modification time
dates the key, and execution requires separate evidence. In DetectRaptor, rule
severity and tags remain source evidence. Benign groups produce no whitelist
suggestions under this contract.

Host and hunt synthesis inherit the highest assessed priority among the
candidates that support a finding. Synthesis can change it when cited evidence
changes the urgency. The finding's `priority_overrides` records the previous
and new levels, the source and final evidence references, and the rationale.
When several candidates share a row, their recorded dispositions identify
which candidates support the final finding.

When synthesis reviews assessed candidates, inspect `final_review.dispositions`
in the host or hunt result. An intermediate multi-chunk artifact review uses
`accepted_result.assessment_review.dispositions`. Each lead, context item or
omission keeps its candidate, evidence references and rationale. This lets
an operator see which observation survived and why synthesis narrowed or
dropped the claim. A single-input hunt can publish its assessment directly.
If final review fails, inspect the coverage and retained candidates before
using the report. A DetectRaptor partition whose final review never validated
can require a new partition run after restart. Its individual saved flags
remain available for selected-item reassessment.

If triage emits zero flags, the batch incurs no assessment call. With `--synthesis none`,
flagged evidence still needs assessment before it becomes a preliminary finding.
Check review coverage alongside the findings. Failed batches and missing
dispositions leave coverage incomplete. Generic stacked hunts retain the flags
beyond the drill-down limit as pending. Check model attempts and observed tokens
by stage with `vraptor logs usage --id CASE --group-by route --group-by stage --json`.
Evaluate the default contract on the same labelled cases and evidence scope as
the P0 baseline. Check recall and priority agreement separately for each capability.

### Capture triage batches for shadow review

To measure what triage missed, set `AI_SKILLS_SHADOW_CAPTURE_DIR` to a private
directory when starting a split analysis. Each fresh triage batch records its
original question, source references, native evidence and terminal outcome.
This also captures batches that returned `END` without flagging any rows.
Capture uses the evidence already available to the analysis. A checkpoint or
cache hit that cannot supply the original batch is recorded as a coverage gap.
RMM advisories and manually reviewed snapshot chunks have no model triage
batch to sample. Their saved items can still be selected for reassessment.
Treat the capture directory as case evidence.

## Reassess selected flagged items

Under the default `triage-assessment` contract, the runtime saves a JSON
record for each flagged item before it dispatches that item to reasoning. A
host flow uses the request's `analysis/flagged-items/` directory. A hunt uses
the hunt's `analysis/flagged-items/` directory. Use the `flagged_items_dir`
from the native receipt. A diagnostic `--fresh-autoruns-review` uses its own
replay directory. These are private case evidence files. A saved item remains
available if the original assessment fails.

Each record has a content-derived ID and contains its flag, reference, triage
note, original question, native source scope and evidence.

For a flagged flow or streaming hunt row, the initial assessment uses the
native fields when they fit its input budget. An oversized row can receive a
labelled projection. The saved JSON retains the complete row returned by the
query in either case. Read the saved item before describing a field as absent
from the source. Cite timestamps by their field names and meanings.

| Source | Evidence saved for replay |
| --- | --- |
| Host flow, including Autoruns and DetectRaptor | The complete typed source row as returned by the query, including fields available before model projection. |
| Streaming hunt and direct DetectRaptor partition | The complete typed native source row, including nested values, captured before aliases or field selection. |
| DetectRaptor exact-payload stack | The reviewed detection and exact payload group, its occurrence count, time bounds and partition identity. |
| Generic stacked hunt | The full returned aggregate and its group identity. A completed drill-down saves a linked version with the retrieved hosts, projected source rows and row coverage. |
| Dedicated Autoruns hunt | The selected identity group, including available example hosts. Focused LOLBin and unverified reviews retain their selected groups. The RMM advisory saves the selected aggregate, observed exact variants and fields used by reasoning. Focused assessment receives the operator's review question. |

A group can represent multiple source rows. Replay uses the available group
evidence. Use its source identifiers to investigate individual events.
`POTENTIAL_GOLDEN` is a separate Autoruns curation candidate.

A generic stacked hunt saves the aggregate as soon as triage accepts the flag.
If a drill-down fails or the group exceeds the review limit, the aggregate is
still available for reassessment. After enrichment, `--list` shows the version
with context. Its `scope.triage_item_id` identifies the original aggregate.
Either ID can be replayed independently.

### Find saved flags for one client

Use the offline client filter for one or more hunts, including a hunt with
an interrupted assessment. It reads the immutable stores directly without a
checkpoint, model or server connection.

```sh
vraptor analysis-results --id IR1234 --case-root /cases --hunt H.A --hunt H.B \
  --flagged --client C.EXAMPLE --limit 25 --format json
vraptor analysis-results --id IR1234 --case-root /cases --hunt H.A \
  --flagged --client C.EXAMPLE --item-id "$ITEM_ID"
```

The match uses the exact source client ID or a generic stack's enumerated
impacted machines. A mention in a field, hostname or note cannot attribute a
flag to a client. A stack match shows only the selected membership. Use
`--reference` or `--artifact` for exact filters. Cite the hunt ID, item SHA-256
and reference together because references can repeat across hunts and runs.
Evidence previews can be truncated. A flag can exist before assessment.

Each hunt reports its inventory digest, verified files, invalid files,
unattributed records and matches. These are file counts across retained
versions. They do not measure endpoint coverage. Missing stores, invalid
records or changing inventories return a partial scan and exit 2. Check the
inventory digests before continuing with `--offset` at `next_offset`. Restart
pagination if a digest changed. Zero matches cannot establish absence.

### Select items for reasoning

List the store to inspect item IDs, flags, source references and scopes. Then
select the full IDs for reasoning.

```sh
vraptor reassess --from "$FLAGGED_ITEMS_DIR" --list --format json
vraptor reassess --from "$FLAGGED_ITEMS_DIR" --item "$ITEM_ID" --format json
vraptor reassess --from "$FLAGGED_ITEMS_DIR" --item "$ITEM_ID" --item "$SECOND_ITEM_ID" \
  --question 'Which indicators support execution, and what evidence is missing?'
```

Listing reads local item metadata, including the triage notes and original
questions. Replay uses the reasoning route and defaults to the original
question. With `--question`, reasoning answers the follow-up and receives
the original question as context. Each
supported suspicious finding receives a priority, rationale and detail.
Reasoning can also dismiss a flag or recommend GoldenDB curation. Each run
saves a new private `assessments/<run-id>.json` under the item directory. The
receipt identifies the selected evidence, question, model, decisions and any
failures. Replay issues zero Velociraptor queries or high-volume calls.
A follow-up question applies to the saved evidence. Additional fields or
events require source-native investigation. A run made before flagged-item
capture needs a fresh P2 analysis of the source to populate this directory.
`--skip-ai` prepares evidence without generating new triage flags. Compact
checkpoints and report references continue to support recovery and synthesis.
For a manually reviewed snapshot chunk, use `vraptor hunt save-flags` to
import the response before reassessing its selected items. The saved scope
keeps the manifest's display label and, when different, its native artifact
name. Reasoning uses the native name to interpret artifact-specific fields.

### Recover failed hunt assessments

Use this recovery when an archived full streaming run exhausted one hunt source
and only the assessment stage failed. The run must retain the verified candidate
aggregate, every contiguous triage receipt and each flagged item. The failure
ledger must still identify the same failed tasks. Updates, partitioned hunts,
waivers, incomplete acquisition and multi-packet original assessments are
unsupported. Use the archived run under `analysis/runs/<analysis-id>/<run-id>/`.

```sh
vraptor reassess failed-chunks --id IR1234 --case-root /cases \
  --checkpoint "$ARCHIVE" --chunk "$FAILED_ID" --chunk "$OTHER_FAILED_ID"
```

The default checks every saved decision, source range and original failed
prompt digest without inference. Repeat `--chunk` for exactly the failed IDs.
The immutable store sorts object keys. If necessary, pass the original
field order from the artifact and query with
`--field-order '{"":["Path","Metadata"],"Metadata":["Name","Size"]}'`.
This hint only orders keys. Unknown keys remain present. A digest mismatch
stops recovery before inference.

After verifying the plan, repeat it with `--execute` for the authorized scope.
The assessment route handles at most 32 flags per packet. Each flag requires a
disposition. The join preserves existing candidate IDs and counts original rows
once, including rows that passed triage without a flag. The command writes
`assessment-recovery/joined-candidates.json` beside the archive after successful
validation. It refuses to replace a previous recovery.

Run `vraptor summarize --checkpoint "$JOINED" --id IR1234 --case-root /cases`
on that file and verify the final review. If synthesis fails, retry only
`summarize`. Use `analysis-results --checkpoint "$JOINED"` to inspect candidates.
The derived review applies to the original cutoff and does not validate current
server contents or endpoint coverage. The archived failure, live hunt checkpoint,
failure ledger and cursor stay unchanged.

### Budgeted second opinions

Use `--escalate-plan` to inspect the original operation's saved items and the
reason each qualifies for a second opinion. The plan runs locally. It checks
for these structured signals:

- A high or critical finding received low confidence.
- Separate assessments of the same bound evidence disagreed on whether it
  warranted a finding. One representative item is eligible for the group.
- A high or critical finding conflicts with a recorded known-good verdict, or
  an assessment dismissed or nominated a known-bad item for GoldenDB. The
  verdict must apply to the identified object in that exact artifact source.
- The assessment reached a recorded terminal failure after its allowed
  attempts. The operation ledger must identify the final provider attempt
  and account for its usage before it can fund another review.

Select `--source-operation` when the store contains more than one operation.
Inspect unbound and unsupported items in the coverage results. Use `--item`
for an operator-selected review of any saved flag.

```sh
vraptor reassess --from "$FLAGGED_ITEMS_DIR" --escalate-plan --format json
vraptor reassess --from "$FLAGGED_ITEMS_DIR" --escalate \
  --source-operation "$SOURCE_OPERATION" --review-profile "$REVIEW_PROFILE" --format json
```

Execution sends the original evidence and question to an explicitly chosen
review profile in the source profile's region. The runtime verifies the
provider-reported model for the original and independent assessments. The
reviewer must use a different supported model. OpenAI and Azure OpenAI Responses
reviewers first count the exact input at the provider and then receive one
output-limited inference request per admitted item that fits. The independent
decision is saved separately. Three item admissions are available by default.
The operation can spend up to 20% of its measured original reasoning and
synthesis tokens. Use `--review-max-calls` and `--review-token-cap` for
smaller budgets. An interrupted inference keeps its reservation. Inspect
the returned item statuses and budget when a review is partial.

## Stage routing and cache reuse

Chunk analysis runs on `high-volume`. Flag assessment, artifact synthesis,
specialized consolidation and group specialists run on `reasoning`. Host and hunt
synthesis run on `synthesis`. The synthesis mode determines which stages run.
Binding a route changes the profile used for the stage and preserves the
stage's prompt and output contract for the selected analysis mode.

With route bindings, the stage, route, resolved execution identity and contract
version identify model work in the cache. Bindings apply automatically and each
unbound route uses the selected execution profile. Changing just the synthesis
binding leaves earlier model selections unchanged. Inspect effective bindings
with `vraptor ai config`. Under the legacy contract, runs without
bindings retain their existing host cache keys and hunt analysis IDs.

- **Split review.** The contract forms part of the cache identity even on a
  single model. A host can reuse validated triage against matching source rows
  when only the reasoning profile changes. If a saved host flag record is malformed
  or refers outside the current batch, recovery screens that batch again.
  General Autoruns hunts can reuse the
  matching triage from a completed classification. For streaming hunts, changing
  a candidate-producing stage requires a full run before another `--update`.
- **Generic stacked hunt.** A completed native live stack is reused as a whole
  when the source scope, row total, settings and contributing model stages match.
  With zero flags, reuse depends only on the stages that ran. Once reasoning
  assesses a flag, including a dismissal, changing its profile or limits reruns
  the stack from triage. Pending flags leave coverage partial and eligible groups
  are reviewed again on rerun.
- **Host.** If only final synthesis changes, the host reuses verified artifact
  checkpoints and runs final review. If artifact synthesis changes, a multi-chunk
  artifact can reuse validated chunk decisions against the same source rows,
  plan, question, prompt and limits before rerunning artifact synthesis.
- **Streaming hunt.** A full run reads the evidence again. On a supported
  `--update` with no new rows, a changed synthesis binding reruns a previously
  model-backed final review from accepted candidates. A matching repeat can
  reuse that review. If those candidates came from a verified recovery,
  the update also verifies the replacement model's candidate dispositions.
  The recovery receipt belongs to its published generation. An unfinished DetectRaptor run can reuse accepted
  single-chunk partitions. A multi-chunk partition needs its source rows again
  if its previous inner synthesis used a different profile.
- **Saved hunt.** `summarize` runs synthesis when the saved handoff contains
  multiple original inputs, including older checkpoints and runs made with
  `--synthesis none`. A matching saved summary can be reused. With route
  bindings, a matching verified published review can also be reused. Changing the synthesis
  binding or using `--force-synthesis` reruns that model-backed review.
  A genuine single input can pass through with zero calls. Recovered
  generations require verified final review even for a single input.
  Repeating `--recover-hunt` reuses the committed receipt and repairs the
  canonical report. Ordinary resynthesis writes a sidecar summary.
  Older multi-input summaries that marked preliminary candidates complete
  are regenerated on the next `summarize`. Until then, `reports render`
  selects a verified published result or the retained preliminary candidates.

## Single-host group review

Use a policy-backed group or bundle for an authorized Windows host. For example,
collect or reuse persistence and execution evidence and display source coverage
as the artifacts return.

```sh
vraptor collect analyze --id IR1234 --client-id C.1234abcd \
  --target-mode live --collection-group persistence-state \
  --collection-group execution-history --group-review progress \
  --poll-timeout-seconds 300 \
  --question 'Which persistence mechanisms or execution traces warrant investigation?'
```

`--group-review progress` adds a group view to the running host report. It uses
the saved collection policy and existing per-artifact results. A physical artifact
shared by two groups contributes coverage to both through the same flow. Progress
adds zero model calls. With `--target-mode mapped-disk`, live-only sources such
as Autoruns are marked inapplicable. Inspect failed, empty and pending sources
before interpreting a group with zero findings. Group review defaults to `off`
on new requests. Older requests without saved policy membership report group
coverage as unavailable. Read `analysis-host.md` during an analysis run. For
automation, `--format json` returns one document with `group_progress`.

`--group-review specialist` with full synthesis asks the persistence and execution
specialists to review accepted candidates within their respective groups.
The specialist waits for the selected core artifacts to reach a terminal analysis
state and needs accepted candidates from at least two distinct artifacts.
An early review can precede completion of optional sources. If those sources
materially change the evidence, the group can receive one settled review.
The structured result records specialist revisions under `group_reviews`.
Only correlations supported by a shared absolute executable path or SHA-256
digest qualify. With `--synthesis none`, the caller reviews candidates. With
`--skip-ai` or `--plan-only`, the group view shows prepared or planned coverage
without model calls. Read the returned `group_report_file` at
`analysis/group-preparation.md` under the exact request. This also records
coverage when the foreground preparation wait expires. Use `collect plan` to
inspect group selection before queuing endpoint flows.
Treat a reported link as provisional until final host review. A service entry
shows the configured binary. A historical service-creation claim needs evidence
of the creation event. Amcache alone establishes file presence.

The example sets a five-minute foreground budget. The default for all host
collections is ten minutes. For a partial result, follow the
[host monitoring and handoff procedure](analysis-recovery.md#host-flow-monitoring-and-handoff).

## Retrieve candidates without inference

```sh
vraptor analysis-results --id IR1234 --client C.EXAMPLE --request-id REQUEST_ID --limit 25
vraptor analysis-results --id IR1234 --hunt H.EXAMPLE --artifact Windows.System.Pslist --offset 25
vraptor analysis-results --checkpoint /path/to/request-analysis.json --candidate A0001:F1
vraptor analysis-results --checkpoint /path/to/request-analysis.json --reference S0001-R27
```

Retrieval supports exact artifact, host/client, candidate and reference filters.
Use `--host C.EXAMPLE` to match a visible client ID in saved hunt candidates.
For hunt flags, use [the client filter](#find-saved-flags-for-one-client).
It reports total, matching, returned and undisplayed candidates plus continuation
offsets. `--limit` accepts 1–200, but byte budgets can shorten a page. Each candidate
shows at most ten evidence rows; use `--candidate` with `--evidence-offset` or an
exact `--reference` to continue. Context has its own `--context-offset`. Large
field values are explicitly marked as previews; use source-native evidence
retrieval for complete values. Filtering and pagination do not change saved
coverage or imply that undisplayed records were reviewed by the caller.

DetectRaptor retains its existing separate context ledger and payload persistence
rules. Candidate output links that ledger; reduced checkpoint fields are not the
complete event. Specialized Autoruns/stack paths retain their native candidate
reports and classification state; the generic saved-result commands require a
host request or streaming-hunt checkpoint.

## Recover a failed streaming hunt synthesis

When all chunks were accepted but cumulative synthesis failed, the hunt reports
the last accepted review, the attempted collection and its remaining verification.
Use the checkpoint path from the emitted recovery command:

```sh
vraptor summarize --checkpoint ~/cases/IR1234/hunts/H.EXAMPLE/analysis/hunt-analysis-state.json --recover-hunt
```

Recovery uses the saved candidates. It checks their integrity, run accounting,
the previous accepted generation and the final review before publishing a
replacement hunt report. A failed check preserves the prior accepted review.
Older checkpoints without the required recovery record can still support an
ordinary saved summary if they retain valid candidates.

If acquisition stopped early, chunks failed or row counts disagree, use
`analysis-results` to inspect the provisional candidates. Resume source review
before running `summarize`. An incomplete handoff cannot supply a final summary.

### Large hunt reviews

Live and saved hunts use the same planner when a final synthesis call is
required. It measures the rendered question, policy, schema, candidate records
and exact available evidence against the selected route's token limits. It
reserves output space and headroom for configured corrections. A fitting review
uses one call. Otherwise the planner splits whole candidates into packets, even
within a single saved aggregate. One oversized candidate blocks verification
and the limitation identifies it. Retained checkpoint projections remain
projections. Packet review cannot restore fields absent from those inputs.

Each packet must account for every assigned candidate. Pairwise reviews can
group equivalent findings with matching confidence, priority and tactics.
Shared references, host, account and time values help identify relationships.
The runtime retains the original reviewed claims, evidence references,
disposition rationales and unresolved leads. If a pair's detailed ledger
exceeds budget, the review uses summaries and counts, disables grouping for
that pair and records the limitation. If those summaries cannot fit, verification
stops. The runtime rechecks all dispositions against the original evidence and
counts source coverage once.

The analysis directory can contain `synthesis-packet-recovery/` with validated
reference-only decisions. These files exclude raw rows and provider replies.
Packets with prose that fails the source-value retention check are reviewed
again when needed. Reuse requires the same scope, route, policy, rendered
input and validated dependencies. Changed evidence or a repaired decision
invalidates affected reviews and dependent merges. `--force-synthesis` bypasses
packet reuse. The completed review's `final_review.packets` records packet and
merge counts, reused decisions and decisions skipped for retention. Only
`--recover-hunt` with a verified pending generation can promote a saved review.

## Synthesize saved analysis only

```sh
vraptor summarize --id IR1234 --client C.EXAMPLE --request-id REQUEST_ID
vraptor summarize --id IR1234 --hunt H.EXAMPLE --reasoning-effort medium
vraptor summarize --checkpoint /path/to/request-analysis.json --force-synthesis
```

Without `--recover-hunt`, this command validates saved candidates and their integrity, runs only scope
synthesis, and writes `synthesis-summary.md` beside the checkpoint. It does not
query Velociraptor, recollect, rerun chunks, advance hunt cursors or replace the
original analysis report. The summary and its input fingerprint are cached in
the existing checkpoint. An identical repeat uses zero model calls and refreshes
`synthesis-summary.md` using the current reporting settings. The cache
depends on accepted evidence, question, analysis policy, model/route, reasoning,
limits and contract version. A changed review setting reruns only synthesis.
`--force-synthesis` bypasses this summary cache. Old hunt checkpoints lacking
accepted candidates fail explicitly rather than silently reanalysing evidence.

Padding variants such as `S1-R01` are repaired locally only when they uniquely
identify the existing `S0001-R1`. Duplicate disposition references are collapsed.
Unknown sources, ambiguous identities and references belonging to a different
candidate remain validation failures, with bounded received/allowed diagnostics.
Synthesis prompts distinguish evidence from context references and list the
context references visible after projection. `DISPOSITION` references must
belong to that exact candidate. Downgraded candidates need no duplicate `CONTEXT`
record: Python produces their context from the validated disposition. Correction
attempts receive the rejected record type, reference and allowed alternatives;
exhausted validation still leaves the final assessment failed and candidates intact.
Supported dispositions must map to an existing output finding and select only
candidate references also present under that finding's `EVIDENCE` records. Missing
finding IDs and mismatched evidence produce separate correction defects. Saved
synthesis writes latest-run metadata and bounded attempts to
`synthesis-diagnostics.json`, including failed, interrupted and cached invocations;
the original artifact analysis diagnostics remain unchanged.

## Validation

For generic host analysis with group review off or set to `progress`, C chunks
across A chunked artifacts use C preliminary calls or C + A + 1 full-mode calls, excluding correction/transport
retries. Single-chunk artifacts need no artifact synthesis. Specialized routes
can have additional classification passes. With `--group-review specialist`,
count the eligible group reviews separately. Hunt scope synthesis can reuse a
single accepted artifact without another call. Saved-summary cache hits use zero
calls. These counts describe the tested paths, not live latency or usage estimates.

```sh
.venv/bin/python -m pytest -q tests/test_synthesis_modes.py tests/test_flow_analysis.py tests/test_host_final_review.py tests/test_collection_analysis_runtime.py tests/test_hunt_synthesis_packets.py
```

## Caller assessment files

| File | Owner and purpose |
| --- | --- |
| `analysis-host.md` / `analysis-hunt.md` | Harness-generated analysis, with review and coverage status. |
| `synthesis-summary.md` | Harness review of saved accepted candidates, created by `summarize`. |
| `assessment-host.md` / `assessment-hunt.md` | Caller-reviewed conclusions and cross-artifact correlation. |

After caller review, write `systems/<host>/assessment-host.md` for a host or
`hunts/<hunt-id>/assessment-hunt.md` for a hunt under the case directory. These
are caller-owned assessments; `analysis-host.md` and `analysis-hunt.md` remain
harness-owned outputs and may be regenerated. Do not overwrite harness reports
or change harness review status to imply that an external review ran there.

Record reviewer identity, review time, original question/scope, exact request or
hunt IDs, source checkpoint paths and hashes, acquisition dates, coverage gaps,
reviewed conclusions, rejected or corrected candidate claims, enrichment and
next actions. Mark partial coverage explicitly. Recheck source fingerprints
before reusing an assessment; later harness runs do not update it automatically.
Update the caller assessment after reviewing new evidence. Avoid `final` in the
filename because a completed review can retain unresolved leads.

To start a fresh assessment from processed evidence:

1. Select the exact request/hunt checkpoint and inspect its review and coverage
   status. Use `analysis-results` for bounded candidate retrieval as needed.
2. Review the linked artifact results, correlate claims and references, and
   retain uncertainty and unresolved leads. Do not recollect or reset analysis
   merely to write an assessment.
3. Write the assessment with the provenance above. When a fresh revision is
   requested and an assessment already exists, preserve it as a dated revision
   before replacing the current file.

An assessment can retain partial coverage; it must not imply that missing evidence
was reviewed. `summarize` and `reports render` do not perform this caller workflow.

Use the shared [reporting policy](reporting-policy.md) for finding priority,
display budgets and omission counts. Priority is distinct from confidence. When
reducing detail, higher-priority findings displace lower-priority detailed entries;
retain the displaced entries in the findings index and preserve source references.
`reports render` can rebuild a derived report from a retained checkpoint without
another analysis call. It does not update caller assessments automatically.
