# Reporting policy and finding priority

Report limits control presentation, not accepted evidence or reviewed coverage.
Model token budgets remain separate: `max_output_tokens` limits one provider
response, while reporting settings use counts, characters or UTF-8 bytes.
Increasing a model budget does not automatically increase report limits.
Generated reports omit the repetitive source-of-truth and bulk-export yes/no
metadata lines. Export provenance remains in the relevant manifests.

## Restricted customer reports

Lead with the incident question and the conclusion supported by the case.
Connect affected hosts, accounts, targets and UTC times to the relevant
evidence. Explain observations that support or weaken competing explanations.
Identify disputed attribution, gaps and the next check that could resolve them.
Collection counts belong in coverage.

Keep the complete case context in the restricted report and linked evidence.
For each relevant customer credential exposure, retain the exact observed
value, service, identity, target, time and source reference where available.
Distinguish exposure from successful use, current validity and possible misuse.
Never test a credential to establish validity. Investigator access credentials,
API keys used by the tools and provider configuration stay in their stores.
Keep evidence values out of operational logs, general chat and handoffs.

The artifact report displays a representative projection and source-linked
differences when multiple rows share selected fields. Explicitly account for
missing, filtered or over-budget details. Follow the references to the original
source before claiming complete coverage. A preview can be shorter than the
evidence. Check the rendered text and examples before describing any omission.
Keep restricted files under access controls and verify the audience before sharing.

## Configuration

Set shared values in the analyst configuration's `[reporting]` table and profile
overrides in `[profiles.NAME.reporting]`:

```toml
[reporting]
detailed_findings = 20
examples_per_finding = 3
context_items = 10
timeline_rows = 20
preview_chars = 320
chat_chars = 32000
evidence_chars = 2000000
compact_markdown_bytes = 524288
artifact_sections = 100
detectraptor_notes = 100
detectraptor_events = 3
detectraptor_source_refs = 3
follow_up_actions = 5

[profiles.example.reporting]
detailed_findings = 30
```

The values above are the application defaults. An explicit CLI
`--report-detailed-findings 30` overrides `VRAPTOR_REPORT_DETAILED_FINDINGS`,
which overrides profile and shared settings. Environment precedence is process,
repository `.env`, then shared `~/.codex/.env`; empty values do not override a
lower layer. Counts and character budgets must be positive integers; chat and
compact Markdown budgets must be at least 512. Very small Markdown budgets can
still fail if report navigation or an indivisible fenced block will not fit.
Unknown settings and invalid limits fail with a configuration error.
Inspect effective limits and their source with `vraptor ai doctor`.

Token settings remain in the existing analysis/profile tables. For a recognized
model, `max_output_tokens = "max"` resolves to its effective output ceiling;
`max_input_tokens = "max"` fills the remaining permitted input envelope, including
the model reference's standard-price input ceiling. A smaller declared deployment
ceiling still wins. Unknown deployment names need explicit model limits. Numeric
overrides remain supported; reporting counts do not accept `"max"`.

Reporting settings are excluded from model execution/cache identity. They do not
change acquisition, evidence chunking, review-queue accounting or the meaning of
analysis completion. Model/deployment ceilings and evidence authorization still
apply independently.

## Priority and overflow

Findings carry `report_priority` and `priority_rationale`, separately from
confidence. Priority describes response relevance and urgency; confidence
describes evidence support. A high-confidence observation is not automatically a
high-priority incident finding. The existing synthesis/review call can supply
priority without another model request. Explicit severity from specialized
analyzers is retained. New finding priorities are `critical`, `high`, `medium`,
and `low`; confidence remains `low`, `medium`, or `high`. Missing priority uses
the internal `unranked` sentinel and displays **Not assessed**.

With [split triage and assessment](analysis-synthesis.md#triage-and-assessment),
the high-volume response contains only flags, references and notes. Reasoning
assigns priority to reportable findings. Legacy chunk responses and synthesis
line responses can include
`PRIORITY<TAB>finding-id<TAB>level<TAB>rationale` after the corresponding finding
(within `FINDINGS` for synthesis responses). Validation checks the finding identity, allowed level,
nonempty rationale and duplicate records. Priority schema version 1 is additive;
older accepted responses remain readable without this record. New model output
cannot assign `informational` or `unranked`. Retained `informational` findings
keep their classification, evidence and confidence; they are not automatically
moved or recategorized. Recovery preserves priority and rationale when rebuilding
accepted chunks. New informational observations use relevant context, subject to
the existing finding-link and reference-role rules.

The shared priority ordering applies to host and hunt analysis, including
DetectRaptor direct and exact-stack paths and specialized grouped summaries.
In the legacy protocol, focused Autoruns retains its native `severity` wire
field. Reportable suspicious or notable rows use the same four levels. Expected rows use native `info` and
remain context. Its confidence field remains independent. Native Autoruns
`SUSPICIOUS` and generic-stack `FLAG`/`ASSESSMENT` records have no confidence field;
the renderer never invents confidence for those records. Generic-stack first-pass
review omits expected groups; its follow-up protocol retains notable/suspicious
dispositions and expresses uncertainty in reasons, without inventing impact.
Legacy severity values are retained when reading saved records. Grouping-only
summaries inherit source priority rather than inventing a new assessment. Specialized and generic stack
reports use the same missing-priority label and priority-first detail selection.

Sort before applying display limits. Ordering is critical, high, medium,
Not assessed (internally `unranked`), low, then retained informational findings,
with deterministic identity/content tie-breaks.
For example, a high-priority finding arriving after 20 low-priority findings
displaces one low-priority detailed entry; that entry remains in the additional
findings index and structured results. Completion order never determines priority.

Compact results retain every available finding and its source groups. Markdown
expands the configured number of findings and indexes the rest. Examples and
related context follow finding priority. Reporting metadata distinguishes total,
detailed and indexed findings and omitted examples. Complete reports retain
critical/high findings at least in their index. Shortened chat reserves a concise
urgent-finding inventory and material caveats before lower-priority detail. If
even that inventory or the caveats exceed the chat budget, it reports unshown
counts by priority and shortened/unshown limitation counts, with a link to saved
detail when a report path is available. A bounded chat message is not the complete
report. Follow-up limits affect display only; they do not reject valid actions or
invalidate accepted review.

Oversized compact reports use linked detail pages within the configured byte
budget. Pages are content-addressed and published before the root index, so an
interruption preserves the previous index. Existing unrelated or modified pages
are not overwritten. Old pages are retained; repeated changed reports can grow
the output directory and no automatic historical-page cleanup is performed.
Selected exact evidence continues to require finding-linked authorization;
pagination does not permit raw evidence dumps. The full-evidence character budget
counts serialized field content and emits omission counts for excluded groups.
Source evidence remains authoritative in Velociraptor.

## Offline re-rendering

```sh
./vraptor reports render --checkpoint /path/to/request-analysis.json \
  --output-dir /path/to/review-report --report-detailed-findings 30
```

For an in-progress host investigation, select the exact request directly:

```sh
./vraptor reports render --case-root /path/to/cases --id CASE --host HOST \
  --request-id REQUEST --client-id CLIENT
```

The active request report reads the last saved host observation and verified artifact
reviews. Its manifest includes the observation time, collection and analysis status,
and failed stages. Received rows are counted once per flow, including a flow shared
by several artifacts. Conflicting saved counters are identified and excluded from
that total. Reviewed rows are summed by artifact. Unknown counters stay unknown.
The report can be older than the live flow.

If a new observation or a different artifact review supersedes the last synthesis,
the current request renders provisionally. A change to a selected checkpoint or
linked artifact report during rendering triggers a retry. New archived checkpoints
retain observed but unreviewed flows. Older archives containing only terminal
summaries disclose that coverage limit. Both modes preserve the request and place
derived output under its analysis directory by default.

The command also accepts a saved hunt checkpoint. It validates retained source
identity and renders available saved results without collecting evidence or
calling a model. Output includes source provenance and the effective reporting
policy. Accepted checkpoints and hashed artifact reports are preserved.

New saved synthesis caches bind their result to accepted inputs and review scope.
A stale cache, or a legacy cache without that binding, is not assumed current:
re-rendering falls back to the current retained result/candidates and records this
limitation. This can produce a preliminary report even when a separate historical
synthesis report exists; it never silently promotes an unverified old review.
When a hunt has newer partial candidates from a failed update, re-rendering uses
those candidates and their coverage limitations instead of the previous published
checkpoint's assessment. The previous checkpoint remains unchanged.
Published hunt results must match their stored `result_sha256`; changed results
are rejected, and legacy results without that hash fall back to the validated
accepted candidates. Fresh synthesis reports state their model-call count;
offline re-render reports explicitly state zero calls.

Native Autoruns terminal summaries follow the shared chat bound and sanitize
control characters in both detailed and indexed entries. The canonical Autoruns
publication retains its complete summary and separately authorized CSV-derived
evidence; compact pagination does not fragment that raw-evidence contract.

Older compact checkpoints may already lack examples discarded by earlier
versions. Re-rendering cannot reconstruct these values, assign a justified new
priority or strengthen a failed/partial review. Missing priority displays
**Not assessed**; missing examples remain unavailable. Retained findings and their references remain
usable without forcing an analysis rerun.

Caller-owned `assessment-host.md` and `assessment-hunt.md` should follow the same
priority and omission rules. They remain separate from harness-generated reports;
changing configuration does not rewrite an existing caller assessment.

## Validation

Regressions cover configuration precedence, priority arriving last, deterministic
selection, legacy priority, overflow, byte boundaries, source preservation and
zero-inference re-rendering.

## Check saved hunt coverage at case level

Use the case root's parent and exact investigation ID. These commands operate
on local files without model calls or server queries.

```sh
vraptor reports hunts --case-root ~/cases --id IR1234
vraptor reports hunts --case-root ~/cases --id IR1234 --update
vraptor reports hunts --case-root ~/cases --id IR1234 --check --format json
vraptor reports hunts --case-root ~/cases --id IR1234 --check --require-audit
```

The default preview prints saved execution, analysis attempts, published
generations, missing coverage and retry estimates. An empty hunt folder remains
unknown. The output excludes server hunts that have no local evidence or
submission record. Reconcile the authoritative inventory separately. Native
scheduled, finished and error counters overlap. The completion rate counts
successful clients against the verified baseline roster, never the scheduled
count. A client without a flow has unknown availability.

Use `--format json` to read `saved_readiness`, `groups`, `artifacts`, `selection`
and `latest` directly. The saved readiness timestamp and last reported
heartbeat describe earlier observations. Confirm the current operation owner
before restarting work. The preview excludes setup credentials and compiled
requests. For scoped text output, select an exact `--hunt-id`.

The report selects the most recent dated local status, analysis inventory or
verified submission readback for each hunt. A state-only readback leaves the
older counters and their observation time intact and flags the gap. A baseline
captured before activation cannot establish that a hunt started.

### Compare saved target rosters

Use the exact hunt IDs from the same case. Select one or more hunts to compare
their dated target lists against another hunt. Omit `--hunt-id` to compare
all other saved hunts with the reference.

```sh
vraptor reports hunts --case-root ~/cases --id IR1234 --hunt-id H.ONE --hunt-id H.TWO --compare-to H.BASE
vraptor reports hunts --case-root ~/cases --id IR1234 --hunt-id H.ONE --compare-to H.BASE --client-id C.1234 --format json
```

The `rosters` object includes the capture time, case-relative file, file
SHA-256 and digest of sorted client IDs. `selected_only` and `reference_only`
show membership differences. Text shows up to 20 examples per list. Missing,
undated, duplicate, malformed or inconsistent rosters leave the comparison
unknown and return 2. A dated empty roster has zero targets.

`--client-id` restricts identity detail to one client. The comparison counts
still cover the whole roster. `matches_reference_labels` checks only the
reference label rule against that client's captured labels at the selected
time. It cannot prove later membership, scheduling or execution.

Client observations cite retained flow samples, diagnostics, source positions
and directly attributed evidence references in verified checkpoint records.
These can overlap. Never add their counts. A query count cannot establish the
whole flow total. Missing observations leave flow attribution unknown. Check
the native flow inventory before deciding scope. No filtered preview can
update the report or pass a case-wide audit. Use `--check` and `--update`
without filters.

### Reconcile report claims

The latest attempt, published result, separate summary and caller-owned
assessment remain distinct. Differences in server and published row counts
need investigation. They can reflect different cutoffs or filters. Compare
reviewed groups with planned groups and accepted chunks with planned chunks.
Source rows can span fewer review groups. Incomplete counts, zero reviewed
rows, partial coverage or a failed checkpoint digest block closure. A caller
file marked `hash matched` includes the exact hunt ID and checkpoint SHA-256 in
`assessment-hunt.md`. Its conclusions still require human review.

`--update` writes only a checksummed section of `threat-hunt.md`. Keep analyst
prose outside its markers. Put superseded observations under `## History` with
ISO 8601 UTC timestamps. A change to the generated text, concurrent source or
report edits, or conflicting direct status claims can block the replacement.
Review the reported issues before retrying. The prose checks cover direct
hunt-ID state statements and common publication, collection, audit and closure
claims. They cannot verify the meaning of arbitrary prose.

Maintain the human lead register in `threat-hunt-leads.json` at the case root.
Include every material lead ID in current report prose. Use `open` or `resolved`
and preserve the source references and reasons for resolution.

```json
{
  "author": "analyst-1",
  "leads": [
    {
      "id": "L1",
      "hunt_id": "H.EXAMPLE",
      "evidence": "S0001-R27",
      "owner": "analyst-2",
      "status": "open",
      "alternative": "Approved software rollout",
      "corroboration": "Compare the install event with the deployment record"
    }
  ]
}
```

After independent review, the reviewer records `threat-hunt-audit.json` beside
the report. Copy `report_sha256` and `sources_sha256` from the checked JSON.
Use the reviewer's own identity and actual UTC review time. The audit receipt
is separate from the report to avoid a circular digest.

```json
{
  "role": "audit-agent",
  "reviewer": "independent-reviewer",
  "reviewed_at": "2026-01-01T12:00:00Z",
  "status": "complete",
  "report_sha256": "<report digest>",
  "sources_sha256": "<input digest>"
}
```

`--check` expects the generated block to match the selected records.
`--require-audit` additionally requires the recorded reviewer to differ from
the register author and both hashes to match. The UTC review time must fall
between the latest recorded observation and the current time, inclusive.
The receipt records an attestation. Reviewer identity still needs independent
verification. Keep the audit pending if the designated role was unavailable.
A reviewer can audit an interim report with open gaps. Always
inspect `closure_blockers` separately before making a closure decision.
Successful checks or writes return 0. Unresolved report issues or a blocked
update return 2 with `update_pending`. A partial result cannot establish a
clean environment.
