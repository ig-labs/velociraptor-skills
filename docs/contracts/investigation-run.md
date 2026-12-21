# Investigation run contract (schema v1)

The external CLI, the standalone Deep Agents planner and the
[automated host workflow](#automated-host-investigations) share the same
actions in `vraptor.investigate`. Velociraptor remains authoritative for
server and client identity, flow and hunt state, collection parameters and
source rows. The run records decisions, questions, grants, receipts and
evidence references. Host checkpoints, reports and selected evidence stay in
their original workflow.

## Run store layout

```
<case_root>/<engagement>/runs/<run_id>/
  run.json          run record (atomic replace)
  events.jsonl      append-only event log
  leads.json        lead records (atomic replace)
  questions.json    question records (atomic replace)
  intents/<key>.json   remote intent, written before execution
  receipts/<key>.json  action receipt, written after execution
  assessment-<revision>.json   saved automated assessment or partial result

<state>/vraptor/authority/<engagement>/<run_id>/   grant ledger (mode 0700)
  grants.json       operator grants (atomic replace)
  uses.json         grant uses by idempotency key (atomic replace)
  run.json          authority copy of status, scope, budgets and workflow
  automation.json   host plans, action keys and progress for automated runs
  model_tokens.json   reservations and usage when a token budget applies
  started.json      every key that started an action, with its input digest
  keys/<key>.lock   held for one execution of the key (flock)
  run.lock          the run's writer lock (flock)
  .lock             ledger lock (flock)
```

- `run_id` matches `R.<UTC yyyymmddThhmmss>.<8 hex>`. `<state>` is
  `$XDG_STATE_HOME`, with a leading `~` expanded, when that is an absolute path,
  otherwise `~/.local/state`. Every process that works on a run must use the same
  HOME and XDG_STATE_HOME: a run whose ledger folder is missing in the current
  environment is refused, so two processes never split its locks and grants.
- Idempotency keys are 1 to 128 lower-case letters, digits, `.`, `_` or `-`,
  starting with a letter or digit. They name files, and lower case keeps two
  keys apart on a case-insensitive volume.
- Changes to case records hold the exclusive `run.lock`. Locks live in the ledger, so
  deleting files in the run folder cannot let a second writer or a second
  execution of a key in. Lock order: key lock, `run.lock`, ledger `.lock`.
  One driver owns the automated workflow. Token accounting uses the private
  ledger lock across processes. Readers read `events.jsonl` up to the last complete line
  and the JSON records as published. A new run publishes `run.json` last, so a
  listed run always has its other records.
- `run.json` must name the engagement whose folder holds it, spelled as that
  folder is on disk: the ledger and the case log follow the folder, actions
  follow `run.json`. An engagement given in another letter case opens the same
  folder. One rule decides whether a run can be opened or listed: `run.json`
  is a regular file (never a FIFO, device or symlink) holding this run's ID,
  engagement, schema version, status, creation time, goal and scope. A run
  that fails it, or that has records but no `run.json`, is listed by name under
  `unreadable_runs`, cannot be opened and never grants anything.
- Actions take the run's status, scope, budgets and workflow from the ledger.
  Editing the case copy cannot change authority. Closing a run is final.
- `events.jsonl` is the order of record. Each line has `seq` (1-based,
  contiguous), `at` (UTC), `type`, `actor` and `data`. A torn last line from a
  crash is truncated on the next write and an `event_log_repaired` event names
  the discarded byte count.

### run.json

| Field | Meaning |
|---|---|
| `schema_version` | `1` |
| `run_id`, `engagement_id`, `created_at` | Identity |
| `status` | `open`, `paused` or `closed` |
| `goal_revisions` | List of `{revision, text, at, actor}`; the last is current |
| `scope` | `{server_identity, org_id, clients: [{client_id, hostname}], hunts: [hunt_id]}`; exact IDs only |
| `budgets` | See Budgets and closure |
| `workflow` | Automated host baseline, `auto_retry` policy, required questions and analysis bounds when enabled |
| `skill_version` | Version string of the playbook or skill set driving the run |
| `closure` | Criteria and, once closed, `{at, actor, reason}` |

## Events

| Type | Data |
|---|---|
| `run_created`, `goal_revised`, `run_closed` | Run record changes |
| `lead_recorded`, `lead_updated` | Lead ID and changed fields |
| `question_opened`, `question_answered`, `question_resolved` | Question ID, kind, grant requirement |
| `grant_added`, `grant_revoked` | Grant ID and bounds; `repaired: true` when appended after a crash |
| `baseline_retry_scheduled` | Original and retry keys, client, request, grant, failed flow IDs, inventory and preview digest |
| `flow_retry_approved` | Operator decision for the original key, client, failed flow IDs and input digest |
| `action_started`, `action_completed`, `action_failed`, `action_replayed` | Action name, idempotency key, input digest, receipt status |
| `authorization_required` | Action, tier, required grant, question ID |
| `budget_exhausted` | Action, idempotency key, exhausted budget |
| `intent_recorded`, `intent_reconciled` | Idempotency key, reconciliation outcome |
| `intent_restored`, `intent_repaired` | Idempotency key: an intent rebuilt from an open ledger use, or closed from its receipt |
| `scope_extended` | Hunt ID added by `hunt_create` and its source |
| `event_log_repaired` | Discarded bytes |

Event data holds identifiers, digests, counts and status. It never holds
collected rows, file content, model output text or credentials.

## Leads and questions

- Lead: `{lead_id, title, question, status, scope, evidence_refs, parked_on,
  created_at, updated_at}`. Status is `open`, `parked` (waiting on a question)
  or `closed` with a `disposition`.
- Question: `{question_id, kind, text, status, lead_ids, required_grant,
  answer, opened_at, resolved_at}`. Kind is `authorization` or `clarification`.
  Status is `open`, `answered`, `satisfied` (a matching grant now exists) or
  `withdrawn`. One open authorization question exists per distinct required
  grant; a repeat denial links to it.
- An answer is data. Answering a question never creates or widens a grant.

## Actions

Every step is a named action with a JSON-schema input, a tier and a handler.
Drivers call `execute(run, name, inputs, key=..., dry_run=...)`. The input
schemas are snapshotted in `tests/core/fixtures/investigate/catalogue.json`;
`vraptor investigate catalogue` prints them.

| Name | Tier | Target | Effect |
|---|---|---|---|
| `revise_goal` | local | none | Append a goal revision |
| `record_lead`, `update_lead` | local | none | Create or change a lead |
| `open_question`, `answer_question` | local | none | Question lifecycle |
| `close_run` | local | none | Close when closure criteria hold |
| `check_collection` | read_only | client, artifacts | Preview reusable, failed, missing and unresolved flows of the request `ensure_collection` would make |
| `collection_status` | read_only | client | Read a saved collection request |
| `request_inventory` | read_only | in-scope clients | Page saved requests or the artifact and component references for one request |
| `render_report` | read_only | client | Render the saved request report (A2 path) |
| `analyze_request`, `analyze_flow` | read_only | client | Existing-evidence host analysis of a saved request or one flow |
| `hunt_lookup` | read_only | none | Server hunts by artifact name or pattern, all engagements |
| `hunt_status` | read_only | hunt | Hunt state, client counts and verified target baseline |
| `analyze_hunt` | read_only | hunt | Existing-evidence hunt analysis; `artifact` selects one stream of a mixed hunt. The Autoruns review takes `profile: autoruns` and one Autoruns artifact. No retry |
| `ensure_collection` | bounded_remote | client, artifacts | Queue or exactly reuse a collection of artifacts or one collection type, with optional artifact parameters (`env`) |
| `host_analysis` | bounded_remote | client, resolved artifacts, selection digest | Run the shared `collect analyze` workflow for one approved host selection |
| `hunt_retry_missing` | bounded_remote | hunt | Reschedule baseline clients with no flow once the retry delay has passed |
| `hunt_create` | expanding | artifact labels | Create or exactly reuse a hunt for one artifact or profile on Windows or Linux, or on include labels |

Targets name what a grant must cover. Artifact labels are artifact names plus
`collection:<type>`, one `env:<NAME>=<value>` per artifact parameter,
`hunt_profile:<name>`, `os:<windows|linux|any>` and `label:<host label>`. A
grant that lists labels covers only targets whose every label it lists,
parameters included. A `hunt_create` target carries one `label:` per include
label and `os:any` when include labels are given, because the server hunt then
has no OS condition; otherwise it carries `os:<target_os>`. Exclude labels
narrow a label-scoped hunt and need no grant; without include labels they are
refused, because the server keeps only the OS condition of an OS-scoped hunt.

`check_collection` and `ensure_collection` accept the collection types except
`timeline` and `exfiltration`. For `host_analysis`, select a collection type,
bundle, groups with a target mode or explicit artifacts. The host resolver
uses the same applicability, urgency and parameter rules as `collect analyze`.
It can read the server catalogue before authority checks to resolve supported
alternatives. A host grant must cover the exact client, artifact names and
`selection:<sha256>` label. The digest binds the client, request, effective
specifications and urgency. The submission guard refuses changes to that
selection and a second submission of the same artifact.

`analyze_flow` and `analyze_request` accept `plan_only` for a preview
of existing evidence. `analyze_flow` accepts `artifacts` for a specific
selection. `analyze_request` accepts `retry_failed` to recover failed local
analysis stages without replacing a failed collection. Its `review_ready`
option reviews available results without waiting for late sources.
For host analysis bounds, use `time_after`,
`time_before` and `time_fields` with logical roles such as `event`. A
preview alone cannot supply a report or support a finding.

`hunt_create` scopes Windows or Linux hunts by OS. A macOS hunt must give
include labels, because the server's hunt OS condition does not select macOS
clients. The offline checks include the schema,
then the action's own rules (the collection request builder; hunt profile,
label and artifact rules and the hunt command's own request rules, such as one
artifact per hunt and no broad high-volume hunt; Autoruns analysis rules). A
request that can never run is an error, asks for no grant and records nothing.
The action's own rules apply to new work only: a key whose remote outcome is
open goes to reconciliation even if a later rule would refuse its inputs.

Wrapped operator commands run in process with an explicit argument list and the
same parser, readiness validation and reuse rules as the CLI. Their JSON output
is captured and reduced to identifiers, counts, statuses and file references.
Every file reference keeps its path and adds `<name>_sha256` (`_file` dropped
from the name), so a receipt pins the version it refers to. They never receive
`--force-run`, `--authorize-template-create` or `--activate-paused`; those stay
operator commands. `hunt_create` first applies the command's own request rules
offline, then runs the read-only hunt check: a decision that needs
`--force-run` or `--authorize-template-create` is not submitted, and neither is
the reuse of a paused hunt of this case, which collects nothing until the
operator verifies the saved bundle and approves its activation with
`vraptor hunt resume`. The planner never receives `--approve-sha256`.
Existing-evidence analysis
actions forbid remote mutation, use models for review and default to a single
flow observation (`poll_timeout_seconds` 0). An Autoruns hunt analysis returns
counts and file references only; its suspicious and candidate rows stay in the
hunt's analysis files. `hunt_retry_missing` applies its retry policy to that
call only and never writes the hunt's saved policy, so no later live analysis
requeues clients under it. A created or reused hunt joins the run scope.

Execution order:

1. Validate the key and the inputs against the schema (unknown fields
   rejected). Then hold the key's lock for the whole
   execution: while another caller holds it the result is `in_progress`,
   nothing runs and nothing is reconciled.
2. If a receipt exists for the key: same input digest returns it with
   `replayed: true` and closes an intent or ledger use a crash left open
   (`intent_repaired`); a different digest fails with `idempotency_conflict`.
3. Every action reads the key's intent, ledger use and start record (the
   ledger's `started.json` and the key's `action_started` events). A different
   input digest on any of them fails with `idempotency_conflict`, so a key stays
   bound to its first inputs even after a failure, and a key whose remote
   outcome is unknown is never reused by another action. A ledger use that is
   not released outranks the intent file: a missing or settled intent is
   restored as `uncertain` (`intent_restored`) and reconciled (step 8). Before
   this step, grants the ledger holds without their `grant_added` or
   `grant_revoked` event get it (`repaired: true`), and open authorization
   questions that a repaired, usable grant covers are satisfied, as adding it
   would have done. A new key then passes the action's offline rules.
4. Check authority. A denial appends `authorization_required`, opens or links
   the authorization question, parks the named lead and returns status
   `authorization_required`. No receipt is written, so the same key runs once
   a grant exists.
5. `dry_run` returns the validated plan and authority decision only.
6. The ledger records the key as started. Remote actions reserve the grant
   use in the ledger, then write `intents/<key>.json`, before the handler runs.
   The ledger refuses a key that already holds a use that is not released, and
   re-checks the grant's `max_uses` and the run's `max_remote_actions` under its
   own lock. The use carries the action's baseline: for `ensure_collection`, the
   request state file and the flows it already names.
7. The handler runs. Read-only and local handlers run with remote mutation
   forbidden. Success writes the receipt, closes the intent and marks the use
   `spent`. A spent use is final: it is never released.
8. An intent without a receipt means the outcome is unknown. The action's
   reconciler inspects authoritative state with remote mutation forbidden. A
   proven outcome is recorded; otherwise the status is `reconcile_required`, a
   clarification question opens (a repeat links the open one) and the action is
   not resubmitted. A reconciler that fails proves nothing. A key whose use is
   spent but whose receipt is gone gets its receipt back when the server proves
   completion; otherwise it is `reconcile_required`, never resubmitted.

| Action | Completed when | Not submitted when |
|---|---|---|
| `host_analysis` | Every saved flow matches the approved selection and the original server confirms the binding. A reconciled receipt records `analysis_pending` for existing-evidence continuation. | Preflight confirms that no submission began. Ambiguous or incomplete bindings require reconciliation. |
| `ensure_collection` | `check_collection` shows nothing missing or failed | Every expected flow is missing, no submission file is on disk, neither the request state the current policy selects nor the one the reservation recorded names a flow beyond the reservation's baseline, and no flow of the request was recorded with other arguments since the reservation (the earlier of the ledger and intent times, 15 minutes allowed for clock skew; any such flow when neither time can be read). A request that no longer builds from its inputs proves nothing |
| `hunt_create` | Hunt check selects an exact, reusable, running hunt of this case | Hunt check lists every matching hunt (`matching_hunt_count` equals the list) and none belongs to this case |
| `hunt_retry_missing` | Never proven; always `reconcile_required` | Never proven |

A paused hunt of this case leaves a `hunt_create` outcome unknown, and the
question directs the operator to the exact-ID preview and warns against
passing `--activate-paused` to the planner. A handler that fails before any remote
request (argument rejection, a request its own rules reject, a missing
baseline, a readiness or API client setup failure, a connection to another
server) marks the intent `not_submitted` and releases the grant use. A wrapped
command that exits with an error after it may have done I/O marks it
`uncertain`.

Receipt: `{key, action, input_sha256, status, started_at, completed_at, result,
grant_id}`. Results hold identifiers and counts; large outputs stay in their
existing case files and the receipt references them by path and SHA-256.

## Authority

Tiers:

| Tier | Examples | Requires |
|---|---|---|
| `local` | Leads, questions, goal | Nothing |
| `read_only` | Check, status, report, existing-evidence analysis | Run scope only |
| `bounded_remote` | Host analysis with collection, collection on an in-scope client, failed-flow retry | Grant covering the action and target |
| `expanding` | New hunts | Explicit grant naming the target |
| `destructive` | Cancel, quarantine, delete, remediation | Single-use grant naming action and target; never from an envelope |

Grant: `{grant_id, tier, actions, server_identity, org_id, client_ids,
hunt_ids, artifacts, max_uses, expires_at, granted_by, granted_at, source,
envelope, revoked}`; a revoked grant adds `revoked_by` and `revoked_at`.
Revoking a revoked grant changes nothing.
A grant matches when tier and action match, server and org equal the run
scope, every target ID is listed, every requested artifact is allowed, and
the grant is active and unexpired. Ordinary actions require a use count
(ledger uses other than `released`) below `max_uses`. Only the native driver
can spend the separate [selective retry](#selective-baseline-recovery)
allowance on a linked replacement of the exact approved baseline.

A grant is refused unless:

- every action it names is a catalogue action of the grant's tier;
- it names only target fields its actions' targets carry, and every field they
  always carry: `ensure_collection` grants name clients, `hunt_retry_missing`
  grants name hunts, and `hunt_create` grants name the hunt's reach
  (`os:windows`, `os:linux`, or `os:any` with the `label:` labels) and what it
  runs (an artifact or `hunt_profile:<name>`);
- `expires_at`, when given, has a zone and is in the future (it is stored as
  UTC `YYYY-MM-DDTHH:MM:SSZ`; an empty value is refused);
- `max_uses`, when given, is at least 1.

Only an absent `expires_at` means no expiry. An unreadable expiry never
authorizes. Grants require an operator decision. The [automated host workflow](#automated-host-investigations)
records bounded standard authority at creation. The operator can authorize
additional work with `vraptor investigate grant`. Answers, model actions
and evidence cannot grant permission.

Grants, their uses and the run's locks live in the grant ledger, outside the
case root. Editing or deleting run files cannot add a grant, give a use back or
let a second writer in: a grant written to
the run folder is ignored, and an intent edited or deleted while its ledger use
is reserved is restored and reconciled. Keep the ledger outside every folder an
agent sandbox may write. The ledger is not a boundary against code that runs
with the operator's API credentials, which can reach the server directly:
grants gate a cooperating driver and record what the operator approved.

`envelope: true` marks a grant approved as run policy. Each eligible client
has a grant for the baseline. Destructive actions always require separate
authority.

## Driver surfaces

The CLI and in-process callers use the same `execute` and return the same
receipts. An external agent drives a run through the CLI and skills. Native
automation uses `driver.act` and the existing host engine.

- `vraptor investigate start` creates a run. Client hostnames, the server identity
  and the organization come from the server, not from operator input.
- `vraptor investigate run` starts or continues the [Deep Agents CLI](#deep-agents-cli)
  or the [automated host workflow](#automated-host-investigations).
  Use `investigate answer` to record a deferred clarification.
- `vraptor investigate act --run R --action NAME --key K --input JSON` runs one
  action (`--dry-run` previews). Exit 0 for `completed` or `dry_run`, 2 for a
  status that did not run (`authorization_required`, `out_of_scope`,
  `budget_exhausted`, `reconcile_required`, `in_progress`, `run_closed`), 1 for
  an error or invalid arguments, always with one JSON document on stdout. That
  is the default for `vraptor investigate` results and failures, including invalid
  invocation options and abbreviated option names, which are refused
  (`UsageError`). A valid `run --chat` invocation uses the [console](#investigation-console).
  `--help` prints usage text. Options go after
  `vraptor investigate <command>`. Before `investigate`, `vraptor` accepts only
  its invocation-wide options (`--log-level`, `--log-file`, `--no-log-file`,
  `--settings-file`, `--grpc-max-message-bytes` and the `--report-<field>`
  options it knows); any other option or `--` there, with or without a value,
  is a `UsageError`.
- `status`, `events`, `report` and `list` are read-only views. `catalogue` lists
  actions. `grant` and `revoke` are operator commands for changing authority.
  Approval rules match command prefixes, so `vraptor` refuses
  them unless `investigate grant` or `investigate revoke` are the first words of
  the command line it received; options go after them. The check runs where the
  command runs, after the engagement is bound, so no option, option value or
  `--` placed earlier can hide the command from the rule. The repository
  launchers run `python -m vraptor.cli`, and the record of the command line is
  shared with that entry point; a call that did not come through the `vraptor`
  command line has no record and is refused.
- Before a remote or wrapped action, the driver resolves the engagement
  connection and requires the API client's server identity to equal the run's;
  otherwise, or when readiness or the API client fails before the first request,
  the action is not submitted.
- Each action runs inside the command's operation record, bound to the case log
  of the engagement its parsed arguments select; without `--id`, the engagement
  named by `--server-profile` owns the record, as it owns the run. A failure
  before the engagement is known, or an interruption, goes to the user-level
  log; when that cannot be written the record is not kept. It never goes to a
  case folder guessed from raw arguments. The record carries `scope: investigation`
  and the run ID as `scope_id`. An in-process caller without an operation opens
  one per action.

## Automated host investigations

Use `--auto` or select a `--baseline` when creating a run for one or more
exact client IDs. Use the [standalone planner](#deep-agents-cli) without
those options for a hunt. The native driver coordinates collection, review
and recovery. The optional Deep Agents package supplies the adaptive planner.
Use API model profiles for headless operation without a coding agent.

### Start and authorize

This example starts analysis on two live Windows clients in a verified
engagement. It **authorizes standard collection** on those clients.

```sh
vraptor investigate run --id CASE --server-profile PROFILE --case-root /cases \
  --client C.1234abcd --client C.5678abcd --baseline triage \
  --goal "Determine whether a new service established persistence" \
  --require "Which account created the service and when?" --json
vraptor investigate status --id CASE --case-root /cases --run RUN_ID
```

Replace `RUN_ID` with the returned ID. To record the plan and its standard
permissions without executing it yet, use `investigate start` with the same
creation options. Check `automation.errors` even if the run was created
successfully. A client whose baseline failed to resolve needs attention.
To inspect a bundle without creating a run or granting any authority, use
`collect plan`.

Use the full `investigate run` or `investigate start` command words first.
For a new `--auto` or `--baseline` run, the standard allowance covers the
resolved named baseline, one [selective retry](#selective-baseline-recovery)
and up to eight single-artifact follow-ups per client. Eligible follow-ups
use default parameters and priority for low- or medium-cost artifacts in
the packaged policy for that target mode. In `status`, check
`automation.approval_reason` and `automation.plans` for exceptions.
Review custom policies, incomplete plans, sources
with high or unknown cost, prohibited sources and scopes over 256 potential
artifacts separately. The size check counts each client's distinct
baseline artifacts plus eight reserved follow-ups per client, before reuse.
For example, 13 clients with 12 distinct baseline artifacts each would
reserve 260 slots and need explicit approval. Reuse can reduce the number
of submissions. Retrying failed flows can add submissions within the same
selection. Remote-action and token budgets still apply. Resume cannot
extend or renew approval.

For a blocked baseline, review the clients, resolved artifacts, urgency,
selection hashes and cost before issuing this operator command.

```sh
vraptor investigate grant --id CASE --case-root /cases --run RUN_ID \
  --baseline --granted-by OPERATOR
```

This grants one use per outstanding host for the saved baseline. To authorize
one proposed follow-up, use `--pending-key KEY` in place of `--baseline`.
Take `KEY` from the reviewed follow-up in `automation.plans`. Either form
accepts `--expires-at`.
Keep these approvals separate from manual grants. A grant records permission.
The following command runs the work.

```sh
vraptor investigate run --id CASE --server-profile PROFILE --case-root /cases \
  --run RUN_ID --host-workers 2 --json
vraptor investigate report --id CASE --case-root /cases --run RUN_ID
```

### Choose the baseline and question

| Selection at creation | Behaviour |
|---|---|
| `--auto` | Select `triage` by default. A zero remote-action budget selects `existing`. |
| `--baseline existing` | Work from existing evidence only. This fixes the remote-action budget at zero. Server reads and model calls remain possible. |
| `--baseline triage` or `--baseline all` | Resolve the corresponding Windows collection type using the shared host policy. |
| `--baseline ir-fast-live` or `--baseline ir-standard-live` | Resolve the named live Windows bundle against available server artifacts. |
| `--baseline ir-standard-disk` | Resolve the mapped-disk bundle. Live-only sources are inapplicable. |

Use repeatable `--require` for questions the assessment must answer.
`--playbook exfiltration` adds questions about execution and account, successful
access, staging and completed transfer. It grants no additional authority.
An archive or connection alone cannot establish transfer. Record missing
telemetry, conflicting observations and the next useful source.

Use `--time-after` and `--time-before` with timezone-aware timestamps to
bound the analysis. Both limits are exclusive. Repeat `--time-field` for
logical roles. A bounded automated investigation rejects a wholly unfiltered
selection. Mixed unsupported coverage leaves a gap in the assessment. Resume with
the saved run ID and original connection selectors. The saved questions,
scope, baseline, bounds and budgets apply on every pass. If the original
goal has changed, review the scope before starting a new automated run.

### Selective baseline recovery

**Automatic recovery.** A new standard grant permits one selective retry
per client baseline across the entire run. Use `--no-auto-retry` at creation
to disable it permanently for that run, or on `--run` for that invocation.
Runs created before this policy, separately granted exceptional baselines
and targeted follow-ups receive no automatic retry. `--baseline existing`
prohibits all collection.

The driver rechecks the client, approved request, grant, time and action
budgets, and each artifact's flow ID and disposition against Velociraptor.
Only confirmed terminal errors, failures and timeouts qualify. Stopped,
cancelled, unknown or unresolved matches block automatic retry. Pending
flows continue through the normal monitoring path. Analysis errors alone
never justify collecting again.

| Failure | Recovery |
|---|---|
| A prior exact failure blocked submission | `NotSubmitted` releases the grant use. The driver reuses the same key and requires an unchanged inventory. It may also queue missing sources already in the plan. |
| A submitted baseline flow failed | The completed action and receipt remain intact. A linked action with `retry_of` replaces only the failed sources in the original flow bindings. It needs another action and remote action within the run budgets. |

The driver records the retry before dispatch in the private ledger and
emits `baseline_retry_scheduled`. Inspect `automation.plans[].automatic_retry`
for the action key, request and failed flow IDs. Scheduling does not prove
successful collection. Inspect the receipt and verified coverage. A resume
cannot replenish the allowance. Reconcile an uncertain write before any
further submission.

**Manual recovery.** For a blocked submission, inspect `actions[].recovery`
for the request ID, reason, source counts and blocked artifacts with native
flow IDs. Verify the original selection with `collect check`.
Manual retry requires a single unambiguous failed baseline, its active
grant, a released ledger use, a matching unsubmitted intent and no completion
receipt. Multiple blocked baselines require [separate per-client recovery](../reference/velociraptor-operation-authorization.md#approval-gates).
Use the full command words `vraptor investigate run` for either approval path.

- In `--chat`, type `/retry` at the idle `You >` prompt. The console performs
  a read-only check against Velociraptor using the original approved selection.
  This works even when an older assessment omitted `recovery`. Review all
  proposed replacements and missing artifacts. Only an eligible plan with
  failed flows and no unresolved sources offers `Approval >`. Type exactly
  `RETRY` after the prompt to approve the displayed plan and continue. Any
  other input cancels. The console requires the original grant to remain active.
  The driver rechecks the action and plan before submission. A change requires
  a fresh preview.
- On the command line, pass `--run RUN_ID --retry-failed-flow F.ID` after
  reviewing `collect check`. Repeat the option for each distinct failed flow ID.

Both paths record the operator decision for the original action key. It
applies to one attempt. The planner cannot supply it.

The collection engine checks that the exact terminal failures match the
approved ID set before it submits anything. It rechecks each proposed
submission against the latest inventory. Missing sources can be queued
under the original baseline. Existing successful and running matches are
reused. If inventory changes mid-queue after a write, reconcile the original
action before replacing any work.

### Run, verify and resume

The driver schedules independent hosts concurrently. `--host-workers`
defaults to 2 and accepts 1 to 16. Jobs sharing a host directory run
serially. Each host reuses the ordinary collection and analysis engine.
It checks exact flows, submits missing urgent sources first and can review
confirmed terminal artifacts while further submissions continue. The
endpoint controls normal collection concurrency. Urgent flows can exceed
that limit. Host analysis retains its own artifact and chunk limits.

The driver reassesses the goal after host review. Use existing evidence
first, then request the smallest additional check that could change a
conclusion. An accepted action may still contain a failed or incomplete
analysis. Check the nested exit code, final review, checkpoint digest,
client and flow bindings, source counts, time coverage and required
questions. Empty, failed or waived sources cannot establish clean absence.
The planner uses `render_report` to read the cited reviews, then submits
`evaluate_goal` with one disposition and the supporting review keys per
question. Only supported or refuted conclusions are eligible. An unresolved
question remains open. This tool belongs to the host planner. It cannot
close the run. Before `awaiting_review`, the driver requires verified
coverage of the requested baseline and follow-ups, evidence for
every scoped client and a nonempty verified source for each answer. It
checks outstanding leads, questions, intents and reported contradictions.
These checks establish eligibility for human review. They cannot determine
whether the analyst's interpretation follows from the cited rows.

`--max-steps` limits each planning pass. `--max-seconds` limits scheduling
in this invocation (default 3600 seconds). Work already running can finish
or reach its own timeout. A limit never proves the goal satisfied. Inspect
`status` for outstanding questions, intents and coverage, and `report` for
the saved assessment and receipts. Resume using `investigate run --run RUN_ID`
command after resolving a blocker. Never submit replacement work for an
uncertain action. Reconcile the saved key against Velociraptor first.

The native driver saves assessment revisions in the run folder. A verified
derived checkpoint is retained as `analysis/request-analysis.<sha256>.json`
beside its request before a follow-up can replace the active view. These
private case files can contain sensitive findings. Pinning uses a local
hard link to publish a complete file without replacing a prior revision.
If a checkpoint cannot be pinned, investigate the gap before sign-off. The result
includes `assessment_file` and `assessment_sha256`. If stdout was lost,
`investigate report` verifies the digest and returns the latest saved
assessment under `automation.assessment`. Check the status before using it.

| Result | Interpretation |
|---|---|
| `awaiting_review` | Eligible for human review. A resume can reuse the saved assessment if the reviews still verify. |
| `authorization_required` or `clarification_required` | Inspect the exact proposed work or question. A clarification cannot authorize collection. |
| `reconcile_required` | Inspect the original submission and its server-side evidence before any retry. |
| `time_limit` or `interrupted` | Resume the same run. Confirmed pending flows continue through existing-evidence analysis. |
| `budget_exhausted` | Check the remaining run budgets. Restarting the process does not reset them. |
| `evidence_exhausted` or `no_progress` | The planner made no sustained progress. Review the partial assessment for unexamined sources and unresolved questions. |
| `action_failed`, `incomplete` or `error` | Inspect errors and gaps. Preserve accepted reviews and recover the affected stage before relying on its conclusions. |

## Investigation console

Select `investigate run --chat` for text results on stdout and progress and
prompts on stderr. `--chat`, `--interactive` and `--json` are mutually exclusive.
The console drives a new run or resumes one by ID. It cannot attach a second
driver to an active run. The saved assessment and receipts remain available
through `investigate report`.

With `--chat` or `--interactive`, the driver streams per-client worker
counts to stderr. Collection counts terminal artifacts, including failures,
and reports reuse and queueing. Analysis counts accepted and failed artifact
reviews separately. Findings are provisional until final review. The driver
announces automatic retries, identifies pending requests and shows verified
reviews, open leads and questions at each planning pass. Progress comes from
the existing workers without extra server polling. `--interactive` retains
one JSON result on stdout. `--json` suppresses progress and prompts.

Use `/ask QUESTION` to check status, hosts, findings, coverage, leads or
gaps from local run state. It works at idle, while blocked, during automated
host work and during a planner call. At `Answer >` it leaves the clarification
open. At `You >` common questions ending in `?`, such as `What have you found?`
and `Any evidence of uploads?`, also take this read-only path. These queries
use no action, model call or server request. They neither add a lead nor
resume work. Quick answers check up to four recent pinned reviews for the
selected clients and search the first 100 findings per review. They withhold
unverified findings and include source references where available. Use an
exact client or flow ID to narrow the results. Ambiguous hostnames and
conflicting client selectors require clarification. Gaps from the last report
are historical and run-wide. A missing match cannot establish absence.

Use `/lead TEXT` to queue an investigative question explicitly. Other free
text at `You >` also becomes an operator `record_lead` action of up to 4,000
characters. Open operator leads are prioritised in the bounded planner context.
An open lead prevents reuse of a completed assessment until resolved.
Lead dispositions are planner notes. The original required questions and their
evidence checks still determine eligibility for human review. Follow-ups and
clarification answers cannot change the goal, widen scope, grant authority or
approve a retry. Automated turns share one scheduling deadline and the run's budgets.

A blocked automated run opened without retry flags displays its saved
assessment and waits for input. For [selective baseline recovery](#selective-baseline-recovery),
`/retry` requires an idle `You >` prompt with both stdin and stderr connected
to terminals. Piped input, the `Answer >` prompt and commands during host work
cannot approve a retry. A command-line `--retry-failed-flow` applies only on
the first pass. Neither `/continue` nor follow-ups repeat an approval.

During automated host work on a terminal, the parent reads console input
while isolated workers own their host requests. The planner takes new
direction between actions. A new lead arriving during a model call causes
the planner to reconsider before executing the proposed action. Already
submitted work retains its original identity. Piped input is read between
turns. Use `/status`, `/report`, `/help`, `/continue` or `/exit`. Leaving the
console keeps the run open and does not cancel remote work.

## Deep Agents CLI

Install the optional `vraptor[deepagents]` extra. The planner runs in the
terminal process with a saved OpenAI or Azure OpenAI Responses profile
using an API key. It needs neither a coding agent nor an MCP server.
The `planner` route selects the model automatically. Without that binding, the
planner uses the selected execution profile, even if `synthesis` is bound.
`--planner-profile NAME` overrides the planner for this invocation only. The analysis routes continue
to control chunk review, assessment and synthesis.

```sh
vraptor investigate --id CASE --client C.1234abcd --goal "Assess service persistence" --max-remote-actions 0
vraptor investigate status --id CASE --run RUN_ID
vraptor investigate answer --id CASE --run RUN_ID --question-id QUESTION_ID
vraptor investigate run --id CASE --run RUN_ID --max-steps 12
```

The first form accepts the same options as `investigate run`. A new goal
requires at least one exact client or hunt ID. The CLI validates the model
configuration and uses the same server binding as `start`. Resume with
`--run` and the same case and state directories. Supply any connection
overrides again. Resume cannot change scope, goal, budget or closure criteria.
Use `status`, `events` and `report` to inspect progress independently.

With `--max-remote-actions 0`, the interactive startup message confirms that
collection submissions, hunt creation and retries are disabled on both start
and resume. Server reads, model calls and local writes remain possible.

By default, with terminal input and output, progress, questions and a provisional assessment
go to stderr. Stdout contains one JSON result. Use `--interactive` to force prompts
or `--json` to suppress them. Enter one line of up to 4,000 characters to answer
and continue. Do not include secrets. Answers are stored under the case and
shared with the planner. A blank line, EOF or an unattended question returns
`clarification_required`. Resume interactively or use `answer` to read one line
from stdin before resuming. Only an open clarification can be answered this way.

- One planner owns a run at a time. Each model turn can issue one action.
  `--max-steps` bounds each pass to 1-64 steps (default 12). The standalone
  planner runs one pass per invocation or per console turn.
  One final model turn can return an assessment after the last tool call.
  `--max-actions` and `--max-remote-actions` apply across invocations.
  The planner checks for two remaining actions before asking a question.
  One action opens the question and one records the answer. Set
  `--max-remote-actions 0` at creation to exclude remote changes. Server
  reads and model calls still require connectivity.
  Each requested model turn uses the planner profile's timeout. Capped
  runs disable SDK retries so every attempt must reserve tokens. Inspect
  token accounting under the `planner` route.
- The planner can record or update leads, ask for clarification and request
  in-scope checks, reports, existing analysis and grant-controlled operations.
  The model cannot grant or revoke permissions, answer operator questions,
  revise the goal, close the run, list unrelated hunts, choose output paths
  or use SDK filesystem, shell or delegation tools. The runtime validates
  tool names and action inputs before dispatch through `driver.act`.
- A missing grant returns `authorization_required` and records the required
  authority. Inspect the request, use the operator command if approved,
  then resume. A pending or uncertain submission stops the planner with
  `reconcile_required`. Review authoritative state and reconcile the original
  key before resuming. For a pending planner submission, the private ledger's
  `uses.json` entry retains the validated `recovery_inputs` until settlement.
  Use the original key and inputs with `act` for reconciliation. Never create
  a replacement key for an uncertain action.
- The planner rebuilds context from the run. It receives bounded, untrusted
  summaries, the goal, leads, operator answers and matching saved request IDs.
  The context lists active grant targets without approver identities and
  omits grants containing environment parameter values.
  The 32,000-character initial context prioritizes recent clarifications.
  If the goal, scope or most recent clarification cannot fit, `context_limit`
  stops the invocation before a model call.
  The initial page includes up to 12 saved requests. Use `request_inventory`
  with `offset` set to the returned `next_offset` for subsequent pages.
  Supply both `client_id` and `request_id` to page one request's sources.
  Counts describe local records. Inspect `remaining`, `skipped` and
  `report_ready` before drawing conclusions. A fresh `render_report` can
  supply a verified local report excerpt. A missing excerpt
  or an omitted request says nothing about evidence coverage. Raw evidence
  stays with its original workflow. The planner has no persistent SDK
  checkpoint and runs with LangSmith tracing disabled.
- Tools use stable keys for identical inputs. New invocations may refresh
  collection previews, status and rendered reports. Stop on repeated steps
  within one invocation. Read the receipt for each action and check nested
  analysis status, exit code, coverage and review gaps.
- The single JSON result includes the run ID, step keys, statuses, usage,
  questions and pending intents. Exit 0 with `awaiting_review` returns a
  provisional assessment to the caller. The run remains open. Exit 2 means
  the planner stopped early, for example on a question, a limit or an
  uncertain outcome. Exit 1 indicates a configuration, usage or planner
  error. A model response alone never establishes coverage or closure.

## Prompt-injection boundary

Collected rows, file content and model output never become action inputs
without a driver proposing them as typed fields, and never become grants,
answers or scope. Planner context receives summaries with provenance
references, not raw evidence.

## Budgets and closure

`run.json` may carry `{max_actions, max_remote_actions, max_model_tokens}`;
the ledger's copy is the one enforced. Exhausted budgets deny further actions
of that class with `budget_exhausted`. `max_actions` counts every key that
started an action, running and failed ones included, from the ledger as well as
the run folder; closing a lead and closing the run are never blocked by it.
Automated runs default to 96 actions. `max_remote_actions` counts ledger uses
except those marked `released`. One `host_analysis` action can cover several
artifact flows. Inspect `submission_count`, `submitted_artifacts` and flow
IDs in its receipt for the actual work. A reconciled receipt may have an
unknown submission count.

Set `--max-model-tokens` at creation to bound planner and analyst calls
across workers and resumes. Zero blocks inference. For a capped run, each
attempt reserves its configured model context window before dispatch.
Allow room for concurrent windows, further planning and synthesis. Analysts
can wait for other active reservations within their request timeout. A
provider that cannot enforce a bounded request or a remaining budget too
small for the window blocks dispatch. The ledger settles complete provider
usage against the reservation, charges the full reservation when final usage
is missing and retains outstanding reservations after a process crash.
Inspect `usage.model_tokens`, `model_tokens_reserved`, `model_tokens_unknown`,
`model_tokens_denied` (attempts) and `model_tokens_remaining` in `status`.
Set the context size accurately. If usage and outstanding reservations
exceed the budget, `model_tokens_overrun` records the excess.
This budget applies to the run's tracked calls. Separate standalone
commands have their own accounting.

Closure requires every lead to be closed or parked and the driver to state
which closure criterion holds. Human review remains a separate decision.

## Crash semantics

- Ledger use, then intent, before remote submission; reconcile before any
  retry.
- Receipts and JSON records use atomic replace; events use append with fsync.
- A crash between a receipt and its intent, ledger use or `action_completed`
  event is repaired on the next execute of that key.
- A crash between a ledger grant write and its event is repaired before the
  next grant, revocation or action of the run.
