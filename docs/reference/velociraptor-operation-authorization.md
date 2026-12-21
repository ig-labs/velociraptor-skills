# Velociraptor Operation Authorization

## Default authorization

A user request to use a Velociraptor workflow authorizes its normal actions. Do not
pause for additional approval before:

- engagement setup, API-client refresh, client lookup, or bounded read-only VQL;
- required [DetectRaptor bootstrap](detectraptor-bootstrap.md) via
  `Server.Import.Extras` when the connected server has no DetectRaptor artifacts;
- exact flow or hunt checks and reuse;
- a new collection, or a new hunt when no reusable exact current-case match or
  compatible template exists;
- monitoring, live analysis, bounded follow-up queries, and case-owned writes;
- explicit snapshot, export, download, or stop actions required by the task.

Normal setup connects with existing native configuration. `--fetch-config`
authorizes acquisition of existing remote API/endpoint configurations over SSH.
API-user creation follows [API-user provisioning](#api-user-provisioning).

Keep ordinary evidence server-side and avoid unnecessary exports, but do not ask for a
second approval after selecting an explicit export action.

For [automated host investigations](../contracts/investigation-run.md#automated-host-investigations),
creating a run with `investigate run` or `investigate start` and `--auto` or
`--baseline` records the permitted standard work on the selected clients.
Use `--baseline existing` for existing evidence only. Inspect any high-cost,
large or otherwise exceptional selection in `investigate status`. Only the
operator may grant additional authority. Resuming never widens the scope.

## API-user provisioning

This is the one rule for `--provision-api`; skills link here instead of
restating it.

- A setup request with an explicit API user configured through the CLI,
  environment/dotenv or saved settings authorizes `--provision-api` for that
  user. Include the flag automatically, even when API YAML is already cached,
  and do not ask for separate approval. It covers creating that account when
  absent and generating its missing API YAML.
- On generic installs (no bootstrap connection), setup skips the manual account
  step when the existing API YAML, kept without `--force` or
  `--regenerate-remote-api`, already authenticates as that user with the
  selected roles, and says so. Interactive setup offers to run the step anyway;
  pass `--api-account-setup` when the operator asks to run it.
- A cached YAML identity, the OS login or an application fallback alone does
  not authorize creation.
- Honor explicit no-provision, read-only and fetch-only requests.
- Local dead-disk setup never uses `--provision-api`; it uses the managed local
  server's own API YAML or the supplied YAML of an existing shared server.
- Endpoint generation (`--provision-client`) and replacing an existing remote
  API credential (`--regenerate-remote-api`) still need an explicit operator
  request. `--regenerate-remote-api` is never an automatic
  authentication-recovery step.
- The CLI never provisions without the flag; this is a skill-level rule.

Shared API setup first checks or manually prepares the live account, leaving
existing accounts unchanged; file helpers separately confirm YAML absence. A
bootstrap identity is restricted to account provisioning and never becomes the
operational identity. Connection, permission and copy failures do not authorize
generation. An existing user instruction to create or replace API or endpoint
configurations is sufficient authorization; do not request duplicate approval.

## Collection intent and completion

Requests to run a collection group (for example, "run execution") or investigate
a host mean collection/reuse followed by analysis within the requested scope.
Use `collect analyze`, including when all exact flows already succeeded. A
successful `collect ensure` is an intermediate collection milestone, not completion
of that task. Do not require a second request to start analysis.

Honor explicit collection-only, planning, no-AI, and existing-evidence-only scope.
Use the corresponding collection command, `--plan-only`, `--skip-ai`, or `analyze`
route. Listing clients/groups or setting up a connection alone does not authorize
an investigation. Keep low-level `collect ensure` semantics collection-only.

At session start before analysis, inspect shared/repository environment sources
and effective analyst configuration. Reuse successful initialization/doctor checks
already performed in that session. Repeat `vraptor ai doctor` only after relevant
configuration/provider changes or failures, not before every collection. Reuse
valid `engagement.json`; rerun setup only when readiness is missing, invalid, or
affected by connection, credential, or mapping changes/failures. Automatic
per-operation identity, credential and target validation remains enabled.
If analysis is unavailable, report the specific blocker and
saved request/checkpoint rather than silently downgrading to collection-only.
Preserve accepted work; use bounded failed-stage recovery from the
[analysis recovery contract](analysis-recovery.md). Do not reset accepted work,
change provider settings, or force recollection merely to make progress.

### Continue through collection and review

- Use one coordinator per saved request. It analyzes each newly ready artifact
  while other flows run. Keep any existing runner as the owner of the request.
- At the foreground deadline, return available findings, unresolved coverage,
  pending native flow IDs and their recommended next checks. The monitor stops.
  The endpoint continues under each flow's configured collection timeout.
- On the next pass, use the [one-shot status check](analysis-recovery.md#host-flow-monitoring-and-handoff)
  for the same case, connection, client and request. Continue the saved analysis
  when new sources are ready, including terminal errors requiring coverage review.
  Keep a collection-only request collection-only.
- For analysis, use the printed resume command with the original question and
  checkpoint. Collection selectors such as `--bundle` and `--artifact` belong
  on the original command. Missing flow IDs require queue-failure recovery.
  Honor explicit stop and pause requests.

Before reporting analysis complete, inspect the saved request checkpoint,
final-review outcome, and row/artifact coverage; collection status or exit code
alone is insufficient. Distinguish collection completion, prepared/no-AI results,
provisional findings, validated final review, and partial/failed coverage. A
failed final review is not a clean assessment. Reuse an already validated analysis
checkpoint when it still matches the requested scope and source identity.

## Approval gates

Standard approval for a new [automated baseline](../contracts/investigation-run.md#selective-baseline-recovery)
includes one automatic selective retry per client for confirmed terminal
failures. It stays within the same grant, verified selection and run budgets.
Use `--no-auto-retry` at creation for the whole run or on resume for that
invocation. Earlier runs, exceptional grants and targeted follow-ups retain
their existing permissions. Reconcile uncertain submissions first.

For an eligible baseline confirmed unsubmitted, the operator can also
review the original selection with
`/retry` in `investigate run --chat`. Only `RETRY` at the terminal's
`Approval >` prompt approves the displayed plan, including missing artifacts.
Alternatively, after `collect check`, use
`investigate run --run RUN_ID --retry-failed-flow F.ID` for the exact failed IDs.
Each decision covers one attempt. The console binds it to the original
grant. The command-line option requires an active grant covering the same
baseline.

For standalone collection, preview decisions using `collect check` with the
original collection arguments.
When authorized, pass `--retry-failed-flows` to `collect ensure` or
`collect analyze` with those arguments. Accepted and running exact flows are
reused. Analysis-only `--retry-failed --request-id ID` retries analysis of
existing evidence.

If a submission is interrupted before its flow ID is saved, repeat the same
`collect ensure` selection without `--force-run`. The pending intent records
the connected server identity, organization, client, specification and pre-submission inventory. Ensure
recovers the acknowledged flow ID, or reports when a single new exact match
is reusable with unconfirmed ownership. When attribution remains ambiguous,
inspect the pending intent and server flow history before further submission.

Approval to activate an existing hunt covers only the exact verified hunt and
target scope. Preview `hunt resume` with the saved ID and review the roster and
artifact bundle before approving the digest. A missing match, changed scope or
uncertain result requires reconciliation. Do not create a replacement hunt,
retry missing clients or cancel a separate operation on that authority.

Require user approval before adding `--force-run` to a collection or hunt command
that will bypass an exact prior flow or exact current-case hunt.

If the current request already explicitly says to force, recollect, rerun fresh, or
ignore the reusable exact match, treat that as approval. Otherwise report the target,
artifact or profile, prior flow or hunt ID, prior state, and bypass reason, then ask one
concise question.

Do not ask for approval when:

- the prior result is reused;
- only a near match exists because scope, parameters, bounds, timeout, or artifacts
  differ;
- a new canonical run identity has no exact match;
- `--force` refreshes local configuration or artifact inventory rather than bypassing
  a collected flow or hunt.

After approval, preserve the prior-match inventory and force decision in state.

Hunt creation has one additional gate. Before mutation, discover all hunts that
contain the requested artifacts case-insensitively, including multi-artifact
supersets. If no reusable exact current-case hunt exists but a compatible generic
or different-engagement template does, return the source hunt's artifact set and
parameters and require explicit `--authorize-template-create` before creating a
separate current-case hunt. Template results are never current-case evidence.

Template authorization never authorizes retargeting, activating, cloning,
stopping, or otherwise mutating the source hunt. Those operations require their
own explicit operator request and are not performed by hunt selection.

This policy controls workflow-level prompts. Platform-enforced tool or filesystem
permissions still apply.
