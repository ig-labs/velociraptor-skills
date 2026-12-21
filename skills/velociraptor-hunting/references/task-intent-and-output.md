# Hunt Task Intent and Output

Select the task intent before selecting artifacts, targets, or filters.
Apply the shared [finding enrichment workflow](../../../docs/reference/indicator-enrichment-workflow.md) before final publication.

## Incident response and targeted hunt

- Require an explicit lead, indicator, identity, behavior, keyword, or
  hypothesis.
- An explicitly supplied hunt ID is sufficient scope for reviewing that hunt's
  existing evidence. Inherit saved task policy and the user's question; do not
  demand another indicator or expand into fleet discovery merely to start analysis.
- Keep host, user, artifact, time, and filter scope exact. Do not drift into
  generic environment discovery.
- Return the exact question and seed, hunt/query identifiers, filters, affected
  hosts and users, prevalence, hits and non-hits, target-execution coverage,
  result-review coverage, caveats, and the next bounded validation action.

## Coverage and triage candidates

Record the hunt ID, scope source and observation time. Use “completion rate
X/Y endpoints” only when Y is a verified target baseline and X counts
successful completions within that baseline. Report failed and open endpoints
separately, then give the review coverage of the exposed results. Without a
verified baseline, give observed counts and say the target denominator is
unknown. A deployment estimate, inventory label, hostname prefix and count of
responders can each describe a different population.

For an incident shortlist, rank exact in-scope clients by evidence. Start with
a direct host indicator or incident behavior, then independently verified
exposure such as deployment membership. Use availability alone to select an
explicitly labelled pilot when useful. Record the evidence reference, what it
establishes and the bounded question triage would answer. Availability breaks
ties within evidence groups. Re-rank if scope or corroboration changes. If an
indicator's filename and hash conflict, carry both source assignments; a name
match alone cannot establish the conflicting hash on a host.

## Compromise assessment

- Permit environment discovery and prevalence baselining only when the task is
  explicitly declared as `compromise-assessment`.
- State the population and data surfaces assessed. Retain common, normal, rare,
  and anomalous values needed to explain the environment and coverage.
- Treat anomalies as candidate leads. Rarity, administrative capability, or
  remote-management tooling alone is not evidence of compromise.
- Narrow material leads into exact `targeted-hunt` or `host-forensics` work.

## Response depth

- `rapid`: only highest-signal findings, essential context, exact references,
  material coverage gaps, and the immediate next action. Mark incomplete review
  provisional.
- `standard`: prioritized findings, relevant chronology, finding-linked context,
  provenance, coverage, limitations, and bounded next actions.
- `deep`: complete bounded chronology and correlation, alternate explanations,
  finding-linked identity and causal context, confidence, and coverage.

For every material finding, attach the smallest available set of host/client,
username/account/SID, session/logon, process, file/hash/signer, network,
timestamp, and exact evidence-reference context that changes interpretation.
Omit unavailable fields rather than infer them.

Persist task mode and response depth with the hunt group. Later analysis reruns
inherit that policy unless the operator supplies explicit replacement flags.
