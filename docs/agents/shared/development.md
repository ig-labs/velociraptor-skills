# Scope a change across components

Describe one observable difference first. Trace the caller, the component
that makes the decision and the next consumer of its result.

For example, a missing field can have three different owners.

| Observation | Where to investigate |
| --- | --- |
| The source does not return the field | Check the requested source, version and input scope. |
| The field disappears before analysis | Compare the source row with the selected fields and normalisation rules. |
| Analysis retains it but the report omits it | Check the report schema, audience and redaction rules before changing output. |

Fix the first incorrect step. Check how existing saved inputs behave and
whether other callers share the same code. Update the owning reference and
test the affected path. Keep site-specific examples in local guidance so
shared instructions work in a checkout with fewer integrations.
