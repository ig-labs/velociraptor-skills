# Trace a vraptor command

Skills describe the workflow. The [runtime](../../../src/vraptor/AGENTS.md)
implements it and reads policy from the installed package. Start with the
exact command and selector in the [command map](../../../docs/contracts/repo-map.md#command-routing).

For example, trace a missing result in `analyze` by its source.

| Input | First question |
| --- | --- |
| `--flow` or `--request-id` | Which client and flow IDs did the host request bind? |
| `--hunt` | Did the hunt use the general coordinator or a specialised live review? |
| `--from` | Does the saved snapshot contain the expected source and rows? |

Follow one result from the handler through analysis to the saved report.
Compare the first point where its identity or coverage changes with the
[state contract](../../../docs/contracts/cli.md).
If fields disappear, compare [field selection](../../../skills/velociraptor-artifact-selection/SKILL.md#field-optimization-ownership)
with the [packaged policy and overrides](../../../src/vraptor/resources/README.md#managing-artifact-policy).
If only the rendered result differs, check [reporting policy](../../../docs/reference/reporting-policy.md).
