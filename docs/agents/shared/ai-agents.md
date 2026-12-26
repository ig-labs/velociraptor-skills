# Identify which agent setting applies

Match the behaviour to the process that reads the setting.

| What needs to change? | Where to look |
| --- | --- |
| How a coding agent edits this checkout | [Repository instructions](../../../AGENTS.md) and any instructions under the target directory. [Claude Code](../../../CLAUDE.md) imports the root rules. |
| Which Codex specialist can take a task | Check [role definitions](../../../.codex/agents/) with `./utils/link-codex-agents.sh --check`. Verify availability separately in the active session. |
| What a new investigation tells its agents | [Workspace template](../../../src/vraptor/resources/templates/investigation-agents.md). Existing case instructions stay operator-owned. |
| What an investigation run may do | Check the [run authority](../../../docs/contracts/investigation-run.md#authority) and operator grants for the exact run ID. |
| Which model handles a review | [Analyst profile resolution](../../model-execution.md#resolution-and-automatic-discovery) and [stage routing](../../model-execution.md#analysis-route-profiles). |

`vraptor ai config` shows routing for new work. For a past review, check the
[recorded usage](../../../docs/reference/velociraptor-logging.md#usage-reporting)
for that operation by route and stage. If records are missing, leave the
model unverified.
