# Choose a Velociraptor workflow

For an existing investigation, start with its instructions, saved scope and
[recovery state](../../../docs/reference/analysis-recovery.md).
For a new one, [engagement setup](../../../skills/velociraptor-engagement-setup/SKILL.md)
separates creating the workspace from verifying the connection.

| Operator's question | Workflow |
| --- | --- |
| Which tools are missing? | [Workstation preparation](../../../skills/prep-dfir-tools/SKILL.md) |
| Which clients are visible on this server? | [Live API access](../../../skills/velociraptor-live-api-client/SKILL.md) |
| How do I present offline evidence as a client? | [Mapped client](../../../skills/velociraptor-mapped-client/SKILL.md) |
| Which sources answer the question? | [Artifact selection](../../../skills/velociraptor-artifact-selection/SKILL.md) |
| Can I run or reuse a particular artifact on one client? | [Collection](../../../skills/velociraptor-collection/SKILL.md) |
| What happened on this endpoint? | [Host analysis](../../../skills/velociraptor-host-analysis/SKILL.md) |
| Which other endpoints show this activity? | [Hunting](../../../skills/velociraptor-hunting/SKILL.md) |

Changing workflows can widen scope. A finding on one client is a lead for
a fleet search. Check [operator authorization](../../../AGENTS.md#safety)
before acting on it. Carry the original client, flow or hunt ID, artifact,
time window and coverage gaps into the handoff.
