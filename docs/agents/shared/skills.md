# Find the owner of a skill change

Start with the user's wording. Search the descriptions in
[`skills/`](../../../skills/) for likely matches, then read the selected
`SKILL.md` and only the references needed for the task.

| Symptom | Trace first |
| --- | --- |
| The agent picks the wrong skill | Compare the two descriptions and their scope exclusions using the same request. |
| The skill is missing | Check the folder name, frontmatter and installed link target against the checkout. |
| The instructions work only on one machine | Follow the skill's configuration link and check assumptions about paths and dependencies. |
| The documented command gives a different result | Follow the command to its script or package and check the output consumed by the next step. |

When two skills need the same rule, identify which component enforces it.
Keep the explanation with that owner and link to it. Check that the link
resolves from the installed skill as well as the source tree.
