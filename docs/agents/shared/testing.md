# Select a check that exercises the change

Use the [local check commands](../../../AGENTS.md#commands). Start with a
test that observes the result the caller depends on.

| Change | Check first |
| --- | --- |
| CLI flag or alias | Follow the [source-to-test map](../../../docs/contracts/repo-map.md#source-to-tests). Check argument forwarding and the receiving handler. |
| Packaged rules or templates | Exercise the loader from an installed package. A checkout can hide missing package data. |
| Specialist installation or model selection | [Agent linker tests](../../../tests/test_link_codex_agents_sh.py) cover installed roles. [Analyst configuration tests](../../../tests/test_agent_config.py) cover runtime settings. |
| A skill or script | Check the skill folder and repository tests. Compare both with [pytest discovery](../../../pytest.ini) before relying on a suite result. |
| A shared guide | Resolve relative links and heading anchors in each target layout. Verify examples against the owning command or test. |

For a regression, record the input that failed and the observed result before
and after the change. Report offline checks separately from live verification.
