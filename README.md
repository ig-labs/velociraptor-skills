# Velociraptor Skills

Official repository: [ig-labs/velociraptor-skills](https://github.com/ig-labs/velociraptor-skills).

Public, reusable Codex skills and DFIR tooling for Velociraptor setup,
collection, hunting, and host analysis.

The [agent handbook](docs/agents/README.md) maps common tasks to the owning
skill, runtime code and tests.

## Included skills

- `prep-dfir-tools`
- `velociraptor-artifact-selection`
- `velociraptor-collection`
- `velociraptor-engagement-setup`
- `velociraptor-host-analysis`
- `velociraptor-hunting`
- `velociraptor-live-api-client`
- `velociraptor-mapped-client`

The repository also contains the shared `./vraptor` runtime, bounded custom-agent
templates, and installation helpers used by these skills.

## Install

The default setup connects to an **existing live Velociraptor server** and uses
the **OpenAI API** for analysis. On macOS or Linux, have Python 3.11+, Git,
your server administrator's API-client YAML, and an OpenAI API key ready.
See the [fresh-machine guide](docs/vraptor-installation.md) for prerequisites
and storing credentials outside the checkout.

Replace `<SERVER REFERENCE>` below with the saved server name you choose during
setup, such as `production` or `lab`. It identifies a connection profile, not a
server URL or the `live-remote` workflow mode.

```sh
git clone https://github.com/ig-labs/velociraptor-skills.git
cd velociraptor-skills
./utils/install.sh
./vraptor config --server-profile "<SERVER REFERENCE>"
./vraptor ai config
./vraptor ai doctor
```

In a terminal, installation opens the setup wizard automatically. Choose a
server reference (`live` is only the initial suggestion), enter its API-client
YAML path, select your credential file if needed, and press Enter at **Configure AI analyst settings
[Y/n]** and the **Connection** prompt to select `openai`. Keep the displayed model
or choose one available to your account. Optional SSH, local-server and
mapped-evidence sections can be skipped. Saved server/provider settings are
retained on later runs.

**Multiple servers are supported in the same installation.** Run setup for each
distinct server reference and save its own API-client YAML path. Select the
connection per command with `--server-profile "<SERVER REFERENCE>"` (or the
`--server` alias). `./vraptor config` lists saved references in `connections`.
See [multiple-server configuration](CONFIG.md#multiple-server-connections).

For server maintenance or hunt review, use
`vraptor setup start --mode live-remote --id ir1234 --server-profile "<SERVER REFERENCE>"`.
Live setup defaults to server readiness; no hostname or visible client is
required. Optional hostname, client ID or label selectors add target verification.
Resume retains saved selectors; `--environment-only-ok` clears them.

Use `./utils/install.sh --no-configure` to skip the wizard during upgrades;
add `--no-path` for dependency-only installation or CI. Non-interactive runs also
skip the wizard. Run bare
`./vraptor setup configure` later to reopen the wizard.
Remote API usernames must be selected explicitly before fetching or provisioning
credentials. For a setup request with an explicitly configured API user, the skills
pass `--provision-api` under the
[API-user provisioning rule](docs/reference/velociraptor-operation-authorization.md#api-user-provisioning);
existing accounts are preserved. See [account setup](skills/velociraptor-live-api-client/references/service-account-config.md).
Remote API access needs no local Velociraptor binary, SSH connection or Codex login.
The offline checks above do not prove live authentication; explicit connection
and AI tests are in the guide.

To make the skills available in Codex, link them separately:

```sh
./utils/link-codex-skills.sh --dry-run
./utils/link-codex-skills.sh
```

For Claude Code, link the repository skills into `~/.claude/skills/`:

```sh
./utils/link-claude-skills.sh --dry-run
./utils/link-claude-skills.sh
```

This creates symlinks, so keep the checkout available for shared runtime,
reference files and configuration. Existing symlinks are updated; real files and
directories are preserved and reported as conflicts with a nonzero exit status.
The script leaves unrelated skills and shell startup files unchanged.
Set `AI_SKILLS_SKILLS_DIR` to override the source directory or
`AI_SKILLS_CLAUDE_SKILLS_DIR` to override the destination directory.
Validate the installer with
`.venv/bin/python -m pytest -q tests/test_link_claude_skills_sh.py`.

Install the optional custom-agent templates with:

```sh
./utils/link-codex-agents.sh --dry-run
./utils/link-codex-agents.sh
```

Start a new Codex task after changing installed links. Run the bare
`./vraptor setup configure` command in a terminal for the complete wizard:
workstation paths, connections, SSH settings, credential-file references and
AI configuration (selected by default). It saves operational settings in
`~/.config/vraptor/config.toml`; the AI wizard saves
`~/.config/vraptor/analyst-agents.toml`. Both follow `$XDG_CONFIG_HOME`.

A repository `.env` is optional. Use a selected credential file or process
environment for provider keys; `config/example.env` is a reference for optional
overrides. Existing environment/dotenv overrides take precedence over saved TOML;
inspect `./vraptor config` and `./vraptor ai config -v` to see effective sources.
Never commit credentials or Velociraptor API-client YAML.

`utils/install.sh` installs the OpenAI, Anthropic and Claude Agent SDKs
(`.[ai,anthropic,claude]`) and opens interactive configuration. OpenAI remains the
default provider; selecting Claude still requires its API key or native login.
Native tools remain separate. For an environment without AI,
install the package with `python -m pip install -e .`; add `.[ai]`,
`.[azure]`, `.[anthropic]`, or `.[claude]` for the selected provider.
See [configuration](CONFIG.md) and the [installation and AI setup guide](docs/vraptor-installation.md).

The root `vraptor` launcher (and its legacy `dfir` alias) selects this checkout's
source and `.venv` without activation. The installer adds the checkout to its `PATH` and saves a
guarded entry in your shell startup file if missing: `~/.zshrc` for zsh (respecting
`ZDOTDIR`) or `~/.bashrc` for Bash, selected by `SHELL`. Open a new terminal after
installation, or run the printed export in your existing terminal. For example:

```sh
export PATH="$HOME/git/velociraptor-skills:$PATH"
vraptor --help
```

When `codex` is missing from PATH, the installer also detects the bundled CLI
in `/Applications/ChatGPT.app` or `~/Applications/ChatGPT.app` and includes it in
that same export and saved PATH setup. Both `Contents/Resources/codex-cli/bin/codex`
and `Contents/Resources/codex` layouts are supported. Existing Codex commands are
preserved.
Use `CHATGPT_APP=/custom/path/ChatGPT.app` for another location. If no CLI is
available, it prints installation guidance; it does not install Codex or sign in.

An installer subprocess cannot update the parent terminal's environment.
For an existing install, run `./utils/install.sh --path-only` to save the entry
without reinstalling dependencies or opening the wizard. Use `--no-path` to
disable PATH setup. Other shells receive manual guidance without startup edits.
Bash login shells must source `~/.bashrc` from their login profile to load it.
Keep the checkout at that location; update `PATH` if you move it. If another
installation exists, use `command -v vraptor` and `command -v dfir` to check which
commands your shell selects. Skill linking remains a separate step above.

Remote generation defaults to the `velociraptor` service account; explicit
`run_as` settings or `--run-as` override it.
Remote credential fetches use root or sudo automatically. If sudo needs a password,
enter it directly in your terminal; retrieval resumes without pasted shell commands.
Generation requires `--provision-api` or `--provision-client`. Manual instructions
remain available when sudo or an interactive terminal is unavailable.

If the default `velociraptor` account is absent, the fetch helper reports this
and selects root before generation. Explicit `run_as` settings (including
`velociraptor`) and `--run-as` disable this fallback. Account lookup errors and
generation failures stop without retrying as root.

## vraptor CLI

```sh
./vraptor --help
./vraptor setup configure
./vraptor setup init --id example-case
./vraptor setup show
./vraptor ai config --view defaults
./vraptor tools prep --help
./vraptor query --help
./vraptor collect --help
./vraptor analyze --id example-case --client C.EXAMPLE --flow F.EXAMPLE --skip-ai
./vraptor logs show --id example-case
```

The short CLI covers query, clients, artifacts, collection, analysis, hunting,
export, reusable operational settings, three-mode setup, agent configuration
and tool preparation. Top-level `analyze` consumes
existing evidence and cannot submit collections, retry clients, upload GoldenDB
or publish business case state. Explicit `collect analyze` retains its legacy
collection behavior. Use `./vraptor`; `./dfir` remains a legacy alias of the same
entry point.

`setup init` creates investigation `AGENTS.md` files from the editable
[Markdown template](src/vraptor/resources/templates/investigation-agents.md).
Template edits affect future initialization only; existing guidance is preserved.

Case and engagement paths are unchanged: `<case-root>/<id>/engagement.json`,
`systems/<host>/collection/requests/<request-id>/`, `hunts/<hunt-id>/`,
reports, exports and checkpoints retain their existing names and schemas.
`--id`, `--engagement-id`, `--investigation-id` and `--case-root` remain
supported; `--server` selects the connection profile. See the
[CLI contract](docs/contracts/cli.md) and [architecture](docs/contracts/architecture.md).

Live mutations remain subject to the authorization requirements in
the individual skills. Case-bound commands log progress to
`<case-root>/<id>/logs/velociraptor-progress.log` and AI token counts to
`logs/token-usage.jsonl`; server text in the progress log may still contain
evidence-sensitive paths, usernames, hostnames or VQL. See the
[logging reference](docs/reference/velociraptor-logging.md).

Current analysis capabilities include `--skip-ai` deterministic preparation,
full synthesis by default (`--synthesis full`), explicitly requested caller-led
review with `--synthesis none`, current per-artifact host reports, and reusable
readiness without an elapsed-time expiry. See the [preparation contract](docs/reference/analysis-skip-ai.md)
and [final-review contract](skills/velociraptor-host-analysis/references/final-review.md).
Use `analysis-results` to retrieve saved candidates and `summarize` for a saved-results
review; see the [synthesis contract](docs/reference/analysis-synthesis.md).
Report limits control presentation independently of inference budgets and preserve
selected evidence; see [reporting policy](docs/reference/reporting-policy.md).
Autoruns uses native deduplication and regex filtering with the schema-10
GoldenDB; maintain its reviewed CSV and generated database together using the
[GoldenDB workflow](src/vraptor/resources/golden/README.md).
Use the [Autoruns source selection guide](skills/velociraptor-hunting/references/windows-persistence-autoruns.md#autoruns-source-selection)
to request filtered results and interpret their coverage.

Current workflows also support failed-stage analysis recovery with `--retry-failed`,
opt-in evidence-bearing prompt debugging, and direct read-only mapping of supported
Velociraptor/KAPE ZIP exports. See [analysis recovery](docs/reference/analysis-recovery.md),
[prompt debugging](docs/reference/chunk-prompt-debug.md), and
[mapped evidence](skills/velociraptor-mapped-client/SKILL.md).
The skills now document a [DetectRaptor prerequisite check](docs/reference/detectraptor-bootstrap.md);
this is an operator workflow, not an automatic CLI import hook.

New analyses use split triage and assessment: the `high-volume` route flags
evidence and the `reasoning` route reviews the flags and assigns priority.
Bind those routes, `synthesis` and the optional `planner` to saved AI profiles
in the analyst TOML or with `--route-profile ROUTE=PROFILE`; unbound stages use
the selected profile. See [analysis route profiles](docs/model-execution.md#analysis-route-profiles).
`vraptor investigate run` drives a bounded investigation of a client or hunt,
with `--json` for agents or `--chat` for an operator console. The Deep Agents
planner needs the optional `vraptor[deepagents]` extra; see the
[investigation run contract](docs/contracts/investigation-run.md).
Linux hosts and mapped Linux disks use inventory-validated plans from
`artifacts linux-plan`; see [Linux host analysis](skills/velociraptor-host-analysis/references/linux-host-analysis.md).
`reports recovery` and `reports hunts` inspect saved review and hunt coverage offline.

## Repository synchronization

Managed files are maintained upstream in `ai_skills` and imported with
`utils/sync-repos.py`. The [maintainer guide](docs/maintainers.md) covers the
folder mappings, held files, sync commands and conflict handling.

## Validation

`utils/check.sh setup` creates the development environment (editable install with
test extras, ruff and the tokenizer cache). `utils/check.sh fast` runs ruff,
`git diff --check`, the export validator and the core tests; `utils/check.sh full`
runs the whole suite and keeps the log in `.local/check/`. The individual steps:

```sh
./utils/validate-public-export.py
./.venv/bin/python -m pip install -e '.[ai,azure,anthropic,claude,test]'
VELO_LOCAL_VERSION_TAG=v0.77.2 ./vraptor tools prep -t velociraptor
./.venv/bin/python -m pytest tests
./.venv/bin/python utils/check-vraptor-install.py
```

The validation checks skill metadata and relative links, public deny patterns,
Python and shell syntax, the tracked Autoruns GoldenDB integrity, CLI help, and
safe installation dry-runs.

The static export validator and synchronization policy scan append metadata to
`.local/public-checks.jsonl`, ignored by Git. Records include UTC time, check
status, rule labels and hashed relative paths, without matched content or raw
filenames. A static-check pass is not a pass of the later shell/CLI checks;
a sync-policy pass is not confirmation that synchronization was applied.

The test suite also executes native VQL against synthetic rows. It requires the
Velociraptor executable, separately from the Python API package. CI installs
version `0.77.2` into the runner's temporary directory and exports `VELO_BIN`;
locally, set `VELO_BIN` to an existing executable or run the preparation command
above. Preparation without `--init-velociraptor-workspace` does not start a server.
CI uses Python 3.12; reproduce failures on that version as well as the local
development interpreter.

The wheel check builds a temporary package and tests it from an unrelated
directory without the AI SDK or upstream case package. It uses local dependency
fixtures and mocked APIs; it does not contact a Velociraptor server.

## Publication status

The repository contains the [Unlicense](LICENSE). Complete the release review
before publishing changes or changing repository visibility.
