"""Short, lazy CLI over the shared operational workflows."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys

from .common.invocation import current as invocation, recorded as _recorded
from .resources import repository_root, resource_root

HELP = """Usage: vraptor <command> [args]

Commands: query, clients, artifacts, collect, analyze, reassess, summarize, analysis-results, hunt, export,
          reports, investigate, ai, tools prep, setup, config, mapped, autoruns, logs

analyze selects exactly one existing source: --flow (with --client/--host),
--request-id (with --client/--host), --hunt, or --from (hunt snapshot manifest).
It never collects, retries clients, uploads GoldenDB or publishes business state.
Existing case paths and --id/--case-root/--server-profile remain supported.
Use --server as a connection-profile alias; --profile selects analysis behavior.
dfir remains a legacy alias of the same entry point. Use setup init --id ID once to prepare a folder.
To configure AI, run vraptor ai setup; agent is a compatible alias.
Inspect settings with config or ai config; both accept --view effective|defaults.
Use --grpc-max-message-bytes to override the shared API transport limit.
Use reassess --from DIR --list to find saved flags, then --item ID for reasoning.
Use hunt save-flags to save manually reviewed rows from an immutable hunt snapshot.
Use hunt resume --hunt-id H.ID to preview activation of an exact paused hunt.
Use reports render --checkpoint PATH --output-dir PATH to render saved analysis offline.
Use reports recovery --case-root PATH --id CASE to inspect saved host review gaps offline.
Use reports hunts --case-root PATH --id CASE to inspect saved hunt coverage offline.
Use analysis-results --flagged --hunt H.ID --client C.ID to inspect saved client flags offline.
For current host findings, use reports render --id CASE --host HOST --request-id REQUEST.
Use export uploads --help for FileFinder upload inventory and verified binary retrieval.
Report overrides use --report-FIELD (hyphenated), for example
--report-detailed-findings 20 or --report-chat-chars 32000.
Use ai doctor to inspect effective reporting limits and their sources.
Use investigate --goal with --client or --hunt for Deep Agents, --run to resume, or investigate answer.
Use investigate start|act|status|events|report|list|catalogue for the underlying run and actions.
Use investigate grant and investigate revoke only as the first command words (operator only).
Use each command's --help for its supported options.
"""


def _aliases(args, command="query"):
    aliases = {"--server": "--server-profile", "--client": "--client-id", "--hunt": "--hunt-id", "--request": "--request-id", "--file": "--vql-file"}
    if command != "query":
        aliases.pop("--file")
    return [aliases.get(arg.partition("=")[0], arg.partition("=")[0]) + ("=" + arg.partition("=")[2] if "=" in arg else "") for arg in args]


def _has(args, name):
    return any(arg == name or arg.startswith(name + "=") for arg in args)


def analyze(args):
    from .results import operation_policy
    if args in ([], ["--help"], ["-h"]):
        import argparse
        from .analyze import cli_arguments, model_options

        print(HELP)
        parser = argparse.ArgumentParser(
            prog="vraptor analyze", add_help=False,
            usage="vraptor analyze SOURCE [options]",
            epilog="Select a source and add --help for the full host or hunt options.",
        )
        model_options.add_arguments(parser)
        cli_arguments.add_synthesis_argument(parser)
        cli_arguments.add_prompt_debug_argument(parser)
        cli_arguments.add_fresh_autoruns_argument(parser)
        print(parser.format_help())
        return 0
    hunt = _has(args, "--hunt-id")
    snapshot = _has(args, "--from")
    flow = _has(args, "--flow") or _has(args, "--flow-id")
    request = _has(args, "--request-id")
    if sum((hunt, snapshot, flow, request)) != 1:
        raise ValueError("analyze requires exactly one of --flow, --request-id, --hunt or --from")
    forbidden = (
        "--force-run", "--retry-failed-flows", "--retry-missing-after-hours", "--retry-max-attempts",
        "--retry-batch-size", "--autoruns-golden-sync", "--group", "--linux-plan",
    )
    if any(_has(args, flag) for flag in forbidden):
        raise ValueError("analyze does not accept collection, retry, group or upload options")
    if (hunt or snapshot) and (_has(args, "--client-id") or _has(args, "--host")):
        raise ValueError("Client selectors cannot be combined with --hunt or --from")
    with operation_policy(existing_only=True):
        if hunt or snapshot:
            from vraptor.hunt import command as hunt_workflow
            forwarded = [arg.replace("--from", "--snapshot", 1) if arg.partition("=")[0] == "--from" else arg for arg in args]
            if "--json" in forwarded:
                forwarded.remove("--json")
                forwarded += ["--format", "json"]
            return hunt_workflow.main(["analyze", *forwarded], existing_only=True)
        from vraptor.analyze import command as collection_analysis_cli
        if "--json" in args:
            args = [a for a in args if a != "--json"] + ["--format", "json"]
        return asyncio.run(collection_analysis_cli.async_main(args, existing_only=True))


# Global options that take a value and may come before the command word.
_VALUE_OPTIONS = frozenset({"--log-level", "--log-file", "--settings-file", "--server", "--server-profile",
                            "--case-root", "--api-client", "--org-id", "--grpc-max-message-bytes"})
_FLAG_OPTIONS = frozenset({"--no-log-file"})
# The settings selectors are parsed with argparse, which also accepts their unambiguous abbreviations;
# the log options are matched exactly.
_SELECTOR_OPTIONS = _VALUE_OPTIONS - {"--log-level", "--log-file"}


def _report_options():
    from .analyze import reporting
    return frozenset("--report-" + name.replace("_", "-") for name in reporting.REPORTING_FIELDS)


def _takes_value(name, reports):
    return name in _VALUE_OPTIONS or name in reports or (
        len(name) > 3 and any(option.startswith(name) for option in _SELECTOR_OPTIONS))


def _command_word(args):
    """The first word that is neither an option nor a global option's value: the command it names."""
    reports, skip = _report_options(), False
    for arg in args:
        if skip:
            skip = False
        elif arg.startswith("-"):
            skip = "=" not in arg and _takes_value(arg.partition("=")[0], reports)
        else:
            return arg
    return None


def _investigate_behind_unknown_option(args):
    """`investigate` after an option vraptor does not consume before a command word.

    Such a command line fails whatever it names; when it names investigate, the failure is
    investigate's JSON error. A word right after an unknown option may be that option's value, so
    it is not taken as the command word.
    """
    reports, skip, unknown, after_unknown = _report_options(), False, False, False
    for arg in args:
        if skip:
            skip = False
        elif arg.startswith("-"):
            name = arg.partition("=")[0]
            known = _takes_value(name, reports) or name in _FLAG_OPTIONS
            skip = known and "=" not in arg and name not in _FLAG_OPTIONS
            unknown, after_unknown = unknown or not known, not known and "=" not in arg
            continue
        if arg == "investigate":
            return unknown
        if not after_unknown:
            return False
        after_unknown = False
    return False


def _investigate_invocation(args):
    """Whether argv names investigate, as written or once vraptor removes its log options."""
    from .logging import operations

    if _command_word(args) == "investigate":
        return True
    try:
        stripped, _ = operations.extract_global_options(args)
    except ValueError:
        stripped = args
    return _command_word(stripped) == "investigate" or _investigate_behind_unknown_option(args)


def _investigate_error(message, error_class="UsageError"):
    """`vraptor investigate` reports every failure as one JSON document on stdout, exit status 1.

    A failure before the command knows its engagement is logged to the user-level log, never to a
    case folder guessed from raw arguments.
    """
    from .investigate.cli import bind_user_log

    bind_user_log()
    print(json.dumps({"status": "error", "error_class": error_class, "message": str(message)[:2000]},
                     indent=2, sort_keys=True))
    return 1


def main(argv=None):
    from .logging import operations
    args = list(sys.argv[1:] if argv is None else argv)
    with _recorded(args):
        if _investigate_invocation(args):
            try:
                operations.extract_global_options(args)
            except ValueError as exc:
                return _investigate_error(exc)
        fallback = None
        if _investigate_invocation(args):
            from .investigate.cli import bind_user_log

            # Never a case folder guessed from raw arguments: the user-level log, or no record file.
            fallback = lambda _args: bind_user_log()  # noqa: E731
        return operations.run_operation(args, _configured_main, defer_binding=True, fallback_binding=fallback)


def _ready(args, dispatch):
    from .logging import operations
    operations.bind_cli_destination(args)
    return dispatch()


def _configured_main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["agent"]:
        args[0] = "ai"
    try:
        # Local usage reporting must not load credentials, bind a logger, or
        # depend on a working server configuration.
        if args[:2] == ["logs", "usage"]:
            from .logging.command import main as usage
            return usage(args[1:])
        if args[:2] in (["reports", "recovery"], ["reports", "hunts"]):
            from .analyze.report_command import main as reports
            return reports(_aliases(args[1:], "reports"))
        if args[:1] == ["analysis-results"] and "--flagged" in args:
            from .analyze import saved
            return saved.main(_aliases(args[1:], "analysis-results"), results_only=True)
        if args[:1] == ["config"] and (len(args) == 1 or args[1].startswith("-") or args[1] == "help"):
            from .settings import config_main
            return _ready(args, lambda: config_main(["--help"] if args[1:] == ["help"] else _aliases(args[1:], "config")))
        if args[:1] == ["setup"] and (len(args) == 1 or args[1] in {"--help", "-h"}):
            print("Usage: vraptor setup <configure|show|migrate|export|deploy|reset|start|status|resume|stop|init|local-deaddisk|remote-deaddisk|live-remote> [args]")
            print("Use start for guided three-mode setup; existing mode commands retain their lower-level interfaces.")
            print("Use configure in a terminal to save operational settings and optionally open AI setup.")
            print("To configure AI separately, run: vraptor ai setup (agent is also accepted).")
            return 0
        if args[:1] == ["setup"] and len(args) > 1:
            if args[1] in {"export", "deploy", "reset"}:
                from .setup_config import main as transfer
                return _ready(args, lambda: transfer(_aliases(args[1:], "setup")))
            if args[1] in {"configure", "show", "migrate"}:
                from .settings import main as configure
                return _ready(args, lambda: configure(_aliases(args[1:], "setup")))
            if args[1] in {"start", "status", "resume", "stop"}:
                from .setup import main as setup
                return _ready(args, lambda: setup(_aliases(args[1:], "setup")))
        # Offline snapshot validation must work without local credentials or
        # a usable connection configuration, just like the former utility.
        if args[:2] == ["hunt", "save-flags"]:
            from .hunt.snapshot_flags import main as save_flags
            return _ready(args, lambda: save_flags(args[2:]))
        if args[:1] == ["reassess"] and ("--list" in args or "--escalate-plan" in args):
            return _main(args)
        if args[:2] == ["artifacts", "validate-schema"]:
            from .artifacts.schema import main as validate_schema
            return _ready(args, lambda: validate_schema(args[2:]))
        defaults_view = args[:2] == ["ai", "config"] and (
            "--view=defaults" in args or any(args[i:i + 2] == ["--view", "defaults"] for i in range(len(args))))
        if args and args[0] != "help" and not defaults_view and not any(arg in {"-h", "--help"} for arg in args):
            import argparse
            from . import settings
            selectors = argparse.ArgumentParser(add_help=False)
            selectors.add_argument("--settings-file")
            selectors.add_argument("--server", "--server-profile", dest="server_profile")
            selectors.add_argument("--case-root")
            selectors.add_argument("--api-client")
            selectors.add_argument("--org-id")
            selectors.add_argument("--grpc-max-message-bytes", type=int)
            try:
                selected, _ = selectors.parse_known_args(args)
            except SystemExit:
                if not _investigate_invocation(invocation() or args):
                    raise
                return _investigate_error("Invalid --settings-file, --server-profile, --case-root, --api-client, "
                                          "--org-id or --grpc-max-message-bytes value")
            # Consume shared settings/transport selectors; forward operation flags.
            forwarded, skip = [], False
            for arg in args:
                if skip:
                    skip = False
                elif arg in {"--settings-file", "--grpc-max-message-bytes"}:
                    skip = True
                elif not arg.startswith(("--settings-file=", "--grpc-max-message-bytes=")):
                    forwarded.append(arg)
            try:
                # Reassessment reads local evidence and only uses model credentials.
                options = {"require_credentials": False} if args[0] == "reassess" else {}
                snapshot = settings.resolve(selected.server_profile, vars(selected), selected.settings_file, **options)
            except (RuntimeError, ValueError, OSError) as exc:
                if forwarded[:2] != ["setup", "init"]:
                    raise
                from .workspace import main as initialize
                error_name = type(exc).__name__
                return _ready(args, lambda: initialize(forwarded[2:], configuration_error=error_name))
            with settings.activate(snapshot):
                return _main(forwarded)
        return _main(args)
    except (RuntimeError, ValueError, OSError) as exc:
        if _investigate_invocation(invocation() or args):
            return _investigate_error(exc, type(exc).__name__)
        print(json.dumps({"status": "error", "message": str(exc)}), file=sys.stderr)
        return 1


def _main(argv=None):
    from .analyze import reporting
    args = list(sys.argv[1:] if argv is None else argv)
    return reporting.run_with_policy(args, _dispatch_main)


def _dispatch_main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    from .logging import operations
    if _investigate_invocation(args):
        # investigate binds its record to the engagement its parsed arguments select, and approval
        # rules see its command words first: an option before them routes nowhere.
        if args[:1] != ["investigate"]:
            return _investigate_error("Put every option after the command words: "
                                      "vraptor investigate <command> [options]")
    else:
        operations.bind_cli_destination(args)
    if not args or args[0] in {"--help", "-h", "help"}:
        print(HELP)
        return 0
    command, args = args[0], (args[1:] if args[0] == "mapped" else _aliases(args[1:], args[0]))
    try:
        if command == "reassess":
            from .analyze import reassess
            return reassess.main(args)
        if command == "reports":
            from .analyze.report_command import main as render_reports
            return render_reports(args)
        if command == "investigate":
            from .investigate.cli import main as investigate
            return investigate(args)
        if command in {"summarize", "analysis-results"}:
            from .analyze import saved
            return saved.main(args, results_only=command == "analysis-results")
        if command == "case":
            raise ValueError("Case management was removed. Use setup init --id ID, then setup and analysis commands.")
        if command == "velociraptor":
            raise ValueError("The velociraptor namespace was removed. Use vraptor <command>.")
        if command == "setup" and args[:1] == ["init"]:
            from vraptor.workspace import main as initialize
            return initialize(args[1:])
        if command == "ai":
            if not args or args[0] in {"--help", "-h"}:
                print("""Usage: vraptor ai <command> [options]

Configure and inspect
  setup    Create or update a named AI profile (interactive or CLI flags).
  config   Show effective settings and their sources, or application defaults.
  doctor   Check configuration and dependencies without inference.

Authentication and live checks
  login    Sign in through the native Codex or Claude Code CLI.
  models   Read model metadata online; Claude reports native login status.
  test     Send one small synthetic request (may incur usage).

Setup examples
  vraptor ai setup --from-harness codex
  vraptor ai setup --from-harness claude_code
  vraptor ai setup --provider openai
  vraptor ai setup --provider anthropic --model MODEL_ID

Inspect a profile
  vraptor ai config --execution-profile NAME
  vraptor ai config --view defaults
  vraptor ai doctor --execution-profile NAME

Use vraptor ai <command> --help for grouped options.
The agent alias is supported; ai is the preferred command.""")
                return 0
            subcommand = args.pop(0)
            if subcommand in {"setup", "doctor", "models", "test", "login"}:
                from vraptor.agent.manage import main as manage_main
                return manage_main(subcommand, args)
            if subcommand != "config":
                raise ValueError("Unknown AI command; use ai --help")
            from vraptor.agent.command import main as config_main
            return config_main(args)
        if command == "tools":
            if not args or args[0] in {"--help", "-h"}:
                print("Usage: vraptor tools prep [args]")
                return 0
            if args.pop(0) != "prep":
                raise ValueError("Unknown tools command; use tools prep")
            if not {"-h", "--help"} & set(args):
                # Analysis tokenizes evidence even without AI; cache the encoding
                # now so later offline analysis works.
                from vraptor.common import token_budget
                try:
                    token_budget.token_encoder()
                except token_budget.TokenBudgetError as exc:
                    print(f"[WARN]  {exc}", file=sys.stderr)
            from . import settings
            active = settings.current()
            env = dict(active.environment if active else os.environ, AI_SKILLS_REPO_ROOT=str(repository_root()))
            return subprocess.run(["bash", str(resource_root() / "scripts/prep_dfir_tools.sh"), *args], env=env, check=False).returncode
        if command == "analyze":
            from vraptor import legacy_cli as legacy
            return legacy.main(["analyze", *args], dispatch=lambda selected: analyze(selected[1:]))
        if command in {"query", "clients"}:
            from vraptor import query as client_query
            if command == "clients" and (not args or args[0].startswith("--")):
                args.insert(0, "find" if _has(args, "--name") else "list")
            return client_query.main([command, *args])
        from vraptor import legacy_cli as legacy
        if command == "collect" and (not args or args[0].startswith("--")):
            args.insert(0, "ensure")
        if command == "export" and args[:1] == ["uploads"]:
            from vraptor.collect import uploads
            return uploads.main(args[1:])
        if command == "export":
            return legacy.main(["collect", "export", *args])
        return legacy.main([command, *args])
    except (RuntimeError, ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
