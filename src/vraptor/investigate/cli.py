"""`vraptor investigate`: the JSON surface over one run store and action catalogue."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from vraptor.common import invocation
from vraptor.investigate import actions, authority, driver, interaction, views

EXIT_OK, EXIT_ERROR, EXIT_NOT_RUN = 0, 1, 2
OPERATOR_COMMANDS = ("grant", "revoke")


class UsageError(ValueError):
    """Invalid command-line arguments; reported as a JSON error, never as exit status 2."""


class _Once(argparse.Action):
    """A trailing option cannot quietly replace a more restrictive value."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise UsageError(f"Use {option_string} only once")
        setattr(namespace, self.dest, values)


class _Parser(argparse.ArgumentParser):
    """Usage errors as exceptions; whole option names only, so the case log binds what the command ran."""

    def __init__(self, *args: Any, **kwargs: Any):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str):  # noqa: D102 - argparse hook
        raise UsageError(f"{self.prog}: {message}")


def _case_args(parser: argparse.ArgumentParser, *, planner: bool = False) -> None:
    parser.add_argument("--engagement-id", "--investigation-id", "--id", dest="investigation_id",
                        help="Engagement (investigation) ID.")
    parser.add_argument("--case-root", help="Parent directory that holds investigation folders.")
    parser.add_argument("--server-profile", help="Server profile recorded by engagement setup.")
    parser.add_argument("--api-client", help="API client config; must match the engagement readiness.")
    if planner:
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--chat", action="store_true",
                          help="Live progress and follow-ups. Use /ask for saved findings, /lead for new work "
                               "or /retry to preview a blocked baseline.")
        mode.add_argument("--interactive", action="store_true", help="Show progress and ask questions (default on a TTY).")
        mode.add_argument("--json", action="store_true", help="Never prompt. Return outstanding questions in JSON.")
    else:
        parser.add_argument("--json", action="store_true", help="Accepted for clarity; output is always JSON.")


def _run_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--run", dest="run_id", required=True, help="Run ID from `vraptor investigate start`.")


def _start_args(start: argparse.ArgumentParser, *, resume: bool = False) -> None:
    _case_args(start, planner=resume)
    if resume:
        source = start.add_mutually_exclusive_group(required=True)
        source.add_argument("--goal", help="Start a new scoped run with this goal.")
        source.add_argument("--run", dest="run_id", action=_Once, help="Continue an existing run with its original scope.")
    else:
        start.add_argument("--goal", required=True)
    start.add_argument("--client-id", "--client", dest="client_ids", action="append", default=[],
                       help="Exact client ID (C.*); repeatable.")
    start.add_argument("--hunt-id", "--hunt", dest="hunt_ids", action="append", default=[],
                       help="Exact hunt ID (H.*); repeatable.")
    start.add_argument("--org-id", help="Velociraptor organization; defaults to the configured one.")
    start.add_argument("--max-actions", type=int, action=_Once,
                       help="Total actions for the run, including resumes. A question and answer use two actions.")
    start.add_argument("--max-remote-actions", type=int, action=_Once,
                       help="Set 0 to block collection submissions, hunt creation and retries for the entire run. "
                            "Server reads, model calls and local writes remain possible.")
    start.add_argument("--max-model-tokens", type=int, action=_Once, help="Shared planner and analyst token budget.")
    start.add_argument("--auto", action="store_true", help="Approve standard host analysis with one selective baseline retry and pursue the goal. "
                       "Use --max-remote-actions 0 for existing evidence only.")
    start.add_argument("--no-auto-retry", action="store_true",
                       help="Disable automatic collection retry for a new automated run or this resume.")
    start.add_argument("--baseline", action=_Once, choices=("existing", "triage", "all", "ir-fast-live", "ir-standard-live",
                                              "ir-standard-disk"),
                       help="Approve this standard baseline plus up to eight routine single-source checks per host. "
                            "Use existing for read-only evidence. Heavy or excess work needs a separate grant.")
    start.add_argument("--require", action="append", default=[], help="Additional required question. Repeatable.")
    start.add_argument("--playbook", choices=("exfiltration",), help="Add required evidence questions to the goal.")
    start.add_argument("--time-after", action=_Once, help="Exclusive lower analysis time bound.")
    start.add_argument("--time-before", action=_Once, help="Exclusive upper analysis time bound.")
    start.add_argument("--time-field", action="append", help="Logical analysis time role. Repeatable.")
    start.add_argument("--closure-criterion", action="append", default=[],
                       help="Closure criterion the driver may state; repeatable.")
    start.add_argument("--skill-version", help="Version of the playbook or skill set driving the run.")
    if not resume:
        start.add_argument("--actor", default="operator")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="vraptor investigate",
        description="Use run --auto to approve standard host investigation, or --goal and --client or --hunt "
                    "to run Deep Agents. Use --run RUN_ID to resume. "
                    "See 'vraptor investigate run --help' for options. Use --chat for a readable console.")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="Run the Deep Agents planner on a new goal or resume by run ID.")
    _start_args(run, resume=True)
    run.add_argument("--planner-profile", help="Override the planner model with a saved execution profile.")
    run.add_argument("--max-steps", type=int, default=12, help="Tool calls per planning pass (1-64, default 12).")
    run.add_argument("--host-workers", type=int, help="Concurrent independent host analyses (1-16, default 2).")
    run.add_argument("--max-seconds", type=int, help="Stop scheduling after this many seconds (default 3600).")
    run.add_argument("--retry-failed-flow", action="append", default=[], metavar="F.ID",
                     help="On --run, approve replacing this failed exact flow for one blocked baseline. "
                          "Repeat for each failed flow ID after collect check.")
    _start_args(sub.add_parser("start", help="Create a run with exact client and hunt IDs read from the server."))
    answer = sub.add_parser("answer", help="Answer an open clarification with one line from stdin.")
    _case_args(answer)
    _run_arg(answer)
    answer.add_argument("--question-id", required=True)

    act = sub.add_parser("act", help="Execute one catalogue action under the run's authority.")
    _case_args(act)
    _run_arg(act)
    act.add_argument("--action", required=True, choices=sorted(actions.CATALOGUE))
    act.add_argument("--key", required=True, help="Idempotency key; reuse it to retry the same step.")
    source = act.add_mutually_exclusive_group()
    source.add_argument("--input", default=None, help="Action inputs as a JSON object.")
    source.add_argument("--input-file", type=Path, help="File holding the action inputs as a JSON object.")
    act.add_argument("--lead", dest="lead_id", help="Lead this step serves.")
    act.add_argument("--dry-run", action="store_true", help="Validate and check authority only.")
    act.add_argument("--actor", default="cli")

    for name, text in (("status", "Goal, scope, leads, open questions, active grants and pending intents."),
                       ("report", "The run record: goals, scope, leads, questions, grants and actions.")):
        view = sub.add_parser(name, help=text)
        _case_args(view)
        _run_arg(view)
    events = sub.add_parser("events", help="Events after a sequence number, oldest first.")
    _case_args(events)
    _run_arg(events)
    events.add_argument("--after", type=int, default=0)
    events.add_argument("--limit", type=int, default=200)

    listing = sub.add_parser("list", help="Runs in the engagement.")
    _case_args(listing)
    catalogue = sub.add_parser("catalogue", help="Actions with tier, description and input schema.")
    catalogue.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    grant = sub.add_parser("grant", help="Operator only: authorize actions within the run.")
    _case_args(grant)
    _run_arg(grant)
    grant.add_argument("--baseline", action="store_true", help="Approve the saved selections once per host.")
    grant.add_argument("--pending-key", help="Approve one exact proposed host follow-up from status.")
    grant.add_argument("--tier", choices=sorted(authority.GRANTED_TIERS))
    grant.add_argument("--action", dest="actions", action="append",
                       choices=sorted(name for name, spec in actions.CATALOGUE.items() if spec.remote))
    grant.add_argument("--client-id", "--client", dest="client_ids", action="append", default=[],
                       help="Client the grant covers; required for ensure_collection.")
    grant.add_argument("--hunt-id", "--hunt", dest="hunt_ids", action="append", default=[],
                       help="Hunt the grant covers; required for hunt_retry_missing.")
    grant.add_argument("--artifact", dest="artifacts", action="append", default=[],
                       help=("Allowed target label: artifact, collection:<type>, env:<NAME>=<value>, "
                             "hunt_profile:<name>, os:<windows|linux|any> or label:<host label>. "
                             "hunt_create grants name the OS (or os:any and each include label) "
                             "and the artifact or hunt profile."))
    grant.add_argument("--max-uses", type=int, help="Uses allowed; at least 1.")
    grant.add_argument("--expires-at", help="Future time with a zone, for example 2026-01-01T18:00:00Z.")
    grant.add_argument("--envelope", action="store_true", help="Record as part of the run envelope.")
    grant.add_argument("--granted-by", required=True, help="Operator who approved the grant.")

    revoke = sub.add_parser("revoke", help="Operator only: revoke a grant.")
    _case_args(revoke)
    _run_arg(revoke)
    revoke.add_argument("--grant-id", required=True)
    revoke.add_argument("--actor", required=True)
    return parser


def _binding(args: argparse.Namespace) -> driver.Binding:
    return driver.Binding.resolve(engagement_id=args.investigation_id, server_profile=args.server_profile,
                                  case_root=args.case_root, api_client=args.api_client)


def _inputs(args: argparse.Namespace) -> dict[str, Any]:
    text = args.input_file.read_text() if args.input_file else (args.input or "{}")
    inputs = json.loads(text)
    if not isinstance(inputs, dict):
        raise actions.ActionError("Action inputs must be a JSON object")
    return inputs


def _budgets(args: argparse.Namespace) -> dict[str, int]:
    budgets = {"max_actions": args.max_actions, "max_remote_actions": args.max_remote_actions,
               "max_model_tokens": args.max_model_tokens}
    if any(v is not None and v < 0 for v in budgets.values()) or args.max_actions == 0:
        raise UsageError("--max-actions must be positive and other budgets cannot be negative")
    return {key: value for key, value in budgets.items() if value is not None}


def _unbound_session():
    from vraptor.logging import operations

    session = operations.current_session()
    if session is None or session.is_bound or not session.options.persist or session.options.explicit_path:
        return None
    return session


def _bind_case_log(binding: driver.Binding) -> None:
    """Bind the command's operation record to the engagement the parsed arguments selected."""
    session = _unbound_session()
    if session is not None:
        session.bind_case(binding.case_root, binding.engagement_id)


def bind_user_log() -> None:
    """Log a command that ends before its engagement is known to the user-level log, not a guessed case."""
    from contextlib import suppress

    from vraptor.logging import operations

    session = _unbound_session()
    if session is not None:
        with suppress(OSError, RuntimeError, ValueError):  # a log failure never changes the JSON result
            session.bind_path(operations.user_log_directory() / operations.LOG_FILENAME)


def _leads(command: str) -> bool:
    """Approval rules match command prefixes: an operator command must be the first words `vraptor` received.

    A call that did not come through the `vraptor` command line recorded no words and is refused.
    """
    words = invocation.current()
    return words is not None and list(words[:2]) == ["investigate", command]


def _start(binding: driver.Binding, args: argparse.Namespace):
    from vraptor.investigate import automation

    workflow = automation.options(args)
    budgets = _budgets(args)
    if workflow:
        budgets.setdefault("max_actions", 96)
        if workflow["baseline"] == "existing":
            budgets.setdefault("max_remote_actions", 0)
        elif not _leads(args.command):
            raise UsageError(f"Start approved host analysis with vraptor investigate {args.command} "
                             "and put all options after the command words")
    store = driver.start(binding, goal=args.goal, client_ids=args.client_ids, hunt_ids=args.hunt_ids,
                         org_id=args.org_id, actor=getattr(args, "actor", "operator"), skill_version=args.skill_version,
                         budgets=budgets, closure_criteria=args.closure_criterion or None, workflow=workflow)
    if workflow:
        automation.prepare_baseline(binding, store)
    return store


def _drive(binding: driver.Binding, args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    from vraptor.investigate import automation, planner

    if not 1 <= args.max_steps <= 64:
        raise UsageError("--max-steps must be between 1 and 64")
    if args.host_workers is not None and not 1 <= args.host_workers <= 16:
        raise UsageError("--host-workers must be between 1 and 16")
    if args.max_seconds is not None and args.max_seconds < 1:
        raise UsageError("--max-seconds must be positive")
    if args.retry_failed_flow and (not args.run_id or not _leads("run")):
        raise UsageError("Use --retry-failed-flow only with vraptor investigate run --run RUN_ID")
    if args.run_id is not None:
        if (args.client_ids or args.hunt_ids or args.org_id is not None or _budgets(args)
                or args.skill_version is not None or args.closure_criterion or automation.requested(args)):
            raise UsageError("Resume with --run only, without new scope, budgets or start options")
        store = binding.open(args.run_id)
        model = None
    else:
        if not args.goal.strip() or not (args.client_ids or args.hunt_ids):
            raise UsageError("A new run needs a non-empty --goal and at least one --client or --hunt")
        budgets = _budgets(args)
        # Fail configuration checks before contacting the server or creating a run.
        model = None
        if not automation.options(args):
            if args.host_workers or args.max_seconds:
                raise UsageError("--host-workers and --max-seconds require automation")
            model = (planner.prepare(args.planner_profile, budgeted=True) if "max_model_tokens" in budgets
                     else planner.prepare(args.planner_profile))
        store = _start(binding, args)
    automated = bool(store.run().get("workflow"))
    if not automated:
        if args.no_auto_retry:
            raise UsageError("--no-auto-retry requires host automation")
        if args.retry_failed_flow:
            raise UsageError("--retry-failed-flow requires a blocked automated baseline")
        if args.host_workers or args.max_seconds:
            raise UsageError("--host-workers and --max-seconds require automation")
    interactive = args.chat or args.interactive or (not args.json and sys.stdin.isatty() and sys.stdout.isatty())

    def turn(*, console=None, first=True, retry_preview=None):
        options = dict(profile=args.planner_profile, max_steps=args.max_steps, interactive=interactive)
        if console is not None:
            options["console"] = console
        if automated:
            if args.no_auto_retry:
                options["auto_retry"] = False
            return automation.drive(binding, store, workers=args.host_workers or 2, seconds=args.max_seconds or 3600,
                                    retry_flow_ids=tuple(args.retry_failed_flow) if first else (),
                                    retry_preview=retry_preview, **options)
        return planner.drive(binding, store, model=model, **options)

    if args.chat:
        from vraptor.investigate.console import Console
        console = Console(binding, store, seconds=(args.max_seconds or 3600) if automated else None)
        result = console.run(turn, inspect_blocker=bool(automated and args.run_id and not args.retry_failed_flow))
    else:
        result = turn()
    if result["status"] == "error":
        return EXIT_ERROR, result
    return (EXIT_OK if result["status"] == "awaiting_review" else EXIT_NOT_RUN), result


def run_command(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if args.command == "catalogue":
        return EXIT_OK, {"actions": actions.catalogue()}
    binding = _binding(args)
    _bind_case_log(binding)
    if args.command in OPERATOR_COMMANDS and not _leads(args.command):
        raise UsageError(f"Run vraptor investigate {args.command} with every option after the command "
                         "words, so the operator approval rule for it applies")
    if args.command == "list":
        return EXIT_OK, views.list_runs(binding.case_root, binding.engagement_id)
    if args.command == "run":
        return _drive(binding, args)
    if args.command == "start":
        return EXIT_OK, views.status(_start(binding, args))
    store = binding.open(args.run_id)
    if args.command == "answer":
        receipt = interaction.answer(binding, store, args.question_id, prompt=not args.json and sys.stdin.isatty())
        return (EXIT_OK if receipt["status"] == "completed" else EXIT_NOT_RUN), receipt
    if args.command == "act":
        result = driver.act(binding, store, action=args.action, inputs=_inputs(args), key=args.key,
                            actor=args.actor, lead_id=args.lead_id, dry_run=args.dry_run)
        return (EXIT_OK if result.get("status") in driver.DONE else EXIT_NOT_RUN), result
    if args.command == "status":
        return EXIT_OK, views.status(store)
    if args.command == "report":
        return EXIT_OK, views.report(store)
    if args.command == "events":
        return EXIT_OK, views.events(store, after_seq=args.after, limit=args.limit)
    if args.command == "grant":
        if args.baseline or args.pending_key is not None:
            from vraptor.investigate import automation
            if (args.baseline and args.pending_key is not None) or any((
                    args.tier, args.actions, args.client_ids, args.hunt_ids, args.artifacts,
                    args.max_uses is not None, args.envelope)):
                raise UsageError("Grant the saved baseline or one pending key separately from any manual grant")
            return EXIT_OK, automation.approve(store, args.pending_key, args.granted_by, args.expires_at)
        if not args.tier or not args.actions:
            raise UsageError("A manual grant requires --tier and --action")
        added = driver.grant(store, tier=args.tier, actions=args.actions, granted_by=args.granted_by,
                             client_ids=args.client_ids, hunt_ids=args.hunt_ids, artifacts=args.artifacts,
                             max_uses=args.max_uses, expires_at=args.expires_at, envelope=args.envelope)
        return EXIT_OK, added
    if args.command == "revoke":
        authority.revoke_grant(store, args.grant_id, actor=args.actor)
        return EXIT_OK, {"grant_id": args.grant_id, "revoked": True}
    raise actions.ActionError(f"Unknown command {args.command}")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # The short form is planner-only. Never rewrite an operator command.
    if argv and argv[0].startswith("--") and argv[0] not in {"--", "--help"}:
        argv.insert(0, "run")
    chat = False
    try:
        args = build_parser().parse_args(argv)
        chat = getattr(args, "chat", False)
        code, payload = run_command(args)
    except Exception as exc:  # noqa: BLE001 - keep the selected CLI output format
        if chat:
            from vraptor.investigate.store import RunStoreError
            detail = str(exc) if isinstance(exc, (UsageError, RunStoreError)) else type(exc).__name__
            interaction.progress(f"Cannot continue the investigation. {detail}")
            return EXIT_ERROR
        code, payload = EXIT_ERROR, driver.error_payload(exc)
    finally:
        bind_user_log()
    if not chat:
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return code
