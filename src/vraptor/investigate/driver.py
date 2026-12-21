"""One path from the CLI and in-process callers to a run: case binding, connection checks and actions."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from vraptor import __version__
from vraptor import context as engagement_context
from vraptor.investigate import actions, authority, host_action
from vraptor.investigate.store import RunStore, RunStoreError
from vraptor.resources import repository_root
from vraptor.results import operation_policy

DONE = frozenset({"completed", "dry_run"})


@dataclass(frozen=True)
class Binding:
    """An engagement on disk plus the connection overrides an operator passed explicitly."""

    engagement_id: str
    case_root: Path
    server_profile: str | None = None
    api_client: str | None = None
    # Invocation-only operator approval, scoped to one previously released action key.
    retry: tuple[str, tuple[str, ...]] | None = None
    retry_preview: host_action.RetryPreview | None = None
    automatic_retries: tuple[host_action.RetryPreview, ...] = ()

    @classmethod
    def resolve(cls, *, engagement_id: str | None, server_profile: str | None = None,
                case_root: str | None = None, api_client: str | None = None) -> "Binding":
        paths = engagement_context.resolve_case_paths(
            repo_root=repository_root(), engagement_id=engagement_id, server_profile=server_profile,
            case_root=case_root)
        return cls(paths.engagement_id, paths.case_root, server_profile, api_client)

    def open(self, run_id: str) -> RunStore:
        return RunStore.open(self.case_root, self.engagement_id, run_id)

    def connection(self, org_id: str) -> engagement_context.EngagementContext:
        """Validated readiness for this engagement; fails closed like every operator command."""
        return engagement_context.resolve(
            repo_root=repository_root(), engagement_id=self.engagement_id, server_profile=self.server_profile,
            api_client=self.api_client, case_root=str(self.case_root), expected_org_id=org_id)

    def context(self, store: RunStore, *, actor: str) -> actions.Context:
        """Action context for one run. The connection resolves on first use and must match the run's server."""
        from vraptor.collect import requests as collection

        collection.CASE_ROOT = self.case_root
        scope = store.run()["scope"]
        verified: list[engagement_context.EngagementContext] = []

        def selected() -> engagement_context.EngagementContext:
            if not verified:
                from vraptor.api import server_identity_for_path

                try:
                    candidate = self.connection(scope["org_id"])
                    identity = server_identity_for_path(candidate.api_client)
                except Exception as exc:  # noqa: BLE001 - local readiness: nothing has reached the server
                    raise actions.NotSubmitted(f"Connection setup failed before any server call: "
                                               f"{type(exc).__name__}: {exc}") from exc
                if identity != scope["server_identity"]:
                    raise actions.NotSubmitted("The engagement API client points at a different server than this run")
                verified.append(candidate)
            return verified[0]

        def connection(_store: RunStore | None = None) -> dict[str, str]:
            """Verify the run's server, then forward only operator overrides; readiness supplies the rest."""
            selected()
            overrides = (("api_client", self.api_client), ("server_profile", self.server_profile))
            return {key: str(value) for key, value in overrides if value}

        @contextmanager
        def api() -> Iterator[Any]:
            from vraptor.api import VeloApiClient

            with ExitStack() as stack:
                path = Path(selected().api_client)
                try:
                    client = stack.enter_context(VeloApiClient(path, org_id=scope["org_id"]))
                    identity = client.server_identity
                except Exception as exc:  # noqa: BLE001 - the action has sent nothing yet
                    raise actions.NotSubmitted(f"API connection failed before any action request: "
                                               f"{type(exc).__name__}: {exc}") from exc
                if identity != scope["server_identity"]:
                    raise actions.NotSubmitted("Connected server differs from the run's server identity")
                yield client

        return actions.Context(actor=actor, case_root=self.case_root, api_factory=api, connection=connection)


def start(binding: Binding, *, goal: str, client_ids: list[str], hunt_ids: list[str], org_id: str | None,
          actor: str, skill_version: str | None = None, budgets: dict[str, int] | None = None,
          closure_criteria: list[str] | None = None, workflow: dict | None = None) -> RunStore:
    """Create a run whose scope holds exact IDs read from the server, never operator-typed hostnames."""
    from vraptor.api import VeloApiClient, resolve_org_id
    from vraptor.collect import requests as collection
    from vraptor.hunt import operations as hunt_operations

    org = resolve_org_id(org_id)
    selected = binding.connection(org)
    clients = []
    with operation_policy(existing_only=True), VeloApiClient(selected.api_client, org_id=org) as api:
        for client_id in dict.fromkeys(client_ids):
            record = collection.get_client_by_id(api, client_id)
            if record is None:
                raise RunStoreError(f"Client {client_id} is not known to this server")
            clients.append({"client_id": record.client_id, "hostname": record.hostname})
        for hunt_id in dict.fromkeys(hunt_ids):
            if hunt_operations.query_single_hunt(api, hunt_id) is None:
                raise RunStoreError(f"Hunt {hunt_id} is not known to this server")
        scope = {"server_identity": api.server_identity, "org_id": api.org_id, "clients": clients,
                 "hunts": list(dict.fromkeys(hunt_ids))}
    return RunStore.create(binding.case_root, binding.engagement_id, goal=goal, scope=scope, actor=actor,
                           skill_version=skill_version or f"vraptor {__version__}", budgets=budgets,
                           closure_criteria=closure_criteria, workflow=workflow)


@contextmanager
def operation(binding: Binding, *, options: Any = None) -> Iterator[Any]:
    """Borrow the caller's operation record, or open one bound to the engagement's case log.

    Yields the logger this call owns, or ``None`` when an outer command owns the record.
    """
    from vraptor.logging import operations

    if operations.current_session() is not None:
        yield None
        return
    with operations.OperationLogger("investigate.act", options=options) as logger:
        logger.bind_case(binding.case_root, binding.engagement_id)
        yield logger


def act(binding: Binding, store: RunStore, *, action: str, inputs: dict[str, Any], key: str, actor: str,
        lead_id: str | None = None, dry_run: bool = False, log_options: Any = None) -> dict[str, Any]:
    """One action under one operation record: token use, Velociraptor queries and model calls land in it."""
    from vraptor.logging import operations

    with operation(binding, options=log_options) as owned:
        operations.emit("command_context", component="investigate", scope="investigation",
                        scope_id=store.root.name)
        ctx = binding.context(store, actor=actor)
        if binding.retry and binding.retry[0] == key and action == "host_analysis" and actor == "native":
            ctx.retry_flow_ids = binding.retry[1]
            ctx.retry_preview = binding.retry_preview
        elif action == "host_analysis" and actor == "native":
            for preview in binding.automatic_retries:
                if preview.key == key:
                    ctx.retry_preview, ctx.retry_flow_ids = preview, preview.flow_ids
                    break
        receipt = actions.execute(store, action, inputs, key=key, ctx=ctx,
                                  lead_id=lead_id, dry_run=dry_run)
        if owned is not None:
            done = receipt.get("status") in DONE
            owned.finalize(status="complete" if done else "failed", exit_code=0 if done else 2)
        return receipt


def grant(store: RunStore, **kwargs: Any) -> dict[str, Any]:
    return authority.add_grant(store, **kwargs)


def error_payload(exc: BaseException) -> dict[str, Any]:
    """The one error shape both surfaces return."""
    return {"status": "error", "error_class": type(exc).__name__, "message": str(exc)[:2000]}
