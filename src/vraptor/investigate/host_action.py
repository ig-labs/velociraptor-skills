"""One granted, in-process host workflow over an exact approved selection."""
from __future__ import annotations

import argparse
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from vraptor.analyze import time_scope
from vraptor.collect import requests as collection
from vraptor.common.hashing import sha256_json
from vraptor.results import operation_policy


# Use the same selection fields to plan the request and to call the host command.
SELECTORS = {
    "artifacts": "artifact", "urgent_artifacts": "urgent_artifact", "env": "env",
    "bundle": "bundle", "collection_type": "collection_type", "collection_groups": "collection_group",
    "target_mode": "target_mode", "flow_timeout_seconds": "flow_timeout_seconds",
    "date_after": "date_after", "date_before": "date_before", "mft_path_regex": "mft_path_regex",
    "mft_file_regex": "mft_file_regex", "evtx_ioc_regex": "evtx_ioc_regex",
}


@dataclass(frozen=True)
class RetryPreview:
    """Bind selective retry to one attempt and its exact live inventory."""

    run_id: str
    key: str
    input_sha256: str
    attempt_at: str
    grant_id: str
    client_id: str
    hostname: str
    request_id: str
    # (spec label, disposition, exact flow ID or empty for missing/pending)
    inventory: tuple[tuple[str, str, str], ...] = ()
    automatic: bool = False
    retry_of: str = ""

    @property
    def flow_ids(self):
        return tuple(sorted({fid for _, kind, fid in self.inventory if kind == "failed"}))


def _request(inputs):
    args = argparse.Namespace(**{flag: inputs[k] for k, flag in SELECTORS.items() if k in inputs})
    return collection.build_request_from_args(args)


def _selection(client_id, request):
    from vraptor.investigate import actions

    artifacts = sorted({spec.artifact for spec in request.expected_specs})
    if not artifacts:
        raise actions.ActionError("The host selection has no available artifacts")
    request_id = collection.request_id_for_request(request)
    urgent = sorted(request.urgent_artifacts)
    digest = sha256_json({"client_id": client_id, "request_id": request_id, "urgent": urgent,
                          "specs": collection.serialize_specs(request.expected_specs)})
    return {
        "client_id": client_id, "request_id": request_id, "selection_sha256": digest,
        "artifacts": artifacts, "urgent_artifacts": urgent,
        "grant_labels": [*artifacts, f"selection:{digest}"],
    }


def standard_host_labels(client_id: str, artifact: str) -> list[str]:
    """Grant only the stock, unparameterised single-artifact request, at normal priority."""
    request = collection.build_request(None, [artifact], [])
    if len(request.expected_specs) != 1 or request.urgent_artifacts:
        return []
    spec, = request.expected_specs
    if spec.artifact != artifact or spec.env or spec.urgent or spec.timeout_seconds is not None:
        return []
    return _selection(client_id, request)["grant_labels"]


def host_plan(ctx, store, inputs: dict[str, Any]) -> dict[str, Any]:
    """Resolve the effective artifact identities before asking for any authority."""
    from vraptor.investigate import actions

    actions._validate_schema(actions.CATALOGUE["host_analysis"], inputs)
    scope = actions._validate_analysis(inputs)
    actions._scope_client(store, inputs["client_id"])
    actions._bind_case_root(ctx)
    if not any(inputs.get(k) for k in ("artifacts", "collection_type", "collection_groups", "bundle")):
        raise actions.ActionError("Supply an explicit host selection")
    policy = inputs.get("bundle") or inputs.get("collection_groups")
    if inputs.get("group_review") in ("progress", "specialist") and not policy:
        raise actions.ActionError("Group review requires a bundle or collection groups")
    try:
        request = _request(inputs)
    except (ValueError, RuntimeError) as exc:
        raise actions.ActionError(f"Invalid host selection: {exc}") from exc
    if request.collection_policy:
        with operation_policy(existing_only=True), actions._api(ctx) as api:
            collection.resolve_policy_request_for_api(api, request)
        if request.collection_resolution.get("status") == "blocked":
            raise actions.ActionError("Missing required host sources. Inspect the collection plan.")
    bounds = (store.run().get("workflow") or {}).get("bounds")
    if scope.bounded or bounds:
        from vraptor.artifacts import policy as artifact_policy, profiles

        with time_scope.require_filter(bounds):
            time_scope.resolve_all(request.requested_artifacts, artifact_policy.load_artifact_policy().profiles,
                                   scope, profile_resolver=profiles.resolve_profile)
    plan = _selection(inputs["client_id"], request)
    if inputs.get("selection_sha256", plan["selection_sha256"]) != plan["selection_sha256"]:
        raise actions.ActionError("Host selection changed. Recheck the resolved selection before approval.")
    return plan


def _verify_target(store, api, actual, client, request, plan):
    from vraptor.investigate import actions

    scope = store.run()["scope"]
    if collection.submission_authority(api) != {k: scope[k] for k in ("server_identity", "org_id")}:
        raise actions.ActionError("Connected server or organisation changed before submission")
    if (actual is None or actual.client_id != client.client_id or actual.hostname != client.hostname
            or _selection(actual.client_id, request) != plan):
        raise actions.ActionError("Resolved host or artifacts changed before submission")


AUTO_FAILURES = {"ERROR", "FAILED", "FAILURE", "TIMEOUT", "TIMED_OUT", "TIMED OUT"}


def check_baseline(ctx, store, inputs, plan, *, automatic=False):
    """Rebuild the pinned request, including bundle resolution, without calling ensure."""
    from vraptor.investigate import actions, planner_context

    actions._bind_case_root(ctx)
    client = actions._scope_client(store, inputs["client_id"])
    with operation_policy(existing_only=True), actions._api(ctx) as api:
        actual = collection.get_client_by_id(api, client.client_id)
        request = collection.resolve_policy_request_for_api(api, _request(inputs))
        _verify_target(store, api, actual, client, request, plan)
        if (request.collection_resolution.get("status") == "blocked"
                or plan["selection_sha256"] != inputs["selection_sha256"]):
            raise actions.ActionError("Baseline selection no longer available")
        payload = collection.check_collection(api, store.run()["engagement_id"], client.hostname,
                                              request, client=actual)
    labels = {spec.label for spec in request.expected_specs}
    rows = payload["artifact_flows"]
    if (payload["client_id"] != client.client_id or payload["request_id"] != plan["request_id"]
            or len(rows) != len(labels) or {row["artifact"] for row in rows} != labels):
        raise actions.ActionError("Collection preview does not match the approved request")
    decisions = {"reuse_exact_match": "reusable", "selective_retry_available": "failed",
                 "queue_new_flow": "missing", "reconcile_exact_flow": "unresolved",
                 "reconcile_pending_submission": "unresolved"}
    inventory = []
    for row in rows:
        kind = decisions[row["reuse_decision"]]
        if automatic and kind == "failed" and row["flow_state"].strip().upper() not in AUTO_FAILURES:
            kind = "unresolved"
        flow_id = row["flow_id"]
        if (flow_id or kind in ("failed", "reusable")) and not planner_context._FLOW.fullmatch(flow_id):
            kind, flow_id = "unresolved", ""
        inventory.append((row["artifact"], kind, flow_id))
    return tuple(sorted(inventory))


def argv(ctx, store, inputs):
    from vraptor.investigate import actions

    args = [*actions._case(ctx, store), *actions._connection(ctx, store), "--client-id", inputs["client_id"]]
    for key, flag in SELECTORS.items():
        if key in inputs:
            values = inputs[key] if isinstance(inputs[key], list) else [inputs[key]]
            args.extend(f"--{flag.replace('_', '-')}={value}" for value in values)
    args.extend(actions._analysis_options(inputs))
    if "poll_timeout_seconds" in inputs:
        args += ["--poll-timeout-seconds", str(inputs["poll_timeout_seconds"])]
    return args + ["--no-progress", "--format", "json"]


def _bindings(store, plan):
    """Bind a continuation to the actual native ID set, never a current-host pointer."""
    from vraptor.investigate import actions, planner_context

    client = actions._scope_client(store, plan["client_id"])
    state = planner_context.saved_request_state(store, client.client_id, plan["request_id"])
    request = collection.request_from_state(state, [])
    if ((state.get("queue_progress") or {}).get("status") != "complete"
            or _selection(client.client_id, request) != plan):
        raise actions.ActionError("Saved host request differs from the authorised selection")
    entries = state["artifact_flows"]
    refs = {label: entry.get("flow_id") for label, entry in entries.items()}
    if set(refs) != {spec.label for spec in request.expected_specs} or not all(refs.values()):
        raise actions.ActionError("Host request has incomplete flow bindings")
    return client, request, {
        "flow_ids": sorted(set(refs.values())), "artifact_flows": refs,
        "expected_flow_set": collection.saved_flow_set_digest(state),
        "reuse_decisions": {name: entry.get("reuse_decision") for name, entry in entries.items()},
        "selection_sha256": plan["selection_sha256"],
    }


def _prior_flows(selections, approved, retry_flow_ids, preview=None):
    """Project only approved artifacts and validated native IDs into the failure report."""
    from vraptor.investigate import planner_context

    counts = dict(reusable=0, failed=0, missing=0, unresolved=0)
    blocked = []
    inventory = []
    for label, selection in selections.items():
        prior = selection["blocked_candidate"]
        if (flow := selection["selected_flow"]) is not None:
            kind, flow_id = "reusable", flow.session_id
        elif prior is None:
            kind, flow_id = "missing", ""
        else:
            flow_id = str(prior["flow_id"])
            if not planner_context._FLOW.fullmatch(flow_id):
                flow_id = ""
            retryable = bool(flow_id and selection["retryable_failure"])
            kind = "failed" if retryable else "unresolved"
            blocked.append({"artifact": approved[label].artifact, "flow_id": flow_id, "retryable": retryable})
        counts[kind] += 1
        inventory.append((label, kind, flow_id))
    if counts["unresolved"]:
        reason = "unresolved_prior_flow"
    elif preview and tuple(sorted(inventory)) != preview.inventory:
        # A reused source can turn into an extra write even with identical failed IDs.
        reason = "inventory_changed"
    elif retry_flow_ids and set(retry_flow_ids) != {row["flow_id"] for row in blocked}:
        reason = "retry_selection_changed"
    elif blocked and not retry_flow_ids:
        reason = "failed_prior_flow"
    else:
        return None
    return {"reason": reason, "counts": counts, "blocked": blocked, "inventory_sha256": sha256_json(sorted(inventory))}


def run(ctx, store, inputs):
    """Call the regular host engine once. A changed inventory cannot widen an approved plan."""
    from vraptor.analyze import command
    from vraptor.investigate import actions, authority, host_pool

    plan = ctx.host_selection
    client = actions._scope_client(store, inputs["client_id"])
    approved = {}
    submitted = []
    recovery = {}
    prior = {}

    def guard(api, actual, request):
        _verify_target(store, api, actual, client, request, plan)
        if approved:
            raise actions.ActionError("Host request already admitted")
        approved.update({spec.label: deepcopy(spec) for spec in request.expected_specs})

    def review(selections, before_write):
        if ctx.retry_preview and ctx.retry_preview.automatic:
            for match in selections.values():
                candidate = match["blocked_candidate"]
                if (match["selected_flow"] is None and candidate
                        and str(candidate.get("state", "")).strip().upper() not in AUTO_FAILURES):
                    recovery.update(request_id=plan["request_id"], reason="inventory_changed")
                    raise actions.ActionError("Automatic retry requires a confirmed terminal failure")
        if before_write:
            (label, current), = selections.items()
            candidate = current["blocked_candidate"] or {}
            if (label not in prior or current["selected_flow"] is not None
                    or candidate.get("flow_id") != prior[label]
                    or (candidate and not current["retryable_failure"])):
                recovery.update(request_id=plan["request_id"], reason="inventory_changed",
                                artifact=approved[label].artifact)
                raise actions.ActionError("Exact flow inventory changed before submission. Repeat collect check.")
            return False
        if problem := _prior_flows(selections, approved, ctx.retry_flow_ids, ctx.retry_preview):
            recovery.update(request_id=plan["request_id"], **problem)
            if ctx.retry_flow_ids:
                raise actions.ActionError("Failed flow selection changed or is unresolved. Repeat collect check.")
        prior.update({name: (match["blocked_candidate"] or {}).get("flow_id")
                      for name, match in selections.items() if match["selected_flow"] is None})
        return bool(ctx.retry_flow_ids)

    def meter(actual, spec):
        if reason := host_pool.stop_reason():
            raise actions.ActionError(f"Host submission paused: {reason}")
        # The ledger already reserved this action's use. Re-check revocation,
        # expiry and operator pause before admitting each physical submission.
        grant = store.grants().get(ctx.grant_id, {})
        if store.run()["status"] != "open" or not authority.usable(store, grant, datetime.now(timezone.utc), uses=0):
            raise actions.ActionError("Host submission no longer authorised")
        if actual.client_id != client.client_id or approved.get(spec.label) != spec or spec.label in submitted:
            raise actions.ActionError("Unapproved or duplicate host submission")
        submitted.append(spec.label)

    guard_token = collection.submission_guard.set(guard)
    meter_token = collection.submission_meter.set(meter)
    recovery_token = collection.submission_recovery.set(review)
    try:
        with time_scope.require_filter((store.run().get("workflow") or {}).get("bounds")):
            result = actions._run_command(command.async_main, argv(ctx, store, inputs), existing_only=False)
    except Exception as exc:
        if not submitted:
            failure = actions.NotSubmitted(f"Host workflow failed before submission: {exc}")
            failure.recovery = recovery or None
            raise failure from exc
        raise actions.CommandFailed(f"Host workflow interrupted. Reconcile saved flows: {exc}") from exc
    finally:
        collection.submission_recovery.reset(recovery_token)
        collection.submission_meter.reset(meter_token)
        collection.submission_guard.reset(guard_token)
    summary = actions._host_analysis_summary(result)
    if not approved or any(summary.get(k) != plan[k] for k in ("client_id", "request_id")):
        raise actions.CommandFailed("Host workflow returned an unverified request")
    _, _, bindings = _bindings(store, plan)
    return {**summary, **bindings, "submission_count": len(submitted), "submitted_artifacts": submitted,
            **({"replaced_flow_ids": list(ctx.retry_flow_ids)} if ctx.retry_flow_ids else {})}


def reconcile(ctx, store, inputs, intent):
    """Confirm every saved flow on the original server, then resume as existing-only analysis."""
    from vraptor.investigate import actions

    actions._bind_case_root(ctx)
    use = store.ledger.use(intent["key"]) or {}
    if (use.get("status") not in {"reserved", "spent"} or use.get("action") != "host_analysis"
            or use.get("input_sha256") != actions.input_digest("host_analysis", inputs)):
        return None
    plan = use.get("baseline")
    if not plan or plan.get("client_id") != inputs["client_id"]:
        return None
    client, request, bindings = _bindings(store, plan)
    case_id = store.run()["engagement_id"]
    pending = collection.pending_submission_paths(case_id, client.hostname, client, request)
    if any(path.exists() for path in pending.values()):
        return None
    with actions._api(ctx) as api:
        scope = store.run()["scope"]
        if collection.submission_authority(api) != {k: scope[k] for k in ("server_identity", "org_id")}:
            return None
        payload = collection.status_payload(api, case_id, client.hostname, request_id=plan["request_id"],
                                            client=client, expected_flow_set=bindings["expected_flow_set"])
    collection.validate_flow_set(payload, bindings["expected_flow_set"])
    if (payload.get("client_id") != client.client_id or payload.get("request_id") != plan["request_id"]
            or any(not item.get("effective_argument_validation", {}).get("validated")
                   for item in payload["artifact_flows"])):
        return None
    return {"outcome": "completed", "result": {
        **actions._collection_summary(payload), **bindings, "status": "analysis_pending",
        "review_complete": False, "exit_code": 2, "submission_count": None,
    }}
