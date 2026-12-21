"""One selective replacement per approved standard client baseline."""
from __future__ import annotations

from dataclasses import asdict

from vraptor.common.hashing import sha256_json
from vraptor.investigate import actions, authority, host_action, planner
from vraptor.investigate.store import now_utc


def validate(store, ctx, preview, origin):
    """Revalidate under the writer lock, including the private one-shot claim."""
    state = store.ledger._read("automation.json")
    key = preview.retry_of or preview.key
    job = state["jobs"][key]
    if (ctx.actor != "native" or key not in state["baseline"] or job.get("retry_grant_id") != preview.grant_id
            or origin["grant_id"] != preview.grant_id or origin["baseline"] != ctx.host_selection
            or job.get("automatic_retry", {}).get("preview_sha256") != sha256_json(asdict(preview))
            or store.run()["goal_revisions"][-1]["revision"] != state["goal_revision"]):
        raise actions.ActionError("The automatic baseline retry is no longer valid")


def plan(cycle, job, receipt):
    """Read the server after a proven block or incomplete review. Never infer failure from analysis."""
    key = job.get("baseline_key", job["key"])
    if key not in cycle.state["baseline"] or not cycle.auto_retry:
        return None
    original = cycle.jobs[key]
    if original.get("automatic_retry") or original.get("manual_retry") or not original.get("retry_grant_id"):
        return None
    result = receipt.get("result") or {}
    blocked = (job["key"] == key and receipt["status"] == "action_failed"
               and receipt.get("error_class") == "NotSubmitted"
               and (receipt.get("recovery") or {}).get("reason") == "failed_prior_flow")
    if not blocked and (receipt["status"] != "completed" or job.get("pinned") or receipt.get("reconciled")
                        or result.get("pending_flow_ids") or result.get("reason") == "foreground_poll_timeout"
                        or result.get("status") == "analysis_pending"):
        return None
    store = cycle.store
    use = store.ledger.use(key) or {}
    intent = store.read_intent(key) or {}
    inputs = original["inputs"]
    grant_id = original["retry_grant_id"]
    digest = actions.input_digest("host_analysis", inputs)
    target = use.get("baseline") or {}
    retry_key = key if blocked else key + "-retry"
    if (use.get("status") != ("released" if blocked else "spent")
            or intent.get("status") != ("not_submitted" if blocked else "completed")
            or use.get("grant_id") != grant_id or use.get("action") != "host_analysis"
            or use.get("input_sha256") != digest or intent.get("input_sha256") != digest
            or target.get("selection_sha256") != inputs["selection_sha256"]
            or (store.read_receipt(key) is None) != blocked):
        return None
    if not blocked and (not use.get("artifact_flows") or result.get("request_id") != target["request_id"]
                        or result.get("client_id") != inputs["client_id"] or store.ledger.use(retry_key)):
        return None
    spec = actions.CATALOGUE["host_analysis"]
    decision = authority.check(store, action=spec.name, tier=spec.tier,
                               target=authority.Target(client_ids=(inputs["client_id"],),
                                                       artifacts=tuple(target["grant_labels"])),
                               replacement_for="" if blocked else key)
    if decision.grant_id != grant_id:
        return None
    ctx = cycle.binding.context(store, actor="native")
    inventory = host_action.check_baseline(ctx, store, inputs, target, automatic=True)
    if any(kind == "unresolved" for _, kind, _ in inventory):
        return None
    if blocked:
        if sha256_json(inventory) != receipt["recovery"].get("inventory_sha256"):
            return None
    elif {label: fid for label, _, fid in inventory} != use["artifact_flows"]:
        # A completed baseline can only replace its own failures. No missing sources.
        return None
    if not any(kind == "failed" for _, kind, _ in inventory):
        return None
    if actions._budget_denial(store, spec, retry_key, inputs):
        cycle.gaps.append(f"{inputs['client_id']} baseline retry blocked by the run budget.")
        return None
    client = actions._scope_client(store, inputs["client_id"])
    preview = host_action.RetryPreview(store.root.name, retry_key, digest, use["at"], grant_id, client.client_id,
                                       client.hostname, target["request_id"], inventory, automatic=True,
                                       retry_of="" if blocked else key)
    return preview


def schedule(cycle, job, receipt):
    try:
        preview = plan(cycle, job, receipt)
    except Exception:
        cycle.gaps.append(f"{job['inputs']['client_id']} could not verify baseline retry eligibility.")
        return False
    if not preview:
        return False
    # The host action just finished. Preserve its continuation if the scheduler
    # ran out of time while checking live flows. Replaying a receipt is read-only.
    try:
        cycle.check()
    except planner._Stop:
        job.pop("status", None)
        raise
    key = preview.retry_of or preview.key
    original = cycle.jobs[key]
    claim = {"key": preview.key, "at": now_utc(), "flow_ids": list(preview.flow_ids),
             "request_id": preview.request_id, "preview_sha256": sha256_json(asdict(preview))}
    original["automatic_retry"] = claim
    if preview.retry_of:
        job["next"] = preview.key
        cycle.jobs[preview.key] = {"key": preview.key, "action": "host_analysis", "inputs": original["inputs"],
                                   "plan": original["plan"], "retry_of": key}
    cycle.handled.discard(preview.key)
    cycle.retries[preview.key] = preview
    # Persist before dispatch. A lost worker must never get a second automatic exception.
    cycle.stage("retrying_baseline")
    with cycle.store.writer():
        cycle.store.append_event("baseline_retry_scheduled", "native",
                                 {**claim, "baseline_key": key, "client_id": preview.client_id,
                                  "grant_id": preview.grant_id, "inventory": preview.inventory})
    return True
