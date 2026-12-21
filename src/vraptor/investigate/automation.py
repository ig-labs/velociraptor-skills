"""Native host workflow. Initiation covers standard work. Escalation requires an exact operator grant."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from time import monotonic, sleep, time
from uuid import uuid4

from vraptor.common import atomic_io
from vraptor.investigate import actions, authority, baseline_retry, driver, host_action, interaction, planner, views
from vraptor.investigate.store import RunStore, RunStoreError, now_utc
from vraptor.results import operation_policy

_TRANSFER = (
    "Which processes ran and under which account?",
    "What data was successfully accessed?",
    "Was data staged or archived?",
    "What ties the data to a completed transfer, its direction, destination and byte count?",
)
_ANALYSIS = {"host_analysis", "analyze_request", "analyze_flow"}


def requested(args):
    return any((args.auto, args.baseline, args.require, args.playbook, args.time_after is not None,
                args.time_before is not None, args.time_field))


def options(args):
    if not requested(args):
        if getattr(args, "no_auto_retry", False):
            raise ValueError("--no-auto-retry requires host automation")
        return None
    from vraptor.analyze.time_scope import from_args

    if not (args.auto or args.baseline):
        raise ValueError("Use --auto or --baseline to enable host automation")
    if not args.client_ids or args.hunt_ids:
        raise ValueError("Host automation needs exact --client IDs, with no hunts")
    if not args.goal.strip() or len(args.goal) > 2000 or any(not q.strip() or len(q) > 2000 for q in args.require):
        raise ValueError("Supply a goal and non-empty questions of at most 2000 characters each")
    baseline = args.baseline or ("existing" if args.max_remote_actions == 0 else "triage")
    if (baseline == "existing" and args.max_remote_actions) or (
            baseline != "existing" and args.max_remote_actions == 0):
        raise ValueError("Use --baseline existing with a zero remote budget")
    scope = from_args(args)
    bounds = {"time_after": scope.after, "time_before": scope.before, "time_fields": list(scope.requested_roles)}
    required = list(_TRANSFER) if args.playbook else []
    return {"baseline": baseline, "required": list(dict.fromkeys([*required, *args.require])),
            "auto_retry": baseline != "existing" and not getattr(args, "no_auto_retry", False),
            "bounds": {k: v for k, v in bounds.items() if v}}


def _state(store):
    return store.ledger._read("automation.json")


def _save(store, progress):
    # Only the driver holding the per-run key writes this file. No case-writable
    # file can replace a queued action, relax its bounds or manufacture a grant.
    atomic_io.write_json_atomic(store.ledger.root / "automation.json", progress, sort_keys=True)


def _job(name, inputs, *, generation=0):
    digest = actions.input_digest(name, inputs)
    return {"key": f"auto-{name}-{digest[:32]}-{generation}", "action": name, "inputs": inputs}


def _plan(binding, store, inputs):
    ctx = binding.context(store, actor="native")
    with operation_policy(existing_only=True):
        plan = actions.host_plan(ctx, store, inputs)
    job = _job("host_analysis", dict(inputs, selection_sha256=plan["selection_sha256"]))
    return {**job, "plan": {k: plan[k] for k in ("artifacts", "urgent_artifacts", "grant_labels", "selection_sha256")}}


def _initialize(binding, store):
    run = store.run()
    goal = run["goal_revisions"][-1]
    policy = run["workflow"]
    progress = _state(store)
    if not progress:
        progress = {"goal_revision": goal["revision"], "goal": goal["text"], "jobs": {},
                    "baseline": [], "errors": {}, "stage": "resolving", "passes": 0}
    if (progress["goal_revision"], progress["goal"]) != (goal["revision"], goal["text"]):
        raise RunStoreError("The goal changed. Review the original scope before starting another automated run.")
    baseline = policy["baseline"]
    if baseline != "existing":
        planned = {progress["jobs"][key]["inputs"]["client_id"] for key in progress["baseline"]}
        for client in run["scope"]["clients"]:
            cid = client["client_id"]
            if cid in planned:
                continue
            name = "bundle" if baseline.startswith("ir-") else "collection_type"
            inputs = {"client_id": cid, name: baseline, "question": goal["text"],
                      "task_mode": "host-forensics", "response_depth": "standard", **policy["bounds"]}
            try:
                job = _plan(binding, store, inputs)
            except Exception as exc:
                progress["errors"][cid] = type(exc).__name__
            else:
                progress["errors"].pop(cid, None)
                progress["jobs"][job["key"]] = job
                progress["baseline"].append(job["key"])
    if progress["stage"] == "resolving":
        progress["stage"] = "planned"
    _save(store, progress)
    return progress


def prepare_baseline(binding, store):
    with store.key_lock("deepagents-driver") as held:
        if held:
            state = _initialize(binding, store)
            if state["baseline"] and not state.get("approval_started"):
                state["approval_started"] = True
                _save(store, state)
                _approve_standard(store, state)


def _granted(store, job):
    return authority.check(store, action="host_analysis", tier="bounded_remote",
                           target=authority.Target(client_ids=(job["inputs"]["client_id"],),
                                                   artifacts=tuple(job["plan"]["grant_labels"])))


def approve(store, pending_key, granted_by, expires_at):
    """Pin operator approval to the preview, never a newly resolved or model-supplied selection."""
    with store.writer():
        state = _state(store)
        run = store.run()
        if not state or run["status"] != "open" or not run.get("workflow") or run["budgets"].get("max_remote_actions") == 0:
            raise RunStoreError("No open automated collection plan is eligible")
        if run["goal_revisions"][-1]["revision"] != state["goal_revision"]:
            raise RunStoreError("The goal changed after planning")
        keys = state["baseline"] if pending_key is None else [pending_key]
        if not keys or (pending_key is not None and pending_key in state["baseline"]):
            raise RunStoreError("Select --baseline for the baseline or --pending-key for a proposed follow-up")
        grants = []
        for key in keys:
            job = state["jobs"].get(key)
            if not job or job["action"] != "host_analysis" or job.get("retry_of"):
                raise RunStoreError("No such proposed host collection")
            use = store.ledger.use(key)
            if store.read_receipt(key) or (use and use["status"] != "released") or _granted(store, job).allowed:
                continue
            grants.append(driver.grant(store, tier="bounded_remote", actions=["host_analysis"],
                                       client_ids=[job["inputs"]["client_id"]], artifacts=job["plan"]["grant_labels"],
                                       max_uses=1, granted_by=granted_by, expires_at=expires_at, envelope=True))
        return {"run_id": store.root.name, "grants": grants}


def _approve_standard(store, state):
    """Only at explicit CLI initiation. Pin exact low/medium selections so resume cannot expand them."""
    from vraptor.collect import catalog
    from vraptor.resources import resource_root

    policy = store.run()["workflow"]
    mode = "mapped-disk" if policy["baseline"] == "ir-standard-disk" else "live"
    jobs = [state["jobs"][key] for key in state["baseline"]]
    slots = sum(len(job["plan"]["artifacts"]) + 8 for job in jobs)
    if catalog.COLLECTION_POLICY_PATH.resolve() != (resource_root() / "collection-groups.json").resolve():
        state["approval_reason"] = "custom_policy"
    elif state["errors"] or slots > 256:
        state["approval_reason"] = "incomplete_plan" if state["errors"] else "large_collection"
    else:
        stock = catalog.load_collection_policy()
        allowed = set()
        denied = {name.split("[")[0] for name in stock["prohibited_baseline_artifacts"]}
        for group in stock["groups"].values():
            for item in group["artifacts"]:
                if mode in item["applicability"]:
                    pool = allowed if item["cost"] in {"low", "medium"} else denied
                    pool.update(item["alternatives"])
        allowed -= denied
        state["approval_reason"] = "standard"
        for job in jobs:
            if not set(job["plan"]["artifacts"]) <= allowed:
                state["approval_reason"] = "nonstandard_source"
                continue
            client = job["inputs"]["client_id"]
            baseline = job["plan"]["grant_labels"]
            followups = []
            for artifact in sorted(allowed):
                # Only unparameterised, normal-priority single-source follow-ups.
                followups.extend(actions.standard_host_labels(client, artifact))
            for labels, uses in ((baseline, 1), (followups, 8)):
                if labels:
                    grant = driver.grant(store, tier="bounded_remote", actions=["host_analysis"], client_ids=[client],
                                         artifacts=labels, max_uses=uses, granted_by="operator", envelope=True)
                    if uses == 1 and policy.get("auto_retry"):
                        job["retry_grant_id"] = grant["grant_id"]
    _save(store, state)


def summary(store, *, report=False):
    state = _state(store)
    output = {k: state[k] for k in ("stage", "passes", "errors", "approval_reason", "updated_at",
                                    "latest", "active", "progress") if k in state}
    output["pending_reviews"] = [
        {"key": key, "status": job.get("status", "scheduled"), "client_id": job["inputs"]["client_id"],
         "request_id": job["inputs"].get("request_id"), "ready_at_epoch": job.get("ready_at"),
         "error_class": job.get("error_class")}
        for key, job in state.get("jobs", {}).items() if job.get("status") != "completed" and "plan" not in job]
    output["plans"] = [
        {"key": key, "baseline": key in state["baseline"], "inputs": job["inputs"],
         "artifacts": job["plan"]["artifacts"], "urgent_artifacts": job["plan"]["urgent_artifacts"],
         **{k: job[k] for k in ("error_class", "recovery", "automatic_retry", "retry_of") if k in job},
         "status": job.get("status", "planned")}
        for key, job in state.get("jobs", {}).items() if "plan" in job]
    if report and state.get("latest"):
        data = (store.root / state["latest"]["file"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != state["latest"]["sha256"]:
            raise RunStoreError("Saved assessment digest mismatch")
        output["assessment"] = json.loads(data)
    return output


class RetryUnavailable(RunStoreError):
    """An operator-safe explanation for declining a retry before dispatch."""


def _retry_candidate(store, state):
    candidates = [state["jobs"][key] for key in state.get("baseline", [])
                  if state["jobs"][key].get("error_class") == "NotSubmitted"]
    if len(candidates) != 1:
        raise RetryUnavailable("Selective retry needs one unambiguous failed automated baseline.")
    job, = candidates
    key = job["key"]
    use = store.ledger.use(key) or {}
    intent = store.read_intent(key) or {}
    digest = actions.input_digest("host_analysis", job["inputs"])
    grant = _granted(store, job)
    if (job["status"] != "action_failed" or job["action"] != "host_analysis"
            or use.get("status") != "released" or use.get("action") != "host_analysis"
            or use.get("input_sha256") != digest or intent.get("input_sha256") != digest
            or intent.get("status") != "not_submitted" or store.read_receipt(key) is not None
            or not grant.allowed):
        raise RetryUnavailable("The baseline must be authorised and confirmed unsubmitted before selective retry.")
    return job, use, grant.grant_id


def _console_target(store, state, job, use, grant_id):
    run = store.run()
    goal = run["goal_revisions"][-1]
    if (run["status"] != "open" or state.get("stage") != "action_failed"
            or (run.get("workflow") or {}).get("baseline") in (None, "existing")
            or (goal["revision"], goal["text"]) != (state["goal_revision"], state["goal"])
            or not use.get("baseline") or not use.get("at")):
        raise RetryUnavailable("No open failed baseline with a verified original selection. Check /status.")
    if use.get("grant_id") != grant_id:
        raise RetryUnavailable("The original baseline grant changed. Review the current permissions with /status.")
    if views.status(store)["pending_intents"]:
        raise RetryUnavailable("Reconcile pending submissions before retrying. Check /status.")
    if actions._budget_denial(store, actions.CATALOGUE["host_analysis"], job["key"], job["inputs"]):
        raise RetryUnavailable("The run has no remaining budget for this action.")
    client = actions._scope_client(store, job["inputs"]["client_id"])
    return host_action.RetryPreview(run_id=store.root.name, key=job["key"], input_sha256=use["input_sha256"],
                                    attempt_at=use["at"], grant_id=grant_id, client_id=client.client_id,
                                    hostname=client.hostname, request_id=use["baseline"]["request_id"])


def preview_retry(binding, store):
    """Read current Velociraptor state without reserving a use or holding a lock at the prompt."""
    with store.key_lock("deepagents-driver") as held:
        if not held:
            raise RetryUnavailable("Another driver is active. Try /status.")
        with store.writer():
            state = _state(store)
            job, use, grant_id = _retry_candidate(store, state)
            target = _console_target(store, state, job, use, grant_id)
        ctx = binding.context(store, actor="operator")
        inventory = host_action.check_baseline(ctx, store, job["inputs"], use["baseline"])
    return replace(target, inventory=inventory)


def _approve_retry(binding, store, state, flow_ids, preview=None):
    """One operator exception for the original key. A resume never inherits this permission."""
    from vraptor.investigate import planner_context

    if not flow_ids or len(set(flow_ids)) != len(flow_ids) or not all(planner_context._FLOW.fullmatch(f) for f in flow_ids):
        raise RunStoreError("Supply distinct native flow IDs from collect check")
    with store.writer():
        job, use, grant_id = _retry_candidate(store, state)
        event = {"key": job["key"], "client_id": job["inputs"]["client_id"], "flow_ids": list(flow_ids),
                 "input_sha256": use["input_sha256"]}
        if preview:
            target = _console_target(store, state, job, use, grant_id)
            if (target != replace(preview, inventory=()) or flow_ids != preview.flow_ids
                    or any(kind == "unresolved" for _, kind, _ in preview.inventory)):
                raise RetryUnavailable("The baseline changed. Use /retry for a fresh preview.")
            event.update(source="console", request_id=preview.request_id, grant_id=grant_id,
                         attempt_at=preview.attempt_at, inventory=preview.inventory)
        store.append_event("flow_retry_approved", "operator", event)
        job["manual_retry"] = True
        _save(store, state)
    return replace(binding, retry=(job["key"], flow_ids), retry_preview=preview)


def _pending(job, handled):
    # A confirmed non-submission can be checked once on each explicit resume,
    # including after several blocked attempts. Never loop retries in one drive.
    if job.get("retry_of") and job.get("status") == "action_failed":
        return False
    if job.get("status") == "action_failed" and job.get("error_class") != "NotSubmitted":
        return job["key"] not in handled and job.get("failures", 0) < 2
    return job["key"] not in handled and job.get("status") != "completed"


def _continuation(job, receipt):
    """A completed *action* can leave flows or synthesis outstanding. Never resubmit them."""
    result = receipt.get("result") or {}
    if not result.get("request_id") or job["inputs"].get("plan_only"):
        return None
    pending = result.get("pending_flow_ids") or result.get("reason") == "foreground_poll_timeout"
    failed = result.get("failed_stages") or result.get("status") == "failed"
    if not (pending or failed or result.get("status") == "analysis_pending"):
        return None
    if not (job["inputs"].get("expected_flow_set") or result.get("expected_flow_set")):
        return None
    if failed and not pending and job.get("repaired"):
        return None
    inputs = {k: v for k, v in job["inputs"].items()
              if k in actions.ANALYSIS_OPTIONS or k in {"expected_flow_set", "group_review"}}
    inputs.update(request_id=result["request_id"], client_id=job["inputs"]["client_id"], poll_timeout_seconds=60)
    if result.get("expected_flow_set"):
        inputs["expected_flow_set"] = result["expected_flow_set"]
    if failed and not pending:
        inputs["retry_failed"] = True
    attempt = job.get("attempt", 0) + 1
    delay = max(1, int(result.get("next_check_in_seconds") or 30)) if pending else 0
    return {**_job("analyze_request", inputs, generation=attempt), "attempt": attempt,
            "repaired": bool(inputs.get("retry_failed") or job.get("repaired")), "ready_at": time() + delay}


class Cycle:
    """A single writer schedules host work. Bounded planner sessions share this durable state."""

    def __init__(self, binding, store, state, workers, deadline, console=None):
        self.binding, self.store, self.state = binding, store, state
        self.workers, self.deadline = workers, deadline
        self.console = console
        self.policy = store.run()["workflow"]
        self.jobs = state["jobs"]
        self.steps = []
        self.turns = 0
        self.assessment = ""
        self.proposal = None
        self.gaps = []
        self.revision = state["goal_revision"]
        self.questions = [state["goal"], *self.policy["required"]]
        self.handled = set()
        self.auto_retry = bool(self.policy.get("auto_retry"))
        self.retries = {}
        self.interactive = False
        self.waiting = ()

    def stage(self, name, active=()):
        self.state.update(stage=name, active=list(active), updated_at=now_utc())
        _save(self.store, self.state)

    def check(self):
        run = self.store.run()
        if run["status"] != "open":
            raise planner._Stop("run_" + run["status"])
        if run["goal_revisions"][-1]["revision"] != self.revision:
            raise planner._Stop("goal_changed")
        if monotonic() >= self.deadline:
            raise planner._Stop("time_limit")

    def dispatch_batch(self, jobs):
        from vraptor.investigate.coverage import pin_review
        from vraptor.investigate.host_pool import execute_hosts

        self.check()
        self.stage("host_analysis", [job["key"] for job in jobs])
        if self.console or self.interactive:
            from vraptor.investigate import console_output
            for job in jobs:
                if retry := self.retries.get(job["key"]):
                    interaction.progress(f"{retry.client_id}  |  Automatic baseline retry 1/1"
                                         f"  |  Failed flows {', '.join(retry.flow_ids)}")
            console_output.show_batch(jobs)
        # Keep the terminal in the parent while a host redirects process-wide output.
        options = {"on_wait": self.console.while_working} if self.console and self.console.live else {}
        if self.console or self.interactive:
            options["live_progress"] = True
        previews = tuple(self.retries.pop(j["key"]) for j in jobs if j["key"] in self.retries)
        binding = replace(self.binding, automatic_retries=previews) if previews else self.binding
        results = execute_hosts(binding, self.store, jobs, workers=self.workers, deadline=self.deadline, **options)
        for job, receipt in zip(jobs, results, strict=True):
            key = job["key"]
            self.handled.add(key)
            status = job["status"] = receipt["status"]
            step = {k: receipt[k] for k in ("action", "key", "status", "error_class", "replayed", "recovery")
                    if k in receipt}
            step.update(client_id=job["inputs"]["client_id"])
            if status == "completed":
                job["pinned"] = pin_review(self.store, receipt)
                result = receipt["result"]
                step["result"] = planner._summary(result)
                job["request_id"] = result.get("request_id")
            if status == "action_failed":
                job["failures"] = job.get("failures", 0) + 1
            for field in ("error_class", "recovery"):
                if field in step:
                    job[field] = step[field]
                else:
                    job.pop(field, None)
            self.steps.append(step)
            if baseline_retry.schedule(self, job, receipt):
                step["automatic_retry"] = True
            elif status == "completed" and (followup := _continuation(job, receipt)):
                if key in self.state["baseline"] or job.get("baseline_key"):
                    followup["baseline_key"] = job.get("baseline_key", key)
                job["next"] = followup["key"]
                self.jobs.setdefault(followup["key"], followup)
        self.stage("reviewing")
        if self.console or self.interactive:
            console_output.show_batch(jobs, results)
        return results

    def drain(self):
        """Resume confirmed work before spending a planner turn. Existing-only polling is event driven."""
        while True:
            self.check()
            pending = [j for j in self.jobs.values() if _pending(j, self.handled)]
            if not pending:
                break
            now = time()
            ready = [job for job in pending if job.get("ready_at", 0) <= now]
            if not ready:
                keys = tuple(j["key"] for j in pending)
                if self.waiting != keys:
                    self.waiting = keys
                    self.stage("waiting_for_flows", keys)
                    if self.interactive:
                        interaction.progress(f"Waiting for {len(keys)} saved requests. No new collections scheduled.")
                if self.console:
                    self.console.poll()
                wait = min(j["ready_at"] for j in pending) - now
                interval = 0.25 if self.console and self.console.live else 30
                sleep(min(interval, wait, max(0, self.deadline - monotonic())))
                continue
            self.waiting = ()
            for job in ready:
                if (job.get("retry_of") and job["key"] not in self.retries
                        and (self.store.ledger.use(job["key"]) or {}).get("status") not in ("spent", "reserved")):
                    job.update(status="action_failed", error_class="RetryInterrupted")
                    self.handled.add(job["key"])
            if batch := [j for j in ready if j["key"] not in self.handled]:
                self.dispatch_batch(batch)
            if self.console:
                self.console.poll()
        active = [job.get("status") for job in self.jobs.values()]
        for reason in ("interrupted", "time_limit", "in_progress", "budget_exhausted"):
            if reason in active:
                raise planner._Stop(reason)
        for job in self.jobs.values():
            if recovery := job.get("recovery"):
                self.gaps.append(f"{job['inputs']['client_id']} request {recovery['request_id']} blocked "
                                 f"({recovery['reason']}). Review collect check before any replacement.")
        if self.state["errors"] or any(j.get("status") == "action_failed" and not j.get("recovery")
                                       for j in self.jobs.values()):
            self.gaps.append("Host work failed. Inspect the affected client and resume after recovery.")

    def reviews(self):
        from vraptor.investigate.coverage import check_review

        selected = {}
        for key, job in self.jobs.items():
            if job.get("next") or job.get("status") != "completed" or job["inputs"].get("plan_only"):
                continue
            review = check_review(self.store, self.store.read_receipt(key) or {}, pinned=job.get("pinned"))
            if review["verified"] and not job.get("pinned"):
                review["verified"] = False
                review["reasons"].append("checkpoint_not_pinned")
            if review["client_id"] != job["inputs"]["client_id"]:
                review["verified"] = False
                review["reasons"].append("client_mismatch")
            review["report_read"] = bool(job.get("read"))
            selected[key] = review
        return selected

    def context(self, reviews):
        """Bound the planner projection independently of the console totals."""
        return {"questions": self.questions, "bounds": self.policy["bounds"], "gaps": self.gaps[-5:],
                "previous_partial": self.state.get("previous", ""),
                "reviews": {k: {field: r[field] for field in ("client_id", "request_id", "verified", "reasons",
                                                              "report_read")}
                            for k, r in list(reviews.items())[-40:]},
                "parked": [j["key"] for j in self.jobs.values() if j.get("status") != "completed"][:20]}

    def evaluate(self, proposal):
        """The planner proposes conclusions. The runtime establishes eligibility for review only."""
        status = views.status(self.store)
        if status["status"] != "open" or status["goal_revision"] != self.revision:
            return "Run state or goal has changed."
        if status["pending_intents"] or status["open_questions"] or self.state["errors"]:
            return "Resolve outstanding authority, clarification, submission and host errors."
        if any(lead["status"] != "closed" for lead in status["leads"]):
            return "Resolve outstanding leads and their contradictions."
        if any(job.get("status") != "completed" for job in self.jobs.values()):
            return "There is unfinished host work."
        answers = proposal["answers"]
        if sorted(a["index"] for a in answers) != list(range(len(self.questions))):
            return "Answer each required question exactly once using zero-based indices."
        if (proposal["contradictions"] or not proposal["assessment"].strip()
                or any(a["disposition"] not in {"supported", "refuted"} or not a["answer"].strip()
                       for a in answers)):
            return "Resolve contradictory evidence, unsupported conclusions and empty answers."
        reviews = self.reviews()
        cited = {k for answer in answers for k in answer["keys"]}
        if not cited or any(not reviews.get(k, {}).get("verified") for k in cited):
            return "Each answer needs verified review keys. An incomplete review cannot substantiate an answer."
        if any(not self.jobs[k].get("read") for k in cited):
            return "Read each cited review with render_report before proposing an assessment."
        if any(not r["verified"] for r in reviews.values()):
            return "Baseline or follow-up coverage is incomplete. Record the gaps."
        if {reviews[k]["client_id"] for k in cited if reviews[k]["coverage"]["reviewed_rows"]} != {
                c["client_id"] for c in status["scope"]["clients"]}:
            return "Substantive evidence is required for each scoped host."
        if any(not any(reviews[k]["coverage"]["reviewed_rows"] for k in a["keys"]) for a in answers):
            return "Empty sources alone cannot substantiate an answer."
        self.proposal = proposal
        self.assessment = proposal["assessment"]
        return None


_GOAL = actions._object({
    "assessment": actions.TEXT,
    "answers": {"type": "array", "minItems": 1, "items": actions._object({
        "index": {"type": "integer", "minimum": 0},
        "disposition": {"type": "string", "enum": ["supported", "refuted", "unresolved"]},
        "answer": actions.TEXT,
        "keys": {"type": "array", "minItems": 1, "items": actions.TEXT, "uniqueItems": True},
    }, ["index", "answer", "keys", "disposition"])},
    "contradictions": {"type": "array", "items": actions.TEXT},
}, ["assessment", "answers", "contradictions"])


class GoalSession(planner._Session):
    """Expose only host operations. Evaluation can stop planning, never close a case."""

    names = ("record_lead", "update_lead", "open_question", "request_inventory", "render_report",
             "check_collection", "collection_status", "analyze_request", "analyze_flow", "host_analysis",
             "evaluate_goal")
    instruction = planner.PROMPT + """
The baseline is already scheduled. Continue pursuing every objective.questions entry, starting at
index 0. Use reports and existing evidence first. For a new lead use host_analysis with one exact
artifact and a question. Continue independent work if another host is parked. Do not collect again
to answer a new question about the same acquisition. Review reports before citing their keys.
Check competing explanations. When every question is answered call evaluate_goal with the assessment,
one answer and disposition (supported, refuted or unresolved) per zero-based index, verified analysis receipt
keys, and any unresolved contradictions. Missing telemetry requires the unresolved disposition.
Cite exact evidence and UTC times. A prepared, empty or incomplete result alone cannot exclude activity.
If a useful check remains, perform it now. Only return free text for a partial assessment, stating
the unresolved questions, sources exhausted and exact evidence needed to continue."""

    def __init__(self, cycle, max_steps, interactive):
        super().__init__(cycle.binding, cycle.store, max_steps, views.status(cycle.store)["last_event_seq"],
                         interactive, console=cycle.console)
        self.cycle = cycle

    def model_tools(self):
        from langchain_core.tools import StructuredTool

        def evaluate(**inputs):
            return self.dispatch("evaluate_goal", inputs)

        return [planner._tool(self, n) for n in self.names if n != "evaluate_goal"] + [
            StructuredTool.from_function(evaluate, name="evaluate_goal", args_schema=_GOAL,
                                         description="Submit supported answers for evidence and coverage checks.")]

    def blocked(self, state):
        self.cycle.check()
        return None

    def clarify(self, question_id):
        if self.interactive:
            return super().clarify(question_id)
        return {"pending": question_id, "instruction": "Park this lead and continue independent work."}

    def available(self, state, name):
        if name == "evaluate_goal":
            return True
        # The host worker checks unresolved intents under the matching host lock.
        return planner._fits_budget(state, name)

    def report_excerpt(self, result, inputs):
        from vraptor.investigate import planner_context

        excerpt = super().report_excerpt(result, inputs)
        if excerpt:
            manifest = json.loads(planner_context._read(Path(result["manifest"]), result["manifest_sha256"]))
            for job in self.cycle.jobs.values():
                if (job["inputs"]["client_id"] == inputs["client_id"]
                        and job.get("request_id") == inputs["request_id"]
                        and job.get("pinned") == manifest.get("checkpoint_sha256")):
                    job["read"] = True
            self.cycle.stage("planning")
        return excerpt

    def dispatch(self, name, inputs):
        import jsonschema
        from vraptor.investigate import planner_context

        self.cycle.check()
        if name not in self.names or planner.OPERATOR_OPTIONS.intersection(inputs):
            raise planner._Stop("invalid_tool")
        if name == "evaluate_goal":
            try:
                jsonschema.Draft202012Validator(_GOAL).validate(inputs)
            except jsonschema.ValidationError:
                return self.reject(name, "Use one indexed answer with verified review keys per required question.")
            if reason := self.cycle.evaluate(inputs):
                return self.reject(name, reason)
            raise planner._Stop("awaiting_review")
        if not self.available(views.status(self.store), name):
            raise planner._Stop("budget_exhausted")
        if name == "render_report":
            if not planner_context.report_ready(self.store, inputs):
                return self.reject(name, "Report unavailable. Check request_inventory and analyse existing evidence.")
        if name not in _ANALYSIS:
            return super().dispatch(name, inputs)
        options = dict(inputs)
        if self.cycle.policy["bounds"]:
            for field in ("time_after", "time_before", "time_fields"):
                options.pop(field, None)
            options.update(self.cycle.policy["bounds"])
        options.setdefault("question", self.cycle.state["goal"])
        try:
            if name == "analyze_request":
                from vraptor.collect import requests as collection
                state = planner_context.saved_request_state(self.store, options["client_id"], options["request_id"])
                options["expected_flow_set"] = collection.saved_flow_set_digest(state)
            actions._validate_schema(actions.CATALOGUE[name], options)
            actions._scope_client(self.store, options["client_id"])
            job = _plan(self.binding, self.store, options) if name == "host_analysis" else _job(name, options)
        except (ValueError, RuntimeError, KeyError, OSError) as exc:
            return self.reject(name, f"Invalid scope or unavailable source ({type(exc).__name__}).")
        if name == "host_analysis":
            for other in self.cycle.jobs.values():
                if other.get("plan", {}).get("selection_sha256") == job["plan"]["selection_sha256"]:
                    return self.reject(name, "Selection already requested. Check its receipt and analyse saved flows.")
        key = job["key"]
        if key in self.cycle.jobs:
            return self.reject(name, "Already attempted. Use the saved receipt or choose a distinct evidence source.")
        self.cycle.jobs[key] = job
        receipt, = self.cycle.dispatch_batch([job])
        self.steps.append(self.cycle.steps[-1])
        if job.get("next"):
            raise planner._Stop("pending_analysis")
        return planner._bounded({"key": key, "status": receipt["status"],
                                 "result": planner._summary(receipt.get("result") or {})}, 6000)

    def reject(self, name, reason):
        self.steps.append({"action": name, "status": "rejected", "reason": reason})
        self.cycle.gaps.append(reason)
        return reason


def _blocked(cycle, state):
    """A parked lead does not suppress unrelated eligible host work."""
    if state["pending_intents"]:
        return "reconcile_required"
    for kind in ("authorization", "clarification"):
        if any(q["kind"] == kind for q in state["open_questions"]):
            return kind + "_required"
    if cycle.state["errors"] or any(j.get("status") == "action_failed" for j in cycle.jobs.values()):
        return "action_failed"
    return None


def _publish(cycle, status, error=None):
    store = cycle.store
    reviews = cycle.reviews()
    with store.writer():
        state = views.status(store)
        if status == "awaiting_review":
            if reason := cycle.evaluate(cycle.proposal):
                cycle.gaps.append(reason)
                status = "incomplete"
        targets = {c["client_id"] for c in state["scope"]["clients"]}
        gaps = {r["client_id"] for r in reviews.values() if not r["verified"]} | set(cycle.state["errors"])
        gaps.update(j["inputs"]["client_id"] for j in cycle.jobs.values() if j.get("status") != "completed")
        good = {r["client_id"] for r in reviews.values() if r["verified"]} - gaps
        counts = {"verified_hosts": len(good & targets), "hosts_with_gaps": len(gaps & targets),
                  "unreviewed_hosts": len(targets - gaps - good), "target_hosts": len(targets)}
        cycle.state["progress"] = counts
        revision = uuid4().hex
        report = {"run_id": store.root.name, "goal": cycle.state["goal"], "goal_revision": cycle.revision,
                  "scope": state["scope"], "questions": cycle.questions, "status": status, "at": now_utc(),
                  "goal_satisfied": status == "awaiting_review", "assessment": cycle.assessment,
                  "answers": (cycle.proposal or {}).get("answers", []), "reviews": reviews,
                  "gaps": list(dict.fromkeys(cycle.gaps)), "errors": cycle.state["errors"],
                  "open_questions": state["open_questions"], "pending_intents": state["pending_intents"],
                  "lead_status": state["leads"], "usage": state["usage"], "progress": counts,
                  "last_event_seq": state["last_event_seq"], "error_class": error,
                  "actions": [{k: job[k] for k in ("key", "action", "request_id", "status", "error_class",
                                                   "recovery", "next", "automatic_retry", "retry_of")
                               if k in job} for job in cycle.jobs.values()]}
        name = f"assessment-{revision}.json"
        path = store.root / name
        atomic_io.write_json_atomic(path, report, sort_keys=True)
        cycle.state["latest"] = {"file": name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        cycle.stage(status)
    return {**report, "harness": "native", "steps": cycle.steps, "model_turns": cycle.turns,
            "assessment_file": str(path), "assessment_sha256": cycle.state["latest"]["sha256"]}


def _run(cycle, profile, max_steps, interactive):
    store = cycle.store
    model = None
    idle = 0
    while True:
        cycle.drain()
        state = views.status(store)
        if cycle.console and not state["pending_intents"]:
            for q in state["open_questions"]:
                if q["kind"] == "clarification":
                    GoalSession(cycle, max_steps, interactive).clarify(q["question_id"])
                    cycle.check()
                    state = views.status(store)
        if blocked := _blocked(cycle, state):
            if not any(j.get("status") == "completed" for j in cycle.jobs.values()):
                return blocked
        if state["usage"]["actions"] >= state["budgets"].get("max_actions", 96):
            return "budget_exhausted"
        if state["usage"].get("model_tokens_remaining") == 0:
            return "budget_exhausted"
        if model is None:
            model = planner.for_run(profile, state, cycle.console)
        cycle.state["passes"] += 1
        cycle.stage("planning")
        session = GoalSession(cycle, max_steps, interactive)
        reviews = cycle.reviews()
        objective = cycle.context(reviews)
        context = planner._context(store, state, max_steps, objective=objective,
                                   previous_reply=cycle.console.previous_reply if cycle.console else "")
        if interactive:
            from vraptor.investigate import console_output
            console_output.show_review(state, reviews, cycle.state["passes"])
        del reviews  # Release coverage and references before the model turn.
        try:
            cycle.assessment = planner._invoke(session, model, context)
        except planner._Stop as stop:
            if str(stop) == "operator_feedback":
                idle = 0
                continue
            if str(stop) not in {"pending_analysis", "step_limit", "repeated_action"}:
                raise
        finally:
            cycle.turns += session.turns
            cycle.steps.extend(step for step in session.steps if step["action"] not in _ANALYSIS)
        # A step boundary never establishes closure. Observations and repeated keys
        # alone are not evidence of progress. Give one corrective pass before parking.
        advanced = any(s["status"] == "completed" and not s.get("replayed")
                       and s["action"] not in planner.OBSERVATIONS for s in session.steps)
        if any(_pending(j, cycle.handled) for j in cycle.jobs.values()):
            continue
        if not advanced:
            if blocked := _blocked(cycle, views.status(store)):
                return blocked
            idle += 1
            if idle > 1:
                return "evidence_exhausted" if cycle.assessment else "no_progress"
            cycle.gaps.append("The last pass did not answer the goal. Try a distinct check or identify missing evidence.")
        else:
            idle = 0
        cycle.state["previous"] = cycle.assessment[:3000]


def drive(binding: driver.Binding, store: RunStore, *, profile=None, max_steps=12, workers=2, seconds=3600,
          interactive=False, retry_flow_ids=(), retry_preview=None, console=None, auto_retry=True):
    """Run in the calling process. A crash leaves the exact admitted jobs in the private ledger."""
    deadline = console.deadline if console else monotonic() + seconds
    with store.key_lock("deepagents-driver") as held:
        run = store.run()
        if not held or run["status"] != "open":
            return {"run_id": store.root.name, "status": "in_progress" if not held else "run_" + run["status"]}
        progress = _initialize(binding, store)
        if retry_preview:
            if not console or retry_flow_ids or monotonic() >= deadline:
                raise RetryUnavailable("Retry approval expired or conflicts with a command-line retry.")
            binding = _approve_retry(binding, store, progress, retry_preview.flow_ids, retry_preview)
        elif retry_flow_ids:
            binding = _approve_retry(binding, store, progress, retry_flow_ids)
        cycle = Cycle(binding, store, progress, workers, deadline, console)
        cycle.auto_retry = cycle.auto_retry and auto_retry
        cycle.interactive = interactive
        if interactive:
            interaction.progress(f"Investigating {store.root.name} | {cycle.policy['baseline']}")
        error = None
        try:
            if progress.get("stage") == "awaiting_review":
                prior = summary(store, report=True)["assessment"]
                if not cycle.evaluate({**prior, "contradictions": []}):
                    return {**prior, "harness": "native", "steps": [], "model_turns": 0,
                            "assessment_file": str(store.root / progress["latest"]["file"]),
                            "assessment_sha256": progress["latest"]["sha256"]}
            status = _run(cycle, profile, max_steps, interactive)
        except planner._Stop as stop:
            status = str(stop)
        except KeyboardInterrupt:
            status = "interrupted"
        except Exception as exc:
            status, error = "error", type(exc).__name__
        return _publish(cycle, status, error)
