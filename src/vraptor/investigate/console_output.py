"""Human-readable projections of investigation results. Never print raw receipts or exceptions."""
from __future__ import annotations

from collections import Counter

from vraptor.investigate import interaction


def _line(text: str) -> None:
    # Names, prompts and model responses can all contain terminal control characters.
    print("".join(c if c.isprintable() else " " for c in text), flush=True)


def _label(value: str) -> str:
    return value.replace("_", " ")


def _summary(state: dict, progress: dict) -> None:
    _line(f"Run {state.get('run_id', 'unavailable')}  |  {_label(state['status'])}")
    if state.get("goal"):
        _line(f"Goal  {state['goal']}")
    if progress:
        _line(f"Hosts  {progress['verified_hosts']}/{progress['target_hosts']} verified"
              f"  |  {progress['hosts_with_gaps']} with gaps  |  {progress['unreviewed_hosts']} unreviewed")
    usage = state.get("usage")
    if usage:
        parts = [f"Actions  {usage['actions']} total", f"{usage['remote_actions']} remote"]
        if "model_turns" in state:
            parts.append(f"Planner turns  {state['model_turns']}")
        if "model_tokens_remaining" in usage:
            parts.append(f"Tokens remaining  {usage['model_tokens_remaining']:,}")
        _line("  |  ".join(parts))


def _outstanding(state: dict) -> None:
    for lead in state.get("leads", state.get("lead_status", [])):
        if lead.get("title") == interaction.FOLLOW_UP and "question" in lead:
            _line(f"{lead['title']} {lead['lead_id']} ({lead['status']})  |  {lead.get('question') or ''}")
            if lead["status"] == "closed" and lead.get("disposition"):
                _line(f"  | Planner note  {lead['disposition']}")
        elif lead["status"] != "closed":
            _line(f"Lead {lead['lead_id']} ({lead['status']})  |  {lead['title']}")
    for question in state.get("open_questions", []):
        label = "Separate operator approval required" if question["kind"] == "authorization" else "Question"
        _line(f"{label} {question['question_id']}  |  {question['text']}")
    for pending in state.get("pending_intents", []):
        _line(f"Reconcile before retry  |  {pending['action']}  {pending['key']}")


def _recovery(action: dict) -> None:
    hint = "For one failed baseline, type /retry at You > for a read-only collect check."
    if retry := action.get("automatic_retry"):
        _line(f"Automatic retry 1/1 scheduled  |  {retry['request_id']}  |  {', '.join(retry['flow_ids'])}")
    if action.get("retry_of"):
        _line(f"Replacement for  |  {action['retry_of']}  |  {_label(action['status'])}")
        hint = "Automatic retry used. Inspect the original selection with collect check."
    recovery = action.get("recovery")
    if not recovery:
        if action.get("status") == "action_failed":
            _line(f"Failed  |  {action.get('key', '')}  {action.get('error_class', '')}")
            if action.get("error_class") == "NotSubmitted" and (
                    action.get("action") == "host_analysis" or action.get("baseline")):
                _line("This attempt submitted no collection. An earlier failed flow can block the whole baseline.")
                _line(hint)
        return
    _line(f"Blocked  |  {recovery['request_id']}  {_label(recovery['reason'])}")
    if counts := recovery.get("counts"):
        _line("  " + "  |  ".join(f"{counts[k]} {k}" for k in ("reusable", "failed", "missing", "unresolved")))
    if recovery.get("artifact"):
        _line(f"  | {recovery['artifact']}")
    for item in recovery.get("blocked", []):
        label = "retry requires approval" if item["retryable"] else "reconcile first"
        _line(f"  | {item['flow_id'] or 'Unknown flow'}  {item['artifact']}  ({label})")
    if recovery["reason"] == "unresolved_prior_flow":
        _line("Reconcile unresolved flows before retrying. Verify the original selection with collect check.")
    else:
        _line(hint)


def show_retry(preview) -> bool:
    """Keep the exact proposal and the confirmation together on the operator terminal."""
    show = interaction.progress
    show(f"Read-only collect check | {preview.run_id} | {preview.hostname} ({preview.client_id}) | {preview.request_id}")
    counts = Counter(kind for _, kind, _ in preview.inventory)
    groups = ("reusable", "failed", "missing", "unresolved")
    show(" | ".join(f"{kind.capitalize()} {counts[kind]}" for kind in groups))
    for group in groups:
        for label, kind, flow_id in preview.inventory:
            if kind == group:
                show(f"  {kind.capitalize()} | {label}" + (f" | {flow_id}" if flow_id else ""))
    if counts["unresolved"]:
        show("Reconcile unresolved submissions before retrying. No collection started.")
        return False
    if not counts["failed"]:
        show("No failed flows to replace. Use /continue to resume under the existing permissions.")
        return False
    show(f"Proposed submissions {counts['failed'] + counts['missing']} | "
         f"Retry {counts['failed']} failed and collect {counts['missing']} missing artifacts.")
    return True


def _issues(state: dict) -> None:
    for client_id in state.get("errors", {}):
        _line(f"Could not resolve the baseline for {client_id}. Review the collection plan.")


def show_result(result: dict) -> None:
    """Render either a native host assessment or a standalone planner turn."""
    _summary(result, result.get("progress", {}))
    if text := result.get("assessment"):
        _line("Assessment for review" if result.get("goal_satisfied") else "Provisional assessment")
        for line in text.splitlines():
            _line(f"  | {line}")
    questions = result.get("questions", [])
    for answer in result.get("answers", []):
        index = answer["index"]
        heading = questions[index] if 0 < index < len(questions) else "Goal"
        _line(f"  {answer['disposition']}  |  {heading}")
        _line(f"  | {answer['answer']}")
    for gap in result.get("gaps", []):
        _line(f"Gap  |  {gap}")
    _issues(result)
    for action in result.get("actions", []):
        _recovery(action)
    _outstanding(result)
    if result["status"] == "error":
        _line("Check the investigation status and planner configuration before resuming.")
    if result.get("assessment_file"):
        _line(f"Saved  {result['assessment_file']}")


def show_status(state: dict) -> None:
    """Display live run status independently of the last assessment."""
    automation = state.get("automation", {})
    _summary(state, automation.get("progress", {}))
    scope = state.get("scope", {})
    targets = [f"{c['hostname']} ({c['client_id']})" for c in scope.get("clients", [])] + scope.get("hunts", [])
    if targets:
        _line("Scope  " + ", ".join(targets))
    if automation.get("stage"):
        _line(f"Stage  {_label(automation['stage'])}")
    if state.get("budgets", {}).get("max_remote_actions") == 0:
        _line("Collection disabled for this run.")
    _issues(automation)
    for plan in automation.get("plans", []):
        if plan["status"] == "authorization_required":
            _line(f"Pending approval  |  {plan['inputs']['client_id']}  {plan['key']}")
        _recovery(plan)
    _outstanding(state)


def show_batch(jobs: list[dict], results: list[dict] | None = None) -> None:
    """Report activity on stderr, distinguishing receipt completion from review coverage."""
    for index, job in enumerate(jobs):
        parts = [job["inputs"]["client_id"], _label(job["action"])]
        if results is None:
            if artifacts := job.get("plan", {}).get("artifacts"):
                parts.append(f"Artifacts  {len(artifacts)}")
            parts.append("starting")
        else:
            receipt = results[index]
            result = receipt.get("result") or {}
            parts.append(_label(result.get("status") or receipt["status"]))
            if result.get("review_complete") is False:
                parts.append("review incomplete")
            if pending := result.get("pending_flow_ids"):
                parts.append(f"Pending flows  {len(pending)}")
            if "finding_count" in result:
                parts.append(f"Findings  {result['finding_count']}")
        interaction.progress("  |  ".join(parts))


def show_review(state, reviews, number):
    """Count all eligible reviews before the planner's history limit applies."""
    verified = sum(bool(r["verified"]) for r in reviews.values())
    open_leads = sum(lead["status"] != "closed" for lead in state["leads"])
    interaction.progress(f"Goal review {number}  |  Verified reviews {verified}/{len(reviews)}"
                         f"  |  Open leads {open_leads}  |  Open questions {len(state['open_questions'])}"
                         f"  |  Remote actions {state['usage']['remote_actions']}")
