"""Immediate read-only console answers from this run's saved work. Never schedule a planner turn."""
from __future__ import annotations

import json
import re

from vraptor.investigate import automation, coverage, planner_context, views
from vraptor.investigate.store import RunStore
from vraptor.logging.operations import sanitize_server_message

_MAX_REVIEWS = 4
_FILLER = set("""
a about an and any anything are assessment at been can current currently detected did do does evidence far
find findings for found from give got happened has have how important in is it know known latest main me
identified learned most of on our please primary re report results run s see seen show signs so some still summary tell the there this
to top us ve was we went were what when where which who why with you your
""".split())
_SCOPE = {"client", "clients", "hosts", "host", "machines", "targets", "scope", "hunts", "involved"}
_STATUS = {"status", "progress", "stage", "along", "doing", "going", "now", "running", "actions", "investigation",
           "happening", "update", "updates"}
_OPEN = {"blocked", "blockers", "failed", "failure", "gaps", "left", "leads", "missing", "open",
         "outstanding", "pending", "questions", "remaining", "unknown", "unresolved", "next", "wrong",
         "uncertain", "need", "remains", "steps"}
_COVERAGE = {"coverage", "rows", "artifacts", "flows", "flow", "reviewed", "collected"}


def _words(text):
    return set(re.findall(r"\w+(?:[.-]\w+)*", text.casefold())) - _FILLER


def _topics(words):
    return {"transfer" if word.startswith(("exfil", "transfer", "upload")) else word for word in words}


def _clip(text, limit=320):
    """Exclude nested records, terminal escapes and prompt-like extra lines."""
    if not isinstance(text, str) or not text.strip():
        return ""
    line, _, truncated = sanitize_server_message(text)
    return line[:limit] + ("…" if truncated or len(line) > limit else "")


def _assessment(store, state):
    latest = state.get("latest")
    if not latest:
        return {}
    if not re.fullmatch(r"assessment-[0-9a-f]{32}\.json", latest["file"]) or not latest["sha256"]:
        raise ValueError("Invalid assessment binding")
    report = json.loads(planner_context._read(store.root / latest["file"], latest["sha256"]))
    run = store.run()
    goal = run["goal_revisions"][-1]
    if (report["run_id"] != store.root.name or report["scope"] != run["scope"]
            or (report["goal_revision"], report["goal"]) != (goal["revision"], goal["text"])):
        raise ValueError("Saved assessment belongs to a different goal or scope")
    return report


def _outstanding(status, report):
    leads = [lead for lead in status["leads"] if lead["status"] != "closed"]
    questions = status["open_questions"]
    lines = [f"Run-wide outstanding | Leads {len(leads)} | Questions {len(questions)} | "
             f"Pending submissions {len(status['pending_intents'])}"]
    for plan in status.get("automation", {}).get("plans", []):
        if plan.get("status") in ("action_failed", "authorization_required", "reconcile_required"):
            reason = (plan.get("recovery") or {}).get("reason") or plan.get("error_class") or plan["status"]
            lines.append(f"Blocked | {plan['inputs']['client_id']} | {reason.replace('_', ' ')}")
    lines.extend(f"Last report | Gap | {_clip(gap)}" for gap in report.get("gaps", [])[:3])
    lines.extend(f"Question | {_clip(q['text'])}" for q in questions[:3])
    lines.extend(f"Lead {lead['lead_id']} | {_clip(lead.get('question') or lead['title'])}" for lead in leads[:3])
    return lines


def _source(finding, review, flows, hostname, components):
    """Display a row only if its alias belongs to this exact client, request, flow and artifact."""
    for source in finding.get("sources", []):
        if flows and source.get("flow_id", "").casefold() not in flows:
            continue
        alias = source.get("source_alias")
        path = f"{review['client_id']}/{review['request_id']}/{source.get('flow_id')}/{source.get('artifact')}/{alias}"
        component = components.get((source.get("flow_id"), source.get("artifact"), alias))
        if (path not in review["refs"] or source.get("client_id") not in ("", None, review["client_id"])
                or not component or not component["row_count"]
                or source.get("source") not in ("", None, component["component"])
                or (source.get("hostname") and source["hostname"].casefold() != hostname.casefold())):
            continue
        ref = source.get("refs", "").partition(",")[0]
        if re.fullmatch(r"S\d{4,}-R[1-9]\d*(?:–R[1-9]\d*)?", ref) and ref.partition("-")[0] == alias:
            return f"{path.rsplit('/', 1)[0]}/{ref}"
        return path
    return ""


def _targets(question, terms, scope):
    """Resolve exact client IDs and unique host names. Never broaden a conflicting selection."""
    names = {}
    for client in scope["clients"]:
        name = client["hostname"].casefold()
        for alias in {name, name.partition(".")[0]}:
            names.setdefault(alias, set()).add(client["client_id"].casefold())
    clients = {word for word in terms if word.startswith("c.")}
    flows = {word for word in terms if word.startswith("f.")}
    selectors = set(re.findall(r"\b(?:on|host|client|machine|endpoint|server|target)\s+([\w.-]+)", question.casefold()))
    hosts = (terms - clients - flows) & (names.keys() | selectors)
    hosts.update(word for word in terms if re.fullmatch(r"(?:host|server|client|pc|srv)[-._]?\d+[\w.-]*", word))
    if any(len(names.get(host, ())) != 1 for host in hosts):
        return None
    named = {cid for host in hosts for cid in names[host]}
    if (clients and named and clients != named) or not clients <= {c["client_id"].casefold() for c in scope["clients"]}:
        return None
    return clients or named, flows, _topics(terms - hosts - clients - flows)


def _evidence(store, state, report, terms, scope, question):
    """Select short matching excerpts, never representative field values or raw reports."""
    matches = []
    targets = _targets(question, terms, scope)
    if targets is None:
        return ["Unknown, ambiguous or conflicting target. Check /status and use the exact client ID."]
    clients, flows, terms = targets
    provisional = not report.get("goal_satisfied") or state.get("stage") != "awaiting_review"

    def include(label, text, ref="", question=""):
        text = _clip(text)
        if not text:
            return
        overlap = terms & _topics(_words(f"{text} {ref} {question}"))
        if "transfer" in terms and "transfer" not in overlap:
            return
        if overlap or not terms:
            matches.append((len(overlap), f"{label} | " + (f"{ref} | " if ref else "") + text))

    jobs = [job for job in state.get("jobs", {}).values() if job.get("pinned") and not job.get("next")
            and job.get("status") == "completed"
            and (not clients or job["inputs"]["client_id"].casefold() in clients)]
    started = store.ledger.started()
    jobs.sort(key=lambda j: started.get(j["key"], {}).get("at", ""), reverse=True)
    verified = {}
    warnings = []
    if len(jobs) > _MAX_REVIEWS:
        warnings.append(f"Quick answer limited to the latest {_MAX_REVIEWS} of {len(jobs)} pinned reviews.")
    for job in jobs[:_MAX_REVIEWS]:
        key = job["key"]
        receipt = json.loads(planner_context._read(store.receipt_path(key)))
        checkpoint = {}
        review = coverage.check_review(store, receipt, pinned=job["pinned"], on_verified=checkpoint.update)
        if (not review["verified"] or receipt["key"] != key or review["client_id"] != job["inputs"]["client_id"]
                or review["request_id"] != job["request_id"]):
            warnings.append("A saved review is stale or incomplete. Its findings were withheld.")
            continue
        source = f"{review['client_id']}/{review['request_id']}"
        entries = [e for e in checkpoint["artifact_summaries"] if not flows or e["flow_id"].casefold() in flows]
        if not entries:
            continue
        rows = sum(e["result"]["coverage"]["reviewed_rows"] for e in entries)
        if terms & _COVERAGE or flows:
            refs = [ref for ref in review["refs"] if not flows or ref.split("/")[2].casefold() in flows]
            if refs:
                include("Review coverage", f"Rows reviewed | {rows}",
                        ", ".join(refs[:3]), " ".join(_COVERAGE))
        if not rows:
            warnings.append(f"No rows reviewed for {source} in this selection. This cannot establish a finding.")
            continue
        saved = report.get("reviews", {}).get(key, {})
        if saved.get("verified") and saved.get("checkpoint_sha256") == job["pinned"]:
            verified[key] = source
        components = {(e["flow_id"], e["artifact"], c["source_alias"]): c for e in entries
                      for c in e["plan_summary"]["artifacts"][0]["components"]}
        result = checkpoint["result"]
        for finding in result.get("findings", [])[:100]:
            if ref := _source(finding, review, flows, receipt["result"]["hostname"], components):
                include("Reported finding", finding.get("summary"), ref)
        if not flows:
            include("Host review", result.get("answer"), source)

    for answer in report.get("answers", []):
        keys = answer["keys"]
        if not flows and keys and all(key in verified for key in keys):
            refs = ", ".join(verified[key] for key in keys[:3])
            label = "Provisional answer" if provisional else "Saved answer"
            include(f"{label} ({answer['disposition']})", answer["answer"], refs,
                    report["questions"][answer["index"]])
    if not (warnings or clients or flows):
        cited = {key for answer in report.get("answers", []) for key in answer["keys"]}
        if cited and cited <= verified.keys():
            include("Provisional assessment" if provisional else "Saved assessment", report.get("assessment"))
        elif not cited:
            include("Provisional assessment", report.get("assessment"))
    matches.sort(key=lambda item: item[0], reverse=True)
    lines = list(dict.fromkeys(line for _, line in matches))[:4]
    if not lines:
        lines.append("No matching finding in the available saved reviews. The question remains open.")
    return lines + list(dict.fromkeys(warnings))


def _reply(store, question, last):
    terms = _words(question)
    status = views.status(store)
    auto = status.get("automation", {})
    stage = auto.get("stage") or last.get("status") or status["status"]
    lines = [f"Run {store.root.name} | {stage.replace('_', ' ')}"]
    if terms and terms <= _SCOPE | _STATUS:
        if terms & _SCOPE:
            scope = status["scope"]
            lines.extend(f"Target | {c['hostname']} ({c['client_id']})" for c in scope["clients"][:5])
            lines.extend(f"Hunt | {hunt}" for hunt in scope["hunts"][:5])
        if terms & _STATUS:
            usage = status["usage"]
            lines.append(f"Actions | {usage['actions']} started | {usage['remote_actions']} remote")
            lines.append(_outstanding(status, {})[0])
        return lines
    state = automation._state(store) if status.get("workflow") else {}
    if state and (state["goal_revision"], state["goal"]) != (status["goal_revision"], status["goal"]):
        raise ValueError("The active goal changed since these reviews were scheduled")
    report = _assessment(store, state)
    if not status.get("workflow"):
        report = last
    if not terms or terms - _OPEN - _STATUS - _SCOPE or "known" in question.casefold().split():
        if (status["pending_intents"] or status["open_questions"] or any(
                lead["status"] != "closed" for lead in status["leads"])):
            report = {**report, "goal_satisfied": False}
        lines.extend(_evidence(store, state, report, terms - _OPEN - _STATUS - _SCOPE, status["scope"], question))
    if terms & _OPEN or report.get("gaps") or status["pending_intents"]:
        lines.extend(_outstanding(status, report))
    return lines


def respond(store: RunStore, question: str, *, last: dict | None = None) -> list[str]:
    """Answer without grants, lead writes, remote checks, model requests or implicit resume."""
    if not question.strip() or len(question) > 4000:
        return ["Ask a non-empty question up to 4000 characters."]
    try:
        previous = last if last and last.get("run_id") == store.root.name else {}
        return [_clip(line, 520) for line in _reply(store, question, previous)[:8]]
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError):
        return ["Could not verify the saved run or its review sources. Check /status before relying on findings."]
