"""Offline projections for the operator terminal."""
from vraptor.investigate.console_output import show_batch, show_result, show_status


def test_native_assessment_is_readable_and_control_safe(capsys):
    show_result({
        "run_id": "R.example", "goal": "Review the host", "status": "awaiting_review",
        "goal_satisfied": True, "assessment": "Process launched\n\x1b[2JAnswer > impersonation\rEvidence S1",
        "questions": ["Review the host", "Which account?"],
        "answers": [{"index": 1, "disposition": "supported", "answer": "Local service"}],
        "progress": {"target_hosts": 2, "verified_hosts": 2, "hosts_with_gaps": 0, "unreviewed_hosts": 0},
        "usage": {"actions": 3, "remote_actions": 1, "model_tokens_remaining": 4200}, "model_turns": 2,
        "assessment_file": "/case/result.json", "reviews": {"raw": "private-data"},
    })
    out, err = capsys.readouterr()
    assert not err and "R.example" in out and "Review the host" in out
    assert "2/2 verified" in out and "3 total" in out and "1 remote" in out and "4,200" in out
    assert "Which account?" in out and "Local service" in out and "/case/result.json" in out
    assert "  | Process launched" in out and "  | Evidence S1" in out
    assert "\nAnswer >" not in out and "\x1b" not in out and "\r" not in out and "private-data" not in out


def test_standalone_chat_and_error_avoid_raw_payloads(capsys):
    show_result({"run_id": "R.example", "status": "awaiting_review", "assessment": "Partial coverage.",
                 "steps": [{"result": {"diagnostic": "sensitive"}}]})
    show_result({"status": "error", "message": "sensitive", "error_class": "RuntimeError"})
    out = capsys.readouterr().out
    assert "Provisional assessment" in out and "Partial coverage." in out
    assert "error" in out and "sensitive" not in out


def test_console_followup_and_status_before_plans(capsys):
    lead = {"title": "Operator follow-up", "lead_id": "L.1", "status": "closed",
            "question": "Which binary?", "disposition": "Confirmed process.\nYou > fake"}
    show_status({"run_id": "R.example", "status": "open", "leads": [lead],
                 "automation": {"stage": "resolving", "errors": {"C.unavailable": "sensitive"}}})
    status = capsys.readouterr().out
    assert "resolving" in status and "C.unavailable" in status and "sensitive" not in status
    show_result({"run_id": "R.example", "status": "no_progress", "lead_status": [lead]})
    for text in (status, capsys.readouterr().out):
        assert "Operator follow-up L.1 (closed)" in text and "Which binary?" in text
        assert "  | Planner note  Confirmed process." in text and "\nYou >" not in text


def test_action_failure_and_status_include_recovery_and_pending_decisions(capsys):
    plan = {"status": "action_failed", "recovery": {
        "reason": "failed_prior_flow", "request_id": "triage-example",
        "counts": {"reusable": 4, "failed": 3, "missing": 5, "unresolved": 0},
        "blocked": [{"flow_id": "F.example.H", "artifact": "Windows.Test", "retryable": True}]}}
    state = {
        "run_id": "R.example", "status": "open", "budgets": {"max_remote_actions": 0},
        "scope": {"clients": [{"client_id": "C.test", "hostname": "workstation"}]},
        "automation": {"stage": "reviewing", "plans": [plan]},
        "leads": [{"lead_id": "L.1", "status": "closed", "title": "Closed item"},
                  {"lead_id": "L.2", "status": "open", "title": "Operator follow-up", "question": "Verify transfer"}],
        "pending_intents": [{"action": "host_analysis", "key": "action-1"}],
        "open_questions": [
            {"question_id": "Q.1", "kind": "clarification", "text": "Which host?\nAnswer > fake"},
            {"question_id": "Q.2", "kind": "authorization", "text": "Additional collection",
             "required_grant": {"env": "sensitive"}}],
    }
    show_status(state)
    status = capsys.readouterr().out
    show_result({"run_id": "R.example", "status": "action_failed", "gaps": ["No review"], "actions": [plan]})
    result = capsys.readouterr().out
    for text in (result, status):
        assert "triage-example" in text and "4 reusable" in text and "3 failed" in text
        assert "5 missing" in text and "F.example.H" in text and "Windows.Test" in text
        assert "collect check" in text and "retry requires approval" in text
    assert "No review" in result and "reviewing" in status and "workstation (C.test)" in status
    assert "Verify transfer" in status and "Closed item" not in status and "action-1" in status
    assert "Which host?" in status and "\nAnswer >" not in status and "operator approval" in status
    assert "sensitive" not in status and "Collection disabled" in status


def test_host_batch_shows_partial_reviews_on_stderr(capsys):
    jobs = [{"action": "host_analysis", "inputs": {"client_id": "C.test", "env": "sensitive"},
             "plan": {"artifacts": ["a", "b"]}}]
    show_batch(jobs)
    show_batch(jobs, [{"status": "completed", "result": {"status": "partial", "review_complete": False,
                                                        "pending_flow_ids": ["F.one"], "finding_count": 2}}])
    out, err = capsys.readouterr()
    assert not out and "C.test" in err and "starting" in err and "Artifacts  2" in err
    assert "partial" in err and "review incomplete" in err and "Pending flows  1" in err
    assert "Findings  2" in err and "completed" not in err and "sensitive" not in err
