"""Offline terminal conversation, planner handoff, and resume checks."""
from dataclasses import replace
import io
import json
import os
import sys

import pytest

from test_investigate_automation import _proposal
from test_investigate_coverage import host as reviewed_host  # noqa: F401
from test_investigate_planner import SCOPE, script  # noqa: F401
from vraptor import cli
from vraptor.investigate import actions, automation, driver, host_action, interaction, planner, views
from vraptor.investigate.console import Console
from vraptor.investigate.store import RunStore


@pytest.fixture
def case(tmp_path):
    return RunStore.create(tmp_path, "case", goal="Check access", scope=SCOPE, actor="operator",
                           skill_version="fixture", budgets={"max_remote_actions": 0})


@pytest.fixture
def launch(tmp_path, monkeypatch, capsys):
    def call(store, lines, *options):
        monkeypatch.setattr(sys, "stdin", io.StringIO(lines) if isinstance(lines, str) else lines)
        code = cli.main(["investigate", "run", "--id", "case", "--case-root", str(tmp_path),
                         "--run", store.root.name, "--chat", "--no-log-file", *options])
        return code, *capsys.readouterr()
    return call


def test_conversation_reuses_run_and_shows_saved_followup(case, script, launch):
    messages = script("Evidence is incomplete.", "Source S1 needs review.")
    code, out, err = launch(case, "/status\n/help\n/report\nWhat about the share?\n/exit\n")
    assert code == 0 and "You > " in err and "Saved follow-up" in err
    assert "Evidence is incomplete." in out and "Source S1 needs review." in out
    assert "Collection disabled" in out and '"assessment":' not in out
    assert len(messages) == 2
    context = json.loads(messages[-1][-1].content)
    assert context["previous_reply"] == "Evidence is incomplete."
    assert context["operator_followups"][0]["question"] == "What about the share?"
    assert context["goal"] == "Check access" and context["clients"] == SCOPE["clients"]
    assert case.ledger.use_count() == 0 and not case.grants()
    assert len(case.leads()) == 1 and len(case.action_keys()) == 1
    assert any(e["type"] == "lead_recorded" and e["actor"] == "operator" for e in case.events())
    # Headless resume sees the same follow-up even with an oversized historical lead.
    with case.writer():
        case.put_record("leads.json", "L.big", {"lead_id": "L.big", "title": interaction.FOLLOW_UP,
                        "question": "x" * 40000, "created_at": "z", "updated_at": "z", "status": "open"})
    resumed = json.loads(planner._context(case, views.status(case), 3))
    assert resumed["operator_followups"] == context["operator_followups"] and resumed["history_truncated"]


def test_commands_are_never_clarification_answers_or_grants(case, script, launch):
    script(("open_question", {"text": "Which service?"}), "Review the print service.")
    code, out, err = launch(case, "/status\n/help\nPrint\n/approve\n" + "x"*4001 + "\n/exit\n")
    assert code == 0 and "Which service?" in out and "Answer >" in err and "You >" in err
    assert "Unknown command" in err and "exceeds 4000" in err
    assert next(iter(case.questions().values()))["answer"]["text"] == "Print"
    assert not case.leads() and not case.grants()


def test_ask_is_read_only_and_explicit_lead_overrides_shortcuts(case, script, launch):
    messages = script("Upload attempts observed.", "Checking outbound evidence.")
    code, _, err = launch(case, "What have you found?\nAny evidence of uploads?\n/ask Which hosts?\n"
                                "What is the status?\n/lead What have you found?\n/exit\n")
    assert code == 0 and err.count("Read-only answer") == 4 and len(messages) == 2
    assert err.count("Upload attempts observed.") == 2
    assert "Target |" in err and "Actions |" in err
    lead, = case.leads().values()
    assert lead["question"] == "What have you found?" and len(case.action_keys()) == 1


def test_ask_during_clarification_preserves_the_actual_answer(case, script, launch):
    script(("open_question", {"text": "Which service?"}), "Review confirmed.")
    code, _, err = launch(case, "/ask What questions are open?\nPrint\n/exit\n")
    assert code == 0 and "Question | Which service?" in err and err.count("Answer >") == 2
    assert next(iter(case.questions().values()))["answer"]["text"] == "Print" and not case.leads()


def test_lead_during_host_work_invalidates_the_current_planner_context_once(case, monkeypatch):
    terminal = Console(driver.Binding("case", case.root.parents[2]), case, seconds=60)
    stream = io.StringIO("/lead Check outbound transfers\n")
    monkeypatch.setattr(sys, "stdin", stream)
    monkeypatch.setattr(terminal, "_ready", lambda: stream.tell() == 0)
    terminal.while_working()
    terminal.while_working()
    assert terminal.poll() is True
    assert terminal.poll() is False
    assert [lead["question"] for lead in case.leads().values()] == ["Check outbound transfers"]


def test_live_question_answered_before_model_returns(case, monkeypatch, launch, script):
    from threading import Event
    from vraptor.investigate import answers

    messages = script("Waiting complete.")
    model = planner.prepare(None)
    generate = type(model)._generate
    master, slave = os.openpty()
    answered = Event()
    respond = answers.respond

    def waiting(self, *args, **kwargs):
        os.write(master, b"/ask Which hosts?\n")
        assert answered.wait(5), "Console blocked by model call"
        return generate(self, *args, **kwargs)

    def reply(*args, **kwargs):
        lines = respond(*args, **kwargs)
        assert any("Target |" in line for line in lines)
        answered.set()
        return lines

    monkeypatch.setattr(type(model), "_generate", waiting)
    monkeypatch.setattr(answers, "respond", reply)
    monkeypatch.setattr("vraptor.investigate.console_output.show_result", lambda _: os.write(master, b"/exit\n"))
    try:
        with os.fdopen(slave, "r") as stream:
            code, _, err = launch(case, stream)
    finally:
        os.close(master)
    assert code == 0 and "Target |" in err and len(messages) == 1
    assert not case.action_keys() and not case.leads()


def test_native_resumed_clarification_can_be_answered_before_planning(case, launch, monkeypatch):
    with case.writer():
        case.update_run(workflow={"baseline": "existing", "required": [], "bounds": {}})
    binding = driver.Binding("case", case.root.parents[2])
    driver.act(binding, case, action="open_question", key="clarify", actor="deepagents",
               inputs={"text": "Which share?"})
    monkeypatch.setattr(planner, "prepare", lambda profile: object())
    seen = []

    def invoke(session, model, context):
        seen.append(json.loads(context)["questions"][0]["answer"]["text"])
        return "Insufficient evidence"

    monkeypatch.setattr(planner, "_invoke", invoke)
    code, out, err = launch(case, "public\n/exit\n")
    assert code == 2 and seen == ["public", "public"]
    assert "Answer >" in err and "Insufficient evidence" in out


def test_followup_reopens_assessment_without_repeating_accepted_work(request, monkeypatch, launch):
    host = request.getfixturevalue("reviewed_host")
    store = host.store
    with store.writer():
        store.update_run(workflow={"baseline": "existing", "required": [], "bounds": {}},
                         budgets={"max_remote_actions": 0})
    reviews = []

    def analyze(ctx, store, supplied):
        reviews.append(supplied)
        return host.receipt["result"]

    monkeypatch.setitem(actions.CATALOGUE, "analyze_request",
                        replace(actions.CATALOGUE["analyze_request"], handler=analyze))
    monkeypatch.setattr(planner, "prepare", lambda profile: object())
    contexts = []

    def invoke(session, model, context):
        context = json.loads(context)
        contexts.append(context)
        inputs = {"client_id": "C.abc", "request_id": "req"}
        if len(contexts) == 1:
            session.dispatch("analyze_request", {**inputs, "question": "Review execution"})
            session.dispatch("render_report", inputs)
        else:
            followup, = context["operator_followups"]
            assert followup["question"] == "What row?"
            session.dispatch("update_lead", {"lead_id": followup["lead_id"], "status": "closed",
                                             "disposition": "Row 42 in the source."})
        key, = session.cycle.jobs
        proposal = _proposal(key)
        if len(contexts) > 1:
            proposal["assessment"] = "Row 42 was reviewed."
        return session.dispatch("evaluate_goal", proposal)

    monkeypatch.setattr(planner, "_invoke", invoke)
    code, out, err = launch(store, "What row?\n/report\n/exit\n")
    assert code == 0 and len(contexts) == 2 and len(reviews) == 1, (out, err)
    assert "Row 42 was reviewed." in out and "Row 42 in the source." in out
    assert len(list(store.root.glob("assessment-*.json"))) == 2
    assert store.ledger.use_count() == 0 and not store.grants()
    assert launch(store, "/exit\n")[0] == 0 and len(contexts) == 2


def test_typed_during_model_turn_discards_stale_action(case, launch, script, monkeypatch):
    # Use a real pseudo-terminal. No background stdin reader can consume a later shell command.
    master, slave = os.openpty()
    messages = script(("record_lead", {"title": "Stale", "question": "Stale?"}), "Received.")
    original = Console._ready
    typed = False

    def ready(self):
        nonlocal typed
        if messages and not typed:
            typed = True
            os.write(master, b"Focus on outbound transfers\n")
        return original(self)

    monkeypatch.setattr(Console, "_ready", ready)
    try:
        with os.fdopen(slave, "r") as stream:
            # Exit at the post-result prompt.
            def show(result):
                os.write(master, b"/exit\n")
            monkeypatch.setattr("vraptor.investigate.console_output.show_result", show)
            code, _, err = launch(case, stream)
    finally:
        os.close(master)
    assert code == 0 and "Saved follow-up" in err
    assert len(messages) == 2 and len(case.leads()) == 1
    assert "Focus on outbound transfers" in messages[-1][-1].content


def test_continue_never_replays_retry_flag(case, monkeypatch, launch):
    with case.writer():
        case.update_run(workflow={"baseline": "triage", "required": [], "bounds": {}})
    attempts = []

    def turn(binding, store, **kw):
        attempts.append((kw["retry_flow_ids"], kw["console"].deadline))
        return {"run_id": store.root.name, "status": "action_failed"}

    monkeypatch.setattr(automation, "drive", turn)
    code, _, _ = launch(case, "/continue\n/exit\n", "--retry-failed-flow", "F.old.H")
    assert code == 2 and attempts == [(("F.old.H",), attempts[0][1]), ((), attempts[0][1])]


def test_existing_blocker_can_be_inspected_and_steered_without_restarting(case, monkeypatch, launch):
    with case.writer():
        case.update_run(workflow={"baseline": "existing", "required": [], "bounds": {}})
    binding = driver.Binding("case", case.root.parents[2])
    progress = automation._initialize(binding, case)
    cycle = automation.Cycle(binding, case, progress, 1, 0)
    cycle.gaps.append("Review the original submission.")
    automation._publish(cycle, "reconcile_required")
    monkeypatch.setattr(automation, "drive", lambda *a, **kw: pytest.fail("No implicit resume"))
    code, out, err = launch(case, "/status\n/ask What gaps remain?\nCheck the transfer direction.\n/report\n/exit\n")
    assert code == 2 and "Review the original submission." in out
    assert "Gap | Review the original submission." in err
    assert "No work has restarted" in err and "Queued" in err
    assert len(case.leads()) == 1 and case.ledger.use_count() == 0


def _retry_console(case, monkeypatch):
    with case.writer():
        case.update_run(workflow={"baseline": "triage", "required": [], "bounds": {}},
                        budgets={"max_remote_actions": 1})
    monkeypatch.setattr("vraptor.investigate.cli._leads", lambda command: command == "run")
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    terminal = io.StringIO()
    monkeypatch.setattr(terminal, "isatty", lambda: True)
    monkeypatch.setattr(sys, "stdin", terminal)
    console = Console(driver.Binding("case", case.root.parents[2]), case, seconds=60)
    console.last = {"status": "action_failed"}
    return console


@pytest.mark.parametrize("mode", ["pipe", "redirect", "busy", "answer", "expired", "shorthand"])
def test_retry_requires_idle_operator_terminal(case, monkeypatch, mode, capsys):
    console = _retry_console(case, monkeypatch)
    monkeypatch.setattr(automation, "preview_retry", lambda *a: pytest.fail("No server read allowed"))
    sys.stdin.write("/retry\n/exit\n")
    sys.stdin.seek(0)
    if mode == "pipe":
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    elif mode == "redirect":
        monkeypatch.setattr(sys.stderr, "isatty", lambda: False)
    elif mode == "expired":
        console.deadline = 0
    elif mode == "shorthand":
        monkeypatch.setattr("vraptor.investigate.cli._leads", lambda command: False)
    if mode == "answer":
        driver.act(console.binding, console.store, action="open_question", key="question", actor="deepagents",
                   inputs={"text": "Which share?"})
        q, = console.store.questions()
        result = interaction.answer(console.binding, console.store, q, prompt=True, console=console)
        assert result["status"] == "clarification_required"
    else:
        monkeypatch.setattr(console, "_ready", lambda: True)
        assert not console.read(busy=mode == "busy")
    err = capsys.readouterr().err
    expected = {"busy": "idle You >", "answer": "idle You >", "expired": "Time limit reached"}
    assert expected.get(mode, "terminal input") in err
    assert console.done and not console.store.leads() and "Approval >" not in err


@pytest.fixture
def retry_preview(monkeypatch):
    preview = host_action.RetryPreview("R.test", "key", "digest", "then", "grant", "C.test", "host", "req",
                                        (("Windows.Test", "failed", "F.old"),))
    monkeypatch.setattr(automation, "preview_retry", lambda *a: preview)
    return preview


def test_retry_approval_expires_after_one_turn(case, monkeypatch, retry_preview):
    retry_console = _retry_console(case, monkeypatch)
    sys.stdin.write("/retry\nRETRY\n/continue\n/exit\n")
    sys.stdin.seek(0)
    attempts = []

    def turn(*, console, first, retry_preview):
        attempts.append(retry_preview)
        return {"status": "action_failed"}

    retry_console.run(turn)
    assert attempts == [None, retry_preview, None] and not retry_console.store.leads()


def test_retry_refuses_pasted_approval_before_preview(case, retry_preview, monkeypatch, capsys):
    retry_console = _retry_console(case, monkeypatch)
    master, slave = os.openpty()
    try:
        with os.fdopen(slave, "r") as stream:
            monkeypatch.setattr(sys, "stdin", stream)
            os.write(master, b"/retry\nRETRY\n/exit\n")
            assert not retry_console.read(busy=False)
    finally:
        os.close(master)
    assert retry_console.done and not retry_console.store.leads()
    assert "Input arrived before the prompt" in capsys.readouterr().err


def test_retry_with_no_remaining_failure_offers_continue(case, retry_preview, monkeypatch, capsys):
    retry_console = _retry_console(case, monkeypatch)
    preview = replace(retry_preview, inventory=(("Windows.Test", "reusable", "F.current"),))
    monkeypatch.setattr(automation, "preview_retry", lambda *a: preview)
    sys.stdin.write("/retry\n/exit\n")
    sys.stdin.seek(0)
    assert not retry_console.read(busy=False)
    err = capsys.readouterr().err
    assert "F.current" in err and "/continue" in err and "Approval >" not in err


def test_retry_timeout_while_awaiting_approval(case, retry_preview, monkeypatch):
    retry_console = _retry_console(case, monkeypatch)
    def answer():
        retry_console.deadline = 0
        return "RETRY\n"

    monkeypatch.setattr(sys.stdin, "readline", answer)
    assert retry_console._retry() is None and retry_console.deadline == 0


@pytest.mark.parametrize("option", ["--json", "--interactive"])
def test_explicit_modes_are_exclusive(case, launch, option):
    code, out, _ = launch(case, "not a prompt", option)
    assert code == 1 and json.loads(out)["error_class"] == "UsageError"
    assert not case.action_keys()
