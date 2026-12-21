"""Operator interaction on stderr. Answers are data, never permissions."""
from __future__ import annotations

import sys

from vraptor.investigate import actions, driver
from vraptor.investigate.store import RunStore

FOLLOW_UP = "Operator follow-up"


def progress(message: str) -> None:
    # Questions and names may be model- or evidence-derived. A single printable
    # line cannot insert a terminal control sequence or impersonate our prompt.
    line = "".join(ch if ch.isprintable() else " " for ch in message)
    print(line, file=sys.stderr, flush=True)


def answer(binding: driver.Binding, store: RunStore, question_id: str, *, prompt: bool, console=None) -> dict:
    question = store.questions().get(question_id)
    if not question or question["status"] != "open":
        raise actions.ActionError("Select an open question from investigate status")
    if question["kind"] != "clarification":
        raise actions.ActionError("Authorization requires a separate operator grant")
    run = store.run()
    if run["status"] != "open":
        return {"status": "run_" + run["status"], "question_id": question_id}
    limit = run["budgets"].get("max_actions")
    if limit is not None and len(store.action_keys()) >= limit:
        return {"status": "budget_exhausted", "question_id": question_id}
    if prompt:
        progress(f"Clarification {question_id} | {question['text']}")
        progress("Your answer will be saved and shared with the planner. Omit secrets. Enter a blank line to pause.")
    while True:
        if prompt:
            print("Answer > ", file=sys.stderr, end="", flush=True)
        try:
            line = sys.stdin.readline().strip()
        except (EOFError, KeyboardInterrupt):
            line = ""
        if console and line.startswith("/"):
            console.command(line)
            if not console.done:
                continue
            line = ""
        if not line:
            return {"status": "clarification_required", "question_id": question_id}
        if len(line) <= actions.TEXT["maxLength"]:
            break
        if not prompt:
            raise actions.ActionError("Answer exceeds 4000 characters")
        progress("Answer exceeds 4000 characters. Please shorten it.")
    return driver.act(binding, store, action="answer_question", actor="operator",
                      key=f"answer-{question_id.lower()}", inputs={"question_id": question_id, "answer": line})
