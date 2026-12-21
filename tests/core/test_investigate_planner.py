"""Standalone workflow, feedback and limits, with no live endpoint or provider."""
from contextlib import nullcontext
import io
import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vraptor import cli
from vraptor.analyze import command as analyze
from vraptor.collect import requests as collection
from vraptor.investigate import actions, authority, driver, planner, views
from vraptor.investigate.store import RunStore

CLIENT = "C.abc123"
SCOPE = {"server_identity": "test-server", "org_id": "root",
         "clients": [{"client_id": CLIENT, "hostname": "host01"}]}
ASK = {"text": "Which application pool?"}
LEAD = {"title": "Service", "question": "What created it?"}
COLLECT = {"client_id": CLIENT, "artifacts": ["Windows.System.Services"]}


@pytest.fixture
def case(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, "case", goal="Review services", scope=SCOPE, actor="operator", skill_version="test")
    binding = driver.Binding("case", tmp_path)

    def command(*args, answer="", start=False, tty=False):
        stdin = io.StringIO(answer)
        monkeypatch.setattr(sys, "stdin", stdin)
        monkeypatch.setattr(stdin, "isatty", lambda: tty)
        monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
        argv = ["investigate", *args, "--id", "case", "--case-root", str(tmp_path), "--no-log-file"]
        if not start:
            argv += ["--run", store.root.name]
        code = cli.main(argv)
        out, err = capsys.readouterr()
        return code, json.loads(out), err

    return SimpleNamespace(store=store, binding=binding, cli=command)


@pytest.fixture
def script(monkeypatch):
    """Run the real SDK graph with a deterministic in-memory tool-calling model."""
    pytest.importorskip("deepagents")
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage

    def supply(*responses):
        seen = []

        class Chat(FakeMessagesListChatModel):
            def bind_tools(self, tools, **kwargs):
                assert {t.name for t in tools} <= set(planner.TOOLS)
                return self

            def _generate(self, messages, **kwargs):
                seen.append(messages)
                return super()._generate(messages, **kwargs)

        outputs = []
        for i, entry in enumerate(responses):
            if isinstance(entry, str):
                outputs.append(AIMessage(content=entry))
            else:
                tools = entry if isinstance(entry, list) else [entry]
                outputs.append(AIMessage(content="", tool_calls=[
                    {"name": name, "args": args, "id": f"tool_{i}_{j}"}
                    for j, (name, args) in enumerate(tools)]))
        monkeypatch.setattr(planner, "prepare", lambda profile: Chat(responses=outputs))
        return seen

    return supply


def test_new_goal_short_form_interacts_and_analyzes_exact_hunt_flow(case, script, monkeypatch, tmp_path):
    from vraptor import api

    cfg = tmp_path / "api.yaml"
    monkeypatch.setattr(driver.Binding, "connection", lambda *_: SimpleNamespace(api_client=cfg))
    monkeypatch.setattr(api, "server_identity_for_path", lambda _: SCOPE["server_identity"])
    monkeypatch.setattr(api, "VeloApiClient", lambda *a, **kw: nullcontext(SimpleNamespace(**SCOPE)))
    monkeypatch.setattr(collection, "get_client_by_id", lambda api, cid: collection.ClientRecord(cid, "host01", ""))
    called = []

    async def existing(argv, *, existing_only):
        called.append((argv, existing_only))
        print(json.dumps({"status": "complete_with_failures", "client_id": CLIENT, "request_id": "req1",
                          "analysis_result": {"coverage": {"planned_rows": 32, "reviewed_rows": 30},
                                              "troubleshooting": {"failed_stages": [
                                                  {"stage": "chunk", "message": "RAW-ROW"}]},
                                              "findings": ["RAW-ROW"]}}))
        return 2

    monkeypatch.setattr(analyze, "async_main", existing)
    seen = script(("open_question", ASK), ("record_lead", LEAD),
                  ("analyze_flow", {"client_id": CLIENT, "flow_id": "F.abc.H", "question": "What ran?"}),
                  "Two rows remain unreviewed.")
    code, result, err = case.cli("--client", CLIENT, "--goal", "Review service activity", "--server", "test",
                                 "--max-remote-actions", "0", start=True, answer="Pool1\n", tty=True)
    assert code == 0 and result["status"] == "awaiting_review", (result, err)
    assert err.index("retries disabled for this run") < err.index("Answer >")
    assert "Server reads, model calls and local writes remain possible." in err
    assert result["run_id"] != case.store.root.name
    assert "Answer >" in err and "Which application pool?" in err and "analyze_flow" in err
    store = RunStore.open(tmp_path, "case", result["run_id"])
    question, = store.questions().values()
    assert question["answer"]["text"] == "Pool1" and question["answer"]["actor"] == "operator"
    assert "Pool1" in seen[1][-1].content and not store.grants()
    assert store.run()["status"] == "open" and len(store.receipts()) == 4
    (argv, existing_only), = called
    assert existing_only and "F.abc.H" in argv and "What ran?" in argv
    assert "complete_with_failures" in seen[-1][-1].content and "RAW-ROW" not in str(seen)
    assert result["steps"][-1]["result"]["exit_code"] == 2
    assert result["steps"][-1]["result"]["failed_stages"] == ["chunk"]
    assert "Two rows remain unreviewed." in err


@pytest.mark.parametrize("mode", ["--json", "--interactive"])
def test_pause_answer_and_resume(case, script, mode):
    with case.store.writer():
        case.store.update_run(budgets={"max_remote_actions": 0})
    seen = script(("open_question", ASK))
    code, result, err = case.cli("run", mode, answer="ignored" if mode == "--json" else "\n", tty=True)
    assert code == 2 and result["status"] == "clarification_required", result
    assert ("Answer >" in err) == (mode == "--interactive")
    assert ("retries disabled for this run" in err) == (mode == "--interactive")
    qid = result["open_questions"][0]["question_id"]
    assert case.cli("run", "--json")[1]["status"] == "clarification_required"
    assert len(seen) == 1
    assert case.cli("answer", "--question-id", qid, answer="Pool2\n")[0] == 0
    resumed = script("Review the requested pool.")
    code, result, _ = case.cli("run", "--json")
    assert code == 0 and result["run_id"] == case.store.root.name and "Pool2" in str(resumed[0])
    assert len(case.store.questions()) == 1 and not case.store.grants()


def test_resume_preserves_recent_answer_when_history_exceeds_limit(case, script):
    with case.store.writer():
        for i in range(14):
            qid = f"Q.{i:02d}"
            case.store.put_record("questions.json", qid, {
                "kind": "clarification", "question_id": qid, "status": "answered",
                "text": "When?", "answer": {"text": "latest" if i == 0 else "previous"},
                "opened_at": f"2026-01-01T00:00:{i:02d}Z", "resolved_at": f"2026-01-01T01:00:{30-i:02d}Z",
            })
        case.store.put_record("leads.json", "L.1", {
            "lead_id": "L.1", "created_at": "2026-01-02", "updated_at": "2026-01-02",
            "evidence_refs": ["x" * 4000] * 10,
        })
    seen = script("Check the reported timeframe.")
    assert case.cli("run", "--json")[0] == 0
    message = seen[0][-1].content
    context = json.loads(message)
    assert context["history_truncated"] and len(message) <= 32_000
    assert context["questions"][0]["answer"]["text"] == "latest"
    assert len(context["questions"]) == 12


@pytest.mark.parametrize(("limits", "call"), [
    ({"max_actions": 1}, ("open_question", ASK)),
    ({"max_remote_actions": 0}, ("ensure_collection", COLLECT)),
])
def test_budget_prevents_unanswerable_questions_and_impossible_grants(case, script, limits, call):
    with case.store.writer():
        case.store.update_run(budgets=limits)
    script(call)
    code, result, err = case.cli("run", "--interactive", answer="irrelevant\n")
    assert code == 2 and result["status"] == "budget_exhausted", result
    assert "Answer >" not in err and not case.store.questions() and not case.store.action_keys()
    assert ("retries disabled for this run" in err) == (limits.get("max_remote_actions") == 0)


def test_deferred_answer_rechecks_available_actions_before_prompt(case, script):
    script(("open_question", ASK))
    question, = case.cli("run", "--json")[1]["open_questions"]
    with case.store.writer():
        case.store.update_run(budgets={"max_actions": 1})
    code, result, err = case.cli("answer", "--question-id", question["question_id"], tty=True, answer="ignored\n")
    assert code == 2 and result["status"] == "budget_exhausted" and "Answer >" not in err
    assert case.store.questions()[question["question_id"]]["status"] == "open"


def test_last_two_actions_allow_question_and_answer_then_final_assessment(case, script):
    with case.store.writer():
        case.store.update_run(budgets={"max_actions": 2})
    seen = script(("open_question", ASK), "Review Pool3.\n\x1b[2J")
    code, result, err = case.cli("run", "--interactive", answer="a" * 4001 + "\nPool3\n")
    assert code == 0 and result["status"] == "awaiting_review", result
    assert "Pool3" in seen[1][-1].content and len(case.store.action_keys()) == 2
    assert err.count("Answer >") == 2 and "exceeds" in err and "\x1b" not in err


def test_approval_is_separate_and_recovery_precedes_any_new_call(case, script, monkeypatch):
    seen = script(("ensure_collection", COLLECT))
    submit = Mock(side_effect=TimeoutError("PRIVATE"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    code, result, err = case.cli("run", "--interactive", answer="yes\n")
    assert code == 2 and result["status"] == "authorization_required", result
    question, = result["open_questions"]
    assert "grant" in err and "Answer >" not in err and not case.store.grants()
    assert case.cli("answer", "--question-id", question["question_id"], answer="yes\n")[0] == 1
    assert case.cli("run", "--json")[1]["status"] == "authorization_required" and len(seen) == 1
    submit.assert_not_called()
    authority.add_grant(case.store, tier="bounded_remote", actions=["ensure_collection"],
                        client_ids=[CLIENT], granted_by="PRIVATE-OPERATOR", max_uses=1)
    monkeypatch.setattr(driver.Binding, "context", lambda self, store, actor: actions.Context(
        actor=actor, case_root=self.case_root, api_factory=lambda: nullcontext(object())))
    code, result, err = case.cli("run")
    assert result["status"] == "reconcile_required" and "PRIVATE" not in str((result, err))
    assert json.loads(seen[1][-1].content)["active_grants"][0]["actions"] == ["ensure_collection"]
    assert "PRIVATE-OPERATOR" not in str(seen)
    assert code == 2 and len(result["pending_intents"]) == 1
    key = result["pending_intents"][0]["key"]
    assert case.store.ledger.use(key)["recovery_inputs"] == COLLECT
    assert case.cli("run")[1]["status"] == "reconcile_required" and len(seen) == 2
    submit.assert_called_once()


@pytest.mark.parametrize("call", [
    ("execute", {"command": "blocked"}), ("task", {}), ("grant", {}), ("close_run", {}),
    ("answer_question", {}), ("ensure_collection", {**COLLECT, "retry_failed_flows": True}),
    ("record_lead", {**LEAD, "scope": {"override": "any"}}),
    ("render_report", {"output_dir": "/tmp", "request_id": "req", "client_id": CLIENT}),
    [("record_lead", LEAD), ("open_question", ASK)],
])
def test_unavailable_or_parallel_tools_never_execute(case, script, call):
    seen = script(call)
    code, result, _ = case.cli("run", "--json")
    assert code == 2 and result["status"] in ("invalid_tool", "parallel_actions_refused"), result
    assert len(seen) == 1 and not case.store.action_keys() and not case.store.grants()


def test_step_limit_and_replay(case, script):
    seen = script(("record_lead", LEAD), ("open_question", ASK))
    code, result, _ = case.cli("run", "--max-steps", "1")
    assert code == 2 and result["status"] == "step_limit" and len(seen) == 2
    assert len(case.store.leads()) == 1 and not case.store.questions()
    script(("record_lead", LEAD), ("record_lead", LEAD))
    code, result, _ = case.cli("run")
    assert code == 2 and result["status"] == "repeated_action"
    assert result["steps"][0]["replayed"] and len(case.store.leads()) == 1


def test_no_invocation_on_closed_busy_or_exhausted_runs(case, monkeypatch):
    monkeypatch.setattr(planner, "prepare", lambda _: pytest.fail("unexpected planner call"))
    with case.store.key_lock("deepagents-driver"):
        assert case.cli("run")[1]["status"] == "in_progress"
    with case.store.writer():
        case.store.update_run(budgets={"max_actions": 0})
    assert case.cli("run")[1]["status"] == "budget_exhausted"
    with case.store.writer():
        case.store.update_run(status="closed")
    assert case.cli("run")[1]["status"] == "run_closed"


@pytest.mark.parametrize("args", [
    ["--client", CLIENT], ["--goal", "New scope"], ["--max-actions", "3"], ["--max-steps", "0"],
    ["--max-steps", "65"], ["--json", "--interactive"], ["--org-id", "another"],
])
def test_invalid_resume_never_invokes_model(case, args, monkeypatch):
    monkeypatch.setattr(planner, "prepare", lambda _: pytest.fail("unexpected planner call"))
    assert case.cli("run", *args)[0] == 1


def test_new_run_requires_exact_scope_and_checks_configuration_first(case, monkeypatch):
    monkeypatch.setattr(driver, "start", lambda *a, **k: pytest.fail("unexpected server access"))
    assert case.cli("run", "--goal", "look", start=True)[0] == 1
    monkeypatch.setattr(planner, "prepare", Mock(side_effect=RuntimeError("Install vraptor[deepagents]")))
    assert "deepagents" in case.cli("run", "--goal", "look", "--client", CLIENT, start=True)[1]["message"]


def test_private_failure_details_stay_out_of_cli(case, monkeypatch):
    monkeypatch.setattr(planner, "prepare", lambda _: object())
    monkeypatch.setattr(planner, "_invoke", Mock(side_effect=RuntimeError("PRIVATE")))
    code, result, err = case.cli("run")
    assert code == 1 and result["run_id"] == case.store.root.name and "PRIVATE" not in str((result, err))
    assert views.status(case.store)["usage"]["actions"] == 0
