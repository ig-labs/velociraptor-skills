"""Exercise the installed Deep Agents graph and Responses SDK without leaving the process."""
from functools import partial
import json
import socket

import pytest

from vraptor import cli
from vraptor.agent.config import resolve_route_set
from vraptor.collect import requests as collection
from vraptor.investigate import actions, planner_model
from vraptor.investigate.store import RunStore


@pytest.mark.parametrize("budgets", [
    {}, {"max_remote_actions": 0}, {"max_actions": 1, "max_remote_actions": 0},
    {"max_model_tokens": 1}, {"max_model_tokens": 2_000_000},
])
def test_cli_resumes_run_through_real_gateway_tool_roundtrip(tmp_path, monkeypatch, capsys, budgets):
    pytest.importorskip("deepagents")
    pytest.importorskip("langchain_openai")
    # Use the same HTTP client as the installed OpenAI SDK (httpx or httpx2).
    from langchain_openai._compat import httpx

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_kw: pytest.fail("Unexpected DNS lookup"))

    config = tmp_path / "profiles.toml"
    config.write_text("""
schema_version = 2
[selection]
default_profile = "analysis"
[profiles.analysis]
provider = "openai"
transport = "api"
model = "chunk-model"
api_key_env = "TEST_CREDENTIAL"
[profiles.planner]
provider = "azure_openai"
transport = "api"
model = "planner-model"
base_url = "https://planner.test/"
api_key_env = "TEST_CREDENTIAL"
max_retries = 1
[routing]
planner = "planner"
""")
    sentinel = "synthetic-planner-credential"
    env = {"HOME": str(tmp_path), "AI_SKILLS_ANALYST_AGENT_CONFIG_FILE": str(config),
           "TEST_CREDENTIAL": sentinel}
    monkeypatch.setattr(planner_model, "resolve_route_set", partial(
        resolve_route_set, repo_root=tmp_path, process_environment=env))
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    goal = "Assess the new service on host01"
    store = RunStore.create(
        tmp_path, "synthetic", goal=goal, actor="operator", skill_version="test", budgets=budgets,
        scope={"server_identity": "test-server", "org_id": "root",
               "clients": [{"hostname": "host01", "client_id": "C.1234"}]},
    )
    lead = {"title": "Service origin", "question": "Who installed it?"}
    assessment = "Service origin requires review."
    outputs = [
        {"type": "function_call", "name": "record_lead", "call_id": "call_1",
         "id": "fc_1", "arguments": json.dumps(lead), "status": "completed"},
        {"type": "message", "id": "msg_2", "role": "assistant", "status": "completed",
         "content": [{"type": "output_text", "text": assessment, "annotations": []}]},
    ]
    calls = []

    def respond(self, request, **kwargs):
        if str(request.url) != "https://planner.test/openai/v1/responses" or len(calls) >= len(outputs):
            pytest.fail("Unexpected planner request")
        assert request.headers["authorization"] == f"Bearer {sentinel}"
        calls.append(json.loads(request.content))
        return httpx.Response(200, request=request, json={
            "id": f"resp_{len(calls)}", "object": "response", "status": "completed",
            "model": "planner-model", "output": [outputs[len(calls) - 1]],
            "usage": {"input_tokens": 25, "output_tokens": 15, "total_tokens": 40},
        })

    async def async_respond(self, request, **kwargs):
        return respond(self, request, **kwargs)

    monkeypatch.setattr(httpx.Client, "send", respond)
    monkeypatch.setattr(httpx.AsyncClient, "send", async_respond)
    code = cli.main(["investigate", "run", "--id", "synthetic", "--case-root", str(tmp_path),
                     "--run", store.root.name])
    out, err = capsys.readouterr()
    assert sentinel not in out + err
    result = json.loads(out)
    if budgets.get("max_model_tokens") == 1:
        assert code == 2 and result["status"] == "budget_exhausted"
        assert not calls and result["model_turns"] == 0
        assert result["usage"]["model_tokens_denied"] == 1
        return
    assert code == 0, out
    if "max_model_tokens" in budgets:
        assert result["usage"]["model_tokens"] == 80
        assert result["usage"]["model_tokens_remaining"] == budgets["max_model_tokens"] - 80
    assert result["status"] == "awaiting_review" and result["assessment"] == assessment
    assert result["model_turns"] == 2 and result["run_id"] == store.root.name
    assert len(calls) == 2 and goal in json.dumps(calls[0]["input"])
    allowed = actions.CATALOGUE.keys() - {"answer_question", "revise_goal", "close_run", "hunt_lookup",
                                          "host_analysis"}
    if budgets.get("max_remote_actions") == 0:
        allowed -= {"ensure_collection", "hunt_retry_missing", "hunt_create"}
    if budgets.get("max_actions") == 1:
        allowed -= {"open_question"}
    for index, body in enumerate(calls):
        assert body["model"] == "planner-model" and body["store"] is False
        assert sentinel not in json.dumps(body)
        if budgets.get("max_actions") == 1 and index == 1:
            assert not body.get("tools") and "parallel_tool_calls" not in body
            continue
        assert body["parallel_tool_calls"] is False
        assert all(tool["type"] == "function" for tool in body["tools"])
        assert {tool["name"] for tool in body["tools"]} == allowed
        assert all(tool["strict"] is False for tool in body["tools"])
        assert all("type" in prop for tool in body["tools"] for prop in tool["parameters"]["properties"].values())
        assert all("output_dir" not in tool["parameters"]["properties"] for tool in body["tools"])
    receipt, = store.receipts()
    assert receipt["action"] == "record_lead" and receipt["status"] == "completed"
    assert [step["key"] for step in result["steps"]] == [receipt["key"]]
    lead_id = receipt["result"]["lead_id"]
    assert list(store.leads()) == [lead_id] and store.leads()[lead_id]["question"] == lead["question"]
    reply, = [item for item in calls[1]["input"] if item.get("type") == "function_call_output"]
    assert reply["call_id"] == "call_1" and lead_id in reply["output"]
    assert sentinel not in json.dumps([store.events(), receipt])
    usage_log = (tmp_path / "synthetic" / "logs" / "token-usage.jsonl").read_text()
    assert all(raw not in usage_log for raw in (sentinel, goal, assessment))
    records = [json.loads(line) for line in usage_log.splitlines()]
    turns = [item for item in records if item["event"] == "request_usage"]
    assert len(turns) == 2
    for item in turns:
        assert item["provider"] == "azure_openai" and item["model"] == "planner-model"
        assert item["route"] == "planner" and item["total_tokens"] == 40
