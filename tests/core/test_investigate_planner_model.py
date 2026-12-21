"""Offline planner configuration checks, including installations without LangChain."""
import asyncio
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vraptor.agent.config import resolve_route_set
from vraptor.investigate import planner_model


@pytest.fixture
def profile_env(tmp_path, monkeypatch):
    # Resolve real profiles and Codex bindings against synthetic credentials only.
    (tmp_path / "gateway.toml").write_text("""
model = "gateway-deployment"
model_provider = "azure"
[model_providers.azure]
base_url = "https://gateway.test/openai/v1/"
env_key = "GATEWAY_KEY"
wire_api = "responses"
query_params = { region = "example" }
env_http_headers = { X-Test = "HEADER_VALUE" }
""")
    config = tmp_path / "agents.toml"
    config.write_text("""
schema_version = 2
[selection]
default_profile = "base"
[profiles.base]
provider = "openai"
transport = "api"
model = "base-model"
api_key_env = "BASE_KEY"
[profiles.plan]
source = { kind = "codex", path = "gateway.toml" }
transport = "api"
reasoning_effort = "high"
timeout_seconds = 40
max_retries = 1
[routing]
planner = "plan"
""")
    env = {"HOME": str(tmp_path), "GATEWAY_KEY": "planner-test-key", "HEADER_VALUE": "test-header",
           "BASE_KEY": "base-test-key", "AZURE_OPENAI_API_VERSION": "test-version"}

    def resolve(*, cli_values):
        return resolve_route_set(repo_root=tmp_path, process_environment=env,
                                 cli_values={"config_file": str(config), **cli_values})

    monkeypatch.setattr(planner_model, "resolve_route_set", resolve)
    return env


@pytest.fixture
def planner(profile_env, monkeypatch):
    client = Mock()
    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=client))
    return client, profile_env


def test_real_client_keeps_gateway_credentials_out_of_model_metadata(profile_env):
    pytest.importorskip("langchain_openai")
    model = planner_model.create_planner_model()
    try:
        for client in (model.root_client, model.root_async_client):
            assert client.default_headers["X-Test"] == "test-header"
            assert client.default_query["region"] == "example"
        for metadata in (repr(model), str(model.to_json()), str(model.model_dump())):
            assert "planner-test-key" not in metadata and "test-header" not in metadata
            assert "test-version" not in metadata
    finally:
        model.root_client.close()
        asyncio.run(model.root_async_client.close())


def test_configured_planner_route_uses_stateless_azure_responses(planner):
    client, _ = planner
    assert planner_model.create_planner_model() is client.return_value
    options = client.call_args.kwargs
    assert options["model"] == "gateway-deployment"
    assert options["api_key"] == "planner-test-key"
    assert options["base_url"] == "https://gateway.test/openai/v1/"
    assert options["default_query"] == {"region": "example", "api-version": "test-version"}
    assert options["default_headers"] == {"X-Test": "test-header"}
    assert options["timeout"] == 40 and options["max_retries"] == 1
    assert options["reasoning_effort"] == "high"
    assert options["use_responses_api"] is True and options["store"] is False
    assert options["include"] == ["reasoning.encrypted_content"]


def test_planner_override_only_affects_that_invocation(planner):
    client, _ = planner
    planner_model.create_planner_model("base")
    options = client.call_args.kwargs
    assert options["model"] == "base-model"
    assert options["api_key"] == "base-test-key"
    assert options["base_url"] == "https://api.openai.com/v1/"
    assert options["default_headers"] is None and options["default_query"] is None
    planner_model.create_planner_model()
    assert client.call_args.kwargs["model"] == "gateway-deployment"


def test_synthesis_binding_does_not_replace_default_planner(planner, tmp_path):
    client, _ = planner
    path = tmp_path / "agents.toml"
    path.write_text(path.read_text().replace('planner = "plan"', 'synthesis = "plan"'))
    planner_model.create_planner_model()
    assert client.call_args.kwargs["model"] == "base-model"
    planner_model.create_planner_model("plan")
    assert client.call_args.kwargs["model"] == "gateway-deployment"
    planner_model.create_planner_model()
    assert client.call_args.kwargs["model"] == "base-model"


@pytest.mark.parametrize("env_patch", [
    {"GATEWAY_KEY": "", "AZURE_OPENAI_API_KEY": "must-not-fall-back"},
    {"AZURE_OPENAI_AUTH_MODE": "entra"},
    {"AI_SKILLS_ANALYST_AGENT_ENABLED": "false"},
])
def test_unsupported_or_unavailable_profile_never_builds_client(planner, env_patch):
    client, env = planner
    env.update(env_patch)
    with pytest.raises((ValueError, RuntimeError), match="planner"):
        planner_model.create_planner_model()
    client.assert_not_called()


def test_reject_unknown_profile_and_suppress_provider_secrets(planner):
    client, _ = planner
    with pytest.raises(RuntimeError, match="--planner-profile"):
        planner_model.create_planner_model("missing")
    client.assert_not_called()
    client.side_effect = ValueError("leaked planner-test-key and test-header")
    with pytest.raises(RuntimeError, match="planner client") as failed:
        planner_model.create_planner_model()
    assert "planner-test-key" not in str(failed.value) and "test-header" not in str(failed.value)


def test_missing_planner_extra_is_actionable(monkeypatch):
    monkeypatch.setitem(sys.modules, "langchain_openai", None)
    with pytest.raises(RuntimeError, match=r"vraptor\[deepagents\]"):
        planner_model.create_planner_model()
