"""Route resolution, profile preservation and safe diagnostic display."""
import json
import tomllib

import pytest

from vraptor.agent import cli, config, manage, sources
from vraptor.agent.command import build_parser
from vraptor.analyze.limits import execution_for_stage, resolve_analysis_limits


def settings(tmp_path, bindings=None):
    data = {
        "schema_version": 2,
        "selection": {"default_profile": "base"},
        "profiles": {
            name: {"provider": "openai", "model": name, "api_key_env": "SYNTHETIC_KEY"}
            for name in ("base", "fast", "review")
        },
    }
    if bindings is not None:
        data["routing"] = bindings
    path = tmp_path / "agents.toml"
    path.write_text(manage._toml(data))
    return {
        "repo_root": tmp_path, "cli_values": {"config_file": str(path)},
        "process_environment": {"HOME": str(tmp_path), "SYNTHETIC_KEY": "private-fixture-key"},
    }


@pytest.mark.parametrize("bindings", [None, {}])
def test_legacy_and_empty_table_reuse_one_default(tmp_path, bindings):
    kw = settings(tmp_path, bindings)
    execution = config.resolve_agent_execution(**kw)
    assert execution.route_set is None
    assert not config.routing_configured(**kw)
    routes = config.resolve_route_set(**kw)
    assert set(routes.routes) == {"high-volume", "reasoning", "synthesis", "planner"}
    assert all(value is routes.default for value in routes.routes.values())
    payload = cli.agent_configuration_payload(execution, resolve_analysis_limits({}, execution=execution))
    assert payload["analysis_routing"]["bindings"] == {}
    assert {row["model"] for row in payload["analysis_routing"]["profiles"].values()} == {"base"}


@pytest.mark.parametrize("role", ["high-volume", "reasoning", "synthesis", "planner"])
def test_saved_binding_is_automatic_and_only_changes_its_role(tmp_path, role, capsys):
    kw = settings(tmp_path, {role: "review"})
    execution = config.resolve_agent_execution(**kw)
    routes = execution.route_set
    assert routes.configured and routes.routes[role].model == "review"
    assert all(member is routes.default for name, member in routes.routes.items() if name != role)
    payload = cli.agent_configuration_payload(execution, resolve_analysis_limits({}, execution=execution))
    assert payload["analysis_routing"]["bindings"] == {role: "review"}
    cli.print_ai_report(payload, "summary")
    assert f"Model routing: automatic (configured for {role})" in capsys.readouterr().out


def test_planner_cli_overrides_environment_and_saved_profile(tmp_path):
    kw = settings(tmp_path, {"planner": "base"})
    kw["process_environment"]["AI_SKILLS_ROUTE_PLANNER_PROFILE"] = "fast"
    assert config.resolve_route_set(**kw).routes["planner"].model == "fast"
    args = build_parser().parse_args(["--route-profile", "planner=review"])
    kw["cli_values"].update(cli.agent_config_cli_values(args))
    routes = config.resolve_route_set(**kw)
    assert routes.bindings == {"planner": "review"}
    assert routes.routes["planner"].model == "review"


def test_shared_model_with_different_effort_keeps_distinct_stage_profiles(tmp_path, capsys):
    kw = settings(tmp_path, {"high-volume": "fast", "reasoning": "review",
                             "synthesis": "base", "planner": "base"})
    path = tmp_path / "agents.toml"
    data = sources.read_config(path)
    data["profiles"]["fast"].update(model="gpt-6-luna", reasoning_effort="medium")
    data["profiles"]["review"].update(model="gpt-6-luna", reasoning_effort="xhigh")
    data["profiles"]["base"].update(model="gpt-6.1-terra", reasoning_effort="medium")
    path.write_text(manage._toml(data))
    execution = config.resolve_agent_execution(**kw)
    assert execution_for_stage(execution, "triage").reasoning_effort == "medium"
    assert execution_for_stage(execution, "assessment").reasoning_effort == "xhigh"
    assert execution_for_stage(execution, "autoruns-assessment").reasoning_effort == "xhigh"
    planner = execution.route_set.routes["planner"]
    assert planner.model == "gpt-6.1-terra"
    assert execution_for_stage(execution, "host-synthesis") is planner
    assert execution_for_stage(execution, "hunt-synthesis") is planner
    payload = cli.agent_configuration_payload(execution, resolve_analysis_limits({}, execution=execution))
    cli.print_ai_report(payload, "summary")
    summary = capsys.readouterr().out
    assert "high-volume: fast (openai/gpt-6-luna, medium)" in summary
    assert "reasoning: review (openai/gpt-6-luna, xhigh)" in summary
    assert "planner: base (openai/gpt-6.1-terra, medium)" in summary


def test_route_precedence_fallback_and_shared_profiles(tmp_path, monkeypatch):
    kw = settings(tmp_path, {"high-volume": "base", "synthesis": "base"})
    kw["process_environment"]["AI_SKILLS_ROUTE_SYNTHESIS_PROFILE"] = "review"
    kw["process_environment"]["AI_SKILLS_ROUTE_HIGH_VOLUME_PROFILE"] = "review"
    args = build_parser().parse_args([
        "--route-profile", "high-volume=fast", "--route-profile", "reasoning=base",
    ])
    kw["cli_values"].update(cli.agent_config_cli_values(args))
    assert config.routing_configured(**kw)
    read = sources.read_config
    reads = []

    def observe(path, **kwargs):
        reads.append(path)
        return read(path, **kwargs)

    monkeypatch.setattr(sources, "read_config", observe)
    execution = config.resolve_agent_execution(**kw)
    assert len(reads) == 1
    routes = execution.route_set
    assert routes.configured and routes.default.model == "base"
    assert routes.routes["high-volume"].model == "fast"
    assert routes.routes["reasoning"] is routes.default
    assert routes.routes["synthesis"].model == "review"
    assert routes.routes["planner"] is routes.default
    payload = cli.agent_configuration_payload(execution, resolve_analysis_limits({}, execution=execution))
    profiles = payload["analysis_routing"]["profiles"]
    assert profiles["high-volume"]["execution_profile"] == "fast"
    assert profiles["planner"]["model"] == "base"
    assert payload["analysis_routing"]["bindings"] == {
        "high-volume": "fast", "reasoning": "base", "synthesis": "review",
    }
    assert "private-fixture-key" not in json.dumps(payload)
    assert "private-fixture-key" not in repr(routes)


def test_unbound_route_uses_invocation_default(tmp_path):
    kw = settings(tmp_path, {"high-volume": "fast"})
    kw["cli_values"]["execution_profile"] = "review"
    routes = config.resolve_route_set(**kw)
    assert routes.routes["planner"] is routes.default
    assert routes.default.model == "review"


@pytest.mark.parametrize(("bindings", "env", "flags"), [
    ({"bad": "base"}, {}, []),
    ({"reasoning": "missing"}, {}, []),
    ({}, {"AI_SKILLS_ROUTE_NEW_PROFILE": "fast"}, []),
    ({}, {"AI_SKILLS_ROUTE_HIGH_VOLUME_PROFILE": "missing"}, []),
    ({"decision": "review"}, {}, []),
    ({}, {"AI_SKILLS_ROUTE_DECISION_PROFILE": "review"}, []),
    ({}, {}, ["decision=review"]),
    ({}, {}, ["planner=missing"]),
    ({}, {}, ["other=base"]),
    ({}, {}, ["high-volume=bad name"]),
    ({}, {}, ["synthesis"]),
])
def test_rejects_unknown_and_malformed_bindings(tmp_path, bindings, env, flags):
    kw = settings(tmp_path, bindings)
    kw["process_environment"].update(env)
    kw["cli_values"]["route_profile"] = flags
    with pytest.raises(RuntimeError):
        config.resolve_route_set(**kw)


def test_setup_rename_preserves_routing_bindings_and_evidence_budget(tmp_path):
    kw = settings(tmp_path, {"high-volume": "fast", "reasoning": "review", "synthesis": "review"})
    path = tmp_path / "agents.toml"
    document = sources.normalize_document(sources.read_config(path))
    document["profiles"]["fast"]["max_analysis_item_tokens"] = 16384
    manage._rename_profile(document, "review", "synthesis.v2")
    path.write_text(manage._toml(document))
    assert tomllib.loads(path.read_text())["routing"] == {
        "high-volume": "fast", "reasoning": "synthesis.v2", "synthesis": "synthesis.v2",
    }
    routes = config.resolve_route_set(**kw)
    assert routes.routes["synthesis"].model == "review"
    assert routes.routes["planner"] is routes.default
    assert routes.routes["high-volume"].route.analysis_profile["max_analysis_item_tokens"] == 16384
    document["profiles"]["fast"]["max_analysis_item_tokens"] = "max"
    with pytest.raises(RuntimeError):
        sources.normalize_document(document)


def test_region_guard_compares_selected_profiles_including_default(tmp_path):
    kw = settings(tmp_path, {"synthesis": "review"})
    path = tmp_path / "agents.toml"
    document = sources.read_config(path)
    document["profiles"]["base"]["region"] = "EU"
    document["profiles"]["review"]["region"] = "eu"
    document["profiles"]["fast"]["region"] = "us"
    path.write_text(manage._toml(document))
    execution = config.resolve_agent_execution(**kw)
    assert config.resolved_route_profiles(execution)["planner"]["region"] == "eu"
    # The default remains reachable as the fallback for a malformed runtime request.
    kw["cli_values"]["route_profile"] = ["synthesis=fast"]
    with pytest.raises(RuntimeError, match="different regions"):
        config.resolve_agent_execution(**kw)
    # Untagged profiles remain usable; missing tags cannot establish residency.
    del document["profiles"]["fast"]["region"]
    path.write_text(manage._toml(document))
    execution = config.resolve_agent_execution(**kw)
    assert "region" not in config.resolved_route_profiles(execution)["synthesis"]
