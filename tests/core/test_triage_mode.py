"""Operation-wide activation and stage identities for split analysis."""

from types import SimpleNamespace

import pytest

from vraptor import settings
from vraptor.analyze import limits, triage_mode


@pytest.mark.parametrize("value", [None, "", "  "])
def test_new_analysis_defaults_to_split_and_restores_after_legacy_resume(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(triage_mode.ENV_KEY, raising=False)
    else:
        monkeypatch.setenv(triage_mode.ENV_KEY, value)
    assert triage_mode.selected() == "triage-assessment"
    with triage_mode.resume(None):
        assert triage_mode.enabled()
    with triage_mode.resume(triage_mode.LEGACY):
        assert not triage_mode.enabled()
    assert triage_mode.enabled()


def test_split_selection_uses_the_operation_environment(monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, "legacy")
    assert triage_mode.selected() == "legacy"
    snapshot = SimpleNamespace(environment={triage_mode.ENV_KEY: "triage-assessment"})
    with settings.activate(snapshot):
        assert triage_mode.enabled()
    assert not triage_mode.enabled()
    monkeypatch.setenv(triage_mode.ENV_KEY, "unknown")
    with pytest.raises(ValueError, match=triage_mode.ENV_KEY):
        triage_mode.enabled()


def test_ai_config_shows_default_and_effective_contract_independently(monkeypatch, tmp_path):
    from vraptor.agent import cli, config

    monkeypatch.setenv(triage_mode.ENV_KEY, "legacy")
    defaults = cli.application_defaults_payload()["analysis_routing"]
    assert defaults["contract"] == "triage-assessment"
    assert defaults["stage_defaults"]["assessment"] == "reasoning"
    execution = config.resolve_agent_execution(repo_root=tmp_path, process_environment={"HOME": str(tmp_path)},
                                               allow_missing_credentials=True)
    effective = cli.agent_configuration_payload(execution, limits.resolve_analysis_limits({}))["analysis_routing"]
    assert effective["contract"] == "legacy" and "assessment" not in effective["stage_defaults"]


def test_new_stages_are_only_advertised_in_the_split_catalog():
    legacy = limits.routing_catalog()["stage_defaults"]
    active = limits.routing_catalog(split=True)["stage_defaults"]
    assert {stage: route for stage, route in active.items() if stage not in legacy} == {
        "triage": "high-volume",
        "assessment": "reasoning",
        "autoruns-assessment": "reasoning",
    }


def test_resume_rejects_corrupt_marker_even_with_explicit_override(monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    with pytest.raises(ValueError, match="saved analysis contract"), triage_mode.resume("invalid"):
        pytest.fail("invalid resume reached the analysis")


def test_invalid_selector_precedes_host_or_hunt_analysis(monkeypatch):
    from vraptor.hunt import command

    monkeypatch.setenv(triage_mode.ENV_KEY, "typo")
    with pytest.raises(ValueError, match=triage_mode.ENV_KEY), triage_mode.resume(None):
        pytest.fail("invalid selector reached host analysis")
    with pytest.raises(ValueError, match=triage_mode.ENV_KEY):
        command.command_analyze(SimpleNamespace())
