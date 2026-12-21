import json

import pytest
import test_flow_analysis as fixtures

from vraptor.analyze import coordinator, flagged_items, flow_runtime, triage, triage_assessment, triage_mode


@pytest.fixture
def fixture():
    return fixtures.FlowAnalysisTest()


def hunt_identity(spec, **kwargs):
    return coordinator.analysis_id_for(
        scope_type="hunt", question="What is suspicious?", profile_hash="profile",
        policy_limits={"maximum_input_tokens": 10_000}, spec=spec, **kwargs,
    )


def test_hunt_identity_fingerprints_only_candidate_stages(monkeypatch, fixture):
    spec = fixture.routed_spec()
    monkeypatch.setattr(triage_mode, "enabled", lambda: False)
    legacy = hunt_identity(spec)
    assert hunt_identity(fixture.spec()) == "analysis-v1-1320358e7b4eabf1b9b768e589fb168c"
    assert hunt_identity(fixture.routed_spec(reasoning="changed")) == legacy

    monkeypatch.setattr(triage_mode, "enabled", lambda: True)
    current = hunt_identity(spec)
    assert current != legacy
    assert hunt_identity(fixture.routed_spec(chunks="changed")) != current
    assert hunt_identity(fixture.routed_spec(reasoning="changed")) != current
    assert hunt_identity(fixture.routed_spec(synthesis="changed")) == current
    assessment_limits = spec.route_set.analysis_limits.for_route("reasoning").as_dict()
    assert hunt_identity(spec, assessment_limits=assessment_limits) == current
    assessment_limits["maximum_input_tokens"] -= 1
    assert hunt_identity(spec, assessment_limits=assessment_limits) != current


@pytest.mark.parametrize("module, name", [
    (flagged_items, "SCHEMA_VERSION"),
    (triage, "TRIAGE_CONTRACT"),
    (triage_assessment, "ASSESSMENT_CONTRACT"),
])
def test_unrouted_p2_hunt_requires_exact_contract(monkeypatch, fixture, module, name):
    monkeypatch.setattr(triage_mode, "enabled", lambda: True)
    spec = fixture.spec()
    first = hunt_identity(spec)
    monkeypatch.setattr(module, name, "modified-contract")
    assert hunt_identity(spec) != first


def test_hunt_update_preserves_checkpoint_when_reasoner_changes(monkeypatch, tmp_path, fixture):
    monkeypatch.setattr(triage_mode, "enabled", lambda: True)
    api = fixtures.FakeFlowApi(
        [fixtures.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "signal"}]},
    )
    result = fixture.run_analysis(api, tmp_path, spec=fixture.routed_spec())
    assert result["synthesis_status"] == "complete"
    state_path = tmp_path / "analysis" / "hunt-analysis-state.json"
    prior = state_path.read_bytes()
    with pytest.raises(RuntimeError, match="requires a successful full hunt analysis checkpoint"):
        fixture.run_analysis(api, tmp_path, spec=fixture.routed_spec(reasoning="new"), update=True)
    assert state_path.read_bytes() == prior


@pytest.mark.parametrize("routed", [False, True])
def test_hunt_update_inherits_p2_and_keeps_candidates(monkeypatch, tmp_path, fixture, routed):
    spec = fixture.routed_spec() if routed else fixture.spec()
    api = fixtures.FakeFlowApi(
        [fixtures.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "signal"}]},
    )
    state_path = tmp_path / "analysis" / "hunt-analysis-state.json"
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    fixture.run_analysis(api, tmp_path, spec=spec)
    checkpoint = json.loads(state_path.read_text())["checkpoint"]
    assert checkpoint["analysis_contract"] == triage_mode.P2
    assert checkpoint["accepted_result"]["findings"]

    monkeypatch.delenv(triage_mode.ENV_KEY)
    api.cutoff = "2026-08-13T11:00:00Z"
    update = fixture.run_analysis(api, tmp_path, spec=spec, update=True)
    resumed = json.loads(state_path.read_text())["checkpoint"]
    assert update["reviewed_row_count"] == 0
    assert update["analysis_contract"] == resumed["analysis_contract"] == triage_mode.P2
    assert resumed["accepted_result"] == checkpoint["accepted_result"]
    assert resumed["accepted_fingerprint"] == checkpoint["accepted_fingerprint"]

    before = state_path.read_bytes()
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    with pytest.raises(RuntimeError, match="requires a successful full hunt analysis checkpoint"):
        fixture.run_analysis(api, tmp_path, spec=spec, update=True)
    assert state_path.read_bytes() == before


@pytest.mark.parametrize("routed", [False, True])
def test_hunt_update_without_contract_marker_keeps_legacy_checkpoint(monkeypatch, tmp_path, fixture, routed):
    spec = fixture.routed_spec() if routed else fixture.spec()
    api = fixtures.FakeFlowApi(
        [fixtures.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "signal"}]},
    )
    path = tmp_path / "analysis" / "hunt-analysis-state.json"
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    fixture.run_analysis(api, tmp_path, spec=spec)
    previous = json.loads(path.read_text())["checkpoint"]
    assert "analysis_contract" not in previous
    monkeypatch.delenv(triage_mode.ENV_KEY)
    assert triage_mode.enabled()
    api.cutoff = "2026-08-13T11:00:00Z"
    update = fixture.run_analysis(api, tmp_path, update=True, spec=spec)
    resumed = json.loads(path.read_text())["checkpoint"]
    assert update["reviewed_row_count"] == 0
    assert "analysis_contract" not in resumed
    assert resumed["row_count"] == previous["row_count"] == 1
    assert resumed["generation"] == previous["generation"] + 1
    if routed:
        assert resumed["accepted_fingerprint"] == previous["accepted_fingerprint"]
    assert triage_mode.enabled()


def test_hunt_update_rejects_unknown_saved_contract(monkeypatch, tmp_path, fixture):
    api = fixtures.FakeFlowApi(
        [fixtures.flow_row("C.1", "F.1")], {("C.1", "F.1"): [{"Value": "signal"}]},
    )
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    fixture.run_analysis(api, tmp_path)
    path = tmp_path / "analysis" / "hunt-analysis-state.json"
    state = json.loads(path.read_text())
    state["checkpoint"]["analysis_contract"] = "unrecognized-contract"
    path.write_text(json.dumps(state))
    monkeypatch.delenv(triage_mode.ENV_KEY)
    prior = path.read_bytes()
    report_path = tmp_path / "analysis-hunt.md"
    prior_report = report_path.read_bytes()
    with pytest.raises(ValueError, match="(?i)contract"):
        fixture.run_analysis(api, tmp_path, update=True)
    assert path.read_bytes() == prior
    assert report_path.read_bytes() == prior_report


@pytest.mark.parametrize("change_reasoner", [False, True])
def test_detectraptor_partition_replay_binds_reasoner(monkeypatch, tmp_path, fixture, change_reasoner):
    monkeypatch.setattr(triage_mode, "enabled", lambda: True)
    artifact = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT
    inventory = [fixtures.flow_row("C.1", "F.1", artifact=artifact)]
    rows = {("C.1", "F.1"): [{"Detection": {"Name": "Rule"}, "Message": "one"}]}
    first_api = fixtures.FlakyDetectionApi(inventory, rows)
    result = fixture.run_analysis(
        first_api, tmp_path, artifact=artifact, spec=fixture.routed_spec(),
        synthesis=fixture.fallback_synthesis,
    )
    assert result["synthesis_status"] == "complete_with_failures"
    state_path = tmp_path / "analysis" / "hunt-analysis-state.json"
    state = json.loads(state_path.read_text())
    assert state["detectraptor_recovery"]["partitions"][0]["status"] == "completed"

    second_api = fixtures.FlakyDetectionApi(inventory, rows)
    result = fixture.run_analysis(
        second_api, tmp_path, artifact=artifact,
        spec=fixture.routed_spec(reasoning="other" if change_reasoner else "assess"),
    )
    assert result["synthesis_status"] == "complete"
    assert second_api.attempts["direct:Rule"] == int(change_reasoner)
