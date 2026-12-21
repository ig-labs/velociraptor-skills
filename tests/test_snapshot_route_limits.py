"""Exercise offline route selection with native immutable snapshot chunks."""

import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from test_hunt_workflow import write_snapshot_v3
from vraptor.analyze import triage, triage_mode
from vraptor.analyze.limits import AnalysisLimits
from vraptor.artifacts import policy
from vraptor.common.hashing import sha256_file
from vraptor.hunt import analysis, command


@pytest.fixture
def profiles(tmp_path, monkeypatch):
    path = tmp_path / "analyst-agents.toml"
    path.write_text(
        """
schema_version = 2
[selection]
default_profile = "large"
[routing]
high-volume = "large"
reasoning = "small"
[profiles.large]
provider = "anthropic"
model = "claude-sonnet-5"
max_input_tokens = 180000
max_output_tokens = 32000
[profiles.small]
provider = "anthropic"
model = "claude-sonnet-5"
max_input_tokens = 100000
max_output_tokens = 32000
"""
    )
    monkeypatch.setenv("AI_SKILLS_ANALYST_AGENT_CONFIG_FILE", str(path))


@pytest.mark.parametrize(
    ("environment_profile", "flags", "expected_input"),
    [
        (None, [], 100000),
        ("large", [], 180000),
        ("large", ["--route-profile", "reasoning=small"], 100000),
    ],
)
def test_snapshot_plan_uses_effective_artifact_route(
    tmp_path, monkeypatch, profiles, environment_profile, flags, expected_input
):
    path = write_snapshot_v3(
        tmp_path / "snapshots" / "fixture", hunt_id="H.test", artifact="Example",
        rows=[{"ClientId": "C.test", "Message": "synthetic"}],
    )
    if environment_profile:
        monkeypatch.setenv("AI_SKILLS_ROUTE_REASONING_PROFILE", environment_profile)
    catalog = policy.build_artifact_policy(
        profiles={"Example": {"analysis_routes": {"chunk_review": "reasoning"}}}
    )
    monkeypatch.setattr(command.artifact_policy, "load_artifact_policy", lambda refs: catalog)
    args = command.parse_args(["analyze", "--snapshot", str(path), "--snapshot-output", "derived", *flags])
    summary = command.command_analyze(args)["analyses"][0]
    artifact = summary["artifacts"][0]
    manifest = json.loads(Path(artifact["model_review_manifest"]).read_text())
    assert artifact["analysis_route"] == "reasoning"
    assert manifest["analysis_limits"]["maximum_input_tokens"] == expected_input
    assert artifact["source_chunk_token_ceiling"] == manifest["analysis_limits"]["maximum_evidence_tokens_per_item"]


def test_replay_checks_route_ceiling_before_accepting_immutable_rows(tmp_path):
    path = write_snapshot_v3(
        tmp_path, hunt_id="H.test", artifact="Example",
        rows=[{"ClientId": "C.test", "Message": "synthetic" * 100}],
    )
    baseline = AnalysisLimits()
    smaller = replace(baseline, maximum_evidence_tokens_per_item=8)
    limits = replace(baseline, by_route={"reasoning": smaller, "high-volume": baseline})
    with pytest.raises(RuntimeError, match="exceeding the analysis limit of 8"):
        analysis.analyze_snapshot(path, limits=limits, analysis_route="reasoning")
    assert analysis.analyze_snapshot(path, limits=limits, analysis_route="high-volume")["row_count"] == 1


def test_snapshot_capture_fits_the_smallest_replay_route(tmp_path, monkeypatch, profiles):
    api_file = tmp_path / "synthetic.yaml"
    api_file.touch()
    args = command.parse_args(["snapshot", "--id", "test", "--hunt-id", "H.test", "--api-client", str(api_file)])
    monkeypatch.setattr(command, "VeloApiClient", MagicMock())
    monkeypatch.setattr(command, "discover_hunt_rows", lambda *args, **kwargs: [{"hunt_id": "H.test"}])
    capture = MagicMock(return_value={"hunt_id": "H.test", "group": ""})
    monkeypatch.setattr(command, "snapshot_hunt", capture)
    command.command_snapshot(args)
    limits = command.analysis_limits.resolve_planning_limits()
    ceiling = capture.call_args.kwargs["max_tokens"]
    assert ceiling == limits.for_route("reasoning").maximum_evidence_tokens_per_item
    assert ceiling < limits.for_route("high-volume").maximum_evidence_tokens_per_item


def test_snapshot_replay_isolates_triage_metadata_and_preserves_legacy_cache(tmp_path, monkeypatch):
    path = write_snapshot_v3(
        tmp_path / "H.test" / "snapshots" / "fixture", hunt_id="H.test", artifact="Example",
        rows=[{"ClientId": "C.one", "Message": "ordinary\nmultiline value"},
              {"ClientId": "C.one", "Message": "flagged event"}],
    )
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    options = {"limits": AnalysisLimits(), "snapshot_output": "derived"}
    legacy = analysis.analyze_snapshot(path, **options)
    legacy_cache = Path(legacy["chunks"][0]["analysis_file"])
    legacy_bytes = legacy_cache.read_bytes()
    assert "triage_handoff" not in legacy["artifacts"][0]
    assert "confidence" in json.loads(legacy_bytes)["model_review"]["required_output"]

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    active = analysis.analyze_snapshot(path, **options)
    chunk = active["chunks"][0]
    handoff = active["artifacts"][0]["triage_handoff"]
    plan = json.loads(Path(active["artifacts"][0]["model_review_manifest"]).read_text())
    package = plan["packages"][0]
    assert plan["triage_handoff"] == handoff
    assert handoff["stage"] == "triage" and handoff["output_contract"] == triage.TRIAGE_CONTRACT
    assert active["ai_review_status"] == "skipped" and not active["review_complete"]
    assert chunk["analysis_file"] != str(legacy_cache) and active["new_chunk_analysis_count"] == 1
    model_review = json.loads(Path(chunk["analysis_file"]).read_text())["model_review"]
    assert model_review["instructions"] == handoff["instructions"] == triage.instructions()
    assert model_review["required_output"] == ["flag", "ref", "notes"]
    assert "one-based CSV data record" in handoff["reference"]
    assert "vraptor hunt save-flags" in handoff["assessment"]
    assert "vraptor reassess" in handoff["assessment"]
    assert model_review["assessment"] == handoff["assessment"]
    assert package["row_count"] == 2 and package["chunk_hash"] == sha256_file(package["package_csv_file"])
    rows = dict(analysis.iter_canonical_csv_rows_with_line(Path(package["package_csv_file"])))
    flag, = triage.parse_flags("SUSPICIOUS\t2\tFlagged event\nEND", rows)
    assert rows[int(flag["ref"])]["Message"] == "flagged event"

    assert analysis.analyze_snapshot(path, **options)["reused_chunk_analysis_count"] == 1
    changed_route = analysis.analyze_snapshot(path, analysis_route="reasoning", **options)
    assert changed_route["new_chunk_analysis_count"] == 1
    assert changed_route["chunks"][0]["analysis_key"] != chunk["analysis_key"]

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    restored = analysis.analyze_snapshot(path, **options)
    assert restored["reused_chunk_analysis_count"] == 1
    assert Path(restored["chunks"][0]["analysis_file"]) == legacy_cache
    assert legacy_cache.read_bytes() == legacy_bytes
    assert "triage_handoff" not in json.loads(Path(restored["artifacts"][0]["model_review_manifest"]).read_text())


@pytest.mark.parametrize(("artifact", "golden"), [
    ("Windows.Sysinternals.Autoruns", True), ("DetectRaptor.Windows.Example", False),
])
def test_quick_snapshot_exposes_specialist_triage_without_writes(tmp_path, monkeypatch, artifact, golden):
    path = write_snapshot_v3(tmp_path, hunt_id="H.test", artifact=artifact, rows=[{"ClientId": "C.one"}])
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    summary = analysis.analyze_snapshot(path, limits=AnalysisLimits())
    handoff = summary["artifacts"][0]["triage_handoff"]
    assert handoff["instructions"] == triage.instructions(allow_golden=golden)
    assert summary["analysis_dir"] == "" and summary["model_review_manifest"] == ""
    assert not (tmp_path / f"analysis-v{analysis.STACK_ANALYSIS_VERSION}").exists()
