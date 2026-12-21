"""Run frozen synthetic flows through the native host command and score its published checkpoint."""

import asyncio
import csv
import io
import json
from pathlib import Path

import pytest

from p2_matrix_support import record_case
from test_collection_analysis_runtime import synthesis_output
from test_flow_analysis import FakeFlowApi
from test_tiered_routing_parity import model_profile as model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.analyze import command
from vraptor.analyze.limits import resolve_analysis_limits
from vraptor.artifacts.policy import build_artifact_policy
from vraptor.autoruns import golden

CLIENT = "C.1234"
FLOW = "F.synthetic"
ARTIFACTS = {
    "generic-flow": "Example.Execution",
    "autoruns-flow": "Windows.Sysinternals.Autoruns",
    "detectraptor-flow": "DetectRaptor.Windows.Detection.Evtx",
}
MARKERS = ("UnapprovedPayload", "DisabledSensor", "ApprovedRepair", "RoutineHealth", "StableService")
PRIORITIES = ("critical", "high")
SUMMARIES = ("UnapprovedPayload executed.", "DisabledSensor removed monitoring.")


class ExactFlowAPI(FakeFlowApi):
    def __init__(self, artifact, rows):
        super().__init__([], {(CLIENT, FLOW): rows})
        self.artifact = artifact

    def query(self, vql, env=None, **kwargs):
        if "FROM clients()" in vql:
            assert env["ClientId"] == CLIENT
            return [{"client_id": CLIENT, "Hostname": "fixture-host"}]
        return super().query(vql, env, **kwargs)

    def query_file(self, name, env, **_kwargs):
        assert name == "get_flow.vql"
        assert env["client_id"] == CLIENT and json.loads(env["flow_ids"]) == [FLOW]
        return [{"session_id": FLOW, "state": "FINISHED", "RequestedArtifacts": [self.artifact],
                 "artifacts_with_results": [self.artifact], "total_collected_rows": len(self.rows[(CLIENT, FLOW)])}]


def source_fixture(capability):
    if capability == "autoruns-flow":
        rows = [{"Category": "Logon", "Entry": name, "ImagePath": rf"C:\Fixture\{name}.exe",
                 "LaunchString": rf"C:\Fixture\{name}.exe"} for name in MARKERS]
        rows[-1]["LaunchString"] += " --fixture-golden-only-7cad"
        return rows
    if capability == "detectraptor-flow":
        return [{"Detection": {"Name": "Fixture audit"}, "Message": name, "EventID": 1000 + n}
                for n, name in enumerate(MARKERS)]
    return [{"Command": name, "When": f"2026-08-01T00:00:0{n}Z"} for n, name in enumerate(MARKERS)]


def finding_records(prefix):
    records = []
    for row, (priority, summary) in enumerate(zip(PRIORITIES, SUMMARIES), start=1):
        identity = f"{prefix}{row}"
        records.extend([
            f"FINDING\t{identity}\thigh\tExecution\t{summary}",
            f"PRIORITY\t{identity}\t{priority}\tScope-specific fixture assessment.",
            f"EVIDENCE\t{identity}\tS0001-R{row}",
        ])
    return records


def provider_reply(stage, prompt, *, autoruns):
    if stage in {"triage", "chunk"}:
        packet = prompt.split("--- CSV EVIDENCE START ---\n", 1)[1].split("\n--- CSV EVIDENCE END ---", 1)[0]
        source = list(csv.DictReader(io.StringIO(packet)))
        assert len(source) == len(MARKERS)
        for row, (marker, evidence) in enumerate(zip(MARKERS, source), 1):
            assert evidence["_SourceRef"] == f"S0001-R{row}"
            assert any(marker in value for value in evidence.values())
        if stage == "triage":
            assert ("POTENTIAL_GOLDEN<TAB>" in prompt) == autoruns
            flags = [f"SUSPICIOUS\tS0001-R{row}\tReview {name}." for row, name in enumerate(MARKERS[:3], 1)]
            if autoruns:
                flags.append("POTENTIAL_GOLDEN\tS0001-R5\tStable service.")
            return "\n".join([*flags, "END"])
    if stage in {"chunk", "assessment"}:
        records = finding_records("F")
        if stage == "assessment":
            assert MARKERS[3] not in prompt
            assert all(name in prompt for name in MARKERS[:3])
            records.append("DISMISS\tS0001-R3\tApproved repair explained the activity.")
        if stage == "assessment" and autoruns:
            records.append("UPLIFT\tS0001-R5\tsite\tStable fixture service.")
        return "\n".join(["RESULT\tfindings", *records, "END"])
    assert stage == "host-synthesis"
    assert all(summary in prompt for summary in SUMMARIES)
    dispositions = [f"DISPOSITION\tA0001:F{row}\tsupported_finding\tM{row}\tS0001-R{row}\t{summary}"
                    for row, summary in enumerate(SUMMARIES, start=1)]
    return "\n".join(["ANSWER", "Two supported observations.", "FINDINGS", *finding_records("M"),
                      "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "None.", "FOLLOW_UP", "None.",
                      "DISPOSITIONS", *dispositions, "END"])


def run_exact_flow(tmp_path, execution, capability, rows, *, sample_fields=None):
    artifact = ARTIFACTS[capability]
    api = ExactFlowAPI(artifact, rows)
    args = command.build_parser().parse_args([
        "--id", "fixture", "--client", CLIENT, "--synthesis", "full", "--ai-config-file", execution.route.config_file,
    ])
    args.existing_only = True
    args.flow_id = FLOW
    if capability == "autoruns-flow":
        database = tmp_path / "fixture.sqlite"
        golden.build_database(database, [], built_at="2026-08-01T00:00:00Z")
        args.autoruns_golden_db = str(database)
    policy = build_artifact_policy(profiles={artifact: {
        "enabled": True, "review": {"sample_fields": list(rows[0]) if sample_fields is None else sample_fields},
    }})
    return asyncio.run(command.run_analysis_async(api, args, policy=policy, limits=resolve_analysis_limits({})))


@pytest.mark.parametrize("capability", ARTIFACTS)
@pytest.mark.parametrize(("arm", "model_profile"), [("baseline", False), ("candidate", True)],
                         indirect=["model_profile"], ids=["baseline", "candidate"])
def test_paired_exact_flow(capability, arm, model_profile, monkeypatch, tmp_path):
    artifact = ARTIFACTS[capability]
    rows = source_fixture(capability)
    calls = []
    _, execution, _, _ = model_profile
    monkeypatch.setenv("TEST_KEY", "synthetic-key-for-parity")
    if arm == "candidate":
        monkeypatch.delenv("AI_SKILLS_ANALYSIS_CONTRACT", raising=False)
    else:
        monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")

    async def respond(adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        calls.append((stage, adapter.configuration.model))
        return ProviderResponse(output=provider_reply(stage, request.prompt, autoruns=capability == "autoruns-flow"))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    result = run_exact_flow(tmp_path, execution, capability, rows)
    assert result["status"] == "complete", result["analysis_result"]
    assert result["collection_action"] == "reused_exact_flow"
    if arm == "baseline":
        assert calls == [("chunk", "fixture-model"), ("host-synthesis", "fixture-model")]
    else:
        assert calls == [("triage", "fixture-model"), ("assessment", "fixture-assess"), ("host-synthesis", "fixture-final")]
    checkpoint = Path(result["request_checkpoint_file"])
    publication = json.loads(checkpoint.read_text())
    if arm == "candidate":
        [artifact_result] = publication["artifact_summaries"]
        assessment = artifact_result["accepted_result"]
        assert {f["summary"]: f["report_priority"] for f in assessment["findings"]} == dict(zip(SUMMARIES, PRIORITIES))
        [dismissal] = assessment["assessment_dismissals"]
        assert (dismissal["ref"], dismissal["source"]["source_row_number"]) == ("S0001-R3", 3)
        assert dismissal["reason"] == "Approved repair explained the activity."
        candidates = assessment.get("uplift_candidates", [])
        if capability == "autoruns-flow":
            [candidate] = candidates
            assert (candidate["ref"], candidate["scope"], candidate["source"]["source_row_number"]) == ("S0001-R5", "site", 5)
            assert (candidate["source"]["client_id"], candidate["source"]["flow_id"]) == (CLIENT, FLOW)
            assert "fields" not in candidate
            assert "--fixture-golden-only-7cad" not in checkpoint.read_text()
        else:
            assert not candidates
    findings = publication["result"]["findings"]
    assert len(findings) == len(SUMMARIES)
    by_summary = {f["summary"]: f for f in findings}
    labels = []
    for row, (priority, summary) in enumerate(zip(PRIORITIES, SUMMARIES), start=1):
        finding = by_summary[summary]
        assert finding["report_priority"] == priority
        [source] = finding["sources"]
        anchor = {"client_id": CLIENT, "flow_id": FLOW, "source": artifact, "artifact": artifact}
        assert {key: source[key] for key in anchor} == anchor
        assert source["refs"] == f"S0001-R{row}"
        labels.append({"id": MARKERS[row - 1], "priority": priority, "evidence": [{**anchor, "row": row}]})
    scope = {"client_id": CLIENT, "flow_id": FLOW, "artifact": artifact, "rows": rows, "synthesis_mode": "full",
             "question": publication["result"]["question"], "golden_keys": [] if capability == "autoruns-flow" else None}
    record_case(tmp_path, capability=capability, arm=arm, result=checkpoint, labels=labels, source_rows=scope)


@pytest.mark.parametrize("model_profile", [True], indirect=True)
@pytest.mark.parametrize("triage_output", ["END", "SUSPICIOUS\tS9999-R1\tUnassigned row.\nEND"], ids=["clear", "foreign-ref"])
def test_flow_triage_without_valid_flags(triage_output, model_profile, monkeypatch, tmp_path):
    _, execution, _, _ = model_profile
    calls = []
    monkeypatch.setenv("TEST_KEY", "synthetic-key-for-parity")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")

    async def respond(adapter, request, **_kwargs):
        stage = request.metadata["stage"]
        calls.append(stage)
        if stage == "triage":
            return ProviderResponse(output=triage_output)
        assert stage == "host-synthesis"
        return ProviderResponse(output=synthesis_output(request))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    result = run_exact_flow(tmp_path, execution, "generic-flow", [{"Command": "RoutineHealth", "When": "2026-08-01"}])
    assert "triage" in calls and "assessment" not in calls
    checkpoint = json.loads(Path(result["request_checkpoint_file"]).read_text())
    [artifact] = checkpoint["artifact_summaries"]
    if triage_output == "END":
        assert result["status"] == artifact["analysis_status"] == "complete"
        assert artifact["accepted_result"]["coverage"]["reviewed_rows"] == 1
    else:
        assert result["status"] != "complete"
        assert artifact["analysis_status"] == "failed"
        [diagnostic] = artifact["diagnostics"]
        assert diagnostic["stage"] == "triage"
        assert diagnostic["attempt_history"][-1]["category"] == "validation_failed"
    assert checkpoint["result"]["findings"] == []
