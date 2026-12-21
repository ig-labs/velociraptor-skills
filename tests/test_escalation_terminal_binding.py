"""Verify exhausted native assessment binding and bounded independent replay."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from test_collection_analysis_runtime import synthesis_output
from test_escalation_model import fake_endpoint
from test_p2_hunt_runtime import run_hunt
from test_p2_matrix_flows import run_exact_flow
from test_reassess_flagged_items import run
from vraptor.agent.config import resolve_agent_execution
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import command, escalation_source, flagged_items
from vraptor.api import VeloApiClient
from vraptor.logging.operations import OperationLogger


@pytest.fixture
def source(tmp_path, monkeypatch):
    profile = tmp_path / "analyst.toml"
    profile.write_text('''
schema_version = 2
[selection]
default_profile = "source"
[profiles.source]
provider = "openai"
model = "gpt-6-luna"
region = "fixture-region"
api_key_env = "FIXTURE_SOURCE_KEY"
[profiles.review]
provider = "openai"
model = "gpt-6-sol"
region = "fixture-region"
api_key_env = "FIXTURE_REVIEW_KEY"
''')
    monkeypatch.setenv("FIXTURE_SOURCE_KEY", "fixture")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("AI_SKILLS_ANALYST_AGENT_VALIDATION_CORRECTION_ATTEMPTS", "1")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")
    execution = resolve_agent_execution(cli_values={"config_file": str(profile)}, repo_root=tmp_path)

    def analyze(surface, *, corrected=False, incomplete=False, identity=True, complete_usage=True):
        calls = []
        rows = [{"Message": "Suspicious fixture service", "Nested": {"Owner": "fixture"}},
                {"Message": "Routine control"}]

        real_execute = OpenAIResponsesAdapter.execute

        async def truncated(**options):
            payload = {"id": "resp-assessment-1", "model": options["model"], "status": "incomplete",
                       "incomplete_details": {"reason": "max_output_tokens"},
                       "usage": {"input_tokens": 5600, "output_tokens": 400, "total_tokens": 6000}}

            async def stream():
                yield {"type": "response.incomplete", "response": payload}

            return stream() if options.get("stream") else payload

        async def respond(adapter, request, **kwargs):
            stage = request.metadata["stage"]
            calls.append(stage)
            if stage == "triage":
                output = "SUSPICIOUS\tS0001-R1\tService requires review.\nEND"
            elif stage == "assessment":
                if incomplete:
                    return await real_execute(adapter, request, **kwargs)
                output = "UNPARSEABLE-ORIGINAL-DECISION"
                if corrected and calls.count(stage) == 2:
                    output = "RESULT\tno_reportable_findings\nDISMISS\tS0001-R1\tApproved service.\nEND"
            else:
                assert stage == "host-synthesis"
                output = synthesis_output(request)
            usage = AgentUsage(input_tokens=2800, output_tokens=200)
            if stage == "assessment" and not complete_usage:
                usage = AgentUsage(input_tokens=2800, availability="partial")
            return ProviderResponse(output, request_id=f"resp-{stage}-{calls.count(stage)}", usage=usage,
                                    observed_model=adapter.configuration.model if identity else "")

        with monkeypatch.context() as patch:
            patch.setattr(OpenAIResponsesAdapter, "execute", respond)
            patch.setattr(OpenAIResponsesAdapter, "_build_client", lambda self: SimpleNamespace(
                responses=SimpleNamespace(create=truncated), close=AsyncMock()))
            with OperationLogger(f"{surface}.analyze") as op:
                op.bind_case(tmp_path / "case", "fixture")
                if surface == "hunt":
                    with pytest.raises(RuntimeError, match="failed closed"):
                        run_hunt(tmp_path, execution, "generic", rows_override=rows)
                    directory = tmp_path / "H.1" / "analysis" / "flagged-items"
                    op.finalize(status="failed", exit_code=1)
                else:
                    result = run_exact_flow(tmp_path, execution, "generic-flow", rows)
                    directory = Path(result["flagged_items_dir"])
                    assert (result["status"] == "complete") == corrected
                    if not corrected:
                        op.finalize(status="failed", exit_code=2)
        expected_attempts = 3 if surface == "hunt" else 2
        assert calls[0] == "triage" and calls.count("assessment") == (1 if incomplete else expected_attempts)
        returned_row = dict(rows[0], ClientId="C.1", FlowId="F.1") if surface == "hunt" else rows[0]
        return directory, op, returned_row

    return profile, analyze


@pytest.mark.parametrize(("surface", "incomplete"), [("collect", False), ("hunt", False), ("collect", True)])
def test_terminal_native_assessment_can_be_reviewed_once(surface, incomplete, source, monkeypatch, capsys):
    profile, analyze = source
    directory, op, original_row = analyze(surface, incomplete=incomplete)
    selected, = flagged_items.list_items(directory)
    original_file = directory / (selected["item_id"] + ".json")
    original_bytes = original_file.read_bytes()
    assert json.loads(original_bytes)["evidence"] == original_row
    signal_file, = (directory / "assessment-signals" / op.operation_id).glob("*.json")
    signal = json.loads(signal_file.read_bytes())
    assert signal["disposition"] == "terminal_failure" and signal["findings"] == []
    assert signal["ref"] == selected["ref"] == "S0001-R1" and signal["item_id"] == selected["item_id"]
    expected_attempt = {"collect": 2, "hunt": 3}[surface]
    if incomplete:
        expected_attempt = 1
    assert signal["request_id"] == f"resp-assessment-{expected_attempt}"
    assert signal["failure"] == ("output_incomplete" if incomplete else "validation_exhausted")
    assert "UNPARSEABLE-ORIGINAL-DECISION" not in signal_file.read_text()
    plan = escalation_source.discover(directory, operation_id=op.operation_id)
    assert not plan["issues"] and plan["source_tokens"] >= 6000
    row, = plan["items"]
    assert (row["status"], row["reason"]) == ("eligible", "terminal_assessment_failure")

    monkeypatch.setattr(VeloApiClient, "__init__", lambda *a, **kw: pytest.fail("source access during replay"))
    monkeypatch.setenv("FIXTURE_REVIEW_KEY", "fixture")
    monkeypatch.delenv("FIXTURE_SOURCE_KEY")
    count, create = fake_endpoint(monkeypatch)
    capsys.readouterr()
    args = ["--escalate", "--source-operation", op.operation_id, "--review-max-calls", "1",
            "--review-output-tokens", "200", "--review-profile", "review", "--ai-config-file", str(profile)]
    for _ in range(2):
        assert run(directory, *args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "complete" and report["budget"]["charged_tokens"] == 746
        receipt = json.loads(Path(report["results"][0]["review"]["assessment_file"]).read_bytes())
        assert receipt["item_id"] == selected["item_id"] and receipt["source_operation_id"] == op.operation_id
    count.assert_awaited_once()
    create.assert_awaited_once()
    prompt = create.call_args.kwargs["input"][0]["content"][0]["text"]
    assert json.loads(prompt.split("\nSaved item:\n")[1])["evidence"] == original_row
    assert "Routine control" not in prompt and "UNPARSEABLE-ORIGINAL-DECISION" not in prompt
    assert original_file.read_bytes() == original_bytes


def test_corrected_attempt_records_only_the_accepted_disposition(source):
    _, analyze = source
    directory, op, _ = analyze("collect", corrected=True)
    signal_file, = (directory / "assessment-signals" / op.operation_id).glob("*.json")
    signal = json.loads(signal_file.read_bytes())
    assert signal["disposition"] == "dismissed" and signal["request_id"] == "resp-assessment-2"
    plan = escalation_source.discover(directory, operation_id=op.operation_id)
    row, = plan["items"]
    assert not plan["issues"] and (row["status"], row["reason"]) == ("ineligible", "dismissed")


@pytest.mark.parametrize("missing", ["model_identity", "usage"])
def test_failed_operation_requires_original_model_and_complete_usage(source, missing, monkeypatch, capsys):
    profile, analyze = source
    directory, op, _ = analyze("collect", identity=missing != "model_identity", complete_usage=missing != "usage")
    signal_file, = (directory / "assessment-signals" / op.operation_id).glob("*.json")
    signal = json.loads(signal_file.read_bytes())
    assert signal["failure"] == "validation_exhausted" and signal["request_id"] == "resp-assessment-2"
    if missing == "model_identity":
        assert signal["execution"]["observed_model"] == ""
    count, create = fake_endpoint(monkeypatch)
    monkeypatch.setenv("FIXTURE_REVIEW_KEY", "fixture")
    capsys.readouterr()
    run(directory, "--escalate", "--source-operation", op.operation_id,
        "--review-profile", "review", "--ai-config-file", str(profile))
    report = json.loads(capsys.readouterr().out)
    assert all(row["status"] != "eligible" for row in report["results"])
    assert report["issues"] or all(row["status"] == "unbound" for row in report["results"])
    count.assert_not_awaited()
    create.assert_not_awaited()
