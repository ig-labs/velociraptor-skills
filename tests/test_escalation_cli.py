"""Exercise budgeted saved-item replay from a native flow through the public CLI."""

from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from test_p2_matrix_flows import MARKERS, provider_reply, run_exact_flow, source_fixture
from test_reassess_flagged_items import reply, run
from vraptor.agent.config import resolve_agent_execution
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.analyze import command, reassess
from vraptor.api import VeloApiClient
from vraptor.logging.operations import OperationLogger


@pytest.fixture
def native_source(tmp_path, monkeypatch):
    profile = tmp_path / "analyst.toml"
    profile.write_text("""
schema_version = 2
[selection]
default_profile = "source"
[routing]
high-volume = "source"
reasoning = "source"
synthesis = "source"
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
""")
    monkeypatch.setenv("FIXTURE_SOURCE_KEY", "fixture")
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path / "case")
    execution = resolve_agent_execution(cli_values={"config_file": str(profile)}, repo_root=tmp_path)
    stages = iter(("triage", "assessment", "host-synthesis"))

    async def respond(**options):
        stage = next(stages)
        assert options["model"] == "gpt-6-luna"
        prompt = "".join(part["text"] for part in options["input"][0]["content"])
        output = provider_reply(stage, prompt, autoruns=False)
        if stage == "assessment":
            output = output.replace("FINDING\tF1\thigh", "FINDING\tF1\tlow")
        if stage == "host-synthesis":
            output = output.replace("FINDING\tM1\thigh", "FINDING\tM1\tlow")
        response = {"id": "response-fixture-" + stage, "status": "completed", "model": options["model"],
                    "output_text": output, "usage": {"input_tokens": 2800, "output_tokens": 200,
                                                     "total_tokens": 3000}}

        async def stream():
            yield {"type": "response.completed", "response": response}

        return stream() if options.get("stream") else response

    with monkeypatch.context() as mock:
        mock.setattr(OpenAIResponsesAdapter, "_build_client", lambda self:
                     SimpleNamespace(responses=SimpleNamespace(create=respond), close=AsyncMock()))
        with OperationLogger("collect.analyze") as source:
            source.bind_case(tmp_path / "case", "fixture")
            completed = run_exact_flow(tmp_path, execution, "generic-flow", source_fixture("generic-flow"))
        assert completed["status"] == "complete"
        assert list(stages) == []
    monkeypatch.delenv("FIXTURE_SOURCE_KEY")

    def no_collection(*args, **kwargs):
        pytest.fail("Escalation must read only the saved native source")

    monkeypatch.setattr(VeloApiClient, "__init__", no_collection)
    return profile, Path(completed["flagged_items_dir"]), source.operation_id


@pytest.mark.parametrize("cap,expected", [(1100, "complete"), (950, "partial")])
def test_public_escalation_plan_review_and_resume(native_source, cap, expected, monkeypatch, capsys):
    profile, directory, operation = native_source
    original = {path: path.read_bytes() for path in directory.glob("*.json")}
    count = AsyncMock(return_value=SimpleNamespace(input_tokens=700))
    create = AsyncMock(return_value={"id": "response-escalation", "status": "completed", "model": "gpt-6-sol",
                                     "output_text": reply(priority="medium"),
                                     "usage": {"input_tokens": 700, "output_tokens": 150, "total_tokens": 850}})
    client = SimpleNamespace(responses=SimpleNamespace(input_tokens=SimpleNamespace(count=count), create=create),
                             close=AsyncMock())
    monkeypatch.setattr(OpenAIResponsesAdapter, "_build_client", lambda self: client)
    common = ["--source-operation", operation, "--review-output-tokens", "300", "--review-token-cap", str(cap),
              "--review-max-calls", "1"]
    capsys.readouterr()
    assert run(directory, "--escalate-plan", *common) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "planned" and plan["operation_id"] == operation
    assert plan["budget"]["source_tokens"] == 6000 and plan["budget"]["token_cap"] == cap
    by_ref = {row["ref"]: row for row in plan["results"]}
    assert (by_ref["S0001-R1"]["priority"], by_ref["S0001-R1"]["confidence"]) == ("critical", "low")
    assert [by_ref[f"S0001-R{n}"]["status"] for n in (1, 2, 3)] == ["eligible", "ineligible", "ineligible"]
    assert by_ref["S0001-R3"]["reason"] == "dismissed"
    count.assert_not_awaited()
    create.assert_not_awaited()

    monkeypatch.setenv("FIXTURE_REVIEW_KEY", "fixture")
    args = ["--escalate", "--review-profile", "review", "--ai-config-file", str(profile), *common]
    for _ in range(2):
        code = run(directory, *args)
        captured = capsys.readouterr()
        assert code == (0 if expected == "complete" else 1), captured
        report = json.loads(captured.out)
        assert report["status"] == expected and report["operation_id"] == operation
        record = next(row for row in report["results"] if row["ref"] == "S0001-R1")
        review = record["review"]
        expected_calls = int(expected == "complete")
        assert report["budget"]["admitted"] == 1
        assert report["budget"]["reserved_inferences"] == expected_calls
        assert count.await_count == 1 and create.await_count == expected_calls
        assert review["quoted_tokens"] == 1000
        if expected == "partial":
            assert review["state"] == "token_limit" and report["budget"]["charged_tokens"] == 0
        else:
            assert review["state"] == "complete" and report["budget"]["charged_tokens"] == 850
            assert create.call_args.kwargs == dict(count.call_args.kwargs, store=False, max_output_tokens=300)
            receipt = json.loads(Path(review["assessment_file"]).read_bytes())
            assert receipt["item_id"] == record["item_id"] and receipt["source_operation_id"] == operation
            assert receipt["source_execution"]["observed_model"] == "gpt-6-luna"
            assert receipt["observed_model"] == "gpt-6-sol"
            assert receipt["execution"]["profile"] == "review" and receipt["assessment"]["priority"] == "medium"
            prompt = create.call_args.kwargs["input"][0]["content"][0]["text"]
            assert receipt["prompt_sha256"] == review["prompt_sha256"] == sha256(prompt.encode()).hexdigest()
            assert receipt["review_output_tokens"] == review["review_output_tokens"] == 300
            item = json.loads(original[directory / (record["item_id"] + ".json")])
            assert item["question"] and item["question"] in prompt
            assert item["evidence"] == json.loads(prompt.split("\nSaved item:\n")[1])["evidence"]
            assert "Scope-specific fixture assessment." not in prompt
            assert MARKERS[0] in prompt and all(marker not in prompt for marker in MARKERS[1:])
    # A changed renderer over the same immutable item must not reuse a different request.
    original_prompt = reassess._prompt
    monkeypatch.setattr(reassess, "_prompt", lambda *a, **kw: original_prompt(*a, **kw) + "\nChanged instruction.")
    assert run(directory, *args) == 1
    changed = json.loads(capsys.readouterr().out)
    review = next(row["review"] for row in changed["results"] if row["status"] == "eligible")
    assert review["state"] == "prior_request_differs"
    assert changed["budget"] == report["budget"]
    assert count.await_count == 1 and create.await_count == expected_calls
    assert all(path.read_bytes() == body for path, body in original.items())
