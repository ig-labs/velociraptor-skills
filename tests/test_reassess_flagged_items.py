"""Exercise saved-item reasoning through the public CLI, without a server or provider."""

import json
import os
import stat
from pathlib import Path

import pytest

from vraptor import cli, settings
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import flagged_items, report_priority
from vraptor.api import VeloApiClient
from vraptor.autoruns import HASH_KEY_GUIDANCE, SIGNER_GUIDANCE, SUPPORTED_AUTORUNS_ARTIFACTS


QUESTION = "What does this record establish about execution?"


@pytest.fixture
def store(tmp_path, monkeypatch):
    def no_collection(*args, **kwargs):
        pytest.fail("Reassessment must work with no Velociraptor connection")

    monkeypatch.setattr(VeloApiClient, "__init__", no_collection)
    config = settings.default_path()
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(f'schema_version = 1\n[credentials]\nenv_file = "{tmp_path / "unavailable.env"}"\n')
    return tmp_path / "case" / "analysis" / "flagged-items"


def seed(directory, marker, *, kind="SUSPICIOUS"):
    return flagged_items.save_item(
        directory, scope={"artifact": "Example.Rows", "client_id": "C.fixture", "flow_id": "F.fixture"},
        ref=f"S0001-R{len(list(directory.glob('*.json'))) + 1}", kind=kind,
        notes="The marker is present in the synthetic row.",
        evidence={"Display": marker, "Data": {"signed": False, "services": [3, 7]}}, question=QUESTION,
    )


@pytest.fixture
def provider(tmp_path, monkeypatch):
    profile = tmp_path / "agents.toml"
    profile.write_text(
        'schema_version = 2\n[selection]\ndefault_profile = "fast"\n'
        '[profiles.fast]\nprovider = "openai"\nmodel = "fixture-triage"\n'
        'transport = "api"\napi_key_env = "UNAVAILABLE_TRIAGE_KEY"\n'
        '[profiles.review]\nprovider = "openai"\nmodel = "fixture-reasoning"\n'
        'transport = "api"\napi_key_env = "FIXTURE_REPLAY_KEY"\n'
        '[routing]\nreasoning = "review"\n'
    )
    monkeypatch.setenv("FIXTURE_REPLAY_KEY", "synthetic")
    monkeypatch.delenv("UNAVAILABLE_TRIAGE_KEY", raising=False)
    monkeypatch.setenv("AI_SKILLS_ANALYST_AGENT_CONFIG_FILE", str(profile))
    calls = []
    replies = []

    async def respond(adapter, request, **kwargs):
        calls.append((adapter.configuration.model, request))
        assert replies, "unexpected model request"
        return ProviderResponse(output=replies.pop(0), usage=AgentUsage(8, 3, 11))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    return calls, replies


def run(directory, *args):
    return cli.main(["reassess", "--from", str(directory), "--format", "json", *args])


def reply(disposition="finding", priority="high"):
    return json.dumps({
        "disposition": disposition, "priority": priority,
        "rationale": "The supplied row identifies a configured service.",
        "detail": "The record shows configuration. Execution requires separate corroboration.",
    })


def test_list_is_local_and_explicit_selection_is_required(store, monkeypatch, capsys):
    from vraptor.analyze import model_options

    selected = seed(store, "private-list-marker")

    def no_model(*args, **kwargs):
        pytest.fail("Listing items or rejecting an empty selection must not resolve model credentials")

    monkeypatch.setattr(model_options, "resolve", no_model)
    assert run(store, "--list") == 0
    listed = json.loads(capsys.readouterr().out)["items"]
    assert [item["item_id"] for item in listed] == [selected]
    assert "private-list-marker" not in json.dumps(listed)
    with pytest.raises(SystemExit) as error:
        run(store)
    assert error.value.code != 0


def test_selected_only_reasoning_and_independent_follow_up_receipts(store, provider, capsys):
    selected = seed(store, "selected-first")
    golden = seed(store, "selected-golden", kind="POTENTIAL_GOLDEN")
    seed(store, "unselected-row-canary")
    original = (store / f"{selected}.json").read_bytes()
    calls, replies = provider
    replies.extend([reply(), reply("golden", None)])
    assert run(store, "--item", selected, "--item", golden) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["status"] == "complete"
    assert [r["item_id"] for r in first["results"]] == [selected, golden]
    assert [r["assessment"]["priority"] for r in first["results"]] == ["high", None]
    assert [r["assessment"]["disposition"] for r in first["results"]] == ["finding", "golden"]
    assert len(calls) == 2
    for model, request in calls:
        assert model == "fixture-reasoning"
        assert request.metadata["stage"] == "assessment"
        assert request.metadata["analysis_routing"]["route"] == "reasoning"
        assert "unselected-row-canary" not in request.prompt
        assert QUESTION in request.prompt
    assert "selected-first" in calls[0][1].prompt and "selected-golden" not in calls[0][1].prompt
    assert "selected-golden" in calls[1][1].prompt and "selected-first" not in calls[1][1].prompt
    assert "signed" in calls[0][1].prompt and "services" in calls[0][1].prompt
    assert report_priority.ASSESSMENT_PRIORITY_GUIDANCE in calls[0][1].prompt
    assert report_priority.ASSESSMENT_PRIORITY_GUIDANCE not in calls[1][1].prompt

    first_file = Path(first["assessment_file"])
    first_bytes = first_file.read_bytes()
    assert stat.S_IMODE(first_file.stat().st_mode) & 0o077 == 0
    assert json.loads(first_bytes)["results"] == first["results"]
    assert first["results"][0]["scope"]["flow_id"] == "F.fixture"

    question = "Which persisted fields would distinguish a manual service?"
    replies.append(reply("dismiss", None))
    assert run(store, "--item", selected, "--question", question) == 0
    second = json.loads(capsys.readouterr().out)
    assert len(calls) == 3 and question in calls[-1][1].prompt
    assert QUESTION in calls[-1][1].prompt
    assert second["results"][0]["question"] == question
    assert second["results"][0]["assessment"]["disposition"] == "dismiss"
    assert Path(second["assessment_file"]) != first_file
    assert first_file.read_bytes() == first_bytes
    assert (store / f"{selected}.json").read_bytes() == original


def test_selected_reasoning_route_requires_its_own_key(store, provider, monkeypatch, capsys):
    item_id = seed(store, "reasoning-key-check")
    monkeypatch.delenv("FIXTURE_REPLAY_KEY")
    assert run(store, "--item", item_id) == 1
    assert "FIXTURE_REPLAY_KEY" in capsys.readouterr().err
    assert not provider[0]


@pytest.mark.parametrize(("artifact", "fields", "explain_hash_key"), [
    ("Windows.Sysinternals.Autoruns", {"HashKey": "a" * 40, "Signer": ""}, True),
    ("Windows.Sysinternals.Autoruns", {"SHA1": "a" * 40}, False),
    ("Windows.Sysinternals.Autoruns.Filtered", {"Signer": "(Verified) Example"}, False),
    ("Example.Rows", {"HashKey": "a" * 40}, False),
])
def test_replay_preserves_autoruns_field_semantics(store, provider, artifact, fields, explain_hash_key):
    item_id = flagged_items.save_item(
        store, scope={"artifact": artifact}, ref="S0001-R1", kind="SUSPICIOUS",
        notes="Review the entry.", evidence=fields, question=QUESTION,
    )
    calls, replies = provider
    replies.append(reply())
    assert run(store, "--item", item_id) == 0
    (_, request), = calls
    instructions, record = request.prompt.split("\nSaved item:\n")
    assert (SIGNER_GUIDANCE in instructions) == (artifact in SUPPORTED_AUTORUNS_ARTIFACTS)
    assert (HASH_KEY_GUIDANCE in instructions) == explain_hash_key
    assert json.loads(record)["evidence"] == fields


@pytest.mark.parametrize("problem", ["missing", "corrupt", "traversal", "duplicate"])
def test_all_selected_items_verified_before_calls(store, provider, capsys, problem):
    valid = seed(store, "valid")
    broken = seed(store, "broken")
    if problem == "duplicate":
        broken = valid
    elif problem == "missing":
        broken = "0" * 64
    elif problem == "traversal":
        broken = "../" + broken
    else:
        path = store / f"{broken}.json"
        item = json.loads(path.read_text())
        item["evidence"]["Display"] = "tampered"
        path.write_text(json.dumps(item))
    assert run(store, "--item", valid, "--item", broken) != 0
    assert not provider[0]
    assert capsys.readouterr().err


def test_retries_invalid_output_and_records_unassessed_selected_item(store, provider, monkeypatch, capsys):
    first = seed(store, "accepted")
    second = seed(store, "always-invalid-golden", kind="POTENTIAL_GOLDEN")
    calls, replies = provider
    monkeypatch.setenv("AI_SKILLS_ANALYST_AGENT_VALIDATION_CORRECTION_ATTEMPTS", "1")
    # An assessed threat priority is not a GoldenDB curation verdict.
    replies.extend(["invalid output", reply(), reply(), reply()])
    assert run(store, "--item", first, "--item", second) != 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "partial"
    assert [r["status"] for r in report["results"]] == ["complete", "failed"]
    assert all(r["attempts"] == 2 for r in report["results"])
    assert len(calls) == 4
    ledger = Path(os.environ["XDG_STATE_HOME"]) / "vraptor" / "logs" / "token-usage.jsonl"
    usage = [json.loads(line) for line in ledger.read_text().splitlines()]
    attempts = [row for row in usage if row["event"] == "request_usage"]
    assert len(attempts) == 4
    assert {row["route"] for row in attempts} == {"reasoning"}
    assert sum(row["correction_attempt"] for row in attempts) == 2
    assert Path(report["assessment_file"]).is_file()


def test_oversized_item_preserved_and_rejected_before_provider(store, provider, monkeypatch, capsys):
    item = seed(store, "fixture-over-budget-" * 260)
    original = (store / f"{item}.json").read_bytes()
    monkeypatch.setenv("AI_SKILLS_MAX_ANALYSIS_ITEM_BYTES", "1024")
    assert run(store, "--item", item) != 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "failed"
    assert report["results"][0]["attempts"] == 0
    assert not provider[0]
    assert (store / f"{item}.json").read_bytes() == original


def test_rmm_replay_budgets_aggregate_and_exact_variants_once(store, provider, monkeypatch, capsys):
    item = flagged_items.save_item(
        store, scope={"review_mode": "autoruns-rmm"}, kind="SUSPICIOUS", ref="group-1",
        question=QUESTION, notes="Selected remote management group.",
        evidence={"aggregate": {"Count": 80}, "variant_rows": [{"Count": 80}], "rows": [{"count": 80}]},
    )
    monkeypatch.setenv("AI_SKILLS_MAX_ANALYSIS_ITEM_ROWS", "1")
    assert run(store, "--item", item) == 1
    assert json.loads(capsys.readouterr().out)["results"][0]["attempts"] == 0
    assert not provider[0]
    monkeypatch.setenv("AI_SKILLS_MAX_ANALYSIS_ITEM_ROWS", "2")
    provider[1].append(reply())
    assert run(store, "--item", item) == 0
    assert json.loads(capsys.readouterr().out)["results"][0]["attempts"] == 1
