"""Verify dedicated Autoruns escalation signals against native items and the actual accepted attempt."""

import csv
import io
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from test_autoruns_focused_items import FocusedApi
from test_tiered_routing_parity import model_profile as model_profile
from tests.test_autoruns_regex import EXACT, RULE
from tests.test_live_hunt_analysis import UPSTREAM_AUTORUNS_ARTIFACT, request
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import AgentUsage, ProviderResponse
from vraptor.analyze import escalation_source, flagged_items, triage_mode
from vraptor.autoruns import dedup_ai, golden, regex_store, review
from vraptor.hunt import live
from vraptor.logging.operations import OperationLogger


@pytest.fixture
def scripted_provider(monkeypatch, request):
    calls = []
    repair_succeeds = getattr(request, "param", "repair_succeeds") == "repair_succeeds"
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    monkeypatch.setenv("TEST_KEY", "synthetic-only")

    async def respond(_adapter, task, **_kwargs):
        stage = task.metadata["stage"]
        rows = list(csv.DictReader(io.StringIO(task.prompt.rsplit("CSV:\n", 1)[1])))
        response_id = f"response_{len(calls) + 1}"
        observed_model = f"wire_model_{len(calls) + 1}"
        if stage == "autoruns-classification":
            records = []
            for row in rows:
                kind = "POTENTIAL_GOLDEN" if row["ImagePath"] == "vendor.exe" else "SUSPICIOUS"
                records.append(f"{kind}\t{row['RowId']}\tReview this launch.")
        elif stage == "autoruns-assessment":
            assert all(row["ImagePath"] != "vendor.exe" for row in rows)
            previously_assessed = any(call["stage"] == stage for call in calls)
            records = []
            if previously_assessed and repair_succeeds:
                for row in rows:
                    decision = "omit\t\tApproved entry" if row["ImagePath"] == "benign.exe" else "reportable\thigh\tCheck target"
                    records.append(f"ASSESSMENT\t{row['RowId']}\t{decision}")
        else:
            pytest.fail(f"Unexpected provider request at {stage}")
        calls.append(dict(stage=stage, task_id=task.task_id, request_id=response_id, model=observed_model))
        return ProviderResponse(output="\n".join([*records, "END"]), observed_model=observed_model,
                                request_id=response_id, usage=AgentUsage(input_tokens=600, output_tokens=200))

    monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
    return calls


def exported_dedup(tmp_path, paths):
    database = tmp_path / "golden.sqlite"
    golden.promote_records(database, [EXACT], regex_rows=[RULE])
    regex_store.migrate(database, database, backup_dir=tmp_path / "backup")
    api = Mock(org_id="root")
    groups = [
        {"_Review": "stack", "Category": "logon", "ImagePath": path, "LaunchString": path, "Signer": "",
         "TotalRows": 2, "ExampleHosts": ["host-a", "host-b"]} for path in paths
    ]
    total = len(groups) * 2
    api.query_batches.return_value = [[
        {"_Review": "ready", "Rules": len(regex_store.load(database)["rules"]), "Ready": True},
        *groups, {"_Review": "summary", "SourceRows": total, "EligibleRows": total,
                  "ResidualRows": total, "GroupCount": len(groups), "EligibleGroups": len(groups),
                  "MatchedGroups": 0, "MatchedRows": 0, "HighCountExcludedGroups": 0, "HighCountExcludedRows": 0},
    ]]
    exported = review.run(api, hunt_id="H.fixture", artifact=golden.DEFAULT_AUTORUNS_ARTIFACT, database=database,
                          output_dir=tmp_path / "export", vql_file=dedup_ai.template())
    return dict(stats_path=Path(exported["stats_json"]), database=database, hunt_id="H.fixture",
                artifact=golden.DEFAULT_AUTORUNS_ARTIFACT, hunt_root=tmp_path / "hunts" / "H.fixture")


def assert_accepted(store, operation_id, calls):
    assert [c["stage"] for c in calls] == ["autoruns-classification", "autoruns-assessment", "autoruns-assessment"]
    accepted = calls[-1]
    archived = sorted((store / "assessment-signals" / operation_id).glob("*.json"))
    assert archived
    expected = {item["item_id"] for item in flagged_items.list_items(store) if item["kind"] == "SUSPICIOUS"}
    signals = [json.loads(path.read_bytes()) for path in archived]
    assert {s["item_id"] for s in signals} == expected
    assert len(signals) == len(expected)
    for signal in signals:
        item = flagged_items.load_item(store, signal["item_id"])
        assert signal["task_id"] == accepted["task_id"] and signal["request_id"] == accepted["request_id"]
        assert signal["execution"]["observed_model"] == accepted["model"]
        assert signal["execution"]["model"] == "fixture-assess"
        assert signal["stage"] == accepted["stage"]
        assert signal["ref"] == item["ref"]
        if item["evidence"]["ImagePath"] == "benign.exe":
            assert signal["decision_class"] == "omit"
            assert signal["disposition"] == "dismissed" and signal["findings"] == []
        else:
            assert signal["disposition"] == "finding" and signal["findings"] == [{"priority": "high", "confidence": None}]
    plan = escalation_source.discover(store, operation_id=operation_id)
    assert not plan["issues"] and plan["source_tokens"] == 1600
    assert {r["item_id"] for r in plan["items"] if r.get("source_request_id") == accepted["request_id"]} == expected


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_dedup_accepts_only_corrected_response_and_attributes_nothing_on_full_cache_hit(
    model_profile, scripted_provider, tmp_path,
):
    _, execution, *_ = model_profile
    options = exported_dedup(tmp_path, ["vendor.exe", "unknown.exe", "benign.exe"])
    with OperationLogger("hunt.analyze") as first:
        first.bind_case(tmp_path, "fixture")
        original = dedup_ai.review_saved(**options, execution=execution)
    assert not original["cache_hit"]
    store = Path(original["flagged_items_dir"])
    assert_accepted(store, first.operation_id, scripted_provider)
    with OperationLogger("hunt.analyze") as second:
        second.bind_case(tmp_path, "fixture")
        repeated = dedup_ai.review_saved(**options, execution=execution)
    assert repeated["cache_hit"]
    assert len(scripted_provider) == 3
    assert not (store / "assessment-signals" / second.operation_id).exists()


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_golden_nomination_has_no_reasoning_response(model_profile, scripted_provider, tmp_path):
    _, execution, *_ = model_profile
    with OperationLogger("hunt.analyze") as logger:
        logger.bind_case(tmp_path, "fixture")
        result = dedup_ai.review_saved(**exported_dedup(tmp_path, ["vendor.exe"]), execution=execution)
    assert [c["stage"] for c in scripted_provider] == ["autoruns-classification"]
    store = Path(result["flagged_items_dir"])
    candidate, = flagged_items.list_items(store)
    assert candidate["kind"] == "POTENTIAL_GOLDEN"
    assert not (store / "assessment-signals" / logger.operation_id).exists()


def run_focused(tmp_path, execution, use_case):
    hunt_root = tmp_path / "hunts" / "H.focus"
    with OperationLogger("hunt.analyze") as logger:
        logger.bind_case(tmp_path, "fixture")
        live.analyze_live_hunt(
            FocusedApi(), investigation_id="fixture", hunt_row={"hunt_id": "H.focus", "state": "FINISHED"},
            request=request(UPSTREAM_AUTORUNS_ARTIFACT), hunt_root=hunt_root, use_case=use_case,
            question="Which entries warrant review?", autoruns_ai_review_enabled=True,
            finding_consolidation_spec=execution, synthesis_mode="none",
        )
    store = hunt_root / "analysis" / "flagged-items"
    selected, = flagged_items.list_items(store)
    assert selected["scope"]["review_mode"] == use_case
    return store, logger.operation_id, selected


@pytest.mark.parametrize("use_case", ["autoruns-lolbin", "autoruns-unverified"])
@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_focused_native_binding_to_corrected_response(model_profile, scripted_provider, tmp_path, use_case):
    _, execution, *_ = model_profile
    store, operation_id, _ = run_focused(tmp_path, execution, use_case)
    assert_accepted(store, operation_id, scripted_provider)


@pytest.mark.parametrize("scripted_provider", ["validation_exhausted"], indirect=True)
@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_focused_exhausted_validation_binds_only_last_attempt(model_profile, scripted_provider, tmp_path):
    _, execution, *_ = model_profile
    store, operation_id, item = run_focused(tmp_path, execution, "autoruns-unverified")
    assert [c["stage"] for c in scripted_provider] == ["autoruns-classification", "autoruns-assessment", "autoruns-assessment"]
    final = scripted_provider[-1]
    archived, = (store / "assessment-signals" / operation_id).glob("*.json")
    signal = json.loads(archived.read_bytes())
    assert signal["item_id"] == item["item_id"]
    assert signal["failure"] == "validation_exhausted" and signal["findings"] == []
    assert signal["request_id"] == final["request_id"] and signal["task_id"] == final["task_id"]
    assert signal["execution"]["observed_model"] == final["model"]
    plan = escalation_source.discover(store, operation_id=operation_id)
    row, = plan["items"]
    assert not plan["issues"] and plan["source_tokens"] == 1600
    assert row["status"] == "eligible" and row["triggers"] == ["terminal_assessment_failure"]
