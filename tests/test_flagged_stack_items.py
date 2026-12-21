"""Persist native stack evidence before reasoning, including deferred groups."""

import csv
import io
import json
from pathlib import Path

import pytest

from test_generic_stack_review import GENERIC_STACK_ARTIFACT, StreamingStackApi, _test_execution, artifact_request
from test_reassess_flagged_items import provider as provider, reply, run
from vraptor.analyze import flagged_items, stack_review, triage_mode
from vraptor.hunt import live


QUESTION = "Which application groups warrant investigation?"
FULL_ROW = {
    "ClientId": "C.test",
    "Fqdn": "test.example",
    "Event": {"Enabled": False, "Score": 0, "Related": [None, "fixture//path"]},
}


class StackApi(StreamingStackApi):
    def query_batches(self, vql, env=None, **kwargs):
        if "FROM ReviewRows" in vql:
            yield [FULL_ROW]
            return
        for rows in super().query_batches(vql, env, **kwargs):
            if "Category AS Pivot1" in vql:
                # An extra source field is absent from the CSV given to the first model.
                rows = [{**row, "Extra": {"sample": index, "typed": True}} for index, row in enumerate(rows)]
            yield rows


@pytest.fixture
def stack_params(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    monkeypatch.setattr(live, "resolve_agent_execution", lambda **_: _test_execution())
    return dict(
        investigation_id="fixture", hunt_row={"hunt_id": "H.saved", "state": "FINISHED"},
        request=artifact_request(GENERIC_STACK_ARTIFACT), hunt_root=tmp_path / "H.saved",
        question=QUESTION, autoruns_ai_review_enabled=True, synthesis_mode="none",
    )


def packets(directory):
    return [flagged_items.load_item(directory, item["item_id"]) for item in flagged_items.list_items(directory)]


def test_whole_stack_groups_are_durable_before_a_failed_assessment(stack_params, monkeypatch, provider, capsys):
    directory = stack_params["hunt_root"] / "analysis" / "flagged-items"
    observed = []
    assessed_rows = []

    def model(*, prompt, **kwargs):
        rows = list(csv.DictReader(io.StringIO(prompt.rsplit("CSV:\n", 1)[1])))
        if "GroupId" in rows[0]:
            observed.append(packets(directory))
            assessed_rows.extend(json.loads(row["SourceRows"]) for row in rows)
            raise RuntimeError("synthetic reasoning failure")
        assert [r["RowId"] for r in rows] == ["1", "2", "3"]
        return "SUSPICIOUS\t1\tCheck first group.\nSUSPICIOUS\t3\tCheck third group.\nEND", {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    with pytest.raises(stack_review.GenericStackReviewError, match="follow-up"):
        live.analyze_live_hunt(StackApi(group_count=3), **stack_params, max_stack_groups=1)

    persisted = packets(directory)
    assert observed and all(snapshot == persisted for snapshot in observed)
    assert all(rows == [FULL_ROW] for rows in assessed_rows)
    assert len(persisted) == 2 and len({item["item_id"] for item in persisted}) == 2
    by_ref = {item["ref"]: item for item in persisted}
    assert set(by_ref) == {"1", "3"}
    for ref, index in (("1", 0), ("3", 2)):
        item = by_ref[ref]
        assert item["kind"] == "SUSPICIOUS" and item["question"] == QUESTION
        assert item["scope"]["hunt_id"] == "H.saved" and item["scope"]["artifact"] == GENERIC_STACK_ARTIFACT
        assert item["scope"]["accounting_id"]
        evidence = item["evidence"]
        family = f"family-{index:05d}"
        assert evidence["aggregate"] == {"Pivot1": family, "HostCount": 1, "Count": 1,
                                         "Extra": {"sample": index, "typed": True}}
        assert evidence["group"]["count"] == 1 and evidence["group"]["values"] == [family]
        assert evidence["group"]["logical_dimensions"] and evidence["group"]["server_dimensions"]
    enriched = by_ref["1"]["evidence"]
    assert enriched["source_rows"] == [FULL_ROW] and enriched["rows_exhaustive"] is True
    assert enriched["impacted_machines"] == [{"client_id": "C.test", "fqdn": "test.example", "row_count": 1}]
    original = flagged_items.load_item(directory, by_ref["1"]["scope"]["triage_item_id"])
    assert original["evidence"]["aggregate"] == enriched["aggregate"]
    assert original["evidence"]["source_rows"] == []
    capped = by_ref["3"]["evidence"]
    assert capped["source_rows"] == [] and capped["rows_exhaustive"] is False
    assert "triage_item_id" not in by_ref["3"]["scope"]

    calls, replies = provider
    for item in (original, by_ref["1"], by_ref["3"]):
        replies.append(reply())
        assert run(directory, "--item", item["item_id"]) == 0
        result, = json.loads(capsys.readouterr().out)["results"]
        assert result["item_id"] == item["item_id"] and result["assessment"]["priority"] == "high"
        model_name, request = calls[-1]
        assert model_name == "fixture-reasoning" and request.metadata["stage"] == "assessment"
        replayed = json.loads(request.prompt.split("Saved item:\n", 1)[1])
        assert replayed["scope"] == item["scope"] and replayed["evidence"] == item["evidence"]
    assert len(calls) == 3


@pytest.mark.parametrize("remove", ["enriched", "original"])
def test_stack_cache_does_not_claim_a_missing_flagged_item(stack_params, monkeypatch, remove):
    directory = stack_params["hunt_root"] / "analysis" / "flagged-items"
    stages = []

    def model(*, stage, prompt, **kwargs):
        stages.append(stage)
        row, = csv.DictReader(io.StringIO(prompt.rsplit("CSV:\n", 1)[1]))
        if "GroupId" in row:
            return f"DISMISS\t{row['GroupId']}\tSigned inventory explains this group.\nEND", {}
        return f"SUSPICIOUS\t{row['RowId']}\tVerify inventory.\nEND", {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    api = StackApi(group_count=1)
    result = live.analyze_live_hunt(api, **stack_params)
    assert Path(result["flagged_items_dir"]) == directory
    item, = packets(directory)
    item_ids = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]["flagged_item_ids"]
    assert item_ids == [item["item_id"]]
    assert len(stages) == 2
    live.analyze_live_hunt(api, **stack_params)
    assert len(stages) == 2
    missing = item["item_id"] if remove == "enriched" else item["scope"]["triage_item_id"]
    (directory / (missing + ".json")).unlink()
    regenerated = live.analyze_live_hunt(api, **stack_params)
    assert len(stages) == 4
    assert regenerated["result_review_coverage"] == "complete"
    assert packets(directory) == [item]


@pytest.mark.parametrize(("query_stage", "exception", "error"), [
    ("ReviewRows", True, "synthetic drill-down failure"),
    ("ReviewRows", False, "row-count mismatch"),
    ("ImpactRows", False, "host row counts disagree"),
])
def test_all_accepted_flags_survive_a_failed_group_drilldown(stack_params, monkeypatch, query_stage, exception, error):
    directory = stack_params["hunt_root"] / "analysis" / "flagged-items"
    calls = []

    class FailedDrilldown(StackApi):
        def query_batches(self, vql, env=None, **kwargs):
            if f"FROM {query_stage}" in vql:
                assert {item["ref"] for item in packets(directory)} == {"1", "2"}
                if exception:
                    raise RuntimeError("synthetic drill-down failure")
                yield []
                return
            yield from super().query_batches(vql, env, **kwargs)

    def triage(*, stage, **kwargs):
        calls.append(stage)
        return "SUSPICIOUS\t1\tCheck first group.\nSUSPICIOUS\t2\tCheck second group.\nEND", {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", triage)
    with pytest.raises(RuntimeError, match=error):
        live.analyze_live_hunt(FailedDrilldown(group_count=2), **stack_params)
    assert calls == ["stack-aggregate"]
    for group in packets(directory):
        assert group["scope"]["accounting_id"] and group["scope"]["query_sha256"]
        assert group["evidence"]["aggregate"]["Count"] == 1
        assert group["evidence"]["source_rows"] == [] and not group["evidence"]["rows_exhaustive"]
