"""Fail closed when a paused hunt's flow index has not been created."""

import copy
import json
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from vraptor import api
from vraptor.collect import requests as collection
from vraptor.hunt import operations


ARTIFACT = "Linux.Search.Example"
HUNT_ID = "H.example"


def paused_hunt():
    return {
        "hunt_id": HUNT_ID,
        "hunt_description": "ir1234 - example",
        "creator": "analyst",
        "state": "PAUSED",
        "create_time": 1,
        "start_time": 0,
        "condition": {"labels": {"label": ["ir1234"]}},
        "artifacts": [ARTIFACT],
        "artifact_sources": [ARTIFACT],
        "start_request": {
            "artifacts": [ARTIFACT],
            "specs": [{"artifact": ARTIFACT, "parameters": {"env": []}, "timeout": 0}],
            "compiled_collector_args": [],
        },
        "stats": {
            "total_clients_scheduled": 0,
            "total_finished_clients": 0,
            "total_clients_with_results": 0,
            "total_clients_without_results": 0,
            "total_clients_with_errors": 0,
            "total_collected_rows": 0,
            "total_uploaded_bytes": 0,
            "last_client_table_scan": 0,
            "stopped": False,
        },
    }


def response(log="", rows=None, total_rows=0):
    return SimpleNamespace(Response=json.dumps(rows) if rows is not None else "", log=log, total_rows=total_rows, part=0)


def test_api_classifies_only_exact_zero_row_hunt_flows_error():
    client = api.VeloApiClient(Path("unused"))
    client._stub = mock.Mock()
    client._stub.Query.return_value = [response(log="hunt_flows: Not found")]
    with pytest.raises(api.HuntFlowsNotFoundError):
        client.query("SELECT * FROM hunt_flows(hunt_id=HuntId)", {"HuntId": HUNT_ID})


@pytest.mark.parametrize("responses", [
    [response(log="other_plugin: Not found")],
    [response(log="hunt_flows: Not found"), response(log="permission denied")],
    [response(log="hunt_flows: Not found", rows=[{"ClientId": "C.one"}])],
    [response(log="hunt_flows: Not found", total_rows=1)],
    [response(log="hunt_flows: Not found\n" + "x" * api.MAX_SERVER_LOG_CHARS)],
])
def test_api_other_errors_partial_rows_or_truncation_are_not_empty_index(responses):
    client = api.VeloApiClient(Path("unused"))
    client._stub = mock.Mock()
    client._stub.Query.return_value = responses
    with pytest.raises(RuntimeError) as error:
        client.query("SELECT * FROM hunt_flows(hunt_id=HuntId)", {"HuntId": HUNT_ID})
    assert not isinstance(error.value, api.HuntFlowsNotFoundError)


def test_paused_unstarted_hunt_can_report_missing_index_without_claiming_coverage():
    row = paused_hunt()
    with (
        mock.patch.object(operations, "query_single_hunt", side_effect=[row, copy.deepcopy(row), copy.deepcopy(row)]),
        mock.patch.object(operations, "query_hunt_flows", side_effect=api.HuntFlowsNotFoundError()),
    ):
        result = operations.refresh_hunt_status(object(), HUNT_ID)
    assert result["flow_count"] == 0
    assert result["flow_inventory_status"] == "missing_index_unstarted_zero_counters"
    assert result["is_paused"] is True


@pytest.mark.parametrize("change", [
    lambda row: row.update(hunt_id="H.other"),
    lambda row: row.update(state="RUNNING"),
    lambda row: row.update(start_time=1),
    lambda row: row.pop("start_time"),
    lambda row: row["stats"].update(total_clients_scheduled=1),
    lambda row: row["stats"].update(total_collected_rows=1),
    lambda row: row["stats"].update(total_clients_with_errors=1),
    lambda row: row["stats"].pop("last_client_table_scan"),
    lambda row: row["stats"].update(stopped=True),
    lambda row: row.update(flows_sample=[{"ClientId": "C.one"}]),
    lambda row: row.update(flow_count=1),
    lambda row: row.update(host_execution=None),
    lambda row: row.update(host_execution={"flow_diagnostics": {"count": 1, "sample": []}}),
])
def test_unconfirmed_or_contradictory_hunt_metadata_remains_fatal(change):
    row = paused_hunt()
    change(row)
    assert not operations.unstarted_hunt_with_zero_counters(row, HUNT_ID)


def test_changed_metadata_after_missing_index_is_not_suppressed():
    first = paused_hunt()
    second = copy.deepcopy(first)
    second["condition"]["labels"]["label"] = ["different"]
    with (
        mock.patch.object(operations, "query_single_hunt", side_effect=[first, second, second]),
        mock.patch.object(operations, "query_hunt_flows", side_effect=api.HuntFlowsNotFoundError()),
        pytest.raises(api.HuntFlowsNotFoundError),
    ):
        operations.refresh_hunt_status(object(), HUNT_ID)


def test_generic_not_found_is_not_suppressed_for_zero_paused_hunt():
    with (
        mock.patch.object(operations, "query_single_hunt", return_value=paused_hunt()),
        mock.patch.object(operations, "query_hunt_flows", side_effect=RuntimeError("not found")),
        pytest.raises(RuntimeError, match="not found"),
    ):
        operations.refresh_hunt_status(object(), HUNT_ID)


def test_known_flow_in_baseline_cannot_be_replaced_by_empty_index_inference():
    baseline = {"hunt_id": HUNT_ID, "targets": [], "host_execution": {"completed_count": 1}}
    with (
        mock.patch.object(operations, "query_single_hunt", return_value=paused_hunt()),
        mock.patch.object(operations, "query_hunt_flows", side_effect=api.HuntFlowsNotFoundError()),
        pytest.raises(api.HuntFlowsNotFoundError),
    ):
        operations.refresh_hunt_status(object(), HUNT_ID, baseline_snapshot=baseline)


def test_missing_index_does_not_bypass_parameter_binding_before_activation():
    row = paused_hunt()
    env = {"SearchGlob": "/expected/*"}
    row["start_request"]["specs"][0]["parameters"]["env"] = [{"key": "SearchGlob", "value": env["SearchGlob"]}]
    row["start_request"]["compiled_collector_args"] = [{
        "query_id": 1, "total_queries": 1, "artifacts": [],
        "env": [{"key": "SearchGlob", "value": "/different/*"}],
        "Query": [{"Name": ARTIFACT, "VQL": "SELECT * FROM glob(globs=SearchGlob)"}],
    }]
    req = collection.CollectionRequest(
        target_collection_type=ARTIFACT, requested_groups=[], requested_artifacts=[ARTIFACT],
        expected_specs=[collection.ArtifactSpec(label=ARTIFACT, artifact=ARTIFACT, env=env)],
    )
    args = Namespace(
        profile=None, artifact=[ARTIFACT], env=[], date_after=None, date_before=None,
        os="linux", include_label=["ir1234"], label=[], host_label=[], exclude_label=[],
        exclude_host_label=[], hunt_tag=[], hunt_label=[], activate_paused=True,
        authorize_template_create=False, force_run=False, start_paused=False,
        investigation_id="ir1234", group="", question="", verbose_output=False,
        api_client_path=Path("/not-used/api.yaml"), org_id="root",
    )
    context = mock.MagicMock()
    context.__enter__.return_value = mock.sentinel.api
    with (
        mock.patch.object(operations.collection, "VeloApiClient", return_value=context),
        mock.patch.object(operations, "build_request_from_args", return_value=req),
        mock.patch.object(operations, "query_hunts", return_value=[row]),
        mock.patch.object(operations, "query_single_hunt", return_value=row),
        mock.patch.object(operations, "query_hunt_flows", side_effect=api.HuntFlowsNotFoundError()),
        mock.patch.object(operations, "prepare_baseline_snapshot") as baseline,
        mock.patch.object(operations, "start_hunt") as start,
        pytest.raises(RuntimeError, match="did not honor expected env"),
    ):
        operations.command_ensure(args)
    baseline.assert_not_called()
    start.assert_not_called()
