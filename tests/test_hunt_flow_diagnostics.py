import json
from pathlib import Path
import subprocess
from unittest import mock

import pytest

from vraptor.analyze.coordinator import hunt_host_coverage_lines
from vraptor.hunt import coverage, diagnostics, operations
from vraptor.paths import resolve_velociraptor_binary


def inventory(client, artifact, state, rows, message=""):
    return {
        "ClientId": client, "FlowId": "F.1",
        "Flow": {
            "state": state, "total_collected_rows": rows, "total_logs": 7,
            "request": {"artifacts": [artifact]},
            "query_stats": [{"Artifact": artifact, "query_id": 1, "result_rows": rows,
                             "error_message": message, "status": "GENERIC_ERROR" if message else "OK"}],
        },
    }


def test_execution_status_preserves_native_error_rows_review_and_visibility():
    artifact = "Linux.Test"
    flows = [
        inventory("C.late", artifact, "FINISHED", 18),
        inventory("C.error", artifact, "ERROR", 0, "Tool download failed"),
        inventory("C.zero", artifact, "FINISHED", 0),
        inventory("C.gap", artifact, "FINISHED", 0),
    ]
    logs = [
        {"ClientId": "C.error", "FlowId": "F.1", "message": "DNS lookup timed out, password=secret-value"},
        {"ClientId": "C.gap", "FlowId": "F.1", "message": "Skipping filesystem tmpfs"},
        {"ClientId": "C.foreign", "FlowId": "F.1", "message": "excluded filesystem"},
    ]
    api = mock.Mock()
    api.query.side_effect = [flows, logs]
    status = operations.refresh_hunt_status(api, "H.test", hunt_row={"hunt_id": "H.test"})
    log_query = api.query.call_args
    assert set(a["ClientId"] for a in json.loads(log_query.args[1]["DiagnosticFlows"])) == {
        "C.error", "C.zero", "C.gap"
    }
    assert log_query.kwargs["timeout"] == 15
    execution = status["host_execution"]
    records = {r["client_id"]: r for r in execution["flow_diagnostics"]["sample"]}
    assert records["C.error"]["query_error"] == "Tool download failed"
    assert records["C.error"]["review_status"] == "not_assessed"
    assert records["C.error"]["row_count"] == 0
    assert records["C.zero"]["source_visibility"] == "unverified"
    assert records["C.gap"]["source_visibility"] == "limitation_reported"
    assert records["C.late"]["flow_log_status"] == "not_sampled"
    assert "secret-value" not in json.dumps(status)
    positions = {"complete": True, "sources": {"x": {"client_id": "C.late", "flow_id": "F.1",
                                                     "artifact": artifact, "row_count": 14}}}
    report = "\n".join(hunt_host_coverage_lines({"host_execution": execution, "source_positions": positions}))
    assert "DNS lookup timed out" in report
    assert "query rows 18, accepted source position 14" in report
    assert "source visibility unverified" in report
    assert "Skipping filesystem tmpfs" in report


def test_unknown_counts_multi_artifact_and_log_failure_are_explicit_and_bounded():
    flows = [inventory(f"C.{n}", "A", "FINISHED", 0) for n in range(40)]
    failed = inventory("C.failed", "A", "ERROR", 0)
    ctx = failed["Flow"]
    ctx["request"]["artifacts"].append("B")
    del ctx["query_stats"]
    del ctx["total_collected_rows"]
    flows.append(failed)
    api = mock.Mock()
    api.query.side_effect = TimeoutError("sample timeout")
    diagnostics.attach_flow_logs(api, flows)
    requested = json.loads(api.query.call_args.args[1]["DiagnosticFlows"])
    assert len(requested) == diagnostics.LOG_FLOW_LIMIT
    assert requested[0]["ClientId"] == "C.failed"
    diag = coverage.execution_for_flows(flows)["flow_diagnostics"]
    assert diag["count"] == 41 and len(diag["sample"]) == diagnostics.SAMPLE_LIMIT
    item = diag["sample"][0]
    assert item["flow_log_status"] == "unavailable"
    assert item["artifact"] is None and item["row_count"] is None and item["row_count_scope"] == "flow"


def test_native_log_query_retains_identity_and_bounds_reads():
    binary = Path(resolve_velociraptor_binary(None, Path(__file__).resolve().parents[1]))
    if not binary.exists():
        pytest.skip("local Velociraptor unavailable")
    flows = [{"ClientId": "C.one", "FlowId": "F.1"}]
    rows = [{"level": "INFO", "message": "ordinary"}, {"level": "ERROR", "message": "DNS failure"},
            {"level": "INFO", "message": "Skipping filesystem tmpfs"}]
    query = diagnostics._LOG_QUERY.replace(
        "flow_logs(client_id=ClientId, flow_id=FlowId)", "foreach(row=parse_json_array(data=TestLogs))")
    run = subprocess.run([str(binary), "query", "--format=jsonl", "--env", "DiagnosticFlows=" + json.dumps(flows),
                          "--env", "TestLogs=" + json.dumps(rows), query], capture_output=True, text=True, timeout=15)
    assert run.returncode == 0, run.stderr
    assert not run.stderr
    logs = [json.loads(line) for line in run.stdout.splitlines()]
    assert logs == [{**flows[0], **row} for row in rows[1:]]


def test_monitor_reuses_logs_by_hunt_client_flow_and_native_log_version(monkeypatch):
    monkeypatch.setattr(diagnostics, "LOG_CACHE_LIMIT", 2)
    api = mock.Mock()

    def inspect(hunt, n, *, changed=False):
        entry = inventory("C.failed", "A", "ERROR", 0)
        entry["Flow"]["total_logs"] = n
        entry["Flow"]["active_time"] = 2 if changed else 1
        diagnostics.attach_flow_logs(api, [entry], hunt_id=hunt, cache=cache)
        return entry

    cache = {}
    api.query.return_value = [{"ClientId": "C.failed", "FlowId": "F.1", "message": "DNS timeout"}]
    assert inspect("H.first", 2)["diagnostic_log_sample"] == ["DNS timeout"]
    assert inspect("H.first", 2)["diagnostic_log_sample"] == ["DNS timeout"]
    api.query.assert_called_once()
    inspect("H.other", 2)
    inspect("H.first", 3)
    inspect("H.first", 3, changed=True)
    assert api.query.call_count == 4
    api.query.side_effect = TimeoutError()
    assert inspect("H.third", 2)["diagnostic_log_status"] == "unavailable"
    assert inspect("H.third", 2)["diagnostic_log_status"] == "unavailable"
    assert api.query.call_count == 5 and len(cache) == 2
