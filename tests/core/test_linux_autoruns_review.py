"""Keep Linux registration evidence distinct from execution and Windows trust."""

import json
from unittest.mock import Mock

import pytest

from vraptor.analyze import host, limits, runtime, triage
from vraptor.artifacts.policy import load_artifact_policy
from vraptor.autoruns import assessment, linux
from vraptor.hunt import diagnostics


@pytest.mark.parametrize("field", ["Name", "Entry"])
def test_registration_evidence_retains_identity_and_reports_partial_scan(field):
    rows = [
        {field: "Updater", "Category": "Services", "Status": "enabled",
         "Principal": "root", "Command": "/opt/Updater", "TargetExists": False},
        {"Status": "unsupported", "Category": "Services", "Completeness": "static-only"},
    ]
    client, flow = "C.1", "F.1"
    api = Mock()
    api.query.return_value = [
        {"ClientId": client, "FlowId": "F.other", "message": "Autoruns failed with exit code 1"},
        {"ClientId": client, "FlowId": flow, "message": "Partial scan with 4 diagnostics, first 20: private"},
    ]
    payload = {
        "client_id": client, "request_id": "linux-1", "investigation_id": "IR1",
        "artifact_flows": [{
            "artifact": linux.ARTIFACT, "flow_id": flow, "flow_state": "FINISHED",
            "total_rows": len(rows), "available_result_components": [linux.ARTIFACT],
            "matching_flow_found": True, "is_finished": True,
        }],
    }
    plan, chunks = host.build_analysis_workload(
        api, payload, collection_type="linux-triage", limits=limits.resolve_analysis_limits({}),
        profiles=load_artifact_policy(environ={}).profiles, query_rows=lambda *_: rows,
    )
    assert json.loads(api.query.call_args.args[1]["DiagnosticFlows"]) == [{"ClientId": client, "FlowId": flow}]
    assert "private" not in json.dumps(plan)
    assert field in chunks[0] and "/opt/Updater" in chunks[0]
    assert "TargetExists" in chunks[0] and "static-only" in chunks[0]
    assert not triage.artifact_allows_golden(linux.ARTIFACT)
    guidance = assessment.field_guidance(linux.ARTIFACT + "/Source", has_hash_key=True)
    assert "static registrations" in guidance and "HashKey" not in guidance
    prompt = runtime.render_chunk_prompt(plan=plan, chunk=plan["chunks"][0], question="Persistence?", csv_evidence=chunks[0])
    assert guidance in prompt
    result = {"status": "complete", "artifact": linux.ARTIFACT}
    linux.annotate_result(result, plan)
    assert result["coverage"]["linux_autoruns"] == {"unsupported_scope_rows": 1, "scan_diagnostics": "partial"}
    assert result["status"] == "complete_with_failures"
    assert result["collection_coverage"]["status"] == "partial"


def test_unsupported_scope_rows_do_not_imply_tool_failure():
    api = Mock()
    api.query.side_effect = TimeoutError("unavailable")
    diagnostic = diagnostics.linux_autoruns_scan(api, "C.1", "F.1")
    result = {"status": "complete", "artifact": linux.ARTIFACT}
    linux.annotate_result(result, {"artifacts": [{
        "artifact": linux.ARTIFACT, "linux_autoruns": {"unsupported_scope_rows": 10, "scan_diagnostics": diagnostic},
    }]})
    assert result["status"] == "complete"
    assert "10 unsupported" in result["limitations"][0]
    assert "unavailable" in result["limitations"][1]


def test_nonempty_finished_hunt_flow_surfaces_scan_limitation():
    api = Mock()
    api.query.return_value = [{"ClientId": "C.1", "FlowId": "F.1", "message": "Partial scan with 2 diagnostics"}]
    row = {"ClientId": "C.1", "FlowId": "F.1", "Flow": {
        "state": "FINISHED", "total_logs": 7, "total_collected_rows": 8,
        "request": {"artifacts": [linux.ARTIFACT]},
    }}
    diagnostics.attach_flow_logs(api, [row])
    [record] = diagnostics.records(row)
    assert record["flow_state"] == "FINISHED" and record["row_count"] == 8
    assert record["source_visibility"] == "limitation_reported"
    assert record["source_visibility_scope"] == "flow"
