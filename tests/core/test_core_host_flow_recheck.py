from datetime import datetime, timedelta, timezone

import pytest

from vraptor.collect.monitor_handoff import attach_handoff, flow_set_fingerprint


NOW = datetime(2026, 12, 3, 14, 59, 58, tzinfo=timezone(timedelta(hours=11)))


def observation(flow_id, artifact, *, state="RUNNING", rows=0, timeout=None):
    return {
        "artifact": artifact, "flow_id": flow_id, "flow_state": state,
        "total_rows": rows, "matched_flow_request_timeout_seconds": timeout,
    }


def test_recheck_groups_multi_artifact_flows_and_returns_earliest_utc_check():
    item = observation("F.2", "Service", rows=17, timeout=1800)
    slow = {**item, "artifact": "Task", "available_result_components": ["Task/History"]}
    fast = observation("F.1", "Process", timeout=121)
    snapshot = {"artifact_flows": [slow, fast, item, dict(item)]}

    result = attach_handoff(snapshot, observed_at=NOW)

    assert "pending_flows" not in snapshot
    assert result["pending_flow_ids"] == ["F.1", "F.2"]
    assert result["next_check_in_seconds"] == 31
    assert result["next_check_at"] == "2026-12-03T04:00:29Z"
    _, long_flow = result["pending_flows"]
    assert long_flow == {
        "flow_id": "F.2", "artifacts": ["Service", "Task"], "flow_state": "RUNNING",
        "total_rows": 17, "configured_timeout_seconds": 1800,
        "next_check_at": "2026-12-03T04:04:58Z", "next_check_in_seconds": 300,
        "next_check_reason": "configured_timeout",
    }


@pytest.mark.parametrize(("timeout", "expected"), [(10, 30), (600, 150), ("1800", 300)])
def test_recheck_uses_configured_duration_without_inferring_client_start(timeout, expected):
    row = observation("F.1", "Registry", state="QUEUED", timeout=timeout)
    row.update(created="2020-01-01T00:00:00Z", last_active="2020-01-02T00:00:00Z")
    result = attach_handoff({"artifact_flows": [row]}, observed_at=NOW)

    flow, = result["pending_flows"]
    assert flow["flow_state"] == "QUEUED"
    assert flow["configured_timeout_seconds"] == int(timeout)
    assert flow["next_check_in_seconds"] == expected


@pytest.mark.parametrize("timeout", [None, 0, -1, "invalid"])
def test_unknown_native_timeout_never_uses_requested_or_inferred_timeout(timeout):
    row = observation("F.1", "Registry", timeout=timeout)
    row["expected_timeout_seconds"] = 1800
    result = attach_handoff({"artifact_flows": [row]}, observed_at=NOW)

    flow, = result["pending_flows"]
    assert flow["configured_timeout_seconds"] is None
    assert flow["next_check_reason"] == "unknown_timeout"
    assert flow["next_check_in_seconds"] == 60


def test_terminal_and_unobserved_flows_never_receive_recheck():
    failed = observation("F.error", "History", state="ERROR", rows=9)
    completed = observation("F.zero", "Completed", state="FINISHED")
    prior = observation("F.error", "Earlier")
    snapshot = {"artifact_flows": [
        failed, prior, completed, {"flow_id": "F.unknown"},
        observation("", "Unqueued", state="MISSING"),
    ]}
    result = attach_handoff(snapshot, observed_at=NOW)

    assert result["artifact_flows"][0] == failed
    assert result["pending_flows"] == result["pending_flow_ids"] == []
    assert result["next_check_at"] is None
    assert result["next_check_in_seconds"] is None


def test_older_artifact_mapping_uses_its_label_and_needs_native_state():
    result = attach_handoff({"artifact_flows": {
        "Legacy": {"flow_id": "F.pending", "flow_state": "WAITING"},
        "SavedOnly": {"flow_id": "F.unknown", "expected_timeout_seconds": 900},
    }}, observed_at=NOW)
    pending, = result["pending_flows"]
    assert pending["artifacts"] == ["Legacy"]
    assert pending["flow_id"] == "F.pending"
    assert pending["configured_timeout_seconds"] is None


def test_legacy_nonterminal_observation_keeps_exact_id_without_inventing_flow_state():
    result = attach_handoff({"artifact_flows": [
        {"artifact": "Services", "flow_id": "F.open", "is_finished": False},
        {"artifact": "Tasks", "flow_id": "F.missing", "is_finished": False,
         "matching_flow_found": False},
    ]}, observed_at=NOW)
    assert result["pending_flow_ids"] == ["F.open"]
    assert result["pending_flows"][0]["flow_state"] == "UNKNOWN"


def test_flow_set_fingerprint_matches_saved_bindings_after_progress_or_reordering():
    saved = {"Hunter[execution]": {"artifact_name": "Hunter", "flow_id": "F.1"},
             "Task": {"flow_id": "F.2"}}
    rows = [observation("F.2", "Task", state="FINISHED", rows=13),
            observation("F.1", "Hunter[execution]", state="RUNNING")]
    bindings = {"Task": "F.2", "Hunter[execution]": "F.1"}
    digest = flow_set_fingerprint(saved)
    assert digest == flow_set_fingerprint(bindings) == flow_set_fingerprint(rows)
    rows[1].update(flow_state="ERROR", is_finished=True, total_rows=8, last_active="later")
    assert digest == flow_set_fingerprint([rows[1], rows[0], rows[0]])


def test_flow_set_fingerprint_detects_replacement_of_completed_flow_or_selection():
    original = {"A": "F.1", "B": "F.1", "C": None}
    digest = flow_set_fingerprint(original)
    assert digest != flow_set_fingerprint({**original, "A": "F.other"})
    assert digest != flow_set_fingerprint({"A": "F.1", "Renamed": "F.1", "C": None})
    assert digest != flow_set_fingerprint({**original, "C": "F.later"})
    assert digest != flow_set_fingerprint({"A": "F.1", "B": "F.1"})
