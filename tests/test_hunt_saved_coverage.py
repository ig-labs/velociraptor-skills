import json

import pytest

from vraptor.hunt.saved_coverage import render_saved_execution


@pytest.fixture
def snapshot(tmp_path):
    captured = "2025-01-02T01:00:00Z"
    targets = [{"client_id": f"C.{i:02}", "hostname": f"host-{i:02}"} for i in range(22)]
    baseline = {
        "hunt_id": "H.saved", "investigation_id": "test", "captured_at": captured,
        "targets": targets, "target_count": 22, "client_id_sample": [t["client_id"] for t in targets[:20]],
    }
    flows = [
        {"ClientId": t["client_id"], "FlowId": f"F.{i:02}", "Flow": {"state": "FINISHED", "total_collected_rows": 0}}
        for i, t in enumerate(targets[:19])
    ]
    state = {
        "hunt_id": "H.saved", "investigation_id": "test", "updated_at": "2025-01-02T02:00:00Z",
        "baseline_scope_available": True, "baseline_scope_captured_at": captured, "baseline_target_count": 22,
        "flows_sample": flows, "flow_count": 19, "client_count": 19,
    }

    def render():
        (tmp_path / "state.json").write_text(json.dumps(state))
        (tmp_path / "baseline-targets.json").write_text(json.dumps(baseline))
        return render_saved_execution(tmp_path, "H.saved")

    return state, baseline, render


def test_complete_snapshot_renders_independently_dated_coverage_and_named_missing_hosts(snapshot):
    _, _, render = snapshot
    counts, missing = render()
    assert "2025-01-02T02:00:00Z" in counts
    assert "22 baseline targets" in counts
    assert "19 successfully completed" in counts
    assert "3 without an identified flow" in counts
    assert "host-21 (C.21)" in missing


@pytest.mark.parametrize("key,value", [
    ("hunt_id", "H.other"),
    ("investigation_id", "other"),
    ("updated_at", None),
    ("updated_at", "2023-04-05T00:00:00Z"),
    ("baseline_scope_captured_at", "2025-01-01T00:00:00Z"),
    ("baseline_target_count", 30),
    ("flow_count", 22),
    ("client_count", 18),
    ("baseline_scope_available", False),
])
def test_incomplete_or_different_status_is_omitted(snapshot, key, value):
    state, _, render = snapshot
    state[key] = value
    assert render() == []


@pytest.mark.parametrize("invalid", ["duplicate", "missing_client", "missing_flow", "inconsistent_client"])
def test_ambiguous_flow_identities_are_omitted(snapshot, invalid):
    state, _, render = snapshot
    flows = state["flows_sample"]
    if invalid == "duplicate":
        flows[-1] = flows[0]
    elif invalid == "inconsistent_client":
        flows[0]["Flow"]["client_id"] = "C.someone_else"
    else:
        del flows[0]["ClientId" if invalid == "missing_client" else "FlowId"]
    assert render() == []


@pytest.mark.parametrize("invalid", ["different_hunt", "truncated", "missing", "duplicate"])
def test_roster_must_match_recorded_scope(snapshot, invalid):
    _, baseline, render = snapshot
    if invalid == "different_hunt":
        baseline["hunt_id"] = "H.other"
    elif invalid == "duplicate":
        baseline["targets"][-1] = baseline["targets"][0]
    elif invalid == "truncated":
        baseline["targets"] = baseline["targets"][:20]
    else:
        del baseline["targets"]
    assert render() == []


def test_retries_and_outside_hosts_stay_separate(snapshot):
    state, _, render = snapshot
    state["flows_sample"].extend([
        {"ClientId": "C.00", "FlowId": "F.earlier", "Flow": {"state": "ERROR"}},
        {"ClientId": "C.outside", "FlowId": "F.other", "Flow": {"state": "FINISHED"}},
    ])
    state.update(flow_count=21, client_count=20)
    counts, missing = render()
    assert "19 successfully completed" in counts
    assert "outside the baseline" in counts
    assert "showing 3 of 3" in missing
