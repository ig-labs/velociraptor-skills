"""Offline retry advice must not turn receipt inventory into accepted evidence."""
from types import SimpleNamespace

import pytest

from vraptor.analyze import hunt_replay, recovery
from vraptor.common.hashing import sha256_json


def failed(run_id, *, accepted=458, method="full", stage="chunk_analysis"):
    return dict(status="failed", run_id=run_id, method=method, time_scope={"mode": "all"}, failure_stage=stage,
                accepted_chunk_count=accepted, failed_chunk_count=1, emitted_chunk_count=accepted + 1)


def test_estimate_counts_only_the_active_generation_without_promising_reuse(tmp_path):
    receipt = {"contract_sha256": "a" * 64, "generation": "b" * 32}
    root = tmp_path / "streaming-chunk-recovery" / sha256_json(list(receipt.values()), ensure_ascii=False)
    store = recovery.ChunkStore(root)
    for key, data in (("1", {"triage_items": []}), ("2", {"assessment_text": "DISMISSED"})):
        store.accept(SimpleNamespace(task_id=key * 64, prompt="synthetic"), data)
    (root / ("3" * 64 + ".json")).write_text("[]")
    stale = root.parent / ("c" * 64)
    stale.mkdir()
    (stale / ("4" * 64 + ".json")).write_text("{}")
    (root / ("5" * 64 + ".json")).symlink_to(stale / ("4" * 64 + ".json"))
    latest = failed("second")
    latest["streaming_chunk_review"] = {"newly_accepted_chunk_count": 20, "uncached_chunk_count": 1,
                                          "stage_recovery": {"assessment_changed": 1, "triage_missing": 2}}
    state = {"runs": [failed("first", accepted=693), latest], "streaming_chunk_recovery": receipt,
             "active_analysis": {**latest, "attempt_usage": {"attempts": 950, "total_tokens": 1234}}}
    preview = hunt_replay.estimate(state, tmp_path / "hunt-analysis-state.json")
    assert preview["previous_accepted_chunks"] == 458
    assert preview["triage_receipts"] == preview["assessment_receipts"] == preview["invalid_receipts"] == 1
    assert preview["consecutive_failures"] == 2 and preview["unchanged_progress"]
    assert preview["prefix_reuse"] == {
        "possible_accepted_chunks": [0, 1], "minimum_without_chunk_receipt": 457,
        "changed_inputs": None, "unread_rows": None,
    }
    assert preview["previous_review"]["uncached_chunk_count"] == 1
    assert preview["previous_stage_lookups"] == {"assessment_changed": 1, "triage_missing": 2}
    assert preview["same_volume_scenario"]["known_tokens"] == [0, 1234]
    assert preview["same_volume_scenario"]["model_calls"] == [0, 950]
    assert "synthetic" not in str(preview) and "DISMISSED" not in str(preview)


def test_automatic_retry_stops_on_no_progress_but_never_blocks_explicit_analysis(tmp_path):
    state = {"runs": [failed("first"), failed("second")], "active_analysis": failed("second")}
    with hunt_replay.automatic_analysis():
        with pytest.raises(RuntimeError, match="without progress"):
            hunt_replay.check_automatic(state, method="full")
        hunt_replay.check_automatic(state, method="update")
    hunt_replay.check_automatic(state, method="full")
    assert hunt_replay.estimate(state, tmp_path / "old.json")["same_volume_scenario"]["known_tokens"] is None
    for earlier in (failed("a", accepted=22), failed("a", method="update"),
                    dict(failed("a"), status="complete"), failed("a", stage="detection_discovery")):
        state["runs"][0] = earlier
        assert not hunt_replay.hold_reason(state, method="full")
    state["active_analysis"] = failed("third", stage="cumulative_synthesis")
    state["partial_candidates"] = {"accepted_result": {}}
    assert "synthesis" in hunt_replay.hold_reason(state, method="full")


def test_attempt_volume_excludes_previous_hunts(monkeypatch):
    usage = {"attempts": 8, "total_tokens": 123, "unavailable_requests": 1, "details": "must not persist"}
    monkeypatch.setattr(hunt_replay.operations, "current_session", lambda: SimpleNamespace(token_usage_summary=lambda: usage))
    start = hunt_replay.usage()
    usage.update(attempts=11, total_tokens=143)
    assert hunt_replay.usage_since(start) == {"attempts": 3, "total_tokens": 20, "unavailable_requests": 0}


@pytest.mark.parametrize("stage", ["detection_discovery", "detectraptor_partition"])
def test_increasing_coverage_and_new_scope_reset_automatic_hold(stage):
    def attempt(n, mode="all"):
        return dict(failed("same", stage=stage), discovery={"completed_batches": n if stage == "detection_discovery" else 0},
                    completed_partition_count=n if stage != "detection_discovery" else 0, time_scope={"mode": mode})

    state = {"active_analysis": attempt(1)}
    hunt_replay.begin_attempt(state)
    state["active_analysis"] = attempt(2)
    assert not hunt_replay.hold_reason(state, method="full")
    hunt_replay.begin_attempt(state)
    assert hunt_replay.hold_reason(state, method="full")
    state["active_analysis"] = attempt(2, "changed")
    assert not hunt_replay.hold_reason(state, method="full")
