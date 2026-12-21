"""Preflight must not transport repeated compiled collector requests."""
import json
from pathlib import Path

from vraptor.paths import resolve_velociraptor_binary
import subprocess
import tempfile
import unittest
from unittest import mock

from vraptor.hunt import operations as hunting
from vraptor.hunt import command as hunt_workflow


BINARY = Path(resolve_velociraptor_binary(None, Path(__file__).resolve().parents[1]))


class HuntFlowInventoryTest(unittest.TestCase):
    @unittest.skipUnless(BINARY.exists(), "Local Velociraptor unavailable")
    def test_server_projection_preserves_status_and_snapshot_routing(self):
        source = [
            {"ClientId": f"C.{i}", "FlowId": f"F.{i}", "Flow": {
                "client_id": f"C.{i}", "session_id": f"F.{i}",
                "state": state, "total_collected_rows": count,
                "artifacts_with_results": ["Windows.Test"],
                "request": {"compiled_collector_args": "x" * 60000},
            }}
            for i, state, count in [(1, "FINISHED", 10), (2, "RUNNING", 20)]
        ]
        api = mock.Mock()
        api.query.return_value = []
        hunting.query_hunt_flows(api, "H.test")
        query = api.query.call_args.args[0].replace(
            "hunt_flows(hunt_id=HuntId, basic_info=FALSE)",
            "foreach(row=parse_json_array(data=TestFlows))",
        )
        result = subprocess.run(
            [str(BINARY), "query", "--format=jsonl", "--env",
             "TestFlows=" + json.dumps(source), query],
            text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(result.stderr)
        projected = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertLess(len(result.stdout), 1000)
        self.assertEqual(len(projected), 2)
        self.assertTrue(all("request" not in row["Flow"] for row in projected))
        self.assertEqual(hunting.summary_from_hunt_flows(projected),
                         hunting.summary_from_hunt_flows(source))
        self.assertEqual(hunt_workflow.flow_snapshot_targets(projected, "Windows.Test"),
                         hunt_workflow.flow_snapshot_targets(source, "Windows.Test"))
        self.assertEqual(len(hunt_workflow.flow_snapshot_targets(projected, "Windows.Test")), 2)

    def test_transport_batch_size_is_not_a_total_flow_limit(self):
        flows = [{"ClientId": f"C.{i}"} for i in range(1101)]
        api = mock.Mock()
        api.query.return_value = flows
        self.assertEqual(hunting.query_hunt_flows(api, "H.test"), flows)
        self.assertEqual(api.query.call_args.kwargs["max_row"], 100)
        self.assertNotIn("LIMIT", api.query.call_args.args[0])

    def test_refresh_counts_full_roster_by_client_id_across_retries(self):
        targets = [{"client_id": f"C.{i:02}"} for i in range(32)]
        baseline = {
            "targets": [*targets, targets[0]],
            "target_count": 32,
            "captured_at": "2026-01-01T00:00:00Z",
            "client_id_sample": [target["client_id"] for target in targets[:20]],
        }
        flows = [
            {"ClientId": target["client_id"], "FlowId": f"F.{i}", "State": "FINISHED"}
            for i, target in enumerate(targets[:27])
        ]
        flows.extend([
            {"ClientId": "C.00", "FlowId": "F.old", "State": "ERROR"},
            {"ClientId": "C.27", "FlowId": "F.27", "State": "ERROR"},
            {"ClientId": "C.28", "FlowId": "F.28", "State": "RUNNING"},
            {"ClientId": "C.29", "FlowId": "F.29", "State": "NEW_SERVER_STATE"},
            {"ClientId": "C.foreign", "FlowId": "F.30", "State": "FINISHED"},
            {"FlowId": "F.unbound", "State": "FINISHED"},
        ])
        api = mock.Mock()
        api.query.return_value = flows
        status = hunting.refresh_hunt_status(
            api, "H.test", hunt_row={"hunt_id": "H.test"}, baseline_snapshot=baseline,
        )
        execution = status["host_execution"]
        self.assertEqual(len(status["flows_sample"]), 20)
        self.assertEqual(status["flow_count"], 33)
        self.assertEqual(status["reported_result_row_count"], 0)
        self.assertEqual(status["completed_client_count"], 28)
        self.assertEqual(status["baseline_completed_client_count"], 27)
        from vraptor.hunt.coverage import summary_line
        text = summary_line(execution)
        self.assertIn("Completion rate 27/32 endpoints", text)
        self.assertIn("baseline captured at 2026-01-01T00:00:00Z", text)
        self.assertIn("observed at ", text)
        self.assertEqual(execution["target_count"], 32)
        self.assertEqual(execution["completed_count"], 27)
        self.assertEqual(execution["failed_count"], 1)
        self.assertEqual(execution["open_count"], 1)
        self.assertEqual(execution["unknown_count"], 1)
        self.assertEqual(execution["no_observed_flow_count"], 2)
        self.assertEqual(execution["outside_baseline_count"], 1)
        self.assertEqual(execution["unidentified_flow_count"], 1)
        readiness = hunting.evaluate_hunt_readiness(status, baseline)
        self.assertEqual(readiness["baseline_target_count"], 32)
        self.assertEqual(readiness["completion_ratio"], 27 / 32)
        self.assertFalse(readiness["strict_complete"])

    def test_missing_or_malformed_roster_does_not_turn_into_zero_targets(self):
        for baseline in (
            None,
            {"target_count": 35, "client_id_sample": ["C.sample"]},
            {"targets": [{"hostname": "no-client-id"}]},
            {"target_count": 22, "targets": [{"client_id": "C.one"}]},
            {"target_count": 22, "targets": []},
            {"target_count": 2, "targets": [{"client_id": "C.one"}] * 2},
        ):
            with self.subTest(baseline=baseline):
                readiness = hunting.evaluate_hunt_readiness({}, baseline)
                self.assertFalse(readiness["baseline_scope_available"])
                self.assertIsNone(readiness["baseline_target_count"])
                self.assertIsNone(readiness["completion_ratio"])
                self.assertFalse(readiness["strict_complete"])
        empty = hunting.evaluate_hunt_readiness({}, {"targets": []})
        self.assertTrue(empty["baseline_scope_available"])
        self.assertEqual(empty["baseline_target_count"], 0)

    def test_partial_roster_preserves_only_the_separately_recorded_total(self):
        baseline = {"target_count": 22, "targets": [{"client_id": "C.one"}]}
        api = mock.Mock()
        api.query.return_value = [{"ClientId": "C.other", "State": "FINISHED"}]
        status = hunting.refresh_hunt_status(
            api, "H.test", hunt_row={"hunt_id": "H.test"}, baseline_snapshot=baseline,
        )
        self.assertEqual(status["host_execution"]["recorded_target_count"], 22)
        self.assertIsNone(status["host_execution"]["target_count"])
        self.assertNotIn("baseline_completed_client_count", status)

    def test_load_baseline_skips_explicitly_different_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            previous, current = folder / "wrong.json", folder / "correct.json"
            current.write_text(json.dumps({"hunt_id": "H.test", "investigation_id": "case"}))
            saved = {"baseline_targets_file": str(previous)}
            for wrong in ({"hunt_id": "H.other"}, {"investigation_id": "other-case"}):
                with self.subTest(wrong=wrong), mock.patch.object(hunting, "baseline_targets_path", return_value=current):
                    previous.write_text(json.dumps(wrong))
                    loaded = hunting.load_baseline_snapshot(saved, "case", "H.test")
                    self.assertEqual(loaded["baseline_targets_file"], str(current))

        with self.assertRaisesRegex(ValueError, "different hunt"):
            hunting.refresh_hunt_status(mock.Mock(), "H.test", baseline_snapshot={"hunt_id": "H.other"})

    def test_readiness_keeps_unscoped_legacy_responses_out_of_baseline(self):
        legacy = {"terminal_client_count": 32, "responded_client_count": 32}
        baseline = {"targets": [{"client_id": "C.one"}]}
        readiness = hunting.evaluate_hunt_readiness(legacy, baseline)
        self.assertEqual(readiness["baseline_target_count"], 1)
        self.assertFalse(readiness["strict_complete"])
        self.assertIsNone(readiness["completion_ratio"])

    def test_status_refresh_drops_obsolete_baseline_counters_from_saved_state(self):
        existing = {"baseline_completed_client_count": 31, "analyst_note": "keep"}
        summary = hunting.summary_from_hunt_flows([{"ClientId": "C.one", "State": "FINISHED"}])
        request = hunting.collection.CollectionRequest(
            target_collection_type="hunt", requested_groups=[], requested_artifacts=[], expected_specs=[],
        )
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(hunting, "CASE_ROOT", Path(tmp)):
            state = hunting.persist_state(
                "case-test", "profile", request, {"hunt_id": "H.test"},
                summary, existing_state=existing, update_current_pointer=False,
            )
        self.assertNotIn("baseline_completed_client_count", state)
        self.assertEqual(state["analyst_note"], "keep")
        self.assertIsNone(hunting.slim_stop_output(state)["host_execution"]["target_count"])


def test_cached_baseline_scope_and_ambiguous_search(tmp_path):
    import pytest
    hunt_dir = tmp_path / "Example" / "hunts" / "H.test"
    hunt_dir.mkdir(parents=True)
    other = tmp_path / "other.json"
    legacy = {"targets": [{"client_id": "C.1"}]}
    other.write_text(json.dumps(legacy))
    (hunt_dir / "state.json").write_text(json.dumps({"baseline_targets_file": str(other)}))
    def load():
        return hunt_workflow.load_cached_baseline(tmp_path, "H.test", investigation_id="Example")

    assert load() is None
    roster = hunt_dir / "baseline-targets.json"
    roster.write_text(json.dumps(legacy))
    assert hunting.baseline_roster_ids(load()) == {"C.1"}
    for bad in ({**legacy, "hunt_id": "H.other"}, {**legacy, "investigation_id": "Another"},
                {**legacy, "target_count": 2}, {"targets": legacy["targets"] * 2}, {"target_count": 1}):
        roster.write_text(json.dumps(bad))
        assert hunting.baseline_roster_ids(load()) is None
    second_dir = tmp_path / "Duplicate" / "hunts" / "H.test"
    second_dir.mkdir(parents=True)
    (second_dir / "state.json").write_text("{}")
    with pytest.raises(ValueError, match="Multiple saved cases"):
        hunt_workflow.load_cached_baseline(tmp_path, "H.test")


def test_malformed_or_missing_baseline_execution_is_unavailable():
    snapshot = {"target_count": 1, "targets": [{"client_id": "C.1"}]}
    summary = hunting.summary_from_hunt_flows([{"ClientId": "C.1", "State": "FINISHED"}], baseline_client_ids={"C.1"})
    for bad in ("invalid", 2, -1, None):
        readiness = hunting.evaluate_hunt_readiness(dict(summary, baseline_completed_client_count=bad), snapshot)
        assert readiness["completion_ratio"] is None
        assert readiness["strict_complete"] is False



def test_saved_stats_keep_known_counts_when_denominator_is_absent():
    from vraptor.hunt.coverage import summary_line

    line = summary_line({"denominator_basis": "baseline_targets", "completed_count": 3,
                         "terminal_count": 4, "pending_count": 2})
    assert "baseline target count unavailable" in line
    assert "3 successfully completed" in line and "4 terminal" in line and "2 pending" in line
    assert "Completion rate" not in line
