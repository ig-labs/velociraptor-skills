"""Native execution, scoped review and history must remain independent."""

import hashlib

import pytest

from vraptor.analyze import checkpoints, command, request_report, summary


def _entry(native="FINISHED", rows=12, flow="F.1", name="Fixture.Events"):
    return {
        "artifact": name, "flow_id": flow, "velociraptor_state": native,
        # Historically this described eligibility for review, including ERROR with partial rows.
        "source_status": "successful_terminal", "total_rows": rows,
        "analysis_status": "complete", "result_status": "complete",
        "result": {"status": "complete", "coverage": {"reviewed_rows": 5, "planned_rows": 5, "time_filter": "complete"}},
    }


def _checkpoint(*entries):
    return {
        "source_observation": {"all_artifacts_expected_complete": True},
        "artifact_summaries": list(entries), "unreviewed_artifact_flows": [],
    }


@pytest.mark.parametrize(("native", "rows", "outcome"), [
    ("ERROR", 12, "partial"), ("CANCELLED", 5, "partial"), ("CANCELED", 0, "failed"),
    ("ERROR", 0, "failed"), ("RUNNING", 3, "open"), ("UNKNOWN", 5, "unknown"),
    ("FINISHED", None, "unknown"), ("FINISHED", 0, "empty"),
])
def test_native_outcome_beats_terminal_hint_and_full_scoped_review(native, rows, outcome):
    entry = _entry(native, rows)
    projection = request_report.checkpoint_coverage(_checkpoint(entry))
    assert projection["collection_complete"] is False
    assert projection["native_flow_counts"][outcome] == 1
    assert projection["accepted_reviews"] == 1
    saved = "\n".join(request_report.render_coverage(projection))
    assert "All expected artifacts complete: False" in saved
    assert "artifact rows reviewed 5/5, time filter complete" in saved
    chat = summary.render_chat_summary({}, flow_metadata=[entry], collection_complete=True)
    assert "- Collection: complete" not in chat and f"1 {outcome}" in chat


def test_shared_flow_counts_and_distinct_review_failures():
    entries = [_entry(name=f"Fixture.{i}") for i in range(4)]
    entries[1]["diagnostics"] = [{"stage": "assessment", "status": "failed"}]
    entries[2]["diagnostics"] = [{"stage": "triage", "status": "waived"}]
    entries[3]["result_status"] = "complete_with_failures"
    projection = request_report.checkpoint_coverage(_checkpoint(*entries))
    assert projection["collection_complete"] is True
    assert projection["known_received_rows"] == 12
    assert projection["native_flow_counts"]["finished"] == 1
    chat = summary.render_chat_summary({}, request_coverage=projection)
    assert "1/4 accepted, 1 failed, 1 waived, 1 partial" in chat
    entries[0]["total_rows"] = 42
    conflict = request_report.checkpoint_coverage(_checkpoint(*entries))
    assert not conflict["collection_complete"]
    assert conflict["native_flow_counts"]["unknown"] == 1
    assert conflict["known_received_rows"] == 0


def test_missing_sources_and_older_inventory_cannot_report_complete():
    saved = _checkpoint(_entry())
    saved["unreviewed_artifact_flows"] = [{"artifact": "Fixture.Missing"}]
    coverage = request_report.checkpoint_coverage(saved)
    assert coverage["missing_artifacts"] == coverage["pending_reviews"] == 1
    assert not coverage["collection_complete"]
    del saved["unreviewed_artifact_flows"]
    assert not request_report.checkpoint_coverage(saved)["collection_complete"]
    assert not request_report.checkpoint_coverage(_checkpoint())["collection_complete"]
    saved = _checkpoint(_entry())
    saved["artifact_summaries"][0]["result"]["collection_coverage"] = {"status": "partial"}
    assert not request_report.checkpoint_coverage(saved)["collection_complete"]
    saved = _checkpoint(_entry())
    saved["artifact_summaries"][0]["plan_summary"] = {"artifacts": [{"artifact_state": "failed"}]}
    assert not request_report.checkpoint_coverage(saved)["collection_complete"]


def test_valid_review_preserves_row_and_time_gaps():
    entry = _entry()
    entry["result"]["coverage"].update(reviewed_rows=4, time_filter="unsupported")
    coverage = request_report.checkpoint_coverage(_checkpoint(entry))
    assert coverage["accepted_reviews"] == 1
    assert coverage["flows"][0]["row_coverage"] == "partial"
    assert coverage["flows"][0]["time_filter"] == "unsupported"
    assert coverage["collection_complete"]


def test_triage_rows_do_not_count_as_review_on_failed_assessment():
    entry = _entry()
    entry.update(analysis_status="failed", result_status="failed")
    entry["result"]["coverage"].update(reviewed_rows=0, triaged_rows=5)
    coverage = request_report.checkpoint_coverage(_checkpoint(entry))
    assert coverage["known_reviewed_rows"] == 0
    assert coverage["failed_reviews"] == 1
    assert "artifact rows reviewed 0/5, artifact rows triaged 5" in "\n".join(request_report.render_coverage(coverage))


def test_provisional_index_preserves_exact_previous_scope_without_crediting_stale_reports(tmp_path):
    paths = command.analysis_paths(case_root=tmp_path, investigation_id="case", hostname="node", request_id="r1")
    matching = {"hostname": "node", "client_id": "C.1"}
    state = checkpoints.new_state(**matching, request_id="r1", analysis_identity="test")
    entry = _entry("ERROR")
    report = paths["artifact_reports_dir"] / "events.md"
    report.parent.mkdir(parents=True)
    report.write_text("Original analysis")
    entry.update(report_file=str(report), report_sha256=hashlib.sha256(report.read_bytes()).hexdigest())
    state.update(artifacts={entry["artifact"]: entry}, source_observation={"all_artifacts_expected_complete": True})
    checkpoints.write_request_checkpoint(
        paths["request_checkpoint"], state=state, question="Review events",
        host_result={"coverage": {"reviewed_rows": 5, "planned_rows": 5}}, status="complete_with_failures",
    )
    prior = command._prior_request_index(paths, **matching, request_id="r2")
    assert "r1" in prior and "1 partial" in prior and "1/1 accepted" in prior
    assert not command._prior_request_index(paths, **matching, request_id="r1")
    assert not command._prior_request_index(paths, hostname="node", client_id="C.2", request_id="r2")
    rendered = command.render_cumulative_host_memory(paths=paths)
    assert "5/5 rows" in rendered and "flow `F.1` `ERROR`" in rendered
    assert "- Collection: complete" not in rendered
    report.write_text("Modified")
    stale = command._prior_request_index(paths, **matching, request_id="r2")
    assert "0/1 accepted" in stale and "1 pending or unverified" in stale
    assert "1 partial" in stale
