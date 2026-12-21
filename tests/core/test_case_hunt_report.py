"""Offline report revisions, including failed and unpublished hunt reviews."""

import json

import pytest

from vraptor.analyze import hunt_report, report_command
from vraptor.common.hashing import sha256_file, sha256_json


def put(path, payload):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(payload))


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "CASE"
    hunt = root / "hunts" / "H.TEST"
    put(hunt / "baseline-targets.json", {
        "investigation_id": "CASE", "hunt_id": "H.TEST", "capture_reason": "captured_new_hunt",
        "captured_at": "2025-01-01T00:00:00Z", "target_count": 4,
        "targets": [{"client_id": f"C.{i}"} for i in range(4)],
    })
    put(hunt / "state.json", {
        "investigation_id": "CASE", "hunt_id": "H.TEST", "state": "RUNNING",
        "updated_at": "2025-01-02T00:00:00Z", "target_scope_mode": "label",
        "server_hunt_stats": {"total_clients_scheduled": 3, "total_finished_clients": 2,
                              "total_clients_with_errors": 1, "total_collected_rows": 20},
        "host_execution": {
            "denominator_basis": "baseline_targets", "completion_scope_verified": True,
            "target_count": 4, "completed_count": 1, "failed_count": 1, "open_count": 1, "unknown_count": 0,
            "no_observed_flow_count": 1, "observed_at": "2025-01-02T00:00:00Z",
            "baseline_captured_at": "2025-01-01T00:00:00Z",
        },
    })
    put(hunt / "analysis" / "hunt-analysis-state.json", {
        "scope_type": "hunt", "scope_id": "H.TEST",
        "active_analysis": {"status": "failed", "failure_stage": "cumulative_synthesis",
                            "server_cutoff": "2025-01-01T12:00:00Z", "acquired_row_count": 10,
                            "accepted_chunk_count": 2, "failed_chunk_count": 0},
        "runs": [{"reviewed_row_count": 8}],
        "inventory": {"hunt_state": "PAUSED", "last_successful_check_at": "2025-01-01T01:00:00Z"},
        "checkpoint": {},
    })
    (hunt / "analysis" / "synthesis-summary.md").write_text("Summary")
    put(root / "threat-hunt-leads.json", {"author": "lead", "leads": [
        {"id": "L1", "hunt_id": "H.TEST", "owner": "analyst", "status": "open", "evidence": "S1-R3",
         "alternative": "Authorized deployment", "corroboration": "Check service event"}
    ]})
    (root / "threat-hunt.md").write_bytes(b"# Investigation\r\n\r\nL1 requires investigation.\r\n")
    return root


def invoke(case, capsys, *args, expected=0):
    status = report_command.main(["hunts", "--id", case.name, "--case-root", str(case.parent),
                                  "--format", "json", *args])
    result = json.loads(capsys.readouterr().out)
    assert status == expected, result
    return result


def test_update_readback_and_authoritative_counters(case, capsys):
    path = case / "threat-hunt.md"
    original = path.read_bytes()
    preview = invoke(case, capsys)
    assert path.read_bytes() == original
    row, = preview["hunts"]
    assert row["hunt_state"] == "RUNNING"
    assert row["observed_at"] == "2025-01-02T00:00:00Z"
    assert row["latest"]["acquired_rows"] == 10
    assert row["latest"]["reviewed_rows"] == 8
    assert row["publication"]["generation"] is None
    assert row["saved_summary"] == "unverified"
    assert row["completion"] == "1/4"
    invoke(case, capsys, "--check", expected=2)
    updated = invoke(case, capsys, "--update")
    assert path.read_bytes().startswith(original)
    assert updated["report_sha256"] == sha256_file(path)
    assert updated["sources_sha256"] == preview["sources_sha256"]
    assert "1/4" in path.read_text() and "offline" not in path.read_text().lower()
    assert invoke(case, capsys, "--check")["audit"] == "pending"
    assert invoke(case, capsys, "--update")["report_sha256"] == updated["report_sha256"]
    invoke(case, capsys, "--check", "--require-audit", expected=2)


def test_audit_tied_to_exact_revision_sources_and_reviewer(case, capsys):
    updated = invoke(case, capsys, "--update")
    audit = {"status": "complete", "reviewed_at": "2025-02-01T01:00:00Z", "reviewer": "LEAD",
             "role": "audit-agent", "report_sha256": updated["report_sha256"],
             "sources_sha256": updated["sources_sha256"]}
    put(case / "threat-hunt-audit.json", audit)
    invoke(case, capsys, "--check", "--require-audit", expected=2)
    put(case / "threat-hunt-audit.json", {**audit, "reviewer": "other"})
    assert invoke(case, capsys, "--check", "--require-audit")["audit"] == "complete"
    report = case / "threat-hunt.md"
    before = report.read_bytes()
    report.write_bytes(b"New evidence\n" + before)
    assert invoke(case, capsys, "--check", "--require-audit", expected=2)["audit"] == "stale"
    report.write_bytes(before)
    state = case / "hunts/H.TEST/state.json"
    put(state, {**json.loads(state.read_text()), "state": "STOPPED"})
    assert invoke(case, capsys, "--check", expected=2)["audit"] == "stale"


@pytest.mark.parametrize("conflict", [
    "H.TEST remains paused.", "H.TEST is PAUSED and RUNNING", "No new collection occurred.",
    "No additional hunts were created.", "All endpoints are clean.", "The environment is clean.",
    "H.TEST checkpoint is published.", "H.TEST final review is complete.", "Final audit: complete.",
    "L10 instead of the actual lead.", "## History\nH.TEST was paused.",
])
def test_existing_report_not_overwritten_on_conflicting_claim(case, capsys, conflict):
    path = case / "threat-hunt.md"
    original = (("" if conflict.startswith("L10") else "L1\n") + conflict).encode()
    path.write_bytes(original)
    result = invoke(case, capsys, "--update", expected=2)
    assert result["issues"] and result["status"] == "update_pending"
    assert path.read_bytes() == original


def test_historical_claim_and_lead_omission(case, capsys):
    path = case / "threat-hunt.md"
    path.write_text("L1 is open.\n## History\n2024-12-31T00:00:00Z H.TEST remains paused.\n")
    invoke(case, capsys, "--update")
    path.write_text("## History\n2024-12-31T00:00:00Z L1 H.TEST was paused.\n")
    invoke(case, capsys, "--update", expected=2)


def test_missing_baseline_and_hunt_without_publication(case, capsys):
    (case / "hunts/H.TEST/baseline-targets.json").unlink()
    put(case / "hunts/submissions/pending.json", {
        "case": "CASE", "requests": [{"action": "activate", "hunt_id": "H.RETRY"}],
    })
    result = invoke(case, capsys)
    assert result["hunts"][0]["hunt_id"] == "H.RETRY"
    assert all(h["completion"] is None for h in result["hunts"])
    assert result["submission_pending"]
    assert result["closure_blockers"]


@pytest.mark.parametrize("source", ["threat-hunt.md", "hunts/H.TEST/state.json", "hunts/H.TEST/analysis"])
def test_refuse_redirected_inputs_and_output(case, capsys, source):
    target = case / source
    outside = case.parent / "other"
    target.rename(outside)
    target.symlink_to(outside)
    assert invoke(case, capsys, "--update", expected=2)["status"] == "update_pending"


def test_concurrent_edit_and_corrupt_block(case, capsys, monkeypatch):
    path = case / "threat-hunt.md"
    before = path.read_bytes()
    with monkeypatch.context() as patch:
        writer = hunt_report.atomic_io.write_bytes_atomic

        def concurrent_edit(target, data):
            writer(target, data)
            path.write_bytes(before + b"Another analyst's work")

        patch.setattr(hunt_report.atomic_io, "write_bytes_atomic", concurrent_edit)
        invoke(case, capsys, "--update", expected=2)
        assert path.read_bytes() == before + b"Another analyst's work"
    invoke(case, capsys, "--update")
    edited = path.read_bytes().replace(b"RUNNING", b"EDITED")
    path.write_bytes(edited)
    invoke(case, capsys, "--update", expected=2)
    assert path.read_bytes() == edited


def test_prior_published_generation_and_newer_failure(case, capsys):
    path = case / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    result = {"status": "complete", "final_review": {"status": "complete"},
              "coverage": {"planned_rows": 5, "reviewed_rows": 5}}
    state = json.loads(path.read_text())
    state.update({"checkpoint": {"generation": 1, "row_count": 5, "result": result,
                                  "result_sha256": sha256_json(result, ensure_ascii=False)},
                  "synthesis": {"status": "complete"}})
    put(path, state)
    row, = invoke(case, capsys)["hunts"]
    assert row["publication"]["reviewed_rows"] == 5
    assert row["publication"]["final_review_status"] == "complete"
    assert row["latest"]["reviewed_rows"] == 8
    assert row["gaps"]


def test_incomplete_result_cannot_inherit_cached_final_review(case, capsys):
    from vraptor.analyze import saved, synthesis

    path = case / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    data = json.loads(path.read_text())
    data["active_analysis"].update(failure_stage="row_accounting", source_exhausted=False)
    partial = {"status": "complete", "coverage": {"planned_rows": 8, "reviewed_rows": 8}}
    data["partial_candidates"] = {"accepted_result": partial, "accepted_fingerprint": sha256_json(partial)}
    put(path, data)
    _, inputs, plan = saved.load_accepted(path)
    data["synthesis_cache"] = synthesis.cache_record(
        {"status": "complete", "final_review": {"status": "complete"}, "answer": "STALE"}, "key",
        source_identity=synthesis.source_fingerprint(inputs, question="", scope="hunt", plan=plan),
    )
    put(path, data)
    payload = report_command.render_checkpoint(path)
    manifest = json.loads((path.parent / payload["manifest"]).read_text())
    assert manifest["source_status"] == "complete_with_failures"
    assert manifest["latest_attempt"]["source_exhausted"] is False
    assert manifest["coverage"]["result_review"] == "incomplete"
    assert "STALE" not in (path.parent / payload["report"]).read_text()
    row, = invoke(case, capsys)["hunts"]
    assert row["replay_estimate"]["previous_accepted_chunks"] == 2
    assert row["saved_summary"] == "unverified"


def test_checkpoint_identity_and_concurrent_readback(case, capsys, monkeypatch):
    path = case / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    data = json.loads(path.read_text())
    put(path, {**data, "scope_id": "H.OTHER"})
    invoke(case, capsys, "--update", expected=2)
    put(path, data)
    original = (case / "threat-hunt.md").read_bytes()
    with monkeypatch.context() as patch:
        writer = hunt_report.atomic_io.write_bytes_atomic
        patch.setattr(hunt_report.atomic_io, "write_bytes_atomic", lambda target, raw: writer(target, raw[:1]))
        invoke(case, capsys, "--update", expected=2)
        assert original == (case / "threat-hunt.md").read_bytes()
    with monkeypatch.context() as patch:
        def concurrent_source_change(target, raw):
            writer(target, raw)
            put(path, {**data, "updated_at": "2025-01-03T00:00:00Z"})

        patch.setattr(hunt_report.atomic_io, "write_bytes_atomic", concurrent_source_change)
        invoke(case, capsys, "--update", expected=2)
        assert original == (case / "threat-hunt.md").read_bytes()


def test_unreviewed_directory_and_separate_flow_claim(case, capsys):
    (case / "hunts/H.OTHER").mkdir()
    (case / "threat-hunt.md").write_text("L1 H.TEST is RUNNING with 2 clients finished. H.OTHER is STOPPED.")
    result = invoke(case, capsys, "--update")
    assert [h["hunt_id"] for h in result["hunts"]] == ["H.OTHER", "H.TEST"]
    assert result["hunts"][0]["hunt_state"] == "unknown"
    assert "H.OTHER" in result["closure_blockers"]


def test_do_not_self_approve_with_missing_author(case, capsys):
    (case / "threat-hunt-leads.json").unlink()
    result = invoke(case, capsys, "--update")
    put(case / "threat-hunt-audit.json", {"role": "audit-agent", "reviewed_at": "2025-02-01T01:00:00Z",
        "reviewer": "other", "report_sha256": result["report_sha256"],
        "sources_sha256": result["sources_sha256"], "status": "complete"})
    assert invoke(case, capsys, "--check", "--require-audit", expected=2)["audit"] == "unverified"


def test_superseded_table_does_not_mask_current_claims(case, capsys):
    report = case / "threat-hunt.md"
    history = (
        "L1 remains open. H.TEST is no longer paused.\n\n"
        "## Earlier lookup (2025-01-01T12:00:00Z, superseded)\nH.TEST is PAUSED.\n\n"
        "## Hunt coverage\n\nThis table preserves the older 2025-01-01T12:01Z snapshot.\n\n"
        "| ID | Status |\n|---|---|\n| H.TEST | Original hunt remains PAUSED. |\n\n"
    )
    report.write_text(history + "H.TEST is RUNNING.\n")
    invoke(case, capsys, "--update")
    report.write_text(history + "H.TEST is PAUSED.\n")
    invoke(case, capsys, "--update", expected=2)


@pytest.fixture
def reviewed(case):
    root = case / "hunts/H.TEST"
    state = json.loads((root / "state.json").read_text())
    state.update(state="STOPPED", server_hunt_stats={"total_clients_scheduled": 4, "total_finished_clients": 4,
                                                    "total_clients_with_errors": 0, "total_collected_rows": 20})
    state["host_execution"].update(completed_count=4, failed_count=0, open_count=0, no_observed_flow_count=0)
    put(root / "state.json", state)
    path = root / "analysis/hunt-analysis-state.json"
    result = {"status": "complete", "final_review": {"status": "complete"},
              "coverage": {"planned_rows": 20, "reviewed_rows": 20}}
    put(path, {
        "scope_id": "H.TEST", "scope_type": "hunt", "synthesis": {"status": "complete", "mode": "full"},
        "coverage": {"result_review": "complete", "target_execution": "complete", "overall": "complete"},
        "inventory": {"last_successful_check_at": "2025-01-02T00:00:00Z"},
        "checkpoint": {"generation": 1, "row_count": 20, "result": result,
                       "result_sha256": sha256_json(result, ensure_ascii=False)},
        "runs": [{"status": "complete", "failed_chunk_count": 0, "acquired_row_count": 20, "reviewed_row_count": 20}],
    })
    (root / "assessment-hunt.md").write_text(f"H.TEST assessment {sha256_file(path)}")
    put(case / "threat-hunt-leads.json", {"author": "owner", "leads": []})
    report = case / "threat-hunt.md"
    report.write_text("Assessment ready. No new collection is authorized.")
    return case


def test_authorized_clean_claim_requires_verifiable_sources_and_direct_audit(reviewed, capsys):
    case = reviewed
    root = case / "hunts/H.TEST"
    report = case / "threat-hunt.md"
    revision = invoke(case, capsys, "--update")
    assert revision["closure_blockers"] == ["audit pending"]
    assert revision["hunts"][0]["completion"] == "4/4"
    report.write_text("Fleet is clean.\n" + report.read_text())
    audit = {"role": "audit-agent", "reviewed_at": "2025-02-01T01:00:00Z",
             "reviewer": "independent", "report_sha256": sha256_file(report),
             "sources_sha256": revision["sources_sha256"], "status": "complete"}
    put(case / "threat-hunt-audit.json", {**audit, "fallback": True})
    invoke(case, capsys, "--check", "--require-audit", expected=2)
    put(case / "threat-hunt-audit.json", audit)
    assert not invoke(case, capsys, "--check", "--require-audit")["closure_blockers"]
    (root / "assessment-hunt.md").write_text("Different assessment")
    assert invoke(case, capsys, "--check", "--require-audit", expected=2)["audit"] == "stale"


@pytest.mark.parametrize(("counts", "overall", "invalid_hash", "blocked"), [
    ({"planned_rows": 20, "reviewed_rows": 0, "planned_chunks": 4, "accepted_chunks": 0}, "partial", True, True),
    ({"planned_rows": 20, "reviewed_rows": 20}, "partial", False, True),
    ({"planned_rows": 0, "reviewed_rows": 0}, "complete", False, True),
    ({"planned_rows": 4, "reviewed_rows": 3}, "complete", False, True),
    ({"planned_rows": 4, "reviewed_rows": 4, "planned_chunks": 2, "accepted_chunks": 1}, "complete", False, True),
    ({"planned_rows": 4, "reviewed_rows": 4}, "complete", True, True),
    ({"planned_rows": 4, "reviewed_rows": 4, "planned_chunks": 2, "accepted_chunks": 2}, "complete", False, False),
])
def test_claim_requires_verifiable_review_counts(reviewed, capsys, counts, overall, invalid_hash, blocked):
    root = reviewed / "hunts/H.TEST"
    path = root / "analysis/hunt-analysis-state.json"
    data = json.loads(path.read_text())
    accepted = {"coverage": counts}
    data["coverage"]["overall"] = overall
    data["checkpoint"].update(accepted_result=accepted, accepted_fingerprint="bad" if invalid_hash else sha256_json(accepted))
    put(path, data)
    (root / "assessment-hunt.md").write_text(f"H.TEST assessment {sha256_file(path)}")
    row, = invoke(reviewed, capsys)["hunts"]
    issues, _ = hunt_report._validate([row], {"author": "lead", "leads": []}, "Fleet is clean.", "complete", False)
    assert bool(row["gaps"]) == blocked
    assert bool(issues) == blocked


@pytest.mark.parametrize(("reviewed_at", "expected"), [
    ("1970-01-01T00:00:00Z", "stale"),
    ("2025-01-02T12:00:00Z", "stale"),
    ("2025-01-02T13:00:00Z", "complete"),
    ("9999-12-31T23:59:59Z", "unverified"),
])
def test_audit_cannot_predate_observation_or_be_in_future(reviewed, capsys, reviewed_at, expected):
    path = reviewed / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    data = json.loads(path.read_text())
    data["runs"][-1]["completed_at"] = "2025-01-02T13:00:00Z"
    put(path, data)
    revision = invoke(reviewed, capsys, "--update")
    put(reviewed / "threat-hunt-audit.json", {
        "role": "audit-agent", "reviewer": "external", "status": "complete", "reviewed_at": reviewed_at,
        "report_sha256": revision["report_sha256"], "sources_sha256": revision["sources_sha256"],
    })
    result = invoke(reviewed, capsys, "--check", "--require-audit", expected=0 if expected == "complete" else 2)
    assert result["audit"] == expected


@pytest.mark.parametrize("outcome", ["verified", "reconciled"])
def test_latest_submission_updates_state_not_older_counts(reviewed, capsys, outcome):
    put(reviewed / "hunts/submissions/new.json", {
        "case": "CASE", "outcome": outcome, "requests": [{"action": "activate", "hunt_id": "H.TEST"}],
        "observed_at": "2025-01-04T00:00:00Z", "observed": {"H.TEST": "RUNNING"},
        "observed_at_by_id": {"H.TEST": "2025-01-03T00:00:00Z"},
    })
    put(reviewed / "hunts/submissions/older.json", {
        "case": "CASE", "outcome": outcome, "observed_at": "2025-01-02T12:00:00Z",
        "observed": {"H.TEST": "PAUSED"},
    })
    row, = invoke(reviewed, capsys)["hunts"]
    assert row["source"] == "submission"
    assert row["collection_receipt"]
    assert row["hunt_state"] == "RUNNING"
    assert row["observed_at"] == "2025-01-03T00:00:00Z"
    assert row["counters_source"] == "state.json"
    assert row["counters_observed_at"] == "2025-01-02T00:00:00Z"
    assert row["server"]["finished_clients"] == 4
    assert "counters predate submission or disagree" in row["gaps"]
    (reviewed / "threat-hunt.md").write_text("H.TEST is STOPPED.")
    assert "H.TEST has conflicting current hunt states" in invoke(reviewed, capsys, expected=2)["issues"]


@pytest.mark.parametrize(("filename", "fields"), [
    ("old.json", {"outcome": "verified", "observed_at_by_id": {"H.TEST": "2025-01-01T00:00:00Z"}}),
    ("pending.json", {"unverified_ids": ["H.TEST"]}),
])
def test_evidence_preserved_over_older_or_unverified_readback(reviewed, capsys, filename, fields):
    put(reviewed / "hunts/submissions" / filename, {
        "case": "CASE", "observed": {"H.TEST": "RUNNING"}, "observed_at": "2025-01-04T00:00:00Z", **fields,
    })
    result = invoke(reviewed, capsys)
    row, = result["hunts"]
    assert row["hunt_state"] == "STOPPED" and row["source"] == "state.json"
    assert not row["gaps"]
    assert result["submission_pending"] == (filename == "pending.json")


@pytest.mark.parametrize("capture_reason", ["captured_activated_paused_hunt", "captured_new_hunt"])
def test_baseline_does_not_prove_start(case, capsys, capture_reason):
    path = case / "hunts/H.TEST/baseline-targets.json"
    put(path, {**json.loads(path.read_text()), "capture_reason": capture_reason})
    put(case / "hunts/H.TEST/state.json", {
        "investigation_id": "CASE", "hunt_id": "H.TEST", "state": "PAUSED", "updated_at": "2025-01-02T00:00:00Z",
    })
    (case / "threat-hunt.md").write_text("L1. No new collection occurred. No hunts were started.")
    row, = invoke(case, capsys)["hunts"]
    assert not row["collection_receipt"]
    assert row["creation_receipt"] == (capture_reason == "captured_new_hunt")
    (case / "threat-hunt.md").write_text("L1. No hunts were created.")
    invoke(case, capsys, expected=2 if row["creation_receipt"] else 0)


def test_completed_recovery_does_not_display_prior_failure(reviewed, capsys):
    path = reviewed / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    data = json.loads(path.read_text())
    data["runs"][-1]["failure_stage"] = "cumulative_synthesis"
    put(path, data)
    result = invoke(reviewed, capsys)
    assert result["hunts"][0]["latest"]["failure"] is None
    assert "cumulative_synthesis" not in result["coverage"]


def test_native_preview_projects_case_group_selection_and_progress_without_credentials(case, capsys):
    setup = case / "engagement.json"
    put(setup, {
        "engagement_id": case.name, "verified_at": "2025-01-02T00:00:00Z", "status": "ready",
        "setup": {"server_profile": "lab", "api_client": "PRIVATE"}, "server": {"org_id": "root"},
        "readiness": {"server_reachable": True}, "api": {"identity": "PRIVATE"},
    })
    put(case / "hunts/groups/G.json", {
        "group": "G", "investigation_id": case.name, "question": "PRIVATE",
        "hunts": [{"hunt_id": "H.TEST", "artifact": "Example.Artifact", "action": "reused"}],
    })
    status = case / "hunts/H.TEST/state.json"
    put(status, {**json.loads(status.read_text()), "selection_decision": "reuse",
                 "requested_artifacts": ["Example.Artifact"], "start_request": {"parameters": "PRIVATE"}})
    path = case / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    state = json.loads(path.read_text())
    state["active_analysis"].update(phase="failed", submitted_chunk_count=3, active_agent_count=0)
    put(path, state)
    payload = invoke(case, capsys)
    assert payload["saved_readiness"]["server_profile"] == "lab"
    assert payload["saved_readiness"]["server_reachable"] is True
    assert payload["sources"]["engagement.json"] == sha256_file(setup)
    assert "PRIVATE" not in json.dumps(payload)
    row, = payload["hunts"]
    assert row["groups"][0]["group"] == "G"
    assert row["artifacts"] == ["Example.Artifact"]
    assert row["selection"]["selection_decision"] == "reuse"
    assert row["latest"]["submitted_chunk_count"] == 3
    assert row["latest"]["active_agent_count"] == 0
    put(setup, {"engagement_id": "OTHER"})
    assert "Case mismatch" in str(invoke(case, capsys, expected=2)["issues"])


def test_zero_input_synthesis_can_complete_without_a_verified_final_review(reviewed, capsys):
    path = reviewed / "hunts/H.TEST/analysis/hunt-analysis-state.json"
    state = json.loads(path.read_text())
    result = {"status": "complete", "coverage": {"planned_rows": 0, "reviewed_rows": 0}}
    state["checkpoint"].update(result=result, row_count=0, result_sha256=sha256_json(result, ensure_ascii=False))
    put(path, state)
    report = reviewed / "threat-hunt.md"
    report.write_text("H.TEST bounded synthesis complete with zero inputs.")
    payload = invoke(reviewed, capsys, "--update")
    assert "H.TEST" in payload["closure_blockers"]
    report.write_text("H.TEST synthesis verified.")
    invoke(reviewed, capsys, "--update", expected=2)
    report.write_text("H.TEST synthesis complete.")
    state["synthesis"]["status"] = "failed"
    put(path, state)
    invoke(reviewed, capsys, "--update", expected=2)
