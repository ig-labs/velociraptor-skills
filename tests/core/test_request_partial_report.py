"""Offline reporting through the operator's exact case, host and request selectors."""
import json
from pathlib import Path

import pytest

from vraptor import cli
from vraptor.agent.runtime import ApiAgentRunner
from vraptor.analyze import checkpoints, report_command
from vraptor.api import VeloApiClient
from vraptor.collect import requests

CASE = "synthetic-case"
HOST = "host-01"
CLIENT = "C.synthetic"
REQUEST = "baseline-1"
OBSERVED = "2026-01-01T12:00:00Z"
FINDING = "Unexpected service referenced in startup inventory"


@pytest.fixture
def partial_request(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    host_root = tmp_path / CASE / "systems" / HOST
    reports = host_root / "collection" / "requests" / REQUEST / "analysis" / "artifact-analysis"
    reports.mkdir(parents=True)
    state = checkpoints.new_state(
        hostname=HOST, client_id=CLIENT, request_id=REQUEST, analysis_identity="synthetic",
    )
    names = [f"Review.Artifact{i:02d}" for i in range(39)] + ["Review.Failed", "Review.Open"]
    flows = [
        {
            "artifact": name, "artifact_name": name, "flow_id": f"F.{i:02d}",
            "flow_state": "RUNNING" if i == 40 else "ERROR" if i == 0 else "FINISHED",
            "total_rows": 35 if i == 40 else 3,
            "last_active": OBSERVED, "is_finished": i != 40,
        }
        for i, name in enumerate(names)
    ]
    checkpoints.reconcile(state, payload={"artifact_flows": flows}, analysis_identity="synthetic")
    state["source_observation"]["observed_at"] = OBSERVED
    for i, name in enumerate(names[:-1]):
        report = reports / f"{name}.md"
        report.write_text(f"Retained analysis of {name}")
        result = {
            "artifact": name,
            "status": "complete",
            "question": "Assess startup",
            "findings": [],
            "coverage": {"reviewed_rows": 2, "planned_rows": 3},
        }
        if i == 0:
            result["findings"].append({
                "id": "F1", "summary": FINDING, "sources": [{"refs": "r0002"}],
            })
        if name == "Review.Failed":
            result["status"] = "failed"
            checkpoints.mark_artifact_failed(
                state, name, error_class="SynthesisValidationError", result=result, report_file=report,
            )
            state["artifacts"][name]["diagnostics"] = [
                {"stage": "artifact-synthesis", "status": "failed", "error": "Unsupported record"},
            ]
        else:
            checkpoints.mark_artifact_complete(
                state, name, result=result, report_file=report, plan_summary={}, status="complete",
            )
    path = host_root / "host-analysis-state.json"
    checkpoints.persist(path, state)
    return path


def render_args(case_root, client=CLIENT):
    return [
        "reports", "render", "--case-root", str(case_root), "--id", CASE, "--host", HOST,
        "--request-id", REQUEST, "--client-id", client, "--output-dir", str(case_root / "out"),
        "--no-log-file",
    ]


def test_report_for_open_request_preserves_sources_and_uses_zero_live_calls(
    partial_request, tmp_path, capsys, monkeypatch,
):
    def forbidden(*args, **kwargs):
        pytest.fail("offline rendering invoked a collection or model operation")

    monkeypatch.setattr(VeloApiClient, "__init__", forbidden)
    monkeypatch.setattr(requests, "poll_collection", forbidden)
    monkeypatch.setattr(requests, "queue_collection", forbidden)
    monkeypatch.setattr(ApiAgentRunner, "run", forbidden)
    artifacts = list(partial_request.parent.glob("collection/requests/*/analysis/artifact-analysis/*.md"))
    originals = {path: path.read_bytes() for path in [partial_request, *artifacts]}
    assert cli.main(render_args(tmp_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    manifest = json.loads(Path(payload["manifest"]).read_text())
    assert manifest["model_calls"] == manifest["acquisition_calls"] == 0
    coverage = manifest["request_coverage"]
    assert (coverage["request_id"], coverage["hostname"], coverage["client_id"]) == (REQUEST, HOST, CLIENT)
    assert coverage["observed_at"] == OBSERVED
    assert (coverage["accepted_reviews"], coverage["artifact_count"]) == (39, 41)
    flows = {row["artifact"]: row for row in coverage["flows"]}
    assert len(flows) == 41
    assert flows["Review.Open"]["received_rows"] == 35
    assert flows["Review.Open"]["collection_state"] == "RUNNING"
    assert flows["Review.Artifact00"]["collection_state"] == "ERROR"
    assert flows["Review.Artifact00"]["received_rows"] == 3
    assert flows["Review.Artifact00"]["reviewed_rows"] == 2
    assert "artifact-synthesis" in str(flows["Review.Failed"]["failed_stages"])
    report = "\n".join(Path(name).read_text() for name in manifest["publication"]["files"])
    for value in (FINDING, "r0002", "Review.Open", OBSERVED, "F.40", "Review.Failed", "35"):
        assert value in report
    for path, before in originals.items():
        assert path.read_bytes() == before


def test_source_change_is_reported_before_publication(partial_request, tmp_path, monkeypatch, capsys):
    original = report_command.render_saved_report

    def update_checkpoint(*args, **kwargs):
        text = original(*args, **kwargs)
        state = json.loads(partial_request.read_bytes())
        state["artifacts"]["Review.Open"]["total_rows"] += 1
        checkpoints.persist(partial_request, state)
        return text

    monkeypatch.setattr(report_command, "render_saved_report", update_checkpoint)
    assert cli.main(render_args(tmp_path)) != 0
    error = capsys.readouterr().err.lower()
    assert "chang" in error
    assert not list((tmp_path / "out").glob("*.md"))


def test_report_rejects_client_identity_mismatch(partial_request, tmp_path):
    assert cli.main(render_args(tmp_path, client="C.other")) != 0
    assert not (tmp_path / "out" / "report-manifest.json").exists()


def test_shared_flow_received_once_and_reviewed_by_artifact(tmp_path, capsys):
    host_root = tmp_path / CASE / "systems" / HOST
    reports = host_root / "collection" / "requests" / REQUEST / "analysis" / "artifact-analysis"
    reports.mkdir(parents=True)
    request = requests.build_request(None, ["Fixture.First", "Fixture.Second", "Fixture.Missing"], [])
    specs = [spec for spec in request.expected_specs if spec.artifact != "Fixture.Missing"]
    missing = next(spec for spec in request.expected_specs if spec.artifact == "Fixture.Missing")
    flow = requests.FlowRecord(
        "F.shared", "FINISHED", 35, "", "", None, ["Fixture.First/A", "Fixture.First/B", "Fixture.Second"], specs,
    )
    observations = [requests.artifact_status_from_flow(spec, flow) for spec in specs]
    observations.append(requests.artifact_status_from_flow(missing, None))
    state = checkpoints.new_state(hostname=HOST, client_id=CLIENT, request_id=REQUEST, analysis_identity="synthetic")
    checkpoints.reconcile(state, payload={"artifact_flows": observations}, analysis_identity="synthetic")
    for spec, reviewed in zip(specs, (2, 3), strict=True):
        path = reports / f"{spec.artifact}.md"
        path.write_text("Bound artifact analysis")
        checkpoints.mark_artifact_complete(
            state, spec.label, status="complete", result={"coverage": {"reviewed_rows": reviewed}},
            plan_summary={}, report_file=path,
        )

    def render():
        checkpoints.persist(host_root / "host-analysis-state.json", state)
        assert cli.main(render_args(tmp_path)) == 0
        paths = json.loads(capsys.readouterr().out)
        return json.loads(Path(paths["manifest"]).read_text())["request_coverage"], Path(paths["report"]).read_text()

    coverage, _ = render()
    assert (coverage["known_received_rows"], coverage["flows_with_received_counts"]) == (35, 1)
    assert (coverage["known_reviewed_rows"], coverage["artifacts_with_reviewed_counts"]) == (5, 2)
    assert next(item for item in coverage["flows"] if item["artifact"] == missing.label)["received_rows"] is None

    state["artifacts"][specs[0].label]["total_rows"] = 34
    coverage, text = render()
    assert coverage["conflicting_flow_row_counts"] == {"F.shared": [34, 35]}
    assert (coverage["known_received_rows"], coverage["flows_with_received_counts"]) == (0, 0)
    assert "excluded from the received total" in text


def test_tampered_accepted_report_is_rejected(partial_request, tmp_path):
    report = next(partial_request.parent.rglob("Review.Artifact00.md"))
    report.write_text("modified after checkpoint")
    assert cli.main(render_args(tmp_path)) != 0
    assert not (tmp_path / "out" / "report-manifest.json").exists()


def test_summary_refresh_uses_current_valid_final_checkpoint(partial_request, tmp_path, capsys):
    state = json.loads(partial_request.read_bytes())
    analysis = partial_request.parent / "collection" / "requests" / REQUEST / "analysis"
    final = analysis / "request-analysis.json"
    host_result = {"status": "complete_with_failures", "answer": "Refreshed assessment"}
    checkpoints.write_request_checkpoint(
        final, state=state, question="Assess", host_result=host_result, status="complete_with_failures",
    )
    # The summarize command can rewrite the final checkpoint without updating host state.
    state["synthesis"] = {"status": "complete", "request_checkpoint_sha256": "prior-revision"}
    checkpoints.persist(partial_request, state)
    assert cli.main(render_args(tmp_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "Refreshed assessment" in Path(payload["report"]).read_text()
    assert json.loads(Path(payload["manifest"]).read_text())["checkpoint"] == str(final)
    archived = json.loads(final.read_bytes())
    archived["analysis_identity"] = "different request analysis"
    archived["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(archived)
    final.write_text(json.dumps(archived))
    assert cli.main(render_args(tmp_path)) != 0


def test_partially_accepted_candidates_identify_artifact_limitations(partial_request, tmp_path, capsys):
    state = json.loads(partial_request.read_bytes())
    entry = state["artifacts"]["Review.Artifact00"]
    entry["result_status"] = entry["result"]["status"] = "complete_with_failures"
    entry["diagnostics"] = [{"status": "failed", "stage": "artifact-synthesis"}]
    checkpoints.persist(partial_request, state)
    assert cli.main(render_args(tmp_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    coverage = json.loads(Path(payload["manifest"]).read_text())["request_coverage"]
    assert coverage["accepted_reviews"] == 38
    text = Path(payload["report"]).read_text()
    assert "Partial artifact candidates retained from reviews with failed stages: Review.Artifact00" in text
    assert FINDING in text


def test_archive_keeps_unreviewed_flows_and_rejects_reports_from_another_request(
    partial_request, tmp_path, capsys,
):
    state = json.loads(partial_request.read_bytes())
    analysis = partial_request.parent / "collection" / "requests" / REQUEST / "analysis"
    final = analysis / "request-analysis.json"
    checkpoints.write_request_checkpoint(
        final, state=state, question="Assess",
        host_result={"status": "complete_with_failures"}, status="complete_with_failures",
    )
    partial_request.unlink()  # A different run can replace the host-wide checkpoint.
    assert cli.main(render_args(tmp_path)) == 0
    manifest = json.loads(Path(json.loads(capsys.readouterr().out)["manifest"]).read_text())
    coverage = manifest["request_coverage"]
    assert (coverage["accepted_reviews"], coverage["artifact_count"]) == (39, 41)
    open_flow = next(row for row in coverage["flows"] if row["flow_id"] == "F.40")
    assert open_flow["received_rows"] == 35
    assert open_flow["analysis_status"] == "waiting"

    archived = json.loads(final.read_bytes())
    entry = archived["artifact_summaries"][0]
    foreign = tmp_path / "another-request.md"
    Path(entry["report_file"]).rename(foreign)
    entry["report_file"] = str(foreign)
    archived["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(archived)
    final.write_text(json.dumps(archived))
    assert cli.main(render_args(tmp_path)) != 0
    assert "outside" in capsys.readouterr().err.lower()


def test_exact_request_rejects_redirected_case_subtree(partial_request, tmp_path, capsys):
    original_case = tmp_path / CASE
    other_case = tmp_path / "different-case"
    original_case.rename(other_case)
    original_case.symlink_to(other_case, target_is_directory=True)
    assert cli.main(render_args(tmp_path)) != 0
    assert not (tmp_path / "out").exists()


def test_archive_without_accepted_reviews_still_reports_coverage(partial_request, tmp_path, capsys):
    state = json.loads(partial_request.read_bytes())
    state["artifacts"] = {"Review.Open": state["artifacts"]["Review.Open"]}
    final = partial_request.parent / "collection" / "requests" / REQUEST / "analysis" / "request-analysis.json"
    checkpoints.write_request_checkpoint(
        final, state=state, question="Assess", host_result={"status": "failed"}, status="failed",
    )
    partial_request.unlink()
    assert cli.main(render_args(tmp_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    coverage = json.loads(Path(payload["manifest"]).read_text())["request_coverage"]
    assert (coverage["accepted_reviews"], coverage["artifact_count"]) == (0, 1)
    assert coverage["known_received_rows"] == 35
    assert payload["source_status"] == "failed"


def test_report_change_during_render_requires_retry(partial_request, tmp_path, capsys, monkeypatch):
    original = report_command.render_saved_report
    def change_artifact(*args, **kwargs):
        rendered = original(*args, **kwargs)
        Path(kwargs["source_reports"][0]["path"]).write_text("changed")
        return rendered
    monkeypatch.setattr(report_command, "render_saved_report", change_artifact)
    assert cli.main(render_args(tmp_path)) != 0
    assert "retry" in capsys.readouterr().err.lower()
    assert not (tmp_path / "out").exists()


def test_final_request_report_respects_new_host_observations(partial_request, tmp_path, capsys, monkeypatch):
    state = json.loads(partial_request.read_bytes())
    final = partial_request.parent / "collection" / "requests" / REQUEST / "analysis" / "request-analysis.json"
    checkpoints.write_request_checkpoint(
        final, state=state, question="Assess", host_result={"status": "complete_with_failures"},
        status="complete_with_failures",
    )
    state["synthesis"] = {"status": "complete", "request_checkpoint_sha256": report_command.sha256_file(final)}
    checkpoints.persist(partial_request, state)
    def observe_new_rows():
        state["source_observation"]["observed_at"] = "2026-01-01T12:01:00Z"
        state["artifacts"]["Review.Open"]["total_rows"] = 42
        checkpoints.persist(partial_request, state)

    original = report_command.render_saved_report
    def update_host_during_render(*args, **kwargs):
        text = original(*args, **kwargs)
        observe_new_rows()
        return text

    with monkeypatch.context() as patch:
        patch.setattr(report_command, "render_saved_report", update_host_during_render)
        assert cli.main(render_args(tmp_path)) != 0
        assert "retry" in capsys.readouterr().err.lower()
        assert not (tmp_path / "out").exists()
    assert cli.main(render_args(tmp_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    manifest = json.loads(Path(payload["manifest"]).read_text())
    assert manifest["selected_result"] == "active_request"
    open_flow = next(f for f in manifest["request_coverage"]["flows"] if f["flow_id"] == "F.40")
    assert open_flow["received_rows"] == 42


def test_concurrent_checkpoint_updates_publish_one_coherent_revision(partial_request, tmp_path, capsys):
    """A2: renders racing real checkpoint writers publish one revision or nothing."""
    import threading
    import time

    stop = threading.Event()
    writes = []

    def writer():
        state = json.loads(partial_request.read_bytes())
        k = 0
        while not stop.is_set():
            k = k % 59 + 1
            state["source_observation"]["observed_at"] = f"2026-01-01T12:{k:02d}:00Z"
            state["artifacts"]["Review.Open"]["total_rows"] = 35 + k
            checkpoints.persist(partial_request, state)
            writes.append(k)
            time.sleep(0.02)

    def render(index):
        out = tmp_path / f"out-{index}"
        args = render_args(tmp_path)
        args[args.index("--output-dir") + 1] = str(out)
        code = cli.main(args)
        captured = capsys.readouterr()
        return code, out, captured

    thread = threading.Thread(target=writer)
    thread.start()
    attempts = []
    try:
        for index in range(25):
            attempts.append(render(index))
    finally:
        stop.set()
        thread.join()
    attempts.append(render("final"))

    published, rejected, observed_revisions = 0, 0, set()
    for code, out, captured in attempts:
        if code != 0:
            assert "retry" in captured.err.lower() or "chang" in captured.err.lower()
            assert not list(out.glob("*.md")), "a failed render must not publish a report"
            rejected += 1
            continue
        published += 1
        manifest = json.loads(Path(json.loads(captured.out)["manifest"]).read_text())
        coverage = manifest["request_coverage"]
        open_flow = next(row for row in coverage["flows"] if row["flow_id"] == "F.40")
        observed = coverage["observed_at"]
        k = 0 if observed == OBSERVED else int(observed[14:16])
        assert open_flow["received_rows"] == 35 + k, "rows and observation time come from different revisions"
        report = "\n".join(Path(name).read_text() for name in manifest["publication"]["files"])
        assert observed in report
        observed_revisions.add(observed)
    final_code, _, _ = attempts[-1]
    assert final_code == 0 and published >= 1
    assert len(writes) > 5, "writer must overlap the render attempts"
