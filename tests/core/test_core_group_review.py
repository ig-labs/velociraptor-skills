from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest

from vraptor.analyze import checkpoints, command, group_specialist, host
from vraptor.analyze.group_review import group_progress, render_group_progress
from vraptor.collect.catalog import resolve_collection_policy


SERVICES = "Windows.System.Services"
TASKS = "Windows.System.TaskScheduler"
STARTUP = "Windows.Sys.StartupItems"
HIDDEN_TASKS = "Windows.Registry.TaskCache.HiddenTasks"
LOGGED_IN = "Windows.Sys.LoggedInUsers"


def flow(artifact, flow_id, *, rows=2, status="FINISHED"):
    return {
        "artifact": artifact,
        "artifact_name": artifact,
        "flow_id": flow_id,
        "flow_state": status,
        "matching_flow_found": True,
        "is_finished": status in {"FINISHED", "ERROR"},
        "available_result_components": [artifact] if rows else [],
        "total_rows": rows,
    }


def request(groups, flows, *, mode="live", inventory=None):
    policy = resolve_collection_policy(groups=groups, target_mode=mode)
    resolution = resolve_collection_policy(
        groups=groups,
        target_mode=mode,
        available_artifacts=policy["candidate_artifacts"] if inventory is None else inventory,
    )
    return {
        "hostname": "win-test",
        "client_id": "C.test",
        "request_id": "request-test",
        "collection_resolution": resolution,
        "artifact_flows": flows,
    }


def reconciled(payload):
    state = checkpoints.new_state(
        hostname=payload["hostname"],
        client_id=payload["client_id"],
        request_id=payload["request_id"],
        analysis_identity="test-analysis",
    )
    checkpoints.reconcile(state, payload=payload, analysis_identity="test-analysis")
    return state


def accept(state, item, tmp_path, *, partial=False):
    name = item["artifact"]
    status = "complete_with_failures" if partial else "complete"
    rows = item["total_rows"]
    report = tmp_path / (name + ".md")
    report.write_text("# Synthetic artifact report\n")
    findings = [{
        "id": "F1", "summary": "Synthetic finding",
        "evidence": [{"ref": "S0001-R2", "source": {
            "client_id": state["client_id"], "flow_id": item["flow_id"],
            "artifact": name, "source": name, "source_alias": "S0001", "source_row_number": 2,
        }}],
    }] if rows else []
    checkpoints.mark_artifact_complete(
        state, name, status=status,
        result={
            "artifact": name, "status": status, "findings": findings,
            "coverage": {"planned_rows": rows, "reviewed_rows": rows},
        },
        plan_summary={
            "total_rows": rows,
            "artifacts": [{
                "artifact": name, "flow_id": item["flow_id"], "row_count": rows,
                "artifact_state": "partial" if partial else ("success" if rows else "empty"),
            }],
        },
        report_file=report,
    )


def test_one_accepted_flow_is_visible_in_both_resolved_groups(tmp_path):
    shared = flow(LOGGED_IN, "F.shared")
    slow = flow("Windows.System.Pslist", "F.slow", rows=0, status="RUNNING")
    payload = request(["volatile-state", "identity-state"], [shared, slow])
    state = reconciled(payload)
    accept(state, shared, tmp_path)
    # The coordinator already checked the content hash. Projection must remain I/O-free.
    with patch.object(Path, "open", side_effect=AssertionError("projection reopened a report")):
        progress = group_progress(payload, state)
        assert progress == group_progress(payload, state)
        report = render_group_progress(progress)
    assert progress["status"] == "available"
    for group in progress["groups"]:
        member = next(m for m in group["members"] if m["selected_artifact"] == LOGGED_IN)
        assert member["flow_id"] == "F.shared"
        assert member["outcome"] == "accepted"
        assert member["finding_count"] == 1
        assert member["rows_reviewed"] == 2
        source = member["findings"][0]["sources"][0]
        assert (source["client_id"], source["flow_id"], source["refs"]) == ("C.test", "F.shared", "S0001-R2")
        assert group["counts"]["accepted"] == 1
        assert group["group"] in report
    ongoing = next(m for m in progress["groups"][0]["members"] if m["flow_id"] == "F.slow")
    assert ongoing["outcome"] == "pending"
    assert LOGGED_IN in report
    assert "S0001-R2" in report


def test_mapped_disk_preserves_partial_empty_failed_and_inapplicable(tmp_path):
    flows = [
        flow(SERVICES, "F.partial", status="ERROR"),
        flow(TASKS, "F.empty", rows=0),
        flow(STARTUP, "F.failed", rows=0, status="ERROR"),
    ]
    payload = request(["persistence-state"], flows, mode="mapped-disk",
                      inventory=[SERVICES, TASKS, STARTUP])
    state = reconciled(payload)
    accept(state, flows[0], tmp_path, partial=True)
    accept(state, flows[1], tmp_path)
    group = group_progress(payload, state)["groups"][0]
    members = {item["logical_id"]: item for item in group["members"]}
    assert members["services"]["outcome"] == "partial"
    assert members["services"]["finding_count"] == 1
    assert members["scheduled-tasks"]["outcome"] == "empty"
    assert members["startup-items"]["outcome"] == "failed"
    hidden = members["hidden-scheduled-tasks"]
    assert hidden["outcome"] == "unavailable"
    assert HIDDEN_TASKS in hidden["alternatives"]
    assert hidden["requirement"] == "recommended"
    assert group["counts"]["not_applicable"] == 4
    assert group["counts"]["partial"] == group["counts"]["empty"] == group["counts"]["failed"] == 1


@pytest.mark.parametrize("changed", ["client_id", "request_id", "flow_id"])
def test_stale_checkpoint_cannot_supply_accepted_findings(tmp_path, changed):
    observed = flow(SERVICES, "F.original")
    payload = request(["persistence-state"], [observed])
    state = reconciled(payload)
    accept(state, observed, tmp_path)
    current = deepcopy(payload)
    if changed == "flow_id":
        current["artifact_flows"][0]["flow_id"] = "F.replacement"
    else:
        current[changed] = "different"
    proj = group_progress(current, state)
    for group in proj["groups"]:
        assert group["counts"]["accepted"] == 0
        assert all(member["finding_count"] == 0 for member in group["members"])


def test_prepare_and_plan_do_not_publish_reviewed_source():
    payload = request(["persistence-state"], [flow(SERVICES, "F.plan")])
    plan = {
        "request_id": payload["request_id"], "client_id": payload["client_id"],
        "artifacts": [{
            "artifact": SERVICES, "flow_id": "F.plan", "row_count": 2,
            "artifact_state": "success", "components": [
                {"component": SERVICES, "state": "success", "row_count": 2},
            ],
        }],
    }
    for kwargs, expected in [({"prepared": True}, "prepared"), ({"plan_only": True}, "planned")]:
        group = group_progress(payload, plan, **kwargs)["groups"][0]
        member = next(m for m in group["members"] if m["selected_artifact"] == SERVICES)
        assert member["outcome"] == expected
        assert member["finding_count"] == group["counts"]["accepted"] == 0


def test_named_component_failure_preserves_usable_ref_and_final_disposition(tmp_path):
    flow_record = flow(SERVICES, "F.named")
    usable, failed = SERVICES + "/Config", SERVICES + "/History"
    flow_record["available_result_components"] = [usable, failed]
    payload = request(["persistence-state"], [flow_record])
    state = reconciled(payload)
    accept(state, flow_record, tmp_path, partial=True)
    entry = state["artifacts"][SERVICES]
    evidence = entry["plan_summary"]["artifacts"][0]
    evidence["components"] = [
        {"component": usable, "state": "success", "source_id": "native-1", "source_alias": "S0001", "row_count": 2},
        {"component": failed, "state": "failed", "source_id": "native-2", "source_alias": "S0002", "row_count": 0},
    ]
    entry["result"]["findings"][0]["evidence"][0]["source"]["source"] = usable
    before = group_progress(payload, state)
    group = before["groups"][0]
    member = next(m for m in group["members"] if m["selected_artifact"] == SERVICES)
    assert member["finding_role"] == "provisional_candidates"
    assert member["outcome"] == "partial"
    assert member["component_outcomes"] == evidence["components"]
    assert member["findings"][0]["sources"][0]["source"] == usable
    assert "S0001-R2" in render_group_progress(before)
    assert "provisional" in render_group_progress(before).lower()

    entry["accepted_result"] = entry["result"]
    entry["result_role"] = "final_publication"
    entry["result"] = {"findings": [], "coverage": {"reviewed_rows": 2}}
    after = group_progress(payload, state)
    final_member = next(m for m in after["groups"][0]["members"] if m["selected_artifact"] == SERVICES)
    assert final_member["finding_count"] == 0
    assert final_member["outcome"] == "partial"
    assert "Synthetic finding" not in render_group_progress(after)


def test_saved_legacy_group_name_cannot_synthesize_policy_membership():
    legacy = {"requested_groups": ["persistence-state"], "artifact_flows": [flow(SERVICES, "F.1")]}
    projection = group_progress(legacy, {})
    assert projection["status"] == "unavailable"
    assert projection["groups"] == []
    assert projection["reason"] in render_group_progress(projection)


def save_history(root, request_id):
    groups = ["persistence-state", "execution-history"]
    artifacts = [SERVICES, TASKS, "Windows.Detection.Amcache", "Windows.Forensics.Prefetch"]
    flows = [flow(name, f"F.{request_id}.{n}") for n, name in enumerate(artifacts)]
    payload = request(groups, flows, inventory=artifacts)
    payload["request_id"] = request_id
    state = reconciled(payload)
    paths = command.analysis_paths(case_root=root, investigation_id="IR1",
                                   hostname=payload["hostname"], request_id=request_id)
    paths["artifact_reports_dir"].mkdir(parents=True)
    aliases = host.ensure_collection_source_aliases(payload)
    for flow_record in flows:
        name = flow_record["artifact"]
        accept(state, flow_record, paths["artifact_reports_dir"])
        entry = state["artifacts"][name]
        native = next(source for source in aliases.values() if source["artifact"] == name)
        entry["plan_summary"].update(analysis_limits={}, source_aliases=aliases)
        finding = entry["result"]["findings"][0]
        finding["summary"] = f"{request_id} observed {name}"
        finding["evidence"][0].update(
            artifact=name, ref=native["alias"] + "-R2",
            source={**native, "source_alias": native["alias"], "source_row_number": 2},
        )
    state["group_progress"] = group_progress(payload, state)
    reviews = group_specialist.ready_reviews(payload=payload, state=state, question="Review", execution_identity={},
                                             history={})
    assert {review.group for review in reviews} == set(groups)
    state["group_reviews"] = {}
    for review in reviews:
        relation = {
            "summary": f"{request_id} correlation for {review.group}",
            "evidence": [result["findings"][0]["evidence"][0] for result in review.results],
        }
        record = {
            "group": review.group, "phase": review.phase, "fingerprint": review.fingerprint,
            "status": "accepted", "analysis_identity": review.analysis_identity,
            "review_identity": review.review_identity, "generation": review.generation,
            "accepted_digests": review.accepted_digests, "gaps": [], "relationships": [relation],
        }
        assert group_specialist.commit_review(state["group_reviews"], review, record)
    checkpoints.write_request_checkpoint(paths["request_checkpoint"], state=state, question="Review",
                                         host_result={"answer": "Reviewed.", "findings": []}, status="complete")
    return paths


@pytest.mark.parametrize("damage", ["modified", "deleted"])
def test_historical_group_projection_validates_each_artifact_report(tmp_path, damage):
    older = save_history(tmp_path, "older")
    current = save_history(tmp_path, "current")
    checkpoint_bytes = {
        paths["request_checkpoint"]: paths["request_checkpoint"].read_bytes() for paths in (older, current)
    }
    report = current["artifact_reports_dir"] / (SERVICES + ".md")
    if damage == "modified":
        report.write_text("Synthetic altered content\n")
    else:
        report.unlink()

    _, history = command._host_report_checkpoints(current)
    current_view = next(record for record in history if record["request_id"] == "current")
    persistence = next(group for group in current_view["group_progress"]["groups"]
                       if group["group"] == "persistence-state")
    damaged = next(member for member in persistence["members"] if member["selected_artifact"] == SERVICES)
    assert damaged["outcome"] == "unverified"
    assert damaged["finding_count"] == 0 and not damaged["findings"]
    assert any("integrity" in limitation.lower() and SERVICES in limitation
               for limitation in current_view["group_progress"]["integrity_limitations"])
    rendered = command.render_cumulative_host_memory(paths=current)
    assert f"current observed {SERVICES}" not in rendered
    assert f"current observed {TASKS}" in rendered
    assert "current correlation for persistence-state" not in rendered
    assert "current correlation for execution-history" in rendered
    assert f"older observed {SERVICES}" in rendered
    assert "older correlation for persistence-state" in rendered
    assert all(path.read_bytes() == original for path, original in checkpoint_bytes.items())
