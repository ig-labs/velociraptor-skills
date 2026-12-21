"""Planner context is bounded, scoped and limited to identifiers and report summaries."""
import hashlib
import json
from pathlib import Path

import pytest

from test_request_partial_report import CASE, FINDING, HOST, REQUEST, partial_request  # noqa: F401
from vraptor.analyze import checkpoints, references
from vraptor.collect import layout
from vraptor.investigate import actions, driver, planner, views
from vraptor.investigate.planner_context import (
    inventory_page, report_excerpt, report_ready, saved_requests, verified_checkpoint,
)
from vraptor.investigate.store import RunStore

CLIENT = {"client_id": "C.abc", "hostname": HOST}
INPUTS = {"request_id": REQUEST, "client_id": CLIENT["client_id"]}
AUTHORITY = {"server_identity": "server-1", "org_id": "root"}


@pytest.fixture
def run(tmp_path):
    return RunStore.create(tmp_path, CASE, goal="Review startup", actor="operator", skill_version="t",
                           scope={**AUTHORITY, "clients": [CLIENT]})


def save_request(root, name=REQUEST, **updates):
    state = {**CLIENT, "investigation_id": CASE, "request_id": name,
             "artifact_preflight": {**AUTHORITY, "api_client_path": "PRIVATE"},
             "artifact_flows": {"Synthetic.Service": {"flow_id": "F.11.H", "expected_env": {"secret": "PRIVATE"}},
                                "Synthetic.Bad": {"flow_id": "F.1 BAD INPUT"}}, **updates}
    path = layout.request_state_path(root, CASE, HOST, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state))
    return path


def test_only_matching_requests_and_flow_identifiers_survive(run, tmp_path):
    assert saved_requests(run) == []
    save_request(tmp_path)
    for i, changes in enumerate((
        {"request_id": "another"}, {"client_id": "C.abc1"}, {"hostname": "elsewhere"},
        {"resolved_client_id": "C.abc1"}, {"resolved_hostname": "another"}, {"investigation_id": "other"},
        {"run_identity": {"target": {"client_id": "C.123"}}}, {"artifact_preflight": {}},
        {"artifact_preflight": {**AUTHORITY, "org_id": "ORG"}},
        {"artifact_preflight": {**AUTHORITY, "server_identity": "server-2"}},
        {"artifact_flows": {"Synthetic.Service": {"flow_id": "F.1 INJECT"}}},
    )):
        save_request(tmp_path, f"invalid-{i}", **changes)
    assert saved_requests(run) == [{**CLIENT, "request_id": REQUEST,
                                     "artifact_flows": {"Synthetic.Service": "F.11.H"}}]


def test_request_inventory_is_bounded_and_ignores_invalid_or_redirected_paths(run, tmp_path):
    state = save_request(tmp_path)
    parent = state.parent.parent
    elsewhere = tmp_path / "other"
    parent.rename(elsewhere)
    parent.symlink_to(elsewhere, target_is_directory=True)
    assert saved_requests(run) == []
    parent.unlink()
    elsewhere.rename(parent)
    state.rename(elsewhere)
    state.symlink_to(elsewhere)
    save_request(tmp_path, "broken").write_bytes(b"{")
    save_request(tmp_path, "huge").write_bytes(b" " * 2_097_153)
    assert saved_requests(run) == []
    for i in range(20):
        save_request(tmp_path, f"safe-{i}")
    assert len(saved_requests(run)) == 12


def test_scope_filtered_inventory_pages_past_directories_and_previews(run, tmp_path):
    for index in range(65):
        save_request(tmp_path, f"other-{index:02}", client_id="C.999")
    for index in range(13):
        save_request(tmp_path, f"safe-{index:02}")
    first = inventory_page(run)
    assert (first["next_offset"], first["remaining"], first["total"], first["skipped"]) == (12, 1, 13, 65)
    assert all(item["analysis_state"] == "unreviewed" and not item["report_ready"] for item in first["requests"])
    second = inventory_page(run, offset=first["next_offset"])
    assert [item["request_id"] for item in second["requests"]] == ["safe-12"]
    assert second["next_offset"] is None and not second["remaining"]
    for name in ("safe-12", "preview-only"):
        assert not report_ready(run, {**INPUTS, "request_id": name})
    for invalid in ({"offset": -1}, {"offset": True}, {"client_id": "C.999"}, {"request_id": "safe-12"}):
        with pytest.raises(ValueError):
            inventory_page(run, **invalid)
    assert "PRIVATE" not in json.dumps([first, second])


def test_planner_reaches_thirteenth_request_without_model_or_server(run, tmp_path):
    for i in range(13):
        save_request(tmp_path, f"service-{i:02}", artifact_flows={
            "Windows.Registry.Hunter[all]": {"flow_id": f"F.{i:02}", "expected_env": {"Key": "PRIVATE"}},
        })
    context = json.loads(planner._context(run, views.status(run), 12))
    assert context["history_truncated"]
    offset = context["request_inventory_next_offset"]
    assert offset == len(context["saved_requests"]) == 12
    session = planner._Session(driver.Binding(CASE, tmp_path), run, max_steps=12, seq=1)
    response = json.loads(session.dispatch("request_inventory", {"offset": offset}))
    page = response["receipt"]["result"]
    assert page["remaining"] == 0
    row, = page["requests"]
    assert (row["request_id"], row["artifact_flows"]) == ("service-12", {"Windows.Registry.Hunter[all]": "F.12"})
    assert not row["report_ready"]
    assert "PRIVATE" not in json.dumps([context, response])


def test_paging_across_clients_and_artifact_details(tmp_path):
    second = {"client_id": "C.def", "hostname": "host-02"}
    store = RunStore.create(tmp_path, CASE, goal="Find services", actor="operator", skill_version="t",
                            scope={**AUTHORITY, "clients": [CLIENT, second]})
    shared = save_request(tmp_path, artifact_flows={
        f"Artifact.{i:02}": {"flow_id": f"F.{i:02}", "expected_env": {"secret": "PRIVATE"}} for i in range(37)
    })
    other = layout.request_state_path(tmp_path, CASE, second["hostname"], REQUEST)
    other.parent.mkdir(parents=True)
    other.write_text(json.dumps({**json.loads(shared.read_bytes()), **second}))
    assert inventory_page(store)["total"] == 2
    assert inventory_page(store, client_id=second["client_id"])["total"] == 1
    seen = []
    offset = 0
    while offset is not None:
        page = inventory_page(store, offset=offset, **INPUTS)
        assert len(json.dumps(page)) < 5000 and "PRIVATE" not in json.dumps(page)
        seen.extend((item["client_id"], item["flow_id"]) for item in page["requests"])
        assert page["remaining"] == 37 - len(seen)
        offset = page["next_offset"]
    assert seen == [(CLIENT["client_id"], f"F.{i:02}") for i in range(37)]


@pytest.fixture
def checkpoint(run, tmp_path):
    name = "Synthetic.Service"
    state_file = save_request(tmp_path, artifact_flows={name: {"flow_id": "F.11.H"}})
    analysis = state_file.parent / "analysis"
    report = analysis / "artifact-analysis" / "service.md"
    report.parent.mkdir(parents=True)
    report.write_text("PRIVATE")
    host = checkpoints.new_state(**CLIENT, request_id=REQUEST, analysis_identity="synthetic")
    checkpoints.reconcile(host, payload={"artifact_flows": [
        {"artifact": name, "flow_id": "F.11.H", "flow_state": "FINISHED", "is_finished": True, "total_rows": 3},
    ]}, analysis_identity="synthetic")
    sources, components = {}, []
    for i in range(1, 20):
        coords = dict(scope_type="collection", scope_id=REQUEST, org_id="root", client_id=CLIENT["client_id"],
                      flow_id="F.11.H", artifact=name, source=f"{name}/Source{i}")
        key = references.evidence_source_id(**coords)
        sources[key] = dict(**coords, alias=f"S{i:04d}", source_id=key)
        components.append({"source_id": key, "source_alias": f"S{i:04d}", "component": coords["source"],
                           "state": "failed" if i == 1 else "success", "row_count": 2, "query_error": "PRIVATE"})
    checkpoints.mark_artifact_complete(host, name, status="complete",
                                       result={"coverage": {"reviewed_rows": 2}, "secret": "PRIVATE"},
                                       report_file=report, plan_summary={"source_aliases": sources,
                                                                        "artifacts": [{"components": components}]})
    file = analysis / "request-analysis.json"
    checkpoints.write_request_checkpoint(file, state=host, question="PRIVATE", host_result={}, status="complete")
    return state_file, file, report


def test_scoped_checkpoint_and_component_paging(run, checkpoint):
    state_file, file, _ = checkpoint
    state = json.loads(state_file.read_bytes())
    digest = hashlib.sha256(file.read_bytes()).hexdigest()
    assert verified_checkpoint(state_file.parent, state, digest=digest)["request_id"] == REQUEST
    with pytest.raises(ValueError):
        verified_checkpoint(state_file.parent, state, digest="0" * 64)
    assert report_ready(run, INPUTS)
    assert not report_ready(run, {**INPUTS, "client_id": "C.def"})
    summary, = inventory_page(run)["requests"]
    assert (summary["analysis_state"], summary["accepted_reviews"]) == ("checkpoint", 1)
    first = inventory_page(run, **INPUTS)
    last = inventory_page(run, **INPUTS, offset=18)
    row, = last["requests"]
    assert first["total"] == 19 and first["next_offset"] < 19 and last["next_offset"] is None
    assert first["requests"][0]["component_state"] == "failed" and "component_rows" not in first["requests"][0]
    assert (row["component_state"], row["component_rows"]) == ("success", 2)
    assert (row["flow_id"], row["source_alias"], row["component"]) == ("F.11.H", "S0019", "Synthetic.Service/Source19")
    assert (row["reviewed_artifact_rows"], row["received_flow_rows"]) == (2, 3)
    assert "PRIVATE" not in json.dumps([summary, first, last])


@pytest.mark.parametrize("change", ["hash", "flow", "alias", "host", "report", "symlink", "hardlink"])
def test_reject_mismatched_checkpoints(run, checkpoint, change, tmp_path):
    _, file, report = checkpoint
    saved = json.loads(file.read_bytes())
    entry, = saved["artifact_summaries"]
    if change == "hash":
        saved["checkpoint_fingerprint"] = "0" * 64
    elif change == "flow":
        entry["flow_id"] = "F.123"
    elif change == "alias":
        next(iter(entry["plan_summary"]["source_aliases"].values()))["client_id"] = "C.def"
    elif change == "host":
        saved["hostname"] = "other"
    elif change == "report":
        report.write_text("changed")
    elif change == "symlink":
        alternate = tmp_path / "other.md"
        report.rename(alternate)
        report.symlink_to(alternate)
    elif change == "hardlink":
        (tmp_path / "another.md").hardlink_to(report)
    if change != "hash":
        saved["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(saved)
    file.write_text(json.dumps(saved))
    assert not report_ready(run, INPUTS)
    assert inventory_page(run)["requests"][0]["analysis_state"] == "invalid"


@pytest.fixture
def rendered(tmp_path, request, monkeypatch):
    import test_request_partial_report as fixture

    monkeypatch.setattr(fixture, "CLIENT", CLIENT["client_id"])
    host = json.loads(request.getfixturevalue("partial_request").read_bytes())
    store = request.getfixturevalue("run")
    save_request(tmp_path, artifact_flows={name: {"flow_id": record["flow_id"]}
                                         for name, record in host["artifacts"].items()})
    result = actions.execute(store, "render_report", INPUTS, key="report",
                             ctx=actions.Context(actor="planner", case_root=tmp_path))["result"]
    return store, result


def test_only_fresh_checked_report_summary_is_visible(rendered, tmp_path):
    store, result = rendered
    assert report_ready(store, INPUTS)
    row, = inventory_page(store)["requests"]
    assert (row["analysis_state"], row["accepted_reviews"]) == ("active", 39)
    excerpt = report_excerpt(store, result, INPUTS)
    assert FINDING in excerpt
    assert "r0002" in excerpt and "Accepted artifact reviews: 39 of 41" in excerpt
    assert len(excerpt) <= 2048
    for hidden in (str(tmp_path), "Accepted artifact reports", "Source checkpoint", "## Coverage"):
        assert hidden not in excerpt
    for inputs in ({**INPUTS, "request_id": "another"}, {**INPUTS, "client_id": "C.abc1"},
                   {**INPUTS, "output_dir": str(tmp_path)}, {**INPUTS, "request_id": "../escape"}):
        assert report_excerpt(store, result, inputs) == ""
    for key in ("report_sha256", "manifest_sha256", "report", "manifest"):
        assert report_excerpt(store, {**result, key: "wrong"}, INPUTS) == ""
    path = save_request(tmp_path, artifact_preflight={**AUTHORITY, "org_id": "another"})
    assert report_excerpt(store, result, INPUTS) == ""
    path.unlink()
    assert report_excerpt(store, result, INPUTS) == ""


def test_redirected_report_is_refused_even_when_hash_is_correct(rendered, tmp_path):
    store, result = rendered
    directory = Path(result["report"]).parent
    alternate = tmp_path / "other"
    directory.rename(alternate)
    directory.symlink_to(alternate, target_is_directory=True)
    assert report_excerpt(store, result, INPUTS) == ""


def test_source_change_after_render_prevents_stale_summary(rendered, tmp_path):
    store, result = rendered
    host = layout.system_dir(tmp_path, CASE, HOST) / "host-analysis-state.json"
    host.write_bytes(host.read_bytes() + b"\n")
    assert report_ready(store, INPUTS)
    assert report_excerpt(store, result, INPUTS) == ""


def test_representative_rows_stay_out_of_planner_context(tmp_path, request, monkeypatch):
    from vraptor.analyze import summary

    original = summary.render_compact_findings

    def with_examples(*args, **kwargs):
        return [*original(*args, **kwargs), "", "Representative examples:", "",
                "- `r0002` User=PRIVATE", "### PRIVATE", "- Source: `PRIVATE`"]

    monkeypatch.setattr(summary, "render_compact_findings", with_examples)
    store, result = request.getfixturevalue("rendered")
    path = Path(result["report"])
    assert "User=PRIVATE" in path.read_text()
    excerpt = report_excerpt(store, result, INPUTS)
    assert FINDING in excerpt and "PRIVATE" not in excerpt
    path.write_text(path.read_text() + "changed")
    assert report_excerpt(store, result, INPUTS) == ""
