"""Filtered offline previews never change a case report or authorize a closure."""

import json

import pytest

from vraptor.analyze import flow, report_command
from vraptor.common.hashing import sha256_file, sha256_json


def save(path, value):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(value))


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "CASE"
    for name, targets, day in (("H.ONE", ["C.1", "C.2", "C.3"], "01"),
                               ("H.TWO", ["C.2", "C.4"], "02"),
                               ("H.EMPTY", [], "03")):
        save(root / "hunts" / name / "baseline-targets.json", {
            "hunt_id": name, "investigation_id": "CASE", "captured_at": f"2025-01-{day}T01:00:00Z",
            "targets": [{"client_id": client, "labels": ["private-label"]} for client in targets],
            "target_count": len(targets),
        })
    save(root / "hunts/H.ONE/state.json", {
        "hunt_id": "H.ONE", "investigation_id": "CASE", "updated_at": "2025-01-04T01:00:00Z",
        "flows_sample": [
            {"ClientId": "C.1", "FlowId": "F.1.H", "Flow": {"state": "ERROR", "total_collected_rows": 7,
                                                            "status": "sensitive message"}},
            {"ClientId": "C.12", "FlowId": "F.OTHER"},
        ],
        "host_execution": {"flow_diagnostics": {"sample": [
            {"client_id": "C.1", "flow_id": "F.1.H", "row_count_scope": "query", "row_count": 4,
             "flow_state": "ERROR", "query_error": "sensitive message"}]}},
    })
    save(root / "hunts/groups/G.json", {
        "investigation_id": "CASE", "group": "G", "hunts": [{"hunt_id": "H.ONE", "action": "reused_existing_hunt"}],
    })
    (root / "threat-hunt.md").write_bytes(b"Preserve this report\n")
    return root


def invoke(case, capsys, *args, expected=0, text=False):
    def snapshot():
        return {p: sha256_file(p) for p in case.rglob("*") if p.is_file()}

    original = snapshot()
    status = report_command.main(["hunts", "--id", case.name, "--case-root", str(case.parent),
                                  "--format", "text" if text else "json", *args])
    assert snapshot() == original
    response = capsys.readouterr().out
    assert status == expected, response
    assert "sensitive message" not in response and "private-label" not in response
    return response if text else json.loads(response)


def test_multiple_exact_rosters_across_distinct_observation_times(case, capsys):
    args = ("--hunt-id", "H.ONE", "--hunt-id", "H.EMPTY", "--hunt-id", "H.ONE", "--compare-to", "H.TWO")
    result = invoke(case, capsys, *args)
    assert result["status"] == "preview" and result["audit"] == "not_evaluated" and result["closure_blockers"]
    assert "report_sha256" not in result
    assert "Filtered preview only" in result["coverage"] and "<!-- vraptor-hunts" not in result["coverage"]
    assert [row["hunt_id"] for row in result["hunts"]] == ["H.ONE", "H.EMPTY"]
    assert result["hunts"][0]["groups"][0]["group"] == "G"
    rosters = result["rosters"]
    assert rosters["H.ONE"]["comparison"] == dict(
        reference_hunt_id="H.TWO", common_count=1, selected_only_count=2, selected_only=["C.1", "C.3"],
        reference_only_count=1, reference_only=["C.4"],
    )
    assert rosters["H.EMPTY"]["comparison"]["reference_only"] == ["C.2", "C.4"]
    assert rosters["H.TWO"]["captured_at"] == "2025-01-02T01:00:00Z"
    assert rosters["H.ONE"]["captured_at"] == "2025-01-01T01:00:00Z"
    assert rosters["H.ONE"]["roster_sha256"] == sha256_json(["C.1", "C.2", "C.3"])
    assert rosters["H.ONE"]["sha256"] == sha256_file(case / rosters["H.ONE"]["path"])
    assert invoke(case, capsys, *args)["sources_sha256"] == result["sources_sha256"]
    text = invoke(case, capsys, *args, text=True)
    assert "selected only 2 C.1, C.3" in text and "reference only 1 C.4" in text


def test_exact_client_lookup_keeps_membership_separate_from_flow_observations(case, capsys):
    args = ("--hunt-id", "H.ONE", "--compare-to", "H.TWO", "--client-id", "C.1")
    output = invoke(case, capsys, *args)
    assert "C.3" not in str(output) and "F.OTHER" not in str(output)
    text = invoke(case, capsys, *args, text=True)
    assert "C.3" not in text and "F.OTHER" not in text and "C.4" not in text
    assert "Verify the native flow inventory" in text and "saved flow attribution unknown" in text
    one, two = (output["rosters"][h]["client"] for h in ("H.ONE", "H.TWO"))
    assert one["in_baseline"] and one["flow_ids"] == ["F.1.H"]
    assert one["observations"][0]["flow_reported_rows"] == 7
    assert one["observations"][0]["observed_at"] == "2025-01-04T01:00:00Z"
    assert one["observations"][1]["flow_reported_rows"] is None
    assert two["in_baseline"] is False and two["flow_attribution"] == "unknown"
    no_flow = invoke(case, capsys, "--client-id", "C.2")
    assert no_flow["rosters"]["H.ONE"]["client"]["in_baseline"] is True
    assert no_flow["rosters"]["H.ONE"]["client"]["flow_attribution"] == "unknown"


@pytest.mark.parametrize("bad", [
    {"targets": [{"client_id": "C.1"}, {"client_id": "C.1"}], "target_count": 1},
    {"targets": [{"client_id": " C.1"}], "target_count": 1},
    {"targets": [{}]}, {"target_count": True}, {"target_count": 100}, {"captured_at": None}, None,
])
def test_missing_or_unusable_roster_does_not_imply_empty_scope(case, capsys, bad):
    path = case / "hunts/H.ONE/baseline-targets.json"
    if bad is None:
        path.unlink()
    else:
        save(path, {**json.loads(path.read_text()), **bad})
    result = invoke(case, capsys, "--hunt-id", "H.ONE", "--compare-to", "H.TWO", "--client-id", "C.1", expected=2)
    roster = result["rosters"]["H.ONE"]
    assert result["issues"] and roster["comparison"] is None
    assert roster["client"]["in_baseline"] is None and roster["client"]["flow_ids"] == ["F.1.H"]


@pytest.mark.parametrize("mode", ["--check", "--update"])
@pytest.mark.parametrize("flag", ["--hunt-id", "--compare-to", "--client-id"])
def test_cannot_publish_or_check_filtered_report(case, capsys, mode, flag):
    with pytest.raises(SystemExit) as error:
        invoke(case, capsys, mode, flag, "C.1" if flag == "--client-id" else "H.ONE")
    assert error.value.code == 2 and "preview only" in capsys.readouterr().err
    assert (case / "threat-hunt.md").read_bytes() == b"Preserve this report\n"


@pytest.mark.parametrize("flag,value", [
    ("--client-id", "F.1"), ("--hunt-id", "../OTHER"), ("--compare-to", "H.MISSING"),
])
def test_select_existing_ids_only(case, capsys, flag, value):
    assert invoke(case, capsys, flag, value, expected=2)["issues"]


def test_reference_identity_and_flow_scope_cannot_be_spliced(case, capsys):
    path = case / "hunts/H.TWO/baseline-targets.json"
    save(path, {**json.loads(path.read_text()), "investigation_id": "OTHER"})
    assert "identity mismatch" in str(invoke(case, capsys, "--compare-to", "H.TWO", expected=2)["issues"])
    path = case / "hunts/H.ONE/state.json"
    data = json.loads(path.read_text())
    data["flows_sample"][0]["Flow"]["client_id"] = "C.2"
    save(path, data)
    assert "contradictory" in str(invoke(case, capsys, "--hunt-id", "H.ONE", "--client-id", "C.1", expected=2)["issues"])


def test_retained_positions_and_candidate_refs_without_raw_evidence(case, capsys):
    path = case / "hunts/H.TWO/analysis/hunt-analysis-state.json"
    source = dict(client_id="C.1", flow_id="F.23.H", artifact="Test.Source")
    key = flow.source_identifier(org_id="root", **source)
    positions = dict(version=1, complete=True, org_id="root", hunt_id="H.TWO", selected_artifacts=["Test.Source"],
                     sources={key: dict(source, row_count=12, watermark="version1", sha256="0" * 64)})
    result = {"findings": [{"evidence": [{"ref": "S0001-R11", "source": {**source, "hunt_id": "H.TWO"},
                                          "fields": {"value": "sensitive message"}}]}]}
    payload = dict(scope_type="hunt", scope_id="H.TWO", inventory={"source_positions": positions},
                   partial_candidates={"accepted_result": result, "accepted_fingerprint": sha256_json(result)})
    save(path, payload)
    args = ("--hunt-id", "H.TWO", "--client-id", "C.1")
    client = invoke(case, capsys, *args)["rosters"]["H.TWO"]["client"]
    assert client["in_baseline"] is False and client["flow_ids"] == ["F.23.H"]
    assert client["observations"][0]["source_rows"] == 12
    assert client["observations"][0]["record"] == f"inventory.source_positions.sources.{key}"
    assert client["observations"][1]["ref"] == "S0001-R11"
    positions["hunt_id"] = "H.ELSE"
    save(path, payload)
    assert "positions" in str(invoke(case, capsys, *args, expected=2)["issues"])
    positions["hunt_id"] = "H.TWO"
    payload["partial_candidates"]["accepted_fingerprint"] = "bad"
    save(path, payload)
    assert "cannot verify" in str(invoke(case, capsys, *args, expected=2)["issues"])


@pytest.mark.parametrize("includes,excludes,expected", [
    (["OTHER", "PRIVATE-LABEL"], [], True), (["OTHER"], [], False),
    (["all"], ["private-label"], False), (["all"], [], True), ([], [], None),
])
def test_client_label_check_uses_captured_labels_and_reference_rule(case, capsys, includes, excludes, expected):
    path = case / "hunts/H.TWO/baseline-targets.json"
    save(path, {**json.loads(path.read_text()), "host_include_labels": includes, "host_exclude_labels": excludes})
    preview = invoke(case, capsys, "--hunt-id", "H.ONE", "--compare-to", "H.TWO", "--client-id", "C.3")
    client = preview["rosters"]["H.ONE"]["client"]
    assert client["matches_reference_labels"] is expected and client["flow_attribution"] == "unknown"
    assert preview["rosters"]["H.TWO"]["client"]["in_baseline"] is False
