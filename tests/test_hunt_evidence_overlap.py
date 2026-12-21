"""Read-only overlap uses exact case and scope; only observed rows support category claims."""
import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from vraptor.hunt import operations, overlap
from vraptor.paths import resolve_velociraptor_binary


def row(artifact, *, hunt_id="H.autoruns", case="IR1234", target="IR1234", env=None):
    return {
        "hunt_id": hunt_id, "state": "RUNNING",
        "tags": [f"dfir-engagement:{case}"],
        "start_request": {
            "include_labels": [target], "artifacts": [artifact],
            "specs": [{"artifact": artifact, "parameters": {
                "env": [{"key": k, "value": v} for k, v in (env or {}).items()],
            }}],
        },
    }


@pytest.mark.parametrize(("requested", "observed", "evidence"), [
    ("Linux.Sys.Crontab", [{"Entry": True, "Command": True}], "category_row_observed"),
    ("Linux.Sys.Services", [{"Name": True, "Location": True}], "category_row_observed"),
    ("Linux.Sys.Services", [{"Name": False, "Entry": False, "Command": True}], "no_matching_example"),
    ("Linux.Sys.Services", [], "no_matching_example"),
    ("Linux.RHEL.Packages", [], "package_inventory_unverified"),
])
def test_check_plans_followup_without_changing_reuse(requested, observed, evidence):
    candidates = [
        row("Linux.Sysinternals.Autoruns", case="IR9999", target="IR9999"),
        row("Linux.Sysinternals.Autoruns", target="lab", hunt_id="H.other_scope"),
        row("Linux.Sysinternals.Autoruns"),
    ]
    api = MagicMock()
    api.query.side_effect = [candidates, observed]
    args = operations.parse_args([
        "check", "--target", "linux", "--investigation-id", "IR1234", "--host-label", "IR1234",
        "--artifact", requested,
    ], finalize=False)
    args.api_client_path = Path("fixture")
    with patch.object(operations.collection, "VeloApiClient") as make_api:
        make_api.return_value.__enter__.return_value = api
        result = operations.command_check(args)
    assert result["selection_decision"] == "create_new_hunt"
    assert result["matching_hunt_count"] == 0
    assert "evidence_overlap" in result["human_summary"]
    comparison = result["evidence_overlap"]
    assert comparison["advisory_only"] is True
    other_scope, same_scope = comparison["comparisons"]
    assert not other_scope["scope_matches"] and same_scope["scope_matches"]
    assert same_scope["result_evidence"] == evidence
    if requested.endswith("Packages"):
        assert api.query.call_count == 1
    else:
        _, env = api.query.call_args.args
        assert env["HuntId"] == "H.autoruns" and env["ArtifactName"] == "Linux.Sysinternals.Autoruns"
        fields = list(observed[0]) if evidence == "category_row_observed" else []
        assert same_scope["observed_fields"] == fields
        assert api.query.call_count == 2


def test_comparison_preserves_source_bounds_and_hides_parameter_values():
    requested = operations.collection.build_request(None, ["Windows.NTFS.MFT"], ["DateAfter=2026-11-17", "FilenameRegex=private"])
    scope = operations.resolve_hunt_target_scope("windows", ["IR1234"], [])
    actual = row("Windows.NTFS.MFT", env={"DateBefore": "2026-11-15", "FilenameRegex": "sensitive"})
    result = overlap.review_evidence_overlap(None, [actual], "IR1234", requested.expected_specs, scope)
    [item] = result["comparisons"]
    assert item["requested_time_parameters"] == {"DateAfter": "2026-11-17"}
    assert item["existing_time_parameters"] == {"DateBefore": "2026-11-15"}
    assert item["parameter_names_differing"] == ["DateAfter", "DateBefore", "FilenameRegex"]
    assert "private" not in str(result) and "sensitive" not in str(result)
    actual["start_request"].pop("specs")
    result = overlap.review_evidence_overlap(None, [actual], "IR1234", requested.expected_specs, scope)
    assert result["comparisons"][0]["existing_time_parameters"] is None


def test_budget_and_probe_failure_are_visible():
    api = MagicMock()
    api.query.side_effect = TimeoutError("synthetic failure")
    requested = operations.collection.build_request(None, ["Linux.Sys.Crontab"], [])
    scope = operations.resolve_hunt_target_scope("linux", ["IR1234"], [])
    rows = [row("Linux.Sysinternals.Autoruns", hunt_id=f"H.{i}") for i in range(12)]
    with patch.object(overlap, "monotonic", side_effect=[0, 0, *([7] * 9)]):
        result = overlap.review_evidence_overlap(api, rows, "IR1234", requested.expected_specs, scope)
    assert [item["result_evidence"] for item in result["comparisons"]] == ["probe_unavailable"] + ["probe_budget_reached"] * 9
    assert result["omitted_comparison_count"] == 2 and api.query.call_count == 1


@pytest.mark.parametrize("label", ["Name", "Entry"])
def test_actual_category_projection_excludes_unsupported_rows(label):
    binary = Path(resolve_velociraptor_binary(None, Path(__file__).resolve().parents[1]))
    if not binary.is_file():
        pytest.skip("Local Velociraptor binary unavailable")
    query = overlap._CATEGORY_QUERY.replace(
        "hunt_results(hunt_id=HuntId, artifact=ArtifactName)", "foreach(row=parse_json_array(data=Rows))",
    )
    rows = [
        {"Category": "Services", "Entry": "ignored", "Location": "different category"},
        {"Category": "Scheduled Tasks", label: "unsupported", "Status": "unsupported adapter", "Location": "ignored"},
        {"Category": "Scheduled Tasks", "Location": "missing registration"},
        {"Category": "Scheduled Tasks", label: "example", "Command": "private task", "Status": "unknown"},
    ]
    proc = subprocess.run([str(binary), "query", "--format=jsonl", "--env", "WantedCategory=Scheduled Tasks",
                           "--env", "Rows=" + json.dumps(rows), query], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert [json.loads(line) for line in proc.stdout.splitlines()] == [
        {"Entry": label == "Entry", "Name": label == "Name", "Location": False, "ImagePath": False, "Command": True},
    ]
