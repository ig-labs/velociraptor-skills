"""Score the native dedicated publication from both analysis contracts."""

import csv
import hashlib
import json
from pathlib import Path

import pytest

from utils.tier_eval_autoruns import read_checkpoint
from vraptor.analyze import triage_mode
from vraptor.autoruns import BASE_AUTORUNS_ARTIFACT as ARTIFACT, assessment, dedup_ai, review


@pytest.fixture(params=[triage_mode.LEGACY, triage_mode.P2])
def publication(request, tmp_path, monkeypatch):
    mode = request.param
    monkeypatch.setenv(triage_mode.ENV_KEY, mode)
    # CSV record order is distinct from model order. Source identities survive both.
    rows = [{"Category": "Service", "ImagePath": path, "LaunchString": path,
             "Signer": "", "TotalRows": 1, "ExampleHosts": []} for path in ("stable.exe", "odd.exe")]
    csv_path = tmp_path / "review.csv"
    with csv_path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=review.CSV_FIELDS)
        writer.writeheader()
        writer.writerows({**row, "ExampleHosts": "[]"} for row in rows)
    hunt_id = "H.synthetic"
    stats = {"hunt_id": hunt_id, "artifact": ARTIFACT, "status": "complete", "stream_complete": True,
             "source_contract": review.SOURCE_CONTRACT, "database_sha256": "a" * 64,
             "query_environment_sha256": "b" * 64, "vql_file": {"sha256": "c" * 64},
             "max_total_rows": None, "max_example_hosts": 0,
             "review_csv_sha256": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
             "counts": dict(SourceRows=2, ExcludedRows=0, EligibleRows=2, EligibleGroups=2,
                            MatchedRows=0, MatchedGroups=0, ResidualRows=2, GroupCount=2,
                            HighCountExcludedGroups=0, HighCountExcludedRows=0)}
    monkeypatch.setattr(dedup_ai, "load_source", lambda *a, **k: (
        stats, rows, {"database_sha256": stats["database_sha256"], "matching_policy": {}}))

    def execute(**kwargs):
        if mode == triage_mode.LEGACY:
            suspicious = "SUSPICIOUS\t1\thigh\tInspect path"
        elif assessment.CONTRACT in kwargs["prompt"]:
            return "ASSESSMENT\t1\treportable\thigh\tInspect path\nEND", {}
        else:
            suspicious = "SUSPICIOUS\t1\tUnfamiliar service"
        return f"{suspicious}\nPOTENTIAL_GOLDEN\t2\tExpected path\nEND", {}

    report = dedup_ai.review_saved(tmp_path / "stats.json", database=tmp_path / "fixture.sqlite",
                                   hunt_id=hunt_id, artifact=ARTIFACT,
                                   hunt_root=tmp_path / "hunts" / hunt_id, executor=execute)
    state = json.loads(Path(report["state_file"]).read_bytes())
    labels = [{"id": row["ImagePath"], "priority": "high", "evidence": [
        {"hunt_id": hunt_id, "artifact": ARTIFACT, "identity_id": dedup_ai.digest(dedup_ai.identity(row))}]}
              for row in rows]
    return state, Path(report["analysis_review_csv"]), labels


def test_identity_joins_native_source_row_and_only_suspicious_predictions(publication):
    state, csv_path, labels = publication
    result, source, hunt_id, native, translated = read_checkpoint(state, csv_path, labels)
    assert source == "autoruns hunt checkpoint" and hunt_id == "H.synthetic"
    assert len(result["findings"]) == 1
    assert result["findings"][0]["id"] == labels[1]["evidence"][0]["identity_id"]
    assert result["findings"][0]["Severity"] == "high"
    assert result["findings"][0]["sources"][0]["refs"] == "S0001-R2"
    assert [label["evidence"][0]["row"] for label in translated] == [1, 2]
    assert native["target_execution_coverage"] == "not_assessed"
    assert native["enclosing_coverage"]["overall"] == "partial"


def test_rejects_modified_source_or_severity(publication):
    state, csv_path, labels = publication
    record = state["specialized_analysis"]["autoruns_review"]
    record["classifications"]["suspicious_rows"][0]["Severity"] = "low"
    with pytest.raises(ValueError, match="integrity check"):
        read_checkpoint(state, csv_path, labels)
    csv_path.write_bytes(csv_path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="different publications"):
        read_checkpoint(state, csv_path, labels)


def test_label_requires_the_native_identity_and_hunt(publication):
    state, csv_path, labels = publication
    labels[0]["evidence"][0]["identity_id"] = "f" * 64
    with pytest.raises(ValueError, match="absent"):
        read_checkpoint(state, csv_path, labels)
    labels[0]["evidence"][0]["hunt_id"] = "H.other"
    with pytest.raises(ValueError, match="published hunt"):
        read_checkpoint(state, csv_path, labels)


def test_partial_coverage_retains_the_source_cutoff(publication):
    state, csv_path, labels = publication
    record = state["specialized_analysis"]["autoruns_review"]
    record["max_total_rows"] = 2
    record["source_selection"].update(max_total_rows=2, excluded_group_count=1, excluded_row_count=3)
    record["counts"].update(SourceRows=5, EligibleRows=5, EligibleGroups=3,
                            HighCountExcludedGroups=1, HighCountExcludedRows=3)
    with pytest.raises(ValueError, match="contradicts excluded"):
        read_checkpoint(state, csv_path, labels)
    record["result_review"] = "partial"
    _, _, _, native, _ = read_checkpoint(state, csv_path, labels)
    assert native["result_review_coverage"] == "partial"
