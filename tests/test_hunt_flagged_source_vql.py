"""Execute the production wire projections against local, synthetic VQL sources."""

import json
import re
import subprocess
from pathlib import Path

import pytest

from vraptor.analyze import flow_runtime
from vraptor.paths import resolve_velociraptor_binary


def execute_vql(tmp_path, query, env):
    binary = Path(resolve_velociraptor_binary(None, Path(__file__).resolve().parents[1]))
    if not binary.is_file():
        pytest.skip("Local Velociraptor binary unavailable")
    args = [str(binary), "query", "--format=json"]
    for key, value in env.items():
        args += ["--env", f"{key}={value}"]
    run = subprocess.run(
        [*args, query], cwd=tmp_path, capture_output=True, text=True, check=True, timeout=30,
    )
    return json.loads(run.stdout)


@pytest.mark.parametrize("batched", [False, True], ids=["hunt", "exact-flow-batch"])
@pytest.mark.parametrize("fields, expected", [
    (["Detection.Name AS Detection", "Detection.Missing AS Missing", "Disabled"],
     {"Detection": "selected", "Missing": None, "Disabled": False}),
    (["Count"], {"Count": 0}),
    ([], None),
])
def test_flagged_native_projection_in_velociraptor(tmp_path, batched, fields, expected):
    sources = [
        {"ClientId": "C.one", "FlowId": "F.one", "ArtifactName": "Example"},
        {"ClientId": "C.two", "FlowId": "F.two", "ArtifactName": "Example"},
    ]
    native = {"ClientId": "source-field", "FlowId": "source-field",
              "_SourceClientId": "source-field", "_SourceFlowId": "source-field",
              "_AnalysisNativeRow": "source-field", "_AnalysisReviewRow": "source-field",
              "Detection": {"Name": "selected", "Tags": [None, 5]}, "Disabled": False, "Count": 0}
    wanted = [{**native, "Binding": source["FlowId"], "Extra": [source["ClientId"], None]} for source in sources]
    rows = [{"Binding": "F.one", "Detection": {"Name": "excluded"}}, *wanted]
    fixture_rows = "foreach(row=parse_json_array(data=Rows))"
    predicate = 'Detection.Name = "selected"'
    if batched:
        query = flow_runtime._batched_projected_query(fields, predicate, native_envelope=True)
        # The descriptor's flow ID selects the synthetic source just as source() would.
        query = query.replace("FROM source(", "FROM fixture(")
        query = f"LET fixture(client_id,flow_id,artifact) = SELECT * FROM {fixture_rows} WHERE Binding = flow_id\n{query}"
    else:
        query = flow_runtime._hunt_result_query(fields, predicate, native_envelope=True)
        query = re.sub(r"hunt_results\([^)]*\)", fixture_rows, query)
    emitted = execute_vql(tmp_path, query, {"Rows": json.dumps(rows), "SourcesJson": json.dumps(sources)})
    assert [r["_AnalysisNativeRow"] for r in emitted] == wanted
    assert [r["_AnalysisReviewRow"] for r in emitted] == (wanted if expected is None else [expected, expected])
    if batched:
        assert [(r["_SourceClientId"], r["_SourceFlowId"]) for r in emitted] == [
            (s["ClientId"], s["FlowId"]) for s in sources
        ]


@pytest.mark.parametrize("bounded", [False, True], ids=["all", "time-bounded"])
def test_host_flow_single_column_preserves_original_source_ordinal(tmp_path, bounded):
    # The view overwrites the timestamp with false. Bounds must still apply
    # to the original timestamp, and ordinals must count all source rows.
    rows = [
        {"Time": f"2025-01-0{day}T00:00:00Z", "Disabled": False, "Extra": [None, day],
         "_AnalysisSourceRowNumber": 99}
        for day in (1, 2, 4, 3)
    ]
    predicate = "Time > AnalysisTimeAfter AND Time < AnalysisTimeBefore" if bounded else ""
    query = flow_runtime._exact_flow_query(["Disabled AS Time"], predicate, native_envelope=True)
    query = re.sub(r"source\([^)]*\)", "foreach(row=parse_json_array(data=Rows))", query)
    emitted = execute_vql(tmp_path, query, {
        "Rows": json.dumps(rows),
        "AnalysisTimeAfter": rows[0]["Time"],
        "AnalysisTimeBefore": rows[2]["Time"],
    })
    ordinals = [2, 4] if bounded else [1, 2, 3, 4]
    assert emitted == [
        {"_AnalysisSourceRowNumber": number, "_AnalysisNativeRow": rows[number - 1],
         "_AnalysisReviewRow": {"Time": False}}
        for number in ordinals
    ]
