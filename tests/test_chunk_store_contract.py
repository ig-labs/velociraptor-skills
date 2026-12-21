"""Exercise one retention policy change through each persisted analysis route."""

from functools import partial
from unittest.mock import Mock

import pytest

import test_collection_analysis_runtime as flow
from test_flow_analysis import execute_streaming_chunks
from vraptor.analyze import coordinator, flow_runtime, recovery, stack_review
from vraptor.autoruns import ai_review


def _flow_review(root, answer):
    plan, chunks = flow.CollectionAnalysisRuntimeTest().build(
        artifact_count=1, rows=[{"Command": "sample-command"}], limit=500,
    )

    def execute(task):
        output = (f"RESULT\tno_reportable_findings\nLIMITATION\t{answer()}\nEND"
                  if task.metadata["stage"] == "chunk" else flow.synthesis_output(task))
        return flow.successful(task, output)

    result = flow.execute_analysis_workload(
        plan=plan, chunk_csv=chunks, question="Review", spec=flow.spec(), workdir=root, output_dir=root,
        execute=execute, perform_scope_synthesis=False, chunk_recovery=recovery.FlowChunkRecovery(
            root / "flow.json", scope={"flow": "F.1"}, legacy_identity="original", reuse=True, allow_legacy=False,
        ),
    )
    [chunk] = [task for task in result["tasks"] if task["stage"] == "chunk"]
    assert chunk["status"] == "accepted"
    return bool(chunk.get("reused"))


def _hunt_review(root, answer, *, artifact):
    fields = ({"Detection": "ExampleRule", "Message": "sample-event"}
              if artifact == flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT else {"Value": "sample-value"})
    chunk = coordinator._streaming_chunk([{
        "unit_id": "unit-1", "revision": "v1", "segment_id": "segment-1", "source_id": "source-1",
        "artifact": artifact, "compatibility_key": artifact, "row_count": 1, "input_tokens": 10,
        "rows": [{"_SourceRef": "S0001-R1", **fields}],
    }], analysis_id="analysis-1")
    limits = flow.TEST_LIMITS.as_dict()
    items = coordinator.iter_streaming_chunk_work(
        [chunk], source_aliases={"source-1": {"alias": "S0001", "artifact": artifact, "hunt_id": "H.1"}},
        scope_type="hunt", scope_id="H.1", analysis_id="analysis-1", question="Review",
        limits=limits, encoding_name="cl100k_base",
    )
    [chunk] = execute_streaming_chunks(
        work_items=items, spec=flow.spec(), limits=limits, encoding_name="cl100k_base",
        workdir=root, runtime_dir=root, chunk_checkpoint_dir=root / "receipts",
        shared_execute=lambda task, **_: flow.successful(
            task, f"RESULT\tno_reportable_findings\nLIMITATION\t{answer()}\nEND",
        ),
    )
    assert chunk["status"] == "accepted"
    return bool(chunk.get("reused"))


def _stack_review(root, answer):
    result = stack_review.review_streaming_groups(
        [{"group_id": "sample-group", "values": ["sample-value"], "count": 2}],
        question="Review", workdir=root, part_checkpoint=recovery.ChunkStore(root / "receipts"),
        executor=lambda **_: (f"FLAG\t1\tnotable\tlow\t{answer()}\nEND", {}),
    )
    assert len(result["flagged_groups"]) == 1
    return bool(result["manifest"]["reused_part_count"])


def _autoruns_review(root, answer):
    result = ai_review.classify_streaming_rows(
        [{"Total": 2, "ImagePath": "sample.exe"}], workdir=root, execution=flow.spec(),
        part_checkpoint=recovery.ChunkStore(root / "receipts"),
        executor=lambda **_: (f"SUSPICIOUS\t1\tlow\t{answer()}\nEND", {}),
    )
    assert len(result["suspicious_rows"]) == 1
    return bool(result["manifest"]["reused_part_count"])


@pytest.mark.usefixtures("legacy_analysis")
@pytest.mark.parametrize("review", [
    _flow_review, partial(_hunt_review, artifact="Artifact.Test"),
    partial(_hunt_review, artifact=flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT),
    _stack_review, _autoruns_review,
], ids=["flow", "generic-hunt", "detectraptor-evtx", "generic-stack", "autoruns"])
def test_shared_policy_applies_to_existing_and_new_decisions(tmp_path, monkeypatch, review):
    answer = Mock(return_value="Inspect ownership.")
    assert not review(tmp_path, answer)
    assert review(tmp_path, answer)
    assert answer.call_count == 1

    fresh = tmp_path / "fresh"
    fresh.mkdir()
    previous_policy = recovery.prose_retainable

    def stricter_policy(prose, values):
        lines = list(prose)
        return not any("ownership" in line for line in lines) and previous_policy(lines, values)

    with monkeypatch.context() as patch:
        patch.setattr(recovery, "prose_retainable", stricter_policy)
        assert not review(tmp_path, answer)  # Revalidate a receipt saved before the change.
        assert not review(fresh, answer)
        assert not list(fresh.rglob("*.json"))
        assert answer.call_count == 3

    assert not review(fresh, answer)
    assert review(fresh, answer)
    assert answer.call_count == 4
