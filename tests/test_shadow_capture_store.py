"""Reconcile native shadow operations before sampling or spending a reviewer request."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from test_tier_shadow import SCRIPT
from vraptor.analyze import shadow_capture
from vraptor.logging import operations


@pytest.fixture
def store(tmp_path, monkeypatch):
    root = tmp_path / "capture"
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv(shadow_capture.ENV_KEY, str(root))
    return root


def batch(status="accepted"):
    return dict(capability="generic-flow", artifact="Example.Service", profile="review-1",
                source={"client_id": "C.one", "flow_id": "F.one"}, chunk_id="one",
                question="Review these services.", rows=[{"ref": "R1", "evidence": {"nested": [0, None]}}],
                status=status, response="END" if status == "accepted" else None)


def plan(root, *more, success=True):
    import subprocess
    import sys
    run = subprocess.run([sys.executable, str(SCRIPT), str(root), "--seed", "seed", "--percent", "100",
                          "--review-profile", "reviewer", *more], capture_output=True, text=True)
    if success:
        assert run.returncode == 0, run.stderr
        return json.loads(run.stdout)
    assert run.returncode and "Traceback" not in run.stderr
    return run.stderr


def test_distinct_native_operations_and_repeated_same_chunk(store):
    for _ in range(2):
        with operations.OperationLogger("analyze", options=operations.LogOptions(persist=False)):
            assert shadow_capture.write_batch(**batch()) == shadow_capture.write_batch(**batch())
    all_runs = plan(store)
    assert all_runs["totals"]["eligible"] == 2
    ops = all_runs["capture"]
    assert len(ops) == 2 and all(op["record_count"] == 1 and op["status"] == "complete" for op in ops)
    first = plan(store, "--capture-operation", ops[0]["operation_id"])
    assert first["totals"]["eligible"] == 1 and first["capture"] == [ops[0]]
    assert all(path.stat().st_mode & 0o077 == 0 for path in store.rglob("*"))


def test_directory_reader_rejects_unsealed_missing_or_modified_input(store):
    with operations.OperationLogger("analyze", options=operations.LogOptions(persist=False)):
        shadow_capture.write_batch(**batch())
        assert "unsealed" in plan(store, success=False)
    path, = (store / "batches").glob("*.json")
    body = path.read_bytes()
    path.write_bytes(body.replace(b"nested", b"other"))
    assert "differs" in plan(store, success=False)
    path.unlink()
    plan(store, success=False)


def test_failed_and_cached_are_separate_and_no_data_enters_clean_count(store):
    with operations.OperationLogger("analyze", options=operations.LogOptions(persist=False)):
        shadow_capture.write_batch(**batch("failed"))
        missing = batch("unavailable")
        missing["rows"] = []
        missing["source"]["unavailable_reason"] = "cached native artifact"
        shadow_capture.write_batch(**missing)
    report = plan(store)
    assert report["totals"]["triage_failed"] == 1 and report["totals"]["batches"] == 1
    assert report["totals"]["unavailable_scopes"] == 1 and report["totals"]["eligible"] == 0


def test_concurrent_store_and_conflicting_terminal_outcome(store):
    with operations.OperationLogger("analyze", options=operations.LogOptions(persist=False)) as session:
        from contextvars import copy_context
        with ThreadPoolExecutor(max_workers=4) as pool:
            writes = [pool.submit(copy_context().run, lambda: shadow_capture.write_batch(**batch())) for _ in range(8)]
            assert len({job.result() for job in writes}) == 1
        op_id = session.operation_id
    assert plan(store, "--capture-operation", op_id)["totals"]["batches"] == 1
    with pytest.raises(shadow_capture.CaptureError, match="different outcome"):
        with operations.OperationLogger("analyze", options=operations.LogOptions(persist=False)):
            shadow_capture.write_batch(**batch())
            shadow_capture.write_batch(**batch("failed"))
    assert "failed capture" in plan(store, success=False)
    assert plan(store, "--capture-operation", op_id)["totals"]["eligible"] == 1
