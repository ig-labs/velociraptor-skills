"""Interrupted split hunt reviews revalidate immutable stage decisions before reuse."""

import asyncio
import csv
import io
import json

import pytest

from test_collection_analysis_runtime import TEST_LIMITS, spec, successful
from test_failed_chunk_review import _analyze_hunt
from test_flow_analysis import FakeFlowApi, flow_row
from vraptor.analyze import coordinator, flow_runtime, recovery, triage_assessment, triage_mode
from vraptor.artifacts.policy import build_artifact_policy
from vraptor.common import atomic_io


class Reviewer:
    def __init__(self, *, fail=False):
        self.calls = []
        self.fail = fail

    async def run(self, task, **kwargs):
        stage = task.metadata["stage"]
        self.calls.append(stage)
        if stage == "triage":
            csv_text = task.prompt.split("--- CSV EVIDENCE START ---\n")[1].split("--- CSV EVIDENCE END ---")[0]
            rows = list(csv.DictReader(io.StringIO(csv_text)))
            output = "".join(
                f"SUSPICIOUS\t{row['_SourceRef']}\tSynthetic lead\n"
                for row in rows if "target" in row["Message"]
            ) + "END"
        else:
            assert stage == "assessment"
            output = "RESULT\tno_reportable_findings\n"
            if not self.fail or (isinstance(self.fail, str) and self.fail not in task.metadata["assessment_refs"]):
                output += "".join(f"DISMISS\t{ref}\tKnown simulation\n" for ref in task.metadata["assessment_refs"])
            output += "END"
        return successful(task, output)

    async def close(self):
        pass


@pytest.mark.parametrize("method", ["full", "update", "evtx"])
def test_split_hunt_retries_only_failed_assessment(tmp_path, monkeypatch, method):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    artifact = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT if method == "evtx" else "Artifact.Test"
    api = FakeFlowApi([flow_row("C.1", "F.1", artifact=artifact)], {("C.1", "F.1"): [{"Message": "prior"}]})
    update = method == "update"
    if update:
        _analyze_hunt(tmp_path, api, artifact, runner=Reviewer(), synthesis_mode="none",
                      policy_snapshot=build_artifact_policy(profiles={}))
        api.cutoff = "2026-08-13T11:00:00Z"
        api.inventory.append(flow_row("C.2", "F.2", active_time="2026-08-13T10:30:00Z"))
    rows = [{"Message": label + " word" * 540, "Detection": {"Name": "Synthetic"}}
            for label in ("clean", "clean", "target")]
    api.rows[("C.2", "F.2") if update else ("C.1", "F.1")] = rows
    api.inventory[-1]["Flow"]["total_collected_rows"] = len(rows)
    options = {"update": update, "synthesis_mode": "none", "policy_snapshot": build_artifact_policy(profiles={})}
    first = Reviewer(fail=True)
    with pytest.raises(RuntimeError, match="failed closed"):
        _analyze_hunt(tmp_path, api, artifact, runner=first, **options)
    assert first.calls.count("triage") == 3
    api.cutoff = "2026-08-13T12:00:00Z"
    second = Reviewer()
    result, *_ = _analyze_hunt(tmp_path, api, artifact, runner=second, **options)
    assert second.calls == ["assessment"]
    counts = result["detectraptor_stack"]["partitions"][0] if method == "evtx" else result["streaming_chunk_review"]
    assert counts["reused_chunk_count"] == 2
    assert counts["newly_accepted_chunk_count"] == 1
    assert counts["stage_recovery"]["triage_reused"] == 3
    assert counts["stage_recovery"]["assessment_new"] == 1
    assert result["accounted_row_count"] == 3
    assert not list((tmp_path / "analysis").glob("*chunk-recovery/**/*.json"))
    state = json.loads((tmp_path / "analysis" / coordinator.STATE_FILENAME).read_text())
    assert state["checkpoint"]["row_count"] == (4 if update else 3)


def run_packets(tmp_path, *, fail=False, native="private-detail", count=1, unsafe=False):
    """Split two flags into one assessment packet per ref within the same chunk."""
    limits = TEST_LIMITS.as_dict()

    def chunks():
        for index in range(count):
            first = 2 * index + 1
            rows = [
                {"_SourceRef": f"S0001-R{number}", "Message": "target" if index == count - 1 else "normal"}
                for number in (first, first + 1)
            ]
            yield coordinator._streaming_chunk([{
                "unit_id": str(index), "revision": str(index), "source_id": "source",
                "segment_id": "segment", "artifact": "Artifact.Test",
                "compatibility_key": "Artifact.Test/profile", "row_count": 2, "input_tokens": 10,
                "rows": rows, "native_rows": [{"Message": row["Message"], "_Hidden": native} for row in rows],
            }], analysis_id="review")

    reviewer = Reviewer(fail=fail)

    async def execute(task, **kwargs):
        result = await reviewer.run(task)
        if unsafe and task.metadata["stage"] == "assessment":
            return successful(task, result.output.replace("Known simulation", native))
        return result

    work = coordinator.iter_streaming_chunk_work(
        chunks(), source_aliases={"source": {
            "alias": "S0001", "scope_type": "hunt", "scope_id": "H.1", "hunt_id": "H.1",
            "org_id": "root", "artifact": "Artifact.Test", "source": "hunt_results",
        }},
        scope_type="hunt", scope_id="H.1", analysis_id="review", question="Review",
        limits=limits, assessment_limits={**limits, "maximum_analysis_item_rows": 1},
        encoding_name=limits["token_encoding"],
    )
    outcomes = asyncio.run(coordinator.execute_streaming_chunks_async(
        work_items=work, spec=spec(), limits=limits, encoding_name=limits["token_encoding"],
        workdir=tmp_path, runtime_dir=tmp_path / ".api-runtime", shared_execute=execute,
        chunk_checkpoint_dir=tmp_path / "recovery",
    ))
    return reviewer.calls, outcomes


def test_split_hunt_reuses_completed_packets_and_zero_flag_chunks(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    calls, first = run_packets(tmp_path, count=459, fail="S0001-R918")
    assert calls.count("triage") == 459
    assert first[-1]["status"] == "failed"
    assert first[-1]["stage_recovery"]["assessment_new"] == 1
    calls, second = run_packets(tmp_path, count=459)
    assert calls == ["assessment"]
    assert sum(bool(row.get("reused")) for row in second) == 458
    assert second[-1]["stage_recovery"]["assessment_reused"] == 1
    assert second[-1]["stage_recovery"]["assessment_new"] == 1
    assert second[-1]["stage_recovery"]["triage_reused"] == 1
    assert second[-1]["result"] == run_packets(tmp_path / "cold", count=459)[1][-1]["result"]


def test_split_hunt_rebinds_stages_and_rejects_invalid_receipts(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    fresh = ["triage", "assessment", "assessment"]
    calls, [original] = run_packets(tmp_path)
    assert calls == fresh
    calls, [cached] = run_packets(tmp_path)
    assert not calls and cached["reused"] and cached["result"] == original["result"]
    assert cached["attempts"] == 0
    assert run_packets(tmp_path, native="changed")[0] == fresh
    monkeypatch.setattr(triage_assessment, "ASSESSMENT_CONTRACT", "new")
    calls, [changed] = run_packets(tmp_path, native="changed")
    assert calls == ["assessment", "assessment"]
    assert changed["stage_recovery"]["assessment_changed"] == 2
    # Recompute the digest of an invalid protocol response. The validator
    # must still reject the packet without discarding its accepted sibling.
    for path in (tmp_path / "recovery").glob("*.json"):
        content = path.read_text()
        assert "private-detail" not in content and "changed" not in content and "Synthetic lead" not in content
        receipt = json.loads(content)
        item, = receipt["accepted"].values()
        if "assessment_text" in item["result"]:
            item["result"]["assessment_text"] = "RESULT\tno_reportable_findings\nEND"
            item["result_sha256"] = recovery.fingerprint(item["result"])
            path.write_text(json.dumps(receipt))
            break
    calls, [retry] = run_packets(tmp_path, native="changed")
    assert calls == ["assessment"]
    assert retry["stage_recovery"]["assessment_invalid"] == 1
    triage_path, = [p for p in (tmp_path / "recovery").glob("*.json") if "triage_items" in p.read_text()]
    triage_path.write_text("{")
    calls, [repaired] = run_packets(tmp_path, native="changed")
    assert calls == ["triage"]
    assert repaired["stage_recovery"]["triage_invalid"] == 1


def test_interruption_preserves_previous_receipts_and_new_flags_alone_are_insufficient(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    run_packets(tmp_path)
    original = {p: p.read_bytes() for p in (tmp_path / "recovery").glob("*.json")}
    assert len(original) == 3
    assert all(path.stat().st_mode & 0o077 == 0 for path in original)

    def interrupt(*args):
        raise OSError("interrupted before commit")

    with monkeypatch.context() as patch:
        patch.setattr(atomic_io.os, "replace", interrupt)
        with pytest.raises(OSError, match="interrupted before commit"):
            run_packets(tmp_path, native="changed")
    assert all(path.read_bytes() == original[path] for path in original)
    assert run_packets(tmp_path)[0] == []
    assert run_packets(tmp_path, native="changed")[0] == ["triage", "assessment", "assessment"]


def test_split_hunt_refuses_source_literals_in_assessment_cache(tmp_path, monkeypatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    _, [outcome] = run_packets(tmp_path, unsafe=True)
    assert outcome["status"] == "accepted" and outcome["checkpoint_skipped"]
    assert outcome["stage_recovery"]["assessment_uncached"] == 2
    assert all("private-detail" not in p.read_text() for p in (tmp_path / "recovery").glob("*.json"))
    assert run_packets(tmp_path)[0] == ["assessment", "assessment"]
