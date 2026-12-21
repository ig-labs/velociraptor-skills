"""Exercise durable focused Autoruns evidence at the live hunt/runner boundary."""

import csv
import io
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from tests.test_autoruns_ai_review import _test_execution
from tests.test_autoruns_focused_p2 import _RmmApi
from test_reassess_flagged_items import provider as provider, reply, run
from tests.test_live_hunt_analysis import FakeAutorunsUseCaseApi, UPSTREAM_AUTORUNS_ARTIFACT, request
from vraptor.analyze import flagged_items, triage_mode
from vraptor.autoruns import ai_review
from vraptor.hunt import live


class FocusedApi(FakeAutorunsUseCaseApi):
    org_id = "org.fixture"

    def query_batches(self, vql, env=None, **kwargs):
        for batch in super().query_batches(vql, env, **kwargs):
            if "FROM AutorunsResidualRows" in vql:
                for row in batch:
                    row["ProviderMetadata"] = {"sites": ["synthetic"], "enabled": False}
            yield batch


class RmmApi(_RmmApi):
    org_id = "org.fixture"

    def query(self, vql, env=None, **kwargs):
        rows = super().query(vql, env, **kwargs)
        for row in rows:
            if "Pivot3" in row:
                row["ProviderMetadata"] = {"variant": "Pivot6" in row, "examples": ["fixture", None]}
        return rows


@pytest.mark.parametrize(("use_case", "answers", "status"), [
    ("autoruns-unverified", ["SUSPICIOUS\twrong\tBad reference\nEND", "END\n"], "accepted"),
    ("autoruns-lolbin", ["SUSPICIOUS\t1\tUnexpected command.\nEND"], "accepted"),
    ("autoruns-lolbin", ["END\nunexpected", "END\nunexpected"], "failed"),
])
def test_focused_hunt_captures_terminal_triage_batch(tmp_path, monkeypatch, use_case, answers, status):
    from vraptor.common.hashing import sha256_bytes, sha256_json

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    capture = tmp_path / "shadow"
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(capture))
    source = FocusedApi()
    stages = []
    triage_inputs = []
    replies = iter(answers)
    native_row = {"ImagePath": r"c:\windows\system32\cmd.exe", "LaunchString": "cmd.exe /c whoami",
                  "Signer": "", "ExampleCategory": "Logon", "Total": 3,
                  "ProviderMetadata": {"sites": ["synthetic"], "enabled": False}}

    def respond(task, **kwargs):
        stages.append(task.metadata["stage"])
        if task.metadata["stage"] == "autoruns-classification":
            triage_inputs.append(task.prompt)
            return Mock(status="succeeded", usage={}, output=next(replies))
        # The T1 result must exist even if this separate stage subsequently fails.
        assert list(capture.rglob("batches/*.json"))
        raise RuntimeError("reasoning fixture interrupted")

    runner = Mock()
    runner.run.side_effect = respond
    monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
    root = tmp_path / "H.shadow"
    question = "Which startup entries warrant investigation?"
    live.analyze_live_hunt(source, investigation_id="IR1", hunt_row={"hunt_id": root.name, "state": "FINISHED"},
                           request=request(UPSTREAM_AUTORUNS_ARTIFACT), hunt_root=root, use_case=use_case,
                           question=question, autoruns_ai_review_enabled=True, finding_consolidation_spec=_test_execution(),
                           synthesis_mode="none")
    (path,) = capture.rglob("batches/*.json")
    batch = json.loads(path.read_bytes())
    assert batch["capability"] == "autoruns-hunt" and batch["artifact"] == UPSTREAM_AUTORUNS_ARTIFACT
    assert batch["source"]["hunt_id"] == root.name and batch["source"]["org_id"] == "org.fixture"
    assert batch["source"]["review_mode"] == use_case and batch["question"] == question
    assert batch["source"]["prompt_sha256"] == sha256_bytes(triage_inputs[-1].encode())
    assert batch["allow_golden"] is False and batch["status"] == status
    assert batch["rows"] == [{"ref": "1", "evidence": native_row}]
    assert batch["rows_sha256"] == sha256_json(batch["rows"])
    assert stages.count("autoruns-classification") == len(answers)
    if status == "accepted":
        assert batch["response"] == answers[-1]
    else:
        assert "response" not in batch
    if answers[-1].strip() == "END" or status != "accepted":
        assert "autoruns-assessment" not in stages


@pytest.mark.parametrize("use_case", ["autoruns-lolbin", "autoruns-unverified", "autoruns-rmm"])
def test_full_focused_evidence_durable_before_first_reasoning_failure(tmp_path, monkeypatch, use_case, provider, capsys):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    hunt_id = "H.fixture"
    root = tmp_path / hunt_id
    store = root / "analysis" / "flagged-items"
    question = "Which startup entries warrant endpoint review?\nExplain the response urgency."
    packets = []
    native_prompts = []

    def respond(task, **kwargs):
        if task.metadata["stage"] == "autoruns-classification":
            assert question not in task.prompt
            return Mock(status="succeeded", output="SUSPICIOUS\t1\tUnusual launch target\nEND", usage={})
        [saved] = flagged_items.list_items(store)
        packets.append(flagged_items.load_item(store, saved["item_id"]))
        native_prompts.append(task.prompt)
        raise RuntimeError("fixture reasoning interrupted")

    runner = Mock()
    runner.run.side_effect = respond
    monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
    result = live.analyze_live_hunt(
        RmmApi() if use_case == "autoruns-rmm" else FocusedApi(), investigation_id="IR1",
        hunt_row={"hunt_id": hunt_id, "state": "FINISHED"}, request=request(UPSTREAM_AUTORUNS_ARTIFACT),
        hunt_root=root, use_case=use_case, question=question, autoruns_ai_review_enabled=True,
        finding_consolidation_spec=_test_execution(), synthesis_mode="none",
    )
    packet = packets[0]
    assert all(f"Operator question:\n{question}\n" in prompt.rsplit("\nCSV:\n", 1)[0] for prompt in native_prompts)
    assert packet["scope"]["hunt_id"] == hunt_id and packet["scope"]["artifact"] == UPSTREAM_AUTORUNS_ARTIFACT
    assert packet["scope"]["org_id"] == "org.fixture"
    assert packet["scope"]["review_mode"] == use_case and packet["question"] == question
    assert packet["kind"] == "SUSPICIOUS"
    assert all(p["item_id"] == packet["item_id"] for p in packets)
    state = live.load_state(Path(result["state_file"]), investigation_id="IR1", hunt_id=hunt_id, group="", hunt_state="FINISHED")
    artifact_state = state["artifacts"][UPSTREAM_AUTORUNS_ARTIFACT]
    if use_case == "autoruns-rmm":
        receipt = artifact_state["rmm_ai_review"]
        assert packet["ref"] == packet["evidence"]["fields"]["ReviewId"]
        assert packet["evidence"]["rows"] and packet["evidence"]["review_match"]
        assert packet["evidence"]["fields"]["ImagePath"] == RmmApi.image
        assert packet["evidence"]["aggregate"]["ProviderMetadata"] == {"variant": False, "examples": ["fixture", None]}
        variant, = packet["evidence"]["variant_rows"]
        assert variant["Pivot6"] == "exact-one" and variant["Count"] == 3
        assert variant["ProviderMetadata"] == {"variant": True, "examples": ["fixture", None]}
    else:
        receipt = artifact_state["autoruns_focused_workflows"][use_case]
        assert packet["evidence"]["ProviderMetadata"] == {"sites": ["synthetic"], "enabled": False}
        assert packet["evidence"]["Total"] == 3 and packet["ref"] == "1"
    assert receipt["flagged_item_count"] == 1 and receipt["flagged_items_dir"] == str(store)
    assert "ProviderMetadata" not in json.dumps(state)

    calls, replies = provider
    replies.append(reply())
    assert run(store, "--item", packet["item_id"], "--question", "Assess this saved startup group.") == 0
    assessment = json.loads(capsys.readouterr().out)
    [assessed] = assessment["results"]
    [(model, replay_request)] = calls
    assert assessed["item_id"] == packet["item_id"] and assessed["assessment"]["priority"] == "high"
    assert model == "fixture-reasoning" and replay_request.metadata["stage"] == "assessment"
    replayed = json.loads(replay_request.prompt.split("Saved item:\n", 1)[1])
    assert replayed["evidence"] == packet["evidence"] and replayed["scope"] == packet["scope"]


@pytest.mark.parametrize("mismatch", ["missing_item", "different_hunt", "different_org", "retained"])
def test_rmm_advisory_requires_current_bound_group(tmp_path, monkeypatch, mismatch):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    original = live.review_rmm_metadata_streaming

    def corrupt_association(state, items, **kwargs):
        if mismatch == "different_org":
            kwargs["org_id"] = "org.other"
        if mismatch == "different_hunt":
            state = {**state, "hunt_id": "H.other"}
        if mismatch == "missing_item":
            for artifact in state["artifacts"].values():
                for pending in artifact.get("pending_reviews", []):
                    pending.pop("flagged_item_id", None)
        original(state, [] if mismatch in ("missing_item", "retained") else items, **kwargs)

    runner = Mock()

    def advise(task, **kwargs):
        row, = csv.DictReader(io.StringIO(task.prompt.rsplit("CSV:\n", 1)[1]))
        recommendation = f"RECOMMENDATION\t{row['ReviewId']}\tnotable\tlow\thigh\ttrue\tCheck owner.\nEND"
        return Mock(status="succeeded", output=recommendation, usage={})

    runner.run.side_effect = advise
    monkeypatch.setattr(live, "review_rmm_metadata_streaming", corrupt_association)
    monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
    root = tmp_path / "H.fixture"
    result = live.analyze_live_hunt(
        RmmApi(), investigation_id="IR1", hunt_row={"hunt_id": root.name, "state": "FINISHED"},
        request=request(UPSTREAM_AUTORUNS_ARTIFACT), hunt_root=root, use_case="autoruns-rmm",
        question="Assess this RMM group.", autoruns_ai_review_enabled=True,
        finding_consolidation_spec=_test_execution(), synthesis_mode="none",
    )
    state = live.load_state(Path(result["state_file"]), investigation_id="IR1", hunt_id=root.name,
                            group="", hunt_state="FINISHED")
    advisory = state["artifacts"][UPSTREAM_AUTORUNS_ARTIFACT]["rmm_ai_review"]
    if mismatch == "retained":
        assert "error" not in advisory and advisory["flagged_item_count"] == 1
        runner.run.assert_called_once()
    else:
        assert "RMM advisory" in advisory["error"] and advisory["flagged_item_count"] == 0
        runner.run.assert_not_called()
    original_item, = flagged_items.list_items(root / "analysis" / "flagged-items")
    assert original_item["scope"]["hunt_id"] == root.name and original_item["scope"]["org_id"] == "org.fixture"


@pytest.mark.parametrize("outcome", ["retained", "missing_packet", "closed_by_operator"])
def test_cold_nonfocused_runs_preserve_only_pending_rmm_items(tmp_path, monkeypatch, outcome):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    calls = []
    question = "Assess these groups."

    def advise(task, **kwargs):
        assert f"Operator question:\n{question}\n" in task.prompt
        row, = csv.DictReader(io.StringIO(task.prompt.rsplit("CSV:\n", 1)[1]))
        ref = row["ReviewId"]
        calls.append(ref)
        output = f"RECOMMENDATION\t{ref}\tnotable\tlow\thigh\ttrue\tCheck owner.\nEND"
        return Mock(status="succeeded", output=output, usage={})

    runner = Mock()
    runner.run.side_effect = advise
    monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
    root = tmp_path / "H.cold"
    args = dict(investigation_id="IR1", hunt_row={"hunt_id": root.name, "state": "FINISHED"}, hunt_root=root,
                question=question, autoruns_ai_review_enabled=True,
                finding_consolidation_spec=_test_execution(), synthesis_mode="none")
    first = live.analyze_live_hunt(RmmApi(), request=request(UPSTREAM_AUTORUNS_ARTIFACT),
                                   use_case="autoruns-rmm", **args)
    first_manifest = json.loads(Path(first["review_items_file"]).read_text())
    native, = first_manifest["review_items"]
    item_id, review_id = native["review_state"]["flagged_item_id"], native["review_id"]
    assert calls == [review_id] and item_id == native["flagged_item_id"]
    decisions = None
    if outcome == "missing_packet":
        (root / "analysis" / "flagged-items" / f"{item_id}.json").unlink()
    if outcome == "closed_by_operator":
        decisions = tmp_path / "resolved.json"
        decisions.write_text(json.dumps({"reviews": [{
            **native["decision_template"], "complete": True, "reason": "Approved inventory.",
            "disposition": "expected", "hijack_risk_reviewed": True, "variant_risk_reviewed": True,
        }]}))

    class EmptyApi(RmmApi):
        def query(self, vql, env=None, **kwargs):
            return [{"RowCount": 0}] if "count() AS RowCount" in vql else []

    question = args["question"] = "Which retained groups still need confirmation?"
    for _ in range(2):
        calls.clear()
        resumed = live.analyze_live_hunt(EmptyApi(), request=request("Windows.System.Pslist"),
                                         decisions_path=decisions, **args)
        decisions = None
        assert resumed["review_item_count"] == 0
        # Independently reload using the persisted checkpoint and its pinned manifest.
        state = live.load_state(Path(resumed["state_file"]), investigation_id="IR1", hunt_id=root.name,
                                group="", hunt_state="FINISHED")
        artifact = state["artifacts"][UPSTREAM_AUTORUNS_ARTIFACT]
        if outcome == "closed_by_operator":
            assert calls == [] and artifact["pending_reviews"] == []
            assert review_id in artifact["completed_review_ids"]
            assert not resumed["review_items_file"]
        else:
            assert [review["flagged_item_id"] for review in artifact["pending_reviews"]] == [item_id]
            manifest = json.loads(Path(resumed["review_items_file"]).read_text())
            assert manifest["review_items"] == [] and len(manifest["retained_review_states"]) == 1
            if outcome == "retained":
                assert calls == [review_id] and "error" not in artifact["rmm_ai_review"]
            else:
                assert not calls and artifact["rmm_ai_review"]["error"]
