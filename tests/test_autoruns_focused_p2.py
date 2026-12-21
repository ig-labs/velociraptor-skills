"""Synthetic provider replay of focused Autoruns review and source selection."""

import csv
from dataclasses import replace
from functools import partial
import io
import json
from pathlib import Path
import re
from unittest.mock import Mock

import pytest

from tests.test_autoruns_ai_review import _test_execution
from tests.test_live_hunt_analysis import FakeAutorunsUseCaseApi, UPSTREAM_AUTORUNS_ARTIFACT, request
from vraptor.agent.config import RouteSet
from vraptor.analyze import prompt_debug, recovery, triage_mode
from vraptor.autoruns import ai_review
from vraptor.hunt import live


def _input_rows(prompt):
    return list(csv.DictReader(io.StringIO(prompt.rsplit("CSV:\n", 1)[1])))


@pytest.mark.parametrize(("use_case", "image", "invalid_t1"), [
    ("autoruns-lolbin", r"c:\windows\system32\cmd.exe", "SUSPICIOUS\t2\thigh\tLegacy severity"),
    ("autoruns-unverified", r"c:\users\public\updater.exe", "POTENTIAL_GOLDEN\t2\tBaseline"),
])
def test_focused_streaming_replay_preserves_p0_identity_and_rejects_invalid_flags(
    monkeypatch, tmp_path, use_case, image, invalid_t1,
):
    ordinary = {"ImagePath": image, "Signer": "", "ExampleCategory": "Logon",
                "LaunchString": image, "Total": 11}
    selected = dict(ordinary, LaunchString=image + r" c:\users\public\staged.cmd", Total=2)
    outputs = {}
    for mode in (triage_mode.LEGACY, triage_mode.P2):
        monkeypatch.setenv(triage_mode.ENV_KEY, mode)
        calls = []

        def respond(task, **kwargs):
            stage = task.metadata["stage"]
            calls.append((stage, task.metadata["analysis_routing"]["route"]))
            rows = _input_rows(task.prompt)
            if stage == "autoruns-assessment":
                assert [(r["RowId"], r["ImagePath"], r["LaunchString"], r["TriageNotes"]) for r in rows] == [
                    ("2", image, selected["LaunchString"], "Writable script target"),
                ]
                output = "ASSESSMENT\t2\treportable\thigh\tReview the staged script."
            else:
                assert [(r["RowId"], r["LaunchString"]) for r in rows] == [
                    ("1", image), ("2", selected["LaunchString"]),
                ]
                if mode == triage_mode.LEGACY:
                    output = "SUSPICIOUS\t2\tmedium\tWritable script target"
                else:
                    assert "SUSPICIOUS<TAB>ref<TAB>notes" in task.prompt
                    assert "POTENTIAL_GOLDEN" not in task.prompt
                    assert "<TAB>severity" not in task.prompt
                    output = invalid_t1 if len(calls) == 1 else "SUSPICIOUS\t2\tWritable script target"
            return Mock(status="succeeded", usage={}, output=output + "\nEND")

        runner = Mock()
        runner.run.side_effect = respond
        monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
        outputs[mode] = ai_review.classify_streaming_rows(
            iter([ordinary, selected]), workdir=tmp_path, execution=_test_execution(), review_mode=use_case,
            stage="autoruns-focused-review", prompt_builder=partial(ai_review._focused_stack_prompt, use_case=use_case),
        )
        expected_calls = ([("autoruns-focused-review", "reasoning")] if mode == triage_mode.LEGACY else
                          [("autoruns-classification", "high-volume")] * 2 + [("autoruns-assessment", "reasoning")])
        assert calls == expected_calls

    baseline, split = outputs[triage_mode.LEGACY], outputs[triage_mode.P2]
    for result in (baseline, split):
        assert result["potential_golden_rows"] == []
        assert [(r["ImagePath"], r["LaunchString"], r["Total"]) for r in result["suspicious_rows"]] == [
            (image, selected["LaunchString"], 2),
        ]
    assert baseline["manifest"]["source_stack_sha256"] == split["manifest"]["source_stack_sha256"]
    assert split["manifest"]["triage_suspicious_count"] == split["manifest"]["assessment_reviewed_count"] == 1
    assert split["suspicious_rows"][0]["Severity"] == "high"


@pytest.mark.parametrize("flagged", [False, True])
def test_focused_hunt_reuses_split_review_after_interrupted_publication(monkeypatch, tmp_path, flagged):
    monkeypatch.delenv(triage_mode.ENV_KEY, raising=False)
    api = FakeAutorunsUseCaseApi()
    root = tmp_path / "H.focused"
    kwargs = dict(investigation_id="fixture", hunt_row={"hunt_id": root.name, "state": "FINISHED"},
                  request=request(UPSTREAM_AUTORUNS_ARTIFACT), hunt_root=root, use_case="autoruns-lolbin",
                  autoruns_ai_review_enabled=True, finding_consolidation_spec=_test_execution(), synthesis_mode="none")
    outputs = (["SUSPICIOUS\t1\tUnexpected startup arguments.\nEND",
                "ASSESSMENT\t1\treportable\thigh\tInvestigate the parent process.\nEND"] if flagged else ["END"])
    runner = Mock()
    runner.run.side_effect = [Mock(status="succeeded", output=text, usage={}) for text in outputs]
    monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
    with monkeypatch.context() as interrupted:
        interrupted.setattr(live, "write_outputs", Mock(side_effect=OSError("publication interrupted")))
        with pytest.raises(OSError, match="publication interrupted"):
            live.analyze_live_hunt(api, **kwargs)
    receipts = list((root / "hunt-part-recovery").rglob("*.json"))
    assert len(receipts) == len(outputs) == runner.run.call_count
    assert all("cmd.exe" not in path.read_text().lower() for path in receipts)
    with prompt_debug.session(root, 0) as capture:
        result = live.analyze_live_hunt(api, **kwargs)
    assert result["result_review_coverage"] == "complete"
    assert not capture.records
    assert runner.run.call_count == len(outputs)
    assert not list((root / "hunt-part-recovery").rglob("*.json"))


def test_focused_split_recovery_rechecks_stage_routes_and_native_evidence(monkeypatch, tmp_path):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    row = {"ImagePath": "test.exe", "Total": 1, "Original": "source-a"}
    saved = []
    seen = []
    calls = []

    def execute(*, prompt, **kwargs):
        if "ASSESSMENT<TAB>RowId" in prompt:
            calls.append("assessment")
            return "ASSESSMENT\t1\tomit\t\tInsufficient evidence.\nEND", {"input_tokens": 3}
        calls.append("triage")
        return "SUSPICIOUS\t1\tUnusual startup.\nEND", {"input_tokens": 5}

    def run(bulk="first", reasoning="second"):
        default = _test_execution()
        routes = {"high-volume": _test_execution(model=bulk), "reasoning": _test_execution(model=reasoning)}
        execution = replace(default, route_set=RouteSet(default, routes, configured=True))
        result = ai_review.classify_streaming_rows(
            [row], workdir=tmp_path, execution=execution, executor=execute, review_mode="autoruns-lolbin",
            stage="autoruns-focused-review", part_checkpoint=recovery.ChunkStore(tmp_path / "parts"),
            on_triage_part=saved.append, cached_triage_parts=saved,
            on_flagged_item=lambda flag, source: seen.append(source["Original"]),
        )
        return result["manifest"]

    assert run()["usage"] == {"input_tokens": 8}
    replay = run()
    assert replay["triage_reused_part_count"] == 1 and replay["usage"] == {}
    assert replay["assessment_omissions"][0]["row_id"] == "1"
    assert run(reasoning="third")["usage"] == {"input_tokens": 3}
    assert run(bulk="fourth", reasoning="third")["usage"] == {"input_tokens": 5}
    row["Original"] = "source-b"
    assert run(bulk="fourth", reasoning="third")["usage"] == {"input_tokens": 8}
    assert seen == ["source-a"] * 4 + ["source-b"]
    assert calls == ["triage", "assessment", "assessment", "triage", "triage", "assessment"]


def test_focused_split_recovery_revalidates_saved_flags_and_excludes_source_prose(monkeypatch, tmp_path):
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    store = recovery.ChunkStore(tmp_path / "parts")
    execute = Mock(side_effect=[
        ("END", {}),
        ("SUSPICIOUS\t1\tCheck test.exe arguments.\nEND", {}),
        ("ASSESSMENT\t1\tomit\t\tNo details for test.exe.\nEND", {}),
    ])

    def run():
        return ai_review.classify_streaming_rows(
            [{"ImagePath": "test.exe", "Total": 1}], workdir=tmp_path, execution=_test_execution(),
            executor=execute, review_mode="autoruns-unverified", stage="autoruns-focused-review",
            part_checkpoint=store,
        )

    run()
    [path] = store.directory.glob("*.json")
    payload = json.loads(path.read_text())
    [entry] = payload["accepted"].values()
    # Even a checksum-valid record must pass the focused grammar.
    entry["result"]["decisions"].append({"kind": "POTENTIAL_GOLDEN", "position": 0, "reason": "Expected."})
    entry["result_sha256"] = recovery.fingerprint(entry["result"])
    path.write_text(json.dumps(payload))
    assert run()["manifest"]["assessment_reviewed_count"] == 1
    assert execute.call_count == 3
    assert all("test.exe" not in receipt.read_text() for receipt in store.directory.glob("*.json"))


class _RmmApi(FakeAutorunsUseCaseApi):
    image = r"c:\program files\anydesk\anydesk.exe"

    def query(self, vql, env=None, **kwargs):
        rows = super().query(vql, env=env, **kwargs)
        for row in rows:
            if "Pivot3" in row:
                expression = next(value for key, value in env.items() if key.startswith("UseCaseRmmRegex"))
                assert re.search(expression, self.image)
                assert not re.search(expression, r"c:\windows\system32\notepad.exe")
                row.update(Pivot2="anydesk.exe", Pivot3=self.image, Pivot4=self.image + " --service")
        return rows


def test_regex_selected_rmm_replays_p0_advisory_and_source_id(monkeypatch, tmp_path):
    recalled = []
    question = "Should we investigate the owner of this service?"
    long_reason = ("The service path and service arguments match a remote management installation. "
                   "They identify the software but do not establish who installed it, which accounts can connect, "
                   "or whether its enrollment is authorized. Confirm the owner and approved enrollment before "
                   "deciding whether to isolate the host.")
    for mode in (triage_mode.LEGACY, triage_mode.P2):
        monkeypatch.setenv(triage_mode.ENV_KEY, mode)
        advised = []

        def respond(task, **kwargs):
            assert (f"Operator question:\n{question}\n" in task.prompt) == (mode == triage_mode.P2)
            assert ("under 240 characters" in task.prompt) == (mode == triage_mode.LEGACY)
            assert task.metadata["stage"] == "autoruns-focused-review"
            assert task.metadata["analysis_routing"]["route"] == "reasoning"
            rows = _input_rows(task.prompt)
            assert [r["ImagePath"] for r in rows] == [_RmmApi.image]
            review_id = rows[0]["ReviewId"]
            advised.append(review_id)
            reason = long_reason if mode == triage_mode.P2 else "Confirm the remote access owner."
            output = f"RECOMMENDATION\t{review_id}\tnotable\tlow\thigh\ttrue\t{reason}\nEND"
            return Mock(status="succeeded", output=output, usage={})

        runner = Mock()
        runner.run.side_effect = respond
        monkeypatch.setattr(ai_review, "_review_runner", lambda **kwargs: runner)
        result = live.analyze_live_hunt(
            _RmmApi(), investigation_id="IR1", hunt_row={"hunt_id": "H.rmm-replay", "state": "FINISHED"},
            request=request(UPSTREAM_AUTORUNS_ARTIFACT), hunt_root=tmp_path / mode / "H.rmm-replay",
            use_case="autoruns-rmm", autoruns_ai_review_enabled=True, finding_consolidation_spec=_test_execution(),
            synthesis_mode="none", question=question,
        )
        [item] = result["review_items"]
        assert advised == [item["review_id"]]
        assert item["ai_review"]["disposition"] == "notable"
        assert item["ai_review"]["severity"] == "low"
        if mode == triage_mode.P2:
            assert len(long_reason) > 240
            assert item["ai_review"]["reason"] == long_reason
            saved = json.loads(Path(result["review_items_file"]).read_text())
            assert saved["review_items"][0]["ai_review"]["reason"] == long_reason
        recalled.append(item["review_id"])
    assert recalled[0] and recalled[0] == recalled[1]
