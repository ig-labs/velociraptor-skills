"""Import an offline snapshot triage response without rerunning detection or assessment."""

import json
import shutil

import pytest

from test_hunt_workflow import write_snapshot_v3
from test_reassess_flagged_items import provider as provider, reply
from vraptor import cli, settings
from vraptor.analyze import flagged_items
from vraptor.api import VeloApiClient
from vraptor.autoruns import HASH_KEY_GUIDANCE, SIGNER_GUIDANCE
from vraptor.hunt import snapshot_flags


@pytest.fixture
def capture(tmp_path):
    rows = [
        {"ClientId": "C.one", "FlowId": "F.original", "Text": "ordinary\nrow"},
        {"ClientId": "C.one", "FlowId": "F.original", "Text": "selected,\nand quoted",
         "Extra": {"empty": [], "numbers": [1, 2]}, "Unused": ""},
    ]
    path = write_snapshot_v3(tmp_path / "H.test" / "snapshots" / "capture", hunt_id="H.test",
                             artifact="DetectRaptor.Windows.Example", rows=rows)
    manifest = json.loads(path.read_text())
    artifact, = manifest["artifacts"]
    chunk, = artifact["chunks"]
    return path, artifact, chunk, rows[-1]


def arguments(capture):
    path, artifact, chunk, _ = capture
    return dict(manifest_path=path, artifact=artifact["label"], chunk_hash=chunk["hash"], chunk_path=None,
                response="SUSPICIOUS\t2\tMessage contains a line break.\nEND", question="Which events stand out?")


def test_offline_cli_writes_only_full_flagged_csv_record(capture, tmp_path, monkeypatch, capsys):
    path, artifact, chunk, row = capture
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(settings, "resolve", lambda *a, **kw: pytest.fail("unexpected operational connection setup"))
    flags = tmp_path / "triage.txt"
    args = arguments(capture)
    flags.write_text(args["response"])
    assert cli.main(["hunt", "save-flags", "--snapshot", str(path), "--artifact", artifact["label"],
                     "--chunk", chunk["hash"], "--flags", str(flags), "--question", args["question"]]) == 0
    receipt = json.loads(capsys.readouterr().out)
    directory = tmp_path / "H.test" / "analysis" / "flagged-items"
    assert receipt["flagged_item_count"] == 1 and receipt["flagged_items_dir"] == str(directory)
    item, = receipt["items"]
    saved = flagged_items.load_item(directory, item["item_id"])
    assert saved["evidence"] == row
    assert saved["kind"] == "SUSPICIOUS" and saved["question"] == args["question"]
    assert saved["scope"]["chunk_record_number"] == 2
    assert saved["scope"]["flow_id"] == "F.original" and saved["scope"]["hunt_id"] == "H.test"
    assert saved["scope"]["chunk_sha256"] == chunk["hash"]
    assert snapshot_flags.save_flags(**args) == receipt
    assert cli.main(["reassess", "--from", str(directory), "--list", "--format", "json"]) == 0
    listed, = json.loads(capsys.readouterr().out)["items"]
    assert listed["item_id"] == item["item_id"]



@pytest.mark.parametrize("defect", ["later_unknown", "wrong_golden", "bad_hash", "wrong_rows", "escape"])
def test_invalid_handoff_never_saves_partial_items(capture, tmp_path, defect):
    path, artifact, chunk, _ = capture
    args = arguments(capture)
    source = path.parent / artifact["chunk_root"] / chunk["path"]
    if defect == "later_unknown":
        args["response"] = "SUSPICIOUS\t2\tSelected row\nSUSPICIOUS\t7\tUnknown row\nEND"
    elif defect == "wrong_golden":
        args["response"] = "POTENTIAL_GOLDEN\t2\tKnown fixture\nEND"
    elif defect == "bad_hash":
        source.write_bytes(source.read_bytes() + b" ")
    else:
        manifest = json.loads(path.read_text())
        item = manifest["artifacts"][0]["chunks"][0]
        if defect == "wrong_rows":
            item["rows"] = 3
        else:
            external = tmp_path / "outside.csv"
            source.rename(external)
            item["path"] = str(external)
        path.write_text(json.dumps(manifest))
    with pytest.raises((ValueError, RuntimeError)):
        snapshot_flags.save_flags(**args)
    assert not (tmp_path / "H.test" / "analysis").exists()


def test_detached_snapshot_explicit_output_and_distinct_chunk_identity(capture, tmp_path):
    path, artifact, chunk, _ = capture
    detached = tmp_path / "exported"
    shutil.copytree(path.parent, detached)
    path = detached / path.name
    args = {**arguments(capture), "manifest_path": path}
    with pytest.raises(ValueError, match="detached"):
        snapshot_flags.save_flags(**args)
    with pytest.raises(ValueError, match="outside"):
        snapshot_flags.save_flags(**args, output_dir=detached / "flagged-items")
    directory = tmp_path / "private" / "flagged-items"
    manifest = json.loads(path.read_text())
    same = {**chunk, "path": "duplicate.csv"}
    manifest["artifacts"][0]["chunks"].append(same)
    path.write_text(json.dumps(manifest))
    chunk_root = detached / artifact["chunk_root"]
    shutil.copyfile(chunk_root / chunk["path"], chunk_root / same["path"])
    with pytest.raises(ValueError, match="Ambiguous"):
        snapshot_flags.save_flags(**args, output_dir=directory)
    args["chunk_path"] = str((chunk_root / same["path"]).relative_to(detached))
    result = snapshot_flags.save_flags(**args, output_dir=directory)
    saved = flagged_items.load_item(directory, result["items"][0]["item_id"])
    assert saved["scope"]["chunk_path"] == args["chunk_path"]


@pytest.mark.parametrize("artifact", [
    "Windows.Sysinternals.Autoruns",
    "Windows.Sysinternals.Autoruns/Entries",
    "Windows.Sysinternals.Autoruns[baseline]",
])
def test_snapshot_autoruns_keeps_golden_separate(tmp_path, artifact):
    path = write_snapshot_v3(tmp_path / "H.local" / "snapshots" / "fixture", hunt_id="H.local",
                             artifact=artifact, rows=[{"ImagePath": "/fixture/app", "Entry": "Example"}])
    chunk_hash = json.loads(path.read_text())["artifacts"][0]["chunks"][0]["hash"]
    result = snapshot_flags.save_flags(manifest_path=path, artifact=artifact, chunk_hash=chunk_hash, chunk_path=None,
                                       response="POTENTIAL_GOLDEN\t1\tExpected startup path.\nEND",
                                       question="Review startup entries")
    item, = result["items"]
    assert item["kind"] == "POTENTIAL_GOLDEN"
    assert flagged_items.load_item(tmp_path / "H.local" / "analysis" / "flagged-items", item["item_id"])["evidence"] == {
        "ImagePath": "/fixture/app", "Entry": "Example",
    }


@pytest.mark.parametrize(("name", "label", "autoruns"), [
    ("Windows.Sysinternals.Autoruns/Entries", "Selected logon entries", True),
    ("Windows.Sysinternals.Autoruns[baseline]", "Windows.Sysinternals.Autoruns[baseline]", True),
    ("Example.Rows", "Windows.Sysinternals.Autoruns", False),
])
def test_selected_snapshot_item_replays_with_native_artifact_identity(
    name, label, autoruns, tmp_path, monkeypatch, provider, capsys,
):
    def unexpected_connection(*args, **kwargs):
        pytest.fail("Offline replay tried to set up a Velociraptor connection")

    monkeypatch.setattr(VeloApiClient, "__init__", unexpected_connection)
    evidence = {"Signer": "", "HashKey": "a" * 40, "Extra": {"values": [None, False, 7]}}
    path = write_snapshot_v3(tmp_path / "H.local" / "snapshots" / "fixture", hunt_id="H.local",
                             artifact=name, rows=[{**evidence, "HashKey": "other-row"}, evidence])
    manifest = json.loads(path.read_text())
    artifact, = manifest["artifacts"]
    artifact["label"] = label
    path.write_text(json.dumps(manifest))
    chunk, = artifact["chunks"]
    flags = tmp_path / "triage.txt"
    flags.write_text("SUSPICIOUS\t1\tFirst marker.\nSUSPICIOUS\t2\tSecond marker.\nEND")
    assert cli.main(["hunt", "save-flags", "--snapshot", str(path), "--artifact", label,
                     "--chunk", chunk["hash"], "--flags", str(flags), "--question", "Review these entries."]) == 0
    receipt = json.loads(capsys.readouterr().out)
    first, selected = receipt["items"]
    directory = tmp_path / "H.local" / "analysis" / "flagged-items"
    assert all((directory / f"{item['item_id']}.json").is_file() for item in receipt["items"])
    calls, replies = provider
    assert not calls
    path.parent.rename(path.parent.with_name("offline-capture"))
    replies.append(reply())
    assert cli.main(["reassess", "--from", str(directory), "--item", selected["item_id"],
                     "--question", "Which evidence sets the priority?", "--format", "json"]) == 0
    assessment = json.loads(capsys.readouterr().out)
    result, = assessment["results"]
    assert result["item_id"] == selected["item_id"] and result["assessment"]["priority"] == "high"
    (model, request), = calls
    assert model == "fixture-reasoning" and request.metadata["stage"] == "assessment"
    instructions, item = request.prompt.split("\nSaved item:\n")
    assert (SIGNER_GUIDANCE in instructions) == autoruns
    assert (HASH_KEY_GUIDANCE in instructions) == autoruns
    saved = json.loads(item)
    assert saved["evidence"] == evidence
    assert saved["scope"]["artifact"] == label and saved["scope"].get("artifact_name", label) == name
    assert first["item_id"] not in request.prompt and "other-row" not in request.prompt


def test_end_only_does_not_write(capture, tmp_path):
    args = {**arguments(capture), "response": "END"}
    assert snapshot_flags.save_flags(**args)["items"] == []
    assert not (tmp_path / "H.test" / "analysis").exists()
