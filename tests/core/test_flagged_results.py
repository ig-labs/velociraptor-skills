"""Offline access to exact attributed triage flags and their scan boundaries."""

import json

import pytest

from vraptor import cli, settings
from vraptor.analyze import flagged_items, model_options
from vraptor.api import VeloApiClient


@pytest.fixture
def query(monkeypatch, tmp_path, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("Local flag inspection cannot need settings, API or model credentials")

    monkeypatch.setattr(VeloApiClient, "__init__", forbidden)
    monkeypatch.setattr(model_options, "resolve", forbidden)
    monkeypatch.setattr(settings, "resolve", forbidden)

    def invoke(*args, status=0):
        before = {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*")}
        code = cli.main(["analysis-results", "--case-root", str(tmp_path), "--id", "case",
                         "--flagged", "--client", "C.1", "--format", "json", *args])
        captured = capsys.readouterr()
        assert code == status, captured
        assert before == {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*")}
        return json.loads(captured.out if code != 1 else captured.err)

    return invoke


def store(root, hunt):
    return root / "case" / "hunts" / hunt / "analysis" / "flagged-items"


def seed(root, hunt="H.one", *, client="C.1", ref="S0001-R1", payload=None, **scope):
    return flagged_items.save_item(
        store(root, hunt), scope={"scope_type": "hunt", "hunt_id": hunt, "artifact": "Example.Rows",
                                  "client_id": client, "flow_id": "F.source", "org_id": "root", **scope},
        ref=ref, question="Review.", kind="SUSPICIOUS", notes="C.1 is mentioned in every note.",
        evidence=payload or {"Count": 0, "Signed": False, "Data": [None, 2.5]},
    )


def test_exact_client_paged_across_hunts_without_any_checkpoint(tmp_path, query):
    first = seed(tmp_path)
    second = seed(tmp_path, "H.two")
    seed(tmp_path, client="C.10", payload={"ClientId": "C.1", "Private": "unrelated"})
    seed(tmp_path, client="", payload={"ClientId": "C.1"})
    args = ["--hunt", "H.one", "--hunt-id", "H.two", "--limit", "1"]
    payload = query(*args)
    assert payload["matching_items"] == 2
    assert payload["returned_items"] == payload["undisplayed_items"] == payload["next_offset"] == 1
    assert payload["coverage"][0]["verified"] == 3
    assert payload["coverage"][0]["unattributed"] == 1
    assert "unrelated" not in str(payload)
    item, = payload["items"]
    assert item["item_id"] == first and item["ref"] == "S0001-R1"
    assert item["scope"]["flow_id"] == "F.source" and item["scope"]["org_id"] == "root"
    assert item["evidence"] == {"Count": 0, "Signed": False, "Data": [None, 2.5]}
    page = query(*args, "--offset", "1")
    assert page["items"][0]["item_id"] == second and page["next_offset"] is None
    assert page["coverage"] == payload["coverage"]


def test_exact_filters_bounded_fields_and_group_attribution(tmp_path, query):
    scope = dict(workflow="generic-stack", client="", accounting_id="group1")
    seed(tmp_path, payload={"impacted_machines": [{"client_id": "C.1"}, {"client_id": "C.2"}]}, **scope)
    seed(tmp_path, payload={"impacted_machines": [], "source_rows": [{"client_id": "C.1"}]}, **scope)
    selected = seed(tmp_path, ref="S0003-R11", payload={"data": "😀" * 3000})
    result = query("--hunt", "H.one", "--artifact", "Example.Rows", "--reference", "S0003-R11",
                   "--item-id", selected)
    item, = result["items"]
    assert item["truncated_fields"] == ["evidence"] and len(item["evidence"]["_preview"]) == 1000
    assert query("--hunt", "H.one", "--artifact", "Example")["matching_items"] == 0
    group, = query("--hunt", "H.one", "--reference", "S0001-R1")["items"]
    assert group["attribution"] == "stack_member"
    assert group["evidence"] == {"impacted_machines": [{"client_id": "C.1"}]}


def test_missing_invalid_and_cross_case_flags_are_explicit(tmp_path, query):
    seed(tmp_path, investigation_id="other", payload={"note": "foreign"})
    changed = seed(tmp_path, ref="bad")
    path = store(tmp_path, "H.one") / f"{changed}.json"
    path.write_text(path.read_text().replace("bad", "corrupt"))
    valid = seed(tmp_path)
    (path.parent / ("0" * 64 + ".json")).symlink_to(path.parent / f"{valid}.json")
    result = query("--hunt", "H.one", "--hunt", "H.absent", status=2)
    assert result["matching_items"] == 1 and result["coverage"][0]["invalid"] == 3
    assert result["coverage"][1]["status"] == "missing_store"
    assert "foreign" not in str(result) and "corrupt" not in str(result)


@pytest.mark.parametrize("options", [
    ["--hunt", "../other"], ["--hunt", "H.one", "--hunt", "H.one"], ["--request-id", "req"],
    ["--hunt", "H.one", "--item-id", "abc"], ["--hunt", "H.one", "--candidate", "A1"],
    ["--hunt", "H.one", "--offset", "-1"], ["--hunt", "H.one", "--limit", "201"],
    ["--hunt", "H.one", "--client-id", "C.*"],
])
def test_invalid_or_conflicting_options_fail(query, options):
    assert query(*options, status=1)["status"] == "error"


def test_redirected_hunt_root_fails(query, tmp_path):
    directory = store(tmp_path, "H.one")
    directory.parent.parent.parent.mkdir(parents=True)
    other = tmp_path / "foreign"
    other.mkdir()
    directory.parent.parent.symlink_to(other, target_is_directory=True)
    assert "Redirected" in query("--hunt", "H.one", status=1)["message"]


def test_ordinary_hunt_candidates_never_silently_ignore_client(tmp_path, capsys):
    from vraptor.analyze import saved, synthesis

    directory = store(tmp_path, "H.one").parent
    directory.mkdir(parents=True)
    path = directory / "hunt-analysis-state.json"
    candidate = {"status": "complete", "limitations": [], "question": "Review.", "findings": [
        {"id": "A1", "evidence": [{"source": {"client_id": "C.1"}, "ref": "S0001-R1"}]},
        {"id": "A2", "evidence": [{"source": {"client_id": "C.2"}, "ref": "S0001-R2"}]},
    ]}
    path.write_text(json.dumps({"checkpoint": {
        "accepted_result": candidate, "accepted_fingerprint": synthesis.fingerprint(candidate),
    }}))
    for selection in (["--hunt", "H.one", "--case-root", str(tmp_path), "--id", "case"],
                      ["--checkpoint", str(path)]):
        with pytest.raises(SystemExit):
            saved.main([*selection, "--client", "C.1"], results_only=True)
        message = capsys.readouterr().err
        assert "--host C.ID" in message and "--flagged --client C.ID" in message
        assert saved.main([*selection, "--host", "C.1"], results_only=True) == 0
        assert [f["id"] for f in json.loads(capsys.readouterr().out)["findings"]] == ["A1"]


def test_changed_inventory_blocks_complete_scan(tmp_path, capsys, monkeypatch):
    seed(tmp_path)
    original = flagged_items.load_item

    def during_update(*args):
        seed(tmp_path, ref="S0001-R2")
        return original(*args)

    monkeypatch.setattr(flagged_items, "load_item", during_update)
    assert cli.main(["analysis-results", "--case-root", str(tmp_path), "--id", "case", "--hunt", "H.one",
                     "--flagged", "--client", "C.1", "--format", "json"]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["coverage"][0]["status"] == "inventory_changed"
    assert payload["matching_items"] == 1


def test_flagged_text_displays_coverage_and_stable_references(tmp_path, capsys):
    item = seed(tmp_path)
    assert cli.main(["analysis-results", "--id", "case", "--case-root", str(tmp_path), "--hunt", "H.one",
                     "--flagged", "--client", "C.1"]) == 0
    text = capsys.readouterr().out
    assert "1/1 verified" in text and item in text and "S0001-R1" in text
