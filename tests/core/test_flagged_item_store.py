"""Durability and identity of native evidence saved for selected-item reasoning."""

import json
import re
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from threading import Barrier

import pytest

from vraptor.analyze import flagged_items


@pytest.fixture
def item():
    return {
        "scope": {"flow_id": "F.synthetic", "artifact": "Windows.Sysinternals.Autoruns"},
        "ref": "S0001-R7",
        "kind": "SUSPICIOUS",
        "notes": "Unknown startup path.",
        "question": "Which service warrants review?",
        "evidence": {
            "ImagePath": "C:/Windows/тест/driver.exe",
            "Signed": False,
            "Count": 0,
            "Match": None,
            "Details": [{"samples": [2.5, 2, "2", ""], "lines": "a\nb\t\"c\""}],
        },
    }


def test_full_flagged_item_is_durable_and_listing_keeps_evidence_out(tmp_path, item):
    directory = tmp_path / "flagged-items"
    item_id = flagged_items.save_item(directory, **item)
    assert re.fullmatch(r"[0-9a-f]{64}", item_id)
    expected = {"schema_version": 1, "item_id": item_id, **item}
    encoded = json.dumps(expected, sort_keys=True)
    path = directory / f"{item_id}.json"
    assert json.dumps(json.loads(path.read_text()), sort_keys=True) == encoded
    assert json.dumps(flagged_items.load_item(directory, item_id), sort_keys=True) == encoded
    summary, = flagged_items.list_items(directory)
    assert summary["item_id"] == item_id
    assert summary["kind"] == "SUSPICIOUS"
    assert summary["ref"] == item["ref"]
    assert summary["scope"]["flow_id"] == "F.synthetic"
    assert summary["notes"] == item["notes"]
    assert summary["question"] == item["question"]
    assert "evidence" not in summary

    first_stat = path.stat()
    reordered = {**item, "evidence": dict(reversed(item["evidence"].items()))}
    assert flagged_items.save_item(directory, **reordered) == item_id
    second_stat = path.stat()
    assert (first_stat.st_ino, first_stat.st_mtime_ns) == (second_stat.st_ino, second_stat.st_mtime_ns)


@pytest.mark.parametrize("change", [
    {"scope": {"flow_id": "F.other", "artifact": "Windows.Sysinternals.Autoruns"}},
    {"ref": "S0001-R8"},
    {"kind": "POTENTIAL_GOLDEN"},
    {"notes": "Stable vendor startup entry."},
    {"question": "Which startup entries changed?"},
    {"evidence": {"ImagePath": None}},
])
def test_distinct_selections_cannot_overwrite_prior_items(tmp_path, item, change):
    directory = tmp_path / "flagged-items"
    original = flagged_items.save_item(directory, **item)
    revised = flagged_items.save_item(directory, **{**item, **change})
    assert original != revised
    assert {entry["item_id"] for entry in flagged_items.list_items(directory)} == {original, revised}
    for key, value in change.items():
        assert flagged_items.load_item(directory, original)[key] == item[key]
        assert flagged_items.load_item(directory, revised)[key] == value


@pytest.fixture
def stack_versions(tmp_path):
    base = {
        "scope": {"workflow": "generic-stack", "hunt_id": "H.stack", "accounting_id": "fixture"},
        "ref": "7", "kind": "SUSPICIOUS", "notes": "Unexpected command.", "question": "Which group?",
        "evidence": {
            "aggregate": {"Pivot1": "fixture", "HostCount": 1, "Count": 3},
            "group": {"values": ["fixture"], "host_count": 1}, "source_rows": [],
            "impacted_machines": [], "rows_exhaustive": False,
        },
    }
    base_id = flagged_items.save_item(tmp_path, **base)
    enriched = deepcopy(base)
    enriched["scope"]["triage_item_id"] = base_id
    enriched["evidence"]["source_rows"].append({"ClientId": "C.example", "Fields": [0, False]})
    enriched["evidence"]["group"]["host_count"] = 2
    return base_id, base, enriched


def test_list_prefers_enriched_stack_and_retains_distinct_versions(tmp_path, stack_versions):
    base_id, base, enriched = stack_versions
    assert [item["item_id"] for item in flagged_items.list_items(tmp_path)] == [base_id]
    first = flagged_items.save_item(tmp_path, **enriched)
    assert flagged_items.save_item(tmp_path, **enriched) == first
    assert [item["item_id"] for item in flagged_items.list_items(tmp_path)] == [first]
    enriched["evidence"]["source_rows"].append({"ClientId": "C.other"})
    second = flagged_items.save_item(tmp_path, **enriched)
    assert [item["item_id"] for item in flagged_items.list_items(tmp_path)] == sorted([first, second])
    assert flagged_items.load_item(tmp_path, base_id)["evidence"] == base["evidence"]
    assert len(flagged_items.load_item(tmp_path, first)["evidence"]["source_rows"]) == 1
    assert flagged_items.load_item(tmp_path, second)["evidence"] == enriched["evidence"]
    (tmp_path / f"{base_id}.json").unlink()
    assert [item["item_id"] for item in flagged_items.list_items(tmp_path)] == sorted([first, second])


@pytest.mark.parametrize(("path", "value"), [
    (("scope", "triage_item_id"), "f" * 64),
    (("scope", "triage_item_id"), ["invalid"]),
    (("scope", "hunt_id"), "H.other"),
    (("scope", "workflow"), "snapshot"),
    (("scope", "accounting_id"), "different-group"),
    (("ref",), "8"), (("kind",), "POTENTIAL_GOLDEN"), (("notes",), "Other flag."),
    (("question",), "A different question?"), (("evidence", "group", "values"), ["other"]),
    (("evidence", "aggregate", "HostCount"), True),
])
def test_unrelated_stack_link_cannot_hide_aggregate(tmp_path, stack_versions, path, value):
    base_id, _, enriched = stack_versions
    target = enriched
    for field in path[:-1]:
        target = target[field]
    target[path[-1]] = value
    child = flagged_items.save_item(tmp_path, **enriched)
    assert [item["item_id"] for item in flagged_items.list_items(tmp_path)] == sorted([base_id, child])


def test_parallel_publication_is_idempotent_and_immediately_readable(tmp_path, item):
    directory = tmp_path / "flagged-items"
    barrier = Barrier(8, timeout=15)

    def publish(_):
        barrier.wait()
        saved = flagged_items.save_item(directory, **item)
        assert flagged_items.load_item(directory, saved)["evidence"] == item["evidence"]
        return saved

    with ThreadPoolExecutor(max_workers=8) as executor:
        ids = set(executor.map(publish, range(8)))
    assert len(ids) == 1
    assert {path.name for path in directory.iterdir()} == {f"{item_id}.json" for item_id in ids}


def test_interrupted_write_cannot_publish_a_partial_item(tmp_path, item, monkeypatch):
    directory = tmp_path / "flagged-items"

    def simulated_disk_failure(_):
        raise OSError("synthetic sync failure")

    with monkeypatch.context() as patch:
        patch.setattr(flagged_items.os, "fsync", simulated_disk_failure)
        with pytest.raises(OSError, match="synthetic sync failure"):
            flagged_items.save_item(directory, **item)
    assert list(directory.iterdir()) == []
    saved = flagged_items.save_item(directory, **item)
    assert flagged_items.load_item(directory, saved)["evidence"] == item["evidence"]


@pytest.mark.parametrize("evidence", [{"value": float("nan")}, {"value": (1, 2)}, {1: "numeric key"}])
def test_source_values_are_never_silently_coerced(tmp_path, item, evidence):
    directory = tmp_path / "flagged-items"
    with pytest.raises((TypeError, ValueError)):
        flagged_items.save_item(directory, **{**item, "evidence": evidence})
    assert list(flagged_items.list_items(directory)) == []


@pytest.mark.parametrize("damage", ["truncated", "replaced_value", "duplicate_key"])
def test_corrupt_object_is_rejected_and_cannot_be_overwritten(tmp_path, item, damage):
    directory = tmp_path / "flagged-items"
    saved = flagged_items.save_item(directory, **item)
    path = directory / f"{saved}.json"
    if damage == "truncated":
        corrupt = '{"evidence":'
    elif damage == "replaced_value":
        altered = json.loads(path.read_text())
        altered["evidence"]["Signed"] = True
        corrupt = json.dumps(altered)
    else:
        corrupt = path.read_text().replace("{", '{"kind":"POTENTIAL_GOLDEN",', 1)
    path.write_text(corrupt)
    with pytest.raises((ValueError, OSError, RuntimeError)):
        flagged_items.load_item(directory, saved)
    with pytest.raises((ValueError, OSError, RuntimeError)):
        flagged_items.save_item(directory, **item)
    assert path.read_text() == corrupt


def test_read_cannot_escape_through_selector_or_symlink(tmp_path, item):
    directory = tmp_path / "flagged-items"
    assert list(flagged_items.list_items(directory)) == []
    assert not directory.exists()
    saved = flagged_items.save_item(directory, **item)
    path = directory / f"{saved}.json"
    original = path.read_bytes()
    outside = tmp_path / "outside.json"
    path.rename(outside)
    for selector in ("../outside", str(outside)):
        with pytest.raises(ValueError):
            flagged_items.load_item(directory, selector)
    path.symlink_to(outside)
    with pytest.raises((ValueError, OSError, RuntimeError)):
        flagged_items.load_item(directory, saved)
    with pytest.raises((ValueError, OSError, RuntimeError)):
        flagged_items.save_item(directory, **item)
    assert path.is_symlink()
    assert outside.read_bytes() == original


def test_symlink_directory_cannot_redirect_saved_evidence(tmp_path, item):
    outside = tmp_path / "unrelated"
    outside.mkdir()
    directory = tmp_path / "flagged-items"
    directory.symlink_to(outside, target_is_directory=True)
    with pytest.raises((ValueError, OSError, RuntimeError)):
        flagged_items.save_item(directory, **item)
    assert list(outside.iterdir()) == []


def test_new_item_and_directory_are_private_under_permissive_umask(tmp_path, item):
    directory = tmp_path / "flagged-items"
    subprocess.run(
        [sys.executable, "-c",
         "import json, sys\nfrom pathlib import Path\nfrom vraptor.analyze.flagged_items import save_item\n"
         "save_item(Path(sys.argv[1]), **json.load(sys.stdin))", str(directory)],
        input=json.dumps(item), text=True, check=True, umask=0,
        cwd=Path(flagged_items.__file__).resolve().parents[2],
    )
    path, = directory.glob("*.json")
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
