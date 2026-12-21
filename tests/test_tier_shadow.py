"""Exercise offline clean-batch sampling through the operator CLI."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from vraptor.analyze.flow_runtime import DETECTRAPTOR_EVTX_ARTIFACT
from vraptor.analyze.triage import TRIAGE_CONTRACT
from vraptor.autoruns import BASE_AUTORUNS_ARTIFACT
from vraptor.common.hashing import sha256_json


SCRIPT = Path(__file__).resolve().parents[1] / "utils" / "tier-shadow.py"
ARTIFACTS = {"generic": "Example.Events", "autoruns": BASE_AUTORUNS_ARTIFACT,
             "detectraptor": DETECTRAPTOR_EVTX_ARTIFACT}
CAPABILITIES = [f"{family}-{scope}" for family in ARTIFACTS for scope in ("flow", "hunt")]
REVIEW_PROFILE = "reasoning-fixture"


def packet(capability, chunk_id="primary"):
    family, scope = capability.split("-")
    refs = ["S0001-R1", "S0001-R2"] if family == "generic" else ["19", "25"]
    rows = [{"ref": ref, "evidence": {"Path": "private-original-evidence"}} for ref in refs]
    source = {"client_id": "C.fixture", "flow_id": "F.fixture"} if scope == "flow" else {"hunt_id": "H.fixture"}
    return {
        "capability": capability, "artifact": ARTIFACTS[family], "profile": "triage-fixture",
        "source": source, "chunk_id": chunk_id, "question": "private-review-question",
        "contract": TRIAGE_CONTRACT, "rows": rows, "rows_sha256": sha256_json(rows),
        "status": "accepted", "response": "END", "allow_golden": family == "autoruns",
    }


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def run_cli(tmp_path, batches, *, reviews=None, seed="shadow-fixture", percent=100,
            limit=20, review_profile=REVIEW_PROFILE, expect_success=True):
    batch_path = tmp_path / "batches.jsonl"
    write_jsonl(batch_path, batches)
    args = [sys.executable, str(SCRIPT), str(batch_path), "--seed", seed, "--review-profile", review_profile]
    if percent is not None:
        args += ["--percent", str(percent)]
    if limit is not None:
        args += ["--limit", str(limit)]
    if reviews is not None:
        review_path = tmp_path / "reviews.jsonl"
        write_jsonl(review_path, reviews)
        args += ["--reviews", str(review_path)]
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    if expect_success:
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)
    assert result.returncode != 0
    assert "Traceback" not in result.stderr


def review(plan, item, batch, response="END"):
    return {"sample_sha256": plan["sample_sha256"], "batch_sha256": item["batch_sha256"],
            "review_profile": REVIEW_PROFILE, "status": "reviewed",
            "reviewed_refs": [row["ref"] for row in batch["rows"]], "response": response}


def test_six_capabilities_count_only_reviewed_batches_and_keep_private_text_out(tmp_path):
    batches = [packet(cap) for cap in CAPABILITIES]
    flagged = packet("generic-flow", "flagged")
    flagged["response"] = "SUSPICIOUS\tS0001-R2\tprivate-accepted-flag\nEND"
    golden = packet("autoruns-hunt", "golden")
    golden["response"] = "POTENTIAL_GOLDEN\t19\tprivate-accepted-flag\nEND"
    failure = packet("detectraptor-flow", "failed")
    failure["status"] = "failed"
    del failure["response"]
    batches.extend([flagged, golden, failure])
    plan = run_cli(tmp_path, batches)
    assert len(plan["selected"]) == 6
    assert plan["totals"]["unreviewed"] == 6
    assert plan["totals"]["observed_batch_miss_rate"] is None
    selected = {item["capability"]: item for item in plan["selected"]}
    source_batches = {batch["capability"]: batch for batch in batches[:6]}
    reviews = []
    for capability, item in selected.items():
        batch = source_batches[capability]
        assert item["chunk_id"] == "primary"
        assert item["rows_sha256"] == batch["rows_sha256"]
        assert item["row_count"] == len(batch["rows"])
        if capability == "detectraptor-flow":
            continue
        if capability == "autoruns-hunt":
            reviews.append({"sample_sha256": plan["sample_sha256"], "batch_sha256": item["batch_sha256"],
                            "review_profile": REVIEW_PROFILE, "status": "failed"})
            continue
        response = {
            "generic-hunt": "SUSPICIOUS\tS0001-R1\tprivate-review-note\nSUSPICIOUS\tS0001-R2\tsecond row\nEND",
            "autoruns-flow": "POTENTIAL_GOLDEN\t25\tprivate-review-note\nEND",
        }.get(capability, "END")
        reviews.append(review(plan, item, batch, response))
    report = run_cli(tmp_path, batches, reviews=reviews)
    assert report["sample_sha256"] == plan["sample_sha256"]
    expected = {"batches": 9, "triage_failed": 1, "flagged": 2, "eligible": 6, "selected": 6,
                "reviewed": 4, "review_failed": 1, "unreviewed": 1, "reviewed_clean": 2,
                "missed_batches": 1, "missed_refs": 2, "golden_refs": 1, "observed_batch_miss_rate": 0.25}
    assert {k: report["totals"][k] for k in expected} == expected
    groups = {g["capability"]: g for g in report["groups"]}
    assert set(groups) == set(CAPABILITIES)
    assert groups["generic-hunt"]["missed_refs"] == 2
    assert groups["autoruns-flow"]["golden_refs"] == 1
    assert groups["detectraptor-flow"]["observed_batch_miss_rate"] is None
    assert groups["detectraptor-hunt"]["observed_batch_miss_rate"] == 0
    assert all(g["artifact"] == ARTIFACTS[cap.split("-")[0]] and g["profile"] == "triage-fixture"
               for cap, g in groups.items())
    assert "private-" not in json.dumps(report)


def test_selection_is_deterministic_bounded_and_zero_is_distinct(tmp_path):
    batches = [packet("generic-flow", f"chunk-{i}") for i in range(80)]
    first = run_cli(tmp_path, batches, limit=5)
    repeated = run_cli(tmp_path, list(reversed(batches)), limit=5)
    assert len(first["selected"]) == 5
    assert repeated == first
    assert len({item["batch_sha256"] for item in first["selected"]}) == 5
    default = run_cli(tmp_path, batches, percent=None, limit=None)
    assert default == run_cli(tmp_path, batches, percent=2)
    assert len(default["selected"]) < 20
    for report in (run_cli(tmp_path, batches, percent=0), run_cli(tmp_path, batches, limit=0)):
        assert report["selected"] == []
        assert report["totals"]["eligible"] == len(batches)
        assert report["totals"]["observed_batch_miss_rate"] is None


def test_counts_distinguish_profiles_and_artifacts_within_one_capability(tmp_path):
    a = packet("generic-flow")
    b = {**a, "artifact": "Example.Other"}
    c = {**a, "profile": "alternate-profile"}
    d = {**c, "chunk_id": "chunk-2", "response": "SUSPICIOUS\tS0001-R1\tflagged\nEND"}
    report = run_cli(tmp_path, [a, b, c, d])
    groups = {(g["artifact"], g["profile"]): (g["eligible"], g["flagged"]) for g in report["groups"]}
    assert groups == {("Example.Events", "triage-fixture"): (1, 0),
                      ("Example.Events", "alternate-profile"): (1, 1),
                      ("Example.Other", "triage-fixture"): (1, 0)}


def test_zero_eligible_retains_denominators(tmp_path):
    batch = packet("autoruns-flow")
    batch["response"] = "POTENTIAL_GOLDEN\t19\tpublisher present\nEND"
    report = run_cli(tmp_path, [batch])
    assert report["selected"] == []
    assert report["totals"]["eligible"] == 0
    assert report["totals"]["flagged"] == 1
    assert report["totals"]["observed_batch_miss_rate"] is None
    batch["allow_golden"] = False
    run_cli(tmp_path, [batch], expect_success=False)


@pytest.mark.parametrize("change", ["rows_hash", "no_end", "unknown_ref", "golden", "scope", "family", "duplicate"])
def test_reject_invalid_population(tmp_path, change):
    batch = packet("generic-flow")
    batches = [batch]
    if change == "rows_hash":
        batch["rows"][0]["evidence"]["changed"] = True
    elif change == "no_end":
        batch["response"] = ""
    elif change == "unknown_ref":
        batch["response"] = "SUSPICIOUS\tS0001-R3\tflag\nEND"
    elif change == "golden":
        batch["response"] = "POTENTIAL_GOLDEN\tS0001-R1\tflag\nEND"
    elif change == "scope":
        batch["source"] = {"hunt_id": "H.fixture"}
    elif change == "family":
        batch["artifact"] = BASE_AUTORUNS_ARTIFACT
    elif change == "duplicate":
        batches.append({**batch, "response": "SUSPICIOUS\tS0001-R1\tflag\nEND"})
    run_cli(tmp_path, batches, expect_success=False)


@pytest.mark.parametrize("change", ["source", "question", "rows", "profile", "seed", "review_profile",
                                    "duplicate_review", "unselected", "partial", "extra_ref", "duplicate_ref",
                                    "bad_response", "failed_with_response"])
def test_review_requires_bound_selection_profile_and_complete_exact_refs(tmp_path, change):
    batches = [packet("generic-flow", "a"), packet("generic-flow", "b")]
    plan = run_cli(tmp_path, batches)
    item = plan["selected"][0]
    batch = next(b for b in batches if b["chunk_id"] == item["chunk_id"])
    result = review(plan, item, batch)
    reviews, switches = [result], {}
    if change == "source":
        batch["source"]["flow_id"] = "F.another"
    elif change == "question":
        batch["question"] += " changed"
    elif change == "rows":
        batch["rows"][0]["evidence"]["changed"] = True
        batch["rows_sha256"] = sha256_json(batch["rows"])
    elif change == "profile":
        batch["profile"] += "-changed"
    elif change == "seed":
        switches["seed"] = "new-seed"
    elif change == "review_profile":
        result["review_profile"] = "different"
    elif change == "duplicate_review":
        reviews.append(dict(result))
    elif change == "unselected":
        selection = run_cli(tmp_path, batches, limit=1)
        dropped = next(i for i in plan["selected"] if i["batch_sha256"] != selection["selected"][0]["batch_sha256"])
        result.update(sample_sha256=selection["sample_sha256"], batch_sha256=dropped["batch_sha256"])
        switches["limit"] = 1
    elif change == "partial":
        result["reviewed_refs"].pop()
    elif change == "extra_ref":
        result["reviewed_refs"].append("absent")
    elif change == "duplicate_ref":
        result["reviewed_refs"].append(result["reviewed_refs"][0])
    elif change == "bad_response":
        result["response"] = "SUSPICIOUS\tS0001-R3\trow missing\nEND"
    elif change == "failed_with_response":
        result["status"] = "failed"
    run_cli(tmp_path, batches, reviews=reviews, expect_success=False, **switches)
