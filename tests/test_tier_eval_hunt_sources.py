"""Score native compact DetectRaptor hunt references without treating hydration as a primary row."""
import copy
import json

import pytest

from test_tier_eval import label, score
from utils.tier_eval_hunt_sources import partition_scope, restore_detectraptor_sources
from vraptor.analyze import flow, flow_runtime, references
from vraptor.common.hashing import sha256_json


HUNT = "H.fixture"
ARTIFACT = flow_runtime.DETECTRAPTOR_EVTX_ARTIFACT


def checkpoint():
    aliases, parts = {}, []
    for detection, alias, mode in [("First rule", "S0002", "direct"), ("Group rule", "S0001", "exact_stack")]:
        partition = flow.sha256_identity("detectraptor-evtx-detection-partition", {"detection": detection})
        part = {"partition_id": partition, "detection": detection, "mode": mode, "exact_group_count": 2,
                "model_row_count": 2, "evidence_followup_row_count": 1}
        parts.append(part)
        coords = {"org_id": "root", "client_id": "", "flow_id": HUNT, "artifact": ARTIFACT,
                  "source": f"hunt_results:detection:{partition}"}
        key = references.evidence_source_id(scope_type="hunt", scope_id=HUNT, **coords)
        aliases[key] = {**coords, "source_id": key, "flow_source_id": flow.source_identifier(**coords),
                        "hunt_id": HUNT, "scope_type": "hunt", "scope_id": HUNT, "alias": alias}
    direct = {"artifact": ARTIFACT, "fields": {"Detection": json.dumps({"Name": "First rule"})}, "ref": "S0002-R2"}
    group = {"artifact": ARTIFACT, "fields": {"Detection": "Group rule"}, "ref": "S0001-R1"}
    context = {**group, "ref": "S0001-R3"}
    result = {"status": "complete", "findings": [{"report_priority": "high", "evidence": [direct, group, context]}]}
    return {"scope_type": "hunt", "scope_id": HUNT, "source_aliases": aliases,
            "detectraptor_stack": {"artifact": ARTIFACT, "partitions": parts},
            "checkpoint": {"result": result, "result_sha256": sha256_json(result, ensure_ascii=False)}}


def test_checkpoint_matches_direct_and_group_rows_but_never_targeted_context(tmp_path):
    folder = tmp_path / ".local"
    folder.mkdir()
    state = checkpoint()
    (folder / "hunt.json").write_text(json.dumps(state))
    direct, group = state["source_aliases"].values()
    anchors = {"client_id": "", "flow_id": HUNT, "artifact": ARTIFACT}
    both = label("primary-rows", "high", 2, source=direct["source"], **anchors)
    both["evidence"].append(dict(anchors, source=group["source"], row=1))
    context = label("context-only", "critical", 3, source=group["source"], **anchors)
    scored = score(folder, [{"case_id": "compact", "result": "hunt.json", "findings": [both, context]}])
    assert scored.returncode == 0, scored.stderr
    scores = json.loads(scored.stdout)
    assert scores["cases"][0]["missed"] == ["context-only"]
    assert scores["recall"]["all"]["matched"] == 1


@pytest.mark.parametrize("damage", ["swap", "missing", "duplicate", "source-id", "hunt", "artifact",
                                    "detection", "partition", "bounds", "hydration", "chunk"])
def test_bad_native_identities_or_ordinals_cannot_supply_an_anchor(damage):
    state = checkpoint()
    first, other = state["source_aliases"].values()
    result = state["checkpoint"]["result"]
    row, _, context = result["findings"][0]["evidence"]
    if damage == "swap":
        first["alias"], other["alias"] = other["alias"], first["alias"]
    elif damage == "missing":
        del state["source_aliases"][first["source_id"]]
    elif damage == "duplicate":
        other["alias"] = first["alias"]
    elif damage == "source-id":
        first["source_id"] = other["source_id"]
    elif damage == "hunt":
        state["scope_id"] = "H.other"
    elif damage == "artifact":
        first["artifact"] = "Other.Events"
    elif damage == "detection":
        row["fields"] = {}
    elif damage == "partition":
        state["detectraptor_stack"]["partitions"][0]["detection"] = "Changed rule"
    elif damage == "bounds":
        row["ref"] = "S0002-R3"
    elif damage == "hydration":
        context["ref"] = "S0001-R4"
    else:
        context["chunk_index"] = 0
    with pytest.raises(ValueError):
        restore_detectraptor_sources(result, state)


def test_preserves_original_hashed_result():
    state = checkpoint()
    before = copy.deepcopy(state)
    restored = restore_detectraptor_sources(state["checkpoint"]["result"], state)
    assert state == before
    evidence = restored["findings"][0]["evidence"]
    assert [(e["source"]["source_alias"], e["source"]["source_row_number"]) for e in evidence] == [
        ("S0002", 2), ("S0001", 1),
    ]


def test_comparison_binds_ordinal_meaning_not_run_local_aliases_or_selected_context():
    state = checkpoint()
    before = partition_scope(state)
    parts = state["detectraptor_stack"]["partitions"]
    parts.reverse()
    parts[0].update(timings={"query_time": 10}, evidence_followup_row_count=18)
    for n, source in enumerate(state["source_aliases"].values(), 100):
        source["alias"] = references.format_source_alias(n)
    assert partition_scope(state) == before
    parts[0]["mode"] = "direct"
    assert partition_scope(state) != before
    parts[0]["mode"] = "exact_stack"
    parts[0]["analysis_query_sha256"] = "changed"
    assert partition_scope(state) != before


def direct_query_state(*, envelope, fields=None, predicate="Detection.Name = PartitionDetection"):
    state = checkpoint()
    part = state["detectraptor_stack"]["partitions"][0]
    fields = fields or ["Detection.Name AS Detection", "Message"]
    env = {"HuntId": HUNT, "ArtifactName": ARTIFACT, "PartitionDetection": part["detection"]}
    _, review = flow_runtime.direct_partition_query(fields, predicate, env, native_envelope=False)
    _, wire = flow_runtime.direct_partition_query(fields, predicate, env, native_envelope=envelope)
    part["analysis_query_sha256"] = wire
    if envelope:
        part["review_query_proof"] = {
            "contract": flow_runtime.DIRECT_PARTITION_ENVELOPE, "projection": fields,
            "predicate": predicate, "environment": env, "review_query_sha256": review,
        }
    return state


def test_direct_query_envelope_compares_only_identical_verified_review_queries():
    historical = direct_query_state(envelope=False)
    new = direct_query_state(envelope=True)
    old_part, new_part = (s["detectraptor_stack"]["partitions"][0] for s in (historical, new))
    assert old_part["analysis_query_sha256"] != new_part["analysis_query_sha256"]
    assert partition_scope(historical) == partition_scope(new)
    for changed in (direct_query_state(envelope=True, fields=["Message"]),
                    direct_query_state(envelope=True, predicate="Detection.Name =~ PartitionDetection")):
        assert partition_scope(historical) != partition_scope(changed)


def test_direct_fallback_preserves_stack_decision_and_census_scope():
    legacy = direct_query_state(envelope=False)
    candidate = direct_query_state(envelope=True)
    ordinary = partition_scope(legacy)
    for state in (legacy, candidate):
        state["detectraptor_stack"]["partitions"][0].update(mode="direct_fallback", census_query_sha256="census")
    assert partition_scope(candidate) == partition_scope(legacy)
    assert partition_scope(candidate) != ordinary
    candidate["detectraptor_stack"]["partitions"][0]["mode"] = "direct"
    assert partition_scope(candidate) != partition_scope(legacy)
    candidate["detectraptor_stack"]["partitions"][0].update(mode="direct_fallback", census_query_sha256="different")
    assert partition_scope(candidate) != partition_scope(legacy)


@pytest.mark.parametrize("change", ["wire", "review", "fields", "environment", "mode", "contract"])
def test_direct_query_scope_rejects_unbound_or_forged_envelope(change):
    state = direct_query_state(envelope=True)
    part = state["detectraptor_stack"]["partitions"][0]
    proof = part["review_query_proof"]
    if change == "wire":
        part["analysis_query_sha256"] = "unverified"
    elif change == "review":
        proof["review_query_sha256"] = "unverified"
    elif change == "fields":
        proof["projection"] = ["Detection.Name AS Detection"]
    elif change == "environment":
        proof["environment"]["PartitionDetection"] = "Changed detector"
    elif change == "mode":
        part["mode"] = "exact_stack"
    else:
        proof["contract"] = "unknown-wrapper"
    with pytest.raises(ValueError, match="DetectRaptor"):
        partition_scope(state)
