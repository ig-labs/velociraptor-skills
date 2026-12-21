"""Scope an operator's native verdict mapping to its exact artifact result source."""

import json
from pathlib import Path

import pytest

from vraptor.artifacts import policy, profiles
from vraptor.autoruns import FILTERED_AUTORUNS_ARTIFACT, LEGACY_FILTERED_AUTORUNS_ARTIFACT


ARTIFACT = "Fixture.Native"
SOURCE = ARTIFACT + "/Observations"


def mapping(source=SOURCE, **fields):
    return {"source": source, "identity_field": "SourceId", "verdict_field": "Decision",
            "known_good": ["Approved"], "known_bad": ["Blocked"], **fields}


def document(artifact, review):
    return {"schema_version": 4, "profiles": {artifact: {"review": review}}}


def load_mapping(artifact, value):
    return profiles.merge_reference_documents([(Path("site.json"), document(artifact, {"source_verdict": value}))])


def test_absent_verdict_preserves_existing_profile_hash():
    merged = profiles.merge_reference_documents([
        (Path("site.json"), document(ARTIFACT, {"sample_fields": ["SourceId"]})),
    ])
    assert "source_verdict" not in merged[ARTIFACT]["review"]
    # Hash of this precise fixture before the optional mapping existed.
    assert merged[ARTIFACT]["_profile_hash"] == "c93518221b0f062d869c6558e302c521eb3ac95b93988eb6d7e5a534bd1e8d6e"


@pytest.mark.parametrize(("profile_key", "native_source"), [(ARTIFACT, ARTIFACT), (ARTIFACT, SOURCE), (SOURCE, SOURCE)])
def test_selected_native_source_resolves_complete_mapping(tmp_path, profile_key, native_source):
    declared = mapping(native_source)
    overlay = tmp_path / "site.json"
    overlay.write_text(json.dumps(document(profile_key, {"source_verdict": declared})))
    snapshot = policy.load_artifact_policy([overlay], environ={})
    selected = profiles.resolve_profile(native_source, snapshot.profiles)
    assert selected["review"]["source_verdict"] == declared
    other = profiles.resolve_profile(ARTIFACT + "/Other", snapshot.profiles)
    assert other is None or "source_verdict" not in other["review"]
    if native_source != ARTIFACT:
        base = profiles.resolve_profile(ARTIFACT, snapshot.profiles)
        assert base is None or "source_verdict" not in base["review"]


def test_legacy_alias_keeps_ordinary_policy_but_never_inherits_verdict():
    merged = load_mapping(FILTERED_AUTORUNS_ARTIFACT, mapping(FILTERED_AUTORUNS_ARTIFACT))
    key, legacy, resolution = profiles.resolve_profile_match(LEGACY_FILTERED_AUTORUNS_ARTIFACT, merged)
    assert (key, resolution) == (FILTERED_AUTORUNS_ARTIFACT, "legacy-artifact")
    assert "source_verdict" not in legacy["review"]
    assert merged[FILTERED_AUTORUNS_ARTIFACT]["review"]["source_verdict"]["source"] == FILTERED_AUTORUNS_ARTIFACT


def test_complete_site_override_rebinds_literals_and_changes_policy_identity():
    original = mapping(known_good=["approved"])
    revised = mapping(known_good=[], known_bad=["BLOCKED", "blocked"])
    base = (Path("base.json"), document(ARTIFACT, {"source_verdict": original}))
    site = (Path("site.json"), document(ARTIFACT, {"source_verdict": revised}))
    before = profiles.merge_reference_documents([base])
    after = profiles.merge_reference_documents([base, site])
    assert before[ARTIFACT]["_profile_hash"] != after[ARTIFACT]["_profile_hash"]
    assert profiles.resolve_profile(SOURCE, before)["review"]["source_verdict"] == original
    assert profiles.resolve_profile(SOURCE, after)["review"]["source_verdict"] == revised


@pytest.mark.parametrize("missing", ["source", "identity_field", "verdict_field", "known_good", "known_bad"])
def test_required_mapping_fields_are_not_supplied_by_defaults(missing):
    value = mapping()
    del value[missing]
    with pytest.raises(RuntimeError, match="source_verdict"):
        load_mapping(ARTIFACT, value)


@pytest.mark.parametrize(("profile_key", "value"), [
    (ARTIFACT, None),
    (ARTIFACT, []),
    (ARTIFACT, mapping(extra="unused")),
    (ARTIFACT, mapping("Other.Artifact/Observations")),
    (SOURCE, mapping(ARTIFACT)),
    (SOURCE, mapping(ARTIFACT + "/Other")),
    (ARTIFACT, mapping(ARTIFACT + "/*")),
    (ARTIFACT, mapping(SOURCE + "/Nested")),
    (ARTIFACT, mapping(ARTIFACT + "/")),
    (ARTIFACT, mapping(identity_field="Nested.Id")),
    (ARTIFACT, mapping(verdict_field="x AS result")),
    (ARTIFACT, mapping(verdict_field="SourceId")),
    (ARTIFACT, mapping(known_good="Approved")),
    (ARTIFACT, mapping(known_good=[True])),
    (ARTIFACT, mapping(known_good=["", "Approved"])),
    (ARTIFACT, mapping(known_bad=["  "])),
    (ARTIFACT, mapping(known_good=["duplicate", "duplicate"])),
    (ARTIFACT, mapping(known_good=["Blocked"])),
    (ARTIFACT, mapping(known_good=[], known_bad=[])),
])
def test_invalid_verdict_configuration_is_rejected_before_review(profile_key, value):
    with pytest.raises(RuntimeError, match="source_verdict"):
        load_mapping(profile_key, value)


def test_display_suffix_cannot_bind_a_native_verdict():
    merged = load_mapping(ARTIFACT, mapping(ARTIFACT))
    selected = profiles.resolve_profile(ARTIFACT + "[alternate]", merged)
    assert selected is not None
    assert "source_verdict" not in selected["review"]


def test_extends_inherits_review_fields_but_requires_own_complete_verdict():
    child = "Fixture.Child"
    declared = document(ARTIFACT, {"source_verdict": mapping(), "sample_fields": ["SourceId"]})
    declared["profiles"][child] = {"extends": ARTIFACT}
    documents = [(Path("site.json"), declared)]
    inherited = profiles.merge_reference_documents(documents)[child]["review"]
    assert inherited["sample_fields"] == ["SourceId"]
    assert "source_verdict" not in inherited
    declared["profiles"][child]["review"] = {"source_verdict": {"source": child}}
    with pytest.raises(RuntimeError, match="source_verdict"):
        profiles.merge_reference_documents(documents)
    declared["profiles"][child]["review"]["source_verdict"] = mapping(child)
    assert profiles.merge_reference_documents(documents)[child]["review"]["source_verdict"] == mapping(child)
