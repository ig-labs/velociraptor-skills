"""Safety checks for parameterized hunts and abbreviated server discovery."""

import copy
from argparse import Namespace
from pathlib import Path
from unittest import mock

import pytest

from vraptor.collect import requests as collection
from vraptor.hunt import operations


ARTIFACT = "Linux.Search.Example"
ENV = {"SearchGlob": "/tmp/**/*.sh", "GlobTable": "Glob\n/tmp/*.sh\n"}


def request(artifact=ARTIFACT, env=None):
    return collection.CollectionRequest(
        target_collection_type=artifact,
        requested_groups=[],
        requested_artifacts=[artifact],
        expected_specs=[collection.ArtifactSpec(label=artifact, artifact=artifact, env=ENV if env is None else env)],
    )


def complete_hunt():
    env = [{"key": key, "value": value} for key, value in ENV.items()]
    return {
        "hunt_id": "H.test",
        "hunt_description": "ir1234 - scoped example",
        "state": "PAUSED",
        "create_time": 1,
        "condition": {"labels": {"label": ["ir1234"]}},
        "artifact_sources": [ARTIFACT],
        "start_request": {
            "artifacts": [ARTIFACT],
            "specs": [{"artifact": ARTIFACT, "parameters": {"env": copy.deepcopy(env)}, "timeout": 0}],
            "compiled_collector_args": [{
                "query_id": 1,
                "total_queries": 1,
                "env": copy.deepcopy(env) + [{"key": "Default", "value": "N"}],
                "artifacts": [],
                "Query": [
                    {"Name": "", "VQL": "LET files = SELECT * FROM glob(globs=SearchGlob + GlobTable)"},
                    {"Name": "$" + "a" * 64, "VQL": "SELECT * FROM files"},
                ],
            }],
        },
    }


def test_single_exact_request_can_bind_obfuscated_compiled_collector():
    assert operations.hunt_validation_errors(complete_hunt(), request()) == []


def with_client_dependency():
    row = complete_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["artifacts"] = [{
        "name": "Linux.System.Helper", "type": "client",
        "sources": [{"queries": ["SELECT * FROM scope()"]}],
    }]
    compiled["Query"].insert(0, {
        "Name": "", "VQL": "LET process <= SELECT * FROM Artifact.Linux.System.Helper()",
    })
    return row, compiled


def test_obfuscated_owner_with_direct_client_dependency_requires_bound_parameters():
    row, compiled = with_client_dependency()
    assert not operations.hunt_validation_errors(row, request())
    compiled["env"][0]["value"] = "different"
    assert operations.hunt_validation_errors(row, request())


@pytest.mark.parametrize("change", [
    lambda c: c.update(artifacts=None),
    lambda c: c["artifacts"].append(c["artifacts"][0]),
    lambda c: c["artifacts"][0].update(type="server"),
    lambda c: c["artifacts"][0].update(sources=[]),
    lambda c: c["artifacts"][0].update(sources=[{"queries": [" "]}]),
    lambda c: c["artifacts"][0].update(name="Linux.Other"),
    lambda c: c["Query"][0].update(VQL="SELECT 'FROM Artifact.Linux.System.Helper()' FROM scope()"),
    lambda c: c["Query"][0].update(VQL="-- FROM Artifact.Linux.System.Helper()"),
    lambda c: c["Query"][0].update(VQL="SELECT * FROM Artifact.Linux.System.HelperMore()"),
    lambda c: c["Query"][0].update(VQL="SELECT * FROM Artifact.Linux.System.Helper"),
])
def test_dependency_does_not_excuse_ambiguous_identity(change):
    row, compiled = with_client_dependency()
    change(compiled)
    assert operations.hunt_validation_errors(row, request())


def test_obfuscated_owner_cannot_be_its_own_dependency():
    row, compiled = with_client_dependency()
    compiled["artifacts"][0]["name"] = ARTIFACT
    compiled["Query"][0]["VQL"] = f"SELECT * FROM Artifact.{ARTIFACT}()"
    assert operations.hunt_validation_errors(row, request())


def test_server_csv_parameter_preamble_does_not_count_as_unsafe_shadowing():
    row = complete_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"].insert(0, {
        "Name": "",
        "VQL": "LET GlobTable <= SELECT * FROM if(condition=format(format='%T', args=[GlobTable]) =~ 'string', "
               "then={ SELECT * FROM parse_csv(filename=GlobTable, accessor='data') }, else=GlobTable)",
    })
    assert operations.hunt_validation_errors(row, request()) == []


def test_server_csv_parameter_preamble_accepts_observed_format():
    row = complete_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"].insert(0, {
        "Name": "",
        "VQL": '''LET GlobTable <= SELECT * FROM if(condition=format(format="%T", args=[GlobTable, ])
               =~ "string", then={ SELECT * FROM parse_csv(filename=GlobTable, accessor='data') }, else=GlobTable)''',
    })
    assert operations.hunt_validation_errors(row, request()) == []


def boolean_hunt(value="", named=False):
    row = complete_hunt()
    row["start_request"]["specs"][0]["parameters"]["env"].append({"key": "Flag", "value": value})
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["env"].append({"key": "Flag", "value": value})
    compiled["Query"].insert(0, {
        "Name": "",
        "VQL": "LET Flag <= get(field='Flag') = TRUE OR get(field='Flag') =~ '^(Y|TRUE|YES|OK)$'",
    })
    compiled["Query"][1]["VQL"] += " + Flag"
    if named:
        compiled["Query"][2]["Name"] = ARTIFACT
    return row, request(env={**ENV, "Flag": value})


@pytest.mark.parametrize("named", [False, True])
@pytest.mark.parametrize("value", ["", "Y"])
def test_boolean_coercion_accepts_exact_compiled_env(value, named):
    row, req = boolean_hunt(value, named)
    assert operations.hunt_validation_errors(row, req) == []


@pytest.mark.parametrize("value,compiled_value", [("", "N"), ("Y", ""), ("unknown", "")])
def test_boolean_coercion_does_not_relax_compiled_env_equality(value, compiled_value):
    row, req = boolean_hunt(value)
    row["start_request"]["compiled_collector_args"][0]["env"][-1]["value"] = compiled_value
    assert operations.hunt_validation_errors(row, req)


@pytest.mark.parametrize("value", ["", "Y", "unknown"])
def test_missing_compiled_boolean_value_fails_closed(value):
    row, req = boolean_hunt(value)
    row["start_request"]["compiled_collector_args"][0]["env"].pop()
    assert operations.hunt_validation_errors(row, req)


@pytest.mark.parametrize("value", [False, 0, None, []])
def test_malformed_compiled_env_values_do_not_become_empty_strings(value):
    row, req = boolean_hunt()
    row["start_request"]["compiled_collector_args"][0]["env"][-1]["value"] = value
    assert operations.hunt_validation_errors(row, req)


@pytest.mark.parametrize("vql", [
    "LET Flag = 0; LET unused = get(field='Flag') = TRUE OR get(field='Flag') =~ '^(Y|TRUE|YES|OK)$'",
    "LET Flag <= get(field='Other') = TRUE OR get(field='Flag') =~ '^(Y|TRUE|YES|OK)$'",
    "LET Flag <= get(field='Flag') = TRUE OR get(field='Flag') =~ '.*'",
    "LET Flag <= get(field='Flag') = TRUE OR get(field='Flag') =~ '^(Y|TRUE|YES|OK)$'; LET Flag = 1",
])
def test_synthetic_boolean_rebindings_do_not_match_server_preamble(vql):
    row, req = boolean_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"][0]["VQL"] = vql
    assert operations.hunt_validation_errors(row, req)


def test_synthetic_boolean_function_style_shadowing_is_rejected():
    row, req = boolean_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"].append({
        "Name": "", "VQL": "LET Flag(x) = x",
    })
    assert operations.hunt_validation_errors(row, req)


@pytest.mark.parametrize("vql", [
    "SELECT 1 AS Flag FROM scope()",
    "SELECT OtherFlag AS Flag FROM scope()",
    "SELECT dict(Flag=OtherFlag) FROM scope()",
    "SELECT other.Flag FROM scope()",
])
def test_synthetic_boolean_aliases_and_argument_names_are_not_parameter_reads(vql):
    row, req = boolean_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["Query"][1]["VQL"] = compiled["Query"][1]["VQL"].removesuffix(" + Flag")
    compiled["Query"].insert(2, {"Name": "", "VQL": vql})
    assert operations.hunt_validation_errors(row, req)


@pytest.mark.parametrize("preamble", [
    "LET GlobTable = 0; LET unused = parse_csv(filename=GlobTable)",
    "LET GlobTable <= SELECT * FROM if(condition=format(format='%T', args=[GlobTable]) =~ 'string', "
    "then={ SELECT * FROM parse_csv(filename=GlobTable, accessor='data') }, else=GlobTable); LET GlobTable = 0",
    "LET GlobTable <= SELECT * FROM if(condition=format(format='%T', args=[GlobTable]) =~ 'string', "
    "then={ SELECT * FROM parse_csv(filename=GlobTable, accessor='file') }, else=GlobTable)",
])
def test_synthetic_csv_shadowing_does_not_match_server_preamble(preamble):
    row = complete_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"].insert(0, {"Name": "", "VQL": preamble})
    assert operations.hunt_validation_errors(row, request())


def test_synthetic_csv_rebinding_in_later_query_is_rejected():
    row = complete_hunt()
    queries = row["start_request"]["compiled_collector_args"][0]["Query"]
    queries.insert(0, {"Name": "", "VQL": "LET GlobTable <= SELECT * FROM if("
        "condition=format(format='%T', args=[GlobTable]) =~ 'string', "
        "then={ SELECT * FROM parse_csv(filename=GlobTable, accessor='data') }, else=GlobTable)"})
    queries.append({"Name": "", "VQL": "LET GlobTable = 0"})
    assert operations.hunt_validation_errors(row, request())


def test_named_legacy_collector_remains_valid():
    row = complete_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"][1]["Name"] = ARTIFACT
    assert operations.hunt_validation_errors(row, request()) == []


@pytest.mark.parametrize("vql", [
    "-- SearchGlob GlobTable\nSELECT 1 FROM scope()",
    "SELECT 'SearchGlob GlobTable' FROM scope()",
    "LET SearchGlob = 0; SELECT SearchGlob, GlobTable FROM scope()",
])
def test_synthetic_named_collector_rejects_unused_or_shadowed_parameters(vql):
    row = complete_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["Query"][1]["Name"] = ARTIFACT
    compiled["Query"][0]["VQL"] = vql
    assert operations.hunt_validation_errors(row, request())


def test_named_collector_rejects_duplicate_parameter_keys():
    row = complete_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["Query"][1]["Name"] = ARTIFACT
    compiled["env"].append({"key": "SearchGlob", "value": ENV["SearchGlob"]})
    assert operations.hunt_validation_errors(row, request())


@pytest.mark.parametrize("specs", [[], None])
def test_named_collector_cannot_replace_missing_refreshed_specs(specs):
    row = complete_hunt()
    row["start_request"]["compiled_collector_args"][0]["Query"][1]["Name"] = ARTIFACT
    if specs is None:
        del row["start_request"]["specs"]
    else:
        row["start_request"]["specs"] = specs
    assert operations.hunt_validation_errors(row, request())


def test_duplicate_named_collectors_are_ambiguous_even_if_one_matches():
    row = complete_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["Query"][1]["Name"] = ARTIFACT
    other = copy.deepcopy(compiled)
    other["env"][0]["value"] = "/etc/*"
    row["start_request"]["compiled_collector_args"].append(other)
    assert operations.hunt_validation_errors(row, request())


def test_unrelated_collector_cannot_claim_identity_by_incidental_vql_text():
    row = complete_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["artifacts"] = [{"name": "Linux.Other"}]
    compiled["Query"][1] = {"Name": "Linux.Other", "VQL": "SELECT 'Linux.Search.Example' FROM scope()"}
    assert operations.hunt_validation_errors(row, request())


def test_embedded_dependency_does_not_identify_unrelated_collector():
    row = complete_hunt()
    compiled = row["start_request"]["compiled_collector_args"][0]
    compiled["artifacts"] = [{"name": ARTIFACT}]
    compiled["Query"][1]["Name"] = "Linux.Other"
    assert operations.hunt_validation_errors(row, request())


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["start_request"].update(artifacts=["Linux.Other"]),
        lambda r: r.update(artifact_sources=[]),
        lambda r: r.update(artifact_sources=["Linux.Other"]),
        lambda r: r.update(artifact_sources=[ARTIFACT, "Linux.Other"]),
        lambda r: r.update(artifact_sources=[ARTIFACT, ARTIFACT]),
        lambda r: r["start_request"]["specs"][0].update(artifact="Linux.Other"),
        lambda r: r["start_request"]["specs"][0]["parameters"]["env"][0].update(value="/etc/*"),
        lambda r: r["start_request"]["specs"][0]["parameters"]["env"].append({"key": "SearchGlob", "value": ENV["SearchGlob"]}),
        lambda r: r["start_request"]["compiled_collector_args"][0]["env"][0].update(value="/etc/*"),
        lambda r: r["start_request"]["compiled_collector_args"][0]["env"].append({"key": "SearchGlob", "value": ENV["SearchGlob"]}),
        lambda r: r["start_request"]["compiled_collector_args"][0].update(artifacts=[{"name": "Linux.Other"}]),
        lambda r: r["start_request"]["compiled_collector_args"][0].update(total_queries=2),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"][1].update(Name="Linux.Other"),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"].append({"Name": "$" + "b" * 64, "VQL": "SELECT 1 FROM scope()"}),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"][0].update(VQL="SELECT 1 FROM scope()"),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"][0].update(VQL="-- SearchGlob GlobTable\nSELECT 1 FROM scope()"),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"][0].update(VQL="SELECT 'SearchGlob GlobTable' FROM scope()"),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"][0].update(VQL="LET SearchGlob = 'ignore'; LET GlobTable = 'ignore'; SELECT 1 FROM scope()"),
        lambda r: r["start_request"]["compiled_collector_args"][0]["Query"][0].update(VQL="LET SearchGlob = SearchGlob + '/etc'; SELECT SearchGlob, GlobTable FROM scope()"),
        lambda r: r["start_request"]["compiled_collector_args"].append({"query_id": 2}),
        lambda r: r["start_request"]["specs"].append({"artifact": "Linux.Other"}),
        lambda r: r["start_request"]["specs"].append({"artifact": ARTIFACT, "parameters": {"env": [{"key": "SearchGlob", "value": "/etc/*"}]}}),
    ],
)
def test_obfuscated_binding_rejects_ambiguous_or_contradictory_evidence(change):
    row = complete_hunt()
    change(row)
    assert operations.hunt_validation_errors(row, request())


def test_multi_artifact_request_cannot_use_sole_collector_fallback():
    row = complete_hunt()
    req = request()
    req.expected_specs.append(collection.ArtifactSpec(label="Linux.Other", artifact="Linux.Other", env={}))
    assert operations.hunt_validation_errors(row, req)


def test_discovery_hydrates_thin_specs_and_reuses_exact_paused_hunt():
    full = complete_hunt()
    thin = copy.deepcopy(full)
    thin["start_request"]["specs"] = []
    thin["start_request"]["compiled_collector_args"] = []
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=full
    ) as exact:
        matches = operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])
    exact.assert_called_once_with(mock.ANY, "H.test")
    assert matches[0]["hunt_id"] == "H.test"
    assert matches[0]["reuse_allowed"]
    assert operations.hunt_selection_decision(matches)["selection_decision"] == "reuse_exact_case_hunt"


def test_discovery_hydrates_bulk_row_missing_all_artifact_identity():
    full = complete_hunt()
    thin = {"hunt_id": "H.test", "state": "PAUSED", "start_request": {"specs": []}}
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=full
    ) as exact:
        matches = operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])
    exact.assert_called_once_with(mock.ANY, "H.test")
    assert matches[0]["reuse_allowed"]
    assert operations.hunt_selection_decision(matches)["selection_decision"] == "reuse_exact_case_hunt"


def test_discovery_skips_unrelated_hunt_after_hydrating_unknown_identity():
    full = complete_hunt()
    full["start_request"]["artifacts"] = ["Linux.Other"]
    full["start_request"]["specs"][0]["artifact"] = "Linux.Other"
    thin = {"hunt_id": "H.test", "state": "PAUSED", "start_request": {"specs": []}}
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=full
    ) as exact:
        matches = operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])
    exact.assert_called_once_with(mock.ANY, "H.test")
    assert matches == []


def test_discovery_fails_closed_when_unknown_identity_cannot_be_hydrated():
    thin = {"hunt_id": "H.test", "state": "PAUSED", "start_request": {"specs": []}}
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=None
    ):
        with pytest.raises(RuntimeError, match="Cannot verify exact metadata"):
            operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])


def test_discovery_does_not_hydrate_bulk_hunts_with_known_unrelated_artifacts():
    full = complete_hunt()
    full["start_request"]["artifacts"] = ["Linux.Other"]
    full["start_request"]["specs"][0]["artifact"] = "Linux.Other"
    with mock.patch.object(operations, "query_hunts", return_value=[full]), mock.patch.object(
        operations, "query_single_hunt"
    ) as exact:
        matches = operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])
    exact.assert_not_called()
    assert matches == []


@pytest.mark.parametrize("full", [
    None,
    {"hunt_id": "H.other"},
    {"hunt_id": "H.test", "start_request": {}},
    {"hunt_id": "H.test", "start_request": {"artifacts": [ARTIFACT], "specs": []}},
])
def test_discovery_fails_closed_if_exact_metadata_unavailable(full):
    thin = complete_hunt()
    thin["start_request"]["specs"] = []
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=full
    ):
        with pytest.raises(RuntimeError, match="Cannot verify"):
            operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])


def test_default_request_does_not_reuse_hidden_parameterized_hunt():
    full = complete_hunt()
    thin = copy.deepcopy(full)
    thin["start_request"]["specs"] = []
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=full
    ):
        matches = operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(env={}), "linux", ["ir1234"], [])
    assert not matches[0]["reuse_allowed"]
    assert not matches[0]["parameters_compatible"]


@pytest.mark.parametrize("requested_env", [ENV, {}])
def test_empty_exact_specs_with_compiled_parameters_never_select_a_hunt(requested_env):
    thin = complete_hunt()
    thin["start_request"]["specs"] = []
    full = copy.deepcopy(thin)
    with mock.patch.object(operations, "query_hunts", return_value=[thin]), mock.patch.object(
        operations, "query_single_hunt", return_value=full
    ):
        with pytest.raises(RuntimeError, match="Cannot verify empty requested specs"):
            operations.find_matching_hunts(
                object(), "ir1234", ARTIFACT, request(env=requested_env), "linux", ["ir1234"], []
            )


def test_discovery_fails_closed_on_duplicate_artifact_specs():
    row = complete_hunt()
    row["start_request"]["specs"].append({
        "artifact": ARTIFACT,
        "parameters": {"env": [{"key": "SearchGlob", "value": "/etc/*"}]},
    })
    with mock.patch.object(operations, "query_hunts", return_value=[row]):
        with pytest.raises(RuntimeError, match="duplicate requested artifact specs"):
            operations.find_matching_hunts(object(), "ir1234", ARTIFACT, request(), "linux", ["ir1234"], [])


def test_ensure_activates_the_exact_hydrated_hunt_without_creating_another():
    full = complete_hunt()
    thin = copy.deepcopy(full)
    thin["start_request"]["specs"] = []
    thin["start_request"]["compiled_collector_args"] = []
    paused = operations.hunt_summary_from_row(full)
    running = {**paused, "state": "RUNNING", "is_open": True, "is_paused": False}
    args = Namespace(
        profile=None, artifact=[ARTIFACT], env=[], date_after=None, date_before=None,
        os="linux", include_label=["ir1234"], label=[], host_label=[], exclude_label=[],
        exclude_host_label=[], hunt_tag=[], hunt_label=[], activate_paused=True,
        authorize_template_create=False, force_run=False, start_paused=False,
        investigation_id="ir1234", group="", question="", verbose_output=False,
        api_client_path=Path("/not-used/api.yaml"), org_id="root",
    )
    api_context = mock.MagicMock()
    api_context.__enter__.return_value = mock.sentinel.api
    with (
        mock.patch.object(operations.collection, "VeloApiClient", return_value=api_context),
        mock.patch.object(operations.collection, "submission_authority",
                          return_value={"server_identity": "fixture", "org_id": "root"}),
        mock.patch.object(operations, "build_request_from_args", return_value=request()),
        mock.patch.object(operations, "query_hunts", return_value=[thin]),
        mock.patch.object(operations, "query_single_hunt", return_value=full),
        mock.patch.object(operations, "refresh_hunt_status", side_effect=[paused, running, running]),
        mock.patch.object(operations, "prepare_baseline_snapshot", return_value={"targets": [], "target_count": 0}),
        mock.patch.object(operations, "baseline_and_readiness_payload", return_value={}),
        mock.patch.object(operations, "persist_state", side_effect=lambda *values, **kwargs: values[4]),
        mock.patch.object(operations, "create_hunt") as create,
        mock.patch.object(operations, "start_hunt") as start,
    ):
        result = operations.command_ensure(args)
    create.assert_not_called()
    start.assert_called_once_with(mock.sentinel.api, "H.test")
    assert result["action"] == "activated_paused_hunt"


def test_ensure_never_activates_when_compiled_parameters_disagree():
    full = complete_hunt()
    thin = copy.deepcopy(full)
    thin["start_request"]["specs"] = []
    invalid = copy.deepcopy(full)
    invalid["start_request"]["compiled_collector_args"][0]["env"][0]["value"] = "/etc/*"
    paused = operations.hunt_summary_from_row(invalid)
    args = Namespace(
        profile=None, artifact=[ARTIFACT], env=[], date_after=None, date_before=None,
        os="linux", include_label=["ir1234"], label=[], host_label=[], exclude_label=[],
        exclude_host_label=[], hunt_tag=[], hunt_label=[], activate_paused=True,
        authorize_template_create=False, force_run=False, start_paused=False,
        investigation_id="ir1234", group="", question="", verbose_output=False,
        api_client_path=Path("/not-used/api.yaml"), org_id="root",
    )
    api_context = mock.MagicMock()
    api_context.__enter__.return_value = mock.sentinel.api
    with (
        mock.patch.object(operations.collection, "VeloApiClient", return_value=api_context),
        mock.patch.object(operations, "build_request_from_args", return_value=request()),
        mock.patch.object(operations, "query_hunts", return_value=[thin]),
        mock.patch.object(operations, "query_single_hunt", return_value=full),
        mock.patch.object(operations, "refresh_hunt_status", return_value=paused),
        mock.patch.object(operations, "prepare_baseline_snapshot") as baseline,
        mock.patch.object(operations, "create_hunt") as create,
        mock.patch.object(operations, "start_hunt") as start,
    ):
        with pytest.raises(RuntimeError, match="did not honor expected env"):
            operations.command_ensure(args)
    baseline.assert_not_called()
    create.assert_not_called()
    start.assert_not_called()


def test_ensure_never_activates_when_refreshed_specs_disappear():
    full = complete_hunt()
    thin = copy.deepcopy(full)
    thin["start_request"]["specs"] = []
    invalid = copy.deepcopy(full)
    invalid["start_request"]["specs"] = []
    invalid["start_request"]["compiled_collector_args"][0]["Query"][1]["Name"] = ARTIFACT
    paused = operations.hunt_summary_from_row(invalid)
    args = Namespace(
        profile=None, artifact=[ARTIFACT], env=[], date_after=None, date_before=None,
        os="linux", include_label=["ir1234"], label=[], host_label=[], exclude_label=[],
        exclude_host_label=[], hunt_tag=[], hunt_label=[], activate_paused=True,
        authorize_template_create=False, force_run=False, start_paused=False,
        investigation_id="ir1234", group="", question="", verbose_output=False,
        api_client_path=Path("/not-used/api.yaml"), org_id="root",
    )
    api_context = mock.MagicMock()
    api_context.__enter__.return_value = mock.sentinel.api
    with (
        mock.patch.object(operations.collection, "VeloApiClient", return_value=api_context),
        mock.patch.object(operations, "build_request_from_args", return_value=request()),
        mock.patch.object(operations, "query_hunts", return_value=[thin]),
        mock.patch.object(operations, "query_single_hunt", return_value=full),
        mock.patch.object(operations, "refresh_hunt_status", return_value=paused),
        mock.patch.object(operations, "prepare_baseline_snapshot") as baseline,
        mock.patch.object(operations, "create_hunt") as create,
        mock.patch.object(operations, "start_hunt") as start,
    ):
        with pytest.raises(RuntimeError, match="no authoritative server start_request specs"):
            operations.command_ensure(args)
    baseline.assert_not_called()
    create.assert_not_called()
    start.assert_not_called()
