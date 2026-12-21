"""Only an exact native result can supply an independent source verdict."""
from copy import deepcopy

import pytest

from vraptor.analyze import escalation_verdict as verdict, flagged_items
from vraptor.common.hashing import sha256_json


SOURCE = 'Example.Security.Inventory/Files'
PARENT = SOURCE.partition('/')[0]
POLICY = {'source': SOURCE, 'identity_field': 'ObjectID', 'verdict_field': 'Classification',
          'known_good': ['approved'], 'known_bad': ['prohibited']}
PROFILES = {PARENT: {'review': {'source_verdict': POLICY}}}
NATIVE = {'ObjectID': '123', 'Classification': 'approved'}
FLOW = {'scope_type': 'collection', 'artifact': PARENT, 'source': SOURCE, 'source_id': 'native-id',
        'source_row_number': 1, 'scope_id': 'fixture', 'client_id': 'C.fixture', 'flow_id': 'F.fixture'}
HUNT = {**FLOW, 'scope_type': 'hunt', 'artifact': SOURCE, 'source': 'hunt_results', 'hunt_id': 'H.fixture'}
CATALOG = 'DetectRaptor.Windows.Detection.LolDriversMalicious'
CATALOG_ROW = {'Category': 'malicious', 'SHA1': 'A'*40, 'HivePath': 'Amcache.hve', 'EntryKey': 'registry key'}


def archive(tmp_path, scope, evidence):
    directory = tmp_path / 'flagged-items'
    item_id = flagged_items.save_item(directory, scope=scope, evidence=evidence, ref='S0001-R1',
                                      notes='Fixture flag.', kind='SUSPICIOUS', question='Review files')
    return directory, flagged_items.load_item(directory, item_id)


@pytest.mark.parametrize('scope, profile_value, expected', [(FLOW, 'approved', 'known_good'),
                                                            (HUNT, 'prohibited', 'known_bad')])
def test_verdict_binds_exact_returned_classification_and_entity_on_immutable_item(tmp_path, scope, profile_value, expected):
    rows = {**NATIVE, 'Classification': profile_value}
    profiles = deepcopy(PROFILES)
    scope = verdict.bind_source(scope, profiles)
    directory, item = archive(tmp_path, scope, rows)
    profiles[PARENT]['review']['source_verdict']['known_good'] = ['prohibited']
    profiles[PARENT]['review']['source_verdict']['known_bad'] = []
    assert verdict.source_verdict(directory, item) == {
        'verdict': expected, 'basis': 'artifact_profile', 'source': SOURCE,
        'verdict_field': 'Classification', 'identity_field': 'ObjectID',
        'identity_sha256': sha256_json(['ObjectID', '123']), 'mapping_sha256': sha256_json(POLICY),
    }
    assert rows == item['evidence']
    with pytest.raises(ValueError, match='bound source'):
        verdict.source_verdict(directory, {**item, 'ref': 'S0001-R2'})


@pytest.mark.parametrize('scope, row, profiles', [
    ({**FLOW, 'source': PARENT + '/Other'}, NATIVE, PROFILES),
    ({**FLOW, 'artifact': 'Example.Other'}, NATIVE, PROFILES),
    ({**HUNT, 'source': 'snapshot'}, NATIVE, PROFILES),
    ({**HUNT, 'mode': 'exact_stack'}, NATIVE, PROFILES),
    ({**HUNT, 'workflow': 'generic-stack'}, NATIVE, PROFILES),
    ({**FLOW, 'source_row_number': True}, NATIVE, PROFILES),
    (FLOW, {**NATIVE, 'Classification': 'Approved'}, PROFILES),
    (HUNT, {**NATIVE, 'Classification': True}, PROFILES),
    (HUNT, {'Classification': 'approved'}, PROFILES),
    (FLOW, {**NATIVE, 'ObjectID': ''}, PROFILES),
    (FLOW, {**NATIVE, 'ObjectID': ['123']}, PROFILES),
    (FLOW, NATIVE, {**PROFILES, SOURCE: {'enabled': False}}),
    (FLOW, NATIVE, {}),
])
def test_wrong_source_type_identity_or_absent_configuration_never_assigns_a_verdict(tmp_path, scope, row, profiles):
    directory, item = archive(tmp_path, verdict.bind_source(scope, profiles), row)
    assert verdict.source_verdict(directory, item) is None


def test_allowlist_match_threshold_or_nomination_never_infers_a_source_verdict(tmp_path):
    source = 'Windows.Sysinternals.Autoruns'
    directory, item = archive(tmp_path, {**FLOW, 'artifact': source, 'source': source},
                              {'GoldenDBStatus': 'not_known_good', 'Signer': '(Verified)', 'KnownBad': True,
                               'native_verdict_policy': POLICY, **NATIVE})
    assert verdict.source_verdict(directory, item) is None


@pytest.mark.parametrize('source,row_delta,expect', [
    (CATALOG, {}, True), (CATALOG + '/Other', {}, False),
    (CATALOG.replace('Malicious', 'Vulnerable'), {}, False), (CATALOG, {'SHA1': 'short'}, False),
    (CATALOG, {'Category': 'vulnerable'}, False), (CATALOG, {'EntryKey': ''}, False),
    (CATALOG, {'HivePath': None}, False),
])
def test_loldrivers_requires_source_catalogue_category_hash_and_amcache_location(tmp_path, source, row_delta, expect):
    directory, item = archive(tmp_path, {**FLOW, 'artifact': source, 'source': source}, {**CATALOG_ROW, **row_delta})
    found = verdict.source_verdict(directory, item)
    if expect:
        assert found['basis'] == 'loldrivers_catalogue_match' and found['verdict'] == 'known_bad'
    else:
        assert found is None


@pytest.mark.parametrize('profile', [
    {'enabled': False},
    {'review': {'source_verdict': {**POLICY, 'source': CATALOG}}},
])
def test_an_explicit_catalogue_override_remains_effective_on_replay(tmp_path, profile):
    scope = {**FLOW, 'artifact': CATALOG, 'source': CATALOG}
    directory, item = archive(tmp_path, verdict.bind_source(scope, {CATALOG: profile}), CATALOG_ROW)
    assert 'native_verdict_policy' in item['scope']
    assert verdict.source_verdict(directory, item) is None
