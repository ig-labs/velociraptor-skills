"""Interpret recorded verdicts only on their exact native artifact result rows."""

from __future__ import annotations

import re
from pathlib import Path

from vraptor.analyze import flagged_items
from vraptor.artifacts.profiles import validate_source_verdict
from vraptor.common.hashing import sha256_json

_CATALOG = 'DetectRaptor.Windows.Detection.LolDriversMalicious'
_CATALOG_MAPPING = {'source': _CATALOG, 'identity_field': 'SHA1', 'verdict_field': 'Category',
                    'known_good': [], 'known_bad': ['malicious']}


def _native_source(scope: dict) -> str:
    artifact, source = scope.get('artifact'), scope.get('source')
    if (not isinstance(artifact, str) or not artifact or not isinstance(source, str) or not source
            or not scope.get('source_id') or type(scope.get('source_row_number')) is not int
            or scope['source_row_number'] < 1 or scope.get('mode') == 'exact_stack' or scope.get('workflow')):
        return ''
    if scope.get('scope_type') == 'collection' and (source == artifact or source.startswith(artifact + '/')):
        return source
    if scope.get('scope_type') == 'hunt' and (
        source in {'hunt_results', 'source'} or (
            scope.get('mode') in {'direct', 'direct_fallback'} and isinstance(scope.get('partition_id'), str)
            and scope['partition_id']
            and source == 'hunt_results:detection:' + scope['partition_id']
        )
    ):
        return artifact
    return ''


def _match(evidence: dict, mapping: dict) -> str:
    # A verdict on an unidentified object, or on a projection of multiple
    # objects, does not adjudicate the saved item as a whole.
    identity = evidence.get(mapping['identity_field'])
    value = evidence.get(mapping['verdict_field'])
    if not isinstance(identity, str) or not identity.strip() or not isinstance(value, str):
        return ''
    for verdict in ('known_good', 'known_bad'):
        if value in mapping[verdict]:
            return verdict
    return ''


def bind_source(scope: dict, profiles: dict) -> dict:
    """Snapshot an applicable profile mapping into the native item's hashed scope."""
    source = _native_source(scope)
    if not source:
        return scope
    # No per-row deep copies of the shared policy. An exact profile (including
    # a disabled one) takes precedence over a parent fallback.
    profile = profiles.get(source, profiles.get(source.partition('/')[0]))
    if profile is None:
        return scope
    if not profile.get('enabled', True):
        return {**scope, 'native_verdict_policy': None} if source == _CATALOG else scope
    mapping = (profile.get('review') or {}).get('source_verdict')
    if mapping and mapping['source'] == source:
        return {**scope, 'native_verdict_policy': mapping}
    return scope


def source_verdict(directory: Path, item_meta: dict) -> dict | None:
    """Read a matched native determination without using mutable current policy."""
    scope = item_meta['scope']
    source = _native_source(scope)
    if not source or (source != _CATALOG and 'native_verdict_policy' not in scope):
        return None
    if 'native_verdict_policy' in scope and scope['native_verdict_policy'] is None:
        return None
    item = flagged_items.load_item(directory, item_meta['item_id'])
    if item['scope'] != scope or item['ref'] != item_meta['ref']:
        raise ValueError('Native verdict evidence does not match the bound source')
    evidence = item['evidence']
    mapping = scope.get('native_verdict_policy')
    if mapping is None:
        # LolDriversMalicious joins an Amcache digest to its supplied driver
        # catalogue, emitting SHA1, category and key location in the same row.
        digest = evidence.get('SHA1')
        if (not isinstance(digest, str) or not re.fullmatch(r'[0-9a-fA-F]{40}', digest)
                or not all(isinstance(evidence.get(k), str) and evidence[k].strip() for k in ('HivePath', 'EntryKey'))):
            return None
        mapping = _CATALOG_MAPPING
        basis = 'loldrivers_catalogue_match'
    else:
        try:
            validate_source_verdict(mapping, scope['artifact'])
        except RuntimeError as exc:
            raise ValueError('Invalid captured native verdict policy') from exc
        basis = 'artifact_profile'
    if mapping['source'] != source:
        return None
    verdict = _match(evidence, mapping)
    if not verdict:
        return None
    field = mapping['identity_field']
    return {'verdict': verdict, 'source': source, 'basis': basis, 'verdict_field': mapping['verdict_field'],
            'identity_field': field, 'identity_sha256': sha256_json([field, evidence[field]]),
            'mapping_sha256': sha256_json(mapping)}
