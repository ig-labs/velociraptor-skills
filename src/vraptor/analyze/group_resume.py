"""Verified settings for exact-request host analysis continuation."""

import argparse
import json

from vraptor.analyze import checkpoints, model_options, triage_mode
from vraptor.analyze.existing import connection_identity
from vraptor.api import resolve_org_id
from vraptor.collect import layout, requests
from vraptor.common.atomic_io import write_json_atomic
from vraptor.common.hashing import sha256_json


# A continuation may inherit analysis choices. Target, submission, reset, retry,
# credential and evidence-debug options belong to the new invocation.
FIELDS = (
    "group_review", "question", "task_mode", "response_depth", "synthesis",
    "skip_ai", "plan_only", "time_after", "time_before", "time_field",
    "autoruns_golden_db", "no_autoruns_golden", "query_timeout_seconds",
    "poll_timeout_seconds", "poll_interval_seconds", "chunk_repair_limit",
    *model_options.ROUTE_FIELDS, *model_options.BUDGET_FIELDS,
)
FILE_NAME = "group-review-settings.json"


def parse_args(parser, argv):
    """Preserve explicitly supplied values, including choices equal to defaults."""
    namespace = argparse.Namespace(**dict.fromkeys(FIELDS))
    args = parser.parse_args(argv, namespace=namespace)
    args._explicit_resume_fields = {name for name in FIELDS if getattr(args, name) is not None}
    for name in set(FIELDS) - args._explicit_resume_fields:
        setattr(args, name, parser.get_default(name))
    return args


def source_identity(api):
    identity = connection_identity(api)
    server = getattr(api, "server_identity", None)
    identity["server_identity"] = server if isinstance(server, str) else ""
    return {key: identity[key] for key in ("server_identity", "api_client_sha256")}


def validate_source(saved, current):
    """Prefer the authenticated endpoint and CA. Older captures pin the full API configuration."""
    for key in ("server_identity", "api_client_sha256"):
        expected = saved.get(key)
        if expected:
            if expected != current.get(key):
                raise RuntimeError(f"Group request belongs to a different Velociraptor server ({key}).")
            return True
    return False


def settings_path(request_dir, *, policy_backed):
    return request_dir / "analysis" / (FILE_NAME if policy_backed else "host-review-settings.json")


def find_saved_request(engagement_dir, args):
    """Find the exact local request before consulting the selected server."""
    host = getattr(args, "host", None)
    hosts = [host] if host else layout.hostnames_with_collection_state(engagement_dir)
    matches = []
    for hostname in hosts:
        request_dir = layout.request_dir(
            engagement_dir.parent, engagement_dir.name, hostname, args.request_id,
        )
        state_path = request_dir / "state.json"
        if not state_path.is_file() and not any(settings_path(request_dir, policy_backed=policy).exists() for policy in (True, False)):
            continue
        state = requests.read_state(state_path)
        if not host and state.get("client_id") != args.client_id:
            continue
        policy_backed = bool(state.get("collection_resolution")) or settings_path(request_dir, policy_backed=True).exists()
        path = settings_path(request_dir, policy_backed=policy_backed)
        # Ordinary legacy reviews predate the separate settings receipt.
        preflight = state.get("artifact_preflight") or {}
        has_origin = preflight.get("server_identity") or preflight.get("api_client_sha256")
        if (path.exists() or policy_backed or getattr(args, "expected_flow_set", None)
                or (has_origin and path.with_name("request-analysis.json").is_file())):
            matches.append((hostname, state, path))
    if len(matches) > 1:
        raise RuntimeError("Multiple host directories contain this exact group request. Select --host.")
    return matches[0] if matches else None


def validate_origin(state, current, org_id):
    preflight = state.get("artifact_preflight") or {}
    if preflight.get("org_id") and resolve_org_id(preflight["org_id"]) != org_id:
        raise RuntimeError("Saved request belongs to a different Velociraptor organization (org_id).")
    return validate_source(preflight, current)


def checkpoint_contract(path, identity):
    """Only inherit a review mode from a matching, intact request checkpoint."""
    if not path.is_file():
        return None
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (not isinstance(saved, dict) or saved.get("schema_version") != checkpoints.REQUEST_CHECKPOINT_SCHEMA_VERSION
            or any(saved.get(key) != identity[key] for key in ("hostname", "client_id", "request_id"))
            or not checkpoints.request_checkpoint_valid(saved)):
        return None
    return saved.get("analysis_contract", triage_mode.LEGACY)


def read_verified_settings(path, identity, *, source_verified):
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
        fingerprint = receipt.pop("fingerprint")
        identity_fields = ("investigation_id", "hostname", "client_id", "request_id", "org_id")
        if (
            receipt.get("schema_version") != 1
            or receipt.get("analysis_contract", triage_mode.LEGACY) not in {triage_mode.LEGACY, triage_mode.P2}
            or sha256_json(receipt) != fingerprint
            or any(receipt["identity"].get(key) != identity[key] for key in identity_fields)
            or (
                set(receipt["settings"]) not in (set(FIELDS), set(FIELDS) - {"route_profile"})
                and not (receipt["settings"] == {} and "analysis_contract" in receipt)
            )
        ):
            raise ValueError("identity or fingerprint mismatch")
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RuntimeError(f"Invalid group review settings for exact request: {path}") from exc
    if not validate_source(receipt["identity"], identity) and not source_verified:
        raise RuntimeError("Saved group review has no verified Velociraptor server identity.")
    return receipt


def write(path, args, identity, *, source_verified=False, contract_only=False):
    settings = {name: getattr(args, name, None) for name in FIELDS}
    if settings["route_profile"] is None:
        del settings["route_profile"]  # Preserve existing version-1 receipts.
    previous = None
    if path.exists():
        previous = read_verified_settings(path, identity, source_verified=source_verified)
        # A generated one-shot continuation changes the wait for this call only.
        one_shot = getattr(args, "review_ready", False) or getattr(args, "expected_flow_set", None)
        if one_shot and settings["poll_timeout_seconds"] == 0 and previous["settings"]:
            settings["poll_timeout_seconds"] = previous["settings"]["poll_timeout_seconds"]
    # A completed ordinary host review needs only the contract to continue.
    # Keep the explicit settings and model pins of an existing group/partial receipt.
    contract_only = contract_only and not (previous and previous["settings"])
    receipt = {
        "schema_version": 1,
        "identity": identity,
        "settings": {} if contract_only else settings,
        "execution_fingerprint": "" if contract_only else getattr(args, "_group_execution_fingerprint", ""),
        **({"analysis_contract": triage_mode.selected()} if contract_only or triage_mode.enabled() else {}),
    }
    write_json_atomic(path, {**receipt, "fingerprint": sha256_json(receipt)}, sort_keys=True)


def restore(path, args, identity, parser, *, source_verified=False):
    receipt = read_verified_settings(path, identity, source_verified=source_verified)
    if getattr(args, "rebuild_host_summary", False):
        return
    # Version 1 only recorded split reviews. An absent marker on a verified
    # receipt is legacy, unlike a request that has never been reviewed.
    args._saved_analysis_contract = receipt.get("analysis_contract", triage_mode.LEGACY)
    if not receipt["settings"]:
        return
    explicit = getattr(args, "_explicit_resume_fields", None)
    if explicit is None:
        # Library callers may pass a namespace directly without raw CLI tokens.
        explicit = {
            name for name in FIELDS
            if getattr(args, name, None) not in (None, parser.get_default(name))
        }
    for name, value in receipt["settings"].items():
        if name not in explicit:
            setattr(args, name, value)
    model_fields = explicit.intersection((*model_options.ROUTE_FIELDS, *model_options.BUDGET_FIELDS))
    model_changed = any(
        getattr(args, name) != receipt["settings"].get(name) for name in model_fields
    )
    args._expected_group_execution = "" if model_changed else receipt["execution_fingerprint"]
