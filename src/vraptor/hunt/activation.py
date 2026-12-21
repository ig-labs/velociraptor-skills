"""Exact activation. Preview and commit are both derived from native hunt metadata."""
from __future__ import annotations

from vraptor import case_layout
from vraptor.collect import requests as collection
from vraptor.common.hashing import sha256_json
from vraptor.hunt import operations as native
from vraptor.hunt.submission import Submission


def blocked(reason):
    return {
        "action": "activation_blocked", "status": "incomplete", "mutation_performed": False,
        "reason": reason, "human_summary": "Activation blocked. " + reason,
    }


def reject_conflicts(args):
    if args.activate_paused and (args.force_run or args.start_paused or getattr(args, "authorize_template_create", False)):
        raise ValueError("--activate-paused cannot create a hunt or be combined with creation options.")


def guarded(args, journal, execute):
    """Normalize preflight failures only. A recorded intent always requires reconciliation."""
    if not getattr(args, "activate_paused", False):
        return execute()
    try:
        return execute()
    except (ValueError, RuntimeError, OSError, collection.grpc.RpcError) as error:
        if journal.record["requests"]:
            raise
        return blocked(f"Cannot verify the saved hunt and target before activation ({type(error).__name__}).")


def binding(row):
    """Exclude activity counters but bind the complete compiled request, scope and native generation."""
    return sha256_json([
        row.get("hunt_id"), row.get("start_request"), row.get("condition"),
        str(row.get("create_time") or row.get("created_raw") or ""),
        str(row.get("expires") or row.get("expires_raw") or ""), str(row.get("creator") or ""),
        row.get("hunt_description"), native.hunt_target_os(row),
        native.hunt_scope_labels(row, "include_labels"), native.hunt_scope_labels(row, "exclude_labels"),
    ])


def validate(row, case, hunt_id, *, creation=False, recovery=False):
    if not row or row.get("hunt_id") != hunt_id:
        raise ValueError("The exact native hunt ID could not be verified.")
    if native.classify_hunt_candidate(row, case, parameters_compatible=True)[0] != native.HUNT_CANDIDATE_EXACT_CASE:
        raise ValueError("The hunt does not belong unambiguously to the requested engagement.")
    if not recovery and native.normalize_hunt_state(row.get("state")) not in {"PAUSED", "RUNNING"}:
        raise ValueError("Only a PAUSED or already RUNNING hunt is eligible.")
    scope = native.hunt_target_scope(row)
    mode = native.hunt_scope_mode_from_row(row)
    if (mode == "invalid_mixed" or (mode == "unscoped" and not creation)
            or (scope.server_os and scope.server_os not in native.TARGET_CHOICES)):
        raise ValueError("Missing, mixed or unsupported target scope.")
    # Native scheduling uses condition alone. A missing condition means every
    # client, even if a descriptive field claims a narrower selection.
    condition = row.get("condition") or {}
    if not isinstance(condition, dict) or set(condition) - {"labels", "excluded_labels", "os"}:
        raise ValueError("Unrecognized native target condition.")
    for key in ("labels", "excluded_labels"):
        if key in condition:
            field = condition[key]
            labels = field.get("label") if isinstance(field, dict) else None
            # Protobuf readback may spell "no exclusions" as an empty list.
            # The independent native scope comparison below still has to match.
            if key == "excluded_labels" and field == {"label": []}:
                continue
            if (not isinstance(labels, list) or not labels
                    or any(not isinstance(label, str) or not label.strip() or label.strip() != label for label in labels)):
                raise ValueError("Unrecognized native label condition.")
            if not creation and any(label.lower() == "all" for label in labels):
                raise ValueError("Universal labels are unsafe for activation.")
    native.raise_for_hunt_scope_validation_errors({"condition": condition}, scope)
    for key in ("include_labels", "exclude_labels", "os"):
        if key in row:
            native.raise_for_hunt_scope_validation_errors(
                {"condition": condition, "start_request": {key: row[key]}}, scope
            )
    start = row.get("start_request")
    if not isinstance(start, dict):
        raise ValueError("No authoritative start_request.")
    specs = start.get("specs")
    names = [s.get("artifact") for s in specs if isinstance(s, dict)] if isinstance(specs, list) else []
    if (not names or len(names) != len(specs) or any(not isinstance(name, str) or not name for name in names)
            or len(set(name.casefold() for name in names)) != len(names)
            or sorted(names) != sorted(collection.normalize_artifacts(start.get("artifacts")))
            or (row.get("artifacts") and sorted(names) != sorted(collection.normalize_artifacts(row["artifacts"])))):
        raise ValueError("The authoritative artifact bundle is incomplete or ambiguous.")
    for spec in specs:
        params = spec.get("parameters", {})
        if (not isinstance(params, dict) or not native.unique_env_keys(params.get("env", []))
                or any(not isinstance(v.get("key"), str) for v in params.get("env", []))):
            raise ValueError("Unverifiable artifact parameters in start_request.")
        if "timeout" in spec and not str(spec["timeout"]).isdecimal():
            raise ValueError("Unverifiable artifact timeout in start_request.")
    request = native.resolve_request_from_hunt_row(row)
    native.raise_for_hunt_validation_errors(row, request)
    return request


def creation_identity(request, scope):
    # The label service normalizes case. Compare all other fields exactly.
    return native.hunt_run_identity(
        request, scope.server_os, [v.lower() for v in scope.include_labels],
        [v.lower() for v in scope.exclude_labels],
    )["sha256"]


def validate_creation(row, case, item, *, recovery=False):
    request = validate(row, case, item["hunt_id"], creation=True, recovery=recovery)
    if (item["tag"] not in native.hunt_tags(row)
            or item["identity_sha256"] != creation_identity(request, native.hunt_target_scope(row))):
        raise ValueError("New hunt does not match its request tag, scope or artifact bundle.")


def recheck(api, case, hunt_id, expected):
    row = native.query_single_hunt(api, hunt_id)
    validate(row, case, hunt_id)
    if binding(row) != expected:
        raise ValueError("The approved hunt request or scope changed before activation.")
    return row


def prepare_group(members, checks):
    """Authorize only the complete preflighted artifact bundle, even if several selectors share one ID."""
    by_id = {}
    authority = checks[0].get("activation_authority")
    for (_, args), check in zip(members, checks, strict=True):
        best = check.get("best_match") or {}
        if check.get("activation_candidate_count") != 1 or not check.get("activation_binding"):
            return blocked("No unique reusable current-case hunt for every artifact. Use hunt resume with an exact ID.")
        if not authority or authority != check.get("activation_authority"):
            return blocked("Server or organization changed during preflight.")
        args.activation_authority = authority
        by_id.setdefault(best["hunt_id"], []).append((args, check))
    for hunt_id, plans in by_id.items():
        selected = {item["artifact"].casefold() for _, check in plans
                    for item in check["best_match"]["matched_requested_specs"]}
        if len({check["activation_binding"] for _, check in plans}) != 1:
            return blocked(f"Hunt {hunt_id} changed during preflight.")
        for args, check in plans:
            best = check["best_match"]
            if selected != {name.casefold() for name in best["source_artifact_set"]} or len(selected) != best["hunt_spec_count"]:
                return blocked(f"Selection does not cover the entire {hunt_id} bundle.")
            args.activation_binding = check["activation_binding"]
            args.activation_hunt_id = hunt_id
    return None


def resume(args, root, client, org):
    """Preview by default. A supplied digest commits exactly the reviewed bundle and point-in-time roster."""
    case = args.investigation_id
    hunt_id = case_layout.safe_component(args.hunt_id, label="hunt ID")
    if not hunt_id.startswith("H."):
        return blocked("An exact native H.ID is required.")

    def perform(journal):
        with collection.VeloApiClient(client, org_id=org) as api:
            try:
                row = native.query_single_hunt(api, hunt_id)
                request = validate(row, case, hunt_id)
                authority = collection.submission_authority(api)
            except (ValueError, RuntimeError, TypeError):
                return blocked("Native hunt identity, scope or compiled parameters could not be verified.")
            if authority["org_id"] != collection.resolve_org_id(org):
                return blocked("The connected organization differs from the requested organization.")
            inventory = None
            if native.normalize_hunt_state(row["state"]) == "PAUSED":
                try:
                    inventory = native.refresh_hunt_status(api, hunt_id, hunt_row=row)
                    if inventory.get("flow_inventory_status"):
                        directory = case_layout.hunt_dir(root, case, hunt_id)
                        for filename in ("baseline-targets.json", "state.json"):
                            path = directory / filename
                            if path.exists() and native.has_contradictory_flow_observation(native.read_json(path)):
                                return blocked("A prior flow observation contradicts the missing native index.")
                except (ValueError, RuntimeError, OSError, collection.grpc.RpcError):
                    return blocked("Cannot verify the paused hunt's flow inventory.")
            scope = native.hunt_target_scope(row)
            target_os = "linux" if getattr(args, "linux_live_label", None) and scope.mode == "label" else scope.server_os
            target = (target_os, list(scope.include_labels), list(scope.exclude_labels))
            signature = binding(row)
            preview = {
                **authority, "investigation_id": case, "hunt_id": hunt_id,
                "state": native.normalize_hunt_state(row["state"]), "last_start": row.get("start_time") or 0,
                "target_scope_mode": scope.mode, "server_target_os": scope.server_os,
                "include_labels": target[1], "exclude_labels": target[2],
                "artifacts": [{"artifact": spec.artifact, "parameters": sorted(spec.env),
                               "parameter_sha256": sha256_json(spec.env), "timeout_seconds": spec.timeout_seconds}
                              for spec in request.expected_specs],
                "request_sha256": signature, "mutation_performed": False,
            }
            try:
                targets = native.query_scope_clients(api, *target)
                preview.update(native.linux_live_binding(
                    api, args, scope, request, targets=targets, row=row, case_root=root,
                ))
            except (ValueError, RuntimeError) as error:
                return blocked(str(error))
            roster = sha256_json(sorted(item["client_id"] for item in targets))
            preview.update(target_count=len(targets), roster_sha256=roster)
            approved = {**preview, "state": "PAUSED"}
            digest = sha256_json(approved)
            if inventory:
                preview["flow_inventory_status"] = inventory.get("flow_inventory_status", "observed")
                preview["flow_count"] = inventory.get("flow_count")
            if args.approve_sha256 and args.approve_sha256 != digest:
                # A successful activation changes start_time. Only a verified
                # receipt can explain that change, and only while still running.
                if preview["state"] != "RUNNING" or not journal.verified_activation(approved, args.approve_sha256):
                    return blocked("Approval no longer matches the server, hunt, start time, roster or request. Preview again.")
            if preview["state"] == "RUNNING":
                return {**preview, "action": "already_running"}
            if not args.approve_sha256:
                return {**preview, "action": "preview_hunt_activation", "approval_sha256": digest}
            from vraptor.results import require_remote_mutation
            require_remote_mutation("start_hunt")
            try:
                fresh = recheck(api, case, hunt_id, signature)
            except (ValueError, RuntimeError, TypeError):
                return blocked("The native request or target scope changed before activation.")
            if collection.submission_authority(api) != authority:
                return blocked("Server or organization changed before activation.")
            if native.normalize_hunt_state(fresh["state"]) == "RUNNING":
                return {**preview, "state": "RUNNING", "action": "already_running"}
            if (fresh.get("start_time") or 0) != preview["last_start"]:
                return blocked("Hunt start time changed before activation. Preview again.")
            if inventory.get("flow_inventory_status") and not native.unstarted_hunt_with_zero_counters(fresh, hunt_id):
                return blocked("Hunt activity changed after the missing index check.")
            try:
                targets = native.query_scope_clients(api, *target)
                if sha256_json(sorted(item["client_id"] for item in targets)) != roster:
                    return blocked("Target roster changed before activation. Preview again.")
                native.linux_live_binding(api, args, scope, request, targets=targets, row=fresh, case_root=root)
            except (ValueError, RuntimeError) as error:
                return blocked(str(error))
            baseline = native.capture_baseline_snapshot(
                api, case, hunt_id, *target, capture_reason="captured_activated_paused_hunt",
                targets=targets, case_root=root,
            )
            journal.record["authority"] = authority
            journal.before(api, "activate", digest, hunt_id, binding_sha256=signature,
                           previous_start=preview["last_start"])
            native.start_hunt(api, hunt_id)
            journal.returned(hunt_id)
            observed = native.query_single_hunt(api, hunt_id)
            if (not observed or binding(observed) != signature
                    or native.normalize_hunt_state(observed.get("state")) != "RUNNING"):
                raise RuntimeError("Cannot verify the activated hunt.")
            journal.observed(api, hunt_id, "RUNNING")
            return {**preview, "action": "activated_paused_hunt", "state": "RUNNING", "mutation_performed": True,
                    "baseline_targets_file": baseline["baseline_targets_file"]}

    if args.approve_sha256:
        return Submission(root, case, "").run(client, org, perform)
    return perform(None)
