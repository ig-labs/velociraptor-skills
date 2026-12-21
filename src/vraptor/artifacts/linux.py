#!/usr/bin/env python3
"""Inventory-validated Linux host-analysis planning."""

from __future__ import annotations

from vraptor.resources import resource_root

import argparse
import hashlib
import json
import re
import shlex
import sys
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vraptor.autoruns.linux import ARTIFACT as LINUX_AUTORUNS
from vraptor.common.atomic_io import write_json_atomic
from vraptor.common.hashing import sha256_json


SCHEMA_VERSION = 1
CONTRACT_PATH = (
    resource_root() / "contracts"
    / "velociraptor-linux-host-profile.json"
)
INPUT_NAMES = {
    "date_after",
    "date_before",
    "document_root",
    "estimated_log_bytes",
    "application_context",
    "log_format",
    "path_glob",
    "log_glob",
    "log_timezone",
    "max_log_bytes",
    "search_regex",
    "server_role",
    "web_root",
    "yara_rule",
}
SELECTION_MODES = {"first_available", "first_applicable", "all_available"}
DISTROS = {"debian", "rhel", "suse"}
TARGET_MODES = ("live", "mapped-disk")
DISK_TIMELINE = "disk-timeline"
DISK_REVIEW = "disk-review"
DISK_REVIEW_ARTIFACTS = {
    "monitoring": "Custom.Linux.Disk.Monitoring",
    "persistence": "Custom.Linux.Disk.Persistence",
    "package-history": "Custom.Linux.Disk.PackageHistory",
}


def _string_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise RuntimeError(f"{label} must be a list of non-empty strings.")
    output: list[str] = []
    for item in value:
        if item not in output:
            output.append(item)
    return output


def load_contract(path: Path | str = CONTRACT_PATH, *, mode: str = "") -> dict[str, Any]:
    source = Path(path).expanduser().resolve()
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RuntimeError(f"Linux host profile {source} could not be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Linux host profile {source} is invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"Linux host profile {source} must be an object.")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError(
            f"Linux host profile {source} schema_version must be {SCHEMA_VERSION}."
        )
    if payload.get("canonical_skill") != "velociraptor-host-analysis":
        raise RuntimeError(
            "Linux host profile canonical_skill must be 'velociraptor-host-analysis'."
        )
    modes = payload.get("modes")
    focuses = payload.get("focuses")
    capabilities = payload.get("capabilities")
    if not isinstance(modes, dict) or set(modes) != {
        "triage",
        "standard",
        "deep",
        "timeline",
    }:
        raise RuntimeError(
            "Linux host profile requires triage, standard, deep, and timeline modes."
        )
    if not isinstance(focuses, dict) or not focuses:
        raise RuntimeError("Linux host profile requires deep-analysis focuses.")
    if not isinstance(capabilities, dict) or not capabilities:
        raise RuntimeError("Linux host profile requires capabilities.")

    # Each disk extension is opt-in. Preserve the entire normalized profile
    # pinned by existing requests, including disk-timeline requests.
    extension = payload.pop("disk_timeline", None)
    review = payload.pop("disk_review", None)
    if mode == DISK_TIMELINE:
        if not isinstance(extension, dict) or set(extension) != {"mode", "capability"}:
            raise RuntimeError("The Linux profile requires a disk_timeline mode and capability.")
        modes[DISK_TIMELINE] = extension["mode"]
        capabilities["disk_timeline"] = extension["capability"]
    elif mode == DISK_REVIEW:
        if not isinstance(review, dict) or review.keys() != DISK_REVIEW_ARTIFACTS.keys():
            raise RuntimeError("The Linux profile requires all disk_review focuses.")
        # Each named focus is a separate acquisition. In particular, persistence
        # must not inherit the ordinary deep profile's collection set.
        modes = {DISK_REVIEW: {"required_capabilities": [], "optional_capabilities": [],
                               "requires_time_bounds": False, "requires_focus": True}}
        focuses, capabilities = {}, {}
        for focus_id, artifact in DISK_REVIEW_ARTIFACTS.items():
            metadata = review[focus_id]
            if not isinstance(metadata, dict) or set(metadata) != {"purpose", "mapped_scope", "limitations"}:
                raise RuntimeError(f"Invalid Linux disk_review metadata for {focus_id}.")
            role = "disk_" + focus_id.replace("-", "_")
            focuses[focus_id] = {"required_capabilities": [role], "optional_capabilities": []}
            capabilities[role] = {
                **metadata, "mapped_only": True, "selection": "first_available",
                "volatility": "historical", "candidates": [{"artifact": artifact}],
            }
        payload.update(modes=modes, focuses=focuses, capabilities=capabilities)

    referenced: set[str] = set()
    for mode_id, definition in modes.items():
        if not isinstance(definition, dict):
            raise RuntimeError(f"Linux mode {mode_id!r} must be an object.")
        for key in ("required_capabilities", "optional_capabilities"):
            items = _string_list(definition.get(key), f"Linux mode {mode_id!r}.{key}")
            if key == "required_capabilities" and not items and mode_id != DISK_REVIEW:
                raise RuntimeError(f"Linux mode {mode_id!r} requires capabilities.")
            definition[key] = items
            referenced.update(items)
        for key in ("requires_time_bounds", "requires_focus"):
            if not isinstance(definition.get(key), bool):
                raise RuntimeError(f"Linux mode {mode_id!r}.{key} must be boolean.")

    for focus_id, focus in focuses.items():
        if not isinstance(focus, dict):
            raise RuntimeError(f"Linux focus {focus_id!r} must be an object.")
        for key in ("required_capabilities", "optional_capabilities"):
            items = _string_list(focus.get(key), f"Linux focus {focus_id!r}.{key}")
            focus[key] = items
            referenced.update(items)
        required_inputs = focus.get("required_inputs", [])
        if not isinstance(required_inputs, list):
            raise RuntimeError(
                f"Linux focus {focus_id!r}.required_inputs must be a list."
            )
        required_inputs = (
            _string_list(
                required_inputs,
                f"Linux focus {focus_id!r}.required_inputs",
            )
            if required_inputs
            else []
        )
        unknown_inputs = sorted(set(required_inputs) - INPUT_NAMES)
        if unknown_inputs:
            raise RuntimeError(
                f"Linux focus {focus_id!r} uses unknown inputs: "
                + ", ".join(unknown_inputs)
            )
        focus["required_inputs"] = required_inputs

    for group_id, group in (*modes.items(), *focuses.items()):
        if "mapped_capabilities" in group:
            mapped = _string_list(group["mapped_capabilities"], f"Linux {group_id!r}.mapped_capabilities")
            group["mapped_capabilities"] = mapped
            referenced.update(mapped)
        if "recommended_capabilities" in group:
            recommended = _string_list(
                group["recommended_capabilities"], f"Linux {group_id!r}.recommended_capabilities"
            )
            if set(recommended) & set(group["required_capabilities"] + group["optional_capabilities"]):
                raise RuntimeError(f"Linux {group_id!r} has conflicting capability requirements.")
            group["recommended_capabilities"] = recommended
            referenced.update(recommended)

    for capability_id, capability in capabilities.items():
        if not isinstance(capability, dict):
            raise RuntimeError(f"Linux capability {capability_id!r} must be an object.")
        if not isinstance(capability.get("explicit_only", False), bool):
            raise RuntimeError(f"Linux capability {capability_id!r}.explicit_only must be boolean.")
        if not isinstance(capability.get("mapped_only", False), bool):
            raise RuntimeError(f"Linux capability {capability_id!r}.mapped_only must be boolean.")
        for key in ("mapped_exclusion", "mapped_scope"):
            if key in capability and (not isinstance(capability[key], str) or not capability[key].strip()):
                raise RuntimeError(f"Linux capability {capability_id!r}.{key} must be a non-empty string.")
        for key in ("purpose", "volatility", "limitations"):
            if not str(capability.get(key) or "").strip():
                raise RuntimeError(
                    f"Linux capability {capability_id!r} requires {key}."
                )
        selection = str(capability.get("selection") or "")
        if selection not in SELECTION_MODES:
            raise RuntimeError(
                f"Linux capability {capability_id!r} has unsupported selection "
                f"{selection!r}."
            )
        required_inputs = capability.get("required_inputs", [])
        if not isinstance(required_inputs, list):
            raise RuntimeError(
                f"Linux capability {capability_id!r}.required_inputs must be a list."
            )
        required_inputs = _string_list(
            required_inputs,
            f"Linux capability {capability_id!r}.required_inputs",
        ) if required_inputs else []
        unknown_inputs = sorted(set(required_inputs) - INPUT_NAMES)
        if unknown_inputs:
            raise RuntimeError(
                f"Linux capability {capability_id!r} uses unknown inputs: "
                + ", ".join(unknown_inputs)
            )
        capability["required_inputs"] = required_inputs
        candidates = capability.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise RuntimeError(
                f"Linux capability {capability_id!r} requires candidates."
            )
        candidate_names: list[str] = []
        for index, candidate in enumerate(candidates):
            if not isinstance(candidate, dict):
                raise RuntimeError(
                    f"Linux capability {capability_id!r} candidate {index} "
                    "must be an object."
                )
            artifact = str(candidate.get("artifact") or "").strip()
            if not artifact:
                raise RuntimeError(
                    f"Linux capability {capability_id!r} candidate {index} "
                    "requires artifact."
                )
            candidate_names.append(artifact)
            if capability.get("mapped_only") and artifact == "Linux.Sys.LogHunter":
                # Include the shared exclusion regex in each exact candidate
                # binding and the profile digest, including during saved-plan reuse.
                env = candidate.get("fixed_env")
                if not isinstance(env, dict) or set(env) != {"TargetFiles", "SearchRegex"}:
                    raise RuntimeError(f"Linux disk capability {capability_id!r} requires a fixed search scope.")
                env["FilterRegex"] = payload.get("mapped_log_filter")
            applicability = candidate.get("applicability")
            if applicability is not None and applicability not in DISTROS:
                raise RuntimeError(
                    f"Linux candidate {artifact!r} has unsupported applicability "
                    f"{applicability!r}."
                )
            for key in ("parameter_map", "fixed_env", "mapped_env"):
                mapping = candidate.get(key, {})
                if not isinstance(mapping, dict) or any(
                    not isinstance(map_key, str)
                    or not map_key.strip()
                    or not isinstance(map_value, str)
                    or not map_value.strip()
                    for map_key, map_value in mapping.items()
                ):
                    raise RuntimeError(
                        f"Linux candidate {artifact!r}.{key} must map strings to strings."
                    )
                if key == "parameter_map":
                    unknown = sorted(set(mapping) - INPUT_NAMES)
                    if unknown:
                        raise RuntimeError(
                            f"Linux candidate {artifact!r} maps unknown inputs: "
                            + ", ".join(unknown)
                        )
        if len(candidate_names) != len(set(candidate_names)):
            raise RuntimeError(
                f"Linux capability {capability_id!r} candidate artifacts must be unique."
            )
    missing = sorted(referenced - set(capabilities))
    if missing:
        raise RuntimeError(
            "Linux modes or focuses reference unknown capabilities: "
            + ", ".join(missing)
        )
    for group in (*modes.values(), *focuses.values()):
        for key in ("required_capabilities", "optional_capabilities", "recommended_capabilities", "mapped_capabilities"):
            for item in group.get(key, []):
                disk_required = (mode == DISK_REVIEW or group is modes.get(DISK_TIMELINE)) and key == "required_capabilities"
                if capabilities[item].get("mapped_only", False) != (key == "mapped_capabilities" or disk_required):
                    raise RuntimeError(f"Linux capability {item!r} has conflicting acquisition modes.")
    return deepcopy(payload)


def inventory_parameters(row: dict[str, Any]) -> set[str]:
    values = row.get("parameter_names")
    if isinstance(values, list):
        return {str(item) for item in values if str(item).strip()}
    csv_value = str(row.get("parameter_names_csv") or "")
    if csv_value:
        return {item.strip() for item in csv_value.split(",") if item.strip()}
    parameters = row.get("parameters")
    if isinstance(parameters, list):
        return {
            str(item.get("name"))
            for item in parameters
            if isinstance(item, dict) and str(item.get("name") or "").strip()
        }
    return set()


def autoruns_root_issue(row: dict[str, Any]) -> str:
    """Check both exported and live definitions, as omitted arguments inherit defaults."""
    if str(row.get("name", "")).casefold() != LINUX_AUTORUNS.casefold():
        return ""
    parameters = row.get("parameters")
    if parameters is None and "parameters_json" in row:
        try:
            parameters = json.loads(row["parameters_json"])
        except (TypeError, ValueError):
            return "unable to verify the Autoruns Root default"
    if parameters is not None and (
        not isinstance(parameters, list) or not all(isinstance(item, dict) for item in parameters)
    ):
        return "unable to verify the Autoruns Root default"
    roots = [
        param for param in parameters or []
        if str(param.get("name") or "").strip().casefold() == "root"
    ]
    if not roots and any(key.casefold() == "root" for key in inventory_parameters(row)):
        return "unable to verify the Autoruns Root default"
    if any(param.get("default") not in (None, "") for param in roots):
        return "live Autoruns requires an empty Root default"
    return ""


def load_inventory(path: Path | str) -> tuple[list[dict[str, Any]], str]:
    source = Path(path).expanduser().resolve()
    try:
        raw = source.read_bytes()
        payload = json.loads(raw)
    except OSError as exc:
        raise RuntimeError(f"Artifact inventory {source} could not be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Artifact inventory {source} is invalid JSON: {exc}") from exc
    if not isinstance(payload, list):
        raise RuntimeError(
            "Artifact inventory must be artifact_definitions_inventory.json list output."
        )
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict) or not str(item.get("name") or "").strip():
            raise RuntimeError(f"Artifact inventory row {index} requires name.")
        rows.append(dict(item))
    return rows, hashlib.sha256(raw).hexdigest()


def dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def bounded_path(value: str) -> bool:
    normalized = value.strip()
    return bool(
        normalized
        and normalized.startswith("/")
        and "\x00" not in normalized
        and "\n" not in normalized
        and "\r" not in normalized
        and normalized not in {"/", "/**", "/**/*", "*", "**", "**/*"}
        and len(normalized) >= 4
    )


def parse_bounded_time(value: str, label: str) -> datetime:
    normalized = value.strip()
    try:
        parsed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuntimeError(f"Linux input {label!r} must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        raise RuntimeError(
            f"Linux input {label!r} must include an explicit timezone."
        )
    return parsed


def validate_disk_timeline(inputs: dict[str, str]) -> None:
    """One literal top-level directory, one bounded glob and a strict open interval."""
    if (not isinstance(inputs, dict) or set(inputs) != {"path_glob", "date_after", "date_before"}
            or not all(isinstance(value, str) for value in inputs.values())):
        raise RuntimeError("Linux disk-timeline requires --path-glob, --date-after and --date-before.")
    path = inputs["path_glob"]
    parts = path.split("/")
    if (len(parts) < 3 or parts[0] or parts[1].casefold() in {"proc", "sys", "dev", "run", "snap"}
            or parts.count("**") > 1 or any("**" in part and part != "**" for part in parts)
            or not re.fullmatch(r"[\w.+-]+", parts[1])
            or any(part in {".", ".."} or not re.fullmatch(r"[\w.+*? -]+", part) for part in parts[1:])
            or path != path.strip()):
        raise RuntimeError("Linux disk-timeline requires one bounded --path-glob below a literal directory.")
    dates = []
    for key in ("date_after", "date_before"):
        if not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", inputs[key],
        ):
            raise RuntimeError(f"Linux {key} requires an ISO-8601 timestamp with seconds and explicit timezone.")
        try:
            instant = parse_bounded_time(inputs[key], key).astimezone(timezone.utc)
        except OverflowError as exc:
            raise RuntimeError(f"Linux {key} is outside the supported UTC range.") from exc
        if instant.year == 1:
            raise RuntimeError(f"Linux {key} cannot be a Velociraptor zero timestamp.")
        dates.append(instant)
    if dates[0] >= dates[1]:
        raise RuntimeError("Linux date_after must be earlier than date_before.")


def low_selectivity_search(value: str) -> bool:
    normalized = re.sub(r"^\(\?[a-zA-Z-]+\)", "", value.strip()).casefold()
    tokens = re.findall(r"[a-z0-9._=-]{3,}", normalized)
    generic = {
        "get",
        "post",
        "head",
        "put",
        "delete",
        "options",
        "patch",
        "http",
        "https",
        "request",
        "response",
        "200",
        "201",
        "204",
        "301",
        "302",
        "400",
        "401",
        "403",
        "404",
        "500",
        "502",
        "503",
    }
    selective = [
        token
        for token in tokens
        if token not in generic and len(token.strip(".-_=")) >= 3
    ]
    return not selective


def validate_server_context(values: dict[str, str]) -> None:
    for name in ("server_role", "application_context", "log_format"):
        value = values.get(name, "")
        if value and len(value) < 3:
            raise RuntimeError(
                f"Linux web input {name!r} must be descriptive, not a placeholder."
            )
    timezone = values.get("log_timezone", "")
    if timezone and not re.fullmatch(
        r"(?:UTC|Z|[+-]\d{2}:\d{2}|[A-Za-z]+/[A-Za-z0-9_+-]+)",
        timezone,
    ):
        raise RuntimeError(
            "Linux web input 'log_timezone' must be UTC, Z, an explicit "
            "offset, or an IANA-style timezone."
        )


def validate_log_preflight(values: dict[str, str]) -> None:
    parsed: dict[str, int] = {}
    for name in ("estimated_log_bytes", "max_log_bytes"):
        value = values.get(name, "")
        if not value:
            continue
        try:
            parsed[name] = int(value)
        except ValueError as exc:
            raise RuntimeError(f"Linux input {name!r} must be an integer.") from exc
        if parsed[name] < 0 or (name == "max_log_bytes" and parsed[name] == 0):
            raise RuntimeError(f"Linux input {name!r} must be positive.")
    if (
        "estimated_log_bytes" in parsed
        and "max_log_bytes" in parsed
        and parsed["estimated_log_bytes"] > parsed["max_log_bytes"]
    ):
        raise RuntimeError(
            "Estimated Linux log bytes exceed the operator's maximum; "
            "narrow the log glob before LogHunter collection."
        )


def selected_capability_ids(
    contract: dict[str, Any],
    mode: str,
    focuses: list[str],
) -> tuple[list[str], list[str]]:
    mode_contract = contract["modes"][mode]
    required = list(mode_contract["required_capabilities"])
    optional = list(mode_contract["optional_capabilities"])
    for focus in focuses:
        focus_contract = contract["focuses"][focus]
        required.extend(focus_contract["required_capabilities"])
        optional.extend(focus_contract["optional_capabilities"])
    required = dedupe(required)
    optional = [item for item in dedupe(optional) if item not in required]
    return required, optional


def mapped_exclusion(capability: dict[str, Any]) -> str:
    """Return the reason a source cannot be used against a mapped Linux disk."""
    if reason := capability.get("mapped_exclusion"):
        return reason
    if capability["volatility"] == "live":
        return "Requires live client state."
    return ""


def candidate_env(
    candidate: dict[str, Any], inputs: dict[str, str], *, target_mode: str | None = None,
) -> dict[str, str]:
    env = {
        str(key): str(value)
        for key, value in dict(candidate.get("fixed_env") or {}).items()
    }
    for input_name, parameter_name in dict(candidate.get("parameter_map") or {}).items():
        value = str(inputs.get(input_name) or "").strip()
        if value:
            env[str(parameter_name)] = value
    if target_mode == "mapped-disk":
        env.update(candidate.get("mapped_env", {}))
    return dict(sorted(env.items()))


def command_for(
    action: str,
    *,
    investigation_id: str,
    client_id: str,
    artifact: str,
    env: dict[str, str],
    analysis_inputs: dict[str, str],
) -> str:
    parts = [
        "vraptor",
        "collect",
        action,
        "--investigation-id",
        investigation_id,
        "--client-id",
        client_id,
        "--artifact",
        artifact,
    ]
    for key, value in env.items():
        parts.extend(["--env", f"{key}={value}"])
    for key, value in analysis_inputs.items():
        parts.extend(["--analysis-input", f"{key}={value}"])
    return shlex.join(parts)


def build_plan(
    *,
    inventory_rows: list[dict[str, Any]],
    inventory_sha256: str,
    mode: str,
    target_mode: str | None = None,
    skip_autoruns: bool = False,
    focuses: list[str] | None = None,
    include_optional: list[str] | None = None,
    distro: str | None = None,
    inputs: dict[str, str] | None = None,
    investigation_id: str = "INVESTIGATION_ID",
    client_id: str = "CLIENT_ID",
    contract: dict[str, Any] | None = None,
) -> dict[str, Any]:
    active = contract or load_contract(mode=mode)
    if mode in (DISK_TIMELINE, DISK_REVIEW) and target_mode != "mapped-disk":
        raise RuntimeError(f"Linux {mode} requires --target-mode mapped-disk.")
    if mode == DISK_REVIEW and (include_optional or distro):
        raise RuntimeError("Linux disk-review accepts --focus selections only.")
    if target_mode is not None and target_mode not in TARGET_MODES:
        raise RuntimeError(f"Unsupported Linux target mode {target_mode!r}.")
    if mode not in active["modes"]:
        raise RuntimeError(f"Unsupported Linux mode {mode!r}.")
    focus_values = dedupe(list(focuses or []))
    unknown_focuses = sorted(set(focus_values) - set(active["focuses"]))
    if unknown_focuses:
        raise RuntimeError("Unknown Linux focuses: " + ", ".join(unknown_focuses))
    mode_contract = active["modes"][mode]
    if mode_contract["requires_focus"] and not focus_values:
        raise RuntimeError(f"Linux {mode} mode requires at least one --focus.")
    if mode not in ("deep", DISK_REVIEW) and focus_values:
        raise RuntimeError("--focus is supported only with --mode deep or disk-review.")
    if distro is not None and distro not in DISTROS:
        raise RuntimeError(f"Unsupported Linux distro {distro!r}.")

    values = {key: str(value or "").strip() for key, value in (inputs or {}).items()}
    if mode_contract["requires_time_bounds"] and (
        not values.get("date_after") or not values.get("date_before")
    ):
        raise RuntimeError("Linux timeline mode requires --date-after and --date-before.")
    if mode == DISK_TIMELINE:
        validate_disk_timeline({key: value for key, value in (inputs or {}).items() if value})
    else:
        parsed_after = parse_bounded_time(values["date_after"], "date_after") if values.get("date_after") else None
        parsed_before = parse_bounded_time(values["date_before"], "date_before") if values.get("date_before") else None
        if parsed_after and parsed_before and parsed_after >= parsed_before:
            raise RuntimeError("Linux date_after must be earlier than date_before.")
    for path_input in ("path_glob", "log_glob", "web_root"):
        if values.get(path_input) and not bounded_path(values[path_input]):
            raise RuntimeError(
                f"Linux input {path_input!r} must be a bounded path or glob."
            )
    if values.get("document_root") and not bounded_path(values["document_root"]):
        raise RuntimeError(
            "Linux input 'document_root' must be a bounded absolute path."
        )
    validate_server_context(values)
    validate_log_preflight(values)
    if values.get("search_regex") in {".", ".*", "^.*$", "(?s).*"}:
        raise RuntimeError("Linux web-log search regex is unbounded.")
    if values.get("search_regex") and low_selectivity_search(values["search_regex"]):
        raise RuntimeError(
            "Linux web-log search regex is an obvious low-selectivity term."
        )

    inventory = {
        str(row["name"]): {
            "row": row,
            "parameters": inventory_parameters(row),
        }
        for row in inventory_rows
    }
    required_ids, optional_ids = selected_capability_ids(
        active,
        mode,
        focus_values,
    )
    # Legacy previews do not establish that the client is a live host.
    groups = [mode_contract, *(active["focuses"][focus] for focus in focus_values)]
    mapped = target_mode == "mapped-disk"
    recommended_ids = dedupe([
        item for group in groups for item in (
            group.get("recommended_capabilities", []) + (group.get("mapped_capabilities", []) if mapped else [])
        )
        if target_mode and item not in required_ids
    ])
    capabilities = active["capabilities"]
    # Retain the historical preview but never infer consent to upload raw cron
    # files from the selection of a tracked profile or --include-optional all.
    explicit_only = []
    if target_mode:
        explicit_only = [item for item in required_ids if capabilities[item].get("explicit_only")]
        required_ids = [item for item in required_ids if item not in explicit_only]
        optional_ids = dedupe(optional_ids + explicit_only)
    optional_requests = dedupe(list(include_optional or []))
    explicit = [item for item in optional_requests if item != "all"]
    unknown_optional = sorted(set(explicit) - set(optional_ids) - set(recommended_ids))
    if unknown_optional:
        raise RuntimeError(
            "Requested optional capabilities are not available for this "
            "mode/focus: " + ", ".join(unknown_optional)
        )
    included_optional_ids = list(explicit)
    if "all" in optional_requests:
        included_optional_ids = dedupe(explicit + [
            item for item in optional_ids if not capabilities[item].get("explicit_only")
        ])
    requested = dedupe(required_ids + included_optional_ids + recommended_ids)
    selection_notes = []
    gaps: list[str] = []
    if skip_autoruns:
        if target_mode != "live" or "autoruns" not in recommended_ids or "autoruns" in explicit:
            raise RuntimeError("--skip-autoruns requires a live profile with optional Autoruns.")
        requested.remove("autoruns")
        gaps.append("autoruns: explicitly skipped")
        selection_notes.append("Linux Autoruns was explicitly skipped. Report persistence coverage as incomplete.")
    if not mapped and ("cron" in requested or "cron" in optional_ids):
        selection_notes.append(
            ("Linux.Sys.Crontab selected." if "cron" in requested else
             "Linux.Sys.Crontab excluded. Use --include-optional cron only with approval.")
            + " This artifact uploads raw cron files and scripts. Explicit upload authorisation is required."
        )
    not_applicable = []
    if mapped:
        if mode not in (DISK_TIMELINE, DISK_REVIEW) and any(capabilities[item].get("mapped_only") for item in requested):
            selection_notes.append(
                "Disk configuration searches select matching lines from fixed paths without following symlinks. "
                "They omit lines over 512 characters and common credential patterns. Treat matches as sensitive."
            )
        if ("execution" in focus_values and "journal" in required_ids
                and not values.get("date_after") and not values.get("date_before")):
            # Preserve a disk's shell-history review without inventing a time
            # window or issuing an unbounded journal query.
            requested.remove("journal")
            required_ids.remove("journal")
            gaps.append("journal: omitted without both --date-after and --date-before")
            selection_notes.append("Systemd journal omitted. Request both dates to review persistent journals.")
        # Include withheld defaults so users see which evidence was outside
        # the disk profile even when no optional capability was requested.
        for item in dedupe(requested + explicit_only):
            if reason := mapped_exclusion(capabilities[item]):
                not_applicable.append(item)
                artifacts = ", ".join(c["artifact"] for c in capabilities[item]["candidates"])
                selection_notes.append(f"{artifacts} excluded. {reason}")
        optional_ids = [item for item in optional_ids if not mapped_exclusion(capabilities[item])]
        included_optional_ids = [item for item in included_optional_ids if item not in not_applicable]
    active_capability_ids = [item for item in requested if item not in not_applicable]
    consumed_inputs: set[str] = set()
    for focus_id in focus_values:
        consumed_inputs.update(
            active["focuses"][focus_id].get("required_inputs", [])
        )
    for capability_id in active_capability_ids:
        capability = active["capabilities"][capability_id]
        consumed_inputs.update(capability.get("required_inputs", []))
        for candidate in capability["candidates"]:
            consumed_inputs.update((candidate.get("parameter_map") or {}).keys())
    unused_inputs = sorted(
        name for name, value in values.items() if value and name not in consumed_inputs
    )
    if unused_inputs:
        raise RuntimeError(
            "Linux inputs are not used by the selected capabilities: "
            + ", ".join(unused_inputs)
            + ". Add the relevant --include-optional capability or remove them."
        )
    required_set = set(required_ids)
    enforced_set = required_set | set(included_optional_ids)
    blockers: list[str] = []
    for item in not_applicable:
        if item in explicit:
            blockers.append(f"{item}: unavailable on a mapped disk. {mapped_exclusion(capabilities[item])}")
    for focus_id in focus_values:
        required_focus = active["focuses"][focus_id]["required_capabilities"]
        if required_focus and set(required_focus).issubset(not_applicable):
            blockers.append(f"{focus_id}: this focus requires a live Linux client")
        missing_focus_inputs = [
            name
            for name in active["focuses"][focus_id].get("required_inputs", [])
            if not values.get(name)
        ]
        if missing_focus_inputs:
            blockers.append(
                f"{focus_id}: missing context inputs "
                + ", ".join(missing_focus_inputs)
            )
    selections: list[dict[str, Any]] = []

    for capability_id in active_capability_ids:
        capability = active["capabilities"][capability_id]
        required_inputs = list(capability.get("required_inputs") or [])
        missing_inputs = [name for name in required_inputs if not values.get(name)]
        if missing_inputs:
            message = (
                f"{capability_id}: missing inputs " + ", ".join(missing_inputs)
            )
            (blockers if capability_id in enforced_set else gaps).append(message)
            continue

        candidates: list[dict[str, Any]] = []
        for candidate in capability["candidates"]:
            artifact = str(candidate["artifact"])
            inventory_item = inventory.get(artifact)
            if inventory_item is None:
                continue
            if mode == DISK_REVIEW:
                row = inventory_item["row"]
                if (str(row.get("type")).upper() != "CLIENT" or row.get("is_alias")
                        or row.get("parameter_count") or inventory_item["parameters"] or row.get("parameters")
                        or row.get("parameters_json", "[]") != "[]"
                        or sum(r["name"] == artifact for r in inventory_rows) != 1):
                    blockers.append(f"{capability_id}: expected one parameterless CLIENT definition for {artifact}")
                    continue
            if str(inventory_item["row"].get("type") or "CLIENT").upper() != "CLIENT":
                (blockers if capability_id in enforced_set else gaps).append(
                    f"{capability_id}: {artifact} is not a client artifact"
                )
                continue
            if issue := autoruns_root_issue(inventory_item["row"]):
                (blockers if capability_id in enforced_set else gaps).append(
                    f"{capability_id}: {artifact} {issue}"
                )
                continue
            applicability = candidate.get("applicability")
            if applicability and applicability != distro:
                continue
            env = candidate_env(candidate, values, target_mode=target_mode)
            supported_parameters = set(inventory_item["parameters"])
            unsupported = sorted(set(env) - supported_parameters)
            if unsupported:
                (blockers if capability_id in enforced_set else gaps).append(
                    f"{capability_id}: {artifact} inventory lacks parameters "
                    + ", ".join(unsupported)
                )
                continue
            candidates.append(
                {
                    "artifact": artifact,
                    "env": env,
                    "applicability": applicability,
                }
            )

        if capability["selection"] == "first_applicable" and not distro:
            message = f"{capability_id}: select --distro before package collection"
            (blockers if capability_id in enforced_set else gaps).append(message)
            continue
        selected = (
            candidates
            if capability["selection"] == "all_available"
            else candidates[:1]
        )
        if not selected:
            message = f"{capability_id}: no validated candidate is available"
            (blockers if capability_id in enforced_set else gaps).append(message)
            continue
        if mapped and capability.get("mapped_scope"):
            selection_notes.append(capability["mapped_scope"])
        for item in selected:
            artifact = item["artifact"]
            env = item["env"]
            mapped_inputs = set(
                dict(
                    next(
                        candidate
                        for candidate in capability["candidates"]
                        if candidate["artifact"] == artifact
                    ).get("parameter_map")
                    or {}
                )
            )
            analysis_inputs = {
                name: values[name]
                for name in capability.get("required_inputs", [])
                if values.get(name) and name not in mapped_inputs
            }
            if capability_id == "web_logs":
                for name in active["focuses"]["web-server"]["required_inputs"]:
                    if values.get(name):
                        analysis_inputs[name] = values[name]
            selections.append(
                {
                    "capability": capability_id,
                    "required": capability_id in enforced_set,
                    "purpose": capability["purpose"],
                    "artifact": artifact,
                    "env": env,
                    "analysis_inputs": analysis_inputs,
                    "volatility": capability["volatility"],
                    "limitations": capability["limitations"],
                    # Standalone artifact commands would discard the disk binding.
                    **({} if mapped else {
                        f"{action}_command": command_for(
                            action, investigation_id=investigation_id, client_id=client_id,
                            artifact=artifact, env=env, analysis_inputs=analysis_inputs,
                        ) for action in ("check", "ensure")
                    }),
                }
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "status": "ready" if not blockers else "incomplete",
        "investigation_id": investigation_id,
        "client_id": client_id,
        "target_mode": target_mode or "",
        "skip_autoruns": skip_autoruns,
        "selection_notes": selection_notes,
        "inputs": {name: value for name, value in values.items() if value},
        "mode": mode,
        "focuses": focus_values,
        "distro": distro or "",
        "server_context": {
            "server_role": values.get("server_role", ""),
            "application_context": values.get("application_context", ""),
            "document_root": values.get("document_root", ""),
            "log_timezone": values.get("log_timezone", ""),
            "log_format": values.get("log_format", ""),
        },
        "profile_sha256": sha256_json(active, default=None),
        "source_inventory_sha256": inventory_sha256,
        "source_inventory_artifact_count": len(inventory_rows),
        "required_capabilities": required_ids,
        "recommended_capabilities": recommended_ids,
        "not_applicable": not_applicable,
        "requested_optional_capabilities": optional_requests,
        "available_optional_capabilities": optional_ids,
        "included_optional_capabilities": included_optional_ids,
        "selected_artifact_count": len(selections),
        "selected": selections,
        "blockers": blockers,
        "optional_gaps": gaps,
        "guardrails": [
            "Run check before ensure and reuse exact terminal or in-flight flows.",
            "Bulk optional selection excludes cron uploads, private keys and process YARA.",
            "Add --force-run only when a fresh exact collection is intentional.",
            "Analyze completed flows in place before considering export.",
            ("Use --linux-plan for one tracked request with independent per-artifact parameters and reusable flows."
             if target_mode else "Regenerate with --target-mode live or mapped-disk to use --linux-plan."),
            "Live process, network, service, mount, ARP, and Docker data are collection-time snapshots.",
            "Export only for explicit immutable evidence, offline review, or interoperability.",
        ],
    }


def _inventory_binding(inventory: Path) -> dict[str, str]:
    """Bind a standard inventory export to its connection without copying credentials."""
    summary = inventory.with_name("artifact_definitions_inventory_summary.json")
    if inventory.name != "artifact_definitions_inventory.json" or not summary.exists():
        return {}
    try:
        data = json.loads(summary.read_text(encoding="utf-8"))
        identity = data["cache_identity"]
        org = identity["org_id"]
        fingerprint = identity["api_client_fingerprint"]
        if (not isinstance(org, str) or not org or org != data["org_id"]
                or not re.fullmatch("sha256:[a-f0-9]{64}", fingerprint)):
            raise ValueError("invalid connection identity")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Refresh the Linux inventory. Invalid summary {summary}.") from exc
    return {"org_id": org, "api_client_fingerprint": fingerprint}


def _plan_from_inventory(inventory: Path, **options: Any) -> dict[str, Any]:
    if not inventory.is_file():
        raise RuntimeError(f"Linux inventory file unavailable: {inventory}")
    rows, digest = load_inventory(inventory)
    plan = build_plan(inventory_rows=rows, inventory_sha256=digest, **options)
    plan["source_inventory_file"] = str(inventory)
    plan["inventory_binding"] = _inventory_binding(inventory)
    plan["plan_sha256"] = sha256_json(plan, default=None)
    return plan


def load_validated_plan(
    path: Path | str, *, investigation_id: str, client_id: str,
) -> dict[str, Any]:
    """Rebuild the request from the original inputs using the installed policy.

    A hash is a change detector only. Never execute stored command strings or
    trust caller-supplied artifact/parameter lists as collection authority.
    """
    source = Path(path).expanduser().resolve()
    try:
        plan = json.loads(source.read_text(encoding="utf-8"))
        if not isinstance(plan, dict):
            raise TypeError("expected a JSON object")
        if plan.get("target_mode") not in TARGET_MODES:
            raise RuntimeError("Regenerate the Linux plan with --target-mode live or mapped-disk.")
        if (not investigation_id or investigation_id == "INVESTIGATION_ID"
                or not client_id or client_id == "CLIENT_ID"
                or (plan.get("investigation_id"), plan.get("client_id")) != (investigation_id, client_id)):
            raise RuntimeError("Linux plan requires the same exact investigation ID and client ID.")
        if plan.get("status") != "ready" or plan.get("blockers"):
            raise RuntimeError("Linux plan is incomplete. Resolve the blockers before collection.")
        plan.pop("plan_file", None)
        recorded = plan.pop("plan_sha256", None)
        if recorded != sha256_json(plan, default=None):
            raise RuntimeError("Linux plan content hash mismatch. Regenerate the plan.")
        rebuilt = _plan_from_inventory(
            Path(plan["source_inventory_file"]).resolve(),
            target_mode=plan["target_mode"],
            skip_autoruns=plan["skip_autoruns"],
            mode=plan["mode"],
            focuses=_string_list(plan["focuses"], "Linux focuses"),
            include_optional=_string_list(plan["requested_optional_capabilities"], "Linux optional capabilities"),
            distro=plan["distro"] or None,
            inputs=plan["inputs"],
            investigation_id=investigation_id,
            client_id=client_id,
        )
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise RuntimeError(f"Invalid Linux plan {source}: {exc}") from exc
    if rebuilt["plan_sha256"] != recorded:
        raise RuntimeError("Linux plan differs from the inventory or installed profile. Regenerate the plan.")
    rebuilt["plan_file"] = str(source)
    return rebuilt


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Resolve an inventory-validated Linux host-analysis plan without "
            "starting collections."
        )
    )
    parser.add_argument(
        "--inventory",
        required=True,
        help="artifact_definitions_inventory.json from artifacts inventory",
    )
    parser.add_argument(
        "--mode",
        required=True,
        choices=("triage", "standard", "deep", "timeline", DISK_TIMELINE, DISK_REVIEW),
        help=("On a mapped disk use disk-timeline with --path-glob and both dates for independent file "
              "timestamps or disk-review with one or more explicit --focus selections."),
    )
    parser.add_argument(
        "--target-mode",
        choices=TARGET_MODES,
        help=(
            "Required to reuse this plan with collect --linux-plan. Live triage, "
            "standard and persistence recommend Linux Sysinternals Autoruns. "
            "Mapped-disk excludes live, mapper-dependent and raw-upload sources. Omit for a legacy preview."
        ),
    )
    parser.add_argument(
        "--skip-autoruns", action="store_true",
        help="Keep independent live evidence when Autoruns cannot run. Records a coverage gap.",
    )
    parser.add_argument(
        "--focus",
        action="append",
        default=[],
        choices=(
            "persistence",
            "execution",
            "authentication",
            "web-server",
            "container",
            "filesystem",
            "monitoring",
            "package-history",
        ),
        help="Repeat for multiple selections. Disk-review supports monitoring, persistence and package-history.",
    )
    parser.add_argument(
        "--include-optional",
        action="append",
        default=[],
        metavar="CAPABILITY",
        help=(
            "Include one mode/focus optional capability; repeat as needed or "
            "use 'all' for bulk options. Specify autoruns on a supported live "
            "plan to require it. Cron uploads, private keys and process YARA require explicit selection."
        ),
    )
    parser.add_argument("--distro", choices=tuple(sorted(DISTROS)))
    parser.add_argument("--investigation-id", "--id", default="INVESTIGATION_ID")
    parser.add_argument("--client-id", default="CLIENT_ID")
    parser.add_argument("--date-after", action="append")
    parser.add_argument("--date-before", action="append")
    parser.add_argument("--path-glob", action="append")
    parser.add_argument("--log-glob")
    parser.add_argument("--search-regex")
    parser.add_argument("--server-role")
    parser.add_argument("--application-context")
    parser.add_argument("--document-root")
    parser.add_argument("--log-timezone")
    parser.add_argument("--log-format")
    parser.add_argument("--estimated-log-bytes")
    parser.add_argument("--max-log-bytes")
    parser.add_argument("--web-root")
    parser.add_argument("--yara-rule")
    parser.add_argument(
        "--profile", default=str(CONTRACT_PATH),
        help="Override the preview policy. Collection via --linux-plan requires the installed policy.",
    )
    parser.add_argument(
        "--output",
        help=(
            "Plan JSON path. Defaults beside the inventory using the plan "
            "content hash."
        ),
    )
    args = parser.parse_args(argv)
    for key in ("date_after", "date_before", "path_glob"):
        supplied = getattr(args, key)
        if supplied:
            if args.mode == DISK_TIMELINE and len(supplied) != 1:
                raise RuntimeError(f"Linux disk-timeline accepts exactly one --{key.replace('_', '-')}.")
            setattr(args, key, supplied[-1])
    return args


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        inventory_path = Path(args.inventory).expanduser().resolve()
        plan = _plan_from_inventory(
            inventory_path,
            target_mode=args.target_mode,
            skip_autoruns=args.skip_autoruns,
            mode=args.mode,
            focuses=args.focus,
            include_optional=args.include_optional,
            distro=args.distro,
            inputs={
                "date_after": args.date_after,
                "date_before": args.date_before,
                "path_glob": args.path_glob,
                "log_glob": args.log_glob,
                "search_regex": args.search_regex,
                "server_role": args.server_role,
                "application_context": args.application_context,
                "document_root": args.document_root,
                "log_timezone": args.log_timezone,
                "log_format": args.log_format,
                "estimated_log_bytes": args.estimated_log_bytes,
                "max_log_bytes": args.max_log_bytes,
                "web_root": args.web_root,
                "yara_rule": args.yara_rule,
            },
            investigation_id=args.investigation_id,
            client_id=args.client_id,
            contract=load_contract(args.profile, mode=args.mode),
        )
        plan_digest = plan["plan_sha256"]
        output_path = (
            Path(args.output).expanduser().resolve()
            if args.output
            else inventory_path.parent
            / f"linux-host-plan-{args.mode}-{plan_digest[:12]}.json"
        )
        plan["plan_file"] = str(output_path)
        if output_path == inventory_path:
            raise RuntimeError("The plan output must be separate from its inventory.")
        write_json_atomic(output_path, plan)
        print(json.dumps(plan, indent=2, sort_keys=False))
        return 0 if plan["status"] == "ready" else 2
    except (RuntimeError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
