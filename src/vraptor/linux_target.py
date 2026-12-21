"""Bind Linux work to the current client and acquisition mode before dispatch."""
from __future__ import annotations

import json
from pathlib import Path

from vraptor import case_layout, readiness_state
from vraptor.artifacts.linux import DISK_REVIEW_ARTIFACTS
from vraptor.artifacts.linux_inventory import validate_inventory
from vraptor.autoruns.linux import ARTIFACT as AUTORUNS, matches
from vraptor.common.labels import parse_label_values
from vraptor.context import server_profile_from_state


_DISK_MODES = {"local_dead_disk", "remote_dead_disk"}
_CLIENT = """
SELECT client_id, os_info.system AS OSType, os_info.hostname AS Hostname,
       os_info.machine AS Machine, labels AS Labels, last_seen_at AS LastSeenAt
FROM clients() WHERE client_id = ClientId
"""


def _readiness(api, case_root, investigation_id, client_id):
    path = readiness_state.state_path(case_root, investigation_id)
    profile = server_profile_from_state(readiness_state.load(path))
    if not profile or not getattr(api, "api_config", None):
        raise RuntimeError("Linux targets require a verified case connection.")
    state = readiness_state.validate(
        path=path, engagement_id=investigation_id, server_profile=profile,
        api_client=Path(api.api_config), expected_org_id=api.org_id,
        requested_client_id=client_id,
    )
    if state["mode"] == "live_remote" and (
        state.get("mappings") or state["readiness"].get("mapped_client")
        or state.get("source_skill") == "velociraptor-mapped-client"
    ):
        raise RuntimeError("Live Linux readiness conflicts with mapped-client evidence.")
    return state


def _alternate_root(key, value):
    return str(key).strip().casefold() == "root" and value not in (None, "")


def has_alternate_root(artifact: str, compiled_args: list[dict]) -> bool:
    """Reject ambiguous or overridden roots in compiled historical Autoruns requests."""
    if not matches(artifact):
        return False
    for compiled in compiled_args:
        if not isinstance(compiled, dict):
            return True
        env = compiled.get("env", [])
        if not isinstance(env, list):
            return True
        for item in env:
            if not isinstance(item, dict) or _alternate_root(item.get("key"), item.get("value")):
                return True
    return False


def _autoruns(specs):
    selected = [spec for spec in specs if matches(spec.artifact)]
    for spec in selected:
        if any(_alternate_root(key, value) for key, value in spec.env.items()):
            raise RuntimeError(f"{AUTORUNS} requires a live Linux client without a Root override.")
    return selected


def _receipt(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Cannot verify Linux target mapping receipt {path.name}.") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"Invalid Linux target mapping receipt {path.name}.")
    return value


def _mapped_clients(case):
    """Conservative live veto. Historical and incomplete records never grant disk access."""
    ids, names = set(), set()
    workspaces = case / "runtime" / "velociraptor" / "mappings"
    names.update(path.name.casefold() for path in workspaces.glob("*") if path.is_dir())
    for path in (case / "systems").glob("*/system.json"):
        record = _receipt(path)
        if (record.get("source_mode") in _DISK_MODES or record.get("mapped_client")
                or record.get("evidence_path") or path.with_name("mapping.md").exists()
                or path.parent.name.casefold() in names):
            assigned = record.get("velociraptor_client_ids") or []
            mapped = record.get("mapped_client") or {}
            if not isinstance(assigned, list) or not isinstance(mapped, dict):
                raise RuntimeError("Invalid mapped-client identity in system.json.")
            ids.update(assigned)
            if mapped.get("client_id"):
                ids.add(mapped["client_id"])
            names.add(str(record.get("hostname") or path.parent.name).casefold())
    for path in (case / "server-mappings").glob("*.json"):
        record = _receipt(path)
        response = record.get("last_response") or {}
        try:
            client_id = response.get("client_id") or (response.get("health") or {}).get("client_id")
            name = response.get("client_name") or (record.get("paths") or {}).get("client-name")
        except AttributeError as exc:
            raise RuntimeError(f"Invalid server mapping {path.name}.") from exc
        if not client_id and not name:
            raise RuntimeError(f"Unresolved server mapping {path.name}. Check its status before Linux collection.")
        if client_id:
            ids.add(client_id)
        if name:
            names.add(str(name).casefold())
    return ids, names


def _disk_binding(case, state, row):
    """Resolve the precise disk behind the current client without changing site readiness."""
    client_id = row["client_id"]
    hostname = case_layout.safe_component(row.get("Hostname") or row.get("hostname"), label="mapped hostname")
    server = state.get("server", {})
    binding = {"client_id": client_id, "hostname": hostname,
               "server_fingerprint": server.get("fingerprint", ""), "org_id": server.get("org_id", "root")}
    if state["mode"] in _DISK_MODES:
        # readiness_state.validate already matched the exact client and its own ready record.
        mapped = state.get("readiness", {}).get("mapped_client") or {}
        if mapped.get("client_id", client_id) != client_id:
            raise RuntimeError("The selected disk readiness names a different client.")
        return {**binding, "source_mode": state["mode"], "evidence_path": mapped.get("evidence_path", "")}

    # Local VM clients can connect to an ordinary live server. Never substitute a
    # historical client ID, hostname match, free-text note or OS label for proof.
    workspaces = case / "runtime" / "velociraptor" / "mappings"
    candidates = [p for p in workspaces.glob("*") if p.is_dir() and p.name.casefold() == hostname.casefold()]
    if len(candidates) == 1:
        from vraptor.mapped_linux import verify

        verified = verify(case, hostname=candidates[0].name, client_id=client_id, state=state, row=row)
        return {**verified, "source_mode": "remote_dead_disk"}
    if candidates:
        raise RuntimeError("Several Linux disk mappings have the requested hostname.")

    matches = []
    for path in (case / "server-mappings").glob("*.json"):
        record = _receipt(path)
        reply = record.get("last_response") or {}
        health = reply.get("health") or {}
        if client_id not in (reply.get("client_id"), health.get("client_id")):
            continue
        recorded = record.get("binding") or {}
        expected = {"case_id": case.name, "profile": server_profile_from_state(state),
                    "server": server.get("fingerprint"), "org_id": server.get("org_id")}
        name = reply.get("client_name") or record.get("paths", {}).get("client-name")
        if (record.get("request_state") != "answered" or reply.get("status") != "online"
                or not all(value and recorded.get(k) == value for k, value in expected.items())
                or any(v and v != client_id for v in (reply.get("client_id"), health.get("client_id")))
                or not name or name.casefold() != hostname.casefold()):
            raise RuntimeError("Recheck the exact server mapping and its current status before collection.")
        matches.append({**binding, "source_mode": "remote_dead_disk", "mapping_id": record.get("mapping_id"),
                        "image_sha256": reply.get("evidence_sha256") or health.get("evidence_sha256") or ""})
    if len(matches) != 1:
        raise RuntimeError("Linux mapped-disk collection requires an exact mapped client. "
                           "Check the case's disk readiness, local VM or server mapping.")
    return matches[0]


def _check_client(row, mappings, *, live, required_labels=(), autoruns=False):
    client_id = row.get("client_id")
    if not client_id or str(row.get("os_type") or row.get("OSType") or "").casefold() != "linux":
        raise RuntimeError("Linux collection requires an identified Linux client for every target.")
    labels = {name.casefold() for name in parse_label_values(row.get("labels", row.get("Labels")))}
    if required_labels and labels.isdisjoint(required_labels):
        raise RuntimeError(f"Linux client {client_id} is outside the selected cohort.")
    hostname = str(row.get("hostname") or row.get("Hostname") or "").casefold()
    ids, names = mappings
    if live and names and not hostname:
        raise RuntimeError("Linux client is missing a hostname needed to check mapping receipts.")
    markers = {name.replace("_", "-") for name in labels}
    if live and (client_id in ids or hostname in names or markers.intersection(
        {"mapped", "mapped-client", "mapped-disk", "dead-disk", "deaddisk", "local-dead-disk", "remote-dead-disk"}
    )):
        raise RuntimeError(f"Live Linux collection refused for mapped client {client_id}.")
    if autoruns:
        machine = str(row.get("machine") or row.get("Machine") or "").strip().lower()
        if machine not in {"amd64", "x86_64", "arm64", "aarch64"}:
            raise RuntimeError(
                f"Linux Autoruns requires verified amd64 or arm64 architecture for {client_id}. "
                "Use --skip-autoruns on the host planner or select only compatible hunt members."
            )


def reject_disk_review(specs):
    """The optional disk sources require a verified, single-image plan."""
    names = {name.casefold() for name in DISK_REVIEW_ARTIFACTS.values()}
    if any(spec.artifact.partition("/")[0].strip().casefold() in names for spec in specs):
        raise RuntimeError("Linux disk-review artifacts require a verified --linux-plan with --target-mode mapped-disk.")


def validate_host(api, *, case_root: Path, investigation_id: str, client_id: str,
                  specs, target_mode: str = "") -> dict | None:
    """Check one resolved Linux plan or an explicit selection, including retries."""
    if target_mode != "mapped-disk":
        reject_disk_review(specs)
    autoruns = _autoruns(specs)
    if not target_mode and not autoruns:
        if any(spec.artifact.casefold().startswith("linux.") or spec.artifact == "Generic.Client.Info"
               for spec in specs):
            case = case_layout.engagement_dir(case_root, investigation_id)
            if client_id in _mapped_clients(case)[0]:
                raise RuntimeError("Use a verified --linux-plan with --target-mode mapped-disk for this client.")
        return
    if not client_id or target_mode not in {"", "live", "mapped-disk"}:
        raise RuntimeError("An exact Linux client and a supported target mode are required.")
    live = target_mode != "mapped-disk"
    if autoruns and not live:
        raise RuntimeError(f"{AUTORUNS} is live Linux only. Mapped disks are not eligible.")
    state = _readiness(api, case_root, investigation_id, client_id)
    if live and state["mode"] != "live_remote":
        raise RuntimeError("Live Linux collection requires live engagement readiness.")
    case = case_layout.engagement_dir(case_root, investigation_id)
    mappings = _mapped_clients(case) if live else (set(), set())
    rows = api.query(_CLIENT, {"ClientId": client_id}, timeout=30)
    if len(rows) != 1 or rows[0].get("client_id") != client_id:
        raise RuntimeError("Linux target lookup did not return exactly the requested client.")
    _check_client(rows[0], mappings, live=live, autoruns=bool(autoruns))
    if not live:
        return _disk_binding(case, state, rows[0])
    if autoruns and not target_mode:
        # Explicit selection and each native pre-submit check must also reject
        # a server-side Root default that has changed since the plan was built.
        validate_inventory(api, autoruns)


def validate_fleet(api, *, case_root: Path, investigation_id: str, clients,
                   specs, include_labels) -> None:
    """Check the current server roster. Autoruns also needs a controlled live label."""
    reject_disk_review(specs)
    autoruns = _autoruns(specs)
    labels = {name.strip().casefold() for name in include_labels}
    if autoruns and len(labels) != 1:
        raise RuntimeError(f"{AUTORUNS} requires exactly one controlled live Linux cohort label.")
    if labels.intersection({"", "all", "*", "all-clients", "all clients", "everyone", "linux"}):
        raise RuntimeError("Select an explicit Linux cohort label instead of a broad selector.")
    if not clients:
        raise RuntimeError("Cannot verify an empty Linux hunt roster.")
    state = _readiness(api, case_root, investigation_id, "")
    if state["mode"] != "live_remote":
        raise RuntimeError("Linux fleet collection requires live engagement readiness.")
    mappings = _mapped_clients(case_layout.engagement_dir(case_root, investigation_id))
    for row in clients:
        _check_client(row, mappings, live=True, required_labels=labels, autoruns=bool(autoruns))
