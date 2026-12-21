"""Translate validated Linux plans into the common host policy and flow format."""

from __future__ import annotations

from collections import Counter
from typing import Any

from vraptor.artifacts import linux
from vraptor.common.sequences import unique_ordered


def _membership(contract, plan, capability):
    """A shared source contributes to every applicable group, with one physical flow."""
    groups = []
    for name in [plan["mode"], *plan["focuses"]]:
        section = (contract["modes"] if name == plan["mode"] else contract["focuses"])[name]
        if any(capability in section.get(kind + "_capabilities", ())
               for kind in ("required", "optional", "recommended", "mapped")):
            groups.append("linux-" + name)
    return groups or ["linux-" + plan["mode"]]


def resolve_plan(path, *, investigation_id: str, client_id: str) -> dict[str, Any]:
    """Resolve the entire selection before touching flow state. Never run the plan's command strings."""
    if not investigation_id or not client_id:
        raise RuntimeError("--linux-plan requires the original investigation and --client-id.")
    plan = linux.load_validated_plan(path, investigation_id=investigation_id, client_id=client_id)
    if plan["status"] != "ready" or not plan["selected"]:
        raise RuntimeError("Linux plan is incomplete. Resolve the blockers and regenerate the plan.")
    contract = linux.load_contract(mode=plan["mode"])
    policy = {"policy_id": "linux-host", "schema_version": plan["schema_version"],
              "sha256": plan["profile_sha256"]}
    logical = []
    physical = {}
    by_name = Counter(item["artifact"] for item in plan["selected"])
    targets = {s["capability"] for s in plan["selected"]}
    recommended = set(plan.get("recommended_capabilities", ()))
    excluded = set(plan.get("not_applicable", ()))
    pending = sorted((recommended | excluded) - targets)
    for item in [*plan["selected"], *({"capability": key} for key in pending)]:
        name = item["capability"]
        capability = contract["capabilities"][name]
        artifact = item.get("artifact", "")
        requirement = "core" if name in plan["required_capabilities"] else "recommended" if name in recommended else "optional"
        status = "selected" if artifact else "not_applicable" if name in excluded else "unavailable_recommended"
        groups = _membership(contract, plan, name)
        label = ""
        if artifact:
            params = item["env"]
            inputs = item["analysis_inputs"]
            key = (artifact, tuple(sorted(params.items())))
            if key not in physical:
                physical[key] = {
                    "artifact": f"{artifact}[{name}]" if by_name[artifact] > 1 else artifact,
                    "artifact_name": artifact, "groups": [], "logical_sources": [],
                    "requirements": [], "default_parameters": params, "analysis_inputs": inputs,
                    "urgent": name in {"live_process", "live_network", "arp"},
                }
            source = physical[key]
            if source["analysis_inputs"] != inputs:
                raise RuntimeError(f"Conflicting analysis contexts for the same Linux source: {artifact}")
            source["groups"] = unique_ordered([*source["groups"], *groups])
            source["requirements"] = unique_ordered([*source["requirements"], requirement])
            source["logical_sources"].extend(f"{group}:{name}" for group in groups)
            label = source["artifact"]
        for group in groups:
            logical.append({
                "group": group, "source_key": f"{group}:{name}", "logical_id": name, "requirement": requirement,
                "alternatives": [c["artifact"] for c in capability["candidates"]],
                "applicability": (["mapped-disk"] if capability.get("mapped_only") else
                                  ["live"] if linux.mapped_exclusion(capability) else ["live", "mapped-disk"]),
                "status": status, "selected_artifact": label, "artifact_name": artifact,
            })
    sources = list(physical.values())
    labels = [source["artifact"] for source in sources]
    if len(labels) != len(set(labels)):
        raise RuntimeError("Linux plan contains ambiguous source labels.")
    unavailable = [item["source_key"] for item in logical if item["status"] == "unavailable_recommended"]
    groups = unique_ordered(row["group"] for row in logical)
    context = {key: plan[key] for key in (
        "mode", "focuses", "distro", "server_context", "plan_sha256", "source_inventory_sha256",
        "investigation_id", "client_id", "inventory_binding", "optional_gaps", "selection_notes", "skip_autoruns",
    )}
    if plan["mode"] == linux.DISK_TIMELINE:
        context["timeline"] = dict(plan["inputs"])
    return {
        "policy": policy, "bundle": "", "target_mode": plan["target_mode"],
        "status": "degraded" if unavailable or plan["optional_gaps"] else "ready",
        "linux_plan": context,
        "requested_groups": groups, "selected_artifacts": labels,
        "candidate_artifacts": unique_ordered(source["artifact_name"] for source in sources),
        "logical_sources": logical, "physical_sources": sources,
        "urgent_artifacts": [s["artifact"] for s in sources if s["urgent"]],
        "unavailable_recommended": unavailable, "not_applicable": sorted(excluded),
        "group_statuses": [
            {"group": group, "analysis_profile": "generic",
             "status": "degraded" if any(s["group"] == group and s["status"] == "unavailable_recommended"
                                         for s in logical) else "ready"}
            for group in groups
        ],
    }


def validate_selection(api, request, *, investigation_id, client_id, connection, mapped_evidence=None, dispatch=None):
    """Reject changed scope or catalog before reuse or submission. Saved review needs no inventory file."""
    from vraptor.artifacts.linux_inventory import validate_inventory

    plan = request.collection_resolution["linux_plan"]
    if (investigation_id, client_id) != (plan["investigation_id"], plan["client_id"]):
        raise RuntimeError("The Linux plan does not belong to this investigation and client.")
    binding = plan["inventory_binding"]
    if binding and (
        binding.get("org_id") != connection["org_id"]
        or binding.get("api_client_fingerprint") != "sha256:" + connection["api_client_sha256"]
    ):
        raise RuntimeError("The Linux plan inventory belongs to a different server connection or organization.")
    specs = [dispatch] if dispatch else request.expected_specs
    timeline = (plan.get("mode") == linux.DISK_TIMELINE or "timeline" in plan
                or request.target_collection_type == "linux-" + linux.DISK_TIMELINE)
    review = (plan.get("mode") == linux.DISK_REVIEW
              or request.target_collection_type == "linux-" + linux.DISK_REVIEW
              or any(s.artifact in linux.DISK_REVIEW_ARTIFACTS.values() for s in specs))
    if request.target_mode != "mapped-disk":
        if timeline:
            raise RuntimeError("Linux disk-timeline requires a mapped disk.")
        if review:
            raise RuntimeError("Linux disk-review requires a mapped disk.")
        validate_inventory(api, specs)
        return
    from vraptor.artifacts.linux_disk import validate_definitions

    if not mapped_evidence or mapped_evidence.get("client_id") != client_id:
        raise RuntimeError("The Linux disk does not match the selected client.")
    definitions = validate_definitions(api, specs, request if timeline or review else None)
    resolution = request.collection_resolution
    if dispatch:
        if (resolution.get("mapped_evidence") != mapped_evidence
                or not definitions.items() <= resolution.get("mapped_definitions", {}).items()):
            raise RuntimeError("The disk mapping or artifact definitions changed before submission.")
        return
    for key, current in (("mapped_evidence", mapped_evidence), ("mapped_definitions", definitions)):
        if key in resolution and resolution[key] != current:
            raise RuntimeError("The disk mapping or artifact definitions changed after preflight.")
    resolution.update(mapped_evidence=mapped_evidence, mapped_definitions=definitions)
