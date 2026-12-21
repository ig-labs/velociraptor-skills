"""Read-only evidence comparison for hunt planning. Scheduling uses exact run identity."""

from __future__ import annotations

from time import monotonic
from typing import Any

from vraptor.autoruns.linux import ARTIFACT as _AUTORUNS
from vraptor.hunt import operations

# Startup configuration and installed-package inventory answer different questions.
# An Autoruns category still needs an actual data row before it counts as observed.
_FOLLOWUPS = {
    "Linux.Sys.Crontab": ("Scheduled Tasks", "Dedicated cron entries and schedules."),
    "Linux.Sys.Services": ("Services", "Live systemd service state."),
    "Linux.RHEL.Packages": ("", "Installed RPM inventory and versions."),
}
_MAX_ITEMS = 10
_PROBE_SECONDS = 2
_TOTAL_PROBE_SECONDS = 6
# Only field-presence flags leave the server. Bind the exact selected IDs as env.
_CATEGORY_QUERY = """
SELECT if(condition=get(item=scope(), field="Name"), then=TRUE, else=FALSE) AS Name,
       if(condition=get(item=scope(), field="Entry"), then=TRUE, else=FALSE) AS Entry,
       if(condition=get(item=scope(), field="Location"), then=TRUE, else=FALSE) AS Location,
       if(condition=get(item=scope(), field="ImagePath"), then=TRUE, else=FALSE) AS ImagePath,
       if(condition=get(item=scope(), field="Command"), then=TRUE, else=FALSE) AS Command
FROM hunt_results(hunt_id=HuntId, artifact=ArtifactName)
WHERE get(item=scope(), field="Category") = WantedCategory AND
      (get(item=scope(), field="Name") OR get(item=scope(), field="Entry")) AND
      NOT (str(str=get(item=scope(), field="Status")) =~ '(?i)unsupported|unavailable|error|failed')
LIMIT 1
"""


def _scope(scope: operations.HuntTargetScope) -> dict[str, Any]:
    return {"mode": scope.mode, "os": scope.server_os, "include": list(scope.include_labels),
            "exclude": list(scope.exclude_labels)}


def _bounds(env: dict) -> dict:
    return {key: str(env[key])[:80] for key in ("DateAfter", "DateBefore") if env.get(key)}


def _observed_fields(api, hunt_id, artifact, category, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        return "probe_budget_reached", []
    try:
        rows = api.query(
            _CATEGORY_QUERY,
            {"HuntId": hunt_id, "ArtifactName": artifact, "WantedCategory": category},
            timeout=min(remaining, _PROBE_SECONDS), max_row=1,
        )
    except Exception:
        # This optional category probe must not override the independent reuse decision.
        return "probe_unavailable", []
    if not rows or not any(rows[0].get(field) is True for field in ("Name", "Entry")):
        return "no_matching_example", []
    return "category_row_observed", [
        field for field in ("Name", "Entry", "Location", "ImagePath", "Command") if rows[0].get(field) is True
    ]


def review_evidence_overlap(api, inventory, investigation_id, requested_specs, requested_scope) -> dict:
    items = []
    omitted = 0
    deadline = monotonic() + _TOTAL_PROBE_SECONDS
    for row in inventory:
        hunt_id = str(row.get("hunt_id") or "")
        classification, _, _ = operations.classify_hunt_candidate(row, investigation_id, parameters_compatible=True)
        if not hunt_id or classification != operations.HUNT_CANDIDATE_EXACT_CASE:
            continue
        actual_scope = operations.hunt_target_scope(row)
        same_scope = (operations.hunt_scope_mode_from_row(row) != "invalid_mixed"
                      and operations.case_insensitive_scope_match(actual_scope, requested_scope))
        start_request = row.get("start_request")
        raw_specs = (start_request.get("specs") or []) if isinstance(start_request, dict) else []
        for existing in operations.hunt_requested_specs(row):
            for requested in requested_specs:
                same_artifact = requested.artifact == existing.artifact
                related = existing.artifact == _AUTORUNS and requested.artifact in _FOLLOWUPS
                if not same_artifact and not related:
                    continue
                if len(items) >= _MAX_ITEMS:
                    omitted += 1
                    continue
                has_spec = any(isinstance(spec, dict) and spec.get("artifact") == existing.artifact for spec in raw_specs)
                category, extra = _FOLLOWUPS[requested.artifact] if related else ("", "")
                item = {
                    "hunt_id": hunt_id, "existing_artifact": existing.artifact, "requested_artifact": requested.artifact,
                    "relationship": "same_artifact" if same_artifact else "related_question",
                    "scope_matches": same_scope, "existing_scope": _scope(actual_scope),
                    "existing_time_parameters": _bounds(existing.env) if has_spec else None,
                    "requested_time_parameters": _bounds(requested.env),
                    "parameter_names_differing": (
                        sorted(k for k in existing.env.keys() | requested.env.keys()
                               if existing.env.get(k) != requested.env.get(k)) if has_spec and same_artifact else None
                    ),
                    "existing_parameter_names": sorted(existing.env) if has_spec else None,
                    "requested_parameter_names": sorted(requested.env),
                    "result_evidence": "inventory_only",
                }
                if related:
                    item["followup_adds"] = extra
                    if category:
                        item["comparison_category"] = category
                        if same_scope:
                            status, fields = _observed_fields(api, hunt_id, existing.artifact, category, deadline)
                            item.update(result_evidence=status, observed_fields=fields)
                    else:
                        item["result_evidence"] = "package_inventory_unverified"
                items.append(item)
    return {"requested_scope": _scope(requested_scope), "comparisons": items,
            "omitted_comparison_count": omitted, "advisory_only": True}
