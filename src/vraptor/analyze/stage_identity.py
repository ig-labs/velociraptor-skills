"""Cache identities for model stages bound to an operation's resolved routes."""

from __future__ import annotations

from typing import Any

from vraptor.agent.config import ResolvedAgentExecution, analyst_execution_identity
from vraptor.analyze.limits import SPLIT_STAGE_ROUTES, stage_routing


def stage_execution_identity(
    spec: ResolvedAgentExecution,
    stage: str,
    contract_version: str | int,
) -> dict[str, Any]:
    """Keep legacy single-profile keys and bind split stages to their contracts."""
    if spec.route_set is None and stage not in SPLIT_STAGE_ROUTES:
        return analyst_execution_identity(spec)
    selected = stage_routing(stage)["route"]
    return {
        "stage": stage,
        "route": selected,
        "contract_version": contract_version,
        "execution": analyst_execution_identity(spec.route_set.routes[selected] if spec.route_set else spec),
    }
