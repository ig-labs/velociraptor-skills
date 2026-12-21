"""Validate exact client artifact names and parameters before a Linux submission."""

import json
import re

from vraptor.artifacts.linux import autoruns_root_issue, inventory_parameters
from vraptor.autoruns.linux import matches


def _tool_issue(row):
    """Validate the declared Linux tools, without fetching them or running a client command."""
    tools = row.get("tools")
    if not isinstance(tools, list) or not all(isinstance(item, dict) for item in tools):
        return "cannot verify Linux Autoruns tool definitions"
    for arch in ("amd64", "arm64"):
        name = "AutorunsLinux_" + arch
        selected = [item for item in tools if item.get("name") == name]
        if len(selected) != 1:
            return f"missing or ambiguous {name} tool"
        tool = selected[0]
        expected = str(tool.get("expected_hash") or "").lower()
        actual = str(tool.get("hash") or "").lower()
        if not re.fullmatch("[0-9a-f]{64}", expected) or tool.get("invalid_hash") or (actual and actual != expected):
            return f"invalid or conflicting {name} SHA-256"
    return ""


def validate_inventory(api, specs, *, recommended=()):
    """Reject unsupported required selections, returning any recommended gaps."""
    requested = {}
    for spec in specs:
        requested.setdefault(spec.artifact, set()).update(spec.env)
    if not requested:
        raise RuntimeError("No Linux artifacts selected.")
    rows = api.query(
        "LET RequestedArtifacts <= parse_json_array(data=Artifacts)\n"
        "SELECT name, type, parameters, tools FROM artifact_definitions() WHERE name IN RequestedArtifacts",
        {"Artifacts": json.dumps(sorted(requested))},
        timeout=30, max_row=max(100, len(requested) + 1),
    )
    definitions = {}
    for row in rows:
        name = row.get("name")
        if name in definitions:
            raise RuntimeError(f"Duplicate Linux artifact definition for {name}.")
        definitions[name] = row
    gaps = {}
    for name, parameters in requested.items():
        row = definitions.get(name)
        if not row:
            gaps[name] = "missing artifact"
        elif str(row.get("type") or "CLIENT").upper() != "CLIENT":
            gaps[name] = "not a client artifact"
        elif issue := autoruns_root_issue(row):
            gaps[name] = issue
        elif missing := parameters - inventory_parameters(row):
            gaps[name] = "missing parameters " + ", ".join(sorted(missing))
        elif matches(name) and (issue := _tool_issue(row)):
            gaps[name] = issue
    failures = [f"{name} ({reason})" for name, reason in gaps.items() if name not in recommended]
    if failures:
        raise RuntimeError("Linux inventory preflight failed: " + "; ".join(failures))
    return gaps
