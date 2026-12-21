"""Linux Autoruns source semantics, independent of Windows GoldenDB."""

from collections.abc import Mapping
import re
from typing import Any

ARTIFACT = "Linux.Sysinternals.Autoruns"

FIELD_GUIDANCE = (
    "Linux Autoruns describes static registrations. Keep case-sensitive paths, the principal and "
    "the exact command distinct. Name (legacy Entry) identifies a registration. Status and "
    "Timestamp alone cannot prove execution or live service state. Unsupported rows document "
    "coverage boundaries. Partial scans and unresolved targets require corroboration.\n"
)


def matches(artifact: str) -> bool:
    return artifact.partition("[")[0].partition("/")[0].strip().casefold() == ARTIFACT.casefold()


def scan_warning(message: str) -> str:
    text = message.casefold()
    if "partial scan with " in text or re.search(r"\bexit code 3\b", text):
        return "partial"
    if "autoruns failed with exit code" in text:
        return "failed"
    return ""


def annotate_result(result: dict[str, Any], plan: Mapping[str, Any]) -> None:
    """Separate category boundaries and tool diagnostics from native flow success."""
    artifact = result.get("artifact") or ""
    if not matches(artifact):
        return
    record = next((item for item in plan.get("artifacts", []) if item.get("artifact") == artifact), {})
    info = record.get("linux_autoruns")
    if not info:
        return
    result.setdefault("coverage", {})["linux_autoruns"] = dict(info)
    notes = result.setdefault("limitations", [])
    if unsupported := info["unsupported_scope_rows"]:
        notes.append(f"Linux Autoruns reported {unsupported} unsupported scope rows. "
                     "These describe collection boundaries and cannot establish persistence or its absence.")
    status = info["scan_diagnostics"]
    if status in {"partial", "failed"}:
        notes.append(f"Linux Autoruns reported a {status} scan. Use any returned rows as partial evidence.")
        result.setdefault("collection_coverage", {})["status"] = "partial"
        if result.get("status") == "complete":
            result["status"] = "complete_with_failures"
    elif status == "unavailable":
        notes.append("Linux Autoruns flow diagnostics were unavailable. Scan completeness remains unverified.")
