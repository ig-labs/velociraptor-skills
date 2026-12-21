"""Check actual server VQL and per-flow parameters before mapped Linux acquisition."""
from __future__ import annotations

from datetime import timezone
import json
import re

from vraptor.artifacts import linux
from vraptor.common.hashing import sha256_json


# Reviewed native Linux client definitions in Velociraptor 0.77.2 and 0.77.4.
# For a new version, review all execution paths and dependencies before adding
# its execution_sha256(). Do not learn new pins from a connected server.
# info() occurs only in Linux OS preconditions. Conditional upload branches
# in Journal, FileFinder and AuthorizedKeys are disabled by the mapped policy.
_REVIEWED = {
    "Linux.Detection.AnomalousFiles": "9bb4f17c51bad1ea6550057520699160752b2d7da7f2a38e2617668f7215bf98",
    "Linux.Forensics.Journal": "79226f4c9a0183a4ad740c3ce765409ec053740fd009405fa3cf7f3c13880b89",
    "Linux.Search.FileFinder": "63533f8900beac0d1d4c2f358b939d2112c69c0ac39fbdeebe74ff6fd2159f2b",
    "Linux.Ssh.AuthorizedKeys": "b3c0f8cd8783d601eaecf072b3eb0325ad3703fc677e34ddded09c7f0b242882",
    "Linux.Sys.BashHistory": "2a38b6541501e7d06e8e8c3693c8b72f4370d36a2ac06754e70a9912f4e17a53",
    "Linux.Sys.Groups": "819d214ad572934192056299e8f0c100318cbd9188276306f1f39dd330c96192",
    "Linux.Sys.LastUserLogin": "a24e393e0be8b5e91af3c8aaf5a2b2f95228bdc81fc7a7f465002478598108b6",
    "Linux.Sys.LogHunter": "c4ee7bac4d0f10474e095921bc07046ae2e420fe7f57345ada487de9db8dafff",
    "Linux.Sys.SUID": "fefba010b1268ac52d9a1a850a3fa05f55a725a97e10bef00b0723c21238fad9",
    "Linux.Sys.Users": "13fd69212b9255125618db037388eb7c488090bd407392818039b030235dad0e",
    "Linux.Syslog.SSHLogin": "5526eb1b4b6d9666c75d68e2fb737ecc198b3b4f75ffc5a59ef720e41159a142",
    "Linux.Users.InteractiveUsers": "c5372b94ea292389b220d6cc99860ab28f2ec43a073d31c1252a0033ad7c80b1",
}
# The optional disk-review artifacts are never authorized by the base policy.
_REVIEWED_DISK_REVIEW = {
    "Custom.Linux.Disk.Monitoring": "69eb81b94d8c0721044d4fd0c4fdeb415a8dce4cd98a157a041a804c746ac703",
    "Custom.Linux.Disk.Persistence": "afb4651f8989f4fe94b194d6c5df05ffe9c39f130f5bd441d23de7892c02ad03",
    "Custom.Linux.Disk.PackageHistory": "1d1596f7387fe2ba1adcaffa36e8a6b898e9c69ebef5c8a10e191e53aaac9aed",
}
_DEPENDENCIES = {"Linux.Users.InteractiveUsers": ("Linux.Sys.Users",)}
_BOOLEAN_PARAMETERS = {
    "Linux.Ssh.AuthorizedKeys": ("AlsoUpload",),
    "Linux.Forensics.Journal": ("AlsoUpload",),
    "Linux.Search.FileFinder": ("Calculate_Hash", "Upload_File"),
}
_QUERY = """LET RequestedArtifacts <= parse_json_array(data=Artifacts)
SELECT * FROM artifact_definitions() WHERE name IN RequestedArtifacts"""


def server_encodings(spec, pins) -> dict[str, tuple[str, str]]:
    """Pair requested and native collector spellings for reviewed fields only."""
    if (spec.artifact not in _REVIEWED or not isinstance(pins, dict)
            or pins.get(spec.artifact) != _REVIEWED[spec.artifact]):
        return {}
    pairs = {key: ("N", "") for key in _BOOLEAN_PARAMETERS.get(spec.artifact, ()) if spec.env.get(key) == "N"}
    if spec.artifact == "Linux.Forensics.Journal":
        for key in ("DateAfter", "DateBefore"):
            value = spec.env.get(key, "")
            # Accept only instants that can be rendered losslessly in the
            # collector's Go time.UTC().String() format. Never round a bound.
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                                r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value):
                continue
            try:
                utc = linux.parse_bounded_time(value, key).astimezone(timezone.utc)
            except (RuntimeError, OverflowError):
                continue
            stamp = utc.replace(tzinfo=None).isoformat(sep=" ")
            pairs[key] = (value, (stamp.rstrip("0") if utc.microsecond else stamp) + " +0000 UTC")
    return pairs


def execution_sha256(row: dict) -> str:
    """Hash the server's executable representation, independent of YAML formatting."""
    fields = (
        "name", "type", "aliases", "is_alias", "impersonate", "required_permissions",
        "implied_permissions", "tools", "imports", "export", "precondition", "resources",
    )
    payload = {key: row[key] for key in fields}
    for key in ("parameters", "sources"):
        payload[key] = [
            {k: v for k, v in item.items() if k not in {"description", "friendly_name", "notebook"}}
            for item in row[key]
        ]
    return sha256_json(payload, default=None)


def _matches_parameters(env, capability, candidate):
    """Reconstruct the mapped parameters. Only named planner inputs may vary."""
    if not isinstance(env, dict) or any(not isinstance(value, str) for value in env.values()):
        return False
    inputs = {
        name: env[param] for name, param in candidate.get("parameter_map", {}).items()
        if param in env
    }
    if any(name in candidate.get("parameter_map", {}) and not inputs.get(name)
           for name in capability.get("required_inputs", ())):
        return False
    if linux.candidate_env(candidate, inputs, target_mode="mapped-disk") != env:
        return False
    for name in ("path_glob", "log_glob", "web_root"):
        path = inputs.get(name)
        if path:
            # AnomalousFiles explicitly splits its argument into multiple globs.
            paths = path.split(",") if "PathsToSearch" in env else [path]
            if any(not linux.bounded_path(p) or ".." in p.split("/") for p in paths):
                return False
    if regex := inputs.get("search_regex"):
        if linux.low_selectivity_search(regex):
            return False
    after, before = (linux.parse_bounded_time(inputs[key], key) if key in inputs else None
                     for key in ("date_after", "date_before"))
    return not (after and before and after >= before)


def _timeline_parameters(request) -> dict[str, dict[str, str]]:
    """Bind each timeline flow to its original role, path and analysis interval."""
    resolution = request.collection_resolution
    plan = resolution["linux_plan"]
    scope = plan.get("timeline")
    linux.validate_disk_timeline(scope)
    contract = linux.load_contract(mode=linux.DISK_TIMELINE)
    if (request.target_mode != "mapped-disk" or resolution.get("target_mode") != "mapped-disk"
            or plan.get("mode") != linux.DISK_TIMELINE
            or request.target_collection_type != "linux-" + linux.DISK_TIMELINE
            or request.collection_policy.get("sha256") != sha256_json(contract, default=None)):
        raise RuntimeError("Linux disk-timeline mode or profile changed. Regenerate the Linux plan.")
    required, optional = linux.selected_capability_ids(contract, linux.DISK_TIMELINE, [])
    expected = {}
    for source in resolution.get("logical_sources", []):
        role = source.get("logical_id")
        if role not in required + optional or source.get("status") != "selected":
            raise RuntimeError("Unexpected Linux disk-timeline source.")
        candidate, = contract["capabilities"][role]["candidates"]
        name = candidate["artifact"]
        if name in expected or source.get("selected_artifact") != name:
            raise RuntimeError("Changed Linux disk-timeline source.")
        expected[name] = linux.candidate_env(candidate, scope, target_mode="mapped-disk")
    finder = "Linux.Search.FileFinder"
    dates = {key: scope[key] for key in ("date_after", "date_before")}
    if (finder not in expected or request.analysis_inputs != {finder: dates}
            or [spec.artifact for spec in request.expected_specs] != list(expected)
            or any(spec.label != spec.artifact or spec.env != expected[spec.artifact]
                   for spec in request.expected_specs)):
        raise RuntimeError("Linux disk-timeline parameters changed. Regenerate the Linux plan.")
    return expected


def _review_parameters(request) -> dict[str, dict[str, str]]:
    """Rebuild the exact parameterless sources from the saved explicit focuses."""
    resolution = request.collection_resolution
    plan = resolution["linux_plan"]
    focuses = plan.get("focuses")
    contract = linux.load_contract(mode=linux.DISK_REVIEW)
    if (request.target_mode != "mapped-disk" or resolution.get("target_mode") != "mapped-disk"
            or request.target_collection_type != "linux-" + linux.DISK_REVIEW
            or plan.get("mode") != linux.DISK_REVIEW or "timeline" in plan
            or request.collection_policy.get("sha256") != sha256_json(contract, default=None)
            or not isinstance(focuses, list) or not focuses
            or any(not isinstance(focus, str) or focus not in contract["focuses"] for focus in focuses)
            or focuses != linux.dedupe(focuses)):
        raise RuntimeError("Linux disk-review mode, focuses or profile changed. Regenerate the Linux plan.")
    roles, _ = linux.selected_capability_ids(contract, linux.DISK_REVIEW, focuses)
    names = [linux.DISK_REVIEW_ARTIFACTS[focus] for focus in focuses]
    sources = resolution.get("logical_sources", [])
    if (request.analysis_inputs or request.requested_artifacts != names
            or [s.get("logical_id") for s in sources] != roles
            or [s.get("selected_artifact") for s in sources] != names
            or any(s.get("status") != "selected" for s in sources)
            or [spec.artifact for spec in request.expected_specs] != names
            or any(spec.label != spec.artifact or spec.env != {} for spec in request.expected_specs)):
        raise RuntimeError("Linux disk-review sources or parameters changed. Regenerate the Linux plan.")
    return {name: {} for name in names}


def validate_definitions(api, specs, scoped_request=None) -> dict[str, str]:
    """Return reviewed executable hashes, including transitive evidence sources."""
    reviewed = _REVIEWED
    expected = None
    if scoped_request is not None:
        if scoped_request.target_collection_type == "linux-" + linux.DISK_REVIEW:
            reviewed = _REVIEWED_DISK_REVIEW
            expected = _review_parameters(scoped_request)
        else:
            expected = _timeline_parameters(scoped_request)
    capabilities = linux.load_contract()["capabilities"] if expected is None else {}
    requested = set()
    for spec in specs:
        name = spec.artifact
        if name not in reviewed:
            raise RuntimeError(f"{name} is not a reviewed mapped-disk source.")
        if expected is not None:
            if name not in expected or spec.label != name or spec.env != expected[name]:
                raise RuntimeError(f"Unapproved {scoped_request.target_collection_type} parameters for {name}.")
        elif not any(
            _matches_parameters(spec.env, capability, candidate)
            for capability in capabilities.values() if not linux.mapped_exclusion(capability)
            for candidate in capability["candidates"] if candidate["artifact"] == name
        ):
            raise RuntimeError(f"Unapproved mapped-disk parameters for {name}. Regenerate the Linux plan.")
        requested.add(name)
        requested.update(_DEPENDENCIES.get(name, ()))
    if not requested:
        raise RuntimeError("No mapped-disk Linux sources selected.")
    rows = api.query(
        _QUERY, {"Artifacts": json.dumps(sorted(requested))},
        timeout=30, max_row=max(100, len(requested) + 1),
    )
    verified = {}
    for row in rows or ():
        name = row.get("name") if isinstance(row, dict) else None
        if not isinstance(name, str) or name not in requested or name in verified:
            raise RuntimeError("Unexpected or duplicate mapped-disk Linux artifact definition.")
        try:
            digest = execution_sha256(row)
        except (KeyError, AttributeError, TypeError, ValueError) as exc:
            raise RuntimeError(f"Incomplete mapped-disk definition for {name}.") from exc
        if digest != reviewed[name]:
            raise RuntimeError(
                f"Unreviewed mapped-disk definition for {name} (SHA-256 {digest}). "
                "Review server VQL, dependencies and parameter defaults before acquisition."
            )
        verified[name] = digest
    if missing := requested - verified.keys():
        raise RuntimeError("Missing mapped-disk Linux definitions: " + ", ".join(sorted(missing)))
    return verified
