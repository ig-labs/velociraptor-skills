"""Explicit fleet selections backed by the Linux host capability catalog."""

from vraptor.artifacts.linux import load_contract


# Only these capabilities are eligible for grouped collection. Deep host
# options (in particular private keys and bulk file searches) stay separate.
PROFILES = {
    "linux-triage": ("identity", "users", "groups", "recent_logins", "services", "autoruns"),
    "linux-authentication": ("recent_logins", "ssh_logins", "authorized_keys"),
    "linux-persistence": ("services", "authorized_keys", "autoruns"),
}
_OPTIONAL = {"linux-triage": ("live_process", "live_network", "cron"), "linux-persistence": ("cron",)}
CRON_WARNING = "Linux.Sys.Crontab can upload raw cron files and scripts. Select only with upload authorisation."
LIVE_LABEL_HELP = (
    "Attest one operator-controlled label restricted to live Linux endpoints, "
    "including future members. Required for Linux hunt profiles."
)


def members(profile, *, defaults_only=False):
    """Bind each member to its own fixed parameters, preserving catalog spelling."""
    capabilities = load_contract()["capabilities"]
    selected = PROFILES[profile]
    if not defaults_only:
        selected += _OPTIONAL.get(profile, ())
    result = {}
    for key in selected:
        capability = capabilities[key]
        candidates = capability["candidates"]
        if len(candidates) != 1 or capability.get("required_inputs"):
            raise RuntimeError(f"Linux fleet capability needs an explicit selection: {key}")
        candidate = candidates[0]
        name = candidate["artifact"]
        if name in result or candidate.get("parameter_map") or candidate.get("applicability"):
            raise RuntimeError(f"Ambiguous Linux fleet member: {name}")
        result[name] = dict(candidate.get("fixed_env") or {})
    return result


def select(args):
    if not getattr(args, "linux_live_label", None):
        raise RuntimeError("Linux hunt groups require --linux-live-label for a verified live Linux cohort.")
    if args.include_label or args.exclude_label:
        raise RuntimeError("Do not mix --linux-live-label with --include-label or --exclude-label.")
    if args.env or args.date_after or args.date_before:
        raise RuntimeError("Linux hunt profiles do not accept shared --env or time bounds.")
    if getattr(args, "retry_missing_after_hours", None) is not None:
        raise RuntimeError("Linux hunt profiles do not enable automatic missing-client retries.")
    if not args.artifact:
        return list(members(args.profile, defaults_only=True))
    requested = list(dict.fromkeys(args.artifact))
    invalid = set(requested) - members(args.profile).keys()
    if invalid:
        raise RuntimeError(f"Artifacts outside {args.profile}: {', '.join(sorted(invalid))}")
    return requested


def check_manifest(existing, profile, names, scope, question):
    """Do not overwrite a different cohort, request or previous run on partial failure."""
    if not existing:
        return
    if existing.get("question") != question:
        raise RuntimeError("The saved hunt group has a different question. Preserve the original review scope.")
    previous = {item["artifact"] for item in existing["hunts"]}
    previous.update(existing.get("pending_artifacts") or [])
    if (existing.get("profile") != profile or previous != set(names)
            or any(existing.get(field) != scope[field] for field in
                   ("linux_live_label", "server_identity", "org_id"))):
        raise RuntimeError("The saved hunt group has a different selection or scope. Choose a separate --group.")
