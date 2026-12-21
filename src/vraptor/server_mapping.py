"""Control case-bound server-side mappings over the existing SSH connection."""

import argparse
import fcntl
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys
import time

from . import readiness_state, settings
from .common.atomic_io import write_json_atomic


def _identifier(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", value):
        raise ValueError("Invalid case, profile or mapping identifier")
    return value


def _hostname(value):
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if not isinstance(value, str) or len(value) > 128 or not re.fullmatch(
        rf"{label}(?:\.{label})*", value
    ):
        raise ValueError("--hostname must be a valid DNS hostname")
    return value.lower()


def _parser():
    parser = argparse.ArgumentParser(prog="vraptor mapped server")
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("start", "status", "stop"):
        action = sub.add_parser(name)
        action.add_argument("--id", required=True)
        action.add_argument("--case-root", type=Path)
        if name in {"start", "status"}:
            action.add_argument("--wait", type=int, default=0, metavar="SECONDS",
                                help="Wait up to SECONDS for online health over fresh SSH connections")
        if name == "start":
            action.add_argument("--evidence", required=True)
            action.add_argument("--hostname", help="Mapped client hostname; creates a distinct mapping identity")
            action.add_argument("--api-client", help="Protected API YAML on the server")
            action.add_argument("--client-config", help="Endpoint client YAML on the server")
            action.add_argument("--vraptor-bin", default="/opt/vraptor/bin/vraptor")
            action.add_argument("--velociraptor-bin")
        else:
            action.add_argument("--mapping-id", required=True)
    return parser


def _connection(case, case_id, base):
    manifest = case / "engagement.json"
    state = readiness_state.load(manifest)
    profile = _identifier(state.get("connection", {}).get("server_profile") or "")
    snapshot = base.select(profile)
    values = snapshot.values
    local_api = state.get("setup", {}).get("api_client") or values.get("api_client")
    if state.get("mode") != "live_remote" or not local_api:
        raise ValueError("A saved live-remote engagement with an API credential is required")
    with settings.activate(snapshot):
        readiness_state.validate(path=manifest, engagement_id=case_id, server_profile=profile,
                                 api_client=Path(local_api), expected_org_id=values.get("org_id"))
    origin = state.get("discovery_origin") or {}
    saved_host = origin.get("server_ip")
    host = values.get("server_ip") or saved_host or ""
    user = values.get("ssh_user") or ""
    if saved_host and saved_host != host:
        raise ValueError("Configured SSH server differs from the saved discovery address")
    if not re.fullmatch(r"[A-Za-z0-9:][A-Za-z0-9.:-]*", host) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", user):
        raise ValueError("Configure the case connection's server_ip and ssh_user")
    ssh = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
           "-o", "ConnectTimeout=15", "-o", "ControlPath=none"]
    if values.get("ssh_key"):
        ssh += ["-o", "IdentitiesOnly=yes", "-i", str(values["ssh_key"])]
    known = Path(values["config_root"]) / f"{profile}_known_hosts"
    if known.is_file():
        ssh += ["-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null"]
    ssh += ["--", f"{user}@{host}"]
    binding = {"case_id": case_id, "profile": profile, "host": host,
               "server": state["server"]["fingerprint"], "org_id": state["server"]["org_id"]}
    return ssh, binding, values, state


def _start_options(args, values):
    paths = {"evidence": args.evidence,
             "api-client": args.api_client or values.get("remote_api_config"),
             "client-config": args.client_config or values.get("remote_client_config"),
             "vraptor-bin": args.vraptor_bin,
             "velociraptor-bin": args.velociraptor_bin or values.get("remote_bin") or "/usr/local/bin/velociraptor"}
    if args.hostname:
        paths["client-name"] = _hostname(args.hostname)
    for name, path in paths.items():
        if name == "client-name":
            continue
        if not path or not PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts:
            raise ValueError(f"--{name} requires an absolute server path without parent traversal")
    return paths


def main(argv=None):
    args = _parser().parse_args(argv)
    wait = getattr(args, "wait", 0)
    if wait < 0:
        raise ValueError("--wait requires a nonnegative number of seconds")
    case_id = _identifier(args.id)
    base = settings.current() or settings.resolve()
    case = (args.case_root or Path(base.values["case_root"])).expanduser() / case_id
    ssh, binding, values, state = _connection(case, case_id, base)
    paths = {}
    if args.action == "start":
        paths = _start_options(args, values)
        identity = [binding, str(PurePosixPath(paths["evidence"]))]
        if "client-name" in paths:
            identity.append(paths["client-name"])
        key = json.dumps(identity, sort_keys=True)
        mapping_id = "map-" + hashlib.sha256(key.encode()).hexdigest()[:24]
    else:
        mapping_id = _identifier(args.mapping_id)
    directory = case / "server-mappings"
    directory.mkdir(mode=0o700, exist_ok=True)
    receipt = directory / f"{mapping_id}.json"
    helper = Path(__file__).with_name("server_mapping_host.py").read_text()
    reply = {"mapping_id": mapping_id, "receipt": str(receipt), "status": "pending"}
    deadline = time.monotonic() + wait
    action = args.action
    while True:
        remaining = deadline - time.monotonic()
        if wait and remaining <= 0:
            print(json.dumps({**reply, "wait_timed_out": True}))
            return 1
        code, reply = _request(receipt, mapping_id, binding, state, case_id, ssh, action,
                               paths, helper, min(120, remaining) if wait else 120)
        status = reply["status"]
        if code or status in {"error", "failed", "unreachable", "unconfirmed"}:
            print(json.dumps(reply), file=sys.stderr)
            return code or 1
        if not wait or status == "online":
            print(json.dumps(reply))
            return 0
        if status not in {"starting", "degraded"}:
            print(json.dumps(reply))
            return 1
        action, paths = "status", {}
        time.sleep(max(0, min(5, deadline - time.monotonic())))


def _request(receipt, mapping_id, binding, state, case_id, ssh, action, paths, helper, timeout):
    with receipt.with_suffix(".lock").open("a") as lock:
        lock_deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = lock_deadline - time.monotonic()
                if remaining <= 0:
                    return 1, {"mapping_id": mapping_id, "status": "busy", "receipt": str(receipt)}
                time.sleep(min(0.1, remaining))
        if receipt.exists():
            record = json.loads(receipt.read_text())
            if record.get("binding") != binding or record.get("mapping_id") != mapping_id:
                raise ValueError("Saved mapping binding differs from this connection")
            if paths and paths != record.get("paths"):
                raise ValueError("Start arguments differ from the saved mapping request")
        elif action == "start":
            record = {"mapping_id": mapping_id, "binding": binding, "paths": paths}
        else:
            raise ValueError(f"Mapping receipt missing: {receipt}")
        record["last_request"] = action
        record["request_state"] = "pending"
        write_json_atomic(receipt, record)
        remote = ["python3", "-", action, "--id", case_id, "--mapping-id", mapping_id]
        for name, value in paths.items():
            remote += ["--" + name, value]
        if paths:
            remote += ["--expected-api-sha256", state["api"]["credential_sha256"],
                       "--org-id", binding["org_id"]]
        try:
            proc = subprocess.run([*ssh, shlex.join(remote)], input=helper, text=True,
                                  capture_output=True, check=False, timeout=max(0.001, lock_deadline - time.monotonic()))
            if proc.returncode == 255:
                raise RuntimeError("SSH transport failed")
            reply = json.loads(proc.stdout)
            if not isinstance(reply, dict) or reply.get("mapping_id") != mapping_id or not isinstance(reply.get("status"), str):
                raise ValueError("Invalid server mapping response")
        except (subprocess.TimeoutExpired, ValueError, OSError, RuntimeError) as exc:
            record["request_state"] = "unconfirmed"
            write_json_atomic(receipt, record)
            return 1, {"mapping_id": mapping_id, "status": "unconfirmed",
                       "error": str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__,
                       "receipt": str(receipt)}
        record.update(request_state="answered", last_response=reply)
        write_json_atomic(receipt, record)
        return proc.returncode, {**reply, "receipt": str(receipt)}
