"""Remote Linux helper. Uses only the standard library so it can run over stdin."""

import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import tempfile
import stat
import subprocess
import sys

ROOT = Path("/var/lib/vraptor-server-mappings")


def command(*argv, timeout=95):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def checked(*argv):
    result = command(*argv)
    if result.returncode:
        raise ValueError(f"{Path(argv[0]).name} exited {result.returncode}")
    return result.stdout


def save(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data) + "\n")
    temporary.replace(path)


def identifier(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}", value):
        raise ValueError("Invalid mapping or case identifier")
    return value


def hostname(value):
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if not isinstance(value, str) or len(value) > 128 or not re.fullmatch(
        rf"{label}(?:\.{label})*", value
    ):
        raise ValueError("Invalid mapped-client hostname")
    return value.lower()


def binding(args):
    paths = {}
    for key in ("evidence", "api_client", "client_config", "vraptor_bin", "velociraptor_bin"):
        path = Path(getattr(args, key))
        if not path.is_absolute() or not path.is_file():
            raise ValueError(f"{key} must be an absolute path to an existing regular file")
        if key.endswith("_bin") and not os.access(path, os.X_OK):
            raise ValueError(f"{key} must be executable")
        if key in {"api_client", "client_config"} and path.stat().st_mode & 0o077:
            raise ValueError(f"{key} must be protected against group and other access")
        paths[key] = str(path)  # Preserve the virtual environment launcher path.
    if not os.access(Path(paths["vraptor_bin"]).with_name("python"), os.X_OK):
        raise ValueError("Missing python beside the vraptor virtual environment launcher")
    digest = hashlib.sha256(Path(paths["api_client"]).read_bytes()).hexdigest()
    if args.expected_api_sha256 and digest != args.expected_api_sha256.lower():
        raise ValueError("Remote API YAML differs from the engagement credential")
    paths["api_sha256"] = digest
    paths["client_sha256"] = hashlib.sha256(Path(paths["client_config"]).read_bytes()).hexdigest()
    paths["org_id"] = identifier(args.org_id) if args.org_id else ""
    if getattr(args, "client_name", None):
        paths["client_name"] = hostname(args.client_name)
    evidence = Path(paths["evidence"]).resolve()
    stat = evidence.stat()
    return dict(paths, evidence=str(evidence), evidence_stat=[stat.st_dev, stat.st_ino,
                stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns])


def _private_api_copy(source, target, expected_sha256):
    source, target = Path(source), Path(target)
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("API credential changed before protected copy")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = target.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError("Protected API copy directory ownership or mode changed")
    if target.exists() or target.is_symlink():
        info = target.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or hashlib.sha256(target.read_bytes()).hexdigest() != expected_sha256):
            raise ValueError("Saved protected API copy changed; preserve mapping identity")
        return target
    # Link only complete, fsynced data. A disconnect cannot publish half a credential.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            os.fchmod(output.fileno(), 0o600)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
            os.link(temp, target)
        finally:
            temp.unlink()
    return target


def _service_binding(requested, workspace, *, stage=True):
    effective = dict(requested)
    for name, digest, filename in (("api_client", "api_sha256", "api_client.yaml"),
                                   ("client_config", "client_sha256", "client.config.yaml")):
        source = Path(requested[name])
        if source.stat().st_uid != os.geteuid():
            target = workspace / "credentials" / filename
            effective[name] = str(target)
            if stage:
                _private_api_copy(source, target, requested[digest])
    return effective


def validate_session_paths(config, session, hostname):
    # Enrollment identity must survive a stop/start even if the unit is absent.
    id_path = session.with_name("client.id")
    if id_path.is_file() and id_path.stat().st_size:
        client_id = id_path.read_text().strip()
        writeback = session.with_name("Velociraptor.writeback.yaml")
        match = (re.search(r"^client_id:[ \t]*(C\.[a-fA-F0-9]{16})[ \t]*$",
                           writeback.read_text(), re.MULTILINE) if writeback.is_file() else None)
        if not match or match.group(1) != client_id:
            raise ValueError("Saved mapped client ID differs from its writeback; restore original identity")
    if not session.exists():
        return
    fields = dict(line.split("=", 1) for line in session.read_text().splitlines() if "=" in line)
    for name, expected in (("API_CLIENT_CONFIG", config["api_client"]),
                           ("SOURCE_CLIENT_CONFIG", config["client_config"]),
                           ("EVIDENCE_PATH", config["evidence"]), ("CLIENT_NAME", hostname)):
        if shlex.split(fields.get(name, "")) != [expected]:
            raise ValueError("Saved mapper session path or hostname differs; preserve original identity")


def validate_connection(config, session):
    result = command(str(Path(config["vraptor_bin"]).with_name("python")),
                     "-m", "vraptor.lifecycle", config["api_client"], config["client_config"],
                     str(session), timeout=30)
    if result.returncode or not re.fullmatch(r"[0-9a-f]{64}", result.stdout.strip()):
        errors = {"different or missing CA": "API and endpoint CA mismatch",
                  "API credential validation failed": "API credential security validation failed",
                  "saved identity": "saved connection identity differs",
                  "No module named": "lifecycle validator unavailable"}
        reason = next((text for key, text in errors.items() if key in result.stderr),
                      "invalid credentials or mapper configuration")
        raise ValueError("Connection binding preflight failed: " + reason)
    return result.stdout.strip()


def _compatible(saved, current):
    # Earlier receipts omitted the endpoint credential digest.
    comparable = current if "client_sha256" in saved else {
        key: value for key, value in current.items() if key != "client_sha256"}
    return saved == comparable


def properties(receipt):
    result = command("systemctl", "show", receipt["unit"],
                     "--property=LoadState,ActiveState,Description,ControlGroup,MainPID,Result,ExecMainStatus")
    props = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if props.get("LoadState") == "not-found":
        return {}
    if result.returncode or not props.get("ActiveState"):
        raise ValueError("Could not establish system unit state")
    if props.get("Description") != receipt["owner"]:
        raise ValueError("Mapping unit ownership mismatch")
    return props


def launch(receipt, workspace):
    config = receipt["binding"]
    # systemd expands specifiers and environment references in ExecStart arguments.
    def literal(value):
        return str(value).replace("%", "%%").replace("$", "$$")

    home = pwd.getpwuid(os.geteuid()).pw_dir
    if not home or not Path(home).is_absolute():
        raise ValueError("Could not resolve the mapping service account home")
    if shutil.disk_usage(workspace).free < 16 * 1024 * 1024:
        raise ValueError("Less than 16 MiB available on the staging filesystem")
    checked("systemd-run", "--system", "--unit", receipt["unit"],
            "--description", receipt["owner"], "--property=Type=exec",
            "--property=KillMode=control-group", "--property=TimeoutStopSec=45s",
            "--property=UMask=0077", "--setenv=HOME=" + home,
            "--setenv=VELO_LOCAL_ORG_ID=" + config["org_id"], "--setenv=TMPDIR=" + str(workspace),
            "--setenv=VRAPTOR_PYTHON=" + str(Path(config["vraptor_bin"]).with_name("python")),
            *map(literal, [config["vraptor_bin"], "mapped", "add-remote", "--foreground",
                  "--workspace", workspace, "--api-client", config["api_client"],
                  "--client-config", config["client_config"], "--velociraptor-bin",
                  config["velociraptor_bin"], "--evidence-type", "velociraptor-kapefiles-zip",
                  "-n", receipt["client_name"], config["evidence"]]))


def native_identity(config, client_id, hostname):
    if not re.fullmatch(r"C\.[a-fA-F0-9]{16}", client_id):
        return {}
    identity_query = ("SELECT client_id, last_seen_at, os_info.hostname AS hostname, "
                      "os_info.fqdn AS fqdn FROM clients() WHERE client_id = "
                      + json.dumps(client_id) + " LIMIT 1")
    args = [config["velociraptor_bin"], "-a", config["api_client"]]
    if config["org_id"]:
        args.append("--org=" + config["org_id"])
    result = command(*args, "query", "--format", "json", identity_query, timeout=20)
    if result.returncode:
        return {}
    rows = json.loads(result.stdout)
    if (len(rows) == 1 and rows[0].get("client_id") == client_id
            and hostname in {rows[0].get("hostname"), rows[0].get("fqdn")}):
        return rows[0]
    return {}


def health(receipt, workspace, props):
    manifest = workspace / "mapped-clients" / receipt["client_name"] / "remapping.export.json"
    digest = json.loads(manifest.read_text())["inventory_sha256"] if manifest.exists() else None
    output = dict(mapping_id=receipt["mapping_id"], unit=receipt["unit"],
                  client_name=receipt["client_name"], evidence=receipt["binding"]["evidence"],
                  evidence_sha256=digest, client_id=None, last_seen_at=None, health=None)
    identity_file = manifest.with_name("client.id")
    if identity_file.is_file():
        output["client_id"] = identity_file.read_text().strip()
    state = props.get("ActiveState", "inactive")
    if state in {"inactive", "failed"}:
        if receipt["desired"] == "stopped" and state == "inactive":
            return dict(output, status="stopped")
        result = props.get("Result", "")
        if result not in {"exit-code", "signal", "core-dump", "timeout", "oom-kill",
                          "watchdog", "resources", "protocol", "start-limit-hit", "success"}:
            result = "unknown"
        code = props.get("ExecMainStatus", "")
        code = int(code) if re.fullmatch(r"[0-9]{1,3}", code) else None
        return dict(output, status="failed", systemd_result=result, exec_main_status=code,
                    reason=f"Mapping service {state} (result {result}, exit status {code})")
    # A mounted ZIP can be replaced after the mapper validated its hash.
    try:
        source_stat = Path(receipt["binding"]["evidence"]).stat()
    except FileNotFoundError:
        return dict(output, status="degraded", reason="Evidence source is unavailable")
    current_stat = [source_stat.st_dev, source_stat.st_ino, source_stat.st_size,
                    source_stat.st_mtime_ns, source_stat.st_ctime_ns]
    if current_stat != receipt["binding"]["evidence_stat"]:
        return dict(output, status="degraded", reason="Evidence source identity changed")
    if state != "active" or not manifest.with_name("client-status.env").exists():
        return dict(output, status="starting")
    rows = json.loads(checked(receipt["binding"]["vraptor_bin"], "mapped", "status",
                              "--workspace", str(workspace), "--client", receipt["client_name"], "--json"))
    row, = rows
    output.update(client_id=row["client_id"], health=row)
    if row["state"] == "online":
        try:
            identity = native_identity(receipt["binding"], row["client_id"], receipt["client_name"])
        except subprocess.TimeoutExpired:
            return dict(output, status="unreachable")
        output["last_seen_at"] = identity.get("last_seen_at")
        if not isinstance(output["last_seen_at"], int):
            return dict(output, status="degraded")
        now = datetime.datetime.now(datetime.timezone.utc)
        if not 0 <= now.timestamp() - output["last_seen_at"] / 1_000_000 <= 600:
            return dict(output, status="degraded")
        heartbeat = datetime.datetime.fromisoformat(row["updated_at"].replace("Z", "+00:00"))
        age = datetime.datetime.now(datetime.timezone.utc) - heartbeat
        group = props.get("ControlGroup")
        members = True
        for pid in (row["client_pid"], row["supervisor_pid"]):
            membership = Path("/proc") / pid / "cgroup" if pid.isdecimal() else None
            if not membership or not membership.is_file() or not group:
                members = False
            elif group not in [line.split(":", 2)[-1] for line in membership.read_text().splitlines()]:
                members = False
        if (members and digest and row["client_id"] and row["client_process_running"] and
                row["supervisor_process_running"] and 0 <= age.total_seconds() <= 120):
            return dict(output, status="online")
        return dict(output, status="degraded")
    return dict(output, status={"server_unreachable": "unreachable", "identity_error": "failed",
                                "waiting_identity": "starting"}.get(row["state"], "degraded"))


def operate(args):
    case = identifier(args.id)
    mapping = identifier(args.mapping_id)
    workspace = ROOT / case / mapping
    receipt_file = workspace / "receipt.json"
    if args.operation == "start":
        requested = binding(args)
        workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    elif not receipt_file.exists():
        raise ValueError("No such saved mapping")
    with (workspace / "operation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if receipt_file.exists():
            receipt = json.loads(receipt_file.read_text())
        elif args.operation == "start":
            suffix = hashlib.sha256(f"{case}/{mapping}".encode()).hexdigest()[:32]
            receipt = dict(mapping_id=mapping, request_binding=requested,
                           binding=_service_binding(requested, workspace, stage=False), unit=f"vraptor-map-{suffix}.service",
                           owner="vraptor-mapping-" + secrets.token_hex(16),
                           client_name=requested.get("client_name", f"offline-{suffix}"), desired="running")
        else:
            raise ValueError("Missing mapping receipt")
        props = properties(receipt)
        if args.operation == "start":
            previous = receipt.get("request_binding", receipt["binding"])
            if not _compatible(previous, requested):
                raise ValueError("Saved binding changed; preserve this mapping and use a new identity")
            effective = _service_binding(requested, workspace, stage=False)
            active = props and props["ActiveState"] not in {"inactive", "failed"}
            if active and not _compatible(receipt["binding"], effective):
                raise ValueError("Cannot change service credential paths for an active mapping")
            session = workspace / "mapped-clients" / receipt["client_name"] / "session.env"
            validate_session_paths(effective, session, receipt["client_name"])
            _service_binding(requested, workspace)
            signature = validate_connection(effective, session)
            if receipt.get("connection_sha256", signature) != signature:
                raise ValueError("Saved mapping connection identity differs")
            receipt.update(request_binding=requested, binding=effective, connection_sha256=signature)
            save(receipt_file, receipt)
            if not props or props["ActiveState"] in {"inactive", "failed"}:
                if props.get("ActiveState") == "failed":
                    checked("systemctl", "reset-failed", receipt["unit"])
                receipt["desired"] = "running"
                save(receipt_file, receipt)
                launch(receipt, workspace)
                props = properties(receipt)
        elif args.operation == "stop":
            if props:
                checked("systemctl", "stop", receipt["unit"])
                cgroup = props.get("ControlGroup")
                if cgroup:
                    if not cgroup.startswith("/") or ".." in Path(cgroup).parts:
                        raise ValueError("Unexpected service control group")
                    group = Path("/sys/fs/cgroup") / cgroup.lstrip("/")
                    if group.exists() and (not (group / "cgroup.events").is_file()
                                           or "populated 0" not in (group / "cgroup.events").read_text().splitlines()):
                        raise ValueError("Cannot verify that the mapping control group is empty")
                props = properties(receipt)
                if props.get("ActiveState") == "failed":
                    checked("systemctl", "reset-failed", receipt["unit"])
                    props = properties(receipt)
                if props and props["ActiveState"] != "inactive":
                    raise ValueError("Unit stop could not be verified")
            receipt["desired"] = "stopped"
            save(receipt_file, receipt)
        return health(receipt, workspace, props)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="operation", required=True)
    for operation in ("start", "status", "stop"):
        sub = commands.add_parser(operation)
        sub.add_argument("--id", required=True)
        sub.add_argument("--mapping-id", required=True)
        if operation == "start":
            sub.add_argument("--expected-api-sha256")
            sub.add_argument("--org-id")
            for name in ("evidence", "api-client", "client-config", "vraptor-bin", "velociraptor-bin"):
                sub.add_argument("--" + name, required=True)
            sub.add_argument("--client-name")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("Server mapping requires a privileged system service manager")
        os.umask(0o077)
        result = operate(args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(json.dumps({"mapping_id": args.mapping_id, "status": "error", "error": str(exc)}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
