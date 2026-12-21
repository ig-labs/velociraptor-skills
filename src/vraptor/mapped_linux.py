"""Verify an existing read-only Linux disk VM beside live server readiness.

This adapter reads the local operator's launch, image and probe records. It
never executes a case-provided script, enrolls an endpoint or rewrites case
state. A mapping note alone cannot establish that a client serves the image.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import time

import yaml

from vraptor.common.hashing import sha256_file


def _require(condition, subject):
    if not condition:
        raise RuntimeError(f"Linux disk VM verification failed: {subject}. Check the existing mapping.")


def _file(path, *, private=False):
    meta = path.lstat()
    _require(stat.S_ISREG(meta.st_mode) and path.resolve() == path
             and not meta.st_mode & (0o077 if private else 0o022)
             and (not private or meta.st_uid == os.getuid()), "unsafe mapping file")
    return meta


def _read(path, *, private=False):
    _require(_file(path, private=private).st_size <= 4 * 1024 * 1024, "oversized mapping metadata")
    return path.read_bytes()


def _runtime(directory, started):
    """Validate the VM boot material and remap against the original runtime manifest."""
    manifest = directory / "runtime.sha256"
    launcher = _read(directory / "map-vm")
    required = {"guest.iso", "map-vm", "root/velociraptor", "root/remap.yaml", "mapping.plist"}
    entries = set()
    for line in _read(manifest).decode().splitlines():
        digest, _, name = line.partition("  ")
        # An external boot kernel must also be named in the pinned VM executable.
        _require(name not in entries and (name in required or (
            Path(name).is_absolute() and os.fsencode(name) + b"\0" in launcher and Path(name).name == "kernel"
        )), "invalid runtime manifest")
        entries.add(name)
        path = directory / name
        meta = _file(path)
        _require(max(meta.st_mtime, meta.st_ctime) <= started + 1
                 and meta.st_size <= 1024**3 and sha256_file(path) == digest, "runtime integrity")
    _require(required <= entries and len(entries) == len(required) + 1, "missing runtime pins")
    return launcher, sha256_file(manifest)


def _source(directory, launcher, started):
    pin = directory / "source.sha256"
    match = re.fullmatch(r"SHA(?:2-|-)?256\((.+)\)= ([0-9a-f]{64})", _read(pin).decode().strip())
    _require(match, "invalid source manifest")
    image = Path(match[1])
    _require(image.is_absolute() and os.fsencode(image) + b"\0" in launcher, "unbound source image")
    meta = _file(image)
    # Reuse the verified source pin. A large disk is never rehashed on every flow.
    recorded = pin.stat()
    _require(max(meta.st_mtime_ns, meta.st_ctime_ns) <= recorded.st_mtime_ns
             and max(recorded.st_mtime, recorded.st_ctime) <= started + 1,
             "image or source pin changed since verification")
    # The pin dates verification on the mapper. It does not date original acquisition.
    return image, match[2], meta.st_size, recorded.st_mtime_ns // 1000


def _review(note, client_id, image, digest, size):
    """Use human notes to detect conflicts without treating prose as a receipt."""
    for line in note.splitlines():
        if re.search(r"\b(client|mapped|target)\b", line, re.I):
            for value in re.findall(r"\bC\.[A-Za-z0-9_-]+\b", line):
                _require(value == client_id, "conflicting client in mapping notes")
        if re.search(r"\b(source|image|disk|size)\b", line, re.I) or re.match(r"\W*sha[- ]?256\b", line, re.I):
            for value in re.findall(r"\b[0-9a-fA-F]{64}\b", line):
                _require(value.lower() == digest, "conflicting image hash in mapping notes")
        if re.search(r"\b(source|image)\b", line, re.I):
            for value in re.findall(r"`(/[^`]+\.(?:vmdk|raw|img))`", line, re.I):
                _require(Path(value) == image, "conflicting image path in mapping notes")
        if match := re.search(r"\bsize\W+(\d+)\s+bytes\b", line, re.I):
            _require(int(match[1]) == size, "conflicting image size in mapping notes")


def _check_identity(state, hostname, client_id, launcher):
    profile = state["connection"]["server_profile"]
    _require(re.fullmatch(r"[\w.-]+", profile), "server profile")
    api = Path(state["setup"]["api_client"])
    config = Path(state["setup"]["client_config"])
    identity = api.parent / f"{profile}_mapped_{hostname}"
    meta = identity.lstat()
    _require(stat.S_ISDIR(meta.st_mode) and not meta.st_mode & 0o077 and meta.st_uid == os.getuid()
             and os.fsencode(identity) + b"\0" in launcher, "private state directory")
    wb = identity / f"{profile}.writeback.yaml"
    _require(yaml.safe_load(_read(wb, private=True))["client_id"] == client_id, "client writeback")
    endpoint = yaml.safe_load(_read(identity / "endpoint.yaml", private=True))["Client"]
    base = yaml.safe_load(_read(config, private=True))["Client"]
    ca = yaml.safe_load(_read(api, private=True))["ca_certificate"]
    _require(sha256_file(api) == state["api"]["credential_sha256"] and ca == endpoint["ca_certificate"]
             and all(endpoint[key] and endpoint[key] == base[key] for key in ("ca_certificate", "nonce", "server_urls"))
             and endpoint["writeback_linux"] == f"/state/{wb.name}" and endpoint["prevent_execve"] is True,
             "endpoint binding or execution restrictions")


def _check_remap(directory, hostname):
    rules = yaml.load(_read(directory / "root/remap.yaml"), Loader=yaml.BaseLoader)["remappings"]
    permissions, impersonation, *accessors = rules
    _require(permissions == {"type": "permissions", "permissions": ["FILESYSTEM_READ"]}
             and impersonation["type"] == "impersonation" and impersonation["os"] == "linux"
             and impersonation["hostname"].casefold() == hostname.casefold()
             and {"execve", "http_client", "pslist", "netstat"} <= set(impersonation["disabled_plugins"])
             and {"sysinfo", "remap"} <= set(impersonation["disabled_functions"]),
             "client permissions or impersonation")
    expected = [
        {"type": "mount", "from": {"accessor": "file", "prefix": "/evidence"},
         "on": {"accessor": name, "prefix": "/"}} for name in ("file", "auto")
    ] + [
        {"type": "shadow", "from": {"accessor": name}, "on": {"accessor": name}} for name in ("data", "zip")
    ]
    _require(len(accessors) == len(expected) and all(rule in accessors for rule in expected), "filesystem remap")


def _running(directory):
    """Resolve the user service without loading the plist or launching its program."""
    plist = directory / "mapping.plist"
    job = plistlib.loads(_read(plist))
    label = job["Label"]
    program = str(directory / "map-vm")
    _require(re.fullmatch(r"[\w.-]+", label) and job["ProgramArguments"] == [program, "online"]
             and job["WorkingDirectory"] == str(directory)
             and job["StandardOutPath"] == str(directory / "client.log"), "VM launch declaration")
    status = subprocess.run(
        ["/bin/launchctl", "print", f"gui/{os.getuid()}/{label}"], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=5, check=True, text=True,
    ).stdout
    fields = {line.strip() for line in status.splitlines()}
    pid = re.search(r"^\s*pid = (\d+)$", status, re.M)
    _require(pid and re.search(r"arguments = \{\s*" + re.escape(program) + r"\s+online\s*\}", status)
             and {"state = running", f"path = {plist}", f"program = {program}",
                      f"working directory = {directory}", f"stdout path = {directory / 'client.log'}"} <= fields,
             "active VM process")
    starts = re.findall(rb"map-vm\[(\d+):\d+\] Started online\.", _read(directory / "vm.log"))
    _require(starts and starts[-1].decode() == pid[1], "current VM launch log")
    start = subprocess.run(
        ["/bin/ps", "-p", pid[1], "-o", "lstart="], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=5, check=True, text=True, env={"LC_ALL": "C", "TZ": "UTC"},
    ).stdout.strip()
    return datetime.strptime(start, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc).timestamp()


def _probe(directory, hostname, size, seen, started, note):
    _, marker, tail = _read(directory / "client.log").decode().rpartition("SOURCE ")
    log = tail.splitlines()
    source = re.fullmatch(r"/dev/vda RO=1 sectors=(\d+) UTC=(.+)", log[0])
    _require(marker and source and int(source[1]) * 512 == size and
             started - 2 <= datetime.fromisoformat(source[2]).timestamp() <= min(seen + 2, started + 300),
             "current read-only boot")
    mounts = {}
    extents = {}
    for line in log:
        if line.startswith("READY "):
            _, device, path, offset, length, fs, mode = line.split()
            _require(path not in mounts and re.fullmatch(r"/dev/loop\d+", device)
                     and (path == "/evidence" or path.startswith("/evidence/")) and ".." not in Path(path).parts
                     and mode == "read-only" and 0 < int(length) <= size - int(offset) <= size,
                     "disk extent or read-only status")
            mounts[path] = (device, fs)
            extents[path.removeprefix("/evidence") or "/"] = (int(offset), int(length))
    actual = {}
    for line in log[1:]:
        if line.startswith("/dev/"):
            device, path, fs, options, *_ = line.split()
            flags = set(options.split(","))
            _require(path not in actual and {"ro", "nosuid", "noexec", "nodev", "nosymfollow"} <= flags
                     and "rw" not in flags and (fs != "xfs" or "norecovery" in flags), "unsafe disk mount")
            actual[path] = (device, fs)
    _require(mounts == actual and "/evidence" in mounts
             and len({device for device, _ in mounts.values()}) == len(mounts), "unverified disk mounts")
    for path, offset, length in re.findall(r"^\|\s*(/\S*)\s*\|[^|]+\|\s*(\d+)\s*\|\s*(\d+)\s*\|", note, re.M):
        _require(extents.get(path) == (int(offset), int(length)), "conflicting reviewed mount extent")
    probe, = (json.loads(line[4:]) for line in log if line.startswith("VQL "))
    for path, key in (("/home", "Home"), ("/boot", "Boot"), ("/boot/efi", "EFI")):
        if path in extents or key in probe:
            _require(probe.get(key) is True, "unverified partition probe")
    _require(probe["Hostname"].casefold() == probe["DiskHost"].strip().casefold() == hostname.casefold()
             and probe["OS"] == "linux" and probe["AutoSize"] == probe["FileSize"] == len(probe["DiskHost"].encode())
             and probe["VMInit"] is None and probe["VMEndpoint"] is None
             and log.index("PROBE_OK") < log.index("Starting read-only client"), "accessor isolation probe")
    return sorted(extents)


def verify(case: Path, *, hostname: str, client_id: str, state: dict, row: dict) -> dict:
    """Return stable, non-secret provenance after rechecking local and server identity."""
    try:
        case = case.resolve()
        _require(re.fullmatch(r"[\w-][\w.-]*", hostname) and client_id and row["client_id"] == client_id
                 and row["Hostname"].casefold() == hostname.casefold() and row["OSType"].casefold() == "linux"
                 and state["engagement_id"] == case.name and state["mode"] == "live_remote"
                 and state["status"] == "ready", "case or server client identity")
        seen = int(row["LastSeenAt"]) / 1_000_000
        _require(-30 < time.time() - seen < 120, "stale client check-in")
        directory = case / "runtime" / "velociraptor" / "mappings" / hostname
        system = case / "systems" / hostname
        record = json.loads(_read(system / "system.json"))
        note = _read(system / "mapping.md").decode()
        org_id = state["server"]["org_id"]
        _require(record["hostname"].casefold() == hostname.casefold()
                 and isinstance(record["velociraptor_client_ids"], list)
                 and client_id in record["velociraptor_client_ids"], "case or client binding")
        started = _running(directory)
        launcher, runtime_hash = _runtime(directory, started)
        image, image_hash, size, verified_at_us = _source(directory, launcher, started)
        _review(note, client_id, image, image_hash, size)
        _check_identity(state, hostname, client_id, launcher)
        _check_remap(directory, hostname)
        mounts = _probe(directory, hostname, size, seen, started, note)
        return {"hostname": hostname, "client_id": client_id, "server_fingerprint": state["server"]["fingerprint"],
                "org_id": org_id, "image_sha256": image_hash, "runtime_sha256": runtime_hash,
                "source_verified_at_us": verified_at_us, "mounts": mounts, "accessors": ["file", "auto"]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, yaml.YAMLError,
            plistlib.InvalidFileException, subprocess.SubprocessError):
        # Parser exceptions may contain raw credential values. Do not chain them.
        raise RuntimeError("Cannot verify the Linux disk VM. Check mapping files, identity and service health.") from None
