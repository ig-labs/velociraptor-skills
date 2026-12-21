# Server-hosted offline mapping

Start accepts optional --hostname for the mapped client. Supplying a DNS hostname creates a separate stable mapping identity, allowing the same archive to be mapped under its original machine name.

Use the existing case connection and the exact server-side evidence path. Verify `vraptor mapped server start --help` with the intended runtime first. During development, use the feature checkout’s `./vraptor` launcher explicitly. Read the prerequisites below before first use.

1. Run `vraptor mapped server start --help` for the connection and server-path options. Start the mapping with the case ID, case root and absolute ZIP path. Record the returned mapping ID. Use `--wait SECONDS` on start or status to poll through staging and enrollment over fresh SSH connections. A timeout returns the last observed state and receipt path.
2. Inspect the mapping over a fresh connection using the same case and mapping ID. Confirm the source SHA-256, mapped client ID, supervisor health and advancing LastSeen. LastSeen describes the mapped client. The collection represents the acquired offline files.
3. After an interrupted start, check status before retrying. Keep an unreachable host or incomplete enrollment open in the handoff.
4. On request, stop the selected mapping and verify its stopped state using status. Retain the case receipt and the source archive.

```sh
vraptor mapped server start --id ir1234 --case-root ~/cases \
  --evidence /data/offline/Collection-workstation.zip \
  --api-client /secure/api.yaml --client-config /secure/client.yaml \
  --vraptor-bin /opt/vraptor/bin/vraptor --velociraptor-bin /usr/local/bin/velociraptor --wait 300

# Use the mapping ID returned by start.
vraptor mapped server status --id ir1234 --case-root ~/cases --mapping-id "$mapping_id"
vraptor mapped server stop --id ir1234 --case-root ~/cases --mapping-id "$mapping_id"
```

## Server prerequisites

Use an existing Linux systemd host with trusted noninteractive root SSH access and a system service manager. Provide absolute server paths for the installed vraptor virtual environment launcher, Velociraptor binary and matching protected API and endpoint YAML files. The server API YAML must match the credential digest saved in the case. Keep credentials in the configured protected locations. The local case connection identifies the engagement.

The source must be a supported Windows KapeFiles collection ZIP. Allow space on the workspace filesystem for temporary reads, the generated remap and client state. The mapper reads collection members directly from the ZIP. The [ZIP mapping reference](kapefiles-zip.md) describes archive validation and mapping coverage.

The service manager owns the mapping across SSH logouts. Its systemd unit must set `HOME` explicitly because the mapper shell resolves it under `set -u`, even when `--workspace` is supplied. When a credential YAML belongs to a different server account, the root-owned helper stages a digest-verified mode-`0600` copy inside the private mapping state. Canonical connection validation runs before service launch. Receipts retain both the requested paths and effective service paths. Reboot recovery is outside this workflow. For acceptance testing, disconnect during startup, reconnect, verify client identity and a known collected file, repeat start, then stop twice and restart the same mapping. Verify the frontend and any other active mappings still answer.

## Deploy the release wheel

From the intended release revision, change to the package directory containing `pyproject.toml`. Use a build environment with pip, wheel and the declared setuptools version. Stage only the package sources:

```sh
wheel_stage=$(mktemp -d)
mkdir -p "$wheel_stage/src/vraptor" "$wheel_stage/dist"
cp pyproject.toml "$wheel_stage/"
rsync -r --exclude '._*' --exclude '.DS_Store' --exclude '__pycache__' --exclude '*.pyc' \
  src/vraptor/ "$wheel_stage/src/vraptor/"
python3 -m pip wheel --no-deps --no-build-isolation --wheel-dir "$wheel_stage/dist" "$wheel_stage"
python3 - "$wheel_stage/dist" <<'VERIFY'
import hashlib, sys, zipfile
from pathlib import Path
wheel, = Path(sys.argv[1]).glob("*.whl")
with zipfile.ZipFile(wheel) as archive:
    names = archive.namelist()
    for name in ("vraptor/server_mapping.py", "vraptor/server_mapping_host.py"):
        archive.getinfo(name)
    for name in names:
        if any(part.startswith("._") or part in {".DS_Store", "__pycache__", "build"}
               for part in Path(name).parts) or name.endswith(".pyc"):
            raise SystemExit(f"Unexpected wheel member: {name}")
print(hashlib.sha256(wheel.read_bytes()).hexdigest(), wheel)
VERIFY
```

Transfer that wheel through the established SSH connection. Set `wheel_file` to its server-side path and `wheel_sha256` to the digest printed on the workstation. Install the same verified wheel into dedicated Python 3.11+ virtual environments on both systems. For a new server environment:

```sh
printf '%s  %s\n' "$wheel_sha256" "$wheel_file" | sha256sum --check - &&
  python3 -m venv /opt/vraptor &&
  /opt/vraptor/bin/python -m pip install "$wheel_file"
/opt/vraptor/bin/python - "$wheel_file" <<'VERIFY'
import sys, sysconfig, zipfile
from pathlib import Path
with zipfile.ZipFile(sys.argv[1]) as archive:
    for name in ("vraptor/server_mapping.py", "vraptor/server_mapping_host.py"):
        installed = Path(sysconfig.get_path("purelib")) / name
        if installed.read_bytes() != archive.read(name):
            raise SystemExit(f"Installed module differs: {name}")
VERIFY
/opt/vraptor/bin/vraptor mapped server start --help
```

For an existing deployment, install into a separate versioned environment, then pass its absolute launcher path to new mappings. Supply dependencies from the approved package index or wheelhouse for that server. Keep environments used by running mappings available.

## Stage credentials

Select the protected server-side API YAML corresponding to the case's workstation API YAML and the endpoint client YAML for the same server and organisation. Compare the SHA-256 of the exact API files at each end. Use private directories and files with access limited to the owner, outside the evidence tree. The start command accepts **server paths** for both credential options. It passes the expected digest and organisation to the server and submits neither credential's contents over the operation channel.
