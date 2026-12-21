"""A4 binary upload recovery through the installed operator CLI and a real gRPC transport.

The installed ``vraptor`` console script runs in a subprocess with a real API
client file. It reaches a local TLS gRPC server that serves synthetic upload
metadata, inventory and bytes. Nothing inside the CLI process is patched.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import subprocess
import sys
import threading
import uuid
from concurrent import futures
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

grpc = pytest.importorskip("grpc")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from pyvelociraptor import api_pb2, api_pb2_grpc  # noqa: E402

import vraptor  # noqa: E402
from vraptor import readiness_state  # noqa: E402

CASE = "synthetic-uploads"
CLIENT = "C.0123"
FLOW = "F.EXAMPLE"
ARTIFACT = "Linux.Search.FileFinder"
TOKEN = f"xoxp-{uuid.uuid4().hex}"
PASSWORD = "fixture-password-value"
VQL_SECRET = "fixture-vql-secret-value"


def _pem(obj) -> str:
    return obj.public_bytes(serialization.Encoding.PEM).decode()


def _key_pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ).decode()


def _certificate(subject, issuer, public_key, signing_key, *, ca=False, san=None):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return builder.sign(signing_key, hashes.SHA256())


class UploadServer(api_pb2_grpc.APIServicer):
    """Synthetic Velociraptor API: metadata, upload inventory and raw buffers."""

    def __init__(self, contents: dict[str, bytes], leaked: list[str]):
        self.contents = contents
        self.bad_payloads: dict[str, bytes] = {}
        self.reads: list[str] = []
        self.leaked = leaked
        self.metadata = [
            dict(Path=path, Size=len(data), SHA256=hashlib.sha256(data).hexdigest())
            for path, data in contents.items()
        ]
        self.metadata.append(dict(Path="/parent", Size=0, Directory=True))
        self.inventory = [
            dict(Path=path, Size=len(data), Type="", Components=[
                "clients", CLIENT, "collections", FLOW, "uploads", "file", path[1:],
            ])
            for path, data in contents.items()
        ]
        self.lock = threading.Lock()

    def Query(self, request, context):  # noqa: N802 - gRPC method name
        env = {item.key: item.value for item in request.env}
        assert env == dict(ClientId=CLIENT, FlowId=FLOW, ArtifactName=ARTIFACT)
        vql = request.Query[0].VQL
        assert "LIMIT " in vql and "read_file" not in vql
        rows = self.metadata if "FROM source(" in vql else self.inventory
        # Routine server diagnostics that carry credential-shaped values.
        yield api_pb2.VQLResponse(log="\n".join(self.leaked))
        yield api_pb2.VQLResponse(Response=json.dumps(rows), total_rows=len(rows))

    def VFSGetBuffer(self, request, context):  # noqa: N802 - gRPC method name
        components = list(request.components)
        assert components[:5] == ["clients", CLIENT, "collections", FLOW, "uploads"]
        assert request.org_id == "root"
        path = "/" + components[-1]
        with self.lock:
            self.reads.append(path)
        data = self.bad_payloads.get(path, self.contents[path])
        return api_pb2.VFSFileBuffer(data=data[request.offset:request.offset + request.length])


@pytest.fixture
def operator(tmp_path):
    executable = Path(sys.executable).with_name("vraptor")
    if not executable.is_file():
        pytest.skip("installed vraptor console script is unavailable")

    ca_key, server_key, client_key = (rsa.generate_private_key(65537, 2048) for _ in range(3))
    ca = _certificate("Fixture CA", "Fixture CA", ca_key.public_key(), ca_key, ca=True)
    server_cert = _certificate(
        "VelociraptorServer", "Fixture CA", server_key.public_key(), ca_key, san="VelociraptorServer",
    )
    client_cert = _certificate("analyst", "Fixture CA", client_key.public_key(), ca_key)

    inputs = {f"/entry{i}.txt": f"fixture text {i}".encode() for i in range(77)}
    inputs["/dump.gz"] = gzip.compress(random.Random(0).randbytes(3 * 1024 * 1024))
    client_key_pem = _key_pem(client_key)
    key_line = next(line for line in client_key_pem.splitlines() if not line.startswith("-----"))
    leaked = [
        f"Authorization: Bearer {TOKEN}",
        f"password={PASSWORD}",
        f"client_private_key: {key_line}",
        client_key_pem.splitlines()[0],
        key_line,
        client_key_pem.splitlines()[-1],
        f"env VELOCIRAPTOR_API_TOKEN={VQL_SECRET}",
    ]
    servicer = UploadServer(inputs, leaked)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    api_pb2_grpc.add_APIServicer_to_server(servicer, server)
    credentials = grpc.ssl_server_credentials(
        [(_key_pem(server_key).encode(), _pem(server_cert).encode())],
        root_certificates=_pem(ca).encode(), require_client_auth=True,
    )
    port = server.add_secure_port("127.0.0.1:0", credentials)
    server.start()

    api_file = tmp_path / "fixture_api_client.yaml"
    api_file.write_text(yaml.safe_dump({
        "name": "analyst",
        "api_connection_string": f"127.0.0.1:{port}",
        "ca_certificate": _pem(ca),
        "client_private_key": client_key_pem,
        "client_cert": _pem(client_cert),
    }))
    api_file.chmod(0o600)
    case_root = tmp_path / "cases"
    readiness_state.publish(
        readiness_state.state_path(case_root, CASE),
        readiness_state.build_state(
            engagement_id=CASE, engagement_id_source="explicit", server_profile="fixture",
            mode="live_remote", source_skill="velociraptor-live-api-client", api_client_path=api_file,
            verification={
                "server_reachable": True, "target_visible": True, "scope_type": "site",
                "api_user_provisioning": {
                    "status": "verified", "api_user": "analyst", "roles": ["api", "investigator"],
                    "role_profile": "investigation",
                    "effective_permissions": ["ANY_QUERY", "READ_RESULTS", "COLLECT_CLIENT", "START_HUNT"],
                },
            },
            next_step_hint="collect",
        ),
    )
    paths_file = tmp_path / "paths.json"
    paths_file.write_text(json.dumps(list(inputs)))
    # Run this checkout's package through the installed entry point, even when
    # the virtual environment's editable install points at another checkout.
    source_root = str(Path(vraptor.__file__).resolve().parents[1])
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(filter(None, [source_root, os.environ.get("PYTHONPATH")])),
        "GRPC_VERBOSITY": "ERROR",
        "XDG_STATE_HOME": str(tmp_path / "state"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "VELOCIRAPTOR_API_TOKEN": VQL_SECRET,
        "SLACK_USER_TOKEN": TOKEN,
    }
    secrets = [TOKEN, PASSWORD, VQL_SECRET, key_line, client_key_pem, _key_pem(server_key)]

    def run(*argv):
        return subprocess.run(
            [str(executable), *argv], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120,
        )

    def export(*extra):
        result = run(
            "export", "uploads", "--id", CASE, "--case-root", str(case_root), "--api-client", str(api_file),
            "--client-id", CLIENT, "--flow-id", FLOW, "--artifact", ARTIFACT,
            "--paths-file", str(paths_file), "--output-dir", str(tmp_path / "out"), *extra,
        )
        summary = json.loads(result.stdout) if result.stdout.strip() else {}
        receipt = Path(summary["receipt"]) if summary.get("receipt") else None
        return result, receipt, json.loads(receipt.read_text()) if receipt else {}

    yield dict(
        export=export, run=run, servicer=servicer, inputs=inputs, secrets=secrets,
        case_root=case_root, tmp_path=tmp_path, api_file=api_file, paths_file=paths_file,
    )
    server.stop(None)


def _assert_no_secrets(texts, secrets):
    for name, text in texts.items():
        for secret in secrets:
            assert secret not in text, f"credential material leaked into {name}"


def test_operator_cli_recovers_corrupt_gzip_over_binary_transport(operator):
    servicer, inputs = operator["servicer"], operator["inputs"]
    seen = {}

    result, _, report = operator["export"]("--inventory-only")
    assert result.returncode == 0, result.stderr
    assert not servicer.reads
    assert report["summary"]["metadata_rows"] == 79
    assert report["summary"]["selected"] == report["summary"]["present"] == 78
    seen["inventory stdout"], seen["inventory stderr"] = result.stdout, result.stderr

    # A prior text transfer corrupted the gzip; the server now serves damaged bytes too.
    servicer.bad_payloads["/dump.gz"] = bytes(len(inputs["/dump.gz"]))
    prior = operator["tmp_path"] / "text-transfer.json"
    prior.write_text('{"status":"text_transfer_hash_failure"}')
    result, failed_path, failed = operator["export"]("--prior-receipt", str(prior))
    assert result.returncode == 2
    assert failed["summary"]["statuses"] == {"hash_mismatch": 1, "verified": 77}
    assert failed["parents"][-1]["sha256"] == hashlib.sha256(prior.read_bytes()).hexdigest()
    failed_digest = hashlib.sha256(failed_path.read_bytes()).hexdigest()
    seen["failed stdout"], seen["failed stderr"] = result.stdout, result.stderr

    servicer.bad_payloads.clear()
    servicer.reads.clear()
    result, receipt, recovered = operator["export"]()
    assert result.returncode == 0, result.stderr
    assert set(servicer.reads) == {"/dump.gz"} and len(servicer.reads) > 3
    assert recovered["parents"] == [{"file": failed_path.name, "sha256": failed_digest}]
    assert hashlib.sha256(failed_path.read_bytes()).hexdigest() == failed_digest
    summary = recovered["summary"]
    assert (summary["selected"], summary["present"], summary["verified"], summary["reviewed"]) == (78, 78, 78, 0)
    item = next(entry for entry in recovered["files"] if entry["source_path"] == "/dump.gz")
    assert item["gzip_valid"] is True
    blob = receipt.parent / item["blob"]
    assert blob.read_bytes() == inputs["/dump.gz"]
    assert hashlib.sha256(blob.read_bytes()).hexdigest() == item["source_sha256"]
    seen["recovered stdout"], seen["recovered stderr"] = result.stdout, result.stderr
    seen.update({f"receipt {p.name}": p.read_text() for p in receipt.parent.glob("*.json")})

    # Routine diagnostics: retained operation logs and the read-only log commands.
    logs = list((operator["case_root"] / CASE / "logs").glob("*"))
    assert logs, "operator CLI did not retain an operation log"
    log_text = "\n".join(path.read_text(errors="replace") for path in logs if path.is_file())
    assert "upload" in log_text.lower()
    assert "<redacted>" in log_text, "credential-bearing server diagnostics were not redacted"
    seen["operation logs"] = log_text
    for command in (("logs", "status", "--id", CASE), ("logs", "show", "--id", CASE)):
        output = operator["run"](*command, "--case-root", str(operator["case_root"]))
        assert output.returncode == 0, output.stderr
        seen[" ".join(command)] = output.stdout + output.stderr
    _assert_no_secrets(seen, operator["secrets"])


def test_documented_filename_inventory_command_runs_through_operator_cli(operator):
    """A5: the skill's filename-to-upload-inventory command works as written."""
    import re
    import shlex

    reference = Path(__file__).resolve().parents[1] / (
        "skills/velociraptor-collection/references/export-and-state.md"
    )
    section = reference.read_text().split("## Review uploaded files", 1)[1]
    command = re.search(r"```bash\n(.*?)```", section, re.S).group(1).replace("\\\n", " ")
    argv = shlex.split(command)
    assert argv[:3] == ["vraptor", "export", "uploads"] and "--inventory-only" in argv
    placeholders = {
        "CASE": CASE, "CLIENT": CLIENT, "FLOW": FLOW, "ARTIFACT": ARTIFACT,
        "paths.json": str(operator["paths_file"]), "DIR": str(operator["tmp_path"] / "documented"),
    }
    argv = [placeholders.get(arg, arg) for arg in argv[1:]]
    result = operator["run"](
        *argv, "--case-root", str(operator["case_root"]), "--api-client", str(operator["api_file"]),
    )
    assert result.returncode == 0, result.stderr
    receipt = json.loads(Path(json.loads(result.stdout)["receipt"]).read_text())
    assert receipt["inventory_only"] is True
    assert receipt["summary"]["selected"] == receipt["summary"]["present"] == 78
    assert not operator["servicer"].reads, "inventory inspection must not retrieve file content"
