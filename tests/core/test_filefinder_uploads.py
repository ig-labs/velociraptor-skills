import gzip
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from vraptor import cli
from vraptor.collect import uploads


def test_native_linux_filefinder_does_not_require_isdir():
    binary = shutil.which("velociraptor")
    if not binary:
        pytest.skip("Optional offline Velociraptor CLI is not on PATH")
    fields = uploads.METADATA.partition("FROM source(")[0]
    rows = [
        dict(OSPath="/fixture", Mode=0x8001ed), dict(OSPath="/folder", Mode=0x800001ed),
        dict(OSPath="/text", Mode="drwxr-xr-x"), dict(OSPath="/explicit", Mode="", IsDir=True),
    ]
    data = json.dumps([dict(row, Size=1, Hash=None, Upload={"sha256": "a" * 64}) for row in rows])
    query = fields + f"FROM foreach(row=parse_json_array(data='{data}'))"
    result = subprocess.run([binary, "query", "--format=jsonl", query], check=True,
                            capture_output=True, text=True, timeout=15)
    assert "not found" not in result.stderr.lower()
    parsed = [json.loads(line) for line in result.stdout.splitlines()]
    assert [row["Directory"] for row in parsed] == [False, True, True, True]
    assert parsed[0]["UploadHash"] == "a" * 64


class FixtureAPI:
    org_id = "root"
    server_identity = "fixture-server"

    def __init__(self, contents):
        self.contents = contents
        self.bad_payloads = {}
        self.reads = []
        self.metadata = []
        self.inventory = []
        for path, data in contents.items():
            self.metadata.append(dict(Path=path, Size=len(data), SHA256=hashlib.sha256(data).hexdigest()))
            self.inventory.append(dict(Path=path, Size=len(data), Type="", Components=[
                "clients", "C.0123", "collections", "F.EXAMPLE", "uploads", "file", path[1:]
            ]))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def query(self, vql, env, **kwargs):
        assert env == dict(ClientId="C.0123", FlowId="F.EXAMPLE", ArtifactName="Linux.Search.FileFinder")
        assert "LIMIT " in vql and "read_file" not in vql and "SELECT *" not in vql
        return self.metadata if "FROM source(" in vql else self.inventory

    def read_file_buffer(self, components, offset, length):
        assert components[:5] == ["clients", "C.0123", "collections", "F.EXAMPLE", "uploads"]
        path = "/" + components[-1]
        self.reads.append(path)
        data = self.bad_payloads.get(path, self.contents[path])
        return data[offset:offset + length]


@pytest.fixture
def invoke(tmp_path, monkeypatch, capsys):
    def run(api, paths, *extra):
        targets = tmp_path / "paths.json"
        targets.write_text(json.dumps(paths))
        monkeypatch.setattr(uploads.context, "resolve", lambda **kw: SimpleNamespace(api_client=Path("offline"), case_root=tmp_path, engagement_id="test"))
        monkeypatch.setattr(uploads, "VeloApiClient", lambda *args, **kw: api)
        code = cli.main(["export", "uploads", "--id", "test", "--client-id", "C.0123",
                         "--flow-id", "F.EXAMPLE", "--artifact", "Linux.Search.FileFinder",
                         "--paths-file", str(targets), "--output-dir", str(tmp_path / "out"), *extra])
        output = capsys.readouterr()
        assert "super-secret" not in output.out + output.err
        receipt_path = Path(json.loads(output.out)["receipt"])
        return code, receipt_path, json.loads(receipt_path.read_text())
    return run


def test_inventory_binary_retry_reuse_and_receipts(tmp_path, invoke):
    inputs = {f"/entry{i}.txt": f"super-secret{i}".encode() for i in range(77)}
    inputs["/dump.gz"] = gzip.compress(random.Random(0).randbytes(3 * 1024 * 1024))
    api = FixtureAPI(inputs)
    api.metadata.append(dict(Path="/parent", Size=0, Directory=True))
    paths = list(inputs)
    code, _, report = invoke(api, paths, "--inventory-only")
    assert code == 0 and not api.reads
    assert report["summary"]["metadata_rows"] == 79
    assert report["summary"]["selected"] == report["summary"]["present"] == 78
    assert report["metadata_exceptions"] == [dict(source_path="/parent", rows=1, directory_rows=1)]
    api.bad_payloads["/dump.gz"] = bytes(len(inputs["/dump.gz"]))
    prior = tmp_path / "text-transfer.json"
    prior.write_text('{"status":"text_transfer_hash_failure"}')
    code, failed_path, failed = invoke(api, paths, "--prior-receipt", str(prior))
    assert code == 2 and failed["summary"]["statuses"] == {"hash_mismatch": 1, "verified": 77}
    assert failed["parents"][-1]["sha256"] == hashlib.sha256(prior.read_bytes()).hexdigest()
    failed_digest = hashlib.sha256(failed_path.read_bytes()).hexdigest()
    api.bad_payloads.clear()
    api.reads.clear()
    code, path, recovered = invoke(api, paths)
    assert code == 0 and set(api.reads) == {"/dump.gz"} and len(api.reads) > 3
    assert recovered["parents"] == [{"file": failed_path.name, "sha256": failed_digest}]
    assert hashlib.sha256(failed_path.read_bytes()).hexdigest() == failed_digest
    assert recovered["summary"]["verified"] == 78 and recovered["summary"]["reviewed"] == 0
    item = recovered["files"][-1]
    assert item["gzip_valid"] and (path.parent / item["blob"]).read_bytes() == inputs["/dump.gz"]
    assert not path.stat().st_mode & 0o077
    assert "super-secret" not in path.read_text()


def test_rejects_ambiguous_or_unbound_uploads(invoke):
    api = FixtureAPI({"/a": b"1", "/b": b"2", "/c": b"3", "/d": b"4", "/e": b"5"})
    api.inventory[0]["Components"][1] = "C.deadbeef"
    api.metadata[1]["UploadHash"] = "f" * 64
    api.inventory[2]["Size"] = 4
    api.inventory[3]["Type"] = "idx"
    api.inventory[4]["Components"][-1] = ".."
    code, _, report = invoke(api, list(api.contents))
    assert code == 2 and not api.reads
    assert report["summary"]["statuses"] == {"ambiguous_upload_identity": 2, "missing_upload": 1,
                                              "invalid_or_conflicting_hashes": 1, "invalid_or_conflicting_sizes": 1}


def test_verified_blob_revalidated_on_retry(invoke):
    api = FixtureAPI({"/a": b"one", "/b": b"two"})
    code, path, report = invoke(api, list(api.contents))
    old = path.parent / report["files"][0]["blob"]
    old.write_bytes(b"bad")
    api.reads.clear()
    code, path, report = invoke(api, list(api.contents))
    assert code == 0 and set(api.reads) == {"/a"}
    assert old.read_bytes() == b"bad" and report["files"][0]["blob"] != old.name


def test_nonroot_query_binding_and_invalid_data(monkeypatch):
    import base64
    components = ["clients", "C.0123", "collections", "F.EXAMPLE", "uploads", "file", "a.json"]
    data = b"\x80\xff\x00"
    returned = {"Components": components, "Encoded": base64.b64encode(data).decode()}
    def query(statement, env, **kwargs):
        assert "uploads(client_id=ClientId, flow_id=FlowId)" in statement
        assert "base64encode(string=read_file(" in statement
        assert "parse_json_array(data=ReadComponents)" in statement
        assert env["ReadOffset"] == "27" and env["ReadLength"] == "3"
        assert env["ClientId"] == components[1] and env["FlowId"] == components[3]
        assert json.loads(env["ReadComponents"]) == components
        return [returned]
    api = SimpleNamespace(org_id="O.EXAMPLE", query=query)
    assert uploads._read_buffer(api, components, 27, 3) == data
    returned["Components"] = ["elsewhere"]
    with pytest.raises(ValueError, match="binding"):
        uploads._read_buffer(api, components, 27, 3)
    returned.update(Components=components, Encoded="...")
    with pytest.raises(ValueError):
        uploads._read_buffer(api, components, 27, 3)


def test_root_rpc_receives_exact_native_path_and_org():
    from vraptor.api import VeloApiClient
    client = VeloApiClient(Path("unused"), org_id="root", query_timeout_seconds=4)
    components = ["clients", "C.0123", "collections", "F.EXAMPLE", "uploads", "file", "a.idx"]
    def rpc(request, timeout):
        assert list(request.components) == components
        assert request.org_id == "root" and request.client_id == ""
        assert request.offset == 42 and request.length == 2 and timeout == 4
        return SimpleNamespace(data=b"\0\xff")
    client._stub = SimpleNamespace(VFSGetBuffer=rpc)
    assert uploads._read_buffer(client, components, 42, 2) == b"\0\xff"


def test_verify_source_bytes_even_when_archive_itself_is_invalid(invoke):
    api = FixtureAPI({"/damaged.gz": b"source bytes do not form a gzip stream"})
    code, receipt, report = invoke(api, list(api.contents))
    assert code == 0 and report["summary"]["verified"] == 1 and report["summary"]["invalid_gzip"] == 1
    item = report["files"][0]
    assert item["gzip_valid"] is False and (receipt.parent / item["blob"]).read_bytes() == api.contents["/damaged.gz"]


@pytest.mark.parametrize("org", ["root", "O.EXAMPLE"])
def test_sparse_upload_compact_digest_is_separate_from_source_digest(invoke, org):
    import base64

    contents = {"/sparse": b"A\0\0\0B"}
    api = FixtureAPI(contents)
    api.org_id = org
    query_inventory = api.query
    def query(statement, env, **kwargs):
        if kwargs["query_name"] != "org_flow_upload_buffer":
            return query_inventory(statement, env, **kwargs)
        components = json.loads(env["ReadComponents"])
        offset, length = int(env["ReadOffset"]), int(env["ReadLength"])
        assert statement.count("accessor='fs_sparse'") == 2
        block = contents["/sparse"][offset:offset + length]
        return [{"Components": components, "Encoded": base64.b64encode(block).decode()}]
    api.query = query
    compact_hash = hashlib.sha256(b"AB").hexdigest()
    api.metadata[0]["UploadHash"] = compact_hash
    api.inventory[0]["StoredSize"] = 2
    api.inventory.append(dict(api.inventory[0], Type="idx", Path="/sparse.idx"))
    code, _, report = invoke(api, list(contents), "--org-id", org)
    assert code == 0
    item = report["files"][0]
    assert item["status"] == "verified" and item["upload_sha256"] == compact_hash
    assert item["source_sha256"] == hashlib.sha256(contents["/sparse"]).hexdigest()

    del api.metadata[0]["SHA256"]
    code, _, report = invoke(api, list(contents), "--org-id", org)
    assert code == 2 and report["summary"]["verified"] == 0
    assert report["files"][0]["status"] == "size_only"
    assert report["files"][0]["source_sha256"] is None


def test_wrong_scope_does_not_count_as_present_and_empty_gzip_is_invalid(invoke):
    api = FixtureAPI({"/other": b"", "/empty.gz": b""})
    api.inventory[0]["Components"][3] = "F.OTHER"
    code, _, report = invoke(api, ["/other", "/empty.gz"])
    assert code == 2 and report["summary"]["present"] == 1
    assert report["files"][0]["status"] == "ambiguous_upload_identity"
    assert report["files"][1]["status"] == "verified"
    assert report["files"][1]["gzip_valid"] is False


def test_retry_reuses_verified_file_after_batch_interruption(invoke):
    api = FixtureAPI({"/first": b"one", "/second": b"another private fixture"})
    read = api.read_file_buffer

    def interrupt_second(components, offset, length):
        if components[-1] == "second":
            raise KeyboardInterrupt
        return read(components, offset, length)

    api.read_file_buffer = interrupt_second
    with pytest.raises(KeyboardInterrupt):
        invoke(api, list(api.contents))
    api.read_file_buffer = read
    api.reads.clear()
    code, _, report = invoke(api, list(api.contents))
    assert code == 0 and report["summary"]["verified"] == 2
    assert set(api.reads) == {"/second"} and report["files"][0]["reused"]
