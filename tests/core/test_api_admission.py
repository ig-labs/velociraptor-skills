"""No network. Real workstation locks shared between isolated CLI processes."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import grpc
import pytest

from vraptor import api, api_admission as gate, settings
from vraptor.analyze import flow_runtime
from vraptor.logging import operations


@pytest.fixture(autouse=True)
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.delenv("VELO_API_BULK_READERS", raising=False)
    monkeypatch.setattr(gate, "_POLL_SECONDS", 0.01)


def test_resolve_bulk_reader_limit(tmp_path):
    assert api.bulk_reader_limit() == 1
    path = tmp_path / "config.toml"
    path.write_text("schema_version = 1\n[api]\nbulk_readers = 3\n")
    for additional, expected in [({}, 3), ({"VELO_API_BULK_READERS": "2"}, 2)]:
        snapshot = settings.resolve(config_file=path, repo_root=tmp_path,
                                    process_environment={"HOME": str(tmp_path), **additional})
        with settings.activate(snapshot):
            assert api.VeloApiClient(tmp_path / "unused").bulk_readers == expected
    for invalid in (0, -1, True, 9, "2"):
        with pytest.raises(ValueError, match="api.bulk_readers"):
            settings.validate({"schema_version": 1, "api": {"bulk_readers": invalid}})


def _client(query):
    client = api.VeloApiClient(Path("unused"))
    client.server_identity = "test-server"
    client._channel = object()
    client._stub = SimpleNamespace(Query=query)
    return client


def _rows(number):
    return SimpleNamespace(Response=json.dumps([{"value": number}]), log="", part=number)


def test_process_crash_releases_lease_and_status_never_waits(tmp_path):
    acquired = tmp_path / "acquired"
    code = """
import sys, time
from pathlib import Path
from vraptor.api_admission import admit
with admit("test-server", "one", 1):
    Path(sys.argv[1]).touch()
    time.sleep(60)
"""
    env = dict(os.environ, PYTHONPATH=str(Path(api.__file__).parents[1]))
    with subprocess.Popen([sys.executable, "-c", code, str(acquired)], env=env) as owner:
        try:
            deadline = time.monotonic() + 10
            while not acquired.exists():
                assert time.monotonic() < deadline and owner.poll() is None
                time.sleep(0.02)
            client = _client(lambda *_a, **_kw: [_rows(1)])
            with pytest.raises(TimeoutError, match="admission"):
                client.query("SELECT * FROM foreach(query={SELECT * FROM source()})",
                             query_name="discovery", timeout=0.05)
            assert client.query("SELECT * FROM hunt_flows()") == [{"value": 1}]
            with gate.admit("other-server", "one", 1, timeout=0.2):
                pass
        finally:
            owner.kill()
    assert client.query("SELECT * FROM hunt_results()", timeout=0.5) == [{"value": 1}]
    assert not list(tmp_path.rglob("*.lease"))


def test_nested_status_and_closed_iterator(tmp_path):
    client = _client(lambda *_a, **_kw: [_rows(1), _rows(2)])
    stream = client.query_batches("SELECT * FROM hunt_results()")
    assert next(stream) == [{"value": 1}]
    assert client.query("SELECT * FROM hunts()")[0] == {"value": 1}
    with pytest.raises(RuntimeError, match="active bulk result stream"):
        client.query("SELECT * FROM flow_results()")
    stream.close()
    assert not list(tmp_path.rglob("*.lease"))
    assert len(client.query("SELECT * FROM flow_results()")) == 2


def test_org_fairness_and_fifo():
    order = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        def read(org, index, event):
            with gate.admit("server", org, 1, waiting=event.set, timeout=4):
                order.append(index)

        with gate.admit("server", "primary", 1):
            workers = []
            for i, org in enumerate(["a", "a", "b", "a"]):
                event = threading.Event()
                workers.append(pool.submit(read, org, i, event))
                assert event.wait(timeout=2)
        for worker in workers:
            worker.result(timeout=4)
    assert order == [0, 2, 1, 3]


class Unavailable(grpc.RpcError):
    def code(self):
        return grpc.StatusCode.UNAVAILABLE

    def details(self):
        return "connection reset"


@pytest.mark.parametrize("progress", [False, True], ids=["silent", "log_only"])
def test_zero_row_deadline_pauses_bulk_until_recovery_budget_expires(monkeypatch, progress):
    class Deadline(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.DEADLINE_EXCEEDED

    attempts = []

    def silent(request, timeout):
        attempts.append(timeout)
        if progress:
            yield SimpleNamespace(Response="", log="Starting query execution.", part=0)
        raise Deadline()

    monkeypatch.setattr(gate, "_RECOVERY_WAIT_SECONDS", 0.02)
    client = _client(silent)
    client.query_timeout_seconds = 7
    with pytest.raises(Deadline):
        client.query("SELECT * FROM source()", timeout=20)
    with pytest.raises(TimeoutError, match="recovery budget"):
        client.query("SELECT * FROM source()")
    assert len(attempts) == 1 and 6 < attempts[0] <= 7
    client._stub.Query = lambda *_a, **_kw: [_rows(1)]
    assert client.query("SELECT * FROM hunt_flows()") == [{"value": 1}]
    assert gate._state(gate._directory("test-server"))["failures"] == 1


def test_outage_has_one_owner_and_cap_recovers_gradually(tmp_path):
    log = tmp_path / "progress.log"

    def drop(*_a, **_kw):
        yield _rows(1)
        raise Unavailable()

    client = _client(drop)
    client.bulk_readers = 3
    with operations.OperationLogger("query", options=operations.LogOptions(level="debug", explicit_path=log)):
        stream = client.query_batches("SELECT * FROM hunt_results()")
        assert next(stream) == [{"value": 1}]
        with pytest.raises(Unavailable):
            next(stream)
        assert flow_runtime.reconnect_query_client(client)
        with pytest.raises(TimeoutError):
            client.query("SELECT * FROM hunt_results()", timeout=0.03)
        directory = gate._directory("test-server")
        state = gate._state(directory)
        assert state["capacity"] == 1
        # Advance past the randomized cooldown without a wall-clock race.
        gate.write_json_atomic(directory / "health.json", {**state, "after": 0})
        entered = threading.Barrier(2)
        proceed = threading.Event()

        def probe(*_a, **_kw):
            entered.wait(timeout=3)
            assert proceed.wait(timeout=3)
            yield _rows(2)

        client._stub.Query = probe
        with ThreadPoolExecutor(max_workers=2) as pool:
            future = pool.submit(client.query, "SELECT * FROM source()")
            entered.wait(timeout=3)
            with pytest.raises(TimeoutError, match="admission"):
                client.query("SELECT * FROM hunt_results()", timeout=0.05)
            proceed.set()
            assert future.result() == [{"value": 2}]
        assert gate._state(directory)["capacity"] == 2
        client._stub.Query = lambda *_a, **_kw: [_rows(3)]
        assert client.query("SELECT * FROM source()") == [{"value": 3}]
        assert not gate._state(directory).get("capacity")
    trace = log.read_text()
    assert trace.count("Checking recovery with one") == 1
    assert "api_queue_ms=" in trace and "max_response_wait_ms=" in trace and "grpc_code=UNAVAILABLE" in trace
    assert "connection reset" not in trace and "SELECT" not in trace


@pytest.mark.parametrize("exact", [True, False])
@pytest.mark.parametrize("replayed", [[1, 2, 3, 4], [1, 9, 3, 4], [1]])
def test_smaller_transport_checks_every_delivered_row(tmp_path, replayed, exact):
    attempts = []

    def query(request, **kwargs):
        attempts.append(request.max_row)
        if len(attempts) == 1:
            for i in (1, 2, 3):
                yield _rows(i)
            raise grpc.RpcError("received message larger than max")
        for number in replayed:
            yield _rows(number)

    client = _client(query)
    if exact:
        source = flow_runtime.aggregate_hunt_source(org_id="one", hunt_id="H.test", artifact="a", watermark="now")
        results = flow_runtime.iter_flow_segments(client, [source], segment_rows=2)
    else:
        results = flow_runtime.iter_hunt_result_segments(
            client, org_id="one", hunt_id="H.test", artifacts=["a"], cutoff="now", segment_rows=2,
        )
    assert next(results).rows == [{"value": 1}, {"value": 2}]
    if replayed == [1, 2, 3, 4]:
        assert [segment.rows for segment in results] == [[{"value": 3}, {"value": 4}]]
    else:
        with pytest.raises(RuntimeError, match="Result prefix (changed|shrank)"):
            list(results)
    assert len(attempts) == 2 and attempts[0] > attempts[1]
    assert not list(tmp_path.rglob("health.json"))


def test_never_replay_partial_response_for_org_alias():
    calls = []

    def query(request):
        calls.append(request.org_id)
        yield _rows(1)
        raise grpc.RpcError("org not found")

    with pytest.raises(grpc.RpcError, match="org not found"):
        _client(query).query("SELECT * FROM hunt_results()")
    assert calls == ["root"]


class OrgUnavailable(Unavailable):
    def details(self):
        return "org not found"


@pytest.mark.parametrize("vql", [
    "SELECT hunt_update(hunt_id=HuntId, start=TRUE) AS Result FROM scope()",
    "SELECT HUNT_UPDATE (hunt_id=HuntId, stop=TRUE) AS Result FROM scope()",
    "LET Args = parse_json_array(data=Details) SELECT hunt(artifacts=Args) FROM scope()",
    "SELECT hunt_add(hunt_id=HuntId) FROM scope()",
    "SELECT collect_client(client_id=ClientId) FROM scope()",
    "SELECT other_call() FROM scope()",
])
def test_uncertain_mutation_never_retries_with_org_alias(vql):
    dispatched = []

    def query(request):
        dispatched.append(request.org_id)
        raise OrgUnavailable()

    with pytest.raises(OrgUnavailable):
        _client(query).query(vql, query_name="hunts.read")
    assert dispatched == ["root"]


def test_mutation_uses_org_alias_from_successful_read_once():
    dispatched = []

    def query(request):
        dispatched.append(request.org_id)
        if len(dispatched) != 2:
            raise OrgUnavailable()
        return [_rows(1)]

    client = _client(query)
    assert client.query("SELECT * FROM hunts(hunt_id=HuntId)") == [{"value": 1}]
    with pytest.raises(OrgUnavailable):
        client.query("SELECT hunt_update(hunt_id=HuntId, start=TRUE) AS Result FROM scope()")
    assert dispatched == ["root", "orgs/root", "orgs/root"]
    assert client.org_id == "root"


def test_concurrent_readers_apply_strictest_limit():
    first_active = threading.Event()
    release = threading.Event()

    def read(limit, timeout):
        with gate.admit("server", "secondary", limit, timeout=timeout):
            first_active.set()
            assert release.wait(timeout=3)

    with ThreadPoolExecutor(max_workers=2) as pool:
        with gate.admit("server", "primary", 2):
            second = pool.submit(read, 2, 2)
            try:
                assert first_active.wait(timeout=2)
                blocked = pool.submit(read, 3, 0.05)
                assert isinstance(blocked.exception(timeout=1), TimeoutError)
            finally:
                release.set()
            second.result(timeout=1)
