"""Exact-source EVTX discovery, without endpoint, model or server access."""

import hashlib
import json
import re
from contextlib import nullcontext
from types import SimpleNamespace

import grpc
import pytest

from test_flow_analysis import FakeFlowApi, FakeTransportError, flow_row
from vraptor import api as velo
from vraptor.analyze import coordinator
from vraptor.analyze import evtx_discovery as discovery, flow_runtime as runtime
from vraptor.analyze.time_scope import TimeScope

ARTIFACT = runtime.DETECTRAPTOR_EVTX_ARTIFACT


def row(name, text):
    return {"Detection": {"Name": name}, "EventData": {"ScriptBlockText": text}, "Message": "unchanged"}


class SourceApi(FakeFlowApi):
    def __init__(self):
        a = flow_row("C.pending", "F.open", artifact=ARTIFACT, state="RUNNING")
        b = flow_row("C.finished", "F.done", artifact=ARTIFACT)
        c = flow_row("C.empty", "F.empty", artifact=ARTIFACT, state="WAITING")
        a["Flow"]["total_collected_rows"] = 3
        b["Flow"]["total_collected_rows"] = 2
        c["Flow"]["total_collected_rows"] = 0
        super().__init__([a, b, c], {
            ("C.pending", "F.open"): [row("A", "same"), row("A", "new"), row(None, "unnamed")],
            ("C.finished", "F.done"): [row("A", "same"), row("B", "x" * 4100)],
        })
        self.page_calls = []
        self.aggregated = []
        self.interrupt = 0
        self.truncate = False

    def query(self, vql, env=None, **kwargs):
        if "FROM help()" in vql:
            return [{"Parameters": ["client_id", "flow_id", "artifact", "start_row", "count"]}]
        return super().query(vql, env, **kwargs)

    def query_batches_with_metadata(self, vql, env=None, **kwargs):
        if "basic_info=TRUE" in vql:
            yield SimpleNamespace(rows=self.inventory)
            return
        if "PageToken" not in vql:
            yield from super().query_batches_with_metadata(vql, env, **kwargs)
            return
        assert "FROM source(" in vql and "HuntId" not in env
        descriptors = json.loads(env["SourcesJson"])
        self.page_calls.append(descriptors)
        for q in descriptors:
            key = q["ClientId"], q["FlowId"]
            page = self.rows.get(key, [])[q["PageStart"]:q["PageStart"] + q["PageLimit"]]
            digest = hashlib.sha256(json.dumps(page).encode()).hexdigest()
            scoped = [item for item in page
                      if (not env.get("RequestedDetection")
                          or re.search(env["RequestedDetection"], item["Detection"]["Name"] or ""))
                      and ("AnalysisTimeAfter" not in env or item["EventTime"] > env["AnalysisTimeAfter"])]
            metrics = None
            if q["Prior"] != digest:
                self.aggregated.append((key, q["PageStart"]))
                groups = {}
                for item in scoped:
                    name = item["Detection"]["Name"]
                    lengths = groups.setdefault(name, [])
                    lengths.append(len(item["EventData"]["ScriptBlockText"]))
                metrics = [dict(Detection=d, RowCount=len(n), TotalEvidenceChars=sum(n),
                                MaxEvidenceChars=max(n), RowsOverPreview=sum(x > 4096 for x in n))
                           for d, n in groups.items()]
            if not self.truncate:
                yield SimpleNamespace(rows=[{"PageToken": q["PageToken"], "Digest": digest,
                                             "SourceBytes": len(json.dumps(page).encode()),
                                             "ScopedRows": len(scoped),
                                             "PageRows": len(page), "Metrics": metrics}])
            if len(self.page_calls) == self.interrupt:
                raise FakeTransportError(grpc.StatusCode.DEADLINE_EXCEEDED)


@pytest.fixture(autouse=True)
def small_pages(monkeypatch):
    monkeypatch.setenv(discovery.PILOT_ENV, "1")
    monkeypatch.setattr(discovery, "MINIMUM_ROWS", 1)
    monkeypatch.setattr(discovery, "PAGE_ROWS", 2)
    monkeypatch.setattr(discovery, "BATCH_PAGES", 2)


def analyze(api, root, **kwargs):
    from test_flow_analysis import FlowAnalysisTest
    return FlowAnalysisTest().run_analysis(api, root, artifact=ARTIFACT, **kwargs)


@pytest.mark.parametrize("setting", [None, "", "0"])
def test_standard_hunt_uses_authoritative_bounded_discovery_even_at_scale(tmp_path, monkeypatch, setting):
    if setting is None:
        monkeypatch.delenv(discovery.PILOT_ENV)
    else:
        monkeypatch.setenv(discovery.PILOT_ENV, setting)
    # Legacy API rejects any help(), source() or basic-population probe.
    source = SourceApi()
    source.inventory[0]["Flow"]["total_collected_rows"] = 2_000_000
    api = FakeFlowApi(source.inventory, source.rows)
    scope = TimeScope.from_values(after="2026-08-13T09:00:00Z", before="2026-08-13T10:00:00Z")
    result = analyze(api, tmp_path, detection_regex="^A$", time_scope=scope)
    stats = result["detectraptor_evtx_detection_partitions"]["discovery"]
    assert stats["mode"] == "hunt_results"
    assert "pilot_requested" not in stats
    assert result["reviewed_row_count"] == 3
    assert len(api.result_queries) == 2
    for query in api.result_queries:
        assert "hunt_results(" in query["VQL"]
        assert "EventTime > AnalysisTimeAfter" in query["VQL"]
        assert "EventTime < AnalysisTimeBefore" in query["VQL"]
        assert query["env"]["RequestedDetection"] == "^A$"
    assert not (tmp_path / "analysis/detectraptor-discovery").exists()


def test_invalid_pilot_setting_never_starts_discovery(tmp_path, monkeypatch):
    monkeypatch.setenv(discovery.PILOT_ENV, "typo")
    api = SourceApi()
    with pytest.raises(ValueError, match=discovery.PILOT_ENV):
        analyze(api, tmp_path)
    assert not api.page_calls and not api.result_queries


def test_undeclared_zero_source_keeps_entire_hunt_on_authoritative_path(tmp_path):
    api = SourceApi()
    api.inventory[-1]["Flow"]["artifacts_with_results"] = []
    result = analyze(api, tmp_path)
    assert not api.page_calls
    assert result["reviewed_row_count"] == 5
    stats = result["detectraptor_evtx_detection_partitions"]["discovery"]
    assert stats["mode"] == "hunt_results"
    assert stats["fallback_reason"] == "ambiguous_sources"


@pytest.mark.parametrize("setting, mode", [("0", "hunt_results"), ("1", "exact_source_pages")])
def test_bounded_hunt_cli_routes_only_explicit_pilot_to_pages(tmp_path, monkeypatch, setting, mode):
    from test_flow_analysis import FlowAnalysisTest
    from vraptor.hunt import command

    monkeypatch.setenv(discovery.PILOT_ENV, setting)
    fixture = FlowAnalysisTest()
    api = SourceApi()
    for records in api.rows.values():
        for item in records:
            item["EventTime"] = "2026-08-13T09:22:00Z"
    config = tmp_path / "offline.yaml"
    config.write_text("fixture\n")
    args = command.parse_args([
        "analyze", "--id", "IR1234", "--hunt-id", "H.1", "--artifact", ARTIFACT,
        "--time-after", "2026-08-13T09:00:00Z", "--time-before", "2026-08-13T10:00:00Z",
        "--detection-regex", "^A$", "--api-client", str(config), "--case-root", str(tmp_path / "cases"),
    ])
    args.existing_only = True
    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **kw: nullcontext(api))
    monkeypatch.setattr(command, "discover_hunt_rows", lambda *a, **kw: [{
        "hunt_id": "H.1", "state": "RUNNING", "reported_result_row_count": 5,
    }])
    monkeypatch.setattr(command, "analysis_status_for_row", lambda api, row, *a, **kw: row)
    monkeypatch.setattr(command, "request_for_selected_row", lambda row: SimpleNamespace(
        expected_specs=[SimpleNamespace(artifact=ARTIFACT)],
    ))
    monkeypatch.setattr(command, "resolve_agent_execution", fixture.spec)
    monkeypatch.setattr(coordinator, "execute_streaming_chunks_async", fixture.accepted_streaming_chunks)
    monkeypatch.setattr(coordinator, "_synthesize_transient_results", fixture.accepted_synthesis)
    result = command.command_analyze(args)["analyses"][0]
    assert result["detectraptor_evtx_detection_partitions"]["discovery"]["mode"] == mode
    assert result["reviewed_row_count"] == 3
    assert bool(api.page_calls) == (setting == "1")


@pytest.mark.parametrize("interrupt", [1, 2, 3])
def test_resume_discovery_only_commits_complete_batches(tmp_path, interrupt):
    api = SourceApi()
    api.interrupt = interrupt
    with pytest.raises(FakeTransportError):
        analyze(api, tmp_path)
    state = json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())
    assert state["active_analysis"]["failure_stage"] == "detection_discovery"
    assert state["active_analysis"]["discovery"]["completed_batches"] == interrupt - 1
    assert len(api.page_calls) == interrupt  # A deadline after a row isn't retried.
    for path in (tmp_path / "analysis/detectraptor-discovery").rglob("*.json"):
        assert all(value not in path.read_text() for value in ("C.pending", "F.open", "unnamed", "same"))
    api = SourceApi()
    result = analyze(api, tmp_path)
    clean = analyze(SourceApi(), tmp_path / "clean")
    assert result["analysis_result"]["findings"] == clean["analysis_result"]["findings"]
    resumed_state = json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())
    clean_state = json.loads((tmp_path / "clean/analysis/hunt-analysis-state.json").read_text())
    assert resumed_state["source_aliases"] == clean_state["source_aliases"]
    summary = result["detectraptor_evtx_detection_partitions"]
    assert summary["discovered_row_count"] == summary["reviewed_row_count"] == 5
    assert summary["discovery"]["reused_pages"] == (interrupt - 1) * 2
    assert [p["detection"] for p in summary["partitions"]] == ["B", None, "A"]
    for output in (result, clean):
        groups = output["detectraptor_stack"]["partitions"]
        assert [(p["discovered_row_count"], p["total_evidence_chars"], p["rows_over_preview"])
                for p in groups] == [(1, 4100, 1), (1, 7, 0), (3, 11, 0)]


def test_missing_page_fails_closed(tmp_path):
    api = SourceApi()
    api.truncate = True
    with pytest.raises(RuntimeError, match="incomplete"):
        analyze(api, tmp_path)


def test_transport_retry_repeats_only_uncommitted_batch(tmp_path):
    class Interrupted(SourceApi):
        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            for batch in super().query_batches_with_metadata(vql, env, **kwargs):
                yield batch
                if "PageToken" in vql and len(self.page_calls) == 2:
                    raise FakeTransportError(grpc.StatusCode.UNAVAILABLE)

    api = Interrupted()
    result = analyze(api, tmp_path)
    stats = result["detectraptor_evtx_detection_partitions"]["discovery"]
    assert stats["source_rows"] == result["reviewed_row_count"] == 5
    assert stats["completed_batches"] == 3
    assert stats["query_count"] == 4
    assert api.page_calls[1] == api.page_calls[2] != api.page_calls[0]


def test_growth_after_page_read_blocks_closure_until_inventory_refresh(tmp_path):
    class Grew(SourceApi):
        def query(self, vql, env=None, **kwargs):
            if "hunt_flows(" in vql and self.page_calls:
                self.inventory[0]["Flow"]["total_collected_rows"] = 4
            return super().query(vql, env, **kwargs)

    with pytest.raises(RuntimeError, match="inventory changed"):
        analyze(Grew(), tmp_path)
    api = SourceApi()
    api.inventory[0]["Flow"]["total_collected_rows"] = 4
    api.rows["C.pending", "F.open"].append(row("C", "added"))
    result = analyze(api, tmp_path)
    assert result["reviewed_row_count"] == 6
    assert result["detectraptor_evtx_detection_partitions"]["discovery"]["reused_pages"] == 4
    assert any(p["detection"] == "C" for p in result["detectraptor_stack"]["partitions"])


def test_same_length_changed_prefix_invalidates_only_affected_partitions(tmp_path):
    class ChangedInventory(SourceApi):
        def query(self, vql, env=None, **kwargs):
            if "hunt_flows(" in vql and self.page_calls:
                return self.inventory[1:]
            return super().query(vql, env, **kwargs)

    with pytest.raises(RuntimeError, match="inventory changed"):
        analyze(ChangedInventory(), tmp_path)
    failed = json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())
    assert not failed["checkpoint"]
    assert len(failed["detectraptor_recovery"]["partitions"]) == 3

    api = SourceApi()
    api.rows["C.pending", "F.open"][0] = row("A", "edit")
    result = analyze(api, tmp_path)
    assert api.aggregated == [(("C.pending", "F.open"), 0)]
    assert result["detectraptor_stack"]["operations"]["reused_partition_count"] == 2
    assert result["detectraptor_evtx_detection_partitions"]["discovery"]["inventory_verified"]


def test_changed_scope_never_reuses_unfiltered_metrics(tmp_path):
    api = SourceApi()
    api.interrupt = 3
    with pytest.raises(FakeTransportError):
        analyze(api, tmp_path)
    filtered = SourceApi()
    result = analyze(filtered, tmp_path, detection_regex="^A$")
    assert result["reviewed_row_count"] == 3
    assert result["detectraptor_evtx_detection_partitions"]["discovery"]["reused_pages"] == 0


def test_authoritative_parity_with_open_source_and_live_growth(tmp_path):
    api = SourceApi()
    # Native inventory lags a new row on the open flow.
    api.inventory[0]["Flow"]["total_collected_rows"] = 2
    first = analyze(api, tmp_path)
    assert first["detectraptor_evtx_detection_partitions"]["discovery"]["source_growth_rows"] == 1
    direct = runtime.discover_detectraptor_evtx_partitions(api, hunt_id="H.1")
    assert [(p["detection"], p["discovered_row_count"], p["total_evidence_chars"], p["max_evidence_chars"])
            for p in first["detectraptor_stack"]["partitions"]] == [
        (p.detection, p.row_count, p.total_evidence_chars, p.max_evidence_chars) for p in direct
    ]
    # Two identical payloads on different sources are still one global group.
    census = runtime.query_detectraptor_evtx_stack_census(
        api, hunt_id="H.1", partition=direct[-1], detection_regex="^A$",
    )
    assert (census.group_count, census.row_count) == (2, 3)


def test_legacy_and_ambiguous_inventory_use_exhaustive_hunt(tmp_path):
    api = SourceApi()
    api.inventory[0]["Flow"]["artifacts_with_results"].append("Other.Artifact")
    assert analyze(api, tmp_path)["reviewed_row_count"] == 5
    assert not api.page_calls


def test_legacy_server_without_source_offsets_uses_native_hunt(tmp_path):
    class Legacy(SourceApi):
        def query(self, vql, env=None, **kwargs):
            if "FROM help()" in vql:
                return [{"Parameters": ["client_id", "flow_id", "artifact"]}]
            return super().query(vql, env, **kwargs)

    api = Legacy()
    result = analyze(api, tmp_path)
    assert not api.page_calls
    assert result["reviewed_row_count"] == 5
    assert result["detectraptor_evtx_detection_partitions"]["discovery"]["fallback_reason"] == "source_paging_unavailable"


def test_invalid_receipt_does_not_grant_reuse(tmp_path):
    api = SourceApi()
    api.interrupt = 2
    with pytest.raises(FakeTransportError):
        analyze(api, tmp_path)
    path, = (tmp_path / "analysis/detectraptor-discovery").rglob("*.json")
    data = json.loads(path.read_text())
    data["pages"].clear()
    path.write_text(json.dumps(data))
    result = analyze(SourceApi(), tmp_path)
    assert result["detectraptor_evtx_detection_partitions"]["discovery"]["reused_pages"] == 0


def test_short_source_blocks_publication_even_when_filter_excludes_it(tmp_path):
    api = SourceApi()
    api.rows.pop(("C.pending", "F.open"))
    with pytest.raises(RuntimeError, match="fewer rows"):
        analyze(api, tmp_path, detection_regex="^B$")
    state = json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())
    assert not state["checkpoint"]


@pytest.mark.parametrize("extra", [flow_row("C.missing", "F.1"), flow_row("C.pending", "F.open")])
def test_missing_detail_or_duplicate_basic_identity_uses_native_hunt(tmp_path, extra):
    class Unequal(SourceApi):
        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            if "basic_info=TRUE" in vql:
                yield SimpleNamespace(rows=[extra])
            yield from super().query_batches_with_metadata(vql, env, **kwargs)

    api = Unequal()
    result = analyze(api, tmp_path)
    assert not api.page_calls
    stats = result["detectraptor_evtx_detection_partitions"]["discovery"]
    assert stats["fallback_reason"] == "inconsistent_flow_inventory"


def test_basic_population_change_before_publish_blocks_closure(tmp_path):
    class Unequal(SourceApi):
        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            if "basic_info=TRUE" in vql and self.page_calls:
                yield SimpleNamespace(rows=[flow_row("C.new", "F.new")])
            yield from super().query_batches_with_metadata(vql, env, **kwargs)

    with pytest.raises(RuntimeError, match="inventory changed"):
        analyze(Unequal(), tmp_path)
    assert not json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())["checkpoint"]


@pytest.mark.parametrize("damage", ["late_error", "oversize", "missing_digest"])
def test_untrusted_page_or_server_error_never_commits(tmp_path, damage):
    class Corrupt(SourceApi):
        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            for batch in super().query_batches_with_metadata(vql, env, **kwargs):
                if "PageToken" in vql:
                    if damage == "oversize":
                        batch.rows[0]["SourceBytes"] = discovery.MAX_PAGE_BYTES + 1
                    if damage == "missing_digest":
                        batch.rows[0]["Digest"] = None
                yield batch
            if "PageToken" in vql and damage == "late_error":
                raise RuntimeError("server failed")

    with pytest.raises(RuntimeError, match="invalid source page identity|server failed"):
        analyze(Corrupt(), tmp_path)
    assert not list((tmp_path / "analysis/detectraptor-discovery").rglob("*.json"))


def test_reversed_responses_are_stable_and_time_filter_is_scoped(tmp_path):
    class Reordered(SourceApi):
        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            if "PageToken" in vql:
                assert "(EventTime > AnalysisTimeAfter) AND (Detection.Name =~ RequestedDetection)" in vql
            yield from reversed(list(super().query_batches_with_metadata(vql, env, **kwargs)))

    api = Reordered()
    for rows in api.rows.values():
        for index, item in enumerate(rows):
            item["EventTime"] = str(index)
    digests = []
    for cutoff in ("first", "later"):
        stats = {}
        plan = discovery.for_hunt(
            api, api.inventory, reported_rows=5, root=tmp_path, hunt_id="H.1", org_id="root", cutoff=cutoff,
            time_predicate="EventTime > AnalysisTimeAfter", time_environment={"AnalysisTimeAfter": "0"},
            detection_regex="^A$", stats=stats, timeout=10,
        )
        assert [(p.detection, p.row_count) for p in plan.run(api)] == [("A", 1)]
        digests.append(plan.partition_digests)
    assert stats["reused_pages"] == 5
    assert digests[0] == digests[1]


@pytest.mark.parametrize("diagnostic", ["source: unexpected eof", "hash: " + "x" * (velo.MAX_SERVER_LOG_CHARS + 1)],
                         ids=["late_log", "overlong_log"])
def test_api_diagnostic_after_page_blocks_atomic_commit(tmp_path, monkeypatch, diagnostic):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    api = SourceApi()
    plan = discovery.for_hunt(
        api, api.inventory, reported_rows=5, root=tmp_path, hunt_id="H.1", org_id="root", cutoff="cutoff",
        time_predicate="", time_environment={}, detection_regex="", stats={}, timeout=10,
    )
    client = velo.VeloApiClient(tmp_path / "unused")
    client.server_identity = api.server_identity

    def query(request, **kwargs):
        for part in api.query_batches_with_metadata(
            plan.query, {"SourcesJson": json.dumps([{**q, "Prior": ""} for q in plan._current])},
        ):
            yield SimpleNamespace(Response=json.dumps(part.rows), log="Starting query execution.", part=0)
        yield SimpleNamespace(Response="", log=diagnostic, part=1)

    client._stub = SimpleNamespace(Query=query)
    with pytest.raises(RuntimeError, match="query error|incomplete query diagnostic"):
        plan.run(client)
    assert not plan.directory.exists()


def test_missing_source_diagnostic_before_32_pages_never_triggers_a_second_read(tmp_path, monkeypatch):
    """A plausible empty page cannot override a missing-object diagnostic."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setattr(discovery, "BATCH_PAGES", 32)
    api = SourceApi()
    api.inventory = [flow_row(f"C.{i}", f"F.{i}", artifact=ARTIFACT) for i in range(32)]
    api.inventory[0]["Flow"]["total_collected_rows"] = 0
    api.rows = {(f"C.{i}", f"F.{i}"): [row("A", "test")] for i in range(1, 32)}
    client = velo.VeloApiClient(tmp_path / "unused")
    client.server_identity = api.server_identity
    synthetic = api.query_batches_with_metadata

    def read(vql, env=None, **kwargs):
        if "PageToken" not in vql:
            yield from synthetic(vql, env, **kwargs)
            return

        def responses(request, **kw):
            yield SimpleNamespace(Response="", log="source: Not found", part=0)
            pages = [r for batch in synthetic(vql, env, **kwargs) for r in batch.rows]
            assert len(pages) == 32 and pages[0]["PageRows"] == 0
            yield SimpleNamespace(Response=json.dumps(pages), log="", part=0)

        client._stub = SimpleNamespace(Query=responses)
        yield from client.query_batches_with_metadata(vql, env, **kwargs)

    monkeypatch.setattr(api, "query_batches_with_metadata", read)
    with pytest.raises(RuntimeError, match="categories=not_found"):
        analyze(api, tmp_path)
    state = json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())
    active = state["active_analysis"]
    assert active["failure_stage"] == "detection_discovery"
    assert active["discovery"]["response_rows"] == 32
    assert active["discovery"]["completed_batches"] == active["acquired_row_count"] == 0
    assert not active["source_exhausted"] and not state["checkpoint"]
    assert len(api.page_calls) == 1 and not api.result_queries
    assert not (tmp_path / "analysis/detectraptor-discovery").exists()


def test_interrupted_context_publication_requires_republication(tmp_path, monkeypatch):
    original = coordinator._write_detectraptor_uplift_csv
    writes = 0

    def interrupt(path, **kwargs):
        nonlocal writes
        writes += 1
        if writes == 1:
            raise OSError("synthetic interruption")
        return original(path, **kwargs)

    monkeypatch.setattr(coordinator, "_write_detectraptor_uplift_csv", interrupt)
    api = SourceApi()
    api.bulk_readers = 1
    with pytest.raises(OSError, match="synthetic interruption"):
        analyze(api, tmp_path)
    state = json.loads((tmp_path / "analysis/hunt-analysis-state.json").read_text())
    assert not state["checkpoint"]
    records = state["detectraptor_recovery"]["partitions"]
    failed, = [r for r in records if r["status"] == "failed"]
    assert failed["stage"] == "publishing"
    resumed = analyze(SourceApi(), tmp_path)
    assert resumed["detectraptor_stack"]["operations"]["reused_partition_count"] == 2


def test_invalidated_partition_does_not_seed_stale_output_on_failure(tmp_path, monkeypatch):
    class ChangedAtEnd(SourceApi):
        def query_batches_with_metadata(self, vql, env=None, **kwargs):
            if "basic_info=TRUE" in vql and self.page_calls:
                yield SimpleNamespace(rows=[flow_row("C.new", "F.new")])
            yield from super().query_batches_with_metadata(vql, env, **kwargs)

    with pytest.raises(RuntimeError, match="inventory changed"):
        analyze(ChangedAtEnd(), tmp_path)
    root = tmp_path / "analysis"
    state = json.loads((root / "hunt-analysis-state.json").read_text())
    records = state["detectraptor_recovery"]["partitions"]
    partition = next(r for r in records if r["detection"] == "A")
    context = root / coordinator.DETECTRAPTOR_CONTEXT_FILENAME
    prior = json.loads(context.read_text())
    prior["groups"].append({"partition_id": partition["partition_id"], "count": 1, "events": []})
    context.write_text(json.dumps(prior))
    candidates = root / coordinator.DETECTRAPTOR_UPLIFT_FILENAME
    coordinator._write_detectraptor_uplift_csv(
        candidates, hunt_id="H.1", analysis_id=prior["analysis_id"], status="failed",
        rows=[{"Detection": "A", "Payload": "stale-example", "Scope": "site"}],
    )

    async def fail(*args, **kwargs):
        raise RuntimeError("synthetic interruption")

    monkeypatch.setattr(coordinator, "_analyze_detectraptor_partition", fail)
    api = SourceApi()
    api.rows["C.pending", "F.open"][0] = row("A", "edit")
    with pytest.raises(RuntimeError, match="synthetic interruption"):
        analyze(api, tmp_path)
    assert not json.loads(context.read_text())["groups"]
    assert "stale-example" not in candidates.read_text()
