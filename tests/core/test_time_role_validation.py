"""An explicit time role must never silently disable a supported filter."""
from unittest.mock import Mock

import pytest

from vraptor.analyze import command, time_scope
from vraptor.artifacts import policy, profiles


EVENT = "Windows.EventLogs.RDPAuth"
MFT = "Windows.NTFS.MFT"
UNMAPPED = "Synthetic.Unmapped"
AFTER = "2026-01-01T00:00:00Z"
BEFORE = "2026-01-01T00:01:00Z"


@pytest.fixture(scope="module")
def snapshot():
    return policy.load_artifact_policy()


@pytest.mark.parametrize("roles", [["EventTime"], ["event", "EventTime"]])
def test_column_name_rejected_before_host_submission_or_source_reads(snapshot, monkeypatch, roles):
    args = command.build_parser().parse_args([
        "--id", "test", "--client-id", "C.1", "--artifact", EVENT, "--time-after", AFTER,
        *(f"--time-field={role}" for role in roles),
    ])
    api = Mock()
    monkeypatch.setattr(command.collection, "resolve_cli_collection_target", lambda *_: ("host", object()))
    ensure = Mock()
    monkeypatch.setattr(command.collection, "ensure_collection", ensure)
    with pytest.raises(time_scope.TimeScopeError, match=r"--time-field.*eventtime.*logical roles: event"):
        command.start_collection(api, args, policy=snapshot)
    ensure.assert_not_called()
    assert not api.mock_calls


@pytest.mark.parametrize("roles", [[], ["event"]])
def test_event_default_and_explicit_roles_enforce_both_boundaries(snapshot, roles):
    scope = time_scope.TimeScope.from_values(after=AFTER, before=BEFORE, roles=roles)
    resolved = time_scope.resolve_for_profile(EVENT, profiles.resolve_profile(EVENT, snapshot.profiles), scope)
    inside = {"EventTime": "2026-01-01T00:00:10Z"}
    rows = [{"EventTime": AFTER}, inside, {"EventTime": BEFORE}]
    assert resolved.filter_rows(rows) == [inside]
    assert resolved.predicate() == "((EventTime > AnalysisTimeAfter AND EventTime < AnalysisTimeBefore))"


def test_mixed_roles_are_validated_once_and_resolved_for_each_host_worker(snapshot, monkeypatch):
    args = command.build_parser().parse_args([
        "--id", "test", "--client-id", "C.1", "--time-after", AFTER,
        "--time-field", "event", "--time-field", "mtime",
    ])
    artifacts = [EVENT, MFT, UNMAPPED]
    source_profiles, scopes = command._resolve_time_scopes(args, artifacts, policy=snapshot)
    scope = time_scope.from_args(args)
    coverage = time_scope.provenance(artifacts, source_profiles, scope, scopes,
                                     profile_resolver=profiles.resolve_profile)
    assert coverage["coverage"] == "partial"
    assert coverage["unfiltered_artifacts"] == [UNMAPPED]
    assert scopes[EVENT].roles == ("event",)
    assert scopes[MFT].roles == ("mtime",)
    # Distinguish the previous all-or-nothing cache identity.
    assert scope.canonical() != {"mode": "bounded", "after": AFTER, "before": "",
                                 "requested_roles": ["event", "mtime"]}
    build = Mock()
    monkeypatch.setattr(command.collection_analysis, "build_analysis_workload", build)
    for name in artifacts:
        payload = command.single_artifact_payload({"requested_artifacts": artifacts}, {"artifact": name})
        command.build_workload(object(), args, payload, policy=snapshot, limits=Mock(),
                               request_time_scopes=scopes)
        assert build.call_args.kwargs["time_scopes"] == {name: scopes[name]}


def test_wholly_unmapped_sources_distinguish_unsupported_coverage_from_unknown_roles(snapshot):
    def resolve(role):
        return time_scope.resolve_all(
            [UNMAPPED], snapshot.profiles, time_scope.TimeScope.from_values(after=AFTER, roles=[role]),
            profile_resolver=profiles.resolve_profile,
        )

    assert not resolve("mtime")[UNMAPPED].scope.bounded
    with pytest.raises(time_scope.TimeScopeError, match="eventtime"):
        resolve("EventTime")


def test_pinned_bounds_reject_unfiltered_overrides_and_do_not_leak_between_runs(snapshot):
    def resolve(artifacts, **options):
        return time_scope.resolve_all(
            artifacts, snapshot.profiles, time_scope.TimeScope.from_values(**options),
            profile_resolver=profiles.resolve_profile,
        )

    with time_scope.require_filter({"time_after": AFTER, "time_fields": ["event"]}):
        with pytest.raises(time_scope.TimeScopeError, match="original time bounds"):
            resolve([EVENT])
        with pytest.raises(time_scope.TimeScopeError, match="original time bounds"):
            resolve([EVENT], after=BEFORE, roles=["event"])
        with pytest.raises(time_scope.TimeScopeError, match="original time bounds"):
            resolve([EVENT], after=AFTER)
        with time_scope.require_filter(None), pytest.raises(time_scope.TimeScopeError, match="mapped source"):
            resolve([UNMAPPED], after=AFTER, roles=["event"])
        with pytest.raises(time_scope.TimeScopeError, match="cannot be changed"):
            with time_scope.require_filter({"time_after": BEFORE}):
                pytest.fail("Overrode pinned scope")
        mixed = resolve([EVENT, UNMAPPED], after=AFTER, roles=["event"])
        assert mixed[EVENT].scope.bounded and not mixed[UNMAPPED].scope.bounded
    assert resolve([EVENT]) == {}
    assert not resolve([UNMAPPED], after=AFTER, roles=["event"])[UNMAPPED].scope.bounded


def test_pinned_bounds_checked_before_fresh_collection_and_existing_flow_poll(snapshot, monkeypatch):
    from vraptor.analyze import existing

    args = command.build_parser().parse_args(["--id", "test", "--client-id", "C.1", "--artifact", EVENT])
    api = Mock()
    monkeypatch.setattr(command.collection, "resolve_cli_collection_target", lambda *_: ("host", object()))
    ensure = Mock()
    poll = Mock()
    monkeypatch.setattr(command.collection, "ensure_collection", ensure)
    monkeypatch.setattr(command.collection, "poll_collection", poll)
    with time_scope.require_filter({"time_after": AFTER}):
        with pytest.raises(time_scope.TimeScopeError, match="original time bounds"):
            command.start_collection(api, args, policy=snapshot)
        args.existing_only, args.flow_id, args.time_after = True, "F.1", AFTER
        payload = {"request_id": "R.1", "requested_artifacts": [UNMAPPED]}
        monkeypatch.setattr(existing, "adopt_flow", lambda *_: ("host", payload, "reused", object()))
        with pytest.raises(time_scope.TimeScopeError, match="mapped source"):
            command.resolve_collection(api, args, policy=snapshot)
    ensure.assert_not_called()
    poll.assert_not_called()


def test_investigation_preflight_and_existing_review_share_pinned_filter(tmp_path, monkeypatch):
    from vraptor.investigate import actions
    from vraptor.investigate.store import RunStore

    monkeypatch.setattr(command.collection, "CASE_ROOT", tmp_path)
    ctx = actions.Context(actor="test", case_root=tmp_path)
    bounds = {"time_after": AFTER, "time_fields": ["event"]}
    store = RunStore.create(
        tmp_path, "case", actor="operator", skill_version="test", goal="Assess execution",
        scope={"server_identity": "test-server", "org_id": "root",
               "clients": [{"client_id": "C.1", "hostname": "host"}]},
        workflow={"baseline": "triage", "bounds": bounds},
    )
    inputs = {"client_id": "C.1", **bounds}
    with pytest.raises(time_scope.TimeScopeError, match="mapped source"):
        actions.host_plan(ctx, store, {**inputs, "artifacts": [UNMAPPED]})
    plan = actions.host_plan(ctx, store, {**inputs, "artifacts": [EVENT]})
    assert plan["artifacts"] == [EVENT]

    async def analyze(argv, *, existing_only):
        assert existing_only
        time_scope.from_args(command.build_parser().parse_args(argv))
        return 0

    monkeypatch.setattr(command, "async_main", analyze)
    handler = actions.CATALOGUE["analyze_request"].handler
    with pytest.raises(time_scope.TimeScopeError, match="original time bounds"):
        handler(ctx, store, {"client_id": "C.1", "request_id": plan["request_id"]})
    assert handler(ctx, store, {**inputs, "request_id": plan["request_id"]})["exit_code"] == 0
