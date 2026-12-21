"""B1 run store, typed actions and authority: restart, duplicates, grants, ambiguity and concurrency."""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import json
import threading
from unittest.mock import Mock

import pytest

from vraptor.collect import requests as collection
from vraptor.investigate import actions, authority
from vraptor.investigate.store import RunStore, RunStoreError, authority_root, runs_dir
from test_request_partial_report import partial_request  # noqa: F401 - shared fixture

ENGAGEMENT = "synthetic-case"
CLIENT = "C.1234"
HOST = "host01"
SCOPE = {"server_identity": "server-1", "org_id": "root", "clients": [{"client_id": CLIENT, "hostname": HOST}]}
COLLECT = {"client_id": CLIENT, "artifacts": ["Windows.System.Services"]}


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="Assess startup persistence", scope=SCOPE,
                            skill_version="test-1", actor="operator")
    api = Mock(org_id="root", server_identity="server-1")
    ctx = actions.Context(actor="planner", case_root=tmp_path, api_factory=lambda: nullcontext(api))
    return store, ctx


def lead(store, ctx, key="lead-1"):
    return actions.execute(store, "record_lead", {"title": "Service", "question": "Is it malicious?"},
                           key=key, ctx=ctx)["result"]["lead_id"]


def grant(store, **kwargs):
    defaults = dict(tier="bounded_remote", actions=["ensure_collection"], granted_by="operator", client_ids=[CLIENT])
    return authority.add_grant(store, **{**defaults, **kwargs})


def present(monkeypatch, *, missing=(), unresolved=(), failed=(), pending=False):
    def check(api, engagement, host, request, client=None):
        names = [spec.label for spec in request.expected_specs]
        return {"request_id": "r1", "client_id": CLIENT, "artifact_flows": [
            {"artifact": name, "flow_id": "F.1"} for name in names if name not in missing],
            "recovery_plan": {"reusable": [], "missing": list(missing), "unresolved": list(unresolved),
                              "failed": list(failed)}}
    monkeypatch.setattr(collection, "check_collection", check)
    # The real helper names a candidate file per artifact whether or not a submission is pending.
    submission = collection.CASE_ROOT / "pending-submissions" / "submission.json"
    if pending:
        submission.parent.mkdir(parents=True, exist_ok=True)
        submission.write_text("{}")
    else:
        submission.unlink(missing_ok=True)
    monkeypatch.setattr(collection, "pending_submission_paths",
                        lambda *args: {"Windows.System.Services": submission})


def events(store, kind):
    return [event for event in store.events() if event["type"] == kind]


def test_restart_after_crash_reconciles_without_resubmission(run, monkeypatch):
    store, ctx = run
    grant(store)

    def crash(*args, **kwargs):
        raise KeyboardInterrupt  # process dies after the intent, before a receipt

    monkeypatch.setattr(collection, "ensure_collection", crash)
    with pytest.raises(KeyboardInterrupt):
        actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert store.read_intent("collect-1")["status"] == "pending"
    assert store.read_receipt("collect-1") is None

    reopened = RunStore.open(ctx.case_root, ENGAGEMENT, store.root.name)
    submit = Mock(side_effect=AssertionError("must not resubmit"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    present(monkeypatch)
    receipt = actions.execute(reopened, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert receipt["status"] == "completed" and receipt["reconciled"] is True
    assert receipt["result"]["flow_ids"] == ["F.1"]
    submit.assert_not_called()
    assert events(reopened, "intent_reconciled")[0]["data"]["outcome"] == "completed"
    seqs = [event["seq"] for event in reopened.events()]
    assert seqs == list(range(1, len(seqs) + 1))


def test_duplicate_action_replays_receipt_and_rejects_changed_inputs(run, monkeypatch):
    store, ctx = run
    grant(store)
    submit = Mock(return_value={"request_id": "r1", "client_id": CLIENT, "artifact_flows": [
        {"artifact": "Windows.System.Services", "flow_id": "F.1", "reuse_decision": "queued"}]})
    monkeypatch.setattr(collection, "ensure_collection", submit)
    first = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    second = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert submit.call_count == 1
    assert second["replayed"] and second["result"] == first["result"]
    with pytest.raises(actions.IdempotencyConflict):
        actions.execute(store, "ensure_collection", {**COLLECT, "artifacts": ["Other.Artifact"]},
                        key="collect-1", ctx=ctx)
    assert len(events(store, "action_completed")) == 1
    assert len(events(store, "action_replayed")) == 1


def test_missing_grant_parks_lead_and_answer_grants_nothing(run, monkeypatch):
    store, ctx = run
    lead_id = lead(store, ctx)
    submit = Mock(return_value={"request_id": "r1", "artifact_flows": []})
    monkeypatch.setattr(collection, "ensure_collection", submit)

    denied = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx, lead_id=lead_id)
    assert denied["status"] == "authorization_required"
    question_id = denied["question_id"]
    assert store.leads()[lead_id]["status"] == "parked"
    assert store.leads()[lead_id]["parked_on"] == question_id
    assert store.read_intent("collect-1") is None and store.read_receipt("collect-1") is None
    again = actions.execute(store, "ensure_collection", COLLECT, key="collect-2", ctx=ctx)
    assert again["question_id"] == question_id, "a repeat denial links the open question"

    actions.execute(store, "answer_question", {"question_id": question_id, "answer": "Yes, go ahead"},
                    key="answer-1", ctx=ctx)
    assert not store.grants()
    assert actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)["status"] == \
        "authorization_required"
    submit.assert_not_called()

    added = grant(store)
    assert store.questions()[question_id]["status"] == "satisfied"
    assert store.leads()[lead_id]["status"] == "open"
    receipt = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx, lead_id=lead_id)
    assert receipt["status"] == "completed" and receipt["grant_id"] == added["grant_id"]
    assert submit.call_count == 1


def test_ambiguous_submission_is_held_for_reconciliation(run, monkeypatch):
    store, ctx = run
    grant(store)
    monkeypatch.setattr(collection, "ensure_collection", Mock(side_effect=RuntimeError("connection reset")))
    with pytest.raises(RuntimeError):
        actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert store.read_intent("collect-1")["status"] == "uncertain"

    submit = Mock(side_effect=AssertionError("ambiguous outcome must not be resubmitted"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    present(monkeypatch, unresolved=["Windows.System.Services"])
    held = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert held["status"] == "reconcile_required"
    assert store.questions()[held["question_id"]]["kind"] == "clarification"
    submit.assert_not_called()

    # Nothing on the server yet, but a submission record is on disk: still unknown, same question.
    present(monkeypatch, missing=["Windows.System.Services"], pending=True)
    again = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert again == held, "a repeat of an unknown outcome links the open clarification question"
    assert len(events(store, "question_opened")) == 1
    submit.assert_not_called()

    # A reconciliation check that cannot run proves nothing either.
    monkeypatch.setattr(collection, "check_collection", Mock(side_effect=RuntimeError("server unavailable")))
    assert actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)["status"] == \
        "reconcile_required"
    assert events(store, "intent_reconciled")[-1]["data"]["error_class"] == "RuntimeError"
    submit.assert_not_called()

    # Server proves nothing was submitted: one fresh execution under the same key.
    present(monkeypatch, missing=["Windows.System.Services"])
    submit = Mock(return_value={"request_id": "r1", "artifact_flows": [{"artifact": "x", "flow_id": "F.9"}]})
    monkeypatch.setattr(collection, "ensure_collection", submit)
    receipt = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert receipt["status"] == "completed" and receipt["result"]["flow_ids"] == ["F.9"]
    assert submit.call_count == 1


def test_handler_failure_before_submission_releases_the_grant_use(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=1)
    with pytest.raises(actions.ActionError, match="needs artifacts or a collection type"):
        actions.execute(store, "ensure_collection", {"client_id": CLIENT}, key="empty", ctx=ctx)
    assert store.read_intent("empty") is None and store.ledger.use("empty") is None, "refused before authority"
    monkeypatch.setattr(collection, "CASE_ROOT", ctx.case_root / "elsewhere")
    with pytest.raises(actions.NotSubmitted, match="case root differs"):
        actions.execute(store, "ensure_collection", COLLECT, key="moved", ctx=ctx)
    assert store.read_intent("moved")["status"] == "not_submitted"
    assert store.ledger.use("moved")["status"] == "released"
    monkeypatch.setattr(collection, "CASE_ROOT", ctx.case_root)
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    assert actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)["status"] == "completed"
    assert store.ledger.use("c1")["status"] == "spent"
    assert actions.execute(store, "ensure_collection", COLLECT, key="c2", ctx=ctx)["status"] == \
        "authorization_required"


def test_one_execution_per_key_and_a_live_intent_is_never_reconciled(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=2)
    entered, release = threading.Event(), threading.Event()

    def slow_submit(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return {"request_id": "r1", "artifact_flows": [{"artifact": "x", "flow_id": "F.1"}]}

    monkeypatch.setattr(collection, "ensure_collection", slow_submit)
    reconcile = Mock(side_effect=AssertionError("a live intent must not be reconciled"))
    monkeypatch.setattr(collection, "check_collection", reconcile)
    results = []
    first = threading.Thread(target=lambda: results.append(
        actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)))
    first.start()
    assert entered.wait(10)
    try:
        other = RunStore.open(ctx.case_root, ENGAGEMENT, store.root.name)
        busy = actions.execute(other, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
        assert busy["status"] == "in_progress" and busy["key"] == "collect-1"
        assert actions.execute(other, "ensure_collection", COLLECT, key="collect-1", ctx=ctx,
                               dry_run=True)["status"] == "in_progress"
        assert actions.execute(other, "record_lead", {"title": "t", "question": "q"}, key="lead-x",
                               ctx=ctx)["status"] == "completed", "other keys are not held"
    finally:
        release.set()
        first.join(10)
    assert results[0]["status"] == "completed"
    reconcile.assert_not_called()
    replay = actions.execute(store, "ensure_collection", COLLECT, key="collect-1", ctx=ctx)
    assert replay["replayed"] and replay["result"] == results[0]["result"]


def test_concurrent_writers_keep_one_contiguous_event_log(run):
    store, ctx = run
    errors = []

    def worker(index):
        mine = RunStore.open(ctx.case_root, ENGAGEMENT, store.root.name)
        try:
            for item in range(10):
                actions.execute(mine, "record_lead", {"title": f"L{index}-{item}", "question": "q"},
                                key=f"lead-{index}-{item}", ctx=ctx)
        except Exception as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert len(store.leads()) == 80
    seqs = [event["seq"] for event in store.events()]
    assert seqs == list(range(1, len(seqs) + 1))
    assert len(events(store, "lead_recorded")) == 80


def test_torn_event_tail_is_repaired_on_next_write(run):
    store, ctx = run
    with open(store.root / "events.jsonl", "ab") as handle:
        handle.write(b'{"seq": 99, "type": "partial')
    lead(store, ctx)
    kinds = [event["type"] for event in store.events()]
    assert "event_log_repaired" in kinds and kinds[-1] == "action_completed"
    assert [event["seq"] for event in store.events()] == list(range(1, len(kinds) + 1))


def test_scope_expiry_and_destructive_rules(run):
    store, ctx = run
    outside = actions.execute(store, "check_collection", {**COLLECT, "client_id": "C.9999"}, key="x", ctx=ctx)
    assert outside["status"] == "out_of_scope" and outside["question_id"] is None
    with pytest.raises(RunStoreError):
        grant(store, client_ids=["C.9999"])
    for rule in (dict(envelope=True, max_uses=1, client_ids=[CLIENT]), dict(max_uses=2, client_ids=[CLIENT]),
                 dict(max_uses=1)):
        with pytest.raises(RunStoreError, match="Destructive grants"):
            authority.add_grant(store, tier="destructive", actions=["cancel_flow"], granted_by="operator", **rule)
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(RunStoreError, match="already passed"):
        grant(store, expires_at=past)
    lapsed = grant(store)
    store.ledger.put_grant({**lapsed, "expires_at": past})  # the grant's time ran out after it was given
    decision = authority.check(store, action="ensure_collection", tier="bounded_remote",
                               target=authority.Target(client_ids=(CLIENT,)))
    assert not decision.allowed
    grant(store, artifacts=["Windows.System.Services"])
    allowed = authority.check(store, action="ensure_collection", tier="bounded_remote",
                              target=authority.Target(client_ids=(CLIENT,), artifacts=("Windows.System.Services",)))
    other = authority.check(store, action="ensure_collection", tier="bounded_remote",
                            target=authority.Target(client_ids=(CLIENT,), artifacts=("Windows.Memory.Acquisition",)))
    assert allowed.allowed and not other.allowed


def test_grant_tiers_match_the_catalogue_and_expiry_is_normalized(run):
    store, ctx = run
    with pytest.raises(RunStoreError, match="bounded_remote action"):
        grant(store, tier="expanding")
    with pytest.raises(RunStoreError, match="Unknown action"):
        grant(store, actions=["ensure_collection", "ensure_colection"])
    for bad in ("2026-01-01T18:00:00", "tomorrow", "2026-13-01T00:00:00Z", "", "  ",
                "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
        with pytest.raises(RunStoreError, match="expires_at"):
            grant(store, expires_at=bad)
    for uses in (0, -1):
        with pytest.raises(RunStoreError, match="max_uses"):
            grant(store, max_uses=uses)
    assert not store.grants(), "rejected grants record nothing"
    later = grant(store, expires_at="2999-01-01T18:00:00+02:00")
    assert later["expires_at"] == "2999-01-01T16:00:00Z"
    target = authority.Target(client_ids=(CLIENT,))
    assert authority.check(store, action="ensure_collection", tier="bounded_remote", target=target).allowed

    # A stored expiry that cannot be read never authorizes; only an absent one means no expiry.
    for unreadable in ("garbage", "2999-01-01T18:00:00", "", 0, False, "0001-01-01T00:00:00+01:00"):
        store.ledger.put_grant({**later, "expires_at": unreadable})
        assert not authority.check(store, action="ensure_collection", tier="bounded_remote", target=target).allowed
    store.ledger.put_grant({**later, "expires_at": None})
    assert authority.check(store, action="ensure_collection", tier="bounded_remote", target=target).allowed


def test_grants_name_what_each_action_reaches(run):
    store, ctx = run
    hunt = dict(tier="bounded_remote", actions=["hunt_retry_missing"], client_ids=[])
    refused = (
        (dict(client_ids=[]), "must name --client-id"),
        (dict(hunt_ids=["H.1"]), "--hunt-id does not narrow"),
        ({**hunt, "hunt_ids": []}, "must name --hunt-id"),
        ({**hunt, "hunt_ids": ["H.1"], "artifacts": ["Windows.System.Services"]}, "--artifact does not narrow"),
        ({**hunt, "hunt_ids": ["H.1"], "client_ids": [CLIENT]}, "--client-id does not narrow"),
        (dict(tier="expanding", actions=["hunt_create"], client_ids=[]), "must name the hunt's reach"),
        (dict(tier="expanding", actions=["hunt_create"], client_ids=[], artifacts=["Windows.System.Pslist"]),
         "must name the hunt's reach"),
        (dict(tier="expanding", actions=["hunt_create"], client_ids=[], artifacts=["os:any", "Windows.System.Pslist"]),
         "must name the hunt's reach"),
        (dict(tier="expanding", actions=["hunt_create"], client_ids=[], artifacts=["os:macos", "Windows.System.Pslist"]),
         "never targets os:macos"),
        (dict(tier="expanding", actions=["hunt_create"], client_ids=[], artifacts=["os:windows"]),
         "must name what the hunt runs"),
        (dict(tier="expanding", actions=["hunt_create"], client_ids=[CLIENT],
              artifacts=["os:windows", "Windows.System.Pslist"]), "--client-id does not narrow"),
    )
    for kwargs, message in refused:
        with pytest.raises(RunStoreError, match=message):
            grant(store, **kwargs)
    assert not store.grants()
    grant(store, **{**hunt, "hunt_ids": ["H.1"]})
    grant(store, tier="expanding", actions=["hunt_create"], client_ids=[],
          artifacts=["os:any", "label:pilot", "Windows.System.Pslist"])
    grant(store, artifacts=["Windows.System.Services", "collection:triage", "env:Days=3"])
    assert len(store.grants()) == 3


def test_grant_ledger_lives_outside_the_case_root_and_outranks_run_files(run, monkeypatch):
    store, ctx = run
    assert store.ledger.root.is_relative_to(authority_root())
    assert not store.ledger.root.is_relative_to(ctx.case_root)
    target = authority.Target(client_ids=(CLIENT,))

    # A grant written into the run folder is not authority, and the run's record API refuses it.
    forged = {"grant_id": "G.forged", "tier": "bounded_remote", "actions": ["ensure_collection"],
              "server_identity": "server-1", "org_id": "root", "client_ids": [CLIENT], "hunt_ids": [],
              "artifacts": [], "max_uses": None, "expires_at": None, "source": "operator", "revoked": False}
    (store.root / "grants.json").write_text(json.dumps({"G.forged": forged}))
    with store.writer(), pytest.raises(RunStoreError, match="Unknown record collection"):
        store.put_record("grants.json", "G.forged", forged)
    assert not store.grants()
    assert not authority.check(store, action="ensure_collection", tier="bounded_remote", target=target).allowed

    # Deleting intents and receipts does not give a use back.
    added = grant(store, max_uses=1)
    assert oct(store.ledger.root.stat().st_mode & 0o777) == "0o700"
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    assert actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)["status"] == "completed"
    for folder in ("intents", "receipts"):
        for path in (store.root / folder).iterdir():
            path.unlink()
    assert authority._uses(store, added["grant_id"]) == 1
    assert actions.execute(store, "ensure_collection", COLLECT, key="c2", ctx=ctx)["status"] == \
        "authorization_required"
    # The same key is reconciled from the ledger, never submitted again.
    present(monkeypatch)
    submit = Mock(side_effect=AssertionError("the ledger says this key may have run"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    replay = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    assert replay["status"] == "completed" and replay["reconciled"] is True
    assert events(store, "intent_restored")[-1]["data"]["ledger_status"] == "spent"
    submit.assert_not_called()


def test_a_spent_use_is_final_when_its_receipt_is_gone(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=1)
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    assert actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)["status"] == "completed"
    store.receipt_path("c1").unlink()
    present(monkeypatch, missing=["Windows.System.Services"])  # and the server no longer shows the flow
    submit = Mock(side_effect=AssertionError("a spent use is never submitted again"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    held = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    assert held["status"] == "reconcile_required"
    assert "receipt is missing" in store.questions()[held["question_id"]]["text"]
    assert store.ledger.use("c1")["status"] == "spent"
    with pytest.raises(RunStoreError, match="cannot be released"):
        store.ledger.settle("c1", "released")
    submit.assert_not_called()


def mismatched_flow(monkeypatch, ctx, *, created, state_flow=None):
    """The server holds a flow for the request recorded with other arguments: a near match, so missing."""
    state_file = ctx.case_root / "requests" / "r1.json"
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({"request_id": "r1", "artifact_flows": {
        "Windows.System.Services": {"flow_id": state_flow or ""}}}))

    def check(api, engagement, host, request, client=None):
        return {"request_id": "r1", "client_id": CLIENT, "state_file": str(state_file), "artifact_flows": [
            {"artifact": "Windows.System.Services", "flow_id": "", "near_match_mismatches": [
                {"flow_id": "F.7", "state": "FINISHED", "created": created, "mismatches": ["env"]}]}],
            "recovery_plan": {"reusable": [], "missing": ["Windows.System.Services"], "unresolved": [],
                              "failed": []}}

    monkeypatch.setattr(collection, "check_collection", check)
    monkeypatch.setattr(collection, "pending_submission_paths",
                        lambda *args: {"Windows.System.Services": ctx.case_root / "no-marker.json"})


def test_a_flow_the_server_recorded_with_other_arguments_is_never_resubmitted(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=3)
    now, old = datetime.now(timezone.utc).isoformat(), (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    cases = (("c1", now, None, "recorded with other arguments"),  # a near match since the intent
             ("c2", old, "F.7", "names flow F.7"))  # the saved request state names an acknowledged flow
    for key, created, state_flow, proof in cases:
        # ensure queued the flow and saved its ID, then found that the server recorded other arguments.
        submit = Mock(side_effect=RuntimeError("effective arguments differ from the request"))
        monkeypatch.setattr(collection, "ensure_collection", submit)
        with pytest.raises(RuntimeError):
            actions.execute(store, "ensure_collection", COLLECT, key=key, ctx=ctx)
        mismatched_flow(monkeypatch, ctx, created=created, state_flow=state_flow)
        held = actions.execute(store, "ensure_collection", COLLECT, key=key, ctx=ctx)
        assert held["status"] == "reconcile_required", held
        assert proof in store.questions()[held["question_id"]]["text"]
        assert submit.call_count == 1 and store.ledger.use(key)["status"] == "reserved"

    # A near match older than the intent, and a request state that names no flow, prove nothing was sent.
    monkeypatch.setattr(collection, "ensure_collection", Mock(side_effect=RuntimeError("connection reset")))
    with pytest.raises(RuntimeError):
        actions.execute(store, "ensure_collection", COLLECT, key="c3", ctx=ctx)
    mismatched_flow(monkeypatch, ctx, created=old)
    resubmit = Mock(return_value={"request_id": "r1", "artifact_flows": [{"artifact": "x", "flow_id": "F.8"}]})
    monkeypatch.setattr(collection, "ensure_collection", resubmit)
    assert actions.execute(store, "ensure_collection", COLLECT, key="c3", ctx=ctx)["status"] == "completed"
    assert resubmit.call_count == 1


def test_run_locks_and_use_bounds_live_in_the_ledger(run, monkeypatch):
    store, ctx = run
    with store.writer():
        assert (store.ledger.root / "run.lock").is_file()
    other = RunStore.open(ctx.case_root, ENGAGEMENT, store.root.name)
    with store.key_lock("k1") as held, other.key_lock("k1") as second:
        assert held and not second and (store.ledger.root / "keys" / "k1.lock").is_file()
    assert not list(store.root.rglob("*.lock")), "no lock a case-file writer can delete"
    assert oct((store.ledger.root / "keys").stat().st_mode & 0o777) == "0o700"

    single = grant(store, max_uses=1)["grant_id"]
    store.ledger.reserve("k1", grant_id=single, action="ensure_collection", input_sha256="a")
    with pytest.raises(RunStoreError, match="already holds"):
        store.ledger.reserve("k1", grant_id=single, action="ensure_collection", input_sha256="a")
    with pytest.raises(RunStoreError, match="no uses left"):
        store.ledger.reserve("k2", grant_id=single, action="ensure_collection", input_sha256="b")
    store.ledger.settle("k1", "released")
    store.ledger.reserve("k2", grant_id=single, action="ensure_collection", input_sha256="b")
    spare = grant(store)["grant_id"]
    with pytest.raises(RunStoreError, match="budget"):
        store.ledger.reserve("k3", grant_id=spare, action="ensure_collection", input_sha256="c",
                             max_remote_actions=1)


def test_max_actions_counts_actions_still_running(tmp_path, monkeypatch):
    from vraptor.investigate import views

    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="operator",
                            budgets={"max_actions": 2})
    ctx = actions.Context(actor="planner", case_root=tmp_path)
    with store.writer():  # another process started this action; its receipt comes later
        store.append_event("action_started", "other", {"key": "running", "action": "record_lead",
                                                       "input_sha256": "x"})
    lead(store, ctx, key="lead-1")
    assert views.status(store)["usage"]["actions"] == 2
    assert actions.execute(store, "record_lead", {"title": "t", "question": "q"}, key="lead-2",
                           ctx=ctx)["status"] == "budget_exhausted"
    assert actions.execute(store, "record_lead", {"title": "Service", "question": "Is it malicious?"},
                           key="lead-1", ctx=ctx)["replayed"] is True, "a key already counted replays"


def test_a_grant_recorded_without_its_event_is_repaired_before_any_action(run, monkeypatch):
    store, ctx = run
    lead_id = lead(store, ctx)
    denied = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx, lead_id=lead_id)
    assert denied["status"] == "authorization_required"
    original = RunStore.append_event

    def crash(self, event_type, actor, data):
        if event_type in {"grant_added", "grant_revoked"}:
            raise KeyboardInterrupt  # the process dies between the ledger write and the event
        return original(self, event_type, actor, data)

    monkeypatch.setattr(RunStore, "append_event", crash)
    with pytest.raises(KeyboardInterrupt):
        grant(store)
    monkeypatch.setattr(RunStore, "append_event", original)
    assert store.grants() and not events(store, "grant_added")
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    assert actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)["status"] == "completed"
    added = events(store, "grant_added")
    assert len(added) == 1 and added[0]["data"]["repaired"] is True
    assert store.questions()[denied["question_id"]]["status"] == "satisfied"
    assert store.leads()[lead_id]["status"] == "open"

    grant_id = added[0]["data"]["grant_id"]
    monkeypatch.setattr(RunStore, "append_event", crash)
    with pytest.raises(KeyboardInterrupt):
        authority.revoke_grant(store, grant_id, actor="operator")
    monkeypatch.setattr(RunStore, "append_event", original)
    lead(store, ctx, key="lead-2")
    revoked = events(store, "grant_revoked")
    assert len(revoked) == 1 and revoked[0]["data"] == {"grant_id": grant_id, "repaired": True}


def test_an_intent_edited_to_not_submitted_is_still_reconciled(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=1)
    monkeypatch.setattr(collection, "ensure_collection", Mock(side_effect=RuntimeError("connection dropped")))
    with pytest.raises(RuntimeError):
        actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    intent = store.read_intent("c1")
    assert intent["status"] == "uncertain" and store.ledger.use("c1")["status"] == "reserved"
    with store.writer():
        store.write_intent("c1", {**intent, "status": "not_submitted"})  # a run file edit claims nothing was sent
    present(monkeypatch, missing=["Windows.System.Services"], pending=True)
    submit = Mock(side_effect=AssertionError("an unknown outcome is never resubmitted"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    result = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    assert result["status"] == "reconcile_required" and store.read_intent("c1")["status"] == "uncertain"
    submit.assert_not_called()


def test_run_record_is_published_after_the_files_it_implies(tmp_path, monkeypatch):
    written = []
    original = RunStore._write

    def record(self, name, payload):
        written.append(name)
        return original(self, name, payload)

    monkeypatch.setattr(RunStore, "_write", record)
    RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="o")
    assert written[-1] == "run.json" and {"leads.json", "questions.json"} <= set(written[:-1])
    assert "grants.json" not in written, "grants live in the ledger, not the run folder"


def test_collection_types_and_parameters_are_limited_to_the_grant(run, monkeypatch):
    store, ctx = run
    submit = Mock(return_value={"artifact_flows": []})
    monkeypatch.setattr(collection, "ensure_collection", submit)
    for bad in ("Triage", "quick", "timeline", "exfiltration", "ALL"):
        with pytest.raises(actions.ActionError, match="Invalid input"):
            actions.execute(store, "ensure_collection", {"client_id": CLIENT, "collection_type": bad}, key="t1",
                            ctx=ctx)
    for inputs, message in (({"client_id": CLIENT, "collection_type": "registry", "env": ["A=1"]}, "registry"),
                            ({"client_id": CLIENT, "collection_type": "triage", "env": ["A=1"]}, "--env"),
                            ({"client_id": CLIENT, "collection_type": "registry",
                              "artifacts": ["Windows.System.Services"]}, "standalone")):
        with pytest.raises(actions.ActionError, match=message):
            actions.execute(store, "ensure_collection", inputs, key="t2", ctx=ctx)
    assert not store.intents() and not store.ledger.uses() and not store.questions(), "refused before authority"
    # Request rules can change after a submission, so a request that no longer builds proves nothing.
    assert actions._reconcile_collection(ctx, store, {"client_id": CLIENT, "collection_type": "registry",
                                                      "env": ["A=1"]}) is None

    grant(store, artifacts=["Windows.System.Services", "collection:triage"])
    with_env = {**COLLECT, "env": ["Days=30"]}
    assert actions.execute(store, "ensure_collection", with_env, key="e1", ctx=ctx)["status"] == \
        "authorization_required", "a parameter the grant does not list is outside it"
    assert actions.execute(store, "ensure_collection", {"client_id": CLIENT, "collection_type": "triage"},
                           key="e2", ctx=ctx)["status"] == "completed"
    grant(store, artifacts=["Windows.System.Services", "env:Days=30"])
    assert actions.execute(store, "ensure_collection", with_env, key="e1", ctx=ctx)["status"] == "completed"
    assert actions.execute(store, "ensure_collection", {**COLLECT, "env": ["Days=31"]}, key="e3",
                           ctx=ctx)["status"] == "authorization_required"
    assert submit.call_count == 2


def test_a_key_holding_an_unknown_remote_outcome_cannot_be_reused(run, monkeypatch):
    store, ctx = run
    grant(store)
    monkeypatch.setattr(collection, "ensure_collection", Mock(side_effect=RuntimeError("connection dropped")))
    with pytest.raises(RuntimeError):
        actions.execute(store, "ensure_collection", COLLECT, key="shared", ctx=ctx)
    with pytest.raises(actions.IdempotencyConflict):
        actions.execute(store, "record_lead", {"title": "t", "question": "q"}, key="shared", ctx=ctx)
    store.intent_path("shared").unlink()  # the ledger still holds the key
    with pytest.raises(actions.IdempotencyConflict):
        actions.execute(store, "record_lead", {"title": "t", "question": "q"}, key="shared", ctx=ctx)
    assert not store.leads()
    with pytest.raises(RunStoreError, match="lower-case"):
        actions.execute(store, "record_lead", {"title": "t", "question": "q"}, key="Shared", ctx=ctx)


def test_replay_repairs_an_intent_left_open_after_its_receipt(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=1)
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    original = RunStore.write_intent
    calls = []

    def crash_after_receipt(self, key, intent):
        calls.append(intent["status"])
        if intent["status"] == "completed":
            raise KeyboardInterrupt  # the receipt is written; the intent and ledger are not settled
        return original(self, key, intent)

    monkeypatch.setattr(RunStore, "write_intent", crash_after_receipt)
    with pytest.raises(KeyboardInterrupt):
        actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    monkeypatch.setattr(RunStore, "write_intent", original)
    assert store.read_receipt("c1") is not None and store.read_intent("c1")["status"] == "pending"
    assert store.ledger.use("c1")["status"] == "reserved"
    replay = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    assert replay["replayed"] is True
    assert store.read_intent("c1")["status"] == "completed" and store.ledger.use("c1")["status"] == "spent"
    assert [event["data"]["status"] for event in events(store, "intent_repaired")] == ["completed"]


def test_read_only_actions_cannot_mutate_remote_state(run, monkeypatch):
    store, ctx = run

    def mutate(*args, **kwargs):
        from vraptor.results import require_remote_mutation
        require_remote_mutation("ensure_collection")

    monkeypatch.setattr(collection, "check_collection", mutate)
    with pytest.raises(RuntimeError, match="forbids remote mutation"):
        actions.execute(store, "check_collection", COLLECT, key="check-1", ctx=ctx)
    assert store.read_receipt("check-1") is None


def test_dry_run_budget_and_closure(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="operator",
                            budgets={"max_remote_actions": 1})
    ctx = actions.Context(actor="planner", case_root=tmp_path, api_factory=lambda: nullcontext(Mock()))
    grant(store)
    preview = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx, dry_run=True)
    assert preview["status"] == "dry_run" and preview["authority"] == "granted"
    assert store.read_intent("c1") is None
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    assert actions.execute(store, "ensure_collection", COLLECT, key="c2", ctx=ctx)["status"] == "budget_exhausted"

    lead_id = lead(store, ctx)
    with pytest.raises(actions.ActionError, match="Open leads remain"):
        actions.execute(store, "close_run", {"criterion": "all_leads_closed_or_parked", "reason": "done"},
                        key="close-1", ctx=ctx)
    actions.execute(store, "update_lead", {"lead_id": lead_id, "status": "closed", "disposition": "benign"},
                    key="lead-close", ctx=ctx)
    actions.execute(store, "close_run", {"criterion": "all_leads_closed_or_parked", "reason": "done"},
                    key="close-2", ctx=ctx)
    assert store.run()["status"] == "closed"
    assert actions.execute(store, "check_collection", COLLECT, key="after", ctx=ctx)["status"] == "run_closed"


@pytest.fixture
def hex_partial_request(request, monkeypatch):
    """The A2 partial-report fixture with a Velociraptor-shaped client ID."""
    import test_request_partial_report as fixture

    monkeypatch.setattr(fixture, "CLIENT", "C.5e17")
    return request.getfixturevalue("partial_request")


def test_render_report_action_wraps_partial_report(hex_partial_request, tmp_path, monkeypatch):
    from test_request_partial_report import CASE, HOST as REPORT_HOST, REQUEST

    REPORT_CLIENT = "C.5e17"
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, CASE, goal="Current findings", skill_version="t", actor="operator", scope={
        "server_identity": "s", "org_id": "root", "clients": [{"client_id": REPORT_CLIENT, "hostname": REPORT_HOST}]})
    ctx = actions.Context(actor="planner", case_root=tmp_path)
    receipt = actions.execute(store, "render_report", {"client_id": REPORT_CLIENT, "request_id": REQUEST,
                                                       "output_dir": str(tmp_path / "out")}, key="report-1", ctx=ctx)
    manifest = json.loads(open(receipt["result"]["manifest"]).read())
    assert manifest["model_calls"] == manifest["acquisition_calls"] == 0
    assert len(receipt["result"]["report_sha256"]) == 64
    events_text = (store.root / "events.jsonl").read_text()
    assert "Unexpected service" not in events_text, "events carry identifiers, not report text"


def test_run_ids_and_layout_are_validated(tmp_path):
    with pytest.raises(RunStoreError):
        RunStore.open(tmp_path, ENGAGEMENT, "../escape")
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="o")
    assert store.root.parent == runs_dir(tmp_path, ENGAGEMENT)
    with pytest.raises(RunStoreError):
        RunStore.create(tmp_path, ENGAGEMENT, goal="g", skill_version="t", actor="o",
                        scope={**SCOPE, "clients": [{"client_id": "host01", "hostname": "x"}]})


def test_run_folder_edits_cannot_lift_budgets_or_reopen_a_run(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="operator",
                            budgets={"max_remote_actions": 1})
    ctx = actions.Context(actor="planner", case_root=tmp_path, api_factory=lambda: nullcontext(Mock()))
    grant(store)
    monkeypatch.setattr(collection, "ensure_collection", Mock(return_value={"artifact_flows": []}))
    actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx)
    record = json.loads((store.root / "run.json").read_text())
    (store.root / "run.json").write_text(json.dumps({**record, "budgets": {}}))
    assert actions.execute(store, "ensure_collection", COLLECT, key="c2", ctx=ctx)["status"] == "budget_exhausted"

    with store.writer():
        store.update_run(status="closed")
    (store.root / "run.json").write_text(json.dumps({**record, "status": "open"}))
    assert actions.execute(store, "check_collection", COLLECT, key="c3", ctx=ctx)["status"] == "run_closed"
    with store.writer(), pytest.raises(RunStoreError, match="final"):
        store.update_run(status="open")


def test_a_run_needs_its_ledger_in_this_environment(run, monkeypatch, tmp_path):
    store, ctx = run
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "other-state"))
    with pytest.raises(RunStoreError, match="no grant ledger"):
        RunStore.open(ctx.case_root, ENGAGEMENT, store.root.name)


def test_a_key_stays_bound_to_its_inputs_after_a_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="operator",
                            budgets={"max_actions": 1})
    ctx = actions.Context(actor="planner", case_root=tmp_path)
    with pytest.raises(actions.ActionError):
        actions.execute(store, "update_lead", {"lead_id": "L.missing", "add_evidence_refs": ["x"]}, key="k", ctx=ctx)
    with pytest.raises(actions.IdempotencyConflict):
        actions.execute(store, "record_lead", {"title": "t", "question": "q"}, key="k", ctx=ctx)


def test_closing_is_never_blocked_by_max_actions(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="operator",
                            budgets={"max_actions": 1})
    ctx = actions.Context(actor="planner", case_root=tmp_path)
    lead_id = lead(store, ctx)
    assert actions.execute(store, "record_lead", {"title": "t", "question": "q"}, key="l2",
                           ctx=ctx)["status"] == "budget_exhausted"
    actions.execute(store, "update_lead", {"lead_id": lead_id, "status": "closed", "disposition": "benign"},
                    key="close-lead", ctx=ctx)
    actions.execute(store, "close_run", {"criterion": "all_leads_closed_or_parked", "reason": "done"},
                    key="close-run", ctx=ctx)
    assert store.run()["status"] == "closed"


def test_only_a_repaired_grant_satisfies_questions_and_revoking_twice_keeps_the_first(run, monkeypatch):
    store, ctx = run
    lead_id = lead(store, ctx)
    denied = actions.execute(store, "ensure_collection", COLLECT, key="c1", ctx=ctx, lead_id=lead_id)
    question = denied["question_id"]
    single = grant(store, max_uses=1)
    assert store.questions()[question]["status"] != "open"
    # A second question the same grant covers: revoking it must not satisfy that question.
    with store.writer():
        store.put_record("questions.json", "Q.second", {
            **store.questions()[question], "question_id": "Q.second", "status": "open", "lead_ids": []})
    authority.revoke_grant(store, single["grant_id"], actor="alice")
    authority.revoke_grant(store, single["grant_id"], actor="bob")
    assert store.questions()["Q.second"]["status"] == "open"
    assert store.grants()[single["grant_id"]]["revoked_by"] == "alice"


def test_the_reconcile_window_starts_at_the_ledger_reservation(run, monkeypatch):
    store, ctx = run
    grant(store, max_uses=3)
    monkeypatch.setattr(collection, "ensure_collection", Mock(side_effect=RuntimeError("reset")))
    with pytest.raises(RuntimeError):
        actions.execute(store, "ensure_collection", COLLECT, key="w1", ctx=ctx)
    intent = store.read_intent("w1")
    with store.writer():  # a run-folder edit moves the intent time past the server's flow
        store.write_intent("w1", {**intent, "recorded_at": "2999-01-01T00:00:00+00:00"})
    mismatched_flow(monkeypatch, ctx, created=datetime.now(timezone.utc).isoformat())
    resubmit = Mock(return_value={"artifact_flows": []})
    monkeypatch.setattr(collection, "ensure_collection", resubmit)
    assert actions.execute(store, "ensure_collection", COLLECT, key="w1", ctx=ctx)["status"] == "reconcile_required"
    assert resubmit.call_count == 0


@pytest.mark.parametrize("value", ["inf", "Infinity", "1e400", "nan", "-inf"])
def test_non_finite_times_are_unknown(value):
    assert actions._epoch(value) is None


def test_flows_the_request_state_named_before_the_key_are_not_its_submission(run, monkeypatch):
    store, ctx = run
    grant(store)
    state = collection.get_request_state_path(ENGAGEMENT, HOST, collection.request_id_for_request(
        actions._collection_request(COLLECT)))
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({"request_id": "r0", "artifact_flows": {
        "Windows.System.Services": {"flow_id": "F.earlier"}}}))
    monkeypatch.setattr(collection, "ensure_collection", Mock(side_effect=RuntimeError("reset")))
    with pytest.raises(RuntimeError):
        actions.execute(store, "ensure_collection", COLLECT, key="b1", ctx=ctx)
    assert store.ledger.use("b1")["baseline"]["state_flows"] == ["F.earlier"]
    present(monkeypatch, missing=("Windows.System.Services",))
    old = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    mismatched_flow(monkeypatch, ctx, created=old)
    resubmit = Mock(return_value={"artifact_flows": []})
    monkeypatch.setattr(collection, "ensure_collection", resubmit)
    assert actions.execute(store, "ensure_collection", COLLECT, key="b1", ctx=ctx)["status"] == "completed"
    assert resubmit.call_count == 1


def test_damaged_run_records_are_listed_never_trusted(run, tmp_path):
    import os
    import signal

    from vraptor.investigate import views

    store, ctx = run
    parent = store.root.parent
    fifo = parent / "R.20260101T000000.0000f1f0"
    fifo.mkdir()
    os.mkfifo(fifo / "run.json")
    dangling = parent / "R.20260101T000000.000011cc"
    dangling.mkdir()
    (dangling / "run.json").symlink_to(tmp_path / "missing.json")
    signal.signal(signal.SIGALRM, lambda *args: pytest.fail("listing blocked on a FIFO"))
    signal.alarm(5)
    try:
        listing = views.list_runs(ctx.case_root, ENGAGEMENT)
    finally:
        signal.alarm(0)
    assert {fifo.name, dangling.name} <= set(listing["unreadable_runs"])
    assert [entry["run_id"] for entry in listing["runs"]] == [store.root.name]


def test_an_engagement_spelled_in_another_case_opens_the_same_run(run):
    from vraptor.investigate import views

    store, ctx = run
    upper = ENGAGEMENT.upper()
    assert [entry["run_id"] for entry in views.list_runs(ctx.case_root, upper)["runs"]] == [store.root.name]
    assert RunStore.open(ctx.case_root, upper, store.root.name).ledger.root == store.ledger.root
