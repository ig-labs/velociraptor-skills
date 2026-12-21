"""Offline automation checks against the real CLI, run ledger and planner graph."""
from contextlib import nullcontext
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from test_investigate_coverage import host as reviewed_host  # noqa: F401
from vraptor import api, cli
from vraptor.collect import requests as collection
from vraptor.investigate import actions, authority, automation, driver, host_pool, planner, views
from vraptor.investigate.store import RunStore, RunStoreError

CLIENT = "C.abc"
BASE = {"client_id": CLIENT}
DEFAULT = {"baseline": "triage", "bounds": {}, "required": []}


@pytest.fixture
def synthetic(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(driver.Binding, "connection", lambda *_: SimpleNamespace(api_client=tmp_path / "synthetic"))
    monkeypatch.setattr(api, "server_identity_for_path", lambda _: "fixture")
    monkeypatch.setattr(api, "VeloApiClient", lambda *a, **kw: nullcontext(
        SimpleNamespace(org_id="root", server_identity="fixture")))
    monkeypatch.setattr(collection, "get_client_by_id", lambda api, cid: collection.ClientRecord(cid, cid[2:], ""))

    def invoke(*argv, before=()):
        code = cli.main([*before, "investigate", *argv, "--case-root", str(tmp_path), "--id", "case", "--json",
                         "--no-log-file"])
        out, _ = capsys.readouterr()
        return code, json.loads(out)

    return invoke


def test_cli_approval_scope_and_revocation(synthetic, tmp_path):
    code, started = synthetic("start", "--client", CLIENT, "--goal", "Review", "--auto")
    assert code == 0, started
    assert started["automation"]["approval_reason"] == "standard"
    plan, = started["automation"]["plans"]
    assert len(plan["artifacts"]) == 12 and len(plan["urgent_artifacts"]) == 5
    assert sorted(g["max_uses"] for g in started["active_grants"]) == [1, 8]
    binding = driver.Binding("case", tmp_path)
    store = binding.open(started["run_id"])
    ctx = binding.context(store, actor="native")

    def decision(inputs):
        return actions.execute(store, "host_analysis", inputs, key="probe", ctx=ctx, dry_run=True)["status"]

    assert decision(plan["inputs"]) == "dry_run"
    for source in ("Windows.Network.NetstatEnriched", "Windows.System.Pslist"):
        inputs = {**BASE, "artifacts": [source]}
        assert decision(inputs) == "dry_run"
        assert decision({**inputs, "urgent_artifacts": [source]}) == "authorization_required"
        assert decision({**inputs, "env": ["Param=test"]}) == "authorization_required"
    assert decision({**BASE, "artifacts": ["Windows.NTFS.MFT"]}) == "authorization_required"
    assert decision({**BASE, "artifacts": ["Windows.Search.FileFinder"]}) == "authorization_required"
    for grant in started["active_grants"]:
        authority.revoke_grant(store, grant["grant_id"], actor="operator")
    code, result = synthetic("run", "--run", store.root.name)
    assert code == 2 and result["status"] == "authorization_required", result
    assert not views.active_grants(store) and not store.ledger.uses()
    assert Path(result["assessment_file"]).is_file()


def test_cli_large_plan_needs_explicit_approval(synthetic):
    hosts = [s for i in range(13) for s in ("--client", f"C.a{i}")]
    code, started = synthetic("start", *hosts, "--goal", "Review", "--auto")
    assert code == 0
    assert started["automation"]["approval_reason"] == "large_collection"
    assert not started["active_grants"]
    for _ in range(2):
        code, approved = synthetic("grant", "--run", started["run_id"], "--baseline", "--granted-by", "operator")
        assert code == 0 and len(approved["grants"]) == (0 if _ else 13), approved


def test_readonly_and_resume_restrictions(synthetic):
    code, state = synthetic("start", "--client", CLIENT, "--goal", "Read", "--auto", "--max-remote-actions", "0")
    assert code == 0 and state["workflow"]["baseline"] == "existing"
    assert not state["active_grants"] and not state["automation"]["plans"]
    for more in (["--baseline", "triage"], ["--max-model-tokens", "1"], ["--max-remote-actions", "2"],
                 ["--retry-failed-flow", "F.failed.H"]):
        assert synthetic("run", "--run", state["run_id"], *more)[0] == 1
    assert synthetic("grant", "--run", state["run_id"], "--baseline", "--granted-by", "operator")[0] == 1
    assert synthetic("start", "--client", CLIENT, "--goal", "Read", "--auto", before=("--no-log-file",))[0] == 1


def test_retry_needs_operator_resume_and_released_baseline(synthetic, tmp_path, monkeypatch):
    from dataclasses import replace

    retry = ("--retry-failed-flow", "F.failed.H")
    start = ("run", "--client", CLIENT, "--auto", "--goal", "Review")
    assert synthetic(*start, *retry)[0] == 1

    def blocked(ctx, store, inputs):
        raise actions.NotSubmitted("internal diagnostic, private-text")

    original = actions.CATALOGUE["host_analysis"]
    monkeypatch.setitem(actions.CATALOGUE, "host_analysis", replace(original, handler=blocked))
    _, failed = synthetic(*start)
    assert "private-text" not in json.dumps(failed)
    store = RunStore.open(tmp_path, "case", failed["run_id"])
    key = failed["actions"][0]["key"]
    resume = ("run", "--run", store.root.name)
    for extra in (("--run", store.root.name), retry, ("--retry-failed-flow", "invalid")):
        assert synthetic(*resume, *retry, *extra)[0] == 1
    assert synthetic(*resume, *retry, before=("--no-log-file",))[0] == 1
    authority.revoke_grant(store, store.ledger.use(key)["grant_id"], actor="operator")
    assert synthetic(*resume, *retry)[0] == 1
    assert store.ledger.use_count() == 0
    assert not any(e["type"] == "flow_retry_approved" for e in store.events())


def test_unsupported_filter_fails_before_dispatch(synthetic):
    code, state = synthetic("start", "--client", CLIENT, "--auto", "--goal", "Bounded",
                            "--time-after", "2026-01-01T00:00:00Z", "--time-field", "EventTime")
    assert code == 0 and state["automation"]["errors"] and not state["active_grants"], state


def _model(monkeypatch, outputs):
    pytest.importorskip("deepagents")
    from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
    from langchain_core.messages import AIMessage

    class Chat(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kwargs):
            assert {t.name for t in tools} <= set(automation.GoalSession.names)
            return self

    responses = [AIMessage(content=item) if isinstance(item, str) else AIMessage(content="", tool_calls=[
        {"name": item[0], "args": item[1], "id": f"call_{i}"}]) for i, item in enumerate(outputs)]
    model = Chat(responses=responses)
    monkeypatch.setattr(planner, "prepare", lambda profile: model)
    return model


def _proposal(key):
    return {"assessment": "Execution reviewed. See the cited source.", "contradictions": [],
            "answers": [{"index": 0, "disposition": "supported", "answer": "Reviewed one row.", "keys": [key]}]}


def test_an_unsubstantiated_answer_never_marks_goal_satisfied(synthetic, monkeypatch):
    _model(monkeypatch, ["Everything is fine"])
    code, result = synthetic("run", "--client", CLIENT, "--baseline", "existing", "--goal", "Review",
                             "--playbook", "exfiltration")
    assert code == 2 and result["status"] == "evidence_exhausted", result
    assert len(result["questions"]) == 5 and not result["goal_satisfied"] and result["model_turns"] == 2
    assert json.loads(Path(result["assessment_file"]).read_text())["goal_satisfied"] is False


def test_goal_loop_persists_evidence_and_resumes_without_repeating(tmp_path, monkeypatch, request):
    from dataclasses import replace

    host = request.getfixturevalue("reviewed_host")
    store = host.store
    binding = driver.Binding("case", tmp_path)
    with store.writer():
        store.update_run(workflow={**DEFAULT, "baseline": "existing"}, budgets={"max_remote_actions": 0})
    inputs = {**BASE, "request_id": "req", "question": "Review execution"}
    pinned = dict(inputs, expected_flow_set=collection.saved_flow_set_digest(json.loads(host.state.read_text())))
    job = automation._job("analyze_request", pinned)

    def existing(ctx, store, supplied):
        assert supplied == pinned
        return host.receipt["result"]

    spec = actions.CATALOGUE["analyze_request"]
    monkeypatch.setitem(actions.CATALOGUE, "analyze_request", replace(spec, handler=existing))
    _model(monkeypatch, [
        ("evaluate_goal", _proposal("fabricated")),
        ("analyze_request", inputs), "Interim answer only.",
        ("render_report", {**BASE, "request_id": "req"}),
        ("evaluate_goal", _proposal(job["key"])),
    ])
    result = automation.drive(binding, store, max_steps=2)
    assert result["status"] == "awaiting_review", result
    assert result["goal_satisfied"] and result["usage"]["remote_actions"] == 0
    assert result["model_turns"] == 5, result["steps"]
    assert result["reviews"][job["key"]]["verified"]
    report = views.report(store)["automation"]["assessment"]
    assert report["answers"] == result["answers"]
    assert automation.drive(binding, store)["model_turns"] == 0
    path = Path(result["assessment_file"])
    path.write_text("{}")
    with pytest.raises(RunStoreError, match="digest"):
        views.report(store)


@pytest.mark.parametrize("args", [
    ["--baseline", "existing", "--baseline", "triage"],
    ["--max-remote-actions", "0", "--max-remote-actions", "1"],
    ["--max-model-tokens=0", "--max-model-tokens=500000"],
    ["--time-before", "2026-01-03", "--time-before", "2026-02-01"],
])
def test_conflicting_policy_is_rejected_before_creation(synthetic, tmp_path, args):
    assert synthetic("start", "--auto", "--client", CLIENT, "--goal", "Read", *args)[0] == 1
    assert not (tmp_path / "case" / "runs").exists()


def test_reinitialization_does_not_reissue_revoked_grants(synthetic, tmp_path):
    _, started = synthetic("start", "--auto", "--client", CLIENT, "--goal", "Review")
    binding = driver.Binding("case", tmp_path)
    store = binding.open(started["run_id"])
    for grant in started["active_grants"]:
        authority.revoke_grant(store, grant["grant_id"], actor="operator")
    automation.prepare_baseline(binding, store)
    assert not views.active_grants(store)


def test_action_recovery_only_reuses_confirmed_flows(monkeypatch, synthetic):
    code, started = synthetic("start", "--auto", "--client", CLIENT, "--goal", "Review")
    assert code == 0
    log = []

    def execute(binding, store, jobs, **kwargs):
        job, = jobs
        log.append(job)
        result = {**BASE, "request_id": "req", "exit_code": 2}
        if len(log) == 1:
            result.update(expected_flow_set="f" * 64, status="analysis_pending")
        else:
            result.update(status="failed", failed_stages=[{"stage": "synthesis"}])
        return [{"key": job["key"], "action": job["action"], "status": "completed", "result": result}]

    monkeypatch.setattr(host_pool, "execute_hosts", execute)
    _model(monkeypatch, ["Blocked on synthesis"])
    code, result = synthetic("run", "--run", started["run_id"])
    assert code == 2 and not result["goal_satisfied"], result
    assert [job["action"] for job in log] == ["host_analysis", "analyze_request", "analyze_request"]
    assert log[-1]["inputs"]["retry_failed"] is True
    assert all(j["inputs"]["expected_flow_set"] == "f" * 64 for j in log[1:])
    assert not result["progress"]["verified_hosts"]


def test_no_model_spend_when_all_work_is_waiting(synthetic, monkeypatch, tmp_path):
    def execute(binding, store, jobs, **kwargs):
        return [{"key": jobs[0]["key"], "action": "host_analysis", "status": "completed", "result": {
            **BASE, "request_id": "req", "pending_flow_ids": ["F.123"], "expected_flow_set": "f" * 64,
            "next_check_in_seconds": 60}}]

    monkeypatch.setattr(host_pool, "execute_hosts", execute)
    monkeypatch.setattr(planner, "prepare", lambda *a: pytest.fail("No planner call while waiting"))
    monkeypatch.setattr(automation, "sleep", lambda seconds: (_ for _ in ()).throw(KeyboardInterrupt))
    code, result = synthetic("run", "--auto", "--client", CLIENT, "--goal", "Review")
    assert code == 2 and result["status"] == "interrupted" and not result["model_turns"]
    store = RunStore.open(tmp_path, "case", result["run_id"])
    state = automation._state(store)
    followup = next(j for j in state["jobs"].values() if j["action"] == "analyze_request")
    assert followup["ready_at"] > automation.time() + 50


@pytest.fixture
def native_baseline(tmp_path, monkeypatch, capsys):
    from test_host_group_workflow import CLIENT as cid, FLOW_IDS, HOSTNAME, HostReplay
    from test_core_collection_analysis_cli import execution_spec
    from vraptor.analyze import command

    names = collection.build_request("triage", [], []).requested_artifacts
    for i, name in enumerate(names):
        monkeypatch.setitem(FLOW_IDS, name, f"F.triage{i}")
    server = HostReplay(tmp_path, names)
    context = SimpleNamespace(case_root=tmp_path, engagement_id="case", server_profile="fixture",
                              api_client=tmp_path / "mock.yaml", state_path=tmp_path / "engagement.json")
    client = collection.ClientRecord(cid, HOSTNAME, "", "client_id", cid)
    monkeypatch.setattr(api, "VeloApiClient", lambda *a, **kw: nullcontext(server))
    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **kw: nullcontext(server))
    monkeypatch.setattr(api, "server_identity_for_path", lambda _: server.server_identity)
    monkeypatch.setattr(command.engagement_context, "resolve", lambda **kw: context)
    monkeypatch.setattr(collection, "get_client_by_id", lambda *a, **kw: client)
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    monkeypatch.setattr(command, "resolve_agent_execution", lambda: execution_spec(
        enabled=True, provider="openai", model="gpt-5.6-luna", reasoning_effort="high",
        timeout_seconds=600, max_retries=2, max_concurrency=2))
    monkeypatch.setattr(command, "create_agent_runner", lambda *a, **kw: server)

    def prepare(profile):
        assert server.calls.count("triage") == len(names)
        return SimpleNamespace(model_name="offline")

    def invoke(session, model, context):
        reviews = json.loads(context)["objective"]["reviews"]
        key, = reviews
        assert reviews[key]["verified"]
        session.dispatch("render_report", {"client_id": cid, "request_id": reviews[key]["request_id"]})
        return session.dispatch("evaluate_goal", _proposal(key))

    monkeypatch.setattr(planner, "prepare", prepare)
    monkeypatch.setattr(planner, "_invoke", invoke)

    def run(*args):
        if not args or args == ("--no-auto-retry",):
            args = ("--client", cid, "--auto", "--goal", "Review host", *args)
        code = cli.main(["investigate", "run", "--id", "case", "--case-root", str(tmp_path),
                         *args, "--json", "--no-log-file"])
        out, _ = capsys.readouterr()
        return code, json.loads(out)

    return server, run


def test_native_cli_baseline_uses_real_host_engine_then_planner(native_baseline):
    server, run = native_baseline
    code, result = run()
    assert code == 0, (result, server.calls, server.reads)
    assert result["goal_satisfied"] and result["progress"]["verified_hosts"] == 1
    assert result["usage"]["remote_actions"] == 1
    assert set(server.reads) == set(server.inventory)


@pytest.fixture
def selective_baseline(native_baseline, monkeypatch):
    from test_host_group_workflow import FLOW_IDS

    server, run = native_baseline
    names = server.inventory
    reused, failed = names[:4], names[4:7]
    queued = []
    query = server.query_file

    def transport(name, env, **kwargs):
        if name == "list_flows.vql":
            prior = {"session_id": "F.failed.H", "state": "ERROR", "RequestedArtifacts": failed}
            return [prior, *(server.flow_row(a) for a in reused + queued)]
        if name == "queue_collect_client.vql":
            artifact, = json.loads(env["Artifacts"])
            queued.append(artifact)
            return [{"flow_id": FLOW_IDS[artifact]}]
        if name == "get_flow.vql":
            assert set(json.loads(env["flow_ids"])) <= {FLOW_IDS[a] for a in reused + queued}
        return query(name, env, **kwargs)

    monkeypatch.setattr(server, "query_file", transport)
    return server, run, reused, failed, queued


def test_approved_baseline_retries_once_and_recovers_without_operator(selective_baseline):
    server, run, reused, failed, queued = selective_baseline
    code, result = run()
    assert code == 0 and result["goal_satisfied"], result
    store = RunStore.open(server.root, "case", result["run_id"])
    action, = result["actions"]
    assert action["automatic_retry"]["flow_ids"] == ["F.failed.H"]
    assert [s["status"] for s in result["steps"][:2]] == ["action_failed", "completed"]
    assert len(queued) == 8 and set(queued) == set(server.inventory) - set(reused)
    assert set(failed) <= set(queued) and store.ledger.use_count() == 1
    assert run("--run", store.root.name)[1]["steps"] == []
    assert len([e for e in store.events() if e["type"] == "baseline_retry_scheduled"]) == 1
    assert not any(e["type"] == "flow_retry_approved" for e in store.events())
    target = store.ledger.use(action["key"])["baseline"]
    assert not authority.check(store, action="host_analysis", tier="bounded_remote", replacement_for=action["key"],
                               target=authority.Target(client_ids=(target["client_id"],),
                                                       artifacts=tuple(target["grant_labels"]))).allowed


def test_chat_shows_automatic_retry_and_takes_questions_without_approval(selective_baseline, capsys, monkeypatch):
    from test_host_group_workflow import CLIENT as cid

    server, _, reused, _, queued = selective_baseline
    monkeypatch.setattr(sys, "stdin", io.StringIO("/ask What was reviewed?\n/exit\n"))
    code = cli.main(["investigate", "run", "--id", "case", "--case-root", str(server.root),
                     "--client", cid, "--auto", "--goal", "Review host", "--chat", "--no-log-file"])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    assert err.count("Automatic baseline retry 1/1") == 1 and "F.failed.H" in err
    assert "Approval >" not in err and "Review coverage" in err
    assert sorted(queued) == sorted(set(server.inventory) - set(reused))


def test_legacy_approval_cannot_gain_a_retry_on_resume(selective_baseline):
    server, run, _, _, queued = selective_baseline
    code, result = run("--no-auto-retry")
    assert code == 2 and not queued
    store = RunStore.open(server.root, "case", result["run_id"])
    workflow = store.run()["workflow"]
    assert workflow.pop("auto_retry") is False
    with store.writer():
        store.update_run(workflow=workflow)
    assert run("--run", store.root.name)[0] == 2 and not queued
    # A case-local edit cannot add authority to the private ledger.
    with store.writer():
        store.update_run(workflow={**workflow, "auto_retry": True})
    assert run("--run", store.root.name)[0] == 2 and not queued
    assert not any(e["type"] == "baseline_retry_scheduled" for e in store.events())


@pytest.mark.parametrize("change", ["before_preview", "after_preview", "stopped", "uncertain"])
def test_automatic_retry_fails_closed_on_inventory_drift(selective_baseline, monkeypatch, change):
    server, run, reused, _, queued = selective_baseline
    query = server.query_file
    reads = 0

    def transport(name, env, **kwargs):
        nonlocal reads
        if name == "list_flows.vql":
            reads += 1
            if (reads, change) in ((2, "before_preview"), (3, "after_preview")):
                reused.pop()
            flows = query(name, env, **kwargs)
            if change in ("stopped", "uncertain"):
                flows[0]["state"] = "STOPPED" if change == "stopped" else "UNKNOWN"
            return flows
        return query(name, env, **kwargs)

    monkeypatch.setattr(server, "query_file", transport)
    code, result = run()
    assert code == 2 and result["status"] == "action_failed" and not queued
    if change == "after_preview":
        assert run("--run", result["run_id"])[0] == 2 and not queued
        store = RunStore.open(server.root, "case", result["run_id"])
        assert len([e for e in store.events() if e["type"] == "baseline_retry_scheduled"]) == 1
    else:
        assert "automatic_retry" not in result["actions"][0]


@pytest.mark.parametrize("budget,delayed,replacement_failed", [
    pytest.param(1, False, False, id="no-budget"),
    pytest.param(2, False, False, id="immediate"),
    pytest.param(2, True, False, id="after-poll"),
    pytest.param(3, True, True, id="failed-replacement-with-spare-budget"),
])
def test_new_terminal_failure_keeps_original_receipt_and_charges_replacement(
        native_baseline, monkeypatch, budget, delayed, replacement_failed):
    from test_host_group_workflow import FLOW_IDS, CLIENT as cid
    from vraptor.investigate import host_action

    server, run = native_baseline
    artifact = server.inventory[0]
    queued = []
    query = server.query_file
    pending = delayed
    if delayed:
        # Complete the first foreground check while the flow is still running.
        # Move the scheduler's clock to its next check without a real sleep.
        argv = host_action.argv
        clock = automation.time()

        def advance(seconds):
            nonlocal clock, pending
            assert queued == [artifact]
            clock += seconds
            pending = False

        monkeypatch.setattr(host_action, "argv", lambda *args: [*argv(*args), "--poll-timeout-seconds", "0"])
        monkeypatch.setattr(automation, "time", lambda: clock)
        monkeypatch.setattr(automation, "sleep", advance)

    def transport(name, env, **kwargs):
        if name == "queue_collect_client.vql":
            assert json.loads(env["Artifacts"]) == [artifact]
            queued.append(artifact)
            return [{"flow_id": "F.broken" if len(queued) == 1 else FLOW_IDS[artifact]}]
        if name in {"list_flows.vql", "get_flow.vql"}:
            flows = [f for f in query(name, env, **kwargs) if f["session_id"] != FLOW_IDS[artifact] or len(queued) > 1]
            if replacement_failed:
                for flow in flows:
                    if flow["session_id"] == FLOW_IDS[artifact]:
                        flow.update(state="ERROR", artifacts_with_results=[], total_collected_rows=0)
            if queued and (name == "list_flows.vql" or "F.broken" in json.loads(env["flow_ids"])):
                flows.append({"session_id": "F.broken", "state": "RUNNING" if pending else "ERROR",
                              "RequestedArtifacts": [artifact]})
            return flows
        return query(name, env, **kwargs)

    monkeypatch.setattr(server, "query_file", transport)
    monkeypatch.setattr(planner, "prepare", lambda _: object())
    monkeypatch.setattr(planner, "_invoke", lambda *args: "Review pending")
    _, result = run("--client", cid, "--auto", "--goal", "Review host", "--max-remote-actions", str(budget))
    store = RunStore.open(server.root, "case", result["run_id"])
    key = automation._state(store)["baseline"][0]
    first = store.read_receipt(key)
    assert first["result"]["artifact_flows"][artifact] == "F.broken"
    expected = min(2, budget)
    assert queued == [artifact] * expected and store.ledger.use_count() == expected, result
    if delayed:
        assert first["result"]["pending_flow_ids"] == ["F.broken"]
        assert [step["action"] for step in result["steps"][:3]] == [
            "host_analysis", "analyze_request", "host_analysis"]
        poll = store.read_receipt(result["steps"][1]["key"])
        assert poll["result"]["expected_flow_set"] == first["result"]["expected_flow_set"]
        assert poll["result"]["request_id"] == first["result"]["request_id"] and poll["result"]["exit_code"] != 0
        assert not poll["result"].get("pending_flow_ids") and result["steps"][1]["automatic_retry"]
    if expected == 2:
        with pytest.raises(RunStoreError, match="proposed host"):
            automation.approve(store, key + "-retry", "operator", None)
        replacement = store.read_receipt(key + "-retry")
        assert replacement["result"]["replaced_flow_ids"] == ["F.broken"]
        assert replacement["result"]["submission_count"] == 1
        assert replacement["result"]["artifact_flows"][artifact] == FLOW_IDS[artifact]
        assert store.ledger.use(key + "-retry")["retry_of"] == key
        if replacement_failed:
            assert not result["goal_satisfied"] and replacement["result"]["exit_code"] != 0
    else:
        assert any("budget" in gap for gap in result["gaps"])
    _, resumed = run("--run", result["run_id"])
    assert store.read_receipt(key) == first and queued == [artifact] * expected
    assert resumed["usage"]["remote_actions"] == store.ledger.use_count() == expected
    assert all(step["action"] != "host_analysis" for step in resumed["steps"])
    if replacement_failed:
        assert store.read_receipt(key + "-retry") == replacement
        assert resumed["progress"]["hosts_with_gaps"] == 1 and not resumed["goal_satisfied"]
    assert len([e for e in store.events() if e["type"] == "baseline_retry_scheduled"]) == expected - 1


def test_selective_flow_retry_resumes_same_baseline_after_multiple_preflight_failures(selective_baseline):
    server, run, _, failed, queued = selective_baseline
    names = server.inventory
    code, result = run("--no-auto-retry")
    assert code == 2 and result["status"] == "action_failed", result
    resume = ("--run", result["run_id"])
    store = RunStore.open(server.root, "case", result["run_id"])
    key = result["actions"][0]["key"]
    grant_id = store.ledger.use(key)["grant_id"]
    for attempt in (result, run(*resume)[1]):
        action, = attempt["actions"]
        assert action["key"] == key and action["error_class"] == "NotSubmitted"
        assert attempt["usage"]["remote_actions"] == attempt["model_turns"] == 0
        assert attempt["steps"][0]["key"] == key
        recovery = action["recovery"]
        assert recovery["counts"] == {"reusable": 4, "failed": 3, "missing": 5, "unresolved": 0}
        assert sorted((b["artifact"], b["flow_id"], b["retryable"]) for b in recovery["blocked"]) == [
            (a, "F.failed.H", True) for a in sorted(failed)]
    code, stale = run(*resume, "--retry-failed-flow", "F.wrong.H")
    assert code == 2 and stale["actions"][0]["recovery"]["reason"] == "retry_selection_changed"
    assert automation.summary(store)["plans"][0]["recovery"] == stale["actions"][0]["recovery"]
    assert queued == server.calls == server.reads == []
    assert store.ledger.use_count(grant_id) == 0

    with store.key_lock(key) as held:
        assert held
        assert run(*resume)[1]["status"] == "in_progress"
    assert run(*resume)[1]["actions"][0]["recovery"]["reason"] == "failed_prior_flow"

    code, recovered = run(*resume, "--retry-failed-flow", "F.failed.H")
    assert code == 0 and recovered["goal_satisfied"], recovered
    assert recovered["actions"][0]["key"] == key
    assert "recovery" not in recovered["actions"][0]
    assert recovered["usage"]["remote_actions"] == store.ledger.use_count(grant_id) == 1
    receipt = store.read_receipt(key)["result"]
    assert receipt["submission_count"] == 8 and receipt["replaced_flow_ids"] == ["F.failed.H"]
    assert {a for a, decision in receipt["reuse_decisions"].items()
            if decision == "replaced_failed_exact_flow"} == set(failed)
    assert run(*resume)[1]["steps"] == []
    assert run(*resume, "--retry-failed-flow", "F.failed.H")[0] == 1
    assert sorted(queued) == sorted(names[4:])
    assert sorted(server.reads) == sorted(names)


@pytest.fixture
def blocked_console(selective_baseline, monkeypatch, capsys):
    server, run, reused, _, queued = selective_baseline
    failure = host_pool._failure

    def legacy_failure(*args, **kwargs):
        receipt = failure(*args, **kwargs)
        receipt.pop("recovery", None)
        return receipt

    # Older runs persisted only NotSubmitted. Keep their original report digest intact.
    with monkeypatch.context() as legacy:
        legacy.setattr(host_pool, "_failure", legacy_failure)
        code, result = run()
    action, = result["actions"]
    assert code == 2 and action["error_class"] == "NotSubmitted" and "recovery" not in action
    store = RunStore.open(server.root, "case", result["run_id"])
    key = action["key"]
    execute = host_pool.execute_hosts

    def inline(*args, on_wait=None, **kwargs):
        # Keep the in-memory transport in this process, even for the fake TTY.
        return execute(*args, **kwargs)

    monkeypatch.setattr(host_pool, "execute_hosts", inline)

    def chat(answer=None, *, before_answer=None):
        preview = None

        class Terminal(io.StringIO):
            def isatty(self):
                return True

            def readline(self):
                nonlocal preview
                line = super().readline()
                if answer is not None and line == answer + "\n":
                    preview = stderr.getvalue(), list(queued), store.events()
                    if before_answer:
                        before_answer()
                return line

        stderr = Terminal()
        monkeypatch.setattr(sys, "stderr", stderr)
        lines = "/retry\n" + ("" if answer is None else answer + "\n") + "/exit\n"
        monkeypatch.setattr(sys, "stdin", Terminal(lines))
        code = cli.main(["investigate", "run", "--id", "case", "--case-root", str(server.root),
                         "--run", store.root.name, "--chat", "--no-log-file"])
        output = capsys.readouterr().out
        assert "NotSubmitted" in output and "submitted no collection" in output and "/retry" in output
        if answer is not None:
            assert preview is not None, stderr.getvalue()
            prompt, submissions, events = preview
            assert "Reusable 4 | Failed 3 | Missing 5 | Unresolved 0" in prompt
            assert "Approval >" in prompt and "Proposed submissions 8" in prompt
            assert "F.failed.H" in prompt and all(a in prompt for a in server.inventory)
            assert not submissions and not any(e["type"] == "flow_retry_approved" for e in events)
        return code, stderr.getvalue()

    return SimpleNamespace(store=store, key=key, server=server, queued=queued, reused=reused, chat=chat)


@pytest.mark.parametrize("answer", ["", "retry", "/continue"])
def test_console_retry_requires_explicit_confirmation(blocked_console, answer):
    case = blocked_console
    before = case.store.ledger.use(case.key)
    assert case.chat(answer)[0] == 2
    assert case.queued == case.server.reads == case.server.calls == []
    assert case.store.ledger.use(case.key) == before and not case.store.leads()
    assert not any(e["type"] == "flow_retry_approved" for e in case.store.events())


def test_console_retry_previews_legacy_blocker_then_resumes_original_action(blocked_console):
    case = blocked_console
    store, key = case.store, case.key
    assert case.chat("RETRY")[0] == 0
    approval, = [e for e in store.events() if e["type"] == "flow_retry_approved"]
    assert approval["actor"] == "operator" and approval["data"]["key"] == key
    assert approval["data"]["source"] == "console" and approval["data"]["flow_ids"] == ["F.failed.H"]
    assert sorted(a for a, kind, _ in approval["data"]["inventory"] if kind != "reusable") == sorted(case.queued)
    assert sorted(case.queued) == sorted(case.server.inventory[4:])
    assert sorted(case.server.reads) == sorted(case.server.inventory)
    assert store.read_receipt(key)["result"]["submission_count"] == 8
    assert store.ledger.use_count() == 1 and not store.leads()
    assert automation.summary(store, report=True)["assessment"]["goal_satisfied"]


def test_console_retry_rejects_wider_inventory_even_with_same_failed_flow(blocked_console):
    case = blocked_console
    assert case.chat("RETRY", before_answer=case.reused.pop)[0] == 2
    assert case.queued == case.server.reads == case.server.calls == []
    assert case.store.ledger.use_count() == 0 and case.store.read_receipt(case.key) is None
    assert automation.summary(case.store)["plans"][0]["recovery"]["reason"] == "inventory_changed"


def test_console_retry_rechecks_grant_after_prompt(blocked_console):
    case = blocked_console
    grant = case.store.ledger.use(case.key)["grant_id"]

    def revoke():
        authority.revoke_grant(case.store, grant, actor="operator")

    assert case.chat("RETRY", before_answer=revoke)[0] == 2
    assert case.store.grants()[grant]["revoked"] and not case.store.ledger.use_count()
    assert case.queued == case.server.reads == case.server.calls == []
    assert not any(e["type"] == "flow_retry_approved" for e in case.store.events())


def test_console_retry_cannot_substitute_an_overlapping_grant(blocked_console):
    case = blocked_console
    grant = case.store.ledger.use(case.key)["grant_id"]
    authority.revoke_grant(case.store, grant, actor="operator")
    assert automation.approve(case.store, None, "operator", None)["grants"]
    code, prompt = case.chat()
    assert code == 2 and "original baseline grant changed" in prompt and "Approval >" not in prompt
    assert not case.queued and not case.store.ledger.use_count()


def test_console_retry_with_pending_submission_never_prompts(blocked_console):
    from test_host_group_workflow import CLIENT as cid, HOSTNAME

    case = blocked_console
    client = collection.ClientRecord(cid, HOSTNAME, "")
    request = collection.build_request("triage", [], [])
    pending = collection.pending_submission_paths("case", HOSTNAME, client, request)
    marker = pending[request.expected_specs[-1].label]
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("{}")
    code, prompt = case.chat()
    assert code == 2 and "Unresolved 1" in prompt and "Approval >" not in prompt
    assert marker.read_text() == "{}" and not case.store.ledger.use_count()
    assert case.queued == case.server.reads == case.server.calls == []
    assert not any(e["type"] == "flow_retry_approved" for e in case.store.events())


def test_targeted_collection_parks_expensive_work_and_continues_other_leads(synthetic, tmp_path, monkeypatch):
    from dataclasses import replace

    called = []

    def execute(ctx, store, inputs):
        called.append(inputs)
        return {**BASE, "request_id": ctx.host_selection["request_id"], "status": "complete_with_failures",
                "exit_code": 2, "review_complete": False}

    monkeypatch.setitem(actions.CATALOGUE, "host_analysis", replace(actions.CATALOGUE["host_analysis"], handler=execute))
    _model(monkeypatch, [
        ("host_analysis", {**BASE, "artifacts": ["Windows.NTFS.MFT"], "question": "Review files"}),
        ("host_analysis", {**BASE, "artifacts": ["Windows.System.Services"], "question": "Review services"}),
        "Still checking files.",
        "Transfer unresolved.",
    ])
    code, result = synthetic("run", "--client", CLIENT, "--auto", "--goal", "Assess staging")
    assert code == 2 and result["status"] == "authorization_required", result
    assert len(called) == 2 and called[-1]["artifacts"] == ["Windows.System.Services"]
    assert result["usage"]["remote_actions"] == 2
    run = result["run_id"]
    store = RunStore.open(tmp_path, "case", run)
    pending, = [p for p in automation.summary(store)["plans"] if p["status"] == "authorization_required"]
    assert pending["artifacts"] == ["Windows.NTFS.MFT"]
    assert synthetic("grant", "--run", run, "--pending-key", "other", "--granted-by", "test")[0] == 1
    code, approval = synthetic("grant", "--run", run, "--pending-key", pending["key"], "--granted-by", "test")
    assert code == 0 and approval["grants"][0]["max_uses"] == 1
    _model(monkeypatch, ["Evidence incomplete."])
    code, result = synthetic("run", "--run", run)
    assert code == 2 and not result["goal_satisfied"]
    assert len(called) == 3 and called[-1]["artifacts"] == ["Windows.NTFS.MFT"]
    assert result["usage"]["remote_actions"] == 3


def test_rejected_assessment_can_recover_and_page_inventory(synthetic, monkeypatch):
    _model(monkeypatch, [("evaluate_goal", {**_proposal("fake"), "assessment": " "}),
                         ("request_inventory", {"offset": 0}), "No evidence available.", "No evidence available."])
    code, result = synthetic("run", "--client", CLIENT, "--baseline", "existing", "--goal", "Assess")
    assert code == 2 and result["status"] == "evidence_exhausted"
    assert [s["status"] for s in result["steps"]][:2] == ["rejected", "completed"]
