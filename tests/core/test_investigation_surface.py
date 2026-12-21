"""B2 CLI surface: the CLI and in-process callers share one catalogue, one action path and one receipt."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import vraptor.api as api_module
from vraptor.collect import requests as collection
from vraptor.investigate import actions, authority, cli, driver, views
from vraptor.investigate.store import RunStore, RunStoreError

ENGAGEMENT = "synthetic-case"
CLIENT = "C.1234"
HOST = "host01"
SERVER = "server-1"
SCOPE = {"server_identity": SERVER, "org_id": "root", "clients": [{"client_id": CLIENT, "hostname": HOST}]}
COLLECT = {"client_id": CLIENT, "artifacts": ["Windows.System.Services"]}
LEAD = {"title": "Service", "question": "Is the new service malicious?"}
SNAPSHOT = Path(__file__).parent / "fixtures" / "investigate" / "catalogue.json"


@pytest.fixture
def surface(tmp_path, monkeypatch):
    """A run plus a fake engagement connection whose server identity matches the run."""
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    store = RunStore.create(tmp_path, ENGAGEMENT, goal="Assess startup persistence", scope=SCOPE,
                            skill_version="test-1", actor="operator")
    binding = driver.Binding(ENGAGEMENT, tmp_path)
    api_file = tmp_path / "api.config.yaml"
    api_file.write_text("synthetic: true\n")
    monkeypatch.setattr(driver.Binding, "connection", lambda self, org_id: SimpleNamespace(
        api_client=api_file, server_profile="synthetic-profile"))
    monkeypatch.setattr(api_module, "server_identity_for_path", lambda path: SERVER)
    api = Mock(org_id="root", server_identity=SERVER)

    @contextmanager
    def client(path, org_id=None):
        yield api

    monkeypatch.setattr(api_module, "VeloApiClient", client)
    return SimpleNamespace(store=store, binding=binding, api=api, root=tmp_path)


def cli_json(*argv: str) -> tuple[int, dict]:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = cli.main(list(argv))
    return code, json.loads(buffer.getvalue())


def case_args(surface) -> list[str]:
    return ["--id", ENGAGEMENT, "--case-root", str(surface.root)]


def act_argv(surface, action: str, key: str, inputs: dict, *extra: str) -> list[str]:
    return ["act", *case_args(surface), "--run", surface.store.root.name, "--action", action, "--key", key,
            "--input", json.dumps(inputs), *extra]


def in_process(surface, action: str, key: str, inputs: dict, store: RunStore | None = None, **kwargs) -> dict:
    return driver.act(surface.binding, store or surface.store, action=action, inputs=inputs, key=key,
                      actor="native", **kwargs)


def without_replay(receipt):
    return {key: value for key, value in receipt.items() if key != "replayed"}


def grant_argv(surface):
    return [*case_args(surface), "--run", surface.store.root.name, "--tier", "bounded_remote", "--action",
            "ensure_collection", "--client-id", CLIENT, "--granted-by", "operator"]


def operation_records(surface):
    usage = surface.root / ENGAGEMENT / "logs" / "token-usage.jsonl"
    return [json.loads(line) for line in usage.read_text().splitlines()] if usage.exists() else []


def test_catalogue_matches_snapshot():
    current = {"actions": actions.catalogue()}
    if os.environ.get("VRAPTOR_UPDATE_SNAPSHOTS") == "1":
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")
    expected = json.loads(SNAPSHOT.read_text())
    assert current == expected, "schema change: review it, then rerun with VRAPTOR_UPDATE_SNAPSHOTS=1"
    assert all(spec.description for spec in actions.CATALOGUE.values())
    for item in current["actions"]:
        assert item["input_schema"]["type"] == "object" and item["input_schema"]["additionalProperties"] is False


def test_cli_and_in_process_calls_produce_identical_receipts(surface, monkeypatch):
    code, from_cli = cli_json(*act_argv(surface, "record_lead", "lead-1", LEAD))
    assert code == 0 and from_cli["status"] == "completed"
    native = in_process(surface, "record_lead", "lead-1", LEAD)
    assert native["replayed"] is True and without_replay(native) == from_cli

    # A remote action in process first, then the CLI with the same key: one submission, one receipt.
    authority.add_grant(surface.store, tier="bounded_remote", actions=["ensure_collection"], granted_by="operator",
                        client_ids=[CLIENT])
    submit = Mock(return_value={"request_id": "r1", "client_id": CLIENT, "artifact_flows": [
        {"artifact": "Windows.System.Services", "flow_id": "F.1", "reuse_decision": "queued"}]})
    monkeypatch.setattr(collection, "ensure_collection", submit)
    first = in_process(surface, "ensure_collection", "collect-1", COLLECT)
    code, second = cli_json(*act_argv(surface, "ensure_collection", "collect-1", COLLECT))
    assert code == 0 and submit.call_count == 1
    assert second["replayed"] is True and without_replay(second) == first
    assert second["result"]["flow_ids"] == ["F.1"]


def test_same_inputs_in_separate_runs_give_equal_receipts(surface, monkeypatch):
    other = RunStore.create(surface.root, ENGAGEMENT, goal="Second run", scope=SCOPE, skill_version="test-1",
                            actor="operator")
    monkeypatch.setattr(collection, "check_collection", lambda api, engagement, host, request, client=None: {
        "request_id": "r1", "client_id": CLIENT, "artifact_flows": [
            {"artifact": "Windows.System.Services", "flow_id": "F.1", "reuse_decision": "reuse"}],
        "recovery_plan": {"reusable": ["Windows.System.Services"], "missing": [], "failed": [], "unresolved": []}})
    code, from_cli = cli_json(*act_argv(surface, "check_collection", "check-1", COLLECT))
    native = in_process(surface, "check_collection", "check-1", COLLECT, store=other)
    stable = ("key", "action", "input_sha256", "status", "result", "grant_id", "reconciled")
    assert code == 0
    assert {key: from_cli[key] for key in stable} == {key: native[key] for key in stable}


def test_dry_run_opens_an_authorization_question_and_submits_nothing(surface, monkeypatch):
    code, lead = cli_json(*act_argv(surface, "record_lead", "lead-1", LEAD))
    lead_id = lead["result"]["lead_id"]
    submit = Mock(side_effect=AssertionError("a dry run never submits"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    code, preview = cli_json(*act_argv(surface, "ensure_collection", "collect-1", COLLECT, "--dry-run",
                                       "--lead", lead_id))
    assert code == 2 and preview["status"] == "authorization_required"
    assert preview["required_grant"]["client_ids"] == [CLIENT]
    code, status = cli_json("status", *case_args(surface), "--run", surface.store.root.name)
    assert status["open_questions"][0]["question_id"] == preview["question_id"]
    assert status["leads"][0]["status"] == "parked"
    code, answer = cli_json(*act_argv(surface, "answer_question", "answer-1", {
        "question_id": preview["question_id"], "answer": "Approved, go ahead"}))
    assert answer["result"]["status"] == "open" and not surface.store.grants(), "an answer is not a grant"
    authority.add_grant(surface.store, tier="bounded_remote", actions=["ensure_collection"], granted_by="operator",
                        client_ids=[CLIENT])
    code, ready = cli_json(*act_argv(surface, "ensure_collection", "collect-1", COLLECT, "--dry-run"))
    assert code == 0 and ready["status"] == "dry_run" and ready["authority"] == "granted"
    submit.assert_not_called()


def test_cli_exit_codes_and_error_shape(surface):
    run_id = surface.store.root.name
    code, denied = cli_json(*act_argv(surface, "ensure_collection", "collect-1", COLLECT))
    assert code == 2 and denied["status"] == "authorization_required"
    code, error = cli_json(*act_argv(surface, "record_lead", "x", {"title": "missing question"}))
    assert code == 1 and error["status"] == "error" and error["error_class"] == "ActionError"
    code, upper = cli_json(*act_argv(surface, "record_lead", "Lead-1", LEAD))
    assert code == 1 and upper["error_class"] == "RunStoreError" and "lower-case" in upper["message"]
    code, missing = cli_json("status", *case_args(surface), "--run", "R.20260101T000000.00000000")
    assert code == 1 and missing["error_class"] == "RunStoreError"
    code, catalogue = cli_json("catalogue")
    assert code == 0 and {item["name"] for item in catalogue["actions"]} == set(actions.CATALOGUE)
    for argv in (("act",), ("bogus",), ("act", *case_args(surface), "--run", run_id),
                 ("grant", *case_args(surface), "--run", run_id, "--tier", "local", "--action", "record_lead",
                  "--granted-by", "operator"),
                 ("status", "--id", ENGAGEMENT, "--case-r", str(surface.root), "--run", run_id)):
        code, usage = cli_json(*argv)
        assert code == 1 and usage["status"] == "error" and usage["error_class"] == "UsageError", argv


def test_views_report_state_without_evidence(surface):
    run_id = surface.store.root.name
    cli_json(*act_argv(surface, "record_lead", "lead-1", LEAD))
    code, listing = cli_json("list", *case_args(surface))
    assert code == 0 and listing["runs"][0]["run_id"] == run_id
    code, events = cli_json("events", *case_args(surface), "--run", run_id, "--after", "1", "--limit", "2")
    assert [event["seq"] for event in events["events"]] == [2, 3] and events["next_after_seq"] == 3
    assert events == views.events(surface.store, after_seq=1, limit=2)
    code, report = cli_json("report", *case_args(surface), "--run", run_id)
    assert report["actions"][0]["action"] == "record_lead" and report["leads"][0]["title"] == "Service"
    assert report == views.report(surface.store)


def test_run_listing_flags_damaged_runs_and_never_trusts_them(surface):
    damaged = RunStore.create(surface.root, ENGAGEMENT, goal="b", scope=SCOPE, skill_version="t", actor="o")
    (damaged.root / "run.json").write_text("{not json")
    renamed = RunStore.create(surface.root, ENGAGEMENT, goal="c", scope=SCOPE, skill_version="t", actor="o")
    record = json.loads((renamed.root / "run.json").read_text())
    (renamed.root / "run.json").write_text(json.dumps({**record, "run_id": surface.store.root.name}))
    typed = RunStore.create(surface.root, ENGAGEMENT, goal="d", scope=SCOPE, skill_version="t", actor="o")
    record = json.loads((typed.root / "run.json").read_text())
    record["goal_revisions"][-1]["text"] = {"not": "text"}
    (typed.root / "run.json").write_text(json.dumps(record))
    moved = RunStore.create(surface.root, ENGAGEMENT, goal="e", scope=SCOPE, skill_version="t", actor="o")
    record = json.loads((moved.root / "run.json").read_text())
    (moved.root / "run.json").write_text(json.dumps({**record, "engagement_id": "other-case"}))
    nested = RunStore.create(surface.root, ENGAGEMENT, goal="f", scope=SCOPE, skill_version="t", actor="o")
    (nested.root / "run.json").write_text("[" * 200_000 + "]" * 200_000)  # RecursionError when parsed
    damaged_runs = [damaged, renamed, typed, moved, nested]
    if os.geteuid() != 0:
        locked = RunStore.create(surface.root, ENGAGEMENT, goal="g", scope=SCOPE, skill_version="t", actor="o")
        (locked.root / "run.json").chmod(0)
        damaged_runs.append(locked)
    listing = views.list_runs(surface.root, ENGAGEMENT)
    assert sorted(listing["unreadable_runs"]) == sorted(run.root.name for run in damaged_runs)
    assert [run["run_id"] for run in listing["runs"]] == [surface.store.root.name]
    with pytest.raises(RunStoreError, match="mismatched"):
        RunStore.open(surface.root, ENGAGEMENT, moved.root.name)  # the ledger and case log follow the folder


def test_start_reads_exact_ids_from_the_server(surface, monkeypatch):
    from vraptor.hunt import operations as hunt_operations

    surface.api.server_identity = "server-9"
    surface.api.org_id = "root"
    monkeypatch.setattr(collection, "get_client_by_id", lambda api, client_id: collection.ClientRecord(
        client_id, "server-name", "") if client_id == "C.77" else None)
    monkeypatch.setattr(hunt_operations, "query_single_hunt",
                        lambda api, hunt_id: {"hunt_id": hunt_id} if hunt_id == "H.5" else None)
    code, started = cli_json("start", *case_args(surface), "--goal", "Triage", "--client-id", "C.77",
                             "--hunt-id", "H.5", "--max-remote-actions", "3")
    assert code == 0
    assert started["scope"] == {"server_identity": "server-9", "org_id": "root",
                                "clients": [{"client_id": "C.77", "hostname": "server-name"}], "hunts": ["H.5"]}
    assert started["budgets"] == {"max_remote_actions": 3}
    code, error = cli_json("start", *case_args(surface), "--goal", "Triage", "--client-id", "C.78")
    assert code == 1 and "not known" in error["message"]


def test_connection_to_a_different_server_is_not_submitted(surface, monkeypatch):
    authority.add_grant(surface.store, tier="bounded_remote", actions=["ensure_collection"], granted_by="operator",
                        client_ids=[CLIENT], max_uses=1)
    monkeypatch.setattr(api_module, "server_identity_for_path", lambda path: "another-server")
    submit = Mock(side_effect=AssertionError("must not submit to another server"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    code, error = cli_json(*act_argv(surface, "ensure_collection", "collect-1", COLLECT))
    assert code == 1 and error["error_class"] == "NotSubmitted"
    assert surface.store.read_intent("collect-1")["status"] == "not_submitted"
    assert surface.store.ledger.use("collect-1")["status"] == "released"
    submit.assert_not_called()


@pytest.mark.parametrize("failure", ["readiness", "identity", "client"])
def test_connection_setup_failures_are_not_submitted(surface, monkeypatch, failure):
    authority.add_grant(surface.store, tier="bounded_remote", actions=["ensure_collection"], granted_by="operator",
                        client_ids=[CLIENT], max_uses=1)
    if failure == "readiness":
        monkeypatch.setattr(driver.Binding, "connection", Mock(side_effect=TypeError("bad readiness record")))
    elif failure == "identity":
        monkeypatch.setattr(api_module, "server_identity_for_path", Mock(side_effect=KeyError("api_connection_string")))
    else:
        monkeypatch.setattr(api_module, "VeloApiClient", Mock(side_effect=TypeError("unreadable API config")))
    submit = Mock(side_effect=AssertionError("nothing reaches the server"))
    monkeypatch.setattr(collection, "ensure_collection", submit)
    code, error = cli_json(*act_argv(surface, "ensure_collection", "collect-1", COLLECT))
    assert code == 1 and error["error_class"] == "NotSubmitted" and "before any" in error["message"]
    assert surface.store.read_intent("collect-1")["status"] == "not_submitted"
    assert surface.store.ledger.use("collect-1")["status"] == "released", "the single use is kept"
    submit.assert_not_called()


def test_top_level_cli_runs_investigate_with_settings_case_log_and_reporting_policy(surface, monkeypatch, capsys):
    from vraptor import cli as top
    from vraptor import settings
    from vraptor.analyze import reporting
    from vraptor.logging import operations

    seen = {}
    real = cli.run_command

    def probe(args):
        seen.update(session=operations.current_session(), settings=settings.current(),
                    policy=reporting.active_policy())
        return real(args)

    monkeypatch.setattr(cli, "run_command", probe)
    code = top.main(["investigate", *act_argv(surface, "record_lead", "lead-1", LEAD)])
    assert code == 0 and json.loads(capsys.readouterr().out)["status"] == "completed"
    assert seen["session"].command == "investigate.act" and seen["settings"] is not None
    assert seen["policy"] is not None, "configured reporting limits reach analysis actions"
    records = operation_records(surface)
    assert len({record["operation_id"] for record in records}) == 1, "the command's record, not a nested one"
    assert records[-1]["status"] == "complete" and operations.current_session() is None
    assert "investigate" in top.HELP and "mcp" not in top.HELP
    with pytest.raises(SystemExit) as stopped:
        top.main(["investigate", "--help"])
    assert stopped.value.code == 0


def test_each_action_writes_one_record_naming_its_run(surface, capsys):
    from vraptor import cli as top
    from vraptor.logging import operations

    run_id = surface.store.root.name
    assert top.main(["investigate", *act_argv(surface, "record_lead", "lead-1", LEAD)]) == 0
    assert top.main(["investigate", *act_argv(surface, "ensure_collection", "collect-1", COLLECT)]) == 2
    capsys.readouterr()
    summaries = [record for record in operation_records(surface) if record["event"] == "operation_summary"]
    assert [(record["status"], record["exit_code"]) for record in summaries] == [("complete", 0), ("failed", 2)]
    assert len({record["operation_id"] for record in summaries}) == 2
    progress = (surface.root / ENGAGEMENT / "logs" / operations.LOG_FILENAME).read_text()
    by_operation: dict[str, list[str]] = {}
    for line in progress.splitlines():
        match = re.search(r"\[(op-v1-[0-9a-f]+)\]", line)
        if match:
            by_operation.setdefault(match.group(1), []).append(line)
    acts = [lines for lines in by_operation.values() if any("command=investigate.act" in line for line in lines)]
    assert len(acts) == 2
    assert all(any(f"scope=investigation scope_id={run_id}" in line for line in lines) for lines in acts), \
        "every action record names the run it served"


@pytest.mark.parametrize("argv, engagement", [
    (["--server-profile", ENGAGEMENT], ENGAGEMENT),
    (["--id", "decoy-case", "--id", ENGAGEMENT], ENGAGEMENT),
], ids=["profile-only", "repeated-id"])
def test_the_case_log_follows_the_parsed_engagement(surface, capsys, argv, engagement):
    from vraptor import cli as top
    from vraptor.logging import operations

    code = top.main(["investigate", "status", *argv, "--case-root", str(surface.root), "--run",
                     surface.store.root.name])
    assert code == 0 and json.loads(capsys.readouterr().out)["run_id"] == surface.store.root.name
    assert (surface.root / engagement / "logs" / operations.LOG_FILENAME).is_file()
    assert not (surface.root / "decoy-case").exists(), "the log lands where the command ran"


@pytest.mark.parametrize("argv", [
    ["investigate", "status", "--id", ENGAGEMENT, "--case-r", "elsewhere", "--run", "R.20260101T000000.00000000"],
    ["investigate", "status", "--grpc-max-message-bytes", "lots", "--id", ENGAGEMENT],
    ["--log-level", "shouting", "investigate", "status", "--id", ENGAGEMENT],
    ["investigate", "status", "--id", ENGAGEMENT, "--run"],
], ids=["abbreviated-option", "bad-grpc-limit", "bad-log-level", "missing-value"])
def test_investigate_errors_are_one_json_document_on_stdout(surface, capsys, monkeypatch, argv):
    from vraptor import cli as top

    monkeypatch.chdir(surface.root)  # a relative "elsewhere" would land beside the run
    code = top.main(argv)
    out = capsys.readouterr().out
    error = json.loads(out)
    assert code == 1 and error["status"] == "error" and error["error_class"] in {"UsageError", "ValueError"}, out
    assert not (surface.root / "elsewhere").exists()


def test_unexpected_failures_are_json_errors(surface, monkeypatch, capsys):
    from vraptor import cli as top

    monkeypatch.setattr(views, "status", Mock(side_effect=TypeError("status broke")))
    code = top.main(["investigate", "status", *case_args(surface), "--run", surface.store.root.name])
    error = json.loads(capsys.readouterr().out)
    assert code == 1 and error == {"status": "error", "error_class": "TypeError", "message": "status broke"}


@pytest.mark.parametrize("before, between", [
    (["--no-log-file"], []),
    ([], ["--no-log-file"]),
    ([], ["--"]),
    (["--report-chat-chars", "4000"], []),
    (["--log-level=debug"], []),
    (["--grpc-max-message-bytes", "1048576"], []),
    (["--settings-file", "SETTINGS"], []),
    (["--settings-file", "--no-log-file", "SETTINGS"], []),
    (["--grpc-max-message-bytes", "--log-level=debug", "1048576"], []),
], ids=["no-log-file", "between-words", "double-dash", "report-option", "log-level", "grpc-limit",
        "settings-file", "settings-value-slot", "grpc-value-slot"])
def test_grant_and_revoke_must_lead_the_command_line(surface, capsys, before, between):
    from vraptor import cli as top

    settings_file = surface.root / "settings.toml"
    settings_file.write_text("schema_version = 1\n")
    before = [str(settings_file) if word == "SETTINGS" else word for word in before]
    assert top.main([*before, "investigate", *between, "grant", *grant_argv(surface)]) == 1
    refused = json.loads(capsys.readouterr().out)
    assert refused["error_class"] == "UsageError" and "approval rule" in refused["message"], refused
    assert not surface.store.grants(), "approval rules match command prefixes; a hidden grant never runs"
    revoke = [*case_args(surface), "--run", surface.store.root.name, "--grant-id", "G.0", "--actor", "operator"]
    assert top.main([*before, "investigate", *between, "revoke", *revoke]) == 1
    refused = json.loads(capsys.readouterr().out)
    assert refused["error_class"] == "UsageError" and "approval rule" in refused["message"], refused


def test_a_grant_after_a_bare_double_dash_never_runs(surface, capsys):
    from vraptor import cli as top

    assert top.main(["--", "investigate", "grant", *grant_argv(surface)]) != 0
    capsys.readouterr()
    assert not surface.store.grants()


def test_grant_leading_the_command_line_runs_with_options_after_it(surface, capsys):
    from vraptor import cli as top

    assert top.main(["investigate", "grant", *grant_argv(surface), "--no-log-file", "--log-level", "debug"]) == 0
    added = json.loads(capsys.readouterr().out)
    assert added["source"] == "operator" and list(surface.store.grants()) == [added["grant_id"]]
    assert top.main(["investigate", "revoke", *case_args(surface), "--run", surface.store.root.name,
                     "--grant-id", added["grant_id"], "--actor", "operator"]) == 0
    assert json.loads(capsys.readouterr().out) == {"grant_id": added["grant_id"], "revoked": True}
    assert surface.store.grants()[added["grant_id"]]["revoked"] is True


@pytest.mark.filterwarnings("ignore:'vraptor.cli' found in sys.modules:RuntimeWarning")
@pytest.mark.parametrize("before", [
    ["--no-log-file"], ["--log-level", "info"], ["--report-chat-chars", "4000"], ["--settings-file", "SETTINGS"],
], ids=["no-log-file", "log-level", "report-option", "settings-file"])
def test_the_module_entry_point_keeps_the_grant_rule(surface, capsys, monkeypatch, before):
    """The repository launchers run python -m vraptor.cli: the entry point is then __main__."""
    import runpy
    import sys

    settings_file = surface.root / "settings.toml"
    settings_file.write_text("schema_version = 1\n")
    before = [str(settings_file) if word == "SETTINGS" else word for word in before]
    for argv, expected in (([*before, "investigate", "grant", *grant_argv(surface)], 1),
                           (["investigate", "grant", *grant_argv(surface), *before], 0)):
        monkeypatch.setattr(sys, "argv", ["vraptor", *argv])
        with pytest.raises(SystemExit) as stopped:
            runpy.run_module("vraptor.cli", run_name="__main__", alter_sys=True)
        payload = json.loads(capsys.readouterr().out)
        assert stopped.value.code == expected, payload
        if expected:
            assert payload["error_class"] == "UsageError" and not surface.store.grants(), payload
    assert len(surface.store.grants()) == 1, "the leading form runs through the same entry point"


def test_operator_commands_need_the_command_line(surface):
    code, refused = cli_json("grant", *grant_argv(surface))
    assert code == 1 and refused["error_class"] == "UsageError" and "approval rule" in refused["message"]
    assert not surface.store.grants(), "a call that did not come through vraptor records no words and is refused"


@pytest.mark.parametrize("argv, engagement", [
    (["--server-profile", ENGAGEMENT], ENGAGEMENT),
    (["--id", "decoy-case", "--id", ENGAGEMENT], ENGAGEMENT),
], ids=["profile-only", "repeated-id"])
def test_a_refused_grant_is_logged_to_the_parsed_engagement(surface, capsys, argv, engagement):
    from vraptor import cli as top
    from vraptor.logging import operations

    grant_options = [*argv, "--case-root", str(surface.root), "--run", surface.store.root.name, "--tier",
                     "bounded_remote", "--action", "ensure_collection", "--client-id", CLIENT, "--granted-by", "o"]
    assert top.main(["--log-level", "info", "investigate", "grant", *grant_options]) == 1
    assert "approval rule" in json.loads(capsys.readouterr().out)["message"]
    log = (surface.root / engagement / "logs" / operations.LOG_FILENAME).read_text()
    assert "investigate" in log and not (surface.root / "decoy-case").exists()
    assert not surface.store.grants()


@pytest.mark.parametrize("before", [
    ["--server-profile", ENGAGEMENT], ["--log-l", "info"], ["--json"], ["--"], ["--id", "decoy-case"],
    ["--engagement-id", "decoy-case"], ["--json", "--id", "decoy-case"], ["--report-bogus"], ["--lo"],
    ["--execution-profile", "review"],
], ids=["server-profile", "abbreviated-log-level", "unknown-flag", "double-dash", "id", "engagement-id",
        "flag-then-id", "unknown-report-option", "short-log-prefix", "unknown-value-option"])
def test_options_before_investigate_are_a_json_usage_error(surface, capsys, before):
    from vraptor import cli as top

    code = top.main([*before, "investigate", "status", *case_args(surface), "--run", surface.store.root.name])
    out = capsys.readouterr().out
    error = json.loads(out)
    assert code == 1 and error["error_class"] == "UsageError" and "after the command words" in error["message"]
    assert not (surface.root / "decoy-case").exists(), "no case folder from raw arguments"


@pytest.mark.parametrize("before", [
    ["--settings-file", "--no-log-file", "missing.toml"], ["--grpc-max-message-bytes", "--no-log-file", "lots"],
], ids=["settings-file", "grpc-bytes"])
def test_a_log_option_between_a_selector_and_its_value_still_reports_json(surface, capsys, before):
    from vraptor import cli as top

    code = top.main([*before, "investigate", "status", *case_args(surface), "--run", surface.store.root.name])
    error = json.loads(capsys.readouterr().out)
    assert code == 1 and error["status"] == "error"


def test_without_a_user_log_nothing_is_logged_to_a_guessed_case(surface, capsys, monkeypatch, tmp_path):
    from vraptor import cli as top

    blocker = tmp_path / "state-file"
    blocker.write_text("")
    monkeypatch.setenv("XDG_STATE_HOME", str(blocker))
    for argv in (["investigate", "status", "--id", "decoy-case", "--id", ENGAGEMENT, "--bogus"],
                 ["--server-profile", "p", "investigate", "status", "--id", "decoy-case"]):
        assert top.main([*argv, "--case-root", str(surface.root)]) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "error"
    assert not (surface.root / "decoy-case").exists()


def test_investigate_as_an_option_value_leaves_other_commands_alone(surface, capsys):
    from vraptor import cli as top

    assert top.main(["collect", "--id", "investigate", "--log-level"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "--log-level requires a value" in captured.err


def test_a_command_line_error_before_binding_goes_to_the_user_log(surface, capsys):
    from vraptor import cli as top
    from vraptor.logging import operations

    assert top.main(["investigate", "status", "--id", ENGAGEMENT, "--bogus"]) == 1
    assert json.loads(capsys.readouterr().out)["error_class"] == "UsageError"
    assert not (Path.home() / "cases" / ENGAGEMENT).exists(), "no case folder is guessed from raw arguments"
    assert (operations.user_log_directory() / operations.LOG_FILENAME).is_file()
