"""An exact request continuation retains acquisition scope and analysis choices."""
import asyncio
import json
import shlex
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from vraptor.analyze import command, group_resume, model_options, triage_mode
from vraptor.collect import requests as collection


def new_args(*values):
    return group_resume.parse_args(command.build_parser(), [
        "--id", "IR1", "--client-id", "C.1", *values,
    ])


@pytest.fixture
def saved(tmp_path, monkeypatch):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    client = SimpleNamespace(client_id="C.1")
    api = SimpleNamespace(org_id="root", query_timeout_seconds=0, server_identity="synthetic-server-a")
    monkeypatch.setattr(collection, "resolve_cli_collection_target", lambda *_: ("host01", client))
    monkeypatch.setattr(collection, "validate_request_supersession", Mock())
    monkeypatch.setattr(collection, "build_request_from_args", Mock())
    payload = {
        "request_id": "R.1", "client_id": "C.1",
        "collection_resolution": {"requested_groups": ["persistence-state"]},
        "action": "created", "artifact_flows": [],
    }
    ensure = Mock(return_value=payload)
    monkeypatch.setattr(collection, "ensure_collection", ensure)
    args = new_args("--collection-group", "persistence-state", "--target-mode", "live",
                    "--group-review", "progress", "--skip-ai", "--synthesis", "none",
                    "--question", "Review shared file paths", "--response-depth", "deep",
                    "--model", "local-model", "--time-after", "2026-12-01T00:00:00Z",
                    "--time-field", "event", "--query-timeout-seconds", "8",
                    "--poll-timeout-seconds", "30")
    monkeypatch.setattr(command, "_resolve_time_scopes", Mock())
    command.start_collection(api, args, policy=Mock())
    assert ensure.call_count == 1
    state_path = collection.get_request_state_path("IR1", "host01", "R.1")
    state_path.write_text(json.dumps(payload))
    return api, payload, args, ensure


def test_bare_request_restores_before_model_and_prompt_sessions(saved, tmp_path, monkeypatch):
    api, _, _, ensure = saved
    # An invalid repair setting would fail if the original no-AI mode were lost.
    monkeypatch.setenv(command.chunk_repair.LIMIT_ENVIRONMENT, "invalid")
    context = SimpleNamespace(engagement_id="IR1", server_profile="lab", case_root=tmp_path,
                              state_path=tmp_path / "engagement.json", api_client=tmp_path / "api.yaml")
    monkeypatch.setattr(command.engagement_context, "resolve", lambda **_: context)
    monkeypatch.setattr(command.operation_log, "bind_case", Mock())
    manager = Mock()
    monkeypatch.setattr(command, "VeloApiClient", lambda *a, **k: nullcontext(api))
    monkeypatch.setattr(model_options, "resolve", manager)
    async def run(api, args, **_):
        assert args.group_review == "progress"
        assert args.skip_ai
        assert args.synthesis == "none"
        assert args.question == "Review shared file paths"
        assert args.model == "local-model"
        assert args.time_field == ["event"]
        assert api.query_timeout_seconds == 8
        assert command.chunk_repair.active() is None
        return {"status": "planned"}
    monkeypatch.setattr(command, "run_analysis_async", run)
    monkeypatch.setattr(command.analysis_cli_output, "emit_final_result", Mock())
    assert asyncio.run(command.async_main(["--id", "IR1", "--client", "C.1", "--request-id", "R.1", "--no-progress"])) == 0
    manager.assert_not_called()
    assert ensure.call_count == 1


def test_legacy_request_has_no_early_native_lookup(saved, monkeypatch):
    api, _, _, _ = saved
    lookup = Mock(side_effect=AssertionError("unexpected native lookup"))
    monkeypatch.setattr(collection, "resolve_cli_collection_target", lookup)
    args = new_args("--request-id", "unrelated")
    command._restore_group_resume(args, api)
    args = new_args("--request-id", "R.1")
    args.client_id = "C.2"
    command._restore_group_resume(args, api)
    lookup.assert_not_called()


def test_explicit_default_valued_overrides_take_precedence(saved):
    api, _, _, _ = saved
    args = new_args("--request-id", "R.1", "--synthesis", "full", "--query-timeout-seconds", "0",
                    "--poll-timeout-seconds", "3600", "--response-depth", "rapid")
    command._restore_group_resume(args, api)
    assert (args.synthesis, args.query_timeout_seconds, args.poll_timeout_seconds, args.response_depth) == ("full", 0, 3600, "rapid")
    assert args.skip_ai and args.group_review == "progress"


def test_explicit_analysis_of_prepared_request(saved):
    api, _, _, _ = saved
    args = new_args("--request-id", "R.1", "--no-skip-ai", "--no-plan-only")
    command._restore_group_resume(args, api)
    assert not args.skip_ai and not args.plan_only
    assert args.group_review == "progress"


def test_continuation_command_preserves_preparation_and_exact_target(saved):
    _, payload, args, _ = saved
    args.plan_only = True
    argv = shlex.split(command.resume_analysis_command(args, payload, retry_failed=True))
    resumed = group_resume.parse_args(command.build_parser(), argv[argv.index("analyze") + 1:])
    assert resumed.skip_ai and resumed.plan_only and not resumed.retry_failed
    assert resumed.group_review == "progress" and resumed.request_id == "R.1" and resumed.client_id == "C.1"
    assert not command._target_arguments_present(resumed)


def test_replaying_same_model_override_keeps_execution_identity_guard(saved):
    api, payload, settings, _ = saved
    ident = command._group_resume_identity(settings, api, "host01", "C.1", payload["request_id"])
    path = collection.get_request_dir("IR1", "host01", "R.1") / "analysis" / group_resume.FILE_NAME
    settings._group_execution_fingerprint = "prior-effective-config"
    group_resume.write(path, settings, ident)
    args = new_args("--request-id", "R.1", "--model", "local-model")
    command._restore_group_resume(args, api)
    assert args._expected_group_execution == "prior-effective-config"
    changed = new_args("--request-id", "R.1", "--model", "different-model")
    command._restore_group_resume(changed, api)
    assert changed._expected_group_execution == ""


def test_route_profiles_round_trip_through_resume_command_and_receipt(saved):
    api, payload, settings, _ = saved
    path = collection.get_request_dir("IR1", "host01", "R.1") / "analysis" / group_resume.FILE_NAME
    assert "route_profile" not in json.loads(path.read_text())["settings"]
    selected = ["high-volume=triage", "reasoning=review"]
    settings.route_profile = selected
    settings._group_execution_fingerprint = "effective-profiles"
    ident = command._group_resume_identity(settings, api, "host01", "C.1", payload["request_id"])
    group_resume.write(path, settings, ident)

    argv = shlex.split(command.resume_analysis_command(settings, payload))
    resumed = group_resume.parse_args(command.build_parser(), argv[argv.index("analyze") + 1:])
    assert resumed.route_profile == selected
    bare = new_args("--request-id", "R.1")
    command._restore_group_resume(bare, api)
    assert bare.route_profile == selected
    assert bare._expected_group_execution == "effective-profiles"
    changed = new_args("--request-id", "R.1", "--route-profile", "reasoning=other")
    command._restore_group_resume(changed, api)
    assert changed.route_profile == ["reasoning=other"]
    assert changed._expected_group_execution == ""


def test_markerless_group_receipt_preserves_legacy_after_default_change(saved, monkeypatch):
    api, payload, settings, _ = saved
    identity = command._group_resume_identity(settings, api, "host01", "C.1", payload["request_id"])
    path = collection.get_request_dir("IR1", "host01", "R.1") / "analysis" / group_resume.FILE_NAME
    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
    group_resume.write(path, settings, identity)
    assert "analysis_contract" not in json.loads(path.read_text())
    monkeypatch.delenv(triage_mode.ENV_KEY)
    bare = new_args("--request-id", "R.1")
    command._restore_group_resume(bare, api)
    assert bare._saved_analysis_contract == triage_mode.LEGACY
    with triage_mode.resume(bare._saved_analysis_contract):
        assert not triage_mode.enabled()
        monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
        assert triage_mode.enabled()
    monkeypatch.delenv(triage_mode.ENV_KEY)
    assert triage_mode.enabled()


def test_p2_continuation_inherits_verified_contract_and_permits_explicit_switch(saved, monkeypatch):
    api, payload, settings, _ = saved
    identity = command._group_resume_identity(settings, api, "host01", "C.1", payload["request_id"])
    path = collection.get_request_dir("IR1", "host01", "R.1") / "analysis" / group_resume.FILE_NAME

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.P2)
    group_resume.write(path, settings, identity)
    assert json.loads(path.read_text())["analysis_contract"] == triage_mode.P2
    assert shlex.split(command.resume_analysis_command(settings, payload))[:2] == [
        "env", f"{triage_mode.ENV_KEY}={triage_mode.P2}",
    ]
    monkeypatch.delenv(triage_mode.ENV_KEY)
    bare = new_args("--request-id", "R.1")
    command._restore_group_resume(bare, api)
    with triage_mode.resume(bare._saved_analysis_contract):
        assert triage_mode.enabled()
        monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)
        assert not triage_mode.enabled()
    monkeypatch.delenv(triage_mode.ENV_KEY)
    assert triage_mode.enabled()


@pytest.mark.parametrize("checkpoint", ["legacy", "missing", "wrong-client", "bad-hash"])
def test_exact_request_without_receipt_only_inherits_verified_review(tmp_path, monkeypatch, checkpoint):
    monkeypatch.setattr(collection, "CASE_ROOT", tmp_path)
    monkeypatch.delenv(triage_mode.ENV_KEY, raising=False)
    api = SimpleNamespace(org_id="root", server_identity="server-a")
    root = collection.get_request_dir("IR1", "host01", "R.1")
    (root / "analysis").mkdir(parents=True)
    identity = {"hostname": "host01", "client_id": "C.1", "request_id": "R.1"}
    (root / "state.json").write_text(json.dumps({
        **identity, "artifact_preflight": {"org_id": "root", "server_identity": api.server_identity},
    }))
    if checkpoint != "missing":
        data = {**identity, "schema_version": command.host_analysis_state.REQUEST_CHECKPOINT_SCHEMA_VERSION}
        if checkpoint == "wrong-client":
            data["client_id"] = "C.other"
        data["checkpoint_fingerprint"] = command.host_analysis_state.request_checkpoint_fingerprint(data)
        if checkpoint == "bad-hash":
            data["checkpoint_fingerprint"] = "changed"
        (root / "analysis" / "request-analysis.json").write_text(json.dumps(data))
    args = new_args("--request-id", "R.1")
    command._restore_group_resume(args, api)
    with triage_mode.resume(getattr(args, "_saved_analysis_contract", None)):
        assert triage_mode.enabled() == (checkpoint != "legacy")


@pytest.mark.parametrize("mode", [triage_mode.P2, triage_mode.LEGACY])
def test_ordinary_receipt_pins_contract_only(saved, tmp_path, monkeypatch, mode):
    api, payload, settings, _ = saved
    identity = command._group_resume_identity(settings, api, "host01", "C.1", payload["request_id"])
    path = tmp_path / "host-review-settings.json"
    monkeypatch.setenv(triage_mode.ENV_KEY, mode)
    group_resume.write(path, settings, identity, contract_only=True)
    monkeypatch.delenv(triage_mode.ENV_KEY)
    saved_mode = group_resume.read_verified_settings(path, identity, source_verified=True)
    assert saved_mode["settings"] == {} and saved_mode["execution_fingerprint"] == ""
    bare = new_args("--request-id", "R.1")
    group_resume.restore(path, bare, identity, command.build_parser(), source_verified=True)
    assert bare._saved_analysis_contract == mode
    assert bare.question == command.DEFAULT_ANALYSIS_QUESTION


def test_foreign_org_or_damaged_settings_fail_closed(saved):
    api, _, _, _ = saved
    args = new_args("--request-id", "R.1")
    api.org_id = "another"
    with pytest.raises(RuntimeError, match="Invalid group review settings"):
        command._restore_group_resume(args, api)
    api.org_id = "root"
    path = collection.get_request_dir("IR1", "host01", "R.1") / "analysis" / group_resume.FILE_NAME
    record = json.loads(path.read_text())
    record["settings"]["skip_ai"] = False
    path.write_text(json.dumps(record))
    with pytest.raises(RuntimeError, match="Invalid group review settings"):
        command._restore_group_resume(args, api)


def test_legacy_group_settings_require_original_api_configuration(saved, tmp_path):
    api, _, _, _ = saved
    path = collection.get_request_dir("IR1", "host01", "R.1")
    config = tmp_path / "fixture-client.yaml"
    config.write_bytes(b"synthetic-old-client")
    api.api_config = config
    preflight = {"api_client_sha256": group_resume.source_identity(api)["api_client_sha256"], "org_id": "root"}
    state = json.loads((path / "state.json").read_text())
    state["artifact_preflight"] = preflight
    (path / "state.json").write_text(json.dumps(state))
    settings = path / "analysis" / group_resume.FILE_NAME
    receipt = json.loads(settings.read_text())
    receipt.pop("fingerprint")
    receipt["identity"].pop("server_identity")
    receipt["identity"].pop("api_client_sha256")
    settings.write_text(json.dumps({**receipt, "fingerprint": group_resume.sha256_json(receipt)}))

    args = new_args("--request-id", "R.1")
    command._restore_group_resume(args, api)
    assert args.skip_ai and args.group_review == "progress"
    before = settings.read_bytes()
    config.write_bytes(b"synthetic-different-server")
    with pytest.raises(RuntimeError, match="different Velociraptor server"):
        command._restore_group_resume(new_args("--request-id", "R.1"), api)
    assert settings.read_bytes() == before


def test_receipt_rejects_server_change_when_original_preflight_has_no_digest(saved, monkeypatch):
    api, _, _, _ = saved
    api.server_identity = "synthetic-server-b"
    lookup = Mock(side_effect=AssertionError("unexpected native lookup"))
    monkeypatch.setattr(collection, "resolve_cli_collection_target", lookup)
    path = collection.get_request_dir("IR1", "host01", "R.1") / "analysis" / group_resume.FILE_NAME
    before = path.read_bytes()
    args = new_args("--request-id", "R.1", "--group-review", "off")
    with pytest.raises(RuntimeError, match="different Velociraptor server"):
        command.start_collection(api, args, policy=Mock())
    lookup.assert_not_called()
    assert path.read_bytes() == before
