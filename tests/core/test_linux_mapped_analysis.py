"""Disk-only review scope through host planning, model prompts, recovery and reports."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_linux_host_analysis import CLIENT, ENGAGEMENT, linux_replay
from test_host_group_workflow import FLOW_IDS
from vraptor.analyze import command, host, runtime, summary, triage_mode


def _payload(*, image="a" * 64, client=CLIENT, mode="mapped-disk"):
    return {
        "collection_policy": {"policy_id": "linux-host"},
        "client_id": CLIENT, "hostname": "fixture", "request_id": "request",
        "collection_resolution": {
            "target_mode": mode,
            "mapped_evidence": {
                "hostname": "fixture", "client_id": client, "image_sha256": image,
                "path": "LOCAL_PATH_MUST_STAY_PRIVATE",
            },
            "linux_plan": {"selection_notes": ["Privilege coverage is limited to disk records."]},
            "logical_sources": [{"status": "not_applicable", "alternatives": ["Linux.Users.RootUsers"]}],
            "physical_sources": [],
        },
    }


def test_disk_authority_binds_image_without_legacy_or_live_reuse(tmp_path):
    config = tmp_path / "api.yaml"
    config.write_text("fixture")
    api = SimpleNamespace(server_identity="server", org_id="root", api_config=config)
    args = SimpleNamespace(investigation_id=ENGAGEMENT)

    def authority(**kwargs):
        payload = _payload(**kwargs)
        payload["artifact_preflight"] = command.collection.connection_identity(api)
        return command._host_source_authority(api, args, payload)

    disk, legacy = authority()
    assert not legacy
    assert disk != authority(image="b" * 64)[0]
    live, legacy = authority(mode="live")
    assert legacy and live != disk
    with pytest.raises(RuntimeError, match="different client"):
        authority(client="C.other")
    with pytest.raises(RuntimeError, match="image SHA-256"):
        authority(image="invalid")


def test_mapped_provenance_is_bounded_and_never_added_to_other_modes():
    plan = {}
    command._record_linux_gaps(plan, _payload())
    result = command.apply_time_filter_result({}, plan)
    text = "\n".join(summary.linux_disk_lines(result))
    assert "a" * 64 in text and CLIENT in text and "Linux.Users.RootUsers" in text
    assert "LOCAL_PATH_MUST_STAY_PRIVATE" not in json.dumps(result)
    assert "Privilege coverage" in text
    assert not host.linux_disk_scope(_payload(mode="live"))
    assert not host.linux_disk_scope(dict(_payload(), collection_policy={"policy_id": "windows-host"}))


def test_mapped_role_coverage_separates_loghunter_sources_and_empty_success():
    payload = _payload()
    resolution = payload["collection_resolution"]
    names = {
        **{role: f"Linux.Sys.LogHunter[{role}]" for role in ("disk_identity", "disk_sudoers", "disk_cron", "disk_systemd")},
        "recent_logins": "Linux.Sys.LastUserLogin",
    }
    resolution["logical_sources"].extend(
        {"logical_id": role, "selected_artifact": label, "status": "selected"}
        for role, label in names.items()
    )
    resolution["linux_plan"]["optional_gaps"] = ["journal: omitted without time bounds"]
    plan = {}
    command._record_linux_gaps(plan, payload)
    assert plan["collection_failures"][0]["artifact"] == "Linux.Forensics.Journal"
    prompt = host.linux_disk_guidance(plan["linux_disk_scope"])
    assert "Linux.Sys.LogHunter[disk_cron] (configured cron jobs)" in prompt
    assert "local systemd unit configuration" in prompt
    assert "sudoers privilege rules" in prompt
    rows = [{"artifact": name, "status": "complete", "coverage": {"reviewed_rows": int(role != "recent_logins")}}
            for role, name in names.items()]
    domains = runtime.derive_domain_assessments(plan=plan, artifact_results=rows, host_findings=[])
    assert domains["authentication"]["status"] == "unknown_due_to_coverage"
    assert domains["persistence"]["accepted_artifacts"] == [names["disk_cron"], names["disk_systemd"]]
    assert domains["execution"]["status"] == "not_assessed"
    assert domains["network"]["status"] == "not_assessed"


@pytest.mark.parametrize("contract", [triage_mode.P2, triage_mode.LEGACY])
def test_disk_scope_reaches_model_and_checkpoint_on_replay(tmp_path, monkeypatch, contract):
    monkeypatch.setenv(triage_mode.ENV_KEY, contract)
    api, plan = linux_replay(tmp_path, monkeypatch, mode="mapped-disk")
    prompts = {}
    run = api.run

    def capture(task, **kwargs):
        prompts.setdefault(task.metadata["stage"], []).append(task.prompt)
        return run(task, **kwargs)

    monkeypatch.setattr(api, "run", capture)
    result = api.invoke("--linux-plan", str(plan))
    assert set(prompts) == {"triage" if contract == triage_mode.P2 else "chunk", "host-synthesis"}
    for stage in prompts.values():
        for prompt in stage:
            assert "mapped Linux disk" in prompt
            assert "passwd UID 0" in prompt and "WTMP" in prompt
            assert "architecture and runtime state describe the mapper" in prompt
    doc = Path(result["host_report_file"])
    assert "Mapped Linux disk" in doc.read_text()
    assert "Linux.Sysinternals.Autoruns" in doc.read_text()
    assert all("Mapped Linux disk" in Path(path).read_text() for path in result["artifact_report_files"].values())
    saved = json.loads(Path(result["request_checkpoint_file"]).read_text())
    assert saved["result"]["linux_disk_scope"]["client_id"] == CLIENT
    original = list(api.calls)
    replay = api.invoke("--request-id", result["request_id"])
    assert replay["status"] == "complete" and api.calls == original
    assert "Mapped Linux disk" in doc.read_text()


def test_no_disk_cues_on_live_linux(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch)
    run = api.run

    def capture(task, **kwargs):
        assert "mapped Linux disk" not in task.prompt
        return run(task, **kwargs)

    monkeypatch.setattr(api, "run", capture)
    result = api.invoke("--linux-plan", str(plan))
    assert "Mapped Linux disk" not in Path(result["host_report_file"]).read_text()


def test_four_configuration_sources_preserve_independent_flow_and_image_scope(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch, mode="mapped-disk", standard=True)
    binding = _payload()["collection_resolution"]["mapped_evidence"]
    monkeypatch.setattr("vraptor.linux_target._disk_binding", lambda *_: dict(binding))
    labels = {f"Linux.Sys.LogHunter[disk_{key}]" for key in ("identity", "cron", "sudoers", "systemd")}
    pending = "Linux.Sys.LogHunter[disk_cron]"
    api.ready.remove(pending)
    partial = api.invoke("--linux-plan", str(plan), "--poll-timeout-seconds", "0", expected_exit=2)
    assert partial["pending_flow_ids"] == [FLOW_IDS[pending]]
    assert partial["linux_disk_scope"]["image_sha256"] == binding["image_sha256"]
    api.ready.add(pending)
    result = api.invoke("--request-id", partial["request_id"])
    assert result["request_id"] == partial["request_id"]
    saved = json.loads(Path(result["request_checkpoint_file"]).read_text())
    scope = saved["result"]["linux_disk_scope"]
    assert set(scope["configuration_sources"]) == labels
    indexed = {s["artifact"]: s["flow_id"] for s in saved["artifact_summaries"]}
    assert {indexed[label] for label in labels} == {FLOW_IDS[label] for label in labels}
    report = Path(result["host_report_file"]).read_text()
    assert all(label in report for label in labels)
    assert binding["image_sha256"] in report and "LOCAL_PATH_MUST_STAY_PRIVATE" not in report
    assert "cannot establish execution" in report
