"""Exercise Linux plan selection, native flow monitoring and exact host recovery offline."""

from collections import Counter
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from test_host_analysis_handoff import resume_argv
from test_host_group_workflow import CLIENT, ENGAGEMENT, FLOW_IDS, HostReplay
from test_linux_host_request import WEB_OPTIONS
from test_linux_target import autoruns_tools
from vraptor import cli
from vraptor.analyze import command as host
from vraptor.api import QueryBatch
from vraptor.artifacts import linux


AUTORUNS = "Linux.Sysinternals.Autoruns"
SERVICES = "Linux.Sys.Services"
FINDER = "Linux.Search.FileFinder"


class LinuxReplay(HostReplay):
    scan_message = ""

    def query(self, vql, env, **kwargs):
        if "FROM clients()" in vql:
            assert env["ClientId"] == CLIENT
            return [{"client_id": CLIENT, "OSType": "linux", "Machine": "arm64", "Hostname": "fixture-linux", "Labels": []}]
        if "artifact_definitions()" in vql:
            return [row for row in self.definitions if row["name"] in json.loads(env["Artifacts"])]
        if "flow_logs(" in vql:
            identity = {"ClientId": CLIENT, "FlowId": FLOW_IDS[AUTORUNS]}
            assert json.loads(env["DiagnosticFlows"]) == [identity]
            return [{**identity, "level": "WARN", "message": self.scan_message}] if self.scan_message else []
        raise AssertionError(f"Unexpected VQL {vql!r}")

    def query_batches_with_metadata(self, vql, env, **kwargs):
        assert "source(" in vql
        rows = self.query_file("export_source.vql", env)
        if "_AnalysisNativeRow" in vql:
            rows = [{"_AnalysisNativeRow": row, "_AnalysisReviewRow": row, "_AnalysisSourceRowNumber": i}
                    for i, row in enumerate(rows, 1)]
        size = len(json.dumps(rows))
        yield QueryBatch(rows=rows, payload_bytes=size, row_count=len(rows), max_row_bytes=size, response_part=1)

    def flow_row(self, label):
        row = super().flow_row(label)
        if label in self.ready and label in self.fixture_rows:
            row["total_collected_rows"] = len(self.fixture_rows[label])
        spec = self.sources[label]
        parameters = {"env": [{"key": name, "value": value} for name, value in spec["env"].items()]}
        row["RequestedArtifacts"] = [spec["artifact"]]
        row["RequestSpecsJson"] = json.dumps([{"artifact": spec["artifact"], "parameters": parameters}])
        return row

    def query_file(self, name, env, **kwargs):
        if name == "list_artifact_availability.vql":
            return [row for row in self.definitions if row["name"] in json.loads(env["Artifacts"])]
        if name == "watch_flow_completions.vql":
            self.watches += 1
            assert env["client_id"] == CLIENT
            self.ready.update(self.inventory)
            return [{"ClientId": CLIENT, "FlowId": FLOW_IDS[SERVICES]}]
        if name == "export_source.vql":
            artifact = env["ArtifactName"]
            label, = [key for key in self.ready if FLOW_IDS[key] == env["FlowId"]]
            assert (env["ClientId"], artifact) == (CLIENT, self.sources[label]["artifact"])
            self.reads.append(label)
            if label in self.fixture_rows:
                return self.fixture_rows[label]
            if artifact == AUTORUNS:
                return [{"Name": "sample.timer", "Category": "Scheduled Tasks", "Status": "enabled",
                         "Location": "/etc/systemd/system/sample.timer", "Command": "/usr/bin/true"}]
            return [{"Name": artifact}]
        return super().query_file(name, env, **kwargs)


def linux_replay(tmp_path, monkeypatch, *, mode="live", autoruns=True, web=False,
                 skip_autoruns=False, standard=False, timeline_rows=None):
    rows = [{"name": name, "parameters": [{"name": "All"}, {"name": "CalculateHashes"}]
             if name == AUTORUNS else []}
            for name in ("Generic.Client.Info", "Linux.Sys.Users", "Linux.Sys.Groups",
                         "Linux.Sys.LastUserLogin", "Linux.Sys.Crontab", SERVICES, AUTORUNS)
            if autoruns or name != AUTORUNS]
    options = ["--mode", "triage"]
    if mode == "mapped-disk":
        # The replay has no native VQL. The definition checks have their
        # own tests against actual artifact definitions and dependency pins.
        monkeypatch.setattr("vraptor.artifacts.linux_disk.validate_definitions", lambda *_: {})
        wtmp = next(row for row in rows if row["name"] == "Linux.Sys.LastUserLogin")
        wtmp["parameters"] = [{"name": key} for key in ("LoginType", "recent_x_days", "excluded_users", "MaxCount")]
    if mode == "mapped-disk" or web:
        rows.append({"name": "Linux.Sys.LogHunter", "parameter_names": ["TargetFiles", "SearchRegex", "FilterRegex"]})
    if standard:
        options = ["--mode", "standard"]
        rows.extend({"name": name} for name in ("Linux.Sys.SUID", "Linux.Users.InteractiveUsers", "Linux.Sys.BashHistory"))
        rows.append({"name": "Linux.Ssh.AuthorizedKeys", "parameter_names": ["AlsoUpload", "sshKeyFilesGlob"]})
    if skip_autoruns:
        options.append("--skip-autoruns")
    if web or timeline_rows is not None:
        rows.append({"name": FINDER, "parameter_names": [
            "SearchFilesGlob", "SearchFilesGlobTable", "Calculate_Hash", "Upload_File",
            "LocalFilesystemOnly", "DoNotFollowSymlinks", "MoreRecentThan", "ModifiedBefore",
        ]})
    if web:
        options = ["--mode", "deep", *WEB_OPTIONS]
    if timeline_rows is not None:
        rows.append({"name": "Linux.Forensics.Journal",
                     "parameter_names": ["JournalGlob", "AlsoUpload", "DateAfter", "DateBefore"]})
        options = ["--mode", "disk-timeline", "--path-glob", "/etc/**",
                   "--date-after", "2026-08-01T10:00:00Z", "--date-before", "2026-08-01T11:00:00Z",
                   "--include-optional", "journal", "--include-optional", "recent_logins"]
    inventory, plan = tmp_path / "inventory.json", tmp_path / "plan.json"
    inventory.write_text(json.dumps(rows))
    assert linux.main(["--inventory", str(inventory), *options, "--target-mode", mode,
                       "--id", ENGAGEMENT, "--client-id", CLIENT, "--output", str(plan)]) == 0
    state = {"mode": "live_remote" if mode == "live" else "remote_dead_disk"}
    monkeypatch.setattr("vraptor.linux_target._readiness", lambda *args: state)
    selected = json.loads(plan.read_text())["selected"]
    counts = Counter(entry["artifact"] for entry in selected)
    sources = {(f"{item['artifact']}[{item['capability']}]" if counts[item["artifact"]] > 1
                else item["artifact"]): item for item in selected}
    for index, name in enumerate(sources):
        monkeypatch.setitem(FLOW_IDS, name, f"F.linux{index}")
    api = LinuxReplay(tmp_path, list(sources))
    api.sources = sources
    api.fixture_rows = timeline_rows or {}
    api.components = {key: [source["artifact"]] for key, source in sources.items()}
    api.definitions = [dict(row, tools=autoruns_tools()) if row["name"] == AUTORUNS else row for row in rows]
    return api, plan


def test_linux_request_shares_one_watcher_and_credits_a_completion_burst(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch)
    api.ready.difference_update({AUTORUNS, SERVICES})
    result = api.invoke("--linux-plan", str(plan))
    assert api.watches == 1
    assert AUTORUNS in api.reads and "Linux.Sys.Crontab" not in api.reads
    assert Counter(api.reads) == Counter(api.inventory)
    group, = result["group_progress"]["groups"]
    assert group["group"] == "linux-triage"
    assert group["counts"]["accepted"] == len(api.inventory)
    assert {m["selected_artifact"]: m["flow_id"] for m in group["members"]} == {
        name: FLOW_IDS[name] for name in api.inventory
    }
    assert "linux-triage" in Path(result["host_report_file"]).read_text()


def test_quiet_linux_request_rolls_from_watching_into_polling(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch)
    api.ready.remove(AUTORUNS)
    query_file = api.query_file
    watches, sleeps = [], []
    now = 0

    def quiet_watch(name, env, **kwargs):
        nonlocal now
        if name != "watch_flow_completions.vql":
            return query_file(name, env, **kwargs)
        watches.append(now)
        now += kwargs["timeout"]
        return []

    def sleep(seconds):
        nonlocal now
        sleeps.append(now)
        now += seconds
        if now >= 360:
            api.ready.add(AUTORUNS)

    monkeypatch.setattr(api, "query_file", quiet_watch)
    monkeypatch.setattr(host.collection, "time", SimpleNamespace(monotonic=lambda: now, sleep=sleep))
    api.invoke("--linux-plan", str(plan))
    assert watches == list(range(0, 300, 30))
    assert sleeps == [300, 330]
    assert Counter(api.reads) == Counter(api.inventory)


def test_linux_repeated_filefinder_sources_keep_separate_bindings_and_time_caveat(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch, web=True)
    result = api.invoke("--linux-plan", str(plan), expected_exit=2)
    assert result["status"] == "complete_with_failures"
    assert Counter(api.reads) == Counter(api.inventory)
    group, = [g for g in result["group_progress"]["groups"] if g["group"] == "linux-web-server"]
    assert {member["selected_artifact"]: member["flow_id"] for member in group["members"]
            if member["selected_artifact"].startswith(FINDER)} == {
        label: FLOW_IDS[label] for label in (f"{FINDER}[web_log_inventory]", f"{FINDER}[web_files]")
    }
    assert "time window was not enforced" in Path(result["host_report_file"]).read_text()
    prepared = api.invoke("--request-id", result["request_id"], "--plan-only")
    saved = json.loads(Path(prepared["analysis_plan_file"]).read_text())
    gap, = saved["collection_failures"]
    assert gap["artifact"] == "Linux.Sys.LogHunter" and gap["state"] == "analysis_scope_unverified"


def test_linux_handoff_survives_removal_of_disposable_plan_and_inventory(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch)
    api.ready.remove(AUTORUNS)
    partial = api.invoke("--linux-plan", str(plan), "--poll-timeout-seconds", "0", expected_exit=2)
    assert partial["pending_flow_ids"] == [FLOW_IDS[AUTORUNS]]
    assert partial["group_progress"]["groups"][0]["counts"]["pending"] == 1
    resume = resume_argv(partial)
    assert "--linux-plan" not in resume and "--expected-flow-set" in resume and "--review-ready" in resume
    plan.unlink()
    (tmp_path / "inventory.json").unlink()
    api.ready.add(AUTORUNS)
    with patch.object(host.collection, "ensure_collection", side_effect=AssertionError("duplicate submission")):
        result = api.invoke(*resume)
        error = api.invoke("--request-id", result["request_id"], "--group-review", "specialist", expected_exit=1)
    assert "require Windows" in error
    assert result["request_id"] == partial["request_id"]
    assert result["group_progress"]["groups"][0]["counts"]["accepted"] == len(api.inventory)
    assert Counter(api.reads) == Counter(api.inventory)
    assert api.watches == 0


@pytest.mark.parametrize("empty", [False, True])
def test_linux_autoruns_scan_warning_limits_finished_flow(tmp_path, monkeypatch, empty):
    api, plan = linux_replay(tmp_path, monkeypatch)
    if empty:
        api.components[AUTORUNS] = []
    api.scan_message = "Autoruns partial scan with exit code 3"
    result = api.invoke("--linux-plan", str(plan), expected_exit=2)
    assert result["status"] == "complete_with_failures"
    group, = result["group_progress"]["groups"]
    assert group["counts"]["partial"] == 1
    assert "partial scan" in Path(result["host_report_file"]).read_text()


def test_mapped_linux_keeps_autoruns_inapplicable_despite_available_artifact(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch, mode="mapped-disk")
    result = api.invoke("--linux-plan", str(plan), "--skip-ai")
    group, = result["group_progress"]["groups"]
    assert any(m["logical_id"] == "autoruns" and m["outcome"] == "not_applicable" for m in group["members"])
    assert set(api.reads) == {"Linux.Sys.Users", "Linux.Sys.Groups", "Linux.Sys.LastUserLogin", "Linux.Sys.LogHunter"}
    assert not api.calls


def test_linux_unavailable_recommendation_limits_assessment_even_without_progress(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch, autoruns=False)
    result = api.invoke("--linux-plan", str(plan), "--group-review", "off", expected_exit=2)
    assert result["status"] == "complete_with_failures"
    assert "group_progress" not in result
    assert AUTORUNS in Path(result["host_report_file"]).read_text()


def test_skipped_autoruns_has_distinct_report_gap(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch, skip_autoruns=True)
    result = api.invoke("--linux-plan", str(plan), expected_exit=2)
    assert AUTORUNS not in api.reads
    assert result["status"] == "complete_with_failures"
    assert "explicitly skipped" in Path(result["host_report_file"]).read_text()


def test_linux_selection_cannot_mutate_a_saved_review_or_use_windows_specialists(tmp_path, monkeypatch):
    api, plan = linux_replay(tmp_path, monkeypatch)
    with patch.object(host.collection, "ensure_collection", side_effect=AssertionError("unexpected collection")):
        for options, phrase in ((["--group-review", "specialist"], "require Windows"),
                                (["--request-id", "prior"], "--request-id")):
            assert phrase in api.invoke("--linux-plan", str(plan), *options, expected_exit=1)
        with pytest.raises(ValueError, match="does not accept collection"):
            cli.analyze(["--flow", "F.existing", "--linux-plan", str(plan)])
    assert not api.calls and not api.reads
