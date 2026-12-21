"""One native request can review confirmed sources before its last submission."""
from collections import Counter
import json
from pathlib import Path
from threading import Event
from unittest.mock import patch

import pytest

from test_host_group_workflow import CLIENT, FLOW_IDS, SCOPE, SERVICES, TASKS, HostReplay, host


class SubmittingHost(HostReplay):
    def __init__(self, root, *, reused=True):
        super().__init__(root, (SERVICES, TASKS))
        self.existing = {SERVICES} if reused else set()
        self.queued = []
        self.accepted = Event()
        self.drop_reply = False
        self.mismatch = False

    def query_file(self, name, env, **kwargs):
        if name == "queue_collect_client.vql":
            artifact, = json.loads(env["Artifacts"])
            assert artifact not in self.existing
            if artifact == TASKS:
                assert self.accepted.wait(timeout=5), "analysis waited for the last submission"
            self.existing.add(artifact)
            self.queued.append(artifact)
            if artifact == TASKS and self.drop_reply:
                raise RuntimeError("submission outcome unknown")
            return [{"flow_id": FLOW_IDS[artifact]}]
        if name == "list_flows.vql":
            return [self.flow_row(a) for a in self.existing]
        if name == "get_flow.vql":
            requested = json.loads(env["flow_ids"])
            assert requested and set(requested) <= {FLOW_IDS[a] for a in self.existing}
            rows = super().query_file(name, env, **kwargs)
            # First submission is running when acknowledged. The next native
            # pre-submission inventory will observe it as complete.
            if requested == [FLOW_IDS[SERVICES]]:
                rows[0].update(state="RUNNING", artifacts_with_results=[], total_collected_rows=0)
            return rows
        return super().query_file(name, env, **kwargs)

    def flow_row(self, artifact):
        row = super().flow_row(artifact)
        if self.mismatch and artifact == SERVICES:
            row["RequestSpecsJson"] = json.dumps([{"artifact": TASKS}])
        return row

    def invoke(self, *args, **kwargs):
        persist = host.host_analysis_state.persist

        def saved(path, state):
            persist(path, state)
            if state["artifacts"].get(SERVICES, {}).get("analysis_status") == "complete":
                self.accepted.set()

        with patch.object(host.host_analysis_state, "persist", saved):
            return super().invoke(*args, **kwargs)


@pytest.mark.parametrize("reused", [True, False])
def test_host_queues_and_analyzes_one_confirmed_artifact_before_final_submission(tmp_path, reused):
    api = SubmittingHost(tmp_path, reused=reused)
    checked, metered = [], []
    guard = host.collection.submission_guard.set(
        lambda actual, client, request: checked.append((actual, client.client_id, request.requested_artifacts)),
    )
    meter = host.collection.submission_meter.set(
        lambda client, spec: metered.append((client.client_id, spec.artifact)),
    )
    try:
        result = api.invoke("--artifact", SERVICES, "--artifact", TASKS)
    finally:
        host.collection.submission_meter.reset(meter)
        host.collection.submission_guard.reset(guard)
    assert checked == [(api, CLIENT, [SERVICES, TASKS])]
    assert api.queued == ([TASKS] if reused else [SERVICES, TASKS])
    assert metered == [(CLIENT, a) for a in api.queued]
    assert result["status"] == "complete" and result["artifact_task_count"] == 2
    assert api.reads == [SERVICES, TASKS]
    assert Counter(api.calls) == {"triage": 2, "host-synthesis": 1}
    checkpoint = json.loads(Path(result["request_checkpoint_file"]).read_text())
    assert {row["flow_id"] for row in checkpoint["artifact_summaries"]} == {FLOW_IDS[SERVICES], FLOW_IDS[TASKS]}
    assert checkpoint["source_observation"]["all_artifacts_expected_complete"]


def test_group_handoff_preserves_policy_and_completed_work(tmp_path):
    api = SubmittingHost(tmp_path)
    with patch.object(host.group_review, "group_progress", wraps=host.group_review.group_progress) as project:
        result = api.invoke(*SCOPE, "--group-review", "progress")
    first = project.call_args_list[0]
    progress = host.group_review.group_progress(*first.args)
    tasks, = (m for m in progress["groups"][0]["members"] if m["selected_artifact"] == TASKS)
    assert tasks["outcome"] == "pending" and tasks["acquisition_status"] == "pending_submission"
    assert result["group_progress"]["groups"][0]["group"] == "persistence-state"
    assert api.queued == [TASKS]
    assert api.reads == [SERVICES, TASKS]


def test_lost_final_reply_preserves_accepted_work_and_reconciles_without_replay(tmp_path):
    api = SubmittingHost(tmp_path)
    api.drop_reply = True
    args = ("--artifact", SERVICES, "--artifact", TASKS)
    assert "submission outcome unknown" in api.invoke(*args, expected_exit=1)
    assert api.calls == ["triage"] and not list(tmp_path.rglob("request-analysis.json"))
    # A separate host request may replace the current host view before recovery.
    next(tmp_path.rglob("host-analysis-state.json")).unlink()
    assert api.invoke(*args)["status"] == "complete"
    assert api.queued == [TASKS]
    assert api.reads == [SERVICES, TASKS]
    assert api.watches == 0


def test_readback_mismatch_never_enters_analysis_or_submits_next_artifact(tmp_path):
    api = SubmittingHost(tmp_path, reused=False)
    api.mismatch = True
    error = api.invoke("--artifact", SERVICES, "--artifact", TASKS, expected_exit=1)
    assert "server-effective artifact arguments differ" in error
    assert api.queued == [SERVICES] and api.calls == api.reads == []


def test_rejected_submission_preserves_other_request(tmp_path):
    api = SubmittingHost(tmp_path)
    prior = api.invoke("--artifact", SERVICES)
    path = Path(prior["host_state_file"])
    before = path.read_bytes()

    def deny(client, spec):
        raise RuntimeError("submission stopped")

    to_thread = host.asyncio.to_thread

    async def pending_review(fn, *args, **kwargs):
        if fn is host.build_workload:
            await host.asyncio.Future()
        return await to_thread(fn, *args, **kwargs)

    token = host.collection.submission_meter.set(deny)
    try:
        # Keep the first review in flight until the rejected submit surfaces.
        with patch.object(host.asyncio, "to_thread", pending_review):
            error = api.invoke("--artifact", SERVICES, "--artifact", TASKS, expected_exit=1)
    finally:
        host.collection.submission_meter.reset(token)
    assert "submission stopped" in error
    assert path.read_bytes() == before
    assert api.queued == []
