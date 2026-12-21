"""Replay a labeled generic live stack against the original P0 and P2 protocols."""

import csv
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute
from vraptor.analyze import stack_review
from vraptor.artifacts.policy import build_artifact_policy
from vraptor.hunt import live


ARTIFACT = "Example.Synthetic.Audit"
STACK_ID = "audit_family"
HUNT_ID = "H.synthetic-stack"
ROWS = (
    {"Family": "routine-backup", "Authorized": True, "Impact": "none"},
    {"Family": "recovery-change", "Authorized": False, "Impact": "recovery-disabled"},
    {"Family": "unclassified-update", "Authorized": True, "Impact": "none"},
    {"Family": "identity-change", "Authorized": False, "Impact": "privileged-membership"},
)
# Independent labels refer to the one-based positions in the immutable source fixture.
EXPECTED = {2: "critical", 4: "high"}
CONTROLS = {1, 3}


class AuditApi:
    def query(self, vql, env=None, **kwargs):
        return [{"RowCount": len(ROWS)}] if "count() AS RowCount" in vql else []

    def query_batches(self, vql, env=None, **kwargs):
        if "FROM StackHostGroups" in vql:
            assert "Family AS Pivot1" in vql
            yield [{"Pivot1": row["Family"], "HostCount": 1, "Count": 1} for row in ROWS]
        elif "FROM ImpactRows" in vql:
            yield [{"ClientId": "C.audit", "Fqdn": "audit.example", "RowCount": 1}]
        elif "FROM ReviewRows" in vql:
            # Bind the query selector produced by the real stacking path to the source record.
            record, = [row for row in ROWS if row["Family"] in env.values()]
            yield [{"ClientId": "C.audit", "Fqdn": "audit.example", **record}]
        else:
            raise AssertionError(f"Unexpected query {vql!r}")


@pytest.mark.parametrize("arm", ["baseline", "candidate"])
def test_generic_stack_recall(tmp_path, monkeypatch, arm):
    sparse = arm == "candidate"
    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment" if sparse else "legacy")
    execution = ResolvedAgentExecution(route=ResolvedAgentRoute(
        provider="openai", model="fixture", protocol="responses", timeout_seconds=60, max_retries=1,
        max_concurrency=1,
    ))
    monkeypatch.setattr(live, "resolve_agent_execution", lambda **_: execution)
    seen = {"aggregate": [], "assessment": []}

    def model(**kwargs):
        batch = list(csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1])))
        lines = []
        for row in batch:
            family, = json.loads(row["Values"])
            if "GroupId" not in row:
                seen["aggregate"].append(family)
                if family.endswith("-change") or (sparse and family.startswith("unclassified-")):
                    prefix = "SUSPICIOUS" if sparse else "FLAG"
                    fields = [prefix, row["RowId"]]
                    if not sparse:
                        fields.extend(["notable", "medium"])
                    lines.append("\t".join([*fields, "Verify change authorization."]))
                continue
            original, = json.loads(row["SourceRows"])
            assert original["Family"] == family and row["RowsExhaustive"] == "true"
            seen["assessment"].append(family)
            if original["Authorized"]:
                assert sparse
                lines.append(f"DISMISS\t{row['GroupId']}\tAuthorized maintenance.")
            else:
                priority = "critical" if original["Impact"] == "recovery-disabled" else "high"
                lines.append(f"ASSESSMENT\t{row['GroupId']}\tsuspicious\t{priority}\t"
                             f"{original['Impact']}\tUnapproved change recorded in the source event.")
        return "\n".join([*lines, "END"]), {}

    monkeypatch.setattr(stack_review.autoruns_ai_review, "run_agent_text_async", model)
    profile = {"review": {"stacks": {STACK_ID: {"analysis_role": "signature",
                                                "server_dimensions": ["Family"], "dimensions": ["Family"]}}}}
    result = live.analyze_live_hunt(
        AuditApi(), investigation_id="synthetic", hunt_row={"hunt_id": HUNT_ID, "state": "FINISHED"},
        request=SimpleNamespace(expected_specs=[SimpleNamespace(artifact=ARTIFACT)]),
        policy_snapshot=build_artifact_policy(profiles={ARTIFACT: profile}), hunt_root=tmp_path / HUNT_ID,
        autoruns_ai_review_enabled=True, synthesis_mode="none",
    )
    checkpoint = json.loads(Path(result["state_file"]).read_text())["specialized_analysis"]
    predictions = {entry["finding_id"]: entry["severity"] for entry in checkpoint["findings"]}
    native_refs = {
        i: "generic-stack:" + live.accounting_id_for(artifact=ARTIFACT, scope={}, stack_id=STACK_ID,
                                                    values=[record["Family"]])
        for i, record in enumerate(ROWS, start=1)
    }
    assert seen["aggregate"] == [record["Family"] for record in ROWS]
    assert set(seen["assessment"]) == {ROWS[i - 1]["Family"] for i in ({2, 3, 4} if sparse else {2, 4})}
    assert {native_refs[i]: priority for i, priority in EXPECTED.items()} == predictions
    assert {native_refs[i] for i in CONTROLS}.isdisjoint(predictions)
    stack = checkpoint["artifacts"][ARTIFACT]["streaming_stack"]
    assert stack["represented_row_count"] == len(ROWS) and stack["followup"]["part_count"] == 1
    if sparse:
        dismissed, = stack["omitted_by_assessment"]
        assert "generic-stack:" + dismissed["accounting_id"] == native_refs[3]
        assert not stack["pending_flags"]
