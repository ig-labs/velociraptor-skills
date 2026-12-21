"""Paired synthetic recall through the dedicated Autoruns hunt publication."""

import csv
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from p2_matrix_support import record_case
from test_autoruns_regex import EXACT, RULE
from test_tiered_routing_parity import model_profile
from vraptor.agent.providers import OpenAIResponsesAdapter
from vraptor.agent.runtime import ProviderResponse
from vraptor.autoruns import BASE_AUTORUNS_ARTIFACT, dedup_ai, golden, regex_store
from vraptor.hunt import command


HUNT = "H.matrix-autoruns"
SEED = r"c:\users\public\fixture-agent.exe"
SECONDARY = r"c:\temp\fixture-file-locker.exe"
GOLDEN = r"c:\program files\fixture vendor\updater.exe"
AMBIGUOUS = r"c:\tools\fixture-diagnostics.exe"
CONTROL = r"c:\tools\fixture-inventory.exe"
EVIDENCE_NOTE = "User-writable executable starts from a logon entry."
SECONDARY_NOTE = "Temporary-directory file locker targets the shared archive at logon."
GOLDEN_NOTE = "Stable signed vendor updater in its installation directory."


def stack(path, launch, signer="", count=1):
    return {"_Review": "stack", "Category": "logon", "ImagePath": path, "LaunchString": launch,
            "Signer": signer, "TotalRows": count, "ExampleHosts": ["fixture-endpoint"]}


@pytest.fixture
def native_hunt(tmp_path, monkeypatch, model_profile):
    _, execution, _, _ = model_profile
    database = tmp_path / "golden.sqlite"
    # Both the source DB and its migration record timestamps in the input bound to each run.
    built_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    golden.promote_records(database, [EXACT], regex_rows=[RULE], modified_time=built_at.isoformat())
    with patch.object(regex_store, "datetime", wraps=datetime) as clock:
        clock.now.return_value = built_at
        regex_store.migrate(database, database, backup_dir=tmp_path / "backup")
    database_before = database.read_bytes()
    rules = len(regex_store.load(database)["rules"])
    api = MagicMock(org_id="root")
    client = MagicMock()
    client.return_value.__enter__.return_value = api
    monkeypatch.setattr(command, "VeloApiClient", client)
    monkeypatch.setattr(command, "resolve_api_client", lambda *args: tmp_path / "fixture.yaml")
    monkeypatch.setattr(command, "resolve_agent_execution", lambda: execution)
    monkeypatch.setattr(command.generic, "query_single_hunt", lambda *_: {"artifacts": [BASE_AUTORUNS_ARTIFACT]})

    def run(arm, rows, respond):
        if arm == "baseline":
            monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "legacy")
        else:
            monkeypatch.delenv("AI_SKILLS_ANALYSIS_CONTRACT", raising=False)
        monkeypatch.setattr(OpenAIResponsesAdapter, "execute", respond)
        represented = sum(row["TotalRows"] for row in rows)
        api.query_batches.return_value = [[
            {"_Review": "ready", "Rules": rules, "Ready": True}, *rows,
            {"_Review": "summary", "SourceRows": represented, "EligibleRows": represented,
             "ResidualRows": represented, "GroupCount": len(rows), "EligibleGroups": len(rows),
             "MatchedGroups": 0, "MatchedRows": 0, "HighCountExcludedGroups": 0, "HighCountExcludedRows": 0},
        ]]
        args = command.parse_args([
            "analyze", "--id", "fixture", "--profile", "autoruns", "--hunt-id", HUNT,
            "--artifact", BASE_AUTORUNS_ARTIFACT, "--case-root", str(tmp_path / arm),
            "--autoruns-golden-db", str(database), "--no-autoruns-golden-sync",
        ])
        result = command.command_analyze(args)
        assert database.read_bytes() == database_before
        return result

    return run


def csv_rows(prompt):
    lines = prompt.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("RowId,"))
    evidence = [line for line in lines[start + 1:] if line.split(",", 1)[0].isdigit()]
    return {row["ImagePath"]: row for row in csv.DictReader([lines[start], *evidence])}


@pytest.mark.parametrize(("model_profile", "arm"), [(False, "baseline"), (True, "candidate")],
                         indirect=["model_profile"], ids=["baseline", "candidate"])
def test_autoruns_hunt_paired_recall(tmp_path, native_hunt, arm):
    rows = [stack(SEED, SEED, count=2), stack(SECONDARY, f"{SECONDARY} --target=shared-archive"),
            stack(GOLDEN, GOLDEN, signer="fixture vendor"),
            stack(AMBIGUOUS, AMBIGUOUS), stack(CONTROL, CONTROL)]
    identities = {row["ImagePath"]: dedup_ai.digest(dedup_ai.identity(row)) for row in rows}
    labels = [{"id": label_id, "priority": priority, "evidence": [
        {"hunt_id": HUNT, "artifact": BASE_AUTORUNS_ARTIFACT, "identity_id": identities[path]}]}
        for label_id, priority, path in (("user-writable-logon", "high", SEED), ("file-locker", "critical", SECONDARY))]
    stages = []

    async def respond(adapter, request, **kwargs):
        stage = request.metadata["stage"]
        stages.append((stage, adapter.configuration.model))
        indexed = csv_rows(request.prompt)
        seed = indexed[SEED]["RowId"]
        secondary = indexed[SECONDARY]["RowId"]
        if stage == "autoruns-classification" or (arm == "baseline" and stage == "autoruns-ai-review"):
            assert set(indexed) == {SEED, SECONDARY, GOLDEN, AMBIGUOUS, CONTROL}
            gold = indexed[GOLDEN]["RowId"]
            if arm == "baseline" or len(stages) == 1:
                # In P2 this legacy severity is invalid and must cause a retry.
                suspicious = [f"SUSPICIOUS\t{seed}\thigh\t{EVIDENCE_NOTE}",
                              f"SUSPICIOUS\t{secondary}\tcritical\t{SECONDARY_NOTE}"]
            else:
                suspicious = [f"SUSPICIOUS\t{seed}\t{EVIDENCE_NOTE}", f"SUSPICIOUS\t{secondary}\t{SECONDARY_NOTE}",
                              f"SUSPICIOUS\t{indexed[AMBIGUOUS]['RowId']}\tReview diagnostic path."]
            return ProviderResponse(output="\n".join([*suspicious, f"POTENTIAL_GOLDEN\t{gold}\t{GOLDEN_NOTE}", "END"]))
        assert stage == "autoruns-assessment"
        assert set(indexed) == {SEED, SECONDARY, AMBIGUOUS}
        assert indexed[SEED]["TriageNotes"] == EVIDENCE_NOTE
        return ProviderResponse(output=(
            f"ASSESSMENT\t{seed}\treportable\thigh\t{EVIDENCE_NOTE}\n"
            f"ASSESSMENT\t{secondary}\treportable\tcritical\t{SECONDARY_NOTE}\n"
            f"ASSESSMENT\t{indexed[AMBIGUOUS]['RowId']}\tomit\t\tDiagnostic entry has no abuse indicator.\nEND"
        ))

    result = native_hunt(arm, rows, respond)
    if arm == "baseline":
        # P0 used the legacy metadata name for this same native classifier.
        assert stages in ([("autoruns-classification", "fixture-model")], [("autoruns-ai-review", "fixture-model")])
    else:
        assert stages == [("autoruns-classification", "fixture-model"), ("autoruns-classification", "fixture-model"),
                          ("autoruns-assessment", "fixture-assess")]
    assert result["review_complete"] and result["manifest"]["represented_row_count"] == 6
    assert result["manifest"]["model_reviewed_group_count"] == len(rows)
    if arm == "candidate":
        manifest = result["manifest"]
        assert manifest["triage_suspicious_count"] == manifest["assessment_reviewed_count"] == 3
        omitted, = manifest["assessment_omissions"]
        assert omitted["disposition"] == "omit" and omitted["severity"] == ""
        assert omitted["reason"] == "Diagnostic entry has no abuse indicator."
    assert {(row["IdentityId"], row["Severity"]) for row in result["suspicious_rows"]} == {
        (identities[SEED], "high"), (identities[SECONDARY], "critical"),
    }
    candidate, = result["potential_golden_rows"]
    assert candidate["ImagePath"] == GOLDEN and "Severity" not in candidate
    with Path(result["potential_golden_csv"]).open(newline="") as source:
        proposal, = csv.DictReader(source)
    assert proposal["ImagePath"] == GOLDEN and proposal["Reason"] == GOLDEN_NOTE
    review_csv = Path(result["analysis_review_csv"])
    record_case(tmp_path, capability="autoruns-hunt", arm=arm, labels=labels, source_rows=rows,
                result=Path(result["report_json"]), hunt_id=HUNT, sidecars={review_csv.name: review_csv})


@pytest.mark.parametrize("model_profile", [True], indirect=True)
def test_autoruns_hunt_end_skips_assessment(native_hunt):
    stages = []

    async def respond(adapter, request, **kwargs):
        stages.append(request.metadata["stage"])
        assert set(csv_rows(request.prompt)) == {CONTROL}
        return ProviderResponse(output="END")

    result = native_hunt("candidate", [stack(CONTROL, CONTROL)], respond)
    assert result["review_complete"] and result["manifest"]["model_reviewed_group_count"] == 1
    assert result["manifest"]["assessment_part_count"] == 0
    assert result["suspicious_rows"] == result["potential_golden_rows"] == []
    assert stages == ["autoruns-classification"]
