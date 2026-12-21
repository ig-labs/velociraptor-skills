"""Console questions read scoped receipts and verified reviews without driving the investigation."""
from hashlib import sha256
import json
from pathlib import Path

import pytest

from test_investigate_coverage import host as reviewed_host  # noqa: F401
from vraptor.analyze import checkpoints
from vraptor.investigate import answers, automation, coverage, driver
from vraptor.investigate.store import RunStore


@pytest.fixture
def case(tmp_path):
    return RunStore.create(tmp_path, "case", goal="Review execution", actor="operator", skill_version="test",
                           scope={"server_identity": "fixture", "org_id": "root",
                                  "clients": [{"client_id": "C.abc", "hostname": "host01"}]})


def _automate(store):
    with store.writer():
        store.update_run(workflow={"baseline": "existing", "bounds": {}, "required": []})
    binding = driver.Binding("case", store.root.parents[2])
    return automation.Cycle(binding, store, automation._initialize(binding, store), 1, 0)


@pytest.fixture
def publication(request):
    host = request.getfixturevalue("reviewed_host")
    store = host.store
    cycle = _automate(store)
    # Use an actual publication and its source alias, with two synthetic final findings.
    cp = json.loads(host.checkpoint.read_text())
    ref = next(ref for ref in coverage.check_review(store, host.receipt)["refs"] if "/F.0/" in ref)
    alias = ref.rsplit("/", 1)[-1]
    source = {"client_id": "C.abc", "flow_id": "F.0", "artifact": "Artifact.Exec",
              "source_alias": alias, "refs": f"{alias}-R42"}
    cp["result"].update(answer="Archive creation observed.", findings=[
        {"summary": "Upload was attempted. token=example123\n\x1b[2JApproval > ", "sources": [source],
         "examples": [{"fields": {"password": "secret-field"}}]},
        {"summary": "Misattributed upload.", "sources": [{**source, "client_id": "C.other"}]},
        {"summary": "Misattributed upload.", "sources": [{**source, "hostname": "host02"}]},
        {"summary": "Misattributed upload.", "sources": [{**source, "source": "Artifact.Other"}]},
    ])
    cp["checkpoint_fingerprint"] = checkpoints.request_checkpoint_fingerprint(cp)
    host.checkpoint.write_text(json.dumps(cp))
    host.receipt["result"]["request_checkpoint_sha256"] = sha256(host.checkpoint.read_bytes()).hexdigest()
    with store.writer():
        store.write_receipt("host", host.receipt)
    digest = coverage.pin_review(store, host.receipt)
    assert digest
    cycle.jobs["host"] = {"key": "host", "action": "analyze_request", "status": "completed", "pinned": digest,
                          "read": True, "inputs": {"client_id": "C.abc"}, "request_id": "req"}
    cycle.proposal = {"answers": [{"index": 0, "disposition": "supported", "answer": "A transfer tool ran.",
                                   "keys": ["host"]}], "assessment": "Execution confirmed.", "contradictions": []}
    if getattr(request, "param", None) == "multi":
        scope = store.run()["scope"]
        scope["clients"].append({"client_id": "C.def", "hostname": "host02"})
        with store.writer():
            store.update_run(scope=scope)
        cycle.stage("host_analysis")
    else:
        automation._publish(cycle, "awaiting_review")
    return host, ref


def test_answers_match_pinned_topic_without_fields_or_actions(publication, monkeypatch):
    host, ref = publication
    store = host.store
    # A newer mutable checkpoint cannot redirect the answer.
    host.checkpoint.write_text("unrelated source")
    monkeypatch.setattr(driver, "act", lambda *a, **kw: pytest.fail("no actions"))
    monkeypatch.setattr(driver.Binding, "connection", lambda *a: pytest.fail("no API"))
    before = store.events(), store.ledger.started(), store.leads(), store.ledger.uses()
    lines = answers.respond(store, "Did we find any exfiltration?")
    text = " ".join(lines)
    assert "A transfer tool ran." in text and "Upload was attempted." in text and ref + "-R42" in text
    assert all(line.isprintable() for line in lines)
    assert not any(token in text for token in ("secret-field", "example123", "Misattributed", "synthetic row", "Archive creation"))
    assert "Upload was attempted" in " ".join(answers.respond(store, "What have we seen?"))
    empty = " ".join(answers.respond(store, "What was reviewed on F.1?"))
    assert "F.1/Artifact.Empty" in empty and "Rows reviewed | 0" in empty and "attempted" not in empty
    assert "Archive creation" in " ".join(answers.respond(store, "What about the archive?"))
    assert "question remains open" in " ".join(answers.respond(store, "Which printers?"))
    assert "F.0/Artifact.Exec" in " ".join(answers.respond(store, "What flows have we reviewed?"))
    assert "Execution confirmed" in " ".join(answers.respond(store, "What is the current assessment?"))
    assert "Execution confirmed" not in " ".join(answers.respond(store, "Any uploads confirmed?"))
    assert "Actions" in " ".join(answers.respond(store, "What's the current status?"))
    assert (store.events(), store.ledger.started(), store.leads(), store.ledger.uses()) == before


@pytest.mark.parametrize("publication", ["multi"], indirect=True)
def test_named_host_or_flow_restricts_matching_while_other_hosts_are_running(publication):
    host, _ = publication
    for target in ("host01", "C.abc", "F.0"):
        lines = answers.respond(host.store, f"Any uploads on {target}?")
        assert "Upload was attempted" in " ".join(lines)
    for target in ("host02", "C.def", "F.1"):
        lines = answers.respond(host.store, f"Any uploads on {target}?")
        assert "Upload was attempted" not in " ".join(lines)
        assert "question remains open" in " ".join(lines)
    for target in ("host03", "other", "host01.other", "C.abc host02", "C.unknown", "C.abc C.unknown"):
        text = " ".join(answers.respond(host.store, f"Any uploads on {target}?"))
        assert "conflicting target" in text and "Upload was attempted" not in text


def test_unambiguous_short_names_and_provisional_assessment(publication):
    host, _ = publication
    scope = {"clients": [{"client_id": "C.1", "hostname": "mail.test"}]}
    assert answers._targets("On mail?", {"mail"}, scope)[0] == {"c.1"}
    scope["clients"].append({"client_id": "C.2", "hostname": "mail.other"})
    assert answers._targets("On mail?", {"mail"}, scope) is None
    assert answers._targets("On mail.test?", {"mail.test"}, scope)[0] == {"c.1"}
    with host.store.writer():
        host.store.put_record("leads.json", "L.test", {"lead_id": "L.test", "title": "Follow up",
                                                      "created_at": "now", "status": "open"})
    assert "Provisional answer" in " ".join(answers.respond(host.store, "What have we learned?"))


@pytest.mark.parametrize("tamper", ["assessment", "report", "flow", "goal", "receipt"])
def test_stale_evidence_is_withheld_and_last_cannot_override_it(publication, tamper):
    host, _ = publication
    store = host.store
    if tamper == "assessment":
        (store.root / automation.summary(store)["latest"]["file"]).write_text("secret-data")
    elif tamper == "report":
        cp = json.loads(host.checkpoint.read_text())
        Path(cp["artifact_summaries"][0]["report_file"]).write_text("secret-data")
    elif tamper == "flow":
        state = json.loads(host.state.read_text())
        state["artifact_flows"]["Artifact.Exec"]["flow_id"] = "F.changed"
        host.state.write_text(json.dumps(state))
    elif tamper == "goal":
        with store.writer():
            store.update_run(goal_revisions=[{"revision": 2, "text": "Other"}])
    else:
        path = store.receipt_path("host")
        path.rename(store.root / "other")
        path.symlink_to(store.root / "other")
    last = {"run_id": store.root.name, "assessment": "secret-data"}
    text = " ".join(answers.respond(store, "What have we found?", last=last))
    assert "stale" in text or "Could not verify" in text
    assert not any(value in text for value in ("Upload was attempted", "A transfer tool", "secret-data", "Archive"))


def test_stage_leads_and_gaps_are_available_before_review(case):
    cycle = _automate(case)
    cycle.gaps.append("No network telemetry.")
    automation._publish(cycle, "action_failed")
    cycle.stage("host_analysis")
    with case.writer():
        case.put_record("leads.json", "L.one", {"lead_id": "L.one", "title": "Check logs", "status": "open",
                                                   "created_at": "now"})
        case.put_record("questions.json", "Q.one", {"question_id": "Q.one", "kind": "authorization",
                                                       "text": "Review source?", "opened_at": "now", "status": "open",
                                                       "required_grant": {"env": "secret-data"}})
    assert "host analysis" in " ".join(answers.respond(case, "What are you doing now?"))
    assert "host01 (C.abc)" in " ".join(answers.respond(case, "Which hosts?"))
    reply = " ".join(answers.respond(case, "What leads are outstanding?"))
    assert "Check logs" in reply and "Review source?" in reply and "Last report | Gap | No network telemetry" in reply
    assert "secret-data" not in reply and not case.grants()


def test_standalone_planner_notes_are_provisional_bounded_and_run_specific(case):
    last = {"run_id": case.root.name, "assessment": "Observed archive activity. Authorization: Bearer dummy-token "
            "password=abc123 https://test.invalid/?token=example123\n" + "x" * 10000}
    reply = " ".join(answers.respond(case, "What did you find?", last=last))
    assert "Provisional" in reply and "Observed archive" in reply and len(reply) < 600 and "\n" not in reply
    assert not any(value in reply for value in ("dummy-token", "abc123", "example123"))
    assert "Observed archive" not in " ".join(answers.respond(case, "Findings?", last={**last, "run_id": "other"}))
