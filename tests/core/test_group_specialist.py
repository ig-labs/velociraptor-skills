"""Offline request-scoped tests for provisional persistence and execution reviews."""

import asyncio
import copy
import json
from dataclasses import replace

import pytest

from group_analyst_fixture import successful
from test_core_collection_analysis_cli import TEST_LIMITS
from vraptor.analyze import final_review, group_specialist, host, runtime, synthesis
from vraptor.analyze.references import format_source_reference
from vraptor.collect.catalog import resolve_collection_policy
from vraptor.common import token_budget

SERVICES = "Windows.System.Services"
TASKS = "Windows.System.TaskScheduler"
STARTUP = "Windows.Sys.StartupItems"
PREFETCH = "Windows.Forensics.Prefetch"
AMCACHE = "Windows.Detection.Amcache"
PERSISTENCE = "persistence-state"
EXECUTION = "execution-history"
PATH_FIELD = {SERVICES: "AbsoluteExePath", TASKS: "Command"}
EXECUTABLE = r"C:\ProgramData\Demo\runner.exe"


def collection_fixture(group=PERSISTENCE):
    artifacts = (SERVICES, TASKS, STARTUP) if group == PERSISTENCE else (AMCACHE, PREFETCH)
    resolution = resolve_collection_policy(
        groups=[group], target_mode="mapped-disk", available_artifacts=artifacts
    )
    payload = {
        "request_id": "synthetic-request",
        "org_id": "O.synthetic",
        "client_id": "C.synthetic",
        "collection_resolution": resolution,
        "artifact_flows": [
            {
                "artifact": artifact, "artifact_name": artifact, "flow_id": f"F.synthetic{index}",
                "available_result_components": [artifact], "is_finished": artifact != STARTUP,
                "flow_state": "RUNNING" if artifact == STARTUP else "FINISHED",
            }
            for index, artifact in enumerate(artifacts)
        ],
    }
    aliases = host.ensure_collection_source_aliases(payload)
    entries = {}
    for index, descriptor in enumerate(aliases.values()):
        name = descriptor["artifact"]
        ref = format_source_reference(descriptor["alias"], 7)
        evidence = {
            "ref": ref, "artifact": name, "chunk_index": 0, "chunk_count": 1,
            "fields": {PATH_FIELD.get(name, "FullPath"): EXECUTABLE},
            "source": {**descriptor, "source_alias": descriptor["alias"], "source_row_number": 7},
        }
        result = {
            "format": "artifact-analysis-v2", "task_id": f"artifact-task-{index}",
            "artifact": name, "question": "What is security relevant?", "status": "complete",
            "coverage": {"planned_chunks": 1, "accepted_chunks": 1, "planned_rows": 2, "reviewed_rows": 2},
            "answer": "No reportable findings were identified.", "relevant_context": [],
            "limitations": [], "bounded_follow_up": [],
        }
        domains = ["Persistence"] if group == PERSISTENCE else ["Execution"]
        result["findings"] = [{
            "id": "F1", "confidence": "high", "domains": domains,
            "summary": "Selected executable path.", "evidence": [evidence],
        }]
        entries[name] = {
            "artifact": name, "artifact_name": name, "flow_id": descriptor["flow_id"],
            "analysis_status": "waiting" if name == STARTUP else "complete",
            "source_status": "open" if name == STARTUP else "successful_terminal",
            "result_status": "complete", "source_fingerprint": f"native-{name}",
            "result": result,
            "plan_summary": {
                "analysis_limits": TEST_LIMITS.as_dict(), "source_aliases": aliases,
                "task_mode": "incident_response", "source_fingerprint": f"native-{name}",
            },
        }
    return payload, {
        "request_id": payload["request_id"], "client_id": payload["client_id"],
        "analysis_identity": "analysis-fixture", "artifacts": entries,
    }


def ready(payload, state, history=None):
    return group_specialist.ready_reviews(
        payload=payload, state=state, question="Which observations are corroborated?",
        execution_identity={"model": "fixture"}, history=history if history is not None else {},
    )


def model_output(task):
    # Obtain exactly the transient candidate IDs the existing host protocol shows the analyst.
    selected = next(line for line in task.prompt.splitlines()
                    if line.startswith("Exact selected evidence/context: "))
    rows = json.loads(selected.split(": ", 1)[1])
    return "\n".join([
        "ANSWER", "The records identify a common executable path.",
        "FINDINGS", "FINDING\tM1\thigh\tPersistence\tTwo registrations name this executable.",
        *(f"EVIDENCE\tM1\t{row['ref']}" for row in rows),
        "RELEVANT_CONTEXT", "None.", "LIMITATIONS", "Authorization remains unknown.",
        "FOLLOW_UP", "Validate the file identity.",
        "DISPOSITIONS", *(f"DISPOSITION\t{row['candidate']}\tsupported_finding\tM1\t{row['ref']}"
                         "\tThe registration identifies the selected path." for row in rows), "END",
    ])


def run(review, output=model_output, *, schedule=None):
    calls = []

    def execute(task):
        calls.append(task)
        return successful(task, output(task))

    record = asyncio.run(group_specialist.run_review(review, execute=execute, schedule=schedule))
    [task] = calls
    assert (task.metadata["stage"], task.metadata["analysis_routing"]["route"]) == ("group-specialist", "reasoning")
    return record


@pytest.mark.parametrize(("contract", "context", "expected"), [
    ("triage-assessment", "None", "accepted"),
    ("legacy", "None", "failed"),
    ("triage-assessment", "None extra", "failed"),
    ("triage-assessment", "None\nNone.", "failed"),
    ("triage-assessment", "None\nCONTEXT\tM1\tS0001-R7\tenvironment\tClaimed context", "failed"),
])
def test_specialist_validates_standalone_empty_context_marker(contract, context, expected):
    payload, state = collection_fixture()
    state["analysis_contract"] = contract
    [review] = ready(payload, state)
    record = run(review, lambda task: model_output(task).replace("\nNone.\n", f"\n{context}\n", 1))
    assert record["status"] == expected
    assert bool(record["relationships"]) == (expected == "accepted")


def test_split_specialist_resumes_past_a_failed_previous_validator(monkeypatch):
    payload, state = collection_fixture()
    state["analysis_contract"] = "triage-assessment"
    history = {}
    with monkeypatch.context() as old:
        old.setattr(synthesis, "SPLIT_PRIORITY_CONTRACT", "synthesis-assessed-priority-v1")
        [previous] = ready(payload, state, history)
        failure = run(previous, lambda _: "invalid")
        assert failure["status"] == "failed"
        assert group_specialist.commit_review(history, previous, failure)
        assert not ready(payload, state, history)
    [current] = ready(payload, state, history)
    assert current.review_identity != previous.review_identity
    assert group_specialist.commit_review(history, current, run(current))
    assert history[current.group][-1]["status"] == "accepted"
    assert not ready(payload, state, history)


def test_early_review_commits_once_per_native_input_then_settles():
    payload, state = collection_fixture()
    history = {}
    [early] = ready(payload, state, history)
    assert (early.group, early.phase) == (PERSISTENCE, "early")
    reversed_state = {**state, "artifacts": dict(reversed(list(state["artifacts"].items())))}
    assert ready(payload, reversed_state)[0].fingerprint == early.fingerprint
    scheduled = []

    def schedule(task, worker):
        scheduled.append((task.metadata["stage"], task.metadata["analysis_routing"]["route"]))
        return worker(task)

    result = run(early, schedule=schedule)
    assert scheduled == [("group-specialist", "reasoning")]
    assert result["status"] == "accepted"
    [relation] = result["relationships"]
    assert {(c["artifact"], c["id"], c["source_fingerprint"]) for c in relation["candidates"]} == {
        (name, "F1", state["artifacts"][name]["source_fingerprint"]) for name in (SERVICES, TASKS)
    }
    evidence = {(e["source"]["artifact"], e["source"]["source_id"], e["source"]["source_row_number"])
                for e in relation["evidence"]}
    assert evidence == {
        (name, state["artifacts"][name]["result"]["findings"][0]["evidence"][0]["source"]["source_id"], 7)
        for name in (SERVICES, TASKS)
    }
    assert group_specialist.commit_review(history, early, result)
    assert not group_specialist.commit_review(history, early, result)
    assert not ready(payload, state, history)

    state["artifacts"][STARTUP].update(analysis_status="complete", source_status="successful_terminal")
    flow = next(item for item in payload["artifact_flows"] if item["artifact"] == STARTUP)
    flow.update(is_finished=True, flow_state="FINISHED")
    [settled] = ready(payload, state, history)
    assert settled.phase == "settled" and settled.fingerprint != early.fingerprint
    def withdrawn(task):
        rows = [line.split("\t") for line in model_output(task).splitlines()
                if line.startswith("DISPOSITION\t")]
        return "\n".join([
            "ANSWER", "Additional evidence does not establish an actionable link.",
            "FINDINGS", "None.", "RELEVANT_CONTEXT", "None.",
            "LIMITATIONS", "The shared path is also registered by routine software.",
            "FOLLOW_UP", "None.", "DISPOSITIONS",
            *(f"DISPOSITION\t{row[1]}\tomit\t-\t{row[4]}\tIndependent corroboration is inadequate."
              for row in rows), "END",
        ])

    assert not group_specialist.invalidate_stale_reviews(history, state)
    assert len(group_specialist.final_group_context(history)) == 1
    final = run(settled, withdrawn)
    assert final["status"] == "accepted"
    assert not final["relationships"]
    assert group_specialist.commit_review(history, settled, final)
    assert not ready(payload, state, history)
    assert group_specialist.final_group_context(history) == []
    text = group_specialist.render_reviews(history).lower()
    assert PERSISTENCE in text and "withdraw" in text


@pytest.mark.parametrize("core_state", ["running", "source_failed", "empty"])
def test_two_distinct_accepted_artifacts_required(core_state):
    payload, state = collection_fixture()
    entry = state["artifacts"][TASKS]
    if core_state == "empty":
        entry["result"]["findings"] = []
    else:
        entry["analysis_status"] = core_state
        entry["source_status"] = "open" if core_state == "running" else "failed"
    assert not ready(payload, state)


def test_two_logical_memberships_of_one_source_do_not_corroborate_each_other():
    payload, state = collection_fixture()
    sources = payload["collection_resolution"]["logical_sources"]
    task = next(source for source in sources if source["selected_artifact"] == TASKS)
    task["selected_artifact"] = SERVICES
    payload["collection_resolution"]["physical_sources"] = [
        {**item, "logical_sources": [source["source_key"] for source in sources
                                     if source["selected_artifact"] == item["artifact"]]}
        for item in payload["collection_resolution"]["physical_sources"] if item["artifact"] != TASKS
    ]
    assert not ready(payload, state)


def test_group_review_preflights_current_reasoning_budget_on_resume():
    payload, state = collection_fixture()
    history = {}
    args = dict(payload=payload, state=state, question="Assess", execution_identity={}, history=history)
    [first] = group_specialist.ready_reviews(**args, limits=TEST_LIMITS)
    assert group_specialist.commit_review(history, first, run(first))
    assert group_specialist.ready_reviews(**args, limits=TEST_LIMITS) == []
    small = replace(TEST_LIMITS, maximum_input_tokens=20, maximum_evidence_tokens_per_item=8,
                    instruction_reserve_tokens=4, prior_context_reserve_tokens=4, safety_reserve_tokens=4)
    [second] = group_specialist.ready_reviews(**args, limits=small)
    failed = asyncio.run(group_specialist.run_review(
        second, execute=lambda _task: pytest.fail("oversized specialist prompt was dispatched"),
    ))
    assert failed["status"] == "failed"


@pytest.mark.parametrize("field,value", [
    ("org_id", "O.other"), ("flow_id", "F.unowned"), ("scope_id", "unrelated-request"),
])
def test_foreign_candidate_never_enters_specialist_input(field, value):
    payload, state = collection_fixture()
    evidence = state["artifacts"][TASKS]["result"]["findings"][0]["evidence"][0]
    evidence["source"][field] = value
    assert not ready(payload, state)


def test_model_cannot_link_same_basename_in_different_directories():
    payload, state = collection_fixture()
    evidence = state["artifacts"][TASKS]["result"]["findings"][0]["evidence"][0]
    evidence["fields"]["Command"] = r"C:\Users\Other\runner.exe"
    for review in ready(payload, state):
        assert not run(review)["relationships"]


def test_execution_group_retains_native_identity_independently_of_input_order():
    payload, state = collection_fixture(EXECUTION)
    [review] = ready(payload, state)
    assert review.group == EXECUTION
    assert review.phase == "settled"
    reordered = copy.deepcopy(payload)
    reordered["artifact_flows"].reverse()
    reordered["collection_resolution"]["logical_sources"].reverse()
    assert ready(reordered, state)[0].fingerprint == review.fingerprint


def test_quiet_settlement_reuses_early_review_for_identical_inputs():
    payload, state = collection_fixture()
    [early] = ready(payload, state)
    history = {}
    assert group_specialist.commit_review(history, early, run(early))
    entry = state["artifacts"][STARTUP]
    entry.update(analysis_status="complete", source_status="successful_terminal", total_rows=0)
    entry["result"]["findings"] = []
    entry["result"]["coverage"].update(planned_rows=0, reviewed_rows=0)
    flow = next(item for item in payload["artifact_flows"] if item["artifact"] == STARTUP)
    flow.update(is_finished=True, flow_state="FINISHED", total_rows=0)
    assert not ready(payload, state, history)
    assert len(group_specialist.final_group_context(history)) == 1


def test_provider_identity_and_question_bind_the_checkpoint():
    payload, state = collection_fixture()
    [early] = ready(payload, state)
    history = {}
    assert group_specialist.commit_review(history, early, run(early))
    for question, model in (
        ("Which observations are corroborated?", "other-model"),
        ("Do these paths identify the same binary?", "fixture"),
    ):
        [different] = group_specialist.ready_reviews(
            payload=payload, state=state, question=question, execution_identity={"model": model}, history=history
        )
        assert different.fingerprint != early.fingerprint


def test_conflicting_principals_do_not_support_join():
    payload, state = collection_fixture()
    state["artifacts"][SERVICES]["result"]["findings"][0]["evidence"][0]["fields"]["UserAccount"] = "Alice"
    state["artifacts"][TASKS]["result"]["findings"][0]["evidence"][0]["fields"]["UserName"] = "Bob"
    [review] = ready(payload, state)
    assert not run(review)["relationships"]


@pytest.mark.parametrize("separate_arguments", [False, True])
def test_different_arguments_on_shared_interpreter_do_not_support_join(separate_arguments):
    payload, state = collection_fixture()
    for artifact, suffix in ((SERVICES, "one"), (TASKS, "two")):
        row = state["artifacts"][artifact]["result"]["findings"][0]["evidence"][0]
        exe = r"C:\Windows\System32\example.exe"
        args = rf"/load C:\jobs\{suffix}.dll"
        row["fields"] = {"Command": exe, "Arguments": args} if separate_arguments else {"Command": f"{exe} {args}"}
    [review] = ready(payload, state)
    assert not run(review)["relationships"]


@pytest.mark.parametrize("change", ["reset", "candidate", "source"])
def test_reconciliation_retires_changed_or_reset_early_sources(change):
    payload, state = collection_fixture()
    [early] = ready(payload, state)
    history = {}
    assert group_specialist.commit_review(history, early, run(early))
    history = json.loads(json.dumps(history))
    assert not group_specialist.invalidate_stale_reviews(history, state)
    entry = state["artifacts"][TASKS]
    if change == "reset":
        entry["analysis_status"] = "running"
    elif change == "candidate":
        entry["result"]["findings"][0]["summary"] = "The candidate was corrected."
    else:
        entry["source_fingerprint"] = "replaced"
    assert group_specialist.invalidate_stale_reviews(history, state)
    assert not group_specialist.final_group_context(history)


def test_failed_specialist_retries_only_after_request_for_retry():
    payload, state = collection_fixture()
    [early] = ready(payload, state)
    history = {}
    record = run(early, lambda task: "Unusable model response.")
    assert record["status"] == "failed"
    assert not record["relationships"]
    assert group_specialist.commit_review(history, early, record)
    assert not group_specialist.invalidate_stale_reviews(history, state)
    assert not ready(payload, state, history)
    assert group_specialist.invalidate_stale_reviews(history, state, retry_failed=True)
    assert ready(payload, state, history)[0].fingerprint == early.fingerprint


def group_advisory():
    payload, state = collection_fixture()
    [early] = ready(payload, state)
    history = {}
    assert group_specialist.commit_review(history, early, run(early))
    return group_specialist.final_group_context(history), early.results


def test_final_review_translates_each_candidate_and_all_its_evidence_to_current_aliases():
    context, results = group_advisory()
    results = copy.deepcopy(list(reversed(results)))
    remapped = {}
    for i, result in enumerate(results):
        evidence = result["findings"][0]["evidence"][0]
        new_alias = f"S{1000 + i:04d}"
        evidence["source"]["source_alias"] = new_alias
        evidence["ref"] = format_source_reference(new_alias, evidence["source"]["source_row_number"])
        remapped[f"A{i + 1:04d}:F1"] = [evidence["ref"]]
    workers = {str(i): runtime._artifact_as_host_worker(result, index=i, count=len(results))
               for i, result in enumerate(results)}
    notes = final_review.group_notes(context, workers)
    [record] = json.loads(notes.splitlines()[-1])
    assert record["candidate_references"] == remapped
    assert record["group"] == PERSISTENCE

    missing = copy.deepcopy(context)
    missing[0]["relationships"][0]["candidates"][0]["rows"].append(["unrelated-source", 88])
    assert final_review.group_notes(missing, workers) == ""


def test_final_review_keeps_original_candidates_when_group_notes_exceed_budget():
    context, results = group_advisory()
    prompts = []

    def execute(task):
        prompts.append(task.prompt)
        return successful(task, model_output(task))

    def review(plan):
        return asyncio.run(runtime.execute_host_synthesis_from_artifact_results_async(
            plan=plan, artifact_results=copy.deepcopy(results),
            question="Which observations are corroborated?", execute=execute,
        ))["host_result"]

    baseline_plan = {"scope_type": "host", "analysis_limits": TEST_LIMITS.as_dict()}
    unassisted = review(baseline_plan)
    [base_prompt] = prompts
    prompts.clear()
    assisted = review({**baseline_plan, "group_review_context": context})
    [augmented_prompt] = prompts
    assert augmented_prompt.startswith(base_prompt)
    assert "candidate_references" in augmented_prompt[len(base_prompt):]
    assert assisted["final_review"]["candidate_count"] == 2

    prompts.clear()
    limits = baseline_plan["analysis_limits"].copy()
    limits["maximum_input_tokens"] = token_budget.estimate_tokens(base_prompt, limits["token_encoding"])
    fallback = review({"scope_type": "host", "analysis_limits": limits, "group_review_context": context})
    assert prompts == [base_prompt]
    assert fallback["final_review"] == unassisted["final_review"]
    assert fallback["findings"] == unassisted["findings"]


def test_synthesis_cache_key_preserves_empty_context_and_binds_specialist_referrals():
    context, results = group_advisory()
    def key(plan):
        return synthesis.cache_key(results=results, question="Which records agree?", plan=plan,
                                   execution={"model": "offline"})
    baseline = key({})
    assert key({"group_review_context": []}) == baseline
    assert key({"group_review_context": context}) != baseline
    withdrawn_context = copy.deepcopy(context)
    withdrawn_context[0]["relationships"][0]["summary"] = "Withdrawn in a later review."
    assert key({"group_review_context": context}) != key({"group_review_context": withdrawn_context})


def test_locally_valid_alias_collision_between_saved_artifacts_refuses_group_review():
    payload, state = collection_fixture()
    assert ready(payload, state)
    services = state["artifacts"][SERVICES]["result"]["findings"][0]["evidence"][0]
    alias = services["source"]["source_alias"]
    task = state["artifacts"][TASKS]
    source_map = copy.deepcopy(task["plan_summary"]["source_aliases"])
    evidence = task["result"]["findings"][0]["evidence"][0]
    source_id = evidence["source"]["source_id"]
    task["plan_summary"]["source_aliases"] = {source_id: {**source_map[source_id], "alias": alias}}
    evidence["ref"] = format_source_reference(alias, evidence["source"]["source_row_number"])
    evidence["source"]["source_alias"] = alias
    assert not ready(payload, state)


def test_terminal_partial_without_findings_triggers_settled_review():
    payload, state = collection_fixture()
    history = {}
    [early] = ready(payload, state)
    assert group_specialist.commit_review(history, early, run(early))

    flow = next(item for item in payload["artifact_flows"] if item["artifact"] == STARTUP)
    flow.update(is_finished=True, flow_state="ERROR", total_rows=1)
    entry = state["artifacts"][STARTUP]
    entry.update(analysis_status="complete", result_status="complete_with_failures", total_rows=1)
    issue = "Named component B could not be read."
    entry["result"].update(status="complete_with_failures", findings=[], limitations=[issue])
    entry["plan_summary"]["artifacts"] = [{"artifact": STARTUP, "components": [
        {"component": "B", "state": "failed", "query_error": issue},
    ]}]

    [settled] = ready(payload, state, history)
    assert settled.phase == "settled" and settled.fingerprint != early.fingerprint
    assert {item["artifact"] for item in settled.results} == {SERVICES, TASKS}
    assert any(issue in gap for gap in settled.gaps)
    assert f"{STARTUP} native flow ERROR" in settled.gaps
    assert f"{STARTUP}: B failed" in settled.gaps
    assert issue in settled.question
    assert group_specialist.commit_review(history, settled, run(settled))
    assert issue in group_specialist.render_reviews(history)
    assert not ready(payload, state, history)
    # A corrected coverage-only member invalidates the settled revision that cited its failure.
    entry["analysis_status"] = "pending"
    assert group_specialist.invalidate_stale_reviews(history, state)
    assert [r["phase"] for r in history[PERSISTENCE]] == ["early"]


@pytest.mark.parametrize("binary,linked", [(EXECUTABLE, True), ("runner.exe", False)])
def test_execution_review_matches_only_absolute_native_prefetch_binary(binary, linked):
    payload, state = collection_fixture(EXECUTION)
    row = state["artifacts"][AMCACHE]["result"]["findings"][0]["evidence"][0]
    row["fields"] = {"FullPath": EXECUTABLE}
    row = state["artifacts"][PREFETCH]["result"]["findings"][0]["evidence"][0]
    row["fields"] = {"Binary": binary, "Hash": "1EB0C978"}
    [review] = ready(payload, state)
    def execute(task):
        return successful(task, model_output(task).replace("\thigh\tPersistence\t", "\thigh\tExecution\t"))
    result = asyncio.run(group_specialist.run_review(review, execute=execute))
    assert result["status"] == "accepted"
    assert bool(result["relationships"]) is linked
    if linked:
        assert "share path" in result["relationships"][0]["summary"]
