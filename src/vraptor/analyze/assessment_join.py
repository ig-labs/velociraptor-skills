"""Join validated assessment repairs to a single-source hunt's saved candidates."""

from copy import deepcopy

from vraptor.analyze import coordinator, synthesis, triage_assessment


def decision_refs(result: dict) -> set[str]:
    """Evidence can support multiple findings, but cannot also be dismissed or uplifted."""
    refs = {row["ref"] for finding in result["findings"] for row in finding["evidence"]}
    for field in ("assessment_dismissals", "uplift_candidates"):
        for row in result.get(field, []):
            if row["ref"] in refs:
                raise ValueError("Conflicting assessment decisions")
            refs.add(row["ref"])
    if any(row["ref"] not in refs for row in result.get("relevant_context", [])):
        raise ValueError("Assessment context lacks a decision")
    return refs


def join(accepted: dict, results: list[dict]) -> dict:
    """Return preliminary inputs for a separate final review, leaving the checkpoint intact."""
    groups = accepted["groups"]
    coverage = accepted["coverage"]
    if (not groups or not results or accepted["status"] != "complete_with_failures"
            or accepted["result_role"] != "preliminary_candidates"
            or accepted.get("assessment_contract") != triage_assessment.ASSESSMENT_CONTRACT
            or len(groups) != coverage["accepted_chunks"]
            or len(groups) + len(results) != coverage["planned_chunks"]
            or sum(g["coverage"]["reviewed_rows"] for g in groups) != coverage["reviewed_rows"]):
        raise ValueError("Expected all outstanding assessments for a partial hunt")

    for part in [*groups, *results]:
        counts = part["coverage"]
        if (part["status"] != "complete" or part["artifact"] != groups[0]["artifact"]
                or not counts["planned_chunks"] == counts["accepted_chunks"] == 1
                or not counts["planned_rows"] == counts["reviewed_rows"] > 0):
            raise ValueError("Incomplete or mismatched assessment group")

    seen = decision_refs(accepted)
    for result in results:
        if (result.get("assessment_contract") != accepted["assessment_contract"]
                or result.get("question") != accepted["question"]):
            raise ValueError("Assessment contract or question changed")
        refs = decision_refs(result)
        if not refs or refs & seen or len(refs) > result["coverage"]["reviewed_rows"]:
            raise ValueError("Missing, overlapping or excess assessment decisions")
        seen.update(refs)

    # Group summaries reserve the existing namespaces without reprocessing their
    # findings. The native reducer assigns new IDs and remaps linked context.
    extra = coordinator._compact_synthesis_result(synthesis.preliminary(
        [*groups, *results], question=accepted["question"], scope="hunt",
    ))
    if extra["coverage"]["reviewed_rows"] != coverage["planned_rows"]:
        raise ValueError("Assessment rows do not reconcile with acquired coverage")
    joined = deepcopy(accepted)
    joined["groups"].extend(extra["groups"][len(groups):])
    joined["coverage"].update(extra["coverage"], result_review="complete")
    for key in ("findings", "relevant_context"):
        joined[key].extend(extra[key])
    joined.update(coordinator._hunt_assessment_decisions([accepted, *results]))
    resolved = f"{len(results)} chunk(s) were not accepted; coverage is incomplete."
    joined["limitations"] = [item for item in joined["limitations"] if item != resolved]
    for key in ("limitations", "bounded_follow_up"):
        joined[key] = list(dict.fromkeys(joined[key] + extra[key]))
    count = len(joined["findings"])
    if (len({finding["id"] for finding in joined["findings"]}) != count
            or sum(g["candidate_count"] for g in joined["groups"]) != count):
        raise ValueError("Joined candidate identities do not reconcile with group counts")
    joined.update(status="complete", analysis_status="complete", finding_count=count,
                  answer=f"{count} preliminary candidate(s) require final evidence review.")
    return joined
