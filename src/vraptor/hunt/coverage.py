"""Count host execution from the complete hunt flow inventory by exact client ID."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Mapping

from vraptor.analyze import flow
from vraptor.hunt import diagnostics


TERMINAL_HUNT_STATES = frozenset({"FINISHED", "STOPPED"})


def baseline_coverage(execution: Mapping[str, Any], hunt_state: str) -> str:
    """Terminal attempts allow review. Only successful targets satisfy execution."""
    target, completed = execution.get("target_count"), execution.get("completed_count")
    if (execution.get("denominator_basis") != "baseline_targets"
            or execution.get("completion_scope_verified") is not True
            or type(target) is not int or type(completed) is not int
            or target <= 0 or not 0 <= completed <= target):
        return "unknown"
    if completed == target:
        return "complete"
    return "incomplete" if hunt_state in TERMINAL_HUNT_STATES else "provisional"


def flow_summary(
    flows: Iterable[Mapping[str, Any]], *, baseline_client_ids: set[str] | None = None,
) -> dict[str, Any]:
    """A successful attempt satisfies its host, including attempts with zero rows."""
    # Without success, an open attempt can still finish. An unknown attempt
    # prevents declaring the host failed until all its outcomes are known.
    states_by_client: dict[str, set[str]] = {}
    missing_id_rows = result_rows = 0
    partial_flows = partial_rows = 0
    states: Counter[str] = Counter()
    diagnostic_count = 0
    sample: list[dict[str, Any]] = []
    for row in flows:
        for record in diagnostics.records(row):
            diagnostic_count += 1
            sample.append(record)
        if len(sample) > diagnostics.SAMPLE_LIMIT:
            sample = sorted(sample, key=diagnostics.rank)[:diagnostics.SAMPLE_LIMIT]
        state = flow.flow_state(row)
        states[state] += 1
        reported = flow.flow_reported_rows(row)
        result_rows += reported
        if reported and flow.classify_flow(state) == flow.FLOW_FAILED_TERMINAL:
            partial_flows += 1
            partial_rows += reported
        client_id, _ = flow.flow_identifiers(row)
        if client_id:
            states_by_client.setdefault(client_id, set()).add(flow.classify_flow(state))
        else:
            missing_id_rows += 1

    precedence = (flow.FLOW_SUCCESSFUL_TERMINAL, flow.FLOW_OPEN, flow.FLOW_UNKNOWN, flow.FLOW_FAILED_TERMINAL)
    outcomes = {
        client_id: next(outcome for outcome in precedence if outcome in attempts)
        for client_id, attempts in states_by_client.items()
    }

    def counts(client_ids: set[str]) -> dict[str, int]:
        by_state = Counter(outcomes[client_id] for client_id in client_ids)
        completed = by_state[flow.FLOW_SUCCESSFUL_TERMINAL]
        failed = by_state[flow.FLOW_FAILED_TERMINAL]
        return {
            "responded_count": len(client_ids),
            "completed_count": completed,
            "failed_count": failed,
            "terminal_count": completed + failed,
            "open_count": by_state[flow.FLOW_OPEN],
            "unknown_count": by_state[flow.FLOW_UNKNOWN],
        }

    observed = set(outcomes)
    all_counts = counts(observed)
    result: dict[str, Any] = {
        "flow_count": sum(states.values()),
        "client_count": len(observed),
        "success_terminal_client_count": all_counts["completed_count"],
        "flow_rows_missing_client_id": missing_id_rows,
        "flow_states": dict(states),
        "reported_result_row_count": result_rows,
    }
    for key, value in all_counts.items():
        result[key.replace("_count", "_client_count")] = value
    execution: dict[str, Any] = {
        **all_counts, "denominator_basis": "responding_hosts", "target_count": None,
        "pending_count": None, "observed_client_count": len(observed),
        "unidentified_flow_count": missing_id_rows,
        "flow_diagnostics": {"count": diagnostic_count, "sample": sorted(sample, key=diagnostics.rank)},
        # Across all attempts, including retries and clients outside the baseline.
        # Do not extrapolate from the bounded query/flow diagnostic sample.
        "failed_flows_with_rows": partial_flows, "failed_flow_reported_rows": partial_rows,
    }
    if baseline_client_ids is not None:
        scoped = counts(observed & baseline_client_ids)
        missing = baseline_client_ids - observed
        execution.update(
            **scoped, denominator_basis="baseline_targets", target_count=len(baseline_client_ids),
            completion_scope_verified=True,
            pending_count=len(baseline_client_ids) - scoped["terminal_count"],
            no_observed_flow_count=len(missing), no_observed_flow_client_id_sample=sorted(missing)[:20],
            outside_baseline_count=len(observed - baseline_client_ids),
        )
        for key, value in scoped.items():
            result["baseline_" + key.replace("_count", "_client_count")] = value
        result["baseline_pending_client_count"] = execution["pending_count"]
    result["host_execution"] = execution
    return result


def execution_for_flows(
    flows: Iterable[Mapping[str, Any]], baseline_client_ids: set[str] | None = None,
    *, observed_at: str = "", baseline_captured_at: str = "",
) -> dict[str, Any]:
    execution = flow_summary(flows, baseline_client_ids=baseline_client_ids)["host_execution"]
    if observed_at:
        execution["observed_at"] = observed_at
    if baseline_client_ids is not None and baseline_captured_at:
        execution["baseline_captured_at"] = baseline_captured_at
    return execution


def summary_line(execution: Mapping[str, Any]) -> str:
    """Render one bounded line with a distinct unit for every count."""
    if not execution:
        return "Host execution counts unavailable."
    if execution.get("denominator_basis") == "baseline_targets":
        target = execution.get("target_count")
        label = f"{target} baseline targets" if target is not None else "baseline target count unavailable"
    else:
        target_count = execution.get("recorded_target_count")
        target_label = (
            f"recorded target count {target_count}, membership unavailable"
            if target_count is not None else "total targeted hosts unknown"
        )
        observed = execution.get("responded_count")
        label = (
            f"{observed} hosts with observed flows ({target_label})"
            if observed is not None else target_label
        )
    parts = [label]
    if execution.get("completed_count") is not None:
        parts.append(f"{execution['completed_count']} successfully completed")
    for key, name in (("failed_count", "failed"), ("open_count", "open"), ("unknown_count", "unknown state"),
                      ("terminal_count", "terminal"), ("pending_count", "pending"),
                      ("no_observed_flow_count", "without an identified flow")):
        if execution.get(key) is not None:
            parts.append(f"{execution[key]} {name}")
    if execution.get("outside_baseline_count"):
        outside = execution["outside_baseline_count"]
        parts.append(f"{outside} additional {'host' if outside == 1 else 'hosts'} outside the baseline")
    if execution.get("unidentified_flow_count"):
        count = execution["unidentified_flow_count"]
        parts.append(f"{count} {'flow' if count == 1 else 'flows'} without a client ID")
    if execution.get("failed_flows_with_rows"):
        parts.append(f"failed flows reporting rows across all attempts: {execution['failed_flows_with_rows']} "
                     f"({execution['failed_flow_reported_rows']} unfiltered rows)")
    target = execution.get("target_count")
    completed = execution.get("completed_count")
    if (execution.get("denominator_basis") == "baseline_targets" and execution.get("completion_scope_verified") is True
            and type(target) is int and target > 0 and type(completed) is int and 0 <= completed <= target):
        parts.append(f"Completion rate {completed}/{target} endpoints")
    if execution.get("observed_at"):
        parts.append(f"observed at {execution['observed_at']}")
    if execution.get("baseline_captured_at"):
        parts.append(f"baseline captured at {execution['baseline_captured_at']}")
    return "Host execution: " + ", ".join(parts) + "."


def server_stats_line(stats: Mapping[str, int] | None) -> str:
    """Use server-defined cumulative counters with their original meanings."""
    if not stats:
        return ""
    labels = (
        ("total_clients_scheduled", "clients scheduled"),
        ("total_finished_clients", "finished"),
        ("total_clients_with_results", "with results"),
        ("total_clients_without_results", "without results"),
        ("total_clients_with_errors", "with errors"),
        ("total_collected_rows", "collected rows"),
    )
    values = [f"{stats[key]} {label}" for key, label in labels if stats.get(key) is not None]
    return "Server hunt statistics: " + ", ".join(values) + "." if values else ""
