"""Deterministic analyst response shared by the offline group-review tests."""
from vraptor.agent.runtime import AgentRequest, AgentResult


def successful(task: AgentRequest, output: str) -> AgentResult:
    return AgentResult(task_id=task.task_id, status="succeeded", output=output, output_file="",
                       events_file="", manifest_file="", elapsed_seconds=0.01)
