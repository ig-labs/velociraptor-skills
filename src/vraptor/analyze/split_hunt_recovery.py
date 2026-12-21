"""Validated per-stage receipts for a single streaming hunt chunk."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Collection, Mapping

from vraptor.agent.config import ResolvedAgentExecution
from vraptor.agent.runtime import AgentRequest
from vraptor.analyze import escalation_verdict, flagged_items, host, recovery, triage, triage_assessment
from vraptor.analyze.stage_identity import stage_execution_identity


def flag_scope(work: Mapping[str, Any], ref: str) -> dict:
    scope = {**work["provenance"][ref], **work["partition_scope"]}
    return escalation_verdict.bind_source(scope, work.get("profiles") or {})


class SplitHuntRecovery:
    """Bind one triage receipt and its independent assessment packets to the live inputs."""

    def __init__(self, store: recovery.ChunkStore, work: Mapping[str, Any], *,
                 spec: ResolvedAgentExecution, limits: Mapping[str, Any], exempt_fields: Collection[str]):
        self.store = store
        self.work = work
        self.exempt_fields = exempt_fields
        self.counts: Counter[str] = Counter()
        self.restored_packets: set[str] = set()
        # The parent generation binds server, profile, method and update cursor.
        # Ignore acquisition segment revisions outside this chunk. Digest native
        # rows separately so hashing never builds a second full native batch.
        self.slot = recovery.fingerprint([
            "hunt-triage-v1", work["partition_scope"], work["chunk"]["artifact"], list(work["source_rows"]),
        ])
        self.triage_input = recovery.fingerprint([
            work["question"], work["source_rows"], work["provenance"],
            [recovery.fingerprint(work["native_rows"][ref]) for ref in work["source_rows"]],
            stage_execution_identity(spec, "triage", triage.TRIAGE_CONTRACT),
            limits, work["task"].prompt, flagged_items.SCHEMA_VERSION,
        ])
        self.assessment_input = recovery.fingerprint([
            self.triage_input, stage_execution_identity(spec, "assessment", triage_assessment.ASSESSMENT_CONTRACT),
            work["assessment_plan"]["analysis_limits"],
        ])

    def _triage_task(self) -> AgentRequest:
        return replace(self.work["task"], task_id=self.slot, prompt=self.triage_input)

    def restore_triage(self, directory: Path, validate: Callable[[str], dict]) -> tuple[dict, dict] | None:
        """Flagged items supply the original notes only under a verified complete receipt."""
        saved, reason = self.store.lookup(self._triage_task())
        if reason:
            self.counts["triage_" + reason] += 1
            return None
        try:
            items = saved["triage_items"]
            if not isinstance(items, list):
                raise ValueError("Invalid triage receipt")
            flags, identifiers = [], {}
            for item_id in items:
                item = flagged_items.load_item(directory, item_id)
                ref = item["ref"]
                if (item["scope"] != flag_scope(self.work, ref)
                        or item["question"] != self.work["question"]
                        or item["evidence"] != self.work["native_rows"][ref]):
                    raise ValueError("Flagged item does not match current source")
                flags.append({key: item[key] for key in ("kind", "ref", "notes")})
                identifiers[ref] = item_id
            return validate(triage.saved_flags_text(flags)), identifiers
        except (KeyError, OSError, TypeError, ValueError):
            self.counts["triage_invalid"] += 1
            return None

    def save_triage(self, identifiers: dict[str, str]) -> None:
        self.store.accept(self._triage_task(), {"triage_items": list(identifiers.values())})

    def _assessment_task(self, task: AgentRequest) -> AgentRequest:
        refs = task.metadata["assessment_refs"]
        return replace(
            task,
            task_id=recovery.fingerprint(["hunt-assessment-v1", self.slot, list(refs)]),
            prompt=recovery.fingerprint([
                self.assessment_input, task.prompt,
                [self.work["provenance"][ref]["flagged_item_id"] for ref in refs],
            ]),
        )

    def _retain(self, task: AgentRequest, result: dict) -> bool:
        """Apply the source-literal rule to all narrative records, including dismissals."""
        text = result.get("assessment_text")
        if not isinstance(text, str):
            return False

        def values():
            for ref in task.metadata["assessment_refs"]:
                locator = self.work["provenance"][ref]
                for key in ("client_id", "flow_id", "hostname", "fqdn"):
                    yield key, locator.get(key)
                # Only projected rows reserve underscore fields for metadata.
                for field, value in self.work["native_rows"][ref].items():
                    if field not in self.exempt_fields:
                        yield field, value
                for field, value in self.work["source_rows"][ref].items():
                    if not field.startswith("_") and field not in self.exempt_fields:
                        yield field, value

        def prose():
            # Preserve embedded tabs in the narrative, as the validator does.
            for line in text.splitlines():
                record = line.partition("\t")[0]
                column = 2 if record == "DISMISS" else host._WORKER_TRAILING_TEXT_FIELDS.get(record)
                if column:
                    yield line.split("\t", column)[-1]

        return recovery.prose_retainable(prose(), values())

    def get(self, task: AgentRequest) -> dict | None:
        # assess_triaged_chunk_async revalidates every packet against its
        # assigned flags before treating a restored disposition as accepted.
        saved, reason = self.store.lookup(self._assessment_task(task))
        if reason:
            self.counts["assessment_" + reason] += 1
            return None
        if not self._retain(task, saved):
            self.counts["assessment_invalid"] += 1
            return None
        self.restored_packets.add(task.task_id)
        return saved

    def accept(self, task: AgentRequest, result: dict, *, repair: Any = None) -> None:
        if self._retain(task, result):
            self.store.accept(self._assessment_task(task), result, repair=repair)
        else:
            self.counts["assessment_uncached"] += 1

    def record_assessments(self, records: dict[str, dict]) -> None:
        for task_id, record in records.items():
            if record.get("reused"):
                self.counts["assessment_reused"] += 1
            else:
                if task_id in self.restored_packets:
                    self.counts["assessment_invalid"] += 1
                self.counts["assessment_new" if record["status"] == "accepted" else "assessment_failed"] += 1
