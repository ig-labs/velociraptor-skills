from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest

from vraptor.agent.config import ResolvedAgentExecution
from vraptor.agent.config import ResolvedAgentRoute
from vraptor.agent.runtime import AgentRequest
from vraptor.agent.runtime import AgentResult
from vraptor import cli
from vraptor.analyze import chunk_repair
from vraptor.analyze import limits as analysis_limits
from vraptor.analyze import prompt_debug
from vraptor.analyze import host as collection_analysis
from vraptor.analyze import command as collection_analysis_cli


TEST_LIMITS = analysis_limits.resolve_analysis_limits({})
TEST_POLICY = collection_analysis_cli.artifact_policy.load_artifact_policy()


FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "velociraptor"
    / "paginated-multicomponent.json"
)


class PaginatedFixtureApi:
    def __init__(
        self,
        fixture: dict[str, Any],
        *,
        page_size: int,
        failed_components: set[str] | None = None,
    ):
        self.page_size = page_size
        self.failed_components = failed_components or set()
        self.rows = {
            str(component["name"]): list(component["rows"])
            for artifact in fixture["artifacts"]
            for component in artifact["components"]
        }
        self.calls: list[str] = []
        self.page_counts: dict[str, int] = {}

    def query_file(
        self,
        _filename: str,
        env: dict[str, str],
        **_kwargs: Any,
    ) -> list[dict[str, Any]]:
        component = str(env["ArtifactName"])
        self.calls.append(component)
        if component in self.failed_components:
            raise RuntimeError("fixture component failure")
        rows = self.rows[component]
        pages = [
            rows[index : index + self.page_size]
            for index in range(0, len(rows), self.page_size)
        ]
        self.page_counts[component] = len(pages)
        return [row for page in pages for row in page]


class CollectionAnalysisIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def payload(self) -> dict[str, Any]:
        return {
            "investigation_id": self.fixture["investigation_id"],
            "hostname": self.fixture["hostname"],
            "client_id": self.fixture["client_id"],
            "request_id": self.fixture["request_id"],
            "requested_artifacts": [
                artifact["artifact"] for artifact in self.fixture["artifacts"]
            ],
            "artifact_flows": [
                {
                    "artifact": artifact["artifact"],
                    "artifact_name": artifact["artifact"],
                    "flow_id": artifact["flow_id"],
                    "flow_state": "FINISHED",
                    "total_rows": sum(
                        len(component["rows"])
                        for component in artifact["components"]
                    ),
                    "available_result_components": [
                        component["name"] for component in artifact["components"]
                    ],
                    "matching_flow_found": True,
                    "is_finished": True,
                }
                for artifact in self.fixture["artifacts"]
            ],
        }

    def profiles(self) -> dict[str, Any]:
        return {
            artifact["artifact"]: {
                "enabled": True,
                "review": {
                    "analysis_fields": ["When", "Command", "User"],
                },
            }
            for artifact in self.fixture["artifacts"]
        }

    def cli_args(self) -> argparse.Namespace:
        return argparse.Namespace(
            synthesis="full",  # This fixture exercises explicit final-review recovery.
            investigation_id=self.fixture["investigation_id"],
            case_root=None,
            client_id=self.fixture["client_id"],
            host=None,
            api_client=None,
            org_id=None,
            collection_type=None,
            artifact=[],
            env=[],
            analysis_input=[],
            flow_timeout_seconds=None,
            date_after=None,
            date_before=None,
            mft_drive=None,
            mft_path_regex=None,
            mft_file_regex=None,
            mft_size_min=None,
            mft_size_max=None,
            evtx_glob=None,
            evtx_ioc_regex=None,
            evtx_whitelist_regex=None,
            evtx_path_regex=None,
            evtx_channel_regex=None,
            evtx_provider_regex=None,
            evtx_id_regex=None,
            evtx_vss_analysis_age=None,
            request_id=self.fixture["request_id"],
            question="What activity is security relevant?",
            timeout_seconds=60,
            poll_interval_seconds=1,
            poll_timeout_seconds=60,
            force_run=False,
            token_encoding=None,
            autoruns_golden_db=None,
            no_autoruns_golden=True,
            plan_only=False,
        )

    def build(
        self,
        *,
        page_size: int,
        failed_components: set[str] | None = None,
    ) -> tuple[dict[str, Any], dict[int, str], PaginatedFixtureApi]:
        api = PaginatedFixtureApi(
            self.fixture,
            page_size=page_size,
            failed_components=failed_components,
        )
        plan, chunks = collection_analysis.build_analysis_workload(
            api,
            self.payload(),
            limits=TEST_LIMITS,
            collection_type="triage",
            profiles=self.profiles(),
        )
        return plan, chunks, api

    def test_pagination_is_fingerprint_and_reference_stable(self):
        baseline_plan, baseline_chunks, baseline_api = self.build(page_size=1)
        expected_components = [
            component["name"]
            for artifact in self.fixture["artifacts"]
            for component in artifact["components"]
        ]
        self.assertEqual(baseline_api.calls, expected_components)
        self.assertTrue(all(count >= 2 for count in baseline_api.page_counts.values()))

        for page_size in (2, 3, 100):
            with self.subTest(page_size=page_size):
                plan, chunks, api = self.build(page_size=page_size)
                self.assertEqual(api.calls, expected_components)
                self.assertEqual(
                    plan["source_fingerprint"],
                    baseline_plan["source_fingerprint"],
                )
                self.assertEqual(
                    plan["plan_fingerprint"],
                    baseline_plan["plan_fingerprint"],
                )
                self.assertEqual(chunks, baseline_chunks)

        multi_rows = [
            row
            for index in sorted(baseline_chunks)
            for row in csv.DictReader(io.StringIO(baseline_chunks[index]))
            if row["_Artifact"] == "Artifact.Multi"
        ]
        self.assertEqual(
            [row["_SourceRef"] for row in multi_rows],
            [
                "S0001-R1",
                "S0001-R2",
                "S0001-R3",
                "S0001-R4",
                "S0003-R1",
                "S0003-R2",
                "S0003-R3",
            ],
        )
        self.assertIn("Invoke-Expression $t", multi_rows[1]["Command"])
        self.assertIn('"nested":"a=b;c"', multi_rows[2]["Command"])

    def test_failed_component_preserves_successful_component_rows(self):
        plan, chunks, api = self.build(
            page_size=2,
            failed_components={"Artifact.Multi/Network"},
        )

        self.assertEqual(
            api.calls,
            [
                "Artifact.Multi/Events",
                "Artifact.Multi/Network",
                "Artifact.Second",
            ],
        )
        multi = next(
            item for item in plan["artifacts"] if item["artifact"] == "Artifact.Multi"
        )
        self.assertEqual(multi["artifact_state"], "partial")
        self.assertEqual(multi["row_count"], 4)
        self.assertEqual(
            [component["state"] for component in multi["components"]],
            ["success", "failed"],
        )
        self.assertIn("fixture component failure", multi["query_error"])
        self.assertEqual(
            [failure["artifact"] for failure in plan["collection_failures"]],
            ["Artifact.Multi"],
        )
        combined_rows = [
            row
            for index in sorted(chunks)
            for row in csv.DictReader(io.StringIO(chunks[index]))
        ]
        multi_refs = [
            row["_SourceRef"]
            for row in combined_rows
            if row["_Artifact"] == "Artifact.Multi"
        ]
        self.assertEqual(
            multi_refs,
            ["S0001-R1", "S0001-R2", "S0001-R3", "S0001-R4"],
        )

    def test_public_collection_flow_and_request_capture_share_one_limit(self):
        multi_flow = self.fixture["artifacts"][0]["flow_id"]
        request = self.fixture["request_id"]
        spec = ResolvedAgentExecution(route=ResolvedAgentRoute(
            provider="openai", model="fixture-model", protocol="responses", max_concurrency=3,
        ))
        policy = collection_analysis_cli.artifact_policy.build_artifact_policy(profiles=self.profiles())
        limits = replace(TEST_LIMITS, maximum_evidence_tokens_per_item=200)
        cases = [
            (["collect", "analyze", "--collection-type", "triage"], 2, False, None, None),
            (["analyze", "--flow", multi_flow], 1, True, multi_flow, None),
            (["analyze", "--request", request], 2, True, None, request),
            (["collect", "analyze", "--collection-type", "triage"], 0, False, None, None),
            (["analyze", "--flow", multi_flow], 0, True, multi_flow, None),
            (["analyze", "--request", request], 0, True, None, request),
            (["collect", "analyze", "--collection-type", "triage"], None, False, None, None),
            (["collect", "analyze", "--request-id", request, "--skip-ai"], 0, False, None, request),
            (["collect", "analyze", "--request-id", request, "--plan-only"], 0, False, None, request),
        ]
        for argv, limit, existing, flow_id, request_id in cases:
            with self.subTest(argv=argv, limit=limit), tempfile.TemporaryDirectory() as directory:
                case_root = Path(directory)
                payload = self.payload()
                if flow_id:
                    payload["artifact_flows"] = [item for item in payload["artifact_flows"] if item["flow_id"] == flow_id]
                    payload["requested_artifacts"] = [item["artifact"] for item in payload["artifact_flows"]]
                payload.update(target_collection_type="triage", all_artifacts_expected_complete=True)
                exchanges: dict[str, list[tuple[str, str]]] = {}

                def execute(task, **_kwargs):
                    self.assertEqual(task.metadata["stage"], "triage")
                    history = exchanges.setdefault(task.task_id, [])
                    output = "END\n" if history else "invalid fixture response\n"
                    history.append((task.prompt, output))
                    return AgentResult(task_id=task.task_id, status="succeeded", output=output,
                                       output_file="", events_file="", manifest_file="", elapsed_seconds=0.01)

                context = SimpleNamespace(case_root=case_root, engagement_id=payload["investigation_id"],
                                          server_profile="fixture", api_client=case_root / "api.yaml",
                                          state_path=case_root / "engagement.json")
                runner = mock.Mock()
                runner.run.side_effect = execute
                with (
                    mock.patch.object(collection_analysis_cli.engagement_context, "resolve", return_value=context),
                    mock.patch.object(collection_analysis_cli.collection, "CASE_ROOT", case_root),
                    mock.patch.object(collection_analysis_cli, "VeloApiClient") as client,
                    mock.patch.object(collection_analysis_cli, "start_collection", return_value=(
                        payload["hostname"], payload, "reused_existing_flows", None,
                    )) as start,
                    mock.patch.object(collection_analysis_cli.artifact_policy, "load_artifact_policy", return_value=policy),
                    mock.patch.object(collection_analysis_cli.analysis_limits, "resolve_analysis_limits", return_value=limits),
                    mock.patch.object(collection_analysis_cli, "resolve_agent_execution", return_value=spec),
                    mock.patch.object(collection_analysis_cli, "create_agent_runner", return_value=runner),
                    mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
                ):
                    client.return_value.__enter__.return_value = PaginatedFixtureApi(self.fixture, page_size=2)
                    capture_flags = [] if limit is None else ["--debug-chunk-prompts", str(limit)]
                    code = cli.main([*argv, "--case-root", directory, "--id", context.engagement_id,
                                     "--client", payload["client_id"], *capture_flags,
                                     "--synthesis", "none", "--format", "json", "--no-progress"])
                self.assertEqual(code, 0, stdout.getvalue())
                selected = start.call_args.args[1]
                self.assertEqual((selected.existing_only, getattr(selected, "flow_id", None), selected.request_id),
                                 (existing, flow_id, request_id))
                result = json.loads(stdout.getvalue())
                if limit is None:
                    self.assertNotIn("debug_chunk_prompts", result)
                    self.assertFalse((case_root / context.engagement_id / "debug").exists())
                    continue
                summary = result["debug_chunk_prompts"]
                preview = "--skip-ai" in argv or "--plan-only" in argv
                total = result["chunk_count"] if preview else len(exchanges)
                self.assertEqual(summary["rendered_count"], total)
                self.assertGreater(total, max(1, limit))
                expected = limit or total
                if limit == 0:
                    self.assertTrue(summary["capture_all"])
                    self.assertEqual(summary["requested_limit"], 0)
                self.assertEqual((summary["saved_count"], summary["response_count"]),
                                 (expected, 0 if preview else 2 * expected))
                path = Path(summary["directory"])
                self.assertEqual(path.parent, case_root.resolve() / context.engagement_id / "debug/chunk-prompts")
                records = json.loads((path / "manifest.json").read_bytes())["prompts"]
                self.assertEqual(len(records), expected)
                for record in records:
                    self.assertEqual(record["request_id"], payload["request_id"])
                    flow = next(item["flow_id"] for item in payload["artifact_flows"] if item["artifact"] == record["artifact"])
                    self.assertEqual({item["flow_id"] for item in record["source_aliases"].values()}, {flow})
                    if preview:
                        self.assertFalse(exchanges)
                        self.assertEqual(record["attempts"], [])
                        self.assertTrue((path / record["file"]).read_bytes())
                        continue
                    self.assertEqual([a["validation_status"] for a in record["attempts"]], ["rejected", "accepted"])
                    saved = [((path / a["prompt_file"]).read_bytes(), (path / a["response_file"]).read_bytes())
                             for a in record["attempts"]]
                    self.assertEqual(saved, [(p.encode(), r.encode()) for p, r in exchanges[record["task_id"]]])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_full_mocked_collect_analyze_workflow_retries_and_publishes(self):
        api = PaginatedFixtureApi(self.fixture, page_size=2)
        payload = self.payload()
        payload.update(
            {
                "target_collection_type": "triage",
                "all_artifacts_expected_complete": True,
            }
        )
        route = ResolvedAgentRoute(
            provider="openai",
            model="fixture-model",
            protocol="responses",
            reasoning_effort="high",
            timeout_seconds=60,
            max_retries=2,
            max_concurrency=4,
        )
        spec = ResolvedAgentExecution(route=route)
        attempts: dict[str, int] = {}
        fail_final_review = True

        def succeeded(task: AgentRequest, output: str) -> AgentResult:
            return AgentResult(
                task_id=task.task_id,
                status="succeeded",
                output=output,
                output_file="",
                events_file="",
                manifest_file="",
                elapsed_seconds=0.01,
            )

        def chunk_output(task: AgentRequest, *, invalid: bool = False) -> str:
            chunk = dict(task.metadata["chunk"])
            lines = [
            ]
            if invalid:
                lines.extend(
                    [
                        "RESULT\tfindings",
                        "FINDING\tF1\tmedium\tauthentiction\tInvalid first attempt.",
                        f"ROW\tF1\tR{int(chunk['row_start']) + 1}\tCommand",
                    ]
                )
            elif chunk["artifact"] == "Artifact.Multi":
                lines.extend([
                    "RESULT\tfindings",
                    "FINDING\tF1\tmedium\tExecution\tOverstated routine PowerShell finding.",
                    "EVIDENCE\tF1\tS0001-R1",
                ])
            else:
                lines.append("RESULT\tno_reportable_findings")
            lines.append("END")
            return "\n".join(lines)

        def synthesis_output(task: AgentRequest) -> str:
            return "\n".join(
                [
                    "ANSWER",
                    "No reportable findings were identified.",
                    "FINDINGS",
                    "None.",
                    "RELEVANT_CONTEXT",
                    "None.",
                    "LIMITATIONS",
                    "None.",
                    "FOLLOW_UP",
                    "None.",
                    *(["DISPOSITIONS",
                       "DISPOSITION\tA0001:F1\tomit\t-\tS0001-R1\tThis isolated command has no established incident linkage."]
                      if task.metadata["stage"] == "host-synthesis" else []),
                    "END",
                ]
            )

        def execute(task: AgentRequest) -> AgentResult:
            attempts[task.task_id] = attempts.get(task.task_id, 0) + 1
            if task.metadata["stage"] == "chunk":
                first_multi = (
                    task.metadata["chunk"]["artifact"] == "Artifact.Multi"
                    and attempts[task.task_id] == 1
                )
                return succeeded(task, chunk_output(task, invalid=first_multi))
            if task.metadata["stage"] == "host-synthesis" and fail_final_review:
                return succeeded(task, "invalid final review")
            return succeeded(task, synthesis_output(task))

        real_write = collection_analysis_cli.atomic_io.write_text_atomic
        writes: list[tuple[Path, str]] = []
        runner = mock.Mock()
        runner.run.side_effect = lambda task, **_kwargs: execute(task)

        def tracked_write(path: Path, text: str, **kwargs) -> None:
            writes.append((Path(path), text))
            real_write(path, text, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            collection_analysis_cli.collection.CASE_ROOT = root
            with mock.patch.object(
                collection_analysis_cli,
                "start_collection",
                return_value=(
                    self.fixture["hostname"],
                    payload,
                    "resumed_saved_request",
                    None,
                ),
            ), mock.patch.object(
                collection_analysis_cli.collection_analysis_profiles,
                "profile_contract",
                return_value={
                    "analysis_profile": "fixture",
                    "analysis_objectives": [
                        "Answer the investigation question from accepted rows."
                    ],
                    "artifact_strategies": {},
                },
            ), mock.patch.object(
                collection_analysis_cli,
                "resolve_agent_execution",
                return_value=spec,
            ), mock.patch.object(
                collection_analysis_cli,
                "create_agent_runner",
                return_value=runner,
            ) as create_runner, mock.patch.object(
                collection_analysis_cli.atomic_io,
                "write_text_atomic",
                side_effect=tracked_write,
            ):
                result = asyncio.run(
                    collection_analysis_cli.run_analysis_async(
                        api,
                        self.cli_args(),
                        policy=collection_analysis_cli.artifact_policy.build_artifact_policy(
                            profiles=self.profiles(),
                        ),
                        limits=TEST_LIMITS,
                    )
                )

                self.assertEqual(result["status"], "complete_with_failures")
                self.assertEqual(result["analysis_result"]["final_review"]["status"], "failed")
                troubleshooting = result["analysis_result"]["troubleshooting"]
                self.assertIn("--retry-failed", troubleshooting["resume_command"])
                diagnostic_payload = json.loads(Path(troubleshooting["diagnostics_file"]).read_text())
                failed_records = [item for item in diagnostic_payload["tasks"] if item["status"] == "failed"]
                self.assertEqual(failed_records[-1]["attempts"], 3)
                self.assertEqual(len(failed_records[-1]["attempt_history"]), 3)
                provisional_state = json.loads(Path(result["host_state_file"]).read_text())
                self.assertTrue(all(e["analysis_status"] == "complete" for e in provisional_state["artifacts"].values()))
                self.assertTrue(all(e["accepted_result_role"] == "provisional_candidates" for e in provisional_state["artifacts"].values()))
                previous_reports = {e["report_file"]: e["report_sha256"]
                                    for e in provisional_state["artifacts"].values()}
                source_calls = list(api.calls)
                chunk_attempts = {k: v for k, v in attempts.items() if "chunk" in k}
                fail_final_review = False
                # The host pointer may now belong to another request. Recover accepted
                # artifacts from this request's immutable reports and checkpoint.
                Path(result["host_state_file"]).write_text('{"schema_version": 999}')
                retry_args = self.cli_args()
                retry_args.retry_failed = True
                retry_args.request_id = payload["request_id"]
                result = asyncio.run(collection_analysis_cli.run_analysis_async(
                    api, retry_args,
                    policy=collection_analysis_cli.artifact_policy.build_artifact_policy(profiles=self.profiles()),
                    limits=TEST_LIMITS,
                ))
                for filename, expected_hash in previous_reports.items():
                    self.assertEqual(collection_analysis_cli.sha256_file(Path(filename)), expected_hash)
                self.assertEqual(api.calls, source_calls)
                self.assertEqual({k: v for k, v in attempts.items() if "chunk" in k}, chunk_attempts)
                self.assertEqual(attempts["host-analysis-synthesis"], 4)
                self.assertFalse((Path(result["host_state_file"]).parent / "previous-analysis").exists())

            self.assertEqual(create_runner.call_count, 2)

            checkpoint = json.loads(
                Path(result["request_checkpoint_file"]).read_text(encoding="utf-8")
            )
            state = json.loads(
                Path(result["host_state_file"]).read_text(encoding="utf-8")
            )
            self.assertEqual(result["status"], "complete", checkpoint)
            self.assertEqual(checkpoint["result"]["final_review"]["status"], "complete")
            for entry in state["artifacts"].values():
                self.assertEqual(entry["result"]["final_review"]["status"], "complete")
                self.assertEqual(entry["result"]["finding_count"], checkpoint["result"]["finding_count"])
                self.assertEqual(entry["result_role"], "final_publication")

            self.assertEqual(len(state["artifacts"]["Artifact.Multi"]["accepted_result"]["findings"]), 1)
            self.assertEqual(state["artifacts"]["Artifact.Multi"]["result"]["findings"], [])
            self.assertEqual(checkpoint["result"]["final_review"]["candidate_count"], 1)
            self.assertNotIn("Overstated routine PowerShell finding", Path(result["host_report_file"]).read_text())
            self.assertNotIn("Overstated routine PowerShell finding", Path(result["artifact_report_files"]["Artifact.Multi"]).read_text())
            retried = [
                artifact
                for artifact, item in state["artifacts"].items()
                if int(item.get("retry_count") or 0) > 0
            ]
            self.assertEqual(retried, ["Artifact.Multi"])
            self.assertNotIn(
                "Provisional running report",
                Path(result["host_report_file"]).read_text(encoding="utf-8"),
            )
            self.assertTrue(
                any("Provisional running report" in text for _path, text in writes)
            )
            self.assertEqual(
                set(result["artifact_report_files"]),
                {
                    str(item["artifact"])
                    for item in checkpoint["artifact_summaries"]
                },
            )
            self.assertTrue(
                all(
                    Path(path).is_file()
                    for path in result["artifact_report_files"].values()
                )
            )
            self.assertEqual(
                result["analysis_result"]["artifact_reports"],
                result["artifact_report_files"],
            )
            for item in checkpoint["artifact_summaries"]:
                current = Path(result["artifact_report_files"][item["artifact"]])
                self.assertEqual(current.parent, Path(result["host_report_file"]).parent / "analysis")
                self.assertEqual(current.read_bytes(), Path(item["report_file"]).read_bytes())
                self.assertIn(str(current), Path(result["host_report_file"]).read_text())
            durable = (
                Path(result["request_checkpoint_file"]).read_text(encoding="utf-8")
                + Path(result["host_state_file"]).read_text(encoding="utf-8")
            )
            self.assertNotIn("--- CSV EVIDENCE START ---", durable)
            self.assertNotIn("Invoke-Expression $t", durable)
            request_analysis = Path(result["request_checkpoint_file"]).parent
            self.assertFalse((request_analysis / "plan.json").exists())
            self.assertFalse((request_analysis / "run.json").exists())
            self.assertFalse((request_analysis / ".api-runtime").exists())

    @pytest.mark.usefixtures("legacy_analysis")
    def test_exact_flow_resume_rechecks_changed_and_failed_chunks_then_only_synthesis(self):
        collection = collection_analysis_cli.collection
        artifact = "Artifact.Resume"
        flow_id = "F.resume"
        component = f"{artifact}/Events"
        sibling = "Artifact.Completed"
        sibling_component = f"{sibling}/Events"
        client_record = collection.ClientRecord("C.fixture", "fixture-host", "")
        artifact_spec = collection.ArtifactSpec(artifact, artifact, {})
        sibling_spec = collection.ArtifactSpec(sibling, sibling, {})
        flow = collection.FlowRecord(flow_id, "FINISHED", 101, "1", "2", None,
                                     [component, sibling_component], [artifact_spec, sibling_spec])
        api = PaginatedFixtureApi({"artifacts": [{"components": [{
            "name": component,
            "rows": [{"Command": f"marker-{i:03d}" + " sample" * 64} for i in range(100)],
        }, {"name": sibling_component, "rows": [{"Command": "completed sibling"}]}]}]}, page_size=7)
        api.org_id = "root"
        policy = collection_analysis_cli.artifact_policy.build_artifact_policy(
            profiles={name: {"enabled": True, "review": {"analysis_fields": ["Command"]}} for name in (sibling, artifact)}
        )
        # Size the real CSV planner for one synthetic event per chunk.
        limits = replace(TEST_LIMITS, maximum_evidence_tokens_per_item=105)
        spec = ResolvedAgentExecution(route=ResolvedAgentRoute(
            provider="openai", model="fixture-model", protocol="responses", max_concurrency=8,
        ))
        chunk_calls: list[int] = []
        sibling_calls = []
        failed = {15, 43, 72}
        fail_synthesis = True
        synthesis_calls = []

        def execute(task: AgentRequest, **_kwargs) -> AgentResult:
            stage = task.metadata["stage"]
            if stage == "chunk":
                chunk = task.metadata["chunk"]
                index = int(chunk["task_chunk_index"])
                if chunk["artifact"] == sibling:
                    sibling_calls.append(index)
                else:
                    self.assertEqual((chunk["row_count"], chunk["task_chunk_count"]), (1, 100))
                    chunk_calls.append(index)
                if chunk["artifact"] == artifact and index in failed:
                    return AgentResult(
                        task_id=task.task_id, status="failed", error="fixture rate limit",
                        error_classification="rate_limit", provider_status=429, output="",
                        output_file="", events_file="", manifest_file="", elapsed_seconds=0.01,
                    )
                output = "RESULT\tno_reportable_findings\nEND"
            else:
                synthesis_calls.append(stage)
                output = (
                    "invalid final review" if stage == "host-synthesis" and fail_synthesis
                    else "\n".join([
                        "ANSWER", "No findings.", "FINDINGS", "None.", "RELEVANT_CONTEXT", "None.",
                        "LIMITATIONS", "None.", "FOLLOW_UP", "None.",
                        *(["DISPOSITIONS", "None."] if stage == "host-synthesis" else []), "END",
                    ])
                )
            return AgentResult(task_id=task.task_id, status="succeeded", output=output,
                               output_file="", events_file="", manifest_file="", elapsed_seconds=0.01)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = SimpleNamespace(case_root=root, engagement_id="FIXTURE", server_profile="fixture",
                                      api_client=root / "api.yaml", state_path=root / "engagement.json")
            api.api_config = context.api_client
            api.api_config.write_text("fixture server A")
            runner = mock.Mock()
            runner.run.side_effect = execute

            def run(*selector, expected_error=None):
                with (mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
                      mock.patch("sys.stderr", new_callable=io.StringIO) as stderr):
                    code = cli.main(["analyze", *selector, "--case-root", directory, "--id", "FIXTURE",
                                     "--client", client_record.client_id, "--synthesis", "full",
                                     "--format", "json", "--no-progress"])
                if expected_error is not None:
                    self.assertNotEqual(code, 0)
                    self.assertIn(expected_error, stderr.getvalue())
                    return
                return code, json.loads(stdout.getvalue())

            with (
                mock.patch.object(collection_analysis_cli.engagement_context, "resolve", return_value=context),
                mock.patch.object(collection, "CASE_ROOT", root),
                mock.patch.object(collection, "resolve_cli_collection_target", return_value=("fixture-host", client_record)),
                mock.patch.object(collection, "get_saved_client", return_value=client_record),
                mock.patch.object(collection, "get_flow", return_value=flow),
                mock.patch.object(collection, "get_flows_by_id", return_value={flow_id: flow}),
                mock.patch.object(collection, "get_all_flows", return_value=[flow]),
                mock.patch.object(collection, "queue_single_artifact", side_effect=AssertionError("recollection")) as queue,
                mock.patch.object(collection_analysis_cli, "VeloApiClient") as client,
                mock.patch.object(collection_analysis_cli.artifact_policy, "load_artifact_policy", return_value=policy),
                mock.patch.object(collection_analysis_cli.analysis_limits, "resolve_analysis_limits", return_value=limits),
                mock.patch.object(collection_analysis_cli, "resolve_agent_execution", side_effect=lambda **_: spec),
                mock.patch.object(collection_analysis_cli, "create_agent_runner", return_value=runner),
            ):
                client.return_value.__enter__.return_value = api
                first_code, first = run("--flow", flow_id)
                self.assertEqual(first_code, 2)
                self.assertIn("0 reused, 98 new, 3 failed, 0 waived", first["chat_summary"])
                self.assertEqual(set(chunk_calls), set(range(100)))
                self.assertCountEqual([i for i in chunk_calls if i not in failed], set(range(100)) - failed)
                retry = ["--request", first["request_id"], "--retry-failed"]
                self.assertEqual(sibling_calls, [0])
                reads = list(api.calls)
                first_calls = list(chunk_calls)
                api.org_id = "wrong-org"
                run(*retry, expected_error="org_id")
                api.org_id = "root"
                api.api_config.write_text("fixture server B")
                run(*retry, expected_error="api_client_sha256")
                api.api_config.write_text("fixture server A")
                self.assertEqual(api.calls, reads)
                self.assertEqual(chunk_calls, first_calls)
                self.assertEqual(sibling_calls, [0])
                changed = 8
                api.rows[component][changed]["Command"] += " revised"
                spec = replace(spec, route=replace(spec.route, max_concurrency=2))
                expected_calls = {changed, *failed}
                failed.clear()
                chunk_calls.clear()
                second_code, second = run(*retry)
                self.assertEqual(second_code, 2)
                self.assertIn("96 reused, 4 new, 0 failed, 0 waived", second["chat_summary"])
                self.assertIn("96 reused, 4 new, 0 failed, 0 waived", Path(second["host_report_file"]).read_text())
                self.assertEqual(second["analysis_result"]["chunk_review"], {
                    "reused_chunk_count": 96, "newly_accepted_chunk_count": 4,
                    "failed_chunk_count": 0, "waived_chunk_count": 0, "uncached_chunk_count": 0,
                })
                self.assertCountEqual(chunk_calls, expected_calls)
                self.assertEqual(sibling_calls, [0])
                self.assertEqual(api.calls.count(sibling_component), 1)
                state = json.loads(Path(second["host_state_file"]).read_text())
                artifact_result = state["artifacts"][artifact]["accepted_result"]
                self.assertEqual(artifact_result["coverage"]["planned_chunks"], 100)
                self.assertEqual(artifact_result["coverage"]["accepted_chunks"], 100)
                diagnostics = [record for record in state["artifacts"][artifact]["diagnostics"]
                               if record["stage"] == "chunk"]
                accepted_ordinals = [int(record["task_id"].rsplit("-chunk-", 1)[1])
                                     for record in diagnostics if record["status"] == "accepted"]
                self.assertCountEqual(accepted_ordinals, range(100))
                self.assertEqual(sum(r["attempts"] == 0 for r in diagnostics), 96)
                self.assertEqual(second["analysis_result"]["final_review"]["status"], "failed")
                source_reads = list(api.calls)
                chunk_calls.clear()
                synthesis_calls.clear()
                fail_synthesis = False
                final_code, final = run(*retry)
                self.assertEqual(final_code, 0)
                self.assertIn("0 reused, 0 new, 0 failed, 0 waived", final["chat_summary"])
                self.assertEqual(final["analysis_result"]["final_review"]["status"], "complete")
                self.assertEqual(chunk_calls, [])
                self.assertEqual(synthesis_calls, ["host-synthesis"])
                self.assertEqual(sibling_calls, [0])
                self.assertEqual(api.calls, source_reads)
                queue.assert_not_called()

    @pytest.mark.usefixtures("legacy_analysis")
    def test_exhausted_chunk_is_recorded_then_waived_after_review(self):
        api = PaginatedFixtureApi(self.fixture, page_size=2)
        payload = self.payload()
        payload.update({"target_collection_type": "triage", "all_artifacts_expected_complete": True})
        spec = ResolvedAgentExecution(route=ResolvedAgentRoute(
            provider="openai", model="fixture-model", protocol="responses",
            reasoning_effort="high", timeout_seconds=60, max_retries=2, max_concurrency=4,
        ))
        limits = replace(TEST_LIMITS, maximum_evidence_tokens_per_item=200)
        calls: list[str] = []

        def execute(task: AgentRequest) -> AgentResult:
            calls.append(task.task_id)
            chunk = dict(task.metadata["chunk"])
            broken = chunk["artifact"] == "Artifact.Multi" and chunk["task_chunk_index"] == 1
            return AgentResult(
                task_id=task.task_id, status="succeeded",
                output="PRIVATE_MODEL_OUTPUT" if broken else "RESULT\tno_reportable_findings\nEND",
                output_file="", events_file="", manifest_file="", elapsed_seconds=0.01,
            )

        runner = mock.Mock()
        runner.run.side_effect = lambda task, **_kwargs: execute(task)

        def run(**overrides: Any) -> dict[str, Any]:
            args = self.cli_args()
            args.synthesis = "none"
            for key, value in overrides.items():
                setattr(args, key, value)
            return asyncio.run(collection_analysis_cli.run_analysis_async(
                api, args,
                policy=collection_analysis_cli.artifact_policy.build_artifact_policy(profiles=self.profiles()),
                limits=limits,
            ))

        with tempfile.TemporaryDirectory() as directory:
            collection_analysis_cli.collection.CASE_ROOT = Path(directory)
            with mock.patch.object(
                collection_analysis_cli, "start_collection",
                return_value=(self.fixture["hostname"], payload, "resumed_saved_request", None),
            ), mock.patch.object(
                collection_analysis_cli.collection_analysis_profiles, "profile_contract",
                return_value={
                    "analysis_profile": "fixture",
                    "analysis_objectives": ["Answer the investigation question from accepted rows."],
                    "artifact_strategies": {},
                },
            ), mock.patch.object(
                collection_analysis_cli, "resolve_agent_execution", return_value=spec,
            ), mock.patch.object(
                collection_analysis_cli, "create_agent_runner", return_value=runner,
            ):
                with prompt_debug.session(Path(directory), 0, keep_failed=True):
                    first = run(keep_failed_chunk_evidence=True)
                troubleshooting = first["analysis_result"]["troubleshooting"]
                ledger_path = Path(troubleshooting["failed_chunks_file"])
                ledger = json.loads(ledger_path.read_text())
                [(key, entry)] = ledger["chunks"].items()
                self.assertEqual(
                    (entry["artifact"], entry["status"], entry["attempts"]),
                    ("Artifact.Multi", "failed", 3),
                )
                self.assertEqual(entry["inputs"]["task_chunk_index"], 1)
                self.assertEqual(entry["inputs"]["task_chunk_count"], 2)
                self.assertIn("--waive-failed-chunk", entry["next"]["waive"])
                # The export flag is an explicit choice per run, never carried forward.
                self.assertNotIn("--keep-failed-chunk-evidence", entry["next"]["retry"])
                self.assertNotIn("--keep-failed-chunk-evidence", entry["next"]["waive"])
                self.assertNotIn("PRIVATE_MODEL_OUTPUT", ledger_path.read_text())
                self.assertEqual([item["key"] for item in troubleshooting["failed_chunks"]], [key])
                self.assertEqual(calls.count(entry["task_id"]), 3)
                exported = entry["evidence"]
                self.assertEqual(exported["failure"], 1)
                self.assertTrue(Path(exported["directory"], "manifest.json").is_file())

                with self.assertRaisesRegex(RuntimeError, "--waive-reason"):
                    run(waive_failed_chunk=[key])
                second = run(
                    waive_failed_chunk=[entry["task_id"]],
                    waive_reason="Rows reviewed manually in Velociraptor",
                )
                self.assertEqual(calls.count(entry["task_id"]), 3)
                waived = json.loads(ledger_path.read_text())["chunks"][key]
                self.assertIn("1 reused, 0 new, 0 failed, 1 waived", second["chat_summary"])
                self.assertEqual(waived["status"], "waived")
                self.assertEqual(waived["decision"]["reason"], "Rows reviewed manually in Velociraptor")
                state = json.loads(Path(second["host_state_file"]).read_text())
                multi = state["artifacts"]["Artifact.Multi"]
                self.assertEqual(multi["result_status"], "complete_with_failures")
                self.assertEqual(
                    (multi["result"]["coverage"]["accepted_chunks"], multi["result"]["coverage"]["planned_chunks"]),
                    (1, 2),
                )
                self.assertIn(
                    "chunk 2/2 rows 4-7 (S0001-R4..S0003-R3) waived by operator, not analysed",
                    second["chat_summary"],
                )
                self.assertEqual(
                    [item["status"] for item in second["analysis_result"]["troubleshooting"]["failed_chunks"]],
                    ["waived"],
                )

                # A new question changes the rendered chunk: the waiver lapses and
                # the earlier export stays referenced.
                third = run(question="Which execution activity needs operator review?", retry_failed=True)
                self.assertEqual(calls.count(entry["task_id"]), 6)
                lapsed = json.loads(ledger_path.read_text())["chunks"][key]
                self.assertEqual((lapsed["status"], lapsed["failure_count"]), ("failed", 2))
                self.assertEqual(lapsed["decision"]["reason"], "Rows reviewed manually in Velociraptor")
                self.assertTrue(lapsed["decision"]["lapsed_at"])
                self.assertEqual(lapsed["evidence"], exported)
                self.assertIn("An earlier waiver lapsed: the chunk input changed.", third["chat_summary"])
                self.assertNotIn("--keep-failed-chunk-evidence", lapsed["next"]["retry"])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_exhausted_chunk_is_logged_then_repaired_and_labelled(self):
        api = PaginatedFixtureApi(self.fixture, page_size=2)
        payload = self.payload()
        payload.update({"target_collection_type": "triage", "all_artifacts_expected_complete": True})
        spec = ResolvedAgentExecution(route=ResolvedAgentRoute(
            provider="openai", model="fixture-model", protocol="responses",
            reasoning_effort="high", timeout_seconds=60, max_retries=2, max_concurrency=4,
        ))
        limits = replace(TEST_LIMITS, maximum_evidence_tokens_per_item=200)
        calls: list[tuple[str, bool]] = []

        def execute(task: AgentRequest) -> AgentResult:
            repairing = bool(task.metadata.get("repair"))
            calls.append((task.task_id, repairing))
            chunk = dict(task.metadata["chunk"])
            broken = chunk["artifact"] == "Artifact.Multi" and chunk["task_chunk_index"] == 1
            output = (
                "DIAGNOSIS\tformat_drift\tL1\tnot a protocol record\nREPAIRED\n"
                "RESULT\tno_reportable_findings\nEND"
                if repairing
                else "PRIVATE_MODEL_OUTPUT" if broken else "RESULT\tno_reportable_findings\nEND"
            )
            return AgentResult(
                task_id=task.task_id, status="succeeded", output=output,
                output_file="", events_file="", manifest_file="", elapsed_seconds=0.01,
            )

        runner = mock.Mock()
        runner.run.side_effect = lambda task, **_kwargs: execute(task)
        args = self.cli_args()
        args.synthesis = "none"

        with tempfile.TemporaryDirectory() as directory:
            collection_analysis_cli.collection.CASE_ROOT = Path(directory)
            with mock.patch.object(
                collection_analysis_cli, "start_collection",
                return_value=(self.fixture["hostname"], payload, "resumed_saved_request", None),
            ), mock.patch.object(
                collection_analysis_cli.collection_analysis_profiles, "profile_contract",
                return_value={
                    "analysis_profile": "fixture",
                    "analysis_objectives": ["Answer the investigation question from accepted rows."],
                    "artifact_strategies": {},
                },
            ), mock.patch.object(
                collection_analysis_cli, "resolve_agent_execution", return_value=spec,
            ), mock.patch.object(
                collection_analysis_cli, "create_agent_runner", return_value=runner,
            ), prompt_debug.session(Path(directory), 0, keep_failed=True), chunk_repair.session(4):
                result = asyncio.run(collection_analysis_cli.run_analysis_async(
                    api, args,
                    policy=collection_analysis_cli.artifact_policy.build_artifact_policy(profiles=self.profiles()),
                    limits=limits,
                ))
            troubleshooting = result["analysis_result"]["troubleshooting"]
            ledger_path = Path(troubleshooting["failed_chunks_file"])
            [(key, entry)] = json.loads(ledger_path.read_text())["chunks"].items()
            self.assertEqual(
                (entry["status"], entry["attempts"], entry["failure_count"]), ("resolved", 3, 1),
            )
            self.assertEqual(entry["resolution"]["by"], "repair")
            self.assertEqual(entry["repair"]["causes"], [{"cause": "format_drift", "location": "L1"}])
            self.assertEqual(
                [repairing for task_id, repairing in calls if task_id == entry["task_id"]],
                [False, False, False, True],
            )
            self.assertNotIn("PRIVATE_MODEL_OUTPUT", ledger_path.read_text())
            self.assertEqual(troubleshooting["failed_chunks"], [])
            self.assertEqual([item["key"] for item in troubleshooting["repaired_chunks"]], [key])
            self.assertEqual(result["chat_summary"].count("accepted after AI repair (format_drift at L1)"), 1, result["chat_summary"])
            report = Path(result["artifact_report_files"]["Artifact.Multi"]).read_text()
            self.assertIn("Chunk coverage: 2/2 chunks accepted (1 after AI repair)", report)
            state = json.loads(Path(result["host_state_file"]).read_text())
            self.assertEqual(state["artifacts"]["Artifact.Multi"]["result_status"], "complete")
            self.assertEqual(entry["evidence"]["failure"], 1)
            manifest = json.loads(
                (Path(entry["evidence"]["directory"]) / "manifest.json").read_text()
            )
            self.assertTrue(manifest["chunks"][0]["persistence"]["source_ids"])


if __name__ == "__main__":
    unittest.main()
