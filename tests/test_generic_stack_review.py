import asyncio
import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet
from vraptor.analyze import cli_arguments, prompt_debug, report_priority, stack_review as generic_stack_review
from vraptor.hunt import command as hunt_command
from vraptor.hunt import live

ARTIFACT = "DetectRaptor.Windows.Detection.Evtx"
GENERIC_STACK_ARTIFACT = "DetectRaptor.Windows.Detection.Applications"
PSLIST_ARTIFACT = "Custom.Windows.Pslist"
NETSTAT_ARTIFACT = "Custom.Windows.Netstat"


def _test_execution(*, max_concurrency: int = 1) -> ResolvedAgentExecution:
    return ResolvedAgentExecution(
        route=ResolvedAgentRoute(
            provider="openai",
            model="test-model",
            protocol="responses",
            timeout_seconds=60,
            max_retries=1,
            max_concurrency=max_concurrency,
        )
    )


def recommendation_response(payload):
    lines = []
    scope = payload.get("scope")
    if scope:
        lines.append(f"SCOPE\t{scope['field']}\t{scope['rationale']}")
    else:
        lines.append("SCOPE\tNONE\tNo safe scope field.")
    lines.extend(
        f"SIGNATURE\t{item['field']}\t{item['rationale']}"
        for item in payload.get("signatures") or []
    )
    lines.extend(
        f"REJECT\t{item['field']}\t{item['reason']}"
        for item in payload.get("rejected") or []
    )
    return "\n".join([*lines, "END"])


def flag_response(items=()):
    return "\n".join(
        [
            *(f"FLAG\t{item['row_id']}\t{item['disposition']}\t{item['severity']}\t{item['reason']}" for item in items),
            "END",
        ]
    )


def followup_response(items):
    return "\n".join(
        [
            *(f"ASSESSMENT\t{item['group_id']}\t{item['disposition']}\t{item['severity']}\t{item['summary']}\t{item['reason']}" for item in items),
            "END",
        ]
    )


def request():
    return SimpleNamespace(
        expected_specs=[SimpleNamespace(artifact=ARTIFACT)],
    )


def artifact_request(artifact):
    return SimpleNamespace(
        expected_specs=[SimpleNamespace(artifact=artifact)],
    )


class StreamingStackApi:
    def __init__(self, group_count=2600):
        self.group_count = group_count
        self.calls = []
        self.stream_calls = []

    def query(self, vql, env=None, **kwargs):
        self.calls.append((vql, dict(env or {}), kwargs))
        if "count() AS RowCount" in vql:
            return [{"RowCount": self.group_count}]
        return []

    def query_batches(self, vql, env=None, **kwargs):
        self.stream_calls.append((vql, dict(env or {}), kwargs))
        if "FROM ImpactRows" in vql:
            yield [
                {
                    "ClientId": "C.test",
                    "Fqdn": "test.example",
                    "RowCount": 1,
                }
            ]
            return
        if "FROM ReviewRows" in vql:
            limit_match = __import__("re").search(r"\bLIMIT\s+(\d+)", vql)
            limit = int(limit_match.group(1)) if limit_match else 1
            yield [
                {
                    "ClientId": "C.test",
                    "Fqdn": "test.example",
                    "Evidence": f"row-{index}",
                }
                for index in range(limit)
            ]
            return
        if "DisplayName AS Pivot1" in vql:
            yield [
                {
                    "Pivot1": "Example application",
                    "HostCount": 1,
                    "Count": self.group_count,
                }
            ]
            return
        if "Category AS Pivot1" in vql:
            for offset in range(0, self.group_count, 100):
                yield [
                    {
                        "Pivot1": f"family-{index:05d}",
                        "HostCount": 1,
                        "Count": 1,
                    }
                    for index in range(
                        offset,
                        min(offset + 100, self.group_count),
                    )
                ]
            return
        yield []


class DynamicStackApi:
    def __init__(self, sample_rows, aggregate_rows):
        self.sample_rows = list(sample_rows)
        self.aggregate_rows = list(aggregate_rows)
        self.total = sum(int(row["Count"]) for row in self.aggregate_rows)
        self.calls = []
        self.stream_calls = []

    def query(self, vql, env=None, **kwargs):
        self.calls.append((vql, dict(env or {}), kwargs))
        if "count() AS RowCount" in vql:
            return [{"RowCount": self.total}]
        limit_match = __import__("re").search(r"\bLIMIT\s+(\d+)", vql)
        limit = int(limit_match.group(1)) if limit_match else len(self.sample_rows)
        return self.sample_rows[:limit]

    def query_batches(self, vql, env=None, **kwargs):
        self.stream_calls.append((vql, dict(env or {}), kwargs))
        if "FROM ImpactRows" in vql:
            yield [
                {
                    "ClientId": "C.test",
                    "Fqdn": "test.example",
                    "RowCount": 1,
                }
            ]
            return
        if "FROM StackHostGroups" in vql:
            yield [
                {**row, "HostCount": int(row.get("HostCount") or 1)}
                for row in self.aggregate_rows
            ]
            return
        if "FROM ReviewRows" in vql:
            limit_match = __import__("re").search(r"\bLIMIT\s+(\d+)", vql)
            limit = int(limit_match.group(1)) if limit_match else len(self.sample_rows)
            yield self.sample_rows[:limit]
            return
        limit_match = __import__("re").search(r"\bLIMIT\s+(\d+)", vql)
        limit = int(limit_match.group(1)) if limit_match else len(self.sample_rows)
        yield self.sample_rows[:limit]


def pslist_rows():
    return [
        {
            "ClientId": f"C.{index % 4}",
            "Name": "svchost.exe" if index < 18 else "rare.exe",
            "Pid": 1000 + index,
            "Timestamp": f"2026-08-14T00:00:{index:02d}Z",
            "DiscoveryOnly": f"DISCOVERY_SECRET_{index}",
        }
        for index in range(20)
    ]


def pslist_identity_rows():
    return [
        {
            "ClientId": f"C.{index % 4}",
            "Name": f"process-{index}.exe",
            "Exe": f"C:\\Program Files\\Example\\process-{index}.exe",
            "CommandLine": (
                f'"C:\\Program Files\\Example\\process-{index}.exe" '
                f"--worker {index}"
            ),
            "Pid": 1000 + index,
        }
        for index in range(20)
    ]


def netstat_rows():
    return [
        {
            "ClientId": f"C.{index % 4}",
            "Protocol": "tcp" if index % 2 else "udp",
            "Name": "chrome.exe" if index % 3 else "svchost.exe",
            "Status": "ESTABLISHED" if index % 4 else "LISTEN",
            "Laddr": {"IP": "127.0.0.1", "Port": index},
        }
        for index in range(20)
    ]


def recommendation_executor(recommendation, *, flag_first=True):
    def execute(**kwargs):
        if "Recommend ephemeral stack fields" in kwargs["prompt"]:
            return recommendation_response(recommendation), {}
        supplied = list(
            csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1]))
        )
        if "second pass" in kwargs["prompt"]:
            return followup_response(
                [
                    {
                        "group_id": row["GroupId"],
                        "disposition": "notable",
                        "severity": "low",
                        "summary": "Follow-up source rows require analyst validation.",
                        "reason": "Original rows and impacted host were reviewed.",
                    }
                    for row in supplied
                ]
            ), {}
        flagged = []
        if flag_first and supplied:
            flagged.append(
                {
                    "row_id": int(supplied[0]["RowId"]),
                    "disposition": "notable",
                    "severity": "low",
                    "reason": "Rare aggregate requires original-row review.",
                }
            )
        return flag_response(flagged), {}

    return execute


class GenericStackReviewTest(unittest.TestCase):
    def setUp(self):
        environment = mock.patch.dict(
            os.environ,
            {
                "AI_SKILLS_ANALYST_AGENT_CONFIG_SOURCE": "application",
                "AI_SKILLS_ANALYST_AGENT_PROVIDER": "openai",
                "AI_SKILLS_ANALYST_AGENT_MODEL": "test-model",
                "OPENAI_API_KEY": "synthetic-test-key",
            },
        )
        environment.start()
        self.addCleanup(environment.stop)

    def test_field_recommendation_reuses_positions_and_rechecks_changed_guidance(self):
        rows = pslist_rows()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = generic_stack_review.recovery.ChunkStore(root / "generation")
            execute = mock.Mock(return_value=("SIGNATURE\tName\tReview repeated values.\nEND", {}))
            options = dict(artifact=PSLIST_ARTIFACT, question="Review", workdir=root, executor=execute,
                           part_checkpoint=store)
            first = generic_stack_review.recommend_runtime_stack_fields(rows, **options)
            second = generic_stack_review.recommend_runtime_stack_fields(rows, **options)
            self.assertEqual(execute.call_count, 1)
            self.assertEqual(second["attempt_count"], 0)
            self.assertEqual(first["signature_fields"], second["signature_fields"])
            self.assertEqual(first["recommendation_sha256"], second["recommendation_sha256"])
            stored = "".join(p.read_text() for p in store.directory.glob("*.json"))
            self.assertNotIn("svchost", stored)
            self.assertNotIn("Review repeated values", stored)
            # Legacy selection payloads with extra evidence are ineligible even
            # if the positions and both digests are otherwise valid.
            read = store.get
            with mock.patch.object(store, "get", side_effect=lambda task: {**read(task), "source": "private"}):
                rerun = generic_stack_review.recommend_runtime_stack_fields(rows, **options)
            self.assertEqual(rerun["attempt_count"], 1)
            generic_stack_review.recommend_runtime_stack_fields(rows, **options, field_guidance="Prefer stable fields")
            self.assertEqual(execute.call_count, 3)

    @pytest.mark.usefixtures("legacy_analysis")
    def test_native_stack_reuses_validated_parts_and_avoids_echoed_source_prose(self):
        group = {"group_id": "private-group-id", "values": ["private-value"], "count": 2,
                 "source_rows": [{"Command": "private-command"}]}
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = generic_stack_review.recovery.ChunkStore(root / "generation")
            options = dict(question="Review", workdir=root, part_checkpoint=store)
            aggregate = mock.Mock(return_value=("FLAG\t1\tnotable\tlow\tInspect ownership.\nEND", {"input_tokens": 7}))
            for i in range(2):
                result = generic_stack_review.review_streaming_groups([group], executor=aggregate, **options)
                self.assertEqual(result["manifest"]["reused_part_count"], i)
                self.assertEqual(result["flagged_groups"][0]["values"], ["private-value"])
            self.assertEqual(aggregate.call_count, 1)
            followup = mock.Mock(return_value=("ASSESSMENT\tprivate-group-id\tnotable\tlow\tUnresolved.\tInspect ownership.\nEND", {}))
            for i in range(2):
                result = generic_stack_review.review_enriched_groups([group], executor=followup, **options)
                self.assertEqual(result["manifest"]["reused_part_count"], i)
            self.assertEqual(followup.call_count, 1)
            self.assertNotIn("private-", "".join(p.read_text() for p in store.directory.glob("*.json")))
            # Simulate a validly hashed pre-policy decision that contains an exact
            # source value. It must miss even though it passes the native validator.
            unsafe = {"decisions": [{"kind": "ASSESSMENT", "position": 0,
                       "disposition": "notable", "severity": "low", "summary": "Unresolved.",
                       "reason": "Inspect private-command."}]}
            with mock.patch.object(store, "get", return_value=unsafe):
                result = generic_stack_review.review_enriched_groups([group], executor=followup, **options)
            self.assertEqual(result["manifest"]["reused_part_count"], 0)
            self.assertEqual(result["assessments"][0]["reason"], "Inspect ownership.")
            self.assertEqual(followup.call_count, 2)
            options["question"] = "Second review"
            followup.return_value = ("ASSESSMENT\tprivate-group-id\tnotable\tlow\tUnresolved.\tInspect private-command.\nEND", {})
            for _ in range(2):
                result = generic_stack_review.review_enriched_groups([group], executor=followup, **options)
                self.assertEqual(result["manifest"]["reused_part_count"], 0)
            self.assertNotIn("private-command", "".join(p.read_text() for p in store.directory.glob("*.json")))

    @pytest.mark.usefixtures("legacy_analysis")
    def test_native_review_checkpoint_failure_does_not_repeat_accepted_model_call(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = generic_stack_review.recovery.ChunkStore(root / "generation")
            execute = mock.Mock(return_value=("END", {}))
            with mock.patch.object(store, "accept", side_effect=OSError("checkpoint write interrupted")):
                with self.assertRaisesRegex(OSError, "checkpoint write interrupted"):
                    generic_stack_review.review_streaming_groups(
                        [{"values": ["one"], "count": 1}], question="Review", workdir=root,
                        part_checkpoint=store, executor=execute,
                    )
            self.assertEqual(execute.call_count, 1)
            self.assertTrue(store.failed)

    def test_field_recommendation_line_protocol_parses_nullable_scope(self):
        payload = generic_stack_review._parse_field_recommendation(
            "SCOPE\tNONE\tNo safe\tscope field.\n"
            "SIGNATURE\tName\tStable\texecutable identity.\n"
            "REJECT\tTimestamp\tTime field\tis unsuitable.\nEND"
        )

        self.assertIsNone(payload["scope"])
        self.assertEqual(payload["signatures"][0]["field"], "Name")
        self.assertEqual(
            payload["signatures"][0]["rationale"],
            "Stable\texecutable identity.",
        )
        self.assertEqual(payload["rejected"][0]["field"], "Timestamp")

    def test_review_protocols_preserve_tabs_in_final_reason(self):
        flagged = generic_stack_review._validate(
            "FLAG\t1\tnotable\tlow\tRare\tgroup.\nEND",
            rows=[{"RowId": "1"}],
        )
        followed_up = generic_stack_review._validate_followup(
            "ASSESSMENT\tgroup-1\tnotable\tlow\tSummary.\tNeeds\treview.\nEND",
            rows=[{"GroupId": "group-1"}],
        )

        self.assertEqual(flagged[0]["reason"], "Rare\tgroup.")
        self.assertEqual(followed_up[0]["reason"], "Needs\treview.")

    def test_native_stack_prompts_use_report_priority_not_confidence(self):
        args = {"csv_text": "RowId\n", "part_number": 1, "row_count": 0,
                "question": "Is any execution suspicious?"}
        for prompt in (generic_stack_review._prompt(**args), generic_stack_review._followup_prompt(**args)):
            self.assertIn("severity must be one of critical, high, medium, low.", prompt)
            self.assertIn("independently of evidence confidence", prompt)
            self.assertIn("protocol has no confidence column", prompt)
            self.assertNotIn(report_priority.ASSESSMENT_PRIORITY_GUIDANCE, prompt)
        self.assertNotIn(report_priority.ASSESSMENT_PRIORITY_GUIDANCE, generic_stack_review._prompt(sparse=True, **args))
        self.assertIn(report_priority.ASSESSMENT_PRIORITY_GUIDANCE, generic_stack_review._followup_prompt(sparse=True, **args))

    def test_new_stack_outputs_reject_legacy_info_priority(self):
        for level in ("info", "informational", "unranked"):
            with self.subTest(level=level):
                with self.assertRaisesRegex(generic_stack_review.GenericStackReviewError, "invalid severity"):
                    generic_stack_review._validate(
                        f"FLAG\t1\tnotable\t{level}\tInvestigate context.\nEND",
                        rows=[{"RowId": "1"}],
                    )
                with self.assertRaisesRegex(generic_stack_review.GenericStackReviewError, "invalid classification"):
                    generic_stack_review._validate_followup(
                        f"ASSESSMENT\tgroup-1\tnotable\t{level}\tSummary.\tInvestigate context.\nEND",
                        rows=[{"GroupId": "group-1"}],
                    )

    def test_new_stack_outputs_preserve_all_four_priorities(self):
        for level in ("critical", "high", "medium", "low"):
            with self.subTest(level=level):
                first = generic_stack_review._validate(
                    f"FLAG\t1\tnotable\t{level}\tInvestigate context.\nEND",
                    rows=[{"RowId": "1"}],
                )
                followup = generic_stack_review._validate_followup(
                    f"ASSESSMENT\tgroup-1\tnotable\t{level}\tSummary.\tInvestigate context.\nEND",
                    rows=[{"GroupId": "group-1"}],
                )
                self.assertEqual(first[0]["severity"], level)
                self.assertEqual(followup[0]["severity"], level)
                self.assertNotIn("confidence", first[0])
                self.assertNotIn("confidence", followup[0])

    def test_field_statistics_and_deterministic_rejections(self):
        rows = [
            {
                "Name": "a.exe" if index % 2 else "b.exe",
                "Timestamp": f"2026-08-14T00:00:{index:02d}Z",
                "Nested": {"value": index},
                "ArrayValue": [index],
                "Payload": "x" * (600 + index),
                "Constant": "same",
                "OpaqueToken": f"opaque-{index}",
            }
            for index in range(20)
        ]
        statistics = generic_stack_review.calculate_field_statistics(rows)
        by_field = {item["field"]: item for item in statistics}

        self.assertEqual(by_field["Name"]["presence_ratio"], 1.0)
        self.assertEqual(by_field["Name"]["distinct_count"], 2)
        self.assertEqual(by_field["Nested"]["nested_object_count"], 20)
        self.assertEqual(by_field["Payload"]["maximum_rendered_length"], 619)
        cases = {
            "Timestamp": "timestamp_field",
            "Nested": "nested_object",
            "ArrayValue": "array",
            "Payload": "raw_payload",
            "Constant": "constant",
            "OpaqueToken": "mostly_unique_identifier",
        }
        for field, expected_code in cases.items():
            validated = generic_stack_review.validate_field_recommendation(
                {
                    "scope": None,
                    "signatures": [
                        {"field": field, "rationale": "Test rejection."}
                    ],
                    "rejected": [],
                },
                statistics=statistics,
            )
            self.assertIn(
                expected_code,
                validated["rejected_recommendations"][0]["reason_codes"],
            )

    def test_invalid_ai_response_retries_once_and_returns_fallback(self):
        calls = 0

        def execute(**_kwargs):
            nonlocal calls
            calls += 1
            return "BROKEN\nEND", {}

        result = generic_stack_review.recommend_runtime_stack_fields(
            pslist_rows(),
            artifact=PSLIST_ARTIFACT,
            question="Review processes",
            workdir=Path("."),
            executor=execute,
            execution=_test_execution(),
        )

        self.assertEqual(calls, 2)
        self.assertEqual(result["signature_fields"], [])
        self.assertEqual(
            result["fallback_reason"],
            "invalid_ai_response_after_retry",
        )

    def test_cancelled_recommendation_closes_shared_runner(self):
        runner = mock.Mock()

        async def cancelled(**_kwargs):
            raise asyncio.CancelledError

        review = generic_stack_review.autoruns_ai_review
        with mock.patch.object(
            review, "_review_runner", return_value=runner
        ), mock.patch.object(review, "run_agent_text_async", cancelled):
            with self.assertRaises(asyncio.CancelledError):
                generic_stack_review.recommend_runtime_stack_fields(
                    pslist_rows(),
                    artifact=PSLIST_ARTIFACT,
                    question="Review processes",
                    workdir=Path("."),
                    execution=_test_execution(),
                )

        runner.close.assert_called_once_with()

    def test_unknown_unsafe_and_excess_dimension_recommendations_fail_closed(self):
        statistics = generic_stack_review.calculate_field_statistics(pslist_rows())
        validated = generic_stack_review.validate_field_recommendation(
            {
                "scope": None,
                "signatures": [
                    {
                        "field": "Name; FROM hunt_results()",
                        "rationale": "Untrusted expression-shaped name.",
                    }
                ],
                "rejected": [],
            },
            statistics=statistics,
        )
        codes = validated["rejected_recommendations"][0]["reason_codes"]
        self.assertIn("unknown_field", codes)
        self.assertIn("unsafe_identifier", codes)
        with self.assertRaisesRegex(
            generic_stack_review.GenericStackReviewError,
            "one to three signatures",
        ):
            generic_stack_review.validate_field_recommendation(
                {
                    "scope": None,
                    "signatures": [
                        {"field": "Name", "rationale": "One."},
                        {"field": "Pid", "rationale": "Two."},
                        {"field": "Timestamp", "rationale": "Three."},
                        {"field": "ClientId", "rationale": "Four."},
                    ],
                    "rejected": [],
                },
                statistics=statistics,
            )
        with self.assertRaisesRegex(
            generic_stack_review.GenericStackReviewError,
            "at most three total dimensions",
        ):
            generic_stack_review.validate_field_recommendation(
                {
                    "scope": {
                        "field": "Name",
                        "rationale": "Scope.",
                    },
                    "signatures": [
                        {"field": "Pid", "rationale": "One."},
                        {"field": "Timestamp", "rationale": "Two."},
                        {"field": "ClientId", "rationale": "Three."},
                    ],
                    "rejected": [],
                },
                statistics=statistics,
            )

    def test_operator_guidance_allows_three_field_pslist_identity(self):
        observed_prompt = []

        def execute(**kwargs):
            observed_prompt.append(kwargs["prompt"])
            return recommendation_response({
                "scope": None,
                "signatures": [
                    {"field": "Name", "rationale": "Process image name."},
                    {"field": "Exe", "rationale": "Executable path."},
                    {"field": "CommandLine", "rationale": "Invocation identity."},
                ],
                "rejected": [],
            }), {}

        result = generic_stack_review.recommend_runtime_stack_fields(
            pslist_identity_rows(),
            artifact="Windows.System.Pslist",
            question="Reduce process identities",
            workdir=Path("."),
            preferred_fields=["Name", "Exe", "CommandLine"],
            field_guidance=(
                "Use a cohesive process identity and retain command-line "
                "variants."
            ),
            executor=execute,
            execution=_test_execution(),
        )

        self.assertEqual(
            result["signature_fields"],
            ["Name", "Exe", "CommandLine"],
        )
        self.assertEqual(result["fallback_reason"], "")
        self.assertIn('"Name", "Exe", "CommandLine"', observed_prompt[0])
        self.assertIn("cohesive process identity", observed_prompt[0])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_unprofiled_pslist_uses_global_one_field_rare_first_stack(self):
        api = DynamicStackApi(
            pslist_rows(),
            [
                {"Pivot1": "rare.exe", "Count": 2},
                {"Pivot1": "svchost.exe", "Count": 18},
            ],
        )
        recommendation = {
            "scope": None,
            "signatures": [
                {"field": "Name", "rationale": "Process image prevalence."}
            ],
            "rejected": [
                {"field": "Pid", "reason": "Per-process identifier."}
            ],
        }
        reply = recommendation_executor(recommendation)
        routes = []

        def respond(task, **kwargs):
            routes.append((task.metadata["stage"], task.metadata["analysis_routing"]["route"]))
            output, usage = reply(prompt=task.prompt)
            return SimpleNamespace(status="succeeded", output=output, usage=usage)

        runner = mock.Mock()
        runner.run.side_effect = respond
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review, "_review_runner", return_value=runner,
        ):
            hunt_root = Path(temp_dir) / "H.dynamic-pslist"
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.dynamic-pslist", "state": "FINISHED"},
                request=artifact_request(PSLIST_ARTIFACT),
                hunt_root=hunt_root,
                direct_row_limit=1,
                autoruns_ai_review_enabled=True,
            )
            persisted = "\n".join(
                path.read_text(encoding="utf-8")
                for path in hunt_root.rglob("*")
                if path.is_file()
            )

        self.assertEqual(routes, [
            ("stack-field-recommendation", "reasoning"),
            ("stack-aggregate", "high-volume"),
            ("stack-followup", "reasoning"),
        ])
        discovery = result["stack_discovery"][PSLIST_ARTIFACT]
        stack = result["streaming_stacks"][PSLIST_ARTIFACT]
        self.assertEqual(discovery["sample_row_count"], 20)
        self.assertEqual(discovery["validated_scope_field"], "")
        self.assertEqual(discovery["validated_signature_fields"], ["Name"])
        self.assertEqual(discovery["represented_rows"], 20)
        self.assertEqual(discovery["represented_groups"], 2)
        self.assertEqual(stack["scope_stack_id"], "global")
        self.assertTrue(stack["runtime_profile_ephemeral"])
        aggregate = next(
            vql for vql, _env, _kwargs in api.stream_calls
            if "`Name` AS Pivot1" in vql
        )
        self.assertIn("ORDER BY Count", aggregate)
        self.assertNotIn("ORDER BY Count ASC", aggregate)
        self.assertNotIn("LIMIT", aggregate)
        self.assertNotIn("DISCOVERY_SECRET", persisted)

    def test_unprofiled_netstat_uses_scope_and_two_field_signature(self):
        api = DynamicStackApi(
            netstat_rows(),
            [
                {
                    "Pivot1": "tcp",
                    "Pivot2": "svchost.exe",
                    "Pivot3": "LISTEN",
                    "Count": 4,
                },
                {
                    "Pivot1": "tcp",
                    "Pivot2": "chrome.exe",
                    "Pivot3": "ESTABLISHED",
                    "Count": 16,
                },
            ],
        )
        recommendation = {
            "scope": {"field": "Protocol", "rationale": "Transport scope."},
            "signatures": [
                {"field": "Name", "rationale": "Owning process."},
                {"field": "Status", "rationale": "Connection state."},
            ],
            "rejected": [
                {"field": "Laddr", "reason": "Nested endpoint object."}
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=recommendation_executor(recommendation, flag_first=False),
        ):
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.dynamic-netstat", "state": "FINISHED"},
                request=artifact_request(NETSTAT_ARTIFACT),
                hunt_root=Path(temp_dir) / "H.dynamic-netstat",
                direct_row_limit=1,
                stack_discovery_rows=10,
                autoruns_ai_review_enabled=True,
            )

        discovery = result["stack_discovery"][NETSTAT_ARTIFACT]
        self.assertEqual(discovery["sample_row_count"], 10)
        self.assertEqual(discovery["validated_scope_field"], "Protocol")
        self.assertEqual(
            discovery["validated_signature_fields"],
            ["Name", "Status"],
        )
        aggregate = next(vql for vql, _env, _kwargs in api.stream_calls)
        self.assertIn("`Protocol` AS Pivot1", aggregate)
        self.assertIn("`Name` AS Pivot2", aggregate)
        self.assertIn("`Status` AS Pivot3", aggregate)
        self.assertIn("ORDER BY Count", aggregate)
        self.assertNotIn("ORDER BY Count ASC", aggregate)
        self.assertEqual(
            result["streaming_stacks"][NETSTAT_ARTIFACT]["represented_row_count"],
            20,
        )

    def test_unprofiled_process_artifact_uses_three_operator_guided_fields(self):
        artifact = "Windows.System.Pslist/UnprofiledTest"
        api = DynamicStackApi(
            pslist_identity_rows(),
            [
                {
                    "Pivot1": "process-1.exe",
                    "Pivot2": "C:\\Program Files\\Example\\process-1.exe",
                    "Pivot3": (
                        '"C:\\Program Files\\Example\\process-1.exe" --worker 1'
                    ),
                    "Count": 1,
                },
                {
                    "Pivot1": "process-2.exe",
                    "Pivot2": "C:\\Program Files\\Example\\process-2.exe",
                    "Pivot3": (
                        '"C:\\Program Files\\Example\\process-2.exe" --worker 2'
                    ),
                    "Count": 19,
                },
            ],
        )
        recommendation = {
            "scope": None,
            "signatures": [
                {"field": "Name", "rationale": "Process image name."},
                {"field": "Exe", "rationale": "Executable path."},
                {"field": "CommandLine", "rationale": "Invocation identity."},
            ],
            "rejected": [],
        }
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=recommendation_executor(recommendation, flag_first=False),
        ):
            overlay = Path(temp_dir) / "disable-pslist-profile.json"
            overlay.write_text(
                json.dumps(
                    {
                        "schema_version": 4,
                        "profiles": {
                            "Windows.System.Pslist": {"enabled": False}
                        },
                    }
                ),
                encoding="utf-8",
            )
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.dynamic-pslist-three", "state": "FINISHED"},
                request=artifact_request(artifact),
                hunt_root=Path(temp_dir) / "H.dynamic-pslist-three",
                direct_row_limit=1,
                autoruns_ai_review_enabled=True,
                artifact_references=[overlay],
                stack_field_preferences=["Name", "Exe", "CommandLine"],
                stack_field_guidance="Use one process identity stack.",
            )

        discovery = result["stack_discovery"][artifact]
        self.assertEqual(
            discovery["validated_signature_fields"],
            ["Name", "Exe", "CommandLine"],
        )
        self.assertEqual(
            discovery["requested_field_preferences"],
            ["Name", "Exe", "CommandLine"],
        )
        aggregate = next(vql for vql, _env, _kwargs in api.stream_calls)
        self.assertIn("`Name` AS Pivot1", aggregate)
        self.assertIn("`Exe` AS Pivot2", aggregate)
        self.assertIn("`CommandLine` AS Pivot3", aggregate)

    def test_invalid_recommendation_retries_once_then_sample_first_fallback(self):
        api = DynamicStackApi(
            pslist_rows(),
            [
                {"Pivot1": "rare.exe", "Count": 2},
                {"Pivot1": "svchost.exe", "Count": 18},
            ],
        )
        calls = 0

        def execute(**kwargs):
            nonlocal calls
            calls += 1
            return recommendation_response({
                "scope": None,
                "signatures": [
                    {"field": "UnknownField", "rationale": "Invalid."}
                ],
                "rejected": [],
            }), {}

        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=execute,
        ):
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.invalid-dynamic", "state": "FINISHED"},
                request=artifact_request(PSLIST_ARTIFACT),
                hunt_root=Path(temp_dir) / "H.invalid-dynamic",
                direct_row_limit=1,
                sample_rows=10,
                autoruns_ai_review_enabled=True,
            )

        self.assertEqual(calls, 2)
        self.assertEqual(result["status"], "awaiting_review")
        self.assertEqual(
            result["stack_discovery"][PSLIST_ARTIFACT]["fallback_reason"],
            "no_safe_fields_after_retry",
        )
        self.assertNotIn(PSLIST_ARTIFACT, result["streaming_stacks"])

    def test_small_no_safe_stack_falls_back_to_exhaustive_direct_review(self):
        api = DynamicStackApi(
            pslist_rows(),
            [
                {"Pivot1": "rare.exe", "Count": 2},
                {"Pivot1": "svchost.exe", "Count": 18},
            ],
        )

        def execute(**_kwargs):
            return recommendation_response({
                "scope": None,
                "signatures": [
                    {"field": "UnknownField", "rationale": "Invalid."}
                ],
                "rejected": [],
            }), {}

        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=execute,
        ):
            hunt_root = Path(temp_dir) / "H.small-no-safe-stack"
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={
                    "hunt_id": "H.small-no-safe-stack",
                    "state": "RUNNING",
                    "review_scope": "ad_hoc_review",
                },
                request=artifact_request(PSLIST_ARTIFACT),
                hunt_root=hunt_root,
                sample_rows=10,
                autoruns_ai_review_enabled=True,
            )
            decision_path = Path(temp_dir) / "decisions.json"
            decision_path.write_text(
                __import__("json").dumps(
                    {
                        "reviews": [
                            {
                                "review_id": result["review_items"][0]["review_id"],
                                "complete": True,
                                "disposition": "expected",
                                "reason": "Reviewed all rows directly.",
                                "findings": [],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            completed = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={
                    "hunt_id": "H.small-no-safe-stack",
                    "state": "RUNNING",
                    "review_scope": "ad_hoc_review",
                },
                request=artifact_request(PSLIST_ARTIFACT),
                hunt_root=hunt_root,
                sample_rows=10,
                decisions_path=decision_path,
                autoruns_ai_review_enabled=True,
            )

        item = result["review_items"][0]
        self.assertEqual(result["status"], "awaiting_review")
        self.assertEqual(item["kind"], "direct")
        self.assertTrue(item["exhaustive"])
        self.assertEqual(item["scope_row_count"], 20)
        self.assertEqual(item["returned_row_count"], 20)
        self.assertEqual(
            result["stack_discovery"][PSLIST_ARTIFACT]["fallback_reason"],
            "no_safe_fields_after_retry",
        )
        self.assertEqual(
            completed["status"],
            "review_complete_source_non_terminal",
        )
        self.assertEqual(completed["result_review_coverage"], "complete")
        self.assertEqual(completed["coverage"], "provisional")
        self.assertEqual(completed["review_item_count"], 0)

    def test_guided_invalid_recommendation_stops_for_operator_input(self):
        api = DynamicStackApi(
            pslist_rows(),
            [
                {"Pivot1": "rare.exe", "Count": 2},
                {"Pivot1": "svchost.exe", "Count": 18},
            ],
        )

        def execute(**_kwargs):
            return recommendation_response({
                "scope": None,
                "signatures": [
                    {"field": "UnknownField", "rationale": "Invalid."}
                ],
                "rejected": [],
            }), {}

        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=execute,
        ):
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.guided-invalid", "state": "FINISHED"},
                request=artifact_request(PSLIST_ARTIFACT),
                hunt_root=Path(temp_dir) / "H.guided-invalid",
                direct_row_limit=1,
                autoruns_ai_review_enabled=True,
                stack_field_preferences=["Name"],
                stack_field_guidance="Use process identity.",
            )

        discovery = result["stack_discovery"][PSLIST_ARTIFACT]
        self.assertEqual(discovery["fallback_reason"], "no_safe_fields_after_retry")
        self.assertIn("preferred stack fields", discovery["operator_question"])
        self.assertEqual(result["review_item_count"], 0)

    def test_ai_disabled_retains_sample_first_with_explicit_reason(self):
        api = DynamicStackApi(
            pslist_rows(),
            [
                {"Pivot1": "rare.exe", "Count": 2},
                {"Pivot1": "svchost.exe", "Count": 18},
            ],
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.disabled-dynamic", "state": "FINISHED"},
                request=artifact_request(PSLIST_ARTIFACT),
                hunt_root=Path(temp_dir) / "H.disabled-dynamic",
                direct_row_limit=1,
                sample_rows=10,
                autoruns_ai_review_enabled=False,
            )

        self.assertEqual(result["status"], "awaiting_review")
        self.assertEqual(
            result["stack_discovery"][PSLIST_ARTIFACT]["fallback_reason"],
            "ai_disabled",
        )
        self.assertEqual(result["review_items"][0]["kind"], "sample")

    def test_dynamic_stack_accounting_mismatch_fails_closed(self):
        api = DynamicStackApi(
            pslist_rows(),
            [
                {"Pivot1": "rare.exe", "Count": 1},
                {"Pivot1": "svchost.exe", "Count": 18},
            ],
        )
        api.total = 20
        recommendation = {
            "scope": None,
            "signatures": [
                {"field": "Name", "rationale": "Process prevalence."}
            ],
            "rejected": [],
        }
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=recommendation_executor(recommendation, flag_first=False),
        ):
            with self.assertRaisesRegex(RuntimeError, "accounting mismatch"):
                live.analyze_live_hunt(
                    api,
                    investigation_id="IR1",
                    hunt_row={"hunt_id": "H.bad-accounting", "state": "FINISHED"},
                    request=artifact_request(PSLIST_ARTIFACT),
                    hunt_root=Path(temp_dir) / "H.bad-accounting",
                    direct_row_limit=1,
                    autoruns_ai_review_enabled=True,
                )

    @pytest.mark.usefixtures("legacy_analysis")
    def test_dynamic_scoped_group_requeries_original_rows_before_disposition(self):
        api = DynamicStackApi(
            netstat_rows(),
            [
                {
                    "Pivot1": "tcp",
                    "Pivot2": "svchost.exe",
                    "Pivot3": "LISTEN",
                    "Count": 4,
                },
                {
                    "Pivot1": "tcp",
                    "Pivot2": "chrome.exe",
                    "Pivot3": "ESTABLISHED",
                    "Count": 16,
                },
            ],
        )
        recommendation = {
            "scope": {"field": "Protocol", "rationale": "Transport scope."},
            "signatures": [
                {"field": "Name", "rationale": "Owning process."},
                {"field": "Status", "rationale": "Connection state."},
            ],
            "rejected": [],
        }
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=recommendation_executor(recommendation),
        ):
            hunt_root = Path(temp_dir) / "H.dynamic-drilldown"
            first = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.dynamic-drilldown", "state": "FINISHED"},
                request=artifact_request(NETSTAT_ARTIFACT),
                hunt_root=hunt_root,
                direct_row_limit=1,
                autoruns_ai_review_enabled=True,
            )
            decisions = Path(temp_dir) / "decisions.json"
            decisions.write_text(
                __import__("json").dumps(
                    {
                        "reviews": [
                            {
                                "review_id": first["review_items"][0]["review_id"],
                                "complete": True,
                                "disposition": "suspicious",
                                "reason": "Requires original network rows.",
                                "drilldown": {
                                    "reason": "Retrieve original process and endpoint context."
                                },
                                "findings": [],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            second = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.dynamic-drilldown", "state": "FINISHED"},
                request=artifact_request(NETSTAT_ARTIFACT),
                hunt_root=hunt_root,
                direct_row_limit=1,
                decisions_path=decisions,
                autoruns_ai_review_enabled=True,
            )

        self.assertEqual(second["review_items"][0]["kind"], "drilldown")
        drilldown_queries = [
            vql
            for vql, env, _kwargs in api.stream_calls
            if any(key.startswith("DrilldownScope") for key in env)
        ]
        self.assertTrue(drilldown_queries)
        self.assertIn("`Protocol`", drilldown_queries[-1])
        self.assertIn("`Name`", drilldown_queries[-1])
        self.assertIn("`Status`", drilldown_queries[-1])

    def test_both_hunt_review_prompts_use_observed_host_prevalence(self):
        groups = [
            {"group_id": str(i), "artifact": ARTIFACT, "count": 20, "host_count": hosts,
             "host_denominator": denominator, "host_prevalence_percent": 999.0}
            for i, (hosts, denominator) in enumerate([(2, 32), (0, 32), (4, 0), (7, 5),
                                                      (None, None), (0, 0), (None, 20)])
        ]
        expected = [("2", "32", "6.25"), ("0", "32", "0.0"), ("4", "", ""),
                    ("7", "", ""), ("", "", ""), ("0", "0", ""), ("", "20", "")]

        def execute(**kwargs):
            guidance, csv_text = kwargs["prompt"].rsplit("CSV:\n", 1)
            self.assertIn("clients with observed hunt flows", guidance)
            rows = list(csv.DictReader(io.StringIO(csv_text)))
            self.assertEqual([(row["HostCount"], row["HostDenominator"], row["HostPrevalencePercent"])
                              for row in rows], expected)
            if "GroupId" in rows[0]:
                return followup_response([
                    dict(group_id=row["GroupId"], disposition="notable", severity="low",
                         summary="Check context", reason="Verify observed execution")
                    for row in rows
                ]), {}
            return flag_response(), {}

        with tempfile.TemporaryDirectory() as temp_dir:
            for review in (generic_stack_review.review_streaming_groups,
                           generic_stack_review.review_enriched_groups):
                with self.subTest(review=review.__name__):
                    result = review(groups, workdir=Path(temp_dir), question="Review",
                                    maximum_evidence_tokens=2000, executor=execute,
                                    capture_scope={"hunt_id": "H.test", "artifact": ARTIFACT})
                    self.assertEqual(result["manifest"]["reviewed_group_count"], len(groups))

    def test_stack_threshold_boundary_and_all_excluded(self):
        groups = [dict(artifact=ARTIFACT, scope={}, stack_id="family",
                       logical_dimensions=["EvidenceFamily"], values=[f"family-{count}"],
                       count=count, query="SELECT * FROM source()", env={})
                  for count in (99, 100, 101)]
        seen = []
        def execute(**kwargs):
            seen.extend(csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1])))
            return flag_response(), {}
        with tempfile.TemporaryDirectory() as temp_dir:
            result = generic_stack_review.review_streaming_groups(iter(groups),
                workdir=Path(temp_dir), question="Review", maximum_evidence_tokens=2000,
                token_encoding="cl100k_base", max_flagged_groups=10, executor=execute,
                execution=_test_execution(), max_total_rows=100)
            manifest = result["manifest"]
            self.assertEqual([int(row["Count"]) for row in seen], [99, 100])
            self.assertEqual(manifest["represented_row_count"], 300)
            self.assertEqual(manifest["reviewed_group_count"], 2)
            self.assertEqual(manifest["excluded_group_count"], 1)
            self.assertEqual(manifest["excluded_row_count"], 101)
            seen.clear()
            result = generic_stack_review.review_streaming_groups(iter(groups),
                workdir=Path(temp_dir), question="Review", maximum_evidence_tokens=2000,
                token_encoding="cl100k_base", max_flagged_groups=10, executor=execute,
                execution=_test_execution(), max_total_rows=1)
            self.assertEqual(seen, [])
            self.assertEqual(result["manifest"]["part_count"], 0)
            self.assertEqual(result["manifest"]["excluded_row_count"], 300)

    def test_live_threshold_keeps_coverage_incomplete_and_invalidates_completed_state(self):
        class RepeatedStackApi(StreamingStackApi):
            def query(self, vql, env=None, **kwargs):
                rows = super().query(vql, env, **kwargs)
                return [{"RowCount": 300}] if "count() AS RowCount" in vql else rows

            def query_batches(self, vql, env=None, **kwargs):
                if "Category AS Pivot1" in vql:
                    yield [{"Pivot1": f"family-{count}", "HostCount": 1, "Count": count}
                           for count in (99, 100, 101)]
                else:
                    yield from super().query_batches(vql, env, **kwargs)

        api = RepeatedStackApi(group_count=300)
        seen = []
        def execute(**kwargs):
            seen.extend(csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1])))
            return flag_response(), {}
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review, "run_agent_text_async", side_effect=execute):
            params = dict(investigation_id="IR1", hunt_row={"hunt_id": "H.threshold", "state": "FINISHED"},
                          request=artifact_request(GENERIC_STACK_ARTIFACT),
                          hunt_root=Path(temp_dir)/"H.threshold", autoruns_ai_review_enabled=True)
            complete = live.analyze_live_hunt(api, **params)
            self.assertEqual(complete["result_review_coverage"], "complete")
            seen.clear()
            result = live.analyze_live_hunt(api, **params, stack_max_total_rows=100)
            self.assertEqual(result["result_review_coverage"], "incomplete")
            self.assertFalse(result["stack_analysis_complete"])
            self.assertEqual([int(row["Count"]) for row in seen], [99, 100])
            self.assertEqual(result["streaming_stacks"][GENERIC_STACK_ARTIFACT]["excluded_row_count"], 101)
            self.assertIn("101 records excluded", result["chat_summary"])
            self.assertIn("101 records excluded", Path(result["analysis_file"]).read_text())
            self.assertEqual(result["review_item_count"], 0)
            with mock.patch.object(live, "analyze_generic_streaming_stack_workflow", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "no usable stack"):
                    live.analyze_live_hunt(api, **params, stack_max_total_rows=99)

    @pytest.mark.usefixtures("legacy_analysis")
    def test_review_is_lazy_bounded_and_retains_only_flagged_limit(self):
        yielded = 0
        observed_at_first_execute = []

        def groups():
            nonlocal yielded
            for index in range(100):
                yielded += 1
                yield {
                    "artifact": ARTIFACT,
                    "scope": {"Detection": "PowerShell"},
                    "stack_id": "family",
                    "logical_dimensions": ["EvidenceFamily"],
                    "values": [f"family-{index:04d}"],
                    "count": 1,
                    "query": "SELECT * FROM source()",
                    "env": {},
                }

        def execute(**kwargs):
            if not observed_at_first_execute:
                observed_at_first_execute.append(yielded)
            supplied = list(
                csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1]))
            )
            return flag_response(
                [
                    {
                        "row_id": int(row["RowId"]),
                        "disposition": "notable",
                        "severity": "low",
                        "reason": "Opaque family requires original-row context.",
                    }
                    for row in supplied
                ]
            ), {"input_tokens": len(supplied)}

        with tempfile.TemporaryDirectory() as temp_dir:
            result = generic_stack_review.review_streaming_groups(
                groups(),
                workdir=Path(temp_dir),
                question="Find suspicious activity",
                maximum_evidence_tokens=220,
                token_encoding="cl100k_base",
                max_flagged_groups=7,
                executor=execute,
                execution=_test_execution(),
            )

        manifest = result["manifest"]
        self.assertEqual(manifest["reviewed_group_count"], 100)
        self.assertEqual(manifest["represented_row_count"], 100)
        self.assertEqual(manifest["flagged_group_count"], 100)
        self.assertEqual(manifest["retained_flagged_group_count"], 7)
        self.assertEqual(manifest["omitted_flagged_group_count"], 93)
        self.assertGreater(manifest["part_count"], 1)
        self.assertLess(observed_at_first_execute[0], 100)
        self.assertEqual(len(result["flagged_groups"]), 7)

    @pytest.mark.usefixtures("legacy_analysis")
    def test_live_generic_stack_streams_all_groups_without_total_limit(self):
        api = StreamingStackApi()
        aggregate_rows_seen = []
        followup_rows_seen = []

        def execute(**kwargs):
            supplied = list(
                csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1]))
            )
            if "second pass" in kwargs["prompt"]:
                followup_rows_seen.extend(supplied)
                return followup_response(
                    [
                        {
                            "group_id": row["GroupId"],
                            "disposition": "notable",
                            "severity": "medium",
                            "summary": "Original row remains notable.",
                            "reason": "Follow-up row and impacted host require validation.",
                        }
                        for row in supplied
                    ]
                ), {}
            aggregate_rows_seen.extend(supplied)
            flagged = []
            if supplied and int(supplied[0]["RowId"]) == 1:
                flagged.append(
                    {
                        "row_id": 1,
                        "disposition": "notable",
                        "severity": "medium",
                        "reason": "First streamed family requires raw context.",
                    }
                )
            return flag_response(flagged), {}

        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=execute,
        ):
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.streaming-stack", "state": "FINISHED"},
                request=artifact_request(GENERIC_STACK_ARTIFACT),
                hunt_root=Path(temp_dir) / "H.streaming-stack",
                autoruns_ai_review_enabled=True,
                max_review_tokens=2_000,
            )
            report = Path(result["analysis_file"]).read_text(encoding="utf-8")

        self.assertEqual(result["review_item_count"], 1)
        self.assertEqual(result["review_items"][0]["kind"], "normalized_stack")
        self.assertEqual(
            result["review_items"][0]["ai_review"]["disposition"],
            "notable",
        )
        streaming = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
        self.assertTrue(streaming["streaming"])
        self.assertEqual(streaming["reviewed_group_count"], 2600)
        self.assertEqual(streaming["represented_row_count"], 2600)
        self.assertEqual(streaming["followup_source_row_count"], 1)
        self.assertEqual(streaming["followup_exhaustive_group_count"], 1)
        self.assertEqual(aggregate_rows_seen[0]["HostCount"], "1")
        for rows in (aggregate_rows_seen, followup_rows_seen):
            self.assertEqual(rows[0]["HostDenominator"], "")
            self.assertEqual(rows[0]["HostPrevalencePercent"], "")
        for key in ("host_denominator", "host_prevalence_percent"):
            self.assertIsNone(result["review_items"][0]["impact"][key])
        self.assertEqual(followup_rows_seen[0]["ImpactedMachines"], (
            '[{"fqdn":"test.example","client_id":"C.test","row_count":1}]'
        ))
        self.assertEqual(followup_rows_seen[0]["RowsExhaustive"], "true")
        self.assertIn("generic stack", report)
        self.assertIn("2600 rows", report)
        self.assertIn("test.example", report)
        aggregate_queries = [
            vql for vql, _env, _kwargs in api.stream_calls
            if "FROM StackHostGroups" in vql
        ]
        self.assertTrue(aggregate_queries)
        self.assertTrue(all("LIMIT" not in vql for vql in aggregate_queries))
        self.assertTrue(
            all("ORDER BY Count" in vql for vql in aggregate_queries)
        )
        self.assertTrue(
            all("GROUP BY Pivot1, ClientId" in vql for vql in aggregate_queries)
        )
        self.assertTrue(
            all("sum(item=HostRows) AS Count" in vql for vql in aggregate_queries)
        )
        self.assertFalse(
            any(
                "ORDER BY ClientId, FlowId" in vql
                for vql, _env, _kwargs in api.calls
            )
        )

    @pytest.mark.usefixtures("legacy_analysis")
    def test_stack_capture_shares_limit_across_aggregate_and_followup_retries(self):
        api = StreamingStackApi(group_count=2)
        api.org_id = "org-fixture"
        for capture_args, expected_count in (([], 0), (["--debug-chunk-prompts", "1"], 1),
                                       (["--debug-chunk-prompts", "0"], 2)):
            args = hunt_command.parse_args([
                "analyze", "--id", "IR1", "--hunt-id", "H.stack", "--analysis-mode", "stack", *capture_args,
            ])
            with self.subTest(capture_args=capture_args), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                calls = []
                def execute(*, prompt, **kwargs):
                    if len(calls) % 2 == 0:
                        reply = "malformed ü\r\nEND\r\n"
                    elif "second pass" in prompt:
                        group, = csv.DictReader(io.StringIO(prompt.rsplit("CSV:\n", 1)[1]))
                        reply = followup_response([dict(group_id=group["GroupId"], disposition="notable",
                            severity="low", summary="Fixture original row.", reason="Fixture reason.")])
                    else:
                        reply = flag_response([dict(row_id=1, disposition="notable", severity="low",
                                                    reason="Retrieve fixture row.")])
                    calls.append((prompt, reply))
                    return reply, {}

                with (
                    prompt_debug.session(root, cli_arguments.prompt_capture_limit(args)) as dump,
                    mock.patch.object(generic_stack_review.autoruns_ai_review, "run_agent_text_async",
                                      side_effect=execute),
                ):
                    live.analyze_live_hunt(
                        api, investigation_id="IR1", hunt_row={"hunt_id": "H.stack", "state": "FINISHED"},
                        request=artifact_request(GENERIC_STACK_ARTIFACT), hunt_root=root / "hunts/H.stack",
                        autoruns_ai_review_enabled=True,
                    )
                self.assertEqual(len(calls), 4)
                if not capture_args:
                    self.assertFalse((root / "debug").exists())
                    continue
                manifest = json.loads((dump.directory / "manifest.json").read_text())
                self.assertEqual(manifest["requested_limit"], args.debug_chunk_prompts)
                self.assertEqual(manifest["capture_all"], args.debug_chunk_prompts == 0)
                self.assertEqual((manifest["saved_count"], manifest["response_count"]), (expected_count, 2 * expected_count))
                self.assertEqual((manifest["rendered_count"], manifest["attempt_count"]), (2, 2 * expected_count))
                self.assertEqual([p["stage"] for p in manifest["prompts"]], ["stack_aggregate", "stack_followup"][:expected_count])
                for part_index, part in enumerate(manifest["prompts"]):
                    self.assertEqual(part["org_id"], "org-fixture")
                    self.assertEqual(part["persistence"]["source_ids"], [f"artifact:{GENERIC_STACK_ARTIFACT}", "hunt:H.stack"])
                    self.assertEqual([a["validation_status"] for a in part["attempts"]], ["rejected", "accepted"])
                    for attempt_index, attempt in enumerate(part["attempts"]):
                        prompt, reply = calls[2 * part_index + attempt_index]
                        for key, expected in (("prompt", prompt), ("response", reply)):
                            raw = (dump.directory / attempt[key + "_file"]).read_bytes()
                            self.assertEqual(raw, expected.encode())
                            self.assertEqual(hashlib.sha256(raw).hexdigest(), attempt[key + "_sha256"])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_exhausted_validation_keeps_model_text_out_of_cli_errors(self):
        marker = "PRIVATE_MODEL_TEXT"
        cases = [
            (generic_stack_review.review_streaming_groups, f"{marker}\nEND", "unsupported_record"),
            (generic_stack_review.review_enriched_groups,
             f"ASSESSMENT\t{marker}\tnotable\tlow\tsummary\treason\nEND", "unknown_or_duplicate_group_id"),
        ]
        for review, reply, category in cases:
            for capture in (False, True):
                with self.subTest(category=category, capture=capture), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    case = root / "IR1"
                    case.mkdir()
                    runner = mock.Mock(return_value=(reply, {}))

                    def analyze(args):
                        return review(
                            [{"artifact": PSLIST_ARTIFACT, "count": 1, "group_id": "fixture-group"}],
                            workdir=case, question="Fixture", executor=runner,
                            capture_scope={"hunt_id": args.hunt_id, "artifact": PSLIST_ARTIFACT},
                        )

                    with (
                        mock.patch.object(hunt_command, "validate_live_engagement", return_value=None),
                        mock.patch.object(hunt_command, "command_analyze", side_effect=analyze),
                        mock.patch("sys.stderr", new_callable=io.StringIO) as stderr,
                    ):
                        code = hunt_command.main([
                            "analyze", "--id", "IR1", "--case-root", str(root), "--hunt-id", "H.synthetic",
                            "--analysis-mode", "stack", "--no-progress",
                            *(["--debug-chunk-prompts", "0"] if capture else []),
                        ], existing_only=True)
                    self.assertEqual(code, 1)
                    self.assertEqual(runner.call_count, 2)
                    self.assertIn(f"part 1 failed after retry: {category}", stderr.getvalue())
                    self.assertNotIn(marker, stderr.getvalue())
                    if capture:
                        manifest_file, = (case / "debug/chunk-prompts").glob("*/manifest.json")
                        part, = json.loads(manifest_file.read_bytes())["prompts"]
                        self.assertEqual([a["validation_status"] for a in part["attempts"]], ["rejected", "rejected"])
                        for attempt in part["attempts"]:
                            path = manifest_file.parent / attempt["response_file"]
                            self.assertEqual(path.read_bytes(), reply.encode())
                    else:
                        self.assertFalse((case / "debug").exists())

    @pytest.mark.usefixtures("legacy_analysis")
    def test_routed_completion_only_reopens_for_a_changed_stack_stage(self):
        base = _test_execution()

        def execution(triage, synthesis):
            routes = {
                route: replace(base, route=replace(base.route, model=model))
                for route, model in (("high-volume", triage), ("reasoning", "assessor"),
                                     ("synthesis", synthesis), ("planner", synthesis))
            }
            return replace(base, route_set=RouteSet(default=base, routes=routes, configured=True))

        api = StreamingStackApi(group_count=2)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            generic_stack_review.autoruns_ai_review, "run_agent_text_async",
            return_value=(flag_response(), {}),
        ) as model_call:
            params = dict(investigation_id="IR1", hunt_row={"hunt_id": "H.routes", "state": "FINISHED"},
                          request=artifact_request(GENERIC_STACK_ARTIFACT),
                          hunt_root=Path(tmp) / "H.routes", autoruns_ai_review_enabled=True)
            for spec, question, budget, calls in (
                (base, "First question", 2000, 1),
                (execution("triage-a", "synth-a"), "First question", 2000, 2),
                (execution("triage-a", "synth-b"), "First question", 2000, 2),
                (execution("triage-a", "synth-b"), "Second question", 2000, 3),
                (execution("triage-a", "synth-b"), "Second question", 2100, 4),
                (execution("triage-b", "synth-b"), "Second question", 2100, 5),
                (base, "Second question", 2100, 6),
            ):
                with mock.patch.object(live, "resolve_agent_execution", return_value=spec):
                    result = live.analyze_live_hunt(api, question=question, max_review_tokens=budget, **params)
                self.assertEqual(result["result_review_coverage"], "complete")
                self.assertEqual(model_call.call_count, calls)
                manifest = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
                self.assertEqual("execution_key" in manifest, spec.route_set is not None)

    def test_small_ai_enabled_hunt_still_runs_complete_stack_analysis(self):
        api = StreamingStackApi(group_count=20)
        aggregate_rows_seen = []

        def execute(**kwargs):
            supplied = list(
                csv.DictReader(io.StringIO(kwargs["prompt"].rsplit("CSV:\n", 1)[1]))
            )
            aggregate_rows_seen.extend(supplied)
            return flag_response(), {}

        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.object(
            generic_stack_review.autoruns_ai_review,
            "run_agent_text_async",
            side_effect=execute,
        ):
            result = live.analyze_live_hunt(
                api,
                investigation_id="IR1",
                hunt_row={"hunt_id": "H.small-stack", "state": "FINISHED"},
                request=artifact_request(GENERIC_STACK_ARTIFACT),
                hunt_root=Path(temp_dir) / "H.small-stack",
                autoruns_ai_review_enabled=True,
            )

        self.assertEqual(live.DEFAULT_DIRECT_ROW_LIMIT, 1000)
        self.assertEqual(result["status"], "review_complete_coverage_unknown")
        self.assertEqual(result["result_review_coverage"], "complete")
        self.assertEqual(result["target_execution_coverage"], "unknown")
        self.assertEqual(result["review_item_count"], 0)
        streaming = result["streaming_stacks"][GENERIC_STACK_ARTIFACT]
        self.assertEqual(streaming["reviewed_group_count"], 20)
        self.assertEqual(streaming["represented_row_count"], 20)
        self.assertEqual(len(aggregate_rows_seen), 20)
        self.assertFalse(
            any(
                "FROM hunt_results" in vql and "LIMIT 20" in vql
                for vql, _env, _kwargs in api.calls
            )
        )


if __name__ == "__main__":
    unittest.main()
