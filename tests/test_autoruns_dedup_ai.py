"""Production regex migration, native matching and host-free AI cache contracts."""
import csv
import copy
import hashlib
import io
import json
import os
import tempfile
import sqlite3
import stat
from dataclasses import replace
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from vraptor.agent.config import RouteSet
from vraptor.autoruns import dedup_ai as dedup
from vraptor.autoruns import golden
from vraptor.autoruns import regex_store as db
from vraptor.autoruns import review
from vraptor.analyze import prompt_debug
from vraptor.analyze import host as collection_analysis
from vraptor.analyze import source as review_source
from vraptor.hunt import command as hunt_workflow
from vraptor.hunt.checkpoint_lock import HuntPublicationBusy
from vraptor.artifacts import persistence as persistence_policy
from vraptor.common.hashing import sha256_json
from vraptor.logging.operations import OperationLogger
from tests import test_autoruns_regex as legacy_tests
from tests.test_autoruns_regex import EXACT, RULE
from tests.test_autoruns_regex_review import execute, requires_velociraptor, row
from tests.test_autoruns_ai_review import _test_execution


class MigrationTest(unittest.TestCase):
    rows = legacy_tests.AutorunsRegexTest.rows
    expected_ids = legacy_tests.AutorunsRegexTest.expected_ids
    test_local_filters_agree_and_do_not_modify_database = legacy_tests.AutorunsRegexTest.test_local_filters_agree_and_do_not_modify_database
    # Reuse single-host parity fixtures, with schema 9 as the target.
    def setUp(self):
        legacy_tests.AutorunsRegexTest.setUp(self)
        self.legacy = self.root / "legacy.sqlite"
        self.legacy.write_bytes(self.database.read_bytes())
        self.migration = db.migrate(self.database, self.database, backup_dir=self.root/"backups")

    def test_migration_drops_exact_identities_and_keeps_backup(self):
        self.assertEqual(self.migration["identity_count"], 0)
        self.assertEqual(Path(self.migration["backup"]).read_bytes(), self.legacy.read_bytes())


class DedupAiTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root/"golden.sqlite"
        golden.promote_records(self.database, [EXACT], regex_rows=[RULE])
        db.migrate(self.database, self.database, backup_dir=self.root/"backup")

    def export(self, name="source", host="PRIVATE_HOST", total=2, extra_rows=(), max_total_rows=None):
        folder = self.root/name
        folder.mkdir()
        cfg = db.load(self.database)
        rows = [row(host, image=r"C:\unknown.exe")]*total + list(extra_rows) + [row("known", **EXACT)]
        selected = dedup.template()
        stream = execute(rows, config=cfg, vql_file=selected, max_total_rows=max_total_rows)
        self.assertEqual(stream[-1]["MatchedRows"], 1)
        with (folder/"review.csv").open("w", newline="") as f:
            writer = csv.DictWriter(f,fieldnames=review.CSV_FIELDS);writer.writeheader()
            counts = review.consume(iter(stream),writer,rule_count=len(cfg["rules"]),
                max_hostnames=20, pre_golden_cutoff=True, max_total_rows=max_total_rows)
        query, env, _ = review.build_query(cfg,source=review_source.hunt_source("H.test", golden.DEFAULT_AUTORUNS_ARTIFACT),vql_file=selected, max_hostnames=20, max_total_rows=max_total_rows)
        stats = dict(action="autoruns_dedup", status="complete", stream_complete=True, mode="regex-review", hunt_id="H.test",
            artifact=golden.DEFAULT_AUTORUNS_ARTIFACT, database_sha256=cfg["database_sha256"],
            vql_file={"sha256":selected.sha256}, max_example_hosts=20, counts=counts,
            source_contract=review.SOURCE_CONTRACT, max_total_rows=max_total_rows,
            query_environment_sha256=review._query_environment_sha256(query,env),
            review_csv_sha256=hashlib.sha256((folder/"review.csv").read_bytes()).hexdigest())
        (folder/"stats.json").write_text(json.dumps(stats))
        return folder/"stats.json"

    def run_review(self, source, name, executor, **options):
        return dedup.review_saved(source,database=self.database,hunt_id="H.test",
            artifact=golden.DEFAULT_AUTORUNS_ARTIFACT,hunt_root=self.root/"hunts/H.test",executor=executor,**options)

    def state(self):
        return dedup.publication.load_state(self.root / "hunts/H.test")

    def test_skip_ai_publishes_canonical_outputs_without_model(self):
        source = self.export()
        executor = Mock(side_effect=AssertionError("AI must not run"))
        result = self.run_review(source, "prepared", executor, skip_ai=True)
        self.assertEqual(result["status"], "prepared")
        self.assertEqual(result["ai_review_status"], "skipped")
        self.assertFalse(result["review_complete"])
        self.assertTrue(result["canonical_analysis_written"])
        root = self.root / "hunts/H.test"
        self.assertEqual(sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()), [
            "analysis-hunt.md", "analysis/autoruns_potential_golden.csv",
            "analysis/autoruns_review.csv", "analysis/hunt-analysis-state.json"])
        self.assertEqual(Path(result["analysis_review_csv"]).read_bytes(), source.with_name("review.csv").read_bytes())
        self.assertEqual(len(Path(result["potential_golden_csv"]).read_text().splitlines()), 1)
        self.assertIn("AI review is incomplete", Path(result["report_markdown"]).read_text())
        executor.assert_not_called()
        persistence_policy.preflight_analysis_tree(root / "analysis", ["hunt:H.test"])
        executor.side_effect = None
        executor.return_value = ("END", {})
        self.assertFalse(self.run_review(source, "reviewed", executor)["cache_hit"])
        executor.assert_called_once()

    def test_stack_threshold_boundary_retention_and_cache_change(self):
        source = self.export(total=20, extra_rows=[row("host", image=r"C:\frequent.exe")]*21, max_total_rows=20)
        argv = ["analyze", "--id", "fixture", "--hunt-id", "H.test",
                "--artifact", golden.DEFAULT_AUTORUNS_ARTIFACT, "--profile", "autoruns"]
        threshold = hunt_workflow.parse_args(argv).stack_max_total_rows
        seen = []
        def execute(**kwargs):
            seen.append(kwargs["prompt"])
            return "END", {}
        selected = self.run_review(source, "selected", execute, max_total_rows=threshold)
        self.assertIn("unknown.exe", seen[0])
        self.assertNotIn("frequent.exe", seen[0])
        self.assertEqual(selected["source_selection"], dict(stage="before_golden", max_total_rows=20,
            excluded_group_count=1, excluded_row_count=21))
        self.assertEqual(selected["result_review"], "partial")
        self.assertEqual(selected["manifest"]["model_reviewed_group_count"], 1)
        self.assertEqual(Path(selected["analysis_review_csv"]).read_bytes(), source.with_name("review.csv").read_bytes())
        self.assertIn("21 records", selected["chat_summary"])
        self.assertIn("Source records: 42; GoldenDB matched: 1", selected["chat_summary"])
        self.assertIn("representing 20 records", selected["chat_summary"])
        self.assertIn("GoldenDB not evaluated; absent from review CSV", selected["chat_summary"])
        self.assertNotIn("frequent.exe", Path(selected["analysis_review_csv"]).read_text())
        self.assertTrue(self.run_review(source, "cached", execute, max_total_rows=threshold)["cache_hit"])
        disabled = hunt_workflow.parse_args([*argv, "--stack-max-total-rows", "0"]).stack_max_total_rows
        with self.assertRaisesRegex(RuntimeError, "contract/database/scope"):
            self.run_review(source, "mismatched", execute, max_total_rows=disabled)
        unlimited = self.export("unlimited", total=20, extra_rows=[row("host", image=r"C:\frequent.exe")]*21)
        expanded = self.run_review(unlimited, "expanded", execute, max_total_rows=disabled)
        self.assertIsNone(expanded["source_selection"]["max_total_rows"])
        self.assertEqual(expanded["source_selection"]["excluded_group_count"], 0)
        self.assertFalse(expanded["cache_hit"])
        self.assertEqual(expanded["manifest"]["model_reviewed_group_count"], 2)
        self.assertEqual(expanded["result_review"], "complete")
        self.assertIn("frequent.exe", seen[-1])
        self.assertEqual(len(seen), 2)

    def test_capture_limit_counts_parts_and_pairs_every_attempt(self):
        source = self.export(extra_rows=[row(image=f"fixture-{i}-ä.exe") for i in range(12)])
        sent = []
        malformed = "MALFORMED-ü\r\nEND\r\n"
        def execute_part(*, prompt, workdir):
            sent.append(prompt)
            return (malformed if len(sent) == 1 else "END\n"), {}

        with prompt_debug.session(self.root, 1, keep_failed=True) as dump:
            result = self.run_review(source, "limited", execute_part, maximum_evidence_tokens=48,
                                     execution=_test_execution(max_concurrency=1))
        manifest = json.loads((dump.directory / "manifest.json").read_bytes())
        total = result["manifest"]["part_count"]
        self.assertGreater(total, 1)
        self.assertEqual((manifest["saved_count"], manifest["attempt_count"], manifest["response_count"]), (1, 2, 2))
        self.assertEqual(manifest["autoruns"]["total_parts"], total)
        self.assertEqual(manifest["autoruns"]["started_parts"], total)
        self.assertEqual(manifest["autoruns"]["review_csv_sha256"], json.loads(source.read_text())["review_csv_sha256"])
        part, = manifest["prompts"]
        self.assertEqual(part["part_number"], 1)
        self.assertEqual(part["first_reference"], "1")
        self.assertEqual(int(part["last_reference"]), part["row_count"])
        self.assertIn("hunt:H.test", part["persistence"]["source_ids"])
        self.assertEqual([a["validation_status"] for a in part["attempts"]], ["rejected", "accepted"])
        for index, attempt in enumerate(part["attempts"]):
            for field, value in (("prompt", sent[index]), ("response", (malformed, "END\n")[index])):
                raw = (dump.directory / attempt[field + "_file"]).read_bytes()
                self.assertEqual(raw, value.encode())
                self.assertEqual(hashlib.sha256(raw).hexdigest(), attempt[field + "_sha256"])
        self.assertFalse((self.root / "debug/failed-chunks").exists())
        for path in (self.root / "debug").rglob("*"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)
        self.assertNotIn("PRIVATE_HOST", sent[0])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_failed_only_retains_exhausted_part_outside_prompt_limit(self):
        source = self.export(extra_rows=[row(image=f"sample{i}.exe") for i in range(8)])
        calls = []
        def fail_next_part(*, prompt, workdir):
            calls.append(prompt)
            if len(calls) == 1:
                return "END", {}
            if len(calls) == 2:
                return "invalid-ü\nEND", {}
            raise dedup.ai.AutorunsCallError("provider API request failed: fixture", "timeout", None)

        with self.assertRaisesRegex(RuntimeError, "part 2 failed"), prompt_debug.session(self.root, 1, keep_failed=True) as dump:
            self.run_review(source, "failed", fail_next_part, maximum_evidence_tokens=48,
                            execution=_test_execution(max_concurrency=1))
        self.assertEqual(len(dump.records), 1)
        failed = dump.failed_evidence.directory
        manifest = json.loads((failed / "manifest.json").read_bytes())
        self.assertEqual(manifest["saved_count"], 1)
        part, = manifest["chunks"]
        self.assertEqual(part["part"]["part_number"], 2)
        self.assertEqual([a["runner_status"] for a in part["attempts"]], ["succeeded", "timeout"])
        files = {}
        for record in part["files"]:
            path = failed / record["file"]
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            raw = path.read_bytes()
            self.assertEqual(len(raw), record["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), record["sha256"])
            files[record["attempt"], record["kind"]] = raw.decode()
        self.assertEqual(files[1, "response"], "invalid-ü\nEND")
        self.assertIn("unsupported record", files[1, "error"])
        self.assertEqual([files[i, "prompt"] for i in (1, 2)], calls[1:])
        self.assertNotIn((2, "response"), files)
        self.assertEqual(stat.S_IMODE(failed.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((failed / "manifest.json").stat().st_mode), 0o600)

        # A scheduling change keeps the accepted model decision for the first part.
        retry = Mock(return_value=("END", {}))
        resumed = self.run_review(source, "resumed", retry, maximum_evidence_tokens=48,
                                  execution=_test_execution(max_concurrency=2))
        self.assertEqual(resumed["manifest"]["reused_part_count"], 1)
        self.assertEqual(retry.call_count + 1, resumed["manifest"]["part_count"])
        self.assertNotIn(calls[0], [call.kwargs["prompt"] for call in retry.call_args_list])
        self.assertFalse(list((self.root / "hunts/H.test/hunt-part-recovery").rglob("*.json")))

    def test_cache_hit_and_fresh_capture_preserve_saved_publication(self):
        source = self.export()
        self.run_review(source, "saved", Mock(return_value=("END", {})))
        root = self.root / "hunts/H.test"
        (root / "assessment-hunt.md").write_text("caller owned")
        never = Mock(side_effect=AssertionError("unexpected model call"))
        with prompt_debug.session(self.root, 100, keep_failed=True) as dump:
            self.assertTrue(self.run_review(source, "hit", never)["cache_hit"])
        never.assert_not_called()
        self.assertEqual(dump.summary()["saved_count"], 0)
        self.assertEqual(dump.autoruns["total_parts"], 1)
        self.assertEqual(dump.autoruns["started_parts"], 0)
        self.assertEqual(dump.autoruns["cache_status"], "hit")
        self.assertFalse((self.root / "debug").exists())

        def snapshot():
            return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
        original = snapshot()
        fresh = Mock(return_value=("POTENTIAL_GOLDEN\t1\tFresh fixture\nEND", {}))
        with prompt_debug.session(self.root, 1) as rerun:
            result = self.run_review(source, "fresh", fresh, fresh_review=True)
        fresh.assert_called_once()
        self.assertFalse(result["canonical_analysis_written"])
        self.assertTrue(rerun.autoruns["matching_saved_review"])
        self.assertEqual((rerun.autoruns["cache_status"], result["manifest"]["potential_golden_count"]), ("bypassed", 1))
        self.assertEqual(original, snapshot())
        with self.assertRaises(RuntimeError), prompt_debug.session(self.root, keep_failed=True) as only_failed:
            self.run_review(source, "fresh-failed", Mock(return_value=("", {})), fresh_review=True)
        self.assertIsNone(only_failed.directory)
        failed = only_failed.failed_evidence.directory
        self.assertEqual(len(list(failed.glob("*.response.txt"))), 2)
        self.assertTrue(all(p.read_bytes() == b"" for p in failed.glob("*.response.txt")))
        self.assertEqual(original, snapshot())

    def test_existing_hunt_cli_metadata_only_then_isolated_fresh_capture(self):
        from vraptor import cli
        api = Mock(org_id="root")
        stream = execute([row("PRIVATE_HOST", image=f"PRIVATE_SOURCE_{i}.exe") for i in range(6)], cap=10,
                         config=db.load(self.database), vql_file=dedup.template(), max_total_rows=20)
        api.query_batches.side_effect = [iter([stream]) for _ in range(3)]
        runner = Mock()
        success = Mock(status="succeeded", output="END\n", usage={})
        runner.run = AsyncMock(return_value=success)
        case = self.root / "fixture"
        root = case / "hunts/H.test"
        argv = ["--hunt-id", "H.test", "--id", "fixture", "--case-root", str(self.root),
                "--profile", "autoruns", "--artifact", golden.DEFAULT_AUTORUNS_ARTIFACT,
                "--autoruns-golden-db", str(self.database), "--max-review-tokens", "48",
                "--debug", "--no-progress", "--json"]
        with (
            patch.object(hunt_workflow, "validate_live_engagement", return_value=None),
            patch.object(hunt_workflow, "resolve_api_client", return_value=self.root / "api.yaml"),
            patch.object(hunt_workflow, "resolve_agent_execution", return_value=_test_execution()),
            patch.object(hunt_workflow, "VeloApiClient") as client,
            patch.object(hunt_workflow.generic, "query_single_hunt", return_value={"artifacts": [golden.DEFAULT_AUTORUNS_ARTIFACT]}),
            patch.object(dedup.ai, "_review_runner", return_value=runner),
            patch.object(golden, "publish_database", side_effect=AssertionError("no GoldenDB upload")),
            patch("sys.stdout", new_callable=io.StringIO) as stdout,
        ):
            client.return_value.__enter__.return_value = api
            self.assertEqual(cli.analyze(argv), 0)
            parts = runner.run.await_count
            self.assertGreater(parts, 1)
            self.assertFalse((case / "debug").exists())
            metadata, = (root / "analysis").glob("*validation-debug.json")
            self.assertFalse(json.loads(metadata.read_text())["prompts_persisted"])
            self.assertNotIn("PRIVATE_SOURCE", metadata.read_text())
            stdout.seek(0)
            stdout.truncate()
            runner.run.reset_mock()
            self.assertEqual(cli.analyze(argv + ["--debug-chunk-prompts", "0"]), 0)
            cached = json.loads(stdout.getvalue())["debug_chunk_prompts"]
            self.assertTrue(cached["capture_all"])
            self.assertEqual((cached["saved_count"], cached["rendered_count"], cached["directory"]), (0, 0, ""))
            self.assertEqual((cached["autoruns"]["cache_status"], cached["autoruns"]["total_parts"]), ("hit", parts))
            runner.run.assert_not_awaited()
            (root / "assessment-hunt.md").write_text("caller assessment")
            before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            stdout.seek(0)
            stdout.truncate()
            runner.run.side_effect = [
                Mock(status="failed", output="returned partial response\n", error="fixture", usage={}),
                *([success] * parts),
            ]
            self.assertEqual(cli.analyze(argv + ["--fresh-autoruns-review", "--debug-chunk-prompts", "0",
                                                 "--keep-failed-chunk-evidence"]), 0)
            payload = json.loads(stdout.getvalue())
        self.assertEqual(runner.run.await_count, parts + 1)
        self.assertEqual(before, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})
        summary = payload["debug_chunk_prompts"]
        self.assertEqual(summary["requested_limit"], 0)
        self.assertTrue(summary["capture_all"])
        self.assertEqual((summary["saved_count"], summary["response_count"], summary["attempt_count"]),
                         (parts, parts + 1, parts + 1))
        self.assertEqual(summary["autoruns"]["total_parts"], parts)
        self.assertEqual(payload["debug_failed_chunks"]["saved_count"], 0)
        debug_file = Path(summary["autoruns"]["validation_debug_file"])
        self.assertEqual(stat.S_IMODE(debug_file.stat().st_mode), 0o600)
        self.assertNotIn("returned partial response", debug_file.read_text())
        self.assertFalse(json.loads(debug_file.read_text())["model_output_persisted"])
        directory = Path(summary["directory"])
        records = json.loads((directory / "manifest.json").read_bytes())["prompts"]
        self.assertEqual(len(records), parts)
        self.assertEqual(len(list(directory.glob("chunk-*.prompt.txt"))), parts)
        self.assertEqual(len(list(directory.glob("chunk-*.response.txt"))), parts + 1)
        failed, accepted = records[0]["attempts"]
        self.assertEqual((failed["runner_status"], failed["validation_status"]), ("failed", "not_run"))
        self.assertEqual((directory / failed["response_file"]).read_bytes(), b"returned partial response\n")
        self.assertEqual(accepted["validation_status"], "accepted")

    def test_capture_write_failure_does_not_retry_model_or_replace_state(self):
        source = self.export()
        result = self.run_review(source, "original", Mock(return_value=("END", {})))
        state = Path(result["report_json"]).read_bytes()
        executor = Mock(return_value=("END", {}))
        save = prompt_debug._write_new
        def fail_response(path, data):
            if path.name.endswith(".response.txt"):
                raise OSError("capture disk failure")
            return save(path, data)

        with self.assertRaisesRegex(OSError, "capture disk failure"), prompt_debug.session(self.root, 1) as dump, \
                patch.object(prompt_debug, "_write_new", side_effect=fail_response):
            self.run_review(source, "fresh", executor, fresh_review=True)
        executor.assert_called_once()
        self.assertEqual(dump.summary()["response_count"], 0)
        self.assertTrue((dump.directory / "manifest.json").exists())
        self.assertEqual(state, Path(result["report_json"]).read_bytes())

    def test_autoruns_capture_cli_rejects_incompatible_fresh_modes(self):
        argv = ["analyze", "--id", "test", "--hunt-id", "H.test", "--artifact", golden.DEFAULT_AUTORUNS_ARTIFACT]
        for options in (["--fresh-autoruns-review", "--debug-chunk-prompts"],
                        ["--profile", "autoruns", "--fresh-autoruns-review", "--debug"],
                        ["--profile", "autoruns", "--fresh-autoruns-review", "--keep-failed-chunk-evidence", "--skip-ai"]):
            with self.subTest(options=options), self.assertRaises(SystemExit):
                hunt_workflow.parse_args(argv + options)
        args = hunt_workflow.parse_args(argv + ["--profile", "autoruns", "--fresh-autoruns-review", "--debug",
                                                "--debug-chunk-prompts", "100000", "--keep-failed-chunk-evidence"])
        self.assertEqual((args.debug_chunk_prompts, args.stack_max_total_rows), (100000, 20))
        unlimited = hunt_workflow.parse_args(argv + ["--profile", "autoruns", "--fresh-autoruns-review",
                                                      "--debug-chunk-prompts=0"])
        self.assertEqual(unlimited.debug_chunk_prompts, 0)
        with self.assertRaises(SystemExit):
            hunt_workflow.parse_args(["analyze", "--snapshot", "fixture.json", "--debug-chunk-prompts=0"])


    def test_autoruns_provider_failure_debug_preserves_structured_fields(self):
        from tests.test_agent_diagnostics import FakeAdapter
        from vraptor.agent import runtime as agent_runtime

        source = self.export(max_total_rows=20)
        message = "Synthetic provider echoed a private Autoruns value"
        failure = agent_runtime.AgentProviderException(agent_runtime.AgentError(
            "authentication", message, provider_status=401, request_id="req-autoruns-401",
        ))
        execution = _test_execution()
        runner = agent_runtime.ApiAgentRunner(FakeAdapter(execution, failure), persist_runtime_files=False)
        args = hunt_workflow.parse_args([
            "analyze", "--id", "fixture", "--case-root", str(self.root),
            "--hunt-id", "H.test", "--artifact", golden.DEFAULT_AUTORUNS_ARTIFACT,
            "--profile", "autoruns", "--autoruns-golden-db", str(self.database),
            "--no-autoruns-golden-sync", "--debug",
        ])
        with (
            patch.object(hunt_workflow, "resolve_api_client", return_value=self.root / "api.yaml"),
            patch.object(hunt_workflow, "resolve_agent_execution", return_value=execution),
            patch.object(hunt_workflow, "VeloApiClient"),
            patch.object(hunt_workflow.generic, "query_single_hunt", return_value={"artifacts": [args.artifact[0]]}),
            patch.object(review, "run", return_value={"stats_json": str(source)}),
            patch.object(dedup.ai, "_review_runner", return_value=runner),
            self.assertRaises(RuntimeError),
        ):
            hunt_workflow.command_autoruns(args)
        path = self.root / "fixture/hunts/H.test/analysis" / hunt_workflow.flow_analysis_coordinator.VALIDATION_DEBUG_FILENAME
        text = path.read_text()
        debug = json.loads(text)
        self.assertEqual(debug["status"], "failed")
        self.assertTrue(debug["provider_attempts"])
        for attempt in debug["provider_attempts"]:
            self.assertEqual(attempt["provider_status"], 401)
            self.assertEqual(attempt["provider_request_id"], "req-autoruns-401")
            self.assertNotIn("error", attempt)
        self.assertNotIn(message, text)

    def test_all_stacks_excluded_does_not_call_model(self):
        executor = Mock(side_effect=AssertionError("AI must not run"))
        result = self.run_review(self.export(total=101, max_total_rows=100), "excluded", executor, max_total_rows=100)
        executor.assert_not_called()
        self.assertEqual(result["manifest"]["model_reviewed_group_count"], 0)
        self.assertEqual(result["result_review"], "partial")
        self.assertEqual(result["source_selection"]["excluded_row_count"], 101)
        self.assertEqual(len(Path(result["potential_golden_csv"]).read_text().splitlines()), 1)
        self.assertEqual(len(Path(result["analysis_review_csv"]).read_text().splitlines()), 1)

    def test_native_cutoff_precedes_matching_and_uses_final_counts(self):
        cfg = db.load(self.database)
        known, frequent, rare = row("known", **EXACT), row(image=r"C:\frequent.exe"), row(image=r"C:\rare.exe")
        # Interleaving ensures the predicate sees completed, not incremental counts.
        rows = [known, frequent, rare] * 25 + [known, frequent, row(Enabled="disabled")]
        build = review.build_query

        def instrument(*args, **kwargs):
            query, env, expected = build(*args, **kwargs)
            query = query.replace("LET retained =", 'LET MatchProbe <= dict(Calls=0)\n'
                'LET ProbeMatch(Value) = if(condition=set(item=MatchProbe, field="Calls", value=MatchProbe.Calls + 1), then=Value)\nLET retained =')
            query = query.replace('condition=ApplyMatching AND any(items=GoldenRules,',
                                  'condition=ApplyMatching AND ProbeMatch(Value=any(items=GoldenRules,')
            query = query.replace('Signer =~ rule.Signer"),', 'Signer =~ rule.Signer")),')
            return query + '\nSELECT MatchProbe.Calls AS Calls, len(list=DedupState) AS StoredGroups FROM scope()\n', env, expected

        with patch.object(review, "build_query", side_effect=instrument):
            filtered = execute(rows, config=cfg, vql_file=dedup.template(), max_total_rows=25)
            unlimited = execute(rows, config=cfg, vql_file=dedup.template())
        self.assertEqual(filtered[-1], {"Calls": 1, "StoredGroups": 3})
        self.assertEqual(unlimited[-1], {"Calls": 3, "StoredGroups": 3})
        self.assertEqual(filtered[-2], dict(_Review="summary", SourceRows=78, EligibleRows=77,
            EligibleGroups=3, HighCountExcludedRows=52, HighCountExcludedGroups=2,
            MatchedRows=0, MatchedGroups=0, ResidualRows=25, GroupCount=1))
        self.assertEqual(unlimited[-2]["MatchedRows"], 26)
        self.assertEqual(unlimited[-2]["HighCountExcludedRows"], 0)
        self.assertEqual(filtered[1]["TotalRows"], 25)

    @requires_velociraptor
    def test_native_clears_only_over_limit_samples_and_preserves_output(self):
        cfg = db.load(self.database)
        # Interleave groups so even an LRU of one must evict and re-emit keys.
        rows = [row(f"host{i}", image=f"c:\\fixture\\count{total}.exe")
                for i in range(45) for total in (20, 21, 45) if i < total]
        build = review.build_query

        def baseline(query):
            return query.replace(
                'AND if(condition=MaxTotalRows > 0 AND State.TotalRows > MaxTotalRows,\n'
                '        then=if(condition=State.TotalRows = MaxTotalRows + 1,\n'
                '            then=set(item=State, field="Names", value=dict()), else=State),\n'
                '        else=SampleHost(State=State, Name=Name))',
                'AND SampleHost(State=State, Name=Name)')

        def instrument(query):
            instrumented = query.replace('LET DedupSize = 100000', 'LET DedupSize = 1')
            instrumented = ('LET SampleProbe <= dict(Clears=0)\n'
                'LET ClearNames(State) = set(item=SampleProbe, field="Clears", value=SampleProbe.Clears + 1) '
                'AND set(item=State, field="Names", value=dict())\n' + instrumented)
            instrumented = instrumented.replace(
                'then=set(item=State, field="Names", value=dict()), else=State)',
                'then=ClearNames(State=State), else=State)')
            instrumented += ('\nSELECT "samples" AS _Review, _value.TotalRows AS TotalRows, '
                'len(list=_value.Names) AS StoredHosts FROM items(item=DedupState)\n'
                'SELECT "clears" AS _Review, SampleProbe.Clears AS Clears FROM scope()\n')
            return instrumented

        for limit in (20, None):
            for cap in (20, 0):
                with self.subTest(limit=limit, cap=cap):
                    def run(transform):
                        def modified(*args, **kwargs):
                            query, env, expected = build(*args, **kwargs)
                            return transform(query), env, expected
                        with patch.object(review, "build_query", side_effect=modified):
                            return execute(rows, cap=cap, config=cfg,
                                vql_file=dedup.template(), max_total_rows=limit)
                    before, after = run(baseline), run(instrument)
                    self.assertEqual(after[:-4], before)
                    samples = {item["TotalRows"]: item["StoredHosts"] for item in after[-4:-1]}
                    self.assertEqual(samples, {20: cap, 21: 0 if limit else cap, 45: 0 if limit else cap})
                    self.assertEqual(after[-1]["Clears"], 2 if limit else 0)

    def test_cutoff_stream_rejects_bad_accounting_truncation_and_over_limit_rows(self):
        cfg = db.load(self.database)
        stream = execute([row()]*25 + [row(image=r"C:\frequent.exe")]*26,
            config=cfg, vql_file=dedup.template(), max_total_rows=25)

        def consume(value, limit=25):
            return review.consume(iter(value), csv.DictWriter(io.StringIO(), fieldnames=review.CSV_FIELDS),
                rule_count=len(cfg["rules"]), max_hostnames=20, pre_golden_cutoff=True,
                max_total_rows=limit)

        counts = consume(stream)
        self.assertEqual(counts["HighCountExcludedRows"], 26)
        for field in (*review.COUNT_FIELDS, *review.CUTOFF_COUNT_FIELDS):
            for value in (None, -1, True):
                with self.subTest(field=field, value=value):
                    broken = copy.deepcopy(stream)
                    broken[-1][field] = value
                    with self.assertRaises(RuntimeError):
                        consume(broken)
        for field in ("EligibleRows", "EligibleGroups", "HighCountExcludedRows", "HighCountExcludedGroups", "MatchedGroups", "ResidualRows", "GroupCount"):
            with self.subTest(field=field):
                broken = copy.deepcopy(stream)
                broken[-1][field] += 1
                with self.assertRaises(RuntimeError):
                    consume(broken)
        for broken in (stream[:-1], stream + [stream[1]], [stream[0], stream[-1]]):
            with self.assertRaises(RuntimeError):
                consume(broken)
        with self.assertRaisesRegex(RuntimeError, "exceeds"):
            consume(stream, limit=24)
        with self.assertRaisesRegex(RuntimeError, "Unlimited"):
            consume(stream, limit=None)

    def test_skip_ai_unlimited_exports_high_count_residuals(self):
        source = self.export(total=26)
        executor = Mock(side_effect=AssertionError("AI must not run"))
        result = self.run_review(source, "unlimited", executor, skip_ai=True)
        self.assertEqual(result["counts"]["ResidualRows"], 26)
        self.assertEqual(result["source_selection"]["excluded_group_count"], 0)
        self.assertIn("unknown.exe", Path(result["analysis_review_csv"]).read_text())
        executor.assert_not_called()

    def test_source_run_binds_cutoff_and_publishes_accounted_empty_csv(self):
        cfg = db.load(self.database)
        stream = execute([row()]*26, config=cfg, vql_file=dedup.template(), max_total_rows=25)
        with patch.object(review, "_stream_rows", return_value=(r for r in stream)):
            result = review.run(Mock(org_id="root"), hunt_id="H.test",
                artifact=golden.DEFAULT_AUTORUNS_ARTIFACT, database=self.database,
                output_dir=self.root/"exported", vql_file=dedup.template(),
                workflow="autoruns", max_total_rows=25)
        self.assertEqual(result["source_contract"], review.SOURCE_CONTRACT)
        self.assertEqual(result["max_total_rows"], 25)
        self.assertEqual(result["counts"]["HighCountExcludedGroups"], 1)
        self.assertEqual(len(Path(result["review_csv"]).read_text().splitlines()), 1)
        stats, rows, _ = dedup.load_source(result["stats_json"], database=self.database,
            hunt_id="H.test", artifact=golden.DEFAULT_AUTORUNS_ARTIFACT, max_total_rows=25)
        self.assertEqual(rows, [])
        self.assertEqual(stats["counts"]["EligibleRows"], 26)
        published = self.run_review(result["stats_json"], "prepared", Mock(), skip_ai=True, max_total_rows=25)
        self.assertEqual(published["result_review"], "not_reviewed")
        self.assertIn("GoldenDB not evaluated", published["chat_summary"])

    def test_historical_ai_only_cutoff_report_retains_csv_wording(self):
        record = dict(counts=dict(SourceRows=52, MatchedRows=1, GroupCount=2, ResidualRows=51),
            review_complete=False, result_review="not_reviewed",
            ai_selection=dict(max_total_rows=25, excluded_group_count=1, excluded_row_count=26))
        summary = dedup.publication.render_summary(record, {})
        self.assertIn("retained in review CSV", summary)
        self.assertNotIn("GoldenDB not evaluated", summary)

    def test_threshold_binds_query_and_cache_even_when_residuals_are_identical(self):
        executor = Mock(return_value=("END", {}))
        first = self.export("first", max_total_rows=25)
        second = self.export("second", max_total_rows=100)
        self.assertEqual(first.with_name("review.csv").read_bytes(), second.with_name("review.csv").read_bytes())
        self.assertNotEqual(json.loads(first.read_text())["query_environment_sha256"],
                            json.loads(second.read_text())["query_environment_sha256"])
        self.run_review(first, "first", executor, max_total_rows=25)
        result = self.run_review(second, "second", executor, max_total_rows=100)
        self.assertFalse(result["cache_hit"])
        self.assertEqual(executor.call_count, 2)
        stats = json.loads(first.read_text())
        stats["max_total_rows"] = 100
        first.write_text(json.dumps(stats))
        with self.assertRaisesRegex(RuntimeError, "fingerprint"):
            self.run_review(first, "changed", executor, max_total_rows=100)

    def test_historical_pre_golden_v4_publication_remains_readable(self):
        result = self.run_review(self.export(max_total_rows=20), "historical", Mock(), skip_ai=True, max_total_rows=20)
        path = Path(result["state_file"])
        state = json.loads(path.read_text())
        record = state["specialized_analysis"]["autoruns_review"]
        record["source_contract"] = review.SOURCE_CONTRACT
        record["source_selection"]["stage"] = "before_golden"
        record["counts"].update(EligibleGroups=2, MatchedGroups=1)
        path.write_text(json.dumps(state))
        persistence_policy.preflight_analysis_tree(path.parent, ["hunt:H.test"])
        record["source_contract"] = review.GOLDEN_FIRST_SOURCE_CONTRACT
        record["source_selection"]["stage"] = "after_golden"
        record["counts"].update(EligibleGroups=None, MatchedGroups=None)
        path.write_text(json.dumps(state))
        persistence_policy.preflight_analysis_tree(path.parent, ["hunt:H.test"])

    def test_historical_v3_publication_still_passes_persistence_policy(self):
        result = self.run_review(self.export(), "prepared", Mock(), skip_ai=True)
        path = Path(result["state_file"])
        state = json.loads(path.read_text())
        record = state["specialized_analysis"]["autoruns_review"]
        record.update(schema="autoruns-review-v3", content="complete_residual_stacks", contract="autoruns-dedup-ai-v1")
        for name in ("source_selection", "source_contract", "max_total_rows"):
            record.pop(name)
        for name in review.CUTOFF_COUNT_FIELDS:
            record["counts"].pop(name)
        path.write_text(json.dumps(state))
        persistence_policy.preflight_analysis_tree(path.parent, ["hunt:H.test"])

    @requires_velociraptor
    def test_native_empty_and_all_matched_cutoff_accounting(self):
        cfg = db.load(self.database)
        for rows, matched, excluded in (([], 0, 0), ([row(**EXACT)]*25, 25, 0),
                                        ([row(**EXACT)]*26, 0, 26)):
            with self.subTest(rows=len(rows)):
                stream = execute(rows, cap=0, config=cfg,
                    vql_file=dedup.template(), max_total_rows=25)
                counts = review.consume(iter(stream), csv.DictWriter(io.StringIO(), fieldnames=review.CSV_FIELDS),
                    rule_count=len(cfg["rules"]), max_hostnames=0, pre_golden_cutoff=True,
                    max_total_rows=25)
                self.assertEqual(counts["GroupCount"], 0)
                self.assertEqual(counts["MatchedRows"], matched)
                self.assertEqual(counts["HighCountExcludedRows"], excluded)

    @requires_velociraptor
    def test_native_materialization_threshold_preserves_disk_and_memory_results(self):
        from tests.test_autoruns_regex_review import subprocess as native_subprocess
        cfg = db.load(self.database)
        rows = [row("early", image=f"c:\\fixture\\item{i}.exe") for i in range(1105)]
        rows += [row(f"late{i}", image="c:\\fixture\\item0.exe") for i in range(20)]
        rows += [row("last", image="c:\\fixture\\item1.exe")]
        build, run_native = review.build_query, native_subprocess.run
        results = []
        for limit in (100000, 1000):
            with self.subTest(limit=limit):
                messages = []
                def configured(*args, **kwargs):
                    query, env, expected = build(*args, **kwargs)
                    self.assertIn("LET VQL_MATERIALIZE_ROW_LIMIT <= 100000", query)
                    return query.replace("LET VQL_MATERIALIZE_ROW_LIMIT <= 100000",
                        f"LET VQL_MATERIALIZE_ROW_LIMIT <= {limit}"), env, expected
                def capture(*args, **kwargs):
                    command = list(args[0])
                    command.insert(1, "--verbose")
                    output = run_native(command, *args[1:], **kwargs)
                    messages.append(output.stderr)
                    return output
                with patch.object(review, "build_query", side_effect=configured), \
                     patch.object(native_subprocess, "run", side_effect=capture):
                    results.append(execute(rows, cap=10, config=cfg,
                        vql_file=dedup.template(), max_total_rows=20))
                self.assertEqual("Materialize of LET deduplicated_keys" in "".join(messages), limit == 1000)
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0][-1]["HighCountExcludedRows"], 21)
        self.assertEqual(results[0][-1]["EligibleGroups"], 1105)

    @requires_velociraptor
    def test_native_many_groups_keep_late_counts_and_host_samples(self):
        cfg = db.load(self.database)
        rows = [row("early", image=f"c:\\fixture\\item{i}.exe") for i in range(1105)]
        # Revisit early groups after exceeding the old 1,000-row materialization limit.
        rows += [row(f"late{i}", image="c:\\fixture\\item0.exe") for i in range(25)]
        rows += [row("last", image="c:\\fixture\\item1.exe")]
        for limit, cap in ((25, 20), (None, 20), (None, 0)):
            with self.subTest(limit=limit, cap=cap):
                stream = execute(rows, cap=cap, config=cfg,
                    vql_file=dedup.template(), max_total_rows=limit)
                counts = review.consume(iter(stream), csv.DictWriter(io.StringIO(), fieldnames=review.CSV_FIELDS),
                    rule_count=len(cfg["rules"]), max_hostnames=cap, pre_golden_cutoff=True,
                    max_total_rows=limit)
                stacks = {dedup.identity(r): r for r in stream[1:-1]}
                self.assertEqual(len(stacks), len(stream)-2)
                self.assertEqual(counts["SourceRows"], 1131)
                self.assertEqual(counts["EligibleGroups"], 1105)
                self.assertEqual(counts["HighCountExcludedRows"], 26 if limit else 0)
                self.assertEqual(counts["GroupCount"], 1104 if limit else 1105)
                second = next(r for r in stacks.values() if r["ImagePath"] == "c:\\fixture\\item1.exe")
                self.assertEqual(second["TotalRows"], 2)
                self.assertEqual(second["ExampleHosts"], ["early", "last"] if cap else [])
                if limit is None:
                    first = next(r for r in stacks.values() if r["ImagePath"] == "c:\\fixture\\item0.exe")
                    self.assertEqual(first["TotalRows"], 26)
                    self.assertEqual(first["ExampleHosts"], ["early", *[f"late{i}" for i in range(19)]] if cap else [])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_cli_summary_reports_findings_duration_and_paths(self):
        executor = Mock(return_value=("SUSPICIOUS\t1\thigh\tSuspicious launch\nEND", {}))
        result = self.run_review(self.export(), "summary", executor)
        summary = result["chat_summary"]
        for expected in ("Suspicious identities: 1 (0 critical, 1 high", "GoldenDB prospects: 0",
                         "HIGH |", "unknown.exe", "Suspicious launch", "Elapsed:"):
            self.assertIn(expected, summary)
        self.assertEqual(result["report_file"], result["report_markdown"])
        self.assertEqual(result["state_file"], result["report_json"])
        self.assertIn(summary, Path(result["report_file"]).read_text())
        from vraptor.analyze.cli_output import render_final_text
        terminal = render_final_text(result)
        self.assertIn(summary, terminal)
        self.assertIn(result["report_file"], terminal)
        self.assertIn(result["state_file"], terminal)

    def test_partial_source_preserves_previous_publication(self):
        source = self.export()
        self.run_review(source, "first", Mock(return_value=("END", {})))
        before = {p: p.read_bytes() for p in (self.root/"hunts/H.test").rglob("*") if p.is_file()}
        stats = json.loads(source.read_text()); stats["stream_complete"] = False
        source.write_text(json.dumps(stats))
        with self.assertRaises(RuntimeError):
            self.run_review(source, "partial", Mock(), skip_ai=True)
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    @pytest.mark.usefixtures("legacy_analysis")
    def test_hosts_never_reach_ai_or_state_and_fresh_samples_are_joined(self):
        executor = Mock(return_value=("SUSPICIOUS\t1\thigh\tSuspicious launch\nEND", {}))
        first = self.run_review(self.export(), "first", executor)
        self.assertFalse(first["cache_hit"])
        self.assertNotIn("PRIVATE_HOST", executor.call_args.kwargs["prompt"])
        self.assertNotIn("ExampleHosts", executor.call_args.kwargs["prompt"])
        self.assertNotIn("private_host", Path(first["report_json"]).read_text())
        second = self.run_review(self.export("source2", "FRESH_HOST"), "second", executor)
        self.assertTrue(second["cache_hit"])
        self.assertEqual(executor.call_count, 1)
        self.assertEqual(second["suspicious_rows"][0]["ExampleHosts"], ["fresh_host"])
        self.assertIn("fresh_host", Path(second["report_markdown"]).read_text())
        self.run_review(self.export("source3", total=3), "third", executor)
        self.assertEqual(executor.call_count, 2)

    def test_potential_golden_omits_hosts_and_report_rebuild_matches(self):
        executor = Mock(return_value=("POTENTIAL_GOLDEN\t1\tStable benign persistence\nEND", {}))
        for index, host in enumerate(("PRIVATE_HOST", "FRESH_HOST")):
            result = self.run_review(self.export(f"source{index}", host), "review", executor)
            self.assertEqual(result["cache_hit"], bool(index))
            with Path(result["potential_golden_csv"]).open() as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(reader.fieldnames, list(dedup.publication.CANDIDATE_FIELDS))
                self.assertEqual(next(reader)["Reason"], "Stable benign persistence")
            report = Path(result["report_markdown"])
            before = report.read_bytes()
            dedup.publication.coordinator.refresh_canonical_hunt_report(
                self.root/"hunts/H.test", question="Review Autoruns persistence")
            self.assertEqual(report.read_bytes(), before)
            self.assertNotIn(host.lower(), report.read_text())
        executor.assert_called_once()

    def test_failed_ai_retains_csv_and_explicit_failed_state(self):
        with self.assertRaises(RuntimeError):
            self.run_review(self.export(), "failed", Mock(return_value=("SUSPICIOUS\t999\thigh\tUnknown\nEND", {})))
        record = dedup.publication.saved_review(self.state())
        self.assertEqual(record["ai_review_status"], "failed")
        self.assertFalse(record["review_complete"])
        self.assertTrue((self.root/"hunts/H.test/analysis/autoruns_review.csv").is_file())

    def test_publication_failure_rolls_back_all_outputs(self):
        source = self.export()
        report = self.run_review(source, "first", Mock(return_value=("END", {})))
        before = {p: p.read_bytes() for p in (self.root/"hunts/H.test").rglob("*") if p.is_file()}
        original = dedup.publication.atomic_io.write_text_atomic
        state_path = Path(report["report_json"])
        def fail_state(path, *args, **kwargs):
            if path == state_path:
                raise OSError("fixture state commit failure")
            return original(path, *args, **kwargs)
        fresh = self.export("fresh", "FRESH_HOST")
        with patch.object(dedup.publication.atomic_io, "write_text_atomic", side_effect=fail_state):
            with self.assertRaisesRegex(OSError, "commit"):
                self.run_review(fresh, "second", Mock(), skip_ai=True)
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_state_and_csv_tampering_fail_closed(self):
        source = self.export()
        result = self.run_review(source, "first", Mock(return_value=("END", {})))
        destination = Path(result["analysis_review_csv"])
        destination.write_text(destination.read_text()+"extra")
        with self.assertRaises(persistence_policy.PersistencePolicyError):
            persistence_policy.classify_analysis_file(destination, analysis_root=destination.parent, source_ids=["hunt:H.test"])
        with self.assertRaisesRegex(RuntimeError, "different publications"):
            dedup.publication.coordinator.refresh_canonical_hunt_report(self.root/"hunts/H.test", question="fixture")

    def test_preserves_other_hunt_checkpoint_and_rejects_incompatible_state(self):
        source = self.export()
        first = self.run_review(source, "first", Mock(), skip_ai=True)
        state = self.state()
        state["checkpoint"] = {"result": {}, "generation": 3}
        state["specialized_analysis"]["other_metadata"] = {"fixture": True}
        path = Path(first["report_json"])
        path.write_text(json.dumps(state))
        self.run_review(source, "second", Mock(), skip_ai=True)
        self.assertEqual(self.state()["checkpoint"], state["checkpoint"])
        self.assertEqual(self.state()["specialized_analysis"]["other_metadata"], {"fixture": True})
        state["schema_version"] = 5; path.write_text(json.dumps(state))
        with self.assertRaisesRegex(RuntimeError, "incompatible"):
            self.run_review(source, "third", Mock(), skip_ai=True)

    def test_command_runs_native_stream_through_canonical_publisher(self):
        cfg = db.load(self.database)
        stream = execute([row(f"PRIVATE_HOST_{i}", image=r"C:\unknown.exe") for i in range(15)], cap=10,
                         config=cfg, vql_file=dedup.template(), max_total_rows=20)
        self.assertEqual(stream[1]["TotalRows"], 15)
        self.assertEqual(len(stream[1]["ExampleHosts"]), 10)
        api = Mock(org_id="root")
        api.query.return_value = [{"Definition": {"hash": cfg["database_sha256"]}}]
        original_classify = dedup.ai.classify_streaming_rows_async
        executor = Mock(return_value=("POTENTIAL_GOLDEN\t1\tKnown benign fixture\nEND", {}))
        async def classify(*args, **kwargs):
            kwargs["executor"] = executor
            return await original_classify(*args, **kwargs)
        from vraptor.results import operation_policy
        for skip, existing_only in ((False, False), (True, False), (True, True)):
            args = hunt_workflow.parse_args(["analyze", "--id", "fixture", "--profile", "autoruns",
                "--hunt-id", "H.test", "--artifact", golden.DEFAULT_AUTORUNS_ARTIFACT,
                "--case-root", str(self.root / "live"), "--autoruns-golden-db", str(self.database),
                *(["--skip-ai"] if skip else [])])
            args.existing_only = existing_only
            api.query.reset_mock()
            api.query_batches.return_value = iter([stream])
            with patch.object(hunt_workflow, "resolve_api_client", return_value=self.root/"api.yaml"), \
                 patch.object(hunt_workflow, "resolve_agent_execution", return_value=None), \
                 patch.object(hunt_workflow, "VeloApiClient") as client, \
                 patch.object(hunt_workflow.generic, "query_single_hunt", return_value={"artifacts": [golden.DEFAULT_AUTORUNS_ARTIFACT]}), \
                 patch.object(dedup.ai, "classify_streaming_rows_async", side_effect=classify), \
                 operation_policy(existing_only=existing_only):
                client.return_value.__enter__.return_value = api
                result = hunt_workflow.command_autoruns(args)
            self.assertEqual(api.query.call_count, 0 if existing_only else 1)
            self.assertTrue(result["canonical_analysis_written"])
            with Path(result["analysis_review_csv"]).open() as stream_file:
                exported = list(csv.DictReader(stream_file))
            self.assertEqual(int(exported[0]["TotalRows"]), 15)
            self.assertEqual(len(json.loads(exported[0]["ExampleHosts"])), 10)
            self.assertEqual(result["ai_review_status"], "skipped" if skip else "complete")
            self.assertEqual(len(Path(result["potential_golden_csv"]).read_text().splitlines()), 1 if skip else 2)
            self.assertFalse(list((self.root/"live/fixture/hunts").glob(".autoruns-runtime-*")))
        executor.assert_called_once()

    def test_filtered_review_refreshes_acquisition_scope_on_model_cache_hit(self):
        filtered = "Windows.Sysinternals.Autoruns.Filtered"
        full = "Windows.Sysinternals.Autoruns"
        stream = execute([row("host", image="unknown.exe")], config=db.load(self.database),
                         vql_file=dedup.template(), max_total_rows=20)
        runner = Mock()
        runner.run = AsyncMock(return_value=Mock(status="succeeded", output="END\n", usage={}))
        args = hunt_workflow.parse_args([
            "analyze", "--id", "fixture", "--case-root", str(self.root),
            "--profile", "autoruns", "--hunt-id", "H.test", "--artifact", filtered,
            "--autoruns-golden-db", str(self.database), "--no-autoruns-golden-sync",
        ])
        base_spec = {"artifact": full, "parameters": {"env": [{"key": "CollectAll", "value": "Y"}]}}
        enabled = {"artifact": filtered, "parameters": {"env": [{"key": "CollectAll", "value": "Y"}]}}
        disabled = {"artifact": filtered, "parameters": {"env": [{"key": "CollectAll", "value": "N"}]}}
        omitted = {"artifact": filtered}
        cases = [
            ("true", [base_spec, enabled], sha256_json(enabled)),
            ("false", [disabled, base_spec], sha256_json(disabled)),
            ("artifact_default", [base_spec, omitted], sha256_json(omitted)),
            ("unknown", [base_spec], None),
        ]
        with (
            patch.object(hunt_workflow, "resolve_api_client", return_value=self.root / "api.yaml"),
            patch.object(hunt_workflow, "resolve_agent_execution", return_value=_test_execution()),
            patch.object(hunt_workflow, "VeloApiClient") as client,
            patch.object(hunt_workflow.generic, "query_single_hunt") as get_hunt,
            patch.object(dedup.ai, "_review_runner", return_value=runner),
        ):
            api = client.return_value.__enter__.return_value
            api.org_id = "root"
            for index, (expected, specs, expected_hash) in enumerate(cases):
                with self.subTest(collect_all=expected):
                    get_hunt.return_value = {"artifacts": [full, filtered], "start_request": {"specs": specs}}
                    api.query_batches.return_value = iter([stream])
                    result = hunt_workflow.command_autoruns(args)
                    self.assertEqual(result["cache_hit"], index > 0)
                    scope = result["acquisition_scope"]
                    self.assertEqual(scope["collect_all"], expected)
                    self.assertEqual(scope["spec_sha256"], expected_hash)
                    saved = json.loads(Path(result["report_json"]).read_text())
                    self.assertEqual(saved["specialized_analysis"]["autoruns_review"]["acquisition_scope"], scope)
                    self.assertIn(f"Requested CollectAll: {expected}.", Path(result["report_markdown"]).read_text())
        runner.run.assert_awaited_once()

    def test_hunt_directory_lock_excludes_another_publisher(self):
        root = self.root/"hunts/H.test"
        with dedup.publication.hunt_lock(root):
            with self.assertRaisesRegex(HuntPublicationBusy, "Another publisher"):
                with dedup.publication.hunt_lock(root):
                    self.fail("second writer entered")
            for analyze in (dedup.publication.live_hunt_analysis.analyze_live_hunt,
                            dedup.publication.coordinator.analyze_hunt_flows):
                with self.assertRaisesRegex(HuntPublicationBusy, "Another publisher"):
                    analyze(None, hunt_root=root)

    def test_changed_csv_or_missing_completion_fails_before_ai(self):
        source=self.export()
        executor=Mock()
        source.with_name("review.csv").write_text("changed")
        with self.assertRaisesRegex(RuntimeError,"checksum"):
            self.run_review(source,"failed",executor)
        executor.assert_not_called()
        self.assertFalse((self.root/"failed").exists())

    def test_unknown_model_id_does_not_publish_cache_or_report(self):
        executor=Mock(return_value=("SUSPICIOUS\t999\thigh\tUnknown\nEND",{}))
        with self.assertRaises(RuntimeError): self.run_review(self.export(),"failed",executor)
        self.assertFalse((self.root/"failed").exists())
        self.assertFalse((self.root/".autoruns-ai-cache").exists())

    def test_unicode_signer_and_extra_arguments_preserve_exact_matching(self):
        legacy=self.root/"unicode.sqlite"
        item={**EXACT,"Signer":"VÉNDOR","Launch String":"fixed /service\n"}
        golden.promote_records(legacy,[item])
        target=self.root/"unicode-regex.sqlite"
        db.migrate(legacy,target,backup_dir=self.root/"backup")
        samples=[item,{**item,"Signer":"Véndor"},{**item,"Launch String":"fixed /service\nextra"}]
        old=collection_analysis.reduce_autoruns_with_golden_db(samples,database=legacy)[0]
        new=collection_analysis.reduce_autoruns_with_golden_db(samples,database=target)[0]
        self.assertEqual(old,new)
        stream=execute([row(**r) for r in samples],config=db.load(target),vql_file=dedup.template())
        self.assertEqual(stream[-1]["MatchedRows"],1)

    def test_default_cli_requires_live_readiness(self):
        args=["analyze","--id","fixture","--profile","autoruns","--hunt-id","H.test",
            "--artifact",golden.DEFAULT_AUTORUNS_ARTIFACT,"--autoruns-golden-db",str(self.database),"--no-progress"]
        with patch.object(hunt_workflow,"validate_live_engagement",return_value=None) as readiness, patch.object(hunt_workflow,"command_autoruns",return_value={"status":"complete","chat_summary":"test"}), patch("sys.stdout",io.StringIO()):
            self.assertEqual(hunt_workflow.main(args),0)
        readiness.assert_called_once()


    def test_regex_import_backup_dry_run_and_legacy_write_guard(self):
        incoming=self.root/"rules.json"
        incoming.write_text(json.dumps([dict(Category=".", ImagePath=r"c:\\vendor\\new\.exe",
            LaunchString=r"c:\\vendor\\new\.exe", Signer="vendor", Notes="Reviewed vendor entry")]))
        before=self.database.read_bytes()
        result=db.import_rules(self.database,incoming,backup_dir=self.root/"backups",dry_run=True)
        self.assertEqual(result["added_rules"],1)
        self.assertEqual(before,self.database.read_bytes())
        result=db.import_rules(self.database,incoming,backup_dir=self.root/"backups")
        self.assertEqual(Path(result["backup"]).read_bytes(),before)
        self.assertEqual(db.import_rules(self.database,incoming,backup_dir=self.root/"backups")["added_rules"],0)
        with self.assertRaisesRegex(RuntimeError,"regex-import"):
            golden.promote_records(self.database,[EXACT])

    def test_large_scalar_rule_set_and_late_match(self):
        cfg=db.load(self.database)
        rule=cfg["rules"][0]
        cfg["rules"]=[{**rule,"ImagePath":f"never{i}"} for i in range(1105)]+cfg["rules"]
        stream=execute([row(**EXACT)],config=cfg,vql_file=dedup.template())
        self.assertEqual(stream[-1]["MatchedRows"],1)


    def test_exclude_exact_retains_only_existing_regex(self):
        source=self.root/"legacy.sqlite"
        golden.promote_records(source,[EXACT],regex_rows=[RULE])
        target=self.root/"existing-only.sqlite"
        result=db.migrate(source,target,backup_dir=self.root/"backup",exclude_exact=True)
        self.assertEqual(result["removed_exact_count"],1)
        self.assertEqual(result["converted_exact_count"],0)
        self.assertEqual(result["regex_rule_count"],1)
        residual,_=collection_analysis.reduce_autoruns_with_golden_db([EXACT],database=target)
        self.assertEqual(len(residual),1)
        self.assertEqual(Path(result["backup"]).read_bytes(),source.read_bytes())


    def test_schema9_rejects_experimental_templates(self):
        cfg=db.load(self.database)
        selected=dedup.template()
        with self.assertRaisesRegex(RuntimeError,"pinned production"):
            review.build_query(cfg,source=review_source.hunt_source("H.test",golden.DEFAULT_AUTORUNS_ARTIFACT),
                vql_file=replace(selected,text=selected.text+"\n"))

    def test_unsupported_artifact_is_rejected_before_queries(self):
        with self.assertRaises(SystemExit), patch("sys.stderr",io.StringIO()):
            hunt_workflow.parse_args(["analyze","--profile","autoruns","--hunt-id","H.test",
                "--artifact","Custom.Autoruns.Report"])

    @pytest.mark.usefixtures("legacy_analysis")
    def test_classification_cache_tracks_the_high_volume_profile(self):
        source = self.export()
        execute = Mock(return_value=("END", {}))
        default = _test_execution()
        for triage, synthesis, reused in (
            ("triage-a", "synth-a", False),
            ("triage-a", "synth-b", True),
            ("triage-b", "synth-b", False),
        ):
            routes = {name: _test_execution(model=triage if name == "high-volume" else synthesis)
                      for name in ("high-volume", "reasoning", "synthesis", "planner")}
            execution = replace(default, route_set=RouteSet(default=default, routes=routes, configured=True))
            result = self.run_review(source, "test", execute, execution=execution)
            self.assertEqual(result["cache_hit"], reused)
            self.assertEqual(result["manifest"]["model"], triage)
        self.assertEqual(execute.call_count, 2)

    def test_split_cache_reuses_correct_stages_and_resolves_candidates_to_source(self):
        source = self.export(extra_rows=[row(image=r"C:\stable.exe"), row(image=r"C:\omit.exe")])
        stages = []

        def execute(*, prompt, workdir):
            csv_rows = list(csv.DictReader(io.StringIO(prompt.split("\nCSV:\n", 1)[1])))
            if dedup.assessment.CONTRACT in prompt:
                stages.append("assess")
                self.assertIn(f"Operator question:\n{dedup.REVIEW_QUESTION}\n", prompt.split("\nCSV:\n", 1)[0])
                self.assertEqual({r["ImagePath"] for r in csv_rows}, {r"c:\omit.exe", r"c:\unknown.exe"})
                records = [f"ASSESSMENT\t{r['RowId']}\tomit\t\tBenign fixture" if "omit" in r["ImagePath"]
                           else f"ASSESSMENT\t{r['RowId']}\treportable\thigh\tVerified fixture evidence" for r in csv_rows]
            else:
                stages.append("triage")
                self.assertNotIn(dedup.REVIEW_QUESTION, prompt)
                self.assertIn("TotalRows counts source records", prompt)
                self.assertNotIn("<TAB>severity", prompt)
                self.assertNotIn("PRIVATE_HOST", prompt)
                records = [("POTENTIAL_GOLDEN" if "stable" in r["ImagePath"] else "SUSPICIOUS")
                           + f"\t{r['RowId']}\tSelected {r['ImagePath']}" for r in csv_rows]
            return "\n".join([*records, "END"]), {}

        def routed(triage_model, assessment_model, synthesis_model, triage_budget=500, assessment_budget=800):
            default = _test_execution()
            routes = {name: _test_execution(model=model) for name, model in (
                ("high-volume", triage_model), ("reasoning", assessment_model),
                ("synthesis", synthesis_model), ("planner", "planner"))}
            for name, budget in (("high-volume", triage_budget), ("reasoning", assessment_budget)):
                profile = routes[name]
                routes[name] = replace(profile, route=replace(profile.route, execution_profile=name,
                    analysis_profile={"max_analysis_item_tokens": budget}))
            return replace(default, route_set=RouteSet(default=default, routes=routes, configured=True))

        self.run_review(source, "legacy", Mock(return_value=("END", {})))
        with patch.object(dedup.triage_mode, "enabled", return_value=True):
            for models, expected in (
                (("t1-a", "t2-a", "synth-a"), ["triage", "assess"]),
                (("t1-a", "t2-a", "synth-b"), []),
                (("t1-a", "t2-b", "synth-b"), ["assess"]),
                (("t1-b", "t2-b", "synth-b"), ["triage", "assess"]),
                (("t1-b", "t2-b", "synth-b", 500, 900), ["assess"]),
                (("t1-b", "t2-b", "synth-b", 550, 900), ["triage", "assess"]),
            ):
                with self.subTest(models=models):
                    stages.clear()
                    result = self.run_review(source, "split", execute, execution=routed(*models))
                    self.assertEqual(stages, expected)
                    self.assertEqual(result["cache_hit"], not expected)
                    self.assertEqual(result["contract"], dedup.SPLIT_CONTRACT)
                    self.assertEqual(result["manifest"]["assessment_reviewed_count"], 2)
                    self.assertEqual(result["manifest"]["assessment_maximum_evidence_tokens"],
                                     models[4] if len(models) == 5 else 800)
                    self.assertEqual(result["suspicious_rows"][0]["Severity"], "high")
                    self.assertEqual(result["suspicious_rows"][0]["ImagePath"], r"c:\unknown.exe")
                    candidate, = result["potential_golden_rows"]
                    self.assertEqual(candidate["ImagePath"], r"c:\stable.exe")
                    self.assertNotIn("Severity", candidate)
            stages.clear()
            self.run_review(source, "fresh", execute, execution=routed(*models), fresh_review=True)
            self.assertEqual(stages, ["triage", "assess"])
            with patch.object(dedup, "REVIEW_QUESTION", "What persistent launches require prompt follow-up?"):
                stages.clear()
                updated = self.run_review(source, "new-task", execute, execution=routed(*models))
                self.assertEqual(stages, ["assess"])
                self.assertFalse(updated["cache_hit"])
                packet = dedup.flagged_items.load_item(Path(updated["flagged_items_dir"]),
                                                       updated["manifest"]["flagged_item_ids"]["1"])
                self.assertEqual(packet["question"], dedup.REVIEW_QUESTION)

    def test_split_persists_complete_flagged_source_identity_before_reasoning(self):
        source = self.export(extra_rows=[
            row("CONTROL", image=r"C:\control.exe"),
            row("STA BLE", image=r"C:\stable.exe"),
        ])
        hunt_root = self.root / "hunts/H.test"
        directory = hunt_root / "analysis/flagged-items"
        stats, rows, _ = dedup.load_source(
            source, database=self.database, hunt_id="H.test", artifact=golden.DEFAULT_AUTORUNS_ARTIFACT,
        )
        expected = {r["ImagePath"]: r for r in rows if "control" not in r["ImagePath"]}
        capture_root = self.root / "shadow"
        assessed = []

        def execute(*, prompt, workdir):
            part = list(csv.DictReader(io.StringIO(prompt.split("\nCSV:\n")[1])))
            if prompt.startswith("Assess each flagged"):
                captured_path, = (capture_root / "batches").glob("*.json")
                captured = json.loads(captured_path.read_bytes())
                self.assertEqual(captured["status"], "accepted")
                self.assertTrue(captured["allow_golden"])
                self.assertIn("POTENTIAL_GOLDEN\t", captured["response"])
                self.assertEqual([entry["evidence"] for entry in captured["rows"]], sorted(rows, key=dedup.identity))
                saved = [dedup.flagged_items.load_item(directory, item["item_id"])
                         for item in dedup.flagged_items.list_items(directory)]
                self.assertEqual({r["evidence"]["ImagePath"]: r["evidence"] for r in saved}, expected)
                self.assertEqual({r["kind"] for r in saved}, {"SUSPICIOUS", "POTENTIAL_GOLDEN"})
                for record in saved:
                    self.assertEqual(record["scope"]["review_csv_sha256"], stats["review_csv_sha256"])
                    self.assertEqual(record["scope"]["identity_id"], dedup.digest(dedup.identity(record["evidence"])))
                    self.assertEqual(record["scope"]["org_id"], "O.fixture")
                    self.assertIsInstance(record["evidence"]["TotalRows"], int)
                    self.assertTrue(record["evidence"]["ExampleHosts"])
                assessed.append(True)
                return "invalid reasoning response", {}
            return "\n".join([
                ("POTENTIAL_GOLDEN" if "stable" in r["ImagePath"] else "SUSPICIOUS")
                + f"\t{r['RowId']}\tInspect persistence evidence."
                for r in part if "control" not in r["ImagePath"]
            ] + ["END"]), {}

        with patch.dict(os.environ, {"AI_SKILLS_SHADOW_CAPTURE_DIR": str(capture_root)}), \
                patch.object(dedup.triage_mode, "enabled", return_value=True):
            with self.assertRaises(dedup.ai.AutorunsStageError):
                self.run_review(source, "failed", execute, capture_context={"org_id": "O.fixture"})
        self.assertTrue(assessed)
        self.assertEqual(len(dedup.flagged_items.list_items(directory)), 2)
        self.assertEqual(dedup.publication.saved_review(self.state())["flagged_items_dir"], str(directory))

    def test_split_cache_hit_restores_missing_packet_from_verified_source(self):
        source = self.export()
        executor = Mock(side_effect=[
            ("SUSPICIOUS\t1\tUnusual persistence.\nEND", {}),
            ("ASSESSMENT\t1\treportable\thigh\tReview persistence.\nEND", {}),
        ])
        with patch.object(dedup.triage_mode, "enabled", return_value=True):
            first = self.run_review(source, "first", executor)
            item_id = first["manifest"]["flagged_item_ids"]["1"]
            directory = Path(first["flagged_items_dir"])
            packet = directory / f"{item_id}.json"
            original = packet.read_bytes()
            packet.unlink()
            repeated = self.run_review(source, "repeat", executor)
        self.assertTrue(repeated["cache_hit"])
        self.assertEqual(packet.read_bytes(), original)
        self.assertEqual(repeated["manifest"]["flagged_item_ids"], {"1": item_id})
        self.assertEqual(executor.call_count, 2)

    def test_shadow_capture_keeps_native_rows_and_distinguishes_cached_or_failed_triage(self):
        source = self.export(extra_rows=[row("second-host", image=r"C:\unknown.exe")])
        shadow = self.root / "shadow"
        stats, native, _ = dedup.load_source(
            source, database=self.database, hunt_id="H.test", artifact=golden.DEFAULT_AUTORUNS_ARTIFACT,
        )
        raw_response = "END\r\n"
        executor = Mock(side_effect=[("invalid", {}), (raw_response, {})])
        options = {"execution": _test_execution(), "capture_context": {"org_id": "O.fixture"}}
        with patch.dict(os.environ, {"AI_SKILLS_SHADOW_CAPTURE_DIR": str(shadow)}), \
                patch.object(dedup.triage_mode, "enabled", return_value=True):
            with OperationLogger("hunt.analyze") as fresh:
                self.run_review(source, "first", executor, **options)
            with OperationLogger("hunt.analyze") as reused:
                self.assertTrue(self.run_review(source, "repeat", executor, **options)["cache_hit"])
            with OperationLogger("hunt.analyze") as part_reuse, patch.object(
                dedup, "REVIEW_QUESTION", "Review the same identities for follow-up.",
            ):
                result = self.run_review(source, "new-question", executor, **options)
                self.assertFalse(result["cache_hit"])
                self.assertEqual(result["manifest"]["triage_reused_part_count"], 1)
            executor.side_effect = None
            executor.return_value = ("invalid", {})
            with OperationLogger("hunt.analyze") as failed, self.assertRaises(dedup.ai.AutorunsStageError):
                self.run_review(source, "failed", executor, fresh_review=True, **options)
        self.assertEqual(executor.call_count, 4)
        records = [json.loads(path.read_bytes()) for path in (shadow / "batches").glob("*.json")]
        self.assertEqual(len(records), 4)
        by_operation = {record["source"]["operation_id"]: record for record in records}
        captured = by_operation[fresh.operation_id]
        self.assertEqual(captured["status"], "accepted")
        self.assertEqual(captured["response"], raw_response)
        self.assertEqual(captured["question"], dedup.REVIEW_QUESTION)
        self.assertTrue(captured["allow_golden"])
        self.assertEqual(captured["rows"], [{"ref": "1", "evidence": native[0]}])
        self.assertEqual(len(native[0]["ExampleHosts"]), 2)
        self.assertEqual(native[0]["TotalRows"], 3)
        for record in records:
            self.assertEqual(record["source"]["hunt_id"], "H.test")
            self.assertEqual(record["source"]["org_id"], "O.fixture")
            self.assertEqual(record["source"]["review_csv_sha256"], stats["review_csv_sha256"])
            self.assertEqual(record["source"]["prompt_sha256"], captured["source"]["prompt_sha256"])
        for operation in (reused, part_reuse):
            cached = by_operation[operation.operation_id]
            self.assertEqual(cached["status"], "unavailable")
            self.assertNotIn("response", cached)
            self.assertEqual(cached["rows"], [])
        rejected = by_operation[failed.operation_id]
        self.assertEqual(rejected["status"], "failed")
        self.assertEqual(rejected["rows"], captured["rows"])
        self.assertNotIn("response", rejected)

    def test_split_cache_rejects_incomplete_assessment_accounting(self):
        source = self.export()
        fixture = Mock(return_value=("END", {}))
        with patch.object(dedup.triage_mode, "enabled", return_value=True):
            result = self.run_review(source, "saved", fixture)
            path = Path(result["report_json"])
            state = json.loads(path.read_text())
            manifest = dedup.publication.saved_review(state)["manifest"]
            manifest["assessment_reviewed_count"] = 1
            path.write_text(json.dumps(state))
            with self.assertRaisesRegex(RuntimeError, "assessment coverage"):
                self.run_review(source, "corrupt", fixture)
        fixture.assert_called_once()

    def test_split_empty_selection_preserves_cutoff_coverage_and_uses_zero_calls(self):
        source = self.export(total=21, max_total_rows=20)
        never = Mock(side_effect=AssertionError("no review for zero residual rows"))
        with patch.object(dedup.triage_mode, "enabled", return_value=True):
            for hit in (False, True):
                result = self.run_review(source, "excluded", never, max_total_rows=20)
                self.assertEqual(result["cache_hit"], hit)
                self.assertEqual(result["result_review"], "partial")
                self.assertEqual(result["manifest"]["triage_parts"], [])
                self.assertEqual(result["manifest"]["assessment_reviewed_count"], 0)
        never.assert_not_called()

    def test_route_query_setting_invalidates_cache(self):
        source=self.export()
        executor=Mock(return_value=("END",{}))
        first=_test_execution()
        second=replace(first,route=replace(first.route,default_query={"mode":"new"}))
        for index,execution in enumerate((first,second,second)):
            result=dedup.review_saved(source,database=self.database,hunt_id="H.test",
                artifact=golden.DEFAULT_AUTORUNS_ARTIFACT,hunt_root=self.root/"hunts/H.test",
                execution=execution,executor=executor)
            self.assertEqual(result["cache_hit"],index==2)
        self.assertEqual(executor.call_count,2)

    def test_category_cache_and_raw_pattern_whole_field_parity(self):
        with sqlite3.connect(self.database) as conn:
            conn.execute("DELETE FROM autoruns_regex_rules")
            conn.execute("INSERT INTO autoruns_regex_rules VALUES (?,?,?,?,?,?)",
                (".", r"c:\\vendor\\fixed\.exe", "fixed /service", "vendor", "Fixture", "2026-01-01"))
            conn.execute("UPDATE metadata SET value='1' WHERE key='rule_count'")
        samples=[{**EXACT,"Category":"Logon"},{**EXACT,"Category":"Services"},
            {**EXACT,"Category":"Logon","Launch String":"prefix fixed /service"}]
        expected=collection_analysis.reduce_autoruns_with_golden_db(samples,database=self.database)[0]
        self.assertEqual(len(expected),1)
        target=self.root/"filtered.csv"
        golden.filter_autoruns_rows(self.database,samples,output=target)
        with target.open() as stream:
            self.assertEqual(len(list(csv.DictReader(stream))),1)
        output=execute([row(**r) for r in samples],config=db.load(self.database),vql_file=dedup.template())
        self.assertEqual(output[-1]["MatchedRows"],2)

    def test_legacy_schema9_baseline_mutation_rejected(self):
        before=self.database.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"regex-import"):
            golden.promote_records(self.root/"delta.sqlite",[EXACT],baseline_databases=[self.database])
        self.assertEqual(before,self.database.read_bytes())
