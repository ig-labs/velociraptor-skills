import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vraptor.artifacts import policy as artifact_policy
from vraptor.collect import requests as collection
from vraptor.collect import catalog as collection_catalog


class VelociraptorCollectionCatalogTest(unittest.TestCase):
    def test_plan_cli_accepts_capability_aware_bundle(self):
        args = collection.parse_args(
            [
                "plan",
                "--id",
                "IR1",
                "--client-id",
                "C.1234",
                "--bundle",
                "ir-standard-live",
            ]
        )

        self.assertEqual(args.command, "plan")
        self.assertEqual(args.bundle, "ir-standard-live")

    def test_policy_loads_with_expected_groups_and_bundles(self):
        policy = collection_catalog.load_collection_policy()

        self.assertEqual(policy["schema_version"], 1)
        self.assertEqual(
            collection_catalog.IR_COLLECTION_BUNDLES,
            ("ir-fast-live", "ir-standard-live", "ir-standard-disk"),
        )

    def test_named_profiles_resolve_urgent_and_normal_artifacts_together(self):
        process = "Windows.System.Pslist"
        fallback = "DetectRaptor.Windows.Detection.Amcache"
        deeper = "Windows.Forensics.SRUM"
        request = collection.build_request(None, [], [], collection_bundle="ir-fast-live")
        api = mock.Mock()
        api.query_file.return_value = [
            {"name": artifact} for artifact in [process, fallback, deeper]
        ]

        collection.resolve_policy_request_for_api(api, request)

        self.assertEqual(set(request.urgent_artifacts), {process, fallback})
        self.assertEqual(
            {spec.artifact: spec.urgent for spec in request.expected_specs},
            {process: True, fallback: True, deeper: False},
        )
        self.assertIn(process, collection.build_request("all", [], []).urgent_artifacts)
        self.assertNotIn(deeper, collection.build_request("all", [], []).urgent_artifacts)
        self.assertEqual(
            collection.build_request("network", [], []).urgent_artifacts,
            ["Windows.Network.NetstatEnriched", "Windows.System.DNSCache", process],
        )
        self.assertEqual(collection.build_request(None, [process], []).urgent_artifacts, [])

    def test_fast_live_excludes_targeted_followups_even_when_available(self):
        excluded = {
            "DetectRaptor.Windows.Detection.LolDriversMalicious",
            "DetectRaptor.Windows.Detection.LolDriversVulnerable",
            "DetectRaptor.Windows.Detection.HijackLibsEnv",
            "DetectRaptor.Windows.Detection.HijackLibsMFT",
            "DetectRaptor.Windows.Detection.ZoneIdentifier",
        }
        standard = collection_catalog.resolve_collection_policy(bundle="ir-standard-live")
        available = standard["candidate_artifacts"]
        fast = collection_catalog.resolve_collection_policy(
            bundle="ir-fast-live", available_artifacts=available
        )

        self.assertTrue(excluded <= set(standard["selected_artifacts"]))
        self.assertFalse(excluded & set(fast["candidate_artifacts"]))
        self.assertEqual(
            set(fast["selected_artifacts"]),
            set(standard["selected_artifacts"]) - excluded,
        )
        self.assertEqual(
            {row["alternatives"][0] for row in fast["logical_sources"]
             if row["status"] == "excluded_by_bundle"},
            excluded,
        )
        self.assertEqual(fast["status"], "ready")

    def test_custom_parameters_require_explicit_urgency(self):
        artifact = "Windows.System.TaskScheduler"
        argv = [
            "plan", "--id", "IR1", "--client-id", "C.1234",
            "--collection-type", "persistence-expanded",
            "--artifact", artifact, "--env", "UploadCommands=Y",
        ]
        request = collection.build_request_from_args(collection.parse_args(argv))
        spec = next(spec for spec in request.expected_specs if spec.artifact == artifact)
        self.assertEqual(spec.env["UploadCommands"], "Y")
        self.assertFalse(spec.urgent)
        self.assertNotIn(artifact, request.urgent_artifacts)

        args = collection.parse_args([*argv, "--urgent-artifact", artifact])
        explicit = collection.build_request_from_args(args)
        self.assertIn(artifact, explicit.urgent_artifacts)

    def test_policy_targets_cannot_be_silently_mixed_with_legacy_scope(self):
        with self.assertRaisesRegex(RuntimeError, "cannot be combined"):
            collection.build_request(
                "triage",
                [],
                [],
                collection_bundle="ir-standard-live",
            )
        with self.assertRaisesRegex(RuntimeError, "require --target-mode"):
            collection.build_request(
                None,
                [],
                [],
                collection_groups=["identity-state"],
            )
        with self.assertRaisesRegex(RuntimeError, "requires target mode"):
            collection.build_request(
                None,
                [],
                [],
                collection_bundle="ir-standard-live",
                target_mode="mapped-disk",
            )
        self.assertEqual(
            set(collection_catalog.IR_COLLECTION_GROUPS),
            {
                "signal-triage",
                "volatile-state",
                "execution-history",
                "identity-state",
                "persistence-state",
                "authentication-lateral",
                "script-execution",
                "defense-evasion",
            },
        )

    def test_standard_bundles_exclude_prohibited_heavy_artifacts(self):
        policy = collection_catalog.load_collection_policy()
        prohibited = set(policy["prohibited_baseline_artifacts"])

        for bundle in collection_catalog.IR_COLLECTION_BUNDLES:
            resolution = collection_catalog.resolve_collection_policy(bundle=bundle)
            self.assertFalse(prohibited & set(resolution["candidate_artifacts"]))

    def test_every_policy_candidate_has_an_artifact_profile(self):
        policy = collection_catalog.load_collection_policy()
        candidates = {
            alternative
            for group in policy["groups"].values()
            for item in group["artifacts"]
            for alternative in item["alternatives"]
        }
        profiles = artifact_policy.load_artifact_policy().profiles

        self.assertEqual(candidates - set(profiles), set())

    def test_mapped_disk_marks_volatile_sources_not_applicable(self):
        resolution = collection_catalog.resolve_collection_policy(
            bundle="ir-standard-disk"
        )

        self.assertIn("volatile-state:process-list", resolution["not_applicable"])
        self.assertNotIn("Windows.System.Pslist", resolution["candidate_artifacts"])
        self.assertNotIn(
            "Windows.Network.NetstatEnriched",
            resolution["candidate_artifacts"],
        )

    def test_alternative_selection_falls_back_without_duplicate_collection(self):
        available = {
            "Windows.System.Services",
            "Windows.System.TaskScheduler",
            "Windows.Sys.StartupItems",
            "Windows.Registry.TaskCache.HiddenTasks",
        }
        resolution = collection_catalog.resolve_collection_policy(
            groups=["persistence-state"],
            target_mode="mapped-disk",
            available_artifacts=available,
        )

        self.assertEqual(resolution["status"], "ready")
        self.assertIn(
            "Windows.Registry.TaskCache.HiddenTasks",
            resolution["selected_artifacts"],
        )
        self.assertNotIn(
            "IG.Windows.Registry.HiddenTasks",
            resolution["selected_artifacts"],
        )

    def test_missing_core_blocks_only_affected_request(self):
        resolution = collection_catalog.resolve_collection_policy(
            groups=["identity-state"],
            target_mode="live",
            available_artifacts={"Windows.Registry.HiddenUsers"},
        )

        self.assertEqual(resolution["status"], "blocked")
        self.assertEqual(resolution["missing_core"], ["identity-state:local-users"])
        self.assertIn(
            "identity-state:local-administrators",
            resolution["unavailable_recommended"],
        )

    def test_autoruns_policy_selects_one_runnable_variant_for_live_hosts(self):
        base = "Windows.Sysinternals.Autoruns"
        filtered = "Windows.Sysinternals.Autoruns.Filtered"
        for mode, inventory, selected, status, missing_dependencies in (
            ("live", [base], base, "selected", []),
            ("live", [base, filtered], base, "selected", []),
            ("live", [filtered], "", "unavailable_recommended", [base]),
            ("live", [], "", "unavailable_recommended", []),
            ("mapped-disk", [base, filtered], "", "not_applicable", []),
        ):
            with self.subTest(mode=mode, inventory=inventory):
                resolution = collection_catalog.resolve_collection_policy(
                    groups=["persistence-state"], target_mode=mode, available_artifacts=inventory
                )
                source = next(row for row in resolution["logical_sources"] if row["logical_id"] == "autoruns")
                self.assertIn(filtered, source["alternatives"])
                self.assertEqual((source["selected_artifact"], source["status"]), (selected, status))
                self.assertEqual(source.get("missing_dependencies", []), missing_dependencies)

    def test_filtered_autoruns_plan_checks_dependency_without_requesting_a_second_collection(self):
        base = "Windows.Sysinternals.Autoruns"
        filtered = "Windows.Sysinternals.Autoruns.Filtered"
        client = collection.ClientRecord(client_id="C.1234", hostname="host01", last_seen="")
        for inventory, status, missing in (([base, filtered], "ready", []), ([filtered], "failed", [base])):
            with self.subTest(inventory=inventory):
                api = mock.Mock()
                api.query_file.return_value = [{"name": name} for name in inventory]
                request = collection.build_request(None, [filtered], [])
                plan = collection.plan_collection(api, "TEST", "host01", request, client=client)
                self.assertEqual(plan["requested_artifacts"], [filtered])
                self.assertEqual(plan["expected_spec_arguments"][0]["artifact"], filtered)
                self.assertFalse(plan["flows_queued"])
                self.assertEqual(json.loads(api.query_file.call_args.args[1]["Artifacts"]), [base, filtered])
                preflight = plan["artifact_preflight"]
                self.assertEqual(preflight["status"], status)
                self.assertEqual(preflight["available_artifacts"], [filtered])
                self.assertEqual(preflight["missing_dependencies"], missing)
                if missing:
                    with self.assertRaisesRegex(RuntimeError, "missing artifact dependencies: Windows"):
                        collection.raise_for_missing_server_artifacts(preflight)

    def test_filtered_override_preserves_group_scope_and_request_identity(self):
        filtered = "Windows.Sysinternals.Autoruns.Filtered"
        client = collection.ClientRecord(client_id="C.1234", hostname="host01", last_seen="")
        for scope in (["--bundle", "ir-standard-live"],
                      ["--collection-group", "persistence-state", "--target-mode", "live"]):
            with self.subTest(scope=scope):
                args = ["plan", "--id", "TEST", "--client-id", client.client_id, *scope]
                default = collection.build_request_from_args(collection.parse_args(args))
                request = collection.build_request_from_args(collection.parse_args([*args, "--artifact", filtered]))
                api = mock.Mock()
                api.query_file.side_effect = lambda _q, env, **kw: [{"name": n} for n in json.loads(env["Artifacts"])]
                plan = collection.plan_collection(api, "TEST", "host01", request, client=client)
                expected = [filtered if name == "IG.Windows.Sysinternals.Autoruns" else name
                            for name in default.requested_artifacts]
                self.assertEqual(plan["requested_artifacts"], expected)
                self.assertEqual(plan["artifact_preflight"]["status"], "ready")
                self.assertFalse(plan["flows_queued"])
                state = collection.build_state_payload(client, "TEST", request, [])
                restored = collection.request_from_state(state, [])
                self.assertEqual(restored.collection_resolution["requested_variant"], filtered)
                self.assertEqual([s.artifact for s in restored.expected_specs], expected)
                self.assertEqual(collection.request_id_for_request(restored), plan["request_id"])

    def test_ensure_blocks_unavailable_filtered_override_and_saves_exact_request(self):
        filtered = "Windows.Sysinternals.Autoruns.Filtered"
        base = "Windows.Sysinternals.Autoruns"
        client = collection.ClientRecord(client_id="C.1234", hostname="host01", last_seen="")
        for missing, expected_field in ((base, "missing_dependencies"), (filtered, "missing_artifacts")):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp, mock.patch.object(
                collection, "CASE_ROOT", Path(tmp)
            ):
                args = collection.parse_args(["ensure", "--id", "TEST", "--client-id", client.client_id,
                                              "--bundle", "ir-standard-live", "--artifact", filtered])
                request = collection.build_request_from_args(args)
                api = mock.Mock()
                api.query_file.side_effect = lambda _q, env, **kw: [
                    {"name": n} for n in json.loads(env["Artifacts"]) if n != missing
                ]
                with self.assertRaisesRegex(RuntimeError, "preflight failed"):
                    collection.ensure_collection(api, "TEST", "host01", request, 60, False, client=client)
                self.assertEqual({c.args[0] for c in api.query_file.call_args_list}, {"list_artifact_availability.vql"})
                state = collection.read_state(collection.get_state_path("TEST", "host01"))
                self.assertIn(filtered, state["requested_artifacts"])
                self.assertNotIn(base, state["requested_artifacts"])
                self.assertEqual(state["collection_resolution"]["status"], "blocked")
                self.assertEqual(state["artifact_preflight"][expected_field], [missing])

    def test_policy_rejects_inapplicable_or_mixed_filtered_selector(self):
        filtered = "Windows.Sysinternals.Autoruns.Filtered"
        for scope in (
            ["--collection-group", "identity-state", "--target-mode", "live", "--artifact", filtered],
            ["--bundle", "ir-standard-disk", "--artifact", filtered],
            ["--bundle", "ir-standard-live", "--artifact", filtered, "--artifact", "Windows.System.Services"],
            ["--bundle", "ir-standard-live", "--artifact", filtered, "--supersedes-request-id", "old"],
        ):
            with self.subTest(scope=scope), self.assertRaisesRegex(RuntimeError, "not applicable|cannot be combined|artifact-only"):
                collection.build_request_from_args(collection.parse_args(["plan", "--id", "TEST", "--client-id", "C.1234", *scope]))

    def test_bundle_degrades_instead_of_aborting_other_lanes(self):
        resolution = collection_catalog.resolve_collection_policy(
            bundle="ir-standard-live",
            available_artifacts={
                "Windows.System.Pslist",
                "Windows.Detection.Amcache",
                "Windows.Forensics.Prefetch",
                "Windows.Sys.AllUsers",
                "Windows.System.Services",
                "Windows.System.TaskScheduler",
                "Windows.EventLogs.RDPAuth",
                "Windows.EventLogs.ExplicitLogon",
                "Windows.EventLogs.PowershellScriptblock",
                "Windows.EventLogs.Cleared",
            },
        )

        self.assertEqual(resolution["status"], "degraded")
        self.assertIn("signal-triage:event-log-detections", resolution["missing_core"])
        signal_status = next(
            item
            for item in resolution["group_statuses"]
            if item["group"] == "signal-triage"
        )
        self.assertEqual(signal_status["status"], "core_missing")
        self.assertIn("Windows.System.Services", resolution["selected_artifacts"])

    def test_physical_deduplication_preserves_logical_membership(self):
        unchecked = collection_catalog.resolve_collection_policy(
            groups=["signal-triage", "script-execution"],
            target_mode="live",
        )
        resolution = collection_catalog.resolve_collection_policy(
            groups=["signal-triage", "script-execution"],
            target_mode="live",
            available_artifacts=unchecked["candidate_artifacts"],
        )

        artifact = "DetectRaptor.Windows.Detection.Powershell.PSReadline"
        self.assertEqual(resolution["selected_artifacts"].count(artifact), 1)
        physical = next(
            item for item in resolution["physical_sources"] if item["artifact"] == artifact
        )
        self.assertEqual(
            physical["groups"],
            ["signal-triage", "script-execution"],
        )

    def test_bundle_request_resolution_does_not_change_flow_identity_shape(self):
        request = collection.build_request(
            None,
            [],
            [],
            collection_bundle="ir-standard-disk",
        )
        initial_policy_hash = request.collection_policy["sha256"]
        api = mock.Mock()

        def query_file(_name, env, **_kwargs):
            return [{"name": item} for item in json.loads(env["Artifacts"])]

        api.query_file.side_effect = query_file
        collection.resolve_policy_request_for_api(api, request)

        self.assertEqual(request.collection_resolution["status"], "ready")
        self.assertEqual(request.collection_policy["sha256"], initial_policy_hash)
        self.assertTrue(request.expected_specs)
        run_identity = collection.collection_run_identity(
            "C.1234", request.expected_specs
        )
        request_id = collection.request_id_for_request(request)
        request.collection_policy = {
            **request.collection_policy,
            "sha256": "f" * 64,
        }
        self.assertEqual(
            collection.collection_run_identity("C.1234", request.expected_specs),
            run_identity,
        )
        self.assertNotEqual(collection.request_id_for_request(request), request_id)
        self.assertEqual(run_identity["identity"]["target"]["client_id"], "C.1234")

    def test_unused_available_fallback_does_not_change_request_id(self):
        first = collection.build_request(
            None,
            [],
            [],
            collection_groups=["persistence-state"],
            target_mode="live",
        )
        second = collection.build_request(
            None,
            [],
            [],
            collection_groups=["persistence-state"],
            target_mode="live",
        )
        all_candidates = set(first.candidate_artifacts)
        unused_fallbacks = {
            "Windows.Registry.TaskCache.HiddenTasks",
            "Windows.Sysinternals.Autoruns",
        }

        for request, available in (
            (first, all_candidates - unused_fallbacks),
            (second, all_candidates),
        ):
            api = mock.Mock()
            api.query_file.return_value = [
                {"name": artifact} for artifact in sorted(available)
            ]
            collection.resolve_policy_request_for_api(api, request)

        self.assertEqual(
            collection.request_id_for_request(first),
            collection.request_id_for_request(second),
        )

    def test_plan_collection_is_read_only_and_reports_policy_gaps(self):
        request = collection.build_request(
            None,
            [],
            [],
            collection_groups=["identity-state"],
            target_mode="live",
        )
        api = mock.Mock()
        api.api_config = None
        api.org_id = "root"
        api.query_file.return_value = [{"name": "Windows.Registry.HiddenUsers"}]
        client = collection.ClientRecord(
            client_id="C.1234",
            hostname="host01",
            last_seen="2026-09-03T00:00:00Z",
        )

        result = collection.plan_collection(
            api,
            "IR1",
            "host01",
            request,
            client=client,
        )

        self.assertEqual(result["action"], "planned_only")
        self.assertEqual(result["artifact_preflight"]["status"], "failed")
        self.assertFalse(result["flows_queried"])
        self.assertFalse(result["flows_queued"])
        self.assertFalse(result["state_persisted"])
        queried_files = [call.args[0] for call in api.query_file.call_args_list]
        self.assertEqual(
            queried_files,
            ["list_artifact_availability.vql", "list_artifact_availability.vql"],
        )

    def test_degraded_policy_cannot_claim_complete_host_coverage(self):
        manifest = collection.build_coverage_manifest(
            {
                "investigation_id": "IR1",
                "hostname": "host01",
                "request_id": "ir-standard-live-test",
                "requested_groups": ["signal-triage"],
                "requested_artifacts": [],
                "artifact_flows": [],
                "collection_resolution": {
                    "status": "degraded",
                    "missing_core": ["signal-triage:event-log-detections"],
                },
            }
        )

        self.assertIsNotNone(manifest)
        self.assertTrue(manifest["physical_collection_complete"])
        self.assertFalse(manifest["host_coverage_complete"])
        self.assertTrue(manifest["review_ready"])


if __name__ == "__main__":
    unittest.main()
