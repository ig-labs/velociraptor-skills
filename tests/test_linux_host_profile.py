from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from vraptor.artifacts import linux as linux_host_profile
from vraptor.artifacts.linux_inventory import validate_inventory
from vraptor.common.hashing import sha256_json


class LinuxHostProfileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = linux_host_profile.load_contract()

    def inventory_rows(self, *, omit: set[str] | None = None):
        omitted = omit or set()
        rows = []
        seen = set()
        for capability in self.contract["capabilities"].values():
            for candidate in capability["candidates"]:
                artifact = candidate["artifact"]
                if artifact in omitted or artifact in seen:
                    continue
                seen.add(artifact)
                parameters = sorted(
                    set(candidate.get("fixed_env", {}))
                    | set(candidate.get("mapped_env", {}))
                    | set(candidate.get("parameter_map", {}).values())
                )
                rows.append(
                    {
                        "name": artifact,
                        "parameter_names": parameters,
                    }
                )
        return rows

    def test_contract_defines_modes_focuses_and_safe_artifacts(self):
        self.assertEqual(
            set(self.contract["modes"]),
            {"triage", "standard", "deep", "timeline"},
        )
        self.assertTrue(
            {
                "persistence",
                "execution",
                "authentication",
                "web-server",
                "container",
                "filesystem",
            }.issubset(self.contract["focuses"])
        )
        artifacts = {
            candidate["artifact"]
            for capability in self.contract["capabilities"].values()
            for candidate in capability["candidates"]
        }
        self.assertIn("Linux.Forensics.Journal", artifacts)
        self.assertIn("Linux.Search.FileFinder", artifacts)
        self.assertIn("Linux.Sys.Crontab", artifacts)
        self.assertNotIn("Linux.Sys.Logs", artifacts)

    def test_standard_plan_uses_inventory_and_per_artifact_reuse_commands(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="standard",
            include_optional=["packages"],
            distro="debian",
            investigation_id="IR1234",
            client_id="C.1234",
            contract=self.contract,
        )

        self.assertEqual(plan["status"], "ready")
        self.assertEqual(plan["source_inventory_sha256"], "abc123")
        self.assertEqual(len(plan["profile_sha256"]), 64)
        selected = {item["capability"]: item for item in plan["selected"]}
        self.assertEqual(
            selected["packages"]["artifact"],
            "Linux.Debian.Packages",
        )
        for item in plan["selected"]:
            with self.subTest(artifact=item["artifact"]):
                self.assertIn(" collect check ", item["check_command"])
                self.assertIn(" collect ensure ", item["ensure_command"])
                self.assertNotIn("--force-run", item["ensure_command"])
                self.assertNotIn(" export ", item["ensure_command"])

    def test_optional_capabilities_require_explicit_selection(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="triage",
            contract=self.contract,
        )
        selected = {item["capability"] for item in plan["selected"]}
        self.assertFalse(
            {"authorized_keys", "ssh_logins", "live_process", "live_network"}
            & selected
        )
        self.assertIn("live_process", plan["available_optional_capabilities"])
        self.assertEqual(plan["included_optional_capabilities"], [])

        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="triage",
            include_optional=["live_process"],
            contract=self.contract,
        )
        self.assertIn(
            "live_process",
            {item["capability"] for item in plan["selected"]},
        )

    def test_autoruns_only_on_applicable_live_profiles(self):
        for target, mode, focuses, expected in (
            ("live", "triage", [], True),
            ("live", "standard", [], True),
            ("live", "deep", ["persistence"], True),
            ("live", "deep", ["authentication"], False),
            (None, "standard", [], False),
            ("mapped-disk", "triage", [], False),
            ("mapped-disk", "standard", [], False),
            ("mapped-disk", "deep", ["persistence"], False),
        ):
            with self.subTest(target=target, mode=mode, focuses=focuses):
                result = linux_host_profile.build_plan(
                    inventory_rows=self.inventory_rows(), inventory_sha256="abc",
                    mode=mode, target_mode=target, focuses=focuses,
                )
                selected = {item["capability"]: item for item in result["selected"]}
                self.assertEqual(result["status"], "ready")
                self.assertEqual("autoruns" in selected, expected)
                if expected:
                    item = selected["autoruns"]
                    self.assertEqual(item["artifact"], "Linux.Sysinternals.Autoruns")
                    self.assertEqual(item["env"], {"All": "Y", "CalculateHashes": "Y"})
                    self.assertFalse(item["required"])
                if target == "mapped-disk":
                    self.assertIn("autoruns", result["not_applicable"])
                    self.assertIn("services", result["not_applicable"])
                    self.assertTrue(all(item["volatility"] != "live" for item in selected.values()))

    def test_disk_omits_helper_identity_commands_and_uploads_before_inventory_lookup(self):
        omitted = {"Generic.Client.Info", "Linux.Users.RootUsers", "Linux.Sys.Crontab",
                   "Linux.Sys.Services", "Linux.Sysinternals.Autoruns", "Linux.Mounts"}
        for mode, focuses in (("triage", []), ("standard", []), ("deep", ["authentication", "persistence"])):
            with self.subTest(mode=mode):
                plan = linux_host_profile.build_plan(
                    inventory_rows=self.inventory_rows(omit=omitted), inventory_sha256="abc",
                    mode=mode, focuses=focuses, target_mode="mapped-disk", include_optional=["all"],
                )
                self.assertEqual(plan["status"], "ready")
                self.assertIn("identity", plan["not_applicable"])
                if mode != "triage":
                    self.assertIn("root_users", plan["not_applicable"])
                notes = " ".join(plan["selection_notes"])
                self.assertIn("/etc/hostname", notes)
                self.assertIn("WTMP", notes)
                selected = {item["artifact"]: item for item in plan["selected"]}
                self.assertTrue(set(selected).isdisjoint(omitted))
                self.assertTrue(all("ensure_command" not in row and "check_command" not in row
                                    for row in selected.values()))
                self.assertEqual(selected["Linux.Sys.LastUserLogin"]["env"], {
                    "LoginType": "All Sessions", "recent_x_days": "100000",
                    "excluded_users": "a^", "MaxCount": "10000",
                })

    def test_disk_blocked_explicit_sources_never_fall_back_to_live(self):
        for mode, focuses, capability in (
            ("standard", [], "packages"), ("deep", ["authentication"], "root_users"),
            ("deep", ["authentication"], "private_keys"), ("deep", ["persistence"], "immutable_files"),
        ):
            with self.subTest(capability=capability):
                plan = linux_host_profile.build_plan(
                    inventory_rows=self.inventory_rows(), inventory_sha256="abc", mode=mode,
                    focuses=focuses, target_mode="mapped-disk", include_optional=[capability], distro="rhel",
                )
                self.assertEqual(plan["status"], "incomplete")
                self.assertIn(capability, plan["not_applicable"])
                self.assertNotIn(capability, {item["capability"] for item in plan["selected"]})
                self.assertTrue(any(reason.startswith(capability + ":") for reason in plan["blockers"]))

    def test_live_selection_retains_identity_and_existing_defaults(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(), inventory_sha256="abc", mode="standard",
            target_mode="live", include_optional=["packages"], distro="rhel",
        )
        self.assertEqual(plan["status"], "ready")
        selected = {item["artifact"]: item["env"] for item in plan["selected"]}
        self.assertIn("Generic.Client.Info", selected)
        self.assertIn("Linux.Users.RootUsers", selected)
        self.assertIn("Linux.RHEL.Packages", selected)
        self.assertEqual(selected["Linux.Sys.LastUserLogin"], {})
        self.assertEqual(selected["Linux.Ssh.AuthorizedKeys"], {"AlsoUpload": "N"})

    def test_disk_execution_keeps_history_without_inventing_or_ignoring_dates(self):
        options = dict(inventory_rows=self.inventory_rows(), inventory_sha256="abc", mode="deep",
                       focuses=["execution"])
        plan = linux_host_profile.build_plan(**options, target_mode="mapped-disk")
        self.assertEqual(plan["status"], "ready")
        self.assertEqual({item["capability"] for item in plan["selected"]}, {"users", "bash_history", "disk_identity"})
        self.assertIn("journal: omitted", " ".join(plan["optional_gaps"]))
        self.assertEqual(linux_host_profile.build_plan(**options, target_mode="live")["status"], "incomplete")
        inputs = {"date_after": "2026-08-01T10:00:00Z"}
        partial = linux_host_profile.build_plan(**options, target_mode="mapped-disk", inputs=inputs)
        self.assertEqual(partial["status"], "incomplete")
        inputs["date_before"] = "2026-08-02T10:00:00Z"
        bounded = linux_host_profile.build_plan(**options, target_mode="mapped-disk", inputs=inputs)
        self.assertEqual(bounded["status"], "ready")
        journal = next(item for item in bounded["selected"] if item["capability"] == "journal")
        self.assertEqual(journal["env"]["JournalGlob"], "/var/log/journal/*/*.journal{,~}")
        self.assertEqual(journal["env"]["AlsoUpload"], "N")

    def test_disk_file_search_keeps_only_requested_globs(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(), inventory_sha256="abc", mode="deep",
            focuses=["filesystem"], target_mode="mapped-disk", inputs={"path_glob": "/etc/systemd/**"},
        )
        self.assertEqual(plan["status"], "ready")
        search = next(item for item in plan["selected"] if item["capability"] == "file_search")
        self.assertEqual(search["env"]["SearchFilesGlobTable"], "Glob\n")
        self.assertEqual(search["env"]["SearchFilesGlob"], "/etc/systemd/**")
        self.assertEqual(search["env"]["Upload_File"], "N")

    def test_disk_configuration_searches_are_scoped_and_skip_sensitive_lines(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(), inventory_sha256="abc", mode="standard",
            target_mode="mapped-disk",
        )
        queries = {row["capability"]: row["env"] for row in plan["selected"]
                   if row["artifact"] == "Linux.Sys.LogHunter"}
        cases = {
            "disk_identity": (
                "/{etc/hostname,etc/os-release,usr/lib/os-release,etc/redhat-release}",
                ["example-node", "ID=rocky", "Rocky Linux release 8.10 (Green Obsidian)"],
                ["HOME_URL=https://example.org", "PRETTY_NAME=token=example"],
            ),
            "disk_sudoers": (
                "/etc/{sudoers,sudoers.d/*}",
                ["%ops ALL=(ALL) NOPASSWD: /bin/true", "root ALL=(ALL:ALL) ALL", "#includedir /etc/sudoers.d"],
                ["# comment", "Defaults secure_path = /bin", "%ops ALL=(ALL) /bin/task --passwd=example"],
            ),
            "disk_cron": (
                "/{etc/crontab,etc/cron.d/*,var/spool/cron/*,var/spool/cron/crontabs/*}",
                ["*/10 * * * * root /bin/task", "@reboot /bin/task"],
                ["MAILTO=root", "# * * * * * /bin/task", "@hourly /bin/task --api-key example",
                 "* * * * * root ENV_VAR=example /bin/task", "* * * * * root /bin/task " + "x" * 500],
            ),
            "disk_systemd": (
                "/etc/systemd/system/*.{service,timer}",
                ["ExecStart=/bin/task", "ExecStartPre=/bin/task", "OnCalendar=hourly", "User=root"],
                ["Environment=VAR=example", "EnvironmentFile=/tmp/config", "ExecStart=/bin/task --password abc"],
            ),
        }
        self.assertEqual(set(queries), set(cases))
        for capability, (glob, expected, excluded) in cases.items():
            with self.subTest(capability=capability):
                env = queries[capability]
                self.assertEqual(env["TargetFiles"], glob)
                lines = [line for line in expected + excluded if re.search(env["SearchRegex"], line)
                         and not re.search(env["FilterRegex"], line)]
                self.assertEqual(lines, expected)

    def test_missing_disk_configuration_searches_degrade_without_live_fallback(self):
        for mode, focus, expected in (
            ("triage", [], {"disk_identity"}),
            ("deep", ["persistence"], {"disk_identity", "disk_cron", "disk_systemd", "disk_sudoers"}),
        ):
            with self.subTest(mode=mode):
                plan = linux_host_profile.build_plan(
                    inventory_rows=self.inventory_rows(omit={"Linux.Sys.LogHunter"}), inventory_sha256="abc",
                    mode=mode, target_mode="mapped-disk", focuses=focus,
                )
                self.assertEqual(plan["status"], "ready")
                self.assertEqual({gap.partition(":")[0] for gap in plan["optional_gaps"]}, expected)
                selected = {row["capability"] for row in plan["selected"]}
                self.assertIn("users", selected)
                self.assertFalse({"identity", "cron", "root_users", "services", "autoruns"} & selected)

    def test_missing_or_incompatible_autoruns_is_a_gap_unless_required(self):
        missing = self.inventory_rows(omit={"Linux.Sysinternals.Autoruns"})
        for extra in ([], [{"name": "Linux.Sysinternals.Autoruns", "parameter_names": ["All"]}]):
            for required in (False, True):
                with self.subTest(extra=extra, required=required):
                    result = linux_host_profile.build_plan(
                        inventory_rows=missing + extra, inventory_sha256="abc",
                        mode="triage", target_mode="live",
                        include_optional=["autoruns"] if required else [],
                    )
                    self.assertEqual(result["status"], "incomplete" if required else "ready")
                    self.assertIn("autoruns:", " ".join(result["blockers" if required else "optional_gaps"]))
                    self.assertNotIn("autoruns", {item["capability"] for item in result["selected"]})

    def test_explicit_autoruns_cannot_override_target_mode(self):
        result = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(), inventory_sha256="abc",
            mode="triage", target_mode="mapped-disk", include_optional=["autoruns"],
        )
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("autoruns", result["not_applicable"])
        self.assertNotIn("Linux.Sysinternals.Autoruns", json.dumps(result["selected"]))

    def test_autoruns_alternate_root_defaults_block_preview_and_live_preflight(self):
        name = "Linux.Sysinternals.Autoruns"
        rows = self.inventory_rows()
        exported = next(row for row in rows if row["name"] == name)
        exported["parameter_names"].append("Root")
        parameters = [{"name": key} for key in exported["parameter_names"]]
        parameters[-1]["default"] = "/mnt/alternate"
        exported["parameters_json"] = json.dumps(parameters)
        plan = linux_host_profile.build_plan(
            inventory_rows=rows, inventory_sha256="abc", mode="triage", target_mode="live",
        )
        self.assertEqual(plan["status"], "ready")
        self.assertIn("Root default", " ".join(plan["optional_gaps"]))
        self.assertNotIn(name, {row["artifact"] for row in plan["selected"]})

        # Live preflight checks the server again even when the saved plan omitted Root.
        api = Mock()
        api.query.return_value = [{"name": name, "parameters": parameters}]
        specs = [SimpleNamespace(artifact=name, env={"All": "Y", "CalculateHashes": "Y"})]
        self.assertIn(name, validate_inventory(api, specs, recommended=[name]))
        with self.assertRaisesRegex(RuntimeError, "Root default"):
            validate_inventory(api, specs)
        parameters[-1]["default"] = ""
        api.query.return_value[0]["tools"] = [
            {"name": "AutorunsLinux_" + arch, "expected_hash": "b" * 64} for arch in ("amd64", "arm64")
        ]
        self.assertFalse(validate_inventory(api, specs))

    def test_bulk_selection_does_not_opt_in_to_sensitive_deep_sources(self):
        result = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(), inventory_sha256="abc",
            mode="deep", target_mode="live", focuses=["authentication", "execution"],
            include_optional=["all"],
            inputs={"date_after": "2026-09-10T12:00:00Z", "date_before": "2026-09-10T13:00:00Z"},
        )
        self.assertEqual(result["status"], "ready")
        self.assertFalse({"private_keys", "yara_process"} & set(result["included_optional_capabilities"]))
        self.assertIn("live_process", result["included_optional_capabilities"])

    def test_cron_uploads_require_explicit_scope_in_tracked_plans(self):
        for mode, focus in (("triage", []), ("standard", []), ("deep", ["persistence"])):
            for target in ("live", "mapped-disk"):
                with self.subTest(mode=mode, target=target):
                    options = dict(
                        mode=mode, target_mode=target, focuses=focus,
                        inventory_rows=self.inventory_rows(), inventory_sha256="abc",
                    )
                    result = linux_host_profile.build_plan(**options)
                    self.assertEqual(result["status"], "ready")
                    self.assertIn("raw cron files", " ".join(result["selection_notes"]))
                    self.assertNotIn("cron", {item["capability"] for item in result["selected"]})
                    explicit = linux_host_profile.build_plan(**options, include_optional=["cron"])
                    if target == "mapped-disk":
                        self.assertEqual(explicit["status"], "incomplete")
                        self.assertIn("cron", explicit["not_applicable"])
                        self.assertNotIn("cron", {item["capability"] for item in explicit["selected"]})
                        continue
                    cron = next(item for item in explicit["selected"] if item["capability"] == "cron")
                    self.assertTrue(cron["required"])
        bulk = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(), inventory_sha256="abc", mode="triage",
            target_mode="live", include_optional=["all"],
        )
        self.assertNotIn("cron", {item["capability"] for item in bulk["selected"]})

    def test_validated_plan_rebuilds_selection_and_checks_binding_and_inventory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            folder = Path(tmpdir)
            inventory = folder / "artifact_definitions_inventory.json"
            inventory.write_text(json.dumps(self.inventory_rows()))
            summary = folder / "artifact_definitions_inventory_summary.json"
            binding = {"org_id": "root", "api_client_fingerprint": "sha256:" + "a" * 64}
            summary.write_text(json.dumps({"org_id": "root", "cache_identity": binding}))
            output = folder / "triage.json"
            with contextlib.redirect_stdout(io.StringIO()):
                code = linux_host_profile.main([
                    "--inventory", str(inventory), "--id", "IR1234", "--client-id", "C.1234",
                    "--target-mode", "live", "--mode", "triage", "--output", str(output),
                    "--include-optional", "live_network",
                ])
            self.assertEqual(code, 0)
            original = output.read_text()
            load = linux_host_profile.load_validated_plan
            scope = {"investigation_id": "IR1234", "client_id": "C.1234"}
            plan = load(output, **scope)
            self.assertEqual(plan, json.loads(original))
            self.assertEqual(plan["inventory_binding"], binding)
            for mismatch in ({"client_id": "C.5678"}, {"investigation_id": "IR5678"}):
                with self.assertRaisesRegex(RuntimeError, "same exact"):
                    load(output, **(scope | mismatch))

            # Even recomputing the digest cannot introduce a parameter outside the installed policy.
            autoruns = next(item for item in plan["selected"] if item["capability"] == "autoruns")
            autoruns["env"]["Root"] = "/mnt/evidence"
            output.write_text(json.dumps(plan))
            with self.assertRaisesRegex(RuntimeError, "hash mismatch"):
                load(output, **scope)
            del plan["plan_file"], plan["plan_sha256"]
            plan["plan_sha256"] = sha256_json(plan)
            output.write_text(json.dumps(plan))
            with self.assertRaisesRegex(RuntimeError, "differs"):
                load(output, **scope)

            output.write_text(original)
            summary.unlink()
            with self.assertRaisesRegex(RuntimeError, "differs"):
                load(output, **scope)
            summary.write_text(json.dumps({"org_id": "root", "cache_identity": binding}))
            inventory.write_text(json.dumps(self.inventory_rows(omit={"Linux.Sys.Users"})))
            with self.assertRaisesRegex(RuntimeError, "differs"):
                load(output, **scope)

    def test_legacy_or_blocked_plans_cannot_be_submitted_as_a_group(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            inventory = Path(tmpdir) / "inventory.json"
            output = Path(tmpdir) / "plan.json"
            for extra, omit, reason in (
                ([], set(), "target-mode"),
                (["--target-mode", "live"], {"Linux.Sys.Users"}, "incomplete"),
            ):
                inventory.write_text(json.dumps(self.inventory_rows(omit=omit)))
                with contextlib.redirect_stdout(io.StringIO()):
                    linux_host_profile.main([
                        "--inventory", str(inventory), "--id", "IR1234",
                        "--client-id", "C.1234", "--mode", "triage", "--output", str(output), *extra,
                    ])
                with self.assertRaisesRegex(RuntimeError, reason):
                    linux_host_profile.load_validated_plan(
                        output, investigation_id="IR1234", client_id="C.1234",
                    )

    def test_missing_required_inventory_capability_fails_closed(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(omit={"Linux.Sys.Crontab"}),
            inventory_sha256="abc123",
            mode="triage",
            contract=self.contract,
        )

        self.assertEqual(plan["status"], "incomplete")
        self.assertTrue(
            any("cron: no validated candidate" in item for item in plan["blockers"])
        )

    def test_deep_mode_requires_focus(self):
        with self.assertRaisesRegex(RuntimeError, "requires at least one --focus"):
            linux_host_profile.build_plan(
                inventory_rows=self.inventory_rows(),
                inventory_sha256="abc123",
                mode="deep",
                contract=self.contract,
            )

    def test_timeline_requires_bounds_and_binds_supported_parameters(self):
        with self.assertRaisesRegex(RuntimeError, "requires --date-after"):
            linux_host_profile.build_plan(
                inventory_rows=self.inventory_rows(),
                inventory_sha256="abc123",
                mode="timeline",
                contract=self.contract,
            )

        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="timeline",
            include_optional=["file_timeline"],
            inputs={
                "date_after": "2026-08-01T10:00:00Z",
                "date_before": "2026-08-01T12:00:00Z",
                "path_glob": "/var/www/**",
            },
            contract=self.contract,
        )

        self.assertEqual(plan["status"], "ready")
        selected = {item["capability"]: item for item in plan["selected"]}
        self.assertEqual(
            selected["journal"]["env"],
            {
                "AlsoUpload": "N",
                "DateAfter": "2026-08-01T10:00:00Z",
                "DateBefore": "2026-08-01T12:00:00Z",
            },
        )
        self.assertEqual(
            selected["file_timeline"]["env"]["SearchFilesGlob"],
            "/var/www/**",
        )

    def test_unused_optional_input_fails_closed(self):
        with self.assertRaisesRegex(
            RuntimeError,
            "not used by the selected capabilities: path_glob",
        ):
            linux_host_profile.build_plan(
                inventory_rows=self.inventory_rows(),
                inventory_sha256="abc123",
                mode="timeline",
                inputs={
                    "date_after": "2026-08-01T10:00:00Z",
                    "date_before": "2026-08-01T12:00:00Z",
                    "path_glob": "/var/www/**",
                },
                contract=self.contract,
            )

    def test_web_server_focus_requires_bounded_inputs(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="deep",
            focuses=["web-server"],
            inputs={
                "server_role": "nginx-php",
                "application_context": "vhost=app.example app=wordpress",
                "document_root": "/var/www/html",
                "log_timezone": "UTC",
                "log_format": "nginx-combined-xff",
            },
            contract=self.contract,
        )
        self.assertEqual(plan["status"], "incomplete")
        self.assertTrue(any("web_logs: missing inputs" in x for x in plan["blockers"]))
        self.assertTrue(any("web_files: missing inputs" in x for x in plan["blockers"]))

        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="deep",
            focuses=["web-server"],
            inputs={
                "date_after": "2026-08-01T10:00:00Z",
                "date_before": "2026-08-01T12:00:00Z",
                "log_glob": "/var/log/nginx/*.log",
                "search_regex": "wp-login|xmlrpc|cmd=",
                "server_role": "nginx-php",
                "application_context": "vhost=app.example app=wordpress",
                "document_root": "/var/www/html",
                "log_timezone": "UTC",
                "log_format": "nginx-combined-xff",
                "estimated_log_bytes": "25000000",
                "max_log_bytes": "100000000",
                "web_root": "/var/www/html/**",
            },
            contract=self.contract,
        )
        self.assertEqual(plan["status"], "ready")
        selected = {item["capability"]: item for item in plan["selected"]}
        self.assertIn(
            "deterministically post-filter",
            selected["web_logs"]["limitations"],
        )
        self.assertEqual(
            selected["web_logs"]["analysis_inputs"]["date_after"],
            "2026-08-01T10:00:00Z",
        )
        self.assertEqual(
            selected["web_logs"]["analysis_inputs"]["estimated_log_bytes"],
            "25000000",
        )
        self.assertIn(
            "--analysis-input date_after=2026-08-01T10:00:00Z",
            selected["web_logs"]["ensure_command"],
        )
        self.assertEqual(
            selected["web_log_inventory"]["env"]["SearchFilesGlob"],
            "/var/log/nginx/*.log",
        )
        self.assertEqual(
            selected["web_files"]["env"]["Upload_File"],
            "N",
        )

    def test_unbounded_paths_and_searches_are_rejected(self):
        for inputs, message in (
            ({"path_glob": "/**"}, "bounded path"),
            ({"path_glob": "var/www/**"}, "bounded path"),
            ({"search_regex": ".*"}, "unbounded"),
            ({"search_regex": "GET"}, "low-selectivity"),
            ({"search_regex": "/"}, "low-selectivity"),
            ({"search_regex": "^POST$"}, "low-selectivity"),
            ({"search_regex": "(?i)post"}, "low-selectivity"),
            ({"search_regex": "200|404"}, "low-selectivity"),
        ):
            with self.subTest(inputs=inputs):
                with self.assertRaisesRegex(RuntimeError, message):
                    linux_host_profile.build_plan(
                        inventory_rows=self.inventory_rows(),
                        inventory_sha256="abc123",
                        mode="deep",
                        focuses=["filesystem"],
                        inputs=inputs,
                        contract=self.contract,
                    )

    def test_web_focus_requires_server_context(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="deep",
            focuses=["web-server"],
            inputs={
                "date_after": "2026-08-01T10:00:00Z",
                "date_before": "2026-08-01T12:00:00Z",
                "log_glob": "/var/log/nginx/*.log",
                "search_regex": "wp-login|xmlrpc|cmd=",
                "web_root": "/var/www/html/**",
                "estimated_log_bytes": "25000000",
                "max_log_bytes": "100000000",
            },
            contract=self.contract,
        )
        self.assertEqual(plan["status"], "incomplete")
        self.assertIn(
            "web-server: missing context inputs server_role, application_context, "
            "document_root, log_timezone, log_format",
            " ".join(plan["blockers"]),
        )

    def test_web_preflight_byte_limit_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "exceed"):
            linux_host_profile.build_plan(
                inventory_rows=self.inventory_rows(),
                inventory_sha256="abc123",
                mode="deep",
                focuses=["web-server"],
                inputs={
                    "date_after": "2026-08-01T10:00:00Z",
                    "date_before": "2026-08-01T12:00:00Z",
                    "log_glob": "/var/log/nginx/*.log",
                    "search_regex": "wp-login",
                    "web_root": "/var/www/html/**",
                    "server_role": "nginx-php",
                    "application_context": "vhost=app.example app=wordpress",
                    "document_root": "/var/www/html",
                    "log_timezone": "UTC",
                    "log_format": "nginx-combined-xff",
                    "estimated_log_bytes": "200",
                    "max_log_bytes": "100",
                },
                contract=self.contract,
            )

    def test_web_preflight_first_pass_withholds_loghunter(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(),
            inventory_sha256="abc123",
            mode="deep",
            focuses=["web-server"],
            inputs={
                "date_after": "2026-08-01T10:00:00Z",
                "date_before": "2026-08-01T12:00:00Z",
                "log_glob": "/var/log/nginx/*.log",
                "search_regex": "wp-login",
                "web_root": "/var/www/html/**",
                "server_role": "nginx-php",
                "application_context": "vhost=app.example app=wordpress",
                "document_root": "/var/www/html",
                "log_timezone": "UTC",
                "log_format": "nginx-combined-xff",
            },
            contract=self.contract,
        )
        selected = {item["capability"] for item in plan["selected"]}
        self.assertEqual(plan["status"], "incomplete")
        self.assertIn("web_log_inventory", selected)
        self.assertNotIn("web_logs", selected)
        self.assertTrue(
            any(
                "web_logs: missing inputs estimated_log_bytes, max_log_bytes"
                in blocker
                for blocker in plan["blockers"]
            )
        )

    def test_loghunter_reuse_identity_is_separate_from_analysis_bounds(self):
        base_inputs = {
            "log_glob": "/var/log/nginx/*.log",
            "search_regex": "wp-login",
            "web_root": "/var/www/html/**",
            "server_role": "nginx-php",
            "application_context": "vhost=app.example app=wordpress",
            "document_root": "/var/www/html",
            "log_timezone": "UTC",
            "log_format": "nginx-combined-xff",
            "estimated_log_bytes": "25000000",
            "max_log_bytes": "100000000",
        }
        plans = []
        for after, before in (
            ("2026-08-01T10:00:00Z", "2026-08-01T11:00:00Z"),
            ("2026-08-01T11:00:00Z", "2026-08-01T12:00:00Z"),
        ):
            plans.append(
                linux_host_profile.build_plan(
                    inventory_rows=self.inventory_rows(),
                    inventory_sha256="abc123",
                    mode="deep",
                    focuses=["web-server"],
                    inputs={
                        **base_inputs,
                        "date_after": after,
                        "date_before": before,
                    },
                    contract=self.contract,
                )
            )
        web_logs = [
            next(
                item
                for item in plan["selected"]
                if item["capability"] == "web_logs"
            )
            for plan in plans
        ]
        self.assertEqual(web_logs[0]["env"], web_logs[1]["env"])
        self.assertNotEqual(
            web_logs[0]["check_command"],
            web_logs[1]["check_command"],
        )
        self.assertNotEqual(
            web_logs[0]["analysis_inputs"],
            web_logs[1]["analysis_inputs"],
        )

    def test_server_context_rejects_placeholders(self):
        with self.assertRaisesRegex(RuntimeError, "placeholder"):
            linux_host_profile.build_plan(
                inventory_rows=self.inventory_rows(),
                inventory_sha256="abc123",
                mode="deep",
                focuses=["web-server"],
                inputs={
                    "server_role": "x",
                    "application_context": "x",
                    "document_root": "/var/www/html",
                    "log_timezone": "UTC",
                    "log_format": "x",
                },
                contract=self.contract,
            )

    def test_requested_optional_capability_is_enforced(self):
        plan = linux_host_profile.build_plan(
            inventory_rows=self.inventory_rows(omit={"Linux.Sys.Pslist"}),
            inventory_sha256="abc123",
            mode="triage",
            include_optional=["live_process"],
            contract=self.contract,
        )
        self.assertEqual(plan["status"], "incomplete")
        self.assertIn(
            "live_process: no validated candidate is available",
            plan["blockers"],
        )

    def test_time_bounds_require_timezone_and_order(self):
        for inputs, message in (
            (
                {
                    "date_after": "2026-08-01T10:00:00",
                    "date_before": "2026-08-01T12:00:00Z",
                },
                "explicit timezone",
            ),
            (
                {
                    "date_after": "2026-08-01T12:00:00Z",
                    "date_before": "2026-08-01T10:00:00Z",
                },
                "earlier than",
            ),
            (
                {
                    "date_after": "not-a-date",
                    "date_before": "2026-08-01T12:00:00Z",
                },
                "ISO-8601",
            ),
        ):
            with self.subTest(inputs=inputs):
                with self.assertRaisesRegex(RuntimeError, message):
                    linux_host_profile.build_plan(
                        inventory_rows=self.inventory_rows(),
                        inventory_sha256="abc123",
                        mode="timeline",
                        inputs=inputs,
                        contract=self.contract,
                    )

    def test_inventory_parameter_mismatch_blocks_required_capability(self):
        rows = self.inventory_rows()
        journal = next(
            item for item in rows if item["name"] == "Linux.Forensics.Journal"
        )
        journal["parameter_names"].remove("DateBefore")
        plan = linux_host_profile.build_plan(
            inventory_rows=rows,
            inventory_sha256="abc123",
            mode="timeline",
            inputs={
                "date_after": "2026-08-01T10:00:00Z",
                "date_before": "2026-08-01T12:00:00Z",
            },
            contract=self.contract,
        )
        self.assertEqual(plan["status"], "incomplete")
        self.assertTrue(
            any("lacks parameters DateBefore" in item for item in plan["blockers"])
        )
        self.assertTrue(
            any("journal: no validated candidate" in item for item in plan["blockers"])
        )

    def test_cli_returns_two_for_incomplete_inventory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "artifact_definitions_inventory.json"
            path.write_text(
                json.dumps(self.inventory_rows(omit={"Linux.Sys.Crontab"})),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = linux_host_profile.main(
                    [
                        "--inventory",
                        str(path),
                        "--mode",
                        "triage",
                    ]
                )
            payload = json.loads(stdout.getvalue())
            self.assertTrue(Path(payload["plan_file"]).is_file())
        self.assertEqual(result, 2)
        self.assertEqual(payload["status"], "incomplete")


if __name__ == "__main__":
    unittest.main()
