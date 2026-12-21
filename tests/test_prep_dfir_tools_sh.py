import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_RELATIVE = Path("src/vraptor/resources/scripts/prep_dfir_tools.sh")
SOURCE_SCRIPT = REPO_ROOT / SCRIPT_RELATIVE
BASH = shutil.which("bash") or "/bin/bash"
DIRNAME = shutil.which("dirname")
MKDIR = shutil.which("mkdir")
CHMOD = shutil.which("chmod")


class PrepDfirToolsShellTest(unittest.TestCase):
    def make_temp_repo(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        repo_root = Path(temp_dir.name) / "ai-skills"
        script_path = repo_root / SCRIPT_RELATIVE
        script_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SOURCE_SCRIPT, script_path)
        return repo_root, script_path

    def make_fake_bin(self, repo_root: Path, uname_s: str = "Darwin", uname_m: str = "arm64"):
        if not DIRNAME or not MKDIR or not CHMOD:
            self.fail("dirname, mkdir, and chmod must be available for shell-wrapper tests")

        fake_bin = repo_root / "fake-bin"
        fake_bin.mkdir(parents=True, exist_ok=True)

        (fake_bin / "uname").write_text(
            textwrap.dedent(
                f"""\
                #!/bin/sh
                case "${{1:-}}" in
                  -m) printf '%s\\n' "{uname_m}" ;;
                  *) printf '%s\\n' "{uname_s}" ;;
                esac
                """
            ),
            encoding="utf-8",
        )
        os.chmod(fake_bin / "uname", 0o755)

        for name, target in {
            "dirname": DIRNAME,
            "mkdir": MKDIR,
            "chmod": CHMOD,
        }.items():
            os.symlink(target, fake_bin / name)

        return fake_bin

    def write_stub_python3(self, fake_bin: Path) -> None:
        (fake_bin / "python3").write_text(
            textwrap.dedent(
                f"""\
                #!/bin/sh
                if [ "$1" = "-m" ] && [ "$2" = "venv" ] && [ -n "${{3:-}}" ]; then
                  target="$3"
                  "{MKDIR}" -p "$target/bin"
                  {{
                    printf '%s\\n' '#!/bin/sh'
                    printf '%s\\n' 'printf "%s\\\\n" "$*" >> "${{PYTHON_STUB_LOG:?}}"'
                    printf '%s\\n' 'exit 0'
                  }} > "$target/bin/python"
                  "{CHMOD}" +x "$target/bin/python"
                  exit 0
                fi
                printf '%s\\n' "unexpected python3 args: $*" >> "${{PYTHON3_STUB_LOG:?}}"
                exit 1
                """
            ),
            encoding="utf-8",
        )
        os.chmod(fake_bin / "python3", 0o755)

    def run_script(self, script_path: Path, *args: str, env_overrides=None):
        env = dict(os.environ)
        for key in ("VELO_BIN", "AI_SKILLS_TOOLS_DATA_ROOT", "VELO_LOCAL_VERSION_TAG"):
            env.pop(key, None)
        repo_root = script_path.parents[len(SCRIPT_RELATIVE.parts) - 1]
        env["AI_SKILLS_REPO_ROOT"] = str(repo_root)
        env["HOME"] = str(repo_root.parent / "home")
        if env_overrides:
            env.update(env_overrides)
        return subprocess.run(
            [BASH, str(script_path), *args],
            text=True,
            capture_output=True,
            check=False,
            env=env,
        )

    def test_help_prints_usage_and_exits_zero(self):
        _, script_path = self.make_temp_repo()

        result = self.run_script(script_path, "-h")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertIn("Usage:", result.stdout)
        self.assertIn("./vraptor tools prep [OPTIONS]", result.stdout)
        self.assertIn("Prepare a specific component: venv | plaso | velociraptor | volatility | tsk | all", result.stdout)
        self.assertIn("--init-velociraptor-workspace", result.stdout)

    def test_unknown_tool_is_rejected_before_any_install_work(self):
        _, script_path = self.make_temp_repo()

        result = self.run_script(script_path, "-t", "bogus")

        self.assertEqual(result.returncode, 1)
        self.assertIn("Unknown tool 'bogus'", result.stderr)
        self.assertNotIn("Repo root detected as:", result.stdout)

    def test_venv_tool_fails_cleanly_when_python3_is_unavailable(self):
        repo_root, script_path = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo_root)

        result = self.run_script(
            script_path,
            "-t",
            "venv",
            env_overrides={"PATH": str(fake_bin)},
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("python3 not found - cannot create repo virtual environment", result.stdout)
        self.assertIn("Failed to prepare repo virtual environment", result.stderr)

    def test_venv_tool_creates_stub_venv_and_reports_success(self):
        repo_root, script_path = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo_root)
        self.write_stub_python3(fake_bin)
        python_stub_log = repo_root / "python-stub.log"
        python3_stub_log = repo_root / "python3-stub.log"

        result = self.run_script(
            script_path,
            "-t",
            "venv",
            env_overrides={
                "PATH": str(fake_bin),
                "PYTHON_STUB_LOG": str(python_stub_log),
                "PYTHON3_STUB_LOG": str(python3_stub_log),
            },
        )

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertIn(f"Creating repo virtual environment at: {repo_root / '.venv'}", result.stdout)
        self.assertIn(f"Repo virtual environment ready at: {repo_root / '.venv'}", result.stdout)
        self.assertIn(
            f"Done. Repo virtual environment is prepared at: {repo_root / '.venv'}",
            result.stdout,
        )
        self.assertTrue((repo_root / ".venv" / "bin" / "python").exists())
        self.assertEqual(
            python_stub_log.read_text(encoding="utf-8").strip(),
            "-m pip install --upgrade pip setuptools wheel",
        )
        self.assertFalse(python3_stub_log.exists())

    def test_venv_installs_only_checkout_requirements_from_the_checkout(self):
        repo_root, script_path = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo_root)
        self.write_stub_python3(fake_bin)
        os.symlink(shutil.which("grep"), fake_bin / "grep")
        log = repo_root / "venv-python.log"
        venv_python = repo_root / ".venv/bin/python"
        venv_python.parent.mkdir(parents=True)
        venv_python.write_text('#!/bin/sh\nprintf "%s|%s\\n" "$PWD" "$*" >> "$VENV_PYTHON_LOG"\n')
        venv_python.chmod(0o755)
        # A requirements file beside the packaged script is never a fallback:
        # resolving it from a public index would install an unclaimed name.
        (script_path.parent / "requirements.txt").write_text("vraptor[ai]==0.1.0\n")
        env = {
            "PATH": str(fake_bin),
            "VENV_PYTHON_LOG": str(log),
            "PYTHON3_STUB_LOG": str(repo_root / "python3-stub.log"),
        }

        result = self.run_script(script_path, "-t", "venv", env_overrides=env)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            [line.split("|", 1)[1] for line in log.read_text(encoding="utf-8").splitlines()],
            ["-m pip install --upgrade pip setuptools wheel"],
        )

        # A checkout's requirements install from the checkout so relative
        # editable paths resolve.
        requirements = repo_root / "requirements.txt"
        requirements.write_text("-e ./packages/vraptor\n")
        log.unlink()
        work_dir = repo_root / "elsewhere"
        work_dir.mkdir()
        result = subprocess.run(
            [BASH, str(script_path), "-t", "venv"], text=True, capture_output=True,
            check=False, cwd=work_dir,
            env={**os.environ, **env, "AI_SKILLS_REPO_ROOT": str(repo_root),
                 "HOME": str(repo_root.parent / "home")},
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            f"{repo_root}|-m pip install -r {requirements}",
            log.read_text(encoding="utf-8").splitlines(),
        )

    def write_stub_curl(self, fake_bin, assets=("velociraptor-v1.2.3-darwin-arm64",),
                        tag="v1.2.3", corrupt_archive=False, fail=None):
        """Stand in for curl: print a release document or write a download.

        The document lists one field per line, as the GitHub API prints it. A
        download whose URL ends in .gz is written gzip-compressed, the way
        Velociraptor publishes its executables from v0.77.3 on. Every
        requested URL is appended to curl.log beside the stub. fail="api"
        fails the release request and fail="download" fails the download
        after writing part of it, both with curl's HTTP error status.
        """
        release = {"tag_name": tag, "assets": [
            {"name": name, "browser_download_url": f"https://fixture.invalid/{tag}/{name}"}
            for name in assets
        ]}
        (fake_bin / "release.json").write_text(json.dumps(release, indent=2) + "\n")
        archive = ("printf 'this is not gzip\\n'" if corrupt_archive
                   else "printf '#!/bin/sh\\nexit 123\\n' | gzip -c")
        api = "exit 22" if fail == "api" else f'cat "{fake_bin}/release.json"'
        broken_download = "printf 'PARTIAL' > \"$output\"; exit 22" if fail == "download" else ":"
        curl = fake_bin / "curl"
        curl.write_text(f'''#!/bin/sh
output=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) shift; output="$1" ;;
        -*) ;;
        *) url="$1" ;;
    esac
    shift
done
printf '%s\\n' "$url" >> "{fake_bin}/curl.log"
if [ -z "$output" ]; then
    {api}
    exit 0
fi
{broken_download}
case "$url" in
    *.gz) {archive} > "$output" ;;
    *) printf '#!/bin/sh\\nexit 123\\n' > "$output" ;;
esac
''')
        curl.chmod(0o755)

    def write_stub_gzip_that_fails_to_unpack(self, fake_bin):
        """Test archives with the real gzip, but fail an unpack halfway."""
        real_gzip = shutil.which("gzip")
        gzip = fake_bin / "gzip"
        gzip.write_text(f'''#!/bin/sh
if [ "$1" = "-dc" ]; then
    printf '#!/bin/sh\\nPARTIAL\\n'
    echo "gzip: write error: No space left on device" >&2
    exit 1
fi
exec "{real_gzip}" "$@"
''')
        gzip.chmod(0o755)

    def requested_urls(self, fake_bin):
        log = fake_bin / "curl.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_custom_parent_with_spaces_installs_without_starting_a_workspace(self):
        repo_root, script_path = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo_root)
        self.write_stub_curl(fake_bin)
        parent = (repo_root / "custom home").resolve()
        result = self.run_script(
            script_path, "-t", "velociraptor", "-d", str(parent),
            env_overrides={
                "PATH": f"{fake_bin}{os.pathsep}{os.defpath}",
                "AI_SKILLS_TOOLS_DATA_ROOT": str(repo_root / "other-tools"),
                "VELO_BIN": str(repo_root / "configured/velo"),
                "VELO_LOCAL_VERSION_TAG": "v1.2.3",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        binary = parent / "velociraptor/velociraptor"
        self.assertTrue(os.access(binary, os.X_OK))
        self.assertIn(str(binary), result.stdout)
        self.assertEqual({p.name for p in binary.parent.iterdir()}, {"velociraptor"})
        self.assertFalse((repo_root / "dfir-case-tools").exists())
        self.assertFalse((repo_root / "other-tools").exists())
        self.assertFalse((repo_root / "configured").exists())

    def test_home_default_and_configured_executable_paths(self):
        for configured in (None, "~/custom tools/velo", "$HOME/custom tools/velo",
                           "${HOME}/custom tools/velo", "relative tools/velo", "velo"):
            with self.subTest(configured=configured):
                repo, script = self.make_temp_repo()
                fake_bin = self.make_fake_bin(repo)
                self.write_stub_curl(fake_bin)
                env = {"PATH": f"{fake_bin}{os.pathsep}{os.defpath}",
                       "AI_SKILLS_TOOLS_DATA_ROOT": str(repo / "other-tools")}
                home = repo.parent / "home"
                if configured is None:
                    expected = home / "velociraptor/velociraptor"
                elif configured == "velo":
                    env["VELO_BIN"] = configured
                    expected = fake_bin / configured
                    expected.write_text("#!/bin/sh\nexit 123\n")
                    expected.chmod(0o755)
                else:
                    env["VELO_BIN"] = configured
                    expected = (repo / configured if configured.startswith("relative")
                                else home / "custom tools/velo")
                result = self.run_script(script, "-t", "velociraptor", env_overrides=env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(os.access(expected, os.X_OK))
                if configured != "velo":
                    self.assertEqual(list(expected.parent.iterdir()), [expected])
                self.assertFalse((repo / "other-tools").exists())
                self.assertFalse((repo / ".venv").exists())

    def test_missing_configured_command_fails_before_download(self):
        repo, script = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo)
        self.write_stub_curl(fake_bin)
        result = self.run_script(script, "-t", "velociraptor", env_overrides={
            "PATH": f"{fake_bin}{os.pathsep}{os.defpath}",
            "VELO_BIN": "nonexistent-velociraptor-test-command",
        })
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("set workstation.binary", result.stderr)
        self.assertNotIn("Fetching", result.stdout)
        self.assertFalse((repo.parent / "home/velociraptor").exists())

    def install_velociraptor(self, assets, tag, uname_s="Linux", uname_m="x86_64",
                             installed=None, failing_unpack=False, **stub):
        """Run the Velociraptor install against a stub release.

        installed puts an executable with that text at the default destination
        first. The run gets its own TMPDIR, which must be empty afterwards.
        """
        repo, script = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo, uname_s=uname_s, uname_m=uname_m)
        self.write_stub_curl(fake_bin, assets=assets, tag=tag, **stub)
        if failing_unpack:
            self.write_stub_gzip_that_fails_to_unpack(fake_bin)
        binary = repo.parent / "home/velociraptor/velociraptor"
        if installed is not None:
            binary.parent.mkdir(parents=True)
            binary.write_text(installed)
            binary.chmod(0o755)
        temp = repo.parent / "tmp"
        temp.mkdir()
        result = self.run_script(script, "-t", "velociraptor", env_overrides={
            "PATH": f"{fake_bin}{os.pathsep}{os.defpath}",
            "VELO_LOCAL_VERSION_TAG": tag,
            "TMPDIR": str(temp),
        })
        self.assertEqual(list(temp.iterdir()), [], "temporary download files were left behind")
        return result, binary, fake_bin

    def test_gzip_only_release_is_unpacked_into_the_executable(self):
        # Asset names of the v0.77.4 release: every Linux and macOS executable
        # is published only as .gz, next to a .sig and the musl builds.
        assets = [f"velociraptor-v0.77.4-{name}" for name in (
            "darwin-amd64.gz", "darwin-amd64.sig", "darwin-arm64.gz", "darwin-arm64.sig",
            "linux-amd64-musl.gz", "linux-amd64-musl.sig",
            "linux-amd64-sumo-musl.gz", "linux-amd64-sumo-musl.sig",
            "linux-amd64.gz", "linux-amd64.sig", "linux-arm64.gz", "linux-arm64.sig",
            "windows-amd64.exe.gz", "windows-amd64.exe.sig", "windows-amd64.msi",
        )] + ["velociraptor-collector", "velociraptor-collector.sig"]
        for uname_s, uname_m, expected in (
            ("Linux", "x86_64", "linux-amd64.gz"),
            ("Linux", "aarch64", "linux-arm64.gz"),
            ("Darwin", "arm64", "darwin-arm64.gz"),
            ("Darwin", "x86_64", "darwin-amd64.gz"),
        ):
            with self.subTest(platform=f"{uname_s} {uname_m}"):
                result, binary, fake_bin = self.install_velociraptor(
                    assets, "v0.77.4", uname_s=uname_s, uname_m=uname_m)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                urls = self.requested_urls(fake_bin)
                # One release lookup, then the one matching download.
                self.assertEqual(len(urls), 2, urls)
                self.assertTrue(urls[0].endswith("/releases/tags/v0.77.4"), urls)
                self.assertEqual(
                    urls[1], f"https://fixture.invalid/v0.77.4/velociraptor-v0.77.4-{expected}")
                self.assertEqual(binary.read_text(), "#!/bin/sh\nexit 123\n")
                self.assertTrue(os.access(binary, os.X_OK))
                self.assertEqual(subprocess.run([str(binary)], check=False).returncode, 123)
                self.assertEqual(list(binary.parent.iterdir()), [binary])

    def test_uncompressed_release_is_installed_as_published(self):
        # Asset names of the v0.77.2 release: bare executables, with .gz
        # copies of the musl builds only.
        assets = [f"velociraptor-v0.77.2-{name}" for name in (
            "darwin-arm64", "darwin-arm64.sig", "linux-amd64", "linux-amd64-musl",
            "linux-amd64-musl.gz", "linux-amd64-musl.sig", "linux-amd64-sumo-musl",
            "linux-amd64-sumo-musl.gz", "linux-amd64.sig", "linux-arm64", "linux-arm64.sig",
        )]
        result, binary, fake_bin = self.install_velociraptor(assets, "v0.77.2")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.requested_urls(fake_bin)[1:],
            ["https://fixture.invalid/v0.77.2/velociraptor-v0.77.2-linux-amd64"])
        self.assertEqual(binary.read_text(), "#!/bin/sh\nexit 123\n")
        self.assertTrue(os.access(binary, os.X_OK))
        self.assertEqual(list(binary.parent.iterdir()), [binary])

    def test_uncompressed_executable_is_preferred_when_both_are_published(self):
        assets = ["velociraptor-v9.9.9-linux-amd64.gz", "velociraptor-v9.9.9-linux-amd64",
                  "velociraptor-v9.9.9-linux-amd64.sig"]
        for order in (assets, list(reversed(assets))):
            with self.subTest(order=order):
                result, binary, fake_bin = self.install_velociraptor(order, "v9.9.9")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    self.requested_urls(fake_bin)[1:],
                    ["https://fixture.invalid/v9.9.9/velociraptor-v9.9.9-linux-amd64"])

    def test_release_without_an_executable_for_this_platform_fails_clearly(self):
        assets = ["velociraptor-v9.9.9-windows-amd64.exe.gz", "velociraptor-v9.9.9-linux-amd64.sig",
                  "velociraptor-v9.9.9-linux-amd64-musl.gz"]
        result, binary, fake_bin = self.install_velociraptor(assets, "v9.9.9")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("has no Velociraptor download for Linux x86_64", result.stderr)
        self.assertEqual(len(self.requested_urls(fake_bin)), 1)
        self.assertFalse(binary.parent.exists())

    def test_failed_install_keeps_the_installed_executable(self):
        bare = ["velociraptor-v9.9.9-linux-amd64"]
        packed = ["velociraptor-v9.9.9-linux-amd64.gz"]
        url = "https://fixture.invalid/v9.9.9/velociraptor-v9.9.9-linux-amd64"
        for case, assets, options, message, requests in (
            ("release lookup", packed, {"fail": "api"},
             "Could not read Velociraptor release v9.9.9 from the GitHub API", 1),
            ("bare download", bare, {"fail": "download"},
             f"Could not download Velociraptor from: {url}", 2),
            ("gzip download", packed, {"fail": "download"},
             f"Could not download Velociraptor from: {url}.gz", 2),
            ("corrupt archive", packed, {"corrupt_archive": True},
             f"Velociraptor download is not a valid gzip archive: {url}.gz", 2),
            ("failed unpack", packed, {"failing_unpack": True},
             f"Could not unpack the Velociraptor download: {url}.gz", 2),
        ):
            with self.subTest(case=case):
                result, binary, fake_bin = self.install_velociraptor(
                    assets, "v9.9.9", installed="#!/bin/sh\nexit 7\n", **options)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(len(self.requested_urls(fake_bin)), requests)
                self.assertEqual(binary.read_text(), "#!/bin/sh\nexit 7\n")
                self.assertEqual(list(binary.parent.iterdir()), [binary])

    def test_update_writes_through_a_symlink_to_the_installed_file(self):
        # The new executable is copied over the installed file, as a direct
        # download was: the file keeps its inode and a symlink stays a symlink.
        repo, script = self.make_temp_repo()
        fake_bin = self.make_fake_bin(repo, uname_s="Linux", uname_m="x86_64")
        self.write_stub_curl(fake_bin, assets=["velociraptor-v9.9.9-linux-amd64.gz"], tag="v9.9.9")
        target = repo.parent / "opt/velociraptor-current"
        target.parent.mkdir(parents=True)
        target.write_text("#!/bin/sh\nexit 7\n")
        target.chmod(0o755)
        inode = target.stat().st_ino
        link = repo.parent / "home/velociraptor/velociraptor"
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
        result = self.run_script(script, "-t", "velociraptor", env_overrides={
            "PATH": f"{fake_bin}{os.pathsep}{os.defpath}", "VELO_LOCAL_VERSION_TAG": "v9.9.9"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), "#!/bin/sh\nexit 123\n")
        self.assertEqual(target.stat().st_ino, inode)
        self.assertEqual(sorted(p.name for p in target.parent.iterdir()), ["velociraptor-current"])

if __name__ == "__main__":
    unittest.main()
