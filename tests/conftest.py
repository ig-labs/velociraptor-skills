"""Keep tests out of the developer's real home, case root and state logs."""
import os
import sys
from collections.abc import Mapping
from functools import wraps
from pathlib import Path

import pytest

# Resolved before HOME moves, so tests reuse one tokenizer download and the
# default native binary still runs the offline VQL tests.
TIKTOKEN_CACHE_DIR = os.environ.get("TIKTOKEN_CACHE_DIR") or str(
    Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "vraptor" / "tiktoken"
)
DEFAULT_VELO_BIN = Path.home() / "velociraptor/velociraptor"
if "VELO_BIN" not in os.environ and DEFAULT_VELO_BIN.is_file():
    os.environ["VELO_BIN"] = str(DEFAULT_VELO_BIN)


@pytest.fixture(autouse=True)
def isolated_home(tmp_path_factory, monkeypatch):
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local/state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    # Set rather than unset, so a repo .env CASE_ROOT cannot win.
    monkeypatch.setenv("CASE_ROOT", str(home / "cases"))
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", TIKTOKEN_CACHE_DIR)
    # Exercise the application default unless a test explicitly selects a contract.
    monkeypatch.delenv("AI_SKILLS_ANALYSIS_CONTRACT", raising=False)
    # Claude Code's 1M switch and machine managed settings change Claude budgets.
    monkeypatch.delenv("CLAUDE_CODE_DISABLE_1M_CONTEXT", raising=False)
    # A test run started inside Codex or Claude Code must not inherit that
    # harness; tests that need one select it explicitly.
    for name in ("CLAUDECODE", "CODEX_THREAD_ID", "AI_SKILLS_ANALYST_AGENT_HARNESS"):
        monkeypatch.delenv(name, raising=False)
    from vraptor.agent import sources

    monkeypatch.setattr(sources, "CLAUDE_MANAGED_SETTINGS_DIRS", {})
    monkeypatch.setattr(
        sources, "DEFAULT_CLAUDE_MANAGED_SETTINGS_DIR", home / "claude-managed"
    )
    return home


@pytest.fixture
def legacy_analysis(monkeypatch):
    """Opt in only for fixtures recorded with the original chunk response format."""
    from vraptor.analyze import triage_mode

    monkeypatch.setenv(triage_mode.ENV_KEY, triage_mode.LEGACY)


@pytest.fixture(autouse=True)
def require_analysis_request_routes(monkeypatch):
    """Check every application-created request, including those passed to fake runners."""
    from vraptor.agent.runtime import AgentRequest
    from vraptor.analyze.limits import ANALYSIS_ROUTES
    import vraptor

    package = Path(vraptor.__file__).resolve().parent
    init = AgentRequest.__init__
    invalid = set()

    @wraps(init)
    def check(request, *args, **kwargs):
        init(request, *args, **kwargs)
        routing = request.metadata.get("analysis_routing")
        if isinstance(routing, Mapping) and routing.get("route") in ANALYSIS_ROUTES:
            return
        # Low-level adapter tests intentionally construct malformed requests. Only
        # flag constructors in runtime code (including modules loaded by path).
        caller = sys._getframe(1)
        source = Path(caller.f_code.co_filename).resolve()
        if source.is_relative_to(package):
            invalid.add(f"{source.relative_to(package)}:{caller.f_lineno}")

    monkeypatch.setattr(AgentRequest, "__init__", check)
    yield
    assert not invalid, f"Missing or unknown analysis route at {sorted(invalid)}"
