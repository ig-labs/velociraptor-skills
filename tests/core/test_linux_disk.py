"""Execution pin, dependency and parameter checks on mapped Linux flows."""
import json
from unittest.mock import Mock

import pytest

from vraptor.artifacts import linux, linux_disk
from vraptor.collect.requests import ArtifactSpec


USERS = "Linux.Sys.Users"
INTERACTIVE = "Linux.Users.InteractiveUsers"
FINDER = "Linux.Search.FileFinder"


def _spec(name, **env):
    return ArtifactSpec(name, name, env)


def _server(monkeypatch, *names):
    # Deliberately synthetic pins, so no deployed VQL or server state is required.
    rows = [{
        "name": name, "type": "client", "aliases": [], "is_alias": False, "impersonate": "",
        "required_permissions": [], "implied_permissions": [], "tools": [], "imports": [],
        "export": "", "precondition": "", "resources": {},
        "sources": [{"name": "Rows", "query": "SELECT * FROM scope()", "queries": [], "precondition": ""}],
        "parameters": [{"name": "File", "type": "str", "default": "/etc/passwd"}],
    } for name in names]
    for row in rows:
        monkeypatch.setitem(linux_disk._REVIEWED, row["name"], linux_disk.execution_sha256(row))
    api = Mock()
    api.query.return_value = rows
    return api, rows


def test_interactive_users_verifies_password_parser_and_rejects_changed_dependency(monkeypatch):
    api, rows = _server(monkeypatch, INTERACTIVE, USERS)
    rows[1]["parameters"][0]["description"] = "Changed help only"
    result = linux_disk.validate_definitions(api, [_spec(INTERACTIVE)])
    assert set(result) == {USERS, INTERACTIVE}
    query, env = api.query.call_args.args
    assert "SELECT * FROM artifact_definitions()" in query
    assert json.loads(env["Artifacts"]) == [USERS, INTERACTIVE]
    rows[1]["sources"][0]["query"] = "SELECT * FROM interfaces()"
    with pytest.raises(RuntimeError, match="Unreviewed.*Linux.Sys.Users"):
        linux_disk.validate_definitions(api, [_spec(INTERACTIVE)])


@pytest.mark.parametrize("field", [
    "sources", "precondition", "export", "tools", "imports", "parameters", "implied_permissions",
])
def test_rejects_changed_executable_fields(monkeypatch, field):
    api, rows = _server(monkeypatch, USERS)
    if field == "sources":
        rows[0][field][0]["queries"].append("SELECT * FROM info()")
    elif field == "parameters":
        rows[0][field][0]["default"] = "/proc"
    else:
        rows[0][field] = "unexpected"
    with pytest.raises(RuntimeError, match="Unreviewed"):
        linux_disk.validate_definitions(api, [_spec(USERS)])


def test_missing_or_duplicate_definition_cannot_establish_disk_safety(monkeypatch):
    api, rows = _server(monkeypatch, INTERACTIVE)
    with pytest.raises(RuntimeError, match="Missing.*Linux.Sys.Users"):
        linux_disk.validate_definitions(api, [_spec(INTERACTIVE)])
    rows.append(rows[0])
    with pytest.raises(RuntimeError, match="duplicate"):
        linux_disk.validate_definitions(api, [_spec(INTERACTIVE)])


@pytest.mark.parametrize("name", [
    "Linux.Sysinternals.Autoruns", "Linux.Users.RootUsers", "Generic.Client.Info",
    "Linux.Sys.Crontab", "Linux.Ssh.PrivateKeys",
])
def test_helper_and_sensitive_sources_rejected_before_api_access(name):
    api = Mock()
    with pytest.raises(RuntimeError, match="reviewed mapped-disk"):
        linux_disk.validate_definitions(api, [_spec(name)])
    api.query.assert_not_called()


def test_file_finder_preserves_distinct_scopes_and_rechecks_all_specs(monkeypatch):
    api, _ = _server(monkeypatch, FINDER)
    env = dict(SearchFilesGlob="/opt/example/**", Calculate_Hash="Y", Upload_File="N",
               MoreRecentThan="2026-08-01T00:00:00Z", ModifiedBefore="2026-08-02T00:00:00Z",
               LocalFilesystemOnly="Y", DoNotFollowSymlinks="Y", SearchFilesGlobTable="Glob\n")
    other = dict(env, SearchFilesGlob="/opt/other/**")
    assert set(linux_disk.validate_definitions(api, [_spec(FINDER, **env), _spec(FINDER, **other)])) == {FINDER}
    for changes in [
        {"Upload_File": "Y"}, {"ROOT": "/alternate"}, {"ACCESSOR": "auto"},
        {"SearchFilesGlobTable": "Glob\n/**"}, {"SearchFilesGlob": "/**"},
        {"SearchFilesGlob": "/var/../proc/**"}, {"DoNotFollowSymlinks": "N"},
        {"ModifiedBefore": env["MoreRecentThan"]},
    ]:
        with pytest.raises(RuntimeError, match="parameters"):
            linux_disk.validate_definitions(api, [_spec(FINDER, **env), _spec(FINDER, **(other | changes))])
    api.query.assert_called_once()


def test_pins_cover_only_eligible_capabilities_and_all_conditional_uploads_are_disabled():
    capabilities = linux.load_contract()["capabilities"].values()
    eligible = {candidate["artifact"] for cap in capabilities if not linux.mapped_exclusion(cap)
                for candidate in cap["candidates"]}
    assert set(linux_disk._REVIEWED) == eligible
    for name in ("Linux.Forensics.Journal", "Linux.Ssh.AuthorizedKeys"):
        with pytest.raises(RuntimeError, match="parameters"):
            linux_disk.validate_definitions(Mock(), [_spec(name, AlsoUpload="Y")])


def test_rechecks_each_file_scope_and_log_search_before_submission(monkeypatch):
    api, _ = _server(monkeypatch, "Linux.Sys.LogHunter")
    spec = _spec("Linux.Sys.LogHunter", TargetFiles="/var/log/web/*.log", SearchRegex=r"admin\.php")
    assert linux_disk.validate_definitions(api, [spec])
    spec.env.update(SearchRegex=".*")
    with pytest.raises(RuntimeError, match="parameters"):
        linux_disk.validate_definitions(api, [spec])
    with pytest.raises(RuntimeError, match="parameters"):
        linux_disk.validate_definitions(api, [
            _spec("Linux.Detection.AnomalousFiles", PathsToSearch="/opt/example/**,/**")
        ])
    api.query.assert_called_once()
