import json

import pytest

from vraptor.hunt import command


@pytest.mark.parametrize(("payload", "expected"), [
    pytest.param({"status": "complete", "analyses": [{"status": "complete"}]}, 0, id="complete"),
    pytest.param({"status": "prepared", "analyses": []}, 0, id="prepared"),
    pytest.param({"analyses": [{"status": "complete"}, {"status": "partial"}]}, 2, id="one-partial-analysis"),
    pytest.param({"status": "failed"}, 2, id="failed"),
    pytest.param({"status": "complete_with_failures"}, 2, id="complete-with-failures"),
    pytest.param({"status": "provisional"}, 2, id="provisional"),
    pytest.param({"status": "incomplete"}, 2, id="incomplete"),
])
def test_hunt_analyze_exit_status_reports_unfinished_results(tmp_path, monkeypatch, capsys, payload, expected):
    monkeypatch.setattr(command, "validate_live_engagement", lambda _args: None)
    monkeypatch.setattr(command, "command_analyze", lambda _args: dict(payload))

    code = command.main(["analyze", "--id", "IR1", "--case-root", str(tmp_path), "--hunt-id", "H.1",
                         "--no-progress", "--format", "json"])

    printed = json.loads(capsys.readouterr().out)
    assert printed.get("status") == payload.get("status")
    assert code == expected
