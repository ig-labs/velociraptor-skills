"""Verify shadow-capture boundaries at the same entry point as native commands."""

import asyncio
import json
from unittest.mock import Mock

import pytest

from vraptor.logging import operations


@pytest.fixture
def capture(monkeypatch, tmp_path):
    from vraptor.analyze import shadow_capture

    monkeypatch.setenv("AI_SKILLS_ANALYSIS_CONTRACT", "triage-assessment")
    monkeypatch.setenv("AI_SKILLS_SHADOW_CAPTURE_DIR", str(tmp_path / "shadow"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    start = Mock()
    monkeypatch.setattr(shadow_capture, "start_operation", start)
    assert operations.current_session() is None
    yield start
    assert operations.current_session() is None


@pytest.mark.parametrize("args,command", [
    (["collect", "analyze"], "collect.analyze"),
    (["hunt", "analyze"], "hunt.analyze"),
    (["analyze"], "analyze"),
])
def test_operation_retains_capture_with_log_persistence_disabled(capture, tmp_path, args, command):
    def dispatch(_):
        session = operations.current_session()
        capture.assert_called_once_with(session.operation_id, command, force=False)
        assert session.shadow_capture is capture.return_value
        assert not session.options.persist
        return 0

    assert operations.run_operation([*args, "--no-log-file"], dispatch) == 0
    capture.return_value.finish.assert_called_once_with(status="complete")
    assert not (tmp_path / "state").exists()


def test_nested_dispatch_borrows_capture_and_partial_seal(capture):
    def outer(_):
        session = operations.current_session()

        def inner(_):
            assert operations.current_session() is session
            operations.finalize_partial(exit_code=2)
            return 2

        return operations.run_operation(["analyze", "--no-log-file"], inner)

    assert operations.run_operation(["collect", "analyze", "--no-log-file"], outer) == 2
    assert capture.call_count == 1
    capture.return_value.finish.assert_called_once_with(status="partial")


@pytest.mark.parametrize("error,status", [
    (ValueError("analysis failed"), "failed"),
    (asyncio.CancelledError(), "interrupted"),
    (SystemExit(2), "failed"),
])
def test_interrupted_and_failed_operations_seal_once(capture, error, status):
    def dispatch(_):
        raise error

    with pytest.raises(type(error)):
        operations.run_operation(["hunt", "analyze", "--no-log-file"], dispatch)
    capture.return_value.finish.assert_called_once_with(status=status)


@pytest.mark.parametrize("while_starting", [True, False], ids=["start", "finish"])
def test_capture_error_unwinds_current_operation(capture, while_starting):
    from vraptor.analyze import shadow_capture

    failure = shadow_capture.CaptureError("capture unavailable")
    failed_method = capture if while_starting else capture.return_value.finish
    failed_method.side_effect = failure
    dispatch = Mock(return_value=0)
    with pytest.raises(shadow_capture.CaptureError, match="capture unavailable"):
        operations.run_operation(["collect", "analyze", "--no-log-file"], dispatch)
    assert dispatch.call_count == int(not while_starting)
    assert operations.current_session() is None

    failed_method.side_effect = None
    assert operations.run_operation(["collect", "analyze", "--no-log-file"], dispatch) == 0
    first, second = capture.call_args_list
    assert first.args[0] != second.args[0]


def test_later_analysis_contract_starts_one_capture_for_current_operation(capture, monkeypatch):
    from vraptor.analyze import triage_mode

    monkeypatch.delenv(triage_mode.ENV_KEY, raising=False)
    capture.side_effect = lambda *args, **kwargs: capture.return_value if triage_mode.enabled() else None

    with (
        triage_mode.resume(triage_mode.LEGACY),
        operations.OperationLogger("analyze", options=operations.LogOptions(persist=False)) as session,
    ):
        assert session.shadow_capture is None
        with triage_mode.resume(triage_mode.P2):
            assert session.shadow_capture_for_write(force=True) is capture.return_value
            assert session.shadow_capture_for_write(force=True) is capture.return_value
    assert [c.args for c in capture.call_args_list] == [(session.operation_id, "analyze")] * 2
    capture.return_value.finish.assert_called_once_with(status="complete")


def test_sealing_failure_marks_command_failed_in_native_usage_log(capture, tmp_path):
    from vraptor.analyze import shadow_capture

    capture.return_value.finish.side_effect = shadow_capture.CaptureError("seal rejected")
    with pytest.raises(shadow_capture.CaptureError, match="seal rejected"):
        operations.run_operation(["hunt", "analyze", "--log-file", str(tmp_path / "capture.log")], lambda _: 0)
    ledger = tmp_path / "capture-token-usage.jsonl"
    rows = [json.loads(line) for line in ledger.read_text().splitlines()]
    terminal, = (row for row in rows if row["event"] == "operation_summary")
    assert (terminal["status"], terminal["exit_code"]) == ("failed", 1)
