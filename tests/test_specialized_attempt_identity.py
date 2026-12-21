"""Check that only the latest native provider attempt can bind a specialized decision."""
import asyncio
from dataclasses import replace
from types import SimpleNamespace

import pytest

from vraptor.agent.runtime import AgentResult
from vraptor.autoruns import ai_review


@pytest.mark.parametrize('mismatch', ['', 'task', 'status', 'request', 'no_attempt'])
def test_bind_only_the_exact_specialized_attempt(tmp_path, mismatch):
    observed = {'request_id': 'stale-response'}

    async def call(request, **kwargs):
        assert request.metadata['record_assessment_response'] is True
        result = AgentResult(task_id=request.task_id, status='succeeded', output='END', output_file='',
                             events_file='', manifest_file='', elapsed_seconds=0, request_id='resp-final',
                             attempt_count=2, attempt_usage=(
                                 {'status': 'failed', 'request_id': 'resp-first', 'observed_model': 'old-model'},
                                 {'status': 'succeeded', 'request_id': 'resp-final', 'observed_model': 'wire-model'},
                             ))
        if mismatch == 'task':
            return replace(result, task_id='another-task')
        if mismatch == 'status':
            return replace(result, attempt_usage=({'status': 'failed', 'observed_model': 'old-model'},))
        if mismatch == 'request':
            return replace(result, request_id='another-response')
        if mismatch == 'no_attempt':
            return replace(result, attempt_usage=())
        return result

    reply = asyncio.run(ai_review.run_agent_text_async(
        prompt='fixture', workdir=tmp_path, runner=SimpleNamespace(run=call),
        stage='autoruns-assessment', assessment_attempt=observed,
    ))
    assert reply == ('END', {})
    if not mismatch:
        assert (observed['request_id'], observed['model']) == ('resp-final', 'wire-model')
    elif mismatch == 'request':
        assert (observed['request_id'], observed['model']) == ('', '')
    else:
        assert observed == {}
