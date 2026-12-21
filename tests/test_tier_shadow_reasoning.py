"""Run the operator's shadow reviewer against a loopback Responses endpoint."""
import json
import stat
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
from types import SimpleNamespace

import pytest

from test_tier_shadow import SCRIPT, packet, write_jsonl
from vraptor.common.hashing import sha256_json


@pytest.fixture
def reviewer(tmp_path, monkeypatch):
    pytest.importorskip('openai', reason='Loopback provider integration uses the optional OpenAI SDK')
    requests = []
    replies = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            prompt = ''.join(part['text'] for message in body['input'] for part in message['content'])
            requests.append((self.path, body['model'], prompt, body['max_output_tokens']))
            matching = [response for marker, response in replies.items() if marker in prompt]
            answer = matching[0] if len(matching) == 1 else 'UNEXPECTED REQUEST'
            if callable(answer):
                answer = answer()
            response = {
                'id': 'resp_fixture', 'status': 'completed', 'object': 'response',
                'output': [{'type': 'message', 'id': 'msg_fixture', 'role': 'assistant',
                            'content': [{'type': 'output_text', 'text': answer, 'annotations': []}]}],
                'usage': {'input_tokens': 20, 'output_tokens': 10, 'total_tokens': 30},
            }
            if body.get('stream'):
                data = 'data: ' + json.dumps({'type': 'response.completed', 'response': response}) + '\n\n'
                content_type = 'text/event-stream'
            else:
                data = json.dumps(response)
                content_type = 'application/json'
            wire = data.encode()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(wire)))
            self.end_headers()
            try:
                self.wfile.write(wire)
            except (BrokenPipeError, ConnectionResetError):
                pass  # The interrupted-process test closes the connection.

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f'http://127.0.0.1:{server.server_port}/v1'
    config = tmp_path / 'profiles.toml'
    config.write_text(
        'schema_version = 2\n[selection]\ndefault_profile = "fast"\n'
        f'[profiles.fast]\nprovider = "openai"\ntransport = "api"\nbase_url = "{endpoint}"\n'
        'model = "fixture-triage"\napi_key_env = "UNAVAILABLE_SHADOW_TRIAGE_KEY"\n'
        f'[profiles.review]\nprovider = "openai"\ntransport = "api"\nbase_url = "{endpoint}"\n'
        'model = "fixture-reasoning"\napi_key_env = "FIXTURE_SHADOW_KEY"\n[routing]\nreasoning = "review"\n'
    )
    monkeypatch.setenv('FIXTURE_SHADOW_KEY', 'fixture-only')
    monkeypatch.delenv('UNAVAILABLE_SHADOW_TRIAGE_KEY', raising=False)
    monkeypatch.setenv('AI_SKILLS_ANALYST_AGENT_VALIDATION_CORRECTION_ATTEMPTS', '0')
    monkeypatch.setenv('NO_PROXY', '127.0.0.1')
    try:
        yield requests, replies, config
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def batch(capability, marker):
    record = packet(capability, marker)
    record['question'] = f'Investigate synthetic indicator {marker}.'
    record['rows'][0]['evidence'] = {'Full': {'fixture': [f'evidence-{marker}', 12]}, 'preserve': True}
    record['rows_sha256'] = sha256_json(record['rows'])
    return record


def arguments(tmp_path, mode, *, profile='review', extra=(), destination='review.jsonl'):
    args = [sys.executable, str(SCRIPT), str(tmp_path / 'batches.jsonl'), '--seed', 'fixed',
            '--review-profile', profile, '--percent', '100', mode, str(tmp_path / destination), *extra]
    if mode == '--run-reviews':
        args.extend(['--ai-config-file', str(tmp_path / 'profiles.toml')])
    return args


def invoke(tmp_path, mode, **kwargs):
    return subprocess.run(arguments(tmp_path, mode, **kwargs), cwd=tmp_path,
                          capture_output=True, text=True, timeout=35, check=False)


def score(tmp_path):
    result = invoke(tmp_path, '--reviews')
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_only_eligible_questions_and_whole_rows_go_to_selected_reasoner(tmp_path, reviewer):
    requests, replies, _ = reviewer
    clean = batch('generic-flow', 'selected-flow')
    clean['source']['assessment'] = 'hidden-prior-verdict'
    clean['rows'][0]['expected_finding'] = 'hidden-holdout-label'
    clean['rows_sha256'] = sha256_json(clean['rows'])
    golden = batch('autoruns-hunt', 'selected-hunt')
    flagged = batch('generic-hunt', 'excluded-flagged')
    flagged['response'] = 'SUSPICIOUS\tS0001-R1\tPreviously reviewed.\nEND'
    failed = batch('detectraptor-flow', 'excluded-failed')
    failed['status'] = 'failed'
    del failed['response']
    write_jsonl(tmp_path / 'batches.jsonl', [clean, golden, flagged, failed])
    replies.update({clean['question']: 'CLEAR\tS0001-R1\nSUSPICIOUS\tS0001-R2\tReview the synthetic match.\nEND',
                    golden['question']: 'POTENTIAL_GOLDEN\t25\tBaseline candidate.\nCLEAR\t19\nEND'})
    result = invoke(tmp_path, '--run-reviews')
    assert result.returncode == 0, result.stderr
    assert len(requests) == 2
    for path, model, prompt, output_limit in requests:
        assert output_limit == 4096
        assert path == '/v1/responses' and model == 'fixture-reasoning'
        assert 'excluded-' not in prompt and 'hidden-' not in prompt
        assert 'H.fixture' in prompt or ('C.fixture' in prompt and 'F.fixture' in prompt)
        matches = [b for b in (clean, golden) if b['question'] in prompt]
        assert len(matches) == 1
        assert f"evidence-{matches[0]['chunk_id']}" in prompt
        assert 'private-original-evidence' in prompt
    report = score(tmp_path)
    assert report['totals']['reviewed'] == 2 and report['totals']['missed_refs'] == 1
    assert report['totals']['golden_refs'] == 1
    receipt = tmp_path / 'review.jsonl'
    saved = receipt.read_bytes()
    assert stat.S_IMODE(receipt.stat().st_mode) & 0o077 == 0
    outcomes = [json.loads(line) for line in saved.splitlines()]
    assert all(r['max_output_tokens_sent'] for r in outcomes)
    assert {tuple(sorted(r['reviewed_refs'])) for r in outcomes} == {('19', '25'), ('S0001-R1', 'S0001-R2')}
    assert b'fixture-only' not in saved and b'private-original-evidence' not in saved
    resumed = invoke(tmp_path, '--run-reviews')
    assert resumed.returncode == 0, resumed.stderr
    assert len(requests) == 2 and receipt.read_bytes() == saved


def test_partial_incomplete_coverage_requires_explicit_retry(tmp_path, reviewer):
    requests, replies, _ = reviewer
    clean = batch('generic-flow', 'done')
    incomplete = batch('detectraptor-hunt', 'incomplete')
    write_jsonl(tmp_path / 'batches.jsonl', [clean, incomplete])
    replies.update({clean['question']: 'CLEAR\tS0001-R1\nCLEAR\tS0001-R2\nEND',
                    incomplete['question']: 'CLEAR\t19\nEND'})
    partial = invoke(tmp_path, '--run-reviews')
    assert partial.returncode == 1, partial.stderr
    first = score(tmp_path)['totals']
    assert first['reviewed_clean'] == 1 and first['review_failed'] == 1
    assert len(requests) == 2
    replies[incomplete['question']] = 'CLEAR\t25\nCLEAR\t19\nEND'
    invoke(tmp_path, '--run-reviews')
    assert len(requests) == 2
    retry = invoke(tmp_path, '--run-reviews', extra=('--retry-failed',))
    assert retry.returncode == 0, retry.stderr
    assert len(requests) == 3 and incomplete['question'] in requests[-1][2]
    final = score(tmp_path)['totals']
    assert final['reviewed_clean'] == 2 and final['review_failed'] == 0
    records = [json.loads(line) for line in (tmp_path / 'review.jsonl').read_text().splitlines()]
    retried, = [record for record in records if record['attempt'] == 2]
    assert retried['prior_attempts'][0]['failure'] == 'invalid_decisions'
    assert retried['prior_attempts'][0]['provider_attempts'] == 1


def test_refuse_wrong_profile_and_model_changed_under_same_name(tmp_path, reviewer):
    requests, replies, config = reviewer
    record = batch('generic-hunt', 'route-binding')
    write_jsonl(tmp_path / 'batches.jsonl', [record])
    replies[record['question']] = 'CLEAR\tS0001-R1\nCLEAR\tS0001-R2\nEND'
    mismatch = invoke(tmp_path, '--run-reviews', profile='fast')
    assert mismatch.returncode != 0 and not requests
    result = invoke(tmp_path, '--run-reviews')
    assert result.returncode == 0, result.stderr
    receipt = tmp_path / 'review.jsonl'
    original = receipt.read_bytes()
    config.write_text(config.read_text().replace('fixture-reasoning', 'another-model'))
    changed = invoke(tmp_path, '--run-reviews')
    assert changed.returncode != 0 and len(requests) == 1
    assert receipt.read_bytes() == original


def test_excess_rows_fail_before_any_request(tmp_path, reviewer, monkeypatch):
    requests, _, _ = reviewer
    monkeypatch.setenv('AI_SKILLS_MAX_ANALYSIS_ITEM_ROWS', '1')
    write_jsonl(tmp_path / 'batches.jsonl', [batch('generic-flow', 'oversized')])
    invoke(tmp_path, '--run-reviews')
    assert not requests
    assert score(tmp_path)['totals']['review_failed'] == 1


def test_changed_inventory_rejected_before_resuming(tmp_path, reviewer):
    requests, replies, _ = reviewer
    record = batch('generic-flow', 'original-question')
    batches = tmp_path / 'batches.jsonl'
    write_jsonl(batches, [record])
    replies[record['question']] = 'CLEAR\tS0001-R1\nCLEAR\tS0001-R2\nEND'
    first = invoke(tmp_path, '--run-reviews')
    assert first.returncode == 0, first.stderr
    receipt = tmp_path / 'review.jsonl'
    original = receipt.read_bytes()
    record['question'] = 'Another synthetic question.'
    write_jsonl(batches, [record])
    rejected = invoke(tmp_path, '--run-reviews')
    assert rejected.returncode != 0 and len(requests) == 1
    assert receipt.read_bytes() == original


def test_interrupted_writer_requires_explicit_retry_and_concurrent_writer_is_rejected(tmp_path, reviewer):
    requests, replies, _ = reviewer
    started, release = Event(), Event()

    def hold_response():
        started.set()
        release.wait(timeout=20)
        return 'CLEAR\t19\nCLEAR\t25\nEND'

    record = batch('autoruns-flow', 'paused-request')
    write_jsonl(tmp_path / 'batches.jsonl', [record])
    replies[record['question']] = hold_response
    with subprocess.Popen(arguments(tmp_path, '--run-reviews'), cwd=tmp_path) as child:
        try:
            assert started.wait(timeout=15), 'The HTTP provider was never called'
            receipt = tmp_path / 'review.jsonl'
            pending = json.loads(receipt.read_text())
            assert pending['status'] == 'failed' and pending['failure'] == 'interrupted'
            blocked = invoke(tmp_path, '--run-reviews')
            assert blocked.returncode != 0 and 'writing' in blocked.stderr
            assert len(requests) == 1
        finally:
            child.kill()
            child.wait(timeout=5)
            release.set()
    resumed = invoke(tmp_path, '--run-reviews')
    assert resumed.returncode == 1 and len(requests) == 1
    replies[record['question']] = 'CLEAR\t19\nCLEAR\t25\nEND'
    retry = invoke(tmp_path, '--run-reviews', extra=('--retry-failed',))
    assert retry.returncode == 0, retry.stderr
    completed = json.loads(receipt.read_text())
    assert completed['attempt'] == 2 and completed['status'] == 'reviewed' and len(requests) == 2


def test_empty_selection_and_input_collision_make_no_model_calls(tmp_path, reviewer):
    requests, _, config = reviewer
    batches = tmp_path / 'batches.jsonl'
    write_jsonl(batches, [batch('generic-flow', 'unsampled')])
    original = batches.read_bytes()
    rejected = invoke(tmp_path, '--run-reviews', destination=batches.name)
    assert rejected.returncode != 0 and batches.read_bytes() == original
    alias = tmp_path / 'batch-alias.jsonl'
    alias.symlink_to(batches)
    rejected = invoke(tmp_path, '--run-reviews', destination=alias.name)
    assert rejected.returncode != 0 and alias.is_symlink() and batches.read_bytes() == original

    config.unlink()
    zero = invoke(tmp_path, '--run-reviews', extra=('--limit', '0'))
    assert zero.returncode == 0, zero.stderr
    assert json.loads(zero.stdout)['selected'] == [] and not requests
    assert (tmp_path / 'review.jsonl').read_bytes() == b''


@pytest.mark.parametrize('answer', [
    'CLEAR\tR1\nCLEAR\tR1\nEND',
    'CLEAR\tR2\nCLEAR\tR3\nEND',
    'CLEAR\tR1\nPOTENTIAL_GOLDEN\tR2\tPublisher.\nEND',
    'CLEAR\tR1\nSUSPICIOUS\tR2\tPriority: high\nEND',
    'CLEAR\tR1\nCLEAR\tR2',
    'END',
])
def test_malformed_or_unattested_decisions_never_score_clean(answer, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    from tier_shadow_reasoning import sparse_response

    with pytest.raises(ValueError):
        sparse_response(answer, SimpleNamespace(refs=('R1', 'R2'), allow_golden=False))


def test_transport_without_wire_cap_is_never_called(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace

    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import tier_shadow_reasoning as shadow

    class UncappedRunner:
        closed = False

        def capabilities(self):
            return SimpleNamespace(request_output_token_limit=False)

        async def close(self):
            self.closed = True

    runner = UncappedRunner()
    spec = SimpleNamespace(route=SimpleNamespace(auth_mode='none'))
    budget = SimpleNamespace(runtime_limits=lambda: None)
    monkeypatch.setattr(shadow, 'resolve_reviewer', lambda args: (spec, budget, {}))
    monkeypatch.setattr(shadow, 'create_agent_runner', lambda *args, **kwargs: runner)
    source = tmp_path / 'source.jsonl'
    source.touch()
    args = SimpleNamespace(batches=source, run_reviews=tmp_path / 'receipts.jsonl', retry_failed=False)
    with pytest.raises(ValueError, match='cannot enforce'):
        asyncio.run(shadow.run_reviews(args, {'batch': object()}, 'sample', lambda *unused: {}, None, None))
    assert runner.closed and not args.run_reviews.exists()
