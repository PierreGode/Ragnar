"""The console must read the end of the logs, not all of them (_tail_lines)."""
import os
import tracemalloc

import pytest

import webapp_modern as w


@pytest.mark.parametrize('body', [
    b'', b'one', b'one\n', b'\n', b'a\nb\nc\n', b'a\nb\nc', b'a\n\n\nb\n',
    b'\r\n'.join(b'line %d' % i for i in range(50)),
    b''.join(b'%d %s\n' % (i, b'x' * (i % 300)) for i in range(2000)),
    'caf\u00e9 \u26a1\n'.encode() * 3000, b'bad \xff\xfe byte\n' * 30,
])
@pytest.mark.parametrize('count', [1, 10, 20])
def test_same_lines_as_reading_it_all(tmp_path, body, count):
    p = tmp_path / 'x.log'
    p.write_bytes(body)
    with open(p, encoding='utf-8', errors='ignore') as fh:
        want = [line.strip() for line in fh.readlines()[-count:]]
    assert [line.strip() for line in w._tail_lines(p, count)] == want


def test_one_endless_line_is_bounded(tmp_path):
    p = tmp_path / 'x.log'
    p.write_bytes(b'x' * 3_000_000)
    assert len(w._tail_lines(p, 10, max_bytes=50_000)[0]) == 50_000


def test_api_logs_does_not_load_a_big_log(tmp_path, monkeypatch):
    (tmp_path / 'nmap.log').write_bytes(b'2026-12-26 10:00:00 - NMAP - INFO - old\n' * 500_000
                                        + b'2026-12-26 11:00:00 - NMAP - INFO - newest\n')
    (tmp_path / 'orchestrator.py.log').write_text('2026-12-26 10:30:00 - orchestrator.py - INFO - scan\n')
    monkeypatch.setattr(w.shared_data, 'logsdir', str(tmp_path))
    with w.app.test_request_context('/api/logs'):
        tracemalloc.start()
        try:
            logs = w.get_logs().get_json()['logs']
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert logs[-1].endswith('newest') and any('orchestrator.py' in l for l in logs)
    assert os.path.getsize(tmp_path / 'nmap.log') > 19_000_000 and peak < 3_000_000
