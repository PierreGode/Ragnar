#!/usr/bin/env python3
"""MTR Live: the engine's self-test, plus Ragnar's adapter and routes run against
the same simulated path. No network, no root, no mtr needed."""
import contextlib
import csv
import io
import os
import sys
import time

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PYDIR = os.path.join(_ROOT, 'python')
for _p in (_PYDIR, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import selftest_mtr_live as S  # noqa: E402
import network_diagnostics as nd  # noqa: E402


def test_engine_selftest_passes():
    S.PASS = S.FAIL = 0
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = S.main()
    assert rc == 0, buf.getvalue()
    assert S.PASS > 140, buf.getvalue()      # guard against a no-op run


@pytest.fixture(params=[4, 6])
def client(request, tmp_path, monkeypatch):
    from flask import Flask
    net = S.Net(str(tmp_path), request.param)
    monkeypatch.setenv('MTR_PACKET', net.helper)
    monkeypatch.setattr(nd, '_MTR_LIVE', None)
    app = Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()
    c.net = net
    yield c
    _, mgr = nd._mtr_live()
    for t in mgr.list():
        mgr.close(t['id'])


def _wait(client, tid, cond):
    for _ in range(300):
        d = client.get('/api/net/mtr/live?id=' + tid).get_json()
        if cond(d):
            return d
        time.sleep(0.03)
    raise AssertionError(d)


def test_routes_start_freeze_restart_export_close(client):
    d = client.post('/api/net/mtr/live/start', json={'target': client.net.dst}).get_json()
    assert d['success'], d
    tid = d['id']
    assert [t['id'] for t in client.get('/api/net/mtr/live').get_json()['traces']] == [tid]
    _wait(client, tid, lambda x: x['data']['cycles'] >= 2)

    def act(name):
        return client.post('/api/net/mtr/live/' + name, json={'id': tid}).get_json()
    assert act('freeze')['state'] in ('freezing', 'frozen')
    frozen = _wait(client, tid, lambda x: x['state'] == 'frozen')
    assert [h['host'] for h in frozen['data']['hops']] == client.net.a[:3] + [client.net.dst]
    assert act('resume')['state'] == 'running'
    assert act('restart')['data']['cycles'] == 0
    assert client.get(f'/api/net/mtr/live?id={tid}&snap=1').get_json()['data'] == frozen['data']

    r = client.get(f'/api/net/mtr/live/csv?id={tid}&snap=1')
    assert r.mimetype == 'text/csv' and 'attachment' in r.headers['Content-Disposition']
    rows = list(csv.DictReader(io.StringIO(r.get_data(as_text=True))))
    assert [x['host'] for x in rows] == [h['host'] for h in frozen['data']['hops']]
    allrows = client.get(f'/api/net/mtr/live/csv?id={tid}&snap=all').get_data(as_text=True)
    assert 'snapshot 1' in allrows

    assert act('close')['success']
    assert client.get('/api/net/mtr/live?id=' + tid).get_json()['success'] is False
    assert client.get(f'/api/net/mtr/live/csv?id={tid}').status_code == 404


def test_bad_input_is_refused(client):
    def start(**kw):
        return client.post('/api/net/mtr/live/start', json=kw).get_json()
    for bad in ('', '-f/etc/passwd', 'a b', '1.1.1.1\n9 send-probe', None):
        assert start(target=bad) == {'success': False, 'error': 'Invalid target'}
    assert 'not a local address' in start(target=client.net.dst, source='192.0.2.77')['error']
    assert 'Protocol' in start(target=client.net.dst, protocol='icmp ttl 1')['error']
    assert client.post('/api/net/mtr/live/bogus', json={}).status_code == 404
    assert client.post('/api/net/mtr/live/freeze', json={'id': 'nope'}).get_json()['success'] is False


def test_missing_mtr_offers_the_install(client, monkeypatch):
    monkeypatch.delenv('MTR_PACKET')
    import mtr_live
    monkeypatch.setattr(mtr_live.shutil, 'which', lambda *a, **k: None)
    d = client.post('/api/net/mtr/live/start', json={'target': client.net.dst}).get_json()
    assert d['missing_tool'] == 'mtr'


@pytest.mark.parametrize('kw,want', [
    ({}, ['mtr', '-n', '-r', '-c', '5', '-j', 'h']),
    ({'family': 6}, ['mtr', '-n', '-r', '-c', '5', '-6', '-j', 'h']),
    ({'protocol': 'udp', 'family': 4}, ['mtr', '-n', '-r', '-c', '5', '-4', '-u', '-j', 'h']),
    ({'protocol': 'tcp'}, ['mtr', '-n', '-r', '-c', '5', '-T', '-P', '443', '-j', 'h']),
    ({'source': '2001:db8::5'}, ['mtr', '-n', '-r', '-c', '5', '-a', '2001:db8::5', '-6', '-j', 'h']),
    ({'source': '192.0.2.5'}, ['mtr', '-n', '-r', '-c', '5', '-a', '192.0.2.5', '-4', '-j', 'h']),
])
def test_one_shot_command(monkeypatch, kw, want):
    seen = []
    monkeypatch.setattr(nd, '_run', lambda cmd, timeout=0: seen.append(cmd) or {
        'rc': 0, 'out': '{"report": {"hubs": []}}', 'err': ''})
    monkeypatch.setattr(nd, '_local_addrs', lambda: {'2001:db8::5', '192.0.2.5'})
    assert nd.do_mtr('h', **kw)['success']
    assert seen[-1] == want


def test_readme_matches_the_code(capsys):
    import re
    import mtr_live as M
    with open(os.path.join(_ROOT, 'docs', 'mtr-live.md'), encoding='utf-8') as f:
        doc = f.read()

    def section(title):
        return doc.split('\n## ' + title + '\n', 1)[1].split('\n## ', 1)[0]

    def first_cells(text):
        rows = [ln.split('|')[1] for ln in text.splitlines() if ln.startswith('| `')]
        return [c for r in rows for c in re.findall(r'`([^`]+)`', r)]
    assert tuple(first_cells(section('CSV columns'))) == M.CSV_COLUMNS

    with pytest.raises(SystemExit):
        M.main(['--help'])
    real = set(re.findall(r'(?<![\w-])--?[A-Za-z0-9][\w-]*', capsys.readouterr().out)) - {'-h', '--help'}
    assert {c for c in first_cells(section('In a terminal')) if c.startswith('-')} == real

    limits = section('Limits')
    for text in ('Up to %d traces' % M.MAX_SESSIONS, 'last %d snapshots' % M.MAX_SNAPSHOTS,
                 'after %d hours' % (M.AUTO_FREEZE_S // 3600), 'Up to %d hops' % M.MAX_HOPS):
        assert text in limits, text
    assert 'last %d probes' % M.RECENT in section('Reading the table')
    for path in re.findall(r'`((?:python|tests|lab)/[\w.]+)`', doc):
        assert os.path.exists(os.path.join(_ROOT, path)), path
    with open(os.path.join(_ROOT, 'network_diagnostics.py'), encoding='utf-8') as f:
        src = f.read()
    for action in ('start', 'freeze', 'resume', 'restart', 'close'):
        assert action in section('API') and "'%s'" % action in src
