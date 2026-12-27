#!/usr/bin/env python3
"""Traceroute: the engine's self-test, plus Ragnar's adapter and route run against
the same simulated path. No network, no root."""
import contextlib
import io
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, 'python'), _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import selftest_trace_route as S  # noqa: E402
import trace_route as T  # noqa: E402
import network_diagnostics as nd  # noqa: E402


def test_engine_selftest_passes(monkeypatch):
    monkeypatch.setattr(T, 'ROUND_GAP', 0.02)
    monkeypatch.setattr(T, 'PATHS_GAP', 0.02)
    S.PASS = S.FAIL = 0
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = S.main()
    assert rc == 0, buf.getvalue()
    assert S.PASS > 180, buf.getvalue()      # guard against a no-op run


@pytest.fixture(params=[4, 6])
def post(request, monkeypatch):
    from flask import Flask
    S.Sim.net = S.Net(request.param)
    monkeypatch.setattr(T, 'Tracer', S.Sim)
    monkeypatch.setattr(T, 'lookup_names', lambda ips: {ip: 'r.example' for ip in ips})
    app = Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()

    def send(**body):
        body.setdefault('target', S.Sim.net.dst)
        return c.post('/api/net/traceroute', json=body)
    send.fam = request.param
    return send


def test_route(post):
    d = post().get_json()
    assert d['success'] and d['error'] is None
    t = d['traces'][0]
    assert t['family'] == post.fam and t['reached'] and len(t['hops']) == 4
    assert t['hops'][0]['hosts'][0]['name'] == 'r.example'
    assert d['output'].startswith('traceroute to ')       # older callers read this
    d = post(protocol='tcp', port='8443', mtu=True, paths=True, names=False, family=str(post.fam)).get_json()
    t = d['traces'][0]
    assert (t['protocol'], t['port'], t['paths'], t['mtu']['mtu']) == ('tcp', 8443, True, 1500)
    assert t['hops'][0]['hosts'][0]['name'] is None


def test_bad_input_is_refused(post):
    for bad in ('', '-f/etc/passwd', 'a b', 'x;id'):
        assert post(target=bad).status_code == 400
    assert post(protocol='sctp').status_code == 400
    assert post(interface='-x').status_code == 400
    assert post(interface='eth0; id').status_code == 400


def test_without_raw_sockets_uses_the_traceroute_binary(post, monkeypatch):
    def no(*a, **k):
        raise T.TraceError('needs root', no_raw=True)
    monkeypatch.setattr(T, 'Tracer', no)
    monkeypatch.setattr(nd, '_run', lambda cmd, timeout=0: {'rc': 0, 'out': ' '.join(cmd[:2]), 'err': ''})
    for family, out in (('', 'traceroute -n'), (str(post.fam), f'traceroute -{post.fam}'), ('both', 'traceroute -4\n\ntraceroute -6')):
        d = post(family=family).get_json()
        assert d == {'success': True, 'output': out, 'error': None}


def test_readme_matches_the_code(monkeypatch, capsys):
    import re
    with open(os.path.join(_ROOT, 'docs', 'traceroute.md'), encoding='utf-8') as fh:
        doc = fh.read()
    with pytest.raises(SystemExit):
        T.main(['--help'])
    usage = capsys.readouterr().out
    flag = r'(?<![\w-])(--?[a-zA-Z0-9][\w-]*)'
    options = doc.split('## Options')[1].split('**Exit codes')[0]
    assert set(re.findall('`' + flag, options)) == set(re.findall(flag, usage))

    def default(name):
        return re.search(r'`--%s` \| ([^|]+) \|' % name, options).group(1)
    assert default('max-hops') == str(T.MAX_HOPS) and default('queries') == str(T.QUERIES)
    assert float(default('timeout')) == T.TIMEOUT
    assert default('port') == 'UDP %(udp)d, TCP %(tcp)d' % T.DEFAULT_PORT
    assert f'{T.PATH_FLOWS} flows' in options and f'At most {T.WINDOW} probes' in doc

    for fam in (4, 6):
        S.Sim.net = S.Net(fam)
        monkeypatch.setattr(T, 'Tracer', S.Sim)
        t = T.trace(S.Sim.net.dst, fam, names=False, mtu=True)[0]
        table = doc.split('Each trace holds:')[1].split('Without raw sockets')[0]
        keys = set(re.findall(r'`(\w+)`', '\n'.join(r.split('|')[1] for r in table.split('\n') if r.startswith('| `'))))
        assert keys == set(t)
        assert '{%s}' % ', '.join(t['hops'][0]['hosts'][0]) in doc
        assert set(re.search(r'`mtu` only: `\{(.*?)\}', doc).group(1).split(', ')) == set(t['mtu'])
    for path in re.findall(r'`((?:python|web|lab|tests)/[\w/.]+)`', doc):
        assert os.path.exists(os.path.join(_ROOT, path)), path
