#!/usr/bin/env python3
"""Mesh page ping and trace use the Diagnostics engines (webapp_modern._mesh_run_probe)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import network_diagnostics as nd  # noqa: E402

src = open(os.path.join(ROOT, 'webapp_modern.py'), encoding='utf-8').read()
ns = {}
exec(src[src.index('def _mesh_run_probe('):src.index("@app.route('/api/mesh/probe'")], ns)
probe = ns['_mesh_run_probe']


def test_ping_sends_exactly_four(monkeypatch):
    calls = []
    out = ('4 packets transmitted, 3 received, 25% packet loss, time 3003ms\n'
           'rtt min/avg/max/mdev = 0.100/0.200/0.300/0.050 ms\n')
    monkeypatch.setattr(nd, '_run', lambda cmd, timeout=30, env=None: calls.append(cmd) or
                        {'rc': 0, 'out': out, 'err': ''})
    r = probe('ping', 'fd7a::1')
    assert r['transmitted'] == 4 and r['loss_pct'] == 25 and r['rtt_avg'] == 0.2
    assert calls[0][calls[0].index('-c') + 1] == '4' and '-w' not in calls[0] and '-6' in calls[0]


def test_trace_keeps_the_old_keys(monkeypatch):
    host = {'ip': '100.64.0.2', 'name': 'peer', 'rtts': [3.0, 2.0], 'labels': [], 'error': None}
    t = {'hops': [{'hop': 1, 'hosts': [], 'rtts': [None] * 3},
                  {'hop': 2, 'hosts': [host], 'rtts': [3.0, None, 2.0]}]}
    seen = {}
    monkeypatch.setattr(nd, 'do_trace', lambda ip, **kw: seen.update(kw) or
                        {'success': True, 'traces': [t], 'output': 'text'})
    r = probe('trace', '100.64.0.2')
    assert r['hops'] == [{'hop': 1, 'ip': None, 'rtt_ms': None},
                         {'hop': 2, 'ip': '100.64.0.2', 'rtt_ms': 2.0}]
    assert r['hop_count'] == 1 and r['traces'] == [t] and r['raw'] == 'text' and seen['mtu']


def test_failures_and_text_only(monkeypatch):
    monkeypatch.setattr(nd, 'do_trace', lambda ip, **kw: {'success': False, 'error': 'no route'})
    assert probe('trace', '100.64.0.2')['error'] == 'no route'
    monkeypatch.setattr(nd, 'do_trace', lambda ip, **kw: {'success': True, 'output': ' 1  x'})
    assert probe('trace', '100.64.0.2')['raw'] == ' 1  x'
    monkeypatch.setattr(nd, 'do_trace', lambda ip, **kw: 1 / 0)
    assert 'ZeroDivisionError' in probe('trace', '100.64.0.2')['error']
