"""NDP scan: the engine's self-test, plus Ragnar's adapter and route. No root."""
import contextlib
import io
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, 'python'), _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ndp_scan as N  # noqa: E402
import network_diagnostics as nd  # noqa: E402
import selftest_ndp_scan as S  # noqa: E402


def test_engine_selftest_passes():
    S.PASS = S.FAIL = 0
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = S.main()
    assert rc == 0, buf.getvalue()
    assert S.PASS > 80, buf.getvalue()      # guard against a no-op run


@pytest.fixture
def client(monkeypatch):
    from flask import Flask
    monkeypatch.setattr(nd, '_arp_scan_last', {})
    app = Flask(__name__)
    nd.register_network_diagnostics(app)
    return app.test_client()


def _engine(monkeypatch, macs=()):
    calls = []

    def scan(iface, seeds=()):
        calls.append((iface, list(seeds)))
        return {'hosts': [{'ip': 'fe80::%x' % i, 'mac': m} for i, m in enumerate(macs, 1)],
                'count': len(macs), 'addresses': len(macs), 'interface': iface, 'notes': []}
    monkeypatch.setattr(N, 'scan', scan)
    return calls


def test_route_and_vendor(client, monkeypatch):
    calls = _engine(monkeypatch, ['a0:20:a6:00:00:01', '02:00:00:00:00:01'])
    d = client.get('/api/net/ndp-scan?interface=eth7').get_json()
    assert d['success'] and d['interface'] == 'eth7' and calls == [('eth7', [])]
    assert [h['vendor'] for h in d['hosts']][1] == '(Unknown: locally administered)'
    assert 'spressif' in d['hosts'][0]['vendor']


def test_bad_interface_never_reaches_the_engine(client, monkeypatch):
    calls = _engine(monkeypatch)
    assert client.get('/api/net/ndp-scan?interface=-x').status_code == 400
    assert client.get('/api/net/ndp-scan?interface=a;b').status_code == 400
    monkeypatch.setattr(nd, '_capture_iface', lambda i=None: None)
    assert client.get('/api/net/ndp-scan').get_json()['success'] is False
    assert calls == []


def test_engine_error_is_shown(client):
    d = client.get('/api/net/ndp-scan?interface=lo').get_json()
    assert d['success'] is False and 'not an Ethernet' in d['error'] and d['hosts'] == []


def test_arp_scan_unchanged_and_feeds_the_ndp_scan(client, monkeypatch):
    monkeypatch.setattr(nd, '_have', lambda b: True)
    monkeypatch.setattr(nd, '_run', lambda *a, **k: {'rc': 0, 'err': '', 'out':
                        'Interface: eth7\n192.0.2.9\t00:11:22:33:44:55\tAcme\n\n1 packets received\n'})
    d = client.get('/api/net/arp-scan?interface=eth7').get_json()
    assert d == {'success': True, 'count': 1, 'interface': 'eth7',
                 'hosts': [{'ip': '192.0.2.9', 'mac': '00:11:22:33:44:55', 'vendor': 'Acme'}]}
    calls = _engine(monkeypatch)
    client.get('/api/net/ndp-scan?interface=eth7')
    client.get('/api/net/ndp-scan?interface=eth8')
    when, seeds = nd._arp_scan_last['eth7']
    nd._arp_scan_last['eth7'] = (when - nd._ARP_SCAN_SEED_AGE - 1, seeds)
    client.get('/api/net/ndp-scan?interface=eth7')
    assert calls == [('eth7', [('192.0.2.9', '00:11:22:33:44:55')]), ('eth8', []), ('eth7', [])]
