#!/usr/bin/env python3
"""Speed test server list: caching, refusals, the saved pick, and what the test runs."""
import json
import os
import sys
import types
import urllib.error

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, 'python')]
import network_diagnostics as nd  # noqa: E402
import speedtest_bind  # noqa: E402
import speedtest_servers as ss  # noqa: E402


def raw(i, km=1, **kw):
    return {'id': str(i), 'sponsor': f'ISP{i}', 'name': 'Stockholm', 'country': 'Sweden', 'cc': 'SE',
            'lat': '59.3', 'lon': '18.0', 'distance': km, 'host': f's{i}.example.net:8080',
            'url': f'http://old{i}.example.net:8080/speedtest/upload.php', **kw}


@pytest.fixture
def web(monkeypatch, tmp_path):
    monkeypatch.setattr(ss, 'CACHE', str(tmp_path / 'd' / 'servers.json'))
    w = types.SimpleNamespace(calls=[], answer=[raw(2, 9), raw(1, 3)])

    def urlopen(req, timeout=0):
        w.calls.append(req.full_url)
        if isinstance(w.answer, Exception):
            raise w.answer
        body = json.dumps(w.answer).encode()
        return _Resp(body)
    monkeypatch.setattr(ss.urllib.request, 'urlopen', urlopen)
    return w


class _Resp:
    def __init__(self, body):
        self.body = body

    def read(self, n=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_nearest_first_and_the_address_that_answers(web):
    got = ss.servers()['servers']
    assert [s['id'] for s in got] == ['1', '2']
    assert got[0]['url'] == 'http://s1.example.net:8080/speedtest/upload.php'   # not the redirecting one


def test_list_is_kept_and_asked_again_when_old(web):
    ss.servers(now=1000)
    ss.servers(now=1000 + ss.NEAR_TTL - 1)
    assert len(web.calls) == 1
    ss.servers(now=1000 + ss.NEAR_TTL + 1)
    assert len(web.calls) == 2


def test_search_is_encoded_and_cached_apart(web):
    ss.servers('Malmö & co', now=1)
    ss.servers(' malmö  &  CO ', now=2)
    assert len(web.calls) == 1 and 'search=malm%C3%B6+%26+co' in web.calls[0]


@pytest.mark.parametrize('code', [403, 429])
def test_refusal_is_respected_and_old_list_kept(web, code):
    ss.servers(now=1000)
    web.answer = urllib.error.HTTPError('u', code, 'no', {}, None)
    later = 1000 + ss.NEAR_TTL + 1
    r = ss.servers(now=later)
    assert r['stale'] and len(r['servers']) == 2 and 'refusing' in r['error']
    ss.servers('london', now=later + 60)
    assert len(web.calls) == 2                      # not asked while refused
    web.answer = [raw(3)]
    assert ss.servers('london', now=later + ss.BACKOFF + 1)['servers'][0]['id'] == '3'


def test_offline_and_junk(web):
    web.answer = OSError('down')
    assert ss.servers()['servers'] == [] and ss.servers()['error']
    web.answer = {'not': 'a list'}
    assert ss.servers('x')['error']
    web.answer = [raw(1, host='evil host/x'), raw('1;rm'), {}, None, raw(5)]
    assert [s['id'] for s in ss.servers('y')['servers']] == ['5']


def test_broken_cache_file(web):
    os.makedirs(os.path.dirname(ss.CACHE))
    open(ss.CACHE, 'w').write('{half')
    assert ss.choice() is None and len(ss.servers()['servers']) == 2


RESULT = {'download': 100e6, 'upload': 50e6, 'ping': 5.0, 'client': {'isp': 'X'},
          'server': {'id': '1', 'sponsor': 'ISP1', 'name': 'Stockholm', 'd': 3.0}}


@pytest.fixture
def run(web, monkeypatch):
    r = types.SimpleNamespace(calls=[], replies=[RESULT])
    monkeypatch.setattr(nd, '_speedtest_servers', lambda: ss)
    monkeypatch.setattr(nd, '_speedtest_client', lambda: ('python', '/usr/bin/speedtest-cli'))
    monkeypatch.setattr(nd, '_egress_iface', lambda i: 'wlan0')
    monkeypatch.setattr(nd, '_default_route_iface', lambda: 'wlan0')
    monkeypatch.setattr(nd, '_iface_addrs', lambda i: (['10.0.0.2/24'], []))
    monkeypatch.setattr(nd, '_have', lambda t: True)

    def fake(cmd, timeout=30, env=None):
        r.calls.append(cmd)
        out = r.replies.pop(0)
        return {'rc': 0, 'out': json.dumps(out), 'err': ''} if out else {'rc': 1, 'out': '', 'err': 'ERROR: boom'}
    monkeypatch.setattr(nd, '_run', fake)
    return r


def handed(cmd):
    return [s['id'] for s in json.loads(cmd[cmd.index('--ragnar-servers') + 1])]


def test_automatic_uses_the_nearest(run):
    r = nd.do_speedtest()
    assert r['success'] and r['server_km'] == 3 and not r['server_picked']
    assert handed(run.calls[-1]) == ['1', '2'] and ss.choice() is None


def test_pick_is_used_remembered_and_cleared(run):
    ss.servers()
    run.replies = [RESULT] * 3
    assert nd.do_speedtest(server='2')['server_picked']
    assert handed(run.calls[-1]) == ['2'] and ss.choice()['id'] == '2'
    nd.do_speedtest()                               # e-paper button, CYD: no server given
    assert handed(run.calls[-1]) == ['2']
    nd.do_speedtest(server='auto')
    assert handed(run.calls[-1]) == ['1', '2'] and ss.choice() is None


@pytest.mark.parametrize('reply', [None, dict(RESULT, ping=1800000.0)])
def test_failed_pick_is_an_error_not_another_server(run, reply):
    ss.servers()
    run.replies = [reply]
    r = nd.do_speedtest(server='2')
    assert not r['success'] and r['error'] and len(run.calls) == 1 and ss.choice() is None


def test_without_a_list_it_works_as_before(run, web):
    web.answer = OSError('down')
    assert nd.do_speedtest()['success']
    assert run.calls == [['/usr/bin/speedtest-cli', '--json']]


def test_nearest_failing_falls_back(run):
    run.replies = [None, RESULT]
    assert nd.do_speedtest()['success'] and run.calls[-1] == ['/usr/bin/speedtest-cli', '--json']


def test_unknown_server(run):
    assert 'Search for it again' in nd.do_speedtest(server='77')['error'] and not run.calls


def test_wrapper_replaces_the_list():
    class Speedtest:
        pass
    mod = types.SimpleNamespace(Speedtest=Speedtest)
    speedtest_bind.use_servers(mod, [ss.clean(raw(1, 3)), ss.clean(raw(2, 3))])
    got = Speedtest().get_servers([], exclude=[])
    assert [s['id'] for s in got[3.0]] == ['1', '2']


def test_routes(run):
    from flask import Flask
    app = Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()
    d = c.get('/api/net/speedtest/servers?q=stockholm').get_json()
    assert [s['id'] for s in d['servers']] == ['1', '2'] and d['choice'] is None
    assert c.post('/api/net/speedtest', json={'server': '1;ls'}).status_code == 400
    assert c.post('/api/net/speedtest', json={'server': '1'}).get_json()['success']
