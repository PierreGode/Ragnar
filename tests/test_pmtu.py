#!/usr/bin/env python3
"""Path MTU card: do_pmtu() against a simulated path. No network, no root."""
import os
import socket
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import network_diagnostics as nd  # noqa: E402

ADDR = {4: '192.0.2.9', 6: '2001:db8::9'}
HEADERS = {4: 28, 6: 48}        # IP + ICMP, on the wire
FLOOR = {4: 576, 6: 1280}


@pytest.fixture(params=[4, 6])
def path(request, monkeypatch):
    """A path that passes packets up to p.mtu bytes; p.up False means a dead target."""
    class P:
        fam, mtu, up, df_ok = request.param, 1500, True, True
        cmds, sizes = [], []

    def run(cmd, timeout=0, env=None):
        P.cmds.append(cmd)
        ok = P.up
        if '-M' in cmd:
            size = int(cmd[cmd.index('-s') + 1]) + HEADERS[P.fam]
            P.sizes.append(size)
            ok = ok and P.df_ok and size <= P.mtu
        return {'rc': 0 if ok else 1, 'out': '', 'err': ''}
    monkeypatch.setattr(nd, '_run', run)
    monkeypatch.setattr(nd, '_have', lambda b: True)
    return P


def test_clean_1500(path):
    d = nd.do_pmtu(ADDR[path.fam])
    assert (d['pmtu'], d['reduced'], d['family'], d['reachable']) == (1500, False, path.fam, True)
    assert 'Full 1500' in d['note']


@pytest.mark.parametrize('mtu', [1499, 1492, 1480, 1400, 1281, 1280])
def test_reduced(path, mtu):
    path.mtu = mtu
    d = nd.do_pmtu(ADDR[path.fam])
    assert (d['pmtu'], d['reduced'], d['family']) == (mtu, True, path.fam)
    assert max(path.sizes) == 1500 and min(path.sizes) >= FLOOR[path.fam]


def test_floor(path):
    path.mtu = FLOOR[path.fam]
    assert nd.do_pmtu(ADDR[path.fam])['pmtu'] == FLOOR[path.fam]
    path.mtu -= 1
    d = nd.do_pmtu(ADDR[path.fam])
    assert (d['pmtu'], d['reachable'], d['family']) == (None, True, path.fam)


def test_unreachable_and_filtered(path):
    path.up = False
    d = nd.do_pmtu(ADDR[path.fam])
    assert (d['success'], d['pmtu'], d['reachable'], d['family']) == (True, None, False, path.fam)
    path.up, path.df_ok = True, False
    assert nd.do_pmtu(ADDR[path.fam])['reachable'] is True


def test_name_is_looked_up_once_and_pinned(path, monkeypatch):
    calls = []
    af = {4: socket.AF_INET, 6: socket.AF_INET6}

    def gai(host, *a, **k):
        calls.append(host)
        return [(af[f], socket.SOCK_DGRAM, 17, '', (ADDR[f], 0) if f == 4 else (ADDR[f], 0, 0, 0))
                for f in (path.fam, 10 - path.fam)]
    monkeypatch.setattr(nd.socket, 'getaddrinfo', gai)
    path.mtu = 1400
    d = nd.do_pmtu('h.example')
    assert (d['target'], d['family'], d['pmtu']) == ('h.example', path.fam, 1400)
    path.up = False                                     # the plain ping too
    nd.do_pmtu('h.example')
    assert calls == ['h.example'] * 2
    assert all(c[:2] == ['ping', f'-{path.fam}'] and c[-1] == ADDR[path.fam] for c in path.cmds)


def test_unknown_name(path, monkeypatch):
    def gai(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, 'x')
    monkeypatch.setattr(nd.socket, 'getaddrinfo', gai)
    assert nd.do_pmtu('nope.invalid') == {'success': False, 'error': 'Could not resolve nope.invalid'}
    assert not path.cmds
