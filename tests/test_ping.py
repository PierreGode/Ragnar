#!/usr/bin/env python3
"""Ping: IPv4/IPv6 selection, link-local zones, probe count and failure wording.
ping itself is faked, so this needs no network."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import network_diagnostics as nd  # noqa: E402

OK = ('PING x (2001:db8::1) 56 data bytes\n'
      '64 bytes from 2001:db8::1: icmp_seq=1 ttl=64 time=0.5 ms\n\n--- x ping statistics ---\n'
      '4 packets transmitted, 3 received, 25% packet loss, time 3003ms\n'
      'rtt min/avg/max/mdev = 0.100/0.200/0.300/0.050 ms\n')


@pytest.fixture
def ping(monkeypatch):
    from flask import Flask
    calls = []
    reply = {'rc': 0, 'out': OK, 'err': ''}
    monkeypatch.setattr(nd, '_run', lambda cmd, timeout=30, env=None: calls.append(cmd) or dict(reply))
    app = Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()

    def post(**body):
        r = c.post('/api/net/ping', json=body)
        return r.status_code, r.get_json()
    post.calls, post.reply = calls, reply
    return post


@pytest.mark.parametrize('family,flag', [('', None), (None, None), ('4', '-4'), ('6', '-6'), (6, '-6'), ('x', None)])
def test_family_reaches_ping(ping, family, flag):
    code, d = ping(target='example.com', family=family)
    assert code == 200 and d['success']
    assert [a for a in ping.calls[0] if a in ('-4', '-6')] == ([flag] if flag else [])
    assert d['summary'] == {'transmitted': 4, 'received': 3, 'loss_pct': 25.0,
                            'rtt_min': 0.1, 'rtt_avg': 0.2, 'rtt_max': 0.3}


def test_count_is_not_a_deadline(ping):
    ping(target='192.0.2.1')
    cmd = ping.calls[0]
    assert cmd[cmd.index('-c') + 1] == '4' and '-w' not in cmd


@pytest.mark.parametrize('target,ok', [
    ('fe80::1%eth0', True), ('fe80::1%eth0.100', True), ('2001:db8::1', True), ('192.0.2.1', True),
    ('fe80::1%', False), ('fe80::1%-f', False), ('fe80::1%a;b', False), ('fe80::1%a%b', False),
    ('2001:db8::1%eth0', False), ('host%eth0', False), ('-f', False), ('', False)])
def test_target_validation(ping, target, ok):
    assert (ping(target=target)[0] == 200) is ok
    assert bool(ping.calls) is ok


def test_link_local_needs_an_interface(ping):
    d = ping(target='fe80::1')[1]
    assert not d['success'] and 'fe80::1%eth0' in d['error'] and not ping.calls


@pytest.mark.parametrize('err,target,family,want', [
    ('ping: h: Address family for hostname not supported', 'h', '6', 'h has no IPv6 address (AAAA record).'),
    ('ping: h: No address associated with hostname', 'h', '4', 'h has no IPv4 address (A record).'),
    ('ping: 192.0.2.1: Address family for hostname not supported', '192.0.2.1', '6',
     '192.0.2.1 is not an IPv6 address.'),
    ('ping: h: Name or service not known', 'h', '', 'Cannot resolve h: no such name.'),
    ('ping: h: Temporary failure in name resolution', 'h', '',
     'Cannot resolve h: the DNS server did not answer.'),
    ('ping: connect: Network is unreachable', '2001:db8::1', '',
     'This Ragnar has no IPv6 route to 2001:db8::1.')])
def test_failures_are_explained(ping, err, target, family, want):
    ping.reply.update(rc=2, out='', err=err)
    assert ping(target=target, family=family)[1]['output'] == f'{want}\n{err}'


def test_readme_matches_the_code(ping):
    """Every failure message and summary field in docs/ping.md is what the code produces."""
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'docs', 'ping.md'), encoding='utf-8') as f:
        doc = f.read()
    table = doc.split('| Message | Meaning |')[1].split('\n\n')[0]
    said = '\n'.join([
        nd._ping_hint('No address associated with hostname', 'h', 6),
        nd._ping_hint('Address family for hostname not supported', '192.0.2.1', 6),
        nd._ping_hint('Network is unreachable', '2001:db8::1', None),
        nd._ping_hint('Name or service not known', 'h', None),
        nd._ping_hint('Temporary failure in name resolution', 'h', None),
        nd.do_ping('fe80::1')['error']])
    messages = re.findall(r'^\| `([^`]+)`', table, re.M)
    assert len(messages) == 6 and all(m in said for m in messages)
    assert all(f'`{k}`' in doc for k in ping(target='h')[1]['summary'])
