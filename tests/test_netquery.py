"""netquery shares answers, but never past a network change."""
import struct
import subprocess
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import netquery
import wifi_interfaces

CMD = ['nmcli', 'dev', 'status']


class FakeSocket:
    def __init__(self):
        self.queue = []

    def recv(self, _size):
        if not self.queue:
            raise BlockingIOError
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def net(monkeypatch):
    """netquery with a fake kernel socket, a settled network and a counter."""
    sock = FakeSocket()
    monkeypatch.setattr(netquery, '_opened', True)
    monkeypatch.setattr(netquery, '_sock', sock)
    monkeypatch.setattr(netquery, '_links', {})
    monkeypatch.setattr(netquery, '_changed_at', float('-inf'))
    monkeypatch.setattr(netquery, '_cache', {})
    calls = []

    def fake(cmd, **_kw):
        calls.append(tuple(cmd))
        return subprocess.CompletedProcess(cmd, 0, f'answer {len(calls)}', '')
    monkeypatch.setattr(netquery.subprocess, 'run', fake)
    return SimpleNamespace(sock=sock, calls=calls)


def attr(kind, value):
    size = 4 + len(value)
    return struct.pack('=HH', size, kind) + value + b'\0' * (-size % 4)


def message(kind, body):
    return struct.pack('=IHHII', 16 + len(body), kind, 0, 0, 0) + body


def link(index=3, flags=0x1043, *attrs):
    return message(16, struct.pack('=BxHiII', 0, 1, index, flags, 0) + b''.join(attrs))


UP = attr(16, b'\x06')
DOWN = attr(16, b'\x02')
SCAN_DONE = attr(11, struct.pack('=HH', 8, 0x8B19) + b'\0' * 4)
JOINED = attr(11, struct.pack('=HH', 8, 0x8B15) + b'\0' * 4)
ADDRESS = message(20, b'\0' * 8)


def test_repeated_question_is_asked_once(net):
    assert {netquery.run(CMD).stdout for _ in range(5)} == {'answer 1'}
    assert len(net.calls) == 1


@pytest.mark.parametrize('event', [ADDRESS, message(21, b'\0' * 8), message(24, b'\0' * 12),
                                   link(3, 0x1043, UP), link(3, 0x1043, JOINED),
                                   OSError('queue overflowed')])
def test_a_change_discards_the_answer(net, event):
    netquery.run(CMD)
    net.sock.queue.append(event)
    assert netquery.run(CMD).stdout == 'answer 2'


def test_link_going_down_counts_but_repeats_and_scans_do_not(net):
    net.sock.queue.append(link(3, 0x1043, UP))
    netquery.run(CMD)
    net.sock.queue += [link(3, 0x1043, UP), link(3, 0x1043, SCAN_DONE)]
    netquery.run(CMD)
    assert len(net.calls) == 1
    net.sock.queue.append(link(3, 0x1003, DOWN))
    netquery.run(CMD)
    assert len(net.calls) == 2


def test_change_while_the_command_runs_outdates_its_answer(net, monkeypatch):
    real = netquery.subprocess.run

    def changes_midway(cmd, **kw):
        net.sock.queue.append(ADDRESS)
        return real(cmd, **kw)
    monkeypatch.setattr(netquery.subprocess, 'run', changes_midway)
    netquery.run(CMD)
    netquery.run(CMD)
    assert len(net.calls) == 2


@pytest.mark.parametrize('cmd,age', [(['iw', 'dev', 'wlan0', 'link'], netquery.MAX_AGE),
                                     (['nmcli', 'dev'], netquery.NMCLI_MAX_AGE)])
def test_answers_expire_sooner_right_after_a_change(net, monkeypatch, cmd, age):
    clock = [1000.0]
    monkeypatch.setattr(netquery.time, 'monotonic', lambda: clock[0])
    netquery.run(cmd)
    clock[0] += age - 1
    netquery.run(cmd)
    assert len(net.calls) == 1
    clock[0] += 2
    netquery.run(cmd)
    assert len(net.calls) == 2
    netquery.changed()
    netquery.run(cmd)
    clock[0] += netquery.SETTLE_AGE + 0.1
    netquery.run(cmd)
    assert len(net.calls) == 4


def test_without_kernel_events_answers_are_short_lived(net, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(netquery.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(netquery, '_sock', None)
    netquery.run(CMD)
    clock[0] += netquery.NO_EVENTS_AGE + 0.1
    netquery.run(CMD)
    assert len(net.calls) == 2


def test_nothing_is_reused_while_ragnar_changes_the_network(net):
    @netquery.changes_network
    def connect():
        return netquery.run(CMD).stdout, netquery.run(CMD).stdout

    netquery.run(CMD)
    assert connect() == ('answer 2', 'answer 3')
    assert netquery.run(CMD).stdout == 'answer 4'
    with pytest.raises(ValueError), netquery.live():
        raise ValueError
    assert netquery._live == 0


def test_failures_are_not_kept(net, monkeypatch):
    monkeypatch.setattr(netquery.subprocess, 'run',
                        lambda cmd, **kw: net.calls.append(1) or subprocess.CompletedProcess(cmd, 1, '', ''))
    netquery.run(CMD)
    netquery.run(CMD)
    assert len(net.calls) == 2
    monkeypatch.undo()
    with patch('netquery.subprocess.run', side_effect=FileNotFoundError), \
            pytest.raises(FileNotFoundError):
        netquery.run(['no-such-tool'])


def test_simultaneous_callers_share_one_run(net, monkeypatch):
    real = netquery.subprocess.run
    monkeypatch.setattr(netquery.subprocess, 'run',
                        lambda cmd, **kw: (time.sleep(0.2), real(cmd, **kw))[1])
    threads = [threading.Thread(target=netquery.run, args=(CMD,)) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(net.calls) == 1


def test_each_interface_gets_its_own_address_from_the_shared_listing():
    listing = ('2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n'
               '3: eth0.10    inet 10.0.10.5/16 scope global eth0.10\n')
    with patch('netquery.subprocess.run',
               return_value=subprocess.CompletedProcess([], 0, listing, '')) as run:
        got = {n: wifi_interfaces._get_interface_ipv4_details(n)['ip']
               for n in ('eth0', 'eth0.10', 'eth1')}
    assert got == {'eth0': '10.0.0.5', 'eth0.10': '10.0.10.5', 'eth1': None}
    assert run.call_count == 1


def test_generation_tells_that_the_network_changed(net):
    before = netquery.generation()
    assert netquery.generation() == before
    netquery.changed()
    assert netquery.generation() != before
