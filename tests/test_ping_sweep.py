"""The ping sweep asks the same addresses as before, several at a time."""
import os
import logging
import threading
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
scanning = pytest.importorskip('actions.scanning')


def test_every_missing_address_once_in_parallel(monkeypatch):
    s = object.__new__(scanning.NetworkScanner)
    s.logger = logging.getLogger('test')
    s.blacklistcheck = False
    written = []
    s.db = SimpleNamespace(
        get_all_hosts=lambda: [{'ip': '10.0.0.40', 'mac': 'aa:aa:aa:aa:aa:40'}],
        upsert_host=lambda **k: written.append((k['ip'], k['mac'])),
        update_ping_status=lambda *a, **k: None, add_scan_history=lambda *a: None)
    s.get_mac_address = lambda ip, _h: '' if ip != '10.0.0.7' else 'aa:aa:aa:aa:aa:07'
    asked, busy, most, lock = [], [0], [0], threading.Lock()

    def ping(cmd, **_kw):
        with lock:
            asked.append(cmd[-1])
            busy[0] += 1
            most[0] = max(most[0], busy[0])
        time.sleep(0.01)
        with lock:
            busy[0] -= 1
        if cmd[-1] == '10.0.0.9':
            raise scanning.subprocess.TimeoutExpired(cmd, 5)
        return SimpleNamespace(returncode=0 if cmd[-1] in ('10.0.0.7', '10.0.0.40', '10.0.0.60') else 1)
    monkeypatch.setattr(scanning.subprocess, 'run', ping)
    found = s._ping_sweep_missing_hosts({'10.0.0.1': {}}, target_cidrs=['10.0.0.0/26'])
    assert sorted(asked) == sorted(f'10.0.0.{n}' for n in range(2, 63))
    assert 1 < most[0] <= s.PING_SWEEP_WORKERS
    assert found == {
        '10.0.0.7': {'mac': 'aa:aa:aa:aa:aa:07', 'vendor': 'Unknown (discovered by ping)'},
        '10.0.0.40': {'mac': 'aa:aa:aa:aa:aa:40', 'vendor': 'Unknown (discovered by ping)'},
        '10.0.0.60': {'mac': '00:00:0a:00:00:3c', 'vendor': 'Unknown (discovered by ping)'}}
    assert [w[0] for w in written] == ['10.0.0.7', '10.0.0.40', '10.0.0.60']
