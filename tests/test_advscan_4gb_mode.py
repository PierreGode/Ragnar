"""4GB-limited ZAP and bounded parallel full-scan behaviour.

Pins the tier selected by ServerCapabilities: ZAP gets a 768MB heap cap,
one request thread and a smaller fuzzer profile on a 4GB board; it refuses to
spawn when free RAM is below the 512MB preflight; the watchdog is not
auto-started in limited mode (ZAP starts on demand); and a full scan never runs
more sub-scanners at once than the tier's worker count.
"""

import os
import subprocess
import tempfile
import threading
import time
import types

import pytest

import advanced_vuln_scanner as avs
from advanced_vuln_scanner import AdvancedVulnScanner


def _bare():
    return AdvancedVulnScanner.__new__(AdvancedVulnScanner)


def _caps(zap_enabled, zap_limited, workers, parallel=True, limited=True,
          block=''):
    c = types.SimpleNamespace(
        zap_enabled=zap_enabled,
        zap_limited=zap_limited,
        zap_block_reason=block,
        nuclei_enabled=True,
        parallel_scanning_enabled=parallel,
        parallel_scanning_limited=limited,
        parallel_scan_workers=workers,
        cpu_cores=4,
    )
    caps = types.SimpleNamespace(capabilities=c)
    caps.recheck_tools = lambda: c
    return caps


def test_limited_strength_profile_is_capped_without_mutating_class_table():
    s = _bare()
    stock = dict(AdvancedVulnScanner.SCAN_STRENGTH_PROFILES['insane'])
    s._zap_limited = True

    p = s._get_strength_profile({'scan_strength': 'insane'})
    assert p['threads_per_host'] == 1
    assert p['spider_max_children'] <= 10
    assert p['spider_depth'] <= 3
    assert p['payloads_per_param'] <= 10
    # The class table must stay untouched so a later full-mode scan gets the
    # stock profile.
    assert AdvancedVulnScanner.SCAN_STRENGTH_PROFILES['insane'] == stock

    s._zap_limited = False
    assert s._get_strength_profile({'scan_strength': 'insane'}) == stock


def test_limited_standard_profile_disables_no_extra_fuzzer():
    s = _bare()
    s._zap_limited = True
    p = s._get_strength_profile({'scan_strength': 'standard'})
    assert p['enable_fuzzer'] is False
    assert p['payloads_per_param'] == 0
    assert p['threads_per_host'] == 1


@pytest.mark.parametrize("total_mb,limited,expected", [
    (4096, True, 768),
    (3700, True, 768),
    (2048, True, 512),
    (1024, True, 512),
    (None, True, 512),
    (4096, False, 1024),
    (16384, False, 2048),
    (None, False, 512),
])
def test_zap_heap_tier_and_floor(total_mb, limited, expected):
    s = _bare()
    s._zap_limited = limited
    assert s._zap_heap_mb(total_mb) == expected


def test_apply_capabilities_sets_limited_workers_and_on_demand_zap():
    s = _bare()
    s._apply_capabilities(_caps(True, True, 2))
    assert s._max_workers == 2
    assert s._parallel_limited is True
    assert s._zap_enabled is True
    assert s._zap_limited is True
    assert s._zap_block_reason == ''

    s2 = _bare()
    s2._apply_capabilities(_caps(False, False, 0, parallel=False,
                                 limited=False, block='need RAM'))
    assert s2._max_workers == 1
    assert s2._parallel_limited is False
    assert s2._zap_enabled is False
    assert s2._zap_block_reason == 'need RAM'


def test_available_scanners_exposes_tier_fields():
    s = _bare()
    s._tool_paths = {'zap': '/opt/zap/zap.sh', 'nuclei': '/usr/bin/nuclei'}
    s._zap_enabled = True
    s._zap_limited = True
    s._zap_block_reason = ''
    s._nuclei_enabled = True
    s._max_workers = 2
    s._parallel_limited = True
    s._detected_browser = 'htmlunit'
    s._zap_remote_url = ''
    s._is_zap_running = lambda: False
    s._nuclei_update_lock = threading.Lock()

    scanners = s.get_available_scanners()
    assert scanners['zap'] is True
    assert scanners['zap_limited'] is True
    assert scanners['zap_block_reason'] == ''
    assert scanners['parallel_scanning_limited'] is True
    assert scanners['parallel_scan_workers'] == 2


def test_zap_status_reports_limited_and_inactive_watchdog():
    s = _bare()
    s._tool_paths = {'zap': '/opt/zap/zap.sh'}
    s._zap_port = 8090
    s._zap_limited = True
    s._zap_block_reason = ''
    s._zap_watchdog_stop = threading.Event()
    s._zap_user_stopped = False
    s._zap_watchdog_started = False
    s._is_zap_running = lambda: False

    st = s.get_zap_status()
    assert st['limited'] is True
    assert st['block_reason'] == ''
    assert st['watchdog_active'] is False


def test_start_zap_daemon_refuses_below_ram_floor_without_spawning(monkeypatch):
    s = _bare()
    s._zap_enabled = False
    s._zap_block_reason = "OWASP ZAP needs at least 3.5GB RAM (this board reports 1.90GB)."
    called = []
    monkeypatch.setattr(s, '_start_zap_daemon_inner', lambda *a, **k: called.append(1))
    assert s.start_zap_daemon() is False
    assert called == []


def test_start_impl_preflight_low_available_ram_skips_popen(tmp_path, monkeypatch):
    zap = tmp_path / 'zap.sh'
    zap.write_text('#!/bin/sh\n')
    zap.chmod(0o755)

    s = _bare()
    s._tool_paths = {'zap': str(zap)}
    s._zap_process = None
    s._zap_port = 8090
    s._zap_base_url = 'http://127.0.0.1:8090'
    s._zap_user_stopped = False
    s._zap_remote_url = ''
    s._is_zap_running = lambda: False
    s._cleanup_dead_zap = lambda port: None
    monkeypatch.setattr(avs.shutil, 'which', lambda name: '/usr/bin/java' if name == 'java' else None)
    monkeypatch.setattr(avs.subprocess, 'run',
                        lambda *a, **k: types.SimpleNamespace(stdout='', stderr='openjdk 17'))
    monkeypatch.setattr(s, '_read_memory_mb', lambda: (3700, 300))
    popen_called = []
    monkeypatch.setattr(avs.subprocess, 'Popen',
                        lambda *a, **k: popen_called.append(a) or pytest.fail('Popen called'))

    assert s._start_zap_daemon_impl(8090) is False
    assert popen_called == []


def test_start_impl_passes_xmx_directly_to_zap_script(tmp_path, monkeypatch):
    zap = tmp_path / 'zap.sh'
    zap.write_text('#!/bin/sh\n')
    zap.chmod(0o755)

    s = _bare()
    s._tool_paths = {'zap': str(zap)}
    s._zap_process = None
    s._zap_port = 8090
    s._zap_base_url = 'http://127.0.0.1:8090'
    s._zap_user_stopped = False
    s._zap_remote_url = ''
    s._zap_api_key = 'k' * 32
    s._zap_limited = True
    s._is_zap_running = lambda: False
    s._cleanup_dead_zap = lambda port: None
    s._is_port_in_use = lambda port: False
    monkeypatch.setattr(avs.shutil, 'which', lambda name: '/usr/bin/java' if name == 'java' else None)
    monkeypatch.setattr(avs.subprocess, 'run',
                        lambda *a, **k: types.SimpleNamespace(stdout='', stderr='openjdk 17'))
    monkeypatch.setattr(s, '_read_memory_mb', lambda: (3800, 1800))

    captured = {}

    class FakeProc:
        pid = 4242
        stdout = None
        stderr = None

        def poll(self):
            return 1  # exit immediately so the call returns without waiting

    def fake_popen(cmd, **kwargs):
        captured['cmd'] = list(cmd)
        return FakeProc()

    monkeypatch.setattr(avs.subprocess, 'Popen', fake_popen)

    assert s._start_zap_daemon_impl(8090) is False
    cmd = captured['cmd']
    assert cmd[0] == str(zap)
    assert cmd[1] == '-Xmx768m'
    assert not any(a.startswith('-J-Xmx') for a in cmd)


def _full_scan_scanner(workers):
    s = _bare()
    s._max_workers = workers
    s.active_scans = {'s1': types.SimpleNamespace()}
    s.get_available_scanners = lambda: {
        'nuclei': True, 'nikto': True, 'nmap_vuln': True, 'zap': True,
    }
    lock = threading.Lock()
    state = {'active': 0, 'max': 0}
    ran = []

    def make(name):
        def run(scan_id, target, options):
            with lock:
                state['active'] += 1
                state['max'] = max(state['max'], state['active'])
            time.sleep(0.08)
            with lock:
                state['active'] -= 1
                ran.append(name)
        return run

    for attr, name in (('_run_nuclei_scan', 'nuclei'),
                       ('_run_nikto_scan', 'nikto'),
                       ('_run_nmap_vuln_scan', 'nmap_vuln'),
                       ('_run_zap_full_scan', 'zap')):
        setattr(s, attr, make(name))
    return s, state, ran


def test_full_scan_respects_limited_worker_cap():
    s, state, ran = _full_scan_scanner(2)
    s._run_full_scan('s1', 'http://example.test', {'include_zap': True})
    assert set(ran) == {'nuclei', 'nikto', 'nmap_vuln', 'zap'}
    assert state['max'] <= 2


def test_full_scan_server_worker_cap_allows_more():
    s, state, ran = _full_scan_scanner(4)
    s._run_full_scan('s1', 'http://example.test', {'include_zap': True})
    assert set(ran) == {'nuclei', 'nikto', 'nmap_vuln', 'zap'}
    assert state['max'] <= 4
    assert state['max'] >= 2


def test_refresh_tools_updates_tier_and_does_not_start_watchdog_in_limited(monkeypatch):
    s = _bare()
    s.shared_data = None
    s._tool_paths = {'zap': '/bin/true'}
    s._nuclei_update_lock = threading.Lock()
    s._detect_tools = lambda: None
    started = []
    s._start_zap_watchdog = lambda: started.append(1)

    monkeypatch.setattr(avs, 'get_server_capabilities',
                        lambda sd=None: _caps(True, True, 2))
    s.refresh_tools()
    assert s._max_workers == 2
    assert s._zap_limited is True
    assert s._zap_enabled is True
    assert started == []

    monkeypatch.setattr(avs, 'get_server_capabilities',
                        lambda sd=None: _caps(True, False, 4, limited=False))
    s.refresh_tools()
    assert s._max_workers == 4
    assert s._zap_limited is False
    assert started == [1]


def test_zap_preflight_reports_mode_heap_and_ram_reason():
    import advanced_vuln_scanner as avs

    s = avs.AdvancedVulnScanner.__new__(avs.AdvancedVulnScanner)
    s._tool_paths = {'zap': '/usr/share/zaproxy/zap.sh'}
    s._zap_enabled = True
    s._zap_limited = True
    s._zap_block_reason = ''
    s._remote_zap_url = ''
    s._parallel_scan_workers = 2
    s._parallel_scanning_limited = True
    s._zap_watchdog_started = False
    s._zap_watchdog_stop = threading.Event()
    s._read_memory_mb = lambda: (3792, 1200)

    pre = s.get_zap_preflight()
    assert pre['ok'] is True
    assert pre['limited'] is True
    assert pre['mode'] == 'limited'
    assert pre['heap_mb'] == 768
    assert pre['available_ram_mb'] == 1200
    assert pre['parallel_scan_workers'] == 2
    assert pre['watchdog_will_start'] is False
    assert pre['profile']['threads_per_host'] == 1

    s._read_memory_mb = lambda: (3792, 200)
    blocked = s.get_zap_preflight()
    assert blocked['ok'] is False
    assert 'Not enough free RAM' in blocked['preflight_block_reason']


def test_zap_status_includes_runtime_mode_fields():
    import advanced_vuln_scanner as avs

    s = avs.AdvancedVulnScanner.__new__(avs.AdvancedVulnScanner)
    s._tool_paths = {'zap': '/usr/share/zaproxy/zap.sh'}
    s._zap_running = False
    s._zap_port = 8090
    s._zap_user_stopped = False
    s._zap_enabled = True
    s._zap_limited = True
    s._zap_block_reason = ''
    s._remote_zap_url = ''
    s._parallel_scan_workers = 2
    s._parallel_scanning_limited = True
    s._zap_watchdog_started = False
    s._zap_watchdog_stop = threading.Event()
    s._read_memory_mb = lambda: (3792, 900)
    s._is_zap_running = lambda: False

    status = s.get_zap_status()
    assert status['mode'] == 'limited'
    assert status['heap_mb'] == 768
    assert status['available_ram_mb'] == 900
    assert status['preflight_block_reason'] == ''
