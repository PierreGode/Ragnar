"""A vulnerability scan saves its findings per host, not per finding."""
import json
import os
import threading
import types

import pytest

import network_intelligence as ni_mod
from actions.nmap_vuln_scanner import NmapVulnScanner


@pytest.fixture
def ni(tmp_path, monkeypatch):
    shared = types.SimpleNamespace(config={}, datadir=str(tmp_path),
                                   network_intelligence_dir=str(tmp_path / 'intel'))
    obj = ni_mod.NetworkIntelligence(shared)
    monkeypatch.setattr(obj, 'get_current_network_id', lambda: 'net')
    real, obj.writes = obj._write_intelligence_data, 0

    def counted():
        obj.writes += 1
        real()
    monkeypatch.setattr(obj, '_write_intelligence_data', counted)
    return obj


def _on_disk(ni):
    with open(ni.active_findings_file) as fh:
        return json.load(fh)['vulnerabilities'].get('net', {})


def _add(ni, i):
    return ni.add_vulnerability('10.0.0.1', 80, 'http', f'CVE-2026-{i:04d}')


def test_scanner_feed_writes_once_and_keeps_every_finding(ni):
    scanner = types.SimpleNamespace(shared_data=types.SimpleNamespace(network_intelligence=ni),
                                    determine_severity=lambda text: ('high', text))
    found = {'80': [f'CVE-2026-{i:04d}' for i in range(200)], '22': ['CVE-2025-0001', 'noise']}
    NmapVulnScanner.feed_to_network_intelligence(scanner, '10.0.0.1', found, {'80': 'http'})
    assert ni.writes == 1
    assert _on_disk(ni) == ni.active_vulnerabilities['net'] and len(_on_disk(ni)) == 201


def test_single_finding_outside_a_batch_is_saved_at_once(ni):
    vuln_id = _add(ni, 1)
    assert ni.writes == 1 and vuln_id in _on_disk(ni)


def test_findings_are_saved_when_the_batch_fails(ni):
    with pytest.raises(RuntimeError):
        with ni.batch():
            _add(ni, 1)
            raise RuntimeError
    assert len(_on_disk(ni)) == 1
    _add(ni, 2)                         # and saving is back to normal
    assert len(_on_disk(ni)) == 2


def test_long_batch_saves_along_the_way(ni, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(ni_mod.time, 'monotonic', lambda: clock[0])
    with ni.batch():
        for i in range(25):
            clock[0] += 1
            _add(ni, i)
        assert ni.writes == 2 and len(_on_disk(ni)) == 20
    assert ni.writes == 3 and len(_on_disk(ni)) == 25


def test_nested_and_empty_batches(ni):
    with ni.batch():
        pass
    assert ni.writes == 0
    with ni.batch():
        with ni.batch():
            _add(ni, 1)
        assert ni.writes == 0
    assert ni.writes == 1


def test_another_thread_still_saves_at_once(ni):
    with ni.batch():
        t = threading.Thread(target=_add, args=(ni, 1))
        t.start()
        t.join()
        assert ni.writes == 1


def test_switching_network_inside_a_batch_loses_nothing(ni, tmp_path):
    old = ni.active_findings_file
    with ni.batch():
        _add(ni, 1)
        ni.set_storage_root(str(tmp_path / 'other'))
    with open(old) as fh:
        assert len(json.load(fh)['vulnerabilities']['net']) == 1


def test_failed_save_leaves_the_old_file_whole(ni):
    _add(ni, 1)
    before = open(ni.active_findings_file).read()
    ni.resolved_vulnerabilities = {('not', 'a', 'json', 'key'): 1}
    ni.save_intelligence_data()
    assert open(ni.active_findings_file).read() == before and os.path.getsize(ni.active_findings_file)


def test_resolving_timed_out_findings_writes_once(ni):
    with ni.batch():
        for i in range(30):
            _add(ni, i)
    for v in ni.active_vulnerabilities['net'].values():
        v.update(pending_resolution=True, resolution_scheduled='2020-01-01T00:00:00')
    ni.writes = 0
    ni.run_resolution_check()
    assert ni.writes == 1 and _on_disk(ni) == {}
    assert sum(len(v) for v in ni.resolved_vulnerabilities.values()) == 30
