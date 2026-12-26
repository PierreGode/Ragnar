"""Every scanner object works from the one history file, and it can be reset."""
import json
import threading
from types import SimpleNamespace

import pytest

from actions import nmap_vuln_scanner as nvs

A, B = 'aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02'


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(nvs, 'get_db', lambda **_kw: None)
    return SimpleNamespace(vulnerabilities_dir=str(tmp_path), currentdir=str(tmp_path))


def _saved(box):
    with open(box.vulnerabilities_dir + '/scanned_ports_history.json') as fh:
        return json.load(fh)


def test_reset_reaches_a_scanner_that_is_already_running(box):
    background = nvs.NmapVulnScanner(box)
    background.update_scanned_ports_for_mac(A, ['22', '80'])
    background.update_scanned_ports_for_mac(B, ['443'])
    assert background.get_new_ports_to_scan(A, ['22', '80']) == []

    assert nvs.NmapVulnScanner(box).reset_scan_history(A.upper())
    assert background.get_new_ports_to_scan(A, ['22', '80']) == ['22', '80']
    background.update_scanned_ports_for_mac(B, ['8443'])
    assert set(_saved(box)) == {B}                      # A was not brought back

    assert not background.reset_scan_history(A)
    assert background.reset_scan_history()
    assert _saved(box) == {}


def test_scanners_do_not_overwrite_each_other(box):
    scanners = [nvs.NmapVulnScanner(box) for _ in range(6)]
    threads = [threading.Thread(target=s.update_scanned_ports_for_mac, args=(f'mac-{i}', ['22']))
               for i, s in enumerate(scanners)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(_saved(box)) == 6


def test_history_follows_the_current_network(box, tmp_path):
    scanner = nvs.NmapVulnScanner(box)
    scanner.update_scanned_ports_for_mac(A, ['22'])
    box.vulnerabilities_dir = str(tmp_path / 'other')
    assert scanner.get_new_ports_to_scan(A, ['22']) == ['22']
    scanner.update_scanned_ports_for_mac(B, ['80'])
    assert set(_saved(box)) == {B}


def test_api(box, monkeypatch):
    webapp = pytest.importorskip('webapp_modern')
    monkeypatch.setattr(webapp, 'shared_data', box)
    nvs.NmapVulnScanner(box).update_scanned_ports_for_mac(A, ['22'])
    nvs.NmapVulnScanner(box).update_scanned_ports_for_mac(B, ['80'])

    def post(**kw):
        with webapp.app.test_request_context(method='POST', **kw):
            out = webapp.reset_vulnerability_scan_history()
            return (out[0].get_json(), out[1]) if isinstance(out, tuple) else (out.get_json(), 200)

    with webapp.app.test_request_context():
        assert webapp.get_vulnerability_scan_history().get_json()['stats']['total_macs_tracked'] == 2
    for bad in ('', '  ', 5):
        assert post(json={'mac': bad})[1] == 400
    assert post(json=['x'])[1] == 400
    assert post(json={'mac': 'nope'})[0]['success'] is False
    assert len(_saved(box)) == 2
    assert post(json={'mac': A})[0]['success'] and set(_saved(box)) == {B}
    assert post()[0]['success'] and _saved(box) == {}
