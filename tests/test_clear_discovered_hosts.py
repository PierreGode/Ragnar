"""Tests for the Discovered Hosts "Clear" button (Network tab -> Hosts).

Moving from one client site to the next on the same network store (Ethernet
always lands in the "lan" store) kept the previous site's hosts and IPs in
the table. The Clear button empties it.

Covers:
- DatabaseManager.clear_all_hosts removes every host row, takes their
  scan_history with them, and reports how many were removed
- clearing an empty table is fine and reports 0
- HostPresenceMonitor.forget_all drops every verdict at once and makes the
  next tick re-read the target list
- POST /api/network/hosts/clear empties the database, the ARP cache and the
  presence monitor, so /api/network/stable comes back empty
"""

import ipaddress
import sqlite3

import pytest

import host_presence as hp
from db_manager import DatabaseManager


def _db(tmp_path):
    return DatabaseManager(db_path=str(tmp_path / 'lan.db'), data_root=str(tmp_path))


def _seed(db):
    db.upsert_host(mac='aa:bb:cc:00:00:01', ip='10.1.0.10', hostname='old-site-nas')
    db.upsert_host(mac='aa:bb:cc:00:00:02', ip='10.1.0.11', hostname='old-site-printer')
    db.upsert_host(mac='aa:bb:cc:00:00:03', ip='10.1.0.12')
    db.add_scan_history('aa:bb:cc:00:00:01', '10.1.0.10', 'nmap', ports_found='22;445')


def _scan_history_rows(db):
    with sqlite3.connect(db.db_path) as conn:
        return conn.execute('SELECT COUNT(*) FROM scan_history').fetchone()[0]


# ---------------------------------------------------------------------------
# database
# ---------------------------------------------------------------------------

def test_clear_all_hosts_empties_the_table_and_counts_what_it_removed(tmp_path):
    db = _db(tmp_path)
    _seed(db)
    assert len(db.get_all_hosts()) == 3
    assert _scan_history_rows(db) == 1

    assert db.clear_all_hosts() == 3
    assert db.get_all_hosts() == []
    assert _scan_history_rows(db) == 0


def test_clearing_an_empty_table_reports_zero(tmp_path):
    db = _db(tmp_path)
    assert db.clear_all_hosts() == 0


def test_hosts_can_be_added_again_after_a_clear(tmp_path):
    db = _db(tmp_path)
    _seed(db)
    db.clear_all_hosts()
    db.upsert_host(mac='de:ad:be:ef:00:01', ip='192.168.50.5', hostname='new-site-host')
    assert [h['ip'] for h in db.get_all_hosts()] == ['192.168.50.5']


# ---------------------------------------------------------------------------
# presence monitor
# ---------------------------------------------------------------------------

class _Sock:
    def send(self, frame):
        pass

    def sendto(self, packet, addr):
        pass

    def close(self):
        pass


def _monitor(targets):
    clock = {'now': 1000.0}
    me_mac = bytes.fromhex('02aabbccdd01')

    def opener(name):
        return hp._Iface(name, _Sock(), me_mac, '10.1.0.2',
                         ipaddress.IPv4Network('10.1.0.0/24'), _Sock())

    mon = hp.HostPresenceMonitor(
        get_ifaces=lambda: ['eth0'], get_targets=lambda: dict(targets),
        is_fast=lambda: True, on_change=lambda changes: None,
        opener=opener, clock=lambda: clock['now'])
    mon._refresh_ifaces(clock['now'])
    mon._refresh_targets(clock['now'])
    return mon, clock


def test_forget_all_drops_every_verdict_and_rereads_targets():
    targets = {'10.1.0.10': 'aa:bb:cc:00:00:01', '10.1.0.11': 'aa:bb:cc:00:00:02'}
    mon, clock = _monitor(targets)
    mon.observe('10.1.0.10', bytes.fromhex('aabbcc000001'))
    mon.observe('10.1.0.11', bytes.fromhex('aabbcc000002'))
    mon._evaluate(clock['now'], mon.fast_mode)
    assert set(mon.snapshot()) == {'10.1.0.10', '10.1.0.11'}

    targets.clear()
    mon.forget_all()
    assert mon.snapshot() == {}
    assert mon.info()['tracked'] == 0
    # The next tick must not wait out TARGET_REFRESH_SECONDS.
    assert clock['now'] - mon._last_target_refresh >= hp.TARGET_REFRESH_SECONDS


# ---------------------------------------------------------------------------
# endpoint
# ---------------------------------------------------------------------------

@pytest.fixture
def webapp(monkeypatch, tmp_path):
    try:
        import webapp_modern as module
    except Exception as exc:  # pragma: no cover - environment-dependent
        pytest.skip(f"webapp_modern unimportable here: {exc}")
    db = _db(tmp_path)
    _seed(db)
    monkeypatch.setattr(module.auth_mgr, 'is_configured', lambda: False)
    monkeypatch.setattr(module, 'get_db', lambda currentdir=None: db)
    monkeypatch.setitem(module.network_scan_cache, 'arp_hosts', {
        '10.1.0.10': {'mac': 'aa:bb:cc:00:00:01', 'hostname': 'old-site-nas'},
        '10.1.0.99': {'mac': 'aa:bb:cc:00:00:99', 'hostname': 'arp-only'},
    })
    mon, _clock = _monitor({'10.1.0.10': 'aa:bb:cc:00:00:01'})
    mon.observe('10.1.0.10', bytes.fromhex('aabbcc000001'))
    monkeypatch.setattr(module, 'host_presence_monitor', mon)
    return module, db, mon


def test_clear_endpoint_empties_every_source_of_the_hosts_table(webapp):
    module, db, mon = webapp
    client = module.app.test_client()

    before = client.get('/api/network/stable').get_json()
    assert before['count'] == 4          # 3 stored + 1 ARP-only

    resp = client.post('/api/network/hosts/clear', json={})
    body = resp.get_json()
    assert resp.status_code == 200 and body['success'] is True
    assert body['removed'] == 3

    assert db.get_all_hosts() == []
    assert module.network_scan_cache['arp_hosts'] == {}
    assert mon.snapshot() == {}

    after = client.get('/api/network/stable').get_json()
    assert after['success'] is True and after['count'] == 0 and after['hosts'] == []


def test_a_get_request_clears_nothing(webapp):
    module, db, _mon = webapp
    resp = module.app.test_client().get('/api/network/hosts/clear')
    assert resp.status_code >= 400       # POST only (app maps 405 to its 404 page)
    assert len(db.get_all_hosts()) == 3


def test_clear_endpoint_reports_a_database_failure(webapp, monkeypatch):
    module, db, _mon = webapp
    monkeypatch.setattr(db, 'clear_all_hosts', lambda: None)
    resp = module.app.test_client().post('/api/network/hosts/clear', json={})
    assert resp.status_code == 500 and resp.get_json()['success'] is False
    # The live caches are only reset when the database clear succeeded.
    assert module.network_scan_cache['arp_hosts']
