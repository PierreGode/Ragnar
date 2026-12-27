"""A host that stops answering goes offline after network_max_failed_pings scans."""
import os
import threading
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
scanning = pytest.importorskip('actions.scanning')
import db_manager  # noqa: E402

LIMIT = 4
HERE = ['aa:bb:cc:00:00:01', '192.168.1.1', 'router', [80]]
GONE = ['aa:bb:cc:00:00:02', '192.168.1.2', 'laptop', [22, 8443]]


@pytest.fixture
def box(tmp_path):
    s = object.__new__(scanning.NetworkScanner)
    s.db = db_manager.DatabaseManager(currentdir=str(tmp_path), data_root=str(tmp_path))
    s.lock = threading.Lock()
    s.logger = scanning.logger
    s.blacklistcheck, s.mac_scan_blacklist, s.ip_scan_blacklist = False, [], []
    s.shared_data = SimpleNamespace(config={'network_max_failed_pings': LIMIT})
    yield s
    s.db.close()


def scan(s, *hosts, **kw):
    s.update_netkb(None, [list(h) for h in hosts], {h[0] for h in hosts}, **kw)


def host(s, h):
    return next(x for x in s.db.get_all_hosts() if x['mac'] == h[0].lower())


def test_a_silent_host_goes_offline_and_comes_back(box):
    scan(box, HERE, GONE)
    answered = host(box, GONE)['last_ping_success']
    for missed in range(1, LIMIT):
        scan(box, HERE)
        assert (host(box, GONE)['status'], host(box, GONE)['failed_ping_count']) == ('alive', missed)
    scan(box, HERE)
    gone = host(box, GONE)
    assert gone['status'] == 'degraded' and gone['ports'] == '22,8443'    # nothing is forgotten
    assert gone['last_ping_success'] == answered
    assert (host(box, HERE)['status'], host(box, HERE)['failed_ping_count']) == ('alive', 0)
    scan(box, HERE, GONE)
    assert (host(box, GONE)['status'], host(box, GONE)['failed_ping_count']) == ('alive', 0)


def test_one_answer_in_between_starts_the_count_again(box):
    scan(box, HERE, GONE)
    for _ in range(3):
        for _ in range(LIMIT - 1):
            scan(box, HERE)
        scan(box, HERE, GONE)
        assert (host(box, GONE)['status'], host(box, GONE)['failed_ping_count']) == ('alive', 0)


def test_a_host_away_for_days_is_not_deleted(box):
    scan(box, HERE, GONE)
    for _ in range(LIMIT + 1):
        scan(box, HERE)
    with box.db.get_connection() as conn:
        conn.execute("UPDATE hosts SET last_seen = '2020-01-01T00:00:00'")
        conn.commit()
    scan(box, HERE)
    assert box.db.cleanup_old_hosts(hours=24) == 0
    assert host(box, GONE)['status'] == 'degraded'


def test_a_scan_that_found_nobody_changes_nothing(box):
    scan(box, HERE, GONE)
    scan(box, HERE)
    before = host(box, HERE)['last_ping_success']
    for _ in range(LIMIT * 2):
        scan(box)
    assert host(box, GONE)['failed_ping_count'] == 1 and host(box, GONE)['status'] == 'alive'
    assert host(box, HERE)['last_ping_success'] == before


def test_upper_case_macs_are_the_same_host(box):
    scan(box, HERE, GONE)
    for _ in range(LIMIT + 1):
        scan(box, HERE, [GONE[0].upper()] + GONE[1:])
    assert (host(box, GONE)['status'], host(box, GONE)['failed_ping_count']) == ('alive', 0)
    assert len(box.db.get_all_hosts()) == 2


def test_a_host_found_by_ping_alone_answered(box):
    scan(box, HERE, GONE)
    for _ in range(LIMIT + 1):                      # no MAC: listed under a stand-in made from its address
        box.update_netkb(None, [list(HERE), ['00:00:00:00:00:00', GONE[1], 'laptop', []]],
                         {HERE[0], '00:00:c0:a8:01:02'})
    assert (host(box, GONE)['status'], host(box, GONE)['failed_ping_count']) == ('alive', 0)


def test_the_first_half_of_a_scan_charges_nobody(box):
    scan(box, HERE, GONE)
    for missed in range(1, LIMIT):
        scan(box, HERE, count_missed=False)
        scan(box, HERE)
        assert host(box, GONE)['failed_ping_count'] == missed


def test_missing_a_check_does_not_bring_a_host_back(box):
    scan(box, HERE, GONE)
    box.db.mark_all_hosts_degraded()                # another network was active
    box.shared_data.config['network_max_failed_pings'] = 100
    scan(box, HERE)
    assert host(box, GONE)['status'] == 'degraded' and host(box, HERE)['status'] == 'alive'
