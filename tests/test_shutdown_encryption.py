"""Login, logout and stopping with login enabled: no host may get lost."""
import os
import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
pytest.importorskip('cryptography')
auth_manager = pytest.importorskip('auth_manager')
import db_manager  # noqa: E402

USER = ('odin', 'Valhalla-2026!')


@pytest.fixture(params=['network', 'ragnar.db'])
def box(request, tmp_path, monkeypatch):
    """A box whose live database is the current network's (always so in Ragnar
    today), or ragnar.db itself."""
    monkeypatch.setattr(db_manager, '_db_instance', None)
    monkeypatch.setattr(auth_manager.AuthManager, 'get_hardware_fingerprint', lambda self: 'test-box')
    data = tmp_path / 'data'
    data.mkdir()
    shared = SimpleNamespace(datadir=str(data), currentdir=str(tmp_path), live=request.param)
    network = data / 'networks' / 'home'

    def configure():
        shared.db = db_manager.get_db(currentdir=str(tmp_path))
        if request.param == 'network':
            shared.db.configure_storage(str(network), str(network / 'db' / 'home.db'))
    shared._configure_database = configure
    configure()
    main(shared, 'INSERT INTO hosts (mac, ip) VALUES ("aa:aa:aa:aa:aa:aa", "10.1.1.1")')
    yield shared
    db_manager.close_db()


def main(shared, sql):
    """Run a statement in ragnar.db."""
    with sqlite3.connect(os.path.join(shared.datadir, 'ragnar.db')) as conn:
        rows = conn.execute(sql).fetchall()
    conn.close()
    return rows


def add(shared, *numbers):
    for n in numbers:
        shared.db.upsert_host(mac=f'aa:bb:cc:00:00:{n:02x}', ip=f'10.0.0.{n}')


def ips(shared):
    return {h['ip'] for h in shared.db.get_all_hosts()}


def files(shared):
    return sorted(f for f in os.listdir(shared.datadir) if f.startswith('ragnar.db'))


def secured(shared):
    auth = auth_manager.AuthManager(shared)
    assert auth.setup(*USER)['success']
    return auth


def login(auth):
    assert auth.login(*USER)['success']
    end = time.monotonic() + 15
    while not auth.db_ready and time.monotonic() < end:
        time.sleep(0.02)
    assert auth.db_ready


def restart(shared):
    db_manager.close_db()
    shared._configure_database()                        # makes an empty ragnar.db, as every start does
    return auth_manager.AuthManager(shared)


def in_time(func, seconds=15):
    result = []
    thread = threading.Thread(target=lambda: result.append(func()), daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), f'{func.__name__} hangs'
    return result[0]


def test_logout_encrypts_and_the_next_login_unlocks(box):
    auth = secured(box)
    add(box, 1, 2)
    assert in_time(auth.logout)['success']
    assert 'ragnar.db.enc' in files(box) and 'ragnar.db' not in files(box)
    in_time(lambda: login(auth))
    assert main(box, 'SELECT ip FROM hosts WHERE ip="10.1.1.1"') == [('10.1.1.1',)]
    assert {'10.0.0.1', '10.0.0.2'} <= ips(box)
    for n in (3, 4):                                    # and again
        add(box, n)
        assert in_time(auth.logout)['success']
        in_time(lambda: login(auth))
    assert {f'10.0.0.{n}' for n in (1, 2, 3, 4)} <= ips(box)


def test_scans_while_logged_out_are_kept(box):
    if box.live != 'network':
        pytest.skip('ragnar.db is locked while logged out')
    auth, before = secured(box), box.db
    in_time(auth.logout)
    assert db_manager.get_db(currentdir=box.currentdir) is before   # still the network's
    add(box, 7)
    in_time(lambda: login(auth))
    assert '10.0.0.7' in ips(box) and box.db is before


def test_logging_out_right_after_logging_in_keeps_the_data(box):
    secured(box).shutdown_encrypt()
    for _ in range(5):
        auth = restart(box)
        assert auth.login(*USER)['success']
        in_time(auth.logout)                            # the unlock may not even have begun
    auth = restart(box)
    login(auth)
    assert main(box, 'SELECT ip FROM hosts WHERE ip="10.1.1.1"') == [('10.1.1.1',)]


def test_logging_in_while_the_logout_is_still_encrypting(box, monkeypatch):
    auth = secured(box)
    encrypt, started = auth.encrypt_database, threading.Event()

    def slowly():
        started.set()
        time.sleep(0.5)
        encrypt()
    monkeypatch.setattr(auth, 'encrypt_database', slowly)
    thread = threading.Thread(target=auth.logout)
    thread.start()
    started.wait(5)
    in_time(lambda: login(auth))
    thread.join(5)
    assert auth._fernet_key and auth._plaintext_is_real
    assert main(box, 'SELECT ip FROM hosts WHERE ip="10.1.1.1"') == [('10.1.1.1',)]


def test_a_second_device_logging_in_does_not_bring_back_old_data(box):
    auth = secured(box)
    main(box, 'INSERT INTO hosts (mac, ip) VALUES ("bb:bb:bb:bb:bb:bb", "10.1.1.2")')
    login(auth)
    assert ('10.1.1.2',) in main(box, 'SELECT ip FROM hosts')


def test_a_failed_unlock_never_replaces_the_encrypted_copy(box, monkeypatch):
    secured(box).shutdown_encrypt()
    good = open(os.path.join(box.datadir, 'ragnar.db.enc'), 'rb').read()
    auth = restart(box)

    def fails():
        raise OSError('no space left')
    monkeypatch.setattr(auth, 'decrypt_database', fails)
    login(auth)
    in_time(auth.logout)
    auth.shutdown_encrypt()
    assert open(os.path.join(box.datadir, 'ragnar.db.enc'), 'rb').read() == good


def test_the_newest_rows_survive_a_stop_that_encrypts(box):
    auth = secured(box)
    add(box, *range(1, 30))                             # newer than the first encrypted copy
    auth.shutdown_encrypt()
    assert 'ragnar.db.enc' in files(box) and 'ragnar.db' not in files(box)
    db_manager.close_db()
    db_manager.get_db(currentdir=box.currentdir)        # a thread makes an empty one ...
    assert 'ragnar.db' in files(box)
    auth.shutdown_encrypt()                             # ... before the exit hook runs
    again = restart(box)
    login(again)
    assert {f'10.0.0.{n}' for n in range(1, 30)} <= ips(box)
    assert main(box, 'SELECT ip FROM hosts WHERE ip="10.1.1.1"') == [('10.1.1.1',)]
