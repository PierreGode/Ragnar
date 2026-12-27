"""The host database keeps one connection open; nothing else may change."""
import os
import shutil
import sqlite3
import subprocess
import sys
import threading

import pytest

import db_manager
from db_manager import DatabaseManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen


@pytest.fixture
def db(tmp_path):
    d = DatabaseManager(db_path=str(tmp_path / 'a.db'), currentdir=str(tmp_path), data_root=str(tmp_path))
    yield d
    d.close()


def ips(d):
    return sorted(h['ip'] for h in d.get_all_hosts())


def add(d, n):
    d.upsert_host(mac=f'aa:bb:cc:00:00:{n:02x}', ip=f'10.0.0.{n}')


def test_one_connection_serves_many_calls(db, monkeypatch):
    opened, real = [], sqlite3.connect
    monkeypatch.setattr(db_manager.sqlite3, 'connect', lambda *a, **k: opened.append(a) or real(*a, **k))
    db._drop_connection()
    for n in range(1, 21):
        add(db, n)
        db.update_ping_status(f'aa:bb:cc:00:00:{n:02x}', success=True)
    assert len(ips(db)) == 20 and len(opened) == 1


def test_other_connections_see_every_write_at_once(db):
    add(db, 1)
    with sqlite3.connect(db.db_path, timeout=1) as other:
        assert other.execute('SELECT count(*) FROM hosts').fetchone()[0] == 1
        other.execute("UPDATE hosts SET ip='10.9.9.9'")
    other.close()
    assert ips(db) == ['10.9.9.9']


def test_an_error_rolls_back_and_the_next_call_works(db):
    add(db, 1)
    for boom in (ValueError, sqlite3.OperationalError):
        with pytest.raises(boom):
            with db.get_connection() as conn:
                conn.execute("DELETE FROM hosts")
                raise boom('x')
        assert ips(db) == ['10.0.0.1']
    with pytest.raises(sqlite3.OperationalError):
        with db.get_connection() as conn:
            conn.execute("DELETE FROM hosts")
            conn.execute("SELECT * FROM no_such_table")
    assert ips(db) == ['10.0.0.1']


def test_a_nested_call_does_not_commit_the_outer_one(db):
    add(db, 1)
    with pytest.raises(RuntimeError):
        with db.get_connection() as conn:
            conn.execute("SELECT 1")
            with db.get_connection() as inner:
                assert inner is not conn
                assert inner.execute('SELECT count(*) FROM hosts').fetchone()[0] == 1
            conn.execute("DELETE FROM hosts")
            raise RuntimeError
    assert ips(db) == ['10.0.0.1']


def test_a_replaced_or_deleted_file_is_opened_again(db, tmp_path):
    add(db, 1)
    other = DatabaseManager(db_path=str(tmp_path / 'b.db'), currentdir=str(tmp_path), data_root=str(tmp_path))
    add(other, 7)
    other.close()
    assert not os.path.exists(str(tmp_path / 'b.db-wal'))
    db._drop_connection()
    ips(db)                                             # open again, then swap underneath
    for part in ('-wal', '-shm'):
        if os.path.exists(db.db_path + part):
            os.remove(db.db_path + part)
    os.replace(tmp_path / 'b.db', db.db_path)
    assert ips(db) == ['10.0.0.7']


def test_switching_network_switches_database(db, tmp_path):
    add(db, 1)
    second = tmp_path / 'net2'
    db.configure_storage(str(second), str(second / 'n.db'))
    assert ips(db) == []
    add(db, 2)
    db.configure_storage(str(tmp_path), str(tmp_path / 'a.db'))
    assert ips(db) == ['10.0.0.1']


def test_after_close_the_file_is_complete_and_nothing_keeps_it_open(db, tmp_path):
    add(db, 1)
    db.close()                                          # before it is encrypted
    assert not os.path.exists(db.db_path + '-wal')
    copy = tmp_path / 'copy.db'
    shutil.copy(db.db_path, copy)
    with sqlite3.connect(copy) as conn:
        assert conn.execute('SELECT ip FROM hosts').fetchall() == [('10.0.0.1',)]
    conn.close()
    add(db, 2)                                          # a late thread still works,
    assert db._conn is None                             # and leaves nothing open
    assert not os.path.exists(db.db_path + '-wal')


def test_closing_inside_a_running_call_closes_right_after_it(db):
    with db.get_connection() as conn:
        db.close()
        conn.execute("INSERT INTO hosts (mac, ip) VALUES ('aa:aa:aa:aa:aa:aa', '10.0.0.5')")
    assert db._conn is None and ips(db) == ['10.0.0.5']
    assert not os.path.exists(db.db_path + '-wal')


def test_a_handle_for_another_network_leaves_nothing_open(db, tmp_path):
    add(db, 3)
    other = DatabaseManager(db_path=db.db_path, currentdir=str(tmp_path), data_root=str(tmp_path),
                            keep_open=False)
    assert ips(other) == ['10.0.0.3'] and other._conn is None


def test_the_journal_is_folded_in_while_writing(db, tmp_path, monkeypatch):
    monkeypatch.setattr(db_manager, 'WAL_FOLD_SECONDS', 0)
    add(db, 1)
    copy = tmp_path / 'copy.db'
    shutil.copy(db.db_path, copy)                       # the .db alone, as the update script does
    with sqlite3.connect(copy) as conn:
        assert conn.execute('SELECT count(*) FROM hosts').fetchone()[0] == 1
    conn.close()


def test_a_killed_process_loses_no_committed_write(tmp_path):
    code = ("import os,signal,sys; from db_manager import DatabaseManager\n"
            f"d=DatabaseManager(db_path={str(tmp_path / 'k.db')!r},currentdir={str(tmp_path)!r},data_root={str(tmp_path)!r})\n"
            "[d.upsert_host(mac='aa:bb:cc:00:01:%02x'%n, ip='10.0.1.%d'%n) for n in range(30)]\n"
            "os.kill(os.getpid(), signal.SIGKILL)")
    subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, timeout=60)
    d = DatabaseManager(db_path=str(tmp_path / 'k.db'), currentdir=str(tmp_path), data_root=str(tmp_path))
    assert len(ips(d)) == 30
    d.close()


def test_threads_share_it_safely(db):
    errors = []

    def work(base):
        try:
            for n in range(25):
                add(db, base + n)
                db.get_all_hosts()
        except Exception as e:                          # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=work, args=(b,)) for b in (0, 50, 100, 150)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert not errors and len(ips(db)) == 100


def test_the_legacy_database_moves_with_its_journal(tmp_path):
    storage = pytest.importorskip('network_storage')
    data = tmp_path / 'data'
    data.mkdir()
    conn = sqlite3.connect(data / 'ragnar.db')
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('CREATE TABLE t(x)')
    conn.execute('INSERT INTO t VALUES (5)')
    conn.commit()
    for part in ('', '-wal', '-shm'):                   # as a hard stop leaves them
        shutil.copy(str(data / 'ragnar.db') + part, str(tmp_path / 'saved') + part)
    conn.close()
    for part in ('', '-wal', '-shm'):
        shutil.copy(str(tmp_path / 'saved') + part, str(data / 'ragnar.db') + part)
    manager = storage.NetworkStorageManager(str(data))
    slug = manager._slugify(manager.default_ssid)
    with sqlite3.connect(data / 'networks' / slug / 'db' / f'{slug}.db') as moved:
        assert moved.execute('SELECT x FROM t').fetchall() == [(5,)]
    moved.close()
