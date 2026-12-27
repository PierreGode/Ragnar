"""Stop, start and log in again with login enabled: every host must survive."""
import os
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
pytest.importorskip('cryptography')
auth_manager = pytest.importorskip('auth_manager')
import db_manager  # noqa: E402


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(db_manager, '_db_instance', None)
    monkeypatch.setattr(auth_manager.AuthManager, 'get_hardware_fingerprint', lambda self: 'test-box')
    data = tmp_path / 'data'
    data.mkdir()
    shared = SimpleNamespace(datadir=str(data), currentdir=str(tmp_path))
    shared.db = db_manager.get_db(currentdir=str(tmp_path))
    assert shared.db.db_path == str(data / 'ragnar.db')
    yield shared
    db_manager.close_db()


def hosts(shared):
    return sorted(h['ip'] for h in shared.db.get_all_hosts())


def test_the_newest_rows_survive_a_stop_that_encrypts(box):
    auth = auth_manager.AuthManager(box)
    assert auth.setup('odin', 'Valhalla-2026!')['success']
    for n in range(1, 30):                              # newer than the first encrypted copy
        box.db.upsert_host(mac=f'aa:bb:cc:00:00:{n:02x}', ip=f'10.0.0.{n}')
    before = hosts(box)
    auth.shutdown_encrypt()
    assert auth._encrypted_at_shutdown
    assert sorted(f for f in os.listdir(box.datadir) if f.startswith('ragnar.db')) == ['ragnar.db.enc']

    # A background loop asks for the database before the process is gone ...
    db_manager.get_db(currentdir=box.currentdir).get_all_hosts()
    assert os.path.exists(auth.main_db_path)
    auth.shutdown_encrypt()                             # ... and the exit hook runs

    db_manager.close_db()                               # the next start
    box.db = db_manager.get_db(currentdir=box.currentdir)
    again = auth_manager.AuthManager(box)
    assert again.login('odin', 'Valhalla-2026!')['success']
    for _ in range(100):
        if again.db_ready:
            break
        time.sleep(0.1)
    assert hosts(box) == before and len(before) == 29
