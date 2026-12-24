import pytest


@pytest.fixture
def webapp(monkeypatch):
    try:
        import webapp_modern as module
    except Exception as exc:
        pytest.skip(f'webapp_modern unimportable: {exc}')
    monkeypatch.setattr(module.shared_data, 'save_config', lambda: None)
    monkeypatch.setattr(module.auth_mgr, 'is_configured', lambda: False)
    return module


def test_ble_toggle_refuses_when_hid_running(webapp, monkeypatch):
    webapp.shared_data.config['ble_enabled'] = False
    webapp.shared_data.config['ble_hid_enabled'] = True
    monkeypatch.setattr(webapp, '_ble_hid_is_running', lambda: True)
    client = webapp.app.test_client()
    resp = client.post('/api/ble/toggle', json={'enabled': True})
    assert resp.status_code == 400
    body = resp.get_json()
    assert body['enabled'] is False
    assert 'BLE HID' in body['error']


def test_ble_hid_execute_parse_only(webapp, monkeypatch):
    webapp.shared_data.config['ble_hid_enabled'] = True
    class FakeSrv:
        def status(self): return {'running': True}
    with webapp._ble_hid_lock:
        webapp._ble_hid_server = FakeSrv()
    client = webapp.app.test_client()
    resp = client.post('/api/ble/hid/execute', json={'content': 'STRING hi\nENTER\n', 'parse_only': True})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body['success'] is True
    assert body['parse_only'] is True
    assert body['commands'] >= 2


def test_ble_hid_mouse_not_subscribed_returns_500(webapp, monkeypatch):
    class FakeSrv:
        def status(self): return {'running': True}
        def send_mouse(self, *a, **k): return False
    with webapp._ble_hid_lock:
        webapp._ble_hid_server = FakeSrv()
    client = webapp.app.test_client()
    resp = client.post('/api/ble/hid/mouse', json={'x': 1, 'y': 2})
    assert resp.status_code == 500
    assert 'failed' in resp.get_json()['error'].lower()
