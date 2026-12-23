import ble_hid


def test_keyboard_report_layout():
    r = ble_hid.keyboard_report(modifiers=0x05, keys=[4, 5, 6, 7, 8, 9, 10])
    assert r == bytes([0x05, 0x00, 4, 5, 6, 7, 8, 9])
    assert len(ble_hid.keyboard_report()) == 8


def test_mouse_report_clamps_and_masks():
    assert ble_hid.mouse_report(buttons=0xFF, x=200, y=-200, wheel=1) == bytes([0x07, 127, 0x81, 1])
    assert ble_hid.mouse_report() == bytes([0, 0, 0, 0])


def test_start_gate_requires_opt_in():
    ok, reason = ble_hid.start_gate({}, mobile_link_running=False)
    assert not ok
    assert 'opt-in' in reason.lower()


def test_start_gate_refuses_when_mobile_link_running():
    ok, reason = ble_hid.start_gate({'ble_hid_enabled': True}, mobile_link_running=True)
    assert not ok
    assert 'Mobile over Bluetooth' in reason


def test_start_gate_allows_when_enabled_and_no_mobile_link():
    ok, reason = ble_hid.start_gate({'ble_hid_enabled': True}, mobile_link_running=False)
    assert ok
    assert reason == ''


def test_report_map_contains_keyboard_and_mouse_ids():
    assert bytes([0x85, ble_hid.REPORT_ID_KEYBOARD]) in ble_hid.REPORT_MAP
    assert bytes([0x85, ble_hid.REPORT_ID_MOUSE]) in ble_hid.REPORT_MAP


def test_status_shape_defaults():
    p = ble_hid.BleHidPeripheral(hci='hci9', name='Ragnar-HID-test')
    st = p.status()
    assert st['running'] is False
    assert st['starting'] is False
    assert st['adapter'] == 'hci9'
    assert st['experimental'] is True
