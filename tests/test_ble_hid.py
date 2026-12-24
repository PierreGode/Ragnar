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


def test_execute_on_ble_hid_sends_keyboard_and_mouse_reports():
    # Import parser without requiring real bluetooth stack.
    import os
    import sys
    here = os.path.dirname(__file__)
    for cand in (os.path.join(here, '..', 'python'), os.path.join(here, '..')):
        if os.path.exists(os.path.join(cand, 'rubber_ducky.py')):
            sys.path.insert(0, os.path.abspath(cand))
            break
    from rubber_ducky import RubberDuckyScript

    class FakeHid:
        def __init__(self):
            self.kbd = []
            self.mouse = []
        def send_keyboard(self, modifiers=0, keys=None):
            self.kbd.append((modifiers, list(keys or [])))
            return True
        def send_mouse(self, buttons=0, x=0, y=0, wheel=0):
            self.mouse.append((buttons, x, y, wheel))
            return True

    hid = FakeHid()
    duck = RubberDuckyScript()
    ok = duck.parse_ducky_format("STRING hi\nMOUSE_MOVE 5 -3\nMOUSE_CLICK LEFT\n")
    assert ok, duck.errors
    res = duck.execute_on_ble_hid(hid, timeout=5)
    assert res['success'] is True
    # 'h' and 'i' each produce press+release (4 reports) plus possible shifts; just ensure we got some keyboard traffic.
    assert len(hid.kbd) >= 4
    assert (0, 5, -3, 0) in hid.mouse
    # click: down then up
    assert (1, 0, 0, 0) in hid.mouse
    assert (0, 0, 0, 0) in hid.mouse


def test_advertised_service_uuid_is_hid_only():
    # macOS/CoreBluetooth discover the HID service from the advertisement;
    # Device Information and Battery are found over GATT.
    assert ble_hid.HID_ADVERTISED_SERVICE_UUIDS == [ble_hid.UUID_HID_SERVICE]


def test_characteristic_flags_require_encryption_for_hid():
    # HOGP says every supported HID service characteristic requires an
    # encrypted link; BlueZ exposes these as encrypt-* flags.
    assert 'encrypt-read' in ble_hid.CHAR_FLAGS_REPORT_MAP
    assert 'encrypt-read' in ble_hid.CHAR_FLAGS_HID_INFO
    assert 'encrypt-read' in ble_hid.CHAR_FLAGS_PNP_ID
    assert 'encrypt-notify' in ble_hid.CHAR_FLAGS_REPORT_INPUT
    assert 'encrypt-write' in ble_hid.CHAR_FLAGS_REPORT_OUTPUT


def test_report_reference_descriptor_flags():
    assert ble_hid.REPORT_REF_DESC_FLAGS == ['read', 'encrypt-read']


def test_pairable_turned_off_predicate():
    # The BLE HID mode must re-assert Pairable=True when a desktop widget
    # switches the adapter back to Pairable=False.
    assert ble_hid.pairable_turned_off('org.bluez.Adapter1', {'Pairable': False}) is True
    assert ble_hid.pairable_turned_off('org.bluez.Adapter1', {'Pairable': True}) is False
    assert ble_hid.pairable_turned_off('org.bluez.Adapter1', {}) is False
    assert ble_hid.pairable_turned_off('org.freedesktop.DBus.Properties', {'Pairable': False}) is False


def test_ble_hid_keeps_pairable_on_and_watches_adapter_props():
    # Source-level check: while the HID mode runs the code registers a
    # PropertiesChanged receiver that forces Pairable=True, and removes it
    # on stop (paired with the restore of the previous Pairable value).
    import os
    src = open(os.path.join(os.path.dirname(__file__), '..', 'ble_hid.py')).read()
    assert "def on_adapter_pairable_off" in src
    assert "pairable_turned_off(interface, changed)" in src
    assert "bus.add_signal_receiver(" in src
    assert "bus.remove_signal_receiver(" in src
    # The remove must happen next to the Pairable restore.
    idx_remove = src.find("bus.remove_signal_receiver(")
    idx_restore = src.find("props.Set(ADAPTER, 'Pairable', prev_pairable)")
    assert idx_remove != -1 and idx_restore != -1 and idx_remove < idx_restore
