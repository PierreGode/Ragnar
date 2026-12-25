import ble_pairing_policy


def test_pairable_turned_on_predicate():
    assert ble_pairing_policy.pairable_turned_on('org.bluez.Adapter1', {'Pairable': True}) is True
    assert ble_pairing_policy.pairable_turned_on('org.bluez.Adapter1', {'Pairable': False}) is False
    assert ble_pairing_policy.pairable_turned_on('org.bluez.Adapter1', {}) is False
    assert ble_pairing_policy.pairable_turned_on('org.freedesktop.DBus.Properties', {'Pairable': True}) is False


def test_pairable_turned_off_predicate():
    assert ble_pairing_policy.pairable_turned_off('org.bluez.Adapter1', {'Pairable': False}) is True
    assert ble_pairing_policy.pairable_turned_off('org.bluez.Adapter1', {'Pairable': True}) is False
    assert ble_pairing_policy.pairable_turned_off('org.bluez.Adapter1', {}) is False
    assert ble_pairing_policy.pairable_turned_off('org.freedesktop.DBus.Properties', {'Pairable': False}) is False


def test_ble_modules_share_policy_symbols():
    # Both modules should use the shared policy module (no duplicated logic).
    import ble_hid
    import ble_peripheral

    assert ble_hid.pairable_turned_off is ble_pairing_policy.pairable_turned_off
    assert ble_peripheral.pairable_turned_on is ble_pairing_policy.pairable_turned_on
    assert ble_hid.ADAPTER_IFACE == ble_pairing_policy.ADAPTER_IFACE
    assert ble_peripheral.ADAPTER_IFACE == ble_pairing_policy.ADAPTER_IFACE
