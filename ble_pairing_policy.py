"""Small, side-effect-free helpers for BlueZ adapter Pairable policy.

Mobile link (ble_peripheral.py) must keep Pairable=False.
BLE HID (ble_hid.py) must keep Pairable=True while active.
These predicates are shared so the policy logic is not duplicated.
"""

ADAPTER_IFACE = 'org.bluez.Adapter1'


def pairable_turned_on(interface, changed) -> bool:
    """An adapter PropertiesChanged signal that switches pairing on."""
    return str(interface) == ADAPTER_IFACE and bool((changed or {}).get('Pairable', False))


def pairable_turned_off(interface, changed) -> bool:
    """An adapter PropertiesChanged signal that switches pairing off."""
    return str(interface) == ADAPTER_IFACE and 'Pairable' in (changed or {}) and not bool((changed or {}).get('Pairable'))
