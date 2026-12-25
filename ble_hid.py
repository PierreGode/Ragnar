#!/usr/bin/env python3
"""
ble_hid.py — experimental BLE HID over GATT (HOGP) peripheral for Ragnar.

This is an OPT-IN, EXPERIMENTAL feature. It is off by default and must not be
started by default Bluetooth mobile-link flows. It exposes a keyboard + mouse
HID service (0x1812) so a host can pair/connect wirelessly.

Safety / compatibility notes:
- Off by default (`ble_hid_enabled` config). Existing mobile link remains the
  default and is unchanged unless HID mode is explicitly enabled.
- Runs as a separate BlueZ GATT application/advertisement (different D-Bus
  paths) from the mobile link peripheral.
- HID usually requires pairing/bonding on the host. This mode therefore does
  NOT force the adapter Pairable=False. Use only when you intentionally want a
  wireless HID device.
- Do not run this at the same time as the mobile link peripheral on the same
  adapter; they contend for advertising/adapter policy. The web API refuses to
  start both on one adapter.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import Optional
from ble_pairing_policy import ADAPTER_IFACE, pairable_turned_off

# Standard Bluetooth SIG UUIDs (HOGP)
UUID_HID_SERVICE = '00001812-0000-1000-8000-00805f9b34fb'
UUID_DEVICE_INFO = '0000180a-0000-1000-8000-00805f9b34fb'
UUID_BATTERY = '0000180f-0000-1000-8000-00805f9b34fb'
UUID_REPORT = '00002a4d-0000-1000-8000-00805f9b34fb'
UUID_REPORT_MAP = '00002a4b-0000-1000-8000-00805f9b34fb'
UUID_HID_INFO = '00002a4a-0000-1000-8000-00805f9b34fb'
UUID_HID_CONTROL = '00002a4c-0000-1000-8000-00805f9b34fb'
UUID_PROTOCOL_MODE = '00002a4e-0000-1000-8000-00805f9b34fb'
UUID_REPORT_REF = '00002908-0000-1000-8000-00805f9b34fb'
UUID_BATTERY_LEVEL = '00002a19-0000-1000-8000-00805f9b34fb'
UUID_PNP_ID = '00002a50-0000-1000-8000-00805f9b34fb'
UUID_MANUFACTURER = '00002a29-0000-1000-8000-00805f9b34fb'

# Report IDs
REPORT_ID_KEYBOARD = 1
REPORT_ID_MOUSE = 2

# Keyboard boot report descriptor (Report ID 1) + mouse report (Report ID 2)
REPORT_MAP = bytes([
    # Keyboard
    0x05, 0x01,       # Usage Page (Generic Desktop)
    0x09, 0x06,       # Usage (Keyboard)
    0xA1, 0x01,       # Collection (Application)
    0x85, REPORT_ID_KEYBOARD,  # Report ID (1)
    0x05, 0x07,       # Usage Page (Key Codes)
    0x19, 0xE0,       # Usage Minimum (224)
    0x29, 0xE7,       # Usage Maximum (231)
    0x15, 0x00,       # Logical Minimum (0)
    0x25, 0x01,       # Logical Maximum (1)
    0x75, 0x01,       # Report Size (1)
    0x95, 0x08,       # Report Count (8)
    0x81, 0x02,       # Input (Data, Variable, Absolute) ; Modifiers
    0x95, 0x01,       # Report Count (1)
    0x75, 0x08,       # Report Size (8)
    0x81, 0x03,       # Input (Constant) ; Reserved
    0x95, 0x05,       # Report Count (5)
    0x75, 0x01,       # Report Size (1)
    0x05, 0x08,       # Usage Page (LEDs)
    0x19, 0x01,       # Usage Minimum (1)
    0x29, 0x05,       # Usage Maximum (5)
    0x91, 0x02,       # Output (Data, Variable, Absolute) ; LEDs
    0x95, 0x01,       # Report Count (1)
    0x75, 0x03,       # Report Size (3)
    0x91, 0x03,       # Output (Constant)
    0x95, 0x06,       # Report Count (6)
    0x75, 0x08,       # Report Size (8)
    0x15, 0x00,       # Logical Minimum (0)
    0x25, 0x65,       # Logical Maximum (101)
    0x05, 0x07,       # Usage Page (Key Codes)
    0x19, 0x00,       # Usage Minimum (0)
    0x29, 0x65,       # Usage Maximum (101)
    0x81, 0x00,       # Input (Data, Array)
    0xC0,             # End Collection
    # Mouse
    0x05, 0x01,       # Usage Page (Generic Desktop)
    0x09, 0x02,       # Usage (Mouse)
    0xA1, 0x01,       # Collection (Application)
    0x09, 0x01,       #   Usage (Pointer)
    0xA1, 0x00,       #   Collection (Physical)
    0x85, REPORT_ID_MOUSE,  # Report ID (2)
    0x05, 0x09,       #     Usage Page (Buttons)
    0x19, 0x01,       #     Usage Minimum (1)
    0x29, 0x03,       #     Usage Maximum (3)
    0x15, 0x00,       #     Logical Minimum (0)
    0x25, 0x01,       #     Logical Maximum (1)
    0x95, 0x03,       #     Report Count (3)
    0x75, 0x01,       #     Report Size (1)
    0x81, 0x02,       #     Input (Data,Var,Abs)
    0x95, 0x01,       #     Report Count (1)
    0x75, 0x05,       #     Report Size (5)
    0x81, 0x03,       #     Input (Const)
    0x05, 0x01,       #     Usage Page (Generic Desktop)
    0x09, 0x30,       #     Usage (X)
    0x09, 0x31,       #     Usage (Y)
    0x09, 0x38,       #     Usage (Wheel)
    0x15, 0x81,       #     Logical Minimum (-127)
    0x25, 0x7F,       #     Logical Maximum (127)
    0x75, 0x08,       #     Report Size (8)
    0x95, 0x03,       #     Report Count (3)
    0x81, 0x06,       #     Input (Data,Var,Rel)
    0xC0,             #   End Collection
    0xC0,             # End Collection
])

# HID Information: bcdHID 1.11, country 0, flags 0x02 (normally connectable)
HID_INFO = bytes([0x11, 0x01, 0x00, 0x02])
# PnP ID: vendor source USB(2), VID 0x1915 (Nordic sample) is not ours; use
# 0x0000/0x0000/0x0001 as generic placeholder for experimental local device.
PNP_ID = bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00])

# Advertisement and characteristic flag constants for the HOGP peripheral.
# Only the HID service is advertised; the Device Information and Battery
# services are discovered over GATT after the bond/encryption is established.
HID_ADVERTISED_SERVICE_UUIDS = [UUID_HID_SERVICE]
CHAR_FLAGS_PROTOCOL_MODE = ['read', 'write', 'encrypt-read', 'encrypt-write']
CHAR_FLAGS_HID_INFO = ['read', 'encrypt-read']
CHAR_FLAGS_REPORT_MAP = ['read', 'encrypt-read']
CHAR_FLAGS_HID_CONTROL = ['write', 'encrypt-write']
CHAR_FLAGS_REPORT_INPUT = ['read', 'notify', 'encrypt-read', 'encrypt-notify']
CHAR_FLAGS_REPORT_OUTPUT = ['read', 'write', 'encrypt-read', 'encrypt-write']
CHAR_FLAGS_PNP_ID = ['read', 'encrypt-read']
CHAR_FLAGS_MANUFACTURER = ['read', 'encrypt-read']
CHAR_FLAGS_BATTERY = ['read', 'notify', 'encrypt-read', 'encrypt-notify']
REPORT_REF_DESC_FLAGS = ['read', 'encrypt-read']


def keyboard_report(modifiers: int = 0, keys: list[int] | None = None) -> bytes:
    """8-byte keyboard input report (no report ID, as carried in Report char)."""
    keys = list(keys or [])[:6]
    keys += [0] * (6 - len(keys))
    return bytes([modifiers & 0xFF, 0x00] + [k & 0xFF for k in keys])


def mouse_report(buttons: int = 0, x: int = 0, y: int = 0, wheel: int = 0) -> bytes:
    """4-byte mouse input report (no report ID)."""

    def clamp(v: int) -> int:
        return max(-127, min(127, int(v))) & 0xFF

    return bytes([buttons & 0x07, clamp(x), clamp(y), clamp(wheel)])


def config_enabled(config: dict | None) -> bool:
    cfg = config or {}
    return bool(cfg.get('ble_hid_enabled', False))


def start_gate(config: dict | None, mobile_link_running: bool = False) -> tuple[bool, str]:
    """Return (ok, reason). Pure decision helper for tests/UI."""
    if not config_enabled(config):
        return False, 'BLE HID is disabled (experimental opt-in).'
    if mobile_link_running:
        return False, ('BLE HID is experimental and cannot run while the Mobile '
                       'over Bluetooth link is active on the same adapter. '
                       'Disable Mobile over Bluetooth first.')
    return True, ''


class BleHidPeripheral:
    """Minimal BlueZ HOGP peripheral. Experimental and opt-in only."""

    def __init__(self, hci: str = 'hci0', logger=None, name: str = 'Ragnar-HID'):
        self.hci = hci
        self.logger = logger
        self.name = name
        self._thread: Optional[threading.Thread] = None
        self._mainloop = None
        self._glib = None
        self._bus = None
        self._error: Optional[str] = None
        self._running = False
        self._ready = threading.Event()
        self._stop_requested = False
        self._stage = 'stopped'
        self._last_error_at: Optional[str] = None
        # Last reports for ReadValue
        self._kbd_report = keyboard_report()
        self._mouse_report = mouse_report()
        # Characteristic objects set by loop for notifications
        self._kbd_input_ch = None
        self._mouse_input_ch = None
        self._registered = []

    def _log(self, msg: str, level: str = 'info') -> None:
        if self.logger is not None:
            getattr(self.logger, level, self.logger.info)(f'[ble-hid] {msg}')

    def status(self) -> dict:
        t = self._thread
        starting = bool(not self._running and self._error is None and t is not None and t.is_alive())
        kbd = self._kbd_input_ch
        mouse = self._mouse_input_ch
        return {
            'running': self._running,
            'starting': starting,
            'error': self._error,
            'last_error_at': self._last_error_at,
            'stage': self._stage,
            'thread_alive': bool(t is not None and t.is_alive()),
            'stop_requested': self._stop_requested,
            'adapter': self.hci,
            'name': self.name,
            'experimental': True,
            'profile': 'HOGP keyboard+mouse',
            'keyboard_subscribed': bool(getattr(kbd, 'notifying', False)),
            'mouse_subscribed': bool(getattr(mouse, 'notifying', False)),
        }

    def start(self, timeout: float = 8.0) -> bool:
        if self._running:
            return True
        self._error = None
        self._last_error_at = None
        self._stop_requested = False
        self._stage = 'starting'
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name='ble-hid', daemon=True)
        self._thread.start()
        self._ready.wait(timeout)
        if not self._running and self._error is None:
            t = self._thread
            if t is not None and t.is_alive():
                self._error = f'BLE HID start timed out after {timeout:.1f}s (BlueZ still registering)'
                self._last_error_at = datetime.utcnow().isoformat() + 'Z'
                self._stage = 'timeout'
        return self._running and self._error is None

    def stop(self) -> None:
        self._stop_requested = True
        self._stage = 'stopping'
        if self._mainloop is not None:
            try:
                self._mainloop.quit()
            except Exception:
                pass
        self._running = False
        t = self._thread
        if t is not None and t is not threading.current_thread() and t.is_alive():
            t.join(timeout=6)
        self._stage = 'stopped'

    def send_keyboard(self, modifiers: int = 0, keys: list[int] | None = None) -> bool:
        report = keyboard_report(modifiers, keys)
        self._kbd_report = report
        ch = self._kbd_input_ch
        if not self._running or ch is None or not getattr(ch, 'notifying', False):
            return False
        try:
            self._glib.idle_add(ch.notify_report, report)
            return True
        except Exception:
            return False

    def send_mouse(self, buttons: int = 0, x: int = 0, y: int = 0, wheel: int = 0) -> bool:
        report = mouse_report(buttons, x, y, wheel)
        self._mouse_report = report
        ch = self._mouse_input_ch
        if not self._running or ch is None or not getattr(ch, 'notifying', False):
            return False
        try:
            self._glib.idle_add(ch.notify_report, report)
            return True
        except Exception:
            return False

    def _run_loop(self) -> None:
        self._stage = 'initializing'
        try:
            import dbus
            import dbus.mainloop.glib
            import dbus.service
            from gi.repository import GLib
        except ImportError as e:
            self._error = f'BLE HID needs python3-gi and python3-dbus: {e}'
            self._last_error_at = datetime.utcnow().isoformat() + 'Z'
            self._stage = 'error'
            self._ready.set()
            return

        try:
            dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
            bus = dbus.SystemBus(private=True)
            try:
                bus.set_exit_on_disconnect(False)
            except Exception:
                pass
            self._bus = bus
            self._glib = GLib

            BLUEZ = 'org.bluez'
            OM = 'org.freedesktop.DBus.ObjectManager'
            PROPS = 'org.freedesktop.DBus.Properties'
            GATT_MANAGER = 'org.bluez.GattManager1'
            GATT_SERVICE = 'org.bluez.GattService1'
            GATT_CHRC = 'org.bluez.GattCharacteristic1'
            GATT_DESC = 'org.bluez.GattDescriptor1'
            LE_ADV_MANAGER = 'org.bluez.LEAdvertisingManager1'
            LE_ADV = 'org.bluez.LEAdvertisement1'
            ADAPTER = 'org.bluez.Adapter1'

            class App(dbus.service.Object):
                def __init__(self, bus, services):
                    self.path = '/one/gode/ragnar/blehid'
                    self.services = services
                    super().__init__(bus, self.path)

                @dbus.service.method(OM, out_signature='a{oa{sa{sv}}}')
                def GetManagedObjects(self):
                    resp = {}
                    for svc in self.services:
                        resp[svc.path] = svc.props()
                        for ch in svc.chars:
                            resp[ch.path] = ch.props()
                            for d in ch.descs:
                                resp[d.path] = d.props()
                    return resp

            class Svc(dbus.service.Object):
                def __init__(self, bus, idx, uuid, primary=True):
                    self.path = f'/one/gode/ragnar/blehid/svc{idx}'
                    self.uuid = uuid
                    self.primary = primary
                    self.chars = []
                    super().__init__(bus, self.path)

                def props(self):
                    return {GATT_SERVICE: {
                        'UUID': self.uuid,
                        'Primary': dbus.Boolean(self.primary),
                        'Characteristics': dbus.Array([c.path for c in self.chars], signature='o'),
                    }}

                @dbus.service.method(GATT_SERVICE, in_signature='s', out_signature='a{sv}')
                def GetAll(self, iface):
                    if iface != GATT_SERVICE:
                        raise dbus.exceptions.DBusException('org.freedesktop.DBus.Error.InvalidArgs')
                    return self.props()[GATT_SERVICE]

            class Ch(dbus.service.Object):
                def __init__(self, bus, svc, idx, uuid, flags, value=b''):
                    self.path = f'{svc.path}/ch{idx}'
                    self.uuid = uuid
                    self.flags = flags
                    self.value = bytes(value)
                    self.notifying = False
                    self.descs = []
                    self.svc = svc
                    super().__init__(bus, self.path)

                def props(self):
                    p = {
                        'Service': dbus.ObjectPath(self.svc.path),
                        'UUID': self.uuid,
                        'Flags': dbus.Array(self.flags, signature='s'),
                    }
                    if self.descs:
                        p['Descriptors'] = dbus.Array([d.path for d in self.descs], signature='o')
                    return {GATT_CHRC: p}

                @dbus.service.method(GATT_CHRC, in_signature='s', out_signature='a{sv}')
                def GetAll(self, iface):
                    if iface != GATT_CHRC:
                        raise dbus.exceptions.DBusException('org.freedesktop.DBus.Error.InvalidArgs')
                    return self.props()[GATT_CHRC]

                @dbus.service.method(GATT_CHRC, in_signature='a{sv}', out_signature='ay')
                def ReadValue(self, options):
                    return dbus.Array([dbus.Byte(b) for b in self.value], signature='y')

                @dbus.service.method(GATT_CHRC, in_signature='aya{sv}')
                def WriteValue(self, value, options):
                    self.value = bytes(value)

                @dbus.service.method(GATT_CHRC)
                def StartNotify(self):
                    self.notifying = True

                @dbus.service.method(GATT_CHRC)
                def StopNotify(self):
                    self.notifying = False

                @dbus.service.signal(PROPS, signature='sa{sv}as')
                def PropertiesChanged(self, interface, changed, invalidated):
                    pass

                def notify_report(self, report: bytes):
                    self.value = bytes(report)
                    if not self.notifying:
                        return False
                    try:
                        self.PropertiesChanged(GATT_CHRC, {
                            'Value': dbus.Array([dbus.Byte(b) for b in report], signature='y')
                        }, [])
                    except Exception:
                        return False
                    return True

            class Desc(dbus.service.Object):
                def __init__(self, bus, ch, idx, uuid, flags, value=b''):
                    self.path = f'{ch.path}/desc{idx}'
                    self.uuid = uuid
                    self.flags = flags
                    self.value = bytes(value)
                    self.ch = ch
                    super().__init__(bus, self.path)

                def props(self):
                    return {GATT_DESC: {
                        'Characteristic': dbus.ObjectPath(self.ch.path),
                        'UUID': self.uuid,
                        'Flags': dbus.Array(self.flags, signature='s'),
                    }}

                @dbus.service.method(GATT_DESC, in_signature='s', out_signature='a{sv}')
                def GetAll(self, iface):
                    if iface != GATT_DESC:
                        raise dbus.exceptions.DBusException('org.freedesktop.DBus.Error.InvalidArgs')
                    return self.props()[GATT_DESC]

                @dbus.service.method(GATT_DESC, in_signature='a{sv}', out_signature='ay')
                def ReadValue(self, options):
                    return dbus.Array([dbus.Byte(b) for b in self.value], signature='y')

            class Adv(dbus.service.Object):
                def __init__(self, bus, name):
                    self.path = '/one/gode/ragnar/blehid/adv0'
                    self.name = name
                    super().__init__(bus, self.path)

                def get_properties(self):
                    return {LE_ADV: {
                        'Type': 'peripheral',
                        'LocalName': dbus.String(self.name),
                        'ServiceUUIDs': dbus.Array(HID_ADVERTISED_SERVICE_UUIDS, signature='s'),
                        'Appearance': dbus.UInt16(0x03C1),  # Keyboard
                        'Discoverable': dbus.Boolean(True),
                    }}

                @dbus.service.method(LE_ADV, in_signature='s', out_signature='a{sv}')
                def GetAll(self, iface):
                    if iface != LE_ADV:
                        raise dbus.exceptions.DBusException('org.freedesktop.DBus.Error.InvalidArgs')
                    return self.get_properties()[LE_ADV]

                @dbus.service.method(LE_ADV)
                def Release(self):
                    pass

            # Build services
            hid = Svc(bus, 0, UUID_HID_SERVICE)
            info = Svc(bus, 1, UUID_DEVICE_INFO)
            batt = Svc(bus, 2, UUID_BATTERY)

            # HID characteristics
            proto = Ch(bus, hid, 0, UUID_PROTOCOL_MODE, CHAR_FLAGS_PROTOCOL_MODE, bytes([1]))
            hid_info = Ch(bus, hid, 1, UUID_HID_INFO, CHAR_FLAGS_HID_INFO, HID_INFO)
            report_map = Ch(bus, hid, 2, UUID_REPORT_MAP, CHAR_FLAGS_REPORT_MAP, REPORT_MAP)
            ctrl = Ch(bus, hid, 3, UUID_HID_CONTROL, CHAR_FLAGS_HID_CONTROL, bytes([0]))

            kbd = Ch(bus, hid, 4, UUID_REPORT, CHAR_FLAGS_REPORT_INPUT, keyboard_report())
            kbd.descs.append(Desc(bus, kbd, 0, UUID_REPORT_REF, REPORT_REF_DESC_FLAGS, bytes([REPORT_ID_KEYBOARD, 0x01])))
            mouse = Ch(bus, hid, 5, UUID_REPORT, CHAR_FLAGS_REPORT_INPUT, mouse_report())
            mouse.descs.append(Desc(bus, mouse, 0, UUID_REPORT_REF, REPORT_REF_DESC_FLAGS, bytes([REPORT_ID_MOUSE, 0x01])))
            # Keyboard LED output report (the Report Map describes an output
            # report with the same report id as the keyboard input report).
            out_kb = Ch(bus, hid, 6, UUID_REPORT, CHAR_FLAGS_REPORT_OUTPUT, bytes([0]))
            out_kb.descs.append(Desc(bus, out_kb, 0, UUID_REPORT_REF, REPORT_REF_DESC_FLAGS, bytes([REPORT_ID_KEYBOARD, 0x02])))
            hid.chars.extend([proto, hid_info, report_map, ctrl, kbd, mouse, out_kb])

            # Device info
            pnp = Ch(bus, info, 0, UUID_PNP_ID, CHAR_FLAGS_PNP_ID, PNP_ID)
            mfg = Ch(bus, info, 1, UUID_MANUFACTURER, CHAR_FLAGS_MANUFACTURER, b'Ragnar')
            info.chars.extend([pnp, mfg])

            # Battery
            lvl = Ch(bus, batt, 0, UUID_BATTERY_LEVEL, CHAR_FLAGS_BATTERY, bytes([100]))
            batt.chars.append(lvl)

            app = App(bus, [hid, info, batt])
            adv = Adv(bus, self.name)

            adapter_path = f'/org/bluez/{self.hci}'
            adapter = bus.get_object(BLUEZ, adapter_path)
            props = dbus.Interface(adapter, PROPS)
            gatt_mgr = dbus.Interface(adapter, GATT_MANAGER)
            adv_mgr = dbus.Interface(adapter, LE_ADV_MANAGER)

            try:
                props.Set(ADAPTER, 'Powered', dbus.Boolean(True))
            except Exception:
                pass

            # HID over GATT needs a bondable, pairable adapter and a pairing
            # agent that accepts Just Works. Without them macOS does not
            # pair the device and never completes the HID setup.
            try:
                current = props.GetAll('org.bluez.Adapter1')
                prev_pairable = current.get('Pairable', dbus.Boolean(True))
            except Exception:
                prev_pairable = dbus.Boolean(True)
            try:
                props.Set(ADAPTER, 'Pairable', dbus.Boolean(True))
            except Exception:
                pass

            # Keep Pairable on while the HID mode runs: desktop Bluetooth
            # widgets (wf-panel-pi, blueman) turn pairing back off, which
            # stops macOS from pairing the HID device.
            def on_adapter_pairable_off(interface, changed, invalidated):
                if not pairable_turned_off(interface, changed):
                    return
                try:
                    props.Set(ADAPTER, 'Pairable', dbus.Boolean(True))
                    self._log('something turned Bluetooth pairing off (a desktop '
                              'Bluetooth widget does this) — turned it back on; '
                              'the HID mode needs pairing')
                except Exception as _e:
                    self._log(f'could not turn pairing back on: {_e}', 'warning')

            try:
                bus.add_signal_receiver(
                    on_adapter_pairable_off, signal_name='PropertiesChanged',
                    dbus_interface=PROPS, bus_name=BLUEZ, path=adapter_path)
            except Exception as _e:
                self._log(f'cannot watch the pairing setting: {_e}', 'debug')

            AGENT_MANAGER = 'org.bluez.AgentManager1'
            AGENT = 'org.bluez.Agent1'

            class Agent(dbus.service.Object):
                def __init__(self, bus, path):
                    super().__init__(bus, path)

                @dbus.service.method(AGENT)
                def Release(self):
                    pass

                @dbus.service.method(AGENT, in_signature='os')
                def AuthorizeService(self, device, uuid):
                    pass

                @dbus.service.method(AGENT, in_signature='o', out_signature='s')
                def RequestPinCode(self, device):
                    return '0000'

                @dbus.service.method(AGENT, in_signature='o', out_signature='u')
                def RequestPasskey(self, device):
                    return dbus.UInt32(0)

                @dbus.service.method(AGENT, in_signature='ouq')
                def DisplayPasskey(self, device, passkey, entered):
                    pass

                @dbus.service.method(AGENT, in_signature='ou')
                def RequestConfirmation(self, device, passkey):
                    pass

                @dbus.service.method(AGENT, in_signature='o')
                def RequestAuthorization(self, device):
                    pass

                @dbus.service.method(AGENT)
                def Cancel(self):
                    pass

            agent_path = '/one/gode/ragnar/blehid/agent'
            agent = Agent(bus, agent_path)
            agent_manager = dbus.Interface(bus.get_object(BLUEZ, '/org/bluez'), AGENT_MANAGER)
            agent_manager.RegisterAgent(agent_path, 'NoInputNoOutput')
            agent_manager.RequestDefaultAgent(agent_path)

            self._mainloop = GLib.MainLoop()
            self._gatt_ready = False
            self._adv_ready = False

            def set_ready_if_ready():
                if self._gatt_ready and self._adv_ready:
                    self._running = True
                    self._ready.set()

            def on_app_ok():
                self._gatt_ready = True
                self._log('GATT app registered')
                set_ready_if_ready()

            def on_adv_ok():
                self._adv_ready = True
                self._kbd_input_ch = kbd
                self._mouse_input_ch = mouse
                self._log(f'BLE HID advertising as {self.name} on {self.hci}')
                set_ready_if_ready()

            def on_err(where, err):
                self._error = f'{where}: {err}'
                self._log(self._error, 'error')
                self._ready.set()
                try:
                    self._mainloop.quit()
                except Exception:
                    pass

            gatt_mgr.RegisterApplication(app.path, {}, reply_handler=on_app_ok,
                                         error_handler=lambda e: on_err('RegisterApplication', e))
            adv_mgr.RegisterAdvertisement(adv.path, {}, reply_handler=on_adv_ok,
                                          error_handler=lambda e: on_err('RegisterAdvertisement', e))

            GLib.timeout_add(500, lambda: (self._mainloop.quit(), False)[1] if self._stop_requested else True)
            self._mainloop.run()

            for fn in (
                lambda: adv_mgr.UnregisterAdvertisement(adv.path),
                lambda: gatt_mgr.UnregisterApplication(app.path),
            ):
                try:
                    fn()
                except Exception:
                    pass
            try:
                agent_manager.UnregisterAgent(agent.path)
            except Exception:
                pass
            try:
                bus.remove_signal_receiver(
                    on_adapter_pairable_off, signal_name='PropertiesChanged',
                    dbus_interface=PROPS, bus_name=BLUEZ, path=adapter_path)
            except Exception:
                pass
            try:
                props.Set(ADAPTER, 'Pairable', prev_pairable)
            except Exception:
                pass
            try:
                for svc in app.services:
                    for ch in svc.chars:
                        for d in ch.descs:
                            try:
                                d.remove_from_connection()
                            except Exception:
                                pass
                        try:
                            ch.remove_from_connection()
                        except Exception:
                            pass
                    try:
                        svc.remove_from_connection()
                    except Exception:
                        pass
                app.remove_from_connection()
                adv.remove_from_connection()
            except Exception:
                pass
        except Exception as e:
            self._error = str(e)
            self._log(f'failed: {e}', 'error')
            self._ready.set()
        finally:
            self._running = False
            try:
                if self._bus is not None:
                    self._bus.close()
            except Exception:
                pass
            self._bus = None
