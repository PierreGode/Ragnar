#!/usr/bin/env python3
"""
ble_peripheral.py — the BlueZ GATT peripheral behind "Ragnar Mobile over
Bluetooth".

It advertises one service so the mobile app can find the box, and hosts the
characteristics of the Bluetooth link (ble_link.py), which carries the app's
requests over BLE when there is no network between phone and box. This module
owns the radio — adapter choice, advertising, the D-Bus objects; ble_link.py
owns the protocol and knows nothing about Bluetooth.

The service has three characteristics: a readable "this is a Ragnar" marker,
and the link's write and notify pair. Nothing readable before the link code is
proven says where the box is or what it runs.

Adapter contention
------------------
The onboard controller cannot reliably advertise as a peripheral while
:mod:`bt_scanner` is running an active discovery on the *same* adapter. This
service is therefore **off by default** (``ble_enabled``) and, when
several controllers are present, prefers one that is not the scanner's.

Standalone use
--------------
    python3 ble_peripheral.py doctor       # check prerequisites + try to advertise
    python3 ble_peripheral.py run          # register + advertise until Ctrl-C
    python3 ble_peripheral.py selftest     # register, verify, unregister
    python3 ble_peripheral.py info         # print the payloads, no Bluetooth
    python3 ble_peripheral.py bluez-setup  # BlueZ settings iPhones need (root)
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from typing import Callable, Optional

# ---------------------------------------------------------------------------
# GATT contract — these UUIDs are shared verbatim with the mobile app
# (src/ble.ts; the link's two characteristics are in ble_link.py). Do not
# change one side without the other.
# ---------------------------------------------------------------------------

SERVICE_UUID = 'fc453ae1-7464-49fb-9018-52ded4f4086d'
CHAR_DEVICE_INFO = '8c310633-e7a1-45e9-b5c5-f7a556d8b24b'

# Single ATT attribute maximum. Payloads are asserted against this so an
# oversized value is caught here, not silently truncated on the wire.
MAX_ATTR_BYTES = 512

BLUEZ = 'org.bluez'
DBUS_OM = 'org.freedesktop.DBus.ObjectManager'
DBUS_PROPS = 'org.freedesktop.DBus.Properties'
GATT_MANAGER = 'org.bluez.GattManager1'
GATT_SERVICE = 'org.bluez.GattService1'
GATT_CHRC = 'org.bluez.GattCharacteristic1'
LE_ADV_MANAGER = 'org.bluez.LEAdvertisingManager1'
LE_ADVERTISEMENT = 'org.bluez.LEAdvertisement1'
ADAPTER_IFACE = 'org.bluez.Adapter1'


# ===========================================================================
# Data providers — what the box tells a phone. All defensive: a failure to
# read one field must never take the service down.
# ===========================================================================


def _run(cmd: list[str], timeout: float = 4.0) -> str:
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return out.stdout
    except Exception:
        return ''


def _adapter_address(hci: str) -> str:
    """BD address of an adapter, uppercase, or '' if unknown."""
    out = _run(['hciconfig', hci])
    m = re.search(r'BD Address:\s*([0-9A-Fa-f:]{17})', out)
    return m.group(1).upper() if m else ''


def _box_id(hci: str) -> str:
    """Short stable id from the adapter address, e.g. 'b4e2'."""
    addr = _adapter_address(hci)
    if addr:
        return addr.replace(':', '')[-4:].lower()
    # Fall back to the machine-id so the name is still stable across reboots.
    try:
        with open('/etc/machine-id') as f:
            return f.read().strip()[-4:]
    except Exception:
        return '0000'


# Advertising interval while the link waits for the app, in units of 0.625 ms:
# 100-150 ms. The kernel default is 1.28 s, at which a phone can need most of
# its connect timeout just to catch one advertisement.
ADV_INTERVAL = (160, 240)


def set_fast_advertising(hci: str, interval=ADV_INTERVAL, root: str = '/sys/kernel/debug/bluetooth') -> bool:
    """Ask the controller for short advertising intervals. True when both were set."""
    lo, hi = interval
    base = os.path.join(root, hci)
    try:
        with open(os.path.join(base, 'adv_max_interval')) as fh:
            current_max = int(fh.read().strip() or 0)
        # The kernel refuses min > max, so write them in the order that keeps
        # the pair valid at every step.
        order = [('adv_min_interval', lo), ('adv_max_interval', hi)]
        if lo > current_max:
            order.reverse()
        for name, value in order:
            with open(os.path.join(base, name), 'w') as fh:
                fh.write(str(value))
        return True
    except (OSError, ValueError):
        return False


def is_phone_class(cls) -> bool:
    """A Bluetooth Class of Device whose major class is Computer or Phone."""
    try:
        return ((int(cls) >> 8) & 0x1F) in (1, 2)
    except (TypeError, ValueError):
        return False


def stale_phone_pairings(objects: dict, adapter_path: str) -> list:
    """Paired phones/tablets/computers under an adapter, from GetManagedObjects.

    The app talks to the unit over an open GATT link secured by the link code;
    no pairing is involved. A phone that is still paired from an earlier
    release keeps its saved copy of the unit's services and never sees the
    link characteristics, so those pairings are removed when the link starts.
    """
    out = []
    for path, ifaces in objects.items():
        dev = ifaces.get('org.bluez.Device1')
        if not dev or not str(path).startswith(adapter_path + '/'):
            continue
        if bool(dev.get('Paired')) and 'Class' in dev and is_phone_class(dev.get('Class')):
            out.append((str(path), str(dev.get('Alias') or dev.get('Address') or path)))
    return out


def pairable_turned_on(interface, changed) -> bool:
    """An adapter PropertiesChanged signal that switches pairing on."""
    return str(interface) == ADAPTER_IFACE and bool((changed or {}).get('Pairable', False))


def drop_phone_pairings(bus, adapter_path: str, log=None) -> int:
    """Remove the pairings ``stale_phone_pairings`` finds. Returns how many."""
    import dbus
    removed = 0
    try:
        om = dbus.Interface(bus.get_object(BLUEZ, '/'), 'org.freedesktop.DBus.ObjectManager')
        adapter = dbus.Interface(bus.get_object(BLUEZ, adapter_path), ADAPTER_IFACE)
        for path, name in stale_phone_pairings(om.GetManagedObjects(), adapter_path):
            try:
                adapter.RemoveDevice(dbus.ObjectPath(path))
                removed += 1
                if log:
                    log(f'removed the old pairing with {name} — the app connects without one')
            except Exception as e:  # noqa: BLE001
                if log:
                    log(f'could not remove the old pairing with {name}: {e}', 'warning')
    except Exception:  # noqa: BLE001
        pass
    return removed



class DataProviders:
    """Everything the peripheral needs to answer a read, gathered behind
    small callables so the webapp can inject live state and tests can stub it.
    """

    def __init__(self, base_dir: str, hci: str, get_config: Callable[[], dict], link=None):
        # ble_link.LinkHub: carries the app's requests over BLE.
        self.link = link
        self.base_dir = base_dir
        self.hci = hci
        self._get_config = get_config
        self._box_id = _box_id(hci)

    @property
    def box_id(self) -> str:
        return self._box_id

    @property
    def local_name(self) -> str:
        return f'Ragnar-{self._box_id}'

    def device_info(self) -> dict:
        # Readable by anyone in radio range, so it says only "this is a Ragnar
        # that speaks the Bluetooth link" — no hostname, version or address.
        return {
            'name': 'Ragnar',
            'box_id': self._box_id,
            'link': 1 if self.link is not None else 0,
        }


def _encode(payload: dict, what: str) -> bytes:
    """JSON-encode a payload and enforce the single-attribute size limit."""
    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    if len(raw) > MAX_ATTR_BYTES:
        # Keep the box answering rather than overflowing: drop to a marker the
        # app can surface. This only trips if an interface list is enormous.
        raw = json.dumps({'error': f'{what} too large'}).encode('utf-8')
    return raw


# ===========================================================================
# BlueZ D-Bus GATT scaffolding
#
# dbus-python + a GLib main loop. Structure follows the canonical BlueZ
# example-gatt-server / example-advertisement, trimmed to this one service.
# Imported lazily inside the server so `info`/unit tests run with no D-Bus.
# ===========================================================================


class BlePeripheral:
    """Runs the GATT peripheral in a private GLib main loop thread."""

    def __init__(self, providers: DataProviders, logger=None,
                 adv_type: str = 'peripheral'):
        self.providers = providers
        self.logger = logger
        # 'broadcast' (non-connectable) is a diagnostic mode only — the doctor
        # uses it to prove whether a controller that refuses our connectable
        # advertisement can advertise at all.
        self.adv_type = adv_type
        self._thread: Optional[threading.Thread] = None
        self._mainloop = None
        # Set by stop(). The loop thread checks it, so a stop that arrives
        # while the thread is still registering with BlueZ (seconds, on a
        # Pi Zero 2 W) is honoured instead of leaving a registered peripheral
        # behind that nothing owns.
        self._stop_requested = False
        self._glib = None
        self._error: Optional[str] = None
        # Plain-language next step for an error the user can act on.
        self._hint: Optional[str] = None
        # Advertising capabilities of the chosen controller (see
        # adapter_capabilities); empty until the loop thread probes them.
        self._caps: dict = {}
        self._running = False
        self._ready = threading.Event()
        # Populated on the loop thread once registered, for clean teardown.
        self._bus = None
        self._app_path = None
        self._adv_path = None
        self._gatt_manager = None
        self._adv_manager = None

    # -- logging -----------------------------------------------------------
    def _log(self, msg: str, level: str = 'info') -> None:
        if self.logger is not None:
            getattr(self.logger, level, self.logger.info)(f'[ble] {msg}')
        else:
            print(f'[ble] {msg}')

    # -- public API --------------------------------------------------------
    def start(self, timeout: float = 8.0) -> bool:
        """Start the peripheral. Returns True once advertising, else False."""
        if self._running:
            return True
        t = self._thread
        if t is not None and t.is_alive():
            # Still registering from an earlier start(): wait for that one.
            self._ready.wait(timeout)
            return self._running and self._error is None
        self._stop_requested = False
        self._error = None
        self._hint = None
        self._ready.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name='ble-peripheral', daemon=True
        )
        self._thread.start()
        # Wait for the loop thread to either come up or fail registering.
        self._ready.wait(timeout)
        return self._running and self._error is None

    def stop(self) -> None:
        self._stop_requested = True
        if self._mainloop is not None:
            try:
                self._mainloop.quit()
            except Exception:
                pass
        self._running = False
        # Wait for the loop thread to finish its teardown (unregister + free the
        # D-Bus object paths) so a subsequent start() on a new adapter doesn't
        # collide with lingering handlers. Never join ourselves (on_error calls
        # stop() from inside the loop thread).
        t = self._thread
        if t is not None and t is not threading.current_thread() and t.is_alive():
            t.join(timeout=6)

    def status(self) -> dict:
        # 'starting' separates "still registering with BlueZ" from "failed".
        # start() gives up waiting after a timeout but does NOT stop the loop
        # thread, which often goes on to register successfully a moment later —
        # slow boards (a Pi Zero 2 W) routinely need longer than the wait. Both
        # cases used to look identical to a caller (running=False, error=None),
        # so the web UI showed "Enabling…" forever for a peripheral that was
        # either about to come up or already had.
        t = self._thread
        starting = bool(
            not self._running
            and self._error is None
            and t is not None
            and t.is_alive()
        )
        return {
            'running': self._running,
            'starting': starting,
            'error': self._error,
            # What to do about the error, when there is something to do.
            'hint': self._hint,
            # Controller advertising capabilities, for the UI / bug reports.
            'caps': self._caps,
            'adapter': self.providers.hci,
            'name': self.providers.local_name,
            'service_uuid': SERVICE_UUID,
        }

    # -- loop thread -------------------------------------------------------
    def _run_loop(self) -> None:
        try:
            try:
                import dbus
                import dbus.mainloop.glib
                from gi.repository import GLib
            except ImportError as _imp:
                # These are system apt packages, not pip installable. A box set
                # up before Bluetooth peripheral shipped won't have python3-gi.
                raise RuntimeError(
                    f"{_imp} — Bluetooth peripheral needs python3-gi and python3-dbus. "
                    "Run update_ragnar.sh, or: sudo apt install -y python3-gi python3-dbus"
                )

            # Attach D-Bus to our GLib loop via a PRIVATE connection. The shared
            # dbus.SystemBus() is cached per-process, and inside the webapp other
            # code (the Bluetooth scanners) already created it WITHOUT a main loop —
            # then exporting our GATT objects on that cached connection fails with
            # "connections must be attached to a main loop by passing mainloop=…".
            # A private bus with an explicit mainloop is independent of that shared
            # state, so Bluetooth peripheral works whether it is run standalone or
            # embedded in the running webapp (the latter always hit the error).
            mainloop = dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
            self._glib = GLib
            try:
                bus = dbus.SystemBus(private=True, mainloop=mainloop)
            except TypeError:  # very old dbus-python without the kwarg
                bus = dbus.SystemBus(private=True)
            # A private libdbus connection ends the whole process (_exit(1)) when
            # it is closed or lost, unless told otherwise. stop() closes this
            # one, so without this every off-then-on of the link killed Ragnar.
            try:
                bus.set_exit_on_disconnect(False)
            except Exception:
                pass
            self._bus = bus

            adapter_path = f'/org/bluez/{self.providers.hci}'
            adapter_obj = bus.get_object(BLUEZ, adapter_path)

            # Power the adapter on, and explicitly turn Classic discoverability
            # OFF. The app finds the box purely by scanning for the BLE service
            # UUID, and the LE advertisement carries the LocalName (Ragnar-<id>).
            # Being Classic-discoverable would also broadcast the box's *hostname*
            # over Bluetooth — an exposure — and make a scanner flap between the
            # hostname and Ragnar-<id>. Setting it False here also undoes the
            # earlier builds that (wrongly) forced Discoverable on permanently.
            props = dbus.Interface(adapter_obj, DBUS_PROPS)
            props.Set(ADAPTER_IFACE, 'Powered', dbus.Boolean(True))
            # The app secures the link itself (link code + SPAKE2 + ChaCha20), so
            # BLE pairing/bonding is neither used nor wanted. Left Pairable, the
            # adapter lets iOS offer to bond on first access and raise a
            # "RagnarPwn wants to pair" prompt — repeatedly, since the box also
            # drops phone bonds below. Turn pairing off: no characteristic needs
            # encryption, so everything still works over the open GATT link.
            try:
                props.Set(ADAPTER_IFACE, 'Pairable', dbus.Boolean(False))
            except Exception:
                pass  # non-fatal

            # ...and keep it off while the link runs. BlueZ turns pairing back
            # on whenever a pairing agent registers, and a desktop's Bluetooth
            # widget (wf-panel-pi, blueman) registers one at every login, after
            # Ragnar has started — so on a desktop image the box was pairable
            # all day and answered the phone with a code to confirm. Pairings
            # the box makes itself, and existing ones, are unaffected.
            def on_adapter_props(interface, changed, invalidated):
                if not pairable_turned_on(interface, changed):
                    return
                try:
                    props.Set(ADAPTER_IFACE, 'Pairable', dbus.Boolean(False))
                    self._log('something turned Bluetooth pairing back on (a '
                              'desktop Bluetooth widget does this when it '
                              'starts) — turned it off again; the app '
                              'connects without pairing')
                except Exception as _e:
                    self._log(f'could not turn pairing off again: {_e}', 'warning')

            try:
                bus.add_signal_receiver(
                    on_adapter_props, signal_name='PropertiesChanged',
                    dbus_interface=DBUS_PROPS, bus_name=BLUEZ, path=adapter_path)
            except Exception as _e:
                self._log(f'cannot watch the pairing setting: {_e}', 'debug')
            try:
                props.Set(ADAPTER_IFACE, 'DiscoverableTimeout', dbus.UInt32(180))
                props.Set(ADAPTER_IFACE, 'Discoverable', dbus.Boolean(False))
            except Exception:
                pass  # non-fatal; LE advertising is independent of this

            drop_phone_pairings(bus, adapter_path, self._log)
            if not set_fast_advertising(self.providers.hci):
                self._log(f'{self.providers.hci}: could not shorten the advertising '
                          'interval — the app may take longer to connect', 'warning')

            self._gatt_manager = dbus.Interface(adapter_obj, GATT_MANAGER)
            self._adv_manager = dbus.Interface(adapter_obj, LE_ADV_MANAGER)

            # What this particular controller will accept. Asking for an
            # include it does not support is refused wholesale, with the same
            # opaque "Failed to register advertisement" as every other
            # controller-level rejection — so ask for tx-power only where it is
            # offered. (A radio that cannot report its LE advertising TX power
            # does not offer it; a BT 5.0 Pi always does, which is why this
            # only ever bites some boxes.)
            caps = adapter_capabilities(self.providers.hci, bus)
            self._caps = caps
            includes = wanted_includes(caps)
            if not includes:
                self._log(f'{self.providers.hci} does not support the tx-power '
                          'advertising include — leaving it out', 'warning')
            si, ai = caps.get('supported_instances'), caps.get('active_instances')
            if si is not None and ai is not None and ai >= si:
                self._log(f'{self.providers.hci} already has {ai}/{si} advertising '
                          'slots in use — registration may be refused', 'warning')
            if caps.get('discovering'):
                self._log(f'a Bluetooth scan is running on {self.providers.hci}; '
                          'some controllers refuse to advertise while scanning',
                          'warning')
            if caps.get('raw_hci'):
                names = '/'.join(sorted({r['name'] for r in caps['raw_hci']}))
                self._log(f'{names} is driving the radio over raw HCI (BLE '
                          'scan/pentest) — BlueZ cannot see this scan and the '
                          'controller may refuse to advertise; stop it if the '
                          'registration below fails', 'warning')
            if caps.get('roles') and 'peripheral' not in caps['roles']:
                # Decisive: no amount of trimming makes a central-only radio
                # advertise connectably. Say so before BlueZ says "Failed".
                self._log(f'{self.providers.hci} has no LE peripheral role '
                          f'({", ".join(caps["roles"])} only) — it cannot serve '
                          'GATT; expect the registration below to be refused',
                          'warning')

            app = _Application(bus, self.providers)
            self._app_path = app.path
            adv = _Advertisement(bus, 0, self.providers, includes=includes,
                                 adv_type=self.adv_type)
            self._adv_path = adv.get_path()

            ladder = adv_ladder(includes)
            stage = {'i': 0}

            def register_adv():
                inc, with_name = ladder[stage['i']]
                adv.includes, adv.include_name = list(inc), with_name
                self._adv_manager.RegisterAdvertisement(
                    adv.get_path(), {},
                    reply_handler=on_registered,
                    error_handler=lambda e: on_error(e, 'RegisterAdvertisement'),
                )

            self._mainloop = GLib.MainLoop()

            def on_registered():
                self._running = True
                self._ready.set()
                self._log(f'advertising as {self.providers.local_name} on '
                          f'{self.providers.hci} ({describe_adv(ladder[stage["i"]])})')

            # One reclaim attempt per object path, so a retry that also fails
            # reports the error instead of looping. 'power' is the same idea
            # for the controller itself: one power cycle, then give up.
            reclaimed = {'app': False, 'adv': False, 'power': False}

            def retry_adv(delay_ms=1200):
                def fire():
                    try:
                        register_adv()
                    except Exception as _e:
                        on_error(_e, 'RegisterAdvertisement')
                    return False  # one-shot
                GLib.timeout_add(delay_ms, fire)

            def power_cycle_and_retry():
                """Last resort before reporting failure: bounce the radio.

                A controller left advertising by a raw-HCI tool (hciconfig
                leadv), or simply wedged, refuses every Add Advertising until
                it is reset — and then takes the very same advertisement.
                Only reached once the whole ladder has been refused, so the
                peripheral is already dead in the water; the cost is that
                other Bluetooth work on this radio blinks.
                """
                self._log(f'every advertisement was refused — power-cycling '
                          f'{self.providers.hci} and trying once more', 'warning')
                try:
                    props.Set(ADAPTER_IFACE, 'Powered', dbus.Boolean(False))
                except Exception as _e:
                    self._log(f'power off failed: {_e}', 'debug')

                def power_on():
                    try:
                        props.Set(ADAPTER_IFACE, 'Powered', dbus.Boolean(True))
                    except Exception as _e:
                        self._log(f'power on failed: {_e}', 'debug')
                    stage['i'] = 0
                    retry_adv(1500)
                    return False  # one-shot

                GLib.timeout_add(1500, power_on)

            def on_error(err, what):
                # A stale registration left behind by an earlier run keeps the
                # fixed object path claimed inside BlueZ, and every start then
                # fails with AlreadyExists until the process restarts. Reclaim
                # the path once and retry rather than staying broken. This also
                # heals a box already stuck from the teardown bug above.
                if 'AlreadyExists' in str(err):
                    if what == 'RegisterApplication' and not reclaimed['app']:
                        reclaimed['app'] = True
                        self._log('GATT application path still registered — '
                                  'reclaiming it and retrying', 'warning')
                        try:
                            self._gatt_manager.UnregisterApplication(app.path)
                        except Exception:
                            pass
                        try:
                            self._gatt_manager.RegisterApplication(
                                app.path, {},
                                reply_handler=lambda: None,
                                error_handler=lambda e: on_error(e, 'RegisterApplication'),
                            )
                            return
                        except Exception:
                            pass
                    elif what == 'RegisterAdvertisement' and not reclaimed['adv']:
                        reclaimed['adv'] = True
                        self._log('Advertisement path still registered — '
                                  'reclaiming it and retrying', 'warning')
                        try:
                            self._adv_manager.UnregisterAdvertisement(adv.get_path())
                        except Exception:
                            pass
                        try:
                            register_adv()
                            return
                        except Exception:
                            pass
                elif what == 'RegisterAdvertisement' and stage['i'] + 1 < len(ladder):
                    # The controller refused this advertisement. Step down the
                    # ladder and try a smaller one rather than leaving the box
                    # silent — a phone can still find it by service UUID alone.
                    stage['i'] += 1
                    self._log(f'{err} — retrying as {describe_adv(ladder[stage["i"]])}',
                              'warning')
                    retry_adv()
                    return
                elif what == 'RegisterAdvertisement' and not reclaimed['power']:
                    reclaimed['power'] = True
                    power_cycle_and_retry()
                    return
                self._error = f'{what}: {err}'
                if what == 'RegisterAdvertisement':
                    # The bare BlueZ text ("Failed to register advertisement")
                    # says nothing about which box-specific cause it was, so
                    # carry the controller's own capabilities — and the mgmt
                    # status bluetoothd logged, which is the actual reason.
                    self._error += f' [{_caps_summary(self.providers.hci, self._caps)}]'
                    reason = bluetoothd_adv_failure()
                    if reason:
                        self._error += f' [bluetoothd: {reason}]'
                    self._hint = adv_failure_hint(reason, self._caps,
                                                  self.providers.hci)
                self._log(self._error, 'error')
                self._ready.set()
                self.stop()

            self._gatt_manager.RegisterApplication(
                app.path, {},
                reply_handler=lambda: None,
                error_handler=lambda e: on_error(e, 'RegisterApplication'),
            )
            self._adv_manager.RegisterAdvertisement(
                adv.get_path(), {},
                reply_handler=on_registered,
                error_handler=lambda e: on_error(e, 'RegisterAdvertisement'),
            )

            def _stop_check():
                if self._stop_requested:
                    self._mainloop.quit()
                    return False
                return True
            GLib.timeout_add(500, _stop_check)

            if not self._stop_requested:
                self._mainloop.run()

            # Clean unregister on the way out — each in its OWN try block.
            # Sharing one meant a throwing UnregisterAdvertisement skipped
            # UnregisterApplication entirely, and that throws routinely: BlueZ
            # releases the advertisement itself on auto-stop, and it was never
            # registered at all when advertising failed. The GATT application
            # then stayed registered on the fixed path /one/gode/ragnar/ble, so
            # every later start failed with
            #   RegisterApplication: org.bluez.Error.AlreadyExists
            # until the whole Ragnar process restarted and dropped the D-Bus
            # connection. Re-advertise after an auto-stop hit this every time.
            try:
                self._adv_manager.UnregisterAdvertisement(self._adv_path)
            except Exception as _e:
                self._log(f'UnregisterAdvertisement: {_e}', 'debug')
            try:
                self._gatt_manager.UnregisterApplication(self._app_path)
            except Exception as _e:
                self._log(f'UnregisterApplication: {_e}', 'debug')
            # Free the local D-Bus object paths, or a restart on a new adapter
            # hits "there is already a handler for '/one/gode/ragnar/ble'".
            try:
                for svc in app.services:
                    for ch in svc.characteristics:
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

        except Exception as e:  # pragma: no cover - hardware/D-Bus dependent
            self._error = str(e)
            self._log(f'failed to start: {e}', 'error')
            self._ready.set()
        finally:
            self._running = False
            # Close the private connection so it does not leak / warn at GC.
            try:
                if self._bus is not None:
                    self._bus.close()
            except Exception:
                pass
            self._bus = None


def _build_dbus_classes():
    """Define the D-Bus service/characteristic/advertisement classes.

    Done inside a function so importing this module never requires dbus/gi;
    only starting the server does.
    """
    import dbus
    import dbus.service

    class InvalidArgs(dbus.exceptions.DBusException):
        _dbus_error_name = 'org.freedesktop.DBus.Error.InvalidArgs'

    class NotSupported(dbus.exceptions.DBusException):
        _dbus_error_name = 'org.bluez.Error.NotSupported'

    class Failed(dbus.exceptions.DBusException):
        _dbus_error_name = 'org.bluez.Error.Failed'

    class Application(dbus.service.Object):
        def __init__(self, bus, providers):
            self.path = '/one/gode/ragnar/ble'
            self.services = []
            super().__init__(bus, self.path)
            self.services.append(RagnarService(bus, 0, providers))

        @dbus.service.method(DBUS_OM, out_signature='a{oa{sa{sv}}}')
        def GetManagedObjects(self):
            response = {}
            for service in self.services:
                response[service.get_path()] = service.get_properties()
                for chrc in service.characteristics:
                    response[chrc.get_path()] = chrc.get_properties()
            return response

    class RagnarService(dbus.service.Object):
        PATH_BASE = '/one/gode/ragnar/ble/service'

        def __init__(self, bus, index, providers):
            self.path = f'{self.PATH_BASE}{index}'
            self.bus = bus
            self.characteristics = []
            super().__init__(bus, self.path)

            # What a phone may read before it has proven anything: enough to
            # recognise a Ragnar, nothing about where it is or what it runs.
            self.characteristics = [
                Characteristic(bus, 0, self, CHAR_DEVICE_INFO, ['read'],
                               lambda: _encode(providers.device_info(), 'device info')),
            ]
            if providers.link is not None:
                import ble_link
                tx = LinkTxCharacteristic(bus, 1, self, ble_link.CHAR_LINK_TX)
                self.characteristics += [
                    tx,
                    LinkRxCharacteristic(bus, 2, self, ble_link.CHAR_LINK_RX,
                                         providers.link, tx),
                ]

        def get_path(self):
            return dbus.ObjectPath(self.path)

        def get_properties(self):
            return {
                GATT_SERVICE: {
                    'UUID': SERVICE_UUID,
                    'Primary': dbus.Boolean(True),
                    'Characteristics': dbus.Array(
                        [c.get_path() for c in self.characteristics], signature='o'
                    ),
                }
            }

    class Characteristic(dbus.service.Object):
        def __init__(self, bus, index, service, uuid, flags, reader):
            self.path = f'{service.path}/char{index}'
            self.bus = bus
            self.uuid = uuid
            self.flags = flags
            self.service = service
            self.reader = reader
            self.notifying = False
            super().__init__(bus, self.path)

        def get_path(self):
            return dbus.ObjectPath(self.path)

        def get_properties(self):
            return {
                GATT_CHRC: {
                    'Service': self.service.get_path(),
                    'UUID': self.uuid,
                    'Flags': dbus.Array(self.flags, signature='s'),
                }
            }

        @dbus.service.method(DBUS_PROPS, in_signature='s', out_signature='a{sv}')
        def GetAll(self, interface):
            if interface != GATT_CHRC:
                raise InvalidArgs()
            return self.get_properties()[GATT_CHRC]

        @dbus.service.method(GATT_CHRC, in_signature='a{sv}', out_signature='ay')
        def ReadValue(self, options):
            try:
                data = self.reader()
            except Exception as e:
                raise Failed(str(e))
            return dbus.Array([dbus.Byte(b) for b in data], signature='y')

        @dbus.service.method(GATT_CHRC, in_signature='aya{sv}')
        def WriteValue(self, value, options):
            raise NotSupported()

        @dbus.service.method(GATT_CHRC)
        def StartNotify(self):
            self.notifying = True

        @dbus.service.method(GATT_CHRC)
        def StopNotify(self):
            self.notifying = False

        @dbus.service.signal(DBUS_PROPS, signature='sa{sv}as')
        def PropertiesChanged(self, interface, changed, invalidated):
            pass

    class LinkTxCharacteristic(Characteristic):
        """Unit → app. Answers leave as notifications, a frame each.

        push() is called from the link's worker threads; the frames are queued
        and sent from the GLib loop, a few per tick, so a long answer does not
        hold the loop or hand BlueZ a megabyte at once.
        """

        BURST = 6
        TICK_MS = 15

        def __init__(self, bus, index, service, uuid):
            super().__init__(bus, index, service, uuid, ['notify'], reader=lambda: b'')
            from gi.repository import GLib
            import collections
            self._glib = GLib
            self._queue = collections.deque()
            self._pumping = False

        def push(self, frames):
            self._queue.extend(frames)
            self._glib.idle_add(self._kick)

        def _kick(self):
            if not self._pumping:
                self._pumping = True
                self._glib.timeout_add(self.TICK_MS, self._pump)
            return False  # one-shot

        def _pump(self):
            if not self.notifying:
                self._queue.clear()         # nobody is listening any more
            for _ in range(self.BURST):
                if not self._queue:
                    break
                frame = self._queue.popleft()
                self.PropertiesChanged(
                    GATT_CHRC,
                    {'Value': dbus.Array([dbus.Byte(b) for b in frame], signature='y')},
                    [],
                )
            if self._queue:
                return True                 # keep ticking
            self._pumping = False
            return False

        @dbus.service.method(GATT_CHRC, in_signature='a{sv}', out_signature='ay')
        def ReadValue(self, options):
            raise NotSupported()

    class LinkRxCharacteristic(Characteristic):
        """App → unit. Each write is one frame of a request."""

        def __init__(self, bus, index, service, uuid, hub, tx):
            super().__init__(bus, index, service, uuid,
                             ['write', 'write-without-response'], reader=lambda: b'')
            self.hub = hub
            self.tx = tx

        @dbus.service.method(GATT_CHRC, in_signature='aya{sv}')
        def WriteValue(self, value, options):
            device = str(options.get('device', 'unknown'))
            try:
                mtu = int(options.get('mtu', 23))
            except Exception:
                mtu = 23
            self.hub.on_frame(device, bytes(bytearray(value)), mtu, self.tx.push)

        @dbus.service.method(GATT_CHRC, in_signature='a{sv}', out_signature='ay')
        def ReadValue(self, options):
            raise NotSupported()

    class Advertisement(dbus.service.Object):
        PATH_BASE = '/one/gode/ragnar/ble/adv'

        def __init__(self, bus, index, providers, includes=('tx-power',),
                     include_name=True, adv_type='peripheral'):
            self.path = f'{self.PATH_BASE}{index}'
            self.providers = providers
            # 'peripheral' is connectable — what the app needs. The
            # doctor registers a 'broadcast' one to tell "this radio cannot
            # advertise at all" apart from "it cannot advertise connectably".
            self.adv_type = adv_type
            # Mutable so a rejected registration can be retried with a smaller
            # advertisement on the same object path — BlueZ re-reads GetAll on
            # every RegisterAdvertisement call.
            self.includes = list(includes)
            self.include_name = include_name
            super().__init__(bus, self.path)

        def get_path(self):
            return dbus.ObjectPath(self.path)

        def get_properties(self):
            props = {
                'Type': self.adv_type,
                # The 128-bit service UUID must be in the advertisement so
                # the app (which scans filtered by it) and iOS background
                # scanning can discover the box. This one is never dropped.
                'ServiceUUIDs': dbus.Array([SERVICE_UUID], signature='s'),
            }
            if self.include_name:
                props['LocalName'] = dbus.String(self.providers.local_name)
            if self.includes:
                props['Includes'] = dbus.Array(self.includes, signature='s')
            return {LE_ADVERTISEMENT: props}

        @dbus.service.method(DBUS_PROPS, in_signature='s', out_signature='a{sv}')
        def GetAll(self, interface):
            if interface != LE_ADVERTISEMENT:
                raise InvalidArgs()
            return self.get_properties()[LE_ADVERTISEMENT]

        @dbus.service.method(LE_ADVERTISEMENT)
        def Release(self):  # pragma: no cover - called by BlueZ on unregister
            pass

    return Application, Advertisement


# Lazily bound the first time a server actually starts.
_Application = None
_Advertisement = None


def _ensure_classes():
    global _Application, _Advertisement
    if _Application is None:
        _Application, _Advertisement = _build_dbus_classes()


# Wrap start so the D-Bus classes are built on demand.
_orig_run_loop = BlePeripheral._run_loop


def _run_loop_with_classes(self):
    try:
        _ensure_classes()
    except Exception as e:  # pragma: no cover
        self._error = f'dbus/gi unavailable: {e}'
        self._log(self._error, 'error')
        self._ready.set()
        return
    _orig_run_loop(self)


BlePeripheral._run_loop = _run_loop_with_classes


# ===========================================================================
# Adapter selection
# ===========================================================================


def list_adapters() -> list[str]:
    out = _run(['hciconfig'])
    return re.findall(r'^(hci\d+):', out, re.MULTILINE)


def _adapter_bus(hci: str) -> str:
    """Bus a controller sits on, e.g. 'UART' (built-in) or 'USB' (dongle)."""
    out = _run(['hciconfig', hci])
    m = re.search(r'Bus:\s*(\S+)', out)
    return m.group(1).upper() if m else ''


def list_controllers() -> list[dict]:
    """Every Bluetooth controller with its bus and whether it is built-in.

    The Pi's onboard radio sits on the UART bus; USB dongles (e.g. an Alfa)
    enumerate on USB. The peripheral prefers the built-in one so an Alfa stays
    free for scanning.
    """
    out = []
    for hci in list_adapters():
        bus = _adapter_bus(hci)
        out.append({
            'hci': hci,
            'address': _adapter_address(hci),
            'bus': bus,
            'builtin': bus in ('UART', 'SDIO') or (bus and bus != 'USB'),
        })
    return out


def choose_adapter(preferred: Optional[str] = None) -> Optional[str]:
    """Pick an adapter to advertise on.

    Preference order: an explicit choice, else the built-in (UART) controller,
    else the first adapter. Preferring the built-in one keeps a USB dongle
    (Alfa) free for the active scanners (bt_scanner, WIDS), even if the dongle
    happened to enumerate as hci0.
    """
    controllers = list_controllers()
    if not controllers:
        return None
    names = [c['hci'] for c in controllers]
    if preferred and preferred in names:
        return preferred
    for c in controllers:
        if c['builtin']:
            return c['hci']
    return names[0]


# Tools that drive a controller over *raw HCI*, underneath BlueZ. A scan or
# capture they start does not set BlueZ's Adapter1.Discovering — so the plain
# "is a scan running?" check reads clean while the radio is in fact busy, and
# many controllers then refuse Add Advertising. This is the Ragnar BLE
# pentest / scan path (actions/ble.py, actions/ble_pentest.py: hcitool lescan,
# hcidump, btmon, l2ping), and the single most likely reason a box that used to
# advertise suddenly will not. Matched on the program name; the argv is kept so
# the report can name it and, where the tool took -i hciN, tie it to a radio.
_RAW_HCI_TOOLS = ('hcitool', 'hcidump', 'btmon', 'l2ping', 'gatttool')


def raw_hci_scanners(hci: Optional[str] = None) -> list:
    """Processes holding a controller over raw HCI (below BlueZ).

    Returns ``[{pid, name, cmd, hci}]`` — ``hci`` is the adapter the tool named
    with ``-i hciN`` if any, else None (affects whatever radio it opened). When
    ``hci`` is given, entries are limited to that adapter plus the un-pinned
    ones (a bare ``hcitool lescan`` uses the first/only controller). Reads
    ``/proc`` directly, so it needs no external tool and never raises.
    """
    found = []
    try:
        my_pid = str(os.getpid())
        for entry in os.listdir('/proc'):
            if not entry.isdigit() or entry == my_pid:
                continue
            try:
                with open(f'/proc/{entry}/cmdline', 'rb') as f:
                    argv = f.read().split(b'\x00')
            except Exception:
                continue
            args = [a.decode('utf-8', 'replace') for a in argv if a]
            if not args:
                continue
            # Match on the program actually running (argv[0]). A `timeout 1
            # hcitool lescan` wrapper (how actions/ble.py runs it) execs
            # hcitool as its own child, which is caught on its own pass — so
            # the wrapper process itself is skipped rather than double-counted.
            name = os.path.basename(args[0])
            if name not in _RAW_HCI_TOOLS:
                continue
            # Which radio, if the tool pinned one (-i hci1).
            pinned = None
            for i, tok in enumerate(args):
                if tok in ('-i', '--device') and i + 1 < len(args):
                    pinned = args[i + 1]
                elif tok.startswith('hci') and tok[3:].isdigit():
                    pinned = tok
            if hci is not None and pinned is not None and pinned != hci:
                continue
            found.append({
                'pid': int(entry),
                'name': name,
                'cmd': ' '.join(args)[:200],
                'hci': pinned,
            })
    except Exception:
        pass
    return found


def adapter_capabilities(hci: str, bus=None) -> dict:
    """What this controller can actually advertise, straight from BlueZ.

    ``org.bluez.Error.Failed: Failed to register advertisement`` is BlueZ
    relaying a *controller-level* rejection of the advertisement, and it is
    hardware-specific — the same code advertises fine on a BT 5.0 Pi and is
    refused on an older radio. The two things that differ between boxes are
    here: ``SupportedIncludes`` (a controller that cannot report its LE TX
    power does not offer ``tx-power``, and asking for it anyway is rejected)
    and the advertising-instance count. ``Discovering`` catches the other
    case — bt_scanner holding an active scan on the same radio.

    Never raises; unknown fields stay None and ``known`` stays False.
    """
    caps = {
        'known': False,
        'includes': [],
        'supported_instances': None,
        'active_instances': None,
        'max_adv_len': None,
        'discovering': None,
        # Roles the controller can play. A radio without 'peripheral' cannot
        # advertise connectably no matter how small the advertisement is.
        'roles': [],
        'powered': None,
        # Raw-HCI tools (BLE pentest/scan) holding the radio below BlueZ, which
        # Adapter1.Discovering is blind to. Populated even when BlueZ is
        # unreachable, since it comes from /proc, not D-Bus.
        'raw_hci': raw_hci_scanners(hci),
    }
    try:
        import dbus
        if bus is None:
            # dbus-python hands out a *cached* system bus, and a connection
            # created before the GLib main loop is the default one cannot do
            # async calls later. Install the main loop first so a caller that
            # probes capabilities and then starts the peripheral still works.
            import dbus.mainloop.glib
            dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
            bus = dbus.SystemBus()
        props = dbus.Interface(
            bus.get_object(BLUEZ, f'/org/bluez/{hci}'), DBUS_PROPS
        )
        try:
            adv = props.GetAll(LE_ADV_MANAGER)
            caps['includes'] = [str(x) for x in adv.get('SupportedIncludes', [])]
            if 'SupportedInstances' in adv:
                caps['supported_instances'] = int(adv['SupportedInstances'])
            if 'ActiveInstances' in adv:
                caps['active_instances'] = int(adv['ActiveInstances'])
            sc = adv.get('SupportedCapabilities') or {}
            if 'MaxAdvLen' in sc:
                caps['max_adv_len'] = int(sc['MaxAdvLen'])
            caps['known'] = True
        except Exception:
            pass
        try:
            ad = props.GetAll(ADAPTER_IFACE)
            caps['discovering'] = bool(ad.get('Discovering'))
            caps['roles'] = [str(r) for r in ad.get('Roles', [])]
            if 'Powered' in ad:
                caps['powered'] = bool(ad['Powered'])
        except Exception:
            pass
    except Exception:
        pass
    return caps


# mgmt status codes bluetoothd logs behind "Failed to register advertisement",
# mapped to what to do about them. The D-Bus error is the same string for every
# one of these, so this line is the difference between guessing and knowing.
_ADV_STATUS_HINTS = {
    'rejected': (
        'The controller rejected the advertisement outright — Bluetooth LE is '
        'usually off. Check that /etc/bluetooth/main.conf has no '
        '"ControllerMode = bredr", then: sudo btmgmt --index {hci} le on'
    ),
    'not supported': (
        'This controller does not support LE advertising. Use a BT 4.0+ '
        'adapter, or pick another controller under Settings → Bluetooth.'
    ),
    'not powered': (
        'The controller is not powered. Try: sudo rfkill unblock all && '
        'bluetoothctl power on'
    ),
    'busy': (
        'The controller is busy with another operation — stop Bluetooth '
        'scanning (bt_scanner / WIDS overlay) and try again.'
    ),
    'invalid parameters': (
        'The controller refused the advertisement even at minimum size, which '
        'points at the radio/firmware, not the advertisement content. In order: '
        '(1) if this is a USB dongle, switch to the built-in radio '
        '(Settings → Bluetooth) — it is the known-good one; '
        '(2) enable BlueZ experimental support: add "Experimental = true" under '
        '[General] in /etc/bluetooth/main.conf and "sudo systemctl restart '
        'bluetooth" (some controllers only advertise via the newer kernel path); '
        '(3) check for a failed firmware load: dmesg | grep -i bluetooth. '
        'The doctor confirms whether BlueZ can advertise on this radio at all.'
    ),
    'no resources': (
        'The controller has no advertising slot left. Stop other advertisers '
        '(bluetoothctl advertise off) or use another controller.'
    ),
}


def bluetoothd_adv_failure(since: str = '-2 min') -> str:
    """The mgmt status bluetoothd logged for the last failed advertisement.

    BlueZ collapses every controller-level refusal into one opaque D-Bus
    string, but bluetoothd logs the real reason:

        src/advertising.c:add_client_complete() Failed to add advertisement:
        Invalid Parameters (0x0d)

    Returns e.g. 'Invalid Parameters (0x0d)', or '' if nothing is readable
    (no journal, not root, a box without systemd). Never raises.
    """
    pat = re.compile(r'Failed to add advertisement:\s*(.+?)\s*$')
    out = _run(['journalctl', '-u', 'bluetooth', '--since', since,
                '--no-pager', '-n', '80'], timeout=4.0)
    if not out:
        # Boxes that log to syslog instead of (or as well as) the journal.
        out = _run(['tail', '-n', '400', '/var/log/syslog'], timeout=4.0)
    hits = [m.group(1) for m in (pat.search(ln) for ln in out.splitlines()) if m]
    return hits[-1] if hits else ''


def bluez_can_advertise(hci: Optional[str] = None) -> Optional[bool]:
    """Whether BlueZ's *own* minimal advertiser is accepted on this radio.

    ``bluetoothctl advertise on`` registers an advertisement BlueZ builds
    itself — flags only, no 128-bit service UUID, no name — so it is the
    cleanest split between "this controller cannot advertise via BlueZ at all"
    and "it refuses *our* advertisement (the service UUID / connectable type)".
    Prints ``Advertising object registered`` on success, ``Failed to register
    advertisement`` on a controller-level refusal.

    Returns True (BlueZ advertised), False (refused), or None if the check
    could not run (no bluetoothctl, timed out). ``--timeout`` makes
    bluetoothctl exit and release the advertisement on its own. Never raises.
    """
    if not _run(['which', 'bluetoothctl']).strip():
        return None
    # bluetoothctl acts on its default (last-seen) controller; on a one-radio
    # box that is the one we care about. Multi-controller boxes would need an
    # interactive `select <address>`, which isn't worth scripting here — the
    # probe is a best-effort tie-breaker, not a gate.
    out = _run(['bluetoothctl', '--timeout', '3', 'advertise', 'on'], timeout=8.0)
    low = out.lower()
    if 'advertising object registered' in low and 'failed to register' not in low:
        return True
    if 'failed to register advertisement' in low or 'not registered' in low:
        return False
    return None


def _raw_hci_note(raw: list) -> str:
    """One-line 'this tool is holding the radio' note, or '' if none."""
    if not raw:
        return ''
    names = sorted({r['name'] for r in raw})
    pids = ', '.join(f'{r["name"]} (pid {r["pid"]})' for r in raw[:3])
    return (f'A raw-HCI tool is using the radio underneath BlueZ: {pids}. '
            f'This is usually the Ragnar BLE scan/pentest path — stop it '
            f'(the {"/".join(names)} process) and switch Bluetooth back on. '
            f'Because it bypasses BlueZ, the adapter reports no scan running.')


def adv_failure_hint(reason: str, caps: dict, hci: str) -> str:
    """Plain-language next step for a refused advertisement."""
    # A raw-HCI scan/capture is both the likeliest cause and invisible to the
    # Discovering flag, so it is checked first.
    note = _raw_hci_note(caps.get('raw_hci') or [])
    if note:
        return note
    roles = caps.get('roles') or []
    if roles and 'peripheral' not in roles:
        return (f'{hci} does not offer the LE peripheral role ({", ".join(roles)} '
                'only), so it cannot advertise as a GATT peripheral at all. '
                'Use another controller.')
    low = (reason or '').lower()
    for key, hint in _ADV_STATUS_HINTS.items():
        if key in low:
            return hint.format(hci=hci)
    return ('The controller refused the advertisement. Free the radio (stop '
            'Bluetooth scanning / other advertisers), or pick a different '
            'adapter, then run: sudo python3 ble_peripheral.py doctor')


def wanted_includes(caps: dict) -> list:
    """Advertising includes to ask for on a controller with these capabilities.

    tx-power is nice to have (it lets a phone estimate range) but a controller
    that does not offer it rejects the whole advertisement, so only ask where
    BlueZ says it is supported. With capabilities unknown, keep the historical
    behaviour and ask — the ladder below recovers if it is refused.
    """
    if caps.get('known') and 'tx-power' not in (caps.get('includes') or []):
        return []
    return ['tx-power']


def adv_ladder(includes) -> list:
    """Advertisements to try, in order, as ``(includes, include_local_name)``.

    The 128-bit service UUID is in every rung — the app scans filtered by it,
    so an advertisement without it is useless — but the extras are negotiable:
    better a plain advertisement a phone can still find than a silent box.
    The first rung appears twice on purpose: a controller that has just been
    powered on can refuse the first Add Advertising and accept an identical
    one a second later.
    """
    includes = list(includes)
    ladder = [(includes, True), (includes, True)]
    if includes:
        ladder.append(([], True))       # drop tx-power
    ladder.append(([], False))          # bare service UUID
    return ladder


def describe_adv(entry) -> str:
    """Human name for a ladder rung, for logs and the doctor."""
    includes, with_name = entry
    bits = ['service UUID']
    if with_name:
        bits.append('name')
    bits.extend(includes)
    return ' + '.join(bits)


def _caps_summary(hci: str, caps: dict) -> str:
    """One-line controller context, appended to a registration failure so a
    user's screenshot is enough to tell which of the causes above it was."""
    bits = [hci]
    if caps.get('known'):
        si, ai = caps.get('supported_instances'), caps.get('active_instances')
        if si is not None:
            bits.append(f'instances {ai if ai is not None else "?"}/{si}')
        bits.append('includes ' + (','.join(caps['includes']) or 'none'))
        if caps.get('max_adv_len') is not None:
            bits.append(f'max adv len {caps["max_adv_len"]}')
    if caps.get('roles'):
        bits.append('roles ' + ','.join(caps['roles']))
    if caps.get('powered') is False:
        bits.append('NOT powered')
    if caps.get('discovering'):
        bits.append('a scan is running on this adapter')
    raw = caps.get('raw_hci') or []
    if raw:
        bits.append('raw-HCI: ' + ','.join(sorted({r['name'] for r in raw})))
    return '; '.join(bits)


# ===========================================================================
# Webapp integration helper
# ===========================================================================


def build_server(base_dir, get_config, logger=None, adapter=None,
                 link=None) -> Optional[BlePeripheral]:
    """Construct (but do not start) a server, or None if no adapter exists."""
    cfg = {}
    try:
        cfg = get_config() or {}
    except Exception:
        pass
    hci = choose_adapter(adapter or cfg.get('ble_adapter'))
    if not hci:
        if logger:
            logger.warning('[ble] no Bluetooth adapter available')
        return None
    providers = DataProviders(base_dir, hci, get_config, link=link)
    return BlePeripheral(providers, logger=logger)


# ===========================================================================
# CLI
# ===========================================================================


def _cli_info(base_dir: str) -> int:
    hci = choose_adapter() or 'hci0'
    providers = DataProviders(base_dir, hci, lambda: {})
    print(f'adapter:      {hci}')
    print(f'advertised:   {providers.local_name}')
    print(f'service uuid: {SERVICE_UUID}')
    for name, fn in (('device_info', providers.device_info),):
        payload = fn()
        raw = _encode(payload, name)
        print(f'\n{name} ({len(raw)} B):')
        print('  ' + json.dumps(payload, indent=2).replace('\n', '\n  '))
    return 0


def _cli_run(base_dir: str, seconds: Optional[float] = None) -> int:
    server = build_server(base_dir, lambda: {})
    if server is None:
        print('No Bluetooth adapter — cannot run.')
        return 1
    if not server.start():
        # Registration can outlast the start() wait on a slow board without
        # having failed. Give it longer before calling it a failure, or this
        # printed "Failed to start: None" for a peripheral that was coming up.
        st = server.status()
        waited = 0.0
        while st.get('starting') and waited < 20.0:
            time.sleep(0.5)
            waited += 0.5
            st = server.status()
        if not st.get('running'):
            print(f'Failed to start: {st.get("error") or "timed out registering with BlueZ"}')
            server.stop()
            return 1
    print(f'Advertising as {server.providers.local_name}. Ctrl-C to stop.')
    try:
        if seconds:
            time.sleep(seconds)
        else:
            while server.status()['running']:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


def _cli_selftest(base_dir: str) -> int:
    server = build_server(base_dir, lambda: {})
    if server is None:
        print('SELFTEST: no adapter (expected on a box without Bluetooth)')
        return 0
    ok = server.start(timeout=10)
    st = server.status()
    print(f'SELFTEST: registered={ok} status={st}')
    server.stop()
    time.sleep(0.5)
    return 0 if ok else 1


# ---- BlueZ settings ------------------------------------------------------------------
#
# BlueZ's default ReverseServiceDiscovery = true makes it browse the GATT services
# of a phone that connects to us (the peripheral). An iPhone (seen on iOS 27.3.1)
# then drops the Bluetooth link every few seconds and will not reconnect after the
# app closes. With it off BlueZ leaves the phone's services alone; a connection
# this box starts itself still gets its GATT client (BlueZ src/device.c,
# gatt_client_init skips only when we are not the initiator). docs/bluetooth.md.

BLUEZ_MAIN_CONF = '/etc/bluetooth/main.conf'
BLUEZ_CONF_OPTOUT = '/etc/ragnar/bluez_conf.disabled'
_RSD_KEY = 'ReverseServiceDiscovery'
_RSD_LINE = 'ReverseServiceDiscovery = false'
_RSD_NOTE = ('# Set by Ragnar (docs/bluetooth.md): with reverse discovery on, an '
             'iPhone drops the Bluetooth link every few seconds.')
_SECTION_RE = re.compile(r'^\s*\[([^\]]*)\]\s*$')
_RSD_RE = re.compile(r'^\s*' + _RSD_KEY + r'\s*=\s*(.*?)\s*$')
_RSD_COMMENTED_RE = re.compile(r'^\s*#\s*' + _RSD_KEY + r'\s*=')


def _general_span(lines: list[str]) -> Optional[tuple[int, int]]:
    """(index of the [General] header, index just past its last line), or None."""
    start = None
    for i, line in enumerate(lines):
        m = _SECTION_RE.match(line)
        if not m:
            continue
        if start is not None:
            return start, i
        if m.group(1).strip() == 'General':
            start = i
    return (start, len(lines)) if start is not None else None


def reverse_discovery_setting(text: str) -> str:
    """The ReverseServiceDiscovery value BlueZ reads from main.conf text:
    the last one set in [General], else BlueZ's default 'true'. Lowercase."""
    lines = text.splitlines()
    span = _general_span(lines)
    value = 'true'
    if span:
        for line in lines[span[0] + 1:span[1]]:
            m = _RSD_RE.match(line)
            if m:
                value = m.group(1).lower()
    return value


def reverse_discovery_off(text: str) -> tuple[str, bool]:
    """main.conf text with ReverseServiceDiscovery = false in [General], and
    whether that changed anything. Other sections and lines stay as they are."""
    if reverse_discovery_setting(text) == 'false':
        return text, False
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith('\n'):
        lines[-1] += '\n'
    span = _general_span([ln.rstrip('\r\n') for ln in lines])
    block = [_RSD_NOTE + '\n', _RSD_LINE + '\n']
    if span is None:
        # No [General]: a key before any group is not valid, so add the group.
        rest = ['\n'] + lines if lines else []
        return ''.join(['[General]\n'] + block + rest), True
    start, end = span
    found = False
    for i in range(start + 1, end):
        if _RSD_RE.match(lines[i]):
            lines[i] = _RSD_LINE + '\n'
            found = True
    if not found:
        at = start + 1
        for i in range(start + 1, end):
            if _RSD_COMMENTED_RE.match(lines[i]):
                at = i + 1   # right under BlueZ's own commented default
                break
        lines[at:at] = block
    return ''.join(lines), True


def _restart_bluetooth() -> str:
    """Restart bluetoothd if it runs. What happened, for the log."""
    try:
        active = subprocess.run(['systemctl', 'is-active', '--quiet', 'bluetooth'],
                                timeout=10, check=False).returncode == 0
        if not active:
            return 'bluetooth is not running; the setting applies when it starts'
        r = subprocess.run(['systemctl', 'restart', 'bluetooth'], capture_output=True,
                           text=True, timeout=30, check=False)
        return ('bluetooth restarted' if r.returncode == 0
                else f'bluetooth restart failed: {(r.stderr or r.stdout).strip()[:200]}')
    except Exception as exc:
        return f'bluetooth restart failed: {exc}'


def bluez_setup(conf: str = None, restart: bool = False) -> tuple[int, str]:
    """Make main.conf iPhone-safe (ReverseServiceDiscovery = false). Keeps the
    first original as <conf>.ragnar-bak. Restarts bluetoothd only when asked and
    only when the file changed; Ragnar's own Bluetooth service does not survive
    a bluetoothd restart, so callers restart Ragnar after. (exit code, message)."""
    conf = conf or BLUEZ_MAIN_CONF
    if os.path.exists(BLUEZ_CONF_OPTOUT):
        return 0, f'skipped: {BLUEZ_CONF_OPTOUT} exists'
    if not os.path.isdir(os.path.dirname(conf)):
        return 0, f'skipped: no {os.path.dirname(conf)} (BlueZ not installed)'
    try:
        with open(conf, encoding='utf-8', errors='surrogateescape') as f:
            text = f.read()
        existed = True
    except FileNotFoundError:
        text, existed = '', False
    except OSError as exc:
        return 1, f'cannot read {conf}: {exc}'
    new, changed = reverse_discovery_off(text)
    if not changed:
        return 0, f'{conf}: ReverseServiceDiscovery is already false'
    try:
        mode = os.stat(conf).st_mode & 0o7777 if existed else 0o644
        backup = conf + '.ragnar-bak'
        if existed and not os.path.exists(backup):
            with open(backup, 'w', encoding='utf-8', errors='surrogateescape') as f:
                f.write(text)
            os.chmod(backup, mode)
        tmp = conf + '.ragnar-tmp'
        with open(tmp, 'w', encoding='utf-8', errors='surrogateescape') as f:
            f.write(new)
        os.chmod(tmp, mode)
        os.replace(tmp, conf)
    except OSError as exc:
        return 1, f'cannot write {conf}: {exc}'
    msg = f'{conf}: set {_RSD_LINE}'
    if restart:
        msg += '; ' + _restart_bluetooth()
    else:
        msg += '; it applies when bluetooth restarts'
    return 0, msg


def _cli_bluez_setup(argv: list[str]) -> int:
    conf = None
    if '--conf' in argv:
        i = argv.index('--conf')
        conf = argv[i + 1] if i + 1 < len(argv) else None
    code, msg = bluez_setup(conf, restart='--restart' in argv)
    print(msg)
    return code


def _cli_doctor(base_dir: str) -> int:
    """Check every prerequisite and actually try to advertise, printing a
    pass/fail checklist. This is the 'why do I get nothing?' tool."""
    ok = True

    def check(label, passed, hint=''):
        nonlocal ok
        mark = 'PASS' if passed else 'FAIL'
        if not passed:
            ok = False
        print(f'  [{mark}] {label}' + (f'  -> {hint}' if (hint and not passed) else ''))
        return passed

    def warn(label, clean, note=''):
        """A condition worth reporting that does not by itself mean broken —
        plenty of controllers advertise happily while scanning."""
        print(f'  [{"PASS" if clean else "WARN"}] {label}'
              + (f'  -> {note}' if (note and not clean) else ''))
        return clean

    print('Ragnar Bluetooth peripheral — doctor\n')

    # 1. Python deps (the usual culprit).
    have_dbus = have_gi = False
    try:
        import dbus  # noqa: F401
        have_dbus = True
    except Exception:
        pass
    try:
        import gi  # noqa: F401
        have_gi = True
    except Exception:
        pass
    check('python3-dbus importable', have_dbus, 'sudo apt install -y python3-dbus')
    check('python3-gi importable', have_gi, 'sudo apt install -y python3-gi')

    # 2. BlueZ present.
    check('bluetoothctl present', bool(_run(['which', 'bluetoothctl']).strip()),
          'sudo apt install -y bluez')
    try:
        with open(BLUEZ_MAIN_CONF, encoding='utf-8', errors='replace') as f:
            rsd = reverse_discovery_setting(f.read())
    except OSError:
        rsd = 'true'
    warn('BlueZ leaves a connecting phone alone (ReverseServiceDiscovery = false)',
         rsd == 'false',
         'an iPhone drops the link every few seconds: sudo python3 ble_peripheral.py '
         'bluez-setup --restart, then sudo systemctl restart ragnar')

    # 3. Controllers.
    controllers = list_controllers()
    check(f'Bluetooth controller found ({len(controllers)})', bool(controllers),
          'no adapter — check hardware / rfkill unblock all')
    for c in controllers:
        print(f'        - {c["hci"]} {c.get("address") or ""} '
              f'{"(built-in)" if c["builtin"] else "(" + (c.get("bus") or "?") + ")"}')

    # 4. rfkill not blocking.
    rf = _run(['rfkill', 'list', 'bluetooth'])
    blocked = 'yes' in rf.lower().split('blocked:', 1)[-1][:40] if 'blocked' in rf.lower() else False
    check('Bluetooth not rfkill-blocked', not blocked, 'sudo rfkill unblock all')

    # 5. Advertising capabilities — the box-specific part. "Failed to register
    #    advertisement" is a controller rejection, and this is what differs
    #    between a box where it works and one where it doesn't.
    ver = (_run(['bluetoothctl', '--version']).strip()
           or _run(['bluetoothd', '--version']).strip())
    if ver:
        print(f'        BlueZ {ver.split()[-1]}')
    target = choose_adapter() if controllers else None
    if have_dbus and have_gi and target:
        caps = adapter_capabilities(target)
        check(f'{target} exposes LEAdvertisingManager1', caps['known'],
              'no LE advertising on this controller — is it BLE capable / powered?')
        if caps['known']:
            print(f'        includes:  {", ".join(caps["includes"]) or "none"}'
                  + ('' if 'tx-power' in caps['includes']
                     else '   (no tx-power — it is left out of the advertisement)'))
            print(f'        instances: {caps["active_instances"]}/{caps["supported_instances"]} in use')
            print(f'        max adv len: {caps["max_adv_len"]}')
            print(f'        roles:     {", ".join(caps["roles"]) or "unknown"}')
        check('Controller can act as an LE peripheral',
              not caps['roles'] or 'peripheral' in caps['roles'],
              'this radio is central-only — it cannot advertise connectably or '
              'serve GATT; use another adapter')
        free = not (caps.get('supported_instances') is not None
                    and caps.get('active_instances') is not None
                    and caps['active_instances'] >= caps['supported_instances'])
        check('An advertising slot is free', free,
              'every slot is in use — stop the other advertiser '
              '(bluetoothctl advertise off) or use another adapter')
        warn('No scan running on this adapter', not caps.get('discovering'),
             'a Bluetooth discovery is running (bt_scanner / WIDS); some '
             'controllers refuse to advertise while scanning — if the advertise '
             'test below fails, stop the scan and re-run')
        # The scan BlueZ can't see: a raw-HCI tool from the BLE scan/pentest
        # path. This is the one that hides behind a clean 'no scan running'.
        raw = caps.get('raw_hci') or []
        warn('No raw-HCI tool holding the radio', not raw,
             'a BLE scan/pentest tool is on the radio below BlueZ ('
             + ', '.join(f'{r["name"]} pid {r["pid"]}' for r in raw)
             + ') — it does not show as a scan but blocks advertising; '
               'stop it and re-run')

    # 6. Actually advertise for a few seconds.
    if have_gi and have_dbus and controllers:
        server = build_server(base_dir, lambda: {})
        started = server.start(timeout=10) if server else False
        st = server.status() if server else {}
        # The ladder (and a power cycle) can outlast start()'s wait, so let it
        # settle before judging — otherwise the checklist reports a bare
        # "see error above" for a peripheral still working through its retries.
        waited = 0.0
        while st.get('starting') and waited < 25.0:
            time.sleep(0.5)
            waited += 0.5
            st = server.status()
        started = bool(st.get('running'))
        check('Advertising starts', started, st.get('error') or 'see error above')
        if started:
            print(f'        advertising as "{st.get("name")}" on {st.get("adapter")}')
        if server:
            server.stop()
        if not started:
            if st.get('hint'):
                print(f'        {st["hint"]}')
            # Split "this radio will not advertise at all" from "it will not
            # advertise *connectably*": a non-connectable advertisement uses a
            # different path in the controller, and one that takes it while
            # refusing ours cannot serve GATT no matter what we send.
            probe = build_server(base_dir, lambda: {})
            if probe is not None:
                probe.adv_type = 'broadcast'
                bcast = probe.start(timeout=12)
                probe.stop()
                if bcast:
                    print('        NOTE: a non-connectable (broadcast) '
                          'advertisement WAS accepted — this controller will '
                          'not advertise connectably, so it cannot serve GATT. '
                          'Use another adapter.')
                else:
                    print('        This controller refuses every advertisement, '
                          'connectable or not.')
            # Whose fault: the controller, or our advertisement content?
            # bluetoothctl registers BlueZ's OWN advertisement (flags only, no
            # service UUID) — the cleanest tie-breaker there is.
            own = bluez_can_advertise(st.get('adapter'))
            if own is False:
                print("        CONFIRMED: BlueZ's own advertiser "
                      '(bluetoothctl advertise on) is refused here too — so '
                      'this is the controller/firmware, NOT Ragnar. Use a '
                      'different adapter (the built-in radio if this is a USB '
                      'dongle).')
            elif own is True:
                print("        NOTE: BlueZ's own minimal advertiser WAS "
                      'accepted, but ours (which carries the 128-bit service '
                      'UUID) was not — please report this, including the block '
                      'above.')
            # The reason BlueZ hides behind "Failed to register advertisement".
            reason = bluetoothd_adv_failure()
            if reason:
                print(f'        bluetoothd says: {reason}')
            else:
                print('        (no bluetoothd log line found — run as root, or '
                      'check: journalctl -u bluetooth -n 50)')
            mode = ''
            try:
                with open('/etc/bluetooth/main.conf') as f:
                    m = re.search(r'^\s*ControllerMode\s*=\s*(\S+)', f.read(), re.M)
                    mode = m.group(1) if m else ''
            except Exception:
                pass
            if mode and mode.lower() == 'bredr':
                print('        /etc/bluetooth/main.conf sets ControllerMode = '
                      'bredr — that disables LE entirely. Remove it and restart '
                      'bluetooth.')
            fw = [ln for ln in _run(['dmesg']).splitlines()
                  if 'luetooth' in ln and ('fail' in ln.lower() or 'error' in ln.lower())]
            for ln in fw[-3:]:
                print(f'        dmesg: {ln.strip()[-120:]}')
            # If the failing radio is a dongle and a built-in one exists, point
            # at it — the onboard Pi controller is the known-good path.
            failing = st.get('adapter')
            builtins_ = [c for c in controllers
                         if c['builtin'] and c['hci'] != failing]
            if builtins_ and not any(c['hci'] == failing and c['builtin']
                                     for c in controllers):
                b = builtins_[0]
                print(f'        TRY: switch to the built-in radio '
                      f'{b["hci"]} ({b.get("address") or "?"}) under Settings → '
                      f'Bluetooth — {failing} looks like a dongle '
                      f'and the onboard controller is the known-good one.')
    else:
        check('Advertising starts', False, 'fix the failures above first')

    print('\n' + ('ALL GOOD — the box is advertising. Scan for the name above '
                  'with a BLE app (e.g. nRF Connect) to confirm over the air.'
                  if ok else 'Fix the FAIL lines above, then re-run: '
                  'sudo python3 ble_peripheral.py doctor'))
    return 0 if ok else 1


def main(argv=None) -> int:
    import sys

    argv = argv if argv is not None else sys.argv[1:]
    base_dir = os.path.dirname(os.path.abspath(__file__))
    cmd = argv[0] if argv else 'info'
    if cmd == 'info':
        return _cli_info(base_dir)
    if cmd == 'run':
        secs = float(argv[1]) if len(argv) > 1 else None
        return _cli_run(base_dir, secs)
    if cmd == 'selftest':
        return _cli_selftest(base_dir)
    if cmd == 'doctor':
        return _cli_doctor(base_dir)
    if cmd == 'bluez-setup':
        return _cli_bluez_setup(argv[1:])
    print(__doc__)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
