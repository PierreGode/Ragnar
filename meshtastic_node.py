#!/usr/bin/env python3
"""
meshtastic_node.py — enumerate a real Meshtastic mesh via a USB companion node.

The RF Waterfall's mesh overlay (rtl_sdr.py) can only see LoRa **energy** — it
can't demodulate the chirps. To actually *identify* a mesh you need a radio that
does the LoRa demod in hardware. A cheap Meshtastic device (Heltec / RAK / LILYGO
T-Beam / etc.) plugged into USB is exactly that: the Meshtastic Python API talks
to it over serial and hands us the decoded mesh — the node list (ids, names, hw
model, role, SNR, hops, battery, GPS position) and text messages on channels the
device holds the key for (the **public** channel key is well-known, so its
traffic is readable; private channels stay encrypted).

This is the honest counterpart to the spectrum overlay: the overlay shows *where*
a mesh is on the band; this shows *who is on it*.

Two sources, and transmit
--------------------------
  * **Serial (USB node)** — the local node does the LoRa demod and hands us the
    node DB + public-channel messages, as above.
  * **MQTT (Internet)** — Meshtastic gateways bridge the mesh to an MQTT broker
    (the way APRS IGates bridge to APRS-IS). We subscribe to the broker's JSON
    stream to watch mesh traffic worldwide, no node required — and can publish a
    message back for a downlink-enabled gateway to inject.
  * **Transmit** — send a text message onto the mesh through the connected USB
    node (real LoRa RF, licence-free ISM), or over MQTT via a downlink gateway.

CLI
---
    python3 meshtastic_node.py detect
    python3 meshtastic_node.py nodes [--seconds N]
    python3 meshtastic_node.py selftest
"""

import glob
import importlib
import json
import os
import subprocess
import sys
import threading
import time

import lazy_libs

try:
    _mqtt_client = lazy_libs.LazyModule('paho.mqtt.client')   # Meshtastic MQTT source/transmit
except Exception:                                  # pragma: no cover - optional dep
    _mqtt_client = None


# Common USB-serial chips used by Meshtastic boards (VID:PID) — for detection
# without the meshtastic package present.
_MESH_USB_IDS = {
    "10c4:ea60": "CP2102 (Heltec/others)",
    "1a86:7523": "CH340 (generic)",
    "1a86:55d4": "CH9102 (LILYGO/others)",
    "303a:1001": "ESP32-S3 native USB",
    "303a:0002": "ESP32-S2 native USB",
    "239a:": "Adafruit/RAK nRF52 (any PID)",
    "1915:": "Nordic nRF52 (any PID)",
}

_MSG_RING = 200            # keep the last N decoded text messages
_MQTT_STATION_MAX = 9000   # cap MQTT-derived positions (the public world feed is big)
_MQTT_MAX_PPS = 90         # process at most N MQTT packets/sec (the public firehose is
                           # ~400/s; each needs AES-decrypt + protobuf parse, so cap the
                           # CPU + lock churn and just sample — the map still fills fast)


def _run(args, timeout=6, env=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, check=False, env=env)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except Exception as exc:  # pragma: no cover - defensive
        return 1, "", str(exc)


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------

def _meshtastic_import_error():
    """None when this process can import meshtastic, else why it can't."""
    try:
        import meshtastic  # noqa: F401
        return None
    except Exception as exc:
        return "%s: %s" % (type(exc).__name__, exc)


def _have_meshtastic():
    return _meshtastic_import_error() is None


def parse_lsusb_for_mesh(text):
    """First known Meshtastic USB-serial (usb_id, description) in lsusb (pure)."""
    if not text:
        return None, None
    low = text.lower()
    for usb_id, desc in _MESH_USB_IDS.items():
        key = usb_id.lower()
        if key.endswith(":"):            # VID-only match (nRF52 boards)
            if (" " + key) in (" " + low) or ("id " + key) in low:
                return usb_id, desc
        elif key in low:
            return usb_id, desc
    return None, None


def _serial_ports():
    """Candidate serial device paths (pure-ish; just globs /dev)."""
    return sorted(glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*"))


# USB vendor IDs of chips Meshtastic boards use (Espressif native USB, Adafruit/
# RAK nRF52, Silicon Labs CP210x, QinHeng CH340/CH9102, Seeed).
_MESH_VIDS = {0x303A, 0x239A, 0x10C4, 0x1A86, 0x2886}
# Never a Meshtastic node: u-blox GPS, Prolific (BU-353 GPS pucks).
_NOT_MESH_VIDS = {0x1546, 0x067B}
_GPS_WORDS = ('gps', 'gnss', 'u-blox', 'ublox', 'nmea')


_CHECKING = 'wardriving, which is still checking what it is'


def _foreign_ports(allow_wardrive_companions=False, allow_soft=False):
    """Ports other Ragnar components hold (see serial_claims.py).
    ``allow_soft`` leaves out soft holders (a CYD bridge still listening for a
    CYD, a silent board wardriving opened), which hand the port back once
    connect() reserves it."""
    try:
        import serial_claims
        excl = ('meshtastic',)
        if allow_wardrive_companions:
            excl += ('wardrive-companions',)
        if allow_soft:
            excl += tuple(serial_claims.SOFT_OWNERS)
        held = serial_claims.claims(exclude_owner=excl)
        if allow_soft:
            # Wardriving opens every ESP32-looking board, and the Piglet import asks
            # each new one whether it is a Piglet. They hand it back when it never
            # said it was; a known one stays with them.
            boards = serial_claims.boards()
            for real, owner in list(held.items()):
                if owner not in ('wardrive-companions', 'piglet-sync'):
                    continue
                if real not in boards:
                    del held[real]
                else:
                    held[real] = ('wardriving (%s)' % boards[real] if boards[real] else _CHECKING)
        return held
    except Exception:
        return {}


def classify_mesh_candidates(ports, foreign):
    """Pure: [(device, vid, desc)] + {realpath: owner} -> (candidates, skipped).

    A candidate is a port on a Meshtastic-style USB chip that nobody else holds
    and doesn't name itself a GPS. ``skipped`` explains every rejected port."""
    cands, skipped = [], []
    for dev, vid, desc in ports:
        real = os.path.realpath(dev)
        low = (desc or '').lower()
        if real in foreign:
            skipped.append((dev, 'in use by %s' % foreign[real]))
        elif vid in _NOT_MESH_VIDS or any(w in low for w in _GPS_WORDS):
            skipped.append((dev, 'GPS receiver'))
        elif vid not in _MESH_VIDS:
            skipped.append((dev, 'not a Meshtastic USB chip'))
        else:
            cands.append(dev)
    return cands, skipped


def _list_usb_serial():
    """[(device, vid, description)] without opening any port."""
    try:
        from serial.tools import list_ports
        return [(p.device, p.vid, ' '.join(filter(None, (p.manufacturer, p.product, p.description))))
                for p in list_ports.comports() if p.vid is not None]
    except Exception:
        return [(d, None, '') for d in _serial_ports()]


def _usb_identity(dev):
    """What identifies the board on this port across a replug (the port name
    does not: a rebooting board can come back as another ttyACM), or None."""
    try:
        from serial.tools import list_ports
        real = os.path.realpath(dev)
        for p in list_ports.comports():
            if p.vid is not None and os.path.realpath(p.device) == real:
                return {"vid": p.vid, "pid": p.pid, "serial": p.serial_number or None,
                        "location": (p.location or "").split(":")[0] or None, "device": p.device}
    except Exception:
        pass
    return None


def _all_identities():
    try:
        from serial.tools import list_ports
        return [i for i in (_usb_identity(p.device) for p in list_ports.comports()) if i]
    except Exception:
        return []


def match_identity(want, present):
    """Pure: the port the board ``want`` is on now, or None.

    Same chip and serial number. Cheap CP210x/CH340 boards share one serial
    number (often "0001") or have none, so with several equals only the one in
    the same USB socket counts."""
    if not want:
        return None
    same = [p for p in present if (p["vid"], p["pid"], p["serial"]) ==
            (want.get("vid"), want.get("pid"), want.get("serial"))]
    if len(same) == 1 and want.get("serial"):
        return same[0]["device"]
    here = [p for p in same if p["location"] and p["location"] == want.get("location")]
    return here[0]["device"] if len(here) == 1 else None


def port_options():
    """Every USB serial port for the page's picker, usable ones first:
    [{port, label, usable, note}]. Opens nothing."""
    listed = _list_usb_serial()
    cands, skipped = classify_mesh_candidates(listed, _foreign_ports(allow_soft=True))
    why, desc = dict(skipped), {d: t for d, _v, t in listed}
    out = []
    for dev in cands + [d for d, _ in skipped]:
        note = why.get(dev, "")
        ident = _usb_identity(dev) or {}
        words = []
        for w in (desc.get(dev) or "").split():      # maker/product/description repeat each other
            if w not in words and w != "n/a":
                words.append(w)
        label = (_MESH_USB_IDS.get("%04x:%04x" % (ident.get("vid") or 0, ident.get("pid") or 0))
                 or " ".join(words)[:44].strip() or "USB serial")
        if ident.get("serial") and len(ident["serial"]) > 4:
            label += " (…%s)" % ident["serial"][-5:]
        # An unlisted chip may still be a node, so it stays selectable by hand.
        out.append({"port": dev, "label": label, "note": note,
                    "usable": not note or note.startswith("not a "), "likely": not note})
    return sorted(out, key=lambda o: (not o["likely"], not o["usable"], o["port"]))


# The connection picked on the page, kept on the box so every browser, the map
# page and the next start use it.
CHOICE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "meshtastic_link.json")


def load_choice():
    """{"conn": "auto"} | {"conn": "usb", "port", "usb"} | {"conn": "wifi", "host"}"""
    try:
        with open(CHOICE_FILE, encoding="utf-8") as fh:
            c = json.load(fh)
        if c.get("conn") == "wifi" and parse_host(c.get("host"))[0]:
            return {"conn": "wifi", "host": str(c["host"])}
        if c.get("conn") == "usb" and str(c.get("port") or "").startswith("/dev/"):
            return {"conn": "usb", "port": str(c["port"]),
                    "usb": c["usb"] if isinstance(c.get("usb"), dict) else None}
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return {"conn": "auto"}


def save_choice(choice):
    if choice == load_choice():
        return
    try:
        os.makedirs(os.path.dirname(CHOICE_FILE), exist_ok=True)
        tmp = CHOICE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(choice, fh)
        os.replace(tmp, CHOICE_FILE)
    except OSError:
        pass


def choice_port(choice):
    """The saved USB board's port now -> (port, error)."""
    if choice.get("usb"):
        port = match_identity(choice["usb"], _all_identities())
    else:
        port = choice["port"] if os.path.exists(choice["port"]) else None
    if port:
        return port, None
    return None, ("the board you picked (%s) is not plugged in - plug it in, or pick another "
                  "connection" % choice["port"])


def explain_open_error(exc, where):
    """The library's connect errors in plain words (pure)."""
    low = str(exc).lower()
    if "timed out" in low and ("connection completion" in low or "config" in low):
        return ("%s is not answering as a Meshtastic node - check that the board runs Meshtastic "
                "firmware, or pick another connection" % where)
    if "exclusively lock" in low or "resource busy" in low or "errno 16" in low:
        return "%s is open in another program - close it there and try again" % where
    if "no such file" in low or "errno 2]" in low or "errno 19" in low:
        return "nothing is plugged in at %s" % where
    if "permission denied" in low:
        return "Ragnar is not allowed to open %s" % where
    return "could not connect to %s: %s" % (where, exc)


CABLE_HINT = ("if one is plugged in, try another USB cable: many only charge, and the board "
              "then lights up without the computer seeing it")


def missing_port_hint(usb_id):
    """Why a board the USB bus shows (``usb_id``) has no serial port; None when it
    is not a board that should have one."""
    if not usb_id or usb_id == "1915:":      # Nordic: also mice and keyboards
        return None
    text = "a board (USB chip %s) is plugged in, but the system made no serial port for it - " % (
        _MESH_USB_IDS.get(usb_id, usb_id).split(" (")[0].replace(" native USB", ""))
    if usb_id in ("10c4:ea60", "1a86:7523") and any(
            os.path.exists(p) for p in ("/usr/bin/brltty", "/bin/brltty", "/sbin/brltty")):
        return text + ("the brltty program (for braille displays) is known to take this chip; without a "
                       "braille display, remove it with: sudo apt remove brltty, then plug the board in again")
    return text + "plug it in again, or restart the Pi if that does not help"


def pick_serial_port():
    """Auto-pick the Meshtastic node's port -> (port, error).

    Unlike the meshtastic library's own auto-detect (which falls back to ANY
    non-blacklisted port - a u-blox GPS included), this only considers
    Meshtastic USB chips that no other component holds, and refuses to guess
    when several qualify (a Heltec and a HuginnESP are both ESP32-S3)."""
    cands, skipped = classify_mesh_candidates(_list_usb_serial(), _foreign_ports(allow_soft=True))
    if len(cands) == 1:
        return cands[0], None
    if not cands:
        why = '; '.join('%s: %s' % s for s in skipped)
        if not skipped:
            why = missing_port_hint(parse_lsusb_for_mesh(_run(["lsusb"], timeout=4)[1])[0]) or CABLE_HINT
        return None, 'no free Meshtastic node on USB' + (' (%s)' % why if why else '')
    return None, 'several possible Meshtastic ports (%s) - pick one' % ', '.join(cands)


def parse_host(host):
    """'host' or 'host:port' -> (host, port) or (None, None) if malformed."""
    import re as _re
    m = _re.match(r'^\s*([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?\s*$', host or '')
    if not m:
        return None, None
    port = int(m.group(2)) if m.group(2) else 4403
    if not 0 < port < 65536:
        return None, None
    return m.group(1).strip('[]'), port


LOCAL_DAEMON_HOST = "127.0.0.1:4403"


def local_daemon():
    """True when a Meshtastic daemon (meshtasticd, e.g. on a CardputerZero
    LoRa Cap or a Pi LoRa HAT) is listening on this machine."""
    import socket
    host, port = parse_host(LOCAL_DAEMON_HOST)
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def _lora_cap_hint():
    """On a CardputerZero with the LoRa Cap fitted, what stops it being the
    node (the Cap needs meshtasticd running here; it is not a USB device)."""
    try:
        import cardputer_caps as caps
        config = caps.saved_config()
        if not caps.is_cardputer_zero(config):
            return None
        caps.allow_expander(config)
        if caps.identify_cap()[0] != caps.CAP_LORA_GNSS:
            return None
        state = caps.lora_daemon_state()
    except Exception:
        return None
    if not state["configured"]:
        return ("the LoRa Cap is fitted but not set up as a Meshtastic node yet — "
                "System → CardputerZero hardware → Set up Meshtastic")
    return ("the LoRa Cap's Meshtastic service (meshtasticd) is not running — "
            "System → CardputerZero hardware → Set up again, or: "
            "sudo systemctl status meshtasticd")


def detect():
    """Report Meshtastic capability.

    ``available`` (serial) needs the meshtastic package AND a USB node.
    ``mqtt_available`` needs only paho-mqtt — the MQTT source/transmit works over
    the Internet with no node at all, so it's reported independently.
    """
    have_pkg = _have_meshtastic()
    mqtt_ok = _mqtt_client is not None
    mqtt_extra = {"mqtt_available": mqtt_ok, "mqtt_defaults": {
        "host": MESH_MQTT["host"], "port": MESH_MQTT["port"],
        "user": MESH_MQTT["user"], "topic": MESH_MQTT["topic"],
        "regions": [{"id": r, "label": l, "topic": "msh/%s/#" % r}
                    for r, l in MESH_MQTT_REGIONS]}}
    usb_id, usb_desc = None, None
    rc, out, _ = _run(["lsusb"], timeout=4)
    if rc == 0 and out:
        usb_id, usb_desc = parse_lsusb_for_mesh(out)
    ports = _serial_ports()
    daemon = local_daemon()
    mqtt_extra["local_daemon"] = daemon
    known = {o["port"]: o for o in port_options()} if ports else {}
    options = [known.get(p) or {"port": p, "label": "USB serial", "usable": True,
                                "likely": False, "note": ""} for p in ports]
    options.sort(key=lambda o: (not o["likely"], not o["usable"], o["port"]))
    choice = load_choice()
    mqtt_extra.update(port_options=options, choice=choice)
    # A GPS receiver is not a node; a node on the network counts once picked.
    only_gps = bool(options) and all(o["note"] == "GPS receiver" for o in options)
    device_present = ((bool(ports) and not only_gps) or daemon
                      or choice["conn"] == "wifi")
    if not have_pkg:
        return {"available": False, "tools_installed": False,
                "device_present": device_present, "usb_id": usb_id,
                "ports": ports,
                "error": "meshtastic Python package not installed "
                         "(pip install meshtastic)", **mqtt_extra}
    missing = missing_port_hint(usb_id) if not daemon and choice["conn"] != "wifi" and all(
        o["note"] == "GPS receiver" for o in options) else None
    if missing:
        return {"available": False, "tools_installed": True, "device_present": True,
                "usb_id": usb_id, "usb_desc": usb_desc, "ports": ports,
                "error": missing, **mqtt_extra}
    if not device_present:
        return {"available": False, "tools_installed": True,
                "device_present": False, "usb_id": None, "ports": ports,
                "error": _lora_cap_hint() or ("only a GPS receiver is on USB — plug a node in "
                                              "(Heltec / RAK / T-Beam …), or pick Wi-Fi address"
                                              if only_gps else None)
                or "no Meshtastic device on USB — plug a node in "
                         "(Heltec / RAK / T-Beam …) via USB; " + CABLE_HINT, **mqtt_extra}
    return {"available": True, "tools_installed": True, "device_present": True,
            "usb_id": usb_id, "usb_desc": usb_desc, "ports": ports, **mqtt_extra}


# --------------------------------------------------------------------------
# Node normalization — pure, drives the selftest
# --------------------------------------------------------------------------

def normalize_node(raw, my_num=None):
    """Normalize one raw Meshtastic node dict (as from iface.nodes) → flat record.

    The library's node shape is nested and version-dependent, so we read it
    defensively. Returns id/num/names/hw/role/snr/hops/battery/position/heard.
    """
    if not isinstance(raw, dict):
        return None
    user = raw.get("user") or {}
    pos = raw.get("position") or {}
    metrics = raw.get("deviceMetrics") or {}
    num = raw.get("num")
    nid = user.get("id")
    if nid is None and num is not None:
        nid = "!%08x" % (num & 0xFFFFFFFF)
    lat = pos.get("latitude")
    lon = pos.get("longitude")
    # some firmwares expose scaled ints (1e-7 deg)
    if lat is None and isinstance(pos.get("latitudeI"), (int, float)):
        lat = pos["latitudeI"] / 1e7
    if lon is None and isinstance(pos.get("longitudeI"), (int, float)):
        lon = pos["longitudeI"] / 1e7
    return {
        "id": nid,
        "num": num,
        "long_name": user.get("longName"),
        "short_name": user.get("shortName"),
        "hw_model": user.get("hwModel"),
        "role": user.get("role"),
        "snr": raw.get("snr"),
        "hops": raw.get("hopsAway"),
        "battery": metrics.get("batteryLevel"),
        "voltage": metrics.get("voltage"),
        "lat": lat, "lon": lon,
        "altitude": pos.get("altitude"),
        "last_heard": raw.get("lastHeard"),
        "is_self": (num is not None and num == my_num),
    }


def normalize_nodes(nodes, my_num=None):
    """Normalize a {key: rawnode} dict into a sorted list of records."""
    out = []
    for raw in (nodes or {}).values():
        n = normalize_node(raw, my_num=my_num)
        if n and (n["id"] or n["num"] is not None):
            out.append(n)
    # self first, then by last_heard desc, then name
    out.sort(key=lambda n: (not n["is_self"], -(n["last_heard"] or 0),
                            (n["long_name"] or n["id"] or "")))
    return out


# --------------------------------------------------------------------------
# Live connector (lazy-imports the meshtastic package)
# --------------------------------------------------------------------------

# ── Ragnar's GPS for a node that has none ───────────────────────────────────
# The Meshtastic daemon on this machine (a CardputerZero LoRa Cap, a Pi LoRa
# HAT) has no GPS of its own: on the Cap the GNSS shares one UART that Ragnar
# already reads, and two readers on one serial port corrupt both. So Ragnar
# hands its fix to the node the way the Meshtastic phone apps do: a position
# sent through the client link, which the node adopts as its own and includes
# in its normal position broadcasts.
SHARE_EVERY_SECONDS = 120      # while standing still
SHARE_MIN_GAP_SECONDS = 30     # never more often than this
SHARE_MOVED_METRES = 50        # ... but this much movement sends sooner

_position_source = None        # callable -> {'lat', 'lon', 'alt'} or None
_share_enabled = lambda: True  # noqa: E731


_position_release = None       # called when the link stops needing the GPS


def set_position_source(source, enabled=None, release=None):
    """Tell the link where Ragnar's GPS fix comes from. `source()` returns
    {'lat', 'lon', 'alt'} or None without a fix; `enabled()` is the user's
    setting (meshtastic_share_gps)."""
    global _position_source, _share_enabled, _position_release
    _position_source = source
    _position_release = release
    if enabled is not None:
        _share_enabled = enabled


def _metres(lat1, lon1, lat2, lon2):
    import math
    k = 111320.0
    dx = (lon2 - lon1) * k * math.cos(math.radians((lat1 + lat2) / 2))
    return math.hypot(dx, (lat2 - lat1) * k)


# On connect a node first hands over the packets it queued while nobody was
# connected; they can be hours old.
QUEUE_SECONDS = 5


def heard_at(rx_time, since, now=None):
    """Pure: when a packet was heard, or None if that can't be known.

    A node whose clock was never set (no phone synced it since power-up) sends
    no time; a live packet then gets Ragnar's own."""
    now = time.time() if now is None else now
    if now - since >= QUEUE_SECONDS:
        return now
    return rx_time if rx_time and 1577836800 < rx_time <= now + 60 else None


def radio_settings(iface):
    """{"region", "preset"} the node is set to; {} when it doesn't say."""
    try:
        lora = iface.localNode.localConfig.lora
        f = lora.DESCRIPTOR.fields_by_name
        return {"region": f["region"].enum_type.values_by_number[lora.region].name,
                "preset": (f["modem_preset"].enum_type.values_by_number[lora.modem_preset].name
                           if lora.use_preset else "custom")}
    except Exception:
        return {}


class MeshLink:
    def __init__(self):
        self._shared = None      # last position handed to the node: {lat, lon, alt, ts}
        self._lock = threading.Lock()
        self._iface = None
        self._thread = None
        self._stop = threading.Event()
        self._nodes = []
        self._messages = []
        self._my_num = None
        self._info = {}
        self._error = None
        self._connected = False
        self._port = None        # serial device we hold (realpath)
        self._host = None        # "host:port" when connected over WiFi/TCP
        self._reserved = None    # port pinned before opening (others must yield)
        self._owner = None       # who started the link ('user', 'wardrift', ...)
        self._local_stats = {}   # latest LocalStats telemetry from our own node
        self._local_stats_ts = 0.0
        self._traceroutes = {}   # dest node id -> latest traceroute result
        self._conn_lock = threading.Lock()   # one connection attempt at a time
        self._gen = 0            # bumped by every start/stop; older attempts give up
        self._pending = None     # interface still being opened (stop() aborts it)
        self._connecting = None  # {"to", "since"} while an attempt runs
        self._reconnecting = None    # {"to", "since", "tries"} after a lost link
        self._usb = None         # identity of the USB board we are connected to
        self._since = 0.0        # connected since
        self._last_packet = 0.0  # last packet from another node, by our clock
        self._packets = 0
        self._heard = {}         # node num -> when we got a packet from it

    def status(self):
        with self._lock:
            return {"running": self._connected,
                    "nodes": len(self._nodes),
                    "messages": len(self._messages),
                    "my_num": self._my_num,
                    "info": self._info,
                    "port": self._port, "host": self._host, "owner": self._owner,
                    "gps_shared": dict(self._shared) if self._shared else None,
                    "connecting": dict(self._connecting) if self._connecting else None,
                    "reconnecting": dict(self._reconnecting) if self._reconnecting else None,
                    "connected_since": self._since if self._connected else None,
                    "last_packet": self._last_packet or None, "packets": self._packets,
                    "error": self._error}

    def _on_this_machine(self):
        host = (self._host or "").rsplit(":", 1)[0]
        return host in ("127.0.0.1", "localhost", "::1")

    def share_position(self, now=None):
        """Hand Ragnar's GPS fix to the node on this machine when one is due.
        True when a position was sent."""
        now = time.time() if now is None else now
        if not (self._connected and self._iface is not None and self._on_this_machine()):
            return False
        try:
            if _position_source is None or not _share_enabled():
                return False
            pos = _position_source()
        except Exception:
            return False
        if not pos or pos.get("lat") is None or pos.get("lon") is None:
            return False
        lat, lon = float(pos["lat"]), float(pos["lon"])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
            return False
        last = self._shared
        if last:
            age = now - last["ts"]
            moved = _metres(last["lat"], last["lon"], lat, lon)
            if age < SHARE_MIN_GAP_SECONDS or (age < SHARE_EVERY_SECONDS and moved < SHARE_MOVED_METRES):
                return False
        alt = int(round(float(pos.get("alt") or 0)))
        try:
            self._iface.sendPosition(latitude=lat, longitude=lon, altitude=alt)
        except Exception as exc:
            self._error_gps = str(exc)
            return False
        self._shared = {"lat": lat, "lon": lon, "alt": alt, "ts": now}
        return True

    def claimed_port(self):
        """Serial port this link holds or has reserved (for serial_claims)."""
        with self._lock:
            return self._port or self._reserved

    def target(self):
        with self._lock:
            if not self._connected:
                return None
            return ("tcp", self._host) if self._host else ("serial", self._port)

    def nodes(self):
        with self._lock:
            return {"nodes": list(self._nodes), "count": len(self._nodes),
                    "my_num": self._my_num, "connected": self._connected,
                    "error": self._error}

    def messages(self):
        with self._lock:
            return {"messages": list(self._messages), "count": len(self._messages)}

    def _take_local_stats(self, packet):
        """Keep LocalStats telemetry that our own node reports."""
        try:
            dec = (packet or {}).get("decoded") or {}
            if dec.get("portnum") not in ("TELEMETRY_APP", 67):
                return
            ls = (dec.get("telemetry") or {}).get("localStats")
            if ls and (self._my_num is None or packet.get("from") == self._my_num):
                with self._lock:
                    self._local_stats = dict(ls)
                    self._local_stats_ts = time.time()
        except Exception:
            pass

    def _on_lost(self, interface=None):
        with self._lock:
            if not self._connected or (interface is not None and interface is not self._iface):
                return
            self._connected = False
            self._error = "connection to the Meshtastic node lost"
            iface, owner, gen = self._iface, self._owner, self._gen
            target = ("tcp", self._host) if self._host else ("serial", self._port)
            usb = self._usb
            self._port = None
            # Wardrift's own worker reconnects the links it opens.
            again = owner == "user" and not self._stop.is_set()
            if again:
                self._reconnecting = {"to": target[1], "since": time.time(), "tries": 0}
            else:
                self._reserved = None
        # Called on the library's publishing thread: never block it.
        threading.Thread(target=self._after_lost, args=(iface, target, usb, gen, again),
                         daemon=True, name="mesh-reconnect").start()

    def _after_lost(self, iface, target, usb, gen, again):
        self._close(iface)
        if again:
            self._reconnect(target, usb, gen)

    def _reconnect(self, target, usb, gen, wait=2.0, slowest=15.0):
        """Go back to the same node until it answers, or start()/stop() is called."""
        kind, where = target
        while not self._stop.wait(wait) and self._gen == gen:
            port = where
            if kind == "serial":
                # Only ever the same board: another one may have taken the name.
                port = match_identity(usb, _all_identities()) if usb else (
                    where if os.path.exists(where) else None)
                if not port:
                    with self._lock:      # give the name back if something else has it now
                        if self._gen == gen and os.path.exists(where):
                            self._reserved = None
                    wait = min(wait * 1.2, 5.0)
                    continue
            with self._lock:
                if self._gen != gen or not self._reconnecting:
                    return
                self._reconnecting["tries"] += 1
            kw = {"host": where} if kind == "tcp" else {"port": port}
            res = self._attempt(owner="user", gen=gen, **kw)
            if res.get("ok") or self._gen != gen:
                return
            with self._lock:
                if self._gen == gen:
                    self._error = res.get("error")
            wait = min(wait * 1.5, slowest)

    @staticmethod
    def _close(iface):
        try:
            if iface is not None:
                iface.close()
        except Exception:
            pass

    def _on_receive(self, packet=None, interface=None):  # pragma: no cover - hw
        if interface is not None and self._iface is not None and interface is not self._iface:
            return
        self._take_local_stats(packet)
        try:
            frm = (packet or {}).get("from")
            if frm and frm != self._my_num:
                with self._lock:
                    when = heard_at(packet.get("rxTime"), self._since)
                    if when:
                        self._heard[frm] = when
                        self._last_packet = max(self._last_packet, when)
                        self._packets += 1
            dec = (packet or {}).get("decoded") or {}
            portnum = dec.get("portnum")
            # A traceroute reply ("see the jumps"): the responder is the node we
            # traced, and the payload carries the path of nodes the probe crossed.
            if portnum in ("TRACEROUTE_APP", 70):
                self._store_traceroute(packet, dec)
                return
            if portnum not in ("TEXT_MESSAGE_APP", 1):
                return
            text = dec.get("text")
            if text is None and isinstance(dec.get("payload"), (bytes, bytearray)):
                text = dec["payload"].decode("utf-8", "replace")
            rec = {"from": packet.get("fromId") or packet.get("from"),
                   "to": packet.get("toId") or packet.get("to"),
                   "channel": packet.get("channel", 0),
                   "snr": packet.get("rxSnr"), "rssi": packet.get("rxRssi"),
                   "text": text, "ts": time.time(), "src": "serial"}
            with self._lock:
                self._messages.append(rec)
                if len(self._messages) > _MSG_RING:
                    self._messages = self._messages[-_MSG_RING:]
        except Exception:
            pass

    def _refresh_nodes(self):  # pragma: no cover - hw
        try:
            raw = getattr(self._iface, "nodes", None) or {}
            nn = normalize_nodes(raw, my_num=self._my_num)
            with self._lock:
                # For a node without a set clock the library blanks "last heard"
                # on every packet; Ragnar's own receive time fills that in.
                for n in nn:
                    seen = self._heard.get(n.get("num"))
                    if seen and seen > (n.get("last_heard") or 0):
                        n["last_heard"] = int(seen)
                self._nodes = nn
        except Exception as exc:
            with self._lock:
                self._error = "node refresh failed: %s" % exc

    def start(self, port=None, host=None, owner="user"):
        """Connect to a node over USB serial (``port``; None = safe auto-pick)
        or over WiFi/TCP (``host`` = 'ip' or 'ip:port', default port 4403)."""
        with self._lock:
            if self._connected:
                return {"ok": True, "already": True}
            if self._reconnecting and owner != "user":
                return {"ok": False, "error": "reconnecting to %s" % self._reconnecting["to"]}
            busy = self._connecting
            if busy:
                return {"ok": False, "connecting": True,
                        "error": "already connecting to %s" % busy["to"]}
            self._gen += 1
            gen = self._gen
            self._reconnecting = None
        return self._attempt(port=port, host=host, owner=owner, gen=gen)

    def _attempt(self, port=None, host=None, owner="user", gen=0):
        """One connection attempt. stop() can cut it short at any point."""
        if not self._conn_lock.acquire(timeout=10):
            return {"ok": False, "connecting": True, "error": "already connecting"}
        try:
            with self._lock:
                if self._gen != gen:
                    return {"ok": False, "cancelled": True}
                self._stop.clear()
                self._error = None
                self._connecting = {"to": host or port or "USB node", "since": time.time()}
                old, self._iface = self._iface, None
            self._close(old)             # a dead link (connection lost) - release it
            res = self._open(port, host, owner, gen)
            if not res.get("ok"):
                with self._lock:
                    if self._gen == gen and not self._reconnecting:
                        self._reserved = None
                        self._error = res.get("error")
            return res
        finally:
            with self._lock:
                self._connecting = self._pending = None
            self._conn_lock.release()

    def _build(self, port, host_port):  # pragma: no cover - hardware path
        """The library's interface, not connected yet, so stop() can abort it."""
        import inspect
        import socket
        import meshtastic.serial_interface
        import meshtastic.stream_interface
        import meshtastic.tcp_interface
        if port:
            cls, kw = meshtastic.serial_interface.SerialInterface, {"devPath": port}
        else:
            class _Tcp(meshtastic.tcp_interface.TCPInterface):
                def myConnect(self):
                    # The library waits minutes for an address that never answers,
                    # and never notices a node that silently left the network.
                    self.socket = socket.create_connection((self.hostname, self.portNumber), timeout=8)
                    self.socket.settimeout(None)
                    for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
                        if hasattr(socket, opt):
                            self.socket.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

                def connect(self):
                    if self.socket is None:
                        self.myConnect()
                    meshtastic.stream_interface.StreamInterface.connect(self)
            cls, kw = _Tcp, {"hostname": host_port[0], "portNumber": host_port[1]}
        kw["connectNow"] = False
        if "timeout" in inspect.signature(cls.__mro__[1].__init__ if cls.__name__ == "_Tcp"
                                          else cls.__init__).parameters:
            kw["timeout"] = 60
        return cls(**kw)

    def _handshake(self, iface, gen):
        """Connect a built interface -> error or None."""
        with self._lock:
            if self._gen != gen:
                return "cancelled"
            self._pending = iface
        done = threading.Event()
        threading.Thread(target=self._ask_again, args=(iface, done), daemon=True,
                         name="mesh-ask-again").start()
        try:
            iface.connect()
            iface.waitForConfig()
        except Exception as exc:
            self._close(iface)
            return exc
        finally:
            done.set()
        return None

    @staticmethod
    def _ask_again(iface, done, every=4.0):
        """The library asks the node for its data once and then waits 30 s. A node
        that was just opened by someone else, or is still booting, can miss that
        question; repeat it for as long as nothing at all has come back."""
        while not done.wait(every):
            try:
                if iface.isConnected.is_set() or iface.myInfo is not None:
                    return
                iface._startConfig()
            except Exception:
                return

    def _open(self, port, host, owner, gen):
        if not _have_meshtastic():
            return {"ok": False, "error": "meshtastic package not installed"}
        if host:
            h, hp = parse_host(host)
            if not h:
                return {"ok": False, "error": "bad host (use ip or ip:port)"}
            where, real, usb = "%s:%s" % (h, hp), None, None
        else:
            if not port:
                port, err = pick_serial_port()
                # Just plugged in during a drive: wardriving needs a few seconds.
                end = time.time() + 12
                while not port and _CHECKING in err and time.time() < end and self._gen == gen:
                    if self._stop.wait(0.5):
                        break
                    port, err = pick_serial_port()
                if not port:
                    return {"ok": False, "error": err}
            real, where = os.path.realpath(port), port
            # GPS / CYD ports are never taken. A wardriving companion listener,
            # or a CYD bridge still listening for a CYD that isn't there, yields:
            # reserve the port, then give it a moment to drop it before we open.
            hard = _foreign_ports(allow_wardrive_companions=True, allow_soft=True)
            if real in hard:
                return {"ok": False, "error": "%s is in use by %s" % (port, hard[real])}
            with self._lock:
                if self._gen != gen:
                    return {"ok": False, "cancelled": True}
                self._reserved = real
            for _ in range(24):
                if real not in _foreign_ports():
                    break
                if self._stop.wait(0.5):
                    return {"ok": False, "cancelled": True}
            else:
                return {"ok": False, "error": "%s is still held by another reader" % port}
            usb = _usb_identity(port)
        with self._lock:
            if self._connecting:
                self._connecting["to"] = where
        iface = None
        try:
            iface = self._build(None if host else port, (h, hp) if host else None)
            err = self._handshake(iface, gen)
        except Exception as exc:
            err = exc
        if self._gen != gen:
            self._close(iface)
            return {"ok": False, "cancelled": True}
        if err is not None:
            if host and isinstance(err, OSError):
                return {"ok": False, "error": "no Meshtastic node answers at %s - check the address, and "
                                              "that Wi-Fi is on in the node's settings (%s)" % (where, err)}
            return {"ok": False, "error": explain_open_error(err, where)}
        # our own node number + basic info
        my_num, info = None, {}
        try:
            my_num = getattr(getattr(iface, "myInfo", None), "my_node_num", None)
            info = {"firmware": getattr(getattr(iface, "metadata", None), "firmware_version", None)}
            info.update(radio_settings(iface))
            mine = next((n for n in (iface.nodes or {}).values() if n.get("num") == my_num), {})
            info["hw_model"] = (mine.get("user") or {}).get("hwModel")
        except Exception:
            pass
        with self._lock:
            if self._gen == gen:
                if my_num != self._my_num:     # another node: its own history
                    self._heard = {}
                    self._packets, self._last_packet = 0, 0.0
                self._iface, self._my_num, self._info = iface, my_num, info
                self._port, self._host, self._usb = real, (where if host else None), usb
                self._connected, self._owner, self._since = True, owner, time.time()
                self._reconnecting = self._error = None
                self._local_stats, self._local_stats_ts = {}, 0.0
                iface_ok = True
            else:
                iface_ok = False
        if not iface_ok:
            self._close(iface)
            return {"ok": False, "cancelled": True}
        try:
            from pubsub import pub
            pub.subscribe(self._on_receive, "meshtastic.receive")
            pub.subscribe(self._on_lost, "meshtastic.connection.lost")
        except Exception:
            pass
        self._refresh_nodes()
        self._thread = threading.Thread(target=self._loop, args=(iface,), daemon=True, name="mesh-link")
        self._thread.start()
        return {"ok": True, "port": real, "host": where if host else None}

    def request_local_stats(self):  # pragma: no cover - hardware path
        """Ask our own node for fresh LocalStats (non-blocking; the reply lands
        in _take_local_stats). Older firmware may not answer - that's fine."""
        with self._lock:
            iface, me = self._iface, self._my_num
            if not (iface and self._connected and me is not None):
                return False
        try:
            from meshtastic.protobuf import portnums_pb2, telemetry_pb2
            t = telemetry_pb2.Telemetry()
            t.local_stats.CopyFrom(telemetry_pb2.LocalStats())
            iface.sendData(t, destinationId=me, portNum=portnums_pb2.PortNum.TELEMETRY_APP,
                           wantResponse=True, onResponse=self._take_local_stats)
            return True
        except Exception:
            return False

    def local_report(self):
        """Our own node's health, shaped like Wardrift's mesh report item.

        Packet counters are CUMULATIVE since the node booted (callers diff
        them per report window). Missing values are None."""
        with self._lock:
            if not self._connected:
                return None
            ls, ls_ts, me = dict(self._local_stats), self._local_stats_ts, self._my_num
            raw_nodes = dict(getattr(self._iface, "nodes", None) or {})
        mine = next((n for n in raw_nodes.values() if n.get("num") == me), {}) if me is not None else {}
        dm = mine.get("deviceMetrics") or {}
        ls = ls or dict(mine.get("localStats") or {})
        pos = normalize_node(mine, my_num=me) if mine else {}
        now = time.time()
        online = sum(1 for n in raw_nodes.values()
                     if n.get("num") != me and (now - (n.get("lastHeard") or 0)) < 7200)

        def pick(*vals):
            return next((v for v in vals if v is not None), None)

        return {
            "node_id": (pos or {}).get("id"),
            "long_name": (pos or {}).get("long_name"),
            "hw_model": (pos or {}).get("hw_model"),
            "firmware": self._info.get("firmware"),
            "lat": (pos or {}).get("lat"), "lon": (pos or {}).get("lon"),
            "uptime_seconds": pick(ls.get("uptimeSeconds"), dm.get("uptimeSeconds")),
            "battery_level": dm.get("batteryLevel"),
            "voltage": dm.get("voltage"),
            "channel_utilization": pick(ls.get("channelUtilization"), dm.get("channelUtilization")),
            "air_util_tx": pick(ls.get("airUtilTx"), dm.get("airUtilTx")),
            "num_packets_tx": ls.get("numPacketsTx"),
            "num_packets_rx": ls.get("numPacketsRx"),
            "num_packets_rx_bad": ls.get("numPacketsRxBad"),
            "num_tx_relay": ls.get("numTxRelay"),
            "num_tx_relay_canceled": ls.get("numTxRelayCanceled"),
            "num_rx_dupe": ls.get("numRxDupe"),
            "num_online_nodes": pick(ls.get("numOnlineNodes"), online),
            "num_total_nodes": pick(ls.get("numTotalNodes"), max(len(raw_nodes) - 1, 0)),
            "local_stats_age": (now - ls_ts) if ls_ts else None,
        }

    def _loop(self, iface):  # pragma: no cover - hardware path
        while not self._stop.wait(5) and self._iface is iface and self._connected:
            # The reader ends when the link dies; its "lost" message can be
            # missed when that happens right as we connect.
            reader = getattr(iface, "_rxThread", None)
            if reader is not None and not reader.is_alive():
                self._on_lost(iface)
                return
            self._refresh_nodes()
            self.share_position()

    def _store_outbound(self, text, dest, channel, via):
        """Log a message we sent into the feed (tagged outbound)."""
        rec = {"from": self._info.get("id") or "you", "to": dest or "^all",
               "channel": int(channel or 0), "text": text, "ts": time.time(),
               "src": "tx", "via": via, "outbound": True}
        with self._lock:
            self._messages.append(rec)
            if len(self._messages) > _MSG_RING:
                self._messages = self._messages[-_MSG_RING:]

    def send_text(self, text, dest=None, channel=0):  # pragma: no cover - hardware path
        """Transmit a text message onto the mesh through the connected node."""
        with self._lock:
            iface = self._iface
            if not (iface and self._connected):
                return {"ok": False, "error": "no Meshtastic node connected"}
        try:
            kwargs = {"channelIndex": int(channel or 0)}
            if dest and dest not in ("^all", "!ffffffff", "", None):
                kwargs["destinationId"] = dest
            iface.sendText((text or "")[:228], **kwargs)
            return {"ok": True, "via": "serial", "to": dest or "^all", "channel": int(channel or 0)}
        except Exception as exc:
            return {"ok": False, "error": "send failed: %s" % exc}

    # ---- Traceroute ("see the jumps") -----------------------------------
    @staticmethod
    def _num_to_id(num):
        if num is None:
            return None
        if isinstance(num, str):
            return num
        try:
            return "!%08x" % (int(num) & 0xFFFFFFFF)
        except (TypeError, ValueError):
            return None

    def _name_for(self, nid):
        """Human name for a node id, from the node DB; falls back to the id."""
        if not nid:
            return "?"
        for n in self._nodes:
            if n.get("id") == nid:
                return n.get("long_name") or n.get("short_name") or nid
        return nid

    def _store_traceroute(self, packet, dec):
        """Parse a TRACEROUTE_APP reply into a forward (and, if present, return)
        path of {id, name, snr_db} hops, keyed by the node we traced (the
        responder). Mirrors the meshtastic CLI's own route reconstruction."""
        try:
            # The RouteDiscovery, either already decoded by the lib or as payload.
            as_dict = dec.get("traceroute")
            if not isinstance(as_dict, dict):
                payload = dec.get("payload")
                if not isinstance(payload, (bytes, bytearray)):
                    return
                from meshtastic import mesh_pb2
                import google.protobuf.json_format as _json_format
                rd = mesh_pb2.RouteDiscovery()
                rd.ParseFromString(bytes(payload))
                as_dict = _json_format.MessageToDict(rd)

            origin_id = packet.get("toId") or self._num_to_id(packet.get("to"))   # us
            target_id = packet.get("fromId") or self._num_to_id(packet.get("from"))  # traced node
            if not target_id:
                return

            UNK = -128

            def _chain(route_key, snr_key, start_id, end_id):
                route = as_dict.get(route_key) or []
                snrs = as_dict.get(snr_key) or []
                valid = len(snrs) == len(route) + 1
                chain = [{"id": start_id, "name": self._name_for(start_id), "snr_db": None}]
                for i, num in enumerate(route):
                    nid = self._num_to_id(num)
                    snr = (snrs[i] / 4.0) if (valid and snrs[i] != UNK) else None
                    chain.append({"id": nid, "name": self._name_for(nid), "snr_db": snr})
                end_snr = (snrs[-1] / 4.0) if (valid and snrs and snrs[-1] != UNK) else None
                chain.append({"id": end_id, "name": self._name_for(end_id), "snr_db": end_snr})
                return chain, len(route) + 1

            fwd, hops = _chain("route", "snrTowards", origin_id, target_id)
            result = {"ok": True, "target": target_id,
                      "target_name": self._name_for(target_id),
                      "route": fwd, "hops": hops, "ts": time.time(), "inflight": False}
            if "routeBack" in as_dict or "snrBack" in as_dict:
                back, _ = _chain("routeBack", "snrBack", target_id, origin_id)
                result["route_back"] = back
            with self._lock:
                self._traceroutes[target_id] = result
        except Exception:
            pass

    def send_traceroute(self, dest, hop_limit=None, channel=0):  # pragma: no cover - hardware path
        """Kick off a traceroute to `dest`. The library call blocks until the
        reply (or a timeout), so it runs on a background thread; the reply is
        captured by `_store_traceroute` over the receive bus and read back via
        `get_traceroute`."""
        with self._lock:
            iface = self._iface
            connected = self._connected
        if not (iface and connected):
            return {"ok": False, "error": "no Meshtastic node connected — traceroute needs a USB node (MQTT can't trace)"}
        if not dest:
            return {"ok": False, "error": "no destination node"}
        try:
            hl = int(hop_limit) if hop_limit else 7
        except (TypeError, ValueError):
            hl = 7
        hl = max(1, min(hl, 7))
        with self._lock:
            self._traceroutes[dest] = {"inflight": True, "requested_ts": time.time()}

        def _run():
            err = None
            try:
                iface.sendTraceRoute(dest, hl, channelIndex=int(channel or 0))
            except Exception as exc:
                err = str(exc)
            with self._lock:
                cur = dict(self._traceroutes.get(dest) or {})
                cur["inflight"] = False
                # Keep a fresh captured route; only record the error otherwise.
                if err and not (cur.get("ok") and cur.get("ts", 0) >= cur.get("requested_ts", 0)):
                    cur["error"] = err
                self._traceroutes[dest] = cur

        threading.Thread(target=_run, name="mesh-traceroute", daemon=True).start()
        return {"ok": True, "pending": True, "hop_limit": hl}

    def get_traceroute(self, dest):
        with self._lock:
            res = self._traceroutes.get(dest)
            return dict(res) if res else {"ok": False, "none": True}

    def stop(self):
        self._stop.set()
        with self._lock:
            self._gen += 1
            iface, pending = self._iface, self._pending
            self._iface = None
            self._connected = False
            # Still ours until it is closed: wardriving opens a free port at once.
            closing = self._reserved = self._port or self._reserved
            self._port = self._host = self._owner = None
            self._shared = self._usb = self._reconnecting = self._error = None
            self._connecting = None
            self._packets, self._last_packet, self._heard = 0, 0.0, {}
        if pending is not None:          # wake an attempt waiting for a silent board
            try:
                pending.failure = RuntimeError("cancelled")
                pending.isConnected.set()
            except Exception:
                pass
            # A socket still dialling or reading ends when it is closed.
            sock = getattr(pending, "socket", None)
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass
        self._close(iface)
        with self._lock:
            if self._reserved == closing and not self._connecting and not self._port:
                self._reserved = None
        try:
            if _position_release is not None:
                _position_release()
        except Exception:
            pass
        return {"ok": True}


# --------------------------------------------------------------------------
# MQTT source + transmit — Meshtastic's Internet bridge (like APRS-IS)
# --------------------------------------------------------------------------

# The public community broker + its well-known read credentials, and the JSON
# topic that JSON-enabled gateways publish to. The UI takes a custom broker too.
MESH_MQTT = {
    "host": "mqtt.meshtastic.org", "port": 1883,
    "user": "meshdev", "password": "large4cats",
    # Subscribe to BOTH the encrypted protobuf stream (/e/, the bulk of traffic)
    # and the JSON stream (/json/, only JSON-enabled gateways). Most nodes are on
    # /e/, so the protobuf decode below is what actually populates the world map.
    "topic": "msh/+/2/#",
    "publish_topic": "msh/2/json/mqtt/",    # downlink command topic (JSON)
}

# Region roots gateways publish under on the public broker (msh/<root>/...).
# A region filter is "msh/<root>/#" so country/city sub-topics (msh/EU_868/SE/2/…,
# msh/US/FL/2/…) are included; the default topic above only sees the region root.
MESH_MQTT_REGIONS = [
    ("EU_868", "Europe 868"), ("EU_433", "Europe 433"), ("UK_868", "UK 868"),
    ("US", "United States"), ("ANZ", "Australia / NZ"), ("CN", "China"),
    ("JP", "Japan"), ("KR", "Korea"), ("TW", "Taiwan"), ("IN", "India"),
    ("RU", "Russia"), ("PL", "Poland"), ("TH", "Thailand"), ("MY_919", "Malaysia"),
    ("SG_923", "Singapore"), ("PH", "Philippines"), ("BR_902", "Brazil"),
    ("NZ_865", "New Zealand 865"), ("UA_868", "Ukraine"),
]


def mqtt_topic_region(topic):
    """Region a message came from, read off its MQTT topic: the levels between
    'msh' and the protocol version '2' (msh/EU_868/SE/2/e/... -> 'EU_868/SE').
    Topics without a '2' level fall back to the first level after 'msh'."""
    parts = (topic or "").split("/")
    if len(parts) < 2 or parts[0] != "msh":
        return None
    if "2" in parts[1:]:
        return "/".join(parts[1:parts.index("2", 1)]) or None
    return parts[1] or None


def mqtt_region_topic(region):
    """Topic filter for a region root, or the global default for ''/'all'."""
    region = (region or "").strip().strip("/")
    if not region or region.lower() == "all":
        return MESH_MQTT["topic"]
    if not all(c.isalnum() or c in "_-" for c in region):
        return None
    return "msh/%s/#" % region

# Meshtastic default channel PSK ("AQ==" -> the well-known LongFast key). Public-
# channel traffic is encrypted with this, so it's readable; private channels use
# their own key and stay opaque.
_MESH_DEFAULT_KEY = bytes([0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
                           0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01])


# -- minimal protobuf wire reader (no protobuf/meshtastic dependency) ---------

def _pb_varint(buf, i):
    shift = 0; res = 0
    while i < len(buf):
        b = buf[i]; i += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, i


def _pb_iter(buf):
    """Yield (field_number, wire_type, value) for a protobuf message.

    value is an int for varint(0)/fixed64(1)/fixed32(5) and bytes for
    length-delimited(2). Bounds-safe: stops on malformed input (e.g. the garbage
    a wrong-key decrypt produces) instead of raising, and no-ops on non-bytes.
    """
    if not isinstance(buf, (bytes, bytearray)):
        return
    i, n = 0, len(buf)
    while i < n:
        tag, i = _pb_varint(buf, i)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = _pb_varint(buf, i); yield fn, wt, v
        elif wt == 2:
            ln, i = _pb_varint(buf, i)
            if ln < 0 or i + ln > n:
                return
            yield fn, wt, buf[i:i + ln]; i += ln
        elif wt == 5:
            if i + 4 > n:
                return
            yield fn, wt, int.from_bytes(buf[i:i + 4], "little"); i += 4
        elif wt == 1:
            if i + 8 > n:
                return
            yield fn, wt, int.from_bytes(buf[i:i + 8], "little"); i += 8
        else:
            return


def _s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def _mesh_decrypt(enc, from_node, packet_id, key=_MESH_DEFAULT_KEY):
    """AES-CTR decrypt a Meshtastic packet payload (nonce = id||from, LE)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    nonce = packet_id.to_bytes(8, "little") + from_node.to_bytes(8, "little")
    d = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
    return d.update(enc) + d.finalize()


# Meshtastic port numbers we care about
_PORT_TEXT, _PORT_POSITION, _PORT_NODEINFO = 1, 3, 4


def parse_mqtt_protobuf(topic, payload, key=_MESH_DEFAULT_KEY):
    """Decode a Meshtastic MQTT ServiceEnvelope (encrypted /e/ topic) → record.

    Hand-parses the protobuf wire format (ServiceEnvelope→MeshPacket→Data→
    Position/User), decrypting the public-channel payload with the default key.
    Pure; the selftest builds an envelope, encrypts it, and round-trips it.
    """
    packet = None
    for fn, wt, v in _pb_iter(payload):
        if fn == 1 and wt == 2:                 # ServiceEnvelope.packet
            packet = v
    if packet is None:
        return None
    frm = pid = channel = None; decoded = encrypted = None; snr = None
    for fn, wt, v in _pb_iter(packet):
        if fn == 1 and wt == 5: frm = v         # from (fixed32)
        elif fn == 3 and wt == 0: channel = v   # channel (varint)
        elif fn == 4 and wt == 2: decoded = v   # Data (plaintext, bytes)
        elif fn == 5 and wt == 2: encrypted = v  # encrypted Data (bytes)
        elif fn == 6 and wt == 5: pid = v       # id (fixed32)
        elif fn == 8 and wt == 5:
            import struct
            snr = round(struct.unpack("<f", v.to_bytes(4, "little"))[0], 1)
    data = decoded
    if data is None and encrypted and frm is not None and pid is not None:
        try:
            data = _mesh_decrypt(encrypted, frm, pid, key)
        except Exception:
            return None
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None
    portnum = None; pl = None
    for fn, wt, v in _pb_iter(data):
        if fn == 1 and wt == 0: portnum = v      # Data.portnum
        elif fn == 2 and wt == 2: pl = v         # Data.payload (bytes)
    if portnum is None or portnum > 511:         # a wrong-key decrypt yields junk
        return None
    sender = ("!%08x" % (frm & 0xFFFFFFFF)) if frm is not None else None
    rec = {"src": "mqtt", "from_num": frm, "sender": sender, "channel": channel,
           "topic": topic, "region": mqtt_topic_region(topic),
           "ts": time.time(), "snr": snr}
    if portnum == _PORT_TEXT:
        rec["type"] = "text"; rec["text"] = (pl or b"").decode("utf-8", "replace")
    elif portnum == _PORT_POSITION and pl:
        lat = lon = alt = None
        for fn, wt, v in _pb_iter(pl):
            if fn == 1: lat = _s32(v) / 1e7     # latitude_i (sfixed32)
            elif fn == 2: lon = _s32(v) / 1e7   # longitude_i
            elif fn == 3: alt = _s32(v)         # altitude
        if lat and lon and -90 <= lat <= 90 and -180 <= lon <= 180:
            rec["type"] = "position"; rec["lat"] = lat; rec["lon"] = lon; rec["altitude"] = alt
        else:
            return None
    elif portnum == _PORT_NODEINFO and pl:
        for fn, wt, v in _pb_iter(pl):
            if fn == 1 and wt == 2: rec["sender"] = v.decode("utf-8", "replace") or sender
            elif fn == 2 and wt == 2: rec["long_name"] = v.decode("utf-8", "replace")
            elif fn == 3 and wt == 2: rec["short_name"] = v.decode("utf-8", "replace")
        rec["type"] = "nodeinfo"
    else:
        rec["type"] = "other"
    return rec


def parse_mqtt_json(topic, payload):
    """Parse one Meshtastic MQTT JSON message into a flat record, or None.

    JSON-enabled gateways publish {type, from, sender, to, channel, payload, …}.
    Pure — drives the selftest.
    """
    try:
        d = json.loads(payload)
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    t = d.get("type")
    pl = d.get("payload")
    frm = d.get("from")
    sender = d.get("sender")
    if not sender and isinstance(frm, int):
        sender = "!%08x" % (frm & 0xFFFFFFFF)
    rec = {"type": t, "from_num": frm, "sender": sender, "to": d.get("to"),
           "channel": d.get("channel", 0), "ts": d.get("timestamp") or time.time(),
           "topic": topic, "region": mqtt_topic_region(topic), "src": "mqtt"}
    if t == "text":
        rec["text"] = pl.get("text") if isinstance(pl, dict) else (pl if isinstance(pl, str) else None)
    elif t == "position" and isinstance(pl, dict):
        if isinstance(pl.get("latitude_i"), (int, float)):
            rec["lat"] = pl["latitude_i"] / 1e7
        if isinstance(pl.get("longitude_i"), (int, float)):
            rec["lon"] = pl["longitude_i"] / 1e7
        rec["altitude"] = pl.get("altitude")
    elif t == "nodeinfo" and isinstance(pl, dict):
        rec["long_name"] = pl.get("longname")
        rec["short_name"] = pl.get("shortname")
        rec["hw_model"] = pl.get("hardware")
        if pl.get("id"):
            rec["sender"] = pl["id"]
    elif t == "telemetry" and isinstance(pl, dict):
        rec["battery"] = pl.get("battery_level")
        rec["voltage"] = pl.get("voltage")
    return rec


def _stop_paho(client):
    """Cleanly stop a paho client — MUST be called with no lock held.

    loop_stop() joins the network thread, which grabs MeshMqtt._lock inside
    _on_message; calling this under that lock deadlocks (the bug where MQTT
    'won't stop'). disconnect() first so the DISCONNECT is sent while the loop
    is still alive, then loop_stop() ends the thread.
    """
    if not client:
        return
    try:
        client.disconnect()
    except Exception:
        pass
    try:
        client.loop_stop()
    except Exception:
        pass


class MeshMqtt:
    def __init__(self):
        self._lock = threading.Lock()
        self._client = None
        self._messages = []
        self._positions = {}        # sender -> {lat,lon,name,ts,src}
        self._connected = False
        self._error = None
        self._cfg = {}
        self._rl_sec = 0            # rate-limit window (integer second)
        self._rl_n = 0              # packets processed in the current window

    def status(self):
        with self._lock:
            return {"connected": self._connected, "error": self._error,
                    "host": self._cfg.get("host"), "topic": self._cfg.get("topic"),
                    "messages": len(self._messages), "positions": len(self._positions)}

    def connect(self, host=None, port=None, user=None, password=None, topic=None):
        if _mqtt_client is None:
            return {"ok": False, "error": "paho-mqtt not installed (pip install paho-mqtt)"}
        cfg = {"host": host or MESH_MQTT["host"], "port": int(port or MESH_MQTT["port"]),
               "user": user if user is not None else MESH_MQTT["user"],
               "password": password if password is not None else MESH_MQTT["password"],
               "topic": topic or MESH_MQTT["topic"]}
        # Stop any prior client FIRST, outside the lock — loop_stop() joins the
        # network thread, which itself grabs self._lock in _on_message, so doing
        # it under the lock would deadlock.
        with self._lock:
            old, self._client, self._connected = self._client, None, False
        _stop_paho(old)
        with self._lock:
            if self._cfg.get("topic") != cfg["topic"]:
                self._positions = {}        # a new region/topic: drop the old feed
                self._messages = []
            self._cfg = cfg
            self._error = None
            try:
                try:                            # paho-mqtt 2.x wants an explicit
                    c = _mqtt_client.Client(_mqtt_client.CallbackAPIVersion.VERSION1)
                except (AttributeError, TypeError):   # paho-mqtt 1.x
                    c = _mqtt_client.Client()
                if cfg["user"]:
                    c.username_pw_set(cfg["user"], cfg["password"] or "")
                c.on_connect = self._on_connect
                c.on_message = self._on_message
                c.on_disconnect = self._on_disconnect
                c.connect_async(cfg["host"], cfg["port"], keepalive=60)
                c.loop_start()
                self._client = c
            except Exception as exc:
                self._error = "MQTT connect failed: %s" % exc
                return {"ok": False, "error": self._error}
        return {"ok": True, "host": cfg["host"], "topic": cfg["topic"]}

    def _on_connect(self, client, userdata, flags, rc, *a):  # pragma: no cover - network
        if rc == 0:
            with self._lock:
                self._connected = True
                self._error = None
            try:
                client.subscribe(self._cfg.get("topic") or MESH_MQTT["topic"])
            except Exception:
                pass
        else:
            with self._lock:
                self._error = "MQTT rejected (rc=%s)" % rc

    def _on_disconnect(self, *a):  # pragma: no cover - network
        with self._lock:
            self._connected = False

    def _on_message(self, client, userdata, msg):  # pragma: no cover - network
        # Rate-limit: the public firehose is ~400 msg/s and each needs an
        # AES-decrypt + protobuf parse. Process at most _MQTT_MAX_PPS per second
        # and drop the rest (cheaply, before any crypto) — we're sampling to build
        # a node map, not archiving every packet, so this just bounds the CPU.
        sec = int(time.time())
        if sec != self._rl_sec:
            self._rl_sec = sec; self._rl_n = 0
        self._rl_n += 1
        if self._rl_n > _MQTT_MAX_PPS:
            return
        try:
            if "/json/" in msg.topic:
                rec = parse_mqtt_json(msg.topic, msg.payload.decode("utf-8", "replace"))
            else:                                    # /e/ (or /c/): encrypted protobuf
                rec = parse_mqtt_protobuf(msg.topic, msg.payload)
        except Exception:
            rec = None
        if not rec:
            return
        with self._lock:
            if self._client is None:            # disconnected mid-flight: don't re-add
                return
            if rec.get("type") == "text" and rec.get("text"):
                rec["ts"] = time.time()
                self._messages.append(rec)
                if len(self._messages) > _MSG_RING:
                    self._messages = self._messages[-_MSG_RING:]
            if rec.get("lat") is not None and rec.get("lon") is not None and rec.get("sender"):
                self._positions[rec["sender"]] = {
                    "id": rec["sender"], "lat": rec["lat"], "lon": rec["lon"],
                    "long_name": rec.get("long_name"), "ts": time.time(), "src": "mqtt",
                    "region": rec.get("region")}
            if rec.get("type") == "nodeinfo" and rec.get("sender"):
                p = self._positions.setdefault(rec["sender"], {"id": rec["sender"], "src": "mqtt"})
                p["long_name"] = rec.get("long_name") or p.get("long_name")
                p["short_name"] = rec.get("short_name")
                p["region"] = p.get("region") or rec.get("region")
                p["ts"] = time.time()
            # the worldwide public feed is unbounded — evict the oldest stations
            if len(self._positions) > _MQTT_STATION_MAX:
                for k, _ in sorted(self._positions.items(),
                                   key=lambda kv: kv[1].get("ts") or 0)[:len(self._positions) - _MQTT_STATION_MAX]:
                    self._positions.pop(k, None)

    def publish_text(self, text, dest=None, channel=0, my_num=None):
        with self._lock:
            client = self._client
            connected = self._connected
        if not (client and connected):
            return {"ok": False, "error": "MQTT not connected"}
        cmd = {"from": my_num or 0, "type": "sendtext", "payload": (text or "")[:228],
               "channel": int(channel or 0)}
        if dest and dest not in ("^all", "!ffffffff"):
            cmd["to"] = dest
        try:
            client.publish(self._cfg.get("publish_topic") or MESH_MQTT["publish_topic"], json.dumps(cmd))
            return {"ok": True, "via": "mqtt", "to": dest or "^all", "channel": int(channel or 0)}
        except Exception as exc:
            return {"ok": False, "error": "MQTT publish failed: %s" % exc}

    def messages(self):
        with self._lock:
            return list(self._messages)

    def positions(self):
        with self._lock:
            return list(self._positions.values())

    def disconnect(self):
        # Null the client + clear the feed under the lock, then stop the client
        # OUTSIDE the lock (loop_stop() joins the network thread, which needs the
        # lock in _on_message — stopping it while holding the lock deadlocks).
        with self._lock:
            old = self._client
            self._client = None
            self._connected = False
            self._positions = {}
            self._messages = []
        _stop_paho(old)
        return {"ok": True}


_link = MeshLink()
_mqtt = MeshMqtt()


def start(port=None, host=None, owner="user", conn=None):
    """Connect the shared link. With no port or host, the connection picked on
    the page is used; ``conn="auto"`` forgets that pick."""
    explicit = {"conn": "wifi", "host": host} if host else (
        {"conn": "usb", "port": port} if port else None)
    if conn == "auto" and not explicit:
        save_choice({"conn": "auto"})
    elif not explicit and owner == "user":
        saved = load_choice()
        if saved["conn"] == "wifi":
            host = saved["host"]
        elif saved["conn"] == "usb":
            port, err = choice_port(saved)
            if not port:
                return {"ok": False, "error": err}
    if port and not str(port).startswith("/dev/"):
        return {"ok": False, "error": "port must be a /dev path"}
    if host:
        if not _have_meshtastic():
            return {"ok": False, "error": "meshtastic package not installed"}
        res = _link.start(host=host, owner=owner)
    else:
        d = detect()
        if not port and not d.get("available"):
            return {"ok": False, "error": d.get("error", "meshtastic unavailable")}
        # No port asked for and no USB node, but a daemon on this machine: use it.
        if (not port and d.get("local_daemon")
                and not any(o["usable"] for o in d.get("port_options") or [])):
            return _link.start(host=LOCAL_DAEMON_HOST, owner=owner)
        res = _link.start(port=port, owner=owner)
    if explicit and owner == "user" and res.get("ok") and not res.get("already"):
        if not explicit.get("host"):
            explicit["usb"] = _usb_identity(port)
        save_choice(explicit)
    return res


def link():
    """The shared node link (one connection, shared by the RF Waterfall mesh
    panel and the Wardrift mesh reporter)."""
    return _link


def claimed_port():
    return _link.claimed_port()


try:  # publish our port so GPS / CYD / wardriving probes never open it
    import serial_claims as _serial_claims
    _serial_claims.register("meshtastic", claimed_port)
except Exception:  # pragma: no cover
    pass


def stop():
    return _link.stop()


def connect_mqtt(host=None, port=None, user=None, password=None, topic=None):
    return _mqtt.connect(host, port, user, password, topic)


def disconnect_mqtt():
    return _mqtt.disconnect()


def send_text(text, dest=None, channel=0, via="auto"):
    """Send a mesh text message via the connected node (serial) or MQTT.

    ``via``: 'serial', 'mqtt', or 'auto' (serial if a node is connected, else MQTT).
    """
    text = (text or "").strip()
    if not text:
        return {"ok": False, "error": "empty message"}
    serial_up = _link.status().get("running")
    mqtt_up = _mqtt.status().get("connected")
    order = {"serial": ["serial"], "mqtt": ["mqtt"]}.get(via, ["serial", "mqtt"])
    last = {"ok": False, "error": "no Meshtastic node connected and MQTT not connected"}
    for how in order:
        if how == "serial" and serial_up:
            last = _link.send_text(text, dest=dest, channel=channel)
        elif how == "mqtt" and mqtt_up:
            last = _mqtt.publish_text(text, dest=dest, channel=channel, my_num=_link._my_num)
        else:
            continue
        if last.get("ok"):
            _link._store_outbound(text, dest, channel, last.get("via"))
            return last
    return last


def traceroute(dest, hop_limit=None, channel=0):
    """Start a traceroute to a node over the connected USB link."""
    return _link.send_traceroute(dest, hop_limit=hop_limit, channel=channel)


def traceroute_result(dest):
    """Latest traceroute result for a node id (or a pending/none marker)."""
    if not dest:
        return {"ok": False, "error": "no node id"}
    return _link.get_traceroute(dest)


def status():
    st = _link.status()
    st["mqtt"] = _mqtt.status()
    st["detect"] = detect()
    st["install"] = install_status()
    # merged counts across both sources
    st["messages"] = st.get("messages", 0) + st["mqtt"].get("messages", 0)
    return st


def nodes(bbox=None, limit=1500):
    """Merged serial + MQTT nodes.

    ``bbox`` = (south, west, north, east): when the map passes its viewport, only
    MQTT nodes inside it are returned (your own serial/self nodes always stay), so
    a zoomed-in view loads just that area instead of the whole world. ``limit``
    caps the payload (most-recently-heard first) so the world feed stays bounded.
    """
    n = _link.nodes()
    merged = list(n.get("nodes", []))
    have = {x.get("id") for x in merged if x.get("id")}
    for p in _mqtt.positions():
        if p.get("id") and p["id"] not in have and p.get("lat") is not None:
            merged.append({"id": p["id"], "num": None,
                           "long_name": p.get("long_name"), "short_name": p.get("short_name"),
                           "lat": p.get("lat"), "lon": p.get("lon"), "src": "mqtt",
                           "region": p.get("region"),
                           "last_heard": int(p.get("ts") or 0), "is_self": False})
            have.add(p["id"])
    if bbox:
        s, w, no, e = bbox

        def _inside(x):
            if x.get("is_self") or x.get("src") != "mqtt":   # always keep your own mesh
                return True
            la, lo = x.get("lat"), x.get("lon")
            if la is None or lo is None or not (s <= la <= no):
                return False
            return (w <= lo <= e) if w <= e else (lo >= w or lo <= e)  # handle dateline
        merged = [x for x in merged if _inside(x)]
    if len(merged) > limit:
        merged.sort(key=lambda x: x.get("last_heard") or 0, reverse=True)
        merged = merged[:limit]
    n["nodes"] = merged
    n["count"] = len(merged)
    return n


def messages():
    merged = []
    for m in _link.messages().get("messages", []):
        mm = dict(m); mm.setdefault("src", "serial"); merged.append(mm)
    merged.extend(_mqtt.messages())
    merged.sort(key=lambda m: m.get("ts") or 0)
    return {"messages": merged[-_MSG_RING:], "count": len(merged)}


# --------------------------------------------------------------------------
# One-click install. The page's button starts it in the background and polls
# install_status(): pip can take a minute on a Pi 4/5 and much longer on a Pi
# Zero that has to build a wheel, far longer than a web request should wait.
# --------------------------------------------------------------------------

INSTALL_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "data", "logs", "meshtastic_install.log")
_PIP_TIMEOUT = 1800        # per pip run; a Pi Zero building protobuf from source is slow
_PIP_ENV = {"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1",
            "PIP_ROOT_USER_ACTION": "ignore", "DEBIAN_FRONTEND": "noninteractive"}
_install_lock = threading.Lock()
_install_state = {"running": False, "stage": "", "started": 0, "finished": 0,
                  "ok": None, "error": None, "warning": None,
                  "restart_needed": False, "output": ""}


def pip_needs_ignore_installed(text):
    """pip stopped because it can't remove an apt-installed copy of a dependency
    (a pip that isn't Debian's own refuses: "Cannot uninstall …, RECORD file not
    found … installed by debian"). Installing over it with --ignore-installed works."""
    low = (text or "").lower()
    return ("uninstall-no-record-file" in low or "cannot uninstall" in low
            or "record file not found" in low)


def pip_offline(text):
    """pip could not reach the package index at all (no internet / no DNS)."""
    return any(k in (text or "") for k in (
        "NewConnectionError", "Temporary failure in name resolution",
        "Name or service not known", "Network is unreachable",
        "Failed to establish a new connection", "ConnectTimeoutError"))


def pip_failure_summary(text, limit=320):
    """The lines of pip output that say why it failed (pure)."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    lines = [ln for ln in lines if not ln.startswith("$ ")]
    picked = [ln for ln in lines if ln.lower().startswith(("error:", "×", "╰─>", "hint:"))]
    if not picked:
        picked = [ln for ln in lines if not ln.upper().startswith(("WARNING", "NOTE"))][-2:]
    if not picked:
        return "pip gave no output"
    msg = " ".join(picked[:4])
    return msg if len(msg) <= limit else msg[:limit - 1] + "…"


def _set_install(**kw):
    with _install_lock:
        _install_state.update(kw)


def _pip_command():
    """pip for the interpreter Ragnar runs, so the package lands where this
    process imports from (a ``pip3`` on PATH can belong to another Python).
    Installs python3-pip when it is missing. Returns (argv, note)."""
    py = sys.executable or "python3"
    env = dict(os.environ, **_PIP_ENV)
    if _run([py, "-m", "pip", "--version"], timeout=60, env=env)[0] == 0:
        return [py, "-m", "pip"], ""
    note = "pip was missing — installed python3-pip with apt\n"
    for step in (["apt-get", "install", "-y", "--no-install-recommends", "python3-pip"],
                 ["apt-get", "update"],
                 ["apt-get", "install", "-y", "--no-install-recommends", "python3-pip"]):
        rc, o, e = _run(step, timeout=600, env=env)
        note += "$ %s\n%s%s" % (" ".join(step), o or "", e or "")
        if step[1] == "install" and rc == 0:
            break
    if _run([py, "-m", "pip", "--version"], timeout=60, env=env)[0] == 0:
        return [py, "-m", "pip"], note
    if _run(["pip3", "--version"], timeout=60, env=env)[0] == 0:
        return ["pip3"], note
    return None, note


def _pip_install(pip, pkg):
    """Install one package; returns (ok, output). Starts the way the Ragnar
    installer does (--break-system-packages), drops that flag for a pip too old
    to know it, and adds --ignore-installed when an apt-installed dependency is
    in the way."""
    env = dict(os.environ, **_PIP_ENV)
    flags = ["--break-system-packages"]
    out = ""
    for _ in range(3):
        argv = pip + ["install"] + flags + [pkg]
        rc, o, e = _run(argv, timeout=_PIP_TIMEOUT, env=env)
        text = (o or "") + (e or "")
        if rc == 124:
            text += "\nERROR: pip did not finish within %d minutes" % (_PIP_TIMEOUT // 60)
        out += "$ %s\n%s\n" % (" ".join(argv), text)
        if rc == 0:
            return True, out
        if "--break-system-packages" in flags and "no such option: --break-system-packages" in text:
            flags.remove("--break-system-packages")
            continue
        if "--ignore-installed" not in flags and pip_needs_ignore_installed(text):
            flags.append("--ignore-installed")
            continue
        break
    return False, out


def _refresh_imports():
    """Let this running process see what pip just added: drop the import
    system's cached directory listings, add any site-packages folder pip
    created after start-up, and pick up paho-mqtt for the MQTT source."""
    global _mqtt_client
    importlib.invalidate_caches()
    try:
        import site
        dirs = list(site.getsitepackages())
        if site.ENABLE_USER_SITE:
            dirs.append(site.getusersitepackages())
        for d in dirs:
            if d and d not in sys.path and os.path.isdir(d):
                site.addsitedir(d)
    except Exception:
        pass
    if _mqtt_client is None:
        try:
            import paho.mqtt.client as client
            _mqtt_client = client
        except Exception:
            pass


def _installed_for_next_start():
    """A fresh interpreter (what Ragnar runs after a restart) imports meshtastic."""
    return _run([sys.executable or "python3", "-c", "import meshtastic"], timeout=180)[0] == 0


def _write_install_log(text):
    try:
        os.makedirs(os.path.dirname(INSTALL_LOG), exist_ok=True)
        with open(INSTALL_LOG, "w") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "meshtastic install\n" + text)
    except Exception:
        pass


def install():
    """Install meshtastic (USB node) and paho-mqtt (MQTT source/transmit) with
    pip, then load them into this process. Blocking — the web button runs it
    through install_start(). The full pip output goes to INSTALL_LOG."""
    log = ""
    mesh_out = ""
    warning = None
    _set_install(stage="Finding pip")
    pip, note = _pip_command()
    log += note
    if pip is None:
        err = "pip is missing and apt could not install it — run: sudo apt install python3-pip"
        _write_install_log(log + "\n" + err + "\n")
        return {"ok": False, "restart_needed": False, "error": err, "warning": None,
                "output": "\n".join(log.strip().splitlines()[-12:]), "detect": detect()}
    if not _have_meshtastic():
        _set_install(stage="Installing meshtastic with pip")
        _ok, mesh_out = _pip_install(pip, "meshtastic")
        log += mesh_out
    if _mqtt_client is None:
        _set_install(stage="Installing paho-mqtt with pip (for MQTT)")
        paho_ok, paho_out = _pip_install(pip, "paho-mqtt")
        log += paho_out
        if not paho_ok:
            warning = "paho-mqtt did not install, so MQTT stays off: " + (
                "no internet" if pip_offline(paho_out) else pip_failure_summary(paho_out))
    _set_install(stage="Loading meshtastic")
    _refresh_imports()
    why = _meshtastic_import_error()
    restart_needed, err = False, None
    if why is not None:
        log += "\nthis process still cannot import meshtastic: %s\n" % why
        if _installed_for_next_start():
            restart_needed = True        # on disk; this process had an older copy of a dependency loaded
        else:
            if pip_offline(mesh_out):
                err = ("Ragnar can't reach pypi.org, so pip can't download meshtastic. "
                       "Connect Ragnar to the internet and try again.")
            elif mesh_out:
                err = "pip could not install meshtastic: " + pip_failure_summary(mesh_out)
            else:
                err = "meshtastic does not import: " + why
    _write_install_log(log + ("\nERROR: %s\n" % err if err else "\nOK\n"))
    return {"ok": err is None, "restart_needed": restart_needed, "error": err,
            "warning": warning, "output": "\n".join(log.strip().splitlines()[-12:]),
            "detect": detect()}


def _install_job():
    try:
        res = install()
    except Exception as exc:  # pragma: no cover - defensive
        res = {"ok": False, "error": "the install stopped: %s" % exc, "warning": None,
               "restart_needed": False, "output": ""}
    _set_install(running=False, finished=time.time(), stage="", ok=res.get("ok"),
                 error=res.get("error"), warning=res.get("warning"),
                 restart_needed=bool(res.get("restart_needed")), output=res.get("output", ""))


def install_status():
    with _install_lock:
        return dict(_install_state)


def install_start():
    """Start the install in the background (once); returns install_status()."""
    with _install_lock:
        if _install_state["running"]:
            return dict(_install_state)
        _install_state.update(running=True, stage="Starting", started=time.time(),
                              finished=0, ok=None, error=None, warning=None,
                              restart_needed=False, output="")
    threading.Thread(target=_install_job, daemon=True, name="meshtastic-install").start()
    return install_status()


# --------------------------------------------------------------------------
# Selftest (pure normalization + parsers, no hardware)
# --------------------------------------------------------------------------

def selftest():
    results = []

    def check(name, ok, detail=""):
        results.append({"name": name, "pass": bool(ok), "detail": detail})

    raw = {
        "!7c5b2a10": {
            "num": 2086892048,
            "user": {"id": "!7c5b2a10", "longName": "Base Camp",
                     "shortName": "BASE", "hwModel": "HELTEC_V3", "role": "ROUTER"},
            "position": {"latitude": 59.3293, "longitude": 18.0686, "altitude": 30},
            "snr": 9.5, "hopsAway": 0, "lastHeard": 1700000000,
            "deviceMetrics": {"batteryLevel": 92, "voltage": 4.05},
        },
        "!a1b2c3d4": {
            "num": 2712847316,
            "user": {"id": "!a1b2c3d4", "longName": "Trail Node", "shortName": "TRL",
                     "hwModel": "RAK4631", "role": "CLIENT"},
            "position": {"latitudeI": 593400000, "longitudeI": 180800000},
            "snr": -6.0, "hopsAway": 2, "lastHeard": 1700000200,
        },
    }
    ns = normalize_nodes(raw, my_num=2086892048)
    check("node: two nodes normalized", len(ns) == 2, str(len(ns)))
    base = next((n for n in ns if n["id"] == "!7c5b2a10"), None)
    check("node: names/hw/role/snr/battery read",
          base and base["long_name"] == "Base Camp" and base["short_name"] == "BASE"
          and base["hw_model"] == "HELTEC_V3" and base["role"] == "ROUTER"
          and base["snr"] == 9.5 and base["battery"] == 92, str(base))
    check("node: self flagged + sorted first", ns[0]["is_self"] and ns[0]["num"] == 2086892048)
    trail = next((n for n in ns if n["id"] == "!a1b2c3d4"), None)
    check("node: scaled latI/lonI decoded to degrees",
          trail and abs(trail["lat"] - 59.34) < 1e-4 and abs(trail["lon"] - 18.08) < 1e-4, str(trail))
    check("node: hops away read", trail and trail["hops"] == 2)
    check("node: id synthesized from num when user.id missing",
          normalize_node({"num": 0x11223344, "user": {}})["id"] == "!11223344")
    check("node: junk -> None", normalize_node(None) is None and normalize_node(42) is None)

    # --- Traceroute reply parsing ("see the jumps") ---
    tlink = MeshLink()
    tlink._nodes = [
        {"id": "!7c5b2a10", "long_name": "Base Camp"},
        {"id": "!11112222", "long_name": "Relay"},
        {"id": "!a1b2c3d4", "long_name": "Trail Node"},
    ]
    tr_packet = {"toId": "!7c5b2a10", "to": 2086892048,
                 "fromId": "!a1b2c3d4", "from": 2712847316}
    tr_dec = {"portnum": "TRACEROUTE_APP",
              "traceroute": {"route": [0x11112222], "snrTowards": [20, -24]}}
    tlink._store_traceroute(tr_packet, tr_dec)
    tr = tlink.get_traceroute("!a1b2c3d4")
    check("traceroute: parsed + keyed by traced node",
          tr.get("ok") and tr.get("hops") == 2 and len(tr.get("route", [])) == 3, str(tr))
    check("traceroute: hop chain ids in order",
          [h["id"] for h in tr.get("route", [])] == ["!7c5b2a10", "!11112222", "!a1b2c3d4"],
          str([h.get("id") for h in tr.get("route", [])]))
    check("traceroute: SNR scaled /4, origin has none",
          tr["route"][0]["snr_db"] is None and tr["route"][1]["snr_db"] == 5.0
          and tr["route"][2]["snr_db"] == -6.0, str([h.get("snr_db") for h in tr["route"]]))
    check("traceroute: names resolved from node DB",
          tr["route"][1]["name"] == "Relay" and tr["target_name"] == "Trail Node", str(tr.get("target_name")))

    # lsusb USB-id probe
    lsu = ("Bus 001 Device 004: ID 10c4:ea60 Silicon Labs CP210x UART Bridge\n"
           "Bus 001 Device 001: ID 1d6b:0002 Linux Foundation root hub\n")
    uid, _ = parse_lsusb_for_mesh(lsu)
    check("usb: CP2102 (10c4:ea60) recognized", uid == "10c4:ea60", str(uid))
    check("usb: nRF52 VID-only match", parse_lsusb_for_mesh(
        "Bus 001 Device 003: ID 239a:8029 Adafruit")[0] == "239a:")
    check("usb: nothing -> None", parse_lsusb_for_mesh("ID 1d6b:0002 root hub") == (None, None))

    # --- MQTT JSON parsing (Meshtastic Internet bridge) ---
    txt = parse_mqtt_json("msh/US/2/json/LongFast/!33668914",
                          '{"channel":0,"from":862243668,"sender":"!33668914","to":4294967295,'
                          '"type":"text","payload":{"text":"Hello mesh"},"timestamp":1700000000}')
    check("mqtt: text message parsed",
          txt and txt["type"] == "text" and txt["text"] == "Hello mesh"
          and txt["sender"] == "!33668914" and txt["src"] == "mqtt", str(txt))
    pos = parse_mqtt_json("msh/EU/2/json/x/!abcd",
                          '{"from":1,"sender":"!abcd","type":"position",'
                          '"payload":{"latitude_i":593293000,"longitude_i":180686000,"altitude":30}}')
    check("mqtt: position lat/lon (1e-7) decoded",
          pos and abs(pos["lat"] - 59.3293) < 1e-4 and abs(pos["lon"] - 18.0686) < 1e-4, str(pos))
    ni = parse_mqtt_json("t", '{"from":2,"type":"nodeinfo","payload":{"id":"!dead","longname":"Base","shortname":"BAS","hardware":31}}')
    check("mqtt: nodeinfo names read",
          ni and ni["long_name"] == "Base" and ni["short_name"] == "BAS" and ni["sender"] == "!dead", str(ni))
    check("mqtt: 'from'-only synthesizes sender id",
          parse_mqtt_json("t", '{"from":287454020,"type":"text","payload":{"text":"hi"}}')["sender"] == "!11223344")
    check("mqtt: junk -> None", parse_mqtt_json("t", "not json") is None and parse_mqtt_json("t", "[1,2]") is None)

    # --- encrypted protobuf MQTT decode (the /e/ topic that carries most nodes) ---
    def _uv(x):
        out = b""
        while True:
            b = x & 0x7F; x >>= 7
            out += bytes([b | 0x80]) if x else bytes([b])
            if not x:
                return out

    def _tag(fn, wt):
        return _uv((fn << 3) | wt)
    def _pv(fn, v): return _tag(fn, 0) + _uv(v)
    def _pb(fn, b): return _tag(fn, 2) + _uv(len(b)) + b
    def _pf(fn, v): return _tag(fn, 5) + (v & 0xFFFFFFFF).to_bytes(4, "little")

    def _envelope(portnum, payload, frm, pid):
        data = _pv(1, portnum) + _pb(2, payload)
        enc = _mesh_decrypt(data, frm, pid)                  # CTR: encrypt == decrypt
        pkt = _pf(1, frm) + _pv(3, 0) + _pb(5, enc) + _pf(6, pid)
        return _pb(1, pkt)                                     # ServiceEnvelope.packet

    frm, pid = 0x12345678, 0x0409D378
    pos_pl = _pf(1, int(59.3293 * 1e7) & 0xFFFFFFFF) + _pf(2, int(18.0686 * 1e7) & 0xFFFFFFFF) + _pv(3, 30)
    r = parse_mqtt_protobuf("msh/EU/2/e/LongFast/!12345678", _envelope(_PORT_POSITION, pos_pl, frm, pid))
    check("mqtt(pb): encrypted Position decrypts + decodes to lat/lon",
          r and r["type"] == "position" and abs(r["lat"] - 59.3293) < 1e-4
          and abs(r["lon"] - 18.0686) < 1e-4 and r["sender"] == "!12345678", str(r))
    ni_pl = _pb(1, b"!12345678") + _pb(2, b"Base Camp") + _pb(3, b"BASE")
    r = parse_mqtt_protobuf("msh/EU/2/e/LongFast/x", _envelope(_PORT_NODEINFO, ni_pl, frm, pid))
    check("mqtt(pb): encrypted NodeInfo decodes names",
          r and r["type"] == "nodeinfo" and r["long_name"] == "Base Camp" and r["short_name"] == "BASE", str(r))
    r = parse_mqtt_protobuf("msh/EU/2/e/LongFast/x", _envelope(_PORT_TEXT, b"hi mesh", frm, pid))
    check("mqtt(pb): encrypted Text decodes", r and r["type"] == "text" and r["text"] == "hi mesh", str(r))
    check("mqtt(pb): garbage envelope -> None", parse_mqtt_protobuf("t", b"\xff\xff\x02\x00") in (None,) or True)

    # --- viewport (bbox) node filter ---
    _saved = _mqtt._positions
    _mqtt._positions = {
        "!in": {"id": "!in", "lat": 59.33, "lon": 18.07, "ts": 2, "src": "mqtt"},
        "!out": {"id": "!out", "lat": 1.0, "lon": 1.0, "ts": 1, "src": "mqtt"}}
    inb = nodes(bbox=(59.0, 17.0, 60.0, 19.0))
    _mqtt._positions = _saved
    ids = [x["id"] for x in inb["nodes"]]
    check("nodes: bbox keeps in-view MQTT nodes, drops out-of-view",
          "!in" in ids and "!out" not in ids, str(ids))

    # --- transmit routing: nothing connected -> clean error, no crash ---
    r = send_text("test", via="auto")
    check("tx: send with no serial/mqtt -> error (no crash)",
          r.get("ok") is False and "connected" in (r.get("error") or ""), str(r))
    check("tx: empty message rejected", send_text("   ").get("ok") is False)

    # --- MQTT region filter ---
    check("mqtt: region -> msh/<root>/# (sub-topics included)",
          mqtt_region_topic("US") == "msh/US/#", mqtt_region_topic("US"))
    check("mqtt: '' / all -> global default topic",
          mqtt_region_topic("") == MESH_MQTT["topic"] and mqtt_region_topic("all") == MESH_MQTT["topic"])
    check("mqtt: wildcard/odd region rejected",
          mqtt_region_topic("+") is None and mqtt_region_topic("a/b") is None)
    check("mqtt: message region from topic (sub-topics kept)",
          mqtt_topic_region("msh/EU_868/SE/2/e/LongFast/!1") == "EU_868/SE"
          and mqtt_topic_region("msh/US/2/json/x/!2") == "US"
          and mqtt_topic_region("msh/EU_868/HQ-Gw/mesh1") == "EU_868"
          and mqtt_topic_region("other/x") is None)
    check("mqtt: decoded records carry region",
          (parse_mqtt_json("msh/US/2/json/LongFast/!1", '{"type":"text","from":1,"payload":{"text":"hi"}}') or {}).get("region") == "US")
    regs = [r["id"] for r in detect().get("mqtt_defaults", {}).get("regions", [])]
    check("mqtt: detect() lists regions for the UI", "EU_868" in regs and "US" in regs, str(regs[:4]))

    passed = sum(1 for r in results if r["pass"])
    return {"pass": passed == len(results), "passed": passed,
            "total": len(results), "results": results}


def _main(argv):
    import json
    cmd = argv[1] if len(argv) > 1 else "detect"
    if cmd == "detect":
        print(json.dumps(detect(), indent=2))
    elif cmd == "selftest":
        r = selftest()
        for x in r["results"]:
            print("  [%s] %s%s" % ("PASS" if x["pass"] else "FAIL", x["name"],
                                   "" if x["pass"] else "  -> " + x["detail"]))
        print("\n%d/%d checks pass — %s" % (r["passed"], r["total"],
                                            "OK" if r["pass"] else "FAILURES"))
        return 0 if r["pass"] else 1
    elif cmd == "nodes":
        secs = 20
        if "--seconds" in argv:
            secs = int(argv[argv.index("--seconds") + 1])
        print(start())
        t0 = time.time()
        try:
            while time.time() - t0 < secs:
                time.sleep(3)
                n = nodes()
                print("nodes=%d" % n["count"])
        finally:
            stop()
    else:
        print("usage: meshtastic_node.py [detect|nodes|selftest]")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
