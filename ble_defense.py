#!/usr/bin/env python3
"""
ble_defense.py — the Bluetooth half of WiFi Defense: what the BLE adverts
around the box say about who and what is nearby.

Reads a bt_scanner snapshot (each device with its advertised service UUIDs,
manufacturer data and service data) and reports:

* **Flipper Zero** — by the serial service UUID it advertises (0x3080-0x3083).
  Flipper Devices' company ID 0x0E29 on its own is their BUSY Bar desk display,
  not a Zero, so that is listed as a device and never alerts.
* **Trackers separated from their owner** — the near-owner bit of the shared
  tracker format (service data 0xFCB2), Apple Find My adverts that carry the
  full public key (sent once an AirTag-class device is away from its owner),
  and Google Find My Device trackers in unwanted-tracking-protection mode
  (service data 0xFEAA, frame 0x41). A separated tracker keeps one address for
  up to a day, so the box tracks how long each has been near it and raises an
  alert once one has stayed TRACKER_ALERT_MIN minutes.
* **Drone Remote ID** over Bluetooth (service data 0xFFFA), decoded by
  remote_id.py: ID, position, height, speed and pilot position.
* **Apple Continuity** — the earbuds model from proximity-pairing adverts, and
  what an iPhone / iPad / Mac / Watch is doing from its Nearby Info advert
  (screen on, on a call, driving, …).
* **Your own devices** — rotating private addresses resolved against Identity
  Resolving Keys (IRKs) you add, so your phone, watch and earbuds are named as
  yours instead of showing up as strangers.

Receive-only: it reads adverts bt_scanner already collected and never connects.

    python3 ble_defense.py selftest
"""

import hashlib
import json
import os
import re
import sys
import threading
import time

try:
    import remote_id as _rid
except Exception:  # pragma: no cover
    _rid = None

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAS_CRYPTO = True
except Exception:  # pragma: no cover - IRK matching is then unavailable
    HAS_CRYPTO = False

_IRK_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "data", "ble_irks.json")
_IRK_MAX = 32
_LABEL_MAX = 40

TRACKER_ALERT_MIN = 30       # minutes a separated tracker stays near before it alerts
_TRACKER_FORGET_S = 3600     # drop a tracker not heard for an hour

# Flipper Zero advertises its serial service as one of these 16-bit UUIDs.
FLIPPER_ZERO_UUIDS = frozenset({0x3080, 0x3081, 0x3082, 0x3083})
FLIPPER_COMPANY_ID = 0x0E29  # Flipper Devices Inc. — on its own: the BUSY Bar
APPLE_COMPANY_ID = 0x004C
DULT_SVC = 0xFCB2            # shared "detecting unwanted location trackers" format
FMDN_SVC = 0xFEAA            # Google Find My Device network (Eddystone frame 0x40/0x41)
TILE_UUIDS = frozenset({0xFEED, 0xFEEC})

# Apple Continuity message types (manufacturer data 0x004C is a TLV list).
APPLE_TYPES = {
    0x02: "iBeacon", 0x05: "AirDrop", 0x07: "proximity pairing", 0x08: "Hey Siri",
    0x09: "AirPlay target", 0x0A: "AirPlay source", 0x0B: "Magic Switch",
    0x0C: "Handoff", 0x0D: "Instant Hotspot (target)",
    0x0E: "Instant Hotspot (source)", 0x0F: "Nearby Action", 0x10: "Nearby Info",
    0x12: "Find My",
}
# Proximity-pairing model IDs (bytes 1-2 of the 0x07 message).
APPLE_AUDIO_MODELS = {
    0x0220: "AirPods", 0x0F20: "AirPods (2nd gen)", 0x1320: "AirPods (3rd gen)",
    0x0E20: "AirPods Pro", 0x1420: "AirPods Pro (2nd gen)",
    0x2420: "AirPods Pro (2nd gen, USB-C)", 0x0A20: "AirPods Max",
    0x0320: "Powerbeats3", 0x0B20: "Powerbeats Pro", 0x0C20: "Beats Solo Pro",
    0x0520: "BeatsX", 0x0620: "Beats Solo3", 0x0920: "Beats Studio3",
    0x1020: "Beats Flex", 0x1120: "Beats Studio Buds", 0x1220: "Beats Fit Pro",
    0x1620: "Beats Studio Buds+", 0x1720: "Beats Studio Pro",
}
# Nearby Info: the low nibble of the first byte is the device's activity level
# (the published code table; phones also send codes outside it, which are left
# undescribed rather than guessed).
APPLE_ACTIVITY = {
    0x00: "activity not reported", 0x01: "activity reporting off", 0x03: "idle",
    0x05: "playing audio, screen locked", 0x07: "screen on",
    0x09: "screen on, playing video", 0x0A: "watch on wrist, unlocked",
    0x0B: "used recently", 0x0D: "driving", 0x0E: "on a call",
}

_lock = threading.Lock()
_trackers = {}               # mac -> {"first": ts, "last": ts}


# --------------------------------------------------------------------------
# Advert field access
# --------------------------------------------------------------------------

def _payload(dev, field, key):
    """Raw bytes of mfg_data / svc_data[key] (hex in the snapshot), or None."""
    blob = (dev.get(field) or {}).get("%04x" % key)
    if not blob:
        return None
    try:
        return bytes.fromhex(blob)
    except (TypeError, ValueError):
        return None


def _uuids(dev):
    """Every 16-bit UUID the device advertised (service list + service data)."""
    out = set(dev.get("adv_uuids") or [])
    out.update(dev.get("service_uuids") or [])
    for k in (dev.get("svc_data") or {}):
        try:
            out.add(int(k, 16))
        except (TypeError, ValueError):
            pass
    return out


def apple_messages(payload):
    """Walk Apple's manufacturer data into [(type, value-bytes)]."""
    out, i = [], 0
    payload = bytes(payload or b"")
    while i + 2 <= len(payload):
        t, ln = payload[i], payload[i + 1]
        val = payload[i + 2:i + 2 + ln]
        if len(val) < ln:
            break
        out.append((t, val))
        i += 2 + ln
    return out


def decode_apple(payload):
    """What an Apple advert says: {types, model, activity, findmy}."""
    info = {"types": []}
    for t, val in apple_messages(payload):
        name = APPLE_TYPES.get(t)
        if name and name not in info["types"]:
            info["types"].append(name)
        if t == 0x07 and len(val) >= 3:
            model = (val[1] << 8) | val[2]
            info["model"] = APPLE_AUDIO_MODELS.get(model, "Apple/Beats audio 0x%04X" % model)
        elif t == 0x10 and len(val) >= 1:
            info["nearby"] = True
            act = APPLE_ACTIVITY.get(val[0] & 0x0F)   # codes outside the table: no claim
            if act:
                info["activity"] = act
        elif t == 0x12:
            # The offline-finding advert carries the full public key (≥22 bytes)
            # once the device is away from its owner; near the owner it is short.
            info["findmy"] = "separated" if len(val) >= 22 else "near owner"
    return info


def tracker_state(dev):
    """(network, separated: bool) for a known tracker format, else None."""
    dult = _payload(dev, "svc_data", DULT_SVC)
    if dult is not None and len(dult) >= 2:
        return ("tracker network %d" % dult[0], not (dult[1] & 0x01))
    fmdn = _payload(dev, "svc_data", FMDN_SVC)
    if fmdn and fmdn[0] in (0x40, 0x41):
        return ("Google Find My Device", fmdn[0] == 0x41)
    apple = _payload(dev, "mfg_data", APPLE_COMPANY_ID)
    if apple:
        fm = decode_apple(apple).get("findmy")
        if fm:
            return ("Apple Find My", fm == "separated")
    return None


# --------------------------------------------------------------------------
# Identity Resolving Keys
# --------------------------------------------------------------------------

def _ah(irk, prand):
    """Bluetooth Core Vol 3 Part H 2.2.2: ah(k, r) = e(k, 0^104 || r) mod 2^24."""
    enc = Cipher(algorithms.AES(irk), modes.ECB()).encryptor()
    return (enc.update(b"\x00" * 13 + prand) + enc.finalize())[-3:]


def resolve_rpa(mac, irk):
    """True if ``mac`` is a resolvable private address generated from ``irk``.

    Keys copied out of different stacks come in either byte order, so both are
    tried; a chance match is 2^-23 per address."""
    if not HAS_CRYPTO or not mac or not irk or len(irk) != 16:
        return False
    try:
        addr = bytes(int(b, 16) for b in mac.replace("-", ":").split(":"))
    except ValueError:
        return False
    if len(addr) != 6 or addr[0] >> 6 != 0b01:     # only RPAs resolve
        return False
    prand, h = addr[:3], addr[3:]
    return _ah(irk, prand) == h or _ah(irk[::-1], prand) == h


def parse_irk(text):
    """16-byte IRK from hex (plain, colon/space/dash separated, 0x-prefixed)."""
    s = re.sub(r"[\s:\-]", "", str(text or "")).lower()
    if s.startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9a-f]{32}", s):
        raise ValueError("an IRK is 16 bytes: 32 hex characters")
    key = bytes.fromhex(s)
    if key == b"\x00" * 16:
        raise ValueError("an all-zero IRK is not a real key")
    return key


def _irk_id(key):
    return hashlib.sha256(key).hexdigest()[:10]


def load_irks(path=None):
    """Saved IRKs as [{"id", "label", "key": bytes, "added"}]."""
    try:
        with open(path or _IRK_FILE) as f:
            raw = json.load(f)
    except Exception:
        return []
    out = []
    for item in raw if isinstance(raw, list) else []:
        try:
            key = parse_irk(item.get("irk"))
        except (ValueError, AttributeError):
            continue
        out.append({"id": _irk_id(key), "label": str(item.get("label") or "")[:_LABEL_MAX],
                    "key": key, "added": item.get("added")})
    return out


def _save_irks(irks, path=None):
    path = path or _IRK_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump([{"label": i["label"], "irk": i["key"].hex(), "added": i.get("added")}
                   for i in irks], f)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def list_irks(path=None):
    """Saved IRKs for the UI — label, id and a 4-character hint, never the key."""
    return [{"id": i["id"], "label": i["label"], "hint": i["key"].hex()[:4] + "…",
             "added": i.get("added")} for i in load_irks(path)]


def add_irk(label, irk_text, path=None):
    key = parse_irk(irk_text)
    label = re.sub(r"[\x00-\x1f\x7f<>]", "", str(label or "")).strip()[:_LABEL_MAX]
    if not label:
        raise ValueError("give the device a name")
    irks = load_irks(path)
    if any(i["key"] == key for i in irks):
        raise ValueError("that key is already saved")
    if len(irks) >= _IRK_MAX:
        raise ValueError("at most %d keys" % _IRK_MAX)
    irks.append({"id": _irk_id(key), "label": label, "key": key,
                 "added": int(time.time())})
    _save_irks(irks, path)
    return {"id": _irk_id(key), "label": label}


def remove_irk(key_id, path=None):
    irks = load_irks(path)
    keep = [i for i in irks if i["id"] != key_id]
    if len(keep) == len(irks):
        return False
    _save_irks(keep, path)
    return True


def owner_of(mac, irks):
    """Label of the saved IRK that resolves ``mac``, or None."""
    for i in irks or []:
        if resolve_rpa(mac, i["key"]):
            return i["label"]
    return None


# --------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------

def _tracker_minutes(mac, now):
    with _lock:
        for m in [m for m, t in _trackers.items() if now - t["last"] > _TRACKER_FORGET_S]:
            _trackers.pop(m, None)
        t = _trackers.setdefault(mac, {"first": now, "last": now})
        t["last"] = now
        return (now - t["first"]) / 60.0


def assess(devices, irks=None, now=None):
    """Findings + per-device notes for a bt_scanner device list (pure apart from
    the in-memory tracker clock). ``irks`` defaults to the saved keys."""
    now = time.time() if now is None else now
    irks = load_irks() if irks is None else irks
    findings, rows = [], []
    counts = {"devices": 0, "flipper": 0, "trackers": 0, "separated": 0,
              "drones": 0, "apple": 0, "mine": 0}
    for dev in devices or []:
        mac = (dev.get("mac") or "").upper()
        if not mac:
            continue
        counts["devices"] += 1
        name, rssi = dev.get("name"), dev.get("rssi")
        notes, what = [], None
        mine = owner_of(mac, irks) if irks else None
        if mine:
            counts["mine"] += 1
            notes.append("yours: " + mine)
        uuids = _uuids(dev)

        flipper = sorted(uuids & FLIPPER_ZERO_UUIDS)
        if flipper:
            what = "Flipper Zero"
            counts["flipper"] += 1
            if not mine:
                findings.append({
                    "type": "flipper_zero", "severity": "flipper", "mac": mac,
                    "name": name, "rssi": rssi, "alert": True,
                    "detail": f"Flipper Zero advertising its serial service "
                              f"0x{flipper[0]:04X}" + (f" as '{name}'" if name else "")
                              + (f" at {rssi} dBm" if rssi is not None else ""),
                })
        elif _payload(dev, "mfg_data", FLIPPER_COMPANY_ID) is not None:
            what = "Flipper BUSY Bar (desk display, not a Flipper Zero)"

        drone = None
        fffa = _payload(dev, "svc_data", _rid.BLE_SERVICE_UUID) if _rid else None
        if fffa:
            drone = _rid.from_ble_service_data(fffa)
        if drone:
            what = "Drone (Remote ID)"
            counts["drones"] += 1
            notes.append(_rid.summary(drone))
            if not mine:
                findings.append({
                    "type": "remote_id", "severity": "drone", "mac": mac,
                    "name": name, "rssi": rssi, "rid": drone, "alert": True,
                    "transport": "Bluetooth",
                    "detail": "drone Remote ID over Bluetooth from " + mac + ": "
                              + _rid.summary(drone),
                })

        apple = _payload(dev, "mfg_data", APPLE_COMPANY_ID)
        if apple:
            info = decode_apple(apple)
            if info.get("model") or info.get("nearby") or info.get("findmy"):
                counts["apple"] += 1
            if info.get("model"):
                what = what or info["model"]
            elif info.get("nearby"):
                what = what or "Apple device (iPhone / iPad / Mac / Watch)"
            if info.get("activity"):
                notes.append(info["activity"])

        trk = tracker_state(dev)
        if trk:
            network, separated = trk
            counts["trackers"] += 1
            what = what or ("Tracker · " + network)
            if separated and not mine:
                counts["separated"] += 1
                minutes = _tracker_minutes(mac, now)
                long_enough = minutes >= TRACKER_ALERT_MIN
                notes.append("separated from its owner, near this box %d min" % minutes)
                findings.append({
                    "type": "tracker_separated", "severity": "tracker", "mac": mac,
                    "name": name, "rssi": rssi, "network": network,
                    "minutes": round(minutes, 1), "alert": long_enough,
                    "detail": f"{network} tracker {mac} is separated from its owner"
                              + (f" and has been near this box for {minutes:.0f} min"
                                 " — someone else's tracker staying with you"
                                 if long_enough else
                                 f" (near this box {minutes:.0f} min; alerts at "
                                 f"{TRACKER_ALERT_MIN})"),
                })
            elif not separated:
                notes.append("with its owner")
        elif uuids & TILE_UUIDS:
            what = what or "Tile tracker"
            counts["trackers"] += 1

        if what or notes:
            rows.append({"mac": mac, "name": name, "rssi": rssi,
                         "what": what or "", "notes": notes, "mine": mine})

    rank = {"flipper": 0, "drone": 1, "tracker": 2}
    findings.sort(key=lambda f: (not f.get("alert"), rank.get(f["severity"], 9)))
    rows.sort(key=lambda r: (r["mine"] is not None, r["rssi"] is None,
                             -(r["rssi"] or -999)))
    return {"findings": findings, "devices": rows, "counts": counts,
            "irks": len(irks or []), "crypto": HAS_CRYPTO}


def watchtower_findings(result):
    """The alert-worthy findings, shaped for _guard_emit_jsonl."""
    codes = {"flipper_zero": ("BLE-FLIPPER", "Flipper Zero nearby", "attack-tool"),
             "remote_id": ("BLE-REMOTE-ID", "Drone broadcasting Remote ID", "drone"),
             "tracker_separated": ("BLE-TRACKER", "Separated tracker staying near the box",
                                   "tracker")}
    out = []
    for f in (result or {}).get("findings", []):
        if not f.get("alert") or f["type"] not in codes:
            continue
        code, name, klass = codes[f["type"]]
        out.append({"code": code, "name": name, "severity": "medium", "klass": klass,
                    "src": f.get("mac"), "cves": [],
                    "detail": {"text": f.get("detail"), "rssi": f.get("rssi")}})
    return out


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------

def selftest():
    import tempfile
    results = []

    def check(name, cond, detail=""):
        results.append({"name": name, "pass": bool(cond), "detail": detail})

    # IRK: Bluetooth Core spec sample data for ah() (Vol 3 Part H, App. D.7).
    k = bytes.fromhex("ec0234a357c8ad05341010a60a397d9b")
    if HAS_CRYPTO:
        check("ah() matches the Bluetooth Core spec sample (ec02…7d9b, 708194 -> 0dfbaa)",
              _ah(k, bytes.fromhex("708194")).hex() == "0dfbaa")
        check("RPA built from that sample resolves", resolve_rpa("70:81:94:0D:FB:AA", k))
        check("…with the key in reversed byte order too",
              resolve_rpa("70:81:94:0D:FB:AA", k[::-1]))
        check("a different hash does not resolve", not resolve_rpa("70:81:94:0D:FB:AB", k))
        # Same key, a prand with the static-random top bits (11) and the hash
        # that key would give it: only the address-type check can refuse it.
        h = _ah(k, bytes.fromhex("f08194")).hex().upper()
        static = "F0:81:94:%s:%s:%s" % (h[0:2], h[2:4], h[4:6])
        check("a static random address never resolves, even with a matching hash",
              not resolve_rpa(static, k), static)
    else:
        check("cryptography available for IRK matching", False, "pip install cryptography")
    check("IRK parser accepts colon-separated hex",
          parse_irk("EC:02:34:A3:57:C8:AD:05:34:10:10:A6:0A:39:7D:9B") == k)
    for bad in ("12", "zz" * 16, "00" * 16):
        try:
            parse_irk(bad)
            ok = False
        except ValueError:
            ok = True
        check(f"IRK parser rejects {bad[:8]!r}…", ok)

    d = tempfile.mkdtemp()
    store = os.path.join(d, "irks.json")
    add_irk("My iPhone", "ec0234a357c8ad05341010a60a397d9b", store)
    listed = list_irks(store)
    check("saved IRK listed by label with a hint, never the full key",
          listed and listed[0]["label"] == "My iPhone"
          and "ec0234a357" not in json.dumps(listed), json.dumps(listed))
    check("IRK file is owner-only (0600)", (os.stat(store).st_mode & 0o777) == 0o600,
          oct(os.stat(store).st_mode & 0o777))
    try:
        add_irk("again", "ec0234a357c8ad05341010a60a397d9b", store)
        dup_ok = False
    except ValueError:
        dup_ok = True
    check("the same key cannot be saved twice", dup_ok)
    check("IRK removed by id", remove_irk(listed[0]["id"], store) and not list_irks(store))

    def dev(mac, **kw):
        base = {"mac": mac, "name": None, "rssi": -60, "addr_type": "random",
                "adv_uuids": [], "service_uuids": [], "mfg_data": {}, "svc_data": {}}
        base.update(kw)
        return base

    pack = None
    if _rid is not None:
        pack = _rid.build_pack(_rid.build_basic_id("1581F5FKD229400EZ5"),
                               _rid.build_location(59.33, 18.06))
    nearby_call = "1005" + "0e" + "1c" + "aabbcc"           # Nearby Info, on a call
    nearby_odd = "1005" + "2c" + "18" + "692a5f"            # code 0xC: not in the table
    airpods_pro2 = "0719" + "01" + "1420" + "00" * 22         # proximity pairing
    findmy_sep = "1219" + "10" + "11" * 24                    # full key = separated
    findmy_near = "1202" + "10" + "01"
    devices = [
        dev("C2:11:22:33:44:01", name="Uw1n1p", adv_uuids=[0x3082]),
        dev("C2:11:22:33:44:02", name="BUSY Bar", mfg_data={"0e29": "0102"}),
        dev("C2:11:22:33:44:03", svc_data={"fcb2": "0100"}),       # DULT separated
        dev("C2:11:22:33:44:04", svc_data={"fcb2": "0101"}),       # DULT near owner
        dev("C2:11:22:33:44:05", mfg_data={"004c": findmy_sep}),
        dev("C2:11:22:33:44:06", mfg_data={"004c": findmy_near}),
        dev("C2:11:22:33:44:07", svc_data={"feaa": "41" + "00" * 20}),
        dev("C2:11:22:33:44:08", svc_data={"feaa": "10" + "00" * 8}),  # Eddystone URL
        dev("4A:11:22:33:44:09", mfg_data={"004c": nearby_call}),
        dev("4A:11:22:33:44:0A", mfg_data={"004c": airpods_pro2}),
        dev("70:81:94:0D:FB:AA", mfg_data={"004c": nearby_call}),   # resolves to IRK
        dev("D0:11:22:33:44:0B", adv_uuids=[0xFEED]),
        dev("6D:11:22:33:44:0D", mfg_data={"004c": nearby_odd}),
    ]
    if pack:
        devices.append(dev("C2:11:22:33:44:0C",
                           svc_data={"fffa": _rid.build_ble_service_data(pack).hex()}))
    irks = [{"id": "x", "label": "My iPhone", "key": k}] if HAS_CRYPTO else []
    with _lock:
        _trackers.clear()
    r0 = assess(devices, irks=irks, now=1000.0)
    by = {f["mac"]: f for f in r0["findings"]}
    rows = {x["mac"]: x for x in r0["devices"]}
    check("Flipper Zero found by its serial service UUID",
          by.get("C2:11:22:33:44:01", {}).get("type") == "flipper_zero", json.dumps(by))
    check("Flipper company ID alone = BUSY Bar, listed but no alert",
          "C2:11:22:33:44:02" not in by
          and "BUSY Bar" in rows.get("C2:11:22:33:44:02", {}).get("what", ""))
    check("shared tracker format: separated (near-owner bit clear) reported",
          by.get("C2:11:22:33:44:03", {}).get("type") == "tracker_separated")
    check("shared tracker format: near-owner bit set is not reported",
          "C2:11:22:33:44:04" not in by
          and "with its owner" in rows.get("C2:11:22:33:44:04", {}).get("notes", []))
    check("Apple Find My full-key advert = separated",
          by.get("C2:11:22:33:44:05", {}).get("network") == "Apple Find My")
    check("Apple Find My short advert = near owner, not reported",
          "C2:11:22:33:44:06" not in by)
    check("Google Find My Device frame 0x41 (protection mode) = separated",
          by.get("C2:11:22:33:44:07", {}).get("network") == "Google Find My Device")
    check("an ordinary Eddystone beacon on 0xFEAA is not a tracker",
          "C2:11:22:33:44:08" not in rows)
    check("Apple Nearby Info activity decoded (on a call)",
          "on a call" in rows.get("4A:11:22:33:44:09", {}).get("notes", []),
          json.dumps(rows.get("4A:11:22:33:44:09")))
    odd = rows.get("6D:11:22:33:44:0D", {})
    check("Nearby Info code outside the published table: device named, no activity guessed",
          odd.get("what", "").startswith("Apple device") and odd.get("notes") == [],
          json.dumps(odd))
    check("AirPods model decoded from proximity pairing",
          rows.get("4A:11:22:33:44:0A", {}).get("what") == "AirPods Pro (2nd gen)",
          json.dumps(rows.get("4A:11:22:33:44:0A")))
    if HAS_CRYPTO:
        check("rotating address resolved to your own device by IRK",
              rows.get("70:81:94:0D:FB:AA", {}).get("mine") == "My iPhone"
              and r0["counts"]["mine"] == 1, json.dumps(rows.get("70:81:94:0D:FB:AA")))
    check("Tile tracker listed", rows.get("D0:11:22:33:44:0B", {}).get("what") == "Tile tracker")
    if pack:
        check("drone Remote ID decoded over Bluetooth",
              by.get("C2:11:22:33:44:0C", {}).get("rid", {}).get("uas_id")
              == "1581F5FKD229400EZ5")
    sep = by.get("C2:11:22:33:44:03", {})
    check("a separated tracker does not alert on first sight", sep.get("alert") is False,
          json.dumps(sep))
    r1 = assess(devices, irks=irks, now=1000.0 + TRACKER_ALERT_MIN * 60 + 5)
    sep1 = {f["mac"]: f for f in r1["findings"]}.get("C2:11:22:33:44:03", {})
    check(f"…and alerts once it has stayed {TRACKER_ALERT_MIN} min",
          sep1.get("alert") is True and sep1.get("minutes", 0) >= TRACKER_ALERT_MIN,
          json.dumps(sep1))
    r2 = assess(devices, irks=irks, now=1000.0 + TRACKER_ALERT_MIN * 60 + 5 + 7200)
    sep2 = {f["mac"]: f for f in r2["findings"]}.get("C2:11:22:33:44:03", {})
    check("a tracker gone for over an hour starts its clock again",
          sep2.get("alert") is False, json.dumps(sep2))
    wt0 = watchtower_findings(r0)
    check("Watchtower does not get a separated tracker on first sight",
          not any(w["code"] == "BLE-TRACKER" for w in wt0)
          and any(w["code"] == "BLE-FLIPPER" for w in wt0), json.dumps(wt0))
    wt = watchtower_findings(r1)
    want = {"BLE-FLIPPER", "BLE-TRACKER"} | ({"BLE-REMOTE-ID"} if pack else set())
    check("Watchtower gets the Flipper, the drone and the long-stay trackers only",
          {w["code"] for w in wt} == want
          and all(w["src"] for w in wt)
          and not any(w["src"] == "C2:11:22:33:44:04" for w in wt), json.dumps(wt))
    with _lock:
        _trackers.clear()

    passed = sum(1 for r in results if r["pass"])
    return {"pass": passed == len(results), "passed": passed,
            "total": len(results), "results": results}


def _main(argv):
    if argv[:1] == ["selftest"]:
        r = selftest()
        for item in r["results"]:
            print(f"  [{'PASS' if item['pass'] else 'FAIL'}] {item['name']}"
                  + (f"  ({item['detail']})" if not item["pass"] else ""))
        print(f"\n{r['passed']}/{r['total']} checks pass — "
              f"{'OK' if r['pass'] else 'FAILURES'}")
        return 0 if r["pass"] else 1
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
