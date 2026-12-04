#!/usr/bin/env python3
"""
remote_id.py — passive drone Remote ID decoder (ASTM F3411 / ASD-STAN EN 4709-002).

Drones sold in the US and EU broadcast who and where they are, unencrypted, on
the same radios Ragnar already listens on:

* **Wi-Fi beacon** — a vendor-specific element (OUI ``FA:0B:BC``, type ``0x0D``)
  carrying a message counter and a *message pack*.
* **Wi-Fi NAN** — a Neighbour Awareness Networking service-discovery action
  frame whose service ID is the first 6 bytes of SHA-256("org.opendroneid.remoteid").
* **Bluetooth LE** — service data on the 16-bit UUID ``0xFFFA``: application
  code ``0x0D``, a counter, then one 25-byte message (Bluetooth 4 legacy
  adverts) or a message pack (Bluetooth 5 long-range adverts).

Every transport carries the same 25-byte messages; this module only decodes
them. It never transmits and holds no state — wifi_defense.py feeds it 802.11
frames, ble_defense.py feeds it BLE service data.

    python3 remote_id.py selftest
"""

import hashlib
import json
import struct
import sys

MSG_LEN = 25
APP_CODE = 0x0D                        # "Open Drone ID" application code
BLE_SERVICE_UUID = 0xFFFA              # ASTM-assigned 16-bit service UUID
WIFI_BEACON_OUI = bytes.fromhex("fa0bbc")
WIFI_BEACON_OUI_TYPE = 0x0D
NAN_OUI = bytes.fromhex("506f9a")
NAN_OUI_TYPE = 0x13
NAN_SDA = 0x03                         # Service Descriptor Attribute
# The NAN service ID is defined as the first 48 bits of SHA-256 of the service
# name, so compute it rather than carry a magic constant.
NAN_SERVICE_ID = hashlib.sha256(b"org.opendroneid.remoteid").digest()[:6]

_MSG_BASIC, _MSG_LOCATION, _MSG_AUTH, _MSG_SELF_ID = 0x0, 0x1, 0x2, 0x3
_MSG_SYSTEM, _MSG_OPERATOR, _MSG_PACK = 0x4, 0x5, 0xF

UA_TYPES = {
    0: "unspecified", 1: "aeroplane", 2: "multirotor / helicopter",
    3: "gyroplane", 4: "hybrid lift (VTOL)", 5: "ornithopter", 6: "glider",
    7: "kite", 8: "free balloon", 9: "captive balloon", 10: "airship",
    11: "parachute", 12: "rocket", 13: "tethered aircraft",
    14: "ground obstacle", 15: "other",
}
ID_TYPES = {0: "none", 1: "serial number", 2: "registration",
            3: "UTM session", 4: "session ID"}
STATUSES = {0: "undeclared", 1: "on the ground", 2: "airborne",
            3: "emergency", 4: "Remote ID failure"}
OPERATOR_LOCATION = {0: "take-off point", 1: "live pilot GNSS", 2: "fixed"}


def _text(raw):
    """Printable ASCII from a NUL/space-padded fixed field, or None."""
    s = bytes(raw).split(b"\x00", 1)[0].decode("ascii", "replace").strip()
    s = "".join(c for c in s if c.isprintable())
    return s or None


def _coord(raw4):
    """int32 LE in 1e-7 degrees; 0 means 'not known'."""
    v = struct.unpack("<i", bytes(raw4))[0]
    if v == 0:
        return None
    deg = v / 1e7
    return round(deg, 7) if -180.0 <= deg <= 180.0 else None


def _alt(raw2):
    """uint16 LE, 0.5 m steps offset by -1000 m; 0 encodes 'not known'."""
    v = struct.unpack("<H", bytes(raw2))[0]
    return None if v == 0 else round(v * 0.5 - 1000.0, 1)


def decode_message(msg):
    """Decode one 25-byte message into a flat dict (empty for types we skip)."""
    msg = bytes(msg)
    if len(msg) < MSG_LEN:
        return {}
    mtype = msg[0] >> 4
    out = {}
    if mtype == _MSG_BASIC:
        out["id_type"] = ID_TYPES.get(msg[1] >> 4, "unknown")
        out["ua_type"] = UA_TYPES.get(msg[1] & 0x0F, "other")
        uid = _text(msg[2:22])
        if uid:
            # A drone can send two Basic IDs (serial + registration): keep both.
            out["ids"] = [{"type": out["id_type"], "id": uid}]
            out["uas_id"] = uid
    elif mtype == _MSG_LOCATION:
        flags = msg[1]
        out["status"] = STATUSES.get(flags >> 4, "unknown")
        track = msg[2] + (180 if flags & 0x02 else 0)
        if track <= 360:
            out["track_deg"] = track
        raw_speed = msg[3]
        if raw_speed != 255:                       # 255 = not known
            speed = raw_speed * 0.75 + 63.75 if flags & 0x01 else raw_speed * 0.25
            out["speed_ms"] = round(speed, 2)
        vs = struct.unpack("<b", msg[4:5])[0]
        if vs != 63:                               # 63 (31.5 m/s) = not known
            out["vspeed_ms"] = round(vs * 0.5, 1)
        out["lat"] = _coord(msg[5:9])
        out["lon"] = _coord(msg[9:13])
        out["alt_baro_m"] = _alt(msg[13:15])
        out["alt_m"] = _alt(msg[15:17])
        out["height_m"] = _alt(msg[17:19])
    elif mtype == _MSG_SELF_ID:
        text = _text(msg[2:25])
        if text:
            out["self_id"] = text
    elif mtype == _MSG_SYSTEM:
        out["operator_location"] = OPERATOR_LOCATION.get(msg[1] & 0x03, "unknown")
        out["operator_lat"] = _coord(msg[2:6])
        out["operator_lon"] = _coord(msg[6:10])
        out["operator_alt_m"] = _alt(msg[18:20])
    elif mtype == _MSG_OPERATOR:
        op = _text(msg[2:22])
        if op:
            out["operator_id"] = op
    return {k: v for k, v in out.items() if v is not None}


def decode_pack(data):
    """Decode a message pack (or a single bare message) into one merged dict.

    Returns {} when ``data`` holds no recognisable message."""
    data = bytes(data or b"")
    if len(data) < MSG_LEN:
        return {}
    if data[0] >> 4 != _MSG_PACK:
        return decode_message(data[:MSG_LEN])
    size = data[1] if len(data) > 1 else MSG_LEN
    count = data[2] if len(data) > 2 else 0
    if size != MSG_LEN or not 1 <= count <= 10:
        return {}
    merged = {}
    for i in range(count):
        chunk = data[3 + i * size: 3 + (i + 1) * size]
        if len(chunk) < size:
            break
        merge(merged, decode_message(chunk))
    return merged


def merge(dst, src):
    """Fold one decode into an accumulated record (newest value wins; IDs union)."""
    for k, v in (src or {}).items():
        if k == "ids":
            have = dst.setdefault("ids", [])
            for item in v:
                if item not in have:
                    have.append(item)
        elif v is not None:
            dst[k] = v
    return dst


def from_wifi_vendor_ie(info):
    """Remote ID from the body of a vendor-specific element (ID 221), or None."""
    info = bytes(info or b"")
    if len(info) < 5 + MSG_LEN or info[:3] != WIFI_BEACON_OUI \
            or info[3] != WIFI_BEACON_OUI_TYPE:
        return None
    rec = decode_pack(info[5:])            # info[4] is the message counter
    return rec or None


def from_nan_action(body):
    """Remote ID from a NAN service-discovery public action frame body, or None.

    ``body`` starts at the action category byte (0x04 = public, 0x09 = vendor
    specific), followed by the Wi-Fi Alliance OUI, NAN type 0x13 and attributes.
    """
    body = bytes(body or b"")
    if len(body) < 6 or body[0] != 0x04 or body[1] != 0x09 \
            or body[2:5] != NAN_OUI or body[5] != NAN_OUI_TYPE:
        return None
    i = 6
    while i + 3 <= len(body):
        attr_id = body[i]
        alen = struct.unpack("<H", body[i + 1:i + 3])[0]
        attr = body[i + 3:i + 3 + alen]
        i += 3 + alen
        if attr_id != NAN_SDA or len(attr) < 9 or attr[:6] != NAN_SERVICE_ID:
            continue
        ctrl = attr[8]
        j = 9
        if ctrl & 0x40:                   # binding bitmap
            j += 2
        if ctrl & 0x04:                   # matching filter
            j += 1 + (attr[j] if j < len(attr) else 0)
        if ctrl & 0x08:                   # service response filter
            j += 1 + (attr[j] if j < len(attr) else 0)
        if not ctrl & 0x10 or j >= len(attr):
            continue                      # no service info carried
        info_len = attr[j]
        info = attr[j + 1:j + 1 + info_len]
        rec = decode_pack(info[1:])       # info[0] is the message counter
        if rec:
            return rec
    return None


def from_ble_service_data(payload):
    """Remote ID from the 0xFFFA service-data payload (UUID already stripped)."""
    payload = bytes(payload or b"")
    if len(payload) < 2 + MSG_LEN or payload[0] != APP_CODE:
        return None
    rec = decode_pack(payload[2:])         # payload[1] is the message counter
    return rec or None


def summary(rec):
    """One human line for a decoded record."""
    if not rec:
        return ""
    parts = []
    who = rec.get("uas_id") or rec.get("operator_id")
    parts.append(f"ID {who}" if who else "no ID sent")
    if rec.get("ua_type") and rec["ua_type"] not in ("unspecified", "other"):
        parts.append(rec["ua_type"])
    if rec.get("status") and rec["status"] != "undeclared":
        parts.append(rec["status"])
    if rec.get("lat") is not None and rec.get("lon") is not None:
        parts.append(f"at {rec['lat']:.5f},{rec['lon']:.5f}")
    if rec.get("height_m") is not None:
        parts.append(f"{rec['height_m']:.0f} m up")
    elif rec.get("alt_m") is not None:
        parts.append(f"{rec['alt_m']:.0f} m alt")
    if rec.get("speed_ms") is not None:
        parts.append(f"{rec['speed_ms']:.1f} m/s")
    if rec.get("operator_lat") is not None and rec.get("operator_lon") is not None:
        parts.append(f"pilot at {rec['operator_lat']:.5f},{rec['operator_lon']:.5f}")
    return " · ".join(parts)


# --------------------------------------------------------------------------
# Builders (used by the self-tests here and in wifi_defense / ble_defense)
# --------------------------------------------------------------------------

def build_basic_id(uas_id, ua_type=2, id_type=1):
    m = bytearray(MSG_LEN)
    m[0] = (_MSG_BASIC << 4) | 2
    m[1] = (id_type << 4) | ua_type
    raw = uas_id.encode()[:20]
    m[2:2 + len(raw)] = raw
    return bytes(m)


def build_location(lat, lon, alt_m=120.0, height_m=60.0, speed_ms=8.0,
                   status=2, track=90):
    m = bytearray(MSG_LEN)
    m[0] = (_MSG_LOCATION << 4) | 2
    flags = status << 4
    if track >= 180:
        flags |= 0x02
        track -= 180
    m[1] = flags
    m[2] = int(track)
    m[3] = int(round(speed_ms / 0.25))
    m[4] = 0
    struct.pack_into("<i", m, 5, int(round(lat * 1e7)))
    struct.pack_into("<i", m, 9, int(round(lon * 1e7)))
    enc = lambda a: int(round((a + 1000.0) / 0.5))
    struct.pack_into("<H", m, 13, enc(alt_m))
    struct.pack_into("<H", m, 15, enc(alt_m))
    struct.pack_into("<H", m, 17, enc(height_m))
    return bytes(m)


def build_system(op_lat, op_lon, op_alt=30.0, loc_type=1):
    m = bytearray(MSG_LEN)
    m[0] = (_MSG_SYSTEM << 4) | 2
    m[1] = loc_type & 0x03
    struct.pack_into("<i", m, 2, int(round(op_lat * 1e7)))
    struct.pack_into("<i", m, 6, int(round(op_lon * 1e7)))
    struct.pack_into("<H", m, 18, int(round((op_alt + 1000.0) / 0.5)))
    return bytes(m)


def build_pack(*messages):
    return bytes([(_MSG_PACK << 4) | 2, MSG_LEN, len(messages)]) + b"".join(messages)


def build_wifi_vendor_ie(pack, counter=1):
    return WIFI_BEACON_OUI + bytes([WIFI_BEACON_OUI_TYPE, counter & 0xFF]) + pack


def build_nan_action(pack, counter=1):
    info = bytes([counter & 0xFF]) + pack
    sda = NAN_SERVICE_ID + bytes([1, 0, 0x10, len(info)]) + info
    return (bytes([0x04, 0x09]) + NAN_OUI + bytes([NAN_OUI_TYPE])
            + bytes([NAN_SDA]) + struct.pack("<H", len(sda)) + sda)


def build_ble_service_data(message_or_pack, counter=1):
    return bytes([APP_CODE, counter & 0xFF]) + message_or_pack


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------

def selftest():
    results = []

    def check(name, cond, detail=""):
        results.append({"name": name, "pass": bool(cond), "detail": detail})

    check("NAN service ID is SHA-256('org.opendroneid.remoteid')[:6]",
          NAN_SERVICE_ID.hex() == "8869199d9209", NAN_SERVICE_ID.hex())
    basic = build_basic_id("1581F5FKD229400EZ5")
    loc = build_location(59.3293, 18.0686, alt_m=110.0, height_m=55.0,
                         speed_ms=7.5, track=270)
    system = build_system(59.3301, 18.0702)
    pack = build_pack(basic, loc, system)

    rec = decode_pack(pack)
    check("pack: serial number decoded", rec.get("uas_id") == "1581F5FKD229400EZ5",
          json.dumps(rec))
    check("pack: UA type multirotor", rec.get("ua_type") == "multirotor / helicopter",
          json.dumps(rec))
    check("pack: drone position decoded to 1e-7 deg",
          abs(rec.get("lat", 0) - 59.3293) < 1e-6
          and abs(rec.get("lon", 0) - 18.0686) < 1e-6, json.dumps(rec))
    check("pack: height / altitude / speed decoded",
          rec.get("height_m") == 55.0 and rec.get("alt_m") == 110.0
          and rec.get("speed_ms") == 7.5, json.dumps(rec))
    check("pack: track over 180 uses the east/west bit", rec.get("track_deg") == 270,
          json.dumps(rec))
    check("pack: airborne status", rec.get("status") == "airborne", json.dumps(rec))
    check("pack: pilot position decoded",
          abs(rec.get("operator_lat", 0) - 59.3301) < 1e-6
          and rec.get("operator_location") == "live pilot GNSS", json.dumps(rec))

    check("Wi-Fi beacon vendor element decoded",
          (from_wifi_vendor_ie(build_wifi_vendor_ie(pack)) or {}).get("uas_id")
          == "1581F5FKD229400EZ5")
    check("vendor element with another OUI ignored",
          from_wifi_vendor_ie(bytes.fromhex("0050f2") + b"\x0d\x01" + pack) is None)
    check("Wi-Fi NAN action frame decoded",
          (from_nan_action(build_nan_action(pack)) or {}).get("uas_id")
          == "1581F5FKD229400EZ5")
    other_sda = bytearray(build_nan_action(pack))
    other_sda[12] ^= 0xFF                  # corrupt the service ID
    check("NAN frame for another service ignored",
          from_nan_action(bytes(other_sda)) is None)
    check("BLE legacy advert (single Basic ID message) decoded",
          (from_ble_service_data(build_ble_service_data(basic)) or {}).get("uas_id")
          == "1581F5FKD229400EZ5")
    check("BLE long-range advert (message pack) decoded",
          (from_ble_service_data(build_ble_service_data(pack)) or {}).get("lat")
          is not None)
    check("BLE payload with the wrong app code ignored",
          from_ble_service_data(b"\x0c\x01" + basic) is None)
    check("truncated message ignored", decode_pack(pack[:20]) == {})
    zero_loc = build_location(0.0, 0.0)
    check("0,0 position treated as unknown",
          "lat" not in decode_message(zero_loc), json.dumps(decode_message(zero_loc)))
    merged = merge(decode_message(basic), decode_message(loc))
    check("merge keeps ID from one frame and position from another",
          merged.get("uas_id") and merged.get("lat"), json.dumps(merged))
    check("summary line names ID, position and pilot",
          "1581F5FKD229400EZ5" in summary(rec) and "pilot at" in summary(rec),
          summary(rec))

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
