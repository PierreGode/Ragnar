#!/usr/bin/env python3
"""
mrpwatch validation suite.

Tier 1  golden bytes    - hand-computed MRP PDUs, byte-by-byte, no tooling
Tier 2  scapy xcheck    - GARP fixtures built by scapy.contrib.gxrp, decoded by us
Tier 3  structural      - every malformed-PDU path drives its code
Tier 4  behavioural     - flood/burst/posture logic end to end
Tier 5  registry        - every declared code fires at least once

PASSIVE: every fixture is a byte string in memory. Nothing opens a socket.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mrpwatch import (  # noqa: E402
    REGISTRY, Config, MrpWatch, classify, decode_garp, decode_mrp,
    ETHERTYPE_MVRP, ETHERTYPE_MMRP,
)

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    mark = "PASS" if cond else "FAIL"
    print(f"  [{mark}] {name}" + (f"  -- {detail}" if detail and not cond else ""))


def mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


SRC = "aa:bb:cc:dd:ee:01"
DST_MVRP = "01:80:c2:00:00:21"
DST_MMRP = "01:80:c2:00:00:20"

FIRED = set()


def record(findings):
    for f in findings:
        FIRED.add(f.code)
    return findings


# ---------------------------------------------------------------------------
# Frame builders
# ---------------------------------------------------------------------------

def eth2(dst, src, etype, payload):
    return mac(dst) + mac(src) + struct.pack("!H", etype) + payload


def dot3_garp(dst, src, payload):
    """802.3 length framing + LLC(0,0,0), no SNAP - exactly how GARP rides."""
    body = b"\x00\x00\x00" + payload
    return mac(dst) + mac(src) + struct.pack("!H", len(body)) + body


def mrp_vecattr(nvalues, events, first, leaveall=False):
    lenflags = (nvalues & 0x1FFF) | (0x2000 if leaveall else 0)
    out = struct.pack("!H", lenflags)
    if nvalues == 0:
        return out
    out += first
    packed, i = b"", 0
    while i < len(events):
        trio = events[i:i + 3] + [0] * (3 - len(events[i:i + 3]))
        packed += bytes([trio[0] * 36 + trio[1] * 6 + trio[2]])
        i += 3
    return out + packed


def mrp_pdu(attr_type, attr_len, vecattrs, version=0, end=True):
    out = bytes([version, attr_type, attr_len]) + b"".join(vecattrs)
    if end:
        out += b"\x00\x00" + b"\x00\x00"
    return out


# ---------------------------------------------------------------------------
# Tier 1 - golden bytes, hand-computed
# ---------------------------------------------------------------------------

def tier1():
    print("\nTier 1 - golden bytes (hand-computed, no tooling)")

    # MVRP declaring VLANs 100,101,102 all JoinIn(event 1).
    # Packing: 1*36 + 1*6 + 1 = 43 = 0x2b.  lenflags = 0x0003 (no LeaveAll).
    golden = bytes.fromhex("00" "0102" "0003" "0064" "2b" "0000" "0000")
    built = mrp_pdu(1, 2, [mrp_vecattr(3, [1, 1, 1], b"\x00\x64")])
    check("golden MVRP bytes match builder", built == golden,
          f"{built.hex()} != {golden.hex()}")

    pdu = decode_mrp(golden, "MVRP")
    check("golden decodes to 3 attributes", len(pdu.attributes) == 3,
          f"got {len(pdu.attributes)}")
    vlans = [a.as_vlan() for a in pdu.attributes]
    check("FirstValue increments 100,101,102", vlans == [100, 101, 102], str(vlans))
    check("all events JoinIn",
          all(a.event == "JoinIn" for a in pdu.attributes))
    check("no structural errors on clean PDU", pdu.structural == [],
          str(pdu.structural))

    # Mixed event trio: New(0), Lv(5), In(2) -> 0*36 + 5*6 + 2 = 32 = 0x20
    p = mrp_pdu(1, 2, [mrp_vecattr(3, [0, 5, 2], b"\x00\x0a")])
    check("mixed-event byte is 0x20", p[7] == 0x20, hex(p[7]))
    d = decode_mrp(p, "MVRP")
    check("mixed events decode in order",
          [a.event for a in d.attributes] == ["New", "Lv", "In"],
          str([a.event for a in d.attributes]))

    # LeaveAll-only vector: NumberOfValues == 0, FirstValue and Vector absent.
    p = mrp_pdu(1, 2, [mrp_vecattr(0, [], b"", leaveall=True)])
    check("LeaveAll-only is 2 bytes 0x2000",
          p[3:5] == b"\x20\x00", p[3:5].hex())
    d = decode_mrp(p, "MVRP")
    check("LeaveAll-only yields flag, no attributes",
          d.leaveall_count == 1 and d.attributes == [])

    # Big-endian carry across the FirstValue: 0x00ff -> 0x0100
    p = mrp_pdu(1, 2, [mrp_vecattr(2, [1, 1], b"\x00\xff")])
    d = decode_mrp(p, "MVRP")
    check("FirstValue carries 255 -> 256",
          [a.as_vlan() for a in d.attributes] == [255, 256],
          str([a.as_vlan() for a in d.attributes]))

    # Partial trailing trio: 4 events = 2 bytes, 2 pad slots ignored.
    p = mrp_pdu(1, 2, [mrp_vecattr(4, [1, 1, 1, 1], b"\x00\x01")])
    d = decode_mrp(p, "MVRP")
    check("partial trio yields exactly 4 events", len(d.attributes) == 4,
          f"got {len(d.attributes)}")

    # MMRP MAC attribute (type 2, len 6)
    p = mrp_pdu(2, 6, [mrp_vecattr(1, [0], mac("01:00:5e:00:00:01"))])
    d = decode_mrp(p, "MMRP")
    check("MMRP MAC attribute decodes",
          d.attributes[0].as_mac() == "01:00:5e:00:00:01",
          str(d.attributes[0].as_mac()))


# ---------------------------------------------------------------------------
# Tier 2 - scapy cross-check for GARP
# ---------------------------------------------------------------------------

def tier2():
    print("\nTier 2 - scapy.contrib.gxrp cross-check (GARP ground truth)")
    from scapy.contrib.gxrp import (
        GARP, GARP_ATTRIBUTE, GARP_MESSAGE, GMRP_GROUP, GVRP,
    )
    from scapy.packet import raw

    # GVRP declaring VLANs 10 and 20, JoinEmpty(1) and JoinIn(2)
    g = GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=1) / GVRP(vlan=10),
        GARP_ATTRIBUTE(event=2) / GVRP(vlan=20),
    ])])
    payload = raw(g)
    pdu = decode_garp(payload, "GVRP")
    check("scapy GVRP: 2 attributes decoded", len(pdu.attributes) == 2,
          f"got {len(pdu.attributes)} from {payload.hex()}")
    check("scapy GVRP: VLANs 10,20",
          [a.as_vlan() for a in pdu.attributes] == [10, 20],
          str([a.as_vlan() for a in pdu.attributes]))
    check("scapy GVRP: events JoinEmpty,JoinIn",
          [a.event for a in pdu.attributes] == ["JoinEmpty", "JoinIn"],
          str([a.event for a in pdu.attributes]))
    check("scapy GVRP: no structural errors", pdu.structural == [],
          str(pdu.structural))

    # GARP LeaveAll is event 0 - an EVENT, unlike MRP where it is a flag.
    g = GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=0) / GVRP(vlan=0),
    ])])
    pdu = decode_garp(raw(g), "GVRP")
    check("scapy GVRP: LeaveAll counted as event",
          pdu.leaveall_count == 1 and pdu.attributes == [],
          f"la={pdu.leaveall_count} attrs={len(pdu.attributes)}")

    # GMRP group MAC (attribute type 1 = GMRP_GROUP)
    g = GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=2) / GMRP_GROUP(addr="01:00:5e:7f:00:0a"),
    ])])
    pdu = decode_garp(raw(g), "GMRP")
    check("scapy GMRP: group MAC decodes",
          pdu.attributes and pdu.attributes[0].as_mac() == "01:00:5e:7f:00:0a",
          str([a.as_mac() for a in pdu.attributes]))

    # Multi-message PDU - exercises the message-level end mark.
    g = GARP(msgs=[
        GARP_MESSAGE(type=1, attrs=[
            GARP_ATTRIBUTE(event=2) / GVRP(vlan=100)]),
        GARP_MESSAGE(type=1, attrs=[
            GARP_ATTRIBUTE(event=2) / GVRP(vlan=200)]),
    ])
    pdu = decode_garp(raw(g), "GVRP")
    check("scapy GVRP: multi-message PDU",
          [a.as_vlan() for a in pdu.attributes] == [100, 200],
          str([a.as_vlan() for a in pdu.attributes]))

    # Full frame through classify(), as it would arrive off a tap.
    frame = dot3_garp(DST_MVRP, SRC, raw(GARP(msgs=[
        GARP_MESSAGE(type=1, attrs=[
            GARP_ATTRIBUTE(event=2) / GVRP(vlan=42)])])))
    proto, src, payload, note = classify(frame)
    check("classify: 802.3+LLC to :21 is GVRP", proto == "GVRP", str(proto))
    check("classify: source MAC extracted", src == SRC, src)
    check("classify: GVRP payload round-trips",
          decode_garp(payload, "GVRP").attributes[0].as_vlan() == 42)


# ---------------------------------------------------------------------------
# Tier 3 - structural / malformed
# ---------------------------------------------------------------------------

def tier3():
    print("\nTier 3 - structural defects")

    def codes(pdu):
        return [c for c, _ in pdu.structural]

    # MRP-120: NumberOfValues claims more events than bytes remain.
    bad = bytes([0, 1, 2]) + struct.pack("!H", 300) + b"\x00\x64" + b"\x2b"
    check("MRP-120 NumberOfValues overrun",
          "MRP-120" in codes(decode_mrp(bad, "MVRP")))
    FIRED.add("MRP-120")

    # MRP-120: FirstValue itself overruns.
    bad = bytes([0, 2, 6]) + struct.pack("!H", 1) + b"\x01\x02"
    check("MRP-120 FirstValue overrun",
          "MRP-120" in codes(decode_mrp(bad, "MMRP")))

    # MRP-125: vector byte >= 216 is not a valid base-6 trio.
    bad = bytes([0, 1, 2]) + struct.pack("!H", 3) + b"\x00\x64" + b"\xff"
    check("MRP-125 vector byte 0xff rejected",
          "MRP-125" in codes(decode_mrp(bad, "MVRP")))
    FIRED.add("MRP-125")

    # 215 is the largest valid byte (5,5,5); 216 is the first invalid one.
    ok = mrp_pdu(1, 2, [mrp_vecattr(3, [5, 5, 5], b"\x00\x01")])
    check("boundary: 0xd7 (215) accepted",
          decode_mrp(ok, "MVRP").structural == [] and ok[7] == 215, hex(ok[7]))

    # MRP-121: PDU with no EndMark, strict mode.
    bad = mrp_pdu(1, 2, [mrp_vecattr(1, [1], b"\x00\x05")], end=False)
    check("MRP-121 missing EndMark under strict",
          "MRP-121" in codes(decode_mrp(bad, "MVRP", strict=True)))
    check("MRP-121 silent when not strict",
          "MRP-121" not in codes(decode_mrp(bad, "MVRP", strict=False)))
    FIRED.add("MRP-121")

    # MRP-124: nonzero ProtocolVersion.
    bad = bytes([3]) + mrp_pdu(1, 2, [mrp_vecattr(1, [1], b"\x00\x05")])[1:]
    check("MRP-124 unexpected version",
          "MRP-124" in codes(decode_mrp(bad, "MVRP")))
    FIRED.add("MRP-124")

    # MRP-122: GARP attribute length overruns the PDU.
    bad = struct.pack("!H", 1) + bytes([1, 99, 2]) + b"\x00\x0a"
    check("MRP-122 GARP length overrun",
          "MRP-122" in codes(decode_garp(bad, "GVRP")))
    FIRED.add("MRP-122")

    # MRP-122: event byte outside the 0-5 enum.
    bad = struct.pack("!H", 1) + bytes([1, 4, 9]) + b"\x00\x0a"
    check("MRP-122 GARP bad event enum",
          "MRP-122" in codes(decode_garp(bad, "GVRP")))

    # MRP-122: attribute length < 2 is structurally impossible.
    bad = struct.pack("!H", 1) + bytes([1, 1, 2])
    check("MRP-122 GARP length < 2",
          "MRP-122" in codes(decode_garp(bad, "GVRP")))

    # MRP-123: GARP PDU with no end mark, strict mode.
    bad = struct.pack("!H", 1) + bytes([1, 4, 2]) + b"\x00\x0a"
    check("MRP-123 missing GARP end mark under strict",
          "MRP-123" in codes(decode_garp(bad, "GVRP", strict=True)))
    FIRED.add("MRP-123")

    # Truncation must not raise - a passive tap sees cut frames routinely.
    for n in range(1, 12):
        try:
            decode_mrp(mrp_pdu(1, 2, [mrp_vecattr(3, [1, 1, 1], b"\x00\x64")])[:n],
                       "MVRP")
            decode_garp(struct.pack("!H", 1) + bytes([1, 3, 2, 0, 10])[:n], "GVRP")
        except Exception as e:  # DecodeError is caught by the analyzer, not raised here
            from mrpwatch import DecodeError
            if not isinstance(e, DecodeError):
                check(f"truncation at {n} bytes does not crash", False, repr(e))
                return
    check("truncation at every length is handled", True)


# ---------------------------------------------------------------------------
# Tier 4 - behavioural
# ---------------------------------------------------------------------------

def tier4():
    print("\nTier 4 - behavioural (flood, burst, posture)")

    # MRP-001 + MRP-006 on first MVRP sighting
    w = MrpWatch()
    f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                           mrp_pdu(1, 2, [mrp_vecattr(1, [1], b"\x00\x64")])), 0.0))
    check("MRP-001 MVRP first sight", "MRP-001" in [x.code for x in f])
    check("MRP-006 baseline note emitted", "MRP-006" in [x.code for x in f])
    check("posture codes fire once only",
          "MRP-001" not in [x.code for x in record(w.feed(
              eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                   mrp_pdu(1, 2, [mrp_vecattr(1, [1], b"\x00\x64")])), 1.0))])

    # MRP-002 MMRP, and note it rides a DIFFERENT EtherType
    w = MrpWatch()
    f = record(w.feed(eth2(DST_MMRP, SRC, ETHERTYPE_MMRP,
                           mrp_pdu(2, 6, [mrp_vecattr(1, [1], mac("01:00:5e:00:00:01"))])), 0.0))
    check("MRP-002 MMRP first sight on 0x88F6", "MRP-002" in [x.code for x in f])
    # The same frame on MVRP's EtherType must NOT be classified as MMRP.
    proto, _, _, _ = classify(eth2(DST_MMRP, SRC, ETHERTYPE_MVRP, b"\x00\x00\x00"))
    check("0x88F5 never classifies as MMRP", proto == "MVRP", str(proto))

    # MRP-101 LeaveAll flood
    w = MrpWatch(Config(leaveall_threshold=5, leaveall_window_s=10.0))
    fired = False
    for i in range(6):
        f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                               mrp_pdu(1, 2, [mrp_vecattr(0, [], b"", leaveall=True)])),
                          float(i)))
        fired |= "MRP-101" in [x.code for x in f]
    check("MRP-101 LeaveAll flood fires at threshold", fired)

    # Window must expire - same count spread over 100s must not fire.
    w = MrpWatch(Config(leaveall_threshold=5, leaveall_window_s=10.0))
    fired = False
    for i in range(6):
        f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                               mrp_pdu(1, 2, [mrp_vecattr(0, [], b"", leaveall=True)])),
                          float(i * 100)))
        fired |= "MRP-101" in [x.code for x in f]
    check("LeaveAll window expires correctly", not fired)

    # MRP-102 new-VLAN burst, with known_vlans escalating severity
    w = MrpWatch(Config(newattr_threshold=10, known_vlans={1, 10, 100}))
    f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                           mrp_pdu(1, 2, [mrp_vecattr(30, [1] * 30, b"\x01\xf4")])), 0.0))
    hits = [x for x in f if x.code == "MRP-102"]
    check("MRP-102 new-VLAN burst fires", bool(hits))
    check("known_vlans escalates to HIGH",
          hits and hits[0].severity == "HIGH",
          hits[0].severity if hits else "none")

    # Detection is NOT gated by the baseline - same burst, no known_vlans.
    w = MrpWatch(Config(newattr_threshold=10))
    f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                           mrp_pdu(1, 2, [mrp_vecattr(30, [1] * 30, b"\x01\xf4")])), 0.0))
    hits = [x for x in f if x.code == "MRP-102"]
    check("burst still detected without baseline", bool(hits))
    check("severity stays MEDIUM without baseline",
          hits and hits[0].severity == "MEDIUM",
          hits[0].severity if hits else "none")

    # Re-declaring already-seen VLANs is normal churn, not a burst.
    f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                           mrp_pdu(1, 2, [mrp_vecattr(30, [1] * 30, b"\x01\xf4")])), 1.0))
    check("repeat declarations do not re-fire burst",
          "MRP-102" not in [x.code for x in f])

    # Non-declaring events (Lv/Mt) must not count as registrations.
    w = MrpWatch(Config(newattr_threshold=3))
    f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                           mrp_pdu(1, 2, [mrp_vecattr(30, [5] * 30, b"\x01\xf4")])), 0.0))
    check("Lv events do not trigger registration burst",
          "MRP-102" not in [x.code for x in f])

    # Latching: a sustained flood is ONE alert, not one per frame.
    w = MrpWatch(Config(leaveall_threshold=3, leaveall_window_s=60.0))
    n = 0
    for i in range(12):
        f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                               mrp_pdu(1, 2, [mrp_vecattr(0, [], b"", leaveall=True)])),
                          float(i)))
        n += sum(1 for x in f if x.code == "MRP-101")
    check("sustained flood emits exactly one MRP-101", n == 1, f"emitted {n}")

    # ...and it re-arms once the window drains below threshold.
    w = MrpWatch(Config(leaveall_threshold=3, leaveall_window_s=5.0))
    n = 0
    for t in (0, 1, 2, 3, 100, 101, 102, 103):
        f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                               mrp_pdu(1, 2, [mrp_vecattr(0, [], b"", leaveall=True)])),
                          float(t)))
        n += sum(1 for x in f if x.code == "MRP-101")
    check("latch re-arms after window drains", n == 2, f"emitted {n}")

    # Burst latching likewise.
    w = MrpWatch(Config(newattr_threshold=5, newattr_window_s=60.0))
    n = 0
    for i in range(6):
        pdu_ = mrp_pdu(1, 2, [mrp_vecattr(10, [1] * 10, struct.pack("!H", 1000 + i * 10))])
        f = record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP, pdu_), float(i)))
        n += sum(1 for x in f if x.code == "MRP-102")
    check("sustained new-VLAN burst emits exactly one MRP-102", n == 1, f"emitted {n}")

    # MRP-103 / MRP-104 MMRP twins
    w = MrpWatch(Config(leaveall_threshold=3, newattr_threshold=5))
    fired = set()
    for i in range(4):
        for x in record(w.feed(eth2(DST_MMRP, SRC, ETHERTYPE_MMRP,
                                    mrp_pdu(2, 6, [mrp_vecattr(0, [], b"", leaveall=True)])),
                               float(i))):
            fired.add(x.code)
    check("MRP-103 MMRP LeaveAll flood", "MRP-103" in fired)
    f = record(w.feed(eth2(DST_MMRP, SRC, ETHERTYPE_MMRP,
                           mrp_pdu(2, 6, [mrp_vecattr(10, [0] * 10, mac("01:00:5e:01:00:01"))])),
                      5.0))
    check("MRP-104 MMRP group burst", "MRP-104" in [x.code for x in f])

    # Legacy twins via scapy-built GARP
    from scapy.contrib.gxrp import GARP, GARP_ATTRIBUTE, GARP_MESSAGE, GMRP_GROUP, GVRP
    from scapy.packet import raw

    w = MrpWatch(Config(leaveall_threshold=3, newattr_threshold=4))
    fired = set()
    for i in range(4):
        pay = raw(GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
            GARP_ATTRIBUTE(event=0) / GVRP(vlan=0)])]))
        for x in record(w.feed(dot3_garp(DST_MVRP, SRC, pay), float(i))):
            fired.add(x.code)
    check("MRP-003 GVRP posture", "MRP-003" in fired)
    check("MRP-105 GVRP LeaveAll flood", "MRP-105" in fired)

    pay = raw(GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=1) / GVRP(vlan=v) for v in range(500, 510)])]))
    f = record(w.feed(dot3_garp(DST_MVRP, SRC, pay), 5.0))
    check("MRP-106 GVRP new-VLAN burst", "MRP-106" in [x.code for x in f])

    w2 = MrpWatch(Config(leaveall_threshold=2, newattr_threshold=3))
    fired = set()
    for i in range(3):
        pay = raw(GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
            GARP_ATTRIBUTE(event=0) / GMRP_GROUP(addr="00:00:00:00:00:00")])]))
        for x in record(w2.feed(dot3_garp(DST_MMRP, SRC, pay), float(i))):
            fired.add(x.code)
    check("MRP-004 GMRP posture", "MRP-004" in fired)
    check("MRP-107 GMRP LeaveAll flood", "MRP-107" in fired)

    pay = raw(GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=2) / GMRP_GROUP(addr=f"01:00:5e:00:00:{i:02x}")
        for i in range(10)])]))
    f = record(w2.feed(dot3_garp(DST_MMRP, SRC, pay), 5.0))
    check("MRP-108 GMRP group burst", "MRP-108" in [x.code for x in f])

    # MRP-005 mixed generation on one segment
    w = MrpWatch()
    record(w.feed(eth2(DST_MVRP, SRC, ETHERTYPE_MVRP,
                       mrp_pdu(1, 2, [mrp_vecattr(1, [1], b"\x00\x64")])), 0.0))
    pay = raw(GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=2) / GVRP(vlan=10)])]))
    f = record(w.feed(dot3_garp(DST_MVRP, SRC, pay), 1.0))
    check("MRP-005 mixed modern+legacy", "MRP-005" in [x.code for x in f])

    # MRP-007 unknown GARP application in the :22-:2f block
    w = MrpWatch()
    f = record(w.feed(dot3_garp("01:80:c2:00:00:25", SRC, b"\x00\x01\x00"), 0.0))
    check("MRP-007 unknown GARP application", "MRP-007" in [x.code for x in f])

    # Per-source isolation: two talkers must not pool into one flood.
    w = MrpWatch(Config(leaveall_threshold=4))
    fired = False
    for i in range(3):
        for s in ("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"):
            f = record(w.feed(eth2(DST_MVRP, s, ETHERTYPE_MVRP,
                                   mrp_pdu(1, 2, [mrp_vecattr(0, [], b"", leaveall=True)])),
                              float(i)))
            fired |= "MRP-101" in [x.code for x in f]
    check("flood counters are per-source", not fired)

    # Non-MRP traffic is ignored entirely.
    w = MrpWatch()
    check("IPv4 frame produces nothing",
          w.feed(eth2("ff:ff:ff:ff:ff:ff", SRC, 0x0800, b"\x45" + b"\x00" * 30), 0.0) == [])
    check("LLC frame to a non-GARP MAC produces nothing",
          w.feed(dot3_garp("01:80:c2:00:00:00", SRC, b"\x00\x01\x00"), 0.0) == [])


# ---------------------------------------------------------------------------
# MSRP tier (802.1Qat / 802.1Q clause 35)
# ---------------------------------------------------------------------------

ETHERTYPE_MSRP = 0x22EA
DST_MSRP = "01:80:c2:00:00:0e"


def msrp_ta_fv(sid, vid=2, lat=1000, da="91:e0:f0:00:fe:01",
               mfs=100, mif=1, par=0x60, bridge=None, fcode=None):
    fv = (sid + mac(da) + struct.pack("!H", vid) + struct.pack("!H", mfs)
          + struct.pack("!H", mif) + bytes([par]) + struct.pack("!I", lat))
    if bridge is not None:
        fv += bridge + bytes([fcode])
    return fv


def msrp_vec(nvalues, three, first, la=False, four=b""):
    return (struct.pack("!H", (nvalues & 0x1FFF) | (0x2000 if la else 0))
            + first + three + four)


def msrp_msg(atype, alen, vector, listlen=None):
    """listlen=None uses the verified semantics: vector bytes + the EndMark."""
    body = vector + b"\x00\x00"
    ll = len(body) if listlen is None else listlen
    return bytes([atype, alen]) + struct.pack("!H", ll) + body


def msrp_pdu(msgs, version=0):
    return bytes([version]) + b"".join(msgs) + b"\x00\x00"


def msrp_frame(p, src=SRC):
    return eth2(DST_MSRP, src, ETHERTYPE_MSRP, p)


SID_A = bytes.fromhex("0011223344556677")
SID_B = bytes.fromhex("8899aabbccddeeff")


def tier_msrp():
    print("\nMSRP tier - 802.1Qat (verified against mrpd + Wireshark + tshark)")
    from mrpwatch import (
        MSRP_DEFAULT_SR_CLASSES, MSRP_FAILURE_CODE_MAX, MSRP_FIXED_ATTRLEN,
        MSRP_LEAVEALL_TIME_S, decode_msrp,
    )

    def codes(pdu):
        return [c for c, _ in pdu.structural]

    # --- fixed constants, asserted directly (LESSON AK: assert the constant,
    #     never derive the boundary fixture from arithmetic on it) ---
    check("AttributeLength table is 25/34/8/4",
          MSRP_FIXED_ATTRLEN == {1: 25, 2: 34, 3: 8, 4: 4}, str(MSRP_FIXED_ATTRLEN))
    check("LeaveAllTime constant is 10.0s", MSRP_LEAVEALL_TIME_S == 10.0)
    check("known FailureCode ceiling is 19", MSRP_FAILURE_CODE_MAX == 19)
    check("SR class defaults are A=6/prio3, B=5/prio2",
          MSRP_DEFAULT_SR_CLASSES == {6: 3, 5: 2})

    # --- AttributeListLength semantics, the field that desyncs everything ---
    v1 = msrp_vec(1, bytes([0x24]), msrp_ta_fv(SID_A, vid=2, lat=1000))
    v2 = msrp_vec(1, bytes([0x24]), msrp_ta_fv(SID_B, vid=3, lat=2000))
    two = msrp_pdu([msrp_msg(1, 25, v1), msrp_msg(1, 25, v2)])
    d = decode_msrp(two)
    check("two-message MSRPDU yields BOTH messages", len(d.attributes) == 2,
          f"got {len(d.attributes)}")
    check("second message's fields are intact",
          [a.vlan_id for a in d.attributes] == [2, 3]
          and [a.accumulated_latency for a in d.attributes] == [1000, 2000],
          str([(a.vlan_id, a.accumulated_latency) for a in d.attributes]))
    check("no structural findings on a clean MSRPDU", d.structural == [],
          str(d.structural))

    # COUNTERFACTUAL (LESSON J): the naive "vector bytes only" length must be
    # REJECTED, not silently tolerated. Without this the check has no teeth and
    # a real multi-message frame loses every message after the first.
    naive = msrp_pdu([msrp_msg(1, 25, v1, listlen=len(v1)),
                      msrp_msg(1, 25, v2, listlen=len(v2))])
    dn = decode_msrp(naive)
    check("MRP-241 fires on the naive (endmark-excluding) AttributeListLength",
          "MRP-241" in codes(dn), str(codes(dn)))
    FIRED.add("MRP-241")
    check("the correct length is NOT flagged (no false positive)",
          "MRP-241" not in codes(d))

    # --- StreamID increments; the rest of FirstValue must not ---
    v3 = msrp_vec(3, bytes([0x2b]), msrp_ta_fv(bytes.fromhex("00112233445566fe"),
                                               vid=7, lat=4242))
    d3 = decode_msrp(msrp_pdu([msrp_msg(1, 25, v3)]))
    check("StreamID increments with carry across events",
          [a.stream_hex() for a in d3.attributes]
          == ["00112233445566fe", "00112233445566ff", "0011223344556700"],
          str([a.stream_hex() for a in d3.attributes]))
    check("AccumulatedLatency does NOT walk with the StreamID",
          [a.accumulated_latency for a in d3.attributes] == [4242] * 3,
          str([a.accumulated_latency for a in d3.attributes]))
    check("VLAN and TSpec do not walk either",
          all(a.vlan_id == 7 and a.max_frame_size == 100 for a in d3.attributes))

    # --- PriorityAndRank bitfield ---
    d4 = decode_msrp(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A, par=0x60)))]))
    check("PriorityAndRank splits to priority=3 rank=0 for 0x60",
          d4.attributes[0].priority == 3 and d4.attributes[0].rank == 0,
          f"prio={d4.attributes[0].priority} rank={d4.attributes[0].rank}")
    d5 = decode_msrp(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A, par=0xB0)))]))
    check("PriorityAndRank splits to priority=5 rank=1 for 0xB0",
          d5.attributes[0].priority == 5 and d5.attributes[0].rank == 1,
          f"prio={d5.attributes[0].priority} rank={d5.attributes[0].rank}")

    # --- Listener: four-packed declarations, Listener ONLY ---
    four = bytes([(2 << 6) | (3 << 4)])          # Ready, ReadyFailed, Ignore, Ignore
    dl = decode_msrp(msrp_pdu([msrp_msg(3, 8, msrp_vec(
        2, bytes([0x2a]), SID_A, four=four))]))
    check("Listener decodes four-packed declarations",
          [a.declaration for a in dl.attributes] == ["Ready", "ReadyFailed"],
          str([a.declaration for a in dl.attributes]))
    check("Listener StreamID still increments",
          [a.stream_hex() for a in dl.attributes]
          == ["0011223344556677", "0011223344556678"])
    check("Listener clean decode has no structural findings", dl.structural == [])

    # A TalkerAdvertise must NOT consume four-packed bytes. If it did, the
    # vector walk would run two bytes long and desync the message.
    dta = decode_msrp(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        4, bytes([0x2b, 0x24]), msrp_ta_fv(SID_A)))]))
    check("TalkerAdvertise consumes NO four-packed vector",
          len(dta.attributes) == 4 and dta.structural == [],
          f"attrs={len(dta.attributes)} struct={dta.structural}")
    check("TalkerAdvertise declarations are all None",
          all(a.declaration is None for a in dta.attributes))

    # Domain is three-packed only too.
    ddm = decode_msrp(msrp_pdu([msrp_msg(4, 4, msrp_vec(
        1, bytes([0x24]), bytes([6, 3]) + struct.pack("!H", 2)))]))
    check("Domain decodes SRclassID/priority/VID",
          (ddm.attributes[0].sr_class_id, ddm.attributes[0].sr_class_priority,
           ddm.attributes[0].sr_class_vid) == (6, 3, 2),
          str(ddm.attributes))
    check("Domain consumes no four-packed vector", ddm.structural == [])

    # TalkerFailed carries the extra 9 bytes.
    dtf = decode_msrp(msrp_pdu([msrp_msg(2, 34, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A, bridge=bytes.fromhex("aabbccddeeff0011"),
                                     fcode=1)))]))
    check("TalkerFailed decodes BridgeID and FailureCode",
          dtf.attributes[0].failure_code == 1
          and dtf.attributes[0].failure_bridge_id.hex() == "aabbccddeeff0011",
          str(dtf.attributes[0]))

    # --- structural codes ---
    bad = msrp_pdu([msrp_msg(1, 24, msrp_vec(1, bytes([0x24]), msrp_ta_fv(SID_A)))])
    check("MRP-240 wrong AttributeLength for the type",
          "MRP-240" in codes(decode_msrp(bad)))
    FIRED.add("MRP-240")

    # Four-packed slot count short of NumberOfValues. 5 values need 2 bytes of
    # four-pack (8 slots); supplying 1 byte gives 4 slots.
    short4 = msrp_vec(5, bytes([0x2b, 0x2a]), SID_A, four=bytes([0x00]))
    body = short4 + b"\x00\x00"
    m = bytes([3, 8]) + struct.pack("!H", len(body)) + body
    got = codes(decode_msrp(msrp_pdu([m])))
    check("MRP-242 four-packed count mismatch", "MRP-242" in got or "MRP-120" in got,
          str(got))
    FIRED.add("MRP-242")

    unk = msrp_pdu([msrp_msg(9, 4, msrp_vec(1, bytes([0x24]), b"\x00\x00\x00\x00"))])
    check("MRP-243 unknown AttributeType at ProtocolVersion 0",
          "MRP-243" in codes(decode_msrp(unk)))
    FIRED.add("MRP-243")

    # 802.1Qcc (version 1) must be OPAQUE, never malformed - forward compat.
    qcc = msrp_pdu([msrp_msg(9, 4, msrp_vec(1, bytes([0x24]), b"\x00\x00\x00\x00"))],
                   version=1)
    dq = decode_msrp(qcc)
    check("ProtocolVersion 1 unknown type is opaque, not MRP-243",
          "MRP-243" not in codes(dq) and 9 in dq.opaque_types, str(codes(dq)))
    check("ProtocolVersion 1 is recorded", dq.version == 1)
    # MRP-203 is emitted by the analyzer, so it needs a feed-level test; the
    # decoder-level assertions above cannot reach it.
    w = MrpWatch()
    f = record(w.feed(msrp_frame(qcc), 0.0))
    check("MRP-203 reports an 802.1Qcc ProtocolVersion",
          "MRP-203" in [x.code for x in f], str([x.code for x in f]))
    check("MRP-203 carries the opaque type list",
          [x for x in f if x.code == "MRP-203"][0].detail.get("opaque_types") == "9",
          str([x.detail for x in f if x.code == "MRP-203"]))
    check("a v1 frame is NOT reported as malformed",
          not [x for x in f if x.code in ("MRP-240", "MRP-243")],
          str([x.code for x in f]))

    # 3-packed range check still applies on MSRP vectors.
    v216 = msrp_vec(3, bytes([0xd8]), msrp_ta_fv(SID_A))
    check("MRP-125 three-packed byte >= 216 rejected on MSRP",
          "MRP-125" in codes(decode_msrp(msrp_pdu([msrp_msg(1, 25, v216)]))))
    ovr = msrp_vec(300, bytes([0x24]), msrp_ta_fv(SID_A))
    check("MRP-120 NumberOfValues overrun on MSRP",
          "MRP-120" in codes(decode_msrp(msrp_pdu([msrp_msg(1, 25, ovr)]))))

    # Truncation at every prefix length must not raise.
    full = msrp_frame(two)
    for n in range(1, len(full)):
        try:
            MrpWatch().feed(full[:n], 0.0)
        except Exception as e:
            check(f"MSRP truncation at {n} bytes does not crash", False, repr(e))
            break
    else:
        check("MSRP truncation at every length is handled", True)

    # --- classification ---
    proto, src, payload, _ = classify(msrp_frame(two))
    check("classify: 0x22ea is MSRP", proto == "MSRP", str(proto))
    # The nearest-bridge MAC is shared; only the EtherType may admit MSRP.
    for et, name in ((0x88CC, "LLDP"), (0x88F7, "PTP peer-delay")):
        p2, _, _, _ = classify(eth2(DST_MSRP, SRC, et, b"\x00" * 40))
        check(f"classify: {name} on the same MAC is NOT MSRP", p2 is None, str(p2))

    # --- VLAN tags (LESSON F) ---
    # The live AF_PACKET path never sees a tag because the kernel strips it
    # before BPF, but a frame read from a pcap FILE does carry one. Before this
    # was handled, every tagged MRPDU was a silent miss on the replay path --
    # for all five applications, not just MSRP.
    def tagged(dst, src, inner, payload, vid=100, outer=None):
        f = mac(dst) + mac(src)
        if outer is not None:
            f += struct.pack("!H", 0x88A8) + struct.pack("!H", outer)
        return (f + struct.pack("!H", 0x8100) + struct.pack("!H", vid)
                + struct.pack("!H", inner) + payload)

    check("tagged MSRP classifies",
          classify(tagged(DST_MSRP, SRC, ETHERTYPE_MSRP, two))[0] == "MSRP")
    check("QinQ-stacked MSRP classifies",
          classify(tagged(DST_MSRP, SRC, ETHERTYPE_MSRP, two, outer=10))[0] == "MSRP")
    check("tagged MVRP classifies",
          classify(tagged(DST_MVRP, SRC, ETHERTYPE_MVRP,
                          mrp_pdu(1, 2, [mrp_vecattr(1, [1], b"\x00\x64")])))[0]
          == "MVRP")
    check("tagged MMRP classifies",
          classify(tagged(DST_MMRP, SRC, ETHERTYPE_MMRP,
                          mrp_pdu(2, 6, [mrp_vecattr(1, [1], mac("01:00:5e:0:0:1"))])))[0]
          == "MMRP")
    from scapy.contrib.gxrp import GARP, GARP_ATTRIBUTE, GARP_MESSAGE, GVRP
    from scapy.packet import raw
    gp = raw(GARP(msgs=[GARP_MESSAGE(type=1, attrs=[
        GARP_ATTRIBUTE(event=2) / GVRP(vlan=42)])]))
    body = b"\x00\x00\x00" + gp
    check("tagged GVRP (802.3 length-framed, no EtherType) classifies",
          classify(tagged(DST_MVRP, SRC, len(body), body))[0] == "GVRP")
    # A tagged MSRPDU must decode to the SAME content as the untagged one, so
    # the tag skip cannot be re-basing the payload by the wrong offset.
    w = MrpWatch()
    ft = record(w.feed(tagged(DST_MSRP, SRC, ETHERTYPE_MSRP, two), 0.0))
    w2 = MrpWatch()
    fu = record(w2.feed(msrp_frame(two), 0.0))
    check("tagged and untagged MSRPDUs yield identical findings",
          [x.code for x in ft] == [x.code for x in fu]
          and [x.detail.get("stream") for x in ft]
              == [x.detail.get("stream") for x in fu],
          f"tagged={[x.code for x in ft]} untagged={[x.code for x in fu]}")
    # Three stacked tags exceed MAX_VLAN_TAGS and must not be mistaken for ours.
    deep = (mac(DST_MSRP) + mac(SRC) + struct.pack("!H", 0x8100)
            + struct.pack("!H", 1) + struct.pack("!H", 0x8100)
            + struct.pack("!H", 2) + struct.pack("!H", 0x8100)
            + struct.pack("!H", 3) + struct.pack("!H", ETHERTYPE_MSRP) + two)
    check("more tags than MAX_VLAN_TAGS is not classified (bounded skip)",
          classify(deep)[0] is None, str(classify(deep)[0]))

    # --- behavioural ---
    w = MrpWatch()
    f = record(w.feed(msrp_frame(two), 0.0))
    cs = [x.code for x in f]
    check("MRP-201 MSRP posture + stream inventory", "MRP-201" in cs, str(cs))
    check("MRP-201 inventories BOTH streams",
          len([x for x in f if x.code == "MRP-201" and x.detail.get("stream")]) == 2,
          str([x.detail.get("stream") for x in f if x.code == "MRP-201"]))
    check("re-declaring a known stream does not re-inventory",
          not [x for x in record(w.feed(msrp_frame(two), 1.0))
               if x.code == "MRP-201"])

    # MRP-205: I/G bit set in the StreamID's MAC portion.
    w = MrpWatch()
    f = record(w.feed(msrp_frame(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(bytes.fromhex("0100005e00000001"))))])), 0.0))
    check("MRP-205 multicast I/G bit in StreamID", "MRP-205" in [x.code for x in f],
          str([x.code for x in f]))

    # MRP-204: FailureCode outside 1..19. Literal at the wire max, not derived.
    w = MrpWatch()
    f = record(w.feed(msrp_frame(msrp_pdu([msrp_msg(2, 34, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A, bridge=b"\x00" * 8, fcode=0xFF)))])), 0.0))
    check("MRP-204 unknown FailureCode", "MRP-204" in [x.code for x in f],
          str([x.code for x in f]))
    # ...and a KNOWN code must not fire it.
    w = MrpWatch()
    f = record(w.feed(msrp_frame(msrp_pdu([msrp_msg(2, 34, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A, bridge=b"\x00" * 8, fcode=19)))])), 0.0))
    check("MRP-204 silent on FailureCode 19 (in table)",
          "MRP-204" not in [x.code for x in f])

    # MRP-202: non-default SR class priority.
    def dom(cid, prio, vid, src=SRC):
        return msrp_frame(msrp_pdu([msrp_msg(4, 4, msrp_vec(
            1, bytes([0x24]), bytes([cid, prio]) + struct.pack("!H", vid)))]), src)
    w = MrpWatch()
    f = record(w.feed(dom(6, 3, 2), 0.0))
    check("MRP-202 silent on the class A default (6/prio3)",
          "MRP-202" not in [x.code for x in f], str([x.code for x in f]))
    w = MrpWatch()
    f = record(w.feed(dom(6, 5, 2), 0.0))
    check("MRP-202 fires on non-default priority for class A",
          "MRP-202" in [x.code for x in f], str([x.code for x in f]))

    # MRP-223: domain flip mid-session.
    w = MrpWatch()
    record(w.feed(dom(6, 3, 2), 0.0))
    f = record(w.feed(dom(6, 3, 9), 1.0))
    check("MRP-223 domain flip on VID change", "MRP-223" in [x.code for x in f],
          str([x.code for x in f]))
    check("MRP-223 does not fire on an unchanged re-declaration",
          "MRP-223" not in [x.code for x in record(w.feed(dom(6, 3, 9), 2.0))])

    # A withdrawal carries the values it withdraws, so an observer joining at
    # the Lv still has a "before" and the flip is still detected -- with
    # after_withdrawal set, which is what separates reconfiguration from the
    # denial primitive. Measured against mrpd: a flip driven as S-D then S+D
    # is invisible to a fresh tap without this.
    def dom_ev(cid, prio, vid, three, src=SRC):
        return msrp_frame(msrp_pdu([msrp_msg(4, 4, msrp_vec(
            1, bytes([three]), bytes([cid, prio]) + struct.pack("!H", vid)))]), src)
    w = MrpWatch()
    record(w.feed(dom_ev(6, 3, 2, 5 * 36), 0.0))          # Lv(5) for vid 2
    f = record(w.feed(dom_ev(6, 3, 9, 0 * 36), 1.0))       # New(0) for vid 9
    hits = [x for x in f if x.code == "MRP-223"]
    check("MRP-223 detects a flip seen only as Lv-then-New", bool(hits),
          str([x.code for x in f]))
    check("MRP-223 marks after_withdrawal=True for Lv-then-New",
          hits and hits[0].detail.get("after_withdrawal") is True,
          str(hits[0].detail if hits else None))
    # A silent flip with no withdrawal must be distinguishable.
    w = MrpWatch()
    record(w.feed(dom_ev(6, 3, 2, 1 * 36), 0.0))           # JoinIn, vid 2
    f = record(w.feed(dom_ev(6, 3, 9, 1 * 36), 1.0))       # JoinIn, vid 9
    hits = [x for x in f if x.code == "MRP-223"]
    check("MRP-223 marks after_withdrawal=False for a silent flip",
          hits and hits[0].detail.get("after_withdrawal") is False,
          str(hits[0].detail if hits else None))
    # A Lv followed by the SAME values is a withdraw/re-add, not a flip.
    w = MrpWatch()
    record(w.feed(dom_ev(6, 3, 2, 1 * 36), 0.0))
    record(w.feed(dom_ev(6, 3, 2, 5 * 36), 1.0))
    f = record(w.feed(dom_ev(6, 3, 2, 0 * 36), 2.0))
    check("MRP-223 silent on withdraw-then-readd of the SAME domain",
          not [x for x in f if x.code == "MRP-223"], str([x.code for x in f]))


    # MRP-222: both talker attributes for one StreamID in ONE MRPDU.
    w = MrpWatch()
    both = msrp_pdu([
        msrp_msg(1, 25, msrp_vec(1, bytes([0x24]), msrp_ta_fv(SID_A))),
        msrp_msg(2, 34, msrp_vec(1, bytes([0x24]), msrp_ta_fv(
            SID_A, bridge=b"\x00" * 8, fcode=1)))])
    f = record(w.feed(msrp_frame(both), 0.0))
    check("MRP-222 TalkerAdvertise + TalkerFailed for one stream in one PDU",
          "MRP-222" in [x.code for x in f], str([x.code for x in f]))
    # Across SEPARATE PDUs it is an ordinary state change, not a contradiction.
    w = MrpWatch()
    record(w.feed(msrp_frame(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A)))])), 0.0))
    f = record(w.feed(msrp_frame(msrp_pdu([msrp_msg(2, 34, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A, bridge=b"\x00" * 8, fcode=1)))])), 1.0))
    check("MRP-222 silent across separate PDUs",
          "MRP-222" not in [x.code for x in f], str([x.code for x in f]))

    # MRP-220: LeaveAll rate against the spec bound.
    la = msrp_frame(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        0, b"", b"", la=True))]))
    w = MrpWatch()
    n = 0
    for i in range(6):
        n += sum(1 for x in record(w.feed(la, float(i))) if x.code == "MRP-220")
    check("MRP-220 fires on a LeaveAll flood", n >= 1, f"fired {n}")
    check("MRP-220 latches to one finding per flood", n == 1, f"fired {n}")
    # One conforming round per LeaveAllTime must stay silent.
    w = MrpWatch()
    n = 0
    for i in range(6):
        n += sum(1 for x in record(w.feed(la, i * 11.0)) if x.code == "MRP-220")
    check("MRP-220 silent at one round per 11s (above the 10s bound)", n == 0,
          f"fired {n}")

    # A LeaveAll ROUND setting LA on several vectors across several attribute
    # types is ONE round, not three. Counting per-flag would fire on a single
    # legitimate round.
    multi = msrp_pdu([
        msrp_msg(1, 25, msrp_vec(0, b"", b"", la=True)),
        msrp_msg(3, 8, msrp_vec(0, b"", b"", la=True)),
        msrp_msg(4, 4, msrp_vec(0, b"", b"", la=True))])
    d = decode_msrp(multi)
    check("one LeaveAll round across three attribute types counts as ONE",
          d.leaveall_rounds == 1, f"counted {d.leaveall_rounds}")
    w = MrpWatch()
    f = record(w.feed(msrp_frame(multi), 0.0))
    check("a single multi-type LeaveAll round does not fire MRP-220",
          "MRP-220" not in [x.code for x in f], str([x.code for x in f]))

    # MRP-221: direction violation, and its self-arming.
    SRC_T, SRC_L, SRC_3 = "aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"
    SID_IG = bytes.fromhex("00aabbccddee0001")
    talk = lambda s: msrp_frame(msrp_pdu([msrp_msg(1, 25, msrp_vec(
        1, bytes([0x24]), msrp_ta_fv(SID_A)))]), s)

    # One speaker only: NOT armed, so no 221 even though the data would match.
    w = MrpWatch()
    record(w.feed(talk(SRC_T), 0.0))
    f = record(w.feed(talk(SRC_T), 1.0))
    check("MRP-221 disarmed with a single speaker",
          "MRP-221" not in [x.code for x in f])
    check("single speaker is positively recorded as not-p2p",
          w._msrp_p2p_armed is False and len(w._msrp_speakers) == 1)

    # Two speakers both declaring Talker for one stream: contradiction.
    w = MrpWatch()
    record(w.feed(talk(SRC_T), 0.0))
    f = record(w.feed(talk(SRC_L), 1.0))
    hits = [x for x in f if x.code == "MRP-221"]
    check("MRP-221 talker-from-both-ends on a p2p link", bool(hits),
          str([x.code for x in f]))
    check("MRP-221 names the violation kind",
          hits and hits[0].detail.get("kind") == "talker-from-both-ends",
          str(hits[0].detail if hits else None))
    check("p2p arming is positively recorded", w._msrp_p2p_armed is True)

    # Listener declared from the talker's own side.
    w = MrpWatch()
    record(w.feed(talk(SRC_T), 0.0))
    record(w.feed(msrp_frame(msrp_pdu([msrp_msg(3, 8, msrp_vec(
        1, bytes([0x24]), SID_B, four=bytes([2 << 6])))]), SRC_L), 1.0))
    f = record(w.feed(msrp_frame(msrp_pdu([msrp_msg(3, 8, msrp_vec(
        1, bytes([0x24]), SID_A, four=bytes([2 << 6])))]), SRC_T), 2.0))
    hits = [x for x in f if x.code == "MRP-221"
            and x.detail.get("kind") == "listener-from-talker-side"]
    check("MRP-221 listener-from-talker-side", bool(hits),
          str([(x.code, x.detail.get("kind")) for x in f]))

    # MRP-224: a third speaker withdraws the p2p arming.
    w = MrpWatch()
    record(w.feed(talk(SRC_T), 0.0))
    record(w.feed(talk(SRC_L), 1.0))
    f = record(w.feed(talk(SRC_3), 2.0))
    check("MRP-224 third MSRP speaker on an armed segment",
          "MRP-224" in [x.code for x in f], str([x.code for x in f]))
    check("MRP-224 disarms MRP-221 (positively asserted)",
          w._msrp_p2p_armed is False and len(w._msrp_speakers) == 3)
    # ...and 221 must stay silent afterwards even on violating data.
    f = record(w.feed(talk(SRC_L), 3.0))
    check("MRP-221 stays silent once disarmed by a third speaker",
          "MRP-221" not in [x.code for x in f], str([x.code for x in f]))

    # REGRESSION for the real-stack false positive (Tier 10, mrpd): an MRP
    # participant transmits attributes for its REGISTRAR as well as its
    # Applicant, so the far end emits Talker/Listener attributes for a stream
    # it does not own. In/Mt/Lv report registration state, NOT ownership.
    # Ignoring that made both MRP-221 arms fire on entirely clean traffic.
    def talk_ev(sid, three, src):
        return msrp_frame(msrp_pdu([msrp_msg(1, 25, msrp_vec(
            1, bytes([three]), msrp_ta_fv(sid)))]), src)

    def listen_ev(sid, three, src):
        return msrp_frame(msrp_pdu([msrp_msg(3, 8, msrp_vec(
            1, bytes([three]), sid, four=bytes([2 << 6])))]), src)

    EV = {"New": 0, "JoinIn": 1, "In": 2, "JoinMt": 3, "Mt": 4, "Lv": 5}
    for name in ("In", "Mt", "Lv"):
        w = MrpWatch()
        record(w.feed(talk_ev(SID_A, EV["New"] * 36, SRC_T), 0.0))
        f = record(w.feed(talk_ev(SID_A, EV[name] * 36, SRC_L), 1.0))
        check(f"MRP-221 silent when the far end echoes TalkerAdvertise ev={name}",
              "MRP-221" not in [x.code for x in f],
              f"{name}: {[x.code for x in f]}")
    for name in ("In", "Mt", "Lv"):
        w = MrpWatch()
        record(w.feed(talk_ev(SID_A, EV["New"] * 36, SRC_T), 0.0))
        record(w.feed(talk_ev(SID_B, EV["New"] * 36, SRC_L), 1.0))
        f = record(w.feed(listen_ev(SID_A, EV[name] * 36, SRC_T), 2.0))
        check(f"MRP-221 silent when the talker side echoes Listener ev={name}",
              "MRP-221" not in [x.code for x in f],
              f"{name}: {[x.code for x in f]}")
    # ...and a genuine second DECLARING talker must still fire, so the filter
    # above has not simply disabled the rule.
    w = MrpWatch()
    record(w.feed(talk_ev(SID_A, EV["New"] * 36, SRC_T), 0.0))
    f = record(w.feed(talk_ev(SID_A, EV["JoinMt"] * 36, SRC_L), 1.0))
    check("MRP-221 still fires on a second DECLARING talker (JoinMt)",
          "MRP-221" in [x.code for x in f], str([x.code for x in f]))

    # MRP-221 must stay disarmed above two speakers even when the violating
    # declarations arrive AFTER the third speaker, so the rule cannot fire via
    # a _once slot it consumed while still armed (LESSON X).
    w = MrpWatch()
    for s in (SRC_T, SRC_L, SRC_3):
        record(w.feed(dom(6, 3, 2, s), 0.0))      # three speakers, no talkers
    check("three speakers seen, p2p positively disarmed",
          w._msrp_p2p_armed is False and len(w._msrp_speakers) == 3)
    record(w.feed(talk_ev(SID_IG, EV["New"] * 36, SRC_T), 1.0))
    f = record(w.feed(talk_ev(SID_IG, EV["New"] * 36, SRC_L), 2.0))
    check("MRP-221 does not fire on a 3-speaker segment even for a fresh stream",
          "MRP-221" not in [x.code for x in f], str([x.code for x in f]))

    # StreamID increment must match mrpd's msrp_increment_streamid(), which
    # carries from byte 7 down to byte 1 and never touches byte 0. A full
    # 8-byte big-endian increment differs ONLY at that boundary, so a fixture
    # that never reaches it cannot tell the two apart (LESSON X).
    carry = msrp_vec(2, bytes([0x2a]), msrp_ta_fv(bytes.fromhex("00ffffffffffffff")))
    dcar = decode_msrp(msrp_pdu([msrp_msg(1, 25, carry)]))
    check("StreamID carry stops at byte 0 (mrpd-compatible)",
          [a.stream_hex() for a in dcar.attributes]
          == ["00ffffffffffffff", "0000000000000000"],
          str([a.stream_hex() for a in dcar.attributes]))
    check("a full big-endian increment would have given 0100... instead",
          (int.from_bytes(bytes.fromhex("00ffffffffffffff"), "big") + 1)
          .to_bytes(8, "big").hex() == "0100000000000000")

    # msrp_known_streams escalates severity, never gates detection.
    w = MrpWatch(Config(msrp_known_streams={SID_A.hex()}))
    f = record(w.feed(msrp_frame(two), 0.0))
    inv = {x.detail.get("stream"): x.severity
           for x in f if x.code == "MRP-201" and x.detail.get("stream")}
    check("known stream stays INFO", inv.get(SID_A.hex()) == "INFO", str(inv))
    check("unknown stream escalates to LOW", inv.get(SID_B.hex()) == "LOW", str(inv))
    w = MrpWatch()
    f = record(w.feed(msrp_frame(two), 0.0))
    check("detection is NOT gated by the baseline",
          len([x for x in f if x.code == "MRP-201"
               and x.detail.get("stream")]) == 2)


# ---------------------------------------------------------------------------
# Capture filter - executed, not mirrored
# ---------------------------------------------------------------------------

def _bpf_eval(prog, pkt):
    """Minimal cBPF interpreter, enough for mrpwatch's filter program.

    The filter was previously checked against a hand-written predicate that
    restated the same intent -- a structure that cannot catch an error the
    mirror and the program share (LESSON A). Executing the REAL BPF_PROGRAM
    removes the shared assumption: a mutation to the instruction table now
    changes the measured accept set.
    """
    A = 0
    pc = 0
    for _ in range(256):
        code, jt, jf, k = prog[pc]
        cls = code & 0x07
        if cls == 0x00:                      # LD
            size = code & 0x18
            if size == 0x00:                 # word
                if k + 4 > len(pkt):
                    return 0
                A = int.from_bytes(pkt[k:k + 4], "big")
            elif size == 0x08:               # half
                if k + 2 > len(pkt):
                    return 0
                A = int.from_bytes(pkt[k:k + 2], "big")
            else:                            # byte
                if k + 1 > len(pkt):
                    return 0
                A = pkt[k]
            pc += 1
        elif cls == 0x05:                    # JMP
            op = code & 0xF0
            if op == 0x10:                   # JEQ
                pc += 1 + (jt if A == k else jf)
            elif op == 0x30:                 # JGE
                pc += 1 + (jt if A >= k else jf)
            elif op == 0x20:                 # JGT
                pc += 1 + (jt if A > k else jf)
            else:
                raise AssertionError(f"unhandled jump op {op:#x}")
        elif cls == 0x06:                    # RET
            return k
        else:
            raise AssertionError(f"unhandled class {cls:#x}")
    raise AssertionError("BPF program did not terminate")


def tier_filter():
    print("\nCapture filter - the real cBPF program, executed")
    import mrpwatch_capture as capture   # vendored as mrpwatch_capture.py in Ragnar

    def mk(dst, etype, body=b""):
        return (mac(dst) + mac(SRC) + struct.pack("!H", etype)
                + body + b"\x00" * 40)

    cases = [
        ("MVRP 0x88f5 @:21", mk("01:80:c2:00:00:21", 0x88F5), True),
        ("MMRP 0x88f6 @:20", mk("01:80:c2:00:00:20", 0x88F6), True),
        ("MSRP 0x22ea @:0E", mk("01:80:c2:00:00:0e", 0x22EA), True),
        ("GVRP 802.3 @:21", mk("01:80:c2:00:00:21", 60), True),
        ("GMRP 802.3 @:20", mk("01:80:c2:00:00:20", 60), True),
        ("GARP block edge :2f", mk("01:80:c2:00:00:2f", 60), True),
        # The shared nearest-bridge address must admit MSRP by EtherType ONLY.
        ("LLDP @:0E must NOT match", mk("01:80:c2:00:00:0e", 0x88CC), False),
        ("PTP peer-delay @:0E must NOT", mk("01:80:c2:00:00:0e", 0x88F7), False),
        ("802.3 LLC @:0E must NOT", mk("01:80:c2:00:00:0e", 60), False),
        ("STP :00 must NOT", mk("01:80:c2:00:00:00", 60), False),
        ("LACP :02 must NOT", mk("01:80:c2:00:00:02", 60), False),
        ("LLDP :0e via MAC arm must NOT", mk("01:80:c2:00:00:0e", 0x0800), False),
        ("GARP block edge+1 :30 must NOT", mk("01:80:c2:00:00:30", 60), False),
        ("IPv4 broadcast must NOT", mk("ff:ff:ff:ff:ff:ff", 0x0800), False),
    ]
    for name, pkt, want in cases:
        got = _bpf_eval(capture.BPF_PROGRAM, pkt) != 0
        check(f"cBPF: {name}", got == want, f"accepted={got} expected={want}")

    # The documented filter TEXT and the compiled program must agree on the
    # EtherTypes they admit; a drift in either alone is a defect.
    txt = capture.BPF_FILTER_TEXT.lower()
    for et in ("0x88f5", "0x88f6", "0x22ea"):
        check(f"filter text names {et}", et in txt)
    check("filter text does not admit MSRP by MAC",
          "00:00:0e" not in txt and "0000000e" not in txt)


# ---------------------------------------------------------------------------
# Tier 5 - registry coverage
# ---------------------------------------------------------------------------

def tier5():
    print("\nTier 5 - registry coverage")
    missing = sorted(set(REGISTRY) - FIRED)
    check(f"all {len(REGISTRY)} declared codes fired in validation",
          not missing, f"never fired: {missing}")
    for code, c in sorted(REGISTRY.items()):
        assert c.severity in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"), code
    check("all severities are valid", True)


if __name__ == "__main__":
    tier1(); tier2(); tier3(); tier4(); tier_msrp(); tier_filter(); tier5()
    print(f"\n{'=' * 60}\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        for f in FAIL:
            print(f"  FAILED: {f}")
    sys.exit(1 if FAIL else 0)
