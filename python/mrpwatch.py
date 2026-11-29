#!/usr/bin/env python3
"""
mrpwatch - passive MVRP/MMRP/GVRP/GMRP detector for Ragnar.

Sibling module to vtpwatch (the way lldpwatch is sibling to cdpwatch).
Covers dynamic VLAN/multicast-MAC registration on both generations:

  modern  MRP  (802.1ak)  MVRP  EtherType 0x88F5  dst 01:80:C2:00:00:21
                          MMRP  EtherType 0x88F6  dst 01:80:C2:00:00:20
  legacy  GARP (802.1D)   GVRP  no EtherType, LLC/802.3, dst 01:80:C2:00:00:21
                          GMRP  no EtherType, LLC/802.3, dst 01:80:C2:00:00:20

PASSIVE ONLY. This module never transmits. It decodes captured frames and
emits findings. There is no active verification tier and none may be added.

ADDRESS FAMILY: MRP and GARP are pure Layer 2 protocols carried directly in
Ethernet frames. There is no IP header of any version anywhere in either
encapsulation, so the IPv4/IPv6 parity mandate is not applicable here - not
deferred, not skipped, structurally absent. Nothing in this module parses,
assumes, or branches on an address family.

Wire encoding verified 2026-10-14 against Linux net/802/mrp.c + include/net/mrp.h
(MVRP), OpenAvnu daemons/mrpd/{mvrp,mmrp}.h (MMRP attribute types and EtherType),
Wireshark epan/etypes.h (EtherType registry), and scapy.contrib.gxrp (GARP).
"""

from __future__ import annotations

import struct
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Iterable

__version__ = "0.1.0-dev"

# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------

# VLAN tag EtherTypes. On Linux AF_PACKET the kernel strips the OUTER tag into
# packet auxdata before the BPF program runs, so the live capture path never
# sees one. A frame read from a pcap FILE, or through libpcap (which re-inserts
# the tag for the reader), does carry it -- so the tag must be skipped here or
# every tagged MRPDU is a silent miss on the replay path.
ETHERTYPE_8021Q = 0x8100
ETHERTYPE_8021AD = 0x88A8
MAX_VLAN_TAGS = 2                   # 802.1Q plus one QinQ layer

ETHERTYPE_MVRP = 0x88F5
ETHERTYPE_MMRP = 0x88F6

MAC_MMRP_GMRP = "01:80:c2:00:00:20"
MAC_MVRP_GVRP = "01:80:c2:00:00:21"

# The 802.1D GARP application address block. :20 and :21 are GMRP/GVRP;
# :22-:2f are reserved for other GARP applications, none of which are in scope.
GARP_BLOCK_PREFIX = "01:80:c2:00:00:"
GARP_BLOCK_LOW = 0x20
GARP_BLOCK_HIGH = 0x2F

MRP_END_MARK = b"\x00\x00"          # two bytes, at message and PDU level
GARP_END_MARK = 0x00                # one byte, at message and PDU level

MRP_VECATTR_LEN_MASK = 0x1FFF
MRP_VECATTR_FLAG_LA = 0x2000

# MRP event enum - Linux enum mrp_vecattr_event. NOTE this mapping is NOT the
# same as GARP's despite both being 0-5. LeaveAll is absent here; in MRP it is
# a flag in the vector header, not an event.
MRP_EVENTS = {0: "New", 1: "JoinIn", 2: "In", 3: "JoinMt", 4: "Mt", 5: "Lv"}
MRP_EVENT_MAX = 6                   # base of the packing; 6**3 = 216 <= 255
MRP_EVENTS_PER_BYTE = 3

# GARP event enum - scapy.contrib.gxrp. Different meanings from MRP's.
GARP_EVENTS = {
    0: "LeaveAll",
    1: "JoinEmpty",
    2: "JoinIn",
    3: "LeaveEmpty",
    4: "LeaveIn",
    5: "Empty",
}

# Attribute types. MVRP has one; MMRP has two, and note the numbering is the
# reverse of GMRP's - MMRP 1=ServiceRequirement/2=MAC, GMRP 1=Group/2=Service.
MVRP_ATTR_VID = 1
MMRP_ATTR_SVCREQ = 1
MMRP_ATTR_MAC = 2
GMRP_ATTR_GROUP = 1
GMRP_ATTR_SERVICE = 2

# Registration-declaring events. These are the events that assert "this
# attribute exists / I want it", i.e. the ones a flood would abuse.
MRP_DECLARING = {"New", "JoinIn", "JoinMt"}
GARP_DECLARING = {"JoinEmpty", "JoinIn"}

PROTO_MVRP = "MVRP"
PROTO_MMRP = "MMRP"
PROTO_GVRP = "GVRP"
PROTO_GMRP = "GMRP"

MODERN = {PROTO_MVRP, PROTO_MMRP}
LEGACY = {PROTO_GVRP, PROTO_GMRP}


# ---------------------------------------------------------------------------
# Finding registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Code:
    code: str
    severity: str
    title: str


REGISTRY: dict[str, Code] = {c.code: c for c in [
    # --- posture (MRP-0xx) ---
    Code("MRP-001", "INFO", "MVRP in use on segment"),
    Code("MRP-002", "INFO", "MMRP in use on segment"),
    Code("MRP-003", "LOW", "Legacy GVRP in use on segment"),
    Code("MRP-004", "LOW", "Legacy GMRP in use on segment"),
    Code("MRP-005", "LOW", "Mixed-generation registration protocols on same segment"),
    Code("MRP-006", "INFO", "known_vlans baseline scoping note"),
    Code("MRP-007", "INFO", "Unknown GARP application address observed"),
    # --- attack / abuse (MRP-1xx) ---
    Code("MRP-101", "HIGH", "MVRP LeaveAll flood from single source"),
    Code("MRP-102", "MEDIUM", "MVRP registration burst for previously unseen VLANs"),
    Code("MRP-103", "HIGH", "MMRP LeaveAll flood from single source"),
    Code("MRP-104", "MEDIUM", "MMRP registration burst for previously unseen groups"),
    Code("MRP-105", "HIGH", "GVRP LeaveAll flood from single source"),
    Code("MRP-106", "MEDIUM", "GVRP registration burst for previously unseen VLANs"),
    Code("MRP-107", "HIGH", "GMRP LeaveAll flood from single source"),
    Code("MRP-108", "MEDIUM", "GMRP registration burst for previously unseen groups"),
    # --- structural (MRP-12x) ---
    Code("MRP-120", "MEDIUM", "Malformed MRP VectorAttribute (NumberOfValues overruns PDU)"),
    Code("MRP-121", "LOW", "Missing or malformed MRP EndMark"),
    Code("MRP-122", "MEDIUM", "Malformed GARP attribute (length overrun or bad event)"),
    Code("MRP-123", "LOW", "Missing or malformed GARP end mark"),
    Code("MRP-124", "LOW", "Unexpected MRP ProtocolVersion"),
    Code("MRP-125", "MEDIUM", "Malformed MRP vector event byte (outside base-6 range)"),
    # --- MSRP posture (MRP-20x) ---
    Code("MRP-201", "INFO", "MSRP in use; stream inventory"),
    Code("MRP-202", "INFO", "Non-default SR class priority or VID"),
    Code("MRP-203", "INFO", "MSRP ProtocolVersion != 0 (802.1Qcc enhanced), content opaque"),
    Code("MRP-204", "INFO", "TalkerFailed FailureCode outside the known table"),
    Code("MRP-205", "LOW", "StreamID MAC portion has the I/G (multicast) bit set"),
    # --- MSRP attack / contradiction (MRP-22x) ---
    Code("MRP-220", "HIGH", "MSRP LeaveAll rate exceeds the LeaveAllTime bound"),
    Code("MRP-221", "HIGH", "Declaration-direction violation on a point-to-point link"),
    Code("MRP-222", "MEDIUM", "TalkerAdvertise and TalkerFailed for one StreamID in one MRPDU"),
    Code("MRP-223", "MEDIUM", "SR class domain flip (priority or VID re-declared)"),
    Code("MRP-224", "HIGH", "Third MSRP speaker on a segment armed as point-to-point"),
    # --- MSRP structural (MRP-24x) ---
    Code("MRP-240", "MEDIUM", "MSRP AttributeLength does not match the fixed value for the type"),
    Code("MRP-241", "MEDIUM", "MSRP AttributeListLength disagrees with message content"),
    Code("MRP-242", "MEDIUM", "Four-packed declaration count mismatch against NumberOfValues"),
    Code("MRP-243", "MEDIUM", "Unknown MSRP AttributeType at ProtocolVersion 0"),
]}

# Per-protocol code mapping, so the analyzer stays table-driven instead of
# growing four near-identical branches.
FLOOD_CODE = {PROTO_MVRP: "MRP-101", PROTO_MMRP: "MRP-103",
              PROTO_GVRP: "MRP-105", PROTO_GMRP: "MRP-107"}
BURST_CODE = {PROTO_MVRP: "MRP-102", PROTO_MMRP: "MRP-104",
              PROTO_GVRP: "MRP-106", PROTO_GMRP: "MRP-108"}
SEEN_CODE = {PROTO_MVRP: "MRP-001", PROTO_MMRP: "MRP-002",
             PROTO_GVRP: "MRP-003", PROTO_GMRP: "MRP-004",
             "MSRP": "MRP-201"}


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    src: str
    proto: str
    detail: dict = field(default_factory=dict)

    def __str__(self) -> str:
        bits = " ".join(f"{k}={v}" for k, v in self.detail.items())
        return f"[{self.severity:<6}] {self.code} {self.proto} src={self.src} {self.title} {bits}".rstrip()


def _finding(code: str, src: str, proto: str, **detail) -> Finding:
    c = REGISTRY[code]
    return Finding(c.code, c.severity, c.title, src, proto, detail)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

@dataclass
class Config:
    """Thresholds are split per protocol but default to shared values - the
    knob family is semantically identical across all four, so a single default
    is right until an operator has a reason to diverge one of them."""

    leaveall_threshold: int = 5          # LeaveAll assertions from one source...
    leaveall_window_s: float = 10.0      # ...within this window
    newattr_threshold: int = 20          # never-before-seen attributes...
    newattr_window_s: float = 10.0       # ...within this window

    # Optional per-protocol overrides, e.g. {"GVRP": 3}. Scoping only.
    leaveall_threshold_by_proto: dict = field(default_factory=dict)
    newattr_threshold_by_proto: dict = field(default_factory=dict)

    # Operator baseline. Scoping only - narrows severity, never gates detection.
    known_vlans: set[int] | None = None

    # Enforce EndMark / trailing-byte edge cases strictly (cfmwatch strict_tail).
    strict_structural: bool = False

    # --- MSRP ---
    # Optional operator baseline, known_vlans pattern: escalates severity,
    # never gates detection.
    msrp_known_streams: set | None = None
    # MRP-220 is derived from MRP_LVATIMER_VAL, not tuned. A conforming source
    # emits at most one LeaveAll per LeaveAllTime (10 s). The allowance covers
    # one retransmit plus a window-boundary straddle, so 3+ rounds in 10 s
    # fires. Raising this weakens a spec-derived bound; it is not a sensitivity
    # knob.
    msrp_leaveall_allowance: int = 2

    def leaveall_limit(self, proto: str) -> int:
        return self.leaveall_threshold_by_proto.get(proto, self.leaveall_threshold)

    def newattr_limit(self, proto: str) -> int:
        return self.newattr_threshold_by_proto.get(proto, self.newattr_threshold)


# ---------------------------------------------------------------------------
# Decoders
# ---------------------------------------------------------------------------

class DecodeError(Exception):
    """Raised with a finding code attached when a PDU cannot be parsed."""

    def __init__(self, code: str, msg: str):
        super().__init__(msg)
        self.code = code
        self.msg = msg


@dataclass
class Attribute:
    """One decoded attribute event: a resolved value plus the event applied."""
    attr_type: int
    value: bytes
    event: str

    def as_vlan(self) -> int | None:
        if len(self.value) == 2:
            return struct.unpack("!H", self.value)[0]
        return None

    def as_mac(self) -> str | None:
        if len(self.value) == 6:
            return ":".join(f"{b:02x}" for b in self.value)
        return None

    def key(self) -> str:
        """Stable identity for first-sight tracking."""
        v = self.as_vlan()
        if v is not None:
            return f"vlan:{v}"
        m = self.as_mac()
        if m is not None:
            return f"mac:{m}"
        return "val:" + self.value.hex()


@dataclass
class PDU:
    proto: str
    attributes: list[Attribute] = field(default_factory=list)
    leaveall_count: int = 0
    structural: list[tuple[str, str]] = field(default_factory=list)  # (code, msg)


def _inc_be(value: bytearray) -> None:
    """Increment a big-endian integer in place, matching mrp_attrvalue_inc()."""
    i = len(value) - 1
    while i >= 0:
        value[i] = (value[i] + 1) & 0xFF
        if value[i] != 0:
            return
        i -= 1


def decode_mrp(payload: bytes, proto: str, strict: bool = False) -> PDU:
    """Decode an 802.1ak MRPDU (MVRP or MMRP).

    Layout, per Linux net/802/mrp.c:
        ProtocolVersion(1)
        Message*            each: AttributeType(1) AttributeLength(1)
                                  VectorAttribute* EndMark(2)
        EndMark(2)
    VectorAttribute: lenflags(2) [FirstValue(AttributeLength) Vector(ceil(n/3))]
        lenflags & 0x1FFF = NumberOfValues (count of EVENTS, not bytes)
        lenflags & 0x2000 = LeaveAll flag
        NumberOfValues == 0 means LeaveAll-only: FirstValue and Vector absent.
    Vector bytes pack three events base-6, most significant digit first.
    """
    pdu = PDU(proto=proto)
    if len(payload) < 1:
        raise DecodeError("MRP-121", "PDU shorter than ProtocolVersion field")

    version = payload[0]
    if version != 0:
        pdu.structural.append(("MRP-124", f"ProtocolVersion={version}, expected 0"))
    off = 1
    saw_pdu_endmark = False

    while off < len(payload):
        # PDU-level EndMark terminates the message list.
        if payload[off:off + 2] == MRP_END_MARK:
            off += 2
            saw_pdu_endmark = True
            break
        if off + 2 > len(payload):
            pdu.structural.append(("MRP-121", "truncated before message header"))
            break

        attr_type, attr_len = payload[off], payload[off + 1]
        off += 2
        if attr_type == 0 or attr_len == 0:
            pdu.structural.append(
                ("MRP-120", f"invalid message header type={attr_type} len={attr_len}"))
            break

        saw_msg_endmark = False
        while off < len(payload):
            if payload[off:off + 2] == MRP_END_MARK:
                off += 2
                saw_msg_endmark = True
                break
            if off + 2 > len(payload):
                pdu.structural.append(("MRP-121", "truncated inside vector list"))
                break

            lenflags = struct.unpack("!H", payload[off:off + 2])[0]
            off += 2
            nvalues = lenflags & MRP_VECATTR_LEN_MASK
            if lenflags & MRP_VECATTR_FLAG_LA:
                pdu.leaveall_count += 1

            if nvalues == 0:
                continue  # LeaveAll-only vector; nothing further in this one

            if off + attr_len > len(payload):
                pdu.structural.append(
                    ("MRP-120", f"FirstValue of {attr_len}B overruns PDU"))
                return pdu
            first = bytearray(payload[off:off + attr_len])
            off += attr_len

            nbytes = (nvalues + MRP_EVENTS_PER_BYTE - 1) // MRP_EVENTS_PER_BYTE
            if off + nbytes > len(payload):
                pdu.structural.append((
                    "MRP-120",
                    f"NumberOfValues={nvalues} needs {nbytes}B, "
                    f"{len(payload) - off}B remain"))
                return pdu

            vector = payload[off:off + nbytes]
            off += nbytes

            remaining = nvalues
            for byte in vector:
                if byte >= MRP_EVENT_MAX ** MRP_EVENTS_PER_BYTE:
                    pdu.structural.append(
                        ("MRP-125", f"vector byte 0x{byte:02x} >= 216"))
                    return pdu
                digits = (
                    byte // (MRP_EVENT_MAX * MRP_EVENT_MAX),
                    (byte // MRP_EVENT_MAX) % MRP_EVENT_MAX,
                    byte % MRP_EVENT_MAX,
                )
                for d in digits:
                    if remaining == 0:
                        break
                    pdu.attributes.append(
                        Attribute(attr_type, bytes(first), MRP_EVENTS[d]))
                    _inc_be(first)
                    remaining -= 1

        if not saw_msg_endmark and strict:
            pdu.structural.append(("MRP-121", "message not terminated by EndMark"))

    if not saw_pdu_endmark and strict:
        pdu.structural.append(("MRP-121", "PDU not terminated by EndMark"))
    return pdu


def decode_garp(payload: bytes, proto: str, strict: bool = False) -> PDU:
    """Decode an 802.1D GARP PDU (GVRP or GMRP), i.e. the LLC payload.

    Layout, per scapy.contrib.gxrp:
        ProtocolID(2) = 1
        GARP_MESSAGE*       each: AttributeType(1) GARP_ATTRIBUTE* EndMark(1)
        EndMark(1)
    GARP_ATTRIBUTE: Length(1) Event(1) Value(Length-2)
        Length counts itself and the event byte, so Value is Length-2 bytes.
        Length == 0 is the attribute-list end mark.
    One event per attribute - no packed vector, unlike MRP.
    """
    pdu = PDU(proto=proto)
    if len(payload) < 2:
        raise DecodeError("MRP-123", "PDU shorter than ProtocolID")

    proto_id = struct.unpack("!H", payload[0:2])[0]
    if proto_id != 1:
        pdu.structural.append(("MRP-122", f"ProtocolID={proto_id}, expected 1"))
    off = 2
    saw_pdu_endmark = False

    while off < len(payload):
        if payload[off] == GARP_END_MARK:
            off += 1
            saw_pdu_endmark = True
            break

        attr_type = payload[off]
        off += 1
        saw_msg_endmark = False

        while off < len(payload):
            alen = payload[off]
            if alen == GARP_END_MARK:
                off += 1
                saw_msg_endmark = True
                break
            if alen < 2:
                pdu.structural.append(("MRP-122", f"attribute length {alen} < 2"))
                return pdu
            if off + alen > len(payload):
                pdu.structural.append((
                    "MRP-122",
                    f"attribute length {alen} overruns PDU "
                    f"({len(payload) - off}B remain)"))
                return pdu

            event = payload[off + 1]
            value = payload[off + 2:off + alen]
            off += alen

            if event not in GARP_EVENTS:
                pdu.structural.append(
                    ("MRP-122", f"event byte {event} outside 0-5 enum"))
                return pdu

            name = GARP_EVENTS[event]
            if name == "LeaveAll":
                pdu.leaveall_count += 1
            else:
                pdu.attributes.append(Attribute(attr_type, value, name))

        if not saw_msg_endmark and strict:
            pdu.structural.append(("MRP-123", "message not terminated by end mark"))

    if not saw_pdu_endmark and strict:
        pdu.structural.append(("MRP-123", "PDU not terminated by end mark"))
    return pdu


# ---------------------------------------------------------------------------
# MSRP (802.1Qat, now 802.1Q clause 35) — the fourth MRP application tier
#
# Wire facts verified 2026-11-29 against OpenAvnu daemons/mrpd/msrp.{h,c},
# Wireshark epan/dissectors/packet-mrp-msrp.c, and tshark 4.2.2 behaviour.
# Three of them diverge from the mrpwatch MRP path and must not be shared:
#
#  1. The message header carries AttributeListLength(2) after AttributeLength,
#     and that field counts the VectorAttribute bytes PLUS the 2-byte message
#     EndMark, measured from just after the field itself. mrpd computes it as
#     (ptr - &Data[2]) *after* writing the EndMark; Wireshark steps messages by
#     1+1+2+AttributeListLength. Measured: with the naive "vector bytes only"
#     reading, tshark loses every message after the first.
#  2. Only Listener carries a four-packed declaration vector in addition to the
#     three-packed event vector. mrpd walks 2+8+3pack+4pack for Listener but
#     2+25+3pack / 2+34+3pack / 2+4+3pack for TalkerAdvertise / TalkerFailed /
#     Domain. A shared four-pack path desyncs those three.
#  3. Across successive events only the 8-byte StreamID increments, not the
#     whole FirstValue (mrpd msrp_increment_streamid, bytes 7->1). Reusing the
#     MVRP whole-field increment would walk AccumulatedLatency.
# ---------------------------------------------------------------------------

ETHERTYPE_MSRP = 0x22EA
# Nearest-bridge group address, SHARED WITH LLDP and PTP peer-delay. Never
# filter MSRP by destination MAC; the EtherType is the only safe discriminator.
MAC_MSRP_NEAREST_BRIDGE = "01:80:c2:00:00:0e"

PROTO_MSRP = "MSRP"

MSRP_ATTR_TALKER_ADVERTISE = 1
MSRP_ATTR_TALKER_FAILED = 2
MSRP_ATTR_LISTENER = 3
MSRP_ATTR_DOMAIN = 4

# AttributeType -> fixed AttributeLength (mrpd msrp.h lines 50-53).
MSRP_FIXED_ATTRLEN = {
    MSRP_ATTR_TALKER_ADVERTISE: 25,
    MSRP_ATTR_TALKER_FAILED: 34,
    MSRP_ATTR_LISTENER: 8,
    MSRP_ATTR_DOMAIN: 4,
}
MSRP_ATTR_NAMES = {
    MSRP_ATTR_TALKER_ADVERTISE: "TalkerAdvertise",
    MSRP_ATTR_TALKER_FAILED: "TalkerFailed",
    MSRP_ATTR_LISTENER: "Listener",
    MSRP_ATTR_DOMAIN: "Domain",
}

# Four-packed declaration types, base 4, 4 per byte. Listener only.
MSRP_DECLARATIONS = {0: "Ignore", 1: "AskingFailed", 2: "Ready", 3: "ReadyFailed"}
MSRP_DECL_MAX = 4
MSRP_DECLS_PER_BYTE = 4

# mrpd msrp.h MSRP_FAIL_* 1..19. 0 is "no failure".
MSRP_FAILURE_CODE_MAX = 19

# mrpd mrp.h MRP_LVATIMER_VAL = 10000 ms, started as
#   MRP_LVATIMER_VAL + (random() % (MRP_LVATIMER_VAL / 2))
# i.e. randomized into [LeaveAllTime, 1.5 * LeaveAllTime) = [10s, 15s).
# So a conforming participant emits at most ONE LeaveAll per 10 s.
MSRP_LEAVEALL_TIME_S = 10.0

# mrpd defaults: class A = SRclassID 6 at priority 3, class B = 5 at priority 2.
MSRP_DEFAULT_SR_CLASSES = {6: 3, 5: 2}


@dataclass
class MsrpAttr:
    """One decoded MSRP attribute event."""
    attr_type: int
    event: str                      # three-packed MRP event
    declaration: str | None = None  # four-packed, Listener only
    stream_id: bytes | None = None
    stream_da: bytes | None = None
    vlan_id: int | None = None
    max_frame_size: int | None = None
    max_interval_frames: int | None = None
    priority: int | None = None
    rank: int | None = None
    accumulated_latency: int | None = None
    failure_bridge_id: bytes | None = None
    failure_code: int | None = None
    sr_class_id: int | None = None
    sr_class_priority: int | None = None
    sr_class_vid: int | None = None

    @property
    def type_name(self) -> str:
        return MSRP_ATTR_NAMES.get(self.attr_type, f"type{self.attr_type}")

    def stream_hex(self) -> str | None:
        return self.stream_id.hex() if self.stream_id else None

    def is_talker(self) -> bool:
        return self.attr_type in (MSRP_ATTR_TALKER_ADVERTISE, MSRP_ATTR_TALKER_FAILED)

    def is_listener(self) -> bool:
        return self.attr_type == MSRP_ATTR_LISTENER


@dataclass
class MsrpPDU:
    version: int = 0
    attributes: list = field(default_factory=list)
    leaveall_rounds: int = 0          # LeaveAll ROUNDS, not per-vector LA flags
    opaque_types: list = field(default_factory=list)
    structural: list = field(default_factory=list)


def _msrp_inc_streamid(sid: bytearray) -> None:
    """Increment an 8-byte StreamID, matching mrpd msrp_increment_streamid().

    mrpd carries from byte 7 down to byte 1 and deliberately never touches
    byte 0 (the MSB of the talker MAC). Matched exactly so the Tier 10
    cross-check against mrpd cannot disagree for an implementation reason.
    """
    i = 7
    while i > 0:
        if sid[i] != 255:
            sid[i] += 1
            return
        sid[i] = 0
        i -= 1


def _parse_msrp_firstvalue(attr_type: int, buf: bytes) -> dict:
    """Decode one MSRP FirstValue. Layouts verified against mrpd msrp.h."""
    out: dict = {}
    if attr_type in (MSRP_ATTR_TALKER_ADVERTISE, MSRP_ATTR_TALKER_FAILED):
        out["stream_id"] = buf[0:8]
        out["stream_da"] = buf[8:14]
        out["vlan_id"] = struct.unpack("!H", buf[14:16])[0]
        out["max_frame_size"] = struct.unpack("!H", buf[16:18])[0]
        out["max_interval_frames"] = struct.unpack("!H", buf[18:20])[0]
        par = buf[20]
        # PriorityAndRank := 3-bit priority | 1-bit rank | 4 reserved
        out["priority"] = (par >> 5) & 0x07
        out["rank"] = (par >> 4) & 0x01
        out["accumulated_latency"] = struct.unpack("!I", buf[21:25])[0]
        if attr_type == MSRP_ATTR_TALKER_FAILED:
            out["failure_bridge_id"] = buf[25:33]
            out["failure_code"] = buf[33]
    elif attr_type == MSRP_ATTR_LISTENER:
        out["stream_id"] = buf[0:8]
    elif attr_type == MSRP_ATTR_DOMAIN:
        out["sr_class_id"] = buf[0]
        out["sr_class_priority"] = buf[1]
        out["sr_class_vid"] = struct.unpack("!H", buf[2:4])[0]
    return out


def decode_msrp(payload: bytes, strict: bool = False) -> MsrpPDU:
    """Decode an MSRPDU (802.1Qat / 802.1Q clause 35).

        ProtocolVersion(1)
        Message*   AttributeType(1) AttributeLength(1) AttributeListLength(2)
                   VectorAttribute* EndMark(2)
        EndMark(2)

    AttributeListLength spans the VectorAttribute list AND the message EndMark.
    VectorAttribute reuses the MRP core: lenflags(2) with LeaveAll 0x2000 and
    NumberOfValues 0x1FFF, FirstValue(AttributeLength), a three-packed event
    vector, and -- for Listener only -- a four-packed declaration vector.
    """
    pdu = MsrpPDU()
    if len(payload) < 1:
        raise DecodeError("MRP-121", "MSRPDU shorter than ProtocolVersion")

    pdu.version = payload[0]
    # ProtocolVersion != 0 is 802.1Qcc-enhanced MSRP. Forward-compatible by
    # design: parse what is on the wire, report the version, never malformed.
    off = 1
    saw_pdu_end = False
    la_seen_this_pdu = False

    while off < len(payload):
        if payload[off:off + 2] == MRP_END_MARK:
            off += 2
            saw_pdu_end = True
            break
        if off + 4 > len(payload):
            pdu.structural.append(("MRP-121", "truncated before MSRP message header"))
            break

        attr_type = payload[off]
        attr_len = payload[off + 1]
        list_len = struct.unpack("!H", payload[off + 2:off + 4])[0]
        hdr_end = off + 4

        if attr_type not in MSRP_FIXED_ATTRLEN:
            # Unknown AttributeType. At version 0 that is a defect; at a later
            # version it is expected forward-compatible content. Either way the
            # only safe move is to skip the message by its own declared length.
            if pdu.version == 0:
                pdu.structural.append(
                    ("MRP-243", f"unknown AttributeType {attr_type} at ProtocolVersion 0"))
            else:
                pdu.opaque_types.append(attr_type)
            if list_len == 0 or hdr_end + list_len > len(payload):
                pdu.structural.append(
                    ("MRP-241", f"opaque/unknown type {attr_type} AttributeListLength "
                                f"{list_len} unusable for skip"))
                break
            off = hdr_end + list_len
            continue

        expect = MSRP_FIXED_ATTRLEN[attr_type]
        if attr_len != expect:
            pdu.structural.append((
                "MRP-240",
                f"{MSRP_ATTR_NAMES[attr_type]} AttributeLength {attr_len}, "
                f"expected {expect}"))
            # The fixed length is what sizes FirstValue; without it the walk is
            # not recoverable, so skip the message by AttributeListLength.
            if list_len and hdr_end + list_len <= len(payload):
                off = hdr_end + list_len
                continue
            break

        if hdr_end + list_len > len(payload):
            pdu.structural.append((
                "MRP-241",
                f"AttributeListLength {list_len} overruns PDU "
                f"({len(payload) - hdr_end}B remain)"))
            return pdu

        # The declared region must end on the message EndMark, since the field
        # spans it. This is the check the naive reading gets wrong by two.
        declared_end = hdr_end + list_len
        if list_len < 2 or payload[declared_end - 2:declared_end] != MRP_END_MARK:
            pdu.structural.append((
                "MRP-241",
                f"AttributeListLength {list_len} does not end on the message "
                f"EndMark (expected the field to span it)"))
            if strict:
                return pdu

        vec_end = max(hdr_end, declared_end - 2)
        off = hdr_end
        while off < vec_end:
            if payload[off:off + 2] == MRP_END_MARK:
                off += 2
                break
            if off + 2 > vec_end:
                pdu.structural.append(("MRP-121", "truncated inside MSRP vector list"))
                off = vec_end
                break

            lenflags = struct.unpack("!H", payload[off:off + 2])[0]
            off += 2
            nvalues = lenflags & MRP_VECATTR_LEN_MASK
            if lenflags & MRP_VECATTR_FLAG_LA and not la_seen_this_pdu:
                # One LeaveAll ROUND may set LA on several vectors across
                # several attribute types; count the round once per PDU.
                la_seen_this_pdu = True
                pdu.leaveall_rounds += 1

            if nvalues == 0:
                continue

            if off + attr_len > vec_end:
                pdu.structural.append(
                    ("MRP-120", f"FirstValue of {attr_len}B overruns attribute list"))
                return pdu
            first = bytearray(payload[off:off + attr_len])
            off += attr_len

            n3 = (nvalues + MRP_EVENTS_PER_BYTE - 1) // MRP_EVENTS_PER_BYTE
            n4 = ((nvalues + MSRP_DECLS_PER_BYTE - 1) // MSRP_DECLS_PER_BYTE
                  if attr_type == MSRP_ATTR_LISTENER else 0)
            if off + n3 + n4 > vec_end:
                pdu.structural.append((
                    "MRP-120",
                    f"NumberOfValues={nvalues} needs {n3 + n4}B of vectors, "
                    f"{vec_end - off}B remain"))
                return pdu

            events: list = []
            for byte in payload[off:off + n3]:
                if byte >= MRP_EVENT_MAX ** MRP_EVENTS_PER_BYTE:
                    pdu.structural.append(
                        ("MRP-125", f"three-packed byte 0x{byte:02x} >= 216"))
                    return pdu
                events += [byte // 36, (byte // 6) % 6, byte % 6]
            off += n3

            decls: list = []
            if n4:
                for byte in payload[off:off + n4]:
                    # Four-packed is base 4 in 4 slots: 4**4 = 256, so every
                    # byte value is representable and no range check applies.
                    decls += [(byte >> 6) & 3, (byte >> 4) & 3,
                              (byte >> 2) & 3, byte & 3]
                off += n4
                # mrpd checks NumberOfValues against the four-packed byte count.
                if len(decls) < nvalues:
                    pdu.structural.append((
                        "MRP-242",
                        f"four-packed slots {len(decls)} < NumberOfValues {nvalues}"))
                    return pdu

            sid = bytearray(first[0:8]) if attr_type != MSRP_ATTR_DOMAIN else None
            for i in range(nvalues):
                fv = bytes(first)
                if sid is not None:
                    fv = bytes(sid) + fv[8:]
                fields = _parse_msrp_firstvalue(attr_type, fv)
                pdu.attributes.append(MsrpAttr(
                    attr_type=attr_type,
                    event=MRP_EVENTS[events[i]],
                    declaration=(MSRP_DECLARATIONS[decls[i]] if n4 else None),
                    **fields))
                if sid is not None:
                    _msrp_inc_streamid(sid)
                # Domain does not increment across events: mrpd assigns the
                # same SRclassID/Priority/VID to every event index, so the
                # FirstValue is reported as-is per event. Recorded because the
                # standard would increment SRclassID and mrpd does not --
                # the oracle does not cover it either way.

        off = declared_end

    if not saw_pdu_end and strict:
        pdu.structural.append(("MRP-121", "MSRPDU not terminated by EndMark"))
    return pdu

# ---------------------------------------------------------------------------
# Frame classification
# ---------------------------------------------------------------------------

def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def classify(frame: bytes) -> tuple[str | None, str, bytes, str | None]:
    """Classify a raw Ethernet frame.

    Returns (proto, src_mac, payload, note). proto is None when the frame is
    not ours; note carries a posture observation such as an unknown GARP
    application address.
    """
    if len(frame) < 14:
        return None, "", b"", None

    dst = _mac(frame[0:6])
    src = _mac(frame[6:12])

    # Skip up to MAX_VLAN_TAGS of 802.1Q/802.1ad before reading the type or
    # length field. GARP has no EtherType at all, so its 802.3 length-framed
    # form has to be re-evaluated at the post-tag offset too, not just the
    # EtherType applications.
    off = 12
    tags: list[int] = []
    for _ in range(MAX_VLAN_TAGS):
        if off + 4 > len(frame):
            break
        et = struct.unpack("!H", frame[off:off + 2])[0]
        if et not in (ETHERTYPE_8021Q, ETHERTYPE_8021AD):
            break
        tags.append(struct.unpack("!H", frame[off + 2:off + 4])[0] & 0x0FFF)
        off += 4
    if off + 2 > len(frame):
        return None, src, b"", None
    tl = struct.unpack("!H", frame[off:off + 2])[0]
    frame = frame[:12] + frame[off:]   # re-base so the offsets below hold

    # Ethernet II: EtherType decides, and MVRP/MMRP have distinct ones.
    if tl == ETHERTYPE_MVRP:
        return PROTO_MVRP, src, frame[14:], None
    if tl == ETHERTYPE_MMRP:
        return PROTO_MMRP, src, frame[14:], None
    # MSRP shares the nearest-bridge MAC with LLDP and PTP peer-delay, so the
    # EtherType is the only safe discriminator -- never the destination MAC.
    if tl == ETHERTYPE_MSRP:
        return PROTO_MSRP, src, frame[14:], None

    # 802.3 length framing: GARP has no EtherType at all and is bound purely
    # by destination MAC across the 01:80:C2:00:00:20-2F application block.
    if tl > 1500:
        return None, src, b"", None
    if not dst.startswith(GARP_BLOCK_PREFIX):
        return None, src, b"", None
    last = int(dst[-2:], 16)
    if not (GARP_BLOCK_LOW <= last <= GARP_BLOCK_HIGH):
        return None, src, b"", None

    # LLC: DSAP/SSAP/Control, all zero for GARP, no SNAP.
    body = frame[14:14 + tl]
    if len(body) < 3:
        return None, src, b"", None
    llc = body[0:3]
    payload = body[3:]

    if dst == MAC_MVRP_GVRP:
        return PROTO_GVRP, src, payload, None
    if dst == MAC_MMRP_GMRP:
        return PROTO_GMRP, src, payload, None
    return None, src, b"", f"unknown GARP application at {dst} (llc={llc.hex()})"


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class MrpWatch:
    """Stateful passive analyzer. Feed it frames; it yields Findings."""

    def __init__(self, config: Config | None = None):
        self.cfg = config or Config()
        # Rate windows, keyed (src, proto) -> deque[timestamp]
        self._leaveall: dict[tuple, deque] = defaultdict(deque)
        self._newattr: dict[tuple, deque] = defaultdict(deque)
        # First-sight inventories
        self._seen_attrs: dict[str, set] = defaultdict(set)      # proto -> keys
        self._seen_protos: set[str] = set()
        self._emitted: set[tuple] = set()                        # one-shot codes
        self._mixed_reported = False
        self._baseline_reported = False
        # Latched rate alerts. A sustained flood is ONE event, not one event
        # per frame: once a threshold trips, that (src, proto, code) stays
        # latched and silent until its rate window drains back below the
        # threshold, then it can fire again. Without this a 10-second flood
        # emits an alert per frame and buries the operator.
        self._latched: set[tuple] = set()
        # --- MSRP state ---
        self._msrp_speakers: set[str] = set()
        self._msrp_streams: set[str] = set()          # StreamID inventory
        self._msrp_talker_of: dict[str, set] = defaultdict(set)   # stream -> srcs
        self._msrp_listener_of: dict[str, set] = defaultdict(set)
        self._msrp_domains: dict[tuple, tuple] = {}   # (src, classid) -> (prio, vid)
        self._msrp_withdrawn: set[tuple] = set()      # (src, classid) saw a Lv
        self._msrp_la: dict[str, deque] = defaultdict(deque)
        self._msrp_p2p_armed = False

    # -- helpers ----------------------------------------------------------

    def _once(self, key: tuple) -> bool:
        if key in self._emitted:
            return False
        self._emitted.add(key)
        return True

    @staticmethod
    def _rate(window: deque, now: float, span: float) -> int:
        cutoff = now - span
        while window and window[0] < cutoff:
            window.popleft()
        return len(window)

    # -- main entry -------------------------------------------------------

    def feed(self, frame: bytes, ts: float) -> list[Finding]:
        out: list[Finding] = []
        proto, src, payload, note = classify(frame)

        if note is not None and self._once(("MRP-007", note)):
            out.append(_finding("MRP-007", src, "GARP", note=note))
        if proto is None:
            return out

        if proto == PROTO_MSRP:
            return out + self._feed_msrp(src, payload, ts)

        # --- posture: protocol first sight ---
        if self._once((SEEN_CODE[proto],)):
            out.append(_finding(SEEN_CODE[proto], src, proto))
        self._seen_protos.add(proto)

        if (not self._mixed_reported
                and self._seen_protos & MODERN and self._seen_protos & LEGACY):
            self._mixed_reported = True
            out.append(_finding(
                "MRP-005", src, proto,
                modern=",".join(sorted(self._seen_protos & MODERN)),
                legacy=",".join(sorted(self._seen_protos & LEGACY))))

        if not self._baseline_reported and proto in (PROTO_MVRP, PROTO_GVRP):
            self._baseline_reported = True
            out.append(_finding(
                "MRP-006", src, proto,
                known_vlans=("configured" if self.cfg.known_vlans else "absent"),
                effect="severity scoping only, detection ungated"))

        # --- decode ---
        try:
            if proto in MODERN:
                pdu = decode_mrp(payload, proto, self.cfg.strict_structural)
            else:
                pdu = decode_garp(payload, proto, self.cfg.strict_structural)
        except DecodeError as e:
            return out + [_finding(e.code, src, proto, error=e.msg)]

        for code, msg in pdu.structural:
            out.append(_finding(code, src, proto, error=msg))

        # --- LeaveAll flood ---
        if pdu.leaveall_count:
            w = self._leaveall[(src, proto)]
            for _ in range(pdu.leaveall_count):
                w.append(ts)
            n = self._rate(w, ts, self.cfg.leaveall_window_s)
            limit = self.cfg.leaveall_limit(proto)
            latch = (src, proto, FLOOD_CODE[proto])
            if n >= limit:
                if latch not in self._latched:
                    self._latched.add(latch)
                    out.append(_finding(
                        FLOOD_CODE[proto], src, proto, count=n,
                        window_s=self.cfg.leaveall_window_s, threshold=limit))
            else:
                self._latched.discard(latch)

        # --- never-before-seen attribute burst ---
        declaring = MRP_DECLARING if proto in MODERN else GARP_DECLARING
        inventory = self._seen_attrs[proto]
        fresh: list[Attribute] = []
        for attr in pdu.attributes:
            if attr.event not in declaring:
                continue
            k = attr.key()
            if k not in inventory:
                inventory.add(k)
                fresh.append(attr)

        if fresh:
            w = self._newattr[(src, proto)]
            for _ in fresh:
                w.append(ts)
            n = self._rate(w, ts, self.cfg.newattr_window_s)
            limit = self.cfg.newattr_limit(proto)
            latch = (src, proto, BURST_CODE[proto])
            if n < limit:
                self._latched.discard(latch)
            if n >= limit and latch not in self._latched:
                self._latched.add(latch)
                f = _finding(
                    BURST_CODE[proto], src, proto,
                    count=n, window_s=self.cfg.newattr_window_s, threshold=limit,
                    sample=",".join(a.key() for a in fresh[:5]))
                # known_vlans narrows severity; it never decides detection.
                if self.cfg.known_vlans is not None and proto in (PROTO_MVRP, PROTO_GVRP):
                    outside = [a.as_vlan() for a in fresh
                               if a.as_vlan() is not None
                               and a.as_vlan() not in self.cfg.known_vlans]
                    if outside:
                        f.severity = "HIGH"
                        f.detail["outside_baseline"] = ",".join(
                            str(v) for v in outside[:10])
                out.append(f)

        return out

    # -- MSRP ------------------------------------------------------------

    def _feed_msrp(self, src: str, payload: bytes, ts: float) -> list[Finding]:
        out: list[Finding] = []
        P = PROTO_MSRP

        if self._once(("MRP-201",)):
            out.append(_finding("MRP-201", src, P))

        # Speaker census. MRP-221 is only meaningful on a point-to-point link,
        # so it self-arms at exactly two speakers and disarms above that -- a
        # multi-port SPAN legitimately shows both directions at one tap.
        new_speaker = src not in self._msrp_speakers
        self._msrp_speakers.add(src)
        n = len(self._msrp_speakers)
        if n == 2:
            self._msrp_p2p_armed = True
        elif n > 2:
            if self._msrp_p2p_armed and new_speaker:
                out.append(_finding(
                    "MRP-224", src, P, speakers=n,
                    note="point-to-point arming withdrawn; MRP-221 disarmed",
                    seen=",".join(sorted(self._msrp_speakers))))
            self._msrp_p2p_armed = False

        try:
            pdu = decode_msrp(payload, self.cfg.strict_structural)
        except DecodeError as e:
            return out + [_finding(e.code, src, P, error=e.msg)]

        for code, msg in pdu.structural:
            out.append(_finding(code, src, P, error=msg))

        if pdu.version != 0 and self._once(("MRP-203", pdu.version)):
            out.append(_finding(
                "MRP-203", src, P, version=pdu.version,
                opaque_types=",".join(str(t) for t in sorted(set(pdu.opaque_types)))
                             or "none",
                note="802.1Qcc-enhanced MSRP; known types decoded, rest opaque"))

        # --- MRP-220: LeaveAll rate against the spec timer ---
        if pdu.leaveall_rounds:
            w = self._msrp_la[src]
            for _ in range(pdu.leaveall_rounds):
                w.append(ts)
            cnt = self._rate(w, ts, MSRP_LEAVEALL_TIME_S)
            limit = self.cfg.msrp_leaveall_allowance + 1
            latch = (src, P, "MRP-220")
            if cnt >= limit:
                if latch not in self._latched:
                    self._latched.add(latch)
                    out.append(_finding(
                        "MRP-220", src, P, rounds=cnt,
                        leaveall_time_s=MSRP_LEAVEALL_TIME_S, threshold=limit,
                        basis="MRP_LVATIMER_VAL=10s randomized to [10s,15s); "
                              "a conforming source emits at most one per 10s"))
            else:
                self._latched.discard(latch)

        # --- per-attribute posture ---
        pdu_talkers: dict[str, set] = defaultdict(set)
        for a in pdu.attributes:
            sid = a.stream_hex()

            if sid is not None and sid not in self._msrp_streams:
                self._msrp_streams.add(sid)
                f = _finding(
                    "MRP-201", src, P, stream=sid, attr=a.type_name,
                    da=(":".join(f"{b:02x}" for b in a.stream_da)
                        if a.stream_da else None),
                    vlan=a.vlan_id, event=a.event, declaration=a.declaration)
                if (self.cfg.msrp_known_streams is not None
                        and sid not in self.cfg.msrp_known_streams):
                    f.severity = "LOW"
                    f.detail["outside_baseline"] = True
                out.append(f)

            # MRP-205: the StreamID's MAC portion is the talker's INDIVIDUAL
            # address, so the I/G bit must be clear.
            if a.stream_id and (a.stream_id[0] & 0x01):
                if self._once(("MRP-205", sid)):
                    out.append(_finding(
                        "MRP-205", src, P, stream=sid,
                        mac_portion=":".join(f"{b:02x}" for b in a.stream_id[0:6]),
                        note="I/G bit set; StreamID MAC must be an individual address"))

            # MRP-204: FailureCode outside mrpd's 1..19 table. Newer revisions
            # add codes, so this is informational, never an attack signal.
            if a.failure_code is not None and not (
                    1 <= a.failure_code <= MSRP_FAILURE_CODE_MAX):
                if self._once(("MRP-204", a.failure_code)):
                    out.append(_finding(
                        "MRP-204", src, P, failure_code=a.failure_code,
                        known_max=MSRP_FAILURE_CODE_MAX, stream=sid))

            # MRP-202 / MRP-223: SR class domain posture and flips.
            if a.sr_class_id is not None:
                dflt = MSRP_DEFAULT_SR_CLASSES.get(a.sr_class_id)
                if dflt is not None and a.sr_class_priority != dflt:
                    if self._once(("MRP-202", a.sr_class_id, a.sr_class_priority)):
                        out.append(_finding(
                            "MRP-202", src, P, sr_class_id=a.sr_class_id,
                            priority=a.sr_class_priority, default_priority=dflt,
                            vlan=a.sr_class_vid))
                elif dflt is None:
                    if self._once(("MRP-202", "nonstd", a.sr_class_id)):
                        out.append(_finding(
                            "MRP-202", src, P, sr_class_id=a.sr_class_id,
                            priority=a.sr_class_priority, vlan=a.sr_class_vid,
                            note="SR class id outside the class A/B defaults"))
                key = (src, a.sr_class_id)
                cur = (a.sr_class_priority, a.sr_class_vid)
                prev = self._msrp_domains.get(key)
                if a.event == "Lv":
                    # A withdrawal is recorded, not forgotten, and the values
                    # it CARRIES are kept as the last-known domain. A Lv states
                    # on the wire what was being declared, so an observer that
                    # joins mid-session still has a "before" to compare against
                    # -- without this, a flip driven as S-D then S+D is
                    # invisible to a fresh tap, which is the normal case.
                    self._msrp_withdrawn.add(key)
                elif prev is not None and prev != cur:
                    out.append(_finding(
                        "MRP-223", src, P, sr_class_id=a.sr_class_id,
                        was=f"prio={prev[0]},vid={prev[1]}",
                        now=f"prio={cur[0]},vid={cur[1]}",
                        after_withdrawal=(key in self._msrp_withdrawn),
                        note="creates an SRP domain boundary; a flip with no "
                             "preceding Lv is the denial primitive, one after "
                             "a Lv is ordinary reconfiguration"))
                self._msrp_domains[key] = cur
                if a.event != "Lv":
                    # A re-declaration after an explicit Lv is ordinary
                    # reconfiguration; a flip with no Lv in between is the
                    # denial primitive. after_withdrawal carries the
                    # difference, so clear the mark only once a declaration
                    # has actually landed.
                    self._msrp_withdrawn.discard(key)

            # Declaration-direction bookkeeping.
            #
            # ONLY DECLARING EVENTS COUNT. An MRP participant transmits
            # attributes for its Registrar as well as its Applicant, so the far
            # end of a link routinely emits Talker and Listener attributes for
            # a stream it does not own -- In/Mt/Lv report REGISTRATION STATE,
            # not ownership. Measured against OpenAvnu mrpd: the listener side
            # emits "TalkerAdvertise ev=Mt" for the talker's stream and the
            # talker side emits "Listener ev=Mt", which made both MRP-221 arms
            # fire on entirely clean traffic. New/JoinIn/JoinMt are the
            # declaring events (MRP_DECLARING); the rest are state reports.
            if sid is not None and a.event in MRP_DECLARING:
                if a.is_talker():
                    self._msrp_talker_of[sid].add(src)
                    pdu_talkers[sid].add(a.attr_type)
                elif a.is_listener():
                    self._msrp_listener_of[sid].add(src)

        # --- MRP-222: both talker attributes for one stream in ONE MRPDU ---
        for sid, types in pdu_talkers.items():
            if {MSRP_ATTR_TALKER_ADVERTISE, MSRP_ATTR_TALKER_FAILED} <= types:
                if self._once(("MRP-222", src, sid)):
                    out.append(_finding(
                        "MRP-222", src, P, stream=sid,
                        note="TalkerAdvertise and TalkerFailed are mutually "
                             "exclusive declarations for one StreamID"))

        # --- MRP-221: declaration-direction violation, P2P only ---
        if self._msrp_p2p_armed:
            for sid, talkers in self._msrp_talker_of.items():
                if len(talkers) > 1 and self._once(("MRP-221", "bothtalker", sid)):
                    out.append(_finding(
                        "MRP-221", src, P, stream=sid, kind="talker-from-both-ends",
                        sources=",".join(sorted(talkers)),
                        note="Talker attributes propagate AWAY from the talker, "
                             "so one StreamID cannot be declared Talker at both ends"))
                both = talkers & self._msrp_listener_of.get(sid, set())
                if both and self._once(("MRP-221", "selflisten", sid)):
                    out.append(_finding(
                        "MRP-221", src, P, stream=sid,
                        kind="listener-from-talker-side",
                        sources=",".join(sorted(both)),
                        note="Listener attributes propagate TOWARD the talker, "
                             "so the talker's own side cannot declare Listener"))
        return out

    def feed_all(self, frames: Iterable[tuple[bytes, float]]) -> list[Finding]:
        out = []
        for frame, ts in frames:
            out.extend(self.feed(frame, ts))
        return out


__all__ = [
    "MrpWatch", "Config", "Finding", "REGISTRY",
    "decode_mrp", "decode_garp", "decode_msrp", "classify", "DecodeError",
    "MsrpAttr", "MsrpPDU", "PROTO_MSRP", "ETHERTYPE_MSRP",
    "MAC_MSRP_NEAREST_BRIDGE", "MSRP_FIXED_ATTRLEN", "MSRP_DECLARATIONS",
    "MSRP_LEAVEALL_TIME_S", "MSRP_FAILURE_CODE_MAX", "MSRP_DEFAULT_SR_CLASSES",
]
