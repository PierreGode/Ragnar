#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rmmwatch - RMM Watch
Ragnar passive detector for rogue / unsanctioned remote-access (RMM) tool use.

Blue team, passive only. This module never transmits. It reads first payloads,
DNS queries and answers, TLS ClientHellos and cleartext HTTP that are already
on the wire. It never connects to a relay, never resolves a name itself and
never sends a probe.

One rule per tool. Each finding is classed by WHERE the session goes:
  class A - rogue destination : the server is not run by the tool's vendor
  class B - vendor cloud      : the server is in the vendor's own infrastructure

Zero config: with no allowlist, every RMM session is reported at High.

Dual stack: every leg is address-family agnostic. No rule reads an address
family field. Addresses are canonicalised per RFC 5952.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import socket
import struct
import sys
import time
import ipaddress
import traceback
from collections import OrderedDict, deque
from dataclasses import dataclass, field

MODULE = "rmmwatch"
MODULE_TITLE = "RMM Watch"
VERSION = "0.2.4-dev"

# ---------------------------------------------------------------------------
# WIRE FACTS
# Each constant records where it came from. Nothing here is guessed; where a
# value could not be established in this sandbox the gate note says exactly
# what was checked.
# ---------------------------------------------------------------------------

# -- ScreenConnect relay preamble (RMM-001) ---------------------------------
# Source: f4n6 capture write-up, corroborated by Joe Sandbox relay teardown.
# Observed: an identical 333-byte first TCP payload on every relay connection,
# carrying the relay hostname in the clear at a fixed offset.
SC_PREAMBLE_MAGIC = bytes([0x87, 0x1D, 0x10, 0x00])      # bytes 0..3
SC_PREAMBLE_ZERO_RANGE = (4, 19)                          # bytes 4..18 all zero
SC_PREAMBLE_LEN_OFF = 24                                  # byte 24 = hostname length L
SC_PREAMBLE_HOST_OFF = 25                                 # hostname starts here
SC_PREAMBLE_TRAILER = bytes([0x01, 0x19, 0x03, 0x04, 0xC8, 0x48, 0x80, 0x02])
SC_PREAMBLE_OBSERVED_TOTAL = 333                          # not anchored: see gate G1
SC_RELAY_DEFAULT_PORT = 8041                              # vendor default
# Bytes 19..23 are NOT anchored. Gate G1 would have to show they are stable
# across independent builds before any rule may read them.

# ScreenConnect installer download (RMM-001 second leg)
# Source: f4n6 (h=/p=/k=/e=/y= launch parameters), Joe Sandbox URL samples,
# Microsoft SCKit write-up (MSI fetched over HTTP from attacker infrastructure).
SC_INSTALLER_FILES = ("screenconnect.clientsetup.exe", "screenconnect.clientsetup.msi")
SC_INSTALLER_DIR_HINT = "/bin/"                           # observed vendor path prefix
SC_LAUNCH_KEYS = ("e", "y", "h", "p", "k", "c", "s", "t", "i")

# ScreenConnect vendor cloud names (RMM-001 class B)
# Source: Huntress rogue-instance reporting; instance ids observed p2rjal,
# tiy2xm, qxrc57; bare instance web names also seen (bf., avertex.).
SC_CLOUD_SUFFIX = "screenconnect.com"
SC_CLOUD_RELAY_RE = re.compile(r"^instance-[a-z0-9]{4,}-relay\.screenconnect\.com$", re.I)

# -- NetSupport Manager (RMM-002) -------------------------------------------
# Source: Censys dual-use infrastructure report (Server: NetSupport Gateway/1.1
# (Windows NT), gateways serving plaintext HTTP on 443); Corelight detection
# write-up; multiple independent public PCAP walk-throughs (UA 1.3, gateway
# 1.8 / 1.92, POST /fakeurl.htm, CMD=POLL&INFO=1&ACK=1 then CMD=ENCD&ES=1&DATA=).
NS_UA_PREFIX = "netsupport manager/"
NS_SERVER_PREFIX = "netsupport gateway/"
NS_VENDOR_SUFFIX = "netsupportsoftware.com"   # geo beacon, NOT a session relay
# Corelight: CMD=ENCD over CLEARTEXT http was never seen benign in eight months
# across multiple networks - legitimate deployments enforce HTTPS. Recorded as
# an annotation, never as a gate, because annotations do not gate in this suite.

# -- RustDesk (RMM-003) -----------------------------------------------------
# Source: rustdesk-server GitHub source, built in this sandbox.
#   libs/hbb_common/protos/rendezvous.proto  - RendezvousMessage oneof
#   libs/hbb_common/src/config.rs            - ports and public server default
#   libs/hbb_common/src/bytes_codec.rs       - the TCP framing (see below)
#   libs/hbb_common/src/websocket.rs         - the WebSocket transport
RD_RENDEZVOUS_PORT = 21116
RD_RELAY_PORT = 21117
RD_WS_RENDEZVOUS_PORT = 21118
RD_WS_RELAY_PORT = 21119
RD_NAT_TEST_PORT = 21115
RD_DEFAULT_PORTS = (21115, 21116, 21117, 21118, 21119)
RD_VENDOR_SUFFIX = "rustdesk.com"
RD_PUBLIC_SERVERS = ("rs-ny.rustdesk.com",)   # RENDEZVOUS_SERVERS in config.rs
RD_API_SERVER = "api.rustdesk.com"
# WebSocket transport: when the configured server is a DOMAIN the client builds
# ws://<host>/ws/id for rendezvous and ws://<host>/ws/relay for relay, with no
# port - so port 80 or 443. When it is an IP literal it uses 21118 / 21119.
RD_WS_PATHS = ("/ws/id", "/ws/relay")
# RendezvousMessage oneof field numbers (note: they start at 6, not 1).
RD_CLIENT_FIELDS = {
    6: "register_peer",
    8: "punch_hole_request",
    15: "register_pk",
    18: "request_relay",
    20: "test_nat_request",
    22: "peer_discovery",
    23: "online_request",
    25: "key_exchange",
    26: "hc",
}
# The four the preflight named as the strict-arm set.
RD_STRICT_FIELDS = (6, 8, 15, 18)
RD_ALL_FIELDS = set(range(6, 29))
# Members whose field 1 is the peer id string. rendezvous.proto: RegisterPeer,
# PunchHoleRequest, RegisterPk, RequestRelay and OnlineRequest all declare
# "string id = 1". hbbs itself refuses an empty id (rendezvous_server.rs checks
# !rp.id.is_empty() for RegisterPeer and id.len() < 6 for RegisterPk), so a
# message with no id is not something a server would act on either.
RD_ID_BEARING_FIELDS = (6, 8, 15, 18, 23)
RD_MAX_PEER_ID_LEN = 253          # peer.rs MAX_PEER_ID_LEN

# -- TeamViewer (RMM-006) ---------------------------------------------------
# Source: nmap nmap-service-probes, repo clone. IMPORTANT: the four teamviewer
# matches sit under "Probe TCP NULL q||" - nmap sends NOTHING for them. They
# are a banner the server emits on connect, so matching them is passive by
# construction. Deriving the four 37-byte templates showed the real structure:
#   0     0x17   magic
#   1     0x24   type (command)
#   2     0x0a
#   3..4  LE16 length of everything after byte 4  (0x0020 = 32, total 37)
#   5..8  variable
#   9..   fixed tail, four known variants
# so the structural test is magic + LE16 length agreement, not four templates.
TV_MAGIC_CMD = bytes([0x17, 0x24])
TV_MAGIC_DATA = bytes([0x11, 0x30])
TV_HDR_LEN = 5
TV_PORT = 5938
TV_VENDOR_SUFFIX = "teamviewer.com"
TV_NMAP_VARIANT_TAILS = (
    bytes([0x08, 0x13, 0x80, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x11, 0x80] + [0] * 14),
    bytes([0x88, 0x13, 0x80, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x11, 0x80] + [0] * 14),
    bytes([0xE8, 0x42, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x10, 0x80] + [0] * 14),
    bytes([0x68, 0x42, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x11, 0x80] + [0] * 14),
)

# -- AnyDesk (RMM-007) ------------------------------------------------------
# Source: public sandbox captures of the vendor rendezvous names.
AD_VENDOR_SUFFIX = "net.anydesk.com"
AD_PORTS_ANNOTATE = (6568, 7070)
# On-premises AnyDesk is NOT covered. Scope of that claim: no wire marker for a
# session to a non-vendor AnyDesk server is published in any source found, there
# is no Wireshark dissector for anydesk (checked: tshark -G protocols, 4.2.2),
# and anydesk.com is refused by this sandbox's proxy so no client was obtained.
# That is "not established here", not "no marker exists". Reopener: one capture.

# -- MeshCentral (RMM-005) --------------------------------------------------
# Source: MeshCentral server from npm + MeshAgent docs; agents are configured
# as MeshServer=wss://<host>:443/agent.ashx
MC_AGENT_PATHS = ("/agent.ashx",)
MC_DOWNLOAD_PREFIX = "/meshagents"

# -- LogMeIn / GoTo Resolve (RMM-008) ---------------------------------------
# Source: vendor allowlisting documentation (support.logmein.com /
# support.goto.com). Gate G4.
# DELIBERATE EXCLUSIONS, recorded so they are not read as an oversight:
#   goto.com, getgo.com, logmeininc.com, logmein.eu(corp), jive.com, join.me,
#   gotomeeting.com and the rest of the meeting/voice estate are shared with
#   GoTo's conferencing products. Firing "remote access session" because
#   somebody joined a GoTo Meeting would be a false positive, and VoIP is a
#   standing hard-out for this suite. Only remote-access-specific names ship.
LMI_SUFFIXES = (
    "logmein.com", "logmeinrescue.com", "logmeinrescue.eu",
    "logmeinrescue-enterprise.com", "logmeinrescue-enterprise.eu",
    "logmein-gateway.com", "logmein123.com", "logmein123.eu",
    "123rescue.com", "support.me", "rescuemobile.com", "rescuemobile.eu",
    "gotoresolve.com", "gotoassist.com", "gotomypc.com", "helpdesk.me",
)

# -- Atera (RMM-009) --------------------------------------------------------
# Source: Atera firewall-settings documentation. Only atera.com ships: the
# agent also talks to pubnub, AWS IoT, Azure blob and servicebus endpoints,
# which are shared third-party infrastructure and would be false positives.
ATERA_SUFFIXES = ("atera.com",)

# -- Dynamic DNS suffixes (annotation) --------------------------------------
# Source: Huntress - dynamic DNS reused across rogue ScreenConnect instances.
DDNS_SUFFIXES = (
    "zapto.org", "gotdns.org", "gotdns.ch", "homedns.org", "ddns.net",
    "no-ip.org", "no-ip.biz", "no-ip.info", "hopto.org", "myftp.biz",
    "myftp.org", "serveftp.com", "servehttp.com", "serveminecraft.net",
    "sytes.net", "redirectme.net", "duckdns.org", "dynu.com", "dynv6.net",
    "freemyip.com", "mooo.com", "afraid.org", "chickenkiller.com",
)

HIGH = "High"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


CANON_CACHE = 4096


@functools.lru_cache(maxsize=CANON_CACHE)
def canon_addr(addr: str) -> str:
    """RFC 5952 canonical form. Used for every ledger key and allowlist match.

    Memoised: it is a pure function, called six times per frame on two
    addresses, and the ipaddress reparse was two thirds of the per-frame cost
    in a profile. Measured on 30,000 frames from 50 hosts, each frame to a
    new destination: no cache 54k frames/s; 4,096 entries 142k frames/s in
    0.8 MB; 65,536 entries only 106k frames/s in 12.6 MB. The small cache is
    faster as well as leaner, because the hits that matter are the repeats
    within one frame and the active internal hosts.
    """
    try:
        return str(ipaddress.ip_address(addr.strip().strip("[]")))
    except ValueError:
        return addr.strip().lower()


def is_ip_literal(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip().strip("[]"))
        return True
    except ValueError:
        return False


def norm_name(name: str) -> str:
    """Lowercase, drop a trailing dot. Nothing else - no IDNA guessing."""
    if not name:
        return ""
    return name.strip().rstrip(".").lower()


def name_matches_suffix(name: str, suffix: str) -> bool:
    """Whole-label suffix match from the right.

    anydesk.com matches anydesk.com and boot-01.net.anydesk.com,
    and never evil-anydesk.com or anydesk.com.evil.net.
    """
    n = norm_name(name)
    s = norm_name(suffix)
    if not n or not s:
        return False
    if n == s:
        return True
    return n.endswith("." + s)


def match_any_suffix(name: str, suffixes) -> str | None:
    for s in suffixes:
        if name_matches_suffix(name, s):
            return norm_name(s)
    return None


def ascii_uint(text: str):
    """A non-negative integer read from wire text, or None.

    ASCII digits only. str.isdigit() also accepts Unicode digits - superscript
    two, decoded from byte 0xB2 - which int() then refuses. That raised out of
    the HTTP reader and ended live capture: one HTTP response with status
    "\u00b200", or one GET for ScreenConnect.ClientSetup.exe?p=\u00b9, from
    any host crossing the tap. Found by fuzzing.
    """
    if not text or len(text) > 10:
        return None
    for ch in text:
        if ch < "0" or ch > "9":
            return None
    return int(text)


def ldh_host(raw: bytes) -> str | None:
    """Decode a hostname or IP literal from the wire.

    Accepts only letters, digits, hyphen, dot and colon (colon for IPv6
    literals). Anything else means this is not a hostname field and the
    caller must not treat the frame as matched.
    """
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not s:
        return None
    for ch in s:
        if not (ch.isalnum() or ch in "-.:"):
            return None
    return s.lower()


# ---------------------------------------------------------------------------
# Strict protobuf reader (hand rolled - no dependency ships with the module)
# ---------------------------------------------------------------------------


def _read_varint(buf: bytes, i: int):
    shift = 0
    val = 0
    start = i
    while True:
        if i >= len(buf):
            raise ValueError("varint truncated")
        if i - start >= 10:
            raise ValueError("varint too long")
        b = buf[i]
        val |= (b & 0x7F) << shift
        i += 1
        if not (b & 0x80):
            return val, i
        shift += 7


def pb_fields(buf: bytes):
    """Yield (field_number, wire_type, value_bytes_or_int). Strict.

    Raises ValueError on anything malformed, on an unknown wire type, and on
    any trailing byte. Group wire types 3 and 4 are rejected outright: proto3
    does not emit them, so their presence means this is not a proto3 message.
    """
    i = 0
    out = []
    while i < len(buf):
        key, i = _read_varint(buf, i)
        fnum = key >> 3
        wt = key & 0x07
        if fnum == 0:
            raise ValueError("field number 0")
        if wt == 0:
            v, i = _read_varint(buf, i)
            out.append((fnum, wt, v))
        elif wt == 1:
            if i + 8 > len(buf):
                raise ValueError("fixed64 truncated")
            out.append((fnum, wt, buf[i:i + 8]))
            i += 8
        elif wt == 2:
            ln, i = _read_varint(buf, i)
            if ln > len(buf) - i:
                raise ValueError("length-delimited truncated")
            out.append((fnum, wt, buf[i:i + ln]))
            i += ln
        elif wt == 5:
            if i + 4 > len(buf):
                raise ValueError("fixed32 truncated")
            out.append((fnum, wt, buf[i:i + 4]))
            i += 4
        else:
            raise ValueError("wire type %d not valid in proto3" % wt)
    return out


def rd_parse_rendezvous(buf: bytes, allowed_fields=None):
    """Strict RendezvousMessage decode. Returns the oneof name, or None.

    A RendezvousMessage is a single oneof, so a valid one has EXACTLY one
    top-level field, length delimited, whose number is a known member, whose
    payload itself parses as proto3 with no field number outside the inner
    message's range, and which consumes the buffer exactly.
    """
    if not buf or len(buf) < 2:
        return None
    allowed = RD_CLIENT_FIELDS if allowed_fields is None else allowed_fields
    try:
        fields = pb_fields(buf)
    except ValueError:
        return None
    if len(fields) != 1:
        return None
    fnum, wt, val = fields[0]
    if wt != 2:
        return None
    if fnum not in allowed:
        return None
    # the inner message must itself be well formed proto3
    try:
        inner = pb_fields(val)
    except ValueError:
        return None
    if not inner:
        # An empty inner message is two bytes on the wire. The real hbbs
        # ignores it, so arming on it would be a rule that fires on a 2-byte
        # datagram and never on a real session. Found by the hbbs oracle.
        return None
    for ifn, _iwt, _iv in inner:
        if ifn > 64:          # no field in rendezvous.proto goes above 11
            return None
    if fnum in RD_ID_BEARING_FIELDS:
        got_id = False
        for ifn, iwt, iv in inner:
            if ifn != 1:
                continue
            if iwt != 2 or not iv or len(iv) > RD_MAX_PEER_ID_LEN:
                return None
            got_id = True
        if not got_id:
            return None
    return allowed[fnum]


def rd_decode_tcp_frame(buf: bytes):
    """Decode RustDesk's TCP framing, then the message. Returns name or None.

    Framing comes from hbb_common/src/bytes_codec.rs, read in this sandbox.
    It is NOT a plain length prefix: the low two bits of byte 0 hold
    (header_len - 1), the header is little endian, and the length is the
    assembled value >> 2.
    """
    if len(buf) < 1:
        return None
    head_len = (buf[0] & 0x3) + 1
    if len(buf) < head_len:
        return None
    n = buf[0]
    if head_len > 1:
        n |= buf[1] << 8
    if head_len > 2:
        n |= buf[2] << 16
    if head_len > 3:
        n |= buf[3] << 24
    n >>= 2
    body = buf[head_len:]
    if n != len(body):          # must account for the whole payload exactly
        return None
    return rd_parse_rendezvous(body)


def rd_encode_tcp_frame(body: bytes) -> bytes:
    """The encoder side of the same codec. Used only to build test fixtures."""
    ln = len(body)
    if ln <= 0x3F:
        return bytes([(ln << 2) & 0xFF]) + body
    if ln <= 0x3FFF:
        return struct.pack("<H", ((ln << 2) | 0x1) & 0xFFFF) + body
    if ln <= 0x3FFFFF:
        h = (ln << 2) | 0x2
        return struct.pack("<H", h & 0xFFFF) + bytes([(h >> 16) & 0xFF]) + body
    return struct.pack("<I", (ln << 2) | 0x3) + body


# ---------------------------------------------------------------------------
# TeamViewer frame
# ---------------------------------------------------------------------------


def tv_frame_kind(payload: bytes):
    """Return 'command' / 'data' with structural confirmation, or None.

    Structure derived from nmap's four teamviewer NULL-probe matches:
    2 byte magic, 1 byte, LE16 length of the remainder. The length agreement
    is what makes this more than a two byte magic.
    """
    if len(payload) < TV_HDR_LEN:
        return None
    magic = payload[:2]
    if magic == TV_MAGIC_CMD:
        kind = "command"
    elif magic == TV_MAGIC_DATA:
        kind = "data"
    else:
        return None
    declared = struct.unpack_from("<H", payload, 3)[0]
    if declared != len(payload) - TV_HDR_LEN:
        return None
    return kind


def tv_is_nmap_variant(payload: bytes) -> bool:
    """True when the payload is byte-identical to one of nmap's four records."""
    if len(payload) != 37 or payload[:5] != bytes([0x17, 0x24, 0x0A, 0x20, 0x00]):
        return False
    return payload[9:] in TV_NMAP_VARIANT_TAILS


# ---------------------------------------------------------------------------
# ScreenConnect relay preamble
# ---------------------------------------------------------------------------


def sc_parse_preamble(payload: bytes):
    """Return the relay host named inside a ScreenConnect relay preamble.

    Anchors only what two independent sources agree on: the 4 byte magic, the
    zero run at 4..18, the length byte at 24, an LDH hostname of that length,
    and the 8 byte trailer immediately after it. Bytes 19..23 and the observed
    333 byte total are deliberately NOT anchored - see gate G1.
    """
    need = SC_PREAMBLE_HOST_OFF + 1 + len(SC_PREAMBLE_TRAILER)
    if len(payload) < need:
        return None
    if payload[:4] != SC_PREAMBLE_MAGIC:
        return None
    lo, hi = SC_PREAMBLE_ZERO_RANGE
    if any(b != 0 for b in payload[lo:hi]):
        return None
    ln = payload[SC_PREAMBLE_LEN_OFF]
    if ln == 0 or ln > 253:
        return None
    start = SC_PREAMBLE_HOST_OFF
    end = start + ln
    if end + len(SC_PREAMBLE_TRAILER) > len(payload):
        return None
    host = ldh_host(payload[start:end])
    if not host:
        return None
    if payload[end:end + len(SC_PREAMBLE_TRAILER)] != SC_PREAMBLE_TRAILER:
        return None
    return host


# ---------------------------------------------------------------------------
# DNS / TLS / HTTP readers (hand rolled so the xcheck tier has something to
# cross-check against tshark rather than the same library twice)
# ---------------------------------------------------------------------------

DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_AAAA = 28


def _dns_name(buf: bytes, off: int, depth: int = 0):
    labels = []
    jumped = False
    end = off
    while True:
        if depth > 16 or off >= len(buf):
            raise ValueError("bad dns name")
        ln = buf[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:
            if off + 2 > len(buf):
                raise ValueError("bad dns pointer")
            ptr = struct.unpack_from("!H", buf, off)[0] & 0x3FFF
            if not jumped:
                end = off + 2
            sub, _ = _dns_name(buf, ptr, depth + 1)
            if sub:
                labels.append(sub)
            jumped = True
            break
        off += 1
        if off + ln > len(buf):
            raise ValueError("bad dns label")
        labels.append(buf[off:off + ln].decode("ascii", "replace"))
        off += ln
        if not jumped:
            end = off
    return ".".join(l for l in labels if l), end


def parse_dns(payload: bytes):
    """Return (queries, answers) where answers is a list of (name, addr).

    Address family is never branched on: A and AAAA are read the same way and
    both are canonicalised through the same function.
    """
    if len(payload) < 12:
        return [], []
    try:
        _tid, _flags, qd, an, _ns, _ar = struct.unpack_from("!HHHHHH", payload, 0)
        off = 12
        queries = []
        for _ in range(min(qd, 64)):
            name, off = _dns_name(payload, off)
            if off + 4 > len(payload):
                return queries, []
            off += 4
            if name:
                queries.append(norm_name(name))
        answers = []
        for _ in range(min(an, 128)):
            name, off = _dns_name(payload, off)
            if off + 10 > len(payload):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", payload, off)
            off += 10
            if off + rdlen > len(payload):
                break
            rdata = payload[off:off + rdlen]
            off += rdlen
            if rtype == DNS_TYPE_A and rdlen == 4:
                answers.append((norm_name(name), canon_addr(socket.inet_ntop(socket.AF_INET, rdata))))
            elif rtype == DNS_TYPE_AAAA and rdlen == 16:
                answers.append((norm_name(name), canon_addr(socket.inet_ntop(socket.AF_INET6, rdata))))
            elif rtype == DNS_TYPE_CNAME:
                try:
                    cname, _ = _dns_name(payload, off - rdlen)
                    if cname:
                        answers.append((norm_name(name), "cname:" + norm_name(cname)))
                except ValueError:
                    pass
        return queries, answers
    except (struct.error, ValueError, UnicodeDecodeError):
        return [], []


def parse_tls_sni(payload: bytes):
    """Extract the SNI host_name from a TLS ClientHello. Returns str or None."""
    try:
        if len(payload) < 45 or payload[0] != 0x16:
            return None
        rec_len = struct.unpack_from("!H", payload, 3)[0]
        body = payload[5:5 + rec_len]
        if len(body) < 38 or body[0] != 0x01:
            return None
        hs_len = int.from_bytes(body[1:4], "big")
        hs = body[4:4 + hs_len]
        i = 2 + 32                      # version + random
        if i >= len(hs):
            return None
        sid_len = hs[i]; i += 1 + sid_len
        if i + 2 > len(hs):
            return None
        cs_len = struct.unpack_from("!H", hs, i)[0]; i += 2 + cs_len
        if i >= len(hs):
            return None
        comp_len = hs[i]; i += 1 + comp_len
        if i + 2 > len(hs):
            return None
        ext_total = struct.unpack_from("!H", hs, i)[0]; i += 2
        ext_end = min(i + ext_total, len(hs))
        while i + 4 <= ext_end:
            etype, elen = struct.unpack_from("!HH", hs, i); i += 4
            edata = hs[i:i + elen]; i += elen
            if etype != 0x0000:
                continue
            if len(edata) < 5:
                return None
            j = 2
            while j + 3 <= len(edata):
                ntype = edata[j]
                nlen = struct.unpack_from("!H", edata, j + 1)[0]
                j += 3
                val = edata[j:j + nlen]
                j += nlen
                if ntype == 0:
                    return norm_name(val.decode("ascii", "replace"))
            return None
        return None
    except (struct.error, IndexError):
        return None


HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE ", b"PATCH ")


@dataclass
class HttpMsg:
    is_request: bool = False
    method: str = ""
    target: str = ""
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""


def parse_http(payload: bytes):
    """Minimal cleartext HTTP reader. Returns HttpMsg or None."""
    if len(payload) < 16:
        return None
    is_req = payload.startswith(HTTP_METHODS)
    is_resp = payload.startswith(b"HTTP/1.")
    if not (is_req or is_resp):
        return None
    split = payload.find(b"\r\n\r\n")
    head = payload[:split] if split >= 0 else payload
    body = payload[split + 4:] if split >= 0 else b""
    try:
        lines = head.decode("iso-8859-1").split("\r\n")
    except UnicodeDecodeError:
        return None
    if not lines:
        return None
    msg = HttpMsg(is_request=is_req, body=body)
    first = lines[0].split(" ")
    if is_req:
        if len(first) < 2:
            return None
        msg.method, msg.target = first[0], first[1]
    else:
        code = ascii_uint(first[1]) if len(first) >= 2 else None
        if code is None or len(first[1]) != 3:
            return None
        msg.status = code
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        msg.headers[k.strip().lower()] = v.strip()
    return msg


def split_query(target: str):
    """Parse a request target's query into a dict of lowercased keys.

    Parsed, never substring matched: a path that merely contains "h=" must not
    satisfy a rule that requires the h key.
    """
    if "?" not in target:
        return target, {}
    path, _, q = target.partition("?")
    out = {}
    for part in q.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        k = k.strip().lower()
        if not k:
            continue
        out.setdefault(k, []).append(v)
    return path, out


# ---------------------------------------------------------------------------
# State: one capped, TTL'd table plus a DNS answer cache
# ---------------------------------------------------------------------------

LEDGER_TTL = 24 * 3600
LEDGER_CAP = 16384
ARCHIVE_CAP = 4096                    # closed 24 h windows kept for the report
FLOW_CAP = 32768                      # flows tracked for first-payload detection
SUPPRESSED_CAP = 1024                 # distinct suppressions kept, each with a count
CONNECTION_SEEN_WINDOW = 300          # 5 minutes
FIRST_SEEN_WINDOW = 600               # 10 minutes
MULTI_RMM_WINDOW = 24 * 3600


def lru_put(d: OrderedDict, key, value, cap: int):
    """Insert or refresh key at the young end; evict from the old end past cap."""
    if key in d:
        d.move_to_end(key)
    d[key] = value
    while len(d) > cap:
        d.popitem(last=False)


class RmmLedger:
    """The open findings, one 24 h window each - the module's one state table.

    A window opens at a finding's first sighting. Sightings inside it add to
    that finding's session count; the first sighting after it closes the
    window and opens a NEW finding, which is streamed again in live mode. That
    is the preflight's "one finding per (host, code[, server]) per 24 h".
    Closed windows go to a bounded archive so a report still lists them.

    Insertion order is window-start order, so expiry pops from the front and
    a long live run never holds more than LEDGER_CAP open windows; past the
    cap the oldest window is closed early, into the archive.

    The first version kept findings forever and counted sessions in a separate
    24 h TTL table: when that table expired, the finding was never re-raised
    and its session count silently reset to 1. A multi-day soak found it.
    """

    def __init__(self, cap: int = LEDGER_CAP, ttl: int = LEDGER_TTL,
                 archive_cap: int = ARCHIVE_CAP):
        self.cap = cap
        self.ttl = ttl
        self._d: "OrderedDict[object, object]" = OrderedDict()
        self.archive = deque(maxlen=archive_cap)
        self.closed_total = 0

    def _close(self, key):
        f = self._d.pop(key)
        f.window_closed = True
        self.archive.append(f)
        self.closed_total += 1

    def sweep(self, now: float):
        while self._d:
            key = next(iter(self._d))
            if now - self._d[key].first_seen > self.ttl:
                self._close(key)
            else:
                break

    def current(self, key, now: float):
        """The open finding for key, or None. A window that has ended is closed
        here even when out-of-order timestamps kept it from the front."""
        self.sweep(now)
        f = self._d.get(key)
        if f is not None and now - f.first_seen > self.ttl:
            self._close(key)
            return None
        return f

    def open(self, key, f):
        self._d[key] = f
        while len(self._d) > self.cap:
            self._close(next(iter(self._d)))

    # a read-only mapping view of the OPEN findings
    def get(self, key, default=None):
        return self._d.get(key, default)

    def values(self):
        return self._d.values()

    def items(self):
        return self._d.items()

    def keys(self):
        return self._d.keys()

    def __iter__(self):
        return iter(self._d)

    def __contains__(self, key):
        return key in self._d

    def __len__(self):
        return len(self._d)


class DnsCache:
    """name -> addresses and addr -> names, for connection_seen correlation."""

    def __init__(self, cap: int = LEDGER_CAP):
        self.cap = cap
        self._by_addr: "OrderedDict[str, dict]" = OrderedDict()
        self._by_name: "OrderedDict[str, dict]" = OrderedDict()

    @staticmethod
    def _put(d: OrderedDict, k, v, now, cap):
        rec = d.get(k)
        if rec is None:
            rec = {"vals": set(), "t": now}
            d[k] = rec
            while len(d) > cap:
                d.popitem(last=False)
        rec["vals"].add(v)
        rec["t"] = now

    def add(self, name: str, addr: str, now: float):
        if addr.startswith("cname:"):
            return
        self._put(self._by_addr, canon_addr(addr), norm_name(name), now, self.cap)
        self._put(self._by_name, norm_name(name), canon_addr(addr), now, self.cap)

    def names_for_addr(self, addr: str, now: float, window: float = CONNECTION_SEEN_WINDOW):
        rec = self._by_addr.get(canon_addr(addr))
        if not rec or now - rec["t"] > window:
            return set()
        return set(rec["vals"])

    def addrs_for_name(self, name: str, now: float, window: float = CONNECTION_SEEN_WINDOW):
        rec = self._by_name.get(norm_name(name))
        if not rec or now - rec["t"] > window:
            return set()
        return set(rec["vals"])


# ---------------------------------------------------------------------------
# Config / allowlist
# ---------------------------------------------------------------------------


def norm_key(k) -> str:
    """Allowlist keys: case, spaces and punctuation ignored.

    "ScreenConnect", "screenconnect" and "Screen Connect" are one key, and a
    tool can be named by its short key ("logmein") or its full name
    ("LogMeIn / GoTo Resolve"). Existing configs written against tool names
    keep working.
    """
    return "".join(ch for ch in str(k).lower() if ch.isalnum())


class Allowlist:
    """Keyed by tool. Empty by default, which is the whole point of the module.

    servers   - suppress class A sessions to these servers (name or address)
    instances - suppress named vendor-cloud tenants where the name is visible
    hosts     - suppress class B sessions from these internal hosts
    A tool key present with no sub-list suppresses that tool everywhere.
    """

    def __init__(self, data: dict | None = None):
        self.data = {}
        for tool, spec in (data or {}).items():
            key = norm_key(tool)
            if not key:
                continue
            if spec in (None, True, {}, []):
                self.data[key] = {"all": True}
                continue
            if not isinstance(spec, dict):
                continue
            self.data[key] = {
                "all": False,
                "servers": [norm_name(str(s)) if not is_ip_literal(str(s)) else canon_addr(str(s))
                            for s in (spec.get("servers") or [])],
                "instances": [norm_name(str(s)) for s in (spec.get("instances") or [])],
                "hosts": [canon_addr(str(s)) for s in (spec.get("hosts") or [])],
            }

    def __bool__(self):
        return bool(self.data)

    def spec_for(self, code: str):
        """Resolve a finding code to its allowlist entry, by key or by tool name."""
        meta = CODE_META.get(code, {})
        for k in (meta.get("key"), FINDING_CODES.get(code, ("", "", ()))[1]):
            if k and norm_key(k) in self.data:
                return self.data[norm_key(k)]
        return None

    def suppresses(self, code: str, session_class: str, host: str,
                   server_name: str | None, server_addr: str | None) -> str | None:
        spec = self.spec_for(code)
        if not spec:
            return None
        if spec.get("all"):
            return "tool allowlisted"
        if session_class == "A":
            for s in spec["servers"]:
                if server_name and name_matches_suffix(server_name, s):
                    return "server allowlisted: %s" % s
                if server_addr and canon_addr(server_addr) == s:
                    return "server allowlisted: %s" % s
            for inst in spec["instances"]:
                if server_name and name_matches_suffix(server_name, inst):
                    return "instance allowlisted: %s" % inst
        else:
            if host and canon_addr(host) in spec["hosts"]:
                return "host allowlisted: %s" % canon_addr(host)
            for inst in spec["instances"]:
                if server_name and name_matches_suffix(server_name, inst):
                    return "instance allowlisted: %s" % inst
        return None


def load_yaml(path: str):
    if not path or not os.path.exists(path):
        return {}
    try:
        import yaml  # optional: the module runs with no config at all
    except ImportError:
        sys.stderr.write("%s: pyyaml not present, running with no config\n" % MODULE)
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


DEFAULT_VENDOR_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "rmm_vendors.yaml")


class VendorEntry:
    """One data-file tool: its own finding code, and the names that identify it.

    exact     - the name must equal one of these (RMM-010's two Microsoft names)
    suffixes  - whole-label suffix match, the same matcher the built-in codes use
    exclude   - exact names that never fire even under an armed suffix: the
                vendor's own website and documentation hosts, because browsing a
                vendor's site is not running its agent. Per name, never blanket:
                for LogMeIn the apex support.me IS the session-join address.
    annotate  - {name: annotation} context attached when that exact name matches
    """

    __slots__ = ("code", "tool", "key", "vendor", "exact", "suffixes",
                 "exclude", "annotate", "sources")

    def __init__(self, code, tool, key, vendor, exact=(), suffixes=(),
                 exclude=(), annotate=None, sources=()):
        self.code = code
        self.tool = tool
        self.key = key
        self.vendor = vendor
        self.exact = frozenset(norm_name(n) for n in exact if str(n).strip())
        self.suffixes = tuple(norm_name(n) for n in suffixes if str(n).strip())
        self.exclude = frozenset(norm_name(n) for n in exclude if str(n).strip())
        self.annotate = {norm_name(k): str(v) for k, v in (annotate or {}).items()}
        self.sources = tuple(sources)

    def match(self, name: str):
        """Return the matched name or suffix, or None."""
        n = norm_name(name)
        if not n or n in self.exclude:
            return None
        if n in self.exact:
            return n
        for suf in self.suffixes:
            if name_matches_suffix(n, suf):
                return suf
        return None


class VendorDataError(ValueError):
    pass


def parse_vendor_data(data: dict):
    """Validate the data file and return the armed entries.

    Refused outright, so a bad file cannot ship a wrong verdict quietly:
    an armed entry with no code, a code that is not a registered data code, a
    tool name that disagrees with the registry, two entries on one code, an
    entry with no names, or an entry with no source. Entries marked
    unpinned: true are read and skipped - they never arm.
    """
    out, seen = [], {}
    for ent in (data.get("tools") or []):
        if not isinstance(ent, dict) or ent.get("unpinned"):
            continue
        code = str(ent.get("code", "")).strip()
        name = str(ent.get("name", "")).strip()
        if not code:
            raise VendorDataError("armed entry %r has no code" % name)
        if code in RETIRED_CODES:
            raise VendorDataError("%s is retired and is never reused (entry %r)" % (code, name))
        if code not in DATA_CODES:
            raise VendorDataError("%s is not a registered data-file code (entry %r)" % (code, name))
        if name != FINDING_CODES[code][1]:
            raise VendorDataError("%s is registered as %r but the data file names it %r"
                                  % (code, FINDING_CODES[code][1], name))
        if code in seen:
            raise VendorDataError("%s is claimed by both %r and %r - every tool has its "
                                  "own code" % (code, seen[code], name))
        seen[code] = name
        exact = ent.get("exact") or []
        sufs = ent.get("suffixes") or []
        if not exact and not sufs:
            raise VendorDataError("%s (%s) has no names to match" % (code, name))
        srcs = ent.get("sources") or ([ent["source"]] if ent.get("source") else [])
        if not srcs:
            raise VendorDataError("%s (%s) is armed with no source" % (code, name))
        out.append(VendorEntry(code=code, tool=name, key=CODE_META[code]["key"],
                               vendor=CODE_META[code]["vendor"], exact=exact,
                               suffixes=sufs, exclude=ent.get("exclude") or [],
                               annotate=ent.get("annotate") or {}, sources=srcs))
    return out


def load_vendor_file(path: str = DEFAULT_VENDOR_FILE):
    """Load the data file. Returns (entries, status).

    Thirteen codes depend on this file, so a missing file or a missing YAML
    library is reported loudly on stderr and in the report's vendor_data
    block. It is never a silent no-op.
    """
    status = {"path": path, "loaded": False, "codes": [], "error": ""}
    if not path or not os.path.exists(path):
        status["error"] = "data file not found"
    else:
        try:
            import yaml
        except ImportError:
            status["error"] = "pyyaml is not installed"
        else:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    entries = parse_vendor_data(yaml.safe_load(fh) or {})
                status["loaded"] = True
                status["codes"] = sorted(e.code for e in entries)
                return entries, status
            except (VendorDataError, yaml.YAMLError) as exc:
                status["error"] = str(exc)
    sys.stderr.write("%s: WARNING: vendor data not loaded (%s: %s) - codes %s are "
                     "inactive\n" % (MODULE, path, status["error"],
                                     ", ".join(sorted(DATA_CODES))))
    return [], status


# -- Nezha (RMM-023) --------------------------------------------------------
# Source, read from the projects' own code (nezhahq/agent, nezhahq/nezha,
# nezhahq/admin-frontend, Dec 2026). Gate G9: the wire shape below is from
# source; the real agent and dashboard were not run in this build.
#  - proto/nezha.proto: package "proto", service "NezhaService", so every call
#    is a gRPC request for /proto.NezhaService/<method>.
#  - agent model/auth.go: per-RPC credentials sent as metadata on every call,
#    under both spellings: client-secret, client-uuid, client_secret, client_uuid.
#  - agent cmd/agent/connection_config.go: tls=false dials with insecure
#    credentials, i.e. cleartext HTTP/2 with prior knowledge (h2c).
#  - admin-frontend install-commands.tsx writes NZ_TLS=${tls || false}, and the
#    dashboard's own tls setting is a Go bool defaulting to false: the
#    install command a dashboard hands out is cleartext unless its operator
#    turned TLS on. Dashboard model/config.go: listen_port defaults to 8008.
# With TLS on, the name is the operator's own and Go's ClientHello is any Go
# program's: nothing to match. The agent's IP lookups go to generic
# cdn-cgi/trace endpoints with a Chrome fingerprint: nothing to match either.
NZ_SERVICE_PREFIX = "/proto.NezhaService/"
NZ_METHODS = ("ReportSystemState", "ReportSystemInfo", "RequestTask", "IOStream",
              "ReportGeoIP", "ReportSystemInfo2")
NZ_INTERACTIVE = ("IOStream",)        # the web terminal and file sessions
NZ_SECRET_HEADERS = ("client-secret", "client_secret")
NZ_DEFAULT_PORT = 8008

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_FLOW_CAP = 1024          # h2c connections followed at once, LRU
H2_BLOCK_CAP = 16384        # one header block, CONTINUATIONs included
H2_PENDING_CAP = 65536      # bytes held for an incomplete frame header or block
HPACK_TABLE_CAP = 65536     # largest dynamic table size update accepted

# RFC 7541 Appendix B: the HPACK Huffman code, as (code, bit length) for
# symbols 0..255 and EOS (256). Pinned in the self-test against the RFC's own
# Appendix C examples, which do not come from the library this was read from.
HPACK_HUFFMAN = (
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
    (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
    (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
    (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
    (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10),
    (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8),
    (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5),
    (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6),
    (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13),
    (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7),
    (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7),
    (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7),
    (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14),
    (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6),
    (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6),
    (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7), (0x2c, 6),
    (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11),
    (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22),
    (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22),
    (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24),
    (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22),
    (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22),
    (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22),
    (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23),
    (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20),
    (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22),
    (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20),
    (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27),
    (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27),
    (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20),
    (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21),
    (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25),
    (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27),
    (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28),
    (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27),
    (0x3ffffee, 26), (0x3fffffff, 30),
)

# RFC 7541 Appendix A: the static table, index 1..61.
HPACK_STATIC = (
    (b':authority', b''),
    (b':method', b'GET'),
    (b':method', b'POST'),
    (b':path', b'/'),
    (b':path', b'/index.html'),
    (b':scheme', b'http'),
    (b':scheme', b'https'),
    (b':status', b'200'),
    (b':status', b'204'),
    (b':status', b'206'),
    (b':status', b'304'),
    (b':status', b'400'),
    (b':status', b'404'),
    (b':status', b'500'),
    (b'accept-charset', b''),
    (b'accept-encoding', b'gzip, deflate'),
    (b'accept-language', b''),
    (b'accept-ranges', b''),
    (b'accept', b''),
    (b'access-control-allow-origin', b''),
    (b'age', b''),
    (b'allow', b''),
    (b'authorization', b''),
    (b'cache-control', b''),
    (b'content-disposition', b''),
    (b'content-encoding', b''),
    (b'content-language', b''),
    (b'content-length', b''),
    (b'content-location', b''),
    (b'content-range', b''),
    (b'content-type', b''),
    (b'cookie', b''),
    (b'date', b''),
    (b'etag', b''),
    (b'expect', b''),
    (b'expires', b''),
    (b'from', b''),
    (b'host', b''),
    (b'if-match', b''),
    (b'if-modified-since', b''),
    (b'if-none-match', b''),
    (b'if-range', b''),
    (b'if-unmodified-since', b''),
    (b'last-modified', b''),
    (b'link', b''),
    (b'location', b''),
    (b'max-forwards', b''),
    (b'proxy-authenticate', b''),
    (b'proxy-authorization', b''),
    (b'range', b''),
    (b'referer', b''),
    (b'refresh', b''),
    (b'retry-after', b''),
    (b'server', b''),
    (b'set-cookie', b''),
    (b'strict-transport-security', b''),
    (b'transfer-encoding', b''),
    (b'user-agent', b''),
    (b'vary', b''),
    (b'via', b''),
    (b'www-authenticate', b''),
)

_HUFF_DECODE = {(length, code): sym for sym, (code, length) in enumerate(HPACK_HUFFMAN)}


def hpack_huffman_decode(data: bytes) -> bytes:
    """RFC 7541 5.2. EOS inside the string, padding longer than 7 bits, or
    padding that is not all ones are decoding errors (raise ValueError)."""
    out = bytearray()
    code = length = 0
    for byte in data:
        for shift in range(7, -1, -1):
            code = (code << 1) | ((byte >> shift) & 1)
            length += 1
            sym = _HUFF_DECODE.get((length, code))
            if sym is not None:
                if sym == 256:
                    raise ValueError("hpack: EOS in a Huffman string")
                out.append(sym)
                code = length = 0
            elif length > 30:
                raise ValueError("hpack: no Huffman code")
    if length > 7 or code != (1 << length) - 1:
        raise ValueError("hpack: bad Huffman padding")
    return bytes(out)


def hpack_huffman_encode(data: bytes) -> bytes:
    acc = nbits = 0
    out = bytearray()
    for b in data:
        code, length = HPACK_HUFFMAN[b]
        acc = (acc << length) | code
        nbits += length
        while nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xFF)
        acc &= (1 << nbits) - 1
    if nbits:
        out.append(((acc << (8 - nbits)) | ((1 << (8 - nbits)) - 1)) & 0xFF)
    return bytes(out)


def _hpack_int(data: bytes, pos: int, prefix: int):
    if pos >= len(data):
        raise ValueError("hpack: truncated integer")
    mask = (1 << prefix) - 1
    value = data[pos] & mask
    pos += 1
    if value < mask:
        return value, pos
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("hpack: truncated integer")
        b = data[pos]
        pos += 1
        value += (b & 0x7F) << shift
        shift += 7
        if value > (1 << 28):
            raise ValueError("hpack: integer overflow")
        if not b & 0x80:
            return value, pos


def _hpack_string(data: bytes, pos: int):
    if pos >= len(data):
        raise ValueError("hpack: truncated string")
    huff = data[pos] & 0x80
    n, pos = _hpack_int(data, pos, 7)
    if pos + n > len(data):
        raise ValueError("hpack: string past the block")
    raw = data[pos:pos + n]
    return (hpack_huffman_decode(raw) if huff else bytes(raw)), pos + n


class HpackDecoder:
    """RFC 7541 decoder for one direction of one connection.

    Holds the dynamic table, so blocks must be fed in order. Any error raises
    ValueError and the caller stops following the connection: from that point
    the table can no longer be trusted."""

    def __init__(self, max_size=4096):
        self.table = deque()           # newest first: (name, value)
        self.size = 0
        self.max_size = max_size

    def _evict(self):
        while self.size > self.max_size and self.table:
            n, v = self.table.pop()
            self.size -= len(n) + len(v) + 32

    def _add(self, name, value):
        self.table.appendleft((name, value))
        self.size += len(name) + len(value) + 32
        self._evict()

    def _get(self, index):
        if index == 0:
            raise ValueError("hpack: index 0")
        if index <= len(HPACK_STATIC):
            return HPACK_STATIC[index - 1]
        i = index - len(HPACK_STATIC) - 1
        if i >= len(self.table):
            raise ValueError("hpack: index %d past the table" % index)
        return self.table[i]

    def decode(self, block: bytes):
        headers = []
        pos = 0
        while pos < len(block):
            b = block[pos]
            if b & 0x80:                                   # indexed field
                idx, pos = _hpack_int(block, pos, 7)
                headers.append(self._get(idx))
                continue
            if b & 0xE0 == 0x20:                           # table size update
                size, pos = _hpack_int(block, pos, 5)
                if headers:
                    raise ValueError("hpack: size update after a field")
                if size > HPACK_TABLE_CAP:
                    raise ValueError("hpack: table size %d" % size)
                self.max_size = size
                self._evict()
                continue
            if b & 0xC0 == 0x40:                           # incremental indexing
                idx, pos = _hpack_int(block, pos, 6)
                add = True
            else:                                          # without / never indexed
                idx, pos = _hpack_int(block, pos, 4)
                add = False
            if idx:
                name = self._get(idx)[0]
            else:
                name, pos = _hpack_string(block, pos)
            value, pos = _hpack_string(block, pos)
            headers.append((name, value))
            if add:
                self._add(name, value)
        return headers


class HpackEncoder:
    """Fixture encoder only: every representation, so the decoder meets each."""

    def __init__(self, max_size=4096):
        self.table = deque()
        self.size = 0
        self.max_size = max_size

    def _add(self, name, value):
        # the same RFC 7541 4.4 accounting a decoder keeps, or the two tables
        # drift apart once the first entry would be evicted
        self.table.appendleft((name, value))
        self.size += len(name) + len(value) + 32
        while self.size > self.max_size and self.table:
            n, v = self.table.pop()
            self.size -= len(n) + len(v) + 32

    @staticmethod
    def _int(value, prefix, first):
        mask = (1 << prefix) - 1
        if value < mask:
            return bytes([first | value])
        out = bytearray([first | mask])
        value -= mask
        while value >= 0x80:
            out.append((value & 0x7F) | 0x80)
            value >>= 7
        out.append(value)
        return bytes(out)

    def _str(self, s, huff):
        if huff:
            enc = hpack_huffman_encode(s)
            return self._int(len(enc), 7, 0x80) + enc
        return self._int(len(s), 7, 0) + s

    def _find(self, name, value):
        full = nameonly = None
        entries = list(HPACK_STATIC) + list(self.table)
        for i, (n, v) in enumerate(entries, 1):
            if n == name:
                if v == value:
                    return i, i
                if nameonly is None:
                    nameonly = i
        return full, nameonly

    def encode(self, headers, huff=True, mode="index", size_update=None):
        """mode: index (incremental), plain (without indexing), never."""
        out = bytearray()
        if size_update is not None:
            out += self._int(size_update, 5, 0x20)
            self.max_size = size_update
            while self.size > self.max_size and self.table:
                n, v = self.table.pop()
                self.size -= len(n) + len(v) + 32
        for name, value in headers:
            name, value = _b(name), _b(value)
            full, nameonly = self._find(name, value)
            if full:
                out += self._int(full, 7, 0x80)
                continue
            if mode == "index":
                out += self._int(nameonly or 0, 6, 0x40)
            else:
                out += self._int(nameonly or 0, 4, 0x10 if mode == "never" else 0x00)
            if not nameonly:
                out += self._str(name, huff)
            out += self._str(value, huff)
            if mode == "index":
                self._add(name, value)
        return bytes(out)


def _b(x):
    return x if isinstance(x, bytes) else str(x).encode("latin-1")


class H2ClientStream:
    """Follows the client-to-server bytes of one h2c connection after the preface.

    Frame headers are parsed; HEADERS and CONTINUATION payloads are kept to
    assemble one header block; every other frame's payload is skipped as it
    arrives, never buffered, so a connection streaming megabytes of DATA costs
    nothing. Returns each completed, decoded header list. Any error marks the
    connection broken and it is followed no further."""

    def __init__(self, preface_left=b""):
        self.preface_left = preface_left   # rest of a preface split across segments
        self.pending = b""
        self.skip = 0
        self.block = None          # (stream id, bytes) while CONTINUATIONs are owed
        self.hpack = HpackDecoder()
        self.broken = False

    def feed(self, data: bytes):
        out = []
        if self.broken:
            return out
        try:
            self._feed(data, out)
        except ValueError:
            self.broken = True
        return out

    def _feed(self, data, out):
        if self.preface_left:
            n = min(len(self.preface_left), len(data))
            if data[:n] != self.preface_left[:n]:
                raise ValueError("h2: preface")
            self.preface_left = self.preface_left[n:]
            data = data[n:]
        if self.skip:
            n = min(self.skip, len(data))
            self.skip -= n
            data = data[n:]
        buf = self.pending + data
        pos = 0
        while len(buf) - pos >= 9:
            length = int.from_bytes(buf[pos:pos + 3], "big")
            ftype, flags = buf[pos + 3], buf[pos + 4]
            sid = int.from_bytes(buf[pos + 5:pos + 9], "big") & 0x7FFFFFFF
            if self.block is not None and ftype != 9:
                raise ValueError("h2: frame inside a header block")
            if ftype not in (1, 9):
                avail = len(buf) - pos - 9
                if avail >= length:
                    pos += 9 + length
                    continue
                self.skip = length - avail
                pos = len(buf)
                break
            if length > H2_BLOCK_CAP:
                raise ValueError("h2: header frame of %d bytes" % length)
            if len(buf) - pos - 9 < length:
                break
            payload = buf[pos + 9:pos + 9 + length]
            pos += 9 + length
            if ftype == 1:
                if sid == 0:
                    raise ValueError("h2: HEADERS on stream 0")
                start, end = 0, len(payload)
                if flags & 0x08:                    # PADDED
                    if not payload:
                        raise ValueError("h2: padding")
                    start, end = 1, len(payload) - payload[0]
                if flags & 0x20:                    # PRIORITY
                    start += 5
                if start > end:
                    raise ValueError("h2: padding past the frame")
                self.block = (sid, payload[start:end])
            else:
                if self.block is None or self.block[0] != sid:
                    raise ValueError("h2: stray CONTINUATION")
                self.block = (sid, self.block[1] + payload)
                if len(self.block[1]) > H2_BLOCK_CAP:
                    raise ValueError("h2: header block too large")
            if flags & 0x04:                        # END_HEADERS
                out.append(self.hpack.decode(self.block[1]))
                self.block = None
        self.pending = buf[pos:]
        if len(self.pending) > H2_PENDING_CAP:
            raise ValueError("h2: pending bytes")


def h2_frame(ftype, flags, sid, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + \
        (sid & 0x7FFFFFFF).to_bytes(4, "big") + payload


def mk_nezha_client(methods=("ReportSystemState",), authority="nz.example.net:8008",
                    secret="s3cr3t-fixture", uuid="0b5e7c7a-0000-4000-8000-000000000001",
                    huff=True, mode="index", grpc=True):
    """Client bytes of a gRPC-over-h2c Nezha agent connection: preface, SETTINGS,
    then one HEADERS per call on streams 1, 3, 5... and a short DATA frame each."""
    enc = HpackEncoder()
    out = bytearray(H2_PREFACE)
    out += h2_frame(4, 0, 0, b"\x00\x02\x00\x00\x00\x00\x00\x04\x00\x40\x00\x00")
    sid = 1
    for m in methods:
        hdrs = [(":method", "POST"), (":scheme", "http"),
                (":path", m if m.startswith("/") else NZ_SERVICE_PREFIX + m),
                (":authority", authority)]
        if grpc:
            hdrs += [("content-type", "application/grpc"), ("user-agent", "grpc-go/1.79.0"),
                     ("te", "trailers")]
        if secret:
            hdrs += [("client-secret", secret), ("client-uuid", uuid),
                     ("client_secret", secret), ("client_uuid", uuid)]
        out += h2_frame(1, 0x04, sid, enc.encode(hdrs, huff=huff, mode=mode))
        out += h2_frame(0, 0, sid, b"\x00\x00\x00\x00\x02\x08\x01")
        sid += 2
    return bytes(out)


# -- ManageEngine agent server (RMM-024) --------------------------------------
# Preflight Dec 23 2026. Attackers install the genuine signed Endpoint Central
# agent and enroll it to a server they run (Acronis Dec 2026: ~50 self-hosted
# Endpoint Central 11 servers; Kaspersky June 2026; Unit 42 / XiSe Dec 2026).
#  - Class A, certificate: a self-hosted server's default leaf certificate has
#    subject CN "ManageEngine" and issuer CN "ManageEngineCA" (abuse.ch SSLBL,
#    five certificates on malicious servers Jul-Sep 2026, all TLS 1.2; AttackerKB
#    2022 capture on 8383). Names are matched, never a fingerprint: every server
#    has its own certificate. Read from TLS 1.2 only; TLS 1.3 encrypts it.
#  - Class A, cleartext HTTP: the agent's request path reported by an analyst
#    (ValleyRAT write-up). Cleartext use not confirmed (gate G10).
#  - Class B: the vendor's own pattern for agent hosts,
#    (endpointcentral-agent)(p)?[0-9]{1,2}\.manageengine\.com - the vendor page
#    read Dec 22 2026 lists no .eu or other regional form, so none is armed.
# Default agent ports, vendor documents: HTTPS 8383 and HTTP 8020 on-premises,
# HTTPS 8041 and HTTP 8040 for the MSP edition.
ME_ISSUER_CN = "ManageEngineCA"
ME_SUBJECT_CN = "ManageEngine"
ME_TLS_PORTS = (8383, 8041)
ME_HTTP_PORTS = (8020, 8040)
ME_HTTP_PATH_RE = re.compile(r"^/client-data/[0-9]+/server-certificates/SecureCommDetailsV2\.json$")
ME_CLOUD_RE = re.compile(r"^endpointcentral-agentp?[0-9]{1,2}\.manageengine\.com$")
TLS_FLOW_CAP = 4096          # ClientHello names and ServerHello flows remembered, LRU

_OID_CN = b"\x55\x04\x03"
_DER_STRINGS = {0x0c: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1",
                0x1e: "utf-16-be", 0x1c: "utf-32-be"}


def _der(buf, i, need_whole=True):
    """One DER TLV at i: (tag, value start, value end). An element whose value
    runs past the buffer raises ValueError unless need_whole is False, which only
    the outer Certificate and tbsCertificate SEQUENCEs use: the names sit early,
    and a packet can end inside the certificate after them."""
    if i + 2 > len(buf):
        raise ValueError("der: truncated header")
    tag, first = buf[i], buf[i + 1]
    j = i + 2
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or j + n > len(buf):
            raise ValueError("der: length")
        length = int.from_bytes(buf[j:j + n], "big")
        j += n
    else:
        length = first
    end = j + length
    if need_whole and end > len(buf):
        raise ValueError("der: element past the buffer")
    return tag, j, end


def der_name_cns(buf, start, end):
    """Every CN value in an X.501 Name's RDNSequence, in order."""
    cns = []
    i = start
    while i < end:
        tag, s, e = _der(buf, i)
        if tag != 0x31 or e > end:
            raise ValueError("der: RDN")
        k = s
        while k < e:
            tg, s2, e2 = _der(buf, k)
            if tg != 0x30 or e2 > e:
                raise ValueError("der: attribute")
            ot, os_, oe = _der(buf, s2)
            if ot != 0x06 or oe > e2:
                raise ValueError("der: attribute type")
            if buf[os_:oe] == _OID_CN:
                vt, vs, ve = _der(buf, oe)
                if ve > e2 or vt not in _DER_STRINGS:
                    raise ValueError("der: CN value")
                cns.append(bytes(buf[vs:ve]).decode(_DER_STRINGS[vt], "replace"))
            k = e2
        i = e
    return cns


def x509_issuer_subject_cns(der):
    """(issuer CNs, subject CNs) of one DER certificate, possibly cut short
    after the subject. Raises ValueError on anything malformed."""
    tag, s, _e = _der(der, 0, need_whole=False)
    if tag != 0x30:
        raise ValueError("der: Certificate")
    tag, s, _e = _der(der, s, need_whole=False)
    if tag != 0x30:
        raise ValueError("der: tbsCertificate")
    i = s
    tag, _s, e = _der(der, i)
    if tag == 0xa0:                      # [0] version
        i = e
        tag, _s, e = _der(der, i)
    if tag != 0x02:                      # serialNumber
        raise ValueError("der: serial")
    i = e
    tag, _s, e = _der(der, i)            # signature AlgorithmIdentifier
    if tag != 0x30:
        raise ValueError("der: signature")
    i = e
    tag, s, e = _der(der, i)             # issuer
    if tag != 0x30:
        raise ValueError("der: issuer")
    issuer = der_name_cns(der, s, e)
    i = e
    tag, _s, e = _der(der, i)            # validity
    if tag != 0x30:
        raise ValueError("der: validity")
    i = e
    tag, s, e = _der(der, i)             # subject
    if tag != 0x30:
        raise ValueError("der: subject")
    return issuer, der_name_cns(der, s, e)


def tls_server_scan(payload: bytes):
    """Read one TCP payload as server-side TLS handshake records, this packet only.

    Returns (saw_server_hello, is_tls13, leaf_names) where leaf_names is
    (issuer CNs, subject CNs) of the FIRST certificate of a Certificate message
    that begins in this packet, or None. Only handshake records are read: the
    walk stops at the first record of another type, so a TLS 1.3 certificate,
    which travels in encrypted application_data records, is never read."""
    hs = bytearray()
    i = 0
    while i + 5 <= len(payload):
        rtype, major = payload[i], payload[i + 1]
        if rtype != 0x16 or major != 3:
            break
        rlen = int.from_bytes(payload[i + 3:i + 5], "big")
        hs += payload[i + 5:i + 5 + rlen]          # the last record may be cut short
        i += 5 + rlen
    saw_hello = tls13 = False
    names = None
    j = 0
    while j + 4 <= len(hs):
        mtype = hs[j]
        mlen = int.from_bytes(hs[j + 1:j + 4], "big")
        body = bytes(hs[j + 4:j + 4 + mlen])
        if mtype == 2:
            saw_hello = True
            tls13 = _server_hello_is_tls13(body)
        elif mtype == 11 and names is None:
            try:
                if len(body) >= 6:
                    clen = int.from_bytes(body[3:6], "big")
                    der = body[6:6 + clen]
                    if der:
                        names = x509_issuer_subject_cns(der)
            except ValueError:
                names = None
            break                                   # nothing after it is needed
        elif mtype not in (2, 11, 12, 13, 14, 22):
            break                                   # not a server flight
        j += 4 + mlen
    return saw_hello, tls13, names


def _server_hello_is_tls13(body):
    try:
        i = 2 + 32
        i += 1 + body[i]                       # session id
        i += 2 + 1                             # cipher suite, compression
        if i + 2 > len(body):
            return False
        ext_end = min(len(body), i + 2 + int.from_bytes(body[i:i + 2], "big"))
        i += 2
        while i + 4 <= ext_end:
            et = int.from_bytes(body[i:i + 2], "big")
            el = int.from_bytes(body[i + 2:i + 4], "big")
            if et == 0x002b and el == 2:
                return body[i + 4:i + 6] == b"\x03\x04"
            i += 4 + el
    except IndexError:
        pass
    return False


def is_client_hello(payload: bytes) -> bool:
    return len(payload) > 5 and payload[0] == 0x16 and payload[1] == 3 and payload[5] == 0x01


# fixtures --------------------------------------------------------------------

def _tlv(tag, value):
    n = len(value)
    if n < 0x80:
        head = bytes([tag, n])
    else:
        nb = (n.bit_length() + 7) // 8
        head = bytes([tag, 0x80 | nb]) + n.to_bytes(nb, "big")
    return head + value


def mk_der_name(cn=None, org=None, tag=0x0c):
    rdns = b""
    if org:
        rdns += _tlv(0x31, _tlv(0x30, _tlv(0x06, b"\x55\x04\x0a") + _tlv(0x0c, org.encode())))
    if cn is not None:
        val = cn.encode("utf-16-be") if tag == 0x1e else cn.encode("utf-8")
        rdns += _tlv(0x31, _tlv(0x30, _tlv(0x06, _OID_CN) + _tlv(tag, val)))
    return _tlv(0x30, rdns)


def mk_der_cert(subject_cn, issuer_cn, key_bytes=270, org="Zoho Corporation", tag=0x0c):
    """A structurally complete certificate (the signature is filler, never checked)."""
    alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x05\x00")
    tbs = (_tlv(0xa0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01\x23\x45\x67\x89") + alg
           + mk_der_name(issuer_cn, org, tag)
           + _tlv(0x30, _tlv(0x17, b"260701000000Z") + _tlv(0x17, b"360701000000Z"))
           + mk_der_name(subject_cn, org, tag)
           + _tlv(0x30, alg + _tlv(0x03, b"\x00" + b"\x5a" * key_bytes)))
    return _tlv(0x30, _tlv(0x30, tbs) + alg + _tlv(0x03, b"\x00" + b"\xa5" * 256))


def _hs(mtype, body):
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def _rec(rtype, body, ver=b"\x03\x03"):
    return bytes([rtype]) + ver + len(body).to_bytes(2, "big") + body


def mk_server_hello(tls13=False):
    ext = b"\x00\x2b\x00\x02\x03\x04" if tls13 else b"\xff\x01\x00\x01\x00"
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + (b"\x13\x01" if tls13 else b"\xc0\x2f") + b"\x00" \
        + len(ext).to_bytes(2, "big") + ext
    return _hs(2, body)


def mk_certificate_msg(*ders):
    lst = b"".join(len(d).to_bytes(3, "big") + d for d in ders)
    return _hs(11, len(lst).to_bytes(3, "big") + lst)


def mk_me_server_flight(subject=ME_SUBJECT_CN, issuer=ME_ISSUER_CN, tls13=False, split=False,
                        leaf=None, chain=(), tag=0x0c):
    """Server-side bytes of a handshake carrying the given leaf: one packet, or
    two (ServerHello, then Certificate) with split=True. TLS 1.3 puts the very
    same certificate bytes in an application_data record, as a reader that
    walked past the handshake records would see them."""
    leaf = leaf if leaf is not None else mk_der_cert(subject, issuer, tag=tag)
    cert = mk_certificate_msg(leaf, *chain)
    if tls13:
        return [_rec(0x16, mk_server_hello(True)) + _rec(0x14, b"\x01") + _rec(0x17, cert)]
    done = _hs(14, b"")
    if split:
        return [_rec(0x16, mk_server_hello()), _rec(0x16, cert + done)]
    return [_rec(0x16, mk_server_hello() + cert + done)]


# ---------------------------------------------------------------------------
# Finding registry
# ---------------------------------------------------------------------------

FINDING_CODES = {
    "RMM-001": ("screenconnect_session", "ScreenConnect", ("A", "B")),
    "RMM-002": ("netsupport_session", "NetSupport Manager", ("A",)),
    "RMM-003": ("rustdesk_session", "RustDesk", ("A", "B")),
    "RMM-004": ("simplehelp_session", "SimpleHelp", ("A",)),
    "RMM-005": ("meshcentral_session", "MeshCentral", ("A",)),
    "RMM-006": ("teamviewer_session", "TeamViewer", ("B",)),
    "RMM-007": ("anydesk_session", "AnyDesk", ("B",)),
    "RMM-008": ("logmein_goto_session", "LogMeIn / GoTo Resolve", ("B",)),
    "RMM-009": ("atera_session", "Atera", ("B",)),
    # Every tool has its own code. These thirteen take their names from
    # rmm_vendors.yaml; the codes, tool names and keys are fixed here.
    "RMM-010": ("quickassist_session", "Microsoft Quick Assist", ("B",)),
    "RMM-011": ("ninjaone_session", "NinjaOne", ("B",)),
    "RMM-012": ("dattormm_session", "Datto RMM", ("B",)),
    "RMM-013": ("kaseyavsa_session", "Kaseya VSA", ("B",)),
    "RMM-014": ("pulseway_session", "Pulseway", ("B",)),
    "RMM-015": ("action1_session", "Action1", ("B",)),
    "RMM-016": ("nsight_session", "N-able N-sight", ("B",)),
    "RMM-017": ("pdqconnect_session", "PDQ Connect", ("B",)),
    "RMM-018": ("syncro_session", "Syncro", ("B",)),
    "RMM-019": ("splashtop_session", "Splashtop", ("B",)),
    "RMM-020": ("level_session", "Level", ("B",)),
    "RMM-021": ("itarian_session", "ITarian", ("B",)),
    "RMM-022": ("remotepc_session", "RemotePC", ("B",)),
    # Not a data-file tool: a structural rule on cleartext gRPC (h2c). Gate G9.
    "RMM-023": ("nezha_session", "Nezha", ("A",)),
    # Code, not a data-file entry: certificate names, an HTTP path and a
    # numbered-name pattern. Gate G10.
    "RMM-024": ("manageengine_session", "ManageEngine agent", ("A", "B")),
}

# RMM-099 (listed_rmm_session) carried every data-file tool on one shared code.
# Retired and reserved: never emitted, never reused. Two defects died with it,
# both reproduced before the change: two different listed tools on one host
# collapsed into ONE finding carrying whichever name came last, and an
# allowlist entry naming a listed tool suppressed nothing, because the
# allowlist was consulted under the shared code's name.
RETIRED_CODES = {
    "RMM-099": "listed_rmm_session - one shared code for every data-file tool; "
               "retired when each tool got its own code. Reserved, never reused.",
}
NEXT_FREE_CODE = "RMM-025"

DATA_CODES = frozenset("RMM-%03d" % n for n in range(10, 23))

# Allowlist key and vendor for every code.
CODE_META = {
    "RMM-001": {"key": "screenconnect", "vendor": "ConnectWise"},
    "RMM-002": {"key": "netsupport", "vendor": "NetSupport"},
    "RMM-003": {"key": "rustdesk", "vendor": "RustDesk"},
    "RMM-004": {"key": "simplehelp", "vendor": "SimpleHelp"},
    "RMM-005": {"key": "meshcentral", "vendor": "MeshCentral"},
    "RMM-006": {"key": "teamviewer", "vendor": "TeamViewer"},
    "RMM-007": {"key": "anydesk", "vendor": "AnyDesk"},
    "RMM-008": {"key": "logmein", "vendor": "GoTo"},
    "RMM-009": {"key": "atera", "vendor": "Atera"},
    "RMM-010": {"key": "quickassist", "vendor": "Microsoft"},
    "RMM-011": {"key": "ninjaone", "vendor": "NinjaOne"},
    "RMM-012": {"key": "dattormm", "vendor": "Kaseya"},
    "RMM-013": {"key": "kaseyavsa", "vendor": "Kaseya"},
    "RMM-014": {"key": "pulseway", "vendor": "Pulseway"},
    "RMM-015": {"key": "action1", "vendor": "Action1"},
    "RMM-016": {"key": "nsight", "vendor": "N-able"},
    "RMM-017": {"key": "pdqconnect", "vendor": "PDQ"},
    "RMM-018": {"key": "syncro", "vendor": "Syncro"},
    "RMM-019": {"key": "splashtop", "vendor": "Splashtop"},
    "RMM-020": {"key": "level", "vendor": "Level"},
    "RMM-021": {"key": "itarian", "vendor": "ITarian"},
    "RMM-022": {"key": "remotepc", "vendor": "IDrive"},
    "RMM-023": {"key": "nezha", "vendor": "nezhahq (open source)"},
    "RMM-024": {"key": "manageengine", "vendor": "Zoho (ManageEngine)"},
}

# RMM-004 ships disabled. Gate G3 could not be established in this sandbox and
# the preflight's instruction for that outcome is to drop the rule rather than
# ship a guess. The scoped negative is in GATE_NOTES below.
DISABLED_CODES = {"RMM-004"}

GATE_NOTES = {
    "G1": "RMM-001 relay preamble: anchored on the magic, the 4..18 zero run, the "
          "length byte at 24, an LDH host of that length and the 8 byte trailer - the "
          "fields two independent published analyses agree on. Bytes 19..23 and the "
          "observed 333 byte total are NOT anchored. Not measured here: no "
          "operator-controlled ScreenConnect deployment was available and the vendor "
          "is unreachable from this sandbox, so the frame's stability across builds "
          "is unverified. The 443 question is corroborated but not measured: multiple "
          "published analyses state the relay runs its own RSA+AES handshake over raw "
          "TCP on 443 rather than TLS, which is consistent with the preamble being "
          "unwrapped there.",
    "G2": "RMM-001 installer download: path and query keys pinned from observed URLs "
          "(/Bin/ScreenConnect.ClientSetup.exe with e, y, h, p, k, c). Matching is on "
          "the file name plus parsed query keys. h= is optional because cloud-instance "
          "installers carry no h=; those are caught by the class B cloud name leg.",
    "G3": "RMM-004 SimpleHelp: FAILED, rule dropped. Scope of the negative, exactly "
          "what was checked: (1) no Wireshark dissector for simplehelp in tshark 4.2.2 "
          "(tshark -G protocols); (2) simple-help.com is refused by this sandbox's "
          "egress proxy (curl: CONNECT tunnel failed, response 403), so neither the "
          "server tarball nor a client could be obtained - the community Docker image "
          "fetches from the same refused host; (3) no public capture, Zeek analyser or "
          "IDS rule describing the client/agent request grammar was found - the "
          "published SimpleHelp signatures are all CVE-2024-57727 path traversal, "
          "which is an exploit pattern and not a session marker; (4) the vendor's own "
          "security guide notes scanners mistake the server for Tomcat or IIS, so no "
          "distinctive Server banner is documented either. This establishes 'not "
          "available in this sandbox and not published in any source found'. It does "
          "NOT establish that no marker exists. Reopener: one capture of a SimpleHelp "
          "session, from a trial server or from the operator's own network.",
    "G4": "RMM-008 LogMeIn / GoTo: PASSED as a data-file entry. Remote-access-specific "
          "names pinned from vendor allowlisting documentation. The shared corporate "
          "and conferencing estate (goto.com, getgo.com, logmeininc.com, jive.com, "
          "join.me, gotomeeting.com) is deliberately excluded: those are shared with "
          "GoTo's meeting and voice products, so arming them would report remote "
          "access when somebody joined a meeting, and VoIP is a standing hard-out.",
    "G5": "RMM-005 TLS leg: no TLS leg ships. See the gate run for what the installed "
          "MeshCentral server actually generates. The cleartext legs (/agent.ashx "
          "WebSocket upgrade, /meshagents download) ship and are validated against "
          "the real server.",
    "G6": "RMM-010 idle silence: NOT MEASURED. It needs a Windows 11 host with Quick "
          "Assist installed and never opened, captured for hours; the build sandbox has "
          "no Windows. Documentary support only: Microsoft's Quick Assist page says the "
          "app contacts the Remote Assistance Service when the helper selects 'Help "
          "someone' and when the sharer enters a code - on user action - and does not "
          "say whether other background connections occur. RMM-010 ships with this gate "
          "open. If a G6 capture shows either name at idle, the preflight's instruction "
          "applies: narrow to the silent name, or drop RMM-010 if both appear.",
    "G7": "RMM-010 session_active: NOT SHIPPED. Unmeasured for the same reason as G6, "
          "and an unmeasured gate cannot pass. It would also rest on "
          "relay.support.services.microsoft.com, which Microsoft's own page does not "
          "name - the page says screen sharing connects to an 'RDP Relay service' after "
          "the sharer confirms, which is consistent with a session-only relay, but the "
          "host comes from community answers on Microsoft Q&A.",
    "G8": "RMM-011..RMM-016 names: PASSED for Datto RMM, Kaseya VSA, Pulseway, Action1 "
          "and N-sight from each vendor's own published allowlist documentation. "
          "NinjaOne ships on published research only - no NinjaOne-published allowlist "
          "was found; its names come from a Cisco TAC note derived from packet captures "
          "and HAR files of the NinjaOne remote app. Level, ITarian and RemotePC were "
          "listed as ready re-codes, but all three were marked unpinned in the shipped "
          "data file and had never armed, so G8 was applied to them too, from their "
          "vendors' documents. ITarian's old entry named itarian.com, which carries the "
          "website, not the agent.",
    "G9": "RMM-023 Nezha wire shape: FROM SOURCE, NOT CAPTURED. The service path, the "
          "credential header names and the cleartext default are read from the "
          "projects' own code (nezha.proto, agent model/auth.go and "
          "connection_config.go, admin-frontend install-commands.tsx). The official "
          "release binaries were downloaded, but running them in the sealed lab was "
          "refused by this build environment's permission check, so no capture of a "
          "real agent exists. Which HPACK representations Go's encoder picks is "
          "therefore not measured; the decoder handles every RFC 7541 representation, "
          "each tested, and is checked against python-hyper's hpack and h2 and tshark's "
          "HTTP/2 dissector. Reopener: one capture of a real agent's first connection "
          "and an IOStream session.",
    "G10": "RMM-024 ManageEngine agent traffic: FROM PUBLISHED REPORTS, NOT CAPTURED. "
           "The certificate names come from abuse.ch's SSL blacklist (five certificates "
           "on malicious servers, Jul-Sep 2026, all TLS 1.2) and a 2022 capture on 8383; "
           "the HTTP path from one analyst write-up whose cleartext use is unconfirmed; "
           "the cloud names from the vendor's agent domain page. No genuine Endpoint "
           "Central server or agent was run. Closes with one capture of a real agent's "
           "first connection: the TLS version a current build negotiates, the packet "
           "layout, and whether port 8020 carries agent requests in cleartext.",
}


@dataclass
class Finding:
    code: str
    tool: str
    session_class: str
    host: str
    server_name: str = ""
    server_addr: str = ""
    port: int = 0
    marker: str = ""
    annotations: list = field(default_factory=list)
    severity: str = HIGH
    sessions: int = 1
    first_seen: float = 0.0
    last_seen: float = 0.0
    window_closed: bool = False

    def reads(self) -> str:
        if self.session_class == "A":
            server = self.server_name or self.server_addr or "unknown server"
            if self.server_name and self.server_addr and self.server_name != self.server_addr:
                server = "%s (%s)" % (self.server_name, self.server_addr)
            return "%s session to %s on %s" % (self.tool, server, self.host)
        return ("%s in use on %s; session owner not visible on the wire"
                % (self.tool, self.host))

    def to_dict(self):
        return {
            "module": MODULE, "version": VERSION, "code": self.code,
            "name": FINDING_CODES.get(self.code, ("", "", ()))[0],
            "tool": self.tool, "vendor": CODE_META.get(self.code, {}).get("vendor", ""),
            "allowlist_key": CODE_META.get(self.code, {}).get("key", ""),
            "session_class": self.session_class,
            "severity": self.severity, "host": self.host,
            "server_name": self.server_name, "server_addr": self.server_addr,
            "port": self.port, "marker": self.marker,
            "annotations": sorted(self.annotations), "sessions": self.sessions,
            "first_seen": round(self.first_seen, 3), "last_seen": round(self.last_seen, 3),
            "window": "closed" if self.window_closed else "open",
            "reads": self.reads(),
        }


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------


class RmmWatch:

    def __init__(self, allowlist: Allowlist | None = None, vendor_entries=None,
                 rustdesk_offport: bool = False, start_time: float | None = None,
                 ddns_suffixes=DDNS_SUFFIXES):
        self.allow = allowlist or Allowlist()
        if vendor_entries is None:
            # zero config: the shipped data file loads unless told otherwise
            vendor_entries, self.vendor_status = load_vendor_file(DEFAULT_VENDOR_FILE)
        else:
            self.vendor_status = {"path": "(supplied)", "loaded": True,
                                  "codes": sorted(e.code for e in vendor_entries),
                                  "error": ""}
        self.vendors = list(vendor_entries)
        self.rustdesk_offport = bool(rustdesk_offport)
        self.dns = DnsCache()
        self.start_time = start_time
        self.ddns = tuple(ddns_suffixes or ())
        self.findings = RmmLedger()                  # open 24 h windows
        self.suppressed: "OrderedDict[tuple, dict]" = OrderedDict()
        self.errors = {}                             # site -> frames skipped
        # Every per-run table is bounded; a capture that runs for weeks must not
        # grow without limit. The first version grew ~2 MB an hour on a modest
        # office load and would have exhausted a Pi Zero 2W in days.
        self.host_tools = OrderedDict()   # host -> {code: last ts}, LRU-capped
        # Called once per NEW finding, the moment it is raised. Live capture
        # uses it to stream; a dedup update on an open finding does not call it.
        self.on_new_finding = None
        self._flow_seen = OrderedDict()   # addr -> last ts, LRU-capped
        self._flow_first = OrderedDict()  # flow 5-tuple -> True, LRU-capped
        self._h2 = OrderedDict()          # h2c client flow -> H2ClientStream, LRU-capped
        self._tls_sni = OrderedDict()     # client flow -> ClientHello SNI ("" if none)
        self._tls_srv = OrderedDict()     # server flow -> TLS 1.3?, once a ServerHello is seen

    # -- emission ----------------------------------------------------------

    def _annotate_common(self, code, session_class, host, server_name, server_addr,
                         port, now, anns):
        if session_class == "A":
            if server_name and not is_ip_literal(server_name):
                hit = match_any_suffix(server_name, self.ddns)
                if hit:
                    anns.add("dyndns_server")
            if not server_name or is_ip_literal(server_name or ""):
                anns.add("bare_ip_server")
        if self.start_time is not None and now - self.start_time > FIRST_SEEN_WINDOW:
            prior = self.host_tools.get(host, {})
            if code not in prior:
                anns.add("first_seen_in_window")
        prior = self.host_tools.get(host)
        if prior is None:
            prior = {}
        lru_put(self.host_tools, host, prior, LEDGER_CAP)
        # LAST seen, not first: a tool seen at t0 and again at t0+23h is still
        # "within 24 h" of a second tool arriving at t0+25h. Keying on first
        # sighting dropped exactly that staging case.
        others = [c for c, ts in prior.items() if c != code and now - ts <= MULTI_RMM_WINDOW]
        prior[code] = now
        if others:
            anns.add("multi_rmm_host")
            for c in others:
                for _k, f in self.findings.items():
                    if f.code == c and f.host == host:
                        f.annotations = sorted(set(f.annotations) | {"multi_rmm_host"})
        return anns

    @staticmethod
    def _key_for(code, session_class, host, server_name, server_addr):
        """Dedup key. Keyed by CODE, never by display name: the shared RMM-099
        code keyed by its one display name is how two different tools on one
        host used to collapse into a single finding."""
        if session_class == "A":
            server = norm_name(server_name) if server_name else canon_addr(server_addr or "")
            return (code, "A", canon_addr(host), server)
        return (code, "B", canon_addr(host))

    def emit(self, code, session_class, host, marker, now,
             server_name=None, server_addr=None, port=0, annotations=None):
        if code in DISABLED_CODES or code in RETIRED_CODES:
            return None
        name, tool, classes = FINDING_CODES[code]
        if session_class not in classes:
            return None
        host = canon_addr(host)
        server_name = norm_name(server_name) if server_name else ""
        server_addr = canon_addr(server_addr) if server_addr else ""
        anns = set(annotations or ())
        anns = self._annotate_common(code, session_class, host, server_name,
                                     server_addr, port, now, anns)

        why = self.allow.suppresses(code, session_class, host, server_name, server_addr)
        if why:
            skey = (code, host, server_name or server_addr, why)
            rec = self.suppressed.get(skey)
            if rec is None:
                rec = {"code": code, "tool": tool, "host": host,
                       "server": server_name or server_addr, "reason": why,
                       "marker": marker, "count": 0, "first_seen": round(now, 3),
                       "last_seen": round(now, 3)}
            lru_put(self.suppressed, skey, rec, SUPPRESSED_CAP)
            rec["count"] += 1
            rec["last_seen"] = round(now, 3)
            return None

        key = self._key_for(code, session_class, host, server_name, server_addr)
        existing = self.findings.current(key, now)
        if existing is not None:
            existing.sessions += 1
            existing.last_seen = max(existing.last_seen, now)
            existing.annotations = sorted(set(existing.annotations) | anns)
            if marker and marker not in existing.marker:
                existing.marker = existing.marker + "+" + marker
            if not existing.server_addr and server_addr:
                existing.server_addr = server_addr
            if not existing.server_name and server_name:
                existing.server_name = server_name
            return existing
        f = Finding(code=code, tool=tool, session_class=session_class, host=host,
                    server_name=server_name, server_addr=server_addr, port=port,
                    marker=marker, annotations=sorted(anns), sessions=1,
                    first_seen=now, last_seen=now)
        self.findings.open(key, f)
        if self.on_new_finding is not None:
            self.on_new_finding(f)
        return f

    # -- vendor name legs (class B) ----------------------------------------

    def _vendor_table(self):
        tbl = [
            ("RMM-001", (SC_CLOUD_SUFFIX,)),
            ("RMM-003", (RD_VENDOR_SUFFIX,)),
            ("RMM-006", (TV_VENDOR_SUFFIX,)),
            ("RMM-007", (AD_VENDOR_SUFFIX,)),
            ("RMM-008", LMI_SUFFIXES),
            ("RMM-009", ATERA_SUFFIXES),
        ]
        return tbl

    def _tool_vendor_suffixes(self, code):
        for c, sufs in self._vendor_table():
            if c == code:
                return sufs
        return ()

    def on_name(self, name, host, now, source, addr=None, port=0):
        """A name sighting from a DNS query, a DNS answer or a TLS ClientHello."""
        name = norm_name(name)
        if not name:
            return
        if source == "tls_sni":
            tag = "connection_seen"
        else:
            seen = any(self._flow_seen.get(a, 0) and now - self._flow_seen[a] <= CONNECTION_SEEN_WINDOW
                       for a in self.dns.addrs_for_name(name, now, window=LEDGER_TTL))
            tag = "connection_seen" if seen else "dns_only"

        for code, sufs in self._vendor_table():
            hit = match_any_suffix(name, sufs)
            if not hit:
                continue
            anns = {tag}
            if code == "RMM-001" and SC_CLOUD_RELAY_RE.match(name):
                anns.add("cloud_trial_relay")
            if code == "RMM-007" and port in AD_PORTS_ANNOTATE:
                anns.add("nonstandard_port")
            self.emit(code, "B", host, "vendor name %s (%s)" % (name, source), now,
                      server_name=name, server_addr=addr, port=port, annotations=anns)

        # ManageEngine's numbered agent hosts: the vendor's own anchored pattern,
        # which neither an exact name nor a suffix can express
        if ME_CLOUD_RE.match(name):
            self.emit("RMM-024", "B", host, "vendor name %s (%s)" % (name, source), now,
                      server_name=name, server_addr=addr, port=port, annotations={tag})

        # NetSupport's geo beacon is a vendor lookup, not a session relay, so it
        # annotates an existing NetSupport finding and never opens one.
        if name_matches_suffix(name, NS_VENDOR_SUFFIX):
            for f in self.findings.values():
                if f.code == "RMM-002" and f.host == canon_addr(host):
                    f.annotations = sorted(set(f.annotations) | {"vendor_geo_beacon"})

        # data-file tools: each on its own code
        for ent in self.vendors:
            if not ent.match(name):
                continue
            anns = {tag}
            extra = ent.annotate.get(name)
            if extra:
                anns.add(extra)
            self.emit(ent.code, "B", host, "vendor name %s (%s)" % (name, source), now,
                      server_name=name, server_addr=addr, port=port, annotations=anns)

    def _on_dns(self, payload, src, dst, dport, ts):
        """One DNS message: each name is ONE sighting, however many times the
        message repeats it. A response used to count its question and its
        answer separately, so a single lookup read as three sessions."""
        q, a = parse_dns(payload)
        if dport == 53:
            for name in dict.fromkeys(q):
                self.on_name(name, src, ts, "dns_query")
            return
        first_addr, targets = {}, []
        for name, addr in a:
            if addr.startswith("cname:"):
                targets.append(addr.split(":", 1)[1])
            else:
                self.dns.add(name, addr, ts)
                first_addr.setdefault(name, addr)
        names = list(q) + [n for n, ad in a if not ad.startswith("cname:")] + targets
        for name in dict.fromkeys(names):
            self.on_name(name, dst, ts, "dns_answer", addr=first_addr.get(name))

    def _note_flow(self, ts, dst, host, port):
        """Record a flow to an address, and upgrade dns_only where it applies."""
        a = canon_addr(dst)
        lru_put(self._flow_seen, a, ts, LEDGER_CAP)
        names = self.dns.names_for_addr(a, ts, window=LEDGER_TTL)
        if not names:
            return
        for f in self.findings.values():
            if "dns_only" not in f.annotations:
                continue
            if f.host != canon_addr(host):
                continue
            if f.server_name and f.server_name in names:
                f.annotations = sorted((set(f.annotations) - {"dns_only"}) | {"connection_seen"})
                if not f.server_addr:
                    f.server_addr = a

    # -- per-tool rules ----------------------------------------------------

    def rule_screenconnect_preamble(self, ts, src, dst, dport, payload):
        host_named = sc_parse_preamble(payload)
        if not host_named:
            return
        anns = set()
        if SC_CLOUD_RELAY_RE.match(host_named):
            anns.add("cloud_trial_relay")
        if len(payload) == SC_PREAMBLE_OBSERVED_TOTAL:
            anns.add("preamble_333")
        if dport != SC_RELAY_DEFAULT_PORT:
            anns.add("nonstandard_port")
        vendor = match_any_suffix(host_named, (SC_CLOUD_SUFFIX,))
        klass = "B" if vendor else "A"
        self.emit("RMM-001", klass, src, "relay preamble", ts,
                  server_name=host_named, server_addr=dst, port=dport, annotations=anns)

    def rule_screenconnect_installer(self, ts, src, dst, dport, msg):
        if not msg.is_request:
            return
        path, q = split_query(msg.target)
        low = path.lower()
        if not any(low.endswith(f) for f in SC_INSTALLER_FILES):
            return
        anns = set()
        if SC_INSTALLER_DIR_HINT in low:
            anns.add("vendor_bin_path")
        if "access" in [v.lower() for v in q.get("e", [])]:
            anns.add("unattended_access")
        if "guest" in [v.lower() for v in q.get("y", [])]:
            anns.add("guest_process_type")
        relay = None
        for v in q.get("h", []):
            cand = norm_name(v)
            if cand and (is_ip_literal(cand) or "." in cand):
                relay = cand
                break
        relay_port = 0
        for v in q.get("p", []):
            pv = ascii_uint(v)
            if pv is not None and 0 < pv < 65536:
                relay_port = pv
                break
        if relay_port and relay_port != SC_RELAY_DEFAULT_PORT:
            anns.add("nonstandard_port")
        host_hdr = norm_name(msg.headers.get("host", "").split(":")[0])
        server_name = relay or host_hdr
        if not server_name:
            return
        if relay:
            anns.add("installer_relay_param")
        anns.add("installer_download")
        vendor = match_any_suffix(server_name, (SC_CLOUD_SUFFIX,))
        klass = "B" if vendor else "A"
        self.emit("RMM-001", klass, src, "installer download", ts,
                  server_name=server_name, server_addr=dst,
                  port=relay_port or dport, annotations=anns)

    def rule_netsupport(self, ts, src, dst, dport, msg):
        if msg.is_request:
            ua = msg.headers.get("user-agent", "").lower()
            if not ua.startswith(NS_UA_PREFIX):
                return
            host_hdr = norm_name(msg.headers.get("host", "").split(":")[0])
            anns = {"cleartext_http"}
            body = msg.body[:4096]
            try:
                btxt = body.decode("iso-8859-1")
            except UnicodeDecodeError:
                btxt = ""
            # parsed, not substring matched; DATA= is never read or logged
            _p, bq = split_query("?" + btxt) if btxt else ("", {})
            cmds = [v.upper() for v in bq.get("cmd", [])]
            if "POLL" in cmds:
                anns.add("cmd_poll")
            if "ENCD" in cmds:
                anns.add("cmd_encd")
                anns.add("cmd_encd_cleartext")
            if msg.target.lower().endswith("/fakeurl.htm"):
                anns.add("fakeurl_path")
            server_name = host_hdr if host_hdr and not is_ip_literal(host_hdr) else ""
            self.emit("RMM-002", "A", src, "client user-agent", ts,
                      server_name=server_name, server_addr=dst, port=dport,
                      annotations=anns)
        else:
            srv = msg.headers.get("server", "").lower()
            if not srv.startswith(NS_SERVER_PREFIX):
                return
            self.emit("RMM-002", "A", dst, "gateway server header", ts,
                      server_addr=src, port=dport, annotations={"cleartext_http"})

    def rule_rustdesk_binary(self, ts, src, dst, sport, dport, payload, proto):
        armed = (dport in RD_DEFAULT_PORTS or sport in RD_DEFAULT_PORTS)
        if not armed and not self.rustdesk_offport:
            return
        if proto == "tcp":
            which = rd_decode_tcp_frame(payload)
            frame = "tcp framed rendezvous"
        else:
            which = rd_parse_rendezvous(payload)
            frame = "udp rendezvous"
        if which is None:
            return
        # Roles come from which side holds the RustDesk port, never from the
        # sender. KeyExchange is bidirectional: in the client's TCP mode the
        # SERVER speaks first, from 21116, with a plaintext KeyExchange that
        # decodes like any other. Crediting the sender made that one session
        # two findings, one of them naming the RustDesk server as the internal
        # host and the client as its server.
        if dport in RD_DEFAULT_PORTS:
            client, server, server_port = src, dst, dport
        elif sport in RD_DEFAULT_PORTS:
            client, server, server_port = dst, src, sport
        else:
            client, server, server_port = src, dst, dport     # off-port, opt in
        anns = {"oneof:" + which}
        if not armed:
            anns.add("offport_decode")
        if server_port not in RD_DEFAULT_PORTS:
            anns.add("nonstandard_port")
        names = self.dns.names_for_addr(server, ts, window=LEDGER_TTL)
        vendor_name = None
        for n in names:
            if name_matches_suffix(n, RD_VENDOR_SUFFIX):
                vendor_name = n
                break
        klass = "B" if vendor_name else "A"
        self.emit("RMM-003", klass, client, frame, ts,
                  server_name=vendor_name, server_addr=server, port=server_port,
                  annotations=anns)

    def rule_rustdesk_ws(self, ts, src, dst, dport, msg):
        if not msg.is_request:
            return
        path, _q = split_query(msg.target)
        if path.lower() not in RD_WS_PATHS:
            return
        if msg.headers.get("upgrade", "").lower() != "websocket":
            return
        host_hdr = norm_name(msg.headers.get("host", "").split(":")[0])
        anns = {"ws_transport", "path:" + path.lower()}
        vendor = match_any_suffix(host_hdr, (RD_VENDOR_SUFFIX,)) if host_hdr else None
        klass = "B" if vendor else "A"
        self.emit("RMM-003", klass, src, "websocket rendezvous", ts,
                  server_name=host_hdr if not is_ip_literal(host_hdr or "") else "",
                  server_addr=dst, port=dport, annotations=anns)

    def rule_meshcentral(self, ts, src, dst, dport, msg):
        if not msg.is_request:
            return
        path, _q = split_query(msg.target)
        low = path.lower()
        anns = {"cleartext_http"}
        if any(low.endswith(p) for p in MC_AGENT_PATHS):
            if msg.headers.get("upgrade", "").lower() != "websocket":
                return
            anns.add("agent_ws_upgrade")
            marker = "agent.ashx websocket upgrade"
        elif low.startswith(MC_DOWNLOAD_PREFIX):
            anns.add("agent_download")
            marker = "meshagents download"
        else:
            return
        host_hdr = norm_name(msg.headers.get("host", "").split(":")[0])
        self.emit("RMM-005", "A", src, marker, ts,
                  server_name=host_hdr if host_hdr and not is_ip_literal(host_hdr) else "",
                  server_addr=dst, port=dport, annotations=anns)

    def rule_manageengine_cert(self, ts, src, dst, sport, dport, payload):
        """The SERVER sends this packet: the finding's host is the destination and
        the server is the source - the reverse of every client-side rule."""
        hello, tls13, names = tls_server_scan(payload)
        skey = (src, sport, dst, dport)
        if hello:
            lru_put(self._tls_srv, skey, tls13, TLS_FLOW_CAP)
        elif skey in self._tls_srv:
            # a Certificate starting its own packet, after the ServerHello: the
            # earlier ServerHello is what proves this direction is the server's
            tls13 = self._tls_srv[skey]
            self._tls_srv.move_to_end(skey)
        else:
            return
        if names is None or tls13:
            return
        issuer, subject = names
        if issuer != [ME_ISSUER_CN] or subject != [ME_SUBJECT_CN]:
            return
        sni = self._tls_sni.get((dst, dport, src, sport), "")
        anns = set()
        if sport not in ME_TLS_PORTS:
            anns.add("nonstandard_port")
        self.emit("RMM-024", "A", dst,
                  "TLS certificate CN=%s issuer CN=%s" % (ME_SUBJECT_CN, ME_ISSUER_CN), ts,
                  server_name=sni if sni and not is_ip_literal(sni) else "",
                  server_addr=src, port=sport, annotations=anns)

    def rule_manageengine_http(self, ts, src, dst, dport, msg):
        if not msg.is_request:
            return
        path, _q = split_query(msg.target)
        if not ME_HTTP_PATH_RE.match(path):
            return
        anns = {"cleartext_http"}
        if dport not in ME_HTTP_PORTS:
            anns.add("nonstandard_port")
        host_hdr = norm_name(msg.headers.get("host", "").split(":")[0])
        self.emit("RMM-024", "A", src, "agent request SecureCommDetailsV2.json", ts,
                  server_name=host_hdr if host_hdr and not is_ip_literal(host_hdr) else "",
                  server_addr=dst, port=dport, annotations=anns)

    def rule_nezha(self, ts, src, dst, dport, headers):
        h = {}
        for name, value in headers:
            h.setdefault(name.decode("latin-1").lower(), value.decode("latin-1"))
        path = h.get(":path", "")
        if not path.startswith(NZ_SERVICE_PREFIX):
            return
        # gRPC is always POST with an application/grpc content type; requiring
        # both keeps a stray h2c request for the path from firing
        if h.get(":method") != "POST" or \
                not h.get("content-type", "").lower().startswith("application/grpc"):
            return
        method = path[len(NZ_SERVICE_PREFIX):]
        anns = {"cleartext_grpc"}
        anns.add("method:" + method if method in NZ_METHODS else "method_unlisted")
        if method in NZ_INTERACTIVE:
            anns.add("interactive_session")
        if any(h.get(k) for k in NZ_SECRET_HEADERS):
            anns.add("agent_secret_in_clear")      # presence only; never the value
        if dport != NZ_DEFAULT_PORT:
            anns.add("nonstandard_port")
        auth = h.get(":authority", "")
        if auth.startswith("["):
            name = auth[1:auth.find("]")] if "]" in auth else ""
        else:
            name = auth.rsplit(":", 1)[0] if auth.count(":") == 1 else auth
        name = norm_name(name) if name else ""
        self.emit("RMM-023", "A", src, "h2c gRPC NezhaService", ts,
                  server_name=name if name and not is_ip_literal(name) else "",
                  server_addr=dst, port=dport, annotations=anns)

    def rule_teamviewer_magic(self, ts, src, dst, sport, dport, payload):
        kind = tv_frame_kind(payload)
        if kind is None:
            return
        on_port = (dport == TV_PORT or sport == TV_PORT)
        # the frame is server originated on connect, so the client is whichever
        # side is not the one on 5938
        if sport == TV_PORT:
            host, server = dst, src
        else:
            host, server = src, dst
        corroborated = on_port
        if not on_port:
            # off port magic alone never fires: it needs a vendor name lookup by
            # the same host inside the correlation window
            for f in self.findings.values():
                if (f.code == "RMM-006" and f.host == canon_addr(host)
                        and ts - f.first_seen <= CONNECTION_SEEN_WINDOW):
                    corroborated = True
                    break
            if not corroborated:
                return
        anns = {"magic:" + kind, "connection_seen"}
        if tv_is_nmap_variant(payload):
            anns.add("nmap_variant_frame")
        if not on_port:
            anns.add("nonstandard_port")
        self.emit("RMM-006", "B", host, "5938 frame magic", ts,
                  server_addr=server, port=dport, annotations=anns)

    # -- dispatch ----------------------------------------------------------

    def observe(self, ts, proto, src, sport, dst, dport, payload, first_payload=False):
        """One transport segment. Address family is never branched on."""
        src = canon_addr(src)
        dst = canon_addr(dst)
        self._note_flow(ts, dst, src, dport)

        if proto == "udp":
            if sport == 53 or dport == 53:
                self._on_dns(payload, src, dst, dport, ts)
                return
            self.rule_rustdesk_binary(ts, src, dst, sport, dport, payload, "udp")
            return

        # tcp
        if not payload:
            return
        if sport == 53 or dport == 53:
            if len(payload) > 2:
                self._on_dns(payload[2:], src, dst, dport, ts)
            return

        h2key = (src, sport, dst, dport)
        h2 = self._h2.get(h2key)
        if h2 is None and first_payload and (
                payload.startswith(H2_PREFACE)
                or (len(payload) >= 4 and H2_PREFACE.startswith(payload))):
            got = min(len(payload), len(H2_PREFACE))
            h2 = H2ClientStream(preface_left=H2_PREFACE[got:])
            lru_put(self._h2, h2key, h2, H2_FLOW_CAP)
            payload = payload[got:]
        elif h2 is not None:
            self._h2.move_to_end(h2key)
        if h2 is not None:
            # an h2c connection carries nothing the other rules read
            for headers in h2.feed(payload):
                self.rule_nezha(ts, src, dst, dport, headers)
            if h2.broken:
                self._h2.pop(h2key, None)
            return

        if len(payload) > 5 and payload[0] == 0x16 and payload[1] == 3 and \
                not is_client_hello(payload):
            self.rule_manageengine_cert(ts, src, dst, sport, dport, payload)

        if first_payload:
            self.rule_screenconnect_preamble(ts, src, dst, dport, payload)
            self.rule_teamviewer_magic(ts, src, dst, sport, dport, payload)
            self.rule_rustdesk_binary(ts, src, dst, sport, dport, payload, "tcp")
            sni = parse_tls_sni(payload)
            if is_client_hello(payload):
                lru_put(self._tls_sni, (src, sport, dst, dport), sni or "", TLS_FLOW_CAP)
            if sni:
                self.on_name(sni, src, ts, "tls_sni", addr=dst, port=dport)
        else:
            self.rule_teamviewer_magic(ts, src, dst, sport, dport, payload)

        msg = parse_http(payload)
        if msg is not None:
            self.rule_screenconnect_installer(ts, src, dst, dport, msg)
            self.rule_netsupport(ts, src, dst, dport, msg)
            self.rule_rustdesk_ws(ts, src, dst, dport, msg)
            self.rule_meshcentral(ts, src, dst, dport, msg)
            self.rule_manageengine_http(ts, src, dst, dport, msg)

    # -- report ------------------------------------------------------------

    def report(self):
        return {
            "module": MODULE, "title": MODULE_TITLE, "version": VERSION,
            "generated": round(time.time(), 3),
            "config": "allowlist present" if self.allow else "zero config (no allowlist)",
            "findings": [f.to_dict() for f in
                         list(self.findings.archive) + list(self.findings.values())],
            "suppressed": list(self.suppressed.values()),
            "vendor_data": self.vendor_status,
            "errors": dict(self.errors),
            "state": {"open_findings": len(self.findings),
                      "closed_windows": self.findings.closed_total,
                      "closed_windows_dropped": self.findings.closed_total
                      - len(self.findings.archive),
                      "flows_tracked": len(self._flow_first),
                      "suppressed_distinct": len(self.suppressed)},
        }



# ---------------------------------------------------------------------------
# Capture path
# ---------------------------------------------------------------------------

IPV6_EXT_HEADERS = {0, 43, 44, 51, 60, 135, 139, 140, 253, 254}
IPV6_NO_NEXT = 59
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
MAX_VLAN_TAGS = 2


def strip_l2(raw: bytes):
    """Return (ethertype, offset) after up to two VLAN tags.

    The suite has been bitten by single-tag blindness on a replay path before,
    so tags are skipped here rather than assumed absent.
    """
    if len(raw) < 14:
        return None, 0
    off = 12
    etype = struct.unpack_from("!H", raw, off)[0]
    off += 2
    tags = 0
    while etype in VLAN_TPIDS and tags < MAX_VLAN_TAGS:
        if off + 4 > len(raw):
            return None, 0
        etype = struct.unpack_from("!H", raw, off + 2)[0]
        off += 4
        tags += 1
    return etype, off


def walk_ipv6(raw: bytes, off: int):
    """Walk IPv6 extension headers to the transport header.

    Returns (proto, transport_offset) or (None, None). A fragment with a
    non-zero offset is not a first fragment and carries no transport header,
    so it is dropped rather than misparsed.
    """
    if off + 40 > len(raw):
        return None, None
    nxt = raw[off + 6]
    cur = off + 40
    guard = 0
    while nxt in IPV6_EXT_HEADERS and guard < 16:
        guard += 1
        if nxt == IPV6_NO_NEXT or cur + 2 > len(raw):
            return None, None
        if nxt == 44:                      # fragment header
            if cur + 8 > len(raw):
                return None, None
            frag_off = struct.unpack_from("!H", raw, cur + 2)[0] >> 3
            if frag_off != 0:
                return None, None
            nxt = raw[cur]
            cur += 8
            continue
        if nxt == 51:                      # ESP: payload is opaque
            return None, None
        hdr_nxt = raw[cur]
        hdr_len = (raw[cur + 1] + 1) * 8
        nxt = hdr_nxt
        cur += hdr_len
    if nxt == IPV6_NO_NEXT:
        return None, None
    return nxt, cur


def iter_packets(raw: bytes, ts: float):
    """Yield (proto, src, sport, dst, dport, payload) from one L2 frame."""
    etype, off = strip_l2(raw)
    if etype is None:
        return
    if etype == 0x0800:
        if off + 20 > len(raw):
            return
        ihl = (raw[off] & 0x0F) * 4
        if ihl < 20 or off + ihl > len(raw):
            return
        frag = struct.unpack_from("!H", raw, off + 6)[0]
        if (frag & 0x1FFF) != 0:
            return
        proto_num = raw[off + 9]
        total_len = struct.unpack_from("!H", raw, off + 2)[0]
        src = socket.inet_ntop(socket.AF_INET, raw[off + 12:off + 16])
        dst = socket.inet_ntop(socket.AF_INET, raw[off + 16:off + 20])
        l3_end = min(off + total_len, len(raw)) if total_len >= ihl else len(raw)
        toff = off + ihl
    elif etype == 0x86DD:
        proto_num, toff = walk_ipv6(raw, off)
        if proto_num is None:
            return
        src = socket.inet_ntop(socket.AF_INET6, raw[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, raw[off + 24:off + 40])
        plen = struct.unpack_from("!H", raw, off + 4)[0]
        l3_end = min(off + 40 + plen, len(raw)) if plen else len(raw)
    else:
        return

    if proto_num == 6:
        if toff + 20 > len(raw):
            return
        sport, dport = struct.unpack_from("!HH", raw, toff)
        doff = ((raw[toff + 12] >> 4) & 0x0F) * 4
        if doff < 20:
            return
        payload = raw[toff + doff:l3_end]
        yield ("tcp", src, sport, dst, dport, payload)
    elif proto_num == 17:
        if toff + 8 > len(raw):
            return
        sport, dport, ulen = struct.unpack_from("!HHH", raw, toff)
        end = min(toff + max(ulen, 8), l3_end)
        payload = raw[toff + 8:end]
        yield ("udp", src, sport, dst, dport, payload)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def feed_frame(det: RmmWatch, raw: bytes, ts: float):
    for proto, src, sport, dst, dport, payload in iter_packets(raw, ts):
        key = (proto, canon_addr(src), sport, canon_addr(dst), dport)
        first = False
        if payload:
            ff = det._flow_first
            if key in ff:
                ff.move_to_end(key)
            else:
                first = True
                lru_put(ff, key, True, FLOW_CAP)
        det.observe(ts, proto, src, sport, dst, dport, payload, first_payload=first)


def safe_feed(det: RmmWatch, raw: bytes, ts: float):
    """feed_frame for real captures: one bad frame is skipped, never fatal.

    A parser bug on one frame used to end live capture. The fix for each bug
    goes in the parser; this guard is the backstop. It is NOT used by the test
    tiers, which call feed_frame directly so a regression still fails them.
    Each failing code site is reported once on stderr and counted in the
    report's errors block.
    """
    try:
        feed_frame(det, raw, ts)
    except Exception as exc:
        tb = traceback.extract_tb(exc.__traceback__)
        site = ("%s in %s:%d" % (type(exc).__name__, tb[-1].name, tb[-1].lineno)
                if tb else type(exc).__name__)
        n = det.errors.get(site, 0) + 1
        det.errors[site] = n
        if n == 1:
            sys.stderr.write("%s: frame skipped after %s: %s (reported once per site)\n"
                             % (MODULE, site, str(exc)[:120]))


PCAP_MAGICS = {
    0xA1B2C3D4: ("<", 1e-6), 0xD4C3B2A1: ("<", 1e-6),
    0xA1B23C4D: ("<", 1e-9), 0x4D3CB2A1: ("<", 1e-9),
}
DLT_EN10MB = 1
DLT_RAW = 101
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276


PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
DECODED_LINKTYPES = (DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL, DLT_LINUX_SLL2)


def _read_pcapng(fh, path: str):
    """pcapng reader: what Wireshark, dumpcap and Windows pktmon write.

    Each packet keeps its own interface's link type, so a file with several
    interfaces is read rather than refused; packets on a link type the module
    does not decode are dropped by _to_ethernet like any other. Byte order is
    per section, timestamp resolution and offset per interface (if_tsresol,
    if_tsoffset). Enhanced, simple and obsolete packet blocks carry packets;
    every other block (statistics, name resolution, secrets, process info,
    systemd journal, custom) is skipped by its length. A length that cannot be
    a block raises ValueError; a file cut off mid-block ends the read, as the
    classic reader does.
    """
    def bad(why):
        return ValueError("%s: malformed pcapng: %s" % (path, why))
    endian = None
    ifaces = []                      # (linktype, units per second, offset s, snaplen)
    any_decoded = seen_iface = False
    while True:
        head = fh.read(8)
        if len(head) < 8:
            break
        if head[:4] == PCAPNG_SHB:
            bom = fh.read(4)
            if len(bom) < 4:
                break
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise bad("section header byte-order magic")
            btype, blen = struct.unpack(endian + "II", head)
            body = bom + fh.read(blen - 12) if blen >= 12 else b""
            ifaces = []                  # interface ids restart in every section
        else:
            if endian is None:
                raise bad("no section header first")
            btype, blen = struct.unpack(endian + "II", head)
            body = fh.read(blen - 8) if blen >= 12 else b""
        if blen < 12 or blen % 4 or blen > 0x40000000:
            raise bad("block length %d" % blen)
        if len(body) < blen - 8:
            break                        # cut off mid-block
        body = body[:-4]                 # trailing copy of the block length
        if btype == 1:                   # interface description
            if len(body) < 8:
                raise bad("short interface block")
            lt, _r, snap = struct.unpack(endian + "HHI", body[:8])
            per_s, off = 10 ** 6, 0
            pos = 8
            while pos + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[pos:pos + 4])
                if code == 0:
                    break
                if pos + 4 + olen > len(body):
                    raise bad("interface option past its block")
                val = body[pos + 4:pos + 4 + olen]
                if code == 9 and olen >= 1:
                    r = val[0]
                    per_s = (2 ** (r & 0x7F)) if r & 0x80 else 10 ** r
                elif code == 14 and olen >= 8:
                    off = struct.unpack(endian + "q", val[:8])[0]
                pos += 4 + olen + (-olen % 4)
            if per_s <= 0 or per_s > 10 ** 18:
                raise bad("if_tsresol")
            ifaces.append((lt, per_s, off, snap))
            any_decoded = any_decoded or lt in DECODED_LINKTYPES
            seen_iface = True
        elif btype in (6, 2):            # enhanced / obsolete packet
            if len(body) < 20:
                raise bad("short packet block")
            if btype == 6:
                ifid, hi, lo, cap, _wl = struct.unpack(endian + "IIIII", body[:20])
            else:
                ifid, _drops, hi, lo, cap, _wl = struct.unpack(endian + "HHIIII", body[:20])
            if ifid >= len(ifaces):
                raise bad("packet on undeclared interface %d" % ifid)
            if cap > len(body) - 20:
                raise bad("captured length past the block")
            lt, per_s, off, _snap = ifaces[ifid]
            yield lt, off + ((hi << 32) | lo) / float(per_s), body[20:20 + cap]
        elif btype == 3:                 # simple packet: interface 0, no timestamp
            if not ifaces or len(body) < 4:
                raise bad("simple packet without interface 0")
            wl = struct.unpack(endian + "I", body[:4])[0]
            lt, _p, _o, snap = ifaces[0]
            cap = min(wl, len(body) - 4, snap or wl)
            yield lt, 0.0, body[4:4 + cap]
    if seen_iface and not any_decoded:
        raise ValueError("%s: no interface uses a link type this module decodes "
                         "(Ethernet, raw IP, Linux SLL)" % path)


def read_pcap_frames(path: str):
    """Capture-file reader (classic pcap and pcapng), so no capture library is needed.

    scapy's reader was falling back to raw packets on a tcpdump capture of lo
    in this environment, which silently discards the link layer. Reading the
    file header here means the link type is handled on purpose rather than
    guessed, and an encapsulation the module cannot decode is reported instead
    of being parsed as something else.
    """
    with open(path, "rb") as fh:
        hdr = fh.read(24)
        if len(hdr) < 24:
            raise ValueError("%s: not a pcap file" % path)
        magic_le = struct.unpack("<I", hdr[:4])[0]
        magic_be = struct.unpack(">I", hdr[:4])[0]
        if magic_le in PCAP_MAGICS:
            endian = "<"
            res = PCAP_MAGICS[magic_le][1]
            swapped = magic_le in (0xD4C3B2A1, 0x4D3CB2A1)
        elif magic_be in PCAP_MAGICS:
            endian = ">"
            res = PCAP_MAGICS[magic_be][1]
            swapped = False
        elif hdr[:4] == PCAPNG_SHB:
            fh.seek(0)
            yield from _read_pcapng(fh, path)
            return
        else:
            raise ValueError("%s: not a pcap file" % path)
        if swapped:
            endian = ">" if endian == "<" else "<"
        linktype = struct.unpack(endian + "I", hdr[20:24])[0] & 0xFFFF
        if linktype not in (DLT_EN10MB, DLT_RAW, DLT_LINUX_SLL, DLT_LINUX_SLL2):
            raise ValueError("%s: link type %d is not one this module decodes "
                             "(Ethernet, raw IP, Linux SLL)" % (path, linktype))
        while True:
            rh = fh.read(16)
            if len(rh) < 16:
                return
            ts_sec, ts_frac, caplen, _wirelen = struct.unpack(endian + "IIII", rh)
            data = fh.read(caplen)
            if len(data) < caplen:
                return
            yield linktype, float(ts_sec) + ts_frac * res, data


def _to_ethernet(linktype: int, data: bytes):
    """Normalise a captured frame to something iter_packets can read."""
    if linktype == DLT_EN10MB:
        return data
    if linktype == DLT_RAW:
        if not data:
            return None
        ver = data[0] >> 4
        etype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else None)
        if etype is None:
            return None
        return b"\x00" * 12 + struct.pack("!H", etype) + data
    if linktype == DLT_LINUX_SLL:
        if len(data) < 16:
            return None
        return b"\x00" * 12 + data[14:16] + data[16:]
    if linktype == DLT_LINUX_SLL2:
        if len(data) < 20:
            return None
        return b"\x00" * 12 + data[0:2] + data[20:]
    return None


def run_pcap(det: RmmWatch, path: str):
    n = 0
    for linktype, ts, data in read_pcap_frames(path):
        raw = _to_ethernet(linktype, data)
        if raw is None:
            continue
        safe_feed(det, raw, ts)
        n += 1
    return n


def run_live(det: RmmWatch, iface: str, count: int = 0, timeout: int | None = None):
    from scapy.all import sniff
    stats = {"n": 0}

    def cb(pkt):
        stats["n"] += 1
        safe_feed(det, bytes(pkt), float(getattr(pkt, "time", time.time())))

    # A service manager stops this with SIGTERM, not Ctrl-C. Turn it into the
    # same clean stop so the final summary is still written on the way out.
    import signal

    def _term(_sig, _frm):
        raise KeyboardInterrupt
    old = signal.signal(signal.SIGTERM, _term)
    try:
        # store=0: nothing is retained, and nothing is ever transmitted
        sniff(iface=iface, prn=cb, store=0, count=count or 0, timeout=timeout)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, old)
    return stats["n"]


def format_finding_line(f: "Finding") -> str:
    d = f.to_dict()
    return ("[%s] %s  class %s  %s\n        marker=%s port=%s annotations=%s"
            % (d["severity"], d["code"], d["session_class"], d["reads"], d["marker"],
               d["port"], ",".join(d["annotations"]) or "-"))


def build_detector(args):
    cfg = load_yaml(args.config) if args.config else {}
    allow = Allowlist(cfg.get("allowlist") or {})
    offport = bool(cfg.get("rustdesk_offport", args.rustdesk_offport))
    ddns = cfg.get("dyndns_suffixes") or DDNS_SUFFIXES
    if args.vendors:
        vendors, status = load_vendor_file(args.vendors)
    else:
        vendors, status = [], {"path": "", "loaded": False, "codes": [],
                               "error": "disabled with --vendors ''"}
    det = RmmWatch(allowlist=allow, vendor_entries=vendors,
                   rustdesk_offport=offport, start_time=time.time(),
                   ddns_suffixes=ddns)
    det.vendor_status = status
    return det


# ---------------------------------------------------------------------------
# Fixture builders (test tiers only - these never touch a network interface)
# ---------------------------------------------------------------------------

V4 = {"client": "192.0.2.10", "server": "198.51.100.20", "resolver": "192.0.2.1"}
V6 = {"client": "2001:db8::10", "server": "2001:db8:ffff::20", "resolver": "2001:db8::1"}


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += struct.unpack_from("!H", data, i)[0]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def mk_frame(src, dst, sport, dport, payload, proto="tcp", vlans=0, flags=0x18,
             seq=1000, ack=2000):
    """Build one Ethernet frame. Works for IPv4 and IPv6 from the address form."""
    v6 = ":" in src
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
    tags = b""
    for i in range(vlans):
        tags += struct.pack("!HH", 0x8100, 100 + i)
    etype = 0x86DD if v6 else 0x0800

    if proto == "tcp":
        th = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 8192, 0, 0)
    else:
        th = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    l4 = th + payload
    pnum = 6 if proto == "tcp" else 17

    if v6:
        ip = struct.pack("!IHBB", 0x60000000, len(l4), pnum, 64)
        ip += socket.inet_pton(socket.AF_INET6, src)
        ip += socket.inet_pton(socket.AF_INET6, dst)
    else:
        total = 20 + len(l4)
        hdr = struct.pack("!BBHHHBBH", 0x45, 0, total, 1, 0, 64, pnum, 0)
        hdr += socket.inet_pton(socket.AF_INET, src) + socket.inet_pton(socket.AF_INET, dst)
        ip = hdr[:10] + struct.pack("!H", _ip_checksum(hdr)) + hdr[12:]
    return eth + tags + struct.pack("!H", etype) + ip + l4


def mk_v6_with_chain(src, dst, sport, dport, payload, proto="tcp",
                     chain=(0, 43), frag_offset=None):
    """IPv6 with an arbitrary extension-header chain before the transport.

    chain is the list of next-header values in order, e.g. (0, 43) for
    hop-by-hop then routing. frag_offset, when given, inserts a fragment
    header (44) with that offset, so a non-first fragment can be tested.
    """
    pnum = 6 if proto == "tcp" else 17
    if proto == "tcp":
        th = struct.pack("!HHIIBBHHH", sport, dport, 1000, 2000, 0x50, 0x18, 8192, 0, 0)
    else:
        th = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    body = th + payload
    hdrs = list(chain)
    if frag_offset is not None:
        hdrs.append(44)
    # build from the inside out so each header's next-header points correctly
    nxt = pnum
    blob = body
    for h in reversed(hdrs):
        if h == 44:
            blob = struct.pack("!BBHI", nxt, 0, (frag_offset << 3) | 0x1, 0x11223344) + blob
        elif h == 51:
            blob = struct.pack("!II", 0xAABBCCDD, 1) + blob
        else:
            blob = struct.pack("!BB", nxt, 0) + b"\x00" * 6 + blob
        nxt = h
    ip = struct.pack("!IHBB", 0x60000000, len(blob), nxt, 64)
    ip += socket.inet_pton(socket.AF_INET6, src)
    ip += socket.inet_pton(socket.AF_INET6, dst)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
    return eth + struct.pack("!H", 0x86DD) + ip + blob


def mk_v6_with_ext(src, dst, sport, dport, payload, proto="tcp"):
    """IPv6 with a routing extension header before the transport header."""
    pnum = 6 if proto == "tcp" else 17
    if proto == "tcp":
        th = struct.pack("!HHIIBBHHH", sport, dport, 1000, 2000, 0x50, 0x18, 8192, 0, 0)
    else:
        th = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    l4 = th + payload
    ext = struct.pack("!BB", pnum, 0) + b"\x00" * 6          # 8 byte routing header
    body = ext + l4
    ip = struct.pack("!IHBB", 0x60000000, len(body), 43, 64)
    ip += socket.inet_pton(socket.AF_INET6, src)
    ip += socket.inet_pton(socket.AF_INET6, dst)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
    return eth + struct.pack("!H", 0x86DD) + ip + body


def mk_sc_preamble(host: str, total: int = SC_PREAMBLE_OBSERVED_TOTAL,
                   trailer: bytes = SC_PREAMBLE_TRAILER, raw_host: bytes | None = None):
    hb = raw_host if raw_host is not None else host.encode()
    buf = bytearray(SC_PREAMBLE_MAGIC)
    buf += b"\x00" * 15                       # 4..18
    buf += bytes([0x30, 0x00, 0x00, 0x00, 0x00])   # 19..23, not anchored
    buf += bytes([len(hb)])                   # 24
    buf += hb
    buf += trailer
    if total and len(buf) < total:
        buf += b"\x00" * (total - len(buf))
    return bytes(buf)


def mk_dns_query(name: str, qtype: int = DNS_TYPE_A) -> bytes:
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def mk_dns_response(name: str, addr: str) -> bytes:
    v6 = ":" in addr
    qtype = DNS_TYPE_AAAA if v6 else DNS_TYPE_A
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    rdata = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, addr)
    hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata
    return hdr + q + struct.pack("!HH", qtype, 1) + ans


def mk_client_hello(sni: str) -> bytes:
    host = sni.encode()
    sni_ext = struct.pack("!HH", 0x0000, len(host) + 5) + \
        struct.pack("!H", len(host) + 3) + b"\x00" + struct.pack("!H", len(host)) + host
    exts = sni_ext
    body = b"\x03\x03" + b"\xAA" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + \
        b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def mk_tv_frame(kind: str = "command", body: bytes | None = None, nmap_variant: int | None = None):
    if nmap_variant is not None:
        tail = TV_NMAP_VARIANT_TAILS[nmap_variant]
        return bytes([0x17, 0x24, 0x0A, 0x20, 0x00]) + b"\xDE\xAD\xBE\xEF" + tail
    magic = TV_MAGIC_CMD if kind == "command" else TV_MAGIC_DATA
    body = body if body is not None else b"\x00" * 16
    return magic + b"\x0A" + struct.pack("<H", len(body)) + body


def mk_pb_rendezvous(field_num: int, inner: bytes = b"") -> bytes:
    """Encode a RendezvousMessage carrying one oneof member."""
    key = (field_num << 3) | 2
    out = bytearray()
    v = key
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            break
    ln = len(inner)
    v = ln
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            break
    return bytes(out) + inner


def mk_pb_string_field(fnum: int, s: str) -> bytes:
    data = s.encode()
    return bytes([(fnum << 3) | 2, len(data)]) + data


def mk_register_peer(peer_id: str = "123456789") -> bytes:
    inner = mk_pb_string_field(1, peer_id) + bytes([(2 << 3) | 0, 1])
    return mk_pb_rendezvous(6, inner)


def mk_punch_hole_request(peer_id: str = "123456789") -> bytes:
    inner = mk_pb_string_field(1, peer_id) + mk_pb_string_field(6, "1.4.1")
    return mk_pb_rendezvous(8, inner)


def mk_request_relay(peer_id: str = "123456789", uuid: str = "abc") -> bytes:
    inner = mk_pb_string_field(1, peer_id) + mk_pb_string_field(2, uuid)
    return mk_pb_rendezvous(18, inner)


def mk_register_pk(peer_id: str = "123456789") -> bytes:
    # uuid (2) AND pk (3) are both required: hbbs returns silently when either
    # is empty, so a fixture without pk is not a RegisterPk the server acts on.
    inner = (mk_pb_string_field(1, peer_id)
             + mk_pb_string_field(2, "0123456789abcdef")
             + mk_pb_string_field(3, "A" * 32))
    return mk_pb_rendezvous(15, inner)


def mk_http(method, target, headers: dict, body: bytes = b"") -> bytes:
    lines = ["%s %s HTTP/1.1" % (method, target)]
    for k, v in headers.items():
        lines.append("%s: %s" % (k, v))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


def mk_http_resp(status, headers: dict, body: bytes = b"") -> bytes:
    lines = ["HTTP/1.1 %d OK" % status]
    for k, v in headers.items():
        lines.append("%s: %s" % (k, v))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


PCAP_MAGIC = 0xA1B2C3D4


def write_pcap(path: str, frames, start_ts: float = 1700000000.0):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, 1))
        for i, raw in enumerate(frames):
            ts = start_ts + i * 0.001
            fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(raw), len(raw)))
            fh.write(raw)


# ---------------------------------------------------------------------------
# Test harness
# ---------------------------------------------------------------------------


class Tier:
    def __init__(self, name):
        self.name = name
        self.passed = 0
        self.failed = []

    def check(self, label, cond):
        if cond:
            self.passed += 1
        else:
            self.failed.append(label)
        return bool(cond)

    def eq(self, label, got, want):
        return self.check("%s (got %r want %r)" % (label, got, want), got == want)

    def done(self, quiet=False):
        total = self.passed + len(self.failed)
        ok = not self.failed
        if not quiet:
            print("[%s] %s  %d/%d" % ("PASS" if ok else "FAIL", self.name,
                                      self.passed, total))
            for f in self.failed:
                print("    FAIL: %s" % f)
        return ok


_SHIPPED_VENDORS = None


def shipped_vendors():
    """The shipped data file, parsed once per run of the test tiers."""
    global _SHIPPED_VENDORS
    if _SHIPPED_VENDORS is None:
        ents, status = load_vendor_file(DEFAULT_VENDOR_FILE)
        if not status["loaded"]:
            raise RuntimeError("shipped data file did not load: %s" % status["error"])
        _SHIPPED_VENDORS = ents
    return _SHIPPED_VENDORS


def _det(**kw):
    kw.setdefault("start_time", 1700000000.0)
    kw.setdefault("vendor_entries", shipped_vendors())
    return RmmWatch(**kw)


def _feed(det, frames, start_ts=1700000100.0):
    for i, raw in enumerate(frames):
        feed_frame(det, raw, start_ts + i * 0.01)
    return det


def _codes(det):
    return sorted(f.code for f in det.findings.values())


def _by_code(det, code):
    return [f for f in det.findings.values() if f.code == code]


# ---------------------------------------------------------------------------
# Tier 1: self-test
# ---------------------------------------------------------------------------


def _png_block(e, btype, body):
    body += b"\x00" * (-len(body) % 4)
    n = len(body) + 12
    return struct.pack(e + "II", btype, n) + body + struct.pack(e + "I", n)


def _png_opt(e, code, val):
    return struct.pack(e + "HH", code, len(val)) + val + b"\x00" * (-len(val) % 4)


def mk_pcapng(sections):
    """Write a pcapng from [(endian, [(linktype, tsresol_byte|None, tsoffset|None)],
    [block]...)] where a block is ("epb", ifid, ticks, data), ("spb", data),
    ("pb", ifid, ticks, data) or ("raw", btype, body). Test fixture only."""
    out = b""
    for e, ifaces, blocks in sections:
        out += _png_block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
        for lt, res, off in ifaces:
            opts = b""
            if res is not None:
                opts += _png_opt(e, 9, bytes([res]))
            if off is not None:
                opts += _png_opt(e, 14, struct.pack(e + "q", off))
            if opts:
                opts += _png_opt(e, 0, b"")
            out += _png_block(e, 1, struct.pack(e + "HHI", lt, 0, 65535) + opts)
        for b in blocks:
            if b[0] == "epb":
                _k, ifid, ticks, data = b
                out += _png_block(e, 6, struct.pack(e + "IIIII", ifid, ticks >> 32,
                                                    ticks & 0xFFFFFFFF, len(data), len(data)) + data)
            elif b[0] == "pb":
                _k, ifid, ticks, data = b
                out += _png_block(e, 2, struct.pack(e + "HHIIII", ifid, 0, ticks >> 32,
                                                    ticks & 0xFFFFFFFF, len(data), len(data)) + data)
            elif b[0] == "spb":
                out += _png_block(e, 3, struct.pack(e + "I", len(b[1])) + b[1])
            else:
                out += _png_block(e, b[1], b[2])
    return out


def _pcapng_selftests(t):
    import tempfile
    def frames_of(blob):
        with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as fh:
            fh.write(blob)
            name = fh.name
        try:
            return list(read_pcap_frames(name))
        finally:
            os.unlink(name)

    def refuses(label, blob, needle):
        try:
            frames_of(blob)
            t.check(label, False)
        except ValueError as exc:
            t.check(label, needle in str(exc))

    f4 = mk_frame("192.0.2.10", "198.51.100.7", 40000, 443, b"\x17\x03\x03\x00\x02ab")
    f6 = mk_frame("2001:db8::10", "2001:db8:1::7", 40001, 443, b"\x17\x03\x03\x00\x02cd")
    blob = mk_pcapng([
        ("<", [(DLT_EN10MB, 9, None), (147, None, None)],
         [("raw", 0x00000BAD, b"custom"), ("raw", 0x80000001, b"\x00" * 12),
          ("epb", 0, 1_700_000_000_123_456_789, f4), ("epb", 1, 5, b"undecodable"),
          ("raw", 5, b"\x00" * 12)]),
        (">", [(DLT_EN10MB, 0x80 | 20, 1_000)],
         [("epb", 0, 3 << 20, f6), ("pb", 0, 1 << 20, f4), ("spb", f6)]),
    ])
    fr = frames_of(blob)
    t.eq("pcapng: every packet read across two sections of opposite byte order",
         [lt for lt, _t, _d in fr], [DLT_EN10MB, 147, DLT_EN10MB, DLT_EN10MB, DLT_EN10MB])
    t.eq("pcapng: the packet bytes come through untouched",
         [d for _l, _t, d in fr], [f4, b"undecodable", f6, f4, f6])
    t.check("pcapng: nanosecond if_tsresol", abs(fr[0][1] - 1_700_000_000.123456789) < 1e-6)
    t.check("pcapng: power-of-two if_tsresol plus if_tsoffset", abs(fr[2][1] - 1003.0) < 1e-9
            and abs(fr[3][1] - 1001.0) < 1e-9)
    t.check("pcapng: an undecodable interface is left for _to_ethernet to drop",
            _to_ethernet(fr[1][0], fr[1][2]) is None)
    fams = {":" in p[1] for _l, _t, d in fr if _to_ethernet(_l, d) for p in iter_packets(d, 0)}
    t.eq("pcapng: both address families decode", fams, {False, True})

    det = _det()
    with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as fh:
        fh.write(mk_pcapng([("<", [(DLT_EN10MB, None, None)],
                             [("epb", 0, 1_000_000 * (1_700_000_000 + i), f)
                              for i, f in enumerate([
                                 mk_frame("192.0.2.20", "203.0.113.9", 50000, 8041,
                                          mk_sc_preamble("relay.example.net")),
                                 mk_frame("2001:db8::20", "2001:db8:5::9", 50001, 8041,
                                          mk_sc_preamble("relay.example.net"))])])]))
        name = fh.name
    run_pcap(det, name)
    os.unlink(name)
    t.eq("pcapng: a ScreenConnect session in a pcapng raises its finding on both families",
         sorted({f.host for f in det.findings.values() if f.code == "RMM-001"}),
         ["192.0.2.20", "2001:db8::20"])

    shb = mk_pcapng([("<", [(DLT_EN10MB, None, None)], [])])
    refuses("pcapng: bad byte-order magic is refused",
            b"\x0a\x0d\x0d\x0a" + b"\x00" * 32, "pcapng")
    refuses("pcapng: a zero block length is refused, not looped on",
            shb + struct.pack("<II", 6, 0), "block length")
    refuses("pcapng: an unaligned block length is refused",
            shb + struct.pack("<II", 6, 13) + b"\x00" * 8, "block length")
    refuses("pcapng: a captured length past its block is refused",
            shb + _png_block("<", 6, struct.pack("<IIIII", 0, 0, 0, 999, 999) + b"x" * 8),
            "past the block")
    refuses("pcapng: a packet on an undeclared interface is refused",
            shb + _png_block("<", 6, struct.pack("<IIIII", 4, 0, 0, 1, 1) + b"x"),
            "undeclared interface")
    refuses("pcapng: an interface option running past its block is refused",
            mk_pcapng([("<", [], [])]) + _png_block("<", 1, struct.pack("<HHI", 1, 0, 0)
                                                    + struct.pack("<HH", 14, 64) + b"\x00" * 4),
            "option past")
    refuses("pcapng: a file with no decodable interface says so",
            mk_pcapng([("<", [(147, None, None)], [("epb", 0, 1, b"x")])]), "no interface")
    whole = mk_pcapng([("<", [(DLT_EN10MB, None, None)], [("epb", 0, 1, f4), ("epb", 0, 2, f4)])])
    t.eq("pcapng: a file cut off mid-block ends the read cleanly",
         len(frames_of(whole[:-10])), 1)


def _nezha_selftests(t):
    # RFC 7541 Appendix C: the RFC's own bytes and decoded lists, one connection each
    rfc = {
        "C.3 literals": ("828684410f7777772e6578616d706c652e636f6d",
                         "828684be58086e6f2d6361636865",
                         "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
        "C.4 Huffman": ("828684418cf1e3c2e5f23a6ba0ab90f4ff",
                        "828684be5886a8eb10649cbf",
                        "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"),
    }
    want = ([(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"),
             (b":authority", b"www.example.com")],
            [(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"),
             (b":authority", b"www.example.com"), (b"cache-control", b"no-cache")],
            [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/index.html"),
             (b":authority", b"www.example.com"), (b"custom-key", b"custom-value")])
    for label, blocks in rfc.items():
        d = HpackDecoder()
        t.eq("hpack: RFC 7541 %s decode to the RFC's lists, dynamic table included" % label,
             [d.decode(bytes.fromhex(b)) for b in blocks], list(want))
    t.eq("hpack: Huffman encoder gives RFC 7541 C.4.1's bytes",
         hpack_huffman_encode(b"www.example.com").hex(), "f1e3c2e5f23a6ba0ab90f4ff")
    t.eq("hpack: every byte value round-trips through the Huffman code",
         hpack_huffman_decode(hpack_huffman_encode(bytes(range(256)))), bytes(range(256)))

    def refused(label, block):
        try:
            HpackDecoder().decode(block)
            t.check("hpack refuses %s" % label, False)
        except ValueError:
            t.check("hpack refuses %s" % label, True)
    refused("index 0", b"\x80")
    refused("an index past the table", b"\xbe")
    refused("EOS inside a Huffman string", b"\x00\x84\xff\xff\xff\xff\x01a")
    refused("padding of a whole byte", b"\x00\x81\xff\x81\xff")
    refused("padding that is not all ones", b"\x00\x81\x00\x01a")
    refused("an integer overflow", b"\xff\xff\xff\xff\xff\xff\x7f")
    refused("a table size over the cap", HpackEncoder._int(HPACK_TABLE_CAP + 1, 5, 0x20))
    refused("a size update after a field", b"\x82\x20")
    refused("a string past the block", b"\x00\x05ab")
    for mode in ("index", "plain", "never"):
        for huff in (True, False):
            enc, dec = HpackEncoder(), HpackDecoder()
            hdrs = [(b":path", NZ_SERVICE_PREFIX.encode() + b"IOStream"),
                    (b"client-secret", b"x" * 40), (b"x-long", b"y" * 300)]
            ok = all(dec.decode(enc.encode(hdrs, huff=huff, mode=mode)) == hdrs
                     for _ in range(3))
            t.check("hpack: fixture encoder round-trips (%s, huffman %s)" % (mode, huff), ok)
    d = HpackDecoder()
    d.decode(HpackEncoder().encode([("a", "b" * 100)], size_update=4096))
    d.decode(b"\x20")
    t.eq("hpack: a size update to 0 empties the dynamic table", (len(d.table), d.size), (0, 0))

    # the h2c client stream
    st = H2ClientStream()
    big = h2_frame(0, 0, 1, b"\x00" * (1 << 20))
    got = []
    for i in range(0, len(big), 1400):
        got += st.feed(big[i:i + 1400])
        if len(st.pending) > 16:
            break
    t.check("h2: a 1 MB DATA frame is skipped, never buffered", len(st.pending) <= 16
            and not st.broken and not got)
    blk = HpackEncoder().encode([(":path", NZ_SERVICE_PREFIX + "IOStream")])
    st = H2ClientStream()
    got = st.feed(h2_frame(1, 0x08 | 0x20, 3, bytes([4]) + b"\x00" * 5 + blk[:3] + b"pppp")
                  + h2_frame(9, 0x04, 3, blk[3:]))
    t.eq("h2: PADDED and PRIORITY HEADERS plus a CONTINUATION make one block",
         got, [[(b":path", (NZ_SERVICE_PREFIX + "IOStream").encode())]])
    for label, data in (("a CONTINUATION with no HEADERS", h2_frame(9, 0x04, 1, blk)),
                        ("a frame inside a header block",
                         h2_frame(1, 0, 1, blk) + h2_frame(0, 0, 1, b"x")),
                        ("HEADERS on stream 0", h2_frame(1, 0x04, 0, blk)),
                        ("a header frame over the cap",
                         h2_frame(1, 0x04, 1, b"\x00" * (H2_BLOCK_CAP + 1)))):
        st = H2ClientStream()
        st.feed(data)
        t.check("h2: %s stops the connection being followed" % label, st.broken)
    st = H2ClientStream(preface_left=H2_PREFACE[10:])
    st.feed(b"not the preface!")
    t.check("h2: a split preface that does not continue is dropped", st.broken)

    # the rule, end to end
    det = _det()
    blob = mk_nezha_client(("ReportSystemState", "IOStream"), secret="SEKRIT-do-not-log")
    _feed(det, [mk_frame(V4["client"], V4["server"], 43000, NZ_DEFAULT_PORT, blob)])
    rep = json.dumps(det.report())
    t.check("nezha: the agent secret is reported present and never logged",
            "agent_secret_in_clear" in rep and "SEKRIT" not in rep)
    t.eq("nezha: sessions count the calls", [f.sessions for f in det.findings.values()], [2])
    det = _det()
    for i in range(H2_FLOW_CAP + 50):
        feed_frame(det, mk_frame(V4["client"], V4["server"], 1024 + i, NZ_DEFAULT_PORT,
                                 H2_PREFACE), 1.7e9)
    t.eq("h2: followed connections stop at H2_FLOW_CAP", len(det._h2), H2_FLOW_CAP)


def _manageengine_selftests(t):
    t.eq("x509: issuer and subject CNs read", x509_issuer_subject_cns(
        mk_der_cert(ME_SUBJECT_CN, ME_ISSUER_CN)), ([ME_ISSUER_CN], [ME_SUBJECT_CN]))
    t.eq("x509: BMPString CNs read", x509_issuer_subject_cns(
        mk_der_cert(ME_SUBJECT_CN, ME_ISSUER_CN, tag=0x1e)), ([ME_ISSUER_CN], [ME_SUBJECT_CN]))
    t.eq("x509: a Name without a CN reads as no CN",
         x509_issuer_subject_cns(mk_der_cert(None, ME_ISSUER_CN))[1], [])
    leaf = mk_der_cert(ME_SUBJECT_CN, ME_ISSUER_CN)
    sub_end = leaf.find(b"ManageEngine", leaf.find(b"ManageEngineCA") + 14) + 12
    t.eq("x509: a certificate cut right after its subject still reads",
         x509_issuer_subject_cns(leaf[:sub_end])[1], [ME_SUBJECT_CN])
    flight = mk_me_server_flight()[0]
    raised = []
    for cut in range(len(flight) + 1):
        try:
            tls_server_scan(flight[:cut])
        except Exception as exc:          # anything at all is a failure here
            raised.append((cut, type(exc).__name__))
    t.check("tls: every truncation of a server flight is read without an exception%s"
            % ("" if not raised else " - %s" % raised[:3]), not raised)
    for f2 in mk_me_server_flight(split=True):
        bad = [c for c in range(len(f2) + 1) if not _scan_quiet(f2[:c])]
        t.check("tls: every truncation of a split flight is read without an exception", not bad)
    t.eq("tls: ServerHello only", tls_server_scan(mk_me_server_flight(split=True)[0])[:2],
         (True, False))
    t.eq("tls: a TLS 1.3 ServerHello is recognised", tls_server_scan(
        mk_me_server_flight(tls13=True)[0])[:3], (True, True, None))
    t.check("tls: a ClientHello is not a server flight", is_client_hello(mk_client_hello("a.example"))
            and not is_client_hello(flight))
    for name, want in (("endpointcentral-agent1.manageengine.com", True),
                       ("endpointcentral-agentp99.manageengine.com", True),
                       ("endpointcentral-agent.manageengine.com", False),
                       ("endpointcentral-agent100.manageengine.com", False),
                       ("endpointcentral-agentq1.manageengine.com", False),
                       ("xendpointcentral-agent1.manageengine.com", False),
                       ("endpointcentral-agent1.manageengine.com.example.net", False),
                       ("endpointcentral-agent1.manageengine.eu", False)):
        t.eq("cloud pattern on %s" % name, bool(ME_CLOUD_RE.match(name)), want)

    det = _det()
    _feed(det, [mk_frame(V4["client"], V4["server"], 47700, 8383, mk_client_hello("ec.example.net"))]
          + [mk_frame(V4["server"], V4["client"], 8383, 47700, p) for p in mk_me_server_flight()])
    f = list(det.findings.values())
    t.eq("manageengine: the host is the client that received the certificate, the server its sender",
         [(x.host, x.server_addr, x.server_name) for x in f],
         [(V4["client"], V4["server"], "ec.example.net")])
    t.eq("manageengine: the finding never says Endpoint Central",
         ("Endpoint Central" in f[0].to_dict()["reads"], f[0].to_dict()["reads"]),
         (False, "ManageEngine agent session to ec.example.net (%s) on %s"
          % (V4["server"], V4["client"])))
    det = RmmWatch(allowlist=Allowlist({"manageengine": {"servers": [V4["server"]]}}),
                   vendor_entries=shipped_vendors(), start_time=None)
    _feed(det, [mk_frame(V4["client"], V4["server"], 47701, 8383, mk_client_hello("ec.example.net"))]
          + [mk_frame(V4["server"], V4["client"], 8383, 47701, p) for p in mk_me_server_flight()])
    t.check("manageengine: an allowlisted server is suppressed, not reported",
            not det.findings.values() and len(det.suppressed) == 1)
    det = _det()
    for i in range(TLS_FLOW_CAP + 40):
        feed_frame(det, mk_frame(V4["client"], V4["server"], 1024 + i, 443,
                                 mk_client_hello("x%d.example.net" % i)), 1.7e9)
        feed_frame(det, mk_frame(V4["server"], V4["client"], 443, 1024 + i,
                                 _rec(0x16, mk_server_hello())), 1.7e9)
    t.eq("tls: remembered ClientHellos and ServerHellos stop at TLS_FLOW_CAP",
         (len(det._tls_sni), len(det._tls_srv)), (TLS_FLOW_CAP, TLS_FLOW_CAP))


def _scan_quiet(data):
    try:
        tls_server_scan(data)
        return True
    except Exception:
        return False


def tier_self_test(quiet=False):
    t = Tier("self-test")

    # ---- name matching
    t.check("anydesk.com matches itself", name_matches_suffix("anydesk.com", "anydesk.com"))
    t.check("sub matches", name_matches_suffix("boot-01.net.anydesk.com", "net.anydesk.com"))
    t.check("evil-anydesk.com rejected", not name_matches_suffix("evil-anydesk.com", "anydesk.com"))
    t.check("anydesk.com.evil.net rejected",
            not name_matches_suffix("anydesk.com.evil.net", "anydesk.com"))
    t.check("trailing dot normalised", name_matches_suffix("ANYDESK.COM.", "anydesk.com"))
    t.check("empty rejected", not name_matches_suffix("", "anydesk.com"))
    t.check("notteamviewer rejected",
            not name_matches_suffix("notteamviewer.com", "teamviewer.com"))

    # ---- RFC 5952 canonicalisation
    t.eq("v6 canon", canon_addr("2001:0DB8:0000:0000:0000:0000:0000:0010"), "2001:db8::10")
    t.eq("v6 bracket strip", canon_addr("[2001:db8::1]"), "2001:db8::1")
    t.eq("v4 canon", canon_addr("192.0.2.10"), "192.0.2.10")

    # ---- protobuf strict reader
    t.check("register_peer decodes",
            rd_parse_rendezvous(mk_register_peer()) == "register_peer")
    t.check("punch_hole_request decodes",
            rd_parse_rendezvous(mk_punch_hole_request()) == "punch_hole_request")
    t.check("register_pk decodes", rd_parse_rendezvous(mk_register_pk()) == "register_pk")
    t.check("request_relay decodes (2 byte tag)",
            rd_parse_rendezvous(mk_request_relay()) == "request_relay")
    t.check("garbage rejected", rd_parse_rendezvous(b"\x00\x01\x02\x03\x04") is None)
    t.check("empty rejected", rd_parse_rendezvous(b"") is None)
    t.check("truncated rejected", rd_parse_rendezvous(mk_register_peer()[:-3]) is None)
    t.check("trailing byte rejected", rd_parse_rendezvous(mk_register_peer() + b"\x00") is None)
    t.check("two top level fields rejected",
            rd_parse_rendezvous(mk_register_peer() + mk_register_pk()) is None)
    t.check("server-only oneof rejected (punch_hole=9)",
            rd_parse_rendezvous(mk_pb_rendezvous(9, b"")) is None)
    t.check("field 1 rejected (oneof starts at 6)",
            rd_parse_rendezvous(mk_pb_rendezvous(1, b"")) is None)
    t.check("group wire type rejected", rd_parse_rendezvous(bytes([(6 << 3) | 3])) is None)
    t.check("varint top level rejected", rd_parse_rendezvous(bytes([(6 << 3) | 0, 1])) is None)
    # the hbbs oracle found these: empty or id-less messages must not arm
    t.check("empty inner message rejected (32 00)",
            rd_parse_rendezvous(bytes.fromhex("3200")) is None)
    t.check("register_peer with no id rejected",
            rd_parse_rendezvous(mk_pb_rendezvous(6, bytes([(2 << 3) | 0, 1]))) is None)
    t.check("register_peer with empty id rejected",
            rd_parse_rendezvous(mk_pb_rendezvous(6, mk_pb_string_field(1, ""))) is None)
    t.check("over-declared inner length rejected",
            rd_parse_rendezvous(bytes.fromhex("327f") + mk_register_peer()[2:-2]) is None)
    # The parser deliberately stops at wire validity: an id-only RegisterPk is
    # a well formed message, even though hbbs then refuses to act on it for
    # want of uuid and pk. Detection is "this is RustDesk", not "the server
    # accepted it", so the parser must not import the server's policy checks.
    t.check("id-only register_pk is still wire-valid",
            rd_parse_rendezvous(mk_pb_rendezvous(15, mk_pb_string_field(1, "123456789")))
            == "register_pk")

    # ---- RustDesk TCP codec (bytes_codec.rs)
    for ln in (1, 0x3F, 0x40, 0x3FFF, 0x4000):
        body = b"\xAB" * ln
        framed = rd_encode_tcp_frame(body)
        head_len = (framed[0] & 0x3) + 1
        n = framed[0]
        if head_len > 1:
            n |= framed[1] << 8
        if head_len > 2:
            n |= framed[2] << 16
        if head_len > 3:
            n |= framed[3] << 24
        t.eq("codec roundtrip len %d" % ln, n >> 2, ln)
    t.check("framed register_peer decodes",
            rd_decode_tcp_frame(rd_encode_tcp_frame(mk_register_peer())) == "register_peer")
    t.check("framed length mismatch rejected",
            rd_decode_tcp_frame(rd_encode_tcp_frame(mk_register_peer()) + b"\x00") is None)
    t.check("bare message without frame rejected",
            rd_decode_tcp_frame(mk_register_peer()) is None)

    # ---- TeamViewer frame
    t.eq("tv command", tv_frame_kind(mk_tv_frame("command")), "command")
    t.eq("tv data", tv_frame_kind(mk_tv_frame("data")), "data")
    t.check("tv length disagreement rejected",
            tv_frame_kind(mk_tv_frame("command")[:-3]) is None)
    t.check("tv wrong magic rejected", tv_frame_kind(b"\x16\x03\x01\x00\x10") is None)
    for i in range(4):
        fr = mk_tv_frame(nmap_variant=i)
        t.eq("nmap variant %d len" % i, len(fr), 37)
        t.eq("nmap variant %d kind" % i, tv_frame_kind(fr), "command")
        t.check("nmap variant %d recognised" % i, tv_is_nmap_variant(fr))
    t.check("synthetic frame is not an nmap variant",
            not tv_is_nmap_variant(mk_tv_frame("command")))

    # ---- ScreenConnect preamble
    t.eq("preamble host", sc_parse_preamble(mk_sc_preamble("relay.example.net")),
         "relay.example.net")
    t.eq("preamble ipv6 literal host", sc_parse_preamble(mk_sc_preamble("2001:db8::20")),
         "2001:db8::20")
    t.check("wrong trailer rejected",
            sc_parse_preamble(mk_sc_preamble("relay.example.net",
                                             trailer=b"\x01\x19\x03\x04\xc8\x48\x80\x03")) is None)
    t.check("non-LDH host rejected",
            sc_parse_preamble(mk_sc_preamble("x", raw_host=b"ev\x00il.net")) is None)
    t.check("space in host rejected",
            sc_parse_preamble(mk_sc_preamble("x", raw_host=b"evil net")) is None)
    t.check("zero run violated rejected",
            sc_parse_preamble(bytearray(mk_sc_preamble("a.net"))[:6] + b"\x01"
                              + bytes(mk_sc_preamble("a.net")[7:])) is None)
    t.check("short payload rejected", sc_parse_preamble(SC_PREAMBLE_MAGIC) is None)
    t.check("length-333 not required",
            sc_parse_preamble(mk_sc_preamble("a.example.net", total=0)) == "a.example.net")

    # ---- DNS / TLS / HTTP readers
    q, a = parse_dns(mk_dns_query("instance-abcd12-relay.screenconnect.com"))
    t.eq("dns query name", q, ["instance-abcd12-relay.screenconnect.com"])
    q, a = parse_dns(mk_dns_response("rs-ny.rustdesk.com", "2001:db8:ffff::20"))
    t.eq("dns AAAA answer", a, [("rs-ny.rustdesk.com", "2001:db8:ffff::20")])
    q, a = parse_dns(mk_dns_response("agent-api.atera.com", "198.51.100.20"))
    t.eq("dns A answer", a, [("agent-api.atera.com", "198.51.100.20")])
    t.eq("sni", parse_tls_sni(mk_client_hello("boot-01.net.anydesk.com")),
         "boot-01.net.anydesk.com")
    t.check("sni on non-tls", parse_tls_sni(b"GET / HTTP/1.1\r\n\r\n") is None)
    m = parse_http(mk_http("POST", "/fakeurl.htm", {"User-Agent": "NetSupport Manager/1.3"},
                           b"CMD=POLL&INFO=1&ACK=1"))
    t.eq("http method", m.method, "POST")
    t.eq("http ua", m.headers["user-agent"], "NetSupport Manager/1.3")
    t.check("http on binary", parse_http(mk_tv_frame()) is None)
    path, qd = split_query("/Bin/ScreenConnect.ClientSetup.exe?e=Access&y=Guest&h=evil.net&p=8041")
    t.eq("query path", path, "/Bin/ScreenConnect.ClientSetup.exe")
    t.eq("query h", qd["h"], ["evil.net"])
    t.check("query key not substring matched", "h" not in split_query("/x?hh=1")[1])

    # ---- ledger: open 24 h windows, a bounded archive behind them
    def _f(ts):
        return Finding(code="RMM-001", tool="ScreenConnect", session_class="A",
                       host=V4["client"], first_seen=ts, last_seen=ts)
    led = RmmLedger(cap=3, ttl=10, archive_cap=100)
    for i in range(5):
        led.open(("k", i), _f(1000.0 + i))
    t.eq("ledger cap on open windows", len(led), 3)
    t.eq("capped-out windows go to the archive, not away", len(led.archive), 2)
    t.check("the OLDEST windows were the ones closed early",
            [f.first_seen for f in led.archive] == [1000.0, 1001.0])
    led2 = RmmLedger(cap=10, ttl=10)
    led2.open(("old",), _f(1000.0))
    t.check("a window still open inside its TTL", led2.current(("old",), 1010.0) is not None)
    t.check("a window past its TTL is closed on access", led2.current(("old",), 1011.0) is None)
    t.check("and is marked closed in the archive", led2.archive[0].window_closed)
    led3 = RmmLedger(cap=10, ttl=10)
    led3.open(("b",), _f(1005.0))
    led3.open(("a",), _f(1000.0))          # out of order: a younger window sits in front
    t.check("an out-of-order window still closes on access", led3.current(("a",), 1011.0) is None)
    led4 = RmmLedger(cap=10, ttl=10, archive_cap=2)
    for i in range(5):
        led4.open(("w", i), _f(1000.0))
    led4.sweep(2000.0)
    t.eq("the sweep closes every expired window", len(led4), 0)
    t.eq("the archive keeps only its cap", len(led4.archive), 2)
    t.eq("but counts every window it closed", led4.closed_total, 5)

    # ---- allowlist
    al = Allowlist({"ScreenConnect": {"servers": ["sc.example.net"]}})
    t.check("server suppressed",
            al.suppresses("RMM-001", "A", V4["client"], "sc.example.net", None))
    t.check("sub of allowlisted server suppressed",
            al.suppresses("RMM-001", "A", V4["client"], "a.sc.example.net", None))
    t.check("other server not suppressed",
            al.suppresses("RMM-001", "A", V4["client"], "evil.net", None) is None)
    t.check("lookalike not suppressed",
            al.suppresses("RMM-001", "A", V4["client"], "evilsc.example.net", None) is None)
    al2 = Allowlist({"TeamViewer": None})
    t.check("bare tool key suppresses everywhere",
            al2.suppresses("RMM-006", "B", V4["client"], "x.teamviewer.com", None))
    al3 = Allowlist({"Atera": {"hosts": ["2001:0db8::10"]}})
    t.check("class B host suppressed by canonical v6",
            al3.suppresses("RMM-009", "B", "2001:db8::10", "agent-api.atera.com", None))
    al4 = Allowlist({"ScreenConnect": {"servers": ["198.51.100.20"]}})
    t.check("address allowlist matches",
            al4.suppresses("RMM-001", "A", V4["client"], None, "198.51.100.20"))

    # ---- L2 / L3 parsing
    fr = mk_frame(V4["client"], V4["server"], 1234, 8041, b"hello", vlans=0)
    got = list(iter_packets(fr, 0))
    t.eq("untagged v4 parses", got[0][5], b"hello")
    fr1 = mk_frame(V4["client"], V4["server"], 1234, 8041, b"hello", vlans=1)
    t.eq("one vlan tag skipped", list(iter_packets(fr1, 0))[0][5], b"hello")
    fr2 = mk_frame(V4["client"], V4["server"], 1234, 8041, b"hello", vlans=2)
    t.eq("two vlan tags skipped", list(iter_packets(fr2, 0))[0][5], b"hello")
    fr6 = mk_frame(V6["client"], V6["server"], 1234, 8041, b"hello")
    g6 = list(iter_packets(fr6, 0))
    t.eq("v6 parses", g6[0][5], b"hello")
    t.eq("v6 src", g6[0][1], V6["client"])
    fre = mk_v6_with_ext(V6["client"], V6["server"], 1234, 8041, b"hello")
    ge = list(iter_packets(fre, 0))
    t.check("v6 routing ext header walked", ge and ge[0][5] == b"hello")
    fru = mk_frame(V4["client"], V4["resolver"], 5353, 53, mk_dns_query("x.atera.com"), proto="udp")
    t.eq("udp parses", list(iter_packets(fru, 0))[0][0], "udp")

    # ---- strict ASCII integers (the fuzzer's crash)
    t.eq("ascii_uint reads ASCII digits", ascii_uint("8041"), 8041)
    t.check("ascii_uint refuses superscript two", ascii_uint("\u00b200") is None)
    t.check("ascii_uint refuses superscript one", ascii_uint("\u00b9") is None)
    t.check("ascii_uint refuses Arabic-Indic digits", ascii_uint("\u0663") is None)
    t.check("ascii_uint refuses empty and signed", ascii_uint("") is None and ascii_uint("-1") is None)
    t.check("an HTTP status of \u00b200 is not HTTP, and does not raise",
            parse_http(b"HTTP/1.1 \xb200 OK\r\nServer: x\r\n\r\n") is None)
    det = _det()
    feed_frame(det, mk_frame(V4["client"], V4["server"], 44200, 80,
                             b"GET /Bin/ScreenConnect.ClientSetup.exe?h=evil.example.net&p=\xb9"
                             b" HTTP/1.1\r\nHost: x.example.net\r\n\r\n"), 1700000100.0)
    f = list(det.findings.values())
    t.check("an installer URL with p=\u00b9 still fires, without a port", f and f[0].port == 80)

    # ---- the guard: one bad frame is skipped and counted, never fatal
    det = _det()
    saved_obs = RmmWatch.observe

    def boom(self, *a, **k):
        raise ValueError("forced")
    RmmWatch.observe = boom
    try:
        safe_feed(det, mk_frame(V4["client"], V4["server"], 44210, 443, b"x"), 1700000100.0)
        safe_feed(det, mk_frame(V4["client"], V4["server"], 44211, 443, b"x"), 1700000100.1)
    finally:
        RmmWatch.observe = saved_obs
    t.eq("safe_feed counts the failing site", sum(det.errors.values()), 2)
    t.eq("as one site", len(det.errors), 1)
    safe_feed(det, mk_frame(V4["client"], V4["server"], 44212, 443,
                            mk_sc_preamble("relay.example.net")), 1700000100.2)
    t.eq("and the next frame is still processed", _codes(det), ["RMM-001"])
    t.eq("the report carries the error count",
         sum(det.report()["errors"].values()), 2)

    # ---- one name is one sighting per DNS message
    det = _feed(_det(), [mk_frame(V4["client"], V4["resolver"], 44220, 53,
                                  mk_dns_query("boot-01.net.anydesk.com"), proto="udp"),
                         mk_frame(V4["resolver"], V4["client"], 53, 44220,
                                  mk_dns_response("boot-01.net.anydesk.com", "198.51.100.9"),
                                  proto="udp")])
    t.eq("a lookup seen both ways is two sightings, not three",
         list(det.findings.values())[0].sessions, 2)

    # ---- RustDesk roles come from the port, not the sender
    kx = rd_encode_tcp_frame(mk_pb_rendezvous(25, mk_pb_string_field(1, "S" * 64)))
    det = _feed(_det(), [mk_frame(V4["server"], V4["client"], RD_RENDEZVOUS_PORT, 51100, kx)])
    f = list(det.findings.values())[0]
    t.eq("server-first KeyExchange is credited to the client", f.host, V4["client"])
    t.eq("and names the RustDesk server as the server", f.server_addr, V4["server"])
    t.eq("on the server's port", f.port, RD_RENDEZVOUS_PORT)

    # ---- streaming hook used by live capture
    seen = []
    det = _det()
    det.on_new_finding = seen.append
    _feed(det, [mk_frame(V4["client"], V4["server"], 44100 + i, 443,
                         mk_sc_preamble("relay.example.net")) for i in range(3)])
    t.eq("stream hook fires once for a new finding, not per session", len(seen), 1)
    _feed(det, [mk_frame(V4["client"], V4["server"], 44110, 443,
                         mk_client_hello("boot-01.net.anydesk.com"))])
    t.eq("stream hook fires again for a different finding", len(seen), 2)
    t.check("streamed line names the code and the host",
            "RMM-007" in format_finding_line(seen[1]) and V4["client"] in format_finding_line(seen[1]))

    # ---- pcap reader and link-layer normalisation
    import tempfile
    eth = mk_frame(V4["client"], V4["server"], 44000, 443, mk_sc_preamble("relay.example.net"))
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as fh:
        tmp = fh.name
    write_pcap(tmp, [eth])
    frames = list(read_pcap_frames(tmp))
    t.eq("pcap reader frame count", len(frames), 1)
    t.eq("pcap reader link type", frames[0][0], DLT_EN10MB)
    t.eq("pcap reader payload", frames[0][2], eth)
    det = _det()
    t.eq("pcap end to end", run_pcap(det, tmp), 1)
    t.eq("pcap end to end finds the preamble", _codes(det), ["RMM-001"])
    os.unlink(tmp)
    ip_only = eth[14:]
    t.eq("raw IP normalised to ethernet",
         list(iter_packets(_to_ethernet(DLT_RAW, ip_only), 0))[0][5],
         list(iter_packets(eth, 0))[0][5])
    # Linux SLL: 16 byte header, protocol type at offset 14, payload at 16
    sll = b"\x00" * 14 + struct.pack("!H", 0x0800) + ip_only
    t.eq("linux SLL normalised to ethernet",
         list(iter_packets(_to_ethernet(DLT_LINUX_SLL, sll), 0))[0][5],
         list(iter_packets(eth, 0))[0][5])
    _pcapng_selftests(t)
    _nezha_selftests(t)
    _manageengine_selftests(t)

    return t.done(quiet)


# ---------------------------------------------------------------------------
# Data-file codes: one or two representative names each, taken from the
# entry's own source. Shared by the scenarios, the isolation check and the bite.
# ---------------------------------------------------------------------------

DATA_POSITIVES = {
    "RMM-010": ["remoteassistance.support.services.microsoft.com",
                "relay.support.services.microsoft.com"],
    "RMM-011": ["app.ninjarmm.com", "agent-app.ninjaone.com"],
    "RMM-012": ["concord-ips.centrastage.net", "tunnel.rmm.datto.com"],
    "RMM-013": ["dispatcher1.vsax.net", "license.kaseya.net"],
    "RMM-014": ["rd-us-east-1-2.pulseway.com", "acme.pulseway.com"],
    "RMM-015": ["us.remote.app.action1.com", "eu-cdn-action1-com.b-cdn.net"],
    "RMM-016": ["upload1.am.remote.management", "upload1asia.system-monitor.com"],
    "RMM-017": ["app.pdq.com"],
    "RMM-018": ["api.syncromsp.com", "app.kabuto.io"],
    "RMM-019": ["acme.api.splashtop.com"],
    "RMM-020": ["agents.level.io", "online.level.io"],
    "RMM-021": ["acme.itsm-us1.comodo.com", "rtdc-relay-0.cmdm.comodo.com"],
    "RMM-022": ["web1.remotepc.com"],
}

# Names the retired RMM-099 used to carry. Each must now fire its own code.
RECODE_NAMES = {
    "app.pdq.com": "RMM-017", "portal.pdq.com": "RMM-017",
    "acme.syncroapi.com": "RMM-018", "syncro-live.syncromsp.com": "RMM-018",
    "updates.kabutoservices.com": "RMM-018", "acme.api.splashtop.com": "RMM-019",
}

# Every one of these must stay silent, in both families.
DATA_NEGATIVE_NAMES = [
    # Quick Assist: exact means exact, and the shared Microsoft estate never arms
    "support.services.microsoft.com",
    "foo.remoteassistance.support.services.microsoft.com",
    "xremoteassistance.support.services.microsoft.com",
    "remoteassistance.support.services.microsoft.com.evil.net",
    "remoteassistanceprodacs.communication.azure.com",
    "login.microsoftonline.com", "edge.skype.com", "turn.azure.com",
    "v10.events.data.microsoft.com",
    # lookalikes
    "evil-ninjarmm.com", "ninjarmm.com.evil.net", "xpulseway.com",
    "pulseway.com.evil.net", "evil-level.io",
    # the vendor's own website and docs
    "ninjaone.com", "www.ninjaone.com", "www.pulseway.com", "www.action1.com",
    "rmm.datto.com", "www.pdq.com", "docs.syncromsp.com", "www.splashtop.com",
    "docs.level.io", "level.io", "www.remotepc.com",
    # a vendor's OTHER products, which are never armed
    "dlt-rly-tracker-4.datto.com",                    # Datto backup
    "cdn-notary.pub.prd.cdo.system-monitor.com",      # N-able N-central
    "swi-rc.cdn-sw.net", "acme.mspa.n-able.com",      # Take Control (shared)
    "download.comodo.com", "fls.security.comodo.com",  # Comodo Client Security
    "www.itarian.com",                                # ITarian's website
    "www.kaseya.com", "acme.kaseya.net",              # Kaseya, not VSA-pinned
    # shared third-party infrastructure
    "global.turn.twilio.com", "acme-cdn.b-cdn.net", "ps.pndsn.com",
]


# ---------------------------------------------------------------------------
# Scenario table - shared by the conformance tier and the v6 parity tier so
# that every fixture is replayed over both families from one definition.
# ---------------------------------------------------------------------------


def mk_client_hello_nosni():
    """A ClientHello with no server_name extension: what a client dialling an IP sends."""
    body = b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\x00\x02\xc0\x2f" + b"\x01\x00" + b"\x00\x00"
    return _rec(0x16, _hs(1, body), ver=b"\x03\x01")


def _me_neg(A, flight, port=8383):
    sp = 41100
    return [mk_frame(A["client"], A["server"], sp, port, mk_client_hello("ec.example.net"))] + \
        [mk_frame(A["server"], A["client"], port, sp, p) for p in flight]


def scenarios(fam):
    A = V6 if fam == "v6" else V4
    c, s, r = A["client"], A["server"], A["resolver"]
    out = []
    # Every fixture gets its own ephemeral port. Sharing one 4-tuple across
    # fixtures made a TCP reassembler read the later ClientHellos and requests
    # as retransmissions of the first and drop them, which is how the xcheck
    # tier first disagreed with tshark.
    ctr = [50000]

    def _port():
        ctr[0] += 1
        return ctr[0]

    def dnsq(name):
        return mk_frame(c, r, _port(), 53, mk_dns_query(name), proto="udp")

    def dnsa(name, addr=None):
        return mk_frame(r, c, 53, _port(), mk_dns_response(name, addr or s), proto="udp")

    def sni(name, port=443):
        return mk_frame(c, s, _port(), port, mk_client_hello(name))

    def http(target, headers, body=b"", port=80, method="GET"):
        return mk_frame(c, s, _port(), port, mk_http(method, target, headers, body))

    def http_exchange(target, req_headers, resp_headers, port=443, method="POST"):
        """A request and its response on ONE stream.

        Two things a response-only fixture got wrong, both found by the xcheck
        tier disagreeing with tshark: a TCP-aware oracle will not call a lone
        response HTTP with no request on that stream to pair it with, and a
        response with no Content-Length and no FIN leaves the oracle waiting
        for a body that never arrives. The request here is deliberately neutral
        so that only the server-header leg can fire.
        """
        sp = _port()
        rh = dict(req_headers); rh.setdefault("Content-Length", "0")
        ph = dict(resp_headers); ph.setdefault("Content-Length", "0")
        return [mk_frame(c, s, sp, port, mk_http(method, target, rh)),
                mk_frame(s, c, port, sp, mk_http_resp(200, ph))]

    # --- RMM-001 ScreenConnect
    out.append(("sc_relay_preamble_selfhosted",
                [mk_frame(c, s, 40010, 443, mk_sc_preamble("luegner.example.net"))],
                {"RMM-001": ("A", {"nonstandard_port", "preamble_333"})}))
    out.append(("sc_relay_preamble_default_port",
                [mk_frame(c, s, 40011, SC_RELAY_DEFAULT_PORT, mk_sc_preamble("relay.example.net"))],
                {"RMM-001": ("A", set())}))
    out.append(("sc_relay_preamble_ip_literal",
                [mk_frame(c, s, 40012, 443, mk_sc_preamble(s))],
                {"RMM-001": ("A", {"bare_ip_server"})}))
    out.append(("sc_relay_preamble_cloud_is_class_b",
                [mk_frame(c, s, 40013, 443,
                          mk_sc_preamble("instance-p2rjal-relay.screenconnect.com"))],
                {"RMM-001": ("B", {"cloud_trial_relay"})}))
    out.append(("sc_relay_preamble_dyndns",
                [mk_frame(c, s, 40014, 443, mk_sc_preamble("evilrelay.zapto.org"))],
                {"RMM-001": ("A", {"dyndns_server"})}))
    out.append(("sc_installer_http_attacker",
                [http("/Bin/ScreenConnect.ClientSetup.msi?e=Access&y=Guest&h=evil.example.net&p=8041&k=AAAA",
                      {"Host": "stage.example.net"})],
                {"RMM-001": ("A", {"installer_download", "unattended_access",
                                   "guest_process_type", "installer_relay_param",
                                   "vendor_bin_path"})}))
    out.append(("sc_cloud_name_dns",
                [dnsq("instance-qxrc57-relay.screenconnect.com")],
                {"RMM-001": ("B", {"cloud_trial_relay", "dns_only"})}))
    out.append(("sc_cloud_name_sni",
                [sni("avertex.screenconnect.com")],
                {"RMM-001": ("B", {"connection_seen"})}))

    # --- RMM-002 NetSupport
    out.append(("ns_client_poll",
                [http("/fakeurl.htm", {"Host": "gw.example.net",
                                       "User-Agent": "NetSupport Manager/1.3",
                                       "Content-Type": "application/x-www-form-urlencoded"},
                      b"CMD=POLL&INFO=1&ACK=1", method="POST")],
                {"RMM-002": ("A", {"cmd_poll", "fakeurl_path", "cleartext_http"})}))
    out.append(("ns_client_encd_cleartext",
                [http("/fakeurl.htm", {"Host": "gw.example.net",
                                       "User-Agent": "NetSupport Manager/1.3"},
                      b"CMD=ENCD&ES=1&DATA=AAAABBBBCCCC", method="POST")],
                {"RMM-002": ("A", {"cmd_encd", "cmd_encd_cleartext"})}))
    # Censys reports NetSupport gateways serving plaintext HTTP on 443, so the
    # fixture sits on 443 on purpose: a rule armed on port 80 would miss it.
    out.append(("ns_gateway_server_header",
                http_exchange("/fakeurl.htm", {"Host": "gw.example.net"},
                              {"Server": "NetSupport Gateway/1.92 (Windows NT)"},
                              port=443),
                {"RMM-002": ("A", {"cleartext_http"})}))

    # --- RMM-003 RustDesk
    out.append(("rd_udp_register_peer",
                [mk_frame(c, s, 40020, RD_RENDEZVOUS_PORT, mk_register_peer(), proto="udp")],
                {"RMM-003": ("A", {"oneof:register_peer", "bare_ip_server"})}))
    out.append(("rd_tcp_request_relay",
                [mk_frame(c, s, 40021, RD_RELAY_PORT,
                          rd_encode_tcp_frame(mk_request_relay()))],
                {"RMM-003": ("A", {"oneof:request_relay"})}))
    out.append(("rd_vendor_cloud_is_class_b",
                [dnsa("rs-ny.rustdesk.com"),
                 mk_frame(c, s, 40022, RD_RENDEZVOUS_PORT, mk_punch_hole_request(), proto="udp")],
                {"RMM-003": ("B", {"oneof:punch_hole_request"})}))
    # the client's TCP mode (proxy, WebSocket or UDP disabled): the server opens
    # with a plaintext KeyExchange from 21116, the client answers with one,
    # then the stream is encrypted (rustdesk src/common.rs key_exchange)
    _kp = _port()
    out.append(("rd_tcp_mode_key_exchange_server_first",
                [mk_frame(s, c, RD_RENDEZVOUS_PORT, _kp, rd_encode_tcp_frame(
                    mk_pb_rendezvous(25, mk_pb_string_field(1, "S" * 64)))),
                 mk_frame(c, s, _kp, RD_RENDEZVOUS_PORT, rd_encode_tcp_frame(
                     mk_pb_rendezvous(25, mk_pb_string_field(1, "A" * 32)
                                      + mk_pb_string_field(1, "B" * 48))))],
                {"RMM-003": ("A", {"oneof:key_exchange"})}))
    out.append(("rd_websocket_id_path",
                [http("/ws/id", {"Host": "rd.example.net", "Upgrade": "websocket",
                                 "Connection": "Upgrade"})],
                {"RMM-003": ("A", {"ws_transport", "path:/ws/id"})}))
    out.append(("rd_websocket_relay_vendor",
                [http("/ws/relay", {"Host": "rs-ny.rustdesk.com", "Upgrade": "websocket"})],
                {"RMM-003": ("B", {"ws_transport", "path:/ws/relay"})}))

    # --- RMM-005 MeshCentral
    out.append(("mc_agent_ws_upgrade",
                [http("/agent.ashx", {"Host": "mesh.example.net", "Upgrade": "websocket",
                                      "Connection": "Upgrade"})],
                {"RMM-005": ("A", {"agent_ws_upgrade"})}))
    out.append(("mc_agent_download",
                [http("/meshagents?id=3", {"Host": "mesh.example.net"})],
                {"RMM-005": ("A", {"agent_download"})}))

    # --- RMM-006 TeamViewer
    out.append(("tv_vendor_name",
                [dnsq("master1.teamviewer.com")],
                {"RMM-006": ("B", {"dns_only"})}))
    out.append(("tv_5938_magic",
                [mk_frame(s, c, TV_PORT, 40030, mk_tv_frame(nmap_variant=0))],
                {"RMM-006": ("B", {"magic:command", "nmap_variant_frame"})}))
    out.append(("tv_5938_data_magic",
                [mk_frame(c, s, 40031, TV_PORT, mk_tv_frame("data"))],
                {"RMM-006": ("B", {"magic:data"})}))

    # --- RMM-007 AnyDesk
    out.append(("ad_vendor_name_sni",
                [sni("boot-01.net.anydesk.com")],
                {"RMM-007": ("B", {"connection_seen"})}))

    # --- RMM-008 LogMeIn / GoTo
    out.append(("lmi_rescue_name",
                [dnsq("console.logmeinrescue.com")],
                {"RMM-008": ("B", {"dns_only"})}))
    out.append(("goto_resolve_name",
                [sni("console.gotoresolve.com")],
                {"RMM-008": ("B", {"connection_seen"})}))

    # --- RMM-009 Atera
    out.append(("atera_agent_api",
                [sni("agent-api.atera.com")],
                {"RMM-009": ("B", {"connection_seen"})}))

    # --- RMM-010 to RMM-022: every leg of the shared name matcher, per code.
    # A query, an A answer, an AAAA answer (record type is independent of the
    # transport family, so both run in both families), a ClientHello, and a
    # ClientHello in mixed case with a trailing dot. Each must fire its own
    # code and no other - the "no extra codes" check is the isolation test.
    for code in sorted(DATA_POSITIVES):
        names = DATA_POSITIVES[code]
        first, last = names[0], names[-1]
        qa_extra = {"shared_with_remote_help"} if first.startswith("remoteassistance.") else set()
        low = code.lower().replace("-", "")
        out.append(("%s_dns_query" % low, [dnsq(first)],
                    {code: ("B", {"dns_only"} | qa_extra)}))
        out.append(("%s_dns_a_answer" % low, [dnsa(last, "198.51.100.77")],
                    {code: ("B", {"dns_only"})}))
        out.append(("%s_dns_aaaa_answer" % low, [dnsa(last, "2001:db8:ffff::77")],
                    {code: ("B", {"dns_only"})}))
        out.append(("%s_sni" % low, [sni(last)],
                    {code: ("B", {"connection_seen"})}))
        mixed = "".join(ch.upper() if i % 2 else ch for i, ch in enumerate(first)) + "."
        out.append(("%s_sni_mixed_case_trailing_dot" % low, [sni(mixed)],
                    {code: ("B", {"connection_seen"} | qa_extra)}))
    # the shared rd-<region>-<n> shape must not cross between VSA 10 and Pulseway
    out.append(("isolation_vsax_rd_host", [sni("rd-sa-east-1-2.vsax.net")],
                {"RMM-013": ("B", {"connection_seen"})}))
    out.append(("isolation_pulseway_rd_host", [sni("rd-sa-east-1-2.pulseway.com")],
                {"RMM-014": ("B", {"connection_seen"})}))
    # the names RMM-099 used to carry now fire their own codes
    for name, code in sorted(RECODE_NAMES.items()):
        out.append(("recode_%s" % name.replace(".", "_"), [sni(name)],
                    {code: ("B", {"connection_seen"})}))

    # --- RMM-023 Nezha: cleartext gRPC (h2c) to the dashboard
    def nz(port, blob, cuts=()):
        sp = _port()
        parts, last = [], 0
        for cut in list(cuts) + [len(blob)]:
            parts.append(blob[last:cut])
            last = cut
        return [mk_frame(c, s, sp, port, part) for part in parts if part]
    out.append(("nz_agent_report_state",
                nz(NZ_DEFAULT_PORT, mk_nezha_client()),
                {"RMM-023": ("A", {"cleartext_grpc", "method:ReportSystemState",
                                   "agent_secret_in_clear"})}))
    out.append(("nz_iostream_is_interactive",
                nz(NZ_DEFAULT_PORT, mk_nezha_client(("ReportSystemState", "RequestTask",
                                                     "IOStream"))),
                {"RMM-023": ("A", {"method:IOStream", "interactive_session",
                                   "method:RequestTask"})}))
    out.append(("nz_raw_literals_never_indexed_other_port",
                nz(443, mk_nezha_client(("ReportSystemInfo2",), huff=False, mode="never")),
                {"RMM-023": ("A", {"method:ReportSystemInfo2", "nonstandard_port"})}))
    out.append(("nz_without_indexing_split_mid_frame",
                nz(NZ_DEFAULT_PORT, mk_nezha_client(("ReportSystemInfo", "ReportGeoIP"),
                                                    mode="plain"), cuts=(10, 31, 60)),
                {"RMM-023": ("A", {"method:ReportSystemInfo", "method:ReportGeoIP"})}))
    out.append(("nz_ip_literal_authority",
                nz(NZ_DEFAULT_PORT, mk_nezha_client(
                    authority=("[%s]:8008" % s) if ":" in s else ("%s:8008" % s))),
                {"RMM-023": ("A", {"cleartext_grpc"})}))
    # --- RMM-024 ManageEngine agent server
    def me(flight, port=8383, client_sni="ec.example.net"):
        sp = _port()
        fr = []
        if client_sni is not False:
            fr.append(mk_frame(c, s, sp, port, mk_client_hello(client_sni) if client_sni
                               else mk_client_hello_nosni()))
        return fr + [mk_frame(s, c, port, sp, p) for p in flight]
    out.append(("me_cert_one_packet", me(mk_me_server_flight()), {"RMM-024": ("A", set())}))
    out.append(("me_cert_after_server_hello_in_earlier_packet",
                me(mk_me_server_flight(split=True)), {"RMM-024": ("A", set())}))
    out.append(("me_cert_same_server_8383_and_off_port",
                me(mk_me_server_flight()) + me(mk_me_server_flight(), port=9443),
                {"RMM-024": ("A", {"nonstandard_port"})}))
    out.append(("me_cert_msp_edition_port", me(mk_me_server_flight(), port=8041),
                {"RMM-024": ("A", set())}))
    out.append(("me_cert_no_client_name_is_bare_ip", me(mk_me_server_flight(), client_sni=""),
                {"RMM-024": ("A", {"bare_ip_server"})}))
    out.append(("me_cert_names_as_bmpstring", me(mk_me_server_flight(tag=0x1e)),
                {"RMM-024": ("A", set())}))
    out.append(("me_cert_leaf_before_its_ca", me(mk_me_server_flight(
                chain=(mk_der_cert(ME_ISSUER_CN, ME_ISSUER_CN),))), {"RMM-024": ("A", set())}))
    for name in ("endpointcentral-agent7.manageengine.com",
                 "endpointcentral-agentp12.manageengine.com"):
        out.append(("me_cloud_dns_%s" % name.split(".")[0], [dnsq(name)],
                    {"RMM-024": ("B", {"dns_only"})}))
        out.append(("me_cloud_sni_%s" % name.split(".")[0], [sni(name)],
                    {"RMM-024": ("B", {"connection_seen"})}))
    out.append(("me_cloud_mixed_case_trailing_dot", [sni("EndpointCentral-Agent3.ManageEngine.com.")],
                {"RMM-024": ("B", {"connection_seen"})}))
    out.append(("me_http_secure_comm_details",
                [http("/client-data/1001/server-certificates/SecureCommDetailsV2.json",
                      {"Host": "ec.example.net:8020"}, port=8020)],
                {"RMM-024": ("A", {"cleartext_http"})}))
    out.append(("me_http_off_port",
                [http("/client-data/7/server-certificates/SecureCommDetailsV2.json?x=1",
                      {"Host": "198.51.100.9"}, port=8080)],
                {"RMM-024": ("A", {"cleartext_http", "nonstandard_port", "bare_ip_server"})}))

    out.append(("nz_unlisted_method_still_the_service",
                nz(NZ_DEFAULT_PORT, mk_nezha_client(("ReportSomethingNew",), secret="")),
                {"RMM-023": ("A", {"method_unlisted"})}))

    return out


NEGATIVES = [
    # (label, frames builder taking the family dict)
    ("sc_preamble_wrong_trailer",
     lambda A: [mk_frame(A["client"], A["server"], 41000, 443,
                         mk_sc_preamble("a.example.net",
                                        trailer=b"\x01\x19\x03\x04\xc8\x48\x80\x03"))]),
    ("sc_preamble_non_ldh_host",
     lambda A: [mk_frame(A["client"], A["server"], 41001, 443,
                         mk_sc_preamble("x", raw_host=b"ev\x00il.example.net"))]),
    ("sc_installer_without_file_name",
     lambda A: [mk_frame(A["client"], A["server"], 41002, 80,
                         mk_http("GET", "/Bin/other.exe?h=evil.net", {"Host": "x.example.net"}))]),
    ("netsupportive_user_agent",
     lambda A: [mk_frame(A["client"], A["server"], 41003, 80,
                         mk_http("POST", "/x", {"Host": "y.example.net",
                                                "User-Agent": "NetSupportive/1.0"}, ))]),
    ("lookalike_evil_anydesk",
     lambda A: [mk_frame(A["client"], A["server"], 41004, 443,
                         mk_client_hello("evil-anydesk.com"))]),
    ("lookalike_anydesk_suffixed",
     lambda A: [mk_frame(A["client"], A["server"], 41005, 443,
                         mk_client_hello("anydesk.com.evil.net"))]),
    ("lookalike_notteamviewer",
     lambda A: [mk_frame(A["client"], A["resolver"], 41006, 53,
                         mk_dns_query("notteamviewer.com"), proto="udp")]),
    ("random_binary_on_5938",
     lambda A: [mk_frame(A["client"], A["server"], 41007, TV_PORT, b"\x00" * 64)]),
    ("tv_magic_off_port_alone",
     lambda A: [mk_frame(A["client"], A["server"], 41008, 1234, mk_tv_frame("command"))]),
    ("garbage_protobuf_on_21116",
     lambda A: [mk_frame(A["client"], A["server"], 41009, RD_RENDEZVOUS_PORT,
                         b"\xff\xff\xff\xff\xff", proto="udp")]),
    ("truncated_protobuf_on_21116",
     lambda A: [mk_frame(A["client"], A["server"], 41010, RD_RENDEZVOUS_PORT,
                         mk_register_peer()[:-2], proto="udp")]),
    ("rendezvous_message_off_port",
     lambda A: [mk_frame(A["client"], A["server"], 41011, 9999,
                         mk_register_peer(), proto="udp")]),
    ("agent_ashx_without_upgrade",
     lambda A: [mk_frame(A["client"], A["server"], 41012, 80,
                         mk_http("GET", "/agent.ashx", {"Host": "m.example.net"}))]),
    ("ws_id_without_upgrade",
     lambda A: [mk_frame(A["client"], A["server"], 41013, 80,
                         mk_http("GET", "/ws/id", {"Host": "m.example.net"}))]),
    ("ordinary_https_sni",
     lambda A: [mk_frame(A["client"], A["server"], 41014, 443,
                         mk_client_hello("www.example.com"))]),
    ("ordinary_http_get",
     lambda A: [mk_frame(A["client"], A["server"], 41015, 80,
                         mk_http("GET", "/index.html", {"Host": "www.example.com",
                                                        "User-Agent": "Mozilla/5.0"}))]),
] + [
    # each negative on its own ports: one shared 4-tuple made tshark read the
    # later ClientHellos as retransmissions, the same trap the first xcheck
    # round caught in the scenario table
    ("data_negative_%s" % _n.replace(".", "_").replace("-", "_"),
     (lambda name, port: lambda A: [mk_frame(A["client"], A["server"], port, 443,
                                             mk_client_hello(name)),
                                    mk_frame(A["client"], A["resolver"], port + 1, 53,
                                             mk_dns_query(name), proto="udp")])(_n, 46000 + 2 * _i))
    for _i, _n in enumerate(DATA_NEGATIVE_NAMES)
] + [
    # RMM-024: names must be exact, both of them, in the leaf, over TLS 1.2
    ("me_subject_without_issuer",
     lambda A: _me_neg(A, mk_me_server_flight(issuer="Some Other CA"))),
    ("me_issuer_without_subject",
     lambda A: _me_neg(A, mk_me_server_flight(subject="intranet.example.net"))),
    ("me_name_only_contains_the_string",
     lambda A: _me_neg(A, mk_me_server_flight(subject="ManageEngine Labs"))),
    ("me_issuer_only_contains_the_string",
     lambda A: _me_neg(A, mk_me_server_flight(issuer="ManageEngineCA Test"))),
    ("me_names_only_in_the_ca_certificate",
     lambda A: _me_neg(A, mk_me_server_flight(leaf=mk_der_cert("www.example.net", "Example CA"),
                                              chain=(mk_der_cert(ME_SUBJECT_CN, ME_ISSUER_CN),)))),
    ("me_tls13_same_certificate", lambda A: _me_neg(A, mk_me_server_flight(tls13=True))),
    ("me_8383_other_certificate",
     lambda A: _me_neg(A, mk_me_server_flight(subject="ec.example.net", issuer="R11"))),
    ("me_certificate_cut_before_the_subject",
     lambda A: _me_neg(A, [p[:p.find(b"ManageEngineCA") + 20] for p in mk_me_server_flight()])),
    ("me_oversized_der_length",
     lambda A: _me_neg(A, [p.replace(b"\x31\x15\x30\x13\x06\x03\x55\x04\x03\x0c\x0cManageEngine",
                                     b"\x31\x7f\x30\x13\x06\x03\x55\x04\x03\x0c\x0cManageEngine")
                           for p in mk_me_server_flight()])),
    ("me_client_sends_the_certificate",
     lambda A: [mk_frame(A["client"], A["server"], 41110, 8383,
                         _rec(0x16, mk_certificate_msg(mk_der_cert(ME_SUBJECT_CN, ME_ISSUER_CN))))]),
    ("me_cloud_apex_and_neighbours",
     lambda A: [mk_frame(A["client"], A["server"], 41120 + i, 443, mk_client_hello(n))
                for i, n in enumerate(("www.manageengine.com",
                                       "endpointcentral-agent.manageengine.com",
                                       "endpointcentral-agent123.manageengine.com",
                                       "endpointcentral-agent7.manageengine.com.example.net",
                                       "desktopcentral.manageengine.com"))]),
    ("me_http_path_not_numbered",
     lambda A: [mk_frame(A["client"], A["server"], 41130, 8020,
                         mk_http("GET", "/client-data/abc/server-certificates/SecureCommDetailsV2.json",
                                 {"Host": "ec.example.net"}))]),
    ("nz_other_grpc_service_on_8008",
     lambda A: [mk_frame(A["client"], A["server"], 41020, NZ_DEFAULT_PORT,
                         mk_nezha_client(("/helloworld.Greeter/SayHello",)))]),
    ("nz_path_without_grpc",
     lambda A: [mk_frame(A["client"], A["server"], 41021, NZ_DEFAULT_PORT,
                         mk_nezha_client(grpc=False))]),
    ("nz_mid_connection_without_preface",
     lambda A: [mk_frame(A["client"], A["server"], 41022, NZ_DEFAULT_PORT,
                         mk_nezha_client()[len(H2_PREFACE):])]),
    ("nz_ordinary_h2c_web_request",
     lambda A: [mk_frame(A["client"], A["server"], 41023, 80,
                         H2_PREFACE + h2_frame(4, 0, 0) + h2_frame(1, 0x05, 1,
                         HpackEncoder().encode([(":method", "GET"), (":scheme", "http"),
                                                (":path", "/"), (":authority", "www.example.net")])))]),
    ("nz_path_over_http1",
     lambda A: [mk_frame(A["client"], A["server"], 41024, NZ_DEFAULT_PORT,
                         mk_http("POST", NZ_SERVICE_PREFIX + "ReportSystemState",
                                 {"Host": "nz.example.net", "Content-Type": "application/grpc"}))]),
    ("simplehelp_path_does_not_fire",
     lambda A: [mk_frame(A["client"], A["server"], 41016, 80,
                         mk_http("GET", "/tools/..%2F..%2Fserverconfig.xml",
                                 {"Host": "sh.example.net"}))]),
]


def _run_scenarios(t, fam):
    A = V6 if fam == "v6" else V4
    for label, frames, expect in scenarios(fam):
        det = _feed(_det(), frames)
        got = {}
        for f in det.findings.values():
            got[f.code] = (f.session_class, set(f.annotations))
        for code, (klass, anns) in expect.items():
            if not t.check("%s/%s: %s fires" % (fam, label, code), code in got):
                continue
            t.eq("%s/%s: %s class" % (fam, label, code), got[code][0], klass)
            missing = anns - got[code][1]
            t.check("%s/%s: %s annotations missing %s" % (fam, label, code, sorted(missing)),
                    not missing)
        extra = set(got) - set(expect)
        t.check("%s/%s: no extra codes %s" % (fam, label, sorted(extra)), not extra)

    for label, build in NEGATIVES:
        det = _feed(_det(), build(A))
        t.check("%s/negative %s stays silent (got %s)" % (fam, label, _codes(det)),
                not det.findings)


def tier_conformance(quiet=False):
    t = Tier("conformance")
    _run_scenarios(t, "v4")
    return t.done(quiet)


def tier_v6_parity(quiet=False):
    t = Tier("v6-parity")
    _run_scenarios(t, "v6")
    # and the same fixtures behind an IPv6 extension header
    det = _feed(_det(), [mk_v6_with_ext(V6["client"], V6["server"], 42000, 443,
                                        mk_sc_preamble("relay.example.net"))])
    t.check("preamble seen behind a v6 routing header", _codes(det) == ["RMM-001"])
    det = _feed(_det(), [mk_v6_with_ext(V6["client"], V6["resolver"], 42001, 53,
                                        mk_dns_query("agent-api.atera.com"), proto="udp")])
    t.check("dns seen behind a v6 routing header", _codes(det) == ["RMM-009"])
    # extension-header chains, each one measured rather than assumed
    det = _feed(_det(), [mk_v6_with_chain(V6["client"], V6["server"], 42010, 443,
                                          mk_sc_preamble("relay.example.net"),
                                          chain=(0, 43))])
    t.eq("hop-by-hop then routing is walked", _codes(det), ["RMM-001"])
    det = _feed(_det(), [mk_v6_with_chain(V6["client"], V6["server"], 42011, 443,
                                          mk_sc_preamble("relay.example.net"),
                                          chain=(0, 43, 60))])
    t.eq("three header chain is walked", _codes(det), ["RMM-001"])
    det = _feed(_det(), [mk_v6_with_chain(V6["client"], V6["server"], 42012, 443,
                                          mk_sc_preamble("relay.example.net"),
                                          chain=(), frag_offset=0)])
    t.eq("first fragment is read", _codes(det), ["RMM-001"])
    det = _feed(_det(), [mk_v6_with_chain(V6["client"], V6["server"], 42013, 443,
                                          mk_sc_preamble("relay.example.net"),
                                          chain=(), frag_offset=185)])
    t.eq("non-first fragment carries no transport header and is dropped",
         _codes(det), [])
    det = _feed(_det(), [mk_v6_with_chain(V6["client"], V6["server"], 42014, 443,
                                          mk_sc_preamble("relay.example.net"),
                                          chain=(51,))])
    t.eq("ESP payload is opaque and is not guessed at", _codes(det), [])
    det = _feed(_det(), [mk_frame(V6["client"], V6["resolver"], 42015, 53,
                                  mk_dns_query("agent-api.atera.com"),
                                  proto="udp", vlans=2)])
    t.eq("two vlan tags plus IPv6 is read", _codes(det), ["RMM-009"])

    # parity of the outputs themselves: same fixture, both families, same verdict
    for label, frames4, expect in scenarios("v4"):
        pass
    s4 = {lbl: exp for lbl, _fr, exp in scenarios("v4")}
    s6 = {lbl: exp for lbl, _fr, exp in scenarios("v6")}
    t.eq("scenario sets are identical across families", sorted(s4), sorted(s6))
    for lbl in s4:
        t.eq("parity of expectations for %s" % lbl, s4[lbl], s6[lbl])
    # and the actual run agrees
    for lbl, fr4, _e in scenarios("v4"):
        fr6 = dict((l, f) for l, f, _ in scenarios("v6"))[lbl]
        d4 = _feed(_det(), fr4)
        d6 = _feed(_det(), fr6)
        v4 = {(f.code, f.session_class) for f in d4.findings.values()}
        v6 = {(f.code, f.session_class) for f in d6.findings.values()}
        t.eq("same verdict both families: %s" % lbl, v4, v6)
    return t.done(quiet)


# ---------------------------------------------------------------------------
# Tier: data codes - the claims specific to RMM-010..RMM-022 and the retirement
# of RMM-099, each checked directly rather than inferred from the scenarios.
# ---------------------------------------------------------------------------


def check_isolation(entries):
    """Every representative name must match exactly one data entry, and no
    built-in vendor table, and no two entries may share a code. Returns the
    list of violations; empty means isolated."""
    bad = []
    codes = [e.code for e in entries]
    for c in sorted(set(codes)):
        if codes.count(c) > 1:
            bad.append("%s is carried by %d entries" % (c, codes.count(c)))
    builtin = [("RMM-001", (SC_CLOUD_SUFFIX,)), ("RMM-003", (RD_VENDOR_SUFFIX,)),
               ("RMM-006", (TV_VENDOR_SUFFIX,)), ("RMM-007", (AD_VENDOR_SUFFIX,)),
               ("RMM-008", LMI_SUFFIXES), ("RMM-009", ATERA_SUFFIXES)]
    for code, names in DATA_POSITIVES.items():
        for n in names:
            hits = sorted({e.code for e in entries if e.match(n)})
            hits += [c for c, sufs in builtin if match_any_suffix(n, sufs)]
            if hits != [code]:
                bad.append("%s should hit only %s, hit %s" % (n, code, hits or "nothing"))
    return bad


def _feed_at(det, frames_with_ts):
    for ts, raw in frames_with_ts:
        feed_frame(det, raw, ts)
    return det


def tier_data_codes(quiet=False):
    t = Tier("data-codes")
    A = V4
    ents = shipped_vendors()

    # ---- the registry and the file agree
    t.eq("thirteen data codes registered", len(DATA_CODES), 13)
    t.eq("the shipped file arms all thirteen", sorted(e.code for e in ents), sorted(DATA_CODES))
    t.check("RMM-099 is not a live code", "RMM-099" not in FINDING_CODES)
    t.check("RMM-099 is recorded as retired", "RMM-099" in RETIRED_CODES)
    t.eq("next free code", NEXT_FREE_CODE, "RMM-025")
    t.check("every code has an allowlist key and a vendor",
            all(CODE_META.get(c, {}).get("key") and CODE_META[c].get("vendor")
                for c in FINDING_CODES))
    keys = [CODE_META[c]["key"] for c in FINDING_CODES]
    t.eq("allowlist keys are unique", len(keys), len(set(keys)))
    t.check("Datto RMM and Kaseya VSA share a vendor tag",
            CODE_META["RMM-012"]["vendor"] == CODE_META["RMM-013"]["vendor"] == "Kaseya")
    t.eq("N-sight vendor tag", CODE_META["RMM-016"]["vendor"], "N-able")
    t.check("every armed entry carries at least one source", all(e.sources for e in ents))

    # ---- the loader refuses a bad file instead of shipping it
    def refused(doc, why):
        try:
            parse_vendor_data(doc)
            return t.check("loader refuses %s" % why, False)
        except VendorDataError:
            return t.check("loader refuses %s" % why, True)
    good = {"code": "RMM-017", "name": "PDQ Connect", "suffixes": ["pdq.com"], "source": "x"}
    refused({"tools": [good, dict(good)]}, "two entries on one code")
    refused({"tools": [dict(good, code="RMM-099")]}, "the retired RMM-099")
    refused({"tools": [dict(good, code="RMM-023")]}, "an unregistered code")
    refused({"tools": [dict(good, name="PDQ Deploy")]}, "a name that disagrees with the registry")
    refused({"tools": [{"code": "RMM-017", "name": "PDQ Connect", "source": "x"}]}, "no names")
    refused({"tools": [{"code": "RMM-017", "name": "PDQ Connect", "suffixes": ["pdq.com"]}]},
            "no source")
    refused({"tools": [{"name": "PDQ Connect", "suffixes": ["pdq.com"], "source": "x"}]},
            "an armed entry with no code")
    t.eq("an unpinned entry is read and never armed",
         parse_vendor_data({"tools": [{"name": "Zoho Assist", "unpinned": True}]}), [])
    import tempfile
    _e, st = load_vendor_file(os.path.join(tempfile.gettempdir(), "no-such-rmm-file.yaml"))
    t.check("a missing data file is reported, not silent", not st["loaded"] and st["error"])

    # ---- matching semantics
    qa = [e for e in ents if e.code == "RMM-010"][0]
    t.check("exact name matches", qa.match("relay.support.services.microsoft.com"))
    t.check("exact name matches in mixed case with a trailing dot",
            qa.match("Relay.Support.Services.Microsoft.Com."))
    t.check("a label under an exact name does not match",
            not qa.match("x.relay.support.services.microsoft.com"))
    pw = [e for e in ents if e.code == "RMM-014"][0]
    t.check("an excluded name never fires under its suffix", not pw.match("www.pulseway.com"))
    t.check("the suffix still arms beside the exclusion", pw.match("acme.pulseway.com"))

    # ---- isolation: every name hits exactly its own code
    t.eq("isolation holds across all codes", check_isolation(ents), [])

    # ---- RMM-099 is never emitted, anywhere
    emitted = set()
    for fam in ("v4", "v6"):
        for _l, frames, _e in scenarios(fam):
            emitted |= {f.code for f in _feed(_det(), frames).findings.values()}
        AA = V6 if fam == "v6" else V4
        for _l, build in NEGATIVES:
            emitted |= {f.code for f in _feed(_det(), build(AA)).findings.values()}
    t.check("no fixture anywhere emits RMM-099", "RMM-099" not in emitted)
    t.check("every data code fires somewhere in the fixtures", DATA_CODES <= emitted)
    det = _det()
    t.check("RMM-099 cannot be emitted even when forced",
            det.emit("RMM-099", "B", A["client"], "forced", 1700000200.0) is None)

    def sni_at(name, port):
        return mk_frame(A["client"], A["server"], port, 443, mk_client_hello(name))

    # ---- defect 1 under RMM-099: two tools on one host collapsed into one
    det = _feed(_det(), [sni_at("app.pdq.com", 47001), sni_at("api.syncromsp.com", 47002)])
    t.eq("two data-file tools on one host are two findings",
         sorted((f.code, f.tool) for f in det.findings.values()),
         [("RMM-017", "PDQ Connect"), ("RMM-018", "Syncro")])
    t.check("and they mark each other multi_rmm_host",
            all("multi_rmm_host" in f.annotations for f in det.findings.values()))

    # ---- defect 2 under RMM-099: an allowlist for a listed tool did nothing
    for label, key in (("tool name", "PDQ Connect"), ("short key", "pdqconnect"),
                       ("key in another case", "PdqConnect")):
        det = _feed(_det(allowlist=Allowlist({key: None})), [sni_at("app.pdq.com", 47003)])
        t.check("allowlist by %s suppresses RMM-017" % label,
                not det.findings and len(det.suppressed) == 1)
    det = _feed(_det(allowlist=Allowlist({"pdqconnect": {"hosts": ["192.0.2.99"]}})),
                [sni_at("app.pdq.com", 47004)])
    t.eq("a hosts allowlist for another host does not suppress", len(det.findings), 1)
    det = _feed(_det(allowlist=Allowlist({"quickassist": {"hosts": [A["client"]]}})),
                [sni_at("relay.support.services.microsoft.com", 47005)])
    t.eq("quickassist hosts allowlist suppresses RMM-010 on that host", len(det.findings), 0)
    det = _feed(_det(allowlist=Allowlist({"ScreenConnect": None})),
                [mk_frame(A["client"], A["server"], 47006, 443, mk_sc_preamble("r.example.net"))])
    t.eq("existing tool-name allowlist keys keep working", len(det.findings), 0)

    # ---- dedup per (host, code) with a session count
    det = _feed(_det(), [sni_at("app.ninjarmm.com", 47100 + i) for i in range(4)])
    t.eq("one finding per host and code", len(det.findings), 1)
    t.eq("carrying the session count", list(det.findings.values())[0].sessions, 4)

    # ---- multi_rmm_host: the Storm-1811 handoff and cloud-to-cloud staging
    t0 = 1700000000.0
    qa_frame = sni_at("remoteassistance.support.services.microsoft.com", 47200)
    sc_frame = mk_frame(A["client"], A["server"], 47201, 443, mk_sc_preamble("evil.example.net"))
    for label, gap, want in (("under 24 h", 23 * 3600, True), ("over 24 h", 25 * 3600, False)):
        det = _feed_at(_det(), [(t0, qa_frame), (t0 + gap, sc_frame)])
        sc = [f for f in det.findings.values() if f.code == "RMM-001"][0]
        t.eq("Quick Assist then ScreenConnect %s" % label,
             "multi_rmm_host" in sc.annotations, want)
    ninja = sni_at("app.ninjarmm.com", 47210)
    anyd = sni_at("boot-01.net.anydesk.com", 47211)
    for label, gap, want in (("under 24 h", 3600, True), ("over 24 h", 30 * 3600, False)):
        det = _feed_at(_det(), [(t0, ninja), (t0 + gap, anyd)])
        ad = [f for f in det.findings.values() if f.code == "RMM-007"][0]
        t.eq("NinjaOne then AnyDesk %s" % label, "multi_rmm_host" in ad.annotations, want)
    # last seen, not first seen: QA at t0 and again at t0+23h, SC at t0+25h
    det = _feed_at(_det(), [(t0, qa_frame), (t0 + 23 * 3600,
                            sni_at("relay.support.services.microsoft.com", 47220)),
                            (t0 + 25 * 3600, sc_frame)])
    sc = [f for f in det.findings.values() if f.code == "RMM-001"][0]
    t.check("multi_rmm_host measures from the LAST sighting", "multi_rmm_host" in sc.annotations)

    # ---- the report carries the vendor and the allowlist key
    d = list(_feed(_det(), [sni_at("dispatcher1.vsax.net", 47300)]).findings.values())[0].to_dict()
    t.eq("finding names its vendor", d["vendor"], "Kaseya")
    t.eq("finding names its allowlist key", d["allowlist_key"], "kaseyavsa")
    t.eq("class B text", d["reads"],
         "Kaseya VSA in use on %s; session owner not visible on the wire" % A["client"])
    t.check("every data finding is High", d["severity"] == HIGH)

    return t.done(quiet)


# ---------------------------------------------------------------------------
# Tier: soak - a long live run, compressed. Every per-run table stays at its
# cap, the heap stops growing, and the 24 h window behaves as specified. The
# pcap-replay tiers could never see any of this: their captures are short.
# ---------------------------------------------------------------------------


def _churn(det, n, t0, base=0):
    """n brand-new TCP flows to n destinations, as an office generates them."""
    for i in range(base, base + n):
        dst = "203.%d.%d.%d" % ((i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF)
        feed_frame(det, mk_frame("192.0.2.%d" % (10 + i % 50), dst, 1024 + i % 60000, 443,
                                 b"\x17\x03\x03\x00\x02ab"), t0 + i * 0.01)


def tier_soak(quiet=False):
    import tracemalloc
    t = Tier("soak")
    t0 = 1700000000.0
    A = V4

    # ---- the flow tables stop at their caps, and the heap stops growing
    # Compare two passes AFTER warm-up. The heap steps up once while the full
    # tables churn for the first time - the flow table's internal hash table
    # settling at its steady size, with no new objects - and is flat after.
    # Measured over five passes: 14.0, 15.8, 15.9, 15.8, 15.9 MB. The first
    # version of this check compared passes one and two and caught the step.
    det = _det()
    n = FLOW_CAP + 8000
    tracemalloc.start()
    _churn(det, n, t0)
    _churn(det, n, t0 + 3600, base=n)
    heap_warm = tracemalloc.get_traced_memory()[0]
    _churn(det, n, t0 + 7200, base=2 * n)
    heap_next = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    t.eq("first-payload flow table holds exactly FLOW_CAP", len(det._flow_first), FLOW_CAP)
    t.check("flow-seen table stays within LEDGER_CAP", len(det._flow_seen) <= LEDGER_CAP)
    t.check("the heap is flat once the tables are full and churning "
            "(%.1f MB then %.1f MB)" % (heap_warm / 1e6, heap_next / 1e6),
            heap_next <= heap_warm * 1.02)

    # ---- an active flow is not evicted by churn around it
    det = _det()
    hot = mk_frame(A["client"], A["server"], 45000, 443, mk_sc_preamble("evil.example.net"))
    feed_frame(det, hot, t0)
    for k in range(6):
        _churn(det, FLOW_CAP // 4, t0 + k, base=k * (FLOW_CAP // 4))
        feed_frame(det, mk_frame(A["client"], A["server"], 45000, 443, b"\x00" * 20), t0 + k)
    key = ("tcp", A["client"], 45000, A["server"], 443)
    t.check("a flow still carrying traffic survives the churn", key in det._flow_first)
    t.eq("so its first payload was read once, as one session",
         [f.sessions for f in det.findings.values() if f.code == "RMM-001"], [1])

    # ---- the 24 h window: inside it a session count, after it a new finding
    det = _det()
    streamed = []
    det.on_new_finding = streamed.append

    def preamble(port, ts):
        feed_frame(det, mk_frame(A["client"], A["server"], port, 443,
                                 mk_sc_preamble("evil.example.net")), ts)
    preamble(45100, t0)
    preamble(45101, t0 + 3600)               # same window
    preamble(45102, t0 + 30 * 3600)          # 30 h later: a new window
    t.eq("a re-sighting after 24 h is streamed as a new finding", len(streamed), 2)
    t.eq("the first window is archived", len(det.findings.archive), 1)
    t.eq("with both of its sessions - the count no longer resets",
         det.findings.archive[0].sessions, 2)
    t.check("marked closed", det.findings.archive[0].window_closed)
    t.eq("the new window opens at one session", list(det.findings.values())[0].sessions, 1)
    rep = det.report()
    t.eq("the report lists both windows", [f["window"] for f in rep["findings"]],
         ["closed", "open"])

    # ---- windows nobody re-sights are closed, so a live run holds only live ones
    det = _det()
    for i in range(50):
        feed_frame(det, mk_frame("192.0.2.%d" % (100 + i), A["server"], 45200 + i, 443,
                                 mk_client_hello("app.ninjarmm.com")), t0)
    feed_frame(det, mk_frame(A["client"], A["server"], 45300, 443,
                             mk_client_hello("app.ninjarmm.com")), t0 + 25 * 3600)
    t.eq("stale windows are swept on the next sighting", len(det.findings), 1)
    t.eq("into the archive", det.findings.closed_total, 50)

    # ---- suppressions: one entry per distinct suppression, counted
    det = _det(allowlist=Allowlist({"teamviewer": {"hosts": [A["client"]]}}))
    q = mk_frame(A["client"], A["resolver"], 45400, 53, mk_dns_query("master1.teamviewer.com"),
                 proto="udp")
    for k in range(72 * 360):                # every 10 s for three days
        feed_frame(det, q, t0 + k * 10)
    sup = det.report()["suppressed"]
    t.eq("three days of an allowlisted lookup is ONE suppression entry", len(sup), 1)
    t.eq("carrying its count", sup[0]["count"], 72 * 360)
    det = _det(allowlist=Allowlist({"teamviewer": None}))
    for i in range(SUPPRESSED_CAP + 300):
        feed_frame(det, mk_frame("10.%d.%d.%d" % (i >> 16, (i >> 8) & 255, i & 255),
                                 A["resolver"], 45500, 53, mk_dns_query("master1.teamviewer.com"),
                                 proto="udp"), t0 + i)
    t.eq("distinct suppressions stop at SUPPRESSED_CAP", len(det.suppressed), SUPPRESSED_CAP)

    # ---- the per-host tool table is bounded too
    g = globals()
    saved = g["LEDGER_CAP"]
    g["LEDGER_CAP"] = 64
    try:
        det = _det()
        for i in range(200):
            feed_frame(det, mk_frame("10.1.%d.%d" % (i >> 8, i & 255), A["server"], 45600, 443,
                                     mk_client_hello("app.ninjarmm.com")), t0 + i)
        bounded = len(det.host_tools)
    finally:
        g["LEDGER_CAP"] = saved
    t.eq("the per-host tool table stops at its cap", bounded, 64)

    return t.done(quiet)


# ---------------------------------------------------------------------------
# Tier: fuzz - malformed frames must never raise. In live capture an exception
# in the per-frame path ends capture; safe_feed is the backstop, but this tier
# drives the UNGUARDED feed_frame so a new parser bug fails the build.
# ---------------------------------------------------------------------------

FUZZ_VECTORS = [
    # the two crashes the first fuzz run found
    ("HTTP status \u00b200", lambda A: mk_frame(A["server"], A["client"], 80, 46600,
                                                  b"HTTP/1.1 \xb200 OK\r\nServer: x\r\n\r\n")),
    ("installer p=\u00b9", lambda A: mk_frame(A["client"], A["server"], 46601, 80,
                                               b"GET /Bin/ScreenConnect.ClientSetup.exe?h=a.b&p=\xb9"
                                               b" HTTP/1.1\r\nHost: x\r\n\r\n")),
    # DNS compression pointing at itself, and a two-pointer loop
    ("DNS pointer to itself", lambda A: mk_frame(A["resolver"], A["client"], 53, 46602,
                                                 struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
                                                 + b"\xc0\x0c" + b"\x00\x01\x00\x01", proto="udp")),
    ("DNS pointer loop", lambda A: mk_frame(A["resolver"], A["client"], 53, 46603,
                                            struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0)
                                            + b"\xc0\x0e\xc0\x0c\x00\x01\x00\x01", proto="udp")),
    # IPv6: a chain of 20 routing headers, a header claiming a huge length
    ("IPv6 20-deep header chain", lambda A: mk_v6_with_chain(A["client"] if ":" in A["client"]
                                                             else V6["client"], V6["server"],
                                                             46604, 443, b"x", chain=(43,) * 20)),
    ("IPv6 header length past the frame",
     lambda A: (lambda f: f[:54] + bytes([6, 255]) + f[56:])(
         mk_v6_with_chain(V6["client"], V6["server"], 46605, 443, b"x", chain=(0,)))),
    # IPv4 IHL of 15 on a short frame, TCP data offset 15 on a short segment
    ("IPv4 IHL 15", lambda A: (lambda f: f[:14] + bytes([0x4F]) + f[15:])(
        mk_frame(V4["client"], V4["server"], 46606, 443, b"x"))),
    ("TCP data offset 15", lambda A: (lambda f: f[:46] + bytes([0xF0]) + f[47:])(
        mk_frame(V4["client"], V4["server"], 46607, 443, b"x"))),
    ("UDP length 0", lambda A: (lambda f: f[:38] + b"\x00\x00" + f[40:])(
        mk_frame(V4["client"], V4["resolver"], 46608, 53, mk_dns_query("a.b"), proto="udp"))),
    # TLS ClientHello with every length field maxed
    ("ClientHello lengths maxed", lambda A: mk_frame(A["client"], A["server"], 46609, 443,
                                                     b"\x16\x03\x01\xff\xff\x01\xff\xff\xff"
                                                     + b"\x03\x03" + b"\xff" * 60)),
    # RustDesk: a varint that never ends, a frame header claiming 4 GB
    ("RustDesk endless varint", lambda A: mk_frame(A["client"], A["server"], 46610, 21116,
                                                   b"\x32" + b"\xff" * 30, proto="udp")),
    ("RustDesk 4-byte header, huge length", lambda A: mk_frame(A["client"], A["server"], 46611,
                                                               21116, b"\xff\xff\xff\xff\x00")),
    # TeamViewer and ScreenConnect headers with nothing behind them
    ("TeamViewer header only", lambda A: mk_frame(A["server"], A["client"], 5938, 46612,
                                                  b"\x17\x24\x0a")),
    ("ScreenConnect magic only", lambda A: mk_frame(A["client"], A["server"], 46613, 443,
                                                    SC_PREAMBLE_MAGIC + b"\x00" * 21 + b"\xfd")),
    # three stacked VLAN tags (more than the two the parser skips)
    ("three VLAN tags", lambda A: mk_frame(V4["client"], V4["server"], 46614, 443, b"x", vlans=3)),
    # h2c: a maximum-length frame header, an HPACK integer that never ends,
    # a CONTINUATION flood, Huffman padding of a whole byte
    ("h2 frame of 16 MB", lambda A: mk_frame(A["client"], A["server"], 46615, 8008,
                                             H2_PREFACE + b"\xff\xff\xff\x01\x04\x00\x00\x00\x01")),
    ("hpack endless integer", lambda A: mk_frame(A["client"], A["server"], 46616, 8008,
                                                 H2_PREFACE + h2_frame(1, 0x04, 1, b"\xff" * 40))),
    ("h2 CONTINUATION flood", lambda A: mk_frame(A["client"], A["server"], 46617, 8008,
                                                 H2_PREFACE + h2_frame(1, 0, 1, b"\x82")
                                                 + h2_frame(9, 0, 1, b"\x82" * 1000) * 20)),
    # server-side TLS: a DER length past the frame, a Certificate message
    # claiming 16 MB, a run of empty handshake records
    ("x509 DER length past the frame", lambda A: mk_frame(A["server"], A["client"], 8383, 46620,
        _rec(0x16, mk_server_hello() + _hs(11, b"\x00\x10\x00\x00\x0f\xf0\x30\x84\x7f\xff\xff\xff\x30\x84")))),
    ("tls Certificate of 16 MB", lambda A: mk_frame(A["server"], A["client"], 8383, 46621,
        _rec(0x16, mk_server_hello()) + b"\x16\x03\x03\xff\xff\x0b\xff\xff\xff\xff\xff\xff")),
    ("tls empty records", lambda A: mk_frame(A["server"], A["client"], 8383, 46622,
        _rec(0x16, mk_server_hello()) + b"\x16\x03\x03\x00\x00" * 2000)),
    ("hpack Huffman padding byte", lambda A: mk_frame(A["client"], A["server"], 46618, 8008,
                                                      H2_PREFACE + h2_frame(1, 0x04, 1,
                                                                            b"\x00\x81\xff\x81\xff"))),
]


def _mutate(rng, b: bytes) -> bytes:
    b = bytearray(b)
    op = rng.randrange(7)
    if op == 0 and b:
        for _ in range(rng.randint(1, 8)):
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
    elif op == 1 and b:
        b = b[:rng.randrange(len(b))]
    elif op == 2:
        i = rng.randrange(len(b) + 1)
        b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 40)))
    elif op == 3 and len(b) > 14:
        i = rng.randrange(12, min(len(b), 80))
        b[i:i + 2] = rng.choice([b"\xff\xff", b"\x00\x00", b"\x80\x00", b"\x7f\xff"])
    elif op == 4 and len(b) > 60:
        i = rng.randrange(40, len(b) - 2)
        b[i:i + 2] = struct.pack("!H", 0xC000 | rng.randrange(0x3FFF))
    elif op == 5:
        b = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 300)))
    elif b:
        i = rng.randrange(len(b))
        j = rng.randrange(i, len(b) + 1)
        b[j:j] = b[i:j]
    return bytes(b)


def tier_fuzz(quiet=False, iterations=20000, seed=20261207):
    import random
    t = Tier("fuzz")
    for fam, A in (("v4", V4), ("v6", V6)):
        for label, build in FUZZ_VECTORS:
            try:
                feed_frame(_det(), build(A), 1700000000.0)
                t.check("%s/%s does not raise" % (fam, label), True)
            except Exception as exc:
                t.check("%s/%s does not raise (%s: %s)" % (fam, label, type(exc).__name__, exc),
                        False)
    rng = random.Random(seed)
    seeds = []
    for fam in ("v4", "v6"):
        for _l, frames, _e in scenarios(fam):
            seeds.extend(frames)
    seeds.extend(build(V4) for _l, build in FUZZ_VECTORS)
    det = _det()
    raised = {}
    for n in range(iterations):
        raw = _mutate(rng, rng.choice(seeds))
        if rng.random() < 0.3:
            raw = _mutate(rng, raw)
        try:
            feed_frame(det, raw, 1700000000.0 + n * 0.001)
        except Exception as exc:
            tb = traceback.extract_tb(exc.__traceback__)[-1]
            raised.setdefault("%s at %s:%d" % (type(exc).__name__, tb.name, tb.lineno), raw.hex())
            det = _det()
    t.eq("%d seeded mutations raise nothing" % iterations, sorted(raised), [])
    # the pcapng reader on mutated files: read or refuse with ValueError, nothing else
    import io
    f4 = mk_frame("192.0.2.10", "198.51.100.7", 40000, 443, b"\x17\x03\x03\x00\x02ab")
    f6 = mk_frame("2001:db8::10", "2001:db8:1::7", 40001, 443, b"\x17\x03\x03\x00\x02cd")
    seed = mk_pcapng([("<", [(DLT_EN10MB, 9, 5)], [("epb", 0, 1, f4), ("raw", 0xBAD, b"c"),
                                                   ("spb", f6)]),
                      (">", [(DLT_LINUX_SLL, 0x85, None), (147, None, None)],
                       [("pb", 0, 7, f6), ("epb", 1, 2, b"u")])])
    other = []
    for _n in range(iterations // 4):
        blob = seed
        for _k in range(rng.randint(1, 4)):
            blob = bytes(_mutate(rng, blob))
        try:
            for _f in _read_pcapng(io.BytesIO(blob), "fuzz"):
                pass
        except ValueError:
            pass
        except Exception as exc:
            other.append("%s: %s" % (type(exc).__name__, exc))
    t.check("%d mutated pcapng files are read or refused with ValueError only%s"
            % (iterations // 4, "" if not other else " - " + other[0]), not other)
    return t.done(quiet)


# ---------------------------------------------------------------------------
# Tier: bite - break each marker in turn and prove the matching fixture dies.
# A rule that still fires with its own marker corrupted was not reading it.
# ---------------------------------------------------------------------------


def tier_bite(quiet=False):
    t = Tier("bite")
    g = globals()
    A = V4

    def fires(frames, code):
        det = _feed(_det(), frames)
        return any(f.code == code for f in det.findings.values())

    bites = []

    # 1 ScreenConnect preamble magic
    bites.append(("sc preamble magic", "SC_PREAMBLE_MAGIC", bytes([0, 0, 0, 0]),
                  lambda: [mk_frame(A["client"], A["server"], 43000, 443,
                                    mk_sc_preamble("relay.example.net"))], "RMM-001"))
    # 2 ScreenConnect trailer
    bites.append(("sc preamble trailer", "SC_PREAMBLE_TRAILER", b"\x00" * 8,
                  lambda: [mk_frame(A["client"], A["server"], 43001, 443,
                                    mk_sc_preamble("relay.example.net"))], "RMM-001"))
    # 3 ScreenConnect host length offset
    bites.append(("sc host length offset", "SC_PREAMBLE_LEN_OFF", 23,
                  lambda: [mk_frame(A["client"], A["server"], 43002, 443,
                                    mk_sc_preamble("relay.example.net"))], "RMM-001"))
    # 4 ScreenConnect installer file names
    bites.append(("sc installer file names", "SC_INSTALLER_FILES", ("nothing.exe",),
                  lambda: [mk_frame(A["client"], A["server"], 43003, 80,
                                    mk_http("GET", "/Bin/ScreenConnect.ClientSetup.exe?h=evil.net",
                                            {"Host": "x.example.net"}))], "RMM-001"))
    # 5 ScreenConnect cloud suffix
    bites.append(("sc cloud suffix", "SC_CLOUD_SUFFIX", "notscreenconnect.invalid",
                  lambda: [mk_frame(A["client"], A["resolver"], 43004, 53,
                                    mk_dns_query("instance-abc123-relay.screenconnect.com"),
                                    proto="udp")], "RMM-001"))
    # 6 NetSupport client UA
    bites.append(("netsupport ua prefix", "NS_UA_PREFIX", "nothing/",
                  lambda: [mk_frame(A["client"], A["server"], 43005, 80,
                                    mk_http("POST", "/fakeurl.htm",
                                            {"Host": "g.example.net",
                                             "User-Agent": "NetSupport Manager/1.3"},
                                            b"CMD=POLL"))], "RMM-002"))
    # 7 NetSupport gateway header
    bites.append(("netsupport server prefix", "NS_SERVER_PREFIX", "nothing/",
                  lambda: [mk_frame(A["server"], A["client"], 443, 43006,
                                    mk_http_resp(200, {"Server": "NetSupport Gateway/1.92"}))],
                  "RMM-002"))
    # 8 RustDesk oneof field numbers
    bites.append(("rustdesk oneof fields", "RD_CLIENT_FIELDS", {99: "nope"},
                  lambda: [mk_frame(A["client"], A["server"], 43007, RD_RENDEZVOUS_PORT,
                                    mk_register_peer(), proto="udp")], "RMM-003"))
    # 9 RustDesk ports
    bites.append(("rustdesk default ports", "RD_DEFAULT_PORTS", (1,),
                  lambda: [mk_frame(A["client"], A["server"], 43008, RD_RENDEZVOUS_PORT,
                                    mk_register_peer(), proto="udp")], "RMM-003"))
    # 10 RustDesk ws paths
    bites.append(("rustdesk ws paths", "RD_WS_PATHS", ("/nothing",),
                  lambda: [mk_frame(A["client"], A["server"], 43009, 80,
                                    mk_http("GET", "/ws/id", {"Host": "r.example.net",
                                                              "Upgrade": "websocket"}))],
                  "RMM-003"))
    # 11 MeshCentral agent path
    bites.append(("meshcentral agent path", "MC_AGENT_PATHS", ("/nothing.ashx",),
                  lambda: [mk_frame(A["client"], A["server"], 43010, 80,
                                    mk_http("GET", "/agent.ashx", {"Host": "m.example.net",
                                                                   "Upgrade": "websocket"}))],
                  "RMM-005"))
    # 12 MeshCentral download prefix
    bites.append(("meshcentral download prefix", "MC_DOWNLOAD_PREFIX", "/nothing",
                  lambda: [mk_frame(A["client"], A["server"], 43011, 80,
                                    mk_http("GET", "/meshagents?id=3",
                                            {"Host": "m.example.net"}))], "RMM-005"))
    # 13 TeamViewer magic
    bites.append(("teamviewer command magic", "TV_MAGIC_CMD", bytes([0x00, 0x00]),
                  lambda: [mk_frame(A["server"], A["client"], TV_PORT, 43012,
                                    mk_tv_frame(nmap_variant=0))], "RMM-006"))
    # 14 TeamViewer port
    bites.append(("teamviewer port", "TV_PORT", 1,
                  lambda: [mk_frame(A["server"], A["client"], TV_PORT, 43013,
                                    mk_tv_frame(nmap_variant=0))], "RMM-006"))
    # 15 TeamViewer vendor suffix
    bites.append(("teamviewer vendor suffix", "TV_VENDOR_SUFFIX", "nothing.invalid",
                  lambda: [mk_frame(A["client"], A["resolver"], 43014, 53,
                                    mk_dns_query("master1.teamviewer.com"), proto="udp")],
                  "RMM-006"))
    # 16 AnyDesk vendor suffix
    bites.append(("anydesk vendor suffix", "AD_VENDOR_SUFFIX", "nothing.invalid",
                  lambda: [mk_frame(A["client"], A["server"], 43015, 443,
                                    mk_client_hello("boot-01.net.anydesk.com"))], "RMM-007"))
    # 17 LogMeIn suffixes
    bites.append(("logmein suffixes", "LMI_SUFFIXES", ("nothing.invalid",),
                  lambda: [mk_frame(A["client"], A["server"], 43016, 443,
                                    mk_client_hello("console.gotoresolve.com"))], "RMM-008"))
    # 18 Atera suffixes
    bites.append(("atera suffixes", "ATERA_SUFFIXES", ("nothing.invalid",),
                  lambda: [mk_frame(A["client"], A["server"], 43017, 443,
                                    mk_client_hello("agent-api.atera.com"))], "RMM-009"))

    for label, const, broken, build, code in bites:
        # The fixture is built ONCE, with the real constants, and the same bytes
        # are replayed after the bite. Rebuilding it afterwards would break the
        # fixture in step with the rule and the pair would still agree, which is
        # how this harness first passed two bites it should have failed.
        frames = build()
        if not t.check("bite %s: fixture fires before the bite" % label, fires(frames, code)):
            continue
        saved = g[const]
        g[const] = broken
        try:
            still = fires(frames, code)
        finally:
            g[const] = saved
        t.check("bite %s: fixture dies with the marker broken" % label, not still)
        t.check("bite %s: restored" % label, fires(frames, code))

    # 19 dedup: two identical sessions collapse to one finding carrying a count
    frames = [mk_frame(A["client"], A["server"], 43100 + i, 443,
                       mk_sc_preamble("relay.example.net")) for i in range(3)]
    det = _feed(_det(), frames)
    t.eq("dedup collapses to one finding", len(det.findings), 1)
    t.eq("dedup carries the session count", list(det.findings.values())[0].sessions, 3)
    # a different server is a different finding
    det = _feed(_det(), frames + [mk_frame(A["client"], A["server"], 43200, 443,
                                           mk_sc_preamble("other.example.net"))])
    t.eq("different server opens a second finding", len(det.findings), 2)
    # class B dedups on (host, tool) only
    det = _feed(_det(), [mk_frame(A["client"], A["server"], 43300, 443,
                                  mk_client_hello("agent-api.atera.com")),
                         mk_frame(A["client"], A["server"], 43301, 443,
                                  mk_client_hello("app.atera.com"))])
    t.eq("class B dedups on host and tool", len(det.findings), 1)

    # 20 allowlist: the only thing that suppresses a finding
    base = [mk_frame(A["client"], A["server"], 43400, 443,
                     mk_sc_preamble("sc.example.net"))]
    det = _feed(_det(), base)
    t.eq("fires with no allowlist", len(det.findings), 1)
    det = _feed(_det(allowlist=Allowlist({"ScreenConnect": {"servers": ["sc.example.net"]}})), base)
    t.eq("allowlisted server suppressed", len(det.findings), 0)
    t.eq("suppression is recorded, not silent", len(det.suppressed), 1)
    det = _feed(_det(allowlist=Allowlist({"ScreenConnect": {"servers": ["other.example.net"]}})), base)
    t.eq("wrong allowlist entry does not suppress", len(det.findings), 1)
    bcls = [mk_frame(A["client"], A["server"], 43500, 443, mk_client_hello("agent-api.atera.com"))]
    det = _feed(_det(allowlist=Allowlist({"Atera": {"hosts": [A["client"]]}})), bcls)
    t.eq("class B host allowlist suppressed", len(det.findings), 0)
    det = _feed(_det(allowlist=Allowlist({"Atera": {"servers": ["atera.com"]}})), bcls)
    t.eq("servers does not suppress a class B finding", len(det.findings), 1)

    # 21 disabled code cannot be emitted
    det = _det()
    det.emit("RMM-004", "A", A["client"], "forced", 1700000200.0, server_name="sh.example.net")
    t.eq("RMM-004 is dropped and cannot be emitted", len(det.findings), 0)

    # 22 severity is High with no configuration, for both classes
    det = _feed(_det(), base + bcls)
    t.check("every finding is High", all(f.severity == HIGH for f in det.findings.values()))

    # 23 nothing sensitive is ever logged
    det = _feed(_det(), [mk_frame(A["client"], A["server"], 43600, 80,
                                  mk_http("POST", "/fakeurl.htm",
                                          {"Host": "g.example.net",
                                           "User-Agent": "NetSupport Manager/1.3"},
                                          b"CMD=ENCD&ES=1&DATA=SECRETPAYLOAD"))])
    blob = json.dumps(det.report())
    t.check("NetSupport DATA= value never reaches the report", "SECRETPAYLOAD" not in blob)
    det = _feed(_det(), [mk_frame(A["client"], A["server"], 43601, 80,
                                  mk_http("GET", "/Bin/ScreenConnect.ClientSetup.exe"
                                          "?e=Access&h=evil.example.net&k=SECRETKEYMATERIAL",
                                          {"Host": "x.example.net"}))])
    blob = json.dumps(det.report())
    t.check("ScreenConnect k= key material never reaches the report",
            "SECRETKEYMATERIAL" not in blob)
    det = _feed(_det(), [mk_frame(A["client"], A["server"], 43602, RD_RENDEZVOUS_PORT,
                                  mk_pb_rendezvous(15, mk_pb_string_field(1, "123456789")
                                                   + mk_pb_string_field(3, "SECRETPUBKEY")),
                                  proto="udp")])
    blob = json.dumps(det.report())
    t.check("RustDesk key bytes never reach the report", "SECRETPUBKEY" not in blob)

    # RustDesk roles: credit the sender instead of the port holder, and the
    # server-first KeyExchange of the client's TCP mode becomes a second,
    # backwards finding naming the RustDesk server as the internal host
    kx_srv = rd_encode_tcp_frame(mk_pb_rendezvous(25, mk_pb_string_field(1, "S" * 64)))
    kx_cli = rd_encode_tcp_frame(mk_pb_rendezvous(25, mk_pb_string_field(1, "A" * 32)
                                                  + mk_pb_string_field(1, "B" * 48)))
    kx_frames = [mk_frame(A["server"], A["client"], RD_RENDEZVOUS_PORT, 49000, kx_srv),
                 mk_frame(A["client"], A["server"], 49000, RD_RENDEZVOUS_PORT, kx_cli)]
    saved_rd = RmmWatch.rule_rustdesk_binary

    def sender_credited(self, ts, src, dst, sport, dport, payload, proto):
        which = rd_decode_tcp_frame(payload) if proto == "tcp" else rd_parse_rendezvous(payload)
        if which is not None and (dport in RD_DEFAULT_PORTS or sport in RD_DEFAULT_PORTS):
            self.emit("RMM-003", "A", src, "tcp framed rendezvous", ts, server_addr=dst,
                      port=dport, annotations={"oneof:" + which})
    RmmWatch.rule_rustdesk_binary = sender_credited
    try:
        hosts = sorted(f.host for f in _feed(_det(), kx_frames).findings.values())
    finally:
        RmmWatch.rule_rustdesk_binary = saved_rd
    t.check("bite sender-credited RustDesk: the server appears as an internal host",
            A["server"] in hosts)
    hosts = sorted(f.host for f in _feed(_det(), kx_frames).findings.values())
    t.eq("bite sender-credited RustDesk: restored to the client only", hosts, [A["client"]])

    # ================================================= sanity-check fixes
    # (h) ascii_uint swapped back for str.isdigit: the fuzz vector raises again
    def isdigit_uint(text):
        return int(text) if text and text.isdigit() else None
    saved_ai = g["ascii_uint"]
    g["ascii_uint"] = isdigit_uint
    try:
        try:
            feed_frame(_det(), FUZZ_VECTORS[0][1](A), 1700000000.0)
            raised = False
        except ValueError:
            raised = True
    finally:
        g["ascii_uint"] = saved_ai
    t.check("bite isdigit parsing: the \u00b200 status crashes the parser again", raised)
    feed_frame(_det(), FUZZ_VECTORS[0][1](A), 1700000000.0)
    t.check("bite isdigit parsing: restored", True)

    # (i) windows that never close: the 24 h re-sighting is not streamed
    saved_cur = RmmLedger.current
    RmmLedger.current = lambda self, key, now: self._d.get(key)
    try:
        det = _det()
        streamed = []
        det.on_new_finding = streamed.append
        for port, dt in ((46700, 0), (46701, 30 * 3600)):
            feed_frame(det, mk_frame(A["client"], A["server"], port, 443,
                                     mk_sc_preamble("evil.example.net")), 1700000000.0 + dt)
        never_closing = len(streamed)
    finally:
        RmmLedger.current = saved_cur
    t.eq("bite windows never close: the 30 h re-sighting goes unreported", never_closing, 1)

    # (j) the flow cap removed: the first-payload table grows without limit
    saved_fc = g["FLOW_CAP"]
    try:
        g["FLOW_CAP"] = 200
        det = _det()
        _churn(det, 500, 1700000000.0)
        capped = len(det._flow_first)
        g["FLOW_CAP"] = 10 ** 9
        det = _det()
        _churn(det, 500, 1700000000.0)
        uncapped = len(det._flow_first)
    finally:
        g["FLOW_CAP"] = saved_fc
    t.eq("bite flow cap: with the cap the table stops at it", capped, 200)
    t.eq("bite flow cap: without it every flow stays forever", uncapped, 500)

    # ================================================= RMM-023 Nezha bites
    def nz_frames(**kw):
        return [mk_frame(A["client"], A["server"], 46800, NZ_DEFAULT_PORT, mk_nezha_client(**kw))]

    def nz_anns(frames):
        det = _feed(_det(), frames)
        f = [f for f in det.findings.values() if f.code == "RMM-023"]
        return set(f[0].annotations) if f else None

    # (k) the service path
    frozen = nz_frames()                      # fixtures first, then the bite
    saved = g["NZ_SERVICE_PREFIX"]
    g["NZ_SERVICE_PREFIX"] = "/proto.SomethingElse/"
    try:
        bitten = nz_anns(frozen)
    finally:
        g["NZ_SERVICE_PREFIX"] = saved
    t.check("bite nezha service path: RMM-023 goes silent", bitten is None)
    t.check("bite nezha service path: restored", nz_anns(nz_frames()) is not None)

    # (l) the gRPC gate taken out of the rule's own source
    import inspect
    import textwrap
    src = textwrap.dedent(inspect.getsource(RmmWatch.rule_nezha))
    import re
    gate_re = re.compile(r'\n    if h\.get\(":method"\) != "POST".*?\n        return\n', re.S)
    t.check("bite nezha gRPC gate: the gate is found in the rule's source",
            len(gate_re.findall(src)) == 1)
    ns = {}
    exec(compile(gate_re.sub("\n", src, count=1), "<bite>", "exec"), g, ns)
    saved_rule = RmmWatch.rule_nezha
    RmmWatch.rule_nezha = ns["rule_nezha"]
    try:
        loud = nz_anns(nz_frames(grpc=False)) is not None
    finally:
        RmmWatch.rule_nezha = saved_rule
    t.check("bite nezha gRPC gate: without it the non-gRPC negative fires", loud)
    t.check("bite nezha gRPC gate: restored, the negative is silent",
            nz_anns(nz_frames(grpc=False)) is None)

    # (m) a decoder that never fills its dynamic table loses every later call
    calls = ("ReportSystemState", "RequestTask", "IOStream")
    saved_add = HpackDecoder._add
    HpackDecoder._add = lambda self, name, value: None
    try:
        bitten = nz_anns(nz_frames(methods=calls))
    finally:
        HpackDecoder._add = saved_add
    t.check("bite hpack dynamic table: the IOStream call is lost",
            not bitten or "interactive_session" not in bitten)
    t.check("bite hpack dynamic table: restored, IOStream is seen",
            "interactive_session" in (nz_anns(nz_frames(methods=calls)) or set()))

    # (n) two Huffman symbols swapped
    saved_tab = dict(_HUFF_DECODE)
    k_slash, k_p = (HPACK_HUFFMAN[ord("/")][1], HPACK_HUFFMAN[ord("/")][0]), \
        (HPACK_HUFFMAN[ord("p")][1], HPACK_HUFFMAN[ord("p")][0])
    _HUFF_DECODE[k_slash], _HUFF_DECODE[k_p] = ord("p"), ord("/")
    try:
        bitten = nz_anns(nz_frames())
    finally:
        _HUFF_DECODE.clear()
        _HUFF_DECODE.update(saved_tab)
    t.check("bite Huffman table: a swapped code stops the match", bitten is None)
    t.check("bite Huffman table: restored", nz_anns(nz_frames()) is not None)

    # ========================================== RMM-024 ManageEngine bites
    def me_frames(**kw):
        return _me_neg(A, mk_me_server_flight(**kw))

    def me_found(frames):
        det = _feed(_det(), frames)
        return [(f.host, f.server_addr) for f in det.findings.values() if f.code == "RMM-024"]

    def bitten_rule(edit):
        src_ = textwrap.dedent(inspect.getsource(RmmWatch.rule_manageengine_cert))
        new = edit(src_)
        if new == src_:
            return None
        ns_ = {}
        exec(compile(new, "<bite>", "exec"), g, ns_)
        return ns_["rule_manageengine_cert"]

    def with_rule(fn, frames):
        saved_ = RmmWatch.rule_manageengine_cert
        RmmWatch.rule_manageengine_cert = fn
        try:
            return me_found(frames)
        finally:
            RmmWatch.rule_manageengine_cert = saved_

    wrong_issuer = me_frames(issuer="Some Other CA")
    labs = me_frames(subject="ManageEngine Labs")
    good = me_frames()

    # (o) drop the issuer check
    fn = bitten_rule(lambda x: x.replace("issuer != [ME_ISSUER_CN] or ", ""))
    t.check("bite manageengine issuer check: the edit applies", fn is not None)
    t.check("bite manageengine issuer check: the mismatched issuer fires without it",
            bool(fn and with_rule(fn, wrong_issuer)))
    t.check("bite manageengine issuer check: restored, silent", not me_found(wrong_issuer))

    # (p) swap host and server
    fn = bitten_rule(lambda x: x.replace('self.emit("RMM-024", "A", dst,', 'self.emit("RMM-024", "A", src,')
                     .replace("server_addr=src, port=sport", "server_addr=dst, port=sport"))
    t.check("bite manageengine direction: the edit applies", fn is not None)
    t.check("bite manageengine direction: swapped, the host is no longer the client",
            bool(fn) and with_rule(fn, good) != [(A["client"], A["server"])])
    t.eq("bite manageengine direction: restored", me_found(good), [(A["client"], A["server"])])

    # (q) exact names loosened to substrings
    fn = bitten_rule(lambda x: x.replace(
        "issuer != [ME_ISSUER_CN] or subject != [ME_SUBJECT_CN]",
        "not any(ME_ISSUER_CN in v for v in issuer) or not any(ME_SUBJECT_CN in v for v in subject)"))
    t.check("bite manageengine exact match: the edit applies", fn is not None)
    t.check("bite manageengine exact match: ManageEngine Labs fires as a substring",
            bool(fn and with_rule(fn, labs)))
    t.check("bite manageengine exact match: restored, silent", not me_found(labs))

    # (r) the cloud pattern unanchored
    tail_name = [mk_frame(A["client"], A["server"], 47801, 443,
                          mk_client_hello("endpointcentral-agent7.manageengine.com.example.net"))]
    saved_re = g["ME_CLOUD_RE"]
    g["ME_CLOUD_RE"] = re.compile(saved_re.pattern.rstrip("$"))
    try:
        loose = [f for f in _feed(_det(), tail_name).findings.values() if f.code == "RMM-024"]
    finally:
        g["ME_CLOUD_RE"] = saved_re
    t.check("bite manageengine cloud anchor: unanchored, the example.net name fires", bool(loose))
    t.check("bite manageengine cloud anchor: restored, silent",
            not [f for f in _feed(_det(), tail_name).findings.values() if f.code == "RMM-024"])

    # ================================================= RMM-010..022 bites
    g = globals()
    ents = shipped_vendors()

    def negatives_silent(entries):
        loud = []
        for name in DATA_NEGATIVE_NAMES:
            det = _feed(_det(vendor_entries=entries),
                        [mk_frame(A["client"], A["server"], 48000, 443, mk_client_hello(name))])
            if det.findings:
                loud.append(name)
        return loud

    def fires_code(entries, name, code):
        det = _feed(_det(vendor_entries=entries),
                    [mk_frame(A["client"], A["server"], 48001, 443, mk_client_hello(name))])
        return any(f.code == code for f in det.findings.values())

    t.eq("bite baseline: the negative suite is silent", negatives_silent(ents), [])

    # (a) label-anchored matching swapped for substring matching
    saved = g["name_matches_suffix"]
    g["name_matches_suffix"] = lambda n, suf: bool(n) and bool(suf) and \
        norm_name(suf) in norm_name(n)
    try:
        loud = negatives_silent(ents)
    finally:
        g["name_matches_suffix"] = saved
    t.check("bite substring matching: the negative suite fails (%d lookalikes fire)"
            % len(loud), len(loud) > 0)
    t.check("bite substring matching: lookalikes are among them",
            "evil-ninjarmm.com" in loud and "xpulseway.com" in loud)
    t.eq("bite substring matching: restored", negatives_silent(ents), [])

    # (b) remove one tool's entry: only that code's positives fail
    for code in sorted(DATA_POSITIVES):
        without = [e for e in ents if e.code != code]
        own = [fires_code(without, n, code) for n in DATA_POSITIVES[code]]
        others = [fires_code(without, n, c) for c, ns in DATA_POSITIVES.items()
                  if c != code for n in ns]
        t.check("bite remove %s: its own positives fail" % code, not any(own))
        t.check("bite remove %s: every other code still fires" % code, all(others))

    # (c) map two tools to one code: the isolation test fails, the loader refuses
    datto = [e for e in ents if e.code == "RMM-012"][0]
    clash = VendorEntry(code="RMM-012", tool="Kaseya VSA", key="kaseyavsa", vendor="Kaseya",
                        suffixes=["vsax.net"], exact=["license.kaseya.net"], sources=["x"])
    mapped = [e for e in ents if e.code != "RMM-013"] + [clash]
    t.check("bite two tools on one code: the isolation test fails",
            len(check_isolation(mapped)) > 0)
    try:
        parse_vendor_data({"tools": [
            {"code": "RMM-012", "name": "Datto RMM", "suffixes": ["centrastage.net"],
             "source": "x"},
            {"code": "RMM-012", "name": "Datto RMM", "suffixes": ["vsax.net"], "source": "x"}]})
        t.check("bite two tools on one code: the loader refuses it", False)
    except VendorDataError:
        t.check("bite two tools on one code: the loader refuses it", True)
    t.eq("bite two tools on one code: restored", check_isolation(ents), [])

    # (d) drop the website exclusions: the vendors' own sites fire
    stripped = [VendorEntry(e.code, e.tool, e.key, e.vendor, e.exact, e.suffixes, (),
                            e.annotate, e.sources) for e in ents]
    loud = negatives_silent(stripped)
    t.check("bite exclusions removed: the vendor websites fire",
            {"www.ninjaone.com", "docs.level.io", "www.pulseway.com"} <= set(loud))

    # (e) Quick Assist exact match loosened to a suffix
    loose = [VendorEntry(e.code, e.tool, e.key, e.vendor, (), tuple(e.exact), e.exclude,
                         e.annotate, e.sources) if e.code == "RMM-010" else e for e in ents]
    t.check("bite Quick Assist exact -> suffix: a label under the name fires",
            "foo.remoteassistance.support.services.microsoft.com" in negatives_silent(loose))

    # (f) dedup keyed by vendor instead of code: Datto RMM and Kaseya VSA collapse
    # the raw descriptor: reading _key_for off the class unwraps the
    # staticmethod, and putting the bare function back would bind self to it
    saved_key = RmmWatch.__dict__["_key_for"]
    RmmWatch._key_for = staticmethod(lambda code, k, host, sn, sa:
                                     (CODE_META[code]["vendor"], k, canon_addr(host)))
    try:
        det = _feed(_det(), [mk_frame(A["client"], A["server"], 48100, 443,
                                      mk_client_hello("tunnel.rmm.datto.com")),
                             mk_frame(A["client"], A["server"], 48101, 443,
                                      mk_client_hello("dispatcher1.vsax.net"))])
        collapsed = len(det.findings)
    finally:
        RmmWatch._key_for = saved_key
    t.eq("bite dedup by vendor: Datto RMM and Kaseya VSA collapse into one", collapsed, 1)
    det = _feed(_det(), [mk_frame(A["client"], A["server"], 48102, 443,
                                  mk_client_hello("tunnel.rmm.datto.com")),
                         mk_frame(A["client"], A["server"], 48103, 443,
                                  mk_client_hello("dispatcher1.vsax.net"))])
    t.eq("bite dedup by vendor: restored to one finding per code", len(det.findings), 2)

    # (g) multi_rmm_host measured from FIRST sighting instead of last
    saved_ann = RmmWatch._annotate_common

    def first_seen_variant(self, code, session_class, host, sn, sa, port, now, anns):
        prior = self.host_tools.setdefault(host, {})
        others = [c for c, ts in prior.items() if c != code and now - ts <= MULTI_RMM_WINDOW]
        prior.setdefault(code, now)
        if others:
            anns.add("multi_rmm_host")
        return anns
    t0 = 1700000000.0
    seq = [(t0, mk_frame(A["client"], A["server"], 48200, 443,
                         mk_client_hello("remoteassistance.support.services.microsoft.com"))),
           (t0 + 23 * 3600, mk_frame(A["client"], A["server"], 48201, 443,
                                     mk_client_hello("relay.support.services.microsoft.com"))),
           (t0 + 25 * 3600, mk_frame(A["client"], A["server"], 48202, 443,
                                     mk_sc_preamble("evil.example.net")))]
    RmmWatch._annotate_common = first_seen_variant
    try:
        det = _feed_at(_det(), seq)
        missed = "multi_rmm_host" not in [f for f in det.findings.values()
                                          if f.code == "RMM-001"][0].annotations
    finally:
        RmmWatch._annotate_common = saved_ann
    t.check("bite first-seen window: the staging handoff is missed", missed)
    det = _feed_at(_det(), seq)
    t.check("bite first-seen window: restored", "multi_rmm_host" in
            [f for f in det.findings.values() if f.code == "RMM-001"][0].annotations)

    return t.done(quiet)


# ---------------------------------------------------------------------------
# Tier: README verifier - every factual claim in the README is read back out
# of the code, so the document cannot drift away from the module.
# ---------------------------------------------------------------------------


def tier_readme(path="README.md", quiet=False):
    t = Tier("readme-verifier")
    if not os.path.exists(path):
        t.check("README.md present at %s" % path, False)
        return t.done(quiet)
    text = open(path, "r", encoding="utf-8").read()

    t.check("README names the module version", VERSION in text)
    t.check("README names the module", MODULE in text and MODULE_TITLE in text)

    for code, (name, tool, classes) in FINDING_CODES.items():
        t.check("README lists %s" % code, code in text)
        t.check("README lists the finding name %s" % name, name in text)
        t.check("README names the tool for %s (%s)" % (code, tool), tool in text)
        # the registry row is the one whose second cell is the finding name;
        # a code may also appear in other tables, such as the names table
        row = [ln for ln in text.splitlines() if ln.startswith("| " + code)
               and ln.split("|")[2].strip().startswith(name)]
        if t.check("README has a table row for %s" % code, len(row) == 1):
            cell = row[0]
            for k in classes:
                t.check("README row %s declares class %s" % (code, k),
                        k in cell.split("|")[3])
            if code in DISABLED_CODES:
                t.check("README row %s is marked dropped" % code, "Dropped" in cell)
            else:
                t.check("README row %s is not marked dropped" % code, "Dropped" not in cell)

    for code in sorted(DATA_CODES):
        row = [ln for ln in text.splitlines() if ln.startswith("| " + code)
               and ln.split("|")[2].strip().startswith(FINDING_CODES[code][0])]
        if row:
            t.check("README row %s says it comes from the data file" % code,
                    "data file" in row[0])
    for code in sorted(RETIRED_CODES):
        row = [ln for ln in text.splitlines() if ln.startswith("| " + code)]
        if t.check("README has a row for retired %s" % code, len(row) == 1):
            t.check("README row %s is marked retired" % code, "Retired" in row[0])
            t.check("README row %s is not marked active" % code, "Active" not in row[0])
    t.check("README names the next free code", NEXT_FREE_CODE in text)
    for code in sorted(DATA_CODES):
        t.check("README names the allowlist key for %s" % code,
                "`%s`" % CODE_META[code]["key"] in text or CODE_META[code]["key"] in text)
    t.check("README records the Remote Help annotation", "shared_with_remote_help" in text)
    t.check("README records that session_active did not ship",
            "session_active" in text and "Not shipped" in text)
    t.check("README records the loader's refusals", "refuses" in text)
    t.check("README records the walked-and-out tools", "Webex" in text and "DameWare" in text)

    for gate, note in GATE_NOTES.items():
        t.check("README lists gate %s" % gate, gate in text)
    t.check("README records that G3 failed and RMM-004 is dropped",
            "G3" in text and "RMM-004" in text and "dropped" in text.lower())

    claims = {
        "ledger TTL 24 h": str(LEDGER_TTL // 3600) in text,
        "ledger cap 16,384": "16,384" in text or str(LEDGER_CAP) in text,
        "correlation window 5 minutes": "5 min" in text,
        "first-seen window 10 minutes": "10 min" in text,
        "ScreenConnect default relay port": str(SC_RELAY_DEFAULT_PORT) in text,
        "RustDesk default port range": "21115" in text and "21119" in text,
        "TeamViewer port": str(TV_PORT) in text,
        "RustDesk websocket paths": all(p in text for p in RD_WS_PATHS),
        "MeshCentral agent path": MC_AGENT_PATHS[0] in text,
        "severity is High": "High" in text,
    }
    for label, ok in claims.items():
        t.check("README states %s" % label, ok)

    # the state table: each cap read back from its constant, in its own row
    rows = [ln for ln in text.splitlines() if ln.startswith("|")]
    for row_label, value in (("open finding windows", LEDGER_CAP),
                             ("closed windows (archive)", ARCHIVE_CAP),
                             ("first-payload flow table", FLOW_CAP),
                             ("suppressed sightings", SUPPRESSED_CAP),
                             ("address canonicaliser cache", CANON_CACHE)):
        hit = [ln for ln in rows if row_label in ln]
        t.check("README's state table gives %s as %s" % (row_label, "{:,}".format(value)),
                len(hit) == 1 and "{:,}".format(value) in hit[0].split("|")[2])
    hit = [ln for ln in rows if "followed h2c connections" in ln]
    t.check("README's state table gives the h2c cap as %s" % "{:,}".format(H2_FLOW_CAP),
            len(hit) == 1 and "{:,}".format(H2_FLOW_CAP) in hit[0].split("|")[2])
    t.check("README names RMM-023's service path", "`%s<method>`" % NZ_SERVICE_PREFIX in text)
    t.check("README names RMM-023's default port", "default %d" % NZ_DEFAULT_PORT in text)
    t.check("README has a gate row for G9", any(ln.startswith("| **G9** |") for ln in rows))
    t.check("README has a gate row for G10", any(ln.startswith("| **G10** |") for ln in rows))
    hit = [ln for ln in rows if "remembered TLS connections" in ln]
    t.check("README's state table gives the TLS memory cap as %s" % "{:,}".format(TLS_FLOW_CAP),
            len(hit) == 1 and "{:,}".format(TLS_FLOW_CAP) in hit[0].split("|")[2])
    t.check("README names RMM-024's certificate names",
            "`%s`" % ME_SUBJECT_CN in text and "`%s`" % ME_ISSUER_CN in text)
    t.check("README gives RMM-024's default ports",
            all("%s %d" % (k, p) in text for k, p in (("HTTPS", ME_TLS_PORTS[0]),
                                                      ("HTTP", ME_HTTP_PORTS[0]),
                                                      ("HTTPS", ME_TLS_PORTS[1]),
                                                      ("HTTP", ME_HTTP_PORTS[1]))))
    t.check("README carries RMM-023's annotations",
            all("`%s`" % a in text for a in ("cleartext_grpc", "interactive_session",
                                              "agent_secret_in_clear", "method_unlisted")))
    for tier in ("self-test", "conformance", "v6-parity", "data-codes", "soak", "fuzz",
                 "bite", "xcheck", "rd-oracle", "lab", "me-oracle", "nezha-oracle", "corpus",
                 "readme-verifier"):
        t.check("README's tier table has a row for %s" % tier,
                any(ln.startswith("| %s |" % tier) for ln in rows))
    t.check("README names both window states",
            '"window": "open"' in text and '"window": "closed"' in text)
    t.check("README documents the errors block of the per-frame guard",
            "`errors`" in text and "per-frame guard" in text)
    t.check("README says sessions count sightings", "sightings" in text)
    t.check("README says pcapng is read natively", "## Reading pcapng" in text
            and "PCAPNG_SHB" in globals() and "if_tsresol" in text)

    t.check("README answers the dual-stack question",
            "dual stack" in text.lower() or "dual-stack" in text.lower())
    t.check("README records the first-fragment policy",
            "first" in text and "fragment" in text)
    t.check("README scopes the live-IPv6 limit to the kernel cmdline",
            "ipv6.disable=1" in text and "CONFIG_IPV6" in text)
    # the README must not claim a leg the code does not ship
    t.check("README does not claim an AnyDesk on-premises leg",
            "not covered" in text.lower() or "no wire marker" in text.lower())
    t.check("README does not claim a MeshCentral TLS leg",
            "TLS leg" in text)
    return t.done(quiet)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog=MODULE,
        description="%s %s - passive rogue remote-access (RMM) detector. "
                    "Passive only: this module never transmits." % (MODULE_TITLE, VERSION))
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface", help="capture live from this interface (read only)")
    src.add_argument("--pcap", help="read this capture file")
    ap.add_argument("--config", default="", help="rmmwatch.yaml (optional; empty by default)")
    ap.add_argument("--vendors", default=DEFAULT_VENDOR_FILE,
                    help="data-file tool list (default: the one shipped beside the module)")
    ap.add_argument("--rustdesk-offport", action="store_true",
                    help="decode RustDesk rendezvous outside 21115-21119 (off by default)")
    ap.add_argument("--count", type=int, default=0, help="stop after N packets (live)")
    ap.add_argument("--timeout", type=int, default=None, help="stop after N seconds (live)")
    ap.add_argument("--json", action="store_true", help="emit the report as JSON")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--conformance", action="store_true")
    ap.add_argument("--v6-parity", action="store_true")
    ap.add_argument("--bite", action="store_true")
    ap.add_argument("--data-codes", action="store_true")
    ap.add_argument("--soak", action="store_true")
    ap.add_argument("--fuzz", action="store_true")
    ap.add_argument("--verify-readme", action="store_true")
    ap.add_argument("--readme", default="README.md")
    ap.add_argument("--all-tiers", action="store_true",
                    help="self-test, conformance, v6 parity, data codes, soak, fuzz, bite "
                         "and the README verifier")
    ap.add_argument("--list-codes", action="store_true")
    ap.add_argument("--gates", action="store_true", help="print the build gate notes")
    args = ap.parse_args(argv)

    if args.list_codes:
        for code in sorted(FINDING_CODES):
            name, tool, classes = FINDING_CODES[code]
            status = "DROPPED" if code in DISABLED_CODES else "active"
            src = "data file" if code in DATA_CODES else "built in"
            print("%-8s %-22s %-24s classes=%-4s key=%-14s %-9s %s"
                  % (code, name, tool, ",".join(classes), CODE_META[code]["key"],
                     src, status))
        for code, why in sorted(RETIRED_CODES.items()):
            print("%-8s RETIRED - %s" % (code, why))
        print("next free code: %s" % NEXT_FREE_CODE)
        return 0

    if args.gates:
        for g in sorted(GATE_NOTES):
            print("%s: %s\n" % (g, GATE_NOTES[g]))
        return 0

    tiers = []
    if args.all_tiers:
        tiers = ["self", "conf", "v6", "data", "soak", "fuzz", "bite", "readme"]
    else:
        if args.self_test:
            tiers.append("self")
        if args.conformance:
            tiers.append("conf")
        if args.v6_parity:
            tiers.append("v6")
        if args.data_codes:
            tiers.append("data")
        if args.soak:
            tiers.append("soak")
        if args.fuzz:
            tiers.append("fuzz")
        if args.bite:
            tiers.append("bite")
        if args.verify_readme:
            tiers.append("readme")
    if tiers:
        ok = True
        for name in tiers:
            if name == "self":
                ok &= tier_self_test()
            elif name == "conf":
                ok &= tier_conformance()
            elif name == "v6":
                ok &= tier_v6_parity()
            elif name == "data":
                ok &= tier_data_codes()
            elif name == "soak":
                ok &= tier_soak()
            elif name == "fuzz":
                ok &= tier_fuzz()
            elif name == "bite":
                ok &= tier_bite()
            elif name == "readme":
                ok &= tier_readme(args.readme)
        return 0 if ok else 1

    if not args.iface and not args.pcap:
        ap.error("give --iface, --pcap, or a tier flag")

    det = build_detector(args)
    if args.pcap:
        n = run_pcap(det, args.pcap)
    else:
        # Live capture streams. Each new finding is written and flushed the
        # moment it is raised - as one JSON line with --json - and the full
        # report follows when capture stops. Before this, live mode printed
        # nothing until capture ended, which with no --timeout is never.
        def _stream(f):
            if args.json:
                sys.stdout.write(json.dumps({"event": "finding", **f.to_dict()},
                                            sort_keys=True) + "\n")
            else:
                sys.stdout.write(format_finding_line(f) + "\n")
            sys.stdout.flush()
        det.on_new_finding = _stream
        sys.stderr.write("%s %s: capturing on %s (passive, nothing is transmitted); "
                         "findings stream as they are raised\n"
                         % (MODULE_TITLE, VERSION, args.iface))
        sys.stderr.flush()
        n = run_live(det, args.iface, count=args.count, timeout=args.timeout)

    rep = det.report()
    rep["packets"] = n
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        print("%s %s - %d packets, %d findings, %d suppressed (%s)"
              % (MODULE_TITLE, VERSION, n, len(rep["findings"]),
                 len(rep["suppressed"]), rep["config"]))
        for f in rep["findings"]:
            print("  [%s] %s  class %s  %s" % (f["severity"], f["code"],
                                               f["session_class"], f["reads"]))
            print("        marker=%s port=%s annotations=%s"
                  % (f["marker"], f["port"], ",".join(f["annotations"]) or "-"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
