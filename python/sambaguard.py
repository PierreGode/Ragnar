#!/usr/bin/env python3
"""sambaguard - Ragnar "Samba Guard".

Passive detector for Samba's own remotely-triggerable CVEs that have a fixed
shape on the wire. Receive-only: AF_PACKET live capture or pcap replay.
No BPF filter is ever compiled (IPv6 extension-header blind spot, LESSON AE).

Scope rule: Samba Guard owns bugs in Samba's own code. A bug Windows shares
rides the protocol module instead (SMB session takeover -> smbwatch).

A finding means the attack traffic was seen. It does not say the server is
vulnerable, except where the server's own answer shows it (SMG-001/002/003).
"""
import argparse
import json
import os
import re
import signal
import socket
import struct
import sys
import time

VERSION = "0.1.0-dev"
MODULE = "sambaguard"

# code: (severity, class, cve, title)
REGISTRY = {
    "SMG-001": ("CRITICAL", "ATTACK", "CVE-2026-125632",
                "svcctl QueryServiceStatusEx reply carries uninitialised server memory after the 36-byte status (leak confirmed on the wire)"),
    "SMG-002": ("CRITICAL", "ATTACK", "CVE-2017-7494",
                "Named pipe opened with a path separator or '..' in its name (SambaCry upload-and-run, or private-socket escape)"),
    "SMG-003": ("HIGH", "ATTACK", "CVE-2021-44142",
                "Client wrote Samba's private AppleDouble metadata attribute (vfs_fruit out-of-bounds write)"),
    "SMG-004": ("CRITICAL", "ATTACK", "CVE-2026-135113",
                "LDAP message declares a length near 4 GiB (32-bit allocator wrap)"),
    "SMG-005": ("HIGH", "ATTACK", "CVE-2026-125628",
                "Client sent an LDAP response PDU as its first message (ldapsrv_do_call unhandled tag)"),
    "SMG-006": ("HIGH", "ATTACK", "CVE-2026-142149",
                "RootDSE netlogon search with a DomainGuid filter and the notification control (use-after-free)"),
    "SMG-007": ("HIGH", "ATTACK", "CVE-2026-120375",
                "Kerberos/kpasswd TCP message declares a length over Samba's 4 MiB limit (memory exhaustion)"),
    "SMG-008": ("HIGH", "ATTACK", "CVE-2022-44640",
                "Kerberos PA-FX-FAST armored request whose DER does not decode (Heimdal ASN.1 free of uninitialised memory)"),
    "SMG-009": ("HIGH", "ATTACK", "CVE-2026-6949",
                "DNS TSIG record whose uncompressed size exceeds the whole message (dns_crypto buffer underflow)"),
    "SMG-012": ("HIGH", "ATTACK", "CVE-2023-34966",
                "Spotlight (mdssvc) query with a typed array whose element count is below 1 (sl_unpack_loop infinite loop)"),
    # Posture / context, emitted once per server per run.
    "SMG-050": ("INFO", "EXPOSURE", "CVE-2026-125632",
                "svcctl QueryServiceStatusEx reply seen with a correctly zeroed tail (this server answers the SMG-001 call)"),
    "SMG-051": ("INFO", "EXPOSURE", "CVE-2023-34966",
                "Spotlight (mdssvc) is in use on this server (the SMG-012 surface is configured)"),
}

FIXED = {
    "CVE-2026-125632": "4.25.4, 4.24.11, 4.23.15",
    "CVE-2017-7494": "4.6.4, 4.5.10, 4.4.14",
    "CVE-2023-3961": "4.18.8, 4.17.11, 4.16.11",
    "CVE-2021-44142": "4.15.5, 4.14.12, 4.13.17",
    "CVE-2026-135113": "4.25.4, 4.24.11, 4.23.15",
    "CVE-2026-125628": "4.25.3",
    "CVE-2026-142149": "4.25.4, 4.24.11, 4.23.15",
    "CVE-2026-120375": "4.25.4, 4.24.11, 4.23.15",
    "CVE-2022-44640": "Heimdal 7.7.1 (Samba 4.17.4, 4.16.8, 4.15.13)",
    "CVE-2026-6949": "4.24.5",
    "CVE-2023-34966": "4.18.5, 4.17.10, 4.16.11",
}

FIXED_NOTE = ("upstream Samba releases; distribution packages (Ubuntu, Debian, RHEL, SUSE) and "
              "appliance firmware backport the fix under their own version numbers, so check the "
              "distribution or vendor advisory rather than the version string")

# Second CVE fixed by the same rule, where one marker covers two records.
ALSO_CVE = {"SMG-002": "CVE-2023-3961"}


def code_band(code):
    """Numeric band; >=50 is posture/exposure class (LESSON AK: never string-compare codes)."""
    return int(code.split("-")[1])


# ---------------------------------------------------------------- constants
ETH_P_IP, ETH_P_IPV6 = 0x0800, 0x86DD
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
NH_HOP, NH_ROUTING, NH_FRAG, NH_AUTH, NH_NONE, NH_DEST = 0, 43, 44, 51, 59, 60
IPV6_EXT_HDRS = (NH_HOP, NH_ROUTING, NH_FRAG, NH_AUTH, NH_DEST)
EH_WALK_CAP = 64

SMB_PORTS = (445, 139)
LDAP_PORTS = (389, 3268)
KRB_PORTS = (88, 464)
DNS_PORT = 53

# Samba's own constants, read from the fixing commits. Each is asserted by the
# conformance tier against the source line it came from.
LDAP_SERVER_MAX_MSG = 256 * 1024 * 1024      # ldap_backend.c cap after CVE-2026-135113
KRB_TCP_MAX = 4 * 1024 * 1024                # kdc-server.c limit after CVE-2026-120375
KRB_TCP_CEILING = 256 * 1024 * 1024          # above this the allocator refuses: not this bug
SVCCTL_STATUS_BYTES = 36                     # SERVICE_STATUS_PROCESS, the only bytes the fix copies
DNS_MAX_MESSAGE = 65535                      # dns_crypto.c SMB_ASSERT(in->length <= UINT16_MAX)
LDAP_TAG_EXTENDED_RESPONSE = 0x78            # the tag ldapsrv_do_call mishandled
LDAP_OID_NOTIFICATION = "1.2.840.113556.1.4.528"
SQ_TYPE_TOC = 0x8800
AFPINFO_EA_NETATALK = "org.netatalk.Metadata"

# DCERPC interface UUIDs (little-endian wire form is built from these strings).
UUID_SVCCTL = "367abb81-9844-35f1-ad32-98f038001003"
UUID_MDSSVC = "885d85fb-c754-4062-a0e7-6872ce0064f4"
OPNUM_QUERY_SERVICE_STATUS_EX = 40
OPNUM_MDSSVC_CMD = 2


def _uuid_le(text):
    """UUID string -> 16 bytes in DCERPC wire order (first three fields little-endian)."""
    a, b, c, d, e = text.split("-")
    return (struct.pack("<IHH", int(a, 16), int(b, 16), int(c, 16))
            + bytes.fromhex(d) + bytes.fromhex(e))


SVCCTL_UUID_BYTES = _uuid_le(UUID_SVCCTL)
MDSSVC_UUID_BYTES = _uuid_le(UUID_MDSSVC)


# ---------------------------------------------------------------- link layer
def l3_from_frame(buf, linktype):
    """Return (ethertype, offset) or (None, None). Skips up to two VLAN tags (LESSON AQ)."""
    if linktype == 1:
        if len(buf) < 14:
            return None, None
        et, off = struct.unpack_from("!H", buf, 12)[0], 14
        tags = 0
        while et in VLAN_TPIDS and tags < 2:
            if len(buf) < off + 4:
                return None, None
            et = struct.unpack_from("!H", buf, off + 2)[0]
            off += 4
            tags += 1
        return et, off
    if linktype == 113:
        if len(buf) < 16:
            return None, None
        return struct.unpack_from("!H", buf, 14)[0], 16
    if linktype == 276:
        if len(buf) < 20:
            return None, None
        return struct.unpack_from("!H", buf, 0)[0], 20
    if linktype in (101, 12, 14):
        if not buf:
            return None, None
        v = buf[0] >> 4
        return (ETH_P_IP if v == 4 else ETH_P_IPV6 if v == 6 else None), 0
    if linktype == 228:
        return ETH_P_IP, 0
    if linktype == 229:
        return ETH_P_IPV6, 0
    return None, None


def ntop6(b):
    try:
        return socket.inet_ntop(socket.AF_INET6, b)
    except (OSError, ValueError):
        return ":".join("%x" % struct.unpack_from("!H", b, i)[0] for i in range(0, 16, 2))


def endpoint(ip, port, af):
    """RFC 3986 rendering so host and port can be split back apart (LESSON AE)."""
    return "[%s]:%d" % (ip, port) if af == 6 else "%s:%d" % (ip, port)


def eh_len(nh, data, pos):
    if nh == NH_AUTH:
        return (data[pos + 1] + 2) * 4
    if nh == NH_FRAG:
        return 8
    return (data[pos + 1] + 1) * 8


class L4(object):
    __slots__ = ("af", "src", "dst", "sport", "dport", "proto", "payload", "flags")

    def __init__(self, af, src, dst, sport, dport, proto, payload, flags=0):
        self.af, self.src, self.dst = af, src, dst
        self.sport, self.dport, self.proto = sport, dport, proto
        self.payload, self.flags = payload, flags

    @property
    def a(self):
        return endpoint(self.src, self.sport, self.af)

    @property
    def b(self):
        return endpoint(self.dst, self.dport, self.af)


def parse_l4(buf, linktype):
    """Frame -> L4 or None. The payload is trimmed to the length the headers
    declare, never to the frame length: a NIC pads anything under 60 bytes and
    that padding is otherwise read as payload (LESSON AX)."""
    et, off = l3_from_frame(buf, linktype)
    if et == ETH_P_IP:
        if len(buf) < off + 20 or buf[off] >> 4 != 4:
            return None
        ihl = (buf[off] & 0x0F) * 4
        if ihl < 20:
            return None
        tot = struct.unpack_from("!H", buf, off + 2)[0]
        if struct.unpack_from("!H", buf, off + 6)[0] & 0x1FFF:
            return None                      # non-first fragment
        end = min(len(buf), off + tot) if tot >= ihl else len(buf)
        proto, af = buf[off + 9], 4
        src, dst = socket.inet_ntoa(buf[off + 12:off + 16]), socket.inet_ntoa(buf[off + 16:off + 20])
        p, pend = off + ihl, end
    elif et == ETH_P_IPV6:
        if len(buf) < off + 40 or buf[off] >> 4 != 6:
            return None
        plen = struct.unpack_from("!H", buf, off + 4)[0]
        end = min(len(buf), off + 40 + plen) if plen else len(buf)
        nh, p, count = buf[off + 6], off + 40, 0
        while nh in IPV6_EXT_HDRS:
            if nh == NH_FRAG:
                return None                  # fragmented: not reassembled here
            if count >= EH_WALK_CAP or p + 2 > len(buf):
                return None
            count += 1
            nxt, ln = buf[p], eh_len(nh, buf, p)
            nh, p = nxt, p + ln
        if nh == NH_NONE:
            return None
        proto, af = nh, 6
        src, dst = ntop6(buf[off + 8:off + 24]), ntop6(buf[off + 24:off + 40])
        pend = end
    else:
        return None
    if pend <= p or pend > len(buf):
        pend = len(buf)
    if proto == 6:
        if pend < p + 20:
            return None
        sport, dport = struct.unpack_from("!HH", buf, p)
        doff = (buf[p + 12] >> 4) * 4
        if doff < 20:
            return None
        flags = buf[p + 13]
        return L4(af, src, dst, sport, dport, 6, buf[p + doff:pend], flags)
    if proto == 17:
        if pend < p + 8:
            return None
        sport, dport, ulen = struct.unpack_from("!HHH", buf, p)
        end2 = p + ulen if 8 <= ulen <= pend - p else pend
        return L4(af, src, dst, sport, dport, 17, buf[p + 8:end2])
    return None


# ---------------------------------------------------------------- SMB framing
# Samba speaks SMB on two framings: direct TCP on 445 (a 4-byte header whose
# first octet is zero and whose low 24 bits are the length) and NBT session
# service on 139 (type 0x00, one flag octet that extends the length, 16 bits).
SMB2_MAGIC = b"\xfeSMB"
SMB1_MAGIC = b"\xffSMB"
SMB2_TRANSFORM = b"\xfdSMB"          # encrypted: nothing inside is readable
SMB2_HDR = 64

SMB2_NEGOTIATE, SMB2_SESSION_SETUP, SMB2_LOGOFF = 0, 1, 2
SMB2_TREE_CONNECT, SMB2_TREE_DISCONNECT, SMB2_CREATE = 3, 4, 5
SMB2_CLOSE, SMB2_READ, SMB2_WRITE, SMB2_IOCTL, SMB2_SET_INFO = 6, 8, 9, 11, 17
SMB2_FLAGS_SERVER_TO_REDIR = 0x1
SHARE_TYPE_PIPE = 2
FSCTL_PIPE_TRANSCEIVE = 0x0011C017
FILE_FULL_EA_INFORMATION = 0x0F
SMB2_0_INFO_FILE = 0x01
SMB1_NT_CREATE_ANDX = 0xA2
STATUS_SUCCESS = 0x00000000


def smb_frames(buf, port):
    """Yield (consumed, message) for whole SMB messages at the head of buf."""
    pos = 0
    while len(buf) - pos >= 4:
        h = buf[pos:pos + 4]
        if port == 139:
            if h[0] != 0x00:
                break                        # session request/keepalive: not a message
            ln = ((h[1] & 0x01) << 16) | struct.unpack_from("!H", h, 2)[0]
        else:
            if h[0] != 0x00:
                break
            ln = struct.unpack_from("!I", b"\x00" + h[1:4])[0]
        if ln == 0:
            pos += 4
            continue
        if ln > 16 * 1024 * 1024:
            break
        if len(buf) - pos - 4 < ln:
            break
        yield pos + 4 + ln, buf[pos + 4:pos + 4 + ln]
        pos += 4 + ln
    return


def smb2_chain(msg):
    """Yield each SMB2 message in a compounded chain as (header, body)."""
    off, guard = 0, 0
    while off + SMB2_HDR <= len(msg) and guard < 32:
        guard += 1
        if msg[off:off + 4] != SMB2_MAGIC:
            return
        nxt = struct.unpack_from("<I", msg, off + 20)[0]
        end = off + nxt if nxt and off + nxt <= len(msg) else len(msg)
        yield msg[off:off + SMB2_HDR], msg[off + SMB2_HDR:end]
        if not nxt or off + nxt <= off:
            return
        off += nxt


def smb2_fields(hdr):
    """command, is_response, status, tree id, session id."""
    cmd = struct.unpack_from("<H", hdr, 12)[0]
    flags = struct.unpack_from("<I", hdr, 16)[0]
    status = struct.unpack_from("<I", hdr, 8)[0]
    tid = struct.unpack_from("<I", hdr, 36)[0]
    sid = struct.unpack_from("<Q", hdr, 40)[0]
    return cmd, bool(flags & SMB2_FLAGS_SERVER_TO_REDIR), status, tid, sid


def utf16(buf, off, ln):
    if off < 0 or ln < 0 or off + ln > len(buf):
        return None
    try:
        return buf[off:off + ln].decode("utf-16-le", "replace")
    except (UnicodeDecodeError, LookupError):
        return None


def smb2_create_name(hdr, body):
    """CREATE request -> (name, create-context blob) with offsets taken from the
    header start, which is how SMB2 counts them."""
    if len(body) < 56:
        return None, b""
    noff, nlen = struct.unpack_from("<HH", body, 44)
    coff, clen = struct.unpack_from("<II", body, 48)
    whole = hdr + body
    name = utf16(whole, noff, nlen)
    ctx = whole[coff:coff + clen] if clen and coff + clen <= len(whole) else b""
    return name, ctx


def create_contexts(blob):
    """Yield (tag, data) from a CREATE context chain."""
    off, guard = 0, 0
    while off + 16 <= len(blob) and guard < 64:
        guard += 1
        nxt = struct.unpack_from("<I", blob, off)[0]
        noff, nlen = struct.unpack_from("<HH", blob, off + 4)
        doff, dlen = struct.unpack_from("<HI", blob, off + 10)
        tag = blob[off + noff:off + noff + nlen] if noff and off + noff + nlen <= len(blob) else b""
        data = blob[off + doff:off + doff + dlen] if doff and off + doff + dlen <= len(blob) else b""
        yield tag, data
        if not nxt:
            return
        off += nxt


def ea_names(blob):
    """Yield EA names from a FILE_FULL_EA_INFORMATION chain."""
    off, guard = 0, 0
    while off + 8 <= len(blob) and guard < 256:
        guard += 1
        nxt = struct.unpack_from("<I", blob, off)[0]
        nlen = blob[off + 5]
        name = blob[off + 8:off + 8 + nlen]
        if off + 8 + nlen <= len(blob):
            yield name.decode("ascii", "replace")
        if not nxt:
            return
        off += nxt


# ---------------------------------------------------------------- DCERPC
DCERPC_REQUEST, DCERPC_RESPONSE, DCERPC_BIND, DCERPC_BIND_ACK = 0, 2, 11, 12
PFC_FIRST, PFC_LAST = 0x01, 0x02


def dcerpc_pdus(buf):
    """Yield (ptype, pfc_flags, call_id, body) for each PDU in buf."""
    pos, guard = 0, 0
    while pos + 24 <= len(buf) and guard < 64:
        guard += 1
        if buf[pos] != 5 or buf[pos + 1] != 0:
            return
        ptype, pfc = buf[pos + 2], buf[pos + 3]
        if buf[pos + 4] != 0x10:             # little-endian data representation only
            return
        flen = struct.unpack_from("<H", buf, pos + 8)[0]
        alen = struct.unpack_from("<H", buf, pos + 10)[0]
        cid = struct.unpack_from("<I", buf, pos + 12)[0]
        if flen < 24 or pos + flen > len(buf):
            return
        yield ptype, pfc, cid, buf[pos + 16:pos + flen - alen]
        pos += flen
    return


def bind_interfaces(body):
    """Interface UUIDs offered in a bind PDU body (body starts at max_xmit)."""
    out = []
    if len(body) < 12:
        return out
    n = body[8]
    off = 12
    for _ in range(min(n, 16)):
        if off + 24 > len(body):
            break
        ntrans = body[off + 2]
        out.append(body[off + 4:off + 20])
        off += 24 + 20 * max(1, ntrans)
    return out


def svcctl_status_tail(stub):
    """QueryServiceStatusEx reply stub -> (declared, examined, non-zero tail bytes,
    partial).

    The reply is an NDR conformant array: a 4-byte element count, then that many
    bytes, then pcbBytesNeeded and the WERROR. Samba's fix copies only the
    36-byte SERVICE_STATUS_PROCESS into a zeroed buffer, so on a fixed server
    every byte past 36 is zero; before the fix the rest is whatever the heap held.

    A client that asks for a large buffer gets a reply too big for one DCERPC
    fragment, so the array is cut off at the end of the first fragment - and that
    first fragment is where the leak shows. The array is therefore measured over
    the bytes that are actually present, with `partial` saying so, rather than
    thrown away for not being whole (found against real Samba traffic).

    Returns None when the reply is not shaped like this at all.
    """
    if len(stub) < 4 + SVCCTL_STATUS_BYTES:
        return None
    count = struct.unpack_from("<I", stub, 0)[0]
    if count < SVCCTL_STATUS_BYTES or count > 16 * 1024 * 1024:
        return None
    available = len(stub) - 4
    partial = count > available
    end = 4 + min(count, available)
    buf = stub[4:end]
    if len(buf) < SVCCTL_STATUS_BYTES:
        return None
    tail = buf[SVCCTL_STATUS_BYTES:]
    return count, len(buf), sum(1 for c in tail if c), partial


# ---------------------------------------------------------------- BER / DER
def ber_tlv(buf, off, end):
    """Read one TLV. Returns (tag, vstart, vend, next, flags) or None.

    flags carries what a DER checker needs: 'indef' for an indefinite length,
    'nonminimal' for a long form that did not need to be long, 'over' when the
    declared length runs past the parent, and 'wide' for a length over 4 octets
    (which Samba's own asn1_peek_tag_needed_size refuses).
    """
    if off >= end or off >= len(buf):
        return None
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        return None                          # multi-octet tag: not used by LDAP or Kerberos
    if off + 1 >= end:
        return None
    b, p, flags = buf[off + 1], off + 2, set()
    if b == 0x80:
        return tag, p, end, end, {"indef"}
    if b & 0x80:
        n = b & 0x7F
        if n > 4:
            flags.add("wide")
        if p + n > end:
            return None
        ln = int.from_bytes(buf[p:p + n], "big")
        p += n
        if ln < 0x80 or (n > 1 and buf[p - n] == 0):
            flags.add("nonminimal")
    else:
        ln = b
    vend = p + ln
    if vend > end:
        flags.add("over")
        vend = end
    return tag, p, vend, vend, flags


def ber_children(buf, start, end, cap=64):
    out, off, guard = [], start, 0
    while off < end and guard < cap:
        guard += 1
        t = ber_tlv(buf, off, end)
        if t is None or t[3] <= off:
            break
        out.append(t)
        off = t[3]
    return out


def ber_int(buf, vstart, vend, cap=8):
    """An ASN.1 INTEGER is signed two's complement: 0x88 is -120, and 136 is
    encoded as 0x00 0x88. Reading it unsigned would make a negative padata type
    look like PA-FX-FAST (caught against tshark's reading)."""
    if vend <= vstart or vend - vstart > cap:
        return None
    return int.from_bytes(buf[vstart:vend], "big", signed=True)


def der_strict(buf, start, end, depth=0):
    """Return a reason string if this subtree is not valid DER, else None.

    Only the rules Heimdal's generated decoder relies on: definite minimal
    lengths that fit exactly inside their parent, and a constructed value that
    is exactly filled by its children.
    """
    if depth > 16:
        return "nesting deeper than 16"
    off, guard = start, 0
    while off < end:
        guard += 1
        if guard > 64:
            return "more than 64 elements in one sequence"
        t = ber_tlv(buf, off, end)
        if t is None:
            return "truncated tag or length at byte %d" % off
        tag, vstart, vend, nxt, flags = t
        if "indef" in flags:
            return "indefinite length (not DER)"
        if "wide" in flags:
            return "length field wider than 4 octets"
        if "nonminimal" in flags:
            return "non-minimal length encoding"
        if "over" in flags:
            return "declared length runs past the end of its parent"
        if tag & 0x20:
            why = der_strict(buf, vstart, vend, depth + 1)
            if why:
                return why
        off = nxt
    return None


def ldap_declared_size(buf):
    """(total declared message size, header octets) from an LDAP message head."""
    if len(buf) < 2 or buf[0] != 0x30:
        return None
    b = buf[1]
    if not b & 0x80:
        return 2 + b, 2
    n = b & 0x7F
    if n == 0 or n > 4 or len(buf) < 2 + n:
        return None
    return 2 + n + int.from_bytes(buf[2:2 + n], "big"), 2 + n


LDAP_TAG_SEARCH_REQUEST = 0x63


def ldap_message(buf):
    """Parsed LDAP message -> (op tag, op vstart, op vend, controls present)."""
    seq = ber_tlv(buf, 0, len(buf))
    if seq is None or seq[0] != 0x30:
        return None
    kids = ber_children(buf, seq[1], seq[2], cap=8)
    if len(kids) < 2 or kids[0][0] != 0x02:
        return None
    op = kids[1]
    ctrls = [k for k in kids[2:] if k[0] == 0xA0]
    return op[0], op[1], op[2], ctrls


def ldap_control_oids(buf, ctrls):
    out = []
    for c in ctrls:
        for seq in ber_children(buf, c[1], c[2], cap=16):
            if seq[0] != 0x30:
                continue
            kids = ber_children(buf, seq[1], seq[2], cap=4)
            if kids and kids[0][0] == 0x04:
                out.append(buf[kids[0][1]:kids[0][2]].decode("ascii", "replace"))
    return out


# ---------------------------------------------------------------- Kerberos
PADATA_PA_FX_FAST = 136
KRB_AS_REQ_TAG, KRB_TGS_REQ_TAG = 0x6A, 0x6C      # [APPLICATION 10] / [APPLICATION 12]


CLAMPED = {"over", "indef", "wide"}


def krb_padata(buf):
    """Yield (padata type, vstart, vend) from an AS-REQ or TGS-REQ.

    Anything whose declared length does not fit inside its parent means the
    capture was cut short (a snaplen, or a datagram that did not all arrive),
    so nothing is yielded at all: a truncated capture must not read as an
    attacker's malformed DER.
    """
    top = ber_tlv(buf, 0, len(buf))
    if top is None or top[0] not in (KRB_AS_REQ_TAG, KRB_TGS_REQ_TAG):
        return
    if top[4] & CLAMPED:
        return
    seq = ber_tlv(buf, top[1], top[2])
    if seq is None or seq[0] != 0x30 or seq[4] & CLAMPED:
        return
    for field in ber_children(buf, seq[1], seq[2], cap=8):
        if field[0] != 0xA3:                  # [3] padata
            continue
        if field[4] & CLAMPED:
            return
        inner = ber_tlv(buf, field[1], field[2])
        if inner is None or inner[0] != 0x30 or inner[4] & CLAMPED:
            return
        for item in ber_children(buf, inner[1], inner[2], cap=16):
            if item[0] != 0x30 or item[4] & CLAMPED:
                continue
            ptype, pval = None, None
            for part in ber_children(buf, item[1], item[2], cap=4):
                if part[0] == 0xA1:
                    i = ber_tlv(buf, part[1], part[2])
                    if i and i[0] == 0x02:
                        ptype = ber_int(buf, i[1], i[2])
                elif part[0] == 0xA2:
                    if part[4] & CLAMPED:
                        return
                    i = ber_tlv(buf, part[1], part[2])
                    if i is None or i[4] & CLAMPED:
                        return
                    if i[0] == 0x04:
                        pval = (i[1], i[2])
            if ptype is not None and pval is not None:
                yield ptype, pval[0], pval[1]


def fast_request_fault(buf, start, end):
    """Judge a PA-FX-FAST-REQUEST value. Returns (verdict, detail).

    verdict is "ok" for a well-formed armored-data choice, "other-choice" for a
    tag this version does not define (a legal extension path, not the attack),
    or "malformed" when the DER itself does not decode.
    """
    t = ber_tlv(buf, start, end)
    if t is None:
        return "malformed", "truncated CHOICE tag or length"
    tag, vstart, vend, nxt, flags = t
    if "indef" in flags:
        return "malformed", "indefinite length (not DER)"
    if "over" in flags:
        return "malformed", "CHOICE length runs past the end of the padata value"
    if "wide" in flags:
        return "malformed", "length field wider than 4 octets"
    if "nonminimal" in flags:
        return "malformed", "non-minimal length encoding"
    if tag != 0xA0:
        return "other-choice", "CHOICE tag 0x%02x is not armored-data [0]" % tag
    why = der_strict(buf, vstart, vend)
    if why:
        return "malformed", why
    kids = ber_children(buf, vstart, vend, cap=4)
    if len(kids) != 1 or kids[0][0] != 0x30:
        return "malformed", "armored-data does not hold one SEQUENCE"
    members = [k[0] for k in ber_children(buf, kids[0][1], kids[0][2], cap=6)]
    want = [m for m in (0xA0, 0xA1, 0xA2) if m in members]
    if members != want:
        return "malformed", "KrbFastArmoredReq members out of order or repeated: %s" % (
            " ".join("0x%02x" % m for m in members),)
    if 0xA1 not in members or 0xA2 not in members:
        return "malformed", "KrbFastArmoredReq is missing req-checksum [1] or enc-fast-req [2]"
    return "ok", "armored-data decodes"


# ---------------------------------------------------------------- DNS
DNS_TYPE_TSIG, DNS_CLASS_ANY = 250, 255


def dns_name(buf, off, limit=None):
    """Read a possibly compressed name. Returns (labels, bytes consumed here,
    uncompressed wire length) or None. Samba follows at most 5 pointers."""
    if limit is None:
        limit = len(buf)
    labels, pos, consumed, hops, done = [], off, None, 0, False
    while True:
        if pos >= limit:
            return None
        ln = buf[pos]
        if ln == 0:
            pos += 1
            if consumed is None:
                consumed = pos - off
            done = True
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= limit:
                return None
            if consumed is None:
                consumed = pos + 2 - off
            nxt = ((ln & 0x3F) << 8) | buf[pos + 1]
            hops += 1
            if hops > 5 or nxt >= limit:
                return None                  # more pointers than Samba follows
            pos = nxt
            continue
        if ln & 0xC0:
            return None
        if pos + 1 + ln > limit:
            return None
        labels.append(buf[pos + 1:pos + 1 + ln])
        pos += 1 + ln
        if len(labels) > 128:
            return None
    if not done:
        return None
    return labels, consumed, sum(1 + len(l) for l in labels) + 1


def dns_tsig_record(buf):
    """Find the last additional record when it is a TSIG, and measure it.

    Samba cuts the TSIG off the request by subtracting the length of the record
    *re-serialised without compression* from the length of the packet it
    received. Where the record's uncompressed form is larger than the whole
    message that subtraction runs below zero.

    Returns a dict, or None when the message holds no trailing TSIG.
    """
    if len(buf) < 12:
        return None
    qd, an, ns, ar = struct.unpack_from("!HHHH", buf, 4)
    if ar == 0 or qd > 64 or an > 1024 or ns > 1024 or ar > 64:
        return None
    off = 12
    for _ in range(qd):
        n = dns_name(buf, off)
        if n is None:
            return None
        off += n[1] + 4
    for _ in range(an + ns):
        r = _dns_skip_rr(buf, off)
        if r is None:
            return None
        off = r
    last = None
    for i in range(ar):
        n = dns_name(buf, off)
        if n is None or off + n[1] + 10 > len(buf):
            return None
        name_un = n[2]
        p = off + n[1]
        rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", buf, p)
        rstart = p + 10
        if rstart + rdlen > len(buf):
            return None
        last = {"index": i, "is_tsig": rtype == DNS_TYPE_TSIG, "rr_class": rclass,
                "name_uncompressed": name_un, "rdlength": rdlen, "rdata_start": rstart,
                "record_start": off}
        off = rstart + rdlen
    if last is None or not last["is_tsig"] or last["index"] + 1 != ar:
        return None                          # Samba refuses a TSIG that is not last
    r = last
    alg = dns_name(buf, r["rdata_start"])
    if alg is None or alg[1] > r["rdlength"]:
        return None
    q = r["rdata_start"] + alg[1]
    if q + 10 > len(buf):
        return None
    mac_size = struct.unpack_from("!H", buf, q + 8)[0]
    q2 = q + 10 + mac_size
    if q2 + 6 > len(buf):
        return None
    other_size = struct.unpack_from("!H", buf, q2 + 4)[0]
    # ndr_push_dns_res_rec: name, type, class, ttl, rdlength, then the TSIG rdata
    # with both names written out in full.
    uncompressed = (r["name_uncompressed"] + 10 + alg[2]
                    + 6 + 2 + 2 + mac_size + 2 + 2 + 2 + other_size)
    r.update({"algorithm_uncompressed": alg[2], "mac_size": mac_size,
              "other_size": other_size, "uncompressed_size": uncompressed,
              "on_wire_size": len(buf) - r["record_start"]})
    return r


def _dns_skip_rr(buf, off):
    n = dns_name(buf, off)
    if n is None:
        return None
    p = off + n[1]
    if p + 10 > len(buf):
        return None
    rdlen = struct.unpack_from("!H", buf, p + 8)[0]
    end = p + 10 + rdlen
    return end if end <= len(buf) else None


# ---------------------------------------------------------------- Spotlight
SL_MAGIC_BE = b"md031234"
SL_ARRAY_TYPES = {0x0000: "null", 0x8400: "int64", 0x0e00: "uuid",
                  0x8500: "float", 0x8600: "date"}


def sl_header(blob):
    """Mirror the preamble of marshalling.c sl_unpack, and return
    (endian character, base offset, TOC offset) or None when this is not a blob.

    The magic is NOT a pattern to match: sl_unpack treats the first eight bytes as
    big-endian only when they are exactly "md031234" and as little-endian in every
    other case, whatever they hold. So the blob is confirmed by its header and its
    trailing TOC tag, which is what the server itself checks.
    """
    if len(blob) < 24:
        return None
    e = ">" if blob[:8] == SL_MAGIC_BE else "<"
    hdr = struct.unpack_from(e + "Q", blob, 8)[0]
    total_octets, data_octets = hdr & 0xFFFFFFFF, hdr >> 32
    if total_octets < 1 or data_octets < 1:
        return None
    data_bytes = (data_octets - 1) * 8
    total_bytes = (total_octets - 1) * 8
    if data_bytes >= total_bytes or total_bytes > len(blob) - 16:
        return None
    toc = 16 + data_bytes
    if toc + 8 > len(blob):
        return None
    tag = struct.unpack_from(e + "Q", blob, toc)[0]
    if ((tag & 0xFFFF0000) >> 16) != SQ_TYPE_TOC:
        return None
    return e, 16, toc


def sl_tags(blob):
    """Walk a Spotlight blob's tag stream the way sl_unpack_loop does.

    Yields (offset, type, count, size). Samba's fix refuses a count below 1 for
    every array type, because sl_unpack_loop subtracts the count from the number
    of elements left and a count of zero never advances it.
    """
    head = sl_header(blob)
    if head is None:
        return
    e, base, toc = head
    off, guard = base, 0
    while off + 8 <= toc and guard < 4096:
        guard += 1
        val = struct.unpack_from(e + "Q", blob, off)[0]
        size = (val & 0xFFFF) * 8
        typ = (val & 0xFFFF0000) >> 16
        count = val >> 32
        yield off, typ, count, size
        if typ == 0x0200:                    # complex: the nested tag follows
            off += 8
            continue
        if size <= 0:
            return
        off += size


def sl_zero_count(blob):
    """First array tag whose element count is below 1, or None."""
    for off, typ, count, size in sl_tags(blob):
        if typ in SL_ARRAY_TYPES and count < 1:
            return {"offset": off, "type": SL_ARRAY_TYPES[typ],
                    "type_code": "0x%04x" % typ, "count": count, "tag_size": size}
    return None


def sl_find_blob(stub):
    """Locate a Spotlight blob inside an mdssvc_cmd request stub.

    The blob is found by the NDR conformant-varying array header that carries it -
    max_count, an offset of zero, then an equal actual_count - and each candidate is
    confirmed with sl_header, the server's own test.

    It is deliberately not found by its magic. sl_unpack accepts any eight bytes that
    are not exactly "md031234" as a little-endian blob, so the magic is attacker-chosen
    and carries no fixed shape. Matching on it missed Samba's own attack buffer, whose
    magic is the byte-reversed "432130dm": a search for "0dm" lands five bytes into the
    field, and the blob is then read from the wrong offset and nothing fires. Measured
    against rpc.mdssvc.mdscmd.mdssvc_sl_unpack_loop on the wire.
    """
    n = len(stub)
    fallback = None
    for i in range(0, max(0, n - 12), 4):
        maxc, offs, actc = struct.unpack_from("<III", stub, i)
        if offs or maxc != actc or not 24 <= actc <= n - (i + 12):
            continue
        at = i + 12
        blob = stub[at:at + actc]
        if sl_header(blob) is not None:
            return at, blob
        if fallback is None:
            fallback = (at, blob)
    # No NDR anchor held up. Fall back to any aligned offset the server itself would
    # accept, so an unexpected stub layout still cannot hide the blob.
    for at in range(0, max(0, n - 24), 4):
        if sl_header(stub[at:]) is not None:
            return at, stub[at:]
    return fallback


# ---------------------------------------------------------------- state
STREAM_CAP = 2 * 1024 * 1024
TABLE_CAP = 4096


class Conn(object):
    """One TCP connection, as seen from a tap."""
    __slots__ = ("buf", "ts", "trees", "calls", "ifaces", "pipes", "encrypted",
                 "head_seen", "pending", "ldap_seen", "smb1_unicode", "held")

    def __init__(self, ts):
        self.buf = [bytearray(), bytearray()]
        self.ts = ts
        self.trees = {}            # tree id -> share type
        self.calls = {}            # DCERPC call id -> opnum
        self.ifaces = set()        # interface UUIDs bound on this connection
        self.pipes = {}            # file id -> pipe name
        self.encrypted = False
        self.head_seen = [False, False]
        self.pending = {}          # (message id, command) -> request detail
        self.ldap_seen = [0, 0]
        self.smb1_unicode = True
        self.held = {}             # (message id, command) -> a finding waiting for its answer


class Engine(object):
    def __init__(self, cooldown=60.0, ldap_max=LDAP_SERVER_MAX_MSG,
                 krb_max=KRB_TCP_MAX, stream_cap=STREAM_CAP):
        self.cooldown = cooldown
        self.ldap_max = ldap_max
        self.krb_max = krb_max
        self.stream_cap = stream_cap
        self.findings = []
        self.conns = {}
        self._last = {}
        self._once = set()
        self._last_expire = 0.0
        self.verdict_wait = 5.0
        self.stats = {"frames": 0, "smb_messages": 0, "ldap_messages": 0,
                      "krb_messages": 0, "dns_messages": 0, "dcerpc_pdus": 0,
                      "encrypted_smb_sessions": 0}

    # ------------------------------------------------------------ emit
    def _emit(self, code, ts, src, dst, evidence, key=None, confidence="confirmed-shape",
              severity=None, setup_unknown=False):
        sev, klass, cve, title = REGISTRY[code]
        k = (code, key if key is not None else (src, dst))
        if klass == "EXPOSURE":
            if k in self._once:
                return None
            self._once.add(k)
        else:
            last = self._last.get(k)
            if last is not None and ts - last < self.cooldown:
                return None
            self._last[k] = ts
        f = {
            "module": MODULE, "version": VERSION, "code": code,
            "severity": severity or sev, "class": klass, "cve": cve, "title": title,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)),
            "src": src, "dst": dst, "confidence": confidence,
            "fixed_in": FIXED[cve], "fixed_in_note": FIXED_NOTE,
            "evidence": evidence,
        }
        if code in ALSO_CVE:
            f["also_cve"] = ALSO_CVE[code]
            f["also_fixed_in"] = FIXED[ALSO_CVE[code]]
        if setup_unknown:
            f["setup_visible"] = False
            f["setup_note"] = ("the wire does not show whether the configuration this bug "
                               "needs is present on the server")
        self.findings.append(f)
        return f

    def _hold(self, c, slot, code, ts, src, dst, evidence, key, severity, setup_unknown):
        c.held[slot] = {"code": code, "ts": ts, "src": src, "dst": dst, "evidence": evidence,
                        "key": key, "severity": severity, "setup_unknown": setup_unknown}

    def _release(self, c, slot, ts, answer, severity=None, extra=None, setup_unknown=None):
        h = c.held.pop(slot, None)
        if h is None:
            return None
        ev = dict(h["evidence"], answer=answer)
        if extra:
            ev.update(extra)
        return self._emit(h["code"], ts, h["src"], h["dst"], ev, key=h["key"],
                          severity=severity or h["severity"],
                          setup_unknown=h["setup_unknown"] if setup_unknown is None
                          else setup_unknown)

    def _flush_held(self, c, ts, force=False):
        """Report anything the server never answered, or whose answer was not captured."""
        for slot in [k for k, v in c.held.items() if force or ts - v["ts"] > self.verdict_wait]:
            h = c.held.pop(slot)
            self._emit(h["code"], h["ts"], h["src"], h["dst"],
                       dict(h["evidence"], answer="not seen (no reply captured)"),
                       key=h["key"], severity=h["severity"], setup_unknown=h["setup_unknown"])

    def finish(self, ts=None):
        """Flush every held event. Called at the end of a replay or a capture run."""
        ts = ts if ts is not None else time.time()
        for c in list(self.conns.values()):
            self._flush_held(c, ts, force=True)
        return self.findings

    # ------------------------------------------------------------ dispatch
    def process(self, frame, ts, linktype=1):
        start = len(self.findings)
        self.stats["frames"] += 1
        self._expire(ts)
        p = parse_l4(frame, linktype)
        if p is None:
            return []
        if p.proto == 17:
            self._udp(p, ts)
        else:
            self._tcp(p, ts)
        return self.findings[start:]

    def _udp(self, p, ts):
        if DNS_PORT in (p.sport, p.dport) and p.payload:
            self.stats["dns_messages"] += 1
            self._dns(p, ts, p.payload)
        elif p.dport in KRB_PORTS or p.sport in KRB_PORTS:
            if p.payload and p.dport in KRB_PORTS:
                self.stats["krb_messages"] += 1
                self._krb_body(p, ts, p.payload)

    def _flow(self, p):
        """Connection key and direction index (0 = toward the server)."""
        a, b = (p.src, p.sport), (p.dst, p.dport)
        server_ports = SMB_PORTS + LDAP_PORTS + KRB_PORTS
        if p.dport in server_ports and p.sport not in server_ports:
            return (a, b), 0
        if p.sport in server_ports and p.dport not in server_ports:
            return (b, a), 1
        return ((a, b), 0) if a <= b else ((b, a), 1)

    def _tcp(self, p, ts):
        if not (set(SMB_PORTS + LDAP_PORTS + KRB_PORTS) & {p.sport, p.dport}):
            return
        key, d = self._flow(p)
        if p.flags & 0x02 and not p.flags & 0x10:
            self.conns.pop(key, None)         # fresh SYN: forget the old connection
        if p.flags & 0x04:
            gone = self.conns.pop(key, None)
            if gone is not None:
                self._flush_held(gone, ts, force=True)
            return
        if not p.payload:
            return
        c = self.conns.get(key)
        if c is None:
            if len(self.conns) >= TABLE_CAP:
                self._expire(ts, force=True)
            c = self.conns[key] = Conn(ts)
        c.ts = ts
        buf = c.buf[d]
        if len(buf) + len(p.payload) > self.stream_cap:
            del buf[:]
        buf += p.payload
        port = p.dport if d == 0 else p.sport
        if port in SMB_PORTS:
            self._smb_stream(c, d, p, ts, port)
        elif port in LDAP_PORTS:
            self._ldap_stream(c, d, p, ts)
        elif port in KRB_PORTS:
            self._krb_stream(c, d, p, ts)

    # ------------------------------------------------------------ SMB
    def _smb_stream(self, c, d, p, ts, port):
        buf = c.buf[d]
        consumed = 0
        for upto, msg in smb_frames(bytes(buf), port):
            consumed = upto
            self.stats["smb_messages"] += 1
            if msg[:4] == SMB2_TRANSFORM:
                if not c.encrypted:
                    c.encrypted = True
                    self.stats["encrypted_smb_sessions"] += 1
                continue
            if msg[:4] == SMB2_MAGIC:
                for hdr, body in smb2_chain(msg):
                    self._smb2(c, d, p, ts, hdr, body)
            elif msg[:4] == SMB1_MAGIC:
                self._smb1(c, d, p, ts, msg)
        if consumed:
            del buf[:consumed]

    def _smb2(self, c, d, p, ts, hdr, body):
        cmd, is_resp, status, tid, sid = smb2_fields(hdr)
        mid = struct.unpack_from("<Q", hdr, 24)[0]
        server, client = (p.b, p.a) if d == 0 else (p.a, p.b)
        if cmd == SMB2_TREE_CONNECT:
            if not is_resp:
                path = None
                if len(body) >= 8:
                    off, ln = struct.unpack_from("<HH", body, 4)
                    path = utf16(hdr + body, off, ln)
                c.pending[(mid, cmd)] = {"path": path}
            else:
                req = c.pending.pop((mid, cmd), None)
                stype = body[2] if len(body) > 2 else 0
                if status == STATUS_SUCCESS:
                    if len(c.trees) < 256:
                        c.trees[tid] = stype
                    if req and req.get("path") and stype == SHARE_TYPE_PIPE:
                        pass
            return
        if cmd == SMB2_CREATE and not is_resp:
            name, ctx = smb2_create_name(hdr, body)
            c.pending[(mid, cmd)] = {"name": name, "ctx": ctx, "tid": tid}
            self._create_request(c, p, ts, name, ctx, tid, client, server, mid)
            return
        if cmd == SMB2_CREATE and is_resp:
            req = c.pending.pop((mid, cmd), None)
            if req is not None:
                self._create_answer(c, p, ts, req, status, body, client, server, mid)
            return
        if cmd == SMB2_SET_INFO and not is_resp:
            names = self._setinfo_eas(hdr, body)
            c.pending[(mid, cmd)] = {"eas": names}
            if AFPINFO_EA_NETATALK in names:
                self._hold(c, (mid, cmd), "SMG-003", ts, client, server,
                           {"route": "SMB2 SET_INFO FileFullEaInformation",
                            "attribute": AFPINFO_EA_NETATALK, "attributes": names},
                           (client, server), "HIGH", True)
            return
        if cmd == SMB2_SET_INFO and is_resp:
            c.pending.pop((mid, cmd), None)
            accepted = status == STATUS_SUCCESS
            self._release(c, (mid, cmd), ts, "accepted" if accepted else "refused",
                          severity="CRITICAL" if accepted else "HIGH",
                          extra={"status": "0x%08x" % status}, setup_unknown=not accepted)
            return
        if cmd in (SMB2_IOCTL, SMB2_WRITE, SMB2_READ):
            self._pipe_payload(c, d, p, ts, cmd, is_resp, body, hdr, client, server)

    def _setinfo_eas(self, hdr, body):
        if len(body) < 16 or body[2] != SMB2_0_INFO_FILE or body[3] != FILE_FULL_EA_INFORMATION:
            return []
        blen = struct.unpack_from("<I", body, 4)[0]
        boff = struct.unpack_from("<H", body, 8)[0]
        whole = hdr + body
        if boff + blen > len(whole):
            return []
        return list(ea_names(whole[boff:boff + blen]))

    # ------------------------------- SMG-002 / SMG-003 on CREATE
    def _create_request(self, c, p, ts, name, ctx, tid, client, server, mid=0):
        if name is None:
            return
        for tag, data in create_contexts(ctx):
            if tag == b"ExtA" and AFPINFO_EA_NETATALK in list(ea_names(data)):
                self._hold(c, (mid, SMB2_CREATE, "ea"), "SMG-003", ts, client, server,
                           {"route": "SMB2 CREATE ExtA context",
                            "attribute": AFPINFO_EA_NETATALK, "file": name},
                           (client, server), "HIGH", True)
        if c.trees.get(tid) != SHARE_TYPE_PIPE:
            return
        bad = self._pipe_name_fault(name)
        if bad:
            self._hold(c, (mid, SMB2_CREATE, "pipe"), "SMG-002", ts, client, server,
                       dict(bad, pipe=name, route="SMB2 CREATE on an IPC$ tree"),
                       (client, server, name), "HIGH", False)

    @staticmethod
    def _pipe_name_fault(name):
        """Samba refuses exactly two shapes: a '/' anywhere in the pipe name, and
        the name '..'. A backslash is ordinary and never fires."""
        n = name.lstrip("\\")
        low = n.lower()
        if low.startswith("pipe\\"):
            low = low[5:]
            n = n[5:]
        if n == "..":
            return {"reason": "pipe name is '..'", "cve_leg": "CVE-2023-3961",
                    "fix": "local_np.c ISDOTDOT() check"}
        if "/" in n:
            return {"reason": "pipe name holds a path separator",
                    "cve_leg": "CVE-2017-7494 (absolute or relative path)"
                               if n.startswith("/") or "/" in n else "CVE-2017-7494",
                    "separators": n.count("/"),
                    "fix": "srv_pipe.c strchr(pipename, '/') check"}
        return None

    def _create_answer(self, c, p, ts, req, status, body, client, server, mid=0):
        name = req.get("name")
        if len(body) >= 80:
            fid = bytes(body[64:80])
            if len(c.pipes) < 256 and name and c.trees.get(req.get("tid")) == SHARE_TYPE_PIPE:
                c.pipes[fid] = name
        opened = status == STATUS_SUCCESS
        self._release(c, (mid, SMB2_CREATE, "ea"), ts,
                      "accepted" if opened else "refused",
                      severity="CRITICAL" if opened else "HIGH",
                      extra={"status": "0x%08x" % status}, setup_unknown=not opened)
        self._release(c, (mid, SMB2_CREATE, "pipe"), ts, "opened" if opened else "refused",
                      severity="CRITICAL" if opened else "HIGH",
                      extra={"status": "0x%08x" % status})

    # ------------------------------- SMB1
    def _smb1(self, c, d, p, ts, msg):
        if len(msg) < 33:
            return
        cmd = msg[4]
        flags2 = struct.unpack_from("<H", msg, 10)[0]
        is_resp = bool(msg[9] & 0x80)
        unicode_on = bool(flags2 & 0x8000)
        server, client = (p.b, p.a) if d == 0 else (p.a, p.b)
        if cmd != SMB1_NT_CREATE_ANDX or is_resp:
            return
        wct = msg[32]
        words = msg[33:33 + wct * 2]
        if wct < 24 or len(words) < 48:
            return
        nlen = struct.unpack_from("<H", words, 5)[0]
        bpos = 33 + wct * 2
        if bpos + 2 > len(msg):
            return
        data = msg[bpos + 2:]
        if unicode_on:
            if len(data) and (bpos + 2) % 2:
                data = data[1:]
            name = data[:nlen].decode("utf-16-le", "replace")
        else:
            name = data[:nlen].decode("latin-1", "replace")
        name = name.split("\x00")[0]
        if not name.lstrip("\\").lower().startswith("pipe\\"):
            return
        bad = self._pipe_name_fault(name)
        if bad:
            self._emit("SMG-002", ts, client, server,
                       dict(bad, pipe=name, route="SMB1 NT_CREATE_ANDX on \\PIPE\\",
                            answer="not read (the SMB1 reply is not paired)"),
                       key=(client, server, name), severity="HIGH")

    # ------------------------------- DCERPC carried on a named pipe
    def _pipe_payload(self, c, d, p, ts, cmd, is_resp, body, hdr, client, server):
        whole = hdr + body
        data = b""
        if cmd == SMB2_IOCTL and len(body) >= 48:
            ctl = struct.unpack_from("<I", body, 4)[0]
            if ctl != FSCTL_PIPE_TRANSCEIVE:
                return
            off, cnt = struct.unpack_from("<II", body, 32 if is_resp else 24)
            if not is_resp:
                off, cnt = struct.unpack_from("<II", body, 24)
            data = whole[off:off + cnt] if off and off + cnt <= len(whole) else b""
        elif cmd == SMB2_WRITE and not is_resp and len(body) >= 16:
            off = struct.unpack_from("<H", body, 2)[0]
            cnt = struct.unpack_from("<I", body, 4)[0]
            data = whole[off:off + cnt] if off and off + cnt <= len(whole) else b""
        elif cmd == SMB2_READ and is_resp and len(body) >= 16:
            off, cnt = body[2], struct.unpack_from("<I", body, 4)[0]
            data = whole[off:off + cnt] if off and off + cnt <= len(whole) else b""
        if not data:
            return
        for ptype, pfc, cid, pbody in dcerpc_pdus(data):
            self.stats["dcerpc_pdus"] += 1
            if ptype == DCERPC_BIND:
                for u in bind_interfaces(pbody):
                    if len(c.ifaces) < 32:
                        c.ifaces.add(u)
            elif ptype == DCERPC_REQUEST and len(pbody) >= 8:
                opnum = struct.unpack_from("<H", pbody, 6)[0]
                if len(c.calls) < 512:
                    c.calls[cid] = opnum
                self._rpc_request(c, ts, opnum, pbody[8:], client, server)
            elif ptype == DCERPC_RESPONSE:
                opnum = c.calls.get(cid)
                if opnum is not None and len(pbody) >= 8:
                    self._rpc_response(c, ts, opnum, pbody[8:], pfc, client, server)

    def _rpc_request(self, c, ts, opnum, stub, client, server):
        if MDSSVC_UUID_BYTES not in c.ifaces or opnum != OPNUM_MDSSVC_CMD:
            return
        self._emit("SMG-051", ts, client, server, {"service": "mdssvc (Spotlight)"},
                   key=(server,))
        found = sl_find_blob(stub)
        if found is None:
            return
        at, blob = found
        bad = sl_zero_count(blob)
        if bad:
            self._emit("SMG-012", ts, client, server,
                       dict(bad, route="mdssvc_cmd request blob", blob_offset_in_stub=at,
                            magic=blob[:8].decode("latin-1"),
                            note="sl_unpack_loop never advances on a count below 1"),
                       key=(client, server), setup_unknown=True)

    def _rpc_response(self, c, ts, opnum, stub, pfc, client, server):
        if opnum != OPNUM_QUERY_SERVICE_STATUS_EX:
            return
        if SVCCTL_UUID_BYTES not in c.ifaces and "svcctl" not in [
                n.lower().lstrip("\\") for n in c.pipes.values()]:
            return
        if not pfc & PFC_FIRST:
            return                            # the leak is in the first fragment
        t = svcctl_status_tail(stub)
        if t is None:
            return
        declared, examined, nonzero, partial = t
        ev = {"route": "svcctl QueryServiceStatusEx reply (opnum %d)" % opnum,
              "array_declared_bytes": declared, "array_bytes_examined": examined,
              "status_bytes": SVCCTL_STATUS_BYTES,
              "tail_bytes_examined": examined - SVCCTL_STATUS_BYTES,
              "nonzero_tail_bytes": nonzero,
              "first_fragment_only": partial}
        if nonzero:
            ev["note"] = ("the leaked bytes are not reported: on a domain controller this "
                          "buffer has been seen to hold password material")
            self._emit("SMG-001", ts, server, client, ev, key=(server, client),
                       confidence="server-confirmed-unpatched")
        elif examined > SVCCTL_STATUS_BYTES:
            ev["note"] = ("every byte past the status was zero, which is what the fix "
                          "produces; a server answering this call is in scope for SMG-001")
            self._emit("SMG-050", ts, server, client, ev, key=(server,))

    # ------------------------------------------------------------ LDAP
    def _ldap_stream(self, c, d, p, ts):
        buf = c.buf[d]
        server, client = (p.b, p.a) if d == 0 else (p.a, p.b)
        guard = 0
        while len(buf) >= 2 and guard < 64:
            guard += 1
            if buf[0] != 0x30:
                del buf[:]                    # SASL-wrapped or not LDAP: nothing to read
                return
            sz = ldap_declared_size(bytes(buf[:8]))
            if sz is None:
                return
            total, hdrlen = sz
            if total > self.ldap_max:
                self._emit("SMG-004", ts, client, server,
                           {"declared_message_size": total, "header_octets": hdrlen,
                            "samba_limit": self.ldap_max,
                            "wrap_region": total > 0xFFFF0000,
                            "bytes_actually_seen": len(buf),
                            "direction": "client to server" if d == 0 else "server to client",
                            "note": "a 32-bit allocator wraps near 4 GiB; Samba now caps "
                                    "LDAP messages at 256 MiB"},
                           key=(client, server),
                           severity="CRITICAL" if total > 0xFFFF0000 else "HIGH")
                del buf[:]
                return
            if len(buf) < total:
                return
            msg = bytes(buf[:total])
            del buf[:total]
            c.ldap_seen[d] += 1
            self.stats["ldap_messages"] += 1
            if d == 0:
                self._ldap_request(c, ts, msg, client, server)

    def _ldap_request(self, c, ts, msg, client, server):
        m = ldap_message(msg)
        if m is None:
            return
        op, vstart, vend, ctrls = m
        if op == LDAP_TAG_EXTENDED_RESPONSE:
            self._emit("SMG-005", ts, client, server,
                       {"op_tag": "0x%02x" % op, "op": "ExtendedResponse",
                        "client_message_number": c.ldap_seen[0],
                        "note": "only a server sends a response PDU; ldapsrv_do_call had no "
                                "case for this tag until 4.25.3"},
                       key=(client, server))
            return
        if op != LDAP_TAG_SEARCH_REQUEST:
            return
        oids = ldap_control_oids(msg, ctrls)
        if LDAP_OID_NOTIFICATION not in oids:
            return
        kids = ber_children(msg, vstart, vend, cap=10)
        base = msg[kids[0][1]:kids[0][2]] if kids and kids[0][0] == 0x04 else b"?"
        body = msg[vstart:vend]
        wants_netlogon = re.search(br"(?i)netlogon", body) is not None
        by_guid = re.search(br"(?i)domainguid", body) is not None
        if not (wants_netlogon and by_guid):
            return
        self._emit("SMG-006", ts, client, server,
                   {"base_object": base.decode("utf-8", "replace") or "(RootDSE)",
                    "control": LDAP_OID_NOTIFICATION,
                    "controls": oids,
                    "asks_for_netlogon": wants_netlogon,
                    "filters_on_domainguid": by_guid,
                    "note": "ldap_decode_ndr_GUID freed the caller's filter value, which the "
                            "notification path then read again"},
                   key=(client, server))

    # ------------------------------------------------------------ Kerberos
    def _krb_stream(self, c, d, p, ts):
        buf = c.buf[d]
        server, client = (p.b, p.a) if d == 0 else (p.a, p.b)
        guard = 0
        while len(buf) >= 4 and guard < 64:
            guard += 1
            ln = struct.unpack_from("!I", bytes(buf[:4]))[0]
            if not c.head_seen[d]:
                c.head_seen[d] = True
                if self.krb_max < ln <= KRB_TCP_CEILING and d == 0:
                    self._emit("SMG-007", ts, client, server,
                               {"declared_length": ln, "samba_limit": self.krb_max,
                                "allocator_ceiling": KRB_TCP_CEILING,
                                "bytes_actually_seen": len(buf),
                                "port": p.dport if d == 0 else p.sport,
                                "note": "Samba now refuses a Kerberos TCP message over 4 MiB "
                                        "before allocating for it"},
                               key=(client, server))
                    del buf[:]
                    return
            if ln > KRB_TCP_CEILING or ln == 0:
                del buf[:]
                return
            if len(buf) < 4 + ln:
                return
            body = bytes(buf[4:4 + ln])
            del buf[:4 + ln]
            self.stats["krb_messages"] += 1
            if d == 0:
                self._krb_body(p, ts, body, client, server)

    def _krb_body(self, p, ts, body, client=None, server=None):
        if client is None:
            client, server = p.a, p.b
        for ptype, vstart, vend in krb_padata(body):
            if ptype != PADATA_PA_FX_FAST:
                continue
            verdict, detail = fast_request_fault(body, vstart, vend)
            if verdict != "malformed":
                continue
            self._emit("SMG-008", ts, client, server,
                       {"padata_type": ptype, "padata_name": "PA-FX-FAST",
                        "verdict": verdict, "reason": detail,
                        "value_bytes": vend - vstart,
                        "note": "an undefined CHOICE tag is a legal extension and is not "
                                "reported; only DER that cannot decode is"},
                       key=(client, server))

    # ------------------------------------------------------------ DNS
    def _dns(self, p, ts, body):
        if len(body) < 12 or body[2] & 0x80:
            return                            # responses are not the attack direction
        r = dns_tsig_record(body)
        if r is None:
            return
        if r["uncompressed_size"] <= len(body):
            return
        self._emit("SMG-009", ts, p.a, p.b,
                   {"message_bytes": len(body),
                    "tsig_uncompressed_size": r["uncompressed_size"],
                    "tsig_on_wire_size": r["on_wire_size"],
                    "owner_name_uncompressed": r["name_uncompressed"],
                    "algorithm_name_uncompressed": r["algorithm_uncompressed"],
                    "mac_size": r["mac_size"], "other_size": r["other_size"],
                    "overshoot_bytes": r["uncompressed_size"] - len(body),
                    "note": "dns_crypto.c subtracts the re-serialised record from the packet "
                            "length; a larger record makes that subtraction run below zero"},
                   key=(p.src, p.dst))

    # ------------------------------------------------------------ housekeeping
    def _expire(self, ts, force=False):
        if not force and ts - self._last_expire < 5.0:
            return
        self._last_expire = ts
        cut = 0 if force else 300.0
        for c in self.conns.values():
            self._flush_held(c, ts)
        for k in [k for k, v in self.conns.items() if ts - v.ts > cut]:
            self._flush_held(self.conns[k], ts, force=True)
            del self.conns[k]
        for k in [k for k, v in self._last.items() if ts - v > max(self.cooldown, 1.0) * 8]:
            del self._last[k]


# ---------------------------------------------------------------- pcap I/O
def read_pcap(path):
    """Yield (ts, linktype, frame). Classic pcap in both byte orders and both
    time units, and pcapng. A file still being written ends at its last whole
    record instead of raising."""
    with open(path, "rb") as fh:
        data = fh.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        if len(data) < 24:
            return
        le = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        ns = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        e = "<" if le else ">"
        lt = struct.unpack_from(e + "I", data, 20)[0] & 0x0FFFFFFF
        pos = 24
        while pos + 16 <= len(data):
            s, sub, incl, _ = struct.unpack_from(e + "IIII", data, pos)
            pos += 16
            if pos + incl > len(data):
                return
            yield s + sub / (1e9 if ns else 1e6), lt, data[pos:pos + incl]
            pos += incl
        return
    if magic == b"\x0a\x0d\x0d\x0a":
        pos, e, ifaces = 0, "<", []
        while pos + 12 <= len(data):
            btype = struct.unpack_from("<I", data, pos)[0]
            if btype == 0x0A0D0D0A:
                e = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                ifaces = []
            btype, blen = struct.unpack_from(e + "II", data, pos)
            if blen < 12 or pos + blen > len(data):
                return
            body = data[pos + 8:pos + blen - 4]
            if btype == 1 and len(body) >= 2:
                ifaces.append(struct.unpack_from(e + "H", body, 0)[0])
            elif btype == 6 and len(body) >= 20:
                iid, th, tl, cap = struct.unpack_from(e + "IIII", body, 0)
                yield ((th << 32) | tl) / 1e6, ifaces[iid] if iid < len(ifaces) else 1, body[20:20 + cap]
            elif btype == 3 and len(body) >= 4:
                yield 0.0, ifaces[0] if ifaces else 1, body[4:]
            pos += blen
        return
    raise ValueError("unsupported capture format")


# ---------------------------------------------------------------- live capture
ETH_P_ALL = 0x0003
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1
ARPHRD_LINKTYPE = {1: 1, 772: 1, 0xFFFE: 101, 512: 101, 519: 101, 768: 101,
                   769: 101, 776: 101, 778: 101}


def sysfs_ifindex(name):
    try:
        with open("/sys/class/net/%s/ifindex" % name) as fh:
            return int(fh.read())
    except (OSError, ValueError):
        return None


def open_iface(name, promisc):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    if name != "any":
        s.bind((name, 0))
        if promisc:
            ifindex = sysfs_ifindex(name)
            if ifindex is None:
                ifindex = socket.if_nametoindex(name)
            mreq = struct.pack("iHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
            try:
                s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass
    s.setblocking(False)
    return s


def live(ifaces, engine, out, timeout=None, promisc=True, reopen_every=5.0):
    """Receive-only capture on one or more interfaces. The link type comes from
    each packet's own sockaddr_ll, so a mixed set decodes correctly. An
    interface that goes down is kept; one that disappears is reopened by name
    when it returns, and the others keep capturing throughout."""
    import errno
    import select
    retryable = (errno.ENODEV, errno.ENXIO, errno.ENETDOWN, errno.EADDRNOTAVAIL)
    socks, last_try, idx = {}, {}, {}
    for n in ifaces:
        try:
            socks[n] = open_iface(n, promisc)
            idx[n] = sysfs_ifindex(n)
        except OSError as e:
            if e.errno not in retryable:
                raise
            socks[n] = None
            last_try[n] = time.time()
            sys.stderr.write("%s: %s unavailable (%s); will retry\n" % (MODULE, n, e.strerror))
    stop = {"v": False}
    warned, down = set(), set()

    def _stop(*_):
        stop["v"] = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    t_end = time.time() + timeout if timeout else None
    while not stop["v"] and (t_end is None or time.time() < t_end):
        now = time.time()
        for n, sk in list(socks.items()):
            if sk is None and now - last_try.get(n, 0) >= reopen_every:
                last_try[n] = now
                try:
                    socks[n] = open_iface(n, promisc)
                    idx[n] = sysfs_ifindex(n)
                    sys.stderr.write("%s: %s is back; capturing\n" % (MODULE, n))
                except OSError as e:
                    if e.errno not in retryable:
                        raise
        active = {sk: n for n, sk in socks.items() if sk is not None}
        if not active:
            time.sleep(0.5)
            continue
        ready, _, _ = select.select(list(active), [], [], 0.5)
        for s in ready:
            name = active[s]
            try:
                frame, addr = s.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError as e:
                cur = sysfs_ifindex(name) if name != "any" else idx.get(name)
                gone = name != "any" and (cur is None or cur != idx.get(name))
                if e.errno == errno.ENETDOWN and not gone:
                    if name not in down:
                        down.add(name)
                        sys.stderr.write("%s: %s link down; still listening\n" % (MODULE, name))
                    continue
                s.close()
                socks[name] = None
                last_try[name] = time.time()
                sys.stderr.write("%s: %s went away (%s); will reopen when it returns\n"
                                 % (MODULE, name, e.strerror))
                continue
            down.discard(name)
            lt = ARPHRD_LINKTYPE.get(addr[3])
            if lt is None:
                if addr[3] not in warned:
                    warned.add(addr[3])
                    sys.stderr.write("%s: %s has unsupported link type ARPHRD %d; its frames "
                                     "are skipped\n" % (MODULE, addr[0], addr[3]))
                continue
            for f in engine.process(frame, time.time(), lt):
                f["iface"] = addr[0]
                out.write(json.dumps(f) + "\n")
                out.flush()
    written = len(engine.findings)
    engine.finish(time.time())
    for f in engine.findings[written:]:
        out.write(json.dumps(f) + "\n")
    out.flush()
    for sk in socks.values():
        if sk is not None:
            sk.close()


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog=MODULE, description="Ragnar Samba Guard - passive Samba CVE detector")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface", help="live capture interface(s), comma-separated, or 'any' "
                                     "(AF_PACKET, receive-only)")
    src.add_argument("--pcap", help="replay a pcap/pcapng file")
    src.add_argument("--self-test", action="store_true")
    src.add_argument("--list-codes", action="store_true")
    ap.add_argument("--out", help="append JSON-lines findings here (default stdout)")
    ap.add_argument("--timeout", type=float, help="stop live capture after N seconds")
    ap.add_argument("--no-promisc", action="store_true")
    ap.add_argument("--cooldown", type=float, default=60.0)
    ap.add_argument("--ldap-max", type=int, default=LDAP_SERVER_MAX_MSG)
    ap.add_argument("--krb-max", type=int, default=KRB_TCP_MAX)
    ap.add_argument("--stats", action="store_true", help="print counters to stderr at the end")
    a = ap.parse_args(argv)
    if a.list_codes:
        print(json.dumps({c: {"severity": s, "class": k, "cve": v, "title": t}
                          for c, (s, k, v, t) in REGISTRY.items()}, indent=1))
        return 0
    if a.self_test:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import sambaguard_selftest
        return sambaguard_selftest.run()
    eng = Engine(a.cooldown, a.ldap_max, a.krb_max)
    out = open(a.out, "a") if a.out else sys.stdout
    try:
        if a.pcap:
            last = 0.0
            for ts, lt, frame in read_pcap(a.pcap):
                last = ts
                for f in eng.process(frame, ts, lt):
                    out.write(json.dumps(f) + "\n")
            written = len(eng.findings)
            eng.finish(last)
            for f in eng.findings[written:]:            # events still awaiting an answer
                out.write(json.dumps(f) + "\n")
        elif a.iface:
            live([i for i in a.iface.split(",") if i], eng, out, a.timeout, not a.no_promisc)
        else:
            ap.error("one of --iface, --pcap, --self-test, --list-codes is required")
    finally:
        if out is not sys.stdout:
            out.close()
    if a.stats:
        sys.stderr.write(json.dumps(eng.stats) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
