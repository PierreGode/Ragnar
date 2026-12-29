#!/usr/bin/env python3
"""Byte-level fixtures for sambaguard. Everything here is built as real frame
bytes and handed to the engine the way a capture would, so no test can read a
field that only a live object would expose (LESSON AG)."""
import struct

import sambaguard as S

CMAC, SMAC = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
C4, S4 = "10.20.0.9", "10.20.0.5"
C6, S6 = "2001:db8::9", "2001:db8::5"


def eth(payload, et=S.ETH_P_IP, vlans=()):
    out = SMAC + CMAC
    for v in vlans:
        out += struct.pack("!HH", 0x8100, v)
    out += struct.pack("!H", et) + payload
    return out + b"\x00" * max(0, 60 - (14 + 4 * len(vlans) + len(payload)))


def ip4(payload, proto, src, dst):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                      S.socket.inet_aton(src), S.socket.inet_aton(dst))
    return hdr + payload


def ip6(payload, proto, src, dst, exthdr=False):
    body = payload
    nh = proto
    if exthdr:                               # one DestOpts header, the shape a port filter misses
        pad = b"\x01\x04\x00\x00\x00\x00"
        body = bytes([proto, 0]) + pad + payload
        nh = S.NH_DEST
    hdr = struct.pack("!IHBB", 6 << 28, len(body), nh, 64)
    return (hdr + S.socket.inet_pton(S.socket.AF_INET6, src)
            + S.socket.inet_pton(S.socket.AF_INET6, dst) + body)


_SEQ = {}


def reset_seq():
    _SEQ.clear()


def tcp(payload, sport, dport, flags=0x18, seq=None):
    key = (sport, dport)
    if seq is None:
        seq = _SEQ.get(key, 1)
        _SEQ[key] = seq + len(payload)
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 8192, 0, 0) + payload


def udp(payload, sport, dport):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def frame(payload, sport, dport, af=4, proto=6, flags=0x18, exthdr=False, vlans=()):
    seg = tcp(payload, sport, dport, flags) if proto == 6 else udp(payload, sport, dport)
    if af == 4:
        return eth(ip4(seg, proto, C4 if dport in _SERVER else S4,
                       S4 if dport in _SERVER else C4), S.ETH_P_IP, vlans)
    return eth(ip6(seg, proto, C6 if dport in _SERVER else S6,
                   S6 if dport in _SERVER else C6, exthdr), S.ETH_P_IPV6, vlans)


_SERVER = set(S.SMB_PORTS + S.LDAP_PORTS + S.KRB_PORTS) | {53}


# ---------------------------------------------------------------- SMB2
def nbt(msg, port=445):
    if port == 139:
        return struct.pack("!BBH", 0, (len(msg) >> 16) & 1, len(msg) & 0xFFFF) + msg
    return struct.pack("!I", len(msg))[1:].rjust(4, b"\x00") + msg


def smb2(cmd, body, resp=False, status=0, tid=1, sid=0x2200, mid=1):
    flags = S.SMB2_FLAGS_SERVER_TO_REDIR if resp else 0
    hdr = (S.SMB2_MAGIC + struct.pack("<HHIHHIIQ", 64, 0, status, cmd, 1, flags, 0, mid)
           + struct.pack("<IIQ", 0, tid, sid) + b"\x00" * 16)
    assert len(hdr) == 64, len(hdr)
    return hdr + body


def tree_connect(path, mid=1):
    p = path.encode("utf-16-le")
    return smb2(S.SMB2_TREE_CONNECT, struct.pack("<HHHH", 9, 0, 72, len(p)) + p, mid=mid)


def tree_connect_reply(share_type=S.SHARE_TYPE_PIPE, tid=1, mid=1):
    return smb2(S.SMB2_TREE_CONNECT, struct.pack("<HBBIII", 16, share_type, 0, 0, 0, 0x1F01FF),
                resp=True, tid=tid, mid=mid)


def create_request(name, ctx=b"", tid=1, mid=2):
    n = name.encode("utf-16-le")
    coff = 120 + len(n) if ctx else 0
    body = (struct.pack("<HBBIQQIIIII", 57, 0, 0, 2, 0, 0, 0x100081, 0, 3, 1, 0x40)
            + struct.pack("<HHII", 120, len(n), coff, len(ctx)))
    assert len(body) == 56, len(body)
    return smb2(S.SMB2_CREATE, body + n + ctx, tid=tid, mid=mid)


def create_reply(status=0, tid=1, mid=2, fid=b"\x11" * 16):
    body = (struct.pack("<HBBI", 89, 0, 0, 1) + b"\x00" * 48
            + struct.pack("<II", 0x80, 0) + fid + struct.pack("<II", 0, 0))
    assert len(body) == 88, len(body)
    return smb2(S.SMB2_CREATE, body, resp=True, status=status, tid=tid, mid=mid)


def ea_blob(names):
    out = b""
    for i, n in enumerate(names):
        nb = n.encode("ascii")
        entry = struct.pack("<IBBH", 0, 0, len(nb), 4) + nb + b"\x00" + b"\x00\x00\x00\x00"
        pad = (-len(entry)) % 4
        entry += b"\x00" * pad
        if i != len(names) - 1:
            entry = struct.pack("<I", len(entry)) + entry[4:]
        out += entry
    return out


def set_info_ea(names, tid=1, mid=3):
    blob = ea_blob(names)
    body = (struct.pack("<HBBIHHI", 33, S.SMB2_0_INFO_FILE, S.FILE_FULL_EA_INFORMATION,
                        len(blob), 96, 0, 0) + b"\x11" * 16)
    assert len(body) == 32, len(body)
    return smb2(S.SMB2_SET_INFO, body + blob, tid=tid, mid=mid)


def set_info_reply(status=0, tid=1, mid=3):
    return smb2(S.SMB2_SET_INFO, struct.pack("<H", 2), resp=True, status=status, tid=tid, mid=mid)


def create_ctx_exta(names):
    data = ea_blob(names)
    tag = b"ExtA"
    body = struct.pack("<IHHHHI", 0, 16, 4, 0, 24, len(data)) + tag + b"\x00" * 4 + data
    return body


# ---------------------------------------------------------------- DCERPC
def dcerpc(ptype, body, call_id=1, pfc=0x03):
    return (struct.pack("<BBBB", 5, 0, ptype, pfc) + b"\x10\x00\x00\x00"
            + struct.pack("<HHI", 16 + len(body), 0, call_id) + body)


def bind(uuid_bytes, call_id=1):
    ctx = struct.pack("<HBB", 0, 1, 0) + uuid_bytes + struct.pack("<I", 2) + b"\x2b" * 20
    return dcerpc(S.DCERPC_BIND, struct.pack("<HHIBBH", 4280, 4280, 0, 1, 0, 0) + ctx, call_id)


def rpc_request(opnum, stub, call_id=1):
    return dcerpc(S.DCERPC_REQUEST, struct.pack("<IHH", len(stub), 0, opnum) + stub, call_id)


def rpc_response(stub, call_id=1, pfc=0x03):
    return dcerpc(S.DCERPC_RESPONSE, struct.pack("<IHBB", len(stub), 0, 0, 0) + stub,
                  call_id, pfc)


def ioctl_request(data, tid=1, mid=4):
    body = (struct.pack("<HHI", 57, 0, S.FSCTL_PIPE_TRANSCEIVE) + b"\x11" * 16
            + struct.pack("<IIIIIII", 120, len(data), 0, 0, 0, 65536, 0) + b"\x00" * 4)
    assert len(body) == 56, len(body)
    return smb2(S.SMB2_IOCTL, body + data, tid=tid, mid=mid)


def ioctl_reply(data, tid=1, mid=4):
    body = (struct.pack("<HHI", 49, 0, S.FSCTL_PIPE_TRANSCEIVE) + b"\x11" * 16
            + struct.pack("<IIII", 0, 0, 112, len(data)) + b"\x00" * 8)
    assert len(body) == 48, len(body)
    return smb2(S.SMB2_IOCTL, body + data, resp=True, tid=tid, mid=mid)


def svcctl_reply_stub(offered, returned, tail_fill, declared=None):
    """QueryServiceStatusEx reply: a conformant array, then bytes needed and the error.

    declared defaults to a whole array. Setting it higher than `returned` builds the
    cut-off first fragment real Samba sends for a large request: the array header
    declares the full size, only part of the bytes have arrived, and the trailing
    pcbBytesNeeded and WERROR are still to come in a later fragment.
    """
    buf = bytearray(b"\x10\x00\x00\x00" + b"\x00" * (returned - 4))
    for i in range(S.SVCCTL_STATUS_BYTES, returned):
        buf[i] = tail_fill[(i - S.SVCCTL_STATUS_BYTES) % len(tail_fill)] if tail_fill else 0
    if declared is not None and declared > returned:
        return struct.pack("<I", declared) + bytes(buf)
    return struct.pack("<I", returned) + bytes(buf) + struct.pack("<II", offered, 0)


# ---------------------------------------------------------------- Spotlight
# Real little-endian blobs carry the byte-reversed magic. sl_unpack never checks it:
# anything that is not exactly "md031234" is little-endian, so ARBITRARY is just as
# valid on the wire and the detector has to cope with both.
SL_MAGIC_LE = b"432130dm"
SL_MAGIC_ARBITRARY = bytes(range(8))


def sl_blob(entries, magic=b"md031234"):
    """entries: list of (type, count, size_or_count). Big-endian when the magic is
    exactly Samba's "md031234", little-endian otherwise, as sl_unpack decides."""
    e = ">" if magic == b"md031234" else "<"
    data = b""
    for typ, count, soc in entries:
        data += struct.pack(e + "Q", (count << 32) | (typ << 16) | soc) + b"\x00" * 8
    toc = struct.pack(e + "Q", (0 << 32) | (S.SQ_TYPE_TOC << 16) | 1)
    data_octets = len(data) // 8 + 1
    total_octets = (len(data) + len(toc)) // 8 + 1
    hdr = struct.pack(e + "Q", (data_octets << 32) | total_octets)
    return magic + hdr + data + toc


def mdssvc_stub_no_anchor(blob):
    """The same blob behind a header that carries no conformant-varying triple, so only
    the fallback locator can find it. Every 4-byte window before the blob is non-zero,
    which is what makes the (max_count, 0, actual_count) anchor absent."""
    return b"\x11" * 32 + blob


def mdssvc_stub(blob):
    """An mdssvc_cmd request stub: handle, the fixed arguments, then the blob behind
    its NDR pointer and conformant-array headers."""
    return (b"\x00" * 20 + struct.pack("<IIIII", 0, 1, 0x17, 0, 0x6B000001)
            + struct.pack("<III", len(blob), len(blob), 0x20000)
            + struct.pack("<III", len(blob), 0, len(blob)) + blob
            # max_fragment_size1, unkn7, max_fragment_size2, unkn8, unkn9: the request
            # does not end at the blob, so a locator that overshoots its start returns a
            # slice longer than the array.
            + struct.pack("<IIIII", 64 * 1024, 1, 64 * 1024, 0, 0))


# ---------------------------------------------------------------- LDAP
def der_int(n):
    """INTEGER, encoded the way DER requires: minimal octets, sign bit clear for a
    positive value (so 136 is 0x00 0x88, never 0x88)."""
    width = max(1, (n.bit_length() + 8) // 8)
    return ber(0x02, n.to_bytes(width, "big", signed=True))


def ber(tag, value):
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    n = max(1, (len(value).bit_length() + 7) // 8)
    return bytes([tag, 0x80 | n]) + len(value).to_bytes(n, "big") + value


def ldap_msg(op_tag, op_value, msgid=1, controls=None):
    body = ber(0x02, bytes([msgid])) + ber(op_tag, op_value)
    if controls:
        inner = b"".join(ber(0x30, ber(0x04, o.encode())) for o in controls)
        body += ber(0xA0, inner)
    return ber(0x30, body)


def ldap_search(base=b"", attrs=(b"netlogon",), filter_attr=b"DomainGuid", controls=None):
    f = ber(0xA3, ber(0x04, filter_attr) + ber(0x04, b"\x01" * 16))     # equalityMatch
    v = (ber(0x04, base) + ber(0x0A, b"\x00") + ber(0x0A, b"\x00")
         + ber(0x02, b"\x00") + ber(0x02, b"\x00") + ber(0x01, b"\x00")
         + f + ber(0x30, b"".join(ber(0x04, a) for a in attrs)))
    return ldap_msg(S.LDAP_TAG_SEARCH_REQUEST, v, controls=controls)


def ldap_huge_length(size=0xFFFFFFF0):
    return bytes([0x30, 0x84]) + struct.pack("!I", size) + b"\x00" * 16


# ---------------------------------------------------------------- Kerberos
def fast_valid():
    checksum = ber(0x30, ber(0xA0, ber(0x02, b"\x10")) + ber(0xA1, ber(0x04, b"\xaa" * 16)))
    encdata = ber(0x30, ber(0xA0, ber(0x02, b"\x12")) + ber(0xA2, ber(0x04, b"\xbb" * 16)))
    return ber(0xA0, ber(0x30, ber(0xA1, checksum) + ber(0xA2, encdata)))


def fast_malformed_length():
    """armored-data whose inner SEQUENCE claims more bytes than the value holds."""
    inner = bytes([0x30, 0x7F]) + b"\xaa" * 4
    return ber(0xA0, inner)


def fast_other_choice():
    return ber(0xA1, ber(0x30, ber(0xA0, ber(0x02, b"\x01"))))


def fast_missing_member():
    checksum = ber(0x30, ber(0xA0, ber(0x02, b"\x10")))
    return ber(0xA0, ber(0x30, ber(0xA1, checksum)))


def fast_nonminimal():
    body = ber(0x30, ber(0xA1, ber(0x30, b"")) + ber(0xA2, ber(0x30, b"")))
    return bytes([0xA0, 0x81, len(body)]) + body


def as_req(fast_value, msg_type=10, ptype_der=None):
    """ptype_der overrides the padata type's encoding, so a type written as a negative
    integer can be built without disturbing any enclosing length."""
    pad = ber(0x30, ber(0xA1, ptype_der or der_int(S.PADATA_PA_FX_FAST))
              + ber(0xA2, ber(0x04, fast_value)))
    seq = (ber(0xA1, ber(0x02, b"\x05")) + ber(0xA2, ber(0x02, bytes([msg_type])))
           + ber(0xA3, ber(0x30, pad)) + ber(0xA4, ber(0x30, ber(0xA0, ber(0x03, b"\x00\x00")))))
    return ber(0x6A if msg_type == 10 else 0x6C, ber(0x30, seq))


def krb_tcp(body, declared=None):
    return struct.pack("!I", declared if declared is not None else len(body)) + body


# ---------------------------------------------------------------- DNS
def dns_labels(text):
    return b"".join(bytes([len(l)]) + l for l in text.encode().split(b".")) + b"\x00"


def dns_tsig_query(owner_ptr=True, alg_ptr=True, mac=b"", other=b"", long_name=None):
    """A signed-update-shaped query. With both names written as pointers the
    record is small on the wire and large once written out in full, which is
    the shape dns_crypto.c subtracts wrongly."""
    long_name = long_name or ".".join("x" * 60 for _ in range(3))
    qname = dns_labels(long_name)
    msg = struct.pack("!HHHHHH", 0x1234, 0x2800, 1, 0, 0, 1) + qname + struct.pack("!HH", 6, 1)
    owner = b"\xc0\x0c" if owner_ptr else qname
    alg = b"\xc0\x0c" if alg_ptr else dns_labels("gss-tsig")
    rdata = (alg + b"\x00\x00" + struct.pack("!I", 0) + struct.pack("!H", 300)
             + struct.pack("!H", len(mac)) + mac
             + struct.pack("!HHH", 0x1234, 0, len(other)) + other)
    return msg + owner + struct.pack("!HHIH", S.DNS_TYPE_TSIG, S.DNS_CLASS_ANY, 0, len(rdata)) + rdata
