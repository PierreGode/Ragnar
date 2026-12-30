#!/usr/bin/env python3
"""T1 self-test for linuxguard: raw-byte fixtures, exact expected code sets.

Every frame is padded to the 60-byte Ethernet minimum so the NIC-padding bound
(parse by IP total length, never end-of-frame) is exercised on every case.
"""
import ast
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import linuxguard as lg  # noqa: E402

A4, B4 = "192.0.2.10", "198.51.100.20"
A6, B6 = "2001:db8:ff::9", "2001:db8:aa::1"


# ---------------------------------------------------------------- builders
def eth(et, payload, vlans=()):
    hdr = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01"
    for tpid, vid in vlans:
        hdr += struct.pack("!HH", tpid, vid)
    f = hdr + struct.pack("!H", et) + payload
    return f + b"\x00" * max(0, 60 - len(f))


def ipv4(payload, proto=6, ident=1, mf=False, frag_off=0, options=b"", src=A4, dst=B4):
    if len(options) % 4:
        options += b"\x00" * (4 - len(options) % 4)
    ihl = 5 + len(options) // 4
    ff = (0x2000 if mf else 0) | frag_off
    h = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(payload), ident, ff, 64,
                    proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h + options + payload


RR = bytes([7, 39, 4]) + b"\x00" * 36            # Record Route, 9 slots
TS = bytes([68, 40, 5, 0]) + b"\x00" * 36        # Timestamp, 9 slots
RA = bytes([148, 4, 0, 0])                        # Router Alert


def tcp(sport=40000, dport=22, flags=0x02, opts=b"", data=b""):
    if len(opts) % 4:
        opts += b"\x01" * (4 - len(opts) % 4)
    doff = 5 + len(opts) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, doff << 4, flags, 64240, 0, 0) + opts + data


SYN, SYNACK, ACK = 0x02, 0x12, 0x10
MPTCP_CAP = bytes([30, 12, 0x01, 0x81]) + b"\x00" * 8


def frags4(seg, size, ident=7, options=b"", src=A4, dst=B4):
    out, off = [], 0
    while off < len(seg):
        chunk = seg[off: off + size]
        last = off + size >= len(seg)
        out.append(eth(0x0800, ipv4(chunk, ident=ident, mf=not last, frag_off=off // 8,
                                     options=options if off == 0 else b"", src=src, dst=dst)))
        off += size
    return out


def ipv6(nh, payload, src=A6, dst=B6):
    return struct.pack("!IHBB", 0x60000000, len(payload), nh, 64) + socket.inet_pton(socket.AF_INET6, src) \
        + socket.inet_pton(socket.AF_INET6, dst) + payload


def opt_eh(nh, total_len, fill=0):
    """DestOpts/HBH-shaped header of total_len bytes (multiple of 8, >= 8), PadN filled."""
    assert total_len % 8 == 0 and total_len >= 8
    pad = total_len - 2
    body = bytes([1, pad - 2]) + bytes([fill]) * (pad - 2)
    return bytes([nh, total_len // 8 - 1]) + body


def destopts_port(nh, b2, b3):
    """DestOpts whose option type/length bytes land at offsets 2..3 of the header.

    A vulnerable conntrack reads its 16-bit port pair at offset 40 of the reassembled
    packet, i.e. the first four bytes of this header: (nh, hdr_ext_len) as the source
    port and (b2, b3) as the destination port. b2/b3 are a real option type and length,
    so the header stays RFC 8200-valid; the option's declared length is what sizes it.
    """
    consumed = 4 + b3                       # EH header 2 + option type/len 2 + b3 data
    total_len = max(8, ((consumed + 7) // 8) * 8)
    return bytes([nh, total_len // 8 - 1, b2, b3]) + b"\x00" * (total_len - 4)


def routing_eh(nh, total_len):
    return bytes([nh, total_len // 8 - 1, 0, 0]) + b"\x00" * (total_len - 4)


def ah_eh(nh, total_len):
    assert total_len % 4 == 0
    return bytes([nh, total_len // 4 - 2]) + b"\x00" * (total_len - 2)


def frag6(nh, offset=0, m=True, ident=0x1234):
    return struct.pack("!BBHI", nh, 0, (offset << 3) | (1 if m else 0), ident)


def chain(headers, final_nh, payload):
    """headers: list of (type, builder_len_or_bytes). Returns (first_nh, bytes)."""
    out, types = b"", [h[0] for h in headers] + [final_nh]
    for i, h in enumerate(headers):
        t, arg = h[0], h[1]
        nxt = types[i + 1]
        if t in (lg.NH_DEST, lg.NH_HOP):
            if arg == "port":
                out += destopts_port(nxt, h[2], h[3])
            else:
                out += opt_eh(nxt, arg, h[2] if len(h) > 2 else 0)
        elif t == lg.NH_ROUTING:
            out += routing_eh(nxt, arg)
        elif t == lg.NH_AUTH:
            out += ah_eh(nxt, arg)
        elif t == lg.NH_FRAG:
            out += frag6(nxt, *arg)
    return types[0], out + payload


def v6(headers, final_nh, payload, src=A6, dst=B6, vlans=()):
    nh, body = chain(headers, final_nh, payload)
    return eth(0x86DD, ipv6(nh, body, src, dst), vlans)


UDP = struct.pack("!HHHH", 1, 53, 24, 0) + b"A" * 16


# ---------------------------------------------------------------- 802.11 / radiotap / raw IP builders
LLC = b"\xaa\xaa\x03\x00\x00\x00"


def dot11(l3, et, fc0=0x08, fc1=0x02, qos=None, four_addr=False):
    """802.11 data frame carrying an L3 packet via LLC/SNAP."""
    if four_addr:
        fc1 |= 0x03
    hdr = bytes([fc0, fc1]) + b"\x00\x00" + b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" \
        + b"\x02\x00\x00\x00\x00\x03" + b"\x10\x00"
    if four_addr:
        hdr += b"\x02\x00\x00\x00\x00\x04"
    if qos is not None:
        hdr += bytes([qos, 0])
        if fc1 & 0x80:
            hdr += b"\x00\x00\x00\x00"
    return hdr + LLC + struct.pack("!H", et) + l3


def radiotap(frame, fcs=False):
    """Radiotap with TSFT + Flags present (exercises the 8-byte TSFT alignment)."""
    rt = b"\x00\x00" + struct.pack("<H", 17) + struct.pack("<I", 0x3) + b"\x00" * 8 + bytes([0x10 if fcs else 0])
    return rt + frame + (b"\xde\xad\xbe\xef" if fcs else b"")


def l3_of(frame):
    """L3 bytes of an Ethernet fixture frame (padding cut by the L3 length field)."""
    et = struct.unpack_from("!H", frame, 12)[0]
    p = frame[14:]
    if et == 0x0800:
        return et, p[:struct.unpack_from("!H", p, 2)[0]]
    return et, p[:40 + struct.unpack_from("!H", p, 4)[0]]


def inner4(byte41=200, byte_at=None):
    p = bytearray(ipv4(b"\x00" * 60, proto=17, src="192.0.2.1", dst="198.51.100.1"))
    p[41] = byte41
    for i, v in (byte_at or {}).items():
        p[i] = v
    return bytes(p)


def icmp6_err(typ, code, outer_headers, quoted, src=A6, dst=B6):
    return v6(outer_headers, lg.NH_ICMPV6, bytes([typ, code, 0, 0]) + struct.pack("!I", 1280) + quoted, src, dst)


def quoted_4in6(inner, quoted_headers=()):
    nh, body = chain(list(quoted_headers), lg.NH_IPIP, inner)
    return ipv6(nh, body, src=B6, dst="2001:db8:bb::1")


# ---------------------------------------------------------------- cases
BE_FRAME = None


def cases():
    global BE_FRAME
    BE_FRAME = icmp6_err(2, 0, [(lg.NH_HOP, 216), (lg.NH_DEST, 8)], quoted_4in6(inner4(0, byte_at={2: 0x50, 3: 0x00})))
    C = []
    syn = tcp(flags=SYN)
    C.append(("98432 plain SYN is silent", [eth(0x0800, ipv4(syn))], set()))
    C.append(("98432 SYN + Record Route", [eth(0x0800, ipv4(syn, options=RR))], {"LNX-101"}))
    C.append(("98432 SYN + Timestamp", [eth(0x0800, ipv4(syn, options=TS))], {"LNX-101"}))
    C.append(("98432 SYN + Router Alert only is silent", [eth(0x0800, ipv4(syn, options=RA))], set()))
    C.append(("98432 SYN-ACK echoing RR", [eth(0x0800, ipv4(tcp(22, 40000, SYNACK), options=RR, src=B4, dst=A4))], {"LNX-001"}))
    C.append(("98432 SYN-ACK echoing RR + MPTCP", [eth(0x0800, ipv4(tcp(22, 40000, SYNACK, opts=MPTCP_CAP), options=RR, src=B4, dst=A4))], {"LNX-002"}))
    C.append(("98432 SYN-ACK without options is silent", [eth(0x0800, ipv4(tcp(22, 40000, SYNACK), src=B4, dst=A4))], set()))
    C.append(("98432 SYN-ACK with only NOPs is silent", [eth(0x0800, ipv4(tcp(22, 40000, SYNACK), options=b"\x01\x01\x01\x01", src=B4, dst=A4))], set()))
    synopt = tcp(flags=SYN, opts=bytes([2, 4, 5, 180, 4, 2, 8, 10]) + b"\x00" * 8 + bytes([1, 3, 3, 7]))
    C.append(("98432 hping3-style 16-byte frags: split + SYN", frags4(syn, 16), {"LNX-102", "LNX-103"}))
    C.append(("98432 8-byte frags: flags only after reassembly", frags4(syn, 8), {"LNX-102", "LNX-103"}))
    C.append(("98432 8-byte frags out of order", list(reversed(frags4(syn, 8))), {"LNX-102", "LNX-103"}))
    C.append(("98432 SYN with TCP options split at 24", frags4(synopt, 24), {"LNX-102", "LNX-103"}))
    C.append(("98432 fragmented SYN, whole header in first frag", frags4(tcp(flags=SYN, data=b"D" * 40), 24), {"LNX-102"}))
    C.append(("98432 first fragment exactly the 24-byte TCP header is not a split",
              frags4(tcp(flags=SYN, opts=bytes([2, 4, 5, 180]), data=b"D" * 40), 24), {"LNX-102"}))
    C.append(("98432 fragmented data segment is silent", frags4(tcp(flags=ACK, data=b"D" * 80), 32), set()))
    C.append(("98432 TCP fragment at offset 1 (RFC 1858)", [eth(0x0800, ipv4(b"X" * 16, ident=9, frag_off=1))], {"LNX-103"}))
    C.append(("98432 Horn sequence: options SYN then fragmented duplicate",
              [eth(0x0800, ipv4(syn, options=RR))] + frags4(syn, 16, options=RR),
              {"LNX-101", "LNX-102", "LNX-103", "LNX-110"}))
    C.append(("98432 fragmented SYN on a different 4-tuple does not correlate",
              [eth(0x0800, ipv4(syn, options=RR))] + frags4(tcp(sport=40001, flags=SYN), 16),
              {"LNX-101", "LNX-102", "LNX-103"}))
    C.append(("98432 20 options SYNs -> burst", [eth(0x0800, ipv4(tcp(sport=40000 + i, flags=SYN), options=RR)) for i in range(20)],
              {"LNX-101", "LNX-104"}))
    C.append(("98432 19 options SYNs -> no burst", [eth(0x0800, ipv4(tcp(sport=40000 + i, flags=SYN), options=RR)) for i in range(19)],
              {"LNX-101"}))
    # CVE-2026-139281
    C.append(("139281 pre-Frag header at 296", [v6([(lg.NH_DEST, 256), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], {"LNX-201"}))
    C.append(("139281 pre-Frag header at 256 (boundary)", [v6([(lg.NH_DEST, 216), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], {"LNX-201"}))
    C.append(("139281 pre-Frag header at 248 is silent", [v6([(lg.NH_DEST, 208), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], set()))
    C.append(("139281 single 256-byte header then Frag (header starts at 40) is silent", [v6([(lg.NH_DEST, 256), (lg.NH_FRAG, (0, True))], 17, UDP)], set()))
    C.append(("139281 non-first fragment is silent", [v6([(lg.NH_DEST, 256), (lg.NH_DEST, 8), (lg.NH_FRAG, (5, False))], 17, b"B" * 24)], set()))
    C.append(("139281 long chain, no Frag header is silent", [v6([(lg.NH_DEST, 256), (lg.NH_DEST, 8)], 17, UDP)], set()))
    C.append(("139281 AH length formula: correct walk gives 248 -> silent",
              [v6([(lg.NH_AUTH, 24), (lg.NH_DEST, 184), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], set()))
    C.append(("139281 AH length formula: correct walk gives 256 -> fires (non-zero padding)",
              [v6([(lg.NH_AUTH, 16), (lg.NH_DEST, 200, 0x11), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], {"LNX-201"}))
    C.append(("139281 headers AFTER the Fragment header do not count",
              [v6([(lg.NH_DEST, 8), (lg.NH_FRAG, (0, True)), (lg.NH_DEST, 256), (lg.NH_DEST, 8)], 17, UDP)], set()))
    C.append(("139281 under 802.1Q + QinQ tags",
              [v6([(lg.NH_DEST, 256), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP, vlans=((0x88A8, 100), (0x8100, 200)))], {"LNX-201"}))
    # CVE-2026-43037
    D8 = [(lg.NH_DEST, 8)]
    C.append(("43037 PTB + outer DestOpts, copy 200", [icmp6_err(2, 0, D8, quoted_4in6(inner4(200)))], {"LNX-301", "LNX-302"}))
    C.append(("43037 AddrUnreach + outer DestOpts, copy 200", [icmp6_err(1, 3, D8, quoted_4in6(inner4(200)))], {"LNX-301", "LNX-302"}))
    C.append(("43037 plain PTB (DS-Lite normal) is silent", [icmp6_err(2, 0, [], quoted_4in6(inner4(200)))], set()))
    C.append(("43037 DestUnreach code 1 is silent", [icmp6_err(1, 1, D8, quoted_4in6(inner4(200)))], set()))
    C.append(("43037 copy 40 -> path only (boundary)", [icmp6_err(2, 0, D8, quoted_4in6(inner4(40)))], {"LNX-301"}))
    C.append(("43037 copy 41 -> overflow (boundary)", [icmp6_err(2, 0, D8, quoted_4in6(inner4(41)))], {"LNX-301", "LNX-302"}))
    C.append(("43037 quoted packet not IPv4-in-IPv6 is silent",
              [icmp6_err(2, 0, D8, ipv6(17, UDP, src=B6, dst="2001:db8:bb::1"))], set()))
    C.append(("43037 encap-limit DestOpts inside the quote shifts sptr",
              [icmp6_err(2, 0, D8, quoted_4in6(inner4(200), quoted_headers=[(lg.NH_DEST, 8)]))], {"LNX-301", "LNX-302"}))
    C.append(("43037 outer Routing header instead of DestOpts", [icmp6_err(2, 0, [(lg.NH_ROUTING, 8)], quoted_4in6(inner4(200)))], {"LNX-301", "LNX-302"}))
    C.append(("43037 outer HBH only does not set lastopt -> silent", [icmp6_err(2, 0, [(lg.NH_HOP, 8)], quoted_4in6(inner4(200)))], set()))
    C.append(("43037 HBH then DestOpts: nhoff=48 reads byte 49",
              [icmp6_err(2, 0, [(lg.NH_HOP, 8), (lg.NH_DEST, 8)], quoted_4in6(inner4(0, byte_at={49: 99})))], {"LNX-301", "LNX-302"}))
    C.append(("43037 big-endian view only: lastopt=256, BE copy 80",
              [BE_FRAME], {"LNX-301", "LNX-302"}))
    C.append(("43037 IPv4-in-IPv6 data traffic -> exposure", [v6([], lg.NH_IPIP, inner4(0))], {"LNX-003"}))
    # ---- link types: 802.11 (105), radiotap (127), raw IP (101)
    synrr = eth(0x0800, ipv4(tcp(flags=SYN), options=RR))
    f201 = v6([(lg.NH_DEST, 256), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)
    f302 = icmp6_err(2, 0, [(lg.NH_DEST, 8)], quoted_4in6(inner4(200)))
    C.append(("linktype 105: 802.11 data, SYN+RR", [dot11(l3_of(synrr)[1], 0x0800)], {"LNX-101"}, 105))
    C.append(("linktype 127: radiotap QoS data FromDS, SYN+RR", [radiotap(dot11(l3_of(synrr)[1], 0x0800, fc0=0x88, qos=0))], {"LNX-101"}, 127))
    C.append(("linktype 127: radiotap 4-address QoS+HTC, 139281 shape",
              [radiotap(dot11(l3_of(f201)[1], 0x86DD, fc0=0x88, fc1=0x80, qos=0, four_addr=True))], {"LNX-201"}, 127))
    C.append(("linktype 127: radiotap with FCS, 43037 shape", [radiotap(dot11(l3_of(f302)[1], 0x86DD), fcs=True)], {"LNX-301", "LNX-302"}, 127))
    C.append(("linktype 127: protected (encrypted) frame is undecodable -> silent",
              [radiotap(dot11(l3_of(synrr)[1], 0x0800, fc1=0x42))], set(), 127))
    C.append(("linktype 127: null-data subtype -> silent", [radiotap(dot11(l3_of(synrr)[1], 0x0800, fc0=0x48))], set(), 127))
    C.append(("linktype 127: A-MSDU -> silent", [radiotap(dot11(l3_of(synrr)[1], 0x0800, fc0=0x88, qos=0x80))], set(), 127))
    C.append(("linktype 101: raw IP (tun/WireGuard/modem), Horn sequence",
              [l3_of(synrr)[1]] + [l3_of(f)[1] for f in frags4(tcp(flags=SYN), 16, options=RR)],
              {"LNX-101", "LNX-102", "LNX-103", "LNX-110"}, 101))
    C.append(("linktype 101: raw IP, 139281 + 43037", [l3_of(f201)[1], l3_of(f302)[1]], {"LNX-201", "LNX-301", "LNX-302"}, 101))
    # IPv6 bounded by payload length: trailing bytes beyond the packet must not be read as the copy length
    short_inner = bytes(ipv4(b"\x00" * 20, proto=17, src="192.0.2.1", dst="198.51.100.1"))   # 40 bytes; index 41 is past the end
    tail = icmp6_err(2, 0, [(lg.NH_DEST, 8)], quoted_4in6(short_inner))
    C.append(("IPv6 bounded by payload length: copy index past the packet, not into trailing bytes",
              [tail[:len(tail)] + b"\xc8" * 8], {"LNX-301"}))
    C.append(("43037 IPv4-in-IPv6 behind encap-limit DestOpts -> exposure", [v6([(lg.NH_DEST, 8)], lg.NH_IPIP, inner4(0))], {"LNX-003"}))
    # ---- CVE-2026-157642 (BunkerBuster)
    # DestOpts whose bytes 2..3 are (1, 187): a fooled conntrack reads dport 443 while the
    # stack delivers to 53. prev_nhoff is 40, well under 255, so LNX-201 stays silent.
    bb = [(lg.NH_DEST, "port", 1, 187), (lg.NH_FRAG, (0, True))]
    C.append(("157642 crafted: conntrack would read permitted 443, stack delivers 53",
              [v6(bb, 17, UDP)], {"LNX-202"}))
    C.append(("157642 crafted atomic fragment (M=0)",
              [v6([(lg.NH_DEST, "port", 1, 187), (lg.NH_FRAG, (0, False))], 17, UDP)], {"LNX-202"}))
    C.append(("157642 crafted under HopByHop instead of DestOpts",
              [v6([(lg.NH_HOP, "port", 1, 187), (lg.NH_FRAG, (0, True))], 17, UDP)], {"LNX-202"}))
    C.append(("157642 crafted, TCP upper layer",
              [v6(bb, 6, tcp(1, 53, SYN))], {"LNX-202"}))
    C.append(("157642 boundary: first fragment ends exactly at the end of the port pair",
              [v6(bb, 17, struct.pack("!HH", 1, 53))], {"LNX-202"}))
    C.append(("157642 negative: Fragment header first in chain is not the vulnerable shape",
              [v6([(lg.NH_FRAG, (0, True))], 17, UDP)], set()))
    C.append(("157642 negative: pre-Frag EH but the port pair evidences nothing",
              [v6([(lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], set()))
    C.append(("157642 negative: fake and real dport both 443 (no desync to report)",
              [v6(bb, 17, struct.pack("!HHHH", 1, 443, 24, 0) + b"A" * 16)], set()))
    C.append(("157642 negative: non-first fragment",
              [v6([(lg.NH_DEST, "port", 1, 187), (lg.NH_FRAG, (185, True))], 17, UDP)], set()))
    C.append(("157642 + 139281 in one packet: both fire, neither suppressed",
              [v6([(lg.NH_DEST, "port", 1, 187), (lg.NH_DEST, 32), (lg.NH_DEST, 8),
                   (lg.NH_FRAG, (0, True))], 17, UDP)], {"LNX-201", "LNX-202"}))
    # posture code LNX-004: only with --bunkerbuster-posture (5-tuple carries Engine kwargs)
    C.append(("157642 posture: RFC 8200-legal pre-Fragment DestOpts",
              [v6([(lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)], {"LNX-004"},
              1, {"bb_posture": True}))
    C.append(("157642 posture: upper layer not port-keyed in conntrack (ICMPv6)",
              [v6(bb, lg.NH_ICMPV6, b"\x80\x00\x00\x00" + b"\x00" * 8)], {"LNX-004"},
              1, {"bb_posture": True}))
    C.append(("157642 posture: first fragment ends before the L4 ports",
              [v6(bb, 17, b"\x01\x02")], {"LNX-004"}, 1, {"bb_posture": True}))
    C.append(("157642 posture negative: non-first fragment, posture on",
              [v6([(lg.NH_DEST, "port", 1, 187), (lg.NH_FRAG, (185, True))], 17, UDP)], set(),
              1, {"bb_posture": True}))
    C.append(("157642 posture negative: Fragment header first in chain, posture on",
              [v6([(lg.NH_FRAG, (0, True))], 17, UDP)], set(), 1, {"bb_posture": True}))
    return C


def passive_guard():
    """No transmit primitive in the module (AST, not grep: LESSON D)."""
    src = open(os.path.join(os.path.dirname(os.path.abspath(lg.__file__)), "linuxguard.py")).read()
    banned_attrs = {"send", "sendto", "sendmsg", "sendall", "sendfile", "sendp", "sr", "sr1", "srp"}
    bad = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Attribute) and node.attr in banned_attrs:
            bad.append(node.attr)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [n.name for n in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            if any(n and n.split(".")[0] in ("scapy", "ctypes") for n in names):
                bad.append("import:" + ",".join(n for n in names if n))
    return bad


def run(verbose=True):
    ok = fail = 0
    emitted = set()
    for name, frames, want, *rest in cases():
        lt = rest[0] if rest else 1
        eng = lg.Engine(**(rest[1] if len(rest) > 1 else {}))
        got = set()
        for i, fr in enumerate(frames):
            for f in eng.process(fr, 1000.0 + i * 0.01, lt):
                got.add(f["code"])
                for k in ("code", "severity", "class", "cve", "title", "src", "dst", "evidence", "fixed_in"):
                    assert k in f, (name, k)
        emitted |= got
        if got == want:
            ok += 1
        else:
            fail += 1
            print("FAIL %-62s want=%s got=%s" % (name, sorted(want), sorted(got)))
    # every declared code proven emitted (by running, not reading source: LESSON M)
    missing = set(lg.REGISTRY) - emitted
    if missing:
        fail += 1
        print("FAIL codes never emitted:", sorted(missing))
    else:
        ok += 1
    # code band discipline
    for c, (sev, klass, cve, title) in lg.REGISTRY.items():
        if (lg.code_band(c) >= 100) != (klass == "ATTACK") or cve not in lg.FIXED:
            fail += 1
            print("FAIL registry band/class/cve", c)
        else:
            ok += 1
    # endianness views: the lastopt=256 frame must overflow only in the big-endian view
    f302 = [f for f in lg.Engine().process(BE_FRAME, 1.0, 1) if f["code"] == "LNX-302"]
    if f302 and f302[0]["evidence"]["overflow_views"] == ["big_endian"]:
        ok += 1
    else:
        fail += 1
        print("FAIL endianness view", f302 and f302[0]["evidence"])
    # 157642: the walk's header count reaches the finding, and counts the Fragment header too
    def _bbf(headers):
        return [f for f in lg.Engine().process(v6(headers, 17, UDP), 1.0, 1) if f["code"] == "LNX-202"]
    f2 = _bbf([(lg.NH_DEST, "port", 1, 187), (lg.NH_FRAG, (0, True))])
    f3 = _bbf([(lg.NH_DEST, "port", 1, 187), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))])
    if f2 and f2[0]["evidence"]["extension_headers_walked"] == 2 \
            and f3 and f3[0]["evidence"]["extension_headers_walked"] == 3:
        ok += 1
    else:
        fail += 1
        print("FAIL 157642 extension_headers_walked",
              [f[0]["evidence"].get("extension_headers_walked") for f in (f2, f3) if f])
    # 157642: the atomic-fragment flag tracks the M bit
    atom = []
    for m in (True, False):
        fs = [f for f in lg.Engine().process(
            v6([(lg.NH_DEST, "port", 1, 187), (lg.NH_FRAG, (0, m))], 17, UDP), 1.0, 1)
            if f["code"] == "LNX-202"]
        atom.append(fs[0]["evidence"]["atomic_fragment"] if fs else None)
    if atom == [False, True]:
        ok += 1
    else:
        fail += 1
        print("FAIL 157642 atomic_fragment tracks M", atom)
    # 157642: prev_nhoff is an EH START offset, so it is always >= 40 and a multiple of 4 (the
    # walk advances by eh_len: a multiple of 8, or 4 for AH). Odd offsets such as 255 are
    # unreachable, which is why LNX-201's "> 255" has no off-by-one for the bite harness to find.
    seen = set()
    for first in (8, 16, 24, 32, 48, 64, 128, 200, 248, 256):
        fr = v6([(lg.NH_DEST, first), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)
        seen.add(lg.walk_ipv6(fr[14:])["prev_nhoff"])
    for ahlen in (12, 16, 20, 36, 212):
        fr = v6([(lg.NH_AUTH, ahlen), (lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)
        seen.add(lg.walk_ipv6(fr[14:])["prev_nhoff"])
    if seen and all(v >= 40 and v % 4 == 0 for v in seen) and 255 not in seen:
        ok += 1
    else:
        fail += 1
        print("FAIL 157642 prev_nhoff parity", sorted(seen))
    # 157642: the posture code is off unless asked for, on the very shape that would trigger it
    bbshape = v6([(lg.NH_DEST, 8), (lg.NH_FRAG, (0, True))], 17, UDP)
    if not lg.Engine().process(bbshape, 1.0, 1) \
            and [f["code"] for f in lg.Engine(bb_posture=True).process(bbshape, 1.0, 1)] == ["LNX-004"]:
        ok += 1
    else:
        fail += 1
        print("FAIL 157642 posture default-off")
    # radiotap FCS is trimmed only when the Flags field says so
    body = b"\x08\x02" + b"\x00" * 30
    if lg.strip_radiotap(radiotap(body, fcs=True)) == body and lg.strip_radiotap(radiotap(body)) == body:
        ok += 1
    else:
        fail += 1
        print("FAIL radiotap FCS trimming")
    # unsupported link types in live capture are reported, never silently decoded as Ethernet
    if lg.ARPHRD_LINKTYPE.get(1) == 1 and lg.ARPHRD_LINKTYPE.get(0xFFFE) == 101 and lg.ARPHRD_LINKTYPE.get(803) == 127 \
            and 32 not in lg.ARPHRD_LINKTYPE:
        ok += 1
    else:
        fail += 1
        print("FAIL ARPHRD map")
    # live(): a permanent socket fault must raise, an absent interface must be retried (not raised)
    import errno as _errno
    orig = lg.open_iface
    try:
        def boom(name, promisc):
            raise OSError(_errno.EAFNOSUPPORT, "Address family not supported")
        lg.open_iface = boom
        try:
            lg.live(["x0"], lg.Engine(), open(os.devnull, "w"), timeout=0.2)
            raised = False
        except OSError:
            raised = True
        def absent(name, promisc):
            raise OSError(_errno.ENODEV, "No such device")
        lg.open_iface = absent
        try:
            lg.live(["x0"], lg.Engine(), open(os.devnull, "w"), timeout=0.2)
            retried = True
        except OSError:
            retried = False
    finally:
        lg.open_iface = orig
        import signal as _sig
        _sig.signal(_sig.SIGTERM, _sig.SIG_DFL)
        _sig.signal(_sig.SIGINT, _sig.default_int_handler)
    if raised and retried:
        ok += 1
    else:
        fail += 1
        print("FAIL live fault handling: permanent raised=%s absent retried=%s" % (raised, retried))
    bad = passive_guard()
    if bad:
        fail += 1
        print("FAIL passive guard:", bad)
    else:
        ok += 1
    # cooldown: a repeat inside the window is suppressed, outside it re-fires
    eng = lg.Engine(cooldown=60)
    fr = eth(0x0800, ipv4(tcp(flags=SYN), options=RR))
    n = [len(eng.process(fr, t, 1)) for t in (0.0, 30.0, 61.0)]
    if n == [1, 0, 1]:
        ok += 1
    else:
        fail += 1
        print("FAIL cooldown", n)
    # exposure findings are once per run, regardless of time
    eng = lg.Engine(cooldown=60)
    fr = eth(0x0800, ipv4(tcp(22, 40000, SYNACK), options=RR, src=B4, dst=A4))
    n = [len(eng.process(fr, t, 1)) for t in (0.0, 1000.0)]
    if n == [1, 0]:
        ok += 1
    else:
        fail += 1
        print("FAIL exposure once-per-run", n)
    total = ok + fail
    if verbose:
        print("linuxguard self-test: %d/%d passed" % (ok, total))
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(run())
