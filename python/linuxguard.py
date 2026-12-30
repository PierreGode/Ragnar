#!/usr/bin/env python3
"""linuxguard — Ragnar "Linux Guard".

Passive detector for remote-triggerable Linux kernel network-stack CVEs that
have a fixed wire shape. Receive-only: AF_PACKET live capture or pcap replay.
No BPF filter is ever compiled (IPv6 extension-header blind spot, LESSON AE).

Scope rule: Linux Guard owns the kernel's generic network stack (IPv4/IPv6
headers, fragments, TCP setup, tunnel error handling). Kernel services for a
protocol another module owns ride that module (ksmbd -> smbwatch, xfrm -> ipsecwatch).
"""
import argparse
import json
import os
import signal
import socket
import struct
import sys
import time
from collections import deque

VERSION = "0.1.0-dev"
MODULE = "linuxguard"

# code: (severity, class, cve, title)
REGISTRY = {
    "LNX-001": ("MEDIUM", "EXPOSURE", "CVE-2026-98432",
                "Host answered an IP-options SYN with a SYN-ACK echoing the options (options reach the TCP stack unfiltered; verify kernel)"),
    "LNX-002": ("HIGH", "EXPOSURE", "CVE-2026-98432",
                "Options-echoing SYN-ACK also carries MPTCP (TCP option 30): the published exploit's setup (verify kernel)"),
    "LNX-003": ("LOW", "EXPOSURE", "CVE-2026-43037",
                "IPv4-in-IPv6 tunnel traffic: endpoints are the CVE-2026-43037 population (verify kernel)"),
    "LNX-004": ("LOW", "EXPOSURE", "CVE-2026-157642",
                "IPv6 first fragment carrying an extension header before the Fragment header "
                "(nf_ct_frag6_reasm transport-header shape; RFC 8200-legal ordering, posture only)"),
    "LNX-101": ("MEDIUM", "ATTACK", "CVE-2026-98432",
                "IPv4 TCP SYN carrying Record Route or Timestamp IP options (probe or attack)"),
    "LNX-102": ("HIGH", "ATTACK", "CVE-2026-98432",
                "Fragmented IPv4 TCP SYN (no legitimate form; fragment-steering trigger route)"),
    "LNX-103": ("HIGH", "ATTACK", "CVE-2026-98432",
                "TCP header split across IPv4 fragments (RFC 1858 tiny/overlapping fragment)"),
    "LNX-104": ("HIGH", "ATTACK", "CVE-2026-98432",
                "Repeated IP-options SYNs from one source to one listener (race retry pattern)"),
    "LNX-110": ("CRITICAL", "ATTACK", "CVE-2026-98432",
                "IP-options SYN plus fragmented duplicate SYN on the same 4-tuple (published trigger sequence)"),
    "LNX-201": ("CRITICAL", "ATTACK", "CVE-2026-139281",
                "IPv6 first fragment whose pre-Fragment extension header starts past byte 255 (conntrack offset wrap, firewall bypass shape)"),
    "LNX-202": ("CRITICAL", "ATTACK", "CVE-2026-157642",
                "IPv6 first fragment shaped so a vulnerable conntrack reads its ports out of the "
                "pre-Fragment extension header: the port it would permit differs from the port the "
                "stack delivers to (firewall bypass)"),
    "LNX-301": ("HIGH", "ATTACK", "CVE-2026-43037",
                "ICMPv6 PTB/AddrUnreach with outer DestOpts/Routing header quoting IPv4-in-IPv6 (ip4ip6_err options-echo path)"),
    "LNX-302": ("CRITICAL", "ATTACK", "CVE-2026-43037",
                "Same shape, and the computed options-echo copy exceeds the 40-byte stack buffer on an unpatched kernel"),
}

FIXED = {
    "CVE-2026-98432": "5.10.272 5.15.223 6.1.190 6.6.159 6.12.113 6.18.56 7.2.10 (mainline 7.3)",
    "CVE-2026-139281": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6",
    "CVE-2026-43037": "5.10.253 5.15.203 6.1.168 6.6.134 6.12.81 6.18.22 6.19.12",
    "CVE-2026-157642": "6.6.166 6.12.123 6.18.69 7.3.10 (mainline 7.4); no upstream fix listed for 5.10, 5.15 or 6.1",
}


FIXED_NOTE = ("upstream stable versions; distro and vendor kernels (RHEL, Ubuntu, Raspberry Pi OS, OpenWrt, "
              "appliances) backport fixes under their own version numbers: check the distro or vendor advisory")


def code_band(code):
    """Numeric band; >=100 is attack class (LESSON AK: never string-compare)."""
    return int(code.split("-")[1])


# ---------------------------------------------------------------- constants
ETH_P_IP, ETH_P_IPV6 = 0x0800, 0x86DD
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
IPOPT_RR, IPOPT_TS = 7, 68
TCP_SYN, TCP_ACK = 0x02, 0x10
TCPOPT_MPTCP = 30
NH_HOP, NH_ROUTING, NH_FRAG, NH_AUTH, NH_NONE, NH_DEST = 0, 43, 44, 51, 59, 60
NH_IPIP, NH_ICMPV6 = 4, 58
KERNEL_EXT_HDRS = (NH_HOP, NH_ROUTING, NH_FRAG, NH_AUTH, NH_NONE, NH_DEST)
EH_WALK_CAP = 64                 # safety bound; the kernel's own IP6_MAX_EXT_HDRS_CNT cap was added
                                 # to find_prev_fhdr() by the CVE-2026-157642 fix
IP6_MAX_EXT_HDRS_CNT = 12        # include/net/ipv6.h, post-CVE-2026-157642 kernels
# CVE-2026-157642: ports a fooled conntrack would accept. Hardcoded on purpose -- an
# operator-tunable allowlist here would let a wrong config silence the finding.
BB_PERMITTED_PORTS = (22, 53, 80, 123, 443)
# Upper-layer protocols conntrack keys on a 16-bit port pair. For anything else (ICMPv6 keys
# on type/code/id) the port discriminator is meaningless, not merely absent.
BB_PORTED_NH = (6, 17, 33, 132, 136)   # TCP, UDP, DCCP, SCTP, UDP-Lite
IP_OPTIONS_DATA_FIXED_SIZE = 40  # replyopts buffer in __ip_options_echo


# ---------------------------------------------------------------- link layer
LLC_SNAP = (b"\xaa\xaa\x03\x00\x00\x00", b"\xaa\xaa\x03\x00\x00\xf8")


def strip_radiotap(buf):
    """Radiotap -> (802.11 frame with any FCS trimmed) or None."""
    if len(buf) < 8 or buf[0] != 0:
        return None
    rlen = struct.unpack_from("<H", buf, 2)[0]
    if rlen < 8 or rlen > len(buf):
        return None
    # walk the present-bitmask words (bit 31 = another word follows)
    pos, present = 4, []
    while pos + 4 <= rlen:
        w = struct.unpack_from("<I", buf, pos)[0]
        present.append(w)
        pos += 4
        if not w & 0x80000000:
            break
    flags = 0
    if present:
        p0 = present[0]
        if p0 & 0x1:                      # TSFT: u64, 8-byte aligned
            pos = (pos + 7) & ~7
            pos += 8
        if p0 & 0x2 and pos < rlen:       # Flags: u8
            flags = buf[pos]
    frame = buf[rlen:]
    if flags & 0x10:                      # FCS at end
        frame = frame[:-4] if len(frame) >= 4 else b""
    return frame


def dot11_l3(buf, off=0):
    """802.11 data frame -> (ethertype, offset) or (None, None).
    Protected (encrypted) frames, null/no-data subtypes and A-MSDU are not decodable."""
    if len(buf) < off + 24:
        return None, None
    fc0, fc1 = buf[off], buf[off + 1]
    if (fc0 >> 2) & 3 != 2:               # not a data frame
        return None, None
    sub = fc0 >> 4
    if sub & 0x4 or fc1 & 0x40:           # no-data subtype, or protected
        return None, None
    hlen = 24
    if fc1 & 0x03 == 0x03:                # ToDS+FromDS: 4-address
        hlen += 6
    if sub & 0x8:                         # QoS data
        if len(buf) < off + hlen + 2:
            return None, None
        if buf[off + hlen] & 0x80:        # A-MSDU present
            return None, None
        hlen += 2
        if fc1 & 0x80:                    # +HTC
            hlen += 4
    p = off + hlen
    if len(buf) < p + 8 or bytes(buf[p:p + 6]) not in LLC_SNAP:
        return None, None
    return struct.unpack_from("!H", buf, p + 6)[0], p + 8


def l3_from_frame(buf, linktype):
    """Return (ethertype, offset) or (None, None). Skips up to two VLAN tags."""
    if linktype == 1:  # Ethernet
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
    if linktype == 113:  # Linux cooked v1
        if len(buf) < 16:
            return None, None
        return struct.unpack_from("!H", buf, 14)[0], 16
    if linktype == 276:  # Linux cooked v2
        if len(buf) < 20:
            return None, None
        return struct.unpack_from("!H", buf, 0)[0], 20
    if linktype in (101, 12, 14):  # raw IP
        if not buf:
            return None, None
        v = buf[0] >> 4
        return (ETH_P_IP if v == 4 else ETH_P_IPV6 if v == 6 else None), 0
    if linktype == 105:  # IEEE 802.11 (no radiotap)
        return dot11_l3(buf, 0)
    if linktype == 228:
        return ETH_P_IP, 0
    if linktype == 229:
        return ETH_P_IPV6, 0
    return None, None


# ---------------------------------------------------------------- IPv4
def ipv4_options(opt):
    """Parse IPv4 option bytes -> (list of types, malformed flag)."""
    types, i, bad = [], 0, False
    while i < len(opt):
        t = opt[i]
        if t == 0:
            break
        if t == 1:
            i += 1
            continue
        if i + 1 >= len(opt) or opt[i + 1] < 2 or i + opt[i + 1] > len(opt):
            bad = True
            types.append(t)
            break
        types.append(t)
        i += opt[i + 1]
    return types, bad


def parse_ipv4(buf, off):
    if len(buf) < off + 20 or buf[off] >> 4 != 4:
        return None
    ihl = (buf[off] & 0x0F) * 4
    if ihl < 20:
        return None
    tot = struct.unpack_from("!H", buf, off + 2)[0]
    end = min(len(buf), off + tot)          # bound by total length: NIC padding
    if end < off + ihl:
        return None
    ident = struct.unpack_from("!H", buf, off + 4)[0]
    ff = struct.unpack_from("!H", buf, off + 6)[0]
    types, bad = ipv4_options(buf[off + 20: off + ihl])
    return {
        "src": socket.inet_ntoa(buf[off + 12: off + 16]),
        "dst": socket.inet_ntoa(buf[off + 16: off + 20]),
        "proto": buf[off + 9], "ihl": ihl, "id": ident,
        "mf": bool(ff & 0x2000), "frag_off": (ff & 0x1FFF),
        "opt_types": types, "opt_bad": bad,
        "payload": buf[off + ihl: end],
    }


def tcp_options(hdr):
    doff = (hdr[12] >> 4) * 4
    kinds, i, o = [], 20, hdr[:doff]
    while i < len(o):
        k = o[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        if i + 1 >= len(o) or o[i + 1] < 2:
            break
        kinds.append(k)
        i += o[i + 1]
    return kinds


# ---------------------------------------------------------------- IPv6
def ntop6(b):
    try:
        return socket.inet_ntop(socket.AF_INET6, b)
    except (OSError, ValueError):
        return ":".join("%x" % struct.unpack_from("!H", b, i)[0] for i in range(0, 16, 2))


def eh_len(nh, data, pos):
    if nh == NH_AUTH:
        return (data[pos + 1] + 2) * 4
    if nh == NH_FRAG:
        return 8
    return (data[pos + 1] + 1) * 8


def walk_ipv6(pkt):
    """Walk an IPv6 packet (pkt starts at the IPv6 header).

    Returns dict with the kernel-relevant offsets:
      prev_nhoff  start of the last EH before a Fragment header (6 if none)  [find_prev_fhdr]
      frag        (offset, m) of the Fragment header if one was reached
      lastopt     start of the last DestOpts/Routing header processed          [inet6_skb_parm]
      nhoff       start of the last EH processed (6 if none)                   [inet6_skb_parm]
      count       extension headers walked                              [IP6_MAX_EXT_HDRS_CNT]
      final_nh / payload_off  upper-layer protocol and where it starts
    """
    if len(pkt) < 40 or pkt[0] >> 4 != 6:
        return None
    nh, pos = pkt[6], 40
    prev_nhoff, nhoff, lastopt, frag, count = 6, 6, 0, None, 0
    while nh in KERNEL_EXT_HDRS and nh != NH_NONE:
        if count >= EH_WALK_CAP or pos + 2 > len(pkt):
            return {"truncated": True, "prev_nhoff": prev_nhoff, "frag": frag, "count": count,
                    "lastopt": lastopt, "nhoff": nhoff, "final_nh": None, "payload_off": None}
        count += 1
        if nh == NH_FRAG:
            if pos + 8 > len(pkt):
                break
            fo = struct.unpack_from("!H", pkt, pos + 2)[0]
            frag = (fo >> 3, bool(fo & 1))
            nh, pos = pkt[pos], pos + 8
            if frag[0] != 0:            # non-first fragment: no further headers
                return {"truncated": False, "prev_nhoff": prev_nhoff, "frag": frag, "count": count,
                        "lastopt": lastopt, "nhoff": nhoff, "final_nh": nh, "payload_off": None}
            continue
        ln = eh_len(nh, pkt, pos)
        if frag is None:
            prev_nhoff = pos
        if nh in (NH_DEST, NH_ROUTING):
            lastopt = pos
        nhoff = pos
        nh, pos = pkt[pos], pos + ln
    return {"truncated": False, "prev_nhoff": prev_nhoff, "frag": frag, "lastopt": lastopt,
            "count": count, "nhoff": nhoff, "final_nh": nh,
            "payload_off": pos if pos <= len(pkt) else None}


def skip_quoted_exthdrs(pkt, pos, nh):
    """ipv6_skip_exthdr over a quoted packet: returns (nh, pos) of upper layer."""
    count = 0
    while nh in (NH_HOP, NH_ROUTING, NH_DEST, NH_AUTH, NH_FRAG):
        if count >= EH_WALK_CAP or pos + 2 > len(pkt):
            return None, None
        count += 1
        if nh == NH_FRAG:
            if pos + 8 > len(pkt):
                return None, None
            if struct.unpack_from("!H", pkt, pos + 2)[0] & 0xFFF8:
                return None, None
        ln = eh_len(nh, pkt, pos)
        nh, pos = pkt[pos], pos + ln
    return nh, pos


# ---------------------------------------------------------------- engine
class Engine:
    def __init__(self, syn_burst=20, syn_window=60.0, corr_window=10.0,
                 frag_timeout=30.0, cooldown=60.0, frag_table_max=4096, bb_posture=False):
        self.syn_burst, self.syn_window = syn_burst, syn_window
        self.corr_window, self.frag_timeout = corr_window, frag_timeout
        self.cooldown, self.frag_table_max = cooldown, frag_table_max
        self.bb_posture = bb_posture        # CVE-2026-157642 posture code LNX-004 (default off)
        self.findings = []
        self._last = {}            # (code, key) -> ts of last emit
        self._exposure = set()     # exposure keys emitted once per run
        self._optsyn = {}          # (src,dst,dport) -> deque[ts]
        self._optsyn_4t = {}       # 4-tuple -> ts of last options-SYN
        self._fragsyn_4t = {}      # 4-tuple -> ts of last fragmented SYN
        self._frags = {}           # (src,dst,id) -> {"t":ts,"parts":{off:bytes},"done":bool}
        self._tunnel_eps = set()   # IPv6 addresses seen as IPv4-in-IPv6 endpoints
        self._last_expire = 0.0

    # ------------------------------------------------------------ emit
    def _emit(self, code, ts, src, dst, evidence, key=None, confidence="confirmed-shape"):
        sev, klass, cve, title = REGISTRY[code]
        k = (code, key if key is not None else (src, dst))
        if klass == "EXPOSURE":
            if k in self._exposure:
                return None
            self._exposure.add(k)
        else:
            last = self._last.get(k)
            if last is not None and ts - last < self.cooldown:
                return None
            self._last[k] = ts
        f = {
            "module": MODULE, "version": VERSION, "code": code, "severity": sev,
            "class": klass, "cve": cve, "title": title,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)),
            "src": src, "dst": dst, "confidence": confidence,
            "fixed_in": FIXED[cve], "fixed_in_note": FIXED_NOTE, "evidence": evidence,
        }
        self.findings.append(f)
        return f

    # ------------------------------------------------------------ dispatch
    def process(self, frame, ts, linktype=1):
        start = len(self.findings)
        self._expire(ts)
        if linktype == 127:  # radiotap: strip it (and any FCS), then decode 802.11
            frame = strip_radiotap(frame)
            if frame is None:
                return []
            linktype = 105
        et, off = l3_from_frame(frame, linktype)
        if et == ETH_P_IP:
            ip = parse_ipv4(frame, off)
            if ip and ip["proto"] == 6:
                self._ipv4_tcp(ip, ts)
        elif et == ETH_P_IPV6:
            self._ipv6(frame[off:], ts)
        if len(self._frags) > self.frag_table_max:
            self._expire(ts, force=True)
        return self.findings[start:]

    # ------------------------------------------------------------ CVE-2026-98432
    def _ipv4_tcp(self, ip, ts):
        fragmented = ip["mf"] or ip["frag_off"] != 0
        if not fragmented:
            seg = ip["payload"]
            if len(seg) < 20:
                return
            doff = (seg[12] >> 4) * 4
            if doff < 20 or len(seg) < doff:
                return
            flags = seg[13]
            sport, dport = struct.unpack_from("!HH", seg, 0)
            rrts = [t for t in ip["opt_types"] if t in (IPOPT_RR, IPOPT_TS)]
            if flags & TCP_SYN and not flags & TCP_ACK and rrts:
                self._options_syn(ip, sport, dport, rrts, ts)
            elif flags & TCP_SYN and flags & TCP_ACK and rrts:
                kinds = tcp_options(seg)
                key = (ip["src"], sport)
                ev = {"server": ip["src"], "port": sport, "ip_options": ip["opt_types"],
                      "tcp_options": kinds}
                if TCPOPT_MPTCP in kinds:
                    self._emit("LNX-002", ts, ip["src"], ip["dst"], ev, key=key)
                else:
                    self._emit("LNX-001", ts, ip["src"], ip["dst"], ev, key=key)
            return
        self._ipv4_fragment(ip, ts)

    def _options_syn(self, ip, sport, dport, rrts, ts):
        ev = {"ip_options": ip["opt_types"], "sport": sport, "dport": dport}
        self._emit("LNX-101", ts, ip["src"], ip["dst"], ev, key=(ip["src"], ip["dst"], dport))
        k3 = (ip["src"], ip["dst"], dport)
        dq = self._optsyn.setdefault(k3, deque())
        dq.append(ts)
        while dq and ts - dq[0] > self.syn_window:
            dq.popleft()
        if len(dq) >= self.syn_burst:
            self._emit("LNX-104", ts, ip["src"], ip["dst"],
                       {"dport": dport, "count": len(dq), "window_s": self.syn_window}, key=k3)
        t4 = (ip["src"], ip["dst"], sport, dport)
        self._optsyn_4t[t4] = ts
        self._correlate(t4, ts)

    def _fragmented_syn(self, ip, sport, dport, ts, ev):
        t4 = (ip["src"], ip["dst"], sport, dport)
        self._emit("LNX-102", ts, ip["src"], ip["dst"], dict(ev, sport=sport, dport=dport), key=t4)
        self._fragsyn_4t[t4] = ts
        self._correlate(t4, ts)

    def _correlate(self, t4, ts):
        a, b = self._optsyn_4t.get(t4), self._fragsyn_4t.get(t4)
        if a is not None and b is not None and abs(a - b) <= self.corr_window:
            self._emit("LNX-110", ts, t4[0], t4[1],
                       {"sport": t4[2], "dport": t4[3], "gap_s": round(abs(a - b), 3)}, key=t4)

    def _ipv4_fragment(self, ip, ts):
        fk = (ip["src"], ip["dst"], ip["id"])
        ent = self._frags.setdefault(fk, {"t": ts, "parts": {}, "done": False})
        ent["t"] = ts
        foff, data = ip["frag_off"] * 8, ip["payload"]
        ent["parts"].setdefault(foff, data)
        if ip["frag_off"] == 1:   # overlaps TCP header bytes 8..15 (RFC 1858)
            self._emit("LNX-103", ts, ip["src"], ip["dst"],
                       {"ip_id": ip["id"], "reason": "fragment offset 1 overlaps TCP header"}, key=fk)
        if foff == 0 and ip["mf"]:
            hdr_need = 20
            if len(data) >= 13:
                hdr_need = max(20, (data[12] >> 4) * 4)
            if len(data) < hdr_need:
                self._emit("LNX-103", ts, ip["src"], ip["dst"],
                           {"ip_id": ip["id"], "first_fragment_bytes": len(data),
                            "tcp_header_bytes": hdr_need}, key=(ip["src"], ip["dst"]))
        if ent["done"]:
            return
        head = self._contiguous_head(ent["parts"], 14)
        if head is None:
            return
        ent["done"] = True
        if head[13] & TCP_SYN:
            sport, dport = struct.unpack_from("!HH", head, 0)
            self._fragmented_syn(ip, sport, dport, ts,
                                 {"ip_id": ip["id"], "first_fragment_bytes": len(ent["parts"].get(0, b"")),
                                  "ip_options": ip["opt_types"] if foff == 0 else None})

    @staticmethod
    def _contiguous_head(parts, need):
        out, pos = b"", 0
        while pos < need:
            seg = parts.get(pos)
            if not seg:
                return None
            out += seg
            pos += len(seg)
        return out[:need]

    def _expire(self, ts, force=False):
        if not force and ts - self._last_expire < 1.0:
            return
        self._last_expire = ts
        cut = self.frag_timeout if not force else 0
        for k in [k for k, v in self._frags.items() if ts - v["t"] > cut]:
            del self._frags[k]
        for d in (self._optsyn_4t, self._fragsyn_4t):
            for k in [k for k, v in d.items() if ts - v > max(self.corr_window, 1.0) * 4]:
                del d[k]
        for k in [k for k, dq in self._optsyn.items() if not dq or ts - dq[-1] > self.syn_window]:
            del self._optsyn[k]

    # ------------------------------------------------------------ IPv6
    def _ipv6(self, pkt, ts):
        if len(pkt) >= 40:  # bound by payload length: Ethernet padding, trailing FCS
            plen = struct.unpack_from("!H", pkt, 4)[0]
            if plen and 40 + plen <= len(pkt):
                pkt = pkt[:40 + plen]
        w = walk_ipv6(pkt)
        if not w:
            return
        src, dst = ntop6(pkt[8:24]), ntop6(pkt[24:40])
        # CVE-2026-139281: find_prev_fhdr stored the offset in a u8
        if w["frag"] is not None and w["frag"][0] == 0 and w["prev_nhoff"] > 255:
            self._emit("LNX-201", ts, src, dst,
                       {"pre_fragment_header_offset": w["prev_nhoff"],
                        "wrapped_offset": w["prev_nhoff"] & 0xFF,
                        "byte_at_wrapped_offset": pkt[w["prev_nhoff"] & 0xFF],
                        "more_fragments": w["frag"][1]},
                       key=(src, dst))
        self._bunkerbuster(pkt, w, src, dst, ts)
        if w["frag"] is not None or w["payload_off"] is None:
            return
        if w["final_nh"] == NH_IPIP:
            self._tunnel_eps.update((src, dst))
            self._emit("LNX-003", ts, src, dst,
                       {"endpoints": sorted((src, dst))}, key=tuple(sorted((src, dst))))
        elif w["final_nh"] == NH_ICMPV6:
            self._icmpv6_err(pkt, w, src, dst, ts)

    # ------------------------------------------------------------ CVE-2026-157642
    def _bunkerbuster(self, pkt, w, src, dst, ts):
        """BunkerBuster: nf_ct_frag6_reasm() reset the transport header to the fragment header.

        After reassembly excises the frag header and memmoves the base header forward,
        skb_reset_transport_header() put transport_header at skb->data -- offset 40 of the
        reassembled packet. With no extension header before the Fragment header that offset
        IS the L4 header and nothing breaks. With one before it, offset 40 is that extension
        header, so conntrack matches on bytes inside it while delivery uses the real L4
        header. Both reads come out of the first fragment: no reassembly is needed here.
        """
        frag = w["frag"]
        if frag is None or frag[0] != 0 or w["prev_nhoff"] == 6:
            return
        ev = {"pre_fragment_header_offset": w["prev_nhoff"],
              "vulnerable_read_offset": 40,
              "extension_headers_walked": w["count"],
              "atomic_fragment": not frag[1],
              "more_fragments": frag[1],
              "also_matches_lnx201": w["prev_nhoff"] >= 256}
        p = w["payload_off"]
        if p is None or p + 4 > len(pkt) or len(pkt) < 44:
            # Cannot compare the two reads. Says nothing about whether the shape is crafted.
            ev["discriminator"] = "not-computable: first fragment ends before the L4 ports"
            if self.bb_posture:
                self._emit("LNX-004", ts, src, dst, ev, key=(src, dst))
            return
        fake_sport, fake_dport = struct.unpack_from("!HH", pkt, 40)
        real_sport, real_dport = struct.unpack_from("!HH", pkt, p)
        ev.update({"conntrack_would_read": {"sport": fake_sport, "dport": fake_dport},
                   "stack_delivers_to": {"sport": real_sport, "dport": real_dport},
                   "real_l4_offset": p, "upper_layer_nh": w["final_nh"]})
        if w["final_nh"] not in BB_PORTED_NH:
            ev["discriminator"] = "not-applicable: upper layer is not port-keyed in conntrack"
            if self.bb_posture:
                self._emit("LNX-004", ts, src, dst, ev, key=(src, dst))
            return
        if fake_dport != real_dport and fake_dport in BB_PERMITTED_PORTS:
            ev["permitted_port_hit"] = fake_dport
            self._emit("LNX-202", ts, src, dst, ev, key=(src, dst, real_dport))
            return
        ev["discriminator"] = "shape present, port pair does not evidence a crafted bypass"
        if self.bb_posture:
            self._emit("LNX-004", ts, src, dst, ev, key=(src, dst))

    # ------------------------------------------------------------ CVE-2026-43037
    def _icmpv6_err(self, pkt, w, src, dst, ts):
        p = w["payload_off"]
        if p + 8 + 40 > len(pkt):
            return
        typ, code = pkt[p], pkt[p + 1]
        if not ((typ == 2 and code == 0) or (typ == 1 and code == 3)):
            return
        q = p + 8
        if pkt[q] >> 4 != 6:
            return
        inh, ipos = skip_quoted_exthdrs(pkt, q + 40, pkt[q + 6])
        if inh != NH_IPIP or w["lastopt"] == 0:
            return
        q4 = ipos  # sptr: inner IPv4 header as the kernel sees it
        views = {}
        for name, lo_first in (("little_endian", True), ("big_endian", False)):
            def byte(v, low):
                return (v & 0xFF) if low else ((v >> 8) & 0xFF)
            optlen = byte(w["lastopt"], lo_first)
            rr = byte(w["nhoff"], lo_first)
            copylen = None
            if optlen and rr:
                idx = q4 + rr + 1
                copylen = pkt[idx] if idx < len(pkt) else "past-end-of-packet"
            views[name] = {"optlen": optlen, "rr": rr, "copylen": copylen}
        ev = {"icmpv6": [typ, code], "lastopt": w["lastopt"], "nhoff": w["nhoff"],
              "inner_ipv4_offset": q4, "views": views,
              "dst_seen_as_tunnel_endpoint": dst in self._tunnel_eps}
        key = (src, dst)
        self._emit("LNX-301", ts, src, dst, ev, key=key)
        over = [n for n, v in views.items() if isinstance(v["copylen"], int)
                and v["copylen"] > IP_OPTIONS_DATA_FIXED_SIZE]
        if over:
            self._emit("LNX-302", ts, src, dst, dict(ev, overflow_views=over), key=key)


# ---------------------------------------------------------------- pcap I/O
def read_pcap(path):
    """Yield (ts, linktype, frame). Classic pcap (both byte orders, us/ns) and pcapng.
    A truncated file (e.g. still being written) ends cleanly at the last complete record."""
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
            yield s + sub / (1e9 if ns else 1e6), lt, data[pos: pos + incl]
            pos += incl
        return
    if magic == b"\x0a\x0d\x0d\x0a":
        pos, e, ifaces = 0, "<", []
        while pos + 12 <= len(data):
            btype = struct.unpack_from("<I", data, pos)[0]
            if btype == 0x0A0D0D0A:
                e = "<" if data[pos + 8: pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                ifaces = []
            btype, blen = struct.unpack_from(e + "II", data, pos)
            if blen < 12 or pos + blen > len(data):
                return
            body = data[pos + 8: pos + blen - 4]
            if btype == 1 and len(body) >= 2:
                ifaces.append(struct.unpack_from(e + "H", body, 0)[0])
            elif btype == 6 and len(body) >= 20:
                iid, th, tl, cap = struct.unpack_from(e + "IIII", body, 0)
                yield ((th << 32) | tl) / 1e6, ifaces[iid] if iid < len(ifaces) else 1, body[20: 20 + cap]
            elif btype == 3 and len(body) >= 4:
                yield 0.0, ifaces[0] if ifaces else 1, body[4:]
            pos += blen
        return
    if len(data) < 4:
        return
    raise ValueError("unsupported capture format")


# ---------------------------------------------------------------- live capture
ETH_P_ALL = 0x0003
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1
# ARPHRD -> pcap linktype. Ethernet-framed: eth*, usb NICs, usb gadget (usb0), wlan in managed mode, bridges,
# bonds, VLANs, veth, loopback. Raw IP: tun, WireGuard, PPP, LTE/5G modems (raw-ip, rmnet), kernel ipip/sit/gre/ip6tnl.
# 802.11: wlan in monitor mode (radiotap, or bare 802.11).
ARPHRD_LINKTYPE = {1: 1, 772: 1, 0xFFFE: 101, 512: 101, 519: 101, 768: 101, 769: 101, 776: 101, 778: 101,
                   803: 127, 801: 105}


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
            try:  # sysfs read: no helper socket, so RestrictAddressFamilies can stay AF_PACKET-only
                with open("/sys/class/net/%s/ifindex" % name) as fh:
                    ifindex = int(fh.read())
            except OSError:
                ifindex = socket.if_nametoindex(name)
            mreq = struct.pack("iHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
            try:
                s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass  # some link types (tun, wireguard) have no promiscuous mode
    s.setblocking(False)
    return s


def live(ifaces, engine, out, timeout=None, promisc=True, reopen_every=5.0):
    """Receive-only capture on one or more interfaces (or "any"). The link type is taken from
    each packet's own sockaddr_ll, so mixed eth/usb/wlan/tun sets decode correctly.
    Interfaces may go down or disappear (USB unplug, Wi-Fi drop, tunnel teardown): a down link
    is logged and kept, a removed interface is closed and reopened by name when it returns,
    and the other interfaces keep capturing throughout."""
    import errno
    import select
    # Only an absent interface is worth retrying. Anything else (no CAP_NET_RAW, AF_PACKET blocked by
    # RestrictAddressFamilies or seccomp) is a permanent fault: fail loudly instead of idling as a dead sensor.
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
            sys.stderr.write("linuxguard: %s unavailable (%s); will retry\n" % (n, e.strerror))
    stop = {"v": False}
    warned, down = set(), set()

    def _stop(*_):
        stop["v"] = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    t_end = time.time() + timeout if timeout else None
    while not stop["v"] and (t_end is None or time.time() < t_end):
        now = time.time()
        for n, sk in socks.items():
            if sk is None and now - last_try.get(n, 0) >= reopen_every:
                last_try[n] = now
                try:
                    socks[n] = open_iface(n, promisc)
                    idx[n] = sysfs_ifindex(n)
                    sys.stderr.write("linuxguard: %s is back; capturing\n" % n)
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
                # ENETDOWN means "link down" OR "device unregistered" (the kernel then unbinds the socket
                # for good). Tell them apart by the interface's current index.
                cur = sysfs_ifindex(name) if name != "any" else idx.get(name)
                gone = name != "any" and (cur is None or cur != idx.get(name))
                if e.errno == errno.ENETDOWN and not gone:
                    if name not in down:
                        down.add(name)
                        sys.stderr.write("linuxguard: %s link down; still listening\n" % name)
                    continue
                s.close()
                socks[name] = None
                last_try[name] = time.time()
                sys.stderr.write("linuxguard: %s went away (%s); will reopen when it returns\n" % (name, e.strerror))
                continue
            down.discard(name)
            lt = ARPHRD_LINKTYPE.get(addr[3])
            if lt is None:
                if addr[3] not in warned:
                    warned.add(addr[3])
                    sys.stderr.write("linuxguard: %s has unsupported link type ARPHRD %d; its frames are skipped\n"
                                     % (addr[0], addr[3]))
                continue
            for f in engine.process(frame, time.time(), lt):
                f["iface"] = addr[0]
                out.write(json.dumps(f) + "\n")
                out.flush()
    for sk in socks.values():
        if sk is not None:
            sk.close()


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog=MODULE, description="Ragnar Linux Guard — passive kernel network-stack CVE detector")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface", help="live capture interface(s), comma-separated, or 'any' (AF_PACKET, receive-only; "
                                     "Ethernet, USB, Wi-Fi managed or monitor mode, tun/WireGuard/PPP/modem)")
    src.add_argument("--pcap", help="replay a pcap/pcapng file")
    src.add_argument("--self-test", action="store_true")
    src.add_argument("--list-codes", action="store_true")
    ap.add_argument("--out", help="append JSON-lines findings here (default stdout)")
    ap.add_argument("--timeout", type=float, help="stop live capture after N seconds")
    ap.add_argument("--no-promisc", action="store_true")
    ap.add_argument("--syn-burst", type=int, default=20)
    ap.add_argument("--syn-window", type=float, default=60.0)
    ap.add_argument("--corr-window", type=float, default=10.0)
    ap.add_argument("--frag-timeout", type=float, default=30.0)
    ap.add_argument("--cooldown", type=float, default=60.0)
    ap.add_argument("--bunkerbuster-posture", action="store_true",
                    help="also emit LNX-004 for RFC 8200-legal pre-Fragment extension headers "
                         "(CVE-2026-157642 shape without crafted-bypass evidence)")
    a = ap.parse_args(argv)
    if a.list_codes:
        print(json.dumps({c: {"severity": s, "class": k, "cve": v, "title": t}
                          for c, (s, k, v, t) in REGISTRY.items()}, indent=1))
        return 0
    if a.self_test:
        import linuxguard_selftest
        return linuxguard_selftest.run()
    eng = Engine(a.syn_burst, a.syn_window, a.corr_window, a.frag_timeout, a.cooldown,
                 bb_posture=a.bunkerbuster_posture)
    out = open(a.out, "a") if a.out else sys.stdout
    try:
        if a.pcap:
            for ts, lt, frame in read_pcap(a.pcap):
                for f in eng.process(frame, ts, lt):
                    out.write(json.dumps(f) + "\n")
        elif a.iface:
            live([i for i in a.iface.split(",") if i], eng, out, a.timeout, not a.no_promisc)
        else:
            ap.error("one of --iface, --pcap, --self-test, --list-codes is required")
    finally:
        if out is not sys.stdout:
            out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
