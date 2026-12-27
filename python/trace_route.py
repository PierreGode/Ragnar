#!/usr/bin/env python3
"""Ragnar Traceroute - the path to a target over IPv4 and IPv6.

Every probe of a trace belongs to one flow: same addresses, ports, ICMP id and
checksum, IPv6 flow label. Load-balancing routers therefore keep it on one real
path, where classic traceroute mixes several into routes that do not exist.
--paths does the opposite on purpose: 16 flows, to list the parallel routers.

--mtu also finds the path MTU and the router where it drops. MPLS labels are
shown when a router reports them (RFC 4950).

Active tool: it sends probes when run, then stops. Stdlib only; needs root or
CAP_NET_RAW.
"""
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import os
import select
import socket
import struct
import sys
import threading
import time

VERSION = "0.1.0-dev"
PROTOCOLS = ("icmp", "udp", "tcp")
DEFAULT_PORT = {"udp": 33434, "tcp": 443}
MAX_HOPS = 30
QUERIES = 3
PATH_FLOWS = 16
TIMEOUT = 2.0
WINDOW = 16           # probes waiting for an answer at one time
PACE = 0.005          # seconds between two probes
ROUND_GAP = 0.25      # between two probes to the same hop: routers rate-limit ICMP
PATHS_GAP = 0.5
TAIL = 3              # later rounds look this far past the last hop that answered
NAME_WAIT = 2.0
MIN_MTU = {4: 68, 6: 1280}

# Linux values the socket module does not name
IP_MTU_DISCOVER, IPV6_MTU_DISCOVER, PMTUDISC_PROBE = 10, 23, 3
IP_RECVERR, IPV6_RECVERR = 11, 25
SO_BINDTODEVICE, SO_TIMESTAMPNS = 25, 35
ICMP_FILTER = 1

UNREACH = {
    4: {0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable",
        3: "port unreachable", 5: "source route failed", 6: "network unknown",
        7: "host unknown", 9: "network prohibited", 10: "host prohibited",
        11: "network unreachable for this TOS", 12: "host unreachable for this TOS",
        13: "blocked by a filter"},
    6: {0: "no route", 1: "blocked by a filter", 2: "beyond scope of source address",
        3: "address unreachable", 4: "port unreachable", 5: "source address refused",
        6: "route rejected"},
}
PORT_UNREACH = {4: 3, 6: 4}


class TraceError(Exception):
    """A problem worth showing as is. no_raw: raw sockets are not allowed here."""

    def __init__(self, msg, no_raw=False):
        super().__init__(msg)
        self.no_raw = no_raw


# --------------------------------------------------------------------------
# Packets
# --------------------------------------------------------------------------
def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Flow:
    """What load balancers hash on. Constant for every probe of one flow."""

    def __init__(self, fam, proto, src, dst, sport, dport, nonce):
        self.fam, self.proto = fam, proto
        self.src, self.dst = socket.inet_pton(*_af(fam, src)), socket.inet_pton(*_af(fam, dst))
        self.sport, self.dport = sport, dport     # sport is the id for ICMP echo
        self.nonce = nonce                        # 4 bytes, tells traces apart
        self.label = 0x10000 | sport              # IPv6 flow label
        self.number = {"icmp": 1 if fam == 4 else 58, "udp": 17, "tcp": 6}[proto]

    def packet(self, seq, ttl, size=0):
        """One probe as a whole IP packet, padded to `size` bytes. `seq` is what
        a reply is recognised by; it sits where no router hashes."""
        ip_len = 20 if self.fam == 4 else 40
        room = max(24, size - ip_len - 8)
        pad = bytes(room - 6)
        pseudo = self.src + self.dst + struct.pack("!II", self.number, 0)
        if self.proto == "icmp":
            # seq and its complement cancel out, so the checksum never changes.
            body = struct.pack("!H", 0xFFFF - seq) + self.nonce + pad
            kind = 8 if self.fam == 4 else 128
            head = struct.pack("!BBHHH", kind, 0, 0, self.sport, seq)
            if self.fam == 4:
                pseudo = b""
            at = 2
        elif self.proto == "udp":
            body = struct.pack("!H", seq) + self.nonce + pad
            head = struct.pack("!HHHH", self.sport, self.dport, 8 + len(body), 0)
            at = 6
        else:
            head = struct.pack("!HHIIBBHHH", self.sport, self.dport, self.tcp_seq(seq), 0,
                               6 << 4, 2, 64240, 0, 0)
            body = struct.pack("!BBH", 2, 4, 1460 if self.fam == 4 else 1440)
            at = 16
        l4 = head + body
        if pseudo:
            pseudo = pseudo[:-4] + struct.pack("!I", len(l4))
        c = csum(pseudo + l4)
        if self.proto == "udp" and c == 0:
            c = 0xFFFF
        l4 = l4[:at] + struct.pack("!H", c) + l4[at + 2:]
        if self.fam == 4:
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), seq or 1, 0x4000, ttl,
                             self.number, 0, self.src, self.dst)
        else:
            ip = struct.pack("!IHBB16s16s", 6 << 28 | self.label, len(l4), self.number, ttl,
                             self.src, self.dst)
        return ip + l4

    def tcp_seq(self, seq):
        return struct.unpack("!H", self.nonce[:2])[0] << 16 | seq


def _af(fam, addr):
    return (socket.AF_INET if fam == 4 else socket.AF_INET6), addr.split("%")[0]


class Reply:
    """A parsed answer. kind: expired, unreachable, too_big, reached."""
    __slots__ = ("kind", "code", "mtu", "labels", "seq", "sport", "tcp", "src", "refused")

    def __init__(self, kind, seq, sport, code=0, mtu=0, labels=(), tcp=None):
        self.kind, self.seq, self.sport = kind, seq, sport
        self.code, self.mtu, self.labels, self.tcp = code, mtu, list(labels), tcp
        self.src, self.refused = None, False


def mpls_labels(fam, icmp: bytes):
    """MPLS label stack from the ICMP extension (RFC 4884, RFC 4950), or []."""
    words = icmp[5] * 4 if fam == 4 else icmp[4] * 8
    at = 8 + (words or 128)           # old routers leave the length 0 and pad to 128
    ext = icmp[at:]
    if len(ext) < 8 or ext[0] >> 4 != 2:
        return []
    if csum(ext) != 0 and (ext[2:4] != b"\0\0" or not words):
        return []
    out, p = [], 4
    while p + 4 <= len(ext):
        n, cls, ctype = struct.unpack("!HBB", ext[p:p + 4])
        if n < 4 or p + n > len(ext):
            break
        if (cls, ctype) == (1, 1):
            for (v,) in struct.iter_unpack("!I", ext[p + 4:p + n - n % 4]):
                out.append({"label": v >> 12, "tc": v >> 9 & 7, "ttl": v & 255})
        p += n
    return out


def parse_icmp(fam, icmp: bytes, dst: bytes, flows: dict, known):
    """ICMP message -> Reply if it answers one of our probes, else None.
    flows: {source port or echo id: Flow}; known: is this a seq we sent?"""
    if len(icmp) < 8:
        return None
    kind, code = icmp[0], icmp[1]
    if kind == (0 if fam == 4 else 129):
        ident, seq = struct.unpack("!HH", icmp[4:8])
        f = flows.get(ident)
        if f and f.proto == "icmp" and known(seq) and icmp[10:14] == f.nonce:
            return Reply("reached", seq, ident)
        return None
    if fam == 4:
        what = {3: "unreachable", 11: "expired"}.get(kind)
        if (kind, code) == (3, 4):
            what = "too_big"
    else:
        what = {1: "unreachable", 2: "too_big", 3: "expired"}.get(kind)
    if not what or (what == "expired" and code != 0):
        return None

    q = icmp[8:]                      # our own packet, as far as the router quoted it
    if fam == 4:
        if len(q) < 20 or q[0] >> 4 != 4:
            return None
        hl = (q[0] & 15) * 4
        number, qdst, l4 = q[9], q[16:20], q[hl:]
        ip_id = struct.unpack("!H", q[4:6])[0]
    else:
        if len(q) < 40 or q[0] >> 4 != 6:
            return None
        number, qdst, l4, ip_id = q[6], q[24:40], q[40:], None
    if qdst != dst or len(l4) < 8:
        return None
    if number in (1, 58):
        if l4[0] not in (8, 128):
            return None
        ident, seq = struct.unpack("!HH", l4[4:8])
        f = flows.get(ident)
    else:
        ident, dport = struct.unpack("!HH", l4[:4])
        f = flows.get(ident)
        if f and dport != f.dport:
            return None
        seq = None
    if not f or f.number != number:
        return None
    if f.proto == "tcp":
        s = struct.unpack("!I", l4[4:8])[0]
        seq = s & 0xFFFF if s == f.tcp_seq(s & 0xFFFF) else None
    elif f.proto == "udp":
        if l4[10:14] == f.nonce:
            seq = struct.unpack("!H", l4[8:10])[0]
        elif fam == 4 and known(ip_id):
            seq = ip_id               # RFC 792 routers quote only 8 bytes past the header
        elif len(l4) < 14:
            c = struct.unpack("!H", l4[6:8])[0]
            seq = known.by_checksum(c)
    if seq is None or not known(seq):
        return None
    if what == "too_big":
        mtu = struct.unpack("!H", icmp[6:8])[0] if fam == 4 else struct.unpack("!I", icmp[4:8])[0]
        return Reply(what, seq, ident, code, mtu=mtu)
    return Reply(what, seq, ident, code, labels=mpls_labels(fam, icmp))


def parse_tcp(seg: bytes, flows: dict, known):
    """The target's answer to a SYN -> Reply, else None."""
    if len(seg) < 20:
        return None
    sport, dport, _, ack, _, flags = struct.unpack("!HHIIBB", seg[:14])
    f = flows.get(dport)
    want = (ack - 1) & 0xFFFFFFFF
    if (not f or f.proto != "tcp" or sport != f.dport or not flags & 0x10
            or want != f.tcp_seq(want & 0xFFFF) or not known(want & 0xFFFF)):
        return None
    if flags & 0x04:
        return Reply("reached", want & 0xFFFF, dport, tcp="closed")
    if flags & 0x02:
        return Reply("reached", want & 0xFFFF, dport, tcp="open")
    return None


# --------------------------------------------------------------------------
# Probing
# --------------------------------------------------------------------------
class Probe:
    __slots__ = ("seq", "ttl", "flow", "sent", "reply", "rtt", "checksum")

    def __init__(self, seq, ttl, flow):
        self.seq, self.ttl, self.flow = seq, ttl, flow
        self.sent = self.reply = self.rtt = None
        self.checksum = 0


class Known:
    """Lookup of the probes sent so far, by sequence number."""

    def __init__(self):
        self.probes = {}

    def __call__(self, seq):
        return seq in self.probes

    def by_checksum(self, c):
        hits = [s for s, p in self.probes.items() if p.checksum == c]
        return hits[0] if len(hits) == 1 else None


class Tracer:
    """One trace, one address family. Not reusable."""

    def __init__(self, sockaddr, fam, protocol="icmp", port=None, max_hops=MAX_HOPS,
                 queries=QUERIES, timeout=TIMEOUT, paths=False, source=None, interface=None):
        self.fam, self.dst, self.sockaddr = fam, sockaddr[0].split("%")[0], sockaddr
        self.protocol, self.port = protocol, port or DEFAULT_PORT.get(protocol)
        self.max_hops, self.timeout, self.paths = max_hops, timeout, paths
        self.queries = PATH_FLOWS if paths else queries
        self.known = Known()
        self.seq = struct.unpack("!H", os.urandom(2))[0]
        self.socks, self.flows, self.by_port = [], [], {}
        self.tx = self.rx = self.rx_tcp = None
        self.last_send = 0.0
        self.path_mtu = None
        try:
            self._open(source, interface)
        except BaseException:
            self.close()
            raise

    # -- sockets
    def _sock(self, kind, proto, interface):
        s = socket.socket(socket.AF_INET if self.fam == 4 else socket.AF_INET6, kind, proto)
        self.socks.append(s)
        if interface:
            s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode() + b"\0")
        return s

    def _open(self, source, interface):
        try:
            # Ask the kernel which source address the route uses.
            s = self._sock(socket.SOCK_DGRAM, 0, interface)
            if source:
                s.bind((source, 0))
            s.connect(self.sockaddr[:1] + (self.port or 33434,) + self.sockaddr[2:])
            name = s.getsockname()
            self.src = name[0].split("%")[0]
        except OSError as e:
            raise TraceError(self._why(e, source, interface)) from None
        try:
            self.tx = self._sock(socket.SOCK_RAW, socket.IPPROTO_RAW, interface)
            self.rx = self._sock(socket.SOCK_RAW, socket.IPPROTO_ICMP if self.fam == 4
                                 else socket.IPPROTO_ICMPV6, None)
            if self.protocol == "tcp":
                self.rx_tcp = self._sock(socket.SOCK_RAW, socket.IPPROTO_TCP, None)
                self.rx_tcp.connect(self.sockaddr[:1] + (0,) + self.sockaddr[2:])
        except PermissionError:
            raise TraceError("Traceroute needs root (raw sockets).", no_raw=True) from None
        self.tx.bind(name[:1] + (0,) + name[2:])
        # PROBE: ignore the MTU the kernel has cached for this target, or a second
        # --mtu run would be stopped by this host instead of by the real router.
        if self.fam == 4:
            self.tx.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, PMTUDISC_PROBE)
            self.tx.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
            self.rx.setsockopt(socket.SOL_RAW if hasattr(socket, "SOL_RAW") else 255, ICMP_FILTER,
                               struct.pack("=I", 0xFFFFFFFF ^ (1 << 0 | 1 << 3 | 1 << 11)))
        else:
            self.tx.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, PMTUDISC_PROBE)
            self.tx.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
            block = [0xFFFFFFFF] * 8
            for t in (1, 2, 3, 129):
                block[t >> 5] ^= 1 << (t & 31)
            self.rx.setsockopt(socket.IPPROTO_ICMPV6, ICMP_FILTER, struct.pack("=8I", *block))
        for s in (self.rx, self.rx_tcp):
            if s:
                s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
                s.setblocking(False)
        nonce = os.urandom(4)
        for _ in range(PATH_FLOWS if self.paths else 1):
            self.flows.append(self._flow(self.protocol, interface, name, nonce))

    def _flow(self, protocol, interface, name, nonce):
        if protocol == "icmp":
            sport = 0
            while not sport or sport in self.by_port:
                sport = struct.unpack("!H", os.urandom(2))[0]
        else:
            # Hold the port, so nothing else on this host uses the same flow.
            s = self._sock(socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM,
                           0, interface)
            s.bind(name[:1] + (0,) + name[2:])
            sport = s.getsockname()[1]
        f = Flow(self.fam, protocol, self.src, self.dst, sport, self.port or 0, nonce)
        self.by_port[sport] = f
        self._flow_args = (interface, name, nonce)
        return f

    def _why(self, e, source=None, interface=None):
        via = f" through {interface}" if interface else ""
        if e.errno == errno.EADDRNOTAVAIL and source:
            return f"{source} is not an address of this node."
        if e.errno == errno.ENODEV:
            return f"No interface {interface} on this node."
        if e.errno == errno.EAFNOSUPPORT:
            return f"IPv{self.fam} is turned off on this node."
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
            return f"This node has no IPv{self.fam} route to {self.dst}{via}."
        if e.errno == errno.EACCES:
            return f"{self.dst} is a broadcast address."
        if e.errno == errno.EPERM:
            return "This node's own firewall blocks the probes."
        return f"Could not send to {self.dst}{via}: {e.strerror}."

    def close(self):
        for s in self.socks:
            s.close()

    # -- sending and receiving
    def _send(self, flow, ttl, size=0):
        gap = self.last_send + PACE - time.monotonic()
        if gap > 0:
            self._receive(gap)
        self.seq = self.seq % 0xFFFF + 1              # 1..65535
        p = Probe(self.seq, ttl, flow)
        pkt = flow.packet(p.seq, ttl, size)
        if flow.proto == "udp":
            at = 26 if self.fam == 4 else 46
            p.checksum = struct.unpack("!H", pkt[at:at + 2])[0]
        self.known.probes[p.seq] = p
        self.last_send = time.monotonic()
        p.sent = time.time()
        try:
            self.tx.sendto(pkt, self.sockaddr[:1] + (0,) + self.sockaddr[2:])
        except OSError as e:
            del self.known.probes[p.seq]
            if e.errno in (errno.EMSGSIZE, errno.ENOBUFS):
                raise
            raise TraceError(self._why(e)) from None
        return p

    def _receive(self, wait):
        """Handle whatever arrives within `wait` seconds; returns after the first batch."""
        socks = [s for s in (self.rx, self.rx_tcp) if s]
        for s in select.select(socks, [], [], max(0, wait))[0]:
            while True:
                try:
                    data, anc, _, addr = s.recvmsg(65535, 128)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:                     # a queued ICMP error on the TCP socket
                    continue
                when = time.time()
                for lvl, typ, val in anc:
                    if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS:
                        sec, ns = struct.unpack("@ll", val[:struct.calcsize("@ll")])
                        when = sec + ns / 1e9
                self._handle(s is self.rx_tcp, data, addr[0].split("%")[0], when)

    def _handle(self, is_tcp, data, src, when):
        if self.fam == 4:                           # IPv4 raw sockets include the IP header
            if len(data) < 20:
                return
            data = data[(data[0] & 15) * 4:]
        if is_tcp:
            r = parse_tcp(data, self.by_port, self.known) if src == self.dst else None
        else:
            r = parse_icmp(self.fam, data, socket.inet_pton(*_af(self.fam, self.dst)),
                           self.by_port, self.known)
        if not r:
            return
        p = self.known.probes[r.seq]
        if p.reply or r.sport != p.flow.sport:
            return
        r.src, r.refused = src, r.kind == "unreachable"
        if r.refused and src == self.dst:
            r.kind = "reached"                      # the target itself said no
        p.reply, p.rtt = r, max(0.0, (when - p.sent) * 1000)

    def _expired(self, p, probes):
        """Stop waiting for p? Full timeout, or sooner once a later hop has answered:
        then the path works and this hop is just quiet."""
        age = time.time() - p.sent
        if age > self.timeout:
            return True
        later = [o.rtt for o in probes if o.reply and o.ttl > p.ttl and o.flow is p.flow]
        return bool(later) and age > max(0.5, 4 * min(later) / 1000)

    def _stop(self, probes, flow):
        """TTL where this flow ends (target reached, or refused for good), or None."""
        got = [p for p in probes if p.flow is flow and p.reply]
        reached = [p.ttl for p in got if p.reply.kind == "reached"]
        if reached:
            return min(reached)
        last = max((p.ttl for p in got if p.reply.kind == "expired"), default=0)
        return min((p.ttl for p in got if p.reply.kind == "unreachable" and p.ttl > last),
                   default=None)

    def _sweep(self, flow, first, last, probes, size=0):
        """One probe to each hop first..last of `flow`, stopping where the flow ends."""
        mine, ttl = [], first
        while True:
            stop = None if size else self._stop(probes, flow)
            end = min(last, stop or last)
            waiting = [p for p in mine if not p.reply and p.ttl <= end and not self._expired(p, probes)]
            if ttl <= end and len(waiting) < WINDOW:
                p = self._send(flow, ttl, size)
                mine.append(p)
                probes.append(p)
                ttl += 1
                self._receive(0)
            elif waiting:
                self._receive(0.02)
            else:
                return mine

    def run(self):
        """Trace, and return the list of probes."""
        probes = []
        try:
            for q in range(self.queries):
                flow = self.flows[q % len(self.flows)]
                start = time.monotonic()
                heard = max((p.ttl for p in probes if p.reply), default=0)
                last = self.max_hops if q == 0 else min(self.max_hops, max(heard, 1) + TAIL)
                self._sweep(flow, 1, last, probes)
                if q < self.queries - 1:
                    end = start + (PATHS_GAP if self.paths else ROUND_GAP)
                    while time.monotonic() < end:
                        self._receive(end - time.monotonic())
        except OSError as e:
            raise TraceError(self._why(e)) from None
        return probes

    # -- path MTU
    def _link_mtu(self):
        """MTU of the interface the probes leave by: the kernel names it when
        refusing an oversized packet."""
        big = self.flows[0].packet(1, 1, 65535)
        try:
            self.tx.sendto(big, self.sockaddr[:1] + (0,) + self.sockaddr[2:])
        except OSError as e:
            if e.errno != errno.EMSGSIZE:
                raise TraceError(self._why(e)) from None
            try:
                _, anc, _, _ = self.tx.recvmsg(1, 512, socket.MSG_ERRQUEUE)
                for lvl, typ, val in anc:
                    if typ in (IP_RECVERR, IPV6_RECVERR) and lvl != socket.SOL_SOCKET:
                        return struct.unpack("=IBBBBII", val[:16])[5]
            except OSError:
                pass
        return 65535 if self.dst == self.src else 1500

    def run_mtu(self, end, reached):
        """Full-size probes to hops 1..end. Returns
        {link, mtu, drops: [{mtu, reported_by, after_hop}], lost_after, confirmed}."""
        flow = self.flows[0]
        if flow.proto == "tcp":                     # a padded SYN would look like an attack
            flow = self._flow("icmp", *self._flow_args)
        size = link = min(self._link_mtu(), 65535)
        out = {"link": link, "drops": [], "lost_after": None, "confirmed": False}
        first, good = 1, 0
        for _ in range(12):
            # Quiet hops get a second chance before "lost" is claimed.
            got = {}
            for _try in range(2):
                sent = self._sweep(flow, first, end, [], size)
                for p in sent:
                    if p.reply and (p.ttl not in got):
                        got[p.ttl] = p.reply
                if end in got or any(r.kind == "too_big" for r in got.values()):
                    break
            good = max([good] + [t for t, r in got.items() if r.kind != "too_big"])
            big = [t for t in sorted(got) if got[t].kind == "too_big"]
            if not big:
                out["confirmed"] = end in got and reached
                if end not in got:              # it did answer small ones
                    out["lost_after"] = good
                break
            ttl, r = big[0], got[big[0]]
            if not MIN_MTU[self.fam] <= r.mtu < size:
                # RFC 1191 routers older than the MTU field send 0.
                out["drops"].append({"mtu": None, "reported_by": r.src, "after_hop": ttl - 1})
                break
            out["drops"].append({"mtu": r.mtu, "reported_by": r.src, "after_hop": ttl - 1})
            size, first = r.mtu, ttl
        out["mtu"] = size
        return out


# --------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------
def resolve(target, family=None):
    """[(family, sockaddr)], best first. Says 'no address' only when DNS did."""
    host = target.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            host = str(ip.ipv4_mapped)
    except ValueError:
        pass
    af = {4: socket.AF_INET, 6: socket.AF_INET6}.get(family, socket.AF_UNSPEC)
    try:
        info = socket.getaddrinfo(host, None, af, socket.SOCK_DGRAM)
    except socket.gaierror as e:
        if e.errno in (socket.EAI_AGAIN, socket.EAI_FAIL):
            raise TraceError(f"DNS lookup of {host} failed. Try again, or use an IP address.") from None
        raise TraceError(f"No {f'IPv{family} ' if family else ''}address found for {host}.") from None
    except (UnicodeError, ValueError):
        raise TraceError(f"Not a valid host name: {host}") from None
    out = []
    for a, _, _, _, sa in info:
        item = (4 if a == socket.AF_INET else 6, sa)
        if item not in out:
            out.append(item)
    return out


def lookup_names(ips):
    """{ip: reverse DNS name}. All at once, and never waits longer than NAME_WAIT."""
    names = {}

    def one(ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
            if name and name != ip:
                names[ip] = name
        except OSError:
            pass
    threads = [threading.Thread(target=one, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    end = time.monotonic() + NAME_WAIT
    for t in threads:
        t.join(max(0, end - time.monotonic()))
    return dict(names)


def summarize(tr, probes):
    """Probes -> {hops, reached, note, tcp_port}."""
    fam = tr.fam
    stops = {f: tr._stop(probes, f) for f in tr.flows}
    heard = max((p.ttl for p in probes if p.reply), default=0)
    ends = [s for s in stops.values() if s]
    end = max(ends) if ends else min(tr.max_hops, heard + 1)
    hops = []
    for ttl in range(1, end + 1):
        row = [p for p in probes if p.ttl == ttl and not (stops[p.flow] and ttl > stops[p.flow])]
        hosts = {}
        for p in row:
            if not p.reply:
                continue
            h = hosts.setdefault(p.reply.src, {"ip": p.reply.src, "name": None, "rtts": [],
                                               "labels": [], "error": None})
            h["rtts"].append(round(p.rtt, 3))
            h["labels"] = h["labels"] or p.reply.labels
            r = p.reply
            normal = (r.kind == "reached" and p.flow.proto == "udp"
                      and r.code == PORT_UNREACH[fam])      # how a UDP trace always ends
            if r.refused and not normal:
                h["error"] = UNREACH[fam].get(r.code, f"unreachable (code {r.code})")
        hops.append({"hop": ttl, "hosts": list(hosts.values()),
                     "rtts": [round(p.rtt, 3) if p.reply else None for p in row]})
    done = [p.reply for p in probes if p.reply and p.reply.kind == "reached"]
    note = None
    if not done:
        where = [ip["ip"] for h in hops for ip in h["hosts"]]
        looping = [ip for ip in dict.fromkeys(where) if where.count(ip) >= 3]
        if not heard:
            note = "Nothing answered, not even the first router."
        elif ends:
            bad = next(h for hop in reversed(hops) for h in hop["hosts"] if h["error"])
            note = f"Stopped at hop {end}: {bad['ip']} reports {bad['error']}."
        elif len(looping) >= 2 and not tr.paths:
            note = "Routing loop: " + " and ".join(looping[:4]) + " keep passing the probes around."
        else:
            note = f"No answer past hop {heard} (tried up to {tr.max_hops})."
            if heard < tr.max_hops:
                other = "TCP" if tr.protocol != "tcp" else "ICMP"
                note += f" The target may ignore {tr.protocol.upper()}; try {other}."
    return {"hops": hops, "reached": bool(done), "note": note,
            "tcp_port": next((r.tcp for r in done if r.tcp), None)}


def mtu_note(m):
    if m["lost_after"] is not None:
        at = f"past hop {m['lost_after']}" if m["lost_after"] else "past this node"
        return (f"Packets of {m['mtu']} bytes get no answer {at}, though small ones do, and no "
                "router says why. That is how an MTU black hole looks.")
    drops = m["drops"]
    text = f"Path MTU {m['mtu']}"
    if not m["confirmed"]:
        text += " as far as the path answered"
    if not drops:
        return text + ("." if m["mtu"] == 1500 else ", the same as this node's own link.")
    if drops[-1]["mtu"] is None:
        return (f"{drops[-1]['reported_by']} says {m['mtu']} bytes is too big, "
                "but not what would fit.")
    steps = [f"to {d['mtu']} after {d['reported_by']}" +
             (f" (hop {d['after_hop']})" if d["after_hop"] else "") for d in drops]
    return text + ": drops " + ", then ".join(steps) + "."


def trace(target, family=None, protocol="icmp", port=None, max_hops=MAX_HOPS, queries=QUERIES,
          timeout=TIMEOUT, paths=False, mtu=False, names=True, source=None, interface=None):
    """Trace `target`. family: 4, 6, None (whichever this node would use) or 'both'.
    Returns a list with one JSON-ready dict per trace; a trace that could not run
    has 'error'. Raises TraceError when nothing could."""
    if protocol not in PROTOCOLS:
        raise TraceError("Protocol must be icmp, udp or tcp.")
    if source:
        try:
            source_family = ipaddress.ip_address(source.split("%")[0]).version
        except ValueError:
            raise TraceError(f"{source} is not an IP address.") from None
        if family in (4, 6) and family != source_family:
            raise TraceError(f"{source} is not an IPv{family} address.")
        family = source_family
    opts = dict(protocol=protocol, port=port, max_hops=max_hops, queries=queries,
                timeout=timeout, paths=paths, source=source, interface=interface)

    def one(fam):
        began = time.monotonic()
        last_error = None
        for f, sa in resolve(target, fam):
            try:
                tr = Tracer(sa, f, **opts)
            except TraceError as e:
                if e.no_raw:
                    raise
                last_error = last_error or e
                if fam:
                    break
                continue                            # auto: try the other family
            try:
                probes = tr.run()
                out = {"target": target, "ip": tr.dst, "source": tr.src, "family": f,
                       "protocol": protocol, "port": tr.port, "paths": paths, "error": None}
                out.update(summarize(tr, probes))
                if mtu and any(h["hosts"] for h in out["hops"]):
                    end = len(out["hops"]) if out["reached"] else \
                        max(h["hop"] for h in out["hops"] if h["hosts"])
                    try:
                        out["mtu"] = tr.run_mtu(end, out["reached"])
                        out["mtu"]["note"] = mtu_note(out["mtu"])
                    except (TraceError, OSError) as e:      # the path itself is still good
                        out["mtu"] = {"mtu": None, "note": f"Path MTU not measured: {e}"}
            finally:
                tr.close()
            if names:
                hosts = [h for hop in out["hops"] for h in hop["hosts"]]
                found = lookup_names({h["ip"] for h in hosts})
                for h in hosts:
                    h["name"] = found.get(h["ip"])
            out["seconds"] = round(time.monotonic() - began, 1)
            return out
        raise last_error

    if family != "both":
        return [one(family)]
    res = [None, None]

    def run(i, fam):
        try:
            res[i] = one(fam)
        except TraceError as e:
            res[i] = e
        except Exception as e:                      # never leave the other family hanging
            res[i] = TraceError(f"IPv{fam} trace failed: {e}")
    ts = [threading.Thread(target=run, args=x) for x in ((0, 4), (1, 6))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if all(isinstance(r, TraceError) for r in res):
        if any(r.no_raw for r in res):
            raise next(r for r in res if r.no_raw)
        raise TraceError(" ".join(dict.fromkeys(str(r) for r in res)))
    return [{"target": target, "family": f, "error": str(r)} if isinstance(r, TraceError) else r
            for f, r in zip((4, 6), res)]


def render_text(t):
    """One trace as plain text, in the layout everyone knows from traceroute."""
    if t.get("error"):
        return f"IPv{t['family']}: {t['error']}"
    how = t["protocol"].upper() + (f" port {t['port']}" if t["port"] else "")
    out = [f"traceroute to {t['target']} ({t['ip']}) from {t['source']}, IPv{t['family']}, {how}"
           + (f", {PATH_FLOWS} flows" if t["paths"] else "")]
    for h in t["hops"]:
        lines = []
        for x in h["hosts"]:
            s = f"{x['name']} ({x['ip']})" if x["name"] else x["ip"]
            if t["paths"]:
                r = sorted(x["rtts"])
                s += f"  {len(r)} flow{'s' if len(r) > 1 else ''}  {r[0]:.3f} ms"
            elif len(h["hosts"]) > 1:
                s += "".join(f"  {r:.3f} ms" for r in x["rtts"])
            else:
                s += "".join("  *" if r is None else f"  {r:.3f} ms" for r in h["rtts"])
            if x["labels"]:
                s += "  [MPLS " + ", ".join(f"label {m['label']} TC {m['tc']} TTL {m['ttl']}"
                                            for m in x["labels"]) + "]"
            if x["error"]:
                s += f"  {x['error']}"
            lines.append(s)
        lines = lines or [" ".join("*" * min(3, max(1, len(h["rtts"]))))]
        out.append(f"{h['hop']:2d}  {lines[0]}")
        out += ["    " + ln for ln in lines[1:]]
    if t["tcp_port"]:
        out.append(f"TCP port {t['port']} is {t['tcp_port']}.")
    if t["note"]:
        out.append(t["note"])
    if t.get("mtu"):
        out.append(t["mtu"]["note"])
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="trace_route", description="Trace the path to a host over IPv4 or IPv6.")
    ap.add_argument("target", help="host name, IPv4 or IPv6 address")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("-4", dest="family", action="store_const", const=4, help="IPv4 only")
    g.add_argument("-6", dest="family", action="store_const", const=6, help="IPv6 only")
    g.add_argument("--both", dest="family", action="store_const", const="both", help="IPv4 and IPv6")
    ap.add_argument("-P", "--protocol", choices=PROTOCOLS, default="icmp")
    ap.add_argument("-p", "--port", type=int, help="UDP (33434) or TCP (443) destination port")
    ap.add_argument("-m", "--max-hops", type=int, default=MAX_HOPS)
    ap.add_argument("-q", "--queries", type=int, default=QUERIES, help="probes per hop")
    ap.add_argument("-w", "--timeout", type=float, default=TIMEOUT)
    ap.add_argument("--paths", action="store_true", help="find parallel (load-balanced) routers")
    ap.add_argument("--mtu", action="store_true", help="find the path MTU and where it drops")
    ap.add_argument("-n", "--no-names", action="store_true", help="no reverse DNS")
    ap.add_argument("-s", "--source", help="source address")
    ap.add_argument("-i", "--interface", help="send through this interface")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    a = ap.parse_args(argv)
    if a.port is not None and not 1 <= a.port <= 65535:
        ap.error("port must be 1-65535")
    if not 1 <= a.max_hops <= 64 or not 1 <= a.queries <= 10 or not 0.1 <= a.timeout <= 10:
        ap.error("limits: max-hops 1-64, queries 1-10, timeout 0.1-10")
    try:
        res = trace(a.target, a.family, a.protocol, a.port, a.max_hops, a.queries, a.timeout,
                    a.paths, a.mtu, not a.no_names, a.source, a.interface)
    except TraceError as e:
        print(json.dumps({"error": str(e)}) if a.json else str(e), file=sys.stdout if a.json else sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    print(json.dumps(res, ensure_ascii=False) if a.json else "\n\n".join(render_text(t) for t in res))
    return 0 if all(t.get("reached") for t in res) else 1


if __name__ == "__main__":
    sys.exit(main())
