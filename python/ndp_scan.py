#!/usr/bin/env python3
"""Ragnar NDP scan - live IPv6 hosts on the local segment, the IPv6 side of ARP Scan.

A /64 is too big to sweep, so the scan works in two steps:

1. Ask everyone at once. An echo request and a packet with an unknown option go
   to all nodes (ff02::1), a Router Solicitation to all routers. Hosts that
   ignore the multicast ping often still answer the unknown option.
2. Confirm with Neighbor Solicitations, one per likely address: those heard in
   step 1, the kernel's neighbours, addresses built from known MACs and IPv4
   addresses, ::1 to ::ff of each prefix, and all of a prefix of /118 or longer.

Only addresses that answered are listed. MLD queries would find hosts too, but
they can take over the querier role on a live network, so none are sent.

Active tool: it sends when run, then stops. Stdlib only; needs root or
CAP_NET_RAW, and a link-local address on the interface.
"""
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time

VERSION = "0.1.0-dev"
PACE = 0.002            # seconds between two solicitations (500/s, as arp-scan)
DISCOVER_WAIT = 1.0     # after each of the multicast rounds
NS_WAIT = 0.8           # after each round of solicitations
ROUNDS = 2
MAX_PASSES = 3          # answers give new MACs and addresses to try
MAX_PREFIXES = 8
MAX_TARGETS = 4096
MAX_SECONDS = 35
SWEEP_PLEN = 118        # prefixes this long or longer are swept whole
LOW = 0xff

ETH_IPV6 = 0x86dd
ALL_NODES, ALL_ROUTERS = "ff02::1", "ff02::2"
LINK_LOCAL = ipaddress.IPv6Network("fe80::/64")
ULA = ipaddress.IPv6Network("fc00::/7")
RS, RA, NS, NA = 133, 134, 135, 136
_IFACE = re.compile(r"[A-Za-z0-9._@\-]{1,32}\Z")


class ScanError(Exception):
    pass


# --- packets -----------------------------------------------------------------

def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def mac_str(b):
    return b.hex(":")


def checksum(src, dst, body, nh=58):
    data = src + dst + struct.pack("!II", len(body), nh) + body
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def frame(smac, src, dst, icmp, dmac=None, ext=b""):
    """Ethernet + IPv6 (+ one extension header) + ICMPv6 with its checksum.
    `ext` must start with next-header 58."""
    s, d = ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed
    icmp = icmp[:2] + struct.pack("!H", checksum(s, d, icmp)) + icmp[4:]
    dm = mac_bytes(dmac) if dmac else b"\x33\x33" + d[12:]
    return (dm + mac_bytes(smac) + struct.pack("!H", ETH_IPV6)
            + struct.pack("!IHBB", 6 << 28, len(ext) + len(icmp), 60 if ext else 58, 255)
            + s + d + ext + icmp)


def solicited_node(ip):
    return str(ipaddress.IPv6Address(b"\xff\x02" + b"\0" * 9 + b"\x01\xff"
                                     + ipaddress.IPv6Address(ip).packed[13:]))


def build_ns(smac, src, target):
    icmp = struct.pack("!BBHI", NS, 0, 0, 0) + ipaddress.IPv6Address(target).packed \
        + b"\x01\x01" + mac_bytes(smac)
    return frame(smac, src, solicited_node(target), icmp)


def build_rs(smac, src):
    return frame(smac, src, ALL_ROUTERS,
                 struct.pack("!BBHI", RS, 0, 0, 0) + b"\x01\x01" + mac_bytes(smac))


def build_echo(smac, src, token, unknown_option=False):
    # Option type 0x80: "drop the packet and send Parameter Problem, even if the
    # destination was multicast" (RFC 8200 section 4.2).
    ext = b"\x3a\x00\x80\x04\0\0\0\0" if unknown_option else b""
    return frame(smac, src, ALL_NODES, struct.pack("!BBH", 128, 0, 0) + token, ext=ext)


def _options(b):
    """[(type, value)] or None when malformed."""
    out = []
    while b:
        if len(b) < 2 or b[1] == 0 or len(b) < b[1] * 8:
            return None
        out.append((b[0], b[2:b[1] * 8]))
        b = b[b[1] * 8:]
    return out


def parse(raw, token):
    """One received Ethernet frame -> dict or None. NDP must arrive with hop
    limit 255 (RFC 4861), which also proves the sender is on this link."""
    if len(raw) < 14 + 40 + 8 or raw[12:14] != b"\x86\xdd":
        return None
    ip = raw[14:]
    plen = struct.unpack("!H", ip[4:6])[0]
    if ip[0] >> 4 != 6 or ip[6] != 58 or plen < 8 or len(ip) < 40 + plen:
        return None
    body = ip[40:40 + plen]                   # drops Ethernet padding
    if checksum(ip[8:24], ip[24:40], body):   # 0 when the checksum is right
        return None
    src = ipaddress.IPv6Address(ip[8:24])
    typ, code = body[0], body[1]
    mac = raw[6:12]
    if mac[0] & 1 or src.is_multicast:
        return None
    ev = {"src": str(src), "mac": mac_str(mac)}
    if typ == 129 and body[4:] == token:
        return None if src.is_unspecified else dict(ev, kind="echo")
    if typ == 4 and code == 2 and body[8:].endswith(token):
        return None if src.is_unspecified else dict(ev, kind="option")
    if ip[7] != 255 or code:
        return None
    if typ == NA and plen >= 24:
        opts = _options(body[24:])
        target = ipaddress.IPv6Address(body[8:24])
        if opts is None or target.is_multicast or target.is_unspecified:
            return None
        lla = next((v[:6] for t, v in opts if t == 2 and len(v) >= 6), mac)
        if lla[0] & 1 or not any(lla):
            return None
        return dict(ev, kind="na", target=str(target), mac=mac_str(lla), router=bool(body[4] & 0x80),
                    override=bool(body[4] & 0x20))
    if typ == RA and plen >= 16 and src.is_link_local:
        opts = _options(body[16:])
        if opts is None:
            return None
        pfx = []
        for t, v in opts:
            if t == 3 and len(v) == 30 and v[1] & 0x80:      # on-link flag
                pfx.append((str(ipaddress.IPv6Address(v[14:30])), v[0]))
        return dict(ev, kind="ra", lifetime=struct.unpack("!H", body[6:8])[0], prefixes=pfx)
    return None


# --- this machine ------------------------------------------------------------

def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def local_addresses(iface):
    """[(address, prefix length)] ready for use, from the kernel."""
    out = []
    for line in _read("/proc/net/if_inet6").splitlines():
        p = line.split()
        if len(p) == 6 and p[5] == iface and not int(p[4], 16) & 0x48:   # tentative, DAD failed
            out.append((str(ipaddress.IPv6Address(int(p[0], 16))), int(p[2], 16)))
    return out


def ipv4_neighbours(iface):
    out = []
    for line in _read("/proc/net/arp").splitlines()[1:]:
        p = line.split()
        if len(p) >= 6 and p[5] == iface and p[3] != "00:00:00:00:00:00":
            out.append((p[0], p[3].lower()))
    return out


def ipv6_neighbours(iface):
    try:
        r = subprocess.run(["ip", "-6", "neigh", "show", "dev", iface],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return []
    return re.findall(r"^([0-9a-fA-F:]+) .*?\blladdr ([0-9a-fA-F:]{17})", r.stdout, re.M)


class Link:
    """Raw IPv6 frames on one interface."""

    def __init__(self, iface):
        base = "/sys/class/net/" + iface
        if not os.path.isdir(base):
            raise ScanError(f"No interface named {iface}.")
        if _read(base + "/type").strip() != "1":
            raise ScanError(f"{iface} is not an Ethernet or Wi-Fi interface, so there is no NDP to scan.")
        self.iface, self.mac = iface, _read(base + "/address").strip().lower()
        self.addresses = local_addresses(iface)
        try:
            self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_IPV6))
        except PermissionError:
            raise ScanError("NDP scan needs root or CAP_NET_RAW.") from None
        try:
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            self.s.bind((iface, ETH_IPV6))
            self.s.setblocking(False)
        except OSError as e:
            self.s.close()
            raise ScanError(f"{iface}: {e.strerror}") from None

    def send(self, data):
        try:
            self.s.send(data)
        except OSError as e:                         # queue full: the next round repeats it
            if e.errno not in (errno.EAGAIN, errno.ENOBUFS):
                raise ScanError(f"{self.iface}: {e.strerror}") from None

    def recv(self, wait):
        """Next frame, or None after `wait` seconds. Only frames the kernel counts
        as ours: not what we sent, and not the other VLANs of a trunk. Their tag
        is gone by now, but the kernel marks them PACKET_OTHERHOST."""
        end = time.monotonic() + wait
        while True:
            left = end - time.monotonic()
            if not select.select([self.s], [], [], max(0, left))[0]:
                return None
            try:
                data, addr = self.s.recvfrom(2048)
            except BlockingIOError:
                continue
            except OSError as e:
                raise ScanError(f"{self.iface}: {e.strerror}") from None
            if addr[2] <= 2:                         # to us, broadcast, multicast
                return data
            if left <= 0:
                return None

    def close(self):
        self.s.close()


# --- scan --------------------------------------------------------------------

def eui64(net, mac):
    m = mac_bytes(mac)
    iid = bytes([m[0] ^ 2]) + m[1:3] + b"\xff\xfe" + m[3:]
    return str(net.network_address + int.from_bytes(iid, "big"))


def scope(ip):
    a = ipaddress.IPv6Address(ip)
    return "link-local" if a.is_link_local else "unique-local" if a in ULA else "global"


class Scan:
    def __init__(self, link, seeds=()):
        self.link = link
        self.lla = next((a for a, _ in link.addresses if ipaddress.IPv6Address(a).is_link_local), None)
        if not self.lla:
            raise ScanError(f"{link.iface} has no IPv6 link-local address. IPv6 is off there, or the link is down.")
        self.own = {a for a, _ in link.addresses}
        self.token = os.urandom(12)
        self.nets = [LINK_LOCAL]
        self.skipped_prefixes = 0
        for a, plen in link.addresses:
            self.add_net(a, plen)
        # (IPv4 or None, MAC) pairs from the kernel and from an earlier ARP scan
        self.v4 = list(dict.fromkeys(list(ipv4_neighbours(link.iface)) + [(i, m.lower()) for i, m in seeds]))
        self.canaries = {}        # net -> two random addresses, to spot proxy ND
        self.override = {}        # (ip, mac) -> override flag of its NA
        self.maybe = [ip for ip, _ in ipv6_neighbours(link.iface)]
        self.macs = {m for _, m in self.v4}
        self.found = {}           # (ip, mac) -> how
        self.heard = set()        # answered step 1
        self.routers = {}         # mac -> RA lifetime, or None when only NA said so
        self.tried = set()
        self.truncated = False
        self.sent = 0
        self.t0 = time.monotonic()

    def add_net(self, addr, plen):
        if not 1 <= plen <= 127:
            return
        net = ipaddress.IPv6Network((addr, plen), strict=False)
        n = net.network_address
        if n.is_link_local or n.is_multicast or n.is_unspecified or n.is_loopback or net in self.nets:
            return
        if len(self.nets) > MAX_PREFIXES:
            self.skipped_prefixes += 1
            return
        self.nets.append(net)

    def late(self):
        return time.monotonic() - self.t0 > MAX_SECONDS

    def listen(self, wait):
        end = time.monotonic() + wait
        while True:
            raw = self.link.recv(max(0, end - time.monotonic()))
            if raw is None:
                return
            ev = parse(raw, self.token)
            if ev:
                self.handle(ev)
            if time.monotonic() >= end:
                return

    def handle(self, ev):
        mac, kind = ev["mac"], ev["kind"]
        if mac == self.link.mac:
            return
        if kind == "na":
            ip = ev["target"]
            if ip not in self.tried:                 # nobody asked: not proof of anything
                return
            if ev["router"]:
                self.routers.setdefault(mac, None)
            if ip not in self.own:
                self.override[(ip, mac)] = ev["override"]
        else:
            ip = ev["src"]
            if kind == "ra":
                self.routers[mac] = ev["lifetime"]
                for p in ev["prefixes"]:
                    self.add_net(*p)
        if ip in self.own:
            return
        self.macs.add(mac)
        if kind != "na":
            self.heard.add((ip, mac))
        if self.found.get((ip, mac)) != "na":
            self.found[(ip, mac)] = kind

    def discover(self):
        """Ask from the link-local address and from one address per prefix: a
        host picks the address it answers from to match the one that asked."""
        srcs, nets = [self.lla], []
        for a, plen in self.link.addresses:
            net = ipaddress.IPv6Network((a, plen), strict=False)
            if net in self.nets and net not in nets:
                nets.append(net)
                srcs.append(a)
        srcs = list(dict.fromkeys(srcs))
        for _ in range(ROUNDS):
            self.tx(build_rs(self.link.mac, self.lla))
            for src in srcs:
                self.tx(build_echo(self.link.mac, src, self.token))
                self.tx(build_echo(self.link.mac, src, self.token, unknown_option=True))
            self.listen(DISCOVER_WAIT)

    def tx(self, data):
        self.link.send(data)
        self.sent += 1

    def targets(self):
        """Addresses worth asking for that were not asked yet, best first."""
        out = [ip for ip, _ in self.found] + self.maybe
        iids = {int(ipaddress.IPv6Address(ip)) & (1 << 64) - 1 for ip, _ in self.found}
        guess = []
        for net in self.nets:
            base = net.network_address
            if net.prefixlen >= SWEEP_PLEN:
                # the first address of a prefix is every router's anycast address
                out += [str(a) for a in net][net.prefixlen < 127:]
                continue
            if net.prefixlen <= 64:
                net64 = ipaddress.IPv6Network((base, 64))
                out += [eui64(net64, m) for m in sorted(self.macs)]
                out += [str(base + i) for i in sorted(iids)]
                for v4, _ in self.v4:
                    if v4:
                        out += [str(base + int(ipaddress.IPv4Address(v4))),        # ::192.0.2.110
                                str(base + int(v4.rsplit(".", 1)[1], 16))]         # ::110
            if net not in self.canaries:
                size = min(net.num_addresses, 1 << 28) - 1
                self.canaries[net] = [str(base + LOW + 1 + int.from_bytes(os.urandom(4), "big") % (size - LOW - 1))
                                      for _ in range(2)]
            guess += self.canaries[net] + [str(base + i) for i in range(1, LOW + 1)]
        good = []
        for ip in dict.fromkeys(str(ipaddress.IPv6Address(i)) for i in out + guess):
            if ip in self.tried or ip in self.own:
                continue
            if len(self.tried) + len(good) >= MAX_TARGETS:
                self.truncated = True
                break
            good.append(ip)
        return good

    def solicit(self, ips):
        self.tried.update(ips)
        for _ in range(ROUNDS):
            answered = {ip for (ip, _), how in self.found.items() if how == "na"}
            for ip in ips:
                if ip in answered:
                    continue
                if self.late():
                    self.truncated = True
                    return
                self.tx(build_ns(self.link.mac, self.lla, ip))
                self.listen(PACE)
            self.listen(NS_WAIT)

    def run(self):
        self.discover()
        for _ in range(MAX_PASSES):
            ips = self.targets()
            if not ips or self.late():
                break
            self.solicit(ips)
        return self.result()

    def result(self):
        na = {k for k, how in self.found.items() if how == "na"}
        # A device doing proxy ND answers for every address. Two random addresses
        # tried in each prefix expose it: what only it answered for means nothing,
        # except where it sets the override flag for its own addresses alone.
        proxies = {}
        for net, pair in self.canaries.items():
            for mac in {m for i, m in na if i == pair[0]} & {m for i, m in na if i == pair[1]}:
                proxies.setdefault(mac, {})[net] = self.override[(pair[0], mac)]

        def proxied(ip, mac):
            for net, flag in proxies.get(mac, {}).items():
                if ipaddress.IPv6Address(ip) in net:
                    return (ip, mac) not in self.heard and self.override[(ip, mac)] <= flag
            return False

        keep = [(ip, mac) for ip, mac in na if not proxied(ip, mac)]
        # Heard but never confirmed. A gateway group answers pings from its real
        # MAC and solicitations with the virtual one: the solicitation decides.
        done = {ip for ip, _ in keep}
        keep += [k for k in self.found if k not in na and k[0] not in done]
        times = {}
        for ip, _ in keep:
            times[ip] = times.get(ip, 0) + 1
        rows = [{"ip": ip, "mac": mac, "scope": scope(ip), "confirmed": (ip, mac) in na,
                 "router": mac in self.routers, "duplicate": times[ip] > 1} for ip, mac in keep]
        order = {}
        for r in sorted(rows, key=lambda r: int(ipaddress.IPv6Address(r["ip"]))):
            order.setdefault(r["mac"], len(order))
        rows.sort(key=lambda r: (not r["router"], order[r["mac"]], r["scope"] != "link-local",
                                 int(ipaddress.IPv6Address(r["ip"]))))
        notes = []
        for mac, nets in proxies.items():
            notes.append(f"{mac} answers for any address in {', '.join(map(str, nets))} (proxy ND). "
                         "Addresses only it answered for are left out.")
        if any(r["duplicate"] for r in rows):
            notes.append("Two devices answer for the same address: a duplicate, a shared (anycast) address, "
                         "or NDP spoofing. Check with NDP Watch.")
        if self.skipped_prefixes:
            notes.append(f"Only the first {MAX_PREFIXES} prefixes were scanned.")
        if self.truncated:
            notes.append("The scan reached its limit before every likely address was tried.")
        return {"hosts": rows, "count": len({r["mac"] for r in rows}), "addresses": len(rows),
                "interface": self.link.iface, "source": self.lla,
                "prefixes": [str(n) for n in self.nets[1:]], "notes": notes,
                "sent": self.sent, "seconds": round(time.monotonic() - self.t0, 1)}


def scan(iface, seeds=()):
    """Scan one interface. `seeds` is [(ipv4, mac)] already known on it."""
    if not isinstance(iface, str) or not _IFACE.match(iface) or iface in (".", ".."):
        raise ScanError("Invalid interface.")
    link = Link(iface)
    try:
        return Scan(link, seeds).run()
    finally:
        link.close()


def render_text(r):
    out = [f"{r['count']} host(s), {r['addresses']} address(es) on {r['interface']}"
           + (f"  prefixes: {', '.join(r['prefixes'])}" if r["prefixes"] else "")]
    for h in r["hosts"]:
        tags = [h["scope"]] + ["router"] * h["router"] + ["DUPLICATE"] * h["duplicate"]
        out.append(f"{h['ip']:<40}{h['mac']}  {', '.join(tags)}")
    return "\n".join(out + r["notes"])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ndp_scan", description="List live IPv6 hosts on the local segment.")
    ap.add_argument("interface")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    a = ap.parse_args(argv)
    try:
        r = scan(a.interface)
    except ScanError as e:
        print(json.dumps({"error": str(e)}) if a.json else str(e), file=sys.stdout if a.json else sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    print(json.dumps(r) if a.json else render_text(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
