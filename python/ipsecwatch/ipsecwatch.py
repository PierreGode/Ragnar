"""
ipsecwatch.py — Ragnar module entry point.

Passive IKE security-posture detector. Dual-stack by construction:
the same detector path runs whether the IKE rode in on IPv4 or IPv6 UDP —
address family is a report label, never a branch in detection.

Modes:
  --iface eth0            live capture (needs libpcap / root)
  --pcap file.pcap        offline replay
  --self-test             run the built-in Tier-1 suite

Dual-stack BPF (single filter, both families):
  (udp port 500 or udp port 4500) and (ip or ip6)

The IPv4/IPv6 + UDP decode here is deliberately hand-rolled and minimal so the
module has no hard scapy dependency for live use; if scapy is present it's used
for pcap parsing convenience, else a raw-socket path is available.
"""

import argparse
import datetime
import json
import signal
import socket
import struct
import sys
import tempfile
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ike_parser import parse_ike
from ike_detectors import IPSecWatch
from ike_constants import IKE_PORT, IKE_NATT_PORT

# Informational only: run_live uses an AF_PACKET socket with no kernel filter
# attached, so the decoder does the selecting. This is the tcpdump expression
# that selects the same traffic, and it is what the in-app scan actually passes
# to tcpdump — kept in step with decode_ethernet's VLAN walk and the IPv6
# extension-header types _decode_ipv6 knows how to step over.
_IKE_BPF = ('(udp port 500 or udp port 4500 or (ip6 and '
            '(ip6[6] = 0 or ip6[6] = 43 or ip6[6] = 44 or ip6[6] = 60)))')
DUAL_STACK_BPF = '%s or (vlan and (%s or (vlan and %s)))' % (
    _IKE_BPF, _IKE_BPF, _IKE_BPF)

ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
# VLAN tag protocol identifiers: 802.1Q C-tag, 802.1ad S-tag (QinQ), and the
# pre-standard 0x9100 S-tag still emitted by some older carrier gear.
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)


# ─────────────────────────────────────────────────────────────────────────────
# Minimal L2/L3/L4 decode to reach the UDP payload, both families
# ─────────────────────────────────────────────────────────────────────────────
def _decode_ipv4(data):
    if len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    proto = data[9]
    if proto != 17:  # UDP
        return None
    src = socket.inet_ntop(socket.AF_INET, data[12:16])
    dst = socket.inet_ntop(socket.AF_INET, data[16:20])
    return _decode_udp(data[ihl:], src, dst, "IPv4")


def _decode_ipv6(data):
    if len(data) < 40:
        return None
    next_hdr = data[6]
    src = socket.inet_ntop(socket.AF_INET6, data[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
    offset = 40
    # Walk extension headers to reach UDP (this is the exact blind spot that bit
    # juniperwatch/tlswatch: a naive parser assumes next_hdr==17 right after the
    # base header and misses IKE behind a Hop-by-Hop/Routing/Dest-Options EH).
    EXT_HDRS = {0, 43, 44, 60}  # HBH, Routing, Fragment, Dest-Opts
    guard = 0
    while next_hdr in EXT_HDRS and offset + 2 <= len(data):
        guard += 1
        if guard > 8:
            return None
        if next_hdr == 44:  # Fragment header is fixed 8 bytes
            ext_len = 8
        else:
            ext_len = (data[offset + 1] + 1) * 8
        next_hdr = data[offset]
        offset += ext_len
    if next_hdr != 17:
        return None
    return _decode_udp(data[offset:], src, dst, "IPv6")


def _decode_udp(data, src, dst, family):
    if len(data) < 8:
        return None
    sport, dport, ulen, _ = struct.unpack("!HHHH", data[:8])
    if sport not in (IKE_PORT, IKE_NATT_PORT) and dport not in (IKE_PORT, IKE_NATT_PORT):
        return None
    payload = data[8:]
    return (payload, src, dst, sport, dport, family)


def decode_ethernet(frame):
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14

    # Step over up to two VLAN tags (802.1Q, 802.1ad/QinQ and the legacy
    # 0x9100 S-tag). Each tag is 4 bytes: 2 of TCI following the TPID we just
    # read, then the next ethertype. Without this the decoder drops every
    # tagged frame, and on a trunk port that is most of the IKE traffic.
    # Two is the cap: a third tag is left undecoded rather than looped on.
    tags = 0
    while ethertype in VLAN_TPIDS and tags < 2:
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
        offset += 4
        tags += 1

    body = frame[offset:]
    if ethertype == ETH_P_IP:
        return _decode_ipv4(body)
    elif ethertype == ETH_P_IPV6:
        return _decode_ipv6(body)
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Runner
# ─────────────────────────────────────────────────────────────────────────────
class IPSecWatchRunner:
    def __init__(self, watch: IPSecWatch, emit=print):
        self.watch = watch
        self.emit = emit
        self.stats = {"packets": 0, "ike_msgs": 0, "findings": 0}

    def feed_udp_payload(self, payload, src, dst, sport, dport, family):
        self.stats["packets"] += 1
        msg = parse_ike(payload, src=src, dst=dst, sport=sport, dport=dport, family=family)
        if msg is None:
            return
        self.stats["ike_msgs"] += 1
        for f in self.watch.analyze(msg):
            self.stats["findings"] += 1
            self.emit(f.to_json())

    def feed_frame(self, frame):
        decoded = decode_ethernet(frame)
        if decoded:
            self.feed_udp_payload(*decoded)


def run_pcap(path, watch, collect=None):
    emit = print
    if collect is not None:
        def emit(line):          # noqa: E306
            collect.append(line)
            print(line)
    runner = IPSecWatchRunner(watch, emit=emit)
    try:
        from scapy.all import PcapReader, Ether  # noqa
        with PcapReader(path) as pr:
            for pkt in pr:
                runner.feed_frame(bytes(pkt))
    except ImportError:
        # Fallback: minimal pcap file reader (classic little/big-endian global hdr)
        _read_pcap_raw(path, runner)
    return runner.stats


def _read_pcap_raw(path, runner):
    with open(path, "rb") as fh:
        gh = fh.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        else:
            endian = ">"
        while True:
            ph = fh.read(16)
            if len(ph) < 16:
                break
            _, _, incl, _ = struct.unpack(endian + "IIII", ph)
            data = fh.read(incl)
            if len(data) < incl:
                break
            runner.feed_frame(data)


def run_live(iface, watch, collect=None):
    """Capture until stopped. If `collect` is a list, findings are appended to it
    as well as printed, so a caller can write a report when the run ends."""
    emit = print
    if collect is not None:
        def emit(line):          # noqa: E306  (keep the two forms adjacent)
            collect.append(line)
            print(line)
    runner = IPSecWatchRunner(watch, emit=emit)
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        s.bind((iface, 0))
    except PermissionError:
        print("ipsecwatch: need root/CAP_NET_RAW for live capture", file=sys.stderr)
        return runner.stats
    except AttributeError:
        print("ipsecwatch: AF_PACKET unavailable on this platform", file=sys.stderr)
        return runner.stats
    print(f"ipsecwatch: capturing on {iface} (BPF equivalent: {DUAL_STACK_BPF})",
          file=sys.stderr)
    try:
        while True:
            frame = s.recv(65535)
            runner.feed_frame(frame)
    except (KeyboardInterrupt, _Stopped):
        print(json.dumps(runner.stats), file=sys.stderr)
    return runner.stats


class _Stopped(Exception):
    """Raised from the SIGTERM handler so the capture loop unwinds normally and
    the report still gets written. systemd stops a unit with SIGTERM, not
    SIGINT, so without this a daemonised run would never write its report."""


def _install_sigterm():
    def handler(_signum, _frame):
        raise _Stopped()
    try:
        signal.signal(signal.SIGTERM, handler)
    except (ValueError, OSError):
        pass          # not on the main thread; the caller still handles SIGINT


def write_report(path, findings, stats, iface):
    """Write the JSON report the systemd unit points at. Written via a temporary
    file in the same directory and renamed, so a reader never sees a half-written
    report if the service is stopped mid-write."""
    report = {
        "module": "ipsecwatch",
        "interface": iface,
        "generated": datetime.datetime.now(datetime.timezone.utc)
                             .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finding_count": len(findings),
        "findings": [json.loads(f) for f in findings],
        "ike_msgs": stats.get("ike_msgs", 0),
        "packet_count": stats.get("packets", 0),
    }
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def self_test(verbose=True):
    """Self-contained detector check: no capture, no root, no external test files.

    Deliberately does NOT discover a tests/ directory. An earlier version did,
    with a path that only resolved in the standalone layout, so once the module
    was vendored under python/ipsecwatch/ the flag raised ImportError every
    time. A systemd ExecStartPre gate that always fails is worse than no gate,
    so the scenarios live here and travel with the module.
    """
    import ike_forge as F
    from ike_detectors import IPSecWatch as _W

    ispi = bytes.fromhex("1111111111111111")
    rspi = bytes.fromhex("2222222222222222")

    def v1(enc, hsh, auth, dh, exch=2, family="IPv4"):
        a = (F.v1_attr_tv(1, enc) + F.v1_attr_tv(2, hsh)
             + F.v1_attr_tv(3, auth) + F.v1_attr_tv(4, dh))
        tf = F.v1_transform(1, 1, a, True)
        sa = F.v1_sa_payload([F.v1_proposal(1, 1, [tf], True)], 0)
        pkt = F.build_ikev1(ispi, rspi, exch, 1, sa)
        msg = parse_ike(pkt, src="10.0.0.9", dst="10.0.0.1",
                        sport=500, dport=500, family=family)
        return {json.loads(f.to_json())["code"] for f in _W().analyze(msg)} if msg else set()

    def v2(dh_ids, encr=(12,), prf=(5,), family="IPv4"):
        tfs = []
        ent = [(1, e) for e in encr] + [(2, p) for p in prf] + [(4, d) for d in dh_ids]
        for i, (tt, tid) in enumerate(ent):
            tfs.append(F.v2_transform(tt, tid, i == len(ent) - 1))
        sa = F.v2_sa_payload([F.v2_proposal(1, 1, tfs, True)], 0)
        pkt = F.build_ikev2(ispi, rspi, 34, 33, sa, flags=0x08)
        msg = parse_ike(pkt, src="10.0.0.9", dst="10.0.0.1",
                        sport=500, dport=500, family=family)
        return {json.loads(f.to_json())["code"] for f in _W().analyze(msg)} if msg else set()

    checks = []

    def want(name, codes, code, present=True):
        ok = (code in codes) if present else (code not in codes)
        checks.append((name, ok, sorted(codes)))

    # Ciphers and legacy.
    c = v1(5, 4, 1, 14)
    want("sweet32-3des", c, "SWEET32-VULNERABLE-CIPHER-PROPOSAL")
    want("legacy-3des", c, "LEGACY-CIPHER-PROPOSAL")
    # DH: the D(HE)at pair, and the RFC 5114 group set.
    c = v1(7, 4, 1, 2)
    want("dheater-weak-dh", c, "DHEATER-WEAK-DH-GROUP-OFFERED")
    want("weak-dh-group", c, "WEAK-DH-GROUP-OFFERED")
    for g in (22, 23, 24):
        want("rfc5114-group-%d" % g, v1(7, 4, 1, g), "WEAK-DH-GROUP-OFFERED")
    # Hash / auth and Aggressive Mode.
    want("weak-hash-psk", v1(7, 1, 1, 14), "WEAK-HASH-PSK-AUTHENTICATION")
    want("aggressive-mode", v1(7, 4, 1, 14, exch=4), "IKEV1-AGGRESSIVE-MODE-DETECTED")
    # Dual stack: the same proposal over IPv6 reads identically.
    want("dualstack-ipv6", v1(5, 4, 1, 2, family="IPv6"),
         "SWEET32-VULNERABLE-CIPHER-PROPOSAL")
    want("dualstack-v2-ipv6", v2((23,), family="IPv6"), "WEAK-DH-GROUP-OFFERED")
    # Clean cases stay silent.
    strong = v1(7, 4, 1, 14)
    want("strong-no-sweet32", strong, "SWEET32-VULNERABLE-CIPHER-PROPOSAL", present=False)
    want("strong-no-weak-dh", strong, "WEAK-DH-GROUP-OFFERED", present=False)
    want("ecp256-silent", v2((19,)), "WEAK-DH-GROUP-OFFERED", present=False)
    # 24 must no longer count as strong, so it cannot satisfy the downgrade rule.
    want("group24-not-strong", v2((24,)), "DHEATER-DOWNGRADE-DETECTED", present=False)

    passed = sum(1 for _, ok, _ in checks if ok)
    if verbose:
        for name, ok, codes in checks:
            if not ok:
                print("  FAIL %-22s got=%s" % (name, ",".join(codes) or "(none)"))
        print("ipsecwatch self-test: %d/%d" % (passed, len(checks)))
    return passed == len(checks)


def build_watch(args):
    return IPSecWatch(
        enable_dheater_correlation=not args.no_dheater_correlation,
        enable_aggressive_hash_extraction=not args.no_aggressive_extraction,
        enable_ml_kem_detection=args.enable_ml_kem,
        ml_kem_downgrade_prevention_notify=args.ml_kem_dp_notify_code,
    )


def main(argv=None):
    p = argparse.ArgumentParser(description="ipsecwatch — passive IKE security-posture detector")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="live capture interface")
    src.add_argument("--pcap", help="offline pcap to replay")
    src.add_argument("--self-test", action="store_true", help="run built-in Tier-1 suite")
    p.add_argument("--no-dheater-correlation", action="store_true",
                   help="disable E1 stateful downgrade correlation")
    p.add_argument("--no-aggressive-extraction", action="store_true",
                   help="disable E2 aggressive-mode PSK hash extraction")
    p.add_argument("--enable-ml-kem", action="store_true",
                   help="request E3 ML-KEM downgrade detection. Inert until BOTH "
                        "IANA registrations are confirmed: ML-KEM KE transform IDs "
                        "(set ML_KEM_KE_IDS_CONFIRMED + real ids in ike_constants) "
                        "AND --ml-kem-dp-notify-code below.")
    p.add_argument("--ml-kem-dp-notify-code", type=int, default=None,
                   help="IKEv2 downgrade-prevention Notify status-type code point "
                        "(registry B: draft-ietf-ipsecme-ikev2-downgrade-prevention). "
                        "Its presence in an SA_INIT marks a PQ offer as protected.")
    p.add_argument("--json", metavar="PATH",
                   help="write a JSON report to PATH when the run ends (on SIGTERM, "
                        "Ctrl-C, or end of pcap). This is what the systemd unit reads.")
    args = p.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1

    watch = build_watch(args)
    # Surface the E3 gate decision so a requested-but-gated run isn't silent.
    if args.enable_ml_kem:
        print(f"ipsecwatch: {watch.e3_status()}", file=sys.stderr)
    findings = [] if args.json else None
    if args.pcap:
        stats = run_pcap(args.pcap, watch, collect=findings)
        iface = None
    else:
        iface = args.iface
        _install_sigterm()
        stats = run_live(args.iface, watch, collect=findings)
    if args.json:
        try:
            write_report(args.json, findings, stats, iface)
        except OSError as e:
            print("ipsecwatch: could not write %s: %s" % (args.json, e),
                  file=sys.stderr)
            return 1
    print(json.dumps({"stats": stats}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    # The exit status has to reach the caller: the systemd unit gates ExecStart
    # on ExecStartPre=... --self-test, and a bare main() would always exit 0.
    sys.exit(main() or 0)
