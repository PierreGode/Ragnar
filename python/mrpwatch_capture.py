#!/usr/bin/env python3
"""
mrpwatch capture path - live AF_PACKET sniffer, pcap reader, CLI.

PASSIVE ONLY. The socket is opened read-only and nothing is ever sent on it.
There is no send() call anywhere in this file and none may be added. The BPF
program attached below is a filter, not a probe.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mrpwatch import Config, MrpWatch, __version__  # noqa: E402

ETH_P_ALL = 0x0003
SO_ATTACH_FILTER = 26

# Capture filter, as documented in the README. Both MRP EtherTypes plus the
# whole GARP application block bound by destination MAC, since GARP has no
# EtherType to filter on.
BPF_FILTER_TEXT = (
    "ether proto 0x88f5 or ether proto 0x88f6 or ether proto 0x22ea or "
    "(ether[0:4] = 0x0180c200 and ether[4:2] >= 0x0020 and ether[4:2] <= 0x002f)"
)

# The same filter as cBPF, assembled by hand so the capture path does not
# depend on libpcap being installed on the sensor.
#   (000) ldh  [12]                     ; EtherType / length field
#   (001) jeq  #0x88f5      jt 9  jf 2  ; MVRP
#   (002) jeq  #0x88f6      jt 9  jf 3  ; MMRP
#   (003) jeq  #0x22ea      jt 9  jf 4  ; MSRP
#   (004) ld   [0]                      ; destination MAC, first 4 bytes
#   (005) jeq  #0x0180c200  jt 6  jf 10
#   (006) ldh  [4]                      ; destination MAC, last 2 bytes
#   (007) jge  #0x0020      jt 8  jf 10 ; GARP application block :20-:2f
#   (008) jgt  #0x002f      jt 10 jf 9
#   (009) ret  #262144                  ; accept
#   (010) ret  #0                       ; reject
#
# MSRP is admitted by EtherType ONLY. Its destination MAC is the nearest-bridge
# address 01:80:C2:00:00:0E, shared with LLDP and PTP peer-delay, so a MAC-based
# admit would pull in both. :0E also sits OUTSIDE the GARP block above, so the
# GARP arm cannot reach it either -- the two arms stay disjoint by construction.
BPF_PROGRAM = [
    (0x28, 0, 0, 0x0000000C),
    (0x15, 7, 0, 0x000088F5),
    (0x15, 6, 0, 0x000088F6),
    (0x15, 5, 0, 0x000022EA),
    (0x20, 0, 0, 0x00000000),
    (0x15, 0, 4, 0x0180C200),
    (0x28, 0, 0, 0x00000004),
    (0x35, 0, 2, 0x00000020),
    (0x25, 1, 0, 0x0000002F),
    (0x06, 0, 0, 0x00040000),
    (0x06, 0, 0, 0x00000000),
]


_BPF_KEEPALIVE: dict = {}


def _attach_filter(sock) -> None:
    """Attach the cBPF program above as a kernel-side socket filter.

    struct sock_fprog is { unsigned short len; struct sock_filter *filter; },
    so on LP64 the pointer is 8-byte aligned after 6 bytes of padding. The
    instruction buffer must outlive the setsockopt call, hence the ctypes
    buffer kept on the socket rather than a temporary bytes object.
    """
    import ctypes

    blob = b"".join(struct.pack("HBBI", *i) for i in BPF_PROGRAM)
    buf = ctypes.create_string_buffer(blob, len(blob))
    fprog = struct.pack("H6xP", len(BPF_PROGRAM), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    # socket objects have no __dict__, so the buffer is parked in a module-level
    # table keyed by fd. Without this the buffer is freed and the kernel reads
    # from a dangling pointer.
    _BPF_KEEPALIVE[sock.fileno()] = buf


def open_capture(iface: str, filtered: bool = True):
    """Open a read-only AF_PACKET socket bound to iface.

    The socket is never written to. If the kernel filter cannot be attached
    the caller still gets a working socket - classify() rejects non-MRP frames
    anyway, so the filter is an efficiency measure, not a correctness one.
    """
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    if filtered:
        try:
            _attach_filter(sock)
        except OSError:
            pass
    sock.bind((iface, 0))
    return sock


def run_live(iface: str, cfg: Config, duration: float | None = None,
             emit=print, filtered: bool = True) -> list:
    """Capture from iface and emit findings until duration elapses."""
    watch = MrpWatch(cfg)
    sock = open_capture(iface, filtered)
    sock.settimeout(0.5)
    found = []
    start = time.time()
    stop = {"flag": False}

    def _halt(_sig, _frm):
        stop["flag"] = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _halt)
        except ValueError:
            pass  # not on the main thread, e.g. under the lab harness

    try:
        while not stop["flag"]:
            if duration is not None and time.time() - start >= duration:
                break
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            for f in watch.feed(frame, time.time()):
                found.append(f)
                emit(f)
    finally:
        _BPF_KEEPALIVE.pop(sock.fileno(), None)
        sock.close()
    return found


def run_pcap(path: str, cfg: Config, emit=print) -> list:
    """Replay a pcap file. Supports classic pcap, both endiannesses."""
    watch = MrpWatch(cfg)
    found = []
    with open(path, "rb") as fh:
        magic = fh.read(4)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian, nano = "<", magic[0] == 0x4D
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian, nano = ">", magic[3] == 0x4D
        else:
            raise ValueError(f"not a classic pcap file: magic {magic.hex()}")
        hdr = fh.read(20)
        linktype = struct.unpack(endian + "I", hdr[16:20])[0]
        if linktype != 1:
            raise ValueError(f"linktype {linktype} is not Ethernet (1)")
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                break
            ts_s, ts_f, caplen, _ = struct.unpack(endian + "IIII", rec)
            data = fh.read(caplen)
            if len(data) < caplen:
                break
            ts = ts_s + ts_f / (1e9 if nano else 1e6)
            for f in watch.feed(data, ts):
                found.append(f)
                emit(f)
    return found


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="mrpwatch",
        description="Passive MVRP/MMRP/GVRP/GMRP detector (Ragnar). "
                    "Never transmits.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("-i", "--iface", help="interface to capture from")
    src.add_argument("-r", "--pcap", help="pcap file to replay")
    p.add_argument("-d", "--duration", type=float,
                   help="stop after N seconds (live capture only)")
    p.add_argument("--json", action="store_true", help="emit findings as JSON lines")
    p.add_argument("--known-vlans", help="comma-separated operator VLAN baseline")
    p.add_argument("--leaveall-threshold", type=int, default=5)
    p.add_argument("--leaveall-window", type=float, default=10.0)
    p.add_argument("--newattr-threshold", type=int, default=20)
    p.add_argument("--newattr-window", type=float, default=10.0)
    p.add_argument("--strict", action="store_true", help="strict structural checks")
    p.add_argument("--no-filter", action="store_true",
                   help="do not attach the kernel BPF filter")
    p.add_argument("--print-filter", action="store_true",
                   help="print the capture filter and exit")
    p.add_argument("-V", "--version", action="version",
                   version=f"mrpwatch {__version__}")
    a = p.parse_args(argv)

    if a.print_filter:
        print(BPF_FILTER_TEXT)
        return 0
    if not a.iface and not a.pcap:
        p.error("one of the arguments -i/--iface -r/--pcap is required")

    known = None
    if a.known_vlans:
        known = {int(v) for v in a.known_vlans.split(",") if v.strip()}

    cfg = Config(
        leaveall_threshold=a.leaveall_threshold,
        leaveall_window_s=a.leaveall_window,
        newattr_threshold=a.newattr_threshold,
        newattr_window_s=a.newattr_window,
        known_vlans=known,
        strict_structural=a.strict,
    )

    def emit(f):
        if a.json:
            print(json.dumps({
                "code": f.code, "severity": f.severity, "title": f.title,
                "src": f.src, "proto": f.proto, "detail": f.detail}), flush=True)
        else:
            print(f, flush=True)

    # Writing to a closed pipe (e.g. `| head`) is a normal way to stop.
    try:
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    except (AttributeError, ValueError):
        pass

    try:
        if a.pcap:
            run_pcap(a.pcap, cfg, emit)
        else:
            run_live(a.iface, cfg, a.duration, emit, filtered=not a.no_filter)
    except PermissionError:
        print("mrpwatch: need CAP_NET_RAW to capture", file=sys.stderr)
        return 1
    except (OSError, ValueError) as e:
        print(f"mrpwatch: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
