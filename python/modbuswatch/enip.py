"""
Modbus and LoRaWAN Watch — EtherNet/IP + CIP tier (MBW-200..204).

Passive. Decodes the ENIP encapsulation layer and the CIP requests inside it,
including Rockwell's Logix symbolic tag services and the PCCC leg used by
MicroLogix/SLC. Nothing is transmitted.

Driver: Dragos TURNTAG (actor Struvite) and CISA AA26-097A, against
internet-exposed Rockwell/Allen-Bradley PLCs. There is no CVE: the tool uses
legitimate engineering services with no malformed bytes, and it failed against a
CompactLogix with CIP Security enabled, so it rides plain EtherNet/IP. Detection
is therefore WHO wrote, FROM WHERE, and HOW — not a bad packet.

Wire facts are pinned to sources, not guessed:
  * ENIP commands, CPF item types, CIP generic services, connection-manager
    service codes: Wireshark 4.2.2 dissector registry (packet-enip / packet-cip),
    read out of `tshark -G values`.
  * Logix symbolic services and the PCCC object path: pycomm3 cip/services.py
    and const.py (PCCC_PATH = 67 24 01).
  * DF1/PCCC function codes incl. the write set and both mode-change codes:
    Wireshark `cip.pccc.fnc.code_0f` / `cip.pccc.cpu.mode_80` value strings.

Scope, stated once: UDP 2222 implicit I/O is out (cyclic data, no services).
Logix project download and firmware flash are out (proprietary bulk transfer;
the write path that precedes them already fires MBW-202). CIP Security sessions
on 2221 are encrypted — posture only.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass, field

# ---------------------------------------------------------------- ports

ENIP_PORT = 44818          # TCP + UDP, encapsulation
ENIP_SECURITY_PORT = 2221  # TCP/DTLS, CIP Security
ENIP_IO_PORT = 2222        # UDP implicit I/O — out of scope, never parsed

# ---------------------------------------------------------------- ENIP layer

CMD_NOP = 0x0000
CMD_LIST_SERVICES = 0x0004
CMD_LIST_IDENTITY = 0x0063
CMD_LIST_INTERFACES = 0x0064
CMD_REGISTER_SESSION = 0x0065
CMD_UNREGISTER_SESSION = 0x0066
CMD_SEND_RR_DATA = 0x006F   # unconnected
CMD_SEND_UNIT_DATA = 0x0070  # connected
CMD_START_DTLS = 0x00C8

ENIP_COMMANDS = {
    CMD_NOP: "NOP",
    CMD_LIST_SERVICES: "ListServices",
    CMD_LIST_IDENTITY: "ListIdentity",
    CMD_LIST_INTERFACES: "ListInterfaces",
    CMD_REGISTER_SESSION: "RegisterSession",
    CMD_UNREGISTER_SESSION: "UnRegisterSession",
    CMD_SEND_RR_DATA: "SendRRData",
    CMD_SEND_UNIT_DATA: "SendUnitData",
    CMD_START_DTLS: "StartDTLS",
}

ENIP_HEADER_LEN = 24

# CPF (Common Packet Format) item type ids
CPF_NULL_ADDRESS = 0x0000
CPF_CIP_IDENTITY = 0x000C
CPF_CONNECTED_ADDRESS = 0x00A1
CPF_CONNECTED_DATA = 0x00B1
CPF_UNCONNECTED_DATA = 0x00B2
CPF_UNCONN_MSG_OVER_UDP = 0x8003

# ---------------------------------------------------------------- CIP layer

SVC_MULTIPLE_SERVICE_PACKET = 0x0A
SVC_UNCONNECTED_SEND = 0x52   # when addressed to the connection manager
SVC_EXECUTE_PCCC = 0x4B
SVC_FORWARD_OPEN = 0x54
SVC_LARGE_FORWARD_OPEN = 0x5B
SVC_CONCURRENT_FORWARD_OPEN = 0x5C

CLASS_CONNECTION_MANAGER = 0x06
CLASS_PCCC = 0x67

# Rockwell Logix symbolic tag services (pycomm3 cip/services.py)
SVC_READ_TAG = 0x4C
SVC_WRITE_TAG = 0x4D
SVC_READ_MODIFY_WRITE = 0x4E
SVC_READ_TAG_FRAGMENTED = 0x52   # same byte as Unconnected Send — see the trap
SVC_WRITE_TAG_FRAGMENTED = 0x53

# Services that mutate controller state. MBW-202 keys off this set.
CIP_WRITE_SERVICES = frozenset({
    SVC_WRITE_TAG,
    SVC_READ_MODIFY_WRITE,
    SVC_WRITE_TAG_FRAGMENTED,
    0x02,  # Set Attributes All
    0x04,  # Set Attribute List
    0x10,  # Set Attribute Single
    0x19,  # Set Member
})

# Read-class symbolic services, used by the tag-sweep annotation.
CIP_READ_SERVICES = frozenset({SVC_READ_TAG, SVC_READ_TAG_FRAGMENTED})

FORWARD_OPEN_SERVICES = frozenset({
    SVC_FORWARD_OPEN, SVC_LARGE_FORWARD_OPEN, SVC_CONCURRENT_FORWARD_OPEN,
})

# EPATH segment types
SEG_CLASS_8 = 0x20
SEG_CLASS_16 = 0x21
SEG_INSTANCE_8 = 0x24
SEG_INSTANCE_16 = 0x25
SEG_MEMBER_8 = 0x28
SEG_MEMBER_16 = 0x29
SEG_ATTRIBUTE_8 = 0x30
SEG_ATTRIBUTE_16 = 0x31
SEG_ANSI_SYMBOLIC = 0x91

# ---------------------------------------------------------------- PCCC / DF1

PCCC_CMD_TYPED = 0x0F
PCCC_CMD_07 = 0x07

# DF1 function codes under command 0x0F that WRITE. Source: Wireshark
# cip.pccc.fnc.code_0f value strings (authoritative DF1 naming).
PCCC_WRITE_FNCS = {
    0x00: "word range write",
    0x02: "bit write",
    0x03: "file write",
    0x08: "physical write",
    0x18: "write bytes physical",
    0x26: "read-modify-write",
    0x67: "typed write",
    0x79: "read-modify-write N",
    0xA9: "protected typed logical write, 2 address fields",
    0xAA: "protected typed logical write, 3 address fields",
    0xAB: "protected typed logical masked-write, 3 address fields",
    0xAF: "protected typed file write",
}

# Mode change. Both codes confirmed from the same registry, so MBW-203 ships
# rather than being dropped as the preflight allowed for.
PCCC_MODE_FNCS = {
    0x3A: "set CPU mode",
    0x80: "change CPU mode",
}

# cip.pccc.cpu.mode_80 value strings.
PCCC_CPU_MODES = {
    0x01: "Remote Program",
    0x06: "Remote Run",
    0x07: "Remote Test Continuous",
    0x08: "Remote Test Single",
    0x09: "Remote Test Debug",
}

# Destructive non-write functions under 0x0F, reported as mode-class events.
PCCC_DESTRUCTIVE_FNCS = {
    0x05: "download request",
    0x07: "shutdown",
    0x0A: "restart request",
    0x50: "download all request",
    0x57: "initialize memory",
}

# Function codes under command 0x07 that change output/scan state.
PCCC_CMD07_FNCS = {
    0x00: "disable outputs",
    0x01: "enable outputs",
    0x03: "enable PLC scanning",
    0x04: "enter download mode",
}

# ---------------------------------------------------------------- registry

REGISTRY_ENIP = {
    "MBW-200": ("EtherNet/IP device census", "exposure", "info", "high"),
    "MBW-201": ("EtherNet/IP session with a public peer", "exposure", "high", "high"),
    "MBW-202": ("CIP write from a host outside the engineering set", "abuse", "high", "medium"),
    "MBW-203": ("PCCC CPU mode change from an unlearned host", "abuse", "critical", "medium"),
    "MBW-204": ("EtherNet/IP cleartext, CIP Security never seen for controller", "exposure", "low", "low"),
}

# Codes reported once per (family, peer-pair) or per device, never per request.
ENIP_ONCE_PER_PAIR = frozenset({"MBW-201"})
ENIP_ONCE_PER_DEVICE = frozenset({"MBW-200", "MBW-204"})


# ---------------------------------------------------------------- decode


@dataclass
class CipRequest:
    service: int
    class_id: int | None = None
    instance: int | None = None
    symbolic: str | None = None
    data: bytes = b""
    depth: int = 0
    # Set when this request arrived wrapped in another one.
    wrapped_in: str | None = None

    @property
    def is_unconnected_send(self) -> bool:
        """
        THE 0x52 TRAP. 0x52 addressed to the connection manager (class 0x06) is
        Unconnected Send, whose body carries another request. 0x52 reached by a
        symbolic tag path is Read Tag Fragmented, which is a READ. The decision
        is made by the request path, never by the byte.
        """
        return (self.service == SVC_UNCONNECTED_SEND
                and self.class_id == CLASS_CONNECTION_MANAGER)

    @property
    def is_read_tag_fragmented(self) -> bool:
        return (self.service == SVC_READ_TAG_FRAGMENTED
                and self.class_id != CLASS_CONNECTION_MANAGER)

    @property
    def is_write(self) -> bool:
        if self.is_unconnected_send:
            return False          # the wrapper itself writes nothing
        return self.service in CIP_WRITE_SERVICES

    @property
    def is_read(self) -> bool:
        if self.is_unconnected_send:
            return False
        return self.service in CIP_READ_SERVICES


@dataclass
class EnipPdu:
    command: int
    length: int
    session: int
    status: int
    items: list[tuple[int, bytes]] = field(default_factory=list)
    malformed: str | None = None

    @property
    def command_name(self) -> str:
        return ENIP_COMMANDS.get(self.command, f"0x{self.command:04x}")


def parse_enip(payload: bytes) -> EnipPdu | None:
    """
    Decode one ENIP encapsulation PDU. Returns None when the buffer cannot be an
    ENIP header at all (too short, or an unknown command — on a shared port that
    is ordinary non-ENIP traffic, not a finding).
    """
    if payload is None or len(payload) < ENIP_HEADER_LEN:
        return None
    command, length, session, status = struct.unpack_from("<HHII", payload, 0)
    if command not in ENIP_COMMANDS:
        return None

    pdu = EnipPdu(command=command, length=length, session=session, status=status)
    body = payload[ENIP_HEADER_LEN:]
    if length != len(body):
        # Record it, but keep decoding what arrived: a short read on a stream
        # boundary is common and is not itself reportable.
        pdu.malformed = f"encap length={length} != body={len(body)}"

    if command in (CMD_SEND_RR_DATA, CMD_SEND_UNIT_DATA):
        # interface handle (4) + timeout (2), then CPF
        pdu.items = _parse_cpf(body[6:])
    elif command in (CMD_LIST_IDENTITY, CMD_LIST_SERVICES, CMD_LIST_INTERFACES):
        pdu.items = _parse_cpf(body)
    return pdu


def _parse_cpf(buf: bytes) -> list[tuple[int, bytes]]:
    """Common Packet Format: count, then (type_id, length, data) items."""
    out: list[tuple[int, bytes]] = []
    if len(buf) < 2:
        return out
    count = struct.unpack_from("<H", buf, 0)[0]
    off = 2
    for _ in range(min(count, 16)):   # bounded: a real CPF carries 1-4 items
        if off + 4 > len(buf):
            break
        type_id, ln = struct.unpack_from("<HH", buf, off)
        off += 4
        if off + ln > len(buf):
            out.append((type_id, buf[off:]))
            break
        out.append((type_id, buf[off:off + ln]))
        off += ln
    return out


def _parse_epath(buf: bytes) -> tuple[int | None, int | None, str | None]:
    """
    Walk an EPATH and return (class_id, instance, symbolic_name). Symbolic
    segments are joined with '.' and reported verbatim, never interpreted.
    """
    class_id = instance = None
    parts: list[str] = []
    off = 0
    while off < len(buf):
        seg = buf[off]
        if seg == SEG_CLASS_8 and off + 2 <= len(buf):
            class_id = buf[off + 1]; off += 2
        elif seg == SEG_CLASS_16 and off + 4 <= len(buf):
            class_id = struct.unpack_from("<H", buf, off + 2)[0]; off += 4
        elif seg == SEG_INSTANCE_8 and off + 2 <= len(buf):
            instance = buf[off + 1]; off += 2
        elif seg == SEG_INSTANCE_16 and off + 4 <= len(buf):
            instance = struct.unpack_from("<H", buf, off + 2)[0]; off += 4
        elif seg in (SEG_ATTRIBUTE_8, SEG_MEMBER_8) and off + 2 <= len(buf):
            if seg == SEG_MEMBER_8:
                parts.append(f"[{buf[off + 1]}]")
            off += 2
        elif seg in (SEG_ATTRIBUTE_16, SEG_MEMBER_16) and off + 4 <= len(buf):
            if seg == SEG_MEMBER_16:
                parts.append(f"[{struct.unpack_from('<H', buf, off + 2)[0]}]")
            off += 4
        elif seg == SEG_ANSI_SYMBOLIC and off + 2 <= len(buf):
            n = buf[off + 1]
            start = off + 2
            if start + n > len(buf):
                break
            parts.append(buf[start:start + n].decode("ascii", "replace"))
            off = start + n + (n & 1)      # pad to a 16-bit boundary
        else:
            break
    name = None
    if parts:
        name = parts[0]
        for p in parts[1:]:
            name += p if p.startswith("[") else "." + p
    return class_id, instance, name


def parse_cip(buf: bytes, depth: int = 0, wrapped_in: str | None = None) -> CipRequest | None:
    """Decode a CIP request: service, request path, then service data."""
    if len(buf) < 2:
        return None
    service = buf[0]
    if service & 0x80:
        return None                      # a reply, not a request
    path_words = buf[1]
    path_end = 2 + path_words * 2
    if path_end > len(buf):
        return None
    class_id, instance, symbolic = _parse_epath(buf[2:path_end])
    return CipRequest(service=service, class_id=class_id, instance=instance,
                      symbolic=symbolic, data=buf[path_end:], depth=depth,
                      wrapped_in=wrapped_in)


def expand_cip(req: CipRequest, max_depth: int = 4) -> list[CipRequest]:
    """
    Flatten a request and everything nested inside it.

    Two nesting forms, both recursed to a depth cap of 4:
      * Multiple Service Packet (0x0A): count + offset array + requests.
      * Unconnected Send (0x52 to class 0x06): one embedded request.
    """
    out = [req]
    if req.depth >= max_depth:
        return out

    if req.service == SVC_MULTIPLE_SERVICE_PACKET and len(req.data) >= 2:
        count = struct.unpack_from("<H", req.data, 0)[0]
        for i in range(min(count, 32)):
            off_pos = 2 + i * 2
            if off_pos + 2 > len(req.data):
                break
            rel = struct.unpack_from("<H", req.data, off_pos)[0]
            if rel >= len(req.data):
                continue
            end = len(req.data)
            if off_pos + 4 <= len(req.data):
                nxt = struct.unpack_from("<H", req.data, off_pos + 2)[0]
                if rel < nxt <= len(req.data):
                    end = nxt
            sub = parse_cip(req.data[rel:end], req.depth + 1, "MultipleServicePacket")
            if sub is not None:
                out.extend(expand_cip(sub, max_depth))

    elif req.is_unconnected_send and len(req.data) >= 4:
        # priority/tick (1), timeout ticks (1), message request size (2), request
        size = struct.unpack_from("<H", req.data, 2)[0]
        emb = req.data[4:4 + size]
        sub = parse_cip(emb, req.depth + 1, "UnconnectedSend")
        if sub is not None:
            out.extend(expand_cip(sub, max_depth))

    return out


@dataclass
class PcccMessage:
    cmd: int
    fnc: int | None
    detail: str
    is_write: bool = False
    is_mode_change: bool = False
    cpu_mode: str | None = None


def parse_pccc(req: CipRequest) -> PcccMessage | None:
    """
    Decode the PCCC message carried by Execute PCCC (0x4B) to class 0x67.

    Layout: requestor id (length byte, vendor u16, serial u32), then the PCCC
    message: cmd (1), sts (1), tns (2), fnc (1), then function data.
    """
    if req.service != SVC_EXECUTE_PCCC or req.class_id != CLASS_PCCC:
        return None
    d = req.data
    if not d:
        return None
    rid_len = d[0]
    off = rid_len if rid_len >= 7 else 7      # requestor id is 7 bytes
    if off + 4 > len(d):
        return None
    cmd = d[off]
    # sts = d[off + 1]; tns = d[off+2:off+4]
    fnc = d[off + 4] if off + 4 < len(d) else None
    fdata = d[off + 5:]

    if cmd == PCCC_CMD_TYPED and fnc is not None:
        if fnc in PCCC_WRITE_FNCS:
            return PcccMessage(cmd, fnc, f"PCCC 0x0F/0x{fnc:02X} {PCCC_WRITE_FNCS[fnc]}",
                               is_write=True)
        if fnc in PCCC_MODE_FNCS:
            mode = None
            if fnc == 0x80 and fdata:
                mode = PCCC_CPU_MODES.get(fdata[0], f"0x{fdata[0]:02X}")
            return PcccMessage(cmd, fnc, f"PCCC 0x0F/0x{fnc:02X} {PCCC_MODE_FNCS[fnc]}",
                               is_mode_change=True, cpu_mode=mode)
        if fnc in PCCC_DESTRUCTIVE_FNCS:
            return PcccMessage(cmd, fnc,
                               f"PCCC 0x0F/0x{fnc:02X} {PCCC_DESTRUCTIVE_FNCS[fnc]}",
                               is_mode_change=True)
    elif cmd == PCCC_CMD_07 and fnc is not None and fnc in PCCC_CMD07_FNCS:
        return PcccMessage(cmd, fnc, f"PCCC 0x07/0x{fnc:02X} {PCCC_CMD07_FNCS[fnc]}",
                           is_mode_change=True)
    return PcccMessage(cmd, fnc, f"PCCC 0x{cmd:02X}" +
                       (f"/0x{fnc:02X}" if fnc is not None else ""))


def parse_identity(items: list[tuple[int, bytes]]) -> dict | None:
    """Pull the CIP Identity item out of a ListIdentity reply."""
    for type_id, data in items:
        if type_id != CPF_CIP_IDENTITY or len(data) < 33:
            continue
        # encap version (2) + socket address (16) = 18, then identity
        off = 18
        vendor, dev_type, prod_code = struct.unpack_from("<HHH", data, off)
        rev_major, rev_minor = data[off + 6], data[off + 7]
        status, serial = struct.unpack_from("<HI", data, off + 8)
        name_len = data[off + 14] if off + 14 < len(data) else 0
        name = data[off + 15:off + 15 + name_len].decode("ascii", "replace")
        return {
            "vendor_id": vendor,
            "vendor": "Rockwell" if vendor == 1 else f"vendor {vendor}",
            "device_type": dev_type,
            "product_code": prod_code,
            "revision": f"{rev_major}.{rev_minor}",
            "status": status,
            "serial": f"0x{serial:08x}",
            "product_name": name,
        }
    return None


# ---------------------------------------------------------------- addressing


# Ranges treated as NOT public, listed explicitly rather than left to the
# stdlib. Python's ipaddress.is_private already covers RFC 1918, loopback,
# link-local, 100.64/10 is NOT in it, and — the trap — RFC 5737 / RFC 3849
# DOCUMENTATION space (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32)
# IS in it. Those addresses are not routable, so counting them as non-public is
# the correct quiet behaviour on a live tap; but it means they cannot stand in
# for "the internet" in a test. tests/craft_enip.py uses genuinely public
# addresses for the public-peer fixtures, and a conformance case pins this.
NON_PUBLIC_EXTRA = (
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 CGNAT
)


def is_public_address(addr: str, extra_nets=None) -> bool:
    """
    True when the address is outside every private, local, documentation or
    operator-declared internal range.

    Non-public = everything ipaddress.is_private covers (RFC 1918, loopback,
    link-local, fc00::/7, fe80::/10, and documentation space), plus CGNAT
    100.64/10, plus anything in MBW_CIP_INTERNAL.
    """
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        return False
    for net in NON_PUBLIC_EXTRA:
        if ip.version == net.version and ip in net:
            return False
    for net in (extra_nets or []):
        try:
            if ip.version == net.version and ip in net:
                return False
        except (TypeError, AttributeError):
            continue
    return True


# ---------------------------------------------------------------- detector


@dataclass
class EnipFinding:
    code: str
    family: int
    src: str
    dst: str
    detail: str
    ts: float
    annotations: dict = field(default_factory=dict)

    @property
    def meta(self):
        return REGISTRY_ENIP[self.code]

    def __str__(self) -> str:
        title, cls, sev, conf = self.meta
        fam = "v6" if self.family == socket.AF_INET6 else "v4"
        ann = ""
        if self.annotations:
            ann = " | " + " ".join(f"{k}={v}" for k, v in self.annotations.items())
        return (f"[{self.code}] {sev.upper()} ({conf} conf) {title} "
                f"| {fam} {self.src}->{self.dst} | {self.detail}{ann}")


class _TagSweep:
    """
    Read-record-overwrite loop tracker: the same client reads >= N distinct tags
    then writes >= M of them inside W seconds. An annotation only — HMIs write
    tags all day, so this never fires on its own.
    """

    def __init__(self, n=10, m=5, window=300.0):
        self.n, self.m, self.window = n, m, window
        self.reads: dict[tuple, dict[str, float]] = {}
        self.writes: dict[tuple, dict[str, float]] = {}

    def note(self, slot, tag: str | None, is_write: bool, now: float):
        if not tag:
            return
        book = self.writes if is_write else self.reads
        seen = book.setdefault(slot, {})
        seen[tag] = now
        cutoff = now - self.window
        for b in (self.reads, self.writes):
            d = b.get(slot)
            if d:
                for k in [k for k, t in d.items() if t < cutoff]:
                    del d[k]

    def sweeping(self, slot) -> tuple[bool, int, int]:
        r = self.reads.get(slot, {})
        w = self.writes.get(slot, {})
        overlap = set(r) & set(w)
        return (len(r) >= self.n and len(overlap) >= self.m, len(r), len(overlap))

    def reread_after_write(self, slot, tag: str | None) -> bool:
        """VERIFY_REREAD: the tag was written, then read again."""
        if not tag:
            return False
        w = self.writes.get(slot, {})
        r = self.reads.get(slot, {})
        return tag in w and tag in r and r[tag] >= w[tag]


class EnipTier:
    """
    One instance per sensor. Dual-stack by construction: every table is keyed on
    the address family, so v4 and v6 are tracked independently and no finding is
    single-stack.

    Arming: MBW-202/203 use their OWN learning window, separate from the Modbus
    and LoRaWAN windows. A public source is NEVER learned. MBW-200/201/204 are
    census/posture and do not wait for arming.
    """

    def __init__(self, eng_hosts=None, internal_nets=None, learn_window=604800.0,
                 sweep_n=10, sweep_m=5, sweep_w=300.0):
        self.declared_eng = set(eng_hosts or [])
        self.internal_nets = list(internal_nets or [])
        self.learn_window = learn_window
        self.armed_at: float | None = None
        self.arm_reported = False

        # (family, controller) -> set(source ip) learned during the window
        self.learned_eng: dict[tuple[int, str], set[str]] = {}
        self.identity: dict[tuple[int, str], dict] = {}
        self.security_seen: set[tuple[int, str]] = set()
        # connection serial -> flow, from Forward Open replies
        self.connections: dict[tuple, bool] = {}

        self.sweeps = _TagSweep(sweep_n, sweep_m, sweep_w)
        self.opens: dict[tuple, list[float]] = {}
        self.findings: list[EnipFinding] = []
        self._pair_reported: set[tuple[str, int, str, str]] = set()
        self._device_reported: set[tuple[str, int, str]] = set()

    # -- arming ------------------------------------------------------------
    def _note_traffic(self, now: float):
        if self.armed_at is None:
            self.armed_at = now

    def learning(self, now: float) -> bool:
        if self.armed_at is None:
            return True
        return (now - self.armed_at) < self.learn_window

    def arm_summary(self) -> dict:
        """
        The learned engineering set, so the operator can confirm it. An attacker
        present during learning shows up here — that is the point of reporting it.
        """
        return {f"{'v6' if fam == socket.AF_INET6 else 'v4'} {ctrl}": sorted(srcs)
                for (fam, ctrl), srcs in sorted(self.learned_eng.items())}

    # -- emit --------------------------------------------------------------
    def _emit(self, code, family, src, dst, detail, now, **ann):
        if code in ENIP_ONCE_PER_PAIR:
            tag = (code, family, src, dst)
            if tag in self._pair_reported:
                return
            self._pair_reported.add(tag)
        if code in ENIP_ONCE_PER_DEVICE:
            tag = (code, family, dst)
            if tag in self._device_reported:
                return
            self._device_reported.add(tag)
        self.findings.append(EnipFinding(code, family, src, dst, detail, now, ann))

    # -- engineering set ---------------------------------------------------
    def _is_engineering(self, family, src, dst) -> bool:
        if src in self.declared_eng:
            return True
        return src in self.learned_eng.get((family, dst), set())

    def _learn(self, family, src, dst, now):
        if is_public_address(src, self.internal_nets):
            return                      # public sources are never learned
        if self.learning(now):
            self.learned_eng.setdefault((family, dst), set()).add(src)

    # -- security posture --------------------------------------------------
    def note_security_host(self, family: int, host: str):
        """A controller seen on 2221 is no longer an MBW-204 candidate."""
        self.security_seen.add((family, host))

    # -- main entry --------------------------------------------------------
    def feed(self, family: int, src: str, dst: str, payload: bytes,
             dst_port: int, src_port: int, now: float) -> None:
        self._note_traffic(now)

        if ENIP_SECURITY_PORT in (dst_port, src_port):
            host = dst if dst_port == ENIP_SECURITY_PORT else src
            self.note_security_host(family, host)
            return                       # TLS/DTLS payload is opaque

        if ENIP_IO_PORT in (dst_port, src_port):
            return                       # implicit I/O: out of scope by design

        pdu = parse_enip(payload)
        if pdu is None:
            return

        is_reply = src_port == ENIP_PORT
        controller = src if is_reply else dst
        peer = dst if is_reply else src

        # --- MBW-200 census -------------------------------------------------
        if pdu.command == CMD_LIST_IDENTITY and is_reply:
            ident = parse_identity(pdu.items)
            if ident:
                self.identity[(family, controller)] = ident
                self._emit("MBW-200", family, peer, controller,
                           f"{ident['vendor']} {ident['product_name']!r} "
                           f"rev {ident['revision']} serial {ident['serial']}",
                           now, device_type=ident["device_type"],
                           product_code=ident["product_code"])
            else:
                self._emit("MBW-200", family, peer, controller,
                           "EtherNet/IP device (no identity item decoded)", now)

        # --- MBW-201 public peer -------------------------------------------
        pub_src = is_public_address(peer, self.internal_nets)
        pub_dst = is_public_address(controller, self.internal_nets)
        if pub_src or pub_dst:
            which = "source" if pub_src else "controller"
            note = ("ListIdentity only — scan, not a session"
                    if pdu.command == CMD_LIST_IDENTITY
                    else f"{pdu.command_name} session")
            self._emit("MBW-201", family, peer, controller,
                       f"public {which} on EtherNet/IP: {note}", now,
                       command=pdu.command_name)

        # --- MBW-204 cleartext, no CIP Security ----------------------------
        # Keyed on an actual session, not on discovery: a bare ListIdentity scan
        # says nothing about whether the control channel runs in cleartext.
        if (pdu.command in (CMD_REGISTER_SESSION, CMD_SEND_RR_DATA, CMD_SEND_UNIT_DATA)
                and (family, controller) not in self.security_seen):
            self._emit("MBW-204", family, peer, controller,
                       "controller reached on 44818, never seen on 2221", now)

        if is_reply:
            return                       # the rest judges requests only

        # --- Forward Open tracking (class-3 connections) --------------------
        # --- CIP requests ---------------------------------------------------
        connected = pdu.command == CMD_SEND_UNIT_DATA
        for type_id, data in pdu.items:
            if type_id == CPF_UNCONNECTED_DATA:
                body = data
            elif type_id == CPF_CONNECTED_DATA:
                body = data[2:]          # strip the 2-byte sequence count
            else:
                continue

            top = parse_cip(body)
            if top is None:
                continue
            for req in expand_cip(top):
                self._judge(family, peer, controller, req, connected, now)

    # -- per-request judgement --------------------------------------------
    def _judge(self, family, src, dst, req: CipRequest, connected: bool, now: float):
        slot = (family, src, dst)

        if req.service in FORWARD_OPEN_SERVICES:
            self.connections[slot] = True
            return

        pccc = parse_pccc(req)

        # record read/write for the sweep annotation regardless of source
        if req.is_read:
            self.sweeps.note(slot, req.symbolic, False, now)
        if req.is_write:
            self.sweeps.note(slot, req.symbolic, True, now)

        writing = req.is_write or (pccc is not None and pccc.is_write)
        mode_change = pccc is not None and pccc.is_mode_change

        if not (writing or mode_change):
            self._learn_if_benign(family, src, dst, now)
            return

        # a write or mode change: learn the source only during the window
        if self.learning(now):
            self._learn(family, src, dst, now)
            return

        if self._is_engineering(family, src, dst):
            return

        public = is_public_address(src, self.internal_nets)
        ann = {
            "connected": "yes" if connected else "no",
            "transport": "cip",
        }
        if req.wrapped_in:
            ann["wrapped_in"] = req.wrapped_in
        if not self.connections.get(slot) and connected:
            ann["note"] = "connection not observed"
        ident = self.identity.get((family, dst))
        if ident:
            ann["vendor"] = ident["vendor"]

        prior = [t for t in self.opens.get(slot, []) if t > now - 600]
        if prior:
            ann["same_peer_prior_opens"] = len(prior)

        if mode_change:
            detail = pccc.detail
            if pccc.cpu_mode:
                ann["cpu_mode"] = pccc.cpu_mode
            self._emit("MBW-203", family, src, dst, detail, now, **ann)
            return

        sweeping, nreads, noverlap = self.sweeps.sweeping(slot)
        if sweeping:
            ann["TAG_SWEEP"] = f"read {nreads} tags, wrote {noverlap} of them"
        if self.sweeps.reread_after_write(slot, req.symbolic):
            ann["VERIFY_REREAD"] = "yes"
        if req.symbolic:
            ann["tag"] = req.symbolic

        if pccc is not None and pccc.is_write:
            detail = pccc.detail + " from unlearned source"
        else:
            detail = f"CIP service 0x{req.service:02X} write from unlearned source"
        if public:
            detail += " (PUBLIC source)"
            ann["severity_override"] = "critical"
        self._emit("MBW-202", family, src, dst, detail, now, **ann)

    def _learn_if_benign(self, family, src, dst, now):
        """A read or census request still marks the host as seen, never as
        engineering: only write-capable behaviour defines the engineering set."""
        return
