"""
Modbus and LoRaWAN Watch — CODESYS V3 channel tier (MBW-300..302).

Passive. Decodes the CODESYS V3 online-service stack far enough to check one
bounds invariant in the channel layer's multi-block reassembly. Nothing is
transmitted.

Driver: PLC2SHELL / CVE-2026-127148 (CmpChannelMgr, pre-auth OOB write, CVSS
9.8, CERT@VDE VDE-2026-169). Windows-family products fixed in 3.5.22.50; Linux
SL runtimes await 4.24.0.0. Two public PoC write-ups describe the same missing
bound, so the standing rule ("the day the trigger is published, build it")
applies.

THE MISSING BOUND
  The runtime checks that a block's start offset is inside the declared total
  size. It never checks that start offset plus that block's data length stays
  inside the negotiated communication buffer.
    * out of order  -> CVE-2026-127148; rejected by 3.5.22.50
    * in order      -> a second, uncredited bug that dinosn reports still
                       crashes 3.5.22.50. Kept in the same rule, flagged
                       variant=in_order.

WHY THIS IS NOT A SIGNATURE
  The rule checks the runtime's own absent check, so block sizes, numbering and
  payload contents are all free to vary. A conforming sender never writes past
  the buffer it negotiated or the total it declared.

BLOCK PLACEMENT — how gate G1 was actually settled
  CoDe16's protocol.py builds blocks as:
      first_data_max = MAX_PDU(512) - datagram_header - sizeof(First  = 20)
      cont_data_max  = MAX_PDU(512) - datagram_header - sizeof(Cont   = 12)
  so the two differ by exactly the 8-byte header delta, ALWAYS, for a given PDU
  and datagram header length:
      stride = first_data_len + 8
  The datagram header length is per-session (header_length nibble x 4), so the
  usable sizes are NOT fixed constants: CoDe16's default 12-byte datagram header
  gives 480/488, while the preflight's assumed numbers (472/480) correspond to a
  20-byte one. This tier therefore SELF-CALIBRATES from the observed first block
  rather than hardcoding either pair.

  Christbowel's published numbers reproduce exactly under this model: an
  8192-byte buffer with first_data=472 puts block 18 at 472 + 16*480 = 8152,
  writing 480 and ending 440 past the buffer. dinosn's reported offsets do not
  close under any datagram header length that can be derived from the published
  material; that discrepancy is recorded, and the detector does not depend on
  resolving it because the offset is computed from the session's own framing.

OUT OF SCOPE
  Encrypted CODESYS communication is treated as blind: where TLS sits relative
  to the block and channel headers is not published in any source read, so an
  encrypted session is reported only as "not observable", never guessed at.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

try:  # Ragnar: relative inside the vendored package, bare for flat standalone.
    from .enip import is_public_address   # shared address classification
except ImportError:
    from enip import is_public_address

# ---------------------------------------------------------------- ports

CDS_TCP_PORTS = (11740, 11741, 11742, 11743)
CDS_GW_PORT = 1217
CDS_UDP_PORTS = (1740, 1741, 1742, 1743)

# ---------------------------------------------------------------- layer 1

TCP_MAGIC = 0xE8170100          # little-endian u32; wire bytes 00 01 17 e8
BLKDRV_TCP_HDR = 8              # magic (4) + total length (4)

# ---------------------------------------------------------------- layer 2

DATAGRAM_MAGIC = 0xC5
DG_SERVICE_CHANNEL_MANAGER = 64  # 0x40

# ---------------------------------------------------------------- layer 3

CH_APPLICATION_BLOCK = 0x01
CH_APPLICATION_ACK = 0x02
CH_KEEPALIVE = 0x03
CH_GET_INFO = 0xC2
CH_OPEN_CHANNEL_REQUEST = 0xC3
CH_CLOSE_CHANNEL = 0xC4
CH_OPEN_CHANNEL_RESPONSE = 0x83

FLAG_FIRST_BLOCK = 0x01         # bit 0 of the flags byte

APP_BLOCK_FIRST_HDR = 20        # type,flags,chan(2),blk(4),ack(4),total(4),csum(4)
APP_BLOCK_CONT_HDR = 12         # type,flags,chan(2),blk(4),ack(4)
HDR_DELTA = APP_BLOCK_FIRST_HDR - APP_BLOCK_CONT_HDR   # 8

OPEN_REQ_LEN = 20
OPEN_RESP_LEN = 24

# ---------------------------------------------------------------- registry

REGISTRY_CODESYS = {
    "MBW-300": ("CODESYS channel block overruns the negotiated buffer",
                "abuse", "critical", "high"),
    "MBW-301": ("CODESYS channel block passes the declared total size",
                "abuse", "high", "medium"),
    "MBW-302": ("CODESYS channel open from an unlearned host",
                "exposure", "medium", "medium"),
}

CODESYS_ONCE_PER_PAIR = frozenset({"MBW-302"})


# ---------------------------------------------------------------- decode


@dataclass
class CdsBlock:
    """One decoded channel-layer unit."""
    ch_type: int
    flags: int = 0
    channel_id: int | None = None
    blk_id: int | None = None
    ack_id: int | None = None
    total_size: int | None = None      # ApplicationBlockFirst only
    data_len: int = 0
    buffer_size: int | None = None     # open request/response only
    service_id: int | None = None
    malformed: str | None = None

    @property
    def is_first(self) -> bool:
        return (self.ch_type == CH_APPLICATION_BLOCK
                and bool(self.flags & FLAG_FIRST_BLOCK))

    @property
    def is_continuation(self) -> bool:
        return (self.ch_type == CH_APPLICATION_BLOCK
                and not (self.flags & FLAG_FIRST_BLOCK))


def parse_blkdrv_tcp(payload: bytes) -> tuple[bytes, str | None] | None:
    """
    Strip the TCP block driver header. Returns (datagram_bytes, note) or None
    when this is not CODESYS TCP framing at all.
    """
    if len(payload) < BLKDRV_TCP_HDR:
        return None
    magic, total = struct.unpack_from("<II", payload, 0)
    if magic != TCP_MAGIC:
        return None
    note = None
    if total != len(payload):
        note = f"blkdrv length={total} != frame={len(payload)}"
    return payload[BLKDRV_TCP_HDR:], note


def parse_datagram(buf: bytes) -> tuple[bytes, int | None, str | None] | None:
    """
    Strip the datagram/router header. Returns (channel_bytes, service_id, note).

    Header: magic(1), header_length(3b)/hop_count(5b), length_data_block(4b)/
    signal(1b)/type_address(1b)/priority(2b), service_id(1), message_id(1),
    receiver_len(4b)/sender_len(4b), then the addresses. The header length is
    the low 3 bits of byte 1, in 4-byte units — which is why the usable block
    data size is session-dependent.
    """
    if len(buf) < 6 or buf[0] != DATAGRAM_MAGIC:
        return None
    hdr_words = buf[1] & 0x07
    hdr_len = hdr_words * 4
    service_id = buf[3]
    note = None
    if hdr_len < 6 or hdr_len > len(buf):
        # fall back to the fixed part plus the declared address lengths
        recv_len = (buf[5] >> 4) & 0x0F
        send_len = buf[5] & 0x0F
        hdr_len = 6 + recv_len + send_len
        note = f"datagram header_length={hdr_words}w implausible, derived {hdr_len}B"
        if hdr_len > len(buf):
            return None
    return buf[hdr_len:], service_id, note


def parse_channel(buf: bytes, service_id: int | None = None) -> CdsBlock | None:
    """Decode the channel layer. data_len comes from the frame, never guessed."""
    if len(buf) < 2:
        return None
    ch_type = buf[0]
    flags = buf[1]

    if ch_type == CH_APPLICATION_BLOCK:
        if flags & FLAG_FIRST_BLOCK:
            if len(buf) < APP_BLOCK_FIRST_HDR:
                return CdsBlock(ch_type, flags, malformed="short first block")
            chan, blk, ack, total, _csum = struct.unpack_from("<HIIII", buf, 2)
            return CdsBlock(ch_type, flags, channel_id=chan, blk_id=blk,
                            ack_id=ack, total_size=total,
                            data_len=len(buf) - APP_BLOCK_FIRST_HDR,
                            service_id=service_id)
        if len(buf) < APP_BLOCK_CONT_HDR:
            return CdsBlock(ch_type, flags, malformed="short continuation block")
        chan, blk, ack = struct.unpack_from("<HII", buf, 2)
        return CdsBlock(ch_type, flags, channel_id=chan, blk_id=blk, ack_id=ack,
                        data_len=len(buf) - APP_BLOCK_CONT_HDR,
                        service_id=service_id)

    if ch_type == CH_OPEN_CHANNEL_REQUEST and len(buf) >= OPEN_REQ_LEN:
        buf_size = struct.unpack_from("<I", buf, 12)[0]
        return CdsBlock(ch_type, flags, buffer_size=buf_size, service_id=service_id)

    if ch_type == CH_OPEN_CHANNEL_RESPONSE and len(buf) >= OPEN_RESP_LEN:
        chan = struct.unpack_from("<H", buf, 14)[0]
        buf_size = struct.unpack_from("<I", buf, 16)[0]
        return CdsBlock(ch_type, flags, channel_id=chan, buffer_size=buf_size,
                        service_id=service_id)

    return CdsBlock(ch_type, flags, service_id=service_id)


def decode(payload: bytes, transport: str) -> tuple[CdsBlock | None, list[str]]:
    """
    Full stack decode. transport is 'tcp' (magic + length present) or 'udp'
    (neither field, per the Kaspersky ICS-CERT layer reference).
    """
    notes: list[str] = []
    if transport == "tcp":
        r = parse_blkdrv_tcp(payload)
        if r is None:
            return None, notes
        dgram, note = r
        if note:
            notes.append(note)
    else:
        dgram = payload

    r = parse_datagram(dgram)
    if r is None:
        return None, notes
    chan_bytes, service_id, note = r
    if note:
        notes.append(note)
    return parse_channel(chan_bytes, service_id), notes


# ---------------------------------------------------------------- state


@dataclass
class ChannelState:
    buffer_size: int | None = None
    total_size: int | None = None
    first_data_len: int | None = None
    stride: int | None = None
    next_expected_blk: int = 1
    last_seen: float = 0.0

    def calibrate_first(self, data_len: int):
        """
        stride = first_data_len + 8. The First header is 20 bytes and a
        continuation header is 12, so for one PDU and datagram header length the
        continuation carries exactly 8 more bytes than the first block. Derived,
        not assumed.
        """
        self.first_data_len = data_len
        self.stride = data_len + HDR_DELTA

    def offset_of(self, blk_id: int) -> int | None:
        if blk_id <= 1:
            return 0
        if self.first_data_len is None or self.stride is None:
            return None
        return self.first_data_len + (blk_id - 2) * self.stride


@dataclass
class CdsFinding:
    code: str
    family: int
    src: str
    dst: str
    detail: str
    ts: float
    annotations: dict = field(default_factory=dict)

    @property
    def meta(self):
        return REGISTRY_CODESYS[self.code]

    def __str__(self) -> str:
        title, cls, sev, conf = self.meta
        fam = "v6" if self.family == socket.AF_INET6 else "v4"
        ann = ""
        if self.annotations:
            ann = " | " + " ".join(f"{k}={v}" for k, v in self.annotations.items())
        return (f"[{self.code}] {sev.upper()} ({conf} conf) {title} "
                f"| {fam} {self.src}->{self.dst} | {self.detail}{ann}")


class CodesysTier:
    """
    One instance per sensor. Dual-stack: every table is keyed on address family.

    C1/C2 (MBW-300/301) are bounds violations and NEVER wait for arming.
    Only C3 (MBW-302) uses the learning window, which is separate from the
    Modbus, LoRaWAN and EtherNet/IP windows. Public sources are never learned.
    """

    def __init__(self, eng_hosts=None, internal_nets=None, learn_window=604800.0,
                 channel_idle=300.0):
        self.declared_eng = set(eng_hosts or [])
        self.internal_nets = list(internal_nets or [])
        self.learn_window = learn_window
        self.channel_idle = channel_idle
        self.armed_at: float | None = None

        self.channels: dict[tuple, ChannelState] = {}
        self.learned_eng: dict[tuple[int, str], set[str]] = {}
        self.findings: list[CdsFinding] = []
        self._pair_reported: set[tuple] = set()

    # -- arming ------------------------------------------------------------
    def learning(self, now: float) -> bool:
        if self.armed_at is None:
            return True
        return (now - self.armed_at) < self.learn_window

    def arm_summary(self) -> dict:
        return {f"{'v6' if fam == socket.AF_INET6 else 'v4'} {rt}": sorted(s)
                for (fam, rt), s in sorted(self.learned_eng.items())}

    def _emit(self, code, family, src, dst, detail, now, **ann):
        if code in CODESYS_ONCE_PER_PAIR:
            tag = (code, family, src, dst)
            if tag in self._pair_reported:
                return
            self._pair_reported.add(tag)
        self.findings.append(CdsFinding(code, family, src, dst, detail, now, ann))

    def _expire(self, now: float):
        dead = [k for k, st in self.channels.items()
                if now - st.last_seen > self.channel_idle]
        for k in dead:
            del self.channels[k]

    # -- main entry --------------------------------------------------------
    def feed(self, family: int, src: str, dst: str, payload: bytes,
             dst_port: int, src_port: int, now: float) -> None:
        if self.armed_at is None:
            self.armed_at = now
        self._expire(now)

        transport = "udp" if (dst_port in CDS_UDP_PORTS or src_port in CDS_UDP_PORTS) \
            else "tcp"
        blk, notes = decode(payload, transport)
        if blk is None:
            return

        leg = "gateway" if CDS_GW_PORT in (dst_port, src_port) else (
            f"{transport}/{dst_port if dst_port != 33333 else src_port}")

        # Channel open: buffer negotiation + C3 posture
        if blk.ch_type == CH_OPEN_CHANNEL_REQUEST:
            self._channel_open(family, src, dst, blk, leg, now, transport)
            return
        if blk.ch_type == CH_OPEN_CHANNEL_RESPONSE:
            # The response carries the channel id and the agreed buffer size.
            key = (family, dst, src, blk.channel_id)   # keyed master->runtime
            st = self.channels.setdefault(key, ChannelState())
            if blk.buffer_size:
                st.buffer_size = (min(st.buffer_size, blk.buffer_size)
                                  if st.buffer_size else blk.buffer_size)
            st.last_seen = now
            return

        if blk.ch_type != CH_APPLICATION_BLOCK:
            return
        if blk.malformed:
            return

        self._judge_block(family, src, dst, blk, leg, now, notes, transport)

    # -- channel open ------------------------------------------------------
    def _channel_open(self, family, src, dst, blk, leg, now, transport):
        # buffer size is bound to the channel once the response names the id;
        # until then hold it against a pending key for this peer pair.
        pending = (family, src, dst, None)
        st = self.channels.setdefault(pending, ChannelState())
        st.buffer_size = blk.buffer_size
        st.last_seen = now

        prior = self.channels.get(pending)
        if prior is not None:
            pass

        public = is_public_address(src, self.internal_nets)

        if self.learning(now):
            if not public:
                self.learned_eng.setdefault((family, dst), set()).add(src)
            return

        if src in self.declared_eng:
            return
        if src in self.learned_eng.get((family, dst), set()):
            return

        ann = {"transport": leg}
        if blk.buffer_size:
            ann["negotiated_buffer"] = blk.buffer_size
        detail = "channel open from a source outside the engineering set"
        if public:
            detail += " (PUBLIC source)"
            ann["severity_override"] = "high"
        self._emit("MBW-302", family, src, dst, detail, now, **ann)

    # -- the bounds invariant ---------------------------------------------
    def _judge_block(self, family, src, dst, blk, leg, now, notes, transport):
        key = (family, src, dst, blk.channel_id)
        st = self.channels.get(key)
        if st is None:
            # adopt any buffer size negotiated for this pair before the channel
            # id was known (sensor may have seen the open request only)
            pending = self.channels.get((family, src, dst, None))
            st = ChannelState()
            if pending is not None:
                st.buffer_size = pending.buffer_size
            self.channels[key] = st
        st.last_seen = now

        if blk.is_first:
            st.calibrate_first(blk.data_len)
            st.total_size = blk.total_size
            st.next_expected_blk = 2
            offset = 0
        else:
            offset = st.offset_of(blk.blk_id or 0)

        if offset is None:
            return          # first block never seen: nothing to place against

        end = offset + blk.data_len
        out_of_order = (blk.blk_id or 0) > st.next_expected_blk
        variant = "out_of_order" if out_of_order else "in_order"

        ann = {
            "transport": leg,
            "variant": variant,
            "block_nr": blk.blk_id,
            "offset": offset,
            "data_len": blk.data_len,
        }
        if out_of_order:
            ann["block_nr_jump"] = (blk.blk_id or 0) - st.next_expected_blk
        if st.stride is not None:
            ann["stride"] = st.stride
        if transport == "udp":
            ann["note"] = "UDP leg untested by any public PoC"
        for n in notes:
            ann.setdefault("decode_note", n)

        # C1 — past the negotiated communication buffer
        if st.buffer_size is not None and end > st.buffer_size:
            ann["buffer"] = st.buffer_size
            ann["past_buffer"] = end - st.buffer_size
            if out_of_order:
                ann["cve"] = "CVE-2026-127148"
            else:
                ann["cve"] = "none"
                ann["note_version"] = "in-order variant still affects 3.5.22.50"
            self._emit("MBW-300", family, src, dst,
                       f"block {blk.blk_id} writes {blk.data_len}B at offset "
                       f"{offset}, ending {end - st.buffer_size}B past the "
                       f"{st.buffer_size}B negotiated buffer", now, **ann)
            st.next_expected_blk = max(st.next_expected_blk, (blk.blk_id or 0) + 1)
            return

        # C2 — past the declared total, buffer unknown or not exceeded
        if st.total_size is not None and end > st.total_size:
            ann["total"] = st.total_size
            ann["past_total"] = end - st.total_size
            if st.buffer_size is None:
                ann["note_buffer"] = "channel open not observed; buffer size unknown"
            self._emit("MBW-301", family, src, dst,
                       f"block {blk.blk_id} writes {blk.data_len}B at offset "
                       f"{offset}, ending {end - st.total_size}B past the declared "
                       f"{st.total_size}B total", now, **ann)

        st.next_expected_blk = max(st.next_expected_blk, (blk.blk_id or 0) + 1)
