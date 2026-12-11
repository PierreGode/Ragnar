"""
Modbus and LoRaWAN Watch — tier registration and dispatch.

This file exists so that adding a tier touches as little shared code as
possible. Each tier contributes:
  * a finding registry,
  * one or more BPF clauses,
  * a dispatcher that decides whether a packet is its business.

`sensor.process_packet` calls `TierSet.dispatch(...)` once; `modbuswatch.py`
builds the capture filter from `build_bpf()`. Neither needs to know which tiers
exist.

MERGED onto the LoRaWAN-bearing tree (MBW-100..106) on Dec 11 2026. Two notes
on how the merge was actually done, because both differ from the handoff note:

  * The LoRaWAN clause is NOT a literal in TIER_CLAUSES. Its UDP ports are
    operator-configurable (MBW_LORA_PORTS, empty = tier off), so build_bpf()
    takes them as an argument and appends them. A hardcoded `udp port 1700`
    would have re-pinned a port the LoRaWAN tier deliberately made settable,
    and would have kept emitting the clause with the tier switched off.
  * The LoRaWAN registry is NOT copied into ALL_REGISTRY. MBW-100..106 live in
    findings.REGISTRY alongside the Modbus core, and tier4_readme.py merges
    findings.REGISTRY with ALL_REGISTRY, so all 27 codes are covered with one
    source of truth per code instead of two. ALL_REGISTRY stays exactly the
    tiers this file owns.
"""

from __future__ import annotations

import ipaddress
import os
import socket

try:  # Ragnar: relative inside the vendored package, bare for flat standalone.
    from . import enip
    from . import codesys
    from .lora import DEFAULT_LORA_PORT
except ImportError:
    import enip
    import codesys
    from lora import DEFAULT_LORA_PORT

# --------------------------------------------------------------- BPF clauses

# IPv4 is port-scoped in the kernel. IPv6 is admitted whole by the `or ip6`
# tail that build_bpf() appends, because libpcap reads the v6 Next Header at a
# fixed offset and silently drops any packet carrying an extension header; the
# per-port decision for v6 is made in Python after the EH walk. This is the
# FIX 1 pattern and every new tier must stay inside it.
TIER_CLAUSES = [
    # Modbus core
    "tcp port 502",
    "tcp port 802",
    # EtherNet/IP + CIP
    "tcp port 44818",
    "udp port 44818",
    f"tcp port {enip.ENIP_SECURITY_PORT}",
    # CODESYS V3
    "tcp portrange 11740-11743",
    f"tcp port {codesys.CDS_GW_PORT}",
    "udp portrange 1740-1743",
    # LoRaWAN Semtech backhaul is appended by build_bpf() from the configured
    # ports, not listed here — see the merge note at the top of this file.
]


def build_bpf(clauses=None, lora_ports=(DEFAULT_LORA_PORT,)) -> str:
    """
    The live-capture kernel filter. Ports are OR-ed inside a group and IPv6 is
    then admitted wholesale, so an EH-bearing v6 packet still reaches the
    parser. bpf_filter.py and bpf_tiers.py run this exact string through real
    libpcap.

    lora_ports comes from MBW_LORA_PORTS. An empty tuple means the LoRaWAN tier
    is switched off, and then no `udp port 1700` clause is emitted at all.
    """
    cl = list(clauses if clauses is not None else TIER_CLAUSES)
    cl += [f"udp port {int(p)}" for p in (lora_ports or ())]
    return "(" + " or ".join(cl) + ") or ip6"


# --------------------------------------------------------------- registry

# The tiers THIS file owns. The Modbus core and the LoRaWAN backhaul tier keep
# their codes in findings.REGISTRY; tier4_readme.py merges the two.
ALL_REGISTRY = {}
ALL_REGISTRY.update(enip.REGISTRY_ENIP)
ALL_REGISTRY.update(codesys.REGISTRY_CODESYS)


# --------------------------------------------------------------- config


def _parse_hosts(spec: str) -> list[str]:
    return [h.strip() for h in (spec or "").split(",") if h.strip()]


def _parse_nets(spec: str) -> list:
    out = []
    for s in (spec or "").split(","):
        s = s.strip()
        if not s:
            continue
        try:
            out.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return out


def _parse_ports(spec: str, default: tuple) -> tuple:
    """Accept '11740', '11740-11743' or '1740,1742'."""
    if not spec or not spec.strip():
        return default
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            try:
                out.extend(range(int(a), int(b) + 1))
            except ValueError:
                continue
        else:
            try:
                out.append(int(part))
            except ValueError:
                continue
    return tuple(out) if out else default


def _f(env, key, default):
    try:
        v = env.get(key, "")
        return float(v) if str(v).strip() else default
    except (TypeError, ValueError):
        return default


def _i(env, key, default):
    try:
        v = env.get(key, "")
        return int(v) if str(v).strip() else default
    except (TypeError, ValueError):
        return default


# Every key is read from the inherited environment and every one is empty-safe,
# so an unset `Environment=` line in the unit cannot break argparse. That is the
# FIX 2 lesson, applied from the start rather than retrofitted.
CONFIG_KEYS = (
    "MBW_CIP_ENGINEERING", "MBW_CIP_INTERNAL", "MBW_CIP_LEARN",
    "MBW_CIP_SWEEP_N", "MBW_CIP_SWEEP_M", "MBW_CIP_SWEEP_W",
    "MBW_CDS_TCP_PORTS", "MBW_CDS_GW_PORTS", "MBW_CDS_UDP_PORTS",
    "MBW_CDS_LEARN_WINDOW", "MBW_CDS_ENG_HOSTS", "MBW_CDS_CHANNEL_IDLE",
)


class TierSet:
    """Holds every non-Modbus tier and routes packets to whichever owns them."""

    def __init__(self, enip_tier=None, codesys_tier=None,
                 cds_tcp_ports=None, cds_gw_ports=None, cds_udp_ports=None):
        self.enip = enip_tier if enip_tier is not None else enip.EnipTier()
        self.codesys = (codesys_tier if codesys_tier is not None
                        else codesys.CodesysTier())
        self.cds_tcp = tuple(cds_tcp_ports or codesys.CDS_TCP_PORTS)
        self.cds_gw = tuple(cds_gw_ports or (codesys.CDS_GW_PORT,))
        self.cds_udp = tuple(cds_udp_ports or codesys.CDS_UDP_PORTS)

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        internal = _parse_nets(env.get("MBW_CIP_INTERNAL", ""))
        e = enip.EnipTier(
            eng_hosts=_parse_hosts(env.get("MBW_CIP_ENGINEERING", "")),
            internal_nets=internal,
            learn_window=_f(env, "MBW_CIP_LEARN", 604800.0),
            sweep_n=_i(env, "MBW_CIP_SWEEP_N", 10),
            sweep_m=_i(env, "MBW_CIP_SWEEP_M", 5),
            sweep_w=_f(env, "MBW_CIP_SWEEP_W", 300.0),
        )
        c = codesys.CodesysTier(
            eng_hosts=_parse_hosts(env.get("MBW_CDS_ENG_HOSTS", "")),
            internal_nets=internal,
            learn_window=_f(env, "MBW_CDS_LEARN_WINDOW", 604800.0),
            channel_idle=_f(env, "MBW_CDS_CHANNEL_IDLE", 300.0),
        )
        return cls(
            e, c,
            cds_tcp_ports=_parse_ports(env.get("MBW_CDS_TCP_PORTS", ""),
                                       codesys.CDS_TCP_PORTS),
            cds_gw_ports=_parse_ports(env.get("MBW_CDS_GW_PORTS", ""),
                                      (codesys.CDS_GW_PORT,)),
            cds_udp_ports=_parse_ports(env.get("MBW_CDS_UDP_PORTS", ""),
                                       codesys.CDS_UDP_PORTS),
        )

    # -- routing -----------------------------------------------------------
    def owns(self, dst_port: int, src_port: int) -> str | None:
        ports = (dst_port, src_port)
        if any(p in (enip.ENIP_PORT, enip.ENIP_SECURITY_PORT, enip.ENIP_IO_PORT)
               for p in ports):
            return "enip"
        if any(p in self.cds_tcp or p in self.cds_gw or p in self.cds_udp
               for p in ports):
            return "codesys"
        return None

    def dispatch(self, family: int, src: str, dst: str, payload: bytes,
                 dst_port: int, src_port: int, now: float) -> str | None:
        which = self.owns(dst_port, src_port)
        if which == "enip":
            self.enip.feed(family, src, dst, payload, dst_port, src_port, now)
        elif which == "codesys":
            self.codesys.feed(family, src, dst, payload, dst_port, src_port, now)
        return which

    # -- output ------------------------------------------------------------
    @property
    def findings(self):
        return list(self.enip.findings) + list(self.codesys.findings)

    def arm_summary(self) -> dict:
        return {"enip": self.enip.arm_summary(),
                "codesys": self.codesys.arm_summary()}
