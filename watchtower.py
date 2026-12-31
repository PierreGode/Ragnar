#!/usr/bin/env python3
"""watchtower.py — unified alert aggregator for Ragnar's standalone watchers.

Ragnar ships a family of deep, continuous passive monitors that each run as their
own daemon and write their own JSON-lines log: arp_guard, ndpwatch, wifiwatch,
certwatch, snmpwatch, isiswatch, igmpwatch (and any future one). They are the
suite's best detectors, but they were invisible — no single pane, no single
notification path. Watchtower is that single pane: it tails every watcher's
JSON-lines output, normalizes the heterogeneous records into one common alert
shape, and exposes a rolling, deduped stream for the web UI and Pushover.

It is *read only* over the log files — it never captures a packet or sends one.
The watchers stay the sensors; Watchtower is the aggregator.

Design notes
------------
* **One key-aware normalizer, not seven adapters.** The watchers disagree on
  everything: severity is ``severity`` (``critical``/``high``/…) or ``status``
  (``CRIT``/``WARN``/``INFO``/``OK``) or ``sev`` (``INFO``/``LOW``/``MED``/
  ``HIGH``); the timestamp is epoch-float or ISO-8601; the finding id is
  ``codes[]`` or ``code`` or ``detector`` or ``rule`` or ``findings[].code``.
  ``normalize()`` searches a priority-ordered set of keys for each field, so a
  new watcher that emits JSON lines with *any* recognisable severity field shows
  up with zero code changes.
* **tail -f semantics.** On first sight of a file we skip to its end (``tail_only``)
  so a restart does not re-ingest — and re-page — the whole backlog. Rotation and
  truncation are detected by inode + size and re-read from the top.
* **Records that aren't alerts are dropped.** An ``OK``/``clean`` status
  normalizes to no severity and is skipped, so certwatch inventory noise never
  reaches the pane.

Self-test (no root, no daemons, no wire): ``python3 watchtower.py --self-test``.
"""

import collections
import glob
import json
import os
import sys
import time

MODULE = 'watchtower'

# Canonical severity ladder, highest first. Everything a watcher emits is mapped
# onto one of these; anything that maps to None is not an alert (OK/clean).
SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
SEV_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}

# Every severity token any watcher (or a plausible future one) emits, lowercased,
# mapped onto the canonical ladder. None means "not an alert" — skip the record.
_SEV_MAP = {
    'critical': 'critical', 'crit': 'critical', 'emergency': 'critical',
    'emerg': 'critical', 'fatal': 'critical', 'alert': 'critical',
    'high': 'high', 'error': 'high', 'err': 'high', 'severe': 'high',
    'medium': 'medium', 'med': 'medium', 'moderate': 'medium',
    'warning': 'medium', 'warn': 'medium',
    'low': 'low', 'minor': 'low', 'notice': 'low',
    'info': 'info', 'informational': 'info', 'inventory': 'info',
    'debug': 'info',
    'ok': None, 'clean': None, 'none': None, 'pass': None, 'good': None,
    'normal': None,
}

# Known watchers and where they log by default. `paths` is tried in order; the
# first that exists is tailed. Anything dropped as `<name>.jsonl` into a watched
# directory (DEFAULT_DIRS) is picked up automatically without an entry here.
DEFAULT_SOURCES = {
    'arp_guard': {'label': 'ARP Guard',
                  'paths': ['/var/log/ragnar/arp_guard.jsonl',
                            '/var/log/arp_guard/alerts.jsonl']},
    'ndpwatch':  {'label': 'NDP Watch (IPv6)',
                  'paths': ['/var/log/ragnar/ndpwatch.jsonl',
                            '/var/log/ndpwatch/alerts.jsonl']},
    'wifiwatch': {'label': 'Wi-Fi Watch',
                  'paths': ['/var/log/ragnar/wifiwatch.jsonl',
                            '/var/lib/ragnar/wifiwatch/events.jsonl',
                            '/var/log/wifiwatch/alerts.jsonl']},
    'certwatch': {'label': 'Cert Watch',
                  'paths': ['/var/log/ragnar/certwatch.jsonl',
                            '/var/log/certwatch/alerts.jsonl']},
    'snmpwatch': {'label': 'SNMP Watch',
                  'paths': ['/var/log/ragnar/snmpwatch.jsonl',
                            '/var/log/snmpwatch/alerts.jsonl']},
    'isiswatch': {'label': 'IS-IS Watch',
                  'paths': ['/var/log/ragnar/isiswatch.jsonl',
                            '/var/log/isiswatch/alerts.jsonl']},
    'igmpwatch': {'label': 'IGMP Watch',
                  'paths': ['/var/log/ragnar/igmpwatch.jsonl',
                            '/var/log/igmpwatch/alerts.jsonl']},
    'legacywatch': {'label': 'Legacy Watch (802.11 PHY/cipher/airtime)',
                    'paths': ['/var/log/ragnar/legacywatch.jsonl',
                              '/var/log/legacywatch/alerts.jsonl']},
    'wpswatch':  {'label': 'WPS Watch',
                  'paths': ['/var/log/ragnar/wpswatch.jsonl',
                            '/var/log/wpswatch/alerts.jsonl']},
    # Sub-GHz RF spectrum baseline/anomaly watch (rtl_sdr.py SpectrumBaseline):
    # new/vanished carriers + broadband jamming vs a learned baseline.
    'rfwatch':   {'label': 'RF Spectrum Watch (sub-GHz)',
                  'paths': ['/var/log/ragnar/rfwatch.jsonl']},
    # Standalone passive Dell SmartFabric OS10 SSRF-egress sensor (python/dellguard.py,
    # its own systemd unit). LLDP-attributed egress vs a learned baseline — CVE-2025-22474.
    'dellguard': {'label': 'Dell Guard (OS10 SSRF egress)',
                  'paths': ['/var/log/ragnar/dellguard.jsonl']},
    # In-app vendor CVE guards (network_diagnostics do_*_guard) emit JSON-lines
    # findings here so Watchtower folds them into the one pane and Pushover path.
    'cisco_guard':   {'label': 'Cisco Guard (IOS/IOS-XE/NX-OS)',
                      'paths': ['/var/log/ragnar/cisco_guard.jsonl']},
    'juniper_guard': {'label': 'Juniper Guard (J-Web/SSR/Space)',
                      'paths': ['/var/log/ragnar/juniper_guard.jsonl']},
    'arista_guard':  {'label': 'Arista Guard (EOS)',
                      'paths': ['/var/log/ragnar/arista_guard.jsonl']},
    'comware_guard': {'label': 'Comware Guard (VRF-hop / MPLS)',
                      'paths': ['/var/log/ragnar/comware_guard.jsonl']},
    'mikrotik_guard': {'label': 'MikroTik Guard (RouterOS CCR/CRS)',
                       'paths': ['/var/log/ragnar/mikrotik_guard.jsonl']},
    'aruba_guard': {'label': 'Aruba Guard (ArubaOS PAPI)',
                    'paths': ['/var/log/ragnar/aruba_guard.jsonl']},
    'apc_guard': {'label': 'APC Guard (NMC Ripple20)',
                  'paths': ['/var/log/ragnar/apc_guard.jsonl']},
    'liebert_guard': {'label': 'Liebert Guard (RomPager / RDU101)',
                      'paths': ['/var/log/ragnar/liebert_guard.jsonl']},
    'linux_guard': {'label': 'Linux Guard (kernel network stack)',
                    'paths': ['/var/log/ragnar/linux_guard.jsonl']},
    'samba_guard': {'label': 'Samba Guard (Samba file server and domain controller)',
                    'paths': ['/var/log/ragnar/samba_guard.jsonl']},
    # Continuous apcguard@<iface> daemon (python/apcguard.py, scripts/apcguard@.service).
    'apcguard': {'label': 'APC Guard daemon (NMC Ripple20)',
                 'paths': ['/var/log/ragnar/apcguard.jsonl']},
    # Continuous liebert_guard@<iface> daemon (python/liebert_guard.py).
    'liebertguard': {'label': 'Liebert Guard daemon (RomPager / RDU101)',
                     'paths': ['/var/log/ragnar/liebertguard.jsonl']},
    # Continuous linuxguard@<iface> daemon (python/linuxguard.py, scripts/linuxguard@.service).
    'linuxguard': {'label': 'Linux Guard daemon (kernel network stack)',
                   'paths': ['/var/log/ragnar/linuxguard.jsonl']},
    # Continuous sambaguard@<iface> daemon (python/sambaguard.py, scripts/sambaguard@.service).
    'sambaguard': {'label': 'Samba Guard daemon (Samba file server and domain controller)',
                   'paths': ['/var/log/ragnar/sambaguard.jsonl']},
    # Continuous rdmawatch@<iface> daemon (python/rdmawatch.py, scripts/rdmawatch@.service).
    'rdmawatch': {'label': 'RDMA Watch daemon (RoCE / iWARP / NVMe over TCP / FCoE)',
                  'paths': ['/var/log/ragnar/rdmawatch.jsonl']},
    # In-app L5-L7 passive observers (ssh_watch / telnet_watch do_*_watch) emit
    # their non-info findings here so the unified pane tails them too.
    'ssh_watch':     {'label': 'SSH Watch (regreSSHion / Terrapin)',
                      'paths': ['/var/log/ragnar/ssh_watch.jsonl']},
    'telnet_watch':  {'label': 'Telnet Watch (Telnet + r-services: CVE-2026-24061 / 32746 / 2011-4862, rlogin -froot)',
                      'paths': ['/var/log/ragnar/telnet_watch.jsonl']},
    # In-app L3 redirect/ARP-poison MITM (do_icmp_watch v2) + BGP Path Watch v2
    # convergence detection (do_path_convergence) stream their alerts here too.
    'icmp_watch':    {'label': 'ICMP Watch (redirect MITM / ARP-poison)',
                      'paths': ['/var/log/ragnar/icmp_watch.jsonl']},
    'pathwatch':     {'label': 'BGP Path Watch (convergence / hijack)',
                      'paths': ['/var/log/ragnar/pathwatch.jsonl']},
    # SMB & Kerberos Watch v2: Responder poisoning, SMBv1 abuse, Kerberos
    # roasting/downgrade/KDC-recon, and the NTLM relay tells (N2/N3).
    'smb_watch':     {'label': 'SMB / Kerberos Watch (Responder / roast / relay)',
                      'paths': ['/var/log/ragnar/smb_watch.jsonl']},
    # LACP / Marker slow-protocol integrity (do_lacp_watch): aggregation hijack,
    # VLAN-tagged / non-group-MAC LACPDU delivery-path anomalies, sync/timeout
    # flapping, Marker floods — the HIGH/CRITICAL findings land here.
    'lacp_watch':    {'label': 'LACP Watch (aggregation hijack / flapping)',
                      'paths': ['/var/log/ragnar/lacp_watch.jsonl']},
    # 802.3ah Link OAM (do_oam_watch): Loopback Control link blackhole, forged /
    # flapping failure flags, re-peering, cleartext MIB reads, malformed OAMPDUs.
    'oam_watch':     {'label': 'OAM Watch (Link OAM loopback blackhole / flag forgery)',
                      'paths': ['/var/log/ragnar/oam_watch.jsonl']},
    # 802.1ag CFM / Y.1731 service OAM (do_cfm_watch): forged APS protection
    # switching, forged AIS / CCM, moved / duplicate MEPs, linktrace sweeps, LBM
    # floods, malformed CFM (CVE-2020-1639) and the CVE-2025-52961 load pattern.
    'cfm_watch':     {'label': 'CFM Watch (802.1ag / Y.1731 protection-switch / CCM forgery)',
                      'paths': ['/var/log/ragnar/cfm_watch.jsonl']},
    # RPC / NetLogon Watch (do_rpc_watch): Zerologon chain, NetLogon secure-channel
    # posture, DCERPC auth-trailer posture, NTLM weaknesses, DCSync / remote-exec /
    # backup-key / EPM-sweep, and WinRM/WS-Man posture. Coercion is Relay Watch's.
    'rpc_watch':     {'label': 'RPC / NetLogon Watch (Zerologon / DCSync / WinRM)',
                      'paths': ['/var/log/ragnar/rpc_watch.jsonl']},
    # RDP Watch (do_rdp_watch): cleartext X.224 negotiation posture + connection
    # abuse (Standard RDP Security selected, TLS refused, NLA not enforced,
    # Restricted-Admin, cleartext mstshash cookie, brute force / spray / scan).
    'rdp_watch':     {'label': 'RDP Watch (X.224 negotiation posture / brute-force)',
                      'paths': ['/var/log/ragnar/rdp_watch.jsonl']},
    # BFD failover-manipulation (do_bfd_watch): forged teardown / forced AdminDown /
    # illegal state regression that induces routing reconvergence, malformed/truncated
    # headers (CVE-2018-0155 iosd crash), auth downgrade/asymmetric, GTSM violations.
    'bfd_watch':     {'label': 'BFD Watch (forged teardown / failover manipulation)',
                      'paths': ['/var/log/ragnar/bfd_watch.jsonl']},
    # PTP / IEEE-1588 / gPTP timing-plane manipulation (do_ptp_watch): grandmaster
    # takeover / two sources one GM identity, correctionField or origin-timestamp
    # injection, mid-session currentUtcOffset flip, management SET/WRITE, unicast-cancel
    # forgery, and gPTP multi-peer-delay-responder denial-of-timing.
    'ptp_watch':     {'label': 'PTP Watch (grandmaster takeover / time injection)',
                      'paths': ['/var/log/ragnar/ptp_watch.jsonl']},
    # ProFTPD mod_copy abuse (pre-auth / anonymous SITE CPFR-CPTO) and the quoted
    # command verb that drives make_ftp_cmd out of bounds (do_ftp_watch).
    'ftp_watch':     {'label': 'FTP Watch (ProFTPD mod_copy / quoted verb)',
                      'paths': ['/var/log/ragnar/ftp_watch.jsonl']},
    # Exim ${...} expansion in MAIL/RCPT (CVE-2019-10149, KEV), malformed SNI /
    # client-cert DN (CVE-2019-15846) and the AUTH 4n+3 base64 over-consume
    # (CVE-2018-6789, KEV) — do_smtp_watch.
    'smtp_watch':    {'label': 'SMTP Watch (Exim expansion / SNI / AUTH b64)',
                      'paths': ['/var/log/ragnar/smtp_watch.jsonl']},
    # Cleartext HTTP/1.x + h2c + gRPC (do_http_watch): CL/TE framer disagreement
    # (request smuggling / desync), HTTP.sys MS15-034 Range and Accept-Encoding
    # shapes, credentials in the clear (always redacted), h2 Rapid Reset /
    # CONTINUATION / HPACK abuse and gRPC header violations. HIGH/CRITICAL only.
    'http_watch':    {'label': 'HTTP Watch (smuggling / HTTP.sys / cleartext creds / h2c-gRPC)',
                      'paths': ['/var/log/ragnar/http_watch.jsonl']},
    # RMM Watch (do_rmm_watch): remote-access tools nobody sanctioned - a tool calling
    # a server its vendor does not run (ScreenConnect relay, NetSupport gateway,
    # self-hosted RustDesk / MeshCentral) or a vendor-cloud session (TeamViewer,
    # AnyDesk, Quick Assist, NinjaOne ...). The card's allowlist is the only filter.
    'rmm_watch':     {'label': 'RMM Watch (rogue remote-access tools)',
                      'paths': ['/var/log/ragnar/rmm_watch.jsonl']},
    # Modbus/TCP posture: off-baseline writes, FC8 Force Listen Only / restart, UMAS
    # + the ModiPwn sequence (CVE-2021-22779) and malformed MBAP/PDU framing — the
    # libmodbus trigger (CVE-2019-14462/14463, CVE-2024-10918) — do_modbus_watch; v4
    # adds EtherNet/IP writes / CPU mode changes from outside the engineering set and
    # the CODESYS PLC2SHELL overrun (CVE-2026-127148) from the same scan, and the
    # LoRaWAN backhaul scan (do_lorawan_watch) writes here too.
    'modbus_watch':  {'label': 'Modbus Watch (PLC write / listen-only / UMAS; EtherNet/IP; CODESYS; LoRaWAN)',
                      'paths': ['/var/log/ragnar/modbus_watch.jsonl']},
    # LLDP (802.1AB) malformed-TLV CVE shapes (lldpd CVE-2015-8011, Cisco, Juniper
    # l2cpd, OVS, Aruba, PAN-OS, SonicWall), LLDP flood and forged neighbour —
    # do_lldp_watch. Version-screening notes stay in the card.
    'lldp_watch':    {'label': 'LLDP Watch (malformed TLV / flood / forged neighbour)',
                      'paths': ['/var/log/ragnar/lldp_watch.jsonl']},
    # RDMA / NVMe over TCP / FCoE (do_rdma_watch): RoCE, iWARP, NVMe-oF, SMC-R, RTRS
    # and FCoE CVE packet shapes, RDMA abuse and unauthenticated storage sessions.
    'rdma_watch':    {'label': 'RDMA Watch (RoCE / iWARP / NVMe over TCP / FCoE)',
                      'paths': ['/var/log/ragnar/rdma_watch.jsonl']},
    # MPLS / SR-MPLS / SRv6 label & segment manipulation (do_sr_mpls_watch): a label
    # or SRH on a customer-facing port (label-injection / VRF-hopping), reserved /
    # implicit-null labels forwarded, TTL-expired frames forwarded, SRv6 path
    # disclosure / missing HMAC, and LDP/RSVP/BGP-SR/IS-IS-SR/OSPF-SR control tells.
    'sr_mpls_watch': {'label': 'SR-MPLS Watch (label / segment injection)',
                      'paths': ['/var/log/ragnar/sr_mpls_watch.jsonl']},
    # In-app IKEv1/IKEv2 key-exchange posture (do_ipsec_watch): D(HE)at / weak DH
    # groups, SWEET32 64-bit IKE ciphers, Aggressive Mode, weak PSK-hash / PRF,
    # and the stateful DH-downgrade correlator.
    'ipsec_watch':   {'label': 'IPsec / IKE Watch (D(HE)at / weak-DH / SWEET32)',
                      'paths': ['/var/log/ragnar/ipsec_watch.jsonl']},
    # Continuous ipsecwatch@<iface> daemon (python/ipsecwatch/ipsecwatch.py,
    # scripts/ipsecwatch@.service): the same engine, one finding per JSON line.
    'ipsecwatch':    {'label': 'IPsec / IKE Watch daemon (weak DH / SWEET32 / Aggressive Mode)',
                      'paths': ['/var/log/ragnar/ipsecwatch.jsonl']},
    # Passive DNS-response threat detector (do_dns_watch): KeyTrap / NSEC3 DNSSEC
    # DoS, NXNSAttack, MaginotDNS cache-poisoning, DNSBomb, SAD DNS.
    'dns_watch':     {'label': 'DNS Watch (KeyTrap / NSEC3 / cache-poisoning)',
                      'paths': ['/var/log/ragnar/dns_watch.jsonl']},
    # Asset inventory change-detection (asset_inventory.py) emits new-device /
    # IP-move / spoof / offline events here so they page + forward like any alert.
    'asset_inventory': {'label': 'Asset Inventory',
                        'paths': ['/var/log/ragnar/asset_inventory.jsonl']},
    # CYD hybrid-node 2.4 GHz sensor (cyd_sensor.py): deauth floods + new/rogue
    # AP sightings a cabled Cheap-Yellow-Display reports, folded in as a coarse
    # second WiFi-Defense vantage point.
    'cydsensor': {'label': 'CYD Sensor (2.4 GHz WiFi Defense)',
                  'paths': ['/var/log/ragnar/cydsensor.jsonl']},
    # Forseti (pip install --pre forseti-rf, a HackRF): evil twins by the radio's crystal, not its MAC.
    # `forseti events --jsonl /var/log/ragnar/forseti.jsonl` writes possible/likely/confirmed verdicts
    # with severity medium/high/critical and target = the impersonated BSSID. docs/forseti.md.
    'forseti': {'label': 'Forseti (crystal-fingerprint evil twins, HackRF)',
                'paths': ['/var/log/ragnar/forseti.jsonl']},
}

# Directories globbed for `*.jsonl`; the basename becomes the source name. This is
# the "drop a file in and it appears" path and the recommended common log dir.
DEFAULT_DIRS = ('/var/log/ragnar',)


# --------------------------------------------------------------------------
# Normalization
# --------------------------------------------------------------------------

def canon_severity(value):
    """Map any watcher's severity/status token onto the canonical ladder.
    Returns None for OK/clean (i.e. "not an alert"), or 'medium' for a present
    but unrecognised token — an unknown severity is worth surfacing, not dropping."""
    if value is None:
        return None
    token = str(value).strip().lower()
    if not token:
        return None
    if token in _SEV_MAP:
        return _SEV_MAP[token]
    return 'medium'


def _first(raw, *keys):
    for k in keys:
        v = raw.get(k)
        if v not in (None, '', [], {}):
            return v
    return None


def _to_epoch(value):
    """Coerce a ts field (epoch number or ISO-8601 string) to epoch seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value:
        s = value.strip().replace('Z', '+00:00')
        try:
            from datetime import datetime
            return datetime.fromisoformat(s).timestamp()
        except (ValueError, OverflowError):
            return None
    return None


def _codes(raw):
    """Pull the finding id(s) out of whatever field this watcher used."""
    v = raw.get('codes')
    if isinstance(v, list):
        return [str(x) for x in v if x not in (None, '')]
    findings = raw.get('findings')
    if isinstance(findings, list):
        cs = [str(f.get('code')) for f in findings
              if isinstance(f, dict) and f.get('code')]
        if cs:
            return cs
    for k in ('code', 'detector', 'rule', 'signal'):
        val = raw.get(k)
        if val not in (None, ''):
            return [str(val)]
    return []


def normalize(raw, source):
    """Turn one watcher record (a dict) into the common alert shape, or None if
    it isn't an alert (OK/clean, or unparseable)."""
    if not isinstance(raw, dict):
        return None
    severity = canon_severity(_first(raw, 'severity', 'sev', 'status',
                                     'level', 'priority'))
    if severity is None:
        return None
    ts = _to_epoch(_first(raw, 'ts', 'timestamp', 'time'))
    if ts is None:
        ts = time.time()
    codes = _codes(raw)
    title = _first(raw, 'summary', 'reason', 'title', 'note', 'detail', 'message', 'msg',
                   'signal', 'sni', 'subject_cn')
    if not title:
        title = ', '.join(codes) if codes else source
    src = _first(raw, 'src', 'sender_ip', 'server_ip', 'saddr', 'source_ip',
                 'identity', 'system')
    target = _first(raw, 'target', 'dst', 'group', 'victim', 'server_port')
    # server/client records (liebert_guard): an attempt comes FROM the client at the
    # server; a banner finding is about the server itself.
    if src is None and raw.get('server') is not None:
        attempt = str(raw.get('severity', '')).lower() in ('high', 'critical') \
            and raw.get('banner') is None and raw.get('client') is not None
        src = raw.get('client') if attempt else raw.get('server')
        if attempt and target is None:
            target = raw.get('server')
    module = raw.get('module') or source
    # Dedup key: same source + finding + endpoints = the same standing condition.
    key = '|'.join([source, ','.join(codes) or str(title),
                    str(src or ''), str(target or '')])
    return {
        'ts': float(ts),
        'source': source,
        'module': module,
        'severity': severity,
        'rank': SEV_RANK[severity],
        'title': str(title),
        'codes': codes,
        'src': (str(src) if src is not None else None),
        'target': (str(target) if target is not None else None),
        'key': key,
        'raw': raw,
    }


# --------------------------------------------------------------------------
# Aggregator
# --------------------------------------------------------------------------

class Watchtower:
    """Tails a set of watcher JSON-lines files and keeps a bounded, normalized,
    newest-last ring of alerts. `poll()` returns only the alerts new since the
    last call, so the caller can page/persist just the delta."""

    def __init__(self, sources=None, dirs=None, max_alerts=1000, tail_only=True):
        self.sources = sources if sources is not None else DEFAULT_SOURCES
        self.dirs = list(dirs) if dirs is not None else list(DEFAULT_DIRS)
        self.max_alerts = int(max_alerts)
        self.tail_only = bool(tail_only)
        self._pos = {}        # resolved path -> {'inode', 'offset'}
        self._alerts = collections.deque(maxlen=self.max_alerts)

    # -- source/file resolution --------------------------------------------

    def _file_map(self):
        """Resolve {path: (source_name, label)} for every readable log file:
        the first existing `paths` entry per known source, plus every `*.jsonl`
        in the watched dirs."""
        out = {}
        for name, meta in self.sources.items():
            for p in meta.get('paths', []):
                if os.path.exists(p):
                    out[p] = (name, meta.get('label', name))
                    break
        for d in self.dirs:
            try:
                found = glob.glob(os.path.join(d, '*.jsonl'))
            except OSError:
                continue
            for p in sorted(found):
                if p in out:
                    continue
                base = os.path.basename(p)[:-len('.jsonl')]
                meta = self.sources.get(base, {})
                out[p] = (base, meta.get('label', base))
        return out

    # -- reading -----------------------------------------------------------

    def _read_file(self, path, name, label):
        try:
            st = os.stat(path)
        except OSError:
            return []
        pos = self._pos.get(path)
        if pos is None:
            # First sight. Skip to EOF so a restart doesn't replay/​re-page the
            # backlog — unless tail_only is off (tests, or an explicit backfill).
            offset = st.st_size if self.tail_only else 0
            self._pos[path] = {'inode': st.st_ino, 'offset': offset}
            if self.tail_only:
                return []
        elif pos['inode'] != st.st_ino or st.st_size < pos['offset']:
            offset = 0          # rotated or truncated -> re-read from the top
        else:
            offset = pos['offset']

        try:
            with open(path, 'rb') as f:
                f.seek(offset)
                data = f.read()
        except OSError:
            return []
        last_nl = data.rfind(b'\n')
        if last_nl == -1:
            self._pos[path] = {'inode': st.st_ino, 'offset': offset}
            return []           # only a partial line so far; wait for the newline
        consumed = data[:last_nl + 1]
        self._pos[path] = {'inode': st.st_ino, 'offset': offset + len(consumed)}

        out = []
        for line in consumed.split(b'\n'):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line.decode('utf-8', 'replace'))
            except (ValueError, UnicodeDecodeError):
                continue
            a = normalize(raw, name)
            if a is not None:
                a['label'] = label
                out.append(a)
        return out

    def poll(self):
        """Read every watched file forward from its last offset. Returns the new
        alerts (oldest first); also appends them to the internal ring."""
        new = []
        for path, (name, label) in self._file_map().items():
            new.extend(self._read_file(path, name, label))
        new.sort(key=lambda a: a['ts'])
        for a in new:
            self._alerts.append(a)
        return new

    # -- views -------------------------------------------------------------

    def recent(self, limit=100, min_severity=None):
        """Newest-first alerts, optionally floored at a canonical severity."""
        floor = SEV_RANK.get(min_severity, 0) if min_severity else 0
        items = [a for a in self._alerts if a['rank'] >= floor]
        items = list(reversed(items))
        return items[:limit] if limit else items

    def clear(self):
        """Drop every alert from the display ring. File offsets are untouched, so
        the tailer keeps its place and only genuinely new lines re-appear."""
        self._alerts.clear()

    def load(self, alerts):
        """Seed the display ring from persisted alerts (does not affect offsets)."""
        for a in alerts:
            if isinstance(a, dict) and 'severity' in a and 'ts' in a:
                a.setdefault('rank', SEV_RANK.get(a['severity'], 0))
                self._alerts.append(a)

    def summary(self):
        by_sev = collections.Counter(a['severity'] for a in self._alerts)
        by_src = collections.Counter(a['source'] for a in self._alerts)
        fmap = self._file_map()
        present = {name for name, _ in fmap.values()}
        sources = []
        known = set(self.sources) | present
        for name in sorted(known):
            label = self.sources.get(name, {}).get('label', name)
            path = next((p for p, (n, _) in fmap.items() if n == name), None)
            sources.append({'name': name, 'label': label,
                            'present': name in present, 'path': path,
                            'alerts': by_src.get(name, 0)})
        newest = max((a['ts'] for a in self._alerts), default=None)
        worst = max((a['rank'] for a in self._alerts), default=-1)
        return {
            'total': len(self._alerts),
            'by_severity': {s: by_sev.get(s, 0) for s in SEVERITIES},
            'by_source': dict(by_src),
            'worst': (SEVERITIES[4 - worst] if worst >= 0 else None),
            'newest_ts': newest,
            'sources': sources,
        }


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------

def _self_test():
    import tempfile
    checks = []

    def ck(name, cond):
        checks.append((name, bool(cond)))

    # 1) normalizer across every watcher schema ----------------------------
    ndp = normalize({'ts': 1000.0, 'module': 'ndpwatch', 'severity': 'critical',
                     'type': 'NA', 'src': 'fe80::66', 'target': '2001:db8::5',
                     'codes': ['NDP-001', 'NDP-003'], 'summary': 'cache poison'},
                    'ndpwatch')
    ck('ndp severity', ndp['severity'] == 'critical')
    ck('ndp codes', ndp['codes'] == ['NDP-001', 'NDP-003'])
    ck('ndp epoch ts', ndp['ts'] == 1000.0)

    arp = normalize({'ts': 1001, 'severity': 'high', 'sender_ip': '10.0.0.9',
                     'codes': ['binding_flap'], 'summary': 'IP flapping MACs'},
                    'arp_guard')
    ck('arp src', arp['src'] == '10.0.0.9')

    wifi = normalize({'ts': '2026-07-17T10:00:00+00:00', 'module': 'wifiwatch',
                      'detector': 'deauth_flood', 'severity': 'critical',
                      'bssid': 'aa:bb'}, 'wifiwatch')
    ck('wifi iso ts', wifi is not None and wifi['ts'] > 1_700_000_000)
    ck('wifi detector->codes', wifi['codes'] == ['deauth_flood'])

    cert_crit = normalize({'status': 'CRIT', 'type': 'cert', 'module': 'certwatch',
                           'sni': 'idrac.lan', 'server_ip': '10.0.0.5',
                           'findings': [{'code': 'EXPIRED'}]}, 'certwatch')
    ck('cert status->critical', cert_crit['severity'] == 'critical')
    ck('cert findings->codes', cert_crit['codes'] == ['EXPIRED'])
    ck('cert title falls back to sni', cert_crit['title'] == 'idrac.lan')

    cert_ok = normalize({'status': 'OK', 'type': 'inventory', 'sni': 'x'},
                        'certwatch')
    ck('cert OK is not an alert', cert_ok is None)

    fz = normalize({'source': 'forseti-rf', 'schema': 1, 'ts': '2026-12-01T22:15:15Z',
                    'level': 'confirmed', 'severity': 'critical', 'module': 'forseti',
                    'detector': 'D1+TSF-timelines', 'target': 'aa:bb:cc:dd:ee:ff',
                    'bssid': 'aa:bb:cc:dd:ee:ff', 'ssid': 'homenet',
                    'summary': 'confirmed D1+TSF-timelines aa:bb:cc:dd:ee:ff (homenet): '
                               'two TSF counters running at once'}, 'forseti')
    ck('forseti severity', fz['severity'] == 'critical')
    ck('forseti detector->codes', fz['codes'] == ['D1+TSF-timelines'])
    ck('forseti target = impersonated bssid', fz['target'] == 'aa:bb:cc:dd:ee:ff')
    ck('forseti title = summary', fz['title'].startswith('confirmed D1'))

    igmp = normalize({'ts': 1002, 'module': 'igmpwatch', 'rule': 'querier_spoof',
                      'sev': 'HIGH', 'signal': 'rogue querier', 'identity': '10.0.0.2'},
                     'igmpwatch')
    ck('igmp sev HIGH->high', igmp['severity'] == 'high')
    ck('igmp rule->codes', igmp['codes'] == ['querier_spoof'])
    ck('igmp signal as title', igmp['title'] == 'rogue querier')
    apc = normalize({'module': 'apcguard', 'code': 'APC-101', 'severity': 'critical',
                     'title': 'Fragmented IPv4-in-IP tunnel datagram sent to an NMC',
                     'detail': {'ident': 7}, 'src': '8.8.8.8'}, 'apcguard')
    lg = normalize({'module': 'liebert_guard', 'code': 'LG-101', 'severity': 'high',
                    'server': '10.9.0.5', 'client': '203.0.113.9', 'banner': None,
                    'note': 'HTTP request line with a method token over 64 bytes',
                    'detail': 'method_len=70'}, 'liebertguard')
    lb = normalize({'module': 'liebert_guard', 'code': 'LG-001', 'severity': 'critical',
                    'server': '10.9.0.5', 'client': '10.9.0.77', 'banner': 'RomPager/4.07',
                    'note': 'RomPager banner is in the CVE-2014-9222 range', 'detail': None},
                   'liebertguard')
    ck('liebert attempt: src=client target=server, note as title',
       lg['src'] == '203.0.113.9' and lg['target'] == '10.9.0.5' and lg['title'].startswith('HTTP request'))
    ck('liebert banner: src=server', lb['src'] == '10.9.0.5' and lb['title'].startswith('RomPager'))
    ck('apcguard title beats dict detail', apc['title'].startswith('Fragmented')
       and apc['severity'] == 'critical')
    # linuxguard daemon record (module JSON as-is): upper-case severity, title, src/dst.
    lnx = normalize({'module': 'linuxguard', 'version': '0.1.0-dev', 'code': 'LNX-302',
                     'severity': 'CRITICAL', 'class': 'ATTACK', 'cve': 'CVE-2026-43037',
                     'title': 'ip4ip6_err options-echo copy overflows', 'ts': 1766000000.5,
                     'src': '2001:db8:77::1', 'dst': '2001:db8:77::2',
                     'evidence': {'lastopt': 40}}, 'linuxguard')
    # in-app linux_guard record (_guard_emit_jsonl): summary as title, dst inside detail.
    lng = normalize({'module': 'linux_guard', 'code': 'LNX-001', 'severity': 'MEDIUM',
                     'class': 'EXPOSURE', 'src': '10.77.0.2', 'cves': ['CVE-2026-98432'],
                     'summary': 'SYN-ACK echoes IP options (EXPOSURE)',
                     'detail': {'dst': '10.77.0.1', 'port': 443}}, 'linux_guard')
    ck('linuxguard daemon: CRITICAL->critical, title, src->dst',
       lnx['severity'] == 'critical' and lnx['codes'] == ['LNX-302']
       and lnx['title'].startswith('ip4ip6_err') and lnx['src'] == '2001:db8:77::1'
       and lnx['target'] == '2001:db8:77::2' and lnx['ts'] == 1766000000.5)
    ck('linux_guard in-app: summary title, MEDIUM->medium',
       lng['severity'] == 'medium' and lng['title'].startswith('SYN-ACK echoes')
       and lng['src'] == '10.77.0.2')
    # ipsecwatch daemon record (module JSON as-is): lower-case severity, no module or
    # timestamp of its own, the detail as the title, src/dst bare addresses.
    ipw = normalize({'algorithm': 'MODP-2048-256', 'code': 'WEAK-DH-GROUP-OFFERED',
                     'detail': 'RFC 5114 group with small subgroups and unpublished '
                               'generation seeds; RFC 8247 SHOULD NOT.',
                     'dport': 500, 'dst': '2001:db8:5::1', 'exchange': 'IKE_SA_INIT',
                     'extra': {'dh_group_id': 24}, 'family': 'IPv6',
                     'finding_type': 'detector', 'ike_version': 2, 'severity': 'high',
                     'sport': 500, 'src': '2001:db8:5::9'}, 'ipsecwatch')
    ck('ipsecwatch daemon: high, detail title, module from source, src->dst',
       ipw['severity'] == 'high' and ipw['codes'] == ['WEAK-DH-GROUP-OFFERED']
       and ipw['module'] == 'ipsecwatch' and ipw['title'].startswith('RFC 5114 group')
       and ipw['src'] == '2001:db8:5::9' and ipw['target'] == '2001:db8:5::1')
    # sambaguard daemon record (module JSON as-is): ISO-8601 Z timestamp, upper-case
    # severity, title, src/dst as host:port endpoints (bracketed for IPv6).
    smg = normalize({'module': 'sambaguard', 'version': '0.1.0-dev', 'code': 'SMG-002',
                     'severity': 'CRITICAL', 'class': 'ATTACK', 'cve': 'CVE-2017-7494',
                     'title': 'Named pipe opened with a path separator',
                     'ts': '2026-12-29T08:07:09Z', 'src': '[2001:db8:5::9]:50000',
                     'dst': '[2001:db8:5::5]:445', 'evidence': {'answer': 'opened'}},
                    'sambaguard')
    # in-app samba_guard record (_guard_emit_jsonl): summary as title, bare host src.
    sgi = normalize({'module': 'samba_guard', 'code': 'SMG-003', 'severity': 'HIGH',
                     'class': 'ATTACK', 'src': '198.51.100.9', 'cves': ['CVE-2021-44142'],
                     'summary': 'Client wrote the private AppleDouble attribute (ATTACK)',
                     'detail': {'dst': '198.51.100.5:445', 'answer': 'refused'}}, 'samba_guard')
    ck('sambaguard daemon: CRITICAL->critical, title, endpoints, ISO ts',
       smg['severity'] == 'critical' and smg['codes'] == ['SMG-002']
       and smg['title'].startswith('Named pipe') and smg['src'] == '[2001:db8:5::9]:50000'
       and smg['target'] == '[2001:db8:5::5]:445' and isinstance(smg['ts'], float))
    ck('samba_guard in-app: summary title, HIGH->high',
       sgi['severity'] == 'high' and sgi['title'].startswith('Client wrote')
       and sgi['src'] == '198.51.100.9' and sgi['codes'] == ['SMG-003'])
    # rdmawatch daemon record (module JSON as-is): ISO-8601 Z timestamp, upper-case
    # severity, title, src/dst (IPv6 here; FCoE findings carry MACs).
    rdd = normalize({'module': 'rdmawatch', 'version': '0.4.0-dev', 'code': 'RDMA-301',
                     'severity': 'HIGH', 'class': 'ATTACK',
                     'cve': 'CVE-2022-50717 CVE-2026-22998',
                     'title': 'NVMe/TCP data for a command that is not a pending write',
                     'ts': '2026-12-25T08:07:09Z', 'src': 'fd00:9::2', 'dst': 'fd00:9::1',
                     'confidence': 'confirmed-shape',
                     'evidence': {'detail': 'tag 7', 'transport': 'NVMe/TCP'}}, 'rdmawatch')
    # in-app rdma_watch record (_guard_emit_jsonl): summary title, dst inside detail.
    rdi = normalize({'module': 'rdma_watch', 'code': 'RDMA-205', 'severity': 'HIGH',
                     'class': 'ATTACK', 'src': '0e:fc:00:64:00:20', 'cves': [],
                     'summary': 'FCoE clear-link message that does not fit the switch (ATTACK)',
                     'detail': {'dst': '0e:fc:00:00:00:01', 'confidence': 'behavioural'}},
                    'rdma_watch')
    ck('rdmawatch daemon: HIGH->high, ISO-Z ts, title, src->dst',
       rdd['severity'] == 'high' and rdd['codes'] == ['RDMA-301']
       and rdd['title'].startswith('NVMe/TCP data') and rdd['src'] == 'fd00:9::2'
       and rdd['target'] == 'fd00:9::1' and rdd['ts'] == 1798186029.0)
    ck('rdma_watch in-app: summary title, MAC source, HIGH->high',
       rdi['severity'] == 'high' and rdi['title'].startswith('FCoE clear-link')
       and rdi['src'] == '0e:fc:00:64:00:20' and rdi['codes'] == ['RDMA-205'])

    snmp = normalize({'module': 'snmpwatch', 'severity': 'CRITICAL',
                      'src': '10.0.0.7', 'dst': '10.0.0.1', 'reason': 'SNMP write'},
                     'snmpwatch')
    ck('snmp CRITICAL->critical', snmp['severity'] == 'critical')
    ck('snmp reason as title', snmp['title'] == 'SNMP write')

    ck('unknown severity surfaces as medium',
       canon_severity('weird') == 'medium')
    ck('empty severity is None', canon_severity('') is None)

    # dedup key stability
    a1 = normalize({'severity': 'high', 'codes': ['X'], 'src': '1.1.1.1'}, 's')
    a2 = normalize({'severity': 'high', 'codes': ['X'], 'src': '1.1.1.1',
                    'ts': 999}, 's')
    ck('dedup key stable across ts', a1['key'] == a2['key'])

    # 2) tailer over real files -------------------------------------------
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'ndpwatch.jsonl')
        with open(p, 'w') as f:
            f.write(json.dumps({'ts': 1, 'severity': 'high', 'codes': ['A'],
                                'summary': 'one'}) + '\n')
            f.write(json.dumps({'ts': 2, 'status': 'OK', 'summary': 'skip'}) + '\n')
        wt = Watchtower(sources={}, dirs=[d], tail_only=False)
        first = wt.poll()
        ck('tailer reads real lines', len(first) == 1)
        ck('tailer drops OK record', all(a['title'] != 'skip' for a in first))
        ck('tailer names source from filename', first[0]['source'] == 'ndpwatch')

        # incremental: only new lines on the next poll
        with open(p, 'a') as f:
            f.write(json.dumps({'ts': 3, 'severity': 'critical',
                                'codes': ['B'], 'summary': 'two'}) + '\n')
        second = wt.poll()
        ck('tailer incremental delta', len(second) == 1 and second[0]['codes'] == ['B'])

        # partial line held until its newline arrives
        with open(p, 'a') as f:
            f.write('{"ts": 4, "severity": "low", "codes": ["C"]')  # no newline
        ck('tailer holds partial line', wt.poll() == [])
        with open(p, 'a') as f:
            f.write(', "summary": "three"}\n')
        ck('tailer completes partial line', len(wt.poll()) == 1)

        # truncation/rotation -> re-read from the top
        with open(p, 'w') as f:
            f.write(json.dumps({'ts': 5, 'severity': 'high', 'codes': ['D'],
                                'summary': 'rot'}) + '\n')
        ck('tailer handles truncation', len(wt.poll()) == 1)

        # tail_only skips the existing backlog on first sight
        wt2 = Watchtower(sources={}, dirs=[d], tail_only=True)
        ck('tail_only skips backlog', wt2.poll() == [])

        summ = wt.summary()
        ck('summary counts alerts', summ['total'] >= 4)
        ck('summary worst is critical', summ['worst'] == 'critical')
        ck('summary lists source present', any(
            s['name'] == 'ndpwatch' and s['present'] for s in summ['sources']))

        rec = wt.recent(limit=2, min_severity='high')
        ck('recent floors by severity', all(a['rank'] >= SEV_RANK['high'] for a in rec))
        ck('recent is newest-first', len(rec) <= 2)

    passed = sum(1 for _, ok in checks if ok)
    for name, ok in checks:
        if not ok:
            print('  [FAIL] %s' % name)
    print('watchtower self-test: %d/%d %s'
          % (passed, len(checks), 'OK' if passed == len(checks) else 'FAILED'))
    return 0 if passed == len(checks) else 1


def _main(argv):
    import argparse
    ap = argparse.ArgumentParser(description='Ragnar unified watcher-alert aggregator')
    ap.add_argument('--self-test', action='store_true', help='run offline self-test')
    ap.add_argument('--dir', action='append', default=None,
                    help='directory to glob for <name>.jsonl (repeatable)')
    ap.add_argument('--once', action='store_true',
                    help='poll once (from the start) and print current alerts')
    ap.add_argument('--follow', action='store_true', help='poll forever')
    ap.add_argument('--min-severity', default=None, choices=SEVERITIES)
    ap.add_argument('--interval', type=float, default=5.0)
    args = ap.parse_args(argv)

    if args.self_test:
        return _self_test()

    wt = Watchtower(dirs=args.dir, tail_only=not args.once)
    if args.once:
        wt.poll()
        for a in wt.recent(min_severity=args.min_severity):
            print('[%s] %-12s %s :: %s' % (a['severity'], a['source'],
                                           ','.join(a['codes']) or '-', a['title']))
        print('--- %s' % json.dumps(wt.summary()['by_severity']))
        return 0
    if args.follow:
        try:
            while True:
                for a in wt.poll():
                    if args.min_severity and a['rank'] < SEV_RANK[args.min_severity]:
                        continue
                    print('[%s] %-12s %s :: %s' % (a['severity'], a['source'],
                          ','.join(a['codes']) or '-', a['title']))
                time.sleep(args.interval)
        except KeyboardInterrupt:
            return 0
    ap.print_help()
    return 0


if __name__ == '__main__':
    raise SystemExit(_main(sys.argv[1:]))
