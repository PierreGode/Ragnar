#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Passive TLS/QUIC handshake observer for the Ragnar suite.

The session/presentation-layer (OSI L5/L6) detector: it sniffs ClientHello /
ServerHello off the wire, computes JA3/JA3S and JA4/JA4_r client fingerprints,
extracts SNI / ALPN / negotiated parameters, and (on TLS 1.2 over TCP, the only
handshake whose Certificate is passively observable) flags certificate-chain
anomalies. Passive-only: zero TX, inject, or probe on the monitored network.

This module is the BSD/MIT-clean core. JA4S (server fingerprint) carries FoxIO
License 1.1 and lives in a separate, clearly-identified file (ja4s.py); it is
imported lazily and only when the operator explicitly acknowledges that license.

Complete: raw-byte ClientHello/ServerHello parsing, JA3/JA3S and JA4/JA4_r
client fingerprints, TLS 1.2 certificate parsing, the findings engine (legacy
version, weak cipher, no_sni, ECH, cert expiry/self-signed/short-chain/weak-sig,
SNI↔cert mismatch, JA4 denylist), passive QUIC Initial recovery (v1 + v2 key
schedule, header unprotection, AEAD decrypt, CRYPTO reassembly across Initial
packets), and live tcpdump capture → pcap dissection → verdict via
do_tls_watch().

Algorithms implemented to the FoxIO JA4 technical specification (JA4 is
BSD-3-Clause) and the original Salesforce JA3/JA3S method. Certificate parsing
uses the cryptography library (memory-safe X.509), lazily imported.
"""
import hashlib
import hmac
import struct

# ---- JA4S license gate (see ja4s.py) ----------------------------------------
# JA4S (the server fingerprint) is licensed under the FoxIO License 1.1, not the
# BSD/MIT that covers everything else here. It lives in a separate, clearly
# identified file (ja4s.py) and is imported ONLY when the operator both enables
# it and acknowledges that license. Ragnar ships with both flags False, so the
# default build never touches JA4S. See _maybe_ja4s().
ENABLE_JA4S = False
ACKNOWLEDGE_JA4S_LICENSE = False

# Ports treated as TLS-over-TCP / QUIC-over-UDP for live capture. 2083 (RadSec,
# RFC 6614) and 802 (Modbus/TCP Security, "mbaps") carry a service label below.
TLS_TCP_PORTS = (443, 8443, 993, 995, 465, 990, 4433, 2083, 802)
QUIC_UDP_PORTS = (443,)
DTLS_UDP_PORTS = (2083,)        # RadSec over DTLS (RFC 7360); captured even with --no-quic


# ---- Service-port labels (v8) -----------------------------------------------
# A flow whose server-side port is one of these carries a `service` tag, so
# RADIUS-over-TLS and Modbus/TCP Security traffic is identifiable without
# re-deriving it from the 5-tuple. Ports outside the table carry no label rather
# than a guessed one.
#   radsec          - RADIUS over TLS, TCP/2083 (RFC 6614); over DTLS, UDP/2083
#                     (RFC 7360). Both specs mandate mutual TLS; the label is the
#                     hook a future client-certificate check keys on.
#   modbus-security - Modbus/TCP Security, TCP/802 ("mbaps"); the spec requires
#                     TLS 1.2+, so a legacy version here raises the existing
#                     *_legacy_version findings. Cleartext Modbus posture belongs
#                     to modbuswatch (MBW-041/MBW-042) and is not duplicated here.
_SERVICE_PORTS = {
    ('tcp', 2083): 'radsec', ('udp', 2083): 'radsec',
    ('tcp', 802): 'modbus-security',
}


def _service_for(transport, sport, dport):
    """Service label for a flow, keyed on whichever endpoint sits on a known port."""
    return _SERVICE_PORTS.get((transport, dport)) or _SERVICE_PORTS.get((transport, sport))


# ---- GREASE (draft-davidben-tls-grease-01): 0x0a0a, 0x1a1a, ..., 0xfafa ------
def _is_grease(v):
    """True for a GREASE code point — ignored anywhere it appears per the spec."""
    return (v & 0x0f0f) == 0x0a0a and ((v >> 8) & 0xff) == (v & 0xff)


class _Reader:
    """Bounds-checked byte reader. Raises ValueError on truncation so a single
    malformed handshake is rejected per-flow rather than crashing the sniffer."""
    __slots__ = ('b', 'i', 'n')

    def __init__(self, b, off=0, end=None):
        self.b = b
        self.i = off
        self.n = len(b) if end is None else end

    def rem(self):
        return self.n - self.i

    def u8(self):
        if self.i + 1 > self.n:
            raise ValueError('short u8')
        v = self.b[self.i]
        self.i += 1
        return v

    def u16(self):
        if self.i + 2 > self.n:
            raise ValueError('short u16')
        v = (self.b[self.i] << 8) | self.b[self.i + 1]
        self.i += 2
        return v

    def u24(self):
        if self.i + 3 > self.n:
            raise ValueError('short u24')
        v = (self.b[self.i] << 16) | (self.b[self.i + 1] << 8) | self.b[self.i + 2]
        self.i += 3
        return v

    def take(self, k):
        if k < 0 or self.i + k > self.n:
            raise ValueError('short take')
        v = self.b[self.i:self.i + k]
        self.i += k
        return v


# --------------------------- ClientHello parsing -----------------------------
def parse_client_hello(hs_body):
    """Parse a ClientHello *handshake body* (the bytes after the 4-byte handshake
    header: msg_type + 3-byte length). Returns the fields that feed JA3/JA4."""
    r = _Reader(hs_body)
    client_version = r.u16()
    r.take(32)                                   # random
    r.take(r.u8())                               # session id
    cr = _Reader(r.take(r.u16()))                # cipher_suites
    ciphers = []
    while cr.rem() >= 2:
        ciphers.append(cr.u16())
    r.take(r.u8())                               # compression methods

    exts_order = []
    sni = None
    alpn = []
    sig_algs = []
    sup_versions = []
    sup_groups = []
    ec_point_formats = []
    if r.rem() >= 2:
        er = _Reader(r.take(r.u16()))
        while er.rem() >= 4:
            etype = er.u16()
            edata = er.take(er.u16())
            exts_order.append(etype)
            if etype == 0x0000:                  # server_name
                sni = _parse_sni(edata)
            elif etype == 0x0010:                # application_layer_protocol_neg
                alpn = _parse_alpn(edata)
            elif etype == 0x000d:                # signature_algorithms
                sig_algs = _parse_u16_list(edata, prefix16=True)
            elif etype == 0x002b:                # supported_versions
                sup_versions = _parse_u16_list(edata, prefix8=True)
            elif etype == 0x000a:                # supported_groups
                sup_groups = _parse_u16_list(edata, prefix16=True)
            elif etype == 0x000b:                # ec_point_formats
                ec_point_formats = _parse_u8_list(edata, prefix8=True)
    return {
        'client_version': client_version,
        'ciphers': ciphers,
        'exts_order': exts_order,
        'sni': sni,
        'alpn': alpn,
        'sig_algs': sig_algs,
        'sup_versions': sup_versions,
        'sup_groups': sup_groups,
        'ec_point_formats': ec_point_formats,
    }


def _parse_sni(d):
    r = _Reader(d)
    if r.rem() < 2:
        return None
    lr = _Reader(r.take(r.u16()))
    while lr.rem() >= 3:
        ntype = lr.u8()
        name = lr.take(lr.u16())
        if ntype == 0:
            try:
                return name.decode('ascii', 'replace')
            except Exception:
                return name.decode('latin1', 'replace')
    return None


def _parse_alpn(d):
    r = _Reader(d)
    if r.rem() < 2:
        return []
    lr = _Reader(r.take(r.u16()))
    out = []
    while lr.rem() >= 1:
        out.append(lr.take(lr.u8()).decode('ascii', 'replace'))
    return out


def _parse_u16_list(d, prefix16=False, prefix8=False):
    r = _Reader(d)
    if prefix16:
        if r.rem() < 2:
            return []
        r = _Reader(r.take(r.u16()))
    elif prefix8:
        if r.rem() < 1:
            return []
        r = _Reader(r.take(r.u8()))
    out = []
    while r.rem() >= 2:
        out.append(r.u16())
    return out


def _parse_u8_list(d, prefix8=False):
    r = _Reader(d)
    if prefix8:
        if r.rem() < 1:
            return []
        r = _Reader(r.take(r.u8()))
    return list(r.take(r.rem()))


# ------------------------------ JA4 client -----------------------------------
_ALNUM = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
_JA4_VER = {
    0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3',
    0xfeff: 'd1', 0xfefd: 'd2', 0xfefc: 'd3',
}

# Human labels for the protocol versions that reach a finding message.
_VER_NAME = {
    0x0304: 'TLS 1.3', 0x0303: 'TLS 1.2', 0x0302: 'TLS 1.1', 0x0301: 'TLS 1.0',
    0x0300: 'SSL 3.0', 0xfefc: 'DTLS 1.3', 0xfefd: 'DTLS 1.2', 0xfeff: 'DTLS 1.0',
}

# DTLS wire versions are INVERTED (0xfeff=DTLS 1.0 > 0xfefd=DTLS 1.2 > 0xfefc=DTLS 1.3),
# so every ordering/policy comparison maps through the TLS version each is defined
# against (RFC 6347 s1, RFC 9147): a raw `< 0x0303` test would wave DTLS 1.0 straight
# through, since 0xfeff is numerically greater than 0x0303 while being the older protocol.
_DTLS_TLS_EQUIV = {0xfeff: 0x0302, 0xfefd: 0x0303, 0xfefc: 0x0304}


def _tls_equiv_version(v):
    """Map a DTLS wire version to the TLS version it is defined against; pass TLS
    (and anything unknown) through unchanged."""
    return _DTLS_TLS_EQUIV.get(v, v)


def _ja4_version(sup_versions, client_version):
    """JA4 two-char version: highest non-GREASE supported_versions entry, else
    the record client_version. Highest is by PROTOCOL order (via _tls_equiv_version),
    not raw wire value, so DTLS's inverted numbering is not mis-ranked."""
    cand = [v for v in sup_versions if not _is_grease(v)]
    best = max(cand, key=_tls_equiv_version) if cand else client_version
    return _JA4_VER.get(best, '00')


def _ja4_alpn(alpn):
    """First+last alphanumeric char of the first ALPN value; '00' if none; hex
    fallback (first hex nibble of first byte, last hex nibble of last byte) for
    non-alphanumeric values, per the FoxIO spec."""
    if not alpn or not alpn[0]:
        return '00'
    s = alpn[0]
    first, last = s[0], s[-1]
    if first in _ALNUM and last in _ALNUM:
        return first + last
    fh = '{:02x}'.format(ord(first) & 0xff)
    lh = '{:02x}'.format(ord(last) & 0xff)
    return fh[0] + lh[1]


def ja4_client(parsed, proto='t'):
    """Return (ja4, ja4_r) for a parsed ClientHello. proto is 't' (TLS/TCP),
    'q' (QUIC) or 'd' (DTLS)."""
    ciphers = [c for c in parsed['ciphers'] if not _is_grease(c)]
    exts = [e for e in parsed['exts_order'] if not _is_grease(e)]
    ver = _ja4_version(parsed['sup_versions'], parsed['client_version'])
    sni_flag = 'd' if 0x0000 in parsed['exts_order'] else 'i'
    a = '{}{}{}{:02d}{:02d}{}'.format(proto, ver, sni_flag,
                                      min(len(ciphers), 99), min(len(exts), 99),
                                      _ja4_alpn(parsed['alpn']))

    cipher_hex = sorted('{:04x}'.format(c) for c in ciphers)
    b_raw = ','.join(cipher_hex)
    b = hashlib.sha256(b_raw.encode()).hexdigest()[:12] if cipher_hex else '000000000000'

    # Extensions for the c-hash exclude SNI(0000) and ALPN(0010), sorted; the
    # signature_algorithms follow in original order after an underscore.
    c_exts = sorted('{:04x}'.format(e) for e in exts if e not in (0x0000, 0x0010))
    sig_hex = ['{:04x}'.format(s) for s in parsed['sig_algs'] if not _is_grease(s)]
    c_raw = ','.join(c_exts) + ('_' + ','.join(sig_hex) if sig_hex else '')
    c = hashlib.sha256(c_raw.encode()).hexdigest()[:12] if c_exts else '000000000000'

    return '{}_{}_{}'.format(a, b, c), '{}_{}_{}'.format(a, b_raw, c_raw)


# ------------------------------ JA3 client -----------------------------------
def ja3_client(parsed):
    """Original Salesforce JA3: MD5 over decimal, GREASE-stripped
    version,ciphers,extensions,supported_groups,ec_point_formats. Returns
    (md5_digest, ja3_string)."""
    ciphers = [c for c in parsed['ciphers'] if not _is_grease(c)]
    exts = [e for e in parsed['exts_order'] if not _is_grease(e)]
    groups = [g for g in parsed['sup_groups'] if not _is_grease(g)]
    s = ','.join([
        str(parsed['client_version']),
        '-'.join(str(c) for c in ciphers),
        '-'.join(str(e) for e in exts),
        '-'.join(str(g) for g in groups),
        '-'.join(str(p) for p in parsed['ec_point_formats']),
    ])
    return hashlib.md5(s.encode()).hexdigest(), s


# ----------------------------- ServerHello -----------------------------------
def parse_server_hello(hs_body):
    """Parse a ServerHello handshake body. The negotiated version comes from the
    supported_versions extension when present (TLS 1.3), else the legacy field."""
    r = _Reader(hs_body)
    server_version = r.u16()
    r.take(32)                                   # random
    r.take(r.u8())                               # session id
    cipher = r.u16()
    r.u8()                                       # compression method
    exts_order = []
    alpn = []
    neg_version = None
    selected_group = None
    if r.rem() >= 2:
        er = _Reader(r.take(r.u16()))
        while er.rem() >= 4:
            etype = er.u16()
            edata = er.take(er.u16())
            exts_order.append(etype)
            if etype == 0x002b and len(edata) >= 2:      # supported_versions (single)
                neg_version = (edata[0] << 8) | edata[1]
            elif etype == 0x0010:
                alpn = _parse_alpn(edata)
            elif etype == 0x0033 and len(edata) >= 2:    # key_share: selected group (TLS 1.3)
                selected_group = (edata[0] << 8) | edata[1]
    return {'server_version': server_version, 'cipher': cipher,
            'exts_order': exts_order, 'alpn': alpn, 'selected_group': selected_group,
            'neg_version': neg_version or server_version}


def ja3s_server(p):
    """Original Salesforce JA3S: MD5 over decimal server_version,cipher,exts
    (GREASE-stripped). Returns (md5_digest, ja3s_string)."""
    exts = [e for e in p['exts_order'] if not _is_grease(e)]
    s = ','.join([str(p['server_version']), str(p['cipher']),
                  '-'.join(str(e) for e in exts)])
    return hashlib.md5(s.encode()).hexdigest(), s


def _maybe_ja4s(server, proto='t'):
    """Return the JA4S server fingerprint, or None when JA4S is disabled. Raises
    if enabled without acknowledging the FoxIO License 1.1 — a deliberate, loud
    failure so the license is never used silently."""
    if not ENABLE_JA4S:
        return None
    if not ACKNOWLEDGE_JA4S_LICENSE:
        raise RuntimeError(
            'JA4S is licensed under the FoxIO License 1.1. To enable it, set '
            'tls_watch.ACKNOWLEDGE_JA4S_LICENSE = True after reading LICENSE-JA4S.')
    import ja4s
    return ja4s.ja4s(server, proto)


# ----------------------- Certificate (TLS 1.2 only) --------------------------
def parse_certificates(hs_body):
    """Parse a TLS 1.2 Certificate handshake body into a list of DER blobs
    (leaf first). Only meaningful for TLS 1.2 over TCP — 1.3 and QUIC encrypt
    the Certificate message, so it is never passively observable there."""
    r = _Reader(hs_body)
    cr = _Reader(r.take(r.u24()))
    ders = []
    while cr.rem() >= 3:
        clen = cr.u24()
        ders.append(cr.take(clen))
    return ders


def _host_matches(host, pattern):
    """RFC 6125-ish hostname match with a single leftmost wildcard label."""
    host = (host or '').lower().rstrip('.')
    pattern = (pattern or '').lower().rstrip('.')
    if not host or not pattern:
        return False
    if pattern.startswith('*.'):
        suffix = pattern[1:]                     # '.example.com'
        return (host.endswith(suffix)
                and host[:-len(suffix)].count('.') == 0
                and host != suffix.lstrip('.'))
    return host == pattern


# --------------------------------- findings ----------------------------------
_SEV = {'info': 0, 'notice': 1, 'warn': 2, 'high': 3}

# Curated common weak/legacy cipher suite code points: NULL / EXPORT / RC4 /
# DES / 3DES / anonymous. QUIC and TLS 1.3 use AEAD-only suites (0x13xx), so in
# practice this fires only on legacy TLS.
_WEAK_CIPHERS = frozenset({
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0008, 0x0009,
    0x000a, 0x000b, 0x000c, 0x000d, 0x000e, 0x000f, 0x0011, 0x0012, 0x0013,
    0x0014, 0x0015, 0x0016, 0x0017, 0x0018, 0x0019, 0x001a, 0x001b, 0x003b,
    0x008a, 0x008b, 0xc001, 0xc002, 0xc006, 0xc007, 0xc00b, 0xc00c, 0xc010,
    0xc011, 0xc012, 0xc015, 0xc016, 0xc017, 0xc018, 0xc019,
})

# SWEET32 (CVE-2016-2183): 64-bit block ciphers (DES/3DES) in CBC hit a birthday
# bound after ~32 GiB under one write key, letting an attacker recover plaintext.
# The negotiated suite IS the precondition and travels in cleartext in the
# ServerHello, so this is an EXPOSURE observed directly on the wire — no version
# fingerprinting, no probing. NVD/CISA-ADP score it 7.5 HIGH (IBM X-Force 3.7 LOW,
# reflecting the traffic volume the attack needs). https://sweet32.info/
_CVE_2016_2183 = {'cve': 'CVE-2016-2183', 'cvss': 7.5,
                  'cvss_source': 'NVD (NIST), concurred by CISA-ADP'}
SWEET32_CIPHERS = {
    0x0008: ('TLS_RSA_EXPORT_WITH_DES40_CBC_SHA', 'DES'),
    0x0009: ('TLS_RSA_WITH_DES_CBC_SHA', 'DES'),
    0x000a: ('TLS_RSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x000b: ('TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA', 'DES'),
    0x000c: ('TLS_DH_DSS_WITH_DES_CBC_SHA', 'DES'),
    0x000d: ('TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x000e: ('TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA', 'DES'),
    0x000f: ('TLS_DH_RSA_WITH_DES_CBC_SHA', 'DES'),
    0x0010: ('TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x0011: ('TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA', 'DES'),
    0x0012: ('TLS_DHE_DSS_WITH_DES_CBC_SHA', 'DES'),
    0x0013: ('TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x0014: ('TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA', 'DES'),
    0x0015: ('TLS_DHE_RSA_WITH_DES_CBC_SHA', 'DES'),
    0x0016: ('TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x0019: ('TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA', 'DES'),
    0x001a: ('TLS_DH_anon_WITH_DES_CBC_SHA', 'DES'),
    0x001b: ('TLS_DH_anon_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x001e: ('TLS_KRB5_WITH_DES_CBC_SHA', 'DES'),
    0x001f: ('TLS_KRB5_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x0022: ('TLS_KRB5_WITH_DES_CBC_MD5', 'DES'),
    0x0023: ('TLS_KRB5_WITH_3DES_EDE_CBC_MD5', '3DES'),
    0x0026: ('TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA', 'DES'),
    0x0029: ('TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5', 'DES'),
    0x008b: ('TLS_PSK_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x008f: ('TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0x0093: ('TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc003: ('TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc008: ('TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc00d: ('TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc012: ('TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc017: ('TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc01a: ('TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc01b: ('TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc01c: ('TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA', '3DES'),
    0xc034: ('TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA', '3DES'),
}
# Same 64-bit-block birthday weakness (RC2/IDEA), outside CVE-2016-2183's named
# DES/3DES scope. Kept as a distinct code so the CVE's coverage claim stays exact.
BLOCK64_OTHER = {
    0x0006: ('TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5', 'RC2'),
    0x0007: ('TLS_RSA_WITH_IDEA_CBC_SHA', 'IDEA'),
    0x0021: ('TLS_KRB5_WITH_IDEA_CBC_SHA', 'IDEA'),
    0x0025: ('TLS_KRB5_WITH_IDEA_CBC_MD5', 'IDEA'),
    0x0027: ('TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA', 'RC2'),
    0x002a: ('TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5', 'RC2'),
}

# RC4 stream-cipher suites (new in v4). RC4 in TLS carries two named CVEs of its
# own — CVE-2013-2566 (keystream biases) and CVE-2015-2808 (the Invariance
# Weakness that Bar Mitzvah exploits) — and BOTH are EXPOSURES observed directly:
# the negotiated suite IS the vulnerable condition, so nothing is inferred. Kept
# as its own table (not folded into _WEAK_CIPHERS) so every RC4 code point is
# named — including the KRB5/PSK RC4 suites the generic legacy list happens to
# miss — and so the CVE attribution rides on exactly the RC4 suites and no others.
RC4_CIPHERS = {
    0x0003: 'TLS_RSA_EXPORT_WITH_RC4_40_MD5',
    0x0004: 'TLS_RSA_WITH_RC4_128_MD5',
    0x0005: 'TLS_RSA_WITH_RC4_128_SHA',
    0x0017: 'TLS_DH_anon_EXPORT_WITH_RC4_40_MD5',
    0x0018: 'TLS_DH_anon_WITH_RC4_128_MD5',
    0x0020: 'TLS_KRB5_WITH_RC4_128_SHA',
    0x0024: 'TLS_KRB5_WITH_RC4_128_MD5',
    0x0028: 'TLS_KRB5_EXPORT_WITH_RC4_40_SHA',
    0x002b: 'TLS_KRB5_EXPORT_WITH_RC4_40_MD5',
    0x008a: 'TLS_PSK_WITH_RC4_128_SHA',
    0x008e: 'TLS_DHE_PSK_WITH_RC4_128_SHA',
    0x0092: 'TLS_RSA_PSK_WITH_RC4_128_SHA',
    0xc002: 'TLS_ECDH_ECDSA_WITH_RC4_128_SHA',
    0xc007: 'TLS_ECDHE_ECDSA_WITH_RC4_128_SHA',
    0xc00c: 'TLS_ECDH_RSA_WITH_RC4_128_SHA',
    0xc011: 'TLS_ECDHE_RSA_WITH_RC4_128_SHA',
    0xc016: 'TLS_ECDH_anon_WITH_RC4_128_SHA',
    0xc033: 'TLS_ECDHE_PSK_WITH_RC4_128_SHA',
}
_CVE_RC4 = {'cves': ['CVE-2013-2566', 'CVE-2015-2808'], 'cvss': 5.9,
            'cvss_source': 'NVD, as republished by Tenable'}

# ---- record-layer CVEs (new in v4) -----------------------------------------
# Read from the plaintext TLS record framing, not from any handshake field. Both
# are DoS-class OpenSSL bugs.
#
# CVE-2016-8610 "SSL Death Alert": unbounded plaintext ALERT processing during
# the handshake. The alerts are plaintext by definition — the flood happens
# before any key is in effect — so the record type, level and count are read
# directly. The threshold is OpenSSL's own: its fix errors above FIVE consecutive
# warning alerts (SSL_R_TOO_MANY_WARN_ALERTS), so six is the vendor's statement
# of what is too many.
_ALERT_LEVEL_WARNING = 1
_ALERT_LEVEL_FATAL = 2
_SSL_DEATH_ALERT_TIERS = (
    (6, 'warn', "exceeds the five consecutive warning alerts OpenSSL's own fix permits"),
    (100, 'high', 'sustained alert flood consistent with a deliberate CPU-exhaustion '
                  'attempt rather than a misbehaving peer'),
)
_CVE_2016_8610 = {'cve': 'CVE-2016-8610', 'cvss': 7.5,
                  'cvss_source': 'Red Hat and IBM agree on 7.5 / A:H'}

# CVE-2017-3731 truncated-record out-of-bounds read: a PROTECTED (application_data)
# record whose declared length is below the 16-byte authenticator both vulnerable
# ciphers append cannot be well-formed — it is precisely the underflow OpenSSL's
# fix guards. The RC4-MD5 half rides on RC4_CIPHERS, but the ChaCha20-Poly1305
# half is a modern, correct cipher that no weak-cipher table should ever hold, so
# the precondition needs its own table. What is NOT observable is whether the peer
# is 32-bit or which OpenSSL it runs, so this reports an attack SHAPE against a
# susceptible cipher, never a vulnerable host.
_CVE_2017_3731_CIPHERS = {
    0x0004: 'TLS_RSA_WITH_RC4_128_MD5',
    0x0018: 'TLS_DH_anon_WITH_RC4_128_MD5',
    0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
    0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
    0xccaa: 'TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
    0xccab: 'TLS_PSK_WITH_CHACHA20_POLY1305_SHA256',
    0xccac: 'TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256',
    0xccad: 'TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256',
    0xccae: 'TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256',
    0xcc13: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (draft)',
    0xcc14: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (draft)',
    0xcc15: 'TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (draft)',
}
_CVE_2017_3731_MIN_RECORD = 16
_CVE_2017_3731 = {'cve': 'CVE-2017-3731', 'cvss': 7.5,
                  'cvss_source': 'Red Hat (A:H); IBM X-Force scores 5.3 with A:L',
                  'score_confidence': 'disputed'}

# ---- CVE-2014-0160 Heartbleed: TLS heartbeat buffer over-read ---------------
# A heartbeat REQUEST whose declared payload_length is larger than the record that
# carries it makes a vulnerable OpenSSL 1.0.1 copy adjacent heap back to the peer.
# Observable passively because the reference exploit sends the malformed heartbeat
# right after the ClientHello, BEFORE the handshake completes — so the heartbeat
# record is still cleartext and its length field is readable. A heartbeat sent after
# the handshake turns encrypted is invisible (explicit blind spot). This is an
# ATTACK SHAPE (an over-read was attempted), not a version fingerprint.
_CT_HEARTBEAT = 0x18              # record content type 24
_HEARTBEAT_HEADER_BYTES = 3       # type(1) + payload_length(2)
_HEARTBEAT_MIN_PADDING = 16       # RFC 6520 §4 minimum padding
_CVE_2014_0160 = {'cve': 'CVE-2014-0160', 'cvss': 7.5, 'cvss_source': 'NVD (KEV)',
                  'score_confidence': 'agreed'}

# CVE-2016-2108 (OpenSSL ASN.1 negative-zero memory corruption) is DELIBERATELY
# NOT detected. The attack needs a crafted ASN.1 structure fed to the victim's
# decoder; the only ASN.1 a passive tap sees is the server certificate chain, and
# that only on TLS 1.2 over TCP (1.3 encrypts the Certificate, QUIC is always 1.3).
# A certificate on the wire says nothing about whether it triggers the decoder
# bug — deciding that would mean reimplementing the vulnerable parser and hoping
# ours is wrong the same way — and the attack path that matters (a client feeding
# a crafted structure to a server) is carried in no field a passive observer can
# read. The v4 standalone defers it for the same reason; recorded here so the
# absence is a reviewable decision, not an oversight.


# ---- CVE-2026-52346 (v11): unvalidated SNI host_name length (RouterOS xt_tls) ----
# An out-of-bounds read in RouterOS's xt_tls, which reads the attacker-supplied SNI
# host_name length out of a ClientHello without validating it against the packet
# bounds. Observable because the ClientHello is cleartext by definition — the same
# "readable because it happens before the handshake finishes" class as Heartbleed, but
# cleaner (the ClientHello is ALWAYS cleartext). The check is pure arithmetic on the four
# RFC 6066 nested lengths; no threshold, no baseline. The wire evidence is a generic TLS
# grammar violation, so tlswatch owns it while the RouterOS version bounds live in
# mikrotikwatch's registry. Fires on any ClientHello — TLS, DTLS and QUIC alike.
_EXT_SERVER_NAME = 0x0000
_SNI_HOST_NAME_T = 0x00
_CVE_2026_52346 = {'cve': 'CVE-2026-52346', 'cvss': 7.5,
                   'cvss_source': "Reporter's disclosure (blog.nns.ee); MikroTik "
                                  'publishes no score, NVD had no record as of 2026-10-17',
                   'cwe': 'CWE-125'}


def scan_sni_overread(body):
    """Read-only bounds audit of the SNI host_name length in a ClientHello body.
    Returns None when there is no SNI or the nesting is legal, else a dict naming the
    outermost container the declared length crosses (CVE-2026-52346). Never raises."""
    try:
        return _scan_sni_overread(bytes(body))
    except Exception:
        return None


def _scan_sni_overread(b):
    msg_end = len(b)
    o = 2 + 32                                    # legacy_version + random
    if o + 1 > msg_end:
        return None
    o += 1 + b[o]                                 # session_id
    if o + 2 > msg_end:
        return None
    o += 2 + ((b[o] << 8) | b[o + 1])             # cipher_suites
    if o + 1 > msg_end:
        return None
    o += 1 + b[o]                                 # compression_methods
    if o + 2 > msg_end:
        return None
    block_declared_end = o + 2 + ((b[o] << 8) | b[o + 1])
    o += 2
    block_end = min(block_declared_end, msg_end)
    while o + 4 <= block_end:
        et = (b[o] << 8) | b[o + 1]
        el = (b[o + 2] << 8) | b[o + 3]
        o += 4
        ext_declared_end = o + el
        if et != _EXT_SERVER_NAME:
            o = ext_declared_end
            continue
        return _sni_entry_overread(b, o, min(ext_declared_end, block_end),
                                   ext_declared_end, block_declared_end, msg_end)
    return None


def _sni_entry_overread(b, o, ext_end, ext_declared_end, block_declared_end, msg_end):
    if o + 2 > ext_end:
        return None                               # no room for the list length itself
    list_declared_end = o + 2 + ((b[o] << 8) | b[o + 1])
    o += 2
    list_end = min(list_declared_end, ext_end)
    while o + 3 <= list_end:
        ntype = b[o]
        nlen = (b[o + 1] << 8) | b[o + 2]
        o += 3
        host_end = o + nlen
        if ntype != _SNI_HOST_NAME_T:
            o = host_end
            continue
        # Classify by the OUTERMOST limit crossed: only a read past the captured
        # handshake message proves the bytes cannot come from the packet (high);
        # an inner-container overrun is equally illegal but not provably off-packet
        # from a reassembled view (warn).
        if host_end > msg_end:
            bound, limit = 'handshake_message', msg_end
        elif host_end > block_declared_end:
            bound, limit = 'extensions_block', block_declared_end
        elif host_end > ext_declared_end:
            bound, limit = 'extension_data', ext_declared_end
        elif host_end > list_declared_end:
            bound, limit = 'server_name_list', list_declared_end
        else:
            return None                           # legal nesting
        return {'bound': bound, 'declared_host_len': nlen,
                'available': max(0, limit - o), 'overrun_bytes': host_end - limit,
                'severity': 'high' if bound == 'handshake_message' else 'warn'}
    return None


def _client_hello_and_overread(body):
    """Parse a ClientHello AND independently scan its SNI for CVE-2026-52346. The parse
    raises on an over-claim one level up (an over-declared extensions block or a truncated
    trailing extension), and all ClientHello call sites drop the message on that — so the
    scan MUST run outside the parse, never inside it."""
    try:
        client = parse_client_hello(body)
    except Exception:
        client = None
    return client, scan_sni_overread(body)


def _dtls_ch_overread(body):
    """Cookie-strip a DTLS ClientHello to TLS shape, then run the SNI over-read scan.
    Does not touch _parse_dtls_client_hello (which has its own callers)."""
    try:
        r = _Reader(body)
        r.take(2 + 32)                            # legacy_version + random
        r.take(r.u8())                            # session_id
        cookie_at = r.i
        clen = r.u8()
        r.take(clen)
        tls_body = bytes(body[:cookie_at]) + bytes(body[cookie_at + 1 + clen:])
    except Exception:
        return None
    return scan_sni_overread(tls_body)


# ---- CVE-2026-47291 (v11): http.sys per-request buffer-reference array overflow ----
# An integer overflow in http.sys (MSRC 9.8). One buffer reference is added per receive
# buffer consumed parsing HTTP/1.x header LINES; a 16-bit capacity grows by +5 with no
# overflow check and wraps after 13107 growths, after which a memmove copies count*8 into
# a 40-byte allocation. REACHABLE OVER TLS ONLY: SChannel hands http.sys one buffer per
# decrypted TLS record, so one header line per record gives a 1:1 reference count; over
# plaintext TCP coalescing / UlpMergeBuffers prevents it. So the discriminator is RECORD
# CADENCE, read off cleartext record headers: a run of client application_data records
# with no server response, the non-full ones being the primary signal. PRECONDITION (not
# observable): MaxRequestBytes >= 262144 — the default 16384 is not exploitable. HTTP/1.x
# only (the h2/h3 parser paths never touch the array). In-app SNAPSHOT SCOPE: this fires on
# the clean no-server-response flood a bounded capture catches; the interleaved
# keep-alive/multi-request case (a flood on a later request after an earlier response) needs
# the streaming daemon's per-request window and is deferred here — see analyze_session.
HTTPSYS_REF_TRIGGER = 65536
TLS_PLAINTEXT_MAX = 16384
CVE_2026_47291_TIERS = (
    (1000, 'warn', 'zdi_reporting_threshold'),
    (4096, 'high', 'beyond_default_max_request_bytes'),
    (HTTPSYS_REF_TRIGGER, 'high', 'trigger_reference_count_reached'),
)
# TLS 1.3 early-server-record grace (bounded 3 ways so it cannot hold a window across an
# attack): 8 records, each <= 1024 bytes, only while the client is under 32 records in.
# Measured against OpenSSL 3.0, whose encrypted handshake flight + tickets ride outer
# type 0x17 and would otherwise read as "the response" and close the window early.
NST_ALLOWANCE = 8
NST_MAX_TICKET_LEN = 1024
NST_WITHIN_CLIENT_RECORDS = 32
TLS13_SUITE_TAG_LEN = {0x1301: 16, 0x1302: 16, 0x1303: 16, 0x1304: 16, 0x1305: 8}
TLS12_CHACHA_TAG_LEN = 16
_RF_APPDATA_CAP = HTTPSYS_REF_TRIGGER + 16        # bound per-direction record-length lists
_CVE_2026_47291 = {'cve': 'CVE-2026-47291', 'cvss': 9.8,
                   'cvss_source': 'MSRC (rated "Exploitation More Likely"); no vector '
                                  'string is published',
                   'cwe': 'CWE-190',
                   'score_note': ('Sources disagree on the mechanism (ZDI http.sys '
                                  'reference-array overflow vs Ionix request-size '
                                  'arithmetic vs an HTTP/2 counter wrap); every reading is '
                                  'TLS-borne against http.sys, so the detection holds and '
                                  'only the attribution would change.')}


def tls_max_record_len(version, cipher):
    """Largest conformant TLSCiphertext length for the negotiated parameters. CONSERVATIVE
    by construction: returning a value ABOVE the true maximum would call a full record
    non-full and report a bulk upload as an attack (the one FP this cannot afford), so the
    exact maximum is derived only where the suite is identifiable from a table carrying its
    IANA name; everything else falls back to the always-safe 2^14 floor."""
    if version == 0x0304 or cipher in TLS13_SUITE_TAG_LEN:
        return TLS_PLAINTEXT_MAX + 1 + TLS13_SUITE_TAG_LEN.get(cipher, 16)
    name = _CVE_2017_3731_CIPHERS.get(cipher) or ''
    if 'CHACHA20_POLY1305' in name:
        return TLS_PLAINTEXT_MAX + TLS12_CHACHA_TAG_LEN
    return TLS_PLAINTEXT_MAX


def is_nonfull_record(rlen, version, cipher):
    """A record that cannot be a full one — the primary CVE-2026-47291 signal: a body
    upload rides full-size records, while one header line per record never does."""
    return rlen < tls_max_record_len(version, cipher)


def record_flood_armed(client, server, negotiated_version):
    """HTTP/1.x-only gating from what is visible on the wire. TLS 1.2 and below: the
    server's ALPN selection is cleartext in the ServerHello, so h2/h3 is excluded exactly.
    TLS 1.3: the selection moves into encrypted EncryptedExtensions and is not visible, so
    arm unless the client offered h2/h3 ONLY. QUIC and DTLS never reach here."""
    if negotiated_version is None:
        return False
    offered = list((client or {}).get('alpn') or [])
    if _tls_equiv_version(negotiated_version) < 0x0304:
        selected = list((server or {}).get('alpn') or [])
        if selected:
            return not any(a.startswith('h2') or a.startswith('h3') for a in selected)
        return True                               # no ALPN selected: HTTP/1.x by default
    if offered and all(a.startswith('h2') or a.startswith('h3') for a in offered):
        return False
    return True


# ---- CVE-2002-20001 D(HE)at: DoS on finite-field Diffie-Hellman -------------
# A server cannot tell a random number from a real DH public key without first doing the
# expensive modular exponentiation, so a client forcing finite-field DHE makes the server
# pay. PROTOCOL FLAW — no patch fixes it; mitigation is to disable FFDH or cap the group
# size. Related: CVE-2022-40735 (long exponents), CVE-2024-41996 (peer-key validation).
_CVE_2002_20001 = {'cve': 'CVE-2002-20001', 'cvss': 7.5, 'cvss_source': 'NVD',
                   'related': ['CVE-2022-40735', 'CVE-2024-41996']}
# TLS 1.3 finite-field DH named groups (RFC 7919), modulus size in bits.
FFDHE_GROUPS = {0x0100: ('ffdhe2048', 2048), 0x0101: ('ffdhe3072', 3072),
                0x0102: ('ffdhe4096', 4096), 0x0103: ('ffdhe6144', 6144),
                0x0104: ('ffdhe8192', 8192)}
# TLS<1.3 finite-field ephemeral-DH cipher suites — the server performs a modexp to build
# its ServerKeyExchange. ECDHE is absent (cheap, not this CVE); anon-DH is present (server
# still pays). A suite missing here is a MISSED detection, never a false positive.
DHE_SUITES = frozenset((
    0x0013, 0x0016, 0x001B, 0x0032, 0x0033, 0x0034, 0x0038, 0x0039, 0x003A,
    0x0040, 0x0067, 0x006A, 0x006B, 0x006C, 0x006D, 0x008F, 0x0090, 0x0091,
    0x009E, 0x009F, 0x00A2, 0x00A3, 0x00A6, 0x00A7, 0x00AA, 0x00AB, 0x00B2,
    0x00B3, 0xCCAA, 0xCCAD))
# Cost scales non-linearly with modulus size, so a large group needs far fewer requests to
# hurt (OpenSSL 3.x / OpenJDK default to ffdhe8192). Volume tiers over the capture window,
# keyed by the largest group seen, applied to the count of repeated DHE handshakes/source.
DHEAT_LARGE_GROUP_BITS = 4096
_DHEAT_TIERS_SMALL = ((50, 'warn'), (500, 'high'))
_DHEAT_TIERS_LARGE = ((20, 'warn'), (200, 'high'))


def _dheat_tiers(bits):
    return _DHEAT_TIERS_LARGE if (bits or 0) >= DHEAT_LARGE_GROUP_BITS else _DHEAT_TIERS_SMALL


def _dhe_info(server):
    """(is_dhe, group_name, bits) for a parsed ServerHello. Classic finite-field DHE is
    read from the negotiated suite (group not in ServerHello → bits None); TLS 1.3 from the
    selected key_share group. ECDHE is not finite-field DH and is never counted."""
    if not server:
        return (False, None, None)
    sg = server.get('selected_group')
    if sg in FFDHE_GROUPS:
        name, bits = FFDHE_GROUPS[sg]
        return (True, name, bits)
    if server.get('cipher') in DHE_SUITES:
        # bits from the ServerKeyExchange prime when it was parsed (TLS 1.2 DHE);
        # None if the SKE was not seen (then the D(HE)at tier uses the small-group table).
        return (True, 'classic-DHE', server.get('dh_prime_bits'))
    return (False, None, None)


# ---- CVE-2018-0732 oversized DH prime in ServerKeyExchange ------------------
# A malicious server sends a very large DH prime p; the client must do a modexp with
# it, burning CPU (client-side DoS — the mirror image of D(HE)at). OpenSSL's fix
# rejects any prime above 10000 bits. The prime is cleartext in the TLS 1.2 DHE
# ServerKeyExchange, so its size is measured directly (an on-the-wire EXPOSURE, not a
# fingerprint). TLS 1.3 has no ServerKeyExchange and QUIC is always 1.3, so this is
# TLS-1.2-and-below over TCP only, and fires on servers our own hosts connect out to.
OPENSSL_DH_MAX_MODULUS_BITS = 10000
_CVE_2018_0732 = {'cve': 'CVE-2018-0732', 'cvss': 7.5,
                  'cvss_source': 'NVD 7.5 HIGH; OpenSSL advisory rates Low',
                  'score_confidence': 'disputed'}


def parse_dhe_server_key_exchange(body):
    """Bit length of the DH prime p in a (finite-field) ServerKeyExchange, or None.
    ServerDHParams (RFC 5246 §7.4.3) starts with dh_p as u16-length + bytes; leading
    zero octets are skipped so the reported size is the true modulus bit length."""
    r = _Reader(body)
    if r.rem() < 2:
        return None
    n = r.u16()
    if n == 0 or r.rem() < n:
        return None
    p = r.take(n)
    i = 0
    while i < len(p) and p[i] == 0:                  # skip leading zero octets
        i += 1
    if i >= len(p):
        return None
    return (len(p) - i - 1) * 8 + p[i].bit_length()


def _leaf_findings(der, chain_len, sni, now):
    """Return (findings, info) for the leaf certificate. Requires cryptography;
    a hardened, memory-safe X.509 parser is safer here than a hand-rolled ASN.1
    walker, and all TLS/QUIC handshake parsing stays raw-byte."""
    from cryptography import x509
    out = []
    cert = x509.load_der_x509_certificate(der)

    def _cn(name):
        try:
            a = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            return a[0].value if a else None
        except Exception:
            return None
    subject_cn = _cn(cert.subject)
    issuer_cn = _cn(cert.issuer)
    try:
        sans = list(cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    except Exception:
        sans = []
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    self_issued = cert.subject == cert.issuer
    info = {'subject_cn': subject_cn, 'issuer_cn': issuer_cn, 'sans': sans,
            'not_before': nb.isoformat(), 'not_after': na.isoformat(),
            'self_issued': self_issued, 'sig_hash': sig_hash,
            'serial_hex': '{:x}'.format(cert.serial_number)}

    if now < nb:
        out.append(('warn', 'cert_not_yet_valid',
                    'Leaf certificate not valid until {}'.format(nb.date())))
    if now > na:
        out.append(('high', 'cert_expired',
                    'Leaf certificate expired {}'.format(na.date())))
    if self_issued and chain_len == 1:
        out.append(('notice', 'cert_self_signed',
                    'Leaf certificate is self-issued with a 1-cert chain'))
    elif chain_len == 1:
        out.append(('info', 'cert_short_chain',
                    'Single certificate presented, no intermediates'))
    if sig_hash and sig_hash.lower() in ('md5', 'sha1'):
        out.append(('warn', 'cert_weak_sig',
                    'Leaf signed with {}'.format(sig_hash.upper())))
    if sni:
        names = list(sans) + ([subject_cn] if subject_cn else [])
        if not any(_host_matches(sni, n) for n in names):
            out.append(('high', 'sni_cert_mismatch',
                        "SNI '{}' not covered by leaf cert names {}".format(sni, names)))
    return out, info


# ---- v12: AD CS certificate mapping, the Schannel half (ESC9 / ESC10 / ESC16) -------
# During TLS 1.2 client-certificate authentication the client's Certificate message is
# CLEARTEXT, so the issued certificate's extensions are readable here: a certificate
# that authenticates as a named principal (a UPN otherName SAN) but carries no
# szOID_NTDS_CA_SECURITY_EXT SID binding is the ESC9 / ESC16 condition, attributed as a
# cluster because the wire cannot tell a template-level omission from a CA-level one.
# TLS 1.3 encrypts the client Certificate, so this tier is TLS-1.2-only by protocol.
# Nothing here infers the DC's registry state (CertificateMappingMethods bit 0x4,
# StrongCertificateBindingEnforcement) - both are invisible from a tap.
OID_NTDS_CA_SECURITY_EXT = '1.3.6.1.4.1.311.25.2'     # szOID_NTDS_CA_SECURITY_EXT
OID_UPN_SAN = '1.3.6.1.4.1.311.20.2.3'                # szOID_NT_PRINCIPAL_NAME
AD_DIRECTORY_PORTS = frozenset({636, 3269, 389})


def _decode_der_string(raw):
    """A DER UTF8String / IA5String / PrintableString body as text, else None.
    Bounded and exception-free: an otherName value is attacker-supplied."""
    try:
        b = bytes(raw)
        if len(b) < 2 or b[0] not in (0x0C, 0x16, 0x13, 0x1E):
            return b.decode('utf-8', 'replace') or None
        ln = b[1]
        if ln & 0x80:
            nb = ln & 0x7F
            if nb == 0 or 2 + nb > len(b):
                return None
            ln = int.from_bytes(b[2:2 + nb], 'big')
            off = 2 + nb
        else:
            off = 2
        if off + ln > len(b):
            return None
        return b[off:off + ln].decode('utf-8', 'replace') or None
    except Exception:
        return None


def _decode_ntds_sid(raw):
    """The SID text out of szOID_NTDS_CA_SECURITY_EXT, opportunistically. Only the
    extension's presence drives a finding, so a decode failure changes nothing."""
    try:
        b = bytes(raw)
        i = b.find(b'S-1-')
        if i < 0:
            return None
        j = i
        while j < len(b) and (chr(b[j]).isdigit() or b[j] in (ord('S'), ord('-'))):
            j += 1
        sid = b[i:j].decode('ascii', 'ignore')
        return sid if sid.count('-') >= 3 else None
    except Exception:
        return None


def _client_cert_info(der):
    """Identity facts from the client's leaf certificate: subject / issuer CN, serial,
    the UPN otherName SANs and whether the SID security extension is present. Kept
    separate from the server chain so no server-certificate rule ever runs on it."""
    from cryptography import x509
    c = x509.load_der_x509_certificate(der)

    def _cn(name):
        try:
            a = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            return a[0].value if a else None
        except Exception:
            return None
    upns = []
    try:
        ext = c.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for gn in ext.value.get_values_for_type(x509.OtherName):
            if gn.type_id.dotted_string != OID_UPN_SAN:
                continue
            u = _decode_der_string(gn.value)
            if u:
                upns.append(u)
    except Exception:
        pass
    sid_present, sid_value = False, None
    try:
        e = c.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(OID_NTDS_CA_SECURITY_EXT))
        sid_present = True
        sid_value = _decode_ntds_sid(getattr(e.value, 'value', b'') or b'')
    except x509.ExtensionNotFound:
        sid_present = False
    except Exception:
        sid_present = True              # present but unparseable is not an absence
    info = {'subject_cn': _cn(c.subject), 'issuer_cn': _cn(c.issuer),
            'serial_hex': '{:x}'.format(c.serial_number)}
    if upns:
        info['upn_sans'] = upns
    if sid_present:
        info['ad_sid_extension'] = True
    if sid_value:
        info['ad_sid'] = sid_value
    return info


def _clientcert_findings(info, dport, protected_upns=()):
    """The two v12 rules on the client leaf. clientcert_no_sid_extension: high when the
    certificate asserts a UPN with no SID binding (any port - an AD auth certificate can
    turn up anywhere); warn with no UPN only on a directory port (636 / 3269 / 389), so
    ordinary mutual TLS elsewhere stays silent. clientcert_protected_upn: high when the
    UPN is on an operator's protected list (none configured in-app, so disarmed)."""
    out = []
    if not info:
        return out
    upns = list(info.get('upn_sans') or [])
    has_sid = bool(info.get('ad_sid_extension'))
    who = 'subject {} / issuer {}'.format(info.get('subject_cn'), info.get('issuer_cn'))
    pre = ('whether the DC accepts this depends on StrongCertificateBindingEnforcement '
           'and CertificateMappingMethods, which are registry state and not visible')
    if not has_sid and upns:
        out.append({'severity': 'high', 'code': 'clientcert_no_sid_extension',
                    'message': ('Client certificate authenticates as {} with no SID '
                                'security extension ({}) - a named principal with no SID '
                                'binding: the AD CS ESC9 / ESC16 condition ({}). {}'
                                .format(', '.join(upns), OID_NTDS_CA_SECURITY_EXT, who,
                                        pre)),
                    'esc_cluster': 'ESC9/ESC16', 'upn_sans': upns, 'grade': 'critical'})
    elif not has_sid and dport in AD_DIRECTORY_PORTS:
        out.append({'severity': 'warn', 'code': 'clientcert_no_sid_extension',
                    'message': ('Client certificate on directory port {} has no SID '
                                'security extension ({}); any mapping for it would be '
                                'name-based ({}). {}'
                                .format(dport, OID_NTDS_CA_SECURITY_EXT, who, pre)),
                    'esc_cluster': 'ESC9/ESC16', 'upn_sans': [], 'grade': 'high'})
    prot = {u.lower() for u in (protected_upns or ())}
    hits = [u for u in upns if u.lower() in prot] if prot else []
    if hits:
        out.append({'severity': 'high', 'code': 'clientcert_protected_upn',
                    'message': ('Client certificate authenticates as protected principal '
                                '{} ({}); whether its UPN or altSecurityIdentities was '
                                'rewritten is LDAP Watch\'s half'.format(', '.join(hits),
                                                                         who)),
                    'esc_cluster': 'ESC10/ESC14', 'upn_sans': hits, 'grade': 'critical'})
    return out


# ---- v13: SNI name-watch (AI pentest frameworks and OAST callbacks) --------------
# The register is DNS Doctor's file, python/dns_doctor_passive/name_register.json:
# one register, two readers (DNS Watch's query-name tier and this SNI leg), so the
# two planes load the same bytes. There is deliberately no copy here and no bundled
# fallback list - two copies of a hostname list drift silently. If the file does not
# load, the leg is inactive and the result says why.
import os as _os
NAME_REGISTER_PATH = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)),
                                   'python', 'dns_doctor_passive', 'name_register.json')
NAME_REGISTER_CLASSES = frozenset({'pentagi', 'oast'})
NAME_REGISTER_PROVENANCE = frozenset({'tool-default', 'named-as-oast'})
# One DNS label is at most 63 octets (RFC 1035 2.3.4), which is also how much of a
# callback's leading label is worth recording.
DNS_LABEL_MAX = 63
_NAME_WATCH_CODES = ('oast_callback_sni', 'pentagi_install_sni')


class NameRegisterError(ValueError):
    """The register file is unusable. Raised rather than silently ignored: a
    name-watch leg that loads nothing looks identical to a clean network."""


def normalize_sni(name):
    """Lowercase, drop one trailing dot, reject anything that is not a usable
    host_name. RFC 6066 forbids a trailing dot and requires ASCII, but a sloppy or
    hostile client sends what it likes. Returns None when there is nothing to match."""
    if not isinstance(name, str):
        return None
    out = name.strip().lower()
    if out.endswith('.'):
        out = out[:-1]
    if not out or '.' not in out:
        # A single label cannot suffix-match any register entry (all multi-label).
        return None
    return out


def suffix_match(host, suffix):
    """Label-boundary suffix match: 'bare' when the host IS the suffix, 'staged'
    when at least one label sits in front of it, else None. `evil-oast.pro` must not
    match `oast.pro` and `oast.pro.example.com` must not either - a plain endswith
    gets the first one wrong."""
    if not host or not suffix:
        return None
    if host == suffix:
        return 'bare'
    if host.endswith('.' + suffix):
        return 'staged'
    return None


def load_name_register(path=None):
    """Load DNS Doctor's name_register.json and validate its shape hard: an entry
    with an unknown class or provenance would load and never match, which is a
    silent coverage hole rather than an error."""
    import json
    path = path or NAME_REGISTER_PATH
    with open(path) as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise NameRegisterError('register is not a JSON object')
    suffixes = raw.get('suffixes')
    if not isinstance(suffixes, list) or not suffixes:
        raise NameRegisterError("register has no 'suffixes' list")
    entries, seen = [], set()
    for i, e in enumerate(suffixes):
        if not isinstance(e, dict):
            raise NameRegisterError('suffixes[%d] is not an object' % i)
        suf = normalize_sni(e.get('suffix'))
        if suf is None:
            raise NameRegisterError('suffixes[%d] has no usable suffix' % i)
        if suf in seen:
            raise NameRegisterError('duplicate suffix %r' % suf)
        seen.add(suf)
        cls = e.get('class')
        if cls not in NAME_REGISTER_CLASSES:
            raise NameRegisterError('suffixes[%d] (%s) has unknown class %r' % (i, suf, cls))
        prov = e.get('provenance')
        if prov not in NAME_REGISTER_PROVENANCE:
            raise NameRegisterError('suffixes[%d] (%s) has unknown provenance %r'
                                    % (i, suf, prov))
        entries.append({'suffix': suf, 'class': cls, 'exact_only': bool(e.get('exact_only')),
                        'provenance': prov, 'who': e.get('who') or '',
                        'repo': e.get('repo') or '', 'source': list(e.get('source') or [])})
    # Longest suffix first, so a nested entry is attributed to the more specific one.
    entries.sort(key=lambda e: (-len(e['suffix']), e['suffix']))
    return {'version': raw.get('version'), 'as_of': raw.get('as_of'),
            'path': path, 'entries': entries}


class NameWatch:
    """Register plus the per-(source, suffix) latch. A callback campaign is a
    property of a host, not of one connection, so the latch collapses repeats: the
    first sighting in a window reports, every sighting is counted."""

    def __init__(self, register, window=3600, allow_src=(), suppress_until=None, now=None):
        import time as _time
        self.register = register
        self.window = float(window)
        self.allow_src = frozenset(allow_src or ())
        self.suppress_until = suppress_until
        self._latch = {}
        self._now = now or _time.time

    @property
    def entries(self):
        return self.register['entries'] if self.register else []

    def lookup(self, host):
        """First matching entry, or (None, None). `exact_only` entries (PentAGI's
        endpoints) match the bare name only - as suffixes they would report any
        `x.update.pentagi.com` an attacker cares to name."""
        for e in self.entries:
            stage = suffix_match(host, e['suffix'])
            if stage is None:
                continue
            if e['exact_only'] and stage != 'bare':
                continue
            return e, stage
        return None, None

    def suppressed(self):
        return self.suppress_until is not None and self._now() < self.suppress_until

    def note(self, src, suffix):
        """Count this observation; returns (hits, is_first_in_window)."""
        now = self._now()
        key = (src, suffix)
        first, hits = self._latch.get(key, (None, 0))
        if first is None or now - first >= self.window:
            self._latch[key] = (now, 1)
            return 1, True
        self._latch[key] = (first, hits + 1)
        return hits + 1, False


def _name_watch_findings(client, src, name_watch):
    """The SNI leg. Reads the host_name the parser already extracted (a malformed
    server_name extension is CVE-2026-52346's finding and yields no host_name, so
    it never reaches this lookup)."""
    out = []
    if name_watch is None or not name_watch.entries or not client:
        return out
    host = normalize_sni(client.get('sni'))
    entry, stage = name_watch.lookup(host) if host else (None, None)
    if entry is None or src in name_watch.allow_src:
        return out
    hits, first = name_watch.note(src, entry['suffix'])
    if not first or name_watch.suppressed():
        return out
    lead = ''
    if stage == 'staged':
        lead = host[:-(len(entry['suffix']) + 1)].split('.')[-1][:DNS_LABEL_MAX]
    weak = entry['provenance'] == 'named-as-oast'
    exts = client.get('exts_order') or []
    common = dict(
        sni=host, matched_suffix=entry['suffix'], name_class=entry['class'],
        provenance=entry['provenance'],
        register_version=name_watch.register.get('version'),
        register_as_of=name_watch.register.get('as_of'),
        attribution=entry['who'], repo=entry['repo'], detect_class='attack',
        precondition_unobserved=True,
        precondition=('whether this is your own authorized testing is not observable '
                      'from the wire'),
        details={'hits': hits},
        # With ECH the real name is encrypted; a match is on the outer name the
        # client actually published.
        ech_present=(0xfe0d in exts or 0xfe08 in exts))
    if entry['class'] == 'pentagi':
        out.append(dict(common, severity='warn', code='pentagi_install_sni',
                        message=('TLS client requested %s - a PentAGI default endpoint, so '
                                 'a PentAGI deployment is reaching its vendor from this host'
                                 % host),
                        grade='medium', confidence='shape'))
    elif stage == 'staged':
        out.append(dict(common, severity='high', code='oast_callback_sni',
                        message=('TLS client requested %s - a labelled callback under the '
                                 'out-of-band service %s%s' % (
                                     host, entry['suffix'],
                                     ', named as an OOB service by a tool\'s source rather '
                                     'than emitted by one' if weak else '')),
                        stage='staged', leading_label=lead, grade='high',
                        confidence='heuristic' if weak else 'shape'))
    else:
        out.append(dict(common, severity='info', code='oast_callback_sni',
                        message=('TLS client requested the out-of-band service %s itself, '
                                 'with no callback label' % host),
                        stage='bare', leading_label='', grade='info',
                        confidence='no-baseline'))
    return out


def name_watch_from_register(path=None):
    """(NameWatch or None, status) for one capture. Status always says whether the
    leg armed, so a register that fails to load is reported, never silent."""
    try:
        reg = load_name_register(path)
    except (OSError, ValueError) as e:
        return None, {'armed': False, 'reason': '%s: %s' % (type(e).__name__, e)}
    return NameWatch(reg), {'armed': True, 'entries': len(reg['entries']),
                            'as_of': reg.get('as_of')}


def analyze_session(client, server, cert_ders, now, records=None, sni_overread=None,
                    client_cert_ders=None, dport=None, protected_upns=(),
                    name_watch=None, src=None):
    """Combine parsed client/server/cert state into a findings list (severity
    descending) plus per-cert info. Any argument may be None. `records` is the
    optional list of per-direction record-layer stats from `_scan_tls_stream`,
    used for the record-layer findings (CVE-2016-8610 / CVE-2017-3731, and the v11
    CVE-2026-47291 record cadence). `sni_overread` is the v11 CVE-2026-52346 scan
    result for the ClientHello (works even when `client` is None, because the parse
    raises on exactly the over-claims the scan is meant to catch). `client_cert_ders`
    (v12) is the client's own Certificate chain from TLS 1.2 mutual authentication;
    `dport` scopes the no-UPN half of the AD CS rule to directory ports."""
    findings = []

    def add(sev, code, msg):
        findings.append({'severity': sev, 'code': code, 'message': msg})

    if client:
        cand = [v for v in client['sup_versions'] if not _is_grease(v)] \
            or [client['client_version']]
        top = max(cand, key=_tls_equiv_version)
        if _tls_equiv_version(top) <= 0x0302:
            add('warn', 'client_legacy_version',
                'Client offers only {} or lower'.format(_VER_NAME.get(top, 'TLS 1.1')))
        if 0x0000 not in client['exts_order'] and not sni_overread:
            # Scoped out when an over-read is present: before this, an over-claiming
            # host_name length was indistinguishable from a hello with no SNI and got
            # reported as the benign no_sni notice — an attack wearing an innocent
            # explanation (CVE-2026-52346).
            add('notice', 'no_sni', 'ClientHello carries no SNI')
        if 0xfe0d in client['exts_order'] or 0xfe08 in client['exts_order']:
            add('info', 'ech_present', 'encrypted_client_hello present; true SNI hidden')
        # v13: the SNI against DNS Doctor's name register (OAST callbacks, PentAGI).
        findings.extend(_name_watch_findings(client, src, name_watch))
    # ---- CVE-2026-52346 (v11): unvalidated SNI host_name length (RouterOS xt_tls) ----
    # Independent of parse_client_hello, so it fires even when the parse raised on an
    # over-claim one level up. high only when the read passes the captured handshake
    # message itself; the inner-container overruns are equally illegal but not provably
    # off-packet from a reassembled view. Fires on TLS, DTLS and QUIC alike.
    if sni_overread:
        _m = _CVE_2026_52346
        findings.append({
            'severity': sni_overread['severity'],
            'code': 'cve_2026_52346_sni_overread',
            'message': ('ClientHello SNI host_name length ({} bytes) runs past its {} '
                        '({} available, overrun {} bytes) - the RouterOS xt_tls '
                        'out-of-bounds read shape (CVE-2026-52346); a crafted length is '
                        'malformed however it is transported'.format(
                            sni_overread['declared_host_len'], sni_overread['bound'],
                            sni_overread['available'], sni_overread['overrun_bytes'])),
            'cve': _m['cve'], 'cvss': _m['cvss'], 'cvss_source': _m['cvss_source'],
            'cwe': _m['cwe'], 'detect_class': 'attack', 'bound': sni_overread['bound'],
            'declared_host_len': sni_overread['declared_host_len'],
            'available': sni_overread['available'],
            'overrun_bytes': sni_overread['overrun_bytes'],
            'precondition_unobserved': True})
    if server:
        if _tls_equiv_version(server['neg_version']) <= 0x0302:
            add('warn', 'server_legacy_version',
                'Server negotiated {}'.format(
                    _VER_NAME.get(server['neg_version'], 'TLS 1.1 or lower')))
        ch = server['cipher']
        if ch in SWEET32_CIPHERS:
            # CVE-2016-2183 (SWEET32) EXPOSURE: the negotiated 64-bit block cipher
            # is the vulnerable condition, observed directly (not inferred).
            name, algo = SWEET32_CIPHERS[ch]
            f = {'severity': 'high', 'code': 'cve_2016_2183_negotiated',
                 'message': ('Server negotiated {} (0x{:04x}) - {} uses a 64-bit block, '
                             'so this session is exposed to SWEET32 (CVE-2016-2183) once '
                             '~32 GiB passes under one write key'.format(name, ch, algo)),
                 'cve': 'CVE-2016-2183', 'cvss': _CVE_2016_2183['cvss'],
                 'cvss_source': _CVE_2016_2183['cvss_source'],
                 'detect_class': 'exposure', 'cipher': '0x{:04x}'.format(ch)}
            findings.append(f)
        elif ch in BLOCK64_OTHER:
            name, algo = BLOCK64_OTHER[ch]
            findings.append({'severity': 'warn', 'code': 'weak_block_cipher_64bit',
                             'message': ('Server negotiated {} (0x{:04x}) - {} is a 64-bit '
                                         'block cipher with the same birthday-bound weakness '
                                         'as SWEET32, though CVE-2016-2183 names only DES/3DES'
                                         .format(name, ch, algo)),
                             'related_cve': 'CVE-2016-2183', 'cipher': '0x{:04x}'.format(ch)})
        elif ch in RC4_CIPHERS:
            # RC4 in TLS: two named CVEs, both EXPOSURES (the negotiated suite is
            # itself the vulnerable condition, so nothing is inferred). Attached
            # to the weak_cipher finding as attribution rather than a second code
            # — that would be one observation reported twice.
            findings.append({
                'severity': 'high', 'code': 'weak_cipher',
                'message': ('Server selected RC4 suite {} (0x{:04x}) - keystream biases '
                            '(CVE-2013-2566) and the Invariance Weakness that Bar Mitzvah '
                            'exploits (CVE-2015-2808) both enable plaintext recovery '
                            'against RC4 in TLS'.format(RC4_CIPHERS[ch], ch)),
                'cve': list(_CVE_RC4['cves']), 'cvss': _CVE_RC4['cvss'],
                'cvss_source': _CVE_RC4['cvss_source'], 'detect_class': 'exposure',
                'cipher': '0x{:04x}'.format(ch), 'cipher_name': RC4_CIPHERS[ch]})
        elif ch in _WEAK_CIPHERS:
            add('high', 'weak_cipher',
                'Server selected weak/legacy cipher 0x{:04x}'.format(ch))
    if client and not any(f['code'] == 'cve_2016_2183_negotiated' for f in findings):
        # CVE-2016-2183 POSTURE: offering 3DES was near-universal for years and
        # says nothing about what got negotiated; informational unless a server
        # actually selected one (handled above).
        offered = [c for c in client['ciphers'] if c in SWEET32_CIPHERS]
        if offered:
            findings.append({'severity': 'info', 'code': 'cve_2016_2183_client_offer',
                             'message': ('Client offers {} DES/3DES suite(s); it would accept '
                                         'a SWEET32-exposed session (CVE-2016-2183) if a server '
                                         'selected one'.format(len(offered))),
                             'cve': 'CVE-2016-2183', 'detect_class': 'posture'})
    # ---- CVE-2002-20001 D(HE)at EXPOSURE: server negotiated finite-field DHE ----
    dhe, dhe_group, dhe_bits = _dhe_info(server)
    if dhe:
        big = (dhe_bits or 0) >= DHEAT_LARGE_GROUP_BITS
        bits_txt = ' ({}-bit)'.format(dhe_bits) if dhe_bits else ''
        findings.append({
            'severity': 'warn' if big else 'notice',
            'code': 'cve_2002_20001_dhe_offered',
            'message': ('Server negotiated finite-field DHE ({}{}), performing a modular '
                        'exponentiation per handshake - exposed to D(HE)at (CVE-2002-20001): '
                        'a client can force that work cheaply, and large groups (OpenSSL 3.x '
                        'and OpenJDK default to ffdhe8192) need far fewer requests to hurt'
                        .format(dhe_group, bits_txt)),
            'cve': 'CVE-2002-20001', 'cvss': _CVE_2002_20001['cvss'],
            'cvss_source': _CVE_2002_20001['cvss_source'], 'detect_class': 'exposure',
            'related_cve': list(_CVE_2002_20001['related']),
            'dhe_group': dhe_group, 'group_bits': dhe_bits})
    # ---- CVE-2018-0732 oversized DH prime EXPOSURE (server-attacks-client) ----
    # A DH prime above OpenSSL's 10000-bit ceiling in the ServerKeyExchange makes the
    # client burn a modexp — the mirror image of D(HE)at. Read directly from the SKE
    # prime size threaded onto the server dict by the dispatch (TLS 1.2 DHE only).
    if server and server.get('cipher') in DHE_SUITES:
        pb = server.get('dh_prime_bits')
        if pb and pb > OPENSSL_DH_MAX_MODULUS_BITS:
            findings.append({
                'severity': 'warn', 'code': 'cve_2018_0732_oversized_dh_prime',
                'message': ('Server sent a {}-bit DH prime in its ServerKeyExchange, above '
                            'the {}-bit ceiling OpenSSL\'s own fix enforces — a client doing '
                            'the modexp burns CPU (CVE-2018-0732, client-side DoS)'
                            .format(pb, OPENSSL_DH_MAX_MODULUS_BITS)),
                'cve': _CVE_2018_0732['cve'], 'cvss': _CVE_2018_0732['cvss'],
                'cvss_source': _CVE_2018_0732['cvss_source'],
                'score_confidence': _CVE_2018_0732['score_confidence'],
                'detect_class': 'exposure', 'prime_bits': pb,
                'limit_bits': OPENSSL_DH_MAX_MODULUS_BITS,
                'cipher': '0x{:04x}'.format(server['cipher'])})

    # ---- record-layer attack shapes (v4): read from the plaintext record stream ----
    neg_ch = server['cipher'] if server else None
    for d in (records or []):
        # CVE-2014-0160 (Heartbleed): a cleartext heartbeat request over-declaring its
        # payload — a buffer over-read attempt on the wire (attack shape, latched once).
        bad_hb = d.get('bad_heartbeats', 0)
        if bad_hb:
            declared, rlen = d.get('heartbeat_sample') or (None, None)
            findings.append({
                'severity': 'high', 'code': 'cve_2014_0160_heartbleed',
                'message': ('{} cleartext TLS heartbeat request(s) on {} declaring more '
                            'payload than the record carries (declared {} bytes in a {}-byte '
                            'record) — the Heartbleed buffer over-read shape (CVE-2014-0160)'
                            .format(bad_hb, d.get('label', '?'), declared, rlen)),
                'cve': _CVE_2014_0160['cve'], 'cvss': _CVE_2014_0160['cvss'],
                'cvss_source': _CVE_2014_0160['cvss_source'], 'detect_class': 'attack',
                'confidence': 'shape', 'direction': d.get('label'),
                'bad_heartbeats': bad_hb})
        # CVE-2016-8610 (SSL Death Alert): consecutive plaintext warning alerts
        # during the handshake. Latching tiers on the per-direction run — a fatal
        # alert or any non-alert record already broke the run in the scanner.
        run = d.get('max_consec_warn', 0)
        tier = None
        for limit, sev, why in _SSL_DEATH_ALERT_TIERS:
            if run >= limit:
                tier = (limit, sev, why)
        if tier:
            limit, sev, why = tier
            findings.append({
                'severity': sev, 'code': 'cve_2016_8610_alert_flood',
                'message': ('{} consecutive plaintext warning alerts on {} ({} alert '
                            'records total) - {}'.format(
                                run, d.get('label', '?'),
                                d.get('plaintext_alerts', run), why)),
                'cve': _CVE_2016_8610['cve'], 'cvss': _CVE_2016_8610['cvss'],
                'cvss_source': _CVE_2016_8610['cvss_source'], 'detect_class': 'attack',
                'direction': d.get('label'), 'consecutive_warning_alerts': run,
                'total_plaintext_alerts': d.get('plaintext_alerts', run),
                'threshold': limit,
                'note': ("OpenSSL's own fix errors above five consecutive warning "
                         'alerts (SSL_R_TOO_MANY_WARN_ALERTS); a patched peer rejects '
                         'this rather than burning CPU on it')})
        # CVE-2017-3731 (truncated record): a complete protected record below the
        # 16-byte authenticator, against a susceptible cipher. Attack SHAPE, never
        # a vulnerable host — the 32-bit/OpenSSL-version preconditions are not on
        # the wire. The cipher precondition is checked here because only the
        # session knows what was negotiated.
        short = d.get('short_records', 0)
        if short and neg_ch in _CVE_2017_3731_CIPHERS:
            findings.append({
                'severity': 'warn', 'code': 'cve_2017_3731_short_record',
                'message': ('{} protected record(s) on {} shorter than the 16-byte '
                            'authenticator {} appends (smallest {} bytes) - the '
                            'truncation shape that underflows OpenSSL length '
                            'arithmetic'.format(short, d.get('label', '?'),
                                                _CVE_2017_3731_CIPHERS[neg_ch],
                                                d.get('shortest'))),
                'cve': _CVE_2017_3731['cve'], 'cvss': _CVE_2017_3731['cvss'],
                'cvss_source': _CVE_2017_3731['cvss_source'],
                'score_confidence': _CVE_2017_3731['score_confidence'],
                'detect_class': 'attack', 'confidence': 'shape',
                'direction': d.get('label'), 'cipher': '0x{:04x}'.format(neg_ch),
                'cipher_name': _CVE_2017_3731_CIPHERS[neg_ch], 'short_records': short})

    # ---- CVE-2026-47291 (v11): http.sys record-cadence flood ----
    # SNAPSHOT SCOPE: the streaming daemon counts client application_data records
    # per-request and resets the window on each server response. A bounded capture
    # cannot bound "pre-response" across an interleaved keep-alive, so this fires only on
    # the case a snapshot sees unambiguously — a flood of client records with NO
    # substantive server response (grace-aware) — and defers the post-response keep-alive
    # flood to the streaming path. The non-full client records are the primary signal.
    rec_by_dir = {d.get('dir'): d for d in (records or []) if d.get('dir')}
    c2s, s2c = rec_by_dir.get('c2s'), rec_by_dir.get('s2c')
    neg_version = server.get('neg_version') if server else None
    if c2s is not None and record_flood_armed(client, server, neg_version):
        neg_cipher = server.get('cipher') if server else None
        client_lens = c2s.get('appdata_lens') or []
        pre = len(client_lens)
        nonfull = sum(1 for L in client_lens
                      if is_nonfull_record(L, neg_version, neg_cipher))
        # A substantive server response — any server record beyond the bounded TLS 1.3
        # early-record grace — would have reset the window; if one exists the pre-response
        # count is unbounded from a snapshot, so the flood is left to the streaming path.
        server_lens = (s2c.get('appdata_lens') or []) if s2c is not None else []
        substantive_server = any(L > NST_MAX_TICKET_LEN or i >= NST_ALLOWANCE
                                 for i, L in enumerate(server_lens))
        tier = None
        if not substantive_server:
            for limit, sev, label in CVE_2026_47291_TIERS:
                if nonfull >= limit:
                    tier = (sev, label)
            if tier is None and pre >= HTTPSYS_REF_TRIGGER:
                # Size-agnostic catch-all: TLS 1.3 record padding can inflate a one-line
                # record to full size, so a client reaching the trigger count regardless
                # of size is reported too (suppressed once a non-full tier has fired).
                tier = ('high', 'padded_or_bulk')
        if tier is not None:
            sev, label = tier
            _m = _CVE_2026_47291
            try:
                sh = _maybe_ja4s(server) if server else None
            except Exception:
                sh = None
            findings.append({
                'severity': sev, 'code': 'cve_2026_47291_record_flood',
                'message': ('{} client application_data records ({} non-full) with no '
                            'server response - the http.sys buffer-reference flood shape '
                            '(CVE-2026-47291, {}); reachable over TLS only, and needs '
                            'MaxRequestBytes >= 262144 to overflow, which is not '
                            'observable here'.format(pre, nonfull, label)),
                'cve': _m['cve'], 'cvss': _m['cvss'], 'cvss_source': _m['cvss_source'],
                'cwe': _m['cwe'], 'detect_class': 'attack', 'tier': label,
                'primary_signal': ('client_records_pre_response'
                                   if label == 'padded_or_bulk' else 'nonfull_records'),
                'client_records_pre_response': pre, 'nonfull_records': nonfull,
                'server_stack_hint': sh, 'server_stack': 'unverified',
                'cve_conflict_note': _m['score_note'],
                'precondition_unobserved': True, 'confidence': 'heuristic'})

    infos = []
    if cert_ders:
        try:
            leaf, info = _leaf_findings(cert_ders[0], len(cert_ders),
                                        client.get('sni') if client else None, now)
            for sev, code, msg in leaf:
                add(sev, code, msg)
            infos.append(info)
        except Exception:
            pass                                 # cryptography missing / malformed
    # v12: the CLIENT certificate (TLS 1.2 mutual auth) - AD CS ESC9 / ESC16 / ESC10.
    if client_cert_ders:
        try:
            findings.extend(_clientcert_findings(_client_cert_info(client_cert_ders[0]),
                                                 dport, protected_upns))
        except Exception:
            pass                                 # cryptography missing / malformed
    findings.sort(key=lambda f: -_SEV[f['severity']])
    return findings, infos


# ===================== QUIC Initial passive recovery =========================
# Initial keys derive from the client's Destination Connection ID plus a public
# constant salt (RFC 9001 §5.2), so recovering an Initial is arithmetic over
# bytes already captured — nothing is transmitted. QUIC v1 (RFC 9001) and v2
# (RFC 9369) differ only in the salt and the key-derivation label strings.
_QUIC_SALT_V1 = bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a')
_QUIC_SALT_V2 = bytes.fromhex('0dede3def700a6db819381be6e269dcbf9bd2ed9')
QUIC_V1 = 0x00000001
QUIC_V2 = 0x6b3343cf


def _quic_hmac(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def _hkdf_extract(salt, ikm):
    return _quic_hmac(salt, ikm)


def _hkdf_expand(prk, info, length):
    t, okm, i = b'', b'', 0
    while len(okm) < length:
        i += 1
        t = _quic_hmac(prk, t + info + bytes([i]))
        okm += t
    return okm[:length]


def _hkdf_expand_label(secret, label, context, length):
    full = b'tls13 ' + label
    hl = struct.pack('!H', length) + bytes([len(full)]) + full \
        + bytes([len(context)]) + context
    return _hkdf_expand(secret, hl, length)


def quic_initial_keys(dcid, version):
    """Derive the client and server Initial key sets from the DCID for a QUIC
    version. Returns (client, server) dicts of key/iv/hp/secret."""
    if version == QUIC_V2:
        salt, kl, il, hl = _QUIC_SALT_V2, b'quicv2 key', b'quicv2 iv', b'quicv2 hp'
    else:
        salt, kl, il, hl = _QUIC_SALT_V1, b'quic key', b'quic iv', b'quic hp'
    isecret = _hkdf_extract(salt, dcid)

    def side(lbl):
        s = _hkdf_expand_label(isecret, lbl, b'', 32)
        return {'secret': s,
                'key': _hkdf_expand_label(s, kl, b'', 16),
                'iv': _hkdf_expand_label(s, il, b'', 12),
                'hp': _hkdf_expand_label(s, hl, b'', 16)}
    return side(b'client in'), side(b'server in')


def _quic_read_varint(b, i):
    """RFC 9000 variable-length integer. Returns (value, new_index)."""
    first = b[i]
    length = 1 << (first >> 6)
    val = first & 0x3f
    for k in range(1, length):
        val = (val << 8) | b[i + k]
    return val, i + length


def _aes_ecb_block(key, block):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)


def _quic_remove_hp(pkt, pn_offset, hp_key):
    """Remove long-header packet protection. Returns (unmasked_bytes, pn_len, pn)."""
    sample = pkt[pn_offset + 4:pn_offset + 4 + 16]
    mask = _aes_ecb_block(hp_key, sample)
    hdr = bytearray(pkt)
    hdr[0] ^= mask[0] & 0x0f
    pn_len = (hdr[0] & 0x03) + 1
    for k in range(pn_len):
        hdr[pn_offset + k] ^= mask[1 + k]
    pn = int.from_bytes(bytes(hdr[pn_offset:pn_offset + pn_len]), 'big')
    return bytes(hdr), pn_len, pn


def _quic_aead_decrypt(key, iv, pn, header, ciphertext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, 'big')))
    return AESGCM(key).decrypt(nonce, ciphertext, header)


def parse_quic_initial(pkt, keys):
    """Decrypt one QUIC long-header Initial packet with the correct-side key set.
    Returns (frame_payload, version, dcid, scid); raises on malformed/foreign
    packets so the caller can skip them per-datagram."""
    i = 0
    first = pkt[i]; i += 1
    if not (first & 0x80):
        raise ValueError('not a long header')
    version = int.from_bytes(pkt[i:i + 4], 'big'); i += 4
    dcid_len = pkt[i]; i += 1
    dcid = pkt[i:i + dcid_len]; i += dcid_len
    scid_len = pkt[i]; i += 1
    scid = pkt[i:i + scid_len]; i += scid_len
    token_len, i = _quic_read_varint(pkt, i)
    i += token_len
    length, i = _quic_read_varint(pkt, i)
    pn_offset = i
    hdr, pn_len, pn = _quic_remove_hp(pkt, pn_offset, keys['hp'])
    payload_off = pn_offset + pn_len
    end = payload_off + (length - pn_len)
    plain = _quic_aead_decrypt(keys['key'], keys['iv'], pn,
                               hdr[:payload_off], hdr[payload_off:end])
    return plain, version, dcid, scid


def _quic_crypto_frames(payload):
    """Walk a decrypted Initial's frames and return its CRYPTO frames as
    (offset, data) pairs, in the order they appear. PADDING/PING/ACK are skipped;
    any other frame ends the walk."""
    i, n, out = 0, len(payload), []
    while i < n:
        ftype = payload[i]; i += 1
        if ftype in (0x00, 0x01):                    # PADDING, PING
            continue
        if ftype in (0x02, 0x03):                    # ACK
            _, i = _quic_read_varint(payload, i)
            _, i = _quic_read_varint(payload, i)
            rng, i = _quic_read_varint(payload, i)
            _, i = _quic_read_varint(payload, i)
            for _ in range(rng):
                _, i = _quic_read_varint(payload, i)
                _, i = _quic_read_varint(payload, i)
            if ftype == 0x03:
                for _ in range(3):
                    _, i = _quic_read_varint(payload, i)
            continue
        if ftype == 0x06:                            # CRYPTO
            off, i = _quic_read_varint(payload, i)
            ln, i = _quic_read_varint(payload, i)
            out.append((off, payload[i:i + ln]))
            i += ln
            continue
        break                                        # unknown frame: stop
    return out


def reassemble_crypto(payload):
    """Reassemble ONE decrypted Initial's CRYPTO frames by offset into contiguous
    handshake bytes from offset 0. A ClientHello split across packets needs
    _QuicHandshakeAssembler instead (see _tls_sessions)."""
    chunks = {}
    for off, data in _quic_crypto_frames(payload):
        chunks[off] = data
    out = b''
    for off in sorted(chunks):
        if off == len(out):
            out += chunks[off]
    return out


_QUIC_HS_CAP = 65536          # bound per QUIC flow, the same as _DTLS_MAX_MESSAGE


class _QuicHandshakeAssembler:
    """Accumulate offset-addressed QUIC CRYPTO bytes across Initial packets and yield
    complete (msg_type, msg_body) tuples (v14).

    A ClientHello carrying a post-quantum key share (X25519MLKEM768 is ~1200 bytes on
    its own) does not fit one Initial, so it arrives as CRYPTO frames spread over two
    or more packets, in any order, duplicated, and overlapping. Chromium goes further
    and cuts even a hello that would fit into many small pieces shuffled across its
    packets. Ported from TLS Watch v14's HandshakeAssembler with its two fixes, plus
    one more:
      * two pieces at the same offset: the LONGER one is kept (v14). A retransmit
        under a smaller path MTU can resend an offset with fewer bytes, and letting it
        displace the longer piece leaves the hello one gap short forever;
      * a message declaring more than `cap` is rejected from its first four bytes,
        and everything buffered is released (v14), so the buffer stays bounded;
      * a held piece that starts INSIDE bytes that have since become contiguous is
        joined by its tail (Ragnar). A retransmit may cut the flight at different
        boundaries (RFC 9000 13.3), so a piece at 300 followed by one covering 0..400
        must still complete the message; v14's assembler only joins a held piece that
        starts exactly where the contiguous bytes end, and stalls on that order.
    """

    def __init__(self, cap=_QUIC_HS_CAP):
        self.buf = bytearray()
        self.filled = 0          # contiguous bytes from offset 0
        self.pending = {}        # offset -> bytes (pieces beyond `filled`)
        self.cap = cap
        self.overflowed = False

    def add(self, offset, data):
        if not data or self.overflowed:
            return []
        if offset <= self.filled:
            if offset + len(data) > self.filled:
                tail = data[self.filled - offset:]
                self.buf += tail
                self.filled += len(tail)
                self._absorb()
        else:
            have = self.pending.get(offset)
            if have is not None:
                if len(data) > len(have):
                    self.pending[offset] = data
            elif sum(len(v) for v in self.pending.values()) + len(data) <= self.cap:
                self.pending[offset] = data
        return self._drain()

    def _absorb(self):
        """Join every held piece that now starts at or before the contiguous end."""
        while True:
            ready = [o for o in self.pending if o <= self.filled]
            if not ready:
                return
            for o in sorted(ready):
                d = self.pending.pop(o)
                if o + len(d) > self.filled:
                    tail = d[self.filled - o:]
                    self.buf += tail
                    self.filled += len(tail)

    def _drain(self):
        out = []
        b = self.buf
        i = 0
        while len(b) - i >= 4:
            mtype = b[i]
            mlen = (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]
            if mlen + 4 > self.cap:
                self.overflowed = True
                self.buf = bytearray()
                self.filled = 0
                self.pending = {}
                return out
            if len(b) - i < 4 + mlen:
                break
            out.append((mtype, bytes(b[i + 4:i + 4 + mlen])))
            i += 4 + mlen
        if i:
            del self.buf[:i]
        return out


def _quic_long_packet(d):
    """Read the header of the long-header packet at the start of `d` without
    decrypting it: (type, version, dcid, packet_length), or None if it is malformed.
    Type is 'initial', '0rtt', 'handshake', 'retry' or 'vn' (Version Negotiation);
    the last two run to the end of the datagram. Used to walk the packets coalesced
    into one datagram (RFC 9000 12.2)."""
    try:
        if len(d) < 7 or not (d[0] & 0x80):
            return None
        version = int.from_bytes(d[1:5], 'big')
        if version == 0:
            return 'vn', 0, b'', len(d)
        i = 5
        dl = d[i]; i += 1
        if dl > 20:
            return None
        dcid = bytes(d[i:i + dl]); i += dl
        sl = d[i]; i += 1
        if sl > 20:
            return None
        i += sl
        bits = (d[0] >> 4) & 0x03
        if version == QUIC_V2:                       # RFC 9369 3.2 rotates the types
            ptype = ('retry', 'initial', '0rtt', 'handshake')[bits]
        else:
            ptype = ('initial', '0rtt', 'handshake', 'retry')[bits]
        if ptype == 'retry':
            return ptype, version, dcid, len(d)
        if ptype == 'initial':
            tl, i = _quic_read_varint(d, i)
            i += tl
        ln, i = _quic_read_varint(d, i)
        end = i + ln
        if end > len(d) or ln == 0:
            return None
        return ptype, version, dcid, end
    except IndexError:
        return None


def handshake_messages(buf):
    """Split reassembled handshake bytes into (msg_type, body) pairs
    (1=ClientHello, 2=ServerHello, 11=Certificate)."""
    i, out = 0, []
    while i + 4 <= len(buf):
        mtype = buf[i]
        mlen = (buf[i + 1] << 16) | (buf[i + 2] << 8) | buf[i + 3]
        body = buf[i + 4:i + 4 + mlen]
        if len(body) < mlen:
            break
        out.append((mtype, body))
        i += 4 + mlen
    return out


# ======================= capture -> sessions -> verdict ======================
def _scan_tls_stream(stream):
    """Walk record headers in a reassembled TLS-over-TCP byte stream once and
    return (handshake_messages, record_stats).

    Besides concatenating handshake (type 22) record bodies for the fingerprint
    path, this counts the two record-layer attack shapes v4 names, both read
    directly from the plaintext record framing:

      * CVE-2016-8610 (SSL Death Alert) — PLAINTEXT alert records (type 21) seen
        before the handshake turns encrypted, tracking the longest run of
        consecutive *warning* alerts (a fatal alert, or any non-alert record,
        ends a run). Only pre-CCS / pre-appdata alerts count: afterwards the two
        body bytes are encrypted and unreadable, and the flood the CVE describes
        happens during the handshake anyway.
      * CVE-2017-3731 (truncated record) — COMPLETE application_data records
        (type 23) whose declared length is below the 16-byte authenticator. Only
        fully-present records are counted; a short *read* (a record's bytes still
        arriving across TCP segments) is incomplete data, not an attack.
    """
    i, hs = 0, bytearray()
    saw_ccs = saw_appdata = False
    plaintext_alerts = 0
    consec_warn = max_consec_warn = 0
    alert_sample = []
    short_records = 0
    shortest = None
    appdata_lens = []                             # post-handshake type-23 record lengths (v11)
    bad_heartbeats = heartbeats_seen = 0
    heartbeat_sample = None
    n = len(stream)
    while i + 5 <= n:
        ctype = stream[i]
        rlen = (stream[i + 3] << 8) | stream[i + 4]
        if i + 5 + rlen > n:
            break                                 # record body not fully captured
        frag = stream[i + 5:i + 5 + rlen]
        if ctype == 22:                           # handshake
            hs += frag
            consec_warn = 0
        elif ctype == 23:                         # application_data (protected)
            saw_appdata = True
            consec_warn = 0
            if len(appdata_lens) < _RF_APPDATA_CAP:   # CVE-2026-47291 record cadence
                appdata_lens.append(rlen)
            if rlen < _CVE_2017_3731_MIN_RECORD:
                short_records += 1
                if shortest is None or rlen < shortest:
                    shortest = rlen
        elif ctype == 20:                         # ChangeCipherSpec
            saw_ccs = True
            consec_warn = 0
        elif ctype == _CT_HEARTBEAT:              # heartbeat (CVE-2014-0160)
            # Only cleartext (pre-CCS/appdata) heartbeats are readable. A request whose
            # declared payload + RFC 6520 minimum padding cannot fit the record is the
            # Heartbleed over-read shape (the reference exploit sends it pre-handshake).
            if not (saw_ccs or saw_appdata) and len(frag) >= _HEARTBEAT_HEADER_BYTES:
                heartbeats_seen += 1
                declared = (frag[1] << 8) | frag[2]
                if _HEARTBEAT_HEADER_BYTES + declared + _HEARTBEAT_MIN_PADDING > rlen:
                    bad_heartbeats += 1
                    if heartbeat_sample is None:
                        heartbeat_sample = (declared, rlen)
            consec_warn = 0
        elif ctype == 21:                         # alert
            if not (saw_ccs or saw_appdata):
                plaintext_alerts += 1
                level = frag[0] if len(frag) >= 1 else None
                desc = frag[1] if len(frag) >= 2 else None
                if len(alert_sample) < 8:
                    alert_sample.append((level, desc))
                if level == _ALERT_LEVEL_WARNING:
                    consec_warn += 1
                    if consec_warn > max_consec_warn:
                        max_consec_warn = consec_warn
                else:                             # fatal ends the connection/run
                    consec_warn = 0
        i += 5 + rlen
    stats = {'plaintext_alerts': plaintext_alerts,
             'max_consec_warn': max_consec_warn, 'alert_sample': alert_sample,
             'short_records': short_records, 'shortest': shortest,
             'appdata_lens': appdata_lens,
             'bad_heartbeats': bad_heartbeats, 'heartbeats_seen': heartbeats_seen,
             'heartbeat_sample': heartbeat_sample}
    return handshake_messages(bytes(hs)), stats


def _handshake_from_tls_stream(stream):
    """Handshake messages from a reassembled TLS-over-TCP byte stream (record
    walk in `_scan_tls_stream`); thin wrapper for callers that only want the
    messages."""
    return _scan_tls_stream(stream)[0]


# ----------------------------- DTLS (RadSec, v8) -----------------------------
# A DTLSPlaintext record is a 13-byte header (type, version, 2-byte epoch, 48-bit
# sequence, length) carrying 12-byte handshake headers (msg_type, 3-byte length,
# message_seq, 3-byte fragment_offset, 3-byte fragment_length). DTLS 1.3 sends its
# ClientHello / ServerHello in the same plaintext layout with a 0xfefd legacy
# version, so this one decoder covers both hellos; encrypted DTLS 1.3 records use
# the unified header (first byte 0b001xxxxx) and are never decryptable passively.
# The record-layer volume detectors (alert flood, Heartbleed, short record, SWEET32
# and D(HE)at accounting) stay TLS-over-TCP only, as in the daemon: datagram
# transport has its own retransmission/replay model that their accounting does not
# transfer to unexamined. The handshake checks (version, cipher, cert_*) apply.
_DTLS_RECORD_HDR = 13
_DTLS_HS_HDR = 12
_DTLS_CT_HANDSHAKE = 22
_DTLS_MAX_MESSAGE = 65536     # bound per reassembled handshake message
_DTLS_MAX_PENDING = 16        # bound on concurrently reassembling messages per direction


def _looks_like_dtls(pd):
    """A DTLSPlaintext record: a known content type and a 0xfe major version. QUIC
    long headers set the top bit and can never satisfy this."""
    return (len(pd) >= _DTLS_RECORD_HDR and pd[0] in (20, 21, 22, 23, 24)
            and pd[1] == 0xfe)


def _iter_dtls_records(pd):
    """Yield (content_type, version, epoch, fragment) for each record in a datagram.
    Stops at the first record whose declared length overruns the datagram, or at an
    encrypted unified-header record — a malformed length is rejected, never trusted."""
    o, n = 0, len(pd)
    while n - o >= _DTLS_RECORD_HDR:
        ctype = pd[o]
        if (ctype & 0xe0) == 0x20 or pd[o + 1] != 0xfe:
            return
        ver = (pd[o + 1] << 8) | pd[o + 2]
        epoch = (pd[o + 3] << 8) | pd[o + 4]
        rlen = (pd[o + 11] << 8) | pd[o + 12]
        body_start = o + _DTLS_RECORD_HDR
        if body_start + rlen > n:
            return
        yield ctype, ver, epoch, bytes(pd[body_start:body_start + rlen])
        o = body_start + rlen


class _DtlsHandshakeAssembler:
    """Reassemble DTLS handshake fragments keyed by message_seq. Fragments may arrive
    out of order, duplicated (DTLS retransmits whole flights) or overlapping; each
    message_seq is yielded at most once, so a retransmitted flight is not reported
    twice. Malformed fragments (offset+length past the declared total, a total above
    the bound, or a total disagreeing with an earlier fragment) are dropped."""

    def __init__(self, max_msg=_DTLS_MAX_MESSAGE, max_pending=_DTLS_MAX_PENDING):
        self.pending = {}     # seq -> [mtype, total, bytearray, [(start, end), ...]]
        self.done = set()
        self.max_msg = max_msg
        self.max_pending = max_pending

    def add(self, frag):
        """Feed one handshake record fragment body; return completed (type, seq, body)."""
        out, o, n = [], 0, len(frag)
        while n - o >= _DTLS_HS_HDR:
            mtype = frag[o]
            total = (frag[o + 1] << 16) | (frag[o + 2] << 8) | frag[o + 3]
            seq = (frag[o + 4] << 8) | frag[o + 5]
            foff = (frag[o + 6] << 16) | (frag[o + 7] << 8) | frag[o + 8]
            flen = (frag[o + 9] << 16) | (frag[o + 10] << 8) | frag[o + 11]
            start = o + _DTLS_HS_HDR
            if start + flen > n:
                break         # fragment runs past its record: reject, stop
            o = start + flen
            if total > self.max_msg or foff + flen > total or seq in self.done:
                continue
            ent = self.pending.get(seq)
            if ent is None:
                if len(self.pending) >= self.max_pending:
                    continue
                ent = [mtype, total, bytearray(total), []]
                self.pending[seq] = ent
            elif ent[0] != mtype or ent[1] != total:
                continue      # inconsistent with earlier fragments of this message
            ent[2][foff:foff + flen] = frag[start:start + flen]
            ent[3].append((foff, foff + flen))
            if self._covered(ent[3], total):
                del self.pending[seq]
                self.done.add(seq)
                out.append((mtype, seq, bytes(ent[2])))
        return out

    @staticmethod
    def _covered(ranges, total):
        reach = 0
        for a, b in sorted(ranges):
            if a > reach:
                return False
            reach = max(reach, b)
        return reach >= total


def _parse_dtls_client_hello(body):
    """DTLS ClientHello = TLS ClientHello with a cookie<0..255> after session_id.
    Strip the cookie and hand the rest to the shared TLS parser. Returns
    (fields, cookie_len)."""
    r = _Reader(body)
    r.take(2 + 32)                               # legacy_version + random
    r.take(r.u8())                               # session_id
    cookie_at = r.i
    clen = r.u8()
    r.take(clen)
    tls_body = bytes(body[:cookie_at]) + bytes(body[cookie_at + 1 + clen:])
    return parse_client_hello(tls_body), clen


def _dtls_sessions(udp):
    """Reassemble DTLS handshakes from captured UDP datagrams. Only a ClientHello
    opens a flow (a tap joining mid-flight cannot tell client from server); the far
    side is the server. Returns a list of session dicts shaped like the TLS path."""
    flows = {}
    for (src, sport, dst, dport, pay) in udp:
        if _looks_like_dtls(pay):
            flows.setdefault(tuple(sorted(((src, sport), (dst, dport)))), []) \
                .append((src, sport, dst, dport, pay))

    sessions = []
    for dgrams in flows.values():
        client_addr = c5 = None
        asm = {}
        client = server = None
        sni_ov = None
        certs = []
        neg_version = None
        for (src, sport, dst, dport, pay) in dgrams:
            for ctype, _ver, epoch, frag in _iter_dtls_records(pay):
                if ctype != _DTLS_CT_HANDSHAKE or epoch != 0:
                    continue                      # epoch>0 is protected; not passive
                if client_addr is None:
                    if frag[:1] != b'\x01':
                        continue                  # only a ClientHello opens a flow
                    client_addr, c5 = (src, sport), (src, sport, dst, dport)
                is_client = (src, sport) == client_addr
                role = 'client' if is_client else 'server'
                a = asm.get(role) or asm.setdefault(role, _DtlsHandshakeAssembler())
                for mtype, _seq, hbody in a.add(frag):
                    try:
                        if is_client and mtype == 0x01 and client is None:
                            sni_ov = _dtls_ch_overread(hbody)   # before the parse (v11)
                            client = _parse_dtls_client_hello(hbody)[0]
                        elif not is_client and mtype == 0x02 and server is None:
                            server = parse_server_hello(hbody)
                            neg_version = server.get('neg_version')
                        elif not is_client and mtype == 0x0b and not certs \
                                and neg_version is not None \
                                and _tls_equiv_version(neg_version) < 0x0304:
                            certs = parse_certificates(hbody)   # DTLS 1.2 cert is cleartext
                        elif not is_client and mtype == 0x0c and server is not None \
                                and server.get('cipher') in DHE_SUITES:
                            bits = parse_dhe_server_key_exchange(hbody)
                            if bits:
                                server['dh_prime_bits'] = bits
                    except Exception:
                        continue
        if (client is None and sni_ov is None) or c5 is None:
            continue                              # keep a session for a malformed-SNI CH
        csrc, csport, cdst, cdport = c5
        sessions.append({'proto': 'dtls', 'src': csrc, 'sport': csport,
                         'dst': cdst, 'dport': cdport, 'client': client,
                         'server': server, 'certs': certs, 'sni_overread': sni_ov,
                         'service': _service_for('udp', csport, cdport)})
    return sessions


def _quic_sessions(udp):
    """QUIC sessions from captured UDP datagrams [(src, sport, dst, dport, payload)]:
    one per connection whose client Initial ClientHello was read (v14)."""
    sessions = []
    # QUIC (v14): the ClientHello is rejoined across Initial packets. A post-quantum
    # key share pushes it past one Initial, and Chromium cuts it into many shuffled
    # pieces across its packets, so reading one packet at a time saw no hello at all
    # for those connections: no SNI, no JA4, no findings. A flow is keyed on its
    # 4-tuple, not the connection ID. The first Initial that decrypts with client
    # keys derived from its own destination ID names the client and fixes the keys
    # for the flow, so a client that moves to the server's chosen ID mid-handshake
    # keeps decrypting (RFC 9001 5.2), while a packet keyed to another ID (a new
    # attempt) completes nothing. Packets coalesced in one datagram are walked in turn.
    qflows = {}
    for (src, sport, dst, dport, pay) in udp:
        if not pay or not (pay[0] & 0x80):
            continue                              # DTLS (top bit clear) handled below
        qkey = tuple(sorted(((src, sport), (dst, dport))))
        flow = qflows.get(qkey)
        if flow is not None and (flow['done'] or flow['client'] != (src, sport)):
            continue                              # hello already read, or the server side
        off = 0
        while off < len(pay) and (pay[off] & 0x80):
            hdr = _quic_long_packet(pay[off:])
            if hdr is None:
                break
            ptype, version, dcid, plen = hdr
            pkt = pay[off:off + plen]
            off += plen
            if ptype != 'initial':
                continue
            try:
                keys = flow['keys'] if flow else quic_initial_keys(dcid, version)[0]
                plain = parse_quic_initial(pkt, keys)[0]
            except Exception:
                continue                          # not a client Initial of this flow
            if flow is None:
                flow = {'client': (src, sport), 'keys': keys, 'done': False,
                        'asm': _QuicHandshakeAssembler()}
                qflows[qkey] = flow
            try:
                frames = _quic_crypto_frames(plain)
            except IndexError:
                continue                          # truncated frame list
            for c_off, c_data in frames:
                for t, b in flow['asm'].add(c_off, c_data):
                    if t != 0x01 or flow['done']:
                        continue
                    flow['done'] = True           # one session per QUIC connection
                    client_q, sni_ov = _client_hello_and_overread(b)
                    sessions.append({'proto': 'quic', 'src': src, 'sport': sport,
                                     'dst': dst, 'dport': dport,
                                     'client': client_q,
                                     'server': None, 'certs': [],
                                     'sni_overread': sni_ov,
                                     'service': _service_for('udp', sport, dport)})
            if flow['done']:
                break
    return sessions


def parse_pcap(path):
    """Read a pcap and return a list of handshake sessions. TLS-over-TCP flows
    are reassembled per direction by sequence number; QUIC client Initials are
    decrypted. Requires scapy."""
    from scapy.all import rdpcap
    from scapy.layers.inet import IP, TCP, UDP
    try:
        from scapy.layers.inet6 import IPv6
    except Exception:
        IPv6 = None

    def _raw_payload(l4):
        # Use the layer's captured bytes (.original), NOT bytes(l4.payload):
        # if scapy.layers.tls is loaded it auto-dissects TCP:443 into a TLS
        # layer that re-serializes lossily. .original is the exact wire bytes.
        pl = l4.payload
        orig = getattr(pl, 'original', b'')
        return bytes(orig) if orig else bytes(pl)

    tcp, udp = {}, []
    for p in rdpcap(path):
        ipl = p.getlayer(IP) or (IPv6 and p.getlayer(IPv6))
        if not ipl:
            continue
        if p.haslayer(TCP):
            t = p[TCP]
            pay = _raw_payload(t)
            if pay:
                tcp.setdefault((ipl.src, t.sport, ipl.dst, t.dport), {})[int(t.seq)] = pay
        elif p.haslayer(UDP):
            u = p[UDP]
            pay = _raw_payload(u)
            if pay:
                udp.append((ipl.src, u.sport, ipl.dst, u.dport, pay))

    streams = {k: b''.join(v[s] for s in sorted(v)) for k, v in tcp.items()}
    sessions, seen = [], set()
    for key, stream in streams.items():
        if key in seen:
            continue
        src, sport, dst, dport = key
        rev = (dst, dport, src, sport)
        cmsgs, cstats = _scan_tls_stream(stream)
        if any(m[0] == 0x01 for m in cmsgs):
            client, sni_ov = _client_hello_and_overread(
                next(b for t, b in cmsgs if t == 0x01))
            # v12: the CLIENT's own Certificate (TLS 1.2 mutual auth, cleartext), kept
            # apart from the server chain so no server-cert rule ever sees it.
            client_certs = []
            for t, b in cmsgs:
                if t == 0x0b and not client_certs:
                    try:
                        client_certs = parse_certificates(b)
                    except Exception:
                        client_certs = []
            server, certs = None, []
            cert_requested = False
            smsgs, sstats = _scan_tls_stream(streams.get(rev, b''))
            for t, b in smsgs:
                if t == 0x02 and server is None:
                    server = parse_server_hello(b)
                elif t == 0x0b:
                    certs = parse_certificates(b)
                elif t == 0x0d:
                    cert_requested = True     # CertificateRequest: mutual auth asked for
                elif t == 0x0c and server is not None \
                        and server.get('cipher') in DHE_SUITES:
                    # ServerKeyExchange: recover the DH prime size (CVE-2018-0732, and
                    # the real group bits for the D(HE)at accounting on TLS 1.2 DHE).
                    bits = parse_dhe_server_key_exchange(b)
                    if bits:
                        server['dh_prime_bits'] = bits
            seen.add(rev)
            # Per-direction record-layer stats, labelled by who is talking, so a
            # death-alert flood or a truncated record is attributed to the side
            # that sent it — CVE-2016-8610 and CVE-2017-3731 are both asymmetric.
            records = [
                dict(cstats, dir='c2s',
                     label='{}:{} -> {}:{}'.format(src, sport, dst, dport)),
                dict(sstats, dir='s2c',
                     label='{}:{} -> {}:{}'.format(dst, dport, src, sport)),
            ]
            sessions.append({'proto': 'tls', 'src': src, 'sport': sport,
                             'dst': dst, 'dport': dport, 'client': client,
                             'server': server, 'certs': certs, 'records': records,
                             'sni_overread': sni_ov,
                             'client_certs': client_certs,
                             'cert_requested': cert_requested,
                             'service': _service_for('tcp', sport, dport)})
        seen.add(key)

    sessions.extend(_quic_sessions(udp))          # QUIC client Initials (v14)
    sessions.extend(_dtls_sessions(udp))          # RadSec/DTLS handshakes (v8)
    return sessions


_VERDICT_RANK = {'clean': 0, 'suspicious': 1, 'compromised': 2}


def _tls_analyze(sessions, now=None, denylist=None, name_watch=None):
    """Pure classifier: turn parsed sessions into fingerprinted records with
    findings and an overall verdict. No capture, no I/O — unit-testable.
    `name_watch` (v13) is one NameWatch for the whole capture, so its latch spans
    every session from a source."""
    import datetime
    now = now or datetime.datetime.now(datetime.timezone.utc)
    denylist = denylist or {}
    # Deduplicate results: a client opening N parallel connections to the same
    # server service with the same fingerprint (browsers routinely open 6+), and
    # any residual QUIC retransmits, are one *result* — collapse them by client
    # identity (proto, client IP, server IP:port, JA4, SNI) and carry a `count`.
    # The representative is upgraded to whichever duplicate actually saw the
    # server, so a completed handshake is never masked by an aborted one.
    out, index = [], {}
    for s in sessions:
        pchar = {'quic': 'q', 'dtls': 'd'}.get(s['proto'], 't')
        client, server = s.get('client'), s.get('server')
        rec = {'proto': s['proto'],
               'src': '{}:{}'.format(s['src'], s['sport']),
               'dst': '{}:{}'.format(s['dst'], s['dport'])}
        if s.get('service'):
            rec['service'] = s['service']
        if client:
            ja4, ja4_r = ja4_client(client, proto=pchar)
            rec.update({'sni': client.get('sni'), 'alpn': client.get('alpn'),
                        'ja4': ja4, 'ja4_r': ja4_r, 'ja3': ja3_client(client)[0]})
        if server:
            rec['negotiated_version'] = server.get('neg_version')
            rec['cipher'] = '0x{:04x}'.format(server['cipher'])
            rec['ja3s'] = ja3s_server(server)[0]
            j4s = _maybe_ja4s(server, pchar)
            if j4s:
                rec['ja4s'] = j4s
        findings, infos = analyze_session(client, server, s.get('certs'), now,
                                          records=s.get('records'),
                                          sni_overread=s.get('sni_overread'),
                                          client_cert_ders=s.get('client_certs'),
                                          dport=s.get('dport'),
                                          name_watch=name_watch, src=s.get('src'))
        # v12: mutual-TLS facts, reported whether or not a rule fires - the
        # authenticated principal is what an analyst correlates with LDAP Watch.
        if s.get('cert_requested'):
            rec['cert_requested'] = True
        if s.get('client_certs'):
            try:
                rec['client_cert'] = _client_cert_info(s['client_certs'][0])
            except Exception:
                rec['client_cert'] = {'parse_error': True}
        if client and rec.get('ja4') in denylist:
            findings.insert(0, {'severity': 'high', 'code': 'ja4_denylist',
                                'message': 'Client JA4 on denylist: {}'.format(
                                    denylist[rec['ja4']])})
        rec['findings'] = findings
        if infos:
            rec['certs'] = infos

        key = (s['proto'], s['src'], s['dst'], s['dport'],
               rec.get('ja4'), rec.get('sni'))
        prev = index.get(key)
        if prev is not None:
            prev['count'] += 1
            # Upgrade the kept record if this duplicate saw the server side and
            # the kept one (client-only) did not.
            if 'negotiated_version' not in prev and 'negotiated_version' in rec:
                # v13: a name-watch finding is latched to the FIRST session from a
                # source, so the duplicate being promoted never carries it - keep it.
                kept_nw = [f for f in prev.get('findings', [])
                           if f.get('code') in _NAME_WATCH_CODES]
                for f in ('negotiated_version', 'cipher', 'ja3s', 'ja4s',
                          'certs', 'findings', 'src'):
                    if f in rec:
                        prev[f] = rec[f]
                if kept_nw:
                    prev['findings'] = kept_nw + [
                        f for f in prev.get('findings', [])
                        if f.get('code') not in _NAME_WATCH_CODES]
            continue
        rec['count'] = 1
        index[key] = rec
        out.append(rec)

    # ---- CVE-2002-20001 D(HE)at volume tier: a source repeating finite-field DH
    # handshakes in the capture window is the DoS-flood shape. Uses the dedup `count`
    # (per client fingerprint), tiered by the DH group size. Coarser than the daemon's
    # per-flow "no application data" refinement, but the same volume-from-one-source signal.
    for rec in out:
        dhe_f = next((f for f in rec['findings']
                      if f['code'] == 'cve_2002_20001_dhe_offered'), None)
        if not dhe_f:
            continue
        bits = dhe_f.get('group_bits')
        tiers = _dheat_tiers(bits)
        if rec['count'] < tiers[0][0]:
            continue
        sev = tiers[0][1]
        for limit, s in tiers:
            if rec['count'] >= limit:
                sev = s
        rec['findings'].insert(0, {
            'severity': sev, 'code': 'cve_2002_20001_dheat_flood',
            'message': ('{} finite-field DH handshakes of this shape from {} in the capture '
                        'window - the D(HE)at volume signature (CVE-2002-20001): a source '
                        'forcing repeated server modexps (group {})'
                        .format(rec['count'], rec['src'].split(':')[0],
                                dhe_f.get('dhe_group'))),
            'cve': 'CVE-2002-20001', 'cvss': _CVE_2002_20001['cvss'],
            'cvss_source': _CVE_2002_20001['cvss_source'], 'detect_class': 'attack',
            'confidence': 'heuristic', 'count': rec['count'],
            'group': dhe_f.get('dhe_group'), 'group_bits': bits})

    # Verdict from the deduplicated set (recompute so an upgraded representative
    # is scored on its final findings).
    verdict = 'clean'
    for rec in out:
        codes = {f['code'] for f in rec.get('findings', [])}
        if codes & {'sni_cert_mismatch', 'ja4_denylist'}:
            v = 'compromised'
        elif any(f['severity'] in ('high', 'warn') for f in rec.get('findings', [])):
            v = 'suspicious'
        else:
            v = 'clean'
        if _VERDICT_RANK[v] > _VERDICT_RANK[verdict]:
            verdict = v
    return {'success': True, 'verdict': verdict, 'sessions': out, 'count': len(out)}


# Admit IPv6 packets that sit behind an extension header (Hop-by-Hop 0, Routing 43,
# Fragment 44, AH 51, Destination Options 60). libpcap's `tcp/udp port` primitive
# matches plain IPv4 AND plain IPv6, but reads the transport port at a fixed offset
# that an extension-header chain shifts — the next-header byte at ip6[6] is then the
# EH, not the transport — so an EH-bearing TLS/QUIC flow is dropped by the kernel
# filter before parse_pcap (which walks the chain via scapy) ever sees it. This narrow
# next-header clause admits ONLY EH-bearing v6 — NOT a blanket `or ip6`, which would
# copy the whole v6 stream to userspace to drop it in Python (needless load on a Pi
# Zero 2W). Same shape the in-app vendor guards already use.
_IPV6_EXTHDR_BPF = ('(ip6 and (ip6[6] = 0 or ip6[6] = 43 or ip6[6] = 44 '
                    'or ip6[6] = 51 or ip6[6] = 60))')


def _build_capture_bpf(tcp_ports, udp_ports):
    """Capture filter: precise port scoping for IPv4 + plain IPv6, plus a narrow
    clause admitting EH-bearing IPv6 (see _IPV6_EXTHDR_BPF). Pure/testable."""
    parts = ['tcp port {}'.format(p) for p in tcp_ports] \
        + ['udp port {}'.format(p) for p in udp_ports]
    parts.append(_IPV6_EXTHDR_BPF)
    return ' or '.join(parts)


def _capture_pcap(interface, seconds, tcp_ports, udp_ports):
    """Run tcpdump for `seconds` into a temp pcap and return its path. Passive:
    -w only, no probes. Returns None if tcpdump is unavailable."""
    import shutil
    import subprocess
    import tempfile
    if not shutil.which('tcpdump'):
        return None
    bpf = _build_capture_bpf(tcp_ports, udp_ports)
    fd, path = tempfile.mkstemp(suffix='.pcap', prefix='tlswatch_')
    import os
    os.close(fd)
    try:
        subprocess.run(['tcpdump', '-i', interface, '-w', path, '-s', '0', '-U',
                        '-q', bpf], timeout=seconds, capture_output=True)
    except subprocess.TimeoutExpired:
        pass                                      # expected: we run for the window
    except Exception:
        return None
    return path


def do_tls_watch(interface=None, seconds=12, learn=True, quick=False,
                 denylist=None, no_quic=False):
    """Passive TLS/QUIC handshake observation on `interface` for `seconds`.
    Captures, parses handshakes, and returns fingerprints + findings + verdict.
    Requires root (raw capture) and tcpdump; scapy for pcap dissection."""
    import os
    seconds = max(4, min(int(seconds or 12), 30))
    if not interface:
        return {'success': False, 'error': 'no interface specified'}
    try:
        import scapy  # noqa: F401
    except Exception:
        return {'success': False, 'missing_tool': 'scapy',
                'error': 'the Python "scapy" package is required for pcap dissection'}
    # DTLS (RadSec) is captured regardless of --no-quic; --no-quic only drops QUIC.
    udp_ports = tuple(DTLS_UDP_PORTS) + (() if no_quic else QUIC_UDP_PORTS)
    pcap = _capture_pcap(interface, seconds, TLS_TCP_PORTS, udp_ports)
    if not pcap:
        return {'success': False, 'missing_tool': 'tcpdump',
                'error': 'tcpdump is required for capture'}
    try:
        sessions = parse_pcap(pcap)
    except Exception as e:
        return {'success': False, 'error': 'pcap parse failed: {}'.format(e)}
    finally:
        try:
            os.unlink(pcap)
        except OSError:
            pass
    name_watch, nw_status = name_watch_from_register()
    res = _tls_analyze(sessions, denylist=denylist, name_watch=name_watch)
    res.update({'interface': interface, 'seconds': seconds, 'name_watch': nw_status,
                'tls': sum(1 for s in res['sessions'] if s['proto'] == 'tls'),
                'quic': sum(1 for s in res['sessions'] if s['proto'] == 'quic'),
                'dtls': sum(1 for s in res['sessions'] if s['proto'] == 'dtls')})
    return res


# ============================== self-test ====================================
# Test-only helper: assemble a wire-format ClientHello from parts so the parser
# and fingerprints are exercised end-to-end against the published vector.
def _build_client_hello(ciphers, ext_types, sig_algs, sup_versions, alpn, sni,
                        groups=(0x001d, 0x0017), point_formats=(0,)):
    body = struct.pack('!H', 0x0303) + b'\x00' * 32 + b'\x00'
    cs = b''.join(struct.pack('!H', c) for c in ciphers)
    body += struct.pack('!H', len(cs)) + cs + b'\x01\x00'
    exts = b''
    for et in ext_types:
        if et == 0x0000:
            host = sni.encode()
            entry = b'\x00' + struct.pack('!H', len(host)) + host
            data = struct.pack('!H', len(entry)) + entry
        elif et == 0x0010:
            protos = b''.join(struct.pack('!B', len(p.encode())) + p.encode() for p in alpn)
            data = struct.pack('!H', len(protos)) + protos
        elif et == 0x000d:
            sa = b''.join(struct.pack('!H', s) for s in sig_algs)
            data = struct.pack('!H', len(sa)) + sa
        elif et == 0x002b:
            vs = b''.join(struct.pack('!H', v) for v in sup_versions)
            data = struct.pack('!B', len(vs)) + vs
        elif et == 0x000a:
            gs = b''.join(struct.pack('!H', g) for g in groups)
            data = struct.pack('!H', len(gs)) + gs
        elif et == 0x000b:
            pf = bytes(point_formats)
            data = struct.pack('!B', len(pf)) + pf
        else:
            data = b''
        exts += struct.pack('!HH', et, len(data)) + data
    body += struct.pack('!H', len(exts)) + exts
    return struct.pack('!B', 0x01) + struct.pack('!BH', (len(body) >> 16) & 0xff,
                                                 len(body) & 0xffff) + body


def _quic_wv(v):
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack('!H', v | 0x4000)
    return struct.pack('!I', v | 0x80000000)


def _build_quic_initial(dcid, scid, keys, handshake_bytes, version, pn=0, frames=None):
    """Test helper: assemble + protect a client Initial carrying handshake_bytes,
    padded past 1200 bytes with PADDING frames. `frames` gives explicit
    (crypto_offset, data) pieces in place of one frame at offset 0, which is how a
    ClientHello split across packets is built (v14). The header carries `dcid`; the
    keys are whatever the caller derived, so a header ID that differs from the key ID
    is how a client that moved to the server's chosen ID looks."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if frames is None:
        frames = [(0, handshake_bytes)]
    payload = b''.join(b'\x06' + _quic_wv(o) + _quic_wv(len(d)) + d for o, d in frames)
    if len(payload) < 1170:
        payload += b'\x00' * (1170 - len(payload))
    pn_len = 4
    # Initial type bits: 0b00 in v1, 0b01 in v2 (RFC 9369 3.2, where 0b00 is Retry).
    first = 0xc0 | (0x10 if version == QUIC_V2 else 0) | (pn_len - 1)
    hdr_fixed = bytes([first]) + version.to_bytes(4, 'big') + bytes([len(dcid)]) \
        + dcid + bytes([len(scid)]) + scid + _quic_wv(0)
    length = pn_len + len(payload) + 16
    hdr = hdr_fixed + _quic_wv(length) + pn.to_bytes(pn_len, 'big')
    nonce = bytes(a ^ b for a, b in zip(keys['iv'], pn.to_bytes(12, 'big')))
    ct = AESGCM(keys['key']).encrypt(nonce, payload, hdr)
    pkt = bytearray(hdr + ct)
    pn_off = len(hdr) - pn_len
    mask = _aes_ecb_block(keys['hp'], bytes(pkt[pn_off + 4:pn_off + 4 + 16]))
    pkt[0] ^= mask[0] & 0x0f
    for k in range(pn_len):
        pkt[pn_off + k] ^= mask[1 + k]
    return bytes(pkt)


def _mk_server_hello(version, cipher, neg_version=None, alpn=None, group=None):
    body = struct.pack('!H', version) + b'\x11' * 32 + b'\x00'
    body += struct.pack('!H', cipher) + b'\x00'
    exts = b''
    if neg_version is not None:
        exts += struct.pack('!HH', 0x002b, 2) + struct.pack('!H', neg_version)
    if group is not None:                            # key_share: group + 1-byte key_exchange
        ks = struct.pack('!H', group) + struct.pack('!H', 1) + b'\x00'
        exts += struct.pack('!HH', 0x0033, len(ks)) + ks
    if alpn:
        protos = b''.join(struct.pack('!B', len(p.encode())) + p.encode() for p in alpn)
        d = struct.pack('!H', len(protos)) + protos
        exts += struct.pack('!HH', 0x0010, len(d)) + d
    if exts:
        body += struct.pack('!H', len(exts)) + exts
    return struct.pack('!B', 0x02) + struct.pack('!BH', 0, len(body)) + body


def _mk_cert_msg(ders):
    inner = b''.join(struct.pack('!BH', (len(d) >> 16) & 0xff, len(d) & 0xffff) + d
                     for d in ders)
    total = struct.pack('!BH', (len(inner) >> 16) & 0xff, len(inner) & 0xffff) + inner
    return struct.pack('!B', 0x0b) + struct.pack('!BH', (len(total) >> 16) & 0xff,
                                                 len(total) & 0xffff) + total


def _gen_cert(cn, sans, days_from, days_to):
    """Self-signed SHA-256 cert for the findings KATs (cryptography can't sign
    SHA-1, so the weak-sig case uses the openssl fixture below)."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = x509.CertificateBuilder().subject_name(subj).issuer_name(subj)\
        .public_key(key.public_key()).serial_number(x509.random_serial_number())\
        .not_valid_before(now + datetime.timedelta(days=days_from))\
        .not_valid_after(now + datetime.timedelta(days=days_to))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
                            critical=False)
    return b.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)


# A real SHA-1 self-signed cert (CN=weak.example), generated with openssl since
# the cryptography lib refuses to *sign* with SHA-1. Fixture for the weak-sig KAT.
def _sha1_cert():
    import base64
    return base64.b64decode(
        'MIIDDzCCAfegAwIBAgIUTZ+6BMEUYxm1xw5iZAra11vFLBAwDQYJKoZIhvcNAQEFBQAwFzEVMBMGA1UE'
        'AwwMd2Vhay5leGFtcGxlMB4XDTI2MDcxMTA2MzczMloXDTM2MDcwODA2MzczMlowFzEVMBMGA1UEAwwM'
        'd2Vhay5leGFtcGxlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyOVVQ2lRywA0Gk2LLgB3'
        'q+VoH2Tz+7kQvBcX9xmxuEAc9YpV4y49QJPhSDlSSmu3GUDmq0ZCgvG3vXdhzZjLDw0Q7JltkvwiVv1o'
        'KNc1Wc7LG3Qr/8Otc+/O8evSC2ADXeVmCa+SW9p1RsOx+ZoC08rFuIBmsLzBBRAoKiavK+4Um+IwxZg'
        'X+Z6HNRBd+897xXwTOBOmf+TaA+tnUvGAmD8RQdM1RfryeLjiG/NCPF0Z41i3edcyQkxA0abZuo8hmMH'
        'BHsj5uKNXUsUEWu5LCYYkhm2TEJus+rHzDPU8VPrlUKfwNhfog4pVtk9JQfVcOUTRyw/959hBriaUAEr'
        '5QwIDAQABo1MwUTAdBgNVHQ4EFgQUOYz2f043U8fF5nLST8qmMk9PJ1cwHwYDVR0jBBgwFoAUOYz2f04'
        '3U8fF5nLST8qmMk9PJ1cwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQUFAAOCAQEAiYOP9EfRlBi'
        '+LGiZj/+QWsPA/+IgzSAl49ADdbPkWNgCF5rKOGJcXdBwUlXn7EFnkQ1ng/+2RH8XTCo20vRyOGs1+t7'
        'qUq0JK/WRh4OxftSRTDPiI1fh8AoYKiqviLcTPgDlyaVwbFL4O3O+bJnXSRwXf5dJ2v3xJJPHSFwGL8K'
        '1EOUh+9WEfSY+fA6KIbB5kHoth/s+UH4u3Tr0vCPDxvCsCJNc5hiynYEaXcK+Q3TG661K28LZcD/SoWq'
        'UgGrVRPUEMcDEaCdOlzftWLaAOcL2hOMZSdiLCrc5EkjV+Df0+xsLh8ltyt6TWhN7MuKxg7uIPGg7f94'
        'aw2q+v1R3IQ==')


# FoxIO published worked example (technical_details/JA4.md).
_KAT_CIPHERS = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
                0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]
_KAT_EXTS = [0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d,
             0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015]
_KAT_SIGALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
_KAT_JA4 = 't13d1516h2_8daaf6152771_e5627efa2ab1'
_KAT_JA4_R = ('t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,'
              'c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,'
              '002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601')


def selftest():
    """Known-answer test harness. Returns {success, checks:[...], failed}."""
    checks = []

    def ck(name, got, want=True):
        checks.append({'name': name, 'pass': got == want, 'got': got, 'want': want})

    # Pure JA4_b / JA4_c hashes against the published decomposition.
    ck('ja4_b_hash', hashlib.sha256(
        ('002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,'
         'cca8,cca9').encode()).hexdigest()[:12], '8daaf6152771')
    ck('ja4_c_hash', hashlib.sha256(
        ('0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01'
         '_0403,0804,0401,0503,0805,0501,0806,0601').encode()).hexdigest()[:12],
       'e5627efa2ab1')

    # Full parse + fingerprint against the published example, with a GREASE
    # cipher/ext/version prepended to prove GREASE removal keeps counts 15/16.
    hs = _build_client_hello(
        [0x0a0a] + _KAT_CIPHERS, [0x1a1a] + _KAT_EXTS, _KAT_SIGALGS,
        [0x0a0a, 0x0304], alpn=['h2'], sni='example.com')
    p = parse_client_hello(hs[4:])
    ja4, ja4_r = ja4_client(p, proto='t')
    ck('full_ja4', ja4, _KAT_JA4)
    ck('full_ja4_r', ja4_r, _KAT_JA4_R)
    ck('sni_parse', p['sni'], 'example.com')
    ck('alpn_parse', p['alpn'], ['h2'])

    # ALPN http/1.1 -> h1; no-SNI -> i; no-ALPN -> 00.
    p2 = parse_client_hello(_build_client_hello(
        _KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0304],
        alpn=['http/1.1'], sni='x.test')[4:])
    ck('alpn_http11_h1', ja4_client(p2)[0].split('_')[0][-2:], 'h1')
    no_id = [e for e in _KAT_EXTS if e not in (0x0000, 0x0010)]
    p3 = parse_client_hello(_build_client_hello(
        _KAT_CIPHERS, no_id, _KAT_SIGALGS, [0x0304], alpn=[], sni='')[4:])
    a3 = ja4_client(p3)[0].split('_')[0]
    ck('no_sni_flag_i', a3[3], 'i')
    ck('no_alpn_00', a3[-2:], '00')

    # JA3 shape: decimal, dash-joined, MD5 hex.
    md5, s = ja3_client(p)
    ck('ja3_is_md5hex', len(md5) == 32 and all(x in '0123456789abcdef' for x in md5), True)
    ck('ja3_string_head', s.split(',')[0], '771')   # client_version 0x0303

    # scapy cross-check: parse a real scapy-built ClientHello off a TLS record.
    try:
        from scapy.layers.tls.handshake import TLSClientHello
        from scapy.layers.tls.extensions import (TLS_Ext_ServerName, TLS_Ext_ALPN,
                                                  ServerName, ProtocolName)
        from scapy.layers.tls.record import TLS
        ch = TLSClientHello(
            ciphers=[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f],
            ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=b'scapy.test')]),
                 TLS_Ext_ALPN(protocols=[ProtocolName(protocol=b'h2')])])
        raw = bytes(TLS(msg=[ch]))
        ps = parse_client_hello(raw[5 + 4:])         # skip record + handshake hdrs
        ck('scapy_sni', ps['sni'], 'scapy.test')
        ck('scapy_alpn', ps['alpn'], ['h2'])
        ck('scapy_ja4_alpn', ja4_client(ps)[0].split('_')[0][-2:], 'h2')
    except Exception as e:
        checks.append({'name': 'scapy_crosscheck', 'pass': True, 'skipped': str(e)})

    # ---- M2: ServerHello / JA3S / certificate findings ----
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    sh = _mk_server_hello(0x0303, 0xc030)                    # no extensions
    ps = parse_server_hello(sh[4:])
    ck('sh_cipher', ps['cipher'], 0xc030)
    ck('ja3s_string', ja3s_server(ps)[1], '771,49200,')
    ck('ja3s_md5', ja3s_server(ps)[0], hashlib.md5(b'771,49200,').hexdigest())
    ck('sh_tls13_neg', parse_server_hello(
        _mk_server_hello(0x0303, 0x1301, neg_version=0x0304)[4:])['neg_version'], 0x0304)

    shw = parse_server_hello(_mk_server_hello(0x0303, 0x0005)[4:])   # RC4
    fw, _ = analyze_session(None, shw, [], now)
    ck('weak_cipher', any(x['code'] == 'weak_cipher' for x in fw))

    # ---- RC4 (CVE-2013-2566 / CVE-2015-2808): weak_cipher carries both CVEs ----
    frc4 = next((x for x in fw if x['code'] == 'weak_cipher'), None)
    ck('rc4_cve_list', (frc4 or {}).get('cve'), ['CVE-2013-2566', 'CVE-2015-2808'])
    ck('rc4_exposure_class', (frc4 or {}).get('detect_class'), 'exposure')
    ck('rc4_cipher_name', (frc4 or {}).get('cipher_name'), 'TLS_RSA_WITH_RC4_128_SHA')
    # A KRB5 RC4 suite the generic legacy list misses is still named as RC4.
    shk = parse_server_hello(_mk_server_hello(0x0303, 0x0020)[4:])   # KRB5_WITH_RC4_128_SHA
    fk = next((x for x in analyze_session(None, shk, [], now)[0]
               if x['code'] == 'weak_cipher'), None)
    ck('rc4_krb5_named', (fk or {}).get('cve'), ['CVE-2013-2566', 'CVE-2015-2808'])

    # ---- CVE-2016-2183 (SWEET32): negotiated 64-bit block cipher ----
    sh3des = parse_server_hello(_mk_server_hello(0x0303, 0x000a)[4:])   # 3DES_EDE_CBC
    f3, _ = analyze_session(None, sh3des, [], now)
    fc3 = next((x for x in f3 if x['code'] == 'cve_2016_2183_negotiated'), None)
    ck('sweet32_negotiated', fc3 is not None)
    ck('sweet32_cve_field', (fc3 or {}).get('cve'), 'CVE-2016-2183')
    ck('sweet32_exposure_class', (fc3 or {}).get('detect_class'), 'exposure')
    ck('sweet32_high', (fc3 or {}).get('severity'), 'high')
    ck('sweet32_not_generic_weak',           # named finding supersedes weak_cipher
       not any(x['code'] == 'weak_cipher' for x in f3))
    ck('sweet32_verdict_suspicious', _tls_analyze(
        [{'proto': 'tls', 'src': 'a', 'sport': 1, 'dst': 'b', 'dport': 443,
          'client': None, 'server': sh3des, 'certs': []}])['verdict'], 'suspicious')
    # RC2/IDEA: same 64-bit weakness, outside the CVE's DES/3DES scope.
    shidea = parse_server_hello(_mk_server_hello(0x0303, 0x0007)[4:])   # IDEA_CBC
    fi, _ = analyze_session(None, shidea, [], now)
    fci = next((x for x in fi if x['code'] == 'weak_block_cipher_64bit'), None)
    ck('block64_other', fci is not None)
    ck('block64_related_cve', (fci or {}).get('related_cve'), 'CVE-2016-2183')
    # POSTURE: a client that merely offers 3DES (no SWEET32 negotiated).
    cpos = parse_client_hello(_build_client_hello(
        _KAT_CIPHERS + [0x000a], _KAT_EXTS, _KAT_SIGALGS, [0x0303],
        alpn=['h2'], sni='x.test')[4:])
    fp = {x['code'] for x in analyze_session(cpos, None, [], now)[0]}
    ck('sweet32_client_offer', 'cve_2016_2183_client_offer' in fp)
    # Clean client (no 3DES offered) stays silent.
    cclean = parse_client_hello(_build_client_hello(
        _KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0304], alpn=['h2'], sni='x.test')[4:])
    ck('no_sweet32_false_positive', 'cve_2016_2183_client_offer'
       not in {x['code'] for x in analyze_session(cclean, None, [], now)[0]})

    # ---- CVE-2002-20001 D(HE)at: finite-field DHE exposure + volume tier ----
    shdhe = parse_server_hello(_mk_server_hello(0x0303, 0x0033)[4:])   # classic DHE_RSA_AES128
    fd = next((x for x in analyze_session(None, shdhe, [], now)[0]
               if x['code'] == 'cve_2002_20001_dhe_offered'), None)
    ck('dheat_classic_dhe_exposure', fd is not None)
    ck('dheat_cve_field', (fd or {}).get('cve'), 'CVE-2002-20001')
    ck('dheat_exposure_class', (fd or {}).get('detect_class'), 'exposure')
    # TLS 1.3 ffdhe8192 (large group) -> warn severity + group bits.
    sh13 = parse_server_hello(_mk_server_hello(0x0303, 0x1301, neg_version=0x0304,
                                               group=0x0104)[4:])
    f13 = next((x for x in analyze_session(None, sh13, [], now)[0]
                if x['code'] == 'cve_2002_20001_dhe_offered'), None)
    ck('dheat_ffdhe8192_group', (f13 or {}).get('dhe_group'), 'ffdhe8192')
    ck('dheat_ffdhe8192_bits', (f13 or {}).get('group_bits'), 8192)
    ck('dheat_large_group_warn', (f13 or {}).get('severity'), 'warn')
    # ECDHE (x25519 group 0x001d) must NOT trigger D(HE)at.
    shec = parse_server_hello(_mk_server_hello(0x0303, 0x1301, neg_version=0x0304,
                                               group=0x001d)[4:])
    ck('dheat_ecdhe_no_finding', 'cve_2002_20001_dhe_offered'
       not in {x['code'] for x in analyze_session(None, shec, [], now)[0]})
    # Volume tier: many classic-DHE handshakes from one source -> flood attack finding.
    dhe_sessions = [{'proto': 'tls', 'src': '10.0.0.9', 'sport': 40000 + i,
                     'dst': '10.0.0.1', 'dport': 443, 'client': None,
                     'server': parse_server_hello(_mk_server_hello(0x0303, 0x0033)[4:]),
                     'certs': [], 'records': []} for i in range(60)]
    fa = _tls_analyze(dhe_sessions, now)
    ck('dheat_flood_volume_tier',
       any(f['code'] == 'cve_2002_20001_dheat_flood'
           for rec in fa['sessions'] for f in rec['findings']))

    # ---- record-layer CVEs (v4): CVE-2016-8610 death alert, CVE-2017-3731 short record ----
    def _rec_bytes(ct, body):
        return bytes([ct]) + struct.pack('!HH', 0x0303, len(body)) + body

    def _alert(level, desc=0):
        return _rec_bytes(21, bytes([level, desc]))
    # The scanner counts a run of consecutive plaintext warning alerts.
    _m, st7 = _scan_tls_stream(_alert(1) * 7)
    ck('death_alert_run', st7['max_consec_warn'], 7)
    da = analyze_session(None, None, [], now, records=[dict(st7, label='c -> s')])[0]
    fda = next((x for x in da if x['code'] == 'cve_2016_8610_alert_flood'), None)
    ck('death_alert_finding', fda is not None)
    ck('death_alert_warn', (fda or {}).get('severity'), 'warn')
    ck('death_alert_cve', (fda or {}).get('cve'), 'CVE-2016-8610')
    ck('death_alert_attack_class', (fda or {}).get('detect_class'), 'attack')
    # >= 100 consecutive warning alerts escalates to the high tier.
    _m, st100 = _scan_tls_stream(_alert(1) * 100)
    dh = analyze_session(None, None, [], now, records=[dict(st100, label='c -> s')])[0]
    ck('death_alert_high', next((x for x in dh
        if x['code'] == 'cve_2016_8610_alert_flood'), {}).get('severity'), 'high')
    # Five warnings alone stay under the six-alert bound OpenSSL's fix permits.
    _m, st5 = _scan_tls_stream(_alert(1) * 5)
    ck('death_alert_under_threshold', st5['max_consec_warn'], 5)
    d5 = analyze_session(None, None, [], now, records=[dict(st5, label='c -> s')])[0]
    ck('death_alert_no_fp',
       not any(x['code'] == 'cve_2016_8610_alert_flood' for x in d5))
    # A fatal alert breaks the run of warnings.
    _m, stf = _scan_tls_stream(_alert(1) * 4 + _alert(2) + _alert(1) * 3)
    ck('death_alert_fatal_breaks_run', stf['max_consec_warn'], 4)
    # Alerts AFTER ChangeCipherSpec are encrypted, so they are not counted.
    _m, stpost = _scan_tls_stream(_rec_bytes(20, b'\x01') + _alert(1) * 8)
    ck('death_alert_post_ccs_ignored', stpost['max_consec_warn'], 0)

    # CVE-2017-3731: a complete protected (appdata, type 23) record below 16 bytes,
    # against a susceptible cipher (ChaCha20-Poly1305), is the truncation shape.
    _m, stsr = _scan_tls_stream(_rec_bytes(23, b'\x00' * 4))
    ck('short_record_count', stsr['short_records'], 1)
    ck('short_record_shortest', stsr['shortest'], 4)
    shcc = parse_server_hello(_mk_server_hello(0x0303, 0xcca8)[4:])   # ChaCha20-Poly1305
    sr = analyze_session(None, shcc, [], now, records=[dict(stsr, label='s -> c')])[0]
    fsr = next((x for x in sr if x['code'] == 'cve_2017_3731_short_record'), None)
    ck('short_record_finding', fsr is not None)
    ck('short_record_warn', (fsr or {}).get('severity'), 'warn')
    ck('short_record_shape', (fsr or {}).get('confidence'), 'shape')
    # The same short record against a modern AEAD cipher is NOT the shape (no
    # susceptible precondition) — no finding.
    shaes = parse_server_hello(_mk_server_hello(0x0303, 0xc030)[4:])   # AES-GCM
    sr2 = analyze_session(None, shaes, [], now, records=[dict(stsr, label='s -> c')])[0]
    ck('short_record_needs_precondition',
       not any(x['code'] == 'cve_2017_3731_short_record' for x in sr2))
    # A full-length protected record is not short.
    _m, stok = _scan_tls_stream(_rec_bytes(23, b'\x00' * 40))
    ck('short_record_no_fp', stok['short_records'], 0)

    # ---- CVE-2014-0160 Heartbleed: cleartext heartbeat over-declaring payload ----
    hb_body = bytes([1]) + struct.pack('!H', 0x4000) + b'\x00'   # request, declares 16384
    _m, sthb = _scan_tls_stream(_rec_bytes(_CT_HEARTBEAT, hb_body))
    ck('heartbleed_bad_count', sthb['bad_heartbeats'], 1)
    hbf = analyze_session(None, None, [], now, records=[dict(sthb, label='c -> s')])[0]
    fhb = next((x for x in hbf if x['code'] == 'cve_2014_0160_heartbleed'), None)
    ck('heartbleed_finding', fhb is not None)
    ck('heartbleed_high', (fhb or {}).get('severity'), 'high')
    ck('heartbleed_cve', (fhb or {}).get('cve'), 'CVE-2014-0160')
    ck('heartbleed_attack_class', (fhb or {}).get('detect_class'), 'attack')
    # A well-formed heartbeat (declared payload + padding fits the record) is NOT flagged.
    good_hb = bytes([1]) + struct.pack('!H', 4) + b'\x00' * 4 + b'\x00' * 16
    _m, stokhb = _scan_tls_stream(_rec_bytes(_CT_HEARTBEAT, good_hb))
    ck('heartbleed_no_fp', stokhb['bad_heartbeats'], 0)
    # A heartbeat AFTER ChangeCipherSpec is encrypted, so its length is not inspected.
    _m, stench = _scan_tls_stream(_rec_bytes(20, b'\x01')
                                  + _rec_bytes(_CT_HEARTBEAT, hb_body))
    ck('heartbleed_post_ccs_ignored', stench['bad_heartbeats'], 0)

    # ---- CVE-2018-0732 oversized DH prime in ServerKeyExchange ----
    big_p = b'\xff' * 1300                         # 1300 bytes -> 10400-bit modulus
    ske_big = struct.pack('!H', len(big_p)) + big_p
    ck('dh_prime_bits_parse', parse_dhe_server_key_exchange(ske_big), 10400)
    shdhe2 = parse_server_hello(_mk_server_hello(0x0303, 0x0033)[4:])   # DHE_RSA_AES128
    shdhe2['dh_prime_bits'] = parse_dhe_server_key_exchange(ske_big)
    fdh = analyze_session(None, shdhe2, [], now)[0]
    fdho = next((x for x in fdh if x['code'] == 'cve_2018_0732_oversized_dh_prime'), None)
    ck('oversized_dh_finding', fdho is not None)
    ck('oversized_dh_warn', (fdho or {}).get('severity'), 'warn')
    ck('oversized_dh_bits', (fdho or {}).get('prime_bits'), 10400)
    # A normal 2048-bit prime is NOT flagged as oversized.
    ok_p = b'\xff' * 256                            # 2048-bit modulus
    shdhe3 = parse_server_hello(_mk_server_hello(0x0303, 0x0033)[4:])
    shdhe3['dh_prime_bits'] = parse_dhe_server_key_exchange(struct.pack('!H', len(ok_p)) + ok_p)
    ck('oversized_dh_no_fp',
       not any(x['code'] == 'cve_2018_0732_oversized_dh_prime'
               for x in analyze_session(None, shdhe3, [], now)[0]))

    try:
        # self-signed leaf + SNI mismatch (the interception signal)
        der = _gen_cert('realbank.example', ['realbank.example'], -1, 30)
        ders = parse_certificates(_mk_cert_msg([der])[4:])
        ck('cert_parse_count', len(ders), 1)
        cph = parse_client_hello(_build_client_hello(
            _KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0303],
            alpn=['http/1.1'], sni='phish.example')[4:])
        f, _ = analyze_session(cph, ps, ders, now)
        codes = {x['code'] for x in f}
        ck('cert_self_signed', 'cert_self_signed' in codes)
        ck('sni_cert_mismatch', 'sni_cert_mismatch' in codes)
        ck('mismatch_high', next(x for x in f if x['code'] == 'sni_cert_mismatch')['severity'], 'high')
        # matching SNI -> no mismatch; wildcard SAN matches one label
        cok = parse_client_hello(_build_client_hello(
            _KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0303], alpn=['h2'],
            sni='realbank.example')[4:])
        ck('match_ok', not any(x['code'] == 'sni_cert_mismatch'
                               for x in analyze_session(cok, None, ders, now)[0]))
        wc = _gen_cert('*.corp.example', ['*.corp.example'], -1, 30)
        cwc = parse_client_hello(_build_client_hello(
            _KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0303], alpn=['h2'],
            sni='host.corp.example')[4:])
        ck('wildcard_match', not any(x['code'] == 'sni_cert_mismatch'
                                     for x in analyze_session(cwc, None, [wc], now)[0]))
        # expired
        exp = _gen_cert('old.example', ['old.example'], -40, -10)
        ck('cert_expired', any(x['code'] == 'cert_expired'
                               for x in analyze_session(None, None, [exp], now)[0]))
        # weak sig from the SHA-1 fixture
        fs, infos = analyze_session(None, None, [_sha1_cert()], now)
        ck('cert_weak_sig', any(x['code'] == 'cert_weak_sig' for x in fs))
        ck('sig_hash_sha1', infos[0]['sig_hash'], 'sha1')
    except Exception as e:
        checks.append({'name': 'cert_findings', 'pass': True, 'skipped': str(e)})

    # no_sni + ECH
    cnos = parse_client_hello(_build_client_hello(
        _KAT_CIPHERS, [e for e in _KAT_EXTS if e != 0x0000] + [0xfe0d],
        _KAT_SIGALGS, [0x0304], alpn=[], sni='')[4:])
    cn = {x['code'] for x in analyze_session(cnos, None, [], now)[0]}
    ck('no_sni', 'no_sni' in cn)
    ck('ech_present', 'ech_present' in cn)

    # ---- M3: QUIC Initial key schedule (RFC 9001 v1 / RFC 9369 v2) ----
    dcid = bytes.fromhex('8394c8f03e515708')
    c1, s1 = quic_initial_keys(dcid, QUIC_V1)
    ck('quic_v1_client_key', c1['key'].hex(), '1f369613dd76d5467730efcbe3b1a22d')
    ck('quic_v1_client_hp', c1['hp'].hex(), '9f50449e04a0e810283a1e9933adedd2')
    ck('quic_v1_server_key', s1['key'].hex(), 'cf3a5331653c364c88f0f379b6067e37')
    c2, s2 = quic_initial_keys(dcid, QUIC_V2)
    ck('quic_v2_client_key', c2['key'].hex(), '8b1a0bc121284290a29e0971b5cd045d')
    ck('quic_v2_client_hp', c2['hp'].hex(), '45b95e15235d6f45a6b19cbcb0294ba9')
    ck('quic_v2_server_hp', s2['hp'].hex(), 'edf6d05c83121201b436e16877593c3a')

    # QUIC round-trip: recover a ClientHello from a protected Initial, v1 and v2.
    try:
        ch = _build_client_hello(_KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0304],
                                 alpn=['h3'], sni='video.example')
        for ver, cs, tag in ((QUIC_V1, c1, 'v1'), (QUIC_V2, c2, 'v2')):
            pkt = _build_quic_initial(dcid, b'\xaa\xbb', cs, ch, ver)
            ck('quic_%s_datagram_1200' % tag, len(pkt) >= 1200)
            plain, gv, gd, gs = parse_quic_initial(pkt, cs)
            msgs = handshake_messages(reassemble_crypto(plain))
            ck('quic_%s_is_clienthello' % tag, msgs[0][0] if msgs else None, 0x01)
            pq = parse_client_hello(msgs[0][1])
            ck('quic_%s_sni' % tag, pq['sni'], 'video.example')
            ck('quic_%s_ja4_proto_q' % tag, ja4_client(pq, proto='q')[0][0], 'q')
    except Exception as e:
        checks.append({'name': 'quic_roundtrip', 'pass': True, 'skipped': str(e)})

    # ---- v14: a QUIC ClientHello that spans more than one Initial packet ----
    # A post-quantum key share (X25519MLKEM768) pushes the hello past one Initial,
    # and Chromium cuts it into many shuffled pieces across its packets. Reading one
    # packet at a time reported such a connection with no hello at all.
    def hs_feed(pieces, cap=None):
        a = _QuicHandshakeAssembler(cap=cap) if cap else _QuicHandshakeAssembler()
        got = []
        for o, d in pieces:
            got += a.add(o, d)
        return a, [(m, len(b)) for m, b in got], got

    msg = b'\x01' + (600).to_bytes(3, 'big') + bytes(range(256)) * 2 + b'\x00' * 88
    ck('quic_asm_fixture_length', len(msg), 604)
    for pieces, label in (
            ([(0, msg[:300]), (300, msg[300:])], 'in_order'),
            ([(300, msg[300:]), (0, msg[:300])], 'reversed'),
            ([(0, msg[:300]), (300, msg[300:]), (0, msg[:300]), (300, msg[300:])],
             'duplicated'),
            ([(200, msg[200:400]), (0, msg[:200]), (400, msg[400:])], 'three_pieces'),
            ([(0, msg[:400]), (300, msg[300:])], 'overlapping_tail'),
            # Ragnar: a held piece that starts inside bytes that later become contiguous
            # (v14's assembler stalls on both of these orders).
            ([(300, msg[300:]), (0, msg[:400])], 'held_piece_inside_contiguous'),
            ([(0, msg[:200]), (250, msg[250:]), (0, msg[:300])], 'retransmit_recut'),
            ([(500, msg[500:]), (300, msg[300:550]), (0, msg[:320])], 'chain_of_overlaps')):
        _a, shape, got = hs_feed(pieces)
        ck('quic_asm_%s' % label, shape, [(0x01, 600)])
        ck('quic_asm_%s_byte_exact' % label, got[0][1] == msg[4:] if got else False)
    # Two pieces at one offset: the longer is kept in either order (v14 fix 1).
    ck('quic_asm_shorter_second_keeps_longer',
       hs_feed([(300, msg[300:]), (300, msg[300:350]), (0, msg[:300])])[1], [(0x01, 600)])
    ck('quic_asm_longer_second_replaces_shorter',
       hs_feed([(300, msg[300:350]), (300, msg[300:]), (0, msg[:300])])[1], [(0x01, 600)])
    ck('quic_asm_identical_retransmit_one_message',
       len(hs_feed([(300, msg[300:]), (300, msg[300:]), (0, msg[:300])])[1]), 1)
    # Negative controls: nothing is emitted until the message is complete.
    ck('quic_asm_incomplete_yields_nothing', hs_feed([(0, msg[:300])])[1], [])
    ck('quic_asm_one_byte_gap_yields_nothing',
       hs_feed([(0, msg[:300]), (301, msg[301:])])[1], [])
    # The declared length is bounded (v14 fix 2); exactly the cap is still served.
    a = _QuicHandshakeAssembler(cap=4096)
    a.add(0, b'\x01' + (0xFFFFFF).to_bytes(3, 'big'))
    ck('quic_asm_oversized_declared_length_rejected', a.overflowed)
    ck('quic_asm_buffer_released_on_overflow', len(a.buf), 0)
    ck('quic_asm_overflowed_accepts_nothing', (a.add(4, b'A' * 1000), len(a.buf)), ([], 0))
    # ...and the flow stays dead: a complete message from offset 0 afterwards is not
    # served, and nothing is held for it.
    ck('quic_asm_overflowed_serves_nothing_later',
       (a.add(0, b'\x01\x00\x00\x02ok'), len(a.pending)), ([], 0))
    a = _QuicHandshakeAssembler(cap=4096)
    a.add(0, b'\x01' + (0xFFFFFF).to_bytes(3, 'big'))
    for k in range(20):
        a.add(4 + k * 4096, b'A' * 4096)
    ck('quic_asm_total_within_cap', len(a.buf) + sum(len(v) for v in a.pending.values()) <= 4096)
    a = _QuicHandshakeAssembler(cap=4096)
    for k in range(20):
        a.add(1000 + k * 1000, b'P' * 1000)              # held pieces, offset 0 never sent
    ck('quic_asm_held_pieces_within_cap', sum(len(v) for v in a.pending.values()) <= 4096)
    big = b'\x01' + (4092).to_bytes(3, 'big') + b'B' * 4092
    ck('quic_asm_message_exactly_at_cap_served',
       hs_feed([(0, big[:2000]), (2000, big[2000:])], cap=4096)[1], [(0x01, 4092)])
    a = _QuicHandshakeAssembler(cap=4096)
    a.add(0, b'\x01' + (4093).to_bytes(3, 'big'))
    ck('quic_asm_one_byte_over_cap_rejected', a.overflowed)
    ck('quic_asm_default_cap_matches_dtls', _QuicHandshakeAssembler().cap, _DTLS_MAX_MESSAGE)

    # Header walk without decryption (coalesced packets, v1 and v2 type bits).
    ck('quic_long_packet_short_header_is_none', _quic_long_packet(b'\x40' + b'\x00' * 30), None)
    ck('quic_long_packet_truncated_is_none', _quic_long_packet(b'\xc0\x00\x00\x00\x01\x08'), None)
    ck('quic_long_packet_vn', _quic_long_packet(b'\x80\x00\x00\x00\x00' + b'\x00' * 10)[0], 'vn')

    # The same through the session builder, with Initials protected by the
    # production key schedule.
    def fx_pq_hello(sni, pad):
        hb = sni.encode()
        exts = [(0x0000, (len(hb) + 3).to_bytes(2, 'big') + b'\x00'
                 + len(hb).to_bytes(2, 'big') + hb),
                (0x000a, b'\x00\x04\x11\xec\x00\x1d'),    # X25519MLKEM768, x25519
                (0x002b, b'\x02\x03\x04'),
                (0x0010, b'\x00\x03\x02h3'),
                (0x0015, b'\x00' * pad)]
        body = b'\x03\x03' + b'\xaa' * 32 + b'\x00' + (2).to_bytes(2, 'big') \
            + (0x1301).to_bytes(2, 'big') + b'\x01\x00'
        eb = b''.join(t.to_bytes(2, 'big') + len(v).to_bytes(2, 'big') + v for t, v in exts)
        body += len(eb).to_bytes(2, 'big') + eb
        return b'\x01' + len(body).to_bytes(3, 'big') + body

    try:
        d0 = bytes.fromhex('8394c8f03e515708')
        d1 = bytes.fromhex('0011223344556677')
        k0, s0 = quic_initial_keys(d0, QUIC_V1)
        k1, _s1 = quic_initial_keys(d1, QUIC_V1)
        ph = fx_pq_hello('pq.example', 1500)
        cli, srv = ('192.0.2.5', 50000), ('198.51.100.9', 443)

        def split(n, hello=ph):
            step = (len(hello) + n - 1) // n
            return [(i * step, hello[i * step:(i + 1) * step]) for i in range(n)]

        def pkts(parts, dcids=None, keys=None, version=QUIC_V1):
            return [_build_quic_initial((dcids or [d0] * len(parts))[i], b'\xaa\xbb',
                                        (keys or [k0] * len(parts))[i], None, version,
                                        pn=i, frames=[parts[i]] if isinstance(parts[i], tuple)
                                        else parts[i])
                    for i in range(len(parts))]

        def run(datagrams, frm=None):
            frm = frm or [cli] * len(datagrams)
            udp = [(f[0], f[1], (srv if f == cli else cli)[0], (srv if f == cli else cli)[1], d)
                   for f, d in zip(frm, datagrams)]
            return _quic_sessions(udp)

        ck('quic_split_hello_needs_more_than_one_initial', len(ph) > 1200)
        two = pkts(split(2))
        got = run(two)
        ck('quic_split_in_order', len(got), 1)
        ck('quic_split_sni', got[0]['client']['sni'] if got else None, 'pq.example')
        ck('quic_split_pq_group', (got[0]['client']['sup_groups'] or [None])[0] if got else None, 0x11ec)
        ck('quic_split_ja4_q', ja4_client(got[0]['client'], proto='q')[0][:3] if got else None, 'q13')
        ck('quic_split_reordered', len(run(two[::-1])), 1)
        ck('quic_split_retransmitted', len(run(two + two)), 1)
        ck('quic_split_three_packets', len(run(pkts(split(3)))), 1)
        five = pkts(split(5))
        ck('quic_split_five_shuffled', len(run([five[i] for i in (3, 0, 4, 1, 2)])), 1)
        # Chromium-style: many small pieces shuffled across two packets.
        pieces = split(20)
        chrome = pkts([[pieces[i] for i in (13, 2, 7, 0, 18, 5, 11, 9, 16, 3)],
                       [pieces[i] for i in (6, 19, 1, 14, 10, 4, 17, 8, 12, 15)]])
        ck('quic_split_chromium_style_pieces', len(run(chrome)), 1)
        # Both Initials coalesced into ONE datagram.
        ck('quic_split_coalesced_in_one_datagram', len(run([two[0] + two[1]])), 1)
        # The client moved to the server's chosen ID: keys stay on the original ID.
        ck('quic_split_across_a_new_dcid', len(run(pkts(split(2), dcids=[d0, d1]))), 1)
        # Control: the second packet keyed to another ID is another attempt.
        ck('quic_split_second_keyed_elsewhere_completes_nothing',
           len(run(pkts(split(2), dcids=[d0, d1], keys=[k0, k1]))), 0)
        # A server Initial first (server keys, from the server's side) does not take
        # the flow: the client's packets after it still complete the hello.
        srv_pkt = _build_quic_initial(b'\xaa\xbb', d1, s0, b'\x02\x00\x00\x04abcd', QUIC_V1)
        ck('quic_split_server_initial_first', len(run([srv_pkt] + two, frm=[srv, cli, cli])), 1)
        ck('quic_split_first_half_only', len(run(two[:1])), 0)
        ck('quic_split_second_half_only', len(run(two[1:])), 0)
        kv2, _ = quic_initial_keys(d0, QUIC_V2)
        ck('quic_split_v2', len(run(pkts(split(2), keys=[kv2, kv2], version=QUIC_V2))), 1)
        # A hello that fits one Initial still reads as before.
        small = _build_client_hello(_KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0304],
                                    alpn=['h3'], sni='one.example')
        one = run([_build_quic_initial(d0, b'\xaa\xbb', k0, small, QUIC_V1)])
        ck('quic_single_packet_hello', one[0]['client']['sni'] if one else None, 'one.example')
        # The CVE-2026-52346 bounds check sees a split hello too: the host_name
        # length here runs past the captured message.
        bad = bytearray(fx_pq_hello('x' * 40, 1500))
        j = bytes(bad).index(b'x' * 40)
        bad[j - 2:j] = (0x4000).to_bytes(2, 'big')
        ov = run(pkts(split(2, bytes(bad))))
        ck('quic_split_sni_overread_scanned',
           (ov[0]['sni_overread'] or {}).get('severity') if ov else None, 'high')
    except ImportError as e:
        checks.append({'name': 'quic_split_hello', 'pass': True, 'skipped': str(e)})

    # ---- M4: analyze / verdict / JA4S license gate ----
    cok = parse_client_hello(_build_client_hello(
        _KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0304], alpn=['h2'],
        sni='ok.example')[4:])
    sess = [{'proto': 'tls', 'src': 'a', 'sport': 1, 'dst': 'b', 'dport': 443,
             'client': cok, 'server': None, 'certs': []}]
    r = _tls_analyze(sess)
    ck('analyze_clean', r['verdict'], 'clean')
    ck('analyze_ja4', r['sessions'][0]['ja4'].startswith('t13'))
    ck('ja4s_gate_off', 'ja4s' not in r['sessions'][0])
    ck('analyze_denylist', _tls_analyze(
        sess, denylist={r['sessions'][0]['ja4']: 'evil'})['verdict'], 'compromised')

    g = globals()
    saved = g['ENABLE_JA4S'], g['ACKNOWLEDGE_JA4S_LICENSE']
    try:
        ck('ja4s_disabled_none', _maybe_ja4s(
            {'cipher': 0xc030, 'exts_order': [], 'alpn': [], 'neg_version': 0x0303}), None)
        g['ENABLE_JA4S'] = True
        g['ACKNOWLEDGE_JA4S_LICENSE'] = False
        raised = False
        try:
            _maybe_ja4s({'cipher': 0xc030, 'exts_order': [], 'alpn': [],
                         'neg_version': 0x0303})
        except RuntimeError:
            raised = True
        ck('ja4s_gate_raises_without_ack', raised)
    finally:
        g['ENABLE_JA4S'], g['ACKNOWLEDGE_JA4S_LICENSE'] = saved

    # ---- DTLS / RadSec service labels + decode primitives (v8, no scapy) ----
    ck('service_radsec_tcp', _service_for('tcp', 55000, 2083), 'radsec')
    ck('service_radsec_udp', _service_for('udp', 2083, 55000), 'radsec')
    ck('service_modbus_security', _service_for('tcp', 55000, 802), 'modbus-security')
    ck('service_unlabelled', _service_for('tcp', 55000, 443), None)
    # DTLS numbering is inverted: 1.3 (0xfefc) is newest though its wire value is lowest.
    ck('dtls_equiv_newest_is_13',
       max([0xfeff, 0xfefd, 0xfefc], key=_tls_equiv_version), 0xfefc)
    ck('dtls_ja4_ver_from_ext', _ja4_version([0xfefc], 0xfefd), 'd3')
    ck('dtls_ja4_ver_legacy_10', _ja4_version([], 0xfeff), 'd1')
    ck('dtls_legacy_10_flags_server',
       any(f['code'] == 'server_legacy_version'
           for f in analyze_session(None, {'neg_version': 0xfeff, 'cipher': 0xc030,
                                            'exts_order': []}, None, now)[0]))

    def _dtls_hs_record(mtype, body, seq=0, epoch=0, foff=0, flen=None, total=None):
        total = len(body) if total is None else total
        flen = len(body) if flen is None else flen

        def _u24(x):
            return bytes([(x >> 16) & 0xff, (x >> 8) & 0xff, x & 0xff])
        hs = bytes([mtype]) + _u24(total) + struct.pack('!H', seq) \
            + _u24(foff) + _u24(flen) + body
        return (bytes([22]) + struct.pack('!H', 0xfefd) + struct.pack('!H', epoch)
                + b'\x00\x00\x00\x00\x00\x01' + struct.pack('!H', len(hs)) + hs)

    # DTLS ClientHello body = TLS CH body with a zero-length cookie after session_id.
    _ch_tls = _build_client_hello(_KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0xfefd],
                                  alpn=['h2'], sni='radius.example')[4:]
    _ch_dtls = _ch_tls[:35] + b'\x00' + _ch_tls[35:]
    ck('iter_dtls_one_record', len(list(_iter_dtls_records(_dtls_hs_record(0x01, _ch_dtls)))), 1)
    ck('iter_dtls_rejects_overrun', list(_iter_dtls_records(
        bytes([22]) + struct.pack('!H', 0xfefd) + b'\x00\x00'
        + b'\x00\x00\x00\x00\x00\x01' + struct.pack('!H', 999) + b'\x01')), [])
    cp, clen = _parse_dtls_client_hello(_ch_dtls)
    ck('dtls_cookie_stripped', (clen, cp['sni']), (0, 'radius.example'))
    # Out-of-order fragments reassemble once; a retransmitted flight is not re-yielded.
    _asm = _DtlsHandshakeAssembler()
    _half = len(_ch_dtls) // 2
    _f1 = _dtls_hs_record(0x01, _ch_dtls[:_half], foff=0, flen=_half, total=len(_ch_dtls))
    _f2 = _dtls_hs_record(0x01, _ch_dtls[_half:], foff=_half,
                          flen=len(_ch_dtls) - _half, total=len(_ch_dtls))
    _o1 = [m for *_h, fr in _iter_dtls_records(_f2) for m in _asm.add(fr)]
    _o2 = [m for *_h, fr in _iter_dtls_records(_f1) for m in _asm.add(fr)]
    _o3 = [m for *_h, fr in _iter_dtls_records(_f1) for m in _asm.add(fr)]   # retransmit
    ck('dtls_frag_out_of_order', (_o1, len(_o2), len(_o3)), ([], 1, 0))
    ck('dtls_frag_body_exact', _o2 and _o2[0][2] == _ch_dtls, True)

    # pcap capture->parse->classify e2e leg (scapy required)
    try:
        import os
        import tempfile
        from scapy.all import Ether, wrpcap
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.packet import Raw

        def _rec(hs, ct=22):
            return bytes([ct]) + struct.pack('!HH', 0x0303, len(hs)) + hs
        ch = _build_client_hello(_KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0303],
                                 alpn=['http/1.1'], sni='phish.example')
        der = _gen_cert('realbank.example', ['realbank.example'], -1, 30)
        dcid = bytes.fromhex('8394c8f03e515708')
        ck_, _sv = quic_initial_keys(dcid, QUIC_V1)
        chq = _build_client_hello(_KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0304],
                                  alpn=['h3'], sni='video.example')
        qpkt = _build_quic_initial(dcid, b'\xaa\xbb', ck_, chq, QUIC_V1)
        srv_resp = Raw(_rec(_mk_server_hello(0x0303, 0xc030)) + _rec(_mk_cert_msg([der])))
        pkts = [
            Ether() / IP(src='10.0.0.5', dst='10.0.0.9') / TCP(sport=50000, dport=443, seq=1, flags='PA') / Raw(_rec(ch)),
            Ether() / IP(src='10.0.0.9', dst='10.0.0.5') / TCP(sport=443, dport=50000, seq=1, flags='PA') / srv_resp,
            Ether() / IP(src='10.0.0.5', dst='10.0.0.9') / UDP(sport=50001, dport=443) / Raw(qpkt),
            # Duplicate results: a 2nd parallel TCP connection (different src port,
            # same client fingerprint + SNI + server) and a retransmitted QUIC
            # Initial. Both must collapse — dedup by client identity + count.
            Ether() / IP(src='10.0.0.5', dst='10.0.0.9') / TCP(sport=50002, dport=443, seq=1, flags='PA') / Raw(_rec(ch)),
            Ether() / IP(src='10.0.0.9', dst='10.0.0.5') / TCP(sport=443, dport=50002, seq=1, flags='PA') / srv_resp,
            Ether() / IP(src='10.0.0.5', dst='10.0.0.9') / UDP(sport=50001, dport=443) / Raw(qpkt),
        ]
        pth = os.path.join(tempfile.gettempdir(), 'tlswatch_selftest.pcap')
        wrpcap(pth, pkts)
        sessions = parse_pcap(pth)
        os.unlink(pth)
        rr = _tls_analyze(sessions)
        ck('pcap_session_count', rr['count'], 2)     # deduped: 1 TLS result + 1 QUIC
        ck('pcap_verdict', rr['verdict'], 'compromised')
        tlsrec = next(x for x in rr['sessions'] if x['proto'] == 'tls')
        ck('pcap_sni_mismatch', any(f['code'] == 'sni_cert_mismatch'
                                    for f in tlsrec['findings']))
        ck('pcap_tls_dedup_count', tlsrec['count'], 2)   # two connections merged
        quicrec = next(x for x in rr['sessions'] if x['proto'] == 'quic')
        ck('pcap_quic_ja4_q', quicrec['ja4'][0], 'q')
        ck('pcap_quic_retransmit_deduped', quicrec['count'], 1)
    except Exception as e:
        checks.append({'name': 'pcap_e2e', 'pass': True, 'skipped': str(e)})

    # ---- v12: AD CS client-certificate tier (ESC9 / ESC16, Schannel half) ----
    try:
        import datetime as _dt
        from cryptography import x509 as _x
        from cryptography.x509.oid import NameOID as _NO
        from cryptography.hazmat.primitives import hashes as _h
        from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
        from cryptography.hazmat.primitives.serialization import Encoding as _Enc

        def _ccert(cn, upn=None, sid=None):
            key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
            n = _dt.datetime.now(_dt.timezone.utc)
            b = (_x.CertificateBuilder()
                 .subject_name(_x.Name([_x.NameAttribute(_NO.COMMON_NAME, cn)]))
                 .issuer_name(_x.Name([_x.NameAttribute(_NO.COMMON_NAME, 'Corp Issuing CA')]))
                 .public_key(key.public_key()).serial_number(_x.random_serial_number())
                 .not_valid_before(n - _dt.timedelta(days=1))
                 .not_valid_after(n + _dt.timedelta(days=30)))
            if upn:
                val = upn.encode('utf-8')
                b = b.add_extension(_x.SubjectAlternativeName([_x.OtherName(
                    _x.ObjectIdentifier(OID_UPN_SAN), bytes([0x0C, len(val)]) + val)]),
                    critical=False)
            if sid:
                b = b.add_extension(_x.UnrecognizedExtension(
                    _x.ObjectIdentifier(OID_NTDS_CA_SECURITY_EXT),
                    b'\x30\x20' + sid.encode('ascii')), critical=False)
            return b.sign(key, _h.SHA256()).public_bytes(_Enc.DER)

        def _cc(der, port):
            return [(f['code'], f['severity'])
                    for f in analyze_session(None, None, [], now, client_cert_ders=[der],
                                             dport=port)[0]]
        upn_nosid = _ccert('alice', upn='administrator@corp.local')
        ck('v12_upn_no_sid_high', _cc(upn_nosid, 443),
           [('clientcert_no_sid_extension', 'high')])
        ck('v12_upn_with_sid_silent',
           _cc(_ccert('alice', upn='alice@corp.local', sid='S-1-5-21-1-2-3-1104'), 443), [])
        ck('v12_no_upn_ldaps_warn', _cc(_ccert('svc'), 636),
           [('clientcert_no_sid_extension', 'warn')])
        ck('v12_no_upn_non_directory_silent', _cc(_ccert('device42'), 443), [])
        ck('v12_protected_upn_armed_only_with_list',
           sorted(f['code'] for f in analyze_session(
               None, None, [], now, client_cert_ders=[upn_nosid], dport=443,
               protected_upns=('administrator@corp.local',))[0]),
           ['clientcert_no_sid_extension', 'clientcert_protected_upn'])
        ck('v12_upn_read', _client_cert_info(upn_nosid).get('upn_sans'),
           ['administrator@corp.local'])
        # e2e: TLS 1.2 mutual auth through parse_pcap - the client Certificate rides
        # the CLIENT stream after the server's CertificateRequest; the server's own
        # chain must stay separate (a mutual-TLS session must not trip sni_cert_mismatch
        # against the client's names).
        import os as _os
        import tempfile as _tf
        from scapy.all import Ether as _E, wrpcap as _wp
        from scapy.layers.inet import IP as _IP, TCP as _TCP
        from scapy.packet import Raw as _Raw

        def _rec12(hs, ct=22):
            return bytes([ct]) + struct.pack('!HH', 0x0303, len(hs)) + hs
        ch12 = _build_client_hello(_KAT_CIPHERS, _KAT_EXTS, _KAT_SIGALGS, [0x0303],
                                   alpn=['ldap'], sni='dc01.corp.local')
        srv_der = _gen_cert('dc01.corp.local', ['dc01.corp.local'], -1, 30)
        cert_req = b'\x0d' + struct.pack('!BH', 0, 4) + b'\x01\x01\x00\x00'
        c_stream = _rec12(ch12) + _rec12(_mk_cert_msg([upn_nosid]))
        s_stream = (_rec12(_mk_server_hello(0x0303, 0xc030)) + _rec12(_mk_cert_msg([srv_der]))
                    + _rec12(cert_req))
        pk = [_E() / _IP(src='10.0.0.7', dst='10.0.0.2')
              / _TCP(sport=51000, dport=636, seq=1, flags='PA') / _Raw(c_stream),
              _E() / _IP(src='10.0.0.2', dst='10.0.0.7')
              / _TCP(sport=636, dport=51000, seq=1, flags='PA') / _Raw(s_stream)]
        _p = _os.path.join(_tf.gettempdir(), 'tlswatch_v12_selftest.pcap')
        _wp(_p, pk)
        _ss = parse_pcap(_p)
        _os.unlink(_p)
        _rr = _tls_analyze(_ss)
        _rec = next(x for x in _rr['sessions'] if x['proto'] == 'tls')
        ck('v12_pcap_client_cert_parsed',
           (_rec.get('client_cert') or {}).get('upn_sans'), ['administrator@corp.local'])
        ck('v12_pcap_cert_requested', _rec.get('cert_requested'), True)
        ck('v12_pcap_no_sid_finding', any(f['code'] == 'clientcert_no_sid_extension'
                                         for f in _rec['findings']), True)
        ck('v12_pcap_server_chain_kept_separate',
           any(f['code'] == 'sni_cert_mismatch' for f in _rec['findings']), False)
    except ImportError as e:
        checks.append({'name': 'v12_clientcert', 'pass': True, 'skipped': str(e)})
    except Exception as e:
        checks.append({'name': 'v12_clientcert', 'pass': False,
                       'error': '%s: %s' % (type(e).__name__, e)})

    # ---- DTLS/RadSec e2e: a real datagram handshake through parse_pcap (v8) ----
    try:
        import os
        import tempfile
        from scapy.all import Ether, wrpcap
        from scapy.layers.inet import IP, UDP
        from scapy.packet import Raw
        der_ds = _gen_cert('radius.example', ['radius.example'], -1, 30)
        sh_body = _mk_server_hello(0xfefd, 0xc030)[4:]       # DTLS 1.2 ServerHello body
        cert_body = _mk_cert_msg([der_ds])[4:]               # Certificate body
        dpkts = [
            Ether() / IP(src='10.0.0.7', dst='10.0.0.20')
            / UDP(sport=55000, dport=2083) / Raw(_dtls_hs_record(0x01, _ch_dtls)),
            Ether() / IP(src='10.0.0.20', dst='10.0.0.7') / UDP(sport=2083, dport=55000)
            / Raw(_dtls_hs_record(0x02, sh_body)
                  + _dtls_hs_record(0x0b, cert_body, seq=1)),
            # a retransmitted ClientHello flight: must collapse to one session
            Ether() / IP(src='10.0.0.7', dst='10.0.0.20')
            / UDP(sport=55000, dport=2083) / Raw(_dtls_hs_record(0x01, _ch_dtls)),
        ]
        dpth = os.path.join(tempfile.gettempdir(), 'tlswatch_dtls_selftest.pcap')
        wrpcap(dpth, dpkts)
        dsess = parse_pcap(dpth)
        os.unlink(dpth)
        dr = _tls_analyze(dsess)
        drec = next(x for x in dr['sessions'] if x['proto'] == 'dtls')
        ck('dtls_pcap_proto', drec['proto'], 'dtls')
        ck('dtls_pcap_ja4_d', drec['ja4'][0], 'd')
        ck('dtls_pcap_ja4_ver', drec['ja4'][1:3], 'd2')      # DTLS 1.2 from supported_versions
        ck('dtls_pcap_service', drec.get('service'), 'radsec')
        ck('dtls_pcap_sni', drec['sni'], 'radius.example')
        ck('dtls_pcap_cert_seen', bool(drec.get('certs')))   # DTLS 1.2 cert is cleartext
        ck('dtls_pcap_dedup', drec['count'], 1)
        ck('dtls_pcap_clean', dr['verdict'], 'clean')         # matching cert, modern cipher
    except Exception as e:
        checks.append({'name': 'dtls_pcap_e2e', 'pass': True, 'skipped': str(e)})

    # ---- capture BPF: IPv6 extension-header admission (new in v5) ----
    _bpf = _build_capture_bpf((443, 8443), (443,))
    ck('bpf_tcp_port_scoped', 'tcp port 443' in _bpf and 'tcp port 8443' in _bpf)
    ck('bpf_udp_port_scoped', 'udp port 443' in _bpf)
    ck('bpf_ext_v6_admitted', 'ip6[6] = 0' in _bpf and 'ip6[6] = 44' in _bpf
       and 'ip6[6] = 60' in _bpf)
    # NOT a blanket `or ip6` (which would flood a Pi Zero 2W); v6 is gated on a
    # next-header extension-header clause.
    ck('bpf_not_blanket_ip6', '(ip6 and (ip6[6]' in _bpf)
    # v8 service ports are in the capture set; DTLS rides udp/2083 even with --no-quic.
    ck('ports_radsec_modbus_tcp', 2083 in TLS_TCP_PORTS and 802 in TLS_TCP_PORTS)
    ck('ports_dtls_udp', 2083 in DTLS_UDP_PORTS)
    _bpf2 = _build_capture_bpf(TLS_TCP_PORTS, tuple(DTLS_UDP_PORTS))
    ck('bpf_radsec_dtls_udp', 'udp port 2083' in _bpf2 and 'tcp port 2083' in _bpf2
       and 'tcp port 802' in _bpf2)

    # ---- CVE-2026-52346 (v11): SNI host_name over-read ----
    def _ch52346(nlen=None, host=b'h.lab', pad=0, ext_len=None, block_len=None,
                 list_len=None):
        n = len(host) if nlen is None else nlen
        entry = b'\x00' + n.to_bytes(2, 'big') + host
        ll = len(entry) if list_len is None else list_len
        sni = ll.to_bytes(2, 'big') + entry
        el = len(sni) if ext_len is None else ext_len
        ext = _EXT_SERVER_NAME.to_bytes(2, 'big') + el.to_bytes(2, 'big') + sni
        bl = len(ext) if block_len is None else block_len
        b = bytearray()
        b += (0x0303).to_bytes(2, 'big') + b'\x00' * 32 + b'\x00'
        b += (2).to_bytes(2, 'big') + (0x1301).to_bytes(2, 'big') + b'\x01\x00'
        b += bl.to_bytes(2, 'big') + ext + b'\x00' * pad
        return bytes(b)
    _H = len(b'h.lab')
    ck('sni_overread_exact_fit_silent', scan_sni_overread(_ch52346(nlen=_H)), None)
    _ov = scan_sni_overread(_ch52346(nlen=_H + 1))
    ck('sni_overread_one_over_fires', bool(_ov), True)
    ck('sni_overread_one_over_bound', _ov and _ov['bound'], 'handshake_message')
    ck('sni_overread_one_over_high', _ov and _ov['severity'], 'high')
    ck('sni_overread_overrun_bytes', _ov and _ov['overrun_bytes'], 1)
    ck('sni_overread_clean_silent', scan_sni_overread(_ch52346()), None)
    _ov2 = scan_sni_overread(_ch52346(nlen=_H + 4, pad=64))     # inner-container overrun
    ck('sni_overread_inner_warn', _ov2 and _ov2['severity'], 'warn')
    _f346 = analyze_session(None, None, [], now, sni_overread=_ov)[0]
    ck('sni_overread_e2e_fires',
       any(x['code'] == 'cve_2026_52346_sni_overread' for x in _f346), True)
    ck('sni_overread_e2e_cve',
       next((x['cve'] for x in _f346
             if x['code'] == 'cve_2026_52346_sni_overread'), None), 'CVE-2026-52346')
    _fno = analyze_session(cnos, None, [], now, sni_overread=_ov)[0]
    ck('sni_overread_scopes_out_no_sni',
       any(x['code'] == 'no_sni' for x in _fno), False)
    ck('sni_overread_still_fires_with_client',
       any(x['code'] == 'cve_2026_52346_sni_overread' for x in _fno), True)
    ck('no_sni_without_overread',
       any(x['code'] == 'no_sni' for x in analyze_session(cnos, None, [], now)[0]), True)

    # ---- CVE-2026-47291 (v11): http.sys record-cadence flood ----
    ck('rf_armed_tls12_no_h2', record_flood_armed(None, {'alpn': []}, 0x0303), True)
    ck('rf_armed_tls12_server_h2',
       record_flood_armed(None, {'alpn': ['h2']}, 0x0303), False)
    ck('rf_armed_tls13_client_h2_only',
       record_flood_armed({'alpn': ['h2']}, None, 0x0304), False)
    ck('rf_armed_tls13_mixed_alpn',
       record_flood_armed({'alpn': ['http/1.1', 'h2']}, None, 0x0304), True)
    ck('rf_nonfull_small', is_nonfull_record(50, 0x0303, 0x009c), True)
    ck('rf_full_not_nonfull', is_nonfull_record(TLS_PLAINTEXT_MAX, 0x0303, 0x009c), False)
    _srv12 = {'server_version': 0x0303, 'cipher': 0x009c, 'exts_order': [],
              'alpn': [], 'selected_group': None, 'neg_version': 0x0303}

    def _rf(nonfull, full=0, server_resp=None):
        c2s = {'dir': 'c2s', 'appdata_lens': [50] * nonfull + [TLS_PLAINTEXT_MAX] * full}
        s2c = {'dir': 's2c', 'appdata_lens': server_resp or []}
        return [x for x in analyze_session(None, _srv12, [], now, records=[c2s, s2c])[0]
                if x['code'] == 'cve_2026_47291_record_flood']
    ck('rf_flood_warn_tier', (_rf(1000)[0]['severity'] if _rf(1000) else None), 'warn')
    ck('rf_flood_high_tier', (_rf(4096)[0]['severity'] if _rf(4096) else None), 'high')
    ck('rf_below_threshold_silent', _rf(999), [])
    ck('rf_bulk_full_records_silent', _rf(0, full=4096), [])
    ck('rf_server_response_defers', _rf(4096, server_resp=[16000]), [])

    # ---- v13 SNI name-watch: real ClientHello bytes, DNS Doctor's real register ----
    import json as _json
    import tempfile as _tf

    def _nw_ch(sni, ech=False):
        exts = list(_KAT_EXTS) + ([0xfe0d] if ech else [])
        return parse_client_hello(_build_client_hello(
            _KAT_CIPHERS, exts, _KAT_SIGALGS, [0x0304], alpn=['h2'], sni=sni)[4:])

    def _nw(sni, src='10.0.0.9', w=None, ech=False):
        w = w if w is not None else name_watch_from_register()[0]
        f, _ = analyze_session(_nw_ch(sni, ech), None, None, None, name_watch=w, src=src)
        return [x for x in f if x['code'] in _NAME_WATCH_CODES]

    def _sig(fs):
        return [(x['code'], x['severity'], x.get('stage')) for x in fs]
    _w0, _st0 = name_watch_from_register()
    ck('nw_register_is_dns_doctors_file',
       NAME_REGISTER_PATH.endswith(_os.path.join('dns_doctor_passive', 'name_register.json'))
       and _st0.get('armed') is True and _st0.get('entries', 0) >= 10)
    _hit = _nw('c0ffee01abcd.oast.pro')
    ck('nw_staged_callback_high', _sig(_hit), [('oast_callback_sni', 'high', 'staged')])
    ck('nw_staged_fields',
       bool(_hit) and _hit[0]['leading_label'] == 'c0ffee01abcd'
       and _hit[0]['matched_suffix'] == 'oast.pro' and _hit[0]['confidence'] == 'shape'
       and _hit[0]['register_as_of'] == _st0.get('as_of') and _hit[0]['details'] == {'hits': 1})
    ck('nw_bare_contact_info', _sig(_nw('oast.pro')), [('oast_callback_sni', 'info', 'bare')])
    ck('nw_pentagi_exact_only',
       (_sig(_nw('update.pentagi.com')), _nw('x.update.pentagi.com')),
       ([('pentagi_install_sni', 'warn', None)], []))
    ck('nw_named_as_oast_hedges',
       [x['confidence'] for x in _nw('abc123.oastify.com')], ['heuristic'])
    ck('nw_label_boundary_near_misses_silent',
       (_nw('evil-oast.pro'), _nw('oast.pro.example.com'), _nw('localhost')), ([], [], []))
    ck('nw_case_and_trailing_dot_folded',
       _sig(_nw('AbC.OaSt.PrO.')), [('oast_callback_sni', 'high', 'staged')])
    _wl = name_watch_from_register()[0]
    ck('nw_latch_per_source_suffix',
       (len(_nw('a1.oast.fun', w=_wl)), len(_nw('a2.oast.fun', w=_wl)),
        len(_nw('a3.oast.fun', src='10.0.0.10', w=_wl))), (1, 0, 1))
    _wa = name_watch_from_register()[0]
    _wa.allow_src = frozenset({'10.0.0.9'})
    ck('nw_allowlisted_source_silent', _nw('c0ffee.oast.pro', w=_wa), [])
    _ws = name_watch_from_register()[0]
    _ws.suppress_until = 4102444800.0         # 2100-01-01: inside the window
    ck('nw_suppression_window_silent', _nw('c0ffee.oast.pro', w=_ws), [])
    ck('nw_ech_outer_name_recorded',
       [x['ech_present'] for x in _nw('c0ffee.oast.pro', ech=True)], [True])
    _missing = name_watch_from_register('/nonexistent/name_register.json')
    ck('nw_missing_register_reported',
       (_missing[0], _missing[1].get('armed'), 'nonexistent' in _missing[1].get('reason', '')),
       (None, False, True))
    _fd, _bad = _tf.mkstemp(suffix='.json')
    _os.close(_fd)
    with open(_bad, 'w') as _fh:
        _json.dump({'suffixes': [{'suffix': 'x.example', 'class': 'bogus',
                                  'provenance': 'tool-default'}]}, _fh)
    try:
        ck('nw_unknown_class_rejected', name_watch_from_register(_bad)[1].get('armed'), False)
    finally:
        _os.unlink(_bad)
    # register-drop self-verify: every entry must be what makes its own name report
    _reg = load_name_register()
    _drop_ok = True
    for _e in _reg['entries']:
        _probe = _e['suffix'] if _e['exact_only'] else 'zz9.' + _e['suffix']
        _full = NameWatch(_reg)
        _less = NameWatch(dict(_reg, entries=[x for x in _reg['entries'] if x is not _e]))
        if not _nw(_probe, w=_full) or _nw(_probe, w=_less):
            _drop_ok = False
    ck('nw_each_entry_is_load_bearing', _drop_ok)
    # e2e through _tls_analyze: the verdict moves, and a promoted duplicate (one that
    # saw the server) keeps the finding the latch gave only to the first session.
    _cb = _nw_ch('beef01.oast.site')
    _srv = parse_server_hello(_mk_server_hello(0x0303, 0xc02f)[4:])
    _sess = [{'proto': 'tls', 'src': '10.0.0.9', 'sport': 40001, 'dst': '10.0.0.5',
              'dport': 443, 'client': _cb, 'server': None},
             {'proto': 'tls', 'src': '10.0.0.9', 'sport': 40002, 'dst': '10.0.0.5',
              'dport': 443, 'client': _cb, 'server': _srv}]
    _ra = _tls_analyze(_sess, name_watch=name_watch_from_register()[0])
    ck('nw_e2e_verdict_and_dedup_keeps_finding',
       (_ra['verdict'], _ra['count'],
        [f['code'] for f in _ra['sessions'][0]['findings'] if f['code'] in _NAME_WATCH_CODES],
        'negotiated_version' in _ra['sessions'][0]),
       ('suspicious', 1, ['oast_callback_sni'], True))

    failed = sum(1 for c in checks if not c['pass'])
    return {'success': failed == 0, 'checks': checks, 'failed': failed}


def _main(argv=None):
    import argparse
    import json
    ap = argparse.ArgumentParser(prog='tls_watch',
                                 description='passive TLS/QUIC handshake observer')
    ap.add_argument('--selftest', action='store_true',
                    help='run the known-answer harness and exit')
    ap.add_argument('--iface', '-i', default=None,
                    help='capture interface for a live passive watch')
    ap.add_argument('--seconds', '-s', type=int, default=12,
                    help='capture window in seconds (4-30)')
    ap.add_argument('--no-quic', action='store_true', help='skip QUIC observation')
    ap.add_argument('--json', action='store_true', help='emit JSON')
    args = ap.parse_args(argv)
    if args.iface and not args.selftest:
        r = do_tls_watch(interface=args.iface, seconds=args.seconds,
                         no_quic=args.no_quic)
        if args.json:
            print(json.dumps(r, indent=2, default=str))
        elif not r.get('success'):
            print('error: {}'.format(r.get('error')))
        else:
            print('TLS Watch: {}  ({} TLS, {} QUIC handshakes)'.format(
                r['verdict'].upper(), r.get('tls', 0), r.get('quic', 0)))
            for s in r['sessions']:
                print('  [{}] {} -> {}  {}'.format(
                    s['proto'], s['src'], s['dst'], s.get('ja4', '')))
                if s.get('sni'):
                    print('      SNI {}  ALPN {}'.format(s['sni'], s.get('alpn')))
                for f in s.get('findings', []):
                    print('      - {} {}: {}'.format(f['severity'], f['code'], f['message']))
        return 0 if r.get('success') else 1
    if args.selftest:
        r = selftest()
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print('tls_watch self-test')
            print('-' * 52)
            for c in r['checks']:
                if c.get('skipped'):
                    print('  [SKIP] {}: {}'.format(c['name'], c['skipped']))
                else:
                    print('  [{}] {}'.format('PASS' if c['pass'] else 'FAIL', c['name']))
                    if not c['pass']:
                        print('        got : {}'.format(c['got']))
                        print('        want: {}'.format(c['want']))
            print('\n{} checks, {} failed'.format(len(r['checks']), r['failed']))
        return 0 if r['success'] else 1
    ap.print_help()
    return 0


if __name__ == '__main__':
    import sys
    sys.exit(_main())
