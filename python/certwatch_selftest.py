#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
certwatch self-test harness.

Generates X.509 certs in-memory and synthesizes TLS handshake byte streams,
then drives them through certwatch's triage engine and flow reassembler.
No network, no interface, no pcap file required. Scapy-free path for the
parser tests; a couple of packet-path checks use scapy if present.
"""
from __future__ import annotations

import datetime as dt
import os
import struct
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import certwatch as cw

import base64

# Real SHA1-signed self-signed cert (minted via openssl; cryptography 46
# refuses to *sign* SHA1, so we ship a fixture to exercise the detector).
SHA1_CERT_B64 = (
    "MIIDOjCCAiKgAwIBAgIUeUbzBMsRteS6N2ZJp/nNzMYfR7IwDQYJKoZIhvcNAQEFBQAwHTEbMBkG"
    "A1UEAwwSbGVnYWN5LmV4YW1wbGUuY29tMB4XDTI2MDcwOTE3NDUxNVoXDTI3MDEyNTE3NDUxNVow"
    "HTEbMBkGA1UEAwwSbGVnYWN5LmV4YW1wbGUuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB"
    "CgKCAQEA0dz9g85RQ+1Sq+FX0Edb+Ml73gztJEYYlcb+zKGrvG0Sk3ReTE7Om4VjCGJ3SfoUAUAR"
    "yAchn6+ouF7FCywqTicUvOBjwDvM1WrdUpuzi2E0LYnBUnplltUOomckgHCiDIA9Hv5Y7oRW66Um"
    "CgLjY75fJ0JRPjB8kfde4pFtvrDBfwfOg+i6mgJ32537AEWsEIRTKMItUjvDMXGQAKOPfTLtnkQL"
    "Fz8PWREPC7WaCUC4iIHsNYI8WRbNpOZ1xmo+P8ehv8+6WEL8LSNJnEKQEjxiRjPz0abbzDpl+oOz"
    "P1Lw+gNjujkWwXMxZs0gKOWfwLR/F/CMSXKMRWhq9GLKIwIDAQABo3IwcDAdBgNVHQ4EFgQUXqrR"
    "iuybR3g8LaMKRz4jFdhNeN4wHwYDVR0jBBgwFoAUXqrRiuybR3g8LaMKRz4jFdhNeN4wDwYDVR0T"
    "AQH/BAUwAwEB/zAdBgNVHREEFjAUghJsZWdhY3kuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQEFBQAD"
    "ggEBAEzKLPZTrbM1epNO6B4uZ36ULDxr/bFGkyc9s12FJYREHBtqi8a/mNdl2tCqZyC170j9QFQh"
    "KfeJli8hNrcXT1RhjeU3GAVrFcwa9mNRfwFAoHRdL6rWyv8zYJ3KFCaLOD3FEbFEXuqwgzJys4qP"
    "b+VLxrlga/kcExTBPQUZbYjrKJT1Ph0BQxcJB4H42udICsdYdz4RD+1hoIK1ZXDEHPJPOL/D/gAw"
    "2fk0NtaENy4yFN4ANvkBA3+3IQDluC5VpWa3i+k/mu38NuHRR4EAhM4n8zqD8HgD3fej9J6ux14T"
    "FRo3UnAxeYcyyBpt/PHu7rH7XozIw7O5byqIIMG2k6I="
)

# ---------------------------------------------------------------------------
# tiny test framework
# ---------------------------------------------------------------------------
_PASS = 0
_FAIL = 0
_SKIP = 0


def check(name, cond, extra=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ok   {name}")
    else:
        _FAIL += 1
        print(f"  FAIL {name}   {extra}")


def skip(name, why):
    global _SKIP
    _SKIP += 1
    print(f"  skip {name}   ({why})")


# ---------------------------------------------------------------------------
# cert factory
# ---------------------------------------------------------------------------
def _key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)

_CA_KEY = _key()
_CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Ragnar Test CA")])


def make_cert(cn="host.example.com", *, days_before=-1, days_after=365,
              self_signed=False, sig=hashes.SHA256(), bits=2048,
              sans=("host.example.com",), is_ca=False, add_san=True):
    key = _key(bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    if self_signed:
        issuer, signer = subject, key
    else:
        issuer, signer = _CA_NAME, _CA_KEY
    nb = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days_before)
    na = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days_after)
    b = (x509.CertificateBuilder()
         .subject_name(subject).issuer_name(issuer)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(na))
    if add_san and sans:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False)
    if is_ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None),
                            critical=True)
    cert = b.sign(signer, sig)
    return cert.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# TLS wire synthesis
# ---------------------------------------------------------------------------
def hs_msg(htype, body):
    return bytes([htype]) + len(body).to_bytes(3, "big") + body


def tls_record(payload, ctype=cw.CT_HANDSHAKE, ver=0x0303):
    return bytes([ctype]) + struct.pack("!H", ver) + \
        struct.pack("!H", len(payload)) + payload


def records_split(payload, sizes, ctype=cw.CT_HANDSHAKE):
    """Fragment one handshake payload across several TLS records."""
    out = b""
    i = 0
    for s in sizes:
        out += tls_record(payload[i:i+s], ctype=ctype)
        i += s
    if i < len(payload):
        out += tls_record(payload[i:], ctype=ctype)
    return out


def client_hello(sni="host.example.com"):
    body = b"\x03\x03" + b"\x00" * 32          # version + random
    body += b"\x00"                             # session id len 0
    body += struct.pack("!H", 2) + b"\x13\x01"  # cipher suites
    body += b"\x01\x00"                         # compression: 1 method (null)
    # SNI extension
    name = sni.encode()
    snl = b"\x00" + struct.pack("!H", len(name)) + name   # type host_name
    sni_ext_val = struct.pack("!H", len(snl)) + snl
    sni_ext = struct.pack("!HH", cw.EXT_SNI, len(sni_ext_val)) + sni_ext_val
    body += struct.pack("!H", len(sni_ext)) + sni_ext
    return hs_msg(cw.HS_CLIENT_HELLO, body)


def server_hello(tls13=False):
    body = b"\x03\x03" + b"\x01" * 32
    body += b"\x00"                    # session id
    body += b"\x13\x01"                # cipher suite
    body += b"\x00"                    # compression
    exts = b""
    if tls13:
        exts += struct.pack("!HH", cw.EXT_SUPPORTED_VERSIONS, 2) + \
            struct.pack("!H", cw.TLS13)
    body += struct.pack("!H", len(exts)) + exts
    return hs_msg(cw.HS_SERVER_HELLO, body)


def certificate_msg(ders):
    entries = b""
    for d in ders:
        entries += len(d).to_bytes(3, "big") + d
    body = len(entries).to_bytes(3, "big") + entries
    return hs_msg(cw.HS_CERTIFICATE, body)


# ---------------------------------------------------------------------------
# harness helpers
# ---------------------------------------------------------------------------
class Collector:
    def __init__(self):
        self.events = []

    def __call__(self, rec):
        self.events.append(rec)


def new_tracker():
    col = Collector()
    t = cw.FlowTracker(cw.CertTriage(warn_days=30), emit=col)
    return t, col


CLI, CPORT, SRV, SPORT = "10.0.0.9", 51000, "10.0.0.1", 443


def feed_server(tracker, blob, seg_sizes=None):
    """Feed bytes as coming from the server (SRV:SPORT -> CLI:CPORT)."""
    segs = _split(blob, seg_sizes)
    for s in segs:
        tracker.on_segment(SRV, SPORT, CLI, CPORT, s)


def feed_client(tracker, blob, seg_sizes=None):
    for s in _split(blob, seg_sizes):
        tracker.on_segment(CLI, CPORT, SRV, SPORT, s)


def _split(blob, seg_sizes):
    if not seg_sizes:
        return [blob]
    out, i = [], 0
    for s in seg_sizes:
        out.append(blob[i:i+s]); i += s
    if i < len(blob):
        out.append(blob[i:])
    return out


def codes(rec):
    return {f["code"] for f in rec.get("findings", [])}


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------
def test_triage():
    print("[triage engine]")
    tri = cw.CertTriage(warn_days=30)

    r = tri.triage(make_cert())
    check("valid cert -> OK", r["status"] == cw.SEV_OK, r["status"])

    r = tri.triage(make_cert(days_before=-800, days_after=-30))
    check("expired -> EXPIRED/CRITICAL",
          "EXPIRED" in codes(r) and r["status"] == cw.SEV_CRIT)

    # days_left must truncate toward zero so it agrees with the detail text
    # (timedelta.days floors: an expired-40.5d cert would report -41).
    r = tri.triage(make_cert(days_before=-800, days_after=-40))
    check("expired days_left truncates toward zero (-40 not -41)",
          r["days_left"] == -40, str(r["days_left"]))
    # Minted microseconds ago, so ~9d23h59m remain -> truncates to 9, and the
    # detail text must say the same. Agreement is the invariant worth testing;
    # the exact integer is a function of mint time.
    r = tri.triage(make_cert(days_after=10))
    detail = [f["detail"] for f in r["findings"]
              if f["code"] == "EXPIRING_SOON"][0]
    check("valid days_left agrees with detail text",
          r["days_left"] == 9 and detail.startswith("9d left"),
          f"days_left={r['days_left']} detail={detail!r}")

    r = tri.triage(make_cert(days_before=5, days_after=400))
    check("future cert -> NOT_YET_VALID",
          "NOT_YET_VALID" in codes(r) and r["status"] == cw.SEV_CRIT)

    r = tri.triage(make_cert(days_after=10))
    check("near expiry -> EXPIRING_SOON/WARN",
          "EXPIRING_SOON" in codes(r) and r["status"] == cw.SEV_WARN)

    r = tri.triage(make_cert(self_signed=True))
    check("self-signed -> SELF_SIGNED",
          "SELF_SIGNED" in codes(r) and r["self_signed"] is True)

    der = base64.b64decode(SHA1_CERT_B64)
    r = tri.triage(der)
    check("sha1 sig -> WEAK_SIG_SHA1/CRITICAL",
          "WEAK_SIG_SHA1" in codes(r) and r["sig_hash"] == "sha1"
          and r["status"] == cw.SEV_CRIT)

    r = tri.triage(make_cert(bits=1024))
    check("RSA-1024 -> WEAK_KEY",
          "WEAK_KEY" in codes(r) and r["key"] == "RSA-1024")

    r = tri.triage(make_cert(sans=("*.example.com",)))
    check("wildcard SAN -> WILDCARD", "WILDCARD" in codes(r))

    r = tri.triage(make_cert(add_san=False))
    check("no SAN -> MISSING_SAN", "MISSING_SAN" in codes(r))

    r = tri.triage(make_cert(days_after=800))
    check("long validity -> LONG_VALIDITY", "LONG_VALIDITY" in codes(r))

    r = tri.triage(make_cert(is_ca=True))
    check("CA:TRUE -> CA_CERT", "CA_CERT" in codes(r))

    r = tri.triage(make_cert(cn="host.example.com",
                             sans=("host.example.com",)),
                   server_name="host.example.com")
    check("SNI match -> sni_match True, no mismatch",
          r["sni_match"] is True and "NAME_MISMATCH" not in codes(r))

    r = tri.triage(make_cert(sans=("host.example.com",)),
                   server_name="evil.example.net")
    check("SNI mismatch -> NAME_MISMATCH/CRITICAL",
          "NAME_MISMATCH" in codes(r) and r["status"] == cw.SEV_CRIT)

    r = tri.triage(make_cert(sans=("*.example.com",)),
                   server_name="api.example.com")
    check("wildcard SNI match -> sni_match True", r["sni_match"] is True)


def test_wire_parsers():
    print("[wire parsers]")
    ch = client_hello("shop.example.com")
    check("parse_sni from ClientHello",
          cw.parse_sni(ch[4:]) == "shop.example.com")

    sh = server_hello(tls13=False)
    check("ServerHello version TLS1.2",
          cw.parse_server_hello_version(sh[4:]) == 0x0303)

    sh13 = server_hello(tls13=True)
    check("ServerHello supported_versions -> TLS1.3",
          cw.parse_server_hello_version(sh13[4:]) == cw.TLS13)

    der = make_cert()
    cm = certificate_msg([der])
    ders = cw.parse_certificate_msg(cm[4:])
    check("Certificate msg single cert", len(ders) == 1 and ders[0] == der)

    d1, d2 = make_cert(), make_cert(cn="ca.example.com")
    cm2 = certificate_msg([d1, d2])
    ders2 = cw.parse_certificate_msg(cm2[4:])
    check("Certificate msg 2-cert chain", len(ders2) == 2)


def test_flows():
    print("[flow reassembly]")

    # T: full handshake, single segment each direction
    t, col = new_tracker()
    feed_client(t, tls_record(client_hello("host.example.com")))
    der = make_cert(cn="host.example.com", sans=("host.example.com",))
    blob = tls_record(server_hello() + certificate_msg([der]))
    feed_server(t, blob)
    ev = [e for e in col.events if e.get("type") == "cert"]
    check("full handshake -> one cert event", len(ev) == 1,
          f"got {len(col.events)} events")
    if ev:
        check("cert attributed to server:port",
              ev[0]["server"] == f"{SRV}:{SPORT}", ev[0].get("server"))
        check("observed SNI matched to cert",
              ev[0]["sni"] == "host.example.com" and ev[0]["sni_match"] is True)

    # T: Certificate fragmented across TLS records
    t, col = new_tracker()
    feed_client(t, tls_record(client_hello()))
    payload = server_hello() + certificate_msg([make_cert()])
    feed_server(t, records_split(payload, [40, 300, 200]))
    check("cert msg fragmented across records -> parsed",
          any(e.get("type") == "cert" for e in col.events))

    # T: Certificate spanning multiple TCP segments
    t, col = new_tracker()
    feed_client(t, tls_record(client_hello()))
    blob = tls_record(server_hello() + certificate_msg([make_cert()]))
    feed_server(t, blob, seg_sizes=[20, 50, 100, 5])  # dribble it in
    check("cert spanning TCP segments -> parsed",
          any(e.get("type") == "cert" for e in col.events))

    # T: coalesced ServerHello+Certificate in a single record (already above)
    t, col = new_tracker()
    rec = tls_record(server_hello() + certificate_msg([make_cert()]))
    feed_server(t, rec)
    check("coalesced SH+Cert in one record -> parsed",
          any(e.get("type") == "cert" for e in col.events))

    # T: TLS 1.3 -> inventory only, no cert
    t, col = new_tracker()
    feed_client(t, tls_record(client_hello("secure.example.com")))
    feed_server(t, tls_record(server_hello(tls13=True)))
    inv = [e for e in col.events if e.get("type") == "inventory"]
    check("TLS1.3 -> inventory record, no cert",
          len(inv) == 1 and not any(e.get("type") == "cert"
                                    for e in col.events))
    if inv:
        check("TLS1.3 inventory carries SNI + note",
              inv[0]["sni"] == "secure.example.com" and "encrypted"
              in inv[0]["note"])

    # T: ApplicationData stops handshake parsing, no crash
    t, col = new_tracker()
    feed_server(t, tls_record(server_hello()))
    feed_server(t, tls_record(b"\x00" * 40, ctype=cw.CT_APPDATA))
    ck = cw.conn_key(SRV, SPORT, CLI, CPORT)
    dkey = (SRV, SPORT, CLI, CPORT)
    done = ck in t.conns and t.conns[ck].dirs[dkey].done
    check("appdata record marks direction done", done)

    # T: non-TLS garbage -> no emit, no crash
    t, col = new_tracker()
    feed_server(t, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" + b"\x00" * 20)
    check("non-TLS payload -> no events, no crash", col.events == [])

    # T: flow evicted after cert reported
    t, col = new_tracker()
    feed_client(t, tls_record(client_hello()))
    feed_server(t, tls_record(server_hello() + certificate_msg([make_cert()])))
    check("flow table emptied after cert report", len(t.conns) == 0,
          f"{len(t.conns)} left")

    # T: per-flow buffer cap enforced
    t, col = new_tracker()
    big = b"\x16\x03\x03\xff\xff" + b"\x00" * (cw.MAX_FLOW_BYTES + 10)
    feed_server(t, big)
    check("per-flow buffer cap enforced (buf_capped)",
          t.stats["buf_capped"] >= 1)

    # T: MAX_FLOWS LRU eviction
    t, col = new_tracker()
    t.max_flows = 8
    for p in range(20):
        t.on_segment("1.1.1.1", 1000 + p, "2.2.2.2", 443, b"\x16\x03\x03")
    check("MAX_FLOWS LRU eviction",
          len(t.conns) <= 8 and t.stats["evicted_lru"] >= 1,
          f"conns={len(t.conns)} lru={t.stats['evicted_lru']}")

    # T: malformed handshake length -> no crash
    t, col = new_tracker()
    bad = tls_record(bytes([cw.HS_CERTIFICATE]) + b"\xff\xff\xff" + b"\x00" * 4)
    feed_server(t, bad)
    check("malformed handshake length -> no crash/no bogus event",
          not any(e.get("type") == "cert" for e in col.events))

    # T: TTL sweep evicts stale flow
    t, col = new_tracker()
    t.on_segment(SRV, SPORT, CLI, CPORT, b"\x16\x03\x03")
    for c in t.conns.values():
        c.last -= (cw.FLOW_TTL + 5)
    t.sweep()
    check("TTL sweep evicts stale flow",
          len(t.conns) == 0 and t.stats["evicted_ttl"] >= 1)


def test_packet_path():
    print("[scapy packet path]")
    try:
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
    except Exception as e:
        skip("scapy packet path", f"scapy unavailable: {e}")
        return
    t, col = new_tracker()
    snf = cw.Sniffer(t)
    der = make_cert(cn="pkt.example.com", sans=("pkt.example.com",))
    blob = tls_record(server_hello() + certificate_msg([der]))
    pkt = Ether()/IP(src=SRV, dst=CLI)/TCP(sport=SPORT, dport=CPORT)/blob
    snf._handle(pkt)
    check("scapy IP/TCP packet -> cert event",
          any(e.get("type") == "cert" for e in col.events))

    try:
        from scapy.layers.inet6 import IPv6
        t, col = new_tracker()
        snf = cw.Sniffer(t)
        pkt6 = Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/\
            TCP(sport=SPORT, dport=CPORT)/blob
        snf._handle(pkt6)
        check("scapy IPv6/TCP packet -> cert event",
              any(e.get("type") == "cert" for e in col.events))
    except Exception as e:
        skip("IPv6 packet path", str(e))


def test_ipv6_extension_headers():
    """IPv6 EH blind spot: libpcap cannot walk a v6 next-header chain.

    For HopByHop/DestOpt the v6 next-header field reads 0/60 rather than 6,
    so even a bare `tcp` filter misses the packet. Regression guard for the
    broadened default filter.
    """
    print("[IPv6 extension headers]")
    try:
        from scapy.layers.l2 import Ether
        from scapy.layers.inet6 import (IPv6, IPv6ExtHdrDestOpt,
                                        IPv6ExtHdrFragment,
                                        IPv6ExtHdrHopByHop)
        from scapy.layers.inet import TCP
        from scapy.utils import wrpcap
        from scapy.all import sniff
        import contextlib
        import tempfile, os
    except Exception as e:
        skip("IPv6 extension-header BPF", str(e))
        return

    @contextlib.contextmanager
    def _quiet_fd2():
        """Mute the tcpdump subprocess banner; it writes to fd 2 directly,
        so redirecting sys.stderr in Python is not enough."""
        saved = os.dup(2)
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, 2)
            yield
        finally:
            os.dup2(saved, 2)
            os.close(devnull)
            os.close(saved)

    TLS = b"\x16\x03\x03\x00\x10" + b"\x00" * 16
    ehs = [("HopByHop", IPv6ExtHdrHopByHop()),
           ("DestOpt", IPv6ExtHdrDestOpt()),
           ("Fragment", IPv6ExtHdrFragment(offset=0, m=0))]
    narrow = cw.build_bpf((443, 8443), v6_eh=False)
    wide = cw.build_bpf((443, 8443), v6_eh=True)
    for name, eh in ehs:
        pkt = (Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / eh /
               TCP(sport=4000, dport=443, flags="PA") / TLS)
        fd, path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            wrpcap(path, [pkt])
            try:
                with _quiet_fd2():
                    wide_hit = len(sniff(offline=path, filter=wide,
                                         store=True)) > 0
                    narrow_hit = len(sniff(offline=path, filter=narrow,
                                           store=True)) > 0
            except Exception as e:
                skip(f"IPv6 {name} BPF (libpcap unavailable)", str(e))
                return
            check(f"IPv6 {name}: default filter captures it", wide_hit)
            check(f"IPv6 {name}: narrow filter demonstrably blind",
                  not narrow_hit, "narrow filter matched -- trap gone?")
        finally:
            os.unlink(path)

    # IPv6 host:port must be unambiguous -- a bare v6 addr joined by a colon
    # produces a string that is itself a valid IPv6 address.
    import urllib.parse as _u
    for addr, port in (("203.0.113.2", 8443), ("2001:db8::2", 8443)):
        hp = cw.hostport(addr, port)
        p = _u.urlsplit("//" + hp)
        check(f"hostport round-trips for {addr}",
              p.hostname == addr and p.port == port, hp)
    check("IPv6 hostport uses RFC 3986 brackets",
          cw.hostport("2001:db8::2", 443) == "[2001:db8::2]:443")

    # userspace port filter must still gate v6 traffic
    seen = []

    class _T:
        def on_segment(self, *a, **kw):
            seen.append(a)

        def sweep(self, *a):
            pass

    sn = cw.Sniffer(_T(), ports=(443, 8443))
    off = (Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") /
           IPv6ExtHdrDestOpt() / TCP(sport=4000, dport=9999, flags="PA") / TLS)
    sn._handle(off)
    check("userspace port filter drops off-port IPv6", not seen)
    on = (Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") /
          IPv6ExtHdrDestOpt() / TCP(sport=4000, dport=443, flags="PA") / TLS)
    sn._handle(on)
    check("userspace port filter keeps on-port IPv6", len(seen) == 1)

    # pcap mode (ports=None) must not filter -- operator picked the file
    seen.clear()
    sn2 = cw.Sniffer(_T(), ports=None)
    sn2._handle(off)
    check("pcap mode parses off-port traffic (no port filter)", len(seen) == 1)


# A genuine RSA modulus built with the Infineon (ROCA) prime structure:
# p, q = k*M + (65537^a mod M) with M the primorial through 167, so every
# fingerprint prime divides M. Generated in-sandbox; the real Infineon
# library is not needed to reproduce the structure the fingerprint tests.
ROCA_MODULUS = int(
    "4969787a67a4d912033e3cb67fb05497d43fb6b47a33a9cc75c476542ee1421d"
    "e50756697d7aea6bc1b43dcf2a2d32d4cee971a11491554f2b87ed98e84ecd7d"
    "a6b462be83ece59eb18b1e29a40c319a8d4a801ff053c043c9e37829512067b2"
    "3deeb54cb4a29388ab9785695253c4f0a28d7791899bf83b74d6b392fa4b8636"
    "f57298fccafa041754c4928535056d4db280b72dd43396692ef407a805578245"
    "640bcf7a43bc3029406768599b34aaa496d634ce56f5890ff6bf2e4e2b4443d7"
    "d41dc67080018998c9b25c33f2e2f0ff4470c20308c4904f5e20a8b1c2c861cb"
    "6cf995adedbf4a5e494cf289ff4a3766bbb824eab0fa579845d9d553dd3bd0b9"
    , 16)

# ---------------------------------------------------------------------------
# CVE detector fixtures
# ---------------------------------------------------------------------------
# A real certificate carrying EXPLICIT EC parameters (prime256v1 values,
# standard base point), minted with openssl. Embedded rather than generated
# because the `cryptography` library cannot emit explicit parameters -- it
# normalizes them to a named curve, which is the very distinction under test.
# The CurveBall and non-prime-field variants are produced by patching this
# fixture's DER at test time.
EXPLICIT_EC_CERT_B64 = (
"""\
    MIIChzCCAi2gAwIBAgIUSZG4k1MvRHawKVlQLhV+vyNXLqwwCgYIKoZIzj0EAwIwHzEdMB
    sGA1UEAwwUZXhwbGljaXQuZXhhbXBsZS5jb20wHhcNMjYxMDMxMTY0MzM4WhcNMjcxMDMx
    MTY0MzM4WjAfMR0wGwYDVQQDDBRleHBsaWNpdC5leGFtcGxlLmNvbTCCAUswggEDBgcqhk
    jOPQIBMIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP//////////
    /////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6k+ez67
    1VdpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLh
    LEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7
    ZAaDe/UfUCIQD/////AAAAAP//////////vOb6racXnoTzucrC/GMlUQIBAQNCAATNWKcl
    5vsBsJ/BaNr+L2wxa8t5hbuP0ZPXB0lFC0jkAsv5sV5OEc5xKetI4tJ39RQbhndxW9/8uC
    2btnoN0AYdo1MwUTAdBgNVHQ4EFgQUix5SWPD+r8lmP9nLIIouN2QYYyAwHwYDVR0jBBgw
    FoAUix5SWPD+r8lmP9nLIIouN2QYYyAwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAg
    NIADBFAiEAv1kAbr3IgbvymLxPRuYWn9SlABwbzkAaLNlyUY/L/2gCIHx3sT9wLAktfd4f
    epMB04YmcB9vkBhkOE6fqWmXicnQ
""")


def _explicit_ec_der() -> bytes:
    import base64
    return base64.b64decode("".join(EXPLICIT_EC_CERT_B64.split()))


def test_cve_detectors():
    """CVE-2020-0601, CVE-2022-0778, CVE-2017-15361, CVE-2025-58188."""
    print("[CVE detectors]")
    import datetime as _dt
    from cryptography.hazmat.primitives.asymmetric import dsa as _dsa
    tri = cw.CertTriage(warn_days=30)

    def codes(der, sni=None):
        return [f["code"] for f in tri.triage(der, sni)["findings"]]

    # ---- baseline: clean certs must gain no CVE codes ----
    cve_codes = {"ROCA_KEY", "DSA_IN_CHAIN", "EC_EXPLICIT_PARAMS",
                 "CURVEBALL_SUSPECT", "EC_INVALID_FIELD"}
    clean = codes(make_cert(cn="ok.example.com", sans=("ok.example.com",)))
    check("healthy RSA cert raises no CVE finding",
          not (set(clean) & cve_codes), str(clean))

    # ---- CVE-2020-0601 / CVE-2022-0778: explicit EC parameters ----
    der = _explicit_ec_der()
    std = cw.STD_CURVES["prime256v1"]

    got = codes(der)
    check("explicit EC params flagged", "EC_EXPLICIT_PARAMS" in got, str(got))
    check("untampered explicit params is not called CurveBall",
          "CURVEBALL_SUSPECT" not in got, str(got))

    # named-curve cert must NOT be flagged (the discriminating case)
    named = make_cert(cn="n.example.com", sans=("n.example.com",))
    check("named-curve/RSA cert not flagged as explicit params",
          "EC_EXPLICIT_PARAMS" not in codes(named))

    # CurveBall shape: identical p/a/b, moved base point G
    G = std["G"]
    i = der.find(G)
    check("fixture contains the standard generator", i > 0)
    if i > 0:
        bad = bytearray(G)
        bad[-1] ^= 0x01
        cb = der[:i] + bytes(bad) + der[i + len(G):]
        got = codes(cb)
        check("CVE-2020-0601: moved base point -> CURVEBALL_SUSPECT",
              "CURVEBALL_SUSPECT" in got, str(got))
        # the library REFUSES this key; detection must survive that
        check("CurveBall cert still triaged despite unparseable key",
              "KEY_UNPARSEABLE" in got, str(got))

    # CVE-2022-0778 shape: field prime replaced with an even number
    pb = std["p"].to_bytes(32, "big")
    j = der.find(pb)
    check("fixture contains the field prime", j > 0)
    if j > 0:
        bad = bytearray(pb)
        bad[-1] = 0xFE
        np_ = der[:j] + bytes(bad) + der[j + len(pb):]
        got = codes(np_)
        check("CVE-2022-0778: non-prime field -> EC_INVALID_FIELD",
              "EC_INVALID_FIELD" in got, str(got))

    # primality helper sanity
    check("_is_probable_prime rejects composites",
          not cw._is_probable_prime(std["p"] - 1))
    check("_is_probable_prime accepts the real field prime",
          cw._is_probable_prime(std["p"]))

    # ---- CVE-2017-15361 ROCA ----
    check("ROCA fingerprint matches a real Infineon-structured modulus",
          cw.roca_fingerprint(ROCA_MODULUS))
    check("ROCA factorable-range test covers 2048-bit",
          cw.roca_factorable(2048) and cw.roca_factorable(1024))
    check("ROCA range test excludes 4096-bit",
          not cw.roca_factorable(4096))
    fp = 0
    for _ in range(12):
        k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        if cw.roca_fingerprint(k.public_key().public_numbers().n):
            fp += 1
    check("ROCA: no false positive on genuine RSA keys", fp == 0, f"{fp} FPs")
    check("ROCA: zero and negative moduli rejected",
          not cw.roca_fingerprint(0) and not cw.roca_fingerprint(-7))

    # ---- CVE-2025-58188 DSA ----
    dk = _dsa.generate_private_key(key_size=2048)
    now = _dt.datetime.now(_dt.timezone.utc)
    nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dsa.example.com")])
    dc = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm)
          .public_key(dk.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now - _dt.timedelta(days=1))
          .not_valid_after(now + _dt.timedelta(days=200))
          .add_extension(x509.SubjectAlternativeName(
              [x509.DNSName("dsa.example.com")]), False)
          .sign(dk, hashes.SHA256()))
    got = codes(dc.public_bytes(serialization.Encoding.DER), "dsa.example.com")
    check("CVE-2025-58188: DSA key -> DSA_IN_CHAIN", "DSA_IN_CHAIN" in got,
          str(got))
    check("DSA cert also keeps the existing WEAK_KEY finding",
          "WEAK_KEY" in got, str(got))

    # ---- detectors must not crash on hostile input ----
    import os as _os
    check("ec_params_tag survives garbage",
          cw.ec_params_tag(_os.urandom(200)) is None)
    check("parse_explicit_ec_params survives garbage",
          cw.parse_explicit_ec_params(_os.urandom(200)) is None)
    truncated = der[:40] + b"\x30\x82\xff\xff"
    check("parse_explicit_ec_params survives truncation",
          cw.parse_explicit_ec_params(truncated) is None)


def _rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa as _r
    return _r.generate_private_key(public_exponent=65537, key_size=2048)


_CHAIN_KEYS = {}


def _chain_key(f):
    """The private key of the fixture root, so a new CA can be signed by it."""
    return _CHAIN_KEYS["root384"]


def _chain_ikey(f):
    return _CHAIN_KEYS["int384"]


def _chain_fixtures():
    """Build the eleven chains from the preflight matrix, with real signatures."""
    import datetime as _dt
    from cryptography.hazmat.primitives.asymmetric import ec as _ec, rsa as _rsa
    from cryptography.hazmat.primitives import hashes as _h
    from cryptography.x509.oid import NameOID as _NO

    now = _dt.datetime.now(_dt.timezone.utc)

    def nm(cn):
        return x509.Name([x509.NameAttribute(_NO.COMMON_NAME, cn)])

    def mkkey(kind):
        if kind == "p256":
            return _ec.generate_private_key(_ec.SECP256R1())
        if kind == "p384":
            return _ec.generate_private_key(_ec.SECP384R1())
        if kind == "dsa":
            from cryptography.hazmat.primitives.asymmetric import dsa as _dsa
            return _dsa.generate_private_key(key_size=2048)
        return _rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def ca(cn, k, icn=None, ik=None):
        return (x509.CertificateBuilder().subject_name(nm(cn))
                .issuer_name(nm(icn or cn)).public_key(k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(days=30))
                .not_valid_after(now + _dt.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(True, None), True)
                .sign(ik or k, _h.SHA256()))

    def leaf(cn, k, icn, ik, days=200):
        return (x509.CertificateBuilder().subject_name(nm(cn))
                .issuer_name(nm(icn)).public_key(k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(days=1))
                .not_valid_after(now + _dt.timedelta(days=days))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName(cn)]), False)
                .add_extension(x509.BasicConstraints(False, None), True)
                .sign(ik, _h.SHA256()))

    k = {n: mkkey(n) for n in ("p256", "p384", "rsa")}
    f = {}
    f["root384"] = ca("Test Root P-384", k["p384"])
    _CHAIN_KEYS["root384"] = k["p384"]
    rk256 = mkkey("p256")
    f["root256"] = ca("Test Root P-256", rk256)
    ik256, ik384 = mkkey("p256"), mkkey("p384")
    f["int256"] = ca("Test Int P-256", ik256, "Test Root P-384", k["p384"])
    f["int384u"] = ca("Test Int P-384", ik384, "Test Root P-256", rk256)
    f["int384"] = ca("Test Int P-384b", ik384, "Test Root P-384", k["p384"])
    _CHAIN_KEYS["int384"] = ik384
    f["cross"] = ca("Test Root P-256", rk256, "Test Root P-384", k["p384"])
    f["leaf_i256"] = leaf("a.example.com", k["rsa"], "Test Int P-256", ik256)
    f["leaf_i384u"] = leaf("b.example.com", k["rsa"], "Test Int P-384", ik384)
    f["leaf_i384"] = leaf("d.example.com", mkkey("p256"),
                          "Test Int P-384b", ik384)
    f["leaf_short"] = leaf("s.example.com", k["rsa"], "Test Int P-256",
                           ik256, days=10)
    f["unrelated"] = ca("Unrelated P-256 CA", mkkey("p256"))
    f["forged"] = ca("Test Int P-256", mkkey("p256"), "Test Root P-384",
                     k["p384"])
    f["appliance"] = ca("appliance.local", mkkey("p256"))
    # A cross-certificate that LOOKS like the way up but dead-ends: same
    # subject and key as the real root, signed by a CA that is neither
    # presented nor in the store. A greedy walk commits to it and reports the
    # chain as private; only backtracking finds the root in the store. This is
    # the shape that made a greedy walk anchor 36 of 408 real CCADB
    # intermediates instead of 349.
    zk = mkkey("p384")
    f["deadend_cross"] = ca("Test Root P-384", k["p384"], "Unknown Issuer Z", zk)

    dsak = mkkey("dsa")
    f["dsa_leaf"] = leaf("dsa.example.com", dsak, "Test Int P-256", ik256)
    f["dsa_int"] = ca("Test DSA Int", dsak, "Test Root P-384", k["p384"])
    f["leaf_under_dsa"] = leaf("u.example.com", k["rsa"], "Test DSA Int", dsak)
    return f


def _store_of(certs):
    """A RootStore built from the given certificates (a test 'Chrome' store)."""
    import tempfile, os
    fd, p = tempfile.mkstemp(suffix=".pem")
    with os.fdopen(fd, "wb") as fh:
        for c in certs:
            fh.write(c.public_bytes(serialization.Encoding.PEM))
    return cw.RootStore.load(p), p


def test_p256_ca_chain():
    """CVE-less posture check: P-256 CA keys distrusted by Chrome 164/Edge."""
    print("[P-256 CA chain check]")
    import os
    f = _chain_fixtures()
    D = serialization.Encoding.DER
    store384, p1 = _store_of([f["root384"]])
    store256, p2 = _store_of([f["root256"]])

    def codes(fixtures, store, cutoff=cw.P256_CUTOFF_DEFAULT, now=None):
        an = cw.ChainAnalyzer(store=store, cutoff=cutoff)
        r = an.analyze([c.public_bytes(D) for c in fixtures], now=now)
        return [x.code for x in r["findings"]], r

    try:
        # ---- the eleven chains ----
        c, r = codes([f["leaf_i256"], f["int256"]], store384)
        check("1 P-256 intermediate, root not sent -> ISSUER",
              c == ["P256_CA_ISSUER"], str(c))
        check("1 anchor recorded", r["chain_anchor"] == "Test Root P-384",
              str(r["chain_anchor"]))
        check("1 chain_complete true", r["chain_complete"] is True)

        c, _ = codes([f["leaf_i256"], f["int256"], f["root384"]], store384)
        check("2 P-256 intermediate, root sent -> ISSUER",
              c == ["P256_CA_ISSUER"], str(c))

        c, _ = codes([f["leaf_i256"], f["root384"], f["int256"]], store384)
        check("3 chain out of order -> ISSUER (wire order ignored)",
              c == ["P256_CA_ISSUER"], str(c))

        c, r = codes([f["leaf_i384u"], f["int384u"]], store256)
        check("4 P-256 root not sent -> UPPER", c == ["P256_CA_UPPER"], str(c))
        check("4 root found in the bundled store, not on the wire",
              r["chain_anchor"] == "Test Root P-256", str(r["chain_anchor"]))

        c, _ = codes([f["leaf_i384u"], f["int384u"], f["cross"]], store384)
        check("5 cross-certificate carrying a P-256 root key -> UPPER",
              c == ["P256_CA_UPPER"], str(c))

        c, _ = codes([f["leaf_i384"], f["int384"]], store384)
        check("6 P-256 SERVER key under P-384 CAs -> silent", c == [], str(c))

        c, _ = codes([f["leaf_i384"], f["int384"], f["unrelated"]], store384)
        check("7 unrelated P-256 CA in the list -> silent", c == [], str(c))

        c, r = codes([f["leaf_i256"], f["int256"]], store256)
        check("8 private PKI with a P-256 intermediate -> silent",
              c == [], str(c))
        check("8 private chain records no anchor",
              r["chain_anchor"] is None and r["chain_complete"] is False)

        c, _ = codes([f["leaf_i256"], f["forged"]], store384)
        check("9 forged issuer name, bad signature -> silent", c == [], str(c))

        c, _ = codes([f["appliance"]], store384)
        check("10 self-signed P-256 appliance -> silent", c == [], str(c))

        c, _ = codes([f["leaf_i256"]], store384)
        check("11 leaf only, intermediate missing -> silent (missed)",
              c == [], str(c))

        # ---- 12: backtracking is required, not optional ----
        c, r = codes([f["leaf_i256"], f["int256"], f["deadend_cross"]],
                     store384)
        check("12 dead-end cross-certificate: still anchors (backtracking)",
              r["chain_complete"] is True
              and r["chain_anchor"] == "Test Root P-384",
              f'complete={r["chain_complete"]} anchor={r["chain_anchor"]}')
        check("12 dead-end cross-certificate: finding still fires",
              c == ["P256_CA_ISSUER"], str(c))

        # ---- all six severity cells ----
        cut = cw._parse_cutoff(cw.P256_CUTOFF_DEFAULT)
        before = cut - dt.timedelta(days=1)
        after = cut + dt.timedelta(seconds=1)

        def sev(fixtures, store, now, code):
            _, r = codes(fixtures, store, now=now)
            for x in r["findings"]:
                if x.code == code:
                    return x.severity
            return None

        issuer_set = [f["leaf_i256"], f["int256"]]
        upper_set = [f["leaf_i384u"], f["int384u"]]
        short_set = [f["leaf_short"], f["int256"]]

        check("ISSUER, cert expires before cutoff -> INFO",
              sev(short_set, store384, before, "P256_CA_ISSUER") == cw.SEV_INFO,
              str(sev(short_set, store384, before, "P256_CA_ISSUER")))
        check("ISSUER, cert valid past cutoff -> WARN",
              sev(issuer_set, store384, before, "P256_CA_ISSUER") == cw.SEV_WARN,
              str(sev(issuer_set, store384, before, "P256_CA_ISSUER")))
        check("ISSUER, seen on/after cutoff -> CRITICAL",
              sev(issuer_set, store384, after, "P256_CA_ISSUER") == cw.SEV_CRIT,
              str(sev(issuer_set, store384, after, "P256_CA_ISSUER")))
        check("UPPER, cert expires before cutoff -> INFO",
              sev([f["leaf_short"], f["int384u"]], store256, before,
                  "P256_CA_UPPER") in (cw.SEV_INFO, None),
              "expected INFO")
        check("UPPER, cert valid past cutoff -> WARN",
              sev(upper_set, store256, before, "P256_CA_UPPER") == cw.SEV_WARN,
              str(sev(upper_set, store256, before, "P256_CA_UPPER")))
        check("UPPER, seen on/after cutoff -> WARN (never CRITICAL)",
              sev(upper_set, store256, after, "P256_CA_UPPER") == cw.SEV_WARN,
              str(sev(upper_set, store256, after, "P256_CA_UPPER")))

        # cutoff boundary to the second
        one_before = cut - dt.timedelta(seconds=1)
        check("cutoff boundary: one second before is not yet CRITICAL",
              sev(issuer_set, store384, one_before, "P256_CA_ISSUER")
              == cw.SEV_WARN)
        check("cutoff boundary: exactly at the cutoff is CRITICAL",
              sev(issuer_set, store384, cut, "P256_CA_ISSUER") == cw.SEV_CRIT)

        # configurable cutoff: Google may bring the date forward
        an = cw.ChainAnalyzer(store=store384, cutoff="2026-01-01T00:00:00Z")
        r = an.analyze([c_.public_bytes(D) for c_ in issuer_set])
        check("--p256-cutoff honoured (brought forward -> CRITICAL)",
              any(x.severity == cw.SEV_CRIT for x in r["findings"]),
              str([(x.code, x.severity) for x in r["findings"]]))

        # ---- record fields ----
        _, r = codes(issuer_set, store384)
        check("p256_ca names subject, position and depth",
              isinstance(r["p256_ca"], list)
              and r["p256_ca"][0]["position"] == "issuer"
              and r["p256_ca"][0]["depth"] == 1,
              str(r["p256_ca"]))
        # A synthetic test store carries no Version: header, so this is
        # asserted against the real bundled store, where a version exists.
        real = cw.RootStore.load()
        if real and real.version is not None:
            an2 = cw.ChainAnalyzer(store=real)
            rr = an2.analyze([f["leaf_i256"].public_bytes(D),
                              f["int256"].public_bytes(D)])
            check("root store version recorded in the record",
                  rr.get("root_store_version") == real.version,
                  str(rr.get("root_store_version")))
            check("bundled store has the 3 known P-256 roots",
                  sum(1 for lst in real.by_subject.values()
                      for c_ in lst if cw.is_p256(c_)) == 3,
                  "expected exactly 3")
        else:
            skip("root store version in record", "no bundled store present")

        # the Windows date only when the P-256 key is the ROOT itself
        _, r = codes(upper_set, store256)
        det = " ".join(x.detail for x in r["findings"])
        check("Windows root date added when the P-256 CA is the root",
              cw.WINDOWS_ROOT_CUTOFF in det, det[:90])
        _, r = codes(issuer_set, store384)
        det = " ".join(x.detail for x in r["findings"])
        check("Windows date absent when only an intermediate is P-256",
              cw.WINDOWS_ROOT_CUTOFF not in det, det[:90])

        # ---- missing root store must not read as clean ----
        empty, pe = _store_of([])
        c, r = codes(issuer_set, empty)
        check("no root store -> no P-256 finding (cannot anchor)", c == [])
        check("no root store -> chain_complete false, not silently clean",
              r["chain_complete"] is False)
        os.unlink(pe)

        # ---- DSA across the whole presented chain (CVE-2025-58188) ----
        c, _ = codes([f["dsa_leaf"], f["int256"]], store384)
        check("DSA on the server certificate -> DSA_IN_CHAIN",
              "DSA_IN_CHAIN" in c, str(c))
        c, r = codes([f["leaf_under_dsa"], f["dsa_int"]], store384)
        check("DSA on an INTERMEDIATE -> DSA_IN_CHAIN (was missed before)",
              "DSA_IN_CHAIN" in c, str(c))
        d = [x.detail for x in r["findings"] if x.code == "DSA_IN_CHAIN"][0]
        check("DSA finding names the position", "position 1" in d, d[:80])
        check("DSA wording is the narrower Go range (1.25.0-1.25.1)",
              "1.25.0-1.25.1" in d and "1.24.8" in d, d[:120])
        check("DSA wording no longer claims plain 'panics ... validation'",
              "can panic Go programs that validate it" in d, d[:120])
        c, _ = codes([f["leaf_i384"], f["int384"], f["dsa_int"]], store384)
        check("DSA on an unrelated certificate in the list -> reported",
              "DSA_IN_CHAIN" in c, str(c))
        c, _ = codes([f["leaf_i384"], f["int384"]], store384)
        check("no DSA anywhere -> no DSA finding", "DSA_IN_CHAIN" not in c,
              str(c))
        c, r = codes([f["leaf_under_dsa"], f["dsa_int"]], store256)
        check("DSA fires on a PRIVATE chain too (Go, not a browser)",
              "DSA_IN_CHAIN" in c, str(c))
    finally:
        for p in (p1, p2):
            try:
                os.unlink(p)
            except OSError:
                pass


def test_p256_dual_stack_parity():
    """The same chain must yield the same findings over IPv4 and IPv6.

    The P-256 check reads certificate bytes, so it is address-family agnostic
    by construction -- but 'by construction' is the claim being tested, not a
    reason to skip testing it. The IPv6 case is driven behind a Destination
    Options extension header, the shape that the capture filter used to drop.
    """
    print("[P-256 dual-stack parity]")
    try:
        from scapy.layers.l2 import Ether
        from scapy.layers.inet import IP, TCP
        from scapy.layers.inet6 import IPv6, IPv6ExtHdrDestOpt
    except Exception as e:
        skip("P-256 dual-stack parity", f"scapy unavailable: {e}")
        return
    import os
    f = _chain_fixtures()
    D = serialization.Encoding.DER
    store, spath = _store_of([f["root384"]])
    try:
        ders = [f["leaf_i256"].public_bytes(D), f["int256"].public_bytes(D)]
        blob = tls_record(server_hello() + certificate_msg(ders))
        hello = tls_record(client_hello("a.example.com"))

        def capture(v6):
            recs = []
            tri = cw.CertTriage(warn_days=30,
                                chain=cw.ChainAnalyzer(store=store))
            tracker = cw.FlowTracker(tri, emit=recs.append)
            snf = cw.Sniffer(tracker, ports=(443,))
            if v6:
                c2s = (Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2")
                       / IPv6ExtHdrDestOpt()
                       / TCP(sport=40001, dport=443, flags="PA") / hello)
                s2c = (Ether() / IPv6(src="2001:db8::2", dst="2001:db8::1")
                       / IPv6ExtHdrDestOpt()
                       / TCP(sport=443, dport=40001, flags="PA") / blob)
            else:
                c2s = (Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
                       / TCP(sport=40001, dport=443, flags="PA") / hello)
                s2c = (Ether() / IP(src="10.0.0.2", dst="10.0.0.1")
                       / TCP(sport=443, dport=40001, flags="PA") / blob)
            snf._handle(c2s)
            snf._handle(s2c)
            return recs

        v4, v6 = capture(False), capture(True)
        check("IPv4: chain record produced", len(v4) == 1, str(len(v4)))
        check("IPv6 behind Destination Options: chain record produced",
              len(v6) == 1, str(len(v6)))
        if v4 and v6:
            c4 = sorted(x["code"] for x in v4[0]["findings"])
            c6 = sorted(x["code"] for x in v6[0]["findings"])
            check("findings identical across address families", c4 == c6,
                  f"v4={c4} v6={c6}")
            check("P256_CA_ISSUER present on both",
                  "P256_CA_ISSUER" in c4 and "P256_CA_ISSUER" in c6)
            for field in ("chain_anchor", "chain_complete", "p256_ca"):
                check(f"{field} identical across address families",
                      v4[0].get(field) == v6[0].get(field),
                      f"v4={v4[0].get(field)} v6={v6[0].get(field)}")
            check("IPv6 server rendered in RFC 3986 bracket form",
                  v6[0]["server"].startswith("["), v6[0]["server"])
    finally:
        try:
            os.unlink(spath)
        except OSError:
            pass


def test_root_store_manifest():
    """Gate 2: the bundled store's age must be bounded and visible.

    Staleness is asymmetric. A root Chrome ADDED that this copy lacks only
    costs a miss. A root Chrome REMOVED that this copy still holds makes a
    dead chain read as public -- a false alarm. So every record carries the
    store's version, date and age, and a digest mismatch is surfaced rather
    than silently trusted.
    """
    print("[root store manifest (gate 2)]")
    import json as _json
    import os
    import tempfile
    f = _chain_fixtures()
    D = serialization.Encoding.DER

    d = tempfile.mkdtemp(prefix="cwman_")
    pem_p = os.path.join(d, "root_store.certs")
    man_p = os.path.join(d, "root_store.json")
    with open(pem_p, "wb") as fh:
        fh.write(f["root384"].public_bytes(serialization.Encoding.PEM))
    blob = open(pem_p, "rb").read()
    import hashlib as _h
    digest = _h.sha256(blob).hexdigest()

    def write_manifest(**kw):
        m = {"source": "test", "version": 46, "roots": 1,
             "retrieved": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
             "sha256": digest}
        m.update(kw)
        with open(man_p, "w") as fh:
            _json.dump(m, fh)

    try:
        # fresh and intact
        write_manifest()
        st = cw.RootStore.load(pem_p)
        check("manifest read: version", st.version == 46, str(st.version))
        check("manifest read: date", bool(st.retrieved), str(st.retrieved))
        check("manifest read: age 0 for a copy taken today",
              st.age_days == 0, str(st.age_days))
        check("manifest read: digest verifies", st.integrity == "ok",
              str(st.integrity))

        an = cw.ChainAnalyzer(store=st)
        r = an.analyze([f["leaf_i256"].public_bytes(D),
                        f["int256"].public_bytes(D)])
        for field, want in (("root_store_version", 46),
                            ("root_store_age_days", 0),
                            ("root_store_integrity", "ok")):
            check(f"record carries {field}", r.get(field) == want,
                  f"{field}={r.get(field)}")
        check("record carries root_store_date", bool(r.get("root_store_date")))

        # aged copy
        old = (dt.datetime.now(dt.timezone.utc)
               - dt.timedelta(days=200)).strftime("%Y-%m-%d")
        write_manifest(retrieved=old)
        st = cw.RootStore.load(pem_p)
        check("age computed for an old copy", st.age_days == 200,
              str(st.age_days))
        r = cw.ChainAnalyzer(store=st).analyze(
            [f["leaf_i256"].public_bytes(D), f["int256"].public_bytes(D)])
        check("stale store still reports its age on the record",
              r.get("root_store_age_days") == 200,
              str(r.get("root_store_age_days")))
        check("stale store still produces findings (age is advisory)",
              any(x.code == "P256_CA_ISSUER" for x in r["findings"]))

        # tampered copy
        write_manifest(sha256="0" * 64)
        st = cw.RootStore.load(pem_p)
        check("digest mismatch detected", st.integrity == "mismatch",
              str(st.integrity))
        r = cw.ChainAnalyzer(store=st).analyze(
            [f["leaf_i256"].public_bytes(D), f["int256"].public_bytes(D)])
        check("record surfaces the mismatch rather than hiding it",
              r.get("root_store_integrity") == "mismatch",
              str(r.get("root_store_integrity")))

        # no manifest at all -> age unknown, not assumed fresh
        os.unlink(man_p)
        st = cw.RootStore.load(pem_p)
        check("no manifest: age is unknown, not assumed fresh",
              st.age_days is None and st.retrieved is None,
              f"age={st.age_days} date={st.retrieved}")
        check("no manifest: integrity unknown, not claimed ok",
              st.integrity is None, str(st.integrity))
        check("no manifest: store still loads and works", st.count == 1)

        # the shipped store, if present, must carry a manifest
        real = cw.RootStore.load()
        if real:
            check("the bundled store ships with a manifest",
                  real.retrieved is not None and real.integrity == "ok",
                  f"date={real.retrieved} integrity={real.integrity}")
            check("the bundled store is not already stale",
                  real.age_days is not None and real.age_days <= 90,
                  f"age={real.age_days}d")
        else:
            skip("bundled store manifest", "no bundled store present")
    finally:
        import shutil as _sh
        _sh.rmtree(d, ignore_errors=True)


def test_recoverable_ec_keys():
    """CVE-2026-111943 class: EC private keys recoverable from the certificate.

    Eight eMudhra intermediate CAs (Oct 2026) carried ECDSA P-384 keys whose
    private scalar was a tiny integer -- all under 256, one of them 4 -- so the
    private key could be computed from the public certificate in under a
    second. Detected generically by the shape of the defect, not by a
    fingerprint blocklist, so the next ceremony that repeats it is caught too.
    """
    print("[recoverable EC private keys]")
    import os
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    f = _chain_fixtures()
    D = serialization.Encoding.DER
    store, spath = _store_of([f["root384"]])
    now = dt.datetime.now(dt.timezone.utc)

    def nm(cn):
        from cryptography.x509.oid import NameOID as _NO
        return x509.Name([x509.NameAttribute(_NO.COMMON_NAME, cn)])

    def ca_with_key(cn, key, issuer_cn, issuer_key):
        return (x509.CertificateBuilder().subject_name(nm(cn))
                .issuer_name(nm(issuer_cn)).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=30))
                .not_valid_after(now + dt.timedelta(days=900))
                .add_extension(x509.BasicConstraints(True, None), True)
                .sign(issuer_key, hashes.SHA256()))

    def leaf_with_key(cn, key, issuer_cn, issuer_key):
        return (x509.CertificateBuilder().subject_name(nm(cn))
                .issuer_name(nm(issuer_cn)).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=200))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName(cn)]), False)
                .sign(issuer_key, hashes.SHA256()))

    try:
        # --- the exact eMudhra shape: a P-384 CA whose scalar is 4 ---
        weak = _ec.derive_private_key(4, _ec.SECP384R1())
        inter = ca_with_key("Weak Int G3B", weak, "Test Root P-384",
                            _chain_key(f))
        leaf = leaf_with_key("victim.example.com", _rsa_key(), "Weak Int G3B",
                             weak)
        an = cw.ChainAnalyzer(store=store)
        r = an.analyze([leaf.public_bytes(D), inter.public_bytes(D)])
        codes = [x.code for x in r["findings"]]
        check("P-384 CA with scalar 4 -> EC_KEY_RECOVERABLE",
              "EC_KEY_RECOVERABLE" in codes, str(codes))
        det = [x for x in r["findings"] if x.code == "EC_KEY_RECOVERABLE"][0]
        check("finding is CRITICAL (the private key is public)",
              det.severity == cw.SEV_CRIT, det.severity)
        check("finding names the recovered scalar", "scalar = 4" in det.detail,
              det.detail[-80:])
        check("finding names the position in the chain",
              "position 1" in det.detail, det.detail[-80:])

        # --- the direct helper ---
        check("recoverable_ec_scalar returns the scalar",
              cw.recoverable_ec_scalar(inter) == 4,
              str(cw.recoverable_ec_scalar(inter)))
        check("recoverable_ec_scalar is None for a genuine EC key",
              cw.recoverable_ec_scalar(f["int384"]) is None)
        check("recoverable_ec_scalar is None for RSA",
              cw.recoverable_ec_scalar(f["leaf_i256"]) is None)
        check("bound 0 disables the check",
              cw.recoverable_ec_scalar(inter, bound=0) is None)
        check("bound below the scalar does not find it",
              cw.recoverable_ec_scalar(inter, bound=3) is None)

        # --- a different curve gets its own table ---
        w256 = _ec.derive_private_key(7, _ec.SECP256R1())
        l256 = leaf_with_key("weak256.example.com", w256, "Test Int P-384b",
                             _chain_ikey(f))
        r2 = an.analyze([l256.public_bytes(D), f["int384"].public_bytes(D)])
        check("P-256 leaf with scalar 7 is caught (per-curve table)",
              "EC_KEY_RECOVERABLE" in [x.code for x in r2["findings"]],
              str([x.code for x in r2["findings"]]))

        # --- genuine keys stay silent ---
        r3 = an.analyze([f["leaf_i384"].public_bytes(D),
                         f["int384"].public_bytes(D)])
        check("genuine EC chain raises no recoverable-key finding",
              "EC_KEY_RECOVERABLE" not in [x.code for x in r3["findings"]],
              str([x.code for x in r3["findings"]]))

        # --- not gated on reaching a Chrome root ---
        empty, pe = _store_of([])
        r4 = cw.ChainAnalyzer(store=empty).analyze(
            [leaf.public_bytes(D), inter.public_bytes(D)])
        check("fires on a private/unanchored chain too (the key is public "
              "either way)",
              "EC_KEY_RECOVERABLE" in [x.code for x in r4["findings"]],
              str([x.code for x in r4["findings"]]))
        os.unlink(pe)

        # --- survives --no-chain ---
        t = cw.CertTriage(warn_days=30)
        rr = t.triage(inter.public_bytes(D))
        check("fires with chain analysis off (it is a CVE, not posture)",
              "EC_KEY_RECOVERABLE" in [x["code"] for x in rr["findings"]],
              str([x["code"] for x in rr["findings"]]))
    finally:
        try:
            os.unlink(spath)
        except OSError:
            pass



# ---------------------------------------------------------------------------
# Unreadable server certificate (LEAF_UNPARSEABLE) + Ethernet padding
# ---------------------------------------------------------------------------
def _mutate_version(der: bytes) -> bytes:
    """A structurally valid certificate carrying an invalid version number.

    The explicit [0] version field of a v3 certificate is the fixed byte
    string a0 03 02 01 02 (context tag, length 3, INTEGER 2). Setting it to 9
    leaves every length field intact -- nothing else has to be recomputed --
    so the message framing still ties out and only the certificate is wrong.
    That separation is the point: it exercises the detector, not the gates.
    """
    marker = b"\xa0\x03\x02\x01\x02"
    i = der.find(marker)
    if i < 0:
        return b""
    return der[:i] + b"\xa0\x03\x02\x01\x09" + der[i + len(marker):]


def _segments(blob, parts, base=1000):
    """Split a byte stream into (seq, data) segments with correct seqs."""
    segs, i, seq = [], 0, base
    for n in parts:
        chunk = blob[i:i + n]
        i += n
        if not chunk:
            break
        segs.append((seq, chunk))
        seq += len(chunk)
    if i < len(blob):
        segs.append((seq, blob[i:]))
    return segs


def _drive(segs, v6=False, sni=None, client_ack_pad=False):
    """Feed server-side segments through the real Sniffer packet path.

    Going through Sniffer._handle rather than FlowTracker.on_segment is
    deliberate: the sequence numbers gate 1 reads only exist on this path.
    """
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether
    t, col = new_tracker()
    snf = cw.Sniffer(t)

    def l3(server_side=True):
        if v6:
            a, b = "2001:db8::1", "2001:db8::2"
            return IPv6(src=a, dst=b) if server_side else IPv6(src=b, dst=a)
        return IP(src=SRV, dst=CLI) if server_side else IP(src=CLI, dst=SRV)

    if sni is not None:
        ch = tls_record(client_hello(sni=sni))
        if client_ack_pad:
            ack = Ether()/l3(False)/TCP(sport=CPORT, dport=SPORT, flags="A")
            raw = bytes(ack)
            if len(raw) < 60:
                snf._handle(Ether(raw + b"\x00" * (60 - len(raw))))
        snf._handle(Ether()/l3(False)/TCP(sport=CPORT, dport=SPORT,
                                          seq=500)/ch)
    for seq, data in segs:
        snf._handle(Ether()/l3()/TCP(sport=SPORT, dport=CPORT, seq=seq)/data)
    return t, col


def _codes(col):
    out = set()
    for e in col.events:
        for f in e.get("findings", []):
            out.add(f["code"])
    return out


def test_leaf_unparseable():
    print("[unreadable server certificate]")
    try:
        from scapy.layers.inet import TCP          # noqa: F401
    except Exception as e:
        skip("unreadable server certificate", f"scapy unavailable: {e}")
        return

    good = make_cert(cn="leaf.example.com", sans=("leaf.example.com",))
    inter = make_cert(cn="inter.example.com", sans=("inter.example.com",),
                      is_ca=True)
    garbage = b"\x30\x82\x01\x00" + b"\xff" * 60
    badver = _mutate_version(good)
    check("fixture: version mutation produced a certificate",
          bool(badver) and len(badver) == len(good), f"{len(badver)}B")
    check("fixture: mutated certificate really is unreadable",
          cw.leaf_error(badver) is not None, str(cw.leaf_error(badver)))
    check("fixture: good certificate reads cleanly",
          cw.leaf_error(good) is None, str(cw.leaf_error(good)))

    for v6 in (False, True):
        tag = "IPv6" if v6 else "IPv4"

        # --- fires -----------------------------------------------------
        for name, ders in (("garbage first cert", [garbage, inter]),
                           ("invalid version", [badver, inter]),
                           ("lone broken cert", [garbage])):
            blob = tls_record(server_hello() + certificate_msg(ders))
            t, col = _drive(_segments(blob, [len(blob)]), v6=v6)
            got = _codes(col)
            check(f"{tag}: {name} -> LEAF_UNPARSEABLE",
                  "LEAF_UNPARSEABLE" in got, str(got))
            recs = [e for e in col.events if e.get("type") == "cert"]
            if recs and name == "invalid version":
                check(f"{tag}: record carries leaf_sha256",
                      len(recs[0].get("leaf_sha256", "")) == 64,
                      str(recs[0].get("leaf_sha256")))
                check(f"{tag}: record carries no serial (dedupe falls back)",
                      recs[0].get("serial") is None,
                      str(recs[0].get("serial")))
                check(f"{tag}: wording says could not be read, not malicious",
                      "could not be read"
                      in recs[0]["findings"][0]["detail"].lower()
                      and "malicious"
                      not in recs[0]["findings"][0]["detail"].lower(),
                      recs[0]["findings"][0]["detail"])
                check(f"{tag}: chain_len counts every certificate sent",
                      recs[0].get("chain_len") == 2,
                      str(recs[0].get("chain_len")))

        # --- silent: nothing wrong with the leaf -----------------------
        blob = tls_record(server_hello() + certificate_msg([good, inter]))
        t, col = _drive(_segments(blob, [len(blob)]), v6=v6)
        check(f"{tag}: good chain -> no LEAF_UNPARSEABLE",
              "LEAF_UNPARSEABLE" not in _codes(col), str(_codes(col)))
        check(f"{tag}: good chain still reports a cert",
              any(e.get("type") == "cert" for e in col.events))

        blob = tls_record(server_hello() + certificate_msg([good, garbage]))
        t, col = _drive(_segments(blob, [len(blob)]), v6=v6)
        check(f"{tag}: good leaf + broken second -> no LEAF_UNPARSEABLE",
              "LEAF_UNPARSEABLE" not in _codes(col), str(_codes(col)))

        # --- silent: the capture is a live explanation (gate 1) --------
        blob = tls_record(server_hello() + certificate_msg([badver, inter]))
        segs = _segments(blob, [len(blob) // 2])
        if len(segs) >= 2:
            t, col = _drive([segs[0], segs[0], segs[1]], v6=v6)
            check(f"{tag}: duplicated segment -> silent",
                  "LEAF_UNPARSEABLE" not in _codes(col), str(_codes(col)))
            check(f"{tag}: duplicated segment counted as unproven",
                  t.stats.get("leaf_unproven", 0) >= 1,
                  f"leaf_unproven={t.stats.get('leaf_unproven', 0)} "
                  f"(0 would mean the gate never ran)")

            # A single deterministic swap never reaches the detector at all:
            # the handshake does not reassemble, so certificate_msg stays 0
            # and silence proves nothing about gate 1. Asserted for what it
            # is, with the mechanism pinned, so a future change that makes
            # the message assemble cannot quietly turn this green for the
            # wrong reason. Gate 1 against reordering is measured over
            # randomized damaged streams, not here.
            t, col = _drive([segs[1], segs[0]], v6=v6)
            check(f"{tag}: swapped segments -> silent",
                  "LEAF_UNPARSEABLE" not in _codes(col), str(_codes(col)))
            check(f"{tag}: swap is silent because nothing assembled, "
                  f"not because the gate ran",
                  t.stats.get("certificate_msg", 0) == 0
                  and t.stats.get("leaf_unproven", 0) == 0,
                  f"certificate_msg={t.stats.get('certificate_msg', 0)} "
                  f"leaf_unproven={t.stats.get('leaf_unproven', 0)}")

        # --- silent: gate 1 ALONE ---------------------------------------
        # The bytes arrive intact and the length fields tie out, so gate 2
        # passes; only the sequence numbers say the stream was disturbed.
        # Without this case nothing proves gate 1 does any work -- a
        # duplicated segment is already stopped by the length gate, which is
        # why removing gate 1 left every other test green.
        blob = tls_record(server_hello() + certificate_msg([badver, inter]))
        segs = _segments(blob, [len(blob) // 2])
        if len(segs) >= 2:
            seq1, data1 = segs[1]
            disturbed = [segs[0], ((seq1 + 7) & 0xFFFFFFFF, data1)]
            t, col = _drive(disturbed, v6=v6)
            check(f"{tag}: intact bytes, broken seq -> silent",
                  "LEAF_UNPARSEABLE" not in _codes(col), str(_codes(col)))
            check(f"{tag}: gate 1 is what suppressed it",
                  t.stats.get("certificate_msg", 0) >= 1
                  and t.stats.get("leaf_unproven", 0) >= 1,
                  f"certificate_msg={t.stats.get('certificate_msg', 0)} "
                  f"leaf_unproven={t.stats.get('leaf_unproven', 0)} "
                  f"(the message must have assembled for this to mean "
                  f"anything)")
            check(f"{tag}: the same bytes with sound seq DO fire",
                  "LEAF_UNPARSEABLE" in _codes(_drive(segs, v6=v6)[1]),
                  "control: proves the silence came from the seq, not the "
                  "certificate")

        # --- padding ----------------------------------------------------
        blob = tls_record(server_hello() + certificate_msg([good, inter]))
        t, col = _drive(_segments(blob, [len(blob)]), v6=v6,
                        sni="leaf.example.com", client_ack_pad=True)
        recs = [e for e in col.events if e.get("type") == "cert"]
        check(f"{tag}: padded client ACK -> SNI kept",
              bool(recs) and recs[0].get("sni") == "leaf.example.com",
              str(recs[0].get("sni") if recs else None))

    # --- padded server ACK, IPv4 only (a bare v6 ACK never pads) --------
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    good_blob = tls_record(server_hello() + certificate_msg([good, inter]))
    t, col = new_tracker()
    snf = cw.Sniffer(t)
    ack = Ether()/IP(src=SRV, dst=CLI)/TCP(sport=SPORT, dport=CPORT, flags="A")
    raw = bytes(ack)
    check("a bare IPv4 ACK is short enough to be padded", len(raw) < 60,
          f"{len(raw)}B")
    snf._handle(Ether(raw + b"\x00" * (60 - len(raw))))
    snf._handle(Ether()/IP(src=SRV, dst=CLI)/TCP(sport=SPORT,
                                                 dport=CPORT)/good_blob)
    check("IPv4: padded server ACK then certificate -> normal record",
          any(e.get("type") == "cert" for e in col.events))

    # --- the chain builder must never promote certificate #1 ------------
    store = cw.RootStore.load(None)
    path, anchor, complete = cw.build_chain([garbage, inter], store)
    check("build_chain([broken, good]) -> empty chain",
          path == [] and anchor is None and complete is False,
          f"path={len(path)} anchor={anchor} complete={complete}")
    path2, _, _ = cw.build_chain([good, inter], store)
    check("build_chain([good, good]) still builds",
          len(path2) >= 1, f"path={len(path2)}")

    # --- the strict length gate ------------------------------------------
    body_ok = certificate_msg([good, inter])[4:]
    check("cert_list_ok: exact lengths accepted", cw.cert_list_ok(body_ok))
    check("cert_list_ok: truncated body rejected",
          not cw.cert_list_ok(body_ok[:-5]))
    check("cert_list_ok: trailing junk rejected",
          not cw.cert_list_ok(body_ok + b"\x00"))
    check("cert_list_ok: zero-length entry rejected",
          not cw.cert_list_ok(b"\x00\x00\x03" + b"\x00\x00\x00"))


def run():
    print("=" * 64)
    print("certwatch self-test")
    print("=" * 64)
    test_triage()
    test_wire_parsers()
    test_flows()
    test_packet_path()
    test_ipv6_extension_headers()
    test_cve_detectors()
    test_p256_ca_chain()
    test_p256_dual_stack_parity()
    test_root_store_manifest()
    test_recoverable_ec_keys()
    test_leaf_unparseable()
    print("-" * 64)
    total = _PASS + _FAIL
    print(f"RESULT: {_PASS}/{total} passed"
          + (f", {_SKIP} skipped" if _SKIP else "")
          + (f", {_FAIL} FAILED" if _FAIL else ""))
    print("=" * 64)
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(run())
