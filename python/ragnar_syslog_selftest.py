#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
ragnar_syslog self-test.

Exercises encoding, framing, filtering and transports. UDP/TCP are tested
against real loopback listeners rather than mocks, so framing bugs surface
here instead of at the collector.
"""
from __future__ import annotations

import datetime as dt
import io
import json
import re
import socket
import sys
import threading
import time

import ragnar_syslog as rs

_PASS = 0
_FAIL = 0


def check(name, cond, extra=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ok   {name}")
    else:
        _FAIL += 1
        print(f"  FAIL {name}   {extra}")


def args(**kw):
    base = dict(format="cef", transport="stdout", host="127.0.0.1", port=514,
                unix_path="/dev/log", syslog="5424", tcp_framing="lf",
                facility="local0", min_status="INFO", module="ragnar",
                fanout=False, hostname="testhost", procid=None, max_len=8192,
                selftest=False)
    base.update(kw)
    return rs.parse_args([]).__class__(**base) if False else _NS(**base)


class _NS:
    def __init__(self, **kw):
        self.__dict__.update(kw)


CERT_REC = {
    "ts": "2026-07-15T10:00:00.500000+00:00",
    "module": "certwatch",
    "type": "cert",
    "status": "CRITICAL",
    "server": "203.0.113.2:8443",
    "server_ip": "203.0.113.2",
    "server_port": 8443,
    "subject": "idrac.example.com",
    "issuer": "Ragnar Test CA",
    "serial": "abc123",
    "not_after": "2026-05-30T17:46:06+00:00",
    "days_left": -40,
    "key": "RSA-2048",
    "sig_hash": "sha256",
    "tls_version": "TLS1.2",
    "sni": "idrac.example.com",
    "findings": [
        {"code": "EXPIRED", "severity": "CRITICAL", "detail": "expired 40d ago"},
        {"code": "LONG_VALIDITY", "severity": "INFO", "detail": "760d window"},
    ],
}


# ---------------------------------------------------------------------------
def test_escaping():
    print("[CEF escaping]")
    check("header escapes pipe",
          rs.cef_escape_header("a|b") == "a\\|b",
          rs.cef_escape_header("a|b"))
    check("header escapes backslash",
          rs.cef_escape_header("a\\b") == "a\\\\b")
    check("header does NOT escape '='",
          rs.cef_escape_header("a=b") == "a=b")
    check("ext escapes '='",
          rs.cef_escape_ext("a=b") == "a\\=b", rs.cef_escape_ext("a=b"))
    check("ext escapes backslash",
          rs.cef_escape_ext("a\\b") == "a\\\\b")
    check("ext does NOT escape pipe",
          rs.cef_escape_ext("a|b") == "a|b")
    check("ext folds newline to \\n",
          rs.cef_escape_ext("a\nb") == "a\\nb")
    check("ext folds CRLF to single \\n",
          rs.cef_escape_ext("a\r\nb") == "a\\nb", rs.cef_escape_ext("a\r\nb"))
    # ordering trap: escaping '=' before '\' would double-escape the backslash
    check("backslash+equals ordering correct",
          rs.cef_escape_ext("a\\=b") == "a\\\\\\=b",
          rs.cef_escape_ext("a\\=b"))
    check("safe_key strips non-alnum",
          rs._safe_key("foo-bar.baz") == "foobarbaz")
    check("safe_key prefixes leading digit",
          rs._safe_key("1abc").startswith("x"))


def test_cef():
    print("[CEF records]")
    line = rs.to_cef(CERT_REC, "ragnar")
    check("CEF prefix + 7 header fields",
          line.startswith("CEF:0|Ragnar|certwatch|1.0|EXPIRED|"),
          line[:60])
    check("signature = worst finding, not first",
          "|EXPIRED|" in line and "|LONG_VALIDITY|" not in line)
    check("CEF severity 9 for CRITICAL", "|9|" in line, line[:80])
    check("dst/dpt mapped", "dst=203.0.113.2" in line and "dpt=8443" in line)
    check("days_left -> cn1 numeric", "cn1=-40" in line, line)
    check("findings joined in cs1",
          "cs1=EXPIRED,LONG_VALIDITY" in line and "cs1Label=Findings" in line)
    check("subject/issuer/SNI mapped",
          "cs2=idrac.example.com" in line and "cs3=Ragnar Test CA" in line
          and "cs4=idrac.example.com" in line)
    check("serial -> externalId", "externalId=abc123" in line)
    check("rt is epoch ms",
          re.search(r"rt=(\d{13})\b", line) is not None,
          line)
    check("outcome carries status", "outcome=CRITICAL" in line)

    # a value containing '=' must be escaped so field boundaries survive
    rec = dict(CERT_REC, subject="CN=weird,O=Corp")
    line2 = rs.to_cef(rec, "ragnar")
    check("subject with '=' escaped in extension",
          "cs2=CN\\=weird,O\\=Corp" in line2, line2[line2.find("cs2"):][:40])

    # a module name containing '|' must not break the header
    rec3 = dict(CERT_REC, module="ev|il")
    line3 = rs.to_cef(rec3, "ragnar")
    check("module with '|' escaped in header",
          line3.startswith("CEF:0|Ragnar|ev\\|il|"), line3[:40])

    inv = {"ts": CERT_REC["ts"], "module": "certwatch", "type": "inventory",
           "status": "INFO", "server_ip": "203.0.113.4", "server_port": 443,
           "sni": "secure.example.com",
           "note": "cert not observable (TLS 1.3 Certificate is encrypted)"}
    li = rs.to_cef(inv, "ragnar")
    check("inventory record: type as signature, note as msg",
          "|inventory|" in li and "msg=cert not observable" in li, li[:90])


def test_generic_module():
    print("[generic module mapping]")
    rec = {"ts": CERT_REC["ts"], "module": "arp_guard", "type": "alert",
           "status": "WARN", "src_ip": "10.0.0.5", "src_mac": "aa:bb:cc:dd:ee:ff",
           "iface": "eth0", "vlan": 12,
           "findings": [{"code": "ARP_SPOOF", "severity": "WARN",
                         "detail": "mac moved"}]}
    line = rs.to_cef(rec, "ragnar")
    check("unknown module -> product name", "|arp_guard|" in line)
    check("generic src/smac mapped",
          "src=10.0.0.5" in line and "smac=aa:bb:cc:dd:ee:ff" in line, line)
    check("generic iface -> deviceInboundInterface",
          "deviceInboundInterface=eth0" in line)
    check("generic scalar passthrough (vlan)", "vlan=12" in line)
    check("generic findings still -> cs1", "cs1=ARP_SPOOF" in line)


def test_leef_json_text():
    print("[LEEF / JSON / text]")
    l = rs.to_leef(CERT_REC, "ragnar")
    check("LEEF 2.0 header + tab delimiter decl",
          l.startswith("LEEF:2.0|Ragnar|certwatch|1.0|EXPIRED|x09|"), l[:60])
    check("LEEF body tab-separated", "\t" in l.split("|", 6)[-1])
    check("LEEF sev present", "sev=9" in l)

    j = rs.to_json(CERT_REC, "ragnar")
    check("JSON round-trips", json.loads(j)["subject"] == "idrac.example.com")

    t = rs.to_text(CERT_REC, "ragnar")
    check("text is one line, has module+code",
          "\n" not in t and "certwatch" in t and "EXPIRED" in t, t)


def test_syslog_framing():
    print("[syslog framing]")
    ts = dt.datetime(2026, 7, 5, 9, 8, 7, 123456, tzinfo=dt.timezone.utc)
    m = rs.syslog_5424(134, ts, "pi", "certwatch", None, "EXPIRED", "BODY")
    check("5424 shape",
          m == "<134>1 2026-07-05T09:08:07.123Z pi certwatch - EXPIRED - BODY",
          m)
    check("5424 nil procid rendered as '-'", " - EXPIRED - " in m)
    # RFC 5424 MSGID allows printable ASCII; underscores must survive so the
    # msgid agrees with the CEF signature (regression: NAME_MISMATCH).
    mu = rs.syslog_5424(134, ts, "pi", "certwatch", None, "NAME_MISMATCH", "B")
    check("5424 MSGID keeps underscore", " NAME_MISMATCH " in mu, mu)
    ms = rs.syslog_5424(134, ts, "pi", "certwatch", None, "has space", "B")
    check("5424 MSGID strips spaces", " hasspace " in ms, ms)

    m2 = rs.syslog_3164(134, ts, "pi", "certwatch", 42, "BODY")
    check("3164 day is SPACE-padded (Jul  5)",
          m2.startswith("<134>Jul  5 09:08:07 pi certwatch[42]: BODY"), m2)

    ts2 = ts.replace(day=15)
    m3 = rs.syslog_3164(134, ts2, "pi", "certwatch", None, "BODY")
    check("3164 two-digit day not double-spaced",
          m3.startswith("<134>Jul 15 09:08:07"), m3)

    # PRI = facility*8 + severity ; local0=16, CRITICAL->crit(2) => 130
    f = rs.Forwarder(args(min_status="OK"))
    out = f.render(CERT_REC)[0]
    check("PRI computed local0+crit = 130", out.startswith("<130>1 "), out[:20])
    ok = f.render(dict(CERT_REC, status="OK", findings=[]))[0]
    check("PRI for OK = local0+debug = 135", ok.startswith("<135>1 "), ok[:20])

    fn = rs.Forwarder(args(syslog="none", min_status="OK"))
    check("--syslog none emits bare payload",
          fn.render(CERT_REC)[0].startswith("CEF:0|"))


def test_filter_and_fanout():
    print("[filter / fanout]")
    f = rs.Forwarder(args(min_status="WARN"))
    check("OK record filtered at min-status WARN",
          f.render(dict(CERT_REC, status="OK", findings=[])) == [])
    check("CRITICAL record passes min-status WARN",
          len(f.render(CERT_REC)) == 1)
    check("filter counter incremented", f.stats["filtered"] == 1)

    f2 = rs.Forwarder(args(min_status="OK"))
    check("INFO record passes min-status OK",
          len(f2.render(dict(CERT_REC, status="INFO", findings=[]))) == 1)

    ff = rs.Forwarder(args(fanout=True, min_status="OK"))
    out = ff.render(CERT_REC)
    check("fanout: one event per finding", len(out) == 2, str(len(out)))
    check("fanout: each event has its own signature",
          any("|EXPIRED|" in o for o in out)
          and any("|LONG_VALIDITY|" in o for o in out))
    check("fanout: per-finding severity drives PRI",
          any(o.startswith("<130>") for o in out)      # CRITICAL -> crit
          and any(o.startswith("<134>") for o in out))  # INFO -> info
    check("fanout: cs1 is the single finding",
          all(re.search(r"cs1=[A-Z_]+ ", o + " ") for o in out))

    tr = rs.Forwarder(args(min_status="OK", max_len=120))
    o = tr.render(CERT_REC)[0]
    check("max-len truncation applied",
          o.endswith("...TRUNCATED") and tr.stats["truncated"] == 1, o[-20:])


def test_stream():
    print("[stream handling]")
    lines = io.StringIO(
        json.dumps(CERT_REC) + "\n"
        + "\n"                       # blank line
        + "{not json at all}\n"      # malformed
        + '"a bare string"\n'        # valid JSON, not an object
        + json.dumps(dict(CERT_REC, status="OK", findings=[])) + "\n")
    got = []

    class Cap:
        def send(self, m): got.append(m)
        def close(self): pass

    f = rs.Forwarder(args(min_status="WARN"))
    f.run(lines, Cap())
    check("malformed JSON skipped, stream continues",
          f.stats["malformed"] == 2, str(dict(f.stats)))
    check("only the CRITICAL record forwarded", len(got) == 1, str(len(got)))
    check("blank lines ignored", f.stats["sent"] == 1)


def test_udp_transport():
    print("[UDP transport (real socket)]")
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.settimeout(3)
    sink = rs.UdpSink("127.0.0.1", port)
    f = rs.Forwarder(args(min_status="OK"))
    for m in f.render(CERT_REC):
        sink.send(m)
    data, _ = srv.recvfrom(65535)
    got = data.decode()
    check("UDP datagram received", got.startswith("<130>1 "), got[:30])
    check("UDP payload carries CEF", "CEF:0|Ragnar|certwatch|" in got)
    sink.close(); srv.close()


def _tcp_server(framing, out, ready):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    ready.append(srv.getsockname()[1])
    srv.settimeout(5)
    conn, _ = srv.accept()
    conn.settimeout(5)
    buf = b""
    while len(buf) < 40:
        try:
            b = conn.recv(65535)
        except socket.timeout:
            break
        if not b:
            break
        buf += b
    out.append(buf)
    conn.close(); srv.close()


def test_tcp_transport():
    print("[TCP transport (real socket)]")
    for framing, verify, label in (
            ("lf", lambda b: b.endswith(b"\n"), "LF-delimited"),
            ("octet", lambda b: re.match(rb"^\d+ <130>1 ", b) is not None,
             "RFC 6587 octet-counted")):
        out, ready = [], []
        t = threading.Thread(target=_tcp_server, args=(framing, out, ready))
        t.start()
        while not ready:
            time.sleep(0.01)
        sink = rs.TcpSink("127.0.0.1", ready[0], framing)
        f = rs.Forwarder(args(min_status="OK"))
        for m in f.render(CERT_REC):
            sink.send(m)
        sink.close()
        t.join(timeout=5)
        got = out[0] if out else b""
        check(f"TCP {label} framing", verify(got), got[:40])
        if framing == "octet":
            n = int(got.split(b" ", 1)[0])
            check("octet count matches payload length",
                  len(got.split(b" ", 1)[1]) == n,
                  f"declared {n} got {len(got.split(b' ', 1)[1])}")

    # collector down: must queue, not crash, not block
    sink = rs.TcpSink("127.0.0.1", 1, "lf", queue_max=3)
    for i in range(10):
        sink.send(f"msg{i}")
    check("TCP with dead collector: no crash, queue bounded",
          len(sink.q) == 3 and sink.dropped == 7,
          f"q={len(sink.q)} dropped={sink.dropped}")
    check("TCP backoff scheduled, not hot-looping", sink.next_try > time.time())


def test_end_to_end():
    """Real subprocess + real UDP listener.

    Deliberately a subprocess: main() reads sys.stdin, so calling it in-process
    blocks forever whenever stdin isn't at EOF (e.g. under a test runner or a
    CI harness). Feeding a child process real bytes exercises the actual CLI.
    """
    print("[end-to-end pipe]")
    import os
    import subprocess

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.settimeout(5)

    payload = (json.dumps(CERT_REC) + "\n"
               + json.dumps(dict(CERT_REC, status="OK", findings=[])) + "\n")
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        p = subprocess.run(
            [sys.executable, os.path.join(here, "ragnar_syslog.py"),
             "--transport", "udp", "--host", "127.0.0.1", "--port", str(port),
             "--format", "cef", "--min-status", "WARN", "--hostname", "pi"],
            input=payload, text=True, capture_output=True, timeout=20,
            cwd=here)
        check("CLI subprocess exits 0", p.returncode == 0,
              p.stderr[-200:])
        data, _ = srv.recvfrom(65535)
        got = data.decode()
        check("e2e: CEF over UDP received from real CLI",
              got.startswith("<130>1 ") and "CEF:0|Ragnar|certwatch|" in got,
              got[:60])
        check("e2e: OK record filtered out by --min-status WARN",
              "sent': 1" in p.stderr or "'sent': 1" in p.stderr,
              p.stderr[-120:])
    except subprocess.TimeoutExpired:
        check("CLI subprocess exits 0", False, "timed out")
    finally:
        srv.close()


def run():
    print("=" * 64)
    print("ragnar_syslog self-test")
    print("=" * 64)
    test_escaping()
    test_cef()
    test_generic_module()
    test_leef_json_text()
    test_syslog_framing()
    test_filter_and_fanout()
    test_stream()
    test_udp_transport()
    test_tcp_transport()
    test_end_to_end()
    print("-" * 64)
    total = _PASS + _FAIL
    print(f"RESULT: {_PASS}/{total} passed"
          + (f", {_FAIL} FAILED" if _FAIL else ""))
    print("=" * 64)
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    pass
    sys.exit(run())
