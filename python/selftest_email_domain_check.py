#!/usr/bin/env python3
"""Self-test for email_domain_check: a fixture DNS server (UDP + TCP) on loopback, the
production CLI run against it. Runs over ::1 too when the host has IPv6."""
import base64
import ipaddress
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
MOD = os.path.join(HERE, "email_domain_check.py")
sys.path.insert(0, HERE)
import email_domain_check as M  # noqa: E402


# ---------------------------------------------------------------- key fixtures
def der(tag, body):
    n = len(body)
    if n < 128:
        hdr = bytes([n])
    else:
        lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        hdr = bytes([0x80 | len(lb)]) + lb
    return bytes([tag]) + hdr + body


def der_int(v):
    return der(0x02, v.to_bytes((v.bit_length() + 8) // 8, "big"))


def pkcs1(bits):
    return der(0x30, der_int((1 << (bits - 1)) | 1) + der_int(65537))


def spki(bits):
    alg = der(0x30, der(0x06, M.RSA_OID) + b"\x05\x00")
    return der(0x30, alg + der(0x03, b"\x00" + pkcs1(bits)))


def b64(b):
    return base64.b64encode(b).decode()


K2048 = "v=DKIM1; k=rsa; p=" + b64(spki(2048))

# ---------------------------------------------------------------- zone
# name -> {"TXT": [...], "A": [...], "AAAA": [...], "MX": [(pref, host)]} | {"CNAME": target, "partial": bool}
#         | {"SERVFAIL": True} | flags TC / spoof
GOOD_DMARC = "v=DMARC1; p=reject; rua=mailto:dmarc@%s"
Z = {}
TARGETS = []
POLICIES = {}          # policy host -> (status, extra_headers, body) or callable(family) -> same
CERT_HOSTS = set()
WRONG_CERT_HOSTS = {"mta-sts.stsbadcert.test"}
HAS_V6 = False


def add(name, *txt, **kw):
    e = Z.setdefault(name, {})
    if txt:
        e.setdefault("TXT", []).extend(txt)
    e.update(kw)


def dom(name, spf=None, dmarc=None, dkim=None):
    TARGETS.append(name)
    if spf:
        add(name, *([spf] if isinstance(spf, str) else spf))
    if dmarc:
        add("_dmarc." + name, *([dmarc] if isinstance(dmarc, str) else dmarc))
    for sel, rec in (dkim or {}).items():
        add("%s._domainkey.%s" % (sel, name), rec)
    if name not in Z:
        add(name, "unrelated=1")


D = lambda n: GOOD_DMARC % n  # noqa: E731
dom("good.test", "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.good.test -all", D("good.test"), {"selector1": K2048})
add("_spf.good.test", "v=spf1 a mx -all")
dom("nospf.test", None, D("nospf.test"), {"s1": K2048})
dom("multi.test", ["v=spf1 -all", "v=spf1 a -all"], D("multi.test"), {"s1": K2048})
dom("syntax.test", "v=spf1 ip4:300.1.1.1 ip6:2001:db8::/129 foo:bar a/33 -all", D("syntax.test"), {"s1": K2048})
dom("plusall.test", "v=spf1 +all", "v=DMARC1; p=none; rua=mailto:d@plusall.test", {"s1": K2048})
dom("neutral.test", "v=spf1 ip4:192.0.2.1", D("neutral.test"), {"s1": K2048})
dom("qall.test", "v=spf1 ip4:192.0.2.1 ?all", D("qall.test"), {"s1": K2048})
dom("soft.test", "v=spf1 ~all", D("soft.test"), {"s1": K2048})
dom("ptr.test", "v=spf1 ptr -all", D("ptr.test"), {"s1": K2048})
dom("voidinc.test", "v=spf1 include:nothere.test -all", D("voidinc.test"), {"s1": K2048})
dom("loop.test", "v=spf1 include:loop2.test -all", D("loop.test"), {"s1": K2048})
add("loop2.test", "v=spf1 include:loop.test -all")
FIVE = "v=spf1 a mx a:x.test mx:x.test exists:x.test -all"
dom("limit.test", "v=spf1 include:l1.limit.test include:l2.limit.test -all", D("limit.test"), {"s1": K2048})
add("l1.limit.test", FIVE)
add("l2.limit.test", FIVE)
dom("limit10.test", "v=spf1 include:l1.limit.test a mx a:y.test mx:y.test -all", D("limit10.test"), {"s1": K2048})
dom("incplus.test", "v=spf1 include:open.test -all", D("incplus.test"), {"s1": K2048})
add("open.test", "v=spf1 +all")
dom("incminus.test", "v=spf1 -include:open.test -all", D("incminus.test"), {"s1": K2048})
dom("redir.test", "v=spf1 redirect=_r.redir.test", D("redir.test"), {"s1": K2048})
add("_r.redir.test", "v=spf1 ip4:192.0.2.1 -all")
dom("redirall.test", "v=spf1 -all redirect=nowhere.test", D("redirall.test"), {"s1": K2048})
dom("dual.test", "v=spf1 a//64 mx/24//48 ip6:::ffff:192.0.2.1 ip6:2001:db8::1 ip4:198.51.100.0/24 -all", D("dual.test"), {"s1": K2048})
dom("twoall.test", "v=spf1 ip4:192.0.2.1 -all +all", D("twoall.test"), {"s1": K2048})
dom("macro.test", "v=spf1 include:%{ir}.%{v}._spf.macro.test exists:%{i}._x.macro.test -all", D("macro.test"), {"s1": K2048})
dom("split.test", ["v=spf1 ip4:192.0.2.0/24 ", ], D("split.test"), {"s1": K2048})
Z["split.test"]["TXT"] = [["v=spf1 ip4:192.0.2.0/24 ", "ip6:2001:db8::/32 -all"]]
# DMARC
dom("nodmarc.test", "v=spf1 -all", None, {"s1": K2048})
dom("dmarcmulti.test", "v=spf1 -all", [D("dmarcmulti.test"), "v=DMARC1; p=none"], {"s1": K2048})
dom("dmarcbad.test", "v=spf1 -all", "p=reject; v=DMARC1", {"s1": K2048})
dom("dmarcpct.test", "v=spf1 -all", "v=DMARC1; p=quarantine; pct=50; rua=mailto:d@dmarcpct.test", {"s1": K2048})
dom("dmarcsp.test", "v=spf1 -all", "v=DMARC1; p=reject; sp=none; rua=mailto:d@dmarcsp.test", {"s1": K2048})
dom("dmarcnorua.test", "v=spf1 -all", "v=DMARC1; p=reject", {"s1": K2048})
dom("extrua.test", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:x@vendor.test", {"s1": K2048})
dom("extok.test", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:x@vendor2.test,mailto:y@extok.test!10m", {"s1": K2048})
add("extok.test._report._dmarc.vendor2.test", "v=DMARC1")
dom("extruf.test", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@extruf.test; ruf=mailto:f@vendor.test", {"s1": K2048})
dom("sameorg.test", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@reports.sameorg.test", {"s1": K2048})
dom("inherit.test", "v=spf1 -all", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@inherit.test", {"s1": K2048})
dom("sub.inherit.test", "v=spf1 -all", None, {"s1": K2048})
dom("a.b.inherit.test", "v=spf1 -all", None, {"s1": K2048})
dom("spnone.test", "v=spf1 -all", "v=DMARC1; p=reject; sp=none; rua=mailto:d@spnone.test", {"s1": K2048})
dom("sub.spnone.test", "v=spf1 -all", None, {"s1": K2048})
dom("badp.test", "v=spf1 -all", "v=DMARC1; p=block; rua=mailto:a@badp.test", {"s1": K2048})
dom("nop.test", "v=spf1 -all", "v=DMARC1; adkim=s", {"s1": K2048})
dom("ws.test", "v=spf1 -all", "v = DMARC1 ;p=reject;rua=mailto:d@ws.test", {"s1": K2048})
# DKIM
dom("weak1024.test", "v=spf1 -all", D("weak1024.test"), {"s1": "v=DKIM1; k=rsa; p=" + b64(spki(1024))})
dom("tiny.test", "v=spf1 -all", D("tiny.test"), {"s1": "v=DKIM1; p=" + b64(spki(512))})
dom("revoked.test", "v=spf1 -all", D("revoked.test"), {"s1": "v=DKIM1; k=rsa; p="})
dom("testing.test", "v=spf1 -all", D("testing.test"), {"s1": "v=DKIM1; t=y:s; p=" + b64(spki(2048))})
dom("sha1.test", "v=spf1 -all", D("sha1.test"), {"s1": "v=DKIM1; h=sha1; p=" + b64(spki(2048))})
dom("sha256.test", "v=spf1 -all", D("sha256.test"), {"s1": "v=DKIM1; h=sha1:sha256; p=" + b64(spki(2048))})
dom("garbage.test", "v=spf1 -all", D("garbage.test"), {"s1": "v=DKIM1; p=!!!notbase64"})
dom("notrsa.test", "v=spf1 -all", D("notrsa.test"), {"s1": "v=DKIM1; p=" + b64(der(0x30, der(0x02, b"\x01")))})
dom("ed.test", "v=spf1 -all", D("ed.test"), {"s1": "v=DKIM1; k=ed25519; p=" + b64(bytes(32))})
dom("edbad.test", "v=spf1 -all", D("edbad.test"), {"s1": "v=DKIM1; k=ed25519; p=" + b64(bytes(31))})
dom("pk1.test", "v=spf1 -all", D("pk1.test"), {"s1": "v=DKIM1; p=" + b64(pkcs1(2048))})
dom("nokey.test", "v=spf1 -all", D("nokey.test"), {"s1": "v=DKIM1; k=rsa"})
dom("nodkim.test", "v=spf1 -all", D("nodkim.test"))
dom("custom.test", "v=spf1 -all", D("custom.test"), {"zzz2026": K2048})
dom("cname.test", "v=spf1 -all", D("cname.test"))
add("selector1._domainkey.cname.test", CNAME="selector1-cname-test._domainkey.provider.test")
add("selector1-cname-test._domainkey.provider.test", K2048)
dom("cnamep.test", "v=spf1 -all", D("cnamep.test"))
add("selector1._domainkey.cnamep.test", CNAME="sel1._domainkey.provider2.test", partial=True)
add("sel1._domainkey.provider2.test", "v=DKIM1; p=" + b64(spki(1024)))
# transport
dom("broken.test", "v=spf1 -all", D("broken.test"), {"s1": K2048})
Z["broken.test"] = {"SERVFAIL": True}
dom("dbroken.test", "v=spf1 -all", None, {"s1": K2048})
add("_dmarc.dbroken.test", SERVFAIL=True)
dom("big.test", "v=spf1 ip4:192.0.2.1 -all", D("big.test"), {"s1": K2048})
Z["big.test"]["TC"] = True
dom("spoof.test", "v=spf1 ip4:192.0.2.1 -all", D("spoof.test"), {"s1": K2048})
Z["spoof.test"]["spoof"] = True
dom("xn--bcher-kva.test", "v=spf1 -all", D("xn--bcher-kva.test"), {"s1": K2048})


# MTA-STS / TLS-RPT
def POL(mode, mx, ma=604800, nl="\r\n"):
    return "version: STSv1" + nl + "mode: " + mode + nl + "".join("mx: %s%s" % (m, nl) for m in mx) + "max_age: %s" % ma + nl


def sts(name, policy=None, mx=None, record="v=STSv1; id=20261214T000000;", tlsrpt="TLSRPT",
        a=("127.0.0.1",), aaaa=(), behave=None, cname=None):
    if name not in TARGETS:
        dom(name, "v=spf1 -all", D(name), {"s1": K2048})
    if mx is not None:
        add(name, MX=mx)
    if record:
        add("_mta-sts." + name, *(record if isinstance(record, list) else [record]))
    host = "mta-sts." + name
    if cname:
        add(host, CNAME=cname)
        tgt = cname
    else:
        tgt = host
    if a:
        add(tgt, A=list(a))
    if aaaa:
        add(tgt, AAAA=list(aaaa))
    POLICIES[host] = behave or (200, {}, policy)
    CERT_HOSTS.add(host)
    if tlsrpt:
        add("_smtp._tls." + name, *(tlsrpt if isinstance(tlsrpt, list) else
                                    ["v=TLSRPTv1; rua=mailto:tls@%s" % name if tlsrpt == "TLSRPT" else tlsrpt]))


sts("good.test", POL("enforce", ["mail.good.test"]), mx=[(10, "mail.good.test")])
add("mail.good.test", A=["192.0.2.25"], AAAA=["2001:db8::25"])
# dangling MX
for n in ("dangling.test", "noaddr.test", "mxpartial.test", "mxservfail.test", "mxliteral.test", "mx6.test", "mxcname.test"):
    dom(n, "v=spf1 -all", D(n), {"s1": K2048})
add("dangling.test", MX=[(10, "mail.gone-provider.test")])
add("noaddr.test", MX=[(10, "mx.noaddr.test")])
add("mx.noaddr.test", "unrelated=1")
add("mxpartial.test", MX=[(10, "mx1.mxpartial.test"), (20, "mx2.expired-vanity.test")])
add("mx1.mxpartial.test", A=["192.0.2.26"])
add("mxservfail.test", MX=[(10, "mx.broken-dns.test")])
add("mx.broken-dns.test", SERVFAIL=True)
add("mxliteral.test", MX=[(10, "192.0.2.1")])
add("mx6.test", MX=[(10, "mx.mx6.test")])
add("mx.mx6.test", AAAA=["2001:db8::26"])
add("mxcname.test", MX=[(10, "mx.mxcname.test")])
add("mx.mxcname.test", CNAME="inbound.provider.test")
add("inbound.provider.test", A=["192.0.2.27"])
dom("plain.test", "v=spf1 -all", D("plain.test"), {"s1": K2048})
dom("nullmx.test", "v=spf1 -all", D("nullmx.test"), {"s1": K2048})
add("nullmx.test", MX=[(0, "")])
sts("stsmulti.test", POL("enforce", ["mx.stsmulti.test"]), record=["v=STSv1; id=1;", "v=STSv1; id=2;"])
sts("stsbadid.test", POL("enforce", ["mx.stsbadid.test"]), record="v=STSv1; id=bad-id!;")
sts("stsmisplaced.test", POL("enforce", ["mx.stsmisplaced.test"]), record="id=1; v=STSv1;", tlsrpt=None)
sts("stsnohost.test", a=())
sts("sts404.test", behave=(404, {}, "nope"))
sts("stsredir.test", behave=(301, {"Location": "https://elsewhere.test/policy"}, ""))
sts("stsbadcert.test", POL("enforce", ["mx.stsbadcert.test"]))
sts("stsmalformed.test", "version: STSv2\nmode: block\nmax_age: abc\nmx: mx.stsmalformed.test\n")
sts("stsnomx.test", POL("enforce", []))
sts("ststesting.test", POL("testing", ["mail.ststesting.test"]), mx=[(10, "mail.ststesting.test")])
sts("stsmodenone.test", POL("none", []))
sts("stsuncovered.test", POL("enforce", ["*.other.test"]), mx=[(10, "mail.stsuncovered.test"), (20, "mx2.other.test")])
sts("stsdeep.test", POL("enforce", ["*.other.test"]), mx=[(10, "a.b.other.test")])
sts("ststestuncovered.test", POL("testing", ["*.other.test"]), mx=[(10, "mail.ststestuncovered.test")])
sts("stsshort.test", POL("enforce", ["stsshort.test"], ma=3600))
sts("ststoobig.test", POL("enforce", ["ststoobig.test"], ma=31557601))
sts("stsoversize.test", POL("enforce", ["stsoversize.test"]) + "x" * 70000)
sts("stsnorpt.test", POL("enforce", ["stsnorpt.test"]), tlsrpt=None)
sts("rptbad.test", POL("enforce", ["rptbad.test"]), tlsrpt="v=TLSRPTv1; rua=ftp://x.test/r")
sts("rptnorua.test", POL("enforce", ["rptnorua.test"]), tlsrpt="v=TLSRPTv1;")
sts("rptmulti.test", POL("enforce", ["rptmulti.test"]), tlsrpt=["v=TLSRPTv1; rua=mailto:a@rptmulti.test", "v=TLSRPTv1; rua=https://r.rptmulti.test/x"])
sts("rpthttps.test", POL("enforce", ["rpthttps.test"]), tlsrpt="v=TLSRPTv1; rua=https://reports.vendor.test/v1/tlsrpt,mailto:t@rpthttps.test")
dom("rptonly.test", "v=spf1 -all", D("rptonly.test"), {"s1": K2048})
add("_smtp._tls.rptonly.test", "v=TLSRPTv1; rua=mailto:t@rptonly.test")
sts("stslf.test", POL("enforce", ["stslf.test"], nl="\n"))
sts("stscname.test", POL("enforce", ["stscname.test"]), cname="sts-host.provider.test")
sts("stsrefused.test", POL("enforce", ["stsrefused.test"]), a=("127.0.0.2",))
sts("stsv6only.test", POL("enforce", ["stsv6only.test"]), a=(), aaaa=("::1",))
sts("stsdual.test", POL("enforce", ["stsdual.test"]), aaaa=("::1",))
sts("stsv6broken.test", aaaa=("::1",),
    behave=lambda fam: (500, {}, "") if fam == socket.AF_INET6 else (200, {}, POL("enforce", ["stsv6broken.test"])))


# ---------------------------------------------------------------- server
def ename(n):
    return M.encode_name(n)


def txt_rdata(rr):
    chunks = rr if isinstance(rr, list) else [rr[i:i + 255] for i in range(0, max(len(rr), 1), 255)]
    return b"".join(bytes([len(c.encode())]) + c.encode() for c in chunks)


def respond(q, tcp):
    qid, _f = struct.unpack("!HH", q[:4])
    qname, off = M.read_name(q, 12)
    qtype = struct.unpack("!H", q[off:off + 2])[0]
    question = q[12:off + 4]
    e = Z.get(qname, {})
    rcode, flags, ans = 0, 0x8180, []
    if e.get("SERVFAIL"):
        rcode = 2
    elif e.get("TC") and not tcp:
        flags |= 0x0200
    else:
        cur, hops = qname, 0
        while cur in Z and "CNAME" in Z[cur] and hops < 10:
            ans.append((cur, 5, ename(Z[cur]["CNAME"])))
            partial = Z[cur].get("partial")
            cur = Z[cur]["CNAME"]
            hops += 1
            if partial:
                break
        else:
            if cur in Z:
                if qtype == 16:
                    ans += [(cur, 16, txt_rdata(r)) for r in Z[cur].get("TXT", [])]
                elif qtype == 1:
                    ans += [(cur, 1, ipaddress.IPv4Address(x).packed) for x in Z[cur].get("A", [])]
                elif qtype == 28:
                    ans += [(cur, 28, ipaddress.IPv6Address(x).packed) for x in Z[cur].get("AAAA", [])]
                elif qtype == 15:
                    ans += [(cur, 15, struct.pack("!H", pr) + (ename(h) if h else b"\x00"))
                            for pr, h in Z[cur].get("MX", [])]
            elif not any(k.endswith("." + cur) for k in Z):
                rcode = 3
    body = b""
    for owner, t, rd in ans:
        on = b"\xc0\x0c" if owner == qname else ename(owner)
        body += on + struct.pack("!HHIH", t, 1, 60, len(rd)) + rd
    hdr = struct.pack("!HHHHHH", qid, flags | rcode, 1, len(ans), 0, 0)
    return hdr + question + body, e.get("spoof")


def serve(fam, host):
    while True:
        u = socket.socket(fam, socket.SOCK_DGRAM)
        u.bind((host, 0))
        port = u.getsockname()[1]
        t = socket.socket(fam, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            t.bind((host, port))
            break
        except OSError:
            u.close()
            t.close()
    t.listen(16)

    def udp_loop():
        while True:
            q, addr = u.recvfrom(4096)
            r, spoof = respond(q, False)
            if spoof:
                u.sendto(struct.pack("!H", struct.unpack("!H", r[:2])[0] ^ 0x5A5A) + r[2:], addr)
            u.sendto(r, addr)

    def tcp_conn(c):
        with c:
            while True:
                h = c.recv(2)
                if len(h) < 2:
                    return
                n = struct.unpack("!H", h)[0]
                q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r, _ = respond(q, True)
                c.sendall(struct.pack("!H", len(r)) + r)

    def tcp_loop():
        while True:
            c, _ = t.accept()
            threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()

    threading.Thread(target=udp_loop, daemon=True).start()
    threading.Thread(target=tcp_loop, daemon=True).start()
    return port


# ---------------------------------------------------------------- HTTPS fixture
def make_certs(d):
    def ossl(*a):
        subprocess.run(["openssl"] + list(a), check=True, capture_output=True, cwd=d)
    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
         "-subj", "/CN=Ragnar Selftest CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    for name, sans in (("leaf", sorted(CERT_HOSTS - WRONG_CERT_HOSTS)), ("wrong", ["wrong-name.test"])):
        ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name)
        with open(os.path.join(d, name + ".ext"), "w") as fh:
            fh.write("subjectAltName=" + ",".join("DNS:" + h for h in sans) + "\nbasicConstraints=CA:FALSE\n"
                     "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                     "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        ossl("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", name + ".crt", "-days", "2", "-extfile", name + ".ext")
    return os.path.join(d, "ca.crt")


def https_serve(fam, addr, d, port=0):
    ls = socket.socket(fam, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((addr, port))
    ls.listen(32)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(d, "leaf.crt"), os.path.join(d, "leaf.key"))
    wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    wrong.load_cert_chain(os.path.join(d, "wrong.crt"), os.path.join(d, "wrong.key"))

    def sni(sslsock, name, _c):
        if name in WRONG_CERT_HOSTS:
            sslsock.context = wrong
    ctx.sni_callback = sni

    def handle(c):
        try:
            t = ctx.wrap_socket(c, server_side=True)
        except (ssl.SSLError, OSError):
            c.close()
            return
        with t:
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = t.recv(4096)
                if not chunk:
                    return
                req += chunk
            host = ""
            for line in req.decode().split("\r\n"):
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
            beh = POLICIES.get(host, (404, {}, ""))
            status, hdrs, body = beh(fam) if callable(beh) else beh
            body = (body or "").encode()
            head = "HTTP/1.1 %d X\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n" % (status, len(body))
            head += "".join("%s: %s\r\n" % kv for kv in hdrs.items())
            t.sendall(head.encode() + b"\r\n" + body)

    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls.getsockname()[1]


# ---------------------------------------------------------------- checks
PASS = FAIL = 0


def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", label)


STS_ARGS = []


def run(resolver, *args):
    p = subprocess.run([sys.executable, MOD, "--json", "--timeout", "1", "-r", resolver] + STS_ARGS + list(args),
                       capture_output=True, text=True)
    try:
        return p.returncode, json.loads(p.stdout)
    except ValueError:
        return p.returncode, [{"error": p.stderr}]


def suite(resolver, tag):
    sel = ["-s", "s1", "-s", "selector1"]
    names = list(TARGETS)
    rc, res = run(resolver, *sel, *names)
    R = {r["domain"]: r for r in res if "domain" in r}
    check(len(R) == len(names), "%s all %d domains answered (got %d)" % (tag, len(names), len(R)))

    def codes(d):
        return [f["code"] for f in R.get(d, {}).get("findings", [])]

    def has(d, c, n=None):
        k = codes(d).count(c)
        check(k == n if n is not None else k >= 1, "%s %s has %s%s (codes %s)" % (tag, d, c, "" if n is None else " x%d" % n, codes(d)))

    def lacks(d, c):
        check(c not in codes(d), "%s %s lacks %s (codes %s)" % (tag, d, c, codes(d)))

    g = R.get("good.test", {})
    check(g.get("verdict") == "enforced", tag + " good verdict enforced")
    check([c for c in codes("good.test")] == [], tag + " good no findings %s" % codes("good.test"))
    check(g.get("spf", {}).get("lookups") == 3, tag + " good lookups 3")
    check(g.get("spf", {}).get("ip4") == 1 and g["spf"]["ip6"] == 1, tag + " good ip4/ip6 counts")
    check(g.get("spf", {}).get("all") == "-all", tag + " good -all")
    check([k["bits"] for k in g.get("dkim", [])] == [2048], tag + " good dkim 2048 (split TXT)")
    has("nospf.test", "EDC-001")
    has("multi.test", "EDC-002")
    has("syntax.test", "EDC-003", 4)
    has("plusall.test", "EDC-005")
    has("plusall.test", "EDC-023")
    check(R.get("plusall.test", {}).get("verdict") == "monitor-only", tag + " plusall monitor-only")
    has("neutral.test", "EDC-006")
    has("qall.test", "EDC-006")
    has("soft.test", "EDC-007")
    lacks("soft.test", "EDC-006")
    has("ptr.test", "EDC-008")
    has("voidinc.test", "EDC-009")
    has("loop.test", "EDC-010")
    has("limit.test", "EDC-004")
    check(R.get("limit.test", {}).get("spf", {}).get("lookups") == 12, tag + " limit lookups 12")
    lacks("limit10.test", "EDC-004")
    check(R.get("limit10.test", {}).get("spf", {}).get("lookups") == 10, tag + " limit10 lookups 10")
    has("incplus.test", "EDC-005")
    lacks("incminus.test", "EDC-005")
    lacks("redir.test", "EDC-006")
    check(R.get("redir.test", {}).get("spf", {}).get("all") == "-all", tag + " redirect inherits -all")
    lacks("redirall.test", "EDC-009")
    check(R.get("redirall.test", {}).get("spf", {}).get("lookups") == 0, tag + " redirect ignored when all present")
    lacks("dual.test", "EDC-003")
    check(R.get("dual.test", {}).get("spf", {}).get("ip6") == 2, tag + " dual ip6 count 2")
    lacks("twoall.test", "EDC-005")
    check(R.get("twoall.test", {}).get("spf", {}).get("all") == "-all", tag + " first all wins")
    lacks("macro.test", "EDC-003")
    lacks("macro.test", "EDC-009")
    check(any("macros" in n for n in R.get("macro.test", {}).get("notes", [])), tag + " macro note")
    check(R.get("split.test", {}).get("spf", {}).get("ip6") == 1, tag + " split-string SPF joined")
    lacks("split.test", "EDC-003")
    has("nodmarc.test", "EDC-020")
    check(R.get("nodmarc.test", {}).get("verdict") == "unprotected", tag + " nodmarc unprotected")
    has("dmarcmulti.test", "EDC-021")
    check(R.get("dmarcmulti.test", {}).get("verdict") == "unprotected", tag + " multi dmarc unprotected")
    has("dmarcbad.test", "EDC-022")
    has("dmarcbad.test", "EDC-020")
    has("dmarcpct.test", "EDC-024")
    check(R.get("dmarcpct.test", {}).get("verdict") == "partial", tag + " pct partial")
    has("dmarcsp.test", "EDC-025")
    has("dmarcnorua.test", "EDC-026")
    has("extrua.test", "EDC-027")
    lacks("extok.test", "EDC-027")
    has("extruf.test", "EDC-027")
    lacks("sameorg.test", "EDC-027")
    has("sub.inherit.test", "EDC-028")
    check(R.get("sub.inherit.test", {}).get("dmarc", {}).get("policy") == "quarantine", tag + " inherited sp applied")
    check(R.get("a.b.inherit.test", {}).get("dmarc", {}).get("found_at") == "inherit.test", tag + " two-level walk")
    lacks("inherit.test", "EDC-028")
    has("sub.spnone.test", "EDC-023")
    check(R.get("sub.spnone.test", {}).get("verdict") == "monitor-only", tag + " sp=none subdomain monitor-only")
    has("badp.test", "EDC-022")
    check(R.get("badp.test", {}).get("dmarc", {}).get("policy") == "none", tag + " bad p with rua -> none")
    has("nop.test", "EDC-022")
    check(R.get("nop.test", {}).get("verdict") == "unprotected", tag + " no p, no rua -> unprotected")
    lacks("ws.test", "EDC-022")
    check(R.get("ws.test", {}).get("verdict") == "enforced", tag + " whitespace around v= accepted")
    has("weak1024.test", "EDC-042")
    lacks("weak1024.test", "EDC-041")
    has("tiny.test", "EDC-041")
    has("revoked.test", "EDC-044")
    lacks("revoked.test", "EDC-040")
    has("testing.test", "EDC-043")
    has("sha1.test", "EDC-045")
    lacks("sha256.test", "EDC-045")
    has("garbage.test", "EDC-046")
    has("notrsa.test", "EDC-046")
    check([k["bits"] for k in R.get("ed.test", {}).get("dkim", [])] == [256], tag + " ed25519 accepted")
    lacks("ed.test", "EDC-046")
    has("edbad.test", "EDC-046")
    check([k["bits"] for k in R.get("pk1.test", {}).get("dkim", [])] == [2048], tag + " bare PKCS#1 key")
    has("nokey.test", "EDC-046")
    has("nodkim.test", "EDC-040")
    check([k["bits"] for k in R.get("cname.test", {}).get("dkim", [])] == [2048], tag + " DKIM via CNAME")
    has("cnamep.test", "EDC-042")
    has("broken.test", "EDC-090")
    lacks("broken.test", "EDC-001")
    has("dbroken.test", "EDC-090")
    lacks("dbroken.test", "EDC-020")
    check(R.get("dbroken.test", {}).get("verdict") == "unknown", tag + " DMARC SERVFAIL -> unknown")
    check(R.get("big.test", {}).get("spf", {}).get("record") == "v=spf1 ip4:192.0.2.1 -all", tag + " TC -> TCP")
    check(R.get("spoof.test", {}).get("spf", {}).get("record") == "v=spf1 ip4:192.0.2.1 -all", tag + " wrong-ID reply ignored")
    def sts_of(d):
        return R.get(d, {}).get("mta_sts") or {}

    g = sts_of("good.test")
    check(g.get("inbound_tls") == "enforced" and g.get("mx_patterns") == ["mail.good.test"], tag + " good MTA-STS enforced %s" % g)
    check(g.get("tlsrpt", "").startswith("v=TLSRPTv1"), tag + " good TLS-RPT")
    has("plain.test", "EDC-060")
    lacks("plain.test", "EDC-070")
    check(sts_of("plain.test").get("inbound_tls") == "none", tag + " plain inbound none")
    lacks("nullmx.test", "EDC-060")
    check(sts_of("nullmx.test").get("inbound_tls") == "n/a", tag + " null MX n/a")
    has("stsmulti.test", "EDC-061")
    lacks("stsmulti.test", "EDC-070")
    has("stsbadid.test", "EDC-061")
    has("stsmisplaced.test", "EDC-061")
    lacks("stsmisplaced.test", "EDC-060")
    check(sts_of("stsmisplaced.test").get("inbound_tls") == "broken", tag + " misplaced -> broken")
    has("stsnohost.test", "EDC-062")
    has("sts404.test", "EDC-062")
    has("stsredir.test", "EDC-062")
    check(any("redirect" in f["detail"] for f in R.get("stsredir.test", {}).get("findings", [])), tag + " redirect named")
    has("stsbadcert.test", "EDC-062")
    check(any("certificate" in f["detail"] for f in R.get("stsbadcert.test", {}).get("findings", [])), tag + " cert failure named")
    has("stsmalformed.test", "EDC-063", 3)
    has("stsnomx.test", "EDC-063")
    has("ststesting.test", "EDC-064")
    lacks("ststesting.test", "EDC-067")
    check(sts_of("ststesting.test").get("inbound_tls") == "testing", tag + " testing inbound")
    has("stsmodenone.test", "EDC-064")
    lacks("stsmodenone.test", "EDC-063")
    has("stsuncovered.test", "EDC-065", 1)
    has("stsdeep.test", "EDC-065")
    has("ststestuncovered.test", "EDC-067")
    lacks("ststestuncovered.test", "EDC-065")
    has("stsshort.test", "EDC-068")
    lacks("good.test", "EDC-068")
    has("ststoobig.test", "EDC-063")
    has("stsoversize.test", "EDC-063")
    check(any("64 KiB" in f["detail"] for f in R.get("stsoversize.test", {}).get("findings", [])), tag + " oversize reason named")
    has("stsnorpt.test", "EDC-070")
    has("rptbad.test", "EDC-071")
    has("rptnorua.test", "EDC-071")
    has("rptmulti.test", "EDC-071")
    lacks("rpthttps.test", "EDC-071")
    lacks("rptonly.test", "EDC-071")
    lacks("rptonly.test", "EDC-070")
    check(sts_of("stslf.test").get("inbound_tls") == "enforced", tag + " LF-only policy")
    check(sts_of("stscname.test").get("inbound_tls") == "enforced", tag + " policy host via CNAME")
    has("stsrefused.test", "EDC-090")
    lacks("stsrefused.test", "EDC-062")
    check(sts_of("stsrefused.test").get("inbound_tls") == "unknown", tag + " refused -> unknown")
    check(sts_of("stsdual.test").get("inbound_tls") == "enforced", tag + " dual-stack host enforced")
    lacks("stsdual.test", "EDC-066")
    if HAS_V6:
        check(sts_of("stsv6only.test").get("inbound_tls") == "enforced", tag + " IPv6-only policy host")
        has("stsv6broken.test", "EDC-066")
        check(sts_of("stsv6broken.test").get("inbound_tls") == "enforced", tag + " v6-broken still parsed via v4")
    else:
        has("stsv6only.test", "EDC-090")
        lacks("stsv6only.test", "EDC-062")
        check(any("IPv6" in n for n in R.get("stsdual.test", {}).get("notes", [])), tag + " untested IPv6 noted")
        lacks("stsv6broken.test", "EDC-066")
    def mx_of(d):
        return R.get(d, {}).get("mx") or {}

    check([h["families"] for h in mx_of("good.test").get("hosts", [])] == [["IPv4", "IPv6"]], tag + " good MX dual-stack")
    has("dangling.test", "EDC-080")
    check(any("rdap_lookup" in f["detail"] for f in R.get("dangling.test", {}).get("findings", [])), tag + " dangling names rdap_lookup")
    has("noaddr.test", "EDC-081")
    lacks("noaddr.test", "EDC-080")
    has("mxpartial.test", "EDC-080", 1)
    check(any("expired-vanity" in f["detail"] for f in R.get("mxpartial.test", {}).get("findings", []) if f["code"] == "EDC-080"), tag + " partial names the dead host")
    has("mxservfail.test", "EDC-090")
    lacks("mxservfail.test", "EDC-080")
    lacks("mxservfail.test", "EDC-081")
    has("mxliteral.test", "EDC-080")
    check(any("IP address" in f["detail"] for f in R.get("mxliteral.test", {}).get("findings", [])), tag + " IP-literal MX named")
    lacks("mx6.test", "EDC-080")
    lacks("mx6.test", "EDC-081")
    check([h["families"] for h in mx_of("mx6.test").get("hosts", [])] == [["IPv6"]], tag + " IPv6-only MX host is fine")
    lacks("mxcname.test", "EDC-080")
    lacks("nullmx.test", "EDC-080")
    check(mx_of("nullmx.test").get("null_mx") is True, tag + " null MX flagged in mx")
    lacks("plain.test", "EDC-080")
    check(mx_of("plain.test").get("hosts") is None, tag + " no MX -> no host check")
    check(rc == 2, tag + " batch exit 2 with lookup errors (got %d)" % rc)

    rc, r = run(resolver, "-s", "s1", "ghost.test")
    c = [f["code"] for f in r[0].get("findings", [])]
    check(rc == 2 and c == ["EDC-091"] and r[0].get("verdict") == "nxdomain", tag + " NXDOMAIN apex suppresses missing-record findings %s" % c)
    # input forms, selector option, exit codes, text output
    rc, r = run(resolver, "-s", "s1", "Someone@Xn--Bcher-Kva.TEST.")
    check(rc == 0 and r[0].get("domain") == "xn--bcher-kva.test", tag + " email input + case + dot")
    rc, r = run(resolver, "-s", "s1", "mailto:x@bücher.test")
    check(rc == 0 and r[0].get("domain") == "xn--bcher-kva.test", tag + " IDN email")
    rc, r = run(resolver, "-s", "zzz2026", "custom.test")
    check(rc == 0 and [k["selector"] for k in r[0]["dkim"]] == ["zzz2026"], tag + " -s custom selector")
    rc, r = run(resolver, "custom.test")
    check(rc == 0 and "EDC-040" in [f["code"] for f in r[0]["findings"]], tag + " default probe list misses custom selector")
    rc, r = run(resolver, "foo..bar.test")
    check(rc == 2 and "error" in r[0], tag + " bad input rejected")
    rc, _ = run(resolver, "-s", "s1", "plusall.test")
    check(rc == 1, tag + " findings exit 1")
    p = subprocess.run([sys.executable, MOD, "-r", resolver] + STS_ARGS + ["-s", "s1", "incplus.test"], capture_output=True, text=True)
    check("EDC-005" in p.stdout and "[enforced]" in p.stdout and "lookups 1/10" in p.stdout, tag + " text output")
    p = subprocess.run([sys.executable, MOD, "-r", resolver] + STS_ARGS + ["-s", "selector1", "good.test", "dangling.test"], capture_output=True, text=True)
    check("MX     10 mail.good.test [v4/v6]" in p.stdout and "10 mail.gone-provider.test [no address]" in p.stdout, tag + " MX text line")


def main():
    # unit checks on the wire layer
    q = M.build_query(0x1234, "a.example", 16)
    check(q[:2] == b"\x12\x34" and q.endswith(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"), "query has EDNS0 1232")
    loop = b"\x00" * 12 + b"\xc0\x0c"
    try:
        M.read_name(loop, 12)
        check(False, "pointer loop detected")
    except M.DNSError:
        check(True, "")
    check(M.parse_server("[2001:db8::1]:5353") == ("2001:db8::1", 5353), "parse [v6]:port")
    check(M.parse_server("2001:db8::53") == ("2001:db8::53", 53), "parse bare v6")
    check(M.parse_server("192.0.2.53:54") == ("192.0.2.53", 54), "parse v4:port")
    check(M.parse_server("fe80::1%eth0")[0] == "fe80::1%eth0", "parse v6 zone")
    check(M.same_org("a.example.com", "b.example.com") and not M.same_org("example.com", "example.net"), "same_org")

    # address-family combination (the IPv6 parity rule), independent of this host's connectivity
    ok = ("ok", b"body")
    cf = M.combine_fetch
    b, f, n = cf({"IPv6": ("http", "500"), "IPv4": ok})
    check(b == b"body" and [x["code"] for x in f] == ["EDC-066"], "cf: v6 HTTP fail + v4 ok -> EDC-066")
    b, f, n = cf({"IPv6": ok, "IPv4": ("tls", "cert")})
    check(b == b"body" and [x["code"] for x in f] == ["EDC-066"], "cf: v4 TLS fail + v6 ok -> EDC-066")
    b, f, n = cf({"IPv6": ("timeout", "t"), "IPv4": ok})
    check(b and not f and n, "cf: v6 timeout is a note, not a finding")
    b, f, n = cf({"IPv6": ("local", "no route"), "IPv4": ok})
    check(b and not f and "not tested" in n[0], "cf: no local v6 -> not tested")
    b, f, n = cf({"IPv6": ("tls", "c"), "IPv4": ("timeout", "t")})
    check(b is None and [x["code"] for x in f] == ["EDC-062"], "cf: definite + vague -> EDC-062")
    b, f, n = cf({"IPv6": ("timeout", "t"), "IPv4": ("refused", "r")})
    check(b is None and [x["code"] for x in f] == ["EDC-090"], "cf: all vague -> EDC-090")
    b, f, n = cf({"IPv6": None, "IPv4": ok})
    check(b and not f and not n, "cf: no AAAA -> nothing")
    mm = M.mx_matches
    check(mm("a.x.test", "*.x.test") and not mm("a.b.x.test", "*.x.test") and not mm("x.test", "*.x.test")
          and mm("x.test", "x.test") and not mm("y.test", "x.test"), "mx pattern matching")

    global HAS_V6
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
        HAS_V6 = True
    except OSError:
        pass
    d = tempfile.mkdtemp(prefix="edc_st_")
    ca = make_certs(d)
    hport = https_serve(socket.AF_INET, "127.0.0.1", d)
    if HAS_V6:
        try:
            https_serve(socket.AF_INET6, "::1", d, hport)
        except OSError:
            HAS_V6 = False
    STS_ARGS[:] = ["--sts-port", str(hport), "--sts-cafile", ca]
    port = serve(socket.AF_INET, "127.0.0.1")
    suite("127.0.0.1:%d" % port, "[v4]")
    if HAS_V6:
        port6 = serve(socket.AF_INET6, "::1")
        suite("[::1]:%d" % port6, "[v6]")
    else:
        print("IPv6 loopback unavailable: v6 suite skipped")
    print("%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
