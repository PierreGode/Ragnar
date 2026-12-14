#!/usr/bin/env python3
"""Ragnar Email Domain Check - SPF, DKIM, DMARC and MTA-STS posture for email domains.

Active lookup tool, not a passive detector: every check is a DNS TXT query to
the configured recursive resolver(s), which may be IPv4 or IPv6. Stdlib only;
the DNS client is hand-rolled (RFC 1035, EDNS0 per RFC 6891, TCP retry on
truncation, CNAME following). Checks follow RFC 7208 (SPF), RFC 6376 / 8301 /
8463 (DKIM), RFC 7489 (DMARC, with a parent-domain walk for inherited
policy), RFC 8461 (MTA-STS) and RFC 8460 (TLS-RPT). The MTA-STS policy file is
fetched over HTTPS from each address family the policy host publishes.
"""
import argparse
import base64
import errno
import http.client
import ipaddress
import json
import random
import re
import socket
import ssl
import struct
import sys
import time

VERSION = "0.3.0-dev"

# ---------------------------------------------------------------- findings
CODES = {
    "EDC-001": ("high", "SPF", "No SPF record"),
    "EDC-002": ("high", "SPF", "Multiple SPF records (permerror)"),
    "EDC-003": ("high", "SPF", "SPF syntax error (permerror)"),
    "EDC-004": ("high", "SPF", "More than 10 DNS-lookup terms (permerror)"),
    "EDC-005": ("high", "SPF", "SPF passes every sender (+all)"),
    "EDC-006": ("medium", "SPF", "SPF ends neutral (?all or no all)"),
    "EDC-007": ("low", "SPF", "SPF ends in softfail (~all)"),
    "EDC-008": ("low", "SPF", "Deprecated ptr mechanism"),
    "EDC-009": ("high", "SPF", "include/redirect target has no SPF record (permerror)"),
    "EDC-010": ("high", "SPF", "include/redirect loop (permerror)"),
    "EDC-020": ("high", "DMARC", "No DMARC record"),
    "EDC-021": ("high", "DMARC", "Multiple DMARC records (ignored by receivers)"),
    "EDC-022": ("high", "DMARC", "Invalid DMARC record"),
    "EDC-023": ("medium", "DMARC", "DMARC policy is none (monitoring only)"),
    "EDC-024": ("medium", "DMARC", "DMARC enforcement applies to under 100% of mail (pct)"),
    "EDC-025": ("medium", "DMARC", "Subdomain policy sp=none under an enforcing p"),
    "EDC-026": ("low", "DMARC", "No aggregate reporting address (rua)"),
    "EDC-027": ("medium", "DMARC", "External report address not authorized (reports dropped)"),
    "EDC-028": ("info", "DMARC", "DMARC policy inherited from a parent domain"),
    "EDC-040": ("info", "DKIM", "No DKIM key at the probed selectors"),
    "EDC-041": ("high", "DKIM", "RSA key under 1024 bits (verifiers reject it)"),
    "EDC-042": ("medium", "DKIM", "RSA key is 1024 bits"),
    "EDC-043": ("low", "DKIM", "Key in testing mode (t=y)"),
    "EDC-044": ("info", "DKIM", "Key revoked (empty p=)"),
    "EDC-045": ("medium", "DKIM", "Key allows only SHA-1 (h=sha1)"),
    "EDC-046": ("high", "DKIM", "Malformed DKIM key record"),
    "EDC-060": ("low", "MTA-STS", "No MTA-STS policy (inbound STARTTLS can be stripped)"),
    "EDC-061": ("medium", "MTA-STS", "Invalid MTA-STS TXT record (senders ignore it)"),
    "EDC-062": ("medium", "MTA-STS", "MTA-STS policy file cannot be fetched (senders treat it as no policy)"),
    "EDC-063": ("medium", "MTA-STS", "Malformed MTA-STS policy file"),
    "EDC-064": ("medium", "MTA-STS", "MTA-STS mode is testing or none (nothing enforced)"),
    "EDC-065": ("high", "MTA-STS", "MX host not covered by the enforcing policy (senders refuse delivery to it)"),
    "EDC-066": ("medium", "MTA-STS", "Policy fetch fails over one address family only"),
    "EDC-067": ("low", "MTA-STS", "MX host not covered by the testing-mode policy (fails once enforced)"),
    "EDC-068": ("low", "MTA-STS", "MTA-STS max_age under one day"),
    "EDC-070": ("low", "TLS-RPT", "MTA-STS without TLS-RPT (TLS failures go unreported)"),
    "EDC-071": ("medium", "TLS-RPT", "Invalid TLS-RPT record"),
    "EDC-080": ("high", "MX", "MX host does not resolve (NXDOMAIN): dangling MX"),
    "EDC-081": ("medium", "MX", "MX host has no A or AAAA record"),
    "EDC-090": ("error", "DNS", "Lookup failed; result unknown, not missing"),
    "EDC-091": ("error", "DNS", "Domain does not exist per the resolver (NXDOMAIN)"),
}
SEV_ORDER = {"error": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def finding(code, detail=""):
    sev, area, title = CODES[code]
    return {"code": code, "severity": sev, "area": area, "title": title, "detail": detail}


# ---------------------------------------------------------------- DNS wire
T_A, T_CNAME, T_MX, T_TXT, T_AAAA, T_OPT = 1, 5, 15, 16, 28, 41
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DNSError(Exception):
    pass


class Mismatch(DNSError):
    """Reply that is not ours (wrong ID or question): ignore and keep waiting."""


def encode_name(name):
    name = name.rstrip(".")
    if not name or len(name) > 253:
        raise DNSError("bad name length: %r" % name)
    out = bytearray()
    for lab in name.split("."):
        b = lab.encode("ascii")
        if not 0 < len(b) <= 63:
            raise DNSError("bad label in %r" % name)
        out.append(len(b))
        out += b
    out.append(0)
    return bytes(out)


def read_name(msg, off):
    labels, end, jumps = [], None, 0
    while True:
        if off >= len(msg):
            raise DNSError("name runs past message")
        ln = msg[off]
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DNSError("truncated pointer")
            if end is None:
                end = off + 2
            off = ((ln & 0x3F) << 8) | msg[off + 1]
            jumps += 1
            if jumps > 32:
                raise DNSError("compression loop")
            continue
        if ln & 0xC0:
            raise DNSError("bad label type")
        off += 1
        if ln == 0:
            break
        if off + ln > len(msg):
            raise DNSError("label runs past message")
        labels.append(msg[off:off + ln].decode("ascii", "replace"))
        off += ln
    return ".".join(labels).lower(), (end if end is not None else off)


def build_query(qid, qname, qtype):
    hdr = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1)            # RD, 1 question, 1 additional
    opt = b"\x00" + struct.pack("!HHIH", T_OPT, 1232, 0, 0)          # EDNS0, 1232-byte UDP payload
    return hdr + encode_name(qname) + struct.pack("!HH", qtype, 1) + opt


def parse_txt_rdata(rd):
    out, i = bytearray(), 0
    while i < len(rd):
        ln = rd[i]
        if i + 1 + ln > len(rd):
            raise DNSError("TXT string runs past rdata")
        out += rd[i + 1:i + 1 + ln]
        i += 1 + ln
    return out.decode("utf-8", "replace")


def parse_response(msg, qid, qname, qtype):
    """Return (truncated, rcode, [(owner, type, value)])."""
    if len(msg) < 12:
        raise DNSError("short reply")
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", msg[:12])
    if rid != qid or not flags & 0x8000:
        raise Mismatch("id/qr mismatch")
    if qd != 1:
        raise Mismatch("question count %d" % qd)
    off = 12
    n, off = read_name(msg, off)
    if off + 4 > len(msg):
        raise DNSError("truncated question")
    qt, _qc = struct.unpack("!HH", msg[off:off + 4])
    off += 4
    if n != qname.lower().rstrip(".") or qt != qtype:
        raise Mismatch("question mismatch")
    tc = bool(flags & 0x0200)
    rrs = []
    for _ in range(an):
        owner, off = read_name(msg, off)
        if off + 10 > len(msg):
            raise DNSError("truncated RR header")
        t, _c, _ttl, rl = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        if off + rl > len(msg):
            raise DNSError("truncated rdata")
        if t == T_CNAME:
            rrs.append((owner, t, read_name(msg, off)[0]))
        elif t == T_TXT:
            rrs.append((owner, t, parse_txt_rdata(msg[off:off + rl])))
        elif t == T_A and rl == 4:
            rrs.append((owner, t, str(ipaddress.IPv4Address(msg[off:off + 4]))))
        elif t == T_AAAA and rl == 16:
            rrs.append((owner, t, str(ipaddress.IPv6Address(msg[off:off + 16]))))
        elif t == T_MX and rl >= 3:
            rrs.append((owner, t, (struct.unpack("!H", msg[off:off + 2])[0], read_name(msg, off + 2)[0])))
        off += rl
    return tc, flags & 0xF, rrs


class Answer:
    def __init__(self, status, txts=None, detail=""):
        self.status = status          # ok | nxdomain | nodata | error
        self.txts = txts or []
        self.detail = detail


def parse_server(s):
    port = 53
    m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", s)
    if m:
        host, port = m.group(1), int(m.group(2) or 53)
    elif s.count(":") == 1:
        host, p = s.split(":")
        port = int(p)
    else:
        host = s
    ipaddress.ip_address(host.split("%")[0])        # raises ValueError if not an IP
    if not 0 < port < 65536:
        raise ValueError("bad port")
    return host, port


def system_resolvers(path="/etc/resolv.conf"):
    out = []
    try:
        with open(path) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        out.append(parse_server(parts[1]))
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


class Resolver:
    def __init__(self, servers, timeout=3.0):
        self.servers = servers
        self.timeout = timeout
        self.cache = {}
        self.queries = 0

    @staticmethod
    def _family(host):
        return socket.AF_INET6 if ":" in host else socket.AF_INET

    def _udp(self, srv, pkt, qid, qname, qtype):
        with socket.socket(self._family(srv[0]), socket.SOCK_DGRAM) as s:
            s.connect(srv)
            s.send(pkt)
            deadline = time.monotonic() + self.timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout("timed out")
                s.settimeout(left)
                data = s.recv(65535)
                try:
                    return parse_response(data, qid, qname, qtype)
                except Mismatch:
                    continue

    def _tcp(self, srv, pkt, qid, qname, qtype):
        with socket.create_connection(srv, timeout=self.timeout) as s:
            s.sendall(struct.pack("!H", len(pkt)) + pkt)

            def recvn(n):
                buf = b""
                while len(buf) < n:
                    chunk = s.recv(n - len(buf))
                    if not chunk:
                        raise DNSError("TCP connection closed early")
                    buf += chunk
                return buf
            ln = struct.unpack("!H", recvn(2))[0]
            return parse_response(recvn(ln), qid, qname, qtype)

    def _query(self, qname, qtype):
        last = "no resolvers configured"
        for srv in self.servers:
            for _attempt in range(2):
                qid = random.getrandbits(16)
                pkt = build_query(qid, qname, qtype)
                self.queries += 1
                try:
                    tc, rcode, rrs = self._udp(srv, pkt, qid, qname, qtype)
                    if tc:
                        tc, rcode, rrs = self._tcp(srv, pkt, qid, qname, qtype)
                except (OSError, DNSError) as e:
                    last = "%s via %s: %s" % (qname, srv[0], e or type(e).__name__)
                    continue
                if rcode in (0, 3):
                    return rcode, rrs
                last = "%s via %s: %s" % (qname, srv[0], RCODE_NAMES.get(rcode, rcode))
                break                       # SERVFAIL/REFUSED: next server, not a retry
        raise DNSError(last)

    def txt(self, name):
        return self.lookup(name, T_TXT)

    def lookup(self, name, qtype):
        key = (name.lower().rstrip("."), qtype)
        if key not in self.cache:
            self.cache[key] = self._lookup(key[0], qtype)
        return self.cache[key]

    def _lookup(self, name, qtype):
        cur = name
        for _ in range(8):
            try:
                rcode, rrs = self._query(cur, qtype)
            except DNSError as e:
                return Answer("error", detail=str(e))
            target, seen = cur, {cur}
            while True:
                txts = [v for o, t, v in rrs if o == target and t == qtype]
                if txts:
                    return Answer("ok", txts)
                cn = [v for o, t, v in rrs if o == target and t == T_CNAME]
                if not cn:
                    break
                target = cn[0]
                if target in seen:
                    return Answer("error", detail="CNAME loop at %s" % target)
                seen.add(target)
            if rcode == 3:
                return Answer("nxdomain")
            if target == cur:
                return Answer("nodata")
            cur = target                    # chain left the answer section: ask for the tail
        return Answer("error", detail="CNAME chain too long from %s" % name)


# ---------------------------------------------------------------- SPF
SPF_RE = re.compile(r"v=spf1(?: |$)", re.I)
MACRO_RE = re.compile(r"%(?:\{[slodiphcrtv]\d*r?[.\-+,/_=]*\}|[%_-])", re.I)
DOMAIN_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?")
CIDR4, CIDR6 = r"(0|[1-9]\d?)", r"(0|[1-9]\d{0,2})"
LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")


def has_macro(s):
    return "%" in s


def valid_domain_spec(s):
    if not s:
        return False
    if "%" in s:
        if "%" in MACRO_RE.sub("", s):
            return False
        s = MACRO_RE.sub("x", s)
    return bool(DOMAIN_RE.fullmatch(s)) and ".." not in s


def parse_spf(rec):
    """Return (terms, errors). Terms are dicts with mech/q/arg or mod/arg."""
    terms, errs = [], []
    for raw in rec.split(" ")[1:]:
        if not raw:
            continue
        m = re.fullmatch(r"([A-Za-z][A-Za-z0-9_.\-]*)=(.*)", raw)
        if m:
            name, val = m.group(1).lower(), m.group(2)
            if name in ("redirect", "exp"):
                if not valid_domain_spec(val):
                    errs.append("bad %s target: %s" % (name, raw))
                if any(t.get("mod") == name for t in terms):
                    errs.append("duplicate %s=" % name)
            terms.append({"mod": name, "arg": val, "raw": raw})
            continue
        q, body = "+", raw
        if body[0] in "+-~?":
            q, body = body[0], body[1:]
        mm = re.fullmatch(r"([A-Za-z0-9]+)(.*)", body)
        if not mm:
            errs.append("unparseable term: %s" % raw)
            continue
        mech, rest = mm.group(1).lower(), mm.group(2)
        t = {"mech": mech, "q": q, "arg": "", "raw": raw}
        ok = True
        if mech == "all":
            ok = rest == ""
        elif mech in ("include", "exists"):
            ok = rest.startswith(":") and valid_domain_spec(rest[1:])
            t["arg"] = rest[1:]
        elif mech == "ptr":
            ok = rest == "" or (rest.startswith(":") and valid_domain_spec(rest[1:]))
            t["arg"] = rest[1:]
        elif mech in ("a", "mx"):
            m2 = re.fullmatch(r"(?::([^/]+))?(?:/%s)?(?://%s)?" % (CIDR4, CIDR6), rest)
            ok = bool(m2)
            if m2:
                t["arg"] = m2.group(1) or ""
                if m2.group(1) is not None and not valid_domain_spec(m2.group(1)):
                    ok = False
                if m2.group(2) and int(m2.group(2)) > 32:
                    ok = False
                if m2.group(3) and int(m2.group(3)) > 128:
                    ok = False
        elif mech == "ip4":
            m2 = re.fullmatch(r":([^/]+)(?:/%s)?" % CIDR4, rest)
            try:
                ok = bool(m2) and int(m2.group(2) or 32) <= 32
                ipaddress.IPv4Address(m2.group(1)) if ok else None
            except ValueError:
                ok = False
        elif mech == "ip6":
            m2 = re.fullmatch(r":([0-9A-Fa-f:.]+)(?:/%s)?" % CIDR6, rest)
            try:
                ok = bool(m2) and int(m2.group(2) or 128) <= 128
                ipaddress.IPv6Address(m2.group(1)) if ok else None
            except ValueError:
                ok = False
        else:
            errs.append("unknown mechanism: %s" % raw)
            continue
        if not ok:
            errs.append("bad %s term: %s" % (mech, raw))
            continue
        terms.append(t)
    return terms, errs


class SPFCheck:
    MAX_FOLLOW = 50                     # stop descending far past the limit of 10

    def __init__(self, res):
        self.res = res
        self.lookups = 0
        self.ip4 = 0
        self.ip6 = 0
        self.findings = []
        self.notes = []
        self.error = False

    def fetch(self, domain):
        ans = self.res.txt(domain)
        if ans.status == "error":
            return "error", ans.detail
        recs = [t for t in ans.txts if SPF_RE.match(t)]
        if not recs:
            return "none", None
        if len(recs) > 1:
            return "multi", recs
        return "ok", recs[0]

    def follow(self, kind, target, q, path):
        """Resolve an include:/redirect= target; return its effective all qualifier."""
        where = " > ".join(path)
        if has_macro(target):
            self.notes.append("%s:%s uses macros, not expanded" % (kind, target))
            return None
        tgt = target.lower().rstrip(".")
        if tgt in path:
            self.findings.append(finding("EDC-010", "%s > %s" % (where, tgt)))
            return None
        if self.lookups > self.MAX_FOLLOW:
            return None
        st, val = self.fetch(tgt)
        if st == "error":
            self.error = True
            self.findings.append(finding("EDC-090", val))
            return None
        if st == "none":
            self.findings.append(finding("EDC-009", "%s:%s (from %s)" % (kind, tgt, where)))
            return None
        if st == "multi":
            self.findings.append(finding("EDC-002", "%d records at %s:%s" % (len(val), kind, tgt)))
            return None
        child_all = self.walk(tgt, val, path + [tgt])
        if kind == "include" and q == "+" and child_all == "+":
            self.findings.append(finding("EDC-005", "include:%s ends in +all, so the include matches every host" % tgt))
        return child_all

    def walk(self, domain, rec, path):
        terms, errs = parse_spf(rec)
        where = " > ".join(path)
        for e in errs:
            self.findings.append(finding("EDC-003", "%s: %s" % (where, e)))
        first_all = None
        for t in terms:
            mech = t.get("mech")
            if mech is None:
                continue
            if mech in LOOKUP_MECHS:
                self.lookups += 1
            if mech == "ptr":
                self.findings.append(finding("EDC-008", "%s: %s" % (where, t["raw"])))
            elif mech == "ip4":
                self.ip4 += 1
            elif mech == "ip6":
                self.ip6 += 1
            elif mech == "all" and first_all is None:
                first_all = t["q"]
            elif mech == "include":
                self.follow("include", t["arg"], t["q"], path)
        redirect = next((t["arg"] for t in terms if t.get("mod") == "redirect"), None)
        if redirect and first_all is None:
            self.lookups += 1
            return self.follow("redirect", redirect, "+", path)
        return first_all


def check_spf(res, domain):
    c = SPFCheck(res)
    out = {"record": None, "lookups": 0, "ip4": 0, "ip6": 0, "all": None}
    st, val = c.fetch(domain)
    if st == "error":
        return out, [finding("EDC-090", val)], []
    if st == "none":
        return out, [finding("EDC-001", domain)], []
    if st == "multi":
        out["record"] = val
        return out, [finding("EDC-002", "%d records at %s" % (len(val), domain))], []
    out["record"] = val
    eff = c.walk(domain, val, [domain])
    out.update(lookups=c.lookups, ip4=c.ip4, ip6=c.ip6, all=(eff + "all") if eff else None)
    if c.lookups > 10:
        c.findings.append(finding("EDC-004", "%d lookup terms counted across includes/redirects" % c.lookups))
    if not c.error:
        if eff == "+":
            c.findings.append(finding("EDC-005", "+all on %s" % domain))
        elif eff == "?":
            c.findings.append(finding("EDC-006", "?all: unlisted senders get neutral"))
        elif eff is None:
            c.findings.append(finding("EDC-006", "no all and no redirect: unlisted senders get neutral"))
        elif eff == "~":
            c.findings.append(finding("EDC-007", "~all"))
    return out, c.findings, c.notes


# ---------------------------------------------------------------- DMARC
DMARC_RE = re.compile(r"v[ \t]*=[ \t]*DMARC1[ \t]*(;|$)")
DMARC_LOOSE = re.compile(r"\bv\s*=\s*dmarc1\b", re.I)
POLICIES = ("none", "quarantine", "reject")


def parse_dmarc(rec):
    tags, errs = {}, []
    for part in rec.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            errs.append("malformed tag: %s" % part)
            continue
        k, v = part.split("=", 1)
        k, v = k.strip().lower(), v.strip()
        if k in tags:
            errs.append("duplicate tag %s" % k)
        tags[k] = v
    for k in ("p", "sp"):
        if k in tags and tags[k].lower() not in POLICIES:
            errs.append("%s=%s is not none/quarantine/reject" % (k, tags[k]))
    if "p" not in tags:
        errs.append("p= missing")
    if "pct" in tags and not (tags["pct"].isdigit() and int(tags["pct"]) <= 100):
        errs.append("pct=%s is not 0-100" % tags["pct"])
    for k in ("adkim", "aspf"):
        if k in tags and tags[k].lower() not in ("r", "s"):
            errs.append("%s=%s is not r/s" % (k, tags[k]))
    return tags, errs


def mailto_domains(uris):
    out = []
    for u in uris.split(","):
        u = u.strip()
        m = re.fullmatch(r"mailto:[^@\s]+@([^!\s]+)(?:![0-9]+[kmgt]?)?", u, re.I)
        if m:
            out.append((u, m.group(1).lower().rstrip(".")))
    return out


def same_org(a, b):
    """Shared suffix of 2+ labels counts as the same organisation (errs toward silence)."""
    la, lb = a.split(".")[::-1], b.split(".")[::-1]
    n = 0
    while n < min(len(la), len(lb)) and la[n] == lb[n]:
        n += 1
    return n >= 2


def check_dmarc(res, domain):
    out = {"record": None, "found_at": None, "policy": None, "subdomain_policy": None, "pct": 100, "rua": [], "ruf": []}
    findings = []
    labels = domain.split(".")
    candidates = [domain] + [".".join(labels[i:]) for i in range(1, len(labels) - 1)]
    rec = at = None
    for d in candidates[:8]:
        ans = res.txt("_dmarc." + d)
        if ans.status == "error":
            out["error"] = True
            return out, findings + [finding("EDC-090", ans.detail)]
        good = [t for t in ans.txts if DMARC_RE.match(t)]
        bad = [t for t in ans.txts if t not in good and DMARC_LOOSE.search(t)]
        for b in bad:
            findings.append(finding("EDC-022", "_dmarc.%s: v=DMARC1 must be the first tag, spelled exactly; receivers ignore: %s" % (d, b)))
        if len(good) > 1:
            out["record"] = good
            return out, findings + [finding("EDC-021", "%d records at _dmarc.%s" % (len(good), d))]
        if good:
            rec, at = good[0], d
            break
    if rec is None:
        return out, findings + [finding("EDC-020", "none at _dmarc.%s or any parent" % domain)]
    out["record"], out["found_at"] = rec, at
    tags, errs = parse_dmarc(rec)
    for e in errs:
        findings.append(finding("EDC-022", "_dmarc.%s: %s" % (at, e)))
    p = tags.get("p", "").lower()
    sp = tags.get("sp", "").lower()
    rua = mailto_domains(tags.get("rua", ""))
    ruf = mailto_domains(tags.get("ruf", ""))
    out["rua"] = [u for u, _ in rua]
    out["ruf"] = [u for u, _ in ruf]
    if p not in POLICIES:
        p = "none" if rua else None          # RFC 7489 6.6.3
    if sp not in POLICIES:
        sp = p
    out["subdomain_policy"] = sp
    pct = int(tags["pct"]) if tags.get("pct", "").isdigit() and int(tags["pct"]) <= 100 else 100
    out["pct"] = pct
    inherited = at != domain
    eff = sp if inherited else p
    out["policy"] = eff
    if inherited:
        findings.append(finding("EDC-028", "from _dmarc.%s, applying %s=%s" % (at, "sp" if "sp" in tags else "p", eff)))
    if eff == "none":
        findings.append(finding("EDC-023", "p=none" if not inherited else "inherited subdomain policy is none"))
    elif eff in ("quarantine", "reject"):
        if pct < 100:
            findings.append(finding("EDC-024", "pct=%d" % pct))
        if not inherited and sp == "none":
            findings.append(finding("EDC-025", "p=%s sp=none" % p))
    if not rua:
        findings.append(finding("EDC-026", "no mailto: rua"))
    for kind, lst in (("rua", rua), ("ruf", ruf)):
        for uri, dest in lst:
            if same_org(at, dest):
                continue
            auth = res.txt("%s._report._dmarc.%s" % (at, dest))
            if auth.status == "error":
                findings.append(finding("EDC-090", auth.detail))
            elif not any(DMARC_RE.match(t) for t in auth.txts):
                findings.append(finding("EDC-027", "%s %s: no v=DMARC1 at %s._report._dmarc.%s" % (kind, uri, at, dest)))
    return out, findings


# ---------------------------------------------------------------- DKIM
DEFAULT_SELECTORS = (
    "default", "dkim", "dkim1", "mail", "smtp", "key1", "sig1", "s1", "s2", "k1", "k2", "k3",
    "selector1", "selector2", "google", "fm1", "fm2", "fm3", "protonmail", "protonmail2",
    "protonmail3", "zoho", "mandrill", "everlytickey1", "everlytickey2", "mxvault",
)
RSA_OID = bytes.fromhex("2a864886f70d010101")


def der_read(b, off):
    if off + 2 > len(b):
        raise ValueError("DER overrun")
    tag, ln = b[off], b[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        if not 0 < n <= 4 or off + n > len(b):
            raise ValueError("bad DER length")
        ln = int.from_bytes(b[off:off + n], "big")
        off += n
    if off + ln > len(b):
        raise ValueError("DER overrun")
    return tag, b[off:off + ln], off + ln


def rsa_bits(der):
    """Modulus size from SubjectPublicKeyInfo (RFC 6376) or bare PKCS#1 RSAPublicKey."""
    tag, body, end = der_read(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a DER SEQUENCE")
    t1, v1, o = der_read(body, 0)
    if t1 == 0x30:                                          # SPKI
        ta, oid, _ = der_read(v1, 0)
        if ta != 0x06 or oid != RSA_OID:
            raise ValueError("algorithm is not rsaEncryption")
        t2, bits, _ = der_read(body, o)
        if t2 != 0x03 or not bits or bits[0] != 0:
            raise ValueError("bad BIT STRING")
        return rsa_bits(bits[1:])
    if t1 == 0x02:                                          # PKCS#1: INTEGER n, INTEGER e
        t2, _e, _ = der_read(body, o)
        if t2 != 0x02:
            raise ValueError("missing exponent")
        n = int.from_bytes(v1, "big")
        if n == 0:
            raise ValueError("zero modulus")
        return n.bit_length()
    raise ValueError("unexpected DER structure")


def check_dkim(res, domain, selectors):
    keys, findings, errors = [], [], []
    for sel in selectors:
        name = "%s._domainkey.%s" % (sel, domain)
        ans = res.txt(name)
        if ans.status == "error":
            errors.append(ans.detail)
            continue
        if ans.status != "ok":
            continue
        rec = ans.txts[0]
        tags = {}
        for part in rec.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = v.strip()
        key = {"selector": sel, "type": tags.get("k", "rsa").lower(), "bits": None}
        keys.append(key)
        if "p" not in tags or ("v" in tags and tags["v"] != "DKIM1"):
            findings.append(finding("EDC-046", "%s: %s" % (sel, "no p= tag" if "p" not in tags else "v=%s" % tags["v"])))
            continue
        if "y" in [f.strip() for f in tags.get("t", "").split(":")]:
            findings.append(finding("EDC-043", sel))
        if "h" in tags and {h.strip().lower() for h in tags["h"].split(":") if h.strip()} == {"sha1"}:
            findings.append(finding("EDC-045", "%s: h=%s" % (sel, tags["h"])))
        p = re.sub(r"\s", "", tags["p"])
        if p == "":
            key["revoked"] = True
            findings.append(finding("EDC-044", sel))
            continue
        try:
            raw = base64.b64decode(p, validate=True)
        except ValueError:
            findings.append(finding("EDC-046", "%s: p= is not valid base64" % sel))
            continue
        if key["type"] == "rsa":
            try:
                bits = rsa_bits(raw)
            except ValueError as e:
                findings.append(finding("EDC-046", "%s: %s" % (sel, e)))
                continue
            key["bits"] = bits
            if bits < 1024:
                findings.append(finding("EDC-041", "%s: %d-bit RSA" % (sel, bits)))
            elif bits < 2048:
                findings.append(finding("EDC-042", "%s: %d-bit RSA" % (sel, bits)))
        elif key["type"] == "ed25519":
            if len(raw) != 32:
                findings.append(finding("EDC-046", "%s: ed25519 key is %d bytes, not 32" % (sel, len(raw))))
                continue
            key["bits"] = 256
    if not keys:
        if errors and len(errors) == len(selectors):
            findings.append(finding("EDC-090", errors[0]))
        else:
            findings.append(finding("EDC-040", "%d selector(s) probed; selectors cannot be enumerated, "
                                    "pass -s with the s= value from a DKIM-Signature header" % len(selectors)))
    return keys, findings


# ---------------------------------------------------------------- MTA-STS / TLS-RPT
STS_RE = re.compile(r"v=STSv1[ \t]*(;|$)")
STS_LOOSE = re.compile(r"\bv\s*=\s*stsv1\b", re.I)
TLSRPT_RE = re.compile(r"v=TLSRPTv1[ \t]*(;|$)")
TLSRPT_LOOSE = re.compile(r"\bv\s*=\s*tlsrptv1\b", re.I)
MX_PATTERN_RE = re.compile(r"(\*\.)?[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+")
DEFINITE = ("ok", "tls", "http")          # we spoke TLS/HTTP to something: the result is about the target
LOCAL_ERRNOS = (errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)
POLICY_MAX = 65536
MAX_AGE_MAX = 31557600


def parse_tags(rec):
    tags = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def https_get(ip, host, port, path, timeout, cafile=None):
    """GET over TLS to one address, SNI/Host = host. Returns (kind, detail_or_body).
    kind: ok | tls | http (definite) | timeout | refused | unreachable (ambiguous) | local."""
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        sock = socket.socket(fam, socket.SOCK_STREAM)
    except OSError as e:
        return "local", "no %s socket on this host (%s)" % ("IPv6" if fam == socket.AF_INET6 else "IPv4", e.strerror)
    sock.settimeout(timeout)
    try:
        try:
            sock.connect((ip, port))
        except socket.timeout:
            return "timeout", "%s: connect timed out" % ip
        except ConnectionRefusedError:
            return "refused", "%s: connection refused" % ip
        except OSError as e:
            if e.errno in LOCAL_ERRNOS:
                return "local", "%s: no route from this host (%s)" % (ip, e.strerror)
            return "unreachable", "%s: %s" % (ip, e.strerror or e)
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except ssl.SSLCertVerificationError as e:
            return "tls", "%s: certificate check failed: %s" % (ip, e.verify_message)
        except ssl.SSLError as e:
            return "tls", "%s: TLS handshake failed: %s" % (ip, e.reason or e)
        except socket.timeout:
            return "timeout", "%s: TLS handshake timed out" % ip
        except OSError as e:
            return "unreachable", "%s: %s" % (ip, e.strerror or e)
        try:
            tls.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ragnar-email-domain-check/%s\r\n"
                         "Accept: text/plain\r\nConnection: close\r\n\r\n" % (path, host, VERSION)).encode())
            resp = http.client.HTTPResponse(tls, method="GET")
            resp.begin()
            if 300 <= resp.status < 400:
                return "http", "%s: HTTP %d redirect to %s (senders must not follow redirects)" % (
                    ip, resp.status, resp.getheader("Location", "?"))
            if resp.status != 200:
                return "http", "%s: HTTP %d" % (ip, resp.status)
            body = resp.read(POLICY_MAX + 1)
            return "ok", body
        except socket.timeout:
            return "timeout", "%s: HTTP read timed out" % ip
        except (http.client.HTTPException, OSError) as e:
            return "http", "%s: bad HTTP response (%s)" % (ip, type(e).__name__)
        finally:
            tls.close()
    finally:
        sock.close()


def combine_fetch(per_family):
    """per_family: {"IPv6": (kind, data) or None, "IPv4": ...}, None = no address in that family.
    Returns (body or None, findings, notes)."""
    findings, notes = [], []
    got = {f: r for f, r in per_family.items() if r is not None}
    ok = [f for f, r in got.items() if r[0] == "ok"]
    bad = [f for f, r in got.items() if r[0] in ("tls", "http")]
    vague = [f for f, r in got.items() if r[0] not in DEFINITE and r[0] != "local"]
    for f, r in got.items():
        if r[0] == "local":
            notes.append("policy fetch over %s not tested: %s" % (f, r[1]))
        elif f in vague and (ok or bad):
            notes.append("policy fetch over %s unverified from this vantage: %s" % (f, r[1]))
    if ok:
        for f in bad:
            findings.append(finding("EDC-066", "fails over %s (%s), works over %s" % (f, got[f][1], ok[0])))
        return got[ok[0]][1], findings, notes
    if bad:
        findings.append(finding("EDC-062", "; ".join(got[f][1] for f in bad)))
    elif vague:
        findings.append(finding("EDC-090", "policy host unreachable from this vantage: " +
                                "; ".join(got[f][1] for f in vague)))
    else:
        findings.append(finding("EDC-090", "policy fetch could not be attempted from this host: " +
                                "; ".join(r[1] for r in got.values())))
    return None, findings, notes


def parse_sts_policy(body):
    """Return (fields, errors). fields: version, mode, max_age, mx (list)."""
    errs, fields, mx = [], {}, []
    if len(body) > POLICY_MAX:
        return {}, ["policy larger than 64 KiB"]
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return {}, ["policy is not UTF-8"]
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        if ":" not in line:
            errs.append("line without key: %r" % line[:60])
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            mx.append(v.lower().rstrip("."))
            continue
        if k in fields and k in ("version", "mode", "max_age"):
            errs.append("duplicate %s" % k)
        fields[k] = v
    fields["mx"] = mx
    if fields.get("version") != "STSv1":
        errs.append("version is %r, not STSv1" % fields.get("version"))
    mode = fields.get("mode")
    if mode not in ("enforce", "testing", "none"):
        errs.append("mode is %r, not enforce/testing/none" % mode)
    ma = fields.get("max_age", "")
    if not (ma.isdigit() and len(ma) <= 10 and int(ma) <= MAX_AGE_MAX):
        errs.append("max_age %r is not 0-%d" % (ma or None, MAX_AGE_MAX))
    if mode in ("enforce", "testing") and not mx:
        errs.append("no mx: lines")
    for pat in mx:
        if not MX_PATTERN_RE.fullmatch(pat):
            errs.append("bad mx pattern %r" % pat)
    return fields, errs


def mx_matches(host, pattern):
    if pattern.startswith("*."):
        suffix = pattern[1:]
        head = host[:-len(suffix)]
        return host.endswith(suffix) and head != "" and "." not in head
    return host == pattern


def check_tlsrpt(res, domain, sts_valid):
    out, findings = None, []
    ans = res.txt("_smtp._tls." + domain)
    if ans.status == "error":
        return out, [finding("EDC-090", ans.detail)]
    good = [t for t in ans.txts if TLSRPT_RE.match(t)]
    for b in ans.txts:
        if b not in good and TLSRPT_LOOSE.search(b):
            findings.append(finding("EDC-071", "v=TLSRPTv1 must be first, spelled exactly: %s" % b))
    if len(good) > 1:
        return good, findings + [finding("EDC-071", "%d records at _smtp._tls.%s (receivers ignore them all)" % (len(good), domain))]
    if not good:
        if sts_valid and not findings:
            findings.append(finding("EDC-070", "nothing at _smtp._tls.%s" % domain))
        return out, findings
    out = good[0]
    rua = parse_tags(out).get("rua")
    if not rua:
        findings.append(finding("EDC-071", "rua= missing"))
    else:
        for u in (x.strip() for x in rua.split(",")):
            if not (re.fullmatch(r"mailto:[^@\s]+@[^@\s]+", u, re.I) or re.fullmatch(r"https://\S+", u, re.I)):
                findings.append(finding("EDC-071", "rua URI %r is not mailto: or https:" % u))
    return out, findings


MAX_MX_HOSTS = 10


def check_mx(res, domain):
    """Resolve every MX host (A and AAAA). Dangling hosts are the finding; no connection is made."""
    out = {"null_mx": False, "hosts": None}
    mx = res.lookup(domain, T_MX)
    if mx.status == "error":
        return out, [finding("EDC-090", mx.detail)]
    if mx.status != "ok":
        return out, []                                  # implicit MX: nothing to dangle
    recs = sorted(mx.txts)
    if [h for _, h in recs] == [""]:
        out["null_mx"] = True
        return out, []
    findings, hosts = [], []
    for pref, host in recs[:MAX_MX_HOSTS]:
        if not host:
            continue
        a4, a6 = res.lookup(host, T_A), res.lookup(host, T_AAAA)
        addrs = (a6.txts if a6.status == "ok" else []) + (a4.txts if a4.status == "ok" else [])
        fams = [f for f, a in (("IPv4", a4), ("IPv6", a6)) if a.status == "ok"]
        hosts.append({"pref": pref, "host": host, "families": fams, "addresses": addrs})
        if fams:
            continue
        err = next((a for a in (a4, a6) if a.status == "error"), None)
        if err:
            findings.append(finding("EDC-090", err.detail))
            continue
        literal = ""
        try:
            ipaddress.ip_address(host)
            literal = "; the MX names an IP address, not a hostname"
        except ValueError:
            pass
        if "nxdomain" in (a4.status, a6.status):
            findings.append(finding("EDC-080", "MX %d %s%s; if the domain it belongs to is unregistered, whoever "
                                    "registers it receives this domain's mail: check it with rdap_lookup"
                                    % (pref, host, literal)))
        else:
            findings.append(finding("EDC-081", "MX %d %s: name exists, no addresses; mail to it cannot be delivered"
                                    % (pref, host)))
    if len(recs) > MAX_MX_HOSTS:
        out["truncated"] = len(recs)
    out["hosts"] = hosts
    return out, findings


def check_mta_sts(res, domain, timeout, port=443, cafile=None):
    out = {"inbound_tls": "none", "record": None, "id": None, "mode": None, "max_age": None,
           "mx_patterns": [], "mx_hosts": None, "policy_host_addrs": [], "tlsrpt": None}
    findings, notes = [], []
    mx = res.lookup(domain, T_MX)
    if mx.status == "error":
        findings.append(finding("EDC-090", mx.detail))
    elif mx.status == "ok":
        recs = sorted(mx.txts)
        if [h for _, h in recs] == [""]:
            out["inbound_tls"] = "n/a"
            notes.append("null MX: domain accepts no mail, MTA-STS and TLS-RPT not applicable")
            return out, findings, notes
        out["mx_hosts"] = [h for _, h in recs if h]
    else:
        out["mx_hosts"] = [domain]                       # RFC 5321 implicit MX
        notes.append("no MX record: implicit MX is %s" % domain)

    ans = res.txt("_mta-sts." + domain)
    sts_valid = False
    if ans.status == "error":
        out["inbound_tls"] = "unknown"
        findings.append(finding("EDC-090", ans.detail))
    else:
        good = [t for t in ans.txts if STS_RE.match(t)]
        for b in ans.txts:
            if b not in good and STS_LOOSE.search(b):
                findings.append(finding("EDC-061", "v=STSv1 must be first, spelled exactly: %s" % b))
        if len(good) > 1:
            out["record"], out["inbound_tls"] = good, "broken"
            findings.append(finding("EDC-061", "%d records at _mta-sts.%s" % (len(good), domain)))
        elif not good:
            if any(f["code"] == "EDC-061" for f in findings):
                out["inbound_tls"] = "broken"
            else:
                findings.append(finding("EDC-060", "nothing at _mta-sts.%s" % domain))
        else:
            out["record"] = good[0]
            sid = parse_tags(good[0]).get("id", "")
            out["id"] = sid or None
            if not re.fullmatch(r"[A-Za-z0-9]{1,32}", sid):
                out["inbound_tls"] = "broken"
                findings.append(finding("EDC-061", "id=%r is not 1-32 letters/digits" % (sid or None)))
            else:
                sts_valid = True

    if sts_valid:
        host = "mta-sts." + domain
        per, errs = {}, []
        for fam, qt in (("IPv6", T_AAAA), ("IPv4", T_A)):
            a = res.lookup(host, qt)
            if a.status == "error":
                errs.append(a.detail)
                per[fam] = None
            elif a.status == "ok":
                out["policy_host_addrs"] += a.txts
                result = None
                for ip in a.txts[:2]:
                    result = https_get(ip, host, port, "/.well-known/mta-sts.txt", timeout, cafile)
                    if result[0] == "ok":
                        break
                per[fam] = result
            else:
                per[fam] = None
        if not out["policy_host_addrs"]:
            out["inbound_tls"] = "unknown" if errs else "broken"
            findings.append(finding("EDC-090", errs[0]) if errs else
                            finding("EDC-062", "%s has no A or AAAA record" % host))
        else:
            body, f2, n2 = combine_fetch(per)
            findings += f2
            notes += n2
            if body is None:
                out["inbound_tls"] = "broken" if any(f["code"] == "EDC-062" for f in f2) else "unknown"
            else:
                pol, perr = parse_sts_policy(body)
                for e in perr:
                    findings.append(finding("EDC-063", e))
                if perr:
                    out["inbound_tls"] = "broken"
                else:
                    mode, ma = pol["mode"], int(pol["max_age"])
                    out.update(mode=mode, max_age=ma, mx_patterns=pol["mx"],
                               inbound_tls={"enforce": "enforced", "testing": "testing", "none": "none"}[mode])
                    if mode != "enforce":
                        findings.append(finding("EDC-064", "mode: %s" % mode))
                    if mode != "none":
                        if ma < 86400:
                            findings.append(finding("EDC-068", "max_age: %d" % ma))
                        for h in out["mx_hosts"] or []:
                            if not any(mx_matches(h, p) for p in pol["mx"]):
                                findings.append(finding("EDC-065" if mode == "enforce" else "EDC-067",
                                                        "%s matches none of: %s" % (h, ", ".join(pol["mx"]))))
    out["tlsrpt"], f3 = check_tlsrpt(res, domain, sts_valid)
    return out, findings + f3, notes


# ---------------------------------------------------------------- driver
LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalize_target(s):
    s = s.strip()
    if s.lower().startswith("mailto:"):
        s = s[7:]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.strip().rstrip(".").lower()
    labels = []
    for lab in s.split("."):
        try:
            lab = lab.encode("ascii").decode()
        except UnicodeEncodeError:
            try:
                lab = "xn--" + lab.encode("punycode").decode()
            except UnicodeError:
                raise ValueError("cannot encode %r" % s)
        if not LABEL_RE.fullmatch(lab):
            raise ValueError("not a domain: %r" % s)
        labels.append(lab)
    if len(labels) < 2:
        raise ValueError("not a domain: %r" % s)
    return ".".join(labels)


def verdict(dmarc, findings):
    if dmarc.get("error"):
        return "unknown"
    if dmarc["policy"] is None or any(f["code"] == "EDC-021" for f in findings):
        return "unprotected"
    if dmarc["policy"] == "none":
        return "monitor-only"
    if dmarc["pct"] < 100:
        return "partial"
    return "enforced"


def lookup(res, target, selectors, sts_opts=None):
    domain = normalize_target(target)
    if res.txt(domain).status == "nxdomain":
        # Never turn this into "no SPF/DMARC": a typo, or a resolver that filters or intercepts DNS.
        f = finding("EDC-091", "%s via %s; if the domain is real, this resolver is filtering or "
                    "intercepting DNS" % (domain, ", ".join(h for h, _ in res.servers)))
        empty = {"record": None, "found_at": None, "policy": None, "subdomain_policy": None, "pct": 100}
        return {"input": target, "domain": domain, "verdict": "nxdomain",
                "spf": {"record": None, "lookups": 0, "ip4": 0, "ip6": 0, "all": None},
                "dmarc": empty, "dkim": [], "mx": None, "mta_sts": None, "findings": [f], "notes": []}
    spf, f1, notes = check_spf(res, domain)
    dmarc, f2 = check_dmarc(res, domain)
    keys, f3 = check_dkim(res, domain, selectors)
    mxr, f5 = check_mx(res, domain)
    sts, f4, notes2 = check_mta_sts(res, domain, **(sts_opts or {"timeout": res.timeout}))
    notes = notes + notes2
    findings = sorted(f1 + f2 + f3 + f5 + f4, key=lambda f: (SEV_ORDER[f["severity"]], f["code"]))
    return {"input": target, "domain": domain, "verdict": verdict(dmarc, findings),
            "spf": spf, "dmarc": dmarc, "dkim": keys, "mx": mxr, "mta_sts": sts, "findings": findings, "notes": notes}


def render(r):
    out = ["== %s  [%s]%s" % (r["domain"], r["verdict"], "  inbound TLS: %s" % r["mta_sts"]["inbound_tls"] if r.get("mta_sts") else "")]
    if r["verdict"] == "nxdomain":
        f = r["findings"][0]
        return "\n".join(out + ["  %s  %s -- %s" % (f["code"], f["title"], f["detail"])])
    s = r["spf"]
    rec = s["record"]
    out.append("SPF    %s" % ("(none)" if not rec else rec if isinstance(rec, str) else " | ".join(rec)))
    if isinstance(rec, str):
        out.append("       lookups %d/10 · ip4 %d · ip6 %d · %s" % (s["lookups"], s["ip4"], s["ip6"], s["all"] or "no all"))
    d = r["dmarc"]
    drec = d["record"]
    out.append("DMARC  %s" % ("(none)" if not drec else drec if isinstance(drec, str) else " | ".join(drec)))
    if d["found_at"]:
        out.append("       policy %s (pct %d) · subdomains %s%s" % (
            d["policy"], d["pct"], d["subdomain_policy"],
            "" if d["found_at"] == r["domain"] else " · from %s" % d["found_at"]))
    keys = ", ".join("%s: %s%s" % (k["selector"], k["type"], " revoked" if k.get("revoked") else
                                   " %d" % k["bits"] if k["bits"] else "") for k in r["dkim"])
    out.append("DKIM   %s" % (keys or "(no key at probed selectors)"))
    mx = r["mx"]
    if mx["null_mx"]:
        out.append("MX     null MX (accepts no mail)")
    elif mx["hosts"] is not None:
        out.append("MX     %s" % (", ".join("%d %s [%s]" % (h["pref"], h["host"], "/".join(
            x.replace("IP", "") for x in h["families"]) or "no address") for h in mx["hosts"]) or "(none)"))
    m = r["mta_sts"]
    if m["inbound_tls"] != "n/a":
        out.append("STS    %s" % (m["record"] if isinstance(m["record"], str) else
                                  " | ".join(m["record"]) if m["record"] else "(none)"))
        if m["mode"]:
            out.append("       mode %s · max_age %d · mx %s" % (m["mode"], m["max_age"], ", ".join(m["mx_patterns"]) or "-"))
        out.append("TLSRPT %s" % (m["tlsrpt"] if isinstance(m["tlsrpt"], str) else
                                  " | ".join(m["tlsrpt"]) if m["tlsrpt"] else "(none)"))
    for n in r["notes"]:
        out.append("note   %s" % n)
    if r["findings"]:
        out.append("FINDINGS")
        for f in r["findings"]:
            out.append("  %-6s %s  %s%s" % (f["severity"].upper(), f["code"], f["title"],
                                             " -- " + f["detail"] if f["detail"] else ""))
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="email_domain_check",
                                 description="Email Domain Check: SPF, DKIM, DMARC and MTA-STS posture for email domains.")
    ap.add_argument("targets", nargs="*", help="domain or email address")
    ap.add_argument("-f", "--file", help="file with one domain or address per line")
    ap.add_argument("-s", "--selector", action="append",
                    help="DKIM selector to check (repeatable); replaces the built-in probe list")
    ap.add_argument("-r", "--resolver", action="append",
                    help="resolver IP, IP:port or [IPv6]:port (repeatable); default /etc/resolv.conf")
    ap.add_argument("--timeout", type=float, default=3.0, help="per-query timeout, seconds (default 3)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--sts-port", type=int, default=443, help=argparse.SUPPRESS)      # self-test only
    ap.add_argument("--sts-cafile", help=argparse.SUPPRESS)                          # self-test only
    ap.add_argument("--version", action="version", version="Email Domain Check (email_domain_check) " + VERSION)
    a = ap.parse_args(argv)

    targets = list(a.targets)
    if a.file:
        with open(a.file) as fh:
            targets += [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    if not targets:
        ap.error("give at least one domain or email address")
    try:
        servers = [parse_server(x) for x in a.resolver] if a.resolver else system_resolvers()
    except ValueError as e:
        ap.error("bad --resolver: %s" % e)
    if not servers:
        ap.error("no resolver found in /etc/resolv.conf; pass --resolver")
    res = Resolver(servers, a.timeout)
    selectors = a.selector or list(DEFAULT_SELECTORS)

    results, rc = [], 0
    for t in targets:
        try:
            r = lookup(res, t, selectors, {"timeout": a.timeout, "port": a.sts_port, "cafile": a.sts_cafile})
        except ValueError as e:
            r = {"input": t, "error": str(e)}
            rc = 2
        else:
            sevs = {f["severity"] for f in r["findings"]}
            if "error" in sevs:
                rc = 2
            elif sevs & {"high", "medium"} and rc == 0:
                rc = 1
        results.append(r)
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        print("\n\n".join(render(r) if "error" not in r else "== %s  [error] %s" % (r["input"], r["error"])
                          for r in results))
    return rc


if __name__ == "__main__":
    sys.exit(main())
