#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
certwatch documentation verifier.

docs/certwatch.md makes checkable claims: finding codes, severities, cutoff
dates, CLI defaults, the bundled store's shape. Documentation drifts from code
silently, and documentation that lies is worse than none because it gets
trusted -- an operator reads the finding table to decide whether an alert
matters.

Bidirectional by design. A code in the docs that the module does not define
fails, AND a code the module defines that the docs do not describe fails.
One-directional checks let new findings ship undocumented, which is exactly
how LEAF_UNPARSEABLE could have landed.

Claims that are environment-dependent (how many roots a given host trusts)
are not asserted as constants -- they are re-measured where that is cheap, or
skipped with the reason named.

    python3 certwatch_readme_verify.py
"""
from __future__ import annotations

import os
import re
import sys
import warnings

warnings.simplefilter("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import certwatch as cw                                        # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DOC = os.path.join(os.path.dirname(HERE), "docs", "certwatch.md")
SRC = os.path.join(HERE, "certwatch.py")

_PASS = _FAIL = _SKIP = 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ok   {name}")
    else:
        _FAIL += 1
        print(f"  FAIL {name}   {detail}")


def skip(name, why):
    global _SKIP
    _SKIP += 1
    print(f"  skip {name}   ({why})")


def doc_text() -> str:
    return open(DOC, encoding="utf-8").read()


def src_text() -> str:
    return open(SRC, encoding="utf-8").read()


# ---------------------------------------------------------------------------
def _cert_body(stream: bytes):
    """Pull the Certificate handshake body out of an assembled byte stream.

    Records first, then handshake messages: the Certificate message does not
    begin at a record boundary -- the ServerHello precedes it in the same
    record -- so looking for it at offset 0 of each record finds nothing and
    silently reports zero. That mistake is what this function exists to
    avoid making twice.
    """
    hs, i = b"", 0
    while i + 5 <= len(stream):
        if stream[i] != cw.CT_HANDSHAKE:
            break
        ln = int.from_bytes(stream[i + 3:i + 5], "big")
        hs += stream[i + 5:i + 5 + ln]
        i += 5 + ln
    j = 0
    while j + 4 <= len(hs):
        htype = hs[j]
        ln = int.from_bytes(hs[j + 1:j + 4], "big")
        if htype == cw.HS_CERTIFICATE:
            return hs[j + 4:j + 4 + ln]
        j += 4 + ln
    return None


def test_finding_codes(doc, src):
    print("[finding codes]")
    documented = {}
    for line in doc.splitlines():
        m = re.match(r"\|\s*`([A-Z0-9_]+)`\s*\|\s*([A-Z/ ]+?)\s*\|", line)
        if m:
            documented[m.group(1)] = {s.strip() for s in m.group(2).split("/")}
    check("the docs carry a finding-code table", len(documented) >= 10,
          f"{len(documented)} rows parsed")

    registry = set(cw.FINDING_CODES)
    missing = sorted(registry - set(documented))
    extra = sorted(set(documented) - registry)
    check("every registered code is documented", not missing,
          f"undocumented: {missing}")
    check("every documented code is registered", not extra,
          f"not in FINDING_CODES: {extra}")

    for code, sevs in sorted(documented.items()):
        if code not in cw.FINDING_CODES:
            continue
        val = cw.FINDING_CODES[code]
        actual = set(val) if isinstance(val, tuple) else {val}
        check(f"severity matches for {code}", actual == sevs,
              f"code says {sorted(actual)}, docs say {sorted(sevs)}")

    # A registry entry nothing emits is a lie by omission: it tells an
    # operator a finding exists that can never appear.
    for code in sorted(registry):
        check(f"{code} is emitted somewhere in certwatch.py",
              src.count(f'"{code}"') >= 2,
              "only the registry entry -- no call site")


def test_constants(doc, src):
    print("[constants and defaults]")
    check("documented Chrome/Edge cutoff matches P256_CUTOFF_DEFAULT",
          cw.P256_CUTOFF_DEFAULT.startswith("2027-03-15")
          and "2027-03-15" in doc,
          cw.P256_CUTOFF_DEFAULT)
    check("documented Windows root cutoff matches WINDOWS_ROOT_CUTOFF",
          cw.WINDOWS_ROOT_CUTOFF == "2027-02-23" and "2027-02-23" in doc,
          cw.WINDOWS_ROOT_CUTOFF)
    m = re.search(r"\*\*(\d+)\*\* P-256 intermediates reach", doc)
    if m:
        check("the CCADB figure in the docs matches the build_chain docstring",
              m.group(1) in (cw.build_chain.__doc__ or ""),
              f"docs say {m.group(1)}")
    else:
        skip("CCADB figure cross-check", "no such claim found in the docs")
    for n in re.findall(r"depth of (\d+)", doc) or []:
        check("documented chain depth matches MAX_CHAIN_DEPTH",
              int(n) == cw.MAX_CHAIN_DEPTH, f"docs {n}, code "
              f"{cw.MAX_CHAIN_DEPTH}")
    m = re.search(r"Default port set: ([0-9, ]+)", doc)
    if m:
        want = [int(x) for x in m.group(1).replace(" ", "").split(",") if x]
        check("documented default port set matches DEFAULT_PORTS",
              want == list(cw.DEFAULT_PORTS)[:len(want)],
              f"docs {want[:6]}... code {list(cw.DEFAULT_PORTS)[:6]}...")
    else:
        skip("default port set", "not stated in the docs")


def test_cli(doc, src):
    print("[CLI flags]")
    flags_doc = set(re.findall(r"\|\s*`(--[a-z0-9-]+)`", doc))
    flags_src = set(re.findall(r'add_argument\(\s*"(--[a-z0-9-]+)"', src)) | \
        set(re.findall(r'add_argument\("-\w",\s*"(--[a-z0-9-]+)"', src))
    check("the docs document some CLI flags", len(flags_doc) >= 5,
          f"{len(flags_doc)} found")
    unknown = sorted(flags_doc - flags_src)
    check("every documented flag exists in the parser", not unknown,
          f"documented but absent: {unknown}")
    # defaults stated in the flag table
    for flag, val in re.findall(
            r"\|\s*`(--[a-z0-9-]+)`\s*\|\s*([^|]+?)\s*\|", doc):
        if flag == "--p256-cutoff" and val not in ("", "-"):
            check("documented --p256-cutoff default matches the code",
                  val.strip() == cw.P256_CUTOFF_DEFAULT,
                  f"docs {val.strip()!r} code {cw.P256_CUTOFF_DEFAULT!r}")


def test_bundled_store(doc):
    print("[bundled root store]")
    st = cw.RootStore.load(None)
    if not st.path:
        skip("bundled store claims", "no bundled store present on this host")
        return
    m = re.search(r"Chrome Root Store\*{0,2} \(v(\d+), (\d+) roots", doc)
    if not m:
        skip("store version/count claim", "not stated in the docs")
    else:
        check("documented store version matches the bundled store",
              int(m.group(1)) == st.version,
              f"docs v{m.group(1)}, store v{st.version}")
        check("documented root count matches the bundled store",
              int(m.group(2)) == st.count,
              f"docs {m.group(2)}, store {st.count}")
    # the P-256 claim, recomputed rather than trusted
    m2 = re.search(r"exactly (\d+) of them P-256", doc)
    if m2:
        from cryptography.hazmat.primitives.asymmetric import ec
        n = 0
        certs = []
        for subj, lst in (st.by_subject or {}).items():
            certs.extend(lst)
        for c in certs:
            try:
                k = c.public_key()
                if isinstance(k, ec.EllipticCurvePublicKey) and \
                        k.curve.name == "secp256r1":
                    n += 1
            except Exception:
                pass
        check("the documented P-256 root count is the real one",
              n == int(m2.group(1)), f"docs {m2.group(1)}, measured {n}")
    else:
        skip("P-256 root count", "not stated in the docs")
    # the non-positive-serial claim, bundled half only (the system-root half
    # is host-dependent and is labelled as measured, not asserted)
    m3 = re.search(r"(\d+) of (\d+) Chrome Root Store roots carry a\s+serial",
                   doc)
    if m3:
        from cryptography import x509
        certs = []
        for subj, lst in (st.by_subject or {}).items():
            certs.extend(lst)
        nonpos = sum(1 for c in certs if c.serial_number <= 0)
        check("the documented non-positive-serial count is the real one",
              nonpos == int(m3.group(1)) and st.count == int(m3.group(2)),
              f"docs {m3.group(1)}/{m3.group(2)}, measured {nonpos}/"
              f"{st.count}")
    else:
        skip("non-positive-serial claim", "not stated in the docs")


def test_gate_behaviour(doc):
    """Re-measure the gate table's SHAPE rather than trust its numbers.

    The absolute counts depend on how a stream is cut into segments, so they
    are not asserted. What must hold is the structure the gates are justified
    by: both gates together produce no false alarm on a good chain, and the
    length gate alone does not -- reordering still leaks. If that second half
    ever stops being true, gate 1 has stopped earning its place and the docs
    should say so.
    """
    print("[gate behaviour, re-measured]")
    try:
        import certwatch_selftest as st
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
    except Exception as e:
        skip("gate behaviour", f"harness unavailable: {e}")
        return
    import logging
    import random
    logging.disable(logging.CRITICAL)
    good = st.make_cert(cn="v.example.com", sans=("v.example.com",))
    inter = st.make_cert(cn="vi.example.com", sans=("vi.example.com",),
                         is_ca=True)
    blob = st.tls_record(st.server_hello() + st.certificate_msg([good, inter]))
    rnd = random.Random(20261225)
    both = lenonly = 0
    N = 300
    for _ in range(N):
        k = rnd.randrange(2, 6)
        cuts = sorted(rnd.sample(range(1, len(blob)), k - 1))
        segs, prev, seq = [], 0, 1000
        for c in list(cuts) + [len(blob)]:
            segs.append((seq + prev, blob[prev:c]))
            prev = c
        i = rnd.randrange(len(segs) - 1)
        segs[i], segs[i + 1] = segs[i + 1], segs[i]        # swap
        t, col = st.new_tracker()
        snf = cw.Sniffer(t)
        for sq, data in segs:
            snf._handle(Ether()/IP(src=st.SRV, dst=st.CLI) /
                        TCP(sport=st.SPORT, dport=st.CPORT, seq=sq)/data)
        if "LEAF_UNPARSEABLE" in st._codes(col):
            both += 1
        body = _cert_body(b"".join(d for _, d in segs))
        if body is not None:
            ders = cw.parse_certificate_msg(body)
            if ders and cw.leaf_error(ders[0]) is not None \
                    and cw.cert_list_ok(body):
                lenonly += 1
    check("both gates: no false alarm on a damaged good chain", both == 0,
          f"{both} of {N} reordered streams fired")
    check("the length gate alone is not sufficient (gate 1 earns its place)",
          lenonly > 0,
          f"{lenonly} of {N} would fire on the length gate alone -- if this "
          f"is 0, gate 1 is no longer justified by measurement")
    if "both gates" in doc:
        check("the docs record the gate table", "| 0 |" in doc or "| 0 |" in
              doc.replace("  ", " "))


def test_tiers(doc):
    print("[advertised files]")
    for rel in sorted(set(re.findall(r"`(python/[a-z0-9_]+\.py)`", doc))):
        p = os.path.join(os.path.dirname(HERE), rel)
        check(f"advertised file exists: {rel}", os.path.exists(p), p)
    for rel in sorted(set(re.findall(r"`(python/data/[a-z0-9_.]+)`",
                                        doc))):
        p = os.path.join(os.path.dirname(HERE), rel)
        if not os.path.exists(p):
            skip(f"advertised data file: {rel}",
                 "not bundled in this checkout")
        else:
            check(f"advertised data file exists: {rel}", True)


def run():
    print("=" * 64)
    print("certwatch documentation verifier")
    print("=" * 64)
    if not os.path.exists(DOC):
        print(f"docs not found at {DOC}")
        return 1
    doc, src = doc_text(), src_text()
    test_finding_codes(doc, src)
    test_constants(doc, src)
    test_cli(doc, src)
    test_bundled_store(doc)
    test_gate_behaviour(doc)
    test_tiers(doc)
    print("-" * 64)
    total = _PASS + _FAIL
    print(f"RESULT: {_PASS}/{total} passed"
          + (f", {_SKIP} skipped" if _SKIP else ""))
    print("=" * 64)
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(run())
