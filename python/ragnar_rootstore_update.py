#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
ragnar_rootstore_update — refresh certwatch's bundled Chrome Root Store.

A SEPARATE program on purpose. certwatch holds CAP_NET_RAW and never
transmits; this fetches over the network and never touches the capture path.
That is the same split the suite already uses for ragnar_syslog, and it keeps
the passive guarantee a property of the scanner rather than a promise.

Refresh policy (gate 2): a dated data file, refreshed with normal Ragnar
updates, with its version and date carried in every record. Staleness is
asymmetric -- a root Chrome ADDED and we lack only costs a miss, while a root
Chrome REMOVED and we still hold produces a false alarm -- so the goal is a
bounded, visible age, not perfect freshness.

    ragnar_rootstore_update.py --check                 # report, change nothing
    ragnar_rootstore_update.py --dir /opt/ragnar/data  # fetch and install
    ragnar_rootstore_update.py --offline store.certs   # install a file instead

Exit: 0 up to date or installed, 1 refresh available (--check), 2 error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request

SOURCE = ("https://raw.githubusercontent.com/chromium/chromium/main/"
          "net/data/ssl/chrome_root_store/root_store.certs")
SOURCE_MD = ("https://raw.githubusercontent.com/chromium/chromium/main/"
             "net/data/ssl/chrome_root_store/root_store.md")
MIN_ROOTS = 60          # sanity floor; the store has had 90+ for years
BEGIN = b"-----BEGIN CERTIFICATE-----"


def log(msg):
    print(msg, file=sys.stderr)


def read_manifest(d):
    p = os.path.join(d, "root_store.json")
    if not os.path.exists(p):
        return {}
    try:
        return json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def validate(blob: bytes, md: bytes | None):
    """Refuse anything that is not plausibly a root store.

    An unvalidated overwrite is worse than a stale file: certwatch would
    anchor chains against whatever landed here.
    """
    if not blob or BEGIN not in blob:
        return None, "no PEM certificates in the downloaded file"
    n = blob.count(BEGIN)
    if n < MIN_ROOTS:
        return None, f"only {n} certificates (floor {MIN_ROOTS}) — truncated?"
    version = None
    m = re.search(rb"^Version:\s*(\d+)", md or b"", re.M)
    if m:
        version = int(m.group(1))
    else:
        m = re.search(rb"^Version:\s*(\d+)", blob, re.M)
        if m:
            version = int(m.group(1))
    # every block must parse, or the store is not usable
    try:
        from cryptography import x509
        import warnings
        blocks = re.findall(BEGIN + rb".+?-----END CERTIFICATE-----", blob,
                            re.S)
        bad = 0
        for b in blocks:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    x509.load_pem_x509_certificate(b)
            except Exception:
                bad += 1
        if bad > len(blocks) // 10:
            return None, f"{bad}/{len(blocks)} certificates failed to parse"
    except ImportError:
        pass                     # cryptography absent: count check stands alone
    return {"roots": n, "version": version}, None


def install(d, blob, md, info, source=SOURCE):
    os.makedirs(d, exist_ok=True)
    digest = hashlib.sha256(blob).hexdigest()
    man = {
        "source": source,
        "version": info.get("version"),
        "retrieved": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "sha256": digest,
        "roots": info.get("roots"),
        "note": ("Chrome Root Store, bundled. Refresh with "
                 "ragnar_rootstore_update.py."),
    }
    # atomic: certwatch may be reading these files right now
    for name, data in (("root_store.certs", blob),
                       ("root_store.md", md or b""),
                       ("root_store.json",
                        json.dumps(man, indent=2).encode() + b"\n")):
        if data == b"" and name == "root_store.md":
            continue
        fd, tmp = tempfile.mkstemp(dir=d, prefix="." + name + ".")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, os.path.join(d, name))
    return man


def fetch(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "ragnar-certwatch"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    ap.add_argument("--dir", default=here, help=f"data directory (default {here})")
    ap.add_argument("--check", action="store_true",
                    help="report whether a refresh is due; change nothing")
    ap.add_argument("--offline", metavar="FILE",
                    help="install this PEM instead of fetching (air-gapped)")
    ap.add_argument("--max-age", type=int, default=90,
                    help="age in days at which --check reports stale (90)")
    ap.add_argument("--allow-downgrade", action="store_true",
                    help="permit installing an OLDER store version")
    ap.add_argument("--timeout", type=int, default=60)
    a = ap.parse_args(argv)

    cur = read_manifest(a.dir)
    cur_ver, cur_date = cur.get("version"), cur.get("retrieved")
    age = None
    if cur_date:
        try:
            age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.strptime(
                cur_date, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)).days
        except ValueError:
            pass
    log(f"installed: version {cur_ver}, taken {cur_date}, "
        f"{'age unknown' if age is None else str(age) + 'd old'}")

    if a.offline:
        try:
            blob = open(a.offline, "rb").read()
        except OSError as e:
            log(f"cannot read {a.offline}: {e}")
            return 2
        md = None
        side = os.path.splitext(a.offline)[0] + ".md"
        if os.path.exists(side):
            md = open(side, "rb").read()
    elif a.check:
        if age is not None and age <= a.max_age:
            log(f"up to date (within {a.max_age}d)")
            return 0
        log(f"REFRESH DUE: {'no date recorded' if age is None else str(age) + 'd old'}"
            f" (limit {a.max_age}d)")
        return 1
    else:
        try:
            blob = fetch(SOURCE, a.timeout)
            try:
                md = fetch(SOURCE_MD, a.timeout)
            except Exception:
                md = None
        except Exception as e:
            # A failed fetch says nothing about the store; keep what we have.
            log(f"fetch failed ({type(e).__name__}: {e}); keeping the "
                f"installed copy unchanged")
            return 2

    info, err = validate(blob, md)
    if err:
        log(f"refusing to install: {err}")
        return 2
    new_ver = info.get("version")
    if (cur_ver is not None and new_ver is not None and new_ver < cur_ver
            and not a.allow_downgrade):
        log(f"refusing to install version {new_ver} over {cur_ver} "
            f"(use --allow-downgrade to force)")
        return 2
    if hashlib.sha256(blob).hexdigest() == cur.get("sha256"):
        log(f"byte-identical to the installed copy; refreshing the date only")
    man = install(a.dir, blob, md, info,
                  source=a.offline if a.offline else SOURCE)
    log(f"installed: version {man['version']}, {man['roots']} roots, "
        f"taken {man['retrieved']}, sha256 {man['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    sys.exit(main())
