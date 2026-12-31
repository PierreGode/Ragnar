#!/usr/bin/env python3
"""Bite harness for ipsecwatch: inject one known regression at a time, run the
tiers, record which ones caught it, restore, repeat.

Baseline guards, each of which exists because a run without it has lied before:
  * a pristine copy on disk, restored at the START of every run, because a
    harness killed mid-mutation cannot clean up after itself (LESSON AI);
  * the exact clean baseline asserted before anything is mutated;
  * every tree byte compared against the pristine copy at the end;
  * __pycache__ dropped after every write and every restore, because a mutation
    that preserves byte length and is undone inside the same second leaves
    stale bytecode that the next run happily reuses (LESSON AM).

  python3 ipsecwatch_bite.py              # every mutation
  python3 ipsecwatch_bite.py --from 8     # resume; the baseline is re-verified
  python3 ipsecwatch_bite.py --only 3     # one mutation
  python3 ipsecwatch_bite.py --refresh    # re-take the pristine copy first
"""
import argparse
import atexit
import os
import re
import shutil
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))        # .../python
ROOT = os.path.dirname(HERE)                             # repo root
PRISTINE = os.path.join(HERE, ".ipsecwatch_pristine")

PKG = os.path.join("python", "ipsecwatch")
UNIT = os.path.join("scripts", "ipsecwatch@.service")
TESTS = os.path.join("tests", "test_ipsecwatch.py")
FILES = [
    os.path.join(PKG, "ike_constants.py"),
    os.path.join(PKG, "ike_detectors.py"),
    os.path.join(PKG, "ike_parser.py"),
    os.path.join(PKG, "ipsecwatch.py"),
    "network_diagnostics.py",
    UNIT,
    TESTS,
    os.path.join("docs", "nettools.md"),
]


def full(rel):
    return os.path.join(ROOT, rel)


CONST = os.path.join(PKG, "ike_constants.py")
DET = os.path.join(PKG, "ike_detectors.py")
MOD = os.path.join(PKG, "ipsecwatch.py")
PARSER = os.path.join(PKG, "ike_parser.py")
ND = "network_diagnostics.py"

ALL = ("self", "tests", "inapp")
FAST = ("self", "tests")

# (name, file, old, new, tiers to run)
MUTATIONS = [
    # ---- the DH group registry -------------------------------------------
    ("groups 23 and 24 dropped from the weak set", CONST,
     "DH_GROUPS_WEAK = {1, 2, 5, 22, 23, 24, 25, 26}",
     "DH_GROUPS_WEAK = {1, 2, 5, 22, 25, 26}", ALL),
    ("group 24 counted as strong again", CONST,
     "DH_GROUPS_STRONG = {14, 15, 16, 17, 18, 19, 20, 21, 28, 29, 30, 31, 32}",
     "DH_GROUPS_STRONG = {14, 15, 16, 17, 18, 19, 20, 21, 24, 28, 29, 30, 31, 32}",
     FAST),
    ("the small-subgroup set emptied", CONST,
     "DH_GROUPS_SMALL_SUBGROUP = {23, 24}",
     "DH_GROUPS_SMALL_SUBGROUP = set()", FAST),
    ("the small-subgroup set widened to swallow group 14", CONST,
     "DH_GROUPS_SMALL_SUBGROUP = {23, 24}",
     "DH_GROUPS_SMALL_SUBGROUP = {14, 23, 24}", FAST),
    ("the D(HE)at pair widened into the RFC 5114 groups", CONST,
     "DH_GROUPS_DHEATER = {1, 2}", "DH_GROUPS_DHEATER = {1, 2, 23, 24}", FAST),
    # ---- the detectors ----------------------------------------------------
    ("the small-subgroup exclusion removed from the downgrade rule", DET,
     "selected_weak = groups & (DH_GROUPS_WEAK - DH_GROUPS_SMALL_SUBGROUP)",
     "selected_weak = groups & DH_GROUPS_WEAK", FAST),
    ("the downgrade rule widened to every weak pick regardless of offer", DET,
     "        offered_strong = self._initiator_offered.get(key)\n"
     "        if not offered_strong:\n            return []",
     "        offered_strong = self._initiator_offered.get(key) or {14}", FAST),
    ("the RFC 5114 alert text branch removed", DET,
     "            if g in DH_GROUPS_SMALL_SUBGROUP:",
     "            if False:", FAST),
    # ---- CVE labelling ----------------------------------------------------
    ("the Logjam label put back on groups 23 and 24", ND,
     "_IPSEC_NO_LOGJAM_GROUPS = frozenset((23, 24))",
     "_IPSEC_NO_LOGJAM_GROUPS = frozenset()", FAST),
    ("the group-aware CVE mapper bypassed", ND,
     "'cves': _ipsec_cves_for(code, f),",
     "'cves': _IPSEC_CVES.get(code, []),", FAST),
    # ---- the capture path -------------------------------------------------
    ("the VLAN tag walk disabled", MOD,
     "    while ethertype in VLAN_TPIDS and tags < 2:",
     "    while ethertype in VLAN_TPIDS and tags < 0:", FAST),
    ("the VLAN walk limited to a single tag", MOD,
     "    while ethertype in VLAN_TPIDS and tags < 2:",
     "    while ethertype in VLAN_TPIDS and tags < 1:", FAST),
    ("the QinQ and legacy S-tag TPIDs dropped", MOD,
     "VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)", "VLAN_TPIDS = (0x8100,)", FAST),
    ("the VLAN walk's short-frame guard removed", MOD,
     "        if len(frame) < offset + 4:\n            return None",
     "        if False:\n            return None", FAST),
    ("the IPv6 extension headers dropped from the advertised filter", MOD,
     "_IKE_BPF = ('(udp port 500 or udp port 4500 or (ip6 and '\n"
     "            '(ip6[6] = 0 or ip6[6] = 43 or ip6[6] = 44 or ip6[6] = 60)))')",
     "_IKE_BPF = '(udp port 500 or udp port 4500)'", FAST),
    ("the backend capture filter narrowed back to plain UDP", ND,
     "_IPSEC_IKE_BPF = ('(udp port 500 or udp port 4500 or (ip6 and '\n"
     "                  '(ip6[6] = 0 or ip6[6] = 43 or ip6[6] = 44 or ip6[6] = 60)))')",
     "_IPSEC_IKE_BPF = '(udp port 500 or udp port 4500)'", ("tests",)),
    ("the backend filter's double-tag level removed", ND,
     "_IPSEC_BPF = '%s or (vlan and (%s or (vlan and %s)))' % (\n"
     "    _IPSEC_IKE_BPF, _IPSEC_IKE_BPF, _IPSEC_IKE_BPF)",
     "_IPSEC_BPF = '%s or (vlan and %s)' % (_IPSEC_IKE_BPF, _IPSEC_IKE_BPF)",
     ("tests",)),
    # ---- parser hygiene ---------------------------------------------------
    ("the NAT-T marker stripped unconditionally again", PARSER,
     "    on_natt = (sport == IKE_NATT_PORT or dport == IKE_NATT_PORT)",
     "    on_natt = True", FAST),
    ("the IPv6 extension-header walk removed from the decoder", MOD,
     "    while next_hdr in EXT_HDRS and offset + 2 <= len(data):",
     "    while False:", FAST),
    # ---- the unit ---------------------------------------------------------
    ("the unit's capability set widened", UNIT,
     "CapabilityBoundingSet=CAP_NET_RAW",
     "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN", ("tests",)),
    ("the unit's self-test gate removed", UNIT,
     "ExecStartPre=/usr/bin/python3 /home/ragnar/Ragnar/python/ipsecwatch/ipsecwatch.py --self-test",
     "# gate removed", ("tests",)),
    ("the unit's StartLimit moved into [Service] where systemd ignores it", UNIT,
     "StartLimitIntervalSec=60\nStartLimitBurst=5",
     "# moved below\n", ("tests",)),
    ("the unit's report path dropped", UNIT,
     "    --iface %I --json /var/lib/ragnar/ipsecwatch-%i.json",
     "    --iface %I", ("tests",)),
    ("W^X turned off in the unit", UNIT,
     "MemoryDenyWriteExecute=yes", "MemoryDenyWriteExecute=no", ("tests",)),
    ("the report written without the atomic rename", MOD,
     "        os.replace(tmp, path)", "        shutil_copy_placeholder = None",
     ("tests",)),
    ("the unit's IP deny removed", UNIT,
     "\nIPAddressDeny=any", "\n#IPAddressDeny=any", ("tests",)),
]

# tier -> (argv relative to ROOT, regex capturing got/total)
TIERS = {
    "self": ([sys.executable, os.path.join(PKG, "ipsecwatch.py"), "--self-test"],
             r"ipsecwatch self-test: (\d+)/(\d+)"),
    "tests": ([sys.executable, TESTS], r"ipsecwatch tests: (\d+)/(\d+)"),
    "inapp": ([sys.executable, "-c",
               "import json,network_diagnostics as nd;"
               "r=nd._ipsec_selftest();"
               "p=len([s for s in r['scenarios'] if s['pass']]);"
               "print('in-app: %d/%d' % (p, len(r['scenarios'])))"],
              r"in-app: (\d+)/(\d+)"),
}


def drop_pycache():
    for root, dirs, _ in os.walk(ROOT):
        if ".git" in root:
            continue
        for name in list(dirs):
            if name == "__pycache__":
                shutil.rmtree(os.path.join(root, name), ignore_errors=True)
                dirs.remove(name)


def snapshot(refresh=False):
    if refresh:
        shutil.rmtree(PRISTINE, ignore_errors=True)
    if os.path.isdir(PRISTINE):
        return
    for rel in FILES:
        dst = os.path.join(PRISTINE, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(full(rel), dst)


def restore():
    for rel in FILES:
        src = os.path.join(PRISTINE, rel)
        if os.path.exists(src):
            shutil.copy2(src, full(rel))
    drop_pycache()


def identical():
    for rel in FILES:
        p = os.path.join(PRISTINE, rel)
        if not os.path.exists(p):
            continue
        with open(p, "rb") as a, open(full(rel), "rb") as b:
            if a.read() != b.read():
                return rel
    return None


def tier(name, timeout=600):
    argv, pat = TIERS[name]
    try:
        r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, None, "timeout"
    m = re.search(pat, r.stdout)
    if not m:
        return None, None, (r.stdout + r.stderr)[-200:]
    return int(m.group(1)), int(m.group(2)), ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="start", type=int, default=1)
    ap.add_argument("--only", type=int)
    ap.add_argument("--refresh", action="store_true",
                    help="take a fresh pristine copy of the working tree first")
    a = ap.parse_args()
    snapshot(a.refresh)
    restore()
    atexit.register(restore)
    signal.signal(signal.SIGTERM, lambda *_: (restore(), sys.exit(1)))

    baseline = {}
    for name in TIERS:
        got, total, err = tier(name)
        if got is None or got != total:
            print("baseline is not clean: %s %s"
                  % (name, err or "%s/%s" % (got, total)))
            return 2
        baseline[name] = (got, total)
    print("baseline clean: " + ", ".join("%s %d/%d" % (k, v[0], v[1])
                                         for k, v in baseline.items()))

    caught, escaped = 0, []
    ran = 0
    for i, (name, rel, old, new, tiers) in enumerate(MUTATIONS, 1):
        if i < a.start or (a.only and i != a.only):
            continue
        ran += 1
        if not tiers:
            # Deliberately unguarded: recorded so the gap is visible rather than
            # quietly absent. Nothing in the suite reads these, by design.
            print("%2d UNGUARDED %-56s (no tier reads this)" % (i, name))
            escaped.append(name + " (no tier covers it)")
            continue
        path = full(rel)
        with open(path) as fh:
            text = fh.read()
        if text.count(old) != 1:
            print("%2d SKIP %s (anchor appears %d times)" % (i, name, text.count(old)))
            escaped.append(name + " (anchor miss)")
            continue
        with open(path, "w") as fh:
            fh.write(text.replace(old, new))
        drop_pycache()
        moved, broken = [], []
        for t in tiers:
            got, total, err = tier(t)
            if got is None:
                broken.append(t)
            elif got < baseline[t][0]:
                moved.append("%s %d/%d" % (t, got, total))
        restore()
        if broken and not moved:
            print("%2d BROKEN %s (%s did not run: mutation hygiene, not a catch)"
                  % (i, name, ",".join(broken)))
            escaped.append(name + " (tier crashed)")
            continue
        if moved:
            caught += 1
            print("%2d CAUGHT %-56s %s" % (i, name, ", ".join(moved)))
        else:
            print("%2d ESCAPED %-55s (tiers run: %s)" % (i, name, ",".join(tiers)))
            escaped.append(name)

    bad = identical()
    if bad:
        print("the tree does not match the pristine copy: %s" % bad)
        return 2
    print("tree matches the pristine copy")
    print("ipsecwatch bite: %d/%d caught" % (caught, ran))
    for e in escaped:
        print("  escaped: %s" % e)
    return 1 if escaped else 0


if __name__ == "__main__":
    sys.exit(main())
