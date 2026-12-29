#!/usr/bin/env python3
"""Bite harness: inject one known regression at a time, run the tiers, record which
ones caught it, restore, repeat.

Baseline guards, each of which exists because a run without it has lied before:
  * a pristine copy on disk, restored at the START of every run, because a harness
    killed mid-mutation cannot clean up after itself (LESSON AI);
  * the exact clean baseline asserted before anything is mutated;
  * every tree byte compared against the pristine copy at the end;
  * __pycache__ dropped after every write and every restore, because a mutation that
    preserves byte length and is undone inside the same second leaves stale bytecode
    that the next run happily reuses (LESSON AM).

  python3 sambaguard_bite.py            # every mutation
  python3 sambaguard_bite.py --from 8   # resume; the baseline is re-verified first
"""
import argparse
import atexit
import os
import re
import shutil
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PRISTINE = os.path.join(HERE, ".pristine")
UNIT = os.path.join("scripts", "sambaguard@.service")
FILES = ["sambaguard.py", "sambaguard_fixtures.py", "sambaguard_selftest.py",
         "sambaguard_xcheck.py", "sambaguard_replay.py", "sambaguard_lab.py",
         "sambaguard_verify.py", "README.md", UNIT]


# The two companion files sit beside the module in the standalone delivery and in
# sibling trees in the repo, where the module is in python/.
UP = os.path.dirname(HERE)
ELSEWHERE = {UNIT: os.path.join(UP, UNIT),
             "README.md": os.path.join(UP, "docs", "sambaguard.md")}


def full(rel):
    """Where this file actually is, whichever layout the tree is in."""
    here = os.path.join(HERE, rel)
    alt = ELSEWHERE.get(rel)
    if not os.path.exists(here) and alt and os.path.exists(alt):
        return alt
    return here

# (name, file, old, new, tiers to run)
FAST = ("self", "replay", "verify")
MUTATIONS = [
    ("the status length the tail is measured from", "sambaguard.py",
     "SVCCTL_STATUS_BYTES = 36", "SVCCTL_STATUS_BYTES = 32", FAST + ("xcheck",)),
    ("the tail counted from the start of the buffer", "sambaguard.py",
     "    tail = buf[SVCCTL_STATUS_BYTES:]", "    tail = buf[0:]", FAST + ("xcheck", "lab")),
    ("the cut-off first fragment discarded again", "sambaguard.py",
     "    partial = count > available", "    partial = count > available\n    if partial:\n"
     "        return None", FAST + ("lab",)),
    ("the path-separator check dropped", "sambaguard.py",
     '        if "/" in n:', '        if "\\x00" in n:', FAST + ("lab",)),
    ("the dotdot check dropped", "sambaguard.py",
     '        if n == "..":', '        if n == "\\x00..":', FAST + ("lab",)),
    ("a backslash treated as a path separator", "sambaguard.py",
     '        if "/" in n:', '        if "/" in n or "\\\\" in n:', FAST + ("lab",)),
    ("the private attribute name misspelt", "sambaguard.py",
     'AFPINFO_EA_NETATALK = "org.netatalk.Metadata"',
     'AFPINFO_EA_NETATALK = "org.netatalk.metadata"', FAST + ("xcheck", "lab")),
    ("the LDAP cap raised past the wrap region", "sambaguard.py",
     "LDAP_SERVER_MAX_MSG = 256 * 1024 * 1024", "LDAP_SERVER_MAX_MSG = 8 * 1024 * 1024 * 1024",
     FAST),
    ("the LDAP response tag off by one", "sambaguard.py",
     "LDAP_TAG_EXTENDED_RESPONSE = 0x78", "LDAP_TAG_EXTENDED_RESPONSE = 0x77", FAST),
    ("the DomainGuid half of the netlogon rule dropped", "sambaguard.py",
     "        if not (wants_netlogon and by_guid):", "        if not wants_netlogon:", FAST),
    ("the Kerberos length limit raised", "sambaguard.py",
     "KRB_TCP_MAX = 4 * 1024 * 1024", "KRB_TCP_MAX = 64 * 1024 * 1024", FAST),
    ("every truncation guard removed from the padata walk", "sambaguard.py",
     'CLAMPED = {"over", "indef", "wide"}', 'CLAMPED = set()', FAST + ("xcheck",)),
    ("an unknown CHOICE tag treated as malformed", "sambaguard.py",
     '    if tag != 0xA0:\n        return "other-choice", "CHOICE tag 0x%02x is not '
     'armored-data [0]" % tag',
     '    if tag != 0xA0:\n        return "malformed", "CHOICE tag 0x%02x is not '
     'armored-data [0]" % tag', FAST + ("xcheck",)),
    ("the TSIG size compared with the record instead of the message", "sambaguard.py",
     '        if r["uncompressed_size"] <= len(body):',
     '        if r["uncompressed_size"] <= r["on_wire_size"]:', FAST + ("xcheck",)),
    ("the Spotlight count bound loosened", "sambaguard.py",
     "        if typ in SL_ARRAY_TYPES and count < 1:",
     "        if typ in SL_ARRAY_TYPES and count < 0:", FAST),
    ("the magic trusted as an endianness marker", "sambaguard.py",
     '    e = ">" if blob[:8] == SL_MAGIC_BE else "<"', '    e = ">"', FAST + ("lab",)),
    ("the blob read from its array header instead of its data", "sambaguard.py",
     "        at = i + 12", "        at = i + 8", FAST + ("lab",)),
    ("the fallback blob locator removed", "sambaguard.py",
     "    for at in range(0, max(0, n - 24), 4):", "    for at in range(0, 0, 4):", FAST),
    ("the VLAN tag walk removed", "sambaguard.py",
     "        while et in VLAN_TPIDS and tags < 2:", "        while et in VLAN_TPIDS and tags < 0:",
     FAST),
    ("the payload trimmed to the frame instead of the declared length", "sambaguard.py",
     "        end = min(len(buf), off + tot) if tot >= ihl else len(buf)",
     "        end = len(buf)", FAST + ("xcheck",)),
    ("the brackets dropped from IPv6 endpoints", "sambaguard.py",
     '    return "[%s]:%d" % (ip, port) if af == 6 else "%s:%d" % (ip, port)',
     '    return "%s:%d" % (ip, port)', FAST),
    ("the one-finding-per-event latch removed", "sambaguard.py",
     "            if last is not None and ts - last < self.cooldown:\n                return None",
     "            if False:\n                return None", FAST),
    ("an ASN.1 INTEGER read unsigned again", "sambaguard.py",
     '    return int.from_bytes(buf[vstart:vend], "big", signed=True)',
     '    return int.from_bytes(buf[vstart:vend], "big")', FAST + ("xcheck",)),
    ("a documented severity changed", "README.md",
     "| SMG-005 | HIGH |", "| SMG-005 | MEDIUM |", FAST),
    ("a documented code removed", "README.md",
     "| SMG-051 | INFO |", "| SMG-052 | INFO |", FAST),
    ("the unit's IP deny removed", os.path.join("scripts", "sambaguard@.service"),
     "\nIPAddressDeny=any", "\n#IPAddressDeny=any", FAST),
    ("the unit's capability set widened", os.path.join("scripts", "sambaguard@.service"),
     "CapabilityBoundingSet=CAP_NET_RAW", "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN",
     FAST),
]

TIERS = {
    "self": ("sambaguard_selftest.py", (), r"self-test: (\d+)/(\d+)"),
    "xcheck": ("sambaguard_xcheck.py", (), r"cross-check: (\d+)/(\d+)"),
    "replay": ("sambaguard_replay.py", (), r"replay: (\d+)/(\d+)"),
    "lab": ("sambaguard_lab.py", (), r"lab: (\d+)/(\d+)"),
    "verify": ("sambaguard_verify.py", ("--fast",), r"verifier: (\d+)/(\d+)"),
}


def drop_pycache():
    for root, dirs, _ in os.walk(HERE):
        for name in list(dirs):
            if name == "__pycache__":
                shutil.rmtree(os.path.join(root, name), ignore_errors=True)
                dirs.remove(name)


def snapshot(refresh=False):
    """The pristine copy is what every run restores to. It has to be refreshed
    whenever the working tree changes for a real reason, or a run silently measures
    the previous version of the module."""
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
        with open(os.path.join(PRISTINE, rel), "rb") as a, open(full(rel), "rb") as b:
            if a.read() != b.read():
                return rel
    return None


def tier(name, timeout=1800):
    script, args, pat = TIERS[name]
    r = subprocess.run([sys.executable, script] + list(args), cwd=HERE,
                       capture_output=True, text=True, timeout=timeout)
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
    for name in ("self", "replay", "verify", "xcheck", "lab"):
        got, total, err = tier(name)
        if got is None or got != total:
            print("baseline is not clean: %s %s" % (name, err or "%s/%s" % (got, total)))
            return 2
        baseline[name] = (got, total)
    print("baseline clean: " + ", ".join("%s %d/%d" % (k, v[0], v[1])
                                         for k, v in baseline.items()))

    caught, escaped = 0, []
    for i, (name, rel, old, new, tiers) in enumerate(MUTATIONS, 1):
        if i < a.start or (a.only and i != a.only):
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
            print("%2d CAUGHT %-62s %s" % (i, name, ", ".join(moved)))
        else:
            print("%2d ESCAPED %-61s (tiers run: %s)" % (i, name, ",".join(tiers)))
            escaped.append(name)
    bad = identical()
    if bad:
        print("the tree does not match the pristine copy: %s" % bad)
        return 2
    print("tree matches the pristine copy")
    ran = len([1 for i, _ in enumerate(MUTATIONS, 1)
               if i >= a.start and (not a.only or i == a.only)])
    print("sambaguard bite: %d/%d caught" % (caught, ran))
    for e in escaped:
        print("  escaped: %s" % e)
    return 1 if escaped else 0


if __name__ == "__main__":
    sys.exit(main())
