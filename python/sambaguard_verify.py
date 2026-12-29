#!/usr/bin/env python3
"""README and unit verifier. Every claim is checked against the module source, the
systemd unit, or by re-running the behaviour the claim describes (LESSON Y), never by
grepping prose. Set comparisons run both ways, so an undocumented code and a stale
table entry both fail.

  python3 sambaguard_verify.py          # everything, including the slow tiers
  python3 sambaguard_verify.py --fast   # skips them, and says which
"""
import argparse
import os
import re
import subprocess
import sys

import sambaguard as S

HERE = os.path.dirname(os.path.abspath(__file__))
OK, BAD = [], []


def ck(name, ok, detail=""):
    (OK if ok else BAD).append(name)
    print("%-4s %s%s" % ("ok" if ok else "FAIL", name, "" if ok else "   " + detail))


def read(name):
    with open(os.path.join(HERE, name)) as fh:
        return fh.read()


# The doc and the unit sit beside the module in the standalone delivery and in sibling
# trees in the repo, where the module is in python/.
ELSEWHERE = {"README.md": os.path.join(os.path.dirname(HERE), "docs", "sambaguard.md"),
             os.path.join("scripts", "sambaguard@.service"):
                 os.path.join(os.path.dirname(HERE), "scripts", "sambaguard@.service")}


def adjacent(rel):
    """Resolve a companion file in whichever of the two layouts this tree is in."""
    here = os.path.join(HERE, rel)
    alt = ELSEWHERE.get(rel)
    if not os.path.exists(here) and alt and os.path.exists(alt):
        return alt
    return here


def headings(md):
    """Map heading text to its body, tracking fenced code blocks so a shell comment
    inside one is never read as a heading (LESSON E trap 5)."""
    out, cur, fence = {}, None, False
    for line in md.splitlines():
        if line.startswith("```"):
            fence = not fence
        if not fence and line.startswith("#"):
            cur = line.lstrip("#").strip()
            out[cur] = []
            continue
        if cur:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def table_rows(body):
    rows = []
    for line in body.splitlines():
        if not line.strip().startswith("|") or set(line.replace("|", "").strip()) <= set("- :"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0].lower() == "code":
            continue
        rows.append(cells)
    return rows


def run(script, *args, timeout=1800):
    return subprocess.run([sys.executable, script] + list(args), cwd=HERE,
                          capture_output=True, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true")
    a = ap.parse_args()
    with open(adjacent("README.md")) as fh:
        md = fh.read()
    src = read("sambaguard.py")
    with open(adjacent(os.path.join("scripts", "sambaguard@.service"))) as fh:
        unit = fh.read()
    h = headings(md)

    # ------------------------------------------------ codes, severities, CVEs
    attack = table_rows(h.get("Attack", ""))
    posture = table_rows(h.get("Posture, reported once per server per run", ""))
    doc_codes = {r[0] for r in attack + posture}
    ck("the README documents exactly the codes the module defines",
       doc_codes == set(S.REGISTRY), str(doc_codes ^ set(S.REGISTRY)))
    for r in attack + posture:
        code, sev = r[0], r[1]
        entry = S.REGISTRY.get(code)
        if entry is None:
            ck("%s is a code the module defines" % code, False, "not in the registry")
            continue
        want = entry[0]
        ck("%s severity matches the registry" % code,
           want in [s.strip() for s in sev.split("/")], "README %s, module %s" % (sev, want))
    doc_cves = set()
    for r in attack + posture:
        doc_cves |= set(re.findall(r"CVE-\d{4}-\d{4,}", r[2] if len(r) > 2 else ""))
    module_cves = {v[2] for v in S.REGISTRY.values()} | set(S.ALSO_CVE.values())
    ck("the README's CVE ids are exactly the module's", doc_cves == module_cves,
       str(doc_cves ^ module_cves))
    ck("every CVE the README names has a fixed-in entry", doc_cves <= set(S.FIXED),
       str(doc_cves - set(S.FIXED)))

    # ------------------------------------------------ counts and version
    ck("the README's code count is right",
       ("%d codes" % len(S.REGISTRY)) in md, "expected %d" % len(S.REGISTRY))
    attack_cves = {S.REGISTRY[r[0]][2] for r in attack} | set(S.ALSO_CVE.values())
    ck("the README's CVE count is right",
       ("%d Samba CVEs" % len(attack_cves)) in md, "expected %d" % len(attack_cves))
    ck("the README's version matches the module", S.VERSION in md, S.VERSION)
    ck("the unit's ExecStart names the module file",
       "sambaguard.py" in unit and "--iface %I" in unit)

    # ------------------------------------------------ constants named in prose
    ck("the 36-byte status in the README is the module's constant",
       "36-byte status" in md and S.SVCCTL_STATUS_BYTES == 36)
    ck("the 256 MiB LDAP cap in the README is the module's constant",
       "256 MiB" in md and S.LDAP_SERVER_MAX_MSG == 256 * 1024 * 1024)
    ck("the 4 MiB Kerberos limit in the README is the module's constant",
       "4 MiB" in md and S.KRB_TCP_MAX == 4 * 1024 * 1024)
    ck("the attribute name in the README is the module's constant",
       S.AFPINFO_EA_NETATALK in md)
    ck("the notification control OID in the README is the module's constant",
       S.LDAP_OID_NOTIFICATION in md)

    # ------------------------------------------------ claims re-run as behaviour
    ck("the claim that an unknown CHOICE tag stays silent is true of the code",
       S.fast_request_fault(bytes.fromhex("a1073005a003020101"), 0, 9)[0] == "other-choice")
    ck("the claim that a backslash path is not a separator is true of the code",
       S.Engine._pipe_name_fault("..\\..\\tmp\\evil.so") is None)
    ck("the claim that a forward slash is a separator is true of the code",
       S.Engine._pipe_name_fault("/tmp/evil.so") is not None)
    ck("the claim that '..' fires is true of the code",
       S.Engine._pipe_name_fault("..") is not None)
    ck("the claim that an ASN.1 INTEGER is read signed is true of the code",
       S.ber_int(b"\x88", 0, 1) == -120 and S.ber_int(b"\x00\x88", 0, 2) == 136)
    ck("the claim that ports 42 and 137 are not read is true of the code",
       42 not in S.SMB_PORTS + S.LDAP_PORTS + S.KRB_PORTS
       and 137 not in S.SMB_PORTS + S.LDAP_PORTS + S.KRB_PORTS)
    ck("the claim that no BPF filter is compiled is true of the code",
       "SO_ATTACH_FILTER" not in src and "setsockopt(SOL_SOCKET" not in src)
    ck("the claim that the setup-unknown rules carry the flag is true of the code",
       "setup_visible" in src)
    ports = set(re.findall(r"TCP (\d+) and (\d+)", md))
    ck("the README's SMB ports are the module's", "445" in md and "139" in md
       and set(S.SMB_PORTS) == {445, 139})
    ck("the README's LDAP ports are the module's", set(S.LDAP_PORTS) == {389, 3268}
       and "389" in md and "3268" in md)
    ck("the README's Kerberos ports are the module's", set(S.KRB_PORTS) == {88, 464}
       and "88" in md and "464" in md)

    # ------------------------------------------------ dropped rules
    out = table_rows(h.get("Rules the preflight had that are not here", ""))
    ck("the rules the README says are out really are absent from the registry",
       all(r[0] not in S.REGISTRY for r in out), str([r[0] for r in out]))
    ck("the README explains why each dropped rule is out", all(len(r[2]) > 40 for r in out))

    # ------------------------------------------------ unit hardening
    def directive(key):
        vals = []
        for line in unit.splitlines():
            line = line.strip()
            if line.startswith("#"):                 # comments are not directives (trap 2)
                continue
            if line.startswith(key + "="):
                vals.append(line.split("=", 1)[1].strip())
        return vals
    ck("the unit grants only CAP_NET_RAW",
       directive("CapabilityBoundingSet") == ["CAP_NET_RAW"]
       and directive("AmbientCapabilities") == ["CAP_NET_RAW"])
    ck("the unit's address families are compared as a set, and hold no IP family",
       set(" ".join(directive("RestrictAddressFamilies")).split()) == {"AF_PACKET", "AF_UNIX"},
       str(directive("RestrictAddressFamilies")))
    ck("the unit denies all IP traffic", directive("IPAddressDeny") == ["any"])
    ck("the unit runs as a dedicated user, not root", directive("User") == ["ragnar"])
    for key, want in (("ProtectSystem", "strict"), ("NoNewPrivileges", "yes"),
                      ("MemoryDenyWriteExecute", "yes"), ("ProtectProc", "invisible"),
                      ("SystemCallArchitectures", "native"), ("LockPersonality", "yes"),
                      ("RestrictRealtime", "yes"), ("RestrictNamespaces", "yes")):
        ck("the unit sets %s=%s" % (key, want), directive(key) == [want],
           str(directive(key)))
    ck("the unit filters system calls", any("@system-service" in v
                                            for v in directive("SystemCallFilter")))
    ck("the unit writes findings where Watchtower reads them",
       directive("StandardOutput") == ["append:/var/log/ragnar/sambaguard.jsonl"])
    ck("the unit passes the interface set unescaped, so a comma-separated set works",
       "%I" in unit and "--iface %i" not in unit)

    # ------------------------------------------------ hardening, actually run
    if subprocess.run(["which", "setpriv"], capture_output=True).returncode == 0:
        probe = ("import socket,sys\n"
                 "try:\n"
                 "    socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 3).close()\n"
                 "    print('opened')\n"
                 "except PermissionError:\n"
                 "    print('refused')\n")
        r = subprocess.run(["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
                            "--inh-caps", "-all", sys.executable, "-c", probe],
                           capture_output=True, text=True)
        ck("capture is refused to an unprivileged user without CAP_NET_RAW",
           "refused" in r.stdout, r.stdout + r.stderr[-200:])
        r = subprocess.run(["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
                            "--inh-caps", "+net_raw", "--ambient-caps", "+net_raw",
                            sys.executable, "-c", probe], capture_output=True, text=True)
        ck("capture succeeds non-root with CAP_NET_RAW, so the unit can still do its job",
           "opened" in r.stdout, r.stdout + r.stderr[-200:])
    else:
        ck("setpriv is present to test the hardening with", False, "not installed")

    # ------------------------------------------------ tier counts
    tiers = {r[0]: r[1] for r in table_rows(h.get("Validation", ""))}
    live = [("Self-test", "sambaguard_selftest.py", r"self-test: (\d+)/(\d+)"),
            ("Replay", "sambaguard_replay.py", r"replay: (\d+)/(\d+)")]
    if not a.fast:
        live += [("Cross-check", "sambaguard_xcheck.py", r"cross-check: (\d+)/(\d+)"),
                 ("Lab", "sambaguard_lab.py", r"lab: (\d+)/(\d+)")]
    else:
        print("SKIP the cross-check and lab tiers (--fast); their README counts are "
              "not checked in this run")
    for label, script, pat in live:
        r = run(script)
        m = re.search(pat, r.stdout)
        if not m:
            ck("the %s tier ran" % label, False, (r.stdout + r.stderr)[-300:])
            continue
        got, total = m.group(1), m.group(2)
        ck("the %s tier passes every check it has" % label, got == total,
           "%s/%s" % (got, total))
        claim = tiers.get(label, "")
        ck("the README's %s count matches the live run" % label,
           ("%s/%s" % (got, total)) in claim, "README says %r, live says %s/%s"
           % (claim, got, total))

    total = len(OK) + len(BAD)
    print("sambaguard verifier: %d/%d passed" % (len(OK), total))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
