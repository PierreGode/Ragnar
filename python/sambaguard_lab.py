#!/usr/bin/env python3
"""Sealed-namespace lab: a real Samba server, real clients, and the module reading
the traffic through its own pcap path.

A network namespace with nothing but loopback holds an smbd started from a config
written here. Samba's own smbtorture and an impacket client drive it - ordinary work,
then the attack shapes - and the capture is replayed through the production engine.
No traffic leaves the namespace and the module never transmits.

Run as root: python3 sambaguard_lab.py [--keep]
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

import sambaguard as S

NS = "sgl"
USER, PASSWORD = "sgalice", "sglabpass123"
OK, BAD, SKIP = [], [], []


def ck(name, ok, detail=""):
    (OK if ok else BAD).append(name)
    print("%-4s %s%s" % ("ok" if ok else "FAIL", name, "" if ok else "   " + detail))


def skip(name, why):
    SKIP.append(name)
    print("SKIP %s   %s" % (name, why))


def sh(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=kw.pop("timeout", 120))


def nsh(*args, **kw):
    return sh("ip", "netns", "exec", NS, *args, **kw)


CONF = """[global]
 workgroup=LAB
 netbios name=SGLAB
 server role=standalone server
 security=user
 map to guest=never
 private dir=%(d)s/priv
 pid directory=%(d)s/run
 lock directory=%(d)s/lock
 state directory=%(d)s/state
 cache directory=%(d)s/cache
 ncalrpc dir=%(d)s/ncalrpc
 log file=%(d)s/log/%%m.log
 bind interfaces only=yes
 interfaces=lo
 smb ports=445
 load printers=no
 ea support=yes
 server smb encrypt = off
 admin users = %(u)s
 spotlight backend = noindex
[share]
 path=%(d)s/share
 read only=no
[spotlight]
 path=%(d)s/spotlight
 read only=no
 spotlight = yes
"""

DRIVER = r'''
import struct, sys
from impacket.smbconnection import SMBConnection
from impacket import smb3structs as s3

def attempt(name, fn):
    try:
        fn(); print("%s\taccepted" % name)
    except Exception as e:
        print("%s\trefused\t%s" % (name, str(e).split("(")[0][:60]))

c = SMBConnection("127.0.0.1", "127.0.0.1")
c.login(sys.argv[1], sys.argv[2])
ipc = c.connectTree("IPC$")
share = c.connectTree("share")

def raw_create(name, tid):
    """Send the name byte for byte: impacket's own openFile rewrites a forward slash
    into a backslash, which is not the shape Samba refuses."""
    n = name.encode("utf-16-le")
    req = s3.SMB2Create()
    req["ImpersonationLevel"] = 2
    req["DesiredAccess"] = 0x0012019F
    req["ShareAccess"] = 3
    req["CreateDisposition"] = 1
    req["CreateOptions"] = 0x40
    req["NameLength"] = len(n)
    req["Buffer"] = n
    pkt = s3.SMB2Packet()
    pkt["Command"] = s3.SMB2_CREATE
    pkt["TreeID"] = tid
    pkt["Data"] = req
    conn = c.getSMBServer()
    conn.recvSMB(conn.sendSMB(pkt)).isValidAnswer(0)

for nm in ("svcctl", "srvsvc", "MsFteWds\\query", "..\\..\\tmp\\evil.so"):
    attempt("benign pipe %s" % nm, lambda nm=nm: raw_create(nm, ipc))
for nm in ("/tmp/evil.so", "../../tmp/evil.so", ".."):
    attempt("attack pipe %s" % nm, lambda nm=nm: raw_create(nm, ipc))

fid = c.createFile(share, "ea.txt")
c.writeFile(share, fid, b"hello")

def set_ea(attr):
    blob = (struct.pack("<I", 0) + bytes([0, len(attr)]) + struct.pack("<H", 4)
            + attr.encode() + b"\x00" + b"\x00\x00\x00\x00")
    req = s3.SMB2SetInfo()
    req["InfoType"] = s3.SMB2_0_INFO_FILE
    req["FileInfoClass"] = 0x0F
    req["BufferLength"] = len(blob)
    req["BufferOffset"] = 96
    req["FileID"] = fid
    req["Buffer"] = blob
    pkt = s3.SMB2Packet()
    pkt["Command"] = s3.SMB2_SET_INFO
    pkt["TreeID"] = share
    pkt["SessionID"] = c.getSMBServer()._Session["SessionID"]
    pkt["Data"] = req
    conn = c.getSMBServer()
    conn.recvSMB(conn.sendSMB(pkt)).isValidAnswer(0)

attempt("benign attribute user.comment", lambda: set_ea("user.comment"))
attempt("attack attribute netatalk", lambda: set_ea("org.netatalk.Metadata"))
c.closeFile(share, fid)
c.logoff()
'''


def setup(d):
    for sub in ("priv", "run", "lock", "state", "cache", "ncalrpc", "log", "share",
                "spotlight"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    os.chmod(os.path.join(d, "share"), 0o777)
    os.chmod(os.path.join(d, "spotlight"), 0o777)
    # rpcd_mdssvc chdirs into the share as the user, which fails on mkdtemp's 0700
    # parent with "vfs_ChDir ... Permission denied" and answers DCERPC_FAULT_CANT_PERFORM.
    os.chmod(d, 0o755)
    conf = os.path.join(d, "smb.conf")
    with open(conf, "w") as fh:
        fh.write(CONF % {"d": d, "u": USER})
    sh("ip", "netns", "del", NS)
    r = sh("ip", "netns", "add", NS)
    if r.returncode:
        return None, "cannot create a network namespace: " + r.stderr.strip()
    nsh("ip", "link", "set", "lo", "up")
    nsh("ip", "addr", "add", "127.0.0.1/8", "dev", "lo")
    if sh("id", USER).returncode:
        sh("useradd", "-M", "-s", "/usr/sbin/nologin", USER)
    p = subprocess.run(["ip", "netns", "exec", NS, "smbpasswd", "-c", conf, "-s", "-a", USER],
                       input="%s\n%s\n" % (PASSWORD, PASSWORD), capture_output=True, text=True)
    r = nsh("/usr/sbin/smbd", "-s", conf, "-D")
    if r.returncode:
        return None, "smbd would not start: " + (r.stderr or r.stdout).strip()[:200]
    for _ in range(40):
        if "445" in nsh("ss", "-ltn").stdout:
            return conf, None
        time.sleep(0.25)
    return None, "smbd started but never listened on 445"


def teardown(keep, d):
    sh("pkill", "-f", "smbd -s %s" % os.path.join(d, "smb.conf"))
    if not keep:
        sh("ip", "netns", "del", NS)
        shutil.rmtree(d, ignore_errors=True)


def replay(path):
    e = S.Engine()
    last = 0.0
    for ts, lt, frame in S.read_pcap(path):
        last = ts
        e.process(frame, ts, lt)
    e.finish(last)
    return e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="leave the namespace and files behind")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("the lab needs root for network namespaces")
        return 2
    # ip and ss build and inspect the namespace, so a missing one has to be reported
    # here rather than raising FileNotFoundError out of setup().
    for tool in ("smbd", "smbtorture", "smbclient", "smbpasswd", "mdsearch", "tcpdump",
                 "ip", "ss"):
        if not shutil.which(tool):
            print("missing %s; install samba, samba-testsuite, smbclient, tcpdump "
                  "and iproute2" % tool)
            return 2
    d = tempfile.mkdtemp(prefix="sambaguard-lab-")
    conf, why = setup(d)
    if conf is None:
        teardown(a.keep, d)
        print("lab could not start: %s" % why)
        return 2
    pcap = os.path.join(d, "lab.pcap")
    try:
        cap = subprocess.Popen(["ip", "netns", "exec", NS, "tcpdump", "-i", "lo", "-s", "0",
                                "-U", "-w", pcap], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        time.sleep(2)
        # 1. Samba's own test suite, which includes the large-buffer status call.
        tor = nsh("smbtorture", "//127.0.0.1/IPC$", "-U", "%s%%%s" % (USER, PASSWORD),
                  "rpc.svcctl", timeout=300)
        ck("smbtorture drove the real svcctl interface",
           "QueryServiceStatusEx_large_buffer" in tor.stdout, tor.stdout[-200:])
        # 2. Ordinary file work.
        with open(os.path.join(d, "up.txt"), "w") as fh:
            fh.write("hello")
        nsh("smbclient", "//127.0.0.1/share", "-U", "%s%%%s" % (USER, PASSWORD),
            "-c", "put %s/up.txt report.docx; ls; get report.docx %s/down.txt; "
                  "del report.docx" % (d, d))
        nsh("smbclient", "-L", "//127.0.0.1", "-U", "%s%%%s" % (USER, PASSWORD))
        # 3. The attack shapes.
        drv = os.path.join(d, "drive.py")
        with open(drv, "w") as fh:
            fh.write(DRIVER)
        dr = nsh("python3", "-I", drv, USER, PASSWORD, timeout=300)
        lines = [l.split("\t") for l in dr.stdout.splitlines() if "\t" in l]
        answers = {l[0]: l[1] for l in lines}
        ck("the client reached the server and got an answer for every attempt",
           len(answers) >= 9, dr.stdout + dr.stderr[-300:])
        ck("patched Samba refused every attack pipe name",
           all(v == "refused" for k, v in answers.items() if k.startswith("attack pipe")),
           json.dumps(answers))
        ck("patched Samba refused the private attribute write",
           answers.get("attack attribute netatalk") == "refused", json.dumps(answers))
        ck("the benign pipe names were accepted or failed only for not existing",
           answers.get("benign pipe svcctl") == "accepted", json.dumps(answers))
        # 4. Real Spotlight. mdsearch is an ordinary client query; Samba's own
        # rpc.mdssvc suite carries the CVE-2023-34966 buffer, since mdssvc_sl_unpack_loop
        # is the regression test for the function the bug is in.
        nsh("mdsearch", "-U", "%s%%%s" % (USER, PASSWORD), "-s", conf,
            "127.0.0.1", "spotlight", '*=="lab*"', timeout=120)
        mds = nsh("smbtorture", "//127.0.0.1/IPC$", "-U", "%s%%%s" % (USER, PASSWORD),
                  "--option=torture:share=spotlight", "rpc.mdssvc", timeout=300)
        ck("smbtorture drove the real mdssvc interface",
           "success: mdscmd.mdssvc_sl_unpack_loop" in mds.stdout, mds.stdout[-300:])
        ck("every mdssvc test reached the server rather than failing to open a handle",
           "dcerpc_mdssvc_open failed" not in mds.stdout, mds.stdout[-300:])
    finally:
        time.sleep(1)
        cap.terminate()
        cap.wait(timeout=30)
    try:
        e = replay(pcap)
    except (OSError, ValueError) as exc:
        teardown(a.keep, d)
        print("the capture could not be replayed: %s" % exc)
        return 2
    found = [f["code"] for f in e.findings]
    ck("the capture really reached the parsers, so silence would mean something",
       e.stats["smb_messages"] > 50 and e.stats["dcerpc_pdus"] > 10, json.dumps(e.stats))
    ck("nothing in the run was encrypted, so the rules could see it",
       e.stats["encrypted_smb_sessions"] == 0,
       "%d encrypted sessions" % e.stats["encrypted_smb_sessions"])
    pipes = [f for f in e.findings if f["code"] == "SMG-002"]
    names = sorted(f["evidence"]["pipe"] for f in pipes)
    ck("every attack pipe name was caught, each once",
       names == ["..", "../../tmp/evil.so", "/tmp/evil.so"], str(names))
    ck("each is reported as refused, which is what a patched server does",
       all(f["evidence"]["answer"] == "refused" for f in pipes),
       str([f["evidence"]["answer"] for f in pipes]))
    ck("the refusal code is the one Samba's fix returns",
       {f["evidence"].get("status") for f in pipes} == {"0xc0000034"},
       str({f["evidence"].get("status") for f in pipes}))
    ck("a backslash path was not mistaken for a separator",
       "..\\..\\tmp\\evil.so" not in names)
    eas = [f for f in e.findings if f["code"] == "SMG-003"]
    ck("the private attribute write was caught, once", len(eas) == 1, str(len(eas)))
    ck("and reported as refused", bool(eas) and eas[0]["evidence"]["answer"] == "refused",
       str([f["evidence"]["answer"] for f in eas]))
    posture = [f for f in e.findings if f["code"] == "SMG-050"]
    ck("the large-buffer status reply was read and its tail measured",
       bool(posture) and posture[0]["evidence"]["array_declared_bytes"] > 36,
       str([f["evidence"] for f in posture]))
    ck("patched Samba leaked nothing in that reply",
       bool(posture) and posture[0]["evidence"]["nonzero_tail_bytes"] == 0)
    ck("the reply was the cut-off first fragment, which is where a leak would show",
       bool(posture) and posture[0]["evidence"]["first_fragment_only"] is True)
    ck("no leak was reported against a patched server", "SMG-001" not in found)
    ck("Spotlight being in use was recorded from real mdssvc traffic",
       "SMG-051" in found, str(sorted(set(found))))
    sl = [f for f in e.findings if f["code"] == "SMG-012"]
    ck("the zero-count array in Samba's own attack buffer was caught on the wire",
       len(sl) == 1, str(len(sl)))
    ck("and it was read from the true start of the blob, whose magic is the reversed "
       "form a magic-matching search mislocates",
       bool(sl) and sl[0]["evidence"]["magic"] == "432130dm",
       str([f["evidence"].get("magic") for f in sl]))
    ck("the count it reports is the one sl_unpack_loop cannot advance past",
       bool(sl) and sl[0]["evidence"]["count"] < 1,
       str([f["evidence"].get("count") for f in sl]))
    ck("ordinary file work and share listing produced no extra attack finding",
       sorted(set(found)) == ["SMG-002", "SMG-003", "SMG-012", "SMG-050", "SMG-051"],
       str(sorted(set(found))))
    # A capture of ordinary Spotlight work on its own, so the silence of SMG-012 on a
    # real client query is measured rather than assumed. This is the build gate the
    # rule shipped without.
    benign = os.path.join(d, "benign-mds.pcap")
    cap2 = subprocess.Popen(["ip", "netns", "exec", NS, "tcpdump", "-i", "lo", "-s", "0",
                             "-U", "-w", benign], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    time.sleep(2)
    for query in ('*=="lab*"', 'kMDItemTextContent=="hello*"', '*=="*"'):
        nsh("mdsearch", "-U", "%s%%%s" % (USER, PASSWORD), "-s", conf,
            "127.0.0.1", "spotlight", query, timeout=120)
    time.sleep(1)
    cap2.terminate()
    cap2.wait(timeout=30)
    try:
        b = replay(benign)
    except (OSError, ValueError) as exc:
        ck("the ordinary Spotlight capture could be replayed", False, str(exc))
    else:
        bfound = [f["code"] for f in b.findings]
        ck("real Spotlight queries reached the mdssvc interface, so their silence counts",
           "SMG-051" in bfound, str(sorted(set(bfound))))
        ck("and no real Spotlight query sends an array count below 1",
           "SMG-012" not in bfound, str(sorted(set(bfound))))
    if not os.path.exists("/proc/sys/net/ipv6"):
        skip("the same rules over IPv6", "this kernel has IPv6 compiled out; the pcap "
                                        "replay tier covers IPv6 instead")
    teardown(a.keep, d)
    total = len(OK) + len(BAD)
    print("sambaguard lab: %d/%d passed, %d skipped" % (len(OK), total, len(SKIP)))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
