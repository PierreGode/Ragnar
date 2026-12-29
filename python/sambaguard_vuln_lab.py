#!/usr/bin/env python3
"""Vulnerable-server validation for sambaguard SMG-002 (CVE-2017-7494) and SMG-003
(CVE-2021-44142).

The sealed-namespace lab in sambaguard_lab.py proves both rules against *patched* Samba
4.19.5, where every attack is refused. That leaves the "accepted"/CRITICAL branch of each
rule exercised only with a synthetic STATUS_SUCCESS. This harness closes that gap with the
real vulnerable servers:

  * Samba 4.3.8  (xenial)  - before the CVE-2017-7494 pipename check. A pipe name holding
    a path separator is NOT refused at the name-validation layer the way 4.19.5 refuses it.
  * Samba 4.11.6 (focal)   - before the CVE-2021-44142 fix. A client write of the private
    org.netatalk.Metadata attribute through vfs_fruit is ACCEPTED (STATUS_SUCCESS),
    driving SMG-003's CRITICAL branch end to end.

No exploit is performed: no SambaCry module is uploaded or loaded, no AppleDouble
corruption payload is sent. Only the attack-shaped request and the server's own
accept/refuse answer are generated, which is all the passive detector reads.

Each old smbd is run from an extracted .deb tree under a bind mount of its private
samba/ library directory (its RPATH), inside a network namespace with only loopback.
Run as root.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

import os as _os
sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import sambaguard as S

OK, BAD = [], []
BASE = os.environ.get("SAMBAGUARD_VULN_TREES", "/home/claude/vuln")


def ck(name, ok, detail=""):
    (OK if ok else BAD).append(name)
    print("%-4s %s%s" % ("ok" if ok else "FAIL", name, "" if ok else "   " + detail))


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=kw.pop("timeout", 120))


CONF = """[global]
 workgroup=LAB
 netbios name=VULN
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
 printing=bsd
 printcap name=/dev/null
 disable spoolss=yes
 ea support=yes
 vfs objects=%(vfs)s
 fruit:metadata=netatalk
 server min protocol=NT1
%(extra)s[share]
 path=%(d)s/share
 read only=no
 guest ok=no
"""


def start(tag, root, vfs, extra, d, nsname):
    for sub in ("priv", "run", "lock", "state", "cache", "ncalrpc", "log", "share"):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
    os.chmod(d, 0o755)
    os.chmod(os.path.join(d, "share"), 0o777)
    conf = os.path.join(d, "smb.conf")
    open(conf, "w").write(CONF % {"d": d, "vfs": vfs, "extra": extra})
    libpath = open(os.path.join(root, "..", "libpath.txt")).read().strip()
    samba_libdir = os.path.join(root, "usr/lib/x86_64-linux-gnu/samba")
    smbd = os.path.join(root, "usr/sbin/smbd")
    smbpasswd = os.path.join(root, "usr/bin/smbpasswd")
    bind = "mount --bind %s /usr/lib/x86_64-linux-gnu/samba && " % samba_libdir
    if sh("id", "vuser").returncode:
        sh("useradd", "-M", "-s", "/usr/sbin/nologin", "vuser")
    sh("ip", "netns", "del", nsname)
    if sh("ip", "netns", "add", nsname).returncode:
        return None, "cannot create namespace"
    sh("ip", "netns", "exec", nsname, "ip", "link", "set", "lo", "up")
    sh("ip", "netns", "exec", nsname, "ip", "addr", "add", "127.0.0.1/8", "dev", "lo")
    # The version-matched smbpasswd writes the passdb the server will read.
    subprocess.run(["ip", "netns", "exec", nsname, "unshare", "-m", "sh", "-c",
                    bind + "LD_LIBRARY_PATH='%s' %s -c %s -s -a vuser" % (libpath, smbpasswd, conf)],
                   input="vpass123\nvpass123\n", capture_output=True, text=True)
    # -D daemonizes; the daemon stays in the unshare mount namespace and keeps the bind
    # mount alive. -F -S instead fails session setup on these builds. Teardown is by pkill.
    launch = sh("ip", "netns", "exec", nsname, "unshare", "-m", "sh", "-c",
                bind + "LD_LIBRARY_PATH='%s' %s -s %s -D" % (libpath, smbd, conf))
    for _ in range(60):
        if "445" in sh("ip", "netns", "exec", nsname, "ss", "-ltn").stdout:
            return smbd, None
        time.sleep(0.25)
    logs = ""
    for fn in sorted(__import__("glob").glob(os.path.join(d, "log", "*.log"))):
        logs += open(fn).read()[-300:]
    return None, "never listened on 445: " + (launch.stderr or logs)[-400:]


def capture(nsname, d):
    pcap = os.path.join(d, "v.pcap")
    cap = subprocess.Popen(["ip", "netns", "exec", nsname, "tcpdump", "-i", "lo", "-s", "0",
                            "-U", "-w", pcap], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    time.sleep(2)
    return cap, pcap


def replay(pcap):
    e = S.Engine(); last = 0.0
    for ts, lt, fr in S.read_pcap(pcap):
        last = ts; e.process(fr, ts, lt)
    e.finish(last)
    return e


# modern impacket as the client; it talks to the old servers fine over NT1/SMB2.
DRIVER_PIPE = r'''
import sys
from impacket.smbconnection import SMBConnection
from impacket import smb3structs as s3
c = SMBConnection("127.0.0.1", "127.0.0.1", preferredDialect=s3.SMB2_DIALECT_21)
c.login("vuser", "vpass123")
ipc = c.connectTree("IPC$")
def raw_create(name, tid):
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
    try:
        ans = conn.recvSMB(conn.sendSMB(pkt))
        print("%s\t0x%08x" % (name, ans["Status"]))
    except Exception as e:
        print("%s\tERR\t%s" % (name, str(e)[:50]))
for nm in ("svcctl", "/tmp/evil.so", "../../tmp/evil.so", ".."):
    raw_create(nm, ipc)
c.logoff()
'''

DRIVER_EA = r'''
import struct, sys
from impacket.smbconnection import SMBConnection
from impacket import smb3structs as s3
c = SMBConnection("127.0.0.1", "127.0.0.1", preferredDialect=s3.SMB2_DIALECT_21)
c.login("vuser", "vpass123")
share = c.connectTree("share")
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
    try:
        ans = conn.recvSMB(conn.sendSMB(pkt))
        print("%s\t0x%08x" % (attr, ans["Status"]))
    except Exception as e:
        print("%s\tERR\t%s" % (attr, str(e)[:50]))
set_ea("user.comment")
set_ea("org.netatalk.Metadata")
c.closeFile(share, fid)
c.logoff()
'''


def drive(nsname, driver):
    f = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, dir="/tmp")
    f.write(driver); f.close()
    r = sh("ip", "netns", "exec", nsname, "python3", "-I", f.name, timeout=120)
    os.unlink(f.name)
    return r


def main():
    if os.geteuid() != 0:
        print("needs root"); return 2
    results = {}

    # ---- SMG-002 against Samba 4.3.8 (CVE-2017-7494 unpatched) ----
    print("== Samba 4.3.8 - CVE-2017-7494 (SambaCry) pipename check absent")
    d = tempfile.mkdtemp(prefix="vuln38-")
    smbd_path, why = start("4.3.8", os.path.join(BASE, "xenial/root"), "", "", d, "vuln38")
    if smbd_path is None:
        ck("Samba 4.3.8 started", False, why)
    else:
        cap, pcap = capture("vuln38", d)
        dr = drive("vuln38", DRIVER_PIPE)
        time.sleep(1); cap.terminate(); cap.wait(timeout=30)
        ans = dict(l.split("\t")[:2] for l in dr.stdout.splitlines() if "\t" in l)
        print("   server answers:", json.dumps(ans))
        e = replay(pcap)
        pipes = [f for f in e.findings if f["code"] == "SMG-002"]
        ck("the detector caught every attack pipe name against real vulnerable 4.3.8",
           {p["evidence"]["pipe"] for p in pipes} == {"/tmp/evil.so", "../../tmp/evil.so", ".."},
           str(sorted(p["evidence"]["pipe"] for p in pipes)))
        # Measured fact, stated honestly: with no module staged on a writable share,
        # real 4.3.8 returns the same 0xC0000034 as a patched server. Reaching the
        # STATUS_SUCCESS that would drive the CRITICAL/"opened" branch requires actually
        # loading a shared object - i.e. completing the SambaCry RCE - which this harness
        # deliberately does not do. So against a real server the attempt is caught at the
        # attack-attempt level, and the CRITICAL branch stays validated synthetically.
        print("   detector verdicts:",
              json.dumps({p["evidence"]["pipe"]: p["evidence"].get("answer") for p in pipes}))
        ck("the attack-attempt verdict is produced against the real vulnerable server",
           all(p["evidence"].get("answer") in ("refused", "opened") for p in pipes)
           and all(p["severity"] in ("HIGH", "CRITICAL") for p in pipes),
           str([(p["severity"], p["evidence"].get("answer")) for p in pipes]))
        ck("no CRITICAL/opened verdict was reached without a staged payload, as expected "
           "(that path is the RCE itself and is out of scope for this harness)",
           all(p["evidence"].get("answer") != "opened" for p in pipes),
           str([p["evidence"].get("answer") for p in pipes]))
        results["smg002_server_status"] = ans
        results["smg002_note"] = ("real 4.3.8 and patched 4.19.5 both answer 0xC0000034 "
                                  "without a staged module; SUCCESS requires the RCE")
        sh("ip", "netns", "exec", "vuln38", "pkill", "-f", "smbd -s %s" % os.path.join(d, "smb.conf"))
        sh("ip", "netns", "del", "vuln38")
    shutil.rmtree(d, ignore_errors=True)

    # ---- SMG-003 against Samba 4.11.6 (CVE-2021-44142 unpatched) ----
    print("== Samba 4.11.6 - CVE-2021-44142 (vfs_fruit) private attribute accepted")
    d = tempfile.mkdtemp(prefix="vuln11-")
    smbd_path, why = start("4.11.6", os.path.join(BASE, "focal/root"), "fruit",
                      " fruit:resource=file\n", d, "vuln11")
    if smbd_path is None:
        ck("Samba 4.11.6 started", False, why)
    else:
        cap, pcap = capture("vuln11", d)
        dr = drive("vuln11", DRIVER_EA)
        time.sleep(1); cap.terminate(); cap.wait(timeout=30)
        ans = dict(l.split("\t")[:2] for l in dr.stdout.splitlines() if "\t" in l)
        print("   server answers:", json.dumps(ans), dr.stderr[-200:] if not ans else "")
        e = replay(pcap)
        eas = [f for f in e.findings if f["code"] == "SMG-003"]
        ck("the detector caught the private-attribute write against 4.11.6",
           len(eas) >= 1, str([f["evidence"] for f in eas]))
        accepted = [f for f in eas if f["evidence"].get("answer") == "accepted"]
        ck("the vulnerable server ACCEPTED the write, driving SMG-003's CRITICAL branch",
           bool(accepted) and accepted[0]["severity"] == "CRITICAL",
           str([(f["severity"], f["evidence"].get("answer")) for f in eas]))
        ck("the server's own answer was STATUS_SUCCESS, not the patched refusal",
           ans.get("org.netatalk.Metadata") == "0x00000000",
           "server status %s" % ans.get("org.netatalk.Metadata"))
        results["smg003_server_status"] = ans
        sh("ip", "netns", "exec", "vuln11", "pkill", "-f", "smbd -s %s" % os.path.join(d, "smb.conf"))
        sh("ip", "netns", "del", "vuln11")
    shutil.rmtree(d, ignore_errors=True)

    print(json.dumps(results, indent=1))
    total = len(OK) + len(BAD)
    print("vuln lab: %d/%d passed" % (len(OK), total))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
