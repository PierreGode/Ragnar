#!/usr/bin/env python3
"""Cross-check: the same bytes read by sambaguard and by software written by other
people. Three oracles - the real Heimdal ASN.1 library for Kerberos FAST, tshark's
dissectors for SMB2, DCERPC, LDAP, Kerberos and DNS, and impacket's SMB2 and
DCERPC structures.

Every leg carries a both-ways guard: an oracle that did not recognise the protocol
at all must fail loudly rather than agree by returning nothing (LESSON AJ trap 1).
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

import sambaguard as S
import sambaguard_fixtures as F
import sambaguard_selftest as T

HERE = os.path.dirname(os.path.abspath(__file__))
HEIMDAL_LIB = os.environ.get("SAMBAGUARD_HEIMDAL_LIB",
                             "/home/claude/heim/v/usr/lib/x86_64-linux-gnu")
OK, BAD = [], []


def ck(name, ok, detail=""):
    (OK if ok else BAD).append(name)
    print("%-4s %s%s" % ("ok" if ok else "DIFF", name, "" if ok else "   " + detail))


# ---------------------------------------------------------------- pcap writing
def write_pcap(path, frames):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for i, fr in enumerate(frames):
            fh.write(struct.pack("<IIII", 1700000000 + i, i * 1000, len(fr), len(fr)) + fr)
    return path


def tshark(path, display, fields, *extra):
    cmd = ["tshark", "-r", path, "-o", "tcp.desegment_tcp_streams:TRUE", *extra,
           "-Y", display, "-T", "fields", "-E", "aggregator=;"]
    for f in fields:
        cmd += ["-e", f]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    rows = [l.split("\t") for l in r.stdout.splitlines() if l.strip()]
    return rows, r.stderr


def col(rows, i, base=0):
    out = []
    for r in rows:
        if len(r) > i and r[i]:
            for v in r[i].split(";"):
                try:
                    out.append(int(v, base) if base else int(v, 0))
                except ValueError:
                    out.append(v)
    return out


# ---------------------------------------------------------------- Heimdal
def heimdal_verdict(value):
    """Run the real decoder in a child. Returns 'ok', 'malformed' or 'crash'."""
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "sambaguard_heimdal.py"),
                        HEIMDAL_LIB, value.hex()],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return "crash"
    return r.stdout.split()[0] if r.stdout.split() else "crash"


def leg_heimdal():
    print("-- Heimdal 7.7.0 libasn1 (the library CVE-2022-44640 is in)")
    if not os.path.exists(os.path.join(HEIMDAL_LIB, "libasn1.so.8")):
        ck("the Heimdal library is present to compare against", False,
           "not found at " + HEIMDAL_LIB)
        return
    cases = [("a valid armored request", F.fast_valid(), False),
             ("an undefined CHOICE tag", F.fast_other_choice(), False),
             ("a length past the end of the value", F.fast_malformed_length(), True),
             ("a missing required member", F.fast_missing_member(), True),
             ("a non-minimal length", F.fast_nonminimal(), True)]
    agreed = 0
    for name, value, expect_fire in cases:
        theirs = heimdal_verdict(value)
        mine = S.fast_request_fault(value, 0, len(value))[0]
        fires = mine == "malformed"
        their_fault = theirs in ("malformed", "crash")
        ck("%s: Heimdal says %s, sambaguard %s" % (name, theirs, "fires" if fires else "is silent"),
           fires == their_fault == expect_fire,
           "expected fire=%s, mine=%s" % (expect_fire, mine))
        agreed += fires == their_fault
    ck("the oracle was really exercised: at least one case decoded cleanly and at "
       "least one did not", agreed == len(cases)
       and heimdal_verdict(F.fast_valid()) == "ok"
       and heimdal_verdict(F.fast_malformed_length()) != "ok")
    crash = heimdal_verdict(F.fast_missing_member())
    ck("the missing-member shape is confirmed by the vulnerable library itself: it %s"
       % crash, crash == "crash", "expected the decoder to die on it")
    # Counterfactual: a model that fired on any unknown tag would disagree with Heimdal,
    # which accepts one.
    ck("a model that fired on every unknown CHOICE tag would contradict Heimdal",
       heimdal_verdict(F.fast_other_choice()) == "ok")


# ---------------------------------------------------------------- tshark
def leg_tshark():
    print("-- tshark %s" % (subprocess.run(["tshark", "-v"], capture_output=True, text=True)
                            .stdout.splitlines() or ["?"])[0].split()[-1:])
    d = tempfile.mkdtemp(prefix="sambaguard-xcheck-")
    try:
        # SMB2: command, session id, tree id, file name, EA name
        F.reset_seq()
        frames = T.smb_session(T.pipe_open("/tmp/evil.so")
                               + [(F.set_info_ea([S.AFPINFO_EA_NETATALK]), True),
                                  (F.set_info_reply(), False)])
        p = write_pcap(os.path.join(d, "smb2.pcap"), frames)
        rows, err = tshark(p, "smb2", ["frame.number", "smb2.cmd", "smb2.sesid", "smb2.tid"])
        ck("tshark recognised the SMB2 stream at all", len(rows) >= 6, err[:200])
        mine_cmds = []
        for msg, _ in (T.pipe_open("/tmp/evil.so")
                       + [(F.set_info_ea([S.AFPINFO_EA_NETATALK]), True),
                          (F.set_info_reply(), False)]):
            for hdr, _b in S.smb2_chain(msg):
                mine_cmds.append(S.smb2_fields(hdr)[0])
        ck("SMB2 command numbers agree", sorted(col(rows, 1)) == sorted(mine_cmds),
           "tshark %s mine %s" % (sorted(col(rows, 1)), sorted(mine_cmds)))
        ck("SMB2 session ids agree", set(col(rows, 2)) == {0x2200})
        ck("SMB2 tree ids agree", set(col(rows, 3)) == {1})
        rows, err = tshark(p, "smb2.filename", ["frame.number", "smb2.filename"])
        ck("the CREATE file name agrees with tshark's reading",
           [r[1] for r in rows] == ["/tmp/evil.so"], "tshark %s" % rows)
        rows, err = tshark(p, "smb2.ea.name", ["frame.number", "smb2.ea.name"])
        ck("the EA name agrees with tshark's reading",
           [r[1] for r in rows] == [S.AFPINFO_EA_NETATALK], "tshark %s" % rows)

        # DCERPC: bind interface, opnum
        F.reset_seq()
        frames = T.smb_session(T.svcctl_call(8192, 4252, b"\x41"))
        p = write_pcap(os.path.join(d, "rpc.pcap"), frames)
        rows, err = tshark(p, "dcerpc", ["frame.number", "dcerpc.pkt_type", "dcerpc.cn_call_id"])
        ck("tshark recognised the DCERPC PDUs at all", len(rows) >= 3, err[:200])
        ck("DCERPC packet types agree (bind, request, response)",
           sorted(set(col(rows, 1))) == [0, 2, 11], str(sorted(set(col(rows, 1)))))
        ck("DCERPC call ids agree", sorted(set(col(rows, 2))) == [7, 8],
           str(sorted(set(col(rows, 2)))))
        rows, err = tshark(p, "dcerpc.opnum", ["frame.number", "dcerpc.opnum"])
        ck("the svcctl opnum agrees with tshark's reading",
           set(col(rows, 1)) == {S.OPNUM_QUERY_SERVICE_STATUS_EX}, str(rows))
        ck("tshark carries that opnum onto the response too, the same pairing sambaguard "
           "does", len(col(rows, 1)) == 2, str(rows))
        rows, err = tshark(p, "dcerpc.cn_bind_to_uuid", ["frame.number", "dcerpc.cn_bind_to_uuid"])
        ck("the bound interface UUID agrees with tshark's reading",
           bool(rows) and rows[0][1].replace("-", "") == S.UUID_SVCCTL.replace("-", ""),
           str(rows))

        # LDAP
        F.reset_seq()
        p = write_pcap(os.path.join(d, "ldap.pcap"),
                       [F.frame(F.ldap_search(controls=[S.LDAP_OID_NOTIFICATION]), 50000, 389),
                        F.frame(F.ldap_msg(0x60, F.ber(0x02, b"\x03")), 50001, 389)])
        rows, err = tshark(p, "ldap", ["frame.number", "ldap.messageID", "ldap.protocolOp"])
        ck("tshark recognised the LDAP messages at all", len(rows) >= 2, err[:200])
        rows, err = tshark(p, "ldap", ["frame.number", "ldap.controlType"])
        ck("the notification control OID agrees with tshark's reading",
           any(S.LDAP_OID_NOTIFICATION in (r[1] if len(r) > 1 else "") for r in rows), str(rows))
        rows, err = tshark(p, "ldap", ["frame.number", "ldap.AttributeDescription"])
        ck("the requested attribute agrees with tshark's reading",
           any("netlogon" in (r[1] if len(r) > 1 else "") for r in rows), str(rows))
        rows, err = tshark(p, "ldap", ["frame.number", "ldap.attributeDesc"])
        ck("the filter's attribute agrees with tshark's reading",
           any("DomainGuid" in (r[1] if len(r) > 1 else "") for r in rows), str(rows))

        # Kerberos
        F.reset_seq()
        p = write_pcap(os.path.join(d, "krb.pcap"),
                       [F.frame(F.krb_tcp(F.as_req(F.fast_valid())), 50000, 88)])
        rows, err = tshark(p, "kerberos", ["frame.number", "kerberos.msg_type",
                                           "kerberos.padata_type"])
        ck("tshark recognised the Kerberos AS-REQ at all", len(rows) >= 1, err[:200])
        ck("the PA-FX-FAST padata type agrees with tshark's reading",
           S.PADATA_PA_FX_FAST in col(rows, 2), str(rows))
        ck("tshark reads the type as positive 136, which is what a DER Int32 of 136 means",
           -120 not in col(rows, 2), str(rows))

        # DNS
        p = write_pcap(os.path.join(d, "dns.pcap"),
                       [F.frame(F.dns_tsig_query(owner_ptr=False, alg_ptr=False,
                                                 mac=b"\x11" * 28), 50000, 53, proto=17)])
        rows, err = tshark(p, "dns", ["frame.number", "dns.tsig.algorithm_name",
                                      "dns.count.add_rr"])
        ck("tshark recognised the DNS TSIG record at all", len(rows) >= 1, err[:200])
        ck("the TSIG algorithm name agrees with tshark's reading",
           any("gss-tsig" in (r[1] if len(r) > 1 else "") for r in rows), str(rows))
        mine = S.dns_tsig_record(F.dns_tsig_query(owner_ptr=False, alg_ptr=False,
                                                  mac=b"\x11" * 28))
        ck("the MAC size agrees with what the record declares", mine["mac_size"] == 28)
        # tshark has no field for the uncompressed size: it is computed from Samba's own
        # push routine, so the README records it as standard-only (LESSON AN).
        # tshark has no field for the uncompressed size, so it is checked against the
        # record's own bytes: with both names written out in full the two must match
        # exactly, which is what makes the pointer case's overshoot meaningful.
        ck("with names written out in full, the computed size equals the bytes on the wire",
           mine["uncompressed_size"] == mine["on_wire_size"],
           "computed %d, on the wire %d" % (mine["uncompressed_size"], mine["on_wire_size"]))
        ptr = S.dns_tsig_record(F.dns_tsig_query(mac=b"\x11" * 28))
        ck("with both names written as pointers the same record measures larger than it is",
           ptr["uncompressed_size"] > ptr["on_wire_size"])
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- impacket
def leg_impacket():
    print("-- impacket SMB2 and DCERPC structures")
    try:
        from impacket.smb3structs import SMB2Packet, SMB2_CREATE, SMB2Create
        from impacket.dcerpc.v5.rpcrt import MSRPCHeader, MSRPCRequestHeader
    except ImportError as e:
        ck("impacket is present to compare against", False, str(e))
        return
    msg = F.create_request("/tmp/evil.so")
    pkt = SMB2Packet(msg)
    ck("impacket reads the same SMB2 command", pkt["Command"] == S.SMB2_CREATE)
    ck("impacket reads the same session id", pkt["SessionID"] == 0x2200)
    ck("impacket reads the same tree id", pkt["TreeID"] == 1)
    cr = SMB2Create(pkt["Data"])
    name = cr["Buffer"][:cr["NameLength"]].decode("utf-16-le")
    ck("impacket reads the same CREATE name", name == "/tmp/evil.so", name)
    ck("sambaguard reads what impacket reads",
       S.smb2_create_name(msg[:64], msg[64:])[0] == name)
    req = F.rpc_request(S.OPNUM_QUERY_SERVICE_STATUS_EX, b"\xaa" * 20, 8)
    h = MSRPCHeader(req)
    ck("impacket reads the same DCERPC call id", h["call_id"] == 8)
    ck("impacket reads the same DCERPC packet type", h["type"] == S.DCERPC_REQUEST)
    rh = MSRPCRequestHeader(req)
    ck("impacket reads the same opnum", rh["op_num"] == S.OPNUM_QUERY_SERVICE_STATUS_EX)
    mine = list(S.dcerpc_pdus(req))
    ck("sambaguard reads the same opnum as impacket",
       struct.unpack_from("<H", mine[0][3], 6)[0] == rh["op_num"])
    # Counterfactual: a little-endian misread of the opnum field would disagree.
    ck("a byte-swapped opnum read would disagree with impacket",
       struct.unpack_from(">H", mine[0][3], 6)[0] != rh["op_num"])


def main():
    leg_heimdal()
    leg_tshark()
    leg_impacket()
    total = len(OK) + len(BAD)
    print("sambaguard cross-check: %d/%d agree" % (len(OK), total))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
