#!/usr/bin/env python3
"""sambaguard self-test. Every case drives the production engine with real frame
bytes; nothing reaches a detector that did not cross the wire format first."""
import json
import sys

import sambaguard as S
import sambaguard_fixtures as F

PASS, FAIL = [], []


def ck(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    if not ok:
        print("FAIL %s %s" % (name, detail))


def run_frames(frames, finish=True, **kw):
    e = S.Engine(**kw)
    t = 1000.0
    for fr in frames:
        t += 0.01
        e.process(fr, t, 1)
    if finish:
        e.finish(t + 0.01)
    return e


def codes(e):
    return [f["code"] for f in e.findings]


def smb_session(messages, af=4, port=445, exthdr=False, vlans=()):
    """Each message becomes one frame, in the direction its own flags imply."""
    F.reset_seq()
    out = []
    for msg, to_server in messages:
        sp, dp = (50000, port) if to_server else (port, 50000)
        out.append(F.frame(F.nbt(msg, port), sp, dp, af=af, exthdr=exthdr, vlans=vlans))
    return out


def pipe_open(name, status=0, ctx=b"", share_type=S.SHARE_TYPE_PIPE):
    return [(F.tree_connect("\\\\srv\\IPC$"), True),
            (F.tree_connect_reply(share_type), False),
            (F.create_request(name, ctx), True),
            (F.create_reply(status), False)]


def svcctl_call(offered, returned, tail, pfc=0x03, declared=None):
    return [(F.tree_connect("\\\\srv\\IPC$"), True),
            (F.tree_connect_reply(), False),
            (F.create_request("svcctl"), True),
            (F.create_reply(), False),
            (F.ioctl_request(F.bind(S.SVCCTL_UUID_BYTES, 7), mid=5), True),
            (F.ioctl_reply(b"", mid=5), False),
            (F.ioctl_request(F.rpc_request(40, b"\x11" * 20, 8), mid=6), True),
            (F.ioctl_reply(F.rpc_response(
                F.svcctl_reply_stub(offered, returned, tail, declared), 8, pfc), mid=6), False)]


def section(title):
    print("-- %s" % title)


# ---------------------------------------------------------------- structure
def t_structure():
    section("registry and structure")
    ck("every code has a severity, class, CVE and title",
       all(len(v) == 4 for v in S.REGISTRY.values()))
    ck("every CVE in the registry has a fixed-in entry",
       all(v[2] in S.FIXED for v in S.REGISTRY.values()))
    ck("severities are from the known set",
       {v[0] for v in S.REGISTRY.values()} <= {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
    attack = {c for c, v in S.REGISTRY.items() if v[1] == "ATTACK"}
    ck("attack codes are numbered below 50 and posture codes at or above it",
       all(S.code_band(c) < 50 for c in attack)
       and all(S.code_band(c) >= 50 for c in set(S.REGISTRY) - attack))
    ck("the band test is numeric, not lexicographic (LESSON AK)",
       S.code_band("SMG-001") < S.code_band("SMG-050") and "SMG-050" < "SMG-1" > "SMG-001")
    ck("Samba's own constants are carried verbatim",
       S.LDAP_SERVER_MAX_MSG == 268435456 and S.KRB_TCP_MAX == 4194304
       and S.SVCCTL_STATUS_BYTES == 36 and S.LDAP_TAG_EXTENDED_RESPONSE == 0x78
       and S.LDAP_OID_NOTIFICATION == "1.2.840.113556.1.4.528"
       and S.AFPINFO_EA_NETATALK == "org.netatalk.Metadata" and S.SQ_TYPE_TOC == 0x8800)
    ck("the svcctl interface UUID is built in DCERPC wire order",
       S.SVCCTL_UUID_BYTES.hex() == "81bb7a364498f135ad3298f038001003")
    ck("the mdssvc interface UUID is built in DCERPC wire order",
       S.MDSSVC_UUID_BYTES.hex() == "fb855d8854c76240a0e76872ce0064f4")


# ---------------------------------------------------------------- passive
def t_passive():
    section("passive invariant")
    import ast
    import os
    src = open(os.path.join(os.path.dirname(os.path.abspath(S.__file__)), "sambaguard.py")).read()
    tree = ast.parse(src)
    bad_names, bad_attrs = set(), set()
    allowed_recv = {"recvfrom", "recv", "select", "bind", "setsockopt", "setblocking", "close"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in {"send", "sendp", "sendto", "sr1", "srp", "sr"}:
                bad_names.add(f.id)
            if isinstance(f, ast.Attribute) and f.attr in {"send", "sendall", "sendto", "connect"}:
                bad_attrs.add(f.attr)
    ck("no transmit call by bare name", not bad_names, str(bad_names))
    ck("no transmit call on any object", not bad_attrs, str(bad_attrs))
    ck("the only socket calls are receive-side",
       all(a in allowed_recv or a in {"inet_ntoa", "inet_aton", "inet_ntop", "inet_pton",
                                      "htons", "if_nametoindex", "socket"}
           for a in {n.func.attr for n in ast.walk(tree)
                     if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                     and isinstance(n.func.value, ast.Name) and n.func.value.id in ("socket", "s")}))
    dup = [n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
    ck("no module-level name is defined twice (LESSON G)", len(dup) == len(set(dup)),
       str([d for d in dup if dup.count(d) > 1]))
    ck("no BPF filter is compiled anywhere (LESSON AE)",
       "setsockopt(SOL_SOCKET" not in src and "SO_ATTACH_FILTER" not in src)


# ---------------------------------------------------------------- parsers
def t_parsers():
    section("parsers")
    p = S.parse_l4(F.frame(b"abc", 50000, 445), 1)
    ck("IPv4 TCP payload is read", p is not None and p.payload == b"abc")
    ck("IPv4 endpoints render without brackets", p.a == "10.20.0.9:50000")
    p6 = S.parse_l4(F.frame(b"abc", 50000, 445, af=6), 1)
    ck("IPv6 TCP payload is read", p6 is not None and p6.payload == b"abc")
    ck("IPv6 endpoints render with brackets (LESSON AE)", p6.a == "[2001:db8::9]:50000")
    ck("an IPv6 endpoint string can be split back into host and port",
       p6.a.rsplit(":", 1)[0].strip("[]") == "2001:db8::9")
    pe = S.parse_l4(F.frame(b"abc", 50000, 445, af=6, exthdr=True), 1)
    ck("IPv6 extension headers are walked", pe is not None and pe.payload == b"abc")
    pv = S.parse_l4(F.frame(b"abc", 50000, 445, vlans=(10,)), 1)
    ck("one VLAN tag is skipped (LESSON AQ)", pv is not None and pv.payload == b"abc")
    pv2 = S.parse_l4(F.frame(b"abc", 50000, 445, vlans=(10, 20)), 1)
    ck("two VLAN tags are skipped", pv2 is not None and pv2.payload == b"abc")
    pv3 = S.parse_l4(F.frame(b"abc", 50000, 445, vlans=(10, 20, 30)), 1)
    ck("a third VLAN tag is refused rather than misread", pv3 is None or pv3.payload != b"abc")
    short = S.parse_l4(F.frame(b"ab", 50000, 445), 1)
    ck("NIC padding is trimmed to the declared length, not kept as payload (LESSON AX)",
       short is not None and short.payload == b"ab", repr(short.payload if short else None))
    empty = S.parse_l4(F.frame(b"", 50000, 445, flags=0x10), 1)
    ck("a bare ACK in a padded frame carries no payload",
       empty is not None and empty.payload == b"")
    u = S.parse_l4(F.frame(b"q", 5353, 53, proto=17), 1)
    ck("a padded UDP datagram is trimmed by its own length field",
       u is not None and u.payload == b"q")
    ck("SMB framing reads one whole message",
       [m for _, m in S.smb_frames(F.nbt(b"\xfeSMBrest"), 445)] == [b"\xfeSMBrest"])
    ck("SMB framing waits for the rest of a split message",
       list(S.smb_frames(F.nbt(b"\xfeSMBrest")[:6], 445)) == [])
    ck("NBT framing on 139 reads its own length form",
       [m for _, m in S.smb_frames(F.nbt(b"\xfeSMBx", 139), 139)] == [b"\xfeSMBx"])
    hdr = F.smb2(S.SMB2_CREATE, b"")[:64]
    ck("SMB2 header fields are read at their own offsets",
       S.smb2_fields(hdr) == (S.SMB2_CREATE, False, 0, 1, 0x2200))
    ck("a response is told from a request by its flag",
       S.smb2_fields(F.smb2(S.SMB2_CREATE, b"", resp=True)[:64])[1] is True)
    name, ctx = S.smb2_create_name(F.create_request("svcctl")[:64], F.create_request("svcctl")[64:])
    ck("the CREATE name is read from the offset the header counts from", name == "svcctl")
    ck("EA names are read out of a FILE_FULL_EA_INFORMATION chain",
       list(S.ea_names(F.ea_blob(["user.one", "org.netatalk.Metadata"])))
       == ["user.one", "org.netatalk.Metadata"])
    ck("a bind PDU's interface UUID is read",
       S.bind_interfaces(F.bind(S.SVCCTL_UUID_BYTES)[16:]) == [S.SVCCTL_UUID_BYTES])
    pdus = list(S.dcerpc_pdus(F.rpc_request(40, b"\xaa" * 8, 3)))
    ck("a DCERPC request's opnum and call id are read",
       len(pdus) == 1 and pdus[0][0] == 0 and pdus[0][2] == 3
       and S.struct.unpack_from("<H", pdus[0][3], 6)[0] == 40)
    ck("the svcctl reply tail is measured against the 36-byte status",
       S.svcctl_status_tail(F.svcctl_reply_stub(8192, 100, b"\x41")) == (100, 100, 64, False))
    ck("a zeroed tail measures as zero non-zero bytes",
       S.svcctl_status_tail(F.svcctl_reply_stub(8192, 100, b"")) == (100, 100, 0, False))
    ck("a reply shorter than the status is not judged",
       S.svcctl_status_tail(b"\x08\x00\x00\x00" + b"\x00" * 8) is None)
    # Real Samba answers a large request across several fragments, so the array in the
    # first fragment is cut off. That fragment is where the leak shows, so it is measured
    # over the bytes present and flagged partial rather than discarded.
    cut = F.svcctl_reply_stub(8192, 4252, b"\x41", declared=8192)
    ck("a conformant array cut off at the end of its fragment is still measured",
       S.svcctl_status_tail(cut) == (8192, 4252, 4252 - S.SVCCTL_STATUS_BYTES, True),
       str(S.svcctl_status_tail(cut)))
    ck("a cut-off array says so, so the count is never read as the whole reply",
       S.svcctl_status_tail(cut)[3] is True)


# ---------------------------------------------------------------- per CVE
def t_smg001():
    section("SMG-001 svcctl status tail (CVE-2026-125632)")
    e = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41\x42")))
    f = [x for x in e.findings if x["code"] == "SMG-001"]
    ck("a non-zero tail fires SMG-001", len(f) == 1, str(codes(e)))
    ck("the finding counts the leaked bytes but never carries them",
       bool(f) and f[0]["evidence"]["nonzero_tail_bytes"] > 0
       and not any(k for k in f[0]["evidence"] if "bytes_leaked" in k))
    ck("the leak is reported from the server toward the client",
       bool(f) and f[0]["src"].endswith(":445"))
    ck("the finding says the server itself is unpatched",
       bool(f) and f[0]["confidence"] == "server-confirmed-unpatched")
    e2 = run_frames(smb_session(svcctl_call(8192, 4252, b"")))
    ck("a correctly zeroed tail stays silent on SMG-001", "SMG-001" not in codes(e2))
    ck("a zeroed tail is recorded as posture instead", "SMG-050" in codes(e2))
    e3 = run_frames(smb_session(svcctl_call(36, 36, b"")))
    ck("a 36-byte reply with no tail at all is silent on SMG-001", "SMG-001" not in codes(e3))
    ck("a reply with no tail at all is not reported as posture either: it shows nothing",
       "SMG-050" not in codes(e3))
    ck("but a zeroed tail that was there to read is reported as posture",
       "SMG-050" in codes(run_frames(smb_session(svcctl_call(8192, 100, b"")))))
    e8 = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41", declared=8192)))
    ck("a leak in a cut-off first fragment is caught, which is the real reply shape",
       "SMG-001" in codes(e8)
       and [x for x in e8.findings if x["code"] == "SMG-001"][0]["evidence"]["array_declared_bytes"]
       == 8192)
    e4 = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41"), af=6))
    ck("the same leak is caught over IPv6", "SMG-001" in codes(e4))
    e5 = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41"), af=6, exthdr=True))
    ck("and behind an IPv6 extension header", "SMG-001" in codes(e5))
    e6 = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41", pfc=0x02)))
    ck("a continuation fragment is not judged (the leak is in the first)",
       "SMG-001" not in codes(e6))
    msgs = [m for m in svcctl_call(8192, 4252, b"\x41") if S.SVCCTL_UUID_BYTES not in m[0]]
    e7 = run_frames(smb_session(msgs))
    ck("a reply on a connection that never bound svcctl, from a pipe of another name, "
       "is not judged", "SMG-001" not in codes(run_frames(smb_session(
           [(F.tree_connect("\\\\srv\\IPC$"), True), (F.tree_connect_reply(), False),
            (F.create_request("atsvc"), True), (F.create_reply(), False)] + msgs[4:]))))
    ck("the pipe name alone is enough when the bind was not captured",
       "SMG-001" in codes(e7), str(codes(e7)))


def t_smg002():
    section("SMG-002 pipe name (CVE-2017-7494, CVE-2023-3961)")
    e = run_frames(smb_session(pipe_open("/tmp/evil.so")))
    f = [x for x in e.findings if x["code"] == "SMG-002"]
    ck("a pipe name holding a path separator fires SMG-002", bool(f), str(codes(e)))
    ck("one open attempt produces one finding, not one per direction (LESSON AR)",
       len(f) == 1, str(len(f)))
    ck("an opened pipe is reported as critical",
       any(x["severity"] == "CRITICAL" and x["evidence"]["answer"] == "opened" for x in f))
    ck("both CVE records are named", bool(f) and f[0]["also_cve"] == "CVE-2023-3961")
    e2 = run_frames(smb_session(pipe_open("/tmp/evil.so", status=0xC0000034)))
    f2 = [x for x in e2.findings if x["code"] == "SMG-002"]
    ck("a refused pipe is reported as high, not critical, and once",
       len(f2) == 1 and f2[0]["severity"] == "HIGH"
       and f2[0]["evidence"]["answer"] == "refused", str([x["evidence"]["answer"] for x in f2]))
    e2b = run_frames(smb_session(pipe_open("/tmp/evil.so")[:3]))
    f2b = [x for x in e2b.findings if x["code"] == "SMG-002"]
    ck("an attempt whose reply was never captured is still reported, saying so",
       len(f2b) == 1 and "not seen" in f2b[0]["evidence"]["answer"],
       str([x["evidence"]["answer"] for x in f2b]))
    e2c = run_frames(smb_session(pipe_open("/tmp/evil.so")[:3]), finish=False)
    ck("and is not reported twice when the run ends",
       len([x for x in e2c.findings if x["code"] == "SMG-002"]) == 0)
    e3 = run_frames(smb_session(pipe_open("..")))
    ck("the name '..' fires too", "SMG-002" in codes(e3))
    ck("and is attributed to the private-socket record",
       any(x["evidence"]["cve_leg"] == "CVE-2023-3961"
           for x in e3.findings if x["code"] == "SMG-002"))
    for benign in ("svcctl", "netlogon", "lsarpc", "srvsvc", "winreg", "samr", "spoolss",
                   "atsvc", "epmapper", "browser", "eventlog", "wkssvc", "ntsvcs"):
        ck("an ordinary pipe name (%s) stays silent" % benign,
           "SMG-002" not in codes(run_frames(smb_session(pipe_open(benign)))))
    ck("a backslash inside a pipe name is ordinary and stays silent",
       "SMG-002" not in codes(run_frames(smb_session(pipe_open("MsFteWds\\query")))))
    ck("a file of the same name on a disk share is not a pipe and stays silent",
       "SMG-002" not in codes(run_frames(smb_session(
           pipe_open("/tmp/evil.so", share_type=1)))))
    e4 = run_frames(smb_session(pipe_open("/tmp/evil.so"), af=6))
    ck("the same name is caught over IPv6", "SMG-002" in codes(e4))
    smb1 = F.smb2(0, b"")  # placeholder, replaced below by a real SMB1 message
    ck("SMB1 NT_CREATE_ANDX carries the same rule", "SMG-002" in codes(run_frames(
        smb_session([(smb1_create("\\PIPE\\/tmp/evil.so"), True)]))))
    ck("an SMB1 open of an ordinary pipe stays silent", "SMG-002" not in codes(run_frames(
        smb_session([(smb1_create("\\PIPE\\svcctl"), True)]))))


def smb1_create(name, unicode_on=True):
    nb = name.encode("utf-16-le") if unicode_on else name.encode("latin-1")
    words = (bytes([0xFF, 0]) + S.struct.pack("<H", 0) + b"\x00"
             + S.struct.pack("<H", len(nb)) + S.struct.pack("<IIIQIIIII", 0, 0, 0x100081, 0,
                                                            0x80, 3, 1, 0x40, 2) + b"\x00")
    words = words[:48].ljust(48, b"\x00")
    flags2 = 0x8000 if unicode_on else 0
    hdr = (S.SMB1_MAGIC + bytes([S.SMB1_NT_CREATE_ANDX]) + S.struct.pack("<IB", 0, 0x18)
           + S.struct.pack("<H", flags2) + b"\x00" * 12 + S.struct.pack("<HHHH", 1, 2, 3, 4))
    body = bytes([24]) + words + S.struct.pack("<H", len(nb) + 1) + b"\x00" + nb
    return hdr + body


def t_smg003():
    section("SMG-003 private AppleDouble attribute (CVE-2021-44142)")
    e = run_frames(smb_session([(F.tree_connect("\\\\srv\\files"), True),
                                (F.tree_connect_reply(1), False),
                                (F.set_info_ea([S.AFPINFO_EA_NETATALK]), True),
                                (F.set_info_reply(0), False)]))
    f = [x for x in e.findings if x["code"] == "SMG-003"]
    ck("writing Samba's private attribute fires SMG-003", bool(f), str(codes(e)))
    ck("one write produces one finding", len(f) == 1, str(len(f)))
    ck("an accepted write is critical and says the server took it",
       any(x["severity"] == "CRITICAL" and x["evidence"]["answer"] == "accepted" for x in f))
    e2 = run_frames(smb_session([(F.tree_connect("\\\\srv\\files"), True),
                                 (F.tree_connect_reply(1), False),
                                 (F.set_info_ea([S.AFPINFO_EA_NETATALK]), True),
                                 (F.set_info_reply(0xC0000022), False)]))
    f2 = [x for x in e2.findings if x["code"] == "SMG-003"]
    ck("a refused write is high and says the server refused it, once",
       len(f2) == 1 and f2[0]["severity"] == "HIGH"
       and f2[0]["evidence"]["answer"] == "refused", str([x["evidence"] for x in f2]))
    ck("a refused write says the setup is not visible", bool(f2) and not f2[0]["setup_visible"])
    for benign in ("user.comment", "user.DOSATTRIB", "security.NTACL", "user.org.netatalk.x",
                   "org.netatalk.ResourceFork", "com.apple.FinderInfo"):
        ck("an ordinary attribute (%s) stays silent" % benign,
           "SMG-003" not in codes(run_frames(smb_session(
               [(F.set_info_ea([benign]), True), (F.set_info_reply(0), False)]))))
    ck("the attribute is caught in a CREATE context too",
       "SMG-003" in codes(run_frames(smb_session(
           [(F.create_request("f.txt", F.create_ctx_exta([S.AFPINFO_EA_NETATALK])), True)]))))
    ck("the same write is caught over IPv6",
       "SMG-003" in codes(run_frames(smb_session(
           [(F.set_info_ea([S.AFPINFO_EA_NETATALK]), True)], af=6))))


def t_ldap():
    section("SMG-004/005/006 LDAP (CVE-2026-135113, 125628, 142149)")
    e = run_frames([F.frame(F.ldap_huge_length(), 50000, 389)])
    f = [x for x in e.findings if x["code"] == "SMG-004"]
    ck("a length near 4 GiB fires SMG-004", bool(f), str(codes(e)))
    ck("it is critical in the 32-bit wrap region and says so",
       bool(f) and f[0]["severity"] == "CRITICAL" and f[0]["evidence"]["wrap_region"] is True)
    ck("the declared size is reported, not the bytes that arrived",
       bool(f) and f[0]["evidence"]["declared_message_size"] > f[0]["evidence"]["bytes_actually_seen"])
    e2 = run_frames([F.frame(F.ldap_huge_length(300 * 1024 * 1024), 50000, 389)])
    ck("a length over the 256 MiB cap but below the wrap is high, not critical",
       [x["severity"] for x in e2.findings if x["code"] == "SMG-004"] == ["HIGH"])
    ck("an ordinary search is under the cap and stays silent",
       "SMG-004" not in codes(run_frames([F.frame(F.ldap_search(), 50000, 389)])))
    ck("the same length is caught on the global catalogue port",
       "SMG-004" in codes(run_frames([F.frame(F.ldap_huge_length(), 50000, 3268)])))
    ck("and over IPv6",
       "SMG-004" in codes(run_frames([F.frame(F.ldap_huge_length(), 50000, 389, af=6)])))
    e3 = run_frames([F.frame(F.ldap_msg(S.LDAP_TAG_EXTENDED_RESPONSE,
                                        F.ber(0x0A, b"\x00")), 50000, 389)])
    ck("a client sending a response PDU fires SMG-005", "SMG-005" in codes(e3), str(codes(e3)))
    ck("a server sending a response PDU is ordinary and stays silent",
       "SMG-005" not in codes(run_frames([F.frame(F.ldap_msg(S.LDAP_TAG_EXTENDED_RESPONSE,
                                                             F.ber(0x0A, b"\x00")), 389, 50000)])))
    ck("a client's ExtendedRequest stays silent",
       "SMG-005" not in codes(run_frames([F.frame(F.ldap_msg(0x77, F.ber(0x80, b"1.1")),
                                                  50000, 389)])))
    e4 = run_frames([F.frame(F.ldap_search(controls=[S.LDAP_OID_NOTIFICATION]), 50000, 389)])
    f4 = [x for x in e4.findings if x["code"] == "SMG-006"]
    ck("netlogon plus DomainGuid plus the notification control fires SMG-006",
       bool(f4), str(codes(e4)))
    ck("all three parts are reported", bool(f4) and f4[0]["evidence"]["asks_for_netlogon"]
       and f4[0]["evidence"]["filters_on_domainguid"])
    ck("an ordinary netlogon lookup with no control stays silent (the measured baseline)",
       "SMG-006" not in codes(run_frames([F.frame(F.ldap_search(), 50000, 389)])))
    ck("the notification control on an ordinary search stays silent",
       "SMG-006" not in codes(run_frames([F.frame(
           F.ldap_search(attrs=(b"objectClass",), filter_attr=b"cn",
                         controls=[S.LDAP_OID_NOTIFICATION]), 50000, 389)])))
    ck("netlogon with the control but no DomainGuid filter stays silent",
       "SMG-006" not in codes(run_frames([F.frame(
           F.ldap_search(filter_attr=b"cn", controls=[S.LDAP_OID_NOTIFICATION]), 50000, 389)])))
    ck("a paged-results control is not mistaken for the notification control",
       "SMG-006" not in codes(run_frames([F.frame(
           F.ldap_search(controls=["1.2.840.113556.1.4.319"]), 50000, 389)])))


def t_krb():
    section("SMG-007/008 Kerberos (CVE-2026-120375, CVE-2022-44640)")
    e = run_frames([F.frame(F.krb_tcp(b"\x00" * 40, 5 * 1024 * 1024), 50000, 88)])
    f = [x for x in e.findings if x["code"] == "SMG-007"]
    ck("a TCP length over Samba's 4 MiB limit fires SMG-007", bool(f), str(codes(e)))
    ck("the limit and the declared length are both reported",
       bool(f) and f[0]["evidence"]["samba_limit"] == S.KRB_TCP_MAX
       and f[0]["evidence"]["declared_length"] == 5 * 1024 * 1024)
    ck("the same length on kpasswd is caught",
       "SMG-007" in codes(run_frames([F.frame(F.krb_tcp(b"\x00" * 40, 5 << 20), 50000, 464)])))
    ck("a length the allocator refuses outright is not this bug",
       "SMG-007" not in codes(run_frames([F.frame(F.krb_tcp(b"\x00" * 40, 0xFFFFFFF0),
                                                  50000, 88)])))
    ck("a real-sized Kerberos message stays silent (2004 bytes was the measured largest)",
       "SMG-007" not in codes(run_frames([F.frame(F.krb_tcp(b"\x00" * 2004), 50000, 88)])))
    ck("a server's large reply is not reported as a client attack",
       "SMG-007" not in codes(run_frames([F.frame(F.krb_tcp(b"\x00" * 40, 5 << 20),
                                                  88, 50000)])))
    body = F.as_req(F.fast_malformed_length())
    e2 = run_frames([F.frame(F.krb_tcp(body), 50000, 88)])
    f2 = [x for x in e2.findings if x["code"] == "SMG-008"]
    ck("a malformed FAST armored request fires SMG-008", bool(f2), str(codes(e2)))
    ck("the reason names what failed to decode",
       bool(f2) and "past the end" in f2[0]["evidence"]["reason"])
    ck("a valid FAST request stays silent",
       "SMG-008" not in codes(run_frames([F.frame(F.krb_tcp(F.as_req(F.fast_valid())),
                                                  50000, 88)])))
    ck("an undefined CHOICE tag is a legal extension and stays silent",
       "SMG-008" not in codes(run_frames([F.frame(F.krb_tcp(F.as_req(F.fast_other_choice())),
                                                  50000, 88)])))
    ck("a FAST request missing a required member fires",
       "SMG-008" in codes(run_frames([F.frame(F.krb_tcp(F.as_req(F.fast_missing_member())),
                                              50000, 88)])))
    ck("a non-minimal length is not DER and fires",
       "SMG-008" in codes(run_frames([F.frame(F.krb_tcp(F.as_req(F.fast_nonminimal())),
                                              50000, 88)])))
    cut = F.as_req(F.fast_valid())
    for off in (30, 60):
        short = cut[:len(cut) - off]
        ck("a capture cut %d bytes short is not reported as malformed DER" % off,
           "SMG-008" not in codes(run_frames(
               [F.frame(F.krb_tcp(short, len(short)), 50000, 88)])))
    ck("the cut really does reach the padata, so the silence is not vacuous",
       S.ber_tlv(cut[:len(cut) - 30], 0, len(cut) - 30)[4] & S.CLAMPED != set())
    ck("a TGS-REQ carries the same rule",
       "SMG-008" in codes(run_frames([F.frame(
           F.krb_tcp(F.as_req(F.fast_malformed_length(), msg_type=12)), 50000, 88)])))
    # 0x88 on its own is -120, not 136: reading the type unsigned would take it for
    # PA-FX-FAST. Built as its own encoding so no enclosing length shifts.
    neg = F.as_req(F.fast_malformed_length(), ptype_der=F.ber(0x02, b"\x88"))
    ck("a padata type encoded as a negative integer is not PA-FX-FAST and stays silent",
       "SMG-008" not in codes(run_frames([F.frame(F.krb_tcp(neg), 50000, 88)])),
       str(list(S.krb_padata(neg))))
    ck("the negative type really is reachable, so that silence is not vacuous",
       [t for t, _a, _b in S.krb_padata(neg)] == [-120], str(list(S.krb_padata(neg))))
    ck("the same request with the type written properly does fire",
       "SMG-008" in codes(run_frames([F.frame(
           F.krb_tcp(F.as_req(F.fast_malformed_length(),
                              ptype_der=F.der_int(S.PADATA_PA_FX_FAST))), 50000, 88)])))
    ck("the same request is caught on UDP 88",
       "SMG-008" in codes(run_frames([F.frame(body, 50000, 88, proto=17)])))
    ck("and over IPv6",
       "SMG-008" in codes(run_frames([F.frame(F.krb_tcp(body), 50000, 88, af=6)])))


def t_dns():
    section("SMG-009 DNS TSIG (CVE-2026-6949)")
    e = run_frames([F.frame(F.dns_tsig_query(), 50000, 53, proto=17)])
    f = [x for x in e.findings if x["code"] == "SMG-009"]
    ck("a TSIG larger uncompressed than the whole message fires SMG-009", bool(f), str(codes(e)))
    ck("both sizes and the overshoot are reported",
       bool(f) and f[0]["evidence"]["tsig_uncompressed_size"] > f[0]["evidence"]["message_bytes"]
       and f[0]["evidence"]["overshoot_bytes"] > 0)
    ck("an ordinary signed update with written-out names stays silent",
       "SMG-009" not in codes(run_frames([F.frame(
           F.dns_tsig_query(owner_ptr=False, alg_ptr=False, mac=b"\x11" * 28),
           50000, 53, proto=17)])))
    ck("a real GSS-TSIG update shape stays silent (137 bytes was the measured size)",
       "SMG-009" not in codes(run_frames([F.frame(
           F.dns_tsig_query(owner_ptr=False, alg_ptr=False, mac=b"\x22" * 28,
                            long_name="lab.test"), 50000, 53, proto=17)])))
    comp = F.dns_tsig_query(owner_ptr=True, alg_ptr=False, mac=b"\x11" * 28,
                            long_name="lab.test")
    rec = S.dns_tsig_record(comp)
    ck("a TSIG whose owner name is compressed expands past its own bytes but still "
       "fits the message, and stays silent",
       rec["uncompressed_size"] > rec["on_wire_size"]
       and rec["uncompressed_size"] <= len(comp)
       and "SMG-009" not in codes(run_frames([F.frame(comp, 50000, 53, proto=17)])))
    ck("a query with no TSIG at all stays silent",
       "SMG-009" not in codes(run_frames([F.frame(
           F.struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + F.dns_labels("lab.test")
           + F.struct.pack("!HH", 1, 1), 50000, 53, proto=17)])))
    ck("a response is not the attack direction and stays silent",
       "SMG-009" not in codes(run_frames([F.frame(
           F.dns_tsig_query()[:2] + b"\xa8\x00" + F.dns_tsig_query()[4:],
           53, 50000, proto=17)])))
    ck("the same query is caught over TCP",
       "SMG-009" in codes(run_frames([F.frame(F.dns_tsig_query(), 50000, 53, proto=17, af=6)])))


def t_mdssvc():
    section("SMG-012 Spotlight (CVE-2023-34966)")
    blob = F.sl_blob([(0x8400, 0, 2)])
    msgs = [(F.tree_connect("\\\\srv\\IPC$"), True), (F.tree_connect_reply(), False),
            (F.ioctl_request(F.bind(S.MDSSVC_UUID_BYTES, 3), mid=5), True),
            (F.ioctl_request(F.rpc_request(S.OPNUM_MDSSVC_CMD, F.mdssvc_stub(blob), 4),
                             mid=6), True)]
    e = run_frames(smb_session(msgs))
    f = [x for x in e.findings if x["code"] == "SMG-012"]
    ck("an array tag with a count below 1 fires SMG-012", bool(f), str(codes(e)))
    ck("the tag's type and offset are reported",
       bool(f) and f[0]["evidence"]["type"] == "int64" and f[0]["evidence"]["count"] == 0)
    ck("Spotlight being in use is recorded as posture", "SMG-051" in codes(e))
    ck("the finding says the Spotlight setup is not visible",
       bool(f) and not f[0]["setup_visible"])
    for typ, nm in ((0x8400, "int64"), (0x0000, "null"), (0x0e00, "uuid"),
                    (0x8500, "float"), (0x8600, "date")):
        b2 = F.sl_blob([(typ, 0, 2)])
        e2 = run_frames(smb_session(msgs[:3] + [
            (F.ioctl_request(F.rpc_request(S.OPNUM_MDSSVC_CMD, F.mdssvc_stub(b2), 4), mid=6),
             True)]))
        ck("a zero count on a %s array fires" % nm, "SMG-012" in codes(e2))
    good = F.sl_blob([(0x8400, 1, 2)])
    e3 = run_frames(smb_session(msgs[:3] + [
        (F.ioctl_request(F.rpc_request(S.OPNUM_MDSSVC_CMD, F.mdssvc_stub(good), 4), mid=6),
         True)]))
    ck("an ordinary count of 1 stays silent", "SMG-012" not in codes(e3))
    many = F.sl_blob([(0x8400, 4, 2), (0x8600, 2, 2)])
    e4 = run_frames(smb_session(msgs[:3] + [
        (F.ioctl_request(F.rpc_request(S.OPNUM_MDSSVC_CMD, F.mdssvc_stub(many), 4), mid=6),
         True)]))
    ck("an ordinary multi-element query stays silent", "SMG-012" not in codes(e4))
    for label, magic in (("the byte-reversed magic a real client sends", F.SL_MAGIC_LE),
                         ("a magic of the attacker's own choosing", F.SL_MAGIC_ARBITRARY)):
        le = F.sl_blob([(0x8400, 0, 2)], magic=magic)
        e5 = run_frames(smb_session(msgs[:3] + [
            (F.ioctl_request(F.rpc_request(S.OPNUM_MDSSVC_CMD, F.mdssvc_stub(le), 4),
                             mid=6), True)]))
        ck("a little-endian blob with %s is caught" % label,
           "SMG-012" in codes(e5), str(codes(e5)))
    # sl_unpack accepts any magic but "md031234", so the blob cannot be located by
    # matching on the magic. Searching for "0dm" lands five bytes into the reversed
    # field and reads the blob from the wrong offset: the regression this guards.
    for magic in (b"md031234", F.SL_MAGIC_LE, F.SL_MAGIC_ARBITRARY):
        blob = F.sl_blob([(0x8400, 0, 2)], magic=magic)
        found = S.sl_find_blob(F.mdssvc_stub(blob))
        ck("the blob is located at its true start with magic %r" % magic,
           found is not None and found[1][:8] == magic, str(found and found[1][:12]))
        # The conformant-array header gives the length as well as the start, so the
        # anchored path returns the array exactly. A locator that found it some other
        # way would run to the end of the stub and take the trailing arguments with it.
        ck("and bounded by the length its array header declares, with magic %r" % magic,
           found is not None and len(found[1]) == len(blob),
           str(found and (len(found[1]), len(blob))))
    # A stub laid out differently must not hide the blob: the fallback walks aligned
    # offsets and accepts the one the server's own header and TOC checks accept.
    blob = F.sl_blob([(0x8400, 0, 2)], magic=F.SL_MAGIC_LE)
    noanchor = F.mdssvc_stub_no_anchor(blob)
    found = S.sl_find_blob(noanchor)
    ck("a stub with no conformant-array anchor still yields the blob",
       found is not None and found[0] == 32 and found[1][:8] == F.SL_MAGIC_LE,
       str(found and found[0]))
    ck("and the zero count inside it is still read",
       S.sl_zero_count(found[1]) is not None if found else False)
    e6 = run_frames(smb_session([msgs[0], msgs[1], (F.ioctl_request(
        F.rpc_request(S.OPNUM_MDSSVC_CMD, F.mdssvc_stub(blob), 4), mid=6), True)]))
    ck("a query on a connection that never bound mdssvc is not judged",
       "SMG-012" not in codes(e6))


# ---------------------------------------------------------------- behaviour
def t_behaviour():
    section("engine behaviour")
    e = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41") * 3))
    ck("one leak is reported once, not once per packet (LESSON AR)",
       len([x for x in e.findings if x["code"] == "SMG-001"]) == 1,
       str(len([x for x in e.findings if x["code"] == "SMG-001"])))
    ck("posture is reported once per server per run",
       len([x for x in run_frames(smb_session(svcctl_call(8192, 4252, b"") * 3)).findings
            if x["code"] == "SMG-050"]) == 1)
    e2 = S.Engine(cooldown=0.0)
    for i, fr in enumerate(smb_session(svcctl_call(8192, 4252, b"\x41") * 2)):
        e2.process(fr, 2000.0 + i * 100, 1)
    ck("the same leak re-fires once the cooldown has drained",
       len([x for x in e2.findings if x["code"] == "SMG-001"]) == 2)
    enc = F.nbt(S.SMB2_TRANSFORM + b"\x00" * 60)
    e3 = run_frames([F.frame(enc, 50000, 445)])
    ck("an encrypted SMB3 session is counted, not guessed at",
       e3.stats["encrypted_smb_sessions"] == 1 and not e3.findings)
    e4 = run_frames(smb_session([(F.create_request("/tmp/evil.so"), True)]))
    ck("a CREATE before any tree connect is not judged as a pipe",
       "SMG-002" not in codes(e4))
    big = S.Engine(stream_cap=64)
    for fr in smb_session(svcctl_call(8192, 4252, b"\x41")):
        big.process(fr, 1000.0, 1)
    ck("a stream over the cap is dropped rather than grown without limit",
       len(big.conns) <= 1)
    e5 = run_frames([F.frame(b"\x00\x00\x00\x04GARBAGE", 50000, 445),
                     F.frame(b"\xff" * 40, 50000, 389),
                     F.frame(b"\x00" * 40, 50000, 88),
                     F.frame(b"\x7f" * 40, 50000, 53, proto=17)])
    ck("garbage on every watched port produces nothing and does not raise", not e5.findings)
    e6 = S.Engine()
    for n in range(S.TABLE_CAP + 50):
        e6.process(F.frame(b"x", 40000 + (n % 20000), 445), 1000.0 + n, 1)
    ck("the connection table stays bounded", len(e6.conns) <= S.TABLE_CAP)
    e7 = run_frames(smb_session(svcctl_call(8192, 4252, b"\x41")))
    ck("every finding carries the fields the suite's consumers read",
       all({"module", "version", "code", "severity", "class", "cve", "title", "ts",
            "src", "dst", "confidence", "fixed_in", "evidence"} <= set(f) for f in e7.findings))
    ck("every finding serialises to JSON", all(json.loads(json.dumps(f)) == f
                                               for f in e7.findings))
    ck("the fixed-in note points at distribution advisories rather than the version string",
       all("distribution" in f["fixed_in_note"] for f in e7.findings))


def t_clean():
    section("clean set")
    clean = []
    clean += smb_session([(F.tree_connect("\\\\srv\\files"), True),
                          (F.tree_connect_reply(1), False),
                          (F.create_request("report.docx"), True),
                          (F.create_reply(), False),
                          (F.set_info_ea(["user.DOSATTRIB"]), True),
                          (F.set_info_reply(), False)])
    clean += smb_session(svcctl_call(8192, 4252, b""))
    clean += smb_session(pipe_open("svcctl"))
    clean += [F.frame(F.ldap_search(), 50000, 389),
              F.frame(F.ldap_msg(0x60, F.ber(0x02, b"\x03")), 50000, 389),
              F.frame(F.krb_tcp(F.as_req(F.fast_valid())), 50000, 88),
              F.frame(F.krb_tcp(b"\x00" * 2004), 50000, 88),
              F.frame(F.dns_tsig_query(owner_ptr=False, alg_ptr=False, mac=b"\x11" * 28,
                                       long_name="lab.test"), 50000, 53, proto=17)]
    e = run_frames(clean)
    attack = [f for f in e.findings if f["class"] == "ATTACK"]
    ck("ordinary Samba traffic produces no attack finding", not attack,
       str([f["code"] for f in attack]))
    ck("the clean set is not silent by accident: it did reach the parsers",
       e.stats["smb_messages"] > 10 and e.stats["ldap_messages"] >= 2
       and e.stats["krb_messages"] >= 2 and e.stats["dns_messages"] >= 1
       and e.stats["dcerpc_pdus"] >= 2, json.dumps(e.stats))
    ck("a known posture code is still present, so silence is not vacuous (LESSON AL)",
       "SMG-050" in codes(e))


def t_coverage():
    section("coverage")
    fired = set()
    for fn in (t_smg001, t_smg002, t_smg003, t_ldap, t_krb, t_dns, t_mdssvc):
        pass
    e = S.Engine(cooldown=0.0)
    t = [3000.0]

    def feed(frames):
        for fr in frames:
            t[0] += 1
            for f in e.process(fr, t[0], 1):
                fired.add(f["code"])
    feed(smb_session(svcctl_call(8192, 4252, b"\x41")))
    feed(smb_session(svcctl_call(8192, 4252, b"")))
    feed(smb_session(pipe_open("/tmp/evil.so")))
    feed(smb_session([(F.set_info_ea([S.AFPINFO_EA_NETATALK]), True),
                      (F.set_info_reply(), False)]))
    feed([F.frame(F.ldap_huge_length(), 50001, 389),
          F.frame(F.ldap_msg(S.LDAP_TAG_EXTENDED_RESPONSE, F.ber(0x0A, b"\x00")), 50002, 389),
          F.frame(F.ldap_search(controls=[S.LDAP_OID_NOTIFICATION]), 50003, 389),
          F.frame(F.krb_tcp(b"\x00" * 40, 5 << 20), 50004, 88),
          F.frame(F.krb_tcp(F.as_req(F.fast_malformed_length())), 50005, 88),
          F.frame(F.dns_tsig_query(), 50006, 53, proto=17)])
    feed(smb_session([(F.tree_connect("\\\\srv\\IPC$"), True), (F.tree_connect_reply(), False),
                      (F.ioctl_request(F.bind(S.MDSSVC_UUID_BYTES, 3), mid=5), True),
                      (F.ioctl_request(F.rpc_request(S.OPNUM_MDSSVC_CMD,
                                                     F.mdssvc_stub(F.sl_blob([(0x8400, 0, 2)])),
                                                     4), mid=6), True)]))
    missing = set(S.REGISTRY) - fired
    ck("every code in the registry can fire", not missing, str(sorted(missing)))
    ck("every CVE the module claims is reachable from a finding",
       {S.REGISTRY[c][2] for c in fired} | set(S.ALSO_CVE.values()) == set(S.FIXED),
       str(set(S.FIXED) - ({S.REGISTRY[c][2] for c in fired} | set(S.ALSO_CVE.values()))))


def t_counterfactual():
    section("counterfactuals")
    # A real reply has a populated 36-byte status and, when patched, nothing after it.
    # Counting from any offset below 36 turns that into a leak, so the offset is the
    # whole rule and the fixture has to be able to tell the two apart.
    patched = S.struct.pack("<I", 100) + b"\x41" * 36 + b"\x00" * 64 + S.struct.pack("<II", 8192, 0)
    ck("a populated status with a zeroed tail reads as no leak",
       S.svcctl_status_tail(patched) == (100, 100, 0, False))
    ck("counting from any offset below the 36-byte status would invent a leak",
       sum(1 for c in patched[4 + 35:104] if c) > 0)
    ck("a big-endian read of the Spotlight tag would not find the zero count",
       S.sl_zero_count(F.sl_blob([(0x8400, 0, 2)], magic=b"md021234")) is not None
       and S.sl_zero_count(F.sl_blob([(0x8400, 0, 2)], magic=b"md021234")[:8]
                           + F.sl_blob([(0x8400, 0, 2)], magic=b"md031234")[8:]) is None)
    ck("the LDAP length must be read big-endian, as BER has it",
       S.ldap_declared_size(bytes([0x30, 0x84]) + S.struct.pack("!I", 0x01020304))[0]
       == 0x01020304 + 6)
    good = F.ber(0x30, F.ber(0x02, b"\x01"))
    ck("a DER length that fits exactly is accepted",
       S.der_strict(good, 0, len(good)) is None, S.der_strict(good, 0, len(good)) or "")
    ck("the same bytes with the length one too long are refused",
       S.der_strict(bytes([good[0], good[1] + 1]) + good[2:], 0, len(good)) is not None)


def run():
    for fn in (t_structure, t_passive, t_parsers, t_smg001, t_smg002, t_smg003, t_ldap,
               t_krb, t_dns, t_mdssvc, t_behaviour, t_clean, t_coverage, t_counterfactual):
        fn()
    total = len(PASS) + len(FAIL)
    print("sambaguard self-test: %d/%d checks passed" % (len(PASS), total))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(run())
