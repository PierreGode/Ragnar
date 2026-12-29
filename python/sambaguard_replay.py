#!/usr/bin/env python3
"""Pcap replay tier: the real read_pcap path, over both address families.

The lab kernel here has IPv6 compiled out, so no IPv6 frame can cross a veth and
the lab must skip it loudly. This tier carries IPv6 instead, including extension
header chains and VLAN tags, by writing real capture files and driving the same
entry point a live run uses.
"""
import os
import shutil
import struct
import sys
import tempfile

import sambaguard as S
import sambaguard_fixtures as F
import sambaguard_selftest as T

OK, BAD = [], []


def ck(name, ok, detail=""):
    (OK if ok else BAD).append(name)
    print("%-4s %s%s" % ("ok" if ok else "FAIL", name, "" if ok else "   " + detail))


def write_pcap(path, frames, linktype=1, nano=False, big=False):
    e = ">" if big else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    with open(path, "wb") as fh:
        fh.write(struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 262144, linktype))
        for i, fr in enumerate(frames):
            sub = (i * 1000 * 1000) if nano else (i * 1000)
            fh.write(struct.pack(e + "IIII", 1700000000 + i, sub, len(fr), len(fr)) + fr)
    return path


def replay(path):
    eng = S.Engine()
    last = 0.0
    for ts, lt, frame in S.read_pcap(path):
        last = ts
        eng.process(frame, ts, lt)
    eng.finish(last)
    return eng


def codes(eng):
    return sorted({f["code"] for f in eng.findings})


def attack_frames(af=4, exthdr=False, vlans=()):
    out = T.smb_session(T.svcctl_call(8192, 4252, b"\x41", declared=8192), af=af,
                        exthdr=exthdr, vlans=vlans)
    out += T.smb_session(T.pipe_open("/tmp/evil.so"), af=af, exthdr=exthdr, vlans=vlans)
    out += T.smb_session([(F.set_info_ea([S.AFPINFO_EA_NETATALK]), True),
                          (F.set_info_reply(0xC0000022), False)], af=af, exthdr=exthdr,
                         vlans=vlans)
    out += [F.frame(F.ldap_huge_length(), 50001, 389, af=af, exthdr=exthdr, vlans=vlans),
            F.frame(F.ldap_msg(S.LDAP_TAG_EXTENDED_RESPONSE, F.ber(0x0A, b"\x00")),
                    50002, 389, af=af, exthdr=exthdr, vlans=vlans),
            F.frame(F.ldap_search(controls=[S.LDAP_OID_NOTIFICATION]), 50003, 389, af=af,
                    exthdr=exthdr, vlans=vlans),
            F.frame(F.krb_tcp(b"\x00" * 40, 5 << 20), 50004, 88, af=af, exthdr=exthdr,
                    vlans=vlans),
            F.frame(F.krb_tcp(F.as_req(F.fast_malformed_length())), 50005, 88, af=af,
                    exthdr=exthdr, vlans=vlans),
            F.frame(F.dns_tsig_query(), 50006, 53, proto=17, af=af, exthdr=exthdr,
                    vlans=vlans)]
    out += T.smb_session([(F.tree_connect("\\\\srv\\IPC$"), True),
                          (F.tree_connect_reply(), False),
                          (F.ioctl_request(F.bind(S.MDSSVC_UUID_BYTES, 3), mid=5), True),
                          (F.ioctl_request(F.rpc_request(
                              S.OPNUM_MDSSVC_CMD,
                              F.mdssvc_stub(F.sl_blob([(0x8400, 0, 2)])), 4), mid=6), True)],
                         af=af, exthdr=exthdr, vlans=vlans)
    return out


WANT = ["SMG-001", "SMG-002", "SMG-003", "SMG-004", "SMG-005", "SMG-006",
        "SMG-007", "SMG-008", "SMG-009", "SMG-012", "SMG-051"]


def main():
    d = tempfile.mkdtemp(prefix="sambaguard-replay-")
    try:
        p = write_pcap(os.path.join(d, "v4.pcap"), attack_frames(4))
        ck("every rule fires through the real pcap path over IPv4",
           codes(replay(p)) == WANT, str(codes(replay(p))))
        p = write_pcap(os.path.join(d, "v6.pcap"), attack_frames(6))
        ck("every rule fires over IPv6", codes(replay(p)) == WANT, str(codes(replay(p))))
        p = write_pcap(os.path.join(d, "v6eh.pcap"), attack_frames(6, exthdr=True))
        ck("every rule fires behind an IPv6 extension header chain",
           codes(replay(p)) == WANT, str(codes(replay(p))))
        p = write_pcap(os.path.join(d, "vlan.pcap"), attack_frames(4, vlans=(101,)))
        ck("every rule fires through one VLAN tag", codes(replay(p)) == WANT,
           str(codes(replay(p))))
        p = write_pcap(os.path.join(d, "qinq.pcap"), attack_frames(6, vlans=(101, 202)))
        ck("every rule fires through two VLAN tags over IPv6", codes(replay(p)) == WANT,
           str(codes(replay(p))))
        eng = replay(write_pcap(os.path.join(d, "v6b.pcap"), attack_frames(6)))
        ck("IPv6 findings carry bracketed endpoints that can be split apart",
           all(f["src"].startswith("[") and f["src"].rsplit(":", 1)[0].endswith("]")
               for f in eng.findings), str([f["src"] for f in eng.findings][:3]))
        p = write_pcap(os.path.join(d, "nano.pcap"), attack_frames(4), nano=True)
        ck("a nanosecond capture file reads the same", codes(replay(p)) == WANT)
        p = write_pcap(os.path.join(d, "be.pcap"), attack_frames(4), big=True)
        ck("a big-endian capture file reads the same", codes(replay(p)) == WANT)
        p = write_pcap(os.path.join(d, "sll.pcap"),
                       [b"\x00\x00\x00\x01\x00\x06" + b"\x02\x00\x00\x00\x00\x01"
                        + b"\x00\x00" + struct.pack("!H", S.ETH_P_IP) + fr[14:]
                        for fr in attack_frames(4)], linktype=113)
        ck("a Linux cooked capture reads the same", codes(replay(p)) == WANT,
           str(codes(replay(p))))
        # A file still being written ends mid-record. The property under test is that
        # the reader stops cleanly there, not which rules happen to fall inside the part
        # that arrived.
        whole = open(write_pcap(os.path.join(d, "cut.pcap"), attack_frames(4)), "rb").read()
        full = len(list(S.read_pcap(os.path.join(d, "cut.pcap"))))
        with open(os.path.join(d, "trunc.pcap"), "wb") as fh:
            fh.write(whole[:int(len(whole) * 0.8)])
        got = list(S.read_pcap(os.path.join(d, "trunc.pcap")))
        ck("a capture still being written ends at its last whole record instead of raising",
           0 < len(got) < full, "%d of %d records" % (len(got), full))
        ck("and the records it did read are replayed without raising",
           replay(os.path.join(d, "trunc.pcap")).stats["frames"] == len(got))
        clean = T.smb_session(T.svcctl_call(8192, 4252, b""))
        clean += T.smb_session(T.pipe_open("svcctl"))
        clean += [F.frame(F.ldap_search(), 50000, 389),
                  F.frame(F.krb_tcp(F.as_req(F.fast_valid())), 50007, 88),
                  F.frame(F.dns_tsig_query(owner_ptr=False, alg_ptr=False, mac=b"\x11" * 28,
                                           long_name="lab.test"), 50008, 53, proto=17)]
        for af in (4, 6):
            eng = replay(write_pcap(os.path.join(d, "clean%d.pcap" % af),
                                    T.smb_session(T.svcctl_call(8192, 4252, b""), af=af)
                                    + T.smb_session(T.pipe_open("svcctl"), af=af)
                                    + [F.frame(F.ldap_search(), 50000, 389, af=af),
                                       F.frame(F.krb_tcp(F.as_req(F.fast_valid())), 50007,
                                               88, af=af)]))
            ck("ordinary traffic over IPv%d produces no attack finding" % af,
               not [f for f in eng.findings if f["class"] == "ATTACK"],
               str(codes(eng)))
            ck("and is not silent by accident over IPv%d" % af, "SMG-050" in codes(eng))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    total = len(OK) + len(BAD)
    print("sambaguard replay: %d/%d passed" % (len(OK), total))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
