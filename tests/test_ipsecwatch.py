#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Self-test harness for the vendored ipsecwatch package.

Fabricates IKEv1/IKEv2 messages with the module's own ike_forge, frames them in
real Ethernet/IPv4/IPv6/UDP, and runs them through THIS module's production
decode_ethernet -> parse_ike -> IPSecWatch.analyze path (the same code the live
sniffer and the in-app scan use). No sockets, no root, no third-party deps.
Runnable under pytest OR standalone:

    python3 tests/test_ipsecwatch.py

Covers, in order:
  * the DH group registry (RFC 5114 groups 22/23/24, and 24 not being strong);
  * the downgrade correlator's exclusion of the small-subgroup groups;
  * CVE labelling (Logjam does not describe 23/24);
  * the capture path — VLAN tags and IPv6 extension headers;
  * parser hygiene on truncated and malformed input.
"""
import json
import os
import socket
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(HERE, "..", "python", "ipsecwatch")
sys.path.insert(0, PKG)

import ike_forge as F                      # noqa: E402
import ike_constants as C                  # noqa: E402
import ike_detectors as D                  # noqa: E402
import ipsecwatch as IW                    # noqa: E402
from ike_parser import parse_ike           # noqa: E402

ISPI = bytes.fromhex("1111111111111111")
RSPI = bytes.fromhex("2222222222222222")
MAC_A = b"\xaa" * 6
MAC_B = b"\xbb" * 6


# ── builders ────────────────────────────────────────────────────────────────
def ikev1(enc=7, hsh=4, auth=3, dh=14, exch=2):
    a = (F.v1_attr_tv(1, enc) + F.v1_attr_tv(2, hsh)
         + F.v1_attr_tv(3, auth) + F.v1_attr_tv(4, dh))
    tf = F.v1_transform(1, 1, a, True)
    sa = F.v1_sa_payload([F.v1_proposal(1, 1, [tf], True)], 0)
    return F.build_ikev1(ISPI, RSPI, exch, 1, sa)


def ikev2(dh_ids=(14,), encr=(12,), prf=(5,), is_response=False):
    tfs = []
    ent = [(1, e) for e in encr] + [(2, p) for p in prf] + [(4, d) for d in dh_ids]
    for i, (tt, tid) in enumerate(ent):
        tfs.append(F.v2_transform(tt, tid, i == len(ent) - 1))
    sa = F.v2_sa_payload([F.v2_proposal(1, 1, tfs, True)], 0)
    flags = 0x08 | (0x20 if is_response else 0)
    return F.build_ikev2(ISPI, RSPI, 34, 33, sa, flags=flags)


def udp(payload, sport=500, dport=500):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(payload):
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0, 64, 17, 0)
    hdr += socket.inet_aton("10.0.0.1") + socket.inet_aton("10.0.0.2")
    return hdr + payload, 0x0800


def ipv6(payload, eh=None):
    """eh: None, or 0 (Hop-by-Hop) / 43 (Routing) / 44 (Fragment) / 60 (DestOpts)."""
    if eh is None:
        nxt, ext = 17, b""
    else:
        nxt = eh
        ext = (struct.pack("!BBHI", 17, 0, 0, 0) if eh == 44
               else struct.pack("!BB", 17, 0) + b"\x01\x04\x00\x00\x00\x00")
    body = ext + payload
    hdr = struct.pack("!IHBB", 0x60000000, len(body), nxt, 64)
    hdr += socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    hdr += socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    return hdr + body, 0x86DD


def eth(l3, ethertype, tags=0):
    """tags: 0 untagged, 1 single 802.1Q, 2 QinQ (802.1ad outer + 802.1Q inner)."""
    out = MAC_B + MAC_A
    if tags == 1:
        out += struct.pack("!HH", 0x8100, 0x0064)
    elif tags == 2:
        out += struct.pack("!HH", 0x88A8, 0x00C8)
        out += struct.pack("!HH", 0x8100, 0x0064)
    return out + struct.pack("!H", ethertype) + l3


def codes(ike, family="IPv4"):
    """Findings for one message, through parse + analyze."""
    msg = parse_ike(ike, src="10.0.0.9", dst="10.0.0.1",
                    sport=500, dport=500, family=family)
    assert msg is not None
    return {json.loads(f.to_json())["code"] for f in D.IPSecWatch().analyze(msg)}


def codes_via_frame(frame):
    """Findings for a framed packet, through the full capture path."""
    found = []
    runner = IW.IPSecWatchRunner(D.IPSecWatch(), emit=found.append)
    runner.feed_frame(frame)
    return {json.loads(f)["code"] for f in found}, runner.stats


# ── the DH group registry ───────────────────────────────────────────────────
def test_rfc5114_groups_are_weak():
    """22, 23 and 24 all carry the weak-group finding."""
    for g in (22, 23, 24):
        assert "WEAK-DH-GROUP-OFFERED" in codes(ikev1(dh=g)), "group %d" % g
        assert "WEAK-DH-GROUP-OFFERED" in codes(ikev2(dh_ids=(g,))), "group %d v2" % g


def test_group_24_is_not_strong():
    """24 is 2048-bit but unverifiable-seed, so it must not count as strong."""
    assert 24 not in C.DH_GROUPS_STRONG
    assert 24 in C.DH_GROUPS_WEAK


def test_small_subgroup_set_is_23_and_24():
    assert C.DH_GROUPS_SMALL_SUBGROUP == {23, 24}
    assert C.DH_GROUPS_SMALL_SUBGROUP <= C.DH_GROUPS_WEAK


def test_dheater_set_unchanged():
    """D(HE)at stays the two small MODP groups; the RFC 5114 set is separate."""
    assert C.DH_GROUPS_DHEATER == {1, 2}
    assert "DHEATER-WEAK-DH-GROUP-OFFERED" in codes(ikev1(dh=2))
    assert "DHEATER-WEAK-DH-GROUP-OFFERED" not in codes(ikev1(dh=23))


def test_modern_groups_stay_silent():
    for g in (14, 19, 20, 21):
        assert codes(ikev1(dh=g)) == set(), "group %d should be clean" % g


def test_weak_group_detail_text_differs_for_23_24():
    """23/24 are already 2048-bit, so they must not be told to move to >=2048."""
    def detail(g):
        msg = parse_ike(ikev1(dh=g), family="IPv4")
        for f in D.IPSecWatch().analyze(msg):
            d = json.loads(f.to_json())
            if d["code"] == "WEAK-DH-GROUP-OFFERED":
                return d["detail"]
        raise AssertionError("no weak-DH finding for group %d" % g)

    assert "2048" in detail(2)                   # correct advice for a 1024-bit group
    assert "RFC 5114" in detail(23)
    assert "RFC 5114" in detail(24)


# ── the downgrade correlator ────────────────────────────────────────────────
def _correlate(offered, selected):
    watch = D.IPSecWatch()
    out = []
    for ike in (ikev2(dh_ids=offered, is_response=False),
                ikev2(dh_ids=selected, is_response=True)):
        msg = parse_ike(ike, family="IPv4")
        out += [json.loads(f.to_json())["code"] for f in watch.analyze(msg)]
    return set(out)


def test_no_downgrade_when_responder_picks_24():
    """14 offered, 24 picked: a config choice between 2048-bit groups, not an attack."""
    got = _correlate((14, 24), (24,))
    assert "WEAK-DH-GROUP-OFFERED" in got
    assert "DHEATER-DOWNGRADE-DETECTED" not in got


def test_no_downgrade_when_responder_picks_23():
    got = _correlate((14, 23), (23,))
    assert "DHEATER-DOWNGRADE-DETECTED" not in got


def test_downgrade_still_fires_on_a_genuinely_weaker_pick():
    """19 offered, 2 picked: still a real downgrade."""
    assert "DHEATER-DOWNGRADE-DETECTED" in _correlate((19, 2), (2,))


def test_strong_to_strong_is_silent():
    assert _correlate((19, 20), (20,)) == set()


def test_no_downgrade_when_nothing_strong_was_offered():
    """A weak pick is only a downgrade if a strong group was on the table.

    Offer 2 alone and pick 2: the weak-group findings fire, but there was
    nothing to downgrade from. A bite run showed that defaulting the remembered
    offer to a strong group made every weak pick look like an attack, and no
    test noticed, because they all offered a strong group first.
    """
    got = _correlate((2,), (2,))
    assert "WEAK-DH-GROUP-OFFERED" in got
    assert "DHEATER-DOWNGRADE-DETECTED" not in got


def test_no_downgrade_without_a_matching_request():
    """A lone response, with no request remembered for that SPI, is not a downgrade."""
    watch = D.IPSecWatch()
    msg = parse_ike(ikev2(dh_ids=(2,), is_response=True), family="IPv4")
    got = {json.loads(f.to_json())["code"] for f in watch.analyze(msg)}
    assert "DHEATER-DOWNGRADE-DETECTED" not in got


# ── CVE labelling ───────────────────────────────────────────────────────────
def _cves(group):
    """Run the real network_diagnostics mapper over a weak-DH finding."""
    sys.path.insert(0, os.path.join(HERE, ".."))
    import network_diagnostics as nd
    msg = parse_ike(ikev1(dh=group), family="IPv4")
    for f in D.IPSecWatch().analyze(msg):
        d = json.loads(f.to_json())
        if d["code"] == "WEAK-DH-GROUP-OFFERED":
            return nd._ipsec_cves_for(d["code"], d)
    raise AssertionError("no weak-DH finding for group %d" % group)


def test_logjam_kept_for_small_prime_groups():
    assert _cves(2) == ["CVE-2015-4000"]
    assert _cves(22) == ["CVE-2015-4000"]


def test_logjam_dropped_for_23_and_24():
    """Logjam is about small primes; it does not describe two 2048-bit groups."""
    assert _cves(23) == []
    assert _cves(24) == []


def test_other_codes_keep_their_cves():
    sys.path.insert(0, os.path.join(HERE, ".."))
    import network_diagnostics as nd
    assert nd._ipsec_cves_for("DHEATER-WEAK-DH-GROUP-OFFERED", {}) == ["CVE-2022-40735"]
    assert nd._ipsec_cves_for("IKEV1-AGGRESSIVE-MODE-DETECTED", {}) == ["CVE-2002-1623"]


def _normalized(group):
    """The shape Watchtower actually receives, via the real _ipsec_normalize."""
    sys.path.insert(0, os.path.join(HERE, ".."))
    import network_diagnostics as nd
    msg = parse_ike(ikev1(dh=group), family="IPv4")
    for f in D.IPSecWatch().analyze(msg):
        d = json.loads(f.to_json())
        if d["code"] == "WEAK-DH-GROUP-OFFERED":
            return nd._ipsec_normalize(d)
    raise AssertionError("no weak-DH finding for group %d" % group)


def test_normalize_carries_the_group_aware_cves():
    """Go through _ipsec_normalize, not just the mapper.

    Testing the mapper alone let a bite mutation that bypassed it inside
    _ipsec_normalize escape every tier: the helper stayed correct while
    nothing called it.
    """
    assert _normalized(2)["cves"] == ["CVE-2015-4000"]
    assert _normalized(23)["cves"] == []
    assert _normalized(24)["cves"] == []


def test_normalize_keeps_the_rest_of_the_shape():
    n = _normalized(23)
    assert n["code"] == "WEAK-DH-GROUP-OFFERED"
    assert n["severity"] == "HIGH"
    assert n["klass"] == "EXPOSURE"


def test_backend_capture_filter_covers_vlan_and_extension_headers():
    """The filter the in-app scan hands tcpdump, not just the module constant."""
    sys.path.insert(0, os.path.join(HERE, ".."))
    import network_diagnostics as nd
    bpf = nd._IPSEC_BPF
    assert bpf.count("vlan") == 2, "single and double tagging each need a level"
    for eh in ("ip6[6] = 0", "ip6[6] = 43", "ip6[6] = 44", "ip6[6] = 60"):
        assert eh in bpf, eh
    assert "udp port 500" in bpf and "udp port 4500" in bpf


# ── the capture path ────────────────────────────────────────────────────────
def _frames_for(ike):
    """Six packet types x three tagging levels: the 18-frame matrix."""
    out = []
    for name, mk in (("IPv4", lambda p: ipv4(p)),
                     ("IPv6", lambda p: ipv6(p)),
                     ("IPv6+HBH", lambda p: ipv6(p, eh=0)),
                     ("IPv6+Routing", lambda p: ipv6(p, eh=43)),
                     ("IPv6+Fragment", lambda p: ipv6(p, eh=44)),
                     ("IPv6+DestOpts", lambda p: ipv6(p, eh=60))):
        l3, et = mk(udp(ike))
        for tags in (0, 1, 2):
            out.append(("%s/%dtag" % (name, tags), eth(l3, et, tags)))
    return out


def test_all_eighteen_frame_shapes_are_decoded():
    """VLAN-tagged and IPv6-extension-header IKE must reach the detectors."""
    missed = []
    for label, frame in _frames_for(ikev2(dh_ids=(2,))):
        got, stats = codes_via_frame(frame)
        if stats["ike_msgs"] != 1 or "WEAK-DH-GROUP-OFFERED" not in got:
            missed.append(label)
    assert missed == [], "not decoded: %s" % ", ".join(missed)


def test_qinq_and_single_tag_agree_with_untagged():
    """Tagging must not change the verdict, only the framing."""
    ike = ikev2(dh_ids=(23,))
    l3, et = ipv4(udp(ike))
    base, _ = codes_via_frame(eth(l3, et, 0))
    assert base == codes_via_frame(eth(l3, et, 1))[0]
    assert base == codes_via_frame(eth(l3, et, 2))[0]


def test_three_tags_is_not_decoded_but_does_not_crash():
    """Documented limit: the walk stops at two tags."""
    ike = ikev2(dh_ids=(2,))
    l3, et = ipv4(udp(ike))
    frame = (MAC_B + MAC_A
             + struct.pack("!HH", 0x88A8, 0x00C8)
             + struct.pack("!HH", 0x8100, 0x00C9)
             + struct.pack("!HH", 0x8100, 0x0064)
             + struct.pack("!H", et) + l3)
    got, stats = codes_via_frame(frame)
    assert stats["ike_msgs"] == 0
    assert got == set()


def test_frame_cut_off_inside_a_vlan_tag_is_safe():
    """A tagged frame truncated mid-tag must return cleanly, not read past the end.

    The VLAN walk reads two bytes beyond the TPID for the next ethertype; a bite
    run showed that removing its length guard escaped every tier, because no
    test fed it a frame that ends inside a tag.
    """
    ike = ikev2(dh_ids=(2,))
    l3, et = ipv4(udp(ike))
    full_frame = eth(l3, et, 2)
    # Cut at every offset across both tags and just past them.
    for cut in range(12, 26):
        got, stats = codes_via_frame(full_frame[:cut])
        assert stats["ike_msgs"] == 0
        assert got == set()


def test_natt_marker_is_stripped_on_4500():
    ike = ikev2(dh_ids=(2,))
    l3, et = ipv4(udp(F.natt_wrap(ike), sport=4500, dport=4500))
    got, stats = codes_via_frame(eth(l3, et, 0))
    assert stats["ike_msgs"] == 1
    assert "WEAK-DH-GROUP-OFFERED" in got


def test_non_ike_udp_is_ignored():
    l3, et = ipv4(udp(b"not ike at all", sport=53, dport=53))
    got, stats = codes_via_frame(eth(l3, et, 0))
    assert stats["ike_msgs"] == 0 and got == set()


def test_bpf_constant_covers_vlan_and_extension_headers():
    """The advertised filter must match what the decoder can actually read."""
    bpf = IW.DUAL_STACK_BPF
    assert "vlan" in bpf
    for eh in ("ip6[6] = 0", "ip6[6] = 43", "ip6[6] = 44", "ip6[6] = 60"):
        assert eh in bpf, eh


# ── parser hygiene ──────────────────────────────────────────────────────────
def test_truncated_and_empty_input_is_safe():
    assert parse_ike(b"") is None
    assert parse_ike(None) is None
    assert parse_ike(b"\x00\x01\x02") is None


def test_truncated_body_does_not_crash():
    ike = ikev2(dh_ids=(2,))
    for cut in (30, 34, 40, len(ike) - 1):
        parse_ike(ike[:cut], family="IPv4")      # must not raise


def test_zero_spi_on_500_is_not_mistaken_for_natt():
    """An all-zero initiator SPI must not be eaten as a NAT-T marker on 500."""
    tfs = [F.v2_transform(1, 12, False), F.v2_transform(4, 2, True)]
    sa = F.v2_sa_payload([F.v2_proposal(1, 1, tfs, True)], 0)
    ike = F.build_ikev2(bytes(8), bytes(8), 34, 33, sa, flags=0x08)
    msg = parse_ike(ike, sport=500, dport=500, family="IPv4")
    assert msg is not None and msg.version == 2


def test_hardened_proposal_is_silent_both_families():
    for fam in ("IPv4", "IPv6"):
        assert codes(ikev2(dh_ids=(20,), encr=(20,), prf=(6,)), family=fam) == set()


# ── the systemd unit ────────────────────────────────────────────────────────
UNIT_PATH = os.path.join(HERE, "..", "scripts", "ipsecwatch@.service")


def _unit():
    """Parse the unit as data. systemd-analyze returns 0 on several real
    mistakes — notably StartLimit* in [Service], which systemd silently
    ignores — so the properties are asserted here instead."""
    sections, cur = {}, None
    with open(UNIT_PATH) as fh:
        raw_lines = fh.read().splitlines()
    # Join systemd line-continuations first. Without this a multi-line
    # ExecStart is read as its first fragment only, and an assertion about the
    # rest of the command passes or fails for the wrong reason.
    lines, buf = [], ""
    for raw in raw_lines:
        s = raw.strip()
        if buf:
            buf = buf[:-1].rstrip() + " " + s
        elif s.endswith("\\"):
            buf = s
            continue
        else:
            lines.append(s)
            continue
        if buf.endswith("\\"):
            continue
        lines.append(buf)
        buf = ""
    if buf:
        lines.append(buf.rstrip("\\").strip())

    for line in lines:
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1]
            sections.setdefault(cur, {})
        elif "=" in line and cur:
            k, v = line.split("=", 1)
            sections[cur].setdefault(k.strip(), []).append(v.strip())
    return sections


def test_unit_exists_and_parses():
    assert os.path.exists(UNIT_PATH)
    u = _unit()
    assert "Unit" in u and "Service" in u and "Install" in u


def test_unit_capabilities_are_sniff_only():
    """CAP_NET_RAW and nothing else: the sensor never configures an interface."""
    s = _unit()["Service"]
    assert s.get("AmbientCapabilities") == ["CAP_NET_RAW"]
    assert s.get("CapabilityBoundingSet") == ["CAP_NET_RAW"]
    assert s.get("NoNewPrivileges") == ["yes"]
    blob = " ".join(v for vs in s.values() for v in vs)
    assert "CAP_NET_ADMIN" not in blob


def test_unit_is_passive_on_the_network():
    s = _unit()["Service"]
    assert s.get("IPAddressDeny") == ["any"]
    raf = " ".join(s.get("RestrictAddressFamilies", []))
    assert "AF_PACKET" in raf
    assert "AF_INET" not in raf, "the sensor opens no network socket of its own"


def test_unit_gates_start_on_the_self_test():
    pre = " ".join(_unit()["Service"].get("ExecStartPre", []))
    assert "--self-test" in pre


def test_unit_start_limits_are_in_the_unit_section():
    """systemd ignores StartLimit* in [Service] while analyze still returns 0."""
    u = _unit()
    assert "StartLimitIntervalSec" in u["Unit"]
    assert "StartLimitIntervalSec" not in u["Service"]
    assert "StartLimitBurst" in u["Unit"]
    assert "StartLimitBurst" not in u["Service"]


def test_unit_does_not_set_the_knobs_that_would_break_it():
    s = _unit()["Service"]
    assert "PrivateNetwork" not in s, "would hide the watched interface"
    assert "PrivateUsers" not in s, "would break CAP_NET_RAW in the host userns"


def test_unit_hardening_baseline():
    s = _unit()["Service"]
    for k, want in (("ProtectSystem", "strict"), ("MemoryDenyWriteExecute", "yes"),
                    ("RestrictRealtime", "yes"), ("LockPersonality", "yes"),
                    ("SystemCallArchitectures", "native")):
        assert s.get(k) == [want], "%s should be %s" % (k, want)


def test_unit_writes_the_report_the_readme_promises():
    ex = " ".join(_unit()["Service"].get("ExecStart", []))
    assert "--json" in ex and "/var/lib/ragnar/" in ex
    assert "--iface %I" in ex


# ── the module's own self-test ──────────────────────────────────────────────
def test_builtin_self_test_passes():
    """--self-test is what the systemd unit gates ExecStart on."""
    assert IW.self_test(verbose=False) is True


def test_json_report_is_written_and_well_formed(tmp_path=None):
    """The report shape the unit and any reader depend on."""
    import tempfile
    ike = ikev2(dh_ids=(2,))
    l3, et = ipv4(udp(ike))
    frame = eth(l3, et, 0)
    d = tempfile.mkdtemp()
    pcap = os.path.join(d, "f.pcap")
    with open(pcap, "wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        fh.write(struct.pack("<IIII", 0, 0, len(frame), len(frame)))
        fh.write(frame)
    out = os.path.join(d, "report.json")
    assert IW.main(["--pcap", pcap, "--json", out]) == 0
    with open(out) as fh:
        rep = json.load(fh)
    assert rep["module"] == "ipsecwatch"
    assert rep["ike_msgs"] == 1
    assert rep["finding_count"] == len(rep["findings"]) >= 1
    assert {f["code"] for f in rep["findings"]} >= {"WEAK-DH-GROUP-OFFERED"}
    assert rep["generated"].endswith("Z")


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("  ok   %s" % name)
            except Exception as e:
                # Any exception is a failure, not a reason to abandon the run.
                # Catching AssertionError alone let a crashing test take the
                # whole harness down, which a bite run then had to report as
                # "tier did not run" rather than as the catch it was.
                fails += 1
                print("  FAIL %s: %s: %s" % (name, type(e).__name__, e))
    total = len([n for n in globals() if n.startswith("test_")])
    print("ipsecwatch tests: %d/%d" % (total - fails, total))
    sys.exit(1 if fails else 0)
