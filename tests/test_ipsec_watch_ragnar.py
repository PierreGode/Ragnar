"""Ragnar-side wiring of IPsec Watch v2: what the in-app scan hands tcpdump, the
Ethernet-framing gate in front of it, and the daemon unit's log reaching Watchtower.

The vendored module's own tests (tests/test_ipsecwatch.py) cover the engine and the
filter constant; these cover the adapter code around them, which no engine test reads.
"""
import os
import re

import network_diagnostics as nd
import watchtower

HERE = os.path.dirname(os.path.abspath(__file__))
UNIT = os.path.join(HERE, "..", "scripts", "ipsecwatch@.service")


def _fake_capture(monkeypatch, iface, arphrd):
    calls = []
    monkeypatch.setattr(nd, "_lan_guard_iface", lambda interface, label: (iface, None))
    monkeypatch.setattr(nd, "_ipsec_iface_arphrd", lambda name: arphrd)
    monkeypatch.setattr(nd, "_have", lambda tool: True)

    def run(argv, timeout=None, **kw):
        calls.append(list(argv))
        return {"rc": 0, "out": "", "err": ""}
    monkeypatch.setattr(nd, "_run", run)
    return calls


def test_scan_hands_tcpdump_the_vlan_and_extension_header_filter(monkeypatch):
    calls = _fake_capture(monkeypatch, "eth9", 1)
    r = nd.do_ipsec_watch("eth9", seconds=5, quick=True)
    assert r["success"] is True, r
    (argv,) = calls
    assert argv[argv.index("-i") + 1] == "eth9"
    assert argv[-1] == nd._IPSEC_BPF
    assert argv[-1].count("vlan") == 2 and "ip6[6] = 44" in argv[-1]


def test_scan_takes_loopback_framing(monkeypatch):
    calls = _fake_capture(monkeypatch, "lo", 772)
    assert nd.do_ipsec_watch("lo", seconds=5, quick=True)["success"] is True
    assert len(calls) == 1


def test_scan_refuses_a_raw_ip_link_before_capturing(monkeypatch):
    """libpcap rejects the filter's vlan terms on raw IP, and the replay reads frames
    as Ethernet, so a raw-IP modem gets a named error and tcpdump never runs."""
    for arphrd in (65534, 778, 512, 519):
        calls = _fake_capture(monkeypatch, "wwan9", arphrd)
        r = nd.do_ipsec_watch("wwan9", seconds=5, quick=True)
        assert r["success"] is False
        assert "ARPHRD %d" % arphrd in r["error"] and "wwan9" in r["error"]
        assert "Pick an Ethernet interface" in r["error"]
        assert calls == []


def test_unreadable_link_type_leaves_the_choice_to_tcpdump(monkeypatch):
    calls = _fake_capture(monkeypatch, "eth9", None)
    assert nd.do_ipsec_watch("eth9", seconds=5, quick=True)["success"] is True
    assert len(calls) == 1


def test_real_sysfs_loopback_is_ethernet_framed():
    assert nd._ipsec_iface_arphrd("lo") == 772
    assert nd._ipsec_framing_error("lo") is None
    assert nd._ipsec_iface_arphrd("no-such-if0") is None


def test_daemon_log_is_a_watchtower_source():
    """The path the unit appends to is the path Watchtower tails for 'ipsecwatch'."""
    text = open(UNIT).read().replace("\\\n", " ")
    (start,) = [ln for ln in text.splitlines() if ln.startswith("ExecStart=")]
    m = re.search(r">>(\S+?)'", start)
    assert m, start
    assert watchtower.DEFAULT_SOURCES["ipsecwatch"]["paths"] == [m.group(1)]
    assert "exec /usr/bin/python3 -I -u " in start


def test_daemon_unit_runs_as_ragnar_with_the_shared_log_dir():
    s = open(UNIT).read()
    assert re.search(r"^User=ragnar$", s, re.M) and re.search(r"^Group=ragnar$", s, re.M)
    assert re.search(r"^LogsDirectory=ragnar$", s, re.M)
    # A unit-wide StandardOutput=append would also catch the self-test's summary line.
    assert not re.search(r"^StandardOutput=", s, re.M)
    assert not re.search(r"^StateDirectory=", s, re.M), "would chown /var/lib/ragnar recursively"
    assert "ExecStartPre=+/bin/chown ragnar:ragnar /var/lib/ragnar" in s
