"""TLS Watch v14: a QUIC ClientHello split across Initial packets, from a real browser.

tests/fixtures/quic_chromium156_pq_split.pcap holds the first flight of one QUIC
connection attempt by Chromium 156: two 1250-byte client Initials. Its ClientHello
offers X25519MLKEM768 and is about 2 KB, so it spans both packets, and Chromium cuts
it into about twenty CRYPTO pieces shuffled across them. Addresses are rewritten to
documentation ranges; the QUIC payload is byte-for-byte what the browser sent (the
Initial keys depend only on the destination connection ID inside it).
"""
import os

import pytest

import tls_watch as tw

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "quic_chromium156_pq_split.pcap")
JA4 = "q13d0312h3_55b375c5d22e_178839b6cec1"


def _datagrams():
    scapy = pytest.importorskip("scapy.all")
    return [bytes(p[scapy.UDP].payload) for p in scapy.rdpcap(FIXTURE)]


def _flow(datagrams):
    return [("192.0.2.10", 35358, "198.51.100.20", 443, d) for d in datagrams]


def test_capture_is_two_full_initials_with_no_cleartext_sni():
    d = _datagrams()
    assert [len(x) for x in d] == [1250, 1250]
    assert all(b"pq.test" not in x for x in d), "the SNI is only readable after decryption"


def test_parse_pcap_recovers_the_browser_hello():
    pytest.importorskip("cryptography")
    sessions = tw.parse_pcap(FIXTURE)
    assert len(sessions) == 1
    s = sessions[0]
    assert s["proto"] == "quic" and s["dport"] == 443
    c = s["client"]
    assert c["sni"] == "pq.test"
    assert c["alpn"] == ["h3"]
    assert c["sup_groups"][0] == 0x11EC, "X25519MLKEM768 first"
    assert tw.ja4_client(c, proto="q")[0] == JA4
    r = tw._tls_analyze(sessions)
    assert r["success"] and r["sessions"][0]["ja4"] == JA4


def test_reordered_flight_gives_the_same_hello():
    pytest.importorskip("cryptography")
    d = _datagrams()
    got = tw._quic_sessions(_flow(d[::-1]))
    assert [s["client"]["sni"] for s in got] == ["pq.test"]


def test_no_single_datagram_carries_the_hello():
    """Either packet alone yields nothing, so a pass cannot come from one of them."""
    pytest.importorskip("cryptography")
    for x in _datagrams():
        assert tw._quic_sessions(_flow([x])) == []


def test_reading_one_packet_at_a_time_finds_no_hello():
    """What the pre-v14 path did: reassemble each packet's CRYPTO frames alone."""
    pytest.importorskip("cryptography")
    for x in _datagrams():
        dcid = x[6:6 + x[5]]
        keys, _ = tw.quic_initial_keys(dcid, int.from_bytes(x[1:5], "big"))
        plain = tw.parse_quic_initial(x, keys)[0]
        assert [t for t, _b in tw.handshake_messages(tw.reassemble_crypto(plain))] == []
        assert len(tw._quic_crypto_frames(plain)) >= 8, "many small pieces per packet"
