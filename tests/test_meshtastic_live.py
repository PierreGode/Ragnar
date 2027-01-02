"""The live map's data: what the node hears as it hears it (with the node
that passed each packet on), every node's last traceroute kept across
restarts, and the tracks of the nodes that moved."""
import os
import sys
import time

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import meshtastic_node as mn  # noqa: E402
import meshtastic_store as ms  # noqa: E402
from test_meshtastic_full import FakeIface, pb  # noqa: E402,F401

ME, A, B, C = 0xcc00000a, 0x1111aa01, 0x2222bb02, 0x3333bb03
ME_ID, A_ID, B_ID, C_ID = "!cc00000a", "!1111aa01", "!2222bb02", "!3333bb03"

NODES = [
    {"num": ME, "id": ME_ID, "is_self": True},
    {"num": A, "id": A_ID, "hops": 0, "last_heard": 100},
    {"num": B, "id": B_ID, "hops": 0, "last_heard": 200},     # B and C end in 0x02 / 0x03 …
    {"num": C, "id": C_ID, "hops": 3, "last_heard": 300},
]


def packet(frm, relay=None, hop_start=3, hop_limit=3, **kw):
    p = {"from": frm, "to": 0xffffffff, "id": 77, "rxSnr": 6.25, "rxRssi": -90, "channel": 0,
         "hopStart": hop_start, "hopLimit": hop_limit, "decoded": {"portnum": "POSITION_APP"}}
    if relay is not None:
        p["relayNode"] = relay
    p.update(kw)
    return p


# ---- who passed it on ----

def test_a_packet_heard_straight_from_its_sender():
    rec = mn.live_record(packet(A, relay=0x01), 1000.0, ME, NODES)
    assert rec["from"] == A_ID and rec["relay"] == A_ID and rec["hops"] == 0
    assert rec["to"] == "^all" and rec["kind"] == "position" and rec["snr"] == 6.25 and rec["rssi"] == -90
    assert "relay_candidates" not in rec and rec["relay_byte"] == 1
    # Older firmware sends no relay byte: direct is still direct.
    assert mn.live_record(packet(A), 1000.0, ME, NODES)["relay"] == A_ID


def test_the_relay_is_the_node_whose_last_byte_matches():
    rec = mn.live_record(packet(C, relay=0x02, hop_limit=1), 1000.0, ME, NODES)
    assert rec["hops"] == 2 and rec["relay"] == B_ID and "relay_candidates" not in rec


def test_a_shared_last_byte_prefers_a_node_heard_directly():
    nodes = NODES + [{"num": 0x4444cc02, "id": "!4444cc02", "hops": 4, "last_heard": 900}]
    relay, cands = mn.resolve_relay(0x02, C, 2, nodes, ME)
    assert relay == B_ID and cands == [B_ID, "!4444cc02"]
    # Two direct ones with that byte: it could be either.
    nodes.append({"num": 0x5555dd02, "id": "!5555dd02", "hops": 0, "last_heard": 950})
    relay, cands = mn.resolve_relay(0x02, C, 2, nodes, ME)
    assert relay is None and cands[:2] == ["!5555dd02", B_ID]
    rec = mn.live_record(packet(C, relay=0x02, hop_limit=1), 1000.0, ME, nodes)
    assert rec["relay"] is None and rec["relay_candidates"][0] == "!5555dd02"


def test_two_far_nodes_with_the_byte_leave_it_open():
    far = [{"num": 0x4444cc02, "id": "!4444cc02", "hops": 4, "last_heard": 900},
           {"num": 0x5555dd02, "id": "!5555dd02", "hops": 2, "last_heard": 950}]
    relay, cands = mn.resolve_relay(0x02, C, 3, NODES[:1] + far, ME)
    assert relay is None and cands == ["!5555dd02", "!4444cc02"]


def test_no_relay_byte_or_an_unknown_one():
    assert mn.resolve_relay(None, C, 2, NODES, ME) == (None, [])
    assert mn.resolve_relay(0, C, 2, NODES, ME) == (None, [])
    assert mn.resolve_relay(300, C, 2, NODES, ME) == (None, [])
    assert mn.resolve_relay(0x77, C, 2, NODES, ME) == (None, [])
    assert mn.resolve_relay(0x0a, C, 2, NODES, ME) == (None, [])     # our own byte is never the relay


def test_what_a_packet_carries():
    assert mn.packet_kind({"decoded": {"portnum": "TEXT_MESSAGE_APP"}}) == "text"
    assert mn.packet_kind({"decoded": {"portnum": 67}}) == "telemetry"
    assert mn.packet_kind({"decoded": {"portnum": "ZPS_APP"}}) == "other"
    assert mn.packet_kind({"encrypted": "abc"}) == "encrypted"
    rec = mn.live_record(packet(B, relay=0x02, to=ME, toId=ME_ID, viaMqtt=True), 1.0, ME, NODES)
    assert rec["to"] == ME_ID and rec["via_mqtt"] is True


# ---- the link keeps them ----

@pytest.fixture
def link(tmp_path, monkeypatch):
    lk = mn.MeshLink()
    lk._store = ms.MeshStore(str(tmp_path / "store.json"))
    lk._my_num, lk._connected, lk._since = ME, True, time.time() - 60
    lk._nodes = [dict(n) for n in NODES]
    monkeypatch.setattr(lk, "_refresh_nodes", lambda: None)
    return lk


def test_the_link_logs_live_packets_only(link):
    link._on_receive(packet(A, relay=0x01), None)
    link._on_receive(packet(C, relay=0x02, hop_limit=1), None)
    link._on_receive(packet(ME), None)                                # our own: not heard
    link._on_receive(packet(B, rxRssi=None, rxTime=time.time() - 86_400), None)   # a replay
    got = link.live_packets()
    assert [p["from"] for p in got["packets"]] == [A_ID, C_ID]
    assert got["packets"][1]["relay"] == B_ID and got["running"] is True
    first = got["packets"][0]["seq"]
    assert got["seq"] == got["packets"][1]["seq"] == first + 1
    # Two in the same millisecond: the number tells them apart, a time would not.
    assert [p["from"] for p in link.live_packets(after=first)["packets"]] == [C_ID]
    assert link.live_packets(after=got["seq"])["packets"] == []
    assert len(link.live_packets(since=time.time() - 30)["packets"]) == 2
    assert link.live_packets(since=time.time() + 1)["packets"] == []
    assert len(link.live_packets(after="junk", since="junk")["packets"]) == 2


def test_a_relay_unknown_when_heard_is_named_once_it_is_known(link):
    link._nodes = [dict(NODES[0])]                                  # the node list is still empty
    link._on_receive(packet(C, relay=0x02, hop_limit=1), None)
    link._nodes = [dict(n) for n in NODES]
    rec = link.live_packets()["packets"][-1]
    assert rec["relay"] == B_ID and "relay_candidates" not in rec and link._live[-1]["relay"] is None


def test_hops_of_a_live_packet_go_to_the_node_list(link, monkeypatch):
    class Iface:
        nodes = {"!3333bb03": {"num": C, "user": {"id": C_ID, "longName": "C"}, "hopsAway": 5}}
    link._iface = Iface()
    monkeypatch.setattr(link, "_refresh_nodes", mn.MeshLink._refresh_nodes.__get__(link))
    link._refresh_nodes()
    assert link._nodes[0]["hops"] == 5
    link._on_receive(packet(C, relay=0x02, hop_limit=1), None)        # heard now at 2 hops
    link._refresh_nodes()
    assert link._nodes[0]["hops"] == 2


def test_old_and_too_many_packets_drop_out(link, monkeypatch):
    for _ in range(mn.LIVE_KEEP + 20):
        link._on_receive(packet(A, relay=0x01), None)
    assert len(link._live) == mn.LIVE_KEEP and len(link.live_packets()["packets"]) == 200
    link._live[0]["ts"] = time.time() - mn.LIVE_MAX_AGE - 1
    assert len(link.live_packets(limit=10_000)["packets"]) == mn.LIVE_KEEP - 1


def test_a_sent_message_shows_as_ours(pb, link):
    link._iface = FakeIface(pb)
    assert link.send_text("hello", dest=None)["ok"]
    last = link.live_packets()["packets"][-1]
    assert last["sent"] is True and last["from"] == ME_ID and last["kind"] == "text" and last["to"] == "^all"


# ---- traceroutes kept ----

def trace_reply(frm=C, route=(B,), snr_towards=(24, -8), route_back=None, snr_back=None):
    tr = {"route": list(route), "snrTowards": list(snr_towards)}
    if route_back is not None:
        tr["routeBack"], tr["snrBack"] = list(route_back), list(snr_back)
    return {"from": frm, "to": ME, "decoded": {"portnum": "TRACEROUTE_APP", "traceroute": tr}}


def test_a_traceroute_survives_a_restart(link, tmp_path):
    link._on_receive(trace_reply(route_back=[B], snr_back=[12, 20]), None)
    assert link.get_traceroute(C_ID)["hops"] == 2
    link.store().save(force=True)
    again = mn.MeshLink()
    again._store = ms.MeshStore(str(tmp_path / "store.json"))
    kept = again.get_traceroute(C_ID)
    assert kept["ok"] and kept["inflight"] is False and [h["id"] for h in kept["route"]] == [ME_ID, B_ID, C_ID]
    assert kept["route"][1]["snr_db"] == 6.0 and [h["id"] for h in kept["route_back"]] == [C_ID, B_ID, ME_ID]
    assert set(again.routes()["routes"]) == {C_ID}
    assert again.get_traceroute(A_ID) == {"ok": False, "none": True}


def test_routes_merge_this_runs_newer_ones(link):
    link.store().add_route(A_ID, {"route": [{"id": ME_ID}, {"id": A_ID}], "hops": 1, "ts": 5})
    link._on_receive(trace_reply(), None)
    link._traceroutes[B_ID] = {"inflight": True, "requested_ts": 1}      # asked, no answer
    r = link.routes()["routes"]
    assert set(r) == {A_ID, C_ID} and r[C_ID]["ts"] > 5 and "inflight" not in r[C_ID]
    link.store().clear("history")
    link._traceroutes.clear()
    assert link.routes()["routes"] == {}


def test_the_store_keeps_the_newest_routes_only(tmp_path, monkeypatch):
    monkeypatch.setattr(ms, "MAX_ROUTES", 3)
    st = ms.MeshStore(str(tmp_path / "r.json"))
    for i in range(5):
        st.add_route("!0000000%d" % i, {"route": [], "ts": i})
    assert sorted(st.route_map()) == ["!00000002", "!00000003", "!00000004"]
    st.add_route("!00000009", {"route": "not a list"})
    st.add_route(None, {"route": []})
    assert len(st.route_map()) == 3


# ---- tracks ----

def test_tracks_are_the_nodes_that_moved(tmp_path):
    st = ms.MeshStore(str(tmp_path / "t.json"))

    def pos(frm, lat, lon, ts):
        st.add_position({"from": frm, "decoded": {"position": {"latitudeI": int(lat * 1e7), "longitudeI": int(lon * 1e7)}}}, ts)

    pos(A, 59.0, 18.0, 100)
    pos(A, 59.01, 18.0, 200)
    pos(A, 59.02, 18.0, 300)
    pos(B, 59.5, 18.5, 100)                      # never moved
    t = st.tracks()
    assert list(t) == [A_ID] and [p[0] for p in t[A_ID]] == [100, 200, 300] and t[A_ID][0][1:] == [59.0, 18.0]
    assert [p[0] for p in st.tracks(since=200)[A_ID]] == [200, 300]
    assert st.tracks(since=301) == {}


# ---- the API ----

def test_endpoints(link, monkeypatch):
    flask = pytest.importorskip("flask")
    import network_diagnostics
    monkeypatch.setattr(mn, "_link", link)
    link._on_receive(packet(A, relay=0x01), None)
    link._on_receive(trace_reply(), None)
    app = flask.Flask(__name__)
    network_diagnostics.register_network_diagnostics(app)
    c = app.test_client()
    live = c.get("/api/net/mesh/live").get_json()
    assert [p["from"] for p in live["packets"]] == [A_ID] and live["now"] >= live["packets"][0]["ts"]
    assert c.get("/api/net/mesh/live?after=%s" % live["seq"]).get_json()["packets"] == []
    assert c.get("/api/net/mesh/live?since=%s" % (live["now"] + 1)).get_json()["packets"] == []
    assert list(c.get("/api/net/mesh/routes").get_json()["routes"]) == [C_ID]
    assert c.get("/api/net/mesh/tracks").get_json() == {"tracks": {}}
    assert c.get("/api/net/mesh/tracks?since=x").status_code == 200
    assert {"live", "routes", "tracks"} <= set(mn.FEATURES)
