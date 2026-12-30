"""Meshtastic, all of it: the store (messages with replies, reactions and
delivery; telemetry and position history; waypoints; neighbors), the settings
editor built from the firmware's descriptors, channels, and the link's admin
calls against a fake node. Checked on a real firmware too, in simulation
(meshtasticd -s); these keep it that way without one."""
import base64
import os
import sys
import threading
import types

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import meshtastic_store as ms  # noqa: E402

ME, B, C = 0xcc00000a, 0xcc00000b, 0xcc00000c
ME_ID, B_ID, C_ID = "!cc00000a", "!cc00000b", "!cc00000c"


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def text_packet(pid, frm, to="^all", text="hi", **kw):
    dec = {"portnum": "TEXT_MESSAGE_APP", "text": text}
    for k in ("replyId", "emoji"):
        if k in kw:
            dec[k] = kw.pop(k)
    p = {"id": pid, "from": frm, "fromId": ms.node_id(frm), "toId": to, "decoded": dec}
    p.update(kw)
    return p


def routing(req, frm, reason=None):
    r = {} if reason is None else {"errorReason": reason}
    return {"from": frm, "fromId": ms.node_id(frm), "decoded": {"portnum": "ROUTING_APP",
                                                                 "requestId": req, "routing": r}}


# ---- ids -------------------------------------------------------------------

def test_node_ids():
    assert ms.node_id(0xcc00000a) == ME_ID
    assert ms.node_id("3422552074") == ME_ID
    assert ms.node_id(ME_ID) == ME_ID
    for b in ("^all", "!ffffffff", 0xFFFFFFFF):
        assert ms.node_id(b) == "^all" and ms.is_broadcast(b)
    assert ms.node_id(None) is None and ms.is_broadcast(None)
    assert ms.hops_of({"hopStart": 3, "hopLimit": 1}) == 2
    assert ms.hops_of({"hopStart": 3}) == 3          # hopLimit 0 is left out of the dict
    assert ms.hops_of({"hopLimit": 2}) is None       # firmware before 2.3: unknown


# ---- messages --------------------------------------------------------------

def test_text_with_reply_reaction_and_duplicates():
    s = ms.MeshStore(clock=Clock())
    r = s.add_text(text_packet(7, B, text="ok", replyId=5, rxSnr=6.5, rxRssi=-80,
                               hopStart=3, hopLimit=3, channel=1))
    assert r["from"] == B_ID and r["to"] == "^all" and r["channel"] == 1
    assert r["reply_id"] == 5 and r["hops"] == 0 and r["snr"] == 6.5
    assert s.add_text(text_packet(7, B, text="ok")) is None       # replayed after a reconnect
    e = s.add_text(text_packet(8, C, to=ME_ID, text="\U0001F44D", replyId=7, emoji=1, pkiEncrypted=True))
    assert e["emoji"] is True and e["pki"] is True and e["to"] == ME_ID
    assert len(s.message_list()) == 2
    raw = text_packet(9, B, text=None)
    raw["decoded"]["payload"] = "t\u00e4st".encode()
    assert s.add_text(raw)["text"] == "t\u00e4st"


def test_delivery_states():
    clock = Clock()
    s = ms.MeshStore(clock=clock)
    bc = s.add_outbound(100, "to all", None, 0, me=ME_ID)
    dm = s.add_outbound(101, "to C", C_ID, 0, me=ME_ID)
    bad = s.add_outbound(102, "to B", B_ID, 0, me=ME_ID)
    assert bc["status"] == "sending" and bc["to"] == "^all"
    clock.t = 1002
    assert s.mark_routing(routing(100, ME), ME)["status"] == "sent"      # heard passed on
    assert s.mark_routing(routing(101, ME), ME)["status"] == "sent"
    assert s.mark_routing(routing(101, C), ME)["status"] == "delivered"  # C's own ack
    # A late implicit ack or a NAK never takes "delivered" back.
    assert s.mark_routing(routing(101, ME), ME)["status"] == "delivered"
    assert s.mark_routing(routing(101, ME, "MAX_RETRANSMIT"), ME)["status"] == "delivered"
    f = s.mark_routing(routing(102, ME, "NO_RESPONSE"), ME)
    assert f["status"] == "failed" and f["error"] == "NO_RESPONSE"
    assert s.mark_routing(routing(999, ME), ME) is None                 # not ours
    # Incremental reads see the change by its status time.
    assert [m["id"] for m in s.message_list(since=1001)] == []
    # (since compares ts; the module's messages() also checks status_ts)
    assert all(m.get("status_ts") == 1002 for m in s.message_list())


def test_persistence(tmp_path):
    path = str(tmp_path / "data" / "store.json")
    clock = Clock()
    s = ms.MeshStore(path, clock=clock)
    s.add_outbound(5, "pending", B_ID, me=ME_ID)
    s.add_text(text_packet(6, B, text="hello"))
    assert s.save() is True
    assert s.save() is False                   # nothing new
    s.add_text(text_packet(7, B, text="again"))
    assert s.save() is False                   # too soon
    clock.t += ms.SAVE_EVERY
    assert s.save() is True
    t = ms.MeshStore(path, clock=clock)
    assert t.load() is True
    msgs = t.message_list()
    assert [m["text"] for m in msgs] == ["pending", "hello", "again"]
    assert msgs[0]["status"] == "unknown"      # the ack can no longer come
    assert ms.MeshStore(str(tmp_path / "none.json")).load() is False
    (tmp_path / "broken.json").write_text("{not json")
    assert ms.MeshStore(str(tmp_path / "broken.json")).load() is False


def test_message_cap_and_forget():
    s = ms.MeshStore(clock=Clock())
    for i in range(ms.MAX_MESSAGES + 5):
        s.add_text(text_packet(i, B, text=str(i)))
    assert len(s.messages) == ms.MAX_MESSAGES and s.messages[0]["text"] == "5"
    s.clear("messages")
    s.add_text(text_packet(1, B, to=ME_ID, text="dm from B"))
    s.add_outbound(2, "dm to B", B_ID, me=ME_ID)
    s.add_text(text_packet(3, B, text="B on the channel"))
    s.add_text(text_packet(4, C, text="C on channel 1", channel=1))
    assert s.forget_conversation(peer=B_ID) == 2
    assert [m["text"] for m in s.messages] == ["B on the channel", "C on channel 1"]
    assert s.forget_conversation(channel=1) == 1
    assert [m["text"] for m in s.messages] == ["B on the channel"]


# ---- history ---------------------------------------------------------------

def test_telemetry_history():
    clock = Clock()
    s = ms.MeshStore(clock=clock)
    dev = {"from": B, "decoded": {"portnum": "TELEMETRY_APP", "telemetry": {
        "deviceMetrics": {"batteryLevel": 90, "voltage": 4.01, "channelUtilization": 7.5,
                          "airUtilTx": 1.2, "uptimeSeconds": 60}}}}
    env = {"from": B, "decoded": {"portnum": "TELEMETRY_APP", "telemetry": {
        "environmentMetrics": {"temperature": 9.5, "relativeHumidity": 71.0,
                               "barometricPressure": 1011.2}}}}
    s.add_telemetry(dev, heard=1000)
    s.add_telemetry(env, heard=1001)            # a second later: the same point
    s.add_telemetry(dev, heard=1300)
    rows = s.history(B)["telemetry"]
    assert len(rows) == 2
    assert rows[0] == {"battery": 90, "voltage": 4.01, "ch_util": 7.5, "air_util": 1.2,
                       "uptime": 60, "ts": 1001, "temp": 9.5, "humidity": 71.0, "pressure": 1011.2}
    assert s.add_telemetry({"from": B, "decoded": {"telemetry": {}}}) is None
    for i in range(ms.MAX_TELEMETRY + 10):
        s.add_telemetry(dev, heard=2000 + i * 10)
    assert len(s.history(B_ID)["telemetry"]) == ms.MAX_TELEMETRY
    latest_tel, _ = s.latest()
    assert latest_tel[B_ID]["battery"] == 90


def test_position_track():
    s = ms.MeshStore(clock=Clock())
    pos = lambda lat, lon: {"from": C, "decoded": {"portnum": "POSITION_APP", "position": {
        "latitudeI": int(lat * 1e7), "longitudeI": int(lon * 1e7), "altitude": 30,
        "satsInView": 9, "groundTrack": 9000000}}}
    s.add_position(pos(51.5, -0.12), heard=10)
    s.add_position(pos(51.50005, -0.12), heard=20)     # ~5 m: still there
    s.add_position(pos(51.51, -0.12), heard=30)
    rows = s.history(C)["positions"]
    assert [(r["lat"], r["ts"]) for r in rows] == [(51.5, 20), (51.51, 30)]
    assert rows[0]["sats"] == 9 and rows[0]["heading"] == 90.0 and rows[0]["alt"] == 30
    assert s.add_position({"from": C, "decoded": {"position": {"latitudeI": 0, "longitudeI": 0}}}) is None


def test_waypoints_and_neighbors():
    clock = Clock(5000)
    s = ms.MeshStore(clock=clock)
    wp = {"from": B, "decoded": {"portnum": "WAYPOINT_APP", "waypoint": {
        "id": 42, "latitudeI": 515000000, "longitudeI": -1200000, "name": "Camp",
        "icon": 127957, "expire": 9000}}}
    rec = s.add_waypoint(wp)
    assert rec["name"] == "Camp" and rec["lat"] == 51.5 and rec["from"] == B_ID
    assert [w["id"] for w in s.waypoint_list()] == [42]
    clock.t = 9001
    assert s.waypoint_list() == []                       # expired
    s.add_waypoint(dict(wp, decoded={"waypoint": dict(wp["decoded"]["waypoint"], expire=0)}))
    assert len(s.waypoint_list()) == 1
    gone = s.add_waypoint({"from": B, "decoded": {"waypoint": {"id": 42, "expire": 1}}})
    assert gone == {"id": 42, "deleted": True} and s.waypoint_list() == []
    n = s.add_neighbors({"from": B, "decoded": {"portnum": "NEIGHBORINFO_APP", "neighborinfo": {
        "nodeId": B, "neighbors": [{"nodeId": C, "snr": 6.25}, {"nodeId": ME, "snr": 2.0}]}}})
    assert n["neighbors"] == [{"id": C_ID, "snr": 6.25}, {"id": ME_ID, "snr": 2.0}]
    assert s.neighbor_map()[B_ID]["neighbors"][0]["id"] == C_ID


# ---- settings, from the firmware's descriptors ---------------------------

mcfg = None


@pytest.fixture
def pb():
    global mcfg
    pytest.importorskip("meshtastic")
    import meshtastic_config
    mcfg = meshtastic_config
    from meshtastic.protobuf import localonly_pb2, channel_pb2
    return types.SimpleNamespace(LocalConfig=localonly_pb2.LocalConfig,
                                 LocalModuleConfig=localonly_pb2.LocalModuleConfig,
                                 Channel=channel_pb2.Channel)


def test_schema_and_dict(pb):
    lc = pb.LocalConfig()
    lc.lora.hop_limit = 3
    lc.network.wifi_psk = "secret"
    lc.security.private_key = b"\x01" * 32
    lc.security.public_key = b"\x02" * 32
    lc.network.ipv4_config.ip = mcfg._ip_from_str("192.168.1.20")
    schema = {f["name"]: f for f in mcfg.schema_of(lc.lora.DESCRIPTOR, "lora")}
    assert schema["hop_limit"]["type"] == "uint"
    assert "LONG_FAST" in schema["modem_preset"]["values"] and schema["region"]["type"] == "enum"
    assert schema["tx_enabled"]["type"] == "bool" and schema["ignore_incoming"]["repeated"]
    sec = {f["name"]: f for f in mcfg.schema_of(lc.security.DESCRIPTOR, "security")}
    assert sec["private_key"]["hidden"] and sec["public_key"]["read_only"]
    net = {f["name"]: f for f in mcfg.schema_of(lc.network.DESCRIPTOR, "network")}
    assert net["wifi_psk"]["masked"] and net["ipv4_config"]["type"] == "message"
    assert {f["name"]: f["type"] for f in net["ipv4_config"]["fields"]}["ip"] == "ipv4"
    d = mcfg.to_dict(lc.network, "network")
    assert d["wifi_psk"] == mcfg.SECRET and d["ipv4_config"]["ip"] == "192.168.1.20"
    s = mcfg.to_dict(lc.security, "security")
    assert "private_key" not in s and s["public_key"] == base64.b64encode(b"\x02" * 32).decode()
    assert mcfg.to_dict(lc.lora, "lora")["modem_preset"] == "LONG_FAST"   # defaults included


def test_apply(pb):
    lc = pb.LocalConfig()
    lc.network.wifi_psk = "old"
    assert mcfg.apply(lc.lora, {"hop_limit": 5, "region": "EU_868", "tx_enabled": True}, "lora") \
        == ["hop_limit", "region", "tx_enabled"]
    assert lc.lora.region == lc.lora.DESCRIPTOR.fields_by_name["region"].enum_type.values_by_name["EU_868"].number
    assert mcfg.apply(lc.lora, {"hop_limit": 5}, "lora") == []
    # One bad field changes nothing at all.
    with pytest.raises(mcfg.ConfigError):
        mcfg.apply(lc.lora, {"hop_limit": 6, "region": "MARS"}, "lora")
    assert lc.lora.hop_limit == 5
    for bad in ({"hop_limit": "3"}, {"hop_limit": -1}, {"hop_limit": 1.5}, {"tx_enabled": "yes"},
                {"nope": 1}, {"hop_limit": 2 ** 32}):
        with pytest.raises(mcfg.ConfigError):
            mcfg.apply(lc.lora, bad, "lora")
    # A masked secret sent back unchanged keeps the old one.
    assert mcfg.apply(lc.network, {"wifi_psk": mcfg.SECRET, "wifi_ssid": "home"}, "network") == ["wifi_ssid"]
    assert lc.network.wifi_psk == "old"
    assert mcfg.apply(lc.network, {"wifi_psk": ""}, "network") == ["wifi_psk"]
    # Nested message, IPv4 text, repeated bytes.
    assert mcfg.apply(lc.network, {"ipv4_config": {"ip": "10.0.0.9", "dns": "1.1.1.1"}}, "network") \
        == ["ipv4_config.ip", "ipv4_config.dns"]
    assert mcfg.to_dict(lc.network, "network")["ipv4_config"]["ip"] == "10.0.0.9"
    with pytest.raises(mcfg.ConfigError):
        mcfg.apply(lc.network, {"ipv4_config": {"ip": "10.0.0.300"}}, "network")
    key = base64.b64encode(b"\x07" * 32).decode()
    assert mcfg.apply(lc.security, {"admin_key": [key]}, "security") == ["admin_key"]
    with pytest.raises(mcfg.ConfigError):
        mcfg.apply(lc.security, {"public_key": key}, "security")
    with pytest.raises(mcfg.ConfigError):
        mcfg.apply(lc.security, {"private_key": key}, "security")
    mc = pb.LocalModuleConfig()
    assert mcfg.apply(mc.mqtt, {"map_report_settings": {"publish_interval_secs": 3600}}, "mqtt") \
        == ["map_report_settings.publish_interval_secs"]


def test_admin_message_for_every_section(pb):
    lc, mc = pb.LocalConfig(), pb.LocalModuleConfig()
    cfg, mod = mcfg.section_names(lc, mc)
    assert "lora" in cfg and "version" not in cfg and "statusmessage" in mod
    mc.statusmessage.node_status = "on patrol"        # the library's writeConfig exits on this one
    p = mcfg.admin_message_for("module", "statusmessage", lc, mc)
    assert p.set_module_config.statusmessage.node_status == "on patrol"
    for name in cfg:
        assert mcfg.admin_message_for("config", name, lc, mc).HasField("set_config")


def test_channels(pb):
    assert mcfg.psk_kind(b"") == "none" and mcfg.psk_kind(b"\x00") == "none"
    assert mcfg.psk_kind(b"\x01") == "default" and mcfg.psk_kind(b"\x03") == "simple2"
    assert mcfg.psk_kind(mcfg.DEFAULT_PSK) == "default"
    assert mcfg.psk_kind(b"\x09" * 16) == "aes128" and mcfg.psk_kind(b"\x09" * 32) == "aes256"
    ch = pb.Channel(index=1, role=pb.Channel.Role.DISABLED)
    assert mcfg.apply_channel(ch, {"name": "ragnar", "psk_kind": "random"}) == ["name", "psk"]
    assert ch.role == pb.Channel.Role.SECONDARY and len(ch.settings.psk) == 32
    d = mcfg.channel_dict(ch)
    assert d["psk_kind"] == "aes256" and d["role"] == "SECONDARY" and d["name"] == "ragnar"
    for bad in ({"name": "much too long name"}, {"psk": "!!"}, {"psk": base64.b64encode(b"x" * 5).decode()},
                {"role": "PRIMARY"}, {"uplink": "yes"}, {"position_precision": 40}):
        with pytest.raises(mcfg.ConfigError):
            mcfg.apply_channel(ch, bad)
    primary = pb.Channel(index=0, role=pb.Channel.Role.PRIMARY)
    with pytest.raises(mcfg.ConfigError):
        mcfg.apply_channel(primary, {"role": "SECONDARY"})
    assert mcfg.apply_channel(primary, {"uplink": True, "position_precision": 13, "psk_kind": "default"}) \
        == ["psk", "uplink", "position_precision"]
    assert mcfg.channel_label(mcfg.channel_dict(primary), "LONG_FAST") == "LongFast"
    assert mcfg.channel_label({"index": 3, "role": "SECONDARY", "name": ""}) == "Channel 3"


# ---- the link's admin calls, against a fake node ---------------------------

class FakeNode:
    def __init__(self, pb):
        self.localConfig = pb.LocalConfig()
        self.moduleConfig = pb.LocalModuleConfig()
        self.channels = [pb.Channel(index=i, role=pb.Channel.Role.PRIMARY if i == 0
                                    else pb.Channel.Role.DISABLED) for i in range(8)]
        self.channels[0].settings.psk = b"\x01"
        self.sent, self.calls, self.fail = [], [], False

    def _sendAdmin(self, p, **kw):
        if self.fail:
            raise SystemExit(1)           # what the library's our_exit does
        self.sent.append(p)

    def __getattr__(self, name):
        def call(*a, **kw):
            self.calls.append((name, a, kw))
        return call


class FakeIface:
    def __init__(self, pb):
        self.localNode = FakeNode(pb)
        self.nodes = {ME_ID: {"num": ME, "user": {"id": ME_ID, "longName": "Ragnar LoRa", "shortName": "RGNR"}},
                      B_ID: {"num": B, "user": {"id": B_ID, "longName": "Hilltop"}, "channel": 1}}
        self.nodesByNum = {ME: self.nodes[ME_ID], B: self.nodes[B_ID]}
        self.metadata = types.SimpleNamespace(firmware_version="2.7.26", hasWifi=True, excluded_modules=4096 + 256)
        self.packets = []
        self.n = 10

    def _generatePacketId(self):
        self.n += 1
        return self.n

    def _sendPacket(self, p, dest, wantAck=False):
        self.packets.append((p, dest, wantAck))
        return p


@pytest.fixture
def link(pb, tmp_path, monkeypatch):
    import meshtastic_node as mn
    lk = mn.MeshLink()
    lk._store = ms.MeshStore(str(tmp_path / "store.json"))
    lk._iface, lk._connected, lk._my_num = FakeIface(pb), True, ME
    lk._info = {"preset": "LONG_FAST"}
    monkeypatch.setattr(lk, "_refresh_nodes", lambda: None)
    return lk


def test_send_reply_and_reaction(link):
    import meshtastic_node as mn
    r = link.send_text("x" * 300, dest=None, channel=1)
    p, dest, ack = link._iface.packets[-1]
    assert r["ok"] and dest == "^all" and ack and p.channel == 1
    assert len(p.decoded.payload) == mn.MAX_TEXT_BYTES and r["message"]["status"] == "sending"
    r = link.send_text("\U0001F44D", dest=B_ID, reply_id=r["id"], emoji=True)
    p, dest, _ = link._iface.packets[-1]
    assert dest == B_ID and p.decoded.emoji == 1 and p.decoded.reply_id == 11
    assert link.store().message_list()[-1]["emoji"] is True
    assert mn.clip_text("\u00e5" * 200, 7) == "\u00e5" * 3          # never half a character


def test_config_write(link):
    node = link._iface.localNode
    cfg = link.config()
    assert cfg["ok"] and "lora" in cfg["config"] and "telemetry" in cfg["module"]
    assert cfg["owner"]["long_name"] == "Ragnar LoRa"
    assert set(cfg["metadata"]["excluded"]) == {"paxcounter", "remote_hardware"}
    assert cfg["channels"][0]["label"] == "LongFast"
    r = link.write_config("config", "lora", {"hop_limit": 5})
    assert r == {"ok": True, "changed": ["hop_limit"], "reboots": True}
    assert node.sent[-1].set_config.lora.hop_limit == 5
    assert link.write_config("config", "lora", {"hop_limit": 5})["changed"] == []
    assert not link.write_config("config", "nope", {})["ok"]
    assert not link.write_config("config", "lora", {"hop_limit": "x"})["ok"]
    node.fail = True                                  # the node refused: keep what it has
    assert not link.write_config("config", "lora", {"hop_limit": 6})["ok"]
    assert node.localConfig.lora.hop_limit == 5


def test_owner_channels_and_actions(link):
    node = link._iface.localNode
    assert link.set_owner("Ragnar LoRa", "RGNR")["changed"] == []     # it would restart for nothing
    assert node.calls == []
    assert not link.set_owner("x" * 40, "RG")["ok"]
    assert not link.set_owner("Ragnar", "TOOLONG")["ok"]
    r = link.set_owner("Ragnar Two", "RG2")
    assert r["ok"] and node.calls[-1][0] == "setOwner" and r["owner"]["long_name"] == "Ragnar Two"
    r = link.set_channel(2, {"name": "team", "psk_kind": "random128"})
    assert r["ok"] and r["channel"]["role"] == "SECONDARY" and node.calls[-1] == ("writeChannel", (2,), {})
    assert not link.delete_channel(0)["ok"]
    assert link.delete_channel(2)["ok"] and node.calls[-1][0] == "deleteChannel"
    assert not link.set_channel_url("https://example.com/e/#abc")["ok"]
    assert link.set_channel_url("https://meshtastic.org/e/#CgcSAQE", add_only=True)["ok"]
    assert link.node_action(B_ID, "favorite")["ok"]
    assert link._iface.nodes[B_ID]["isFavorite"] is True and node.calls[-1] == ("setFavorite", (B_ID,), {})
    assert not link.node_action(ME_ID, "ignore")["ok"]
    assert not link.node_action(B_ID, "dance")["ok"]
    assert link.node_action(B_ID, "remove")["ok"] and B_ID not in link._iface.nodes
    assert link.device_action("reboot")["reboots"] and node.calls[-1] == ("reboot", (5,), {})
    assert not link.device_action("set_fixed_position", lat=0, lon=0)["ok"]
    assert link.device_action("set_fixed_position", lat=51.5, lon=-0.12, alt=10)["ok"]
    assert not link.device_action("explode")["ok"]


def test_asking_a_node_is_answered(link):
    done = threading.Event()
    link._iface.sendTelemetry = lambda **kw: done.set()
    assert link.node_action(B_ID, "request_telemetry")["pending"]
    assert done.wait(2)
    assert link.request_state(B_ID)["what"] == "telemetry"
    link._on_receive({"from": B, "fromId": B_ID, "decoded": {"portnum": "TELEMETRY_APP", "telemetry": {
        "deviceMetrics": {"batteryLevel": 50}}}}, None)
    assert link.request_state(B_ID)["done"]
    assert link.store().history(B_ID)["telemetry"][-1]["battery"] == 50


def test_not_connected(pb, tmp_path):
    import meshtastic_node as mn
    lk = mn.MeshLink()
    lk._store = ms.MeshStore(str(tmp_path / "s.json"))
    for call in (lk.config, lambda: lk.write_config("config", "lora", {}), lk.channels,
                 lambda: lk.node_action(B_ID, "favorite"), lambda: lk.device_action("reboot"),
                 lambda: lk.send_text("hi"), lambda: lk.send_waypoint("x", 1, 1)):
        r = call()
        assert r["ok"] is False and "connected" in r["error"]
