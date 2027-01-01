"""Ragnar's GPS for the Meshtastic node on this unit, the standby GPS reader
behind it, and camera detection that does not come and go."""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import meshtastic_node as mn  # noqa: E402
import pi_camera as pc  # noqa: E402


class Iface:
    def __init__(self):
        self.sent = []
        self.to = []

    def sendPosition(self, latitude=0.0, longitude=0.0, altitude=0, destinationId="^all"):
        self.sent.append((latitude, longitude, altitude))
        self.to.append(destinationId)


@pytest.fixture
def link(monkeypatch):
    lk = mn.MeshLink()
    lk._iface, lk._connected, lk._host = Iface(), True, "127.0.0.1:4403"
    lk._my_num = 0xa35b3de8
    fix = {"pos": {"lat": 59.3293, "lon": 18.0686, "alt": 31.6}}
    monkeypatch.setattr(mn, "_position_source", lambda: fix["pos"])
    monkeypatch.setattr(mn, "_share_enabled", lambda: True)
    monkeypatch.setattr(mn, "_share_phone_enabled", lambda: False)
    monkeypatch.setattr(mn, "_position_release", None)
    lk.fix = fix
    return lk


def test_the_fix_is_handed_to_the_node_on_this_machine(link):
    assert link.share_position(now=1000) is True
    assert link._iface.sent == [(59.3293, 18.0686, 32)]
    assert link.status()["gps_shared"] == {"lat": 59.3293, "lon": 18.0686, "alt": 32, "ts": 1000,
                                           "source": "ragnar"}


def test_the_fix_goes_to_the_node_itself_never_on_air(link):
    # To the node's own number: the node takes it as its own position and
    # broadcasts it on its own schedule, at each channel's precision.
    assert link.share_position(now=1000) is True
    assert link._iface.to == [0xa35b3de8]
    link._my_num, link._shared = None, None                   # not known yet: nothing sent
    assert link.share_position(now=2000) is False and len(link._iface.sent) == 1


def test_standing_still_sends_every_two_minutes_moving_sends_sooner(link):
    link.share_position(now=1000)
    assert link.share_position(now=1060) is False             # same place, too soon
    assert link.share_position(now=1000 + mn.SHARE_EVERY_SECONDS) is True
    link.fix["pos"] = {"lat": 59.3303, "lon": 18.0686, "alt": 30}   # ~110 m north
    assert link.share_position(now=1130) is False             # never under 30 s apart
    assert link.share_position(now=1160) is True
    assert len(link._iface.sent) == 3


@pytest.mark.parametrize("pos", [None, {}, {"lat": None, "lon": 18.0}, {"lat": 0.0, "lon": 0.0},
                                 {"lat": 95.0, "lon": 18.0}])
def test_nothing_is_sent_without_a_real_fix(link, pos):
    link.fix["pos"] = pos
    assert link.share_position(now=1000) is False and link._iface.sent == []


def test_a_usb_or_remote_node_is_left_alone(link, monkeypatch):
    asked = []
    monkeypatch.setattr(mn, "_position_source", lambda: asked.append(1) or link.fix["pos"])
    link._host = "192.168.1.50:4403"
    assert link.share_position(now=1000) is False
    link._host, link._port = None, "/dev/ttyACM0"
    assert link.share_position(now=1000) is False
    assert asked == [] and link._iface.sent == []             # the GPS is not even opened


def test_the_setting_switches_it_off(link, monkeypatch):
    monkeypatch.setattr(mn, "_share_enabled", lambda: False)
    assert link.share_position(now=1000) is False and link._iface.sent == []


def test_a_failing_node_or_gps_does_not_break_the_link(link, monkeypatch):
    link._iface.sendPosition = lambda **kw: (_ for _ in ()).throw(OSError("link down"))
    assert link.share_position(now=1000) is False and link.status()["gps_shared"] is None
    monkeypatch.setattr(mn, "_position_source", lambda: 1 / 0)
    assert link.share_position(now=1000) is False


def test_stopping_the_link_lets_go_of_the_gps(link, monkeypatch):
    released = []
    monkeypatch.setattr(mn, "_position_release", lambda: released.append(1))
    link.share_position(now=1000)
    link._iface.close = lambda: None
    link.stop()
    assert released == [1] and link.status()["gps_shared"] is None


# ── the standby GPS reader ───────────────────────────────────────────────────

class Gps:
    made = []

    def __init__(self, port=None, baudrate=9600, assist=True, set_clock=True, ok=True):
        self.port, self.baudrate, self.assist, self.set_clock = port, baudrate, assist, set_clock
        self.running, self.ok = False, ok
        Gps.made.append(self)

    def start(self):
        self.running = self.ok
        return self.ok

    def stop(self):
        self.running = False

    def get_status(self):
        return {"connected": True, "port": self.port, "has_fix": True}


@pytest.fixture
def engine():
    wardriving = pytest.importorskip("wardriving")
    Gps.made = []
    eng = wardriving.WardrivingEngine.__new__(wardriving.WardrivingEngine)
    eng._gps = eng._standby_gps = None
    eng._running = eng._starting = False
    eng._gpsd_configured_realpath = lambda: None
    return eng


def test_standby_reader_opens_once_and_is_claimed(engine):
    gps = engine.standby_gps("/dev/ttyS0", 115200, make=Gps)
    assert gps.running and (gps.port, gps.baudrate) == ("/dev/ttyS0", 115200)
    assert gps.assist is False and gps.set_clock is False     # it only listens
    assert engine.standby_gps("/dev/ttyS0", 115200, make=Gps) is gps and len(Gps.made) == 1
    assert engine._held_gps_ports() == ["/dev/ttyS0"]         # nobody else probes the port
    engine.stop_standby_gps()
    assert not gps.running and engine._held_gps_ports() == []


def test_a_session_uses_its_own_gps_never_a_second_reader(engine):
    session_gps = Gps("/dev/ttyS0")
    Gps.made = []
    engine._gps, engine._running = session_gps, True
    assert engine.standby_gps("/dev/ttyS0", 115200, make=Gps) is session_gps and Gps.made == []
    engine._gps, engine._running, engine._starting = None, False, True
    assert engine.standby_gps("/dev/ttyS0", 115200, make=Gps) is None and Gps.made == []


def test_starting_a_session_closes_the_standby_reader_first(engine):
    import wardriving
    src = open(wardriving.__file__).read()
    start = src[src.index("    def start(self, interfaces=None"):]
    # Before anything in start() looks for or opens a GPS.
    assert start.index("self.stop_standby_gps()") < start.index("_ensure_gpsd(") < start.index("GPSManager(")
    gps = engine.standby_gps("/dev/ttyS0", 115200, make=Gps)
    engine.stop_standby_gps()
    assert not gps.running and engine._standby_gps is None


def test_a_port_that_does_not_open_is_retried_later_not_every_tick(engine, monkeypatch):
    bad = lambda **kw: Gps(ok=False, **kw)     # noqa: E731
    assert engine.standby_gps("/dev/ttyS0", 115200, make=bad) is None
    assert engine.standby_gps("/dev/ttyS0", 115200, make=bad) is None
    assert len(Gps.made) == 1
    assert engine.standby_gps(None, None, make=Gps) is None   # no Cap GNSS: nothing opened


# ── camera detection ─────────────────────────────────────────────────────────

def test_a_found_camera_stays_found(monkeypatch):
    answers = [{"present": True, "model": "imx219", "modes": "3280x2464"},
               {"present": False, "reason": "timed out"}]
    calls = []
    cam = pc.PiCamera(detector=lambda: calls.append(1) or answers[len(calls) - 1])
    assert cam.info()["present"] is True
    monkeypatch.setattr(pc, "DETECT_TTL", 0)                  # a minute later...
    assert cam.info()["present"] is True and len(calls) == 1  # ...it is not asked again
    assert cam.info(refresh=True)["present"] is False         # Refresh does ask


def test_no_camera_is_asked_again_after_a_minute(monkeypatch):
    answers = [{"present": False, "reason": "no camera reported"},
               {"present": True, "model": "imx219", "modes": ""}]
    calls = []
    cam = pc.PiCamera(detector=lambda: calls.append(1) or answers[len(calls) - 1])
    assert cam.info()["present"] is False and cam.info()["present"] is False
    assert len(calls) == 1
    monkeypatch.setattr(pc, "DETECT_TTL", 0)
    assert cam.info()["present"] is True


def test_detection_does_not_wait_for_a_photo(monkeypatch):
    cam = pc.PiCamera(detector=lambda: {"present": True, "model": "imx219"})
    import threading
    held = threading.Event()
    done = threading.Event()

    def hold():
        with cam._lock:                      # a photo in progress owns the camera
            held.set()
            done.wait(3)

    threading.Thread(target=hold, daemon=True).start()
    assert held.wait(2)
    result = []
    t = threading.Thread(target=lambda: result.append(cam.status()), daemon=True)
    t.start()
    t.join(1.5)
    done.set()
    assert result and result[0]["present"] is True


def test_a_listing_that_times_out_goes_by_the_kernels_sensor(tmp_path):
    import cardputer_caps as caps
    root = str(tmp_path)
    os.makedirs(root + "/sys/bus/i2c/drivers/imx219/10-0010")

    def slow():
        raise TimeoutError("timed out after 40 seconds")

    found = caps.detect_camera(runner=slow, root=root)
    assert found["present"] is True and found["model"] == "imx219"
    # No sensor in the kernel: a timeout is still "no camera".
    assert caps.detect_camera(runner=slow, root=str(tmp_path / "empty"))["present"] is False
    # A listing that finished and found nothing is believed.
    assert caps.detect_camera(runner=lambda: "No cameras available!", root=root)["present"] is False


# ── a USB node: only when asked, and only one with no GPS of its own ─────────

class PosCfg:
    def __init__(self, gps_mode=0, fixed_position=False, gps_enabled=False):
        self.gps_mode, self.fixed_position, self.gps_enabled = gps_mode, fixed_position, gps_enabled


class LocalCfg:
    """The shape of meshtastic's localNode.localConfig: `position` is there
    once the node has sent it on connect."""
    def __init__(self, position=None):
        self._position = position

    def HasField(self, name):
        return name == "position" and self._position is not None

    @property
    def position(self):
        return self._position


def _node_config(iface, position):
    iface.localNode = types.SimpleNamespace(localConfig=LocalCfg(position))


@pytest.fixture
def usb(link, monkeypatch):
    link._host, link._port = None, "/dev/ttyACM0"
    monkeypatch.setattr(mn, "_share_usb_enabled", lambda: True)
    _node_config(link._iface, PosCfg(gps_mode=2))          # NOT_PRESENT
    return link


def test_a_usb_node_without_gps_gets_the_fix_when_asked(usb):
    assert usb.share_mode() == "usb"
    assert usb.share_position(now=1000) is True
    assert usb._iface.sent == [(59.3293, 18.0686, 32)]
    st = usb.status()
    assert st["gps_share"] == "usb" and st["node_gps"] == "none"
    # GPS switched off on a board that has one counts as no GPS too.
    _node_config(usb._iface, PosCfg(gps_mode=0))           # DISABLED
    assert usb.share_mode() == "usb"


def test_a_usb_node_is_left_alone_by_default(usb, monkeypatch):
    monkeypatch.setattr(mn, "_share_usb_enabled", lambda: False)
    asked = []
    monkeypatch.setattr(mn, "_position_source", lambda: asked.append(1) or usb.fix["pos"])
    assert usb.share_mode() == "off"
    assert usb.share_position(now=1000) is False and asked == [] and usb._iface.sent == []


@pytest.mark.parametrize("cfg, mode", [
    (PosCfg(gps_mode=1), "own_gps"),                         # ENABLED
    (PosCfg(gps_mode=0, gps_enabled=True), "own_gps"),       # firmware before 2.3
    (PosCfg(gps_mode=2, fixed_position=True), "fixed"),
    (None, "pending"),                                       # config not here yet
])
def test_a_usb_node_with_its_own_position_keeps_it(usb, monkeypatch, cfg, mode):
    _node_config(usb._iface, cfg)
    asked = []
    monkeypatch.setattr(mn, "_position_source", lambda: asked.append(1) or usb.fix["pos"])
    assert usb.share_mode() == mode
    assert usb.share_position(now=1000) is False
    assert asked == [] and usb._iface.sent == []              # the GPS is not even opened


def test_a_usb_node_that_never_sent_a_config_is_left_alone(usb):
    del usb._iface.localNode                                  # no localNode at all
    assert usb.share_mode() == "pending" and usb.share_position(now=1000) is False


def test_a_remote_node_never_gets_it_even_when_usb_is_allowed(usb):
    usb._host, usb._port = "192.168.1.50:4403", None
    assert usb.share_mode() == "remote" and usb.share_position(now=1000) is False


def test_the_node_on_this_machine_keeps_a_fixed_position(link):
    _node_config(link._iface, PosCfg(fixed_position=True))
    assert link.share_mode() == "fixed" and link.share_position(now=1000) is False
    _node_config(link._iface, PosCfg(gps_mode=2))
    assert link.share_mode() == "local" and link.share_position(now=1000) is True


def test_status_says_why_when_nothing_is_connected():
    st = mn.MeshLink().status()
    assert st["gps_share"] is None and st["node_gps"] is None


def test_node_gps_state_reads_the_real_protobuf():
    localonly = pytest.importorskip("meshtastic.protobuf.localonly_pb2")
    config = pytest.importorskip("meshtastic.protobuf.config_pb2")
    P = config.Config.PositionConfig
    iface = types.SimpleNamespace(localNode=types.SimpleNamespace(localConfig=localonly.LocalConfig()))
    assert mn.node_gps_state(iface) is None                   # nothing received: unknown, not "none"
    iface.localNode.localConfig.position.CopyFrom(P())        # an all-default config did arrive
    assert mn.node_gps_state(iface) == "none"
    iface.localNode.localConfig.position.gps_mode = P.GpsMode.ENABLED
    assert mn.node_gps_state(iface) == "own_gps"
    iface.localNode.localConfig.position.fixed_position = True
    assert mn.node_gps_state(iface) == "fixed"


# ── where the node's position comes from: a receiver, else the phone ─────────

class Fix:
    """A GPS manager stand-in with or without a fix."""
    def __init__(self, fix):
        self.fix = fix

    def has_fix(self):
        return self.fix


@pytest.fixture
def idle(engine):
    engine._phone_gps, engine._phone_gps_last = None, 0.0
    return engine


def _phone(engine, fix=True, age=1):
    import time
    engine._phone_gps = Fix(fix)
    engine._phone_gps_last = time.time() - age
    return engine._phone_gps


def test_no_receiver_the_phone_gives_the_position(idle):
    assert idle.position_gps(None, None) is None              # nothing at all
    phone = _phone(idle)
    assert idle.position_gps(None, None) is phone             # no Cap GNSS: the phone
    _phone(idle, age=idle.PHONE_GPS_FRESH_SECONDS + 1)
    assert idle.position_gps(None, None) is None              # a phone gone quiet is not used


def test_a_receiver_with_a_fix_wins_over_the_phone(idle):
    receiver = Fix(True)
    idle._gps, idle._running = receiver, True
    _phone(idle)
    assert idle.position_gps(None, None) is receiver


def test_a_receiver_without_a_fix_gives_way_to_the_phone(idle):
    receiver = Fix(False)
    idle._gps = receiver                                      # switched on, no drive running
    phone = _phone(idle)
    assert idle.position_gps(None, None) is phone
    _phone(idle, fix=False)
    assert idle.position_gps(None, None) is receiver          # neither has one: the receiver


class FixGps(Gps):
    def has_fix(self):
        return True


def test_the_standby_reader_is_still_opened_on_the_cap(idle):
    gps = idle.position_gps("/dev/ttyS0", 115200, make=FixGps)
    assert isinstance(gps, FixGps) and gps.running and idle._standby_gps is gps


# ── the phone's location: only when switched on for it ──────────────────────

PHONE = {"lat": 59.3293, "lon": 18.0686, "alt": 31.6, "phone": True}


def test_the_phones_location_needs_its_own_switch(link):
    link.fix["pos"] = dict(PHONE)
    # meshtastic_share_gps is on (the node on this unit takes Ragnar's GPS), but
    # that is not a yes for the phone's location.
    assert link.share_mode() == "local" and link.share_mode(phone=True) == "off"
    assert link.share_position(now=1000) is False and link._iface.sent == []
    st = link.status()
    assert st["phone_share"] == "off" and st["phone_share_on"] is False


def test_switched_on_the_phones_location_goes_to_the_node_on_this_unit(link, monkeypatch):
    monkeypatch.setattr(mn, "_share_phone_enabled", lambda: True)
    monkeypatch.setattr(mn, "_share_enabled", lambda: False)  # Ragnar's own GPS stays off
    link.fix["pos"] = dict(PHONE)
    assert link.share_position(now=1000) is True
    assert link._iface.sent == [(59.3293, 18.0686, 32)]
    st = link.status()
    assert st["phone_share"] == "local" and st["phone_share_on"] is True
    assert st["gps_shared"]["source"] == "phone"
    link.fix["pos"] = {"lat": 59.33, "lon": 18.07, "alt": 5}  # the receiver's: still off
    assert link.share_position(now=2000) is False and len(link._iface.sent) == 1


def test_switched_on_a_usb_node_without_gps_gets_the_phones_location(usb, monkeypatch):
    monkeypatch.setattr(mn, "_share_usb_enabled", lambda: False)   # Ragnar's own GPS: no
    monkeypatch.setattr(mn, "_share_phone_enabled", lambda: True)
    usb.fix["pos"] = dict(PHONE)
    assert usb.share_mode() == "off" and usb.share_mode(phone=True) == "usb"
    assert usb.share_position(now=1000) is True and usb.status()["gps_shared"]["source"] == "phone"
    usb.fix["pos"] = {"lat": 59.34, "lon": 18.07, "alt": 5}         # a receiver fix is not sent
    assert usb.share_position(now=2000) is False and len(usb._iface.sent) == 1


@pytest.mark.parametrize("cfg, mode", [
    (PosCfg(gps_mode=1), "own_gps"),
    (PosCfg(gps_mode=2, fixed_position=True), "fixed"),
    (None, "pending"),
])
def test_a_usb_node_with_its_own_position_keeps_it_from_the_phone_too(usb, monkeypatch, cfg, mode):
    monkeypatch.setattr(mn, "_share_usb_enabled", lambda: False)
    monkeypatch.setattr(mn, "_share_phone_enabled", lambda: True)
    _node_config(usb._iface, cfg)
    asked = []
    monkeypatch.setattr(mn, "_position_source", lambda: asked.append(1) or dict(PHONE))
    assert usb.share_mode(phone=True) == mode
    assert usb.share_position(now=1000) is False and asked == [] and usb._iface.sent == []


def test_a_remote_node_never_gets_the_phones_location(link, monkeypatch):
    monkeypatch.setattr(mn, "_share_phone_enabled", lambda: True)
    link._host = "192.168.1.50:4403"
    link.fix["pos"] = dict(PHONE)
    assert link.share_mode(phone=True) == "remote" and link.share_position(now=1000) is False


def test_phone_share_reports_the_setting_without_a_node(monkeypatch):
    monkeypatch.setattr(mn, "_share_phone_enabled", lambda: True)
    monkeypatch.setattr(mn, "_link", mn.MeshLink())
    assert mn.phone_share() == {"on": True, "phone_share": None}
    assert "phone_gps" in mn.FEATURES


class Src(Fix):
    def __init__(self, fix, source):
        super().__init__(fix)
        self.source = source

    def get_status(self):
        return {"source": self.source}


def test_the_engine_tells_a_phone_fix_from_a_receiver(idle):
    assert idle.is_phone_fix(None) is False
    assert idle.is_phone_fix(Src(True, "phone")) is True      # what the app sends
    assert idle.is_phone_fix(Src(True, "serial")) is False    # a receiver
    assert idle.is_phone_fix(Src(True, "gpsd")) is False
    assert idle.is_phone_fix(Src(True, "Piglet")) is False    # a companion with its own GPS
    idle._phone_source = "phone-ios"                          # a source the caller named
    assert idle.is_phone_fix(Src(True, "phone-ios")) is True


def test_a_phone_fix_fed_to_the_engine_is_marked_as_the_phones(idle, tmp_path):
    pytest.importorskip("gps_manager")
    import types as _t
    idle.data_dir = str(tmp_path)
    idle.shared_data = _t.SimpleNamespace(config={"wardriving_gps_set_clock": False})
    assert idle.phone_gps_fix(59.3293, 18.0686, alt=31.6, accuracy_m=5) is True
    gps = idle.position_gps(None, None)
    assert gps is not None and idle.is_phone_fix(gps) is True


def test_the_app_switches_the_phones_location_on_and_off(monkeypatch):
    flask = pytest.importorskip("flask")
    import network_diagnostics as nd
    sd = types.SimpleNamespace(config={}, saved=0)
    sd.save_config = lambda: setattr(sd, "saved", sd.saved + 1)
    # A stand-in for init_shared: the real one loads the unit's whole state.
    monkeypatch.setitem(sys.modules, "init_shared", types.SimpleNamespace(shared_data=sd))
    monkeypatch.setattr(mn, "_share_phone_enabled",
                        lambda: bool(sd.config.get("meshtastic_share_phone_gps", False)))
    monkeypatch.setattr(mn, "_link", mn.MeshLink())
    app = flask.Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()
    r = c.post("/api/net/mesh/phone-gps", json={"on": True})
    assert r.status_code == 200 and r.get_json() == {"ok": True, "on": True, "phone_share": None}
    assert sd.config["meshtastic_share_phone_gps"] is True and sd.saved == 1
    assert c.post("/api/net/mesh/phone-gps", json={"on": False}).get_json()["on"] is False
    assert sd.config["meshtastic_share_phone_gps"] is False
    for bad in ({}, {"on": "yes"}, {"on": 1}):
        assert c.post("/api/net/mesh/phone-gps", json=bad).status_code == 400
    assert sd.saved == 2


# ── a USB GPS for a USB node: found, opened and let go of by itself ──────────

@pytest.fixture
def ports(tmp_path, monkeypatch):
    """USB serial ports as files: {'name': True when a GPS talks on it}."""
    import gps_manager as gm
    import serial_claims
    box = types.SimpleNamespace(gps={}, names={}, heard=[], esp=set(), claims={})

    def plug(name, gps=False, by_id=None):
        path = tmp_path / name
        path.write_text("")
        box.gps[str(path)] = gps
        if by_id:
            box.names[by_id] = str(path)
        return str(path)

    box.plug = plug
    monkeypatch.setattr(gm.glob, "glob", lambda pat: sorted(
        str(p) for p in tmp_path.iterdir() if p.name.startswith(pat.split("/")[-1].rstrip("*"))))
    real_listdir, real_realpath = os.listdir, os.path.realpath
    monkeypatch.setattr(gm.os, "listdir", lambda d: list(box.names) if d == "/dev/serial/by-id"
                        else real_listdir(d))
    monkeypatch.setattr(gm.os.path, "realpath", lambda p, **kw: box.names.get(
        os.path.basename(p), real_realpath(p, **kw)))
    monkeypatch.setattr(gm, "_port_is_espressif", lambda p: p in box.esp)
    monkeypatch.setattr(gm, "_probe_nmea", lambda p, *a: box.heard.append(p) or box.gps[p])
    monkeypatch.setattr(gm, "_SILENT_PORTS", {})
    monkeypatch.setattr(serial_claims, "claims", lambda exclude_owner=None: {
        p: o for p, o in box.claims.items() if o not in (exclude_owner or ())})
    return box


def test_a_gps_that_names_itself_is_taken_without_listening(ports):
    import gps_manager as gm
    ports.plug("ttyACM0")
    gps = ports.plug("ttyACM1", gps=True, by_id="usb-u-blox_AG_u-blox_7_GNSS_receiver-if00")
    assert gm.find_usb_gps() == gps and ports.heard == []
    ports.claims[gps] = "serial-console"                      # in use: not even by its name
    assert gm.find_usb_gps() is None


def test_another_usb_gps_is_found_by_listening_and_other_boards_are_left_alone(ports):
    import gps_manager as gm
    node = ports.plug("ttyUSB0")
    esp = ports.plug("ttyACM0")
    gps = ports.plug("ttyUSB1", gps=True, by_id="usb-1a86_USB_Serial-if00-port0")
    ports.claims[node] = "meshtastic"                         # the node's own port
    ports.esp.add(esp)
    assert gm.find_usb_gps() == gps and ports.heard == [gps]


def test_a_silent_board_is_listened_to_once_per_plug_in(ports, monkeypatch):
    import gps_manager as gm
    board = ports.plug("ttyUSB0")
    assert gm.find_usb_gps() is None and gm.find_usb_gps() is None
    assert ports.heard == [board]                             # not again and again
    os.unlink(board)
    (ports.plug("keep"), ports.plug("ttyUSB0"))               # plugged in again
    os.utime(board)
    gm._SILENT_PORTS[board] = (("another", "node"), gm._SILENT_PORTS[board][1])
    gm.find_usb_gps()
    assert ports.heard == [board, board]
    monkeypatch.setattr(gm, "SILENT_PORT_SECONDS", 0)         # and after a while
    gm.find_usb_gps()
    assert len(ports.heard) == 3


def test_a_port_the_cyd_bridge_keeps_is_not_opened(ports, monkeypatch):
    import gps_manager as gm
    import serial_claims
    port = ports.plug("ttyUSB0", gps=True)
    ports.claims[port] = "cyd-probe"
    monkeypatch.setattr(serial_claims.time, "sleep", lambda s: ports.claims.pop(port, None))
    assert gm.find_usb_gps() == port                          # handed back: listened to
    ports.claims[port] = "cyd"                                # a screen answered there
    assert gm.find_usb_gps() is None


@pytest.fixture
def dongle(engine, tmp_path):
    path = tmp_path / "ttyACM1"
    path.write_text("")
    engine.searches = []
    engine.find = lambda: engine.searches.append(1) or (str(path) if path.exists() else None)
    engine.ask = lambda: engine.usb_standby_gps(make=Gps, find=engine.find)
    engine.path = path
    return engine


def test_the_usb_gps_starts_by_itself_once(dongle):
    gps = dongle.ask()
    assert gps.running and gps.port == str(dongle.path)
    assert dongle.ask() is gps and len(Gps.made) == 1 and dongle.searches == [1]
    assert dongle._held_gps_ports() == [str(dongle.path)]


def test_no_usb_gps_is_looked_for_again_later_not_every_tick(dongle):
    dongle.path.unlink()
    assert dongle.ask() is None and dongle.ask() is None and dongle.searches == [1]
    dongle.path.write_text("")
    dongle._standby_gps_retry = 0
    assert dongle.ask().running


def test_an_unplugged_gps_is_let_go_of_and_found_again(dongle):
    first = dongle.ask()
    dongle.path.unlink()
    assert dongle.ask() is None
    assert not first.running and dongle._held_gps_ports() == []   # its name is free again
    dongle.path.write_text("")
    dongle._standby_gps_retry = 0
    again = dongle.ask()
    assert again is not first and again.running


@pytest.mark.parametrize("busy", ["_running", "_starting", "_standby_hold"])
def test_no_second_reader_while_something_else_has_the_gps(dongle, busy):
    setattr(dongle, busy, True)
    assert dongle.ask() is None and Gps.made == [] and dongle.searches == []


def test_a_drive_that_starts_during_the_search_wins(dongle):
    def find():
        dongle._starting = True                               # start() was called meanwhile
        return str(dongle.path)
    assert dongle.usb_standby_gps(make=Gps, find=find) is None and Gps.made == []


def test_a_reader_switched_on_without_a_drive_is_used(dongle):
    on = Gps("x")
    on._running, Gps.made = True, []
    dongle._gps = on
    assert dongle.ask() is on and Gps.made == []
    on._running = False                                       # it never found a receiver
    assert dongle.ask().port == str(dongle.path)


def test_the_configured_port_and_gpsd_are_respected(dongle, tmp_path, monkeypatch):
    import gps_manager as gm
    set_port = tmp_path / "ttyAMA0"
    assert dongle._standby_port(str(set_port), dongle.find) is None
    set_port.write_text("")
    assert dongle._standby_port(str(set_port), dongle.find) == str(set_port)
    assert dongle.searches == []
    dongle._gpsd_configured_realpath = lambda: str(dongle.path)
    monkeypatch.setattr(gm, "_try_gpsd", lambda: types.SimpleNamespace(close=lambda: None))
    assert dongle._standby_port("auto", dongle.find) == "gpsd"
    assert dongle._standby_port(str(dongle.path), dongle.find) == "gpsd"     # its own port, set by hand
    assert dongle._standby_port(str(set_port), dongle.find) == str(set_port)   # another one
    import serial_claims                                      # gpsd down: read the port itself
    monkeypatch.setattr(gm, "_try_gpsd", lambda: None)
    monkeypatch.setattr(serial_claims, "_providers", {"wardrive-gps": lambda: [str(dongle.path)]})
    assert dongle._standby_port(str(dongle.path), dongle.find) == str(dongle.path)
    dongle.path.unlink()                                      # gpsd has nothing plugged in
    assert dongle._standby_port("auto", dongle.find) is None and dongle.searches == [1]


def test_from_a_talking_usb_gps_to_the_node(engine, usb, monkeypatch):
    """The real reader on a real (pseudo) serial port, all the way to the node."""
    import pty
    import threading
    import time
    pytest.importorskip("serial")
    master, slave = pty.openpty()
    stop = threading.Event()

    def talk():
        while not stop.wait(0.05):
            for body in ("GPGGA,120000.00,5919.7580,N,01804.1160,E,1,08,1.0,31.6,M,24.0,M,,",
                         "GPRMC,120000.00,A,5919.7580,N,01804.1160,E,0.0,0.0,010127,,,A"):
                ck = 0
                for ch in body:
                    ck ^= ord(ch)
                os.write(master, ("$%s*%02X\r\n" % (body, ck)).encode())

    t = threading.Thread(target=talk, daemon=True)
    t.start()
    try:
        ask = lambda: engine.position_gps(usb={"configured": os.ttyname(slave)})    # noqa: E731
        monkeypatch.setattr(mn, "_position_source",
                            lambda: (lambda g: g and g.get_position())(ask()))
        end = time.time() + 10
        while not usb.share_position() and time.time() < end:
            time.sleep(0.05)
        lat, lon, _alt = usb._iface.sent[0]
        assert abs(lat - 59.3293) < 1e-4 and abs(lon - 18.0686) < 1e-4
        assert usb.status()["gps_shared"]["source"] == "ragnar"
    finally:
        engine.stop_standby_gps()
        stop.set()
        t.join(2)
        os.close(master)
        os.close(slave)


def test_the_page_switches_the_usb_gps_and_off_lets_go_of_it(usb, monkeypatch):
    flask = pytest.importorskip("flask")
    import network_diagnostics as nd
    sd = types.SimpleNamespace(config={}, save_config=lambda: None)
    released = []
    monkeypatch.setitem(sys.modules, "init_shared", types.SimpleNamespace(shared_data=sd))
    monkeypatch.setattr(mn, "_share_usb_enabled",
                        lambda: bool(sd.config.get("meshtastic_share_gps_usb", False)))
    monkeypatch.setattr(mn, "_position_release", lambda: released.append(1))
    monkeypatch.setattr(mn, "_link", usb)
    app = flask.Flask(__name__)
    nd.register_network_diagnostics(app)
    c = app.test_client()
    assert mn.wants_usb_gps() is False
    assert c.post("/api/net/mesh/usb-gps", json={"on": True}).get_json() == {
        "ok": True, "on": True, "gps_share": "usb"}
    assert mn.wants_usb_gps() is True and released == []
    assert c.post("/api/net/mesh/usb-gps", json={"on": "yes"}).status_code == 400
    assert c.post("/api/net/mesh/usb-gps", json={"on": False}).get_json()["gps_share"] == "off"
    assert released == [1] and "meshtastic_share_phone_gps" not in sd.config


def test_status_tells_the_page_about_the_receiver(usb, monkeypatch):
    monkeypatch.setattr(mn, "_position_receiver", lambda: {"connected": True, "has_fix": False})
    st = usb.status()
    assert st["usb_share_on"] is True and st["gps_receiver"] == {"connected": True, "has_fix": False}
    monkeypatch.setattr(mn, "_share_usb_enabled", lambda: False)
    assert usb.status()["gps_receiver"] is None


def test_a_lost_node_lets_go_of_the_gps(usb, monkeypatch):
    released = []
    monkeypatch.setattr(mn, "_position_release", lambda: released.append(1))
    usb._iface.close = lambda: None
    usb._after_lost(usb._iface, ("serial", "/dev/ttyACM0"), None, 0, False)
    assert released == [1]


def test_boot_autostart_and_the_web_app_share_one_engine(monkeypatch):
    wardriving = pytest.importorskip("wardriving")
    made = []
    monkeypatch.setattr(wardriving, "_shared_engine", None)
    monkeypatch.setattr(wardriving, "WardrivingEngine", lambda sd: made.append(sd) or object())
    assert wardriving.shared_engine("sd") is wardriving.shared_engine("sd") and made == ["sd"]
