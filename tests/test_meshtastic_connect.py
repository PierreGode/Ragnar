"""Connecting to a Meshtastic node: picking the board, a silent board, stop
while connecting, and coming back by itself after the link is lost."""
import os
import sys
import threading
import time
import types

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import meshtastic_node as mn  # noqa: E402

HELTEC = {"vid": 0x303A, "pid": 0x1001, "serial": "AA:01", "location": "1-1", "device": "/dev/ttyACM0"}
HUGINN = {"vid": 0x303A, "pid": 0x1001, "serial": "BB:02", "location": "1-2", "device": "/dev/ttyACM1"}
UBLOX = {"vid": 0x1546, "pid": 0x01A7, "serial": None, "location": "1-3", "device": "/dev/ttyACM2"}
NAMES = {0x303A: "Espressif USB JTAG/serial debug unit", 0x1546: "u-blox 7 - GPS/GNSS Receiver"}


class FakeIface:
    """A board: answers at once, or never (silent)."""

    def __init__(self, silent=False, error=None):
        self.silent, self.error, self.closed, self.failure = silent, error, False, None
        self.isConnected = threading.Event()
        self.nodes = {"!00000007": {"num": 7, "user": {"id": "!00000007"}, "lastHeard": 1000}}
        self.myInfo = types.SimpleNamespace(my_node_num=1)
        self.metadata = types.SimpleNamespace(firmware_version="2.7")

    def connect(self):
        if self.error:
            raise self.error
        if self.silent:
            if not self.isConnected.wait(20):
                raise RuntimeError("Timed out waiting for connection completion")
            raise self.failure

    def waitForConfig(self):
        pass

    def close(self):
        self.closed = True


@pytest.fixture
def box(monkeypatch, tmp_path):
    """A box with USB boards that can be moved around, and a link to them."""
    b = types.SimpleNamespace(usb=[dict(HELTEC)], opened=[], boards={}, link=mn.MeshLink())
    monkeypatch.setattr(mn, "_have_meshtastic", lambda: True)
    monkeypatch.setattr(mn, "_foreign_ports", lambda **k: {})
    monkeypatch.setattr(mn, "local_daemon", lambda: False)
    monkeypatch.setattr(mn, "_run", lambda *a, **k: (1, "", ""))
    monkeypatch.setattr(mn, "_position_release", None)
    monkeypatch.setattr(mn, "CHOICE_FILE", str(tmp_path / "data" / "choice.json"))
    monkeypatch.setattr(mn, "_all_identities", lambda: [dict(u) for u in b.usb])
    monkeypatch.setattr(mn, "_usb_identity",
                        lambda d: next((dict(u) for u in b.usb if u["device"] == d), None))
    monkeypatch.setattr(mn, "_list_usb_serial",
                        lambda: [(u["device"], u["vid"], NAMES[u["vid"]]) for u in b.usb])
    monkeypatch.setattr(mn, "_serial_ports", lambda: [u["device"] for u in b.usb])
    monkeypatch.setattr(mn, "_link", b.link)

    def build(port, host_port):
        b.opened.append(port or host_port)
        i = b.boards.get(port or host_port) or FakeIface()
        b.last = i
        return i
    monkeypatch.setattr(b.link, "_build", build)
    real = b.link._reconnect
    monkeypatch.setattr(b.link, "_reconnect", lambda *a: real(*a, wait=0.02, slowest=0.05))
    yield b
    b.link.stop()


def until(cond, secs=3):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


# ---- which board ----

def test_two_boards_ask_for_a_pick_and_the_pick_is_remembered(box):
    box.usb.append(dict(HUGINN))
    assert "several" in mn.start()["error"]
    assert [o["port"] for o in mn.detect()["port_options"]] == ["/dev/ttyACM0", "/dev/ttyACM1"]
    assert mn.start(port="/dev/ttyACM1")["ok"]
    mn.stop()
    # Both boards replugged the other way round: the pick follows the board.
    box.usb[:] = [dict(HELTEC, device="/dev/ttyACM1"), dict(HUGINN, device="/dev/ttyACM0")]
    assert mn.start()["port"] == "/dev/ttyACM0"
    mn.stop()
    box.usb.pop()
    assert "not plugged in" in mn.start()["error"]
    assert mn.start(conn="auto")["port"] == "/dev/ttyACM1"      # and the pick is gone
    assert mn.load_choice() == {"conn": "auto"}


def test_a_failed_pick_is_not_remembered(box):
    box.boards["/dev/ttyACM0"] = FakeIface(error=OSError(13, "Permission denied"))
    assert "not allowed" in mn.start(port="/dev/ttyACM0")["error"]
    assert mn.load_choice() == {"conn": "auto"}
    assert box.link.claimed_port() is None


def test_wifi_node_is_used_again_and_counts_as_a_source(box):
    box.usb.clear()
    assert mn.detect()["available"] is False
    assert mn.start(host="192.168.1.50")["host"] == "192.168.1.50:4403"
    mn.stop()
    assert mn.detect()["available"] is True
    assert mn.start()["host"] == "192.168.1.50:4403"


def test_wardrift_ignores_the_page_choice(box):
    mn.save_choice({"conn": "wifi", "host": "192.168.1.50"})
    assert mn.start(owner="wardrift")["port"] == "/dev/ttyACM0"
    assert mn.load_choice()["conn"] == "wifi"


def test_a_gps_is_not_a_node(box):
    box.usb[:] = [dict(UBLOX)]
    d = mn.detect()
    assert d["available"] is False and "only a GPS receiver" in d["error"]
    assert d["port_options"][0]["usable"] is False
    box.usb.append(dict(HELTEC))
    assert mn.detect()["available"] is True


def test_only_dev_paths(box):
    assert "must be" in mn.start(port="../../etc/passwd")["error"]
    assert box.opened == []


@pytest.mark.parametrize("text", ["", "[]", "nope", '{"conn":"wifi","host":"http://x"}',
                                  '{"conn":"usb","port":"/etc/passwd"}'])
def test_a_damaged_choice_file_means_automatic(box, text):
    os.makedirs(os.path.dirname(mn.CHOICE_FILE))
    open(mn.CHOICE_FILE, "w").write(text)
    assert mn.load_choice() == {"conn": "auto"}


def test_match_identity_needs_the_same_board():
    twin = [dict(HELTEC, vid=0x10C4, serial="0001", location="1-1", device="/dev/ttyUSB0"),
            dict(HELTEC, vid=0x10C4, serial="0001", location="1-4", device="/dev/ttyUSB1")]
    assert mn.match_identity(dict(twin[1], device="/dev/ttyUSB0"), twin) == "/dev/ttyUSB1"
    assert mn.match_identity(dict(twin[1], location="2-9"), twin) is None
    assert mn.match_identity(HELTEC, [HUGINN]) is None
    assert mn.match_identity(HELTEC, [dict(HELTEC, location="3-3", device="/dev/ttyACM5")]) == "/dev/ttyACM5"
    nameless = dict(HELTEC, serial=None)
    assert mn.match_identity(nameless, [dict(nameless, location="9-9")]) is None


# ---- silent boards, stop ----

def test_connecting_is_visible_and_stop_ends_it_at_once(box):
    board = box.boards["/dev/ttyACM0"] = FakeIface(silent=True)
    res = []
    t = threading.Thread(target=lambda: res.append(mn.start()))
    t.start()
    assert until(lambda: (box.link.status()["connecting"] or {}).get("to") == "/dev/ttyACM0"
                 and box.link._pending)
    again = mn.start()
    assert again["connecting"] and "already connecting to /dev/ttyACM0" in again["error"]
    t0 = time.time()
    mn.stop()
    t.join(3)
    assert time.time() - t0 < 2 and res[0].get("cancelled") and board.closed
    st = box.link.status()
    assert not st["running"] and not st["connecting"] and st["error"] is None
    assert box.link.claimed_port() is None
    box.boards.clear()
    assert mn.start()["ok"]


@pytest.mark.parametrize("exc,want", [
    (RuntimeError("Timed out waiting for connection completion"), "not answering as a Meshtastic node"),
    (OSError(11, "Could not exclusively lock port /dev/x: Resource temporarily unavailable"), "open in another program"),
    (OSError(2, "No such file or directory"), "nothing is plugged in"),
    (RuntimeError("odd"), "odd")])
def test_errors_in_plain_words(exc, want):
    assert want in mn.explain_open_error(exc, "/dev/ttyUSB0")


# ---- lost link ----

def test_a_replugged_board_comes_back_under_its_new_name(box):
    assert mn.start()["ok"]
    first = box.last
    box.usb[:] = [dict(HUGINN, device="/dev/ttyACM0")]      # gone; another board has its name
    box.link._on_lost(first)
    assert until(lambda: first.closed)
    assert until(lambda: box.link.claimed_port() is None or not os.path.exists("/dev/ttyACM0"))
    time.sleep(0.2)
    st = box.link.status()
    assert not st["running"] and st["reconnecting"]["to"] == "/dev/ttyACM0"
    assert box.opened == ["/dev/ttyACM0"]                   # never opened the other board
    box.usb.append(dict(HELTEC, device="/dev/ttyACM3"))
    assert until(lambda: box.link.status()["running"])
    st = box.link.status()
    assert st["port"] == "/dev/ttyACM3" and st["reconnecting"] is None and st["error"] is None
    assert box.opened == ["/dev/ttyACM0", "/dev/ttyACM3"]


def test_it_keeps_trying_until_the_board_answers(box):
    assert mn.start()["ok"]
    box.boards["/dev/ttyACM0"] = FakeIface(error=OSError(16, "Device or resource busy"))
    box.link._on_lost(box.last)
    assert until(lambda: (box.link.status()["reconnecting"] or {}).get("tries", 0) >= 3)
    # Each try clears the error before it opens the port: look for it between tries.
    assert until(lambda: "open in another program" in (box.link.status()["error"] or ""))
    box.boards.clear()
    assert until(lambda: box.link.status()["running"])


def test_stop_ends_the_reconnect(box):
    assert mn.start()["ok"]
    gone = box.last
    box.usb.clear()
    box.link._on_lost(gone)
    assert box.link.status()["reconnecting"]
    mn.stop()
    box.usb.append(dict(HELTEC))
    time.sleep(0.3)
    st = box.link.status()
    assert not st["running"] and st["reconnecting"] is None and len(box.opened) == 1


def test_stop_or_an_old_link_is_not_a_lost_link(box):
    assert mn.start()["ok"]
    old = box.last
    mn.stop()
    box.link._on_lost(old)
    assert box.link.status()["reconnecting"] is None
    assert mn.start()["ok"]
    box.link._on_lost(old)
    assert box.link.status()["running"]


def test_wardrift_links_are_left_to_wardrift(box):
    assert mn.start(owner="wardrift")["ok"]
    box.link._on_lost(box.last)
    time.sleep(0.2)
    assert box.link.status()["reconnecting"] is None and len(box.opened) == 1
    assert box.link.claimed_port() is None


# ---- what was heard ----

def test_last_packet_counts_other_nodes_only(box):
    assert mn.start()["ok"]
    link = box.link
    link._since -= 60
    link._on_receive({"from": 1, "decoded": {"portnum": "TELEMETRY_APP"}}, box.last)
    assert link.status()["last_packet"] is None
    link._on_receive({"from": 7, "rxRssi": -96, "decoded": {"portnum": "POSITION_APP"}}, box.last)
    st = link.status()
    assert st["packets"] == 1 and time.time() - st["last_packet"] < 5
    box.last.nodes["!00000007"]["lastHeard"] = None     # what the library does without a clock
    link._refresh_nodes()
    assert time.time() - link.nodes()["nodes"][0]["last_heard"] < 5
    mn.stop()
    assert link.status()["last_packet"] is None


def test_packets_queued_before_connecting_are_not_live(box):
    assert mn.start()["ok"]
    box.link._on_receive({"from": 7, "rxRssi": -96, "decoded": {}}, box.last)
    assert box.link.status()["last_packet"] is None
    queued = time.time() - 7200
    box.link._on_receive({"from": 7, "rxRssi": -96, "rxTime": queued, "decoded": {}}, box.last)
    st = box.link.status()
    assert st["last_packet"] == queued and st["packets"] == 0       # when, but not heard now
    now = 1.8e9
    assert mn.heard_when({}, since=now - 1, now=now) == (None, False)
    assert mn.heard_when({"rxTime": now - 7200, "rxRssi": -96}, since=now - 1, now=now) == (now - 7200, False)
    assert mn.heard_when({"rxTime": 5, "rxRssi": -96}, since=now - 1, now=now) == (None, False)  # seconds since power-up
    assert mn.heard_when({"rxRssi": -96}, since=now - 60, now=now) == (now, True)               # no clock: ours
    assert mn.heard_when({"rxTime": now - 2, "rxRssi": -96}, since=now - 60, now=now) == (now, True)


# What firmware 2.8 replays after the handshake: the node's last position or
# telemetry of a node it knows, dated when it last heard it, no signal strength.
def _replay(frm, when, **decoded):
    p = {"from": frm, "rxSnr": -10.0, "hopStart": 7, "hopLimit": 2, "decoded": decoded or {"portnum": "TELEMETRY_APP"}}
    if when is not None:
        p["rxTime"] = when
    return p


def test_a_replay_of_what_the_node_heard_before_is_not_heard_now(box):
    assert mn.start()["ok"]
    link = box.link
    link._since -= 60                          # past the queue: the replay trails it
    october = time.time() - 77 * 86400
    for n in range(300):
        link._on_receive(_replay(100 + n, october + n), box.last)
    st = link.status()
    assert st["packets"] == 0 and st["last_packet"] == october + 299
    link._on_receive(_replay(7, None), box.last)                 # undated: nothing known
    assert link.status()["packets"] == 0 and 7 not in link._heard
    link._on_receive({"from": 7, "rxRssi": -101, "rxTime": time.time(), "decoded": {}}, box.last)
    st = link.status()
    assert st["packets"] == 1 and time.time() - st["last_packet"] < 5
    link._on_receive(_replay(7, october), box.last)              # trails the live one
    assert time.time() - link._heard[7] < 5 and link.status()["packets"] == 1


def test_what_counts_as_live_after_the_queue():
    now, since = 1.8e9, 1.8e9 - 600
    # Off the air: a signal strength, whatever the node's clock says.
    assert mn.heard_when({"rxRssi": -120, "rxTime": now - 86400}, since, now=now) == (now, True)
    # No signal strength (MQTT, a simulator): live when dated since we connected.
    assert mn.heard_when({"rxTime": now - 30}, since, now=now) == (now, True)
    assert mn.heard_when({"rxTime": since - mn.CLOCK_SLACK + 1}, since, now=now) == (now, True)
    # A replay: no signal strength, and dated before we connected, or not at all.
    assert mn.heard_when({"rxTime": since - 3600}, since, now=now) == (since - 3600, False)
    assert mn.heard_when({"rxTime": 12}, since, now=now) == (None, False)
    assert mn.heard_when(None, since, now=now) == (None, False)


def test_a_replayed_position_keeps_its_own_date(box, tmp_path):
    import meshtastic_store
    assert mn.start()["ok"]
    link = box.link
    link._store = meshtastic_store.MeshStore(str(tmp_path / "store.json"))
    link._since -= 60
    october = time.time() - 77 * 86400
    link._on_receive(_replay(9, october, portnum="POSITION_APP",
                             position={"latitudeI": 593293000, "longitudeI": 180686000}), box.last)
    rows = link.store().positions["!00000009"]
    assert rows[-1]["ts"] == october


def test_the_board_is_named_before_and_after_connecting(box, monkeypatch):
    monkeypatch.setattr(mn, "_run", lambda *a, **k: (0, "Bus 003 Device 004: ID 10c4:ea60 Silicon Labs", ""))
    box.usb[:] = [dict(V3)]
    d = mn.detect()
    assert d["available"] and d["usb_desc"] == "CP2102 (Heltec/others)"
    assert d["port_options"][0]["label"] == "CP2102 (Heltec/others)"
    board = box.boards["/dev/ttyUSB0"] = FakeIface()
    board.nodes["!00000001"] = {"num": 1, "user": {"id": "!00000001", "hwModel": "HELTEC_V3"}}
    assert mn.start()["ok"] and box.link.status()["info"]["hw_model"] == "HELTEC_V3"


# ---- a board that wardriving opened first ----

class SilentSerial:
    """A CP2102 board that says nothing wardriving understands (a Heltec V3)."""
    said = b""
    open_now = []

    def __init__(self, *a, **k):
        self.r, self.w = os.pipe()
        self.buf = type(self).said
        self.port = a[0]
        SilentSerial.open_now.append(self)

    in_waiting = property(lambda s: len(s.buf))

    def fileno(self):
        return self.r

    def read(self, n=1):
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def readline(self):
        time.sleep(0.05)
        return b""

    def write(self, b):
        return len(b)

    def reset_input_buffer(self):
        self.buf = b""

    def close(self):
        if self in SilentSerial.open_now:
            SilentSerial.open_now.remove(self)
            os.close(self.r)
            os.close(self.w)


@pytest.fixture
def drive(monkeypatch, box):
    """A running drive whose USB monitor sees the box's boards."""
    serial = pytest.importorskip("serial")
    import serial_claims
    import wardriving
    monkeypatch.setattr(serial_claims, "_providers", {})
    monkeypatch.setattr(serial_claims, "_boards", {})
    monkeypatch.setattr(serial_claims, "_reservations", {})
    monkeypatch.setattr(serial, "Serial", SilentSerial)
    monkeypatch.setattr(SilentSerial, "said", b"")
    SilentSerial.open_now.clear()
    monkeypatch.setattr(mn, "_foreign_ports", REAL_FOREIGN)
    monkeypatch.setattr(wardriving.os.path, "exists", lambda p, _e=os.path.exists: p.startswith("/dev/tty") or _e(p))
    eng = wardriving.WardrivingEngine(types.SimpleNamespace(config={}))
    eng._managed_devices = {}
    eng._gps = None
    monkeypatch.setattr(eng, "_enumerate_serial_devices",
                        lambda: {u["serial"]: u["device"] for u in box.usb})
    monkeypatch.setattr(eng, "_classify_serial_port", lambda n: "companion")
    monkeypatch.setattr(eng, "_piglet_sync", lambda *a, **k: None)
    monkeypatch.setattr(eng, "_trigger_wifi_reconnect_on_disconnect", lambda *a: None)
    serial_claims.register("meshtastic", box.link.claimed_port)
    eng._running = True
    t = threading.Thread(target=eng._device_monitor_loop, daemon=True)
    t.start()
    yield eng
    eng._running = False
    t.join(4)
    until(lambda: not SilentSerial.open_now, 6)


REAL_FOREIGN = mn._foreign_ports
V3 = {"vid": 0x10C4, "pid": 0xEA60, "serial": "0001", "location": "1-1", "device": "/dev/ttyUSB0"}
NAMES[0x10C4] = "Silicon Labs CP2102 USB to UART Bridge Controller"


def test_a_silent_board_moves_from_wardriving_to_meshtastic(box, drive, monkeypatch):
    box.usb[:] = [dict(V3)]
    readers = lambda: sum(x.port == "/dev/ttyUSB0" for x in SilentSerial.open_now)  # noqa: E731
    assert until(readers, 6)
    still_open = []
    build = box.link._build
    monkeypatch.setattr(box.link, "_build",
                        lambda *a: still_open.append(readers()) or build(*a))
    assert mn.port_options()[0]["note"].startswith("in use by wardriving, which is still checking")
    res = mn.start()                    # waits for the check, then takes the board over
    assert res.get("port") == "/dev/ttyUSB0", res
    assert still_open == [0]            # never two readers on one port
    time.sleep(2)
    assert drive._companions == {} and box.link.status()["running"]
    mn.stop()                           # and wardriving gets it back
    assert until(lambda: "/dev/ttyUSB0" in drive._companions, 5)


def test_a_node_that_missed_the_question_is_asked_again():
    board, done, asked = FakeIface(silent=True), threading.Event(), []
    board.myInfo = None

    def answer():
        asked.append(1)
        if len(asked) == 2:
            board.myInfo = object()
    board._startConfig = answer
    t = threading.Thread(target=mn.MeshLink._ask_again, args=(board, done, 0.01), daemon=True)
    t.start()
    t.join(2)
    assert not t.is_alive() and len(asked) == 2      # and not once it has started answering


def test_the_connect_uses_it(box, monkeypatch):
    seen = []
    monkeypatch.setattr(mn.MeshLink, "_ask_again", staticmethod(lambda i, d: seen.append((i, d))))
    assert mn.start()["ok"]
    assert seen[0][0] is box.last and seen[0][1].is_set()


def test_the_port_is_ours_until_it_is_closed(box):
    assert mn.start()["ok"]
    held = []
    box.last.close = lambda: held.append(box.link.claimed_port())
    mn.stop()
    assert held == ["/dev/ttyACM0"] and box.link.claimed_port() is None


def test_a_known_wardriving_board_stays_with_wardriving(box, drive, monkeypatch):
    monkeypatch.setattr(SilentSerial, "said", b'{"device":"HuginnESP"}\r\n')
    box.usb[:] = [dict(HUGINN)]
    assert until(lambda: drive._known_boards().get("/dev/ttyACM1") == "Huginn", 6)
    assert "in use by wardriving (Huginn)" in mn.start()["error"]
    assert mn.port_options()[0]["usable"] is False and box.opened == []


def test_a_quiet_board_that_delivers_networks_is_known():
    import wardriving
    eng = wardriving.WardrivingEngine(types.SimpleNamespace(config={}))
    c = eng._companions["/dev/ttyUSB0"] = wardriving._CompanionState("/dev/ttyUSB0")
    assert eng._known_boards() == {"/dev/ttyUSB0": None}
    c.identifying, c.name = False, "Piglet"
    assert eng._known_boards() == {}
    c.networks = 1
    assert eng._known_boards() == {"/dev/ttyUSB0": "Piglet"}


def test_the_piglet_check_gives_way_until_a_piglet_answers(monkeypatch, tmp_path):
    serial = pytest.importorskip("serial")
    import piglet_sync
    import serial_claims
    monkeypatch.setattr(serial_claims, "_providers", {"piglet-sync": lambda: "/dev/ttyACM0"})
    found = {}
    monkeypatch.setattr(serial_claims, "_boards", {"piglet-sync": lambda: found})
    assert "/dev/ttyACM0" not in REAL_FOREIGN(allow_soft=True)      # may be asked for
    assert "/dev/ttyACM0" in REAL_FOREIGN()                         # but not open yet
    found["/dev/ttyACM0"] = "Piglet"
    assert "Piglet" in REAL_FOREIGN(allow_soft=True)["/dev/ttyACM0"]

    class Port:
        closed = 0
        timeout = 0

        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): Port.closed += 1
        def write(self, b): return len(b)
        def readline(self):
            time.sleep(0.01)
            return b""
    monkeypatch.setattr(serial, "Serial", Port)
    t0 = time.time()
    with pytest.raises(piglet_sync.PortWanted):
        piglet_sync.sync_port("/dev/ttyACM0", str(tmp_path), hello_wait_s=10,
                              wanted=lambda: time.time() - t0 > 0.1)
    assert time.time() - t0 < 2 and Port.closed == 1

    # Once a Piglet has answered, its import is not interrupted.
    told = []

    def answered_then_read(link, data_dir, wait, on_hello=None):
        on_hello()
        return {"line": link._readline(0.1) if hasattr(link, "_readline") else b""}
    monkeypatch.setattr(piglet_sync, "sync", answered_then_read)
    piglet_sync.sync_port("/dev/ttyACM0", str(tmp_path), wanted=lambda: True, on_hello=lambda: told.append(1))
    assert told == [1]


# ---- nothing to connect to: say what to do ----

def test_a_board_without_a_serial_port_is_explained(box, monkeypatch):
    box.usb.clear()
    monkeypatch.setattr(mn, "_run", lambda *a, **k: (0, "Bus 003 Device 004: ID 10c4:ea60 Silicon Labs", ""))
    exists = os.path.exists
    for has, want in ((False, "plug it in again"), (True, "sudo apt remove brltty")):
        monkeypatch.setattr(mn.os.path, "exists", lambda p: has if "brltty" in str(p) else exists(p))
        d = mn.detect()
        assert d["available"] is False and "no serial port" in d["error"] and want in d["error"]
        assert want in mn.pick_serial_port()[1]
    monkeypatch.setattr(mn, "_run", lambda *a, **k: (0, "Bus 003 Device 004: ID 1915:1025 Nordic", ""))
    assert "try another USB cable" in mn.detect()["error"]
    monkeypatch.setattr(mn, "_run", lambda *a, **k: (0, "Bus 001 Device 001: ID 1d6b:0002 hub", ""))
    assert "try another USB cable" in mn.detect()["error"]


# ---- back after a restart ----

def test_connect_on_the_page_is_remembered_and_disconnect_forgets_it(box):
    assert mn.autostart_wanted() is False
    assert mn.connect_from_page()["ok"]
    assert mn.autostart_wanted() is True
    assert mn.disconnect_from_page()["ok"]
    assert mn.autostart_wanted() is False and box.link.target() is None


def test_a_failed_connect_is_not_remembered(box):
    box.boards["/dev/ttyACM0"] = FakeIface(error=OSError(13, "Permission denied"))
    assert not mn.connect_from_page()["ok"]
    assert mn.autostart_wanted() is False


def test_wardrift_releasing_its_port_keeps_the_wish(box):
    mn.set_autostart(True)
    mn.stop()                                  # not the user's Disconnect
    assert mn.autostart_wanted() is True


def test_at_start_the_node_comes_back_on_the_board_picked(box):
    assert mn.autostart() is None              # nothing wanted, nothing tried
    assert box.opened == []
    box.usb.append(dict(HUGINN))
    assert mn.connect_from_page(port="/dev/ttyACM1")["ok"]
    mn.stop()                                  # Ragnar stops; the wish stays
    # Next boot the boards come up the other way round: the pick follows the board.
    box.usb[:] = [dict(HELTEC, device="/dev/ttyACM1"), dict(HUGINN, device="/dev/ttyACM0")]
    mn.autostart(delays=(0,)).join(3)
    assert box.link.target() == ("serial", "/dev/ttyACM0")


def test_at_start_a_board_that_shows_up_late_is_waited_for(box):
    box.usb.clear()
    mn.set_autostart(True)
    waits = []

    def later(d):
        waits.append(d)
        box.usb.append(dict(HELTEC))
    mn.autostart(delays=(0, 10), sleep=later).join(3)
    assert waits == [10] and box.link.target() == ("serial", "/dev/ttyACM0")


def test_at_start_a_disconnect_meanwhile_wins(box):
    box.usb.clear()
    mn.set_autostart(True)

    def user_disconnects(_d):
        mn.disconnect_from_page()
        box.usb.append(dict(HELTEC))
    mn.autostart(delays=(0, 10), sleep=user_disconnects).join(3)
    assert box.link.target() is None and box.opened == []


def test_at_start_a_connected_node_is_left_alone(box):
    assert mn.start()["ok"]
    mn.set_autostart(True)
    opened = len(box.opened)
    mn.autostart(delays=(0,)).join(3)
    assert len(box.opened) == opened and box.link.target() == ("serial", "/dev/ttyACM0")


def test_tests_never_touch_the_boxs_own_flag():
    assert os.path.basename(os.path.dirname(mn.AUTOSTART_FILE)) != "data"
