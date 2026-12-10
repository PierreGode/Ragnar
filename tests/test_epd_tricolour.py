"""Three-colour 2.13" B V4 e-Paper: refresh limits, sleep, and driver choice.

The real driver runs against a recording stand-in for epdconfig (the GPIO/SPI
layer), so every command byte it would send to the panel is checked. The
limits come from Waveshare's notes for three-colour panels: no partial
refresh, at least 180 s between refreshes, sleep after each refresh.
"""
import ast
import importlib
import re
import sys
import types
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import epd_helper  # noqa: E402

RST, DC, CS, BUSY = 17, 25, 8, 24


class Bus:
    """Records what the driver sends: ('cmd', byte) / ('data', n bytes) /
    ('init',) / ('exit',) / ('reset_low',)."""

    def __init__(self):
        self.log = []
        self.dc = 1
        self.open = False
        self.fail_display = False

    def module(self):
        bus = self
        m = types.ModuleType("epdconfig")
        m.RST_PIN, m.DC_PIN, m.CS_PIN, m.BUSY_PIN = RST, DC, CS, BUSY

        def digital_write(pin, value):
            if pin == DC:
                bus.dc = value
            if pin == RST and value == 0:
                bus.log.append(("reset_low",))

        def spi_writebyte(data):
            assert bus.open, "SPI write after module_exit()"
            if bus.dc == 0:
                if data[0] == 0x24 and bus.fail_display:
                    raise OSError("SPI write failed")
                bus.log.append(("cmd", data[0]))
            else:
                bus.log.append(("data", len(data), bytes(data[:1])))

        def spi_writebyte2(data):
            assert bus.open, "SPI write after module_exit()"
            bus.log.append(("data", len(data), bytes(data[:1])))

        def module_init(*a, **k):
            bus.open = True
            bus.log.append(("init",))
            return 0

        def module_exit(*a, **k):
            bus.open = False
            bus.log.append(("exit",))

        m.digital_write = digital_write
        m.digital_read = lambda pin: 0          # panel never busy
        m.delay_ms = lambda ms: None
        m.spi_writebyte = spi_writebyte
        m.spi_writebyte2 = spi_writebyte2
        m.module_init = module_init
        m.module_exit = module_exit
        return m

    def cmds(self):
        return [e[1] for e in self.log if e[0] == "cmd"]

    def clear(self):
        self.log.clear()


@pytest.fixture
def bus(monkeypatch):
    b = Bus()
    fake = b.module()
    pkg = importlib.import_module("resources.waveshare_epd")
    monkeypatch.setitem(sys.modules, "resources.waveshare_epd.epdconfig", fake)
    monkeypatch.setattr(pkg, "epdconfig", fake, raising=False)
    monkeypatch.delitem(sys.modules, "resources.waveshare_epd.epd2in13b_V4", raising=False)
    drv = importlib.import_module("resources.waveshare_epd.epd2in13b_V4")
    b.drv = drv
    yield b
    sys.modules.pop("resources.waveshare_epd.epd2in13b_V4", None)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(epd_helper.time, "monotonic", c)
    return c


def frame(text_x=0):
    """A 122x250 1-bit frame; text_x moves a black block so frames differ."""
    img = Image.new("1", (122, 250), 255)
    for x in range(text_x, text_x + 8):
        for y in range(10, 20):
            img.putpixel((x, y), 0)
    return img


# ── Driver ───────────────────────────────────────────────────────────────────

def test_driver_declares_no_partial_refresh_and_the_180s_limit(bus):
    assert bus.drv.EPD.PARTIAL_REFRESH is False
    assert bus.drv.EPD.MIN_REFRESH_INTERVAL >= 180


def test_display_partial_is_an_ordinary_full_refresh_of_both_planes(bus):
    epd = bus.drv.EPD()
    epd.init()
    buf = epd.getbuffer(frame())
    bus.clear()
    epd.displayPartial(buf)
    partial = list(bus.log)
    bus.clear()
    epd.display(buf)
    assert partial == bus.log
    # black plane, then a white red plane, then one update; no bare reset
    assert bus.cmds() == [0x24, 0x26, 0x20]
    red = [e for e in bus.log if e[0] == "data"][1]
    assert red[1] == 122 // 8 * 250 + 250 and red[2] == b"\xff"
    assert ("reset_low",) not in partial


# ── Helper: refresh limits ───────────────────────────────────────────────────

def test_first_frame_is_drawn_init_display_sleep(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    assert h.slow_panel
    h.init_partial_update()
    assert bus.log == []                       # not woken until there is a frame
    h.display_partial(frame())
    cmds = bus.cmds()
    assert bus.log[0] == ("init",) and bus.log[-1] == ("exit",)
    assert cmds.index(0x12) < cmds.index(0x24) < cmds.index(0x26) < cmds.index(0x20) < cmds.index(0x10)
    assert not bus.open


def test_same_picture_is_not_redrawn(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.display_partial(frame())
    bus.clear()
    clock.t += 10_000
    h.display_partial(frame())
    assert bus.log == []


def test_new_picture_waits_for_the_interval(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.display_partial(frame(0))
    bus.clear()
    clock.t += 179
    h.display_partial(frame(40))
    assert bus.log == []
    clock.t += 1
    h.display_partial(frame(40))
    assert 0x24 in bus.cmds() and bus.log[-1] == ("exit",)


def test_render_loop_double_call_draws_once(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.display_partial(frame())
    h.display_partial(frame())
    assert bus.cmds().count(0x20) == 1


def test_sleep_after_a_redraw_does_not_touch_the_closed_port(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.display_partial(frame())
    bus.clear()
    h.sleep()                                   # the shutdown handler's call
    assert bus.log == []


def test_sleep_before_any_redraw_puts_the_panel_to_sleep(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.init_full_update()                        # shared.py at start-up
    bus.clear()
    h.sleep()
    assert bus.cmds() == [0x10] and bus.log[-1] == ("exit",)


def test_failed_write_still_sleeps_and_waits_out_the_interval(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    bus.fail_display = True
    with pytest.raises(OSError):
        h.display_partial(frame())
    assert bus.log[-1] == ("exit",) and not bus.open
    bus.clear()
    clock.t += 5
    h.display_partial(frame())                  # next render-loop pass
    assert bus.log == []
    bus.fail_display = False
    clock.t += 180
    h.display_partial(frame())
    assert 0x20 in bus.cmds()


def test_one_off_screen_is_drawn_without_waiting(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.display_partial(frame(0))
    bus.clear()
    clock.t += 3
    h.display_full(frame(60))                   # mode-switch notice
    assert 0x20 in bus.cmds() and bus.log[-1] == ("exit",)


def test_clear_wakes_a_sleeping_panel_first(bus, clock):
    h = epd_helper.EPDHelper("epd2in13b_V4")
    h.display_partial(frame())
    bus.clear()
    h.clear()
    assert bus.log[0] == ("init",) and 0x26 in bus.cmds()


# ── Black/white panels keep their fast path ──────────────────────────────────

class FastEPD:
    width, height = 122, 250

    def __init__(self):
        self.calls = []

    def init(self, *a):
        self.calls.append("init")

    def getbuffer(self, img):
        return bytearray(img.tobytes())

    def displayPartial(self, buf):
        self.calls.append("partial")

    def display(self, buf):
        self.calls.append("display")

    def sleep(self):
        self.calls.append("sleep")


def test_black_white_panel_is_unchanged(monkeypatch):
    monkeypatch.setattr(epd_helper.EPDHelper, "_load_epd_module", lambda self: FastEPD())
    h = epd_helper.EPDHelper("epd2in13_V4")
    assert not h.slow_panel
    h.init_partial_update()
    h.display_partial(frame())
    h.display_partial(frame())
    h.sleep()
    assert h.epd.calls == ["init", "partial", "partial", "sleep"]


# ── Choosing the driver ──────────────────────────────────────────────────────

def _display_profiles():
    tree = ast.parse((ROOT / "shared.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
                getattr(t, "id", None) == "DISPLAY_PROFILES" for t in node.targets):
            return [k.value for k in node.value.keys]
    raise AssertionError("DISPLAY_PROFILES not found")


def _select_values():
    js = (ROOT / "web/scripts/ragnar_modern.js").read_text()
    block = js[js.index("const displaySelectOptions"):]
    block = block[:block.index("screen_reversed:")]
    return re.findall(r"value: '([^']+)'", block)


def test_every_2in13_and_2in7_driver_can_be_picked_in_config_display():
    values = _select_values()
    for drv in _display_profiles():
        if drv.startswith(("epd2in13", "epd2in7")):
            assert drv in values, f"{drv} missing from Config → Advanced → Display"


def test_exact_driver_from_the_web_ui_is_saved_as_is():
    tree = ast.parse((ROOT / "shared.py").read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "resolve_epd_type")
    ns = {"DISPLAY_PROFILES": {d: {} for d in _display_profiles()},
          "SIZE_KEY_TO_DEFAULT_DRIVER": {"2in13": "epd2in13_V4"}}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "shared.py", "exec"), ns)
    resolve = ns["resolve_epd_type"]
    assert resolve("epd2in13b_V4", "epd2in13_V4") == "epd2in13b_V4"
    assert resolve("epd2in13_V4", "epd2in13b_V4") == "epd2in13_V4"
    assert resolve("2in13", "epd2in13_V3") == "epd2in13_V3"   # old size key still works


def test_installer_probe_does_not_pick_the_three_colour_driver():
    sh = (ROOT / "install_ragnar.sh").read_text()
    probe = re.search(r'EPD_VERSIONS=\(([^)]*)\)', sh).group(1)
    assert "epd2in13b_V4" not in probe
    assert 'EPD_VERSION="epd2in13b_V4"' in sh.split("EPD_VERSIONS=(")[1].split("Please select your display")[0]
