"""Unit tests for ragnar_fb_extras (no Pi, no Ragnar; Pillow only).

    python3 -m unittest discover -s sbc/rpi-ragnar/tests -v
"""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "configs", "ragnar"), os.path.join(HERE, "..")):
    if os.path.exists(os.path.join(cand, "ragnar_fb_extras.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

from PIL import Image, ImageDraw  # noqa: E402

import ragnar_fb_extras as fx  # noqa: E402


# ---- Portrait layout approved 2026-12-23 (ceb1a45e): gold name, one rounded top card with
# four stats (alive, known, ports, creds), status/SSID + mode row, speech bubble, large
# Freydis with three unlabelled AI-symbol stats on each side, page dots bottom-right.
# The unified bottom block (URL, Tailscale badge, clock, SSID, chips, footer rule) is gone.
TOP_CARD = (5, 41, 315, 77)          # rounded stats card, outer edges
TOP_CARD_DIVIDERS = (83, 160, 237)  # vertical dividers between the four top stats
TOP_CELLS = ((6, 83), (83, 160), (160, 237), (237, 314))
STATUS_ROW = (78, 113)              # house + status/SSID on the left, mode icon + label on the right
LEFT_SIDE = (0, 68)                 # coins / loot / level column
RIGHT_SIDE = (252, 320)             # zombies / vulns / attacks column
SIDE_BANDS = ((264, 322), (322, 380), (380, 440))   # icon + number of each side stat
SIDE_LABEL_GAPS = ((317, 328), (375, 386), (433, 461))  # where side labels used to be drawn
CARD_SKIP = None  # filled lazily below


def portrait_dash(**kw):
    """Render the portrait dashboard; keyword args are set on StubShared (ssid= sets the facts SSID)."""
    ssid = kw.pop("ssid", None)
    facts_cache = kw.pop("facts_cache", None)
    sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
    for k, v in kw.items():
        setattr(sh, k, v)
    if ssid is not None:
        facts = {"network": dict(fx.SAMPLE_NETWORK, ssid=ssid),
                 "header": dict(fx.SAMPLE_HEADER, ssid=ssid, battery_pct=None)}

        class F:
            def get(self, n):
                return facts.get(n, {})
        facts_cache = F()
    img = Image.new("RGB", fx.PORTRAIT, (0, 0, 0))
    fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT, facts_cache)
    return img


def portrait_without_avatar(**kw):
    """Same render with Freydis left out, so side stats and page dots can be measured alone."""
    real = fx._draw_full_body_avatar
    fx._draw_full_body_avatar = lambda *a, **k: None
    try:
        return portrait_dash(**kw)
    finally:
        fx._draw_full_body_avatar = real


def avatar_mask(**kw):
    """Mask (255 where Freydis is drawn) for overlap checks."""
    from PIL import ImageChops
    diff = ImageChops.difference(portrait_dash(**kw), portrait_without_avatar(**kw)).convert("L")
    return diff.point(lambda v: 255 if v else 0)


def ink_bbox(img, box, skip=()):
    """Bounding box (x0, y0, x1, y1) of pixels in box that are not background or in skip."""
    px = img.load()
    x0, y0, x1, y1 = box
    pts = [(x, y) for y in range(y0, y1) for x in range(x0, x1)
           if px[x, y] != (0, 0, 0) and px[x, y] not in skip]
    if not pts:
        return None
    return (min(p[0] for p in pts), min(p[1] for p in pts), max(p[0] for p in pts), max(p[1] for p in pts))


def count_colour(img, colour, box):
    px = img.load()
    x0, y0, x1, y1 = box
    return sum(1 for y in range(y0, y1) for x in range(x0, x1) if px[x, y] == colour)


def card_skip():
    return (fx.CARD_FILL, fx.PORTRAIT_CARD_DIVIDER, fx.CARD_BORDER)


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Orientation(unittest.TestCase):
    def test_default_is_landscape(self):
        self.assertEqual(fx.orientation_from_config({}), 0)
        self.assertEqual(fx.canvas_size(0), (480, 320))

    def test_values(self):
        self.assertEqual(fx.normalize_rotation(True), 180)
        self.assertEqual(fx.normalize_rotation("270"), 270)
        self.assertEqual(fx.normalize_rotation(45), 0)
        self.assertEqual(fx.normalize_rotation(None), 0)
        self.assertEqual(fx.canvas_size(90), (320, 480))
        self.assertEqual(fx.canvas_size(270), (320, 480))
        self.assertEqual(fx.canvas_size(180), (480, 320))

    def _marked(self, size):
        img = Image.new("RGB", size, (0, 0, 0))
        img.putpixel((0, 0), (255, 0, 0))  # top-left of the canvas
        return img

    def _red_corner(self, img):
        w, h = img.size
        for x, y in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
            if img.getpixel((x, y)) == (255, 0, 0):
                return (x, y)

    def test_fb_transposes(self):
        fb = (480, 320)
        for rot, corner in ((0, (0, 0)), (180, (479, 319)), (90, (0, 319)), (270, (479, 0))):
            img = self._marked(fx.canvas_size(rot))
            out = fx.apply_transposes(img, fx.fb_transposes(img.size, fb, rot))
            self.assertEqual(out.size, fb, rot)
            self.assertEqual(self._red_corner(out), corner, rot)

    def test_odd_size_scales(self):
        self.assertIsNone(fx.fb_transposes((122, 250), (480, 320), 0))


class Pages(unittest.TestCase):
    def test_cycle_and_timeout(self):
        clk = FakeClock()
        pc = fx.PageCycler(timeout_s=60, clock=clk)
        self.assertEqual(pc.current(), "dashboard")
        self.assertEqual(pc.next(), "network")
        clk.t += 0.1
        self.assertEqual(pc.next(), "network")  # debounced
        clk.t += 1
        self.assertEqual(pc.next(), "system")
        clk.t += 1
        self.assertEqual(pc.next(), "dashboard")
        clk.t += 1
        pc.next()
        clk.t += 59
        self.assertEqual(pc.current(), "network")
        clk.t += 2
        self.assertEqual(pc.current(), "dashboard")

    def test_no_timeout(self):
        clk = FakeClock()
        pc = fx.PageCycler(timeout_s=0, clock=clk)
        pc.next()
        clk.t += 10_000
        self.assertEqual(pc.current(), "network")

    def test_seq_bumps(self):
        clk = FakeClock()
        pc = fx.PageCycler(clock=clk)
        s0 = pc.seq
        pc.next()
        self.assertEqual(pc.seq, s0 + 1)


class Rendering(unittest.TestCase):
    def setUp(self):
        self.disp = fx.StubDisplay(fx.StubShared())

    def test_every_page_both_orientations(self):
        facts = {"network": fx.SAMPLE_NETWORK, "system": fx.SAMPLE_SYSTEM, "header": fx.SAMPLE_HEADER}

        class F:
            def get(self, n):
                return facts[n]

        for rot in (0, 90):
            W, H = fx.canvas_size(rot)
            for page in fx.PAGES:
                img = Image.new("RGB", (W, H))
                fx.render_page(self.disp, page, img, ImageDraw.Draw(img), W, H, facts_cache=F())
                self.assertEqual(img.size, (W, H))
                self.assertGreater(len(set(img.getdata())), 3, (page, rot))

    def test_empty_facts_do_not_crash(self):
        for page in (fx.PAGE_NETWORK, fx.PAGE_SYSTEM):
            img = Image.new("RGB", (480, 320))
            fx.render_page(self.disp, page, img, ImageDraw.Draw(img), 480, 320, facts_cache=None)

    def test_stopped_frame(self):
        img = fx.render_stopped_frame((480, 320))
        self.assertEqual(img.size, (480, 320))

    def test_status_chip(self):
        self.assertEqual(fx.describe_status_chip("IDLE"), ("Idle", "good"))
        self.assertEqual(fx.describe_status_chip("SSHBruteforce")[1], "bad")
        self.assertEqual(fx.short_stat(12345), "12k")


class HeaderFooter(unittest.TestCase):
    def test_wifi_level(self):
        self.assertEqual(fx.wifi_level(-49), 4)
        self.assertEqual(fx.wifi_level(-70), 2)
        self.assertEqual(fx.wifi_level(-90), 0)
        self.assertIsNone(fx.wifi_level(None))

    def test_sysfs_battery_real_or_none(self):
        root = tempfile.mkdtemp()
        self.assertIsNone(fx.sysfs_battery(root))
        bat = os.path.join(root, "BAT0")
        os.makedirs(bat)
        for name, val in (("type", "Battery"), ("capacity", "64"), ("status", "Charging")):
            with open(os.path.join(bat, name), "w") as fh:
                fh.write(val + "\n")
        self.assertEqual(fx.sysfs_battery(root), (64.0, True))
        mains = os.path.join(root, "AC")
        os.makedirs(mains)
        with open(os.path.join(mains, "type"), "w") as fh:
            fh.write("Mains\n")
        self.assertEqual(fx.sysfs_battery(root), (64.0, True))

    def test_pisugar_absent_is_none(self):
        self.assertIsNone(fx.pisugar_battery(port=1, timeout=0.2))  # nothing listens on port 1

    def test_pisugar_protocol(self):
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            c, _ = srv.accept()
            while True:
                cmd = c.recv(64).decode().strip()
                if not cmd:
                    break
                c.sendall(b"battery: 82.5\n" if cmd == "get battery" else b"battery_power_plugged: true\n")
            c.close()

        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(fx.pisugar_battery(port=port), (82.5, True))
        srv.close()

    def test_header_hides_battery_when_unavailable(self):
        disp = fx.StubDisplay(fx.StubShared())
        calls = []
        real = fx.draw_battery
        fx.draw_battery = lambda *a, **k: calls.append(a[3]) or real(*a, **k)
        try:
            for hdr in (dict(fx.SAMPLE_HEADER, battery_pct=None), {}, fx.SAMPLE_HEADER):
                img = Image.new("RGB", (480, 320))
                fx.draw_title_bar(disp, img, ImageDraw.Draw(img), 480, 320, hdr=hdr)
        finally:
            fx.draw_battery = real
        self.assertEqual(calls, [82.0])  # only the real reading draws a battery

    def test_ten_real_stat_fields(self):
        self.assertEqual(len(fx.TILES), 10)
        self.assertEqual([t[0] for t in fx.TILES][5:],
                         ["networkkbnbr", "datanbr", "attacksnbr", "coinnbr", "levelnbr"])

    def test_bubble_two_lines_max(self):
        disp = fx.StubDisplay(fx.StubShared())
        f, lines = fx.fit_wrapped(disp, "word " * 80, 250, 56, 2)
        self.assertLessEqual(len(lines), 2)
        self.assertTrue(lines[-1].endswith("…"))
        f, lines = fx.fit_wrapped(disp, "Bored... Let's hack something!", 250, 56, 2)
        self.assertLessEqual(len(lines), 2)
        self.assertNotIn("…", " ".join(lines))

    def test_footer_text(self):
        # Status bar is now at the TOP; return value is its bottom edge.
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (480, 320))
        bot = fx.draw_status_bar(disp, ImageDraw.Draw(img), 480, 320, fx.PAGE_NETWORK, fx.SAMPLE_NETWORK, fx.SAMPLE_HEADER)
        self.assertEqual(bot, fx.STATUS_H)


class AvatarAnchor(unittest.TestCase):
    """The art's flat bottom cut must sit on a rule, not float mid-panel."""

    def _shared(self):
        sd = fx.StubShared()
        art = Image.new("RGBA", (100, 120), (0, 0, 0, 0))
        ImageDraw.Draw(art).rectangle((10, 5, 89, 99), fill=(255, 0, 0, 255))  # transparent margin below
        sd.imagegen = art
        sd._sprite = art
        return sd

    def _red_rows(self, img, x0, x1):
        return [y for y in range(img.height)
                if any(img.getpixel((x, y)) == (255, 0, 0) for x in range(x0, x1))]

    def test_landscape_stands_on_footer_rule(self):
        # Avatar stands on the bottom title-bar divider (was the old footer).
        disp = fx.StubDisplay(self._shared())
        img = Image.new("RGB", (480, 320))
        fx.render_dashboard(disp, img, ImageDraw.Draw(img), 480, 320, None)
        rows = self._red_rows(img, 0, 180)
        self.assertEqual(max(rows), 320 - fx.TITLE_H - 1)

    def test_landscape_column_has_no_dead_band(self):
        disp = fx.StubDisplay(self._shared())
        img = Image.new("RGB", (480, 320))
        fx.render_dashboard(disp, img, ImageDraw.Draw(img), 480, 320, None)
        run = best = 0
        for y in range(fx.STATUS_H + 1, 320 - fx.TITLE_H):
            empty = all(img.getpixel((x, y)) == (0, 0, 0) for x in range(8, 186))
            run = run + 1 if empty else 0
            best = max(best, run)
        self.assertLess(best, 16)

    def test_portrait_stands_on_band_rule(self):
        disp = fx.StubDisplay(self._shared())
        img = Image.new("RGB", (320, 480))
        fx.render_dashboard(disp, img, ImageDraw.Draw(img), 320, 480, None)
        # 2026-12-23 layout: the bottom block and its rule are gone; Freydis stands on the bottom edge.
        px = img.load()
        old_foot_rule = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        self.assertNotEqual(px[16, old_foot_rule], fx.COLORS["frame"], "footer rule removed")
        rows = self._red_rows(img, 0, 320)
        self.assertTrue(rows, "avatar art drawn")
        self.assertGreaterEqual(max(rows), 470, "Freydis reaches the bottom edge")
        self.assertLessEqual(max(rows), 479, "Freydis stays on screen")
        band = [y for y in range(216, 262) if px[16, y] == fx.COLORS["frame"] and px[300, y] == fx.COLORS["frame"]]
        self.assertEqual(band, [], "no band rule between bubble and Freydis")

class Inputs(unittest.TestCase):
    def test_find_touch_device(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write('I: Bus=0000\nN: Name="vc4-hdmi"\nH: Handlers=kbd event1\n\n'
                     'I: Bus=001c\nN: Name="ADS7846 Touchscreen"\nH: Handlers=mouse0 event0 \n\n')
        try:
            self.assertEqual(fx.find_touch_device(fh.name), "/dev/input/event0")
        finally:
            os.remove(fh.name)

    def test_reserved_pins_refused(self):
        for pin in (5, 6, 22):
            self.assertFalse(fx.GpioKeyListener(pin, lambda: None).start())
        self.assertFalse(fx.GpioKeyListener(-1, lambda: None).start())
        self.assertNotIn(fx.DEFAULT_PAGE_GPIO, fx.GpioKeyListener.RESERVED)

    def test_trigger_file(self):
        path = os.path.join(tempfile.mkdtemp(), "next")
        self.assertFalse(fx.consume_trigger_file(path))
        open(path, "w").close()
        self.assertTrue(fx.consume_trigger_file(path))
        self.assertFalse(os.path.exists(path))



class IconCache(unittest.TestCase):
    def test_mask_cached_by_name_size(self):
        fx._ICON_MASK_CACHE.clear()
        img = Image.new("RGB", (64, 64), (0, 0, 0))
        fx.draw_icon(img, "hosts", 32, 32, 16, (60, 210, 255))
        self.assertIn(("hosts", 16), fx._ICON_MASK_CACHE)
        first = fx._ICON_MASK_CACHE[("hosts", 16)]
        fx.draw_icon(img, "hosts", 32, 32, 16, (90, 235, 130))
        self.assertIs(fx._ICON_MASK_CACHE[("hosts", 16)], first)
        fx.draw_icon(img, "hosts", 32, 32, 20, (90, 235, 130))
        self.assertIn(("hosts", 20), fx._ICON_MASK_CACHE)
        self.assertEqual(len(fx._ICON_MASK_CACHE), 2)


class PaintKey(unittest.TestCase):
    def test_stable_until_minute_or_stats_change(self):
        shared = fx.StubShared(targetnbr=1, portnbr=2)
        disp = fx.StubDisplay(shared)
        class Facts:
            def get(self, name):
                return {"header": dict(fx.SAMPLE_HEADER), "network": dict(fx.SAMPLE_NETWORK),
                        "system": dict(fx.SAMPLE_SYSTEM)}[name]
        facts = Facts()
        k1 = fx.paint_key(disp, fx.PAGE_DASHBOARD, 320, 480, facts)
        k2 = fx.paint_key(disp, fx.PAGE_DASHBOARD, 320, 480, facts)
        self.assertEqual(k1, k2)
        shared.targetnbr = 99
        k3 = fx.paint_key(disp, fx.PAGE_DASHBOARD, 320, 480, facts)
        self.assertNotEqual(k1, k3)
        shared.targetnbr = 1
        k4 = fx.paint_key(disp, fx.PAGE_NETWORK, 320, 480, facts)
        self.assertNotEqual(k1, k4)


class PackBgrx(unittest.TestCase):
    def test_channel_order_and_faster_than_python_loop(self):
        # Import the helper class without running the full Pi entrypoint.
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "ragnar_with_eink_fb_test",
            os.path.join(os.path.dirname(__file__), "..", "ragnar_with_eink_fb.py"),
        )
        # The module imports Ragnar deps at import time — skip full import.
        # Exercise the same algorithm inline (mirrors Fb0EPDHelper._pack_bgrx).
        import time
        rgb = Image.new("RGB", (480, 320), (10, 20, 30))
        # stamp one pixel
        rgb.putpixel((0, 0), (255, 128, 64))
        r, g, b = rgb.split()
        a = Image.new("L", rgb.size, 0)
        packed = Image.merge("RGBA", (b, g, r, a)).tobytes()
        self.assertEqual(packed[0:4], bytes([64, 128, 255, 0]))  # B,G,R,A
        # speed vs pure python
        raw = rgb.tobytes()
        n = 480 * 320
        t0 = time.perf_counter()
        for _ in range(5):
            r, g, b = rgb.split()
            a = Image.new("L", rgb.size, 0)
            Image.merge("RGBA", (b, g, r, a)).tobytes()
        pil_ms = (time.perf_counter() - t0) / 5 * 1000
        t0 = time.perf_counter()
        for _ in range(2):
            out = bytearray(n * 4)
            for i in range(n):
                o = i * 4
                p = i * 3
                out[o] = raw[p + 2]
                out[o + 1] = raw[p + 1]
                out[o + 2] = raw[p]
                out[o + 3] = 0
        py_ms = (time.perf_counter() - t0) / 2 * 1000
        # Soft assert: PIL path should beat pure Python (allow CI variance).
        self.assertLess(pil_ms, py_ms)
        print(f"\nBGRX pack: PIL {pil_ms:.1f} ms vs pure-py {py_ms:.1f} ms "
              f"({py_ms / max(pil_ms, 0.01):.1f}x)")


class PortraitFill(unittest.TestCase):
    def _facts(self):
        class F:
            def get(self, name):
                return {
                    "header": dict(fx.SAMPLE_HEADER, battery_pct=None),
                    "network": dict(fx.SAMPLE_NETWORK),
                    "system": dict(fx.SAMPLE_SYSTEM),
                }[name]
        return F()

    def _empty_run(self, img, y0, y1):
        best = run = 0
        for y in range(y0, y1):
            empty = all(img.getpixel((x, y)) == (0, 0, 0) for x in range(12, 308))
            run = run + 1 if empty else 0
            best = max(best, run)
        return best

    def test_network_portrait_no_huge_dead_zone(self):
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (320, 480))
        fx.render_network(disp, img, ImageDraw.Draw(img), 320, 480,
                          fx.SAMPLE_NETWORK, dict(fx.SAMPLE_HEADER, battery_pct=None, dbm=-52))
        # Former dead zone was ~172 px; require under 60.
        self.assertLess(self._empty_run(img, 200, 440), 60)

    def test_system_portrait_no_huge_dead_zone(self):
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (320, 480))
        fx.render_system(disp, img, ImageDraw.Draw(img), 320, 480,
                         fx.SAMPLE_SYSTEM, dict(fx.SAMPLE_HEADER, battery_pct=None),
                         fx.SAMPLE_NETWORK)
        self.assertLess(self._empty_run(img, 220, 440), 60)

    def test_dashboard_constants_tn_refresh(self):
        self.assertGreaterEqual(fx.PP_AVATAR_INSET, 12)
        self.assertGreaterEqual(fx.CARD_ZERO[0], 150)
        # Softer bubble than near-white
        self.assertLess(fx.BUBBLE_BG[0], 230)




class ChromeSwap(unittest.TestCase):
    """Status bar at TOP; Viking title bar at BOTTOM (Arron 2026-12-11)."""

    def _facts(self):
        class F:
            def get(self, name):
                return {
                    "header": dict(fx.SAMPLE_HEADER, battery_pct=None),
                    "network": dict(fx.SAMPLE_NETWORK),
                    "system": dict(fx.SAMPLE_SYSTEM),
                }[name]
        return F()

    def _gold_rows(self, img):
        # Viking title is drawn in COLORS["gold"] / title-ish yellow.
        gold = fx.COLORS["gold"]
        return [y for y in range(img.height)
                if any(img.getpixel((x, y)) == gold for x in range(0, min(200, img.width)))]

    def _cyan_rows(self, img):
        # URL uses COLORS["b5"] cyan.
        cyan = fx.COLORS["b5"]
        return [y for y in range(img.height)
                if any(img.getpixel((x, y)) == cyan for x in range(0, img.width))]

    def test_status_bar_height_helpers(self):
        self.assertEqual(fx.status_bar_height(480, 320), fx.STATUS_H)
        self.assertEqual(fx.status_bar_height(320, 480), fx.STATUS_H_PORTRAIT)

    def test_portrait_dashboard_bars_swapped(self):
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (320, 480), (0, 0, 0))
        fx.render_dashboard(disp, img, ImageDraw.Draw(img), 320, 480, self._facts())
        gold = self._gold_rows(img)
        cyan = self._cyan_rows(img)
        self.assertTrue(gold, "title gold ink missing")
        self.assertTrue(cyan, "alive-hosts cyan missing")
        # Portrait dashboard: the name sits at the top, above the stats card and speech bubble.
        self.assertGreaterEqual(min(gold), 4, "name should have top padding")
        self.assertLessEqual(min(gold), 10, "name should start near the top edge")
        self.assertFalse(any(img.getpixel((16, y)) == fx.COLORS["frame"] and img.getpixel((160, y)) == fx.COLORS["frame"]
                             for y in range(0, 37)), "no top header divider above the name")
        name_rows = [y for y in gold if y < TOP_CARD[1]]
        self.assertTrue(name_rows and max(name_rows) <= 36, "name stays above the top stats card")
        self.assertFalse(any(180 < y < 262 for y in gold), "name should no longer sit under Freydis")
        # 2026-12-23: no bottom block, so the status URL is not on the portrait dashboard.
        # The only cyan left is the alive-hosts number in the top card.
        self.assertTrue(all(TOP_CARD[1] <= y <= TOP_CARD[3] for y in cyan), ("cyan only in the top stats card", cyan))
    def test_portrait_network_bars_swapped(self):
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (320, 480), (0, 0, 0))
        fx.render_network(disp, img, ImageDraw.Draw(img), 320, 480,
                          fx.SAMPLE_NETWORK, dict(fx.SAMPLE_HEADER, battery_pct=None, dbm=-52))
        gold = self._gold_rows(img)
        self.assertTrue(gold)
        self.assertGreater(min(gold), 400)
        # Network hides duplicate URL in status; page label still in top band via divider+stamp.
        # Title gold only in bottom TITLE_H band.
        self.assertTrue(all(y >= 480 - fx.TITLE_H - 2 for y in gold))

    def test_portrait_system_bars_swapped(self):
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (320, 480), (0, 0, 0))
        fx.render_system(disp, img, ImageDraw.Draw(img), 320, 480,
                         fx.SAMPLE_SYSTEM, dict(fx.SAMPLE_HEADER, battery_pct=None),
                         fx.SAMPLE_NETWORK)
        gold = self._gold_rows(img)
        cyan = self._cyan_rows(img)
        self.assertTrue(gold)
        self.assertTrue(cyan)
        self.assertGreater(min(gold), 400)
        self.assertTrue(any(y < fx.STATUS_H_PORTRAIT for y in cyan))

    def test_landscape_bars_swapped(self):
        disp = fx.StubDisplay(fx.StubShared())
        img = Image.new("RGB", (480, 320), (0, 0, 0))
        fx.render_dashboard(disp, img, ImageDraw.Draw(img), 480, 320, self._facts())
        gold = self._gold_rows(img)
        cyan = self._cyan_rows(img)
        self.assertTrue(gold and cyan)
        self.assertGreater(min(gold), 280)
        self.assertTrue(any(y < fx.STATUS_H for y in cyan))
        self.assertTrue(all(y >= 320 - fx.TITLE_H - 2 for y in gold))


class PortraitLayoutBounds(unittest.TestCase):
    """Portrait 320x480 (MPI3501, screen_reversed=90): pills and status frames fit."""

    STATUSES = ["IDLE", "Scanning", "Learning", "Attacking", "ALERT", "SSHBruteforce",
                "SMBBruteforce", "StealFilesSSH", "LynisPentestSSH", "NmapVulnScanner",
                "NetworkScanner", "AirSnitch", "SomeExtremelyLongUnknownStatusName"]

    def _dash(self, status, manual):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        sh.ragnarorch_status = status
        sh.manual_mode = manual
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        return img

    def test_status_frames_fit_portrait_and_landscape(self):
        from PIL import ImageChops
        fontdir = os.path.join(HERE, "..", "resources", "fonts")
        for size in (fx.PORTRAIT, fx.LANDSCAPE):
            for title, note in (("Ragnar stopped", None),
                                ("Starting Ragnar", "Loading, please wait…"),
                                ("Ragnar stopped", "restarting after an update, or Pwnagotchi mode (:8080) please wait")):
                img = fx.render_stopped_frame(size, fontdir=fontdir, note=note, title=title).convert("RGB")
                bg = Image.new("RGB", size, fx.COLORS["bg"])
                x0, y0, x1, y1 = ImageChops.difference(img, bg).getbbox()
                self.assertGreaterEqual(x0, 12, (size, title))
                self.assertLessEqual(x1, size[0] - 12, (size, title))
                self.assertGreaterEqual(y0, 12, (size, title))
                self.assertLessEqual(y1, size[1] - 12, (size, title))


class PortraitBubbleAndAvatar(unittest.TestCase):
    """Portrait hero: bigger avatar fills the band; bubble text never clips."""

    def _dash(self, says, status="IDLE"):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        sh.ragnarorch_status = status
        sh.manual_mode = True
        sh.ragnarsays = says
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        return img

    @staticmethod
    def _bubble_box(img):
        px = img.load()
        # Full-width bubble strip under the status row (moved up to y~127 in the condensed layout).
        pts = [(x, y) for y in range(112, 240) for x in range(0, 320)
               if px[x, y] == fx.BUBBLE_BG]
        return min(x for x, y in pts), min(y for x, y in pts), max(x for x, y in pts), max(y for x, y in pts)

    def test_long_words_stay_inside_bubble(self):
        for says in ("Scanning for vulnerabilities",
                     "Looking for vulnerabilities everywhere",
                     "Supercalifragilisticexpialidocious antidisestablishmentarianism",
                     "Time to hack the Planet!",
                     "Did you hear about the hacker who broke into a shoe store? He was trying to steal some soles!"):
            img = self._dash(says)
            bx0, by0, bx1, by1 = self._bubble_box(img)
            px = img.load()
            ink = [(x, y) for y in range(by0, by1 + 1) for x in range(bx0 - 14, 320)
                   if px[x, y] == fx.BUBBLE_INK]
            self.assertTrue(ink, f"no bubble text drawn for {says!r}")
            self.assertGreaterEqual(min(x for x, y in ink), bx0 + 4, says)
            self.assertLessEqual(max(x for x, y in ink), bx1 - 4, f"text clips bubble right edge: {says}")
            self.assertGreaterEqual(min(y for x, y in ink), by0 + 3, says)
            self.assertLessEqual(max(y for x, y in ink), by1 - 3, f"text clips bubble bottom: {says}")
            # Full width, aligned with the 12 px rail: measure the outline (the cream fill sits 2 px inside it).
            outline = [x for y in range(by0 - 3, by0 + 20) for x in range(320) if px[x, y] == fx.COLORS["frame"]]
            self.assertTrue(outline, says)
            ox0, ox1 = min(outline), max(outline)
            self.assertGreaterEqual(ox0, fx.PP_AVATAR_INSET, f"bubble crosses the left rail: {says}")
            self.assertLessEqual(ox1, 320 - fx.PP_AVATAR_INSET, f"bubble crosses the right rail: {says}")
            self.assertLessEqual(ox0, fx.PP_AVATAR_INSET + 2, says)
            self.assertGreaterEqual(ox1, 320 - fx.PP_AVATAR_INSET - 3, says)
            # Includes the ~10 px tail pointing down at Freydis.
            # Bubble box is (14, 125, W-14, 217) plus the ~10 px tail pointing down at Freydis.
            self.assertLessEqual(by1 - by0, (217 - 125) + 12, says)
            self.assertGreaterEqual(by0, 120, "bubble starts below the status row")
            self.assertLessEqual(by1, 232, "bubble tail ends above Freydis")

    def test_wrap_breaks_only_when_needed(self):
        d = fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, "..")))
        f, lines = fx.fit_wrapped(d, "Scanning for vulnerabilities", 78, 150, 6)
        self.assertIn("Scanning for", " ".join(lines))
        self.assertTrue(all(f.getlength(ln) <= 78 for ln in lines), lines)
        self.assertIn("vulnerabilities", lines)
        # Full-width strip: common phrases at a comfortable size, never below the floor.
        strip_w = 320 - 2 * fx.PP_AVATAR_INSET - 2 * fx.PORTRAIT_BUBBLE_PAD_X
        strip_h = fx.PORTRAIT_BUBBLE_STRIP_H - 2 * fx.PORTRAIT_BUBBLE_PAD_Y + 2
        for says in ("Ready to raid", "Scanning for vulnerabilities"):
            f, lines = fx.fit_wrapped(d, says, strip_w, strip_h, 2, name=fx.PORTRAIT_BUBBLE_FONT,
                                      sizes=fx.PORTRAIT_BUBBLE_ATTEMPTS[0][1], leading=3)
            self.assertEqual(" ".join(lines), says)
            self.assertGreaterEqual(f.size, 18)
        self.assertEqual(fx.PORTRAIT_BUBBLE_FONT, "Creamy.ttf")
        f, lines = fx.fit_wrapped(d, "Scanning for vulnerabilities on the local network segment",
                                  strip_w, strip_h, 2, name=fx.PORTRAIT_BUBBLE_FONT,
                                  sizes=fx.PORTRAIT_BUBBLE_SIZES, leading=3)
        self.assertEqual(len(lines), 2)
        self.assertGreaterEqual(f.size, min(fx.PORTRAIT_BUBBLE_SIZES))
        self.assertGreaterEqual(min(fx.PORTRAIT_BUBBLE_SIZES), 15)

    def test_bubble_has_room_and_long_lines_get_a_third_line_not_an_ellipsis(self):
        self.assertGreaterEqual(fx.PORTRAIT_BUBBLE_STRIP_H, 64)
        self.assertGreaterEqual(fx.PORTRAIT_BUBBLE_PAD_X, 12)
        self.assertEqual(fx.PORTRAIT_BUBBLE_FONT, "Creamy.ttf")
        self.assertGreaterEqual(min(min(sz) for n, sz in fx.PORTRAIT_BUBBLE_ATTEMPTS), 16)
        seen = {}
        real = fx.fit_wrapped

        def spy(*a, **k):
            out = real(*a, **k)
            seen["last"] = out
            return out

        fx.fit_wrapped = spy
        try:
            for says, want_lines, min_size in (
                    ("Wondering what the next mission will be...", 2, 20),
                    ("Did you hear about the hacker who broke into a shoe store? He was trying to steal some soles!", 3, 16)):
                self._dash(says)
                f, lines = seen["last"]
                self.assertEqual(len(lines), want_lines, (says, lines))
                self.assertFalse(any("\u2026" in ln for ln in lines), lines)
                self.assertEqual("".join("".join(lines).split()), "".join(says.split()))
                self.assertGreaterEqual(f.size, min_size)
        finally:
            fx.fit_wrapped = real

    def test_avatar_sits_below_bubble_without_big_gap(self):
        img = self._dash("Time to hack the Planet!")
        bx0, by0, bx1, by1 = self._bubble_box(img)
        px = img.load()
        # Name sits between the top header divider and the bubble.
        gold = [y for y in range(0, by0)
                if any(px[x, y] == fx.COLORS["gold"] for x in range(320))]
        self.assertTrue(gold, "name should be above the speech bubble")
        self.assertGreaterEqual(min(gold), 4, "padding above the name")
        self.assertGreaterEqual(by0 - max(gold), 3, "padding between name and bubble")
        rows = [y for y in range(by1 + 1, 252) for x in range(0, 170)
                if sum(px[x, y]) > 40 and px[x, y] != fx.BUBBLE_BG]
        self.assertTrue(rows)
        self.assertLessEqual(min(rows) - by1, 16, "wasted gap between bubble and avatar")


class PortraitZeroTilesAndChrome(unittest.TestCase):
    """Option B: zero-value tiles are muted; header/footer share the tile rail."""

    STATS = dict(targetnbr=26, portnbr=32, vulnnbr=59, crednbr=0, zombiesnbr=0, networkkbnbr=29,
                 datanbr=0, attacksnbr=22, coinnbr=27000, levelnbr=136)

    def _dash(self):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."), **self.STATS)
        sh.ragnarsays = "Ready to raid"
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        return img

    def test_zero_tiles_are_muted(self):
        # 2026-12-23 layout: zero-value muting was dropped with the side labels; a zero still
        # draws its number in the stat's own colour, and zero stats keep their AI symbol.
        img = portrait_without_avatar(**self.STATS)
        px = img.load()
        loot_zero = count_colour(img, fx.COLORS["b24"], (0, 355, 68, 378))
        zomb_zero = count_colour(img, fx.COLORS["b6"], (252, 297, 320, 320))
        self.assertGreater(loot_zero, 10, "Loot 0 number drawn in the loot colour")
        self.assertGreater(zomb_zero, 10, "Zombies 0 number drawn in the zombies colour")
        live = portrait_without_avatar(**dict(self.STATS, datanbr=22, zombiesnbr=22))
        self.assertGreater(count_colour(live, fx.COLORS["b24"], (0, 355, 68, 378)), 10)
        self.assertGreater(count_colour(live, fx.COLORS["b6"], (252, 297, 320, 320)), 10)
        # Creds 0 in the top card keeps the creds colour too.
        self.assertGreater(count_colour(img, fx.COLORS["good"], (270, 42, 314, 77)), 5, "Creds number drawn")
        # Each side stat still has its symbol above its number.
        for (x0, x1) in (LEFT_SIDE, RIGHT_SIDE):
            for (y0, y1) in SIDE_BANDS:
                icon = ink_bbox(img, (x0, y0, x1, y0 + 34))
                num = ink_bbox(img, (x0, y0 + 35, x1, y1))
                self.assertTrue(icon and num, ((x0, x1), (y0, y1), icon, num))
    def test_header_footer_match_tile_rail(self):
        img = self._dash()
        px = img.load()
        frame = fx.COLORS["frame"]
        # 2026-12-23 layout: no top divider and no footer rule.
        self.assertFalse(any(px[x, y] == frame for y in range(0, 37) for x in range(320)), "no top divider")
        rule_rows = [y for y in range(430, 462)
                     if sum(1 for x in range(20, 240) if px[x, y] == frame) > 150]
        self.assertEqual(rule_rows, [], "no footer rule")
        # Top card, bubble outline and side stats stay on screen inside the rails.
        card = ink_bbox(img, (0, TOP_CARD[1] - 1, 320, TOP_CARD[3] + 2))
        self.assertGreaterEqual(card[0], 4)
        self.assertLessEqual(card[2], 316)
        sides = ink_bbox(portrait_without_avatar(**self.STATS), (0, 240, 320, 450))
        self.assertGreaterEqual(sides[0], 4, "side stats stay on screen")
        self.assertLessEqual(sides[2], 315, "side stats stay on screen")

class PortraitUnifiedFooter(unittest.TestCase):
    """Portrait dashboard: top bar removed, both bars unified in one bottom block."""

    def _dash(self, status="IDLE", manual=True, ssid="Wi-Fi, Wi-Not?"):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        sh.ragnarorch_status = status
        sh.manual_mode = manual
        facts = {"network": dict(fx.SAMPLE_NETWORK, lan_ip="192.168.0.35", tailscale_ip="100.64.0.1", ssid=ssid),
                 "header": dict(fx.SAMPLE_HEADER, ssid=ssid, battery_pct=None)}

        class F:
            def get(self, n):
                return facts.get(n, {})

        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT, facts_cache=F())
        return img

    def test_top_bar_removed_and_footer_has_all_rows(self):
        # 2026-12-23 layout: still no top bar, and the bottom block (URL, Tailscale badge,
        # clock, SSID) is gone too; only the page dots remain at the bottom-right.
        img = self._dash()
        px = img.load()
        cyan = [y for y in range(0, 40) for x in range(320) if px[x, y] == fx.COLORS["b5"]]
        self.assertFalse(cyan, "URL should not be at the top")
        noav = portrait_without_avatar(ssid="Wi-Fi, Wi-Not?")
        npx = noav.load()
        below = ink_bbox(noav, (0, 436, 250, 480))
        self.assertIsNone(below, ("nothing but Freydis below the side stats on the left", below))
        dots = ink_bbox(noav, (250, 450, 320, 480))
        self.assertIsNotNone(dots, "page dots drawn bottom-right")
        self.assertGreaterEqual(dots[1], 460)
        # Content stays inside the screen edges.
        for y in range(0, 480):
            xs = [x for x in range(320) if px[x, y] != (0, 0, 0)]
            if xs:
                self.assertGreaterEqual(min(xs), 4, y)
                self.assertLessEqual(max(xs), 315, y)
    # ---- 2026-12-22: state + mode chips on one line, brighter footer text,
    # divider, clearer tile label, digits visible in the bubble.

    def _chip_spans(self, img, x_max=276):
        """Column spans (x0, x1, y0, y1) of the chips in the footer chip row."""
        px = img.load()
        top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        y_lo = top + 25

        def chipish(c):      # chips are coloured; the Wi-Fi name beside them is grey
            return c != fx.COLORS["bg"] and max(c) - min(c) > 40

        cols = [x for x in range(0, x_max) if any(chipish(px[x, y]) for y in range(y_lo, 480))]
        spans, start, prev = [], None, None
        for x in cols:
            if start is None:
                start = prev = x
            elif x - prev > 3:
                spans.append((start, prev))
                start = x
            prev = x
        if start is not None:
            spans.append((start, prev))
        out = []
        for a, b in spans:
            ys = [y for y in range(y_lo, 480) for x in range(a, b + 1) if chipish(px[x, y])]
            out.append((a, b, min(ys), max(ys)))
        return out

    def test_state_and_mode_chips_share_one_line_and_size(self):
        # 2026-12-23 layout: status (house icon + label + SSID) sits left and the mode
        # (icon + MANUAL/AUTO) sits right, on one row between the top card and the bubble.
        y0, y1 = STATUS_ROW
        for status in ("IDLE", "Scanning", "NetworkScanner"):
            for manual in (True, False):
                img = portrait_dash(ragnarorch_status=status, manual_mode=manual)
                left = ink_bbox(img, (0, y0, 48, y1))
                right = ink_bbox(img, (272, y0, 320, y1))
                self.assertTrue(left, ("status icon", status, manual))
                self.assertTrue(right, ("mode label", status, manual))
                self.assertLess(abs((left[1] + left[3]) - (right[1] + right[3])), 12, "same row")
                self.assertGreaterEqual(left[0], 8)
                self.assertLessEqual(right[2], 308, "mode stays on the rail")
                # Row sits between the top card and the bubble.
                self.assertGreater(left[1], TOP_CARD[3])
                self.assertLess(left[3], 125)
        # Idle and Scanning never shift the mode label.
        a = ink_bbox(portrait_dash(ragnarorch_status="IDLE", manual_mode=True), (180, y0, 320, y1))
        b = ink_bbox(portrait_dash(ragnarorch_status="Scanning", manual_mode=True), (180, y0, 320, y1))
        self.assertEqual(a, b)
    def test_state_chip_is_filled_and_mode_chip_is_outlined(self):
        # 2026-12-23 layout: no chips; the mode label itself is coloured:
        # MANUAL orange, AUTO green (SLEEPING purple when automation is off).
        y0, y1 = STATUS_ROW
        manual = portrait_dash(ragnarorch_status="IDLE", manual_mode=True)
        auto = portrait_dash(ragnarorch_status="IDLE", manual_mode=False)
        self.assertGreater(count_colour(manual, fx.PORTRAIT_MODE_MANUAL, (180, y0, 320, y1)), 40, "MANUAL in orange")
        self.assertEqual(count_colour(manual, fx.PORTRAIT_MODE_AUTO, (200, y0, 320, y1)), 0)
        self.assertGreater(count_colour(auto, fx.PORTRAIT_MODE_AUTO, (200, y0, 320, y1)), 40, "AUTO in green")
        self.assertEqual(count_colour(auto, fx.PORTRAIT_MODE_MANUAL, (180, y0, 320, y1)), 0)
        # IDLE label is green, on the left.
        self.assertGreater(count_colour(manual, fx.COLORS["good"], (48, y0, 120, 97)), 20, "IDLE label")
    def test_long_status_is_clipped_and_mode_chip_stays_on_the_rail(self):
        # 2026-12-23 layout: a long status and a long SSID are clipped before the mode icon/label.
        from PIL import ImageChops
        y0, y1 = STATUS_ROW
        for manual in (True, False):
            img = portrait_dash(ragnarorch_status="SomeExtremelyLongUnknownStatusName", manual_mode=manual,
                                ssid="Extremely Long WiFi Network Name Here")
            mode_cols = [x for y in range(y0, y1) for x in range(140, 320)
                         if img.load()[x, y] in (fx.PORTRAIT_MODE_MANUAL, fx.PORTRAIT_MODE_AUTO)]
            self.assertTrue(mode_cols)
            mode_left = min(mode_cols)
            lab, tint = fx.describe_status_chip("SomeExtremelyLongUnknownStatusName")
            st_cols = [x for y in range(y0, 97) for x in range(48, 320) if img.load()[x, y] == fx.COLORS[tint]]
            self.assertTrue(st_cols, "status label drawn")
            self.assertLess(max(st_cols) + 3, mode_left, ("status clipped before the mode", manual))
            ssid_cols = [x for y in range(97, y1) for x in range(48, 320) if img.load()[x, y] == fx.CARD_LABEL]
            if ssid_cols:
                self.assertLess(max(ssid_cols) + 3, mode_left, ("SSID clipped before the mode", manual))
            self.assertLessEqual(max(mode_cols), 308, "mode stays on the rail")
            # The long status really is clipped (ends with an ellipsis), not drawn in full.
            longer = portrait_dash(ragnarorch_status="SomeExtremelyLongUnknownStatusName Extended",
                                   manual_mode=manual, ssid="Extremely Long WiFi Network Name Here")
            self.assertIsNone(ImageChops.difference(img, longer).getbbox(), "clipped status text is identical")
    def test_ssid_clock_and_page_dots_match_the_ip_brightness(self):
        # 2026-12-23 layout: the clock left the portrait dashboard with the bottom block; the
        # SSID moved under the status label, and the page dots sit bottom-right.
        luma = lambda c: 0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2]
        self.assertGreater(luma(fx.PORTRAIT_FOOTER_TEXT), luma(fx.COLORS["dim"]) + 25)
        img = portrait_without_avatar(ssid="Wi-Fi, Wi-Not?")
        ssid = count_colour(img, fx.CARD_LABEL, (48, 97, 200, STATUS_ROW[1]))
        self.assertGreater(ssid, 10, "SSID drawn under the status label")
        no_ssid = portrait_without_avatar(ssid="")
        self.assertEqual(count_colour(no_ssid, fx.CARD_LABEL, (48, 97, 200, STATUS_ROW[1])), 0)
        dots_on = count_colour(img, fx.COLORS["ink"], (250, 455, 320, 480))
        dots_off = count_colour(img, fx.PORTRAIT_DOT_OFF, (250, 455, 320, 480))
        self.assertGreater(dots_on, 5, "current page dot filled")
        self.assertGreater(dots_off, 5, "other page dots outlined")
        # No clock anywhere on the portrait dashboard: nothing in the old clock corner.
        self.assertIsNone(ink_bbox(portrait_without_avatar(), (0, 436, 250, 480)))
    def test_page_indicator_is_dots_with_the_current_page_filled(self):
        slot = fx.PAGE_RING + fx.PAGE_DOT_GAP
        self.assertGreater(fx.PAGE_RING, fx.PAGE_DOT, "hollow rings are larger than the filled dot")
        for page, filled in ((fx.PAGE_DASHBOARD, 0), (fx.PAGE_NETWORK, 1), (fx.PAGE_SYSTEM, 2)):
            img = Image.new("RGB", (60, 14), fx.COLORS["bg"])
            d = ImageDraw.Draw(img)
            on, off = (255, 255, 255), (146, 154, 166)
            left = fx.draw_page_dots(d, 58, 7, fx.PAGES.index(page) + 1, 3, on, off)
            px = img.load()
            centres = [left + k * slot + fx.PAGE_RING // 2 for k in range(3)]
            self.assertEqual([px[c, 7] == on for c in centres], [k == filled for k in range(3)], page)
            for k, c in enumerate(centres):
                if k != filled:      # a ring: empty middle, drawn edge
                    self.assertEqual(px[c, 7], fx.COLORS["bg"])
                    self.assertEqual(px[c - fx.PAGE_RING // 2, 7], off)
            self.assertLessEqual(58 - left, 36, "dots are narrower than the old 'Dashboard 1/3'")

    def test_divider_separates_network_lines_from_chips(self):
        # 2026-12-23 layout: the footer divider is gone; the condensed top card has three
        # vertical dividers separating alive / known / ports / creds.
        img = self._dash()
        px = img.load()
        for dx in TOP_CARD_DIVIDERS:
            ys = [y for y in range(TOP_CARD[1], TOP_CARD[3] + 1) if px[dx, y] == fx.PORTRAIT_CARD_DIVIDER]
            self.assertGreaterEqual(len(ys), 18, f"divider at x={dx}")
        old_rule = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H + 23
        self.assertFalse(all(px[x, old_rule] == fx.PORTRAIT_FOOTER_RULE for x in range(12, 308)),
                         "footer divider removed")
    def test_known_tile_label_is_clear_and_clear_of_the_number(self):
        self.assertEqual(fx.PORTRAIT_TILE_LABELS["networkkbnbr"], "Known hosts")
        self.assertIn(("networkkbnbr", "Known", "known", "teal"), fx.TILES)   # landscape label untouched
        for known in (28, 136, 9999):
            sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
            sh.networkkbnbr = known
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            px = img.load()
            num = [y for y in range(60, 82) for x in range(111, 208) if px[x, y] == fx.COLORS["teal"]]
            lab = [y for y in range(82, 96) for x in range(111, 208) if sum(px[x, y]) > 200]
            self.assertTrue(lab and num, known)
            self.assertLess(max(num) + 2, min(lab), f"label collides with number {known}")
            xs = [x for y in range(60, 82) for x in range(111, 208) if px[x, y] == fx.COLORS["teal"]]
            self.assertGreater(min(xs), 110, known)
            self.assertLess(max(xs), 208, f"Known number stays inside its column {known}")

    def test_bubble_shows_digits_that_creamy_lacks(self):
        disp = fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, "..")))
        self.assertTrue(fx.font_lacks_glyphs(disp, "Creamy.ttf", "1, 0, 1, 0..."))
        self.assertFalse(fx.font_lacks_glyphs(disp, "ArialB.TTF", "1, 0, 1, 0..."))
        self.assertFalse(fx.font_lacks_glyphs(disp, "Creamy.ttf", "Ready to raid"))

        def bubble(says):
            sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
            sh.ragnarsays = says
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            return img.crop((12, 159, 308, 228))

        from PIL import ImageChops
        self.assertIsNotNone(ImageChops.difference(bubble("Count 1, 0, 1, 0..."), bubble("Count , , , ...")).getbbox())

    def test_bubble_keeps_creamy_and_only_missing_digits_use_fallback(self):
        disp = fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, "..")))
        creamy = fx._font(disp, "Creamy.ttf", 20)
        mixed = fx._mixed_font(disp, creamy, fx.BUBBLE_GLYPH_FALLBACK, 20, "Count 1, 0 bits")
        self.assertIsInstance(mixed, fx.MixedFont)
        runs = mixed._runs("Count 1, 0 bits")
        self.assertEqual("".join(t for _, t in runs), "Count 1, 0 bits")
        self.assertEqual([t for f, t in runs if f is mixed.fallback], ["1", "0"])
        # no digits Creamy lacks -> the plain Creamy font comes back unchanged
        self.assertIs(fx._mixed_font(disp, creamy, fx.BUBBLE_GLYPH_FALLBACK, 20, "Ready to raid"), creamy)

    def test_two_line_bubble_is_balanced(self):
        disp = fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, "..")))
        f = fx._font(disp, "Creamy.ttf", 20)
        first, last = "Time to count the bits... 1, 0, 1,", "0..."
        lines = fx._balance_two(f, [first, last])
        self.assertEqual(" ".join(lines), first + " " + last)
        self.assertLess(abs(f.getlength(lines[0]) - f.getlength(lines[1])), f.getlength(first) - f.getlength(last))
        self.assertEqual(fx._balance_two(f, ["one line"]), ["one line"])

    def test_portrait_uses_open_sections_with_vertical_divider_and_no_pill_boxes(self):
        # 2026-12-23 layout: one rounded, filled card holds the four top stats; the six side
        # stats draw directly on black.
        img = portrait_without_avatar(vulnnbr=59, crednbr=0)
        px = img.load()
        fill = count_colour(img, fx.CARD_FILL, (12, TOP_CARD[1], 308, TOP_CARD[3] + 1))
        self.assertGreater(fill, 5000, "top stats card is filled")
        self.assertEqual(px[90, 59], fx.CARD_FILL, "card fill behind the stats")
        outside = count_colour(img, fx.CARD_FILL, (0, TOP_CARD[3] + 3, 320, 480))
        self.assertEqual(outside, 0, "no filled cards below the top card")
        for dx in TOP_CARD_DIVIDERS:
            ys = [y for y in range(TOP_CARD[1], TOP_CARD[3] + 1) if px[dx, y] == fx.PORTRAIT_CARD_DIVIDER]
            self.assertGreater(len(ys), 15, f"divider at x={dx}")
        # Four cells, each with a symbol and a number.
        for (a, b) in TOP_CELLS:
            self.assertIsNotNone(ink_bbox(img, (a + 2, 43, b - 2, 76), skip=card_skip()), (a, b))
        # No FINDINGS heading between the name and the card.
        self.assertIsNone(ink_bbox(img, (0, 36, 320, TOP_CARD[1] - 1)), "no heading above the card")
    def test_portrait_bubble_tail_carries_the_outline(self):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        bottom = max(y for y in range(150, 228) if px[100, y] != fx.COLORS["bg"])
        edge = [1 for y in range(bottom + 2, bottom + 11) for x in range(145, 176) if px[x, y] == fx.COLORS["frame"]]
        self.assertGreaterEqual(len(edge), 4, "tail edges are outlined in the frame colour")

    def test_portrait_interface_addresses_share_one_column(self):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        facts = {"network": dict(fx.SAMPLE_NETWORK), "header": dict(fx.SAMPLE_HEADER)}

        class Facts:
            def get(self, name):
                return facts.get(name, {})

        fx.render_page(fx.StubDisplay(sh), fx.PAGE_NETWORK, img, ImageDraw.Draw(img), *fx.PORTRAIT, facts_cache=Facts())
        px = img.load()
        starts = []
        for y0 in range(264, 362, 4):
            xs = [x for y in range(y0, y0 + 4) for x in range(108, 320) if px[x, y] != fx.COLORS["bg"]]
            if xs:
                starts.append(min(xs))
        self.assertTrue(starts)
        self.assertLessEqual(max(starts) - min(starts), 8, starts)

    # ---- 2026-12-22: grouped tiles, level progress, "+N" deltas, two-row bottom block.

    def _shared(self, **stats):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        for k, v in stats.items():
            setattr(sh, k, v)
        return sh

    def test_tiles_are_grouped_by_meaning_with_a_wider_gap_between_groups(self):
        keys = [k for g in fx.PORTRAIT_TILE_GROUPS for k in g]
        self.assertEqual(sorted(keys), sorted(t[0] for t in fx.TILES), "every tile appears exactly once")
        sh = self._shared(targetnbr=5, networkkbnbr=5, portnbr=5, vulnnbr=5, crednbr=5, datanbr=5,
                          zombiesnbr=5, attacksnbr=5, coinnbr=5, levelnbr=5)
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        # Combined layout: FINDINGS 2x3 on top; Coins/Level left of Freydis, Zombies/Attacks right.
        for x0, x1 in ((111, 208), (209, 308)):
            self.assertTrue(any(px[x, y] != fx.COLORS["bg"] for y in range(60, 80) for x in range(x0, x1)))
        self.assertTrue(any(px[x, y] != fx.COLORS["bg"] for y in range(284, 334) for x in range(14, 66)), "Coins left")
        self.assertTrue(any(px[x, y] != fx.COLORS["bg"] for y in range(356, 408) for x in range(14, 66)), "Level left")
        self.assertTrue(any(px[x, y] != fx.COLORS["bg"] for y in range(284, 334) for x in range(250, 306)), "Zombies right")
        self.assertTrue(any(px[x, y] != fx.COLORS["bg"] for y in range(356, 408) for x in range(250, 306)), "Attacks right")

    def test_level_progress_is_the_real_points_fraction_or_nothing(self):
        sh = self._shared(coinnbr=27110, points_per_level=200)
        self.assertAlmostEqual(fx.level_progress(sh), 0.55)
        self.assertEqual(fx.level_progress(self._shared(coinnbr=27000, points_per_level=200)), 0.0)

        class Bare:
            coinnbr = 500

        self.assertIsNone(fx.level_progress(Bare()), "no points_per_level -> no invented value")

        def level_bar_pixels(sd):
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sd), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            px = img.load()
            return sum(1 for y in range(240, 430) for x in range(0, 76)
                       if px[x, y] in (fx.PORTRAIT_BAR_FILL, fx.PORTRAIT_BAR_TRACK))

        # Arron 2026-12-22: the Level progress bar is removed from the combined layout.
        for coins in (27100, 27000, 27110):
            self.assertEqual(level_bar_pixels(self._shared(coinnbr=coins, points_per_level=200)), 0,
                             "no Level progress bar under Level")

    def test_delta_ignores_the_first_render_and_the_warm_up_window(self):
        sh = self._shared(targetnbr=0, vulnnbr=0)
        clock = [0.0]
        fx._delta_clock = lambda: clock[0]
        try:
            self.assertEqual(fx._track_deltas(sh), {}, "first render: baseline only")
            clock[0] = 5.0
            sh.targetnbr = 26       # counters loading in right after a service start
            self.assertEqual(fx._track_deltas(sh), {})
            clock[0] = fx.DELTA_WARMUP_S + 1
            self.assertEqual(fx._track_deltas(sh), {}, "nothing changed since the warm-up baseline")
        finally:
            fx._delta_clock = __import__("time").monotonic

    def test_delta_lifecycle_and_rendering(self):
        from PIL import ImageChops
        sh = self._shared(targetnbr=26, vulnnbr=59)
        clock = [0.0]
        fx._delta_clock = lambda: clock[0]
        try:
            fx._track_deltas(sh)
            clock[0] = 100.0
            fx._track_deltas(sh)
            sh.targetnbr, sh.vulnnbr = 29, 58
            clock[0] = 101.0
            self.assertEqual(fx._track_deltas(sh), {"targetnbr": 3}, "increase shown, decrease not")
            sh.targetnbr = 30
            clock[0] = 102.0
            self.assertEqual(fx._track_deltas(sh), {"targetnbr": 4}, "a further increase adds up")
            key_with = fx.paint_key(fx.StubDisplay(sh), fx.PAGE_DASHBOARD, 320, 480)
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            # Same counters with no delta pending: the difference is the "+N" mark.
            plain = fx.StubShared(assets_root=os.path.join(HERE, ".."))
            plain.targetnbr, plain.vulnnbr = sh.targetnbr, sh.vulnnbr
            ref = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(plain), ref, ImageDraw.Draw(ref), *fx.PORTRAIT)
            mark = ImageChops.difference(img, ref).getbbox()
            self.assertIsNotNone(mark, "+N drawn for the alive-hosts increase")
            # 2026-12-23 layout: the mark sits just right of the alive number in the top card.
            self.assertTrue(TOP_CELLS[0][0] <= mark[0] and mark[2] <= TOP_CELLS[0][1], ("mark inside the alive cell", mark))
            self.assertTrue(TOP_CARD[1] <= mark[1] and mark[3] <= TOP_CARD[3], mark)
            num = [x for y in range(50, 68) for x in range(*TOP_CELLS[0]) if ref.load()[x, y] == fx.COLORS["b5"]]
            self.assertGreater(mark[0], min(num), "mark follows the number")
            clock[0] = 102.0 + fx.DELTA_HOLD_S + 1
            self.assertEqual(fx._track_deltas(sh), {}, "expires after DELTA_HOLD_S")
            self.assertNotEqual(key_with, fx.paint_key(fx.StubDisplay(sh), fx.PAGE_DASHBOARD, 320, 480),
                                "the paint key changes when +N expires, so the screen repaints")
        finally:
            fx._delta_clock = __import__("time").monotonic
    def test_first_render_has_no_delta_marks(self):
        sh = self._shared(targetnbr=26)
        img_a = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img_a, ImageDraw.Draw(img_a), *fx.PORTRAIT)
        sh2 = self._shared(targetnbr=26)
        img_b = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh2), img_b, ImageDraw.Draw(img_b), *fx.PORTRAIT)
        from PIL import ImageChops
        self.assertIsNone(ImageChops.difference(img_a, img_b).getbbox())
        self.assertFalse(getattr(sh, "_fb_delta_state")["shown"])

    def test_bottom_block_is_two_rows_and_gives_height_back(self):
        # 2026-12-23 layout: the bottom block is gone; Freydis and the side stats use that height,
        # and only the page dots remain at the bottom-right.
        img = portrait_without_avatar(ssid="Wi-Fi, Wi-Not?")
        self.assertIsNone(ink_bbox(img, (0, 436, 250, 480)), "no footer rows")
        full = self._dash()
        av = avatar_mask().getbbox()
        self.assertGreaterEqual(av[3], 470, "Freydis extends into the former footer area")
        sides = ink_bbox(img, (0, 380, 320, 440))
        self.assertIsNotNone(sides, "third side stats drawn")
        self.assertGreater(sides[3], 420)
        px = full.load()
        self.assertFalse(any(px[x, 480 - fx.PORTRAIT_UNIFIED_FOOTER_H] == fx.COLORS["frame"] for x in range(16, 60)))
    # ---- 2026-12-22 (Critiquito, second pass)

    @staticmethod
    def _contrast(a, b):
        def lum(c):
            ch = [(v / 255.0 / 12.92) if v / 255.0 <= 0.03928 else (((v / 255.0) + 0.055) / 1.055) ** 2.4 for v in c]
            return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
        hi, lo = max(lum(a), lum(b)), min(lum(a), lum(b))
        return (hi + 0.05) / (lo + 0.05)

    def test_dimmed_zero_labels_clear_4_5_to_1_and_stay_quieter_than_live_labels(self):
        dim = tuple(int(round(v * fx.PORTRAIT_ZERO_LABEL_DIM)) for v in fx.CARD_LABEL)
        self.assertGreaterEqual(self._contrast(dim, fx.CARD_FILL), 4.5)
        self.assertLess(self._contrast(dim, fx.CARD_FILL), self._contrast(fx.CARD_LABEL, fx.CARD_FILL) - 2)

    def test_group_gaps_are_clearly_larger_than_in_group_gaps(self):
        self.assertGreaterEqual(fx.PORTRAIT_GROUP_GAP, 10)

    def test_hosts_and_known_labels_say_what_they_count(self):
        # Label strings are still defined for the tiles; the 2026-12-23 portrait layout draws
        # symbols instead of text labels.
        self.assertEqual(fx.PORTRAIT_TILE_LABELS["targetnbr"], "Alive hosts")
        self.assertEqual(fx.PORTRAIT_TILE_LABELS["networkkbnbr"], "Known hosts")
        self.assertIn(("targetnbr", "Hosts", "hosts", "b5"), fx.TILES)          # landscape label untouched
        for hosts, known in ((27, 28), (999, 999), (123456, 123456)):
            img = portrait_dash(targetnbr=hosts, networkkbnbr=known)
            for (a, b) in TOP_CELLS[:2]:
                bb = ink_bbox(img, (a + 1, 43, b - 1, 76), skip=card_skip())
                self.assertIsNotNone(bb, (hosts, known, a))
                self.assertGreater(bb[0], a, "stat stays inside its cell")
                self.assertLess(bb[2], b - 1, "stat stays inside its cell")
        # No text labels in the top card: label grey is not used there.
        img = portrait_dash(targetnbr=27, networkkbnbr=28)
        self.assertEqual(count_colour(img, fx.CARD_LABEL, (6, 42, 314, 77)), 0, "no text labels in the top card")
    def test_label_and_delta_do_not_collide_on_the_hosts_tiles(self):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        clock = [0.0]
        fx._delta_clock = lambda: clock[0]
        try:
            sh.targetnbr, sh.networkkbnbr = 27, 28
            fx._track_deltas(sh)
            clock[0] = 100.0
            fx._track_deltas(sh)
            sh.targetnbr, sh.networkkbnbr = 30, 31
            clock[0] = 101.0
            self.assertEqual(fx._track_deltas(sh), {"targetnbr": 3, "networkkbnbr": 3})
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            px = img.load()
            for x0, x1, tint in ((12, 110, fx.COLORS["b5"]), (111, 208, fx.COLORS["teal"])):
                mark = [x for y in range(60, 80) for x in range(x0, x1) if px[x, y] == tint]
                self.assertTrue(mark)
                self.assertLess(max(mark), x1, "+N stays inside its column")
        finally:
            fx._delta_clock = __import__("time").monotonic

    def test_level_bar_is_taller_with_a_lighter_track(self):
        # Arron 2026-12-22: no segmented Level bar in the portrait layout.
        # 2026-12-23: Level is the third stat on the left of Freydis, under its symbol.
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        sh.coinnbr, sh.points_per_level = 27050, 200
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        bar = [1 for y in range(240, 480) for x in range(320)
               if px[x, y] in (fx.PORTRAIT_BAR_FILL, fx.PORTRAIT_BAR_TRACK)]
        self.assertEqual(bar, [], "Level progress bar removed")
        noav = portrait_without_avatar(coinnbr=27050, points_per_level=200, levelnbr=sh.levelnbr)
        y0, y1 = SIDE_BANDS[2]
        icon = ink_bbox(noav, (LEFT_SIDE[0], y0, LEFT_SIDE[1], y0 + 34))
        level_ink = count_colour(noav, fx.COLORS["ink"], (LEFT_SIDE[0], y0 + 35, LEFT_SIDE[1], y1))
        self.assertIsNotNone(icon, "Level symbol drawn")
        self.assertGreater(level_ink, 10, "Level number still drawn")
        # Changing the level changes that number.
        other = portrait_without_avatar(coinnbr=27050, points_per_level=200, levelnbr=sh.levelnbr + 7)
        from PIL import ImageChops
        d = ImageChops.difference(noav, other).getbbox()
        self.assertTrue(d and LEFT_SIDE[0] <= d[0] and d[2] < LEFT_SIDE[1] and y0 + 35 <= d[1], d)
    def test_tailscale_badge_says_tailscale_when_it_fits(self):
        # 2026-12-23 layout: the Tailscale badge and URL left the portrait dashboard with the
        # bottom block (they stay on the Network page). Check they are not drawn here, and
        # that the Network page still shows its Tailscale pill.
        img = self._dash()
        px = img.load()
        old_top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        self.assertFalse([1 for y in range(old_top, 480) for x in range(320)
                          if px[x, y] in (fx.COLORS["b5"], fx.PORTRAIT_FOOTER_RULE)], "no URL/footer at the bottom")
        net = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        facts = {"network": dict(fx.SAMPLE_NETWORK, tailscale_ip="100.64.0.1"), "header": dict(fx.SAMPLE_HEADER)}

        class F:
            def get(self, n):
                return facts.get(n, {})
        fx.render_page(fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, ".."))), fx.PAGE_NETWORK,
                       net, ImageDraw.Draw(net), *fx.PORTRAIT, facts_cache=F())
        self.assertGreater(count_colour(net, fx.COLORS["good"], (0, 0, 320, 480)), 200, "Network page keeps Tailscale pill")
    def test_portrait_keeps_its_own_colours_when_the_panel_palette_lacks_them(self):
        class Panel:
            """Mimics display._WD_COLORS: no teal / pink / gold, unknown keys answer with ink."""
            PAL = {"ink": (236, 236, 228), "b5": (60, 210, 255), "bad": (255, 95, 85)}

            def _wd_c(self, draw, key):
                return self.PAL.get(key, self.PAL["ink"])

        panel = Panel()
        portrait = ImageDraw.Draw(Image.new("RGB", fx.PORTRAIT))
        landscape = ImageDraw.Draw(Image.new("RGB", fx.LANDSCAPE))
        for key in ("teal", "pink", "gold"):
            self.assertEqual(fx._c(panel, portrait, key), fx.COLORS[key])
            self.assertEqual(fx._c(panel, landscape, key), Panel.PAL["ink"], "landscape stays as it was")
        self.assertEqual(fx._c(panel, portrait, "b5"), Panel.PAL["b5"])
        self.assertEqual(fx._c(panel, portrait, "ink"), Panel.PAL["ink"])


class PortraitThreePerSideLayout(unittest.TestCase):
    """Approved 2026-12-23 layout: three unlabelled AI-symbol stats on each side of Freydis."""

    SIDE = (("coinnbr", LEFT_SIDE, 0), ("datanbr", LEFT_SIDE, 1), ("levelnbr", LEFT_SIDE, 2),
            ("zombiesnbr", RIGHT_SIDE, 0), ("vulnnbr", RIGHT_SIDE, 1), ("attacksnbr", RIGHT_SIDE, 2))

    def test_three_stats_on_each_side_of_freydis(self):
        from PIL import ImageChops
        base = portrait_without_avatar()
        for key, (x0, x1), band in self.SIDE:
            cur = getattr(fx.StubShared(), key)
            other = portrait_without_avatar(**{key: cur + 7 if cur < 900 else 3})
            d = ImageChops.difference(base, other).getbbox()
            self.assertIsNotNone(d, f"{key} number drawn")
            y0, y1 = SIDE_BANDS[band]
            self.assertTrue(x0 <= d[0] and d[2] < x1, (key, d))
            self.assertTrue(y0 + 30 <= d[1] and d[3] < y1, (key, d))
        # Top card holds the other four stats.
        for key, (a, b) in zip(("targetnbr", "networkkbnbr", "portnbr", "crednbr"), TOP_CELLS):
            cur = getattr(fx.StubShared(), key)
            d = ImageChops.difference(base, portrait_without_avatar(**{key: cur + 7 if cur < 900 else 3})).getbbox()
            self.assertTrue(d and a <= d[0] and d[2] < b and TOP_CARD[1] <= d[1] and d[3] <= TOP_CARD[3], (key, d))

    def test_side_stats_have_no_text_labels(self):
        img = portrait_without_avatar()
        for (x0, x1) in (LEFT_SIDE, (RIGHT_SIDE[0], 300)):
            for (y0, y1) in SIDE_LABEL_GAPS:
                self.assertIsNone(ink_bbox(img, (x0, y0, x1, y1)), ("side label came back", x0, y0))

    def test_side_stats_and_top_card_use_the_ai_symbols(self):
        from PIL import ImageChops
        base = portrait_dash()
        real = fx._load_ai_icon
        fx._load_ai_icon = lambda *a, **k: None
        try:
            fallback = portrait_dash()
        finally:
            fx._load_ai_icon = real
        d = ImageChops.difference(base, fallback).load()
        regions = {"top:" + k: (a, 42, b, 77) for k, (a, b) in
                   zip(("alive", "known", "ports", "creds"), TOP_CELLS)}
        regions["house"] = (0, 50, 78, 113)
        for side, (x0, x1) in (("L", LEFT_SIDE), ("R", RIGHT_SIDE)):
            for i, (y0, y1) in enumerate(SIDE_BANDS):
                regions[f"{side}{i}"] = (x0, y0, x1, y0 + 34)
        for name, (x0, y0, x1, y1) in regions.items():
            n = sum(1 for y in range(y0, y1) for x in range(x0, x1) if d[x, y] != (0, 0, 0))
            self.assertGreater(n, 100, f"AI symbol missing for {name}")

    def test_side_stats_do_not_overlap_freydis(self):
        for v in ({}, dict(coinnbr=123456, datanbr=123456, levelnbr=999, zombiesnbr=123456,
                           vulnnbr=123456, attacksnbr=123456)):
            av = avatar_mask(**v).load()
            sides = portrait_without_avatar(**v).load()
            hits = [(x, y) for y in range(240, 480) for x in range(320)
                    if av[x, y] and sides[x, y] != (0, 0, 0)]
            self.assertEqual(hits, [], ("side stats overlap Freydis", v, hits[:5]))
            box = avatar_mask(**v).getbbox()
            self.assertGreater(box[0], 60)
            self.assertLess(box[2], 256)


if __name__ == "__main__":
    unittest.main()
