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
        rows = self._red_rows(img, 0, 140)
        # The art's flat bottom sits on the band rule above the stat tiles.
        rule = max(rows) + 1
        self.assertEqual(img.getpixel((16, rule)), fx.COLORS["frame"])
        self.assertEqual(img.getpixel((160, rule)), fx.COLORS["frame"])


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
        self.assertTrue(cyan, "status URL cyan missing")
        # Portrait dashboard: the name sits above the speech bubble, below the top header divider.
        # Unified layout: no top bar, the name starts near the top edge.
        self.assertGreaterEqual(min(gold), 4, "name should have top padding")
        self.assertLessEqual(min(gold), 10, "name should start near the top edge")
        self.assertFalse(any(img.getpixel((16, y)) == fx.COLORS["frame"] and img.getpixel((160, y)) == fx.COLORS["frame"]
                             for y in range(0, 40)), "no top header divider")
        self.assertTrue(any(4 <= y < 40 for y in gold), "name should be above the speech bubble")
        self.assertFalse(any(180 < y < 262 for y in gold), "name should no longer sit under Freydis")
        self.assertFalse(any(y > 440 for y in gold), "footer should no longer carry the name")
        # Body also uses cyan (tile accents); require *some* cyan in the top status band.
        # Unified layout: the URL moved into the bottom block.
        self.assertFalse(any(y < fx.STATUS_H_PORTRAIT for y in cyan), "no status URL at the top")
        self.assertTrue(any(y > 480 - fx.PORTRAIT_UNIFIED_FOOTER_H for y in cyan), "status URL in bottom block")
        self.assertFalse(any(y > 480 - 4 for y in cyan), "status URL stays on screen")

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
        # Option B: full-width bubble strip at the top of the hero band.
        pts = [(x, y) for y in range(42, 170) for x in range(0, 320)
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
            self.assertLess(bx1, 320 - fx.PP_AVATAR_INSET + 1, says)
            # Full width, aligned with the stat-tile rail.
            self.assertLessEqual(bx0, fx.PP_AVATAR_INSET + 2, says)
            self.assertGreaterEqual(bx1, 320 - fx.PP_AVATAR_INSET - 3, says)
            # Includes the ~10 px tail pointing down at Freydis.
            self.assertLessEqual(by1 - by0, fx.PORTRAIT_BUBBLE_STRIP_H + 12, says)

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
        img = self._dash()
        px = img.load()
        # Open-section portrait rows: no pill boxes on pure black; check left-column rows via icon/label band.
        bands, start = [], None
        for y in range(235, 428):
            on = any(px[x, y] != fx.COLORS["bg"] for x in range(14, 38))
            if on and start is None:
                start = y
            elif not on and start is not None:
                if y - start >= 8:
                    bands.append((start, y))
                start = None
        self.assertEqual(len(bands), 5, bands)

        def brightest(band, x0, x1):
            return max(sum(px[x, y]) for y in range(band[0], band[1]) for x in range(x0, x1))

        ports, loot = bands[1], bands[2]            # Ports 32 (live), Loot 0 (zero)
        self.assertLess(brightest(loot, 105, 154), brightest(ports, 105, 154) * 0.75)     # the numeral
        self.assertLess(brightest(loot, 36, 100), brightest(ports, 36, 100) * 0.82)       # the label steps back too

    def test_header_footer_match_tile_rail(self):
        img = self._dash()
        px = img.load()
        frame = fx.COLORS["frame"]

        def span(y):
            xs = [x for x in range(320) if px[x, y] == frame]
            return min(xs), max(xs)

        # Unified portrait dashboard: no top divider; one divider above the bottom block.
        footer = span(480 - fx.PORTRAIT_UNIFIED_FOOTER_H)
        header = footer
        # The bubble's outline shares the frame colour, so check the rows above the bubble.
        self.assertFalse(any(px[x, y] == frame for y in range(0, 37) for x in range(320)))
        stat_xs = [x for y in range(235, 325) for x in range(320) if px[x, y] != fx.COLORS["bg"]]
        self.assertGreaterEqual(min(stat_xs), header[0])
        self.assertLessEqual(max(stat_xs), header[1])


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
        img = self._dash()
        px = img.load()
        top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        # URL cyan appears only in the bottom block (plus tile accents lower down are fine).
        cyan = [y for y in range(0, 200) for x in range(320) if px[x, y] == fx.COLORS["b5"]]
        self.assertFalse(cyan, "URL should not be at the top")
        self.assertTrue(any(px[x, y] == fx.COLORS["b5"] for y in range(top, 480) for x in range(0, 160)))
        # TS chip present in the bottom block.
        self.assertTrue(any(px[x, y] == fx.COLORS["good"] for y in range(top, 480) for x in range(0, 40)))
        # Content stays inside the 12 px rail.
        for y in range(top + 1, 480):
            xs = [x for x in range(320) if px[x, y] != fx.COLORS["bg"]]
            if xs:
                self.assertGreaterEqual(min(xs), 12, y)
                self.assertLessEqual(max(xs), 308, y)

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
        for status in ("IDLE", "Scanning", "NetworkScanner"):
            for manual in (True, False):
                spans = self._chip_spans(self._dash(status, manual))
                self.assertEqual(len(spans), 2, (status, manual, spans))
                (a0, a1, ay0, ay1), (b0, b1, by0, by1) = spans
                self.assertEqual((ay0, ay1), (by0, by1), "same height, same line")
                self.assertEqual(a0, fx.PP_AVATAR_INSET)
                self.assertGreater(b0, a1)
                self.assertLessEqual(b1, 320 - fx.PP_AVATAR_INSET)
                self.assertLessEqual(ay1 - ay0 + 1, 17, "chips stay modest")
        # Idle and Scanning draw identical chips and never shift the mode chip.
        idle = self._chip_spans(self._dash("IDLE", True))
        scan = self._chip_spans(self._dash("Scanning", True))
        self.assertEqual(idle, scan)
        self.assertEqual(idle[0][1] - idle[0][0], idle[1][1] - idle[1][0], "same width")

    def test_state_chip_is_filled_and_mode_chip_is_outlined(self):
        for manual in (True, False):
            img = self._dash("IDLE", manual)
            px = img.load()
            (a0, a1, y0, y1), (b0, b1, _, _) = self._chip_spans(img)
            mid = (y0 + y1) // 2
            self.assertEqual(px[a0 + 3, mid], fx.COLORS["good"], "state chip is filled")
            self.assertNotEqual(px[b0 + 1, mid], fx.COLORS["bg"], "mode chip has a border")
            self.assertEqual(px[b0 + 4, mid], fx.COLORS["bg"], "mode chip interior is empty (outline)")

    def test_long_status_is_clipped_and_mode_chip_stays_on_the_rail(self):
        img = self._dash("SomeExtremelyLongUnknownStatusName", True, ssid="Extremely Long WiFi Network Name Here")
        spans = self._chip_spans(img, x_max=320)
        self.assertGreaterEqual(len(spans), 2)
        chips = [s for s in spans if s[1] < 277]
        self.assertEqual(len(chips), 2, spans)
        self.assertLess(chips[0][1] + 4, chips[1][0])
        self.assertLessEqual(chips[1][1], 277)

    def test_ssid_clock_and_page_dots_match_the_ip_brightness(self):
        luma = lambda c: 0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2]
        self.assertLessEqual(abs(luma(fx.PORTRAIT_FOOTER_TEXT) - luma(fx.COLORS["b5"])), 20)
        self.assertGreater(luma(fx.PORTRAIT_FOOTER_TEXT), luma(fx.COLORS["dim"]) + 25)
        img = self._dash()
        px = img.load()
        top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        row_a, row_b = range(top + 2, top + 21), range(top + 26, top + 44)
        ssid = [1 for y in row_b for x in range(140, 282) if px[x, y] == fx.PORTRAIT_FOOTER_TEXT]
        clock = [1 for y in row_a for x in range(256, 308) if px[x, y] == fx.PORTRAIT_FOOTER_TEXT]
        dot = [1 for y in row_a for x in range(200, 250) if px[x, y] == fx.PORTRAIT_FOOTER_TEXT]
        self.assertTrue(ssid, "SSID uses the lifted colour")
        self.assertTrue(clock, "clock uses the lifted colour")
        self.assertTrue(dot, "current page dot is filled in the lifted colour")
        self.assertFalse([1 for y in list(row_a) + list(row_b) for x in range(36, 308) if px[x, y] == fx.COLORS["dim"]])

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
        img = self._dash()
        px = img.load()
        top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        rule_y = top + 23
        self.assertTrue(all(px[x, rule_y] == fx.PORTRAIT_FOOTER_RULE for x in range(12, 308)))
        for a0, a1, y0, y1 in self._chip_spans(img):
            self.assertGreater(y0, rule_y + 2)
        # Nothing but the rule sits on the divider row or the two rows above it.
        self.assertTrue(all(px[x, y] == fx.COLORS["bg"] for y in (rule_y - 1, rule_y + 1) for x in range(0, 320)))

    def test_known_tile_label_is_clear_and_clear_of_the_number(self):
        self.assertEqual(fx.PORTRAIT_TILE_LABELS["networkkbnbr"], "Known hosts")
        self.assertIn(("networkkbnbr", "Known", "known", "teal"), fx.TILES)   # landscape label untouched
        for known in (28, 136, 9999):
            sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
            sh.networkkbnbr = known
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            px = img.load()
            ys = range(239, 270)          # Known hosts: right column, first row
            lab = [x for y in ys for x in range(190, 312) if px[x, y] == fx.CARD_LABEL]
            num = [x for y in ys for x in range(190, 312) if px[x, y] == fx.COLORS["teal"]]
            self.assertTrue(lab and num, known)
            self.assertLess(max(lab) + 3, min(num), f"label collides with number {known}")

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
            return img.crop((12, 30, 308, 90))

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
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        sh.vulnnbr, sh.crednbr = 59, 0
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        # No pill-card fill in the stats area.
        card_fills = sum(1 for y in range(230, 425) for x in range(12, 308) if px[x, y] == fx.CARD_FILL)
        self.assertEqual(card_fills, 0, "open-section stats draw directly on black, no pill cards")
        # Faint vertical divider between the two columns (at x = W // 2 = 160), broken at section titles.
        mid_ys = [y for y in range(230, 428) if px[160, y] == fx.PORTRAIT_COL_DIVIDER]
        self.assertGreater(len(mid_ys), 100, "faint vertical divider spans the stat rows")
        # No horizontal lines beside FINDINGS / ACTIVITY / PROGRESS headings (flanks at x=30..80 are black).
        title_ys = [y for y in range(220, 400) if any(px[x, y] == fx.PORTRAIT_SECTION_TITLE for x in range(130, 190))]
        self.assertTrue(title_ys, "centred section titles present")
        for ty in title_ys:
            flank = [px[x, ty] for x in range(24, 90) if px[x, ty] != fx.COLORS["bg"]]
            self.assertEqual(flank, [], f"no horizontal line beside section heading at y={ty}")

    def test_portrait_bubble_tail_carries_the_outline(self):
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        bottom = max(y for y in range(20, 120) if px[100, y] != fx.COLORS["bg"])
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
        self.assertEqual([t for t, _ in fx.PORTRAIT_SECTIONS], ["FINDINGS", "ACTIVITY", "PROGRESS"])
        keys = [k for g in fx.PORTRAIT_TILE_GROUPS for k in g]
        self.assertEqual(sorted(keys), sorted(t[0] for t in fx.TILES), "every tile appears exactly once")
        self.assertEqual(fx.PORTRAIT_TILE_GROUPS[0], ("targetnbr", "networkkbnbr", "portnbr", "vulnnbr", "datanbr", "crednbr"))
        self.assertEqual(fx.PORTRAIT_TILE_GROUPS[1], ("zombiesnbr", "attacksnbr"))
        self.assertEqual(fx.PORTRAIT_TILE_GROUPS[2], ("coinnbr", "levelnbr"))
        sh = self._shared(targetnbr=5, networkkbnbr=5, portnbr=5, vulnnbr=5, crednbr=5, datanbr=5,
                          zombiesnbr=5, attacksnbr=5, coinnbr=5, levelnbr=5)
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        # The centre vertical divider breaks cleanly into 3 segments (FINDINGS, ACTIVITY, PROGRESS).
        segs, start = [], None
        for y in range(220, 430):
            on = px[160, y] == fx.PORTRAIT_COL_DIVIDER
            if on and start is None:
                start = y
            elif not on and start is not None:
                segs.append((start, y))
                start = None
        self.assertEqual(len(segs), 3, segs)
        self.assertGreater(segs[0][1] - segs[0][0], (segs[1][1] - segs[1][0]) * 2)

    def test_level_progress_is_the_real_points_fraction_or_nothing(self):
        sh = self._shared(coinnbr=27110, points_per_level=200)
        self.assertAlmostEqual(fx.level_progress(sh), 0.55)
        self.assertEqual(fx.level_progress(self._shared(coinnbr=27000, points_per_level=200)), 0.0)

        class Bare:
            coinnbr = 500

        self.assertIsNone(fx.level_progress(Bare()), "no points_per_level -> no bar, no invented value")

        def level_bar_pixels(sd):
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sd), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            px = img.load()
            return sum(1 for y in range(415, 432) for x in range(166, 310) if px[x, y] == fx.PORTRAIT_BAR_FILL)

        half = level_bar_pixels(self._shared(coinnbr=27100, points_per_level=200))
        none = level_bar_pixels(self._shared(coinnbr=27000, points_per_level=200))
        self.assertEqual(none, 0, "0 % draws empty slots, not a fake fill")
        self.assertGreater(half, 100)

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
            px = img.load()
            hosts_arrow = [1 for y in range(246, 270) for x in range(90, 130) if px[x, y] == fx.COLORS["b5"]]
            self.assertTrue(hosts_arrow, "+N and arrow drawn in the Hosts tile colour")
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
        self.assertLessEqual(fx.PORTRAIT_UNIFIED_FOOTER_H, 48)
        img = self._dash()
        px = img.load()
        top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        rows = []
        for y in range(top + 1, 480):
            has = any(px[x, y] != fx.COLORS["bg"] for x in range(0, 320))
            if has and not (rows and rows[-1][1] == y):
                rows.append([y, y + 1])
            elif has:
                rows[-1][1] = y + 1
        # below the top rule: network row, divider, status row.
        self.assertEqual(len(rows), 3, rows)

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
        self.assertEqual(fx.PORTRAIT_TILE_LABELS["targetnbr"], "Alive hosts")
        self.assertEqual(fx.PORTRAIT_TILE_LABELS["networkkbnbr"], "Known hosts")
        self.assertEqual(fx.PORTRAIT_TILE_SHORT, {"targetnbr": "Alive", "networkkbnbr": "Known"})
        self.assertIn(("targetnbr", "Hosts", "hosts", "b5"), fx.TILES)          # landscape label untouched
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        for hosts, known, alive_label in ((27, 28, True), (9999, 12345, True)):
            sh.targetnbr, sh.networkkbnbr = hosts, known
            img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
            fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
            px = img.load()
            for x0, x1, tint in ((36, 150, fx.COLORS["b5"]), (190, 312, fx.COLORS["teal"])):
                ys = range(239, 270)
                lab = [x for y in ys for x in range(x0, x1) if px[x, y] == fx.CARD_LABEL]
                num = [x for y in ys for x in range(x0, x1) if px[x, y] == tint]
                self.assertTrue(lab and num, (hosts, known, x0))
                self.assertLess(max(lab) + 3, min(num), "label stays clear of the number")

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
            for x0, x1, tint in ((36, 150, fx.COLORS["b5"]), (190, 312, fx.COLORS["teal"])):
                ys = range(239, 270)
                lab = [x for y in ys for x in range(x0, x1) if px[x, y] == fx.CARD_LABEL]
                mark = [x for y in ys for x in range(x0, x1) if px[x, y] == tint]
                self.assertTrue(lab and mark)
                # the label ends before the "+N" marker (its arrow and digits) starts
                label_end = max(lab)
                marks_right = [x for x in mark if x > label_end]
                self.assertTrue(marks_right)
                self.assertLess(label_end + 2, min(marks_right))
        finally:
            fx._delta_clock = __import__("time").monotonic

    def test_level_bar_is_taller_with_a_lighter_track(self):
        self.assertGreaterEqual(self._contrast(fx.PORTRAIT_BAR_TRACK, fx.COLORS["bg"]), 2.0)
        sh = fx.StubShared(assets_root=os.path.join(HERE, ".."))
        sh.coinnbr, sh.points_per_level = 27050, 200
        img = Image.new("RGB", fx.PORTRAIT, fx.COLORS["bg"])
        fx.render_dashboard(fx.StubDisplay(sh), img, ImageDraw.Draw(img), *fx.PORTRAIT)
        px = img.load()
        # Find the row containing the segmented blocks and count distinct blocks (filled + empty).
        bar_ys = [y for y in range(410, 434) if any(px[x, y] == fx.PORTRAIT_BAR_FILL for x in range(166, 310))]
        self.assertGreaterEqual(len(bar_ys), fx.PORTRAIT_LEVEL_BLOCK_H)
        mid_y = bar_ys[len(bar_ys) // 2]
        blocks, on = 0, False
        for x in range(166, 310):
            is_blk = px[x, mid_y] in (fx.PORTRAIT_BAR_FILL, fx.PORTRAIT_BAR_TRACK)
            if is_blk and not on:
                blocks += 1
            on = is_blk
        self.assertEqual(blocks, fx.PORTRAIT_LEVEL_BLOCKS, "segmented level bar draws discrete blocks")

    def test_tailscale_badge_says_tailscale_when_it_fits(self):
        img = self._dash()
        px = img.load()
        top = 480 - fx.PORTRAIT_UNIFIED_FOOTER_H
        chip = [x for y in range(top + 3, top + 20) for x in range(12, 200) if px[x, y] == fx.COLORS["good"]]
        self.assertGreater(max(chip) - min(chip), 45, "badge is wide enough to hold 'Tailscale'")
        cyan = [x for y in range(top + 3, top + 20) for x in range(12, 220) if px[x, y] == fx.COLORS["b5"]]
        self.assertGreater(min(cyan), max(chip), "URL follows the badge")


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


if __name__ == "__main__":
    unittest.main()
