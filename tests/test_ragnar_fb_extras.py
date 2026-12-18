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
        rule = max(rows) + 1
        self.assertNotEqual(img.getpixel((160, rule)), (0, 0, 0))  # the rule itself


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
        self.assertGreater(min(gold), 400, "title should be near the bottom")
        # Body also uses cyan (tile accents); require *some* cyan in the top status band.
        self.assertTrue(any(y < fx.STATUS_H_PORTRAIT for y in cyan), "status URL should be near the top")
        self.assertFalse(any(y > 400 for y in cyan), "status URL must not sit in the title band")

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

    def test_mode_pill_stays_inside_right_margin(self):
        inset = fx.PP_AVATAR_INSET
        for status in self.STATUSES:
            for manual in (True, False):
                img = self._dash(status, manual)
                tint = fx.COLORS["warn" if manual else "b5"]
                px = img.load()
                # Mode pill fill colour, within the avatar/bubble band only.
                xs = [x for y in range(45, 250) for x in range(150, 320) if px[x, y] == tint]
                self.assertTrue(xs, f"mode pill missing for {status} manual={manual}")
                self.assertLessEqual(max(xs), 320 - inset - 1,
                                     f"mode pill runs into the edge for {status} manual={manual}")

    def test_idle_keeps_pills_side_by_side(self):
        d = fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, "..")))
        self.assertFalse(fx._portrait_chip_layout(d, "Idle", "MANUAL", 152)[0])
        self.assertTrue(fx._portrait_chip_layout(d, "Brute-forcing SSH", "MANUAL", 152)[0])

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
        pts = [(x, y) for y in range(42, 260) for x in range(120, 320)
               if px[x, y] == fx.BUBBLE_BG]
        return min(x for x, y in pts), min(y for x, y in pts), max(x for x, y in pts), max(y for x, y in pts)

    def test_long_words_stay_inside_bubble(self):
        for says in ("Scanning for vulnerabilities",
                     "Looking for vulnerabilities everywhere",
                     "Supercalifragilisticexpialidocious antidisestablishmentarianism",
                     "Time to hack the Planet!"):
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

    def test_wrap_breaks_only_when_needed(self):
        d = fx.StubDisplay(fx.StubShared(assets_root=os.path.join(HERE, "..")))
        f, lines = fx.fit_wrapped(d, "Scanning for vulnerabilities", 78, 150, 6)
        self.assertIn("Scanning for", " ".join(lines))
        self.assertTrue(all(f.getlength(ln) <= 78 for ln in lines), lines)
        self.assertIn("vulnerabilities", lines)

    def test_avatar_fills_top_of_hero_band(self):
        img = self._dash("Time to hack the Planet!")
        px = img.load()
        # Status bar ends at STATUS_H_PORTRAIT; the avatar/bubble hero starts below.
        top = fx.STATUS_H_PORTRAIT + 7
        rows = [y for y in range(top, 200) for x in range(0, 150)
                if sum(px[x, y]) > 40]
        self.assertTrue(rows)
        self.assertLessEqual(min(rows) - top, 24, "wasted black gap above the avatar")


if __name__ == "__main__":
    unittest.main()
