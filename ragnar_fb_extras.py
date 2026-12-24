"""Pages, orientation and input for the MPI3501 fb0 dashboard.

Companion to ``ragnar_with_eink_fb.py``. Pure Pillow + stdlib, with no Ragnar
imports, so the screens can be rendered on a Mac by
``scripts/ragnar_dash_preview.py`` and checked by unit tests.

What lives here:

* ``orientation_from_config`` / ``canvas_size`` / ``fb_transposes``:
  portrait or landscape from Ragnar's own ``screen_reversed`` setting
  (Config -> Display -> Flip Display Output, the one PhotoPainter uses).
  0 = landscape 480x320 (default), 180 = landscape upside down,
  90 / 270 = portrait 320x480 (whichever puts the text upright).
* ``render_dashboard`` / ``render_network`` / ``render_system`` and
  ``render_page``: the three pages, each with a landscape and a portrait
  layout.
* ``PageCycler``: which page is showing, with auto-return to the Dashboard.
* ``FactsCache``: Network/System facts gathered off the render thread.
* ``TouchTapListener`` / ``GpioKeyListener`` / trigger file: page-next inputs.
* ``render_stopped_frame``: the clean last frame drawn on shutdown.

The renderers take ``disp``: the live ``display.Display`` on the Pi, or
``StubDisplay`` in the preview/tests. Only a handful of its helpers are used
and every one has a fallback here.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime

# The Pi runs on UTC (its system tz is Etc/UTC and we can't change it without
# sudo), but the user is in America/Chicago. Format wall-clock stamps in that
# zone via the tz database so CST/CDT is handled automatically. Fall back to
# the system local time if zoneinfo/tzdata is unavailable.
_DISPLAY_TZ_NAME = "America/Chicago"
try:
    from zoneinfo import ZoneInfo
    _DISPLAY_TZ = ZoneInfo(_DISPLAY_TZ_NAME)
except Exception:
    _DISPLAY_TZ = None


def _local_now():
    """Current time in the user's display zone (America/Chicago)."""
    return datetime.now(_DISPLAY_TZ) if _DISPLAY_TZ is not None else datetime.now()

from PIL import Image, ImageDraw, ImageFont

LANDSCAPE = (480, 320)
PORTRAIT = (320, 480)

PAGE_DASHBOARD = "dashboard"
PAGE_NETWORK = "network"
PAGE_SYSTEM = "system"
PAGES = (PAGE_DASHBOARD, PAGE_NETWORK, PAGE_SYSTEM)
PAGE_TITLES = {PAGE_DASHBOARD: "Dashboard", PAGE_NETWORK: "Network", PAGE_SYSTEM: "System"}

# Same palette as upstream display._WD_COLORS (used when disp has no _wd_c).
COLORS = {
    "bg": (0, 0, 0),
    "ink": (236, 236, 228),
    "dim": (140, 146, 156),
    "frame": (70, 78, 90),
    "grid": (70, 78, 90),
    "title": (255, 200, 90),
    "b24": (255, 176, 60),
    "b5": (60, 210, 255),
    "b6": (205, 135, 255),
    "wifi": (90, 235, 130),
    "ble": (95, 160, 255),
    "good": (90, 235, 130),
    "warn": (255, 190, 70),
    "bad": (255, 95, 85),
    "teal": (80, 220, 200),
    "pink": (255, 125, 175),
    "gold": (255, 200, 90),
}
BUBBLE_BG = (210, 210, 200)  # softer cream — less TN glare than near-white
BUBBLE_INK = (20, 20, 24)

# Dashboard geometry (landscape values match the 2026-12-06 look exactly).
PP_AVATAR_INSET = 12  # was 10; more clearance from MPI3501 metal bezel
PP_AVATAR_COL_W = 148

# Config keys (all optional; defaults keep the old behaviour plus the pages).
CFG_PAGE_TIMEOUT = "fb_page_timeout_s"      # seconds before Network/System return to Dashboard; 0 = stay
CFG_PAGE_GPIO = "fb_page_key_gpio"          # BCM pin for a "next page" button to GND; -1 = off
CFG_PAGE_TOUCH = "fb_page_touch"            # tap the touchscreen = next page
DEFAULT_PAGE_TIMEOUT = 60
DEFAULT_PAGE_GPIO = 13                      # KEY3 "next page" in Ragnar's 4-key layout; 5 = swap, 6 = flip
TRIGGER_FILE = "/tmp/ragnar-fb-next-page"   # `touch` it = next page (no hardware needed)

# (shared_data field, label, icon, colour key). All five of row 2 are real
# Ragnar counters: zombiesnbr, networkkbnbr (known hosts), datanbr (loot files
# stolen), coinnbr (gamification points), levelnbr.
TILES = (
    ("targetnbr", "Hosts", "hosts", "b5"),
    ("portnbr", "Ports", "ports", "ble"),
    ("vulnnbr", "Vulns", "vulns", "bad"),
    ("crednbr", "Creds", "creds", "good"),
    ("zombiesnbr", "Zombies", "zombies", "b6"),
    ("networkkbnbr", "Known", "known", "teal"),
    ("datanbr", "Loot", "loot", "b24"),
    ("attacksnbr", "Attacks", "attacks", "pink"),
    ("coinnbr", "Coins", "coins", "gold"),
    ("levelnbr", "Level", "level", "ink"),
)
# Portrait-only label overrides. "Known" is the all-time host count (active +
# inactive rows in the hosts DB, 'All Known Hosts Count'), shown beside "Hosts"
# (alive now). Landscape keeps the short label.
PORTRAIT_TILE_LABELS = {"targetnbr": "Alive hosts", "networkkbnbr": "Known hosts"}
# Hosts = alive right now (shared.targetnbr, 'Alive Hosts Count'); Known = every host in the hosts DB,
# alive or not ('All Known Hosts Count'). Their short forms are used when a "+N" needs the room.
PORTRAIT_TILE_SHORT = {"targetnbr": "Alive", "networkkbnbr": "Known"}

# Chrome band heights. Status bar lives at the TOP; title bar at the BOTTOM
# (Arron 2026-12-11: swap the old header/footer positions).
TITLE_H = 32
STATUS_H = 24          # landscape single-line status
STATUS_H_PORTRAIT = 40 # portrait two-line status
# Back-compat aliases used by older tests / callers.
HEADER_H = TITLE_H
FOOTER_H = STATUS_H


# ---------------------------------------------------------------- orientation

def normalize_rotation(value) -> int:
    """Same rules as shared.normalize_rotation: bool True->180, else 0/90/180/270."""
    if isinstance(value, bool):
        return 180 if value else 0
    try:
        angle = int(value)
    except (TypeError, ValueError):
        return 0
    return angle if angle in (0, 90, 180, 270) else 0


def orientation_from_config(cfg) -> int:
    return normalize_rotation((cfg or {}).get("screen_reversed", 0))


def canvas_size(rotation: int):
    return PORTRAIT if normalize_rotation(rotation) in (90, 270) else LANDSCAPE


def fb_transposes(img_size, fb_size, rotation: int):
    """PIL transposes that put a canvas upright on the framebuffer.

    Landscape fb (480x320): 0 -> as is, 180 -> turned over, 90/270 portrait
    canvas -> rotated a quarter turn one way or the other. Works for a
    natively portrait fb too.
    """
    rot = normalize_rotation(rotation)
    T = Image.Transpose
    if tuple(img_size) == tuple(fb_size):
        return [T.ROTATE_180] if rot == 180 else []
    if tuple(img_size) == (fb_size[1], fb_size[0]):
        return [T.ROTATE_270] if rot == 270 else [T.ROTATE_90]
    return None  # caller scales


def apply_transposes(image, ops):
    for op in ops or []:
        image = image.transpose(op)
    return image


# ---------------------------------------------------------------- page state

class PageCycler:
    """Current page + auto-return. Thread-safe; `seq` bumps on every change."""

    def __init__(self, pages=PAGES, timeout_s=DEFAULT_PAGE_TIMEOUT, clock=time.monotonic):
        self.pages = tuple(pages)
        self.timeout_s = float(timeout_s or 0)
        self._clock = clock
        self._idx = 0
        self._changed_at = clock()
        self._last_press = 0.0
        self._lock = threading.Lock()
        self.seq = 0

    def next(self, debounce_s=0.35) -> str:
        with self._lock:
            now = self._clock()
            if now - self._last_press < debounce_s:
                return self.pages[self._idx]
            self._last_press = now
            self._idx = (self._idx + 1) % len(self.pages)
            self._changed_at = now
            self.seq += 1
            return self.pages[self._idx]

    def current(self) -> str:
        with self._lock:
            if (
                self._idx
                and self.timeout_s > 0
                and self._clock() - self._changed_at >= self.timeout_s
            ):
                self._idx = 0
                self._changed_at = self._clock()
                self.seq += 1
            return self.pages[self._idx]


# ---------------------------------------------------------------- facts

def _run(cmd, timeout=1.5) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""


def _read(path, default=""):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def _default_gateway():
    for line in _read("/proc/net/route").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            try:
                gw = int(parts[2], 16)
                return socket.inet_ntoa(struct.pack("<I", gw)), parts[0]
            except (ValueError, OSError):
                continue
    return None, None


def network_facts():
    ifaces = []
    for line in _run(["ip", "-o", "-4", "addr", "show"]).splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+([\d.]+)/(\d+)", line)
        if m and m.group(1) != "lo":
            ifaces.append({"name": m.group(1), "ip": m.group(2), "prefix": int(m.group(3))})
    states = {}
    for line in _run(["ip", "-o", "link", "show"]).splitlines():
        m = re.match(r"\d+:\s+([^:@]+)[^<]*<([^>]*)>.*?state\s+(\S+)", line)
        if m and m.group(1) != "lo":
            states[m.group(1)] = "UP" if "UP" in m.group(2).split(",") and m.group(3) != "DOWN" else m.group(3)
    seen = {i["name"] for i in ifaces}
    for name, st in states.items():
        if name not in seen and not name.startswith(("veth", "docker", "br-")):
            ifaces.append({"name": name, "ip": "", "prefix": 0})
    for i in ifaces:
        i["state"] = states.get(i["name"], "UP" if i["ip"] else "?")
    gw, gw_dev = _default_gateway()
    lan_ip = ""
    for i in ifaces:
        if i["name"] == gw_dev and i["ip"]:
            lan_ip = i["ip"]
    if not lan_ip:
        for i in ifaces:
            if i["ip"] and not i["name"].startswith("tailscale"):
                lan_ip = i["ip"]
                break
    ts_ip = (_run(["tailscale", "ip", "-4"]).strip().splitlines() or [""])[0]
    if not ts_ip:
        for i in ifaces:
            if i["name"].startswith("tailscale"):
                ts_ip = i["ip"]
    ssid = _run(["iwgetid", "-r"]).strip()
    dns = []
    for line in _read("/etc/resolv.conf").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            ip = parts[1]
            if ip not in dns and not ip.startswith("127."):
                dns.append(ip)
            if len(dns) >= 2:
                break
    return {
        "hostname": socket.gethostname(),
        "ssid": ssid,
        "lan_ip": lan_ip,
        "gateway": gw or "",
        "tailscale_ip": ts_ip,
        "dns": dns,
        "interfaces": ifaces,
    }


def ragnar_version(repo_dir):
    head = _read(os.path.join(repo_dir, ".git", "HEAD")).strip()
    sha = head
    if head.startswith("ref:"):
        ref = head.split(None, 1)[1]
        sha = _read(os.path.join(repo_dir, ".git", ref)).strip()
        if not sha:
            for line in _read(os.path.join(repo_dir, ".git", "packed-refs")).splitlines():
                if line.endswith(" " + ref):
                    sha = line.split()[0]
    return sha[:7] if sha else "?"


def system_facts(repo_dir="/home/ragnar/Ragnar"):
    facts = {}
    try:
        facts["cpu_temp_c"] = int(_read("/sys/class/thermal/thermal_zone0/temp", "0").strip() or 0) / 1000.0
    except ValueError:
        facts["cpu_temp_c"] = None
    try:
        facts["load"] = os.getloadavg()
    except OSError:
        facts["load"] = (0.0, 0.0, 0.0)
    facts["cpus"] = os.cpu_count() or 1
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        try:
            mem[k] = int(v.split()[0]) * 1024
        except (ValueError, IndexError):
            pass
    total = mem.get("MemTotal", 0)
    avail = mem.get("MemAvailable", 0)
    facts["mem_used"] = max(0, total - avail)
    facts["mem_total"] = total
    facts["mem_avail"] = avail
    try:
        du = shutil.disk_usage("/")
        facts["disk_used"], facts["disk_total"] = du.used, du.total
        facts["disk_free"] = du.free
    except OSError:
        facts["disk_used"] = facts["disk_total"] = facts["disk_free"] = 0
    try:
        facts["uptime_s"] = float(_read("/proc/uptime", "0").split()[0])
    except (ValueError, IndexError):
        facts["uptime_s"] = 0.0
    facts["version"] = ragnar_version(repo_dir)
    # Thermal throttle flags from Raspberry Pi firmware (bitfield); 0 = ok.
    throttle_raw = _run(["vcgencmd", "get_throttled"]).strip()
    m = re.search(r"0x([0-9a-fA-F]+)", throttle_raw)
    if m:
        bits = int(m.group(1), 16)
        facts["throttled_bits"] = bits
        facts["throttled"] = bool(bits & 0xF)          # under-voltage / throttle now
        facts["throttled_hist"] = bool(bits & 0xF0000)  # happened since boot
    else:
        facts["throttled_bits"] = None
        facts["throttled"] = False
        facts["throttled_hist"] = False
    # ragnar.service state (is-active is cheap; never call from paint path).
    st = _run(["systemctl", "is-active", "ragnar.service"]).strip() or "unknown"
    facts["ragnar_service"] = st
    return facts


def wifi_status():
    """(ssid, dBm) from the live link: /proc/net/wireless for RSSI, iwgetid for the name."""
    dbm = None
    for line in _read("/proc/net/wireless").splitlines()[2:]:
        parts = line.replace(":", " ").split()
        if len(parts) >= 4:
            try:
                dbm = int(float(parts[3].rstrip(".")))
            except ValueError:
                continue
            if dbm > 0:          # some drivers report 0..70 quality here, not dBm
                dbm = None
            break
    if dbm is None:
        m = re.search(r"signal:\s*(-?\d+)", _run(["iw", "dev", "wlan0", "link"]))
        if m:
            dbm = int(m.group(1))
    ssid = _run(["iwgetid", "-r"]).strip()
    return ssid, dbm


def pisugar_battery(host="127.0.0.1", port=8423, timeout=0.6):
    """(percent, charging) from the PiSugar server, or None when there isn't one."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sk:
            sk.settimeout(timeout)

            def ask(cmd):
                sk.sendall((cmd + "\n").encode())
                return sk.recv(256).decode("utf-8", "replace").strip()

            m = re.search(r"battery:\s*([\d.]+)", ask("get battery"))
            if not m:
                return None
            charging = None
            m2 = re.search(r"battery_(?:power_plugged|charging):\s*(true|false)", ask("get battery_power_plugged"), re.I)
            if m2:
                charging = m2.group(1).lower() == "true"
            return max(0.0, min(100.0, float(m.group(1)))), charging
    except (OSError, ValueError):
        return None


def sysfs_battery(root="/sys/class/power_supply"):
    try:
        for name in sorted(os.listdir(root)):
            base = os.path.join(root, name)
            if _read(os.path.join(base, "type")).strip() != "Battery":
                continue
            cap = _read(os.path.join(base, "capacity")).strip()
            if cap.isdigit():
                status = _read(os.path.join(base, "status")).strip().lower()
                return float(cap), (status == "charging") if status else None
    except OSError:
        pass
    return None


def battery_status():
    """Real battery only: PiSugar server, else a kernel battery; None if neither."""
    return pisugar_battery() or sysfs_battery()


def header_facts():
    ssid, dbm = wifi_status()
    bat = battery_status()
    return {
        "ssid": ssid,
        "dbm": dbm,
        "battery_pct": None if bat is None else bat[0],
        "charging": None if bat is None else bat[1],
    }


def wifi_level(dbm):
    """0-4 bars from RSSI in dBm; None when unknown."""
    if dbm is None:
        return None
    for lvl, floor in ((4, -55), (3, -65), (2, -72), (1, -82)):
        if dbm >= floor:
            return lvl
    return 0


class FactsCache:
    """Last-known facts per name; stale entries refresh on a background thread."""

    def __init__(self, fetchers=None, ttl=None):
        self.fetchers = fetchers or {"network": network_facts, "system": system_facts,
                                     "header": header_facts}
        self.ttl = ttl or {"network": 10.0, "system": 5.0, "header": 5.0}
        self._data = {}
        self._busy = set()
        self._lock = threading.Lock()

    def get(self, name):
        with self._lock:
            entry = self._data.get(name)
            stale = entry is None or time.monotonic() - entry[0] > self.ttl.get(name, 10.0)
            if stale and name not in self._busy:
                self._busy.add(name)
                threading.Thread(target=self._refresh, args=(name,), daemon=True).start()
        if entry is None:
            # First call: wait briefly so the first frame is not empty.
            for _ in range(20):
                time.sleep(0.05)
                with self._lock:
                    entry = self._data.get(name)
                if entry:
                    break
        return entry[1] if entry else {}

    def _refresh(self, name):
        try:
            value = self.fetchers[name]()
        except Exception:
            value = {}
        with self._lock:
            self._data[name] = (time.monotonic(), value)
            self._busy.discard(name)


# ---------------------------------------------------------------- formatting

def short_stat(val) -> str:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return str(val or "0")
    if n < 1000:
        return str(n)
    if n < 10000:
        return f"{n / 1000:.1f}".rstrip("0").rstrip(".") + "k"
    if n < 1000000:
        return f"{n // 1000}k"
    return f"{n // 1000000}M"


def fmt_bytes(n) -> str:
    n = float(n or 0)
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit in ("B", "K") else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}T"


def fmt_duration(seconds) -> str:
    s = int(seconds or 0)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, _ = divmod(s, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


def describe_status_chip(raw):
    """Map ragnarorch_status -> (label, colour key) like PhotoPainter."""
    s = str(raw or "IDLE").strip() or "IDLE"
    if s.upper() == "IDLE":
        return "Idle", "good"
    fixed = {
        "Scanning": ("Scanning", "b5"),
        "SCANNING": ("Scanning", "b5"),
        "Learning": ("Learning", "b5"),
        "Attacking": ("Attacking", "bad"),
        "ALERT": ("Alert", "bad"),
    }
    if s in fixed:
        return fixed[s]
    m = re.match(r"^(SSH|SMB|FTP|RDP|SQL|Telnet)Bruteforce$", s)
    if m:
        return f"Brute-forcing {m.group(1)}", "bad"
    m = re.match(r"^Steal(Files|Data)(\w+)$", s)
    if m:
        return f"Looting {m.group(1).lower()}", "warn"
    label = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", s)
    if len(label) > 22:
        label = label[:21] + "…"
    return label, "title"


def clip_text(font, text, max_w) -> str:
    text = str(text or "")
    if not text:
        return ""
    try:
        if font.getlength(text) <= max_w:
            return text
    except Exception:
        return text[: max(1, int(max_w // 8))]
    ell = "…"
    while text and font.getlength(text + ell) > max_w:
        text = text[:-1]
    return (text + ell) if text else ""


# ---------------------------------------------------------------- disp helpers

def _portrait_rgb(draw):
    """True when drawing on a portrait RGB canvas (the 320x480 TFT)."""
    if getattr(draw, "mode", "") != "RGB":
        return False
    try:
        size = draw.im.size
    except Exception:
        size = getattr(getattr(draw, "_image", None), "size", None)
    return bool(size) and size[0] < size[1]


def _c(disp, draw, key):
    fn = getattr(disp, "_wd_c", None)
    if fn is not None:
        try:
            col = fn(draw, key)
            # The real display's palette (display._WD_COLORS) has no teal, pink or gold: it
            # answers with plain ink, so the portrait Known/Attacks/Coins tiles and the gold
            # name came out white on the Pi. Portrait only: use this module's colour instead.
            if key != "ink" and key in COLORS and _portrait_rgb(draw) and col == fn(draw, "ink"):
                return COLORS[key]
            return col
        except Exception:
            pass
    return COLORS.get(key, COLORS["ink"])


def _font(disp, name, size, fallback="Arial.ttf"):
    fn = getattr(disp, "_font_at", None)
    f = None
    if fn is not None:
        try:
            f = fn(name, size) or (fn(fallback, size) if fallback else None)
        except Exception:
            f = None
    if f is None:
        try:
            f = ImageFont.load_default(size)
        except TypeError:
            f = ImageFont.load_default()
    return f


def _rrect(draw, box, radius, **kw):
    try:
        draw.rounded_rectangle(box, radius=radius, **kw)
    except Exception:
        kw.pop("width", None)
        draw.rectangle(box, **kw)


def _title(disp):
    fn = getattr(disp, "_unit_display_title", None)
    try:
        return fn() if fn else "RAGNAR"
    except Exception:
        return "RAGNAR"


def _ip_octet(disp):
    octet = None
    fn = getattr(disp, "get_wifi_ip_last_octet", None)
    if fn is not None:
        try:
            octet = fn()
        except Exception:
            octet = None
    if not octet:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.2)
            s.connect(("8.8.8.8", 80))
            parts = s.getsockname()[0].split(".")
            s.close()
            if len(parts) == 4:
                octet = f".{parts[3]}"
        except Exception:
            octet = None
    return octet


def _wave_count(disp, sd):
    try:
        q = getattr(sd, "wifi_signal_quality", None)
        if q is None:
            dbm = getattr(sd, "wifi_signal_dbm", None)
            fn = getattr(disp, "_dbm_to_quality", None)
            q = fn(dbm) if fn else (None if dbm is None else max(0, min(100, int((dbm + 90) * 100 / 60))))
        fn = getattr(disp, "get_wifi_wave_count", None)
        if fn is not None:
            return max(1, min(3, fn(q)))
        if q is None:
            return 3
        return max(1, min(3, sum(1 for t in (8, 28, 52, 70) if q >= t)))
    except Exception:
        return 3


def _paste_ink(disp, image, art, pos, color):
    fn = getattr(disp, "_paste_ink", None)
    if fn is not None:
        return fn(image, art, pos, color)
    if image.mode == "RGB" and color != 0:
        from PIL import ImageOps
        image.paste(color, pos, mask=ImageOps.invert(art.convert("L")))
    else:
        image.paste(art, pos)


# ---------------------------------------------------------------- shared chrome

def draw_wifi_bars(draw, x, y_bottom, level, on, off):
    """Four rising bars; `level` of them lit. Returns the width used."""
    for i in range(4):
        bh = 4 + i * 3
        bx = x + i * 5
        draw.rectangle((bx, y_bottom - bh, bx + 3, y_bottom), fill=on if (level or 0) > i else off)
    return 19


def draw_battery(draw, x, y, pct, charging, on, frame, text, font):
    """Battery icon + percentage, left edge at x. Returns the width used."""
    bw, bh = 24, 11
    draw.rounded_rectangle((x, y, x + bw, y + bh), radius=2, outline=text, width=1)
    draw.rectangle((x + bw + 1, y + 3, x + bw + 2, y + bh - 3), fill=text)
    fill_w = int(round((bw - 4) * max(0.0, min(100.0, pct)) / 100.0))
    if fill_w > 0:
        draw.rectangle((x + 2, y + 2, x + 2 + fill_w, y + bh - 2), fill=on)
    label = f"{int(round(pct))}%"
    draw.text((x + bw + 6, y + bh / 2), label, font=font, fill=text, anchor="lm")
    return bw + 6 + int(font.getlength(label))


def status_bar_height(W, H) -> int:
    """Pixel height of the top status chrome for this canvas."""
    return STATUS_H if W >= H else STATUS_H_PORTRAIT


def draw_status_bar(disp, draw, W, H, page, net=None, hdr=None, hide_url=False, show_tailscale=False):
    """TOP chrome: dashboard URL, clock, page n/3, optional TS chip + SSID.

    Portrait is two lines (URL + time, then Wi-Fi name + page). `hide_url`
    drops the left URL when the page body already shows it. Returns the
    bottom y of the bar (body starts just below).
    """
    net = net or {}
    hdr = hdr or {}
    inset = PP_AVATAR_INSET
    f = _font(disp, "ArialB.TTF", 13)
    ink, dim = _c(disp, draw, "ink"), _c(disp, draw, "dim")
    ip = net.get("lan_ip") or ""
    url = f"{ip}:8000" if ip else "no network"
    idx = PAGES.index(page) + 1 if page in PAGES else 1
    pg = f"{PAGE_TITLES.get(page, 'Dashboard')} {idx}/{len(PAGES)}"
    stamp = _local_now().strftime("%I:%M %p").lstrip("0")
    ts_on = bool(net.get("tailscale_ip"))
    if W >= H:
        bot = STATUS_H
        y = bot / 2 + 1
        left_x = inset
        if show_tailscale:
            chip = "TS" if ts_on else "TS—"
            chip_f = _font(disp, "ArialB.TTF", 11)
            cw = int(chip_f.getlength(chip) + 10)
            _rrect(draw, (inset, y - 8, inset + cw, y + 8), 5,
                   fill=_c(disp, draw, "good" if ts_on else "bad"))
            draw.text((inset + cw / 2, y), chip, font=chip_f,
                      fill=(0, 0, 0), anchor="mm")
            left_x = inset + cw + 8
        if not hide_url:
            draw.text((left_x, y), url, font=f, fill=_c(disp, draw, "b5") if ip else dim, anchor="lm")
        right = f"{pg}    {stamp}"
        draw.text((W - inset, y), right, font=f, fill=dim, anchor="rm")
        draw.line((inset, bot, W - inset, bot), fill=_c(disp, draw, "frame"))
        return bot
    bot = STATUS_H_PORTRAIT
    y1, y2 = 11, 29
    if not hide_url:
        draw.text((inset, y1), url, font=f, fill=_c(disp, draw, "b5") if ip else dim, anchor="lm")
    draw.text((W - inset, y1), stamp, font=f,
              fill=PORTRAIT_FOOTER_TEXT if getattr(draw, "mode", "RGB") == "RGB" else ink, anchor="rm")
    left2 = inset
    if show_tailscale:
        chip = "TS" if ts_on else "TS—"
        chip_f = _font(disp, "ArialB.TTF", 11)
        cw = int(chip_f.getlength(chip) + 10)
        _rrect(draw, (inset, y2 - 8, inset + cw, y2 + 8), 5,
               fill=_c(disp, draw, "good" if ts_on else "bad"))
        draw.text((inset + cw / 2, y2), chip, font=chip_f, fill=(0, 0, 0), anchor="mm")
        left2 = inset + cw + 8
    ssid = hdr.get("ssid") or net.get("ssid") or ""
    # SSID and page label are lifted to the IP's brightness, as on the dashboard footer.
    rgb_bar = getattr(draw, "mode", "RGB") == "RGB"
    bright = PORTRAIT_FOOTER_TEXT if rgb_bar else _c(disp, draw, "ink")
    draw.text((left2, y2), clip_text(f, ssid, W // 2 - left2), font=f, fill=bright, anchor="lm")
    draw_page_dots(draw, W - inset, y2, idx, len(PAGES), bright if rgb_bar else ink,
                   PORTRAIT_DOT_OFF if rgb_bar else dim)
    draw.line((inset, bot, W - inset, bot), fill=_c(disp, draw, "frame"))
    return bot


def draw_title_bar(disp, image, draw, W, H, subtitle=None, hdr=None, show_badge=True, hide_name=False):
    """BOTTOM chrome: gold Viking name + Wi-Fi bars + battery.

    Divider sits on the top edge of the band. Returns that top y (body ends
    just above). Battery only when a real one is read.
    """
    sd = disp.shared_data
    hdr = hdr or {}
    inset = PP_AVATAR_INSET
    band_top = H - TITLE_H
    # Vertical offsets inside the band (same relative positions as the old top header).
    y_name = band_top + 4
    y_mid = band_top + 15.5
    y_bat = band_top + 11
    y_bars = band_top + 22
    name_font = _font(disp, "Viking.TTF", 20, fallback="Arial.ttf")
    small = _font(disp, "ArialB.TTF", 13)
    chip_font = _font(disp, "ArialB.TTF", 12)
    title = _title(disp)
    chip = subtitle or ("MANUAL" if getattr(sd, "manual_mode", False) else "AUTO")
    chip_w = chip_font.getlength(chip) + 14
    ink, dim = _c(disp, draw, "ink"), _c(disp, draw, "dim")

    x = W - inset
    bat = hdr.get("battery_pct")
    if bat is not None:
        used = int(small.getlength(f"{int(round(bat))}%")) + 30
        x -= used
        col = "good" if (hdr.get("charging") or bat > 30) else ("warn" if bat > 15 else "bad")
        draw_battery(draw, x, y_bat, bat, hdr.get("charging"), _c(disp, draw, col), _c(disp, draw, "frame"), ink, small)
        x -= 12
    lvl = wifi_level(hdr.get("dbm")) if hdr.get("dbm") is not None else None
    ssid = hdr.get("ssid") or ""
    if lvl is None and ssid:
        lvl = 2
    if lvl is not None or ssid:
        x -= 19
        draw_wifi_bars(draw, x, y_bars, lvl or 0, _c(disp, draw, "good"), _c(disp, draw, "frame"))
        x -= 6
    # Prefer the unit's full Viking name whenever the row has room for it. The
    # mode badge rides in the body on the dashboard; on Network/System the page
    # chip stays only when the full name still fits beside it.
    cfg = getattr(sd, "config", None) or {}
    full = " ".join(str(cfg.get("mesh_viking_name") or "").split()).upper()
    want_full = bool(cfg.get("mesh_enabled") and full)
    max_with_chip = x - inset - (chip_w + 14 + 8)
    max_no_chip = x - inset - 8
    if show_badge and want_full \
            and name_font.getlength(full) > max(60, max_with_chip) \
            and name_font.getlength(full) <= max(60, max_no_chip):
        show_badge = False
    left_max = max_with_chip if show_badge else max_no_chip
    if want_full and name_font.getlength(full) <= max(60, left_max):
        title = full
    if name_font.getlength(title) > max(60, left_max):
        for sz in range(19, 11, -1):
            name_font = _font(disp, "Viking.TTF", sz)
            if name_font.getlength(title) <= max(60, left_max):
                break
    if not hide_name:
        draw.text((inset, y_name), title, font=name_font, fill=_c(disp, draw, "gold"))
    tw = 0 if hide_name else name_font.getlength(title)
    if show_badge:
        bx = inset + tw + 10
        draw.rounded_rectangle((bx, band_top + 7, bx + chip_w, band_top + 24), radius=6, outline=dim, width=1)
        draw.text((bx + chip_w / 2, y_mid), chip, font=chip_font, fill=ink, anchor="mm")
        right_edge = bx + chip_w
    else:
        right_edge = inset + tw
    room = x - right_edge - 12
    if ssid and room >= 56 and not hide_name:
        draw.text((x, y_mid), clip_text(small, ssid, room), font=small, fill=ink, anchor="rm")
    draw.line((inset, band_top, W - inset, band_top), fill=_c(disp, draw, "frame"))
    return band_top


# Back-compat wrappers (old names). Prefer draw_status_bar / draw_title_bar.
def draw_header(disp, image, draw, W, subtitle=None, hdr=None, show_badge=True, H=None):
    """Deprecated alias: title bar now sits at the BOTTOM. Pass H (canvas height)."""
    if H is None:
        H = getattr(image, "height", None) or PORTRAIT[1]
    return draw_title_bar(disp, image, draw, W, H, subtitle=subtitle, hdr=hdr, show_badge=show_badge)


def draw_footer(disp, draw, W, H, page, net=None, hdr=None, hide_url=False, show_tailscale=False):
    """Deprecated alias: status bar now sits at the TOP."""
    return draw_status_bar(disp, draw, W, H, page, net=net, hdr=hdr,
                           hide_url=hide_url, show_tailscale=show_tailscale)



# ---------------------------------------------------------------- dashboard parts

def _status(sd):
    try:
        sd.update_ragnarstatus()
    except Exception:
        pass
    return (getattr(sd, "ragnarorch_status", None) or getattr(sd, "ragnarstatustext", None) or "IDLE")


def _trim_sprite(sprite):
    """Crop transparent margins so the art's real edges are the image edges.
    The colour frames are cut off flat at the bottom (chest/laptop); trimming
    lets that cut sit exactly on a rule instead of floating mid-panel."""
    try:
        if sprite.mode == "RGBA":
            bb = sprite.getchannel("A").point(lambda v: 255 if v > 24 else 0).getbbox()
        else:
            bb = sprite.getbbox()
        if bb and bb != (0, 0, sprite.width, sprite.height):
            return sprite.crop(bb)
    except Exception:
        pass
    return sprite


def _draw_avatar(image, sd, box, rgb, align="center"):
    """Paste the character into box. align="bottom" trims the art and puts
    its bottom edge on the box's bottom (y1 is the rule it stands on, kept
    visible), scaled as large as fits."""
    x0, y0, x1, y1 = box
    sprite = None
    vk = getattr(sd, "imagegen", None)
    if rgb and vk is not None:
        try:
            sprite = sd.color_sprite(vk)
        except Exception:
            sprite = None
    if sprite is None and vk is not None:
        sprite = vk
    if sprite is None:
        return
    try:
        if align == "bottom":
            sprite = _trim_sprite(sprite)
        max_w, max_h = (x1 - x0) - 4, (y1 - y0)
        ratio = min(max_w / float(max(sprite.width, 1)), max_h / float(max(sprite.height, 1)))
        if ratio < 1.0 or ratio > 1.05:
            sprite = sprite.resize(
                (max(1, int(sprite.width * ratio)), max(1, int(sprite.height * ratio))),
                Image.LANCZOS if sprite.mode in ("RGB", "RGBA") else Image.NEAREST,
            )
        sx = x0 + ((x1 - x0) - sprite.width) // 2
        if align == "bottom":
            sy = y1 - sprite.height
        else:
            sy = y0 + max(0, (max_h - sprite.height) // 2)
        if sprite.mode == "RGBA":
            image.paste(sprite, (sx, sy), sprite)
        else:
            image.paste(sprite, (sx, sy))
        return sy
    except Exception:
        return None


# Pill metrics: (max font, min font, horizontal padding, height extra, radius).
# The drawn pill is height-2 tall. Portrait uses the compact set (Arron
# 2026-12-18: "make the status thingies smaller"); landscape keeps the old one.
CHIP_REGULAR = (13, 10, 16, 10, 8)
CHIP_COMPACT = (11, 9, 10, 6, 6)
PORTRAIT_PILL_GAP = 5          # between side-by-side pills (was 8)
PORTRAIT_STACK_GAP = 3        # between stacked pills (was 4)


def _draw_chip(disp, draw, label, tint, cx_mid, bottom, max_w, rgb, metrics=CHIP_REGULAR, outline=False, fixed_w=None):
    """Filled pill; outline=True draws an outlined pill (tinted border + tinted
    text) instead, used for the portrait mode badge so it differs from the
    filled state pill in grayscale as well as colour."""
    top_sz, min_sz, pad, extra, radius = metrics
    chip_f = _font(disp, "ArialB.TTF", top_sz)
    for sz in range(top_sz, min_sz - 1, -1):
        chip_f = _font(disp, "ArialB.TTF", sz)
        if chip_f.getlength(label) <= max_w - pad:
            break
    chip_h = chip_f.size + extra
    cw = min(max_w - 4, int(chip_f.getlength(label) + pad))
    if fixed_w:
        cw = int(fixed_w)
    cx0 = int(cx_mid - cw / 2)
    cy0 = bottom - chip_h
    if outline:
        _rrect(draw, (cx0, cy0, cx0 + cw, bottom - 2), radius, outline=_c(disp, draw, tint), width=2)
        ink = _c(disp, draw, tint) if rgb else 1
    else:
        _rrect(draw, (cx0, cy0, cx0 + cw, bottom - 2), radius, fill=_c(disp, draw, tint))
        ink = (0, 0, 0) if tint in ("title", "warn", "good", "b5") else _c(disp, draw, "ink")
        if not rgb:
            ink = 0
    if metrics is CHIP_REGULAR:
        # Original placement, kept so landscape pills stay pixel-identical.
        draw.text((cx0 + (cw - chip_f.getlength(label)) / 2, cy0 + 3), label, font=chip_f, fill=ink)
    else:
        draw.text((cx0 + cw / 2, (cy0 + bottom - 2) / 2), label, font=chip_f, fill=ink, anchor="mm")
    return chip_h


def _chip_font(disp, label, max_w, metrics):
    top_sz, min_sz, pad, extra, radius = metrics
    chip_f = _font(disp, "ArialB.TTF", top_sz)
    for sz in range(top_sz, min_sz - 1, -1):
        chip_f = _font(disp, "ArialB.TTF", sz)
        if chip_f.getlength(label) <= max_w - pad:
            break
    return chip_f


def _draw_chip_left(disp, draw, label, tint, x0, top, max_w, rgb, metrics=CHIP_REGULAR, outline=False,
                   fixed_w=None):
    """Status chip left-aligned at (x0, top), e.g. as a column heading.

    fixed_w draws the pill at that width (label centred) instead of hugging
    the label, so stacked pills can share one width."""
    pad = metrics[2]
    h = _chip_height(disp, label, max_w, metrics)
    chip_f = _chip_font(disp, label, max_w, metrics)
    cw = min(max_w - 4, int(chip_f.getlength(label) + pad))
    if fixed_w:
        cw = int(fixed_w)
        _draw_chip(disp, draw, label, tint, x0 + cw / 2, top + h, cw + 4, rgb, metrics, outline=outline,
                   fixed_w=cw)
        return cw
    _draw_chip(disp, draw, label, tint, x0 + cw / 2, top + h, cw + pad, rgb, metrics, outline=outline)
    return cw


def _chip_width(disp, label, max_w, metrics=CHIP_REGULAR):
    """Pixel width _draw_chip_left gives the label within max_w."""
    chip_f = _chip_font(disp, label, max_w, metrics)
    return min(max_w - 4, int(chip_f.getlength(label) + metrics[2]))


def _portrait_chip_layout(disp, label, mode_label, avail):
    """How the portrait dashboard places the status and AUTO/MANUAL pills.

    Returns (stacked, status_label). Side by side while both fit in avail
    (Idle + MANUAL does); otherwise stacked, one pill per line, each using
    the full column width, so a long status such as "Brute-forcing SSH"
    never squeezes the mode pill off the right edge. A status wider than the
    column even alone is shortened with an ellipsis.
    """
    gap = PORTRAIT_PILL_GAP
    m = CHIP_COMPACT
    if (_chip_width(disp, label, avail, m) + gap + _chip_width(disp, mode_label, avail, m)
            <= avail):
        return False, label
    if _chip_width(disp, label, avail, m) >= avail - 4:
        f = _font(disp, "ArialB.TTF", m[1])
        label = clip_text(f, label, avail - 4 - m[2])
    return True, label


def _chip_height(disp, label, max_w, metrics=CHIP_REGULAR):
    return _chip_font(disp, label, max_w, metrics).size + metrics[3]


# Uniform stat cards (2026-12-07 redesign): one dark card style, thin neutral
# border, no colour strip and no whole-card fills. Colour lives only in the
# icon and the number. Icons are drawn here as vectors with one stroke weight
# so all of them match (the stock .bmp icons were five different styles).
CARD_FILL = (20, 22, 27)
CARD_BORDER = (58, 64, 76)
CARD_LABEL = (178, 184, 194)
CARD_ZERO = (160, 166, 176)  # brighter for TN off-axis; was (110,116,126)
CARD_PAD = 6
CARD_RADIUS = 8
PORTRAIT_STAT_ROW_H = 34   # condensed portrait stat rows (was ~47, stretched to fill)
PORTRAIT_AVATAR_COL_W = 186  # avatar fills the hero band height (horns just under the status bar)
PORTRAIT_BUBBLE_H = 104      # speech bubble height above the pills
# Option B portrait hero (Arron 2026-12-18, Critiquito fixes): full-width speech
# bubble strip on top, Freydis below it with the locked status/mode pills beside her.
PORTRAIT_BUBBLE_STRIP_H = 68   # full-width bubble strip height (was 50): 2 lines at 22 px or 3 at 16 px, with air around them
PORTRAIT_BUBBLE_PAD_X = 14     # side padding inside the bubble (was 10)
PORTRAIT_BUBBLE_PAD_Y = 6      # top/bottom padding inside the bubble (was 4)
# Try two comfortable lines first; only a line too long for that goes to three lines at a
# still-readable 16-17 px, instead of being shrunk to 15 px and cut off with an ellipsis.
PORTRAIT_BUBBLE_ATTEMPTS = ((2, (22, 21, 20, 19, 18)), (3, (17, 16)))
PORTRAIT_BUBBLE_FONT = "Creamy.ttf"   # original display font (Arron 2026-12-18)
PORTRAIT_BUBBLE_SIZES = (24, 22, 20, 19, 18, 17, 16, 15)   # readable floor: never below 15 px
# Quiet portrait state/mode badges (Arron 2026-12-18: "i dont want idle and
# manual to be so prominently displayed"): tiny muted text chips.
PORTRAIT_QUIET_FONT = 10
PORTRAIT_QUIET_H = 15
PORTRAIT_QUIET_PAD = 8
PORTRAIT_QUIET_GAP = 3
PORTRAIT_QUIET_BORDER = (62, 68, 78)
PORTRAIT_QUIET_TEXT = (156, 162, 172)
PORTRAIT_QUIET_FILL = (12, 13, 16)
# 2026-12-22 (Arron: implement all of Critiquito's ideas): the state and mode
# chips are no longer tiny and muted. They sit side by side on one line in
# the bottom block at one size: the state chip is filled, the mode chip is an
# outline, so they differ without relying on colour alone. Modest, not huge.
PORTRAIT_CHIP_METRICS = (11, 9, 10, 6, 6)   # font, min font, pad, extra h, radius (= CHIP_COMPACT)
PORTRAIT_CHIP_H = 15                         # drawn pill height for those metrics (font + extra - 2)
PORTRAIT_CHIP_GAP = 6
# Footer text that used to be dim grey (SSID, page label): same brightness as
# the cyan IP line (both ~luma 170-185).
PORTRAIT_FOOTER_TEXT = (178, 184, 194)
PORTRAIT_FOOTER_RULE = (84, 92, 104)         # thin divider between network lines and chips
PORTRAIT_LIVE_BORDER = 0.38     # share of the accent colour mixed into a live tile border
PORTRAIT_ZERO_DIM = 0.50       # zero-value stats on black: ~50% brightness (readable, quieter than live)


_ICON_MASK_CACHE = {}


def draw_icon(image, name, cx, cy, size, color, stroke=None):
    """Line icon centred on (cx, cy), `size` px square, anti-aliased.

    hosts monitor, ports network jack, vulns warning triangle, creds key,
    zombies skull, known stacked records, loot chest, attacks lightning bolt,
    coins coin, level star.
    """
    size = int(size)
    cache_key = (name, size)
    mask = _ICON_MASK_CACHE.get(cache_key)
    if mask is None:

        ss = 4
        S = size * ss
        sw = max(1, int(round((stroke or max(1.5, size / 9.5)) * ss)))
        mask = Image.new("L", (S, S), 0)
        d = ImageDraw.Draw(mask)
        m = sw // 2 + 1
        P = lambda fx_, fy_: (int(S * fx_), int(S * fy_))
        if name == "hosts":
            d.rounded_rectangle((m, int(S * 0.10), S - m, int(S * 0.68)), radius=int(S * 0.08), outline=255, width=sw)
            d.line((S // 2, int(S * 0.68), S // 2, int(S * 0.86)), fill=255, width=sw)
            d.line((int(S * 0.28), int(S * 0.88), int(S * 0.72), int(S * 0.88)), fill=255, width=sw)
        elif name == "ports":
            x0, y0, x1, y1 = m, int(S * 0.16), S - m, int(S * 0.84)
            d.rounded_rectangle((x0, y0, x1, y1), radius=int(S * 0.08), outline=255, width=sw)
            d.rectangle((int(S * 0.36), y1 - int(S * 0.18), int(S * 0.64), y1), outline=255, width=sw)
            for fx_ in (0.32, 0.5, 0.68):
                x = int(S * fx_)
                d.line((x, y0 + int(S * 0.14), x, y0 + int(S * 0.34)), fill=255, width=sw)
        elif name == "vulns":
            pts = [(S // 2, m + int(S * 0.04)), (S - m, S - m - int(S * 0.06)), (m, S - m - int(S * 0.06))]
            d.line(pts + [pts[0]], fill=255, width=sw, joint="curve")
            d.line((S // 2, int(S * 0.38), S // 2, int(S * 0.62)), fill=255, width=sw)
            r = max(sw // 2 + 1, int(S * 0.045))
            d.ellipse((S // 2 - r, int(S * 0.74) - r, S // 2 + r, int(S * 0.74) + r), fill=255)
        elif name == "creds":
            r = int(S * 0.27)
            cxk, cyk = m + r, int(S * 0.42)
            d.ellipse((cxk - r, cyk - r, cxk + r, cyk + r), outline=255, width=sw)
            d.line((cxk + r, cyk, S - m, cyk), fill=255, width=sw)
            d.line((int(S * 0.72), cyk, int(S * 0.72), cyk + int(S * 0.30)), fill=255, width=sw)
            d.line((S - m - sw // 2, cyk, S - m - sw // 2, cyk + int(S * 0.22)), fill=255, width=sw)
        elif name == "attacks":
            pts = [(0.58, 0.06), (0.22, 0.56), (0.48, 0.56), (0.40, 0.94), (0.78, 0.42), (0.52, 0.42), (0.58, 0.06)]
            d.line([P(x, y) for x, y in pts], fill=255, width=sw, joint="curve")
        elif name == "zombies":
            d.ellipse((m, m, S - m, int(S * 0.72)), outline=255, width=sw)
            d.rectangle((int(S * 0.28), int(S * 0.64), int(S * 0.72), S - m), outline=255, width=sw)
            for ex in (0.35, 0.65):
                r = max(sw // 2 + 1, int(S * 0.075))
                d.ellipse((int(S * ex) - r, int(S * 0.40) - r, int(S * ex) + r, int(S * 0.40) + r), fill=255)
        elif name == "known":
            for y in (0.22, 0.50, 0.78):
                r = max(sw // 2 + 1, int(S * 0.055))
                d.ellipse((int(S * 0.13) - r, int(S * y) - r, int(S * 0.13) + r, int(S * y) + r), fill=255)
                d.line((int(S * 0.36), int(S * y), S - m, int(S * y)), fill=255, width=sw)
        elif name == "loot":
            d.rounded_rectangle((m, int(S * 0.22), S - m, int(S * 0.84)), radius=int(S * 0.10), outline=255, width=sw)
            d.line((m, int(S * 0.46), S - m, int(S * 0.46)), fill=255, width=sw)
            d.rectangle((int(S * 0.42), int(S * 0.38), int(S * 0.58), int(S * 0.58)), fill=255)
        elif name == "coins":
            d.ellipse((m, m, S - m, S - m), outline=255, width=sw)
            r = int(S * 0.20)
            d.ellipse((S // 2 - r, S // 2 - r, S // 2 + r, S // 2 + r), outline=255, width=max(1, sw * 2 // 3))
        elif name == "level":
            import math
            pts = []
            for k in range(10):
                ang = -math.pi / 2 + k * math.pi / 5
                rad = 0.48 if k % 2 == 0 else 0.20
                pts.append((int(S * (0.5 + rad * math.cos(ang))), int(S * (0.54 + rad * math.sin(ang)))))
            d.line(pts + [pts[0]], fill=255, width=sw, joint="curve")
        else:
            return
        mask = mask.resize((size, size), Image.LANCZOS)
        _ICON_MASK_CACHE[cache_key] = mask
    x0, y0 = int(round(cx - size / 2)), int(round(cy - size / 2))
    if image.mode == "RGB":
        image.paste(color, (x0, y0), mask)
    else:
        image.paste(0, (x0, y0), mask.point(lambda v: 255 if v > 96 else 0))


def _track_deltas(sd, now=None):
    """Remember each counter between renders; return {key: n} for counts that just went up.

    State is kept in memory on shared_data only (nothing is written to disk). The first
    render, and the first DELTA_WARMUP_S after it, only record a baseline, so counters that
    load in after a restart never show as "+N". A shown +N lasts DELTA_HOLD_S.
    """
    now = _delta_clock() if now is None else now
    st = getattr(sd, "_fb_delta_state", None)
    if st is None:
        st = {"born": now, "last": {}, "shown": {}}
        try:
            sd._fb_delta_state = st
        except Exception:
            return {}
    warm = now - st["born"] < DELTA_WARMUP_S
    for key, *_ in TILES:
        try:
            val = int(getattr(sd, key, 0) or 0)
        except (TypeError, ValueError):
            val = 0
        prev = st["last"].get(key)
        st["last"][key] = val
        if prev is None or warm:
            continue
        if val > prev:
            old = st["shown"].get(key)
            carried = old[0] if old and old[1] > now else 0
            st["shown"][key] = (carried + val - prev, now + DELTA_HOLD_S)
        elif val < prev:
            st["shown"].pop(key, None)
    return {k: d for k, (d, until) in st["shown"].items() if until > now}


def level_progress(sd):
    """Fraction of the way to the next level, from the same rule shared.py levels by
    (level = 1 + points // points_per_level). None when Ragnar has no such value."""
    try:
        ppl = int(getattr(sd, "points_per_level"))
        coins = int(getattr(sd, "coinnbr", 0) or 0)
    except (AttributeError, TypeError, ValueError):
        return None
    if ppl <= 0:
        return None
    return (max(coins, 0) % ppl) / float(ppl)


def _tile_values(sd):
    out = []
    for key, *_ in TILES:
        try:
            out.append(short_stat(int(getattr(sd, key, 0) or 0)))
        except (TypeError, ValueError):
            out.append("0")
    return out


def _fit_font(disp, name, start, floor, fits):
    f = _font(disp, name, start)
    for sz in range(start, floor - 1, -1):
        f = _font(disp, name, sz)
        if fits(f):
            break
    return f


def _draw_tile(disp, image, draw, box, key, label, icon_name, tint, rgb, shared=None):
    """Tall card: label top, icon, number centred below. `shared` = (label_f, num_f)."""
    sd = disp.shared_data
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    try:
        val = int(getattr(sd, key, 0) or 0)
    except (TypeError, ValueError):
        val = 0
    accent = _c(disp, draw, tint) if rgb else 0
    if rgb:
        _rrect(draw, box, CARD_RADIUS, fill=CARD_FILL, outline=CARD_BORDER, width=1)
    else:
        _rrect(draw, box, CARD_RADIUS, outline=0, width=1)
    pad = CARD_PAD
    label_f, num_f = shared
    draw.text((x0 + w / 2, y0 + pad), label, font=label_f, fill=CARD_LABEL if rgb else 0, anchor="mt")
    label_bot = y0 + pad + label_f.size
    icon_size = 16 if h >= 70 else 14
    icon_cy = label_bot + 5 + icon_size / 2
    draw_icon(image, icon_name, x0 + w / 2, icon_cy, icon_size, accent)
    area_top = icon_cy + icon_size / 2 + 2
    area_bot = y1 - pad + 2
    ink = (accent if val > 0 else CARD_ZERO) if rgb else 0
    draw.text((x0 + w / 2, (area_top + area_bot) / 2), short_stat(val), font=num_f, fill=ink, anchor="mm")


def _draw_tile_wide(disp, image, draw, box, key, label, icon_name, tint, rgb, shared=None, isz=20, pad=10,
                   radius=None, mute_zero=False, fit_label=False, delta=0, progress=None, short_label=None,
                   card=True):
    """Wide card for portrait: icon + label left, number right, one line.

    mute_zero (portrait): a zero value dims the 0, its icon and the border to
    ~42% brightness so non-zero counts stand out."""
    sd = disp.shared_data
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    try:
        val = int(getattr(sd, key, 0) or 0)
    except (TypeError, ValueError):
        val = 0
    accent = _c(disp, draw, tint) if rgb else 0
    muted = mute_zero and val == 0
    border = CARD_BORDER
    if mute_zero and rgb and not muted:
        # Live counts: border picks up ~38% of the tile's colour, so the cards that
        # carry information stand apart from the dimmed zero cards.
        border = tuple(int(round(CARD_BORDER[i] + (accent[i] - CARD_BORDER[i]) * PORTRAIT_LIVE_BORDER)) for i in range(3))
    if muted and rgb:
        accent = tuple(int(round(v * PORTRAIT_ZERO_DIM)) for v in accent)
        border = tuple(int(round(CARD_FILL[i] + (CARD_BORDER[i] - CARD_FILL[i]) * PORTRAIT_ZERO_DIM)) for i in range(3))
    if card:
        if rgb:
            _rrect(draw, box, radius or CARD_RADIUS, fill=CARD_FILL, outline=border, width=1)
        else:
            _rrect(draw, box, radius or CARD_RADIUS, outline=0, width=1)
    label_f, num_f = shared
    cy0 = y0 + h / 2 - ((4 if not card else 3) if (progress is not None and rgb) else 0)   # lift the row to leave room for the bar
    draw_icon(image, icon_name, x0 + pad + isz / 2, cy0, isz, accent)
    label_x = x0 + pad + isz + (5 if not card else pad * 0.7)
    delta_w = 0
    delta_f = None
    if delta > 0 and rgb:
        delta_f = _font(disp, "ArialB.TTF", 11)
        delta_w = int(delta_f.getlength("+" + short_stat(delta))) + 5 + 9   # text + gap + arrow
    if fit_label:
        # A longer label (portrait "Known hosts") steps down to the room left
        # beside this tile's own number instead of shrinking every label.
        room = (x1 - pad - num_f.getlength(short_stat(val))) - 5 - delta_w - label_x
        size = int(label_f.size)
        while size > 10 and label_f.getlength(label) > room:
            size -= 1
            label_f = _font(disp, "ArialB.TTF", size)
        if short_label and delta_w and label_f.getlength(label) > room:
            label = short_label       # "+N" is showing and the long label would touch it
            label_f = _font(disp, "ArialB.TTF", int(shared[0].size))
    label_ink = CARD_LABEL
    if muted and rgb:
        label_ink = tuple(int(round(v * PORTRAIT_ZERO_LABEL_DIM)) for v in CARD_LABEL)
    draw.text((label_x, cy0), label, font=label_f, fill=label_ink if rgb else 0, anchor="lm")
    ink = (accent if (val > 0 or muted) else CARD_ZERO) if rgb else 0
    draw.text((x1 - pad, cy0), short_stat(val), font=num_f, fill=ink, anchor="rm")
    if delta_f is not None:
        # "+N" with a small up arrow, just left of the count that went up.
        tx = x1 - pad - num_f.getlength(short_stat(val)) - 5
        draw.text((tx, cy0 + 1), "+" + short_stat(delta), font=delta_f, fill=accent, anchor="rm")
        ax = tx - delta_f.getlength("+" + short_stat(delta)) - 6
        cy = cy0 + 1
        draw.polygon([(ax - 3, cy + 3), (ax + 3, cy + 3), (ax, cy - 3)], fill=accent)
    if progress is not None and rgb:
        # Real progress to the next level (points % points_per_level).
        bx0, bx1 = x0 + pad, x1 - pad
        frac = max(0.0, min(1.0, float(progress)))
        if not card:
            # Open-section portrait layout: row of small segmented blocks under Level.
            n = PORTRAIT_LEVEL_BLOCKS
            bgap = PORTRAIT_LEVEL_BLOCK_GAP
            bh = PORTRAIT_LEVEL_BLOCK_H
            bw = max(3, (bx1 - bx0 - (n - 1) * bgap) // n)
            total_w = n * bw + (n - 1) * bgap
            sx0 = bx0 + max(0, (bx1 - bx0 - total_w) // 2)
            by = y1 - bh - 2
            filled = int(round(frac * n)) if frac > 0 else 0
            if frac > 0 and filled == 0:
                filled = 1
            for i in range(n):
                rx = sx0 + i * (bw + bgap)
                col = PORTRAIT_BAR_FILL if i < filled else PORTRAIT_BAR_TRACK
                draw.rectangle((rx, by, rx + bw - 1, by + bh - 1), fill=col)
        else:
            by = y1 - 9
            draw.rounded_rectangle((bx0, by, bx1, by + 4), radius=2, fill=PORTRAIT_BAR_TRACK)
            fill_w = int(round((bx1 - bx0) * frac))
            if fill_w > 0:
                draw.rounded_rectangle((bx0, by, bx0 + max(fill_w, 5), by + 4), radius=2, fill=_c(disp, draw, "b6"))


def fit_wrapped(disp, text, max_w, max_h, max_lines, name="Creamy.ttf", sizes=(22, 20, 18, 16, 14, 13, 12, 11, 10, 9), leading=4,
                glyph_fallback=None):
    """Largest font whose wrapped text fits max_lines/max_h; else truncate with '…'.

    Returns (font, lines)."""
    text = str(text or "").strip() or "…"
    lines, f = [], None

    def fits_w(font, ls):
        return all(font.getlength(ln) <= max_w for ln in ls)

    # Pass 1: shrink the font until the text fits with whole words only.
    for sz in sizes:
        f = _mixed_font(disp, _font(disp, name, sz), glyph_fallback, sz, text)
        lh = sz + leading
        lines = wrap_words(f, text, max_w)
        if len(lines) <= max_lines and len(lines) * lh <= max_h and fits_w(f, lines):
            return f, lines
    # Pass 2: a single word is wider than the bubble even at the smallest
    # size; hard-break such words, preferring the largest size that fits.
    for sz in sizes:
        f = _mixed_font(disp, _font(disp, name, sz), glyph_fallback, sz, text)
        lh = sz + leading
        lines = wrap_words(f, text, max_w, break_long=True)
        if len(lines) <= max_lines and len(lines) * lh <= max_h and fits_w(f, lines):
            return f, lines
    lines = wrap_words(f, text, max_w, break_long=True)
    cap = max(1, min(max_lines, max_h // (f.size + leading)))
    if len(lines) > cap:
        lines = lines[:cap]
        lines[-1] = clip_text(f, lines[-1] + " …", max_w) if f.getlength(lines[-1] + " …") > max_w else lines[-1] + " …"
    return f, lines


_GLYPH_CACHE = {}
BUBBLE_GLYPH_FALLBACK = "Cartoon.ttf"   # same hand-lettered look as Creamy, but it has every digit



def _balance_two(font, lines):
    """Two-line bubble: move trailing words down so the lines are even (no orphan like '0...')."""
    if len(lines) != 2:
        return lines
    words = (lines[0] + " " + lines[1]).split()
    best, gap = lines, abs(font.getlength(lines[0]) - font.getlength(lines[1]))
    wide = max(font.getlength(lines[0]), font.getlength(lines[1]))
    for i in range(1, len(words)):
        a, b = " ".join(words[:i]), " ".join(words[i:])
        g = abs(font.getlength(a) - font.getlength(b))
        if g < gap and max(font.getlength(a), font.getlength(b)) <= wide:
            best, gap = [a, b], g
    return best

def _balance_n(font, lines):
    """Three-line bubble: even out the line widths (shift words between neighbours)."""
    words = [w for ln in lines for w in ln.split()]
    n = len(lines)
    wide = max(font.getlength(ln) for ln in lines)
    best, best_gap = lines, max(font.getlength(ln) for ln in lines) - min(font.getlength(ln) for ln in lines)
    for i in range(1, len(words) - 1):
        for j in range(i + 1, len(words)):
            cand = [" ".join(words[:i]), " ".join(words[i:j]), " ".join(words[j:])]
            widths = [font.getlength(c) for c in cand]
            if max(widths) <= wide and max(widths) - min(widths) < best_gap:
                best, best_gap = cand, max(widths) - min(widths)
    return best


def _glyph_missing(font, ch):
    """True when font draws nothing for ch (a non-space character)."""
    if ch.isspace():
        return False
    key = (id(font), ch)
    if key not in _GLYPH_CACHE:
        try:
            _GLYPH_CACHE[key] = font.getmask(ch).getbbox() is None
        except Exception:
            _GLYPH_CACHE[key] = False
    return _GLYPH_CACHE[key]


class MixedFont:
    """Creamy for every glyph it has; a same-style fallback only for the ones it lacks.

    Quacks like a PIL font for wrapping (size, getlength); draw() lays the runs
    on one shared baseline. The fallback is scaled so its cap height matches
    the primary font's.
    """

    def __init__(self, primary, fallback):
        self.primary, self.fallback = primary, fallback
        self.size = primary.size
        self.ascent = primary.getmetrics()[0]

    def _runs(self, text):
        runs = []
        for ch in text:
            f = self.fallback if _glyph_missing(self.primary, ch) else self.primary
            if runs and runs[-1][0] is f:
                runs[-1][1] += ch
            else:
                runs.append([f, ch])
        return runs

    def getlength(self, text):
        return sum(f.getlength(t) for f, t in self._runs(text))

    def draw(self, draw, xy, text, fill, anchor="la"):
        x, y = xy
        if anchor[0] == "m":
            x -= self.getlength(text) / 2
        base = y + self.ascent
        for f, t in self._runs(text):
            draw.text((x, base), t, font=f, fill=fill, anchor="ls")
            x += f.getlength(t)


def _mixed_font(disp, primary, fallback_name, size, text):
    """MixedFont when the text needs glyphs the primary lacks, else primary unchanged."""
    if not fallback_name or not any(_glyph_missing(primary, ch) for ch in set(text or "")):
        return primary
    fb = _font(disp, fallback_name, size)
    # Match digit heights: compare the digit 2, which both fonts draw.
    try:
        ph = primary.getbbox("2", anchor="ls")
        fh = fb.getbbox("2", anchor="ls")
        scale = (ph[3] - ph[1]) / float(fh[3] - fh[1])
        fb = _font(disp, fallback_name, max(8, int(round(size * scale))))
    except Exception:
        pass
    return MixedFont(primary, fb)


def font_lacks_glyphs(disp, name, text):
    """True when the font draws nothing for some non-space character of text.

    Creamy.ttf has no glyphs for the digits 0, 1, 3, 5 and 7, so a comment such
    as "count the bits... 1, 0, 1, 0..." showed as "... , , , ...".
    """
    f = _font(disp, name, 24)
    for ch in set(text or ""):
        if ch.isspace():
            continue
        key = (name, ch)
        if key not in _GLYPH_CACHE:
            try:
                _GLYPH_CACHE[key] = f.getmask(ch).getbbox() is None
            except Exception:
                _GLYPH_CACHE[key] = False
        if _GLYPH_CACHE[key]:
            return True
    return False


def _draw_bubble(disp, draw, box, rgb, tail="left", max_lines=2, font_name="Creamy.ttf", sizes=None,
                 align="left", min_h=30, tail_x=None, pad_y=None, leading=4, glyph_fallback=None, balance=False, tail_outline=False, pad_x=10, attempts=None):
    sd = disp.shared_data
    x0, y0, x1, y1 = box
    if y1 - y0 < min_h:
        return
    bg = BUBBLE_BG if rgb else 1
    _rrect(draw, box, 12, fill=bg, outline=_c(disp, draw, "frame"), width=2)
    try:
        if tail == "left":
            ty = (y0 + y1) // 2
            draw.polygon([(x0 + 2, ty - 10), (x0 - 12, ty + 2), (x0 + 2, ty + 12)], fill=bg)
        elif tail == "down":
            tx = int(tail_x) if tail_x is not None else x0 + int((x1 - x0) * 0.62)
            draw.polygon([(tx - 9, y1 - 2), (tx + 1, y1 + 10), (tx + 9, y1 - 2)], fill=bg)
            if tail_outline and rgb:
                # Portrait: the tail carries the bubble's outline (two slanted edges) and
                # opens the bottom border, so it reads as part of the bubble.
                edge = _c(disp, draw, "frame")
                draw.line([(tx - 9, y1 - 2), (tx + 1, y1 + 10), (tx + 9, y1 - 2)], fill=edge, width=2, joint="curve")
                draw.line((tx - 8, y1 - 1, tx + 8, y1 - 1), fill=bg, width=3)
    except Exception:
        pass
    pad = pad_x
    if pad_y is None:
        pad_y = pad
    kw = {"sizes": sizes} if sizes else {}
    says = getattr(sd, "ragnarsays", "")
    # glyph_fallback (portrait only): draw just the characters Creamy lacks (digits
    # 0 1 3 5 7) in a same-style font; the rest of the bubble stays Creamy.
    def fit(n_lines, size_list):
        return fit_wrapped(disp, says, (x1 - x0) - 2 * pad, (y1 - y0) - 2 * pad_y + 2, n_lines,
                           name=font_name, leading=leading, glyph_fallback=glyph_fallback, sizes=size_list)

    if attempts:
        squash = "".join(str(says or "").split())
        for n_lines, size_list in attempts:
            f, lines = fit(n_lines, size_list)
            if "".join("".join(lines).split()) == squash:   # whole text shown, nothing cut off
                break
    else:
        f, lines = fit_wrapped(disp, says, (x1 - x0) - 2 * pad,
                               (y1 - y0) - 2 * pad_y + 2, max_lines, name=font_name, leading=leading,
                               glyph_fallback=glyph_fallback, **kw)
    if balance:
        lines = _balance_two(f, lines)
    if balance and len(lines) == 3:
        lines = _balance_n(f, lines)
    ink = BUBBLE_INK if rgb else 0
    lh = f.size + leading
    y = (y0 + y1) / 2 - len(lines) * lh / 2
    for line in lines:
        if isinstance(f, MixedFont):
            f.draw(draw, (((x0 + x1) / 2) if align == "center" else x0 + pad, y), line, ink,
                   "ma" if align == "center" else "la")
        elif align == "center":
            draw.text(((x0 + x1) / 2, y), line, font=f, fill=ink, anchor="ma")
        else:
            draw.text((x0 + pad, y), line, font=f, fill=ink)
        y += lh


def _break_long_word(font, word, max_w):
    """Split a single word wider than max_w into chunks that fit (hard break)."""
    if font.getlength(word) <= max_w:
        return [word]
    chunks, cur = [], ""
    for ch in word:
        if cur and font.getlength(cur + ch) > max_w:
            chunks.append(cur)
            cur = ch
        else:
            cur += ch
    if cur:
        chunks.append(cur)
    return chunks


def wrap_words(font, text, max_w, break_long=False):
    words = str(text or "").split()
    if break_long:
        words = [c for w in words for c in _break_long_word(font, w, max_w)]
    lines, cur = [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if font.getlength(trial) <= max_w:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


# ---------------------------------------------------------------- pages

def _hdr(facts_cache):
    return facts_cache.get("header") if facts_cache else {}


def _net(facts_cache):
    return facts_cache.get("network") if facts_cache else {}


def _quiet_badge_width(disp, label, max_w):
    size = PORTRAIT_QUIET_FONT
    f = _font(disp, "ArialB.TTF", size)
    while size > 7 and f.getlength(label) > max_w - PORTRAIT_QUIET_PAD:
        size -= 1
        f = _font(disp, "ArialB.TTF", size)
    if f.getlength(label) > max_w - PORTRAIT_QUIET_PAD:
        label = clip_text(f, label, max_w - PORTRAIT_QUIET_PAD)
    return min(max_w, int(round(f.getlength(label))) + PORTRAIT_QUIET_PAD)


def _draw_quiet_badge(disp, draw, label, right, top, max_w, rgb):
    """Tiny muted badge, right-aligned at right, top at top. Returns its width."""
    size = PORTRAIT_QUIET_FONT
    f = _font(disp, "ArialB.TTF", size)
    while size > 7 and f.getlength(label) > max_w - PORTRAIT_QUIET_PAD:
        size -= 1
        f = _font(disp, "ArialB.TTF", size)
    if f.getlength(label) > max_w - PORTRAIT_QUIET_PAD:
        label = clip_text(f, label, max_w - PORTRAIT_QUIET_PAD)
    w = min(max_w, int(round(f.getlength(label))) + PORTRAIT_QUIET_PAD)
    x0 = right - w
    box = (x0, top, right, top + PORTRAIT_QUIET_H - 1)
    if rgb:
        _rrect(draw, box, 4, fill=PORTRAIT_QUIET_FILL, outline=PORTRAIT_QUIET_BORDER, width=1)
        ink = PORTRAIT_QUIET_TEXT
    else:
        _rrect(draw, box, 4, outline=1, width=1)
        ink = 1
    draw.text(((x0 + right) / 2, top + (PORTRAIT_QUIET_H - 1) / 2), label, font=f, fill=ink, anchor="mm")
    return w


PORTRAIT_UNIFIED_FOOTER_H = 46   # 2-row unified bottom block (portrait dashboard): network row, divider, status row
PAGE_DOT = 6                    # filled (current page) dot diameter
PAGE_RING = 8                   # hollow ring for the other pages (each dot takes one PAGE_RING slot)
PAGE_DOT_GAP = 4
PORTRAIT_DOT_OFF = (146, 154, 166)
# Portrait dashboard stats: open sections (no pill grid), 2 columns with a faint centre vertical divider.
#   FINDINGS: Alive/Known, Ports/Vulns, Loot/Creds
#   ACTIVITY: Zombies/Attacks
#   PROGRESS: Coins/Level (+ segmented level-progress blocks)
PORTRAIT_SECTIONS = (
    ("FINDINGS", ("targetnbr", "networkkbnbr", "portnbr", "vulnnbr", "datanbr", "crednbr")),
    ("ACTIVITY", ("zombiesnbr", "attacksnbr")),
    ("PROGRESS", ("coinnbr", "levelnbr")),
)
PORTRAIT_TILE_GROUPS = tuple(keys for _, keys in PORTRAIT_SECTIONS)
PORTRAIT_SECTION_TITLE = (138, 144, 154)   # muted centred section headings (FINDINGS, ACTIVITY, PROGRESS)
PORTRAIT_COL_DIVIDER = (46, 52, 62)        # faint vertical divider between the two stat columns
PORTRAIT_STATS_BAND_H = 208                # keeps Freydis / band rule fixed when stats tighten
PORTRAIT_STATS_INSET_X = 24                # pull the two stat columns slightly inward so labels sit closer to values
PORTRAIT_STATS_COL_GAP = 8                 # half-gap around centre vertical divider
PORTRAIT_SECTION_H = 12                    # tight section title band height
PORTRAIT_SECTION_GAP = 5                   # tight vertical space between sections
PORTRAIT_OPEN_ROW_H = 23                   # tight open stat row height
PORTRAIT_PROGRESS_ROW_H = 29               # tight row for Coins | Level + segmented block bar
PORTRAIT_LEVEL_BLOCKS = 18                 # segmented Level bar block count
PORTRAIT_LEVEL_BLOCK_GAP = 2               # gap between Level blocks
PORTRAIT_LEVEL_BLOCK_H = 4                 # height of each Level block
PORTRAIT_BAR_FILL = (220, 224, 232)        # filled Level blocks (light silver/white)
PORTRAIT_BAR_TRACK = (66, 72, 84)          # empty Level blocks (dark grey, visible as slots on black)
PORTRAIT_GROUP_GAP = 11                    # kept for compatibility
PORTRAIT_ZERO_LABEL_DIM = 0.74             # zero-value label steps back while staying above 4.5:1
# "+N" beside a count that just went up. Previous counts live in process memory on shared_data.
DELTA_HOLD_S = 45.0
DELTA_WARMUP_S = 30.0           # ignore the counters loading in right after a start
_delta_clock = time.monotonic


def _state_mode_chips(disp, draw, state_label, mode_label, x0, cy, max_right, rgb, state_tint, mode_tint):
    """Idle/Scanning chip (filled) and AUTO/MANUAL chip (outline), side by side.

    Both share one height and one width (fixed to the widest of Scanning, MANUAL
    and AUTO) so state and mode read together. A long status takes the room that is left, clipped
    with an ellipsis, so the mode chip never gets pushed off the rail. Returns
    the right edge of the mode chip.
    """
    m = PORTRAIT_CHIP_METRICS
    pad = m[2]
    f = _font(disp, "ArialB.TTF", m[0])

    def wid(text):
        return int(f.getlength(text) + pad)

    # One width for both chips, fixed across Idle/Scanning/AUTO/MANUAL so
    # nothing shifts when the state changes; only a longer status grows it.
    base = max(wid("Scanning"), wid("MANUAL"), wid(mode_label))
    room = max_right - x0 - PORTRAIT_CHIP_GAP - base
    state_w = max(base, min(wid(state_label), room))
    if wid(state_label) > state_w:
        state_label = clip_text(f, state_label, state_w - pad)
    mode_w = base
    mx = x0 + state_w + PORTRAIT_CHIP_GAP
    bottom = int(round(cy + PORTRAIT_CHIP_H / 2)) + 2
    _draw_chip(disp, draw, state_label, state_tint, x0 + state_w / 2, bottom, state_w + 4, rgb, m, fixed_w=state_w)
    _draw_chip(disp, draw, mode_label, mode_tint, mx + mode_w / 2, bottom, mode_w + 4, rgb, m, outline=True, fixed_w=mode_w)
    return mx + mode_w


def draw_page_dots(draw, right, cy, idx, total, on, off):
    """Small page indicator: the current page is a filled dot, the others larger hollow rings
    (shape, not just colour). Returns its left edge."""
    slot, gap = PAGE_RING, PAGE_DOT_GAP
    left = int(right - (total * slot + (total - 1) * gap))
    x = left
    for n in range(total):
        if n == idx - 1:
            m = (slot - PAGE_DOT) // 2
            draw.ellipse((x + m, int(cy - PAGE_DOT // 2), x + m + PAGE_DOT, int(cy + PAGE_DOT // 2)), fill=on)
        else:
            draw.ellipse((x, int(cy - slot // 2), x + slot, int(cy + slot // 2)), outline=off, width=1)
        x += slot + gap
    return left


def draw_portrait_unified_footer(disp, draw, W, H, page, net, hdr, rgb, state_label, mode_label,
                                 state_tint="good", mode_tint="b5"):
    """Portrait dashboard: one bottom block, two rows.

    Row 1: TS chip + dashboard URL (left), page dots + clock (right).
    A thin divider, then row 2: the state chip (filled) and mode chip (outline) side by
    side, with the Wi-Fi name and signal bars (and battery when one is read) on the right.
    Returns the block's top y.
    """
    net = net or {}
    hdr = hdr or {}
    inset = PP_AVATAR_INSET
    top = H - PORTRAIT_UNIFIED_FOOTER_H
    draw.line((inset, top, W - inset, top), fill=_c(disp, draw, "frame"))
    f = _font(disp, "ArialB.TTF", 13)
    ink, dim = _c(disp, draw, "ink"), _c(disp, draw, "dim")
    bright = PORTRAIT_FOOTER_TEXT if rgb else ink
    ip = net.get("lan_ip") or ""
    url = f"{ip}:8000" if ip else "no network"
    stamp = _local_now().strftime("%I:%M %p").lstrip("0")
    idx = PAGES.index(page) + 1 if page in PAGES else 1

    # Row 1
    y1 = top + 11
    stamp_w = f.getlength(stamp)
    draw.text((W - inset, y1), stamp, font=f, fill=bright, anchor="rm")
    dots_left = draw_page_dots(draw, W - inset - stamp_w - 10, y1, idx, len(PAGES),
                               ink if not rgb else bright, PORTRAIT_DOT_OFF if rgb else dim)
    ts_on = bool(net.get("tailscale_ip"))
    chip_f = _font(disp, "ArialB.TTF", 11)
    url_w = f.getlength(url)
    left1 = inset
    # Say "Tailscale" in full when it fits beside the whole URL. If it does not, an up badge is
    # dropped (the IP stays) and a down one shortens to "TS off" so the problem is still visible.
    for chip in (("Tailscale",) if ts_on else ("Tailscale off", "TS off")):
        cw = int(chip_f.getlength(chip) + 10)
        if inset + cw + 8 + url_w <= dots_left - 10:
            _rrect(draw, (inset, y1 - 8, inset + cw, y1 + 8), 5, fill=_c(disp, draw, "good" if ts_on else "bad"))
            draw.text((inset + cw / 2, y1), chip, font=chip_f, fill=(0, 0, 0), anchor="mm")
            left1 = inset + cw + 8
            break
    else:
        if not ts_on:
            chip = "TS off"
            cw = int(chip_f.getlength(chip) + 10)
            _rrect(draw, (inset, y1 - 8, inset + cw, y1 + 8), 5, fill=_c(disp, draw, "bad"))
            draw.text((inset + cw / 2, y1), chip, font=chip_f, fill=(0, 0, 0), anchor="mm")
            left1 = inset + cw + 8
    draw.text((left1, y1), clip_text(f, url, dots_left - 10 - left1), font=f,
              fill=_c(disp, draw, "b5") if ip else dim, anchor="lm")

    # Thin divider: the network row above, the status row below.
    rule_y = top + 23
    draw.line((inset, rule_y, W - inset, rule_y), fill=PORTRAIT_FOOTER_RULE if rgb else dim)

    # Row 2
    y2 = top + 34
    x = W - inset
    bat = hdr.get("battery_pct")
    if bat is not None:
        used = int(f.getlength(f"{int(round(bat))}%")) + 30
        x -= used
        col = "good" if (hdr.get("charging") or bat > 30) else ("warn" if bat > 15 else "bad")
        draw_battery(draw, x, y2 - 5, bat, hdr.get("charging"), _c(disp, draw, col), _c(disp, draw, "frame"), ink, f)
        x -= 8
    ssid = hdr.get("ssid") or net.get("ssid") or ""
    lvl = wifi_level(hdr.get("dbm")) if hdr.get("dbm") is not None else None
    if lvl is None and ssid:
        lvl = 2
    if lvl is not None or ssid:
        x -= 19
        draw_wifi_bars(draw, x, y2 + 6, lvl or 0, _c(disp, draw, "good"), _c(disp, draw, "frame"))
        x -= 8
    chips_right = _state_mode_chips(disp, draw, state_label, mode_label, inset, y2, x - 60, rgb,
                                    state_tint, mode_tint)
    if ssid:
        room = x - chips_right - 10
        if room >= 30:
            draw.text((x, y2), clip_text(f, ssid, room), font=f, fill=bright, anchor="rm")
    return top



PORTRAIT_MODE_SLEEPING = (216, 180, 254)   # purple-300 (#D8B4FE)
PORTRAIT_MODE_MANUAL = (255, 176, 60)      # orange (b24 / orange-400)
PORTRAIT_MODE_AUTO = (90, 235, 130)        # green (good / green-400)
PORTRAIT_STAT_LABEL = (212, 216, 224)      # crisp light label in top stats card
PORTRAIT_CARD_DIVIDER = (52, 55, 61)       # subtle column divider inside stats card

_STATIC_ICON_CACHE = {}
_SLEEP_ICON_CACHE = None

_SLEEP_ICON_GRID = (
    ".......####.......",
    "....##########....",
    "...###......###...",
    "..##..........##..",
    ".##.....###....##.",
    ".##....###.....##.",
    ".#....###.......#.",
    "##...###........##",
    "##...###........##",
    "##...###........##",
    "##....###.......##",
    ".#....####..#...#.",
    ".##....######..##.",
    ".##.....####...##.",
    "..##..........##..",
    "...###......###...",
    "....##########....",
    ".......####.......",
)


def _sleep_mode_icon():
    """18x18 circled crescent moon matching auto.bmp / manual.bmp."""
    global _SLEEP_ICON_CACHE
    if _SLEEP_ICON_CACHE is None:
        img = Image.new("L", (18, 18), 255)
        px = img.load()
        for y, row in enumerate(_SLEEP_ICON_GRID):
            for x, ch in enumerate(row):
                if ch == "#":
                    px[x, y] = 0
        _SLEEP_ICON_CACHE = img
    return _SLEEP_ICON_CACHE


def _resource_roots(disp):
    roots = []
    sd = getattr(disp, "shared_data", None)
    for cand in (
        getattr(sd, "static_dir", None),
        getattr(sd, "resources_dir", None),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources"),
        "/home/ragnar/Ragnar/resources",
    ):
        if cand and os.path.isdir(cand):
            roots.append(cand)
    return roots


def _load_static_icon(disp, name):
    """Load a Ragnar pixel BMP from resources/images/static/<name>.bmp (cached)."""
    if name in _STATIC_ICON_CACHE:
        return _STATIC_ICON_CACHE[name]
    fn = f"{name}.bmp"
    for root in _resource_roots(disp):
        for path in (os.path.join(root, fn), os.path.join(root, "images", "static", fn)):
            if os.path.isfile(path):
                try:
                    im = Image.open(path).convert("L")
                    _STATIC_ICON_CACHE[name] = im
                    return im
                except Exception:
                    pass
    _STATIC_ICON_CACHE[name] = None
    return None


_FULL_BODY_AVATAR_CACHE = {}


def _load_full_body_avatar(disp, box):
    """Load and LANCZOS-scale the full-body portrait avatar for box (cached)."""
    x0, y0, x1, y1 = box
    max_w, max_h = (x1 - x0) - 4, (y1 - y0)
    key = (max_w, max_h)
    if key in _FULL_BODY_AVATAR_CACHE:
        return _FULL_BODY_AVATAR_CACHE[key]
    raw = None
    for root in _resource_roots(disp):
        for path in (
            os.path.join(root, "images", "status", "woman", "full_body.png"),
            os.path.join(root, "status", "woman", "full_body.png"),
            os.path.join(root, "full_body.png"),
        ):
            if os.path.isfile(path):
                try:
                    raw = _trim_sprite(Image.open(path).convert("RGBA"))
                    break
                except Exception:
                    raw = None
        if raw is not None:
            break
    if raw is None:
        return None
    ratio = min(max_w / float(max(raw.width, 1)), max_h / float(max(raw.height, 1)))
    nw = max(1, int(round(raw.width * ratio)))
    nh = max(1, int(round(raw.height * ratio)))
    scaled = raw.resize((nw, nh), Image.LANCZOS)
    _FULL_BODY_AVATAR_CACHE[key] = scaled
    return scaled


def _draw_full_body_avatar(disp, image, sd, box, rgb):
    """Paste full-body Freydis into the portrait hero box; fall back to _draw_avatar."""
    if rgb:
        sprite = _load_full_body_avatar(disp, box)
        if sprite is not None:
            x0, y0, x1, y1 = box
            sx = x0 + ((x1 - x0) - sprite.width) // 2
            sy = y1 - sprite.height
            image.paste(sprite, (sx, sy), sprite)
            return sy
    return _draw_avatar(image, sd, box, rgb, align="bottom")


def _load_status_icon(disp, sd):
    """Return the active Ragnar status BMP (e.g. IDLE.bmp house icon)."""
    img = getattr(sd, "ragnarstatusimage", None)
    if img is not None and hasattr(img, "convert"):
        return img
    cache_key = "__status_IDLE__"
    if cache_key in _STATIC_ICON_CACHE:
        return _STATIC_ICON_CACHE[cache_key]
    for root in _resource_roots(disp):
        for path in (
            os.path.join(root, "images", "status", "IDLE", "IDLE.bmp"),
            os.path.join(root, "status", "IDLE", "IDLE.bmp"),
        ):
            if os.path.isfile(path):
                try:
                    im = Image.open(path).convert("L")
                    _STATIC_ICON_CACHE[cache_key] = im
                    return im
                except Exception:
                    pass
    _STATIC_ICON_CACHE[cache_key] = None
    return None



# --- AI high-fidelity symbols (approved 2026-12-23) ---
_AI_ICON_CACHE = {}
_AI_ICON_FILES = {
    "target": "target.png", "networkkb": "networkkb.png", "port": "port.png",
    "vuln": "vuln.png", "data": "data.png", "cred": "cred.png",
    "gold": "gold.png", "level": "level.png", "zombie": "zombie.png",
    "attacks": "attacks.png", "sleep": "sleep.png", "house": "house.png",
}

def _load_ai_icon(disp, name):
    if name in _AI_ICON_CACHE:
        return _AI_ICON_CACHE[name]
    fn = _AI_ICON_FILES.get(name)
    im = None
    if fn:
        for root in _resource_roots(disp):
            for path in (os.path.join(root, "images", "ai_symbols", fn),
                         os.path.join(root, "ai_symbols", fn)):
                if os.path.isfile(path):
                    try:
                        im = Image.open(path).convert("RGBA")
                        break
                    except Exception:
                        pass
            if im is not None:
                break
    _AI_ICON_CACHE[name] = im
    return im


def _paste_ai_icon(image, icon, cx, cy, box_w, box_h):
    """Paste a full-color AI symbol fitted inside box_w x box_h, centered on (cx, cy)."""
    if icon is None:
        return False
    s = min(box_w / icon.width, box_h / icon.height)
    nw, nh = max(1, int(round(icon.width * s))), max(1, int(round(icon.height * s)))
    ic = icon.resize((nw, nh), Image.LANCZOS)
    pos = (int(round(cx - nw / 2.0)), int(round(cy - nh / 2.0)))
    base = image.convert("RGBA")
    base.alpha_composite(ic, pos)
    if image.mode == "RGBA":
        image.paste(base)
    else:
        image.paste(base.convert(image.mode))
    return True


def _paste_symbol(image, art, cx, cy, color, rgb, size=None):
    """Paste a dark-ink-on-white BMP symbol tinted to color with transparent bg."""
    if art is None:
        return False
    gray = art.convert("L")
    if size is not None and gray.size != size:
        gray = gray.resize(size, Image.NEAREST)
    # Threshold off-white corners (240..255 in some BMPs) to 0 alpha so no box appears.
    mask = gray.point(lambda v: 0 if v >= 220 else min(255, int((255 - v) * 1.25)))
    w, h = gray.size
    pos = (int(round(cx - w / 2.0)), int(round(cy - h / 2.0)))
    if rgb and color != 0:
        image.paste(color, pos, mask=mask)
    else:
        image.paste(0, pos, mask=mask)
    return True


def _automation_enabled(sd) -> bool:
    """Match webapp_modern.is_orchestrator_running()."""
    ragnar_inst = getattr(sd, "ragnar_instance", None)
    if ragnar_inst is not None:
        orch = getattr(ragnar_inst, "orchestrator_thread", None)
        if orch is not None and getattr(orch, "is_alive", lambda: False)():
            return not bool(getattr(sd, "orchestrator_should_exit", False))
        return False
    if hasattr(sd, "automation_enabled"):
        return bool(getattr(sd, "automation_enabled"))
    return not bool(getattr(sd, "orchestrator_should_exit", False))


def _dashboard_mode(sd):
    """Return (label, icon_key, color_rgb) matching the web dashboard:
    Sleeping when automation is disabled, Manual when manual_mode, else Auto."""
    if not _automation_enabled(sd):
        return ("SLEEPING", "sleep", PORTRAIT_MODE_SLEEPING)
    if bool(getattr(sd, "manual_mode", False)):
        return ("MANUAL", "manual", PORTRAIT_MODE_MANUAL)
    return ("AUTO", "auto", PORTRAIT_MODE_AUTO)


# ---------------------------------------------------------------- portrait layout C
# Arron 2026-12-23: approved "refined C" portrait layout for the 320x480 TFT.
#   all pages: sharp knot corners inset 4 px, knotwork band (finished rounded
#     ends) at y=79..90, warm gold card outlines, no short gold accent ticks.
#   Dashboard: gold name + compact status strip, band ABOVE the speech bubble,
#     bubble tail pointing down at Freydis, centred Freydis with six gold-outlined
#     stat badges (three per side), recon row at the bottom, centred page dots.
#   Network/System: centred gold title + subtitle pill, cards, footer
#     "FREYDIS" + dots + Wi-Fi bars + battery between the bottom corners.
VIKINGC_CARD = (18, 17, 22)
VIKINGC_BORDER = (84, 70, 42)
VIKINGC_GOLD = (255, 200, 90)
VIKINGC_GOLD_DIM = (185, 145, 68)
VIKINGC_INK = (238, 238, 230)
VIKINGC_DIM = (146, 152, 166)
VIKINGC_MUTED = (102, 108, 122)
VIKINGC_DIV = (54, 48, 36)
VIKINGC_BUBBLE_BG = (214, 214, 204)
VIKINGC_BUBBLE_EDGE = (135, 138, 132)
VIKINGC_DOT_OFF = (115, 120, 132)
_VIKINGC_ART_CACHE = {}


def _vikingc_asset(disp, name):
    key = ("asset", name)
    if key in _VIKINGC_ART_CACHE:
        return _VIKINGC_ART_CACHE[key]
    im = None
    for root in _resource_roots(disp):
        for path in (os.path.join(root, "images", "viking", name), os.path.join(root, "viking", name)):
            if os.path.isfile(path):
                try:
                    im = Image.open(path).convert("RGBA")
                    break
                except Exception:
                    im = None
        if im is not None:
            break
    _VIKINGC_ART_CACHE[key] = im
    return im


def _vikingc_corner(disp, size, orient):
    key = ("corner", size, orient)
    if key not in _VIKINGC_ART_CACHE:
        raw = _vikingc_asset(disp, "corner-bl.png")
        c = None
        if raw is not None:
            w = max(1, int(round(raw.width * size / raw.height)))
            c = raw.resize((w, size), Image.LANCZOS)
            if orient in ("br", "tr"):
                c = c.transpose(Image.FLIP_LEFT_RIGHT)
            if orient in ("tl", "tr"):
                c = c.transpose(Image.FLIP_TOP_BOTTOM)
        _VIKINGC_ART_CACHE[key] = c
    return _VIKINGC_ART_CACHE[key]


def _vikingc_band(disp, W, height=11, margin=6, n=6):
    key = ("band", W, height, margin, n)
    if key not in _VIKINGC_ART_CACHE:
        src = _vikingc_asset(disp, "border.png")
        out = None
        if src is not None:
            m = src.crop((6, 14, 426, 105))
            m = m.crop(m.getbbox())
            mw = int(round(m.width * height / m.height))
            ms = m.resize((mw, height), Image.LANCZOS)
            strip = Image.new("RGBA", (mw * n, height), (0, 0, 0, 0))
            for i in range(n):
                strip.alpha_composite(ms, (i * mw, 0))
            strip = strip.resize((W - 2 * margin, height), Image.LANCZOS)
            out = Image.new("RGBA", (W, height), (0, 0, 0, 0))
            out.alpha_composite(strip, (margin, 0))
        _VIKINGC_ART_CACHE[key] = out
    return _VIKINGC_ART_CACHE[key]


def _vikingc_ornaments(disp, image, W, H):
    """Composite the four inset corner knots and the knotwork band on top."""
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    inset, size = 4, 30
    for orient in ("tl", "tr", "bl", "br"):
        c = _vikingc_corner(disp, size, orient)
        if c is None:
            continue
        x = inset if orient in ("tl", "bl") else W - inset - c.width
        y = inset if orient in ("tl", "tr") else H - inset - c.height
        layer.alpha_composite(c, (x, y))
    band = _vikingc_band(disp, W)
    if band is not None:
        layer.alpha_composite(band, (0, 79))
    base = image.convert("RGBA")
    base.alpha_composite(layer)
    image.paste(base.convert(image.mode))


def _vikingc_dots(draw, cx, cy, active_idx, total=3):
    sp = 11
    start = cx - ((total - 1) * sp) / 2.0
    for i in range(total):
        x = start + i * sp
        if i == active_idx:
            draw.ellipse((x - 3.5, cy - 3.5, x + 3.5, cy + 3.5), fill=VIKINGC_GOLD)
        else:
            draw.ellipse((x - 3, cy - 3, x + 3, cy + 3), outline=VIKINGC_DOT_OFF, width=1)


def _vikingc_short_name(disp):
    sd = disp.shared_data
    cfg = getattr(sd, "config", None) or {}
    full = " ".join(str(cfg.get("mesh_viking_name") or "").split()).upper()
    if cfg.get("mesh_enabled") and full:
        return full.split()[0]
    return _title(disp)


def _vikingc_footer(disp, draw, W, H, page_idx, hdr, net):
    """Network/System footer: FREYDIS left, dots centre, Wi-Fi bars + battery right."""
    hdr = hdr or {}
    net = net or {}
    f = _font(disp, "Viking.TTF", 14, fallback="Arial.ttf")
    draw.text((48, 462), clip_text(f, _vikingc_short_name(disp), 100), font=f, fill=VIKINGC_GOLD, anchor="lm")
    _vikingc_dots(draw, W // 2, 462, page_idx)
    ssid = hdr.get("ssid") or net.get("ssid") or ""
    lvl = wifi_level(hdr.get("dbm"))
    if lvl is None and ssid:
        lvl = 2
    x = 198
    for i in range(4):
        bh = 4 + i * 3
        bx = x + i * 4
        on = lvl is not None and i < lvl
        draw.rectangle((bx, 468 - bh, bx + 2, 468), fill=_c(disp, draw, "good") if on else (55, 62, 74))
    pct = hdr.get("battery_pct")
    if pct is None:
        return
    pct = max(0.0, min(100.0, float(pct)))
    bx = 220
    draw.rounded_rectangle((bx, 457, bx + 20, 467), radius=2, outline=VIKINGC_INK, width=1)
    draw.rectangle((bx + 20, 460, bx + 22, 464), fill=VIKINGC_INK)
    fw = max(2, int(round(16 * pct / 100.0)))
    col = _c(disp, draw, "good") if pct >= 30 else (_c(disp, draw, "warn") if pct >= 15 else _c(disp, draw, "bad"))
    draw.rectangle((bx + 2, 459, bx + 2 + fw, 465), fill=col)
    draw.text((bx + 26, 462), f"{int(round(pct))}%", font=_font(disp, "ArialB.TTF", 12), fill=VIKINGC_INK, anchor="lm")


_VIKINGC_COLORS = {
    "ink": (238, 238, 230), "dim": (146, 152, 166), "gold": (255, 200, 90),
    "b24": (255, 176, 60), "b5": (60, 210, 255), "b6": (205, 135, 255),
    "wifi": (90, 235, 130), "ble": (95, 160, 255), "good": (90, 235, 130),
    "warn": (255, 190, 70), "bad": (255, 95, 85), "teal": (80, 220, 200),
    "pink": (255, 125, 175),
}


def _vikingc_color(key):
    return _VIKINGC_COLORS.get(key, _VIKINGC_COLORS["ink"])


def _vikingc_paste_ai(image, icon, cx, cy, box_w, box_h):
    """Same placement as the approved preview generator (alpha_composite on RGBA)."""
    s = min(box_w / icon.width, box_h / icon.height)
    nw, nh = max(1, int(round(icon.width * s))), max(1, int(round(icon.height * s)))
    ic = icon.resize((nw, nh), Image.LANCZOS)
    base = image.convert("RGBA")
    base.alpha_composite(ic, (int(round(cx - nw / 2.0)), int(round(cy - nh / 2.0))))
    image.paste(base.convert(image.mode))


# Full-body pose frames (woman/fullbody/<name>.png) share one 1864x1636 canvas with
# full_body.png placed at (420, 60). One fixed scale and one fixed placement are used
# for every frame, derived from full_body.png exactly as the static avatar is drawn,
# so no frame is cropped or fitted to its own bounds.
_VIKINGC_FB_OFFSET = (420, 60)


def _vikingc_frame_name(sd):
    """Basename (no extension) of the status frame the screen currently shows, or None.

    Real Ragnar keeps the colour twin's path in imagegen.info['ragnar_color_path'];
    the preview stub sets imagegen to the colour sprite itself, so fall back to the
    image's own filename.
    """
    frame = getattr(sd, "imagegen", None)
    if frame is None:
        return None
    path = None
    try:
        path = getattr(frame, "info", {}).get("ragnar_color_path")
    except Exception:
        path = None
    if not path:
        path = getattr(frame, "filename", None)
    if not path:
        return None
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    return os.path.splitext(os.path.basename(str(path)))[0] or None


def _vikingc_find(disp, *parts):
    for root in _resource_roots(disp):
        for pre in (("images", "status", "woman"), ("status", "woman")):
            path = os.path.join(root, *pre, *parts)
            if os.path.isfile(path):
                return path
    return None


def _vikingc_pose_sprite(disp, name):
    """Scaled full-body pose frame and its paste position, or None if unavailable."""
    key = ("pose", name)
    if key in _VIKINGC_ART_CACHE:
        return _VIKINGC_ART_CACHE[key]
    result = None
    try:
        pose_path = _vikingc_find(disp, "fullbody", name + ".png")
        fb_path = _vikingc_find(disp, "full_body.png")
        if pose_path and fb_path:
            fb = Image.open(fb_path).convert("RGBA")
            bb = fb.getbbox() or (0, 0, fb.width, fb.height)
            x0, y0, x1, y1 = 76, 198, 244, 386
            bw, bh = bb[2] - bb[0], bb[3] - bb[1]
            sc = min((x1 - x0) / bw, (y1 - y0) / bh)
            nw, nh = max(1, int(round(bw * sc))), max(1, int(round(bh * sc)))
            px = x0 + (x1 - x0 - nw) // 2
            py = y1 - nh
            fr = Image.open(pose_path).convert("RGBA")
            W, H = fr.size
            sw, sh = max(1, int(round(W * sc))), max(1, int(round(H * sc)))
            sp = fr.resize((sw, sh), Image.LANCZOS)
            cx = _VIKINGC_FB_OFFSET[0] + bb[0]
            cy = _VIKINGC_FB_OFFSET[1] + bb[1]
            ox = int(round(px - cx * sw / float(W)))
            oy = int(round(py - cy * sh / float(H)))
            result = (sp, ox, oy)
    except Exception:
        result = None
    _VIKINGC_ART_CACHE[key] = result
    return result


def _vikingc_avatar(disp, image, sd):
    """Full-body Freydis in box (76, 198, 244, 386).

    Draws woman/fullbody/<selected frame>.png for the status frame the screen has
    picked (same body size and placement for every pose); falls back to the static
    full_body.png, bottom-aligned and cropped to the art bounds, when no pose
    frame matches."""
    name = _vikingc_frame_name(sd)
    pose = _vikingc_pose_sprite(disp, name) if name else None
    if pose is not None:
        sp, ox, oy = pose
        base = image.convert("RGBA")
        layer = Image.new("RGBA", base.size, (0, 0, 0, 0))
        layer.paste(sp, (ox, oy))
        base.alpha_composite(layer)
        image.paste(base.convert(image.mode))
        return
    key = ("avatar",)
    raw = _VIKINGC_ART_CACHE.get(key)
    if raw is None and key not in _VIKINGC_ART_CACHE:
        for root in _resource_roots(disp):
            for path in (os.path.join(root, "images", "status", "woman", "full_body.png"),
                         os.path.join(root, "status", "woman", "full_body.png")):
                if os.path.isfile(path):
                    try:
                        im = Image.open(path).convert("RGBA")
                        bb = im.getbbox()
                        raw = im.crop(bb) if bb else im
                        break
                    except Exception:
                        raw = None
            if raw is not None:
                break
        _VIKINGC_ART_CACHE[key] = raw
    if raw is None:
        _draw_full_body_avatar(disp, image, sd, (76, 198, 244, 386), True)
        return
    x0, y0, x1, y1 = 76, 198, 244, 386
    sc = min((x1 - x0) / raw.width, (y1 - y0) / raw.height)
    nw, nh = max(1, int(round(raw.width * sc))), max(1, int(round(raw.height * sc)))
    sp = raw.resize((nw, nh), Image.LANCZOS)
    base = image.convert("RGBA")
    base.alpha_composite(sp, (x0 + (x1 - x0 - nw) // 2, y1 - nh))
    image.paste(base.convert(image.mode))


def _vikingc_symbol(disp, image, draw, name, cx, cy, size, accent):
    ai = _load_ai_icon(disp, name)
    if ai is not None:
        _vikingc_paste_ai(image, ai, cx, cy, size, size)
        return
    bmp = _load_static_icon(disp, name)
    if not _paste_symbol(image, bmp, cx, cy, accent, True, size=(size, size)):
        draw_icon(image, name, cx, cy, size - 2, accent)


def _vikingc_bubble(disp, draw, box, tail_x, tail_h=16):
    sd = disp.shared_data
    x0, y0, x1, y1 = box
    bg = VIKINGC_BUBBLE_BG
    _rrect(draw, box, 13, fill=bg, outline=VIKINGC_BUBBLE_EDGE, width=1)
    tx = max(x0 + 22, min(x1 - 22, int(tail_x)))
    tw = 10
    draw.polygon([(tx - tw, y1 - 1), (tx + tw, y1 - 1), (tx, y1 + tail_h)], fill=bg)
    draw.line([(tx - tw, y1), (tx, y1 + tail_h), (tx + tw, y1)], fill=VIKINGC_BUBBLE_EDGE, width=1)
    draw.line([(tx - tw + 1, y1 - 1), (tx + tw - 1, y1 - 1)], fill=bg, width=2)
    says = getattr(sd, "ragnarsays", "")
    max_w, max_h = (x1 - x0) - 28, (y1 - y0) - 12
    squash = "".join(str(says or "").split())
    chosen = None
    for n_lines, sizes in ((2, (22, 21, 20, 19, 18)), (3, (20, 19, 18, 17, 16))):
        f, lines = fit_wrapped(disp, says, max_w, max_h, n_lines, name=PORTRAIT_BUBBLE_FONT, leading=4,
                               glyph_fallback=BUBBLE_GLYPH_FALLBACK, sizes=sizes)
        chosen = (f, lines)
        if "".join("".join(lines).split()) == squash:
            break
    f, lines = chosen
    lines = _balance_two(f, lines)
    if len(lines) == 3:
        lines = _balance_n(f, lines)
    size = getattr(f, "size", 22)
    lh = size + 4
    total_h = len(lines) * lh - 4
    cy = (y0 + y1) / 2.0 - total_h / 2.0 + size / 2.0
    for line in lines:
        if isinstance(f, MixedFont):
            f.draw(draw, ((x0 + x1) / 2.0, cy), line, BUBBLE_INK, "mm")
        else:
            draw.text(((x0 + x1) / 2.0, cy), line, font=f, fill=BUBBLE_INK, anchor="mm")
        cy += lh


def _render_vikingc_dashboard(disp, image, draw, W, H, facts_cache=None):
    sd = disp.shared_data
    hdr, net = _hdr(facts_cache), _net(facts_cache)
    draw.rectangle((0, 0, W, H), fill=(0, 0, 0))

    # 1. Gold name + compact status strip.
    cfg = getattr(sd, "config", None) or {}
    full = " ".join(str(cfg.get("mesh_viking_name") or "").split()).upper()
    hero_name = full if (cfg.get("mesh_enabled") and full) else _title(disp)
    name_font = _font(disp, "Viking.TTF", 20, fallback="Arial.ttf")
    for sz in range(19, 11, -1):
        if name_font.getlength(hero_name) <= W - 2 * 40:
            break
        name_font = _font(disp, "Viking.TTF", sz, fallback="Arial.ttf")
    draw.text((W / 2, 10), hero_name, font=name_font, fill=VIKINGC_GOLD, anchor="mt")
    _rrect(draw, (14, 42, W - 14, 70), 9, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    label, tint = describe_status_chip(_status(sd))
    state_color = _c(disp, draw, tint)
    mode_label, mode_icon_key, mode_rgb = _dashboard_mode(sd)
    mode_f = _font(disp, "ArialB.TTF", 12, fallback="Arial.ttf")
    mode_w = mode_f.getlength(mode_label)
    # Approved refined-C preview: SLEEPING starts at x=226 (moon centred at 214)
    # and is drawn in the preview purple (205, 135, 255).
    mode_right = 226 + int(round(mode_f.getlength("SLEEPING")))
    if mode_label == "SLEEPING":
        mode_rgb = (205, 135, 255)
    draw.text((mode_right, 56), mode_label, font=mode_f, fill=mode_rgb, anchor="rm")
    mode_icon_cx = mode_right - int(round(mode_w)) - 12  # preview: moon centred 12 px left of the label
    ai_mode = _load_ai_icon(disp, "sleep") if mode_icon_key == "sleep" else None
    if ai_mode is not None:
        _vikingc_paste_ai(image, ai_mode, mode_icon_cx, 56, 16, 16)
    else:
        mode_art = _sleep_mode_icon() if mode_icon_key == "sleep" else _load_static_icon(disp, mode_icon_key)
        _paste_symbol(image, mode_art, mode_icon_cx, 56, mode_rgb, True, size=(16, 16))
    mode_left = mode_icon_cx - 8 - 10
    ai_house = _load_ai_icon(disp, "house") if label.upper() == "IDLE" else None
    if ai_house is not None:
        _vikingc_paste_ai(image, ai_house, 30, 56, 20, 18)
    else:
        _paste_symbol(image, _load_status_icon(disp, sd), 30, 56, state_color, True, size=(20, 20))
    st_f = _font(disp, "ArialB.TTF", 13, fallback="Arial.ttf")
    ssid_f = _font(disp, "Arial.ttf", 12, fallback="ArialB.TTF")
    st_txt = label.upper()
    draw.text((46, 56), st_txt, font=st_f, fill=state_color, anchor="lm")
    ssid = (hdr or {}).get("ssid") or (net or {}).get("ssid") or ""
    sx = int(round(46 + st_f.getlength(st_txt) + 8))
    if ssid and mode_left - sx > 20:
        draw.text((sx, 56), clip_text(ssid_f, ssid, mode_left - sx), font=ssid_f, fill=VIKINGC_DIM, anchor="lm")

    # 2. Speech bubble under the band, tail down at Freydis.
    _vikingc_bubble(disp, draw, (14, 98, W - 14, 178), W // 2)

    # 3. Freydis centred, six gold-outlined stat badges.
    _vikingc_avatar(disp, image, sd)

    def stat(key):
        try:
            return int(getattr(sd, key, 0) or 0)
        except (TypeError, ValueError):
            return 0

    tints = {t[0]: t[3] for t in TILES}
    left_s = (("coinnbr", "gold", 224), ("datanbr", "data", 286), ("levelnbr", "level", 348))
    right_s = (("zombiesnbr", "zombie", 224), ("vulnnbr", "vuln", 286), ("attacksnbr", "attacks", 348))
    for items, x0 in ((left_s, 10), (right_s, 252)):
        cx = x0 + 29
        for key, icon, cy in items:
            _rrect(draw, (x0, cy - 25, x0 + 58, cy + 25), 9, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
            accent = _vikingc_color(tints.get(key, "ink"))
            if key == "datanbr":
                accent = (255, 190, 70)  # preview amber for the loot count
            _vikingc_symbol(disp, image, draw, icon, cx, cy - 9, 22, accent)
            txt = short_stat(stat(key))
            vf = _font(disp, "ArialB.TTF", 15, fallback="Arial.ttf")
            for sz in (14, 13, 12, 11):
                if vf.getlength(txt) <= 52:
                    break
                vf = _font(disp, "ArialB.TTF", sz, fallback="Arial.ttf")
            draw.text((cx, cy + 12), txt, font=vf, fill=accent, anchor="mm")

    # 4. Recon row at the bottom.
    _rrect(draw, (10, 396, W - 10, 438), 10, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    recon = (("targetnbr", "target", "b5"), ("networkkbnbr", "networkkb", "teal"),
             ("portnbr", "port", "ble"), ("crednbr", "cred", "good"))
    col_w = (W - 20) / 4.0
    for i, (key, icon, tnt) in enumerate(recon):
        cx = 10 + col_w * (i + 0.5)
        if i > 0:
            dx = int(round(10 + col_w * i))
            draw.line((dx, 404, dx, 430), fill=(52, 46, 36), width=1)
        accent = _c(disp, draw, tnt)
        val = short_stat(stat(key))
        vf = _font(disp, "ArialB.TTF", 16, fallback="Arial.ttf")
        icn = _load_ai_icon(disp, icon)
        iw = 21 if icn is None else max(1, int(round(icn.width * min(21 / icn.width, 21 / icn.height))))
        vw = vf.getlength(val)
        gap_iv = 7
        gx = cx - (iw + gap_iv + vw) / 2.0
        _vikingc_symbol(disp, image, draw, icon, gx + iw / 2.0, 417, 21, accent)
        draw.text((gx + iw + gap_iv, 417), val, font=vf, fill=accent, anchor="lm")

    # 5. Centred page dots.
    _vikingc_dots(draw, W // 2, 462, 0, len(PAGES))
    _vikingc_ornaments(disp, image, W, H)


def _render_vikingc_network(disp, image, draw, W, H, facts=None, hdr=None):
    facts = facts or {}
    hdr = hdr or {}
    draw.rectangle((0, 0, W, H), fill=(0, 0, 0))
    draw.text((W / 2, 10), "NETWORK", font=_font(disp, "Viking.TTF", 20, fallback="Arial.ttf"),
              fill=VIKINGC_GOLD, anchor="mt")
    _rrect(draw, (40, 42, W - 40, 68), 8, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    host = str(facts.get("hostname") or "ragnar")
    ssid = facts.get("ssid") or hdr.get("ssid") or ""
    dbm = hdr.get("dbm")
    sub = host
    if ssid:
        sub += f"  •  {ssid}"
        if dbm is not None:
            sub += f" ({int(dbm)} dBm)"
    else:
        sub += "  •  not on Wi-Fi"
    sf = _font(disp, "Arial.ttf", 11, fallback="ArialB.TTF")
    for sz in (10, 9):
        if sf.getlength(sub) <= W - 92:
            break
        sf = _font(disp, "Arial.ttf", sz, fallback="ArialB.TTF")
    draw.text((W / 2, 55), clip_text(sf, sub, W - 92), font=sf,
              fill=_c(disp, draw, "good") if ssid else VIKINGC_DIM, anchor="mm")

    # Primary endpoint card.
    _rrect(draw, (10, 98, W - 10, 172), 11, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    lab_f = _font(disp, "ArialB.TTF", 10, fallback="Arial.ttf")
    draw.text((20, 108), "DASHBOARD URL", font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
    stamp = _local_now().strftime("%I:%M %p").lstrip("0")
    draw.text((W - 20, 108), stamp, font=_font(disp, "Arial.ttf", 11, fallback="ArialB.TTF"),
              fill=VIKINGC_DIM, anchor="rt")
    ip = facts.get("lan_ip") or ""
    url = f"http://{ip}:8000" if ip else "no network"
    uf = _font(disp, "ArialB.TTF", 17, fallback="Arial.ttf")
    for sz in (16, 15, 14, 13):
        if uf.getlength(url) <= W - 40:
            break
        uf = _font(disp, "ArialB.TTF", sz, fallback="Arial.ttf")
    draw.text((20, 125), url, font=uf, fill=_c(disp, draw, "b5"), anchor="lt")
    ts_ip = facts.get("tailscale_ip") or ""
    ts_on = bool(ts_ip)
    pill_f = _font(disp, "ArialB.TTF", 11, fallback="Arial.ttf")
    pill = "Tailscale UP" if ts_on else "Tailscale DOWN"
    pw = pill_f.getlength(pill) + 40  # preview pill is (20, 149, 124, 166)
    _rrect(draw, (20, 149, 20 + pw, 166), 6, fill=_c(disp, draw, "good" if ts_on else "bad"))
    draw.text((20 + pw / 2, 157.5), pill, font=pill_f, fill=(10, 20, 14), anchor="mm")

    # 2x2 routing grid.
    bw = (W - 28) // 2
    dns = facts.get("dns") or []
    dns_txt = ", ".join(dns[:2]) if dns else "—"
    grid = (
        (10, 180, "LAN", facts.get("lan_ip") or "—", "b5"),
        (18 + bw, 180, "TAILSCALE", ts_ip or "off", "b6" if ts_on else "dim"),
        (10, 240, "GATEWAY", facts.get("gateway") or "none", "ink"),
        (18 + bw, 240, "DNS", dns_txt, "teal"),
    )
    for x0, y0, lab, val, tnt in grid:
        _rrect(draw, (x0, y0, x0 + bw, y0 + 52), 9, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
        draw.text((x0 + 10, y0 + 10), lab, font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
        val = str(val)
        vf = _font(disp, "ArialB.TTF", 14 if len(val) > 13 else 15, fallback="Arial.ttf")
        for sz in (13, 12, 11, 10):
            if vf.getlength(val) <= bw - 20:
                break
            vf = _font(disp, "ArialB.TTF", sz, fallback="Arial.ttf")
        col = VIKINGC_INK if tnt == "ink" else (VIKINGC_DIM if tnt == "dim" else _c(disp, draw, tnt))
        draw.text((x0 + 10, y0 + 27), val, font=vf, fill=col, anchor="lt")

    # Interface rows.
    draw.text((20, 304), "INTERFACES", font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
    ifaces = sorted(facts.get("interfaces") or [], key=lambda i: (not i.get("ip"), i.get("name", "")))
    if_f = _font(disp, "DejaVuSansMono.ttf", 12, fallback="Arial.ttf")
    n = len(ifaces)
    row_h, step = 26, 30
    if n > 4:
        step = max(18, (438 - 320) // n)
        row_h = max(14, step - 4)
    py = 320
    for i in ifaces[: 4 if n <= 4 else n]:
        if py + row_h > 440:
            break
        up = str(i.get("state", "")).upper() == "UP"
        _rrect(draw, (10, py, W - 10, py + row_h), 7,
               fill=VIKINGC_CARD if up else (12, 13, 18),
               outline=VIKINGC_BORDER if up else (36, 38, 46), width=1)
        mid = py + row_h / 2.0
        if up:
            draw.ellipse((20, mid - 4, 28, mid + 4), fill=_c(disp, draw, "good"))
        else:
            draw.ellipse((20, mid - 4, 28, mid + 4), outline=VIKINGC_MUTED, width=1)
        ink_c = VIKINGC_INK if up else VIKINGC_MUTED
        draw.text((36, mid), clip_text(if_f, str(i.get("name", "?")), 120), font=if_f, fill=ink_c, anchor="lm")
        draw.text((W - 20, mid), str(i.get("ip") or "—"), font=if_f, fill=ink_c, anchor="rm")
        py += step

    _vikingc_footer(disp, draw, W, H, 1, hdr, facts)
    _vikingc_ornaments(disp, image, W, H)


def _render_vikingc_system(disp, image, draw, W, H, facts=None, hdr=None, net=None):
    facts = facts or {}
    hdr = hdr or {}
    net = net or {}
    draw.rectangle((0, 0, W, H), fill=(0, 0, 0))
    draw.text((W / 2, 10), "SYSTEM", font=_font(disp, "Viking.TTF", 20, fallback="Arial.ttf"),
              fill=VIKINGC_GOLD, anchor="mt")
    _rrect(draw, (40, 42, W - 40, 68), 8, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    ip = net.get("lan_ip") or facts.get("lan_ip") or ""
    stamp = _local_now().strftime("%I:%M %p").lstrip("0")
    sub = f"{ip}:8000  •  {stamp}" if ip else f"no network  •  {stamp}"
    draw.text((W / 2, 55), sub, font=_font(disp, "Arial.ttf", 11, fallback="ArialB.TTF"),
              fill=_c(disp, draw, "b5") if ip else VIKINGC_DIM, anchor="mm")

    lab_f = _font(disp, "ArialB.TTF", 10, fallback="Arial.ttf")
    small_f = _font(disp, "Arial.ttf", 11, fallback="ArialB.TTF")
    temp = facts.get("cpu_temp_c")
    load = facts.get("load") or (0.0, 0.0, 0.0)
    cpus = max(1, int(facts.get("cpus") or 1))
    mem_used, mem_total = facts.get("mem_used", 0) or 0, facts.get("mem_total", 0) or 0
    mem_avail = facts.get("mem_avail", max(0, mem_total - mem_used))
    disk_used, disk_total = facts.get("disk_used", 0) or 0, facts.get("disk_total", 0) or 0
    disk_free = facts.get("disk_free", max(0, disk_total - disk_used))

    # Hero thermal + status banner.
    _rrect(draw, (10, 98, W - 10, 164), 11, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    draw.text((22, 109), "CPU TEMP", font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
    draw.text((22, 126), f"{temp:.0f}°C" if temp is not None else "?",
              font=_font(disp, "ArialB.TTF", 26, fallback="Arial.ttf"), fill=VIKINGC_INK, anchor="lt")
    t = temp or 0
    t_word, t_tint = ("HOT", "bad") if t >= 75 else (("WARM", "warn") if t >= 65 else ("OK", "good"))
    t_col = _c(disp, draw, t_tint)
    ok_f = _font(disp, "ArialB.TTF", 11, fallback="Arial.ttf")
    bw_ok = max(34, ok_f.getlength(t_word) + 14)
    _rrect(draw, (96, 131, 96 + bw_ok, 151), 6, fill=(20, 56, 32) if t_tint == "good" else VIKINGC_CARD,
           outline=t_col, width=1)
    draw.text((96 + bw_ok / 2, 141), t_word, font=ok_f, fill=t_col, anchor="mm")
    draw.line((146, 108, 146, 154), fill=VIKINGC_DIV, width=1)
    throttled = bool(facts.get("throttled"))
    throttled_hist = bool(facts.get("throttled_hist"))
    if throttled:
        th_label, th_tint = "NOW", "bad"
    elif throttled_hist:
        th_label, th_tint = "earlier", "warn"
    else:
        th_label, th_tint = "ok", "good"
    svc = str(facts.get("ragnar_service") or "?")
    svc_tint = "good" if svc == "active" else ("warn" if svc in ("activating", "reloading") else "bad")
    row_f = _font(disp, "ArialB.TTF", 12, fallback="Arial.ttf")
    for yy, txt, tn in ((118, f"Service: {svc}", svc_tint), (138, f"Throttle: {th_label}", th_tint)):
        col = _c(disp, draw, tn)
        draw.ellipse((158, yy - 4, 166, yy + 4), fill=col)
        draw.text((172, yy), clip_text(row_f, txt, W - 20 - 172), font=row_f, fill=col, anchor="lm")
    draw.text((158, 154), f"Up {fmt_duration(facts.get('uptime_s'))}", font=small_f, fill=VIKINGC_DIM, anchor="lm")

    # Stacked resource meters.
    _rrect(draw, (10, 172, W - 10, 366), 11, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    lf = load[0] / cpus if cpus else 0
    l_tint = "bad" if load[0] >= cpus else ("warn" if load[0] >= cpus * 0.7 else "good")
    mf = (mem_used / mem_total) if mem_total else 0
    df = (disk_used / disk_total) if disk_total else 0
    meters = (
        ("LOAD 1/5/15m", f"{load[0]:.2f}  {load[1]:.2f}  {load[2]:.2f}", lf, l_tint, f"{cpus}-core nominal"),
        ("MEMORY", f"{fmt_bytes(mem_used)} / {fmt_bytes(mem_total)}", mf,
         "warn" if mem_total and mf > 0.85 else "b5", f"{fmt_bytes(mem_avail)} free"),
        ("DISK", f"{fmt_bytes(disk_used)} / {fmt_bytes(disk_total)}", df,
         "warn" if disk_total and df > 0.85 else "b5", f"{fmt_bytes(disk_free)} free"),
    )
    my = 184
    for idx, (lab, val, frac, tn, note) in enumerate(meters):
        if idx > 0:
            draw.line((20, my - 8, W - 20, my - 8), fill=(44, 40, 34), width=1)
        col = _c(disp, draw, tn)
        draw.text((20, my), lab, font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
        draw.text((W - 20, my), f"{int(round(min(frac, 9.99) * 100))}%",
                  font=_font(disp, "ArialB.TTF", 14, fallback="Arial.ttf"), fill=col, anchor="rt")
        draw.text((20, my + 16), val, font=_font(disp, "ArialB.TTF", 14, fallback="Arial.ttf"),
                  fill=VIKINGC_INK, anchor="lt")
        draw.text((W - 20, my + 18), note, font=small_f, fill=VIKINGC_DIM, anchor="rt")
        box = (20, my + 38, W - 20, my + 48)
        _rrect(draw, box, 5, fill=(24, 24, 30), outline=(52, 60, 76), width=1)
        fr = max(0.0, min(1.0, float(frac or 0)))
        fw = int(round((box[2] - box[0] - 2) * fr))
        if fw > 2:
            _rrect(draw, (box[0] + 1, box[1] + 1, box[0] + 1 + fw, box[3] - 1), 4, fill=col)
        for p in (0.25, 0.5, 0.75):
            txp = int(round(box[0] + (box[2] - box[0]) * p))
            draw.line((txp, box[1] + 1, txp, box[3] - 1), fill=(12, 15, 22), width=1)
        my += 62

    # Build & Wi-Fi strip.
    _rrect(draw, (10, 374, W - 10, 438), 11, fill=VIKINGC_CARD, outline=VIKINGC_BORDER, width=1)
    draw.text((22, 386), "RAGNAR BUILD", font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
    draw.text((22, 406), str(facts.get("version") or "?"),
              font=_font(disp, "DejaVuSansMono.ttf", 16, fallback="Arial.ttf"), fill=VIKINGC_GOLD, anchor="lt")
    draw.line((146, 384, 146, 428), fill=VIKINGC_DIV, width=1)
    draw.text((160, 386), "WIFI NETWORK", font=lab_f, fill=VIKINGC_GOLD_DIM, anchor="lt")
    ssid = hdr.get("ssid") or net.get("ssid") or ""
    wf = _font(disp, "ArialB.TTF", 13, fallback="Arial.ttf")
    draw.text((160, 407), clip_text(wf, ssid or "not on Wi-Fi", W - 20 - 160), font=wf,
              fill=_c(disp, draw, "good") if ssid else VIKINGC_DIM, anchor="lt")

    _vikingc_footer(disp, draw, W, H, 2, hdr, net)
    _vikingc_ornaments(disp, image, W, H)


def render_dashboard(disp, image, draw, W, H, facts_cache=None):
    """Dashboard: header, avatar + 2x5 stat cards + short bubble, footer."""
    sd = disp.shared_data
    rgb = getattr(image, "mode", "1") == "RGB"
    inset = PP_AVATAR_INSET
    draw.rectangle((0, 0, W, H), fill=(0, 0, 0) if rgb else 0)
    hdr, net = _hdr(facts_cache), _net(facts_cache)
    portrait_dash = W < H
    if portrait_dash and rgb:
        return _render_vikingc_dashboard(disp, image, draw, W, H, facts_cache)
    if portrait_dash:
        # No top bar: the hero starts at the top edge; chrome moves to the unified footer.
        status_bot = -7
        title_top = H - PORTRAIT_UNIFIED_FOOTER_H
    else:
        status_bot = draw_status_bar(disp, draw, W, H, PAGE_DASHBOARD, net, hdr, show_tailscale=True)
        title_top = draw_title_bar(disp, image, draw, W, H, hdr=hdr, show_badge=False, hide_name=False)
    body_top = status_bot + 7
    body_bot = title_top - 7
    label, tint = describe_status_chip(_status(sd))
    values = _tile_values(sd)

    if W >= H:
        # Left column: speech bubble on top, avatar below standing on the
        # footer rule (its flat bottom cut lines up with the line), so the
        # column has no dead band. Right column: status chip as a heading,
        # then the ten stats as 5 rows x 2 wide cards.
        col_w = 178
        gap = 4
        art = min(col_w - 4, body_bot - body_top - 64)       # art is square
        art_top = title_top - art
        _draw_bubble(disp, draw, (inset, body_top, inset + col_w, art_top - 12), rgb,
                     tail="down", max_lines=3)
        _draw_avatar(image, sd, (inset, art_top, inset + col_w, title_top), rgb, align="bottom")
        rx0, rx1 = inset + col_w + 12, W - inset
        chip_h = _chip_height(disp, label, rx1 - rx0)
        idle_w = _draw_chip_left(disp, draw, label, tint, rx0, body_top, rx1 - rx0, rgb)
        # Mode badge (AUTO/MANUAL) now rides beside the status chip instead of
        # crowding the unit name in the header.
        mode_manual = bool(getattr(sd, "manual_mode", False))
        mode_label = "MANUAL" if mode_manual else "AUTO"
        mode_tint = "warn" if mode_manual else "b5"
        mode_x = rx0 + idle_w + 8
        _draw_chip_left(disp, draw, mode_label, mode_tint, mode_x, body_top, rx1 - mode_x, rgb)
        top = body_top + chip_h + 6
        rows = 5
        row_h = (body_bot - top - gap * (rows - 1)) // rows
        cw = ((rx1 - rx0) - gap) // 2
        label_f = _fit_font(disp, "ArialB.TTF", 13, 9, lambda f: all(f.getlength(t[1]) <= cw - 76 for t in TILES))
        num_f = _fit_font(disp, "ArialB.TTF", 22, 12, lambda f: all(f.getlength(v) <= 40 for v in values))
        for i, (key, lab, icon, tnt) in enumerate(TILES):
            r, c = divmod(i, 2)
            bx = rx0 + c * (cw + gap)
            by = top + r * (row_h + gap)
            _draw_tile_wide(disp, image, draw, (bx, by, bx + cw, by + row_h), key, lab, icon, tnt, rgb,
                            (label_f, num_f), isz=16, pad=8)
        return

    # Portrait 320x480, Ragnar symbols layout (Arron 2026-12-23):
    #   gold name, rounded 2x3 stats card with Ragnar BMP symbols,
    #   third row with Ragnar house status icon + SSID (left) and
    #   Sleeping/Manual/Auto circled symbol + mode (right),
    #   speech bubble with downward tail, large Freydis with BMP side stats,
    #   page dots only (clock/signal/Tailscale/IP live on other screens).
    name_font = _font(disp, "Viking.TTF", 23, fallback="Arial.ttf")
    cfg = getattr(sd, "config", None) or {}
    full = " ".join(str(cfg.get("mesh_viking_name") or "").split()).upper()
    hero_name = full if (cfg.get("mesh_enabled") and full) else _title(disp)
    draw.text((W / 2, 7), hero_name, font=name_font, fill=_c(disp, draw, "gold"), anchor="mt")

    by_key = {t[0]: t for t in TILES}
    deltas = _track_deltas(sd)

    def stat(key):
        try:
            return int(getattr(sd, key, 0) or 0)
        except (TypeError, ValueError):
            return 0

    # 2. Rounded 2x3 stats card with Ragnar BMP symbols (no FINDINGS header).
    card_box = (5, 41, W - 5, 77)
    if rgb:
        _rrect(draw, card_box, 10, fill=CARD_FILL, outline=CARD_BORDER, width=1)
        for dx in (83, 160, 237):
            draw.line((dx, 47, dx, 71), fill=PORTRAIT_CARD_DIVIDER, width=1)
    else:
        _rrect(draw, card_box, 10, outline=0, width=1)

    stat_rows = (
        (("targetnbr", "target"), ("networkkbnbr", "networkkb"), ("portnbr", "port"), ("crednbr", "cred")),
    )
    ICON = 24
    cells = []
    for row_items, cy in zip(stat_rows, (59,)):
        for key, bmp_name in row_items:
            _, lab, fallback_icon, tnt = by_key[key]
            lab_txt = ""
            val_txt = short_stat(stat(key))
            for lsz, vsz in ((16, 17), (15, 16), (14, 15), (13, 14), (12, 13), (11, 12), (10, 11)):
                lf = _font(disp, "Arial.ttf", lsz, fallback="ArialB.TTF")
                vf = _font(disp, "ArialB.TTF", vsz, fallback="Arial.ttf")
                if ICON + 4 + lf.getlength(lab_txt) + 3 + vf.getlength(val_txt) <= 98:
                    break
            tw = vf.getlength(val_txt)
            cells.append(dict(key=key, bmp=bmp_name, fb=fallback_icon, tnt=tnt, cy=cy, lab=lab_txt,
                              val=val_txt, lf=lf, vf=vf, w=ICON + 4 + tw))
    # Column slots between card edge / dividers (dividers at 108 and 217), 4 px clear of each.
    slots = ((9, 79), (87, 156), (164, 233), (241, 311))
    for c in range(4):
        a, b = slots[c]
        group = [cells[c]]
        gw = max(g["w"] for g in group)
        start = a + max(0, ((b - a) - gw) / 2.0)
        if c == 2:
            start = min(start, b - gw)
        for g in group:
            g["x"] = start
    for g in cells:
        accent = _c(disp, draw, g["tnt"]) if rgb else 0
        x = g["x"]
        cy = g["cy"]
        ai = _load_ai_icon(disp, g["bmp"]) if rgb else None
        if ai is not None:
            _paste_ai_icon(image, ai, x + ICON / 2.0, cy, ICON, ICON)
        else:
          bmp = _load_static_icon(disp, g["bmp"])
          if not _paste_symbol(image, bmp, x + ICON / 2.0, cy, accent, rgb, size=(ICON, ICON)):
              draw_icon(image, g["fb"], x + ICON / 2.0, cy, ICON - 2, accent)
        vx = x + ICON + 6
        draw.text((vx, cy), g["val"], font=g["vf"], fill=accent if rgb else 0, anchor="lm")
        d = deltas.get(g["key"], 0)
        if d > 0 and rgb:
            df = _font(disp, "ArialB.TTF", 10)
            dx_pos = vx + g["vf"].getlength(g["val"]) + 2
            if dx_pos + df.getlength("+" + short_stat(d)) <= x + 100:
                draw.text((dx_pos, cy), "+" + short_stat(d), font=df, fill=accent, anchor="lm")

    # 3. Third row directly below stats card:
    #    Left: Ragnar status house icon + status label + Wi-Fi SSID underneath.
    #    Right: circled mode symbol (moon / A / M) + SLEEPING / AUTO / MANUAL.
    mode_label, mode_icon_key, mode_rgb = _dashboard_mode(sd)
    mode_color = mode_rgb if rgb else 0
    mode_f = _font(disp, "ArialB.TTF", 16, fallback="Arial.ttf")
    mode_right = W - 14
    mode_cy = 92
    mode_w = mode_f.getlength(mode_label)
    draw.text((mode_right, mode_cy), mode_label, font=mode_f, fill=mode_color, anchor="rm")
    mode_icon_cx = int(round(mode_right - mode_w - 6 - 12))
    mode_art = _sleep_mode_icon() if mode_icon_key == "sleep" else _load_static_icon(disp, mode_icon_key)
    ai_mode = _load_ai_icon(disp, "sleep") if (rgb and mode_icon_key == "sleep") else None
    if ai_mode is not None:
        _paste_ai_icon(image, ai_mode, mode_icon_cx, mode_cy, 24, 24)
    else:
        _paste_symbol(image, mode_art, mode_icon_cx, mode_cy, mode_color, rgb, size=(24, 24))
    mode_left = mode_icon_cx - 13

    state_color = _c(disp, draw, tint) if rgb else 0
    status_art = _load_status_icon(disp, sd)
    ai_house = _load_ai_icon(disp, "house") if (rgb and label.upper() == "IDLE") else None
    if ai_house is not None:
        _paste_ai_icon(image, ai_house, 27, 94, 36, 30)
    else:
        _paste_symbol(image, status_art, 27, 94, state_color, rgb, size=(36, 36))
    st_f = _font(disp, "ArialB.TTF", 16, fallback="Arial.ttf")
    ssid_f = _font(disp, "Arial.ttf", 14, fallback="ArialB.TTF")
    avail_left = max(40, mode_left - 54)
    draw.text((51, 88), clip_text(st_f, label.upper(), avail_left), font=st_f, fill=state_color, anchor="lm")
    ssid = (hdr or {}).get("ssid") or (net or {}).get("ssid") or ""
    if ssid:
        draw.text((51, 104), clip_text(ssid_f, ssid, avail_left), font=ssid_f,
                  fill=CARD_LABEL if rgb else 0, anchor="lm")

    # 4. Speech bubble under row 3, tail pointing down at Freydis.
    _draw_bubble(disp, draw, (14, 125, W - 14, 217), rgb, tail="down", max_lines=2,
                 font_name=PORTRAIT_BUBBLE_FONT, sizes=PORTRAIT_BUBBLE_SIZES, align="center",
                 tail_x=W // 2, pad_x=PORTRAIT_BUBBLE_PAD_X, pad_y=PORTRAIT_BUBBLE_PAD_Y, leading=3,
                 attempts=((2, (26, 25, 24, 23, 22, 21, 20, 19, 18)), (3, (20, 19, 18, 17, 16))), glyph_fallback=BUBBLE_GLYPH_FALLBACK, balance=True,
                 tail_outline=True)

    # 5. Full-body Freydis centered in the open lower hero area (no 2-row footer).
    _draw_full_body_avatar(disp, image, sd, (68, 266, 252, 476), rgb)

    # 6. Side stats with Ragnar BMP symbols (gold, level, zombie, attacks).
    s_num = _font(disp, "ArialB.TTF", 21, fallback="Arial.ttf")
    s_lab = _font(disp, "Arial.ttf", 14, fallback="ArialB.TTF")
    side = (
        (("coinnbr", "gold", 41), ("zombiesnbr", "zombie", 278)),
        (("datanbr", "data", 41), ("vulnnbr", "vuln", 278)),
        (("levelnbr", "level", 41), ("attacksnbr", "attacks", 278)),
    )
    side_y = ((284, 308, 326), (342, 366, 384), (400, 424, 442))
    for pair, (icon_cy, num_cy, lab_cy) in zip(side, side_y):
        for key, bmp_name, cx in pair:
            _, lab, fallback_icon, tnt = by_key[key]
            val = stat(key)
            accent = _c(disp, draw, tnt) if rgb else 0
            bmp = _load_static_icon(disp, bmp_name)
            ssz = 28 if bmp_name == "gold" else 26
            ai = _load_ai_icon(disp, bmp_name) if rgb else None
            if ai is not None:
                _paste_ai_icon(image, ai, cx, icon_cy, ssz, ssz)
            elif not _paste_symbol(image, bmp, cx, icon_cy, accent, rgb, size=(ssz, ssz)):
                draw_icon(image, fallback_icon, cx, icon_cy, ssz - 2, accent)
            text = short_stat(val)
            draw.text((cx, num_cy), text, font=s_num, fill=accent if rgb else 0, anchor="mm")
            d = deltas.get(key, 0)
            if d > 0 and rgb:
                df = _font(disp, "ArialB.TTF", 9)
                draw.text((cx, icon_cy - 15), "+" + short_stat(d), font=df, fill=accent, anchor="mm")
            pass  # side stat labels removed (Arron 2026-12-23)

    # 7. Page dots only (bottom-right).
    draw_page_dots(draw, 287, 468, 1, len(PAGES),
                   _c(disp, draw, "ink"), PORTRAIT_DOT_OFF if rgb else 0)

def _draw_rows(disp, draw, rows, x0, x1, y, row_h, label_w, label_f, value_f, label_fill=None, dots=()):
    for label, value, tint in rows:
        draw.text((x0, y), label, font=label_f, fill=label_fill or _c(disp, draw, "dim"))
        if label in dots:   # status rows: a dot repeats the colour as a shape cue
            dc = _c(disp, draw, tint or "ink")
            draw.ellipse((x0 + label_w - 15, y + 5, x0 + label_w - 7, y + 13), fill=dc)
        val = clip_text(value_f, value, (x1 - x0) - label_w)
        draw.text((x0 + label_w, y - 1), val, font=value_f, fill=_c(disp, draw, tint or "ink"))
        y += row_h
    return y


def _draw_bar(disp, draw, box, frac, tint):
    x0, y0, x1, y1 = box
    frac = max(0.0, min(1.0, float(frac or 0)))
    _rrect(draw, box, 4, outline=_c(disp, draw, "frame"), width=1)
    if frac > 0:
        _rrect(draw, (x0 + 2, y0 + 2, x0 + 2 + int((x1 - x0 - 4) * frac), y1 - 2), 3, fill=_c(disp, draw, tint))


def render_network(disp, image, draw, W, H, facts=None, hdr=None):
    """Network page: hero URL, Tailscale pill, LAN/TS/gateway/DNS, interfaces.

    Portrait fills the former dead zone with glanceable status cards. Landscape
    always uses a 2-column interface list.
    """
    facts = facts or {}
    hdr = hdr or {}
    if W < H and getattr(image, "mode", "1") == "RGB":
        return _render_vikingc_network(disp, image, draw, W, H, facts, hdr)
    inset = PP_AVATAR_INSET
    draw.rectangle((0, 0, W, H), fill=COLORS["bg"])
    status_bot = draw_status_bar(disp, draw, W, H, PAGE_NETWORK, facts, hdr, hide_url=True)
    title_top = draw_title_bar(disp, image, draw, W, H, subtitle="NETWORK", hdr=hdr)
    label_f = _font(disp, "Arial.ttf", 13)
    value_f = _font(disp, "ArialB.TTF", 17 if W >= H else 16)
    big_f = _font(disp, "ArialB.TTF", 22 if W < H else 24)
    y = status_bot + 8
    footer_top = title_top  # body ends above the bottom title bar
    ip = facts.get("lan_ip") or "no address"
    lab = CARD_LABEL if W < H else _c(disp, draw, "dim")   # portrait: labels lifted from dim grey
    draw.text((inset, y), "Dashboard URL" if W < H else "Dashboard", font=label_f, fill=lab)
    draw.text((inset, y + 15), clip_text(big_f, f"http://{ip}:8000", W - 2 * inset),
              font=big_f, fill=_c(disp, draw, "b5"))
    y += 44

    ts_ip = facts.get("tailscale_ip") or ""
    ts_on = bool(ts_ip)
    # Prominent Tailscale UP/DOWN pill
    pill_f = _font(disp, "ArialB.TTF", 14)
    pill = "Tailscale  UP" if ts_on else "Tailscale  DOWN"
    pill_w = int(pill_f.getlength(pill) + 20)
    pill_h = 26
    _rrect(draw, (inset, y, inset + pill_w, y + pill_h), 8,
           fill=_c(disp, draw, "good" if ts_on else "bad"))
    draw.text((inset + pill_w / 2, y + pill_h / 2), pill, font=pill_f,
              fill=(0, 0, 0), anchor="mm")
    # Wi-Fi dBm next to the pill when known
    dbm = hdr.get("dbm")
    if dbm is not None and W >= H:
        dbm_txt = f"{int(dbm)} dBm"
        draw.text((inset + pill_w + 12, y + pill_h / 2), dbm_txt, font=value_f,
                  fill=_c(disp, draw, "wifi"), anchor="lm")
    y += pill_h + 10

    # LAN vs Tailscale side-by-side cards (portrait), or compact rows (landscape)
    ssid = facts.get("ssid") or "not on Wi-Fi"
    dns = facts.get("dns") or []
    dns_txt = ", ".join(dns[:2]) if dns else "—"
    if W < H:
        card_gap = 6
        card_w = ((W - 2 * inset) - card_gap) // 2
        card_h = 52
        for i, (title, val, tint) in enumerate((
            ("LAN", facts.get("lan_ip") or "—", "b5"),
            ("Tailscale", ts_ip or "off", "b6" if ts_on else "dim"),
        )):
            x0 = inset + i * (card_w + card_gap)
            _rrect(draw, (x0, y, x0 + card_w, y + card_h), 8,
                   fill=CARD_FILL, outline=CARD_BORDER, width=1)
            draw.text((x0 + 8, y + 6), title, font=label_f, fill=CARD_LABEL)
            draw.text((x0 + 8, y + 26), clip_text(value_f, val, card_w - 16),
                      font=value_f, fill=_c(disp, draw, tint))
        y += card_h + 8
        rows = [
            ("Wi-Fi", ssid, "good" if facts.get("ssid") else "warn"),
            ("Host", facts.get("hostname") or "?", "ink"),
        ]
        wy = y
        y = _draw_rows(disp, draw, rows, inset, W - inset, y, 22, 78, label_f, value_f, label_fill=CARD_LABEL)
        if dbm is not None:
            # Signal strength belongs to Wi-Fi, so it sits on the Wi-Fi row (it used to
            # trail the Tailscale pill, which read as a Tailscale figure).
            ssid_w = value_f.getlength(clip_text(value_f, ssid, W - 2 * inset - 78))
            draw.text((inset + 78 + ssid_w + 10, wy + 9), f"{int(dbm)} dBm", font=label_f,
                      fill=_c(disp, draw, "wifi"), anchor="lm")
    else:
        rows = [
            ("Wi-Fi", ssid, "good" if facts.get("ssid") else "warn"),
            ("Tailscale", ts_ip or "off", "b6" if ts_on else "dim"),
            ("Gateway", facts.get("gateway") or "none", "ink"),
            ("DNS", dns_txt, "ink"),
            ("Host", facts.get("hostname") or "?", "ink"),
        ]
        y = _draw_rows(disp, draw, rows, inset, W - inset, y, 22, 92, label_f, value_f)

    y += 2
    draw.line((inset, y, W - inset, y), fill=_c(disp, draw, "frame"))
    y += 5
    draw.text((inset, y), "Interfaces", font=label_f, fill=CARD_LABEL if W < H else _c(disp, draw, "dim"))
    y += 17
    if_f = _font(disp, "DejaVuSansMono.ttf", 13)
    ifaces = sorted(facts.get("interfaces") or [], key=lambda i: (not i.get("ip"), i.get("name", "")))
    # Landscape: always 2 columns. Portrait: 2 columns when it helps fill height.
    cols = 2 if W >= H else 1
    room = max(40, footer_top - 8 - y)
    # In portrait, reserve space for a bottom gateway/DNS card strip.
    bottom_cards_h = 58 if W < H else 0
    list_room = max(34, room - bottom_cards_h)
    n_if = max(1, len(ifaces))
    row_h = 17
    if W < H and n_if * row_h < list_room - 8:
        row_h = max(17, min(28, list_room // n_if))
    max_rows = max(1, list_room // row_h)
    if W < H and n_if > max_rows:
        cols = 2
        max_rows = max(1, (n_if + 1) // 2)
        row_h = max(17, min(28, list_room // max_rows))
    col_w = (W - 2 * inset) // cols
    for n, i in enumerate(ifaces[: max_rows * cols]):
        cx = inset + (n // max_rows) * col_w
        cy = y + (n % max_rows) * row_h
        up = str(i.get("state", "")).upper() == "UP"
        cy_dot = cy + max(4, (row_h - 8) // 2)
        if up or W >= H:
            draw.ellipse((cx, cy_dot, cx + 8, cy_dot + 8), fill=_c(disp, draw, "good" if up else "dim"))
        else:   # portrait: a hollow ring for a down interface, so up/down is not colour alone
            draw.ellipse((cx, cy_dot, cx + 8, cy_dot + 8), outline=_c(disp, draw, "dim"), width=2)
        if W < H:
            # Portrait: name and address in two fixed columns, so the addresses line up.
            name_w = int(if_f.getlength("tailscale0")) + 10
            ink_c = _c(disp, draw, "ink" if up else "dim")
            ty = cy + (row_h - 13) // 2
            draw.text((cx + 14, ty), clip_text(if_f, str(i.get("name", "?")), name_w - 4), font=if_f, fill=ink_c)
            draw.text((cx + 14 + name_w, ty), clip_text(if_f, str(i.get("ip") or "-"), col_w - 18 - name_w),
                      font=if_f, fill=ink_c)
        else:
            txt = f"{i.get('name', '?'):<10} {i.get('ip') or '-'}"
            draw.text((cx + 14, cy + (row_h - 13) // 2), clip_text(if_f, txt, col_w - 18), font=if_f,
                      fill=_c(disp, draw, "ink" if up else "dim"))
    y += max_rows * row_h + 6

    if W < H and y + 40 < footer_top:
        # Bottom glanceable cards: Gateway + DNS fill the former dead zone.
        card_gap = 6
        card_w = ((W - 2 * inset) - card_gap) // 2
        card_h = min(52, footer_top - y - 4)
        if card_h >= 40:
            for i, (title, val, tint) in enumerate((
                ("Gateway", facts.get("gateway") or "none", "ink"),
                ("DNS", dns_txt, "teal"),
            )):
                x0 = inset + i * (card_w + card_gap)
                _rrect(draw, (x0, y, x0 + card_w, y + card_h), 8,
                       fill=CARD_FILL, outline=CARD_BORDER, width=1)
                draw.text((x0 + 8, y + 6), title, font=label_f, fill=CARD_LABEL)
                draw.text((x0 + 8, y + card_h // 2 + 2), clip_text(value_f, val, card_w - 16),
                          font=value_f, fill=_c(disp, draw, tint))


def render_system(disp, image, draw, W, H, facts=None, hdr=None, net=None):
    """System page: meters + free RAM/disk, throttle, ragnar.service health.

    Portrait scales meter spacing to fill the former dead zone.
    """
    facts = facts or {}
    if W < H and getattr(image, "mode", "1") == "RGB":
        return _render_vikingc_system(disp, image, draw, W, H, facts, hdr, net)
    inset = PP_AVATAR_INSET
    draw.rectangle((0, 0, W, H), fill=COLORS["bg"])
    status_bot = draw_status_bar(disp, draw, W, H, PAGE_SYSTEM, net, hdr)
    title_top = draw_title_bar(disp, image, draw, W, H, subtitle="SYSTEM", hdr=hdr)
    label_f = _font(disp, "Arial.ttf", 13)
    value_f = _font(disp, "ArialB.TTF", 17 if W >= H else 16)
    y = status_bot + 10
    footer_top = title_top  # body ends above the bottom title bar
    temp = facts.get("cpu_temp_c")
    load = facts.get("load") or (0.0, 0.0, 0.0)
    cpus = max(1, int(facts.get("cpus") or 1))
    mem_used, mem_total = facts.get("mem_used", 0), facts.get("mem_total", 0)
    mem_avail = facts.get("mem_avail", max(0, mem_total - mem_used))
    disk_used, disk_total = facts.get("disk_used", 0), facts.get("disk_total", 0)
    disk_free = facts.get("disk_free", max(0, disk_total - disk_used))
    meters = [
        ("CPU temp", f"{temp:.0f}°C" if temp is not None else "?",
         (temp or 0) / 85.0, "bad" if (temp or 0) >= 75 else "warn" if (temp or 0) >= 65 else "good"),
        ("Load 1/5/15m" if W < H else "Load", f"{load[0]:.2f}  {load[1]:.2f}  {load[2]:.2f}",
         load[0] / cpus, "bad" if load[0] >= cpus else "warn" if load[0] >= cpus * 0.7 else "good"),
        ("Memory", f"{fmt_bytes(mem_used)} / {fmt_bytes(mem_total)}",
         (mem_used / mem_total) if mem_total else 0, "warn" if mem_total and mem_used / mem_total > 0.85 else "b5"),
        ("Disk", f"{fmt_bytes(disk_used)} / {fmt_bytes(disk_total)}",
         (disk_used / disk_total) if disk_total else 0, "warn" if disk_total and disk_used / disk_total > 0.85 else "b5"),
    ]
    label_w = 92
    # Scale step so meters + status block fill down to the footer (portrait especially).
    status_block_h = 110 if W < H else 70
    avail = max(160, footer_top - y - status_block_h)
    step = max(36, min(56 if W < H else 44, avail // max(1, len(meters))))
    for label, text_v, frac, tint in meters:
        draw.text((inset, y), label, font=label_f, fill=CARD_LABEL if W < H else _c(disp, draw, "dim"))
        draw.text((inset + label_w, y - 2), clip_text(value_f, text_v, W - 2 * inset - label_w - 56),
                  font=value_f, fill=_c(disp, draw, "ink"))
        if W < H:
            # Right-aligned read-out in the bar's colour: a verdict for temperature,
            # a percentage for the rest, so the glance answer needs no maths.
            if label == "CPU temp":
                word = {"bad": "HOT", "warn": "WARM"}.get(tint, "OK")
            else:
                word = f"{int(round(min(frac, 9.99) * 100))}%"
            draw.text((W - inset, y - 2), word, font=value_f, fill=_c(disp, draw, tint), anchor="ra")
        bar_h = 12 if step >= 48 else 10
        _draw_bar(disp, draw, (inset, y + 18, W - inset, y + 18 + bar_h), frac, tint)
        y += step

    draw.line((inset, y, W - inset, y), fill=_c(disp, draw, "frame"))
    y += 8
    throttled = bool(facts.get("throttled"))
    throttled_hist = bool(facts.get("throttled_hist"))
    if throttled:
        th_label, th_tint = "NOW", "bad"
    elif throttled_hist:
        th_label, th_tint = "earlier", "warn"
    else:
        th_label, th_tint = "ok", "good"
    svc = str(facts.get("ragnar_service") or "?")
    svc_tint = "good" if svc == "active" else ("warn" if svc in ("activating", "reloading") else "bad")
    rows = [
        ("Free RAM", fmt_bytes(mem_avail), "teal"),
        ("Disk free", fmt_bytes(disk_free), "teal"),
        ("Throttle", th_label, th_tint),
        ("Service", svc, svc_tint),
        ("Uptime", fmt_duration(facts.get("uptime_s")), "ink"),
        ("Ragnar", str(facts.get("version") or "?"), "title"),
    ]
    row_h = 22 if W < H else 20
    # If still short of the footer, pad row height a little.
    room = footer_top - 6 - y
    if len(rows) * row_h < room - 8 and W < H:
        row_h = max(row_h, min(28, room // len(rows)))
    _draw_rows(disp, draw, rows, inset, W - inset, y, row_h, label_w, label_f, value_f,
               label_fill=CARD_LABEL if W < H else None, dots=("Throttle", "Service") if W < H else ())




def paint_key(disp, page, W, H, facts_cache=None):
    """Compact fingerprint of what the glass would show this frame.

    Used by the fb0 path to skip Pillow re-render + blit when nothing changed.
    Includes minute-of-day so the footer clock still advances.
    """
    sd = disp.shared_data
    hdr = _hdr(facts_cache) or {}
    net = _net(facts_cache) or {}
    sysf = (facts_cache.get("system") if facts_cache else {}) or {}
    tiles = tuple(short_stat(getattr(sd, k, 0)) for k, *_ in TILES)
    deltas = tuple(sorted(_track_deltas(sd).items()))
    prog = level_progress(sd)
    prog_r = None if prog is None else int(prog * 100)
    status = str(_status(sd) or "")
    manual = _dashboard_mode(sd)[0]
    says = str(getattr(sd, "ragnarsays", "") or "")[:80]
    now = _local_now()
    minute = now.strftime("%Y%m%d%H%M")
    # Round noisy metrics so 52.1 vs 52.4 does not thrash the key.
    temp = sysf.get("cpu_temp_c")
    temp_r = None if temp is None else round(float(temp))
    load = sysf.get("load") or (0.0, 0.0, 0.0)
    load_r = tuple(round(float(x), 1) for x in load[:3])
    mem_r = int((sysf.get("mem_used") or 0) // (16 * 1024 * 1024))  # 16 MiB buckets
    disk_r = int((sysf.get("disk_used") or 0) // (256 * 1024 * 1024))
    return (
        page, int(W), int(H), tiles, deltas, prog_r, status, manual, says, minute,
        hdr.get("ssid") or "", hdr.get("dbm"), hdr.get("battery_pct"), hdr.get("charging"),
        net.get("lan_ip") or "", net.get("tailscale_ip") or "", net.get("gateway") or "",
        tuple(net.get("dns") or ()),
        tuple((i.get("name"), i.get("ip"), i.get("state")) for i in (net.get("interfaces") or [])),
        temp_r, load_r, mem_r, disk_r,
        sysf.get("throttled"), sysf.get("throttled_hist"),
        sysf.get("ragnar_service"), sysf.get("version"),
        int(sysf.get("uptime_s") or 0) // 60,  # minute buckets
        # selected Freydis frame, so a pose/expression change (every 2-8 s) redraws
        _vikingc_frame_name(sd) if (int(W), int(H)) == tuple(PORTRAIT) else None,
    )


def render_page(disp, page, image, draw, W, H, facts_cache=None):
    hdr, net = _hdr(facts_cache), _net(facts_cache)
    if page == PAGE_NETWORK:
        return render_network(disp, image, draw, W, H, net, hdr)
    if page == PAGE_SYSTEM:
        facts = facts_cache.get("system") if facts_cache else {}
        return render_system(disp, image, draw, W, H, facts, hdr, net)
    return render_dashboard(disp, image, draw, W, H, facts_cache)


def render_stopped_frame(size=LANDSCAPE, fontdir=None, note=None, title="Ragnar stopped"):
    """Clean last frame for shutdown: says Ragnar stopped, and when.

    Also used for the start-up frame (title="Starting Ragnar"), which stays
    on the glass while Ragnar loads. Text is fitted to the canvas width, so
    portrait 320x480 and landscape 480x320 both show it whole and centred.
    """
    W, H = size
    img = Image.new("RGB", (W, H), COLORS["bg"])
    d = ImageDraw.Draw(img)

    def font(name, sz):
        try:
            return ImageFont.truetype(os.path.join(fontdir or "", name), sz)
        except Exception:
            try:
                return ImageFont.load_default(sz)
            except TypeError:
                return ImageFont.load_default()

    margin = 16
    max_w = W - 2 * margin
    stamp = _local_now().strftime("%I:%M %p  %a %d %b").lstrip("0")
    note = note or "restarting, or Pwnagotchi mode (:8080)"

    # Title: shrink until it fits the width (Viking 30 "RAGNAR STOPPED" is
    # ~380 px, wider than the 320 px portrait canvas).
    big = font("Viking.TTF", 30)
    for sz in range(30, 13, -1):
        big = font("Viking.TTF", sz)
        if big.getlength(title) <= max_w:
            break
    small = font("Arial.ttf", 15)
    for sz in range(15, 10, -1):
        small = font("Arial.ttf", sz)
        if small.getlength(stamp) <= max_w:
            break
    note_lines = wrap_words(small, note, max_w) or [""]
    if len(note_lines) > 3:
        note_lines = note_lines[:3]
        note_lines[-1] = clip_text(small, note_lines[-1] + " …", max_w)

    title_h = big.size + 8
    stamp_h = small.size + 10
    note_lh = small.size + 5
    block_h = title_h + 14 + stamp_h + 8 + note_lh * len(note_lines)
    y = max(margin, (H - block_h) / 2)
    d.text((W / 2, y + title_h / 2), title, font=big, fill=COLORS["title"], anchor="mm")
    y += title_h + 14
    d.text((W / 2, y + stamp_h / 2), stamp, font=small, fill=COLORS["ink"], anchor="mm")
    y += stamp_h + 8
    for line in note_lines:
        d.text((W / 2, y + note_lh / 2), line, font=small, fill=COLORS["dim"], anchor="mm")
        y += note_lh
    return img


# ---------------------------------------------------------------- inputs

_EV_KEY = 1
_BTN_TOUCH = 330
_EVENT_FMT = "llHHi"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)


def find_touch_device(proc_devices="/proc/bus/input/devices"):
    """/dev/input/eventN of the first touchscreen (MPI3501: ADS7846)."""
    name, handlers = "", ""
    for line in _read(proc_devices).splitlines() + [""]:
        if line.startswith("N: Name="):
            name = line.split("=", 1)[1].strip('"')
        elif line.startswith("H: Handlers="):
            handlers = line.split("=", 1)[1]
        elif not line.strip():
            if name and re.search(r"touch|ads7846", name, re.I):
                m = re.search(r"\bevent\d+\b", handlers)
                if m:
                    return "/dev/input/" + m.group(0)
            name, handlers = "", ""
    return None


class TouchTapListener(threading.Thread):
    """Calls on_tap() on each finger-down on the touchscreen (raw evdev, no deps)."""

    def __init__(self, on_tap, path=None, stop_event=None, log=None):
        super().__init__(name="RagnarFbTouch", daemon=True)
        self.on_tap = on_tap
        self.path = path or find_touch_device()
        self.stop_event = stop_event or threading.Event()
        self.log = log

    def run(self):
        if not self.path:
            return
        try:
            fh = open(self.path, "rb", buffering=0)
        except OSError as exc:
            if self.log:
                self.log.warning(f"touch listener off ({self.path}): {exc}")
            return
        if self.log:
            self.log.info(f"Touch tap = next page ({self.path})")
        import select
        with fh:
            while not self.stop_event.is_set():
                try:
                    ready, _, _ = select.select([fh], [], [], 0.5)
                    if not ready:
                        continue
                    data = fh.read(_EVENT_SIZE * 16)
                except OSError:
                    return
                for off in range(0, len(data) - _EVENT_SIZE + 1, _EVENT_SIZE):
                    _s, _us, etype, code, value = struct.unpack_from(_EVENT_FMT, data, off)
                    if etype == _EV_KEY and code == _BTN_TOUCH and value == 1:
                        try:
                            self.on_tap()
                        except Exception:
                            pass


class GpioKeyListener:
    """A button from a BCM pin to GND (internal pull-up) = next page."""

    RESERVED = {5: "KEY1 / Pwnagotchi swap", 6: "KEY2 flip", 22: "MPI3501 backlight",
                24: "MPI3501 DC", 25: "MPI3501 reset", 17: "touch IRQ",
                7: "SPI CE1", 8: "SPI CE0", 9: "SPI MISO", 10: "SPI MOSI", 11: "SPI SCLK"}

    def __init__(self, pin, on_press, log=None):
        self.pin = int(pin)
        self.on_press = on_press
        self.log = log
        self._btn = None

    def start(self):
        if self.pin < 0:
            return False
        if self.pin in self.RESERVED:
            if self.log:
                self.log.warning(f"GPIO {self.pin} is used by {self.RESERVED[self.pin]}; page key off")
            return False
        try:
            from gpiozero import Button
            self._btn = Button(self.pin, pull_up=True, bounce_time=0.15)
            self._btn.when_pressed = lambda: self.on_press()
            if self.log:
                self.log.info(f"GPIO {self.pin} button = next page")
            return True
        except Exception as exc:
            if self.log:
                self.log.warning(f"GPIO {self.pin} page key unavailable: {exc}")
            return False

    def close(self):
        try:
            if self._btn is not None:
                self._btn.close()
        except Exception:
            pass


def consume_trigger_file(path=TRIGGER_FILE) -> bool:
    try:
        os.remove(path)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- preview stub

class StubShared:
    """Sample shared_data for previews and tests (no hardware, no Ragnar)."""

    def __init__(self, assets_root=None, **stats):
        self.config = {"mesh_enabled": True, "mesh_viking_name": "Freydis Ironside"}
        self.manual_mode = True
        self.wifi_connected = True
        self.network_connected = True
        self.wifi_signal_quality = 73
        self.ragnarorch_status = "IDLE"
        self.ragnarsays = "A bot without a task is like a fish without water."
        self.targetnbr, self.portnbr, self.vulnnbr = 29, 41, 201
        self.crednbr, self.attacksnbr = 288, 22
        self.zombiesnbr, self.networkkbnbr, self.datanbr = 0, 30, 0
        self.coinnbr, self.levelnbr = 11845, 60
        self.points_per_level = 200   # same default as shared.py
        for k, v in stats.items():
            setattr(self, k, v)
        self.fontdir = os.path.join(assets_root, "resources", "fonts") if assets_root else ""
        self.imagegen = None
        self._sprite = None
        if assets_root:
            static = os.path.join(assets_root, "resources", "images", "static")
            for attr in ("target", "port", "vuln", "cred", "attacks"):
                p = os.path.join(static, f"{attr}.bmp")
                if os.path.exists(p):
                    setattr(self, attr, Image.open(p).convert("1"))
            p = os.path.join(assets_root, "resources", "images", "status", "woman", "color",
                             "idle_laptop_wink_r.png")
            if os.path.exists(p):
                self._sprite = Image.open(p).convert("RGBA")
                self.imagegen = self._sprite

    def color_sprite(self, frame=None):
        return self._sprite

    def update_ragnarstatus(self):
        return None


class StubDisplay:
    def __init__(self, shared):
        self.shared_data = shared
        self.config = shared.config
        self._fonts = {}

    def _wd_c(self, draw, key):
        return COLORS.get(key, COLORS["ink"]) if getattr(draw, "mode", "RGB") == "RGB" else 0

    def _font_at(self, name, size):
        key = (name, int(size))
        if key not in self._fonts:
            try:
                self._fonts[key] = ImageFont.truetype(os.path.join(self.shared_data.fontdir, name), int(size))
            except Exception:
                try:
                    self._fonts[key] = ImageFont.load_default(int(size))
                except TypeError:
                    self._fonts[key] = ImageFont.load_default()
        return self._fonts[key]

    def _unit_display_title(self):
        name = (self.config.get("mesh_viking_name") or "").split()
        if not self.config.get("mesh_enabled") or not name:
            return "RAGNAR"
        return (name[0] + (" " + name[1][0] if len(name) > 1 else "")).upper()

    def get_wifi_ip_last_octet(self):
        return ".50"


SAMPLE_HEADER = {"ssid": "RagnarLab", "dbm": -52, "battery_pct": 82.0, "charging": False}

SAMPLE_NETWORK = {
    "hostname": "ragnar",
    "ssid": "RagnarLab",
    "lan_ip": "192.168.1.50",
    "gateway": "192.168.1.1",
    "tailscale_ip": "100.64.0.10",
    "dns": ["1.1.1.1", "8.8.8.8"],
    "interfaces": [
        {"name": "wlan0", "ip": "192.168.1.50", "prefix": 24, "state": "UP"},
        {"name": "tailscale0", "ip": "100.64.0.10", "prefix": 32, "state": "UP"},
        {"name": "eth0", "ip": "", "prefix": 0, "state": "DOWN"},
        {"name": "usb0", "ip": "", "prefix": 0, "state": "DOWN"},
    ],
}
SAMPLE_SYSTEM = {
    "cpu_temp_c": 52.1, "load": (0.42, 0.61, 0.55), "cpus": 4,
    "mem_used": 1_350_000_000, "mem_total": 3_900_000_000, "mem_avail": 2_550_000_000,
    "disk_used": 21_400_000_000, "disk_total": 58_000_000_000, "disk_free": 36_600_000_000,
    "uptime_s": 4 * 3600 + 12 * 60, "version": "299fd4c",
    "throttled": False, "throttled_hist": False, "throttled_bits": 0,
    "ragnar_service": "active",
}
