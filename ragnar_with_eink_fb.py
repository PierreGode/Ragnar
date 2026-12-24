#!/usr/bin/env python3
"""Ragnar headless entrypoint + MPI3501 DRM framebuffer (PhotoPainter dashboard).

Keeps RAGNAR_HEADLESS=1 so Waveshare SPI / userspace ili9486 is never touched
(no SPI e-paper init). Starts the normal Display render loop with a helper that blits the
finished bitmap to /dev/fb0 (ili9486drmfb) instead of an e-paper panel.
Chromium kiosk must stay disabled so X does not own the glass.

Layout (2026-12-06): default is a **PhotoPainter-inspired Dashboard**
for the 480×320 TN desk brick — avatar + status chip, five big tiles
(Hosts·Ports·Vulns·Creds·Attacks), chat bubble, thin chrome.

2026-12-07 additions (renderers live in ragnar_fb_extras.py so the Mac
preview `scripts/ragnar_dash_preview.py` draws exactly what the glass shows):
  - Dashboard (480×320): header with Wi-Fi name + signal bars (real RSSI) and
    battery % (PiSugar server on :8423 or a kernel battery; hidden when none),
    ten stat cards, short speech bubble, footer with IP:8000, page n/3, time.
  - Pages: Dashboard → Network → System. Next page = tap the touchscreen,
    a button from GPIO 13 (KEY3 in Ragnar's 4-key layout) to GND, or
    `touch /tmp/ragnar-fb-next-page`. Back to Dashboard after
    `fb_page_timeout_s` (60 s; 0 = stay). GPIO 5 (KEY1 / Pwnagotchi swap)
    and 6 are never used. Keys: `fb_page_key_gpio` (-1 = off), `fb_page_touch`.
  - Orientation from Ragnar's own `screen_reversed` (Config → Display → Flip
    Display Output): 0 landscape (default), 180 upside down, 90/270 portrait
    320×480. Applied live; upstream's own rotation is held at 0.
  - Shutdown: SIGTERM stops every loop within ~3 s (systemd allows 5 s),
    draws a "Ragnar stopped" frame and exits; no more SIGKILL / "failed".

Revert options via `RAGNAR_FB_LAYOUT` / `fb_layout`:
  - `photopainter` / `dashboard` (default)
  - `billboard` — earlier huge-status plaque
  - `cardputer` — CardputerZero left-column + large avatar

Prefer DRM `dtoverlay=piscreen,...,rotate=0` so fb0 is natively 480×320; if
the mode is still portrait, soft-rotate the landscape canvas into the fb on
blit. Never sets epd_type=st7789v2 / ili9486 / display=ili9486.
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import threading
import time

# Must be set before importing shared / init_shared so EPD SPI init is skipped.
os.environ["RAGNAR_HEADLESS"] = "1"

# Allow install under /usr/local/sbin while modules live in the Ragnar tree.
_RAGNAR_ROOT = "/home/ragnar/Ragnar"
if _RAGNAR_ROOT not in sys.path:
    sys.path.insert(0, _RAGNAR_ROOT)
os.chdir(_RAGNAR_ROOT)

from comment import Commentaireia
from display import Display, handle_exit_display
from env_manager import load_env
from init_shared import shared_data
from logger import Logger
from orchestrator import Orchestrator
from webapp_modern import run_server
from wifi_manager import WiFiManager

import ragnar_fb_extras as fx

logger = Logger(name="ragnar-eink-fb", level=logging.DEBUG)

FB_PATH = "/dev/fb0"
FB_SYS_SIZE = "/sys/class/graphics/fb0/virtual_size"
# MPI3501 glass (landscape DRM mode).
LANDSCAPE_W = 480
LANDSCAPE_H = 320
# Upstream CardputerZero PAGE_MAIN was authored for st7789v2 320×170.
CARDPUTER_REF_W = 320
CARDPUTER_REF_H = 170
# Soft cap for the *Cardputer* revert path only.
AVATAR_MAX_WIDTH_FRAC = 0.52
# Billboard watermark: keep clear of metal bezel (prior flush-to-bottom bug).
BILLBOARD_AVATAR_INSET = 16
BILLBOARD_AVATAR_MAX_H = 88
BILLBOARD_AVATAR_MAX_W_FRAC = 0.20
# PhotoPainter dashboard: avatar column inset from metal bezel.
PP_AVATAR_INSET = 10
PP_AVATAR_COL_W = 148
VTCON1_BIND = "/sys/class/vtconsole/vtcon1/bind"

# Layout modes. Override with RAGNAR_FB_LAYOUT or fb_layout.
LAYOUT_PHOTOPAINTER = "photopainter"
LAYOUT_DASHBOARD = "dashboard"  # alias of photopainter
LAYOUT_BILLBOARD = "billboard"
LAYOUT_CARDPUTER = "cardputer"
_LAYOUT_ALIASES = {
    LAYOUT_PHOTOPAINTER: LAYOUT_PHOTOPAINTER,
    LAYOUT_DASHBOARD: LAYOUT_PHOTOPAINTER,
    LAYOUT_BILLBOARD: LAYOUT_BILLBOARD,
    LAYOUT_CARDPUTER: LAYOUT_CARDPUTER,
}

_vtcon_unbound = False


def _fb_layout_mode() -> str:
    """Resolve glass layout (default: PhotoPainter-inspired dashboard)."""
    env = (os.environ.get("RAGNAR_FB_LAYOUT") or "").strip().lower()
    if env in _LAYOUT_ALIASES:
        return _LAYOUT_ALIASES[env]
    try:
        cfg = getattr(shared_data, "config", None) or {}
        val = str(cfg.get("fb_layout") or "").strip().lower()
        if val in _LAYOUT_ALIASES:
            return _LAYOUT_ALIASES[val]
    except Exception:
        pass
    return LAYOUT_PHOTOPAINTER


def _read_fb_size():
    """Return (w, h) from sysfs, or landscape defaults."""
    try:
        with open(FB_SYS_SIZE, "r", encoding="ascii") as fh:
            w_s, h_s = fh.read().strip().split(",")
            return int(w_s), int(h_s)
    except (OSError, ValueError):
        return LANDSCAPE_W, LANDSCAPE_H


def _unbind_fbcon() -> None:
    """Keep the kernel console from painting over the e-ink blit.

    Once unbound successfully, this is a no-op (no sysfs open per frame).
    """
    global _vtcon_unbound
    if _vtcon_unbound:
        return
    try:
        if not os.path.exists(VTCON1_BIND):
            _vtcon_unbound = True  # nothing to unbind on this host
            return
        try:
            with open(VTCON1_BIND, "r", encoding="ascii") as fh:
                if fh.read().strip() == "0":
                    _vtcon_unbound = True
                    return
        except OSError:
            pass
        with open(VTCON1_BIND, "w", encoding="ascii") as fh:
            fh.write("0\n")
        logger.info("Unbound vtcon1 (fbcon) so fb0 stays on the e-ink view")
        _vtcon_unbound = True
    except OSError as exc:
        logger.warning(f"Could not unbind vtcon1: {exc}")
        _vtcon_unbound = False


def _patch_cardputer_layout_gates() -> None:
    """Open landscape+colour gates without epd_type=st7789v2.

    Upstream `_cardputer_landscape` / `_lcd_color_panel` key off st7789v2 so
    they never fire on this DRM ili9486 hat. With a landscape canvas (w>h) we
    want the colour RGB theme and the PAGE_MAIN hook (which we replace with
    billboard or scaled Cardputer), while keeping Fb0EPDHelper.
    """

    def _cardputer_landscape(self, render_w=None, render_h=None):
        w = (
            render_w
            if render_w is not None
            else getattr(self, "render_w", self.shared_data.width)
        )
        h = (
            render_h
            if render_h is not None
            else getattr(self, "render_h", self.shared_data.height)
        )
        if _fb_layout_mode() == LAYOUT_PHOTOPAINTER:
            return True  # our dashboard hook handles landscape and portrait
        return w > h

    def _lcd_color_panel(self, render_w=None, render_h=None):
        if not self.config.get("lcd_color", True):
            return False
        return self._cardputer_landscape(render_w, render_h)

    Display._cardputer_landscape = _cardputer_landscape
    Display._lcd_color_panel = _lcd_color_panel
    logger.info(
        "Patched Display landscape/colour gates for DRM fb0 "
        f"({LANDSCAPE_W}x{LANDSCAPE_H})"
    )


def _effective_rotation(layout: str, rotation: int) -> int:
    """Portrait (90/270) only exists for the dashboard layout."""
    rot = fx.normalize_rotation(rotation)
    if rot in (90, 270) and layout != LAYOUT_PHOTOPAINTER:
        logger.warning(f"screen_reversed={rot} (portrait) needs fb_layout=photopainter; using landscape")
        return 0
    return rot


def _apply_landscape_tft_canvas(layout: str, rotation: int = 0) -> None:
    """Size the Display canvas: 480×320, or 320×480 for portrait dashboard."""
    shared_data.width, shared_data.height = fx.canvas_size(_effective_rotation(layout, rotation))
    shared_data.config["lcd_color"] = True

    if layout == LAYOUT_CARDPUTER:
        # Design-ref CardputerZero so scale_factor_* enlarge absolute fonts.
        shared_data.config["ref_width"] = CARDPUTER_REF_W
        shared_data.config["ref_height"] = CARDPUTER_REF_H
        shared_data.scale_factor_x = LANDSCAPE_W / float(CARDPUTER_REF_W)
        shared_data.scale_factor_y = LANDSCAPE_H / float(CARDPUTER_REF_H)
        shared_data.text_frame_top = int(88 * shared_data.scale_factor_y)
        shared_data.text_frame_bottom = int(159 * shared_data.scale_factor_y)
        shared_data.y_text = shared_data.text_frame_top + 2
        shared_data.avatar_bottom_inset = 0
        ref_note = (
            f"Cardputer ref {CARDPUTER_REF_W}x{CARDPUTER_REF_H}, "
            f"sx={shared_data.scale_factor_x:.3f} "
            f"sy={shared_data.scale_factor_y:.3f}"
        )
    else:
        # Photopainter / billboard paint absolute 480×320 metrics — 1:1.
        shared_data.config["ref_width"] = LANDSCAPE_W
        shared_data.config["ref_height"] = LANDSCAPE_H
        shared_data.scale_factor_x = 1.0
        shared_data.scale_factor_y = 1.0
        shared_data.text_frame_top = 36
        shared_data.text_frame_bottom = LANDSCAPE_H - 28
        shared_data.y_text = shared_data.text_frame_top
        shared_data.avatar_bottom_inset = (
            BILLBOARD_AVATAR_INSET
            if layout == LAYOUT_BILLBOARD
            else PP_AVATAR_INSET
        )
        ref_note = (
            "photopainter dashboard 1:1"
            if layout == LAYOUT_PHOTOPAINTER
            else "billboard plaque 1:1"
        )

    try:
        if hasattr(shared_data, "wait_for_deferred_init"):
            shared_data.wait_for_deferred_init(timeout=30)
        shared_data.load_fonts()
        shared_data.load_images()
        logger.info(
            f"TFT canvas {shared_data.width}x{shared_data.height} "
            f"(rotation {rotation}, {ref_note}); fonts/images reloaded"
        )
    except Exception as exc:
        logger.warning(f"TFT canvas font/image reload incomplete: {exc}")


def _short_stat(val) -> str:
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


def _hero_status_word(raw: str) -> str:
    """Map Ragnar mode string to a short glanceable plaque word."""
    text = str(raw or "IDLE").strip().upper()
    if not text:
        return "IDLE"
    # Prefer first token for multi-word statuses; keep ALERT/SCAN/IDLE short.
    token = text.replace("_", " ").split()[0]
    aliases = {
        "SCANNING": "SCAN",
        "SCAN": "SCAN",
        "IDLE": "IDLE",
        "ALERT": "ALERT",
        "ATTACK": "ALERT",
        "ATTACKING": "ALERT",
        "WARN": "ALERT",
        "WARNING": "ALERT",
        "ERROR": "ALERT",
        "FAIL": "ALERT",
        "FAILED": "ALERT",
        "HACK": "SCAN",
        "HACKING": "SCAN",
        "LEARN": "SCAN",
        "LEARNING": "SCAN",
        "SLEEP": "IDLE",
        "SLEEPING": "IDLE",
        "AWAKE": "IDLE",
        "AWAKENING": "IDLE",
    }
    if token in aliases:
        return aliases[token]
    # Keep short status words as-is; truncate long ones for the hero slot.
    if len(token) <= 8:
        return token
    return token[:8]


def _clip_text(draw_font, text: str, max_w: int) -> str:
    text = str(text or "")
    if not text:
        return ""
    try:
        if draw_font.getlength(text) <= max_w:
            return text
    except Exception:
        return text[: max(1, max_w // 8)]
    # Ellipsis truncate for TN glanceability.
    ell = "…"
    while text and draw_font.getlength(text + ell) > max_w:
        text = text[:-1]
    return (text + ell) if text else ""


def _describe_status_chip(raw: str):
    """Map ragnarorch_status → (label, colour key) like PhotoPainter."""
    import re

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
    # CamelCase → spaced words for the chip.
    label = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", s)
    if len(label) > 22:
        label = label[:21] + "…"
    return label, "title"


# Page state, facts and inputs for the dashboard layout (see ragnar_fb_extras).
_PAGES = fx.PageCycler(timeout_s=fx.DEFAULT_PAGE_TIMEOUT)
_FACTS = fx.FactsCache(
    fetchers={
        "network": fx.network_facts,
        "system": lambda: fx.system_facts(_RAGNAR_ROOT),
        "header": fx.header_facts,
    }
)
_INPUT_STOP = threading.Event()
_GPIO_KEY = None
_ROTATION = 0


def _next_page(source: str = "key") -> None:
    page = _PAGES.next()
    logger.info(f"fb page → {page} ({source})")


def _start_page_inputs() -> None:
    """Touch tap and/or a GPIO button advance the page."""
    global _GPIO_KEY
    cfg = getattr(shared_data, "config", None) or {}
    try:
        _PAGES.timeout_s = float(cfg.get(fx.CFG_PAGE_TIMEOUT, fx.DEFAULT_PAGE_TIMEOUT) or 0)
    except (TypeError, ValueError):
        _PAGES.timeout_s = fx.DEFAULT_PAGE_TIMEOUT
    if cfg.get(fx.CFG_PAGE_TOUCH, True):
        fx.TouchTapListener(lambda: _next_page("touch"), stop_event=_INPUT_STOP, log=logger).start()
    try:
        pin = int(cfg.get(fx.CFG_PAGE_GPIO, fx.DEFAULT_PAGE_GPIO))
    except (TypeError, ValueError):
        pin = fx.DEFAULT_PAGE_GPIO
    key = fx.GpioKeyListener(pin, lambda: _next_page(f"GPIO {pin}"), log=logger)
    if key.start():
        _GPIO_KEY = key


def _sync_orientation(display) -> None:
    """Adopt a changed screen_reversed live; keep upstream's own rotation at 0."""
    global _ROTATION
    layout = _fb_layout_mode()
    want = _effective_rotation(layout, fx.orientation_from_config(shared_data.config))
    if getattr(shared_data, "screen_reversed", 0):
        shared_data.screen_reversed = 0
    if getattr(display, "screen_reversed", 0):
        display.screen_reversed = 0
    if want != _ROTATION:
        shared_data.width, shared_data.height = fx.canvas_size(want)
        helper = getattr(shared_data, "epd_helper", None)
        if helper is not None:
            helper.rotation = want
            if hasattr(helper, "invalidate_size_cache"):
                helper.invalidate_size_cache()
            # Force a real rewrite after orientation change.
            if hasattr(helper, "_last_packed"):
                helper._last_packed = None
        shared_data.fb_paint_key = None
        shared_data.fb_cached_frame = None
        logger.info(f"Orientation → {want} ({shared_data.width}x{shared_data.height})")
        _ROTATION = want


def _patch_page_sleep() -> None:
    """Between frames: wake early on a page change, apply orientation changes."""
    _orig_sleep = Display._sleep_interruptible

    def _sleep_interruptible(self, current_page):
        if getattr(self, "button_listener", None):
            _orig_sleep(self, current_page)
        else:
            seq0 = _PAGES.seq
            try:
                delay = float(getattr(self.shared_data, "screen_delay", 1) or 1)
            except (TypeError, ValueError):
                delay = 1.0
            wd_check = getattr(self, "_wardriving_active_cheap", None)
            wd0 = wd_check() if wd_check else None
            end = time.monotonic() + max(0.2, delay)
            while time.monotonic() < end and not self.shared_data.display_should_exit:
                if fx.consume_trigger_file():
                    _next_page("trigger file")
                if _PAGES.seq != seq0:
                    break
                if wd_check and wd_check() != wd0:
                    break
                time.sleep(0.1)
        try:
            _sync_orientation(self)
        except Exception as exc:
            logger.debug(f"orientation sync error: {exc}")

    Display._sleep_interruptible = _sleep_interruptible


def _assert_display_hooks() -> None:
    """Fail loudly if upstream renamed the Display methods we monkey-patch."""
    required = (
        "_render_main_cardputer",
        "_cardputer_landscape",
        "_lcd_color_panel",
        "_sleep_interruptible",
    )
    missing = [n for n in required if not callable(getattr(Display, n, None))]
    if missing:
        msg = (
            "MPI3501 fb0 dashboard: upstream display.Display is missing "
            f"{missing} — glass patches cannot attach. Update ragnar_with_eink_fb.py."
        )
        logger.error(msg)
        raise RuntimeError(msg)
    logger.info(f"Display hooks present for fb0 patches: {', '.join(required)}")


def _patch_photopainter_dashboard_layout() -> None:
    """Dashboard / Network / System pages, landscape or portrait (fx renderers)."""
    _assert_display_hooks()
    _orig = getattr(
        Display, "_render_main_cardputer_unscaled", Display._render_main_cardputer
    )

    def _render_main_pp_dashboard(self, image, draw, W, H):
        page = _PAGES.current()
        key = fx.paint_key(self, page, W, H, facts_cache=_FACTS)
        cached = getattr(shared_data, "fb_cached_frame", None)
        if (
            key == getattr(shared_data, "fb_paint_key", object())
            and cached is not None
            and getattr(cached, "size", None) == (W, H)
            and getattr(image, "size", None) == (W, H)
        ):
            image.paste(cached, (0, 0))
            shared_data.fb_paint_unchanged = True
            return
        fx.render_page(self, page, image, draw, W, H, facts_cache=_FACTS)
        try:
            shared_data.fb_cached_frame = image.copy()
        except Exception:
            shared_data.fb_cached_frame = None
        shared_data.fb_paint_key = key
        shared_data.fb_paint_unchanged = False

    Display._render_main_cardputer = _render_main_pp_dashboard
    Display._render_main_cardputer_unscaled = _orig
    Display._render_main_pp_dashboard = _render_main_pp_dashboard
    _patch_page_sleep()
    logger.info(
        "Patched Display PAGE_MAIN → PhotoPainter dashboard + Network/System pages "
        f"(avatar col {fx.PP_AVATAR_COL_W}px)"
    )


def _patch_billboard_plaque_layout() -> None:
    """Replace PAGE_MAIN with a desk-brick billboard plaque (default)."""
    from PIL import Image

    _orig = getattr(
        Display, "_render_main_cardputer_unscaled", Display._render_main_cardputer
    )

    def _render_main_billboard(self, image, draw, W, H):
        sd = self.shared_data
        rgb = getattr(image, "mode", "1") == "RGB"
        c = lambda key: self._wd_c(draw, key)

        # Dark fill for TN contrast (colour path already black; ensure).
        try:
            draw.rectangle((0, 0, W, H), fill=(0, 0, 0) if rgb else 0)
        except Exception:
            pass

        # --- corner avatar watermark (does not own the hero column) ---
        inset = BILLBOARD_AVATAR_INSET
        sprite = None
        vk = getattr(sd, "imagegen", None)
        if rgb and vk is not None:
            try:
                sprite = sd.color_sprite(vk)
            except Exception:
                sprite = None
        if sprite is None and vk is not None:
            sprite = vk
        avatar_reserve = 0
        if sprite is not None:
            try:
                max_h = min(BILLBOARD_AVATAR_MAX_H, H - inset * 2)
                max_w = max(48, int(W * BILLBOARD_AVATAR_MAX_W_FRAC))
                if sprite.height > max_h or sprite.width > max_w:
                    ratio = min(
                        max_h / float(max(sprite.height, 1)),
                        max_w / float(max(sprite.width, 1)),
                    )
                    sprite = sprite.resize(
                        (
                            max(1, int(sprite.width * ratio)),
                            max(1, int(sprite.height * ratio)),
                        ),
                        Image.LANCZOS
                        if sprite.mode in ("RGB", "RGBA")
                        else Image.NEAREST,
                    )
                # Bottom-right watermark, clear of metal bezel + stats.
                ax = W - sprite.width - inset
                ay = H - sprite.height - inset
                avatar_reserve = sprite.width + inset + 8
                if sprite.mode == "RGBA":
                    # Soft watermark: reduce alpha so hero stays primary.
                    try:
                        r, g, b, a = sprite.split()
                        a = a.point(lambda p: int(p * 0.65))
                        sprite = Image.merge("RGBA", (r, g, b, a))
                    except Exception:
                        pass
                    image.paste(sprite, (ax, ay), sprite)
                else:
                    image.paste(sprite, (ax, ay))
            except Exception as exc:
                logger.debug(f"billboard avatar error: {exc}")
                avatar_reserve = 0

        # --- top strip: wifi/IP + unit name ---
        top_font = self._font_at("Arial.ttf", 22)
        name_font = self._font_at("Viking.TTF", 28) or self._font_at(
            "Arial.ttf", 26
        )
        left_x = 12
        top_y = 10
        left_used = left_x
        try:
            if getattr(sd, "ap_mode_active", False):
                ap_text = "AP"
                if getattr(sd, "ap_client_count", 0) > 0:
                    ap_text = f"AP:{sd.ap_client_count}"
                draw.text((left_x, top_y), ap_text, font=top_font, fill=c("warn"))
                left_used = left_x + int(top_font.getlength(ap_text)) + 10
            elif getattr(sd, "wifi_connected", False) or getattr(
                sd, "network_connected", False
            ):
                # Simple high-contrast wifi chevrons (TN-readable).
                cx, cy = left_x + 8, top_y + 14
                try:
                    q = getattr(sd, "wifi_signal_quality", None)
                    if q is None:
                        q = self._dbm_to_quality(
                            getattr(sd, "wifi_signal_dbm", None)
                        )
                    waves = max(1, min(3, self.get_wifi_wave_count(q)))
                except Exception:
                    waves = 3
                for i in range(waves):
                    r = 4 + i * 4
                    draw.arc(
                        (cx - r, cy - r, cx + r, cy + r),
                        start=225,
                        end=315,
                        fill=c("good"),
                        width=2,
                    )
                left_used = left_x + 28
                try:
                    ip_octet = self.get_wifi_ip_last_octet()
                except Exception:
                    ip_octet = None
                if not ip_octet:
                    # Fall back to any interface last octet for LAN/eth.
                    try:
                        import socket

                        # Best-effort: UDP connect trick for primary IP.
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        s.settimeout(0.2)
                        s.connect(("8.8.8.8", 80))
                        ip = s.getsockname()[0]
                        s.close()
                        parts = ip.split(".")
                        if len(parts) == 4:
                            ip_octet = f".{parts[3]}"
                    except Exception:
                        ip_octet = None
                if ip_octet:
                    draw.text(
                        (left_used, top_y + 2),
                        ip_octet,
                        font=top_font,
                        fill=c("ink"),
                    )
                    left_used += int(top_font.getlength(ip_octet)) + 12
        except Exception:
            pass

        title = self._unit_display_title()
        # Keep title clear of avatar watermark on the right.
        name_max = max(80, W - left_used - inset - 100)
        title_font = self._fit_font("Viking.TTF", name_font, title, name_max)
        draw.text(
            (left_used, top_y - 2),
            title,
            font=title_font,
            fill=c("title"),
        )
        draw.line((10, 42, W - 10, 42), fill=c("frame"), width=1)

        # --- center hero status word ---
        try:
            sd.update_ragnarstatus()
        except Exception:
            pass
        hero = _hero_status_word(
            getattr(sd, "ragnarstatustext", None)
            or getattr(sd, "ragnarorch_status", None)
            or "IDLE"
        )
        hero_font = self._font_at("Arial.ttf", 92)
        # Shrink until it fits with side margins.
        for size in range(92, 48, -4):
            hero_font = self._font_at("Arial.ttf", size)
            if hero_font.getlength(hero) <= W - 40:
                break
        hero_w = hero_font.getlength(hero)
        hero_h = getattr(hero_font, "size", 72)
        hero_x = (W - hero_w) / 2
        hero_y = 58
        # Status tint: idle/title gold, scan cyan, alert red.
        if hero == "ALERT":
            hero_fill = c("bad")
        elif hero == "SCAN":
            hero_fill = c("b5")
        else:
            hero_fill = c("title")
        draw.text((hero_x, hero_y), hero, font=hero_font, fill=hero_fill)

        # Optional thin mode ticks under hero (not a fake dock).
        tick_y = hero_y + hero_h + 6
        modes = ("IDLE", "SCAN", "ALERT")
        tick_font = self._font_at("Arial.ttf", 12)
        gap = W // (len(modes) + 1)
        for i, m in enumerate(modes):
            tx = gap * (i + 1) - tick_font.getlength(m) / 2
            fill = c("title") if m == hero else c("dim")
            draw.text((tx, tick_y), m, font=tick_font, fill=fill)
            if m == hero:
                underline_y = tick_y + tick_font.size + 2
                mw = tick_font.getlength(m)
                draw.line(
                    (tx, underline_y, tx + mw, underline_y),
                    fill=fill,
                    width=2,
                )

        # --- three large stats: hosts · vulns · creds ---
        # Keep the row clear of the bottom-right watermark.
        stats = [
            (_short_stat(getattr(sd, "targetnbr", 0)), "hosts", "good"),
            (_short_stat(getattr(sd, "vulnnbr", 0)), "vulns", "bad"),
            (_short_stat(getattr(sd, "crednbr", 0)), "creds", "warn"),
        ]
        stat_val_font = self._font_at("Arial.ttf", 36)
        stat_lbl_font = self._font_at("Arial.ttf", 16)
        stats_y = tick_y + 28
        stats_right = max(280, W - max(avatar_reserve, 96))
        slot = stats_right // 3
        for i, (val, label, tint) in enumerate(stats):
            cx = slot * i + slot // 2
            vw = stat_val_font.getlength(val)
            lw = stat_lbl_font.getlength(label)
            draw.text(
                (cx - vw / 2, stats_y),
                val,
                font=stat_val_font,
                fill=c(tint),
            )
            draw.text(
                (cx - lw / 2, stats_y + 40),
                label,
                font=stat_lbl_font,
                fill=c("dim"),
            )

        # --- bottom chat / status line ---
        chat_font = self._font_at("Arial.ttf", 18)
        chat_y = H - inset - chat_font.size - 4
        draw.line(
            (10, chat_y - 8, max(20, W - max(avatar_reserve, 24)), chat_y - 8),
            fill=c("frame"),
            width=1,
        )
        says = str(getattr(sd, "ragnarsays", "") or "").strip()
        if not says:
            says = str(getattr(sd, "ragnarstatustext2", "") or "").strip()
        # Leave room so text does not run under the watermark.
        chat_max = max(120, W - inset * 2 - max(avatar_reserve, 96))
        chat = _clip_text(chat_font, says, chat_max)
        if chat:
            draw.text((12, chat_y), chat, font=chat_font, fill=c("ink"))

    Display._render_main_cardputer = _render_main_billboard
    Display._render_main_cardputer_unscaled = _orig
    Display._render_main_billboard = _render_main_billboard
    logger.info(
        "Patched Display PAGE_MAIN → billboard plaque "
        f"({LANDSCAPE_W}x{LANDSCAPE_H}, avatar inset {BILLBOARD_AVATAR_INSET}px)"
    )


def _patch_cardputer_layout_scale() -> None:
    """Scale `_render_main_cardputer` absolute metrics from 320×170 → canvas H.

    Legacy revert path (`RAGNAR_FB_LAYOUT=cardputer`). Upstream PAGE_MAIN
    hard-codes font sizes for CardputerZero; multiply by layout_s = H/170.
    """
    from PIL import Image

    _orig = Display._render_main_cardputer

    def _render_main_cardputer(self, image, draw, W, H):
        sd = self.shared_data
        rgb = getattr(image, "mode", "1") == "RGB"
        c = lambda key: self._wd_c(draw, key)
        layout_s = max(1.0, float(H) / float(CARDPUTER_REF_H))
        type_s = layout_s * 1.15
        font = self._font_at("Arial.ttf", max(16, int(11 * type_s)))
        small = self._font_at("Arial.ttf", max(14, int(10 * type_s)))
        status_font = self._font_at("Arial.ttf", max(20, int(14 * type_s)))
        viking_base = getattr(sd, "font_viking", None)
        viking_size = max(
            int(14 * type_s),
            int(getattr(viking_base, "size", 0) or 0),
        )
        title_fallback = self._font_at("Viking.TTF", viking_size) or font
        icon_target = max(24, int(18 * layout_s))

        def _S(v):
            return int(round(v * layout_s))

        def _scaled_icon(icon):
            if icon is None:
                return None
            try:
                if max(icon.size) >= icon_target:
                    return icon
                ratio = icon_target / float(max(icon.size))
                return icon.resize(
                    (
                        max(1, int(icon.width * ratio)),
                        max(1, int(icon.height * ratio)),
                    ),
                    Image.NEAREST,
                )
            except Exception:
                return icon

        vk = getattr(sd, "imagegen", None)
        box = H - _S(8)
        art_w = 0
        sprite = None
        if rgb and vk is not None:
            try:
                sprite = sd.color_sprite(vk)
            except Exception:
                sprite = None
        if sprite is None and vk is not None:
            sprite = vk
        if sprite is not None:
            try:
                max_art_w = max(1, int(W * AVATAR_MAX_WIDTH_FRAC))
                if sprite.height > box:
                    ratio = box / float(sprite.height)
                    sprite = sprite.resize(
                        (max(1, int(sprite.width * ratio)), box),
                        Image.LANCZOS
                        if sprite.mode in ("RGB", "RGBA")
                        else Image.NEAREST,
                    )
                else:
                    n = max(1, box // max(sprite.height, 1))
                    if n > 1:
                        sprite = sprite.resize(
                            (sprite.width * n, sprite.height * n),
                            Image.NEAREST,
                        )
                if sprite.width > max_art_w:
                    ratio = max_art_w / float(sprite.width)
                    sprite = sprite.resize(
                        (
                            max_art_w,
                            max(1, int(sprite.height * ratio)),
                        ),
                        Image.LANCZOS
                        if sprite.mode in ("RGB", "RGBA")
                        else Image.NEAREST,
                    )
                art_w = sprite.width
                pos = (W - art_w - 2, H - sprite.height - 1)
                if sprite.mode == "RGBA":
                    image.paste(sprite, pos, sprite)
                else:
                    image.paste(sprite, pos)
            except Exception as e:
                logger.debug(f"cardputer character render error: {e}")
                art_w = 0
        col_w = W - art_w - 6 if art_w else W - 2

        left_used = _S(3)
        try:
            if getattr(sd, "ap_mode_active", False):
                ap_text = "AP"
                if getattr(sd, "ap_client_count", 0) > 0:
                    ap_text = f"AP:{sd.ap_client_count}"
                draw.text((_S(3), _S(4)), ap_text, font=font, fill=c("warn"))
                left_used = _S(3) + int(font.getlength(ap_text))
            elif getattr(sd, "wifi_connected", False):
                try:
                    q = getattr(sd, "wifi_signal_quality", None)
                    if q is None:
                        q = self._dbm_to_quality(
                            getattr(sd, "wifi_signal_dbm", None)
                        )
                    waves = max(1, min(3, self.get_wifi_wave_count(q)))
                except Exception:
                    waves = 3
                cx, cy = _S(8), _S(15)
                for i in range(waves):
                    r = _S(3 + i * 3)
                    draw.arc(
                        (cx - r, cy - r, cx + r, cy + r),
                        start=225,
                        end=315,
                        fill=c("good"),
                        width=max(1, _S(1)),
                    )
                left_used = _S(18)
                try:
                    ip_octet = self.get_wifi_ip_last_octet()
                except Exception:
                    ip_octet = None
                if ip_octet:
                    draw.text(
                        (_S(19), _S(5)),
                        ip_octet,
                        font=small,
                        fill=c("dim"),
                    )
                    left_used = _S(19) + int(small.getlength(ip_octet))
        except Exception:
            pass
        bat_w = 0
        left_pad = left_used + _S(4)
        avail = col_w - left_pad - bat_w - 2
        _title = self._unit_display_title()
        title_font = self._fit_font(
            "Viking.TTF", title_fallback, _title, avail
        )
        tw = title_font.getlength(_title)
        draw.text(
            (left_pad + (avail - tw) / 2, _S(3)),
            _title,
            font=title_font,
            fill=c("title"),
        )
        draw.line((1, _S(21), col_w, _S(21)), fill=c("frame"))

        def _row(y, items):
            slot = col_w // len(items)
            for i, (icon, val, tint) in enumerate(items):
                x = i * slot + 2
                tx = x
                icon = _scaled_icon(icon)
                if icon is not None:
                    try:
                        self._paste_ink(image, icon, (x, y), c(tint))
                        tx = x + icon.width + 2
                    except Exception:
                        pass
                draw.text(
                    (tx, y + max(2, _S(3))),
                    _short_stat(val),
                    font=font,
                    fill=c("ink"),
                )

        _row(
            _S(25),
            [
                (getattr(sd, "target", None), sd.targetnbr, "good"),
                (getattr(sd, "port", None), sd.portnbr, "b5"),
                (getattr(sd, "vuln", None), sd.vulnnbr, "bad"),
                (getattr(sd, "cred", None), sd.crednbr, "warn"),
            ],
        )
        _row(
            _S(46),
            [
                (getattr(sd, "zombie", None), sd.zombiesnbr, "b6"),
                (getattr(sd, "data", None), sd.datanbr, "ble"),
                (getattr(sd, "money", None), sd.coinnbr, "title"),
                (getattr(sd, "attacks", None), sd.attacksnbr, "b24"),
            ],
        )
        draw.line((1, _S(67), col_w, _S(67)), fill=c("frame"))

        try:
            sd.update_ragnarstatus()
        except Exception:
            pass
        tx = _S(4)
        icon = _scaled_icon(getattr(sd, "ragnarstatusimage", None))
        if icon is not None:
            try:
                self._paste_ink(image, icon, (_S(3), _S(70)), c("title"))
                tx = _S(3) + icon.width + _S(4)
            except Exception:
                pass
        line_w = col_w - tx

        def _clip(text, f):
            text = str(text or "")
            while text and f.getlength(text) > line_w:
                text = text[:-1]
            return text

        status_y = _S(71)
        ssid_y = max(_S(85), status_y + status_font.size + 2)
        sep_y = max(_S(101), ssid_y + small.size + _S(4))
        draw.text(
            (tx, status_y),
            _clip(getattr(sd, "ragnarstatustext", ""), status_font),
            font=status_font,
            fill=c("title"),
        )
        draw.text(
            (tx, ssid_y),
            _clip(getattr(sd, "ragnarstatustext2", ""), small),
            font=small,
            fill=c("dim"),
        )
        draw.line((1, sep_y, col_w, sep_y), fill=c("frame"))

        says = str(getattr(sd, "ragnarsays", "") or "")
        if says:
            say_font = self._font_at("Arial.ttf", max(16, int(13 * type_s)))
            try:
                lines = sd.wrap_text(says, say_font, col_w - _S(6))
            except Exception:
                lines = [says]
            y = sep_y + _S(4)
            line_h = max(_S(14), say_font.size + 3)
            for line in lines:
                if y > H - line_h:
                    break
                draw.text((_S(4), y), line, font=say_font, fill=c("ink"))
                y += line_h

    Display._render_main_cardputer = _render_main_cardputer
    Display._render_main_cardputer_unscaled = _orig
    logger.info(
        "Patched Display._render_main_cardputer for MPI3501 scale "
        f"(layout_s≈{LANDSCAPE_H / float(CARDPUTER_REF_H):.2f}, "
        f"avatar max {AVATAR_MAX_WIDTH_FRAC:.0%} W)"
    )


class Fb0EPDHelper:
    """Stand-in EPD helper: write finished frames to /dev/fb0 only."""

    def __init__(self, fb_path: str = FB_PATH):
        self.fb_path = fb_path
        self.width, self.height = _read_fb_size()
        self._size_cached = True
        self._lock = threading.Lock()
        self._bgrx = True  # ili9486drmfb on this image expects B,G,R,X
        self._pil = None
        self._boost_contrast = False
        self.rotation = 0  # screen_reversed, applied here (upstream held at 0)
        self._last_packed = None  # bytes of last successful BGRX write
        self._pack_buf = None

    def _pil_mod(self):
        if self._pil is None:
            from PIL import Image

            self._pil = Image
        return self._pil

    def init_partial_update(self):
        return None

    def init_full_update(self):
        return None

    def clear(self):
        try:
            with open(self.fb_path, "wb") as fb:
                fb.write(b"\x00" * (self.width * self.height * 4))
            self._last_packed = None
        except OSError as exc:
            logger.warning(f"fb0 clear failed: {exc}")

    def sleep(self):
        return None

    def display_partial(self, image):
        self._blit(image)

    def display_full(self, image):
        self._blit(image)

    def invalidate_size_cache(self):
        self._size_cached = False

    def _ensure_size(self):
        if not self._size_cached:
            self.width, self.height = _read_fb_size()
            self._size_cached = True

    def _prepare_rgb(self, image):
        Image = self._pil_mod()
        rgb = image.convert("RGB")
        fb_w, fb_h = self.width, self.height

        ops = fx.fb_transposes(rgb.size, (fb_w, fb_h), self.rotation)
        if ops is not None:
            rgb = fx.apply_transposes(rgb, ops)
        elif rgb.size == (LANDSCAPE_W, LANDSCAPE_H) and (fb_w, fb_h) == (
            LANDSCAPE_H,
            LANDSCAPE_W,
        ):
            rgb = rgb.transpose(Image.Transpose.ROTATE_90)
        else:
            src_w, src_h = rgb.size
            scale = max(
                1,
                min(fb_w // max(src_w, 1), fb_h // max(src_h, 1)),
            )
            if (
                scale >= 2
                and src_w * scale <= fb_w
                and src_h * scale <= fb_h
            ):
                scaled = rgb.resize(
                    (src_w * scale, src_h * scale), Image.NEAREST
                )
                canvas = Image.new("RGB", (fb_w, fb_h), (0, 0, 0))
                ox = (fb_w - scaled.width) // 2
                oy = (fb_h - scaled.height) // 2
                canvas.paste(scaled, (ox, oy))
                rgb = canvas
            else:
                rgb = rgb.resize((fb_w, fb_h), Image.NEAREST)

        src_mode = getattr(image, "mode", "RGB")
        if self._boost_contrast and src_mode in ("1", "L"):
            from PIL import ImageOps

            gray = ImageOps.grayscale(rgb)
            rgb = gray.point(lambda p: 0 if p < 160 else 255, mode="L").convert(
                "RGB"
            )
        return rgb

    @staticmethod
    def _pack_bgrx(rgb) -> bytes:
        """Fast BGRX packing via PIL channel swap (C path, not a Python pixel loop)."""
        # Ensure RGB then build RGBA with channels reordered to B,G,R,A(=0).
        if rgb.mode != "RGB":
            rgb = rgb.convert("RGB")
        r, g, b = rgb.split()
        # Fully opaque alpha; DRM ignores it but keeps 4-byte stride.
        from PIL import Image as _Image
        a = _Image.new("L", rgb.size, 0)
        return _Image.merge("RGBA", (b, g, r, a)).tobytes()

    def _heartbeat(self):
        """Keep /api/lcd/status 'Frames reaching the glass' fresh on skipped blits."""
        shared_data.fb_last_blit = time.time()

    def _blit(self, image) -> None:
        try:
            # Paint-key short circuit (set by the dashboard renderer): nothing
            # changed, so skip pack + write but heartbeat last_blit.
            if getattr(shared_data, "fb_paint_unchanged", False):
                shared_data.fb_paint_unchanged = False
                self._heartbeat()
                return

            _unbind_fbcon()  # no-op after first successful unbind
            self._ensure_size()
            rgb = self._prepare_rgb(image)
            if rgb.size != (self.width, self.height):
                Image = self._pil_mod()
                rgb = rgb.resize((self.width, self.height), Image.NEAREST)

            if self._bgrx:
                packed = self._pack_bgrx(rgb)
            else:
                # RGBX fallback
                from PIL import Image as _Image
                r, g, b = rgb.split()
                a = _Image.new("L", rgb.size, 0)
                packed = _Image.merge("RGBA", (r, g, b, a)).tobytes()

            # Deduplicate identical frames (covers upstream's double display_partial).
            if packed == self._last_packed:
                self._heartbeat()
                return

            with self._lock:
                with open(self.fb_path, "wb") as fb:
                    fb.write(packed)
            self._last_packed = packed
            shared_data.fb_frames = int(getattr(shared_data, "fb_frames", 0) or 0) + 1
            shared_data.fb_last_blit = time.time()
            shared_data.fb_last_error = None
        except Exception as exc:
            # Force a size re-read next time in case the mode flipped.
            self._size_cached = False
            shared_data.fb_last_error = str(exc)
            logger.error(f"fb0 blit failed: {exc}")



class Ragnar:
    """Same core as headlessRagnar, plus the e-ink Display → fb0 path."""

    def __init__(self, shared_data_obj):
        self.shared_data = shared_data_obj
        self.commentaire_ia = Commentaireia()
        self.orchestrator_thread = None
        self.orchestrator = None
        self.wifi_manager = WiFiManager(self.shared_data)
        self.shared_data.ragnar_instance = self
        self.shared_data.headless_mode = True

    def run(self):
        layout = _fb_layout_mode()
        logger.info(
            f"RAGNAR MAIN THREAD STARTING (headless SPI, {layout} layout on fb0)"
        )
        self.wifi_manager.start()
        loop_count = 0
        while not self.shared_data.should_exit:
            loop_count += 1
            if loop_count % 6 == 1:
                logger.info(
                    f"Ragnar main loop iteration {loop_count}, "
                    f"manual_mode={self.shared_data.manual_mode}"
                )
            if not self.shared_data.manual_mode:
                self.check_and_start_orchestrator()
            time.sleep(10)
        logger.info("Ragnar main loop exited")

    def check_and_start_orchestrator(self):
        network_connected = self.wifi_manager.check_network_connectivity()
        connection_type = getattr(self.wifi_manager, "last_connection_type", None)
        self.shared_data.network_connected = network_connected
        self.shared_data.wifi_connected = connection_type == "wifi"
        self.shared_data.lan_connected = connection_type == "ethernet"
        if network_connected:
            if self.orchestrator_thread is None or not self.orchestrator_thread.is_alive():
                self.start_orchestrator()

    def start_orchestrator(self):
        self.shared_data.manual_mode = False
        self.shared_data.orchestrator_should_exit = False
        if self.wifi_manager.check_network_connectivity():
            connection_type = getattr(self.wifi_manager, "last_connection_type", None)
            self.shared_data.network_connected = True
            self.shared_data.wifi_connected = connection_type == "wifi"
            self.shared_data.lan_connected = connection_type == "ethernet"
            if self.orchestrator_thread is None or not self.orchestrator_thread.is_alive():
                self.orchestrator = Orchestrator()
                self.orchestrator_thread = threading.Thread(
                    target=self.orchestrator.run, name="RagnarOrchestrator"
                )
                self.orchestrator_thread.start()
                logger.info("Orchestrator thread started")
        else:
            logger.warning("Cannot start Orchestrator yet: no network")

    def stop_orchestrator(self):
        self.shared_data.manual_mode = True
        if self.orchestrator_thread is not None and self.orchestrator_thread.is_alive():
            self.shared_data.orchestrator_should_exit = True
            self.orchestrator_thread.join(timeout=10)
            self.shared_data.ragnarorch_status = "IDLE"
            self.shared_data.ragnarstatustext2 = ""
            self.shared_data.manual_mode = True

    def stop(self):
        self.stop_orchestrator()
        if hasattr(self, "wifi_manager"):
            try:
                self.wifi_manager.stop()
            except Exception as exc:
                logger.error(f"Error stopping WiFiManager: {exc}")
        self.shared_data.should_exit = True
        self.shared_data.orchestrator_should_exit = True
        self.shared_data.display_should_exit = True
        self.shared_data.webapp_should_exit = True


def start_display():
    """Attach Fb0 helper and start Display.run in a daemon thread."""
    global _ROTATION
    layout = _fb_layout_mode()
    rotation = _effective_rotation(layout, fx.orientation_from_config(shared_data.config))
    _ROTATION = rotation
    _unbind_fbcon()
    _patch_cardputer_layout_gates()
    _apply_landscape_tft_canvas(layout, rotation)
    if layout == LAYOUT_CARDPUTER:
        _patch_cardputer_layout_scale()
    elif layout == LAYOUT_BILLBOARD:
        _patch_billboard_plaque_layout()
    else:
        _patch_photopainter_dashboard_layout()
    shared_data.display_should_exit = False
    shared_data.epd_helper = Fb0EPDHelper()
    shared_data.epd_helper.rotation = rotation
    shared_data.screen_reversed = 0
    fb_w, fb_h = shared_data.epd_helper.width, shared_data.epd_helper.height
    display = Display(shared_data)
    display.render_w = shared_data.width
    display.render_h = shared_data.height
    display.screen_reversed = 0
    display.web_screen_reversed = 0
    thread = threading.Thread(target=display.run, name="RagnarEinkFb", daemon=True)
    thread.start()
    shared_data.display_instance = display
    if layout == LAYOUT_PHOTOPAINTER:
        try:
            _start_page_inputs()
        except Exception as exc:
            logger.warning(f"page inputs unavailable: {exc}")
    if layout == LAYOUT_PHOTOPAINTER:
        # Start-up frame: the display loop waits for deferred init (fonts,
        # images) before its first dashboard frame, so until then the glass
        # would keep the previous "Ragnar stopped" frame or a blank fb.
        try:
            img = fx.render_stopped_frame(
                (shared_data.width, shared_data.height),
                fontdir=getattr(shared_data, "fontdir", None),
                title="Starting Ragnar", note="Loading, please wait…")
            shared_data.epd_helper.display_full(img)
        except Exception as exc:
            logger.warning(f"start-up frame not drawn: {exc}")
    logger.info(
        f"{layout} Display → fb0 started (rotation {rotation}, "
        f"canvas {shared_data.width}x{shared_data.height} → fb {fb_w}x{fb_h})"
    )
    return thread


# systemd gives TimeoutStopSec=5 before SIGKILL; finish well inside it.
EXIT_JOIN_BUDGET_S = 2.5
_exit_started = False


def _draw_stopped_frame() -> None:
    helper = getattr(shared_data, "epd_helper", None)
    if helper is None:
        return
    try:
        size = (shared_data.width, shared_data.height)
        img = fx.render_stopped_frame(size, fontdir=getattr(shared_data, "fontdir", None))
        helper.display_full(img)
        try:
            img.save(os.path.join(shared_data.webdir, "screen.png"))
        except Exception:
            pass
    except Exception as exc:
        logger.warning(f"stopped frame not drawn: {exc}")


def handle_exit(sig, frame, display_thread, ragnar_thread, web_thread):
    """Bounded shutdown: flag every loop, wait ≤2.5 s, draw a final frame, exit.

    The old path joined the display thread with no timeout, the Ragnar loop
    for up to 10 s (it sleeps 10 s) and the orchestrator for 10 s, so systemd
    hit TimeoutStopSec=5 and SIGKILLed it ("failed (timeout)").
    """
    global _exit_started
    if _exit_started:
        return
    _exit_started = True
    t0 = time.monotonic()
    logger.info("Received exit signal, initiating clean shutdown...")
    shared_data.should_exit = True
    shared_data.orchestrator_should_exit = True
    shared_data.display_should_exit = True
    shared_data.webapp_should_exit = True
    _INPUT_STOP.set()
    if _GPIO_KEY is not None:
        _GPIO_KEY.close()

    def _stop_ragnar():
        inst = getattr(shared_data, "ragnar_instance", None)
        if inst:
            try:
                inst.stop()
            except Exception as exc:
                logger.error(f"Error while stopping Ragnar instance: {exc}")

    stopper = threading.Thread(target=_stop_ragnar, name="RagnarStop", daemon=True)
    stopper.start()
    deadline = t0 + EXIT_JOIN_BUDGET_S
    for th in (display_thread, stopper, ragnar_thread, web_thread):
        if th is not None and th.is_alive():
            th.join(timeout=max(0.0, deadline - time.monotonic()))
    _draw_stopped_frame()
    left = [t.name for t in threading.enumerate() if t.is_alive() and t is not threading.main_thread()]
    logger.info(
        f"Shutdown done in {time.monotonic() - t0:.1f}s"
        + (f" (left running, ended by exit: {', '.join(left[:6])})" if left else "")
    )
    try:
        logging.shutdown()
    except Exception:
        pass
    os._exit(0)


if __name__ == "__main__":
    load_env()
    layout = _fb_layout_mode()
    logger.info(
        f"Starting Ragnar with {layout} status on MPI3501 fb0"
    )
    try:
        shared_data.load_config()
        shared_data.config["pwnagotchi_mode"] = "ragnar"
        shared_data.config["pwnagotchi_last_status"] = "Ragnar service is running"
        if shared_data.config.get("epd_type") in ("ili9486", "ili9488", "st7789v2"):
            shared_data.config["epd_type"] = "epd2in13_V4"
        shared_data.config["kiosk_enabled"] = False
        shared_data.config["lcd_color"] = True
        # screen_reversed is now OUR orientation setting (read in start_display);
        # upstream's own rotation is held at 0 at runtime instead.
        shared_data.config["web_screen_reversed"] = 0
        # Default to PhotoPainter dashboard; keep billboard/cardputer as revert.
        cur = str(shared_data.config.get("fb_layout") or "").strip().lower()
        if cur not in _LAYOUT_ALIASES:
            shared_data.config["fb_layout"] = LAYOUT_PHOTOPAINTER
        elif cur == LAYOUT_DASHBOARD:
            shared_data.config["fb_layout"] = LAYOUT_PHOTOPAINTER
        elif cur == LAYOUT_BILLBOARD:
            # Migrate prior default plaque → dashboard once (env can still pin).
            if not (os.environ.get("RAGNAR_FB_LAYOUT") or "").strip():
                shared_data.config["fb_layout"] = LAYOUT_PHOTOPAINTER
        shared_data.screen_reversed = 0
        shared_data.web_screen_reversed = 0
        shared_data.save_config()

        try:
            subprocess.Popen(
                ["systemctl", "stop", "ragnar-swap-button"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (FileNotFoundError, OSError):
            pass

        ragnar = Ragnar(shared_data)
        shared_data.ragnar_instance = ragnar
        ragnar_thread = threading.Thread(target=ragnar.run, name="RagnarMain", daemon=True)
        ragnar_thread.start()

        display_thread = start_display()

        if shared_data.config.get("websrv", True):
            try:
                web_port = int(os.environ.get("RAGNAR_WEB_PORT", "8000"))
            except ValueError:
                web_port = 8000
            web_thread = threading.Thread(
                target=lambda: run_server(port=web_port),
                name="RagnarWeb",
                daemon=True,
            )
            web_thread.start()
        else:
            web_thread = None

        signal.signal(
            signal.SIGINT,
            lambda sig, frame: handle_exit(
                sig, frame, display_thread, ragnar_thread, web_thread
            ),
        )
        signal.signal(
            signal.SIGTERM,
            lambda sig, frame: handle_exit(
                sig, frame, display_thread, ragnar_thread, web_thread
            ),
        )

        while True:
            time.sleep(1)
    except Exception as exc:
        logger.error(f"An exception occurred during startup: {exc}")
        if "ragnar" in locals():
            try:
                ragnar.stop()
            except Exception:
                pass
        sys.exit(1)
