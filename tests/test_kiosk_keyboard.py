"""Kiosk on-screen keyboard: Ragnar's own, in the web UI (web/scripts/kiosk_keyboard.js).

The OS keyboards never popped up by themselves in the kiosk (matchbox-keyboard sat behind Chromium's
full-screen window on X; squeekboard needs Chromium's Wayland IME). The wrapper now opens the page with
?osk=1 and only starts an OS keyboard with RAGNAR_KIOSK_OSK=os.
"""
import html
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "web", "scripts", "kiosk_keyboard.js")
WRAPPER = os.path.join(ROOT, "scripts", "ragnar_kiosk_run.sh")


def _read(p):
    return open(p, encoding="utf-8").read()


def test_wrapper_parses_and_defaults_to_the_web_keyboard():
    assert subprocess.run(["bash", "-n", WRAPPER]).returncode == 0
    w = _read(WRAPPER)
    assert "&osk=1" in w and "--app=$FINAL_URL" in w      # ?osk=1 reaches Chromium's --app URL
    assert 'OSK_MODE" == "os"' in w                         # OS keyboards only on request
    assert '[[ "${OSK_OS:-0}" -eq 1 ]] || return 0' in w    # session mode
    assert 'if [[ "$OSK_OS" -eq 1 ]]; then' in w            # own-X mode


@pytest.mark.parametrize("page", ["index_modern.html", "login.html", "wifi_config.html"])
def test_kiosk_pages_load_the_keyboard(page):
    assert "/web/scripts/kiosk_keyboard.js" in _read(os.path.join(ROOT, "web", page))


def test_terminal_hook_exists():
    assert "window.ragnarTerminalSend" in _read(os.path.join(ROOT, "web", "scripts", "ragnar_modern.js"))


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_syntax():
    assert subprocess.run(["node", "--check", JS]).returncode == 0


def _chromium():
    return shutil.which("chromium") or shutil.which("chromium-browser")


@pytest.mark.skipif(_chromium() is None, reason="chromium not installed")
@pytest.mark.parametrize("size", ["800,480", "480,320"])
def test_keyboard_in_a_real_browser(tmp_path, size):
    """Typing, shift/caps, å ä ö, symbols, backspace, caret, Enter submits, maxlength, textarea newline,
    terminal bytes (ls, Enter, Ctrl+C, Esc, Left), hide — in headless Chromium."""
    shutil.copy(os.path.join(ROOT, "tests", "fixtures", "kiosk_keyboard_harness.html"), tmp_path / "harness.html")
    shutil.copy(JS, tmp_path / "kiosk_keyboard.js")
    url = f"file://{tmp_path}/harness.html?kiosk=1&osk=1"
    out = subprocess.run([_chromium(), "--headless=new", "--no-sandbox", "--disable-gpu", f"--window-size={size}",
                          "--virtual-time-budget=5000", "--dump-dom", url],
                         capture_output=True, text=True, timeout=90).stdout
    m = re.search(r'<pre id="result">(.*?)</pre>', out, re.S)
    assert m, "harness did not report"
    result = html.unescape(m.group(1))
    assert result.startswith("ALL PASS"), result
