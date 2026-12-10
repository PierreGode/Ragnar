"""The two places a user picks a screen must name it the same way.

Config → Advanced → Display → Display Type (displaySelectOptions in
ragnar_modern.js) and the first-boot Wi-Fi page (captive_portal.html) used to
drift apart: the portal said "ST7735S TFT" where Config and the docs said
"1.44" ST7735S LCD HAT + joystick (128x128)", so owners of the HAT could not
find it. These tests keep both lists on the same screens, names and order.
"""
import ast
import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _size_key_map():
    tree = ast.parse((ROOT / "shared.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
                getattr(t, "id", None) == "SIZE_KEY_TO_DEFAULT_DRIVER" for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError("SIZE_KEY_TO_DEFAULT_DRIVER not found in shared.py")


def _config_options():
    """(driver, label) for each Display Type option, headless/auto left out."""
    js = (ROOT / "web/scripts/ragnar_modern.js").read_text()
    block = js[js.index("const displaySelectOptions"):]
    block = block[:block.index("screen_reversed:")]
    size_keys = _size_key_map()
    out = []
    for value, label in re.findall(r"\{ value: '([^']+)', label: '([^']+)' \}", block):
        if value in ("headless", "auto"):
            continue
        out.append((size_keys.get(value, value), label))
    return out


def _portal_options():
    """(driver, label) for each screen on the Wi-Fi setup page, headless left out."""
    page = (ROOT / "web/captive_portal.html").read_text()
    block = page[page.index('<select id="displaySelect">'):]
    block = block[:block.index("</select>")]
    return [(value, html.unescape(label).strip())
            for value, label in re.findall(r'<option value="([^"]+)"[^>]*>([^<]+)</option>', block)
            if value != "headless"]


def test_both_pickers_offer_the_same_screens():
    config = [d for d, _ in _config_options()]
    portal = [d for d, _ in _portal_options()]
    assert config, "no screens parsed from displaySelectOptions"
    assert sorted(config) == sorted(portal)


def test_both_pickers_use_the_same_names_in_the_same_order():
    assert _portal_options() == _config_options()


def test_the_lcd_hat_is_named_in_full_on_both_pages():
    label = '1.44" ST7735S LCD HAT + joystick (128x128)'
    assert ("st7735s", label) in _config_options()
    assert ("st7735s", label) in _portal_options()


def test_the_field_is_called_display_type():
    js = (ROOT / "web/scripts/ragnar_modern.js").read_text()
    meta = js[js.index("    epd_type: {"):]
    assert meta.split("\n")[1].strip() == 'label: "Display Type",'
