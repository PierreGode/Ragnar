"""Clearing the screen runs before every start, so it must stay light."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(code, **env):
    return subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, text=True,
                          timeout=60, env={**os.environ, 'RAGNAR_HEADLESS': '1', **env})


def test_a_configured_screen_does_not_load_ragnar(tmp_path):
    cfg = tmp_path / 'c.json'
    cfg.write_text(json.dumps({'epd_type': 'st7735s'}))
    out = run("import sys, pathlib, wipe_epd\n"
              f"wipe_epd.CONFIG_PATH = pathlib.Path({str(cfg)!r})\n"
              "print(wipe_epd.resolve_epd_type(), 'shared' in sys.modules)", EPD_TYPE='')
    assert out.stdout.split()[-2:] == ['st7735s', 'False'], out.stderr


def test_without_a_configuration_the_default_is_used(tmp_path):
    out = run("import pathlib, wipe_epd\n"
              f"wipe_epd.CONFIG_PATH = pathlib.Path({str(tmp_path / 'none.json')!r})\n"
              "import shared; print(wipe_epd.resolve_epd_type() == shared.DEFAULT_EPD_TYPE)", EPD_TYPE='')
    assert out.stdout.split()[-1] == 'True', out.stderr
