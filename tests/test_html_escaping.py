#!/usr/bin/env python3
"""Names chosen by strangers (WiFi, Bluetooth, hostnames, files) are shown as text.
Runs the page's own escaping helpers in node, and checks the places that use them."""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(ROOT, 'web', name), encoding='utf-8') as fh:
        return fh.read()


JS = read('scripts/ragnar_modern.js')
SETUP = read('wifi_config.html')
NAMES = ['<img src=x onerror=alert(1)>', 'x" onmouseover="alert(1)', "');alert(1);('", "O'Brien",
         'back\\slash\\', '`${x}`', 'a&amp;b', 'line\nbreak\r\u2028\u2029', 'Åsa 📶']


def test_one_definition_of_each_helper():
    # They are global: with two, the last one silently wins.
    for name in ('escapeHtml', 'escapeAttr', '_esc'):
        assert len(re.findall(r'^function %s\(' % name, JS, re.M)) == 1, name


def test_escape_attr_only_inside_code():
    # In a plain attribute its backslashes would show; escapeHtml belongs there.
    assert '="${escapeAttr(' not in JS


@pytest.mark.skipif(not shutil.which('node'), reason='needs node')
def test_helpers_round_trip():
    def cut(start, src, end='\n}\n'):
        i = src.index(start)
        return src[i:src.index(end, i) + len(end)]
    code = (cut('function escapeHtml(', JS) + cut('function escapeAttr(', JS) + cut('function _esc(', JS, '\n')
            + cut('        function esc(', SETUP, '\n        }\n') + cut('        const jsArg', SETUP, '\n') + '''
const un = s => s.replace(/&(lt|gt|quot|#39|amp);/g, (m, k) => ({lt:'<', gt:'>', quot:'"', '#39':"'", amp:'&'}[k]));
for (const n of %s) {
  for (const f of [escapeHtml, _esc, esc]) {
    if (/[<>"]/.test(f(n)) || un(f(n)) !== n) throw new Error(f.name + ' ' + n);
  }
  for (const attr of ["'" + escapeAttr(n) + "'", jsArg(n)]) {
    if (/[<>"]/.test(attr) || (0, eval)('(' + un(attr) + ')') !== n) throw new Error('attr ' + n);
  }
}''' % json.dumps(NAMES))
    r = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[-1500:]


@pytest.mark.parametrize('src', [JS, SETUP], ids=['main page', 'WiFi setup page'])
def test_no_raw_names_in_markup(src):
    # ${x.ssid}, ${x.ssid || 'hidden'}, ${ssid}: a name dropped straight into a tag.
    raw = re.compile(r"\$\{\(?(?:(?:[a-z]|net|network|host|iface)\.)(?:ssid|target_ssid|hostname)(?: \|\| [^}]*)?\}")
    tag = re.compile(r'<(?:div|span|td|b|li|option|button)\b')
    assert [ln.strip()[:120] for ln in src.splitlines() if raw.search(ln) and tag.search(ln)] == []
