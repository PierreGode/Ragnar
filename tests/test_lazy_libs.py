"""Startup must not load the heavy libraries, and loading them late must not
change what they do (lazy_libs.py)."""
import os
import struct
import subprocess
import sys

import pytest

import lazy_libs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _py(code):
    env = dict(os.environ, RAGNAR_HEADLESS='1')
    r = subprocess.run([sys.executable, '-c', code], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout.strip().splitlines()[-1]


def test_action_modules_and_ai_service_load_none_of_them():
    # Every action is imported at each start; one top-level import undoes this.
    out = _py("import sys,os,importlib,shared,ai_service\n"
              "for f in sorted(os.listdir('actions')):\n"
              "    if f.endswith('.py') and f != '__init__.py':\n"
              "        try: importlib.import_module('actions.'+f[:-3])\n"
              "        except ImportError: pass\n"
              "print([m for m in ('scapy','pandas','sqlalchemy','openai') if m in sys.modules])")
    assert out == '[]'


def test_partial_scapy_import_still_decodes_packets(tmp_path):
    pytest.importorskip('scapy')
    pkt = (bytes.fromhex('ffffffffffff0011223344550800')
           + bytes.fromhex('4500001c000100004011000001020304050607080035003500080000'))
    pcap = tmp_path / 't.pcap'
    pcap.write_bytes(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack('<IIII', 1, 0, len(pkt), len(pkt)) + pkt)
    out = _py("import lazy_libs; lazy_libs.install(); lazy_libs.install()\n"
              "from scapy.utils import PcapReader\n"
              f"print(PcapReader({str(pcap)!r}).read_packet().summary())")
    assert out.startswith('Ether / IP / UDP')


def test_scapy_loads_from_two_threads_at_once():
    pytest.importorskip('scapy')
    out = _py("import lazy_libs,threading; lazy_libs.install(); r=[]\n"
              "def a():\n    from scapy.utils import PcapReader; r.append(1)\n"
              "def b():\n    from scapy.all import IP; r.append(1)\n"
              "t=[threading.Thread(target=f,daemon=True) for f in (a,b)]\n"
              "[x.start() for x in t]; [x.join(60) for x in t]; print(len(r))")
    assert out == '2'


@pytest.mark.parametrize('mb,starts', [(0, False), (430, False), (930, False), (1900, True), (16218, True)])
def test_warm_up_only_with_memory_to_spare(monkeypatch, mb, starts):
    monkeypatch.setattr(lazy_libs, 'total_ram_mb', lambda: mb)
    thread = lazy_libs.warm_up(delay=0, modules=('json', 'no_such_module_x'))
    assert (thread is not None) is starts
    if thread:
        thread.join(10)
        assert not thread.is_alive()


@pytest.mark.parametrize('mb, applies', [(416, True), (4000, False), (0, False)])
def test_malloc_pools_are_limited_only_on_small_boards(monkeypatch, mb, applies):
    seen = []

    class Libc:
        def __init__(self, _name):
            self.mallopt = lambda what, value: seen.append((what, value)) or 1
    monkeypatch.setattr(lazy_libs, 'total_ram_mb', lambda: mb)
    monkeypatch.setattr(lazy_libs.ctypes, 'CDLL', Libc)
    assert lazy_libs.limit_malloc_arenas() is applies
    assert seen == ([(-8, 2)] if applies else [])
