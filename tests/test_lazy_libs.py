"""Startup must not load the heavy libraries, and loading them late must not
change what they do (lazy_libs.py)."""
import os
import struct
import subprocess
import sys

import pytest

import lazy_libs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _py(code, start=''):
    env = dict(os.environ, RAGNAR_HEADLESS='1')
    r = subprocess.run([sys.executable, '-c', code], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    return [line for line in r.stdout.strip().splitlines() if line.startswith(start)][-1]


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


def test_the_web_app_starts_without_the_optional_extras():
    # The app logs to stdout from a background thread, possibly after this line.
    out = _py("import sys, webapp_modern\n"
              "print('LOADED', [m for m in ('scapy','pandas','sqlalchemy','openai','numpy','paramiko','chardet',"
              "'aiohttp','tornado','aioquic','trio','httpx','paho.mqtt.client') if m in sys.modules])", 'LOADED ')
    assert out == 'LOADED []'


def test_lazy_module_loads_on_use_and_reports_a_missing_library():
    out = _py("import sys, lazy_libs\n"
              "m = lazy_libs.LazyModule('colorsys')\n"
              "before = 'colorsys' in sys.modules\n"
              "print(before, m.rgb_to_hsv(0, 0, 0), 'colorsys' in sys.modules)")
    assert out == 'False (0.0, 0.0, 0) True' or out == 'False (0.0, 0.0, 0.0) True'
    with pytest.raises(ImportError):
        lazy_libs.LazyModule('no_such_module_x')
    with pytest.raises(ImportError):
        lazy_libs.LazyModule('no_such_package_x.sub')


def test_hidden_libraries_are_importable_again_afterwards():
    out = _py("import lazy_libs\n"
              "import json\n"
              "with lazy_libs.hidden('colorsys', 'json'):\n"
              "    try: import colorsys; a = 'loaded'\n"
              "    except ImportError: a = 'hidden'\n"
              "    import json\n"
              "import colorsys\n"
              "print(a, colorsys.__name__)")
    assert out == 'hidden colorsys'


def test_requests_still_detects_an_encoding():
    pytest.importorskip('charset_normalizer')
    out = _py("import lazy_libs; lazy_libs.install(); import requests, sys\n"
              "r = requests.Response(); r._content = 'Räksmörgås är gott på svenska. '.encode('utf-8') * 5\n"
              "print(r.apparent_encoding.lower().replace('_', '-'), 'chardet' in sys.modules)")
    assert out == 'utf-8 False'


def test_routes_match_and_build_as_before():
    flask = pytest.importorskip('flask')
    results = []
    for lazy in (False, True):
        app = flask.Flask('t')
        if lazy:
            app.url_rule_class = lazy_libs.lazy_rule_class()
        app.add_url_rule('/a/<int:n>/<path:p>', 'a', lambda n, p: f'{n}|{p}')
        app.add_url_rule('/b', 'b', lambda: 'b', defaults={}, methods=['GET', 'POST'])
        page = lambda page: str(page)                                   # noqa: E731
        app.add_url_rule('/c/', 'c', page, defaults={'page': 1})
        app.add_url_rule('/c/<int:page>', 'c', page)
        client = app.test_client()
        got = [(r.status_code, r.data) for r in (
            client.get('/a/7/x/y'), client.get('/a/q/x'), client.post('/b'), client.put('/b'),
            client.get('/c/'), client.get('/c'), client.get('/c/1'), client.get('/c/4'))]
        with app.test_request_context():
            got += [flask.url_for('a', n=3, p='q/r s', z='1 2'), flask.url_for('c'),
                    flask.url_for('c', page=5), flask.url_for('b', k=[1, 2])]
            with pytest.raises(Exception) as exc:
                flask.url_for('a', n=3)
            got.append(type(exc.value).__name__)
        results.append(got)
    assert results[0] == results[1]


def test_settled_objects_are_left_out_of_collections_and_garbage_is_still_found():
    code = '''
import gc, time, weakref, lazy_libs
class Node: pass
keep = [[i] for i in range(200000)]
gc.collect(); t = time.perf_counter(); gc.collect(); before = time.perf_counter() - t
lazy_libs.settle_heap(delay=0).join(); frozen = gc.get_freeze_count()
t = time.perf_counter(); gc.collect(); after = time.perf_counter() - t
a, b = Node(), Node(); a.b, b.a = b, a; gone = weakref.ref(a); del a, b
gc.collect(); lazy_libs.release_free_memory()
k = Node(); keep.append(k); plain = weakref.ref(k); keep.clear(); del k
print(frozen > 200000, after < before / 5, gone() is None, plain() is None)
'''
    out = subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert out.stdout.split() == ['True'] * 4, out.stdout + out.stderr
