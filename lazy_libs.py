"""Heavy libraries, loaded when first needed instead of at every start.

scapy, pandas, openai and sqlalchemy cost about 90 MB and several seconds. On a
512 MB Pi Zero 2 W that memory is better left free, so nothing imports them at
startup. Boards with memory to spare load scapy and pandas in the background
once the web UI is up (see warm_up), so first use is not slower there.
"""
import atexit
import builtins
import ctypes
import gc
import importlib
import importlib.util
import logging
import os
import sys
import threading
import time
from contextlib import contextmanager

log = logging.getLogger(__name__)

WARM_UP_MIN_MB = 1800          # a "2 GB" board reports a little under 2000
WARM_UP_MODULES = ('scapy', 'pandas')


_real_import = builtins.__import__
_scapy_lock = threading.RLock()
_scapy_tried = False


def load_scapy():
    """Import scapy.all once; other threads wait until it is complete.

    One lock taken before any of Python's per-module import locks: loading it
    from inside scapy's own import let two threads deadlock on those, and
    Python then hands one of them a half-loaded module.
    """
    global _scapy_tried
    with _scapy_lock:
        if _scapy_tried:           # done, or scapy importing its own parts
            return
        _scapy_tried = True
        try:
            importlib.import_module('scapy.all')
        except Exception as exc:  # noqa: BLE001 - the caller's own import still decides
            log.warning("scapy.all did not load: %s", exc)
        finally:
            if builtins.__import__ is _import:
                builtins.__import__ = _real_import


def _import(name, globals=None, locals=None, fromlist=(), level=0):
    if level == 0 and (name == 'scapy' or name.startswith('scapy.')):
        load_scapy()
    return _real_import(name, globals, locals, fromlist, level)


def install():
    """Make the first import of any part of scapy load all of it.

    ``from scapy.utils import PcapReader`` alone registers no protocol layers,
    so a replayed capture decodes as Raw with no error. Several watchers import
    scapy that way, which only worked because scapy.all was loaded at startup.
    The hook removes itself after that first import. Does not import scapy.

    Also keeps two libraries that are loaded anyway from pulling in extras.
    """
    _skip_unused_extras()
    if not _scapy_tried and builtins.__import__ is _real_import:
        builtins.__import__ = _import


class LazyModule:
    """Stands in for a module until something in it is used.

    A library that is not installed raises ImportError here, like the import
    statement this replaces.
    """

    def __init__(self, name):
        if importlib.util.find_spec(name) is None:
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        self.__dict__['_lazy_name'] = name

    def __getattr__(self, attr):
        return getattr(importlib.import_module(self._lazy_name), attr)


@contextmanager
def hidden(*names):
    """Inside this block, optional libraries that are not loaded yet look as if
    they were not installed."""
    hide = [name for name in names if name not in sys.modules]
    for name in hide:
        sys.modules[name] = None
    try:
        yield
    finally:
        for name in hide:
            if sys.modules.get(name) is None:
                sys.modules.pop(name, None)


_extras_done = False


def _skip_unused_extras():
    """Load requests and dnspython without parts Ragnar has no use for.

    requests prefers chardet, whose language tables take 2.5 s to load on a Pi
    Zero 2 W, over charset_normalizer, which is what it installs by default.
    dnspython loads QUIC, HTTP/2 and trio for DNS over QUIC and over HTTPS.
    """
    global _extras_done
    if _extras_done:
        return
    _extras_done = True
    try:
        from dns import _features
        _features.force('doq', False)
        _features.force('doh', False)
    except (ImportError, AttributeError):
        pass
    try:
        if importlib.util.find_spec('charset_normalizer') is not None:
            with hidden('chardet'):
                importlib.import_module('requests')
    except ImportError:
        pass


def lazy_rule_class():
    """A werkzeug Rule that makes its URL builder when a URL is first built.

    werkzeug generates and compiles two Python functions per route for that. With
    Ragnar's 840 routes it was seconds of every start on a small board, and
    Ragnar never builds URLs from routes. Matching requests is not affected.
    """
    from werkzeug.routing import Rule

    class LazyRule(Rule):
        def _compile_builder(self, *args, **kwargs):
            make, made = super()._compile_builder, []

            def build(rule, **values):
                if not made:
                    made.append(make(*args, **kwargs))
                return made[0](rule, **values)
            return build

    return LazyRule


def total_ram_mb(path='/proc/meminfo'):
    try:
        with open(path) as fh:
            for line in fh:
                if line.startswith('MemTotal:'):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def limit_malloc_arenas(arenas=2):
    """Keep glibc from giving most threads a memory pool of their own.

    Ragnar runs about 50 threads. Each pool holds on to its own freed memory,
    which a board with 512 MB ends up swapping. Returns True when applied; must
    run before the threads start. Boards with memory to spare are left alone.
    """
    if not 0 < total_ram_mb() < WARM_UP_MIN_MB:
        return False
    try:
        return ctypes.CDLL(None).mallopt(-8, arenas) == 1      # M_ARENA_MAX
    except (OSError, AttributeError):                          # not glibc
        return False


def warm_up(delay=20.0, modules=WARM_UP_MODULES):
    """Load the heavy modules in the background if the board has the memory.

    Returns the started thread, or None on a low-memory board (or when the
    amount of memory is unknown), where each one loads on first use.
    """
    if total_ram_mb() < WARM_UP_MIN_MB:
        return None

    def run():
        time.sleep(delay)
        for name in modules:
            try:
                load_scapy() if name == 'scapy' else importlib.import_module(name)
            except Exception as exc:  # noqa: BLE001 - optional libraries
                log.debug("warm-up of %s skipped: %s", name, exc)

    thread = threading.Thread(target=run, name='lib-warm-up', daemon=True)
    thread.start()
    return thread



def settle_heap(delay=90.0):
    """Once the start is over, take what it created out of garbage collection.

    That is modules, routes and tables, which stay until the end. Walking them
    all took 0.2 s on a Pi Zero 2 W and pulled the whole program back in from
    swap, so a collection meant to free memory used up to 20 % more. Objects
    are still freed as before when nothing refers to them.
    """
    def run():
        time.sleep(delay)
        gc.collect()
        gc.freeze()

    thread = threading.Thread(target=run, name='heap-settle', daemon=True)
    thread.start()
    return thread


def release_free_memory():
    """Give memory that is already free back to the system."""
    try:
        ctypes.CDLL(None).malloc_trim(0)
    except (OSError, AttributeError):                          # not glibc
        pass


def end_process(code=0):
    """Leave now, after a clean shutdown: run the exit hooks (close and encrypt
    the database, release the GPIO pins, flush the logs) and go.

    sys.exit() would first wait for every thread, and one that is in the middle
    of a scan takes longer than the 5 s systemd allows. It then killed Ragnar
    before the hooks had run.
    """
    try:
        atexit._run_exitfuncs()
    finally:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except (AttributeError, OSError, ValueError):
                pass
        os._exit(code)
