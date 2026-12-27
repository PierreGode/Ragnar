"""Heavy libraries, loaded when first needed instead of at every start.

scapy, pandas, openai and sqlalchemy cost about 90 MB and several seconds. On a
512 MB Pi Zero 2 W that memory is better left free, so nothing imports them at
startup. Boards with memory to spare load scapy and pandas in the background
once the web UI is up (see warm_up), so first use is not slower there.
"""
import builtins
import ctypes
import importlib
import logging
import threading
import time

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
    """
    if not _scapy_tried and builtins.__import__ is _real_import:
        builtins.__import__ = _import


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
