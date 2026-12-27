"""One shared answer for the read-only network questions Ragnar keeps asking.

Several loops ask nmcli/ip/iw the same things every few seconds (is Wi-Fi up,
which SSID, which addresses). Each nmcli run costs ~25 ms of CPU on a Pi 5 and
far more on a Pi Zero 2 W. ``run()`` hands every caller the same answer until

* the kernel reports a link, IPv4 address or route change. It queues those
  before the command that made the change returns, so nothing older is reused;
* Ragnar is itself changing the network (``live``): nothing is reused then; or
* the answer is MAX_AGE old (nmcli: NMCLI_MAX_AGE), for changes the kernel does
  not announce.

NetworkManager settles a moment after the kernel does, so for SETTLE seconds
after a change an answer is only reused for SETTLE_AGE.

Only use it for commands that read state.
"""
import functools
import socket
import struct
import subprocess
import threading
import time
from contextlib import contextmanager

MAX_AGE = 20.0
NMCLI_MAX_AGE = 60.0           # costs the most, and its changes reach the kernel too
SETTLE = 10.0
SETTLE_AGE = 1.0
NO_EVENTS_AGE = 2.0            # no netlink here: just a short cache

_GROUPS = 0x1 | 0x10 | 0x40    # RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE
_NEWLINK, _DELLINK = 16, 17
_IFNAME, _MASTER, _WIRELESS, _OPERSTATE, _CARRIER = 3, 10, 11, 16, 33
_SCAN_DONE = 0x8B19            # SIOCGIWSCAN: a Wi-Fi scan finished

_state = threading.Lock()
_sock = None
_opened = False
_links = {}                    # ifindex -> what we last heard about it
_generation = 0
_changed_at = float('-inf')
_live = 0
_cache = {}                    # command -> (generation, time, result)
_running = {}                  # command -> lock, so one caller asks for all


def _is_change(data):
    """True if a batch of netlink messages holds a real change.

    Drivers also announce finished scans and counters as link messages.
    """
    changed, pos = False, 0
    while pos + 16 <= len(data):
        size, kind = struct.unpack_from('=IH', data, pos)
        if size < 16:
            break
        if kind != _NEWLINK:
            if kind == _DELLINK and size >= 32:
                _links.pop(struct.unpack_from('=i', data, pos + 20)[0], None)
            changed = True
        elif size >= 32:
            index, flags = struct.unpack_from('=iI', data, pos + 20)
            seen, attr, end = {'flags': flags}, pos + 32, min(pos + size, len(data))
            while attr + 4 <= end:
                alen, atype = struct.unpack_from('=HH', data, attr)
                if alen < 4:
                    break
                value = data[attr + 4:attr + alen]
                if atype in (_IFNAME, _MASTER, _OPERSTATE, _CARRIER):
                    seen[atype] = value
                elif atype == _WIRELESS and not (
                        len(value) >= 4 and struct.unpack_from('=HH', value)[1] == _SCAN_DONE):
                    changed = True          # joined, left or roamed
                attr += (alen + 3) & ~3
            old = _links.get(index)
            # Some messages leave attributes out; compare what this one has.
            if old is None or any(old.get(k) != v for k, v in seen.items()):
                changed = True
            _links[index] = {**(old or {}), **seen}
        pos += (size + 3) & ~3
    return changed


def _listen_for_events():
    """Take in what the kernel has queued. Call with _state held."""
    global _sock, _opened, _generation, _changed_at
    if not _opened:
        _opened = True
        try:
            _sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
            _sock.setblocking(False)
            _sock.bind((0, _GROUPS))
        except (OSError, AttributeError):
            _sock = None
    changed = False
    while _sock is not None:
        try:
            changed = _is_change(_sock.recv(65536)) or changed
        except (BlockingIOError, InterruptedError):
            break
        except OSError:                 # queue overflowed: something was missed
            changed = True
    if changed:
        _generation += 1
        _changed_at = time.monotonic()


def generation():
    """A number that is different after every network change."""
    with _state:
        _listen_for_events()
        return _generation


def changed():
    """Forget every answer, after a change the kernel does not announce."""
    global _generation, _changed_at
    with _state:
        _generation += 1
        _changed_at = time.monotonic()


@contextmanager
def live():
    """While Ragnar changes the network: every question is really asked."""
    global _live
    with _state:
        _live += 1
    try:
        yield
    finally:
        with _state:
            _live -= 1
        changed()


def changes_network(func):
    """Decorator: run the whole function inside live()."""
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        with live():
            return func(*args, **kwargs)
    return wrapper


def _reusable(key):
    """A still valid result or None. Call with _state held."""
    hit = _cache.get(key)
    if _live or hit is None or hit[0] != _generation:
        return None
    now = time.monotonic()
    age = NMCLI_MAX_AGE if key[0] == 'nmcli' else MAX_AGE
    if _sock is None:
        age = NO_EVENTS_AGE
    if now - _changed_at < SETTLE:
        age = min(age, SETTLE_AGE)
    return hit[2] if now - hit[1] < age else None


def run(cmd, timeout=5):
    """subprocess.run(cmd, capture_output=True, text=True), shared as above.

    Raises what subprocess.run raises; failures are never reused.
    """
    key = tuple(cmd)
    with _state:
        _listen_for_events()
        result = _reusable(key)
        if result is not None:
            return result
        alone = bool(_live)
        lock = _running.setdefault(key, threading.Lock())
    if alone or not lock.acquire(timeout=timeout):
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    try:
        with _state:
            _listen_for_events()
            result = _reusable(key)     # answered while we waited?
            if result is not None:
                return result
            asked_at, generation = time.monotonic(), _generation
        result = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
        if result.returncode == 0:
            with _state:
                if len(_cache) >= 200:
                    _cache.clear()
                # Tagged from before it ran: a change meanwhile outdates it.
                _cache[key] = (generation, asked_at, result)
        return result
    finally:
        lock.release()
