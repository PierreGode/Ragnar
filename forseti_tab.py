"""Network -> Forseti tab: what Forseti measures, drawn in the browser.

Forseti (pip package ``forseti-rf``, installed by ``scripts/install_forseti.sh``) identifies Wi-Fi
access points by their crystal: the carrier frequency offset every radio's oscillator gives its signal.
Ragnar holds none of its code. This module runs the ``forseti`` command and passes its JSON on:

- ``forseti snapshot``  read-only picture of every radio's crystal (cached a few seconds);
- ``forseti focus``     the receiver dwells on one channel for a few minutes ("Measure");
- ``forseti enroll``    register a network as yours, from its last 30 minutes only ("Register");
- ``forseti forget``    unregister.

Saved fingerprints ("Save") are Ragnar's own, in ``data/forseti_library.json``. The server takes the
values from the current snapshot, never from the browser, so a saved fingerprint is what was measured.
Everything here is receive-only: nothing in this tab makes any radio transmit.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid

DEFAULT_DB = '/var/lib/forseti/forseti.db'
BIN_CANDIDATES = ('/usr/local/bin/forseti', '/opt/forseti/bin/forseti')
SERVICES = ('forseti-monitor', 'forseti-events')
HACKRF_USB_IDS = {('1d50', '6089')}  # HackRF One (Great Scott Gadgets VID 1d50) and its clones
ENROLL_MINUTES = 30
LIBRARY_MAX = 200
LIBRARY_HISTORY_POINTS = 240
SNAPSHOT_TTL_S = 8.0

_BSSID = re.compile(r'^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$')
_CTRL = re.compile(r'[\x00-\x1f\x7f]')


class ForsetiError(Exception):
    """A user-facing failure: shown in the tab as is."""


# ------------------------------------------------------------------------------------------ validation

def norm_bssid(value) -> str:
    b = str(value or '').strip().lower().replace('-', ':')
    if not _BSSID.match(b):
        raise ForsetiError('not a BSSID (aa:bb:cc:dd:ee:ff)')
    return b


def valid_channel(value) -> int:
    try:
        ch = int(value)
    except (TypeError, ValueError):
        raise ForsetiError('channel must be a number') from None
    if not (1 <= ch <= 13 or 32 <= ch <= 177):
        raise ForsetiError('channel must be 1-13 (2.4 GHz) or 32-177 (5 GHz)')
    return ch


def clean_text(value, max_len: int, required: bool = False) -> str:
    s = _CTRL.sub('', str(value or '')).strip()[:max_len]
    if required and not s:
        raise ForsetiError('a name is required')
    return s


# ------------------------------------------------------------------------------------------- the CLI

def forseti_bin(cfg) -> str | None:
    configured = (cfg or {}).get('forseti_bin')
    if configured:
        return configured if os.path.exists(configured) else None
    found = shutil.which('forseti')
    if found:
        return found
    return next((c for c in BIN_CANDIDATES if os.path.exists(c)), None)


def db_path(cfg) -> str:
    return (cfg or {}).get('forseti_db') or DEFAULT_DB


def _run(cfg, args, timeout: float = 30.0) -> str:
    exe = forseti_bin(cfg)
    if not exe:
        raise ForsetiError('Forseti is not installed (pip package forseti-rf; Ragnar installs it on update)')
    try:
        p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ForsetiError(f'forseti {args[0]} took longer than {timeout:g} s') from None
    except OSError as exc:
        raise ForsetiError(f'could not run forseti: {exc}') from None
    if p.returncode != 0:
        err = (p.stderr or p.stdout or '').strip()
        if 'No such command' in err:
            raise ForsetiError(f'this Forseti has no "{args[0]}" command: update to forseti-rf 0.1.0a5 or newer')
        # typer frames its errors in a box; keep the message lines only
        lines = [ln.strip(' │╭╮╰╯─') for ln in err.splitlines()]
        msg = ' '.join(ln for ln in lines if ln and not ln.startswith(('Usage:', "Try '")) and 'Error' not in ln)
        raise ForsetiError(msg[:400] or f'forseti {args[0]} failed ({p.returncode})')
    return p.stdout


def _systemctl_active(unit: str) -> str:
    try:
        p = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=5)
        return (p.stdout or '').strip() or 'unknown'
    except (OSError, subprocess.TimeoutExpired):
        return 'unknown'


def hackrf_present(sysfs: str = '/sys/bus/usb/devices') -> bool:
    for d in glob.glob(os.path.join(sysfs, '*')):
        try:
            with open(os.path.join(d, 'idVendor')) as v, open(os.path.join(d, 'idProduct')) as p:
                if (v.read().strip().lower(), p.read().strip().lower()) in HACKRF_USB_IDS:
                    return True
        except OSError:
            continue
    return False


_version_cache: dict = {}


def version(cfg) -> str | None:
    exe = forseti_bin(cfg)
    if not exe:
        return None
    hit = _version_cache.get(exe)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    try:
        out = subprocess.run([exe, '--version'], capture_output=True, text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        out = ''
    v = out.split()[-1] if out else None
    _version_cache[exe] = (time.time(), v)
    return v


def status(cfg) -> dict:
    db = db_path(cfg)
    return {
        'installed': forseti_bin(cfg) is not None,
        'version': version(cfg),
        'db': db,
        'db_exists': os.path.exists(db),
        'services': {u: _systemctl_active(u) for u in SERVICES},
        'hackrf_connected': hackrf_present(),
    }


# -------------------------------------------------------------------------------------------- snapshot

_snap_lock = threading.Lock()
_snap_cache: dict = {}


def snapshot(cfg, hours: float = 24.0, beacon_minutes: float = 60.0, fresh: bool = False) -> dict:
    hours = min(max(float(hours), 0.25), 24.0)
    beacon_minutes = min(max(float(beacon_minutes), 1.0), 180.0)
    key = (db_path(cfg), hours, beacon_minutes)
    with _snap_lock:  # one run at a time: a busy Pi must not start several in parallel
        hit = _snap_cache.get(key)
        if hit and not fresh and time.time() - hit[0] < SNAPSHOT_TTL_S:
            return hit[1]
        if not os.path.exists(key[0]):
            raise ForsetiError(f'no Forseti database at {key[0]}: is forseti-monitor set up? (docs/forseti.md)')
        out = _run(cfg, ['snapshot', '--db', key[0], '--hours', f'{hours:g}',
                         '--beacon-minutes', f'{beacon_minutes:g}'], timeout=45)
        try:
            snap = json.loads(out)
        except ValueError:
            raise ForsetiError('forseti snapshot did not return JSON') from None
        if not str(snap.get('schema', '')).startswith('forseti.snapshot/'):
            raise ForsetiError('unexpected snapshot format')
        _snap_cache.clear()
        _snap_cache[key] = (time.time(), snap)
        return snap


def _forget_cache():
    with _snap_lock:
        _snap_cache.clear()


def focus(cfg, channel=None, minutes=5, clear=False) -> dict:
    args = ['focus', '--db', db_path(cfg)]
    if clear:
        args.append('--clear')
    else:
        ch = valid_channel(channel)
        try:
            m = float(minutes)
        except (TypeError, ValueError):
            raise ForsetiError('minutes must be a number') from None
        if not 0.5 <= m <= 30:
            raise ForsetiError('minutes must be 0.5-30')
        args += ['--channel', str(ch), '--minutes', f'{m:g}']
    out = json.loads(_run(cfg, args, timeout=20))
    _forget_cache()
    return out


def enroll(cfg, bssid, name) -> str:
    out = _run(cfg, ['enroll', '--db', db_path(cfg), '--bssid', norm_bssid(bssid),
                     '--name', clean_text(name, 48, required=True), '--minutes', str(ENROLL_MINUTES)], timeout=90)
    _forget_cache()
    return out.strip()


def forget(cfg, bssid) -> str:
    out = _run(cfg, ['forget', '--db', db_path(cfg), '--bssid', norm_bssid(bssid)], timeout=20)
    _forget_cache()
    return out.strip()


# --------------------------------------------------------------------------------------------- library

_lib_lock = threading.Lock()


def library_path(datadir: str) -> str:
    return os.path.join(datadir, 'forseti_library.json')


def library_load(path: str) -> list:
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _library_write(path: str, items: list) -> None:
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(items, f)
    os.replace(tmp, path)


def library_add(path: str, snap: dict, bssid, channel, note='') -> dict:
    """Save one radio from the snapshot as a fingerprint. Values come from the snapshot only."""
    b, ch = norm_bssid(bssid), valid_channel(channel)
    radio = next((r for r in snap.get('radios', []) if r.get('bssid') == b and r.get('channel') == ch), None)
    if radio is None:
        raise ForsetiError('that radio is not in the current measurements')
    hist = radio.get('history') or []
    if len(hist) > LIBRARY_HISTORY_POINTS:
        step = len(hist) / LIBRARY_HISTORY_POINTS
        hist = [hist[int(i * step)] for i in range(LIBRARY_HISTORY_POINTS)]
    entry = {
        'id': uuid.uuid4().hex[:12],
        'saved_at': int(time.time()),
        'note': clean_text(note, 120),
        'receiver': (snap.get('receiver') or {}).get('serial'),
        'forseti': snap.get('version'),
        'measured_until': radio.get('last_utc'),
        **{k: radio.get(k) for k in ('bssid', 'ssid', 'channel', 'band', 'carrier_hz', 'protected', 'ppm',
                                     'offset_hz', 'noise_ppb', 'jitter_ppb', 'spread_ppb', 'snr_db',
                                     'uptime_s', 'frames', 'captures')},
        'history': hist,
    }
    with _lib_lock:
        items = library_load(path)
        items.insert(0, entry)
        _library_write(path, items[:LIBRARY_MAX])
    return entry


def library_delete(path: str, entry_id: str) -> bool:
    with _lib_lock:
        items = library_load(path)
        kept = [e for e in items if e.get('id') != entry_id]
        if len(kept) == len(items):
            return False
        _library_write(path, kept)
        return True
