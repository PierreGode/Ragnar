# piglet_sync.py
# Pull solo-drive CSV logs off a Piglet over its USB serial port and import
# each one as a Ragnar wardriving session.
#
# Piglet streams rows live while it is plugged into Ragnar, but a drive done
# standalone only exists on Piglet's SD card. Piglet firmware with SerialSync
# (v2.60+) answers a small line protocol on the same USB port:
#
#   @PIGLET HELLO      -> @PH <fw> <chip> <mac> sd=<0|1>
#   @PIGLET LIST       -> @PL BEGIN / @PL F <path>\t<size>\t<active> / @PL END <n>
#   @PIGLET GET <path> -> @PG BEGIN <path> <size> / @PG D <seq> <b64> /
#                         @PG END <path> <size> <crc32>   (or @PG ERR <why>)
#
# Other output (boot log, the live CSV mirror) can interleave between those
# lines; it is handed to `on_other` so live wardriving keeps flowing. Every
# file is checked against its size and CRC32 before import, and imports are
# remembered per Piglet (by MAC) and file name — Piglet moves a file from
# /logs to /uploaded after it uploads it, so the name, not the path, is the
# identity. The file Piglet is currently writing is skipped: its rows reach
# Ragnar through the live stream.

import base64
import csv
import io
import json
import logging
import os
import time
import zlib
from datetime import datetime, timezone

logger = logging.getLogger("PigletSync")

STATE_FILE = 'piglet_imports.json'
# esp_reset_reason() values that mean the Piglet crashed rather than powered on
CRASH_RESETS = {4: 'a panic', 5: 'the interrupt watchdog', 6: 'the task watchdog',
                7: 'a watchdog', 8: 'deep sleep wake', 9: 'a brownout'}
FAIL_RETRY_AFTER_S = 6 * 3600   # a file that failed waits this long before a retry
FAIL_GIVE_UP = 3                # ...and is skipped for good after this many failed syncs
MIN_VALID_EPOCH = 1420070400    # 2015: older last-write times mean "clock not set" 
HELLO_RETRY_S = 1.0
IDLE_TIMEOUT_S = 8.0          # max silence while a reply is in flight


class PigletSyncError(Exception):
    pass


class PigletLink:
    """Protocol client over a line transport.

    write(bytes)            — send to the device
    readline(timeout_s)     — one line as bytes (b'' on timeout)
    on_other(str)           — receives every non-protocol line (optional)
    """

    def __init__(self, write, readline, on_other=None):
        self._write = write
        self._readline = readline
        self._on_other = on_other or (lambda line: None)

    def _send(self, cmd):
        self._write((cmd + '\n').encode())

    def _next(self, prefixes, timeout_s):
        """Next line starting with one of `prefixes`; others go to on_other.
        Returns None after `timeout_s` without a matching line."""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            raw = self._readline(max(0.05, deadline - time.time()))
            if not raw:
                continue
            line = raw.decode('utf-8', errors='replace').strip()
            if not line:
                continue
            if line.startswith(prefixes):
                return line
            try:
                self._on_other(line)
            except Exception as e:                       # never break the sync
                logger.debug(f"on_other failed: {e}")
        return None

    def hello(self, wait_s=20.0):
        """Piglet identity, or None for firmware without SerialSync. Retries
        while the device is still booting (opening the port resets it)."""
        deadline = time.time() + wait_s
        while time.time() < deadline:
            self._send('@PIGLET HELLO')
            line = self._next(('@PH ',), HELLO_RETRY_S)
            if line:
                parts = line.split()
                kv = dict(p.split('=', 1) for p in parts[4:] if '=' in p)
                info = {'fw': parts[1] if len(parts) > 1 else '',
                        'chip': parts[2] if len(parts) > 2 else '',
                        'mac': parts[3] if len(parts) > 3 else '',
                        'sd': kv.get('sd') == '1'}
                if 'rst' in kv:                     # v2.61+: last reset reason + uptime
                    info['reset_reason'] = int(kv['rst']) if kv['rst'].isdigit() else kv['rst']
                    info['uptime_s'] = int(kv['up']) if kv.get('up', '').isdigit() else None
                    if info['reset_reason'] in CRASH_RESETS:
                        logger.warning(f"Piglet {info['mac']} last rebooted from "
                                       f"{CRASH_RESETS[info['reset_reason']]} "
                                       f"{info['uptime_s']} s ago")
                return info
        return None

    def list_files(self):
        self._send('@PIGLET LIST')
        if self._next(('@PL BEGIN',), IDLE_TIMEOUT_S) is None:
            raise PigletSyncError('no reply to LIST')
        files = []
        while True:
            line = self._next(('@PL F ', '@PL END'), IDLE_TIMEOUT_S)
            if line is None:
                raise PigletSyncError('LIST reply cut off')
            if line.startswith('@PL END'):
                return files
            fields = line[len('@PL F '):].split('\t')
            if len(fields) >= 3:
                try:
                    files.append({'path': fields[0], 'size': int(fields[1]),
                                  'active': fields[2] == '1',
                                  # v2.61+: last-write epoch (0/absent = unknown)
                                  'mtime': int(fields[3]) if len(fields) > 3 and fields[3].isdigit() else 0})
                except ValueError:
                    continue

    MAX_RESUMES = 8
    MAX_STUCK = 2        # resumes in a row that make no progress before giving up

    def get_file(self, path):
        """Download one file. Every chunk carries its own CRC32; a damaged or
        missing chunk (or a stalled link) resumes the transfer at the last good
        byte instead of failing the whole file."""
        data = bytearray()
        size = None
        stuck, last_len = 0, -1
        for attempt in range(self.MAX_RESUMES + 1):
            try:
                size = self._get_part(path, data)
                return bytes(data)
            except _ResumableError as e:
                # A transfer that keeps failing at the same byte is a bad spot
                # on the card, not a flaky link: stop after a few tries
                # instead of burning minutes on it every sync.
                stuck = stuck + 1 if len(data) == last_len else 0
                last_len = len(data)
                if stuck >= self.MAX_STUCK:
                    raise PigletSyncError(f'{path}: no progress past byte {len(data)} '
                                          f'after {stuck + 1} tries') from e
                logger.info(f"{path}: {e} — resuming at byte {len(data)} "
                            f"(attempt {attempt + 1}/{self.MAX_RESUMES})")
                self._drain()
        raise PigletSyncError(f'{path}: gave up after {self.MAX_RESUMES} resumes '
                              f'({len(data)}/{size if size is not None else "?"} bytes)')

    def _drain(self):
        """Swallow the rest of an abandoned reply so the next GET starts clean."""
        self._next(('@PG END', '@PG ERR'), 2.0)

    def _get_part(self, path, data):
        """Fetch from len(data) to the end, appending verified chunks to `data`.
        Returns the file size; raises _ResumableError on a recoverable fault."""
        offset = len(data)
        self._send(f'@PIGLET GET {path} {offset}' if offset else f'@PIGLET GET {path}')
        line = self._next(('@PG BEGIN', '@PG ERR'), IDLE_TIMEOUT_S)
        if line is None:
            raise _ResumableError('no reply to GET')
        if line.startswith('@PG ERR'):
            raise PigletSyncError(f'{path}: {line[8:]}')
        parts = line.split()
        size = int(parts[3]) if len(parts) > 3 else None
        expect = offset // CHUNK
        while True:
            line = self._next(('@PG D ', '@PG END', '@PG ERR'), IDLE_TIMEOUT_S)
            if line is None:
                raise _ResumableError(f'stalled after chunk {expect}')
            if line.startswith('@PG ERR'):
                if line[8:].startswith('read-error'):
                    # The card itself can't read this spot; retrying won't help.
                    raise PigletSyncError(f'{path}: SD read error at byte {line.split()[-1]}')
                raise _ResumableError(line[8:])
            if line.startswith('@PG END'):
                if size is None or len(data) != size:
                    raise _ResumableError(f'ended at {len(data)} of {size} bytes')
                return size
            try:
                _, _, seq, crc, b64 = line.split(' ', 4)
                chunk = base64.b64decode(b64, validate=True)
                ok = int(seq) == expect and f'{zlib.crc32(chunk) & 0xFFFFFFFF:08X}' == crc.upper()
            except (ValueError, base64.binascii.Error):
                ok = False
            if not ok:
                raise _ResumableError(f'damaged chunk at {expect}')
            data.extend(chunk)
            expect += 1


class _ResumableError(Exception):
    pass


CHUNK = 144          # bytes per data line, fixed by the firmware


# ── import ───────────────────────────────────────────────────────────────────

def _state_path(data_dir):
    return os.path.join(data_dir, 'wardriving', STATE_FILE)


def load_state(data_dir):
    try:
        with open(_state_path(data_dir)) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(data_dir, state):
    path = _state_path(data_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f, indent=1)
    os.replace(tmp, path)


def csv_summary(data):
    """(first valid FirstSeen as aware UTC datetime or None, data rows,
    rows with a real position). Piglet logs before GPS time/fix as
    1970-01-01 and 0,0 — those count as neither."""
    text = data.decode('utf-8', errors='replace')
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith('WigleWifi')]
    if not lines:
        return None, 0, 0
    header = [h.strip().lower() for h in lines[0].split(',')]
    def col(*names):
        return next((i for i, h in enumerate(header) if h in names), None)
    c_time = col('firstseen', 'first_seen', 'time')
    c_lat = col('currentlatitude', 'latitude', 'lat')
    c_lon = col('currentlongitude', 'longitude', 'lon')
    first, located, rows = None, 0, 0
    for row in csv.reader(lines[1:]):
        rows += 1
        if first is None and c_time is not None and c_time < len(row):
            try:
                dt = datetime.strptime(row[c_time].strip()[:19], '%Y-%m-%d %H:%M:%S')
                if dt.year >= 2015:
                    first = dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        if c_lat is not None and c_lon is not None and max(c_lat, c_lon) < len(row):
            try:
                if abs(float(row[c_lat])) > 1e-6 or abs(float(row[c_lon])) > 1e-6:
                    located += 1
            except ValueError:
                pass
    return first, rows, located


def import_csv_bytes(data, data_dir, source):
    """Import one Piglet CSV as a new session. Returns (session_id, result),
    or (None, reason) when the file has no data rows."""
    from wardriving import WardrivingSession
    import sqlite3

    first, rows, located = csv_summary(data)
    if rows <= 0:
        return None, 'no data rows'
    if located <= 0:
        return None, 'no GPS positions'
    stamp = (first.astimezone() if first else datetime.now()).strftime('%Y%m%d_%H%M%S')
    wd = os.path.join(data_dir, 'wardriving')
    sid, n = f'{stamp}_piglet', 2
    while os.path.exists(os.path.join(wd, f'session_{sid}.db')):
        sid, n = f'{stamp}_piglet{n}', n + 1
    session = WardrivingSession(data_dir, session_id=sid)
    result = session.import_wigle_csv(io.StringIO(data.decode('utf-8', errors='replace')))
    with sqlite3.connect(session.db_path) as conn:
        first_seen, last_seen = conn.execute(
            "SELECT MIN(first_seen), MAX(last_seen) FROM networks").fetchone()
        for key, value in (('start_time', first_seen), ('end_time', last_seen),
                           ('source', source)):
            if value:
                conn.execute("INSERT OR REPLACE INTO session_info (key, value) VALUES (?, ?)",
                             (key, value))
    return sid, result


def sync(link, data_dir, hello_wait_s=20.0, on_hello=None):
    """Pull and import every finished CSV this Piglet has that Ragnar hasn't.
    Returns a summary dict. Safe to call on every connect."""
    info = link.hello(hello_wait_s)
    if info and on_hello:
        on_hello()
    if not info:
        return {'supported': False}
    summary = {'supported': True, 'piglet': info, 'imported': [], 'skipped': 0,
               'errors': []}
    if not info['sd']:
        summary['errors'].append('Piglet SD card not ready')
        return summary
    state = load_state(data_dir)
    mac = info['mac'] or 'unknown'
    done = state.setdefault(mac, {})
    failed = state.setdefault('_failed', {}).setdefault(mac, {})
    now = time.time()
    todo = []
    for f in link.list_files():
        name = os.path.basename(f['path'])
        fail = failed.get(name)
        if f['active'] or name in done:
            summary['skipped'] += 1
        elif fail and fail.get('count', 0) >= FAIL_GIVE_UP:
            summary['skipped'] += 1
            summary.setdefault('unreadable', []).append(name)
        elif fail and now - fail.get('last', 0) < FAIL_RETRY_AFTER_S:
            summary['skipped'] += 1                 # failed recently: retry later
        else:
            todo.append(f)
    # Newest drive first (by last-write time; unknown times last), and files
    # that failed before after everything else — a full card must not make
    # today's drive wait behind months of old ones or a bad file.
    todo.sort(key=lambda f: (os.path.basename(f['path']) in failed,
                             -(f.get('mtime') if f.get('mtime', 0) >= MIN_VALID_EPOCH else 0)))
    for f in todo:
        name = os.path.basename(f['path'])
        try:
            data = link.get_file(f['path'])
            sid, result = import_csv_bytes(data, data_dir, f"piglet {info['mac']} {f['path']}")
        except Exception as e:
            summary['errors'].append(str(e))
            logger.warning(f"Piglet sync: {e}")
            rec = failed.setdefault(name, {'count': 0})
            rec.update(count=rec['count'] + 1, last=time.time(), error=str(e)[:200])
            save_state(data_dir, state)
            if isinstance(e, OSError):
                break                               # the port is gone; stop
            continue
        failed.pop(name, None)
        done[name] = {'size': f['size'], 'session_id': sid, 'at': time.time()}
        if not sid:
            done[name]['skipped'] = result          # e.g. 'no GPS positions'
            summary['skipped'] += 1
        save_state(data_dir, state)
        if sid:
            summary['imported'].append({'file': name, 'session_id': sid,
                                        'networks': (result or {}).get('imported_wifi', 0)})
            logger.info(f"Piglet sync: imported {name} as session {sid}")
    return summary


class PortWanted(Exception):
    """Someone else asked for the port before any Piglet answered on it."""


def sync_port(port, data_dir, hello_wait_s=20.0, wanted=None, on_hello=None):
    """Open `port` directly (when the wardriving engine isn't running) and sync.

    ``wanted()`` -> True gives the port up (PortWanted); it is asked until
    a Piglet has answered, which ``on_hello`` reports."""
    answered = []
    import serial
    with serial.Serial(port, 115200, timeout=0.2, write_timeout=2) as ser:
        def readline(timeout_s):
            if wanted and not answered and wanted():
                raise PortWanted(port)
            ser.timeout = min(timeout_s, 1.0)
            return ser.readline()
        return sync(PigletLink(ser.write, readline), data_dir, hello_wait_s,
                    on_hello=lambda: answered.append(True) or (on_hello and on_hello()))


# ── plug-in watcher ──────────────────────────────────────────────────────────

class PlugWatcher:
    """Sync a Piglet as soon as it is plugged in, wardriving or not.

    Polls /dev/serial/by-id for Espressif native-USB devices (the XIAO
    S3/C3/C5/C6 Piglets enumerate as "Espressif ..."; those don't reset when
    the port is opened, unlike the USB-UART bridges on CYD-style boards, which
    are never probed). Each device is tried once per plug-in; one that doesn't
    answer HELLO (Huginn, older Piglet firmware) is left alone until it is
    unplugged and plugged in again.

    enabled()     -> bool   config switch
    busy(port)    -> bool   held by someone else (wardriving listener, claims)
    run(port)     -> dict   performs the sync (and owns locking/claims)
    """

    BY_ID = '/dev/serial/by-id'

    def __init__(self, enabled, busy, run, interval=5.0, settle=3.0):
        self._enabled, self._busy, self._run = enabled, busy, run
        self.interval, self.settle = interval, settle
        self._seen = {}                 # by-id name -> port it was handled on

    def candidates(self):
        try:
            names = os.listdir(self.BY_ID)
        except OSError:
            return {}
        out = {}
        for n in names:
            if 'Espressif' in n:
                out[n] = os.path.realpath(os.path.join(self.BY_ID, n))
        return out

    def tick(self):
        """One poll. Returns the list of (port, result) synced this tick."""
        cur = self.candidates()
        for gone in set(self._seen) - set(cur):          # unplugged: forget it
            del self._seen[gone]
        done = []
        for dev_id, port in cur.items():
            if self._seen.get(dev_id) == port:
                continue
            if not self._enabled() or self._busy(port):
                continue                                  # try again next tick
            self._seen[dev_id] = port
            try:
                done.append((port, self._run(port)))
            except Exception as e:
                logger.warning(f"Piglet plug-in sync on {port} failed: {e}")
        return done

    def start(self):
        def _loop():
            time.sleep(self.settle)
            while True:
                try:
                    self.tick()
                except Exception as e:
                    logger.debug(f"Piglet watcher: {e}")
                time.sleep(self.interval)
        import threading
        threading.Thread(target=_loop, daemon=True, name='piglet-plug-watch').start()
        return self
