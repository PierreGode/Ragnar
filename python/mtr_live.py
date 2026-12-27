#!/usr/bin/env python3
"""MTR Live: continuous per-hop loss and latency, with freeze, resume, restart
and CSV export. Stdlib only. IPv4 and IPv6.

ACTIVE tool: it sends probes, and only while a trace the operator started is
running. It is not a passive detector and raises no findings.

Probes are sent by `mtr-packet`, the helper that ships in the same package as
`mtr` (mtr-tiny). Driving it directly, rather than parsing `mtr` output, gives
one definite answer per probe (who replied, how fast, or no reply), so a freeze
can stop cleanly and never turns in-flight probes into loss.

  Freeze   stop probing, wait for probes in flight, lock the table as a snapshot
  Resume   carry on with the same counters
  Restart  start the counters again from zero; snapshots are kept
"""

import argparse
import collections
import csv
import io
import ipaddress
import math
import os
import secrets
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime

VERSION = '0.1.0-dev'

PROTOCOLS = ('icmp', 'udp', 'tcp')
MAX_HOPS = 30
MAX_UNKNOWN = 5         # silent hops probed past the last hop that answered
RESCAN_CYCLES = 30      # with no answer from the target, look to MAX_HOPS this often
SETTLE_CYCLES = 10      # quiet cycles before accepting that the path got shorter
RECENT = 60             # probes in the "recent loss" window
MAX_SNAPSHOTS = 20
MAX_SESSIONS = 4
AUTO_FREEZE_S = 24 * 3600   # a forgotten trace freezes itself, data intact

CSV_COLUMNS = ('view', 'captured_at', 'started_at', 'target', 'target_ip', 'source',
               'protocol', 'cycles', 'probing_seconds', 'hop', 'host', 'other_hosts',
               'unreachable_from', 'loss_pct', 'recent_loss_pct', 'sent', 'received',
               'last_ms', 'avg_ms', 'best_ms', 'worst_ms', 'stdev_ms')


class TraceError(Exception):
    """A problem the operator can act on. `missing_tool` names a tool to install."""

    def __init__(self, msg, missing_tool=None):
        super().__init__(msg)
        self.missing_tool = missing_tool


def _now():
    return datetime.now().astimezone().isoformat(timespec='seconds')


def _wait(fds, timeout):
    """File descriptors with something to read. poll(), because select() cannot take
    descriptors above 1023 and the Ragnar service can have that many open."""
    p = select.poll()
    for fd in fds:
        p.register(fd, select.POLLIN)
    return [fd for fd, _ in p.poll(None if timeout is None else math.ceil(timeout * 1000))]


def resolve(target, family=None):
    """Return (ip, 4|6). One address is pinned for the whole trace, so a name with
    several records never mixes two paths in one table."""
    want = {4: socket.AF_INET, 6: socket.AF_INET6}.get(family, socket.AF_UNSPEC)
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        try:
            infos = socket.getaddrinfo(target, None, want, socket.SOCK_DGRAM)
        except (OSError, UnicodeError) as e:
            what = 'IPv%d address for ' % family if family else ''
            raise TraceError('Cannot resolve %s%s: %s' % (
                what, target, getattr(e, 'strerror', None) or e))
        ip = ipaddress.ip_address(infos[0][4][0].split('%')[0])
    if family and ip.version != family:
        raise TraceError('%s is not an IPv%d address' % (target, family))
    if ip.version == 6 and ip.is_link_local:
        raise TraceError('IPv6 link-local targets are one hop away; use Ping')
    if ip.is_multicast or ip.is_unspecified:
        raise TraceError('%s cannot be traced' % ip)
    return str(ip), ip.version


class Hop:
    """Running statistics for one TTL. Constant memory however long the trace runs."""

    __slots__ = ('ttl', 'sent', 'recv', 'last', 'best', 'worst', 'mean', 'm2',
                 'hosts', 'current', 'unreach_from', 'expired_cycle', 'recent')

    def __init__(self, ttl):
        self.ttl = ttl
        self.sent = self.recv = 0
        self.last = self.best = self.worst = None
        self.mean = self.m2 = 0.0
        self.hosts = collections.OrderedDict()
        self.current = None
        self.unreach_from = None
        self.expired_cycle = None
        self.recent = collections.deque(maxlen=RECENT)

    def answer(self, addr, ms):
        self.sent += 1
        self.recv += 1
        self.recent.append(1)
        self.hosts[addr] = self.hosts.get(addr, 0) + 1
        if len(self.hosts) > 16:
            self.hosts.popitem(last=False)
        self.current = addr
        self.last = ms
        self.best = ms if self.best is None else min(self.best, ms)
        self.worst = ms if self.worst is None else max(self.worst, ms)
        d = ms - self.mean                       # Welford
        self.mean += d / self.recv
        self.m2 += d * (ms - self.mean)

    def lost(self):
        self.sent += 1
        self.recent.append(0)

    def row(self):
        def r(v):
            return None if v is None else round(v, 2)
        got = self.recv > 0
        return {
            'hop': self.ttl,
            'host': self.current or self.unreach_from,
            'other_hosts': [h for h in self.hosts if h != self.current],
            'unreachable_from': self.unreach_from,
            'loss_pct': round(100.0 * (self.sent - self.recv) / self.sent, 1) if self.sent else None,
            'recent_loss_pct': (round(100.0 * self.recent.count(0) / len(self.recent), 1)
                                if self.recent else None),
            'sent': self.sent, 'received': self.recv,
            'last': r(self.last), 'avg': r(self.mean) if got else None,
            'best': r(self.best), 'worst': r(self.worst),
            'stdev': (r(math.sqrt(self.m2 / (self.recv - 1))) if self.recv > 1
                      else (0.0 if got else None)),
        }


class Path:
    """Turns probe results into a hop table. No I/O, so it can be tested directly."""

    def __init__(self, dst, max_hops=MAX_HOPS):
        self.dst = dst
        self.max_hops = max_hops
        self.hops = {}
        self.end = None          # TTL at which the target itself answers
        self.cycle = 0           # completed cycles

    def limit(self):
        """How many TTLs to probe in the current cycle."""
        if self.end:
            return self.end
        if self.cycle == 0 or self.cycle % RESCAN_CYCLES == 0:
            return self.max_hops
        return min(self.max_hops, self._last_seen() + MAX_UNKNOWN)

    def _last_seen(self):
        return max((t for t, h in self.hops.items() if h.hosts), default=0)

    def _hop(self, ttl):
        if ttl not in self.hops:
            self.hops[ttl] = Hop(ttl)
        return self.hops[ttl]

    def result(self, ttl, kind, addr=None, ms=None):
        """kind: 'expired' (a router on the path), 'reply' (the target),
        'unreach' (a router says it cannot deliver), 'lost'."""
        if self.end and ttl > self.end:
            return               # sent before we knew where the path ends
        hop = self._hop(ttl)
        if kind == 'reply' and addr != self.dst:
            kind = 'unreach'
        if kind == 'expired':
            hop.answer(addr, ms)
            hop.expired_cycle = self.cycle
            if ttl == self.end:
                self.end = None          # path got longer: look further next cycle
        elif kind == 'reply':
            hop.answer(addr, ms)
            quiet = hop.expired_cycle is None or self.cycle - hop.expired_cycle > SETTLE_CYCLES
            if quiet and (self.end is None or ttl < self.end):
                self.end = ttl
                for t in [t for t in self.hops if t > ttl]:
                    del self.hops[t]
        elif kind == 'unreach':
            # The probe was not delivered. It only counts as an answer when it comes
            # from the router that normally sits at this hop; otherwise a dead target
            # would look healthy because the router in front of it is replying.
            hop.unreach_from = addr
            if addr in hop.hosts and addr != self.dst:
                hop.answer(addr, ms)
            else:
                hop.lost()
        else:
            hop.lost()

    def rows(self):
        n = self.end or self._last_seen()
        out = [(self.hops.get(t) or Hop(t)).row() for t in range(1, n + 1)]
        if not self.end:
            # Routers rate-limit "unreachable", so it may come back for any TTL past
            # the break. It belongs right after the last hop that answered.
            said = [h.unreach_from for t, h in sorted(self.hops.items())
                    if t > n and h.unreach_from]
            if said or not out:
                row = (self.hops.get(n + 1) or Hop(n + 1)).row()
                if said:
                    row['host'] = row['unreachable_from'] = said[0]
                out.append(row)
        return out


class Trace:
    """One continuous trace: a worker thread that owns one mtr-packet process."""

    def __init__(self, target, family=None, protocol='icmp', port=None, source=None,
                 interval=1.0, timeout=3, max_hops=MAX_HOPS, auto_freeze_s=AUTO_FREEZE_S,
                 helper=None):
        if protocol not in PROTOCOLS:
            raise TraceError('Protocol must be icmp, udp or tcp')
        if source:
            try:
                src = ipaddress.ip_address(source)
            except ValueError:
                raise TraceError('Invalid source address: %s' % source)
            if family and src.version != family:
                raise TraceError('Source %s is not an IPv%d address' % (source, family))
            family, source = src.version, str(src)
        self.ip, self.family = resolve(target, family)
        self.id = secrets.token_hex(6)
        self.target, self.protocol, self.source = target, protocol, source
        self.port = int(port) if port else (443 if protocol == 'tcp' else None)
        self.interval = min(60.0, max(1.0, float(interval)))
        self.timeout = min(10, max(1, int(timeout)))
        self.max_hops = min(64, max(1, int(max_hops)))
        self.auto_freeze_s = auto_freeze_s
        self.helper = (helper or os.environ.get('MTR_PACKET') or shutil.which('mtr-packet')
                       or shutil.which('mtr-packet', path='/usr/sbin:/usr/bin:/sbin:/usr/local/sbin'))
        if not self.helper:
            raise TraceError('mtr is not installed. Click Install to add it.', 'mtr')
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)
        self.state = 'running'       # running, freezing, frozen, stopped, error
        self.error = None
        self.local_error = None      # probes cannot leave this host right now
        self.snapshots = []
        self._snap_n = 0
        self._token = 0
        self._zero()
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_w, False)
        self.proc = None
        try:
            self._spawn()
        except TraceError:
            self._close()
            raise
        self.thread = threading.Thread(target=self._run, name='mtr-live-' + self.id, daemon=True)
        self.thread.start()

    # -- control ------------------------------------------------------------

    def _zero(self):
        self.path = Path(self.ip, self.max_hops)
        self.pending = {}
        self.started_at = _now()
        self._probing = 0.0
        self._since = time.monotonic()
        self._cycle_start = time.monotonic()
        self._next_ttl = 1
        self.local_error = None
        self._local_fail = 0

    def _poke(self):
        try:
            os.write(self._wake_w, b'x')
        except (BlockingIOError, OSError):
            pass

    def _settle_clock(self):
        if self._since is not None:
            self._probing += time.monotonic() - self._since
            self._since = None

    def freeze(self, wait=True):
        """Stop probing and lock a snapshot. Returns the snapshot, or None if the
        trace was not running. Takes up to `timeout` seconds: probes already sent
        are given their full time to answer, so none is miscounted."""
        with self.lock:
            if self.state == 'running':
                self._begin_freeze('operator')
                self._poke()
            elif self.state != 'freezing':
                return None
            if wait:
                self.changed.wait_for(lambda: self.state != 'freezing', self.timeout + 3)
            return self.snapshots[-1] if self.state == 'frozen' and self.snapshots else None

    def _begin_freeze(self, reason):
        self._settle_clock()
        self._freeze_reason = reason
        self._frozen_at = _now()
        self._freeze_by = time.monotonic() + self.timeout + 1.5
        self.state = 'freezing'

    def _finish_freeze(self):
        self.pending.clear()
        self._snap_n += 1
        self.snapshots.append(dict(self._view(), view='snapshot %d' % self._snap_n,
                                   n=self._snap_n, captured_at=self._frozen_at,
                                   reason=self._freeze_reason))
        del self.snapshots[:-MAX_SNAPSHOTS]
        self.state = 'frozen'
        self.changed.notify_all()

    def resume(self):
        """Carry on with the same counters."""
        with self.lock:
            if self.state == 'freezing':
                self._finish_freeze()
            if self.state != 'frozen':
                return False
            self._since = self._cycle_start = time.monotonic()
            self._next_ttl = 1
            self.state = 'running'
            self._poke()
            return True

    def restart(self):
        """Counters back to zero and probing on. Snapshots are kept."""
        with self.lock:
            if self.state == 'freezing':
                self._finish_freeze()
            if self.state not in ('running', 'frozen'):
                return False
            self._zero()
            self.state = 'running'
            self._poke()
            return True

    def stop(self):
        with self.lock:
            if self.state in ('stopped', 'error'):
                return
            self._settle_clock()
            self.state = 'stopped'
            self.changed.notify_all()
            self._poke()
        if threading.current_thread() is not self.thread:
            self.thread.join(5)

    # -- views --------------------------------------------------------------

    def _view(self):
        if self.state == 'frozen':
            return self.snapshots[-1]    # frozen: the live table is that snapshot
        secs = self._probing + (time.monotonic() - self._since if self._since is not None else 0)
        return {'view': 'live', 'captured_at': _now(), 'started_at': self.started_at,
                'cycles': self.path.cycle, 'probing_seconds': int(secs),
                'reached': self.path.end is not None, 'hops': self.path.rows()}

    def status(self, snap=None):
        """Everything the UI needs. `snap` picks a snapshot instead of the live table."""
        with self.lock:
            view = self._find(snap) if snap is not None else self._view()
            return {'id': self.id, 'state': self.state, 'error': self.error,
                    'local_error': self.local_error, 'target': self.target,
                    'target_ip': self.ip, 'family': self.family, 'protocol': self.protocol,
                    'port': self.port, 'source': self.source, 'interval': self.interval,
                    'snapshots': [{k: s[k] for k in ('n', 'captured_at', 'cycles', 'reason')}
                                  for s in self.snapshots],
                    'data': view}

    def _find(self, n):
        for s in self.snapshots:
            if s['n'] == n:
                return s
        raise TraceError('No snapshot %s' % n)

    def to_csv(self, what='live'):
        """what: 'live', a snapshot number, or 'all' (every snapshot, then the
        live table when it has moved on from the last snapshot)."""
        with self.lock:
            if what == 'all':
                views = list(self.snapshots)
                if self.state != 'frozen':
                    views.append(self._view())
            elif what == 'live':
                views = [self._view()]
            else:
                views = [self._find(what)]
            proto = self.protocol + ('/%d' % self.port if self.port else '')
            out = io.StringIO()
            w = csv.writer(out, lineterminator='\r\n')
            w.writerow(CSV_COLUMNS)
            for v in views:
                for h in v['hops']:
                    w.writerow([v['view'], v['captured_at'], v['started_at'], self.target,
                                self.ip, self.source or 'auto', proto, v['cycles'],
                                v['probing_seconds'], h['hop'], h['host'] or '???',
                                ' '.join(h['other_hosts']), h['unreachable_from'],
                                h['loss_pct'], h['recent_loss_pct'], h['sent'], h['received'],
                                h['last'], h['avg'], h['best'], h['worst'], h['stdev']])
            return out.getvalue()

    # -- worker -------------------------------------------------------------

    def _spawn(self):
        try:
            self.proc = subprocess.Popen([self.helper], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         bufsize=0)
        except OSError as e:
            raise TraceError('Cannot start mtr-packet: %s' % e)
        self._buf = b''
        need = ('ip-%d' % self.family, self.protocol)
        self._write(''.join('%d check-support feature %s\n' % (i, f)
                            for i, f in enumerate(need, 1)))
        got, deadline = {}, time.monotonic() + 5
        while len(got) < len(need):
            left = deadline - time.monotonic()
            if left <= 0 or not _wait([self.proc.stdout.fileno()], left):
                raise TraceError('mtr-packet did not answer')
            lines = self._lines()
            if lines is None:
                raise TraceError('mtr-packet would not start (it needs root or CAP_NET_RAW)')
            for f in lines:
                if len(f) >= 4 and f[1] == 'feature-support':
                    got[f[0]] = f[3]
        for i, feat in enumerate(need, 1):
            if got.get(str(i)) != 'ok':
                raise TraceError('This host cannot send %s probes' % feat.replace('ip-', 'IPv').replace(
                    'icmp', 'ICMP').replace('udp', 'UDP').replace('tcp', 'TCP'))

    def _write(self, text):
        self.proc.stdin.write(text.encode('ascii'))

    def _lines(self):
        """Whole reply lines, split into fields; None when mtr-packet has gone."""
        data = os.read(self.proc.stdout.fileno(), 65536)
        if not data:
            return None
        self._buf += data
        *lines, self._buf = self._buf.split(b'\n')
        return [ln.decode('ascii', 'replace').split() for ln in lines]

    def _send(self, ttl, now):
        self._token = self._token % 2000000000 + 1
        cmd = '%d send-probe ip-%d %s ttl %d timeout %d protocol %s' % (
            self._token, self.family, self.ip, ttl, self.timeout, self.protocol)
        if self.port:
            cmd += ' port %d' % self.port
        if self.source:
            cmd += ' local-ip-%d %s' % (self.family, self.source)
        self.pending[self._token] = (ttl, now)
        self._write(cmd + '\n')

    def _reply(self, f):
        try:
            token = int(f[0])
            kind = f[1]
        except (IndexError, ValueError):
            return
        probe = self.pending.pop(token, None)
        if probe is None:
            return                       # from before a restart
        ttl = probe[0]
        kv = dict(zip(f[2::2], f[3::2]))
        addr = kv.get('ip-%d' % self.family)
        ms = int(kv.get('round-trip-time', 0)) / 1000.0
        if kind == 'permission-denied':
            raise TraceError('Probes were refused by this host (permission denied)')
        if addr and kind in ('ttl-expired', 'reply', 'no-route'):
            self.local_error, self._local_fail = None, 0
            self.path.result(ttl, {'ttl-expired': 'expired', 'reply': 'reply',
                                   'no-route': 'unreach'}[kind], addr, ms)
            return
        self.path.result(ttl, 'lost')
        if kind != 'no-reply':
            # No address: the probe never left this host. mtr-packet says
            # "invalid-argument" for a plain missing route, so this is an uplink
            # that is down, not a reason to give up. Keep going until it is back.
            self._local_fail += 1
            if self._local_fail >= 3:
                self.local_error = ('Probes are not leaving this host (no route, or the '
                                    'source address is gone)')

    def _tick(self, now):
        """Send what is due. Returns seconds until there is something to do."""
        for tok, (ttl, sent) in list(self.pending.items()):
            if now - sent > self.timeout + 1:        # mtr-packet lost track of it
                del self.pending[tok]
                self.path.result(ttl, 'lost')
        if self.state == 'freezing':
            if not self.pending or now >= self._freeze_by:
                for ttl, _ in self.pending.values():
                    self.path.result(ttl, 'lost')
                self._finish_freeze()
                return None
            return 0.2
        if self.state != 'running':
            return None
        if self._probing + now - self._since > self.auto_freeze_s:
            self._begin_freeze('time limit')
            return 0
        limit = self.path.limit()
        if self._next_ttl > limit:
            due = self._cycle_start + self.interval
            if now < due:
                return due - now
            self.path.cycle += 1
            # After a stall (suspend, overload) carry on from now; never burst to catch up.
            self._cycle_start = due if now - due < self.interval else now
            self._next_ttl = 1
            limit = self.path.limit()
        # Spread a cycle across the interval so routers are not hit in bursts.
        due = self._cycle_start + (self._next_ttl - 1) * self.interval / limit
        if now < due:
            return due - now
        self._send(self._next_ttl, now)
        self._next_ttl += 1
        return 0

    def _run(self):
        out, wake = self.proc.stdout.fileno(), self._wake_r
        try:
            while True:
                with self.lock:
                    if self.state == 'stopped':
                        return
                    wait = self._tick(time.monotonic())
                ready = _wait([out, wake], wait)
                if wake in ready:
                    os.read(wake, 4096)
                if out in ready:
                    lines = self._lines()
                    with self.lock:
                        if lines is None:
                            raise BrokenPipeError
                        for f in lines:
                            self._reply(f)
        except (BrokenPipeError, ValueError):
            self._fail('mtr-packet stopped unexpectedly')
        except TraceError as e:
            self._fail(str(e))
        except Exception as e:                      # never leave a silent dead trace
            self._fail('%s: %s' % (type(e).__name__, e))
        finally:
            self._close()

    def _fail(self, msg):
        with self.lock:
            if self.state != 'stopped':
                self._settle_clock()
                self.pending.clear()
                self.state, self.error = 'error', msg
                self.changed.notify_all()

    def _close(self):
        if self.proc:
            for s in (self.proc.stdin, self.proc.stdout):
                try:
                    s.close()
                except OSError:
                    pass
            try:
                self.proc.terminate()
                self.proc.wait(2)
            except (OSError, subprocess.TimeoutExpired):
                self.proc.kill()
        with self.lock:
            r, w, self._wake_r, self._wake_w = self._wake_r, self._wake_w, -1, -1
            for fd in (r, w):
                if fd >= 0:
                    os.close(fd)


class Manager:
    """The traces this Ragnar holds. In memory: a service restart clears them."""

    def __init__(self, limit=MAX_SESSIONS):
        self.limit = limit
        self.lock = threading.Lock()
        self.traces = collections.OrderedDict()

    def start(self, target, **kw):
        with self.lock:
            idle = [t for t in self.traces.values() if t.state in ('stopped', 'error')]
            for t in idle:
                del self.traces[t.id]
            if len(self.traces) >= self.limit:
                raise TraceError('%d traces are already open. Close one first.' % self.limit)
            t = Trace(target, **kw)
            self.traces[t.id] = t
            return t

    def get(self, tid):
        with self.lock:
            t = self.traces.get(tid)
        if t is None:
            raise TraceError('That trace is no longer open')
        return t

    def close(self, tid):
        t = self.get(tid)
        t.stop()
        with self.lock:
            self.traces.pop(tid, None)

    def list(self):
        with self.lock:
            return [{'id': t.id, 'target': t.target, 'state': t.state,
                     'started_at': t.started_at} for t in self.traces.values()]


# -- command line -----------------------------------------------------------

def render(st):
    d = st['data']
    out = ['MTR Live  %s (%s)  %s%s  %s  cycles %d' % (
        st['target'], st['target_ip'], st['protocol'].upper(),
        '/%d' % st['port'] if st['port'] else '', st['state'].upper(), d['cycles']), '']
    out.append('%3s  %-39s %6s %6s %6s %8s %8s %8s %8s %7s' % (
        'Hop', 'Host', 'Loss%', 'Rec%', 'Sent', 'Last', 'Avg', 'Best', 'Worst', 'StDev'))

    def n(v):
        return '-' if v is None else '%.1f' % v
    for h in d['hops']:
        host = (h['host'] or '???') + (' (+%d)' % len(h['other_hosts']) if h['other_hosts'] else '')
        out.append('%3d  %-39s %6s %6s %6d %8s %8s %8s %8s %7s%s' % (
            h['hop'], host, n(h['loss_pct']), n(h['recent_loss_pct']), h['sent'], n(h['last']),
            n(h['avg']), n(h['best']), n(h['worst']), n(h['stdev']),
            '  unreachable: ' + h['unreachable_from'] if h['unreachable_from'] else ''))
    if d['cycles'] and not d['reached']:
        out.append('\nThe target has not answered.')
    if st['local_error']:
        out.append('\n' + st['local_error'])
    return '\n'.join(out)


def _save(trace, path):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        f.write(trace.to_csv('all'))


def _interactive(trace, path):
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    note = ''
    try:
        tty.setcbreak(fd)
        while trace.state != 'error':
            sys.stdout.write('\x1b[H\x1b[J' + render(trace.status()) +
                             '\n\n[f] freeze/resume  [r] restart  [e] export CSV  [q] quit  ' + note + '\n')
            sys.stdout.flush()
            if not select.select([fd], [], [], 1.0)[0]:
                continue
            key = os.read(fd, 1).decode('ascii', 'replace').lower()
            if key == 'q':
                break
            if key == 'f':
                if trace.state == 'running':
                    trace.freeze(wait=False)
                else:
                    trace.resume()
            elif key == 'r':
                trace.restart()
            elif key == 'e':
                name = path or 'mtr_%s_%s.csv' % (trace.ip.replace(':', '-'),
                                                  time.strftime('%Y%m%d_%H%M%S'))
                _save(trace, name)
                note = 'saved ' + name
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mtr_live', description='Continuous MTR with freeze, '
                                 'restart and CSV export (active: sends probes).')
    ap.add_argument('target')
    fam = ap.add_mutually_exclusive_group()
    fam.add_argument('-4', dest='family', action='store_const', const=4, help='IPv4 only')
    fam.add_argument('-6', dest='family', action='store_const', const=6, help='IPv6 only')
    ap.add_argument('-p', '--protocol', choices=PROTOCOLS, default='icmp')
    ap.add_argument('-P', '--port', type=int, help='TCP or UDP destination port')
    ap.add_argument('-a', '--source', help='local address to send from')
    ap.add_argument('-i', '--interval', type=float, default=1.0, help='seconds per cycle (1-60)')
    ap.add_argument('-c', '--cycles', type=int, help='run this many cycles, print, and exit')
    ap.add_argument('--csv', metavar='FILE', help='CSV file to write')
    ap.add_argument('--version', action='version', version='MTR Live ' + VERSION)
    a = ap.parse_args(argv)
    try:
        t = Trace(a.target, family=a.family, protocol=a.protocol, port=a.port,
                  source=a.source, interval=a.interval)
    except TraceError as e:
        print('mtr_live: %s' % e, file=sys.stderr)
        return 2
    try:
        if a.cycles or not (sys.stdin.isatty() and sys.stdout.isatty()):
            while t.state == 'running' and t.path.cycle < (a.cycles or 10):
                time.sleep(0.05)
            t.freeze()
            print(render(t.status()))
            if a.csv:
                _save(t, a.csv)
        else:
            _interactive(t, a.csv)
    except KeyboardInterrupt:
        pass
    finally:
        err = t.error
        t.stop()
    if err:
        print('mtr_live: %s' % err, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
