#!/usr/bin/env python3
"""Self-test for mtr_live. No network and no root: a stand-in for mtr-packet
simulates a path, for IPv4 and IPv6 alike. lab/mtr_live_lab.py runs the real
mtr-packet across routers in network namespaces (needs root)."""
import csv
import io
import json
import os
import statistics
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mtr_live as M  # noqa: E402

PASS = FAIL = 0

FAKE = r'''#!%s
import json, sys, threading, time
CONF = %r
lock = threading.Lock()
def say(s, delay=0):
    def go():
        with lock:
            try:
                sys.stdout.write(s + "\n"); sys.stdout.flush()
            except (OSError, ValueError):
                pass
    if delay:
        t = threading.Timer(delay, go); t.daemon = True; t.start()
    else:
        go()
count = {}
for line in sys.stdin:
    f = line.split()
    c = json.load(open(CONF))
    if f[1] == "check-support":
        say("%%s feature-support support %%s" %% (f[0], "no" if f[3] in c.get("unsupported", []) else "ok"))
        continue
    kv = dict(zip(f[2::2], f[3::2]))
    fam = "ip-4" if "ip-4" in kv else "ip-6"
    ttl = int(kv["ttl"])
    with open(CONF + ".log", "a") as log:
        log.write("%%f %%s\n" %% (time.time(), line.strip()))
    if c.get("die"):
        sys.exit(1)
    if c.get("uplink_down"):
        say(f[0] + " invalid-argument"); continue
    count[ttl] = count.get(ttl, 0) + 1
    path = c["path"]
    host = path[ttl - 1] if ttl <= len(path) else path[-1]
    if isinstance(host, list):
        host = host[count[ttl] %% len(host)]
    every = c.get("drop", {}).get(str(min(ttl, len(path))), 0)
    if host is None or (every and count[ttl] %% every == 0):
        say(f[0] + " no-reply", int(kv["timeout"])); continue
    kind = "no-route" if ttl >= c.get("unreach_at", 99) else "reply" if host == c["dst"] else "ttl-expired"
    if kind == "no-route":
        host = c["unreach_by"]
    say("%%s %%s %%s %%s round-trip-time %%d" %% (f[0], kind, fam, host, 1000 * ttl), c.get("delay", 0))
'''


def ok(cond, name, got=''):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print('FAIL  %s  %s' % (name, got))


def until(fn, secs=8):
    end = time.time() + secs
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.02)
    return False


def raises(fn, text):
    try:
        fn()
    except M.TraceError as e:
        return text in str(e)
    return False


class Net:
    """The simulated network: edit `conf`, call save(), the next probe sees it."""

    def __init__(self, d, fam):
        self.a = ['10.0.%d.1' % i for i in range(1, 9)] if fam == 4 else ['2001:db8:%d::1' % i for i in range(1, 9)]
        self.dst = '192.0.2.9' if fam == 4 else '2001:db8:ffff::9'
        self.file = os.path.join(d, 'net%d.json' % fam)
        self.helper = os.path.join(d, 'fake%d' % fam)
        with open(self.helper, 'w') as f:
            f.write(FAKE % (sys.executable, self.file))
        os.chmod(self.helper, 0o755)
        self.set()

    def set(self, n=3, **kw):
        conf = dict({'dst': self.dst, 'path': self.a[:n] + [self.dst]}, **kw)
        tmp = self.file + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(conf, f)
        os.replace(tmp, self.file)

    def trace(self, **kw):
        open(self.file + '.log', 'w').close()
        t = M.Trace(self.dst, helper=self.helper, timeout=1, **kw)
        return t

    def log(self):
        with open(self.file + '.log') as f:
            return f.read().splitlines()


def test_stats():
    h = M.Hop(1)
    vals = [1.0, 2.5, 9.0, 4.0, 4.0]
    for v in vals:
        h.answer('x', v)
    r = h.row()
    ok(r['avg'] == round(statistics.mean(vals), 2), 'mean', r)
    ok(r['stdev'] == round(statistics.stdev(vals), 2), 'stdev', r)
    ok((r['best'], r['worst'], r['last']) == (1.0, 9.0, 4.0), 'best/worst/last', r)
    for _ in range(5):
        h.lost()
    ok(h.row()['loss_pct'] == 50.0, 'loss', h.row())
    for _ in range(1000):
        h.answer('x', 1.0)
    ok(h.row()['recent_loss_pct'] == 0.0 and h.row()['loss_pct'] == 0.5, 'recent loss window', h.row())
    for _ in range(M.RECENT):
        h.lost()
    ok(h.row()['recent_loss_pct'] == 100.0, 'recent loss shows a new outage', h.row())
    ok(len(h.recent) == M.RECENT, 'recent window is bounded')
    for i in range(100):
        h.answer('h%d' % i, 1.0)
    ok(len(h.hosts) == 16, 'host list is bounded')
    ok(M.Hop(1).row()['loss_pct'] is None and M.Hop(1).row()['avg'] is None, 'empty hop has no numbers')


def test_path(n):
    p = M.Path(n.dst)

    def cycle(results):
        for ttl, (kind, addr) in enumerate(results, 1):
            p.result(ttl, kind, addr, 1.0)
        p.cycle += 1
    a, d = n.a, n.dst
    ok(p.limit() == M.MAX_HOPS, 'first cycle looks all the way')
    cycle([('expired', a[0]), ('lost', None), ('expired', a[2]), ('reply', d), ('reply', d), ('reply', d)])
    ok(p.end == 4 and len(p.rows()) == 4 and p.limit() == 4, 'path ends at the target', p.rows())
    ok(p.rows()[1]['host'] is None and p.rows()[1]['loss_pct'] == 100.0, 'silent hop kept in place')
    # Longer path: the old end now answers as a router.
    cycle([('expired', a[0]), ('lost', None), ('expired', a[2]), ('expired', a[3])])
    ok(p.end is None and p.limit() == 4 + M.MAX_UNKNOWN, 'longer path is searched for', p.limit())
    cycle([('expired', a[0]), ('lost', None), ('expired', a[2]), ('expired', a[3]), ('reply', d)])
    ok(p.end == 5 and p.rows()[4]['host'] == d, 'longer path found')
    # Shorter path: only believed once the old router has been quiet for a while.
    for i in range(M.SETTLE_CYCLES):
        cycle([('expired', a[0]), ('lost', None), ('expired', a[2]), ('reply', d), ('reply', d)])
    ok(p.end == 5, 'load-balanced length does not flap', p.end)
    for i in range(3):
        cycle([('expired', a[0]), ('lost', None), ('expired', a[2]), ('reply', d), ('reply', d)])
    ok(p.end == 4 and len(p.rows()) == 4, 'shorter path accepted', p.end)
    ok(sorted(p.hops) == [1, 2, 3, 4], 'hops past the new end are dropped', sorted(p.hops))
    before = p.rows()[3]['received']
    for i in range(4):
        cycle([('expired', a[0]), ('lost', None), ('expired', a[2]), ('unreach', a[2])])
    r = p.rows()[3]
    ok(r['received'] == before and r['host'] == d and r['unreachable_from'] == a[2],
       'router answering for a dead target counts as loss', r)
    ok(p.end == 4, 'the target row stays during an outage')
    # A reply from an address that is not the target is not the target.
    q = M.Path(d)
    q.result(1, 'reply', a[0], 1.0)
    ok(q.end is None and q.rows()[0]['received'] == 0, 'reply from the wrong address')
    # Rate-limited unreachables land on a random TTL; shown after the last real hop.
    q = M.Path(d)
    q.result(1, 'expired', a[0], 1.0)
    for t in range(2, 30):
        q.result(t, 'lost')
    q.result(29, 'unreach', a[0], 1.0)
    ok(len(q.rows()) == 2 and q.rows()[1]['unreachable_from'] == a[0], 'unreachable placement', q.rows())
    q = M.Path(d)
    for t in range(1, 31):
        q.result(t, 'lost')
    ok(len(q.rows()) == 1 and q.rows()[0]['loss_pct'] == 100.0, 'nothing answered: one row', q.rows())
    q.cycle = 1
    ok(q.limit() == M.MAX_UNKNOWN, 'silent target is probed gently', q.limit())
    q.cycle = M.RESCAN_CYCLES
    ok(q.limit() == M.MAX_HOPS, 'and looked for in full now and then')


def test_control(n, fam):
    n.set(drop={'2': 2})
    t = n.trace(interval=1)
    ok(t.family == fam, 'family', t.family)
    ok(until(lambda: t.path.cycle >= 4), 'runs')
    st = t.status()
    ok(st['state'] == 'running' and st['data']['reached'] and len(st['data']['hops']) == 4, 'live table', st)
    snap = t.freeze()
    ok(snap and t.state == 'frozen', 'freeze returns a snapshot', t.state)
    h = snap['hops']
    ok([x['host'] for x in h] == n.a[:3] + [n.dst], 'hosts in order', h)
    ok(abs(h[1]['loss_pct'] - 50) <= 15, 'half loss at hop 2', h[1])
    ok(all(x['loss_pct'] == 0 for x in (h[0], h[2], h[3])), 'no loss elsewhere', h)
    ok(h[2]['avg'] == 3.0, 'round trip in ms', h[2])
    probes = sum(1 for ln in n.log() if 'send-probe' in ln and int(ln.split(' ttl ')[1].split()[0]) <= 4)
    ok(sum(x['sent'] for x in h) == probes, 'every probe sent is accounted for', (h, probes))
    frozen = json.dumps(snap)
    count = len(n.log())
    t._poke()                    # even when something wakes the worker
    time.sleep(1.5)
    ok(len(n.log()) == count, 'no probes while frozen')
    ok(json.dumps(t.status()['data']) == frozen, 'frozen table does not move')
    ok(t.freeze() is None and len(t.snapshots) == 1, 'freezing twice adds nothing')

    ok(t.resume(), 'resume')
    ok(t.status()['data']['cycles'] >= snap['cycles'], 'resume does not start over', t.status()['data'])
    sent = h[0]['sent']
    ok(until(lambda: t.status()['data']['hops'][0]['sent'] >= sent + 2), 'resume keeps the counters')
    ok(not t.resume(), 'resume while running does nothing')
    s2 = t.freeze()
    extra = s2['probing_seconds'] - snap['probing_seconds']
    ok(s2['n'] == 2 and 1 <= extra <= s2['cycles'] - snap['cycles'] + 1, 'probing time adds up without the freeze',
       (snap['probing_seconds'], s2['probing_seconds']))
    ok(json.dumps(t.status(1)['data']) == frozen, 'the first snapshot never changes')

    ok(t.restart(), 'restart')
    d = t.status()['data']
    ok(d['cycles'] == 0 and sum(x['sent'] for x in d['hops']) <= 1, 'restart zeroes the counters', d)
    ok(len(t.snapshots) == 2, 'restart keeps snapshots')
    ok(until(lambda: t.path.cycle >= 1 and t.path.end), 'restart probes again')

    rows = list(csv.DictReader(io.StringIO(t.to_csv('all'))))
    ok([k for k in dict.fromkeys(r['view'] for r in rows)] == ['snapshot 1', 'snapshot 2', 'live'], 'CSV all', rows)
    ok(tuple(rows[0]) == M.CSV_COLUMNS, 'CSV columns')
    first = [r for r in rows if r['view'] == 'snapshot 1']
    ok([(r['host'], float(r['loss_pct']), float(r['avg_ms'])) for r in first] ==
       [(x['host'], x['loss_pct'], x['avg']) for x in h], 'CSV matches the snapshot', first)
    ok({r['target_ip'] for r in rows} == {n.dst} and rows[0]['protocol'] == 'icmp', 'CSV says what was traced')
    ok(len(list(csv.DictReader(io.StringIO(t.to_csv(2))))) == 4, 'CSV of one snapshot')
    ok(raises(lambda: t.to_csv(77), 'No snapshot'), 'CSV of a missing snapshot')
    t.stop()
    ok(t.state == 'stopped' and t.proc.poll() is not None and not t.thread.is_alive(), 'stop ends the helper')
    ok(not t.resume() and not t.restart() and t.freeze() is None, 'a stopped trace stays stopped')


def test_inflight(n):
    """Slow path: every probe is still in flight when we freeze or restart."""
    n.set(delay=0.7)
    t = n.trace()
    time.sleep(0.45)
    ok(t.status()['data']['hops'][0]['sent'] == 0, 'in-flight probes are not counted yet')
    s = t.freeze()
    ok(s and all(h['loss_pct'] in (0, None) for h in s['hops']) and s['hops'][0]['sent'] == 1,
       'in-flight probes are not loss', s)
    t.resume()
    time.sleep(0.45)
    t.restart()
    ok(not t.pending, 'restart forgets probes in flight')
    until(lambda: t.path.cycle >= 1)
    ok(all(h['received'] <= 2 for h in t.status()['data']['hops']), 'old answers do not leak in')
    t.freeze(wait=False)
    ok(t.state == 'freezing', 'freeze without waiting')
    ok(t.resume() and t.state == 'running', 'resume while freezing')
    t.stop()


def test_faults(n):
    n.set()
    t = n.trace()
    until(lambda: t.path.cycle >= 2)
    n.set(uplink_down=True)
    ok(until(lambda: t.local_error), 'uplink down is reported')
    ok(t.state == 'running', 'and the trace keeps going', t.state)
    n.set()
    ok(until(lambda: t.local_error is None), 'uplink back clears the message')
    ok(t.status()['data']['hops'][3]['loss_pct'] > 0, 'the outage is in the loss figure')
    n.set(path=n.a[:3] + [None])
    ok(until(lambda: t.status()['data']['hops'][3]['loss_pct'] > 30), 'dead target shows as loss')
    ok(len(t.status()['data']['hops']) == 4, 'and keeps its row')
    n.set(path=[n.a[0], [n.a[1], n.a[5]], n.a[2], n.dst])
    ok(until(lambda: t.status()['data']['hops'][1]['other_hosts']), 'second router at a hop is listed')
    n.set(die=True)
    ok(until(lambda: t.state == 'error'), 'helper death is an error, not silence', t.state)
    ok(t.error and t.freeze() is None and t.to_csv(), 'and the data can still be exported', t.error)
    t.stop()

    n.set(unsupported=['ip-4', 'ip-6'])
    ok(raises(n.trace, 'cannot send IPv'), 'no support for the address family')
    n.set()
    t = n.trace(auto_freeze_s=1)
    ok(until(lambda: t.state == 'frozen'), 'time limit freezes the trace')
    ok(t.snapshots and t.snapshots[0]['reason'] == 'time limit', 'and says why')
    for i in range(M.MAX_SNAPSHOTS + 3):
        t.auto_freeze_s = 999
        t.restart()
        t.freeze(wait=False)
    t.resume()
    ok(len(t.snapshots) == M.MAX_SNAPSHOTS, 'snapshots are bounded', len(t.snapshots))
    t.stop()


def test_probe_command(n, fam):
    n.set()
    src = n.a[7]
    t = n.trace(protocol='tcp', source=src)
    until(lambda: len(n.log()) >= 6)
    t.stop()
    ln = n.log()[0]
    ok(' ip-%d %s ' % (fam, n.dst) in ln and 'local-ip-%d %s' % (fam, src) in ln
       and 'protocol tcp port 443' in ln, 'probe command', ln)
    times = [float(x.split()[0]) for x in n.log()[:6]]
    ok(times[5] - times[0] > 0.1, 'probes are spread out, not sent in a burst', times)


def test_input():
    ok(M.resolve('192.0.2.1') == ('192.0.2.1', 4), 'IPv4 literal')
    ok(M.resolve('2001:DB8:0::1') == ('2001:db8::1', 6), 'IPv6 literal, normalised')
    ok(raises(lambda: M.resolve('192.0.2.1', 6), 'not an IPv6'), 'wrong family')
    ok(raises(lambda: M.resolve('2001:db8::1', 4), 'not an IPv4'), 'wrong family v6')
    ok(raises(lambda: M.resolve('fe80::1'), 'link-local'), 'link-local target')
    ok(raises(lambda: M.resolve('224.0.0.1'), 'cannot be traced') and
       raises(lambda: M.resolve('ff02::1'), 'cannot be traced'), 'multicast target')
    ok(raises(lambda: M.resolve('no-such-host.invalid'), 'Cannot resolve'), 'unknown name')
    ok(raises(lambda: M.Trace('192.0.2.1', protocol='x y'), 'Protocol'), 'protocol is a fixed list')
    ok(raises(lambda: M.Trace('192.0.2.1', source='1.2.3.4\nx'), 'Invalid source'), 'source must be an address')
    ok(raises(lambda: M.Trace('192.0.2.1', source='2001:db8::1'), 'not an IPv6'), 'source family must match')
    ok(raises(lambda: M.Trace('192.0.2.1', helper='/nonexistent/x'), 'Cannot start'), 'helper missing')


def test_manager(n):
    n.set()
    m = M.Manager(limit=2)
    a, b = m.start(n.dst, helper=n.helper), m.start(n.dst, helper=n.helper)
    ok(raises(lambda: m.start(n.dst, helper=n.helper), 'already open'), 'trace limit')
    ok([x['id'] for x in m.list()] == [a.id, b.id], 'list')
    m.close(a.id)
    ok(raises(lambda: m.get(a.id), 'no longer open'), 'closed trace is gone')
    c = m.start(n.dst, helper=n.helper)
    ok(c.state == 'running', 'room again after a close')
    m.close(b.id)
    m.close(c.id)


def main():
    test_stats()
    test_input()
    with tempfile.TemporaryDirectory() as d:
        for fam in (4, 6):
            n = Net(d, fam)
            test_path(n)
            test_control(n, fam)
            test_inflight(n)
            test_faults(n)
            test_probe_command(n, fam)
            test_manager(n)
    print('mtr_live self-test: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
