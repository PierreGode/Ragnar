#!/usr/bin/env python3
"""Self-test for trace_route: no root, no network. A simulated path answers the
real packets the engine builds, for IPv4 and IPv6 alike. lab/trace_route_lab.py
runs the same engine across real kernel routers (needs root)."""
import json
import os
import random
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import trace_route as T  # noqa: E402

PASS = FAIL = 0


def ok(cond, name, got=''):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print('FAIL  %s  %s' % (name, str(got)[:600]))


def addr(fam, n):
    return '192.0.2.%d' % n if fam == 4 else '2001:db8::%x' % n


def raw(ip):
    return socket.inet_pton(socket.AF_INET6 if ':' in ip else socket.AF_INET, ip)


class Net:
    """The path. hops[i] is an address, a list (balanced on the flow) or None (quiet)."""

    def __init__(self, fam, hops=(1, 2, 3), dst=9):
        self.fam = fam
        self.hops = [[addr(fam, x) for x in h] if isinstance(h, (list, tuple)) else
                     h and addr(fam, h) for h in hops]
        self.dst = addr(fam, dst)
        self.dead = self.open = False
        self.refuse = None          # (hop index, icmp code)
        self.mtu = {}               # hop index -> (MTU beyond it, MTU it reports or None)
        self.drop = lambda ttl, nth: False
        self.quote = None           # bytes of L4 header routers quote
        self.nat = False            # quoted checksum and IP id come back altered
        self.labels = b''
        self.sent, self.queue, self.count = [], [], {}
        self.rtt = 0.002

    def error(self, src, kind4, code4, kind6, code6, pkt, word=0):
        hl = 20 if self.fam == 4 else 40
        q = bytearray(pkt if self.quote is None else pkt[:hl + self.quote])
        if self.nat:
            at = hl + {17: 6, 6: 16}.get(pkt[9 if self.fam == 4 else 6], 2)
            q[at:at + 2] = b'\x12\x34'
            if self.fam == 4 and self.nat != 'checksum':
                q[4:6] = b'\xff\xfe'
        k, c = (kind4, code4) if self.fam == 4 else (kind6, code6)
        body = bytes(q)
        if self.labels and not word:
            body = body[:128].ljust(128, b'\0')
            word = 32 << 16 if self.fam == 4 else 16 << 24
            body += self.labels
        self.reply(src, struct.pack('!BBHI', k, c, 0, word) + body)

    def reply(self, src, data, tcp=False, late=0):
        if self.fam == 4:
            data = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(data), 0, 0, 60, 1, 0) + raw(src) + raw(addr(4, 200)) + data
        self.queue.append((time.time() + self.rtt + late, tcp, data, src))

    def send(self, pkt):
        fam = self.fam
        ttl = pkt[8] if fam == 4 else pkt[7]
        l4 = pkt[20:] if fam == 4 else pkt[40:]
        self.sent.append((ttl, pkt))
        nth = self.count[ttl] = self.count.get(ttl, 0) + 1
        if self.drop(ttl, nth):
            return
        for i, h in enumerate(self.hops):
            one = h if not isinstance(h, list) else h[struct.unpack('!H', l4[4:6] if pkt[9 if fam == 4 else 6] in (1, 58) else l4[:2])[0] % len(h)]
            if i + 1 == ttl:
                return one and self.error(one, 11, 0, 3, 0, pkt)
            if self.refuse and self.refuse[0] == i:
                return self.error(one, 3, self.refuse[1], 1, self.refuse[1], pkt)
            if i in self.mtu and len(pkt) > self.mtu[i][0]:
                m = self.mtu[i][1]
                return m is not None and self.error(one, 3, 4, 2, 0, pkt, m)
        if self.dead:
            return
        proto = pkt[9 if fam == 4 else 6]
        if proto in (1, 58):
            self.reply(self.dst, bytes([0 if fam == 4 else 129]) + l4[1:])
        elif proto == 17:
            self.error(self.dst, 3, 3, 1, 4, pkt)
        else:
            sp, dp, seq = struct.unpack('!HHI', l4[:8])
            self.reply(self.dst, struct.pack('!HHIIBBHHH', dp, sp, 7, (seq + 1) & 0xFFFFFFFF, 5 << 4,
                                             0x12 if self.open else 0x14, 0, 0, 0), tcp=True)


class Sim(T.Tracer):
    net = None
    link = 1500

    def _open(self, source, interface):
        self.src = addr(self.fam, 200)
        self.tx = self
        self.rx = self.rx_tcp = None
        nonce = os.urandom(4)
        self.flows = [self._flow(self.protocol, None, None, nonce) for _ in
                      range(T.PATH_FLOWS if self.paths else 1)]

    def _flow(self, protocol, interface, name, nonce):
        sport = 40000 + len(self.by_port)
        f = self.by_port[sport] = T.Flow(self.fam, protocol, self.src, self.dst, sport, self.port or 0, nonce)
        self._flow_args = (None, None, nonce)
        return f

    def sendto(self, pkt, sa):
        self.net.send(pkt)

    def _link_mtu(self):
        return self.link

    def _receive(self, wait):
        end = time.time() + max(0, wait)
        while True:
            now = time.time()
            due = [x for x in self.net.queue if x[0] <= now]
            if due:
                self.net.queue = [x for x in self.net.queue if x[0] > now]
                for when, tcp, data, src in due:
                    self._handle(tcp, data, src, when)
                return
            if now >= end:
                return
            time.sleep(0.0005)

    def close(self):
        pass


def go(net, **kw):
    Sim.net = net
    real, T.Tracer = T.Tracer, Sim
    try:
        kw.setdefault('timeout', 0.3)
        kw.setdefault('names', False)
        return T.trace(net.dst, net.fam, **kw)[0]
    finally:
        T.Tracer = real


def path(t):
    return [[x['ip'] for x in h['hosts']] for h in t['hops']]


def flow_key(fam, pkt):
    """Everything a load balancer can hash on."""
    l4 = pkt[20:] if fam == 4 else pkt[40:]
    head = pkt[12:20] + pkt[9:10] + pkt[1:2] if fam == 4 else pkt[:4] + pkt[8:40] + pkt[6:7]
    proto = pkt[9 if fam == 4 else 6]
    return head + (l4[:6] if proto in (1, 58) else l4[:4])


def valid(fam, pkt):
    """Checksum and lengths right, checked without the engine's own code."""
    l4 = pkt[20:] if fam == 4 else pkt[40:]
    proto = pkt[9 if fam == 4 else 6]
    n = struct.unpack('!H', pkt[2:4] if fam == 4 else pkt[4:6])[0]
    if n != (len(pkt) if fam == 4 else len(l4)):
        return False
    ps = b'' if proto == 1 else (pkt[12:20] if fam == 4 else pkt[8:40]) + struct.pack('!HBBH', 0, 0, proto, len(l4))
    d = ps + l4 + b'\0' * (len(l4) % 2)
    s = sum(d[i] << 8 | d[i + 1] for i in range(0, len(d), 2))
    return s % 0xFFFF == 0 and (proto != 17 or struct.unpack('!H', l4[4:6])[0] == len(l4))


def family(fam):
    A = lambda n: addr(fam, n)  # noqa: E731
    v = 'v%d ' % fam
    full = [[A(1)], [A(2)], [A(3)], [A(9)]]
    for proto in T.PROTOCOLS:
        n = Net(fam)
        t = go(n, protocol=proto)
        ok(path(t) == full and t['reached'] and t['note'] is None, v + proto + ' path', t)
        ok(all(len(h['rtts']) == 3 and None not in h['rtts'] and 1 <= min(h['rtts']) < 60 for h in t['hops']), v + proto + ' times', t)
        ok(all(h['hosts'][0]['error'] is None for h in t['hops']), v + proto + ' ends normally', t)
        ok(len({flow_key(fam, p) for _, p in n.sent}) == 1, v + proto + ' one flow', len(n.sent))
        ok(all(valid(fam, p) for _, p in n.sent), v + proto + ' packets valid')
        ok(max(x for x, _ in n.sent) <= T.WINDOW and len(n.sent) <= T.WINDOW + 2 * 4, v + proto + ' few probes', len(n.sent))
        n = Net(fam)
        n.quote = 8
        ok(path(go(n, protocol=proto)) == full, v + proto + ' short quote')
        if not (fam == 6 and proto == 'udp'):
            n = Net(fam)
            n.nat = True
            ok(path(go(n, protocol=proto)) == full, v + proto + ' NAT leaves altered quote')
        n = Net(fam, hops=(1, (2, 3), (4, 5)))
        t = go(n, protocol=proto)
        ok([len(h) for h in path(t)] == [1, 1, 1, 1], v + proto + ' balanced path stays single', path(t))
        t = go(Net(fam, hops=(1, (2, 3), (4, 5))), protocol=proto, paths=True)
        ok(path(t)[0] == [A(1)] and set(path(t)[1]) == {A(2), A(3)} and set(path(t)[2]) == {A(4), A(5)} and
           len(t['hops'][1]['rtts']) == T.PATH_FLOWS, v + proto + ' --paths finds both', t)
    n = Net(fam)
    go(n, protocol='udp', paths=True)
    ok(len({flow_key(fam, p) for _, p in n.sent}) == T.PATH_FLOWS, v + 'paths uses 16 flows')
    if fam == 6:
        ok(len({p[:4] for _, p in n.sent}) == T.PATH_FLOWS, 'paths uses 16 flow labels')
    else:
        ok(all(p[6] & 0x40 for _, p in n.sent), 'v4 never fragmented')
        n = Net(4)
        n.quote, n.nat = 8, 'checksum'
        ok(path(go(n, protocol='udp')) == full, 'v4 udp short quote with altered checksum')
    n = Net(fam)
    n.rtt = 0.15
    go(n, timeout=1)
    ok(T.WINDOW <= max(x for x, _ in n.sent) <= T.WINDOW + 5, v + 'waits before looking further than the window')
    n = Net(fam)
    n.open = True
    t = go(n, protocol='tcp', port=8443)
    ok(t['tcp_port'] == 'open' and t['port'] == 8443 and 'TCP port 8443 is open.' in T.render_text(t), v + 'tcp open', t)
    ok(go(Net(fam), protocol='tcp')['tcp_port'] == 'closed', v + 'tcp closed')

    # Loss, silence, ends
    n = Net(fam, hops=(1, None, 3))
    t = go(n)
    ok(path(t) == [[A(1)], [], [A(3)], [A(9)]] and t['hops'][1]['rtts'] == [None] * 3, v + 'quiet hop', t)
    n = Net(fam)
    n.drop = lambda ttl, nth: ttl == 2 and nth == 2
    t = go(n)
    ok([r is None for r in t['hops'][1]['rtts']] == [False, True, False], v + 'one lost probe', t['hops'][1])
    n = Net(fam)
    n.drop = lambda ttl, nth: ttl >= 4 and nth == 1       # target silent in the first round
    t = go(n)
    ok(t['reached'] and len(t['hops']) == 4, v + 'target found in a later round', t)
    n = Net(fam)
    n.dead = True
    t = go(n, max_hops=20)
    ok(not t['reached'] and len(t['hops']) == 4 and 'No answer past hop 3 (tried up to 20)' in t['note'], v + 'dead target', t)
    ok(max(x for x, _ in n.sent) == 20 and len(n.sent) == 20 + 2 * (3 + T.TAIL), v + 'dead target: bounded', len(n.sent))
    n = Net(fam, hops=(None, None))
    n.dead = True
    t = go(n, max_hops=5)
    ok(t['note'].startswith('Nothing answered'), v + 'nothing at all', t)
    code = 1 if fam == 4 else 3
    n = Net(fam)
    n.refuse = (1, code)
    t = go(n)
    ok(path(t) == [[A(1)], [A(2)], [A(2)]] and not t['reached'] and T.UNREACH[fam][code] in t['note']
       and t['hops'][2]['hosts'][0]['error'], v + 'unreachable from a router', t)
    n = Net(fam)
    n.refuse = (1, T.PORT_UNREACH[fam])
    t = go(n, protocol='udp')
    ok(not t['reached'] and 'port unreachable' in t['note'], v + 'port unreachable from a firewall', t)
    n = Net(fam, hops=[1, 2] + [3, 2] * 20)
    t = go(n)
    ok('Routing loop' in t['note'] and A(2) in t['note'] and A(3) in t['note'], v + 'loop', t['note'])
    n = Net(fam, hops=range(1, 9))
    ok(len(go(n, max_hops=5)['hops']) == 6 - 1, v + 'max hops')

    # Path MTU
    lo = 1300
    for proto in T.PROTOCOLS:
        n = Net(fam)
        n.mtu = {0: (1400, 1400), 2: (lo, lo)}
        m = go(n, protocol=proto, mtu=True)['mtu']
        ok((m['mtu'], m['confirmed'], m['link']) == (lo, True, 1500), v + proto + ' path MTU', m)
        ok([(d['mtu'], d['reported_by'], d['after_hop']) for d in m['drops']] ==
           [(1400, A(1), 1), (lo, A(3), 3)], v + proto + ' MTU drops', m)
        ok('1400 after ' + A(1) in m['note'] and 'then to 1300' in m['note'], v + 'MTU note', m['note'])
        big = [len(p) for _, p in n.sent if len(p) > 200]
        ok(set(big) == {1500, 1400, lo}, v + proto + ' MTU probe sizes', set(big))
        ok(all(valid(fam, p) for _, p in n.sent), v + proto + ' MTU packets valid')
    n = Net(fam)
    m = go(n, mtu=True)['mtu']
    ok(m['mtu'] == 1500 and not m['drops'] and m['confirmed'] and m['note'] == 'Path MTU 1500.', v + 'clean 1500', m)
    n = Net(fam)
    n.mtu = {1: (1400, None)}
    m = go(n, mtu=True)['mtu']
    ok(m['lost_after'] == 2 and not m['confirmed'] and 'black hole' in m['note'], v + 'black hole', m)
    for bad in (0, 1500, 9000, 67 if fam == 4 else 1279):
        n = Net(fam)
        n.mtu = {1: (1400, bad)}
        m = go(n, mtu=True)['mtu']
        ok(m['drops'][-1]['mtu'] is None and 'not what would fit' in m['note'], v + 'useless MTU %d' % bad, m)
    n = Net(fam)
    n.dead = True
    m = go(n, mtu=True)['mtu']
    ok(not m['confirmed'] and m['lost_after'] is None and 'as far as the path answered' in m['note'], v + 'MTU, silent target', m)

    n = Net(fam)
    n.dead, n.mtu = True, {1: (1400, None)}
    m = go(n, mtu=True)['mtu']
    ok(m['lost_after'] == 2 and 'black hole' in m['note'], v + 'black hole before a silent target', m)

    # MPLS: label 24001 TC 5 bottom TTL 1 under label 16 TC 0 TTL 254
    stack = bytes.fromhex('000c0101' '000100fe' '05dc1b01')
    body = b'\x20\0\0\0' + stack
    good = b'\x20\0' + struct.pack('!H', T.csum(body)) + stack
    want = [{'label': 16, 'tc': 0, 'ttl': 254}, {'label': 24001, 'tc': 5, 'ttl': 1}]
    n = Net(fam)
    n.labels = good
    t = go(n)
    ok(t['hops'][1]['hosts'][0]['labels'] == want, v + 'MPLS labels', t['hops'][1])
    ok('label 24001 TC 5 TTL 1' in T.render_text(t), v + 'MPLS in text')
    head = bytes([11, 0, 0, 0, 0, 32, 0, 0]) if fam == 4 else bytes([3, 0, 0, 0, 16, 0, 0, 0])
    q = bytes(128)
    ok(T.mpls_labels(fam, head + q + body) == want, v + 'MPLS, checksum left out')
    ok(T.mpls_labels(fam, head + q + good[:2] + b'\1\1' + stack) == [], v + 'MPLS, bad checksum')
    ok(T.mpls_labels(fam, bytes(8) + q + good) == want, v + 'MPLS, old router without a length')
    ok(T.mpls_labels(fam, bytes(8) + q + body) == [], v + 'MPLS, neither length nor checksum')
    ok(T.mpls_labels(fam, head + q) == [], v + 'MPLS, nothing there')

    # Replies that are not ours
    n = Net(fam)
    Sim.net = n
    for proto in T.PROTOCOLS:
        s = Sim((n.dst, 0), fam, proto)
        s._send(s.flows[0], 1)
        seq = s.seq
        pkt = n.sent[-1][1]
        d, hl = raw(n.dst), 20 if fam == 4 else 40
        e = bytes([11 if fam == 4 else 3]) + bytes(7)
        P = lambda q, e=e: T.parse_icmp(fam, e + q, d, s.by_port, s.known)  # noqa: E731,B023
        ok(P(pkt) and P(pkt).seq == seq and P(pkt).kind == 'expired', v + proto + ' ours')
        ok(P(pkt, e[:1] + b'\1' + e[2:]) is None, v + proto + ' reassembly timeout is not a hop')

        def changed(i, k=1):
            b = bytearray(pkt)      # noqa: B023
            b[i] ^= k
            return bytes(b)
        ok(P(changed(hl - 1)) is None, v + proto + ' other target')
        ok(P(changed(hl + (5 if proto == 'icmp' else 1))) is None, v + proto + ' other flow')
        if proto != 'icmp':
            ok(P(changed(hl + 3)) is None, v + proto + ' other port')
        if proto == 'tcp':
            ok(P(changed(hl + 4)) is None, v + 'tcp other sequence')
            sg = struct.pack('!HHIIBBHHH', 443, s.flows[0].sport, 1, s.flows[0].tcp_seq(seq) + 1, 80, 0x12, 0, 0, 0)
            ok(T.parse_tcp(sg, s.by_port, s.known).tcp == 'open', 'syn-ack')
            for i in (1, 3, 8, 11):
                b = bytearray(sg)
                b[i] ^= 1
                ok(T.parse_tcp(bytes(b), s.by_port, s.known) is None, v + 'tcp foreign %d' % i)
        rnd = random.Random(fam)
        for _ in range(4000):
            b = bytearray(e + pkt + good)
            for _ in range(rnd.randint(1, 6)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            b = bytes(b[:rnd.randint(0, len(b))])
            try:
                T.parse_icmp(fam, b, d, s.by_port, s.known)
                T.mpls_labels(fam, b) if len(b) >= 8 else None
                T.parse_tcp(b, s.by_port, s.known)
            except Exception as x:
                ok(False, v + 'fuzz', (x, b.hex()))
                break
        else:
            ok(True, v + 'fuzz')
    s = Sim((n.dst, 0), fam, 'icmp')
    s._send(s.flows[0], 9)
    echo = bytes([0 if fam == 4 else 129]) + n.sent[-1][1][21 if fam == 4 else 41:]
    ok(T.parse_icmp(fam, echo, raw(n.dst), s.by_port, s.known).kind == 'reached', v + 'echo reply')
    ok(T.parse_icmp(fam, echo[:10] + bytes(4) + echo[14:], raw(n.dst), s.by_port, s.known) is None, v + "someone else's ping")


def general():
    n = Net(4)
    t = go(n)
    for h in t['hops']:
        h['rtts'] = h['hosts'][0]['rtts'] = [1.0, 2.5, 3.0]
    t['hops'][0]['hosts'][0]['name'] = 'gw.example'
    t['hops'][1].update(hosts=[], rtts=[None] * 3)
    ok(T.render_text(t).splitlines() == [
        'traceroute to 192.0.2.9 (192.0.2.9) from 192.0.2.200, IPv4, ICMP',
        ' 1  gw.example (192.0.2.1)  1.000 ms  2.500 ms  3.000 ms',
        ' 2  * * *',
        ' 3  192.0.2.3  1.000 ms  2.500 ms  3.000 ms',
        ' 4  192.0.2.9  1.000 ms  2.500 ms  3.000 ms'], 'text layout', T.render_text(t))
    json.dumps(t)
    ok(T.resolve('::ffff:192.0.2.1')[0] == (4, ('192.0.2.1', 0)), 'mapped address is IPv4')
    ok(T.resolve('[2001:db8::1]')[0][0] == 6, 'bracketed IPv6')

    def fails(fn, *want):
        try:
            got = fn()
        except T.TraceError as e:
            got = str(e)
        ok(all(w in str(got) for w in want), 'error says ' + want[0], got)
    real, real_tracer = socket.getaddrinfo, T.Tracer
    try:
        def gai(err):
            def f(*a, **k):
                raise socket.gaierror(err, 'x')
            return f
        socket.getaddrinfo = gai(socket.EAI_AGAIN)
        fails(lambda: T.resolve('h.example', 6), 'DNS lookup of h.example failed')
        socket.getaddrinfo = gai(socket.EAI_NONAME)
        fails(lambda: T.resolve('h.example', 6), 'No IPv6 address found for h.example')
        fails(lambda: T.resolve('h.example'), 'No address found')

        # One name, both families; then IPv4 only.
        nets = {4: Net(4), 6: Net(6)}

        class Two(Sim):
            net = property(lambda s: nets[s.fam])
        T.Tracer = Two
        have = {socket.AF_INET, socket.AF_INET6}

        def gai2(host, port, af=0, kind=0, *a):
            got = [(f, kind, 0, '', (nets[n].dst, 0)) for n, f in ((4, socket.AF_INET), (6, socket.AF_INET6))
                   if af in (0, f) and f in have]
            if not got:
                raise socket.gaierror(socket.EAI_NONAME, 'x')
            return got
        socket.getaddrinfo = gai2
        r = T.trace('h.example', 'both', timeout=0.3, names=False)
        ok([(x['family'], x['reached'], x['ip']) for x in r] == [(4, True, '192.0.2.9'), (6, True, '2001:db8::9')], 'both', r)
        have.discard(socket.AF_INET6)
        r = T.trace('h.example', 'both', timeout=0.3, names=False)
        ok(r[0]['reached'] and r[1]['error'] == 'No IPv6 address found for h.example.' and r[1]['family'] == 6, 'both, IPv4 only', r)
        ok('IPv6: No IPv6' in T.render_text(r[1]), 'error in text')
        have.clear()
        fails(lambda: T.trace('h.example', 'both', names=False), 'No IPv4 address', 'No IPv6 address')
    finally:
        socket.getaddrinfo, T.Tracer = real, real_tracer
    fails(lambda: T.trace('192.0.2.1', 6, source='192.0.2.2'), 'not an IPv6 address')
    fails(lambda: T.trace('192.0.2.1', source='bogus'), 'not an IP address')
    fails(lambda: T.trace('192.0.2.1', protocol='sctp'), 'Protocol must be')
    ph = socket.gethostbyaddr
    try:
        def slow(ip):
            if ip == 'b':
                time.sleep(9)
            return (ip + '.example', [], [])
        socket.gethostbyaddr = slow
        began, T.NAME_WAIT = time.time(), 0.3
        ok(T.lookup_names({'a', 'b'}) == {'a': 'a.example'} and time.time() - began < 2, 'slow DNS does not hold up the names')
    finally:
        socket.gethostbyaddr, T.NAME_WAIT = ph, 2.0


def main():
    T.ROUND_GAP = T.PATHS_GAP = 0.02
    family(4)
    family(6)
    general()
    print('trace_route self-test: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
