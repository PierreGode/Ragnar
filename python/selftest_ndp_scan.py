#!/usr/bin/env python3
"""Self-test for ndp_scan: no root, no network. Simulated hosts answer the real
packets the engine builds. lab/ndp_scan_lab.py runs it against kernel hosts."""
import contextlib
import errno
import io
import ipaddress
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ndp_scan as N  # noqa: E402

PASS = FAIL = 0
ME, P = '02:00:00:00:00:01', '2001:db8:1::'
IP = ipaddress.IPv6Address


def ok(cond, name, got=''):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print('FAIL  %s  %s' % (name, str(got)[:600]))


def na(mac, target, dst='fe80::1:1', flags=0x60, lla=True, src=None):
    body = bytes([N.NA, 0, 0, 0, flags, 0, 0, 0]) + IP(target).packed
    return N.frame(mac, src or target, dst, body + (b'\x02\x01' + N.mac_bytes(mac) if lla else b''), dmac=ME)


def ra(mac, src, prefixes, life=1800):
    body = struct.pack('!BBHBBHII', N.RA, 0, 0, 64, 0, life, 0, 0)
    for p, plen, flags in prefixes:
        body += struct.pack('!BBBBIII', 3, 4, plen, flags, 9, 9, 0) + IP(p).packed
    return N.frame(mac, src, 'ff02::1', body)


class Host:
    def __init__(self, mac, *ips, echo=True, option=True, every=None, flags=0x60, prefixes=None, virtual=None):
        self.mac, self.ips, self.echo, self.option = mac, [str(IP(i)) for i in ips], echo, option
        self.every, self.flags, self.prefixes, self.virtual = every, flags, prefixes, virtual

    def reply(self, f):
        """Decodes the engine's frame independently, by offsets."""
        src, dst, nh = IP(f[22:38]), IP(f[38:54]), f[20]
        body = f[62:] if nh == 60 else f[54:]
        same = [i for i in self.ips if IP(i).packed[:8] == src.packed[:8]]
        if body[0] == 128 and same and str(dst) == 'ff02::1':
            if nh == 60 and self.option:
                yield N.frame(self.mac, same[0], str(src), struct.pack('!BBHI', 4, 2, 0, 42) + f[14:], dmac=ME)
            elif nh == 58 and self.echo:
                yield N.frame(self.mac, same[0], str(src), b'\x81\0\0\0' + body[4:], dmac=ME)
        elif body[0] == N.RS and self.prefixes is not None:
            yield ra(self.mac, self.ips[0], self.prefixes)
        elif body[0] == N.NS:
            t = IP(body[8:24])
            if str(t) in self.ips:
                yield na(self.virtual or self.mac, str(t), str(src), self.flags)
            elif self.every and t in ipaddress.IPv6Network(self.every):
                yield na(self.mac, str(t), str(src), self.flags & ~0x20)


class Clock:
    now = 0.0

    def monotonic(self):
        return Clock.now


class Sim:
    iface, mac = 'sim0', ME

    def __init__(self, hosts, addresses=((P + '5', 64),), noise=()):
        self.hosts, self.addresses = hosts, [('fe80::1:1', 64)] + list(addresses)
        self.queue, self.sent = list(noise), []

    def send(self, f):
        self.sent.append(f)
        for h in self.hosts:
            self.queue += h.reply(f)

    def recv(self, wait):
        if self.queue:
            return self.queue.pop(0)
        Clock.now += max(wait, 1e-4)
        return None


def run(hosts, seeds=(), **kw):
    link = Sim(hosts, **kw)
    s = N.Scan(link, seeds)
    r = s.run()
    return r, {(h['ip'], h['mac']) for h in r['hosts']}, link


def test_packets():
    f = N.build_ns(ME, 'fe80::1:1', P + 'abcd:1234')
    ok(f[:6].hex() == '3333ffcd1234' and f[21] == 255, 'NS goes to the solicited-node group with hop limit 255')
    ok(f[38:54] == IP('ff02::1:ffcd:1234').packed and f[78:86].hex() == '0101020000000001', 'NS target and our MAC')
    e = N.build_echo(ME, 'fe80::1:1', b'T' * 12, True)
    ok(e[20] == 60 and e[54:62].hex() == '3a00800400000000' and e[62] == 128, 'unknown option before the echo')
    ok(struct.unpack('!H', e[18:20])[0] == len(e) - 54, 'payload length counts the option header')
    # RFC 1071 reference sum, written differently from the engine's
    for f in (f, e, N.build_rs(ME, 'fe80::1:1')):
        body = f[62:] if f[20] == 60 else f[54:]
        d = f[22:54] + len(body).to_bytes(4, 'big') + b'\0\0\0\x3a' + body
        ok(sum(d[i] << (8 if i % 2 == 0 else 0) for i in range(len(d))) % 65535 == 0, 'checksum')


def test_parse():
    tok, m = b'0123456789ab', '02:00:00:00:00:09'
    g = na(m, P + '9')
    ev = N.parse(g, tok)
    ok(ev and ev['target'] == P + '9' and ev['mac'] == m and ev['override'] and not ev['router'], 'NA', ev)
    ok(N.parse(g + b'\xff' * 20, tok) == ev, 'Ethernet padding ignored')
    ok(N.parse(na(m, P + '9', lla=False), tok)['mac'] == m, 'NA without a link-layer option: the frame has the MAC')
    ok(N.parse(na(m, P + '9', flags=0xc0), tok)['router'], 'router flag')
    for name, bad in (('hop limit 254', g[:21] + b'\xfe' + g[22:]), ('bad checksum', g[:-1] + b'\x77'),
                      ('truncated', g[:-3]), ('short', g[:50]), ('multicast target', na(m, 'ff02::9', src=P + '9')),
                      ('multicast MAC', na('33:33:00:00:00:01', P + '9')), ('IPv4 type', g[:12] + b'\x08\0' + g[14:]),
                      ('not version 6', g[:14] + b'\x40' + g[15:])):
        ok(N.parse(bad, tok) is None, 'rejected: ' + name)

    def body(b):
        return N.frame(m, P + '9', 'fe80::1:1', b, dmac=ME)
    head = bytes([N.NA, 0, 0, 0, 0x60, 0, 0, 0]) + IP(P + '9').packed
    ok(N.parse(body(head + b'\x02\0' + b'\0' * 6), tok) is None, 'rejected: zero-length option')
    ok(N.parse(body(head + b'\x02\x04' + b'\0' * 6), tok) is None, 'rejected: option past the end')
    ok(N.parse(body(head + b'\x02\x01' + b'\0' * 6), tok) is None, 'rejected: all-zero MAC')
    ok(N.parse(body(head[:1] + b'\x01' + head[2:]), tok) is None, 'rejected: NA with a code')
    ok(N.parse(body(head[:16]), tok) is None, 'rejected: NA without a target')
    ok(N.parse(body(b'\x81\0\0\0' + tok), tok)['kind'] == 'echo', 'echo reply with our token')
    ok(N.parse(body(b'\x81\0\0\0' + tok[::-1]), tok) is None, 'rejected: echo reply to someone else')
    ok(N.parse(body(b'\x04\x02\0\0\0\0\0\0' + tok), tok)['kind'] == 'option', 'parameter problem quoting us')
    ok(N.parse(body(b'\x04\x01\0\0\0\0\0\0' + tok), tok) is None, 'rejected: another parameter problem')
    r = N.parse(ra(m, 'fe80::9', [(P, 64, 0xc0), ('2001:db8:2::', 64, 0x40)]), tok)
    ok(r['prefixes'] == [(P, 64)] and r['lifetime'] == 1800, 'RA: on-link prefixes only', r)
    ok(N.parse(ra(m, P + '9', []), tok) is None, 'rejected: RA not from a link-local address')
    for n in range(len(g)):                    # never raises, whatever the length or byte
        N.parse(g[:n], tok)
        N.parse(g[:n] + b'\xff' + g[n + 1:], tok)
    ok(N.parse(N.frame('01:00:00:00:00:01', P + '9', 'fe80::1:1', b'\x81\0\0\0' + tok, dmac=ME), tok) is None,
       'rejected: multicast source MAC')
    ok(N.parse(N.frame(m, 'ff02::9', 'fe80::1:1', b'\x81\0\0\0' + tok, dmac=ME), tok) is None,
       'rejected: multicast source address')
    ok(N.parse(body(b'\x04\x02\0\0\0\0\0\0x' + tok), tok)['kind'] == 'option', 'odd length')
    ok(N.parse(body(head + b'\x0e\x01' + b'\x04' * 6 + b'\x02\x01' + N.mac_bytes(ME)), tok)['mac'] == ME,
       'the target link-layer option is picked, not the first one')
    rtr = b'\x86\0\0\0' + ra(m, 'fe80::9', [])[58:]
    ok(N.parse(N.frame(m, 'fe80::9', 'ff02::1', rtr), tok)['kind'] == 'ra', 'RA without options')
    ok(N.parse(N.frame(m, 'fe80::9', 'ff02::1', rtr + b'\x03\0' + b'\0' * 6), tok) is None, 'rejected: RA with a bad option')
    for h in (head, rtr, b'\x04\x02', b'\x81\0'):         # short and odd bodies, checksum right
        h = h.ljust(4, b'\0')
        for n in range(4, len(h) + 1):
            for tail in (b'', b'\x02', b'\x02\x01', b'\x02\x01abc', b'\x03\x01abcdef', b'\x03\x04' + b'\xff' * 30):
                N.parse(N.frame(m, 'fe80::9', 'fe80::1:1', h[:n] + tail, dmac=ME), tok)


def test_scan():
    ok(N.eui64(N.LINK_LOCAL, '00:11:22:33:44:55') == 'fe80::211:22ff:fe33:4455', 'address from a MAC')
    ok([N.scope(i) for i in ('fe80::1', 'fdff::1', 'fbff::1', P + '1')] ==
       ['link-local', 'unique-local', 'global', 'global'], 'scope')
    A, B, C, R = ('02:00:00:00:00:%02x' % i for i in (10, 11, 12, 13))
    r, got, link = run([
        Host(R, 'fe80::1', P + '1', prefixes=[('fd00:1::', 64, 0x80)], flags=0xe0),
        Host(A, 'fe80::a:a', P + 'a:b:c:d'),
        Host(B, 'fe80::b:b', echo=False),
        Host(C, N.eui64(ipaddress.IPv6Network('fd00:1::/64'), C), P + '200', echo=False, option=False),
    ], seeds=[('192.0.2.200', C.upper())])
    want = {(str(IP(i)), m) for i, m in (('fe80::1', R), (P + '1', R), ('fe80::a:a', A), (P + 'a:b:c:d', A),
                                         ('fe80::b:b', B), (P + '200', C),
                                         (N.eui64(ipaddress.IPv6Network('fd00:1::/64'), C), C))}
    ok(got == want, 'every host found, nothing else', got ^ want)
    ok(r['count'] == 4 and r['addresses'] == 7 and r['hosts'][0]['mac'] == R, 'counts; router first', r)
    ok([h['router'] for h in r['hosts']] == [True] * 2 + [False] * 5, 'router marked')
    ok(r['prefixes'] == ['2001:db8:1::/64', 'fd00:1::/64'] and not r['notes'], 'prefixes', r)
    ok({h['scope'] for h in r['hosts']} == {'link-local', 'global', 'unique-local'}, 'scopes')
    kinds = {f[62] if f[20] == 60 else f[54] for f in link.sent}
    ok(kinds == {128, N.RS, N.NS} and r['sent'] == len(link.sent), 'sends echo, RS and NS only', kinds)
    asked = [f[62:78] for f in link.sent if f[54] == N.NS and f[20] == 58]
    ok(max(asked.count(t) for t in set(asked)) == N.ROUNDS, 'nobody asked more than ROUNDS times')
    ok(IP(P + '5').packed not in asked, 'own address never solicited')
    ok(asked.count(IP(P + '1').packed) == 1, 'who answered is not asked again')
    ok(all(h['confirmed'] for h in r['hosts']), 'all confirmed')
    ok([h['scope'] for h in r['hosts'] if h['mac'] == A] == ['link-local', 'global'], 'link-local first')

    class Deaf(Host):                          # pings, but ignores solicitations
        def reply(self, f):
            return () if f[54] == N.NS and f[20] == 58 else super().reply(f)
    r, got, _ = run([Deaf(A, P + '900')])
    ok(got == {(P + '900', A)} and not r['hosts'][0]['confirmed'], 'heard but not confirmed', r)
    r, got, _ = run([Host(A, P + '9', flags=0xe0)])
    ok(r['hosts'][0]['router'], 'router known from its advertisement flag alone')
    r, got, _ = run([Host(A, P + '5'), Host(ME, P + '6')])
    ok(not got, 'our own address and MAC are not hosts', got)

    r, got, _ = run([Host(A, P + '9')], noise=[na(B, P + 'dead:beef'), na(ME, P + '7')])
    ok(got == {(P + '9', A)}, 'an advertisement nobody asked for is not a host', got)

    r, got, _ = run([Host(A, P + '9'), Host(B, P + '9')])
    ok(len(got) == 2 and all(h['duplicate'] for h in r['hosts']) and len(r['notes']) == 1, 'duplicate address', r)

    v = '00:00:5e:00:02:01'
    r, got, _ = run([Host(A, 'fe80::a', P + '1', virtual=v)])
    ok({m for _, m in got} == {v} and not r['notes'], 'gateway group: the solicited (virtual) MAC, no duplicate', r)

    r, got, _ = run([Host(A, 'fe80::a', P + '99', every=P + '/64', echo=False, option=False), Host(B, P + '20', echo=False)])
    ok(got == {(str(IP('fe80::a')), A), (P + '99', A), (P + '20', B)}, 'proxy ND: only its own addresses', got)
    ok(len(r['notes']) == 1 and 'proxy ND' in r['notes'][0] and A in r['notes'][0], 'proxy ND reported', r['notes'])

    r, got, _ = run([Host(A, 'fe80::a', P + '98', every=P + '/64', flags=0x40)])
    ok((P + '98', A) in got and len(got) == 2, 'proxy without the override flag: its pinged address stays', got)

    class One(Host):                           # takes one random address, not all
        def reply(self, f):
            if f[54] == N.NS and f[62:78] == IP(scan_obj.canaries[ipaddress.IPv6Network(P + '/64')][pick]).packed:
                yield na(self.mac, str(IP(f[62:78])))
            elif f[54] == N.NS and IP(f[62:78]) == IP(P + '30'):
                yield na(self.mac, P + '30')
    for pick in (0, 1):
        scan_obj = N.Scan(Sim([One(A)]))
        r = scan_obj.run()
        ok(P + '30' in {h['ip'] for h in r['hosts']} and not r['notes'], 'one random hit is not proxy ND', r)

    r, got, link = run([Host(A, '2001:db8:9::3ff', echo=False, option=False)], addresses=(('2001:db8:9::1', 118),))
    ok(got == {('2001:db8:9::3ff', A)}, 'a /118 is swept to its last address', got)
    ok(IP('2001:db8:9::').packed not in [f[62:78] for f in link.sent], 'not the routers\' anycast address')
    r, got, _ = run([Host(A, '2001:db8:9::', echo=False, option=False)], addresses=(('2001:db8:9::1', 127),))
    ok(got == {('2001:db8:9::', A)}, 'both ends of a /127', got)
    r, got, _ = run([Host(A, '2001:db8:9::ff', echo=False, option=False)], addresses=(('2001:db8:9::1', 112),))
    ok(got == {('2001:db8:9::ff', A)}, 'a /112: low addresses', got)

    r, got, _ = run([Host(A, N.eui64(ipaddress.IPv6Network('2001:db8:9::/64'), A), echo=False, option=False)],
                    addresses=(('2001:db8:9::1', 48),), seeds=[('192.0.2.7', A)])
    ok(len(got) == 1, 'a /48: address from a known MAC', got)

    flood = [('2001:db8:%x::' % i, 64, 0x80) for i in range(100, 140)]
    r, _, link = run([Host(R, 'fe80::1', prefixes=flood)])
    ok(len(r['prefixes']) == N.MAX_PREFIXES and any('prefixes' in n for n in r['notes']), 'prefix flood is capped', r)
    bad = [('fe80::', 64, 0x80), ('ff02::', 64, 0x80), ('::', 0, 0x80), (P + '1', 128, 0x80)]
    r, _, _ = run([Host(R, 'fe80::1', prefixes=bad)])
    ok(r['prefixes'] == ['2001:db8:1::/64'], 'useless prefixes ignored', r['prefixes'])

    seeds = [('10.0.%d.%d' % (i // 250, i % 250), '02:00:00:01:%02x:%02x' % (i >> 8, i & 255)) for i in range(3000)]
    r, _, link = run([], seeds=seeds)
    ok(any('limit' in n for n in r['notes']) and r['sent'] <= 2 * (N.MAX_TARGETS + 5), 'target limit', r['sent'])
    ok(r['seconds'] <= N.MAX_SECONDS + 3, 'time limit', r['seconds'])

    class Slow(Sim):
        def send(self, f):
            Clock.now += 0.05
            super().send(f)
    s = N.Scan(Slow([]))
    r = s.run()
    ok(N.MAX_SECONDS <= r['seconds'] <= N.MAX_SECONDS + 1 and any('limit' in n for n in r['notes']), 'slow link: stops on time', r)

    class Busy(Sim):                           # a frame is always waiting
        def recv(self, wait):
            Clock.now += 0.001
            return b'\0' * 80
    s = N.Scan(Busy([]))
    t = Clock.now
    s.listen(0.5)
    ok(0.49 < Clock.now - t < 0.51, 'a flood does not stretch the wait', Clock.now - t)

    try:
        s = Sim([])
        s.addresses = [(P + '5', 64)]
        N.Scan(s)
        ok(False, 'no link-local address')
    except N.ScanError as e:
        ok('link-local' in str(e), 'no link-local address', e)


def test_link_and_cli():
    r_fd, w_fd = os.pipe()

    class Sock:
        def __init__(self, e):
            self.e = e

        def fileno(self):
            return r_fd

        def recvfrom(self, _):
            return b'kind%d' % self.kinds[0], ('x', 0, self.kinds.pop(0), 1, b'')

        def send(self, _):
            raise OSError(self.e, os.strerror(self.e))
    link = N.Link.__new__(N.Link)
    link.iface = 'x'
    link.s = Sock(errno.ENOBUFS)
    link.send(b'')
    ok(True, 'a full queue does not stop the scan')
    link.s = Sock(errno.ENETDOWN)
    try:
        link.send(b'')
        ok(False, 'link down')
    except N.ScanError as e:
        ok('x:' in str(e), 'link down', e)
    os.write(w_fd, b'x')
    link.s.kinds = [4, 3, 0, 3, 2]             # ours going out, other VLAN, to us, other VLAN, multicast
    ok([link.recv(5), link.recv(5)] == [b'kind0', b'kind2'], 'only frames meant for this port are read')
    link.s.kinds = [3] * 9
    ok(link.recv(0) is None, 'and none of the rest')
    for bad, why in (('lo', 'not an Ethernet'), ('nope0', 'No interface'), ('../x', 'Invalid'), ('', 'Invalid'),
                     (None, 'Invalid'), ('..', 'Invalid'), ('.', 'Invalid'), ('a b', 'Invalid')):
        try:
            N.scan(bad)
            ok(False, 'refused: %r' % (bad,))
        except N.ScanError as e:
            ok(why in str(e), 'refused: %r' % (bad,), e)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = N.main(['nope0', '--json'])
    ok(rc == 2 and '"error"' in out.getvalue(), 'CLI error as JSON')
    r, _, _ = run([Host('02:00:00:00:00:0a', 'fe80::1', prefixes=[])])
    ok('1 host(s), 1 address(es)' in N.render_text(r) and 'router' in N.render_text(r), 'text output', N.render_text(r))


def main():
    real = N.time, N.ipv4_neighbours, N.ipv6_neighbours
    N.time, N.ipv4_neighbours, N.ipv6_neighbours = Clock(), lambda i: [], lambda i: []
    try:
        for t in (test_packets, test_parse, test_scan, test_link_and_cli):
            t()
    finally:
        N.time, N.ipv4_neighbours, N.ipv6_neighbours = real
    print('%d passed, %d failed' % (PASS, FAIL))
    return bool(FAIL)


if __name__ == '__main__':
    sys.exit(main())
