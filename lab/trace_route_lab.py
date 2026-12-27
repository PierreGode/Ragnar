#!/usr/bin/env python3
"""Lab for trace_route: real probes across real kernel routers.

                 ,-- A --.
    S -- R1 -- R2         R3 -- D       (network namespaces, no way out)
                 `-- B --'

R2 balances over A and B. The reference is the `traceroute` program itself, run
on the same path. Runs for IPv4, and for IPv6 when the kernel has it.
Needs root, iproute2, traceroute and nft."""
import ipaddress
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
import trace_route as T  # noqa: E402

V6 = os.path.exists('/proc/net/if_inet6')
LINKS = [('S', 'R1'), ('R1', 'R2'), ('R2', 'A'), ('R2', 'B'), ('A', 'R3'), ('B', 'R3'), ('R3', 'D')]
NODES = ['S', 'R1', 'R2', 'A', 'B', 'R3', 'D']
PASS = FAIL = 0


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError('%s: %s' % (cmd, r.stderr.strip()))
    return r.stdout


def ok(cond, name, got=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  %-5s %s%s' % ('ok' if cond else 'FAIL', name, '' if cond else '  ' + str(got)[:1500]))


def ns(n):
    return 'tr' + n


def ip(fam, a, b):
    """Address of node a on its link to b."""
    i = next(i for i, l in enumerate(LINKS) if set(l) == {a, b})
    side = 1 if LINKS[i][0] == a else 2
    return '10.78.%d.%d' % (i, side) if fam == 4 else str(ipaddress.ip_address('fd78:%d::%d' % (i, side)))


def destroy():
    for n in NODES:
        sh('ip netns del ' + ns(n), check=False)


def build(fam):
    destroy()
    for n in NODES:
        sh('ip netns add %s; ip -n %s link set lo up' % (ns(n), ns(n)))
        sh('ip netns exec %s sysctl -qw net.ipv4.ip_forward=1 net.ipv4.fib_multipath_hash_policy=1 '
           'net.ipv4.icmp_ratelimit=0 net.ipv4.icmp_errors_use_inbound_ifaddr=1' % ns(n))
        if V6:
            sh('ip netns exec %s sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.icmp.ratelimit=0 '
               'net.ipv6.fib_multipath_hash_policy=1' % ns(n))
    for a, b in LINKS:
        sh('ip link add to%s netns %s type veth peer name to%s netns %s' % (b, ns(a), a, ns(b)))
        for n, o in ((a, b), (b, a)):
            sh('ip -n %s addr add %s/%s dev to%s' % (ns(n), ip(fam, n, o), '24' if fam == 4 else '64 nodad', o))
        sh('ip -n %s link set to%s up; ip -n %s link set to%s up' % (ns(a), b, ns(b), a))
    d = '0.0.0.0/0' if fam == 4 else '::/0'
    back = '10.78.0.0/24' if fam == 4 else 'fd78:0::/64'
    up = '10.78.0.0/16' if fam == 4 else 'fd78::/16'

    def route(n, dst, *via):
        hops = ' '.join('nexthop via ' + v for v in via) if len(via) > 1 else 'via ' + via[0]
        sh('ip -n %s -%d route add %s %s' % (ns(n), fam, dst, hops))
    route('S', d, ip(fam, 'R1', 'S'))
    route('R1', up, ip(fam, 'R2', 'R1'))
    route('R2', up, ip(fam, 'A', 'R2'), ip(fam, 'B', 'R2'))
    route('R2', back, ip(fam, 'R1', 'R2'))
    for m in 'AB':
        route(m, up, ip(fam, 'R3', m))
        route(m, back, ip(fam, 'R2', m))
    route('R3', back, ip(fam, 'A', 'R3'))
    route('R3', '10.78.1.0/24' if fam == 4 else 'fd78:1::/64', ip(fam, 'A', 'R3'))
    route('D', d, ip(fam, 'R3', 'D'))


def path(t):
    return [[x['ip'] for x in h['hosts']] for h in t['hops']]


def run(fam):
    dst = ip(fam, 'D', 'R3')
    r1, r2 = ip(fam, "R1", "S"), ip(fam, "R2", "R1")
    mids = {ip(fam, 'A', 'R2'), ip(fam, 'B', 'R2')}
    thirds = {ip(fam, 'R3', 'A'), ip(fam, 'R3', 'B')}
    print('IPv%d' % fam)

    def tr(**kw):
        t = T.trace(kw.pop('target', dst), kw.pop('family', fam), names=False, **kw)[0]
        time.sleep(0.4)
        return t
    ref = {}
    for proto, flag in (('icmp', '-I'), ('udp', ''), ('tcp', '-T -p 443')):
        out = sh('traceroute -%d -n -q 1 %s %s' % (fam, flag, dst))
        ref[proto] = re.findall(r'^ *\d+ +(\S+)', out, re.M)
    time.sleep(1)
    for proto in T.PROTOCOLS:
        t = tr(protocol=proto)
        p = path(t)
        good = (t['reached'] and len(p) == 5 and all(len(h) == 1 for h in p) and p[0] == [r1]
                and p[1] == [r2] and p[2][0] in mids and p[3][0] in thirds and p[4] == [dst])
        ok(good, proto + ': whole path, one router per hop', t)
        ok([r1, r2, dst] == [ref[proto][i] for i in (0, 1, -1)] and len(ref[proto]) == len(p),
           proto + ': agrees with traceroute', (ref[proto], p))
        ok(all(x is not None and 0 <= x < 500 for h in t['hops'] for x in h['rtts']), proto + ': all answered', t)
        ok(not t['note'] and not any(x['error'] for h in t['hops'] for x in h['hosts']), proto + ': no complaints', t)
    ok(tr(protocol='tcp')['tcp_port'] == 'closed', 'tcp: closed port')
    srv = subprocess.Popen(['ip', 'netns', 'exec', ns('D'), sys.executable, '-c',
                            'import socket,time;s=socket.create_server(("%s",443),family=socket.%s);time.sleep(60)'
                            % (dst, 'AF_INET' if fam == 4 else 'AF_INET6')])
    time.sleep(4 if fam == 6 else 1)
    t = tr(protocol='tcp')
    ok(t['tcp_port'] == 'open' and t['reached'] and len(t['hops']) == 5 and None not in t['hops'][4]['rtts'], 'tcp: open port', t)
    srv.kill()

    # Balancing: a trace never mixes the two branches; --paths finds both.
    firsts = set()
    for _ in range(8):
        p = path(T.trace(dst, fam, 'udp', names=False)[0])
        ok(len(p) == 5 and len(p[2]) == len(p[3]) == 1 and
           (p[2][0] == ip(fam, 'A', 'R2')) == (p[3][0] == ip(fam, 'R3', 'A')), 'udp: branch not mixed', p)
        firsts.add(p[2][0])
        time.sleep(0.4)
    ok(firsts == mids, 'the lab really balances', firsts)
    time.sleep(3)
    t = tr(protocol='udp', paths=True)
    ok({x['ip'] for x in t['hops'][2]['hosts']} == mids and len(t['hops']) == 5 and t['reached'],
       'paths: both routers found', t)
    ok([len(h['hosts']) for h in t['hops']] == [1, 1, 2, 2, 1], 'paths: only where they are', t)
    ok(all(None not in h['rtts'] and len(h['rtts']) == T.PATH_FLOWS for h in t['hops']), 'paths: all answered', t)
    if fam == 6:
        # Balancing on the IPv6 flow label (hash policy 0).
        sh('ip netns exec %s sysctl -qw net.ipv6.fib_multipath_hash_policy=0' % ns('R2'))
        time.sleep(3)
        ps = [path(T.trace(dst, 6, 'icmp', names=False)[0]) for _ in range(4)]
        ok(all(len(p) == 5 and all(len(h) == 1 for h in p) for p in ps), 'flow label steady within a trace', ps)
        time.sleep(3)
        t = tr(protocol='icmp', paths=True)
        ok({x['ip'] for x in t['hops'][2]['hosts']} == mids, 'flow label varies with --paths', t)
        sh('ip netns exec %s sysctl -qw net.ipv6.fib_multipath_hash_policy=1' % ns('R2'))
    time.sleep(3)

    # Path MTU: 1500 -> 1400 behind R1 -> 1300 behind R3.
    small = {'R1': ('toR2', 'R2', 'toR1', 1400), 'R3': ('toD', 'D', 'toR3', 1300)}
    for n, (dev, o, odev, mtu) in small.items():
        sh('ip -n %s link set %s mtu %d; ip -n %s link set %s mtu %d' % (ns(n), dev, mtu, ns(o), odev, mtu))
    for again in ('', ' (second run, kernel has the MTU cached)'):
        for proto in T.PROTOCOLS:
            t = tr(protocol=proto, mtu=True)
            m = t['mtu']
            ok((m['link'], m['mtu'], m['confirmed']) == (1500, 1300, True), proto + ': path MTU' + again, m)
            ok([(d['mtu'], d['after_hop']) for d in m['drops']] == [(1400, 1), (1300, 4)] and
               m['drops'][0]['reported_by'] == r1 and m['drops'][1]['reported_by'] in thirds,
               proto + ': where it drops' + again, m)
            time.sleep(2)
    theirs = sh('traceroute -%d -n --mtu %s' % (fam, dst))
    ok(re.findall(r'F=(\d+)', theirs)[-2:] == ['1400', '1300'], 'traceroute --mtu agrees', theirs)
    tab, too_big = ('ip', 'icmp type destination-unreachable icmp code frag-needed') if fam == 4 else \
        ('ip6', 'icmpv6 type packet-too-big')
    sh("ip netns exec %s nft 'add table %s t; add chain %s t o { type filter hook output priority 0; }; "
       "add rule %s t o %s drop'" % (ns('R3'), tab, tab, tab, too_big))
    time.sleep(2)
    t = tr(mtu=True)
    ok(t['reached'] and t['mtu']['lost_after'] == 4 and 'black hole' in t['mtu']['note'], 'MTU black hole', t['mtu'])
    sh("ip netns exec %s nft delete table %s t" % (ns('R3'), tab))
    for n, (dev, o, odev, _) in small.items():
        sh('ip -n %s link set %s mtu 1500; ip -n %s link set %s mtu 1500' % (ns(n), dev, ns(o), odev))

    # A router that forwards but never answers.
    te = 'icmp type time-exceeded' if fam == 4 else 'icmpv6 type time-exceeded'
    sh("ip netns exec %s nft 'add table %s t; add chain %s t o { type filter hook output priority 0; }; "
       "add rule %s t o %s drop'" % (ns('R2'), tab, tab, tab, te))
    t = tr()
    ok(path(t)[1] == [] and path(t)[-1] == [dst] and len(t['hops']) == 5, 'quiet router shows as *', t)
    ok(t['seconds'] < 4, 'and does not hold up the trace', t['seconds'])
    sh("ip netns exec %s nft delete table %s t" % (ns('R2'), tab))

    # Refusals
    verb = 'reject with %s type admin-prohibited' % ('icmp' if fam == 4 else 'icmpv6')
    sh("ip netns exec %s nft 'add table %s t; add chain %s t f { type filter hook forward priority 0; }; "
       "add rule %s t f oifname toD %s'" % (ns('R3'), tab, tab, tab, verb))
    time.sleep(2)
    t = tr()
    last = t['hops'][-1]['hosts'][0]
    ok(not t['reached'] and last['error'] == 'blocked by a filter' and last['ip'] in thirds and len(t['hops']) <= 5,
       'filter on the way is named', t)
    sh("ip netns exec %s nft flush chain %s t f" % (ns('R3'), tab))
    sh("ip netns exec %s nft add rule %s t f oifname toD reject" % (ns('R3'), tab))
    time.sleep(2)
    t = tr(protocol='udp')
    ok(not t['reached'] and 'port unreachable' in (t['note'] or ''), "a firewall's port-unreachable is not the target", t)
    sh("ip netns exec %s nft delete table %s t" % (ns('R3'), tab))
    time.sleep(2)
    t = tr(target='198.51.100.9' if fam == 4 else '2001:db8::9')
    ok(not t['reached'] and len(t['hops']) == 1 and 'reports ' + ('network unreachable' if fam == 4 else 'no route') in t['note'],
       'no route further on', t)

    # Loop between R1 and R2
    far, pre = ('203.0.113.1', '203.0.113.0/24') if fam == 4 else ('2001:db8:7::1', '2001:db8:7::/48')
    sh('ip -n %s -%d route add %s via %s; ip -n %s -%d route add %s via %s' % (
        ns('R1'), fam, pre, ip(fam, 'R2', 'R1'), ns('R2'), fam, pre, ip(fam, 'R1', 'R2')))
    time.sleep(3)
    t = tr(target=far)
    ok(not t['reached'] and 'Routing loop' in (t['note'] or ''), 'loop recognised', t)

    # Routers with their usual ICMP rate limit: three probes per hop still get through.
    key = 'net.ipv4.icmp_ratelimit' if fam == 4 else 'net.ipv6.icmp.ratelimit'
    for n in NODES:
        sh('ip netns exec %s sysctl -qw %s=1000' % (ns(n), key))
    time.sleep(7)
    t = tr()
    ok(all(None not in h['rtts'] for h in t['hops']), 'pace suits rate-limited routers', t)

    # Our side
    t = tr(source=ip(fam, 'S', 'R1'), interface='toR1')
    ok(t['reached'], 'fixed source and interface', t)
    for kw, want in (({'source': '192.0.2.1' if fam == 4 else '2001:db8::1'}, 'not an address of this node'),
                     ({'interface': 'nope0'}, 'No interface nope0')):
        try:
            got = tr(**kw)
        except T.TraceError as e:
            got = str(e)
        ok(want in got, 'refused: ' + want, got)
    sh('ip -n %s -%d route del default' % (ns('S'), fam))
    try:
        got = tr()
    except T.TraceError as e:
        got = str(e)
    ok('no IPv%d route' % fam in got, 'no route from here', got)
    sh('ip -n %s -%d route add default via %s' % (ns('S'), fam, r1))
    if V6:
        both = T.trace('127.0.0.1' if fam == 4 else '::1', 'both', names=False)
        ok([bool(t['error']) for t in both] == [fam == 6, fam == 4], 'both: the other family says why', both)


def main():
    try:
        for fam in (4, 6):
            if fam == 6 and not V6:
                print('IPv6: SKIPPED, this kernel has none')
                continue
            build(fam)
            fd = os.open('/run/netns/' + ns('S'), os.O_RDONLY)
            os.setns(fd, os.CLONE_NEWNET)
            os.close(fd)
            run(fam)
    finally:
        destroy()
    print('trace_route lab: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
