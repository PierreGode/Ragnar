#!/usr/bin/env python3
"""Lab for mtr_live: the real mtr-packet across real kernel routers.

    S -- R1 -- R2 -- R3 -- D        (network namespaces, no way out)

Runs for IPv4, and for IPv6 when the kernel has it. The reference for the path
is `mtr` itself. Needs root, iproute2, mtr and nft."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
import mtr_live as M  # noqa: E402

NS = ['mtrS', 'mtrR1', 'mtrR2', 'mtrR3', 'mtrD']
V6 = os.path.exists('/proc/net/if_inet6')
PASS = FAIL = 0


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError('%s: %s' % (cmd, r.stderr.strip()))
    return r.stdout


def ok(cond, name, got=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok    ' + name)
    else:
        FAIL += 1
        print('  FAIL  %s  %s' % (name, got))


def addr(fam, link, side):
    return '10.77.%d.%d' % (link, side) if fam == 4 else 'fd77:%d::%d' % (link, side)


def build():
    destroy()
    fams = [4, 6] if V6 else [4]
    for n in NS:
        sh('ip netns add %s; ip -n %s link set lo up' % (n, n))
        sh('ip netns exec %s sysctl -qw net.ipv4.ip_forward=1 net.ipv4.icmp_ratelimit=0' % n)
        if V6:
            sh('ip netns exec %s sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.icmp.ratelimit=0' % n)
    for i in range(4):
        a, b = NS[i], NS[i + 1]
        sh('ip link add right netns %s type veth peer name left netns %s' % (a, b))
        for f in fams:
            bits = '24' if f == 4 else '64 nodad'
            for n, dev, side in ((a, 'right', 1), (b, 'left', 2)):
                sh('ip -n %s addr add %s/%s dev %s' % (n, addr(f, i + 1, side), bits, dev))
        sh('ip -n %s link set right up; ip -n %s link set left up' % (a, b))
    for f in fams:
        for i, n in enumerate(NS):
            for link in range(1, 5):
                via = None
                if link > i + 1:
                    via = addr(f, i + 1, 2)
                elif link < i:
                    via = addr(f, i, 1)
                if via:
                    sh('ip -n %s -%d route add %s via %s' % (
                        n, f, '10.77.%d.0/24' % link if f == 4 else 'fd77:%d::/64' % link, via))


def destroy():
    for n in NS:
        sh('ip netns del %s' % n, check=False)


def until(fn, secs=15):
    end = time.time() + secs
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False


def run(fam):
    dst = addr(fam, 4, 2)
    want = [addr(fam, i, 2) for i in range(1, 5)]
    print('IPv%d' % fam)
    rep = json.loads(sh('mtr -%d -n -r -c 2 -j %s' % (fam, dst)))
    ref = [h['host'] for h in rep['report']['hubs']]
    ok(ref == want, 'mtr sees the lab path', ref)
    for proto in M.PROTOCOLS:
        t = M.Trace(dst, protocol=proto, timeout=2)
        until(lambda: t.path.cycle >= 2)
        s = t.freeze()
        t.stop()
        ok([h['host'] for h in s['hops']] == ref and s['reached'] and
           all(h['loss_pct'] == 0 for h in s['hops']), '%s: same path as mtr, no loss' % proto, s)
        ok(all(0 < h['best'] <= h['avg'] <= h['worst'] < 1000 for h in s['hops']), '%s: sane times' % proto, s['hops'])

    t = M.Trace(dst, source=addr(fam, 1, 1), timeout=1)
    ok(until(lambda: t.path.cycle >= 2 and t.path.end == 4), 'fixed source address')
    # R2 stops sending its own ICMP, but still forwards.
    fam_nft = 'ip' if fam == 4 else 'ip6'
    te = 'icmp type time-exceeded' if fam == 4 else 'icmpv6 type time-exceeded'
    sh("ip netns exec mtrR2 nft 'add table %s t; add chain %s t o { type filter hook output priority 0; }; "
       "add rule %s t o %s drop'" % (fam_nft, fam_nft, fam_nft, te))
    until(lambda: t.path.cycle >= 6)
    h = t.freeze()['hops']
    ok(h[1]['loss_pct'] > 0 and h[2]['loss_pct'] == h[3]['loss_pct'] == 0,
       'quiet middle router: loss there only', h)
    sh("ip netns exec mtrR2 nft 'delete table %s t'" % fam_nft)

    ok(t.resume() and until(lambda: t.status()['data']['hops'][3]['sent'] > h[3]['sent']), 'resume')
    t.restart()
    ok(until(lambda: t.path.cycle >= 3) and t.status()['data']['hops'][1]['loss_pct'] == 0,
       'restart starts from zero', t.status()['data']['hops'])

    # The target disappears; R3 starts answering "unreachable" for it.
    sh('ip -n mtrD link set left down')
    ok(until(lambda: (t.status()['data']['hops'][3]['loss_pct'] or 0) > 40), 'dead target shows as loss')
    r = t.status()['data']['hops']
    ok(len(r) == 4 and r[3]['host'] == dst and r[2]['loss_pct'] == 0, 'path up to it stays clean', r)
    ok(until(lambda: t.status()['data']['hops'][3]['unreachable_from']), 'the router reporting it is named',
       t.status()['data']['hops'][3])
    sh('ip -n mtrD link set left up')
    if fam == 6:        # link down drops IPv6 addresses and routes
        sh('ip -n mtrD addr replace %s/64 dev left nodad' % dst)
        for link in (1, 2, 3):
            sh('ip -n mtrD -6 route replace fd77:%d::/64 via %s' % (link, addr(6, 4, 1)))
    else:
        for link in (1, 2, 3):
            sh('ip -n mtrD route replace 10.77.%d.0/24 via %s' % (link, addr(4, 4, 1)))
    got = t.status()['data']['hops'][3]['received']
    ok(until(lambda: t.status()['data']['hops'][3]['received'] > got + 1), 'target back')

    # Our own uplink goes.
    net4 = '10.77.4.0/24' if fam == 4 else 'fd77:4::/64'
    sh('ip -n mtrS -%d route del %s' % (fam, net4))
    ok(until(lambda: t.local_error) and t.state == 'running', 'no route: reported, still running', t.status())
    sh('ip -n mtrS -%d route add %s via %s' % (fam, net4, addr(fam, 1, 2)))
    ok(until(lambda: t.local_error is None), 'route back')

    # The path gets shorter: the target's address moves to R3.
    sh('ip -n mtrR3 addr add %s/%d dev lo' % (dst, 32 if fam == 4 else 128))
    ok(until(lambda: len(t.status()['data']['hops']) == 3, 25), 'shorter path', t.status()['data']['hops'])
    sh('ip -n mtrR3 addr del %s/%d dev lo' % (dst, 32 if fam == 4 else 128))
    ok(until(lambda: len(t.status()['data']['hops']) == 4 and t.path.end == 4), 'longer path again')
    pid = t.proc.pid
    t.stop()
    ok(not os.path.exists('/proc/%d' % pid), 'no helper left behind')


def main():
    try:
        for fam in (4, 6):
            if fam == 6 and not V6:
                print('IPv6: SKIPPED, this kernel has none')
                continue
            build()
            fd = os.open('/run/netns/mtrS', os.O_RDONLY)
            os.setns(fd, os.CLONE_NEWNET)
            os.close(fd)
            run(fam)
    finally:
        destroy()
    print('mtr_live lab: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
