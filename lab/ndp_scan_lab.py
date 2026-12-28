#!/usr/bin/env python3
"""Lab for ndp_scan: real kernel hosts on one bridge, all in network namespaces.

The truth is each host's own `ip addr`; `ndisc6` (a separate NDP program) then
confirms every MAC the scan reports. Needs root, IPv6 in the kernel, iproute2,
nft, radvd, ndppd, ndisc6 and tshark. Nothing leaves the machine."""
import ipaddress
import os
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
import ndp_scan as N  # noqa: E402

P, Q, SMALL = '2001:db8:78:', 'fd78:0:0:2:', '2001:db8:99::'
NODES = ['sw', 'S', 'R', 'plain', 'noping', 'quiet', 'low', 'v4', 'hidden', 'vlan', 'dupA', 'dupB', 'proxy']
PASS = FAIL = 0
TMP = tempfile.mkdtemp()


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError('%s: %s' % (cmd, (r.stderr or r.stdout).strip()))
    return r.stdout


def at(n, cmd, check=True):
    return sh('ip netns exec nd%s %s' % (n, cmd), check)


def ok(cond, name, got=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  %-5s %s%s' % ('ok' if cond else 'FAIL', name, '' if cond else '  ' + str(got)[:1500]), flush=True)


def destroy():
    sh('pkill -x radvd; pkill -x ndppd', check=False)
    for n in NODES:
        sh('ip netns del nd' + n, check=False)


def host(n, *addrs, lla=None):
    """A namespace with e0 on the switch. `lla` replaces the MAC-based link-local."""
    sh('ip netns add nd%s; ip -n nd%s link set lo up' % (n, n))
    sh('ip link add e0 netns nd%s type veth peer name %s netns ndsw' % (n, n))
    at(n, 'sysctl -qw net.ipv6.conf.e0.accept_ra=0 net.ipv6.conf.e0.accept_dad=0 net.ipv6.icmp.ratelimit=0')
    if lla:
        at(n, 'sysctl -qw net.ipv6.conf.e0.addr_gen_mode=1')
    sh('ip -n ndsw link set %s master br0 up; ip -n nd%s link set e0 up' % (n, n))
    for a in addrs + ((lla + '/64',) if lla else ()):
        sh('ip -n nd%s addr add %s dev e0%s' % (n, a, ' nodad' if ':' in a else ''))


def mute(n):
    """Answers nothing sent to ff02::1, only Neighbor Solicitations."""
    at(n, "nft 'add table ip6 t; add chain ip6 t i { type filter hook input priority 0; }; "
          "add rule ip6 t i ip6 daddr ff02::1 drop'")


def mac(n):
    return at(n, 'cat /sys/class/net/e0/address').strip()


def own(n, dev='e0'):
    return {(str(ipaddress.ip_address(a)), mac(n)) for a in
            re.findall(r'inet6 ([0-9a-f:]+)/', sh('ip -n nd%s -6 addr show dev %s' % (n, dev)))}


def scan(dev='e0', extra=''):
    import json
    out = at('S', '%s %s %s --json %s' % (sys.executable, N.__file__, dev, extra), check=False)
    return json.loads(out)


def pairs(r):
    return {(h['ip'], h['mac']) for h in r['hosts']}


def spoof(smac, dmac):
    """Send Neighbor Advertisements for the router's address into VLAN 20."""
    import socket
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(('e0.20', 0))
    na = b'\x88\0\0\0\x60\0\0\0' + ipaddress.IPv6Address(P + ':1').packed + b'\x02\x01' + N.mac_bytes(smac)
    f = N.frame(smac, 'fe80::bad', 'fe80::5', na, dmac=dmac)
    while True:
        s.send(f)
        time.sleep(0.05)


def main():
    if not os.path.exists('/proc/net/if_inet6'):
        print('SKIP: this kernel has no IPv6')
        return 77
    destroy()
    try:
        sh('ip netns add ndsw')
        at('sw', 'sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1')
        sh('ip -n ndsw link add br0 type bridge mcast_snooping 0; ip -n ndsw link set br0 up')
        host('S', P + ':5/64', '10.78.0.5/24', SMALL + '5/120')
        host('R', P + ':1/64', Q + ':1/64', lla='fe80::1')
        host('plain', P + ':10/64', '10.78.0.10/24')
        host('noping', P + '0:aaaa:bbbb:cccc:1/64', lla='fe80::1234:5678:9abc:def0')
        host('quiet', '10.78.0.30/24')
        host('low', P + ':42/64', SMALL + '77/120', lla='fe80::9876:1:2:3')
        host('v4', P + ':200/64', '10.78.0.200/24', lla='fe80::9876:1:2:4')
        host('hidden', P + '0:1111:2222:3333:4444/64', lla='fe80::5555:6666:7777:8888')
        host('vlan')
        sh('ip -n ndquiet addr add %s/64 dev e0 nodad'
           % N.eui64(ipaddress.IPv6Network(Q + ':/64'), mac('quiet')))
        at('noping', 'sysctl -qw net.ipv6.icmp.echo_ignore_multicast=1')
        for n in ('quiet', 'low', 'v4', 'hidden'):
            mute(n)
        sh('ip -n ndvlan link add link e0 name e0.20 type vlan id 20; ip -n ndvlan addr flush dev e0; '
           'ip -n ndvlan addr add 2001:db8:20::20/64 dev e0.20 nodad; ip -n ndvlan link set e0.20 up')
        at('R', 'sysctl -qw net.ipv6.conf.all.forwarding=1')
        with open(TMP + '/radvd.conf', 'w') as f:
            f.write('interface e0 { AdvSendAdvert on; MinRtrAdvInterval 100; MaxRtrAdvInterval 200;'
                    'prefix %s:/64 {}; prefix %s:/64 {}; prefix 2001:db8:bad::/64 { AdvOnLink off; }; };' % (P, Q))
        at('R', 'radvd -C %s/radvd.conf -p %s/radvd.pid -u root' % (TMP, TMP))
        time.sleep(3)
        for a in (30, 200):
            at('S', 'ping -c1 -W2 10.78.0.%d' % a)

        print('one segment, one scan')
        pcap = TMP + '/s.pcap'
        cap = subprocess.Popen('ip netns exec ndsw tcpdump -i S -U -w %s ip6 or vlan' % pcap, shell=True,
                               stderr=subprocess.DEVNULL)
        time.sleep(2)
        spoof = subprocess.Popen(['ip', 'netns', 'exec', 'ndvlan', sys.executable, __file__, 'spoof', mac('vlan'), mac('S')])
        r = scan()
        spoof.kill()
        spoof.wait()
        time.sleep(1)
        sh('pkill -x tcpdump', check=False)
        cap.wait()
        got = pairs(r)
        print('   ', r['count'], 'devices', r['addresses'], 'addresses', r['sent'], 'packets', r['seconds'], 's')
        for n, why in (('R', 'router'), ('plain', 'ordinary host'), ('noping', 'ignores multicast ping'),
                       ('quiet', 'silent, address from its MAC, prefix only in the RA'),
                       ('v4', 'silent, address follows its IPv4 (::200)')):
            want = own(n) if n != 'v4' else {(P + ':200', mac(n))}
            want = {(str(ipaddress.ip_address(i)), m) for i, m in want}
            ok(want and want <= got, '%s: %s' % (n, why), (want - got, got))
        ok({(P + ':42', mac('low')), (SMALL + '77', mac('low'))} <= got, 'low: silent, ::42 and a /120 address', got)
        ok(not any(m == mac('hidden') for _, m in got), 'hidden: silent with random addresses, not found (known limit)')
        truth = set().union(*(own(n) for n in NODES[2:9]))
        ok(got <= truth, 'nothing listed that no host has', got - truth)
        ok({h['mac'] for h in r['hosts'] if h['router']} == {mac('R')}, 'only the router is marked as one')
        ok(r['hosts'][0]['router'], 'router first')
        ok(all(h['confirmed'] for h in r['hosts']), 'every row confirmed by a Neighbor Advertisement', r['hosts'])
        ok(sorted(r['prefixes']) == sorted(str(ipaddress.ip_network(x)) for x in (P + ':/64', Q + ':/64', SMALL + '/120')),
           'prefixes: own and from the RA, not the off-link one', r['prefixes'])
        ok(not r['notes'] and r['count'] == 6, 'six devices, no notes', r)
        ok(r['seconds'] < 20, 'done in under 20 s', r['seconds'])

        print('against ndisc6')
        bad = [h for h in r['hosts'] if h['mac'] not in
               at('S', 'ndisc6 -q -r 3 %s e0' % h['ip'], check=False).lower()]
        ok(not bad, 'same MAC for all %d addresses' % len(r['hosts']), bad)

        print('on the wire (tshark)')
        src = 'eth.src==%s' % mac('S')

        def ts(f):
            return sh("tshark -r %s -Y '%s' 2>/dev/null" % (pcap, f)).splitlines()
        n = len(ts(src + ' && icmpv6'))
        ok(n >= r['sent'], 'capture holds the whole scan', n)
        ok(not ts(src + ' && _ws.malformed') and len(ts(src + ' && icmpv6.checksum.status==1')) == n,
           'no malformed packet, every checksum right')
        ok(not ts(src + ' && icmpv6.type==130'), 'no MLD query sent')
        ok(not ts(src + ' && icmpv6.type==134'), 'no Router Advertisement sent')
        ok(ts(src + ' && icmpv6.type==135 && icmpv6.opt.type==1'), 'solicitations carry our MAC')

        print('VLANs')
        ok(len(ts('vlan.id==20 && icmpv6.type==136')) > 50 and mac('vlan') not in {m for _, m in got},
           'a host on tagged VLAN 20 claiming the router address is not listed on the untagged port')
        sh('ip -n ndS link add link e0 name e0.20 type vlan id 20; ip -n ndS link set e0.20 up')
        time.sleep(3)
        v = pairs(scan('e0.20'))
        ok({m for _, m in v} == {mac('vlan')}, 'scanning e0.20 lists that host and only it', v)

        print('duplicate address')
        host('dupA', P + ':66/64')
        host('dupB', P + ':66/64')
        time.sleep(1)
        d = scan()
        two = {h['mac'] for h in d['hosts'] if h['ip'] == P + ':66' and h['duplicate']}
        ok(two == {mac('dupA'), mac('dupB')}, 'both MACs listed and flagged', d['hosts'])
        ok(sum(h['duplicate'] for h in d['hosts']) == 2 and len(d['notes']) == 1, 'no other row flagged', d)
        for n in ('dupA', 'dupB'):
            sh('ip netns del nd' + n)

        print('proxy ND (ndppd answering for the whole prefix)')
        host('proxy', P + ':99/64')
        at('proxy', 'sysctl -qw net.ipv6.conf.all.forwarding=1')
        with open(TMP + '/ndppd.conf', 'w') as f:
            f.write('proxy e0 {\n router yes\n rule %s:/64 {\n static\n }\n}\n' % P)
        at('proxy', 'ndppd -d -c %s/ndppd.conf -p %s/ndppd.pid' % (TMP, TMP))
        time.sleep(2)
        x = scan()
        ok(any('proxy ND' in n and mac('proxy') in n for n in x['notes']), 'reported', x['notes'])
        mine = {i for i, m in pairs(x) if m == mac('proxy')}
        ok(mine <= {i for i, _ in own('proxy')} and P + ':99' in mine, 'its own addresses kept, the rest left out', mine)
        ok(got <= pairs(x), 'real hosts still listed', got - pairs(x))
        ok(not any(h['duplicate'] for h in x['hosts']), 'not reported as duplicates')

        print('errors')
        at('S', 'sysctl -qw net.ipv6.conf.e0.disable_ipv6=1')
        ok('no IPv6 link-local' in scan().get('error', ''), 'IPv6 off')
        ok('No interface' in scan('nope').get('error', ''), 'unknown interface')
        ok('not an Ethernet' in scan('lo').get('error', ''), 'loopback')
    finally:
        destroy()
    print('%d passed, %d failed' % (PASS, FAIL))
    return bool(FAIL)


if __name__ == '__main__':
    sys.exit(spoof(*sys.argv[2:]) if sys.argv[1:2] == ['spoof'] else main())
