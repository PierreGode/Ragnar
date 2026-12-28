# ARP / NDP Scan

Lists the live hosts on the segment Ragnar is plugged into. One card, two buttons:
**ARP Scan** for IPv4, **NDP Scan** for IPv6. **Export CSV** saves both results in one file.

**Network → Diagnostics → L2**, under *Active tools*. Pick an interface, or leave it on Auto
(a wired port with link, otherwise the default route).

Both are inventory scans. For spoofing, use [ARP Poisoning](nettools.md#arp-poisoning) and
[NDP Watch](nettools.md#ndp-watch).

## Results

| Column | ARP | NDP |
|---|---|---|
| IP, MAC, Vendor | yes | yes, one row per address: an IPv6 host usually has several |
| Type | | link-local, unique-local or global; `router`; `duplicate` |

The NDP count is devices (MAC addresses) and addresses, routers first.

The CSV columns are `IP, MAC, Vendor, Protocol, Interface, Type`. The first three are the ones the
ARP export always had.

## How the NDP scan works

A /24 has 254 addresses to ask. An IPv6 /64 has 18 quintillion, so it cannot be swept.

1. **Ask everyone at once.** An echo request and a packet with an unknown option go to all nodes
   (`ff02::1`), a Router Solicitation to all routers. Hosts that ignore a multicast ping can still
   answer the unknown option. The router's reply also names the prefixes in use.
2. **Confirm.** One Neighbor Solicitation, the IPv6 form of an ARP request, goes to each likely
   address: those heard in step 1, the kernel's neighbours, addresses built from known MACs,
   addresses that follow a known IPv4 address (`::110` or `::192.0.2.110` for 192.0.2.110), and
   `::1` to `::ff` of every prefix. A prefix of /118 or longer is swept whole.
   New answers give new addresses to try, up to three passes.

**Run ARP Scan first.** The MACs it finds are used by an NDP scan of the same interface for 10
minutes, and reach hosts that ignore step 1.

A scan takes about 10 seconds and sends about 1,000 small packets per prefix, at most 500 a
second. It stops after 4,096 addresses or 35 seconds, and says so.

## What it cannot see

- **A host that ignores all multicast probes and has a random address** nobody can guess. It is
  not listed, so an empty result does not prove that no IPv6 host is there.
- **Other VLANs.** Scan the VLAN's own interface (`eth0.20`).
- **Wi-Fi clients behind client isolation**, as with ARP.
- An interface with no link-local address: IPv6 is off there, and the card says so.

## Notes under the table

- **Two devices answer for the same address:** a duplicate, a shared (anycast) address, or
  spoofing. An HSRP / VRRP gateway that pings from its real MAC and answers solicitations with the
  virtual one is not a duplicate; the virtual MAC is listed.
- **Proxy ND:** a device that answers for every address. It is found with two random addresses per
  prefix, and the addresses only it answered for are left out.

## On a monitored network

It is an active scan and looks like one. ndpwatch reports it as `NDP-013` (neighbour sweep,
medium), one alert per solicitation, so a scan adds about a thousand lines to its log. It never sends an MLD query, a method some scanners use: that
can take over the querier role on a live switch. It never sends a Router or Neighbor Advertisement.

## API and command line

- `GET /api/net/arp-scan[?interface=<iface>]`: binary `arp-scan`
- `GET /api/net/ndp-scan[?interface=<iface>]`: `python/ndp_scan.py`, Python standard library
  only, nothing to install. Needs root or `CAP_NET_RAW`.

Both return `{success, hosts: [{ip, mac, vendor}], count, interface}`. NDP adds `scope`, `router`,
`duplicate` and `confirmed` (a Neighbor Advertisement came back) per row, and `addresses`,
`prefixes`, `notes`, `sent` and `seconds`.

```bash
sudo python3 python/ndp_scan.py eth0 [--json]
```

## Tests

```bash
python3 python/selftest_ndp_scan.py        # no root, no network
python3 -m pytest tests/test_ndp_scan.py
sudo python3 lab/ndp_scan_lab.py           # kernel hosts in namespaces; needs IPv6 in the kernel
```
