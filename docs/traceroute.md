# Traceroute — the path to a target, over IPv4 and IPv6

`trace_route` (`python/trace_route.py`) shows every router between this node and a
target, then stops. It runs behind the **Traceroute** card in Diagnostics and also
works on its own from a terminal.

- **Dual-stack:** every feature works the same over IPv4 and IPv6, and both can be
  traced in one run.
- **Active tool:** it sends probes when you run it. It raises no findings and is not
  part of Watchtower or the Network Integrity Monitor.
- **Deps:** Python 3 standard library only. Needs root or `CAP_NET_RAW`.

For loss and jitter over time, use [MTR](nettools.md#mtr) instead.

## Quick start

```
sudo python3 python/trace_route.py example.com             # whichever family this node would use
sudo python3 python/trace_route.py example.com --both      # IPv4 and IPv6
sudo python3 python/trace_route.py example.com -P tcp      # through firewalls; is port 443 open?
sudo python3 python/trace_route.py example.com --mtu       # where does the MTU drop?
sudo python3 python/trace_route.py example.com -P udp --paths   # parallel routers
```

A path with a 1400-byte link behind the first router (from the lab):

```
traceroute to fd78:6::2 (fd78:6::2) from fd78::1, IPv6, ICMP
 1  fd78::2  11.197 ms  0.524 ms  0.705 ms
 2  fd78:1::2  1.578 ms  0.600 ms  0.434 ms
 3  fd78:3::2  0.808 ms  0.741 ms  0.479 ms
 4  fd78:5::2  1.071 ms  0.753 ms  0.722 ms
 5  fd78:6::2  1.627 ms  0.380 ms  0.369 ms
Path MTU 1400: drops to 1400 after fd78::2 (hop 1).
```

The same path with `-P udp --paths`. Two routers share the load at hops 3 and 4:

```
traceroute to fd78:6::2 (fd78:6::2) from fd78::1, IPv6, UDP port 33434, 16 flows
 1  fd78::2  16 flows  0.532 ms
 2  fd78:1::2  16 flows  0.362 ms
 3  fd78:2::2  5 flows  0.369 ms
    fd78:3::2  11 flows  0.339 ms
 4  fd78:4::2  5 flows  0.331 ms
    fd78:5::2  11 flows  0.398 ms
 5  fd78:6::2  16 flows  0.354 ms
```

## Options

| Option | Default | What it does |
|---|---|---|
| `-4`, `-6`, `--both` | automatic | IP version |
| `-P`, `--protocol` | `icmp` | `icmp`, `udp` or `tcp` |
| `-p`, `--port` | UDP 33434, TCP 443 | Destination port |
| `-m`, `--max-hops` | 30 | How far to look (1–64) |
| `-q`, `--queries` | 3 | Probes per hop (1–10) |
| `-w`, `--timeout` | 2 | Longest wait for an answer, in seconds (0.1–10) |
| `--paths` | off | Traces 16 flows to find parallel routers; replaces `-q`. About 10 seconds |
| `--mtu` | off | Finds the path MTU and where it drops |
| `-n`, `--no-names` | off | Skips reverse DNS |
| `-s`, `--source` | automatic | Source address; also sets the IP version |
| `-i`, `--interface` | automatic | Sends through this interface, which needs a route to the target |
| `--json` | off | JSON instead of text |

`--version` and `-h`, `--help` do the usual.

**Exit codes:** 0 target reached (with `--both`, over both), 1 not reached, 2 the
trace could not run.

**Which protocol?** Start with ICMP; it reaches the most targets. If the last hops
stay silent, try TCP on a port the target serves. Use UDP or TCP with `--paths`,
because many routers do not balance ICMP.

## Reading the result

| You see | It means |
|---|---|
| `*` at a middle hop, answers after it | That router limits or hides its ICMP replies. Traffic passes. |
| `No answer past hop N` | Nothing further on answered. The path may be broken there, or the rest just ignores this protocol. |
| `Stopped at hop N: … reports host unreachable` | That router refused the traffic and said why. |
| `blocked by a filter` | A firewall or access list on that router refused it. |
| `Routing loop` | The same routers keep passing the probes around. |
| `[MPLS label …]` | The router reported the label stack the probe arrived with (RFC 4950). |
| `TCP port N is open` / `is closed` | The target itself answered the TCP probe. |
| `Path MTU N: drops to N after …` | That router said a bigger packet does not fit its next link. |
| `… is how an MTU black hole looks` | Small packets get through, full-size ones vanish, and no router says so. |

A slow middle hop with fast hops after it is a router answering slowly, not a slow
path. Only the forward path is shown; replies may come back another way.

## How it works

**One flow per trace.** Load-balancing routers choose a path from the addresses,
ports, ICMP checksum and IPv6 flow label. Classic traceroute changes the port on every
probe, so its hops can come from different paths. Here all of those stay fixed, and
each probe is recognised by a field routers do not hash:

| Protocol | Recognised by |
|---|---|
| ICMP | Echo sequence number; the payload cancels it out, so the checksum stays the same |
| UDP | Payload, or the IP ID (IPv4) or UDP checksum when a router quotes only 8 bytes |
| TCP | Sequence number |

`--paths` does the opposite on purpose: 16 flows, each with its own port and flow label.

**Path MTU.** Full-size packets that may not be fragmented go to every hop, starting at
the size of this node's own link. Each "too big" reply names the router and the size
that fits, and the test goes on with that size. The kernel's cached MTU is ignored, so
a second run gives the same answer. TCP traces use ICMP for this part.

**Light on the network.** At most 16 probes are in flight, probes to the same hop are
spaced out to suit ICMP rate limits, and nothing is sent far beyond the target.

## API

`POST /api/net/traceroute`

| Field | Values |
|---|---|
| `target` | Host name, IPv4 or IPv6 address (required) |
| `family` | `4`, `6`, `"both"`, or left out for automatic |
| `protocol`, `port` | As above |
| `interface` | Interface name |
| `paths`, `mtu` | `true` / `false` (default `false`) |
| `names` | `true` / `false` (default `true`) |
| `max_hops` | 1–64 (default 30) |

The answer has `success`, `error`, `output` (the plain text) and `traces`, one per IP
version. `--json` prints the same list. Each trace holds:

| Key | Content |
|---|---|
| `target`, `ip`, `source`, `family`, `protocol`, `port`, `paths` | What was traced |
| `hops` | `{hop, hosts, rtts}`; `rtts` has `null` for a probe without an answer |
| `hops[].hosts` | `{ip, name, rtts, labels, error}`, one per router seen at that hop |
| `reached`, `note` | Whether the target answered, and the explanation if not |
| `tcp_port` | `open`, `closed` or `null` |
| `mtu` | With `mtu` only: `{link, mtu, drops, lost_after, confirmed, note}` |
| `seconds` | How long it took |
| `error` | Why this trace could not run. Then only `target` and `family` come with it. |

Without raw sockets, for example in a container without `NET_RAW`, the API falls back
to the `traceroute` program. The answer then has `output` but no `traces`, and the
options other than IP version and `max_hops` do not apply.

## Limits

- `--paths` can miss a rarely used path: 16 flows make finding all of them likely, not
  certain.
- MPLS labels appear only when the router reports them. A tunnel that hides its hops
  stays hidden.
- With UDP, a target with a service listening on that port gives no answer.
- Tested on a Raspberry Pi 5: over IPv4 across the live internet, and over IPv6 across the
  lab routers.

## Tests

| Test | Run it with | Covers |
|---|---|---|
| Self-test | `python3 python/selftest_trace_route.py` | A simulated path for both IP versions, plus broken and foreign replies. No root or network. |
| Router lab | `sudo python3 lab/trace_route_lab.py` | Real kernel routers in network namespaces, compared with `traceroute`. Skips IPv6 if the kernel has none. |
| Project tests | `python3 -m pytest tests/test_trace_route.py` | The API, the self-test, and this page against the code. |

## Files

| File | What it is |
|---|---|
| `python/trace_route.py` | Engine and terminal command |
| `web/scripts/traceroute.js` | The Diagnostics card |
| `network_diagnostics.py` | `do_trace()` and the API route |
| `python/selftest_trace_route.py`, `lab/trace_route_lab.py`, `tests/test_trace_route.py` | Tests |
