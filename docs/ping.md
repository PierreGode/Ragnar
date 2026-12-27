# Ping

Is it up? Sends 4 ICMP echo requests over IPv4 or IPv6 and shows the replies, loss
and round-trip time. Takes about 3 seconds, or 6 if nothing answers.

Ping is an **active** tool: it sends probes only when you press the button, and raises
no findings. It needs the `ping` binary (`iputils-ping`); if it is missing, the card
offers to install it.

## In the web UI

Open **Network > Diagnostics**, go to the **Ping** card, enter an IP or hostname, choose
the IP version and press **Ping**.

| IP version | What it does |
|---|---|
| **Auto** | Uses whichever version this Ragnar prefers for the target |
| **IPv4** | IPv4 only |
| **IPv6** | IPv6 only |

**Dual-stack names:** Auto tests only one side, so a host with broken IPv6 can still look
healthy. Run it once on IPv4 and once on IPv6 to check both.

**IPv6 link-local addresses** need the interface they are on: `fe80::1%eth0`.

## Reading the result

A host that does not answer:

```
PING 2001:db8::3 (2001:db8::3) 56 data bytes
no answer yet for icmp_seq=1
no answer yet for icmp_seq=2
no answer yet for icmp_seq=3

--- 2001:db8::3 ping statistics ---
4 packets transmitted, 0 received, 100% packet loss, time 3075ms
```

- The address in brackets on the first line is the one that was pinged.
- `no answer yet` marks a missed reply. A miss on the last probe shows only in the
  loss figure.
- 100% loss does not prove the host is down. It may be up and filtering ICMP.

If nothing could be sent, the first line says why:

| Message | Meaning |
|---|---|
| `has no IPv6 address (AAAA record)` | The name exists, but not for the version you chose |
| `is not an IPv6 address` | An IPv4 address was entered with IPv6 selected, or the reverse |
| `This Ragnar has no IPv6 route to` | The problem is on this side: no route for that version |
| `no such name` | DNS answered that the name does not exist |
| `the DNS server did not answer` | DNS is the problem, not the target |
| `is link-local, so it needs an interface` | Add the interface, as in `fe80::1%eth0` |

## When to use something else

| Question | Tool |
|---|---|
| Is it up? | Ping |
| What path does it take? | Traceroute |
| Where is the loss, and does it come and go? | [MTR Live](mtr-live.md) |
| Do full-size packets get through? | Path MTU / Black-hole |

## API

`POST /api/net/ping`

| Field | Value |
|---|---|
| `target` | IP or hostname. Required |
| `family` | `4` or `6`. Leave out for Auto |
| `count` | 1 to 15, default 4 |

Returns `success`, `output` (the text shown on the card), `error` and `summary`:
`transmitted`, `received`, `loss_pct`, `rtt_min`, `rtt_avg`, `rtt_max` (ms). The `rtt_`
fields are missing when nothing answered.

`success` means ping ran, not that the host answered; check `loss_pct` for that. If
nothing could be sent, `summary` is empty. An invalid target returns HTTP 400.

## Tests

```bash
python3 -m pytest tests/test_ping.py
```

No root or network needed.
