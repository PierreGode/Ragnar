# MTR Live

Continuous MTR: loss and latency for every hop on a path, running until you stop
it. Freeze it to keep a snapshot, resume or restart it, and export to CSV.
IPv4 and IPv6.

MTR Live is an **active** tool. It sends probes, but only while a trace you started
is running. It is not a passive detector and raises no alerts.

## Requirements

- `mtr-packet`, which is installed with `mtr` (package `mtr-tiny` on Debian). If it is
  missing, the card offers to install it.
- Python 3, standard library only.
- Root or `CAP_NET_RAW`. The Ragnar service already runs as root.

## In the web UI

Open **Network > Diagnostics**, go to the **MTR** card, enter a target and press
**Start live**.

| Button | What it does |
|---|---|
| **Freeze** | Stops probing and keeps the table as a numbered snapshot. Takes up to about 3 seconds, so probes already sent are not miscounted as loss. |
| **Resume** | Carries on with the same counters. |
| **Restart** | Sets the counters back to zero. Snapshots are kept. |
| **Close** | Stops and discards the trace and its snapshots. |
| **Export CSV** | Saves the table on screen: live, or the chosen snapshot. |
| **Export all CSV** | Saves every snapshot in one file, plus the live table if it is running. |

Before starting you can choose the source address, IPv4 or IPv6, and ICMP, UDP or
TCP 443. **Run** is the original one-shot MTR and uses the same choices.

The trace runs on the node. Closing the page does not stop it, and reopening
Diagnostics picks it up again.

### Before and after a change

1. **Start live** and let it run for a few minutes.
2. **Freeze**. This is snapshot 1, the "before".
3. Make the change.
4. **Restart**, let it run for about as long, then **Freeze** again.
5. **Export all CSV**. The `view` column tells the two apart.

## In a terminal

```bash
sudo python3 python/mtr_live.py <target>
```

| Key | Action |
|---|---|
| `f` | Freeze or resume |
| `r` | Restart |
| `e` | Export CSV |
| `q` | Quit |

| Option | Meaning |
|---|---|
| `-4`, `-6` | IPv4 only, IPv6 only |
| `-p`, `--protocol` | `icmp` (default), `udp` or `tcp` |
| `-P`, `--port` | TCP or UDP destination port (TCP default 443) |
| `-a`, `--source` | Local address to send from |
| `-i`, `--interval` | Seconds per cycle, 1 to 60 (default 1) |
| `-c`, `--cycles` | Run this many cycles, print the table and exit |
| `--csv` | CSV file to write |
| `--version` | Print the version |

For a script or a ticket, 200 cycles straight to a file:

```bash
sudo python3 python/mtr_live.py 192.0.2.1 -c 200 --csv before.csv
```

Exit code: 0 finished, 1 the trace failed while running, 2 it could not start.

## Reading the table

- **Loss at a middle hop that does not carry on to the target** is normally that router
  limiting its ICMP replies. Loss that starts at a hop and continues to the target is
  the kind to chase.
- **Recent loss** covers the hop's last 60 probes. In a long trace it shows a new fault
  that the overall figure would average away.
- **+N** beside a host means other routers have answered at that hop, from load balancing
  or a path change. Hover to see them.
- **unreachable** means a router reported that it could not deliver. Those probes count as
  loss, so a dead target is not hidden by the router in front of it. Plain `mtr` can show
  that router as the last hop instead.
- **???** means nothing has answered at that hop.
- **Jitter** is the standard deviation of the round-trip time.
- Only the forward path is shown; replies may come back another way. Trace from both ends
  before blaming a carrier.

If this host loses its own route, the card says that probes are not leaving, counts them
as loss and keeps going until the route is back.

## CSV columns

One row per hop.

| Column | Meaning |
|---|---|
| `view` | `live` or `snapshot N` |
| `captured_at` | When the table was taken (for a snapshot, when Freeze was pressed) |
| `started_at` | When these counters started |
| `target`, `target_ip` | What you entered, and the one address traced |
| `source` | Source address, or `auto` |
| `protocol` | `icmp`, `udp` or `tcp`, with the port if one is set |
| `cycles` | Completed cycles |
| `probing_seconds` | Time spent probing, not counting time frozen |
| `hop` | Hop number |
| `host` | Router that answered most recently, or `???` |
| `other_hosts` | Other routers seen at this hop |
| `unreachable_from` | Router that reported the target unreachable |
| `loss_pct`, `recent_loss_pct` | Loss overall, and over the last 60 probes |
| `sent`, `received` | Probes that have been answered or timed out, and those answered |
| `last_ms`, `avg_ms`, `best_ms`, `worst_ms`, `stdev_ms` | Round-trip times in milliseconds |

## Limits

- Up to 4 traces open at once, each keeping its last 20 snapshots.
- A trace left alone freezes itself after 24 hours of probing, with its data intact.
- Up to 30 hops.
- Traces and snapshots are held in memory. Restarting the Ragnar service clears them, so
  export first.
- A name is resolved once, at the start, and that one address is traced throughout.
- IPv6 link-local targets are refused: they are one hop away, so use Ping.

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/net/mtr/live` | List open traces |
| `GET /api/net/mtr/live?id=&snap=N` | One trace: live table, or snapshot N |
| `POST /api/net/mtr/live/start` | `{target, source, family, protocol, port, interval}`; only `target` is required |
| `POST /api/net/mtr/live/freeze` | `{id}`; also `resume`, `restart` and `close` |
| `GET /api/net/mtr/live/csv?id=&snap=live` | CSV; `snap` is `live`, a number or `all` |

## Files and tests

| File | Purpose |
|---|---|
| `python/mtr_live.py` | Engine and terminal version |
| `python/selftest_mtr_live.py` | Self-test on a simulated path; no root or network |
| `tests/test_mtr_live.py` | Web API tests, and a check of this page against the code |
| `lab/mtr_live_lab.py` | Real `mtr-packet` across real Linux routers in network namespaces |

```bash
python3 python/selftest_mtr_live.py
python3 -m pytest tests/test_mtr_live.py
sudo python3 lab/mtr_live_lab.py      # needs iproute2, mtr and nft
```

The lab skips IPv6, and says so, on a kernel that has none.
