# Forseti: evil twins by the radio's crystal

[Forseti](https://pierregode.github.io/Forseti/) (`pip install --pre forseti-rf`) catches evil-twin access
points by something an attacker can't copy: the frequency error of the radio's own quartz crystal.

- An evil twin can copy a network's name and MAC address, but its crystal is off by a different few
  ppm. Forseti listens with a HackRF and measures every beacon's carrier offset to about 1 ppb.
- It checks that against the network's own TSF clock and sequence counter, and reports `possible`,
  `likely` or `confirmed`.
- It is receive-only. It reads only beacon and probe-response headers, and never acts on its own.

In Ragnar, Forseti's verdicts arrive through **Watchtower** like any other watcher.
`forseti events` writes JSON lines to `/var/log/ragnar/forseti.jsonl`. Watchtower tails that file and
the alerts follow the usual pane, Pushover and SIEM path. Ragnar needs no other code for it.

| Forseti level | Watchtower severity | What earns it |
|---|---|---|
| possible | medium | One signal a legitimate AP could also produce: its crystal moved (a restart, warming up), your network's name from a radio you haven't enrolled, a look-alike name |
| likely | high | Two crystals in one network, or a different crystal plus a TSF counter that breaks the AP's timeline (a twin that has replaced the AP) |
| confirmed | critical | Two radios on the air at once: two crystals **and** two TSF counters running together, on one channel or across channels and bands |

An alert's `target` is the BSSID being impersonated. Each alert carries a plain-language `summary`
and the evidence (crystal clusters in ppm, TSF counters).

## What it needs

- **A HackRF One**, a separate radio. It doesn't touch `wlan1`, so survey and monitor mode keep their
  adapter.
  - Use one with a stable reference (a TCXO, or a 10 MHz clock on CLKIN).
  - A clone without one moved 1.45 ppm in 2 hours in Forseti's tests. That is fine for the checks
    inside one capture, but not for comparing an AP with its own recent history.
- **CPU.** Decoding is the heavy part: about 10× slower than real time on a Pi 5. `--workers 2`
  leaves room for Ragnar's other jobs, at the cost of skipped captures.
- **`hackrf_transfer`**, from the distro's `hackrf` package.

## Install

**Ragnar installs and upgrades Forseti on every update.** Each update path runs
`scripts/install_forseti.sh`: the in-app Update button, `update_ragnar.sh` and
`scripts/update_ragnar.sh`.

- It installs `forseti-rf` into its own venv, `/opt/forseti`, so Forseti's dependencies never touch
  Ragnar's system Python. Anything Ragnar already has is reused.
- It links `forseti` into `/usr/local/bin`.
- When the version changes, it restarts `forseti-monitor` and `forseti-events` if they're running.
- A box that is already current costs one PyPI lookup, about 2 s.
- It never stops an update: a failed install is reported in the update log and the update carries on.

To install it now without waiting for an update:

```bash
sudo bash scripts/install_forseti.sh
```

**Opt out:** create `/etc/ragnar/no-forseti`, or set `RAGNAR_SKIP_FORSETI=1`.

**Prerequisites:** `hackrf_transfer` comes with the `hackrf` package, which Ragnar already installs for
the RF Waterfall. Forseti also needs its working directory:

```bash
sudo mkdir -p /var/lib/forseti /var/log/ragnar
```

## Enroll your own access points

Forseti compares each network with your enrolled APs. Record for about 15 minutes on your APs'
channels, then enroll every AP you own, including each band of a dual-band router and APs that share a
name:

```bash
cd /var/lib/forseti
sudo forseti monitor --channels 1,6,11,36 --db forseti.db --until 2026-12-24T18:15:00Z
sudo forseti analyze --db forseti.db --out /tmp/forseti_enroll --no-plot
sudo forseti enroll --db forseti.db --bssid aa:bb:cc:dd:ee:ff --name "living room AP"
```

Re-enroll an AP after it has been restarted or replaced: a restarted router can settle 0.1 ppm away
from its old value.

## Run it as two services

`/etc/systemd/system/forseti-monitor.service`: continuous recording over the channel rotation. Frames
older than 24 h are pruned every hour; enrollments are kept.

```ini
[Unit]
Description=Forseti receive-only HackRF monitor
After=network.target

[Service]
WorkingDirectory=/var/lib/forseti
ExecStart=/opt/forseti/bin/forseti monitor --channels 1,6,11,36 --db /var/lib/forseti/forseti.db --keep-hours 24 --workers 2
# With two HackRFs attached, add --serial <serial from hackrf_info>: "the first one found" can change after a reboot.
# always, not on-failure: after 10 failed captures in a row (HackRF unplugged, or busy with the RF
# Waterfall) the monitor stops cleanly with exit 0, which on-failure would never restart.
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/forseti-events.service`: re-runs the detectors every 5 minutes and writes new
verdicts for Watchtower. An episode is one alert per level, with an `update` at most every 10 minutes.

```ini
[Unit]
Description=Forseti verdicts to Ragnar Watchtower
After=forseti-monitor.service

[Service]
WorkingDirectory=/var/lib/forseti
ExecStart=/opt/forseti/bin/forseti events --db /var/lib/forseti/forseti.db --jsonl /var/log/ragnar/forseti.jsonl --analyze --every 300
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now forseti-monitor forseti-events
```

**Where the alerts show up.** Watchtower is on by default (`watchtower_enabled`).
- **Dashboard → Watchtower card:** the newest 5 alerts, from medium (`possible`) up.
- **Network → Diagnostics → Watchtower:** the full list with a severity filter, the on/off switch and
  Clear.

Forseti's alerts are labelled "Forseti (crystal-fingerprint evil twins, HackRF)". They also go to
Pushover and the SIEM forwarder like every Watchtower alert.

## Keep "likely" and "confirmed" until someone looks

A twin that replaces an AP is flagged when it takes over. After 20–40 minutes it has become the AP's
own history, and Forseti goes quiet on purpose: it follows the AP so that legitimate drift doesn't
raise alarms. So a "likely" or "confirmed" alert matters even after it stops repeating.
Don't treat its silence as an all-clear; clear it only once someone has checked.

## Limits

- **One channel at a time.** A twin on a channel outside `--channels` is invisible. With 8 channels,
  each is revisited about every 3 minutes.
- **A twin that replaces the AP stops at "likely".** Confirming needs both radios on the air.
- **Close crystals.** Two crystals closer than 100 ppb can't be told apart; about 1 random
  transmitter in 250 lands that close. Such a twin is still caught by its TSF counter, unless it also
  copies the AP's clock.
- **SDR attackers.** An attacker with an SDR can tune the carrier to match. Forseti targets commodity
  attack hardware.
- **Bands.** 6 GHz is not covered.
