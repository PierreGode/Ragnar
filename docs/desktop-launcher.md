# Desktop Launcher — start and stop Ragnar from the Pi desktop

On a Pi that is also your desktop computer — a **Hackberry Pi** or another
cyberdeck, a Pi 4 or Pi 5 on a monitor — Ragnar can live in the desktop's
application menu instead of starting at boot. The Pi boots to a normal desktop.
When you want Ragnar, open **Ragnar** from the menu: a small window shows whether
it is running and starts or stops it with one click.

![The Ragnar control window](desktop-launcher.png)

## What you get

- **A menu entry.** On Raspberry Pi OS it is under **Internet → Ragnar**. Other
  desktops list it in their Network or Internet section.
- **The control window**:
  - **Status**: Running (and since when), Starting, Stopping, Stopped, or
    Stopped after an error, plus whether Ragnar starts at boot.
  - **Start Ragnar / Stop Ragnar**: one button, which follows the status. While
    Ragnar starts or stops it reads *Starting…* / *Stopping…* and can't be
    pressed.
  - **Open dashboard**: opens the web UI in your browser. It reads
    *Dashboard loading…* for the ~15 seconds between Ragnar starting and the web
    UI answering, then becomes clickable.
  - **Start Ragnar at boot**: tick it to have Ragnar start with the Pi again,
    untick it to go back to starting it from the menu.
- **Ragnar off at boot.** Turning the launcher on switches start-at-boot off once.
  Ragnar keeps running until you stop it or reboot. After that, the checkbox is
  in charge: re-installs and updates leave your choice alone.

While Ragnar is stopped, so is everything it runs: the web UI, scans, watchers
and wardriving.

## Requirements

- **A desktop environment** (Raspberry Pi OS with desktop, or another desktop
  with a display manager such as LightDM).
- **2 GB RAM and 2 CPU cores or more** — the same bar as the
  [on-screen kiosk](kiosk.md), because Ragnar shares the Pi with the desktop. A
  real 2 GB Pi 4 reports about 1.9 GB and qualifies. Pi Zero class boards are
  refused.

`--force` installs without these checks.

## Turning it on

**New install.** On a Pi that qualifies, `install_ragnar.sh` asks near the end:

```
Add Ragnar to the desktop menu and keep it off at boot? (y/n):
```

Unattended installs set `RAGNAR_DESKTOP_LAUNCHER=y` to turn it on (default `n`).

**Existing install.** From a terminal on the Pi:

```bash
sudo bash /home/ragnar/Ragnar/scripts/install_desktop_launcher.sh
```

It sets the launcher up for the account that ran `sudo`. To set it up for
another desktop account, add `--user NAME`. Run it once per account; each gets
its own rule.

Check whether a Pi qualifies, without changing anything:

```bash
bash /home/ragnar/Ragnar/scripts/install_desktop_launcher.sh --check
```

## How it works

| Installed | What it is |
|---|---|
| `/usr/local/bin/ragnar-control` | The control window (`scripts/ragnar_desktop_control.py`, Python + Tk). A copy, so it runs whatever the permissions on the Ragnar checkout's home directory. |
| `/usr/share/applications/ragnar-control.desktop` | The menu entry. |
| `/usr/share/icons/hicolor/*/apps/ragnar.png` | The menu icon. |
| `/etc/sudoers.d/ragnar-control-<user>` | Lets that account run exactly `systemctl start`, `stop`, `enable` and `disable` on `ragnar.service`, without a password. Nothing else: not `restart`, not other units, not extra flags. Checked with `visudo` before it is written. |

`ragnar.service` runs as root, so the window runs `sudo -n systemctl <verb>
ragnar.service`. If an account has no rule, the window tries plain `systemctl`
next. On a desktop with a polkit agent, that shows the system's own password
prompt. If both are refused, the window says which command grants access.

`python3-tk` is installed if missing (Raspberry Pi OS desktop usually has it).

**Updates.** `update_ragnar.sh` and the web UI's **Update** refresh the window
and menu entry. They never change start-at-boot. If Ragnar was stopped when
`update_ragnar.sh` began, it stays stopped afterwards instead of the update
starting it.

**Re-running `install_ragnar.sh`** keeps the launcher and leaves start-at-boot
as it is.

**With the on-screen kiosk.** If the [kiosk](kiosk.md) is also installed, it
opens at login only when Ragnar is running or set to start at boot. Otherwise it
stays closed instead of opening full-screen on a dashboard that isn't there. Use
**Open dashboard** after starting Ragnar.

## From a terminal

```bash
ragnar-control --status     # e.g. "Running - Since 14:02 · Off at boot"
ragnar-control              # open the window
```

## Turning it off

```bash
sudo bash /home/ragnar/Ragnar/scripts/uninstall_desktop_launcher.sh
```

This removes the menu entry, the window, the icon and every account's rule, and
turns start-at-boot back on (Ragnar's normal setup). It does not start Ragnar.
Add `--keep-boot` to leave start-at-boot as it is. `uninstall_ragnar.sh` removes
the launcher too.

## Troubleshooting

**"Could not start Ragnar as NAME … To allow it, run …"** — that account has no
rule. Run the two commands the window shows: `cd` to the Ragnar folder, then
`sudo bash scripts/install_desktop_launcher.sh --user NAME`.

**"Stopped after an error"** — Ragnar exited on its own (a crash, or it failed
to start). The reason is in `journalctl -u ragnar.service`. A normal stop shows
as **Stopped**. `ragnar.service` gives Ragnar 5 seconds to exit before systemd
ends the rest, and systemd logs that as a timeout; the window counts it as an
ordinary stop.

**The menu entry doesn't appear** — Raspberry Pi OS's panel picks up new entries
within a few seconds. Other desktops may need you to log out and back in.

**"Ragnar is not installed"** — the window found no `ragnar.service`. Install
Ragnar first with `sudo ./install_ragnar.sh`.
