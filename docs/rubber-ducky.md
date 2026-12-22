# Rubber Ducky Script Executor

A card on the **Pentest** tab that turns the Pi into a USB keyboard and types a
script into whatever host it is plugged into — the classic "Rubber Ducky"
keystroke-injection workflow, for authorised testing of systems you own or have
explicit permission to test.

> Pentest Mode must be enabled for the tab to appear. That is the only gate —
> like the other manual Pentest-tab tools, the Ducky does **not** depend on the
> global `enable_attacks` flag.

## How it works

**HID** (Human Interface Device) is the standard USB class for input devices —
keyboards, mice, controllers. A USB keyboard talks to a computer by sending
small 8-byte *reports* ("these keys are held now", plus modifiers like Shift);
press sends one report, release sends zeros. Any OS understands this with no
driver, which is exactly why a keyboard "just works" when plugged in.

This feature makes the **Pi pretend to be that keyboard**. Linux presents the Pi
over USB as a HID keyboard gadget, exposed as the device node `/dev/hidg0`;
anything written to it is delivered to the connected computer as keystrokes.
Ragnar parses your script into key reports and streams them to `/dev/hidg0`, so
the host sees ordinary typing and cannot tell it from a real keyboard.

- **Target:** the device dropdown lists the Pi's own keyboard gadget
  (`/dev/hidg0`). This is deliberately *not* `/dev/hidraw*` — hidraw is a
  peripheral attached **to** the Pi, which cannot inject keystrokes into a host.
- **Direction:** plug the Pi's USB-gadget port into the machine under test; the
  Pi types, the host receives.

## Hardware requirements

To *be* a USB keyboard, the Pi must expose a USB **gadget / OTG** port and be
plugged into the target with a real **data** cable (charge-only cables have no
data lines and do nothing). The big USB-A ports on any Pi are **host** ports and
can never be the keyboard side.

| Board | HID gadget? | Notes |
| --- | --- | --- |
| Pi Zero / Zero W / **Zero 2 W** | ✅ Yes | The reliable platform. Use the **middle "USB"** micro-port (not "PWR"); one cable to the laptop carries data **and** power. |
| Pi 3A+ | ✅ Yes | Single USB port is OTG-capable. |
| Pi 4 / 400 | ✅ Yes | Via the USB-C power port (dwc2). That port carries the data, so **power the Pi from the 5V GPIO pins** to keep USB-C free for the target (see below). |
| Pi 5 | ⚠️ Finicky | Single USB-C shared with power; gadget mode is awkward. Same fix: **power via the 5V GPIO pins**, USB-C to the target. |
| Pi 3B / 3B+ | ❌ No | OTG port is consumed internally by the onboard USB hub + LAN chip; USB-A ports are host-only. |
| Pi 1 / 2 | ❌ No | Same hub reason. |

A **Pi Zero 2 W** is the recommended box for testing and demos.

### Powering via the GPIO pins (Pi 4 / Pi 5)

On the Pi 4 and Pi 5, the **only** gadget-capable port is the USB-C port — which
is also the power input. If you plug USB-C into the target for the HID data link,
you can no longer power the Pi from USB-C, and relying on the data cable to also
power the Pi is unreliable. Power the Pi from the **5V GPIO header** instead:

- **Pin 2 or Pin 4** → +5V
- **Pin 6** (or any GND pin) → GND

Then USB-C goes to the target and the Pi stays powered independently. A Pi Zero /
Zero 2 W does **not** need this — it has a dedicated **PWR** micro-port separate
from the data **USB** port.

> ⚠️ The GPIO 5V rail is **unfused** and bypasses the board's input protection.
> Feed it clean, current-limited 5V (a solid 5V/3A+ supply), and never power from
> both the GPIO pins and USB-C at the same time.

## Software setup

The HID gadget is **opt-in** — it is off by default so the plain ECM gadget, and
boards such as the Cardputer (Pi CM0), are left untouched.

**Permanent (installer/updater):** run either with `RAGNAR_HID_GADGET=1`, e.g.
`sudo RAGNAR_HID_GADGET=1 bash update_ragnar.sh`. That writes the marker
`/etc/ragnar/hid_gadget.enabled` (so later updates keep it) and applies three
things: the `dwc2,dr_mode=peripheral` overlay in `config.txt` (creates the USB
device controller), removal of the legacy `g_ether` from `cmdline.txt` plus a
blacklist (it otherwise claims the controller and blocks the gadget), and the
`hid.usb0` function in the gadget script. **A reboot is required** for the boot
config to take effect; the gadget then binds — and `/dev/hidg0` appears — once
the gadget port is connected to a host.

**On-demand (web UI):** the card has an **Enable / Disable** control that brings
`/dev/hidg0` up or down live (via `scripts/hid_gadget.sh`), without a reboot —
provided the USB device controller already exists (i.e. the overlay above is in
place). Use this to toggle the keyboard off when you are not testing. If no
controller is present, the control says so and points you at the installer
option. This is runtime only; persistence across reboots is the installer flag.

If no gadget node is present, the device dropdown stays empty and shows a hint
explaining how to enable it.

## Script formats

Two formats are auto-detected by file extension:

**Official Ducky syntax** (`.ducky`)

```
DELAY 500
STRING Hello, World!
GUI r
DELAY 200
STRING notepad
ENTER
```

Supported: `DELAY <ms>`, `STRING <text>`, `ENTER`/`SPACE`/`TAB`, any named key,
and one or more modifiers (`CTRL`/`SHIFT`/`ALT`/`GUI`) optionally followed by a
key — `GUI r`, `CTRL ALT t`, `CTRL ALT DELETE`. A `REM` line, or a line
beginning with `#`, is a comment; an inline `#` inside a `STRING` is kept as a
literal character.

**Plain text** (`.txt`)

```
type: Hello, World!
wait: 500
press: enter
key: ctrl+c
```

`type:` types a string, `press:` presses one named key, `wait:`/`delay:` pauses
in milliseconds, and `key:` sends a combo like `ctrl+alt+t`.

Typing is Shift-aware on a US layout, so capitals and shifted symbols
(`!`, `?`, `_`, …) are sent correctly.

## Uploading scripts

Scripts live in `files/rubber-ducky/`, which is exposed in the **Files** tab as
its own `rubber-ducky` folder. Browse into it and use **⬆ Upload here** to add
`.ducky` or `.txt` files (the folder ships with one safe demo,
`demo_hello.ducky`); they appear in the script dropdown immediately. The card's
own **Upload** button (next to the script picker) does the same thing without
leaving the Pentest tab. `.ducky` files open as editable text in the Files tab
(like `.txt`/`.json`), so you can tweak a script in place. Selecting a script
shows a human-readable **preview** of every action before you run it.

## Dynamic host OS detection (Phase 1: HID LED reflection)

**Detect host OS** (Rubber Ducky panel) probes the plugged-in host before you
run a payload: it presses NUM_LOCK on `/dev/hidg0`, reads the 1-byte LED
output report the host returns, then presses NUM_LOCK again to restore the
host's original state. Windows and Linux reflect the NumLock toggle;
macOS has no NumLock concept and ignores the key.

- **`windows_or_linux`** — LED NumLock bit toggled → the UI auto-selects a
  `windows_*`/`linux_*` script (keeping an already-matching selection).
- **`unknown` + `likely_macos`** — no LED report within the timeout: likely
  macOS, but also possible if the host/VM/KVM swallowed the key. The UI
  auto-selects a `macos_*` script when one is installed.

This is a hint for payload selection, not proof of the exact OS — the LED
probe cannot split Windows from Linux. API: `POST /api/rubber-ducky/detect-os`
(`{device}` optional). The executor opens the gadget `r+b` so LED reports are
readable on the same handle payloads stream through.

## Dynamic host OS detection (Phase 2: RNDIS + DHCP fingerprinting)

Phase 2 adds a zero-keystroke signal: a passive packet observer listens on
the gadget interfaces (`usb0` ECM / `usb1` RNDIS) for DHCPDISCOVER packets
and fingerprints the sender (Option 60 vendor class — `MSFT 5.0` means
Windows — Option 55 parameter-request list, Option 12 hostname). The result
is fused with the LED probe: LED `windows_or_linux` + DHCP MSFT ⇒ **Windows**
(high), + Linux DHCP client ⇒ **Linux**, LED silent + Apple vendor class ⇒
**macOS**; conflicting signals degrade to `unknown` with both evidences kept.

This needs a network identity for the host, so it's **opt-in and off by
default** (`RAGNAR_RNDIS_GADGET=1` at install/update time, or the marker
`/etc/ragnar/rndis_gadget.enabled`):

- `rndis.usb1` is added beside `ecm.usb0` in the composite gadget — Windows
  binds RNDIS, macOS/Linux keep ECM; the ECM netdev keeps its `usb0` name.
  `usb1` gets its own `172.20.3.1/24` address (ECM keeps `172.20.2.1/24`).
- A dedicated DHCP-only dnsmasq (`ragnar-gadget-dhcp.service`, `--port=0`,
  conf at `/etc/ragnar/dnsmasq-gadget.conf`) serves `172.20.2.50–200` on
  `usb0` and `172.20.3.50–200` on `usb1` only. It never touches
  wlan0/eth0/Tailscale and its DNS is disabled, so it cannot clash with the
  system/AP dnsmasq.
  It also sends no router or DNS option (`dhcp-option=3` and `dhcp-option=6`
  with no address), so a host on the USB link keeps its normal default route.
- `scripts/hid_gadget.sh up` links RNDIS live when the marker is present;
  otherwise a reboot applies the gadget change.
- The passive observer retries binding gadget interfaces every couple of
  seconds, so a `usb1` netdev appearing after boot (or enabled live) is
  still captured without restarting the web app. DHCP evidence is only
  trusted from a gadget interface whose link is up and is at most 5 minutes
  old; records are cleared when the interface goes down or re-attaches, so
  a previously connected host cannot override the current one. If the HID
  probe is unavailable, DHCP fingerprint evidence is still returned (the
  API flags the HID error and the UI shows the DHCP-only result).

Verify after enabling: `ip link` shows `usb1` with `172.20.3.1/24`, and
`systemctl status ragnar-gadget-dhcp` is active. Without the opt-in the
observer still runs passively (e.g. a macOS/Linux host DHCP-discovering on
ECM), it just sees no Windows traffic — Windows needs the RNDIS function.

## Payload workspace

The lower half of the card is one workspace: the payload list and installed
scripts stay visible, and the **Editor** sits beside **Run history** instead of
behind a tab, so every payload lives in one place.

- **Payloads** unifies payloads from all sources, tagged per row:
  - **Bundled** — shipped in the repo (`resources/ducky_payloads/`): host recon
    for Windows/Linux/macOS, a Windows saved-Wi-Fi-profile dump, and a Windows
    reverse-shell template.
  - **RagnarScripts** — the shared [RagnarScripts](ragnarscripts.md) library
    (`rubber-ducky/`), shown automatically once the repo is present (Ragnar
    [auto-clones/pulls](ragnarscripts.md#auto-sync) it).
  - **Hak5 USB Rubber Ducky** (`hak5/usbrubberducky-payloads`, nested
    `payloads/library/<category>/<name>/payload.txt`)
  - **DuckyScriptPayloads** (`UndedInside/DuckyScriptPayloads`, flat `.txt`)
  - **dsymbol** (`dsymbol/ducky-payloads`, `<name>/payload.txt` + companions)
  - **Flipper BadUSB** (`aleff-github/my-flipper-shits`, nested
    `<OS>/<Category>/<Name>/payload.txt`)

  Source **chips** sit above the list and show each source's count, last
  update time (from the checkout's git log) and install state. Each external
  source has its own **Pull**/**Clone** button, plus **Pull all**; pulling
  clones missing libraries with a shallow `git clone --depth 1` and
  `git pull --ff-only`s existing checkouts. The small community libraries (and
  already-cloned sources) are also pulled in the background when Ragnar boots
  or the Dashboard/Pentest tab opens; the big Hak5 and Flipper clones only run
  when you press **Pull**. Clone locations are the sibling of the Ragnar
  checkout (`/home/ragnar/<repo>`) or `~/<repo>`, and each can be overridden
  with `HAK5_DUCKY_DIR`, `DUCKYSCRIPT_PAYLOADS_DIR`, `DSYMBOL_DUCKY_DIR` or
  `FLIPPER_PAYLOADS_DIR` (or point `RAGNAR_PAYLOAD_SOURCES_DIR` at a folder that
  contains the checkouts).

  Filter and sort controls:
  - **Search** (debounced, with a clear button, persisted, and focused by
    pressing `/`), matching name, description, category, source and OS tags.
  - **Target OS** filter — Windows / Linux / macOS, plus **Recommended for the
    detected host** once the OS probe has run. OS tags are best-effort
    hints derived from the payload's path/name and script text; untagged
    payloads stay visible with **Any OS**. After a probe, the workspace also
    shows a **Detected host: … · show recommended** button.
  - **Category** (with counts for the current slice), **Sort** (library order,
    name, source, category), and compatibility pills **Runnable / All /
    Unsupported** plus an **Installed** toggle. Filter state is kept in
    `localStorage`; **Reset filters** clears it.
  - Rows badged **Unsupported** failed to parse on this executor and require an
    explicit **Install anyway** confirmation; they still install but will not
    run. Rows with companion files report them instead of silently copying an
    incomplete script. Rows already in `files/rubber-ducky/` show **Installed**,
    or **Modified** when the local copy has been edited; the per-row install
    button shows an **Installing…** spinner state while copying.

- **Preview drawer** — click any payload's title or **Preview** to open a
  right-side drawer with its full script text, description, metadata (source,
  category, target OS, library path, install filename, size, companion files),
  warnings for unsupported syntax or companions, and metadata for the installed
  copy. **Check (dry-run)** parses and simulates the payload with no HID hardware
  touched, showing runtime errors/warnings, command count, estimated duration,
  typed text and final variables. **Install & Select** copies the payload into
  `files/rubber-ducky/` and selects it in the runner; **Install & Edit** opens
  it in the Editor; **Copy** puts the raw script on the clipboard. `Esc` closes
  the drawer; unsupported payloads need a second click to confirm.

- **Installed** — lists everything in `files/rubber-ducky/` with its source
  badge (Hak5 / Flipper / DuckyScriptPayloads / dsymbol / Bundled /
  RagnarScripts / Local), size and mtime, plus **Select** and **Edit** actions.
  Use **Upload** or **New script** to add your own.

- **Editor** — **New** clears it, **Edit selected** loads the chosen script,
  **Save Script** writes it to `files/rubber-ducky/` (name must end in
  `.ducky`/`.txt`) and selects it. Pairs with the
  [Reverse Shell](reverse-shell.md) card — generate a one-liner, paste it into a
  payload, save, run.

- **Run history** — every real run freezes a snapshot of the exact source that
  executed; this list shows those entries.

Installing from a cloned library writes `files/rubber-ducky/` as
`<source>_<name>.ducky` with a `REM` provenance line; bundled and
RagnarScripts payloads are copied under their own names. Your own scripts are
never touched.

> **Not a source:** [Raspiducky](https://github.com/arrase/Raspiducky) is a Go
> USB-HID appliance, not a payload collection — its "Payload Library" is local
> storage on the device (`/var/lib/raspiducky`) seeded with three demo scripts,
> with no DuckyScript repo to clone/pull, so it is not registered here.

## Workflow

1. Enable Pentest Mode.
2. Plug the Pi into the target host's USB port.
3. Pentest tab → **Rubber Ducky Script Executor**.
4. Pick a script (preview appears), pick the `/dev/hidg0` target, press
   **Execute Script**. The status line reports how many commands ran.

## Driving another unit over the mesh

When a Ragnar is plugged into a host PC over USB-OTG, that port is both its power
and its data link to the target — so it can't also use wired Ethernet, and it
runs on **Wi-Fi**. That's enough for a *second* Ragnar on the LAN/mesh to drive
its HID: you operate from your own unit and the keystrokes come out of the one
cabled to the host. Same model as the [Device Console](serial-console.md) across
the mesh.

- **Run on** — the picker at the top of the card. `This unit` is the default;
  pick a mesh peer to target its `/dev/hidg0`. The list shows each peer's state
  (`HID, mesh-allowed`, `HID (not allowed)`, `no HID`, offline/unreachable).
  Script list, device list, preview and **Execute** then all act on that unit.
- **Allow mesh units to run payloads on this unit** — the checkbox. Off by
  default: a unit will not let the mesh touch its keyboard until its own operator
  ticks this. Set it on the unit that's **cabled to the host** (reach its
  dashboard over Wi-Fi, or tick it before you plug it in).
- **Mesh secret** — cross-unit control rides the same secret-gated gateway as
  the rest of hub mode, so the [mesh secret](mesh.md) must be armed on **both**
  units (Config → Mesh). Tag membership alone is not enough. Without it the card
  tells you what's missing.

So the two gates are independent: the **secret** proves the request came from
your mesh (transport), and the **checkbox** is the target unit's explicit opt-in
(per-unit). A relayed **Execute**, gadget enable/disable, save or install is
refused unless the target has ticked the box.

## Testing & validation

The target is a **normal computer** (laptop/desktop) that the Pi types into —
*not* a peripheral. A Flipper Zero, another microcontroller, or anything plugged
*into* the Pi is not a valid target: it isn't a host with a text field receiving
the keystrokes. (A Flipper's own BadUSB, where the Flipper is the keyboard, is a
separate thing Ragnar does not drive.)

To validate end to end:

1. On a gadget-capable Pi (a Zero 2 W is easiest), complete the software setup
   above and reboot.
2. Plug the Pi's gadget port into the computer with a **data** cable.
3. Confirm the computer sees a new keyboard and that Ragnar lists `/dev/hidg0`
   in the device dropdown (otherwise re-check the port, cable, and `dwc2`).
4. Focus a plain text field on that computer (a text editor, a search box).
5. Run the bundled **`demo_hello.ducky`** — it only *types* a couple of lines
   (no commands, no `GUI`/Run shortcuts), so it is a safe way to prove the whole
   path works. You should see its two lines appear in the focused field.

There is no software-only way to observe the keystrokes: injection only shows up
as typing on the physically connected host.

## Files

| Path | Role |
| --- | --- |
| `python/rubber_ducky.py` | Parser, preview, HID gadget writer, device/script enumeration, library + save |
| `files/rubber-ducky/` | Script folder (managed from the Files tab) |
| `resources/ducky_payloads/` | Bundled, read-only payload library |
| `scripts/hid_gadget.sh` | On-demand gadget control (`status`/`up`/`down`) |
| `/api/rubber-ducky/{scripts,devices,preview,execute}` | Script endpoints |
| `/api/rubber-ducky/{library,library/install,save}` | Payload library + inline-editor endpoints |
| `/api/rubber-ducky/detect-os` | `POST` HID NumLock LED-reflection OS probe (`windows_or_linux` vs `unknown`/`likely_macos`) |
| `/api/rubber-ducky/payload-sources` (alias `/api/rubber-ducky/payloads`) | Multi-source payload libraries (`GET` list, `/install` `{source, rel}`, `/sync`); sync alias `/api/rubber-ducky/sources/sync`. Payload metadata includes `target_os`, `installed`, `installed_modified`; sources include git `updated_at`/`commit` |
| `/api/rubber-ducky/payload-sources/payload?source=&rel=` | Full script text + metadata for one payload (also `source=bundled` / `source=ragnar`), used by the preview drawer and dry-run |
| `/api/rubber-ducky/gadget/{status,enable,disable}` | On-demand gadget control endpoints |
| `/etc/ragnar/hid_gadget.enabled` | Opt-in marker (persists the gadget across updates) |

---

## Related

- [Scanning & Attacks](scanning-and-attacks.md) — the core manual-attack loop
- [AirSnitch](airsnitch.md) — Wi-Fi client-isolation testing on the Pentest tab
