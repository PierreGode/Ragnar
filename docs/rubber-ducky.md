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

**Experimental wireless option:** Ragnar also has an opt-in **BLE HID (HOGP)**
peripheral mode (`ble_hid_enabled`, `/api/ble/hid/*`) for wireless
keyboard/mouse input to a paired host. It is experimental, separate from the USB
gadget, and must not be run alongside the Mobile over Bluetooth link on the same
adapter. See [Bluetooth](bluetooth.md#experimental-ble-hid-wireless-keyboardmouse).

**Permanent (installer/updater):** run either with `RAGNAR_HID_GADGET=1`, e.g.
`sudo RAGNAR_HID_GADGET=1 bash update_ragnar.sh`. That writes the marker
`/etc/ragnar/hid_gadget.enabled` (so later updates keep it) and applies three
things: the `dwc2,dr_mode=peripheral` overlay in `config.txt` (creates the USB
device controller), removal of the legacy `g_ether` from `cmdline.txt` plus a
blacklist (it otherwise claims the controller and blocks the gadget), and the
`hid.usb0` function in the gadget script. **A reboot is required** for the boot
config to take effect; the gadget then binds — and `/dev/hidg0` appears — once
the gadget port is connected to a host.

**On-demand (web UI):** the card has **Enable Gadget / Disable Gadget** controls
that bring `/dev/hidg0` (keyboard) and `/dev/hidg1` (companion mouse) up or down
live (via `scripts/hid_gadget.sh`), without a reboot, and shows readiness for
both nodes with plain-language host status (e.g. waiting for a USB host,
connected to host). `MOUSE_*` commands need the companion mouse node; the
devices API (`GET /api/rubber-ducky/devices`) reports `mouse_device`,
`mouse_ready` and `mouse_hint`, and the web UI warns when a script uses mouse
commands without that gadget. —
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

## DuckyScript 3.0 host lock-key feedback

The same `/dev/hidg0` handle used for typing is opened read/write, so the
executor can consume the 1-byte LED output report a host sends back to the
keyboard (Caps Lock, Num Lock and Scroll Lock state). That enables:

- `WAIT_FOR_CAPS_ON` / `_OFF` / `_CHANGE`, and the matching `_NUM_` and
  `_SCROLL_` waits. `_ON` / `_OFF` unblock when the host reports that lock
  state; `_CHANGE` records the current state as a baseline and unblocks on a
  later report that differs. A wait with no matching report times out with the
  payload's overall execution timeout instead of hanging forever.
- `SAVE_HOST_KEYBOARD_LOCK_STATE` and `RESTORE_HOST_KEYBOARD_LOCK_STATE`.
  Save records the latest reported state (also seeded at execution start from
  any report the host already queued). Restore toggles only the lock keys whose
  current state differs from the saved state.
- `$_CAPSLOCK_ON`, `$_NUMLOCK_ON`, `$_SCROLLLOCK_ON`, their `$_SAVED_*`
  counterparts, and `$_RECEIVED_HOST_LOCK_LED_REPLY` in expressions. Before a
  host report arrives, current/saved lock states read as off (`0`).

Dry-run checks (`Check` in the preview drawer and the arming preflight) accept
all of these commands without touching hardware and record them as simulation
events. Hosts that never send LED reports (notably macOS for Caps Lock) will
cause waits to time out; a timeout is reported as a failed run. Hardware the
gadget does not expose — `WAIT_FOR_BUTTON_PRESS`, `BUTTON_DEF` and `EXFIL` —
is still rejected with a loud parse error rather than silently skipped.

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
  - **Risk** (High / Medium / Low), **MITRE ATT&CK tactic**, an optional
    **Search bodies** server-side full-text search, and **Sort: Risk (high
    first)**. Rows show risk, trust and MITRE badges, and a **★ Favorites**
    toggle backed by `localStorage`; recently opened payloads appear in a
    **Recent** strip.
  - **Category** (with counts for the current slice), **Sort** (library order,
    name, source, category, risk), and compatibility pills **Runnable / All /
    Unsupported** plus **Installed** / **Favorites** toggles. Filter state is
    kept in `localStorage`; **Reset filters** clears it.
  - Rows badged **Unsupported** failed to parse on this executor and require an
    explicit **Install anyway** confirmation; they still install but will not
    run. Rows with companion files report them instead of silently copying an
    incomplete script. Rows already in `files/rubber-ducky/` show **Installed**,
    or **Modified** when the local copy has been edited; the per-row install
    button shows an **Installing…** spinner state while copying.

- **Preview drawer** — click any payload's title or **Preview** to open a
  right-side drawer with its full script text, description, metadata (source,
  category, target OS, library path, install filename, size, companion files,
  risk level/reasons, MITRE tactics & techniques, author/license, source commit,
  content SHA-256 and metadata origin), warnings for unsupported syntax,
  companions or high risk/pin drift, and metadata for the installed copy.
  **Check (dry-run)** parses and simulates the payload with no HID hardware
  touched, showing runtime errors/warnings, command count, estimated duration,
  typed text, a keyboard-vs-mouse event breakdown (with a warning when mouse
  commands need the companion `/dev/hidg1` gadget that is not ready) and final variables. Parameterised payloads show a **Parameters**
  form with a **Preview rendered** button (validates and renders without
  touching hardware); when companion files are referenced a **Stage companion
  files** checkbox stages them into `<script-stem>_files/`. When the installed
  copy differs from the library version, an expandable unified diff compares
  them. **Pin hash** / **Unpin hash** stores the current content hash so later
  upstream drift is flagged. **Install & Select** copies the payload into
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
  executed; this list shows those entries with risk/armed badges, engagement
  context and parameter values. **Export JSON** / **Export CSV** download the
  audit trail with engagement and risk metadata. The collapsible **Engagement
  profile** stores the engagement name, authorization reference (RoE/ticket),
  operator and scope notes; it is attached to every new run snapshot and
  included in exports.

- **Arming high-risk payloads** — a **Preflight** button (and selecting a
  script) summarizes risk, side effects, required admin, network/disk activity,
  destructive/noisy flags, MITRE mapping and cleanup. Execution of a
  high-risk payload (destructive, credential access, exfiltration, remote
  access) returns HTTP `409` with `code: "arming_required"` and the preflight
  unless the request carries `armed: true`. Tick the visible **Armed** checkbox
  to arm; it is per-execution and disarms automatically after the next
  execution attempt. Non-high-risk scripts run without arming. The run snapshot
  records `armed`, the risk summary and the engagement profile.

Installing from a cloned library writes `files/rubber-ducky/` as
`<source>_<name>.ducky` with a `REM` provenance line; bundled and
RagnarScripts payloads are copied under their own names. Your own scripts are
never touched.

> **Not a source:** [Raspiducky](https://github.com/arrase/Raspiducky) is a Go
> USB-HID appliance, not a payload collection — its "Payload Library" is local
> storage on the device (`/var/lib/raspiducky`) seeded with three demo scripts,
> with no DuckyScript repo to clone/pull, so it is not registered here.


## Payload metadata, MITRE and risk

Every listed/detailed payload is enriched with structured metadata so the UI
can filter, warn and audit without re-parsing scripts on the client:

- `risk_level` (`low` / `medium` / `high`), `risk_flags`, `risk_reasons`, plus
  booleans `privileged`, `network`, `disk`, `destructive`, `noisy` and
  optional `cleanup` / `tags` / `notes`.
- `mitre_tactics` and `mitre_techniques` (`[{id, name}]`).
- `author`, `license`, `commit`, `source_url`, `title`, `description`,
  `target_os`, `content_hash` (SHA-256 of the payload body), `parameters` and
  `companion_specs`.

Metadata is resolved in this order:

1. **Sidecar** beside the payload: `payload.txt` directories use
   `payload.json`; flat files use `<stem>.payload.json` (or `<file>.json`).
2. **Library index** at the scanned root: `payload-index.json` (or
   `.ragnar-payload-index.json`) mapping relative payload keys to metadata.
3. **Static heuristics** over script text + description: PowerShell/cmd/shell,
   credential dumping, exfil/upload/webhook, reverse shells, network downloads,
   destructive commands, persistence, evasions, writes, noisy windows and MITRE
   ATT&CK technique/tactic mappings. High-risk flags are `destructive`,
   `credential_access`, `exfiltration` and `remote_access` (plus specific
   destructive/credential techniques).

Explicit sidecar/index values override/augment heuristic results (for example
`{"risk": {"level": "high", "flags": ["exfiltration"], "reasons": [...]},
"mitre": {"tactics": ["Command and Control"], "techniques": [{"id": "T1071",
"name": "Application Layer Protocol"}]}}`).

## Custom sources, trust and pinning

Built-in sources keep their existing ids (`hak5`, `duckyscript`, `dsymbol`,
`flipper`). Additional sources live in a data-driven registry at
`config/payload_sources.json` (override with `RAGNAR_PAYLOAD_SOURCES_FILE`):

```json
{
  "sources": [
    {
      "id": "my-lab",
      "name": "My Lab Payloads",
      "repo_url": "https://gitlab.com/example/payloads.git",
      "local_path": "",
      "branch": "main",
      "subpath": "payloads/library",
      "layout": "payload_dirs",
      "prefix": "mylab_",
      "trust": "community",
      "auto_clone": false,
      "pinned_commit": "0123456789abcdef0123456789abcdef01234567"
    }
  ]
}
```

- **Forge-agnostic:** any `https://` / `ssh://` / `git://` / `git@` Git URL
  (GitHub, GitLab, Codeberg, Forgejo, self-hosted) or a `local_path` folder.
  The curated index (`CURATED_PAYLOAD_SOURCES`) and forge templates are
  returned separately by the registry API and can be added from the UI.
- **Layouts:** `payload_dirs` (`…/<Name>/payload.txt`, or `payloads/<Name>/…`),
  `flat` (`*.txt`), `hak5` (`payloads/library/<category>/<name>/payload.txt`).
- **Trust levels:** `trusted`, `curated`, `community`, `untrusted`. Sources
  default to `untrusted`; untrusted sources are **never** auto-synced and
  `auto_clone` is forced off. Custom source trust is shown as a badge in the
  UI.
- **Branch / subpath / pin:** branch is passed to clone/fetch; `subpath` scopes
  scanning inside the repo; `pinned_commit` fetches and checks out that exact
  commit (detached). Unpinned sources keep the legacy `git clone --depth 1 <url>
  <target>` and `git pull --ff-only` behavior.
- **Sync diff:** pull/clone results include `diff: {added, removed, changed,
  before_count, after_count, unchanged}` computed from before/after payload
  content hashes.
- **Pins:** `POST /api/rubber-ducky/pins {source, rel}` stores the current
  `content_hash` in `data/ducky_payload_pins.json` (override
  `RAGNAR_PAYLOAD_PINS_FILE`); `DELETE` unpins. Listing/detail set `pinned`,
  `pinned_hash`, `pinned_at` and `hash_mismatch` when upstream content drifts.
- **Install ledger:** installs record source/rel, source/installed hashes,
  rendered flag, parameters used, companion paths and a metadata snapshot in
  `data/ducky_payload_installs.json` (override
  `RAGNAR_PAYLOAD_INSTALLS_FILE`). Unmodified installs reuse this metadata for
  risk assessment.

## Parameterised payloads

Payload templates can use `$LHOST`, `$LPORT`, `$DOMAIN`, `$PAYLOAD_URL`,
`$FILENAME`, `${NAME}`, `{{NAME}}` and metadata-declared parameters. Bare
`$NAME` is only substituted for known placeholders or explicitly declared
metadata parameters, and never on a `VAR $NAME`/assignment line where it is a
DuckyScript variable. Unknown `{{NAME}}` placeholders become required text
parameters.

A sidecar/index can declare a schema:

```json
{"parameters": [
  {"name": "LHOST", "label": "Callback host", "type": "host", "required": true,
   "pattern": "10\\.0\\.0\\.[0-9]+"},
  {"name": "LPORT", "label": "Callback port", "type": "port", "default": "4444"}
]}
```

Supported types: `text`, `host`/`hostname`/`domain`, `port` (1–65535), `url`
(http/https), `filename` (plain, no path), `int`; plus `required`, `default`,
`options`, `pattern` and `help`. Values with control characters/newlines,
over 512 characters, or failing validation are rejected before any file is
written. `POST /api/rubber-ducky/payload-sources/render` validates/renders a
preview without hardware. Install endpoints accept an optional
`params: {NAME: value}` object and return `rendered`, `parameters_used` and
`content_hash`. Omitting `params` preserves the raw template exactly (legacy
install behavior).

## Companion bundles and inline files

When a payload directory contains extra helper files (or sidecar `companions`),
install endpoints accept `companions: true` (or a list of filenames) to stage
them under `files/rubber-ducky/<script-stem>_files/<safe_name>`; the main script
stays top-level so `list_scripts` picks it up. Installs return
`companions_installed` and `bundle_dir`. Without the option no files are copied
(preserving prior behavior).

Companion content can be inlined into the installed script with
`{{B64:<file>}}`, `{{FILE_B64:<file>}}` or `$B64_<SANITIZED_NAME>` tokens; the
tokens are replaced with base64 of the file bytes (even when staging is not
requested). Safety limits: relative paths only, no traversal/absolute paths,
symlinks refused, max 2 MiB per file (`PAYLOAD_COMPANION_MAX_BYTES`) and max 25
files per bundle. Validation happens before the bundle directory is created so
a refused install leaves no partial artifacts.

## Engagement profile, preflight and audit export

- **Engagement profile:** `GET/POST /api/rubber-ducky/engagement`
  (`engagement`, `authorization_ref`, `operator`, `scope_notes`,
  `updated_at`, `configured`), stored in `data/ducky_engagement.json`
  (override `RAGNAR_ENGAGEMENT_FILE`). Newlines are flattened in single-line
  fields; length limits are enforced.
- **Preflight:** `POST /api/rubber-ducky/preflight {script | source, device?}`
  returns risk, side effects, arming requirement, dry-run check summary,
  active engagement and installed provenance (without touching hardware).
- **Execute:** `POST /api/rubber-ducky/execute {script, device, armed?}`. If
  the script is high risk and `armed` is not true, it returns HTTP 409
  `{success: false, code: "arming_required", arming_required: true, risk,
  preflight}` and executes nothing.
- **Run history / export:** snapshots include `armed`, `risk`, `risk_level`,
  `risk_flags`, `engagement` and `parameters`. `GET
  /api/rubber-ducky/history/export?format=json|csv&limit=100` returns an
  attachment with those audit fields (CSV flattens engagement, risk, MITRE and
  JSON parameters).
- **Body search:** `GET /api/rubber-ducky/payload-sources/search?q=…&source=…`
  scans labels/descriptions and script bodies (server-side), returning
  `matched_in` (`metadata`/`body`), `line_number` and `match_line`; queries
  shorter than 2 characters are rejected.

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
| `/api/rubber-ducky/payload-sources` (alias `/api/rubber-ducky/payloads`) | Multi-source payload libraries (`GET` list, `/install` `{source, rel, params?, companions?}`, `/sync`); sync alias `/api/rubber-ducky/sources/sync`. Payload metadata includes risk/MITRE/parameters/companions/pin fields; sources include trust/forge/custom/pin fields and git `updated_at`/`commit`. Also returns `curated`, `forge_templates`, `trust_levels`, `layouts` |
| `/api/rubber-ducky/payload-sources/payload?source=&rel=` | Full script text + metadata (including installed diff and pin state) for one payload (also `source=bundled` / `source=ragnar`), used by the preview drawer and dry-run |
| `/api/rubber-ducky/payload-sources/registry` (`/<source_id>`) | `GET`/`POST`/`DELETE` custom source registry (built-ins immutable); `config/payload_sources.json` |
| `/api/rubber-ducky/payload-sources/render` | `POST` validate/parameter-render preview (no hardware) |
| `/api/rubber-ducky/payload-sources/search` | `GET` full-text payload body/metadata search |
| `/api/rubber-ducky/pins` | `GET`/`POST`/`DELETE` payload content-hash pins |
| `/api/rubber-ducky/engagement` | `GET`/`POST` active engagement/authorization profile |
| `/api/rubber-ducky/preflight` | `POST` risk/side-effect preflight for a script or inline source |
| `/api/rubber-ducky/history/export?format=json\|csv` | Download run-history audit trail (engagement, risk, armed, parameters) |
| `config/payload_sources.json` (env `RAGNAR_PAYLOAD_SOURCES_FILE`) | Custom payload source registry (absent by default) |
| `data/ducky_{engagement,payload_pins,payload_installs}.json` | Engagement profile, payload hash pins, install ledger (env-overridable; `data/*.json` is gitignored) |
| `/api/rubber-ducky/gadget/{status,enable,disable}` | On-demand gadget control endpoints |
| `/etc/ragnar/hid_gadget.enabled` | Opt-in marker (persists the gadget across updates) |

---

## Related

- [Scanning & Attacks](scanning-and-attacks.md) — the core manual-attack loop
- [AirSnitch](airsnitch.md) — Wi-Fi client-isolation testing on the Pentest tab
