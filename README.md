## Ragnar     <img width="105" height="150" alt="image" src="https://github.com/user-attachments/assets/463d32c7-f6ca-447c-b62b-f18f2429b2b2" />

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/J3J2EARPK)
![GitHub stars](https://img.shields.io/github/stars/PierreGode/Ragnar)
![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=fff)
![Status](https://img.shields.io/badge/Status-Development-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Discord](https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/vbwx3j89T)

<table>
  <tr>
    <td><img src="https://github.com/user-attachments/assets/3bed08a1-b6cf-4014-9661-85350dc5becc" width="200"/></td>
    <td><img src="https://github.com/user-attachments/assets/88345794-edfc-49e8-90ab-48d72b909e86" width="800"/></td>
  </tr>
</table>

Ragnar is a fork of the awesome [Bjorn](https://github.com/infinition/Bjorn) project — a Tamagotchi-like autonomous network scanning, vulnerability assessment, and offensive security tool. It runs on a **Raspberry Pi** with a 2.13-inch e-Paper HAT, on the **M5Stack CardputerZero** (a Pi CM0 with a built-in 1.9" LCD and keyboard), as a **headless server** on Debian-based systems (AMD64/ARM/ARM64) with Ethernet-first connectivity, or on the **WiFi Pineapple Pager** with full-color LCD display. On servers with 8GB+ RAM, Ragnar unlocks advanced capabilities including enhanced vulnerability scanning and parallel scanning.

> [!IMPORTANT]
> **For educational and authorized testing purposes only.**

This README is a map, not a manual — each feature gets a couple of sentences and a link to its full guide in [`docs/`](docs). Start with the [documentation index](docs/README.md) if you'd rather browse.

---

## Quick Install

```bash
wget https://raw.githubusercontent.com/PierreGode/Ragnar/main/install_ragnar.sh
sudo chmod +x install_ragnar.sh && sudo ./install_ragnar.sh
# On Raspberry Pi: choose e-Paper HAT, TFT LCD, server/headless, Pineapple Pager, or Docker container.
# On other hardware: choose server install, Pineapple Pager, or Docker container.
# It may take a while as many packages and modules will be installed. Reboot when it finishes.
```

Prefer containers? Run the headless web UI on any Linux host with `docker compose up -d --build`, then open **http://<host-ip>:8000**. Pi-only hardware (e-Paper, GPS, SDR, Wi-Fi monitor mode) isn't available in a container — see the [Docker Guide](docs/DOCKER.md).

Don't want to run the installer at all? Flash **[Ragnar OS](docs/ragnar-os.md)** — a prebuilt Raspberry Pi image with Ragnar already installed and enabled. Write it with Raspberry Pi Imager, boot, open the web UI. For an offensive/red-team build with onboard-Wi-Fi monitor mode and the full toolset, flash **[Ragnar OS Ulfberht](docs/ragnar-os-ulfberht.md)** (built on a Kali ARM base). For the M5Stack CardputerZero there is [its own image](docs/ragnar-os.md#the-cardputerzero-image), with the screen and keyboard working from the first boot.

More: [Install Guide](docs/INSTALL.md) · [Ragnar OS image](docs/ragnar-os.md) · [Ragnar OS Ulfberht](docs/ragnar-os-ulfberht.md) · [Releasing OS images](docs/releasing-os-images.md) · [AP Mode / getting on a network](docs/RagnarAP.md) · [Updating Ragnar](docs/updates.md) · [Releases (per-PR log)](docs/releases.md) · [Release Notes](docs/RELEASE_NOTES.md).

---

## 🌐 Web Interface

Access Ragnar's dashboard at `http://<ragnar-ip>:8000` — real-time discovery and vulnerability scanning, a multi-source threat-intel dashboard, file management, system monitoring, and hardware profile auto-detection (Pi Zero 2W, Pi 4, Pi 5).

**WiFi Configuration Portal** — when Ragnar can't reach a known network it raises a hotspot: connect to WiFi `Ragnar` (password `ragnarconnect`), open `http://192.168.4.1:8000`, and enter your credentials via the mobile-friendly portal. It supports scanning with signal strength, hidden-SSID entry, known-network management, and one-tap reconnection, then exits AP mode once configured. (The web UI is down during a wardrive with no AP or WiFi connection.)

---

## 🌟 Features

Every feature below has a full guide in [`docs/`](docs). Short version here, details behind the link.

### Core scanning & offense
- **Network scanning, vulnerability assessment & attacks** — the autonomous scan-and-act loop : host/port discovery (with a per-host **Ignore** blacklist and a **Clear** button that empties the Discovered Hosts list when you move to the next site), an **IP Range Scan** that sweeps a CIDR or start-end range and lists the live hosts (DNS/NetBIOS name, MAC + vendor, response time; Angry IP Scanner style), Nmap-based vulnerability assessment. Every nmap run is logged. See [Scanning & Actions](docs/scanning-and-attacks.md).
- **Distro-aware CVE check** — opt-in: reads the Debian/Ubuntu patch level from the service banner (`OpenSSH 9.2p1 Debian 2+deb12u10`) and checks the distro security tracker, so CVEs the distro already fixed are tagged and hidden instead of burying the ones that are really open. See [Scanning & Actions](docs/scanning-and-attacks.md#distro-aware-cve-check-debian--ubuntu).
- **Advanced vulnerability scanning** — the **Adv Scan** tab: Nuclei, Nikto, SQLMap, WhatWeb and Nmap vuln scripts run on any board with `nmap`; OWASP ZAP and parallel scanning need 8GB+ RAM. RAM-gated scanners are **delegated to a capable mesh peer** instead of dead-ending. See [Advanced Vulnerability Scanning](docs/adv-scan.md).
- **Multi-source threat intelligence** — real-time fusion from CISA KEV, NVD CVE, AlienVault OTX, and MITRE, used to prioritize findings. See [Scanning & Actions](docs/scanning-and-attacks.md#multi-source-threat-intelligence).
- **AI-powered analysis** — security summaries, vulnerability prioritization and remediation advice, with support for **self-hosted / OpenAI-compatible** endpoints (Ollama, LocalAI, vLLM, LM Studio) so inference can stay on your hardware. Includes a **dashboard chat assistant** that answers from `docs/`, reads your results, and starts scans once you approve them. See [AI Integration](docs/AI_INTEGRATION.md).
- **Four languages** — the web UI and every AI answer in English, Spanish, French or German, switched live from Config > System. See [Languages](docs/i18n.md).
- **Traffic analysis** — live `tcpdump` capture with top-talkers, protocol mix, DNS logging, and detection of port scans, DNS tunnelling and C2 beacons; also drives passive host discovery. Detection-only; runs on any board (Pi Zero 2W included). See [Traffic Analysis](docs/traffic-analysis.md).

### Network defense & authority verification
- **Authority Verification across the stack** — is the claimed root bridge / gateway / DNS resolver / DHCP server / routing neighbour / SMB server genuine or an impostor? A network engineer's toolbox (Diagnostics — every module sorted by OSI layer, L7 to L1, including a continuous IPv4/IPv6 [MTR Live](docs/mtr-live.md) that freezes to snapshots and exports CSV, an IPv4/IPv6 [Traceroute](docs/traceroute.md) that finds parallel routers and where the MTU drops, and an [ARP / NDP Scan](docs/arp-ndp-scan.md) that lists the IPv4 and IPv6 hosts on the segment — and Interfaces) plus a **detection-only passive watcher suite spanning L2→L7** (STP/DTP/CDP/VTP/MRP/LACP/BFD/PTP/SR-MPLS/IPsec-IKE/DNS-Watch/FHRP/OSPF/EIGRP/IS-IS/BGP/SMB/Relay/RPC/LDAP/SSH/Telnet/IGMP-MLD/NDP/ICMP/NTP/SNMP/TLS/Cert — most dual-stack IPv4+IPv6, with cross-protocol D(HE)at / SWEET32 crypto-attack coverage), passive vendor CVE guards (Cisco, Juniper, Arista, Comware, MikroTik, Aruba, APC / Schneider NMC Ripple20, Vertiv Liebert power cards, the Linux kernel's own network stack, Samba file servers and domain controllers, and a Dell OS10 daemon), a scheduled Network Integrity Monitor, and IPv6 RA Guard. Co-authored by [Solarflere](https://www.instagram.com/solarflere). Full details in the [Authority Verification Guide](docs/nettools.md); how each module is tested for accuracy is in [Testing Tiers](docs/testing-tiers.md).
- **Watchtower** — unifies the standalone watcher daemons into one normalized, deduped alert feed with a single push-notification path. See [Watchtower](docs/watchtower.md).
- **Push Notifications** — alerts delivered via **Pushover** and/or **Slack** (incoming webhook). See [Push Notifications](docs/push-notifications.md).
- **Asset Inventory & SIEM forwarding** — turns the flat hosts table into a change-aware inventory (new device / IP move / OUI change / offline, with owner/criticality/authorized tags and rogue-device signatures), lets you permanently **ignore** noisy devices, and ships every alert to syslog/CEF/LEEF, Splunk HEC, Elasticsearch/OpenSearch, or a JSON/Slack webhook. Host liveness unions an `arp-scan` sweep on the LAN interface (wired or wireless) with the kernel neighbour table, so a single missed broadcast never flaps the whole target list Offline. See [Asset Inventory](docs/asset-inventory.md) and [SIEM Forwarding](docs/siem.md).
- **Incident correlation** — fuses the alert stream into named cross-site attack-chain incidents. See [Incident Correlation](docs/incident-correlation.md).

### Wireless & RF
- **WiFi Spectrum Analyzer** — a passive tri-band (2.4/5/6 GHz, up to Wi-Fi 7) RF troubleshooter: interactive spectrum graph, per-AP inspector, interference/DFS flags, coverage rings, a walk-around heatmap, printable survey report, plus Bluetooth, Zigbee and BLE Watch (nRF-sniffer advertising + clone/spoof/flood flags) overlays and a HackRF true-RF waterfall. See [WiFi Analyzer](docs/wifi-analyzer.md) and the [RoomScan](docs/roomscan.md) floor-plan tracer.
- **Sub-GHz RF instrument (RTL-SDR / HackRF / ESP-SDR)** — a real spectrum analyser in the browser: real-time IQ waterfall with adjustable display range, wheel/drag zoom, markers with Δ and peak search, band-plan labels and signal identification, dBm calibration, noise-print subtraction, limit lines with pass/fail alerts into Watchtower, unattended band surveys with reports, RSSI direction finding across mesh units, mesh/LPWAN band overlays (Z-Wave, Meshtastic, MeshCore, LoRaWAN, Wi-Fi HaLow, Zigbee Suzi), CSV/SigMF export and a listen bar (FM/NFM/AM/SSB/CW). An [ESP-SDR](https://espargos.net/espsdr/) node — any ESP32 flashed with the ESP-SDR firmware — adds a third live panel over USB (on-chip FFT spectra, ~2.2–2.7 GHz on an ESP32-S3; an ESP32-C5 adds 5 GHz Wi-Fi and the bottom of 6 GHz, 5.2–6.0 GHz), no dedicated SDR hardware needed; its TCXO-less crystal is trimmed by having a nearby HackRF briefly transmit a known pilot tone the ESP locks onto (sub-ppm, spur-proof). See [RF Waterfall](docs/rf-waterfall.md), the [capability guide](docs/rf-waterfall-guide.md) and [SDR / Sub-GHz](docs/sdr-subghz.md). Detectors (peak/RMS/avg), the RTL-SDR centre spike hidden by offset tuning, overload and image checks, mask-triggered capture with a pre-trigger buffer, ACPR/spur/harmonic measurements, geotagged SigMF recordings, an on-box [Signal Analyzer](docs/rf-waterfall.md#signal-analyzer-on-box-sigmf-analysis) that opens any recording for spectrogram/measurement/demod/decode plus a whole-capture **Spectrum Survey** (occupancy heatmap + a measured carrier inventory with duty cycle, burst count, SNR and CSV/annotation export), and the whole instrument is scriptable over HTTP ([API](docs/rf-api.md)). A self-healing watcher recovers a stuck or silent dongle by power-cycling its USB port and resuming the sweep, and says so plainly when the dongle, cable or port is at fault.
- **Meshtastic mesh** — read a USB Meshtastic node (node DB, positions, messages, send over LoRa; a USB GPS on Ragnar can give a node without GPS its position) and/or the public MQTT Internet feed with no node, on a node list and a full-screen map; a Region picker narrows the MQTT feed to one region (EU, US, ANZ, …) or a custom topic. The node list filters/sorts the roster and each node has actions — message it, focus it on the map, and **trace route** to see the LoRa hops (the jumps) with per-link SNR. See [SDR / Sub-GHz](docs/sdr-subghz.md).
- **WiFi Defense (802.11 WIDS)** — passive wireless intrusion detection: deauth/disassoc & beacon floods, rogue APs / evil twins, KARMA/MANA, Wi-Fi Pineapple / PineAP-family rogue APs (Mark VII/Enterprise/Pager), the attack tool behind a deauth named from its frame template (Marauder/Bruce, Deauther, aireplay-ng, bettercap/Pwnagotchi, mdk4), forged beacons, two radios cloning one BSSID, drone Remote ID, and a Bluetooth box for Flipper Zero, trackers separated from their owner and your own devices by IRK, plus a client-isolation observer, with a printable WIDS incident report. The continuous monitor is receive-only; an opt-in PineAP active-probe test is the one action that transmits, and only when you run it. Its daemon sibling [wifiwatch](docs/wifiwatch.md) extends this to the WPA handshake layer (PMKID, downgrade, PNL leakage). See [WiFi Defense](docs/wifi-defense.md).
- **BLE Watch (Bluetooth Low Energy monitor)** — the BLE counterpart to the WIDS: passive, detection-only, driven by an external nRF51 / nRF52 sniffer (Adafruit Bluefruit LE Sniffer, nRF52840 dongle), found by the firmware answering on the port, so a look-alike Bluefruit LE *Friend*, or an nRF52840 dongle still on Nordic's Connectivity firmware, is named with the fix rather than silently ignored. Live capture uses the bundled Nordic nRF Sniffer extcap, so there is nothing extra to install. Flags advertising-layer impersonation (device & beacon clones, two radios sharing one address), beacon spoofing and GATT service masquerade, advertising floods and BLE-spam tooling (Flipper / "Sour Apple" / Fast-Pair / Swift-Pair), and the connection-layer abuse the sniffer can see when it follows a link (CONNECT_IND races, version swaps, Just-Works pairing downgrade, forced re-pair). Device-gated in the web UI; HIGH/CRITICAL findings reach Watchtower. See [blewatch](docs/blewatch.md).
- **Wardriving with GPS recovery** — logs WiFi/BLE/cell with GPS positions, exports WiGLE CSV / KML and a printable A–F security-graded survey, uploads sessions (manually or automatically once back online) to WiGLE, WDGWars and [Wardrift](https://wardrift.net), and backfills missing positions with speed-aware interpolation. No GPS receiver? The [Ragnar Mobile](https://github.com/PierreGode/Ragnarmobile) app can feed the [phone's GPS](docs/wardriving.md#phone-gps-ragnar-mobile-app) to the unit during a drive. Battery-less u-blox pucks get an [assisted start](docs/wardriving.md#assisted-start-position--time--orbit-pre-load) (last-known position, NTP time and their own saved almanac/ephemeris) so a cold boot fixes like a warm one. Solo drives on a Piglet come in over USB: plug it in and every finished drive on its SD card is [pulled and imported as a session](docs/wardriving.md#usb-sync-of-solo-drives-piglet-v260) (Piglet firmware v2.60+). Includes a deep [Diagnostics panel](docs/diagnostics.md) (radios/power/GPS sky view + [Starview observatory](docs/diagnostics.md#ragnar-starview--the-observatory-mode)), [cellular modem](docs/cell.md) capture, and a [power badge](docs/power.md) — the System tab adds a load **power test** and a one-click fix for the Pi 5's 600 mA USB current cap (also applied by the installer on Pi 5). The System tab also shows the [cooling fan](docs/fan.md) — connected or not, rpm, duty, curve step — with manual speed control, a spin test and an editable fan curve. The [ADS-B radar](docs/wardriving.md#ads-b--wardrift-aircraft-watch) can likewise feed Wardrift's **Aircraft Watch** — Ragnar logs the unique aircraft heard each UTC day and uploads them (manually or automatically) for aircraft influence and XP. See [Wardriving](docs/wardriving.md).

### Sensing & smart home
- **RuSense — camera-free surveillance** — ESP32 nodes read WiFi Channel State Information (CSI) to report presence, motion, people-count, and (with a trained model) coarse pose and resting vital signs — in the dark, through walls, no images. Browser flashing, calibration wizard, offline mesh. Powered by [RuView](https://github.com/ruvnet/ruview) (ruvnet). See [RuSense](docs/rusense.md).
- **Home Assistant integration** — a HACS custom integration (in-repo under `custom_components/ragnar/`) surfacing RuSense presence/vitals, Watchtower alerts + incidents, connectivity, and mesh fleet health as native HA entities. Read-only local polling. See [Home Assistant](docs/homeassistant.md).

### Mesh & fleet
- **Device Console** — plug a USB console cable into a Ragnar and a switch, router or firewall console port, and the dashboard streams what the device prints: boot banners with the exact firmware version, ROMMON, crash dumps and console logging. Read-only by default (`O_RDONLY`); enable **Allow write** to send commands or run pre-made **console scripts** (reboot, monitor logs, show version, configure VLANs, interface status — install more from the shared [RagnarScripts](docs/ragnarscripts.md) library, or add your own JSON scripts with the console card's **Upload** button or via Files > console_scripts). Passive auto-baud, port reserved from every other component — and it works across the mesh, so you can watch a console cabled to a Ragnar in another rack. See [Device Console](docs/serial-console.md).
- **Ragnar Mesh — a Viking army, not a box** — links units over [Tailscale](https://tailscale.com) with **no controller**: each unit is born with a Viking name, publishes its own report and reads its peers', and is reachable by a stable private address through any NAT. The Mesh tab shows per-unit health, undervoltage, worst alert and a "degraded" state — filter/search/sort the fleet and, on a unit's node page, see the tailnet path (direct vs. DERP relay), run a live **trace route** or **ping**, and start a **bounded packet capture** whose `.pcap` streams back over the tailnet for Wireshark; peer API calls are authenticated by WireGuard identity (no shared secret). Includes Fleet Config export/import and unit-to-unit **file transfer**. When a Tailscale release is out, the Mesh tab offers **Update Tailscale** for the unit ([Keeping Tailscale up to date](docs/mesh.md#keeping-tailscale-up-to-date)). See the [Ragnar Mesh Guide](docs/mesh.md) and [Mesh Share & File Transfer](docs/mesh-share.md).

### Hardware, displays & interfaces
- **Displays** — 2.13" e-Paper HAT (V1–V4, and the three-colour black/white/red B V4, which Ragnar redraws at most every 3 minutes and sleeps between redraws, per the panel maker; [which one do I have?](docs/INSTALL.md#213-v4-or-b-v4)); color TFT/OLED (GC9A01 1.28" round, ST7735S 1.44" HAT with keys + joystick, 3.5" SPI TFT ILI9486/9488, SSD1306 OLED); and MAX7219 8×8 LED matrix arrays. Pick yours on the first-boot Wi-Fi page or under **Config → Advanced → Display → Display Type**; both list each screen by the same name. The 1.44" HAT's joystick drives [On-Screen Network Diagnostic Mode](docs/nettools.md#-on-screen-network-diagnostic-mode) and a wardriving carousel. Full mappings: [Display Buttons & Joystick Reference](docs/DISPLAY_CONTROLS.md).
- **On-Screen Kiosk** (Pi server only) — drives an attached HDMI/DSI screen as a fullscreen Chromium dashboard, with a handheld escape hatch (Hackberry Pi CM5). Needs 2GB+ RAM. See [Kiosk Mode](docs/kiosk.md).
- **WiFi Pineapple Pager** — deploy Ragnar to the Pager as a native payload with a full-color LCD, buttons and LED status. Based on **brAinphreAk**'s [PagerBjorn / Loki](https://github.com/pineapple-pager-projects/pineapple_pager_loki). See [Pager Guide](docs/pager.md).
- **PiSugar 3 button** — physical button to swap between Ragnar and Pwnagotchi modes (see below).
- **Battery percentage on screen** — PiSugar, a Waveshare UPS HAT (C), or the HackerGadgets Pwnagotchi HAT on a Pi Zero (auto-detected over I2C, nothing to install). The HackerGadgets HAT also gets a clean shutdown on low battery, a power-off that switches the HAT off once the SD card is safe, and its real-time clock. See [UPS HAT](docs/ups-hat.md) · [HackerGadgets HAT](docs/hg-hat.md).
- **M5Stack CardputerZero** — colour 320×170 screen with the Viking or shieldmaiden, built-in battery percentage, `F` `X` `Z` `C` arrow-key paging, the camera (photos and video, in the browser or on its own screen with the `P` key), and Cap modules (GNSS, LoRa as a Meshtastic node, CC1101 sub-GHz sweep). See [M5Stack CardputerZero](docs/M5StackCardputerZero.md).

### Platform, safety & storage
- **LAN-first connectivity & smart WiFi** — prefers Ethernet when present, manages WiFi as fallback, auto-connects to known networks and falls back to AP mode with a captive portal.
- **Cellular uplink fallback** — plug a USB-tethered hotspot (Orbic Speed, MiFi, Nighthawk…), a phone or an LTE modem into a Ragnar and it becomes a backup internet path. No extra drivers are needed. Heartbeats through each uplink to several public targets detect a WAN that's dead upstream, not just a lost link. Failback waits for several consecutive good heartbeats, so a flapping WAN doesn't bounce it. It is never scanned, and push alerts cover both failover and restore (with the outage window), so a leave-behind unit stays reachable over the mesh. See [Cellular Uplink Fallback](docs/cellular-uplink.md).
- **Hardware-bound authentication** — optional login with full database encryption at rest. See [Security & Authentication](docs/SECURITY.md).
- **Vault — encrypted file store** — a password-protected, AES-256-GCM store in the **Files** tab (contents *and* index are ciphertext on disk; scrypt-derived key; auto-locks; no recovery). See [Vault](docs/vault.md).
- **File manager & in-browser editor** — the **Files** tab is a full file manager: create text files (with the extension you choose), create folders, and move, rename or delete files and folders freely across every tree (Uploads, Backups, the script libraries and the per-network loot/scan/log folders). Open any text file (JSON, Python, shell, YAML, config, etc.) and edit it directly from the dashboard — changes save back to disk, so you can tweak console scripts, configs and scan results without SSH. Uploads work from phones too, including iPhone/iPad. See [Files](docs/files.md).
- **Web Terminal** — optional in-dashboard shell (xterm.js ↔ PTY over Socket.IO) as the non-root `ragnar` user; off by default and login-gated — enable only on trusted networks.
- **Kill Switch** — `/api/kill` wipes all databases, logs and data. See [Kill Switch](docs/KILL_SWITCH.md).

<p align="center">
  <img width="150" height="300" alt="image" src="https://github.com/user-attachments/assets/463d32c7-f6ca-447c-b62b-f18f2429b2b2" />
</p>

<img width="1092" height="902" alt="image" src="https://github.com/user-attachments/assets/cafed68d-de62-4041-aa36-c1fcccacc9ea" />

---

## 📌 Supported Platforms & Prerequisites

### Raspberry Pi (Zero W2 / 3B(+) / 4 / 5)

- 64-bit Raspberry Pi OS (Debian Trixie, kernel 6.12+)
- Username and hostname set to `ragnar`
- 2.13-inch e-Paper HAT connected to GPIO pins (for display mode)
- For 32-bit systems, use Ragnar's predecessor [Bjorn](https://github.com/infinition/Bjorn)
- Compressed swap in RAM (zram, twice the RAM) is set up and switched on by the installer and both updaters, including on Kali/Debian where it used to stay off — it is what keeps a 512 MB Pi Zero 2 W from stalling and being reset by the watchdog. See [swap (zram)](docs/INSTALL.md#a-pi-zero-keeps-rebooting-or-freezing--swap-zram).

**Recommendation:** Edit `~/.config/labwc/autostart` and comment out `/usr/bin/lwrespawn /usr/bin/wf-panel-pi &` to free up resources, or run `sudo pkill wf-panel-pi` temporarily.

#### Ragnar Gen 2 — reference build

The compact, self-contained reference node: a headless Pi Zero 2 W with an on-board status display, wired networking, and a Wi-Fi 6E monitor-mode radio. In collaboration with [Solarflere](https://www.instagram.com/solarflere?igsh=MXR6bjMyMmRzZzE4dg==) — **Raspberry Pi Zero 2 W** + **Waveshare 1.44" LCD Display HAT** (ST7735S) + **Waveshare Ethernet/USB HAT** + **Alfa AWUS036AXM** (Wi-Fi 6E, `mt7921u`). See [Gen 2 Hardware Requirements](docs/hardware-gen2.md) for the full BOM, assembly, and setup notes.

### Debian-based server / headless

- Debian 11+ or Ubuntu 20.04+ (AMD64, ARM64, or ARMv7)
- Minimum: 2GB RAM, 2 CPU cores, 10GB free disk
- Recommended: 8GB+ RAM for the heaviest features (OWASP ZAP and parallel scanning). The rest of the Adv Scan tab and Traffic Analysis run on any board — the CLI scanners just need `nmap`, Traffic Analysis needs only `tcpdump`.

### WiFi Pineapple Pager

Firmware 1.0.7+, PAGERCTL payload, SSH access, Python3 + nmap. See [Pager Guide](docs/pager.md).

### Hackberry Pi CM5 (community port)

A community wrapper runs Ragnar in headless/server mode on the [Hackberry Pi CM5](https://github.com/ZitaoTech/HackberryPiCM5) handheld cyberdeck — a 720×720 touch panel with a BlackBerry-style keyboard. It installs Ragnar **unmodified** (vendored as a dependency), adds a touch dashboard and keyboard control panel, and keeps everything off system Python via an isolated virtualenv. See [**DezusAZ/ragnar-cyberdeck**](https://github.com/DezusAZ/ragnar-cyberdeck).

### Flipper One (feasibility / planned)

The [Flipper One](https://docs.flipper.net/one/how-to-join) is an ARM64 Linux multi-tool — the same class of `aarch64` host Ragnar already supports, so the **headless / web-UI** configuration looks highly feasible with little core change. Still a community-development project with no shipping hardware to validate against yet. See the [Flipper One feasibility & porting notes](docs/flipper-one.md).

---

## 🔨 Installation Details

The installer auto-detects your platform and configures everything — distro detection (apt/dnf/pacman/zypper), architecture support (AMD64/ARM64/ARMv7/ARMv8), install profiles (Pi + e-Paper, Server/Headless, Pineapple Pager, Docker), automatic advanced tools on 8GB+ boards, and smart resource management that skips heavy tools on a Pi Zero 2W. Full walkthrough: [Install Guide](docs/INSTALL.md); updating an existing box: [Updating Ragnar](docs/updates.md). OS packages (kernel, security fixes, Tailscale) update from **Config → System → OS Packages**: check, **Upgrade All** or **Update Tailscale only**, run in the background so a Tailscale or Wi-Fi restart can't cut the upgrade off, and never removing a package ([details](docs/updates.md#operating-system-packages-apt)). Installed headless and added a screen later (e.g. the 1.44" LCD HAT)? Run `sudo ./installhead.sh` to pick and enable it — see [Adding a screen to a headless install](docs/INSTALL.md#adding-a-screen-to-a-headless-install-installheadsh). To start, stop or check Ragnar from a terminal, run `sudo ragnar` from any folder: it opens a menu, or takes `start`, `stop`, `restart`, `status`, `logs`, and `enable` / `disable` for start at boot. See [Starting and stopping Ragnar](docs/INSTALL.md#-starting-and-stopping-ragnar).

---

## 🖥️ Server Mode: Advanced Features (8GB+ RAM)

On 8GB+ systems Ragnar automatically unlocks OWASP ZAP and parallel scanning. The rest of the Adv Scan tab (Nuclei, Nikto, SQLMap, WhatWeb, Nmap vuln scripts) and Traffic Analysis run on any board — see [Advanced Vulnerability Scanning](docs/adv-scan.md) for the full breakdown of what runs where, RAM gating, and mesh delegation. A smaller board can also use **ZAP running on another host**, such as a NetHunter Pro phone that runs its own Ragnar too, through `RAGNAR_ZAP_REMOTE_URL` — see [Remote ZAP](docs/adv-scan.md#remote-zap-offload-to-another-host). Fresh 8GB+ installs get the advanced tools automatically; on an existing box:

```bash
cd /home/ragnar/Ragnar
sudo ./scripts/install_advanced_tools.sh
sudo systemctl restart ragnar
```

---

## 📡 RuSense — Camera-Free Surveillance

RuSense turns ordinary 2.4 GHz WiFi into a **no-camera surveillance** system. ESP32 nodes read WiFi Channel State Information (CSI) — the tiny distortions a moving body imprints on radio waves — and a bundled engine reports presence, motion, people-count, and (with a trained model) coarse pose and resting vital signs. No images are ever captured; it works in the dark and through walls.

- **Flash a node from your browser** — no toolchain: **[RuSense Flasher](https://pierregode.github.io/Ragnar/)** (ESP32-S3 DevKitC / Seeed XIAO ESP32S3 & Plus / AMOLED / C6, Chrome/Edge).
- **Install the backend:** `sudo ./scripts/install_sensing.sh` (runs as `ragnar-sensing.service`).
- **View it** under the RuSense tabs at `http://<ragnar-ip>:8000`.

Powered by [RuView](https://github.com/ruvnet/ruview) (by ruvnet). Full details: **[RuSense Guide](docs/rusense.md)**.

---

## 🐝 Ragnar + Pwnagotchi Side by Side

A bundled helper (`sudo ./scripts/install_pwnagotchi.sh`) plus dashboard controls make swapping between Ragnar and Pwnagotchi painless — the script clones [pwnagotchiworking](https://github.com/PierreGode/pwnagotchiworking), installs dependencies, and drops a disabled `pwnagotchi.service`. Switch from the web UI (**Config → Pwnagotchi Bridge**), the PiSugar 3 button, or a reboot-recovery script. Pwnagotchi web UI: `http://<same-ip>:8080` (`ragnar`/`ragnar`). Needs a monitor-mode USB adapter (wlan1) and a Waveshare 2.13" e-Paper HAT V4. Full setup, config, mode-switching and troubleshooting: **[Pwnagotchi Bridge Guide](docs/PWNAGOTCHI.md)**.

---

## 🍍 WiFi Pineapple Pager

Ragnar deploys to the WiFi Pineapple Pager as a native payload with a full-color 480×222 LCD, button controls and LED status indicators. The pager port is based on the original work of **brAinphreAk** ([PagerBjorn / Loki](https://github.com/pineapple-pager-projects/pineapple_pager_loki)) — full credit and thanks for making pager hardware support possible. Install it from the main installer (option 3) or `./scripts/install_pineapple_pager.sh [pager-ip]`. Full prerequisites, features and usage: **[Pager Guide](docs/pager.md)**.

---

## 🤝 Contributing

The project welcomes contributions in new attack modules, bug fixes, documentation, and feature improvements.

See [Contributing Docs](docs/CONTRIBUTING.md) and [Code of Conduct](docs/CODE_OF_CONDUCT.md).

## 📫 Contact

- **Report Issues**: Via [GitHub Issues](https://github.com/PierreGode/Ragnar/issues)
- **Author**: PierreGode — [PierreGode/Ragnar](https://github.com/PierreGode/Ragnar)

---

## 🙏 Credits & Attribution

Ragnar is built on the shoulders of great work by others:

| Project | Author | Role in Ragnar |
|---|---|---|
| [Bjorn](https://github.com/infinition/Bjorn) | infinition | Original project that Ragnar is forked from |
| [PagerBjorn / Loki](https://github.com/pineapple-pager-projects/pineapple_pager_loki) | [brAinphreAk](https://github.com/brainphreak) | WiFi Pineapple Pager adaptation layer — display system, hardware control wrapper (`pagerctl.py`), pager menu UI, and all MIPS-compiled binaries and libraries |
| [Pwnagotchi](https://github.com/jayofelony/pwnagotchi) | jayofelony | side by side Ragnar Pwnagotchi install with swap function |
| [RuView](https://github.com/ruvnet/ruview) | ruvnet | WiFi-CSI sensing engine and ESP32 CSI-node firmware behind [RuSense](docs/rusense.md) — camera-free presence, motion, people-count, pose and vital-sign sensing. Ragnar vendors bins from the [PierreGode/RuView](https://github.com/PierreGode/RuView) fork |
| Networking and more | [Solarflere](https://www.instagram.com/solarflere) | Co-author of the [Authority Verification](docs/nettools.md) suite (Diagnostics by OSI layer, Interfaces) |

> **[CREDITS.md](docs/CREDITS.md)** — Solarflere identified and curated the CVE corpus behind Ragnar's passive detection suite — **590 CVEs detected** from the wire, 698 named (CVE-1999-0113 → CVE-2026-157642). See the full writeup and numbers there, and the **[CVE Index](docs/CVE.md)** for every CVE with its detector and status.

---

## 📜 License

2025- - Ragnar is distributed under the MIT License. See the [LICENSE](LICENSE) file for details.
