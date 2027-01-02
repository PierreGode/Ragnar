# Ragnar Releases

## Releases

### 2027-01-02

#### fix(bluetooth): iPhones no longer drop the Bluetooth link every few seconds
*branch `fix/ble-ios-reverse-discovery`*

- **The problem.** With BlueZ's default `ReverseServiceDiscovery = true`, BlueZ browses the services of a phone that connects to the box. An iPhone (seen on iOS 27.3.1) then dropped the Bluetooth link every few seconds, answers were intermittent, and after the app closed it would not reconnect. Setting `ReverseServiceDiscovery = false` under `[General]` in `/etc/bluetooth/main.conf` and restarting bluetooth and Ragnar fixed it: no drops since, a steady green link in the app, faster answers.
- **Now done by Ragnar.** `python3 ble_peripheral.py bluez-setup [--restart]` sets it, idempotently, keeping the first original as `main.conf.ragnar-bak`. The installer runs it, and so do the web update (`post_update.sh`) and both terminal updaters (`update_ragnar.sh` Step 6.93, `scripts/update_ragnar.sh`). They restart bluetooth only when the file changed, right before Ragnar restarts, because Ragnar's Bluetooth service does not survive a bluetooth restart. Opt out: `/etc/ragnar/bluez_conf.disabled`.
- Connections the box starts itself keep their GATT client: BlueZ 5.82 skips it only when the other side started the connection (`src/device.c`, `gatt_client_init`).
- `ble_peripheral.py doctor` warns when the setting is missing. Docs in `docs/bluetooth.md` (CLI / troubleshooting).

#### feat(glance): a small summary and a read-only token for the phone's widgets
*branch `feature/glance`*

- **`GET /api/glance`**: the unit in 1–3 KB. Name and status, the counters (hosts, ports, vulns, creds, files), Watchtower's counts and newest 6 alerts of medium or worse, what is wrong with the unit itself (power, disk, memory, temperature, the LoRa node's battery and link), the LoRa node (battery, channel use, nodes heard in the last hour, and the newest 30 text messages received in 48 hours, each with the app's conversation key), and the wardrive. A section that fails is left out.
- **Glance tokens.** `POST /api/glance/token` (with a login, or none set up) gives a token that opens `GET /api/glance` and nothing else, through the `X-Ragnar-Glance` header. Only its SHA-256 is kept (`data/glance_tokens.json`, 0600), at most 10. `GET /api/glance/tokens` lists them, `POST /api/glance/token/revoke` ends one.
- For the iPhone app's Home Screen, Lock Screen and Today View widgets, Control Center controls, and its background check that posts new alerts and LoRa messages as notifications (Ragnarmobile branch `ios-widgets`). Docs in `docs/glance.md`.

#### feat(meshtastic): a live feed of each packet and the node that passed it on, routes kept, trails
*branch `feature/mesh-live-routes`*

- **Live packets.** `GET /api/net/mesh/live?after=<seq>` (or `?since=` for the first read) lists what the node heard while Ragnar was connected, and what this unit sent: the newest 500 from the last 6 hours, in memory. Each has a `seq` cursor, `kind` (text, position, telemetry, node info, traceroute, neighbors, waypoint, routing, encrypted…), hops, SNR, RSSI, MQTT or not. Replayed packets are left out, as for the packet count.
- **Who passed it on.** Firmware 2.6 and later put the last byte of the relaying node's number in each packet. Ragnar names the relay when one node in the list fits, or one direct neighbour among several. When more fit, it gives `relay_candidates`, best first (direct, then heard last). A relay heard before it was in the node list is looked up again at each read.
- **Hops.** The library learns a node's hops only when it connects, so a node heard later had none, or old ones. The node list now takes the hops of each node's last live packet.
- **Routes kept.** A finished traceroute is stored (300 at most), so it survives a restart. `GET /api/net/mesh/routes` returns the last one to each node. `/traceroute/result` falls back to it.
- **Trails.** `GET /api/net/mesh/tracks?since=` returns each node's stored positions, for the nodes with two or more.
- `features` gets `live`, `routes` and `tracks`. The app's LoRa map draws them (Ragnarmobile branch `lora-filters-routes`). Docs in `docs/sdr-subghz.md` ("The live map").
- **Fixed with it:** `meshtastic_firmware.py` (#1207) was committed 644. `post_update.sh` makes every top-level `.py` executable, so on a unit git saw a local change, and a later update that touches the file could fail to pull. It is now committed 755. `test_file_modes.py` fails on main for this; #1207 missed it.
- **On a simulated mesh** (six meshtasticd 2.7.26 nodes in Docker, packets passed between them along set links): packets from a node two hops away came in with the right relay, one hop and direct ones too. Traceroutes to five nodes were kept and listed, one with a different way back (out through one relay, back through another).
- **Tests:** `tests/test_meshtastic_live.py`, 16: relay resolution (one fit, a direct one preferred, two direct or two far ones left open, no byte), kinds, live only, the `seq` cursor and `since`, age and limit, a sent message, a relay named later, hops from live packets, a traceroute across a restart, routes merged and pruned, tracks, the endpoints. Each of five ways of breaking it fails at least one test.
- **Full suite:** 2836 passed, 3 skipped, none failed (the 16th live test came after that run; it passes).

#### feat(meshtastic): update the firmware of an ESP32 node on the USB port, and put it back
*branch `feature/mesh-firmware-update`*

- **What it does.** `GET /api/net/mesh/firmware` says what the node runs, the newest Meshtastic release (not an alpha, a draft or revoked) and its own warnings, and whether Ragnar can install it on this board, or why not. `POST /api/net/mesh/firmware/update` backs up the node's settings and keys (YAML) and its whole flash, writes the new firmware over USB with esptool, connects the node again and checks the version. `POST /api/net/mesh/firmware/restore` writes the backup back. The app shows it on LoRa → Node → Firmware. New `meshtastic_firmware.py`; docs in `docs/sdr-subghz.md` ("Updating the node's firmware").
- **Safe by refusing.** Only ESP32 boards on the USB port, not a drive's node, not meshtasticd and not a node over the network. The file must match the release manifest's size and MD5 and fit the board's app partition. The board's partition table must equal the release's, since another table needs a full install that erases the node. The chip esptool reports must be the one the build is for. The write must pass esptool's hash check. A restore goes only onto the board it came from (MAC and flash size).
- **The port fix.** On 2027-01-01 a Ragnar probe opened the node's port in the seconds after Disconnect, and the flash could not start. The updater now reserves the port in `serial_claims` before it stops the link, and waits until no process holds it (`/proc/*/fd`). If one does not let go in 15 s, it names the process and writes nothing.
- **Backups** in `data/meshtastic_firmware/backups/<mac>/`: the flash image, the YAML and `meta.json`, the two newest per board, folders 0700 and files 0600, since they hold the node's private key. While a job runs, `GET /api/net/mesh/status` has `firmware_job`, so the LoRa tab says the node is away on purpose. `features` gets `firmware`.
- **On the real node** (Heltec V4.3, `heltec-v4`, USB 303A:1001), run with this branch's code while the service was stopped:
  - Restore of the 2.7.26 image taken on 2027-01-01, from 2.8.4: 1 minute. The node came back on 2.7.26 as !a35b3de8.
  - Update to 2.8.4.f14ced3: 2 min 40 s, of which the 16 MB backup took 2 min 14 s and the write 13 s. The node came back on 2.8.4 as !8412d5ed, with region, preset and channels unchanged.
  - The new backup matched the 2.7.26 image in the bootloader, the partition table and app0. It differed only in one 4 KB block each of `nvs` and `spiffs`, which the node wrote while it ran.
- **Tests:** `tests/test_meshtastic_firmware.py`, 34 with parameters, using the real 2.8.4 manifest, the node's real partition table and the release notes' head, and a stand-in esptool with a 16 MB flash. They cover:
  - the whole update: order of reserve, stop and write; backup permissions; the YAML has the key;
  - a bad download, a held port, a different partition table, another chip;
  - a failed write that offers the restore, and a wrong version afterwards;
  - one job at a time; restore onto the same board only; a damaged backup; restore without a link; pruning; the endpoints.
- **Mutation check:** each of nine safety checks, removed in turn, fails at least one test: MD5, reserve first, layout, chip, restore MAC, backup SHA-256, port holders, version check, folder permissions.
- **Full suite:** 2820 passed, 3 skipped, 1 failed. The failure is `test_cardputer_camera.py::test_camera_screen_shows_the_live_picture_and_the_state`, which also passes on its own and fails now and then, on main too.

### 2027-01-01

#### fix(meshtastic): packets the node heard before Ragnar connected are not counted as heard
*branch `fix/mesh-replayed-packets`*

- **Seen on a Heltec V4 just moved to firmware 2.8.4:** the node page counted 286 packets heard at every connect (572 after one reconnect), while the node had heard nothing since October. 2.8 replays, after connecting and mixed in with live traffic, the last position and telemetry of every node it knows, shaped like live packets and dated when it heard them. Ragnar counted everything in its first 5 seconds that had a date.
- **What counts as heard now** (`packets` in `GET /api/net/mesh/status`, "Packets" in the app): only what the node hears while Ragnar is connected. A replay is told apart by its missing signal strength (`rx_rssi`, which a packet off the air always has) together with a date from before the connection, or no date. Packets the node queued while nobody was connected, handed over in the first seconds, no longer count either.
- **Still dated:** both still set `last_packet` and each node's last heard, so "Nothing heard since …" says when the node last heard anything. A replay no longer overwrites a newer time for a node.
- **Fixed with it:** a replay that ran past the first 5 seconds was counted as heard *now* and its position or telemetry stored as fresh. With a long node list, or over TCP, a node that hears nothing could have looked alive. It now keeps its own date.
- **Tests:** `tests/test_meshtastic_connect.py` 44 (3 new, 2 updated): a 300-node replay after the queue, an undated replay, a live packet after a replay and a replay after a live one, packets without signal strength (MQTT, a simulator), a node clock behind Ragnar's, and a replayed position stored with its own date. Each of three ways of breaking the fix fails at least one test. Full suite 2787 passed, 3 skipped.
- **On the real node** (Heltec V4 on 2.8.4): 286 packets (181 positions, 105 telemetry) arrived within 0.6 s of connecting, all without signal strength and dated before the connection. Ragnar counted 0 and kept `last_packet` at 16 October.

#### fix(install): fresh installs and images get scapy, paho-mqtt and sslyze
*branch `fix/installer-python-packages`*

- **What was missing.** The installer has a package list of its own, and `scapy` and `paho-mqtt` were only in `requirements.txt`. A fresh install or a flashed image lacked scapy (WiFi Defense and many network watchers) and paho-mqtt (Meshtastic over MQTT). `sslyze` (TLS audit) was in the installer but did not install on Raspberry Pi OS: pip will not replace the system's own `typing_extensions`, and then installs nothing. Found in the images built on 2027-01-01 (`os-v1.14.0`, `os-cardputer-v1.2.0`).
- **One list for all three.** New `scripts/ensure_python_packages.sh` installs the ones that do not import and checks the import afterwards. The installer, `update_ragnar.sh` and the web update (`scripts/post_update.sh`) all run it.
- **Existing units get them with an update.** The web update only reads `requirements.txt` when that file changed, so a unit without scapy stayed without it. To fix one by hand: `sudo bash scripts/ensure_python_packages.sh`.
- **Tests:** `tests/test_ensure_python_packages.py`, 7, one of which fails when a package in `requirements.txt` is missing from the installer. Also run inside a copy of the published `os-cardputer-v1.2.0` image.

#### feat(meshtastic): a USB GPS on Ragnar is the GPS for a USB node
*branch `feature/mesh-usb-gps-switch`*

- **A switch on the Mesh Nodes page: "Ragnar's GPS for this node".** For a USB Meshtastic node with no GPS of its own: Ragnar gives it the position from its GPS, for example a USB GPS dongle on another port. Shown while a USB node is connected, off by default (the setting `meshtastic_share_gps_usb`, which until now could only be changed in the config file). `POST /api/net/mesh/usb-gps {"on": true|false}`.
- **The USB GPS starts by itself.** With the switch on, Ragnar finds and opens the USB GPS when the node is connected, also after a restart. Before, a USB GPS was only read during a wardrive or after opening the satellite view; only the CardputerZero's LoRa Cap started by itself. It looks at free USB ports only, listens once per plug-in to a board that does not name itself a GPS, and never opens the node's port or an Espressif board.
- **One reader at a time.** A wardrive and the satellite view take the GPS over, and the node gets its position from them. An unplugged GPS, or a lost node, frees the GPS port. Boot autostart and the web app now share one wardriving engine, so neither opens a GPS the other is reading.
- **Status:** `GET /api/net/mesh/status` adds `usb_share_on` and `gps_receiver` (`connected`, `has_fix`); `features` adds `usb_gps`. The tag on the page says *looking for a USB GPS*, *waiting for GPS fix*, *GPS from Ragnar* or *GPS from the phone*.
- **Tests:** `tests/test_mesh_gps_share.py` 64 (18 new), one of them from NMEA on a pseudo serial port through the real reader to the node. Page checked in Chromium at desktop and phone width. Not yet tried with a real USB GPS dongle.

#### feat(meshtastic): the phone's location for the node, from the app's switch
*branch `feature/mesh-phone-location`, with `fix/mesh-phone-gps` (2026-12-24) on top of main*

- **The phone's location has a switch of its own.** New setting `meshtastic_share_phone_gps`, off by default, which the Ragnar app's LoRa tab turns on: `POST /api/net/mesh/phone-gps {"on": true|false}`. With it on, the node on the unit and a USB node both get the phone's position (a USB node only while it has no GPS of its own switched on and no fixed position; a node reached over WiFi never). With it off, a position from the phone is never given to any node.
- **Changed for the node on this unit:** before, during a wardrive with the phone's location, the phone's position went to that node by default (`meshtastic_share_gps`, which is meant for Ragnar's own receiver). It now needs the switch above. Ragnar's own receiver is unchanged.
- **The node is given the position, not the mesh.** Ragnar sent each hand-over as a broadcast from the client, so the position went out on air at once, at full precision, every 30 s while moving and every 2 min standing still, whatever the node's own position settings. It now goes to the node's own number: the node adopts it and reports it on its own schedule (`position_broadcast_secs`, smart broadcast), cut to each channel's position precision, as the Meshtastic apps do. Checked with meshtasticd 2.7.26 in simulation: a broadcast from the client went on air twice at once; sent to the node, nothing went on air, the node set it as its own position (*Truncate phone position to channel precision 13*) and broadcast it once itself, and a second hand-over of the same place two minutes later sent nothing.
- **Also in this branch** (from `fix/mesh-phone-gps`): between drives the phone's position reaches the node on a unit with no GNSS (`WardrivingEngine.position_gps`); a USB node can have Ragnar's receiver fix too, opt-in (`meshtastic_share_gps_usb`); a node with a fixed position keeps it.
- **Status:** `GET /api/net/mesh/status` adds `gps_share`, `phone_share` (`local`, `usb`, `off`, `own_gps`, `fixed`, `pending` or `remote`), `phone_share_on`, `node_gps`, and `gps_shared.source` (`ragnar` or `phone`). `features` adds `phone_gps`.
- **Tests:** `tests/test_mesh_gps_share.py` 46 (12 new here, 15 from `fix/mesh-phone-gps`): the phone's switch for each kind of node, a receiver fix not sent under the phone's switch, the node's own GPS and fixed position, the endpoint, telling a phone fix from a receiver or a companion, and the position addressed to the node. Full suite 2759 passed, 3 skipped (rebased on #1202). End to end with the app's web build against meshtasticd in simulation (not on a real node, nothing on air).

#### fix(tls): TLS Watch v14 — QUIC ClientHellos split across Initial packets are read
*branch `feature/tls-watch-v14`*

- **Chromium's QUIC connections are seen again.** A post-quantum key share (X25519MLKEM768) pushes the ClientHello past one QUIC Initial, and Chromium cuts it into about twenty small pieces shuffled across two packets. TLS Watch read each packet on its own, so these connections produced no hello: no SNI, no JA4, no findings, and the card reported the capture as clean. Measured on a real Chromium 156 capture: main found 0 of 9 connections; this branch finds all 9, with SNI and JA4.
- **How the pieces are rejoined:**
  - per connection, keyed on the 4-tuple;
  - the keys come from the first client Initial, so a client that moves to the server's connection ID keeps decrypting, while a packet keyed to another ID completes nothing;
  - coalesced packets in one datagram are walked in turn;
  - pieces may come in any order, duplicated or overlapping.
- **From the author's v14 patch:** at a shared offset the longer piece is kept, and a handshake message declaring more than 64 KiB is rejected (the same bound as DTLS). The patch itself targets the author's standalone `tlswatch.py`, which Ragnar doesn't ship, so it was ported by hand into `tls_watch.py`.
- **Beyond the patch:**
  - a held piece that starts inside bytes that later become contiguous is joined by its tail. The author's assembler stalls on that order, which a retransmit that re-cuts the flight produces;
  - the test helper now writes QUIC v2's Initial type bits (RFC 9369); it used v1's, which mean Retry in v2.
- The CVE-2026-52346 SNI bounds check and the SNI name watch see the rejoined hello too.
- **Tests:**
  - `tls-selftest` 184 → 237 checks: assembler cases, the session builder with split, reordered, retransmitted, coalesced, Chromium-style and v2 hellos, the connection-ID cases and negative controls;
  - new `tests/test_tls_quic_split_hello.py` (5) on the Chromium capture `tests/fixtures/quic_chromium156_pq_split.pcap`: it is read in either order, neither packet alone yields it, and reading one packet at a time (the old path) finds nothing;
  - 16/16 mutations of the new code were caught by the self-test;
  - a live `do_tls_watch` on loopback with Chromium connecting reported the connection with its SNI and JA4 on this branch, and nothing on main;
  - Detector Self-Test 66 suites pass;
  - the drop's own self-test passes 768/768, and its patch turns the v13 standalone into the v14 files exactly.
  - full pytest 2731 passed, 3 skipped; 1 failed, `test_lazy_libs`, which fails on this box because AI is on with a key, as on main.
- **Not covered:** a Retry followed by a split ClientHello, and server-side splits (only the client's hello is read).
- CVE index regenerated: unchanged at 698 CVEs; the KEV catalog moved to 2026.12.31.

### 2026-12-31

#### fix(security): names from other people's devices are always shown as text
*branch `fix/escape-wifi-names`*

- **The problem:** some pages put a WiFi name into the page without escaping it, so a hostile name nearby could run code in the browser of whoever had Ragnar open. Found and reported by **Peter Wilfahrt** ([p-w](https://github.com/p-w), [pw.is](https://pw.is)), who fixed the WiFi analyzer's access point table and networks view in #1195. Thank you!
- **WiFi names, everywhere else:** the "Since last scan" labels, co-channel list, heatmap access point and survey pickers, WiFi connect list and its status message, interface buttons, the wardriving map, and the standalone WiFi setup page.
- **Other names:** Bluetooth names in the WiFi analyzer and on the wardriving map, hostnames in the host tables, and the Copy button for found passwords.
- **One set of helpers:** `ragnar_modern.js` had five versions of `escapeHtml` and two of `_esc`; the last one won and left quotes alone. There is now one of each, and both handle quotes. `escapeAttr` now also escapes for code inside a button.
- **Also fixed by this:** WiFi networks, files and shared items with an apostrophe, quote or backslash in the name now work with every button.
- **Test:** `tests/test_html_escaping.py` runs the helpers on hostile names and fails if a name is put into the page unescaped again.
- **Update recommended** for everyone who opens Ragnar's WiFi pages near networks they do not control.

#### feat(ipsec): IPsec Watch v2 — RFC 5114 groups 22/23/24, VLAN and QinQ capture, a continuous daemon
*branch `feature/ipsec-watch-v2`*

- **The RFC 5114 groups 22, 23 and 24 are flagged weak** (`WEAK-DH-GROUP-OFFERED`), with their own alert text: their prime seeds were never published, and 23/24 contain small subgroups. RFC 8247 rates 22 MUST NOT and 23/24 SHOULD NOT, and on 2026-12-30 ODNI, ONCD, NSA, CISA and NIST named all three for immediate mitigation. Group 24 no longer counts as strong. Group 22 keeps the Logjam label (CVE-2015-4000); 23 and 24 carry none, because Logjam is about small primes. A responder picking 23 or 24 after a 2048-bit offer is not reported as a downgrade.
- **Tagged and extension-header IKE is captured.** The scan's capture filter now also admits single- and double-tagged (QinQ) VLAN frames and IPv6 behind Hop-by-Hop, Routing, Fragment or Destination-Options headers. The decoder steps over up to two tags. In a live lab the same 21 frames gave 19 of 19 IKE messages on this branch, with VLAN offload on and off; main read 5 of 19.
- **Ethernet interfaces only.** libpcap has no `vlan` on raw IP, and the replay reads frames as Ethernet, so on a raw-IP modem the new filter fails and the scan would report "clean" with nothing read. The card now names the link type and asks for an Ethernet interface instead (checked live on a tun device).
- **Continuous daemon `scripts/ipsecwatch@.service`** (opt-in). It runs as `ragnar` with `CAP_NET_RAW` only, and start-up is gated on the module's self-test. Each finding is a JSON line in `/var/log/ragnar/ipsecwatch.jsonl`, a new Watchtower source, and a report is written to `/var/lib/ragnar/ipsecwatch-<iface>.json` on stop. Adapted from the author's unit: it runs as `ragnar` (the author's runs as root), findings go to the Watchtower log instead of the journal, the output is unbuffered, and the comments say how to escape a dash in the instance name.
- **Tests:**
  - module `--self-test` 15/15, `tests/test_ipsecwatch.py` 39/39;
  - in-app `ipsec` suite 9 → 16 scenarios, including the 18-frame capture matrix through a real `tcpdump`;
  - new `tests/test_ipsec_watch_ragnar.py` (7) for the scan's filter, the framing gate and the daemon log reaching Watchtower;
  - Watchtower self-test 45/45; Detector Self-Test 66 suites pass;
  - the author's bite harness caught 26/26 on a copy of the checkout, and 22/22 mutations of the Ragnar-side code were caught;
  - the unit under systemd, on a veth with frames sent from a netns, passed 5/5, with exposure 1.2;
  - full pytest 2721 passed, 3 skipped; 1 failed, `test_lazy_libs`, which fails on this box because AI is on with a key, as on main.
- **Known limits:**
  - only the cleartext opening of the handshake is read;
  - three or more VLAN tags are not decoded, and IKE behind an IPv6 Authentication Header is not captured;
  - in daemon mode the stop report's finding list and the downgrade rule's request memory have no cap.
- CVE index regenerated: unchanged at 698 CVEs; the KEV catalog moved to 2026.12.30.

#### feat(meshtastic): the node comes back after a restart
*branch `feature/meshtastic-autoconnect`*

- **A connected node stays connected across restarts.** Before, a node connected on the page or in the app was left disconnected after Ragnar restarted or the unit rebooted, until someone pressed Connect again. Ragnar now remembers Connect and connects the same way at start, retrying for about ten minutes while a USB board or meshtasticd comes up. Disconnect turns it off; Wardrift releasing a port it opened does not. Guide: [Managing the node](sdr-subghz.md#managing-the-node-and-what-ragnar-keeps).
- `GET /api/net/mesh/status` reports `autostart`.
- `meshtastic_config.py` and `meshtastic_store.py` are committed executable, as the updater makes every top-level `.py`; without it, `tests/test_file_modes.py` failed.
- **Tests:** 8 new in `tests/test_meshtastic_connect.py`, including a board that shows up late and a Disconnect while Ragnar is still trying. No test can set the unit's own flag (`tests/conftest.py`).

#### feat(meshtastic): run the node from the app; messages and history kept on the unit
*branch `feature/meshtastic-full`*

- **Settings, channels and owner** of the connected Meshtastic node can be read and changed through the API, every section the firmware has, from a schema read from its own protobuf descriptors. One bad field writes nothing. The private key never leaves the unit, and passwords come back masked. Guide: [Managing the node](sdr-subghz.md#managing-the-node-and-what-ragnar-keeps).
- **Channels:** add, edit, delete, a new random key, and share or import `meshtastic.org/e/#…` links.
- **Node actions:** favourite, ignore, remove, and ask a node for its position, telemetry or user info. The node page shows its telemetry and position history and the last traceroute.
- **Messages** carry replies and reactions, and a sent message says whether it was delivered (the recipient confirmed), sent (another node passed it on) or failed (the node's reason). `?since=` returns only what changed.
- **Kept on the unit:** messages, each node's telemetry and positions, waypoints and neighbors, in `data/meshtastic_store.json`. Before, messages were a list in memory, lost on restart, and nothing else was kept.
- **Owner writes that change nothing are skipped:** the node restarts on every owner write.
- **Text is cut at 228 bytes, not 228 characters,** so a message with å, ä, ö or emoji no longer fails as too long.
- **Tests:** `tests/test_meshtastic_full.py` (17). Also run against the Meshtastic firmware 2.7.26 in simulation (`meshtasticd -s`), three nodes, one of them two hops away: broadcast, direct message delivered by the far node's ack, replies and reactions, the settings and channel writes, a setting that restarts the node and the reconnect, traceroute with SNR per hop, position and telemetry requests, waypoints.

### 2026-12-30

#### feat: choose the speed test server; mesh ping and trace use the new engines
*branch `feature/speedtest-servers-mesh-trace`*

- **Internet Speed Test** has a server list: Automatic, the nearest servers with provider, city and distance, and a search by city or provider. The pick is remembered, and the e-paper and companion-display speed tests use it too. The result shows the distance to the server. Guide: [Speed Test](nettools.md#speed-test).
- **Automatic uses nearby servers.** `speedtest-cli` reads an old list; on the test box in Stockholm it held 10 servers, all in Frankfurt, 1,180 km away. Automatic now picks among the nearest: ping went from 37 ms to 7 ms.
- **Mesh ping** sends exactly 4 pings. Before, it kept sending until 4 replies came back or 8 seconds passed; on a test link losing half its packets it sent 5 to 8, so the loss it showed was not the loss of 4 pings. The result is green only when all 4 came back (before: when any did).
- **WiFi throughput test:** its ping had the same fault and now sends exactly 5.
- **Mesh trace route** uses the Diagnostics traceroute: names, three times per hop, whether the peer was reached, path MTU, and a reason when the trace stops. **Download** saves all of it. Guide: [Ragnar Mesh](mesh.md).

#### feat(net): Linux Guard v3 — BunkerBuster, the IPv6 conntrack port bypass (CVE-2026-157642)
*branch `feature/linux-guard-v3`*

- **Linux Guard v3:** the drop's `python/linuxguard.py` and `python/linuxguard_selftest.py`, vendored byte-identical (still v0.1.0-dev, stdlib only, never transmits). The drop is the v2 module plus one patch, `linuxguard_bunkerbuster_CVE-2026-157642.patch`; v2 with the patch applied reproduces every v3 file byte for byte.
  - **The bug, CVE-2026-157642 (BunkerBuster):** after IPv6 reassembly, vulnerable kernels point the transport header at byte 40 of the packet. With any extension header before the Fragment header, byte 40 is inside that header, so conntrack matches on bytes the attacker chose while the stack delivers to the real ports. A firewall rule that allows 443 then lets traffic to any port through. Affected since 3.13; fixed in 6.6.166, 6.12.123, 6.18.69 and 7.3.10 (mainline 7.4), with **no upstream fix listed for 5.10, 5.15 or 6.1**. Not on CISA KEV.
  - **`LNX-202` (critical, attack):** a first fragment with a header before the Fragment header, a port-keyed upper layer (TCP, UDP, DCCP, SCTP, UDP-Lite), and a fake destination port that differs from the real one and is 22, 53, 80, 123 or 443. That list is fixed in the module, so a configuration mistake cannot silence it. A chain that also passes byte 255 reports `LNX-201` as well, because the two CVEs have different fixes.
  - **`LNX-004` (low, exposure):** the same shape without a bypass port. RFC 8200 allows it, so it is off unless the daemon runs with `--bunkerbuster-posture`. Its `discriminator` says why it is not an attack.
- **Ragnar side:**
  - **The card** now names four CVEs and explains BunkerBuster. It runs the engine's default, so `LNX-004` stays off there. The capture filter needs no change: these first fragments start with an extension header, which the `ip6[6]` clause already admits.
  - **Flat detail:** the engine reports the two port pairs as nested objects, which the card's `key=value` detail would have dropped. The mapper now flattens them to `conntrack_would_read_sport` / `_dport` and `stack_delivers_to_sport` / `_dport`, next to `permitted_port_hit`, `atomic_fragment` and `also_matches_lnx201`.
  - **Tables and docs:** `LNX-004` and `LNX-202` are named, and CVE-2026-157642 is in the CVE table and the CVE index (with a description in `scripts/gen_cve_list.py`). The unit's comment documents `--bunkerbuster-posture`. A knowledge-base entry answers "Does Ragnar detect BunkerBuster?".
  - **Self-test** `linux_guard` 93 → **119** checks: the module's 94 (was 74) plus 25 adapter scenarios. The six new ones cover:
    - `LNX-202` on UDP, on an atomic TCP fragment under QinQ, and together with `LNX-201`;
    - the mapping, and both port pairs flat;
    - the card staying silent on the three `LNX-004` shapes, which the engine with the posture option reports;
    - the BunkerBuster frames added to the real `tcpdump` filter replay.
- **Module visibility matrix:** no new render came with this drop. Two counts were edited in place in the committed master and the L7 band: the header **589 → 590 CVEs detected** (76 KEV), and the Linux Guard card **3 → 4 CVEs**. Each digit was redrawn in Inter after a self-check against the original (1.85 / 3.25). Only those two boxes changed. Same geometry (2160×5728); the committed L7 band is exactly a q90 re-cut of the committed master. Token `20261230-linux-guard-v3-matrix`.
- **CVE index:** 697 named / 589 detected → **698 / 590**. KEV is unchanged at 76 (catalog 2026.12.29, downloaded again, unchanged). Linux Guard has 4 named and 4 detected.
- **Validation** (Raspberry Pi 5, ARM64):
  - **Module tiers:**
    - self-test 94/94;
    - conformance 116/116, where for CVE-2026-157642 tshark names the delivered port, never the one conntrack would read;
    - scapy cross-check 51,968/51,968, with 312 scapy divergences adjudicated by tshark, all on the module's side;
    - fuzz and scale 29/29;
    - README verifier 45/46 with `--skip-bite`; the miss is `systemd-analyze` warning about two unrelated units on this box, and both Linux Guard units verify silently on their own;
    - **bite 66/66 mutations caught** (24 of them on CVE-2026-157642), in 43 minutes, matching the README.
  - **Sealed network-namespace lab** with a real kernel peer: **11/11** in 4 of 7 runs. The other 3 failed only "tun0 reopened", each time after the sensor logged `link down; still listening` (upstream gap 1 below).
    - scapy stands in for hping3, which is not installed.
    - `LNX-202` comes off the wire with its ports intact (443 read by conntrack, 53 delivered). The 248-byte control frame, which is the `LNX-004` shape, stays silent.
    - Lab mutations: **6/6 caught**, including the removed BunkerBuster port test, each on its own check.
  - **Ragnar's own capture in that lab:**
    - `lgB` (Ethernet): all twelve codes. `LNX-202` arrived critical with `conntrack_would_read_dport=443`, `stack_delivers_to_dport=53` and `permitted_port_hit=443`. There was no `LNX-004`.
    - `tun0` (raw IP): the seven attack codes.
  - **The daemon unit** ran in a sealed network namespace with a veth and a tun in one instance, **7/7**:
    - `LNX-202` arrived with both port pairs;
    - `--bunkerbuster-posture` set in `<instance>.env` reported `LNX-004` for the legal shape only;
    - the v2 checks still pass (both link types live, the tun deleted and reopened by name);
    - `systemd-analyze security` 1.2; torn down afterwards.
  - **Not run:** the drop's systemd tier. It installs the author's unit and a dedicated system user on the host, that unit is unchanged since v2, and its recorded result predates CVE-2026-157642. Ragnar ships its own unit, which ran sealed (above).
  - **Adapter mutations: 34/34 caught.** That is v2's 25 plus nine new ones: three ways of breaking the nested-detail flattening, the CVE and code tables, posture switched on in the card, the Hop-by-Hop and DestOpts filter terms, and the replay without the new frames. The harness now mutates only inside the Linux Guard section, because Samba Guard reuses some of its lines.
  - **Suites:** Detector Self-Test 66 suites, all passing (`linux_guard` 119/119); i18n and knowledge base 496 passed.
  - **pytest:** 2631 passed, 3 skipped, 1 failed. The failure is the known one on this box, `test_lazy_libs`: AI is on with a key here, so `openai` loads at start.
  - **Rendered** in Chromium at 390 and 1000 px from the lab's live result: no page overflow, the table scrolls inside the card, `--bunkerbuster-posture` stays on one line, and the `LNX-202` row shows both port pairs.
- **Upstream gaps, still open in v3** (reported, not patched):
  1. An interface that goes down before it is removed is never reopened; the module keeps logging `link down; still listening`. This is what failed 3 of 7 lab runs.
  2. The author's unit passes `%i`, so a comma-separated set reaches the module as `eth1\x2cusb0`. The README verifier asserts `%i`. Ragnar's unit uses `%I`.
  3. The README verifier gives the bite a fixed 900 s, and the bite takes longer than that on a Pi 5.
- **Not changed:** the Ragnarmobile catalog (same route; the Linux guard card's subtitle still reads correctly) and the translation packs (the Linux Guard card has no entries in them on main either).
- **Docs:** [nettools.md › Linux Guard](nettools.md#linux-guard), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [knowledge base](knowledgebase.md), [README (root)](../README.md)

### 2026-12-29

#### feat(net): Samba Guard — passive guard for Samba file servers and domain controllers (11 CVEs); SMB & Kerberos Watch v8 — SMB session takeover; visibility matrix with Samba Guard
*branch `feature/samba-guard-smbwatch-v8`*

- **Samba Guard** (new): a passive, detection-only guard for **Samba's own code** on file servers and Samba Active Directory domain controllers. It reads SMB2/3 (445/139) with the `svcctl` and Spotlight pipes, LDAP (389/3268), Kerberos and kpasswd (88/464) and DNS (53). The engine is vendored byte-identical as `python/sambaguard.py` v0.1.0-dev (stdlib only, never transmits), with its tiers beside it, and the author's guide is [sambaguard.md](sambaguard.md). Twelve codes:
  - **CVE-2026-125632:** a `QueryServiceStatusEx` reply that leaks server memory past its 36-byte status (**SMG-001**, critical). A correctly zeroed reply marks the surface (**SMG-050**).
  - **SambaCry, CVE-2017-7494** (CISA KEV, known ransomware use), and **CVE-2023-3961:** a pipe opened on IPC$ whose name holds `/` or is `..` (**SMG-002**).
  - **CVE-2021-44142:** a client writing the `vfs_fruit` attribute `org.netatalk.Metadata` (**SMG-003**).
  - **LDAP:**
    - an oversized message length (**SMG-004**, CVE-2026-135113);
    - a client-sent ExtendedResponse (**SMG-005**, CVE-2026-125628);
    - the RootDSE netlogon search with the notification control (**SMG-006**, CVE-2026-142149).
  - **Kerberos:**
    - a TCP message declaring over 4 MiB (**SMG-007**, CVE-2026-120375);
    - a FAST armored request whose DER does not decode, which is Heimdal's bug (**SMG-008**, CVE-2022-44640).
  - **DNS:** a TSIG record larger than the whole message (**SMG-009**, CVE-2026-6949).
  - **Spotlight:** a query array whose count is below 1 (**SMG-012**, CVE-2023-34966). Spotlight in use marks that surface (**SMG-051**).
  - **SMG-002 and SMG-003 read the server's answer:** critical when it accepted the attack, high when it refused it. Every finding lists the fixed Samba releases.
- **Ragnar side:**
  - **The Samba Guard card** is in Diagnostics › L7, after Linux Guard. It has an interface (wired, USB, Wi-Fi in managed mode, tunnel or modem) and a window of 5–60 s. It uses `GET /api/net/samba-guard` and the CLI `samba-guard` / `samba-guard-selftest`.
  - **Streamed capture:** `tcpdump` writes pcap to a pipe and the frames go straight into the engine, so nothing is written to disk. The filter keeps the guard's ports plus every IPv6 frame that starts with an extension header, untagged, 802.1Q and QinQ.
  - **The result** shows how many SMB, LDAP, Kerberos and DNS messages were read and how many encrypted SMB3 sessions were seen. It also reports kernel drops and the 200,000-frame limit, with a shorter window as the remedy.
  - **Watchtower and self-test:** findings go to Watchtower (`/var/log/ragnar/samba_guard.jsonl`). The new `samba_guard` Detector Self-Test suite has 207 checks (the module's 183 plus 24 adapter scenarios).
  - **Opt-in daemon** `scripts/sambaguard@.service`: one interface or a set, unfiltered, streaming to `/var/log/ragnar/sambaguard.jsonl`. Watchtower knows both sources.
  - `run_all.sh` from the drop is `python/sambaguard_run_all.sh` here, so the next module's runner cannot collide with it in `python/`. Its two mentions in sambaguard.md follow, and that guide's link to SMB Watch points at [nettools.md › SMB Watch](nettools.md#smb-watch).
- **SMB & Kerberos Watch v8:** the engine `python/smbwatch.py` is re-vendored at v8 (byte-identical to the drop), and its new rule **V7, the SMB session takeover**, is folded in.
  - **The bug, CVE-2026-120972 (Samba) / CVE-2026-69676 (Windows):** an SMB2/3 session signs in again as a different user and keeps the original signing key. The engine holds the second SESSION_SETUP until the server answers.
  - **Three new verdicts:**
    - **`session-takeover`**: the server accepted. Critical and paged.
    - **`session-takeover-refused`**: `ACCESS_DENIED`, as a patched server answers. High and paged.
    - **`session-identity-change`**: the session became anonymous, or took a second sign-in name the wire cannot tie to the first. Medium, shown in the result only.
  - **Silent cases:** same-user refreshes, multichannel binds, refused downgrades and Kerberos second sign-ins stay silent.
  - **Reason line and result:** the reason line names both identities, the SessionId and the answer. Repeated attempts on one server fold into one finding with a count, and the result lists them as `session_swaps`.
  - **Labels and paging:** the web UI has labels and colours for the three verdicts, and an accepted takeover ranks critical in the Network Integrity Monitor. Neither CVE is on CISA KEV.
- **Module visibility matrix:** the new render adds Samba Guard to L7 (row 2, col 4). L7 grows by 150 px, so the master is now 2160×5728 and every band below L7 moved down 150 px.
  - **Fixed in the render itself (upstream):** the "active ▶" glyph, which was a box in every band, the RDMA card's 112 CVEs, and the L2 "ARP / NDP scan" pill. All seven bands were re-cut.
  - **Two stale things fixed in place:**
    - the header said 576 CVEs · 75 KEV; it now says **589 · 76**;
    - the Modbus & LoRaWAN Watch card had the pre-v4 text; its v4 lines were taken from the previous master.
  - The L7 button count goes 35 → 36. Token `20261229-samba-guard-matrix`.
- **CVE index:** 684 named / 576 detected → **697 / 589**. KEV catalog 2026.12.23 → **2026.12.29**. KEV-detected goes 75 → **76** with SambaCry, and 21 of them have known ransomware use. Samba Guard has 11 named, 11 detected, 1 on KEV; SMB / Kerberos Watch goes 5 → 7 detected.
- **Validation:**
  - **Samba Guard tiers** ran in a throwaway Ubuntu 24.04 container on this Pi 5 through `sambaguard_run_all.sh`. All match the guide:
    - self-test 183/183;
    - cross-check 42/42 against Heimdal 7.7.0's `libasn1` (built from the upstream release), tshark 4.2.2 and impacket 0.13.1;
    - replay 15/15;
    - README verifier 62/62;
    - the sealed lab 26/26 against **real Samba 4.19.5** (`4ubuntu9.12`), driven by `smbtorture` and impacket;
    - **bite 27/27 mutations caught**.
  - **Not run:** the opt-in vulnerable-build lab, which needs the Samba 4.3.8 and 4.11.6 `.deb` trees.
  - **Real-Samba capture through Ragnar's path:** the lab capture went through Ragnar's capture filter and the pcap pipe. All 581 frames were kept, and the findings matched the unfiltered replay. The benign Spotlight capture gave only SMG-051.
  - **Live scans on this box:** `wlan0` (Ethernet framing) and `tailscale0` (raw IP) were clean with no drops. `lo` is refused.
  - **SMB v8 engine tiers:**
    - self-test 333/333;
    - conformance 160/160;
    - cross-check 112/112;
    - pcap 89/89;
    - README verifier 193/193;
    - V7 bite 4/4.

    The stock network-namespace lab gives 26/30 on this IPv6 host, as it did for v7. With IPv6 off on the lab's veth and outgoing copies skipped it gives 30/30, and its sabotage self-check still fails as it should.
  - **V7 in-app, against real Samba in two containers** (client and server on their own addresses). The two builds differ only in `libsmbd-base-samba4.so.0`:
    - **patched `4ubuntu9.12`:** refused anonymous → named and user A → user B, giving `session-takeover-refused` (one high finding, two attempts, paged high).
    - **unpatched `4ubuntu9`:** accepted both and Samba's own `smb2.session.reauth2`, giving `session-takeover` (one critical finding, three attempts, paged critical).
    - **same user again:** `smb2.session.reauth1` stayed silent on both builds.
  - **In-app SMB self-test** 65/65, with 10 new V7 scenarios.
  - **Adapter mutations: 42/42 caught.** They covered the capture filter, interface and link type, finding mapping, the stream reader and runner, the module tier, and the V7 fold. The first run caught 32. The seven escapes became new scenarios: end-of-window flush and drop count in the stream runner, raw-IP streams, the ns clock, nested evidence, a refused junk stream, a module-tier floor, and the takeover's rank.
  - **The daemon unit** ran in a sealed network namespace (no addresses, no routes) on two veths in one instance:
    - `CapEff` = `cap_net_raw` only, as `ragnar`, and the per-instance options file won;
    - all eleven codes the replay traffic carries arrived on each veth (IPv4 on one, IPv6 behind an extension header on the other), and every record normalized in Watchtower;
    - `systemd-analyze security` 1.2, `verify` silent for the unit, torn down afterwards.
  - **Suites:** Detector Self-Test 66 suites, all passing; Watchtower self-test 44/44; i18n 33 passed; knowledge base 461 passed.
  - **pytest:** 2629 passed, 3 skipped, 1 failed. The failure is the known one on this box, `test_lazy_libs`: AI is on with a key here, so `openai` loads at start.
  - **Rendered** in Chromium at 390 and 1000 px from a real result: no page overflow, and the table scrolls inside the card.
- **Docs:** [nettools.md › Samba Guard](nettools.md#samba-guard) and [› SMB Watch](nettools.md#smb-watch), [sambaguard.md](sambaguard.md), [Watchtower](watchtower.md), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [knowledge base](knowledgebase.md), [README (root)](../README.md)

### 2026-12-28

#### fix: Long Bluetooth drives keep updating in the app, also after the phone was out of range
*branch `fix/ble-live-drive`*

- **What a tester saw.** On long drives over Bluetooth (Pi Zero 2 W), the Wi-Fi and Bluetooth counters and the trail in the app sometimes stopped, while the phone's own position kept moving. Stopping the drive took longer. The data was all on the unit.
- **Why.** The live map kept the link full. Every 2.5 to 3 seconds it fetched about 31 kB of Wi-Fi networks, 26 kB of Bluetooth devices and the whole track, which is about 70 kB after seven hours. The link carries some tens of kB per second. The status behind the counters waited in the same queue. After a reconnect at the edge of range, the unit also sent the answers the old connection was still owed. Nobody was waiting for them, and the airtime they took made the new requests time out too.
- **The track, a little at a time.** `/api/wardriving/track?from=N` returns only the points after the first N, plus the point before them so the app can check they line up. A WiGLE import adds points with earlier times, which shifts the later ones; the app then fetches the whole track once. Without `from` the route answers exactly as before.
- **Answers nobody waits for are not sent** (`ble_link.py`):
  - Each request can say how long the app waits (`d`). A read still queued after that is skipped, and an answer finished after it is not sent.
  - Anything else is still carried out. A Stop that waited too long still stops the drive.
  - A new hello from the same phone (same address or a new one) drops what its old connection was still owed.
  - The link's status counts them as **abandoned**.
  - Requests without `d`, from older app versions, are answered as before.
- **The app side** is in Ragnar Mobile's `fix/ble-live-drive`:
  - The track is fetched from point N, and over Bluetooth the network and device lists every 10 s instead of every 2.5 s.
  - The app says when the unit has not answered for a while.
  - A connection that has gone silent is dropped and opened again.
  - Nothing else is fetched while Stop is on its way.
- **Not covered here.** A drive that ended by itself after seven hours: only Stop (from the app, the web UI, the display or the CYD) and switching on the on-screen network diagnostic mode end a drive. A drive that ends otherwise means Ragnar restarted (power, memory, a crash). The unit's log from that time shows which.
- **Validation:**
  - `tests/test_ble_link.py` has four new tests: a late answer is not sent; a reconnect, on the same address and on a new one, drops what the old link was owed; a late read is skipped while a late POST still runs; bad `d` values mean no deadline.
  - `tests/test_wardrive_track_from.py` (6) covers the track from point N, the check point, a track shorter than asked, a point slotted in earlier, and the route in both forms.
  - Sizes measured with made-up rows in the real table layout.
  - Not tested on hardware: no Bluetooth drive was run.

#### feat: NDP Scan, the IPv6 side of ARP Scan, on the same card
*branch `feature/arp-ndp-scan`*

- **The ARP Scan card is now ARP / NDP Scan** (Network → Diagnostics → L2), with a button for each. NDP Scan lists IPv6 hosts with MAC, vendor and address type, and marks routers and duplicate addresses. Guide: [ARP / NDP Scan](arp-ndp-scan.md).
- **Export CSV** saves both results in one file. `IP, MAC, Vendor` stay first; `Protocol`, `Interface` and `Type` are added.
- **ARP Scan itself is unchanged.** The MACs it finds help the next NDP scan reach quiet hosts.
- **Engine:** `python/ndp_scan.py`, Python standard library only, also a terminal command. `GET /api/net/ndp-scan`.
- **Validation:**
  - Engine self-test 86/86; `tests/test_ndp_scan.py` 5/5.
  - Lab 31/31 on a 7.0 kernel: real hosts, radvd, ndppd as a proxy, every MAC confirmed with `ndisc6`, packets checked with tshark. It found one bug, now fixed: a host on another VLAN could forge an entry.
  - Bite: 235 of 280 mutants caught. The escapes do not change a result.
  - Lab 31/31 again on a Raspberry Pi 5 (kernel 6.18).
  - On a home Wi-Fi network from a Pi 5: 7 to 12 IPv6 devices (link-local only), each confirmed by a Neighbor Advertisement and each also found by ARP Scan.
  - The card in Chromium at 390 and 1000 px, against the lab: running ARP Scan first raised the NDP result from 6 devices to 8.
  - Route and adapter: 15 of 17 mutants caught. The two left are on Auto, which was checked by hand: an Auto ARP scan seeds an Auto NDP scan.

#### fix: Meshtastic nodes connect during a wardrive, and the page helps when no board is found
*branch `fix/meshtastic-wardrive-yield`*

- **A node plugged in during a wardrive connects.** Wardriving opened every ESP32-looking board first, and **Mesh Nodes** then refused it as "in use by wardrive-companions". It now takes over a board that never identified itself as a wardriving board, and hands it back when **Node** is switched off. HuginnESP and Piglet boards stay with wardriving.
- **A node just plugged in connects at once.** For up to 20 seconds Ragnar asks a new ESP32 board whether it is a Piglet with drives to import, and **Node** was refused as "in use by piglet-sync". The check now gives way until a Piglet has answered.
- **A node that misses the first question is asked again.** The Meshtastic library asks for the node's data once and then waits 30 seconds. A Heltec V4 sometimes missed it right after another program had used the port, and the connection failed; asking again got the answer.
- **The board's name is back** in the status label: "CP2102 (Heltec/others) ready" as soon as it is plugged in, and the model (HELTEC V4) once connected. The previous change had replaced it with "ready to connect", which looked as if no board was found.
- **No board found:** the page suggests another USB cable, as many only charge. If the USB bus shows a board without a serial port, it says so, and names `brltty` when that program is installed (it is known to take the USB chip of a Heltec V3).
- **One reader per port:** wardriving and the Meshtastic link keep a port reserved until it is really closed, in both directions.
- **Tests:** `tests/test_meshtastic_connect.py` runs the wardriving monitor against fake boards. On a Heltec V4, the real monitor and the Meshtastic link passed the board back and forth. A Heltec V3 was not available.

### 2026-12-27

#### fix: Meshtastic nodes connect, reconnect and show what they really hear
*branch `fix/meshtastic-connect`*

- **Pick the node.** **Mesh Nodes** (Network → Signal Intelligence) has a list next to **Node**: Automatic, each USB board, or **Wi-Fi address…**. With two possible boards on USB (a Heltec and a HuginnESP, say) Ragnar asked you to pick one, and the page had nowhere to do it. The choice is kept on the box, used by the map page too, and follows the board to another USB port name.
- **It reconnects by itself** after a bumped cable, a node restart or lost Wi-Fi, and only to the same board, also when another board has taken its port name.
- **Connecting is visible and can be cancelled.** A board that does not answer gets a plain message instead of "Timed out waiting for connection completion", and pressing **Node** twice no longer ends in "could not exclusively lock port".
- **"Heard" works on a node whose clock is not set.** Until a phone has synced it, a node reports no time for what it hears, and the node list lost its "last heard" for exactly the nodes that were active. Ragnar now uses its own time.
- **Last packet** shows when the mesh was last heard. After 5 quiet minutes the page says that the list is what the node has stored, and names the node's region and preset to compare with the nodes nearby.
- **A GPS receiver on USB** no longer counts as a Meshtastic node.
- **Tests:** `tests/test_meshtastic_connect.py`, and both pages driven in Chromium at 1100 and 390 px wide against a Heltec V4: connect, USB disconnect and return (back in about 3 seconds), cancel, and an address where nothing answers. The Wi-Fi path ran against the same node through a network bridge, including losing it and coming back. Of 12 code mutations, the tests caught all 12.

#### feat: Traceroute over IPv4 and IPv6 with path MTU, parallel paths and CSV export; Ping and Path MTU over IPv6
*branch `feature/netdiag-ipv6-tools`*

- **Traceroute** (Network → Diagnostics) traces over **IPv4, IPv6 or both at once**, with ICMP, UDP or TCP probes; TCP also says whether the port is open. Every probe of a trace stays on one flow, so load-balancing routers keep it on one real path. Guide: [Traceroute](traceroute.md).
- **Parallel paths** traces 16 flows and lists every router seen at each hop, with how many flows went through it. **Path MTU** names the router where the MTU drops, or the hop after which full-size packets vanish without a word (an MTU black hole). MPLS labels show when a router reports them.
- **Export CSV** saves the hops, one row per router, for each IP version traced. **Plain text** shows the classic traceroute layout.
- **Engine:** `python/trace_route.py`, Python standard library only. It is also a terminal command: `sudo python3 python/trace_route.py <target> [--both] [-P tcp] [--paths] [--mtu]`. Without raw sockets (a container without `NET_RAW`) the card uses the `traceroute` program instead.
- **Ping** gets an IP version choice (Auto, IPv4, IPv6), so both sides of a dual-stack name can be tested. A failure says why in plain words: no AAAA record, no IPv6 route from this Ragnar, DNS not answering, or a link-local address without its interface (`fe80::1%eth0`). A missed reply shows as a `no answer yet` line. Ping now sends exactly the number of probes asked for, so one lost reply out of 4 reads 25 % loss; before, it kept sending until 4 replies came back. Guide: [Ping](ping.md).
- **Path MTU over IPv6 was 20 bytes low.** The search used the IPv4 header size and floor, so a clean 1500-byte IPv6 path read as 1480 and a 1400-byte one as 1380. It now uses the 40-byte IPv6 header and the IPv6 minimum of 1280, looks a name up once and probes that one address, and says which IP version it measured.
- **Tests:**
  - Traceroute engine self-test 214/214. `tests/test_trace_route.py`, `test_ping.py` and `test_pmtu.py` 57/57.
  - The traceroute router lab (7 network namespaces, compared with the `traceroute` program) 106/106 on IPv4 and IPv6. The Ping lab 24/24. The Path MTU lab 22/22; there the old code was wrong over IPv6 in 5 of 6 cases.
  - All three cards driven in Chromium on a Raspberry Pi 5, at 1000 and 390 px wide: over IPv4 to the internet, and over IPv6 across the lab routers.
  - Of 30 code mutations, the tests caught 28. The two they missed (ping without `-O`, the route ignoring `max_hops`) were checked by the Ping lab and by hand.

#### feat: MTR Live, a continuous MTR with snapshots, IPv6 and CSV export
*branch `feature/mtr-live`*

- **Start live** on the **MTR** card (Network → Diagnostics) keeps probing every hop until you stop it. **Freeze** keeps the table as a numbered snapshot, **Resume** carries on with the same counters, **Restart** sets them back to zero and keeps the snapshots, and **Close** discards the trace. Guide: [MTR Live](mtr-live.md).
- **Freezing waits for the probes already sent,** up to about 3 seconds, so none of them is counted as loss.
- **Export CSV** saves the live table or the chosen snapshot. **Export all CSV** saves every snapshot in one file; the `view` column tells them apart, for a before-and-after comparison.
- **IPv4 and IPv6,** with ICMP, UDP or TCP 443 probes, from any local address. The one-shot **Run** gets the same choices, and the start-point list now shows this host's IPv6 addresses too.
- **Recent loss** covers each hop's last 60 probes, so a fault that starts hours into a trace stands out. **+N** marks a hop where more than one router answers, and a router that reports the target unreachable no longer hides a dead target.
- **The trace runs on the box.** Closing the page leaves it running, and reopening Diagnostics picks it up again. Up to 4 traces can be open, each keeps its last 20 snapshots, and a forgotten one freezes itself after 24 hours. A service restart clears them, so export first.
- **Terminal version:** `sudo python3 python/mtr_live.py <target>`. Keys: `f` freeze or resume, `r` restart, `e` export CSV, `q` quit. Use `-c 200 --csv file.csv` for a scripted run.
- **Active tool:** it sends probes only while a trace you started is running, and raises no alerts. It uses `mtr-packet`, which comes with `mtr-tiny` (install and update already provide it).
- **Tests:**
  - Engine self-test 160/160.
  - `tests/test_mtr_live.py` 14/14, on IPv4 and IPv6.
  - The namespace lab (real `mtr-packet` through three Linux routers) 40/40 on IPv4 and IPv6.
  - Ragnar's routes driven live: 61/61, over IPv4 to the internet and IPv6 across the lab routers.
  - Of 30 code mutations, the tests caught 29. The one they missed blanks the CSV `other_hosts` column; that column was checked by hand on both IP versions.

#### fix: devices that are gone are marked offline
*branch `fix/gone-devices-alive`*

- **A device that stopped answering stayed "alive" in the database for ever.** Every scan recorded a successful ping for each device that was not offline yet, whether it had answered or not, so its failed pings never got past one. It is now marked degraded after `network_max_failed_pings` scans in a row (15 by default), and alive again as soon as it answers.
- **Expect some devices to go offline after this update,** and an `ASSET-OFFLINE` event for each. Their ports, findings and history are kept.
- **Vulnerability scans skip devices that are offline,** as intended, so they no longer spend time on ones that left weeks ago.
- **Counted correctly:** MAC addresses in upper and lower case are one device, a device found by ping alone counts as answering, and with extra subnets a missed scan counts once.
- **Tests:** `test_gone_hosts_go_offline.py`.

#### docs: the December performance work in one table
*branch `docs/performance27`*

- **[Performance and fixes, December 2026](performance27.md)** lists every speed-up and fix from 12 PRs (#1168, #1170 to #1172 and #1178 to #1185), with the figures before and after, the board they were measured on, and the full results of every test.

#### fix: logging out no longer blocks the next login
*branch `fix/logout-hang`*

- **Logging out hung in the background.** With login enabled, the logout waited for a lock it already held. `ragnar.db` was not encrypted, and the next login never finished unlocking until Ragnar was restarted.
- **Scans go on while you are logged out,** into the current network's own database, as they do after a start before the first login.
- **Logging in while a logout is still encrypting** now waits for it, and logging out before the unlock is done keeps the encrypted copy as it is.
- **fix: a second login could bring back old data.** Logging in on another device replaced `data/ragnar.db` with the encrypted copy from the last stop or logout.
- **fix: an unlock that failed could cost the encrypted copy.** The next logout or stop encrypted the empty database made at the start over it.
- **Tests:** `test_shutdown_encryption.py` now covers login, logout and stopping in every order.

#### perf: Ragnar at its lightest on a Pi Zero 2 W, and clean stops
*branch `perf/zero-round-two`*

- **The host database keeps one connection open.** Opening one for every call made SQLite sync the SD card each time: saving one ARP scan of 31 hosts took 99 seconds on a Zero, and the first scan after a start 117. That scan now takes about 20. The journal is folded into the database file once a minute and when Ragnar stops.
- **The ping sweep asks 12 addresses at a time** instead of one. The same addresses, the same 2 second wait.
- **Starts sooner.** Unused parts of libraries, numpy, paramiko and the MQTT client load on first use, USB device names are read from sysfs instead of `udevadm`, and clearing the screen before a start no longer loads all of Ragnar.
- **Fewer writes to the SD card.** The CISA catalog of exploited vulnerabilities is fetched once a day instead of for every finding, threat data is saved once per round, and the screen's web picture is saved only when it changed.
- **Cheaper screen.** Small colour LCDs get a frame only when it changed (and every 30 s), without numpy, and icons and characters are scaled once. The picture is pixel for pixel the same.
- **Forced memory clean-ups cost less.** Above 55 % memory use Ragnar forces a garbage collection every few minutes. That walked every object and pulled the whole program back in from swap: use rose by 7 to 20 points each time. What the start created is now left out of collections, and freed memory goes back to the system: the rise was 5 to 7 points in a 94 minute run, which ended at 187 MB instead of 211.
- **`nmcli` answers are shared for up to a minute.** A network change still discards them at once.
- **All of the web page's files are sent compressed:** 1.1 MB instead of 3.7 MB for the first load. Flask's own handler answered the `/web/...` addresses before the compression added on 2026-12-26 was reached, so that covered only the page itself and a few files.
- **The ZAP status page answers at once** when ZAP is not running, instead of after 2 seconds.
- **Ragnar stops cleanly within systemd's 5 seconds.** On a Zero every stop ended in a kill, before the database was closed or, with login enabled, encrypted. The Wi-Fi monitor now wakes up when asked to stop, and a running scan no longer holds up the exit.
- **fix: stopping could wipe the encrypted database.** With login enabled it is encrypted by the stop handler and again at exit. If a background thread had created a new, empty `data/ragnar.db` in between, the second time replaced the real data. It is now encrypted once.
- **fix: thread pools on boxes with a screen.** The main thread ended after the start, and Python 3.14 then refuses new thread pools ("cannot schedule new futures after interpreter shutdown"). It now stays.
- **fix: false "Background ARP scan thread appears stuck!" warnings.** The limit was as long as the scan interval.
- **Tests:** `test_db_connection.py`, `test_ping_sweep.py`, `test_quick_stop.py`, `test_main_thread_stays.py`, `test_shutdown_encryption.py`, `test_lcd_frames.py`, `test_netkb_batch.py`, `test_usb_strings.py`, `test_wipe_epd.py` and `test_zap_status_quick.py`, plus cases in `test_lazy_libs.py`, `test_lcd_color.py`, `test_netquery.py`, `test_quick_wins.py` and `test_threat_enrichment_saves.py`.

#### perf: less memory and no more timeouts on a Pi Zero 2 W
*branch `perf/zero-memory-and-updates`*

- **pandas stays out of memory on boards with a screen.** The display read a few small CSV files with it every 5 seconds, so it was always loaded there: more than 40 MB on a board with 416 MB. The activity log no longer loads it either.
- **Memory pools are capped on boards under 2 GB**, so Ragnar's threads do not each hold on to freed memory.
- **The screen no longer hangs on a long word.** A word wider than the space next to the character, such as "vulnerabilities." on a 128x128 LCD HAT, put the display in an endless loop: the screen froze, one CPU core stayed busy and memory kept growing until Ragnar was restarted. Such a word is now split over lines.
- **Threat intelligence saves once per round instead of after every finding**, and replaces its file in one step. A restart during a save used to cut the file off, and every finding had to be processed again.
- **Handing git files back to their owner takes one quick command.** It took over 20 s in a busy Ragnar on a Zero, on every check that downloaded something.
- **The OS package list is worked out in the background.** Opening Config no longer waits for `apt list`, which took over 3 minutes on a busy Zero and then failed. The last known list is shown meanwhile and is kept across restarts.
- **A repeat Ragnar update check runs no git at all** until a commit, fetch or update changes something. A slow connection to GitHub gets 90 seconds instead of 30.
- **Tests:** `tests/test_wrap_text.py`, `tests/test_threat_enrichment_saves.py` and `tests/test_display_status_files.py`, plus cases in `test_os_updates.py`, `test_git_updater.py` and `test_lazy_libs.py`.

#### fix: resetting the vulnerability scan history always failed
*branch `fix/scan-history-reset`*

- **`POST /api/vulnerability-scan/history/reset` works.** It looked for a scanner object that nothing ever set, so it answered "Vulnerability scanner not initialized", and `GET /api/vulnerability-scan/history` always reported zero devices.
- **A reset is no longer undone.** The background scanner and each manual scan kept their own copy of the history, and the last one to save overwrote the others. They now all read the file's latest contents, including after Ragnar moves to another network.
- A blank address is refused instead of resetting every device.
- **Tests:** `tests/test_scan_history_reset.py`.

### 2026-12-26

#### perf: quicker Ragnar update checks and OS package runs
*branch `perf/shared-network-queries`*

- **Checking for a Ragnar update asks before it downloads.** It asks GitHub for the branch's latest commit, and fetches that branch only when it has moved. Each check used to fetch every branch and tag. Open dashboard tabs share one answer for 4 minutes, and Config shows the last answer while it checks again. Repairs of damaged git data still run when a download is needed.
- **OS package runs plan less.** Working out an upgrade is apt's slowest step on a small board. A repeat check reuses the held-back analysis until the package lists, the installed packages or apt's settings change. An upgrade within 15 minutes of a check uses the lists that check downloaded, and Upgrade All takes the held-back list from its own plan.
- **Active scans wait during an OS package run**, as they do while wardriving, and resume when it ends.
- The manual page index is rebuilt by the daily `man-db.timer` instead of during each install, on systems with that timer enabled.
- **Tests:** `tests/test_git_updater.py` and `tests/test_os_updates.py`.

#### perf: the status loops share nmcli, ip and iw answers instead of asking each time
*branch `perf/shared-network-queries`*

- **Far fewer `nmcli`, `ip` and `iw` runs.** The Wi-Fi monitor, the main loop and the dashboard broadcast each asked the same questions every few seconds. `netquery.py` now gives them one shared answer.
- **Network changes still show up at once.** The kernel reports link, address and route changes, and a report discards every kept answer. While Ragnar itself is connecting, scanning or starting its access point, nothing is reused. Changes the kernel does not report, such as an edited Wi-Fi profile, are picked up within 20 seconds.
- Interface addresses come from one `ip` listing instead of one run per interface.
- **Tests:** `tests/test_netquery.py`.

#### perf: vulnerability scans save findings once per host instead of twice per finding
*branch `perf/batch-finding-saves`*

- **Far fewer SD-card writes during vulnerability scans.** Every finding rewrote all three network-intelligence files, twice. With 1.3 MB of findings on file, a scan that added 616 of them wrote about 1.6 GB. The files are now written once per host, and every 10 s during a long one, so a power cut loses at most about 10 s of findings. Resolving timed-out findings is batched the same way. The dashboard reads them from memory and shows them as before.
- The files are encoded before any of them is opened, so a failed save no longer leaves one truncated, and two threads no longer write them at the same time.
- **Tests:** `tests/test_finding_batch_saves.py`.

#### fix: the console read every log file whole, using hundreds of MB per refresh
*branch `fix/log-tail-memory`*

- **`/api/logs` reads only the end of each log.** While the console is on screen the page asks for logs every 5 seconds, and each request loaded every recent log file completely to keep its last 10 or 20 lines. A 281 MB `nmap.log` alone took about 420 MB and 5 s per request on a Pi 5. The live console feed, the debug page and the kiosk log check had the same pattern and are fixed too.
- The Nuclei progress check counts findings without loading the results file.
- **Tests:** `tests/test_log_tail.py`.

#### perf: faster start and about half the startup memory, compressed web pages, cheaper logging
*branch `perf/startup-and-quick-wins`*

- **Heavy libraries load when first needed.** scapy, pandas, openai and sqlalchemy were imported at every start, used or not. On the dev box (Pi 5, warm files) startup went from 221 MB and about 13 s to 116 MB and about 4.5 s. Not yet measured on a Pi Zero 2 W.
  - Boards with about 2 GB of RAM or more load scapy and pandas in the background 20 s after the web server starts, so first use is not slower there. Smaller boards load each one on first use, so the first tool that needs it takes longer, once per start.
  - Any first import of scapy loads all of its protocol decoders (`lazy_libs.py`). Several watchers import only a part of it, which would otherwise decode captures as raw bytes without an error.
  - The scanner's live-status counts use the csv module instead of pandas, with the same results.
- **The web UI's files are sent compressed** and kept compressed in memory. (At first this reached only the page itself and a few files; the rest followed on 2026-12-27.)
- **`update_stats` no longer counts the whole scan history.** It ran on every dashboard update and ignored the answer.
- **Service logs are plain text.** Colour formatting cost about 2.6 ms a line and wrapped messages at 80 columns in the journal. A terminal still gets colour, and the files in `data/logs` are unchanged.
- **`nmap.log` is rotated** at 10 MB with two older files kept. An existing larger file becomes `nmap.log.1` and is dropped after two more rotations.
- **Tests:** `tests/test_lazy_libs.py` and `tests/test_quick_wins.py`.

#### feat(net): SMB and Kerberos Watch v7 — secretsdump's hive copy is also caught in System32\ (impacket before 0.11)
*branch `feature/smb-kerberos-watch-v7`*

- **SMB and Kerberos Watch v7:** `python/smbwatch.py` is refreshed, byte-identical to the drop; the harness tiers stay in the drop. No new rule or CVE (the CVE index is unchanged: 684 named, 576 detected, KEV 75).
- **F1 now reads both folders secretsdump has used for its hive copy.** impacket before 0.11 saved the registry hive with a bare file name, which lands in `System32`, and read it back as `System32\<8 letters>.tmp`; 0.11 moved the copy to `Temp\`. v6 matched only `Temp\`, so every older client went unseen. The pattern is now `Temp\` or `System32\` + 8 ASCII letters + `.tmp` on `ADMIN$` / `C$`: high when read, critical when read and then deleted. Only the registry method moved (the shadow-copy method used `Temp\` in both). The author measured no extra false positives over 10,500 names. A digit still disqualifies, and a deeper path or another length stays silent.
- **Ragnar side:**
  - **No capture or verdict change.** F1 already sets the `credential-dump` verdict.
  - **SMB self-test: 51 → 55 scenarios.** The new legs:
    - the `System32` copy read (high, share resolved as `admin$`);
    - read and then deleted (critical, `credential-dump`);
    - look-alikes silent: a digit in the name, `kernel32.dll`, 9 letters, `System32\drivers\…`, `SysWOW64\…`, a `.tmp.log` suffix;
    - the read-and-delete sequence over IPv6.
  - The adapter comment, the card text and [nettools.md › SMB Watch](nettools.md#smb-watch) say `Temp\` or `System32\`. No JS change.
- **Validation** (Pi 5, aarch64, Python 3.13.5, IPv6 enabled):
  - **Drop tiers**, as root in a scratch venv with impacket, pyasn1 and pyroute2: self-test 276/276, conformance 132/132, cross-check 83/83, pcap bridge 87/87, README verifier 187/187. Tiers 2–5 each catch their own sabotage.
  - **netns lab:** as shipped, 25/29 on this Pi; with two harness fixes, **29/29** and its sabotage caught (see upstream notes). The four failures came from the host's own IPv6 and LLDP frames, not the sensor.
  - **Ragnar adapter:** 55/55, and **6/6 Ragnar-side mutations caught** (the `System32` branch removed, digits allowed, the length widened to 8–9, the end anchor dropped, the pattern widened to `SysWOW64`, the path depth ignored). A seventh, making the pattern case-sensitive, changes nothing: the engine lowercases every path before matching. The end-anchor and `SysWOW64` mutants pass the drop's own self-test; only Ragnar's look-alike scenario catches them.
  - Detector Self-Test as root: 65 suites, all passing. pytest: 2301 passed, 2 skipped, 0 failed. Knowledgebase test 443/443.
- **Upstream notes** (for the module author):
  - **netns lab on a host with IPv6 enabled:** both veth ends get a link-local address the moment they come up, so the kernel sends DAD and MLD frames and adds an `ff00::/8` route on the sensor's interface. That fails "no addresses", "no routes" and both passivity checks. The lab silences autoconfiguration in the sensor only after the link is up, and never on the host end. The fix used here: `disable_ipv6=1` on the sensor's interface before it comes up. AF_PACKET still sees every IPv6 frame, and the live IPv6 extension-header check passes.
  - **The passivity counter also counts what the host sends.** It takes every frame on the host end of the veth, so the host's own frames (here lldpd's LLDP) count as the sensor's. The fix used here: skip `PACKET_OUTGOING`, so only frames arriving from the namespace count.
  - **The self-test leaves two F1 regressions uncaught:** it still passes with the end anchor removed or `SysWOW64` added to the pattern. A suffix look-alike (`System32\ABCDefgh.tmp.log`) and a sibling folder would pin both.
- **The bite for HTTP Watch v27** (PR #1176) finished clean: **547/547** caught, the figure the drop's README states.

#### feat(net): HTTP Watch v27 — HTTP-137 AI pentest test canaries (Pentest-Swarm-AI, RedAmon, BugTraceAI); HTTP-109 names AntiFox, RedAmon, BugTraceAI and CyberStrike
*branch `feature/http-watch-v27`*

- **HTTP Watch v27:** `python/httpwatch.py` and `python/httpwatch_selftest.py` are refreshed; the harness tiers, lab and oracles stay in the drop. **90 → 91 codes**, no new CVE (the CVE index is unchanged: 684 named, 576 detected, KEV 75).
  - **Main's one-line fix to the vendored engine is kept:** `Set` in the `typing` import (added in #1171). Upstream still leaves it out, so the vendored file differs from the drop by that line.
- **HTTP-137 AI pentest test canaries** (tier T, high, exact, no CVE). A canary is a tool's own fixed test value, sent to see whether a server reflects or trusts it. Three frameworks ship theirs as constants:
  - **Pentest-Swarm-AI:** `evil.pentestswarm.invalid` as `Origin` (`https://…`) or as a host-override header, and three query values (`https://evil.pentestswarm.invalid/pstest`, `pstest"><x-ps-reflect>`, and `pstest` + CRLF + `X-Pentestswarm-CRLF: injected`);
  - **RedAmon:** `rdmn<10 lower-case hex>.redamon-poc.invalid` as a host-override header, or `Forwarded: host=<that name>;proto=https`;
  - **BugTraceAI:** the query values `https://evil.bugtraceai.test/redirect-probe` and `pp_bugtrace_12345`.

  The host names sit under `.invalid` and `.test`, reserved domains that never resolve. Only a whole value matches: a header value after whitespace trimming, or a query parameter's value after one percent-decode. A longer name, another letter case, a canary quoted in a sentence or used as a parameter name stay silent. Any of eight host-override headers carries either tool's name. Bodies are not read. It shares the tier T latch (one finding per client, server and port per hour).
- **HTTP-109 gains seven product tokens and one comment form:** AntiFox (`antifox-enrich`, an open-source ARTEX fork used in real intrusions; it renamed the token, so ARTEX's row did not cover it), RedAmon (`RedAmon-AISurfaceRecon`, `RedAmon-CachePoison`, or a whole `redamon/<ver>` / `redamon-jsrecon/<ver>` comment element), BugTraceAI (four tokens) and CyberStrike (`cyberstrike`; a different tool from CyberStrikeAI, which keeps HTTP-111/112).
- **Ragnar side:**
  - **No capture, port or fold-key change.** The new rules ride the existing tier T path and row key.
  - **Row notes** (server reasons and card): for HTTP-137, which tool sent its canary in which header or query value, what a canary is for, and that these tools are also used for authorised testing, so a hit means the tool is in use, not proof of a breach. For AntiFox's HTTP-109 row, that it is an ARTEX fork used in real intrusions. JS cache-bust `20261226-http-watch-v27`.
  - **HTTP self-test: 256 → 263 scenarios.** The new legs:
    - each tool's canary as `Origin`, as a host-override header with trailing whitespace, as `X-Original-Host`, as a `Forwarded` pair and as a query value (percent-encoded beside another parameter, the encoded CRLF probe, and over IPv6);
    - silent for a longer name, upper case, an `http` Origin, `Referer`, 9 hex digits, upper-case hex, an extra `Forwarded` parameter, bare `pstest`, a quoted canary, a nameless token, a canary as a parameter name and a longer redirect URL;
    - one finding per source and destination, the rest counted;
    - over h2c, a host-override canary with a trailing space (HPACK passes the value untouched, so the trim is the rule's own) and a query canary in `:path`;
    - the new HTTP-109 rows each named (AntiFox, both RedAmon tokens and its comment form, two BugTraceAI tokens, CyberStrike); a comment with no version, a RedAmon name inside a longer comment and CyberStrikeAI's webshell User-Agent are not taken for them;
    - a pcap leg with BugTraceAI's redirect probe and AntiFox's User-Agent over IPv4 and a RedAmon canary over IPv6 behind a Hop-by-Hop header on 8080, which also checks the reason text.

    `catalog_shape` pins 91 codes, with HTTP-137 high in tier T and no CVE.
  - The header docstring, card text (a v27 sentence, 91 codes), [nettools.md › HTTP Watch](nettools.md#http-watch) and CREDITS name the new tools.
- **Validation** (Pi 5, aarch64, Python 3.13.5, IPv6 enabled):
  - **Drop tiers:**
    - self-test 5164/5164;
    - conformance 1650/1650. The README says 1556; this box has more oracles, the same +94 as before;
    - dual-stack parity 1306/1306;
    - cross-check, run as root: **1850/1850** with 21 skipped (the same skip set as v26). The v23 Z2 python-oracledb check passed this time; it depends on whether two TNS packets coalesce (see upstream notes);
    - README verifier 1410/1413. Two misses are the conformance and cross-check counts. The third is the missing oracle file (see upstream notes); with v26's copy restored, the tiers above ran in full.
  - **Lab** (sealed namespace, veth, kernel BPF), with the capture given 8 s to start and the sink's IPv6 bind fixed: **89/89**, 86/86 codes over IPv4 and over IPv6 on the real veth. As shipped: 54/55 with 1 skipped, and only 71 of 86 codes on IPv4; the IPv6 leg fell back to a synthesised capture (see upstream notes).
  - **Bite:** still running when this PR opened (bite-after-PR). The result goes in the next HTTP Watch release entry, or in a patch PR if anything escapes.
  - **Ragnar adapter:** 262/262, and **20/20 Ragnar-side mutations caught**:
    - a header canary matched as a prefix, case-folded, or not trimmed (over h2c);
    - the Origin canary not read, and `X-Original-Host` dropped from the header set;
    - RedAmon's `Forwarded` pair matched with a search, its hex run widened to 9–10, or matched case-insensitively;
    - the query value not percent-decoded, and BugTraceAI's canary attributed to Pentest-Swarm-AI;
    - HTTP-137 left out of the tier T latch, raised to critical, moved out of tier T, or not wired in;
    - AntiFox's row removed, RedAmon's comment version made optional or matched with a search, CyberStrike named as CyberStrikeAI;
    - the HTTP-137 note always saying "query value", and the AntiFox note never shown.

    One mutant (no trim) first passed: the HTTP/1.1 parser already trims header values, so the trailing-space case only proves the rule's own trim over h2c. The h2c scenario above was added for it.
  - **Live check** on `lo` through `_http_capture` with real tcpdump: curl sent each canary to a loopback stand-in (a host-override header over IPv4, the redirect probe over IPv6, RedAmon's name over h2c, its `Forwarded` pair) and the AntiFox and BugTraceAI User-Agents. All six were reported with the right tool and carrier, and five look-alikes sent to their own server (a longer name, upper case, an extra `Forwarded` parameter, a quoted canary, a RedAmon mention with no version) stayed silent.
  - Detector Self-Test as root: 65 suites, all passing (HTTP 263/263). pytest: 2301 passed, 2 skipped, 0 failed. Knowledgebase test 443/443.
  - **Card render** (headless Chromium, a real `do_http_watch` result): the six rows and their notes fit at 1000 px; at 390 px each finding stacks as a card, with no page overflow.
- **Upstream notes** (for the module author):
  - **The drop leaves out `oracles/upload_progress_probe.py`.** v26 shipped it, and the v27 README, the README verifier (`the module carries the oracles the README cites`) and the cross-check's PHP upload-progress test still cite it.
  - `Set` is still missing from the `typing` import in `httpwatch.py` (see above).
  - **The lab's start-up race is still there.** The traffic starts 2 s after the capture, which is too soon on a loaded box: here the first 15 IPv4 codes were lost (HTTP-001..009, 011, 020..022, 041, 043). Given 8 s, all 86 are seen. The IPv6 sink also binds without `IPV6_V6ONLY`, so the lab concludes the host has no IPv6 stack and falls back to a synthesised capture; with the bind fixed, IPv6 runs on the real veth.
  - **The Ethernet padding bug is still in `httpwatch.dissect_packet`:** a padded bare ACK ahead of the request still silences it in `--pcap` mode (rechecked on v27 with a BugTraceAI canary: plain capture HTTP-137, padded none). Ragnar strips the padding before the engine, so Ragnar is not affected.
  - The cross-check's Z2 python-oracledb check slices one raw `recv()`, so it passes or crashes depending on whether CONNECT and DATA coalesce. It passed here this time and failed 3/3 on v26.
- **RDMA Watch v4 bite** (PR #1175, owed from that entry): the bite (`--fast` mode) caught 850/967, so 117 escaped. Run against the full self-test, 2 of those fail it; the other 115 pass all 4297 checks. Replayed over the drop's 1360 capture sets and fixtures, comparing every finding and counter:
  - **1** loses RDMA-002 on 84 sets (`_nvme_cmd`: `c.tcp and len(data) >= 512` turned into `or`). The drop's self-test misses it; **Ragnar's `rdma` suite catches it**;
  - **5** change only a finding's evidence (two in `_m_nfs`, the iWARP CRC check in `_fpdus`, one in `_pdu_6`);
  - **2** change only internal counters (`_fpdus`, `_nvme_pdus`);
  - **107** change nothing on any available traffic.

  No Ragnar change is needed. Upstream notes: the bite uses `--fast`, which hides the full self-test's verdict; the RDMA-002 and evidence gaps above; and the RDMA self-test leaves one temporary directory behind per passing run.

### 2026-12-25

#### feat(net): RDMA Watch — a passive monitor for storage and GPU networks (RoCE, iWARP, NVMe over TCP, FCoE; 110 codes, 112 CVEs); LLDP Watch v4 (NVIDIA Cumulus Linux, CVE-2026-24184); visibility matrix refreshed
*branch `feature/rdma-watch`*

- **RDMA Watch v4** (new; module 0.4.0-dev, Python standard library only):
  - **Vendored, byte-identical to the drop:** `python/rdmawatch.py`, `rdmawatch_selftest.py`, `rdmawatch_samples.py`, `rdmawatch_bpf.py`, `rdmawatch_fixtures.xz` and `rdmawatch_xcheck.py`, plus `scripts/rdmawatch@.service` and `scripts/rdmawatch.conf.example`.
  - **Docs:** the module's README is `docs/rdmawatch.md`, with an "In Ragnar" section added at the end.
  - **Kept with the module's build:** the lab, bite, fuzz and README-verifier files.
  - **What it reads:**
    - **Transports:** RoCEv2 (UDP 4791, IPv4 and IPv6), RoCEv1 (EtherType `0x8915`), iWARP on any TCP port, NVMe over TCP, and FCoE with FIP. Up to two VLAN tags.
    - **On top of them:** NVMe-oF, NFS over RDMA, iSER, SRP, SMB Direct, RDS, SMC-R and RTRS / RNBD.
  - **What it reports (110 codes):**
    - **CVE shapes:** 112 CVEs in the Linux kernel's Soft-RoCE, Soft-iWARP, NVMe target, SMB Direct, SMC-R, RTRS and FCoE code, and in the FreeBSD NVMe target.
    - **RDMA abuse:** memory-key guessing, handshake floods, forged disconnects, a rogue FCoE switch, a stolen FCoE port name.
    - **Weak setup:** storage sessions accepted with no authentication, and RoCEv1 in use.
    - **On each finding:** its confidence (`confirmed-shape`, `behavioural`, `bad-checksum` or `observed`) and the upstream kernel versions that carry the fix.
  - **Why v4 and not v3:** the v3 link was dead (MEGA answered "not found" twice). v4's README lists SMC-R and RTRS / RNBD as new in 0.4.0, so v4 replaces v3.
- **Ragnar side:**
  - **Card:** Network → Diagnostics → L4 Transport → **RDMA Watch**.
    - **Controls:** an interface picker and a 5–65 s window.
    - **Results:** the verdict, the protocols seen with their counts, and one row per code, source and destination, with a count, the confidence and the CVEs.
    - **Fixed-in versions:** behind a "fixed in" toggle, one line per CVE.
    - **On a phone:** the table scrolls in its own box.
    - **Cache-bust:** `20261225-rdma-watch`.
  - **Verdicts:**
    - The ladder: `attack` (a confirmed shape) > `suspicious` (behavioural or bad-checksum findings only) > `exposure` (posture only) > `clean` > `no-traffic`.
    - `attack` pages in the Network Integrity Monitor, which now runs this scan in its rotation on the capture interface.
  - **Capture:**
    - One `tcpdump` window with the engine's own filter, full snaplen, both directions (some rules compare a request with its answer), promiscuous.
    - It stops at 20,000 packets or 32 MiB, whichever comes first. Storage links are fast, and /tmp is in memory.
    - A file that overshot the budget between two checks is cut back to it.
    - The card reports a cap that was hit and the kernel's dropped count.
  - **API and CLI:** `GET /api/net/rdma-watch`, and `python3 network_diagnostics.py rdma-watch` with `--pcap` replay.
  - **Watchtower:**
    - Live scans append MEDIUM and higher findings to `rdma_watch.jsonl`.
    - The opt-in `rdmawatch@<iface>` daemon's `rdmawatch.jsonl` is a second source.
    - The Watchtower self-test has two new checks (42/42).
  - **Detector Self-Test:** new suite `rdma`, 21 scenarios, about 2.4 s. Detector Self-Test now has 65 suites.
  - **CVE index:**
    - Named 570 → **684**, detected 463 → **576**. RDMA Watch is 112 named / 112 detected.
    - KEV is unchanged at 75 (catalog 2026.12.23).
    - `scripts/gen_cve_list.py` maps the new files and the `_rdma` / `do_rdma` names to RDMA Watch.
  - **Docs:**
    - `docs/nettools.md`: index row and section.
    - `docs/watchtower.md`, and `docs/testing-tiers.md` (the tshark cross-check file).
    - `docs/CREDITS.md`: counts, a storage-fabric section, the LLDP entry and the new context CVE.
    - The README's CVE count.
    - A knowledgebase Q&A.
- **LLDP Watch v4:**
  - **Refreshed, byte-identical to the drop:** `python/lldpwatch.py`, `lldpwatch_frames.py` and `lldpwatch_conformance.py`. The scapy and DCBX cross-checks are unchanged.
  - **New `LLDP-035` (`SCREEN_CUMULUS_LLDPD`, notice):**
    - The product: NVIDIA Cumulus Linux ships an lldpd-derived LLDP daemon. **CVE-2026-24184** (NVIDIA bulletin 5817) is a crafted-frame buffer overflow in that daemon.
    - Why it needs its own rule: a Cumulus box advertises "Cumulus Linux", never "lldpd", so the lldpd screen (`LLDP-022`) never matched it.
    - What stays out: NVOS, Onyx and a stock lldpd advert do not match.
  - **Totals:** 41 codes (16 screening / 21 structural / 4 abuse), 31 CVEs, fourteen families.
  - **CVE-2026-24185** (NVOS, an SSH flaw in the same bulletin) is named only as a negative in the conformance tier, so it is context in the index.
  - **Ragnar side:** the `_lldp_selftest` counts, the card text and `docs/nettools.md` (the Cumulus row, Class B 16 codes, and the single-floor limit the module documents for the GA and LTS fix lines).
- **Visibility matrix:**
  - **The render:** 2160×5578, with the RDMA Watch card in L4 and an "also reaching L2" RDMA card in L2 (RoCEv1 and FCoE are raw Ethertypes).
  - **Stale counts in the render, fixed:**
    - Header 451 → **576** CVEs and 71 → **75** KEV.
    - The HTTP Watch card ("71 CVEs · 37 KEV"), the Modbus v4 text and Cert Watch ("6 CVEs") carried older text, so they were restored from the committed master.
    - DNS Doctor footnote 41 → **42** CVEs.
    - LLDP card 40 → **41** codes and 30 → **31** CVEs.
  - **L5 band, a bug already on main:** it was cut too short and stretched to 1400×256, so its text was squashed and the reach-card row was cut off. It is now cut to scale with the whole row.
  - **Bands re-cut:** L7, L5, L4 and L2. L1, L3 and L6 keep their committed bytes. 16 cache-busts → `20261225-rdma-watch-matrix`.
- **Validation** (Raspberry Pi 5, Python 3.13.5, kernel 6.18.65, tcpdump 4.99.5 / libpcap 1.10.5, tshark 4.4.19):
  - **RDMA drop tiers:**
    - Self-test 4297/4297 (88 s); `--fast` 2205/2205.
    - README verifier 285/285 on the drop, and 282/285 on `docs/rdmawatch.md`. The three misses are the lab, bite and fuzz files, which Ragnar does not ship.
    - tshark cross-check 111/111.
    - Fuzz 200,000 frames (seed 7) and 2,000,000 frames (seed 11): no exception, 0 unreadable, and the TCP table held at its 16,384 cap.
    - Sealed lab (root; the sensor on its own packet socket in a sealed namespace): **495/495**, 0 runs with kernel drops, 2491 s.
    - Bite: **850 of 967** mutants caught (73 min, the self-test's `--fast` mode, two at a time). 117 escaped: 74 boundary flips (`<` / `<=` and the like) and 43 inverted conditions, mostly in the iWARP, NVMe over TCP, MPA, NFS and FIP code. Each is a change to the engine that the drop's tests do not notice; the shipped engine is unchanged. Each escape is being run against the full self-test and replayed through the 1344-set corpus; that result and the upstream note go in the next release entry.
  - **Corpus** (1344 capture sets built from the samples):
    - 0 mismatches against the baseline.
    - Ethernet padding with zero filler, non-zero filler, or zero filler plus FCS changes nothing.
    - 6965 padded bare ACKs inserted change nothing.
    - A replay through the engine's `tcpdump` filter changes nothing.
  - **Ragnar side:**
    - **Suite `rdma`:** 21/21.
    - **Adapter breakages:** 17/17 caught. The first version of the suite caught 6, so I added checks for the exact grading, the summary rows, an engine error and a lost segment.
    - **Live netns rig (15/15)**, through the real `tcpdump`:
      - The attack mix gives the same codes as the offline replay.
      - An IPv6 source and an FCoE MAC source are read.
      - 8 Watchtower records are written.
      - A clean session gives `clean`, and silence gives `no-traffic`.
      - The 20,000-packet cap and the 32 MiB budget both stop the window.
      - An unknown interface is refused, and no temp pcap is left.
    - **Card render** at 390 and 1000 px: no page overflow; the table fits at 1000 px.
  - **LLDP v4:**
    - Conformance 2630/2630, scapy cross-check 340/340, DCBX cross-check 130/130, README verifier 583/583.
    - Sealed lab: 128 ok / 0 failed, with 69/69 fixtures live (with the canary retry below).
    - Suite `lldp` 51/51.
  - **Suites:** Detector Self-Test 65 suites, all passing (4436/4436 scenarios, 87 s, as root); Watchtower 42/42; knowledgebase 443 passed; pytest 2301 passed, 2 skipped, 0 failed.
- **Upstream notes** (reported; the vendored engines are unchanged):
  - **RDMA self-test:** each run leaves a `tempfile.mkdtemp()` directory in /tmp.
  - **RDMA lab:** it leaves each job's sensor output file in /tmp (495 files per run) and an empty directory.
  - **RDMA README:** it says the module has not been run on a Raspberry Pi. It now has, on a Pi 5: every tier above.
  - **RDMA fuzz harness:** it peaks at 317 MB at 2,000,000 frames, most of it the harness's own frame list.
  - **LLDP lab, the canary:** later phases wait a fixed 1 s and replay the canary once. On this box the sniffer was not always ready ("sniffer not ready for the FP gate"). A copy that retries the canary passes.
  - **LLDP lab, the seal check:** it also fails once tunnel modules are loaded, because every new namespace then gets fallback `gre0` / `sit0` devices. Setting `net.core.fb_tunnels_only_for_init_net=1` for the run avoids it.

#### fix(ci): GitHub Pages deploys from `main` only
*branch `fix/pages-deploy-main-only`*

- **The Pages deploy workflow** (`build-rusense-flasher.yml`, the ESP32 flasher at pierregode.github.io/Ragnar) no longer lists the `View` branch as a trigger. That branch is gone, so `main` is the only branch it runs on.
- **Repository settings, changed alongside this PR:**
  - The Pages source now says `main` instead of the missing `View`. The site is still deployed by the workflow; that setting was a leftover the workflow deploy ignores.
  - The `github-pages` environment allowed deploys from `View`, `2623` and `Ragnar-piglet-coordinator`, none of which exists. Those rules are removed, so only `main` can deploy.
  - The reviewer approval on each deploy is unchanged.

#### fix(net): Cert Watch v8 — certificates no longer lost behind Ethernet padding, and a server certificate that cannot be read is reported (`LEAF_UNPARSEABLE`; `cert-unreadable` on the card); the HTTP, Modbus and LoRaWAN scans strip the same padding
*branch `feature/cert-watch-v8`*

- **Cert Watch v8** (the passive certificate daemon): `python/certwatch.py` and `python/certwatch_selftest.py` are refreshed, and the drop's documentation verifier is vendored as `python/certwatch_readme_verify.py`; all three are byte-identical to the drop. `docs/certwatch.md` is the drop's page, which is main's page with the new sections, plus Ragnar's own section updated. No CVE change: the index stays at 570 named, 463 detected.
- **Engine fixes:**
  - **Ethernet padding.** Ethernet pads a short frame to 60 bytes. scapy hands that filler to the TLS parser as data, so a bare IPv4 ACK with no TCP options made the parser decide the direction was "not TLS" and stop following it. The certificate was lost, or the SNI and `NAME_MISMATCH` with it. Windows sends such ACKs by default, and a wired tap records them padded.
  - **`LEAF_UNPARSEABLE`** (warn): the server's own certificate could not be read. Until now that gave a debug line and no record. It fires only behind two gates, so a damaged capture never blames the server: the TCP sequence numbers were contiguous, and the Certificate message's lengths add up exactly. Otherwise it stays silent and counts `leaf_unproven`.
  - **The chain builder** no longer skips an unreadable certificate #1. Skipping it made the intermediate the "leaf", so its dates, names and key were reported as the server's.
  - **Dedupe** keys a record with no serial on the leaf's SHA-256, so repeat sightings collapse.
- **Ragnar side:**
  - **The on-demand card grades a server whose certificate it cannot read, instead of calling it unreachable.** The card read the certificate itself before grading it. A certificate Python's reader refuses (OpenSSL serves it, for example version 9) ended the grade with "certificate parse error", and the target counted as unreachable. A run whose other servers were fine then read *clean*.
    - The card now runs the engine's own `leaf_error()` first. A failure gives the new verdict `cert-unreadable`, badge "certificate could not be read", ranked after `hostname-mismatch` and before `ca-distrust`.
    - The reasons give the reader's stage and message, and whether the TLS handshake's own verification accepted the certificate.
    - The fingerprint baseline still works: the fingerprint is the SHA-256 of the certificate's bytes.
    - Rows without dates or a key show "—".
    - Card text, cache-bust `20261225-cert-watch-v8`, `docs/nettools.md` and `docs/certwatch.md` are updated.
  - **Card self-test 37 → 45 scenarios:**
    - real handshakes on IPv4 and IPv6 with a certificate that fails to load and one that loads but fails on its extensions;
    - the run's roll-up;
    - the rank;
    - the fixtures;
    - a control with the unmodified certificate.
  - **Watchtower** turns a `LEAF_UNPARSEABLE` record into a medium alert keyed by code and server. No wiring change.
- **Validation** (Raspberry Pi 5, Python 3.13.5, cryptography 51.0.0, OpenSSL 3.5.9, IPv6 enabled):
  - **Drop tiers:** self-test 198/198; documentation verifier 69/69, also from the repo checkout; OpenSSL cross-check 94/94; forwarder 65/65; root-store check exit 0.
  - **Unit verifier:** 68/68 once warnings about other units on this box are set aside; 65/68 as shipped (upstream note below).
  - **IPv6 tiers:** the sealed lab gives 24/25 and the on-demand tier 30/33, the same v6 IPv6 bugs as before. With those one-line fixes, 25/25 and 33/33, the on-demand tier against the drop's copy and against this branch's `network_diagnostics.py`.
  - **Padding, on real handshakes.**
    - **The capture:** ten TLS 1.2 handshakes to public servers on this box's Wi-Fi, with TCP timestamps off for about a minute and then restored. That makes the bare ACKs 54 bytes.
    - **The padded copies:** the same capture padded as a wired tap records it, once with zero filler and once with non-zero filler.
    - **v7:** keeps 2 of the 9 certificates on its default ports, and no SNI.
    - **v8:** keeps all 9, identical to the unpadded capture apart from timestamps.
    - Neither Wi-Fi nor the lab's veth links pad, so only the padded copy shows this.
  - **The card on a real server:** `openssl s_server` presenting a version-9 certificate on `127.0.0.1` and `[::1]` grades `cert-unreadable` on both, and the run's verdict follows. On main both were unreachable.
  - **Breakages of the card change:** 10/10 caught, including `leaf_error()` only loading the certificate.
  - **Breakages of the engine and its docs, mine:** 8 of 12 caught, 4 escaped (upstream notes below). The drop reports 5/5 and 5/5 for its own set.
  - **Card render** at 390 and 1000 px: no page overflow, and badges and "—" cells as intended.
  - **Suites:** Detector Self-Test 64 suites, all passing, with `cert` at 45/45; Watchtower 40/40. pytest: 2299 passed, 0 failed (the `test_no_unbound_locals` fix below).
  - **The bite for HTTP Watch v26** (PR #1169) finished clean: **516/516** caught.
- **The HTTP, Modbus and LoRaWAN scans strip Ethernet padding** (Ragnar side; the vendored engines are unchanged). The same bug is in two other vendored engines, `httpwatch.dissect_packet` and `modbuswatch.sensor`: both read the bytes past the end of the IP datagram as data.
  - **The fix:** Ragnar's three adapter loops now drop that trailer before a packet reaches the engine: Ethernet's padding to 60 bytes, and the 4-byte frame check sequence some taps keep. Only a final padding layer exactly as long as the bytes past the outer IP length is removed. Data a scapy dissector keeps inside the segment (NetBIOS, for one) stays.
  - **What it cost before:**
    - **HTTP Watch:** with a padded bare ACK ahead of every IPv4 data segment in the self-test's pcap legs, 24 legs failed with zero filler and 12 with non-zero filler. On a real flow, one padded client ACK before the request removes HTTP-136.
    - **Modbus Watch:** the EtherNet/IP and CODESYS leg failed: filler went into the stream and broke its framing.
    - **LoRaWAN:** rogue-downlink detection was lost on any wired tap. Over IPv4, `PULL_DATA` (12 bytes) and both acks (4 bytes) are always padded, and GWMP's exact lengths refused them. The network server was never learned, so a rogue `PULL_RESP` (`MBW-103`) read clean: a real capture went from `lora-abuse` to `clean`.
  - **Self-test:** HTTP 247 → 256 scenarios (the helper's cases, and an Oktos poll behind a padded bare ACK with zero filler, non-zero filler, and filler plus a frame check sequence). Modbus 66 → 69 (the EtherNet/IP and CODESYS pcap with a padded bare ACK ahead of every segment, and the LoRaWAN rogue downlink with every frame padded).
  - **Wider probe:** every IPv4 data segment behind a padded bare ACK and every frame under 60 bytes padded, with zero and non-zero filler. All 64 suites pass; before the fix, HTTP and Modbus failed.
  - **Breakages:** 7 of 8 caught. The one that escapes (dropping the exact-length match) cannot be told apart under scapy's dissection, since the trailer is always the last layer and exactly that long. The match stays as a guard.
  - TLS Watch and every other TCP watcher with a pcap leg were already unaffected. TLS Watch gives identical sessions, certificates and record stats on the padded real capture.
- **`test_no_unbound_locals` (#1172) lints Ragnar's own files only.** It walked every folder, git-ignored ones too, and failed parsing AirSnitch's Python 2 hostap sources on any box that has them under `tools/`. It now reads what git tracks or would add (`git ls-files --cached --others --exclude-standard`). Without git, as in a tarball install, it walks the tree as before with `tools/` left out. The same 328 files are linted on this box. Two new tests cover the selection on a scratch checkout and on a tree without git.
- **Upstream notes:**
  - **Four of the new engine paths have no test.** Each breakage leaves the self-test at 198/198 and the docs verifier at 69/69:
    - gate 2 removed from the decision: every damaged stream in the suite also breaks the sequence numbers, so gate 1 always stops it first;
    - Dedupe's leaf-digest fallback reverted;
    - `leaf_error()` only loading the certificate: every unreadable fixture already fails at load;
    - a caller with no sequence number no longer counted as a gap.

    A self-test diff with one block per path passes 208/208 on v8 and fails each breakage.
  - **`certwatch_unit_verify.py` counts other units' warnings against the unit under test**, because `systemd-analyze verify` loads every unit on the host. Here an unrelated unit's "Unknown key" fails all three `systemd-analyze` checks; each of the four units verifies silent alone.
  - **Still open from v6 and v7:** the on-demand tier's `-accept ::1:<port>`, the lab's host-route IPv6 fixture, the x86-64-only VM route, and the `<you>` placeholder in the units' `Documentation=`.
  - **HTTP Watch and Modbus Watch:** the padding bug above. Ragnar strips the trailer in its adapters, but the engines themselves still read it as data, so anything else that feeds them packets is still affected.
  - **HTTP Watch:** `Set` is used in type annotations without being imported from `typing`. Ragnar has carried that one-line import since #1171; upstream should add it, or the next drop will remove it again.

#### fix: round GC9A01 dashboard never drew, log calls that raised inside error handlers, Nikto text fallback reported 0 findings
*branch `fix/logger-args-and-unbound-locals`*

- **Round GC9A01 display: the dashboard never drew.** Since the mesh Viking name was added to the header (2026-08-04), `_render` read `font_title` while also assigning it, so every dashboard frame raised `UnboundLocalError`. The fitted font now has its own name.
- **Log calls with arguments raised `TypeError`.** Ragnar's `Logger` accepted a message only, but nine calls pass arguments (`logger.error("... %s", exc)`). `Logger` now takes the standard logging arguments. What those calls broke:
  - GC9A01 and SSD1306: one render error ended the display thread until Ragnar restarted.
  - Wi-Fi monitor: with a second Wi-Fi radio, the step that stops the setup AP after rejoining a known network was skipped. So was dropping an idle AP to search for a known network when scanning had stopped working.
  - SIEM: the warning that a target had errored was never logged.
- **Count sync:** a late `import traceback` inside `sync_all_counts` made its earlier SQLite error handler raise, so one failed database read aborted the rest of the sync.
- **Nikto plain-text fallback reported 0 findings.** Used when Nikto's JSON cannot be parsed, it built findings without the required port, so the first one ended the parse. Findings now carry the port from Nikto's header, and header lines such as "Target IP" are no longer treated as findings.
- **Tests:** `tests/test_no_unbound_locals.py` scans Ragnar's Python code for names read before assignment, `tests/test_logger_passthrough.py` covers the logger, and `tests/test_nikto_text_fallback.py` the parser. Each fails with its fix reverted. The GC9A01 fix has not been checked on a physical panel.

### 2026-12-24

#### fix: round GC9A01 wardrive screen crash, DNS Doctor ASN "100" on resolver timeout, httpwatch typing import
*branch `fix/display-dns-bugs`*

- **Round GC9A01 display: the wardrive screen crashed.** `display.py`'s `_render_wd_gc9a01` used `font_side` and `mask`, but both are assigned only in the sibling `_render` function, so neither existed in the wardrive scope. Every wardrive-screen refresh on the 1.28" round GC9A01 raised `NameError` and drew nothing. Both are now built in the wardrive function (14px font, circular clip mask), as `_render` does. Dashboard rendering on the same panel was never affected.
- **DNS Doctor / ASN lookup could report ASN "100".** `network_diagnostics._cymru_asn` took the first run of digits from `dig`'s output, so a resolver-timeout diagnostic (`;; communications error to 100.100.100.100#53`) parsed as ASN 100 and corrupted ASN comparisons. It now reads only a real quoted TXT answer and only when `dig` exits zero.
- **`python/httpwatch.py`:** `Set` was used in two type annotations but not imported from `typing`. Harmless while annotations are not evaluated, but `typing.get_type_hints()` on those classes raised `NameError`. Added to the import.
- **Tests:**
  - `tests/test_display_no_unbound_names.py` walks `display.py`'s symbol table and fails if any nested render closure uses a name nothing defines — the class of bug both display crashes were. It flags each of the two fixed names when reverted.
  - `tests/test_cymru_asn_parse.py` covers the ASN parser: a real TXT answer, a resolver timeout (non-zero exit), a diagnostic that lands on stdout, an empty answer, first-answer-wins and caching. The two timeout cases fail on the old parser.
  - The display suites (lcd colour, female frames, picker), the LAN-guard and email-domain tests, and the httpwatch self-test (4928/4928) all still pass.

#### fix: saving the OpenAI key no longer erases the Pushover and Slack keys; the test suite passes on main
*branch `fix/main-tests-and-modes`*

- **Saving the OpenAI key wiped the other keys.** The Pushover keys and the Slack webhook URL live in the same `.env` file. `EnvManager.save_token` rewrote that file with only the OpenAI key, so after the next restart Pushover and Slack alerts lost their keys. It now updates that one key and keeps the others.
- **Camera live view: the first frame could be lost.** `PiCamera.frames()` noted the newest frame after `acquire()` had already started the camera. A first frame that arrived in between counted as already seen, so the viewer waited for the next one. The note is now taken before joining. This made `tests/test_pi_camera.py` fail now and then on a busy box; it now passes ten runs out of ten.
- **`forseti_tab.py` is committed executable.** The updater runs `chmod +x` on every top-level `*.py`, so the 644 file showed as locally modified on every box after an update and forced the updater into its stash path. The new `tests/test_file_modes.py` checks that every file the updater makes executable is committed 755: top-level `*.py` and `*.sh`, and `scripts/*.sh`.
- **Two stale tests fixed:**
  - `tests/test_env_manager.py` tested an older `.bashrc` version of `EnvManager` (`validate_token`, `bashrc_path`), asserted nothing, and printed part of the box's real OpenAI key. It now tests the `.env` API on a temporary folder: reading, environment precedence, saving, set/get/delete and `load_env`.
  - `tests/test_zap_target_resolve.py::test_resolves_bare_host_to_live_alt_port` failed on any machine with a web server on port 80, because the resolver rightly prefers an open :80. The test now has port 80 report closed, so it checks what it means to: :80 dead, alternate port live.
- **Tests:** the full suite passes on this branch (2,269 passed, 2 skipped). Putting back the old `save_token`, the 644 mode or a resolver that ignores the probed ports each fails a test. Widening the camera gap with a 0.3 s delay fails four camera tests on the old order and none with the fix.

#### feat(net): HTTP Watch v26 — HTTP-136 Oktos agent beacon: a host already running the post-exploitation agent, named by its own session cookie
*branch `feature/http-watch-v26`*

- **HTTP Watch v26:** `python/httpwatch.py` and `python/httpwatch_selftest.py` are refreshed; the harness tiers, lab and oracles stay in the drop. **89 → 90 codes.**
- **HTTP-136 Oktos agent beacon** (tier T, **critical**, exact, no CVE). Oktos is a post-exploitation framework with an MCP server and built-in AI tasking, reported in intrusions against payment gateways and e-commerce sites. The rule catches its agent beaconing home over cleartext HTTP in the default profile, so a hit means the **source** host already runs the agent. No single field is unusual, so every field of one stage must be on one request:
  - **poll:** a `GET` to one of four paths (`/v1/status`, `/favicon.ico`, `/static/logo.png`, `/jquery-3.3.1.min.js`), the whole query `_=<1–12 digits>&cb=<4 of a-z0-9>` in that order, and `Referer: https://www.google.com/`;
  - **result upload:** a `POST` to `/upload`, `/submit.php` or `/v1/data` with no query, `Origin: https://127.0.0.1` and a JSON media type;
  - **both stages:** exactly one cookie, `SESSID=<hostname>-<4 digits>`, pooled across every `Cookie` field (h2c may split the list).

  `_` grows like milliseconds of host uptime, so 1–12 digits are accepted; the ceiling keeps jQuery's own 13-digit epoch cache-buster out. Evidence carries the stage, the path and the **agent's hostname** from the cookie. The upload body is never read or kept. HTTP/1.1 and h2c.
- **Ragnar side:**
  - **No capture, port or fold-key change.** The tier T latch gives at most one HTTP-136 per client, server and port in a capture, and the row key already holds all of those.
  - **Row note** (server reasons and card): which stage the agent was in, the name the machine calls itself, and that the client is already compromised and should be isolated. JS cache-bust `20261224-http-watch-v26`.
  - **Self-test crashes now fail instead of passing as "skipped"** (HTTP, RADIUS, PIM, SSDP, RIP, DNS Watch). These wrappers recorded any exception as passed with a "skipped" note, so a crash showed green in the Detector Self-Test. That covered:
    - a vendored engine's own suite crashing part-way (HTTP, RADIUS, PIM, SSDP);
    - the end-to-end pcap replay crashing (RIP, RADIUS, PIM, SSDP);
    - DNS Watch's vendored suite failing to load at all, which was reported as "requires scapy + dnspython".

    Only a missing dependency still skips: a suite that cannot be imported, or scapy not installed.
  - **The pcap replays use a fresh temp file each run** (RIP, RADIUS, PIM, SSDP). They wrote to a fixed `/tmp/<module>_selftest.pcap`. Once that file existed under another user, for example after a run as root or a replay that crashed before cleaning up, every later run's replay failed with `PermissionError`, and that failure was recorded as a pass. Each replay now gets its own `mkstemp` file, removed in a `finally`.
  - PIM's vendored suite report is captured like the others. Its "179/179 checks passed" line used to print into the Detector Self-Test's output, and the entries for #1159–#1164 below read it as the Detector Self-Test's own count. The Detector Self-Test reports suites, not checks: 64, all passing, in each of those runs. Those entries now say so.
  - **HTTP self-test: 240 → 247 scenarios.** The new legs:
    - the poll on every path, with a 1-digit and a 12-digit `_` and the hostname taken from the cookie;
    - the result upload on every path, with a charset parameter, its body never in the finding;
    - silent when any one field is missing or wrong (21 cases: Referer, jQuery's 13-digit epoch, parameter order, case, path, method, a second cookie, `PHPSESSID` / `sessid`, the cookie suffix, Origin, media type, a query on the upload, `PUT`);
    - a second cookie in another `Cookie` field, silent;
    - the poll over h2c, and silent there with a split cookie list;
    - the latch (first stage owns the slot) with IPv6 parity;
    - a pcap leg with a poll over IPv4 and a result upload over IPv6 behind a Hop-by-Hop header on 8080.

    `catalog_shape` pins 90 codes, with HTTP-136 critical in tier T and no CVE.
  - The header docstrings, card text (a v26 sentence, 90 codes), [nettools.md › HTTP Watch](nettools.md#http-watch) and CREDITS name Oktos.
- **Validation** (Pi 5, aarch64, Python 3.13.5, IPv6 enabled):
  - **Drop tiers:**
    - self-test 4928/4928;
    - conformance 1509/1509. The README says 1415; this box has more oracles, the same +94 as before;
    - dual-stack parity 1187/1187;
    - cross-check, run as root: 1848/1850 with 21 skipped (the same skip set as v25). The two failures are the v23 Z2 python-oracledb check (see upstream notes). With oracledb hidden, 1847/1847 with 22 skipped. The +62 checks over v25 match the README;
    - README verifier 1344/1346. The two misses are the conformance and cross-check counts.
  - **Lab** (sealed namespace, veth, kernel BPF): as shipped, 54/55 with 1 skipped and only 77 of 85 codes on IPv4. The cause is a start-up race (see upstream notes), not detection: the synthesised IPv6 capture from the same run has every code. With the capture given 8 s to start and the sink's IPv6 bind fixed, **89/89 with nothing skipped**: 85/85 codes over IPv4 and over IPv6 on the real veth.
  - **Bite:** still running when this PR opened (bite-after-PR). The result goes in the next HTTP Watch release entry, or in a patch PR if anything escapes. **The v25 bite finished clean: 502/502 caught.**
  - **Ragnar adapter:** 247/247, and **18/18 Ragnar-side mutations caught**:
    - `_` ceiling dropped, and `_` pinned to the published nine digits;
    - Referer, Origin and media type each unchecked;
    - a charset parameter rejected;
    - the lone-cookie count relaxed, and the cookie name compared case-insensitively;
    - the result stage accepting any method, or a query;
    - HTTP-136 outside the latch;
    - the method not passed to the rule over h2c, or over HTTP/1.1;
    - the hostname keeping its 4-digit suffix;
    - only the first `Cookie` field pooled;
    - HTTP-136 downgraded to high, or moved out of tier T;
    - the rule not wired in.

    Not passing the HTTP/1.1 method makes the drop's own self-test crash part-way (an `IndexError`). Before the wrapper fix above, Ragnar recorded that crash as a pass; it now fails `vendored_selftest`.
  - **Wrapper fixes, proven by injected crashes** (the old code from `main` against the new):
    - Each of RADIUS, PIM and SSDP's vendored suites raising: before, `vendored_selftest` passed as "skipped"; now it fails.
    - Each of the four pcap replays raising: before, `pcap_e2e` passed; now it fails, naming the error.
    - DNS Watch's suite raising at load: before, `success: true`; now a failing load row.
    - Still skipped as before: a suite that cannot be imported (PIM, SSDP, HTTP), scapy missing (RIP, SSDP), and a missing dependency at DNS Watch's load.
    - With stale files at the old fixed paths, all four modules now pass as ragnar and as root (RADIUS 10/10, PIM 8/8, SSDP 12/12, RIP 20/20). Before, those runs hit `PermissionError`, recorded as a pass.
  - **Live, through Ragnar's own capture** (lo; curl against a loopback stand-in; guard output pointed at a scratch directory):
    - three critical HTTP-136 rows: a poll (IPv4), a result upload (IPv6) and a poll over h2c, each with the right stage and hostname;
    - a result upload after a poll from the same client to the same server, latched and counted;
    - silent: jQuery's 13-digit epoch, a second cookie, `PHPSESSID`, a site's own Origin, and a `GET` to `/upload`;
    - the upload body never in the result.
  - **Card render** (headless Chromium, 390 and 1000 px): no horizontal overflow, and every row note and evidence line wraps.
  - **Suites:** Detector Self-Test 64 suites, all passing; Watchtower 40/40. pytest: 2259 passed, 3 failed:
    - the known `test_env_manager` and `test_zap_target_resolve`;
    - `test_pi_camera::test_mjpeg_parts_are_well_formed`, which is timing-dependent. It passed 2 of 3 reruns while the bite was loading the CPU, and it does not use `network_diagnostics`.

    `test_watchtower_forseti` passes now.
- **Upstream notes:**
  - **The lab's capture start-up is a race.** `run_family` starts the capture and sends traffic after a fixed `sleep 2`. Under load (here, the bite running), the capture's start-up took 1.6–2.2 s, so the first cases were sent before it was listening. The request-smuggling codes HTTP-001..007 and 009 then come out as missing. It fails loudly, but as a detection failure. Waiting for the capture to report ready would fix it.
  - **Still open from v25:** the lab's sink binds `[::]:8080` without `IPV6_V6ONLY`, so on a dual-stack Linux host the real-NIC IPv6 leg never runs.
  - **One finding per stage would keep the result stage visible.** The latch has no stage in its key, so a result upload after a poll from the same client is folded into the poll's finding. That is documented upstream ("whichever arrives first owns the slot"), but it hides the stage that says output has already gone back.
  - The cross-check adds four more fixed `/tmp/t06-*.pcap` paths (with v25's three `/tmp/t05-*`).
  - The drop's self-test crashes with an `IndexError` instead of failing cleanly when HTTP-136 does not fire, so the checks after it never run.
  - **Still open:**
    - from v23: a TNS connect descriptor over 230 bytes, which arrives in its own DATA packet, is not read. The Z2 oracledb check fails on it every time here now;
    - from v23: non-XDB TNS DATA buffering;
    - from v20: the ConnectWise h2c calls still pass `now=0.0`;
    - from v25: HTTP-109's summary names only ARTEX, norma and HexStrike.
- **Not changed:**
  - CVE counts: 570 / 463, KEV detected 75 (catalog 2026.12.23, unchanged).
  - Default ports, the fold key, the visibility matrix, the Ragnarmobile catalog (it already lists HTTP Watch), and the language packs.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CREDITS.md](CREDITS.md)

#### feat(service): the `ragnar` command starts, stops and checks Ragnar from a terminal
*branch `feature/ragnar-service-script`*

- **New `ragnar_service.sh`** in the Ragnar folder, also installed as the **`ragnar` command**, so `sudo ragnar stop` works from any folder. With no command it opens a menu; the commands are `start`, `stop`, `restart`, `status`, `logs`, `enable` and `disable`.
  - **`start` / `restart`** wait until the web UI listens (up to 180 s, `--wait SECS`, `--no-wait`) and print its addresses. Docker and VM bridge addresses are left out. The port comes from the unit's `RAGNAR_WEB_PORT`, else 8000. If Ragnar crashes while starting, the script shows the last 20 log lines.
  - **`stop`** tells you when Ragnar will start again at the next boot. It also clears the `failed`/`timeout` mark that `TimeoutStopSec=5` leaves on a forced stop, so `systemctl status` reads `inactive` afterwards.
  - **`status`** works without sudo and exits 0 when Ragnar runs and 3 when it does not. A forced stop reads as "stopped", not "failed".
  - **`enable` / `disable`** set start at boot. `disable` leaves a running Ragnar running and says so.
  - As a normal user, the script asks sudo only for the commands that change the service. With no `ragnar.service` it says so and points to Docker or the installer.
  - Hints and help name it `ragnar` once that command runs this copy, else `./ragnar_service.sh`.
- **The `ragnar` command:** `scripts/install_ragnar_command.sh` writes `/usr/local/bin/ragnar`, a small wrapper that runs `ragnar_service.sh` from the checkout, so script updates reach it without reinstalling. When the Ragnar folder is not readable by the user, it retries through sudo.
  - `install_ragnar.sh`, both `update_ragnar.sh` copies and `scripts/post_update.sh` (the in-app **Update System**) run it, and it never fails them. It rewrites the wrapper only when the checkout path changed.
  - It never replaces a `ragnar` file without its marker, and does not install over another `ragnar` in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin`. `--remove` and both `uninstall_ragnar.sh` copies delete it only when it carries the marker.
  - A terminal update keeps running the copy of `update_ragnar.sh` it started with, so the first one after this release does not add the command. **Update System** does, and so does the next terminal update or `sudo ./scripts/install_ragnar_command.sh`.
- **Docs:** a "Starting and stopping Ragnar" section in `docs/INSTALL.md`, a line in the README and three knowledge-base answers.
- **Tests:**
  - `tests/test_ragnar_service_script.py` has 19 cases that run the script against a fake `systemctl`.
  - `tests/test_install_ragnar_command.py` has 18 cases for the installer, the wrapper and every install, update and uninstall path. Mutation checks on the guards and the state handling each fail a test.
  - On the Pi 5 dev box, every command ran against the real `ragnar.service`; Ragnar was back up 34 s after `start`. The real `/usr/local/bin/ragnar` was installed, used from `/` as pi and through sudo (`sudo ragnar restart`), and removed.

### 2026-12-23

#### feat(net): HTTP Watch v25 — HTTP-135 PentestCode: the AI pentest agent's injection-tester payloads in a query or cookie value
*branch `feature/http-watch-v25`*

- **HTTP Watch v25:** `python/httpwatch.py` and `python/httpwatch_selftest.py` are refreshed; the harness tiers, lab and oracles stay in the drop. **88 → 89 codes.**
- **HTTP-135 PentestCode injection probe** (tier T, high, exact, no CVE). PentestCode is an open-source AI pentest agent. Censys reported on 22 December 2026 that an attacker used it to swap the downloads on five public sites for Windows malware. The rule catches its injection tester probing a cleartext web app with the tool's default payloads:
  - **fifteen values rebuilt from the tool's two constants**, the nonce prefix `pctst` and the multiplication `7919*6841`:
    - the tag `<pctsttag>`;
    - five `echo pctstcmd` command forms, one per shell separator;
    - nine template probes, one per template-engine syntax.
  - **A query value** is percent- and `+`-decoded and split on `&` only. Wireshark's dissector also splits on `+ * ; ,`, which would break the command payloads into pieces.
  - **A cookie value** is compared raw, and every `Cookie` field is read (h2c may split the list). A Cookie header cuts `; echo pctstcmd` in two at its own semicolon. The rule matches the second half as the nameless pair it becomes and reports the payload it came from.
  - Whole values only, and bodies are not read.
  - A template probe carries only the multiplication, not the nonce. It is reported as a *PentestCode default template probe* rather than as the tool.
  - The tester sends a stock Chrome User-Agent, so HTTP-135 is the only rule that sees it. The tool's own User-Agent joins HTTP-109: `pentestcode` or `pentestcode/<channel>/<version>/cli`, sent by its installer and when a fetch is retried after a 403 challenge.
  - It shares the tier T latch: one finding per code, source, destination and port per hour, with the rest counted in `tool_markers_suppressed`.
- **Ragnar side:**
  - **No capture, port or fold-key change.** The latch emits at most one HTTP-135 per client, server and port in a capture, and the row key already holds all of those.
  - **Row notes**, in the server's reasons and on the card:
    - for HTTP-135: the carrier, the split cookie and the weaker template attribution;
    - for HTTP-109 when the User-Agent is PentestCode's. The engine's HTTP-109 summary still names only ARTEX, norma and HexStrike.
  - **Card:** the `param` evidence (an attacker-chosen query or cookie name) now goes through the same bidi-safe text helper as the request target. That covers the older codes that send `param` too. JS cache-bust `20261223-http-watch-v25`.
  - **HTTP self-test: 232 → 240 scenarios.** The new legs:
    - all fifteen markers as query values, each named;
    - the cookie carrier: the split payload, a marker in a second `Cookie` field, and a percent-encoded cookie (silent);
    - the template attribution against the nonce attribution;
    - whole values only: a marker inside a longer value, at the start of one, in a form body and quoted in a cookie, all silent;
    - `&`-only splitting;
    - the latch, with IPv6 parity;
    - the tool's User-Agent in its bare and versioned forms, with a stock Chrome User-Agent silent;
    - a pcap leg with a template probe over IPv4 and the split cookie over IPv6 behind a Hop-by-Hop header.

    `catalog_shape` pins 89 codes, with HTTP-135 in tier T and no CVE.
  - The header docstrings, card text (a v25 sentence, 89 codes), [nettools.md › HTTP Watch](nettools.md#http-watch) and CREDITS name PentestCode.
- **Validation** (Pi 5, aarch64, Python 3.13.5, IPv6 enabled):
  - **Drop tiers:**
    - self-test 4810/4810;
    - conformance 1446/1446. The README says 1352; this box has more oracles, the same +94 as v24;
    - dual-stack parity 1112/1112;
    - cross-check 1788/1788 with 21 skipped, run as root. The README says 793 with 37 skipped; the skip set matches v24's;
    - README verifier 1301/1303. The two misses are the conformance and cross-check counts, which differ here for the reasons above.
  - **Source contract.** The conformance tier's T05 leg compared the register against PentestCode's own `inject-probe.ts` and `installation/index.ts` at the pinned commit `6565a0c`. Only the two raw source files were fetched; nothing was installed, built or run. The lines that leg evaluates were checked first: string literals and `+` only. All 18 checks pass, and 15 of 15 markers match byte for byte.
  - **Lab** (sealed namespace, veth, kernel BPF): 53/53 with 1 skipped as shipped. With the sink's IPv6 bind fixed (see upstream notes) it passes **87/87 with nothing skipped**: 84/84 codes over IPv4 and over IPv6 on the real veth, with the same code set on both.
  - **Bite:** still running when this PR opened (bite-after-PR). The result goes in the next HTTP Watch release entry, or in a patch PR if anything escapes.
  - **Ragnar adapter:** 240/240, and **12/12 Ragnar-side mutations caught**:
    - template hit attributed as the tool;
    - split-cookie branch removed;
    - substring match;
    - query value not decoded;
    - query split on `+`;
    - HTTP-135 outside the latch;
    - the User-Agent dropped from the register;
    - only the first `Cookie` field read;
    - cookie value percent-decoded;
    - one template probe missing;
    - the rule not wired in;
    - HTTP-135 moved out of tier T.
  - **Live, through Ragnar's own capture** (lo; curl with a stock Chrome User-Agent against a loopback stand-in; guard output pointed at a scratch directory):
    - four HTTP-135 rows: the nonce tag in a query (IPv4), a template probe with the weaker attribution (IPv4), the split cookie payload (IPv6), and `| echo` over h2c;
    - the repeat latched and counted;
    - the tool's User-Agent → HTTP-109 with its note;
    - silent: a marker inside a longer value, in a form body, percent-encoded in a cookie, and the bare multiplication.
  - **Card render** (headless Chromium, 390 and 1000 px): no horizontal overflow, and every row note and evidence line wraps.
  - **Suites:** Detector Self-Test 64 suites, all passing; Watchtower 40/40. pytest: 2199 passed, 3 failed, the same three as #1157–#1163 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
- **Upstream notes:**
  - **The lab never runs IPv6 on a real NIC on a dual-stack Linux host.** The sink binds `[::]:8080` without `IPV6_V6ONLY` after binding `0.0.0.0:8080`. With `net.ipv6.bindv6only=0`, the Linux default, that fails with `EADDRINUSE`. The lab then reports "no IPv6 stack" and falls back to synthesised IPv6, so the real-NIC IPv6 leg and the on-NIC dual-stack parity check never run. Setting `IPV6_V6ONLY` on the IPv6 server fixes it (the 87/87 above).
  - HTTP-109's registry summary still names only ARTEX, norma and HexStrike, though it now fires on PentestCode's User-Agent. Ragnar adds a row note.
  - The cross-check's T05 tests write fixed paths (`/tmp/t05-cookies.pcap`, `t05-query.pcap`, `t05-delims.pcap`) instead of temp files, so runs by two users collide: `fs.protected_regular` stops root from reopening a file another user left.
  - **Still open:**
    - from v23: a TNS connect descriptor over 230 bytes, which arrives in its own DATA packet, is not read (`tns_connect_data` is unchanged);
    - from v23: the cross-check's Z2 oracledb check still crashes the unguarded tier when CONNECT and DATA arrive separately;
    - from v23: non-XDB TNS DATA is still buffered;
    - from v20: the ConnectWise h2c calls still pass `now=0.0`.
- **Not changed:**
  - CVE counts: 570 / 463, KEV detected 75 (catalog 2026.12.23, unchanged).
  - Default ports, the fold key, the visibility matrix, the Ragnarmobile catalog (it already lists HTTP Watch), and the language packs.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CREDITS.md](CREDITS.md)

#### feat(net): RMM Watch v6 — RMM-024 ManageEngine agent: a genuine Endpoint Central agent enrolled to a self-hosted server, named by the server's default certificate
*branch `feature/rmm-watch-v6`*

- **RMM Watch v6 (engine 0.2.4-dev):** `python/rmmwatch.py` and `python/rmm_vendors.yaml` (one comment line: the next free code is RMM-025) are refreshed; the tools, lab and oracles stay in the drop harness. RMM Watch now names **23 tools**.
- **RMM-024 ManageEngine agent.** Attackers install the genuine, signed Endpoint Central agent and enroll it to a server they run. Published cases: a WhatsApp account-theft operation on about 50 self-hosted servers, a WhatsApp script campaign, and XiSe RAT installing the unmodified MSI against an attacker's server on 8383. Three legs on one code:
  - **class A, the certificate.** A self-hosted server presents a default leaf with subject CN `ManageEngine` and issuer CN `ManageEngineCA`. The engine reads it from the **server's** TLS 1.2 handshake packet: it walks the handshake records to the Certificate message and reads the leaf's names, bounds-checked, exact match only.
    - Because the server sends that packet, the finding's host is the packet's destination (the client), and the server name is the SNI from the client's own ClientHello.
    - A Certificate in its own packet counts only after that connection's ServerHello, so a client presenting a certificate (mutual TLS) never fires.
    - TLS 1.3 encrypts the certificate and is never read.
  - **class A, cleartext HTTP:** the agent's `/client-data/<n>/server-certificates/SecureCommDetailsV2.json` request.
  - **class B, the vendor cloud:** `endpointcentral-agent[p]<1–2 digits>.manageengine.com`, by DNS and SNI, anchored at both ends.
  - `nonstandard_port` marks a server off the agent defaults (8383 / 8020; MSP edition 8041 / 8040).
  - A legitimate Endpoint Central server fires too, until it is allowed under `manageengine`.
- **Ragnar side:**
  - No capture change. The BPF already takes TCP on every port, and the names come within the first ~300 server bytes, well inside the 4096-byte snapshot.
  - No new annotation, so no card JS or cache-bust change.
  - The RMM self-test goes from 41 to **47** scenarios. The new legs:
    - a ManageEngine server's certificate flight inside the mixed-tool replay over IPv4 and over IPv6 behind extension headers, where it must still credit the **client** as host;
    - a split flight on a non-default port;
    - TLS 1.3, a wrong subject, a wrong issuer and look-alike cloud names, all silent;
    - the vendor cloud as class B;
    - the `manageengine` allowlist key.

    `tools_watched` is now 23 (10 built-in when the data file is missing).
  - Header, docstring, card text, [nettools.md › RMM Watch](nettools.md#rmm-watch) and CREDITS name the ManageEngine agent.
- **Validation** (Pi 5, aarch64, Python 3.13.5, IPv6 enabled):
  - **Drop tiers:** self-test 188/188, conformance 547/547, v6-parity 794/794, data-codes 47/47, fuzz 46/46, soak 17/17, bite 135/135, README verifier 241/241, tshark cross-check 9/9.
  - **Drop oracles:**
    - the new **me-oracle 25/25** in a sealed namespace (openssl lab certificates at RSA 2048 and 4096; every TLS 1.2 handshake fires with the client as host, every TLS 1.3 one stays silent; tshark reads the same names);
    - Nezha oracle 15/15;
    - the real-server lab 12/12 and RustDesk oracle 31/31 against real hbbs/hbbr and MeshCentral;
    - the corpus pass over Wireshark's test captures: 191,898 frames, 0 crash sites, 0 findings.
  - **Certificate reader against an independent parser:** tshark extracted 250 distinct certificates from 49 of Wireshark's capture files. On all 238 that Python `cryptography` parses, the engine's `x509_issuer_subject_cns` gives the same issuer and subject CNs, including 5 names with more than one CN. Of the 12 tokens `cryptography` rejects, 2 are tshark error text and 10 are malformed certificates: the engine reads names from 6 (out-of-spec encodings it tolerates by design; matching is still exact) and raises on 3, so nothing fires.
  - **Ragnar adapter:**
    - **10/11 Ragnar-side mutations caught**: rule not dispatched, host and server swapped, issuer check dropped, names loosened to substrings, cloud pattern unanchored, SNI looked up the wrong way round, port check on the client's port, allowlist key renamed, class B lost, and a split flight's direction forgotten.
    - The 11th, dropping the TLS 1.3 gate, changes no result anywhere, including the drop's own tiers. A TLS 1.3 certificate only travels in encrypted application-data records, which the reader never opens, so the gate is a redundant guard, not a detection gap.
  - **Live, through Ragnar's own capture** (`do_rmm_watch` on a veth between two sealed namespaces, Python's TLS stack serving the lab certificate, Watchtower output in a scratch directory):
    - TLS 1.2 over IPv4 and IPv6 → RMM-024 class A, with the client as host, the SNI as server name and port 8383;
    - no SNI → `bare_ip_server`;
    - TLS 1.3 → silent;
    - an agent-host lookup → class B `dns_only`;
    - 57 packets, 0 frames skipped.
  - **Suites:** Detector Self-Test 64 suites, all passing; Watchtower 40/40. pytest: 2199 passed, 3 failed, the same three as #1157–#1162 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
- **Upstream notes:**
  - The v2 notes are still open in 0.2.4: TeamViewer TCP-only, the installer's relay paired with the download server's address, and `dns_only` + `connection_seen` together.
  - The engine's dedup key still has no port.
  - The TLS 1.3 gate in `rule_manageengine_cert` is unexercised by any tier (see above).
  - me-oracle leaves its `meoracle-*` temp directory, with the lab private keys, in `/tmp`.
  - The README's "complete within the first 291 bytes" read 296 here, with this host's lab certificates.
- **Not changed:**
  - CVE counts: 570 / 463. The KEV catalog date moved to 2026.12.23, counts unchanged.
  - The visibility matrix, the JS, the Ragnarmobile catalog (it already lists RMM Watch, and renders every annotation RMM-024 uses), and the language packs.
- **Docs:** [nettools.md › RMM Watch](nettools.md#rmm-watch), [CREDITS.md](CREDITS.md)

#### feat(net): DNS Poison Checker v14 — RRSIG labels below the signer (DNSD-045): the BIND / PowerDNS / Unbound cross-zone wildcard poisoning CVEs are detected
*branch `feature/dns-poison-v14`*

- **DNS Poison Checker v14 (engine v1.12):** four vendored files change (`detect.py`, `engine.py`, `findings.py`, `selftest.py`); the other 14 are byte-identical. No new file, no capture filter or configuration change.
- **The gap it closes.** DNS Watch credited CVE-2026-11721 (BIND) and CVE-2026-52688 (PowerDNS Recursor) to `DNSD-040`, but `DNSD-040` compares an RRSIG's labels field with its **owner** and fires only when it is higher. The attack sets it **lower**, so neither CVE was detected.
  - The new **`DNSD-045`** (critical) compares with the **signer** instead. A signer can only sign names inside its own zone, so a labels value below the signer's count rebuilds the signed name as a wildcard outside that zone: `www.attacker.test.` signed by `attacker.test.` with labels=1 becomes `*.test.`.
  - That is the cross-zone wildcard cache poisoning in all four vendor advisories. It also adds **CVE-2026-44690** (Unbound).
  - The finding names the rebuilt wildcard. It reports an attempt, not a poisoned resolver; the signature is not verified.
  - It checks type 46 only (never SIG(0), which carries labels=0 legitimately), in every section and every covered type, once per responder, owner and signer.
  - Ordinary wildcard answers never drop below the signer, so they stay silent.
- `DNSD-040` keeps the over-count half, now with no CVE. Its owner count skips a leading `*`, as BIND and Unbound count it, which closes a missed over-count on wildcard-owned RRSIGs.
- **Ragnar side:**
  - No capture change. Findings flow through the existing normaliser; `DNSD-040`'s empty CVE field becomes an empty list.
  - `scripts/gen_cve_list.py` now maps the `_dns_passive*` adapter helpers to DNS Watch. Without that, the CVE ids the new self-test legs assert on would count under a separate "network_diagnostics" detector.
  - The card text, [nettools.md › DNS Watch](nettools.md#dns-watch) and CREDITS describe `DNSD-045`.
- **Validation** (Pi 5, aarch64, Python 3.13.5, dnspython 2.8.0, scapy 2.6.1, IPv6 enabled):
  - **Drop tiers:**
    - self-test 184/184;
    - conformance 1962/1962 with 71/71 codes (run from the package directory: it reads `namewatch.py` by relative path);
    - cross-check 1429/1431. The two misses are the XFR-divergence checks reported for v13: they assume dnspython accepts out-of-zone AXFR records, and 2.8.0 rejects them. The README verifier's 3 failures follow from those two;
    - source cross-check 13/13;
    - bite tests: RRSIG 7/7, MaginotDNS 3/3, name watch 8/8;
    - sealed netns lab **278/278** live phases (all 139 over both IPv4 and IPv6, including the six new DNSD-045 phases each; the three baseline-gated codes are deferred to conformance by design).
  - **Ragnar adapter:**
    - the DNS Watch self-test goes from 192 to **197** scenarios (184 vendored, 8 name-watch, and 5 new DNSD-045/040 legs run through Ragnar's own engine configuration and the Watchtower normaliser), all passing;
    - **10/10 Ragnar-side mutations caught**: the detector call removed, `<` widened to `<=`, the floor taken from the owner, the repeat latch dropped, the DNSD-040 count reverted to plain `len()`, the root label counted, the CVEs moved back to DNSD-040, the Unbound CVE dropped, the normaliser reverted to a comma split, and the severity downgraded.
  - **Live, loopback:** an injected cross-zone RRSIG raised `DNSD-045` critical over IPv4 and IPv6, with the rebuilt `*.test.`. Its Watchtower record (written to a scratch directory) carried the three CVEs. A legitimate wildcard stayed silent, and a wildcard-owned over-count raised `DNSD-040` with no CVE.
  - **Live, real traffic** on wlan0 via 1.1.1.1 and 9.9.9.9: 48 DNSSEC queries, including six real wildcard answers from offline-signed zones (forpsi.cz, aktuality.sk, nazwa.pl; one- and two-label expansions), DS, DNSKEY over UDP and TCP, and NXDOMAIN proofs. **No `DNSD-045` or `DNSD-040`.** The same pcap gives identical findings through main's engine and v14's.
  - **Suites:** Detector Self-Test 64 suites, all passing; Watchtower 40/40. pytest: 2199 passed, 3 failed — the same three as #1157–#1161 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
  - **Rendered** in Chromium at 390 px and 1000 px: no page overflow.
- **Upstream gaps, reported:**
  1. **New: DNSSEC denial proofs read as out of zone.** Every wildcard answer, NXDOMAIN or NODATA that carries its NSEC/NSEC3 proof fires critical findings:
     - `DNSD-006` (MaginotDNS, critical) on all of them;
     - plus `DNSD-042` for NSEC3 proofs;
     - plus `DNSD-041` (critical) for an NSEC NXDOMAIN.

     The detectors take the question name as the zone, and the proof records sit beside it under the zone apex. This is unchanged code, identical on main. It shows only where DNSSEC records are on the wire: a validating resolver's upstream leg, or a client that sets the DO bit. The pcap and a per-query breakdown are kept for the report.
  2. `DNSD-008` treats ordinary RFC 1035 compression into an earlier record's RDATA as an anomaly (open since v5; seen again on the CNAME chains of www.microsoft.com and icloud.com).
  3. The cross-check's dnspython XFR assumption (since v13).
  4. The lab's seal check rejects the kernel's fallback tunnel devices. `gre0`, `sit0`, `tunl0` and the rest appear in every new namespace while the tunnel modules are loaded, so the lab ran with `net.core.fb_tunnels_only_for_init_net=2`, restored afterwards.
  5. Conformance only runs from the package directory.
- **Not changed:** the visibility matrix, the JS (no cache-bust), the Ragnarmobile catalog (DNS Watch is already listed), the language packs.
- **CVE index:** 570 named / 463 detected (+1, CVE-2026-44690); DNS Watch 45 named / 42 detected; KEV unchanged at 75 (catalog 2026.12.22).
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md)

### 2026-12-22

#### fix(net): Cert Watch v7 — legacy TLS 1.0/1.1 and DSA (DHE-DSS) servers are graded instead of reported unreachable; the v7 lab skips nothing
*branch `feature/cert-watch-v7`*

- **Cert Watch v7:** again no module change. The module, its self-test, the root store, the updater, the forwarder, the units and the on-demand patches are byte-identical to v6. The lab's DSA case, which used to skip with "openssl would not negotiate a DSA ciphersuite", now runs a real DHE-DSS handshake: the cipher is named explicitly, with fixed DH parameters in `data/lab_dhparam.pem`. The lab has 25 cases and no skips. Not vendored, like the drop's other harnesses.
- **Fix — legacy servers were reported unreachable.** v7's finding (a DSA certificate only travels over DHE-DSS) applies to Ragnar's on-demand card too. Both of the card's handshakes used Python's default context, which refuses TLS 1.0/1.1 and the DHE-DSS suites. So a TLS 1.0-only or DSA-only server came back **unreachable** ("TLS handshake error"), and neither `deprecated-tls` nor the DSA check (CVE-2025-58188) could ever fire on one. On main, `tls-v1-0.badssl.com:1010` and `tls-v1-1.badssl.com:1011` grade unreachable.
  - After a failed default handshake the card retries **once** with a legacy context (`ALL:@SECLEVEL=0`, lowest protocol version), verifying the chain on that retry too. The certificate fetch then uses the same legacy context.
  - A server that works with the default context negotiates exactly as before: TLS 1.3 for every public site checked, no note.
  - The result carries `legacy_handshake` and the note "legacy handshake only (protocol, cipher): current browsers and default TLS clients refuse this server". The two badssl hosts now grade **deprecated-tls**, trusted.
  - The minimum version is set explicitly as well as the security level: under a system OpenSSL config with `MinProtocol = TLSv1.2` (Ubuntu, older Debian), TLS 1.0 is refused without it.
  - The retry lives inside `_tls_grade_connection`, so the drop's on-demand tier, which loads that function on its own, still runs (33/33).
- The card text and [nettools.md › Cert Watch](nettools.md#cert-watch) describe the legacy retry.
- **Validation:**
  - **Drop tiers** on this Pi 5 (aarch64, Python 3.13.5, cryptography 51.0.0, OpenSSL 3.5.9, IPv6 enabled):
    - self-test 151/151, cross-check 94/94, forwarder 65/65, README verifier 76/76;
    - units silent in isolation;
    - `check_roots.py` 95 roots;
    - sealed lab **25/25**, nothing skipped, the DSA case over a real DHE-DSS handshake. As shipped it scores 24/25, failing only the IPv6 host-route check reported for v6, and the v6 fix still applies;
    - on-demand tier 33/33 with the `[::1]` fix (30/33 as shipped);
    - the QEMU route skips ("qemu-system-x86_64 not installed").
  - **Ragnar adapter:**
    - Cert Watch self-test 35 → **37** scenarios, all passing (13 s). New: a local DHE-DSS server with a DSA certificate (graded, DSA key, CVE-2025-58188 named) and a local TLS 1.0-only server (graded, deprecated protocol named), both through the legacy retry with its note. The live P-256 legs now also check that a modern server does not take the legacy path. The DHE-DSS server uses the public RFC 7919 ffdhe2048 group, so no DH parameters are generated per run.
    - **29/29 mutations caught**: the 22 from v4, plus retry removed, legacy cipher string dropped, certificate fetch not legacy, legacy flag lost on a certificate error, note dropped, and legacy tried first. The 29th, minimum version dropped, survives this box's OpenSSL config, which sets no `MinProtocol`; it is caught under a `MinProtocol = TLSv1.2` config, where the unmutated code still passes.
  - **Live:** google.com, wikipedia.org, digicert, letsencrypt.org, 1.1.1.1, github.com and cloudflare.com unchanged (TLS 1.3, valid; the P-256 renewal notes as in v4). expired.badssl.com expired. tls-v1-0/-1-1.badssl.com deprecated-tls.
  - **Suites:** Detector Self-Test 64 suites, all passing; Watchtower 40/40. pytest: 2199 passed, 3 failed, the same three as #1157–#1160 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
  - **Rendered** in Chromium at 1000 px and 390 px with the live results: no page overflow, the legacy notes behind the "+N more" toggle.
- **Upstream gaps, still open and reported:** the on-demand test's `-accept ::1:<port>`; the lab's host-kernel IPv6 route capturing a fixture without a P-256 chain; the x86-64-only QEMU route; `data/network_diagnostics.py` (from before v4) and `__pycache__/` shipped in the drop; the units' `<you>` placeholder.
- **Not changed:** the CVE index (569 / 462 / 75 KEV, catalog 2026.12.22), the visibility matrix, the JS (no cache-bust), the Ragnarmobile catalog and the language packs.
- **Docs:** [certwatch.md](certwatch.md) (v7 README plus "In Ragnar"), [nettools.md › Cert Watch](nettools.md#cert-watch)

#### docs(net): Cert Watch v6 — IPv6 test routes validated on a real IPv6 host; two upstream test bugs found
*branch `feature/cert-watch-v6`*

- **Cert Watch v6:** the module, its self-test, the bundled Chrome Root Store, the root-store updater, the forwarder, the four units and both on-demand patches are **byte-identical to v4** (certwatch 1.0). What v6 adds is test coverage for IPv6:
  - the sealed lab runs the same topology over IPv6 (19 → 23 cases);
  - the on-demand tier adds real-`AF_INET6` checks (30 → 38 cases);
  - a QEMU route, `certwatch_ipv6_vm.py`, for hosts with IPv6 disabled at boot;
  - `check_roots.py`, a summary of the root store's key types.

  None of these are vendored; Ragnar keeps the drop's harnesses out of the repo, as for v1–v4.
- **Ragnar:** [certwatch.md](certwatch.md) is the v6 README plus the "In Ragnar" section, with its validation and upstream notes updated. No code or UI change.
- **Validation** on this Pi 5 (aarch64, Python 3.13.5, cryptography 51.0.0, OpenSSL 3.5.9, IPv6 enabled):
  - **Drop tiers:**
    - self-test 151/151;
    - OpenSSL cross-check 94/94;
    - forwarder 65/65;
    - README verifier 76/76;
    - `check_roots.py`: 95 roots, 3 P-256 (Amazon Root CA 3, GlobalSign, e-Szigno Root CA 2017);
    - the four units verify silently in isolation (the unit verifier scores 65/68 on the box, the 3 misses being warnings about unrelated units installed here).
  - **IPv6 tiers.** With IPv6 enabled, both take the host-kernel route, and each needed a one-line change (upstream bugs below):
    - sealed lab **23/23** (DSA case skipped, as documented); 22/23 unchanged;
    - on-demand tier **33/33** against Ragnar's `network_diagnostics.py`, with the real `AF_INET6` handshake; 30/33 unchanged.
    - The QEMU route reports "skip: qemu-system-x86_64 not installed" for both the on-demand test and the lab.
  - **Ragnar:** Cert Watch self-test 35/35, Detector Self-Test 64 suites, all passing. pytest: 2199 passed, 3 failed, the same three as #1157–#1159 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
- **Upstream gaps found, reported and not patched** (the fixes are kept with the drop in `upstream-gap/`):
  - **Still open from v4:** `certwatch_ondemand_test.py` starts `openssl s_server -accept ::1:<port> -6`, which OpenSSL 3.5 rejects ("-accept argument malformed or ambiguous"); it needs `[::1]:<port>`.
  - **New:** the lab's host-kernel IPv6 route captures the `healthy` fixture (no P-256 chain, no root store), but the new check "IPv6: chain anchored and classified" requires `P256_CA_ISSUER`. Only the QEMU route's fixture can satisfy it, so the lab fails on any host with IPv6 enabled. The author's sandbox has IPv6 off at boot, so neither host-kernel check has run there. Serving the lab's P-256 chain and root store on the host route passes 23/23.
  - **New:** `certwatch_ipv6_vm.py` boots `qemu-system-x86_64 -M pc` with the host's own interpreter inside, so it runs on x86-64 only. On a Raspberry Pi with IPv6 disabled at boot it can only skip.
  - The drop ships `data/network_diagnostics.py` (the on-demand test's default target: Ragnar's file from before v4 plus the on-demand patch, without the SAN fix or Ragnar's chain checks) and a `__pycache__/` of compiled files. Neither is vendored.
  - Still open: the units' `Documentation=` placeholder `https://github.com/<you>/...`.
- **CVE index:** regenerated, no change in counts (569 named / 462 detected / 75 KEV). The KEV catalog is now 2026.12.22.
- **Not changed:** the visibility matrix, the card, the Ragnarmobile catalog and the language packs.
- **Docs:** [certwatch.md](certwatch.md), [CVE.md](CVE.md)

### 2026-12-21

#### feat(net): Cert Watch v4 — P-256 CA distrust (Chrome/Edge 2027-03-15), recoverable EC CA keys (eMudhra, 2 CVEs), bundled Chrome Root Store; fix SAN hostname matching
*branch `feature/cert-watch-v4`*

- **Cert Watch v4:** the drop's `python/certwatch.py` and `python/certwatch_selftest.py`, vendored byte-identical (certwatch 1.0). New in the passive daemon:
  - **P-256 CA distrust** (`P256_CA_ISSUER`, `P256_CA_UPPER`). From 2027-03-15 Chrome 164 and Edge block a public site whose CA chain carries an ECDSA P-256 key. certwatch rebuilds the presented chain by signature, backtracking, against the Chrome Root Store. A certificate that expires before the cutoff is INFO, one valid past it is WARN, and after the cutoff it is CRITICAL (upper CAs stop at WARN). The leaf key never counts, and private PKI is exempt.
  - **Recoverable EC private keys** (`EC_KEY_RECOVERABLE`, CRITICAL; **CVE-2026-111943 / CVE-2026-111944**, the eMudhra intermediate CAs of October 2026, whose P-384 private keys were tiny integers). The public point is compared against the small multiples of the base point up to `--ec-scalar-bound` (default 1024), on every certificate in the chain, anchored or not.
  - `DSA_IN_CHAIN` now covers the whole chain, with corrected wording (it can panic Go programs that validate the chain, CVE-2025-58188).
  - **Bundled Chrome Root Store v46** (95 roots, 3 of them P-256) in `python/data/root_store.certs` with a dated, sha256-checked manifest `root_store.json`. certwatch finds it next to itself, so it works with no setup and is refreshed with Ragnar updates. Records carry `chain_anchor`, `chain_complete`, `p256_ca` and the store's version, date, age and integrity.
  - The separate updater `python/ragnar_rootstore_update.py` (runs with an empty capability set; `--check`, `--offline`; atomic write, refuses downgrades and stores under 60 roots) with a weekly `scripts/ragnar-rootstore-update.timer` for the `/opt/ragnar` daemon deployment. Also added: `python/ragnar_syslog_selftest.py`, which `ragnar_syslog.py --selftest` imports and which was missing.
- **On-demand Cert Watch card** (Diagnostics): the author's on-demand patch, applied as shipped:
  - the card now fetches the chain on both the verified and the unverified path (Python 3.13+);
  - a new **P-256 CA distrusted** verdict (amber badge), ranked after hostname-mismatch and before weak-crypto. A certificate that expires before the cutoff keeps its verdict and gets a renewal note;
  - the recoverable-key check on the server certificate, and the corrected DSA wording;
  - IPv6: a bracketed literal with no port (`[2001:db8::1]`) is accepted, and targets print as `[v6]:port`.

  Ragnar adds:
  - the recoverable-key and DSA checks on **every CA certificate of the fetched chain**. The eMudhra keys were on intermediates, which the patch's server-certificate check misses;
  - one chain analyzer per process instead of a root-store reload per target;
  - "CA chain not checked (no Chrome Root Store found)" instead of reading every chain as private PKI when the store is missing;
  - the results table shows the first reason and puts the rest (renewal note, chain findings, "not checked") behind a "+N more" toggle;
  - the certificate-CVE badge reads "certificate CVE (key or curve flaw)". The card text covers the new checks and the IPv6 target forms.
- **Fix — hostname matching never read the SAN.** `_tls_get_san` asked `cryptography` for `x509.SubjectAltName`, which does not exist (`SubjectAlternativeName`). The error was swallowed, so since TLS Watch first shipped the card matched on the CN alone:
  - `google.com` (bare name 50th in its SAN list, CN `*.google.com`) and `wikipedia.org` graded **hostname-mismatch**;
  - an IP-only SAN such as `1.1.1.1` could not match;
  - a CN outside the SAN list was accepted.

  The self-test now has two scenarios that fail without the fix.
- **Validation:**
  - **Drop tiers** on this Pi 5 (Python 3.13.5, cryptography 51.0.0, OpenSSL 3.5.9):
    - self-test 151/151;
    - OpenSSL cross-check 94/94;
    - forwarder self-test 65/65;
    - README verifier 76/76;
    - systemd units: all four verify silently in isolation. The unit verifier scored 65/68 on the box, the 3 misses being warnings about unrelated units installed here.
    - sealed network-namespace lab 22/22 with the DSA case skipped, as the README predicts. The README's 19 leaves out the three IPv6 cases, which ran here.
    - on-demand tier against Ragnar's `network_diagnostics.py` 33/33 (with the IPv6 server address fixed, see below), including the real `AF_INET6` handshake, IPv6 findings identical to IPv4.
  - **Ragnar adapter:**
    - Cert Watch self-test 16 → **35** scenarios, all passing, plus the end-to-end leg. New: distrusted P-256 issuer, renewal note, P-384 chain and P-256 server key silent, private-PKI note, verdict rank, recoverable key on an intermediate and on the server certificate, DSA intermediate, no-chain and no-store notes, the bundled store (95 roots, digest ok, loaded once), IPv6 target parsing and printing, a real handshake against a local server sending a P-256 intermediate over 127.0.0.1 and `[::1]`, and the two SAN scenarios.
    - **22/22 mutations caught**: the patch's code and Ragnar's additions, plus the SAN fix reverted.
  - **Live:** google.com, wikipedia.org, www.digicert.com, letsencrypt.org and 1.1.1.1 grade valid. github.com (Sectigo DV E36) and cloudflare.com (GTS WE1) are valid with the P-256 renewal note: both issuers are P-256, and both current certificates expire before 2027-03-15.
  - Watchtower ingests v4 records: `EC_KEY_RECOVERABLE` → critical, `P256_CA_ISSUER` → medium. Its self-test is 40/40.
  - **Suites:** Detector Self-Test 64 suites, all passing. pytest: 2199 passed, 3 failed, the same three as #1157 and #1158 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
  - **Rendered** in Chromium at 1000 px and 390 px (live results plus lab-built distrust and recoverable-key rows): no page overflow, both new badges, and the toggle fits a phone.
- **Upstream gaps found, reported and not patched:**
  - `certwatch_ondemand_test.py` starts `openssl s_server -accept ::1:<port> -6`, which OpenSSL 3.5 rejects as malformed; it needs `[::1]:<port>`. The check self-skips where IPv6 is off, so it fails on any host with IPv6. With the bracket form it passes 33/33.
  - The on-demand patch keeps only the P-256 codes from `ChainAnalyzer`, so chain-wide `EC_KEY_RECOVERABLE` and `DSA_IN_CHAIN` are dropped, although the README says the on-demand tool runs the same check. Ragnar adds the chain checks.
  - The patch builds a new `ChainAnalyzer`, reloading the root store, for every target. Ragnar keeps one per process.
  - "needs Python 3.13+ for the chain" is also shown on 3.13 when a server presents no chain.
  - The four units' `Documentation=` lines carry a `https://github.com/<you>/...` placeholder.
  - The small-scalar tables for the recoverable-key check take 0.9 s on a Pi 5 for P-256 and P-384, once per process. This was not measured upstream for a Pi Zero 2 W.
- **CVE index:** 567 named / 460 detected → **569 / 462** (KEV unchanged at 75, catalog 2026.12.18). Cert Watch 4 → 6 named and detected, 1 on KEV (CurveBall).
- **Module visibility matrix:** counts edited in place, with no new render. The header 460 → **462 CVEs** · 75 KEV, and the Cert Watch card on L6 "4 CVEs" → **"6 CVEs"**. Only the master, its docs copy and the L6 band changed; token `20261221-cert-watch-v4-matrix`.
- **Not changed:** the Ragnarmobile catalog (the app's Cert Watch entry calls the same route and shows the verdict as text) and the language packs (new card text falls back to English, as for the modules ported since 2026-12-10).
- **Docs:** [certwatch.md](certwatch.md) (the v4 README, plus an "In Ragnar" section), [certwatch-cve-preflight.md](certwatch-cve-preflight.md), [certwatch-root-store.md](certwatch-root-store.md), [nettools.md › Cert Watch](nettools.md#cert-watch) (also corrects its self-test command, `cert-selftest`, not `tls-selftest`), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md)

### 2026-12-20

#### feat(net): Linux Guard v2 — every interface type (Wi-Fi managed and monitor mode, USB, tunnels, modems), multi-interface daemon
*branch `feature/linux-guard-v2`*

- **Linux Guard v2:** the drop's `python/linuxguard.py` and `python/linuxguard_selftest.py`, vendored byte-identical (still v0.1.0-dev, still stdlib only, still never transmits). Same eleven codes and same three CVEs; what changed is where it can listen:
  - **Every link type.** Wired and USB NICs, the USB gadget, bridges and veths decode as Ethernet. Wi-Fi in managed mode gives this unit's own traffic, already decrypted by the kernel. Wi-Fi in monitor mode gives radiotap / 802.11 data frames (QoS, 4-address, HT control, FCS trimmed; protected, null-data and A-MSDU frames are skipped). tun, WireGuard, Tailscale, PPP and LTE/5G modems decode as raw IP. Anything else (IPoIB) is skipped and named once, never guessed as Ethernet.
  - **One sensor, many interfaces:** `--iface eth0,usb0,wlan1` or `any`. Each packet's link type comes from its own `sockaddr_ll`, and every finding carries its `iface`. An interface that is unplugged or torn down is closed and reopened by name when it returns, while the others keep capturing. A permanent socket fault (no `CAP_NET_RAW`, `AF_PACKET` blocked) now fails loudly instead of idling.
  - **IPv6 bounded by its payload length**, so Ethernet padding and a trailing 802.11 FCS never reach the parsers.
  - Every finding carries `fixed_in_note`: the fixed-in list is upstream stable numbers, and distro and vendor kernels backport under their own.
- **Ragnar:**
  - **The card is no longer LAN-only.** It lists every interface (wired, USB, Wi-Fi, tunnels, modems). Auto picks a wired link with carrier, else the default-route interface. The scan reads the interface's ARPHRD from sysfs and maps it through the engine's own table to a pcap link type, shown on the result line ("Interface: tun0 (raw IP)"). An interface the engine does not decode is refused with its ARPHRD.
  - **Capture filter per link type:** the VLAN-aware form on Ethernet framing; on raw IP and 802.11 the same filter without the VLAN terms, which libpcap rejects there ("no VLAN support for Raw IP").
  - The card text says the fixed-in list is upstream stable releases and that distro kernels carry the fixes under their own numbers. The result carries `fixed_in_note` and `link_type`.
  - **Daemon unit** `scripts/linuxguard@.service`: takes one interface, a comma-separated set (written `\x2c` in the unit name; `systemd-escape` prints it) or `any`.
    - `BindsTo` the device is gone, because the module now handles interfaces coming and going itself.
    - Options load from a shared `/etc/ragnar/linuxguard/linuxguard.conf` and then the per-instance `<instance>.env`, which wins.
    - It passes the set unescaped (`%I`). The author's unit passes `%i`, which hands the module `eth1\x2cusb0`.
  - The result's `link_type` is read from the pcap tcpdump wrote. gre and ip6tnl interfaces come out as Linux cooked, although their ARPHRD maps to raw IP; the engine decodes both, and the replay follows the file.
  - Self-test: the `linux_guard` suite is 73 → **93** checks (the module's 73 plus 20 adapter scenarios). New scenarios: a monitor-mode radiotap capture (QoS data SYN, a PTB with the FCS kept, a protected frame that stays silent), the ARPHRD-to-link-type map, interface pick against every interface on the box, and real `tcpdump` passes through the raw-IP, radiotap and Linux-cooked captures, each checking the file's link type.
- **Validation:**
  - **Module tiers** on this Pi (all match the README):
    - self-test 73/73;
    - conformance 89/89;
    - scapy cross-check 51,875/51,875 (seed 20261219, 1500 random per family including 802.11 / radiotap; 312 scapy divergences adjudicated by tshark, all on the module's side);
    - fuzz 29/29;
    - **bite 42/42 mutations caught** (1,711 s);
    - README verifier 42/43 run with its `--skip-bite` flag. The one miss is `systemd-analyze` warning about an unrelated unit on this box, as in v1; the module's unit verifies silently. Its own bite step gives the bite a fixed 900 s, which is less than the 1,711 s the bite takes on this Pi, so the bite's two checks were read from the logged run: exit 0, and 42/42 matches the README.
  - **Sealed network-namespace lab** with a real kernel peer passed **10/10** in 4 of 6 runs. The other 2 failed only the reopen check, and that is upstream gap 1 below: the module logged `tun0 link down; still listening`. hping3 is not installed here, so scapy sent the four shapes the lab script sends with it. Checks passed:
    - the raw-IP `tun0` decoded live alongside the veth in one sensor;
    - every finding tagged with its interface;
    - `tun0` deleted while the veth kept capturing;
    - `tun0` reopened by name when it came back;
    - the v1 checks: real TCP and MPTCP listener echoes, benign traffic silent, control sources silent.

    **Lab bite 5/5** mutations caught. Each mutation fails the lab every time, so the flaky reopen check cannot fake a catch.
  - **Ragnar's own capture in the same lab:** on the veth, the eleven codes (14 findings, Ethernet); on `tun0`, the seven attack codes the tun carries (raw IP). All 18 JSON-lines records (deduplicated by code and source) carry `iface`.
  - **Ragnar adapter:** self-test 93/93, and **25/25 mutations caught**: the 17 from v1, plus filter always or never VLAN-aware, link-type map bypassed, every interface forced to Ethernet, unknown interface accepted, undecodable link type accepted, and the pcap-header link-type reader dead or big-endian only.
  - **Unit** in a sealed network namespace with a veth and a tun in one instance (`linuxguard@lgtA\x2clgtun0`), **5/5**:
    - runs as `ragnar`, `CapEff` = `cap_net_raw` only;
    - shared and per-instance option files applied;
    - Ethernet and raw-IP findings live with their `iface`;
    - the veth kept capturing while the tun was deleted, and the tun was reopened when it came back;
    - `systemd-analyze security` 1.2;
    - torn down afterwards.
  - **Live on this box:** `wlan0` (managed Wi-Fi, Ethernet framing) and `tailscale0` (raw IP) each captured cleanly, and Auto picked `wlan0`. v1 refused both, since this box has no wired carrier.
  - **Suites:** Detector Self-Test 64 suites, all passing. pytest: 2199 passed, 3 failed, the same three as #1157 (`test_env_manager`, `test_zap_target_resolve`, and `test_watchtower_forseti`, which reads this box's real logs).
  - **Rendered** in Chromium at 1000 px and 390 px from the `tun0` lab result: no page overflow.
- **Upstream gaps found, reported and not patched** (the engine stays byte-identical; reproducers kept with the drop):
  - An interface that goes **down before it is removed** is never reopened. The kernel reports `ENETDOWN` once, at the down. If the module reads it while sysfs still shows the old ifindex, it logs `link down; still listening` and keeps the dead socket. That always happens after `ip link set <if> down`. On a plain removal it is a race: 1 of 6 delete cycles in the reproducer, 1 of 2 in the unit test, and 2 of 6 runs of the drop's own lab. The docs say to restart the instance when that is the interface's last journal line.
  - The author's unit passes `%i`, so the README's own `systemctl enable --now linuxguard@eth1,usb0,wlan1` hands the module the escaped name and it retries a non-existent interface forever. Ragnar's unit uses `%I`.
- **Not changed:** the CVE index (567 named / 460 detected / 75 KEV; Linux Guard 3 / 3 / 0), the visibility matrix, and the Ragnarmobile catalog. The app already offers every interface for capture tools, and the route is the same.
- **Docs:** [nettools.md › Linux Guard](nettools.md#linux-guard), [Watchtower](watchtower.md), [CREDITS.md](CREDITS.md)

#### feat(net): Linux Guard — passive guard for the Linux kernel's own network stack (3 CVEs); visibility matrix with Linux Guard
*branch `feature/linux-guard`*

- **Linux Guard** (new): a passive, detection-only guard for the **Linux kernel's own network stack** (IPv4 / IPv6 headers, fragment reassembly, TCP setup, tunnel error handling), so it covers every Linux host, appliance and container node on the segment. The module is vendored byte-identical as `python/linuxguard.py` v0.1.0-dev (stdlib only, never transmits) with its self-test tier `python/linuxguard_selftest.py`. Eleven codes across three remote-triggerable CVEs:
  - **CVE-2026-98432**, the IPv4 TCP-options use-after-free: an options SYN (**LNX-101**), a fragmented SYN (**LNX-102**), a TCP header split across fragments or a fragment at offset 1 (**LNX-103**), a burst of options SYNs (**LNX-104**), and an options SYN plus a fragmented duplicate on one 4-tuple, the published trigger sequence (**LNX-110**, critical). A host whose SYN-ACK echoes the options is reachable (**LNX-001**); with MPTCP it is the exploit's setup (**LNX-002**).
  - **CVE-2026-139281**, the IPv6 conntrack offset wrap: a first fragment whose last pre-Fragment extension header starts past byte 255 (**LNX-201**, critical).
  - **CVE-2026-43037**, the `ip4ip6_err` stack overflow: an ICMPv6 Packet Too Big / Address Unreachable behind a Destination Options or Routing header quoting IPv4-in-IPv6 (**LNX-301**), critical when the options-echo copy passes 40 bytes (**LNX-302**); IPv4-in-IPv6 traffic marks the tunnel endpoints (**LNX-003**).
  - The kernel version is not on the wire, so exposure findings say "verify this host's kernel" and every finding carries the fixed releases. None of the three is on CISA KEV.
- **Ragnar:**
  - **Linux Guard card** in Diagnostics › L7 after Liebert Guard (interface, seconds), `GET /api/net/linux-guard`, CLI `linux-guard` / `linux-guard-selftest`. One bounded `tcpdump` window replayed through the engine with the capture timestamps as its clock. The filter keeps IPv4 TCP with IP options or a fragment bit and IPv6 whose first header is an extension header or IPv4-in-IPv6, untagged / 802.1Q / QinQ. It reads fixed header bytes only, so libpcap's IPv6 extension-header blind spot cannot hide a chain.
  - Findings go to Watchtower (`/var/log/ragnar/linux_guard.jsonl`), and the new `linux_guard` Detector Self-Test suite has 73 checks (the module's 60 plus 13 adapter scenarios).
  - **Opt-in daemon** `scripts/linuxguard@.service`: the module on one interface, unfiltered, streaming to `/var/log/ragnar/linuxguard.jsonl`. It keeps the author's hardening and adds `IPAddressDeny=any`, the other guard units' Protect*/Restrict* set and memory and task caps. It runs as `ragnar` instead of a dedicated system user. Watchtower knows both sources.
  - **Guard result tables:** CRITICAL and HIGH severity pills had no background on every guard card, because their classes were not in Ragnar's pruned Tailwind build. They now use shades that are in it.
- **Module visibility matrix:** the new render adds Linux Guard to L7 (row 2, after Relay / Coercion Watch). Three stale things in it were fixed in place:
  - the header said 451 CVEs · 71 KEV; it now says **460 · 75**;
  - the HTTP Watch card said 66 CVEs / 33 KEV; it now says **71 / 37**, its lines taken from the previous master with 36 → 37 KEV;
  - the Modbus & LoRaWAN Watch card had the pre-v4 text; the v4 lines were taken from the previous master.

  The L7, L5 and L4 bands were re-cut (the render also moves the vertical "Passive capture" label up); L6 and L3–L1 are unchanged. The L7 button count goes 34 → 35; token `20261220-linux-guard-matrix`.
- **CVE index:** 564 named / 457 detected → **567 / 460**. KEV catalog 2026.12.16 → **2026.12.18**, which adds the Drupal JSON:API bypass `CVE-2026-154269` (HTTP Watch v24), so KEV-detected goes 74 → **75** and HTTP Watch has 71 detected, **37** on KEV. Linux Guard has 3 named, 3 detected, none on KEV.
- **Validation:**
  - **Module tiers** on this Pi (all match the README):
    - self-test 60/60;
    - conformance 77/77;
    - scapy cross-check 48,428/48,428 (seed 20261219; 299 scapy Timestamp-option mis-parses adjudicated by tshark, all on the module's side);
    - fuzz 21/21;
    - **bite 32/32 mutations caught**;
    - README verifier 38/39 (the one miss is `systemd-analyze` printing a warning about an unrelated unit on this box; the module's unit itself verifies silently).
  - **Sealed network-namespace lab** with a real kernel peer passed **6/6**. hping3 is not installed here, so scapy sent the three shapes the lab script sends with hping3: one Record-Route SYN, the same SYN in 16-byte fragments, and 20 Record-Route SYNs 20 ms apart. A real TCP listener's echoing SYN-ACK gave LNX-001, a real MPTCP listener's gave LNX-002, and benign TCP and fragmented ICMP stayed silent. Lab bite: **4/4** module mutations caught by the live lab.
  - **Ragnar's own capture in the same lab:** the same eleven codes (13 findings, verdict attack), and every JSON-lines record normalizes in Watchtower.
  - **Ragnar adapter:** self-test 73/73, and **17/17 mutations caught** (capture filter, mapping, link type, pcap clock, frame count, tables, module tier). The first run caught 13: three anchors weren't unique, and one was a real gap. No fixture had a fragmented SYN without IP options, so dropping the filter's MF bit went unnoticed. That fixture is in now.
  - **Unit** on a sealed veth on this Pi 5:
    - runs as `ragnar` with `CapEff` = `cap_net_raw` only;
    - 27 test frames gave the 10 codes they carry, and env-file arguments split as expected;
    - journal clean, `systemd-analyze verify` silent, `systemd-analyze security` 1.2;
    - torn down afterwards.
  - **Suites:** Detector Self-Test 64 suites, all passing; Watchtower self-test 40/40.
  - **pytest:** 2199 passed, 3 failed. `test_env_manager` and `test_zap_target_resolve` are the known ones. `test_watchtower_forseti` fails the same way on `main` on this box, because it reads the box's real `/var/log/ragnar` logs.
  - **Rendered** in Chromium at 1000 px and 390 px from the lab result: no page overflow.
  - This box runs kernel 6.18.65, which is at or past all three fixes.
- **HTTP Watch v24's bite** (owed from PR #1156) finished: **490/490 caught**, none escaped.
- **Docs:** [nettools.md › Linux Guard](nettools.md#linux-guard), [Watchtower](watchtower.md), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-17

#### feat(net): HTTP Watch v24 — Drupal JSON:API access bypass (SA-CORE-2026-020); matrix counts updated
*branch `feature/http-watch-v24-drupal-jsonapi`*

- **Drupal JSON:API access bypass** (`CVE-2026-154269`, SA-CORE-2026-020, published 16 December). Drupal's advisory says it **is being exploited**. Core's JSON:API module did not check access to restricted data, so an anonymous caller could filter or sort on fields it cannot read and infer their values. Fixed in 12.0.1, 11.5.1, 11.4.15 and 10.6.24; the advisory's stopgap is to uninstall JSON:API. Drupal rates it 17/25 Critical on its own scale, and NVD had not scored it, so the engine records no CVSS figure. Not on CISA KEV (catalog 2026.12.16). The engine goes from 86 to 88 codes:
  - **HTTP-133** (high; critical when the path reaches the user's `mail`, `pass` or `init`): a JSON:API filter or sort path that goes on past `target_id` or `target_revision_id`, which 11.5.1 answers with a 400. Query keys are decoded as PHP does, and where a path lands follows Drupal's own expansion, so an explicit `path` that wins over the filter id stays silent. Read over HTTP/1.1 and h2c under core's `/jsonapi` path, on any watched port, with no need for Drupal's own headers. The filter value is never kept. Other columns (`value`, `format` …) are covered by the fix but not flagged, because telling a column from a relationship there needs the site's field definitions.
  - **HTTP-134** (warn, posture, no CVE): a JSON:API response whose top-level `meta` lists the resources withheld from the caller (`omitted`). The fixed releases send it only with `jsonapi.debug` on, so the site is unpatched or has debug on. One per server; HTTP/1.1 only.
- **Ragnar:**
  - New result block `drupal_jsonapi` (HTTP-133 counts: total, reaching a sensitive field, by filter / sort, over h2c; and each server that sent `meta.omitted`).
  - Card lines and per-row notes; the JSON:API path in the evidence line is shown the bidi-safe way the IIS targets are.
  - Drupal JSON:API in the attack verdict text, the withheld-resources list in the posture one; the card now names 88 codes.
  - The engine gives the critical form its own rate-limit slot, and Ragnar's row fold already keeps severities apart, so a critical request after a high one from the same client keeps its own row.
- **Not fixed upstream in v24** (reported with v23, still open): a connect descriptor over 230 bytes still hides the Oracle listener leg, the cross-check's python-oracledb test still crashes when the CONNECT and DATA packets arrive separately (it did here again on the first run), and the engine's catalog still records IIS2Bleed as not KEV (Ragnar takes the flag from its own snapshot).
- **Module visibility matrix:** header 456 → **457 CVEs detected** · 74 KEV; HTTP Watch card 70 → **71 CVEs** · 36 KEV. Edited in place in the graphic's own font; only the header and the L7 band changed; token `20261217-http-v24-matrix`.
- **CVE index:** 563 named / 456 detected → **564 / 457**; KEV-detected stays 74 (catalog 2026.12.16, unchanged). HTTP Watch: 114 named, 71 detected, 36 on KEV.
- **Validation:**
  - **Engine drop tiers** on this Pi, with Drupal core 11.5.0 and 11.5.1 cloned from the `drupal/core` GitHub mirror (the fix confirmed in `FieldResolver.php`; `Filter.php` and `Sort.php` byte-identical across it):
    - self-test 4694/4694;
    - conformance 1378/1378 (README 1284), the source contract against Drupal's own files included;
    - dual-stack parity 1078/1078;
    - cross-check 1754/1754 with 21 oracles skipped, the 19 path vectors run through Drupal's own expansion code and the 12 key shapes through PHP 8.4's `parse_str` included (README 759 with 37 skipped, in a container with fewer oracles). The unmodified tier crashed again in the Oracle check above;
    - README verifier 1251/1253 (the conformance count and the cross-check crash).
  - **Bite** (the drop's 490 mutations) is still running: 42 of 490 caught so far, 0 escaped. The result goes in the next release entry.
  - **HTTP Watch v23's bite** (owed from PR #1155) finished: **469/469 caught**, none escaped.
  - **Ragnar:** HTTP Watch's adapter self-test 220 → 232 scenarios, all passing, including pcap legs over IPv4 and over IPv6 behind a Hop-by-Hop header. 13/13 mutations caught (5 in the adapter, 8 in the engine paths it relies on); a first run missed two, one a weak test (fixed) and one a mutation the engine's duplicate media-type check makes harmless (rewritten to remove both checks). Detector Self-Test 63/63 suites. pytest: 2,200 passed; the two failures main also has (`test_env_manager`, `test_zap_target_resolve`) are unchanged.
  - **Live** on loopback, in a fresh process through Ragnar's capture helper, against a JSON:API stand-in (not Drupal): curl requests past `target_id` over IPv4 and IPv6 and as a percent-encoded condition path gave HTTP-133 high; sorts reaching `mail` (IPv6) and `init` (h2c) gave HTTP-133 critical; the stand-in's `meta.omitted` answer gave HTTP-134; the column-last, explicit-path and plain-sort requests stayed silent; neither canary (the filter value, the omitted link) was in the result.
  - **Rendered** in Chromium at 1000 px and 390 px from the live result: no horizontal overflow.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

#### feat(net): HTTP Watch v23 — Oracle24Shell (Oracle XML DB); the \*Shell graphic and the matrix counts updated
*branch `feature/http-watch-v23-oracle24shell`*

- **Oracle24Shell** (`CVE-2026-127507`, CVSS 9.8): Oracle XML DB's HTTP login parser runs before any password is checked, and an `aws` Authorization header whose quoted user name has no closing quote makes it write past a buffer, which can run code as the oracle account. Fixed in Oracle's December 2026 patch (19.33, 23.26.4, CPU465 for 21c). Not on CISA KEV in catalog 2026.12.16. The engine goes from 84 to 86 codes:
  - **HTTP-131** (high): an `aws` or Basic `Authorization` / `Proxy-Authorization` header whose credential starts with a quote and reaches the `:` before any closing quote. The scheme is matched in any case and a Basic token is decoded once. A compliant `aws "user":…` header and ordinary AWS credentials (S3 `AWS AKID:sig`, SigV4) are silent. Only the shape is recorded (`empty_quoted` or `unterminated_quoted`), never the credential. It runs on every watched port, including XDB's own HTTP port 8080, and over h2c.
  - **HTTP-132** (info, posture, no CVE): a TNS CONNECT asking the Oracle listener for XDB over HTTP (`PRESENTATION=HTTP` and/or a service or SID ending in `XDB`). One per listener.
  - **The listener port 1521 is now watched by default.** A flow that starts with a TNS CONNECT is framed as TNS. HTTP carried inside its DATA packets is checked by HTTP-131 only; no other HTTP rule runs on database traffic.
- **Ragnar:**
  - New result block `oracle_xdb` (HTTP-131 counts by shape and by transport, TNS flows seen, and each listener that asked for XDB over HTTP).
  - Card lines, per-row notes and a TNS flow count in the stats line; Oracle24Shell in the attack verdict text.
  - HTTP Watch's card now names 86 codes and port 1521.
- **KEV:** CISA's catalog 2026.12.16 adds **IIS2Bleed** (`CVE-2026-145705`). HTTP Watch's engine still records it as not KEV, so Ragnar takes the flag from its own snapshot, the same way it does for NemesIIS. The card and docs now mark it KEV.
- **Two limits on the listener leg**, measured here and reported upstream:
  - A client whose connect descriptor is longer than 230 bytes sends it in its own packet after a short CONNECT. v23 reads the descriptor only from inside the CONNECT, so HTTP-132 and the listener-leg HTTP-131 do not fire on such a session. python-oracledb 26.2 sends 284 bytes on this box with its default fields; a live capture confirmed no finding. XDB's plain-HTTP port is not affected.
  - The leg buffers an ordinary database session's client data (up to 1 MiB per flow) while it looks for an HTTP header, about 1 ms per packet on a Pi 5 once full. On a segment with a busy database and no XDB over TNS, take 1521 out of the port list.
- **\*Shell family coverage graphic** refreshed: 25 families, 35 CVEs (was 24 / 34), with a new Oracle24Shell row. All 35 CVEs are *detected* in the [CVE index](CVE.md). The graphic marks 15 families as KEV; IIS2Bleed joined KEV after it was drawn, so 16 are. The caption in nettools.md says so.
- **Module visibility matrix:** the header now reads 456 CVEs detected · 74 KEV, and the HTTP Watch card 70 CVEs · 36 KEV (were 455 · 73 and 69 · 35). Edited in place in the graphic's own font, as on 14 December. Only the header and the L7 band changed; the L7 band is re-cut, and all 16 image links use the new cache-bust `20261217-http-v23-matrix`.
- **CVE index:** 562 named / 455 detected → 563 / 456; KEV-detected 73 → 74 (catalog 2026.12.16). HTTP Watch: 113 named, 70 detected, 36 on KEV.
- **Validation:**
  - **Engine drop tiers** on this Pi:
    - self-test 4588/4588 (its README says 4590);
    - conformance 1318/1318 (README 1268);
    - dual-stack parity 1055/1055;
    - cross-check 1723/1723 with 21 oracles skipped. The first cross-check run crashed in the new python-oracledb check: the descriptor here is over 230 bytes, so the CONNECT held no connect data. The second run passed only because the CONNECT and the DATA packet happened to arrive in one `recv()`, and the check reads that whole buffer rather than the packet the engine sees. Reported upstream;
    - README verifier 1191/1194: the two stale counts above, and the cross-check crash.
  - **Bite** (the drop's 469 mutations) is still running: 55 caught so far, 0 escaped. It runs with python-oracledb hidden, so the timing-dependent check above cannot decide its baseline. The result goes in the next release entry.
  - **Ragnar:** HTTP Watch's adapter self-test 207 → 220 scenarios, all passing, including pcap legs for the TNS listener over IPv4 and XDB's HTTP port over IPv6 behind a Hop-by-Hop header. 13/13 mutations caught (5 in the adapter, 8 in the engine paths it relies on). Detector Self-Test 63/63 suites. pytest: 2,200 passed; the two failures main also has (`test_env_manager`, `test_zap_target_resolve`) are unchanged.
  - **Live** on loopback, in a fresh process through Ragnar's own capture: real python-oracledb CONNECTs over IPv4 and IPv6 gave HTTP-132; the shape inside TNS on 1521, in an `aws` header over IPv4 and in a Basic header over IPv6 gave HTTP-131; a compliant `aws` header and a SigV4 header stayed silent; the credential canary was nowhere in the result. The stand-in listener sends nothing back, and no Oracle software ran.
  - **Rendered** in Chromium at 1000 px and 390 px from the live result: no horizontal overflow.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [nettools.md › \*Shell family coverage](nettools.md#shell-family-coverage), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-14

#### feat(rf): ESP-SDR on an ESP32-C5 — 5 GHz and low 6 GHz presets
*branch `feature/esp-sdr-c5-5ghz`*

- **Eight new presets for an ESP32-C5:** `5.2G · 5.3G · 5.5G · 5.6G · 5.7G · 5.8G · 5.9G · 6.0G`. Each is one 80 MHz window on the 20 MHz Wi-Fi channel grid, from U-NII-1 (5170–5250, ch 36–48) to the bottom of 6 GHz (5945–6025, 6 GHz ch 1–13). The firmware tunes up to 6000 MHz, so `6.0G` is the highest window.
- **They appear only for a C5.** The node says what it is (`INFO` → `C5SDR …`). The status call lists the presets it can receive in `detect.bands`, and the RF Waterfall page shows the 5/6 GHz buttons and widens Manual tune to 2200–6025 MHz only then. An S3 keeps its 2.4 GHz presets, and asking the API for a 5 GHz preset on one returns *"The 5.5 GHz band needs an ESP32-C5"*. Each button's tooltip gives its window and channels, and the synthetic view labels the Wi-Fi channels in the window.
- **Zoom on a C5 works at every width.** A zoom of 16 MHz or less asked for 16 MS/s, which the C5 does not have (its rates are 80/40/20/10/8/4 MS/s). A zoom now picks the slowest rate the node lists in `SPECINFO?` that still covers the span: 10 MS/s for a 10 MHz zoom on a C5, 16 MS/s on an S3, as before. A zoom past 6 GHz keeps the centre at 6000 MHz.
- **Dashboard:** the SDR card reads *ESP-SDR (2.4 + 5–6 GHz)* when a C5 is attached.
- **Ragnar Mobile** lists the presets the box sends, so a C5 shows them in the app as well. The app update adds a line under the band chips with the window and channels, and the ESP-SDR source shows *2.4 + 5–6 GHz · ESP32-C5*.
- **Validation:** `esp_sdr.py selftest` 39/39 (was 29), with new checks for C5 and S3 presets, the channel grid, C5 and S3 zoom rates, the 6 GHz centre limit, and an S3 refusing a 5 GHz preset. `start`/`detect` were run against a simulated C5 and S3 identity. The page's preset logic was run in node, and its inline script passes `node --check`. No C5 is attached to the dev box, so reception has not been tested here. The ESP-SDR project has measured C5 reception at 5180–5800 MHz on one board; above 5.8 GHz is least proven.
- **Docs:** [rf-waterfall.md › ESP-SDR panel](rf-waterfall.md#esp-sdr-panel-esp32-on-chip-fft), [README (root)](../README.md)

#### docs(matrix): the module visibility matrix brought up to date — Email Domain Check, L7 count 34
*branch `feature/visibility-matrix-email-domain`*

- There was no new render of the matrix this time, so the current graphic was edited in place, in its own font (Inter).
  - L7's active tools get a second row with **Email Domain Check** (added in #1152), and the L7 layer button now counts **34** modules (was 33).
  - The header reads 20 active tools and 455 CVEs detected · 73 KEV (was 19 and 451 · 71), the figures from the [CVE index](CVE.md).
  - Two L7 cards had fallen behind their modules. HTTP Watch now shows 69 CVEs and 35 on KEV (was 66 and 33, before v21 and v22). Modbus & LoRaWAN Watch now shows v4: `502/802 · ENIP · CODESYS · 27 codes` and `PLC2Shell · LoRa backhaul, not RF` (was 19 codes).
- The master grew by 52 px (2160×5236), so the L7 band is re-cut (1400×813). The L1–L6 bands are unchanged: they match the new master shifted by 52 px as closely as they matched the old one. The docs copy is byte-identical to the master. New cache-bust `20261214-email-matrix` on all 16 image links.
- **Validation:** before editing, each text-drawing step redrew the graphic's original text by the same method and matched it. Every count on the L7 cards was checked against the CVE index's per-detector table; only the two above were out of date. The running web UI serves the new master and L7 band under the new token, and the L7 button reads 34.
- **Docs:** [nettools.md › Module visibility matrix](nettools.md#module-visibility-matrix)

#### feat(net): Email Domain Check — SPF, DKIM, DMARC, MTA-STS; the \*Shell family graphic refreshed
*branch `feature/email-domain-check-shell-graphic`*

- **Email Domain Check** is a new card in Network › Diagnostics › L7 › Active tools, after IP Attribution. Give it a domain or an email address. It shows whether someone can send mail that claims to come from that domain, and whether mail to the domain is protected in transit.
  - It reads SPF, DMARC (walking up to the parent domain like receivers do), DKIM keys, MTA-STS and TLS-RPT. It also resolves every MX host to find one that no longer exists (a **dangling MX**: whoever registers that host's domain receives this domain's mail).
  - Two labels: the DMARC verdict (enforced, partial, monitor-only, unprotected, unknown, nxdomain) and inbound TLS from MTA-STS (enforced, testing, none, broken, unknown, n/a). There are 41 finding codes, listed worst first. Repeats of one code show once with a count, because a domain with a catch-all revoked DKIM key (example.com has one) otherwise gives 26 identical rows.
  - A failed lookup is never reported as a missing record, and a domain the resolver says doesn't exist gets one finding only. A network that filters DNS would otherwise make every domain look unprotected. Under *DKIM selectors and resolver* you can recheck through another resolver (IPv4 or IPv6) and give the DKIM selectors to try; with none given it tries 26 common ones.
  - Active tool: DNS queries to the resolver, plus one HTTPS request per address family for the MTA-STS policy file. Nothing is sent to the domain's mail servers. Engine vendored byte-identical at `python/email_domain_check.py` (stdlib only). Endpoint `POST /api/net/email-domain`.
- **\*Shell family coverage graphic** refreshed: 24 families, 34 CVEs, 15 families on CISA KEV (was 21 / 32 / 14).
  - New rows: NemesIIS (`CVE-2026-142748`, on KEV), IIS2Bleed (`CVE-2026-145705`) and PLC2Shell (`CVE-2026-127148`, caught by Modbus & LoRaWAN Watch in CODESYS traffic).
  - ToolShell now lists only the sign-out bypass HTTP Watch flags (`CVE-2025-49706` / `CVE-2025-53771`), so every CVE on the graphic is detected directly.
  - Checked against Ragnar before shipping: all 34 are *detected* in the [CVE index](CVE.md), and every family's KEV marking matches the CISA catalog. Five CVSS figures differ from HTTP Watch's catalog, the same five as in the previous graphic (vendor or CVSS 4.0 scores against NVD's 3.1).
- **RDAP card:** the lines between rows were drawn in bright white, because their colour class is not in Ragnar's pre-built stylesheet. They now use a colour that is.
- **CVE index:** regenerated; CISA's KEV catalog 2026.12.11 adds one CVE Ragnar doesn't name, so every count is unchanged (562 named, 455 detected, 73 on KEV).
- **Earlier bite result:** HTTP Watch v22's bite (PR #1150), still running when that PR was opened, finished with 458 of 458 mutations caught.
- **Validation:**
  - **Engine self-test:** 359/359 on this Pi, the IPv4 and IPv6 suites both (fixture DNS and HTTPS servers on loopback).
  - **Ragnar:** `tests/test_email_domain_check.py` (11 tests) runs the engine self-test and drives the adapter and the endpoint, through Flask's test client, against the same fixtures. All 17 mutations in the adapter and endpoint are caught. pytest: 2,200 passed; the two failures that main also has (`test_env_manager`, `test_zap_target_resolve`) are unchanged. Detector Self-Test: 62 of 63 suites pass. DNS Doctor's `asn_set drops unknown` fails, which is the known open bug where a `dig` error naming this Pi's resolver (100.100.100.100) is read as AS100; nothing here touches it.
  - **Live** from this Pi through its own resolvers (Tailscale, IPv4 and IPv6) and 1.1.1.1: google.com, example.com, proton.me, an email address at github.com, and a name that doesn't exist. Two results were checked against `dig` and `openssl`: Proton's DMARC record really has no report address, and GitHub's `k1` selector really is a 1024-bit Mailchimp key, reached through a CNAME. The MTA-STS policy was fetched over HTTPS for real.
  - **Rendered** in Chromium at 1000 px and 390 px, for a spoofable domain, a dangling MX and example.com.
- **Docs:** [nettools.md › Email Domain Check](nettools.md#email-domain-check), [nettools.md › \*Shell family coverage](nettools.md#shell-family-coverage), [CVE index](CVE.md), [CREDITS.md](CREDITS.md)

### 2026-12-12

#### fix(ip-intel): keep RDAP data when port43 is not whois.\<rir\>.net, and show the Network line again (PR #1151)
*branch `fix/ip-intel-indentation`, contributed by cleoanka*

- **IP Attribution kept no registry data** for an address whose registry record names a WHOIS server other than `whois.<registry>.net` (registro.br is one). The lookup crashed on a variable defined one indent level too deep, so the record lost its network name and abuse contact, on the Diagnostics card and in attack-alert enrichment. `python3 ip_intel.py --self-test` crashed the same way.
- **The text report's `Network :` line** was never printed for a public address: it sat after a `return`.
- Both lines are back at the right indent. The self-test's full-confidence fixture now includes the allocation date that the score has needed since July. 4 new tests in `tests/test_ip_intel.py`.
- **Validation** (on this Pi, before merging): the self-test crashes on main and passes 41/41 with the fix. The 4 new tests all fail against main's code. A live lookup of a registro.br address lost its network name and abuse contact on main and keeps both with the fix.

### 2026-12-11

#### feat(net): HTTP Watch v22 — IIS path equivalence; Modbus & LoRaWAN Watch v4 — EtherNet/IP and CODESYS
*branch `feature/http-v22-modbus-lorawan-v4`*

- **HTTP Watch v22** (engine re-vendored, 82 → 84 codes, both in tier B).
  - **HTTP-025 / HTTP-026 — IIS path equivalence** (`CVE-2026-105519`, CVSS 8.1, on CISA KEV since 10 December 2026). The request target holds an ASP.NET cookieless token and a `..` segment right before the `?`. On the second pass after the ASP.NET filter strips the token, IIS records where the query starts before it backs out the `..`, and the request walks past ASP.NET's access rules and returns a page's source. Neither ingredient fires alone, and the dots must be the last thing in the path.
    - HTTP-025 (critical) reads the raw target.
    - HTTP-026 (high) is the spelling that only forms after one percent-decode. It is critical on an Exchange server, where that spelling crashed the OWA or ECP worker in about half of the published test rounds. The engine knows a server is Exchange from its paths or from response headers only Exchange sends.
  - Two notes come from the server's answers and never decide a finding: the server already answered with the error page of an unpatched IIS, or this client was just sent to a login for the same file.
  - A request that is also NemesIIS is reported under both codes, linked, because each needs a different update.
- **Ragnar (HTTP):**
  - The card now names the update each IIS bug needs: NemesIIS the **.NET Framework** update of 8 December, IIS2Bleed the **Windows** update of 8 December (it fixes HTTP.sys), path equivalence the **out-of-band Windows update of 10 December** (Server 2022 build 20348.6019, Server 2025 26100.34034). The IIS2Bleed line used to say only "install the update", which read as if one update fixed both.
  - A path-equivalence request sent after the server showed its unpatched error page keeps its own row, so the earlier request cannot hide that sign. The encoded spelling keeps one row per severity.
  - `iis` in the result adds `path_equivalence`, `patheq_exchange` and `patheq_unpatched_tell`. The card shows a summary line and a note per finding, and raw request targets get the same `[U+XXXX]` treatment as decoded ones.
- **Modbus & LoRaWAN Watch v4** (package re-vendored: `enip.py`, `codesys.py` and `tiers.py` are new, `sensor.py` and `modbuswatch.py` changed; 19 → 27 codes).
  - **EtherNet/IP + CIP** (`MBW-200..204`, ports 44818 and CIP Security 2221). These are the moves of the TURNTAG tool against internet-exposed Rockwell PLCs (CISA AA26-097A), which uses ordinary engineering services, so no CVE applies.
    - A device census from ListIdentity.
    - A session with a public address.
    - A CIP or PCCC write from a host outside the learned engineering set; critical from a public address.
    - A PCCC CPU mode change (critical).
    - A controller reached in cleartext that never showed CIP Security.
  - **CODESYS V3** (`MBW-300..302`, ports 11740–11743, 1217 and UDP 1740–1743).
    - A channel block that writes past the buffer the two sides negotiated. Out of order, that is **PLC2SHELL** (`CVE-2026-127148`). The in-order overrun, which still affects the fixed runtime, is reported with no CVE.
    - A block past its declared total.
    - A channel opened from a host outside the learned set.
- **Ragnar (Modbus):**
  - Both tiers run inside the existing **Modbus scan**: one capture, the same button (now **Scan Modbus · EtherNet/IP · CODESYS**) and the background rotation. LoRaWAN keeps its own button.
  - Each protocol learns its hosts in its own window. EtherNet/IP and CODESYS learn for seven days, the module's default. The learned hosts are kept in `data/modbus_watch.json` beside the Modbus baseline, and **Arm now** / **Re-learn** act on all three. Declared OT subnets count as internal for the public-address check.
  - The out-of-order (CVE) and in-order CODESYS overruns keep separate rows, and the tiers' own severity raises (a public source) are shown.
  - The verdict: a critical or high **abuse** finding is `plc-abuse`. A high **exposure** finding (an EtherNet/IP session with a public address) is `suspicious`.
  - CRITICAL findings now reach Watchtower too. The card shows each protocol's learning state, the EtherNet/IP devices it saw and each finding's details. The CLI gains `--tier-learn` for pcap replays.
- CVE index 560 / 453 → **562 / 455**. KEV-detected 72 → 73 (catalog 2026.12.10, which also now records ransomware use for NemesIIS).
- **Earlier bite result:** HTTP Watch v21's bite (PR #1147), still running when that PR was opened, finished with 443 of 443 mutations caught.
- **Validation:**
  - **HTTP drop tiers:**
    - Passed: self-test 4505/4505, conformance 1267/1267, dual-stack parity 1036/1036, cross-check 1711/1711.
    - The cross-check skipped 21 oracles whose toolchains are not here, including CyberOK's Suricata rules for this CVE: Suricata is not installed.
    - README verifier 1143/1146: the misses are the README's own stated counts, which this freeze outgrew.
    - The cross-check's System.Uri test needs Mono, so it was run against .NET 8's System.Uri: 7/7.
    - The drop's bite (458 mutations) was still running when this was opened, with 62 of 62 caught so far. Its result comes with the next release, or as a patch release if anything escapes.
  - **Modbus drop tiers:**
    - The verifier passes 315/315, and the 12 tiers pass 900 checks, including both new tiers' conformance, bite (7/7 and 7/7), capture-filter and live-socket labs.
    - The sealed Modbus/LoRaWAN lab (tier 5) fails 3 checks on this Pi, as it did for v3. Its IPv6 leg runs live on `::1`, so attacker and learned host share one address. With its own frame-replay fallback, which uses distinct addresses, it passes.
  - **Ragnar adapters:**
    - HTTP suite 197 → 207 scenarios, Modbus suite 46 → 66.
    - Mutations caught: HTTP 11/11 (4 in Ragnar's code, 7 in the engine) and Modbus 11/11 (9 in Ragnar's code, 2 in the package), each by the scenario aimed at it.
    - Detector Self-Test: all 63 suites pass.
    - pytest: 2,185 passed. The two failures that main also has (`test_env_manager`, `test_zap_target_resolve`) are unchanged.
  - **Live** (real sockets, real `tcpdump`, through Ragnar's own capture code):
    - HTTP Watch on loopback with real `curl` against a stand-in IIS (HTTP/1.1 and h2c, IPv4 and IPv6). It produced:
      - the literal shape with both notes;
      - the encoded shape made critical by an Exchange path and by Exchange response headers;
      - NemesIIS and path equivalence from one request, linked.
      - The page's text never reached the result.
    - The Modbus scan in a network namespace with distinct IPv4 and IPv6 addresses (real TCP on 44818 and 11740). It produced:
      - the Rockwell device census;
      - a rogue CIP write;
      - a CPU mode change;
      - the out-of-order CODESYS overrun naming the CVE;
      - a rogue channel open.
      - The engineering host's own write stayed quiet. Nothing was written to `data/` or `/var/log`.
  - **Rendered** in Chromium at 1000 px and 390 px.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [nettools.md › Modbus & LoRaWAN Watch](nettools.md#modbus--lorawan-watch), [watchtower.md](watchtower.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [README (root)](../README.md)

### 2026-12-10

#### [#1148](https://github.com/PierreGode/Ragnar/pull/1148) — fix(display): the 1.44" LCD HAT is easy to find — same screen names on the Wi-Fi page and in Config, and the right path in the docs
*branch `fix/display-picker-labels`*

- **Why:** users with the 1.44" ST7735S LCD HAT reported it missing from the display list. Config already listed it, but under a Config sub-tab the docs and installer didn't name, and the first-boot Wi-Fi page called it just "ST7735S TFT".
- **The first-boot Wi-Fi page** names every screen exactly as **Config → Advanced → Display** does, in the same order: *1.44" ST7735S LCD HAT + joystick (128x128)*, *1.9" M5Stack CardputerZero ST7789 V3 (320x170)*, *1.69" Whisplay ST7789 TFT (240x280)*, the e-Paper versions with sizes, and so on. The names already had translations, so German, Spanish and French show them too.
- **The field is called Display Type** (was "EPD Type"), because it picks TFTs, OLEDs, LCDs and LED matrices as well as e-Paper.
- **The path is Config → Advanced → Display.** The installer's closing hint, `installhead.sh`, `set_display_mode.sh` and the docs said "Config → Display" or "Display settings", names the web UI doesn't use.
- **New test** `tests/test_display_picker_names.py`: both pages list the same screens, with the same names, in the same order, and the field is called Display Type. Putting back the old "ST7735S TFT" or "EPD Type" makes it fail.
- **Docs:** [nettools.md › Field-test pad](nettools.md#field-test-pad-144-lcd-hat--joystick), [INSTALL.md](INSTALL.md), [hardware-gen2.md](hardware-gen2.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [knowledgebase.md](knowledgebase.md), [M5StackCardputerZero.md](M5StackCardputerZero.md), [ups-hat.md](ups-hat.md), [hg-hat.md](hg-hat.md), [ragnar-os.md](ragnar-os.md), [README (root)](../README.md)

#### fix(network): Clear button for the Discovered Hosts list
*branch `fix/clear-discovered-hosts`*

- **Network → Hosts → Discovered Hosts** has a **Clear** button beside the host count. Moving from one client site to the next on the same network (wired Ethernet is filed under one shared `LAN` network) kept the previous site's hosts and IPs in the table; Clear empties it after a confirm prompt.
  - Deletes every row of the viewed network's hosts table, with each host's scan history.
  - On the network Ragnar is attached to, it also empties the ARP cache and resets the live presence monitor, so the next ARP sweep (about a minute) brings back only the hosts on the current network.
  - Every open browser refreshes its table. Credentials, loot and scan reports are kept; the Assets sub-tab reads the same table, so it refills with the next scan and keeps its tags and event history.
- New endpoint `POST /api/network/hosts/clear` (honours `?network=<slug>` like `/api/network/stable`), `DatabaseManager.clear_all_hosts()`, `HostPresenceMonitor.forget_all()`. Tooltip translated (de/es/fr).
- **Validation:** 7 new tests (`tests/test_clear_discovered_hosts.py`: DB clear + scan-history cascade, presence reset, the endpoint end to end through Flask's test client against `/api/network/stable`, GET clears nothing, DB failure leaves the caches alone). Both mutations (skip the ARP-cache reset; skip the DELETE) are caught. Rendered in Chromium at 1280 px and 390 px: the button sits beside the count, wraps under the title on a phone, and the click empties the table.
- **Docs:** [scanning-and-attacks.md › Clearing the Discovered Hosts list](scanning-and-attacks.md#clearing-the-discovered-hosts-list), [README (root)](../README.md)

#### feat(net): HTTP Watch v21 — IIS tier: NemesIIS and IIS2Bleed
*branch `feature/http-watch-v21`*

- **HTTP Watch v21** (engine re-vendored, 80 → 82 codes, both in tier B).
  - **HTTP-023 NemesIIS** (`CVE-2026-142748`, CVSS 9.8, now on CISA KEV): an ASP.NET runtime-compilation flaw in .NET Framework 3.5 and 4.6.2–4.8.1. It fires on a request target holding a cookieless session token and a path segment of three or more dots: high as the traversal probe, critical with a non-ASCII VB quote or line break as well (the compile breakout). Never on one of those alone. The token grammar and the breakout characters are ported from `System.Web`'s and Roslyn's own source. The decoded target is logged to 256 bytes only.
  - **HTTP-024 IIS2Bleed** (`CVE-2026-145705`, CVSS 7.5, critical): a server's range response that ends before it starts, in its `Content-Range` header or in any part of a multi-range answer. That is the HTTP.sys memory leak itself, not an attempt, and the leaked memory can hold the site's `machineKey`. It names the CVE over cleartext HTTP/2 (h2c); the same broken range over HTTP/1.1 is reported with no CVE. Only part headers are read; the leaked bytes are never kept.
- **Ragnar:**
  - Findings that differ in their CVE list now get their own row, so an h2c IIS2Bleed leak and an HTTP/1.1 broken range from the same server are never merged under one attribution. The NemesIIS probe and breakout keep separate rows too.
  - CISA added NemesIIS to KEV in catalog 2026.12.09, a day after the engine's catalog was checked. A finding now counts as KEV when either the engine or Ragnar's own KEV snapshot (`scripts/cisa_kev.json`) says so. This also corrects Shellshock's CVE-2014-6278, which the engine marks not KEV but CISA lists.
  - The card adds an IIS summary (`iis` in the result) and a line per finding saying which stage or transport it is.
  - The card now brackets IPv6 server addresses (`[::1]:8888`), and shows a request target's non-ASCII characters as code points (`[U+2028]`), so attacker-chosen invisible or direction-changing characters can't hide.
- CVE index 558 / 451 → **560 / 453**; KEV-detected 71 → 72 (catalog 2026.12.09). Docs: CREDITS self-test count corrected to 63 suites.
- **Validation:**
  - **Drop tiers:** self-test 4255/4255, conformance 1225/1225, dual-stack parity 976/976, cross-check 1692/1692 (21 oracles skipped, their toolchains are not on this box), README verifier 1085/1089 (the misses are the README's own self-test and conformance counts, which this freeze outgrew, and its cross-check leg, which needs root for the oracles and ran without). The drop's bite (443 mutations, about 2 hours here) was still running when this was opened, with 94 of 94 caught so far; its final result comes with the next release, or as a patch release if anything escapes.
  - **The two pinned IIS sources** match upstream byte for byte (Roslyn `232cbff`, referencesource `ec9fa9a`). The cross-check's System.Uri test needs Mono, which is not here, so it was run against .NET 8's System.Uri instead: 7/7.
  - **Ragnar:** the adapter suite went from 182 to 197 scenarios, and 12 of 12 mutations (5 in Ragnar's code, 7 in the engine) were caught by the scenario aimed at each. Detector Self-Test: all 63 suites pass (DNS Doctor's `asn_set drops unknown` needed a re-run; that is the known open `dig` timeout bug). pytest: 2,173 passed. The two failures that main also has are unchanged, and `test_pi_camera`'s MJPEG test is flaky under load (1 failure in 5 runs while the bite loaded the CPU; nothing camera-related changed).
  - **Live:** real `tcpdump` on loopback with real `curl` as the client against a stand-in server (h2c and HTTP/1.1, IPv4 and IPv6), analysed through Ragnar's own capture and route. All six expected findings, NemesIIS flagged KEV, and the leaked bytes absent from the result. The route on `wlan0` after a restart.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md)

### 2026-12-09

#### feat(net): RMM Watch v5 — Nezha (RMM-023), validated against the real agent
*branch `feature/rmm-watch-v5`*

- **RMM Watch v5** (engine 0.2.1 → 0.2.3, re-vendored; the tool list file is unchanged). 22 tools now.
  - **RMM-023 Nezha:** an open-source server monitoring agent with a web terminal, file manager and command execution, deployed by attackers as a backdoor pointed at their own dashboard. Its install command is cleartext by default, so the agent speaks gRPC over HTTP/2 without TLS. The engine follows the HTTP/2 connection from its preface on any port, decodes its headers (HPACK), and fires on `/proto.NezhaService/<method>`. A web-terminal or file session (`IOStream`) and the agent's secret on the wire are marked; the secret's value is never kept.
  - The engine also reads pcapng captures itself now.
- **Validated against the real agent.** The module author could not run Nezha (their gate G9). Here, the agent was built from source and run against a stand-in dashboard generated from Nezha's own `nezha.proto`, over a virtual Ethernet link, IPv4 and IPv6, on 8008 and off port.
  - RMM-023 fired every time, with the web terminal and the secret marked.
  - The engine decoded all 18 header lists (207 fields) exactly as tshark did.
  - The secret never reached a result.
- **Ragnar:**
  - The card, Net Integrity reasons and the allowlist cover Nezha (key `nezha`).
  - IPv6 server addresses on the card are now bracketed, so the port no longer reads as part of the address.
  - Docs say when Ragnar sees Nezha. The engine follows a connection only from its start, so an agent is seen when it connects (install, restart, reconnect), not mid-connection.
  - Measured with the real agent: Ragnar's 4096-byte capture keeps the finding after a large terminal burst on a sensor whose card merges segments (GRO), but misses the requests that follow the burst (5 of 7 seen).
- CVE index unchanged (558 / 451); KEV catalog 2026.12.08, whose new entry is not a CVE Ragnar names.
- **Validation:**
  - **Drop tiers:** self-test 166/166, conformance 479/479, dual-stack parity 698/698, data-codes 47/47, soak 17/17, fuzz 40/40, bite 124/124, README verifier 228/228, cross-check against tshark 9/9.
  - **Nezha oracle 15/15** against python-hyper `hpack` / `h2` and tshark.
  - **Corpus:** 2,083 Wireshark captures (191,898 frames), with 0 crash sites and 0 findings.
  - **Real servers:** RustDesk oracle 31/31 and the real-server lab 12/12, plus IPv6 12/12.
  - **Ragnar:** the adapter suite went from 39 to 41 scenarios, with 18 mutations caught. All 63 Detector Self-Test suites pass.
  - **Live** on `wlan0` after a restart.
- **Docs:** [nettools.md › RMM Watch](nettools.md#rmm-watch), [CREDITS.md](CREDITS.md)

### 2026-12-07

#### feat(net): RMM Watch v3 — hardened engine (crash-proof capture, bounded memory, 24 h windows) and the adapter fix it needed
*branch `feature/rmm-watch-v3`*

- **RMM Watch v3** (engine 0.2.0 → 0.2.1, re-vendored; the tool list is unchanged). No new tools: this is a hardening release from a soak, a fuzz pass and a run over real traffic.
  - One crafted frame (a Unicode digit in an HTTP status line or an installer's `p=`) could stop the engine. Numbers now parse ASCII-only, and a per-frame guard skips and counts any frame that still raises.
  - Every table is bounded, so memory stays flat once they fill.
  - A tool seen again after 24 h opens a new finding, and the closed window stays listed.
  - Allowlisted sightings are one entry with a count, and one DNS message counts as one sighting.
  - RustDesk roles come from which side holds the RustDesk port, not from the sender.
- **Integration fix: the cross-window host map.**
  - v3 keeps its per-host tool history as an LRU `OrderedDict` and refreshes it with `move_to_end`. Ragnar seeded it with its own plain dict.
  - So, from the second capture window on, a sighting on any host the map already knew raised inside the engine. The new per-frame guard then skipped the frame, and the finding silently never appeared.
  - Reproduced by running the v2 adapter against v3. The adapter now hands the engine a copy in its own shape and reads the result back.
- **Result and card:**
  - `suppressed_count` counts allowlisted sightings, with `suppressed_entries` alongside.
  - `errors` and `frames_skipped` carry the frames the guard skipped, and the card shows a line when there are any.
  - `state` carries the engine's table state.
  - Findings carry `window` (open / closed); closed windows are listed after open ones and marked on the card.
- The Detector Self-Test now also runs v3's fuzz tier on the device (2,000 mutations plus its named hostile frames). Soak and bite stay in the drop harness.
- CVE index unchanged (558 / 451); KEV catalog 2026.12.07.
- **Validation:**
  - **Drop tiers:** self-test 122/122, conformance 450/450, dual-stack parity 657/657, data-codes 47/47, soak 17/17, fuzz 31/31, bite 115/115, README verifier 215/215, cross-check against tshark 8/8.
  - **Corpus:** Wireshark's 2,084 test captures (192,275 frames) gave 0 crash sites and 0 findings.
  - **Real servers:** the RustDesk oracle passes 31/31 and the real-server lab 12/12, and the lab over IPv6 12/12, against hbbs / hbbr built from source and MeshCentral. With client and server on separate addresses, v3 credits the client over both families.
  - **Ragnar:** the adapter suite went from 34 to 39 scenarios, with 17 mutations caught, including the v2-style seeding. All 63 Detector Self-Test suites pass.
  - **Live:**
    - Through Ragnar's capture path in the lab, the old crash frame sent over TCP is now a finding, and nothing is skipped.
    - Two consecutive capture windows on `wlan0`: the second window's finding carries `multi_rmm_host`, and nothing is skipped.
- **Docs:** [nettools.md › RMM Watch](nettools.md#rmm-watch)

#### feat(net): RMM Watch v2 (new, L7) — remote-access tools nobody sanctioned, and the refreshed visibility matrix
*branch `feature/rmm-watch-v2`*

- **New RMM Watch** (engine 0.2.0, vendored as `python/rmmwatch.py` with its tool list `python/rmm_vendors.yaml`). A signed, legitimate remote-access tool pointed at an attacker's server exploits no CVE, so no CVE rule sees it. RMM Watch names the tool, the internal host running it and the server it calls.
  - **21 tools, each on its own code** (RMM-001 to RMM-022; SimpleHelp ships dropped): ScreenConnect, NetSupport Manager, RustDesk, MeshCentral, TeamViewer, AnyDesk, LogMeIn / GoTo Resolve and Atera from their own wire markers or vendor names, and by vendor name in DNS and TLS SNI Quick Assist, NinjaOne, Datto RMM, Kaseya VSA, Pulseway, Action1, N-able N-sight, PDQ Connect, Syncro, Splashtop, Level, ITarian and RemotePC.
  - **Where the session goes:** a server the tool's vendor does not run (self-hosted relay, attacker infrastructure) gives verdict `rogue-rmm`, critical in the Network Integrity Monitor; a vendor-cloud session gives `rmm-in-use`.
  - **Allowlist:** with none, every session is reported. The card's **Allow** button allows that server (rogue destination) or that tool on that host (vendor cloud). Entries are stored in `data/rmm_watch.json`, listed on the card and removable. The allowlist is the only thing that silences a finding, and allowlisted sessions are still counted.
  - Two tools on one host within 24 h (`multi_rmm_host`, the staging pattern) is tracked across capture windows. The engine's `first_seen_in_window` is left off, because it needs continuous watching.
  - L7 card (rows stack on phones), `GET /api/net/rmm-watch`, `GET/POST /api/net/rmm-watch/allowlist`, the Network Integrity rotation (`RMM` chip), Watchtower (`rmm_watch.jsonl`) and a Detector Self-Test suite.
  - **PyYAML** is needed for the 13 data-file tools. The installer, both updaters (CLI and in-app) and the Docker image install it, apt first. It is not in `requirements.txt`, because the updater's batch `pip --upgrade` cannot replace apt's `python3-yaml`. Without it, the card says the 13 tools are not watched.
- **Visibility matrix** refreshed: RMM Watch at L7, Cert Watch now on the graphic at L6, and updated counts. The L7 and L6 bands are re-cut, L1–L5 are unchanged, and all 16 cache-busts are bumped.
- **CVE index 557 / 451 → 558 / 451** (named / detected). SimpleHelp's path traversal CVE-2024-57727 (CISA KEV, ransomware) is named as context only, in the note on why SimpleHelp has no session rule. KEV: 71 detected, 20 named as context, checked against CISA's catalog 2026.12.07 (published today; its one new entry is not a CVE Ragnar names).
- **Validation:** drop tiers self-test 98/98, conformance 446/446, dual-stack parity 651/651, data-codes 47/47, bite 108/108, README verifier 194/194, cross-check against tshark 8/8. RustDesk oracle against hbbs / hbbr built from source 31/31. Lab against the real hbbs, hbbr and MeshCentral 12/12, and the same lab over IPv6 12/12. Adapter suite of 34 scenarios with 13 mutations caught. 63 Detector Self-Test suites green. Live runs through Ragnar's own capture path against the real servers over IPv4 and IPv6, and on `wlan0` with a real TeamViewer lookup.
- **Docs:** [nettools.md › RMM Watch](nettools.md#rmm-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-06

#### fix(mesh): the Install meshtastic button installs it, or says why it can't
*branch `fix/meshtastic-install`*

Users pressed **⬇ Install meshtastic** on the Mesh Nodes page and were left on the same "meshtastic Python package not installed" screen with no reason given.

- **Why nothing showed:**
  - The page checks Ragnar's status every 5 seconds. Each check put the plain "not installed" text back over the install's error, so the error was gone within seconds.
  - The button also counted an install as a success when only paho-mqtt (the MQTT library) installed, then went straight back to "not installed".
  - pip ran inside the web request, for up to 20 minutes. When a proxy or a slow board cut that request off, the button simply reset.
- **Now:**
  - The install runs on Ragnar in the background. The page shows each step and keeps the result on screen: pip's own error lines, or "Ragnar can't reach pypi.org" when it has no internet. The full pip output goes to `data/logs/meshtastic_install.log`.
  - pip is the one belonging to the Python that Ragnar runs, and Ragnar installs `python3-pip` with apt when it is missing. When an apt-installed dependency blocks pip ("Cannot uninstall …, installed by debian"), it retries with `--ignore-installed`.
  - Ragnar loads meshtastic, and paho-mqtt for the MQTT feed, without a restart (MQTT used to need one). If the running Ragnar still can't load the new copy, the page says it is installed and offers **↻ Restart Ragnar**.
  - `POST /api/net/mesh/install` starts the install, and `GET` reports its progress; `/api/net/mesh/status` also carries it as `install`.
- **Validation:**
  - The new install ran in fresh Debian 12 (Python 3.11), Debian 13 (3.13) and Kali (3.14) containers under `python3 -OO`, as the service runs. meshtastic and paho-mqtt installed and loaded in the same process in about 10 s. With no network, the page got the "can't reach pypi.org" message.
  - The old code installed fine in the same containers, so a failed pip run on those systems was never the problem; the page hid whatever went wrong elsewhere.
  - In headless Chromium at phone and desktop size, with the install states simulated, the error stayed on screen through two 5-second status checks. Install → error → retry → restart all worked.
  - `tests/test_meshtastic_install.py` (14 tests) and the Mesh GPS suite pass.
  - Mutations caught: removing the status check's install state (the error vanished again), the `--ignore-installed` retry, or the restart path each failed a test.
- **Docs:** `docs/sdr-subghz.md` (Mesh Nodes install and the API table).

#### feat(net): HTTP Watch v20 — ConnectWise tier: ScreenConnect SetupWizard bypass (CVE-2024-1709) and Automate agents in cleartext (CVE-2025-11492)
*branch `feature/http-watch-v20`*

- **HTTP Watch v20** (engine re-vendored, 78 → 80 codes). A ConnectWise tier covers ScreenConnect and Automate as one stack, since they often share a server.
  - `HTTP-129`: a `SetupWizard.aspx` path segment followed by a `/`. This is the ScreenConnect setup-wizard takeover (CVE-2024-1709, CVSS 10.0, CISA KEV, known ransomware use). The GET that opens the wizard is high, and the POST that creates the administrator is critical. The path is normalized the way IIS and ASP.NET read it, decoded once.
  - `HTTP-130`: Automate agent traffic under `/LabTech/` over plain HTTP (CVE-2025-11492). It is an **exposure**, reported once per agent and server per day.
  - When an agent downloads a program or installer over plain HTTP, that download gets its own HTTP-130. That is the leg the file swap of CVE-2025-11493 rides.
  - A ScreenConnect attack on a server that also runs Automate says so.
  - Ten more ConnectWise CVEs are named as deferred, with reasons.
- **Integration fixes:**
  - **Three fold bugs.** The engine reports each of these as a separate finding, but Ragnar's fold merged rows by code, client, server and port, so the first finding hid the second. All three are reproduced and fixed. The fold now also keys on severity and on the code-download mark, and the marked row sorts first.
    - The ScreenConnect GET and POST showed as one "high ×2" row, so the critical POST was hidden.
    - An agent's check-in hid its code download.
  - **Port 8040.** ScreenConnect's default port was missing from the watched ports, so a stock ScreenConnect server was never captured. Port 8040 is now watched by default.
  - **Verdict.** Automate cleartext made the card say "attack". It now gives the `exposure` verdict (Watchtower class EXPOSURE), the same as an exposed Docker daemon.
  - **New result field.** The result carries `connectwise`: the Automate servers seen with any version they stated, code downloads, and folded agent requests. The card shows a line for each, plus a note on each affected row.
- **CVE index 545 / 449 → 557 / 451** (named / detected).
  - CVE-2024-1709 and CVE-2025-11492 are detected.
  - CVE-2025-11493 and the nine deferred ConnectWise CVEs are context. The generator marked all ten "detected" from the catalog note and the vendored self-test's deferred asserts, so they are now in its context lists.
  - KEV: 71 detected, 19 named as context (catalog 2026.12.04, unchanged).
- **Validation:** vendored self-test 4006/4006; conformance 1090/1090; dual-stack parity 905/905; cross-check 1688/1688 with 21 environment skips (23 new .NET checks); bite **405/405**; adapter HTTP suite 167 → 182 with ten mutations caught; 62 Detector Self-Test suites green; live loopback ConnectWise check passes.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

#### feat(net): HTTP Watch v19 — ProxyLogon web-shell write stage on HTTP-086, and the *Shell family coverage graphic
*branch `feature/http-watch-v19`*

- **HTTP Watch v19** (engine re-vendored, still 78 codes). A ProxyLogon finding (`HTTP-086`, CVE-2021-26855) now says when the request sent through the SSRF is the **web-shell write stage**: an OAB virtual-directory reset (`/ecp/DDI/DDIService.svc/SetObject` with a `schema` PowerShell `-like '*Reset*VirtualDirectory'`), the step of CVE-2021-26858 / CVE-2021-27065 (CISA KEV) that Microsoft's own `Test-ProxyLogon.ps1` looks for in Exchange's logs. It is an annotation, not a code: it rides only on an HTTP-086 that already fired and changes neither severity nor the CVE list. An administrator's own reset in ECP is not flagged. CVE-2021-26857 (UM deserialization) is named as deferred, with no annotation.
- **Integration fix: the write stage gets its own row.** The real chain sends the unannotated session request (`/ecp/proxyLogon.ecp`) first, from the same client to the same server. The engine gives the annotated finding its own dedup slot, but Ragnar's fold still merged findings by code, client, server and port, so the card showed one HTTP-086 ×2 without the annotation (reproduced over IPv4 and IPv6). The fold now keys on the stage too, the annotated row sorts first, and the result carries `proxylogon_write_stage`. The card shows a red line telling you what to check on the Exchange server.
- **HTTP Watch card on phones:** the Finding cell's summary, notes and evidence now stack in one column. Before, each sat in its own narrow column beside the label, so a long summary wrapped one letter per line.
- **\*Shell family coverage** graphic in nettools.md, under the module visibility matrix. It shows 21 named remote-code-execution families Ragnar detects on the wire, with 32 CVEs between them and 14 families on CISA KEV. This is the corrected render: 31 of the 32 are detected directly, and ToolShell's CVE-2025-53770 is reached through the bypass HTTP Watch flags. Every row's KEV marking matches the CISA catalog. Replaces #1140.
- **CVE index 543 / 449 → 545 / 449** (named / detected). CVE-2021-26857 and CVE-2021-26858 are named for the first time, as context, like CVE-2021-27065. The generator marked all three "detected" from their mentions, so they are now in its context list. ProxyLogon names were added for the four CVEs. KEV: 70 detected, 16 named as context (catalog 2026.12.04, unchanged).
- **Validation:** vendored self-test 3702/3702; conformance 987/987; dual-stack parity 776/776; cross-check 1665/1665 with 21 environment skips; bite **368/368**; pwsh oracle 26 checks; adapter HTTP suite 158 → 167 with six mutations caught; 62 Detector Self-Test suites green; live loopback chain check passes.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [nettools.md › \*Shell family coverage](nettools.md#shell-family-coverage), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-05

#### feat(net): HTTP Watch v18 — cPanel Basic-auth session injection (CVE-2026-41940) and Basic-auth control bytes
*branch `feature/http-watch-v18`*

- **HTTP Watch v18** (engine re-vendored, 76 → 78 codes). RFC 7617 forbids control characters in a decoded Basic credential, so one there is attacker-shaped:
  - `HTTP-127` (critical) — a CR or LF in a **cPanel** credential (a cPanel session cookie on the request, or one of cPanel's ports): the session-file line injection that forges a root session, **CVE-2026-41940** (CISA KEV, known ransomware use). The injected key names, a session cookie missing its hex tail, a recent login POST and a leaked `/cpsess` redirect are recorded as corroboration; the credential itself is never logged.
  - `HTTP-128` (high, no CVE) — any control byte in a decoded Basic credential outside that context; `HTTP-127` supersedes it on the same request.
- **cPanel's ports are watched by default.** The cPanel rule uses ports 2082 / 2086 / 2095 (cleartext) and 2083 / 2087 / 2096 (behind a TLS offloader) as context, but the engine's own default port list leaves them out, so cpsrvd's cleartext listeners were never captured. Ragnar's default list now adds them (as it did for Docker's in v9); an explicit port list still wins.
- **CVE index 542 / 448 → 543 / 449** (named / detected); KEV-listed detections 69 → 70.
- **Validation:** vendored self-test 3620/3620; conformance 961/961; dual-stack parity 744/744; cross-check 1662/1662 with 21 environment skips; bite **357/357** (every injected regression caught). The drop's README states 3622 self-test checks where the shipped suite has 3620 (reported upstream). Adapter suite 148 → 158 scenarios (the cookie and port contexts, CR/LF without context, other control bytes, clean and undecodable credentials silent, credential and injected values never in a finding, IPv6, the default ports, and pcap legs for an injection to WHM's port 2086 over IPv4 and one with a cPanel cookie over IPv6 behind a Hop-by-Hop header); four mutations (the default ports, the supersede rule, a credential leak) each caught. All 62 Detector Self-Test suites green. Live on loopback with a real `tcpdump` capture on the default ports: an injection to 127.0.0.1:2086 raised `HTTP-127` (critical), a control byte on another port raised `HTTP-128`, and the secret never appeared in a finding.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-04

#### fix(bluetooth): no more "wants to pair" prompts on the phone — the link keeps pairing off
*branch `fix/ble-stay-unpairable`*

- **Cause:** the link turns the adapter's pairing off when it starts, but BlueZ turns pairing back on whenever a pairing agent registers. A desktop's Bluetooth widget (wf-panel-pi on the Raspberry Pi OS desktop, or blueman) registers one at every login, which comes after Ragnar has started. On a unit with a desktop, the adapter was pairable all day. An iPhone connected through the app was shown "‹hostname› wants to pair" with a code to confirm, and the widget's agent offered that code to confirm on the unit.
- **Fix:** while the link runs, `ble_peripheral.py` watches the adapter and turns pairing straight back off whenever anything turns it on, with one line in the log each time. The app needs no pairing (the link code, SPAKE2 and ChaCha20 secure it). Existing pairings, and pairings the unit starts itself, still work.
- **Validation:** new unit test for the trigger (only the adapter, only pairing switching *on*, not our own off echoing back). Two mutations of it are each caught, and the Bluetooth suites pass 64/64. Live on the Pi 5 dev box (BlueZ 5.82, labwc desktop): restarting the panel turned `Pairable` on, and the same D-Bus watch turned it off within the same second (`bluetoothctl show` → `Pairable: no`).
- **Docs:** [bluetooth.md › Changed from earlier releases](bluetooth.md#changed-from-earlier-releases)

### 2026-12-04

#### [#1137](https://github.com/PierreGode/Ragnar/pull/1137) — fix(epaper): three-colour 2.13" B V4 redrawn within the panel's limits; exact e-Paper model back in Config → Display
*branch `fix/epaper-driver-safety` · 12 files · fixes #1134, #1121*

- **Three-colour panel no longer overdriven (#1134).** The 2.13" B V4 has no partial refresh, but it was driven like a black/white panel: two refreshes per frame, a frame about every second, and each "partial" refresh was really the full ~15 s colour waveform. In practice the panel ran its high-voltage waveform almost non-stop. Waveshare's notes for three-colour panels ask for at least 180 s between refreshes and sleep after each one. The panel is now drawn wake → draw → sleep (panel power off), only when the picture changed, and at most once every 3 minutes. A failed redraw also waits out the interval. The driver's fake partial refresh (a bare reset pulse with no re-init, black plane only) is now an ordinary full refresh of both planes. Black/white panels are unchanged.
- **Exact model back in Config → Display (#1121).** The selector only offered "2.13" e-Paper" and kept whatever 2.13" driver was configured, so a wrong pick at install could only be fixed by editing `shared_config.json`. 2.13" V1/V2/V3/V4/B V4 and 2.7" V1/V2 are now listed by exact version. Picking one is a real driver change and restarts the service. When the B V4 is selected, a note says how Ragnar drives it.
- **Installer.** The probe can't tell panels apart (`init()` succeeds on any 2.13"), and since July the three-colour driver was first in the probe list, so every working black/white 2.13" panel was set up as a B V4. It is now out of the probe, and when a 2.13" panel answers, the installer asks whether it is the three-colour B model. The manual menu labels V4 as black/white and B V4 as black/white/red, and warns that a driver for another version can leave ghost images. `installhead.sh` and the captive portal use the same labels.
- **Validation:** new `tests/test_epd_tricolour.py`, 15/15. It runs the real B V4 driver against a recording GPIO/SPI stand-in and checks every command byte: init → black plane → red plane → update → sleep, no SPI write after sleep, the same picture never redrawn, a new one held for 180 s, one draw for the render loop's double call, a failed write still sleeping. All 14 mutations were caught. Full suite 2158 passed. The 3 failures also fail on `main`: `test_env_manager`, `test_zap_target_resolve`, and `test_pi_camera`, which fails at random on both. Config → Display rendered in headless Chromium at 390 px and 1100 px: each driver selects its own entry, the note shows only for B V4, no sideways scroll. Not run on a physical three-colour panel.
- **Docs:** [INSTALL.md](INSTALL.md#213-v4-or-b-v4), [README (root)](../README.md)

#### [#1136](https://github.com/PierreGode/Ragnar/pull/1136) — feat(wifidef): attack tools named from deauth frames, forged beacons, cloned BSSIDs, drone Remote ID, and a Bluetooth box
*branch `feature/wifidef-tool-fingerprints` · 12 files*

- **Attack tool named from its deauth frames.** Injection tools write deauth headers from a fixed template, so WiFi Defense now names the tool: **ESP32 Marauder / Bruce** (sequence 4095, 314 µs, reason 2), **ESP8266 Deauther / Minigotchi** (deauth + disassoc, reason 1, sequence 0), **aireplay-ng** (reason 7 + 314 µs), **bettercap / Pwnagotchi** (reason 7, sequence counting from 0), **mdk4** (deauth/disassoc alternating, own reason each) and **Bruce's station deauther** (reasons cycling at one client). Frames that are clearly tool-built but match no single tool are a warning. Retransmissions never count.
- **Forged beacons.** Critical for fabricated frames: the ESP32 beacon-spam timestamp `0x0F8FF75183`, a frozen timestamp, Bruce's Karma BSSID and Nemo's `00:00:00:00:00:xx`, SSIDs over 32 bytes, a doubled RSN cipher. Warning for weaponised fields: printf SSIDs, a channel switch announced 100+ beacon intervals ahead, a Quiet element of 200+ TU. `AirJack` joins the attack-tool SSID list.
- **Cloned BSSID.** Two radios beaconing as one BSSID, told apart by their beacon timestamps running on two clocks at the same time; an AP reboot never matches. The card says when a trusted AP is the one impersonated.
- **Drone Remote ID** over Wi-Fi beacons and Wi-Fi NAN, and over Bluetooth: ID, aircraft type, position, height, speed and pilot position (new `remote_id.py`).
- **Bluetooth around the box** (new `ble_defense.py`, a new box in the WiFi Defense tab, same BLE snapshot as the ESP32 correlation): Flipper Zero by its serial service UUID (company ID `0x0E29` alone is the BUSY Bar and never alerts); trackers separated from their owner (shared `0xFCB2` format, Apple Find My full-key adverts, Google Find My Device protection mode), alerting after 30 min near the box; AirPods/Beats model and iPhone/iPad/Mac/Watch activity from Apple Continuity; **your own devices** named by Identity Resolving Key (stored owner-only in `data/ble_irks.json`, shown only as a 4-character hint). `bt_scanner.py` now keeps advert payloads and the advertised UUID list (D-Bus and `bluetoothctl` paths).
- **Alerts.** Named findings go to Watchtower as `WD-*` and `BLE-*` codes (manual scans and the 24/7 watch), deduplicated per source; the incident engine files them under Wi-Fi DoS / rogue AP so they join the evil-twin and handshake-harvest chains. ESP32-firmware fingerprints feed the ESP32 attack-tool score; aireplay-ng, mdk4 and bettercap do not.
- **Fix:** the WiFi Defense cards and AP table now escape SSIDs and detection text, and the "Probe captive portal…" button passes the SSID URI-encoded, so a hostile network name can no longer inject markup or script into the page.
- **Validation:** WiFi Defense self-test 112 → 147 (crafted frames through pcap for every detector plus the look-alike legitimate case each must ignore); `ble_defense` + `remote_id` 51/51 (IRK maths checked against the Bluetooth Core spec sample data); `bt_scanner` 37/37; ESP32 correlation 50/50; incident engine 34/34. 22 Wi-Fi and 17 Bluetooth mutations each caught by a failing check (one equivalent mutant: the IRK file is `chmod`ed 0600 twice). Live 8 s Bluetooth scan on the dev box over D-Bus: 11 devices, payloads decoded, Apple activity codes outside the published table left undescribed. Routes driven on a test Flask app (IRK add/list/remove, fusion, Watchtower lines, no duplicate lines on a repeat scan). WiFi Defense tab rendered in headless Chromium at 390 px and 1100 px with hostile SSIDs and device names: nothing executed, no sideways scroll on the phone. Build marker `20261204-wifidef-tool-fingerprints` (backend and page).
- **Docs:** [wifi-defense.md](wifi-defense.md), [README (root)](../README.md)

#### [#1133](https://github.com/PierreGode/Ragnar/pull/1133) — feat(net): HTTP Watch v17 — vBulletin tier (vBulletin2Shell, `widget_php` render)
*branch `feature/http-watch-v17` · 11 files · builds on #1132*

- **HTTP Watch v17** (engine re-vendored, 74 → 76 codes) adds a **vBulletin** tier, armed by vBulletin's route grammar: the `routestring` parameter or the path, in the query or the body. Field names are read the way PHP's `parse_str` builds `$_POST`, so a `$_FILES` part never counts.
  - `HTTP-125` — **vBulletin2Shell** (`CVE-2026-137330`): a `contententry_editor` render whose `conversation[attachments][<n>][settings]` is a serialized PHP **object** under PHP's own `unserialize()` grammar (a grammar port, not a match on `O:`). A serialized array never fires. High on its own; **critical** when `conversation[rawtext]` carries the `[ATTACH=CONFIG]` tag that makes the BBCode parser read that field. The serialized bytes are not reported, only the class names.
  - `HTTP-126` (critical) — the `widget_php` render with a non-empty `widgetConfig[code]` (`CVE-2019-16759`, **CISA KEV**). vBulletin 5.5.5 made this request render nothing for anyone, so no current client sends it. The code is never inspected or logged.
  - The 2020 tab-panel bypass of the `widget_php` fix (`CVE-2020-17496`, KEV) stays **out**: a tabbed container with a PHP module child is also a legitimate site-builder setup. The self-test asserts it is silent, and the CVE index lists it as context.
  - No new settings, counters or result fields, so the Ragnar integration is the card text, the docs and new self-test scenarios.
- **CVE index 539 / 446 → 542 / 448** (named / detected). **69** detected CVEs are on KEV (17 with known ransomware use) and 14 more are named as context (catalog 2026.12.03, unchanged on 4 December). CREDITS.md: KEV table, year spread, a vBulletin bullet and the HTTP Watch context row updated.
- **Validation:**
  - **Vendored tiers:** self-test 3557/3557, conformance 950/950 (the Drupal RequestSanitizer parity row skips without a Drupal vendor tree), dual-stack parity 730/730, cross-check 1558/1558 with 22 environment skips, bite **353/353** (every injected regression caught, including the seven new vBulletin ones). Both new PHP oracles ran against `php-cli`. The `unserialize()` grammar port agreed on 356 of 361 generated values; the other 5 are the documented signed-length superset (a signed length such as `O:+8:`), which older PHP builds still in vBulletin installs accept. Field-name parsing matched PHP's `parse_str` on all 212 names in its corpus.
  - **Cross-check count:** v16's entry below records 1650 checks. v16 re-run here today gives 1556, and v17 gives exactly v16 plus the two new oracle tests (every other per-test count is identical), so the drop is not missing checks. The older figure came from an environment that can't be rebuilt now.
  - **The drop's README** states counts of 3559 / 900 / 1796 (and 1519 in its prose) where the suites run 3557 / 950 / 1558; its verifier reports exactly those three lines (951/954). Reported upstream.
  - **Adapter suite** 141 → 148 scenarios, all passing: graded settings object, near-misses (an array, a value PHP's unserializer refuses, a field nested below the settings leaf, another route), the `widget_php` render, the tab-panel shape staying out, IPv6 parity, and pcap legs for `widget_php` over IPv6 behind a Hop-by-Hop header and a tagged settings object over IPv4. Three engine mutations are each caught by a v17 scenario of their own, not only by the vendored suite: the `[ATTACH=CONFIG]` escalation, the object requirement, and the non-empty `code` check.
  - **Live on loopback** with a real `tcpdump` capture: exactly `HTTP-125` (critical, IPv6) and `HTTP-126` (critical, IPv4). Ordinary forum requests and the 2020 tab-panel shape stayed silent.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-03

#### [#1132](https://github.com/PierreGode/Ragnar/pull/1132) — docs(credits): rewrite CREDITS.md so the numbers match the CVE index; the index now tracks CISA KEV and expands shorthand CVE lists
*branch `docs/credits-cleanup` · 6 files*

- **CVE index generator (`scripts/gen_cve_list.py`):**
  - **CISA KEV.** Every CVE is checked against the KEV catalog. The generator downloads the current catalog and keeps a copy in `scripts/cisa_kev.json`; if the download fails, or with `--offline`, it uses that copy. `docs/CVE.md` gains a KEV line in the summary, a *Detected* and a *KEV* column in the by-detector table, a **CISA KEV** section, and a KEV column in the full list.
  - **Shorthand lists expanded.** `CVE-2017-6736..6744` and `CVE-2022-24805/24809/24810` (also `/07/09/10`, ` / -6277`, `/2014-3704`) now count every ID they name. Before, only the first was counted. Across the tree this adds exactly the 10 IDs SNMP Watch detects and nothing else; commas are not treated as list separators, so prose cannot create IDs.
  - **Arista Guard no longer gets credit for the Cisco CVE-2024-20399.** It names that CVE only in a catalog note; it now shows as context there, and Cisco Guard still detects it.
- **CVE index 529 / 436 → 539 / 446** (named / detected). **68** detected CVEs are on KEV (17 with known ransomware use), and 13 more are named as context (catalog 2026.12.03).
- **CREDITS.md rewritten.** The page said "two CISA KEV entries"; it now has a KEV coverage table by detector, cross-checked against the generated list. Also corrected: the year spread, the Detector Self-Test (62 suites, not 52), the watcher count (about 50, not ~40), and the stale "October 2026" footnote. A new **Named, not detected** table breaks the 84 context CVEs down by detector, with the reason for each. Sections are grouped by plane and describe current coverage instead of a "v3 adds… v4 adds…" changelog. Zerologon, the inetutils telnetd CVEs and CDP Watch's two UDLD CVEs are now on the page. Every CVE the old page named is still there.
- **Validation:** expansion unit cases (ranges, suffixes, year-qualified follow-ons, a too-wide range, a longer number ending the list, commas ignored); old-vs-new index diff shows exactly the 10 added SNMP rows and the CVE-2024-20399 move, nothing removed; online, repeat and `--offline` runs give identical output; a refused connection and an HTML reply both fall back to the saved copy without touching it; with no copy and `--offline`, KEV is left out and the rest is unchanged.
- **Docs:** [CREDITS.md](CREDITS.md), [CVE index](CVE.md), [README (root)](../README.md)

#### feat(net): HTTP Watch v16 — WordPress core tier (pagename traversal, REST batch desync, Comment2Shell)
*branch `feature/http-watch-v16`*

- **HTTP Watch v16** (engine re-vendored, 69 → 74 codes) adds a **WordPress core** tier — five CVEs, **four on CISA KEV** — armed by path and field grammar (no fingerprint, so sites that strip `X-Generator` are covered; both `/wp-json/<route>` and `?rest_route=` forms). Each rule inverts the WordPress patch that fixed it:
  - `HTTP-120` (critical) — a `pagename` that reaches the page-template include as a path `validate_file()` refuses: exactly a double-encoded traversal (`CVE-2026-87902`, KEV).
  - `HTTP-121` — a REST `batch/v1` member whose path PHP cannot parse, shifting every later request onto the wrong handler (`CVE-2026-63030`, KEV; high, critical when chained), or a non-integer `author_exclude` (`CVE-2026-60137`, KEV; warn).
  - `HTTP-122` — any request under `wp-content/upgrade/`, which WordPress never fetches over HTTP (`CVE-2026-119977`, KEV): critical for `setup-config.php`, high for other `.php`, warn for a listing.
  - `HTTP-123` (warn, posture) — an XML-RPC `system.multicall` carrying two or more pingbacks.
  - `HTTP-124` (high) — **Comment2Shell** (`CVE-2026-93485`): a comment whose blockquote `cite` holds a raw line break, scanned with kses's own tag boundary.
- **CVE index 524 / 431 → 529 / 436** (named / detected).
- **Validation:** vendored self-test 3453/3453; conformance 933/933 (the Drupal RequestSanitizer parity row skips without a Drupal vendor tree); dual-stack parity 714/714; cross-check 1650/1650 with 21 environment skips — before `mbstring` was installed the same tier reported 1376/1376 while the WordPress oracle was crashing, i.e. 274 checks silently never ran; reported upstream; bite **346/346** — every injected regression is caught, including #94 (the .NET `CheckHostName` bare-IPv6 case that escaped in v9–v14, now covered by the drop's own tests). The WordPress oracles run against real WordPress 7.1.0 / 7.1.1 source; they need PHP's `mbstring` (without it WordPress takes a fallback path the oracle never loads, and the oracle crashes), so `php8.4-mbstring` was installed on the dev box. Adapter suite 132 → 141 scenarios (each rule with its near-misses, both REST route forms, IPv6, and pcap legs for Comment2Shell over IPv6 behind a Hop-by-Hop header and the upgrade `setup-config.php` request over IPv4); three engine mutations (the HTTP-122 grading, the pingback threshold, kses's tag boundary) are each caught. Live on loopback with a real `tcpdump` capture: the five shapes raised exactly `HTTP-120` / `121` / `122` / `123` / `124`, and ordinary WordPress requests stayed silent. All HTTP Watch scenarios green; the aggregate Detector Self-Test's only failure is the known DNS ASN-lookup issue (a timed-out `dig` parsed as ASN 100), unrelated to this change.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-02

#### feat(net): HTTP Watch v14 — Drupal tier (Drupalgeddon, Fail2Install) + httpoxy; TLS Watch v13 — SNI name watch
*branch `feature/http-watch-v14`*

- **HTTP Watch v14** (engine re-vendored, 63 → 69 codes) adds a **Drupal** tier covering seven CVEs, **five on CISA KEV**. A site arms only from headers Drupal itself sends (`X-Drupal-Cache` / `X-Drupal-Dynamic-Cache`, or an installer answering "already installed"), per site name plus server address, so several sites on one address are told apart; a proxy that strips those headers leaves the tier silent rather than guessing.
  - `HTTP-114` (critical) — an installed site serving installer setup forms at `/core/install.php`: **Fail2Install** (`CVE-2026-132165`, KEV) and the steady-reopen shape (`CVE-2026-136716`, KEV). A fresh, not-yet-installed site never fires it.
  - `HTTP-115` (high, critical when a non-Drupal file is seen to run) — a PHP file executed through the unanchored `.htaccess` exemption for URIs ending `/core/<name>.php` (PATH_INFO); it also catches a webshell dropped outside the files directory.
  - `HTTP-116` (high) — **Drupalgeddon** (`CVE-2018-7600` / `CVE-2018-7602`, KEV, known ransomware use): a `#` render-array key in a parameter name, decoded exactly as PHP's `parse_str` does.
  - `HTTP-117` (high) — an array key at a SQL-placeholder position with a byte outside `[A-Za-z0-9_]` (`CVE-2026-9082`, KEV; the original Drupageddon `CVE-2014-3704`).
  - `HTTP-119` (info) — an installed site's installer answering at all instead of being blocked.
  - `HTTP-118` (warn) — **httpoxy** (`CVE-2016-5385`): a `Proxy` request header, which no standard client sends.
- **Result + card:** a new `drupal` block lists the installed Drupal sites recognised (site, server, Drupal major version), shown as a line on the card.
- **TLS Watch v13 — SNI name watch** (no CVE): every ClientHello's SNI is checked against **DNS Doctor's register** (`python/dns_doctor_passive/name_register.json`, the same file DNS Watch v13 reads — one register, two readers, no copy). `oast_callback_sni` is **high** for a labelled callback (`<id>.oast.pro`, …) — a blind-exploitation payload confirming itself — and info for the bare service name; `pentagi_install_sni` (warn) flags PentAGI's default update host. It sees what DNS cannot (DoH / DoT resolvers, HTTPS-only tool traffic), matches whole labels only, records ECH, and reports one finding per source and name per capture with repeats counted; the result says whether the register loaded (`name_watch`). Hand-ported into the in-app `tls_watch.py`.
- **CVE index 517 / 424 → 524 / 431** (named / detected); range now ends at `CVE-2026-136716`.
- **Validation:** vendored self-test 3284/3284; conformance 854/854; dual-stack parity 680/680; cross-check 1371/1371 with 21 skips (the same environment-dependent oracles as v13); the new Drupal decoder agrees with PHP 8.4's own `parse_str` on 201/201 fuzzed names; bite bite 332/333 (the one escape is #94, a bare IPv6 literal in the .NET CheckHostName model, caught only by the uninstalled Mono oracle as in v9-v13; Ragnar's own `http086_bare_ipv6_backend_silent` fails under exactly that mutation on the v14 engine, so it is covered here). The drop's README states 3286 self-test checks where the shipped suite has 3284 (reported upstream). Adapter suite 120 → 132 scenarios (each rule with its near-miss, IPv6, per-site arming, and pcap legs for a Drupal site over IPv6 behind a Hop-by-Hop header and httpoxy over IPv4); all 62 Detector Self-Test suites green; reverting the `drupal` block or removing the engine's arming gate each breaks the intended scenarios. Live on loopback with a real `tcpdump` capture against a stand-in site sending Drupal's own headers: Drupalgeddon, placeholder-key, httpoxy and a reopened installer raised `HTTP-116` / `HTTP-117` / `HTTP-118` / `HTTP-114`. Card checked at 390 px and 1000 px, no horizontal overflow.
- **TLS validation:** drop self-test 731/731, conformance 1176/1176 (against the vendored register), cross-check 440: its only 3 failures needed `gnutls-cli`, and after installing `gnutls-bin` (GnuTLS 3.8.9) those sections were re-run and pass — a real 3DES handshake 16/16, CVE-2026-52346 against real ClientHellos 26/26, and the SNI name watch against real ClientHellos (Python `ssl`, GnuTLS, aioquic) 95/95; the QUIC layer ran via scapy 2.8 in a scratch venv. In-app TLS suite 168 → 184 (staged / bare / PentAGI exact-only / weak provenance / label boundaries / case and trailing dot / latch / allowlist / suppression / ECH / missing and malformed register / every register entry load-bearing / end-to-end verdict with a promoted duplicate keeping its finding); three mutations each caught. Live: genuine Python `ssl` ClientHellos to a loopback listener (no OAST contact) raised `oast_callback_sni` and `pentagi_install_sni`, latched a second callback, left an ordinary name silent.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [nettools.md › TLS Watch](nettools.md#tls-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

#### feat(net): HTTP Watch v13 (AI pentest-tool markers, Django4Shell) + DNS Watch v13 (name watch)
*branch `feature/http13-dns13`*

- **HTTP Watch v13** (58 → 63 codes): new tier T, AI pentest-framework tool markers (no CVE): `HTTP-109` ARTEX / norma / HexStrike agent User-Agents, `HTTP-110` HexStrike's XSS probe token, `HTTP-111` CyberStrikeAI webshell-manager UA (critical), `HTTP-112` CyberStrikeAI C2 implant header (critical, token logged by length only); one finding per marker, source and destination per hour, the rest counted. `HTTP-113` **Django4Shell** (`CVE-2026-124827`, `CVE-2026-15307`): a GeoDjango raster definition with a file-backed driver, critical when written outside `/vsimem/`.
- **DNS Watch v13** (engine v1.11): **name watch** — `DNSD-181` OAST callback query (critical: a blind-exploitation payload executed), `DNSD-182` bare OAST service (notice), `DNSD-180` PentAGI default hosts (warning); no CVE. Results report whether the name register loaded (`name_watch`).
- **CVE index 514 / 422 / 83 → 517 / 424 / 84** (named / detected / context); CVE-2026-87890 (GeoDjango VRT SSRF) is context only.
- **Validation:** HTTP — vendored self-test 3141/3141, conformance 816/816, dual-stack parity 643/643, cross-check 1170/1170 with 21 skips (the four new ones are the real-Django/GDAL oracle for HTTP-113: this box has no libgdal), bite 323/324 — the one escape is #94 (a bare IPv6 literal in the .NET CheckHostName model, caught only by the uninstalled Mono oracle, as in v9 and v10), and Ragnar's own `http086_bare_ipv6_backend_silent` fails under exactly that mutation on the v13 engine, so it is covered here. DNS — self-test 172/172, conformance 1882/1882 (all 70 codes fire), the name register checked against each tool's upstream source 13/13, name-watch bite 8/8, MaginotDNS bite 3/3, cross-check 1374/1376: the two misses assert that dnspython accepts out-of-zone zone-transfer records, but dnspython 2.3.0–2.8.0 all reject them, so that is a defect in the drop's test, not the detector. Ragnar: HTTP suite 104 → 120 scenarios, DNS suite 144 → 180 (172 vendored + 8 adapter, including a register that fails to load being reported); all 62 Detector Self-Test suites green; every new adapter scenario mutation-checked. Live on loopback with a real `tcpdump` capture: an implant check-in, a webshell-manager request and a Django4Shell form raised HTTP-112 / HTTP-111 / HTTP-113 (critical, token not logged); a callback query sent to an unused loopback address (never resolved) raised DNSD-181 with DNSD-182 / DNSD-180 alongside. Both cards checked at 390 px and 1000 px, no horizontal overflow.
- **Ragnar's own Nuclei scans** use interactsh on boards with 1 GB or more, so a host Ragnar scans can raise `DNSD-181` when an out-of-band template succeeds against it; this is documented rather than suppressed. Ragnar's own address is not allow-listed, since allow-listed sources are dropped silently and that would hide a payload executing on Ragnar itself.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [nettools.md › DNS Watch](nettools.md#dns-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-12-01

#### feat(net): HTTP Watch v10 — BuildKit gateway entitlement bypass (Leaky Vessels CVE-2024-23653)
*branch `feature/http-watch-v10`*

- **HTTP Watch v10** (engine re-vendored, 57 → 58 codes) follows the Docker daemon's **BuildKit** gRPC traffic, which runs as cleartext HTTP/2 on `POST /grpc` on the same 2375 / 4243 ports as the REST API. New **`HTTP-108`** (critical) — the **BuildKit gateway entitlement bypass** (`CVE-2024-23653`, the third Leaky Vessels CVE): a build is granted `network.host` / `security.insecure` when it starts (its `Solve`), and an interactive container in that build asking for host networking or insecure mode it was never granted is flagged. A build that was granted those modes is not flagged (the mode alone is a legitimate `docker build --allow` option), and a build whose start was not captured is not judged — an unknown grant set is never treated as an empty one. Messages are read with a bounded protobuf field reader; the process argv / environment in the request are never read.
- The other two BuildKit Leaky Vessels CVEs (`CVE-2024-23651` cache-mount race, `CVE-2024-23652` teardown traversal) have no request shape a conforming client never sends; they are named as context only.
- **Result + card:** a new `buildkit` block lists the builds whose `Solve` was seen (daemon and granted entitlements — the builds HTTP-108 can judge; build ids are left out), shown as a line on the card.
- **CVE index 511 / 421 / 81 → 514 / 422 / 83** (detected / context): +1 detected, +2 context.
- **Validation:** vendored self-test 2914/2914; conformance 737/737 (field numbers, enum values and the `validateEntitlements` patch read from a BuildKit v0.12.5 checkout); dual-stack parity 608/608; cross-check 1144/1144 with the same 17 skips as v9 — the new oracles all ran: Google's protobuf runtime over BuildKit's own `.proto` files (112), Go's `protowire` over a mostly-invalid corpus (62), the schema against the vendor `.proto` (13), plus moby's AuthZ gate (44). Bite (mutation) tier 299/300: the one escape is the same as v9's (a bare IPv6 literal rejected by the .NET `CheckHostName` model, caught only by the Mono oracle, which is not installed), and Ragnar's `http086_bare_ipv6_backend_silent` fails under exactly that mutation, so it is covered here. The drop's **real `dockerd` + `buildx` captures** replayed through `do_http_watch`: with Ragnar's default ports the session is read (both `Solve` grants decoded, `HTTP-103` + h2c noted) and **no HTTP-108** fires on that legitimately privileged build; with the engine's own default ports nothing is dissected at all. Adapter suite 93 → 104 scenarios (both gateway legs, IPv6, and silence for a granted build, unseen `Solve`, missing build id, a compressed message and a `Solve` on another daemon, plus a pcap leg over IPv6 with a Hop-by-Hop header on 2375); all 62 Detector Self-Test suites green; reverting the Docker default ports or treating an unknown grant set as empty each breaks the intended scenarios. Live: a real `tcpdump` capture on loopback of a BuildKit h2c session raised `HTTP-108` (critical). Card checked at 390 px and 1000 px, no horizontal overflow.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

#### feat(net): HTTP Watch v9 — the Docker Engine API (Leaky Vessels, AuthZ plugin bypass)
*branch `feature/http-watch-v9`*

- **HTTP Watch v9** (engine re-vendored, 52 → 57 codes) adds a **Docker Engine API** tier. An exposed Docker API is unauthenticated root on the host and is mass-exploited; the API is plain HTTP/1.1, so it rides HTTP Watch's parser, framing rules and dual-stack capture:
  - `HTTP-103` — a daemon answering over cleartext. A server counts as Docker only when it sends the three headers the daemon sets on every response (`Server: Docker/<ver>`, `Api-Version`, `Ostype`), or, for a one-way tap, a container-create body with an `Image` string and a `HostConfig` object. The engine version is screened against the CVE-2024-41110 fix range as a "verify this engine" note.
  - `HTTP-104` — a container create or exec asking for a host escape: privileged or the host PID namespace (high), a bind / mount of the host root or `docker.sock` (critical).
  - `HTTP-105` — **runc Leaky Vessels** (`CVE-2024-21626`, critical): a working directory referencing a leaked runc descriptor under `/proc/self/fd`, with the `..` walk deliberately left unresolved (resolving it is what hides the escape).
  - `HTTP-106` / `HTTP-107` — the **Docker AuthZ plugin bypass** (`CVE-2024-41110`): chunked JSON, and a raw target ending in `/auth`, the two framings that kept the body away from a pre-fix plugin.
  - Bodies are decoded with Go's JSON rules, as the daemon decodes them, and only recognised daemons are judged, so another app with a `/containers/create` path stays silent. A body the daemon would refuse (HTTP 400) is still reported, held below critical, and names the refusal.
- **Docker's ports are watched by default.** The engine recognises a daemon on any port, but a flow only reaches it through the port list, and the engine's own defaults leave out 2375 / 4243 (its lab adds 2375 by hand). With those defaults the tier never saw a daemon on its standard ports, on IPv4 or IPv6. Ragnar's default list now adds 2375 and 4243; an explicit port list still wins.
- **Verdict:** an exposed daemon with no attack request is `exposure` (an existing Net Integrity token); the request-side Docker codes are `attack`. Watchtower gets HTTP-103 as `EXPOSURE`.
- **Card:** lists each recognised daemon (address, engine version, how it was recognised), notes Docker-style requests to servers that never identified themselves, and notes bodies the daemon would refuse. Checked at 390 px and 1000 px with no horizontal overflow; findings collapse to cards on phones.
- **CVE index 509 / 419 → 511 / 421 detected** (`CVE-2024-21626`, `CVE-2024-41110`).
- **Validation:** vendored self-test 2716/2716; conformance 639/639; dual-stack parity 597/597; cross-check 957/957 with 17 skipped (Mono, Java jars, Ruby rack and Node fixtures not installed here). The drop's new **moby AuthZ oracle** — moby's own pre- and post-fix gate code — runs under Go on this box: 44/44 (it needs root, for `unshare -n`). Bite (mutation) tier 258/259: the one escape, a bare IPv6 literal rejected by the .NET `CheckHostName` model, is caught only by the Mono oracle (not installed), and Ragnar's own `http086_bare_ipv6_backend_silent` scenario fails under exactly that mutation, so it is covered here. Adapter suite 77 → 93 scenarios, all 62 Detector Self-Test suites green; the two integration choices (Docker default ports, `exposure` verdict) were mutation-checked and each breaks its own scenarios. Live: a real `tcpdump` capture on loopback against a stand-in daemon on 127.0.0.1:2375 raised `HTTP-105` (critical) from a Leaky Vessels create.
- **Docs:** [nettools.md › HTTP Watch](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-11-29

#### feat(net): MRP Watch v2 — MSRP stream reservations (802.1Qat) and 802.1Q-tagged frames
*branch `feature/mrp-watch-v2`*

- **MRP Watch v2** (engine re-vendored, 21 → 35 codes). It now decodes **MSRP**, the 802.1Qat Stream Reservation Protocol AVB / TSN gear uses to reserve bandwidth (EtherType `0x22EA`):
  - a **stream inventory** on the card and in the API (`streams`: StreamID, destination MAC, VLAN, sender);
  - **LeaveAll rate** above the spec's 10-second LeaveAllTime (`MRP-220`, HIGH);
  - a **forged declaration direction** on a point-to-point link (`MRP-221`, HIGH), counting only declaring events so the far end's registration echo stays silent;
  - a **third speaker** on a point-to-point link (`MRP-224`, HIGH), contradictory talker declarations (`MRP-222`) and an **SR-class domain flip** (`MRP-223`);
  - MSRP posture (`MRP-201..205`) and structural checks (`MRP-240..243`).
- **Tagged frames.** libpcap writes a kernel-stripped 802.1Q tag back into the capture file, and the v1 engine read that tag as the EtherType. Tagged MVRP / MMRP / GVRP / GMRP frames were therefore dropped without a finding. The v2 engine skips up to two tags (802.1Q + QinQ).
- **Capture:**
  - The filter admits MSRP by EtherType only; LLDP and PTP peer-delay share its `:0E` address and stay out.
  - It now matches the engine's documented filter exactly.
  - Frames are captured whole instead of cut at 256 bytes, because a cut multi-stream MSRPDU lost streams and raised a false structural finding.
- **Operator baseline:** `known_streams` (API `?known_streams=`, CLI `--known-streams`, a new card field) raises an unlisted stream from INFO to LOW. Like `known_vlans`, it never gates detection.
- **No CVEs** — none exist for MSRP or the four registration protocols, so the CVE index is unchanged (509 named / 419 detected).
- **Docs:** [nettools.md › MRP Watch](nettools.md#mrp-watch), [knowledgebase.md](knowledgebase.md) (+1 entry), card text.
- **Validation:**
  - Detector self-test MRP 69 → 218: the vendored 170-check suite and 33-vector conformance table, plus 15 Ragnar scenarios. The new scenarios cover a tagged MVRP flood read from a pcap, stream inventory, MRP-220 / 221 / 224 with the registrar-echo guard, EtherType-only admission and full-frame capture. They also run the real filter through `tcpdump` offline.
  - Mutation checks on the Ragnar integration caught 6/6. The v1 engine fails the tagged-frame scenario, which confirms the old silent miss.
  - Aggregate 62/62 suites.
  - Live on this box in a sealed netns, through the real `tcpdump` path: a tagged MVRP LeaveAll flood fires `MRP-101`, a forged MSRP declaration fires `MRP-221` and a third speaker `MRP-224`, and LLDP / PTP on `:0E` are dropped.
  - Module tiers on this box, all passing:
    - 170 unit / 33 conformance / 60 README + systemd unit (incl. the privilege model) / 36 tshark MSRP cross-check / 20 sealed netns lab / bite 12/12.
    - Tier 10: 24 against two OpenAvnu `mrpd` instances built from source.

### 2026-11-28

#### feat(net): AD CS and credential-dump wave — RPC / NetLogon Watch v9, LDAP Watch v9, HTTP Watch v8, SMB Watch v6, TLS Watch v12
*branch `feature/rpc9-ldap9-http8-smb6-tls12`*

Five modules updated together. Each watches the half of an attack it can see on the wire, and none claims the whole chain.

- **RPC / NetLogon Watch v9** (engine re-vendored, 52 → 64 codes):
  - AD CS abuse read from unsealed certificate requests: ESC1, ESC3, ESC6, ESC15 (CVE-2024-49019) and ESC17, plus remote CA administration.
  - DCSync and DCShadow by a host that is not a domain controller. These fire only when DCs are declared.
  - LSA secret reads and writes (how the DPAPI domain backup key is really taken) and the registry hive save secretsdump uses.
  - New **`adcs-abuse`** verdict (critical, paged). `dcsync` now also covers DCShadow, and `credential-exposure` covers LSA secrets and the hive save.
- **SMB Watch v6** — secretsdump's SMB half, from the module author's engine (vendored as `python/smbwatch.py`) run over the same capture:
  - a saved hive (`Temp\<8 letters>.tmp`) read back from `ADMIN$` / `C$` and deleted;
  - `Temp\__output`, shadow-copy enumeration, and direct `SAM` / `SECURITY` / `SYSTEM` / `ntds.dit` reads;
  - SMB3 encryption reported as the reason those checks are blind.
  - New verdicts **`credential-dump`** (critical, paged) and **`shadow-copy-enum`**.
- **LDAP Watch v9** — the author's engine (vendored as `python/ldapwatch.py`) runs beside the existing detector; only its new families are kept, so nothing is reported twice:
  - AD CS object writes: ESC4, ESC5, ESC10, ESC13 and ESC14.
  - A Kerberos tier on tcp+udp/88: AS-REP roastable accounts decided on the KDC's reply, roasting-tool options, S4U2Self / S4U2Proxy, and the unkeyed S4U checksum CVE-2025-60704.
  - Kerberos traffic is kept out of the CLDAP checks, and the streaming daemon stays LDAP-only.
- **TLS Watch v12** — the client certificate in TLS 1.2 mutual authentication is now parsed and kept apart from the server chain.
  - `clientcert_no_sid_extension`: a certificate naming a user with no SID binding (the ESC9 / ESC16 condition) is high. With no user named, it is a warning, and only on directory ports.
  - Every session also reports `cert_requested` and the client principal.
- **HTTP Watch v8** (49 → 52 codes) — the ESC8 landing: NTLM to the AD CS web enrollment pages, a privileged template in the submission, and enrollment over cleartext.
- **CVE index 506 named / 417 detected → 509 / 419.** CVE-2024-49019 and CVE-2025-60704 are newly detected. CVE-2025-26647 is context only: the LDAP engine names it to record that it does not make `X509SKI` a weak mapping.
- **Docs:** [nettools.md](nettools.md) (all five sections), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [knowledgebase.md](knowledgebase.md) (+1 entry), [README (root)](../README.md) (CVE figures), card text for all five modules.
- **Validation:**
  - Detector self-tests: RPC 50 → 60, LDAP 40 → 52, SMB 42 → 51, TLS 158 → 168, HTTP 71 → 77, all passing.
  - The vendored LDAP (353) and SMB (261) suites run inside the Detector Self-Test.
  - Mutation checks on the new Ragnar integration code caught 5/5 for LDAP and 6/6 for TLS.
  - Module tiers on this box:
    - RPC: 912 unit / 997 conformance / 253 NDR cross-check against impacket / 194 pcap / 595 README.
    - LDAP: 357 / 602 / 1704 BER cross-check against asn1crypto + pyasn1 / 13 pcap / 136 README.
    - SMB: 261.
    - TLS: 786 conformance / 637 self-test.
    - HTTP: 2494 / 554 conformance / 776 cross-check / 94 NTLM checks against impacket / 543 parity / bite 237 of 238. The one escape is the bare-IPv6 ProxyLogon case that only the .NET check covers; Ragnar's own scenario still catches it on v8.
  - The cross-check libraries were installed in a scratch environment only, not on the system.
  - Skipped because a test oracle is not installed here: GnuTLS CLI / aioquic / the scapy QUIC layer (4 TLS cross-check checks), and the Java jars / rack / Mono (HTTP).

### 2026-11-26

#### [#1114](https://github.com/PierreGode/Ragnar/pull/1114) — feat(hw): HackerGadgets Pwnagotchi HAT support + zram swap actually switched on (Kali/Ulfberht Pi Zero 2 W no longer reset by the watchdog)
*branch `fix/zram-swap-everywhere`*

**HackerGadgets Pwnagotchi HAT** (UPS, GPS, AC Wi-Fi, USB hub and RTC under a Pi Zero):

- **New `hg_hat.py`**: detects the HAT's power controller on I2C 0x50 and puts its battery percentage, charger state and USB mode (hub / OTG) on the display header, the System tab Battery card and `/api/system/status`, through the same `battery_source()` slot as PiSugar and the Waveshare UPS HAT (order: PiSugar, Waveshare, this HAT, built-in gauge). Read-only, plain `/dev/i2c-1` combined reads, no smbus needed.
- **Low-battery shutdown**: on battery (no charger) below `hg_hat_lowbatt_percent` (default 10 %) for a full minute of fresh readings, Ragnar powers off cleanly. On by default (`hg_hat_lowbatt_shutdown`); a charger or a recovered reading restarts the minute; fires once.
- **Power-off hook** (`/usr/lib/systemd/system-shutdown/ragnar-hg-hat-poweroff`): at the very end of a power-off, file systems already read-only, it asks the HAT to switch its output off 10 s later, so the SD card is never written when the power goes and the halted Pi does not drain the cell. Reboots untouched. Writes only after the identity and a plausible power block check out. Dry run: `RAGNAR_HG_HAT_DRYRUN=1`.
- **RTC**: `dtoverlay=i2c-rtc,pcf85063a` (an existing i2c-rtc line is kept). The kernel sets the clock from the RTC as the driver loads and writes NTP time back to it, so the time is right at boot without a network.
- **New `scripts/hg_hat_setup.sh`** installs the overlay and hook only when the HAT answers; run by the installer, `update_ragnar.sh` (Step 6.92), the in-app updater, and by Ragnar the first time it sees the HAT (I2C is only up after a fresh install's reboot). Opt out: `/etc/ragnar/hg_hat.disabled`, `/etc/ragnar/hg_hat_poweroff.disabled`.
- **Pi I2C clock-stretch quirk handled**: the controller stretches the clock and the Pi reads bit 7 of the first byte as 1 at times (identity 0xEC for 0x6C, voltage 0x90D1 for 0x10D1). That bit is masked on the first byte only; every other byte is checked strictly.
- **Settings** (Config → Display): HackerGadgets Pwnagotchi HAT Battery, Shut Down on Low Battery, Low-Battery Threshold (%). Cache-bust `ragnar_modern.js?v=20261126-hg-hat`.
- **Docs:** [hg-hat.md](hg-hat.md) (new: wiring, setup, low battery, power-off, RTC, troubleshooting incl. the no-boot-on-battery fix), [knowledgebase.md](knowledgebase.md) (2 answers), [INSTALL.md](INSTALL.md), [docs index](README.md), [README (root)](../README.md).
- **Validation (HAT):** on the real board, 10/10 readings and detections after the masking fix (before it every read in a 30-read run was rejected for the misread bit); setup script installs on the first run and changes nothing on the next; hook dry run found the HAT 5/5 and does nothing on `reboot`; after the overlay reboot `rtc-pcf85063 1-0051` registered as rtc0, NTP time was written to it within 80 s, and on the next boot the kernel set the system clock from it 3.8 s into boot. `tests/test_hg_hat.py` (33) covers decoding with the captured bytes, the masked bit, foreign chips on 0x50, failure handling, the low-battery window and the source order. The real power-off (HAT switching off) is not yet exercised on hardware.

**zram swap:**

- **The bug.** The installer wrote `/etc/systemd/zram-generator.conf.d/override.conf` (zram0 = twice the RAM), but only the `systemd-zram-generator` package reads it. Raspberry Pi OS trixie ships it; Kali (so Ulfberht) and plain Debian do not, so those installs had no swap at all. On a 512 MB Pi Zero 2 W the box then stalled under memory pressure and the 15 s hardware watchdog reset it every 7–17 minutes, with no under-voltage and no OOM kill in the log. The step was also install-only, so updating never repaired it.
- **New `scripts/ensure_zram_swap.sh`**, run by `install_ragnar.sh`, `update_ragnar.sh` (new Step 6.91) and `scripts/post_update.sh` (the in-app Update button). Idempotent and never fatal:
  - writes the config only when missing (an edited file is kept);
  - stops there when zram swap is already active (Raspberry Pi OS trixie), or when `zram-tools` manages swap;
  - otherwise switches a zram swap on **first**, with the kernel module and `zramctl` (no package needed), so apt cannot be reset by the watchdog mid-install; then repairs an interrupted dpkg run and installs `systemd-zram-generator` so zram returns on every boot;
  - skips containers, needs root, `--no-start` for image builds (chroot);
  - opt out with `/etc/ragnar/zram.disabled` (all paths) or `RAGNAR_ZRAM=0` (installer / CLI updater).
- **Docs:** [INSTALL.md](INSTALL.md#a-pi-zero-keeps-rebooting-or-freezing--swap-zram) (new swap section), [ragnar-os-ulfberht.md](ragnar-os-ulfberht.md), [README (root)](../README.md).
- **Validation:** on a Kali-based Pi Zero 2 W (416 MB, no swap) that had been resetting every 7–17 minutes: the zram swap came on first (833 MB) and carried the board through a 57-minute repair of an interrupted upgrade and the generator install with no reset; after a reboot `/dev/zram0` (832 MB) came up from the generator by itself, and the board then ran Ragnar for 31 minutes on one boot with 0 service restarts and the web UI answering throughout (swap in use 390–580 MB). That run also showed apt exiting non-zero for an unrelated half-configured package while the generator installed fine, so success is now judged by the package state. On Raspberry Pi OS trixie (zram already active) the script only writes a missing config and reports the active swap; re-runs, an edited config, the opt-outs and the non-root guard checked; `bash -n` on all four scripts; the 7 test files that read the install/update scripts pass (311 passed, 2 skipped).

#### [#1118](https://github.com/PierreGode/Ragnar/pull/1118) — docs(wardriving): flash HuginnESP from the web flasher
*Merged 2026-11-26 · branch `docs/huginn-web-flasher` · 2 file(s), +9 / −1*

- **Wardriving setup, step 1:** the HuginnESP row said to build it with `cd HuginnESP && pio run --target upload`. HuginnESP's public repository now carries only the web flasher and the app's support pages, so the row points at the browser flasher instead, lists the boards it offers, and notes that later updates come over Bluetooth from the HuginnESP phone app.
- **Docs:** [wardriving.md](wardriving.md)

### 2026-11-25

#### feat(net): HTTP Watch v7 — Struts, Ruby2Shell, Axis SOAP Fault, SOAP DOCTYPE, N-central bypass
*branch `feature/http-watch-v7`*

- **Seven new rules (42 → 49 codes).** Each checks a parameter name or the message structure against the target's own grammar, never a payload signature, and each reports an attempt:
  - **Apache Struts:** HTTP-093, a parameter overwriting a file-upload property Struts sets itself, by case variant or OGNL prefix (S2-066 / S2-067, CVE-2023-50164 / CVE-2024-53677). HTTP-094, OGNL after an `action:` / `redirect:` / `redirectAction:` prefix (S2-016, CVE-2013-2251, CISA KEV). HTTP-095, a `method:` name that is not a Java identifier (S2-032, CVE-2016-3081, CISA KEV).
  - **HTTP-096 Ruby2Shell** (CVE-2026-132825): a Rails / Rack `_method` field that is not a valid HTTP method. It is a warning by default and critical only with byte `0xDF` in one of the 14 legacy encodings whose upcase grows.
  - **HTTP-097 Apache Axis 1.x** (CVE-2026-90436, CISA KEV): a SOAP Fault arriving in a *request*, with an `exceptionName` where Axis loads the class from.
  - **HTTP-098 DOCTYPE in a SOAP request** (no CVE): forbidden by both SOAP versions. Critical with an external DTD, which is named but never fetched.
  - **HTTP-099 N-central bypass** (CVE-2026-86206): a raw `;` path parameter together with an escaped `Forwarded` address. Both halves are required, because each alone is legitimate.
- **CVE index 492 named / 410 detected → 506 / 417.** Seven are named as context only because the engine documents why they are not matched: the Struts siblings CVE-2013-2248 / CVE-2016-3087 / CVE-2016-4438, the N-central second stage CVE-2026-86207, and CVE-2026-18556 / CVE-2026-18577 / CVE-2026-86218, which have no published mechanism.
- **Docs:** [nettools.md](nettools.md) (HTTP Watch), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [knowledgebase.md](knowledgebase.md) (+1 entry: Apache Struts), [README (root)](../README.md) (CVE figures), HTTP Watch card text.
- **Validation:**
  - HTTP self-test 53 → 71 scenarios, all passing. Each new rule has a trigger and a near-miss, and the pcap leg sends the N-central bypass over IPv6 behind an extension header.
  - Aggregate self-test 62/62; pytest 2070 passed.
  - Module tiers on this box: self-test 2323/2323, conformance 519/519, IPv6 parity 506/506, cross-check 776/776 (with the real-PHP and JDK oracles), bite 221/222.
  - 18 cross-checks were skipped because the Java jars (Commons FileUpload, Axis, Jetty, Log4j), the `rack` gem and Mono are not installed.
  - The one bite escape is the bare-IPv6 ProxyLogon case only the .NET check covers, which Ragnar's own scenario still catches on v7.

### 2026-11-24

#### feat(net): HTTP Watch v5 — Log4Shell, Text4Shell and phpAfterShell
*branch `feature/http-watch-v5`*

- **Three new critical rules (39 → 42 codes)**, all delivery attempts, never a claim the server is vulnerable:
  - **HTTP-091 Log4Shell** (CVE-2021-44228 / CVE-2021-45046, CISA KEV): a `jndi` lookup in a header, cookie, URL, query or Basic credential. Obfuscations such as `${${lower:j}ndi:…}` are evaluated with Log4j's own substitution rules rather than string-matched. Request bodies are never scanned. LDAP Watch already sees the other half (the directory's JNDI answer), so Ragnar now covers both legs.
  - **HTTP-092 Text4Shell** (CVE-2022-42889): a `script`, `url` or `dns` lookup reaching Apache Commons Text, with the same walker.
  - **HTTP-089 phpAfterShell** (CVE-2026-126714): a PHP serialized object hidden in a multipart upload field that PHP's upload-progress handler writes into the session, decoded the way PHP decodes it. It was listed as undetectable until now.
- **Two new counters** in every result and on the card: `walker_budget_exceeded` (a lookup nested too deeply to finish — reported, never silently passed) and `php_scalar_record_shape` (context only, never an alert).
- **CVE index 489 named / 408 detected → 492 / 410.** phpAfterShell moves from context to detected and Text4Shell is new; the Log4j recursion DoS (CVE-2021-45105, below the bar) and JDBC appender (CVE-2021-44832, needs the logging config) are named as context only.
- **Docs:** [nettools.md](nettools.md) (HTTP Watch), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [knowledgebase.md](knowledgebase.md) (Log4Shell answer now covers both legs), [README (root)](../README.md) (CVE figures), HTTP Watch card text.
- **Validation:** HTTP self-test 41 → 53 scenarios (trigger and near-miss for each rule, obfuscated Log4Shell, body-never-scanned, and a Log4Shell frame over IPv6 behind an extension header in the pcap leg), all passing; aggregate self-test 62/62; pytest 2068 passed. Module tiers on this box: self-test 1748/1748, conformance 348/348, IPv6 parity 401/401, cross-check 696/696 — including the real-PHP oracles, which agree on PHP 8.4.27 (the module author measured 8.3.6 only); the Log4j / Commons Text jar oracle, the .NET checks and the external JS fixtures were skipped. Bite 159/160; the one escape is the bare-IPv6 ProxyLogon case only the .NET check covers, which Ragnar's `http086_bare_ipv6_backend_silent` scenario still catches on v5.

### 2026-11-23

#### feat(net): HTTP Watch v4 — Exchange ProxyLogon / ProxyShell / ProxyNotShell and SharePoint ToolShell
*branch `feature/http-watch-v4`*

- **Three new critical rules (36 → 39 codes)**, each the vendor's own check inverted, so they have no benign reading:
  - **HTTP-086 ProxyLogon** (CVE-2021-26855, CISA KEV): an `X-BEResource` back-end cookie whose host part fails Exchange's `Uri.CheckHostName`, in the two-part form Exchange's own parser accepts.
  - **HTTP-087 ProxyShell / ProxyNotShell** (CVE-2021-34473 / CVE-2022-41040, CISA KEV): the explicit-logon strip that moves an autodiscover-routed request onto a different handler. It keys on that mismatch, not the target, so the re-encoded targets that beat Microsoft's rewrite mitigations do not evade it. An `Authorization` header or auth cookie marks the authenticated form.
  - **HTTP-088 ToolShell** (CVE-2025-49706, CISA KEV, and the patch bypass CVE-2025-53771): a SharePoint sign-out-page Referer on a request to the `ToolPane` handler, including the trailing-slash bypass.
- **Where they can see.** Only the cleartext hop between a TLS-offloading load balancer and Exchange or SharePoint; IIS serves no h2c. On a TLS-end-to-end deployment no finding is not evidence of safety, and the docs and card say so.
- **No credentials in findings.** On these products the surrounding headers are live credentials, so a finding carries the 5-tuple, paths and a digest of the matched value only.
- **Context counter.** A sign-out Referer reaching any other page off SharePoint's default allowlist is returned as `toolshell_signout_nonallowlisted` and shown on the card as context, never as an alert.
- **CVE index 478 named / 403 detected → 489 / 408.** Six are named as context only because the engine documents that they cannot be matched (free-form content or another endpoint): CVE-2021-27065, CVE-2021-31207, CVE-2021-34523, CVE-2022-41082, OWASSRF CVE-2022-41080 and the ToolShell deserialization half CVE-2025-53770.
- **Docs:** [nettools.md](nettools.md) (HTTP Watch), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [knowledgebase.md](knowledgebase.md) (+1 entry), [README (root)](../README.md) (CVE figures), HTTP Watch card text.
- **Validation:** HTTP self-test 28 → 41 scenarios (trigger and near-miss for each new rule, plus a ToolShell frame over IPv6 behind an extension header in the pcap leg), all passing. The module's own tiers on this box: self-test 1465/1465, conformance 289/289, cross-check 618/618 (the four comparisons against real .NET `System.Uri` skipped, as Mono is not installed), IPv6 parity 365/365, bite 119/120. The one escaped mutation (a bare, unbracketed IPv6 back-end host wrongly failing the host check, which would make ProxyLogon fire on a valid Exchange back end) is covered only by those .NET comparisons, so Ragnar's self-test now has its own `http086_bare_ipv6_backend_silent` scenario, and that scenario fails under the same mutation. Aggregate self-test: 61 of 62 suites pass; the `dns` failure is an existing DNS Doctor bug (a dig timeout message read as AS number 100), not part of this change.

#### feat(net): DHCP Guardian v4, LDAP Watch v6, HTTP Watch v3 — Shellshock, Log4Shell delivery, attack-shaped HTTP and Brotli
*branch `feature/dhcp4-ldap6-http3`*

- **DHCP Guardian v4 — Shellshock via DHCP** (`dhcp-shellshock`, CVE-2014-6271 and its five siblings). Flags the exact bash function-import prefix `() {` at the start of any field a DHCP hook exports to a shell. The full scan now captures **DHCPv6 too** (udp 546/547) and walks every DHCPv4 option, options moved into `sname`/`file` by option 52 overload, option 82 / 125 sub-options, decoded option 119 names, and every DHCPv6 option through relay and address containers. From a server it is critical and the verdict is `rogue`; from a client it is high, with a new `attack` verdict (the DHCP card shows it). Only a length and SHA-256 are kept, never the payload.
- **LDAP Watch v6 — Log4Shell JNDI delivery** (CVE-2021-44228 / CVE-2021-45046). A directory returning a remote `javaCodeBase` URL to a client is `jndi-codebase-delivered` (compromised; names the codebase host to block); a serialized Java object (`AC ED 00 05`) is `jndi-serialized-object` (suspicious, since a legacy J2EE directory can legitimately serve one). Also captures tcp/1389, the default rogue-JNDI port.
- **HTTP Watch v3** — the vendored engine goes from 28 to **36 codes**. New: Shellshock in any header (HTTP-080), Java4Shell Base64 padding (HTTP-081, CVE-2026-114938), Struts S2-045 / S2-046 OGNL (HTTP-084 / 085, CVE-2017-5638), Spring4Shell (HTTP-083, CVE-2022-22965 / CVE-2010-1622), React2Shell (HTTP-082, CVE-2025-55182 / CVE-2025-66478), the PHP2Shell session-cookie memory leak (HTTP-048, CVE-2026-109618 / -109619) and the Brotli block-switch write (HTTP-090, CVE-2026-111497). Request bodies are now dechunked and parsed as multipart and form data.
- **Brotli check arms only on a patched library.** HTTP-090 decodes request bodies with the host's own libbrotli, so it first proves that library carries the fix (it must name error code −17; the version string is not trusted, because Debian backports keep `1.1.0`). Every HTTP Watch result and the card say whether it armed. It arms on Debian 13 (`libbrotli1 1.1.0-2+deb13u1`).
- **CVE index 455 named / 386 detected → 478 / 403** (+17 detected). Six more are named as context only, because HTTP Watch documents them as not detectable from the wire: Struts CVE-2017-9791 / CVE-2018-11776 / CVE-2020-17530, Confluence CVE-2022-26134 and the PHP session CVE-2026-126714 / CVE-2026-115560. `scripts/gen_cve_list.py` maps the new DHCP constants to DHCP Guardian.
- **Docs:** [nettools.md](nettools.md) (HTTP Watch, DHCP Guardian, LDAP Watch), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [knowledgebase.md](knowledgebase.md) (+2 entries: Log4Shell, Shellshock), [README (root)](../README.md) (CVE figures), card text for all three modules.
- **Validation:** Detector self-tests: DHCP 14 → 28, LDAP 31 → 40, HTTP 15 → 28 scenarios, all passing. HTTP Watch v3's own tiers on this box: self-test 1167/1167, conformance 243/243, cross-check 618/618 (3 external oracles skipped), IPv6 parity 317/317, bite 88/88. Mutation checks on the new Ragnar code: 6/6 DHCP and 6/6 LDAP regressions caught. The LDAP port agrees with the module's real OpenLDAP captures (a legitimate local-factory reference stays silent; a legitimate serialized object is reported). The three cards were rendered at 390 px and 1200 px with no horizontal overflow.

### 2026-11-20

#### docs: Testing Tiers glossary, how each detection module is tested for accuracy
*branch `docs/module-testing-glossary`*

- **New page [testing-tiers.md](testing-tiers.md).** A glossary of the tiers every detection module passes: module self-test with golden bytes, conformance harness, cross-check against independent oracles (Scapy, real TLS/SSH stacks, FRR, tshark, counterfactual models), README and systemd unit verifiers, sealed-namespace lab and pcap replay, and the bite harness that injects regressions to prove each tier catches them. Also covers the drift and guard checks run inside the tiers and the lab techniques.
- **Where each tier lives.** A closing section says which tiers ship with the vendored modules (self-tests, some conformance/xcheck files under `python/`) and which stay with the module's build.
- **Linked from** the [docs index](README.md), the root [README](../README.md) (Authority Verification) and the [Detector Self-Test](nettools.md#detector-self-test) section. One new [knowledgebase.md](knowledgebase.md) entry so the chat assistant can answer "how are the modules tested?".
- **Docs only.** No code change.

#### fix(wardriving): Huginn data lost on slow hosts — read/parse split, batched writes; ESP-SDR probe stops hijacking Huginns

*branch `fix/huginn-serial-throughput`*

- **A walk with a Pi Zero 2 W + Huginn caught 80 Wi-Fi networks where a standalone C5 caught 331.** Measured on the same T-Dongle-C5: the dongle scans fine (52/52 channels every ~3.5 s) but its USB-serial link **drops whatever the host doesn't read in time**, and Ragnar parsed and committed every line before reading the next — on a Pi Zero swapping to its SD card that was ~1 line/s against the ~16–20 the Huginn prints. A 5 lines/s reader lost ~88 % of Wi-Fi sightings; the walk lost ~95 %.
- **Serial read is now split from parse + store** (`_SerialLinePipeline`): the serial thread only reads lines into a queue (with the GPS fix of that moment); a worker parses them every 0.5 s in **one transaction** (`WardrivingSession.batch()`). Used by both the Huginn and the Piglet / Core / Coordinator loops. The Wi-Fi scan loop now commits once per scan instead of once per network.
- **Every write connection now runs `synchronous=NORMAL`**: the PRAGMA is per-connection, so setting it once in `_init_db` never reached the per-row connections, which committed with `FULL` (an fsync per sighting).
- Companion status gains `serial_backlog` and `serial_dropped`.
- **Verified:** replaying 3,589 recorded Huginn lines through old and new code stores identical rows (15 networks, 39 BLE, same counts/RSSI). On the real dongle with a slow host simulated (100 ms/commit, 5 ms/statement) for 90 s: old 8.5 lines/s read, **61** Wi-Fi sightings; new 15.9 lines/s (the Huginn's full rate), **215** sightings, 0 dropped, 246 commits instead of 717. Wardrive tests 27 passed; full suite 2060 passed (the 2 failures — `test_env_manager`, `test_zap_target_resolve` — fail identically on `main`).
- **ESP-SDR detection no longer hijacks a Huginn.** `esp_sdr.detect()` (polled by the RF Waterfall page) opened every Espressif port with **no write timeout**: on a plugged-in Huginn a status request sat in `serial.write` forever (py-spy), holding the port; and since opening an ESP32-C5's USB port resets the chip, an idle Huginn was reset twice every 8–15 s — until it stopped reading input. Now it skips ports held by other components (`serial_claims`), bounds every write to 1 s, recognises Huginn/Piglet output, and leaves a non-ESP-SDR port alone (10 min seen / 5 min silent) until it re-enumerates. Live: 1st poll 6.3 s, later polls **0.00 s with no port opened**; a wardrive-held port is never listed. `esp_sdr` selftest 29/29 (+6).
- Firmware side (HuginnESP, separate PR): BLE coalesced to one line per device per phase — 80 → 26.6 lines per cycle, Huginn output 19.9 → 8.7 lines/s.
- **Docs:** [wardriving.md › Serial throughput](wardriving.md#serial-throughput-why-a-slow-host-loses-data), [rf-waterfall.md › ESP-SDR panel](rf-waterfall.md#esp-sdr-panel-esp32-on-chip-fft).

#### fix(sdr): HackRF waterfall was dark and laggy — own colour window, playout servo, 20 rows/s

*branch `fix/hackrf-waterfall-colour-window`*

- **The HackRF panel on `/rf-waterfall` streamed (LIVE, peaks and the Signals list all updating) but the waterfall stayed black.** Every panel shared one default colour window, Ref +5 dB / Range 35 (−30 … +5), which suits the RTL-SDR's dBFS levels. `hackrf_sweep` reports far lower: measured at the default LNA 24 / VGA 20, the noise floor sits at about −68 dB, the 90th percentile at −51 and only 1 % of samples rise above −30, so ~99 % of the waterfall mapped to black and the spectrum trace was clipped off the bottom.
- **The HackRF panel now starts at Ref −10 dB / Range 60 (−70 … −10)**, which brackets its noise floor and its Wi-Fi/Bluetooth peaks — the same per-radio override the CC1101 panel already uses. RTL-SDR, ESP-SDR and CC1101 defaults are unchanged. A display range you saved yourself still wins; **Fit to signal** (or **A**) re-fits it.
- **Every live panel drew rows 2.6 s after capture instead of the intended ~0.6 s**, so the waterfall and spectrum trace felt laggy. The playout projects the live edge from the newest row's timestamp; each poll re-anchors it, and because a row's age on arrival varies, the edge dips back a little on some polls. The playhead was clamped down to every dip and never moved back up, so it ratcheted onto its 2 s floor (0.6 + 2.0 = 2.6 s — measured exactly that, with 23 rows waiting in the queue). The playhead is now servoed onto the target by nudging its pace at most ±12% both ways, and re-anchored after the big history paint on load. Measured in a browser against the live HackRF: **0.7 s steady** (5 rows queued), 59 fps, 1.3 ms per row; an 800 ms main-thread stall heals back to 0.68 s in ~7 s. Applies to the RTL-SDR, ESP-SDR and CC1101 panels too — they share the playout loop.
- **HackRF rows raised from 10/s to 20/s, and now truly 20.** The backend timed each row from the moment of the previous one, so every row waited for one more whole sweep: a nominal 10/s delivered 9.2/s, and 20/s would have delivered only 15/s (3 sweeps of ~16.6 ms fall just short of 50 ms). Rows now sit on a fixed 50 ms grid (`_dwell_tick`, pure + 5 new selftest checks, 38/38) and are stamped with their grid time, so the page scrolls evenly. Measured on the live HackRF: every gap exactly 50.0 ms, 20.00 rows/s; the page shows 20 rows/s at 0.6 s latency, 59.7 fps. Wide spans whose sweep takes longer than 50 ms still give one row per sweep.
- **The page now re-syncs when the capture restarts underneath it** (another tab or browser started it, or Ragnar restarted). The backend's counter restarts at 0 and the page kept asking for rows newer than its old counter, so it froze until the counter caught up — about as long as the page had been open. Tested by renumbering the counter mid-stream in a browser: fixed page 120 rows in the next 6 s, old behaviour 12 then frozen.
- The dashboard's in-console Waterfall view keeps its 200 ms poll (~4 rows per poll now); its comment is corrected.
- **Docs:** [rf-waterfall.md › Display range](rf-waterfall.md#display-range) (per-radio defaults table; the old "Auto is the default" text was stale), the *Steady flow*, *HackRF row rate* and *Re-sync after a restart* notes, [rf-waterfall-guide.md](rf-waterfall-guide.md), [rf-api.md](rf-api.md) (`seq` restart + HackRF row grid).

### 2026-11-19

#### feat(cardputer): the `0` key turns the display off and on

*branch `feat/cardputer-display-off`*

- **A manual display blank on the CardputerZero.** Press **`0`** to turn the LCD off; press it again to bring it back. It is a manual toggle with **no auto-off timer** — the screen stays off until you press `0` again. Ragnar keeps running behind the dark screen (a wardrive, a scan or a camera recording carries on), so this saves battery and keeps the unit discreet without stopping anything. Works from every screen, the camera view included.
- **How it works:** the backlight is switched through the ST7789V3 driver — brightness `0` plus a framebuffer blank on the kernel-framebuffer path, or the M5IOE1 expander's backlight PWM on the native-SPI path. While the screen is off the display loop idles instead of redrawing; the web dashboard's live preview holds its last frame until the screen comes back.
- The footer hint and the on-screen key echo name the key (`0:Off` / `Display off` / `Display on`). See [M5StackCardputerZero.md](M5StackCardputerZero.md).

### 2026-11-18

#### docs(net): refresh the OSI visibility matrix — RDAP added at L7

*branch `feature/rdap-visibility-matrix`*

- **Visibility matrix refreshed** (2160×5184): the **L7** band's active-tools row now carries **RDAP** next to **WHOIS** (`DNS Doctor · Captive Portal Check · WHOIS · RDAP · speed test · public-IP / ASN · IP Attribution · DHCP snoop`), matching the new RDAP card. Only L7 changed — L2–L6 and L1 are byte-identical in the new master.
- `web/images/osi/matrix_full.jpg` + the docs copy (`docs/ragnar_osi_visibility_matrix.jpg`) replaced, all seven per-layer bands (`matrix_l1…l7.jpg`) re-cut from it at the unchanged band edges, and the **16 matrix cache-bust URLs** bumped to `?v=20261118-rdap-matrix`.
- **Docs:** [nettools.md › Module visibility matrix](nettools.md#module-visibility-matrix).

#### feat(netdiag): RDAP lookup — the structured successor to WHOIS (WHOIS kept)

*branch `feature/rdap-service`*

- **New L7 Diagnostics card, RDAP**, next to the existing Whois card (Whois is kept, not replaced). RDAP (RFC 9082/9083) is the registries' JSON API that is replacing the free-text WHOIS protocol. The card looks up a **domain, IP, CIDR prefix or ASN**, picks the authoritative server from the IANA bootstrap (RFC 9224, cached 24 h under `data/rdap_cache/`), and returns normalized fields — registrar (+ IANA ID), dates, status, nameservers, DNSSEC, owning network / AS range and the **abuse contact**. It follows the registry → registrar referral for domains and pulls the **origin AS** for ARIN IP space.
- **WHOIS fallback built in:** for the TLDs that still have no RDAP service, it falls back to WHOIS over TCP/43 automatically and parses the reply into the same fields, so one lookup covers both. Every record is tagged `protocol: rdap` or `protocol: whois`; the full report (and raw WHOIS text when used) is under *Full report*. Unlike the Whois card it needs no `whois` binary.
- Engine vendored at `python/rdap_lookup.py` (Python stdlib only; 189/189 hermetic self-test, `python/selftest_rdap_lookup.py`). Adapter `do_rdap` + `POST /api/net/rdap`; cache pinned to `data/rdap_cache/` (gitignored). Live-verified against ARIN / Verisign / DENIC. `tests/test_rdap_lookup.py` runs the self-test and an offline adapter check.
- **Docs:** [nettools.md](nettools.md#rdap)

#### feat(netdiag): HTTP Watch — passive cleartext HTTP/1.x, h2c and gRPC observer

*branch `feature/http-watch`*

- **New L7 card, HTTP Watch (28 codes, detection-only).** It reads cleartext HTTP/1.x, h2c and gRPC off the wire and transmits nothing. It runs a Content-Length framer and a Transfer-Encoding framer side by side and flags **request smuggling / desync** when they end a message at different offsets and the leftover parses as a request line (`HTTP-009`, critical, with the smuggled request line in the evidence), plus the malformed TE / CL / chunk grammar that smuggling rides on. It names the **HTTP.sys** shapes (MS15-034 Range overflow, the Accept-Encoding crash, trailers toward an http.sys host), flags **credentials in the clear** with every password, token and cookie value replaced by an 8-hex SHA-256 tag, flags slow-read abuse, and on **h2c / gRPC** flags HTTP/2 Rapid Reset, CONTINUATION and HPACK abuse and the gRPC header abort. Dual-stack, including IPv6 behind extension headers; flows are classified by their first bytes, so h2c on port 80 is read as h2c.
- **CVE index 439 → 455 named, 375 → 386 detected.** Eleven new detected CVEs (CVE-2015-1635 MS15-034 and CVE-2023-44487 Rapid Reset, both CISA KEV; CVE-2023-1428, CVE-2023-32731, CVE-2023-33953, CVE-2025-25613, CVE-2026-2332, CVE-2026-42580, CVE-2026-42584, CVE-2026-42585, CVE-2026-69205); CVE-2021-31166 / CVE-2022-21907 are now co-detected with RPC Watch; five considered-and-rejected CVEs are listed as context. `gen_cve_list.py` now reads a `DEFERRED_CVES` block in any listed module (not only RADIUS Watch's) and supports per-file context-only mentions, and CVE-2022-21907's label is corrected to the trailer-support bug.
- Engine vendored as `python/httpwatch.py` + `httpwatch_selftest.py` (440/440). The in-app adapter `do_http_watch` adds `GET /api/net/http-watch` (`interface`, `seconds`, `ports`), joins the **Network Integrity** rotation, and streams HIGH / CRITICAL findings to **Watchtower** (`http_watch.jsonl`). Detector Self-Test gains an `http` suite (15 scenarios, including a Scapy pcap leg with an IPv6 Hop-by-Hop header). Results collapse to labelled cards on phones.
- The TLS Watch links on the RADIUS and HTTP cards now open the TLS Watch card.
- **Docs:** [nettools.md](nettools.md#http-watch), [CVE index](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-11-17

#### feat(wardriving): the Bluetooth device list is paginated and sortable

*branch `feat/wardrive-bt-recent-slice`*

- **`/api/wardriving/bluetooth` now accepts `limit`, `offset`, `sort` (including `last_seen`) and `order`, and reports the true `total`** — the same shape as the networks endpoint. The live app map can pull just the most-recently-seen slice over a thin Bluetooth link instead of the whole table; there are often more Bluetooth devices than Wi-Fi networks, so the full list was the heaviest payload on the link and the slowest to arrive. With no parameters the endpoint returns every device, exactly as before, so older app versions are unaffected.

#### fix(bluetooth): the box no longer asks the phone to pair

*branch `fix/ble-no-pairing`*

- **iPhone kept showing "RagnarPwn wants to pair with your iPhone" over and over** while connected. The app's Bluetooth link is secured entirely at the app layer (link code + SPAKE2 + ChaCha20) and no GATT characteristic requires encryption, so BLE pairing/bonding is never used — but the adapter was left `Pairable`, so iOS offered to bond on first access and re-prompted (the box also drops phone bonds on start, which kept the loop going). The adapter is now set `Pairable = False` in `ble_peripheral.py` alongside the existing `Discoverable = False`; everything still works over the open GATT link, with no pairing prompt. (Applied live with `bluetoothctl pairable off` and persisted in code.)

### 2026-11-16

#### feat(wardriving): proxy WDGWars coverage cells for the app's map overlay

*branch `feat/wardrift-wdgwars-cells`*

- Adds `GET /api/wardriving/wdgwars/cells` — the player's WDGWars coverage grid (0.02° cells, each with the AP count logged there), proxied from `wdgwars.pl/api/me/cells`. The app's map now carries two branded overlay buttons: the Wardrift logo toggles the conquered-territory hexes and keeps/towers, and the WDGWars logo toggles this coverage grid (WDGWars is a scoreboard game with no faction territory, so the overlay is your footprint rather than contested ground). Same read-only, browser-via-box pattern and 409-on-missing-key as the other WDGWars read proxy.

#### feat(wardriving): read proxies for the app's Wardrift and WDGWars game tabs

*branch `feat/wardrift-wdgwars-read-proxies`*

- **The Ragnar Mobile app now shows the Wardrift and WDGWars games beside the drive** — a conquered-territory overlay on the map and per-service stats tabs. The native app reads the games directly; a desktop browser build cannot (CORS), so it reads through the box, which already holds the Wardrift session and the WDGWars key. These routes proxy the reads: `GET /api/wardriving/wardrift/territory` (H3 hexes each faction holds, in a `west/south/east/north` bbox), `/outposts` (the towers and keeps in a bbox — kind, defence, owner, position, for the map's keep/tower markers), `/factions`, `/guild` (the player's guild, or null), and `/wdgwars/me` (WDGWars stats).
- The existing `/api/wardriving/wardrift/dashboard` now shares a helper (`_wardrift_authed_get`) and, like the new routes, answers **409** (not 401) when the Wardrift/WDGWars session is missing or expired — the box's own 401 means "log in to Ragnar", and the two must not be confused. The web dashboard card already keyed off `!ok` + `expired`, so it is unaffected. All reads are read-only; no route changes game state.

#### fix(bluetooth): the app connects on Python 3.14 boxes (Kali/Ulfberht)

*branch `fix/ble-link-py314-pool`*

- **The app connected but every attempt timed out on a Kali/Ulfberht box.** The link hands each answer to a `ThreadPoolExecutor`. On Python 3.14 (the Kali image; the Debian image is on 3.13) that pool refuses new work on a long-lived process with `RuntimeError: cannot schedule new futures after interpreter shutdown`, even while the web app is still serving. The phone connected, subscribed and its hello was received and decoded, but the worker that builds the reply never ran, so no notification was ever sent and the app timed out. The dev box (Debian/3.13) was unaffected, which is why it worked only there.
- **Fix:** when the pool refuses the work, the answer is sent on a short-lived thread instead (`_dispatch` in `ble_link.py`). Diagnosed on a Pi 5 running Kali (Python 3.14.8) with a radio capture and in-process logging: the phone's `StartNotify` + hello arrived, the frame reassembled, and the only failure was `self._pool.submit` raising. Regression test added (`test_answers_still_go_out_when_the_thread_pool_refuses`).


#### fix(bluetooth): the card says why the switch did not take
*branch `fix/ble-card-during-update`*

- **"Failed to update." right after updating.** An update puts the new page on disk at once and restarts Ragnar when dependencies and network tools are installed, which took 17 minutes on the unit this was seen on. Until then the page was asking the previous Ragnar, which has no Bluetooth switch. The card now reads the update status and says "Ragnar is finishing an update (step) and restarts when it is done". With no update running and an older Ragnar still loaded it points to Restart Service; any other failure shows the reason the unit gave.
- Checked on a unit mid-update: the switch answered 404/405 until the post-update run reached its restart, then worked.

#### fix(bluetooth): switching the link off and on no longer ends Ragnar
*branch `fix/ble-single-peripheral`*

- **Off, then on, ended the Ragnar service.** The link's private D-Bus connection is closed when the link stops, and libdbus ends the process (`_exit(1)`) when a private connection closes. systemd restarted Ragnar, and each time the Bluetooth service kept the dead process's advertisement. A unit that had been toggled a few times advertised several copies of the link (4 on a Pi Zero 2 W whose controller supports 3) and the app could not hold a connection to it. The connection is now told not to end the process.
- **One peripheral at a time.** Starting, stopping and the switch run under one lock. A start that is still registering with BlueZ (a Pi Zero 2 W needs longer than the wait) is waited for rather than started again, and a stop that arrives during registration is honoured once registration finishes.
- A unit that was toggled before this update still has the stale advertisements until it reboots.
- Tested on the dev unit: 15 overlapping on/off requests, all answered, service not restarted, advertisement count 1 when on and 0 when off.

#### fix(bluetooth): answers reach the app — smaller frames on the link
*branch `fix/ble-link-frame-size`*

- **The app connected, then every request timed out.** The link cut its answers into frames that filled the connection's packet size (514 bytes at MTU 517). With a phone that accepts several notifications in one packet (every recent Android), BlueZ adds a length field per value; a frame that large was never sent, and no later answer was either. Frames are now 12 bytes under the MTU (505 at MTU 517, `answer_frame_size` in `ble_link.py`).
- Tested on the dev unit with an Android tablet and a radio capture: before, no answer after the first large one; after, 55 notifications in 90 s, full-size ones included.

#### fix(bluetooth): the app connects — old pairings removed, faster advertising
*branch `fix/ble-link-connect`*

- **"This Ragnar is too old" on a phone that was paired before.** A phone still paired with the unit from the Bluetooth access-point releases works from its saved copy of the unit's services, which has no link in it, so the app never reached the link. When the link starts, the unit removes its pairings with phones, tablets and computers (`drop_phone_pairings` in `ble_peripheral.py`). Pairings with other devices stay. The Android app removes its half of the pairing and connects again.
- **"Connection timed out".** The unit advertised every 1.28 s (the kernel default), and a phone could spend its whole connect timeout waiting to catch one advertisement. The link now sets 100–150 ms (`set_fast_advertising`).
- Tested on the dev unit with a radio capture: advertising interval 100–150 ms, the tablet's pairing removed, an LE controller's pairing kept.

#### fix(wardriving): Bluetooth devices get their measured signal strength
*branch `fix/wardrive-bt-rssi`*

- **Real RSSI.** A drive recorded every Bluetooth device at −80 dBm (−85 for the BLE-only pass): the scan read `bluetoothctl devices`, which prints no signal strength. The scan now runs a BlueZ discovery over D-Bus and stores the RSSI BlueZ measured for each device.
- **Only what is in range.** `bluetoothctl devices` also returned BlueZ's remembered devices from earlier. The D-Bus scan keeps the devices heard during that scan, so the per-scan count and the session total reflect the drive.
- **Type.** Devices are recorded as `Classic` or `BLE`.
- A unit without `python3-dbus` keeps the earlier text scan.
- Tested on the dev unit (Pi 5, built-in controller, with the mobile app's Bluetooth link running on the same controller): 14 devices, −47 to −74 dBm.

### 2026-11-15

#### feat(bluetooth): the mobile app talks to the unit over Bluetooth
*branch `feat/bluetooth-link`*

- **Bluetooth is the connection.** The [Ragnar Mobile](https://github.com/PierreGode/Ragnarmobile) app finds the nearest unit and talks to it over Bluetooth (BLE): dashboard numbers, wardriving status and start/stop, Phone GPS, alerts, device inventory, toggles and other actions. The phone and the unit only have to be within radio range. Docs: [bluetooth.md](bluetooth.md).
- **How it works.** The app's ordinary requests travel over BLE and are answered by the same routes as over HTTP (`ble_link.py`). Answers are compressed: the test unit's 33 kB device list crosses as 2.7 kB.
- **Live streams and the web UI run over the mesh or Wi-Fi.** Over Bluetooth a stream, or an answer above 128 kB compressed, is declined and the app says so.
- **Link code.** The unit shows an 8-digit code under Settings → Bluetooth; the app asks for it once per unit. Wrong guesses lock the link. The unit's login applies after the code.
- **Encrypted.** Every connection runs a key exchange from the link code (SPAKE2, libsodium) with proof in both directions, then seals every request and answer with ChaCha20-Poly1305. New keys on every reconnect; recorded requests cannot be replayed. New requirement: `pynacl`.
- **One set of upload accounts.** The app and the unit share the WiGLE / WDGWars / Wardrift accounts: the app copies them both ways in the background each time it connects. New endpoint `GET/POST /api/wardriving/upload-accounts`.
- **Wardriving with the phone as GPS** now works with the phone and the unit simply in the same car.
- **Settings → Bluetooth is one card with one switch:** *Use the app over Bluetooth*, the advertised name, the link code and who is connected. A unit with several Bluetooth controllers also gets an adapter picker.
- **Replaces the IP handover.** Bluetooth used to hand the app the unit's IP address for a Wi-Fi connection. That is gone, along with the network-status and hotspot characteristics and "auto-stop after provisioning". **Update the mobile app together with the unit:** an older app finds the unit but cannot connect over Bluetooth.
- **Removed: Bluetooth access point (PAN)** — the card, `bt_pan.py`, every `/api/bt/pan/*` route, the paired-devices list and the `bluez-tools` / `bridge-utils` packages. A unit that had it on cleans up by itself the first time it starts after the update.
- **New:** `ble_link.py`; config `ble_link_code`; `GET /api/ble/status` gains `link`; `POST /api/ble/toggle` takes `new_link_code`. A development simulator, `POST /api/ble/link/sim`, runs when `ble_link_sim` is set.
- Tested on the dev unit (Pi 5): the link driven through the real GATT characteristics over D-Bus, and the whole app run through the simulator. **A phone test over the air is still to do** — real speed, and the link next to the unit's own Bluetooth scanning during a drive.

#### feat(wardriving): use the phone's GPS — no receiver needed
*branch `feat/phone-gps`*

- **Phone GPS.** A unit with no GPS receiver can take its position from the phone in the same car. In the [Ragnar Mobile](https://github.com/PierreGode/Ragnarmobile) app, turn on **Wardrive → Live → Phone GPS**: during a drive the app sends the phone's location about once a second and the unit pins everything it finds to it. Docs: [wardriving.md](wardriving.md#phone-gps-ragnar-mobile-app).
- **A receiver on the unit still wins** when it has a fix of its own; the phone takes over when it does not.
- **New endpoint** `POST /api/wardriving/gps/phone` (`lat`, `lon`, optional `alt`, `speed_kmh`, `course`, `accuracy`, `ts`). The unit accepts fixes between drives too, so the GPS card shows the fix before Start.
- `/api/wardriving/gps` reports `source: phone` and a new `accuracy_m` field (metres). The phone's fix time sets the clock under the same rules as GPS time from a receiver.
- `/api/wardriving/gps` used to answer "GPS not initialized" between drives even with a standby reader open; it now reports that reader.
- Needs the matching Ragnar Mobile release, which also adds a live map, a searchable network list and uploads to WiGLE / WDGWars / Wardrift from the phone.
- Tested on the dev unit with posted fixes. Not yet driven with a phone.

#### docs(os): the images come with a ready account (ragnar / ragnar)
*branch `docs/os-image-default-login`*

- **No keyboard needed on first boot.** The standard and CardputerZero images used to stop on the first boot and ask, on the console, for a user name to replace `pi`. From the next image release the account is made at build time: user `ragnar`, password `ragnar`, with `sudo`. Change the password with `passwd`. A username and password set in Raspberry Pi Imager still replace it.
- Images released before this (standard up to 1.11.0, CardputerZero 1.0.0) are unchanged: set the account in Raspberry Pi Imager when flashing them.
- Docs: [ragnar-os.md](ragnar-os.md#flashing-it), [M5StackCardputerZero.md](M5StackCardputerZero.md). The change itself is in the build repository; nothing in this repo's code changes.

#### feat(os): a Ragnar OS image for the M5Stack CardputerZero
*branch `feat/cardputer-os-image`*

- **A third image**, `RagnarOS-CardputerZero-arm64.img.xz`, next to the standard and Ulfberht ones: flash it and the CardputerZero's screen, keyboard, battery gauge, camera and boot screen work from the first power-on, with no installer to run. Docs: [ragnar-os.md](ragnar-os.md#the-cardputerzero-image).
- **What the image has that a plain install decides on the device:** SPI, I2C, the camera overlay and the UART are switched on in `config.txt`; the serial login console is off (it shares the UART with the LoRa Cap's GNSS receiver); `meshtasticd` is installed but off. On first boot, a fitted LoRa + GNSS Cap is set up as a Meshtastic node without internet.
- **Lean:** no Nuclei / Nikto / SQLMap / ZAP / AirSnitch on a 512 MB board.
- **In this repo:** `scripts/cardputer_hardware.sh image` (the image-build mode, used by `install_ragnar.sh --image-build` with `RAGNAR_PROFILE=cardputer`), `cardputer_lora_meshtastic.sh package` (daemon only, not configured), a first-boot step, and the **Release OS images** workflow gains `cardputer` and `all` (tags `os-cardputer-v*`, first version 1.0.0). The build recipe and the download page are in the build repository.
- An image build no longer tries to draw the install screen on the build machine's own display.
- **Fix: CardputerZero setup did nothing on plain Raspberry Pi OS.** Since the Meshtastic auto-install change, `scripts/cardputer_hardware.sh` stopped with `SELF_REPO: unbound variable` on a unit running plain Raspberry Pi OS (not M5Stack's image). Install and update therefore skipped the camera overlay check, the boot screen and the Meshtastic set-up on those units. Fixed; the next update runs them.
- The image has not been booted on a CardputerZero yet.

### 2026-11-14

#### feat(cardputer): fn + Backspace (Del) switches the Grove port's 5 V on and off
*branch `feat/cardputer-grove-key`*

- **fn + Backspace**, the key's **del** legend, turns the Grove port's 5 V pin off and on again, from any screen (the camera screen too). The corner of the screen says *Del: Grove 5V off* / *on* for two seconds.
- The choice is saved (`cardputer_grove_power`), so it is also the state after a restart. The default stays on.
- Plain **Backspace** still flips the screen. Using it alone for Grove would have taken that away, and its other jobs on the wardriving and diagnostic screens.
- Works with both keyboard paths: the kernel driver reports the key as Delete; without that driver Ragnar tracks fn itself.
- Not tried on a unit (nobody at the keyboard); tested with a simulated keyboard and power switch.

#### feat(cardputer): boot screen and an "Installing Ragnar" screen on the LCD
*branch `feat/boot-install-splash`*

- **Boot screen.** The CardputerZero's LCD used to stay blank during boot, then turn white for the minute Ragnar needs to start. It now shows the Ragnar name, the viking (or shieldmaiden) and *Starting up* a few seconds into boot (`ragnar-splash.service`), then *Starting Ragnar* while the service starts, until the first real screen. This also covers restarts after an update.
- **Install screen.** `install_ragnar.sh` puts *Installing Ragnar* on the LCD from the first minute, with the current step and a progress bar, and *Ragnar is installed* at the end. It detects the board before the menu is answered, switches SPI and I2C on without a reboot, and fetches the few files it needs if the installer was downloaded on its own.
- **How.** `ragnar_splash.py` draws straight to the panel through the display driver and needs nothing else from Ragnar. It only draws on a CardputerZero and never while Ragnar is running.
- Switch the boot screen off with `sudo scripts/cardputer_hardware.sh boot-screen-off` (updates leave it off), back on with `boot-screen`. `RAGNAR_NO_SPLASH=1` stops the driver painting it at start.
- M5Stack's own image gets its boot picture from a kernel screen driver; plain Raspberry Pi OS has none for this panel, so the picture appears once Python can run, a few seconds into boot, not from power-on.
- **Not run on a unit.** Tested with a simulated panel, systemd tree and installer run; the pictures were rendered to image files. The field unit was running Ragnar, and drawing over it would have disturbed its screen.

#### fix(cardputer): install and update set up Meshtastic on the LoRa Cap by themselves
*branch `fix/cardputer-meshtasticd-autoinstall`*

- **What was already installed:** the `meshtastic` Python client (Mesh Nodes) and `paho-mqtt` (the MQTT source, from `requirements.txt`) are installed by both `install_ragnar.sh` and the updater.
- **What was missing:** the `meshtasticd` service that makes the LoRa Cap a node was only installed by pressing **Set up Meshtastic**. The installer and the updater (also from the web UI) now do it when the LoRa + GNSS Cap is fitted: add Meshtastic's package repository, install `meshtasticd`, write the Cap's radio settings and start it. Nothing is installed with another Cap or none.
- It needs internet at that moment; if it fails, the **Set up Meshtastic** button still works.
- `scripts/cardputer_lora_meshtastic.sh remove` is remembered: an update does not put it back until you set it up again yourself.
- The region is still not set for you (it decides the legal frequencies): `meshtastic --host 127.0.0.1 --set lora.region EU_868`.
- Not run on a unit; tested against a simulated system.

#### feat(files): a Camera folder in the Files tab; fix: GPS for the Meshtastic node, steady camera detection
*branch `feat/camera-files-folder`*

- **Where they go.** Photos and videos are saved on the unit in `data/camera/`. That folder is now **Files → Camera**, next to Uploads and Backups: preview, play, download, rename, move, delete, send over the mesh, or put in the Vault like any other file.
- **Link from the Camera panel.** Under the buttons, *Files → Camera* opens the folder directly.
- A video that is still recording cannot be deleted from the Files tab.
- Good to know: the **Photos** and **Videos** lists in the Camera panel show files with Ragnar's own names (`ragnar_YYYYMMDD_HHMMSS`). A file renamed or moved to a subfolder stays in **Files → Camera** but leaves those lists.
- **Meshtastic node had no GPS (LoRa + GNSS Cap).** The GNSS and Ragnar share one serial port, and two readers on one port corrupt both, so the Meshtastic daemon cannot read it itself. Ragnar now hands its GPS fix to the node on the unit, the way the Meshtastic phone apps do: while the **Node** link is on in Mesh Nodes, the node gets the position every two minutes (sooner when moving) and uses it as its own. Between wardriving sessions Ragnar keeps a standby GPS reader open for this; a session takes the port back before it opens the GPS. The page shows *GPS from Ragnar* or *waiting for GPS fix*. Setting: `meshtastic_share_gps` (on by default). Note that a Meshtastic node with a position broadcasts it to the mesh.
- **Camera panel came and went.** Ragnar asked the system for its camera list again every minute. On this board that takes seconds, and when the unit was busy (a recording, an update) it timed out, so the camera counted as "not detected" until the next try. A camera that was found now stays found; a list that times out goes by the sensor the kernel has; and the check no longer waits behind a photo being taken.
- **Not checked on a unit:** the GPS hand-over and the detection change were tested with simulated hardware only. The unit was in use (recording) while this was written, so nothing was run on it. That the node adopts a position sent this way was confirmed in the Meshtastic firmware source.

#### feat(camera): flip, video recording, and a camera screen on the CardputerZero
*branch `feat/cardputer-camera-screen`*

- **Picture was upside down.** The CardputerZero's sensor is mounted upside down, so the picture is now turned 180° there by default. A **Flip** button in the Camera panel changes it on any board; the choice is saved (`camera_rotation`: `0`, `180`, `auto`) and applies to the live view, photos and videos.
- **Video recording.** **Record video** in the Camera panel, with a timer, and a **Videos** list to play, download and delete. A video is the live view written to disk (640×480, about 8 to 10 frames a second, no sound), so the live view keeps running while it records. It is converted to an MP4 in the background when `ffmpeg` is installed, which plays in the page and on a phone; otherwise it stays an AVI to download. A recording stops by itself after 10 minutes or when the disk is nearly full.
- **Camera on the device screen.** Press **P** on the CardputerZero: the screen shows the live picture. **OK** takes a photo; **Z** / **C** switch to video, where **OK** starts and stops a recording (red frame and timer while recording). **Esc** or **P** leaves, which also ends a recording.
- **Smoother live view.** Frames were handed on in bursts of about three, so the web live view moved at 2 to 3 updates a second. They are now passed on as they arrive.
- **Faster screen updates on the CardputerZero.** Converting a frame for the LCD took a Python loop over every pixel; it is now done inside the image library (about 12 ms a frame on the unit), which the camera view needs and every other screen benefits from.
- **Checked on a real unit** (branch code run from a temporary folder): with the 180° turn the picture is the right way up; a recording captured every frame at about 8 frames a second while a viewer also received every frame; the MP4 conversion worked (7.5 s for a 4 s clip); a photo took 1.8 s.
- **Not checked on the unit:** the camera screen on the LCD and its keys (nobody at the keyboard). They were tested with a simulated camera and keyboard, and the screen was rendered to an image.

#### fix(cardputer): findings from a real unit — Meshtastic start, camera setup on plain Raspberry Pi OS, Grove power
*branch `fix/cardputer-unit-findings`*

Diagnosed on a CardputerZero with the LoRa + GNSS Cap, running plain Raspberry Pi OS (not M5Stack's image).

- **Meshtastic never started.** The step that powers the Cap before the daemon starts ran as the service's own user, which cannot read Ragnar's folder (`Permission denied`), so `meshtasticd` failed on every start and the Mesh Nodes page fell back to asking for a USB node. That step now runs as root. Existing installs are repaired at the next update. On the unit, the daemon with Ragnar's radio settings reported `sx1262 init success`.
- **Mesh Nodes names the real problem.** With the LoRa Cap fitted and no daemon running, the page now says the Cap is not set up or its service is not running, instead of "plug a node in via USB".
- **Camera setup did nothing on plain Raspberry Pi OS.** The setup script recognised a CardputerZero only by things M5Stack's image provides, so it exited with "not a CardputerZero" and never enabled the camera. It now also goes by Ragnar's display setting. It also runs after an update from the web UI, not only from `update_ragnar.sh`. The camera needs one reboot after the overlay is added.
- **Grove port 5 V on by default.** The Grove connector's 5 V pin is switched and off at power-on; Ragnar now turns it on at start (setting `cardputer_grove_power`), and the hardware panel shows its state.
- **Checked on the unit with this branch's code** (run from a temporary folder, nothing installed): the setup script now recognises the unit; the Grove 5 V switch turns on and reads back on while Cap power stays on; `meshtasticd` with Ragnar's settings initialises the SX1262 and Ragnar's Meshtastic client connects to it over TCP (region unset, so nothing was transmitted); GPS is connected on `/dev/serial0` (no fix indoors); the fuel gauge reads over I2C; the screen renders with the battery indicator.
- **Camera hardware confirmed, driver not yet.** With the camera's power line (GPIO40, which the kernel only drives once the `imx219` overlay is loaded) switched on by hand, the sensor answered on the camera I2C bus (GPIO44/45) with model ID `0x0219`, an IMX219, exactly where the stock `dtoverlay=imx219` looks for it. Loading the overlay itself needs root and a reboot, so a picture has not been taken yet.
- **Not checked on the unit:** key presses (nobody at the keyboard), and the CC1101 Cap (the LoRa Cap was fitted).

#### fix(cardputer): Cap field report — CC1101 waterfall, GPS port, Meshtastic on the LoRa Cap, camera
*branch `fix/cardputer-caps-field-report`*

- **CC1101 waterfall was black.** The sweep ran and the readouts were right, but the colour scale started at the level used for the SDR sources, far above anything this radio reports, so every row drew black. The CC1101 panel now starts with a scale that fits it (-40 to -110 dBm).
- **GPS port taken by the serial console.** With the LoRa + GNSS Cap fitted, Ragnar now stops the serial login prompt on the UART (GPS works straight away, no reboot) and removes `console=serial0` from `cmdline.txt` for the next boot, keeping `cmdline.txt.ragnar-bak`. Also a **Free the port for GPS** button in the hardware panel, `scripts/cardputer_hardware.sh gnss` / `gnss-undo`, and the setting `cardputer_free_gnss_uart`. Only the login prompt counts as a conflict now: a kernel console alone does not stop the port being read.
- **Meshtastic did not find the LoRa radio.** Two causes. The radio settings Ragnar wrote named chip-select as a GPIO, which the daemon cannot claim because the kernel owns it; they now match Meshtastic's own CardputerZero preset. And `meshtasticd` was never installed, because it is not in the system's package sources: the setup script now adds Meshtastic's repository. New **Set up Meshtastic** button and a Meshtastic status row in the hardware panel. The guide explains how this works without a Meshtastic board (the firmware runs on the CardputerZero itself).
- **Camera not detected.** The built-in camera is not auto-detected on this board; it needs `dtoverlay=imx219` in `config.txt`, as on M5Stack's image. Install and update now add it (backup kept, one reboot). The hardware panel's Camera row says why a camera is missing and offers **Set up the camera**.
- Not confirmed on a unit: these follow the user's report, M5Stack's published configuration and Meshtastic's preset, and were checked against simulated hardware.

#### docs(cardputer): how-to guide for Caps, the GPIO header and the camera
*branch `docs/cardputer-caps-guide`*

- New [docs/CardputerZero-Caps.md](CardputerZero-Caps.md): where each module is in the web UI, and worked examples for GNSS wardriving, LoRa as a Meshtastic node, the CC1101 sub-GHz sweep, the camera, and wiring your own hardware to the 14-pin header (LED, switch, I²C device, serial device). Includes what each status line means and a troubleshooting table. Linked from the docs index and the CardputerZero page.

#### fix(update): damaged git data can no longer leave a box unable to update
*branch `fix/update-self-repair`*

- **The report.** Boxes showed **Needs attention**: "A tag in this clone or on the remote is corrupt…", with an Update button that could not be clicked. The remote's tags are fine. The damage is local: a power cut during a write leaves empty or half-written files under `.git`, and the earlier fix only handled one shape of it (a tag pointing at a missing object). An empty tag file, a bad branch or remote-branch file, a bad stash ref, a corrupt index, an empty object or a truncated pack all hit the same dead end.
- **Reproduced.** 19 kinds of damage were planted in a test checkout: 15 left the box unable to update.
- **The fix: a repair ladder** in `git_updater.py`. (1) plain-file fixes for an unreadable `HEAD`, `config`, `packed-refs`, empty refs and empty objects; (2) every broken ref is dropped, not only tags, and a corrupt index is rebuilt; (3) missing objects are refetched; (4) as a last resort `.git` is rebuilt around the files on disk. The background check runs 1 to 3. Step 4 runs only inside an update the user started, only when git itself reports damaged data, and puts the old `.git` back if it cannot reach github.com.
- **The button.** **Repair and Update** is now offered for every failure except "git does not run" and "disk full". A dead button is what turned a repairable box into a stuck one.
- **No false "Up to date".** A box whose own branch or history is unreadable used to compare as 0 commits behind. It now reports an update waiting.
- **Shell updater.** `update_ragnar.sh` and `scripts/update_ragnar.sh` run the same ladder, before their first git command and when a fetch fails.
- **Wrong file owners.** A user's report traced one case to an empty object file, a remote-branch pointer still naming it, and files in `.git` owned by root. The first two are steps 1 and 2 above. The third had a cause inside Ragnar: the service runs as root over a checkout owned by `ragnar`, so every background check left root-owned files, and git's automatic clean-up kept writing more after the fetch returned. Ragnar now gives `.git` back to its owner after every fetch and before any repair, and runs that clean-up in the foreground.
- **Data safety.** Settings, databases and collected data are gitignored and untouched by every step; the tests check that for each kind of damage. A rebuild resets Ragnar's own tracked program files to upstream, so a local edit to those is lost in that one case.
- **Verified for real, not only in unit tests:** actual clones of this repository were damaged and run against github.com. Two were updated (empty tag file + bad remote ref + zeroed index; and the whole object store deleted): both landed on `main` with private data intact. A third replayed the user's report exactly (the same object emptied, the same branch pointer, files chowned to root) with the updater running as root: the background check alone repaired it, left no root-owned file behind, did not move the code, and a plain `git fetch` as the owner worked again. 70 new tests cover the same on small repositories, for the web and the shell updater.

#### fix(cardputer): Caps are not hot-swappable, so identify the Cap once per start
*branch `fix/cardputer-cap-no-hotplug`*

- M5Stack's guide says hot-plugging a Cap "is not supported and may cause abnormal operation. Power off before installing or removing a Cap." Ragnar re-probed the header's I²C and SPI buses every minute while the System tab was open, as if a Cap could appear at any time.
- The Cap is now identified once when Ragnar starts and that answer is kept. A Cap that was found is never probed again. The panel's button (now **Refresh**) updates GNSS, camera and pin state, and only looks for a Cap again when none was found at start.
- The CC1101 sweep uses the same stored answer instead of probing SPI itself.
- The panel and the docs now carry the warning. Removed a troubleshooting tip about the LOCK label, which is the stock launcher's screen lock and unrelated to Ragnar.

#### fix(cardputer): arrow keys, OK and Esc on units without M5Stack's keyboard driver
*branch `fix/cardputer-keymap-i2c`*

- **The cause.** On a kernel without M5Stack's keypad driver, Ragnar reads the keyboard chip directly, and that path still used guessed key positions from before the hardware was documented. So ctrl, Esc, Space, shift and fn acted as the arrows and OK, Enter was "next page", and the real arrow keys showed "not mapped". The earlier fixes only touched the kernel-driver path, which is why nothing changed.
- **The fix.** The direct path now uses the board's real key matrix (schematic sheet 07 with the key positions from M5Stack's device tree). Both paths give every key the same job.
- **Key roles, as requested.** `F` `X` `Z` `C` are the joystick (up, down, left, right). **OK** (Enter) is the joystick press: on the Ragnar screens it opens the diagnostic screens, inside them it runs the highlighted function. **Esc** goes back one step: closes a result, leaves diagnostics, leaves the wardriving screens, or returns to the main screen. Page autoscroll moved from Enter to `A`.
- **Key echo** now shows the name printed on the key (`Z: left`, `Q (code 11): no action`). "No action" on most keys is normal.
- **Cap power on the same units.** Without M5Stack's drivers there is no `ext_5v_out` control, so the expansion header stayed unpowered. Ragnar now switches the rail through the board's I/O expander there. Only on a unit configured as a CardputerZero: the expander's I²C address is also used by common sensors on other boards.
- Not run on a CardputerZero. The matrix comes from M5Stack's own keymap; if a key shows the wrong name in the echo, the code beside it can be remapped in `config/cardputer_keymap.json`.

#### feat(cardputer): expansion header, Cap modules (GNSS, LoRa/Meshtastic, CC1101 sweep) and camera
*branch `feat/cardputer-caps-camera`*

- **Expansion header.** Ragnar switches the header's 5 V rail on at start (a Cap and the header's SPI/I²C/UART lines are dead without it) and leaves it on. New **System → CardputerZero hardware** panel: which Cap is fitted, its radios, GNSS state, camera, and the live function and level of all 14 pins. `sudo python3 cardputer_caps.py` prints the same.
- **GNSS (LoRa Cap).** Works with no setup: GPS auto-detection finds the receiver on `/dev/ttyS0`.
- **GPS baud fix, all boards.** Auto-detection probed ports at several baud rates but the reader then always opened the port at the configured rate (9600), so a receiver found at 115200 was read as noise. The reader now opens the port at the rate NMEA was heard at; a board UART given by name is probed once.
- **LoRa as a Meshtastic node.** `sudo scripts/cardputer_lora_meshtastic.sh install` configures `meshtasticd` for the Cap's SX1262 and powers the Cap before the daemon starts. Ragnar's Meshtastic pages now use a daemon on this machine (127.0.0.1:4403) when no USB node is present.
- **Sub-GHz sweep.** New **Sub-GHz (CC1101)** panel on the RF Waterfall page: a receive-only signal-strength sweep of 315 / 433 / 868 / 915 MHz on the Cap CC1101.
- **Camera.** New **System → Camera** panel on any board with a camera: live view (one shared stream, stops when nobody watches) and photos saved to `data/camera/`.
- **Not done: NFC.** The Cap's ST25R3916 reader has no driver yet. `sudo scripts/cardputer_hardware.sh nfc` enables its chip-select overlay.
- The Waveshare UPS HAT probe is skipped on a CardputerZero: the LoRa Cap has a chip on the same I²C address (0x43).
- Written from M5Stack's schematic and their own Cap apps; tested against simulated hardware (a register-level CC1101 model, fake camera tools, fake serial ports) and by loading the new panels in headless Chromium. Not run on a CardputerZero.

#### feat(cardputer): phone-style battery icon, key echo, reads every keyboard
*branch `fix/cardputer-keys-battery-icon`*

- **Battery icon.** A battery icon with the percentage now sits in the top-right corner of every CardputerZero screen: it fills with the charge, turns amber below 30 % and red below 15 %, and shows a bolt while charging. It replaces the plain `76%+` text in the main screen's header.
- **Arrow keys still not paging for a user.** Ragnar's key codes were checked against M5Stack's device tree for the board and match (`F` 33, `X` 45, `Z` 44, `C` 46, and 103/108/105/106 with fn), so the cause is not the mapping and is not yet known. This release makes it visible and removes one possible cause:
  - **Key echo.** For two seconds after a press, the bottom-left corner names the key and its action (`F: up`, `key 16: not mapped`). Nothing shown means the press never reached Ragnar. `cardputer_key_echo: false` turns it off.
  - **Every keyboard is read.** The reader used to open one device node; it now reads the built-in keypad and any other device that reports letter keys (a USB keyboard works too), and looks for late arrivals every 5 s.
  - **Key test.** `sudo python3 cardputer_input.py` prints each key's code and action. Every press is also logged, and errors in the key handler are logged as warnings instead of being hidden at debug level.
- Not run on a CardputerZero; rendered at 320×170 and tested against simulated hardware.

#### feat(cardputer): colour screen with the Viking and shieldmaiden, battery percentage, arrow-key hints, right way up
*branch `feat/cardputer-zero-field-fixes`*

Fixes from the first CardputerZero units in users' hands.

- **Upside-down screen.** The panel is mounted upside down relative to the picture its driver shows. The first start on a CardputerZero now turns the screen 180° once. A unit already turned by hand is left alone, and a later choice is kept. **Backspace** now flips between the two landscape positions (it used to step through four rotations, two of them sideways) and saves the choice.
- **PiSugar question.** Installer option 7 no longer asks about a PiSugar; the board has its own battery.
- **Battery percentage.** New `sysfs_battery.py` reads the built-in BQ27220 fuel gauge from `/sys/class/power_supply`, or directly over I²C (`0x55`) on a kernel without the driver. It feeds the same battery slot as PiSugar and the UPS HAT: screen header and the System tab's Battery card. `python3 sysfs_battery.py` prints one reading. Any board whose kernel exposes a battery there is picked up too.
- **Colour, with both avatars.** The main screen has a new 320×170 layout: the character at double size in full colour on the right (Viking, or the shieldmaiden with `mesh_viking_gender: female`), header, stats, status and speech on the left. The stat pages, net-diag cards and wardriving screens use the dark colour theme. `lcd_color: false` and `wardriving_lcd_color: false` switch back to black-on-white.
- **Arrow keys.** `F` `X` `Z` `C` already paged through the screens, but every footer still showed the 2.7" HAT's `K1`-`K4` hints, so nothing said which keys to press. Footers now name the keyboard keys (`F/X/Z/C:Page  OK:Auto  Space:NetDiag  Bksp:Flip`). While wardriving, the arrows now page through the six wardriving screens; before, they changed a page counter that the full-width stats page ignored. The keyboard is also found under other driver names and I²C controller paths.
- **Fix for every colour panel.** The Discovered page raised an error and stayed blank on a colour canvas (the 1.44" colour LCD HAT included): its rows were measured on a 1-bit scratch canvas using RGB inks.
- Tested against simulated hardware (`tests/test_cardputer_zero.py`, new `tests/test_sysfs_battery.py`) and by rendering the real screens at 320×170. Not run on a CardputerZero: the project has none.

### 2026-11-13

#### fix(scan): no more `arp-scan command not found` errors every scan cycle on boxes without arp-scan
*branch `fix/pager-arp-scan-missing`*

- **The problem.** On the WiFi Pineapple Pager (and any box without `arp-scan`) the scanner tried to run it twice per cycle and logged an ERROR each time, filling the log and the Pager's Activity screen with red lines. Scanning itself still worked, because MAC addresses also come from the kernel neighbour table.
- **The fix.** The scanner now checks for `arp-scan` first. If it is missing it says so once, as a warning, and goes straight to the neighbour table. It also only prefixes `sudo` when not already root and `sudo` exists (OpenWrt has none).
- **Installer.** `scripts/install_pineapple_pager.sh` now tries `opkg install arp-scan` on the Pager as an optional step (adds vendor names to hosts); it never fails the install if the package or internet is unavailable.
- Covered by two new tests in `tests/test_host_liveness.py`. Not run on a Pager: the device was offline when this was written, so the optional `opkg` step is untested on hardware.

### 2026-11-12

#### feat(pager): host detail page, new-find alerts, rank title, WiFi tab in the running view
*branch `fix/pineapple-pager-install`*

- **Host detail.** The Hosts screen now has a selection bar; **GREEN** opens a page for that host with MAC, vendor, every open port, its vulnerabilities and any credentials found on it. UP/DOWN steps to the next host, GREEN or RED closes.
- **New-find alerts.** When the host, credential or vulnerability counter goes up, a banner shows on whatever screen is open and the Pager buzzes (vibration for a new host; chime plus vibration for credentials or a vulnerable host). **Buzz On New Finds** on the System settings screen turns the buzz off.
- **Rank title.** The dashboard shows a Norse rank next to the level (Thrall, Karl, Hersir, Jarl, Konungr, Berserkr, Einherjar, Jotunn, Ragnar).
- **WiFi tab.** A new screen that opens WiFi Spectrum with GREEN while Ragnar keeps running; RED returns to it.
- Checked on a Pager with Ragnar running: all tabs display correctly. The new-find buzzer has not been observed firing.

#### feat(pager): Radar, Activity and Device screens, Viking art on the dashboard, pause menu fits the screen
*branch `fix/pineapple-pager-install`*

- **Pause menu fix.** The RED-button menu was laid out for a portrait screen, so on the 480x222 landscape LCD the option buttons stacked down past the bottom edge (the second was cut in half, the third was off-screen). It is now a landscape layout: brightness bar on top, the options as a row of buttons underneath, wrapping to a second row when launchers are installed.
- **Radar screen.** Hosts drawn as blips around Ragnar (bearing = last IP octet, closer to the centre = more open ports; red = vulnerable, cyan = open ports, green = alive, grey = down) with a sweep line and a "most exposed" list.
- **Activity screen.** A scrollable feed of the latest orchestrator and scanner log lines, colour-coded by level.
- **Device screen.** Battery, CPU load, memory, uptime, free storage, scan interface and level progress.
- **Dashboard.** Shows the animated Viking status art for the action currently running.
- Checked on a Pager with Ragnar running.

#### feat(pager): WiFi Spectrum — native tri-band WiFi spectrum, waterfall & passive network discovery
*branch `fix/pineapple-pager-install`*

- **What it is.** A new native Pineapple Pager app (menu: **WiFi Spectrum**) that turns the Pager's own tri-band WiFi radio into a spectrum/recon instrument — no external SDR. It retunes `wlan1mon` across every 2.4 / 5 / **6 GHz** channel, captures 802.11 frames via a raw `AF_PACKET` socket, reads radiotap RSSI, and passively parses beacons/probe-responses for SSID, BSSID, channel and encryption. Nothing is transmitted.
- **Three views** (cycle with GREEN): a per-pixel scrolling inferno **Waterfall** (full 480 px width, interpolated between channels, newest line on top, about three new lines a second, band boundaries marked in ALL mode); a scrollable **Networks** list (SSID / band / channel / signal / open-locked, strongest first); and a **Survey** dashboard (total / open / secured counts, per-band bars, strongest networks, clearest-2.4-GHz-channel recommendation).
- **Pager flourishes.** A radar-sweep splash, and the 4 d-pad RGB LEDs run a physical radar sweep tinted by the strongest band and pulsing with signal strength. On exit the inventory is written to `data/spectrum_networks.csv`. The menu entry sits directly under **Start Ragnar** and reloads the app each time it is opened.
- **Tuned for the hardware.** Measured on the Pager, every libpagerctl draw call costs ~1.2 ms regardless of area and TrueType text ~10 ms, so a display built from many rectangles is slow (a screen-filling waterfall of cells took 320-630 ms per repaint and looked blocky). The waterfall is therefore kept as an in-memory BMP image, scrolled with one slice move and drawn with a single `draw_image_file()` call: ~150 ms per update at full pixel resolution. Per-frame text uses the bitmap font.

### 2026-11-11

#### fix(pager): Pineapple Pager installer deployed an empty payload and 404'd on Python
*branch `fix/pineapple-pager-install`*

- **The core bug.** The maintained installer lives at `scripts/install_pineapple_pager.sh`, and that is how `install_ragnar.sh` (option 3) and the docs invoke it. But it set `RAGNAR_DIR="$(dirname "$0")"` — i.e. the `scripts/` directory — so every source path (`$RAGNAR_DIR/pager/...`, `$RAGNAR_DIR/shared.py`, `$RAGNAR_DIR/actions`, `$RAGNAR_DIR/web`) resolved under `scripts/`, where none of them exist. Every file was silently skipped, an almost-empty payload was copied to the Pager, and the script still printed **"successfully deployed."** Ragnar then would not start on the device. Now the repo root is found by walking up from the script (works whether it is run from `scripts/` or the repo root), and a completeness guard **aborts** instead of deploying a payload that is missing `payload.sh`, `pager_menu.py`, `shared.py`, `actions/`, `web/`, etc.
- **Python install 404'd.** The Python3 `.ipk` set was pinned to `3.11.14-r1`, a version the OpenWrt `mipsel_24kc` feed has since dropped (now `3.11.18-r1`) — every download returned 404, so the Pager was left without Python. The installer no longer pins a version: it first lets the Pager's own `opkg` resolve the current packages online, and if the Pager has no internet it reads the current `Filename:` for each package from the feed's `Packages.gz` index on the host and streams the `.ipk` set over. `python-nmap` now prefers the copy bundled in `pager_lib/` and installs into the Pager's actual `python3.x` site dir. All of the installer's own on-device `python3` checks now use the same `/mmc/usr/bin` + `/mmc/usr/lib` paths that `payload.sh` exports — `opkg -d mmc` installs Python under `/mmc`, which is not on the default `PATH`, so the old bare `python3` checks reported a freshly-installed interpreter as "missing" and the installer bailed out just before its final steps. Verified end-to-end on a real Pager (firmware OpenWrt, MIPS).
- **Transfer no longer relies on `scp`.** Modern OpenSSH `scp` speaks SFTP, which the Pager's dropbear-style SSH server may not provide; payload, packages and the nmap module now go over a single `tar | ssh 'tar -x'` stream (faster for thousands of small files, and it needs no SFTP subsystem).
- **Connection UX.** A pre-flight TCP check on port 22 separates "Pager not plugged in / wrong IP" from "auth failed" and suggests the detected `172.16.<N>.1` when the pinned default is wrong; SSH connection multiplexing means a password user is prompted **once** instead of ~20 times.
- **One source of truth.** The stale, identical copy at the repo root is now a thin forwarder that execs `scripts/install_pineapple_pager.sh`, so the two copies can no longer drift (this drift is why the fixes had to land in the `scripts/` copy).

#### fix(net): DNS Watch v12, MaginotDNS detector no longer alarms on normal reverse-DNS referrals
*branch `feature/dns-poison-v12`*

- **The problem.** The MaginotDNS detector (`DNSD-006`, critical) fired on ordinary reverse-DNS traffic. Reverse zones are delegated out to customers, so a response for `2.0.192.in-addr.arpa` legitimately carries glue for `ns1.customer.example` or a CNAME chain into the customer's domain. Both are outside the queried zone and both were reported as cache poisoning.
- **The fix.** Every out-of-bailiwick record is now sorted from the single packet. Glue whose NS record is properly anchored, and records on the response's own CNAME/DNAME chain, become the new notice-level **`DNSD-170`** (`OUT_OF_BAILIWICK_ACCOUNTED`, no CVE). Everything else stays `DNSD-006`, critical.
- **Not an amnesty.** A forged NS record cannot excuse its own glue: `victim.example NS ns.attacker.example` plus glue still reports both records as `DNSD-006`. The chain walk stops at 16 hops or on a loop and excuses nothing past that point.
- **Nothing is hidden.** Accounted records are still listed, once per responder, zone and owner, with the reason (`glue` or `chain`).
- **CVE label.** `DNSD-006` now shows `attack class: CVE-2021-25220, CVE-2025-40778`. The detector reads record structure and cannot know a server's version, so the CVEs name the attack shape, not a vulnerable build. The Watchtower feed still carries the two CVE IDs as before.
- **Scope.** Drop-in refresh of the vendored `python/dns_doctor_passive` (4 files: `detect.py`, `engine.py`, `findings.py`, `selftest.py`). No new CVE, no new port, no new setting. The CVE index is unchanged.
- **Docs:** [nettools.md](nettools.md) (DNS Watch, MaginotDNS), [CREDITS.md](CREDITS.md), DNS Watch card text.
- **CVE index generator.** `scripts/gen_cve_list.py` no longer scans `tests/` or the usage example in `distro_cve.py`. The pytest suites name CVE IDs as sample data (some made up, like `CVE-1999-0001`), and a regeneration would have listed 19 of them as detected. With the fix the index regenerates byte-identical to the published one (439 IDs, 375 detected).
- **Validation:** DNS Watch self-test 134 → 144 scenarios, all passing (10 new: the reverse-referral false positive, CNAME chain, foreign-NS and unreferenced-glue near-misses, case-insensitive match, hop cap, loop, dedupe; IPv4 and IPv6). The module's mutation test was run on a copy: three injected regressions (split removed, anchoring removed two ways) were each caught. A scapy-built pcap through the real adapter path gave `DNSD-170` for the referral and `DNSD-006` for the forged NS on both IP versions. A live capture of a `.com` referral for `example.com` reported its out-of-zone glue as `DNSD-170`.

#### fix(wifi): clear error instead of losing Wi-Fi when the adapter cannot do AP mode
*branch `fix/ap-mode-unsupported-adapter`* · closes [#1048](https://github.com/PierreGode/Ragnar/issues/1048)

- **The problem.** With a Wi-Fi adapter whose driver has no Access Point mode (many USB dongles), pressing **Start AP Mode** disconnected Wi-Fi first and then failed to start the hotspot, with nothing on screen saying why. The unit just dropped off the network.
- **Checked before anything is touched.** Ragnar now asks the driver (`iw`) whether the AP interface supports AP mode. If it does not, the hotspot is not attempted and the Wi-Fi connection stays up.
- **An error message that says what is wrong.** Connect → Access Point Mode shows it under the button: *The Wi-Fi adapter on wlan0 (driver …) does not support Access Point mode…*, with what to use instead. If another adapter on the box can do it, the message names it. The notice is shown as soon as the Connect tab loads, and the "this will disconnect Wi-Fi" prompt is skipped. The older `wifi_config.html` page shows the same text.
- **API.** `/api/wifi/ap/enable`, `/api/wifi/ap/start` and `/api/wifi/disconnect` return the reason as `error`; `/api/wifi/status` gains `ap_supported`, `ap_interface` and `ap_error`.
- **Honest result from the button.** `/api/wifi/ap/enable` used to answer success whenever the connection loop was running, even if `hostapd` never came up. It now reports failure, with `hostapd`'s last line of output when that is the cause.
- **Same guard elsewhere.** The automatic AP fallback and the wardriving AP (KEY1) use the same check; the wardriving AP hands the radio back to scanning instead of dropping the uplink.
- **Unchanged** for adapters that support AP mode, and when the driver cannot be asked (no `iw`): Ragnar tries as before.
- **Docs:** [RagnarAP.md](RagnarAP.md#wi-fi-adapters-that-cannot-be-an-access-point), [knowledgebase.md](knowledgebase.md) (+1 entry)
- **Validation:** new `tests/test_ap_mode_capability.py` (19 tests: `iw` parsing incl. near-misses like `AP/VLAN` and `start_ap`, refusal without any radio/NetworkManager command, the web button no longer disconnecting, the alternative-adapter hint, the wardriving AP, unchanged behaviour for capable/unknown adapters, and the three endpoints through the Flask test client); 8 of them fail with the check removed. The real `iw` path was run on the dev box's built-in radio (reports AP-capable). The notice was rendered in headless Chromium at desktop and 390 px phone width: no script errors, no overflow. **No AP-incapable adapter was available, so the refusal was exercised with a simulated driver dump, not real hardware.**

#### feat(display): battery percentage from a Waveshare UPS HAT (C)
*branch `feat/waveshare-ups-hat-c`* · closes [#1049](https://github.com/PierreGode/Ragnar/issues/1049)

- **Battery % on screen for the Waveshare UPS HAT (C).** The Pi Zero pogo-pin UPS is now detected at start and its percentage shown in the top-right of the display header (e-Paper, LCD HAT and TFT layouts) and on the **System** tab Battery card, in the slot that only a PiSugar could fill before. `75%+` means external power is connected.
- **Nothing to install.** Ragnar reads the HAT's INA219 itself over I2C (`0x43`) with a plain ioctl: no `pisugar-server`, no extra service, no new Python package. I2C is already enabled by the installer.
- **Same number as Waveshare's tool.** The percentage is the formula from their demo script (3.0 V = 0 %, 4.2 V = 100 %), averaged over 30 seconds so a scan starting does not make it jump. External power is read from the direction of the battery current, so a full battery on the charger still reads as plugged in.
- **Read-only and guarded.** Ragnar never writes to the chip, and only accepts an address whose voltage looks like a Li-ion pack, so another I2C device on the same address, or a HAT with no battery fitted, shows nothing instead of a bogus 0 %. After six failed reads in a row the reading is dropped, and it comes back when the HAT answers again.
- **Also recognised:** the two-cell UPS HAT / UPS HAT (B) at `0x42` (same chip, formula scaled to two cells; not tested on hardware). A PiSugar takes priority when both are present.
- **Switch:** Config → Display → **Waveshare UPS HAT Battery** (`ups_hat_monitor`, on by default). `sudo python3 ups_hat.py` prints one reading from a shell.
- **Not included:** automatic shutdown at low battery.
- **Docs:** new [ups-hat.md](ups-hat.md); README, [INSTALL.md](INSTALL.md), [hardware-gen2.md](hardware-gen2.md), [knowledgebase.md](knowledgebase.md) (+1 entry)
- **Validation:** new `tests/test_ups_hat.py` (35 tests: register decoding against the demo's arithmetic, detection at both addresses, rejection of implausible voltages, no writes, charge state from the shunt sign, smoothing, dead-bus drop and recovery, PiSugar priority, the header on the colour and 1-bit LCD layouts, and `/api/system/status` through the Flask test client). Address, register scaling, formula and current sign were taken from Waveshare's wiki and `UPS_HAT_C.7z` demo, and checked against the UPS HAT (C) schematic (INA219 strapped to `0x43`, 0.01 Ω shunt between charger and cell, bus voltage measured on the battery side). The raw I2C reader was exercised against real I2C devices on the dev box; **no UPS HAT (C) was available, so the end-to-end reading on real hardware is unverified.**

#### feat(vuln): Debian/Ubuntu revision-aware CVE check to cut banner-scan false positives
*branch `feat/debian-revision-aware-cve`* · closes [#1051](https://github.com/PierreGode/Ragnar/issues/1051)

- **The problem.** The Nmap `vulners` scan matches the upstream version (`openssh 9.2p1`) and lists every CVE ever filed against it. Debian and Ubuntu backport fixes without changing that version, so a fully patched Debian 12 host on `OpenSSH 9.2p1-2+deb12u10` showed about 120 findings, nearly all fixed long ago, with the one open CVE ranked below them.
- **The fix (opt-in).** Config → General → **Distro-aware CVE Check** (`distro_cve_enrichment`, off by default). Ragnar reads the distro patch level from the service banner and checks each CVE against the Debian security tracker or the Ubuntu CVE tracker before showing it.
- **Tagged, never dropped.** `distro-fixed`, `distro-not-affected` and `exploit-ref` (exploit references that name no CVE) are hidden from the default view; `distro-deferred`, `distro-open` and `unverified` stay visible. A host that is behind on updates gets `distro-open` with the fixed version named. Hidden findings are still stored and expand under **Show N suppressed** in Threat Intel, each with the tracker's reason and a link.
- **Re-ranked.** Hidden findings no longer count towards a host's totals, risk level, the dashboard/on-device vulnerability count or mesh fleet findings. Within a host, CISA KEV entries come first, then tracker-confirmed open findings, then severity. A CISA KEV CVE is never hidden.
- **Small footprint.** The 85 MB Debian snapshot (15 MB on the wire) is scanned through `mmap` and trimmed to the ~30 service packages Ragnar can fingerprint: a 0.3 MB cache and about 3 MB of heap, where a plain JSON load of the snapshot peaks near 360 MB (measured), too much for a Pi Zero 2 W. Refreshed every 24 h with `If-Modified-Since`; scans work offline from the cache, and an unreachable tracker backs off for 30 minutes instead of stalling every host. Ubuntu is one cached request per CVE. Only CVE ids are sent.
- **Details that mattered on real hosts.** The package version is rebuilt from the tracker, not the banner: trixie's `sshd` announces `10.0p2` while the package is `1:10.0p1-7+deb13u4`, and banners never carry the epoch. Ubuntu revisions (`3ubuntu0.10`) do not name their release, so it is inferred from the tracker's fixed versions and left `unverified` when ambiguous. Exploit ids that embed a CVE (`..._CVE_2026_123158_...`) are checked as that CVE. The `banner` NSE script is added to the scan as a second source for the patch level.
- **Not covered:** RHEL / Amazon Linux markers are recognised but have no tracker lookup yet; Debian releases the tracker has dropped stay `unverified`; services whose banner only says `(Debian)` (Apache, nginx) cannot be checked.
- **Docs:** [scanning-and-attacks.md](scanning-and-attacks.md#distro-aware-cve-check-debian--ubuntu), [knowledgebase.md](knowledgebase.md) (+1 entry), README
- **Validation:** new `tests/test_distro_cve.py` (49 tests, offline: banner parsing, dpkg version ordering, snapshot extraction, the issue's deb12u10 scenario, outdated host, Ubuntu release inference, offline/stale-cache/backoff, suppression and ranking, scanner wiring, and the grouped API through the Flask test client with the feature on and off). Checked live against both trackers: the issue's six CVEs classify as reported (4 fixed, 1 not affected, 1 deferred), and a real scan of a Debian 13 host went from 53 findings to 23 visible. Threat Intel rendered in headless Chromium at desktop and 390 px phone width: no script errors, no horizontal overflow, tracker text HTML-escaped.

#### feat(display): colour the Network Diagnostic screens on the 1.44" LCD HAT
*branch `feat/netdiag-lcd-colour`*

- **Network Diagnostic mode now renders in colour on the LCD HAT.** The last 1-bit screen on the colour panel catches up: the diagnostic cards (LINK, IP, SWITCH, DHCP, WIFI, SIGNAL, SPECTRUM, IFACE, BT, ZIGBEE), the card-selection menu and the one-shot test results all use the same dark theme as the rest of the LCD — gold title, grey labels, light values. Every other panel keeps its 1-bit black-on-white look.
- **Wi-Fi signal bars are green**, matching the web GUI's signal meters. The SIGNAL card's per-network bars and the WIFI card's live bar fill green on the colour LCD and stay solid black ink on any 1-bit panel.
- **Card menu highlight.** The selected card gets a gold bar with dark text on the colour LCD (the classic black bar with white text on 1-bit), and the outer border is dropped on the narrow LCD like the other screens, where the ST7735S edge offset makes an edge-hugging line look ragged.
- **How.** The diagnostic frame now renders on the RGB dark-theme canvas when `_lcd_color_panel()` is true, and the remaining hardcoded ink values route through the same `_wd_c` helper the rest of the LCD uses — so nothing changes on e-paper or any other panel. The `lcd_color: false` switch still restores black-on-white.
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md#colour)
- **Validation:** `tests/test_lcd_color.py` grows to 23 tests (+3: green signal bars, the gold-highlighted card menu with no outer border, a colour diagnostic card — each with its 1-bit counterpart). Rendered offline at native 128×128 and eyeballed.

### 2026-11-10

#### [#1056](https://github.com/PierreGode/Ragnar/pull/1056) — feat(display): blonde vikings and a full-colour 1.44" LCD HAT
*branch `feat/blonde-vikings-lcd-colour`*

- **The default viking is blonde.** The web portrait has a blonde beard; the on-device frames had a brown one. All 90 animation frames and the static mascot are recoloured, beard only: `scripts/recolor_male_blonde.py` treats a pixel as beard when it matches the plain idle frame, so shields, laptops, bottles, pets, swords and hoods keep their colours. On 1-bit panels the beard simply dithers lighter.
- **The 1.44" ST7735S LCD HAT renders in full colour.** The main screen, the five info pages (Network, Vuln, Discovered, Advanced, Traffic) and the wardriving screens all use a dark theme: gold title, each stat icon or label in its own colour, light values, and the viking drawn in **full colour** — the blonde male, or the shieldmaiden on a female unit. Colour routes through one helper (`_wd_c`), so every other panel keeps its 1-bit black-on-white look unchanged. Network Diagnostic mode stays 1-bit for now.
- **Colour characters.** The default viking's frames are colour bitmaps on a white backdrop, which is cut away on first use (only white connected to the border, so eye highlights stay, and the pale rim is faded so he does not glow on black). The shieldmaiden gets a full-colour twin of each of her 18 frames in `woman/color/`, rendered from the original illustrations by `scripts/gen_female_frames.py`.
- **Panel fixes found on real hardware.** This LCD swaps red and blue regardless of the MADCTL colour-order bit (a blonde viking came out blue), so the channels are swapped in the pixel packing instead (`RB_SWAP`, default on). Its 128×128 visible area sits a few pixels into the controller's 132×162 RAM, so the window offset is tuned (default col 3, row 3) to stop the far edges showing unwritten RAM as a colour band. The outer border frame is dropped on the LCD, where an edge-hugging line looked ragged against that offset (kept on the wider e-paper). All three are overridable: `RAGNAR_ST7735S_RB_SWAP`, `RAGNAR_ST7735S_COL_OFFSET` / `RAGNAR_ST7735S_ROW_OFFSET`, `RAGNAR_ST7735S_MADCTL`.
- **Switches.** `lcd_color: false` restores the black-on-white main screen and `wardriving_lcd_color: false` the wardriving screens. Only the `st7735s` panel changes.
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md#colour), [mesh.md](mesh.md#the-shieldmaiden-shows-on-the-panel-not-just-the-web), [knowledgebase.md](knowledgebase.md) (+1 entry)
- **Validation:** new `tests/test_lcd_color.py` (20 tests: backdrop cut-out, no pale halo, a colour twin per female frame, cache safety, colour main screen + five info pages for both characters, both switches, other panels stay 1-bit). Verified on a physical 1.44" LCD HAT (ST7735S on a Pi 5): colour correct, edges clean, all pages legible.

#### [#1055](https://github.com/PierreGode/Ragnar/pull/1055) — feat(display): shieldmaiden character on the e-paper and screens for female units
*branch `feat/female-viking-display`*

- **The on-device viking is now a woman on female units.** A mesh unit named after a woman (or with `mesh_viking_gender = female`) already showed the female portrait in the web header, but its own display kept animating the default bearded viking. It now animates shieldmaiden frames from `resources/images/status/woman/`: eight portraits shared by every status, plus ten idle-only expression variants (eyes closed in a smile, a blink, a wink), so an idle unit cycles through 18 frames.
- **The art.** The frames are head-and-shoulders portraits, 78×78 and 1-bit like the default frames, rendered from the detailed colour illustrations by the new `scripts/gen_female_frames.py`: it crops each one to the face, brightens it so hair and skin go white, dithers, and keeps the ink outlines solid black. Shrinking the whole-body illustrations to 78 px gave noise, and a first attempt at hand-simplified line art read as a stick figure; both were dropped. The idle variants are drawn onto the calm portraits by the same script, and only the eyes differ from the base frame, so nothing else flickers when the frame changes. The portrait crops are committed in `woman/src/` so the look can be re-tuned without the 17 MB of originals.
- **Screens covered:** the e-paper main screen, the compact LCD/TFT layouts, the 1.44" wardriving pages (including the gold viking page on the colour theme) and the round GC9A01, which tints her with the configured mascot colour.
- **Gender rule.** An explicit `mesh_viking_gender` wins, on or off the mesh; otherwise the Viking name decides, and only while the mesh is on. A change takes effect on the next animation frame with no restart. Male and non-mesh units are unchanged, and a unit with no female art falls back to the default frames.
- **Not covered:** the WiFi Pineapple Pager port draws no character animation, so nothing changes there. The small per-action status icons are not character art and stay as they are.
- **Ulfberht: GPIO displays were dead on a Raspberry Pi 5.** Found while checking the above on a 2.7" e-Paper: the Kali base has SPI and I2C off with no `raspi-config` to enable them, no `spidev` / `gpiozero` / `smbus2`, no `lgpio` (the only `gpiozero` backend that works on a Pi 5, and unpackaged on Kali), and no `/dev/gpiochip4`, which `gpiozero` opens on a Pi 5. The service log showed `No module named 'spidev'`, then `can not open gpiochip`.
- **Fix:** new `scripts/pi_gpio_displays.sh` handles all of it idempotently: enables SPI/I2C in `config.txt` (with a backup) and loads `i2c-dev` at boot, installs the modules from distro packages with a pip fallback, builds the pinned `lg` v0.2.2 from source when `lgpio` has no package or wheel (with the flags GCC 15 and SWIG 4.5 need), and adds a udev alias for the Pi 5 header. `install_ragnar.sh` runs it in the display-driver step, including `--image-build`, and `update_ragnar.sh` runs it as Step 5.4d so already-imaged units are repaired by an update plus one reboot. It is a no-op on Raspberry Pi OS and on non-Pi hosts. The next Ulfberht image has to be rebuilt to carry it.
- **Docs:** [mesh.md](mesh.md#the-shieldmaiden-shows-on-the-panel-not-just-the-web), [ragnar-os-ulfberht.md](ragnar-os-ulfberht.md#gpio-displays-e-paper-tft-oled), [knowledgebase.md](knowledgebase.md) (+1 entry)
- **Validation (displays):** on an Ulfberht Pi 5 with a 2.7" e-Paper, every manual fix was undone (packages removed, `liblgpio` deleted, udev rule removed, `config.txt` restored) and the script run from that state: 1 min 43 s, all steps `[ok]`; after one reboot the panel initialised and a second run changed nothing. New `tests/test_pi_gpio_displays.py` (12 tests) covers the `config.txt` editing, the udev rule and the boot-time module file. Not run: a full `install_ragnar.sh --image-build` in the image pipeline, a full `update_ragnar.sh` pass, and any board other than a Pi 5.
- **Validation (shieldmaiden):** new `tests/test_female_frames.py` (18 tests: frame loading, gender resolution, per-status selection, runtime gender change, fallback). Each screen's paste path was rendered offline at native size with the female frames, and the unit's own screen capture on the 2.7" e-Paper shows her at full frame height.

#### [#1051](https://github.com/PierreGode/Ragnar/pull/1051) — fix(network): live Online/Offline status for Discovered Hosts + lighter status loop
*branch `fix/host-presence-realtime`*

- **Every host read Online.** The Network tab's Status column came from the stored `hosts.status`, and nothing ever recorded a *failed* probe there, so a host seen once stayed "alive" indefinitely. In a 20-minute measurement on the dev box the table showed 54 of 54 hosts Online throughout, while 21 of them never answered a single probe. Rows that were not Online read "Unknown"; there was no Offline state at all.
- **New `host_presence.py` monitor.** One raw socket ARP-probes every known LAN host (unicast to its last known MAC) every 2 seconds while a dashboard is open and every 10 seconds otherwise. A host that misses a reply is also pinged and ARPed by broadcast before it is written off. A silent host turns **Offline within about 10 seconds**; a returning one turns Online at once from the ARP it broadcasts on joining, or within 4 seconds from the re-probe. No subprocesses, no disk writes, at most 1024 hosts.
- **Why unicast ARP.** Measured side by side on Wi-Fi: unicast ARP was answered by about 30 hosts per cycle at close to 100%, the broadcast ARP the 60-second sweep relies on by about 11, ICMP echo by about 23.
- **Network tab.** Status shows Online / Offline / Unknown and is pushed over the WebSocket (`host_presence`), patching only the cells that changed instead of rebuilding the table. The host count adds how many are online. The banner describes the live check, and falls back to the old text when the monitor cannot run. Translated for de / es / fr.
- **Dashboard Targets card was never right.** It read "54 targets, 54 total, 0 offline, 0 new, 0 lost" whatever was on the network. Active came from the same stored status, so it always equalled the total; New and Lost held only the difference between two consecutive 15 second syncs, so they were back at 0 before anyone could read them, and the per-network stats path hardcoded both to 0. One rule (`_live_target_counts`) now feeds every path that fills the card (`/api/dashboard/stats`, `/api/dashboard/quick`, `/api/status`, the status broadcast and the e-paper count): Targets is hosts Online right now, Offline is the rest, **New** is first seen in the last 24 hours, **Lost** is went Offline in the last 24 hours after having answered. Push notifications for new and lost devices are unchanged. The status payloads the dashboard falls back to now carry the whole card, not only the target count, and a host with no verdict yet is settled at the fast pace even when no dashboard is open, so the card is right about 2 seconds after start.
- **API.** New `GET /api/network/presence`. `/api/network/stable` now reports `status` `up` / `down` from the live verdict, plus `presence_live` and `online_count`. New config key `host_presence_enabled` (default on). The hosts database and the Max Failed Pings rule behind the Dashboard target counts are unchanged.
- **Lighter on small boards.** With a dashboard open, about half of Ragnar's Python CPU went to the 2-second status broadcast: it scanned Ethernet interfaces four times per tick (`nmcli`, `ip link`, and a `cat` plus `ip addr` per interface) and re-read Wi-Fi state through about six more `nmcli` calls. The Ethernet scan is now shared for 3 seconds and reads carrier from sysfs, and Wi-Fi status is shared for 6 seconds. `/api/dashboard/stats?network=` no longer builds a new `DatabaseManager` (a full schema pass) on every poll. Also removed: a per-render debug dump of host objects to the browser console and a full `/api/config` fetch on every hosts refresh.
- **Docs:** [scanning-and-attacks.md](scanning-and-attacks.md#discovered-hosts-live-online--offline-status), [asset-inventory.md](asset-inventory.md), [knowledgebase.md](knowledgebase.md) (+4 entries), [spec.md](spec.md)
- **Validation:** new `tests/test_host_presence.py` (41 tests, fake clock and sockets) and `tests/test_target_counts.py` (15 tests); 17 reintroduced bugs are each caught by the relevant test. An independent ARP + ICMP sweep taken right after a monitor snapshot answered for exactly the 29 hosts the monitor called Online and none it called Offline. On the dev box the card's four endpoints and the hosts table agree (30 Online of 54, 24 Offline, 1 New confirmed against its `first_seen`). Against a real veth link: Offline in 6 to 8 s, Online in 1 to 2 s, instant on gratuitous ARP, and an ARP-silent but pingable host stayed Online. Live on the dev box for 20 minutes with 53 tracked hosts: 31 to 32 Online throughout, 7 status changes in total, of which 3 were brief false Offline spells (0.25 s, 7 s, 3 s) on two sleeping Wi-Fi clients. Profiled with py-spy on the Pi 5: status-broadcast samples fell from 273 to 41 per 120 s, total Python CPU from 4.8% to 2.8% of a core, and the monitor itself costs about 0.1%. Not measured on a Pi Zero 2 W. Hosts table rendered in Chromium at 390 px and 1280 px with no page overflow. Full suite: 2 failures, both also failing on `main` (`test_env_manager`, `test_zap_target_resolve`).

### 2026-11-08

#### [#1050](https://github.com/PierreGode/Ragnar/pull/1050) — fix(i18n): keep "Watch" module names as "Watch", not "Monitor"
*branch `fix/i18n-watch-consistency`*

- **Inconsistent translation of "Watch".** Switching the UI language turned some diagnostic-module names from `<X> Watch` into the local word for *Monitor*, while others kept *Watch*. In German, **DNS Watch** showed as "DNS-Monitor" and **ARP Watch** as "ARP-Monitor", but **FTP Watch** / **EIGRP Watch** stayed "Watch"; Spanish and French had the same split (*Monitor/Vigilancia*, *Moniteur/Surveillance*). The packs had machine-translated "Watch" in 17 of the 129 `<X> Watch` strings and left the other 112 alone.
- **Fix:** restored **"Watch"** as the trailing product-name token in all 17 strings across `de`/`es`/`fr`, matching the existing majority, so the whole family reads `<X> Watch`. Translated descriptive text (e.g. the `(KeyTrap / NSEC3 / cache-poisoning)` parenthetical) is kept. Covers ARP, Aircraft, BFD, BGP Path, BLE (incl. the `🛡 BLE Watch` dashboard headers), CDP, CFM, Cert, DNS, DTP and IPsec / IKE Watch. The English **verb** "watch" ("Watch the switch/console/panel") is deliberately left translated.
- **Descriptor words localized, "Watch" kept:** for the three names whose descriptor is an English word, the descriptor is translated while "Watch" stays — **Aircraft Watch** → Flugzeug-Watch / Aeronaves Watch / Aéronefs Watch; **BGP Path Watch** → BGP-Pfad-Watch / Rutas BGP Watch / Chemins BGP Watch (the `BGP` acronym is kept); **Cert Watch** → Zertifikats-Watch / Certificados Watch / Certificats Watch. The inline "Cert Watch" mention in the detector self-test tooltip is localized to match.
- **Validation:** `tests/test_i18n.py` 33 passed (valid JSON, placeholders intact, no edge whitespace, packs cover identical keys). Diff is exactly 17 lines per pack (51 total); verified no other `<X> Watch` value drops "Watch" except the 4 intended verb-sense strings.

### 2026-11-04

#### [#1046](https://github.com/PierreGode/Ragnar/pull/1046) — fix(system): OS Packages explains held-back packages instead of looking stuck
*branch `fix/os-updates-held-back`*

- **The card looked stuck on `rpd-common` 1.18 → 1.35.** After the first real Upgrade All on the dev box (328 upgraded, 30 new, about 9.5 min, clean), `apt list --upgradable` still listed `rpd-common`. The card offered **Upgrade All (1)**, and each run finished "ok, nothing to install". apt holds it back because 1.35 depends on `pcmanfm-pi`, which `Breaks/Replaces: pcmanfm`, and Upgrade All never removes a package.
- **Held-back analysis after every check and upgrade.** The runner simulates the upgrade (`apt-get -s`, no lock, no changes) and, for each kept-back package, what installing it would do. Each one gets a reason: needs a removal (with what it removes and adds), solver-only, `apt-mark hold`, Ubuntu phased rollout, or unresolvable (with the apt error). Held-back packages get their own **Held back** block on the card, a tag in the list, and are excluded from the **Upgrade All (N)** count. With only held-back packages left, the badge reads *N held back* and Upgrade All is disabled; the server refuses it too.
- **Upgrade anyway** (removal or solver cases only) shows exactly what goes and what comes. The run re-plans first and changes nothing (`removal_changed`) if apt wants to remove anything not approved (`{"packages": [...], "allow_remove": [...]}`).
- **Closed a gap:** targeted upgrades (Update Tailscale only) used `install --only-upgrade` with `-y`, which would have removed packages if apt needed to. Every run now passes `--no-remove` unless removals were approved. A targeted upgrade that needs one fails with `needs_removal` and changes nothing.
- **Run before:** the previous run's log is kept (`data/logs/os_update.prev.log`, `GET …/log?previous=1`), so a follow-up run no longer overwrites the record of a big upgrade.
- **Docs:** [updates.md](updates.md#held-back-packages), [knowledgebase.md](knowledgebase.md) (+2 entries)
- **Validation:** `tests/test_os_updates.py` 30 → 44 tests; 11 more reintroduced bugs (no `--no-remove`, approving any removal, ignoring the candidate version, upgrade-all with only held-back, no log rotation, …) are each caught. The analysis was run against the real box and found `rpd-common` → removes `pcmanfm`, adds `pcmanfm-pi`, `qt6gtk2`, `brightnessctl`, `brightness-udev`. apt 3.0.3 was confirmed to refuse that upgrade under `--no-remove` (exit 100) and accept Upgrade All and Tailscale. Routes checked with auth on; card rendered at 390 px and 1280 px with no overflow; DOM parent chains match `main`.

#### [#1045](https://github.com/PierreGode/Ragnar/pull/1045) — feat(system): OS package updates (apt) from the web UI, with a Tailscale shortcut
*branch `feature/os-package-updates`*

- **New Config → System → OS Packages card.** Ragnar's **Update System** only moves Ragnar's code, and `update_ragnar.sh` installs Tailscale but never upgrades it, so until now the kernel, security fixes and Tailscale releases needed an SSH session. The dev box had 330 pending packages, 64 of them security fixes. The card shows what apt can upgrade (security fixes tagged and listed first), when the lists were last refreshed, and **Check for Updates** / **Upgrade All** / **Update Tailscale only**.
- **Tailscale banner on the Ragnar Mesh tab** with the installed and available version and an **Update Tailscale** button (`apt-get install --only-upgrade tailscale`).
- **New `os_updates.py` engine.** Runs in a transient `ragnar-os-update` systemd unit, so a `tailscaled`, Wi-Fi or service restart caused by the upgrade cannot kill dpkg part-way. Uses `upgrade --with-new-pkgs`, never `full-upgrade`, so nothing is ever removed. Downloads before installing, checks free space against apt's own estimate before dpkg starts, runs fully non-interactive while keeping local config files, starts each upgrade with `dpkg --configure -a`, and runs `apt-get clean` afterwards. Failures come back as a code plus a hint (`offline`, `repo_key`, `locked`, `disk_full`, `dpkg_error`, `interrupted`). A run that died, even across a reboot, shows as interrupted instead of busy forever. Recommends a reboot when a newer kernel is waiting or core libraries changed.
- **Endpoints** (session-gated): `GET /api/system/os-updates`, `POST …/check`, `POST …/upgrade` (named packages must be on the upgradable list), `GET …/log`. Unsupported in Docker and on non-apt systems, with a message saying why.
- **Docs:** [updates.md](updates.md#operating-system-packages-apt), [mesh.md](mesh.md#keeping-tailscale-up-to-date) (corrected: it said updates keep Tailscale "current"), [knowledgebase.md](knowledgebase.md) (+3 entries), [README (root)](../README.md)
- **Validation:** new `tests/test_os_updates.py` (30 tests) drives the real runner against fake `apt-get` / `dpkg` binaries; 10 reintroduced bugs (full-upgrade, no disk check, no download phase, PID reuse after reboot, …) are each caught by the relevant test. Routes checked with auth on (401 without a session). The card was rendered at 390 px and 1280 px with no horizontal overflow, and the DOM parent chains match `main`. The real launch path ran on the dev box (transient unit, `apt-get update`, `dpkg --configure -a`, download) and was stopped before dpkg installed anything.

### 2026-11-03

#### [#1044](https://github.com/PierreGode/Ragnar/pull/1044) — fix(pwnagotchi): fail loud when no monitor-mode adapter is present (#1023)
*Merged 2026-11-03 · branch `fix/pwnagotchi-fail-loud-missing-adapter` · 1 file, +30 / −2*

- On a board with only `wlan0` (e.g. a Pi Zero 2 W with no USB adapter), interface selection silently defaulted to a phantom `wlan1`, so bettercap looped on `-iface mon0` and Pwnagotchi hung on "Reading last session logs". The bettercap launcher now preflights the station interface and exits with a clear message, and the installer warns at interface-detect time (non-fatal, so the adapter can be plugged in later).

### 2026-11-02

#### [#1043](https://github.com/PierreGode/Ragnar/pull/1043) — feat: revive dashboard AI chat assistant + M5Stack CardputerZero support
*branch `feature/revive-ai-chat-and-cardputer`*

- **Two well-developed features rescued from stale branches** (~1,180–1,370 commits behind `main`), squash-merged onto current `main` with the conflicts resolved by hand. The diff against `main` is additive; no existing code was removed.
- **🤖 Dashboard AI chat assistant** — a floating assistant (shown only when AI is enabled) that answers from `docs/` and can take actions via an **allowlisted** set of existing endpoints (scans, Watchtower, incidents, Wi-Fi control, deep scan). New `ai_chat.py` engine, `ai_service.chat_messages()` (parallel to the existing `_ask_*` path), `/api/ai/chat` route + `_CHAT_TOOL_ROUTES` self-call dispatcher, floating chat panel in the UI, and `docs/AI_INTEGRATION.md`. All 12 dispatched endpoints exist in `main`. **Show chat assistant** under Config → Integrations hides the button and stops chat requests; AI Insights are unaffected. It is on by default.
  - **Every action needs a click.** The assistant proposes an action and shows **Run** / **Cancel**; nothing runs until Run (`/api/ai/chat/confirm`, server-held pending, single-use, 5-minute TTL). Read tools (device list, vulnerabilities, Watchtower…) still run on their own to answer a question.
  - **Hardened from ~60 rounds of live testing against a self-hosted model.** Tool results now carry the true network-wide totals and per-host/service/port counts (a filtered lookup no longer implies the whole network), results are marked present-tense (no claims about history), and untrusted text from the network (hostnames, alert titles) can't act as an instruction. The vulnerability scan was firing on the wrong endpoint and reporting success; fixed.
  - **Safety:** the assistant never emits the kill-switch command or token (it's stripped from everything the model reads), points to **Config → System → Data Management** for clearing scan data, and won't suggest deleting anything the user didn't name.
- **📖 Knowledge base (`docs/knowledgebase.md`)** — 173 short, verified answers to common questions, read first by the assistant so a small local model gives tight, correct answers and calls fewer tools. Each entry names its source and carries a hidden proof phrase; `tests/test_knowledgebase.py` fails if a doc or the UI stops saying it, so answers can't go stale. A reworded question that keyword search misses ("where can I watch planes?" → ADS-B) is matched to an entry by one short, token-capped model call under an 8-second guard that falls back to keyword search if the endpoint is slow. Corrected several docs the assistant was quoting (`Settings →` paths that are really **Config →**, the wardriving **Start** button, the display **EPD Type** location).
- **🖥 M5Stack CardputerZero support** — a Pi CM0 with a built-in 1.9" ST7789V3 LCD (320×170) and a 46-key keyboard, installed as a normal Pi pinned to that panel via installer **option 7** (Docker stays 6) or `RAGNAR_PROFILE=cardputer`. Checking the stale branch against M5Stack's published docs changed the design:
  - **LCD** — uses the kernel framebuffer, found by driver name, with native-endian RGB565. The SPI fallback's swapped DC/CS pins are corrected and it now needs the board's M5IOE1 expander to answer, because SPI has no read-back and would otherwise "find" this panel on any Pi.
  - **Keyboard** — reads the kernel input device with Linux key codes, since the stock kernel owns the TCA8418 and direct I²C cannot reach it. Direct I²C remains the fallback on a plain kernel.
  - **Stock launcher** — new `scripts/cardputer_takeover.sh apply|revert|status` hands the LCD and keyboard from APPLaunch to Ragnar. It makes no changes on other boards, and runs from the installer, updater, `installhead.sh` and Config → Display.
  - **Rotation and config safety** — screen rotation 90/270 now rotates instead of squashing the image, and a failed LCD start no longer lets auto-detect overwrite the saved panel with an e-paper driver.
  - Added to the portal's driver validation, the captive-portal dropdown, `installhead.sh` and the docs index. `docs/M5StackCardputerZero.md` and `docs/INSTALL.md` are rewritten to match.
- **Fixed in this PR before merge:**
  - Keeping both the Device Console card and the chat panel had left one `</div>` short, which nested all 18 other tabs inside the Dashboard tab. The DOM now matches `main`.
  - Chat tools returned 401 for logged-in users on password-protected units, because the in-process test client dropped the forwarded session cookie. They now run with the caller's session, and a forged cookie is still refused.
- **Validation:** the full test suite matches `main`, with the same 2 existing failures and no new ones. New `tests/test_cardputer_zero.py` covers the driver, keyboard, takeover and installer against simulated hardware, and each bug above was reintroduced to confirm a test catches it. Every display page was rendered through the real `Display` class at 320×170. **Not run on a physical CardputerZero.**

#### [#1042](https://github.com/PierreGode/Ragnar/pull/1042) — feat(net): BLE Watch overlay on the Signal Intelligence spectrum
*branch `feature/ble-watch-spectrum-overlay`*

- **[BLE Watch](blewatch.md) now rides the [Signal Intelligence](wifi-analyzer.md) spectrum** as a **🛡 BLE Watch** overlay toggle, beside the 📶 Bluetooth and 🐝 Zigbee overlays — in **both** the in-page toolbar and the full-screen console. When enabled it runs a short BLE **link-layer** sniff and plots the advertisers it hears onto the 2.4 GHz band, flagging any clone / spoof / advertising-flood advertiser red right on the spectrum.
  - Distinct from the 📶 Bluetooth overlay (a BlueZ discovery estimate off the Pi's own radio): this uses the external **nRF / Bluefruit LE sniffer** to hear the actual advertising PDUs on channels **37/38/39 (2402/2426/2480 MHz)**, so it sees devices a scan never discovers and reads their security posture. Both overlays can be on at once.
  - **Device-gated** — the toggle stays greyed until a sniffer is on USB (`/api/net/ble-watch/status`, which reads USB names only and **writes nothing** to any serial port, so the gate poll never disturbs a device). The short overlay sniff passes `quick=1`, so its findings are **not** exported to Watchtower — the Diagnostics → BLE Watch card is still the monitored path.
  - **Draws** a per-advertising-channel bar (height by activity, red ⚠ when a flagged advertiser sits on it), a device roster (address, address type, channels, clone/spoof/flood status, RSSI — click to highlight), and a per-Wi-Fi-channel BLE pressure estimate (ch 1/6/11).
- **Backend:** `blewatch.py` gains per-advertiser RSSI/channel bookkeeping (pure roster, feeds no detector), `BleWatch.overlay()` (band shaping) and `sniffer_status()` (light gate); `do_ble_watch()` returns an `overlay` block with each device flagged from the run's alerts. **Frontend:** toggle + panel + full-screen chip + side roster + spectrum draw mirroring the BT/Zigbee overlays; JS cache-bust bumped.
- **Validation:** self-test **40 → 44** (overlay shaping, data-channel exclusion, gate shape); a **live nRF52840 capture** (532 packets / 8 s, 63 advertisers, real RSSI, correct channels, floods flagged); UI render + canvas draw exercised headless against the served JS. Engine/codes unchanged; **no new CVEs**. `docs/wifi-analyzer.md`, `docs/blewatch.md`, `README.md` updated.

### 2026-11-01

#### [#1039](https://github.com/PierreGode/Ragnar/pull/1039) — feat(net): live module search in the Diagnostics tab
*branch `feature/diagnostics-module-search`*

- **The [Diagnostics](nettools.md) sub-tab (~70 module cards across eight OSI-layer panels) gets a search box above the layer buttons** that live-filters every card across **all** layers as you type — no more clicking layer by layer to find a module.
  - **Word-boundary matching** over each card's title + description (prefix allowed): `ble` finds **BLE Watch** but not "ta*ble*", while `router` still matches **RouterOS**; `/`, `-`, `.` are separators so `mac`, `cve` and `1472` (from `CVE-2020-1472`) all hit. Multiple words are AND-ed.
  - **Cross-layer results** appear at once, each under its layer label (e.g. *L2 · Data Link*), with a running match count and a *no matches* hint. The **Clear** button, *Esc*, or tapping any layer button restores the normal single-layer view.
- Pure client-side (`web/index_modern.html` input/CSS + `web/scripts/ragnar_modern.js`); no backend change. Non-matching cards hide via a dedicated `.diag-search-hidden` marker (never the real `.hidden`), so a card's own state is never clobbered. Mobile-friendly; JS cache-bust bumped. Verified headless in Chromium against production-style markup.

#### [#1038](https://github.com/PierreGode/Ragnar/pull/1038) — fix(ble): de-duplicate BLE Watch findings + stop clone false positives on churning beacons
*branch `fix/blewatch-dedupe-findings-churn`*

- **Follow-up to [#1037](https://github.com/PierreGode/Ragnar/pull/1037).** On a live nRF52840 the [BLE Watch](blewatch.md) findings list was still long and dominated by **the same device repeated many times**, plus clone/impersonation alerts on ordinary sensor beacons. Two causes, two fixes:
  - **Output de-dupe** — a passive scan sees each advertiser on every PDU, so the same `(address, code)` finding was emitted dozens of times (and a device flapping between two identities emitted both `A→B` and `B→A`). `_ble_dedupe_findings()` now collapses to **one row per `(src, code)`** in first-seen order, with a `(seen N times)` count and the most recent detail. Same collapse feeds the Watchtower `ble_watch.jsonl` export.
  - **Identity-based clone detection** — `BLE-001`/`BLE-002` compared raw payload bytes, so a **sensor beacon streaming changing telemetry** (same name/services) read as *“conflicting payloads / two radios”*, and a device that carries its name in only some frame types read as a name clone when the name blinked in and out. They now compare **identity** (name + service UUIDs) via `_ident_conflict()`, which treats an *absent* field as “not advertised here”, never a conflict. `BLE-002` wording → *“conflicting identities”*.
- **Validation:** self-test **38 → 40** (new sensor-telemetry-churn + present/absent-name negative controls; `BLE-002` case now uses genuinely conflicting names). Dedup checked against the reported scan: **14 raw findings → 9 rows**. No new config keys, no JS change (the count rides in `detail.text`). `docs/blewatch.md` documents both.

#### [#1037](https://github.com/PierreGode/Ragnar/pull/1037) — fix(ble): stop nRF52 sniffer false-positive advertising floods
*branch `fix/blewatch-nrf52-false-positives`*

- **[BLE Watch](blewatch.md) (`blewatch`) no longer reads an ordinary busy room as an attack on an nRF52840 sniffer.** The flood/churn detectors (`BLE-004`/`BLE-006`/`BLE-007`/`BLE-013`) were first tuned against the **lossy single-channel nRF51** Bluefruit sniffer; a modern **nRF52840** hears the whole air — every advertising event on all three primary channels (37/38/39) with no loss — so the same thresholds over-counted (the reported false positives).
  - **Channel-copy collapse** — the three 37/38/39 copies of one advertising event share AdvA + payload and arrive within a few ms, so they now count as **one logical event** before the flood counters (new `channel_dedup_window_s`, default 12 ms). Main driver: a healthy beacon was counted 3× and tripped `BLE-006`/`BLE-007`.
  - **Rescaled per-event thresholds** for a full-coverage radio: `adv_flood_count` 60→150, `advertiser_flood_count` 25→60, `rpa_count` 40→80 — above what a crowded room of phones/wearables/tags emits, while BLE-spam tooling (dozens of fresh MACs/s) and a single hammered/cloned advertiser still trip. All overridable in `data/ble_watch.json`.
- **Validation (shipped defaults):** a 7 110-frame busy-room simulation (30 RPA advertisers ×3 channels, plus Apple proximity popups) stays **silent**, while a 150-fresh-MAC BLE-spam flood still raises `BLE-013` and a ~30 ms single-AdvA flood still raises `BLE-006`. Self-test **36 → 38** (added dedup-suppression + genuine-flood checks). `python/blewatch.example.json` + [`docs/blewatch.md`](blewatch.md) updated. Engine/codes otherwise unchanged; **no new CVEs**.

#### [#1036](https://github.com/PierreGode/Ragnar/pull/1036) — docs: correct PR link on the active-Cert-Watch release entry
*branch `fix/releases-pr-number-1035`*

- Fixed the changelog heading below: the active Cert Watch cert-bytes CVEs + RPC/LDAP/TLS card-refresh work was logged against `#1034`, but it actually merged as **PR #1035** (`#1034` is an unrelated open PR). Corrected the link so the entry points at the right PR. Docs-only.

#### [#1035](https://github.com/PierreGode/Ragnar/pull/1035) — feat(net): active Cert Watch cert-bytes CVEs + RPC/LDAP/TLS card refresh
*branch `feature/cert-active-cves-card-refresh`*

- **Active [Cert Watch](#cert-watch) (`do_cert_watch`) now runs the four cert-content CVE detectors** the passive `certwatch` daemon gained in v3 — **CurveBall** (`CVE-2020-0601`), the non-prime EC field (`CVE-2022-0778`), **ROCA** (`CVE-2017-15361`) and a DSA-in-chain (`CVE-2025-58188`) — read straight from the presented leaf's DER in `_tls_cve_findings` (reusing certwatch's own tested functions, not a second copy). New `cert-cve` verdict (worst-first) + card prose + `_CERT_VERDICT_STYLE` entry. `_cert_selftest` 10 → 16. **CVE index unchanged at 439/375** (these 4 were already detected via the passive daemon; the active grader is now a second detector for the same CVEs, both attributed to Cert Watch).
- **Card-prose drift fixed.** The **RPC / NetLogon** card was stuck at v3 (only Zerologon/WinSpool) — now names the v7 additions (MadLicense/RD Licensing, LSM container, RpcGetSessionIds, Certighost, EventLogin). The **LDAP** card was at v3 (LDAPNightmare only) — now adds v4 filter-nest (`CVE-2020-12243`) and v5 **LongLogon** (`CVE-2026-41089`). The **TLS** card gained the v7 Heartbleed (`CVE-2014-0160`) + oversized-DH (`CVE-2018-0732`) names it had omitted. Audited every detector card: the remaining gaps are intentional subset-highlighting (vendor guards that detect 40+ CVEs, generic cards that render findings dynamically), not drift. `ragnar_modern.js` cache-bust → `20261031-cert-active-cves-cards`.

### 2026-10-31

#### [#1033](https://github.com/PierreGode/Ragnar/pull/1033) — feat(net): Cert Watch v3 (4 cert-bytes CVEs + SIEM forwarder) + SMB/Kerberos Watch v5
*branch `feature/cert-v3-smb-kerb-v5`*

- **[Cert Watch](certwatch.md) v3** (the passive X.509 triage daemon, `python/certwatch.py`) adds **four CVE detectors read from the certificate's own bytes**: **CurveBall** (`CVE-2020-0601`, CISA KEV — explicit EC parameters matching a standard curve except the base point, read from the original DER because the `cryptography` lib normalizes it away), **`CVE-2022-0778`** (explicit EC parameters declaring a non-prime field — the OpenSSL `BN_mod_sqrt` infinite-loop DoS), **ROCA** (`CVE-2017-15361` — the Infineon RSA key-generation fingerprint) and **`CVE-2025-58188`** (a DSA public key that panics Go's `crypto/x509` chain validation). New finding codes `CURVEBALL_SUSPECT` / `EC_INVALID_FIELD` / `EC_EXPLICIT_PARAMS` / `ROCA_KEY` / `DSA_IN_CHAIN` / `KEY_UNPARSEABLE`. Also ships **`ragnar_syslog.py`** — the suite-wide CEF/LEEF/RFC5424/RFC3164 SIEM forwarder (previously deferred) with its own egress-allowlisted `certwatch-forward.service`. Self-test **71/71**, forwarder **65/65**. Handshake-level CVEs stay with TLS Watch; these are the certificate-bytes half.
- **SMB & Kerberos Watch v5** — the in-app watcher (`do_smb_watch` / `_smb_analyze` / `_krb_analyze`) is **already at v5 detection parity**, so no in-app code change and no new CVEs (identical 5-CVE set): all five CVEs (V1-V6 — SMBGhost exposure/exploit, reflective relay, RC4-MD4 offer/grant/injection, EternalBlue primitive), the full Kerberos set (K1-K7 incl. AS-REP-roast and KDC-error recon), NTLM relay tells (N2 workstation mismatch, N3 Responder challenge; N1 lives in Relay Watch), SMBv1 posture (S1; S2/S3 signing in Relay Watch), name-poisoning (a deliberately broader "nothing legitimate answers LLMNR/NBT-NS, so any answerer is a finding" model that covers R1-R4's attack space) and the spoof-conflict A/AAAA-only / DNS-SD-exclusion false-positive fixes. The v5 standalone's C1/C2 correlation is done in-app by the Incident Correlation Engine + Watchtower (the deliberate cross-module split).
- **CVE index** regenerated (`scripts/gen_cve_list.py`): **435 → 439 named**, **371 → 375 detected** (+4, all Cert Watch). CREDITS.md + README.md counts synced (2025 count 47 → 48).

#### [#1032](https://github.com/PierreGode/Ragnar/pull/1032) — feat(net): TLS Watch v11 — SNI host_name over-read + http.sys record-flood
*branch `feature/tls-watch-v11`*

- **[TLS Watch](nettools.md#tls-watch) v11** adds two TLS-borne CVEs, both read off cleartext framing in the in-app `tls_watch.py` (add-to-existing, no new verdict token):
  - **`CVE-2026-52346`** (MikroTik RouterOS `xt_tls` SNI `host_name` out-of-bounds read) — `cve_2026_52346_sni_overread`: pure arithmetic on the four RFC 6066 nested lengths, **high** when the declared length passes the captured handshake message, **warn** for an inner-container overrun. The scan runs *independent of* `parse_client_hello` (which raises on exactly these over-claims) at all three ClientHello sites (TCP / QUIC / DTLS) and scopes out the benign `no_sni` notice when an over-read is present. `precondition_unobserved` (the device needs a `tls-host` rule); TLS Watch owns the wire evidence, MikroTik Guard the version bounds.
  - **`CVE-2026-47291`** (http.sys per-request buffer-reference-array integer overflow, MSRC 9.8) — `cve_2026_47291_record_flood`: a run of client `application_data` records with **no server response**, the **non-full** ones (below the negotiated ciphertext max) the primary signal; latching tiers at 1,000 / 4,096 / 65,536 + a size-agnostic `padded_or_bulk` catch-all. Reachable over TLS + HTTP/1.x only (h2/h3 excluded from the cleartext ALPN); `precondition_unobserved` + `confidence: heuristic`. **Snapshot scope:** fires on the clean no-server-response flood a bounded capture catches; the interleaved keep-alive/multi-request case is deferred to the streaming daemon.
- **CVE index** regenerated: **433 → 435 named**, **369 → 371 detected** (both new CVEs → TLS Watch, both 2026). CREDITS.md + README.md counts synced.
- Self-test `tls_watch.selftest()` **135 → 158** (23 new: the SNI-over-read bounds + `no_sni` scope-out + end-to-end, and the record-flood arming / tiers / bulk-silent / server-response-defers). Card prose updated (static HTML — findings render generically, no JS/cache-bust).

#### [#1031](https://github.com/PierreGode/Ragnar/pull/1031) — feat(net): RDP Watch (new · L5) + RPC/NetLogon Watch v7 + LDAP Watch v5 (LongLogon)
*branch `feature/rdp-rpc-v7-ldap-v5`*

- **New [RDP Watch](nettools.md#rdp-watch)** (L5 Session, next to SSH/Telnet) — a passive RDP negotiation-**posture** + abuse observer. Reads only the cleartext **X.224 Connection Request / Confirm** on tcp/3389 that precedes TLS or CredSSP; **no CVE codes** (BlueKeep is below the OS floor; `CVE-2005-1794` Standard-Security MITM is a posture *reference* only). 13 codes RDP-001..040: Standard RDP Security selected, TLS refused, legacy path, NLA requested-but-not-enforced, Restricted-Admin, a cleartext `mstshash` username (length only — never the value; a `msts=` routing token is never a username), and the latching brute-force / username-spray (per-run keyed digest, never emitted) / horizontal-scan tier. Vendored `rdpwatch.py` + `do_rdp_watch` + `GET /api/net/rdp-watch`; L5 card, mobile-friendly; dual-stack (bare `ip6` term, every finding carries `af`). Watchtower feed `rdp_watch.jsonl` + Net-Integrity `RDP` chip.
- **[RPC / NetLogon Watch](nettools.md#rpc--netlogon-watch) v7** (re-vendored engine, 41 → 52 finding codes). **+13 detected CVEs:** **MadLicense** + the July-2024 **RD Licensing** cluster (`CVE-2024-38077 / -38074 / -38076 / -38071 / -38072 / -38073 / -38099`), the **LSM container** interface (`CVE-2022-37973 / CVE-2022-37998`), **RpcGetSessionIds** LSM crash (`CVE-2025-26651`), **Certighost** AD CS chase (`CVE-2026-54121`) and the **EventLogin** MS-EVEN backup-write cluster (`CVE-2025-29969 / CVE-2026-50502`). **+3 no-CVE** surfaces (ESC11 enrollment-relay level, MS-DNSP `ServerLevelPluginDll`, interface inventory) + WS-Man anon-identify / WEC endpoints. Three CVEs (`CVE-2021-36936 / CVE-2021-36947 / CVE-2026-50346`) are **evaluated and deliberately not claimed** and are kept out of the CVE index.
- **[LDAP Watch](nettools.md#ldap-watch) v5** — **LongLogon** (`CVE-2026-41089`): the CLDAP DC-locator ping whose `NtVer` routes to the legacy `BuildSamLogonResponse` builder (request leg), and a DC whose own forest/domain/host DNS names overrun its 528-byte stack buffer (response leg). Keyed on the routing bits + the DC's own names, never the length-capped attacker `User` field; both legs on CLDAP and TCP, v4/v6.
- **CVE index** regenerated (`scripts/gen_cve_list.py`): **418 → 433 named**, **355 → 369 detected** (+14 detected: 13 RPC + 1 LDAP; +1 context: RDP's `CVE-2005-1794`). CREDITS.md + README.md counts synced.
- **Visibility matrix** refreshed (RDP added at L5): `docs/ragnar_osi_visibility_matrix.jpg` + the L5 crop.
- Self-tests: RPC `rpc` suite 35 → 50 scenarios, new RDP `rdp` suite (16), LDAP `ldap` 25 → 31 — all green; `do_routing_selftest` gains the `rdp` key. `ragnar_modern.js` cache-bust → `20261031-rdp-rpc-v7-ldap-v5`.

### 2026-10-30

#### [#1030](https://github.com/PierreGode/Ragnar/pull/1030) — feat(ulfberht): arsenal extras — on-demand recon/OSINT + WPA-Enterprise install
*branch `feature/ulfberht-arsenal-extras`*

- **Grows the Ulfberht arsenal into a real internal-assessment + dropbox kit.** Companion to RagnarOS #11, which **bakes** the AD/internal (impacket, evil-winrm, certipy, kerbrute, bloodhound.py, ldapdomaindump, windapsearch) and pivoting (ligolo-ng, chisel, sshuttle, proxychains4) tools into the image. This PR makes those tools show up in the **Arsenal**, and adds an on-demand installer for the lighter sets we deliberately don't bake (to keep the image lean).
- **Arsenal detection** (`ragnar_edition.py`): `_TOOL_CATALOG` now covers the AD, pivoting, recon/OSINT (subfinder, httpx, dnsx, katana, dnsrecon, dnsenum, theHarvester, searchsploit) and Wi-Fi-extra (mdk4, eaphammer, hostapd-wpe) tools, with new `ad`/`pivot` categories. `detect()` gained a `refresh` arg and `/api/edition?refresh=1` rebuilds the cache, so the Arsenal updates the instant an install finishes.
- **On-demand installer** (`scripts/install_ulfberht_extras.sh`): installs the recon/OSINT + WPA-Enterprise sets from Kali's repos. **Kali/Ulfberht-gated** (refuses elsewhere), root-required, per-tool and non-fatal; prints live progress and a `VALIDATION` block. Candidate-package fallbacks cover the awkward names (`httpx-toolkit`/`httpx`, `theharvester`, `exploitdb`).
- **API** (`webapp_modern.py`): `/api/ulfberht/extras` (per-tool status), `/api/ulfberht/extras/install` (background start), `/api/ulfberht/extras/install-log` (polled progress + live presence) — all edition-gated, mirroring the mesh/sensing install pattern.
- **UI**: a new **🧰 Arsenal extras** card in the Engagements tab — installed/missing chips per tool, an **Install missing** button, a live progress log, a validation summary and an authorized-use banner; refreshes the Pentest-tab Arsenal when done. Mobile-friendly. Nothing offensive is installable off the Ulfberht edition — the script self-gates and every endpoint is edition-gated.
- Docs: [Ragnar OS Ulfberht](ragnar-os-ulfberht.md) documents the baked arsenal + the on-demand extras.

### 2026-10-29

#### [#1029](https://github.com/PierreGode/Ragnar/pull/1029) — feat(ulfberht): install the wireless Wi-Fi audit arsenal (wifite & co)
*branch `feature/ulfberht-wireless-arsenal`*

- **"Doesn't the Kali image include wifite?" — it was supposed to, but nothing in this repo installed it.** The Ulfberht edition advertises and *uses* the wireless arsenal: the **Wireless WPA/WPS Audit** playbook (`ulfberht_engine.py`) runs `wifite`, `ragnar_edition.py` detects the whole wireless set, and the docs list "aircrack-ng/wifite". Yet `install_advanced_tools.sh` only installed the traffic set (tcpdump/tshark…) and the vuln set (sqlmap/whatweb/hydra/nikto/nuclei) — the entire wireless cracking set was absent, so on a slim image (or any `git clone` onto Kali) the playbook invoked a `wifite` that did not exist.
- **New "Wireless Audit Tools" step** in `scripts/install_advanced_tools.sh` installs `aircrack-ng` (→ airodump-ng/aireplay-ng/airmon-ng), `wifite`, `reaver`, `bully`, `hcxdumptool`, `hcxtools` and `kismet`. It is **gated to the Kali base / genuine Ulfberht image** (edition marker, `RAGNAR_EDITION=ulfberht`, or os-release `ID=kali`/`ID_LIKE` contains kali) — these are Kali-provided packages, absent or stale on plain Debian/Ubuntu, and offensive Wi-Fi tooling has no place on the silent-defensive standard image, so it is skipped there with a clear note. The install summary verifies the key wireless binaries (hcxtools via `hcxpcapngtool`). Gating confirmed safe under the script's `set -e`.
- Docs: [Adv Scan](adv-scan.md) "What gets installed" now lists the wireless audit tools (Ulfberht/Kali only). The private `PierreGode/RagnarOS` image-build manifest remains the other place to guarantee the arsenal is baked into the shipped `.img`.

#### [#1028](https://github.com/PierreGode/Ragnar/pull/1028) — fix(net): keep a stable uplink IP on the Red-Team edition (stop MAC-driven DHCP churn)
*branch `fix/kali-mac-randomization-stable-ip`*

- **Root cause of the "Ragnar keeps switching its IP on wired and wireless since I went Red Team" report:** the management uplink used NetworkManager's default `cloned-mac-address=preserve`, which means *use whatever MAC is on the interface at activation*. On the offensive (Ulfberht) edition the tooling legitimately changes interface MACs — monitor mode, `macchanger`, `airmon-ng`, Nexmon on the onboard radio — so `preserve` carried a changed MAC into the managed connection; the router then saw a new device and handed out a **new DHCP lease**. With no Ethernet setting either (NM's built-in default is also `preserve`), it hit both links. The standard edition ships none of that MAC-mangling tooling, so the box "never had that issue before." RuSense/`ruview` nodes pinned to the old IP then had to be re-flashed.
- **Pin the uplink to the hardware MAC and key the lease on it.** `/etc/NetworkManager/conf.d/99-ragnar-wifi.conf` now sets `wifi.cloned-mac-address=permanent` **and** `ethernet.cloned-mac-address=permanent` (always associate with the burned-in MAC, whatever the attack tooling did to the live interface) plus `ipv4.dhcp-client-id=mac` (lease keyed on the hardware MAC, so a recreated profile's new UUID can't change the client-id and pull a fresh lease). A per-connection `cloned-mac-address` still overrides the default when an engagement deliberately needs a spoofed uplink.
- **Install *and* update both apply it.** `install_ragnar.sh` writes the drop-in; `scripts/provision_network_tools.sh` (run by both `update_ragnar.sh` and the in-app Update button) now re-asserts the identical content idempotently and reloads NetworkManager — so existing boxes self-heal on their next update, and the update never tears down the live connection mid-run.
- Docs: new [Uplink IP stability](uplink-stability.md) guide (symptom → cause → fix → the DHCP-reservation permanent cure). Test: `tests/test_nm_uplink_stable_mac.py` asserts both scripts carry the stable-MAC/DHCP settings, that the two copies stay byte-identical, and that `preserve` can never come back.

#### [#1027](https://github.com/PierreGode/Ragnar/pull/1027) — fix(update): survive a corrupt tag ref that blocks fetch/update/branch-switch
*branch `fix/update-resilient-fetch`*

- **Root cause of the "can't update / can't switch branches" reports:** a release tag that was force-pushed, partially deleted or had its objects GC'd (e.g. `os-v1.8.0`) leaves a tag ref pointing at an unreadable object. From then on a plain `git fetch` aborts with `bad object refs/tags/...` / `did not send all necessary objects` — and because both `git pull` and a branch checkout fetch first, this blocks **every** update *and* every branch switch, not just the tag.
- **Self-healing fetch everywhere.** The updater only ever syncs to a branch head, never a tag, so on that signature it now **drops broken tag refs and refetches branches only**. Verified that `--no-tags` *alone* does not rescue a broken **local** tag (git still uses it during negotiation), so the broken ref is deleted first.
  - `git_updater.py` (web / in-app): new `prune_broken_tags()` + `resilient_fetch()`, a `broken_tag` error code + hint, wired into `check()` and `_fetch_with_retry()`.
  - `update_ragnar.sh` + `scripts/update_ragnar.sh`: a `resilient_fetch()` bash helper (prune broken tags → branch-only `--no-tags` refetch → all-tags-drop last resort); pull uses `--no-tags`; the forced-sync fallback reuses it.
  - `install_ragnar.sh`: `git clone` retries with `--no-tags` before the tarball fallback, so a corrupt **remote** tag no longer forces a `.git`-less (un-updatable) install.
- A healthy remote still syncs tags normally — the recovery only triggers on the broken-tag signature.
- **Tests:** `tests/test_git_updater.py` +4 cases against real git repos (classification, `prune_broken_tags`, `resilient_fetch` recovery, and `update()` landing with a broken tag present) — **41 passed**. **Docs:** [updates.md › A corrupt tag blocks every update](updates.md#a-corrupt-tag-blocks-every-update).

### 2026-10-28

#### [#1026](https://github.com/PierreGode/Ragnar/pull/1026) — feat(net): IP Range Scan — host-discovery sweep on the Hosts tab
*branch `feature/hosts-ip-range-scan`*

- **Networking → Hosts** gains an **IP Range Scan** card — the Angry IP Scanner / Advanced IP Scanner pattern. Enter a **CIDR** (`192.168.1.0/24`) or a **start-end** range (`192.168.1.1-192.168.1.254`, or short `192.168.1.1-254`) and get the live hosts listed. Discovery only: a single `nmap -sn` ping/ARP sweep, **no port scan**, bounded server-side to **1024 addresses**.
- **Per live host:** IP, DNS hostname, **NetBIOS** name (optional — tick *NetBIOS lookup* for a UDP/137 `nbstat` probe), MAC address, MAC **vendor** (OUI), status and **response time**. MAC/vendor resolve on the **local segment** only (ARP does not cross a router) and need root — Ragnar uses passwordless `sudo -n nmap` with an unprivileged fallback (hostnames + response time, no MAC).
- **Per-host “Scan ports”** reuses the existing deep scan (`/api/scan/deep`, top 3000 ports) with live console output; **Export CSV** downloads the results. Live hosts with a MAC are folded into the hosts DB, so they also appear in the persistent **Discovered Hosts** table.
- **Backend:** `NetworkScanner.discover_range()` + XML-parsing helpers in `actions/scanning.py`; new `POST /api/scan/range`. **Frontend:** the card + JS in `index_modern.html` / `ragnar_modern.js`, mobile-friendly (stacking controls, scrollable results table); JS cache-bust bumped.
- **Tests:** `tests/test_range_discovery.py` — 14 cases (range-expansion guard rails, discovery + nbstat XML parsing), all green. **Docs:** [scanning-and-attacks.md › IP range scan](scanning-and-attacks.md#ip-range-scan-host-discovery) + README.

#### [#1025](https://github.com/PierreGode/Ragnar/pull/1025) — feat(net): MAC Watch v5 — Wi-Fi HaLow (802.11ah) radio-presence census
*branch `feature/mac-watch-v5`*

- **MAC Watch** (`do_mac_watch`, L2) gains a **capture-free Wi-Fi HaLow (802.11ah) radio-presence census**, folded into every scan. HaLow has no backhaul of its own — it is native 802.11 bridged or routed onto Ethernet — so the only wire signal is *radio identity*, and MAC Watch reads it off the neighbour-table / NDP data it already collects. This is the on-the-wire, **radio-free** device-ID sibling of the Thread / Matter / Z-Wave census in DNS Doctor and the LoRaWAN fingerprint in Modbus & LoRaWAN Watch.
- **Five codes, all INFO except a LOW posture note — no CVEs** (MAC Watch carries none): **HALOW-01** a Morse Micro OUI `0C:BF:74` radio on-segment; **HALOW-02** the same radio recovered from an **EUI-64 IPv6 identifier** (`0ebf:74ff:fe…`) that survives routing; **HALOW-03** a radio paired to its host NIC by shared suffix (the MM6108 blank-OTP fallback MAC); **HALOW-04** a corroborated derived VIF (never fires alone); **HALOW-05** a radio not in the HaLow allowlist (`halow_allow`, empty by default — nothing trusted implicitly).
- **Presence census of bridged clients only:** a router/NAT-mode radio is invisible and its absence is never inferred. Morse is deliberately *not* added to the vendor-OUI seed, so a legitimate derived VIF is never mis-reported as a disguised vendor OUI. The verdict ladder is unchanged — the census is visibility, not an alarm.
- **Diagnostics UI:** the MAC Watch card renders a **HaLow radios** table (Radio · Seen via · Paired host · IP(s) · Allowed) with per-radio legs (`v4-L2` / `v6-L2` / `v6-routed`), plus summary chips; `ragnar_modern.js` cache-bust bumped.
- **Self-test:** the `mac` suite adds **8 HaLow scenarios** (each code, the allowlist suppression, the uncorroborated-VIF guard and a no-radio false-positive guard) — 25 → **33 scenarios**, all green; aggregate `do_routing_selftest` stays **60 suites**. CVE index unchanged (**418 named / 355 detected**).
- **Docs:** [nettools.md › MAC Watch](nettools.md#mac-watch) (HaLow census subsection).

### 2026-10-27

#### [#1022](https://github.com/PierreGode/Ragnar/pull/1022) — feat(net): SSDP / UPnP Watch v2 — passive device census / fingerprint
*branch `feature/ssdp-upnp-watch-v2`*

- **SSDP / UPnP Watch** (`do_ssdp_watch`) gains a **passive device census / fingerprint** (engine `0.1→0.2`): alongside the findings, the scan now returns a `devices` inventory — one record per UPnP/DLNA device seen advertising (`NOTIFY`) or answering, with **vendor / model / friendlyName** from the `SERVER` token and the UPnP **device description** XML where it crossed the wire (**never fetched**), plus the **MAC OUI** vendor when a MAC is recoverable. This is wire-side UPnP/DLNA device ID — the same treatment as the Matter / Thread / Z-Wave census in DNS Doctor and the LoRaWAN fingerprint in Modbus & LoRaWAN Watch.
- **Nothing invented, nothing fetched:** an M-SEARCH *query* is a control point, not a device, so it is not inventoried; no OUI registry file is bundled, so an OUI vendor is reported raw (unresolved) rather than guessed; names come only from what's on the wire. The engine's `_wanted()` filter now also admits HTTP responses and description-XML continuations so a description spanning TCP segments is reassembled — the **BPF is unchanged** (`(udp port 1900) or tcp`), and the AST no-transmit guard still holds.
- **No new codes, no new CVE — still 25 codes and CVE-2020-12695 (CallStranger).** CVE index unchanged (**418 named / 355 detected**); CREDITS.md / README counts untouched.
- **Diagnostics UI:** the SSDP/UPnP Watch card (L7) now renders a **Device census** table (Name / Type / Vendor / Address / MAC / Services; a ✓desc marks a device whose description was seen). `ragnar_modern.js` cache-bust bumped.
- **Self-test:** the `ssdp` suite now runs the vendored engine's **136-check** suite (was 89) plus new census scenarios (an advert is inventoried with its SERVER-token vendor; an M-SEARCH is not; the adapter exposes the `devices` key) — all green; aggregate `do_routing_selftest` stays **60 suites**.
- **Docs:** [nettools.md › SSDP / UPnP Watch](nettools.md#ssdp--upnp-watch) (v2 census paragraph).

### 2026-10-25

#### [#1021](https://github.com/PierreGode/Ragnar/pull/1021) — fix(auth): recover from a hardware-fingerprint change without reinstalling (#1002)
*branch `fix/hardware-rebind-recovery`*

- Fixes [#1002](https://github.com/PierreGode/Ragnar/issues/1002): a user running Ragnar in a **Proxmox LXC** was locked out with *"Hardware mismatch detected"* after a **host kernel update**. Root cause: when no `/etc/machine-id` or CPU serial is available (common in containers), the hardware fingerprint fell back to `hostname + platform.platform()` — and `platform.platform()` **embeds the kernel release**, which in a container is the host's and changes on a host kernel update, silently changing the fingerprint.
- **Fingerprint fallback is now kernel-independent:** if no machine-id / CPU serial is present, it uses a random ID **persisted once** to `data/hwid` instead of the platform/kernel string. Installs that have a real machine-id or Pi CPU serial are **unchanged** (identical fingerprint — no mass lockout).
- **Recovery codes now rebind across a hardware change:** `recover()` no longer hard-fails on a hardware mismatch. A valid recovery code decrypts the key with the *stored* fingerprint and **rebinds** to the current hardware (new Pi, migrated VM, container kernel update) — **no data loss, no reinstall**. Because the other codes were tied to the old fingerprint, a **fresh set is issued and shown on the login page** to save. Normal password login stays strictly hardware-bound (anti-theft intact) — only a recovery code can rebind.
- **Login UI:** the "Hardware mismatch" banner now links straight to the recovery flow and explains the common causes; the recovery screen shows the new recovery codes after a rebind and waits for you to save them before continuing (mobile-friendly).
- Verified end-to-end against the real `AuthManager` (13 assertions): mismatch blocks password login; a recovery code rebinds and recovers the **same** data key; new-hardware login then works; old codes invalidated, new codes work; the persisted fallback ID is stable and kernel-independent.
- **Docs:** [SECURITY.md](SECURITY.md) corrected (fingerprint no longer claims MAC address) and documents the rebind flow + container caveat.

#### [#1020](https://github.com/PierreGode/Ragnar/pull/1020) — fix(ci): token validation now really verifies Contents: write
*branch `ci/release-token-write-probe`*

- A real release got past validation and then **403'd on tag creation** (`Resource not accessible by personal access token` on `POST .../git/refs`). The validation step had reported "Contents: write ✓" because it read `permissions.push` from `GET /repos` — but that field reflects the **account's role** on the repo, not what a **fine-grained PAT** was actually granted, so a read-only PAT owned by the repo owner showed `push:true` (a false positive).
- **Fix:** the write check now **attempts an actual write** — it creates a git **blob** in the build repo (`POST .../git/blobs`), which requires Contents: write but produces only a dangling object (no tag/commit/ref/event/notification; git GCs it). A read-only token gets the same 403 up front, in dry runs too, with an actionable message ("edit the fine-grained PAT ▸ Contents ▸ Read and write"). The unreliable `permissions.push`/`admin` parse was removed.
- The **Create release tags** step also now turns a write 403 into the same actionable message instead of a bare `gh:` error.
- Verified under `bash -e` with a stubbed API: a read/write token passes, a **read-only token now fails validation** (previously passed), and no-Actions / expired tokens still fail with their specific errors.
- **Docs:** [Releasing OS images](releasing-os-images.md) notes the harmless write probe. No behaviour change for a correctly-scoped token.

#### [#1019](https://github.com/PierreGode/Ragnar/pull/1019) — ci: Release plan on top of the run summary, token validation below
*branch `ci/release-summary-order`*

- Reordered the **Release OS images** job summary so the **Release plan** (the versions it would cut) is **on top**, with the **Token validation — RAGNAROS_DISPATCH_TOKEN** table in a clearly separated section (a `---` rule) **below** it. Achieved by running **Compute versions before the token-validation step** — the job summary always renders in step order. Compute versions is read-only (uses the built-in token, creates nothing), and the real gate is still before tag creation, so validation still blocks a bad token from ever creating a tag.
- Renamed the summary row **`Reaches PierreGode/RagnarOS` → `Reaches Build`** (no longer prints the private repo path in the table).
- Verified: step order is now Compute → Validate → Create tags → Follow builds; all steps pass `bash -n`; the validation script re-run under `bash -e` still passes for a good token and fails with its specific error for a read-only/expired/no-Actions token; the rendered summary shows the `---` divider and `Reaches Build`.
- **Docs:** [Releasing OS images](releasing-os-images.md) flow diagram + dry-run tip updated to the new order. No behaviour change on a real release.

#### [#1018](https://github.com/PierreGode/Ragnar/pull/1018) — fix(ci): token-validation step aborted under the runner's `bash -e`
*branch `ci/release-token-validate-fix`*

- The token-validation step added in #1017 **failed every run with a bare `exit 1` and no output**. Root cause: GitHub runs step shells as `bash -e {0}`, and `set -uo pipefail` does **not** undo that inherited `-e`. The step reads response headers with `grep`, and an **absent** header (notably `x-oauth-scopes`, which a *fine-grained* PAT — the recommended kind — never sends) makes the `scopes="$(…)"` assignment non-zero, so `-e` aborted the whole step before it could check anything.
- **Fix:** the two steps that intentionally continue past non-zero exits (*Validate cross-repo token* and *Follow builds and verify*) now explicitly `set +e`, and `hdr()` ends in `|| true` so a missing header is just an empty string. The two steps that *should* fail hard (*Compute versions*, *Create release tags*) keep `set -euo pipefail` unchanged.
- Verified by running the validation step's script under `bash -e` against simulated responses: a valid fine-grained PAT and a classic `repo`-scope PAT both pass; a read-only token, an expired token, and a token lacking Actions:read each fail with their specific error — no more silent abort.
- No behaviour change on a real release; CI-only bug fix.

#### [#1017](https://github.com/PierreGode/Ragnar/pull/1017) — ci: validate the cross-repo release token (expiry + permissions)
*branch `ci/release-token-validate`*

- The **Release OS images** pipeline's first step is now a real **token health check** of `RAGNAROS_DISPATCH_TOKEN` instead of a bare reachability probe. It runs on **every run, dry runs included**, so ticking `dry_run` is now a fast way to confirm the PAT is good *before* committing to a ~3-hour release.
- It verifies, with clear fail-fast errors and a summary table (owner, kind, reachability, each permission, expiry): the token is **present**, is **not expired** (reads the `github-authentication-token-expiration` header — expired is fatal, ≤ 7 days left warns), can **reach** `PierreGode/RagnarOS`, holds **Contents: write** (needed to create the release tags — checked via the repo's computed `permissions.push`/`admin`), and holds **Actions: read** (needed to follow the builds — checked by listing the private repo's workflows). Classic-PAT scopes are surfaced too.
- No change to what the pipeline *does* on a real release — only earlier, clearer failure when the token is stale or under-scoped.
- **Docs:** [Releasing OS images](releasing-os-images.md) updated (dry-run tip + setup note).

#### [#1016](https://github.com/PierreGode/Ragnar/pull/1016) — ci: one-click release pipeline for both OS images
*branch `ci/release-os-images`*

- Adds **`.github/workflows/release-os-images.yml`** — a manually-triggered (`workflow_dispatch`) pipeline so Pierre or a collaborator (e.g. `solarflere`) can cut a fresh release of **both** OS images from the Actions tab, with no direct access to the private build repo needed.
- It computes the next version per edition (bumps the highest existing `os-v*` / `os-ulfberht-v*` release — minor by default — or takes an explicit version), **creates the matching tag(s) in the private `PierreGode/RagnarOS` repo** (which is what fires the existing build → ragnar.life → release flow on the self-hosted Pi runner), then **follows each build to completion**, verifies the Release + the ragnar.life manifest, and re-marks the **standard** edition as *Latest*. Inputs: `which` (both/standard/ulfberht), `bump` (minor/patch/major), `std_version` / `ulf_version` overrides, `dry_run`.
- **One-time setup:** the pipeline needs a repo secret **`RAGNAROS_DISPATCH_TOKEN`** (a PAT that can reach RagnarOS — Contents: write + Actions: read); it fails fast with instructions if missing. The Pi's `ragnar-os-builder` runner must be online for the builds to run.
- **Docs:** [Releasing OS images](releasing-os-images.md) + README link. No application code or runtime behaviour changes.

#### [#1015](https://github.com/PierreGode/Ragnar/pull/1015) — feat(net): Modbus Watch → Modbus & LoRaWAN Watch (v3) + LoRaWAN backhaul tier + matrix refresh
*branch `feature/modbus-lorawan-watch-v3`*

- **Modbus Watch is renamed Modbus & LoRaWAN Watch** and gains a **LoRaWAN gateway-backhaul tier** — the Semtech **GWMP packet-forwarder** protocol (UDP/1700) between a LoRa gateway and its network server. GWMP has no authentication or encryption, so an 8-byte gateway EUI is the only identity and every uplink / downlink PHYPayload crosses in the clear. This is the **wire side only** (no radio): Ragnar now decodes and IDs **LoRaWAN** on wired / WiFi without an RF front-end, alongside the Matter / Thread / Z-Wave census in DNS Doctor.
- **Two separate scans / buttons, as requested:** **Scan Modbus** keeps the learn-then-arm baseline + arming timer (Arm now / Re-learn), and **Scan LoRaWAN** has **no arming timer and no baseline** — the server identity is the destination of the gateway's own `PULL_DATA`, so there is no learning window, and LoRa traffic never touches the Modbus baseline.
- **7 new LoRaWAN codes (MBW-100..106), no CVE** (protocol / spec-level properties): `MBW-100` gateway census carrying a **fingerprint by reference** (gateway + DevEUI vendor via a bundled 35k-entry IEEE OUI snapshot, JoinEUI, DevAddr→NetID→operator, regional band, per-DevAddr datarate / cadence / FPort / ADR — **no device names on the wire**), `MBW-101` recoverable cleartext PHYPayloads, `MBW-102` gateway impersonation (one EUI from two sources), `MBW-103` downlink injection (`PULL_RESP` from a non-server address), `MBW-104` JoinRequest DevNonce replay, `MBW-105` uplink frame-counter reset, `MBW-106` cleartext gateway location.
- **Registry 12 → 19 codes** (6 high / 7 medium / 3 low / 3 info). New vendored modules `lora.py` (hand-rolled GWMP + PHYPayload decoder — no LoRa library linked in), `fingerprint.py` and the bundled `oui_snapshot.dat`; `parser.py` unchanged. New route `GET /api/net/lorawan-watch`; LoRaWAN verdicts `clean` / `backhaul` / `suspicious` / `lora-abuse`.
- **CVE index unchanged — 418 named / 355 detected** (LoRaWAN maps to no CVE; the 4 Modbus CVEs are unchanged). CREDITS.md coverage note added; README counts untouched.
- **Self-test:** the `modbus` suite now covers both tiers — 46 scenarios (Modbus offline + LoRaWAN census / cleartext / fingerprint / DevNonce / FCnt-reset + rollover FP guard / impersonation / rogue-downlink / location) plus Scapy pcap end-to-end for Modbus (v4 / v6 / v6+EH) **and** LoRaWAN (v4 / v6), all green; aggregate `do_routing_selftest` stays **60 suites**.
- **Visibility matrix refreshed** (2160×5184): the **L7** band now shows the renamed **Modbus & LoRaWAN Watch** card (502/802 · LoRa 1700 · 19 codes) and DNS Doctor's **Z-Wave** addition; only L7 changed (L6–L1 byte-identical). `matrix_full.jpg` + the docs copy replaced, L7 re-cut, 16 matrix cache-bust URLs bumped; `ragnar_modern.js` cache-bust bumped.
- **Docs:** [nettools.md › Modbus & LoRaWAN Watch](nettools.md#modbus--lorawan-watch) (LoRaWAN tier + fingerprint table).
### 2026-10-24

#### feat(web): Files tab becomes a full file manager + fixes iPhone upload
*branch `feature/files-tab-manager`*

- The **Files** tab is reworked into a general file manager in response to it being *"badly structured… hard to move files between folders, no possibility to create text files or change file format, and uploading from iPhone does not work."* Four concrete changes:
  - **iPhone/iPad uploads now work.** Every file picker created an `<input type=file>` and clicked it **while it was detached from the DOM** — which iOS Safari garbage-collects before the `change` event fires, so the upload silently did nothing. A new shared `pickFiles()` helper keeps the input in the document (visually hidden) until the user has chosen or cancelled, and all five pickers (Files upload, Vault upload, Mesh Share, remote-share send, unit transfer) now route through it. The two static `<input>`-driven uploaders (console-script / rubber-ducky) were already DOM-resident and unaffected.
  - **Create text files, pick the format.** A **New file** action (`POST /api/files/create`) creates a file with whatever name/extension you type (`notes.txt`, `hosts.csv`, `run.sh`, …) and opens it straight in the inline editor. Duplicate names and writes to the synthetic roots are rejected.
  - **Move / rename / create anywhere.** `move`, `rename` and `mkdir` previously only accepted the Uploads/Backups trees; they now resolve through `_resolve_readable_path`, so files and folders can be moved and renamed **across every browsable tree** — Uploads, Backups, the script libraries and the per-network loot/scan/log folders. The move picker browses all folders and offers **Move here** in any real folder. Renaming can change a file's extension (e.g. `capture.bin` → `capture.pcap`). Per-row **Move**/**Rename** and the **New file / New folder / Upload here** toolbar now appear in every real folder, and the button row wraps for phone width.
  - **Bounds unchanged.** Both ends of every operation still pass through the existing per-root traversal guards, so nothing can escape Ragnar's data tree; the virtual root `/` and the loot *category* roots (which only list networks) remain non-writable targets.
- **Verification:** headless app-level smoke test (mkdir → create → list → cross-folder move → rename-with-new-extension → duplicate/loot-root/`/` rejections → cleanup) **9/9**. `webapp_modern.py` and `ragnar_modern.js` syntax-checked.
- **Docs:** new [Files](files.md) page; README "File manager & in-browser editor" bullet and `docs/README.md` index updated. JS cache-bust bumped to `?v=20261024-files-manager`.

#### [#1013](https://github.com/PierreGode/Ragnar/pull/1013) — feat(net): DNS Watch v11 — Z-Wave Z/IP announcement fingerprint
*branch `feature/dns-poison-v11`*

- Builds on v10's Z-Wave census (`DNSD-079`): the finding now carries a **fingerprint parsed from the Z/IP announcement** — device type, the Z-Wave **home ID** (the leading 32 bits of the `[hex]` instance token), the multichannel **endpoint**, **product ID** and the raw **security-class hex**. It identifies the node by *product and network position*, not by label.
- **Privacy-correct by design — no device name on the wire.** Unlike Matter's `dn` key, the Z/IP announcement carries no human-chosen name; the friendly name set in the hub lives inside the encrypted Z/IP tunnel (DTLS 41230), which a passive tap cannot read. The parser reads no `device_name`, and the undefined `info` TXT key is deliberately **not** decoded (same discipline as Thread's `sb`/`omr` — a guessed field is worse than none). Security-class hex is reported verbatim; **S0/S2 is not decoded**.
- Pure drop-in refresh of the vendored `python/dns_doctor_passive/` engine — only `findings.py` (the `DNSD-079` description), `mdns.py` (`ZWAVE_TXT` key map + `split_zwave_instance()` + fingerprint wiring) and `selftest.py` changed; `engine.py` / `state.py` (Config) / `parse.py` / `detect.py` byte-identical, so **no BPF, config or frame-loop change** and no adapter rewiring (the header comment + `do_dns_watch` docstring note v11).
- **CVE index unchanged — 418 named / 355 detected** (still no CVE); CREDITS.md / README.md counts untouched (coverage bullet extended).
- **Self-test:** the `dns_passive` suite adds a dual-stack Z-Wave fingerprint scenario (home ID / product ID / endpoint / security-class parsed, device name absent, `info` not leaked) — **133 → 134** checks; aggregate `do_routing_selftest` stays **60 suites**, all green.
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch) mDNS tier updated (DNSD-079 fingerprint).

#### [#1012](https://github.com/PierreGode/Ragnar/pull/1012) — feat(net): DNS Watch v10 — Z-Wave Z/IP Gateway mDNS presence census
*branch `feature/dns-poison-v10`*

- **DNS Watch** (`do_dns_watch`) gains a Z-Wave entry in its mDNS census — `DNSD-079` **`MDNS_ZWAVE_ZIP_PRESENT`**: a Silicon Labs **Z/IP Gateway** advertising `_z-wave._udp` (IANA UDP 4123, DTLS 41230) on the LAN. Like the Matter / Thread census codes it reports **presence**, not a vulnerability — wired evidence of a Z-Wave mesh behind the gateway, visible on the IP side **without any 800–900 MHz radio**. Notice severity, census-suppressed (once per instance), **no CVE**.
- Pure drop-in refresh of the vendored `python/dns_doctor_passive/` engine — only `findings.py` (the `DNSD-079` registry entry + `CENSUS_CODES`), `mdns.py` (the `_z-wave._udp` service mapping) and `selftest.py` changed; `engine.py` / `state.py` (Config) / `parse.py` / `detect.py` are byte-identical, so **no BPF, config or frame-loop change** and no adapter rewiring (the header comment + `do_dns_watch` docstring note v10).
- **CVE index unchanged — 418 named / 355 detected** (DNSD-079 carries no CVE); CREDITS.md / README.md counts untouched (coverage bullet extended for the Z-Wave census).
- **Self-test:** the vendored `dns_passive` suite gains the Z-Wave census scenario (IPv4/IPv6 parity, once-per-instance suppression, bare-presence fingerprint) — **132 → 133** checks; aggregate `do_routing_selftest` stays **60 suites**, all green.
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch) mDNS tier updated (DNSD-078 / DNSD-079).

#### [#1011](https://github.com/PierreGode/Ragnar/pull/1011) — feat(net): SSDP / UPnP Watch — passive CallStranger + discovery/GENA/IGD scanner
*branch `feature/ssdp-upnp-watch`*

- New **L7 passive watcher**: **SSDP / UPnP Watch** (`do_ssdp_watch`, `GET /api/net/ssdp-watch`) — a detection-only scanner for the UPnP Device Architecture **discovery** plane (SSDP, HTTPU over UDP/1900 + IPv6 `FF0X::C`), **GENA** eventing (TCP `SUBSCRIBE`/`UNSUBSCRIBE`) and **IGD** port-mapping control (TCP SOAP). It opens a receive socket and nothing else — never probes, never M-SEARCHes.
- **CVE-2020-12695 (CallStranger)** — the one qualifying *protocol* CVE, a spec-level GENA flaw: a `SUBSCRIBE` whose `CALLBACK` points off-link turns the device into a reflector / data-exfiltration relay, independent of device age. Carried by `SSDP-001..003`. Vendor / implementation bugs (libupnp, MiniUPnPd, the Windows SSDP service) are out of scope by design.
- **25 codes** across tier A (discovery — off-link M-SEARCH reflection, unicast `ssdp:all` sweeps, amplifier / response-storm, TTL / IPv6-scope escape, advert spoof, byebye floods, malformed), tier B (GENA — CallStranger plus odd-scheme / sensitive-port callbacks and unbounded `TIMEOUT`) and tier C (IGD — third-party `AddPortMapping` pinhole, WAN-side control, admin-port mapping, foreign delete, unbounded lease). **Dual-stack** with proven IPv4/IPv6 parity; **CGNAT 100.64/10 is treated as off-link**; no learning period. Engine vendored at `python/ssdpwatch.py` (+ `ssdpwatch_selftest.py`).
- **Diagnostics UI:** new SSDP/UPnP Watch card in the **L7 Application** panel (Passive · network services); the verdict reuses the shared `attack` / `anomaly` / `clean` styling (no new paging token). `ragnar_modern.js` cache-bust bumped.
- **CVE index +1 named / +1 detected → 418 named / 355 detected** (SSDP/UPnP Watch = 1). CREDITS.md / README.md counts synced.
- **Self-test:** new `ssdp` suite — the vendored engine's 89-check suite plus focused CallStranger / clean-traffic / dual-stack / IGD scenarios and a Scapy pcap end-to-end leg. Aggregate `do_routing_selftest` **59 → 60 suites**, all green.
- **Visibility matrix:** refreshed graphic (2160×5184) adds the SSDP/UPnP Watch card to the **L7** band — `matrix_full.jpg` + the docs copy replaced and all 7 bands re-cut (only L7 changed), with the 16 matrix cache-bust URLs bumped.
- **Docs:** [nettools.md › SSDP / UPnP Watch](nettools.md#ssdp--upnp-watch).

#### [#1010](https://github.com/PierreGode/Ragnar/pull/1010) — chore(pages): retire the /os download mirror
*branch `chore/remove-os-web-mirror`*

- The Ragnar OS download page is maintained in **PierreGode/RagnarOS** (`site/`) and deployed to **ragnar.life**. Mirroring the same page here as a GitHub Pages `/os` subpage meant two copies to keep in sync.
- Removes `web/os/index.html` and the `build-rusense-flasher.yml` step that staged it at `site/os/`, plus its `web/os/**` path trigger. The download page now lives **only** in the RagnarOS repo and is served **only** from ragnar.life.
- After merge, once the flasher Pages workflow next runs, `…/os/` is no longer published. The flasher/firmware Pages site and all runtime behaviour are unchanged.

#### [#1009](https://github.com/PierreGode/Ragnar/pull/1009) — docs(net): refresh OSI visibility matrix graphic (DNS Watch coverage)
*branch `feature/osi-matrix-refresh`*

- Refreshes the **OSI module visibility matrix** graphic to match the current module set — most visibly the **L7 DNS Watch** row, which now advertises its added coverage: the **SPF / libspf2** parser tier, **reverse-DNS (rDNS)** and **dynamic-DNS (DDNS)** posture, and **Thread / Matter** presence inferred over mDNS (all radio-free, from the wired/Wi-Fi tap).
- Drops in the new `web/images/osi/matrix_full.jpg` (2160×5034) and the docs copy `docs/ragnar_osi_visibility_matrix.jpg` (re-encoded), and **re-cuts all 7 per-layer bands** (`matrix_l1..l7.jpg`) — band edges shift each revision, so they were re-detected from the row-brightness gap profile and verified clipping-free against a contact sheet.
- Bumps the `?v=` cache-bust on all **16** matrix image URLs in `web/index_modern.html` so the refreshed graphic loads for existing clients. No code or behaviour change — graphic/docs only; the DNS Watch detectors themselves shipped across #1003 / #1004 / #1008.
- **Docs:** [nettools.md › Module visibility matrix](nettools.md#module-visibility-matrix).

### 2026-10-23

#### [#1007](https://github.com/PierreGode/Ragnar/pull/1007) — feat(net): DNS Watch v9 — SPF/libspf2 parser tier + TCP stream reassembly
*branch `feature/dns-poison-v9`*

- **DNS Watch v9** refreshes the vendored `python/dns_doctor_passive/` engine with two new modules (`spf.py`, `tcpreasm.py`) and four new **detected** CVEs, plus a TCP-evasion detector:
  - **SPF / libspf2 parser tier (`DNSD-150..153`)** — SPF records are the one piece of DNS content a mail server *compiles*, so an SPF TXT record whose shape reaches a known libspf2 parser bug is the finding (every threshold read from libspf2's own source). `DNSD-150` an **uppercase** macro letter routing expansion through the `url_encode` `sprintf("%%%02x", …)` sign-extension (`CVE-2021-33912`); `DNSD-151` the same with the `r` reversal transformer (`CVE-2021-33913`); `DNSD-152` a TXT named by an earlier `exp=` modifier carrying a literal large enough to exhaust the 511-byte compile budget — reported only on the correlated target, never a large TXT alone (`CVE-2021-20314`); `DNSD-153` a term packing ~127 macro variables so the budget subtraction underflows a `size_t` (`CVE-2023-42118`). The record supplies the syntax and the mail transaction supplies the attacker byte a DNS tap never sees, so these are exposure shapes, not confirmed exploitation.
  - **TCP stream reassembly + `DNSD-160`** — the TCP path now reassembles DNS streams (bounded: 4 MB total / 128 KB per stream / 256 streams), de-truncating large and zone-transfer messages, and flags a **segment-overlap mismatch**: two TCP segments covering one sequence range with **different** bytes. Reassembly keeps the first copy and reports the attempt — a first-wins sensor and a last-wins resolver would otherwise parse different DNS messages out of one stream (the classic Ptacek-Newsham 1998 passive-tap insertion/evasion; benign causes are a rewriting middlebox or a broken stack). No CVE.
- **Adapter:** no change beyond the version note — reassembly and the SPF tier are internal to the engine's `handle_frame`, so the in-app capture still just feeds frames; the BPF is unchanged (SPF is TXT over port 53, already captured), and the capture already uses a 65535-byte snaplen so segments are never truncated.
- **CVE index +4 named / +4 detected → 417 named / 354 detected** (DNS Watch 40 → 44); all four attribute to DNS Watch, none deduped elsewhere. CREDITS.md / README.md counts synced.
- **Self-test:** the vendored `dns_passive` suite grows **91 → 132** scenarios. Aggregate `do_routing_selftest` **59 suites**, all green. No new verdict token → card prose only, no JS/cache-bust.
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch).

### 2026-10-22

#### [#1006](https://github.com/PierreGode/Ragnar/pull/1006) — feat(site): /os Ulfberht card red + Huginn flasher link on the Forge page
*branch `fix/os-mirror-red`*

- **/os download page** now matches the ragnar.life landing page: the offensive **Ulfberht** edition card uses a **blood-red** accent instead of gold, so it reads distinct from the standard defensive edition at a glance.
- Adds a `--red` palette and mirrors the `.card.gold` rules as `.card.red` (top accent rule, version pill, download button with white text for contrast, SHA accent); the Ulfberht `<article>` carries `class="card red"`.
- Standard card stays steel/blue; the Forge banner keeps its gold. Pure CSS/markup — no behaviour change. Lands on the GitHub Pages mirror (`pierregode.github.io/Ragnar/os/`).
- **Forge flasher** (`rusense_flasher/index.html`) gains a **Huginn Wardrive Node** section linking out to the Huginn web flasher (`pierregode.github.io/HuginnESP/`), mirroring the existing CYD cross-link so the ESP32 flashers are discoverable from one place. Serves on both the Pages flasher and `ragnar.life/forge/`.

#### [#1004](https://github.com/PierreGode/Ragnar/pull/1004) — feat(net): DNS Watch v8 — LLMNR / NBT-NS / encrypted-DNS / DNS-SD / TSIG posture + BIND IXFR
*branch `feature/dns-poison-v8`*

- **DNS Watch v8** refreshes the vendored `python/dns_doctor_passive/` engine with three new modules (`llmnr.py`, `nbns.py`, `encrypted.py`), captures four more protocols (**5355 LLMNR**, **137 NBT-NS**, **853 DoT/DoQ**, alongside 5353 mDNS), and adds three new **detected** CVEs plus five posture tiers:
  - **BIND IXFR** `DNSD-062` — an IXFR stream carrying an SOA record whose owner name is **not the zone apex**, which makes the receiving BIND delete the zone's own SOA and terminate on the next refresh (**`CVE-2021-25214`**). IXFR legitimately carries many SOA records, so the owner name is the discriminator, never the count.
  - **NBT-NS WPAD** `DNSD-121` — a WPAD name query over NBT-NS, the precondition for the **MS16-077** fallback flaw exploited *via NetBIOS name responses* (**`CVE-2016-3213`** / **`CVE-2016-3236`**).
  - **Posture tiers (no CVE):** unicast **DNS-SD** service enumeration / PTR fan-out (`DNSD-100/101`); **LLMNR** in use / wrong-multicast-group / WPAD query (`DNSD-110..112`); **NBT-NS** in use / NBSTAT enumeration (`DNSD-120/122`); **encrypted-DNS transport** census — DoT (`DNSD-130`), DoQ (`DNSD-131`, confirmed by a QUIC long header), DDR/DNR discovery (`DNSD-132`), DoH-endpoint resolution with a TLS-Watch correlation record (`DNSD-133`); and **TSIG/SIG(0)** posture — weak HMAC, excessive fudge, SIG(0) in use (`DNSD-140..142`).
- **The name-resolution boundary with SMB Watch is explicit:** this tier owns the *posture* (the vulnerable **query** — `DNSD-112`/`DNSD-121` fire on WPAD queries only), while the **poisoned answer** (Responder/Inveigh) stays with [SMB Watch](nettools.md#smb-watch). The NBNS WPAD name uses first-level NetBIOS encoding, so the detector matches the encoded form, not the literal string `WPAD`.
- **Adapter:** capture filter now `(udp or tcp) and (port 53 or 5353 or 5355 or 137 or 853)` (matches the engine). The in-app watcher arms the encrypted-DNS own-resolver flag (`DNSD-130/131`) and the rDNS leak check with the **private-address table** (DoT/DoQ or a private PTR to a *public* resolver is the bypass/leak; to a private resolver it stays silent). All v8 tiers are enabled by default.
- **CVE index +3 named / +3 detected → 413 named / 350 detected** (DNS Watch 37 → 40); all three attribute to DNS Watch, none deduped elsewhere. CREDITS.md / README.md counts synced.
- **Self-test:** the vendored `dns_passive` suite grows **54 → 91** scenarios. Aggregate `do_routing_selftest` **59 suites**, all green. No new verdict token → card prose only, no JS/cache-bust.
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch).

#### [#1002](https://github.com/PierreGode/Ragnar/pull/1002) — feat(net): DNS Watch v7 — SIGRed + DDNS (RFC 2136) + rDNS tiers
*branch `feature/dns-poison-v7`*

- **DNS Watch v7** refreshes the vendored `python/dns_doctor_passive/` engine with three new modules (`ddns.py`, `netscope.py`, `rdns.py`) and five new CVEs, all **detected** and config-free:
  - **SIGRed (`CVE-2020-1350`, CVSS 10.0, CISA KEV)** — `DNSD-044`, a SIG/KEY record whose rdata length overflows the 16-bit size Windows DNS allocates.
  - **DDNS tier (RFC 2136 opcode-5 dynamic update)** — a writer is not a resolver, so an UPDATE forks to its own rule set (the unicast detectors never run on it). `DNSD-080` an unsigned UPDATE answered **NOERROR** (the zone accepts unauthenticated writes — a UDP source-IP ACL is itself the finding); `DNSD-081` an UPDATE answered NOERROR while its TSIG reports BADSIG/BADKEY/BADTIME or carries an empty/truncated MAC — a **completed** authentication bypass, not an attempt (**`CVE-2017-3143`**); `DNSD-082` an UPDATE from outside an operator-supplied updater allowlist (silent without that config, deliberately not learned). The BIND GSS-TSIG SPNEGO overflows **`CVE-2020-8622`** (`DNSD-054` TSIG response assertion) and **`CVE-2020-8625` / `CVE-2021-25216`** (folded into `DNSD-053`, the TKEY/SPNEGO decode) ride the same TSIG rdata path.
  - **rDNS tier (reverse DNS, no CVE)** — `DNSD-090` a reverse lookup for private (RFC 1918 / CGNAT / link-local / ULA) space addressed to a resolver **outside private space** — internal topology leaking to the public DNS; `DNSD-091` one source issuing many `ip6.arpa` queries sharing a long leading nibble prefix in one window — IPv6 reverse-tree enumeration.
- **Adapter:** the engine now shares `netscope.py` for all prefix parsing. The in-app watcher arms `DNSD-090` with the **private-address table itself** (a private PTR to a public resolver fires; an on-net resolver stays silent — no multi-subnet false positive), keeps the mDNS scope detectors armed from the capture interface's subnets, and leaves the DDNS updater allowlist (`DNSD-082`) unset (who may write a zone is an operator trust decision). No BPF change — DDNS and rDNS are on port 53, already captured.
- **CVE index +5 named / +5 detected → 410 named / 347 detected** (DNS Watch 32 → 37); all five attribute to DNS Watch, none deduped elsewhere. CREDITS.md / README.md counts synced. The DDNS/rDNS posture codes without a CVE carry none.
- **Self-test:** the vendored `dns_passive` suite grows **38 → 54** scenarios (SIGRed oversize/boundary, DDNS opcode isolation both directions, unsigned/TSIG-bypass/allowlisted updates, rDNS private-leak vs on-net silence, ip6.arpa walk vs bulk reverse). Aggregate `do_routing_selftest` **59 suites**, all green. No new verdict token → card prose only, no JS/cache-bust.
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch).

### 2026-10-21

#### [#1001](https://github.com/PierreGode/Ragnar/pull/1001) — feat(pages): Ragnar OS download subpage at /os
*branch `feature/os-download-page`*

- New **download page** for the Ragnar OS images, served as a GitHub Pages **subpage at [`/os/`](https://pierregode.github.io/Ragnar/os/)** alongside the RuSense flasher (which stays untouched at the Pages root). It mirrors the primary download site at **https://ragnar.life/** (one.com-hosted, resumable HTTP 206 downloads). The images themselves stay on `ragnar.life` — the page's buttons link to `https://ragnar.life/images/RagnarOS-arm64.img.xz` / `…Ulfberht….img.xz` (absolute URLs), so nothing large lands on Pages (1 GB cap) and the page is byte-identical on both hosts.
- `web/os/index.html` is a self-contained dark Norse-themed page (both editions, copyable SHA-256, flash steps, mobile-first). `build-rusense-flasher.yml` gains a `web/os/**` path trigger and one step that copies the page into the existing single Pages artifact at `site/os/` before upload — a second Pages workflow would clobber the first, so it folds into the one that already deploys Pages.

#### [#1000](https://github.com/PierreGode/Ragnar/pull/1000) — fix(kiosk): openbox on Kali + update self-heal + default-on first boot + hot-plug display re-detect
*branch `fix/kiosk-chromium-window-size`*

- On the Kali/Ulfberht image the on-screen kiosk filled only part of the display — chromium `--kiosk` sat at its default ~945×1060 window with the rest of the screen black. Cause: **openbox (the window manager chromium needs to go full-screen) wasn't installed.** `install_kiosk.sh` only added openbox bundled with the "no X detected" stack, and Kali already ships Xorg/xinit (`HAS_X=1`) so that branch — and openbox with it — was skipped. Raspberry Pi OS Lite has no X, hits the branch, and gets openbox — hence "works in Raspbian, not Kali".
- Fix: `install_kiosk.sh` now ensures **openbox** on its own, independent of the X-stack check. The wrapper also falls back to `matchbox-window-manager` and logs a loud warning if no WM is present (so this never fails silently again). *Verified live on Kali arm64 (`.150`): installing openbox took the chromium window from 945×1060 → full 1920×1080.*
- **Update-only boxes get the fix too:** `update_ragnar.sh` (Step 6.7) and the in-app/web updater (`scripts/post_update.sh`) now ensure openbox on an existing kiosk (and refresh the wrapper), so a box that just updates — without re-flashing — is healed.
- **Kiosk on by default on first boot (both images).** A freshly-flashed board with **more than 2 GiB RAM** now brings the HDMI kiosk up automatically in **landscape** (0°): `ragnar-firstboot.sh` enables it (RAM-gated; a 2 GiB board reports MemTotal < 2 GiB so only 4 GB+ boards qualify; skipped when an SPI/GPIO display driver was chosen), and `install_ragnar.sh --image-build` **bakes the kiosk packages** (openbox + Xorg + Chromium) so first-boot enable needs no network. Takes effect on the next image build of both the standard and Ulfberht images.
- **The kiosk now lights up a monitor plugged in after boot.** With the kiosk enabled but **no display attached at start**, its own service Xorg (no desktop / display-manager) configured the output once — with nothing connected there was nothing to modeset — and a monitor plugged in *later* stayed dark until the kiosk was toggled off/on (a bare X does not light a hot-plugged output on its own). The wrapper now runs a lightweight **DRM-connector watcher** that re-applies the output setup (single output, preferred mode, rotation) when a monitor appears — or whenever an output is connected but nothing is driving it, which also recovers a fractionally-late Xorg re-probe. No udev rule, no root; the poll ends with the X server. *Verified live on Kali arm64 (`.150`): forcing the output dark recovered it to full 1920×1080 with the dashboard full-screen in ~8 s.* This also backs the new >2 GiB first-boot default, where a board may come up headless and get a screen plugged in afterwards. Ships via the same wrapper refresh, so update-only boxes get it too.
*branch `feature/dns-poison-v6`*

- **DNS Watch v6** refreshes the vendored `python/dns_doctor_passive/` engine with a new **mDNS tier** on UDP/5353 (new `mdns.py`; `do_dns_watch`'s capture filter gains `udp port 5353`). mDNS and unicast DNS share a wire format but not a rule set, so the mDNS detectors run **only** on 5353 and the unicast ones **only** on 53 (every `.local` name is out of bailiwick, so cross-running them would false-fire).
  - **Matter/Thread census (`DNSD-070..073`)** — informational, once per instance, never an alarm: a Matter operational node (`_matter._tcp`), a commissionable device in its pairing window (`_matterc._udp`), a commissioner (`_matterd._udp`), and a Thread border router (`_meshcop._udp`). This is the only plane that names those fabrics on the IP side, so Ragnar otherwise has no visibility they exist.
  - **RFC 6762 / CERT VU#550620 scope (`DNSD-074..076`)** — `DNSD-074` an mDNS packet with IP TTL / hop-limit ≠ 255 (crossed a router or not link-local; config-free), `DNSD-075` an off-link mDNS source, and `DNSD-076` an mDNS responder answering an off-link **unicast** destination — an open reflector (DDoS amplification + service-inventory leak). `DNSD-075/076` are armed from the **capture interface's own subnets** (derived in the adapter) and stay silent without them, by design.
- **CVE index +6 named / +3 detected → 405 named / 342 detected.** Detected: `CVE-2015-2809` (Avahi), `CVE-2017-6520` (eCos), `CVE-2015-1892` (OS X) on `DNSD-075/076`. The three remote Avahi crafted-packet bugs (`CVE-2008-5081` / `CVE-2010-2244` / `CVE-2011-1002`) are added as **context only** (named in-engine to document the deliberate gap — ~5.0 CVSS v2, under the bar, not in CISA KEV) via `gen_cve_list`'s `CONTEXT_CVES`. DNS Watch is now 32 CVEs. CREDITS.md / README.md counts synced. The census codes carry no CVE. mDNS name *poisoning* (LLMNR/NBT-NS/mDNS spoofing) stays with SMB Watch — this tier never judges it.
- **Self-test:** the vendored `dns_passive` suite grows **29 → 38** scenarios (census once-per-instance, commissionable/commissioner, Matter census both stacks, Thread border router, TTL-violation both stacks, off-link unicast reflector, on-link QU reply is legitimate, and mDNS never trips a unicast DNS code). Aggregate `do_routing_selftest` **59 suites**, all green. No new verdict token, so no JS/cache-bust change (card prose only).
- **Docs:** [nettools.md › DNS Watch](nettools.md#dns-watch).

### 2026-10-19

#### [#998](https://github.com/PierreGode/Ragnar/pull/998) — fix(ulfberht): posture TLS + ANSI fixes, and first-class wireless engagements
*branch `fix/posture-tls-and-ansi`*

- **No more false "Unencrypted web service (HTTP)" on HTTPS ports.** The posture pass flagged any service nmap named `http`, even an HTTPS one (nmap reports it as `http` with `tunnel="ssl"`), so a TLS site on 443 showed up as cleartext. The nmap parse now captures the `tunnel` attribute and the posture skips the finding when the service is TLS-wrapped (`tunnel="ssl"` / service `https`/`ssl/http`). A genuinely plaintext HTTP service on any port (incl. a misconfigured 443) is still flagged.
- **Clean tool output in reports.** `command`-step output is now stripped of ANSI/VT100 escape sequences before it becomes a finding, so coloured tools (wifite, aircrack-ng, …) read as plain text instead of raw `\x1b[32m…` garbage.
- **Wireless engagements are now first-class.** Wi-Fi tools don't take an IP scope — a playbook flagged `"wireless": true` runs with **no nmap/posture** and uses a **monitor interface** (`{iface}`) + optional **BSSID**/**channel** (`{bssid}`/`{channel}`) instead. The run form shows interface/BSSID/channel fields for a wireless playbook; a new **Wireless WPA/WPS Audit** built-in ships; the Arsenal builds a wireless playbook when the selection is all Wi-Fi tools; and "Generate with AI" is told to emit `"wireless": true` (no nmap) for Wi-Fi goals. Wireless tools no longer get pointed at an IP.

#### [#997](https://github.com/PierreGode/Ragnar/pull/997) — feat(ulfberht): live run log in the Engagements run panel
*branch `feature/ulfberht-run-live-log`*

- The engagement run panel now shows the **live run log** — the timestamped lines the engine emits (`nmap: scanning …`, phase transitions, per-step output) stream in under the phase row as the run progresses, as plain text (no box). It stays pinned to the newest line unless you scroll up to read back, and reopening a past run shows its full saved log. Data was already returned by `GET /api/ulfberht/run/<id>` (`log`); the panel just renders it now.

#### [#996](https://github.com/PierreGode/Ragnar/pull/996) — feat(ulfberht): "Generate with AI" actually generates the playbook (on-device)
*branch `feature/ulfberht-ai-generate`*

- **"Generate with AI" now calls the AI and returns the finished playbook — not a prompt to copy.** Describe the engagement → Ragnar sends the schema + action catalog + tool allowlist + argv/no-shell rules + your tools + instruction to the AI configured in **Settings → AI** (OpenAI cloud **or** a self-hosted/Ollama endpoint on the LAN/mesh), gets a playbook back, **validates it the same way an uploaded playbook is** (tolerant of code fences / stray prose; a non-allowlisted tool or malformed step is rejected), and shows it ready to **Save to Engagements**. No copy-paste step.
- Engine `parse_ai_playbook()` extracts + validates the JSON from the model's raw reply; `AIService.complete()` is the one-shot call; `POST /api/ulfberht/playbooks {ai_generate:true,…}` → `{spec}` (or `{no_ai, prompt}` / `{raw, error}`).
- **Offline fallback kept:** with no AI endpoint configured, the button hands you the same prompt to paste into your own AI (and a small "copy a prompt for an external AI" link does it on demand), so an airgapped box still works.

#### [#995](https://github.com/PierreGode/Ragnar/pull/995) — fix(kiosk): rotation resets to landscape + single-output (no more half-screen)
*branch `fix/kiosk-rotation-and-span`*

- **Rotation can get back to landscape.** `ragnar_kiosk_run.sh` only applied `xrandr`/`wlr-randr` for 90/180/270 and **skipped 0°/normal** — so after rotating, selecting landscape (0°) no-op'd and the screen stayed portrait (symptom: "everything is portrait, only portrait-left/right change anything"). Rotation is now applied **unconditionally, including normal**, in both the session (autostart) and own-Xorg (service) paths, so 0° actually resets to landscape.
- **No more half-screen.** Nothing collapsed a two-output span, so X spanned both HDMI panels and Chromium `--kiosk` filled the union — the page showed on only one panel ("left half, rest black"). The kiosk now **turns off any non-primary connected output and sets the primary to its preferred mode** before launching, so it drives a single screen. No-op on a normal single-display board.
- Ships via the installer and the CLI updater's kiosk re-provision (both redeploy the wrapper); re-run `sudo bash scripts/install_kiosk.sh` on an already-deployed box to pick it up.

#### [#994](https://github.com/PierreGode/Ragnar/pull/994) — Ulfberht Arsenal AI + user-reported fixes (Wi-Fi, terminal, uploads, Pi Connect)
*branch `fix/consolidated-batch`*

A single consolidated PR (supersedes the earlier #991/#992/#993, closed to avoid cross-PR conflicts).

- **Arsenal "Build playbook" is now tailored to the selected tools** (not generic): `_TOOL_STEP_TEMPLATES` covers every selectable tool with a real step (cracking → hash file + wordlist + longer timeout, wireless → monitor-mode interface, capture/MITM/framework → non-interactive argv like `msfconsole -r <rc>`), and the generated description is category-aware and flags steps that need operator input.
- **Arsenal "Generate with AI" (bring your own AI, offline):** describe the engagement → Ragnar builds a complete copy-paste prompt (schema + action catalog + tool allowlist + argv/no-shell rules + selected tools + instruction + a worked example) for your own AI; paste the JSON reply into the editor to validate & save. No AI/key on the device. `POST /api/ulfberht/playbooks {ai_prompt:true,…}` → `{prompt}`.
- **Wi-Fi: a failed connect from the dashboard no longer reboots the box.** The AP→client onboarding reboot (single-radio recovery) was firing for any failed join; it's now gated to the captive-portal/AP flow (`was_in_ap_mode or is_ap_client_request()`). Otherwise the profile is saved and a clear error is returned to retry.
- **Web terminal self-heal on web updates:** `scripts/post_update.sh` now ensures `flask-socketio >= 5.6.1` (the apt 5.6.0 crashes the `/terminal` Socket.IO namespace on Flask 3.1+). Fresh-install and the CLI updater already forced it; the web updater didn't, so web-updated / freshly-imaged boxes (Kali, WSL) kept the broken build.
- **Files: "⬆ Upload here" button for the `engagement_playbooks` folder** (backend already accepted uploads there; only the button was missing).
- **Raspberry Pi Connect auto-install** (`scripts/install_pi_connect.sh`, hooked into the installer and `provision_network_tools.sh`): Ragnar's Mesh tab integrates Pi Connect but the binary was absent on the Kali/Ulfberht base. The Pi apt repo can't be used on Kali (its SHA1-signed key is rejected by modern apt), so the script installs the verified `rpi-connect-lite` `.deb` directly over HTTPS (deps already present) — no foreign repo. ARM-only, idempotent. Validated live on Kali arm64 (`rpi-connect 2.13.0`).

#### [#990](https://github.com/PierreGode/Ragnar/pull/990) — fix(ai): AI endpoint panel no longer 500s when the openai SDK is missing
*branch `fix/ai-openai-optional`*

- The **Self-Hosted / Custom Endpoint** panel (Settings → AI) returned **HTTP 500** from **Connect** (`/api/ai/models`) and **Scan Network** (`/api/ai/discover`) on images where the `openai` Python package wasn't installed — the installer only *warns* if its pip step fails, so some images shipped without it.
- **Graceful degradation:** `ai_service` now imports even when the `openai` SDK is absent (lazy import) so its non-LLM helpers and the endpoint routes keep working; `AIService` reports a clear "openai not installed — run the updater" message instead of crashing. `/api/ai/discover` no longer imports outside its `try` (it needs only `normalize_base_url`, so it works SDK-free — it even scans the tailnet/subnet for Ollama). `/api/ai/models` falls back to a plain-HTTP `GET {base_url}/models` when the SDK is missing, so **Connect still works for local/Ollama endpoints** with no SDK; otherwise it returns a clean error, never a 500.
- **Self-heal:** `update_ragnar.sh` and `scripts/post_update.sh` now (re)install `openai>=2.0.0` on any update if it's missing (cheap no-op when present), mirroring the flask-socketio guard — so already-deployed boxes fix themselves on the next update.

### 2026-10-18

#### [#987](https://github.com/PierreGode/Ragnar/pull/987) — feat(ulfberht): persisted engagement history + pro HTML/PDF report with remediation
*branch `feature/ulfberht-report-history`*

- **Engagement history now persists.** Every finished run is written to `data/engagements/<id>.json` (atomic write), so the Engagements tab keeps its history across a service restart. A new collapsible **"Recent engagements"** panel lists past runs (playbook · scope · time · status); click one to reopen its findings and report. `list_runs()`/`get_run()` merge in-memory and on-disk runs; the run-status API no longer ships the heavy report blobs (fetched separately).
- **Pro HTML report (print → PDF) with remediation.** Alongside the Markdown report, each engagement now renders a self-contained, styled, printable **HTML report**: executive summary with an overall **risk rating** badge, KPI tiles (live hosts / high+critical / medium / low / info), targets, a hosts-&-services table, and per-finding cards with a severity badge and a **green remediation box** (one-line fix per risk class — Telnet/FTP/SMB/RDP/SNMP/MySQL/…), plus the NIST SP 800-115 phase table. `GET /api/ulfberht/report/<id>?format=html` (add `&download=1` to save `.html`); the run panel gained **Open report (print / PDF)** + **Download .html** next to the Markdown ones. Remediation is also appended to the Markdown report.
- Runtime state (`data/engagements/`, `data/engagement_playbooks/`) is git-ignored.

#### [#986](https://github.com/PierreGode/Ragnar/pull/986) — feat(ulfberht): Engagements scope accepts a targets file
*branch `feature/ulfberht-scope-file`*

- The Engagements run form took a single IP/CIDR/host; you can now also **load a targets file** (one IP/CIDR/host per line; blank lines and `#` comments ignored) and the engagement runs against all of them.
- Engine: `start_run` takes a `targets` list; scope is a validated target **list** internally (`run['targets']`) with a per-target regex (no spaces/shell metacharacters) + a 4096 cap. nmap discovery scans all targets, `{scope}` expands to all of them, the report lists them when >1. `POST /api/ulfberht/run` accepts `{targets:[…]}`. UI: a "load a targets file" picker that parses the file in the browser. Single-scope behavior unchanged.

#### [#985](https://github.com/PierreGode/Ragnar/pull/985) — feat(ulfberht): Arsenal "Build playbook" opens an editor before saving
*branch `feature/ulfberht-arsenal-editor`*

- Follow-up to #984. **Build playbook** no longer generates-and-saves in one shot — it now **generates the playbook and opens it in an inline JSON editor** so you can tweak the steps/args first; it's only saved (→ appears in the Engagements tab) when you click **Save**.
- `POST /api/ulfberht/playbooks` with `{name, tools, preview:true}` returns the generated spec **without saving**; Save POSTs the edited JSON back through the normal validated save path. Engine split: `build_playbook_spec()` (build, no save) vs `build_playbook_from_tools()` (build + save).

#### [#984](https://github.com/PierreGode/Ragnar/pull/984) — feat(ulfberht): Arsenal builds Engagements playbooks from selected tools
*branch `feature/ulfberht-arsenal-builder`*

- The Pentest-tab **Arsenal** was a static list of the detected offensive tools; it's now a **playbook builder**. Click tools to select them, name it, hit **Build playbook**, and a valid, methodology-ordered Engagements playbook is generated from the selection and saved to the `engagement_playbooks` folder (appears in the Engagements tab; editable in Files).
- Server-side generation in `ulfberht_engine`: each tool maps to a sensible starting step (curated templates for the common ones — nmap/nuclei/nikto/sqlmap/wpscan/enum4linux-ng/netexec/… — or a safe `{scope}` placeholder otherwise); always prepends an **nmap discovery** sweep so `{host}`/`{web_urls}`/`{ports}` resolve, adds a **posture** pass and a **report**, orders steps into NIST phases, and flags active tools `active`. `POST /api/ulfberht/playbooks` now accepts `{name, tools:[…]}`.
- UI: selectable chips (red when picked) + a build bar (name / Build / Clear / status); the System-tab tool list stays passive.

#### [#983](https://github.com/PierreGode/Ragnar/pull/983) — fix(ulfberht): kiosk + pwnagotchi install on the Kali base
*branch `fix/kiosk-pwn-apt-confold`*

- Both the on-screen **kiosk** and **pwnagotchi** failed to install on the Kali-based Ulfberht image, for two Kali-specific reasons (verified live on the device).
- **First apt stalled on a conffile prompt.** A chroot-built image ships `systemd`/`dbus` unpacked-but-not-configured (no running init in the chroot), so the first real apt on the device — the kiosk or pwnagotchi installer — stopped at `system.conf (Y/I/N/O/D/Z)?` and aborted. `ragnar-firstboot.sh` now configures the chroot-deferred packages on first boot with `--force-confdef --force-confold` (the root fix); `install_kiosk.sh` gained the same repair before its apt (it had none); `install_pwnagotchi.sh`'s `ensure_dpkg_healthy` now forces the conffiles too.
- **pwnagotchi: `lgpio` won't build on Python 3.14.** Kali rolling is on py3.14; `rpi-lgpio` pulls `lgpio`, whose only PyPI release uses removed Python-2 C API and fails to compile, and in the shared pip batch that aborted the whole call so `python-prctl` never installed (→ the `No module named 'prctl'` crash loop). Fix: install `rpi-lgpio` in its own best-effort `--no-deps` call, skipping the un-buildable `lgpio` — a headless pwnagotchi never uses GPIO at runtime. Result on the device: kiosk installs; `pwnagotchi.service` active, web UI `:8080` → 200, no crash.

#### [#982](https://github.com/PierreGode/Ragnar/pull/982) — feat(ulfberht): Engagements UX — active phase authorized by the edition, collapsible playbook library
*branch `feature/ulfberht-engagements-ux`*

- **Active phase is authorized by the Ulfberht EDITION, not the global auto-attacks toggle.** The active/assessment phase now runs on the per-run opt-in **+ the edition lock** (the engine is marker-locked to the official image) and is **no longer tied to `enable_attacks`** — an operator can keep auto-attacks off and still run a scoped active engagement. `/api/ulfberht/run` drops the `enable_attacks` coupling; the **"Enable active assessment" checkbox now defaults to checked**; the label and Format-help text no longer say "requires attacks enabled".
- **Collapsible playbook library** — default collapsed, showing only the header + **Upload .json** + **Format help** buttons; click the header (chevron) to expand the playbook cards. Keeps the Engagements tab tidy as the library grows.
- **Cache-buster → v3** so the Format help (which lists the live tool catalog — the full ~41-tool offensive set from #981) refreshes on a normal reload.

#### [#981](https://github.com/PierreGode/Ragnar/pull/981) — feat(ulfberht): playbook `command` action covers the full installed offensive toolset
*branch `feature/ulfberht-playbook-arsenal`*

- Engagement playbooks' **`command`** action can now invoke **any of the installed offensive tools** (the ~25 Arsenal tools: `sqlmap`, `hydra`, `netexec`, `hashcat`, `john`, `aircrack-ng`/`wifite`/`reaver`, `responder`, `ettercap`, `msfconsole`, `tcpdump`/`tshark`, … on top of the existing nmap/nuclei/nikto/wpscan/enum4linux-ng/busters), not just the short curated list. The allowlist is now the recon set + every offensive tool, **plus every tool the edition actually detects on the image** (merged from `ragnar_edition`), so it covers the full Arsenal and stays in sync as tools are added.
- It remains a **safety** allowlist, not a feature list: steps run **argv-only (never a shell)**, args containing shell metacharacters are rejected, and arbitrary non-tool binaries (`rm`, `dd`, `bash`, a reverse shell) stay **blocked** — the engine runs as root, so that guardrail matters. Offensive tools are all `active` (gated by `enable_attacks`).
- New optional per-step **`timeout`** (10–3600 s, default 900) for long-running tools. Docs note which tools fit the scope-targeted step model vs which need external inputs (cracking/Wi-Fi) or non-interactive args (`msfconsole -q -x …`). Docs: [docs/ulfberht-workflows.md](ulfberht-workflows.md).

#### [#980](https://github.com/PierreGode/Ragnar/pull/980) — feat(ulfberht): data-driven Engagements v2 — uploadable playbooks, advanced actions + terminal fix
*branch `feature/ulfberht-engagements-v2`*

- **Engagements engine is now data-driven.** A playbook is an ordered list of **steps**, each running a catalog **action** (`nmap` / `posture` / `nuclei` / `command` / `report`) with validated params — instead of one hardcoded Python workflow. Four **built-in playbooks** ship: *Scoped Network Assessment*, *Web Application Assessment*, *Full-Port Host & Service Audit*, *SMB / Active Directory Recon*.
- **Operators can author and upload their own `.json` playbooks** from the Engagements tab. They sync to a new **`engagement_playbooks`** folder in the **Files tab** (editable/deletable there — same pattern as Device Console `console_scripts` and Rubber Ducky payloads) and are **validated on load**: an invalid playbook is listed with the reason and cannot run.
- **New `command` action** runs an **allowlisted** tool (nmap, masscan, dig, whois, whatweb, nbtscan, snmpwalk, nuclei, nikto, enum4linux-ng, sslscan, wpscan, gobuster/ffuf/feroxbuster…) with **validated argv — no shell, no metacharacters**. Active tools and any `"active": true` step stay **double-gated by `enable_attacks`**, like the assessment phase. Scope-confined placeholders: `{scope}` `{host}` `{hosts}` `{ports}` `{web_urls}`.
- **Engagements UI**: a Playbook library (built-in + custom, source badges, step/phase chips, step counts), **Upload .json**, delete custom, selected-playbook step preview, and a format-help panel; findings now render `critical`/`info` severities. Engine + UI stay **marker-gated** to the official Ulfberht image.
- **Web Terminal fix (root cause + hardening).** On a Kali/Debian base the terminal's `/terminal` Socket.IO namespace silently failed — a **blank, unresponsive pane** — because the apt `python3-flask-socketio` is **5.6.0**, which crashes on Flask 3.1+ when the connect handler touches the session (`AttributeError: property 'session' of 'RequestContext' object has no setter`); the dashboard's default namespace survived because it never reads the session. `install_ragnar.sh` and `update_ragnar.sh` now **ensure flask-socketio ≥ 5.6.1** (the apt build has no dist-info RECORD, so it's installed alongside with `--ignore-installed`, which wins on the import path); `requirements.txt` bumped to match. Separately, `initTerminal()` is hardened so the pane can **never sit silently blank** again: `fit()` is retried until the pane is laid out (the xterm-in-hidden-container 0-column bug), connect/disconnect/error states are surfaced, and a connect watchdog reports a stuck namespace. New endpoints: `POST`/`DELETE /api/ulfberht/playbooks` + an action catalog in the list payload. Docs: [docs/ulfberht-workflows.md](ulfberht-workflows.md).

#### fix(sdr): make the ESP-SDR pilot-tone trim robust on a busy 2.4 GHz band
*branch `fix/esp-pilot-tone-baseline`*

- Follow-up hardening of the HackRF pilot-tone crystal trim. On a congested band the first cut could **lock onto ambient Wi-Fi instead of the pilot and apply a wrong-sign trim** (e.g. +50 kHz where −50 was correct — worse than uncalibrated), because the default pilot sat at **2437 MHz = Wi-Fi ch6 centre** and a single max-hold caught passing Wi-Fi/BLE bursts. Now the calibration (1) measures the ESP **twice — tone off then on — and differences them**, cancelling the ESP's fixed internal spurs and any static ambient; (2) uses a **frame average** per measurement, not max-hold, so the continuous CW pilot stays up while bursty Wi-Fi/BLE averages down; and (3) defaults the pilot to **2480 MHz** (above ch1/6/11, clear of the ESP's spurs). Result on hardware: a correct one-step lock to ≈ −52 kHz / −21 ppm, repeatable within a few kHz, no sign flips. Also re-probe the HackRF once if `hackrf_info` glitches right after a transmit. `rf_mhz` / `tx_vga` remain overridable; default TX-VGA raised to 40. `esp_sdr --selftest` 23/23 (new baseline-difference check proving a raw max-hold would mis-lock an ambient hump while the differenced measurement isolates the pilot), `sdr_spectrum --selftest` 33/33.

#### feat(sdr): ESP-SDR crystal trim via a HackRF pilot tone
*branch `feature/esp-hackrf-pilot-tone-cal`*

- The ESP-SDR's **vs HackRF** frequency trim now works by having the HackRF **briefly transmit a low-power CW pilot tone** (2437.0 MHz by default) that the TCXO-less ESP locks its crystal onto. Keying on one strong, known carrier makes it **immune to the ESP's internal spurs** — which defeated the old passive band-shape cross-correlation (it measured ≈0 correlation on real hardware and never produced a trim). On the bench it converges to a **sub-ppm residual (a few kHz) in one step** at ~34 dB tone SNR. The UI confirms before transmitting and shows the detected SNR; keep the two radios a few cm apart. New `sdr_spectrum.transmit_tone` / `tx_tone_stop` (loops a seamless cs8 IQ buffer through `hackrf_transfer -t … -R`, PA off, modest TX-VGA) and `esp_sdr.calibrate_vs_tone`; route `POST /api/net/esp/trim {"tone":1[,"rf_mhz":M,"tx_vga":G]}` (legacy passive `{"hackrf":1}` kept as a fallback). Fixed the FOFS correction **sign** for this firmware (`+FOFS` raises the LO → trim is `fofs + offset`; the old sign diverged). `sdr_spectrum --selftest` 33/33, `esp_sdr --selftest` green (new pure tone-IQ + tone-offset checks). Validated end-to-end on a HackRF One + ESP32-S3. Docs: [RF Waterfall → Frequency trim](rf-waterfall.md).

#### [#978](https://github.com/PierreGode/Ragnar/pull/978) — feat(net): MikroTik Switch & Router Guard v3 — SMB1 SessionSetupAndX + web-mgmt body-length (Oct 2026 audit)
*branch `feature/mikrotik-guard-v3`*

- **MikroTik Guard v3** ports the two new codes from the standalone `mikrotikwatch` October 2026 audit into the in-app guard (`_mikrotik_analyze`), both detection-only on the per-packet capture model:
  - **`MTK-022` (CVE-2026-56719 + CVE-2026-89028)** — the pre-auth **SMB1 SessionSetupAndX** crafted `uniPwdLen`. One code for both CVEs: the password-length fields claim more than the frame's own `ByteCount` (`CWE-191` length-arithmetic under-flow, 89028) or reach past the bytes the frame carries (`CWE-125` out-of-bounds read, 56719). The handler runs *before* credential validation (PR:N), and the tap sees the crafted frame but never which way the daemon's handler then broke, so the structural relations are reported as flags and a malformation that is **not** the `uniPwdLen` shape is filed under the generic `MTK-002`. The under-flow relation is declared-vs-declared (it survives a snaplen-truncated segment); the over-read relation is suppressed when the single segment did not carry the whole frame — no false positive on a legitimately long request the capture cut short.
  - **`MTK-023` (CVE-2026-84411, CVSS 9.8, unauthenticated root)** — the web-management **HTTP body-length under-flow**, reported as a **structural class, not a CVE-exact signature**, because MikroTik and CISA (ICSA-26-272-06) withheld the function, path and corruption primitive. It reads the **raw** request header block (a negative `Content-Length` is otherwise clamped away before any consumer sees it) and flags the bounded set of body-length lies `CWE-191` permits — negative / non-numeric / over-64-bit / absurd / conflicting `Content-Length`, `Content-Length` with `Transfer-Encoding: chunked`, or a non-hex / runaway chunk size — at **medium confidence by construction**, and raises a version-screen **posture** from MNDP alone (every RouterOS 6.x and 7.x below 7.24). The delivered-vs-declared case needs a flow-close signal the per-packet model does not carry and is omitted.
- **Two further v3 CVEs are routed, not duplicated here:** the **xt_tls SNI `host_name` over-read** (CVE-2026-52346 → **TLS Watch**) and the **labelled-VPN MP_REACH NLRI** under-flow (CVE-2026-93345 → **BGP Path Watch**), each handled where the decoder already lives. `MTK-C02` / `MTK-C03` remain deferred (cross-flow / cross-time correlations; `MTK-C02` also needs the unported `MTK-018`).
- **CVE index +3 named / +3 detected → 399 named / 339 detected.** CVE-2026-56719, CVE-2026-89028 and CVE-2026-84411 all attribute to **MikroTik Guard** (all 2026, so the 2026 tally is 52 → 55); context (51) unchanged. CREDITS.md / README.md counts synced.
- **Self-test:** the `mikrotik_guard` suite grows **27 → 46** scenarios — MTK-022 well-formed / minimal-crafted / under-flow-only / not-`uniPwdLen`→`MTK-002` / WordCount-12 gate / snaplen-truncation-no-FP, and MTK-023 six malformation cases + a well-formed FP guard + the MNDP version posture + a patched-version negative + registry wiring. Aggregate `do_routing_selftest` **59 suites**, all green.
- **Visibility matrix refresh.** The *Module visibility matrix* reference graphic (OSI layer × vantage tier) is updated to the current module set — the full image (`web/images/osi/matrix_full.jpg`), all seven per-layer bands (`matrix_l1…l7.jpg`) re-sliced from it, and the docs copy (`docs/ragnar_osi_visibility_matrix.jpg`); image cache-bust bumped to `?v=20261018-mikrotik-v3`.
- **Docs:** [nettools.md › MikroTik Guard](nettools.md#mikrotik-switch-and-router-guard), [nettools.md › Module visibility matrix](nettools.md#module-visibility-matrix).
- *Note: PR number is a prediction. This branch and `feature/tls-watch-v9` both branch off `main`; whichever merges second will need a trivial reconcile on `docs/releases.md` and the CVE-count lines in `README.md` / `docs/CREDITS.md`.*

### 2026-10-17

#### [#977](https://github.com/PierreGode/Ragnar/pull/977) — feat(net): BGP Pathwatch v7 — CVE-2026-93345 labelled-VPN NLRI (passive tap)
*branch `feature/bgp-pathwatch-v7`*

- **BGP Pathwatch v7** updates the vendored passive-tap tier (`python/bgp_pathwatch/`) with **CVE-2026-93345** — a MikroTik RouterOS labelled-VPN NLRI out-of-bounds read (CWE-1284). `PW-BGP-013` fires on a labelled-VPN `MP_REACH_NLRI` (SAFI 128/129, VPNv4/VPNv6) whose prefix-length octet is below the structural minimum for the family — the RouterOS NLRI iterator reads past it — and `PW-BGP-014` is the post-trigger confirmation, the correlated BGP session drop that says the plane crashed. The parser-CVE tier is now **15 detectors / 14 codes** (was 14 / 12).
- Consistent with the v6 scope (vendored tiers + offline self-tests; live capture adapters/routes remain a planned follow-up): only `bgpcve.py`, `bgptap.py` and `taptest.py` changed — the `bgp.py` / `bgpsec.py` / `bgpsrte.py` / `iptrie.py` modules and the `bgpsectest.py` / `srtetest.py` suites are byte-identical to v6.
- **CVE index +1 context → 396 named / 336 detected.** CVE-2026-93345 is named as **context** in the in-app `do_bgp_watch` malformed-attribute advisory; `python/bgp_pathwatch/` stays excluded from `gen_cve_list` (so the tier's test corpus can't inflate the count), and the byte-level detection lives in the offline tap. CREDITS.md / README.md synced.
- **Self-test:** the `bgp_tap` suite grows **57 → 74** scenarios (the CVE-2026-93345 trigger / boundary / PW-BGP-014 correlation / dual-stack / no-false-positive cases); `bgpsec` (47) and `bgp_srte` (65) unchanged — **186 offline tier checks**. Aggregate `do_routing_selftest` **59 suites**, all green.
- **Docs:** [nettools.md › BGP Pathwatch tiers](nettools.md).

#### [#975](https://github.com/PierreGode/Ragnar/pull/975) — fix(boot): unblock radios at every boot (rfkill) — both images
*branch `fix/rfkill-boot-unblock`*

- A freshly flashed image could come up with Wi-Fi/Bluetooth **soft-blocked by rfkill** (the install-time unblock doesn't carry through a chroot image build, and the udev rule didn't reliably catch the built-in radios at cold boot). Now `ragnar.service` runs `ExecStartPre=-/bin/sh -c 'rfkill unblock all …'` **every boot**, so radios are unblocked before Ragnar starts — on **both** the standard and Ulfberht images (both bake `ragnar.service`).
- `scripts/ragnar-firstboot.sh` also unblocks on first boot (belt-and-braces; previously only mentioned in a comment), and `update_ragnar.sh` Step 6.62 unblocks so already-deployed boxes heal on update. The existing `99-ragnar-rfkill.rules` udev rule (hot-plugged dongles) is unchanged.

#### [#974](https://github.com/PierreGode/Ragnar/pull/974) — feat(ulfberht): Engagements workflow engine + Arsenal (coordinated security workflows)
*branch `feature/ulfberht-engagements`*

- **New: the Ulfberht Engagements engine** — the professional/educational differentiator. `ulfberht_engine.py` runs **playbooks** that chain **discovery → diagnostics → assessment → reporting** over one scope into one **NIST SP 800-115-aligned** report, instead of a drawer of tools. Flagship playbook **Scoped Network Assessment**: `nmap` host/service sweep (XML-parsed) → passive posture analysis (cleartext/legacy/exposed services mapped to CWE / MITRE ATT&CK) → optional active validation (`nuclei` on web services) → report (in-tab + downloadable Markdown).
- **Image-only (marker-gated).** Engine, the new **⚔️ Engagements** tab, and the **Arsenal** panel (detected offensive tools, on the Pentest tab) only appear when the `/etc/ragnar-edition` marker is present — i.e. the official Ulfberht image. Standard image / stock Kali see nothing; the API returns `enabled:false` / `403`.
- **Safety:** scope entered once and enforced across phases; discovery + diagnostics are passive and always allowed; the **assessment** phase is double-gated (operator opt-in **and** the server `enable_attacks` flag) or it's skipped and the report says so. Runs in a background thread with per-tool timeouts.
- **API:** `/api/ulfberht/playbooks`, `POST /api/ulfberht/run`, `/api/ulfberht/run/<id>`, `/api/ulfberht/report/<id>` (all marker-gated). **UI:** Engagements tab (playbook + scope + live phase/finding stream + report view/download), mobile-friendly; `ragnar_modern.js` cache-bust → `?v=20261017-ulfberht-engage`. **Docs:** new [Ulfberht Engagements](ulfberht-workflows.md), linked from [Ragnar OS Ulfberht](ragnar-os-ulfberht.md).

#### [#973](https://github.com/PierreGode/Ragnar/pull/973) — fix(os): gate Ulfberht capabilities on the official image marker, not the Kali base
*branch `fix/ulfberht-image-marker-gate`*

- **Corrects the edition gate.** The extended Ulfberht capabilities must belong to the **official Ragnar OS Ulfberht image only** — not to any Kali box. `ragnar_edition.py` now keys off a **build-time marker** (`/etc/ragnar-edition`, written exclusively by the RagnarOS `ulfberht/` image build, never by `install_ragnar.sh`) instead of `ID=kali`. So a user who merely `git clone`s Ragnar onto their own Kali install gets **standard** behaviour — being Kali-based is deliberately no longer sufficient.
- `GET /api/edition` now returns `is_ulfberht` (with `is_security_distro` kept as an alias meaning "is the official edition image"); the System-tab card only appears when the marker is present. The `install_ragnar.sh` `kali` package-manager recognition from #972 stays (it's just apt detection, not a capability gate). **Docs** updated to describe marker-gating. Image build writes the marker (RagnarOS repo).
*branch `feature/ragnar-os-ulfberht`*

- **New image edition: Ragnar OS Ulfberht** — the Ragnar appliance built on a **Kali Linux Raspberry Pi arm64 base** instead of Raspberry Pi OS Lite, for authorized security testing. Deliberately **not** branded "Kali" (trademark); credited as derived from Kali in the docs. Build pipeline lives in the private `PierreGode/RagnarOS` repo under `ulfberht/` and publishes to the public Releases on an `os-ulfberht-v*` tag; the standard pi-gen image is untouched. See [Ragnar OS Ulfberht](ragnar-os-ulfberht.md).
- **Why Kali:** its RPi kernel ships **Nexmon** (`brcmfmac-nexmon-dkms` + `firmware-nexmon`) so the Pi's **onboard** Wi-Fi does monitor mode + frame injection with no USB adapter (chipset-dependent; Pi 5 restored in Kali 2025.3), plus the full offensive toolset in-repo. Same arm64 Pi coverage as the standard image (Pi 5 / 4 / 3 / Zero 2 W / CM4-5); ARMv6 boards (Pi 1 / original Zero) are out, as Kali dropped ARMel.
- **"Hidden switch" — edition auto-detect.** New `ragnar_edition.py` (pure stdlib, never raises) reads `/etc/os-release` and reports the base/edition at `GET /api/edition`. On a standard Raspberry Pi OS build it returns `edition=standard` and **nothing in the UI changes**. On the Kali (Ulfberht) base the **System** tab reveals an edition card: the Ulfberht badge, Nexmon onboard-Wi-Fi status, and the offensive tools detected on `PATH` as reference chips. Purely additive and gated — a standard box never sees it.
- **Installer:** `install_ragnar.sh` now recognizes `ID=kali` as Debian-family (shares the apt branch); it already fell through to apt, so this is a clean, explicit addition. `update_ragnar.sh` is already pure-apt, so deployed boxes heal unchanged.
- **UI:** System-tab edition card (mobile-friendly, hidden by default); `ragnar_modern.js` cache-bust → `?v=20261017-ulfberht`. **Docs:** new [Ragnar OS Ulfberht](ragnar-os-ulfberht.md), linked from README.

#### [#971](https://github.com/PierreGode/Ragnar/pull/971) — feat(net): Arista Switch & Router Guard v4 — vendored EOS CVE engine (17 CVEs, 29 codes)
*branch `feature/arista-guard-v4`*

- **Arista Guard v4** moves the in-app EOS switch/router guard onto a **vendored engine** (`python/aristaguard.py`, self-contained stdlib; scapy only on its own live path) driven by the existing `do_arista_guard` adapter — it captures LLDP / RADIUS-EAPOL / SSH / gNMI-gNOI / CVX / VXLAN / IPsec via `tcpdump`→pcap and replays raw Ethernet frames through `AristaEngine.handle_frame`, the same vendored-engine shape as APC / Liebert / RADIUS / RIP / PIM. Replaces the hand-written v3 classifier; the route (`GET /api/net/arista-guard`), the L7 card and the shared guard rendering are unchanged.
- **17 tracked EOS CVEs across 29 finding codes** in three classes — `AG-0xx` POSTURE (version/platform screen, "verify this device"), `AG-1xx` EXPOSURE (enabling condition visible), `AG-2xx` ATTACK (exploitation primitive on the wire). New over v3: CloudEOS SFE (CVE-2023-24545 / CVE-2023-24513), supervisor-redundancy privesc exposure (CVE-2023-24509, `detect=none`), the **actively-exploited** tunnel-decapsulation type-confusion (CVE-2026-7473, carried below the 6.5 CVSS floor by the exploited override), untagged-traffic-policy bypass (CVE-2024-9448), cross-VLAN L2 leak (CVE-2024-11185), OSPFv3 CPU exhaustion (CVE-2025-8872), 802.1X multi-auth bypass (CVE-2024-6858), IPsec dataplane halt (CVE-2025-8873) and OpenSSH CVE-2024-6409.
- **BlastRADIUS (CVE-2024-3596) now scoped to Arista hardware.** The `AG-101/102/110/201/212/213/214` RADIUS engine is retained but fires only when a RADIUS endpoint is an Arista device learned passively from an LLDP management-address TLV — completing the migration flagged when [RADIUS Watch](nettools.md#radius-watch) took over the vendor-neutral coverage, so the two detectors no longer double-fire on non-Arista RADIUS traffic.
- **Passive by construction:** no socket, subprocess or injector in the engine, enforced by an AST guard in its own self-test (and, for standalone use, systemd `RestrictAddressFamilies` / `IPAddressDeny` sandboxing). Six further CVEs are **quarantined** in-module (unconfirmed advisory / no sourceable CVSS) so they can never be silently promoted, and are excluded from the CVE index via `IGNORED_CVES`.
- **CVE index +12 named / +13 detected → 395 named, 336 detected** (CVE-1999-0113 → CVE-2026-102019); `gen_cve_list` gains the three `python/aristaguard*.py` owners; CREDITS.md / README.md counts synced.
- **Self-test:** `arista_guard` now runs the vendored engine's own **682-check** offline suite (catalog / version screening / parsers / posture / RADIUS / tunnel / VLAN / dot1x / OSPFv3 / BlastRADIUS fixes / IPv6 extension headers / passive-invariant AST guard) plus the in-app adapter (finding mapping, catalog, empty-capture, a Scapy LLDP→`AG-001` pcap end-to-end leg). Aggregate `do_routing_selftest` **59 suites**, all green.
- **Docs:** [nettools.md › Arista Guard](nettools.md#arista-guard).

#### [#970](https://github.com/PierreGode/Ragnar/pull/970) — feat(net): RIP Watch — passive RIP/RIPng routing-security scanner (4th IGP)
*branch `feature/rip-watch`*

- **New passive watcher: RIP / RIPng** — the 4th in-app IGP alongside OSPF, IS-IS and EIGRP. Covers **RIP** (RFC 2453, UDP/520, IPv4) and **RIPng** (RFC 2080, UDP/521, IPv6); detection-only, never transmits. The engine is vendored verbatim at `python/ripwatch.py` (self-contained stdlib; scapy only on its own live path, which the adapter does not use — it captures via tcpdump→pcap like the other in-app watchers and feeds raw frames to `Ripwatch.feed_frame`). New in-app adapter `do_rip_watch` / `do_rip_baseline` in `network_diagnostics.py` with a persisted learn-then-arm baseline (`data/rip_watch.json`).
- **25 finding codes** across three numeric bands: posture `RIP-001..009` (unauthenticated / cleartext simple-password / dated keyed-MD5 / downgrade / asymmetry / RIPv1 / RIPng-native / RIPng-under-IPsec), abuse `RIP-101..109` (rogue-responder, route injection, metric-undercut hijack, default-route injection, metric-16 poison storm, RIPng off-link, full-table recon, unicast-targeted injection, RIPv1-auth-bypass), structural `RIP-120..126` (malformed-overrun, must-be-zero, invalid command, out-of-range metric, >25-RTE, malformed auth, version anomaly). Verdicts reuse the IGP-sibling vocabulary (`injection` / `rogue` / `hijack` / `storm` / `anomaly` / `weak-auth` / `clean` / `learning`), so no new token needed registering in the webapp/JS verdict sets.
- **+5 CVEs** (all riding the structural/abuse engine, `stpwatch`/`modbuswatch` shape — no per-CVE signatures): **CVE-2026-102019** (Junos/Junos Evolved rpd), **CVE-2013-3470** (Cisco IOS XR) and **CVE-2012-4091** (Cisco NX-OS) are malformed-RIP crashes caught by **RIP-120** (an RTE count/length that overruns the datagram); **CVE-2006-2223** (Quagga ripd table leak via Request) → **RIP-107**; **CVE-2006-2224** (Quagga ripd RIPv1-Response auth-bypass) → **RIP-109**. **CVE-2017-12992** (tcpdump's own RIPng-parser over-read) is deliberately **not** detected — a decoder flaw, nothing on the wire — and recorded as such.
- **Dual-stack by protocol pairing:** v4 codes cover RIP, v6 codes cover RIPng; every abuse rule exists on both planes. Auth-posture codes are RIPv2-only (RIPng has no in-band auth) and the off-link code is RIPng-only. Capture filter `(ip and udp port 520) or (udp port 521) or (ip6 and ip6[6] ∈ EH-set)` — the Ragnar-optimized superset kept over upstream's bare `or ip6` (Pi-friendly), same shape as TLS/Modbus Watch; the software UDP/521 gate decides RIPng after a bounded extension-header walk. (The RADSec / Modbus-Security TLS transports are TLS Watch's job; this is the RIP protocol itself.)
- **UI:** new RIP Watch card in the L3 Network tab (scan + "Trust current"), verdict banner, findings table with CVE attribution, sources/prefixes lists; L3 layer-button count 15 → 16; `ragnar_modern.js` cache-bust bumped. **Self-test:** new `rip` suite, **20 scenarios** (parser round-trip, posture, injection/hijack/default/storm/recon, structural malformed-overrun + CVE map, RIPng native/off-link, dual-stack parity, clean-no-abuse, the learn-then-arm adapter cycle + JSON-safe baseline, and a Scapy pcap end-to-end leg). Aggregate `do_routing_selftest` **59 suites**, all green.
- **Live-validated** in a sealed netns: real RIPv2 Responses replayed with `tcpreplay` over UDP/520 in two bursts — the first learns + arms the baseline, the second injects a new prefix from a learned source → **RIP-102** off the real `_rip_capture` tcpdump path, verdict `injection`.
- **Docs:** [nettools.md › RIP Watch](nettools.md#rip-watch).

#### [#969](https://github.com/PierreGode/Ragnar/pull/969) — feat(net): PIM/MSDP Watch (new) + IGMP Watch v5 (package) + OSI visibility matrix refresh
*branch `feature/pim-msdp-igmp-v5`*

- **New passive watcher: PIM / MSDP** — the multicast routing control plane. Covers PIM-SM (RFC 7761), PIM-DM (RFC 3973), BiDir (RFC 5015), SSM (RFC 4607), RP discovery via BSR (RFC 5059) / Cisco Auto-RP (UDP/496) / Embedded-RP (RFC 3956) / Anycast-RP (RFC 4610), and inter-domain MSDP (RFC 3618, TCP/639). Rides IP proto 103, multicast in the clear (`224.0.0.13` / `ff02::d`) with no auth beyond optional IPsec AH. Flags **attack** (forged Hello DR-hijack, rogue Candidate-RP/BSR, PIM Register & MSDP SA injection, Assert contention, Join/Prune/SA floods) and **posture/structural** (IPsec-AH protection loss, SSM-range violations, Embedded-RP/Auto-RP anomalies, bad-checksum/truncated/malformed messages). **88 codes** (37 posture + 51 attack), **no CVEs** (protocol-abuse engine, not a version scanner). RPF (a router-internal RIB decision) is covered by three observable heuristics (`PMW-060`/`PMW-081`/`PMW-068`), never guessed at. Engine vendored verbatim at `python/pimwatch.py` (self-contained stdlib; scapy only on its own live path) + `python/pimwatch_fixtures.py` / `python/pimwatch_selftest.py`; new `do_pim_watch` adapter in `network_diagnostics.py` via a `python/`-on-`sys.path` guard, using the engine's in-capture learn-then-arm (no persisted baseline). Verdicts map attack→`attack`, warn/critical posture→`anomaly` (existing tokens). **Dual-stack by protocol pairing:** PIM is v4+v6 (extension-header chains walked); Auto-RP + MSDP are IPv4-only (their v6 equivalents are Embedded-RP and Anycast-RP, on the PIM side). Route `GET /api/net/pim-watch`; UI card in the L3 tab (count 14→15); new `pim` self-test suite (8 scenarios incl. the vendored engine's own 179-check suite + a Scapy pcap e2e leg). Live-validated in a sealed netns (bad-checksum PIM replay → `PMW-003` off the real tcpdump path).
- **IGMP Watch v5** — the standalone `igmpwatch/` package (invoked `python3 -m igmpwatch`; sibling to the in-app `do_igmp_watch`) updated to v5: restructured pipeline (new `main.py` / `models.py` / `alerting.py`, `alert.py` removed), expanded flood/anomaly/recon/policy/posture detector matrix, and the same three IGMP/MLD CVEs the in-app watcher already detects (`CVE-2019-5608` / `CVE-2025-50681` / `CVE-2026-53275` → `IGMPW-003/001/002`). **No CVE-index change** — `gen_cve_list` gains an `igmpwatch/` → *IGMP / MLD Watch* owner so the package's CVE strings dedupe to the existing owner rather than double-count. Self-test **123/123** (a scapy-version compatibility fix in the harness: v3 report/query builders now carry the `IGMPv3()` base layer that supplies the type byte on current scapy, where a bare `IGMPv3mr(...)` serialized type `0x00`). Docs refreshed at [docs/igmpwatch.md](igmpwatch.md).
- **OSI visibility matrix refreshed** — `web/images/osi/matrix_full.jpg` replaced with the current module set (now including RADIUS at L7 and RIP + PIM/MSDP at L3), and the seven per-layer band crops (`matrix_l1…l7.jpg`) regenerated from it; matrix cache-bust bumped across all 16 references.
- Aggregate `do_routing_selftest` **58 suites**, all green.

### 2026-10-16

#### [#968](https://github.com/PierreGode/Ragnar/pull/968) — feat(net): RADIUS Watch — passive RADIUS/EAP scanner (BlastRADIUS + FreeRADIUS CVEs)
*branch `feature/radius-watch`*

- **New passive watcher: RADIUS / EAP** — the dedicated, vendor-neutral RADIUS protocol detector (RFC 2865; auth UDP 1812/1645, acct 1813/1646, CoA 3799). It **takes over the Blast-RADIUS (`CVE-2024-3596`) engine** that previously lived un-gated and suite-wide in Arista Guard's `rule_radius` (the 7 migrated codes keep their digits: `AG-101→RDW-101` … `AG-214→RDW-214`) and adds RADIUS/EAP auth posture plus the FreeRADIUS CVEs with a deterministic wire shape. **Direction is decided by the RADIUS code, not the port** — fixing the `1812→1812` proxy blind spot where aristaguard read every response as a request (and missed injected Proxy-State). Detection-only, **no baseline** (each capture is self-contained); attribute values never enter a finding (digests/lengths/booleans only). Engine vendored verbatim at `python/radiuswatch.py` (self-contained stdlib + pure-Python EC math — no new dependency), driven by a new `do_radius_watch` adapter in `network_diagnostics.py` via a `python/`-on-`sys.path` import guard.
- **19 codes:** 8 exposure (`RDW-101/102/110` cleartext / no-Message-Authenticator / unauthenticated-response, `RDW-120/121/122` PAP / CHAP / weak-EAP, `RDW-124` CoA-without-M-A, `RDW-125` RadSec-pair-cleartext) scoped by `known_infra`; 11 attack (`RDW-201` forgery / `RDW-212` Proxy-State injection / `RDW-213` malformed Reply-Message / `RDW-214` opaque VSA exfil, and the FreeRADIUS shapes `RDW-215`–`RDW-221`) never scoped. `RDW-123`/`RDW-202` retired, never reused. Verdicts map ATTACK→`attack` (critical) and EXPOSURE→`weak-auth`, both existing tokens.
- **+8 CVEs detected** (the FreeRADIUS wire shapes; `CVE-2024-3596` already counted via Arista Guard): WiMAX VSA overflow `CVE-2017-10979`/`-10984`, zero-length concat `CVE-2017-10985`, EAP-pwd Dragonblood `CVE-2019-11234`/`-11235`, EAP-SIM unknown-attr `CVE-2022-41860`, Ascend abinary overflow `CVE-2022-41861`, short Ascend secret `CVE-2017-10978`. **+10 CVEs context** — the triaged/deferred set (`DEFERRED_CVES`): the six FreeRADIUS DHCP-decoder CVEs (`CVE-2017-10980/81/82/83/86/87`, UDP 67 not the RADIUS wire), three EAP-pwd side channels (`CVE-2019-17185`/`-13456`, `CVE-2022-41859`) and a logrotate priv-esc (`CVE-2019-10143`). `gen_cve_list` gains `python/radiuswatch.py` as an owner and a `DEFERRED_CVES`-span rule so the deferred set counts as context, never detected.
- **RadSec boundary:** TLS/DTLS on 2083 and RADIUS/1.1 ALPN stay TLS Watch's job; RADIUS Watch records only RadSec *presence* and flags a pair that also speaks cleartext (`RDW-125`). Capture BPF admits the RADIUS/CoA/RadSec ports + IPv6 behind an extension header + VLAN.
- **UI:** new RADIUS Watch card in the L7 Application tab (next to SNMP), verdict banner + findings table with CVE attribution; L7 layer-button count 29 → 30; `ragnar_modern.js` cache-bust bumped. **Self-test:** new `radius` suite (10 scenarios — no-M-A, PAP, Blast-RADIUS forgery, malformed Reply-Message, code-not-port direction, clean, catalog/deferred split, the vendored module's own 605-check suite, and a Scapy pcap e2e leg). Aggregate `do_routing_selftest` **57 suites**, all green.
- **Live-validated** in a sealed netns: a Blast-RADIUS `Proxy-State` collision-block frame replayed with `tcpreplay` is caught as `RDW-201` off the real `do_radius_watch` tcpdump capture path, verdict `attack`.
- **Migration note:** Arista Guard still also detects `CVE-2024-3596` until its `rule_radius` is retired in a follow-up (the module's documented next step); Arista Guard keeps its EOS-specific CVEs. **Docs:** [nettools.md › RADIUS Watch](nettools.md#radius-watch).

#### [#963](https://github.com/PierreGode/Ragnar/pull/963) — feat(net): TLS Watch v8 — DTLS/RadSec decode + RadSec/Modbus-Security service labels
*branch `feature/tls-watch-v8`*

- **DTLS handshake decode (new in v8).** The in-app passive observer now decodes DTLS on the DTLS port (**UDP/2083**, RadSec over DTLS, RFC 7360): `DTLSPlaintext` records are walked (a declared length overrunning the datagram is rejected, never trusted), handshake fragments are reassembled per `message_seq` (out-of-order, overlapping and whole-flight retransmits tolerated — each message yielded once), the `HelloVerifyRequest` cookie is stripped, and the ClientHello / ServerHello / Certificate run through the **same** parser as TLS. JA4 gets proto **`d`**; cipher/version checks and (for **DTLS 1.2**, whose certificate is cleartext) the `cert_*` findings apply unchanged. DTLS's **inverted** version numbering (`0xfefd`=DTLS 1.2, `0xfefc`=DTLS 1.3, lower is newer) is mapped to each version's TLS equivalent before any ordering/legacy comparison, so DTLS 1.0 is no longer waved through a raw `< TLS 1.2` test. The record-layer **volume** detectors (alert flood, Heartbleed, short record, SWEET32 and D(HE)at accounting) stay TLS-over-TCP only, as upstream — datagram transport has its own retransmission/replay model their accounting does not transfer to unexamined.
- **Service-port labels (new in v8).** A flow whose server-side port is a known secure-transport port now carries a `service` tag — **`radsec`** (TCP/2083 RFC 6614, UDP/2083 RFC 7360) or **`modbus-security`** (TCP/802, "mbaps") — surfaced as a badge in the session table and added to the capture set. TLS 1.2+ / mutual-TLS is mandated on both, so a legacy version there raises the existing `*_legacy_version` findings; cleartext Modbus posture stays Modbus Watch's job (MBW-041/042), not duplicated. **No new CVEs** — the 11 named TLS/QUIC CVEs and the CVE index are unchanged.
- **Capture:** `TLS_TCP_PORTS` gains 2083 + 802; the UDP capture set gains 2083 for DTLS, kept **even with `--no-quic`** (which only drops QUIC). The IPv6 extension-header admission clause (v5) is unchanged.
- **UI:** the TLS Watch session table shows the DTLS handshake count, colours the `dtls` proto, renders DTLS version names, and shows the `radsec` / `modbus-security` service badge (mobile-safe; `ragnar_modern.js` cache-bust bumped).
- **Self-test:** `tls_watch.selftest()` → **135 checks** (DTLS service labels + version-equiv ordering + record/fragment reassembly + cookie strip, and a full DTLS/RadSec datagram round-trip through `parse_pcap` asserting proto `dtls`, JA4 `d…`, `service=radsec` and a cleartext DTLS 1.2 certificate). Aggregate `do_routing_selftest` 56 suites, all green.
- **Live-validated** in a sealed netns: a real DTLS 1.2 RadSec handshake replayed with `tcpreplay` over UDP/2083 is decoded by the real `do_tls_watch` tcpdump capture path — proto `dtls`, `ja4=dd2d…`, `service=radsec`, SNI + cleartext certificate recovered.
- **Security (CodeQL CWE-78, `py/command-line-injection`):** the WiFi threat-sweep endpoint (`/api/network/threat-sweep`) now derives its scan interface from the system's live interface list rather than from the request string. The caller-supplied `interface` value is only ever *compared* against that trusted list, never assigned to the name handed to `subprocess` — so the `iface` command argument can no longer carry request taint. The prior allowlist-membership + regex guard was already sound in practice, but the request-tainted value still reached the `nmcli`/`iw` argument in CodeQL's model; selecting the matched name from the trusted list severs the flow at the source. Behaviour is unchanged (same interface accepted).
- **Docs:** [nettools.md › TLS Watch](nettools.md#tls-watch) (DTLS/RadSec + service-label sections).

#### [#962](https://github.com/PierreGode/Ragnar/pull/962) — feat(net): Modbus Watch v2 — MBW-042 cleartext-without-secure-peer posture + dual-stack re-vendor
*branch `feature/modbus-watch-v2`*

- **Re-vendored the Solarflere `modbuswatch` package to v2** (`python/modbuswatch/` — `findings.py` +67, `sensor.py` +14, `modbuswatch.py`; `parser.py` / `state.py` byte-identical, kept). Bare sibling imports converted to the package's try/except relative-then-bare form (so `findings`/`state` never collide with `dns_doctor_passive`'s same-named modules). **No new CVEs** — the 4 named IDs (CVE-2019-14462/14463, CVE-2024-10918 under MBW-030; CVE-2021-22779 ModiPwn under MBW-011) and the CVE index are unchanged.
- **New code `MBW-042 CLEARTEXT_NO_SECURE_PEER` (info/exposure):** the cleartext-posture floor — after the learning window, any plaintext `502` to a slave for which **no** `802`/TLS session has ever been seen fires **once per (family, slave)**, the "this PLC has no secure-Modbus option in use" inventory. Orthogonal to the abuse/framing codes (a legitimate learned master still exposes the slave); an `802` session seen during learning suppresses it, and a slave later seen on `802` is reported as `MBW-041` instead, never re-reported as `042`. Registry now **12 codes** (3 high / 4 medium / 3 low / **2 info**).
- **Self-test:** `modbus` suite updated to **33 scenarios** — the registry assert bumped to 12/info-2, three new MBW-042 cadence cases (fires once per slave; suppressed once the slave is seen on 802), and the focused abuse/framing/enum + e2e assertions now strip the orthogonal cleartext-posture codes (MBW-040/041/042) so they test the abuse detector in isolation. The capture BPF is unchanged (the Ragnar-optimized `tcp port 502/802 or ip6-with-extension-header` form, kept over v2's broader `or ip6`). Aggregate `do_routing_selftest` 56 suites, all green.
- **Live-validated** in a sealed netns: cleartext Modbus/TCP reads replayed with `tcpreplay` in two bursts spanning the learn window fire **MBW-042** through the real `do_modbus_watch` tcpdump capture path, verdict `exposure`.
- **Docs:** [nettools.md › Modbus Watch](nettools.md#modbus--lorawan-watch) (MBW-042 row + cadence).

### 2026-10-14

#### [#961](https://github.com/PierreGode/Ragnar/pull/961) — fix(net): L2 Data Link layer button count 16 → 18
*branch `fix/net-l2-layer-count`*

- **L2 Data Link tab button** in the Network view now reads **18** (was 16), matching the current L2 module inventory. UI label only — `web/index_modern.html` layer-bar `#net-layer-btn-l2` count span.

#### [#960](https://github.com/PierreGode/Ragnar/pull/960) — feat(net): Cisco Guard v8 — MDT cleartext telemetry, secure-boot + IE-switch + SMB-default-account + egress-block CVEs (+5)
*branch `feature/cisco-guard-v8`*

- **Ported the feasible v8 additions into the in-app `do_cisco_guard`.** CVE index **355 → 360 named, 305 → 310 detected** (+5); Cisco Guard now names 38 CVEs. Self-test **43 → 49 scenarios**.
- **`CG-117 MDT_TELEMETRY_CLEARTEXT` (new, no CVE):** model-driven telemetry (gNMI/gRPC dial-out) running unencrypted. The **definitive** marker is the RFC 9113 §3.4 HTTP/2 connection preface (`PRI * HTTP/2.0…`) — only ever sent for cleartext HTTP/2 with prior knowledge, so it is a statement of fact, not a heuristic; TLS telemetry stays silent (TLS Watch's subject) and the payload is never decoded. BPF now admits the gNMI/gRPC ports 50052 / 57400 / 9339.
- **`CG-008 SECURE_BOOT_ADVISORY_ONLY` (new):** an identified IOS-XE device surfaces the secure-boot bypass (**CVE-2025-20313 / CVE-2025-20314**) as advisory-only INFO — a local/physical vector with no wire signature. The **IE Switch Device Manager** web-UI DoS (**CVE-2025-20327**) folds into `CG-103`/`CG-260`, the **Catalyst 9000 crafted-frame egress block** (**CVE-2025-20311**) into `CG-220`, and the **EOL SB switch default-privileged-account re-enable** (**CVE-2018-15439**, 9.8) into the `CG-113` SMB cluster.
- **Deferred, with reasons:** `CG-222` (802.3 length datum not in tcpdump's IP-onward hex), the IS-IS byte codes (covered by IS-IS Scanner), the SNMP/DHCP byte codes (covered by SNMP Watch / DHCP Guardian + the existing `CG-201/202`), and CVE-2024-20271 / CVE-2024-20314 (no public packet signature, per the module).
- **Fixed a pre-existing #959 CVE-index miscount:** `gen_cve_list` scans **all git-tracked** `.py`/`.js`/`.html`, so once the vendored `python/bgp_pathwatch/` tiers became tracked, their test corpus's parser-CVE strings (CVE-2023-38802 / CVE-2024-44070 / CVE-2024-30395 / …) were counted as live-detected, silently flipping ~13 BGP/SR-MPLS CVEs context→detected (the committed index had stayed at the pre-tracking 305/41 because #959's regen ran before `git add`). `tracked_files()` now excludes `python/bgp_pathwatch/` (self-test-only, no live adapter), restoring those CVEs to their intended **context** classification. Net index after the fix + the v8 CVEs: **360 / 310 / 41** (context unchanged).
- **Self-test:** 6 new v8 scenarios (CG-117 cleartext + TLS-silent negative, CG-008 secure-boot, the three CVE-fold checks). **Live-validated** in a sealed netns: a cleartext HTTP/2 preface on gNMI port 50052 replayed with `tcpreplay` fires `CG-117` through the real `tcpdump` capture path, verdict `exposure`. `gen_cve_list` owns the new IDs under Cisco Guard and labels them.
- **Docs:** [nettools.md › Cisco Guard](nettools.md#cisco-guard) (v8 additions), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md).

#### [#959](https://github.com/PierreGode/Ragnar/pull/959) — feat(net): BGP Pathwatch v6 passive-analysis tiers — BGPsec / SR-Policy-BGP-LS / tap (169 self-test checks)
*branch `feature/bgp-pathwatch-v6`*

- **Vendored the three new passive BGP-message analysis tiers from Pathwatch v6** into `python/bgp_pathwatch/` (isolated subdir — the tiers use bare sibling imports `bgp`/`bgpcve`/… that would otherwise collide in `python/`): the shared v6 collector/codec (`bgp.py` + `iptrie.py`), the parser-CVE walker (`bgpcve.py`, 14 detectors / 12 codes), **BGPsec posture + downgrade** (`bgpsec.py`, RFC 8205 — 20 codes), **SR Policy + BGP-LS** (`bgpsrte.py`, RFC 9830 SAFI 73 + RFC 9552 — 23 codes) and the dual-stack **passive tap** (`bgptap.py`, IPv6 extension-header walk + marker-resync TCP reassembly). All pure-stdlib, receive-only, **no CVEs** (behavioural posture; BGPsec does no signature validation — that would not be passive).
- **Wired their offline suites into the aggregate Detector Self-Test** as three new suites — **`bgp_tap` (57)**, **`bgpsec` (47)**, **`bgp_srte` (65)** = **169 checks** — run in their own interpreter (chdir'd into the vendored dir so the tests' bare imports + source-scan passivity checks resolve). `do_routing_selftest` is now **56 suites, all green**.
- **No CVE-index change** — the tiers carry no CVEs, and `gen_cve_list` scans an explicit file list that excludes the vendored dir; CVE.md regenerates **identical** at **355 named / 305 detected**.
- **Scope:** this is the "new tiers + validate" integration — the tiers ship vendored and self-test-validated; the existing receive-only collector (`bgp_speaker.py`) + OWD / path-asymmetry integration is untouched (no API-breaking rewrite). **Live capture adapters / routes / UI for the new tiers are a planned follow-up.**
- **Docs:** [nettools.md › BGP Collector & Path Asymmetry](nettools.md#bgp-collector--path-asymmetry-control-plane--data-plane) (new "Passive BGP-message analysis tiers (Pathwatch v6)" subsection), Detector Self-Test list.

#### [#958](https://github.com/PierreGode/Ragnar/pull/958) — feat(net): STP/BPDU Watch v2 (31 checks, per-MSTI) + new MRP Watch (MVRP/MMRP/GVRP/GMRP) + visibility matrix
*branch `feature/stp-v2-mrp-watch`*

- **STP/BPDU Watch v2 — full byte-level security decoder.** Replaced the presence-only tcpdump-text watcher with the vendored pure-python engine `python/stpwatch.py`: it decodes 802.1D / RSTP / MSTP (CIST + the MST config-ID **and every 16-octet MSTI record**) and Cisco PVST+/RPVST+ from a **raw pcap**, running **31 checks (STP-001..031)** across six families — root integrity, port policy (BPDU on a declared edge port), rate/DoS, field sanity, topology/MST digest-region, and the **per-MSTI takeover tier** (an attacker inside a legit, correctly-digested region forging a superior regional root / sub-floor priority / zero path cost inside one instance's record). `do_stp_watch` now captures raw frames → `parse_frame` → `Analyzer.process`, maps the findings to a `root-hijack / rogue-bridge / bpdu-flood / topology-change / anomaly` verdict, and learns a v2 baseline (roots, bridges, MST regions, per-MSTI roots) in `data/stp_watch.json`. The old text parser + its regexes were removed. **No CVEs** — BPDUs are unauthenticated by design.
- **New MRP Watch** — a passive monitor for the standards-based dynamic-registration protocols (the VTP siblings): 802.1ak **MVRP** (`0x88F5`) and **MMRP** (`0x88F6`) plus legacy 802.1D **GVRP/GMRP** (LLC-framed). Vendored engine `python/mrpwatch.py`, **21 codes (MRP-001..125)**, **no CVEs**. The capture admits **both** EtherTypes **plus the GARP application block** (a filter on `0x88F5` alone silently drops all MMRP). Flags a **LeaveAll flood** (`MRP-101/103/105/107` HIGH — the standards sibling of the VTP bomb), a **registration burst for never-before-seen VLANs/groups** (`102/104/106/108` — a VLAN-hopping setup signal), and structural/malformed PDUs (`120..125`). New `do_mrp_watch`, `GET /api/net/mrp-watch` (`?known_vlans=` escalates severity, never gates), card + `runMrpWatch`. *(Not* IEC 62439-2 ring-redundancy MRP — this is the VLAN/multicast registration plane.*)*
- **Self-tests:** both suites green. STP grows to **153 scenarios** (the engine's own 151-check tier run out-of-process + a 2-case in-app superior-root leg); MRP adds **69** (the engine's own 65-check tier + a 4-case in-app leg incl. a capture→pcap→engine round-trip). The aggregate `do_routing_selftest` is now **53 suites, all green** (MRP added). **Live-validated** in sealed netns for both: a yersinia-style superior-root BPDU fires `STP-002` → `root-hijack`, and MVRP+MMRP LeaveAll frames fire `MRP-001/002/101` → `attack`, each off the wire through the real `tcpdump` capture path.
- **UI:** STP card rewritten to show the v2 `findings` list (severity-tagged STP-0xx) + a segments table, with an `anomaly` verdict style; new MRP card. Mobile-verified at 390 px. Cache-bust `?v=20261014-stp-v2-mrp`.
- **Visibility matrix:** new master (`docs/ragnar_osi_visibility_matrix.jpg`) with the **STP/BPDU** and **MRP Watch** tiles in L2; `matrix_full` and the L7…L1 web crops re-cut from the new master (band boundaries re-detected), image cache-bust bumped.
- **Docs:** [nettools.md › STP/BPDU Watch](nettools.md#stpbpdu-watch), [nettools.md › MRP Watch](nettools.md#mrp-watch).

#### [#957](https://github.com/PierreGode/Ragnar/pull/957) — feat(wardriving): live Aircraft (ADS-B) count + auto-start with wardriving
*branch `feature/adsb-live-card`*

- **A live Aircraft card** now sits in the Wardriving tab's status row next to WiFi / Bluetooth / Cell / Thread-Zigbee. Its number is the **unique aircraft heard this UTC day** and climbs as the ADS-B radar sees new ones; the sub-line shows how many are **overhead now**, or **radar off** when dump1090 isn't running (ADS-B needs an RTL-SDR, which runs alongside the WiFi wardrive on its own radio).
- Fed by a new cheap `adsb.live_status()` (running / live / today) added to `/api/wardriving/status` — no `lsusb` or type enrichment, safe on the ~2 s status poll.
- **Auto-start ADS-B with wardriving** (opt-in, *Start the ADS-B radar when a wardrive begins* in the Aircraft card). New engine `SESSION_STARTED_HOOKS` (mirrors the finished hooks) fire from every start path (web/CYD/boot); the webapp frees the RTL-SDR from the sub-GHz tools, starts the radar, and auto-stops it when the drive ends — but only a radar it started, never one the operator started by hand, and it never grabs a radar that's already running.
- Complements the ADS-B → Wardrift upload card from [#956](https://github.com/PierreGode/Ragnar/pull/956); same per-UTC-day unique-aircraft log, shown live instead of only at upload.
- **Fix:** the Signal Intelligence nav buttons (ADS-B Radar, Pager, VOR, RF Waterfall) no longer vanish while a radio is in use. They gated on the RTL being *openable* (`rtl/status` `available`), which flips false the moment dump1090 opens the dongle — so starting the ADS-B radar hid the very button that opens it. They now gate on the RTL being physically **present** (`device_present`); the target pages still handle the live device state.

#### [#956](https://github.com/PierreGode/Ragnar/pull/956) — feat(adsb): upload aircraft to Wardrift (Aircraft Watch)
*branch `feature/adsb-wardrift-upload`*

- **ADS-B now feeds Wardrift's Aircraft Watch** (detect 10 different aircraft in a UTC day), wired up like the wardrive upload. The live radar only shows what is overhead now, so `adsb.py` additionally logs every **unique ICAO** heard per UTC day to `data/adsb/day_YYYYMMDD.jsonl` (one row per aircraft, plus one enrichment row when a callsign is first decoded), pruned after 21 days.
- **Same account, same endpoint.** The radar page's new **Wardrift Aircraft Watch** card uploads the day as an **SBS/BaseStation** log (`# timezone=UTC` header, one `MSG` row per aircraft — type 3/1/8 by the fields present) to the same signed-in `/v1/wardrive/logs` the wardrive route uses. Wardrift auto-detects the format, credits eligible aircraft (ICAO + observation time; **no receiver GPS needed**) and makes **no** ground route. Each ICAO counts once per account per UTC day, so the day's growing log re-sends safely.
- **Manual or auto.** ↑ *Upload today*, or an *Auto-upload while receiving* toggle that re-sends the day every `adsb_wardrift_interval_min` min (default 30) while the radar runs and only when the unique count grew. Wardrift's async verdict is followed to *succeeded/failed*, and auto-uploads send a **Pushover** summary (`pushover_notify_adsb_upload`, on by default).
- **New endpoints:** `GET/POST /api/adsb/wardrift`, `POST /api/adsb/wardrift/upload`, `GET /api/adsb/export?day=YYYYMMDD`. Reuses the existing Wardrift sign-in (no new secret). Tests: `tests/test_adsb_export.py` (dedup, field back-fill, SBS shape/round-trip through `parse_sbs`, mid-day restart reseed). ALPR threat influence from the same release is left for later. **Unverified against a live Wardrift ADS-B upload** (the dev box's session token is expired).

#### [#955](https://github.com/PierreGode/Ragnar/pull/955) — fix(test): LACP Watch T75 scapy-free check inspects its own source, not sys.modules
*branch `fix/lacp-t75-scapy-selfcheck`*

- **Test-harness fix only — the module was always scapy-free.** LACP Watch's Tier-1 `T75` check asserted `"scapy" not in sys.modules` to guarantee `lacpwatch.py` stays pure-python (live capture uses `AF_PACKET` directly). In a **shared interpreter** — Ragnar's aggregate `do_routing_selftest`, where another suite (MAC/DHCP/ARP/…) legitimately imports scapy into the process first — that global check tripped and reported a false **FAIL**, even though `lacpwatch` itself never imports scapy (it passes 150/150 in a fresh process).
- **Fix:** `T75` now verifies the guarantee from the **module's own source** (`re.search` for a top-of-line `import scapy` / `from scapy` in `__file__`), with a `sys.modules` fallback if the source can't be read. The regex is anchored to the start of a line, so it never matches the check's own text.
- **Validated:** `lacpwatch` self-test is **150/150** both in a fresh process and with scapy pre-loaded (the aggregate condition). With this plus [#954](https://github.com/PierreGode/Ragnar/pull/954), the full `do_routing_selftest` is now **52/52 suites green** (was 50/52 — the two non-green lines were both self-test-harness artifacts, not detector defects). No detector, CVE-index or docs change.

#### [#954](https://github.com/PierreGode/Ragnar/pull/954) — fix(test): Liebert Guard live-loopback self-test skips cleanly without CAP_NET_RAW
*branch `fix/liebert-live-selftest-cap-net-raw`*

- **Test-harness fix only — the detector was always healthy.** Liebert Guard's Tier-4 live-loopback leg (`test_liebert_guard.py`) opens its `AF_PACKET` sniff socket inside a child thread. Without `CAP_NET_RAW` that raises `PermissionError` **in the thread**, where the leg's own `PermissionError`/`OSError` skip-handler (which only wraps the main thread) can't see it — so the capture returned `[]` and was scored as a bogus **FAIL** (`live loopback v4/v6 -> exactly one LG-001 (got [])`) instead of a **SKIP**. This surfaced only when the suite ran as a non-root user; under the `ragnar` service (root, with `CAP_NET_RAW`) the leg ran and passed.
- **Fix:** probe the `AF_PACKET` socket in the **main** thread at the top of `live_case()`, so a capability-less environment is classified **SKIPPED** (the author's documented intent — "the documented total must not depend on the kernel"), while a capable environment still runs the real capture and asserts exactly one `LG-001`.
- **Validated:** as a non-root user → `198 passed, 0 failed | live tier: v4/v6 SKIPPED (no CAP_NET_RAW)`; as root → `198 passed, 0 failed | live tier: v4/v6 ran and passed`. In-app `_liebert_selftest` now `success=True`. No detector, CVE-index or docs change.

#### [#953](https://github.com/PierreGode/Ragnar/pull/953) — docs(releases): correct the CDP Watch v5 / Cisco Guard v7 changelog PR reference
*branch `fix/releases-pr-952-number`*

- **Doc-only.** The CDP Watch v5 and Cisco Guard v7 entries were labelled **#951** (a prediction made before the PR was opened); they actually merged as **[#952](https://github.com/PierreGode/Ragnar/pull/952)**. Corrected both references to #952. No code or CVE-index change.

#### [#952](https://github.com/PierreGode/Ragnar/pull/952) — feat(net): Cisco Guard v7 — TWAMP / IP SLA, WLC OOB AP-image (CVE-2025-20188 10.0), SD-WAN (+4 CVEs)
*branch `feature/cdp-v5-cisco-v7`*

- **Ported the feasible v7 additions into the in-app `do_cisco_guard`.** CVE index **351 → 355 named, 301 → 305 detected** (+4); Cisco Guard now names 33 CVEs. BPF adds `tcp port 862 or udp port 862 or udp port 1967`.
- **TWAMP / IP SLA:** `CG-114` TWAMP/OWAMP control plane reachable on TCP/862 — the unauthenticated precondition for **CVE-2025-20154** (server OOB array-access reload) and **CVE-2021-34720** (IP SLA/TWAMP socket memory exhaustion), both 8.6; `CG-014` a 64-byte Server Greeting; `CG-115` that greeting offering **Unauthenticated mode** (Modes bit 0x1, usable with no shared secret); `CG-294` a malformed greeting (nonzero MBZ tail); `CG-116` Cisco IP SLA Responder control on UDP/1967 (CVE-2021-34720 — IP SLA and TWAMP share the code path).
- **WLC (`CG-105`, CVE-2025-20188, 10.0):** a Catalyst 9800 / Embedded Wireless Controller identity → verify the Out-of-Band AP-Image-Download feature (hardcoded-JWT arbitrary file upload). **Gated on the WLC identity, not a bare 8443 flow**, so it doesn't fire on every HTTPS session in the broad guard capture.
- **SD-WAN (`CG-106`, CVE-2026-20133):** a Catalyst SD-WAN Manager (vManage) API path (`/dataservice/`, `vmanage`) in cleartext HTTP.
- **Deferred, with reasons:** `CG-295` (stateful Accept-Session resource-limit — needs TCP flow state the in-app model doesn't keep), `CG-293` (SMB default-account cleartext — needs request/response correlation), CVE-2024-20314 / CVE-2024-20271 (no passive packet signature, per the module), and the L2-byte codes still deferred from v6.
- **Self-test:** the `cisco` suite grows to **43 scenarios** (TWAMP exposed/unauth/malformed, IP SLA, WLC with CVE-2025-20188, SD-WAN). **Live-validated** in a sealed netns: crafted TWAMP greeting + IP SLA + vManage HTTP replayed with `tcpreplay` fire `CG-114`/`CG-115`/`CG-116`/`CG-106` through the real `tcpdump` capture path.
- **Docs:** [nettools.md › Cisco Guard](nettools.md#cisco-guard), [CREDITS.md](CREDITS.md), card text. `gen_cve_list` owns the `_twamp` helpers under Cisco Guard and labels the four new IDs.

#### [#952](https://github.com/PierreGode/Ragnar/pull/952) — feat(net): CDP Watch v5 — UDLD detection (CVE-2021-1368 port-channel RCE, CVE-2021-34714 reload DoS)
*branch `feature/cdp-v5-cisco-v7`*

- **Ported the v5 (v1.2.0) UDLD family into the in-app `do_cdp_watch`.** UDLD (UniDirectional Link Detection) rides the same Cisco group MAC as CDP (PID `0x0111`), so the capture BPF now admits both (`ether[20:2] = 0x2000 or 0x0111`). CVE index **349 → 351 named, 299 → 301 detected** (+2); CDP Watch now names 27 CVEs.
- **UDLD is off by default and both CVEs require it enabled**, so a UDLD frame on the wire is itself the exposure (`UDLD-001`). UDLD carries no version banner, so OS-family attribution reuses the **CDP identity of the same source MAC**: NX-OS/FXOS/UCS → `UDLD-020` (**CVE-2021-1368**, 8.8 port-channel RCE + **CVE-2021-34714**, 7.4 reload DoS); IOS/IOS-XE/IOS-XR → `UDLD-021` (CVE-2021-34714, which *unlike* CDPwn affects plain IOS/IOS-XE); no CDP sighting → `UDLD-022` (honest "attribute by hand"). Malformed UDLD TLVs raise `UDLD-040`/`041`/`042`/`043` (overrun / underflow / oversized / trailing) and escalate the verdict.
- **Not ported:** CVE-2020-3217 (onePK) — the module itself names it only as a contrast (state invisible on the wire); no packet signature.
- **Self-test:** the `cdp` suite grows with 10 UDLD scenarios (presence, each malformed shape, NX-OS/IOS screening with CVE attribution, the unattributed case, verdict escalation). **Live-validated** in a sealed netns: a CDP NX-OS banner + UDLD frames replayed with `tcpreplay` fire `UDLD-001`/`UDLD-020` (with CVE-2021-1368) / `UDLD-041` through the real `tcpdump` capture path.
- **Docs:** [nettools.md › CDP Watch](nettools.md#cdp-watch) (UDLD section, BPF), [CREDITS.md](CREDITS.md), card text. `gen_cve_list` owns the `_udld` helpers under CDP Watch and labels the two CVEs.

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): MAC Watch v4 — passive MACsec / 802.1X-EAPOL / MKA L2-security plane
*branch `feature/lldp-watch-v3` (shared)*

- **Added the one genuinely new v4 capability to the in-app `do_mac_watch`: a passive sniff of the link-security control plane.** The existing watcher is neighbour-table + `arp-scan` based, so it already covers 11 of the v4 drop's 14 detectors (disguised-vendor OUI, iface identity-change, FHRP gateway-pin, duplicate-MAC clone, randomization inventory, device tracking, EUI-64 mismatch, FHRP awareness). The three it structurally could **not** see — MACsec, 802.1X/EAPOL and MKA — ride dedicated EtherTypes that never reach the ARP/NDP caches, so this release adds an **opt-in** short `tcpdump` capture (`l2sec=1`, no frames emitted) that parses the 802.1AE SecTAG and EAPOL headers directly off the wire. (The RF-only v4 detectors — `dot11_seq_discontinuity`, `rssi_bimodal` — need 802.11 monitor mode and stay out of scope for the wired watcher; `syslog_forensic` is standalone-store only.)
- **8 new posture codes**, folded into the existing clean/randomization/fhrp/suspicious/spoofed verdict: **MACSEC-010** PN regression inside a secure association (replay), **MACSEC-011** SCI system-identifier ≠ transmitting source MAC (spoofed secure channel), **MACSEC-012** confidentiality downgrade (`TCI.E` cleared on a once-encrypted SA), **MACSEC-013** MACsec channel inventory, **EAPOL-010** EAPOL-Logoff burst (802.1X port-deauth DoS), **EAPOL-011** EAPOL-Start flood, **EAPOL-012** 802.1X-in-use inventory, **MKA-010** MKA participant inventory. A HIGH L2-security finding escalates the verdict to **spoofed**.
- **MAC Watch carries no CVEs** — these are passive posture signals, not CVE probes; the CVE index is unchanged (no `gen_cve_list` / CVE.md regen).
- **Self-test:** the `mac` suite grows to **25 scenarios** (7 new L2-security legs driving the pure MACsec/EAPOL/MKA parse+detect path: PN-replay, SCI-spoof, downgrade, clean-monotone, logoff-DoS, start-flood, MKA-inventory — all green). **Live-validated** end-to-end in a sealed network namespace: crafted MACsec + EAPOL frames replayed over a veth pair, captured by the real `do_mac_watch(l2sec=True)` on the far end — all 6 expected codes came back off the wire and the verdict escalated to `spoofed`.
- **UI:** MAC Watch card gains an **L2 security** opt-in checkbox and an `L2-sec high` summary chip; findings render split into an abuse section (red, with code tags) and an in-use inventory section (sky-blue). Mobile-friendly (verified at 390 px). Cache-bust `?v=20261014-mac-v4-l2sec`.
- **Docs:** [nettools.md › MAC Watch](nettools.md).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): BGP Path Watch v5 — FRR bgp_attr_encap CVE-2024-44070 posture (+1 named CVE)
*branch `feature/lldp-watch-v3` (shared)*

- **Ported the one real new CVE from the v5 `pathwatch` drop into the in-app `do_bgp_watch` posture advisories.** The in-app BGP watcher is tcpdump-**text** based, so (like the rest of the malformed-UPDATE class) this is named as **exposure posture / context**, not byte-detected. CVE index **348 → 349 named** (+1 **context**: detected stays **299**, context 40→41).
- **CVE-2024-44070** (FRRouting `bgp_attr_encap` — a corrupted Tunnel-Encapsulation attribute, the same sub-TLV class as CVE-2023-38802 / CVE-2024-30395) folded into the `malformed_attr` advisory. **CVE-2026-48685 was deliberately not added** — the upstream drop itself rejects it (FastNetMon extended-length attribute read, not a router BGP-daemon crash).
- **Self-test:** the `bgp` suite (12 scenarios) still passes. `gen_cve_list` owns the ID under BGP Path Watch and labels it.
- **Docs:** [nettools.md › BGP Path Watch](nettools.md), [CREDITS.md](CREDITS.md).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): OSPF Watch v6 — OSPFv3 malformed-LSA DoS posture (+6 named CVEs)
*branch `feature/lldp-watch-v3` (shared)*

- **Ported the v6 OSPFv3/IPv6 DoS CVE set into the in-app `do_ospf_watch` posture advisories.** The in-app OSPF watcher is tcpdump-**text** based (it can't reconstruct the malformed LSA bytes), so these are named as **exposure posture / context**, not byte-detected — the honest framing the existing opaque-LSA advisory already uses. CVE index **342 → 348 named** (+6 **context**: detected stays **299**, context 34→40).
- **New names:** the OSPFv3 malformed-LSA DoS class — Quagga/FRR ospf6d **CVE-2011-3323** (invalid IPv6 prefix length) / **CVE-2018-14880** (OSPFv3 parser over-read), Cisco **CVE-2018-0466** / **CVE-2013-5565**, Arista EOS **CVE-2025-8872** — folded into the opaque/malformed-LSA advisory, and the no-auth-enabled Cisco IOS LSA-manipulation **CVE-2013-0149** onto the weak-auth advisory. (CVE-2003-0001 Etherleak is already owned by Trailing-data/Etherleak, so not re-named; the SR opaque-LSA overruns CVE-2024-31950/31951 remain byte-detected by SR-MPLS Watch.)
- **Self-test:** the `ospf` suite (13 scenarios) still passes. `gen_cve_list` owns the new IDs under OSPF Watch and labels them.
- **Docs:** [nettools.md › OSPF Security Scanner](nettools.md#ospf-security-scanner), [CREDITS.md](CREDITS.md).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): BFD Watch v4 — Seamless BFD (S-BFD, RFC 7880) reflector plane (+6 codes)
*branch `feature/lldp-watch-v3` (shared)*

- **Re-vendored the Solarflere `bfdwatch` engine to v4** (root `bfdwatch.py`, 2615→3333 lines, 31→**37 codes**; **no new CVEs** — the 5 named CVEs and the index are unchanged at **342 named / 299 detected**). Same pattern as LACP / SR-MPLS: the upstream drop ships only the engine + `main`; the Ragnar integration layer (`do_bfd_watch`, `selftest`, `_bfd_capture_pcap`, `_bfd_verdict`, Watchtower feed) was spliced back on, and v4's CLI `__main__` dropped. The v4 engine API (`BFDWatch`, `self_test`) is unchanged, so the layer and its scenarios port cleanly.
- **v4 adds Seamless BFD (S-BFD, RFC 7880)** on udp/7784 — the stateless reflector plane used by SR / SR-TE path monitoring: a reflector in an illegal state (`BFD-SBFD-REFLECTOR-ILLEGAL-STATE`), a reflected discriminator that doesn't mirror the request (`BFD-SBFD-REFLECTOR-MIRROR-MISMATCH`), a cross-domain discriminator collision, a non-zero initiator interval, a source-port violation, and the reflected-loop primitive.
- **Self-test:** the `bfd` suite (9 scenarios incl. the engine's own Tier-1 reachability run) passes on the v4 engine. **Live-validated** in a sealed netns: a truncated and a malformed BFD control packet replayed with `tcpreplay` fire `BFD-TRUNCATED-HEADER` / `BFD-MALFORMED-HEADER` through the real `do_bfd_watch` tcpdump path.
- **Docs:** [nettools.md › BFD Watch](nettools.md#bfd-watch) (S-BFD, 37 codes).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): SR-MPLS Watch v4 — LSP Ping / VCCV / IOAM OAM plane (+10 codes)
*branch `feature/lldp-watch-v3` (shared)*

- **Re-vendored the Solarflere `sr_mplswatch` engine to v4** (root `sr_mplswatch.py`, 3991→5558 lines, 46→**56 codes**; **no new CVEs** — these are wire conditions, so the 17 named CVEs and the index are unchanged at **342 named / 299 detected**). Like LACP, the upstream drop ships only the engine + `main`; the Ragnar integration layer (`do_sr_mpls_watch`, `selftest`, `_srm_capture_pcap`, `_srm_verdict`, Watchtower feed — a self-contained block with its own aliased imports) was spliced back on. The v4 engine API (`Config`, `Emitter`, `SRMPLSEngine`) is unchanged, so the layer and its 12 adapter scenarios port cleanly.
- **v4 adds the MPLS/SR OAM plane:** **LSP Ping** (udp/3503 MPLS Echo Request/Reply, RFC 8029 / RFC 8287 segment FECs), **VCCV** pseudowire control-channel checks, **in-situ OAM (IOAM)** option abuse, and loss/delay **measurement** anomalies — alongside the existing data-plane (MPLS / SRv6) and SR control-plane (LDP / RSVP-TE / BGP-SR / IS-IS-SR / OSPFv2+v3-SR) detection.
- **Self-test:** the `srmpls` suite (12 adapter scenarios) passes on the v4 engine. **Live-validated** in a sealed netns: an MPLS label stack arriving on a declared **CE** port fires `SRM-MPLS-ON-CE-PORT` (critical) through the real `do_sr_mpls_watch` tcpdump path, verdict `segment-injection`.
- **Docs:** [nettools.md › SR-MPLS Watch](nettools.md#sr-mpls-watch) (LSP Ping / VCCV / IOAM, 56 codes).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): OAM Watch v2 — +6 abuse codes (Event-replay refinement)
*branch `feature/lldp-watch-v3` (shared)*

- **Re-vendored the Solarflere `oamwatch` package to v2 (v0.2.0)** (`python/oamwatch/` + `python/oamwatch_tests/`; **38→44 codes, no new CVEs** — zero Link OAM CVEs clear the bar, so the index is unchanged at **342 named / 299 detected**). The 6 new codes (`OAM-075`..`080`) all land in the abuse group.
- **Event-Notification replay refined:** a byte-identical retransmission of the same sequence number is now recognised as **conformant** (silent); `OAM-073` fires only when the sequence goes **backwards**, and a same-sequence-but-**divergent-content** Event is the new `OAM-080`.
- **Self-test:** the `oam` suite (19 scenarios) updated for the refined OAM-073 behavior; registry assert 38→44 (5 posture / 18 structural / 21 abuse), and the module's own **355-check conformance** tier runs out of process. **Live-validated** in a sealed netns: a backwards Event sequence fires `OAM-073` through the real `do_oam_watch` tcpdump path, verdict `attack`.
- **Docs:** [nettools.md › OAM Watch](nettools.md#oam-watch) (44 codes, OAM-075..080).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): LACP Watch v3 — +28 codes (PAGP, PAUSE/PFC flow-control planes)
*branch `feature/lldp-watch-v3` (shared)*

- **Re-vendored the Solarflere `lacpwatch` engine to v3** (root `lacpwatch.py`, 1958→3827 lines, 39→**67 codes**; **no new CVEs** — the one anchor stays CVE-2024-30388, so the index is unchanged at **342 named / 299 detected**). The upstream drop ships the engine with `main`/`run_self_test`; the Ragnar integration layer (`do_lacp_watch`, `selftest`, `_capture_pcap`, Watchtower `_emit_watchtower`, the `_verdict_for` card reduction) was spliced back on — the v3 `LacpWatch` API (`on_frame`, `findings`, `stats`, `halves`, `lag_posture_seen`) is compatible, and `selftest()` now adapts the module's own Tier-1 suite.
- **v3 parses the neighbouring slow-protocol planes on the same wire**: **PAGP** (Cisco's pre-standard aggregation) and the MAC-Control **PAUSE / PFC** flow-control opcodes — as posture/abuse tiers (no CVE exists for them; a flood or a contradictory advertisement is the signal), alongside the existing LACP/Marker integrity codes.
- **Self-test:** the `lacp` suite runs the module's **150-check** Tier-1 (pure-Python, no sockets). **Live-validated** in a sealed netns: a VLAN-tagged + wrong-destination LACPDU replayed with `tcpreplay` fire `LACP-VLAN-TAGGED` / `LACP-NON-SLOW-DESTINATION` through the real `do_lacp_watch` tcpdump path, verdict `takeover`.
- **Docs:** [nettools.md › LACP Watch](nettools.md#lacp-watch) (67 codes, PAGP / PAUSE-PFC planes).

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): CFM Watch v5 — Y.1731 measurement/transport + E-LMI cross-plane (+17 codes)
*branch `feature/lldp-watch-v3` (shared with LLDP v3 et al.)*

- **Re-vendored the Solarflere `cfmwatch` engine to v5 (v1.1.0)** (`python/cfmwatch.py` 148→192 KB) with its updated tests and fixtures (6 new: `elmi`, `elmi_undeclared`, `measurement`, `maintenance`, `opcodes`, `vxlan`). The in-app `do_cfm_watch` adapter is generic over `engine.findings`, so the new codes flow through. **No new CVEs** → CVE index unchanged at **342 named / 299 detected**.
- **107 finding codes now (was 90), across thirteen classes** — three new: **M** (Y.1731 measurement & maintenance — forged loss/delay, TST, on-demand opcodes), **T** (transport/encapsulation — CFM tunnelled where it should not be, e.g. VXLAN), and **L** (E-LMI cross-plane, MEF 16).
- **E-LMI (`CFM-250`..`254`)** runs the UNI's EVC status plane on **EtherType 0x88EE** — the capture BPF now admits it alongside CFM's 0x8902, and the frame count uses `frames_cfm` (which counts CFM + E-LMI, not junk). Like ERPS rings, it is declaration-dependent: a new **`do_cfm_evc`** action (declare/list/remove/clear), `GET|POST /api/net/cfm-evc`, a `cfm-evc` CLI and a card EVC-declaration control arm the cross-plane rules (`CFM-251`..`253`) against an operator-declared EVC; with none declared, E-LMI presence is reported as `CFM-254`.
- **Self-test:** the `cfm` suite grows to **24 scenarios** (all 26 fixtures to their manifest codes, covering all 107; the EVC-declaration store path), then runs the module's own **284-check conformance** and the Wireshark + scapy cross-check out of process.
- **Live-validated** in a sealed netns: the E-LMI fixture replayed with `tcpreplay` fires `CFM-251`/`252`/`253` through the real `tcpdump` capture path with an EVC declared (0x88EE admitted), verdict `attack`.
- **Docs:** [nettools.md › CFM Watch](nettools.md#cfm-watch) (classes M/T/L, EVC declaration, 107 codes), [CREDITS.md](CREDITS.md), card EVC control.

#### [#950](https://github.com/PierreGode/Ragnar/pull/950) — feat(net): LLDP Watch v3 — DCBX class (+10 codes, Data Center Bridging abuse)
*branch `feature/lldp-watch-v3`*

- **Re-vendored the Solarflere `lldpwatch` engine to v3** (`python/lldpwatch.py` 77→98 KB, `lldpwatch_frames.py`, `lldpwatch_conformance.py`; the scapy cross-check is byte-identical and unchanged) and added the new **`lldpwatch_dcbx_xcheck.py`** tier. The in-app `do_lldp_watch` adapter is generic over the engine, so the new codes flow through unchanged.
- **40 finding codes now (was 30), in four classes** — new **Class D: DCBX** (Data Center Bridging eXchange, `LLDP-060`..`069`): DCBX rides inside LLDP as org-specific TLVs and negotiates the lossless fabric (ETS bandwidth, PFC priorities, application-priority table). It flags malformed DCBX TLVs, an ETS bandwidth that doesn't sum to 100%, illegal ETS/TSA or PFC fields, a malformed app table, duplicate features, an IEEE-vs-CEE version conflict, a malformed CEE sub-TLV, and DCBX-specific abuse (feature churn / flapping willing-bit). The split is +8 structural, +2 abuse. **There is no DCBX CVE**, so the CVE index is unchanged at **342 named / 299 detected**.
- **Self-test:** the `lldp` suite grows to **50 scenarios** (the DCBX codes are auto-covered by the generic malformed-fixture loop), and runs the module's own **2568-check conformance** and **338-check scapy cross-check** out of process, plus — with `tshark` present — the **130-check DCBX Wireshark-dissector cross-check**. The benign FP-set is now spaced 1 s/frame so its 13 distinct sources don't trip the 12-distinct-source flood threshold.
- **Live-validated** in a sealed netns: malformed DCBX frames replayed with `tcpreplay` fire `LLDP-060`/`062`/`063`/`067` through the real `tcpdump` capture path, verdict `attack`.
- **Docs:** [nettools.md › LLDP Watch](nettools.md#lldp-watch) (DCBX class, 40 codes, tiers), [CREDITS.md](CREDITS.md).

### 2026-10-13

#### fix(kiosk): turning the kiosk off returns to the CLI instead of a black screen
*branch `fix/kiosk-restore-console`*

- **Disabling the on-screen kiosk no longer leaves a black screen with no way back to the console.** The kiosk runs Xorg on **tty7** and makes that the active VT; stopping it left the display on the now-dead tty7 (black), and the uninstaller removed the tty1 autologin without guaranteeing a login console was left there. On a Ragnar OS image that ships `getty@tty1` masked (so only the kiosk draws the screen), even a reboot came up black.
- **The kiosk unit now `chvt 1`s back to the console whenever it stops** (`ExecStopPost`), so the escape hatch (Ctrl+Alt+Q / on-screen ✕), a crash, or a disable all drop back to tty1 rather than a blank VT.
- **The uninstaller restores the console**: it `unmask`s / `enable`s / `restart`s `getty@tty1` and switches to it, so "Kiosk off" in the UI returns straight to the RagnarOS CLI. All steps are no-ops on a box that was already fine.
- **A plain update heals it too**: the existing service re-provision picks up the new `ExecStopPost`, and `update_ragnar.sh` now also `unmask`/`enable`s `getty@tty1` (ungated, idempotent) so a box whose image masked the console login gets it back on the next boot. Manual recovery for an already-black box: `sudo systemctl unmask getty@tty1 && sudo systemctl enable --now getty@tty1 && sudo chvt 1`.
- **Turning the kiosk off no longer uninstalls it.** "Off" used to run the full uninstaller (delete the unit, wrapper, tty1 autologin and sudoers) — heavy churn, and that teardown was what blanked the console. Now service-mode "off" just **stops + disables** the unit (and `chvt 1`s back to the console), leaving everything on disk, so turning it back **on** is an instant `enable --now` with no apt and no file regeneration. Autostart/desktop mode still drops only its per-user `.desktop` entry. A true removal (and apt purge) stays available via `scripts/uninstall_kiosk.sh [--purge]`. The Settings UI follows suit ("Turning kiosk off…" / "Kiosk turned off.", and off-success is the service going *inactive* rather than the unit disappearing).
- **Docs:** [kiosk.md › Troubleshooting](kiosk.md#troubleshooting). *(Fixes verified by code / `bash -n` / `node --check` and a live `/api/kiosk/status` smoke test; the reported Pi 5 was offline for a full on-hardware retest — the recovery command above is the manual path until it's reachable.)*

#### fix(perf): remove the 1-second CPU-sample stall that made clicks feel laggy
*branch `fix/status-cpu-nonblocking`*

- **The UI no longer hangs ~1–2 s when you click around.** `GET /api/system/status` — which the dashboard fetches on load and navigation — called `psutil.cpu_percent(interval=1)`, and that **sleeps the request thread for a full second** to measure CPU over that window. Every click that hit it paid the full second; `resource_monitor.get_system_status()` was worse (an `interval=0.5` sample **plus** an `is_system_healthy()` call that sampled another full second), so mesh/health paths could stall ~1.5 s.
- **Fix: one shared, non-blocking CPU sampler.** New `resource_monitor.cpu_percent_nonblocking()` uses psutil's compute-since-last-call mode (`interval=None`, returns instantly), caches the value and re-samples at most once per second, so every caller gets a live rolling average without ever sleeping. `get_cpu_usage()`, `get_system_status()`, `is_system_healthy()` and the `/api/system/status` endpoint all route through it.
- **Measured on a Pi 5 dev box:** `/api/system/status` **1.06 s → 0.063 s** (~17×); `resource_monitor.get_system_status()` **~1.5 s → ~1.3 ms**. CPU reading verified live (0 % idle → ~20 % under load). No API shape change — same JSON, same fields.

#### feat(sdr): Signal Analyzer — whole-capture Spectrum Survey
*branch `feature/signal-analyzer-sdr-survey`*

- New **Spectrum Survey** workspace at the top of the **Signal Analyzer** (Signal Intelligence → Signal Analyzer). One STFT over the **entire recording** gives a **frequency × time occupancy heatmap**, a **max-hold / mean / %-occupied spectrum**, and a **measured carrier inventory** — one row per distinct carrier (repeated bursts of the same frequency are consolidated), each with centre + offset, occupied bandwidth, peak & mean level, SNR, **duty cycle**, **burst count**, and first/last time. Columns sort; a row click zooms the spectrogram to that carrier. Expert knobs: **min SNR** and **FFT size** (256–4096). **Export CSV** and **Annotate all** (writes every carrier into the SigMF file). Runs automatically on capture load. Backend `sigmf_analyzer.survey()` + route `GET /api/net/rtl/analyze/survey`; levels are the tool's consistent relative dB. `sigmf_analyzer --selftest` 145/145 (8 new survey checks). Validated on 31 on-box captures. Docs: [RF Waterfall → Signal Analyzer](rf-waterfall.md#signal-analyzer-on-box-sigmf-analysis).

### 2026-10-12

#### [#945](https://github.com/PierreGode/Ragnar/pull/945) — feat(net): Cisco Guard v6 — LISP, Small Business switch web UI, 2026 version wave (+14 CVEs)
*branch `feature/cisco-guard-v6`*

- **Ported the feasible v6 (LCDPwn-era) additions into the in-app `do_cisco_guard`** (tcpdump-text/hex model; byte-level L2 codes stay deferred). CVE index **328 → 342 named, 285 → 299 detected** (+14). Cisco Guard now names 29 CVEs.
- **LISP (CVE-2024-20311):** `CG-107` LISP on the segment (control UDP/4342, data UDP/4341) and the attack shapes `CG-240` malformed LISP control header (runt / reserved type / implausible record count) and `CG-241` a source-EID AFI that overruns the datagram. Added `udp port 4341 or udp port 4342` to the capture BPF.
- **Cisco Small Business switch web UI (`CG-113`):** the May 2023 cluster — four 9.8 RCEs (CVE-2023-20159/20160/20161/20189), four 8.6 DoS (CVE-2023-20024/20156/20157/20158) and info-disclosure (CVE-2023-20162) — screened from the SG/CBS switch model in the HTTP response banner. The **220 Series is excluded** (Cisco states it is not affected); the no-fix SB 200/300/500 branch is matched too.
- **Version posture now uses the tracked CVE trains (`CG-004`/`CG-005`).** IOS-XE names the **August 2026 advisory wave** (CVE-2026-20267…20273, incl. the 9.8 RCE CVE-2026-20272) and NX-OS adds **CVE-2025-20111**; a patched train stays quiet and an untracked train is reported unscreenable (silence ≠ patched) — a NOTE to verify THIS device, never a verdict.
- **Deferred, with reasons** (not reconstructable from tcpdump's IP-onward hex): the IS-IS malformed-TLV codes (`CG-210`–`212`, L2 LLC), `CG-221`/`CG-222` (VLAN/802.3-length L2 bytes; `CG-222` was already skipped in v5), and CVE-2024-20271 (crafted-IPv4 reload — no packet signature).
- **Self-test:** the `cisco` suite grows to **35 scenarios** (CG-113 + the 220-not-vulnerable gate, CG-240/241 LISP, the 2026 wave naming, a patched-train-clean check). **Live-validated** in a sealed netns: crafted SG350 HTTP banner + malformed LISP frames replayed with `tcpreplay` fire `CG-113`/`CG-240`/`CG-241` through the real `tcpdump` capture path, verdict `attack`.
- **Docs:** [nettools.md › Cisco Guard](nettools.md#cisco-guard) (LISP, SMB web UI, version trains), [CREDITS.md](CREDITS.md), card text. `gen_cve_list` owns the LISP helpers (`_lisp`) under Cisco Guard and labels the new IDs.

#### [#944](https://github.com/PierreGode/Ragnar/pull/944) — feat(net): CFM Watch v4 — ERPS / G.8032 ring protection (+36 codes, Class R) + ring declaration
*branch `feature/cfm-watch-v4`*

- **Re-vendored the Solarflere `cfmwatch` engine to v4** (`python/cfmwatch.py`, 1940 → 3205 lines) with its updated tests and fixtures (`python/cfmwatch_tests/`; eleven new `raps_*` / `elps` / `subring` pcaps). The in-app `do_cfm_watch` adapter is generic over `engine.findings`, so the new codes flow through unchanged.
- **90 finding codes now (was 54), across ten classes** — new **Class R: ERPS / G.8032 ring protection** (R-APS, opcode 40, same CFM common header). **No new CVEs** (still CVE-2020-1639 / CVE-2025-52961 detected, CVE-2014-3223 / CVE-2023-20233 context), so the CVE index is unchanged at **328 named / 285 detected**.
- **ERPS ring declaration.** The ring-topology rules are baseline-dependent (a legitimate protection switch and a forged R-APS are identical on the wire without the declared topology), so CFM Watch gains a persisted ring store (`data/cfm_watch.json`) and a `do_cfm_ring` action (declare / list / remove / clear). A declared ring arms the Class R rules — forged RPL owner (`CFM-192`), two blocks, ring-open, off-VLAN / undeclared-node R-APS (`CFM-195/196`), uncorroborated forged R-APS(SF), flush storms, revision downgrade, sub-ring interconnect propagation. With none declared, R-APS presence is still reported (`CFM-200`) and structural R-APS still fires. New API `GET|POST /api/net/cfm-ring`, CLI `cfm-ring`, and a ring-declaration control on the CFM card.
- **Self-test:** the `cfm` suite now drives all **20** upstream fixtures (ERPS fixtures with their `--ring` declarations) exactly to their manifest codes, covering all **90** codes, plus the ring-declaration store path, then runs the module's own **173-check conformance** and the Wireshark + scapy dual-dissector cross-check out of process.
- **Validated live:** the forged-RPL fixture replayed with `tcpreplay` over a sealed-netns veth fires `CFM-192`/`CFM-195` through the real `tcpdump` capture path with a declared ring, verdict `attack`.
- **Docs:** [nettools.md › CFM Watch](nettools.md#cfm-watch) (Class R, ring declaration, 90 codes, 173-check conformance), [CREDITS.md](CREDITS.md). The L2 visibility-matrix tile still shows the old CFM count — the matrix is a baked image and no updated source was supplied with this drop.

#### [#943](https://github.com/PierreGode/Ragnar/pull/943) — fix(kiosk): on-screen kiosk works on Ragnar OS (Pi 5 / Lite bare-Xorg)
*branch `feature/kiosk-pi5-xorg`*

- **The on-screen kiosk now comes up on the Ragnar OS image.** It already worked on a full Pi OS desktop (the kiosk runs inside the existing Wayland/labwc session) but crash-looped on the Lite image, where it starts its own Xorg — a stack of Pi 5 + trixie issues that `install_kiosk.sh` now fixes.
- **vc4 forced as the primary GPU.** A Pi 5 exposes two DRM devices (vc4 = KMS/HDMI/DSI, has the outputs; v3d = render only). Xorg sometimes made v3d primary → `modeset(G0)` and *"no screens found"*, and could co-load the legacy `fbdev` driver, which collides with modesetting and aborts the server (`FBIOPUTCMAP` on `vc4drmfb` / `dixRegisterPrivateKey`). The installer writes `/etc/X11/xorg.conf.d/99-ragnar-kiosk.conf` with an `OutputClass` pinning **vc4 + modesetting** as PrimaryGPU (an `OutputClass` keeps Xorg's working platform probe; an explicit `Device` forces the old probe that fails here).
- **VT activation.** The tty1 autologin held the active console while the kiosk started Xorg on tty7, so logind handed it a **paused** DRM fd and KMS never came up. The unit now `chvt`s to its VT before X starts.
- **Chromium specifically.** The kiosk wrapper drives the browser with Chromium-only flags, so a box that only had `firefox-esr` launched it, got bad flags and exited — ending the X session. The installer now installs/selects **Chromium** (`chromium` on Debian 13/trixie, `chromium-browser` on older Raspberry Pi OS) and no longer treats Firefox as a usable kiosk browser.
- **Home ownership.** The image could leave `/home/ragnar` root-owned, so Chromium/openbox/X couldn't create `.Xauthority`, caches or a browser profile and the session died on every start. `install_kiosk.sh` and `ragnar-firstboot.sh` now ensure the kiosk user owns its home.
- **Reaches existing boxes on update.** `update_ragnar.sh` re-runs the idempotent installer for already-installed service-mode kiosks, so a plain `git pull` + update heals them — not only fresh or web-UI installs.
- **Validated live** on a Pi 5 Ragnar OS device: kiosk service `active`, `NRestarts 0`, with Xorg + openbox + Chromium rendering the dashboard on HDMI.
- **Docs:** [kiosk.md › Troubleshooting](kiosk.md#troubleshooting).

### 2026-10-11

#### [#942](https://github.com/PierreGode/Ragnar/pull/942) — feat(net): CDP Watch v4 — LCDPwn expansion (+20 CVEs, cross-vendor screening, address-record attack shapes)
*branch `feature/cdp-watch-v4`*

- **Ported the Solarflere `cdpwatch` v4 (LCDPwn) additions into the in-app `do_cdp_watch`.** CDP is already an in-app watcher (byte-level TLV parser over the `tcpdump -xx` capture path), so no standalone module was vendored — the new detection logic was folded into the existing `_cdp_cdpwn_scan` / `_cdp_parse_frame`.
- **CDP-plane CVE coverage 5 → 25.** Version-screening grew from five families to **nine** (`CDP-020`..`024`, `CDP-027`..`030`; the config-driven `CDP-025`/`026` version-floor hints aren't part of the passive in-app watcher): the original Armis CDPwn set widened by the **LCDPwn** successor — the Video Surveillance 7000/8000 camera cluster, IP Phone 68xx/78xx/88xx — and its cross-vendor arm: **FortiSwitch** (`CDP-027`, CVE-2021-26111), **lldpd** (`CDP-028`, CVE-2023-41910, the 9.8 `cdp_decode` OOB read), **Cisco ATA 190/191/192** (`CDP-029`, CVE-2022-20688…20766) and **Unified CM** (`CDP-030`, CVE-2022-20804). An ATA is guarded off the IP-Phone family by a negative lookahead; plain IOS/IOS-XE stays excluded per Cisco's advisory.
- **Two new byte-level attack shapes** the outer-TLV length check cannot see: per-address-record **protocol_type/length mismatch** (`CDP-053`) and **allocation/copy size discrepancy** (`CDP-054`) — the parsing class behind the lldpd OOB read. Both escalate the verdict to `cdpwn`.
- **CVE index 309 → 328 named, 266 → 285 detected** (+19 each; CVE-2021-26111 was already named by LLDP-048). `gen_cve_list.py` labels the new IDs (CDPwn / LCDPwn / vendor). CREDITS and README synced; a CDP Watch coverage bullet added.
- **Self-test:** the `cdp` suite grows to **29 scenarios** — the four new screening families, the two address-record shapes, an ATA-not-IP-Phone false-positive guard and a well-formed-record silence check — all passing, plus the scapy capture→parse end-to-end leg. Detector Self-Test unchanged.
- **Validated live:** crafted FortiSwitch/lldpd screening frames and a malformed Addresses record replayed with `tcpreplay` over a sealed-netns veth fire through the real `tcpdump` capture path — `CDP-027`/`028`/`053`/`054` all detected, verdict `cdpwn`. Real Cisco hardware is not yet validated.
- **Docs:** [nettools.md › CDP Watch](nettools.md#cdp-watch) (cdpwn/screening description, 11 families, 25 CVEs), [CREDITS.md](CREDITS.md). The L2 visibility-matrix tile is unchanged (still an image; no updated source supplied with this drop).

#### [#941](https://github.com/PierreGode/Ragnar/pull/941) — feat(net): LLDP Watch v2 — +10 CVEs (FortiSwitchAX RCE, Cisco SB220/RV, TRENDnet, QNAP)
*branch `feature/lldp-watch-v2`*

- **Re-vendored the Solarflere `lldpwatch` engine to v2** (`python/lldpwatch.py`, `lldpwatch_frames.py`, `lldpwatch_conformance.py`; the scapy cross-check is byte-identical and unchanged). The in-app `do_lldp_watch` adapter is unchanged — the engine API (`Config`, `Engine.handle_frame`) is stable.
- **30 finding codes now (was 26)** and **30 LLDP parser CVEs across thirteen families (was 20 / eight).** Four new screening codes `LLDP-031`..`034` add the **TRENDnet**, **QNAP QSS**, **Cisco SB220/B220** and **Cisco RV** families. The new structural reach is **CVE-2026-22627**, the FortiSwitchAX oversized-OUI TLV overflow — unauthenticated adjacent **RCE** (8.8) — caught both structurally and as a FortiSwitchAX screen. Other new CVEs: CVE-2021-34779/34780, CVE-2021-1309/1251/1308, CVE-2021-33315/33316/33317, CVE-2021-28801.
- **CVE index 299 → 309 named, 256 → 266 detected.** `gen_cve_list.py` ignores the four SB220 4.3 siblings (CVE-2021-34775..34778) that the module's conformance asserts are *not* screened. CREDITS and README synced; the LLDP bullet lists the new families and the 2021 cluster.
- **Self-test:** the `lldp` suite grows to **41 scenarios** (the four new screening builders are covered by the existing generic loops), and runs the module's **2117-check conformance** and **285-check scapy cross-check** out of process. Detector Self-Test stays at 52 suites.
- **Validated live:** malformed, flood and vendor frames replayed with `tcpreplay` over a sealed-netns veth fire through the real tcpdump path, the four new `LLDP-031`..`034` families included, and CVE-2026-22627 is detected. Real switch hardware is not yet validated.
- **Docs:** [nettools.md › LLDP Watch](nettools.md#lldp-watch) (families table, code count, screening range, validation), [CREDITS.md](CREDITS.md). The L2 visibility-matrix tile still reads "26 codes · 20 CVEs" — the image was not re-cut (no updated source supplied).

### 2026-10-10

#### [#940](https://github.com/PierreGode/Ragnar/pull/940) — fix(ui): L2 layer button count 14 → 16 (OAM + CFM Watch)
*branch `fix/l2-layer-count`*

- The **L2 Data Link** button in Network → Diagnostics still read **14**. OAM Watch (#938) and CFM Watch (#938) both added a card to that layer without bumping the count. The badge now reads **16**, matching the L2 cards on the layer. No other layer counts changed.

#### [#939](https://github.com/PierreGode/Ragnar/pull/939) — Ragnar OS: move the image build pipeline to a private repo
*branch `feature/ragnar-os`*

- **Why:** to keep the official branded *Ragnar OS* image hard to clone and rebrand. The pi-gen recipe is now maintained in a **separate private repository** (`PierreGode/RagnarOS`) instead of in this public app repo.
- **Removed from this repo:** the `os-image/` tree (`build.sh`, `config`, `stage-ragnar/`, `os-list.json`, `ragnar.conf.example`) and `.github/workflows/build-os-image.yml`. The private pipeline clones this public repo at build time and runs its installer, so nothing about the app is hidden.
- **The app stays fully open.** `install_ragnar.sh` still installs Ragnar on any Raspberry Pi, and the `--image-build` / `--unattended` installer modes the pipeline relies on remain here and documented (`install_ragnar.sh --help`).
- **Downloads stay public.** On an `os-v*` tag the private pipeline publishes `RagnarOS-*.img.xz` + `.sha256` as a **Release on this repo**, so end users still download from the usual [Releases](https://github.com/PierreGode/Ragnar/releases) page. (This needs a `RAGNAR_RELEASE_TOKEN` secret, a fine-grained PAT with Contents:write on this repo, configured in the private repo.)
- **Docs:** [ragnar-os.md](ragnar-os.md) — the "Building the image yourself" section is now "Where the image comes from", and the dead `os-image/` path references are removed. End-user flashing/first-boot/`ragnar.conf` instructions are unchanged.

#### [#938](https://github.com/PierreGode/Ragnar/pull/938) — feat(net): OAM Watch + CFM Watch — passive carrier-Ethernet OAM monitors (802.3ah Link OAM, 802.1ag CFM / Y.1731)
*branch `feature/oam-watch`*

- **New in-app watcher** (Diagnostics → L2, next to LACP Watch): the vendored Solarflere `oamwatch` package (`python/oamwatch/`, tests in `python/oamwatch_tests/`) behind `do_oam_watch`. Passive and detection-only. tcpdump captures to a pcap (promiscuous, inbound only, slow-protocols `0x8809` subtype 3) and a pure-Python parser reads it.
- **38 codes, no CVEs** (none exist for Link OAM). Highlights: **Loopback Control enable** (one forged frame blackholes the link, OAM-060), confirmed remote-loopback state, **flapping** Dying Gasp / Critical Event / Link Fault, discovery restart, peer substitution, capability escalation, cleartext Clause 30 MIB reads, event replay, a second speaker on a point-to-point link, the 10 PDU/s cap, and 18 structural OAMPDU checks. Posture capability bits are notes.
- **Session state persists per interface across scans**, so a 300 s flap or a peer swapped between scans is caught. **Reset** (`POST /api/net/oam-reset`) forgets it after a legitimate change.
- **Verdicts** use existing tokens: `no-traffic`/`clean` < `observed` < `exposure` < `suspicious` < `attack`. A single failure flag is only `suspicious`, since it is often a real power loss. Wired into the Net Integrity rotation (`oam`), Watchtower (`oam_watch`, MEDIUM and above), routes, and the CLI `oam-watch [--pcap]`.
- **Self-test:** new `oam` suite with 19 scenarios, plus the module's 297-check conformance and 163-check Wireshark cross-check run out of process. **Validated live:** all 38 codes fire through the real capture path, replayed with tcpreplay over a sealed-netns veth.
- CVE index unchanged at 295 / 254. `gen_cve_list.py` registers the OAM owners/prefixes and ignores the "not this protocol" mention CVE-2019-14810 in the cross-check comments.
- **Docs:** [nettools.md › OAM Watch](nettools.md#oam-watch), [watchtower.md](watchtower.md), [CREDITS.md](CREDITS.md) (new non-CVE coverage bullet).
- **CFM Watch, a second new in-app watcher** (Diagnostics → L2, next to OAM Watch). It wraps the vendored Solarflere `cfmwatch` module (`python/cfmwatch.py`, unmodified; fixtures and tiers in `python/cfmwatch_tests/`) behind `do_cfm_watch`. It is a passive IEEE 802.1ag CFM / ITU-T Y.1731 service-OAM monitor. tcpdump captures EtherType `0x8902`, untagged, 802.1Q or QinQ, promiscuous and inbound only, to a pcap.
  - **54 codes.** Highlights: forged **APS** (Forced Switch, **Lockout of protection**, uncorroborated **Signal Fail**, group takeover, churn), forged AIS / LCK, CCM forgery (MAID mismatch, duplicate or **moved MEP**, unexpected MEP), MD-level hierarchy violations, an optional MD ceiling, LBM floods, linktrace TTL sweeps, MIP disclosure, and 10 structural checks.
  - **CVEs:** CVE-2020-1639 (Junos cfmd crash shape, CFM-140) and CVE-2025-52961 (Junos Evolved cfmd load pattern, CFM-122/141, low confidence) are detected. CVE-2014-3223 and CVE-2023-20233 are named as context only. The CVE index moves to **299 named / 256 detected**, and CREDITS and README are synced.
  - **Engine state persists per interface across scans**, and each scan reports its own delta. **Reset** is `POST /api/net/cfm-reset`.
  - **Verdicts:** `no-traffic` < `clean` (inventory only) < `observed` (RDI / AIS / LBM events) < `suspicious` < `attack`.
  - **Wiring:** Net Integrity rotation `cfm`, Watchtower `cfm_watch` (MEDIUM and above), routes, and CLI `cfm-watch [--md-ceiling] [--pcap]`. `gen_cve_list.py` registers the CFM owners, with the `_CFMW` prefix ahead of Cisco Guard's `_CFM`.
  - **Self-test:** new `cfm` suite with 18 scenarios. All 9 fixtures match their manifests exactly through the adapter, and the module's 54-check conformance and 2155-comparison Wireshark + scapy cross-check run out of process. The Detector Self-Test is now **52 suites**.
  - **Validated live:** 54/54 codes fire through the real tcpdump path, replayed with tcpreplay over a sealed-netns veth, VLAN-tagged frames included.
  - **Docs:** [nettools.md › CFM Watch](nettools.md#cfm-watch), [watchtower.md](watchtower.md), [CREDITS.md](CREDITS.md).
- **Visibility matrix** updated with the OAM Watch and CFM Watch tiles in L2.


#### [#935](https://github.com/PierreGode/Ragnar/pull/935) — Ragnar OS: preinstall Tailscale + AirSnitch, and fix kiosk on Lite
*branch `feature/ragnar-os`*

- **Preinstall Tailscale + AirSnitch in the image.** The image stage (`os-image/stage-ragnar/.../01-run-chroot.sh`) now bakes two tools the installer otherwise leaves on-demand, right after `install_ragnar.sh --image-build`:
  - **Tailscale client** via `scripts/setup_mesh.sh install` — binary only, never joins during imaging (`tailscaled` is enabled; the start is a chroot no-op, so it comes up on first real boot). The web UI Mesh tab or a `/boot/firmware/ragnar-mesh.conf` can now join with no download.
  - **AirSnitch** via `AirSnitchRunner(...).install()` — clones `vanhoefm/airsnitch` into `tools/airsnitch` and builds its hostapd, so the Pentest tab's AirSnitch works offline on a fresh flash.
  - Both steps are **non-fatal** — a clone/build hiccup logs a warning and the image still builds (the tool stays a one-click retry on-device). `tools/` is chowned to `ragnar`.
- **Fix kiosk crash-looping on Ragnar OS** (`ragnar-kiosk.service` active but Chromium/X never start, NRestarts climbing). Root cause: a non-root Xorg must open the GPU, the VT and input devices itself, but the Lite service user (`ragnar`) was only in `spi gpio i2c sudo netdev` — never **video/render/input/tty** — so Xorg died with *"no screens found"* and crash-looped. A desktop Pi OS `pi` user has these by default; a Lite image does not.
  - `install_kiosk.sh` now adds the kiosk user to `video,render,input,tty` (only the groups that exist, since `usermod` is all-or-nothing), and if the kiosk is already enabled it `reset-failed` + restarts so the membership takes effect without a reboot.
  - `kiosk_doctor.sh` now reports the kiosk user's groups and flags any missing graphics/input group — so this is self-diagnosing next time.
- **Raspberry Pi Connect sign-in from the web UI.** The Mesh tab's Pi Connect card now takes an **auth key** (generated at connect.raspberrypi.com) and signs in non-interactively via `rpi-connect signin -auth-key` (rpi-connect 2.12+) — no browser device-flow, no terminal. The backend enables `loginctl enable-linger` + the per-user service for the right login user first, so it works on a headless box; the key is never stored or logged. New `mesh_manager.pi_connect_signin()`/`pi_connect_signout()` + routes `/api/mesh/pi-connect/{signin,signout}`. (Replaces the old "sign in from a terminal" instructions — the earlier "can't be automated" note predated the `-auth-key` flag.)
- **Kiosk + Tailscale HTTPS publishing can now run together.** They used to be mutually exclusive: `tailscale serve` proxies every tailnet request from `127.0.0.1`, and the kiosk bypass trusted *any* loopback request — so the pair would have exposed the full UI, unauthenticated, to the tailnet, and publishing was refused with kiosk on. The bypass is now scoped to a **per-box secret token** the local kiosk holds (`data/kiosk_token`, injected into the kiosk URL → set as a cookie); a tailnet visitor via `serve` reaches loopback too but can't hold the token, so they still must log in. `install_kiosk.sh` generates the token, the wrapper passes it, and the publish endpoint no longer blocks on `kiosk_enabled`.
- Docs: [Ragnar OS image](ragnar-os.md), [Kiosk Mode — Troubleshooting](kiosk.md), [Mesh](mesh.md).

### 2026-10-09

#### [#933](https://github.com/PierreGode/Ragnar/pull/933) — feat(ble): BLE Watch "Trust current" + "Clear list" controls
*branch `feature/blewatch-list-controls`*

- **Two new buttons on the BLE Watch panel** (Diagnostics → L2). **Trust current** adds the advertisers seen in the last scan to a persisted trusted-device list; **Clear list** empties it and clears the on-screen results.
- Unlike the reset-then-relearn model of the other watchers, BLE is device-gated (each learn needs a sniffer capture), so the list is **additive**: `do_ble_watch` now returns every advertiser seen (`seen`: addr → name/services/rpa_class) and the web control persists exactly those into `data/ble_watch.json` in the `trusted_devices` shape the engine expects (name anchors the clone baseline; the addr suppresses GATT-masquerade flags).
- **Rotating private addresses are skipped.** Phones/watches use resolvable or non-resolvable private addresses that reshuffle every ~15 min, so "Trust current" only persists **stable** addresses (`public`/random-`static`) and reports how many rotating ones it skipped — otherwise re-scanning + re-trusting grew the list without bound (every scan saw fresh random MACs).
- `do_ble_watch` loads `data/ble_watch.json` by default, so trusted devices immediately stop being flagged as clones/masquerades. New engine accessor `BleWatch.seen_devices()`; new route `/api/net/ble-watch/baseline` (GET/POST `trust`|`clear`).
- Docs: [blewatch](blewatch.md).

#### [#932](https://github.com/PierreGode/Ragnar/pull/932) — feat(net): LLDP Watch — passive 802.1AB parser-CVE monitor + visibility matrix
*branch `feature/lldp-watch`*

- **New in-app watcher** (Diagnostics → L2, next to CDP Watch): vendored Solarflere `lldpwatch` engine (`python/lldpwatch*.py`) behind `do_lldp_watch`. Passive and detection-only: tcpdump captures to a pcap (promiscuous, inbound only, 802.1Q/QinQ-aware nested BPF) and a pure-Python TLV walk processes it.
- **26 finding codes, 20 new CVEs.** Class A (13 structural codes, vendor-agnostic) catches the malformed-frame shapes behind lldpd CVE-2015-8011/8012/2020-27827, Cisco CVE-2018-0395/2021-34703/2023-20089/2024-20294/2026-20010, Juniper l2cpd CVE-2018-0007/2020-1641/2021-0277/2023-36849/2024-21618, OVS CVE-2022-4337/4338, Aruba CVE-2020-7121/2021-34618, FortiSwitch CVE-2021-26111, PAN-OS CVE-2025-0116 and SonicWall CVE-2021-20024. This includes the dual-stack (IPv4 + IPv6) Management Address checks. Class B (11 codes) screens advertised software; these are notes, not verdicts. Class C covers LLDP flood, plus forged neighbour once you click **Trust current**.
- **Verdicts:** `no-traffic`/`clean` < `observed` < `exposure` < `suspicious` < `attack`. All are existing tokens, so no new paging sets were needed. Wired into the Net Integrity rotation (`lldp`), Watchtower (`lldp_watch` source, MEDIUM and above), routes `/api/net/lldp-watch` + `/api/net/lldp-baseline`, and the CLI `lldp-watch [--pcap]`.
- **Self-test:** new `lldp` suite with 37 scenarios. It also runs the module's 1767-check conformance and 262-check scapy cross-check out of process. Validated live: the conformance attack pcap replayed with `tcpreplay` over a sealed-netns veth fired 23 codes.
- **CVE index:** 275 → 295 named, 234 → 254 detected (`docs/CVE.md` regenerated). CREDITS and README updated.
- **Visibility matrix:** new master image with the **LLDP Watch** tile in L2. `matrix_full` and the L7…L1 crops were re-cut (band edges unchanged), and the image cache-bust is now `?v=20261009-lldp`.
- **Docs:** [nettools.md › LLDP Watch](nettools.md#lldp-watch), [watchtower.md](watchtower.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md).

### 2026-10-08

#### [#931](https://github.com/PierreGode/Ragnar/pull/931) — feat(os): Ragnar OS — a prebuilt Raspberry Pi image
*branch `feature/ragnar-os`*

- **New:** flash-and-go image. Raspberry Pi OS (64-bit) Lite with Ragnar preinstalled, enabled, and headless-by-default — one arm64 image for Pi Zero 2 W, 3, 4, 5 and CM4/CM5. Built with pi-gen; everything lives under `os-image/` (`build.sh`, `config`, `stage-ragnar/`, `os-list.json`, `ragnar.conf.example`).
- **Installer:** `install_ragnar.sh` gains `--unattended` (answer every prompt from `RAGNAR_*` env vars) and `--image-build` (unattended + build-safe: enable units only, never start a service, touch a live kernel, or reboot — for use in a chroot). New env knobs: `RAGNAR_PROFILE`, `RAGNAR_DISPLAY`, `RAGNAR_INSTALL_ALL_DISPLAYS`, `RAGNAR_INSTALL_ADVANCED`, `RAGNAR_INSTALL_PISUGAR`, `RAGNAR_REBOOT`, `RAGNAR_FORCE_PI`. Interactive behaviour is unchanged.
- **Per-device first boot:** `scripts/ragnar-firstboot.sh` + `ragnar-firstboot.service` run once before `ragnar.service` — unique SSH host keys + TLS cert, optional `/boot/firmware/ragnar.conf` (hostname, display), optional mesh join — then self-disable.
- **CI:** `.github/workflows/build-os-image.yml` builds the image on an `os-v*` tag (and attaches `RagnarOS-*.img.xz` + `.sha256` to the Release), on every push to the `feature/ragnar-os` branch (artifact only), or on demand via **Run workflow**. Only a tag publishes a release; the baked Ragnar ref auto-follows whatever ref the run is on. Validated end-to-end with a native arm64 build on a Pi 5 (image intact, installer's `--image-build` guards all fired).
- **Pick your display during setup:** the Wi-Fi onboarding portal (the "Ragnar" AP page) now has an **Attached display** dropdown — choose your screen while entering Wi-Fi and, once connected, the panel shows the device's IP (no more hunting the network for it). A new `scripts/set_display_mode.sh` is the single source of truth that switches `ragnar.service` between the headless (`headlessRagnar.py`) and display (`Ragnar.py`) entrypoints; `ragnar-firstboot.sh` (via `ragnar.conf`), the portal, and the web UI's Config → Display all use it, so selecting a screen anywhere actually lights it up instead of dead-ending. Headless stays the default everywhere. The web UI's Display dropdown gains a **Headless** option so you can switch *back* too (both directions), and `/api/config` reports the live mode so the dropdown reflects reality. This is also the path for a box brought up on **Ethernet** that skips the portal entirely: reach it at `http://ragnar.local:8000` (avahi/mDNS is baked in) → Config → Display.
- **Batteries included:** the image now bakes the advanced scanners (Nuclei, Nikto, SQLMap, OWASP ZAP) in by default so everything Ragnar can do works offline on first boot; a board without the RAM to run them still boots (the runtime RAM gate idles them). Build with `RAGNAR_INSTALL_ADVANCED=no ./os-image/build.sh` for a smaller image that installs them on demand from the web UI.
- **First-boot Wi-Fi fix:** on a fresh image the legacy wlan stack (`dhcpcd`, standalone `wpa_supplicant.service`, `hostapd`, `dnsmasq`) is enabled by its Debian package defaults and fights NetworkManager for `wlan0` — the AP portal came up but joining a network left the interface down (`wlan0 down`). The installer (and `update_ragnar.sh`, idempotently) now disables those units so NetworkManager owns `wlan0`; `hostapd`/`dnsmasq` stay unmasked and are started on demand for AP mode.
- **Docs:** [Ragnar OS image](ragnar-os.md), [README (root)](../README.md), [docs index](README.md).

#### fix(serial): the CYD bridge no longer holds sniffer / Meshtastic ports when no CYD is connected
*branch `fix/cyd-serial-hog`*

- **Field report:** with the CYD USB-serial bridge enabled but no CYD plugged in, the Bluefruit LE Sniffer (gen 1) and a Meshtastic node showed as "held by cyd". Scanning only worked after releasing the port. Cause: the bridge opens every free CP210x/CH340 to listen for a CYD, and it published that port as a **hard** claim the moment it opened it. A configured port was also trusted outright and written to, whatever was on it.
- The claim is now **soft** (`cyd-probe`) until a CYD frame arrives. The new `serial_claims.take()` reserves a port and waits for soft holders. The bridge hands the port back within ~0.1 s and leaves it alone for 60 s. BLE Watch takes each port for its probe and capture. The Meshtastic picker and connect treat a soft hold as free. Only a port a CYD has answered on is held hard (`cyd`).
- **Configured ports are identified too:** nothing is written until a CYD answers. A silent port is released and retried every 60 s, and a port in use elsewhere isn't opened. The CYD status gains `identified`.
- New `tests/test_cyd_soft_claim.py`: hand-back, silent configured port, a real CYD keeping its port, and `take()` vs hard holders. The 163 related tests pass. Docs: [CYD hybrid node](cyd-hybrid-node.md), [blewatch](blewatch.md).

#### fix(ble): name an nRF52840 dongle that isn't running nRF Sniffer, and say how to flash it
*branch `fix/blewatch-nrf52-connectivity`*

- **Field report:** a USB-A nRF52840 dongle came back as "No BLE sniffer detected … `usb-Nordic_Semiconductor_nRF52_Connectivity` (1915:c00a) did not answer as an nRF Sniffer". The hardware is fine, but the dongle runs Nordic's **Connectivity** firmware (the image nRF Connect for Desktop installs), not nRF Sniffer.
- blewatch now recognises Nordic USB IDs **1915:c00a** (Connectivity) and **1915:521f** (Open DFU bootloader) from sysfs, without opening the port. The card says which one it found and how to fix it: press RESET → bootloader (red LED pulses, 1915:521f) → flash `sniffer_nrf52840dongle_nrf52840_4.1.1.hex` with nRF Connect Programmer, or over the SWD pads on a clone without that bootloader. A port with that firmware typed into the device field stops with the same reason. Ragnar flashes nothing itself.
- Self-test 34 → **36/36**. Docs: [blewatch — nRF52 dongle](blewatch.md#nrf52840-dongle-shows-up-as-nrf52-connectivity).

### 2026-10-07

#### fix(ble): live capture works out of the box: bundled nRF Sniffer extcap + correct Nordic parsing
*branch `fix/blewatch-live-capture`*

- **"nRF Sniffer extcap helper not found" is gone:** Nordic's **nRF Sniffer for Bluetooth LE 4.1.1** extcap (MIT) is now bundled in `python/nrf_sniffer/`. Its deps (`pyserial`, `psutil`) are already in Ragnar's requirements, so there is nothing to install. 4.1.1 drives both the Bluefruit LE Sniffer's **V2** firmware (nRF51, 460 800 baud) and nRF52 builds. Nordic's V2-era extcap is Python 2 only.
- **Four bugs that would have broken a real sniffer, found by checking against Nordic's protocol spec and source:**
  - the sniffer probe rejected **protocol v2/v3** replies; from v2 on, bytes 0–1 are a 16-bit payload length, so the Bluefruit V2 firmware went unrecognised
  - the **DLT-272** parser read the wrong offsets; it now follows the documented board + UART header + BLE header layout, including LE Coded
  - the helper was handed a `/dev/serial/by-id/…` path, which its `split('-')` can't parse; blewatch now passes `PORT-VERSION` on the real tty, and the bundled copy uses `rsplit` as Adafruit's guide advises
  - the helper was **re-discovering the baud rate** itself; the probe's rate is now passed in
- A failed capture now reports why (exit reason, plus Nordic's log path) instead of silently returning nothing. An unplugged port is caught up front.
- **A port typed into the device field is now checked too.** Previously a manually chosen port skipped detection and went straight to capture. That is how a field report with a Bluefruit LE **Friend** on `/dev/ttyUSB0` ended in "extcap helper not found" instead of "this is a Friend, not a sniffer". The device field, `-i` and `$RAGNAR_BLE_SNIFFER` now get the same firmware check.
- Self-test 27 → **34/34**: v2/v3 ping replies, DLT-272 v2/v3 records, a **cross-check against Nordic's own `SnifferAPI.Packet` decoder** for v1–v3, a DLT-272 pcap replay, and the extcap command line. The full live path (probe → bundled extcap → pcap → findings) was also run against an emulated v3 sniffer on a pty: 312 frames parsed, findings raised. Not yet run against a physical sniffer. Docs: [blewatch — live capture](blewatch.md#live-capture-bundled-nordic-extcap).

#### fix(ble): find the Bluefruit LE Sniffer by firmware, and name a Bluefruit LE Friend
*branch `fix/blewatch-sniffer-detect`*

- **Autodetect never found a real Adafruit Bluefruit LE Sniffer (#2269).** It matched USB names (`*Sniffer*`, `*Adafruit*`, …), but the board enumerates only as a plain **Silicon Labs CP210x** bridge. blewatch now asks each CP210x / Nordic / SEGGER port what firmware it runs: a SLIP **PING** in the Nordic nRF Sniffer UART protocol (1M, then 460 800 baud, which covers nRF51 and nRF52), then `ATI` at 9600.
- A **Bluefruit LE Friend** (same nRF51822 board, AT-command firmware) is now named as such instead of "no sniffer", with the fix: flash nRF Sniffer over SWD; switch and DFU-button positions can't change it. The BLE Watch card lists every USB serial port and what answered on it. `blewatch --list-devices` prints the same table (`--no-probe` = names only).
- The probe skips ports other Ragnar components hold (`serial_claims`), and live capture now claims its port. Extcap lookup adds the Pi's `aarch64`/`armhf` Wireshark paths and resolves the extcap's own interface name.
- Self-test 19 → **27/27** (SLIP codec, PING_RESP/version, Friend `ATI`, an ESP32 boot log as a negative control, firmware-not-name selection). The probe was also checked against emulated sniffer, Friend and silent devices on ptys. Not yet validated on a flashed sniffer. Docs: [blewatch — which board, and how to plug it in](blewatch.md#which-board-and-how-to-plug-it-in).

#### [#926](https://github.com/PierreGode/Ragnar/pull/926) — feat(net): Modbus Watch — passive Modbus/TCP posture monitor
*branch `feature/modbus-watch`*

- New in-app watcher **Modbus Watch** (Network → Diagnostics → **L7** → Passive · network services; L7 count 28 → 29), from Solarflere's `modbuswatch` engine vendored as the package `python/modbuswatch/` (relative imports, so its `findings` / `state` modules cannot collide with DNS Watch's)
- 11 codes `MBW-001`…`MBW-041`. Learn-then-arm master baseline per PLC and unit ID, kept in `data/modbus_watch.json` with **Arm now** / **Re-learn**. Findings: off-baseline writes and function codes, FC8 **Force Listen Only** / restart, UMAS + the **ModiPwn** sequence, Read-Device-ID bursts, unit-ID sweeps, malformed MBAP/PDU framing, Modbus outside a declared OT subnet, plain 502 to an 802/TLS host. Dual-stack, including IPv6 behind extension headers
- New verdict `plc-abuse` pages in the Network Integrity Monitor (`learning` counts as clean); HIGH/MEDIUM findings feed **Watchtower** (`modbus_watch`); added to the background rotation, `GET /api/net/modbus-watch`, `GET/POST /api/net/modbus-baseline` and CLI `modbus-watch` (with `--pcap` replay)
- **4 new CVEs** (index 271 → **275** named / 230 → **234** detected): CVE-2021-22779 (ModiPwn), and CVE-2019-14462 / CVE-2019-14463 / CVE-2024-10918 (libmodbus framing, flagged as a trigger only)
- Detector Self-Test: new `modbus` suite 30/30, including Scapy pcap replays over IPv4, IPv6 and IPv6 with an extension header. Upstream verifier 32/32. Checked on live sockets in a sealed network namespace: the learning scan stays clean, the attack scan reads `plc-abuse` on both families, and the learned master stays quiet
- Updated **module visibility matrix** with the Modbus Watch tile (L7, on-path unicast tier C): `docs/ragnar_osi_visibility_matrix.jpg` and the per-layer web crops in `web/images/osi/` re-cut (band edges unchanged), image cache-bust bumped
- **Docs:** [nettools.md](nettools.md) "Modbus Watch", [watchtower.md](watchtower.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md)

#### [#925](https://github.com/PierreGode/Ragnar/pull/925) — feat(sdr): RF Waterfall always visible in Signal Intelligence
*branch `feature/rf-waterfall-always-visible`*

- The **RF Waterfall page** button in Signal Intelligence → RF tools used to hide until a HackRF or RTL-SDR was detected (and `/rf-waterfall` 404'd without one). The page now collapses the panel of any radio that isn't connected, so the button is **always shown** and the route is **always served**. The button tooltip lists the live radios and now counts the **ESP-SDR** too (it was missing). The demo toggle now only controls the synthetic feed. ADS-B / Pager / VOR keep their RTL-SDR gating.

#### [#924](https://github.com/PierreGode/Ragnar/pull/924) — feat(net): PTP Watch v6 — ITU-T telecom profiles + CMLDS
*branch `feature/ptp-watch-v5`*

- Re-vendored **ptpwatch v6** with the Ragnar adapter re-appended; registry 56 → **66** codes
- New **Class P** (`PTP-P01`…`P11`, no P07): conformance against a declared ITU-T profile — **G.8275.1**, **G.8275.2**, **G.8265.1** (domain range, transport, multicast vs unicast, peer-delay, priority1, clockClass traceability, G.8275.1 destinations, G.8265.1 correctionField / stepsRemoved). Off until a profile is picked: new **Profile** list on the PTP Watch card and `profile=` on `GET /api/net/ptp-watch` (unknown values rejected)
- gPTP peer-delay rules (`PTP-H01/H02/H08/V03`) now also watch **CMLDS** (`majorSdoId 2`, 802.1AS-2020)
- Same findings as upstream v6 on all six of the author's captures, with and without a profile; author tiers on the Pi 5: scenarios 139/139, conformance 1115/1115, self-verify 94/94, ESMC cross-check 0 mismatches; in-app PTP self-test 14 → 19, all 48 Detector Self-Test suites green from the web path
- No new CVEs (index unchanged at 271 / 230); the PTP card's stale "42 finding codes" now reads 66
- **Docs:** [nettools.md](nettools.md) "PTP Watch"

#### [#923](https://github.com/PierreGode/Ragnar/pull/923) — fix(sdr): RF Waterfall went all-black after the ESP gain controls
*branch `fix/rf-waterfall-esp-gain-hwui`*

- The ESP-SDR real **Gain** / **FFT-bins** controls gave the ESP panel its own `espTrim` branch in `buildHardware`/`buildResolution` (creating `.eagc`/`.egain`/`.ebins`), but `_hwUI` was never given a matching branch — it still ran the HackRF path and did `querySelector('.hlna').value = …` on an element the ESP panel no longer has. That **threw inside the ESP scope's constructor**, aborting start-up before the polling loop and `window.RFWF` were set up, so **all three waterfalls (RTL / HackRF / ESP) went black with no readings**. Added the missing `espTrim` branch to `_hwUI` so the ESP panel refreshes its own gain UI instead of touching HackRF-only elements. Gain and FFT-bins controls work; the page runs again.

#### [#922](https://github.com/PierreGode/Ragnar/pull/922) — fix(ble): BLE Watch card missing from L2 after #921
*branch `fix/blewatch-card-l2`*

- The BLE Watch card shipped in #921 still sat in the **L7** panel: the commit moving it to **L2** landed on another branch and missed the merge. It now lives at **Network → Diagnostics → L2 Data Link → Passive · Bluetooth LE**, the L2 description mentions it and the L2 layer badge counts it (13 → 14).

### 2026-10-06

#### [#921](https://github.com/PierreGode/Ragnar/pull/921) — feat(ble): BLE Watch — passive Bluetooth Low Energy attack monitor
*branch `feature/blewatch-ble-sniffer`*

- New passive, **detection-only** BLE monitor (`python/blewatch.py`), the Bluetooth counterpart to the Wi-Fi WIDS / ND spoofing watchers. The RX is done by an **external nRF Sniffer over USB — both generations supported: nRF51** (Adafruit [Bluefruit LE Sniffer](https://www.adafruit.com/product/2269)) **and nRF52** (nRF52840 Dongle/DK); Ragnar only parses the captured BLE Link-Layer PDUs with a hand-rolled raw-byte parser (no dissector), and the PDU is identical across both so parser and findings are shared. 16 stable `BLE-0xx` findings across two layers:
  - **Advertising:** device/beacon **clones** (`BLE-001`), **two radios sharing one address** (`BLE-002`), **public-address reuse across names** (`BLE-003`), **RPA rotation storms** (`BLE-004`), **beacon spoof** (`BLE-005`), per-AdvA + advertiser **floods** (`BLE-006/007`), **BLE-spam tooling** signatures — Flipper / "Sour Apple" / Fast-Pair / Swift-Pair (`BLE-013`), vendor-shape mismatch (`BLE-015`), **GATT service masquerade** (`BLE-016`), malformed PDUs (`BLE-014`)
  - **Connection** (when the sniffer follows a link): **CONNECT_IND hijack** (`BLE-008`) and **race / MITM** (`BLE-009`), **LL_VERSION_IND swap** (`BLE-010`), **Just-Works pairing downgrade** (`BLE-011`), **forced re-pair storm** (`BLE-012`)
- **Both paths:** a standalone binary (`--self-test` · `--replay` pcap · `--list-devices` · opt-in least-privilege `scripts/blewatch.service`) and an in-app **BLE Watch** card (Network → Diagnostics → **L2** → Passive · Bluetooth LE). Device-gated — with no sniffer attached it says so plainly instead of pretending to listen. HIGH/CRITICAL findings reach Watchtower; the detector self-test joins **validate detectors**. Route `/api/net/ble-watch`, CLI `ble-watch`.
- Reads classic pcap DLT **256** (`BLUETOOTH_LE_LL_WITH_PHDR`) and **251** (`BLUETOOTH_LE_LL`) fully; Nordic **272** best-effort (**unvalidated on hardware** — no sniffer on the dev box). `blewatch --self-test` **19/19**. Docs: [docs/blewatch.md](blewatch.md).

#### [#920](https://github.com/PierreGode/Ragnar/pull/920) — feat(net): NTP Watch v11 + PTP Watch v4 (SyncE / ESMC)
*branch `feature/ntp-v11-ptp-v4`*

- **NTP Watch v11** (in-app `_ntp_analyze`): new critical verdict **`crash-exploit`** for an **oversize NTP datagram** (> 1500 bytes, CVE-2016-9312 — the v6 deferral, now read from tcpdump's true length) and a **mode-6 `count` overrun** past the 468-octet spec maximum or the datagram (CVE-2019-6444 / CVE-2019-6443, ntpsec)
- **Dual-stack**: the NTP parser was IPv4-only and silently skipped every IPv6 packet; IPv6 is now parsed, NTP behind an IPv6 extension header is captured (shared EH clause), and a `::1` / `::ffff:127.x` source is caught by the loopback ACL-bypass rule (CVE-2014-9298 / 9751)
- **False-positive fix**: Autokey EF parsing now runs only on modes 1–5 (as upstream) — a normal full-size `ntpq` response was raising a false critical `autokey-exploit`; Autokey length checks use the true wire length, not the 512-byte snaplen
- **PTP Watch v4**: re-vendored engine + the Ragnar adapter; new **Class S** (SyncE / ESMC, G.8264, `PTP-S01`…`S10`, no CVEs exist), registry 46 → 56; capture filter admits ESMC (plain or VLAN-tagged, LACP excluded). Same findings as upstream on all six of the author's captures
- Self-tests: NTP 40 → 55, PTP 12 → 14; all 47 Detector Self-Test suites green from the web path. Author tiers on the Pi 5: PTP scenarios 106/106, conformance 910/910, self-verify 79/79, ESMC cross-check 0 mismatches
- CVE index 271 named / 230 detected; the index generator now skips a placeholder ID (CVE-2024-99999) used only in ptpwatch's own mutation-test fixtures
- **Docs:** [nettools.md](nettools.md) "NTP Watch" + "PTP Watch", [CVE.md](CVE.md), [CREDITS.md](CREDITS.md), [README (root)](../README.md)

### 2026-10-05

#### [#919](https://github.com/PierreGode/Ragnar/pull/919) — fix(sdr): real Gain + FFT-bins controls for the ESP panel (were HackRF no-ops)
*branch `feature/esp-sdr-waterfall`*

- The ESP panel was built on the HackRF template, so its **Hardware** section showed HackRF **LNA/VGA/amp/antenna** sliders and its **Resolution** section a `hackrf_sweep` **RBW** dropdown — all **dead** (the ESP backend ignored `lna/vga/amp/antenna/bin_hz`). Replaced with the ESP's real controls:
  - **Gain**: Auto (hardware AGC, default) or a manual gain index (0..max from the firmware's `LIMITS?`), sent as `GAIN HARDWARE` / `GAIN MANUAL <i>`. Verified on hardware: index 10 → ~−66 dBFS, 82 → ~−16 dBFS
  - **FFT bins**: 256 / 512 / 1024 / 2048 (RBW = sample rate ÷ bins); the capture span still follows the band/zoom
- Both apply live via the fast retune. Backend `esp_sdr.start(gain=…, fft_bins=…)`, exposed in `/status` (`gain`, `gain_hardware`, `gain_limits`, `fft_bins`); the ESP panel no longer sends HackRF params. `esp_sdr.selftest` 18/18

#### [#919](https://github.com/PierreGode/Ragnar/pull/919) — feat(sdr): ESP-SDR frequency trim (FOFS) + Wi-Fi auto-calibration
*branch `feature/esp-sdr-waterfall`*

- The ESP32 has no TCXO, so its LO drifts a few ppm with temperature. New **Frequency trim** control (ESP panel → Settings) corrects it at the LO via the firmware's `FOFS <kHz>` command — verified on real hardware to shift the spectrum **1:1 in kHz** (+FOFS → +kHz). Set an offset by hand (shows the ppm equivalent), or **Auto-trim (Wi-Fi)**
- **Auto-trim** runs a high-res 2.4 GHz sweep and nulls the drift against the **2.4 GHz Wi-Fi channel centres** (ch 1/6/11). It is self-validating — it only applies a correction when **two channels agree within 40 kHz** and the result is inside the crystal's physical range (~±100 kHz); in a congested 2.4 GHz environment it **declines rather than mis-calibrate** and points you at manual trim or a HackRF cross-reference. Measured edges are sub-bin interpolated; the trim persists across restarts (`data/esp_sdr_fofs.json`, git-ignored)
- **vs HackRF** cross-reference — the most accurate trim: both radios sweep the same narrow ~40 MHz window (around Wi-Fi ch 6) and the ESP spectrum is **cross-correlated against the HackRF's** (resolution-matched, sub-bin peak). Both see the same ambient RF, so overlapping-channel contamination cancels — it works where the ambient-Wi-Fi lock can't. Applies only on a strong correlation (≥0.5). Validated synthetically (recovers a known shift; accurate on a narrow window where the full band is too coarse)
- New backend `esp_sdr.set_fofs` / `auto_trim` / `calibrate_vs_reference` / `trim_state`, route `/api/net/esp/trim` (GET state · POST `{khz:N}` manual · `{auto:1}` Wi-Fi · `{hackrf:1}` HackRF cross-ref); FOFS is sent on every capture start and is part of the start signature so a trim change re-applies live. `esp_sdr.selftest` 18/18 (adds Wi-Fi-offset + cross-correlation checks)

#### [#919](https://github.com/PierreGode/Ragnar/pull/919) — feat(sdr): ESP-SDR as a third live RF Waterfall panel
*branch `feature/esp-sdr-waterfall`*

- The **RF Waterfall** page (`/rf-waterfall`) now stacks a third live panel: an **[ESP-SDR](https://espargos.net/espsdr/) node** — any ESP32 flashed with the ESP-SDR firmware — streaming **on-chip FFT power spectra** over its native USB serial link, no dedicated SDR hardware needed. On an **ESP32-S3** it covers the 2.4 GHz ISM band (~2.2–2.7 GHz usable): Wi-Fi, Bluetooth, microwave ovens, drones, jammers
- New backend `esp_sdr.py` speaks the firmware's `SPEC` protocol (newline commands + binary `SPC1` frames), decodes each frame to **dBFS** the way ESP-WebSDR does (`code/mult − 84.3`, with the fftshift + I/Q-axis-flip bin order), max-holds to a steady ~50 rows/s (near the browser's refresh ceiling — the ESP computes FFTs on a fixed window at hundreds/s, so unlike the sweeping HackRF/RTL it scrolls fast) and hands the web layer the **same frame contract** (`power[]` + `band_mhz` + `floor_dbm`) the HackRF/RTL panels use. Receive-only
- New routes `/api/net/esp/{status,start,stop,frames,selftest}` mirror the HackRF endpoints; the page gate (`_any_sdr_present`) serves the page when only an ESP node is attached
- Unlike the sweeping HackRF, the ESP captures one fixed FFT **window** (centre = band, span = sample rate 16/40/80 MHz); a narrower zoom drops to a lower sample rate for finer resolution (down to ~31 kHz/bin). Presets `2.3G · 2.4G · 2.45G · 2.6G`
- The node is **auto-discovered** on any Espressif serial port (env override `RAGNAR_ESP_SDR_PORT`), and coexists with other ESP32s on the bus (e.g. a GPS node) — it only claims a port that answers the ESP-SDR handshake. A capture left streaming by a crashed/killed client is **self-healed** on the next probe (a `RELEASE` doubles as the `SPEC` stop byte, and the half-closed CDC read is tolerated)
- Removed the manual **Scroll rate** control (Slow/Normal/Fast) from the page. Every waterfall now simply **follows the rate its data arrives**: live rows are genlocked to their producer timestamp (unchanged), and the slow-sweep hold-fill now scrolls at the panel's own *measured* rate (`s._nom`) instead of a fixed pick — a fast engine scrolls fast, a ~1/s `rtl_power` sweep scrolls at ~1/s. Applies to all panels (RTL/HackRF/ESP)
- **Auto collapse / expand** of the three panels: an idle panel collapses to a slim header row and an active (live/synthetic) one expands, automatically. A chevron button in each panel header overrides it, and the manual choice holds until that panel's state next changes. The **SDR check** panel (Wi-Fi Analyzer) now also reports the ESP-SDR line alongside RTL-SDR and HackRF
- Hardened ESP-SDR self-recovery: `flush()` the SPEC stop byte ahead of the backlog during lease sync, so a device left streaming by a killed client (even after a long capture) is reclaimed on the next probe in well under a second
- **Root-cause fix for the real instability:** ModemManager was probing the ESP32's `ttyACM` "USB JTAG/serial debug unit" with AT commands + DTR/RTS toggles (it looks like a cellular modem), which reset the chip and wedged captures at random. Install/update now drop a udev rule (`99-ragnar-espsdr.rules`) tagging all Espressif devices (VID `303a` — ESP-SDR *and* the ESP32 GPS/wardrive nodes) `ID_MM_DEVICE_IGNORE`, so MM leaves them alone; real LTE modems for the cellular-uplink feature are unaffected. The device now stays rock-solid across detection polls
- A **⚡ Flash ESP32** button in the ESP panel header links to the ESP-SDR browser flasher (`espargos.net/espsdr/app/flash.html`, Web Serial) — visible even when the panel is collapsed, so a blank/undetected board can be flashed in a click
- Verified on real hardware (ESP32-S3 on `/dev/ttyACM1`): `esp_sdr.selftest` 11/11, live 2.4 GHz capture showing real on-air energy, zoom tuning to 16 MS/s, clean stop/detect, and self-recovery after a `SIGKILL` mid-stream

#### [#918](https://github.com/PierreGode/Ragnar/pull/918) — feat(mesh): PCAP view as a collapsible box inline on each capture row
*branch `feature/mesh-pcap-view-collapsible`*

- The on-screen PCAP **View** is now a **collapsible box on the capture's own row** (▸ View / ▾ Hide / ✕ Close) instead of a single panel at the bottom of the list. The packets expand **in place**, so nothing scrolls away or navigates off-page — much better on a phone
- Open panels **survive the background mesh refresh**: each expanded capture's decoded packets are cached client-side (`_meshCaptureOpen`), so a periodic re-render keeps them open instead of collapsing them. Switching to another node clears the set
- **Named per Ragnar unit**: the view header reads *Packets · <Viking name>* and a downloaded capture saves as `<Viking-name>_<id>.pcap` (falling back to label / Tailscale short name), instead of a raw node id — resolved server-side from the unit's reported identity
- Verified: the list renders with one row expanded inline at phone (400px) width — summary header (with the unit name), protocol chips, top sources and the scrollable packet list all sit between the rows, no page overflow; app imports with the naming helper present

#### [#917](https://github.com/PierreGode/Ragnar/pull/917) — feat(mesh): view PCAP capture contents on screen (not only download)
*branch `feature/mesh-pcap-view`*

- Each finished capture on the node page now has a **View** button next to **Download**. View decodes the `.pcap` and shows its **packets on screen**: a summary header (packets shown / of total, byte size, a per-protocol tally as colour chips, and the top source addresses) over a scrollable monospace **packet list** — so you can see what was captured without opening Wireshark
- The hub reads the file with `tcpdump -nr` over the tailnet (self or peer) and returns a bounded packet list (default 300, max 2000 lines) plus the summary; new `pcap_capture.view()` + rough protocol classifier
- New routes: worker `GET /api/mesh/capture/view/<id>` (peer-readable) and operator `GET /api/mesh/peer-capture/view` (session-only, relays to the chosen unit)
- Verified: `pcap_capture.selftest()` 14/14 (adds protocol-classifier + source-regex checks); live loopback `view()` (decoded 10 of 30 packets, protocol tally, top source, truncation flag); app imports with both view routes registered; view panel rendered against real Tailwind at desktop and phone (400px) widths

#### [#916](https://github.com/PierreGode/Ragnar/pull/916) — feat(mesh): downloadable trace route / ping / diagnose results
*branch `feature/mesh-probe-download`*

- Each **Trace route**, **Ping** and **Diagnose** result on a unit's node page now has a **⬇ Download** link alongside the on-page display — it saves the result as a plain-text report (parsed summary plus, for trace/ping, the raw `traceroute`/`ping` output). Built client-side from the result already in the browser (Blob + `<a download>`), so there is no re-run and no server round-trip; filenames are `trace_<target>_<ts>.txt` / `ping_…` / `diagnose_…`
- No backend change — the probe/diagnose endpoints already return everything the report needs
- Verified: report builders against mock trace/ping/diagnose payloads (hop table, loss/RTT, category/hint/error); results render with the Download link at desktop width

#### [#915](https://github.com/PierreGode/Ragnar/pull/915) — feat(mesh): live PCAP capture on the Ragnar fleet node page
*branch `feature/mesh-pcap-capture`*

- New **Packet Capture** feature on a unit's node page, next to Traffic Analyzer / Integrity / Threats / Watchtower: start a **bounded** `tcpdump`-to-`.pcap` on any reachable unit (self or peer), pick interface / duration / packet cap / optional **BPF filter**, watch live progress (packets · bytes · elapsed), and **Download** the finished `.pcap` — the real frames for Wireshark, which the Traffic Analyzer (text stats only) never writes
- New `pcap_capture.py` capture engine — strictly bounded (defaults 5 min / 100 MB / one capture at a time, oldest pruned), validates interface + BPF (no option/shell injection), runs `tcpdump` directly as root or via `sudo -n` otherwise. Selftest 10/10; live loopback capture verified (bounded stop, valid pcap, packet count)
- Mesh plumbing mirrors scan delegation: **worker** routes on each unit (`POST /api/mesh/capture/start`, `cancel/<id>`; peer-readable `GET …/status/<id>`, `/list`, `/download/<id>`) with the two writes added to the exact-path **peer-write allowlist**; **operator** routes (`/api/mesh/peer-capture/*`, session-only) relay to the chosen unit and, for a peer, **stream the `.pcap` back over the tailnet** (WireGuard) straight to the browser. Trust boundary is the mesh tag, same as control/scans. A `capture` block was added to the mesh `features` payload so the node page shows interfaces + recent captures per unit
- Docs: [mesh.md](mesh.md) *Live packet capture (PCAP)* section + security-model allowlist; README mesh line
- Verified: `pcap_capture.selftest()` 10/10; live loopback capture (20-packet cap → valid pcap read back by tcpdump); capture card rendered against the real pruned Tailwind at desktop and phone (400px) widths (controls/rows wrap, no overflow)

### 2026-10-04

#### [#914](https://github.com/PierreGode/Ragnar/pull/914) — feat(mesh): node filters + actions (trace the jumps) on both the Ragnar fleet and Meshtastic node lists
*branch `feature/mesh-node-filters-actions`*

**Ragnar Mesh (Tailscale fleet) — Mesh Nodes card:**
- **Filter/sort toolbar** above the list (appears once there is more than one peer): search by name / unit number (`3`, `03`, `unit 03`) / site label / hostname / tailnet IP; filter by status (*All / Online / Needs attention / Unreachable / Not polled*); sort by name, unit number, worst **severity**, open **alerts**, or **CPU**. A *Showing X of Y* counter plus **Reset**. All client-side over the already-polled roster — **no round-trip**, instant even on a Pi Zero; your own unit is never filtered out
- **"Needs attention"** reuses the exact Mesh Health test (unreachable, offline, node-key warning/expiry, undervoltage, or a high/critical finding), so the filter and the summary agree
- **Node-page Actions bar** — probes a peer *from the unit you are looking at*: a **Tailnet path** line (direct WireGuard vs. relayed via DERP + region, from already-polled data, no probe), **Trace route** (`traceroute` drawn as a hop list — "the jumps" — with a hop-count badge), **Ping** (loss + min/avg/max RTT), plus the existing **Diagnose** and a **Copy IP**. An unreachable node gets Trace + Ping next to **Diagnose** on its banner, to show where the path dies
- New `POST /api/mesh/probe` (`{ip, kind: "trace"|"ping"}`), session-gated like `/api/mesh/diagnose` and **not** peer-callable. The target is pinned server-side to the known mesh roster (self or a tagged peer), so the route is a fleet tool, not an arbitrary-target traceroute box

**Meshtastic — Mesh Nodes page (`/mesh-nodes`):**
- **Filter/sort toolbar** over the node table: search (name / id / hardware / role), a role picker built from the roles present, an activity/attribute filter (Active &lt;15m, Heard &lt;2h, Has GPS, Direct 0-hop, Multi-hop), and sort by heard / name / SNR / hops / battery. Self first; *Showing X of Y* in the caption
- **Per-node actions** (click a row): **Trace route**, **Message** (prefills the send box with the node id), **Focus on map**, **Copy ID**
- **Trace route (see the jumps)** — Meshtastic's own traceroute: draws the LoRa path `you → relay (SNR) → … → target (SNR)` with per-link SNR and a hop count. The library call blocks, so it runs on a background thread and the reply is captured off the receive bus; needs a connected USB node (MQTT can't trace) and can take 10–40 s (airtime + firmware rate-limit). New `POST /api/net/mesh/traceroute` + `GET /api/net/mesh/traceroute/result?id=`

- Docs: [mesh.md](mesh.md) (fleet filters + path/trace/ping) and [sdr-subghz.md](sdr-subghz.md) (Meshtastic filters + traceroute, API rows); README mesh lines
- Verified: `traceroute`/`ping` parsers against live loopback output; Meshtastic traceroute-reply parser via `meshtastic_node.selftest()` (32/32, incl. hop-chain order, /4 SNR scaling, name resolution); filter/sort/search + all renderers against mock payloads; offline chromium render of both cards at desktop and phone (400px) widths

#### [#913](https://github.com/PierreGode/Ragnar/pull/913) — docs: wardrive firmware comparison on the ESP32-C5
*branch `docs/wardrive-comparison`*

- New [wardrivecomparison.md](wardrivecomparison.md): Huginn vs Piglet measured on the same Seeed XIAO ESP32-C5 (Huginn → Piglet → Huginn, 10 min each, Pi 5 `wlan0` as drift tracker). Huginn sweeps in ~5.3 s vs 9.7 s (1.8× more detections/min, plus BLE); Piglet hears slightly more per sweep; Huginn's scan-timing calibration; open issue with one channel-5 AP after `show_hidden`
- Linked from the [docs index](README.md)

#### [#912](https://github.com/PierreGode/Ragnar/pull/912) — fix(rf-waterfall): keep the scroll flowing on a slow sweep instead of freezing
*branch `fix/rf-waterfall-smooth-scroll`*

- **Symptom:** the RF Waterfall froze for ~1 s every couple of seconds, then jumped to catch up, instead of scrolling as a smooth constant flow
- **Root cause:** live rows are genlocked to their producer timestamp behind a ~0.6 s buffer. The real-time IQ engine feeds 16 rows/s so the buffer stays full and the scroll is smooth — but wide sub-GHz bands fall back to the `rtl_power` sweep, which emits only ~1 row per completed sweep (`-i 1`). That gap is longer than the 0.6 s buffer, so the playhead starves between sweeps: freeze, then a jump when the next frame lands (same for any wide/slow producer, e.g. a wide HackRF span)
- **Fix:** when the queue drains between frames, hold the last line and scroll it at the chosen **Scroll rate** (Slow/Normal/Fast = 5/12/24 rows/s) until real data resumes — the way SDR++/gqrx scroll on a slow sweep. New spectrum still arrives at the engine's true rate and **Rows/s** still reports it; the hold only keeps the picture moving
- Held rows are recorded in history with their own wall-clock time, so the time grid, repaint, scroll-back and CSV export stay 1:1 with the pixels on screen; measurement, detection and the noise-print recorder see only real rows. A fast engine never starves, so the hold never engages there (IQ path unchanged); a genuine multi-second stall stops the hold and lets the panel raise its waiting veil
- Verified by pacing simulation: `rtl_power` ~1/s now scrolls at a constant 12/s with ≤67 ms hitches (was ~1 s freezes); IQ 16/s is unchanged (zero hold rows). Not yet confirmed on live hardware (the DVB-T driver was holding the dongle on the dev box)
- Also changed the **default colour window** to a fixed **Ref level −50 dB, Range 15** (top −50, bottom −65) instead of auto-range; a per-browser setting saved in Settings → Display range still wins
- **Docs:** [rf-waterfall.md](rf-waterfall.md) "Sub-GHz engine" — rewrote the steady-flow note, added "No freeze on a slow sweep"

#### [#911](https://github.com/PierreGode/Ragnar/pull/911) — feat(net): Liebert Guard v2 — bounded reassembly
*branch `feature/liebert-guard-v2`*

- Vendored **liebert_guard v2**: reassembly is now incremental with a per-flow work budget (`MAX_WORK` 200,000 steps, `MAX_CANDS` 16), so a stream of tiny TCP segments can no longer make one frame expensive — on the Pi 5, 1,524 one-byte segments went from **12.35 s to 0.08 s**
- Same codes (LG-001/002/003/101), CVEs and output; new limit: a head or request line split into more than ~630 in-order one-byte segments is not judged
- Conformance tier updated (493 → 501). All author tiers pass on the Pi 5 (ARM64): module 198 incl. live loopback, conformance 501, scapy 554, perf 29, unit verifier 74; Detector Self-Test 206/206, all 47 suites green from the web path
- **Docs:** [nettools.md](nettools.md) "Liebert Guard"

#### [#910](https://github.com/PierreGode/Ragnar/pull/910) — fix(gc9a01): stop the round TFT showing only static
*branch `fix/gc9a01-spi-speed`*

- **Root cause:** the GC9A01 1.28" round display driver hardcoded SPI at the panel's 40 MHz maximum. Over Dupont/jumper wiring that clock corrupts the init-sequence command bytes, so the controller is never configured and the panel shows only its power-on noise ("snow"/static)
- Default SPI clock lowered to a safe **20 MHz**, matching the conservative approach of the ILI9486 driver
- Added environment overrides mirroring the 3.5" TFT driver: `RAGNAR_GC9A01_SPI_HZ`, `RAGNAR_GC9A01_MADCTL`, `RAGNAR_GC9A01_INVERT`, and `RAGNAR_GC9A01_RST_PIN` / `_DC_PIN` / `_BL_PIN` (`-1` disables backlight control). Users can drop the clock further (`10000000`) if still noisy
- Display inversion (`INVON`) and MADCTL are now env-tunable instead of hardcoded; backlight pin respects `-1`
- New "1.28" GC9A01 round TFT" section in [Display Controls](DISPLAY_CONTROLS.md) with wiring and a static/snow troubleshooting table

#### [#909](https://github.com/PierreGode/Ragnar/pull/909) — feat(mesh): pick the Meshtastic MQTT region
*branch `feature/meshtastic-mqtt-region`*

- **Region picker** next to the MQTT Topic box on Mesh Nodes and Mesh Map: All regions (`msh/+/2/#`), or one region root (`msh/EU_868/#`, `msh/US/#`, ANZ, CN, JP, …) including country and city sub-topics; *Custom topic* for a hand-typed filter. Choice is remembered per browser
- Changing the topic while MQTT is on reconnects at once, and the backend drops the old region's nodes/messages (`MeshMqtt.connect`)
- Region list served by `detect()` (`mqtt_defaults.regions`); `mqtt_region_topic()` + 4 self-tests (26/26)
- **Region badge on every MQTT message** (e.g. `EU_868/SE`, `US`, `ANZ`), read off the topic by `mqtt_topic_region()`; hover shows the full topic; map popups show **Region** for MQTT stations. +2 self-tests (28/28)
- **Docs:** [sdr-subghz.md](sdr-subghz.md) "Choosing a region" / "Where a message came from"

### 2026-10-03

#### [#908](https://github.com/PierreGode/Ragnar/pull/908) — fix(wardriving): Piglet sync — newest drive first, give up on stuck files, sync on plug-in
*branch `feature/piglet-sync-newest-plugin`*

- **Newest first:** with Piglet v2.61 `LIST` carries each file's last-write time; Ragnar fetches the newest drive first (unknown times next, previously failed files last). On a full card the first field sync imported months-old drives before the new ones
- **Stuck files:** SD read errors (`@PG ERR read-error`, v2.61) stop that file at once; 2 no-progress resumes abandon it; a failed file waits 6 h before a retry and is skipped after 3 failed syncs (`unreadable`); a vanished port stops the sync instead of failing every remaining file
- **Sync on plug-in:** new `PlugWatcher` syncs a Piglet when it's plugged in even with wardriving stopped (Espressif native-USB devices only, once per plug-in, respects serial claims; defers to the wardriving listener while it runs). Button and watcher share one guarded `_piglet_sync_on_port()`
- **Docs:** [wardriving.md](wardriving.md) "USB sync of solo drives"

#### [#907](https://github.com/PierreGode/Ragnar/pull/907) — feat(net): Liebert Guard + updated visibility matrix
*branch `feature/liebert-guard`*

- **Liebert Guard**, the companion to APC Guard for Vertiv / Liebert power cards: vendored stdlib-only `python/liebert_guard.py` replayed in-app from a bounded `tcpdump` capture of the card's HTTP port. **LG-001** RomPager banner below 4.34 (**Misfortune Cookie**, CVE-2014-9222 — Liebert MPH / RPC-1000), **LG-002/003** unparseable / patched banner, **LG-101** HTTP method over 64 bytes (CVE-2025-41426 — Liebert RDU101 / IS-UNITY overflow)
- Card in **Diagnostics → L7** right after APC Guard (port picker); `GET /api/net/liebert-guard`, CLI `liebert-guard` / `liebert-guard-selftest`; Detector Self-Test row **206/206** (module tier in its own interpreter, incl. live loopback capture)
- Opt-in hardened `scripts/liebert_guard@.service` → `/var/log/ragnar/liebertguard.jsonl`, tested on the Pi 5; runs as `ragnar` (a dynamic user would move `/var/log/ragnar`)
- Watchtower: Liebert sources, `note` as headline, attempt source = client / banner source = card
- New **module visibility matrix** (52 detectors) in the docs and the web UI reference cards; CVE index 268 named / 227 detected
- **Docs:** [nettools.md](nettools.md) "Liebert Guard", [watchtower.md](watchtower.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [README (root)](../README.md)

#### [#906](https://github.com/PierreGode/Ragnar/pull/906) — feat(wardriving): import Piglet solo drives over USB
*branch `feature/piglet-serial-sync`*

- A drive done with Piglet on its own only lived on its SD card. Piglet firmware **v2.60** (SerialSync) answers `@PIGLET HELLO/LIST/GET` on its USB port, and new [`piglet_sync.py`](../piglet_sync.py) pulls every finished CSV and imports each one as its own session (`session_<first seen>_piglet`)
- Runs automatically when a Piglet connects while wardriving (`wardriving_piglet_sync`, default on) and on demand via **Import from Piglet (USB)** on the Import card (`POST/GET /api/wardriving/piglet/sync`). With wardriving stopped it opens the free ESP32 port itself under a `piglet-sync` serial claim
- Per-chunk CRC32 + resume-at-offset (up to 8 resumes per file); Piglet mutes IDF logging while serving so Wi-Fi log lines can't corrupt data lines. About 140 KiB/s on an ESP32-C5
- Skips the file Piglet is writing (the live stream covers it) and files with no GPS positions; remembers imports per Piglet MAC + file name (`data/wardriving/piglet_imports.json`), so a file Piglet later moves to `/uploaded` is not imported twice
- **CSV import now keeps real times:** rows use their `FirstSeen` instead of the import time, a GPS track is rebuilt from positioned rows, `0,0` is stored as "no position", pre-clock `1970` rows take the file's nearest valid time; also fixes a `TypeError` on cell rows (`upsert_cell_tower` missing args). Applies to the manual **Import CSV** too
- **Docs:** [wardriving.md](wardriving.md) "USB sync of solo drives", [README.md](../README.md)

### 2026-10-02

#### [#905](https://github.com/PierreGode/Ragnar/pull/905) — feat(ducky): drive the Rubber Ducky HID across the mesh
*branch `feat/ducky-mesh` · 6 file(s)*

- A Ragnar plugged into a host PC via USB-OTG can't use wired Ethernet at the same time, so it rides Wi-Fi — and now a **second Ragnar on the mesh can run Ducky payloads on its HID**, the same way the Device Console is driven across the mesh
- **Run on** picker added to the Rubber Ducky card (this unit + mesh peers, each showing HID/allowed state); selecting a peer tags every script/device/preview/execute/install call with `X-Ragnar-Target` so this unit's secret-gated gateway relays it (`duckyState` + `rdFetch` in ragnar_modern.js)
- **Allow mesh units to run payloads on this unit** checkbox (off by default), persisted in `data/rubber_ducky.json` (`mesh_allowed()` / `set_mesh_allowed()` in `python/rubber_ducky.py`). `_ducky_mesh_write_guard()` refuses a *relayed* execute / gadget enable-disable / save / install unless the target unit ticked it — so the two gates are independent: the **mesh secret** authorises transport, the **checkbox** is the target's per-unit opt-in
- New endpoints: `GET /api/rubber-ducky/units`, `GET/POST /api/rubber-ducky/mesh-allow`, and the peer-discovery `GET /api/mesh/rubber-ducky/status`
- **Docs:** [rubber-ducky.md](rubber-ducky.md) "Driving another unit over the mesh"

#### [#904](https://github.com/PierreGode/Ragnar/pull/904) — feat(scripts): install ducky + console scripts from the external RagnarScripts library
*branch `feat/ragnarscripts-install-library` · 12 file(s)*

- Ragnar now reads a second, **user-cloned** script source — [RagnarScripts](https://github.com/PierreGode/RagnarScripts) — alongside the built-in demos, which stay exactly where they are. Discovery order: `$RAGNAR_SCRIPTS_DIR` → a `RagnarScripts/` folder beside the repo → `~/RagnarScripts` → `/home/pi` or `/home/ragnar`
- **Auto-sync** (`ragnar_scripts.py`): best-effort `git clone` (when missing) / `git pull` (when present) on web-server start and when the **Dashboard**/**Pentest** tabs open, so pushed scripts appear without a manual pull. Anonymous HTTPS (public repo, no creds), throttled ~30 s, backgrounded, `safe.directory=*` for cross-user checkouts, never fatal. New endpoint `POST /api/ragnar-scripts/sync`; the two `_ragnar_scripts_repo()` helpers now delegate to this module
- **Rubber Ducky card:** RagnarScripts `.ducky`/`.txt` payloads (repo's `rubber-ducky/` folder) are folded directly into the existing **Payload Library** list, mixed with the bundled `resources/ducky_payloads/` payloads and tagged **RagnarScripts** vs **bundled**, with per-row Install/Reinstall (`list_ragnar_scripts()` / `install_ragnar_script()` in `python/rubber_ducky.py`)
- **Device Console card:** new expandable **Install console scripts** section lists `.json` sequences from the repo's `console-scripts/` folder (name/vendor/command-count), installs into this unit's `data/console_scripts/` and refreshes the Run-script picker (`list_library()` / `install_library_script()` in `serial_console.py`)
- APIs: `GET/POST /api/rubber-ducky/ragnar-scripts[/install]`, `GET/POST /api/serial-console/library[/install]`. Installs are name/id-validated (traversal rejected) and JSON-validated for console scripts
- The **local folders stay fully editable** — Upload here / Files-tab / inline editor all still work; installing never deletes a user's own scripts (same-name install overwrites, shown as *Reinstall*)
- Bumped the `ragnar_modern.js` cache-bust (`?v=20261002-ragnarscripts`)
- **RagnarScripts repo** seeded with the folder structure and a few harmless test scripts (3 ducky payloads, 3 console scripts) + READMEs
- **Docs:** new [ragnarscripts.md](ragnarscripts.md); updated [rubber-ducky.md](rubber-ducky.md), [serial-console.md](serial-console.md), [README.md](../README.md), [docs index](README.md)

#### [#903](https://github.com/PierreGode/Ragnar/pull/903) — fix(files): upload scripts into console_scripts & rubber-ducky + console-card Upload button
*branch `fix/files-upload-console-ducky` · 7 file(s)*

- **Bug:** the Files tab only showed the **⬆ Upload here** toolbar inside `/uploads` and `/backups`, so there was no way to add a script from the **console_scripts** or **rubber-ducky** folders — the upload always fell back to `/uploads`. The backend also rejected `/console_scripts` as an upload target
- Added an `isUploadablePath()` superset (writable trees **plus** the two script libraries) so the folder toolbar's **Upload here** button now appears in `console_scripts` and `rubber-ducky`, and `uploadFile()` targets the folder actually being browsed. The general-purpose **+ New folder** button stays limited to Uploads/Backups (the libraries are flat)
- Backend: `_resolve_upload_target()` now accepts `/console_scripts` (mapped to `data/console_scripts/`); `/rubber-ducky` was already allowed. Uploaded `.json` scripts are picked up by `serial_console.list_scripts()` immediately
- **Feature:** added an **Upload** button next to the **Run Script** picker on the Dashboard **Device Console** card (mirrors the Rubber Ducky card) — pick a `.json` console script, it's added to the local unit's library and auto-selected (`scUploadScript()`)
- Bumped the `ragnar_modern.js` cache-bust (`?v=20261002-folder-upload`)
- **Docs:** [serial-console.md](serial-console.md), [rubber-ducky.md](rubber-ducky.md), [README.md](../README.md), [releases.md](releases.md)
#### [#901](https://github.com/PierreGode/Ragnar/pull/901) — fix(pwnagotchi): stage the bettercap service layer on install (#896)
*branch `fix/pwnagotchi-bettercap-service-896` · 4 file(s)*

- **Root cause ([#896](https://github.com/PierreGode/Ragnar/issues/896)):** on a from-scratch node, *Switch to Pwnagotchi* hung forever on `waiting for bettercap API to be available ...`. Pwnagotchi drives a local **bettercap** over its REST API (`127.0.0.1:8081`), but `install_pwnagotchi.sh` only *patched* `bettercap.service` **if it already existed** — it never created it. bettercap/pwngrid ship upstream only as pi-gen build-stage templates, so the whole service layer was simply absent and nothing served the API
- `install_pwnagotchi.sh` now **stages** `/etc/systemd/system/bettercap.service` + `/usr/bin/bettercap-launcher`, templated to the configured monitor interface (`config.toml` `mon_iface` = `mon0`) instead of the upstream-hardcoded **`wlan0mon`**. The launcher runs `monstart` to create `mon0`, then execs bettercap with the `pwnagotchi-auto` caplet (REST + WebSocket on `:8081`). The obsolete `ragnar-websocket.conf` ExecStart drop-in is removed (the caplet now owns the WebSocket setting; the drop-in would have bypassed the launcher). `pwngrid-peer.service` is intentionally **not** staged — Ragnar runs a pwngrid no-op shim with grid/advertise disabled
- **Health check (Finding 3):** `/api/pwnagotchi/status` now checks the bettercap binary, `bettercap.service`, `bettercap-launcher`, and the `monstart`/`monstop` helpers, so a swap-blocking gap reports **Needs Repair** instead of a false `healthy: true`. The dashboard **Repair** button re-runs the installer to stage the missing layer
- **Swap resilience (Finding "both modes down"):** the Ragnar→Pwnagotchi `systemd-run` sequence now gates only the first start on Ragnar stopping, then starts bettercap/pwnagotchi/swap-button **best-effort** (`|| true`) — a single failing start can no longer short-circuit the `&&` chain and leave Ragnar stopped with nothing up
- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md) (Installation Check rows, swap sequence, new troubleshooting entry), [releases.md](releases.md)

#### [#900](https://github.com/PierreGode/Ragnar/pull/900) — docs(pentest): Rubber Ducky card shows supported boards + GPIO-powering note
*branch `fix/ducky-board-power-info` · 2 file(s)*

- Added a collapsible **Supported boards & powering** panel to the Rubber Ducky Script Executor card: a board-compatibility table (Zero 2 W ✅ / 3A+ ✅ / Pi 4 ✅ / Pi 5 ⚠️ / 3B ❌) and the key caveat that on **Pi 4 / Pi 5** the single USB-C port is both power and the OTG/data port
- Documents the fix: **power the Pi from the 5V GPIO pins** (pin 2/4 + pin 6 GND) and keep USB-C plugged into the target, so the data link doesn't have to also power the Pi ("steal" the port) — the Pi-4-style workaround; includes the unfused-rail safety caveat
- Mirrored the same guidance into [rubber-ducky.md](rubber-ducky.md) (board table + new "Powering via the GPIO pins" section)
- **Docs:** [rubber-ducky.md](rubber-ducky.md), [releases.md](releases.md)

#### [#899](https://github.com/PierreGode/Ragnar/pull/899) — fix(ui): clipboard "Copy" buttons work over plain HTTP
*branch `fix/revshell-copy-http` · 3 file(s)*

- **Root cause:** `navigator.clipboard` is exposed by browsers only in a secure context (HTTPS/localhost). On a plain-HTTP LAN/Tailscale Ragnar (`http://192.168.x`/`100.x`) it is `undefined`, so copy handlers calling it directly either threw a synchronous `TypeError` (uncaught by their `.catch()`) or silently no-op'd
- Hardened the shared `copyToClipboard()` helper: non-flashing `execCommand('copy')` fallback, returns a success boolean, honest "Copy failed" toast, and an optional `{ silent }` mode for callers that render their own feedback
- Routed **four** copy buttons through it:
  - Pentest → **Reverse Shell** one-liners (`revshellCopy`)
  - Scan → captured-credential **password** copy (`copyCredToClipboard`)
  - Account → **2FA recovery codes** copy (`copyRecoveryCodes`) — previously a lock-out risk when set up over HTTP
  - WiFi map → **BSSID** copy (`wifiFsCopy`)
- Bumped the `ragnar_modern.js` cache-bust (`?v=20261002-clipboard-http`) so returning browsers load the fix
- **Docs:** [releases.md](releases.md)

### 2026-10-01

#### [#895](https://github.com/PierreGode/Ragnar/pull/895) — feat(pentest): Rubber Ducky script executor (USB HID keystroke injection)
*branch `work/2026-10-01` · 13 file(s)*

- New Pentest-tab card: pick a script, pick the `/dev/hidg0` keyboard-gadget target, preview the actions, and run — gated by Pentest Mode only (no dependency on the global `enable_attacks` flag, matching the other manual tools)
- `python/rubber_ducky.py`: parses official `.ducky` syntax and plain-text scripts, Shift-aware typing, streams HID reports to the gadget node (opens once; handles `GUI r`-style modifier combos)
- **Opt-in** HID gadget setup in installer/updater (`RAGNAR_HID_GADGET=1` + `/etc/ragnar/hid_gadget.enabled` marker): adds the `dwc2,dr_mode=peripheral` overlay, drops the conflicting legacy `g_ether`, and adds `hid.usb0` — default off so the Cardputer/plain-ECM boxes are untouched; also fixes the non-idempotent `cmdline.txt` edit
- On-demand **Enable/Disable** gadget control in the card (`scripts/hid_gadget.sh` + `/api/rubber-ducky/gadget/*`): brings `/dev/hidg0` up/down live, preserving `usb0` networking
- `files/rubber-ducky/` surfaced as its own folder in the Files tab for uploads, with a bundled safe demo (`demo_hello.ducky`) for end-to-end validation; `.ducky` files are editable text in the Files tab
- Ducky card gains a **Refresh/Upload** for scripts, a **payload library** (`resources/ducky_payloads/`: Win/Linux/macOS recon, Wi-Fi-profile dump, reverse-shell template) with one-click Install, and an **inline editor**; `.ducky` parser now handles multi-modifier combos (`CTRL ALT t`)
- New **Reverse Shell** card: generates connect-back one-liners (Bash/nc/Python/PowerShell/Perl/PHP) + a built-in catch listener (`python/revshell.py`)
- **Docs:** [rubber-ducky.md](rubber-ducky.md), [reverse-shell.md](reverse-shell.md), [scanning-and-attacks.md](scanning-and-attacks.md), [docs index](README.md), [releases.md](releases.md)

#### [#879](https://github.com/PierreGode/Ragnar/pull/879) — fix(display): don't error when an interface (e.g. usb0) is absent
*Merged 2026-10-01 · branch `fix/usb0-missing-interface` · 2 file(s), +15 / −12*

- `is_interface_connected()` returns `False` quietly when `/sys/class/net/<iface>` is missing; stops the per-poll `Cannot find device "usb0"` error on non-USB-gadget boxes (Wi-Fi / HAT / dongle, Pi Zero 2 W, VMs)
- `is_usb_connected()` now reuses it (one code path); unchanged behaviour when `usb0` exists
- **Docs:** [releases.md](releases.md)

#### [#893](https://github.com/PierreGode/Ragnar/pull/893) — docs: per-PR release log (docs/releases.md)
*Merged 2026-10-01 · branch `docs/releases-log` · 3 file(s)*

- New `docs/releases.md`: one entry per PR merged to `main`, newest on top, with summary and doc links
- Backfilled the last 600 merged PRs (#209–#892) from the merge history
- Linked from the root README and the docs index
- **Docs:** [releases.md](releases.md), [README (root)](../README.md), [docs index](README.md)

### 2026-09-30

#### [#892](https://github.com/PierreGode/Ragnar/pull/892) — fix(apc-guard): run the module self-test tier in its own interpreter
*Merged 2026-09-30 · branch `fix/apc-selftest-thread` · 1 file(s), +10 / −11*

#### [#891](https://github.com/PierreGode/Ragnar/pull/891) — fix(ui): move APC Guard card to the Diagnostics sub-tab
*Merged 2026-09-30 · branch `fix/apc-guard-diagnostics` · 18 file(s), +1350 / −1141*

- feat(ui): sort Network > Diagnostics by OSI layer
- feat(ui): visibility matrix as a reference guide in Diagnostics
- **Docs:** [README (root)](../README.md), [docs index](README.md), [certwatch.md](certwatch.md), [nettools.md](nettools.md)

#### [#890](https://github.com/PierreGode/Ragnar/pull/890) — feat(net): APC Guard — passive APC/Schneider NMC Ripple20 guard
*Merged 2026-09-30 · branch `feature/apc-guard` · 17 file(s), +3773 / −43*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#889](https://github.com/PierreGode/Ragnar/pull/889) — feat(gps): set the clock from GPS offline and repair sessions on clock steps
*Merged 2026-09-30 · branch `feature/gps-clock-set` · 9 file(s), +304 / −6*

- **Docs:** [wardriving.md](wardriving.md)

#### [#888](https://github.com/PierreGode/Ragnar/pull/888) — fix(wardriving): stop reopening a session from overwriting its start time
*Merged 2026-09-30 · branch `fix/wardriving-session-start-time` · 2 file(s), +78 / −3*

### 2026-09-29

#### [#887](https://github.com/PierreGode/Ragnar/pull/887) — docs(cellular): heartbeat states, test procedure, IFACE order and push details
*Merged 2026-09-29 · branch `feature/cellular-heartbeat-failover` · 9 file(s), +125 / −35*

- docs(device-console): complete the guide; fix script id handling
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [docs index](README.md), [cellular-uplink.md](cellular-uplink.md), [nettools.md](nettools.md), [push-notifications.md](push-notifications.md), [serial-console.md](serial-console.md)

#### [#886](https://github.com/PierreGode/Ragnar/pull/886) — feat(network): heartbeat failover + failback hysteresis for cellular uplink
*Merged 2026-09-29 · branch `feature/cellular-heartbeat-failover` · 8 file(s), +505 / −35*

- **Docs:** [README (root)](../README.md), [docs index](README.md), [cellular-uplink.md](cellular-uplink.md)

#### [#885](https://github.com/PierreGode/Ragnar/pull/885) — feat(gps): inject saved almanac/ephemeris on offline boots too
*Merged 2026-09-29 · branch `fix/gps-assist-offline-orbits` · 3 file(s), +58 / −27*

- **Docs:** [wardriving.md](wardriving.md)

#### [#884](https://github.com/PierreGode/Ragnar/pull/884) — fix(gps): orbit-data saves run from first fix and merge per satellite
*Merged 2026-09-29 · branch `fix/gps-aid-save-schedule-merge` · 4 file(s), +103 / −52*

- **Docs:** [wardriving.md](wardriving.md)

#### [#883](https://github.com/PierreGode/Ragnar/pull/883) — fix(wifi): reconnect key falls back to saved NetworkManager profiles
*Merged 2026-09-29 · branch `fix/key2-reconnect-nm-profiles` · 3 file(s), +295 / −10*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#882](https://github.com/PierreGode/Ragnar/pull/882) — fix(gps): save orbit data 15 s after a fix, not 60 s
*Merged 2026-09-29 · branch `fix/gps-assist-early-save` · 3 file(s), +28 / −7*

- fix(gps): save orbit data 5 s after a fix, then at 1 min, then every 5 min
- **Docs:** [wardriving.md](wardriving.md)

#### [#881](https://github.com/PierreGode/Ragnar/pull/881) — feat(gps): assisted start — pre-load position, NTP time and saved orbit data
*Merged 2026-09-29 · branch `feature/gps-assist-preload` · 11 file(s), +733 / −6*

- docs(gps): assist store lives in data/, next to last_gps.json
- **Docs:** [README (root)](../README.md), [wardriving.md](wardriving.md)

### 2026-09-28

#### [#880](https://github.com/PierreGode/Ragnar/pull/880) — feat(ui): group Settings into sub-tabs
*Merged 2026-09-28 · branch `feature/settings-subtabs` · 3 file(s), +69 / −3*

- **Docs:** [spec.md](spec.md)

#### [#878](https://github.com/PierreGode/Ragnar/pull/878) — feat(network): cellular uplink fallback via USB-tethered hotspot
*Merged 2026-09-28 · branch `feature/cellular-uplink-fallback` · 19 file(s), +952 / −15*

- **Docs:** [README (root)](../README.md), [docs index](README.md), [cell.md](cell.md), [cellular-uplink.md](cellular-uplink.md), [nettools.md](nettools.md), [push-notifications.md](push-notifications.md)

#### [#877](https://github.com/PierreGode/Ragnar/pull/877) — feat(system): cooling fan status and control in the System tab
*Merged 2026-09-28 · branch `feature/pi-fan-status` · 9 file(s), +1052 / −4*

- **Docs:** [README (root)](../README.md), [docs index](README.md), [fan.md](fan.md), [power.md](power.md)

#### [#876](https://github.com/PierreGode/Ragnar/pull/876) — fix(wardriving): parse iw's decimal channel frequencies
*Merged 2026-09-28 · branch `fix/iw-decimal-freqs` · 2 file(s), +38 / −2*

#### [#875](https://github.com/PierreGode/Ragnar/pull/875) — Delete .github/codeql/codeql-config.yml
*Merged 2026-09-28 · branch `PierreGode-patch-5` · 1 file(s), +0 / −81*

#### [#874](https://github.com/PierreGode/Ragnar/pull/874) — perf(actions): lazy-import pandas in connectors to cut startup RAM
*Merged 2026-09-28 · branch `perf/lazy-pandas-imports` · 8 file(s), +55 / −74*

#### [#846](https://github.com/PierreGode/Ragnar/pull/846) — fix(system-tab): make the System tab work on phones
*Merged 2026-09-28 · branch `system-tab-mobile` · 2 file(s), +52 / −29*

#### [#873](https://github.com/PierreGode/Ragnar/pull/873) — fix(serial-console): script picker no longer resets on every poll tick
*Merged 2026-09-28 · branch `fix/console-script-select` · 2 file(s), +12 / −3*

#### [#872](https://github.com/PierreGode/Ragnar/pull/872) — fix(files): dark editor textarea (pruned Tailwind has no bg-black/80)
*Merged 2026-09-28 · branch `fix/files-editor-dark` · 2 file(s), +2 / −2*

#### [#871](https://github.com/PierreGode/Ragnar/pull/871) — fix(console-scripts): seed defaults at runtime, never overwrite user edits
*Merged 2026-09-28 · branch `fix/console-scripts-seed` · 7 file(s), +88 / −150*

#### [#870](https://github.com/PierreGode/Ragnar/pull/870) — feat(files): in-browser text file editor with save
*Merged 2026-09-28 · branch `feature/files-editor` · 5 file(s), +134 / −7*

- **Docs:** [README (root)](../README.md), [serial-console.md](serial-console.md)

#### [#869](https://github.com/PierreGode/Ragnar/pull/869) — feat(serial-console): add console scripts — run pre-made command sequences
*Merged 2026-09-28 · branch `feature/console-scripts` · 11 file(s), +388 / −4*

- **Docs:** [README (root)](../README.md), [serial-console.md](serial-console.md)

#### [#868](https://github.com/PierreGode/Ragnar/pull/868) — refactor(serial-console): simplify mesh write — no separate checkbox
*Merged 2026-09-28 · branch `fix/console-mesh-write-simplify` · 5 file(s), +25 / −68*

- **Docs:** [serial-console.md](serial-console.md)

#### [#867](https://github.com/PierreGode/Ragnar/pull/867) — fix(cyd): stop orphaned rtl_sdr subprocess from blocking CYD waterfall
*Merged 2026-09-28 · branch `fix/cyd-display` · 4 file(s), +32 / −11*

- **Docs:** [cyd-firmware.md](cyd-firmware.md), [rf-waterfall.md](rf-waterfall.md)

### 2026-09-27

#### [#865](https://github.com/PierreGode/Ragnar/pull/865) — fix(wardrift): interpolate export times along the GPS track
*Merged 2026-09-27 · branch `fix/wardrift-trail-jumps` · 5 file(s), +60 / −11*

- **Docs:** [wardriving.md](wardriving.md)

#### [#866](https://github.com/PierreGode/Ragnar/pull/866) — Implement gated write functionality in serial_console.py
*Merged 2026-09-27 · branch `Consoleupdate` · 6 file(s), +413 / −97*

- fix(serial-console): wire up write-gate UI, routes and strip broken prose
- fix(serial-console): allow_write state consistent across all endpoints
- feat(serial-console): mesh write — send commands to a remote Ragnar's console
- **Docs:** [README (root)](../README.md), [serial-console.md](serial-console.md)

#### [#864](https://github.com/PierreGode/Ragnar/pull/864) — feat(install): installhead.sh — add/switch a screen on a headless install
*Merged 2026-09-27 · branch `feature/installhead` · 4 file(s), +320 / −1*

- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [INSTALL.md](INSTALL.md)

#### [#863](https://github.com/PierreGode/Ragnar/pull/863) — feat(mikrotik-guard): v2 — MikroTrick SSH exposure (MTK-021)
*Merged 2026-09-27 · branch `feature/mikrotik-guard-v2` · 7 file(s), +197 / −16*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md)

### 2026-09-26

#### [#862](https://github.com/PierreGode/Ragnar/pull/862) — fix(rf-waterfall): SDR-spike hatch only on the trace, not over the waterfall
*Merged 2026-09-26 · branch `adjust` · 2 file(s), +3 / −4*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#861](https://github.com/PierreGode/Ragnar/pull/861) — fix
*Merged 2026-09-26 · branch `adjust` · 11 file(s), +1010 / −92*

- water
- feat(sdr): self-healing RTL-SDR USB recovery
- feat(rf-waterfall): 3D view peaks 30% taller
- Revert "feat(rf-waterfall): 3D view peaks 30% taller"
- feat(rf-waterfall): 3D panel 30% taller on screen
- feat(rf-waterfall): "Hide the SDR centre spike" setting
- …and 1 more commit(s)
- **Docs:** [README (root)](../README.md), [rf-api.md](rf-api.md), [rf-waterfall.md](rf-waterfall.md), [sdr-subghz.md](sdr-subghz.md)

#### [#860](https://github.com/PierreGode/Ragnar/pull/860) — feat(notifications): rename Pushover Notifications to Push Notifications, add Slack
*Merged 2026-09-26 · branch `feature/push-notifications-slack` · 11 file(s), +268 / −38*

- **Docs:** [README (root)](../README.md), [docs index](README.md), [push-notifications.md](push-notifications.md), [rusense.md](rusense.md)

#### [#859](https://github.com/PierreGode/Ragnar/pull/859) — feat(rf-waterfall): Zigbee Suzi (sub-GHz Zigbee 4.0) presets in the Mesh dropdown
*Merged 2026-09-26 · branch `feature/rf-zigbee-suzi-presets` · 5 file(s), +75 / −23*

- **Docs:** [README (root)](../README.md), [rf-waterfall.md](rf-waterfall.md), [sdr-subghz.md](sdr-subghz.md)

#### [#856](https://github.com/PierreGode/Ragnar/pull/856) — fix(analyzer): stop the Signal Analyzer running Ragnar out of memory; explain every control
*Merged 2026-09-26 · branch `fix/rf-analyzer-crashes` · 4 file(s), +369 / −47*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#855](https://github.com/PierreGode/Ragnar/pull/855) — feat(serial-console): per-unit 'Share with mesh' view-only console sharing
*Merged 2026-09-26 · branch `feature/serial-console-mesh-share` · 6 file(s), +162 / −23*

- **Docs:** [mesh.md](mesh.md), [serial-console.md](serial-console.md)

#### [#852](https://github.com/PierreGode/Ragnar/pull/852) — feat(rf-waterfall): Wi-Fi HaLow (802.11ah) presets in the Mesh dropdown
*Merged 2026-09-26 · branch `feature/rf-halow-presets` · 5 file(s), +142 / −13*

- **Docs:** [README (root)](../README.md), [rf-waterfall.md](rf-waterfall.md), [sdr-subghz.md](sdr-subghz.md)

#### [#851](https://github.com/PierreGode/Ragnar/pull/851) — feat(wardriving): pause orchestrator active scans while driving
*Merged 2026-09-26 · branch `wardrive-pause-scans` · 6 file(s), +193 / −8*

- feat(wardriving): also pause the nmap scanner when triggered manually
- **Docs:** [wardriving.md](wardriving.md)

#### [#850](https://github.com/PierreGode/Ragnar/pull/850) — feat(serial-console): read-only device console on the dashboard, mesh-wide
*Merged 2026-09-26 · branch `feature/serial-console` · 11 file(s), +1208 / −6*

- fix(cyd): identify-before-write on auto-detected ports; console coexistence
- **Docs:** [README (root)](../README.md), [mesh.md](mesh.md), [serial-console.md](serial-console.md)

#### [#847](https://github.com/PierreGode/Ragnar/pull/847) — feat(rpc-watch): v3 — IRemoteWinSpool relay level + PetitPotam attribution
*Merged 2026-09-26 · branch `feature/rpc-watch-v3` · 25 file(s), +208 / −20*

- chore: commit the exec bit on 16 top-level modules + the TFT kiosk script
- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md)

#### [#849](https://github.com/PierreGode/Ragnar/pull/849) — Update nettools.md
*Merged 2026-09-26 · branch `PierreGode-patch-4` · 1 file(s), +1 / −8*

- **Docs:** [nettools.md](nettools.md)

#### [#848](https://github.com/PierreGode/Ragnar/pull/848) — feat(telnet-watch): v5 — r-services, CVE-2011-4862, CVE-2022-39028
*Merged 2026-09-26 · branch `feature/telnet-watch-v5` · 11 file(s), +2509 / −144*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

### 2026-09-25

#### [#845](https://github.com/PierreGode/Ragnar/pull/845) — feat(power-test): watch a USB GPS through the power test
*Merged 2026-09-25 · branch `power-test-gps` · 6 file(s), +235 / −26*

- **Docs:** [power.md](power.md)

#### [#844](https://github.com/PierreGode/Ragnar/pull/844) — feat(power): Pi 5 USB current limit fix, power test and cleaner System tab
*Merged 2026-09-25 · branch `pi5-usb-power` · 11 file(s), +1231 / −445*

- **Docs:** [README (root)](../README.md), [docs index](README.md), [power.md](power.md)

#### [#843](https://github.com/PierreGode/Ragnar/pull/843) — Update nettools.md
*Merged 2026-09-25 · branch `PierreGode-patch-3` · 1 file(s), +1 / −3*

- **Docs:** [nettools.md](nettools.md)

### 2026-09-24

#### [#842](https://github.com/PierreGode/Ragnar/pull/842) — feat(smtp-watch): add CVE-2019-16928 overlong EHLO detection
*Merged 2026-09-24 · branch `feature/smtp-watch-update` · 8 file(s), +87 / −15*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#841](https://github.com/PierreGode/Ragnar/pull/841) — feat(smtp-watch): passive Exim CVE detector on the SMTP conversation
*Merged 2026-09-24 · branch `feature/smtp-watch` · 12 file(s), +1346 / −15*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#840](https://github.com/PierreGode/Ragnar/pull/840) — feat(ftp-watch): passive ProFTPD CVE detector on the FTP control channel
*Merged 2026-09-24 · branch `feature/ftp-watch` · 12 file(s), +1700 / −14*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#839](https://github.com/PierreGode/Ragnar/pull/839) — feat(wardriving): Pushover summary after each auto-uploaded drive
*Merged 2026-09-24 · branch `feature/wardrive-upload-pushover` · 6 file(s), +182 / −11*

- **Docs:** [wardriving.md](wardriving.md)

#### [#838](https://github.com/PierreGode/Ragnar/pull/838) — feat(wardriving): upload sessions to Wardrift
*Merged 2026-09-24 · branch `feature/wardrift-upload` · 16 file(s), +2533 / −231*

- fix(cyd): stop the CYD serial bridge from claiming the USB GPS
- feat(wardriving): Wardrift logo on the upload card
- feat(wardrift): report a Meshtastic node to Wardrift (USB or WiFi)
- fix(wardrift): explain and stop retrying rejected mesh reports
- fix(wardrift): reject masked/garbled API keys on save
- wardriving: GPS backfill setting tweaks
- …and 7 more commit(s)
- **Docs:** [README (root)](../README.md), [cyd-hybrid-node.md](cyd-hybrid-node.md), [sdr-subghz.md](sdr-subghz.md), [wardriving.md](wardriving.md)

#### [#837](https://github.com/PierreGode/Ragnar/pull/837) — docs: RTL8812AU monitor-mode driver setup & troubleshooting
*Merged 2026-09-24 · branch `docs/rtl8812au-driver-troubleshooting` · 2 file(s), +149 / −1*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md), [wifi-rtl8812au.md](wifi-rtl8812au.md)

### 2026-09-23

#### [#836](https://github.com/PierreGode/Ragnar/pull/836) — feat(rf-waterfall): detectors, front-end overload warning, image verification
*Merged 2026-09-23 · branch `feature/rf-instrument-grade` · 11 file(s), +3288 / −94*

- feat(rf-waterfall): armed trigger with pre-trigger IQ capture
- feat(rf-waterfall): band-power and noise markers, ACPR, spurs, harmonics, reference trace
- feat(analyzer): FM deviation and AM modulation depth
- feat(rf): geotagged captures and field-strength measurements
- feat(rf-waterfall): memory channels, instrument setups, measurement report, API reference
- feat(analyzer): CTCSS and DCS squelch-tag decoding
- …and 11 more commit(s)
- **Docs:** [README (root)](../README.md), [rf-api.md](rf-api.md), [rf-waterfall-guide.md](rf-waterfall-guide.md), [rf-waterfall.md](rf-waterfall.md)

### 2026-09-22

#### [#835](https://github.com/PierreGode/Ragnar/pull/835) — feat(rf-waterfall): display range, row history, settings drawer
*Merged 2026-09-22 · branch `fix/rf-waterfall-retune-storm` · 10 file(s), +3259 / −356*

- feat(rf-waterfall): hover readout, time axis, history scroll-back, colour bar
- feat(rf-waterfall): wheel zoom, drag pan, pinch, precise ruler
- feat(rf-waterfall): markers M1-M4 with delta, peak search, next peak, centre
- feat(sdr): resolution + hardware settings; fix dead columns on narrow zoom; radio SSB/CW/squelch
- feat(rf-waterfall): Resolution + Hardware settings UI, RBW readout
- feat(rf-waterfall): radio USB/LSB/CW, squelch slider, audio recording
- …and 10 more commit(s)
- **Docs:** [README (root)](../README.md), [rf-waterfall-guide.md](rf-waterfall-guide.md), [rf-waterfall.md](rf-waterfall.md), [sdr-subghz.md](sdr-subghz.md)

#### [#834](https://github.com/PierreGode/Ragnar/pull/834) — feat(rf-waterfall): noise print, record the background and subtract it
*Merged 2026-09-22 · branch `feature/rf-waterfall-noise-print` · 2 file(s), +132 / −5*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#833](https://github.com/PierreGode/Ragnar/pull/833) — fix(rf-waterfall): steady live scroll, no speed-up/slow-down surges
*Merged 2026-09-22 · branch `fix/rf-waterfall-steady-flow` · 2 file(s), +44 / −18*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#832](https://github.com/PierreGode/Ragnar/pull/832) — style(rf-waterfall): double waterfall height on desktop (210 -> 420 px)
*Merged 2026-09-22 · branch `fix/rf-waterfall-desktop-height` · 1 file(s), +2 / −2*

#### [#831](https://github.com/PierreGode/Ragnar/pull/831) — fix(smb-watch): stop mDNS DNS-SD PTRs raising spoof-conflict
*Merged 2026-09-22 · branch `fix/smb-mdns-spoof-conflict-fp` · 3 file(s), +143 / −25*

- fix(smb-watch): close the evasions the DNS-SD fix opened
- **Docs:** [nettools.md](nettools.md)

### 2026-09-21

#### [#830](https://github.com/PierreGode/Ragnar/pull/830) — fixes
*Merged 2026-09-21 · branch `data` · 3 file(s), +164 / −21*

#### [#829](https://github.com/PierreGode/Ragnar/pull/829) — docs: add unified CVE index (docs/CVE.md) + generator
*Merged 2026-09-21 · branch `docs/unified-cve-list` · 4 file(s), +669 / −9*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [CVE.md](CVE.md)

#### [#828](https://github.com/PierreGode/Ragnar/pull/828) — feat(dns-watch): port DNS Poison Checker v5 passive detectors
*Merged 2026-09-21 · branch `feature/dns-poison-v5` · 11 file(s), +847 / −37*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#827](https://github.com/PierreGode/Ragnar/pull/827) — fix(network): stop dual-homed boxes degrading every host each scan (#818)
*Merged 2026-09-21 · branch `fix/818-dual-homed-degraded-flap` · 6 file(s), +488 / −29*

- fix(wifi): identify the network by SSID, not the NM profile name (#818)
- **Docs:** [asset-inventory.md](asset-inventory.md)

#### [#826](https://github.com/PierreGode/Ragnar/pull/826) — docs(ui): name D(HE)at in the TLS and SSH Watch cards
*Merged 2026-09-21 · branch `feature/tls-ssh-dheat-card-wording` · 1 file(s), +2 / −2*

#### [#825](https://github.com/PierreGode/Ragnar/pull/825) — docs(ui): note OSPFv3-SR in the SR-MPLS Watch card
*Merged 2026-09-21 · branch `feature/srmpls-card-ospfv3sr-wording` · 1 file(s), +3 / −3*

#### [#824](https://github.com/PierreGode/Ragnar/pull/824) — feat(watchers): SR-MPLS Watch v3 (OSPFv3-SR) + OSPF Watch v5 (OSPFv3 instance anomaly)
*Merged 2026-09-21 · branch `feature/srmpls-v3-ospfv3sr` · 4 file(s), +558 / −20*

- Update nettools.md
- **Docs:** [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

### 2026-09-20

#### [#823](https://github.com/PierreGode/Ragnar/pull/823) — Update nettools.md
*Merged 2026-09-20 · branch `PierreGode-patch-2` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

#### [#822](https://github.com/PierreGode/Ragnar/pull/822) — fix(config): only restart the service for settings that actually need it
*Merged 2026-09-20 · branch `fix/restart-only-when-needed` · 7 file(s), +277 / −15*

- **Docs:** [bluetooth.md](bluetooth.md), [spec.md](spec.md)

#### [#821](https://github.com/PierreGode/Ragnar/pull/821) — fix(network): stop every target flapping Offline/Degraded between scans
*Merged 2026-09-20 · branch `fix/host-liveness-flapping` · 5 file(s), +399 / −17*

- **Docs:** [README (root)](../README.md), [asset-inventory.md](asset-inventory.md)

#### [#820](https://github.com/PierreGode/Ragnar/pull/820) — feat(watchers): BGP v4 + OSPF v4 + EIGRP v5 + IS-IS v5 CVE coverage
*Merged 2026-09-20 · branch `feature/bgp4-ospf4-eigrp5-isis5` · 6 file(s), +205 / −36*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#819](https://github.com/PierreGode/Ragnar/pull/819) — feat(watchers): LACP v2 + LDAP v4 + DHCP Guardian v3 + IPv6 RA Guard v2
*Merged 2026-09-20 · branch `feature/lacp2-dhcp3-raguard2-ldap4` · 6 file(s), +457 / −28*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#817](https://github.com/PierreGode/Ragnar/pull/817) — feat(watchers): SR-MPLS Watch v2 (SR-TLV overrun) + BFD Watch v3 (auth-bypass / micro-flap)
*Merged 2026-09-20 · branch `feature/srmpls-v2-bfd-v3` · 6 file(s), +643 / −47*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

### 2026-09-19

#### [#816](https://github.com/PierreGode/Ragnar/pull/816) — feat(watchers): ARP v4 frame capture + SMB/Kerberos v3 CVEs + RPC/NetLogon v2
*Merged 2026-09-19 · branch `feature/arp-v4-smb-kerb-v3-rpc-v2` · 8 file(s), +1074 / −45*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#815](https://github.com/PierreGode/Ragnar/pull/815) — feat(mesh): hub gateway — relay app requests to fleet peers over Tailscale
*Merged 2026-09-19 · branch `feat/mesh-gateway` · 2 file(s), +123 / −1*

- docs(mesh): document the hub gateway (relay app requests to fleet peers)
- fix(mesh): import requests in the gateway (NameError crashed every relay)
- **Docs:** [mesh.md](mesh.md)

#### [#814](https://github.com/PierreGode/Ragnar/pull/814) — fix(ble): private D-Bus bus so provisioning works inside the webapp
*Merged 2026-09-19 · branch `feat/ble-ip-handover` · 3 file(s), +67 / −13*

- feat(ble): expose 'Bluetooth handover' — app finds box + reads LAN IP over BLE
- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

#### [#813](https://github.com/PierreGode/Ragnar/pull/813) — fix(cyd): stop Watchtower new-AP warnings from the ESP32 CYD sensor
*Merged 2026-09-19 · branch `vik` · 1 file(s), +3 / −1*

#### [#812](https://github.com/PierreGode/Ragnar/pull/812) — feat(tls-watch): Heartbleed + oversized-DH-prime passive detection (TLS Watch v7)
*Merged 2026-09-19 · branch `feature/tls-v7-ptp-v3` · 5 file(s), +350 / −15*

- feat(ptp-watch): Class V CVE-attributed signatures (PTP Watch v3)
- docs(credits): +6 CVEs (TLS v7 Heartbleed/oversized-DH, PTP v3 Class V) -> ~165
- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#811](https://github.com/PierreGode/Ragnar/pull/811) — feat(watch): passive SNMP/IGMP/NTP CVE detection (SNMP v4, IGMP v4, NTP v6)
*Merged 2026-09-19 · branch `feature/snmp-igmp-ntp-v4` · 7 file(s), +1016 / −55*

- chore(web): cache-bust ragnar_modern.js for the SNMP 'exploit' verdict style
- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#810](https://github.com/PierreGode/Ragnar/pull/810) — feat(bt-pan): 'Clear all Bluetooth pairings' button
*Merged 2026-09-19 · branch `feat/bt-pan-client-mode` · 5 file(s), +302 / −4*

- feat(bt-pan): box-as-client mode (connect to phone's BT tethering)
- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

### 2026-09-18

#### [#809](https://github.com/PierreGode/Ragnar/pull/809) — fix(bt-pan): self-heal discoverability + class on the poll loop
*Merged 2026-09-18 · branch `fix/bt-pan-keepalive-discoverable` · 2 file(s), +19 / −2*

- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

#### [#808](https://github.com/PierreGode/Ragnar/pull/808) — feat(bt-pan): list + forget paired Bluetooth devices in the Config card
*Merged 2026-09-18 · branch `feat/bt-pan-device-list` · 5 file(s), +141 / −0*

- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

#### [#807](https://github.com/PierreGode/Ragnar/pull/807) — fix(bt-pan): advertise a network Class-of-Device so phones offer tethering
*Merged 2026-09-18 · branch `fix/bt-pan-network-class` · 2 file(s), +27 / −0*

- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

### 2026-09-17

#### [#801](https://github.com/PierreGode/Ragnar/pull/801) — fix(advscan): serialize ZAP scans, delete from all network DBs, stop ghost resurrection
*Merged 2026-09-17 · branch `fix/advscan-ghost-scans` · 3 file(s), +274 / −18*

- fix(advscan): serialize ZAP scans, delete scans from all network DBs, stop ghost resurrection

#### [#806](https://github.com/PierreGode/Ragnar/pull/806) — feat(icmp-watch): CVE-2020-16898 "Bad Neighbor" (ICMPv6 RA RDNSS overflow)
*Merged 2026-09-17 · branch `feature/icmp-watch-v4` · 5 file(s), +191 / −6*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md)

#### [#805](https://github.com/PierreGode/Ragnar/pull/805) — feat(dns): DNS Doctor v4 — passive DNS-response watcher + DNSSEC-CVE posture
*Merged 2026-09-17 · branch `feature/dns-doctor-v4` · 16 file(s), +2461 / −9*

- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#804](https://github.com/PierreGode/Ragnar/pull/804) — feat(bt-pan): on-demand dependency install for the Bluetooth access point
*Merged 2026-09-17 · branch `feat/bt-pan-install-deps` · 5 file(s), +325 / −16*

- fix(bt-pan): box now shows up as 'Ragnar' and is actually discoverable
- fix(bt-pan): trust paired devices so the PAN actually connects (Android)
- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

#### [#803](https://github.com/PierreGode/Ragnar/pull/803) — feat(cyd): Settings toggles for Invert colors + Flip 180 (persisted)
*Merged 2026-09-17 · branch `vik` · 8 file(s), +399 / −66*

- feat(cyd): compact 4x6 font — ~25% smaller UI text everywhere
- revert(cyd): drop compact 4x6 font — restore readable built-in font
- feat(cyd): compact HOME menu — size-1 tile labels + tighter tiles
- fix(cyd): restore HOME tile size + size-2 labels
- feat(cyd): small proportional font for HOME tile labels only
- feat(cyd): action progress — spinner, elapsed clock, countdown + progress bar
- …and 2 more commit(s)
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#802](https://github.com/PierreGode/Ragnar/pull/802) — feat(bt-pan): Bluetooth PAN (NAP) as a direct link for the mobile app
*Merged 2026-09-17 · branch `feat/bluetooth-pan` · 5 file(s), +505 / −0*

- **Docs:** [bluetooth-pan.md](bluetooth-pan.md)

#### [#800](https://github.com/PierreGode/Ragnar/pull/800) — feat(dheat): D(HE)at (CVE-2002-20001) across TLS + SSH + a new IPsec/IKE watcher
*Merged 2026-09-17 · branch `feature/dheater-cross-protocol` · 16 file(s), +1985 / −20*

- fix(ipsec): wire IPsec Watch into Watchtower + background rotation + docs
- docs(credits): update CVE corpus count for the D(HE)at / IPsec wave
- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

### 2026-09-16

#### [#799](https://github.com/PierreGode/Ragnar/pull/799) — feat(ssh-watch): SWEET32 (CVE-2016-2183) attribution for DES/3DES-CBC
*Merged 2026-09-16 · branch `feature/ssh-watch-v4-sweet32` · 3 file(s), +119 / −10*

- **Docs:** [nettools.md](nettools.md)

#### [#798](https://github.com/PierreGode/Ragnar/pull/798) — test(relay-watch): add IPv6 self-test parity for Relay/Coercion Watch
*Merged 2026-09-16 · branch `feature/relay-watch-ipv6-parity` · 2 file(s), +54 / −4*

- **Docs:** [nettools.md](nettools.md)

#### [#797](https://github.com/PierreGode/Ragnar/pull/797) — Update CREDITS.md
*Merged 2026-09-16 · branch `PierreGode-patch-1` · 0 file(s), +0 / −0*

#### [#796](https://github.com/PierreGode/Ragnar/pull/796) — Update CREDITS.md
*Merged 2026-09-16 · branch `PierreGode-patch-1-1` · 1 file(s), +2 / −4*

- **Docs:** [CREDITS.md](CREDITS.md)

#### [#787](https://github.com/PierreGode/Ragnar/pull/787) — Display fix so that when on pi5's webui, ragnar's display updates correctly
*Merged 2026-09-16 · branch `fix/display-null-epd-guard` · 1 file(s), +28 / −0*

- fix(display): don't crash-loop when an EPD panel's helper is None

#### [#795](https://github.com/PierreGode/Ragnar/pull/795) — docs: add docs/CREDITS.md crediting Solarflere for the CVE research
*Merged 2026-09-16 · branch `docs/consolidate-md-into-docs` · 10 file(s), +65 / −71*

- docs: move remaining loose .md files under docs/
- docs: merge the two Home Assistant docs into one
- **Docs:** [README (root)](../README.md), [CREDITS.md](CREDITS.md), [docs index](README.md), [cyd-firmware.md](cyd-firmware.md), [cyd-hybrid-node.md](cyd-hybrid-node.md), [lab.md](lab.md), [legacywatch.md](legacywatch.md), [wpswatch.md](wpswatch.md)

#### [#794](https://github.com/PierreGode/Ragnar/pull/794) — tune(cyd): raise deauth-flood alert threshold 8 -> 15 frames
*Merged 2026-09-16 · branch `vik` · 2 file(s), +7 / −3*

- feat(cyd): CYD WiFi-Defense button runs a DEEP WIDS scan

### 2026-09-15

#### [#793](https://github.com/PierreGode/Ragnar/pull/793) — fix(cyd): revive 2.4GHz sniff + centred wardrive layout + snappier mesh/wifi streams
*Merged 2026-09-15 · branch `vik` · 6 file(s), +50 / −33*

- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#792](https://github.com/PierreGode/Ragnar/pull/792) — feat(arista-guard): port aristaguard v3 BlastRADIUS engine in-app
*Merged 2026-09-15 · branch `feature/arista-guard-v3-blastradius` · 3 file(s), +264 / −35*

- **Docs:** [nettools.md](nettools.md)

#### [#791](https://github.com/PierreGode/Ragnar/pull/791) — Add files via upload
*Merged 2026-09-15 · branch `vik` · 8 file(s), +51725 / −24001*

- feat(cyd): new full-screen 240x320 boot animation
- feat(cyd): boot animation plays at natural 15s, loops until Ragnar is up
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#790](https://github.com/PierreGode/Ragnar/pull/790) — fix(cyd): keep the serial link responsive over the GPIO UART
*Merged 2026-09-15 · branch `vik` · 5 file(s), +58 / −12*

#### [#789](https://github.com/PierreGode/Ragnar/pull/789) — feat(cyd): rich live Wardrive page (nets/BLE/cell/zigbee/companions/GPS)
*Merged 2026-09-15 · branch `vik` · 7 file(s), +166 / −36*

- fix(cyd): stop wardriving from grabbing the CYD serial port
- feat(cyd): grey out wardrive Start/Stop while the action is in flight
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#788](https://github.com/PierreGode/Ragnar/pull/788) — feat(cyd): Wardrive is its own page with live status
*Merged 2026-09-15 · branch `vik` · 5 file(s), +86 / −23*

- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

### 2026-09-14

#### [#786](https://github.com/PierreGode/Ragnar/pull/786) — feat(cyd): action result subpage — no more fire-and-forget taps
*Merged 2026-09-14 · branch `vik` · 6 file(s), +223 / −66*

- fix(cyd): stop the every-cycle reboot — reclaim ~53KB DRAM for WiFi
- fix(cyd): Traffic 'TOTAL PKTS' value green (was gray)
- feat(cyd): waterfall matches web inferno + adds spectrum strip & freq axis
- fix(cyd): brighter waterfall — gamma lift on the quantised row
- fix(cyd): brighter waterfall — raise black level + stronger gamma
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#785](https://github.com/PierreGode/Ragnar/pull/785) — feat(selftest): surface Dell/MikroTik/Aruba + BFD/PTP/SR-MPLS/LACP/RPC in the Detector Self-Test
*Merged 2026-09-14 · branch `feature/detector-selftest-coverage` · 4 file(s), +64 / −5*

- **Docs:** [nettools.md](nettools.md)

#### [#784](https://github.com/PierreGode/Ragnar/pull/784) — Add files via upload
*Merged 2026-09-14 · branch `vik` · 8 file(s), +24168 / −74*

- feat(cyd): 5s glitch boot animation splash
- fix(cyd): header brand renders 'Ragnar' with a big R
- docs(cyd): refresh for the cabled console — de-emphasise WiFi, drop 'Bjorn'
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#783](https://github.com/PierreGode/Ragnar/pull/783) — docs(aruba-guard): trim skip prose, drop non-PAPI CVEs, drop InstantOS from titles
*Merged 2026-09-14 · branch `feature/aruba-guard-text-cleanup` · 4 file(s), +12 / −25*

- Update nettools.md
- **Docs:** [nettools.md](nettools.md)

#### [#782](https://github.com/PierreGode/Ragnar/pull/782) — feat(cyd): honest bridge counters + fixed waterfall gain
*Merged 2026-09-14 · branch `feature/cyd-console-menu` · 2 file(s), +18 / −9*

#### [#781](https://github.com/PierreGode/Ragnar/pull/781) — feat(cyd): network actions, alerts view, expanded status fields
*Merged 2026-09-14 · branch `feature/cyd-console-menu` · 10 file(s), +1411 / −185*

- feat(cyd): touch-test / orientation validator screen
- fix(cyd): correct touch Y axis — validated on real hardware
- fix(cyd): bigger, easier back-button target
- fix(cyd): stop the every-2s graphics twitch (redraw only on change)
- feat(cyd): compact NET tile, short unit name, dense network grid
- fix(cyd): waterfall works with RTL-SDR; drop name from Dashboard
- …and 9 more commit(s)
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#780](https://github.com/PierreGode/Ragnar/pull/780) — feat(cyd): dense data-driven launcher + Network & Settings screens
*Merged 2026-09-14 · branch `feature/cyd-console-menu` · 3 file(s), +149 / −40*

#### [#779](https://github.com/PierreGode/Ragnar/pull/779) — fix(cyd): touch axis orientation (was mirrored vs display)
*Merged 2026-09-14 · branch `fix/cyd-ui-responsive` · 5 file(s), +25 / −3*

- chore(cyd-flasher): drop the boar glyph from the flasher header

#### [#778](https://github.com/PierreGode/Ragnar/pull/778) — feat(aruba-guard): passive HPE Aruba PAPI CVE guard
*Merged 2026-09-14 · branch `feature/aruba-guard` · 5 file(s), +593 / −5*

- **Docs:** [nettools.md](nettools.md)

#### [#777](https://github.com/PierreGode/Ragnar/pull/777) — fix(cyd): responsive console — no twitch, steady LED, live touch
*Merged 2026-09-14 · branch `fix/cyd-ui-responsive` · 4 file(s), +90 / −67*

- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

### 2026-09-13

#### [#776](https://github.com/PierreGode/Ragnar/pull/776) — fix(rf-waterfall): smooth, even fall instead of stepping
*Merged 2026-09-13 · branch `fix/rtl-waterfall-smooth` · 2 file(s), +121 / −43*

#### [#775](https://github.com/PierreGode/Ragnar/pull/775) — feat(cyd): selectable serial port (GPIO/P1 UART, not just USB)
*Merged 2026-09-13 · branch `feature/cyd-hybrid-node` · 12 file(s), +913 / −111*

- feat(cyd): 2.4 GHz WiFi-Defense sensor -> Watchtower
- feat(cyd): app-launcher console + SigInt radar + streamed RF waterfall
- **Docs:** [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#774](https://github.com/PierreGode/Ragnar/pull/774) — feat(cyd): ESP32-2432S028R hybrid companion node (firmware + ingest)
*Merged 2026-09-13 · branch `feature/cyd-hybrid-node` · 19 file(s), +2204 / −14*

- feat(cyd): live action dispatch + operator UI (Mesh → CYD Nodes)
- feat(cyd): status nets_24/nets_5 from cached iw scan dump
- feat(cyd): captive-portal provisioning + browser flasher (bins)
- feat(cyd): USB-serial transport — one cabled unit (no WiFi)
- ci(cyd): publish the CYD flasher on GitHub Pages
- **Docs:** [docs index](README.md), [cyd-hybrid-node.md](cyd-hybrid-node.md)

#### [#773](https://github.com/PierreGode/Ragnar/pull/773) — feat(ui): informational Dell Guard card (standalone daemon, no scan)
*Merged 2026-09-13 · branch `feature/dell-guard-info-card` · 3 file(s), +218 / −1*

- feat(dell-guard): enable/disable switch on the card (drives systemd)
- fix(dell-guard): --no-block systemctl so the switch doesn't time out

#### [#772](https://github.com/PierreGode/Ragnar/pull/772) — feat(mikrotik-guard): passive RouterOS (CCR/CRS) CVE guard
*Merged 2026-09-13 · branch `feature/mikrotik-guard` · 5 file(s), +752 / −5*

- **Docs:** [nettools.md](nettools.md)

#### [#770](https://github.com/PierreGode/Ragnar/pull/770) — Wdgwars Wardrive Upload Feature
*Merged 2026-09-13 · branch `feature/wdgwars-wardrive-upload` · 4 file(s), +409 / −0*

- wardriving: add WiGLE/WDGWars session upload endpoint
- wardriving UI: branded WDGWars/WiGLE upload card + per-session buttons
- wardriving UI: WDGWars card standalone; WiGLE creds move under Import WiGLE CSV
- wardriving: auto-upload finished wardrives (queued, offline-safe)
- wardriving: exclude WDGWars/WiGLE keys from config export
- wardriving: add WDGWars logo asset + render it as a badge

#### [#771](https://github.com/PierreGode/Ragnar/pull/771) — feat(dellguard): vendor Dell SmartFabric OS10 SSRF-egress sensor (CVE-2025-22474)
*Merged 2026-09-13 · branch `feature/dell-guard` · 9 file(s), +3875 / −2*

- **Docs:** [nettools.md](nettools.md)

#### [#767](https://github.com/PierreGode/Ragnar/pull/767) — tft kiosk: debounce mode detection to survive boot-time flapping
*Merged 2026-09-13 · branch `fix/tft35-kiosk-debounce` · 1 file(s), +19 / −7*

#### [#769](https://github.com/PierreGode/Ragnar/pull/769) — feat(tls-watch,ssh-watch): IPv6 extension-header capture (TLS v5 / SSH v3)
*Merged 2026-09-13 · branch `feature/watch-batch-tls-ssl-ntp-juniper` · 4 file(s), +86 / −11*

- **Docs:** [nettools.md](nettools.md)

### 2026-09-12

#### [#768](https://github.com/PierreGode/Ragnar/pull/768) — feat(ntp-watch): crypto-NAK auth-bypass + zero-origin injection (v4)
*Merged 2026-09-12 · branch `feature/ntp-watch-v4` · 4 file(s), +154 / −11*

- **Docs:** [nettools.md](nettools.md)

#### [#766](https://github.com/PierreGode/Ragnar/pull/766) — Make the SPI TFT kiosk mode-aware (Ragnar + Pwnagotchi)
*Merged 2026-09-12 · branch `feature/tft35-mode-aware-kiosk` · 4 file(s), +208 / −21*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#760](https://github.com/PierreGode/Ragnar/pull/760) — feat(rf-analyzer): multi-signal survey — find + track every carrier (Segment 10)
*Merged 2026-09-12 · branch `feature/analyzer-multisignal` · 5 file(s), +224 / −6*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md), [rf-waterfall.md](rf-waterfall.md)

#### [#765](https://github.com/PierreGode/Ragnar/pull/765) — Fix Pwnagotchi mode: make live capture, counting, and wpa-sec upload work
*Merged 2026-09-12 · branch `fix/pwnagotchi-pwn-mode` · 2 file(s), +120 / −0*

#### [#764](https://github.com/PierreGode/Ragnar/pull/764) — feat(tls-watch): RC4 + record-layer CVEs (v4)
*Merged 2026-09-12 · branch `feature/tls-watch-v4` · 3 file(s), +329 / −21*

- **Docs:** [nettools.md](nettools.md)

#### [#763](https://github.com/PierreGode/Ragnar/pull/763) — feat(rf-analyzer): PWM/PPM pulse symbol decoder (Segment 12)
*Merged 2026-09-12 · branch `feature/analyzer-pulse` · 4 file(s), +240 / −10*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#762](https://github.com/PierreGode/Ragnar/pull/762) — feat(rf-analyzer): device fingerprint + bit workbench (Segment 11)
*Merged 2026-09-12 · branch `feature/analyzer-fingerprint` · 4 file(s), +589 / −21*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

### 2026-09-11

#### [#761](https://github.com/PierreGode/Ragnar/pull/761) — feat(ssh-watch): duplicate host key detection (v2, CVE-2025-38741 family)
*Merged 2026-09-11 · branch `feature/ssh-watch-v2` · 3 file(s), +332 / −12*

- **Docs:** [nettools.md](nettools.md)

#### [#759](https://github.com/PierreGode/Ragnar/pull/759) — feat(cisco-guard): CAPWAP malformed-header detection (v5, CVE-2025-20315)
*Merged 2026-09-11 · branch `feature/cisco-guard-v5` · 3 file(s), +97 / −4*

- **Docs:** [nettools.md](nettools.md)

#### [#758](https://github.com/PierreGode/Ragnar/pull/758) — feat(rf-analyzer): upload/import recordings (Flipper .sub, raw IQ, SigMF)
*Merged 2026-09-11 · branch `feature/analyzer-upload` · 5 file(s), +382 / −3*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md), [rf-waterfall.md](rf-waterfall.md)

#### [#757](https://github.com/PierreGode/Ragnar/pull/757) — feat(rf-waterfall): optional 3D terrain waterfall view (2D | 3D toggle)
*Merged 2026-09-11 · branch `feature/waterfall-3d` · 2 file(s), +99 / −6*

- fix(rf-waterfall): smooth the 3D surface (rounded crests, finer, anti-aliased)
- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#756](https://github.com/PierreGode/Ragnar/pull/756) — feat(rf-analyzer): PSK constellation demod (Segment 9)
*Merged 2026-09-11 · branch `feature/analyzer-constellation` · 5 file(s), +267 / −9*

- style(rf-analyzer): lay Cyclostationary + LoRa + Constellation side by side
- style(rf-analyzer): swap the Constellation demod and Filter card slots
- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md), [rf-waterfall.md](rf-waterfall.md)

#### [#755](https://github.com/PierreGode/Ragnar/pull/755) — refactor(signal-intel): tidy the toolbar into two logical rows
*Merged 2026-09-11 · branch `feature/signal-intel-toolbar-tidy` · 3 file(s), +26 / −11*

- fix(signal-intel): analyzer back-link, dead wifi-status id, button spacing
- style(signal-intel): more horizontal spacing between toolbar controls
- fix(signal-intel): use gap classes that exist in the compiled Tailwind
- style(signal-intel): tighten toolbar spacing to gap-4 (24px -> 16px)

#### [#754](https://github.com/PierreGode/Ragnar/pull/754) — feat(rf-analyzer): shareable deep-links + keyboard shortcuts (Segment 8)
*Merged 2026-09-11 · branch `feature/analyzer-ux` · 5 file(s), +106 / −15*

- feat(signal-intel): add a Signal Analyzer button to the SI tool row
- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md), [rf-waterfall.md](rf-waterfall.md)

#### [#753](https://github.com/PierreGode/Ragnar/pull/753) — feat(rf-analyzer): cyclostationary symbol-rate detector (Segment 7)
*Merged 2026-09-11 · branch `feature/analyzer-cyclo` · 4 file(s), +192 / −3*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#752](https://github.com/PierreGode/Ragnar/pull/752) — feat(rf-analyzer): LoRa de-chirp view (Segment 7)
*Merged 2026-09-11 · branch `feature/analyzer-lora` · 4 file(s), +244 / −31*

- feat(rf-analyzer): move Modulation card under Time envelope; upgrade the symbol tool
- fix(rf-analyzer): LoRa de-chirp card — inset the BW/SF controls and plot from the edge
- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#751](https://github.com/PierreGode/Ragnar/pull/751) — feat(rf-analyzer): Segment 7 (start) — band-pass / notch filter with before/after spectrum
*Merged 2026-09-11 · branch `feature/analyzer-dsp` · 4 file(s), +125 / −5*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#750](https://github.com/PierreGode/Ragnar/pull/750) — feat(rf-analyzer): symbol-period cursor on the derived plots (inspectrum parity)
*Merged 2026-09-11 · branch `feature/analyzer-symcursor` · 2 file(s), +82 / −12*

- feat(rf-analyzer): stack the derived plots (inspectrum multi-plot model)
- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#749](https://github.com/PierreGode/Ragnar/pull/749) — feat(rf-analyzer): I/Q sample plot (inspectrum's "Add sample plot")
*Merged 2026-09-11 · branch `feature/analyzer-sampleplot` · 3 file(s), +26 / −5*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#748](https://github.com/PierreGode/Ragnar/pull/748) — feat(rf-analyzer): Segment 6 — SigMF annotations (label signals, round-trip to the file)
*Merged 2026-09-11 · branch `feature/analyzer-annotations` · 4 file(s), +216 / −9*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#747](https://github.com/PierreGode/Ragnar/pull/747) — feat(rf-analyzer): candidate frame lengths + per-candidate CRC scan
*Merged 2026-09-11 · branch `feature/analyzer-frame-candidates` · 4 file(s), +188 / −44*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#746](https://github.com/PierreGode/Ragnar/pull/746) — feat(rf-analyzer): AI assistant can take actions (agentic — drives the analyzer)
*Merged 2026-09-11 · branch `feature/analyzer-ai-actions` · 5 file(s), +190 / −5*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#745](https://github.com/PierreGode/Ragnar/pull/745) — feat(rf-analyzer): AI RF-analyst assistant on the Signal Analyzer page
*Merged 2026-09-11 · branch `feature/analyzer-ai` · 4 file(s), +157 / −1*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#744](https://github.com/PierreGode/Ragnar/pull/744) — feat(rf-analyzer): loading spinner while the spectrogram computes
*Merged 2026-09-11 · branch `fix/analyzer-spinner` · 1 file(s), +14 / −1*

#### [#743](https://github.com/PierreGode/Ragnar/pull/743) — feat(rf-analyzer): Segment 4 — protocol framework (line coding, frame alignment, CRC scan)
*Merged 2026-09-11 · branch `feature/analyzer-protocol` · 4 file(s), +296 / −6*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#742](https://github.com/PierreGode/Ragnar/pull/742) — feat(rf-analyzer): Segment 3 — modulation analysis (classify + constellation + instantaneous)
*Merged 2026-09-11 · branch `feature/analyzer-modclass` · 4 file(s), +237 / −9*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#741](https://github.com/PierreGode/Ragnar/pull/741) — feat(rf-analyzer): Segment 2 — measurement (cursors/Δ, box power, zoom history, max-hold) + follow-ups
*Merged 2026-09-11 · branch `feature/analyzer-measure` · 4 file(s), +157 / −48*

- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md)

#### [#740](https://github.com/PierreGode/Ragnar/pull/740) — feat(rf-analyzer): Segment 1 — decode-from-capture (rtl_433) + bit views; add roadmap
*Merged 2026-09-11 · branch `feature/analyzer-decode` · 5 file(s), +310 / −35*

- fix(rf-analyzer): robust burst detection — gap-merge + duty (handles held & pulse-train signals)
- **Docs:** [rf-analyzer-roadmap.md](rf-analyzer-roadmap.md), [rf-waterfall.md](rf-waterfall.md)

#### [#739](https://github.com/PierreGode/Ragnar/pull/739) — feat(rf-analyzer): on-box SigMF IQ analyzer page + "Open in Analyzer" button
*Merged 2026-09-11 · branch `feature/sigmf-analyzer` · 8 file(s), +1050 / −1*

- feat(rf-waterfall): Sessions dropdown — open any recorded SigMF capture in the Analyzer
- feat(rf-waterfall): ⓘ info popup on IQ capture — size/memory guidance
- feat(rf-waterfall): rename + delete for SigMF sessions
- **Docs:** [rf-waterfall-guide.md](rf-waterfall-guide.md), [rf-waterfall.md](rf-waterfall.md)

#### [#738](https://github.com/PierreGode/Ragnar/pull/738) — fix(radio): stream Local Radio as MP3 so it plays on iOS / mobile
*Merged 2026-09-11 · branch `fix/radio-ios-mp3` · 5 file(s), +90 / −15*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#737](https://github.com/PierreGode/Ragnar/pull/737) — docs: add RF Waterfall capability guide
*Merged 2026-09-11 · branch `docs/rf-waterfall-guide` · 2 file(s), +131 / −1*

- **Docs:** [docs index](README.md), [rf-waterfall-guide.md](rf-waterfall-guide.md)

### 2026-09-10

#### [#736](https://github.com/PierreGode/Ragnar/pull/736) — feat(rf-waterfall): measurement layer — markers, SNR/noise, trace math, CFAR signal list
*Merged 2026-09-10 · branch `feature/rf-waterfall-palettes` · 6 file(s), +1143 / −63*

- feat(rf-waterfall): SigMF raw-IQ capture (GNU Radio / inspectrum / URH interop)
- feat(rf-waterfall): persistence (digital-phosphor) display + click-to-decode
- feat(rf-waterfall): spectrum baseline + anomaly detection -> Watchtower
- feat(rf-waterfall): reference-carrier frequency (PPM) calibration
- fix(rf-waterfall): make the page phone-friendly
- fix(rf-waterfall): sweep-restart race crashed Calibrate ('NoneType' has no stdout)
- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#735](https://github.com/PierreGode/Ragnar/pull/735) — feat(rf-waterfall): selectable waterfall colour palettes (Aurora default)
*Merged 2026-09-10 · branch `feature/rf-waterfall-palettes` · 2 file(s), +67 / −9*

- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#734](https://github.com/PierreGode/Ragnar/pull/734) — feat(rtl-sdr): real-time IQ FFT waterfall for the sub-GHz SIGINT view
*Merged 2026-09-10 · branch `feature/rtl-iq-waterfall` · 4 file(s), +357 / −13*

- **Docs:** [rf-waterfall.md](rf-waterfall.md), [sdr-subghz.md](sdr-subghz.md)

#### [#733](https://github.com/PierreGode/Ragnar/pull/733) — feat(guards): VXLAN/NGOAM detection in the in-app Cisco & Juniper CVE guards
*Merged 2026-09-10 · branch `feature/guards-vxlan` · 3 file(s), +244 / −8*

- **Docs:** [nettools.md](nettools.md)

#### [#732](https://github.com/PierreGode/Ragnar/pull/732) — dashboard: rename Console to Activity Log and drop the double timestamp
*Merged 2026-09-10 · branch `fix/dashboard-logs-panel` · 2 file(s), +205 / −127*

- dashboard: one unified, filterable Activity Log (stop the mode-jumping)
- dashboard: double the Activity Log panel height (16rem -> 32rem)

### 2026-09-09

#### [#730](https://github.com/PierreGode/Ragnar/pull/730) — db: actually collapse duplicate real-MAC host rows (stop 400+ log warnings)
*Merged 2026-09-09 · branch `fix/db-dedup-multiple-real-macs` · 2 file(s), +36 / −38*

- env_manager: quiet the per-construction path logs (INFO -> DEBUG)

#### [#729](https://github.com/PierreGode/Ragnar/pull/729) — WiFi Defense: persist scan-option checkboxes across a browser refresh
*Merged 2026-09-09 · branch `fix/wifidef-persist-checkboxes` · 2 file(s), +38 / −1*

#### [#728](https://github.com/PierreGode/Ragnar/pull/728) — WiFi Defense: only flag genuine findings on the Signal Intelligence pivot
*Merged 2026-09-09 · branch `fix/wifidef-benign-ap-selection` · 4 file(s), +83 / −39*

- Signal Intelligence: prefer a managed survey radio (wlan1 > wlan0 > monitor)
- **Docs:** [wifi-analyzer.md](wifi-analyzer.md), [wifi-defense.md](wifi-defense.md)

#### [#727](https://github.com/PierreGode/Ragnar/pull/727) — Fix epd2in13b_V4 (tri-color) e-Paper display not working (#585)
*Merged 2026-09-09 · branch `fix/epd2in13b-v4-driver` · 1 file(s), +13 / −4*

#### [#726](https://github.com/PierreGode/Ragnar/pull/726) — Asset Inventory: permanently ignore warnings from a device
*Merged 2026-09-09 · branch `feature/asset-inventory-ignore-warnings` · 6 file(s), +114 / −21*

- **Docs:** [README (root)](../README.md), [asset-inventory.md](asset-inventory.md)

#### [#725](https://github.com/PierreGode/Ragnar/pull/725) — wifi analyzer: timeshare the radio to survey the Alfa while monitor is on
*Merged 2026-09-09 · branch `fix/survey-timeshare-monitor` · 1 file(s), +68 / −9*

#### [#724](https://github.com/PierreGode/Ragnar/pull/724) — wifidef: revert fragile survey auto-toggle; make duplicate_ssid informational
*Merged 2026-09-09 · branch `fix/wifidef-survey-and-flag-noise` · 4 file(s), +18 / −59*

### 2026-09-08

#### [#723](https://github.com/PierreGode/Ragnar/pull/723) — wifi analyzer: honor the selected radio when it's in monitor mode
*Merged 2026-09-08 · branch `fix/dedupe-rogue-ap-swarm` · 1 file(s), +54 / −19*

#### [#722](https://github.com/PierreGode/Ragnar/pull/722) — scorers: stop a duplicate-SSID swarm faking a HaleHound/PineAP verdict
*Merged 2026-09-08 · branch `fix/dedupe-rogue-ap-swarm` · 3 file(s), +108 / −32*

#### [#721](https://github.com/PierreGode/Ragnar/pull/721) — wifi analyzer: auto-survey on the free radio when the target is in monitor
*Merged 2026-09-08 · branch `feat/wifidef-info-threat` · 1 file(s), +21 / −1*

#### [#720](https://github.com/PierreGode/Ragnar/pull/720) — wifi_defense: add an "info" threat level below "warning"
*Merged 2026-09-08 · branch `feat/wifidef-info-threat` · 5 file(s), +80 / −12*

- web: fix inline WiFi Defense cards never showing (hidden class vs attribute)
- fix: stop PineAP false-positive incidents on randomized/invalid BSSIDs

#### [#719](https://github.com/PierreGode/Ragnar/pull/719) — wifi_defense: deep scan opt-in + capture only EAPOL, not all data
*Merged 2026-09-08 · branch `fix/wpa3-downgrade-false-positives` · 3 file(s), +12 / −7*

#### [#718](https://github.com/PierreGode/Ragnar/pull/718) — wifi_defense: stop WPA3 downgrade false positives
*Merged 2026-09-08 · branch `fix/wpa3-downgrade-false-positives` · 2 file(s), +66 / −51*

#### [#717](https://github.com/PierreGode/Ragnar/pull/717) — wifi_defense: detect WPA3-strip downgrade in the panel scan
*Merged 2026-09-08 · branch `feature/wifidef-full-wifiwatch` · 6 file(s), +333 / −23*

- wifi_defense: fold wifiwatch's client/handshake detectors into a deep scan

### 2026-09-07

#### [#715](https://github.com/PierreGode/Ragnar/pull/715) — web: bump JS cache-buster + show PineAP card on tab open
*Merged 2026-09-07 · branch `fix/pineap-card-cachebuster` · 2 file(s), +9 / −1*

#### [#714](https://github.com/PierreGode/Ragnar/pull/714) — Add PineAP / Wi-Fi Pineapple detection (pineap_watch)
*Merged 2026-09-07 · branch `feature/pineap-detection` · 9 file(s), +1264 / −3*

- tests: fix stale halehound BLE-flood threshold (8 -> 20)
- pineap: add opt-in active probe-response test (the one that transmits)
- docs: mention Wi-Fi Pineapple / PineAP in WiFi Defense description
- web: add PineAP panel + active-probe button to WiFi Defense tab
- **Docs:** [README (root)](../README.md)

#### [#713](https://github.com/PierreGode/Ragnar/pull/713) — docs: slim the README to summaries + links, add a docs index and 3 missing guides
*Merged 2026-09-07 · branch `docs/readme-slim-and-index` · 5 file(s), +348 / −249*

- Update README.md
- Fix link in README for scanning and actions
- Revise multi-source threat intelligence description
- **Docs:** [README (root)](../README.md), [docs index](README.md), [adv-scan.md](adv-scan.md), [pager.md](pager.md), [scanning-and-attacks.md](scanning-and-attacks.md)

#### [#712](https://github.com/PierreGode/Ragnar/pull/712) — Replace image in nettools.md
*Merged 2026-09-07 · branch `PierreGode-patch-1` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

#### [#711](https://github.com/PierreGode/Ragnar/pull/711) — docs(ptp): document PTP Watch in Watchtower feed list + cross-link the two PTP cards
*Merged 2026-09-07 · branch `docs/ptp-watch-watchtower-crossref` · 2 file(s), +14 / −2*

- **Docs:** [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#710](https://github.com/PierreGode/Ragnar/pull/710) — Replace visibility matrix image with new image
*Merged 2026-09-07 · branch `PierreGode-matrix` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

### 2026-09-06

#### [#709](https://github.com/PierreGode/Ragnar/pull/709) — fix(ptp): unique element IDs for PTP Watch card (was colliding with PTP presence card)
*Merged 2026-09-06 · branch `fix/ptp-watch-dup-element-id` · 2 file(s), +8 / −8*

#### [#708](https://github.com/PierreGode/Ragnar/pull/708) — feat(ptp): passive PTP/gPTP timing-plane watcher (IEEE-1588 v2, 42 codes)
*Merged 2026-09-06 · branch `feature/ptp-watch-v2` · 6 file(s), +2894 / −2*

- **Docs:** [nettools.md](nettools.md)

#### [#707](https://github.com/PierreGode/Ragnar/pull/707) — fix(bfd,guards): handle IPv6 Authentication Header (AH, proto 51) in ext-header walks
*Merged 2026-09-06 · branch `fix/bfd-v2-ah-and-guard-extheaders` · 3 file(s), +68 / −21*

- **Docs:** [nettools.md](nettools.md)

#### [#706](https://github.com/PierreGode/Ragnar/pull/706) — fix(cisco,juniper): dual-stack guard capture via next-header-qualified ip6[6] BPF
*Merged 2026-09-06 · branch `fix/cisco-guard-dhcpv6-ipv6-capture` · 2 file(s), +89 / −17*

- **Docs:** [nettools.md](nettools.md)

#### [#705](https://github.com/PierreGode/Ragnar/pull/705) — feat(juniper): dual-stack Juniper guard + shared IPv6 guard-parse infra
*Merged 2026-09-06 · branch `feature/juniper-guard-v2-ipv6` · 3 file(s), +116 / −13*

- **Docs:** [nettools.md](nettools.md)

#### [#704](https://github.com/PierreGode/Ragnar/pull/704) — feat(vpn,snmp,mac,cisco): dual-stack VPN egress, SNMP-over-IPv6, MAC EUI-64 identity, Cisco IKEv2/DHCPv6/RH0 CVEs
*Merged 2026-09-06 · branch `feature/vpn-snmp-mac-cisco-v2` · 4 file(s), +353 / −48*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

### 2026-09-05

#### [#703](https://github.com/PierreGode/Ragnar/pull/703) — feat(ntp,eigrp): NTP on-path forgery + version/stratum sanity; EIGRP IPv6 route TLVs (RFC 7868)
*Merged 2026-09-05 · branch `feature/ntp-v3-eigrp-v4-watch` · 4 file(s), +201 / −21*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#702](https://github.com/PierreGode/Ragnar/pull/702) — feat(isis): IPv6 reachability content checks for IS-IS Watch (RFC 5308 TLV 236/237)
*Merged 2026-09-05 · branch `feature/isis-watch-v4-ipv6` · 4 file(s), +185 / −13*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#701](https://github.com/PierreGode/Ragnar/pull/701) — feat(fhrp): IPv6 dual-stack for FHRP Watch (HSRPv6/VRRPv3/GLBPv6)
*Merged 2026-09-05 · branch `feature/fhrp-watch-v4-dualstack` · 4 file(s), +303 / −41*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#700](https://github.com/PierreGode/Ragnar/pull/700) — feat(bgp): MP-BGP IPv6 dual-stack for passive BGP Path Watch + receive-only collector
*Merged 2026-09-05 · branch `feature/bgp-pathwatch-v3-dualstack` · 5 file(s), +275 / −45*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#699](https://github.com/PierreGode/Ragnar/pull/699) — fix(net): auto-select interface for LACP/RPC/BFD/SR-MPLS watch cards
*Merged 2026-09-05 · branch `fix/watch-card-auto-iface` · 1 file(s), +4 / −0*

#### [#698](https://github.com/PierreGode/Ragnar/pull/698) — ICMP Watch v3: add ICMPv6 Redirect (type 137) dual-stack detection
*Merged 2026-09-05 · branch `feature/ipv6-dualstack-v3-watch` · 6 file(s), +1099 / −103*

- DNS Doctor v3: dual-stack cross-family hijack detection (AAAA)
- OSPF Watch v3: parse OSPFv3 (IPv6) so its packets reach the detectors
- DHCP Doctor v2: add zero-config DNS6_LINKLOCAL mitm6 tell to IPv6 First-Hop Watch
- docs(README): note IPv6 dual-stack coverage for ICMP/OSPF/DNS/DHCPv6 watchers
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#697](https://github.com/PierreGode/Ragnar/pull/697) — BFD Watch: passive failover-manipulation detector (forged teardown / CVE-2018-0155)
*Merged 2026-09-05 · branch `feature/bfd-srmpls-arpv3-igmpv3-watch` · 10 file(s), +6193 / −49*

- SR-MPLS Watch: passive MPLS/SR-MPLS/SRv6 label & segment-injection detector
- IGMP Watch v3: add MLD (IPv6 multicast) to the in-app watcher
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

### 2026-09-04

#### [#696](https://github.com/PierreGode/Ragnar/pull/696) — LACP Watch + RPC/NetLogon Watch: two new passive in-app watchers
*Merged 2026-09-04 · branch `feature/lacp-rpc-netlogon-watch` · 10 file(s), +5273 / −5*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

### 2026-09-03

#### [#695](https://github.com/PierreGode/Ragnar/pull/695) — SMB & Kerberos Watch v2
*Merged 2026-09-03 · branch `feature/smb-kerberos-watch-v2` · 6 file(s), +388 / −18*

- SMB & Kerberos Watch v2: KDC-error recon (K7), NTLM relay tells (N2/N3), RC4-offer refinement (K2), Watchtower feed
- **Docs:** [nettools.md](nettools.md), [watchtower.md](watchtower.md)

### 2026-09-02

#### [#694](https://github.com/PierreGode/Ragnar/pull/694) — fix(display): dedicated landscape layout for 2.13" e-paper lying down (90°/270°)
*Merged 2026-09-02 · branch `fix/epaper-2in13-horizontal-122` · 0 file(s), +0 / −0*

- fix(display): fill the 2.13" landscape lower zone (mood + big speech + framed sprite)

#### [#692](https://github.com/PierreGode/Ragnar/pull/692) — fix(display): dedicated landscape layout for 2.13" e-paper lying down (90°/270°)
*Merged 2026-09-02 · branch `fix/epaper-2in13-horizontal-122` · 2 file(s), +207 / −0*

- fix(display): fill the 2.13" landscape lower zone (mood + big speech + framed sprite)
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#691](https://github.com/PierreGode/Ragnar/pull/691) — docs(homeassistant): add captive-portal → LED-strip-red automation example
*Merged 2026-09-02 · branch `docs/ha-hue-captive-portal-example` · 1 file(s), +194 / −5*

- docs(homeassistant): fix HA automation triggers — event ENTITY needs a state trigger
- docs(homeassistant): captive-portal → red LED worked example + state-trigger fix
- **Docs:** [homeassistant.md](homeassistant.md)

#### [#690](https://github.com/PierreGode/Ragnar/pull/690) — ICMP Watch v2 (redirect/ARP-poison) + BGP Path Watch v2 (convergence) in-app
*Merged 2026-09-02 · branch `feature/bgp-icmp-watch-v2` · 9 file(s), +2508 / −46*

- Update image in Authority Verification suite
- **Docs:** [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#689](https://github.com/PierreGode/Ragnar/pull/689) — Detect HaleHound-CYD attack multitool (Wi-Fi + LAN + BLE fusion)
*Merged 2026-09-02 · branch `feature/halehound-detection` · 16 file(s), +3254 / −30*

- HaleHound card: use compiled fuchsia classes (pink was purged)
- HaleHound: drop "Cheap Yellow Display" wording
- HaleHound: move correlation card to the bottom of the WiFi Defense tab
- HaleHound: reframe as general ESP32 attack-tool detector (Marauder/Bruce)
- HaleHound card: drop dog emoji, add HaleHound wordmark logo in heading
- HaleHound card: plain heading, use logo inline for HaleHound-CYD in description
- …and 21 more commit(s)
- **Docs:** [asset-inventory.md](asset-inventory.md), [incident-correlation.md](incident-correlation.md), [wifi-defense.md](wifi-defense.md)

### 2026-08-31

#### [#688](https://github.com/PierreGode/Ragnar/pull/688) — pager: add 929.9375 + 931.0625 MHz US FLEX channels to preset dropdown
*Merged 2026-08-31 · branch `feature/pager-preset-929937` · 1 file(s), +2 / −0*

### 2026-08-30

#### [#687](https://github.com/PierreGode/Ragnar/pull/687) — pager: add POCSAG baud / FLEX demod selector + invert + cleaner FM demod
*Merged 2026-08-30 · branch `feature/pager-baud-demod-selector` · 4 file(s), +124 / −16*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#686](https://github.com/PierreGode/Ragnar/pull/686) — acars: fix silent panel — use acarsdec -o 4 (msg JSON), not -o 5 (route JSON)
*Merged 2026-08-30 · branch `feature/vdl2-atn-decode` · 1 file(s), +7 / −3*

#### [#685](https://github.com/PierreGode/Ragnar/pull/685) — install_dumpvdl2: add required libglib2.0-dev + apt lock timeout
*Merged 2026-08-30 · branch `feature/vdl2-atn-decode` · 1 file(s), +10 / −5*

#### [#684](https://github.com/PierreGode/Ragnar/pull/684) — install_dumpvdl2: surface real build errors + auto -j1 fallback for low-RAM Pis
*Merged 2026-08-30 · branch `feature/vdl2-atn-decode` · 2 file(s), +74 / −27*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#683](https://github.com/PierreGode/Ragnar/pull/683) — VDL Mode 2 / ATN decoding on the ADS-B radar (dumpvdl2 + libacars)
*Merged 2026-08-30 · branch `feature/vdl2-atn-decode` · 7 file(s), +884 / −11*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#682](https://github.com/PierreGode/Ragnar/pull/682) — Add Flipper One (RK3576 ARM64 Linux) feasibility & porting notes
*Merged 2026-08-30 · branch `feature/flipper-one-support` · 2 file(s), +121 / −0*

- **Docs:** [README (root)](../README.md), [flipper-one.md](flipper-one.md)

#### [#681](https://github.com/PierreGode/Ragnar/pull/681) — ADS-B: click a contact for a world-map flight route (FlightAware-style)
*Merged 2026-08-30 · branch `feature/adsb-flight-routes` · 4 file(s), +1010 / −40*

- ADS-B route map: use Leaflet + Esri tiles like the Mesh Map
- ADS-B: real live position + aircraft type + IP-geo location fallback
- ADS-B: fix empty radar diagnosis + stop demo feed fighting a live SDR
- ADS-B: use the box GPS as the primary receiver location (then browser, then IP)
- ADS-B: internet fallback when SDR is deaf + flag stale filed routes
- ADS-B: fix empty radar when SDR runs but is deaf (regression vs main)
- …and 4 more commit(s)
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

### 2026-08-28

#### [#680](https://github.com/PierreGode/Ragnar/pull/680) — Add SPI TFT kiosk installer for MPI3501 / ILI9486 3.5" display
*Merged 2026-08-28 · branch `screen35` · 3 file(s), +354 / −0*

### 2026-08-27

#### [#679](https://github.com/PierreGode/Ragnar/pull/679) — Replace image in nettools documentation
*Merged 2026-08-27 · branch `PierreGode-patch-5` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

#### [#678](https://github.com/PierreGode/Ragnar/pull/678) — Signal Intelligence tools: open in the same tab, not a new one
*Merged 2026-08-27 · branch `feature/si-back-link` · 1 file(s), +6 / −6*

#### [#677](https://github.com/PierreGode/Ragnar/pull/677) — Signal Intelligence tools: '← Ragnar' returns to the Signal Intelligence tab
*Merged 2026-08-27 · branch `feature/si-back-link` · 6 file(s), +6 / −6*

#### [#676](https://github.com/PierreGode/Ragnar/pull/676) — Mesh Nodes: node map 20% narrower
*Merged 2026-08-27 · branch `feature/mesh-map` · 1 file(s), +19 / −7*

- Mesh Nodes: narrow the Node map CARD so the Nodes table gets width (no scroll)
- Mesh Nodes: table scroll box fills the card height (was a short 360px box)
- Mesh Nodes messages: Follow checkbox, timestamps, highlight the latest

#### [#675](https://github.com/PierreGode/Ragnar/pull/675) — Mesh: full-screen Leaflet map (/mesh-map) + Full map view button
*Merged 2026-08-27 · branch `feature/mesh-map` · 6 file(s), +583 / −29*

- Mesh map: drop CARTO (needs API key) for key-free tile providers
- Mesh map: 🌍 World view — public worldwide mesh nodes
- Mesh map: decode encrypted MQTT (real node data) + viewport-prioritised loading
- Mesh map: World is a proper toggle — second click hides the public nodes
- Mesh MQTT: fix 'no nodes' + 'super slow' (harden decoder + throttle firehose)
- Mesh MQTT: fix disconnect deadlock ('MQTT won't stop')
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#674](https://github.com/PierreGode/Ragnar/pull/674) — Mesh Nodes: serve /mesh-nodes unconditionally (fix 'Not Found' with no hardware)
*Merged 2026-08-27 · branch `feature/mesh-page-always` · 1 file(s), +5 / −20*

#### [#673](https://github.com/PierreGode/Ragnar/pull/673) — Signal Intelligence: fix invisible VOR button + always show Mesh Nodes
*Merged 2026-08-27 · branch `feature/si-button-fixes` · 2 file(s), +7 / −8*

#### [#672](https://github.com/PierreGode/Ragnar/pull/672) — Meshtastic: MQTT Internet source + transmit (the full mesh suite)
*Merged 2026-08-27 · branch `feature/meshtastic-mqtt` · 5 file(s), +453 / −53*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

### 2026-08-26

#### [#671](https://github.com/PierreGode/Ragnar/pull/671) — APRS: ham packet RX + messaging (off-air SDR + APRS-IS worldwide)
*Merged 2026-08-26 · branch `feature/aprs-messaging` · 8 file(s), +1341 / −8*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#670](https://github.com/PierreGode/Ragnar/pull/670) — Add RoomScan: touchscreen floor-plan tracer for Coverage Heatmap
*Merged 2026-08-26 · branch `feature/roomscan-s3-lcd` · 13 file(s), +1674 / −13*

- Coverage Heatmap: transcode TIFF/BMP floorplans to PNG on upload
- Coverage Heatmap: move + resize the uploaded floorplan image
- **Docs:** [README (root)](../README.md), [roomscan.md](roomscan.md)

#### [#669](https://github.com/PierreGode/Ragnar/pull/669) — Pager: add Motorola QCII two-tone decode; new VOR radial decoder
*Merged 2026-08-26 · branch `feature/qcii-vor` · 12 file(s), +1480 / −421*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#668](https://github.com/PierreGode/Ragnar/pull/668) — Asset Inventory: stop false-positive vendor-change "spoof" alerts
*Merged 2026-08-26 · branch `fix/asset-vendor-change-false-positive` · 2 file(s), +47 / −8*

- **Docs:** [asset-inventory.md](asset-inventory.md)

### 2026-08-25

#### [#667](https://github.com/PierreGode/Ragnar/pull/667) — Add Docker installation (headless web UI)
*Merged 2026-08-25 · branch `feature/docker-install` · 12 file(s), +758 / −22*

- Docker: install git + sudo, document in-container update behavior
- Fix orchestrator never starting without NetworkManager (containers)
- Installer: add Docker container as a menu option
- Updater: rebuild Docker deployment instead of native flow when detected
- CI: publish multi-arch Docker image to GHCR on release/tag
- Docker: sharpen positioning + optional hardware-passthrough overlay
- **Docs:** [README (root)](../README.md), [DOCKER.md](DOCKER.md)

#### [#666](https://github.com/PierreGode/Ragnar/pull/666) — Add Asset Inventory + SIEM/outbound forwarding
*Merged 2026-08-25 · branch `feature/asset-inventory-siem` · 10 file(s), +2608 / −2*

- Move Assets from top-level tab to Network sub-tab (after AP Archive)
- Asset Inventory: gateway classification, broadcast filter, vendor cleanup
- Assets tab: mobile-friendly layout
- **Docs:** [README (root)](../README.md), [asset-inventory.md](asset-inventory.md), [siem.md](siem.md)

### 2026-08-24

#### [#665](https://github.com/PierreGode/Ragnar/pull/665) — RF Waterfall: Mesh/LoRa overlay dropdown on HackRF too (full panel parity)
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 3 file(s), +85 / −22*

- RF Waterfall: fix HackRF narrow-span floor streaks (code-review follow-up)
- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#664](https://github.com/PierreGode/Ragnar/pull/664) — RF Waterfall: manual free-tune on both panels + all sub-GHz presets on HackRF
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 3 file(s), +130 / −14*

- RF Waterfall: show all presets in the RTL demo panel too (band-aware synth)
- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#663](https://github.com/PierreGode/Ragnar/pull/663) — RF Waterfall: add AM (medium-wave) + Shortwave HF band scopes
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 2 file(s), +12 / −3*

#### [#662](https://github.com/PierreGode/Ragnar/pull/662) — RF Waterfall: FM/Airband band scopes + click-a-peak-to-tune the radio
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 2 file(s), +22 / −1*

#### [#661](https://github.com/PierreGode/Ragnar/pull/661) — Signal Intelligence: Dome is the default view, moved before Bar
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 2 file(s), +6 / −6*

#### [#654](https://github.com/PierreGode/Ragnar/pull/654) — Fix Pwangotchi Captures Paneel showing 0 handshakes
*Merged 2026-08-24 · branch `main` · 1 file(s), +2 / −2*

#### [#660](https://github.com/PierreGode/Ragnar/pull/660) — Feature/rtl sdr radio presets
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 2 file(s), +43 / −10*

- ADS-B: show ICAO airline designator alongside IATA in the Airline column
- RF Waterfall radio: custom presets — save/remember your own stations

#### [#659](https://github.com/PierreGode/Ragnar/pull/659) — Rename WiFi Analyzer / WiFi Spectrum Analyzer -> Signal Intelligence
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 3 file(s), +17 / −17*

#### [#658](https://github.com/PierreGode/Ragnar/pull/658) — Feature/rtl sdr
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 7 file(s), +494 / −29*

- ADS-B: correct IATA wording — it's an ICAO->IATA cross-reference, not derived
- ADS-B Radar: click a contact to highlight it on the radar
- Mesh Nodes: click a node to highlight + zoom to it on the map
- RF Waterfall: Local Radio (FM/AM) with live audio you can listen to
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#657](https://github.com/PierreGode/Ragnar/pull/657) — ADS-B: force max gain, recognise R860 (NESDR SMArt v5), on-radar no-RX hint
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 3 file(s), +34 / −3*

#### [#656](https://github.com/PierreGode/Ragnar/pull/656) — SDR pages: full-width on desktop, mobile unchanged
*Merged 2026-08-24 · branch `feature/rtl-sdr-support-fullscreen` · 4 file(s), +9 / −7*

- ADS-B Radar: shrink radar ~20%, give Contacts the freed width

### 2026-08-23

#### [#655](https://github.com/PierreGode/Ragnar/pull/655) — ADS-B ACARS panel + IATA-next-to-ICAO + pager full-text; airline DB x1.5
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 11 file(s), +714 / −20*

- ADS-B: reception diagnostics + robust dump1090 launch (no-hits triage)
- Show Mesh Nodes button when any SDR present (collaborator couldn't see it)
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#653](https://github.com/PierreGode/Ragnar/pull/653) — ADS-B: build dump1090 from source ('can't find the package' fix)
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 14 file(s), +806 / −55*

- Pager Decode: POCSAG/FLEX via rtl_fm | multimon-ng
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#652](https://github.com/PierreGode/Ragnar/pull/652) — Fix blank ADS-B Radar / Mesh Nodes pages (404 before the install button)
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 1 file(s), +25 / −15*

#### [#651](https://github.com/PierreGode/Ragnar/pull/651) — Feature/rtl sdr
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 14 file(s), +2524 / −13*

- RF Waterfall: 315/40/27 MHz bands, PPM+gain tuning, PNG snapshot
- ADS-B Radar: live aircraft (1090 MHz) on a PPI radar screen
- SDR: session record/replay + ADS-B ICAO/IATA/tail-registration
- Mesh Nodes: real Meshtastic enumeration via a USB companion node
- Fix ADS-B Radar button colour (bg-teal purged from tailwind.css)
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#650](https://github.com/PierreGode/Ragnar/pull/650) — Mesh overlay: Meshtastic / MeshCore / LoRaWAN spectrum view (energy-only)
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 4 file(s), +190 / −34*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#649](https://github.com/PierreGode/Ragnar/pull/649) — Feature/rtl sdr
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 3 file(s), +161 / −17*

- Z-Wave Spectrum: region-aware sub-GHz energy view (nobody scans this)
- RF Waterfall: switch heat colormap to eye-kinder 'Aurora' (drop yellow)

#### [#648](https://github.com/PierreGode/Ragnar/pull/648) — RTL-SDR: fix 433 band never loading (single-crop sweep finalization)
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 1 file(s), +17 / −3*

#### [#647](https://github.com/PierreGode/Ragnar/pull/647) — SDR check: one-click Install button to fix tools-missing / DVB-held
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 5 file(s), +133 / −2*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#646](https://github.com/PierreGode/Ragnar/pull/646) — RTL-SDR: guarantee rtl-sdr/rtl-433 install in installer + updater
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 2 file(s), +36 / −18*

#### [#645](https://github.com/PierreGode/Ragnar/pull/645) — RTL-SDR: lsusb VID:PID detection fallback + better 'not detected' diagnostics
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 5 file(s), +294 / −6*

- SDR check: inline diagnostic button in the Wi-Fi Spectrum Analyzer
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#644](https://github.com/PierreGode/Ragnar/pull/644) — RF Waterfall: per-panel full-screen buttons + broad RTL-SDR dongle support
*Merged 2026-08-23 · branch `feature/rtl-sdr-support-fullscreen` · 8 file(s), +212 / −12*

- Make ups.py and ups_api.py executable (755)
- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#643](https://github.com/PierreGode/Ragnar/pull/643) — Sub-GHz SDR tab: doc + front-end (RTL-SDR ISM/waterfall)
*Merged 2026-08-23 · branch `feature/subghz-sdr-tab` · 3 file(s), +361 / −0*

- **Docs:** [sdr-subghz.md](sdr-subghz.md)

#### [#642](https://github.com/PierreGode/Ragnar/pull/642) — RF Waterfall: pro upgrades — decode, occupancy+log, zoom, click-to-tune
*Merged 2026-08-23 · branch `fix/rf-waterfall-scroll-and-back` · 4 file(s), +443 / −310*

#### [#641](https://github.com/PierreGode/Ragnar/pull/641) — RF Waterfall: stop scroll from resetting the waterfall + add Return to Ragnar
*Merged 2026-08-23 · branch `fix/rf-waterfall-scroll-and-back` · 1 file(s), +15 / −4*

#### [#640](https://github.com/PierreGode/Ragnar/pull/640) — Feature/sdr waterfall
*Merged 2026-08-23 · branch `feature/sdr-waterfall-demo` · 10 file(s), +1507 / −6*

- Add hidden synthetic RF Waterfall demo (opt-in, no SDR required)
- RF Waterfall page: promote to real feature with live HackRF + RTL-SDR
- Install rtl-sdr + rtl-433 for the RF Waterfall sub-GHz (RTL-SDR) path
- **Docs:** [rf-waterfall.md](rf-waterfall.md)

#### [#639](https://github.com/PierreGode/Ragnar/pull/639) — RuSense flasher: add fixed CSI channel field to Provision WiFi
*Merged 2026-08-23 · branch `feature/rusense-flasher-channel` · 3 file(s), +22 / −4*

### 2026-08-22

#### [#638](https://github.com/PierreGode/Ragnar/pull/638) — Move observatory layer controls to compact top-right icon buttons on mobile
*Merged 2026-08-22 · branch `observatory-mobile-chips` · 4 file(s), +28 / −16*

- Lift the observatory no-fix note above the scrubber and fade it to 15% opacity
- Tune observatory overlay opacities: note 80%, slider 60%, layer buttons 70% transparent
- **Docs:** [diagnostics.md](diagnostics.md)

#### [#637](https://github.com/PierreGode/Ragnar/pull/637) — up
*Merged 2026-08-22 · branch `3gss` · 3 file(s), +16 / −6*

#### [#636](https://github.com/PierreGode/Ragnar/pull/636) — Feed SSH Watch and Telnet Watch into Watchtower + Network Integrity Monitor
*Merged 2026-08-22 · branch `feature/ssh-telnet-monitor-watchtower` · 7 file(s), +149 / −3*

- **Docs:** [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#635](https://github.com/PierreGode/Ragnar/pull/635) — Make the GNSS observatory mobile/touch friendly
*Merged 2026-08-22 · branch `observatory-mobile` · 4 file(s), +101 / −12*

- **Docs:** [diagnostics.md](diagnostics.md)

#### [#634](https://github.com/PierreGode/Ragnar/pull/634) — Add SSH Watch and Telnet Watch passive observers
*Merged 2026-08-22 · branch `feature/ssh-telnet-watch` · 9 file(s), +3983 / −4*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#633](https://github.com/PierreGode/Ragnar/pull/633) — sgs
*Merged 2026-08-22 · branch `3gss` · 15 file(s), +2276 / −40*

- 3gss
- hs
- https
- threee
- cont
- plan
- …and 14 more commit(s)

#### [#632](https://github.com/PierreGode/Ragnar/pull/632) — Starview: satellites follow the time scrubber + one consistent sat set
*Merged 2026-08-22 · branch `patchingnss` · 4 file(s), +174 / −25*

- **Docs:** [diagnostics.md](diagnostics.md)

### 2026-08-21

#### [#631](https://github.com/PierreGode/Ragnar/pull/631) — Comware Guard: stop the default role from self-flagging every scan
*Merged 2026-08-21 · branch `feature/comware-role-default` · 3 file(s), +25 / −12*

- **Docs:** [nettools.md](nettools.md)

#### [#630](https://github.com/PierreGode/Ragnar/pull/630) — Fix typo in RuSense section header
*Merged 2026-08-21 · branch `PierreGode-patch-4` · 1 file(s), +1 / −1*

- **Docs:** [README (root)](../README.md)

#### [#629](https://github.com/PierreGode/Ragnar/pull/629) — Ragnar Starview: turn the easter egg into a GNSS observatory
*Merged 2026-08-21 · branch `feature/starview-observatory` · 7 file(s), +632 / −25*

- **Docs:** [README (root)](../README.md), [diagnostics.md](diagnostics.md)

#### [#628](https://github.com/PierreGode/Ragnar/pull/628) — TLS Watch v3: name SWEET32 / CVE-2016-2183 on the wire
*Merged 2026-08-21 · branch `feature/tls-watch-v3` · 3 file(s), +132 / −3*

- **Docs:** [nettools.md](nettools.md)

#### [#627](https://github.com/PierreGode/Ragnar/pull/627) — Add Clear button to the Watchtower card
*Merged 2026-08-21 · branch `feature/watchtower-clear-button` · 5 file(s), +55 / −2*

- Mirror the Watchtower Clear button on the Dashboard summary card
- Clear the correlated incidents too, not just the raw alerts

### 2026-08-20

#### [#626](https://github.com/PierreGode/Ragnar/pull/626) — LDAP Watch v3: detect LDAPNightmare external-referral vector (CVE-2024-49112/49113)
*Merged 2026-08-20 · branch `feature/ldap-watch-v3-referral` · 4 file(s), +152 / −6*

- **Docs:** [nettools.md](nettools.md)

#### [#625](https://github.com/PierreGode/Ragnar/pull/625) — Gate vendor switch/router guards to LAN-only in the Net-Integrity auto rotation
*Merged 2026-08-20 · branch `fix/vendor-guards-lan-only` · 4 file(s), +40 / −12*

- **Docs:** [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#624](https://github.com/PierreGode/Ragnar/pull/624) — fix
*Merged 2026-08-20 · branch `smallpatch` · 6 file(s), +1046 / −48*

- ff
- rt
- gs
- gss
- inf
- ju
- …and 3 more commit(s)

### 2026-08-19

#### [#623](https://github.com/PierreGode/Ragnar/pull/623) — RuSense: persistent Calibrated badge + quality % on node rows
*Merged 2026-08-19 · branch `feature/rusense-nodecal-quality` · 5 file(s), +67 / −16*

- **Docs:** [rusense.md](rusense.md)

#### [#622](https://github.com/PierreGode/Ragnar/pull/622) — RuSense: bump loader.js cache-bust tag in ragnar_modern.js
*Merged 2026-08-19 · branch `fix/rusense-nodecal-cachebust` · 5 file(s), +8 / −8*

- RuSense: node calibration recording lasts 15s (was 6s)
- **Docs:** [rusense.md](rusense.md)

#### [#621](https://github.com/PierreGode/Ragnar/pull/621) — RuSense: per-node proximity calibration button in Nodes tab
*Merged 2026-08-19 · branch `feature/rusense-node-proximity-calibration` · 4 file(s), +281 / −9*

- **Docs:** [rusense.md](rusense.md)

#### [#620](https://github.com/PierreGode/Ragnar/pull/620) — security: triage & remediate CodeQL code-scanning alerts
*Merged 2026-08-19 · branch `fix/codeql-advanced-setup` · 7 file(s), +107 / −25*

#### [#619](https://github.com/PierreGode/Ragnar/pull/619) — ci: add advanced CodeQL workflow (python + js, build-mode none)
*Merged 2026-08-19 · branch `fix/codeql-advanced-setup` · 1 file(s), +61 / −0*

#### [#618](https://github.com/PierreGode/Ragnar/pull/618) — comware guard: passive HPE Comware / Huawei VRF-hopping monitor + Watchtower feed
*Merged 2026-08-19 · branch `feature/hpe-comware-guard` · 7 file(s), +726 / −11*

- ntp watch card: name the detected Autokey CVEs explicitly
- **Docs:** [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#617](https://github.com/PierreGode/Ragnar/pull/617) — observatory: refine the activity blob (smoothing, single blob, fingerprinting)
*Merged 2026-08-19 · branch `feature/observatory-blob-refine` · 7 file(s), +254 / −5*

- observatory: expand fingerprint calibration to a 9-point floor grid
- observatory: persist fingerprints server-side (shared across browsers)
- **Docs:** [rusense.md](rusense.md)

#### [#616](https://github.com/PierreGode/Ragnar/pull/616) — rusense: coarse multi-node Observatory localization (blob follows activity)
*Merged 2026-08-19 · branch `feature/rusense-activity-localization` · 3 file(s), +45 / −1*

- **Docs:** [rusense.md](rusense.md)

#### [#615](https://github.com/PierreGode/Ragnar/pull/615) — rusense: add Restart button to the Sensing backend card
*Merged 2026-08-19 · branch `feature/sensing-restart-button` · 4 file(s), +57 / −1*

- **Docs:** [rusense.md](rusense.md)

#### [#614](https://github.com/PierreGode/Ragnar/pull/614) — rusense: refresh sensing-server to upstream RuView + fix LAN UDP bind
*Merged 2026-08-19 · branch `feature/rusense-upstream-refresh` · 5 file(s), +49 / −3*

- **Docs:** [rusense.md](rusense.md)

#### [#613](https://github.com/PierreGode/Ragnar/pull/613) — ntp watch: Autokey extension-field detection (CVE-2014-9295 crypto_recv RCE)
*Merged 2026-08-19 · branch `feature/vendor-guards-arista-juniper-cisco` · 5 file(s), +1626 / −25*

- vendor guards: passive Cisco / Juniper / Arista router+switch CVE monitors
- vendor guards: rename Cisco card to 'Cisco Switch and Router Guard'
- **Docs:** [nettools.md](nettools.md)

### 2026-08-18

#### [#612](https://github.com/PierreGode/Ragnar/pull/612) — Feature/cyberdeck cm5 kiosk DezusAZ update
*Merged 2026-08-18 · branch `feature/cyberdeck-cm5-kiosk` · 12 file(s), +361 / −6*

- Kiosk: escape hatch + small-screen scaling for handheld decks (Hackberry Pi CM5)
- Kiosk: handheld (CM5) toggle + display-scale field in Settings → On-screen Display
- **Docs:** [README (root)](../README.md), [kiosk.md](kiosk.md)

#### [#610](https://github.com/PierreGode/Ragnar/pull/610) — docs: add Hackberry Pi CM5 community port to Supported Platforms
*Merged 2026-08-18 · branch `docs/hackberry-cm5-port` · 1 file(s), +10 / −0*

- **Docs:** [README (root)](../README.md)

#### [#609](https://github.com/PierreGode/Ragnar/pull/609) — Fix HackRF waterfall dying after a few seconds (USB re-probe during sweep)
*Merged 2026-08-18 · branch `fix/sdr-waterfall-smooth` · 1 file(s), +61 / −5*

#### [#608](https://github.com/PierreGode/Ragnar/pull/608) — Sharpen SDR waterfall: 512 columns, 600 rows, finer sweep bins
*Merged 2026-08-18 · branch `fix/sdr-waterfall-smooth` · 4 file(s), +14 / −7*

- **Docs:** [wifi-analyzer.md](wifi-analyzer.md)

#### [#607](https://github.com/PierreGode/Ragnar/pull/607) — Smooth SDR waterfall: dwell-integrate hackrf_sweep into a steady frame rate
*Merged 2026-08-18 · branch `fix/sdr-waterfall-smooth` · 4 file(s), +66 / −8*

- **Docs:** [wifi-analyzer.md](wifi-analyzer.md)

#### [#606](https://github.com/PierreGode/Ragnar/pull/606) — Fix headless install blanking DPI/HDMI panels (HackBerry Pi)
*Merged 2026-08-18 · branch `fix/headless-epd-guard` · 5 file(s), +54 / −2*

- **Docs:** [INSTALL.md](INSTALL.md)

#### [#605](https://github.com/PierreGode/Ragnar/pull/605) — Update install_ragnar.sh
*Merged 2026-08-18 · branch `PierreGode-patch-3` · 1 file(s), +1 / −1*

#### [#604](https://github.com/PierreGode/Ragnar/pull/604) — Update README.md
*Merged 2026-08-18 · branch `PierreGode-patch-2` · 1 file(s), +2 / −1*

- **Docs:** [README (root)](../README.md)

#### [#603](https://github.com/PierreGode/Ragnar/pull/603) — mac watch: HSRP/VRRP/GLBP virtual-MAC awareness + VIP-hijack detection
*Merged 2026-08-18 · branch `feature/mac-watch-fhrp-awareness` · 5 file(s), +188 / −24*

- **Docs:** [nettools.md](nettools.md)

#### [#602](https://github.com/PierreGode/Ragnar/pull/602) — install: skip Pi-only display/GPIO steps on non-Pi headless hosts
*Merged 2026-08-18 · branch `fix/headless-ubuntu-display-drivers` · 2 file(s), +61 / −8*

- **Docs:** [INSTALL.md](INSTALL.md)

### 2026-08-17

#### [#601](https://github.com/PierreGode/Ragnar/pull/601) — net integrity monitor: cover MAC Watch + rank CDPwn critical (Pushover)
*Merged 2026-08-17 · branch `fix/integrity-monitor-mac-cdpwn` · 4 file(s), +14 / −8*

- watchtower: complete the source list on both cards + docs
- web: refresh Network Integrity Monitor card to match actual coverage
- **Docs:** [watchtower.md](watchtower.md)

#### [#600](https://github.com/PierreGode/Ragnar/pull/600) — detector self-test: add MAC Watch + DHCP Guardian (both with Scapy e2e)
*Merged 2026-08-17 · branch `fix/selftest-mac-dhcp` · 3 file(s), +190 / −9*

#### [#597](https://github.com/PierreGode/Ragnar/pull/597) — Fix battetry green filling icon
*Merged 2026-08-17 · branch `main` · 4 file(s), +293 / −219*

- moving UPS 1.2 lite to system tab
- **Docs:** [UPS_INTEGRATION.md](UPS_INTEGRATION.md)

#### [#599](https://github.com/PierreGode/Ragnar/pull/599) — Networking updates
*Merged 2026-08-17 · branch `thefixes` · 13 file(s), +1365 / −54*

- isiswatch: bound TLV walk by IS-IS PDU Length (Ethernet-padding false positive)
- netdiag watchers: add trailing-data / Etherleak detector (CDP/DTP/VTP/EIGRP/FHRP/OSPF)
- docs: document PDU-length bounding + trailing-data/Etherleak detection
- cdpwatch: add CDPwn byte-level exploit-shape + CVE-screening detectors
- web: surface CDPwn on the CDP Watch card
- arp_guard: FHRP (HSRP/VRRP) virtual-MAC awareness + fhrpwatch cross-pivot
- …and 9 more commit(s)
- **Docs:** [arp_guard.md](arp_guard.md), [isiswatch.md](isiswatch.md), [nettools.md](nettools.md)

### 2026-08-16

#### [#598](https://github.com/PierreGode/Ragnar/pull/598) — Observatory: vendor Three.js so it loads under the hardening CSP
*Merged 2026-08-16 · branch `feature/observatory-demo-flag` · 6 file(s), +120 / −13*

- Observatory: flag demo data + label placeholder node 'demo' until a real node connects
- Observatory: pin DEMO flag to top-left on phones so it no longer overlaps the scenario dropdown
- Observatory: fix dead fullscreen button + mobile hardening
- Observatory: stack auto-cycle under the DEMO flag; it rises when a node connects
- **Docs:** [rusense.md](rusense.md)

### 2026-08-15

#### [#596](https://github.com/PierreGode/Ragnar/pull/596) — Move UPS Power card from Config tab to System tab below Power
*Merged 2026-08-15 · branch `ups-move-to-system` · 1 file(s), +30 / −33*

#### [#595](https://github.com/PierreGode/Ragnar/pull/595) — Add ups lite clone(MJ) 1.2 and other that use diffrient adress
*Merged 2026-08-15 · branch `main` · 6 file(s), +611 / −0*

- Added UPS lite 1.2 clone
- Create ups-api.service
- **Docs:** [UPS_INTEGRATION.md](UPS_INTEGRATION.md)

### 2026-08-14

#### [#593](https://github.com/PierreGode/Ragnar/pull/593) — Observatory: vendor Three.js so it loads under the hardening CSP
*Merged 2026-08-14 · branch `security/zap-hardening-headers` · 14 file(s), +55617 / −11*

- **Docs:** [SECURITY.md](SECURITY.md)

#### [#592](https://github.com/PierreGode/Ragnar/pull/592) — Mesh/share: confirm dialog dismisses on Confirm, not just Cancel
*Merged 2026-08-14 · branch `feature/mesh-secret` · 2 file(s), +9 / −3*

#### [#591](https://github.com/PierreGode/Ragnar/pull/591) — Mesh: add opt-in per-mesh secret as a second factor over the tag
*Merged 2026-08-14 · branch `feature/mesh-secret` · 7 file(s), +455 / −27*

- Mesh secret: default the Join form to Generate a new secret
- Mesh secret: add a Show mesh secret reveal for when the one-time display was missed
- Mesh secret: keep the generated key on screen, move armed note to the page bottom
- Mesh secret: download the generated key once, never show it in the UI
- Mesh secret: modal + auto-download together, refresh gated on Done
- Mesh/share: fix Copy on plain-HTTP Ragnars (non-secure context)
- **Docs:** [mesh.md](mesh.md)

### 2026-08-13

#### [#590](https://github.com/PierreGode/Ragnar/pull/590) — Mesh: share-only guest role (tag:ragnar-share)
*Merged 2026-08-13 · branch `feature/mesh-share-guest` · 10 file(s), +1573 / −79*

- Mesh Share: token-based remote shares (Ragnar<->Ragnar across tailnets)
- Mesh Share: one-click 'Join a tailnet (share-only)' from the web UI
- Mesh Share: share-only Join can switch tailnets (logout-first)
- docs: add detailed Mesh Share & File Transfer guide (docs/mesh-share.md)
- Mesh Share: share-only guest reads as 'share-only', not a mistagged mesh node
- Mesh Share: a share-only guest no longer sees the host mesh
- …and 9 more commit(s)
- **Docs:** [README (root)](../README.md), [mesh-share.md](mesh-share.md), [mesh.md](mesh.md)

#### [#589](https://github.com/PierreGode/Ragnar/pull/589) — Inbox Save: make the Vault option reflect the Vault's lock state
*Merged 2026-08-13 · branch `fix/inbox-vault-option` · 2 file(s), +25 / −3*

- Inbox: stop the 2s poll from wiping the destination dropdown

#### [#588](https://github.com/PierreGode/Ragnar/pull/588) — Fix: confirm dialog invisible when triggered from another tab
*Merged 2026-08-13 · branch `feature/files-nav-flag` · 2 file(s), +8 / −2*

### 2026-08-12

#### [#587](https://github.com/PierreGode/Ragnar/pull/587) — Flag the Files nav tab when a file is sent to this unit
*Merged 2026-08-12 · branch `feature/files-nav-flag` · 2 file(s), +70 / −2*

- Files nav flag: also cover shared-to-mesh + the mobile Files entry

#### [#586](https://github.com/PierreGode/Ragnar/pull/586) — Update nettools.md
*Merged 2026-08-12 · branch `PierreGode-patch-1` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

#### [#584](https://github.com/PierreGode/Ragnar/pull/584) — Mesh transfer: stronger validation of transferred files
*Merged 2026-08-12 · branch `filshare` · 9 file(s), +706 / −17*

- File Management: move files/folders between folders
- Add Mesh Share — a folder published to the whole mesh
- Add a Mesh Share shortcut to the Files-tab Directories list
- **Docs:** [mesh.md](mesh.md), [vault.md](vault.md)

#### [#583](https://github.com/PierreGode/Ragnar/pull/583) — Fix mesh transfer failing with 'Invalid chunk header'
*Merged 2026-08-12 · branch `fix/mesh-transfer-chunked` · 2 file(s), +40 / −16*

#### [#582](https://github.com/PierreGode/Ragnar/pull/582) — Mesh file transfer: send files between Ragnar units over Tailscale
*Merged 2026-08-12 · branch `feature/mesh-file-transfer` · 7 file(s), +966 / −4*

- Mesh File Transfer: send a file already on this unit (Ragnar→Ragnar)
- Mesh transfer: show the failure reason inline + clearer send errors
- Mesh transfer picker: show the Vault when unlocked
- Fix: uploaded/deleted/cleared files not showing until manual refresh
- **Docs:** [mesh.md](mesh.md)

#### [#581](https://github.com/PierreGode/Ragnar/pull/581) — Rename Safe→Vault, add file/folder rename, Back/Up nav, MB/GB size input
*Merged 2026-08-12 · branch `feature/vault-rename-nav-rename` · 6 file(s), +352 / −129*

- Vault size: bring back the slider, show GB once past 999 MB
- **Docs:** [README (root)](../README.md), [vault.md](vault.md)

#### [#580](https://github.com/PierreGode/Ragnar/pull/580) — Add encrypted Safe vault to Files tab
*Merged 2026-08-12 · branch `feature/files-safe-vault` · 8 file(s), +1718 / −93*

- Make File Management tab mobile-friendly
- Add full-screen viewer for image previews
- Show unlocked Safe as a folder in Directories + Lock/Unlock button
- Fix: image full-screen viewer could not be closed on mobile
- Fix: image preview modal overflowed on phones, hiding the close button
- Add subfolders + upload-into-folder for Uploads and the Safe
- …and 5 more commit(s)
- **Docs:** [README (root)](../README.md)

### 2026-08-11

#### [#579](https://github.com/PierreGode/Ragnar/pull/579) — Fix AI endpoint scan crashing on Pi Zero (interpreter shutdown) (#462)
*Merged 2026-08-11 · branch `fix/ai-discover-threadpool-pizero` · 1 file(s), +70 / −16*

- Use safe thread pool for mesh update-all fan-out (#462)

#### [#578](https://github.com/PierreGode/Ragnar/pull/578) — Support self-hosted / OpenAI-compatible AI endpoints (#462)
*Merged 2026-08-11 · branch `feature/selfhosted-ai-462` · 7 file(s), +725 / −26*

- Add Connect + model dropdown for self-hosted AI endpoints (#462)
- Normalize self-hosted AI base URLs + port hint (#462)
- Adapt AI label to active model + cloud fallback on endpoint loss (#462)
- Add Scan Network: auto-discover Ollama on tailnet + local subnet (#462)
- Fix Scan Network button/badges stripped by Tailwind purge (#462)
- **Docs:** [README (root)](../README.md), [AI_INTEGRATION.md](AI_INTEGRATION.md)

#### [#577](https://github.com/PierreGode/Ragnar/pull/577) — Add per-host scan ignore-list button on the Network tab (#459)
*Merged 2026-08-11 · branch `feature/web-ignore-list-459` · 5 file(s), +181 / −13*

- Harden ignore-list client against non-JSON responses (#459)
- **Docs:** [README (root)](../README.md), [spec.md](spec.md)

#### [#576](https://github.com/PierreGode/Ragnar/pull/576) — Harden web server: security headers, no wildcard CORS, vendor CDN libs
*Merged 2026-08-11 · branch `security/zap-hardening-headers` · 15 file(s), +861 / −13*

- **Docs:** [SECURITY.md](SECURITY.md)

#### [#575](https://github.com/PierreGode/Ragnar/pull/575) — Update INSTALL.md
*Merged 2026-08-11 · branch `Solarflere-patch-2` · 1 file(s), +1 / −1*

- **Docs:** [INSTALL.md](INSTALL.md)

#### [#574](https://github.com/PierreGode/Ragnar/pull/574) — Update README.md
*Merged 2026-08-11 · branch `Solarflere-patch-1` · 1 file(s), +3 / −3*

- **Docs:** [README (root)](../README.md)

### 2026-08-10

#### [#573](https://github.com/PierreGode/Ragnar/pull/573) — UI: collapse main nav to hamburger by window size, wrap items to a second row
*Merged 2026-08-10 · branch `menu-responsive-wrap` · 2 file(s), +30 / −53*

- Fix: restore closing </script> tag dropped in nav-wrap cache-buster bump
- UI: move connection status dot under brand name, drop the text label
- UI: keep wrapping nav out of the brand-name area (logo shrink-0, nav flex-1/min-w-0)

#### [#572](https://github.com/PierreGode/Ragnar/pull/572) — Mesh: expand the Viking name pool with historic names
*Merged 2026-08-10 · branch `mesh-name-unnumbered-units` · 2 file(s), +106 / −14*

- Mesh: keep auto-derived names on the frozen legacy pool (no renames)
- **Docs:** [mesh.md](mesh.md)

#### [#571](https://github.com/PierreGode/Ragnar/pull/571) — Mesh: dice-roll a Viking name + gender choice for custom names
*Merged 2026-08-10 · branch `mesh-name-unnumbered-units` · 3 file(s), +206 / −10*

#### [#570](https://github.com/PierreGode/Ragnar/pull/570) — Mesh: name which reachable units have no unit number
*Merged 2026-08-10 · branch `mesh-name-unnumbered-units` · 4 file(s), +117 / −5*

- Mesh: let a joined unit set its number/identity after onboarding

### 2026-08-09

#### [#569](https://github.com/PierreGode/Ragnar/pull/569) — Power panel: reconcile under-voltage vs healthy estimated headroom
*Merged 2026-08-09 · branch `power-warning-dashboard` · 3 file(s), +17 / −2*

- **Docs:** [power.md](power.md)

#### [#568](https://github.com/PierreGode/Ragnar/pull/568) — Mark power_budget.py and mesh_scan.py executable (top-level .py = 755)
*Merged 2026-08-09 · branch `power-warning-dashboard` · 2 file(s), +0 / −0*

#### [#567](https://github.com/PierreGode/Ragnar/pull/567) — Dashboard power badge: surface real under-voltage on the main dashboard
*Merged 2026-08-09 · branch `power-warning-dashboard` · 7 file(s), +711 / −8*

- Power badge: add always-on Power card + detail panel to the System tab
- **Docs:** [README (root)](../README.md), [diagnostics.md](diagnostics.md), [power.md](power.md)

#### [#566](https://github.com/PierreGode/Ragnar/pull/566) — AI insights: never wedge on "Analyzing…" — always resolve to data or retry
*Merged 2026-08-09 · branch `fix-ai-insights-background-compute` · 4 file(s), +75 / −36*

- AI insights: run analyses sequentially in the background (tiny-board safe)

#### [#565](https://github.com/PierreGode/Ragnar/pull/565) — Dashboard AI insights: compute in background so slow boards never block
*Merged 2026-08-09 · branch `fix-ai-insights-background-compute` · 4 file(s), +148 / −66*

- **Docs:** [AI_INTEGRATION.md](AI_INTEGRATION.md)

#### [#564](https://github.com/PierreGode/Ragnar/pull/564) — Dashboard AI insights: survive shared-key rate limits + per-call timeout
*Merged 2026-08-09 · branch `fix-ai-insights-shared-key-resilience` · 4 file(s), +68 / −19*

- **Docs:** [AI_INTEGRATION.md](AI_INTEGRATION.md)

#### [#563](https://github.com/PierreGode/Ragnar/pull/563) — Dashboard AI insights: parallelize calls + stop silent hang
*Merged 2026-08-09 · branch `fix-dashboard-ai-insights-latency` · 4 file(s), +62 / −21*

- **Docs:** [AI_INTEGRATION.md](AI_INTEGRATION.md)

#### [#562](https://github.com/PierreGode/Ragnar/pull/562) — WiFi Analyzer: fix Report button ignoring Bluetooth/Zigbee + AI
*Merged 2026-08-09 · branch `fix-wifi-report-bt-ai-shadow` · 2 file(s), +88 / −12*

- Bump ragnar_modern.js cache-bust for WiFi report BT/AI fix

#### [#561](https://github.com/PierreGode/Ragnar/pull/561) — Adv Scan: ZAP auto-resolves a live web port for bare-host targets
*Merged 2026-08-09 · branch `zap-target-port-autoresolve` · 3 file(s), +188 / −1*

- **Docs:** [README (root)](../README.md)

#### [#560](https://github.com/PierreGode/Ragnar/pull/560) — WiFi Analyzer: fold BT/Zigbee 2.4 GHz overlays into AI + spectrum report
*Merged 2026-08-09 · branch `ai-bt-zigbee-coexistence` · 9 file(s), +590 / −27*

- WiFi Defense: unified AI read across all 3 modules + report inclusion
- **Docs:** [AI_INTEGRATION.md](AI_INTEGRATION.md), [wifi-analyzer.md](wifi-analyzer.md), [wifi-defense.md](wifi-defense.md)

#### [#559](https://github.com/PierreGode/Ragnar/pull/559) — Adv Scan: explain the default port in connect-failure error
*Merged 2026-08-09 · branch `zap-delegate-tunnel` · 8 file(s), +220 / −10*

- Recon: add web-port discovery + operator-selectable ports for ZAP handoff
- **Docs:** [README (root)](../README.md), [superpowers/specs/2026-05-27-web-recon-subsystem-design.md](superpowers/specs/2026-05-27-web-recon-subsystem-design.md)

#### [#558](https://github.com/PierreGode/Ragnar/pull/558) — Adv Scan: show scan egress (tunnel vs LAN) — confirms ZAP tunnels too
*Merged 2026-08-09 · branch `zap-delegate-tunnel` · 2 file(s), +47 / −12*

- Adv Scan: clear error for invalid dotted-quad targets (712.20.10.1)
- Adv Scan: accept uppercase URL schemes (HTTP:// / Http://)
- Adv Scan: auto-add http scheme for bare IPs; drop ZAP's default :80 from host

#### [#557](https://github.com/PierreGode/Ragnar/pull/557) — Adv Scan: show scan egress (tunnel vs LAN) — confirms ZAP tunnels too
*Merged 2026-08-09 · branch `zap-delegate-tunnel` · 4 file(s), +57 / −5*

### 2026-08-05

#### [#555](https://github.com/PierreGode/Ragnar/pull/555) — config: export/import settings for fleet deployment
*Merged 2026-08-05 · branch `config-export-import` · 5 file(s), +294 / −6*

- config: fix export download on iOS Safari
- **Docs:** [README (root)](../README.md), [mesh.md](mesh.md)

#### [#554](https://github.com/PierreGode/Ragnar/pull/554) — mesh: add Update mesh card to fan the git update across the fleet
*Merged 2026-08-05 · branch `mesh-fleet-update` · 4 file(s), +359 / −4*

- mesh: show available-unit and pending-update counts on Update mesh card
- **Docs:** [mesh.md](mesh.md)

#### [#553](https://github.com/PierreGode/Ragnar/pull/553) — install: add Firefox as a required package (ZAP AJAX spider)
*Merged 2026-08-05 · branch `install-require-firefox` · 2 file(s), +21 / −0*

#### [#552](https://github.com/PierreGode/Ragnar/pull/552) — advtools: install nikto via git fallback when apt lacks it (Debian non-free)
*Merged 2026-08-05 · branch `advtools-nikto-debian-fallback` · 3 file(s), +145 / −2*

- **Docs:** [INSTALL.md](INSTALL.md)

### 2026-08-04

#### [#550](https://github.com/PierreGode/Ragnar/pull/550) — Mesh: enable IP forwarding when advertising subnet routes
*Merged 2026-08-04 · branch `advscan-unhide-zap-gate` · 3 file(s), +73 / −3*

#### [#549](https://github.com/PierreGode/Ragnar/pull/549) — RuSense flasher: fix u.FL antenna checkbox overflow on mobile
*Merged 2026-08-04 · branch `advscan-unhide-zap-gate` · 1 file(s), +10 / −3*

#### [#548](https://github.com/PierreGode/Ragnar/pull/548) — Displays: show the mesh Viking name in the header (abbreviated + fit)
*Merged 2026-08-04 · branch `advscan-unhide-zap-gate` · 5 file(s), +106 / −14*

- espnow bridge: select XIAO ESP32-C6 external u.FL antenna
- RuSense flasher: external u.FL antenna checkbox (XIAO ESP32-C6)
- RuSense flasher: add legal/ethical monitoring notice

#### [#547](https://github.com/PierreGode/Ragnar/pull/547) — Adv Scan: show tab on any board, gate only OWASP ZAP on 8GB RAM
*Merged 2026-08-04 · branch `advscan-unhide-zap-gate` · 21 file(s), +1962 / −143*

- Adv Scan: fix whole-form grey-out, add on-demand nuclei install
- Adv Scan: make the nuclei Install a real, always-visible button
- Adv Scan: show nuclei template download progress after install
- Recon engine: run on any board, drop the server-mode gate
- Adv Scan: relabel recon handoff "to scan" (not ZAP-specific)
- Nuclei: auto-download templates when installed but missing
- …and 18 more commit(s)
- **Docs:** [README (root)](../README.md), [PWNAGOTCHI.md](PWNAGOTCHI.md), [grade.md](grade.md)

### 2026-08-03

#### [#546](https://github.com/PierreGode/Ragnar/pull/546) — homeassistant: organise device card via entity categories
*Merged 2026-08-03 · branch `ha-card-organization` · 2 file(s), +51 / −4*

- homeassistant: revert diagnostic entity categories so all entities stay visible
- **Docs:** [homeassistant.md](homeassistant.md)

#### [#545](https://github.com/PierreGode/Ragnar/pull/545) — homeassistant: add connectivity + mesh-fleet-health entities
*Merged 2026-08-03 · branch `ha-phase2-defense-connectivity` · 9 file(s), +179 / −7*

- **Docs:** [README (root)](../README.md), [homeassistant.md](homeassistant.md)

#### [#544](https://github.com/PierreGode/Ragnar/pull/544) — homeassistant: add HACS custom integration for RuSense + security alerts
*Merged 2026-08-03 · branch `homeassistant-integration` · 17 file(s), +1097 / −0*

- homeassistant: import DeviceInfo from device_registry (fixes setup crash)
- docs: add Home Assistant integration guide (docs/homeassistant.md)
- **Docs:** [README (root)](../README.md), [homeassistant.md](homeassistant.md)

#### [#543](https://github.com/PierreGode/Ragnar/pull/543) — pwnagotchi: install undeclared prctl dep so the service stops exit-code looping
*Merged 2026-08-03 · branch `pwn-reinstall-service-fix` · 3 file(s), +31 / −11*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#542](https://github.com/PierreGode/Ragnar/pull/542) — pwnagotchi: verify runtime before claiming reinstall success
*Merged 2026-08-03 · branch `pwn-reinstall-service-fix` · 3 file(s), +120 / −2*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

### 2026-08-02

#### [#541](https://github.com/PierreGode/Ragnar/pull/541) — PCAP monitor capture: channel-hop by default for a real survey
*Merged 2026-08-02 · branch `pcap-monitor-channel-hop` · 4 file(s), +53 / −13*

- **Docs:** [nettools.md](nettools.md)

#### [#540](https://github.com/PierreGode/Ragnar/pull/540) — PCAP capture: show 'Analyzing…' after the window + grey out monitor when unsupported
*Merged 2026-08-02 · branch `pcap-capture-ui-polish` · 2 file(s), +40 / −1*

#### [#539](https://github.com/PierreGode/Ragnar/pull/539) — PCAP capture: add Wi-Fi monitor-mode (802.11) capture
*Merged 2026-08-02 · branch `pcap-monitor-mode` · 4 file(s), +100 / −22*

- **Docs:** [nettools.md](nettools.md)

#### [#538](https://github.com/PierreGode/Ragnar/pull/538) — PCAP capture: explain 0-packet Wi-Fi captures accurately
*Merged 2026-08-02 · branch `pcap-zero-packet-wifi-note` · 1 file(s), +40 / −3*

#### [#537](https://github.com/PierreGode/Ragnar/pull/537) — PCAP: fix 500 on capture — expert loop clobbered the summary dict
*Merged 2026-08-02 · branch `pcap-summary-clobber-fix` · 1 file(s), +3 / −3*

#### [#536](https://github.com/PierreGode/Ragnar/pull/536) — PCAP AI: calibrate severity to volume; drop normal TCP teardown noise
*Merged 2026-08-02 · branch `pcap-ai-calibration` · 2 file(s), +35 / −13*

#### [#535](https://github.com/PierreGode/Ragnar/pull/535) — PCAP capture: robust Auto interface (LAN > USB LAN > wlan1 > wlan0)
*Merged 2026-08-02 · branch `pcap-auto-iface-fallback` · 2 file(s), +60 / −8*

- **Docs:** [nettools.md](nettools.md)

#### [#534](https://github.com/PierreGode/Ragnar/pull/534) — PCAP Analyzer: capture interface picker now matches the L2/L3 selectors
*Merged 2026-08-02 · branch `pcap-iface-static` · 4 file(s), +40 / −18*

- **Docs:** [nettools.md](nettools.md)

#### [#533](https://github.com/PierreGode/Ragnar/pull/533) — PCAP AI: instruct model to use only valid Wireshark filter syntax
*Merged 2026-08-02 · branch `pcap-ai-valid-filters` · 1 file(s), +5 / −1*

#### [#532](https://github.com/PierreGode/Ragnar/pull/532) — PCAP Analyzer: match capture interface selector to ARP scan styling
*Merged 2026-08-02 · branch `pcap-iface-selector` · 2 file(s), +3 / −3*

#### [#531](https://github.com/PierreGode/Ragnar/pull/531) — PCAP Analyzer: include AI analysis in the PDF report
*Merged 2026-08-02 · branch `pcap-pdf-ai-summary` · 3 file(s), +36 / −4*

- PCAP Analyzer: rename PDF 'AI analysis' section to 'Analysis'
- **Docs:** [nettools.md](nettools.md)

#### [#530](https://github.com/PierreGode/Ragnar/pull/530) — PCAP Analyzer: add Export as PDF report
*Merged 2026-08-02 · branch `pcap-export-pdf` · 3 file(s), +100 / −3*

- **Docs:** [nettools.md](nettools.md)

#### [#529](https://github.com/PierreGode/Ragnar/pull/529) — PCAP Analyzer: move card up to sit below ARP Scan
*Merged 2026-08-02 · branch `pcap-reorder-below-arp` · 1 file(s), +16 / −16*

#### [#528](https://github.com/PierreGode/Ragnar/pull/528) — PCAP Analyzer: browse stored captures + capture live traffic
*Merged 2026-08-02 · branch `pcap-capture-and-browse` · 5 file(s), +394 / −46*

- PCAP Analyzer: make the stored-pcap list mobile-friendly
- PCAP Analyzer: make Protocol hierarchy mobile-friendly
- **Docs:** [nettools.md](nettools.md)

#### [#527](https://github.com/PierreGode/Ragnar/pull/527) — pcap ai: generalize root-cause analysis beyond Wi-Fi client-drops
*Merged 2026-08-02 · branch `pcap-ai-analysis` · 2 file(s), +47 / −19*

- **Docs:** [nettools.md](nettools.md)

#### [#526](https://github.com/PierreGode/Ragnar/pull/526) — sdr: fix Waterfall not activating — probe HackRF once, handle probe timeout
*Merged 2026-08-02 · branch `sdr-hackrf-not-activating` · 1 file(s), +20 / −5*

### 2026-08-01

#### [#525](https://github.com/PierreGode/Ragnar/pull/525) — lcd144: netsignal card — strongest SSID on top, shorter signal bar
*Merged 2026-08-01 · branch `lcd144-netsignal-tweaks` · 1 file(s), +9 / −1*

#### [#524](https://github.com/PierreGode/Ragnar/pull/524) — rusense: fix #503 node time-sync — report Pi arrival-time alignment
*Merged 2026-08-01 · branch `fix-503-node-sync` · 6 file(s), +75 / −11*

- **Docs:** [rusense.md](rusense.md)

### 2026-07-31

#### [#523](https://github.com/PierreGode/Ragnar/pull/523) — wardriving: add printable Wi-Fi survey report export (HTML→PDF)
*Merged 2026-07-31 · branch `feature-report-export` · 10 file(s), +867 / −6*

- reports: add printable WIDS + spectrum reports; share one report engine
- **Docs:** [README (root)](../README.md), [wardriving.md](wardriving.md), [wifi-analyzer.md](wifi-analyzer.md), [wifi-defense.md](wifi-defense.md)

#### [#522](https://github.com/PierreGode/Ragnar/pull/522) — wardriving: switch display to wardriving mode on manual start (starting state)
*Merged 2026-07-31 · branch `fix-wardriving-display-mode` · 3 file(s), +67 / −8*

- **Docs:** [wardriving.md](wardriving.md)

#### [#521](https://github.com/PierreGode/Ragnar/pull/521) — pwnagotchi: harden clean reinstall (keep config, ignore-installed pydrive2)
*Merged 2026-07-31 · branch `pwn-install-healthcheck` · 4 file(s), +32 / −13*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#520](https://github.com/PierreGode/Ragnar/pull/520) — pwnagotchi: self-heal a status stuck at 'installing' when the install is healthy
*Merged 2026-07-31 · branch `pwn-install-healthcheck` · 5 file(s), +118 / −13*

- pwnagotchi: add always-available Reinstall (clean) button
- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#519](https://github.com/PierreGode/Ragnar/pull/519) — pwnagotchi: require stable portal readiness before offering the swap link
*Merged 2026-07-31 · branch `pwn-install-healthcheck` · 5 file(s), +249 / −22*

- pwnagotchi: add ragnar_return web plugin to redirect the browser back to :8000
- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#518](https://github.com/PierreGode/Ragnar/pull/518) — pwnagotchi: validate install components + Repair button; disable pwn self-updater
*Merged 2026-07-31 · branch `pwn-install-healthcheck` · 5 file(s), +260 / −6*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

### 2026-07-30

#### [#517](https://github.com/PierreGode/Ragnar/pull/517) — wifi-defense: harden legacy PHY/airtime accuracy + add WPS posture detection
*Merged 2026-07-30 · branch `investigate/legacy-wps-watch` · 29 file(s), +3791 / −99*

- legacywatch: standalone passive 802.11 legacy/cipher/airtime detector
- wpswatch: standalone passive WPS/WSC posture + EAP-WSC attack detector
- legacywatch/wpswatch: Watchtower wiring, systemd units, conformance + hwsim lab
- wifi-defense: make Airtime & link-quality tables mobile-friendly
- wifi-defense: per-panel wlan* interface selector for Airtime + Isolation
- wifi-defense: fix per-panel iface dropdown hiding USB/PCI wireless adapters
- …and 2 more commit(s)
- **Docs:** [README (root)](../README.md), [AI_INTEGRATION.md](AI_INTEGRATION.md), [RELEASE_NOTES.md](RELEASE_NOTES.md), [legacywatch.md](legacywatch.md), [spec.md](spec.md), [wifi-defense.md](wifi-defense.md), [wpswatch.md](wpswatch.md)

#### [#516](https://github.com/PierreGode/Ragnar/pull/516) — wifi-defense: pinpoint 2.4 GHz airtime starvation (legacy 802.11b client tax)
*Merged 2026-07-30 · branch `investigate/airtime-starvation-detection` · 5 file(s), +570 / −16*

- wifi-defense: add per-AP encryption + 802.11 generation to airtime panel
- wifi-defense: name the legacy client — fuse radio PHY with host inventory
- wifi-defense: add SSID column + SSID filter to per-client airtime table
- wifi-defense: bump backend _BUILD to match UI (20260729-airtime-ssid-filter)
- **Docs:** [wifi-defense.md](wifi-defense.md)

### 2026-07-29

#### [#515](https://github.com/PierreGode/Ragnar/pull/515) — display: add 3.5" SPI TFT (ILI9486/ILI9488) driver support
*Merged 2026-07-29 · branch `investigate/display-tft-epaper` · 7 file(s), +442 / −30*

- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#514](https://github.com/PierreGode/Ragnar/pull/514) — Remove Ragnar mobile app section from README
*Merged 2026-07-29 · branch `PierreGode-patch-6` · 1 file(s), +0 / −7*

- **Docs:** [README (root)](../README.md)

#### [#513](https://github.com/PierreGode/Ragnar/pull/513) — Update image in nettools documentation
*Merged 2026-07-29 · branch `PierreGode-matrix` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

### 2026-07-28

#### [#512](https://github.com/PierreGode/Ragnar/pull/512) — web: hide the Bluetooth Provisioning settings section
*Merged 2026-07-28 · branch `chore/hide-ble-provisioning` · 1 file(s), +6 / −2*

#### [#511](https://github.com/PierreGode/Ragnar/pull/511) — docs: mobile app connects over the mesh, not Bluetooth
*Merged 2026-07-28 · branch `feat/ragnarmobile-tailscale` · 3 file(s), +53 / −10*

- docs: mobile app discovers the mesh via /api/mesh/status, no token
- **Docs:** [README (root)](../README.md), [bluetooth.md](bluetooth.md), [mesh.md](mesh.md)

### 2026-07-27

#### [#510](https://github.com/PierreGode/Ragnar/pull/510) — Fix Discord badge link in README
*Merged 2026-07-27 · branch `PierreGode-patch-5` · 1 file(s), +1 / −1*

- **Docs:** [README (root)](../README.md)

#### [#509](https://github.com/PierreGode/Ragnar/pull/509) — Discord
*Merged 2026-07-27 · branch `PierreGode-patch-4` · 1 file(s), +1 / −0*

- Update README.md
- **Docs:** [README (root)](../README.md)

#### [#508](https://github.com/PierreGode/Ragnar/pull/508) — Add Ragnar Mesh: a controller-free unit mesh over Tailscale
*Merged 2026-07-27 · branch `feat/tailscale-fleet` · 14 file(s), +6025 / −13*

- Fix mesh serve hanging when tailnet HTTPS certs are disabled
- Make HTTP the default mesh publish path, HTTPS opt-in
- Add a self-service "Install Tailscale" button to the Mesh tab
- Diagnose "on the tailnet but not in the mesh" in the Mesh tab
- Fix false "Ragnar not answering"; one-click enable data sharing
- Add a Diagnose probe that names why a mesh peer is degraded
- …and 26 more commit(s)
- **Docs:** [README (root)](../README.md), [mesh.md](mesh.md)

### 2026-07-26

#### [#507](https://github.com/PierreGode/Ragnar/pull/507) — Only record a listening port a host actually served from
*Merged 2026-07-26 · branch `fix-passive-listening-ports` · 5 file(s), +459 / −29*

- **Docs:** [traffic-analysis.md](traffic-analysis.md)

#### [#506](https://github.com/PierreGode/Ragnar/pull/506) — Make Traffic Analysis available on every board, not just servers
*Merged 2026-07-26 · branch `traffic-analysis-everywhere` · 11 file(s), +641 / −60*

- **Docs:** [README (root)](../README.md), [grade.md](grade.md), [traffic-analysis.md](traffic-analysis.md)

#### [#505](https://github.com/PierreGode/Ragnar/pull/505) — Make the on-screen kiosk a Ragnar Pi server feature
*Merged 2026-07-26 · branch `kiosk-server-only` · 9 file(s), +358 / −24*

- **Docs:** [README (root)](../README.md), [kiosk.md](kiosk.md)

#### [#504](https://github.com/PierreGode/Ragnar/pull/504) — ip_intel: attribute a hostile IP — country, ASN, network owner, abuse contact
*Merged 2026-07-26 · branch `isp` · 8 file(s), +844 / −1*

- fix(ui): restore Whois to its grid position
- Update ip_intel.py
- Add 'allocated' field and update confidence scoring
- Fix allocation assignment in ip_intel.py
- Update ragnar_modern.js
- Update index_modern.html
- …and 5 more commit(s)
- **Docs:** [ip-intel.md](ip-intel.md), [nettools.md](nettools.md)

#### [#501](https://github.com/PierreGode/Ragnar/pull/501) — Kiosk: find the Xorg log, and tell a live kiosk from a dead one
*Merged 2026-07-26 · branch `fix/kiosk-mode` · 3 file(s), +72 / −14*

- **Docs:** [kiosk.md](kiosk.md)

#### [#500](https://github.com/PierreGode/Ragnar/pull/500) — Give the kiosk somewhere real to look when it shows nothing
*Merged 2026-07-26 · branch `fix/kiosk-mode` · 7 file(s), +467 / −93*

- Make the kiosk toggle do what running the installer by hand does
- Kiosk service mode: stop passing Xorg a flag it refuses
- **Docs:** [kiosk.md](kiosk.md)

#### [#499](https://github.com/PierreGode/Ragnar/pull/499) — Stop the update card sticking on "Finishing update: network tools..."
*Merged 2026-07-26 · branch `fix/update-robustness` · 4 file(s), +106 / −7*

- **Docs:** [updates.md](updates.md)

#### [#498](https://github.com/PierreGode/Ragnar/pull/498) — Stop fresh installs from reporting "Needs attention"
*Merged 2026-07-26 · branch `fix/update-robustness` · 6 file(s), +204 / −27*

- **Docs:** [INSTALL.md](INSTALL.md), [updates.md](updates.md)

#### [#497](https://github.com/PierreGode/Ragnar/pull/497) — Update year in license statement to 2025
*Merged 2026-07-26 · branch `PierreGode-patch-3` · 1 file(s), +1 / −1*

- **Docs:** [INSTALL.md](INSTALL.md)

#### [#496](https://github.com/PierreGode/Ragnar/pull/496) — Fix license year in README.md
*Merged 2026-07-26 · branch `PierreGode-patch-2` · 1 file(s), +1 / −1*

- **Docs:** [README (root)](../README.md)

#### [#495](https://github.com/PierreGode/Ragnar/pull/495) — Make the in-app update rock solid instead of "error"
*Merged 2026-07-26 · branch `fix/update-robustness` · 10 file(s), +2283 / −889*

- Remove empty line in README.md
- **Docs:** [README (root)](../README.md), [INSTALL.md](INSTALL.md), [updates.md](updates.md)

### 2026-07-25

#### [#494](https://github.com/PierreGode/Ragnar/pull/494) — WiFi analyzer: make the spectrum readable at full size
*Merged 2026-07-25 · branch `fullspectrum` · 4 file(s), +961 / −85*

- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#493](https://github.com/PierreGode/Ragnar/pull/493) — BT overlay: scan the controller we chose, not a cold-start stand-in
*Merged 2026-07-25 · branch `fix/ble-adv-register-failed` · 3 file(s), +90 / −5*

- **Docs:** [wifi-analyzer.md](wifi-analyzer.md)

#### [#492](https://github.com/PierreGode/Ragnar/pull/492) — BLE provisioning: confirm Invalid Parameters is the controller, not us
*Merged 2026-07-25 · branch `fix/ble-adv-register-failed` · 3 file(s), +116 / −4*

- **Docs:** [bluetooth.md](bluetooth.md)

#### [#491](https://github.com/PierreGode/Ragnar/pull/491) — BLE provisioning: name the real reason a controller refuses to advertise
*Merged 2026-07-25 · branch `fix/ble-adv-register-failed` · 3 file(s), +528 / −31*

- BLE provisioning: detect the raw-HCI scan BlueZ can't see
- **Docs:** [bluetooth.md](bluetooth.md)

#### [#490](https://github.com/PierreGode/Ragnar/pull/490) — BLE provisioning: survive a controller that refuses the advertisement
*Merged 2026-07-25 · branch `fix/ble-adv-register-failed` · 5 file(s), +452 / −23*

- **Docs:** [bluetooth.md](bluetooth.md)

#### [#489](https://github.com/PierreGode/Ragnar/pull/489) — Serve the dashboard, not the captive portal, on a 192.168.4.0/24 LAN
*Merged 2026-07-25 · branch `fix/wifi-portal-blocks-dashboard` · 5 file(s), +501 / −33*

- AP fallback: honour diagnostic mode, and fix the reconnect cadence
- AP recovery: gate on connected clients, not on a 3-minute clock
- Keep the setup AP up instead of flapping it every 3 minutes
- Split AP and client across radios when a Wi-Fi dongle is present
- Document AP mode in docs/RagnarAP.md
- **Docs:** [README (root)](../README.md), [INSTALL.md](INSTALL.md), [RagnarAP.md](RagnarAP.md)

#### [#488](https://github.com/PierreGode/Ragnar/pull/488) — Kiosk: add a doctor, and stop crash-looping against a running X server
*Merged 2026-07-25 · branch `fix/kiosk-doctor` · 4 file(s), +276 / −1*

- **Docs:** [kiosk.md](kiosk.md)

#### [#487](https://github.com/PierreGode/Ragnar/pull/487) — BLE provisioning: fix the leak behind RegisterApplication AlreadyExists
*Merged 2026-07-25 · branch `fix/ble-already-exists` · 3 file(s), +92 / −4*

- **Docs:** [bluetooth.md](bluetooth.md)

#### [#486](https://github.com/PierreGode/Ragnar/pull/486) — Kiosk: stop calling a slow install a failure, and report the real error
*Merged 2026-07-25 · branch `fix/kiosk-install-progress` · 4 file(s), +106 / −3*

- **Docs:** [kiosk.md](kiosk.md)

#### [#485](https://github.com/PierreGode/Ragnar/pull/485) — Install display support for every screen, not just the one selected
*Merged 2026-07-25 · branch `fix/installer-repairs-tarball-install` · 8 file(s), +399 / −90*

- Offer every supported screen in the installer menus
- Fix the two package failures a fresh install actually reports
- Repair an interrupted dpkg state instead of failing on it
- BLE provisioning: stop reporting a slow start as a permanent 'Enabling...'
- **Docs:** [INSTALL.md](INSTALL.md), [bluetooth.md](bluetooth.md)

#### [#484](https://github.com/PierreGode/Ragnar/pull/484) — Installer: repair a tarball install instead of skipping it
*Merged 2026-07-25 · branch `fix/installer-repairs-tarball-install` · 2 file(s), +38 / −3*

- **Docs:** [INSTALL.md](INSTALL.md)

#### [#483](https://github.com/PierreGode/Ragnar/pull/483) — Installer: don't fail a fresh install over optional security tools
*Merged 2026-07-25 · branch `fix/install-package-resilience` · 4 file(s), +212 / −25*

- Installer: stop a broken git from wrecking the install layout
- **Docs:** [INSTALL.md](INSTALL.md), [bluetooth.md](bluetooth.md)

### 2026-07-24

#### [#482](https://github.com/PierreGode/Ragnar/pull/482) — BLE provisioning: add a 'doctor' command to diagnose why it won't advertise
*Merged 2026-07-24 · branch `feat/ble-provisioning-doctor` · 1 file(s), +70 / −0*

#### [#481](https://github.com/PierreGode/Ragnar/pull/481) — BLE provisioning: surface an under-voltage warning
*Merged 2026-07-24 · branch `feat/license-provenance` · 3 file(s), +29 / −0*

#### [#480](https://github.com/PierreGode/Ragnar/pull/480) — Ble
*Merged 2026-07-24 · branch `feat/license-provenance` · 1 file(s), +21 / −10*

- BLE provisioning: actionable error when python3-gi is missing
- BLE provisioning: stop exposing the hostname over Classic Bluetooth

#### [#479](https://github.com/PierreGode/Ragnar/pull/479) — Mob
*Merged 2026-07-24 · branch `feat/license-provenance` · 3 file(s), +165 / −2*

- License restrictions, embedded authorship, and origin verification

#### [#477](https://github.com/PierreGode/Ragnar/pull/477) — BLE provisioning: web-config toggle + adapter picker, prefer built-in radio
*Merged 2026-07-24 · branch `feat/ble-provisioning-config` · 5 file(s), +342 / −17*

- BLE provisioning: auto-stop after provisioning to free the adapter
- **Docs:** [bluetooth.md](bluetooth.md)

#### [#476](https://github.com/PierreGode/Ragnar/pull/476) — README: mention the mobile app and BLE provisioning
*Merged 2026-07-24 · branch `feat/ble-provisioning` · 1 file(s), +7 / −0*

- **Docs:** [README (root)](../README.md)

#### [#475](https://github.com/PierreGode/Ragnar/pull/475) — Add BLE provisioning peripheral for the mobile app
*Merged 2026-07-24 · branch `feat/ble-provisioning` · 5 file(s), +912 / −4*

- **Docs:** [bluetooth.md](bluetooth.md)

#### [#473](https://github.com/PierreGode/Ragnar/pull/473) — Net-diag LCD: add BT and ZIGBEE scan cards to the 1.44" HAT
*Merged 2026-07-24 · branch `netdiag-bt-zigbee-cards` · 5 file(s), +214 / −19*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [nettools.md](nettools.md)

### 2026-07-23

#### [#472](https://github.com/PierreGode/Ragnar/pull/472) — Wardriving LCD: add GPS SKY VIEW as a paged screen on the 1.44" HAT
*Merged 2026-07-23 · branch `wardrive-lcd-skyview` · 5 file(s), +95 / −12*

- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#471](https://github.com/PierreGode/Ragnar/pull/471) — Wardriving and On-Screen Network Diagnostic mode are mutually exclusive
*Merged 2026-07-23 · branch `wardrive-netdiag-exclusive` · 4 file(s), +64 / −0*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [wardriving.md](wardriving.md)

#### [#470](https://github.com/PierreGode/Ragnar/pull/470) — WiFi Analyzer: auto-refresh also re-runs BT + Zigbee overlays
*Merged 2026-07-23 · branch `bluespectrum` · 2 file(s), +13 / −3*

#### [#468](https://github.com/PierreGode/Ragnar/pull/468) — WiFi Analyzer: Zigbee/802.15.4 overlay via on-demand HuginnESP sniff
*Merged 2026-07-23 · branch `bluespectrum` · 7 file(s), +846 / −3*

- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#467](https://github.com/PierreGode/Ragnar/pull/467) — WiFi Analyzer: Bluetooth/BLE 2.4 GHz interference overlay
*Merged 2026-07-23 · branch `bluespectrum` · 9 file(s), +1929 / −8*

- WiFi Analyzer: make Bluetooth device rows selectable on the spectrum
- WiFi Analyzer: true-RF Waterfall view via HackRF SDR
- WiFi Analyzer: clearer disabled Waterfall button on mobile
- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md)

### 2026-07-22

#### [#466](https://github.com/PierreGode/Ragnar/pull/466) — Wardriving: per-Huginn role switch (WiFi+BLE vs Zigbee/Thread-only)
*Merged 2026-07-22 · branch `wardrive-companion-role-switch` · 5 file(s), +139 / −19*

- Wardriving UI: role-aware companion stats (2.4/5/BLE vs Zigbee)
- **Docs:** [wardriving.md](wardriving.md)

#### [#465](https://github.com/PierreGode/Ragnar/pull/465) — Wardriving: classify Thread vs Zigbee (proto) and rename the card
*Merged 2026-07-22 · branch `wardrive-thread-zigbee-proto` · 5 file(s), +52 / −22*

- **Docs:** [wardriving.md](wardriving.md)

#### [#464](https://github.com/PierreGode/Ragnar/pull/464) — Wardriving: show companion mode as 'wardrive', not stuck 'ble-all'
*Merged 2026-07-22 · branch `wardrive-companion-mode-label` · 1 file(s), +13 / −2*

#### [#463](https://github.com/PierreGode/Ragnar/pull/463) — Wardriving: opt-in to include Zigbee in WiGLE CSV export
*Merged 2026-07-22 · branch `wardrive-web-zigbee-counts` · 5 file(s), +48 / −5*

- **Docs:** [wardriving.md](wardriving.md)

#### [#461](https://github.com/PierreGode/Ragnar/pull/461) — Wardriving web: surface Zigbee/802.15.4 counts on both pages
*Merged 2026-07-22 · branch `wardrive-web-zigbee-counts` · 4 file(s), +75 / −3*

- **Docs:** [wardriving.md](wardriving.md)

#### [#460](https://github.com/PierreGode/Ragnar/pull/460) — Wardriving: count and store Zigbee/802.15.4 devices from Huginn
*Merged 2026-07-22 · branch `claude/huginn-zigbee-support-y7ntke` · 4 file(s), +230 / −5*

- **Docs:** [wardriving.md](wardriving.md)

### 2026-07-21

#### [#458](https://github.com/PierreGode/Ragnar/pull/458) — Diagnostics: explain 'tracking N satellites but no fix'
*Merged 2026-07-21 · branch `gps-nofix-hint` · 2 file(s), +31 / −0*

- **Docs:** [diagnostics.md](diagnostics.md)

#### [#457](https://github.com/PierreGode/Ragnar/pull/457) — Wardriving: hot-plug WiFi adapters mid-session, no restart needed
*Merged 2026-07-21 · branch `wardriving-hotplug-iface` · 2 file(s), +83 / −4*

- **Docs:** [wardriving.md](wardriving.md)

#### [#456](https://github.com/PierreGode/Ragnar/pull/456) — Wardriving phone-AP: run on the built-in radio, not the Alfa
*Merged 2026-07-21 · branch `wardriving-ap-alfa` · 2 file(s), +57 / −3*

#### [#455](https://github.com/PierreGode/Ragnar/pull/455) — GPS sky view: make the fullscreen view actually live (1 Hz, uncached)
*Merged 2026-07-21 · branch `gps-sky-view` · 6 file(s), +51 / −11*

- **Docs:** [diagnostics.md](diagnostics.md)

#### [#454](https://github.com/PierreGode/Ragnar/pull/454) — GPS sky view: fullscreen planetarium with real starfield
*Merged 2026-07-21 · branch `gps-sky-view` · 9 file(s), +566 / −14*

- GPS sky view: persist last-known position, use it before a fix
- GPS sky view: populate constellations + sky view on the gpsd path
- GPS: stop DOP-only gpsd SKY reports from zeroing satellite counts
- **Docs:** [README (root)](../README.md), [diagnostics.md](diagnostics.md)

#### [#453](https://github.com/PierreGode/Ragnar/pull/453) — docs: add Diagnostics panel guide, move cell.md into docs/
*Merged 2026-07-21 · branch `gps-sky-view` · 4 file(s), +166 / −1*

- **Docs:** [README (root)](../README.md), [cell.md](cell.md), [diagnostics.md](diagnostics.md), [wardriving.md](wardriving.md)

#### [#452](https://github.com/PierreGode/Ragnar/pull/452) — Wardriving GPS sky view: per-satellite azimuth/elevation polar plot
*Merged 2026-07-21 · branch `gps-sky-view` · 6 file(s), +202 / −11*

- **Docs:** [wardriving.md](wardriving.md)

#### [#451](https://github.com/PierreGode/Ragnar/pull/451) — Add cell.md: ModemManager-supported cellular modems for wardriving cell capture
*Merged 2026-07-21 · branch `docs-cell-modems` · 1 file(s), +70 / −0*

### 2026-07-20

#### [#450](https://github.com/PierreGode/Ragnar/pull/450) — rusense flasher CI: pin ESP32 core 3.3.0 + -fpermissive for the coordinator build
*Merged 2026-07-20 · branch `rusense-flasher-coordinator-egg` · 1 file(s), +18 / −4*

#### [#449](https://github.com/PierreGode/Ragnar/pull/449) — Remove extra newline before License section
*Merged 2026-07-20 · branch `PierreGode-patch-1` · 1 file(s), +0 / −1*

- **Docs:** [README (root)](../README.md)

#### [#448](https://github.com/PierreGode/Ragnar/pull/448) — rusense flasher: hidden Piglet Coordinator forge behind the Skál rune
*Merged 2026-07-20 · branch `rusense-flasher-coordinator-egg` · 5 file(s), +245 / −5*

#### [#447](https://github.com/PierreGode/Ragnar/pull/447) — wardriving diagnostics: detect stalled feeds, fix USB attribution and Pi-5-only row
*Merged 2026-07-20 · branch `wardriving-diag-stale` · 5 file(s), +104 / −24*

- **Docs:** [wardriving.md](wardriving.md)

#### [#446](https://github.com/PierreGode/Ragnar/pull/446) — wardriving diagnostics: radios + power + richer GPS, and fix a raw timestamp
*Merged 2026-07-20 · branch `wardriving-diag-power` · 7 file(s), +754 / −12*

- wardriving diagnostics: bump the ragnar_modern.js cache-buster
- **Docs:** [wardriving.md](wardriving.md)

#### [#445](https://github.com/PierreGode/Ragnar/pull/445) — wardriving: diagnostics panel on the main dashboard tab too
*Merged 2026-07-20 · branch `wardriving-web-diagnostics` · 4 file(s), +241 / −3*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [wardriving.md](wardriving.md)

#### [#444](https://github.com/PierreGode/Ragnar/pull/444) — wardriving AP: restart-service button + stop hijacking the phone's internet
*Merged 2026-07-20 · branch `wardriving-ap-network` · 4 file(s), +332 / −23*

- wardriving AP page: collapsible diagnostics panel
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#443](https://github.com/PierreGode/Ragnar/pull/443) — wardriving: LCD HAT wardriving layer — joystick screen carousel + key map
*Merged 2026-07-20 · branch `wardriving-lcd-pages` · 5 file(s), +443 / −51*

- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#442](https://github.com/PierreGode/Ragnar/pull/442) — wardriving: Exit Wardriving button on the phone AP page
*Merged 2026-07-20 · branch `wardriving-exit-button` · 3 file(s), +105 / −2*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#441](https://github.com/PierreGode/Ragnar/pull/441) — wifi analyzer: detect Wi-Fi 7 from raw EHT extension IEs (iw scan -u)
*Merged 2026-07-20 · branch `wifi7-eht-detection` · 3 file(s), +90 / −17*

- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#440](https://github.com/PierreGode/Ragnar/pull/440) — wardriving: show GPS speed on the 1.44" ST7735S compact page
*Merged 2026-07-20 · branch `wardriving-st7735s-speed` · 2 file(s), +13 / −3*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#439](https://github.com/PierreGode/Ragnar/pull/439) — wardriving: add mph/kph speed unit switch in Config
*Merged 2026-07-20 · branch `gps-ubx-recovery-pacing` · 5 file(s), +101 / −6*

- wardriving: promote speed unit to a dedicated card toggle
- **Docs:** [wardriving.md](wardriving.md)

#### [#438](https://github.com/PierreGode/Ragnar/pull/438) — gps: make the UBX auto-recovery survive real u-blox 7 clones
*Merged 2026-07-20 · branch `gps-ubx-recovery-pacing` · 3 file(s), +220 / −6*

- **Docs:** [wardriving.md](wardriving.md)

### 2026-07-19

#### [#437](https://github.com/PierreGode/Ragnar/pull/437) — wardriving: auto-fit band counts on ST7735S compact page
*Merged 2026-07-19 · branch `wardriving-st7735s-autofit` · 2 file(s), +24 / −3*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#436](https://github.com/PierreGode/Ragnar/pull/436) — wardriving: compact header-less layout for 1.44" ST7735S LCD
*Merged 2026-07-19 · branch `wardriving-st7735s-compact` · 2 file(s), +114 / −0*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md)

#### [#435](https://github.com/PierreGode/Ragnar/pull/435) — nettools: Switch Discovery gets the interface dropdown
*Merged 2026-07-19 · branch `Wifi` · 4 file(s), +69 / −15*

- **Docs:** [nettools.md](nettools.md)

#### [#434](https://github.com/PierreGode/Ragnar/pull/434) — wardriving: split companion network counts into 2.4 GHz and 5 GHz
*Merged 2026-07-19 · branch `Wifi` · 5 file(s), +58 / −5*

- **Docs:** [wardriving.md](wardriving.md)

#### [#433](https://github.com/PierreGode/Ragnar/pull/433) — chmod +x incident_engine.py and watchtower.py (top-level .py must be executable)
*Merged 2026-07-19 · branch `Wifi` · 21 file(s), +1166 / −58*

- netdiag: egress tests get interface priority (eth > USB eth > wlan1 > wlan0) + joystick IFACE card
- airsnitch: auto-detect victim/attacker radios from spare adapters
- wardriving: show 6 GHz count in the web More card
- wardriving: union nmcli+sysfs for adapter detection so a third radio is seen
- wardriving: protect the uplink radio from NM claim + warn on under-voltage
- install/update: enable persistent journald so crashes leave evidence
- …and 5 more commit(s)
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [airsnitch.md](airsnitch.md), [nettools.md](nettools.md), [wardriving.md](wardriving.md)

#### [#432](https://github.com/PierreGode/Ragnar/pull/432) — nettools: Locate Port and L2 Link Health get the interface dropdown
*Merged 2026-07-19 · branch `Wifi` · 4 file(s), +69 / −20*

- **Docs:** [nettools.md](nettools.md)

#### [#431](https://github.com/PierreGode/Ragnar/pull/431) — nettools: ARP Scan card gets interface dropdown like the other L2/L3 cards
*Merged 2026-07-19 · branch `Wifi` · 4 file(s), +44 / −19*

- **Docs:** [nettools.md](nettools.md)

#### [#430](https://github.com/PierreGode/Ragnar/pull/430) — wifi-analyzer: filter AP list by Wi-Fi generation (7/6E/6/5/4/legacy)
*Merged 2026-07-19 · branch `Wifi` · 3 file(s), +22 / −7*

- **Docs:** [wifi-analyzer.md](wifi-analyzer.md)

#### [#429](https://github.com/PierreGode/Ragnar/pull/429) — wifi-analyzer: cover Wi-Fi 7 (802.11be/EHT) labeling and 320 MHz width in selftest
*Merged 2026-07-19 · branch `Wifi` · 2 file(s), +40 / −6*

- **Docs:** [wifi-analyzer.md](wifi-analyzer.md)

### 2026-07-18

#### [#428](https://github.com/PierreGode/Ragnar/pull/428) — webapp: no-store cache headers for index/HTML/manifest so rebrand isn't pinned by stale browser/PWA cache
*Merged 2026-07-18 · branch `note` · 1 file(s), +17 / −4*

#### [#427](https://github.com/PierreGode/Ragnar/pull/427) — docs: cross-reference wifiwatch's WPA handshake/PNL layer from WiFi Defense docs and README
*Merged 2026-07-18 · branch `docs/wifiwatch-crossref` · 2 file(s), +8 / −2*

- **Docs:** [README (root)](../README.md), [wifi-defense.md](wifi-defense.md)

#### [#426](https://github.com/PierreGode/Ragnar/pull/426) — wifi defense: SSID column in airtime table; all three tables pivot to analyzer
*Merged 2026-07-18 · branch `feat/wids-analyzer-pivot` · 4 file(s), +38 / −20*

- **Docs:** [wifi-defense.md](wifi-defense.md)

#### [#425](https://github.com/PierreGode/Ragnar/pull/425) — wifi defense → analyzer pivot: click a flagged BSSID to highlight it in the spectrum
*Merged 2026-07-18 · branch `feat/wids-analyzer-pivot` · 5 file(s), +116 / −11*

- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md), [wifi-defense.md](wifi-defense.md)

### 2026-07-17

#### [#424](https://github.com/PierreGode/Ragnar/pull/424) — incident engine: cross-signal correlation into attack-chain incidents
*Merged 2026-07-17 · branch `feat/incident-correlation-engine` · 8 file(s), +792 / −1*

- **Docs:** [incident-correlation.md](incident-correlation.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#423](https://github.com/PierreGode/Ragnar/pull/423) — wifiwatch: WPA handshake/PMKID harvest, WPA3 downgrade, PNL leak
*Merged 2026-07-17 · branch `feat/wifiwatch-handshake-pnl` · 3 file(s), +432 / −25*

- **Docs:** [wifiwatch.md](wifiwatch.md)

#### [#422](https://github.com/PierreGode/Ragnar/pull/422) — fix(speedtest): pin the device (SO_BINDTODEVICE), not the source address
*Merged 2026-07-17 · branch `fix/speedtest-multihomed-bind` · 3 file(s), +210 / −51*

- **Docs:** [nettools.md](nettools.md)

#### [#421](https://github.com/PierreGode/Ragnar/pull/421) — fix(speedtest): don't bind egress to an interface with no route to the internet
*Merged 2026-07-17 · branch `fix/speedtest-egress-route` · 2 file(s), +71 / −10*

- **Docs:** [nettools.md](nettools.md)

#### [#420](https://github.com/PierreGode/Ragnar/pull/420) — watchtower: unified alert pane for the standalone passive watchers
*Merged 2026-07-17 · branch `feat/watchtower-unified-alerts` · 10 file(s), +1179 / −16*

- watchtower: dashboard card + on by default
- watchtower: fix Open pane navigation + move card above Last Sync
- speedtest: interface selector, wired-first by default
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md), [watchtower.md](watchtower.md)

#### [#419](https://github.com/PierreGode/Ragnar/pull/419) — ndpwatch: standalone passive IPv6 Neighbor Discovery attack monitor
*Merged 2026-07-17 · branch `ndp` · 9 file(s), +1342 / −0*

- ndpwatch validation lab: ndpwatch-lab.sh + ndp_inject.py + conftest_packets.py
- **Docs:** [ndpwatch.md](ndpwatch.md), [nettools.md](nettools.md)

#### [#418](https://github.com/PierreGode/Ragnar/pull/418) — web update: make one click reliable — serialize git ops, spare live locks, verify on dropped connection
*Merged 2026-07-17 · branch `web-update-oneclick` · 7 file(s), +237 / −118*

- repo hygiene: stop the tree from going permanently dirty after every update

### 2026-07-16

#### [#416](https://github.com/PierreGode/Ragnar/pull/416) — installer: fix stall after iputils-ping — debconf prompt in iperf3 blocked apt
*Merged 2026-07-16 · branch `installer-noninteractive-apt` · 1 file(s), +4 / −2*

#### [#415](https://github.com/PierreGode/Ragnar/pull/415) — OSPF Watch: fix LSA seq/age parsing on real tcpdump (MaxSeq/MaxAge/fight-back were dead)
*Merged 2026-07-16 · branch `ospf-lsa-parse-fix` · 11 file(s), +1013 / −73*

- BGP: per-peer multi-carrier collector — name which ISP a convergence event hit
- arp_guard: standalone layered live ARP-poisoning detector
- ARP Poisoning: add interface selection (scope to one segment)
- **Docs:** [arp_guard.md](arp_guard.md), [nettools.md](nettools.md)

#### [#414](https://github.com/PierreGode/Ragnar/pull/414) — Network Integrity Monitor: persist alert memory so findings don't re-page
*Merged 2026-07-16 · branch `hardening` · 58 file(s), +7411 / −262*

- EIGRP FRR namespace lab: validate eigrp-watch against real FRR + injected attacks
- certwatch: passive standalone TLS certificate triage
- IS-IS Watch: detect LSP purge, overload bit, seq-number attack, mixed-auth
- isiswatch: standalone passive IS-IS security scanner (binary TLV parser)
- IGMP Watch: detect spoofed querier, bad TTL, bogus groups, join/leave flap, leave flood
- igmpwatch: standalone passive IGMP-snooping security monitor (package)
- …and 7 more commit(s)
- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [certwatch.md](certwatch.md), [eigrp_lab.md](eigrp_lab.md), [igmpwatch.md](igmpwatch.md), [isiswatch.md](isiswatch.md), [nettools.md](nettools.md), [snmpwatch.md](snmpwatch.md) (+2 more)

### 2026-07-15

#### [#411](https://github.com/PierreGode/Ragnar/pull/411) — Provision WiFi: normalize + validate the Server IP field
*Merged 2026-07-15 · branch `provision-ip-validation` · 2 file(s), +26 / −2*

#### [#410](https://github.com/PierreGode/Ragnar/pull/410) — Skald's Ear: survive device resets — auto-reconnect + boot-loop detection
*Merged 2026-07-15 · branch `skalds-ear-reconnect` · 2 file(s), +76 / −28*

#### [#409](https://github.com/PierreGode/Ragnar/pull/409) — RuSense flasher: Seeed XIAO ESP32S3 + XIAO ESP32S3 Plus support, S3 board dropdown
*Merged 2026-07-15 · branch `xiao-flasher` · 11 file(s), +151 / −46*

- **Docs:** [README (root)](../README.md), [rusense.md](rusense.md)

#### [#408](https://github.com/PierreGode/Ragnar/pull/408) — Network Integrity Monitor: capture on a link-up wired port by default
*Merged 2026-07-15 · branch `eth` · 7 file(s), +203 / −86*

- Network Integrity Monitor: don't repeat Pushover alerts for the same finding
- Update image in nettools documentation
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#406](https://github.com/PierreGode/Ragnar/pull/406) — Fix manual network scan detection over Ethernet
*Merged 2026-07-15 · branch `fix/manual-scan-ethernet-detection` · 1 file(s), +12 / −0*

#### [#407](https://github.com/PierreGode/Ragnar/pull/407) — LDAP Watch: passive Active Directory / LDAP security watch
*Merged 2026-07-15 · branch `ldapwatch` · 9 file(s), +1972 / −54*

- FHRP Watch: add GLBP byte decoder + AVG/AVF two-plane hijack detection
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

### 2026-07-14

#### [#405](https://github.com/PierreGode/Ragnar/pull/405) — SMB Watch: add passive Kerberos downgrade/roasting watch (Part 3)
*Merged 2026-07-14 · branch `smbw` · 5 file(s), +607 / −30*

- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#404](https://github.com/PierreGode/Ragnar/pull/404) — Added small readme fixes
*Merged 2026-07-14 · branch `SolarFlere` · 2 file(s), +6 / −4*

- Update README.md
- Update hardware-gen2.md
- **Docs:** [README (root)](../README.md), [hardware-gen2.md](hardware-gen2.md)

#### [#402](https://github.com/PierreGode/Ragnar/pull/402) — Create CODEOWNERS
*Merged 2026-07-14 · branch `SolarFlere` · 1 file(s), +2 / −0*

#### [#401](https://github.com/PierreGode/Ragnar/pull/401) — docs: add Ragnar Gen 2 minimal hardware requirements
*Merged 2026-07-14 · branch `Heatmap` · 2 file(s), +80 / −0*

- docs: credit Solarflere collaboration on Gen 2 hardware
- **Docs:** [README (root)](../README.md), [hardware-gen2.md](hardware-gen2.md)

#### [#400](https://github.com/PierreGode/Ragnar/pull/400) — fix(display): LCD spectrum scans the widest-band adapter (Alfa), not just onboard
*Merged 2026-07-14 · branch `Heatmap` · 4 file(s), +79 / −19*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [nettools.md](nettools.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#399](https://github.com/PierreGode/Ragnar/pull/399) — feat(display): WiFi Spectrum Analyzer SPECTRUM card on the 1.44" LCD HAT
*Merged 2026-07-14 · branch `Heatmap` · 6 file(s), +155 / −28*

- fix(display): drop the 'NET CARDS' title from the KEY2 card menu
- Update nettools.md
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [nettools.md](nettools.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#398](https://github.com/PierreGode/Ragnar/pull/398) — feat(locate-port): add traffic-burst method (ACTIVITY LED) alongside link flap
*Merged 2026-07-14 · branch `Heatmap` · 4 file(s), +129 / −40*

- **Docs:** [nettools.md](nettools.md)

### 2026-07-13

#### [#397](https://github.com/PierreGode/Ragnar/pull/397) — feat(net-identity): per-interface scope for gateway + nameservers + domains
*Merged 2026-07-13 · branch `Heatmap` · 4 file(s), +153 / −38*

- **Docs:** [nettools.md](nettools.md)

#### [#396](https://github.com/PierreGode/Ragnar/pull/396) — feat(wifi-defense): passive AP/mesh client-isolation observer
*Merged 2026-07-13 · branch `Heatmap` · 6 file(s), +523 / −12*

- fix(wifi-defense): live countdown + progress bar on all capture buttons
- **Docs:** [README (root)](../README.md), [wifi-defense.md](wifi-defense.md)

#### [#395](https://github.com/PierreGode/Ragnar/pull/395) — feat(wifi-analyzer): true-to-scale heatmap — square plan, metre rulers, floor size, zoom/pan
*Merged 2026-07-13 · branch `Heatmap` · 5 file(s), +525 / −141*

- fix
- paint
- fixes
- better
- ui fix
- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#394](https://github.com/PierreGode/Ragnar/pull/394) — fix(wifi-defense): reliable monitor re-enable + stop continuous on disable
*Merged 2026-07-13 · branch `screen` · 10 file(s), +834 / −21*

- tools(wifi-defense): add wifidef_doctor.sh monitor-mode diagnostic
- fix(wifi-defense): free the radio (base iface down) so monitor can capture
- fix(wifi-defense): stop NM/wpa_supplicant resetting the adapter on re-enable
- fix(wifi-defense): never treat the monitor vif (ragmon0) as a base adapter
- fix(wifi-defense): stop other features deleting ragmon0; flag stale service
- feat(wifi-defense): dedicated boot-time monitor mode (switch-mode, regdomain, 6 GHz)
- …and 1 more commit(s)
- **Docs:** [wifi-defense.md](wifi-defense.md)

### 2026-07-12

#### [#393](https://github.com/PierreGode/Ragnar/pull/393) — fix(wifi-defense): auto-rebuild ragmon0 when it dies mid-capture (ENODEV)
*Merged 2026-07-12 · branch `screen` · 2 file(s), +74 / −24*

- **Docs:** [wifi-defense.md](wifi-defense.md)

#### [#392](https://github.com/PierreGode/Ragnar/pull/392) — This pull request introduces major new features and enhancements to the WiFi Analyzer and Defense tools, focusing on active survey capabilities (throughput/latency tests), mesh/ESS coverage mapping, predictive/design coverage planning, and improved diagnostics. It also adds supporting UI controls, API endpoints, and documentation, along with minor dependency updates.
*Merged 2026-07-12 · branch `screen` · 9 file(s), +1716 / −64*

- feat(wifi-analyzer): active survey — throughput + latency per heatmap point
- feat(wifi-analyzer): predictive coverage + wall drawing (design mode)
- feat(wifi-defense): passive airtime / retry / PHY-rate / roaming diagnostics
- feat(wifi-analyzer): printable survey report (save as PDF)
- fix(wifi-analyzer): widen the iperf3 server input so the label is not cut off
- feat(wifi-analyzer): mesh survey — per-node coverage + serving-node / hand-off maps
- …and 6 more commit(s)
- **Docs:** [wifi-analyzer.md](wifi-analyzer.md), [wifi-defense.md](wifi-defense.md)

#### [#391](https://github.com/PierreGode/Ragnar/pull/391) — feat(wifi-defense): 802.11 frame monitor / WIDS backend
*Merged 2026-07-12 · branch `screen` · 12 file(s), +2821 / −114*

- feat(wifi-defense): WiFi Defense top-level tab (WIDS UI)
- docs(wifi-defense): guide, README bullet, declare scapy dependency
- feat(wifi-analyzer): enterprise AP enrichment + SNR + measured TX-power radius
- feat(wifi-analyzer): AP grouping (ESS + physical radios) + width advice
- feat(wifi-analyzer): enterprise AP table — badges, filter/sort, networks, CSV
- feat(wifi-analyzer): persistent AP history — new/gone/weakened change alerts + RSSI sparklines
- …and 13 more commit(s)
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md), [wifi-analyzer.md](wifi-analyzer.md), [wifi-defense.md](wifi-defense.md)

#### [#390](https://github.com/PierreGode/Ragnar/pull/390) — feat(lcd-hat): WiFi + Signal net-diag pages; reverse joystick axes
*Merged 2026-07-12 · branch `screen` · 6 file(s), +357 / −81*

- Add files via upload
- feat(lcd-hat): card-based net-diag navigation per joystick diagram
- docs(lcd-hat): document the card-based net-diag navigation
- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [nettools.md](nettools.md)

### 2026-07-11

#### [#389](https://github.com/PierreGode/Ragnar/pull/389) — feat(wifi-analyzer): passive tri-band spectrum analyzer backend
*Merged 2026-07-11 · branch `screen` · 9 file(s), +1655 / −2*

- feat(wifi-analyzer): WiFi Analyzer sub-tab with Bar + Dome spectrum
- feat(wifi-analyzer): coverage heatmap, docs, and iw dependency
- fix(wifi-analyzer): show every wireless dongle in the interface list
- **Docs:** [README (root)](../README.md), [wifi-analyzer.md](wifi-analyzer.md)

#### [#387](https://github.com/PierreGode/Ragnar/pull/387) — Replace image in nettools.md
*Merged 2026-07-11 · branch `PierreGode-patch-1` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

#### [#386](https://github.com/PierreGode/Ragnar/pull/386) — Update nettools.md
*Merged 2026-07-11 · branch `screen` · 1 file(s), +2 / −1*

- **Docs:** [nettools.md](nettools.md)

#### [#385](https://github.com/PierreGode/Ragnar/pull/385) — This pull request expands the passive network security monitoring and detection capabilities by adding support for three new protocols—NDP (IPv6 Neighbor Discovery Protocol), CDP (Cisco Discovery Protocol), and VTP (VLAN Trunking Protocol)—across the documentation, API, and web UI. These additions close important detection gaps for IPv6 neighbor spoofing and Cisco-specific attacks, and provide new self-tests and mitigation guidance. The summary below highlights the most important changes.
*Merged 2026-07-11 · branch `screen` · 6 file(s), +2008 / −113*

- feat(ndp-watch): passive IPv6 Neighbor Discovery spoofing detector
- feat(cdp-watch): passive Cisco Discovery Protocol flood/spoof/leak scanner
- feat(vtp-watch): passive VTP bomb / rogue-server scanner
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#384](https://github.com/PierreGode/Ragnar/pull/384) — Restore API tools description in nettools.md
*Merged 2026-07-11 · branch `screen` · 1 file(s), +6 / −8*

- **Docs:** [nettools.md](nettools.md)

#### [#383](https://github.com/PierreGode/Ragnar/pull/383) — refactor: rename active TLS Watch -> Cert Watch, freeing "TLS Watch" for a passive observer
*Merged 2026-07-11 · branch `screen` · 11 file(s), +1625 / −78*

- feat(tls-watch): M1 passive ClientHello parser + JA3/JA4 client fingerprints
- feat(tls-watch): M2 ServerHello + JA3S + TLS1.2 cert findings
- feat(tls-watch): M3 passive QUIC Initial recovery (RFC 9001/9369)
- feat(tls-watch): M4a/b live capture, verdict, JA4S (license-gated)
- feat(tls-watch): M4c wire passive TLS Watch into network_diagnostics
- feat(tls-watch): M4d/e web card, monitor rotation, docs
- …and 1 more commit(s)
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

#### [#382](https://github.com/PierreGode/Ragnar/pull/382) — fix(arp-scan): resolve duplicate arp-results id so scan results render
*Merged 2026-07-11 · branch `screen` · 3 file(s), +7 / −3*

- Add image and update tool index section in nettools.md
- **Docs:** [nettools.md](nettools.md)

### 2026-07-10

#### [#381](https://github.com/PierreGode/Ragnar/pull/381) — lcd fix
*Merged 2026-07-10 · branch `screen` · 1 file(s), +59 / −10*

#### [#380](https://github.com/PierreGode/Ragnar/pull/380) — nettools: add IPv6 First-Hop Watch (rogue RA / DHCPv6 / mitm6 scanner)
*Merged 2026-07-10 · branch `lcdhat` · 7 file(s), +10155 / −1001*

- nettools: add NTP Watch — passive rogue-NTP / clock-injection scanner
- nettools: add ICMP Watch — passive ICMP-redirect / L3-injection scanner
- nettools: add SNMP Watch — passive v1/v2c cleartext-exposure scanner
- nettools: add TLS Watch — active cert/TLS hygiene checker + passive discovery
- docs: trim README Network Tools bullet, keep detail in docs/nettools.md
- ui: move TLS Watch card to the Diagnostics tab (was Switch & L2/L3)
- …and 12 more commit(s)
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md)

### 2026-07-09

#### [#379](https://github.com/PierreGode/Ragnar/pull/379) — lcdhat: joystick press toggles page autoscroll; KEY3 hold restarts
*Merged 2026-07-09 · branch `lcdhat` · 3 file(s), +78 / −20*

- **Docs:** [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [nettools.md](nettools.md)

#### [#378](https://github.com/PierreGode/Ragnar/pull/378) — docs: consolidate all markdown under docs/ and de-clutter the repo root
*Merged 2026-07-09 · branch `lcdhat` · 13 file(s), +96 / −2005*

- **Docs:** [README (root)](../README.md), [RELEASE_NOTES.md](RELEASE_NOTES.md), [espreadme.md](espreadme.md), [grade.md](grade.md)

#### [#377](https://github.com/PierreGode/Ragnar/pull/377) — lcdhat: KEY1 toggles On-Screen Network Diagnostic Mode + rename
*Merged 2026-07-09 · branch `lcdhat` · 6 file(s), +83 / −38*

- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [nettools.md](nettools.md)

#### [#376](https://github.com/PierreGode/Ragnar/pull/376) — display: add Waveshare 1.44" ST7735S LCD HAT (128x128) with keys + joystick
*Merged 2026-07-09 · branch `lcdhat` · 15 file(s), +4719 / −22*

- nettools: add IGMP Watch — passive IGMP-snooping security scanner (Switch & L2)
- nettools: add OSPF Security Scanner — passive routing-security scanner (Switch & L2)
- nettools: add BGP Path Watch + rename tab to Switch & L2/L3
- nettools: one-click Scapy install + Detector Self-Test panel (Switch & L2/L3)
- nettools: BGP Path Watch ASN enrichment via Team Cymru (soft-fail, per Solarflere)
- nettools: add receive-only BGP collector + path-asymmetry (OWD) with control-plane↔data-plane correlator
- …and 7 more commit(s)
- **Docs:** [README (root)](../README.md), [DISPLAY_CONTROLS.md](DISPLAY_CONTROLS.md), [INSTALL.md](INSTALL.md), [nettools.md](nettools.md)

### 2026-07-08

#### [#374](https://github.com/PierreGode/Ragnar/pull/374) — Dhcp doctor
*Merged 2026-07-08 · branch `DHCPDoctor` · 15 file(s), +1511 / −57*

- Diagnostics: add DHCP Guardian (rogue-DHCP + starvation, DHCP snooping)
- install/update: enable the Pi hardware watchdog (auto-reboot on hard hang)
- Fix: Network Integrity "Check now" hung on the slow DHCP scan
- Move DHCP Guardian card from Diagnostics to Switch & L2
- Switch & L2: add inline-bridge DHCP Snooping (2-NIC, trusted/untrusted)
- UI: unify toggle switches to match the Wardriving switch style
- …and 4 more commit(s)
- **Docs:** [README (root)](../README.md), [kiosk.md](kiosk.md), [nettools.md](nettools.md)

#### [#373](https://github.com/PierreGode/Ragnar/pull/373) — docs(readme): list the newer Network Tools in the feature summary
*Merged 2026-07-08 · branch `MACwatch` · 1 file(s), +1 / −1*

- **Docs:** [README (root)](../README.md)

#### [#372](https://github.com/PierreGode/Ragnar/pull/372) — Ma cwatch
*Merged 2026-07-08 · branch `MACwatch` · 1 file(s), +56 / −2*

- docs(nettools): document MAC Watch (spoof + randomization + tracking)
- **Docs:** [nettools.md](nettools.md)

#### [#371](https://github.com/PierreGode/Ragnar/pull/371) — Diagnostics: add CSV export to MAC Watch
*Merged 2026-07-08 · branch `MACwatch` · 2 file(s), +19 / −2*

#### [#370](https://github.com/PierreGode/Ragnar/pull/370) — Ma cwatch
*Merged 2026-07-08 · branch `MACwatch` · 4 file(s), +620 / −1*

- Diagnostics: add MAC Watch card — detection-only spoof + randomization + tracking
- Diagnostics: add interface selector to MAC Watch (scan WiFi or LAN)
- Diagnostics: list every MAC observed in MAC Watch results

### 2026-07-07

#### [#369](https://github.com/PierreGode/Ragnar/pull/369) — docs(nettools): document DNS poisoning + ARP poisoning + integrity monitor, e-Paper key pad, VPN egress check
*Merged 2026-07-07 · branch `Keys` · 1 file(s), +142 / −12*

- **Docs:** [nettools.md](nettools.md)

#### [#368](https://github.com/PierreGode/Ragnar/pull/368) — Net integrity monitor: ARP-spoof detection + passive DNS/ARP watch with alerts
*Merged 2026-07-07 · branch `Keys` · 6 file(s), +483 / −1*

- DNS Doctor: explicit note that it checks for DNS poisoning/hijacking
- Diagnostics: give ARP poisoning its own card (on-demand check)

#### [#367](https://github.com/PierreGode/Ragnar/pull/367) — Net diag: 2.7" HAT key pad for diagnostic mode + DNS poisoning detection
*Merged 2026-07-07 · branch `Keys` · 6 file(s), +533 / −39*

### 2026-07-06

#### [#366](https://github.com/PierreGode/Ragnar/pull/366) — Network tools: re-enable VPN indicators — known-VPN egress-IP list catches VPN/Tor on the router
*Merged 2026-07-06 · branch `features07` · 6 file(s), +306 / −19*

- RuSense: self-heal data ownership so CSI recording survives root-run updates
- Network tools: per-interface VPN egress check + stop hiding NICs without an address

### 2026-07-05

#### [#364](https://github.com/PierreGode/Ragnar/pull/364) — Rusense and Net tools
*Merged 2026-07-05 · branch `View` · 148 file(s), +21404 / −320*

- Bundle WiFi-CSI sensing backend + RuSense dashboard fixes
- Observatory fullscreen + branding cleanup; fix RuSense Training tab
- Sync pending working-tree changes to install/pager/wifi scripts and assets
- Gitignore secrets and runtime data (zap api key, auth db, scan state)
- Replace Piglet flasher Pages with RuSense CSI-node flasher (ESP32-S3/C6)
- Update README.md
- …and 141 more commit(s)
- **Docs:** [README (root)](../README.md), [nettools.md](nettools.md), [rusense.md](rusense.md)

### 2026-06-10

#### [#360](https://github.com/PierreGode/Ragnar/pull/360) — real
*Merged 2026-06-10 · branch `export` · 4 file(s), +10 / −8*

- hy
- **Docs:** [wardriving.md](wardriving.md)

#### [#359](https://github.com/PierreGode/Ragnar/pull/359) — Rows whose position was estimated via backfill_gps_from_track
*Merged 2026-06-10 · branch `export` · 5 file(s), +139 / −33*

- Rows whose position was estimated via backfill_gps_from_track (gps_backfilled = 1) are excluded. Interpolated coordinates are not actual observations, so they're omitted from WiGLE submissions to avoid polluting the dataset with synthetic positions.
- **Docs:** [wardriving.md](wardriving.md)

### 2026-06-07

#### [#357](https://github.com/PierreGode/Ragnar/pull/357) — huginn
*Merged 2026-06-07 · branch `Huginn` · 8 file(s), +868 / −35*

- paper
- wee
- claims
- fixes
- auto

### 2026-06-03

#### [#354](https://github.com/PierreGode/Ragnar/pull/354) — patch
*Merged 2026-06-03 · branch `overview` · 2 file(s), +12 / −0*

#### [#353](https://github.com/PierreGode/Ragnar/pull/353) — gps
*Merged 2026-06-03 · branch `overview` · 6 file(s), +241 / −7*

- **Docs:** [wardriving.md](wardriving.md)

#### [#352](https://github.com/PierreGode/Ragnar/pull/352) — sate
*Merged 2026-06-03 · branch `overview` · 1 file(s), +19 / −4*

### 2026-06-02

#### [#351](https://github.com/PierreGode/Ragnar/pull/351) — zap fixes
*Merged 2026-06-02 · branch `overview` · 2 file(s), +194 / −5*

### 2026-06-01

#### [#350](https://github.com/PierreGode/Ragnar/pull/350) — str
*Merged 2026-06-01 · branch `structure` · 5 file(s), +139 / −95*

- clean

#### [#348](https://github.com/PierreGode/Ragnar/pull/348) — grade
*Merged 2026-06-01 · branch `grade` · 0 file(s), +0 / −0*

- dd
- gt
- kl

### 2026-05-31

#### [#347](https://github.com/PierreGode/Ragnar/pull/347) — patch
*Merged 2026-05-31 · branch `grades` · 0 file(s), +0 / −0*

- fix

#### [#346](https://github.com/PierreGode/Ragnar/pull/346) — patch
*Merged 2026-05-31 · branch `bughunt` · 2 file(s), +16 / −3*

#### [#345](https://github.com/PierreGode/Ragnar/pull/345) — CIS PCI DSS
*Merged 2026-05-31 · branch `grades` · 17 file(s), +1190 / −322*

- Update grade.md
- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#344](https://github.com/PierreGode/Ragnar/pull/344) — server network
*Merged 2026-05-31 · branch `servers` · 14 file(s), +320 / −313*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#343](https://github.com/PierreGode/Ragnar/pull/343) — pwnss
*Merged 2026-05-31 · branch `pwnss` · 9 file(s), +243 / −36*

- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

### 2026-05-30

#### [#342](https://github.com/PierreGode/Ragnar/pull/342) — Update README.md
*Merged 2026-05-30 · branch `PierreGode-patch-2` · 1 file(s), +2 / −0*

- **Docs:** [README (root)](../README.md)

#### [#341](https://github.com/PierreGode/Ragnar/pull/341) — Stop web portal during wardriving without WiFi; reconnect on device disconnect
*Merged 2026-05-30 · branch `claude/ragnar-wifi-auto-connect-e5k4Z` · 4 file(s), +179 / −6*

#### [#340](https://github.com/PierreGode/Ragnar/pull/340) — sort
*Merged 2026-05-30 · branch `comp` · 3 file(s), +135 / −174*

#### [#339](https://github.com/PierreGode/Ragnar/pull/339) — companions
*Merged 2026-05-30 · branch `comp` · 4 file(s), +478 / −527*

- **Docs:** [wardriving.md](wardriving.md)

#### [#338](https://github.com/PierreGode/Ragnar/pull/338) — nuclei
*Merged 2026-05-30 · branch `nuclei` · 7 file(s), +576 / −184*

### 2026-05-29

#### [#337](https://github.com/PierreGode/Ragnar/pull/337) — names
*Merged 2026-05-29 · branch `netscanner` · 3 file(s), +101 / −15*

### 2026-05-28

#### [#336](https://github.com/PierreGode/Ragnar/pull/336) — feat(pwn-bridge): add _execute_pwn_git_update helper and PWN_REPO_PATH
*Merged 2026-05-28 · branch `pwns` · 4 file(s), +703 / −1*

- fix(pwn-bridge): address Task 1 review issues
- feat(pwn-bridge): add /api/pwn/check-updates endpoint
- fix(pwn-bridge): address Task 2 review issues
- feat(pwn-bridge): add /api/pwn/update endpoint
- feat(pwn-bridge): add /api/pwn/stash-update endpoint
- feat(pwn-bridge): add Pwnagotchi Updates card to Bridge section
- …and 7 more commit(s)

#### [#335](https://github.com/PierreGode/Ragnar/pull/335) — network
*Merged 2026-05-28 · branch `NetworkScan` · 9 file(s), +1478 / −112*

- **Docs:** [spec.md](spec.md)

#### [#334](https://github.com/PierreGode/Ragnar/pull/334) — traffic
*Merged 2026-05-28 · branch `2628` · 11 file(s), +2152 / −12*

- data
- alerts
- no false irc

### 2026-05-27

#### [#333](https://github.com/PierreGode/Ragnar/pull/333) — zap
*Merged 2026-05-27 · branch `2628` · 9 file(s), +1685 / −1*

- **Docs:** [superpowers/specs/2026-05-27-web-recon-subsystem-design.md](superpowers/specs/2026-05-27-web-recon-subsystem-design.md)

### 2026-05-26

#### [#332](https://github.com/PierreGode/Ragnar/pull/332) — gps from piglet
*Merged 2026-05-26 · branch `pigletgps` · 2 file(s), +115 / −1*

- gps

### 2026-05-25

#### [#330](https://github.com/PierreGode/Ragnar/pull/330) — Love to Hamspiced
*Merged 2026-05-25 · branch `Hamspiced` · 1 file(s), +2 / −2*

- Update wardriving.md
- **Docs:** [wardriving.md](wardriving.md)

#### [#329](https://github.com/PierreGode/Ragnar/pull/329) — Love Hamspiced, Update Piglet (USB) mode description for clarity
*Merged 2026-05-25 · branch `Hamspiced` · 1 file(s), +1 / −1*

- **Docs:** [wardriving.md](wardriving.md)

### 2026-05-24

#### [#328](https://github.com/PierreGode/Ragnar/pull/328) — Update README.md
*Merged 2026-05-24 · branch `PierreGode-patch-1` · 1 file(s), +1 / −1*

- **Docs:** [README (root)](../README.md)

#### [#323](https://github.com/PierreGode/Ragnar/pull/323) — Fix command to delete monitor interface
*Merged 2026-05-24 · branch `fix-services-script-typo` · 1 file(s), +1 / −1*

#### [#324](https://github.com/PierreGode/Ragnar/pull/324) — bug: Pwnagotchi swap status not clearing after switching back to Ragnar
*Merged 2026-05-24 · branch `fix-pwnagotchi-handout` · 1 file(s), +3 / −1*

- bug: Fix ragnar to pwngotchi handout

#### [#327](https://github.com/PierreGode/Ragnar/pull/327) — Ragnar Piglet Coordinator
*Merged 2026-05-24 · branch `Ragnar-piglet-coordinator` · 15 file(s), +3368 / −83*

- web
- site
- branch
- Read this for wardriving
- **Docs:** [wardriving.md](wardriving.md)

### 2026-05-23

#### [#321](https://github.com/PierreGode/Ragnar/pull/321) — mobile fit
*Merged 2026-05-23 · branch `2623` · 3 file(s), +111 / −60*

- mobile

### 2026-05-22

#### [#318](https://github.com/PierreGode/Ragnar/pull/318) — Auto-detect WiGLE 1.6 column shift
*Merged 2026-05-22 · branch `piglet` · 6 file(s), +1263 / −18*

- update
- piglet parsing
- parse
- updates
- external scanning
- external scan
- …and 5 more commit(s)

### 2026-05-21

#### [#317](https://github.com/PierreGode/Ragnar/pull/317) — settings
*Merged 2026-05-21 · branch `2621` · 8 file(s), +291 / −15*

- data fixes
- fixes

### 2026-05-20

#### [#316](https://github.com/PierreGode/Ragnar/pull/316) — Revert power warning feature entirely
*Merged 2026-05-20 · branch `2620` · 4 file(s), +3 / −110*

- den

#### [#315](https://github.com/PierreGode/Ragnar/pull/315) — Power warning: lower EXT5V thresholds to match real Pi 5 readings
*Merged 2026-05-20 · branch `gps` · 1 file(s), +3 / −3*

#### [#314](https://github.com/PierreGode/Ragnar/pull/314) — Wardriving card: power-health warning banner
*Merged 2026-05-20 · branch `gps` · 3 file(s), +109 / −2*

#### [#313](https://github.com/PierreGode/Ragnar/pull/313) — Backfill: use endpoint speeds for constant-accel interpolation
*Merged 2026-05-20 · branch `gps` · 3 file(s), +163 / −34*

- docs: update wardriving guide with current behavior
- docs: highlight GPS recovery during dropouts
- **Docs:** [README (root)](../README.md), [wardriving.md](wardriving.md)

#### [#312](https://github.com/PierreGode/Ragnar/pull/312) — Bump Huginn serial baud to 460800
*Merged 2026-05-20 · branch `gps` · 4 file(s), +64 / −34*

- Always drive Huginn with its fast wardrive loop
- Strip explanatory comments
- Don't null GPS columns when stronger RSSI lands without a fix

#### [#311](https://github.com/PierreGode/Ragnar/pull/311) — Gps updates
*Merged 2026-05-20 · branch `gps` · 3 file(s), +102 / −15*

- Fix GPS parser to surface pre-fix state (sats in view + alive signal)
- Wardriving GPS card: show satellites in view + SNR

### 2026-05-17

#### [#309](https://github.com/PierreGode/Ragnar/pull/309) — Add gpsd and native serial port GPS support
*Merged 2026-05-17 · branch `claude/add-serial-gps-support-d6vhm` · 1 file(s), +172 / −21*

### 2026-05-14

#### [#308](https://github.com/PierreGode/Ragnar/pull/308) — fields
*Merged 2026-05-14 · branch `e-paper` · 1 file(s), +35 / −20*

#### [#307](https://github.com/PierreGode/Ragnar/pull/307) — Count only unique WiFi networks for HuginnESP display
*Merged 2026-05-14 · branch `claude/filter-duplicate-networks-hn3Ls` · 1 file(s), +11 / −6*

### 2026-05-13

#### [#306](https://github.com/PierreGode/Ragnar/pull/306) — companions
*Merged 2026-05-13 · branch `kiosk` · 1 file(s), +18 / −0*

### 2026-05-12

#### [#304](https://github.com/PierreGode/Ragnar/pull/304) — Kiosk mode for ON display
*Merged 2026-05-12 · branch `kiosk` · 9 file(s), +1224 / −4*

- test
- fix
- kiosk
- site
- xorg

### 2026-05-11

#### [#303](https://github.com/PierreGode/Ragnar/pull/303) — Expand camera detection: add SSID pattern matching + more OUIs
*Merged 2026-05-11 · branch `claude/investigate-camera-detection-IRHvc` · 2 file(s), +38 / −4*

#### [#302](https://github.com/PierreGode/Ragnar/pull/302) — map
*Merged 2026-05-11 · branch `ward` · 5 file(s), +279 / −12*

- wardrive

#### [#301](https://github.com/PierreGode/Ragnar/pull/301) — wigle: header-driven CSV parser for Piglet (1.4 + 1.6 compatible)
*Merged 2026-05-11 · branch `huginn` · 1 file(s), +123 / −46*

#### [#300](https://github.com/PierreGode/Ragnar/pull/300) — Better wifi
*Merged 2026-05-11 · branch `huginn` · 7 file(s), +1045 / −56*

- wardriving: WiFi adapter details + fix USB serial conflicts
- fix: suppress Pylance import-not-found for pyserial (Pi-only dep)
- revert: remove type: ignore comments, keep get_shared_data bugfix
- multiple wifi-antenas
- wifi pach
- wifi
- …and 12 more commit(s)

### 2026-05-10

#### [#299](https://github.com/PierreGode/Ragnar/pull/299) — wardriving: active full-channel sweep for faster stationary discovery
*Merged 2026-05-10 · branch `huginn` · 1 file(s), +53 / −3*

#### [#298](https://github.com/PierreGode/Ragnar/pull/298) — GPS updates
*Merged 2026-05-10 · branch `huginn` · 4 file(s), +319 / −107*

- sec
- GPS fix

#### [#297](https://github.com/PierreGode/Ragnar/pull/297) — update
*Merged 2026-05-10 · branch `huginn` · 2 file(s), +50 / −30*

#### [#296](https://github.com/PierreGode/Ragnar/pull/296) — patch
*Merged 2026-05-10 · branch `huginn` · 3 file(s), +96 / −20*

### 2026-05-09

#### [#293](https://github.com/PierreGode/Ragnar/pull/293) — Wardrive
*Merged 2026-05-09 · branch `huginn` · 3 file(s), +9 / −27*

#### [#292](https://github.com/PierreGode/Ragnar/pull/292) — huginn
*Merged 2026-05-09 · branch `huginn` · 1 file(s), +55 / −12*

#### [#291](https://github.com/PierreGode/Ragnar/pull/291) — huginn
*Merged 2026-05-09 · branch `huginn` · 5 file(s), +283 / −1*

### 2026-05-08

#### [#288](https://github.com/PierreGode/Ragnar/pull/288) — fix: blacklisted hosts were still written to DB during scans
*Merged 2026-05-08 · branch `devel/blacklist` · 3 file(s), +67 / −25*

- fix: enforce blacklist across all remaining upsert_host call sites
- fix: filter blacklisted hosts when loading existing DB entries in update_netkb

#### [#287](https://github.com/PierreGode/Ragnar/pull/287) — Issue #284 fix: web preview no longer rotated when screen_reversed is set
*Merged 2026-05-08 · branch `devel/webdisplay` · 1 file(s), +6 / −6*

- fix: web preview no longer rotated when screen_reversed is set

#### [#290](https://github.com/PierreGode/Ragnar/pull/290) — WarDriving
*Merged 2026-05-08 · branch `wardriving` · 3 file(s), +45 / −10*

#### [#289](https://github.com/PierreGode/Ragnar/pull/289) — ward
*Merged 2026-05-08 · branch `wardriving` · 15 file(s), +4938 / −26*

- fix wardriving: robust freq/channel parsing, SSID sanitization, WPA/WEP detection
- feat: wardriving display mode for all screens (EPD, GC9A01, SSD1306, LCD1602, MAX7219)
- fix: sanitize literal \\xNN escape sequences in SSIDs from iw scan
- fix: wardriving start/stop button reliability and tab refresh
- fix: wardriving toggle button + fix indent syntax error in wardriving.py
- feat: add GPS column to wardriving network table
- …and 53 more commit(s)
- **Docs:** [wardriving.md](wardriving.md)

### 2026-05-05

#### [#286](https://github.com/PierreGode/Ragnar/pull/286) — fixes
*Merged 2026-05-05 · branch `260505` · 8 file(s), +108 / −33*

#### [#285](https://github.com/PierreGode/Ragnar/pull/285) — not rotate in ui
*Merged 2026-05-05 · branch `260505` · 7 file(s), +60 / −28*

- path fix
- scroll fix

### 2026-04-27

#### [#281](https://github.com/PierreGode/Ragnar/pull/281) — Waveshare EPD  driver "epd2in13b_V4" (black/white/red) added.
*Merged 2026-04-27 · branch `epd2in13b_V4-driver` · 3 file(s), +284 / −23*

- Update shared.py
- Update install_ragnar.sh

### 2026-04-22

#### [#280](https://github.com/PierreGode/Ragnar/pull/280) — Wifi updates
*Merged 2026-04-22 · branch `wifi` · 4 file(s), +151 / −47*

- wifi
- fix
- wifi fix
- patch
- button
- del

#### [#279](https://github.com/PierreGode/Ragnar/pull/279) — Support for open WiFi networks
*Merged 2026-04-22 · branch `wifi` · 1 file(s), +8 / −7*

- open networks

#### [#278](https://github.com/PierreGode/Ragnar/pull/278) — Install fixes
*Merged 2026-04-22 · branch `merge` · 2 file(s), +386 / −16*

- install fixes
- **Docs:** [PWNAGOTCHI.md](PWNAGOTCHI.md)

#### [#277](https://github.com/PierreGode/Ragnar/pull/277) — min
*Merged 2026-04-22 · branch `merge` · 1 file(s), +1 / −1*

#### [#267](https://github.com/PierreGode/Ragnar/pull/267) — fix: stop auto-scroll caused by password manager extension
*Merged 2026-04-22 · branch `fix/auto-scroll-password-manager-extension` · 2 file(s), +17 / −16*

- fix: stop auto-scroll caused by password manager extension reacting to frequent DOM mutations

#### [#268](https://github.com/PierreGode/Ragnar/pull/268) — fix: resolve permanent 'Loading...' in Data Management card (Config tab)
*Merged 2026-04-22 · branch `fix/data-management-loading-duplicate-id` · 2 file(s), +3 / −1*

- fix: resolve permanent 'Loading...' in Data Management card

#### [#269](https://github.com/PierreGode/Ragnar/pull/269) — feat: display human-readable temperature sensor names
*Merged 2026-04-22 · branch `feat/temperature-sensor-labels` · 1 file(s), +33 / −1*

#### [#271](https://github.com/PierreGode/Ragnar/pull/271) — fix: show filter-aware empty state in Vulnerabilities by Host
*Merged 2026-04-22 · branch `fix/vuln-filter-empty-state` · 1 file(s), +8 / −2*

### 2026-04-07

#### [#272](https://github.com/PierreGode/Ragnar/pull/272) — fix: prevent XSS in onclick handlers and innerHTML
*Merged 2026-04-07 · branch `fix/xss-escaping` · 1 file(s), +25 / −11*

- fix: prevent XSS in onclick handlers and innerHTML (Critical/High)
- fix: escape file.name in innerHTML (XSS follow-up)

#### [#273](https://github.com/PierreGode/Ragnar/pull/273) — chore: update socket.io client from 4.5.4 to 4.8.3
*Merged 2026-04-07 · branch `chore/update-socketio-4.8.3` · 1 file(s), +1 / −1*

### 2026-03-31

#### [#266](https://github.com/PierreGode/Ragnar/pull/266) — docs: add attribution for brAinphreAk's Loki/PagerBjorn pager work (closes #265)
*Merged 2026-03-31 · branch `fix/issue-265-pager-attribution` · 1 file(s), +13 / −0*

- docs: add attribution for brAinphreAk's Loki/PagerBjorn pager work (issue #265)
- **Docs:** [README (root)](../README.md)

### 2026-03-23

#### [#262](https://github.com/PierreGode/Ragnar/pull/262) — test
*Merged 2026-03-23 · branch `Fixes` · 12 file(s), +289 / −177*

- fa
- flip
- 90
- up

### 2026-03-22

#### [#261](https://github.com/PierreGode/Ragnar/pull/261) — update
*Merged 2026-03-22 · branch `Fixes` · 7 file(s), +152 / −28*

- nr
- nrf
- test
- fix
- df
- hm
- …and 4 more commit(s)

#### [#239](https://github.com/PierreGode/Ragnar/pull/239) — feat: add LCD1602 16x2 I2C character display support
*Merged 2026-03-22 · branch `pr/lcd1602-upstream` · 6 file(s), +574 / −38*

- feat: redesign LCD1602 display with rotating info pages
- fix: skip EPD buffer validation for character displays (lcd1602)
- fix: use f-string in logger.info for character display init message
- fix: handle None epd_helper for character displays in Display init
- fix: f-string logger calls and increase EN pulse timing in lcd1602
- feat: redesign lcd1602 display with independent top/bottom timers
- …and 5 more commit(s)

### 2026-03-21

#### [#260](https://github.com/PierreGode/Ragnar/pull/260) — patch
*Merged 2026-03-21 · branch `Fixes` · 4 file(s), +33 / −16*

#### [#259](https://github.com/PierreGode/Ragnar/pull/259) — fix: add timeout to epd4in26 ReadBusy to prevent startup hang
*Merged 2026-03-21 · branch `claude/fix-epaper-startup-BkBHf` · 1 file(s), +7 / −2*

#### [#258](https://github.com/PierreGode/Ragnar/pull/258) — fix(web): start web server before EPD display init to prevent startup delays
*Merged 2026-03-21 · branch `claude/fix-web-startup-8pYL9` · 2 file(s), +15 / −10*

#### [#257](https://github.com/PierreGode/Ragnar/pull/257) — Claude/add spi clock config 7 u gw m
*Merged 2026-03-21 · branch `claude/add-spi-clock-config-7UGwM` · 4 file(s), +45 / −5*

- Add configurable SPI clock speed for e-paper display
- Rebuild minified JS after SPI clock config addition

### 2026-03-20

#### [#256](https://github.com/PierreGode/Ragnar/pull/256) — Add Waveshare 4.26" e-paper (epd4in26) support
*Merged 2026-03-20 · branch `claude/add-epaper-426-support-7OyQh` · 7 file(s), +247 / −14*

### 2026-03-19

#### [#254](https://github.com/PierreGode/Ragnar/pull/254) — Bundle vulners.nse NSE script for Pineapple Pager vuln scanning
*Merged 2026-03-19 · branch `funcs` · 4 file(s), +442 / −0*

### 2026-03-18

#### [#252](https://github.com/PierreGode/Ragnar/pull/252) — fix(pager): readable fonts + pager-only settings (no ethernet/websrv)
*Merged 2026-03-18 · branch `Pineapple` · 2 file(s), +107 / −89*

- fix

#### [#250](https://github.com/PierreGode/Ragnar/pull/250) — feat(pager): add 4 interactive settings pages to pager display
*Merged 2026-03-18 · branch `Pineapple` · 1 file(s), +393 / −18*

#### [#240](https://github.com/PierreGode/Ragnar/pull/240) — feat: add MAX7219 LED matrix display support (4-panel and 8-panel)
*Merged 2026-03-18 · branch `pr/max7219-upstream` · 9 file(s), +427 / −17*

- feat: add display_brightness config for non-e-ink displays
- fix: skip EPD init for MAX7219 display types in shared.py
- fix: guard epd_helper.init_partial_update() in Display.__init__
- fix: skip wipe_epd for non-EPD displays; use sudo pip3 for luma install
- fix: MAX7219 all-pixels-on on startup
- fix: correct MAX7219 block_orientation default to -90 for horizontal strips
- …and 3 more commit(s)
- **Docs:** [README (root)](../README.md)

#### [#243](https://github.com/PierreGode/Ragnar/pull/243) — feat(ui): rename E-Paper to Display across all user-facing web UI text
*Merged 2026-03-18 · branch `pr/display-rename` · 2 file(s), +36 / −36*

- feat(ui): rename E-Paper → Display across all user-facing web UI text

#### [#244](https://github.com/PierreGode/Ragnar/pull/244) — feat(ui): add AP Archive tab — browse collected data per access point
*Merged 2026-03-18 · branch `pr/ap-archive` · 3 file(s), +430 / −1*

- feat(networks): add /api/networks/all and /api/networks/<slug>/files endpoints
- feat(networks): add All Scanned Networks tab to web UI
- fix(qa): restore missing wrapper divs in Network Map tab
- fix(networks): escape JSON strings in onclick to prevent HTML attribute breakage
- feat(networks): rename 'Networks' tab to 'AP Archive' across all user-facing UI

#### [#245](https://github.com/PierreGode/Ragnar/pull/245) — fix(discovered): fix View Full Report 404 for per-network scans
*Merged 2026-03-18 · branch `pr/fix-view-full-report` · 1 file(s), +34 / −19*

### 2026-03-17

#### [#248](https://github.com/PierreGode/Ragnar/pull/248) — Claude/optimize pager deploy y pd ax
*Merged 2026-03-17 · branch `claude/optimize-pager-deploy-yPdAx` · 3 file(s), +69 / −5*

- Fix Resolve Git Conflicts button in Settings
- Rebuild minified JS with terser

#### [#247](https://github.com/PierreGode/Ragnar/pull/247) — Pinapple Pager
*Merged 2026-03-17 · branch `pagers` · 15 file(s), +998 / −175*

- pager
- ui
- fix
- Organise pager files, fix vuln display, slim deployment
- Fix pager crash on Exit from main menu
- pinapple

### 2026-03-14

#### [#242](https://github.com/PierreGode/Ragnar/pull/242) — fix(airsnitch): correct interface order and wire client.conf credentials
*Merged 2026-03-14 · branch `claude/add-airsnitch-tool-oWS7y` · 5 file(s), +63 / −7*

#### [#241](https://github.com/PierreGode/Ragnar/pull/241) — airsnitch tool
*Merged 2026-03-14 · branch `claude/add-airsnitch-tool-oWS7y` · 8 file(s), +1123 / −2*

- feat: integrate AirSnitch Wi-Fi client isolation testing tool
- feat: add AirSnitch UI panel to the Pentest tab
- chore: rebuild minified JS bundle
- fix: move AirSnitch above Bluetooth, fix install reliability, add live install log
- fix: install libnl-3/openssl build deps before running AirSnitch setup.sh
- fix: correct airsnitch.py path and clone submodules
- …and 3 more commit(s)
- **Docs:** [README (root)](../README.md), [airsnitch.md](airsnitch.md)

### 2026-03-11

#### [#235](https://github.com/PierreGode/Ragnar/pull/235) — feat: add GC9A01 1.28" 240x240 round TFT LCD display support
*Merged 2026-03-11 · branch `screens` · 9 file(s), +1264 / −40*

- feat: add GC9A01 TFT LCD as install-time display option
- fix: prevent GPIO27 'already in use' on repeated init() calls
- feat(gc9a01): fix flashing + add round display UI
- fix(gc9a01): correct mirrored display + wifi label
- feat(gc9a01): animated mascot using status BMP frame sequences
- feat(gc9a01): revert mascot to flat tint colorization
- …and 13 more commit(s)

### 2026-03-09

#### [#229](https://github.com/PierreGode/Ragnar/pull/229) — fix: display selection during install ignored when reinstalling
*Merged 2026-03-09 · branch `fix/epd-type-install-overwrite` · 1 file(s), +25 / −18*

- fix: epd_type selection ignored on install when not epd2in13_V4

#### [#233](https://github.com/PierreGode/Ragnar/pull/233) — req
*Merged 2026-03-09 · branch `deptpatch` · 3 file(s), +28 / −6*

### 2026-03-06

#### [#226](https://github.com/PierreGode/Ragnar/pull/226) — pwn
*Merged 2026-03-06 · branch `pi` · 6 file(s), +587 / −2*

- test
- pw
- ok
- low
- page
- fix
- …and 3 more commit(s)

### 2026-03-03

#### [#210](https://github.com/PierreGode/Ragnar/pull/210) — fixed ZAP
*Merged 2026-03-03 · branch `releases` · 2 file(s), +225 / −50*

- zap fix
- zapfix
- fixes

#### [#209](https://github.com/PierreGode/Ragnar/pull/209) — faster
*Merged 2026-03-03 · branch `releases` · 2 file(s), +9 / −2*

