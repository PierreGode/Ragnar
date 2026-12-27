# Performance and fixes, December 2026

What changed in 12 PRs (#1168, #1170 to #1172 and #1178 to #1185), merged from 2026-12-24 to 2026-12-27. "Pi 5" is a headless Raspberry Pi 5. "Zero" is a Raspberry Pi Zero 2 W with a 128x128 LCD, kiosk off unless noted.

| Area | Improvement | Before | After | Measured on | PR |
|---|---|---|---|---|---|
| **Start/stop** | Loading Ragnar's code | ~13 s | **~4.5 s** | Pi 5 | #1178 |
| | Restart until the web page answers | 29 s | **16–17 s** | Zero | #1184 |
| | Clearing the screen before a start | 5 s | **2.7 s** | Zero | #1184 |
| | Stopping Ragnar | killed after 5 s | **clean, 1–3 s** | Zero | #1184 |
| | `ragnar` command (start, stop, status, logs) | didn't exist | **new** | – | #1168 |
| **Memory** | Ragnar's code at startup | 221 MB | **116 MB** | Pi 5 | #1178 |
| | Running, without pandas for the screen | 339 MB at 11 min | **160 MB at 5 min** | Zero | #1183 |
| | Running, long test | 237 MB at 9 min | **164–200 MB over 94 min** | Zero | #1184 |
| | Peak while reading the logs | 448 MB | **22 MB** | Pi 5 | #1179 |
| **CPU** | Ragnar's own use, of one core | 34% | **17%** | Zero | #1184 |
| | `nmcli`/`ip`/`iw` calls per minute | 173 | **26** | Pi 5 | #1181 |
| | CPU for those calls | 18% | **3.6%** | Pi 5 | #1181 |
| | Writing one log line | 2.6 ms | **0.01 ms** | Pi 5 | #1178 |
| | Unused history count per dashboard update | 38 ms | **removed** | Pi 5 | #1178 |
| | Drawing one LCD frame | 24 ms | **7 ms** | Pi 5 | #1184 |
| **Scans** | First network scan | 119 s | **17–23 s** | Zero | #1184 |
| | Saving 616 findings | 82 s | **0.1 s** | Pi 5 | #1180 |
| **SD card** | Writes for those findings | 1,806 MB | **6 MB** | Pi 5 | #1180 |
| | Writes while running | 295 KB/s | **23 KB/s** | Zero | #1184 |
| | `nmap.log` size | 281 MB, growing | **capped at ~30 MB** | Pi 5 | #1178 |
| **Web pages** | First page load | 4.6 MB | **1.1 MB** | both | #1178, #1184 |
| | Log page | 2.2 s | **0.03 s** | Pi 5 | #1179 |
| | Log page | 1.1 s | **0.25 s** | Zero | #1183 |
| | ZAP status when ZAP is off | 2 s | **at once** | Zero | #1184 |
| **Updates** | Repeat Ragnar update check | 11 s | **0.02 s** | Zero | #1183 |
| | OS update list | gave up after 3 min (kiosk on) | **0.08 s**, saved list | Zero | #1183 |
| | OS package check, nothing changed | 15.8 s | **3.9 s** | Pi 5 | #1181 |
| | Active scans during OS updates | kept running | **pause, then resume** | – | #1181 |
| **Login and data fixes** | Login after a logout | never unlocked | **0.2–0.3 s** | Pi 5 | #1185 |
| | Stopping with login enabled | could empty the encrypted database | **fixed** | – | #1184 |
| | Login on a second device | could bring back old data | **fixed** | – | #1185 |
| | Logout after a failed unlock | could overwrite the encrypted copy | **fixed** | – | #1185 |
| | Saving the OpenAI key | erased Pushover and Slack keys | **fixed** | – | #1170 |
| | Threat data, restart during a save | file cut off | **fixed** | – | #1183 |
| **Screen fixes** | Long word on a small LCD | froze the screen | **fixed** | Zero | #1183 |
| | Round GC9A01 dashboard and wardrive screens | never drew | **fixed**, not tried on a real one | – | #1171, #1172 |
| **Other fixes** | Resetting the scan history | always failed | **works** | Pi 5 | #1182 |
| | Nikto text results | always 0 findings | **fixed** | – | #1172 |
| | Log calls that crashed error handling | 9 | **fixed** | – | #1172 |
| | DNS Doctor after a timeout | could report network "100" | **fixed** | – | #1171 |
| | Camera live view | could skip its first frame | **fixed** | – | #1170 |
| | Thread pools, Python 3.14 with a screen | could fail | **fixed** | Zero | #1184 |
| | "ARP scan stuck" warnings | false alarms | **limit raised** | Zero | #1184 |

## Reading the numbers

- **Don't add the rows up.** Each "before" is from just before that PR, so some gains overlap.
- **Memory readings** were taken at different times after a start.
- **Main's CPU, write and memory figures** for #1184 come from a short run, the "after" figures from a 94 minute one.
- **The first start after an update is slower:** mostly 16 to 27 s on the Zero, once 45 s.
- **Not improved:** the programs Ragnar starts, mainly nmap, still use about 26% of a core on the Zero.

## Still open

- A one-time 2.2 GB memory peak on the Pi 5 is unexplained.
- With login enabled, `data/ragnar.db` is encrypted. The databases of each network, where hosts are normally stored, are not. See [Security & Authentication](SECURITY.md).

Details of each change are in the [release notes](releases.md).
