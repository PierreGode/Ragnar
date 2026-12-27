# Performance and fixes, December 2026

What changed in 12 PRs (#1168, #1170 to #1172 and #1178 to #1185), merged from 2026-12-24 to 2026-12-27. "Pi 5" is a headless Raspberry Pi 5. "Zero" is a Raspberry Pi Zero 2 W with a 128x128 LCD, kiosk off unless noted.

The summary comes first, then every test with all its numbers.

## Summary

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
| **Updates** | Repeat Ragnar update check | 0.83 s (11 s with the kiosk on) | **0.02 s** | Zero | #1183 |
| | OS update list | 7 s (gave up after 3 min with the kiosk on) | **0.08 s**, saved list | Zero | #1183 |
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

## Tests on the Pi 5

### Before any change

Ragnar had been running for 43 hours, with a dashboard open.

| Measurement | Result |
|---|---|
| CPU per minute, Ragnar and the programs it starts | 9.0 s |
| Programs started per minute | 204 |
| Share of the CPU used by those programs | about 63% |
| Memory in RAM / swap | 577 MB / 57 MB |
| Highest memory use in that run | 2.2 GB |
| Threads | 40 |
| History rows counted on each dashboard update | 776,000 |
| Lines in `nmap.log` | 2,802,965 (281 MB) |

### Start-up code (#1178)

Loading Ragnar's code only, not the running service. Three runs each; the first one had cold files.

| Run | Memory before | Memory after | Time before | Time after |
|---|---|---|---|---|
| 1 | 326 MB | **170 MB** | 28.7 s | **5.9 s** |
| 2 | 221 MB | **116 MB** | 14.2 s | **4.6 s** |
| 3 | 221 MB | **116 MB** | 12.5 s | **4.5 s** |

What each library cost, measured by leaving it out:

| Left out | Memory |
|---|---|
| nothing | 204 MB |
| openai | 195 MB |
| sqlalchemy | 196 MB |
| network_diagnostics | 190 MB |
| pandas | 176 MB |
| scapy | 165 MB |
| openai, scapy, pandas and sqlalchemy | 116 MB |
| those four, numpy and network_diagnostics | 92 MB |

One-time delay when a library is first used (upper limits, nothing cached):

| Library | Delay |
|---|---|
| scapy | 4.5 s |
| openai | 2 s |
| pandas | 1 s |
| sqlalchemy | 0.7 s |

### Other quick fixes (#1178)

| Measurement | Before | After |
|---|---|---|
| Writing one log line | 2,590 µs | **10 µs** |
| Unused history count per dashboard update | 38 ms | **removed** |
| All files of the first page load (20 files) | 4.63 MB | **1.05 MB** possible with compression; only fully reached in #1184 |
| Dashboard page | 1,059 KB | **195 KB** |
| Main script | 2,292 KB | **503 KB** (from the address that was compressed) |

Live after the restart: web page back after 18 s, 265 MB at that moment, 367 MB a minute later. There is no matching "before" for the live service.

### Reading the logs (#1179)

| Measurement | Before | After |
|---|---|---|
| Reading all logs, including the 281 MB one | 10.8 s | **0.05 s** |
| Peak memory while doing so | 448 MB | **22 MB** |
| The old `nmap.log` alone | 5.4 s, 430 MB | – |
| The other 40 log files | 1.9 s, 31 MB | – |
| Log page, live | 2.2 s | **0.016–0.032 s** |

### Saving findings (#1180)

616 findings on 4 hosts, on a copy of real data.

| Measurement | Before | After |
|---|---|---|
| Time | 82.0 s | **0.1 s** |
| CPU time | 79.7 s | **0.1 s** |
| Written to disk | 1,806 MB | **6 MB** |

Live: a scan of one host took 25 s and all of Ragnar wrote 15 MB meanwhile.

### Network questions and updates (#1181)

| Measurement | Before | After |
|---|---|---|
| `nmcli`/`ip`/`iw` runs per minute, side by side | 376 | **49** |
| CPU for them, of one core, side by side | 18% | **3.6%** |
| `nmcli`/`ip`/`iw` runs per minute, live | 173 | **26** |
| All programs started per minute, live | 204 | **106** |
| Reading the network status again | 497 ms | **0.4 ms** |
| Noticing a real address change | – | **19 ms** |
| Ragnar update check, first | – | 0.85 s (0.73 s live) |
| Ragnar update check, repeated | 1.4 s | **0.15–0.4 s** (0.09 s live) |
| Last known answer shown by Config | – | **0.005 s** |
| OS package check, nothing changed | 15.8 s | **3.9 s** |

What `apt` itself costs:

| Step | Time |
|---|---|
| Planning an upgrade, first / again | 16.5 s / 15.9 s |
| `apt list` | 1.5 s |
| Refreshing the package lists, first | 10.7 s (28.0 MB) |
| Refreshing them again, unchanged | 2.4 s |
| Refreshing without translated descriptions, first / again (not used: planning was no faster) | 4.3 s (21.2 MB) / 1.9 s |

### Scan history reset (#1182)

| Live test | Before | After |
|---|---|---|
| History overview | always 0 devices | **42 devices** |
| Resetting one host | always failed | **only its entry removed** (42 to 41) |
| Scan after the reset | – | **ran**, and the entry came back |
| Scan again right after | – | skipped, as it should |
| Blank address | – | refused |
| Unknown address | – | "Not found" |

### Memory over time

Recorded every 5 s after #1178, looking for the 2.2 GB peak. No jump of 25 MB or more in 75 minutes.

| Period | RAM + swap |
|---|---|
| 22:40 | 384–387 MB |
| 22:50 | 386–387 MB |
| 23:00 | 386–388 MB |
| 23:10 | 387–388 MB |

### Drawing one LCD frame (#1184)

| Measurement | Before | After |
|---|---|---|
| Time per frame, icons and characters scaled each time / once | 24.4 ms | **7.3 ms** |

### Live service after each update

| Measurement | #1181 | #1184 | #1185 |
|---|---|---|---|
| Stopping the old code | – | killed after 5.3 s | **clean, 1.7 s** |
| Web page back after the start | 20 s | 7.1 s | **4.2 s** |
| Memory | 320 MB (1 min) | 310 MB (77 s) | 257 MB (45 s) |
| First network scan | – | 32.8 s | 33.4 s |

The code before #1184 used 368 MB after 9.7 hours.

### Login and logout (#1185)

Over the real web addresses, in a separate copy: set up a login, then log out and in twice.

| Measurement | Before | After |
|---|---|---|
| Ready after the first new login | not within 15 s | **0.2 s** |
| Ready after the second | not within 15 s | **0.3 s** |
| Files left after a logout | `ragnar.db` and `ragnar.db.enc` | **only `ragnar.db.enc`** |
| Host saved while logged out | kept | kept |
| Page while logged out | 401 | 401 |

## Tests on the Zero

### Turning the kiosk off

The same old code (after #1182), without any fix.

| Measurement | Kiosk on | Kiosk off |
|---|---|---|
| OS update list | gave up after 3 min | **7 s** |
| Repeat Ragnar update check | 11 s | **0.83 s** |
| Status | 4.7 s | **2.2 s** |
| Log page | 2.0 s | **1.1 s** |

With the kiosk on, Ragnar used about 315 MB and the whole board had 561 MB in swap.

### Memory, updates and the stuck screen (#1183)

| Measurement | Before | After |
|---|---|---|
| Ragnar's CPU, of one core | 107% (screen stuck) | **41–42%** |
| Memory | 339 MB at 11 min | **159 MB at 5 min** |
| Memory in the run with the stuck screen | 208 MB at 14 min | – |
| Full Ragnar update check | 3.9 s at best, 25–30 s in the busy service | **5.3 s** |
| Repeat update check | 0.83 s | **0.013–0.018 s** |
| OS update list | 7 s | **0.08 s** |
| Log page | 1.1 s | **0.25 s** |
| Status, busy after the start | – | 6.5 s |
| Status, six requests later | 2.2 s | **1.24, 0.03, 0.04, 0.03, 0.32, 0.15 s** |

The cap on memory pools, tested by itself at 5 min:

| Run | Memory |
|---|---|
| With the cap, first | **159 MB** |
| Without | 170 MB |
| With the cap, second | **160 MB** |

### CPU, writes and memory, step by step (#1184)

Short measurements of about 45 s. "Started programs" are `nmap`, `arp-scan`, `nmcli` and others.

| Measurement | Before | Step 1: writes and screen | Step 2: loading on demand |
|---|---|---|---|
| Ragnar's CPU, of one core | 34.2% | 18.3% | **18.2%** |
| Started programs' CPU | 27.4% | 17.6% | 15.0% |
| Writes to the SD card | 295.1 KB/s | 15.7 KB/s | **14.2 KB/s** |
| Memory | 237 MB (529 s) | 198 MB (346 s) | **172 MB** (292 s) |

Later steps, in quiet moments: 132 MB at 71 s, and 130 MB at 141 s with 14% for Ragnar and 5% for started programs.

### Answer times (#1184)

Three requests in a row, in seconds.

| Page | Before | Step 1 | Step 2 |
|---|---|---|---|
| Status | 0.870, 0.015, 0.014 | 0.522, 0.013, 0.025 | 0.521, 0.036, 0.016 |
| Logs | 0.478, 0.199, 0.100 | 0.305, 0.076, 0.070 | 0.247, 0.091, 0.104 |
| Ragnar update check | 0.121, 0.016, 0.021 | 3.525, 0.027, 0.029 | 3.644, 0.016, 0.017 |
| OS updates | 0.087, 0.032, 0.033 | 0.094, 0.035, 0.032 | 0.067, 0.033, 0.032 |
| Network | 0.143, 0.077, 0.059 | 0.140, 0.052, 0.053 | 0.086, 0.071, 0.060 |
| Vulnerabilities | 0.116, 0.158, 0.097 | 0.125, 0.090, 0.084 | 0.119, 0.100, 0.095 |

The first update check in steps 1 and 2 had no saved answer yet and asked GitHub.

### Starting (#1184)

Same version started twice, so nothing had to be compiled.

| Start to web page | Before | After |
|---|---|---|
| Warm files | 29.1 s | **15.7 s** |
| Cold files | 28.5 s | **17.2 s** |
| Another plain restart | – | 16.4 s |
| Clearing the screen, part of the start | 5 s | **2.7 s** |

The first start after a change of version compiles the code again. In the order measured:

| Version | Web page after |
|---|---|
| #1183 | 37 s |
| #1184, step 1 | 44 s |
| #1184, step 2 | 29 s |
| #1184, later steps, among them | 32, 19, 38, 25, 17, 18, 16, 16 and 22 s |
| #1184, last commit, after a 94 minute run | 45 s |
| Back to #1184 after testing the old version | 21 s |
| #1184 from main | 27.5 s |
| #1185 from main | 17.0 s |

### Stopping (#1184)

| Version | Time | Result |
|---|---|---|
| Before | 5.4 s | killed |
| #1184, early steps (3 stops) | 5, 6 and 6 s | killed |
| #1184, with the quick stop | 3, 2, 2, 2, 2, 2.3 and 1 s | **clean** |
| #1184, one stop | 35 s | killed; probably an SD card stall, did not come back |
| #1184 from the finished branch | 2.3 s | **clean** |
| #1185 | 1.9 s | **clean** |

### First network scan (#1184)

About 31 hosts.

| Version | Duration |
|---|---|
| Before | 119.3 s (about 100 s of it writing to the database) |
| #1184, before the database fix | 117.6 s |
| #1184, with the database fix | **17.1 s** (its ping sweep failed), **23.2 s**, **22.7 s** |
| #1184 from main | **18.0 s** |
| #1185 from main | **17.3 s** |

### First page load (#1184)

The page and 20 files, each line one load.

| Version | Size | Time |
|---|---|---|
| Before | 3.67 MB | 1.05 s, 1.85 s |
| Compressed, level 6 | 1.05 MB | 7.74 s, 3.40 s, 0.96 s, then 0.92, 0.85, 0.86 and 0.84 s |
| Compressed, level 4 (used) | **1.11 MB** | 3.60 s, 1.06 s, **0.87 s** |

The first load after a start is slower than before, because each file is compressed once. Time to compress the main script:

| Level | Size | Time |
|---|---|---|
| 1 | 631 KB | 246 ms |
| 2 | 598 KB | 210 ms |
| 3 | 578 KB | 270 ms |
| **4 (used)** | 531 KB | 334 ms |
| 6 | 502 KB | 574 ms |

### Long run 1 (#1184, before the memory clean-up fix)

CPU is of one core, since the line before.

| Age | Memory | Ragnar's CPU | Started programs | Writes |
|---|---|---|---|---|
| 63 s | 130 MB | – | – | – |
| 611 s | 128 MB | 19% | 28% | 29 KB/s |
| 1,213 s | 176 MB | 18% | 24% | 22 KB/s |
| 1,816 s | 191 MB | 18% | 27% | 24 KB/s |
| 2,418 s | 192 MB | 17% | 27% | 28 KB/s |
| 3,034 s | 192 MB | 18% | 27% | 22 KB/s |
| 3,636 s | 192 MB | 17% | 23% | 22 KB/s |
| 4,240 s | 212 MB | 19% | 31% | 29 KB/s |
| 4,847 s | 211 MB | 18% | 18% | 23 KB/s |
| 5,533 s | 211 MB | – | – | – |

How busy the started programs were:

| Their CPU | Minutes | Share of the average |
|---|---|---|
| 40–100% (the network scan, every 4 min or so) | 22 | 14 points |
| 10–40% | 36 | 8 points |
| under 10% | 33 | 2 points |

### Long run 2 (#1184, with the clean-up fix)

| Age | RAM | Swap | Together |
|---|---|---|---|
| 56 s | 125 MB | 44 MB | 170 MB |
| 659 s | 55 MB | 109 MB | 164 MB |
| 1,261 s | 51 MB | 148 MB | 200 MB |
| 1,877 s | 62 MB | 137 MB | 200 MB |
| 2,480 s | 57 MB | 123 MB | 180 MB |
| 3,092 s | 61 MB | 120 MB | 181 MB |
| 3,694 s | 49 MB | 131 MB | 180 MB |
| 4,300 s | 109 MB | 74 MB | 183 MB |
| 4,903 s | 57 MB | 129 MB | 186 MB |
| 5,523 s | 52 MB | 134 MB | 187 MB |

| Whole run | Before (short run) | Long run 1 (first 41 min) | Long run 2 (from 5 min, 88 min) |
|---|---|---|---|
| Ragnar's CPU | 34.2% | 17.6% | **17.3%** |
| Started programs' CPU | 27.4% | 25.7% | 26.4% |
| Writes to the SD card | 295.1 KB/s | 23.5 KB/s | **23.0 KB/s** |
| Memory at the end | – | 211 MB | **187 MB** |
| Restarts or crashes | – | 0 | 0 |

Logged problems in run 2: one "CPU at 100%" warning, one ARP scan timeout with a false "stuck" warning (its limit was raised afterwards) and one `iwgetid` timeout.

### Forced memory clean-ups (#1184)

Memory use of the whole board, before and after each one. They still raise it, but less.

| Run | Before | After | Rise |
|---|---|---|---|
| 1 | 62.0% | 69.5% | 7.5 points |
| 1 | 55.6% | 75.4% | 19.8 points |
| 1 | 55.6% | 72.2% | 16.6 points |
| 1 | 61.7% | 79.5% | 17.8 points |
| 1 | 59.8% | 75.0% | 15.2 points |
| 2 (fixed) | 55.3% | 59.9% | **4.6 points** |
| 2 (fixed) | 55.2% | 62.5% | **7.3 points** |

### After the final updates

| Measurement | #1184 from main | #1185 from main |
|---|---|---|
| Memory | 177 MB (96 s) | 136 MB (about 45 s) |
| Status | 9.07 s once, then 0.05, 0.01, 0.16, 0.06, 0.01 and 0.02 s | 0.25 s |
| Dashboard figures | 0.21 s | 0.10 s |
| Network | 0.10 s | 0.08 s |
| Vulnerabilities | 0.17 s | 0.13 s |

### Functions (#1184)

| Check | Result |
|---|---|
| 156 read-only addresses | 151 answered normally, 5 as expected: locked vault (403), two absent features (404), Forseti and ZAP not running (503) |
| All 18 tabs in a browser, 390x844 | 0 script errors |

## Test suite

| PR | Passed | Skipped | Failed |
|---|---|---|---|
| #1170 | 2,269 | 2 | 0 |
| #1172 | 2,297 | 2 | 0 |
| #1178 | 2,326 | 2 | 0 |
| #1179 | 2,361 | 2 | 0 |
| #1180 | 2,370 | 2 | 0 |
| #1181 | 2,397 | 2 | 0 |
| #1182 | 2,401 | 2 | 0 |
| #1183 | 2,422 | 2 | 0 |
| #1184 | 2,473 | 2 | 0 |
| #1185 | 2,485 | 3 | 0 |

For #1168 the tests around the changed files ran (447 passed, 2 skipped), and for #1171 those around its three fixes.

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
