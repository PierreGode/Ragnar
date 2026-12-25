# RDMA Watch (`rdmawatch`)

A passive Ragnar module for storage and GPU networks. It reads RDMA, NVMe over TCP and FCoE traffic from a mirror port or tap, and reports attack traffic for 112 CVEs, protocol abuse, and weak configuration. It never transmits.

Version 0.4.0-dev. Python 3 standard library only. 110 codes.

## What it reads

- RoCEv1 and RoCEv2
- iWARP, on any TCP port
- NVMe over TCP, ports 4420 and 8009
- FCoE (EtherType 0x8906) and its setup protocol FIP (0x8914)
- On top of those: NVMe-oF, NFS over RDMA, iSER, SRP, SMB Direct, RDS, SMC-R, and RTRS with RNBD
- The SMC handshake, on any TCP port

RoCEv2, iWARP and NVMe over TCP are read on IPv4 and IPv6. Up to two VLAN tags are handled. RoCEv1 and FCoE have no IP header. FCoE findings show MAC addresses instead of IPs.

It cannot read native InfiniBand (such as a QM8700 fabric) or native Fibre Channel: neither is Ethernet.

## Run it

```bash
python3 python/rdmawatch.py --iface eth1                    # live
python3 python/rdmawatch.py --iface eth1,eth2 --out f.jsonl # several ports
python3 python/rdmawatch.py --pcap capture.pcap             # replay
python3 python/rdmawatch.py --list-codes
python3 python/rdmawatch.py --self-test
```

To capture first and replay later:

```bash
sudo tcpdump -i eth1 -s 0 -w capture.pcap "$(python3 python/rdmawatch.py --tcpdump-filter)"
```

As a service, see the header of `scripts/rdmawatch@.service`. Create `/var/log/ragnar` first: systemd opens the log before it creates the folder, and the unit cannot start without it.

## Placement

- Use a mirror port or tap that sees both directions of the storage or GPU traffic. A switch does not show one host the traffic between two others.
- With only one direction visible, single-packet rules still work. Rules that compare a request with its answer stay silent.
- iWARP on a port other than 20049, 5445, 4420 or 8009 is recognised from its opening handshake, so start the sensor first.
- Raise the receive buffer on busy links: `sysctl net.core.rmem_max=16777216`. The sensor prints how many packets the kernel dropped when it stops.
- On Ethernet the kernel drops bulk RoCE payload before the sensor sees it. TCP cannot be trimmed that way, so NVMe over TCP and iWARP cost far more CPU.

## New in 0.4.0-dev

- SMC-R: 7 CVEs in 6 codes. The handshake is read from the application's own TCP connection, the link messages from RoCE.
- RTRS and RNBD (remote disks between Linux hosts): 8 CVEs in 7 codes, and one posture code.
- The kernel filter now passes RDMA Writes that carry an immediate value whole, because RTRS puts its header at the end of them. Applications that use many of those, such as GPU collectives, cost a little more CPU.

## Codes

`fixed_in` in each finding lists the upstream kernel versions with the fix (for `RDMA-336`, the FreeBSD release). Distributions backport fixes under their own version numbers, so check the vendor's advisory.

A finding means the traffic was seen. It does not show that the target is vulnerable.

### Posture (reported once per server)

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-001` | LOW | none | RoCEv1 in use (no IP header: no IP access list or firewall can see it) |
| `RDMA-002` | MEDIUM | none | NVMe target accepted a host without in-band authentication |
| `RDMA-003` | MEDIUM | none | iSER login accepted without CHAP |
| `RDMA-004` | MEDIUM | none | NFS over RDMA uses AUTH_SYS (the client states its own identity) |
| `RDMA-005` | MEDIUM | none | SRP login accepted (the protocol has no authentication) |
| `RDMA-006` | MEDIUM | none | RTRS connection accepted: remote disks (RNBD) with no authentication |

### RDMA services

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-101` | CRITICAL | CVE-2026-98365 (9.8) | RDMA address plus length wraps past 2^64 (Soft-RoCE bounds check bypass) |
| `RDMA-102` | HIGH | CVE-2026-46043 (9.1) | RoCE packet shorter than its opcode's headers (Soft-RoCE length underflow) |
| `RDMA-103` | HIGH | CVE-2026-46133 (7.5) | Undefined RoCE opcode (Soft-RoCE header table) |
| `RDMA-104` | HIGH | CVE-2026-139288 (7.5) | RoCEv2 IPv6 datagram too short for a transport header |
| `RDMA-105` | HIGH | CVE-2026-46114 (7.5) | Atomic Write that is not exactly 8 bytes (Soft-RoCE) |
| `RDMA-106` | HIGH | CVE-2024-40992 (7.5) | RoCE management datagram larger than 256 bytes (Soft-RoCE) |
| `RDMA-111` | CRITICAL | CVE-2026-99858 (9.8) | NVMe in-capsule data offset plus length wraps past 2^64 |
| `RDMA-112` | HIGH | CVE-2026-72129 (9.8) | NVMe in-capsule data offset past the first page |
| `RDMA-113` | HIGH | CVE-2026-139149 (7.5) | NVMe Connect with queue size 0 |
| `RDMA-114` | CRITICAL | CVE-2026-64320 (9.1) | NVMe discovery log read past the end of the log (pre-authentication heap read) |
| `RDMA-115` | HIGH | CVE-2026-138816 (9.8) | NVMe target invalidated a memory key the command did not give it |
| `RDMA-120` | HIGH | CVE-2022-49321 (7.5) | NFS over RDMA server sent a call to an NFSv3 client |
| `RDMA-121` | CRITICAL | CVE-2026-89526 (9.8) | NFS over RDMA chunk position outside the message |
| `RDMA-122` | HIGH | CVE-2026-93228 (9.1) | NFS over RDMA chunk with zero segments |
| `RDMA-123` | HIGH | CVE-2025-71068 (9.8), CVE-2026-89528 (7.5), CVE-2026-89529 (no score) | NFS over RDMA Read list larger than any valid request |
| `RDMA-124` | CRITICAL | CVE-2026-89533 (9.8) | NFS over RDMA call chunk range underflow |
| `RDMA-125` | HIGH | CVE-2026-89530 (9.8) | NFS read too big for an inline reply, with no chunk to put it in |
| `RDMA-126` | HIGH | CVE-2026-72464 (7.5) | NFS over RDMA reply header short or wrong version |
| `RDMA-127` | HIGH | CVE-2026-72466 (9.8) | NFS over RDMA reply too short for the RPC header |
| `RDMA-128` | CRITICAL | CVE-2022-49356 (9.8) | NFS read larger than the memory offered for its reply |
| `RDMA-129` | HIGH | CVE-2025-68811 (9.8) | NFS over RDMA call with more than one Read chunk position |
| `RDMA-130` | HIGH | CVE-2024-53151 (7.5) | NFS over RDMA chunk with a segment count that overflows 32 bits |
| `RDMA-131` | CRITICAL | CVE-2026-74394 (9.8) | SRP immediate data length wraps |
| `RDMA-132` | HIGH | CVE-2026-143552 (7.5) | SRP data descriptor with zero length |
| `RDMA-133` | HIGH | CVE-2026-143551 (9.4) | SRP command with more than 255 descriptors |
| `RDMA-134` | HIGH | CVE-2026-143553 (no score) | SRP descriptor table runs past the message |
| `RDMA-135` | HIGH | CVE-2026-53186 (9.1) | SRP response sense data runs past the message |
| `RDMA-136` | MEDIUM | CVE-2026-90307 (no score) | SRP target message shorter than its type |
| `RDMA-141` | CRITICAL | CVE-2026-53176 (9.8) | iSER login shorter than its headers |
| `RDMA-142` | CRITICAL | CVE-2026-90413 (9.1) | iSER login declares more data than arrived |
| `RDMA-143` | HIGH | CVE-2026-90414 (9.1) | iSER PDU declares more data than arrived |
| `RDMA-144` | MEDIUM | CVE-2026-98358 (no score) | iSER target invalidated a memory key the command did not give it |
| `RDMA-151` | HIGH | CVE-2026-43185 (9.8) | SMB Direct negotiate with a size of 2^31 or more |
| `RDMA-152` | HIGH | CVE-2026-139231 (7.5) | RDMA Write with Immediate on an SMB Direct connection |
| `RDMA-153` | HIGH | CVE-2026-99563 (7.5) | SMB Direct connections repeatedly closed before negotiating |
| `RDMA-154` | HIGH | CVE-2026-99388 (8.8) | SMB Direct descriptors reach the requested length before the last one |
| `RDMA-155` | CRITICAL | CVE-2025-39943 (9.4) | SMB Direct data from a client runs past its message |
| `RDMA-156` | HIGH | CVE-2025-39942 (7.5) | SMB Direct client announces more data than the server accepts |
| `RDMA-157` | CRITICAL | CVE-2025-39933 (9.4) | SMB Direct data from a server runs past its message, or past the client's limit |
| `RDMA-161` | HIGH | CVE-2026-98257 (7.5) | RDS over RDMA handshake with an outdated version |
| `RDMA-162` | HIGH | CVE-2026-100051 (9.8) | RDS over RDMA handshake carries multipath headers |

### iWARP

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-170` | MEDIUM | CVE-2022-50136 (7.5) | iWARP connection reply split across TCP segments (Soft-iWARP) |
| `RDMA-171` | CRITICAL | CVE-2026-64102 (9.8) | iWARP frame length smaller than its opcode's header (Soft-iWARP) |
| `RDMA-172` | HIGH | CVE-2026-23242 (7.5) | iWARP frame with an invalid version or opcode (Soft-iWARP) |
| `RDMA-173` | CRITICAL | CVE-2026-64268 (9.8) | iWARP Read Response larger than the Read Request asked for (Soft-iWARP) |
| `RDMA-174` | CRITICAL | CVE-2023-52513 (7.5), CVE-2026-74345 (9.8) | Malformed iWARP connection request (Soft-iWARP) |
| `RDMA-175` | HIGH | CVE-2026-98323 (9.8) | iWARP header deliberately split across TCP segments (Soft-iWARP) |
| `RDMA-176` | HIGH | CVE-2026-99302 (no score) | NVMe over iWARP connection request with private data too short |
| `RDMA-177` | MEDIUM | CVE-2026-143285 (7.5) | iWARP host negotiated peer-to-peer mode, then stayed silent |
| `RDMA-178` | HIGH | CVE-2026-99166 (no score) | RDS over RDMA connection request to an iWARP device |
| `RDMA-179` | MEDIUM | CVE-2026-45898 (9.8), CVE-2026-143285 (7.5) | iWARP connection churn from one host |

### FCoE

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-181` | HIGH | CVE-2026-63890 (no score) | FCoE clear-link message with a zero-length field (Linux FCoE setup hang) |
| `RDMA-182` | HIGH | CVE-2021-47308 (8.8) | FCoE login reply with a service type past the end of Linux's table |
| `RDMA-183` | HIGH | CVE-2026-63889 (8.1) | Fabric notice claims more port names than it carries (Linux FC loop) |

### SMC-R

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-191` | CRITICAL | CVE-2026-80985 (8.2), CVE-2026-80986 (9.8) | SMC-R link message declares more memory keys than it carries |
| `RDMA-192` | CRITICAL | CVE-2024-49571 (9.1) | SMC handshake with its address area out of bounds |
| `RDMA-193` | CRITICAL | CVE-2024-49568 (9.8) | SMC handshake with its version 2 extension out of bounds |
| `RDMA-194` | CRITICAL | CVE-2024-47408 (9.8) | SMC handshake with its SMC-D extension out of bounds |
| `RDMA-195` | HIGH | CVE-2024-57791 (7.5) | SMC handshake message longer than any valid one |
| `RDMA-196` | HIGH | CVE-2026-46027 (7.5) | SMC server declined with the out-of-sync flag before accepting |

### RTRS and RNBD

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-163` | CRITICAL | CVE-2026-97413 (9.8) | RTRS request with a user header longer than the space before it |
| `RDMA-164` | CRITICAL | CVE-2026-64269 (9.1) | RTRS read larger than the server's buffer (kernel memory disclosure) |
| `RDMA-165` | HIGH | CVE-2024-50062 (7.5) | RTRS session started before all of its connections were open |
| `RDMA-166` | CRITICAL | CVE-2026-139113 (9.8) | RNBD device closed twice |
| `RDMA-167` | HIGH | CVE-2026-139114 (7.5) | RNBD device opened again under another spelling of its name |
| `RDMA-168` | HIGH | CVE-2026-139573 (no score) | RTRS server completed a request outside the queue |
| `RDMA-169` | MEDIUM | CVE-2026-139574 (no score), CVE-2026-139581 (no score) | RTRS server broke the session setup in a way that trips a kernel warning |

### Abuse

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-201` | HIGH | none | Repeated remote access errors (memory key guessing) |
| `RDMA-202` | MEDIUM | none | Flood of refused RDMA handshakes from one host |
| `RDMA-203` | HIGH | none | Host kept sending after its own disconnect request (forged disconnect) |
| `RDMA-204` | HIGH | none | RDMA handshake names a different source address than its packet |
| `RDMA-205` | HIGH | none | FCoE clear-link message that does not fit the switch it claims to come from (forged disconnect) |
| `RDMA-206` | MEDIUM | none | Second FCoE switch announcing itself over an existing one (rogue switch) |
| `RDMA-207` | HIGH | none | One FCoE port name in use from two adapters at once (stolen storage identity) |
| `RDMA-208` | HIGH | none | FCoE frame using a Fibre Channel address its MAC was not granted |

### NVMe over TCP, and NVMe targets on any transport

| Code | Severity | CVE | What it means |
|---|---|---|---|
| `RDMA-301` | HIGH | CVE-2022-50717 (9.8), CVE-2026-22998 (7.5) | NVMe/TCP data for a command that is not a pending write |
| `RDMA-302` | HIGH | CVE-2022-50717 (9.8), CVE-2026-89968 (7.5) | NVMe/TCP write data the target had not asked for |
| `RDMA-303` | CRITICAL | CVE-2023-52454 (7.5), CVE-2023-6356 (6.5), CVE-2023-6535 (6.5), CVE-2023-6536 (6.5), CVE-2026-23112 (9.8), CVE-2026-52989 (9.8) | NVMe/TCP write data outside the range the target asked for |
| `RDMA-304` | CRITICAL | CVE-2026-89969 (9.8) | Second NVMe/TCP connection request after header digests were negotiated |
| `RDMA-305` | HIGH | CVE-2026-64534 (9.8), CVE-2026-64535 (9.8) | NVMe/TCP data digest mismatch towards the target |
| `RDMA-306` | MEDIUM | CVE-2023-5178 (8.8), CVE-2026-46135 (9.8) | NVMe/TCP hosts repeatedly closing right after the connection request |
| `RDMA-307` | HIGH | CVE-2026-80788 (no score), CVE-2026-80789 (no score) | NVMe/TCP command with an implausibly large data length |
| `RDMA-308` | MEDIUM | CVE-2026-143284 (7.5) | NVMe/TCP connection churn: many opened and closed unused |
| `RDMA-311` | HIGH | CVE-2026-89481 (7.5) | NVMe/TCP target asked for data on a command that sends none (host memory disclosure) |
| `RDMA-312` | HIGH | CVE-2026-89973 (8.2) | NVMe/TCP target sent read data for a write |
| `RDMA-313` | CRITICAL | CVE-2026-89482 (9.8) | NVMe/TCP target sent read data for a command that transfers none |
| `RDMA-314` | HIGH | CVE-2026-89480 (7.5) | NVMe/TCP target completed a read with data missing |
| `RDMA-315` | HIGH | CVE-2026-146326 (7.5) | NVMe/TCP target asked for more data than the command has |
| `RDMA-316` | HIGH | CVE-2022-48686 (9.8) | NVMe/TCP digest mismatch from the target |
| `RDMA-317` | CRITICAL | CVE-2025-21927 (9.8) | NVMe/TCP target sent a wrong header length with header digests on |
| `RDMA-318` | CRITICAL | CVE-2025-38264 (9.8) | NVMe/TCP target asked for more data before the host had answered |
| `RDMA-321` | CRITICAL | CVE-2026-64319 (9.1) | NVMe authentication reply declares more data than it carries |
| `RDMA-322` | CRITICAL | CVE-2026-72130 (9.8), CVE-2026-98725 (no score) | NVMe Authentication Receive buffer too short for any reply |
| `RDMA-323` | CRITICAL | CVE-2026-90230 (9.1) | NVMe authentication negotiate short, or its lists are too long |
| `RDMA-324` | HIGH | CVE-2026-139155 (7.5) | NVMe authentication message of the wrong type from a host |
| `RDMA-325` | HIGH | CVE-2026-139401 (no score) | NVMe Authentication Send shorter than its own header |
| `RDMA-326` | HIGH | CVE-2026-99851 (7.5) | NVMe authentication restarted over and over on one connection |
| `RDMA-327` | CRITICAL | CVE-2026-100100 (9.8) | NVMe host enabling the controller without authenticating first |
| `RDMA-331` | HIGH | CVE-2026-90228 (7.5) | NVMe zoned Identify for a namespace that is not zoned |
| `RDMA-332` | HIGH | CVE-2026-80813 (no score) | NVMe target went silent after a command-set namespace list request |
| `RDMA-333` | MEDIUM | CVE-2026-99675 (no score) | NVMe keep-alive timeout large enough to overflow |
| `RDMA-334` | HIGH | CVE-2026-97433 (8.2), CVE-2026-100099 (8.6) | NVMe target sent a malformed placement configuration log |
| `RDMA-335` | CRITICAL | CVE-2026-146045 (9.8) | NVMe controller changed type between connections |
| `RDMA-336` | HIGH | CVE-2026-4652 (7.5) | NVMe/TCP I/O queue login with a controller ID the target never issued (FreeBSD) |

## Confidence

| Value | Meaning |
|---|---|
| `confirmed-shape` | The packet has the exact form the CVE needs |
| `behavioural` | A count or a timing. It can have an innocent cause |
| `bad-checksum` | The form matches, but the RoCE checksum is wrong, so most receivers drop it |
| `observed` | Posture |

Read these with care:

- `RDMA-175` flags a header split across TCP segments. TCP allows that. It fires only when the segment is under 536 bytes, which no lab traffic produced.
- `RDMA-205`, `RDMA-206` and `RDMA-207` compare what one FCoE switch or adapter says with what was seen before. Replacing a switch or moving an adapter can set them off.
- `RDMA-206` treats switch MACs that share their first five bytes as one switch.
- `RDMA-183` matches a flaw in the QLogic and Emulex drivers. Whether their FCoE cards pass these notices on was not confirmed.
- `RDMA-305` and `RDMA-316` also fire on real corruption between the host and the target.
- `RDMA-129` flags several Read chunk positions in one call. The protocol allows that. Linux clients did not send it in any lab traffic, and the flaw needs nothing more.
- `RDMA-170` flags a connection reply that arrives in pieces. The flaw can be set off by accident, so a hit is a crash risk and not always an attack.
- `RDMA-306` needs three aborted connections in a minute. A single try at CVE-2023-5178 or CVE-2026-46135 does not fire it.
- `RDMA-318` uses the number of requests the host said it accepts at once. Linux hosts accept one per command.
- `RDMA-336` fires on a reserved controller number at once. Otherwise it needs the target to refuse the number, or to go silent on one that is not open. A target that accepts the login clears it.
- `RDMA-177`, `RDMA-179`, `RDMA-306` and `RDMA-308` have no malformed packet to match. They count connections or wait for silence.
- `RDMA-191` compares the number of keys an SMC-R link message declares with the number it carries. On network cards that take one receive buffer per message, a host without the fix for CVE-2026-80986 also misreads ordinary link offers. Those look normal and are not flagged.
- `RDMA-165` waits two seconds for the server's answer, so that a connection missed by the capture does not set it off.
- `RDMA-168` and `RDMA-169` cover three CVEs with no score yet.
- `RDMA-331` also fires when an administrator queries zone data on a drive that is not zoned.

## Limits

- Traffic inside TLS is not readable. NVMe over TCP with TLS is ignored.
- On RoCE and iWARP, NVMe authentication messages travel in separate memory reads. There, `RDMA-321`, `323`, `324`, `326`, `334` and `335` work only over TCP.
- Data digests are checked up to 1 MiB per second of traffic (`--digest-budget`). `RDMA-305` and `RDMA-316` miss a bad data digest beyond that.
- `RDMA-316` checks data digests from the target only when they are in use, and `RDMA-317` needs header digests, as the flaw does.
- `RDMA-155`, `RDMA-156` and `RDMA-157` read the size limit from the SMB Direct negotiation. When that was not seen they assume 16 MiB.
- `RDMA-120` stays silent until the client has made an NFSv3 call, and for clients that also use NFSv4 on the same connection.
- After packet loss, rules that need earlier messages stay silent until a new command starts.

- An SMC handshake message is read when it arrives in one TCP segment, which is how Linux sends it. An attacker can split it.
- `RDMA-196` covers a server that refuses too early. A client that opens with the same refusal is not flagged, because the sensor does not see the start of ordinary TCP connections.
- `RDMA-191` does not flag a link offer cut short before its key count.
- SMC-R version 2 on Linux uses IPv4 addresses. Its link rules work on IPv6 too, but were tested there only with re-wrapped traffic. The lab could not run SMC-R version 1.
- RTRS headers are read from the packet that carries the immediate value. A header written earlier, or split across two packets, is missed.
- When an RTRS connection was open before the sensor started, its buffer size is only known as an upper bound, so a slightly oversized read can pass. `RDMA-165` to `RDMA-169` need the opening handshake.
- `RDMA-133` catches the descriptor-count half of CVE-2026-143551. Very large transfers can reach the other half with nothing unusual to see.
- Tested on traffic from Linux 7.0 software drivers (Soft-RoCE, Soft-iWARP, nvme-tcp). It has not been run against a physical RDMA adapter, or on a Raspberry Pi.
- iSER, SRP and RDS over iWARP were tested by re-wrapping real RoCE sessions, because the lab machines would not connect them.

- A forged clear-link message that copies the switch's MAC and name looks genuine. `RDMA-205` can then only catch it if the switch keeps sending the host storage data.
- NVMe commands carried over FCoE are not decoded. Only the Fibre Channel frame around them is checked.
- FCoE was tested with the Linux software driver, host to host, and against a stand-in switch written for the lab. It has not seen a real FCoE switch.

## Not covered

- CVE-2026-143514 and CVE-2026-146213: the trigger is ordinary, valid NVMe over TCP traffic.
- CVE-2026-139415: a Soft-iWARP read of write-only memory looks like any other read.
- CVE-2019-1617: ordinary FCoE frames trigger it. CVE-2019-1595 and CVE-2017-6655: no exact packet is published in the sources checked.
- CVE-2025-57275 (SPDK, 5.5) and CVE-2023-6121 (Linux, 4.3): visible, but they score below the 6.5 bar.
- CVE-2026-137227 (Windows NVMe over Fabrics): the public record does not describe the packet.
- CVE-2026-139112 and CVE-2026-139115 (RNBD): races between ordinary messages. CVE-2026-139449 (RTRS): needs a server setting the traffic does not show clearly.
- CVE-2026-64048: SMC-D, which runs inside IBM mainframes and not over RDMA.
- CVE-2026-74719, CVE-2026-90107 and CVE-2026-90108 (SMC-R): repeated messages that leak a little memory, no score.
- CVE-2026-118375 (llama.cpp over RDMA): its own protocol, which this module does not read.
- CVE-2022-49114 and CVE-2026-157434: no odd packet to match, only timing.
- RDMA and NVMe CVEs that need a local account, or that only race inside the host.

The CVE list was searched for RDMA, NVMe over Fabrics and FCoE records from 2016 to December 2026 by keyword, and for every record that touches Linux's SMC, RTRS or RNBD code. A vendor flaw whose record names none of them would not have been found.

## Tests

| File | What it does |
|---|---|
| `rdmawatch_selftest.py` | Every code on its sample, legal look-alikes, real traffic, damaged input |
| `rdmawatch_xcheck.py` | Compares each field with tshark's reading |
| `rdmawatch_lab.py` | Runs the live sensor in a sealed network namespace (root) |
| `rdmawatch_bite.py` | Changes each rule and checks that a test notices |
| `rdmawatch_fuzz.py` | Feeds damaged frames |
| `rdmawatch_readme_verify.py` | Checks this file against the module |

`rdmawatch_samples.py`, `rdmawatch_bpf.py` and `rdmawatch_fixtures.xz` hold the test traffic. It was recorded between two virtual Linux machines, with bulk payload blanked. The sensor does not load them.

## In Ragnar

- **Card:** Network → Diagnostics → **L4 Transport** → **RDMA Watch**. One passive window (5–65 s) on the interface you pick, with the filter from `--tcpdump-filter`, through the replay path above. A window stops at 20,000 packets or 32 MiB, whichever comes first. The card shows the verdict, the protocols seen with their counts, and one row per code, source and destination, with the confidence, the CVEs and the kernel versions that carry the fix.
- **Verdict:** `attack` when a finding is `confirmed-shape`, `suspicious` when the findings are only `behavioural` or `bad-checksum`, `exposure` for posture only, then `clean` (RDMA traffic, nothing to report) and `no-traffic`. `attack` pages in the Network Integrity Monitor, which runs this scan in its rotation.
- **API and CLI:** `GET /api/net/rdma-watch?interface=eth1&seconds=30`, and the `rdma-watch` command of `network_diagnostics.py`, which also replays a pcap ([options](nettools.md#rdma-watch)).
- **Watchtower:** live scans append MEDIUM and higher findings to `/var/log/ragnar/rdma_watch.jsonl`. The service above writes `/var/log/ragnar/rdmawatch.jsonl`. Watchtower tails both.
- **Detector Self-Test:** suite `rdma` (21 scenarios, about 2.5 s on a Raspberry Pi 5). It fires every code from `rdmawatch_samples.py` and checks its verdict, keeps the legal look-alikes quiet, checks the card's rows, and runs pcap and `tcpdump`-filter legs through the adapter, including a frame that makes the engine raise and a capture that lost a segment. The 4297-check self-test runs from the shell.
- **Files that ship:** `python/rdmawatch.py`, `rdmawatch_selftest.py`, `rdmawatch_samples.py`, `rdmawatch_bpf.py`, `rdmawatch_fixtures.xz` and `rdmawatch_xcheck.py`, plus `scripts/rdmawatch@.service` and `scripts/rdmawatch.conf.example`. The lab, bite, fuzz and README-verifier files stay with the module's build, where they ran against this release before it was vendored.
