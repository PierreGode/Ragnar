#!/usr/bin/env python3
"""rdmawatch - Ragnar "RDMA Watch".

Passive detector for remote-triggerable RDMA and NVMe over TCP CVEs, protocol abuse and posture.
Receive-only: AF_PACKET live capture or pcap replay. Reads RoCEv1, RoCEv2 (IPv4 and IPv6),
iWARP (IPv4 and IPv6), NVMe over TCP (IPv4 and IPv6) and FCoE (below IP), and the services carried on them:
NVMe-oF, NFS over RDMA, iSER, SRP, SMB Direct, RDS, SMC-R and RTRS with RNBD.

Native InfiniBand is not Ethernet and cannot be captured here.
"""
import argparse
import array
import json
import os
import signal
import socket
import struct
import sys
import time
import zlib
from collections import OrderedDict, deque

VERSION = "0.4.0-dev"
MODULE = "rdmawatch"

A, E = "ATTACK", "EXPOSURE"
# code: (severity, class, cve, title). Bands: 0xx posture, 1xx RDMA CVEs, 2xx abuse, 3xx NVMe over TCP and NVMe target CVEs
REGISTRY = {
    "RDMA-001": ("LOW", E, "", "RoCEv1 in use (no IP header: no IP access list or firewall can see it)"),
    "RDMA-002": ("MEDIUM", E, "", "NVMe target accepted a host without in-band authentication"),
    "RDMA-003": ("MEDIUM", E, "", "iSER login accepted without CHAP"),
    "RDMA-004": ("MEDIUM", E, "", "NFS over RDMA uses AUTH_SYS (the client states its own identity)"),
    "RDMA-005": ("MEDIUM", E, "", "SRP login accepted (the protocol has no authentication)"),
    "RDMA-006": ("MEDIUM", E, "", "RTRS connection accepted: remote disks (RNBD) with no authentication"),
    "RDMA-101": ("CRITICAL", A, "CVE-2026-98365", "RDMA address plus length wraps past 2^64 (Soft-RoCE bounds check bypass)"),
    "RDMA-102": ("HIGH", A, "CVE-2026-46043", "RoCE packet shorter than its opcode's headers (Soft-RoCE length underflow)"),
    "RDMA-103": ("HIGH", A, "CVE-2026-46133", "Undefined RoCE opcode (Soft-RoCE header table)"),
    "RDMA-104": ("HIGH", A, "CVE-2026-139288", "RoCEv2 IPv6 datagram too short for a transport header"),
    "RDMA-105": ("HIGH", A, "CVE-2026-46114", "Atomic Write that is not exactly 8 bytes (Soft-RoCE)"),
    "RDMA-106": ("HIGH", A, "CVE-2024-40992", "RoCE management datagram larger than 256 bytes (Soft-RoCE)"),
    "RDMA-111": ("CRITICAL", A, "CVE-2026-99858", "NVMe in-capsule data offset plus length wraps past 2^64"),
    "RDMA-112": ("HIGH", A, "CVE-2026-72129", "NVMe in-capsule data offset past the first page"),
    "RDMA-113": ("HIGH", A, "CVE-2026-139149", "NVMe Connect with queue size 0"),
    "RDMA-114": ("CRITICAL", A, "CVE-2026-64320", "NVMe discovery log read past the end of the log (pre-authentication heap read)"),
    "RDMA-115": ("HIGH", A, "CVE-2026-138816", "NVMe target invalidated a memory key the command did not give it"),
    "RDMA-120": ("HIGH", A, "CVE-2022-49321", "NFS over RDMA server sent a call to an NFSv3 client"),
    "RDMA-121": ("CRITICAL", A, "CVE-2026-89526", "NFS over RDMA chunk position outside the message"),
    "RDMA-122": ("HIGH", A, "CVE-2026-93228", "NFS over RDMA chunk with zero segments"),
    "RDMA-123": ("HIGH", A, "CVE-2025-71068 CVE-2026-89528 CVE-2026-89529", "NFS over RDMA Read list larger than any valid request"),
    "RDMA-124": ("CRITICAL", A, "CVE-2026-89533", "NFS over RDMA call chunk range underflow"),
    "RDMA-125": ("HIGH", A, "CVE-2026-89530", "NFS read too big for an inline reply, with no chunk to put it in"),
    "RDMA-126": ("HIGH", A, "CVE-2026-72464", "NFS over RDMA reply header short or wrong version"),
    "RDMA-127": ("HIGH", A, "CVE-2026-72466", "NFS over RDMA reply too short for the RPC header"),
    "RDMA-128": ("CRITICAL", A, "CVE-2022-49356", "NFS read larger than the memory offered for its reply"),
    "RDMA-129": ("HIGH", A, "CVE-2025-68811", "NFS over RDMA call with more than one Read chunk position"),
    "RDMA-130": ("HIGH", A, "CVE-2024-53151", "NFS over RDMA chunk with a segment count that overflows 32 bits"),
    "RDMA-131": ("CRITICAL", A, "CVE-2026-74394", "SRP immediate data length wraps"),
    "RDMA-132": ("HIGH", A, "CVE-2026-143552", "SRP data descriptor with zero length"),
    "RDMA-133": ("HIGH", A, "CVE-2026-143551", "SRP command with more than 255 descriptors"),
    "RDMA-134": ("HIGH", A, "CVE-2026-143553", "SRP descriptor table runs past the message"),
    "RDMA-135": ("HIGH", A, "CVE-2026-53186", "SRP response sense data runs past the message"),
    "RDMA-136": ("MEDIUM", A, "CVE-2026-90307", "SRP target message shorter than its type"),
    "RDMA-141": ("CRITICAL", A, "CVE-2026-53176", "iSER login shorter than its headers"),
    "RDMA-142": ("CRITICAL", A, "CVE-2026-90413", "iSER login declares more data than arrived"),
    "RDMA-143": ("HIGH", A, "CVE-2026-90414", "iSER PDU declares more data than arrived"),
    "RDMA-144": ("MEDIUM", A, "CVE-2026-98358", "iSER target invalidated a memory key the command did not give it"),
    "RDMA-151": ("HIGH", A, "CVE-2026-43185", "SMB Direct negotiate with a size of 2^31 or more"),
    "RDMA-152": ("HIGH", A, "CVE-2026-139231", "RDMA Write with Immediate on an SMB Direct connection"),
    "RDMA-153": ("HIGH", A, "CVE-2026-99563", "SMB Direct connections repeatedly closed before negotiating"),
    "RDMA-154": ("HIGH", A, "CVE-2026-99388", "SMB Direct descriptors reach the requested length before the last one"),
    "RDMA-155": ("CRITICAL", A, "CVE-2025-39943", "SMB Direct data from a client runs past its message"),
    "RDMA-156": ("HIGH", A, "CVE-2025-39942", "SMB Direct client announces more data than the server accepts"),
    "RDMA-157": ("CRITICAL", A, "CVE-2025-39933", "SMB Direct data from a server runs past its message, or past the client's limit"),
    "RDMA-161": ("HIGH", A, "CVE-2026-98257", "RDS over RDMA handshake with an outdated version"),
    "RDMA-162": ("HIGH", A, "CVE-2026-100051", "RDS over RDMA handshake carries multipath headers"),
    "RDMA-163": ("CRITICAL", A, "CVE-2026-97413", "RTRS request with a user header longer than the space before it"),
    "RDMA-164": ("CRITICAL", A, "CVE-2026-64269", "RTRS read larger than the server's buffer (kernel memory disclosure)"),
    "RDMA-165": ("HIGH", A, "CVE-2024-50062", "RTRS session started before all of its connections were open"),
    "RDMA-166": ("CRITICAL", A, "CVE-2026-139113", "RNBD device closed twice"),
    "RDMA-167": ("HIGH", A, "CVE-2026-139114", "RNBD device opened again under another spelling of its name"),
    "RDMA-168": ("HIGH", A, "CVE-2026-139573", "RTRS server completed a request outside the queue"),
    "RDMA-169": ("MEDIUM", A, "CVE-2026-139574 CVE-2026-139581", "RTRS server broke the session setup in a way that trips a kernel warning"),
    "RDMA-170": ("MEDIUM", A, "CVE-2022-50136", "iWARP connection reply split across TCP segments (Soft-iWARP)"),
    "RDMA-171": ("CRITICAL", A, "CVE-2026-64102", "iWARP frame length smaller than its opcode's header (Soft-iWARP)"),
    "RDMA-172": ("HIGH", A, "CVE-2026-23242", "iWARP frame with an invalid version or opcode (Soft-iWARP)"),
    "RDMA-173": ("CRITICAL", A, "CVE-2026-64268", "iWARP Read Response larger than the Read Request asked for (Soft-iWARP)"),
    "RDMA-174": ("CRITICAL", A, "CVE-2023-52513 CVE-2026-74345", "Malformed iWARP connection request (Soft-iWARP)"),
    "RDMA-175": ("HIGH", A, "CVE-2026-98323", "iWARP header deliberately split across TCP segments (Soft-iWARP)"),
    "RDMA-176": ("HIGH", A, "CVE-2026-99302", "NVMe over iWARP connection request with private data too short"),
    "RDMA-177": ("MEDIUM", A, "CVE-2026-143285", "iWARP host negotiated peer-to-peer mode, then stayed silent"),
    "RDMA-178": ("HIGH", A, "CVE-2026-99166", "RDS over RDMA connection request to an iWARP device"),
    "RDMA-179": ("MEDIUM", A, "CVE-2026-45898 CVE-2026-143285", "iWARP connection churn from one host"),
    "RDMA-181": ("HIGH", A, "CVE-2026-63890", "FCoE clear-link message with a zero-length field (Linux FCoE setup hang)"),
    "RDMA-182": ("HIGH", A, "CVE-2021-47308", "FCoE login reply with a service type past the end of Linux's table"),
    "RDMA-183": ("HIGH", A, "CVE-2026-63889", "Fabric notice claims more port names than it carries (Linux FC loop)"),
    "RDMA-191": ("CRITICAL", A, "CVE-2026-80985 CVE-2026-80986", "SMC-R link message declares more memory keys than it carries"),
    "RDMA-192": ("CRITICAL", A, "CVE-2024-49571", "SMC handshake with its address area out of bounds"),
    "RDMA-193": ("CRITICAL", A, "CVE-2024-49568", "SMC handshake with its version 2 extension out of bounds"),
    "RDMA-194": ("CRITICAL", A, "CVE-2024-47408", "SMC handshake with its SMC-D extension out of bounds"),
    "RDMA-195": ("HIGH", A, "CVE-2024-57791", "SMC handshake message longer than any valid one"),
    "RDMA-196": ("HIGH", A, "CVE-2026-46027", "SMC server declined with the out-of-sync flag before accepting"),
    "RDMA-201": ("HIGH", A, "", "Repeated remote access errors (memory key guessing)"),
    "RDMA-202": ("MEDIUM", A, "", "Flood of refused RDMA handshakes from one host"),
    "RDMA-203": ("HIGH", A, "", "Host kept sending after its own disconnect request (forged disconnect)"),
    "RDMA-204": ("HIGH", A, "", "RDMA handshake names a different source address than its packet"),
    "RDMA-205": ("HIGH", A, "", "FCoE clear-link message that does not fit the switch it claims to come from (forged disconnect)"),
    "RDMA-206": ("MEDIUM", A, "", "Second FCoE switch announcing itself over an existing one (rogue switch)"),
    "RDMA-207": ("HIGH", A, "", "One FCoE port name in use from two adapters at once (stolen storage identity)"),
    "RDMA-208": ("HIGH", A, "", "FCoE frame using a Fibre Channel address its MAC was not granted"),
    "RDMA-301": ("HIGH", A, "CVE-2022-50717 CVE-2026-22998", "NVMe/TCP data for a command that is not a pending write"),
    "RDMA-302": ("HIGH", A, "CVE-2022-50717 CVE-2026-89968", "NVMe/TCP write data the target had not asked for"),
    "RDMA-303": ("CRITICAL", A, "CVE-2023-52454 CVE-2023-6356 CVE-2023-6535 CVE-2023-6536 CVE-2026-23112 CVE-2026-52989", "NVMe/TCP write data outside the range the target asked for"),
    "RDMA-304": ("CRITICAL", A, "CVE-2026-89969", "Second NVMe/TCP connection request after header digests were negotiated"),
    "RDMA-305": ("HIGH", A, "CVE-2026-64534 CVE-2026-64535", "NVMe/TCP data digest mismatch towards the target"),
    "RDMA-306": ("MEDIUM", A, "CVE-2023-5178 CVE-2026-46135", "NVMe/TCP hosts repeatedly closing right after the connection request"),
    "RDMA-307": ("HIGH", A, "CVE-2026-80788 CVE-2026-80789", "NVMe/TCP command with an implausibly large data length"),
    "RDMA-308": ("MEDIUM", A, "CVE-2026-143284", "NVMe/TCP connection churn: many opened and closed unused"),
    "RDMA-311": ("HIGH", A, "CVE-2026-89481", "NVMe/TCP target asked for data on a command that sends none (host memory disclosure)"),
    "RDMA-312": ("HIGH", A, "CVE-2026-89973", "NVMe/TCP target sent read data for a write"),
    "RDMA-313": ("CRITICAL", A, "CVE-2026-89482", "NVMe/TCP target sent read data for a command that transfers none"),
    "RDMA-314": ("HIGH", A, "CVE-2026-89480", "NVMe/TCP target completed a read with data missing"),
    "RDMA-315": ("HIGH", A, "CVE-2026-146326", "NVMe/TCP target asked for more data than the command has"),
    "RDMA-316": ("HIGH", A, "CVE-2022-48686", "NVMe/TCP digest mismatch from the target"),
    "RDMA-317": ("CRITICAL", A, "CVE-2025-21927", "NVMe/TCP target sent a wrong header length with header digests on"),
    "RDMA-318": ("CRITICAL", A, "CVE-2025-38264", "NVMe/TCP target asked for more data before the host had answered"),
    "RDMA-321": ("CRITICAL", A, "CVE-2026-64319", "NVMe authentication reply declares more data than it carries"),
    "RDMA-322": ("CRITICAL", A, "CVE-2026-72130 CVE-2026-98725", "NVMe Authentication Receive buffer too short for any reply"),
    "RDMA-323": ("CRITICAL", A, "CVE-2026-90230", "NVMe authentication negotiate short, or its lists are too long"),
    "RDMA-324": ("HIGH", A, "CVE-2026-139155", "NVMe authentication message of the wrong type from a host"),
    "RDMA-325": ("HIGH", A, "CVE-2026-139401", "NVMe Authentication Send shorter than its own header"),
    "RDMA-326": ("HIGH", A, "CVE-2026-99851", "NVMe authentication restarted over and over on one connection"),
    "RDMA-327": ("CRITICAL", A, "CVE-2026-100100", "NVMe host enabling the controller without authenticating first"),
    "RDMA-331": ("HIGH", A, "CVE-2026-90228", "NVMe zoned Identify for a namespace that is not zoned"),
    "RDMA-332": ("HIGH", A, "CVE-2026-80813", "NVMe target went silent after a command-set namespace list request"),
    "RDMA-333": ("MEDIUM", A, "CVE-2026-99675", "NVMe keep-alive timeout large enough to overflow"),
    "RDMA-334": ("HIGH", A, "CVE-2026-97433 CVE-2026-100099", "NVMe target sent a malformed placement configuration log"),
    "RDMA-335": ("CRITICAL", A, "CVE-2026-146045", "NVMe controller changed type between connections"),
    "RDMA-336": ("HIGH", A, "CVE-2026-4652", "NVMe/TCP I/O queue login with a controller ID the target never issued (FreeBSD)"),
}
FIXED = {
    "CVE-2021-47308": "4.14.241 4.19.199 5.4.135 5.10.53 5.13.5 5.14",
    "CVE-2022-48686": "5.4.213 5.10.143 5.15.68 5.19.9 6.0",
    "CVE-2022-49321": "4.14.283 4.19.247 5.4.198 5.10.122 5.15.47 5.17.15 5.18.4 5.19",
    "CVE-2022-49356": "5.15.47 5.17.15 5.18.4 5.19",
    "CVE-2022-50136": "5.4.211 5.10.137 5.15.61 5.18.18 5.19.2 6.0",
    "CVE-2022-50717": "5.4.220 5.10.150 5.15.75 5.19.17 6.0.3 6.1",
    "CVE-2023-5178": "5.4.260 5.10.199 5.15.137 6.1.60 6.5.9 6.6",
    "CVE-2023-6356": "5.4.268 5.10.209 5.15.148 6.1.75 6.6.14 6.7.2 6.8",
    "CVE-2023-6535": "5.4.268 5.10.209 5.15.148 6.1.75 6.6.14 6.7.2 6.8",
    "CVE-2023-6536": "5.4.268 5.10.209 5.15.148 6.1.75 6.6.14 6.7.2 6.8",
    "CVE-2023-52454": "5.4.268 5.10.209 5.15.148 6.1.75 6.6.14 6.7.2 6.8",
    "CVE-2023-52513": "5.4.258 5.10.198 5.15.135 6.1.57 6.5.7 6.6",
    "CVE-2024-40992": "6.6.36 6.9.7 6.10",
    "CVE-2024-47408": "5.10.271 5.15.176 6.1.122 6.6.68 6.12.7 6.13",
    "CVE-2024-49568": "5.10.271 5.15.222 6.1.189 6.6.68 6.12.7 6.13",
    "CVE-2024-49571": "5.10.233 5.15.176 6.1.122 6.6.68 6.12.7 6.13",
    "CVE-2024-50062": "5.15.168 6.1.113 6.6.57 6.11.4 6.12",
    "CVE-2024-53151": "5.15.174 6.1.120 6.6.64 6.11.11 6.12.2 6.13",
    "CVE-2024-57791": "5.10.233 5.15.176 6.1.122 6.6.68 6.12.7 6.13",
    "CVE-2025-21927": "6.1.191 6.6.160 6.12.19 6.13.7 6.14",
    "CVE-2025-38264": "6.1.194 6.6.160 6.12.36 6.15.5 6.16",
    "CVE-2025-39933": "6.1.191 6.6.160 6.12.114 6.16.9 6.17",
    "CVE-2025-39942": "6.1.154 6.6.108 6.12.49 6.16.9 6.17",
    "CVE-2025-39943": "5.15.194 6.1.154 6.6.108 6.12.49 6.16.9 6.17",
    "CVE-2025-68811": "6.12.64 6.18.3 6.19",
    "CVE-2025-71068": "5.15.198 6.1.191 6.6.120 6.12.64 6.18.3 6.19",
    "CVE-2026-4652": "FreeBSD 15.0-RELEASE-p5",
    "CVE-2026-22998": "5.10.249 5.15.199 6.1.162 6.6.122 6.12.67 6.18.7 6.19",
    "CVE-2026-23112": "5.10.253 5.15.200 6.1.163 6.6.124 6.12.70 6.18.10 6.19",
    "CVE-2026-23242": "5.10.252 5.15.202 6.1.165 6.6.128 6.12.75 6.18.14 6.19.4 7.0",
    "CVE-2026-43185": "6.1.191 6.6.160 6.12.114 6.18.16 6.19.6 7.0",
    "CVE-2026-45898": "6.12.75 6.18.14 6.19.4 7.0",
    "CVE-2026-46027": "5.10.258 5.15.209 6.1.175 6.6.140 6.12.86 6.18.27 7.0.4 7.1",
    "CVE-2026-46043": "5.10.258 5.15.209 6.1.175 6.6.140 6.12.86 6.18.27 7.0.4 7.1",
    "CVE-2026-46114": "6.6.140 6.12.88 6.18.30 7.0.7 7.1",
    "CVE-2026-46133": "5.10.258 5.15.209 6.1.175 6.6.140 6.12.88 6.18.30 7.0.7 7.1",
    "CVE-2026-46135": "5.10.261 5.15.212 6.1.178 6.6.144 6.12.88 6.18.30 7.0.7 7.1",
    "CVE-2026-52989": "6.1.175 6.6.141 6.12.91 6.18.33 7.0.10 7.1",
    "CVE-2026-53176": "5.10.259 5.15.210 6.1.176 6.6.143 6.12.94 6.18.36 7.0.13 7.1",
    "CVE-2026-53186": "5.10.259 5.15.210 6.1.176 6.6.143 6.12.94 6.18.36 7.0.13 7.1",
    "CVE-2026-63889": "5.15.210 6.1.176 6.6.143 6.12.93 6.18.35 7.0.12 7.1",
    "CVE-2026-63890": "5.10.259 5.15.210 6.1.176 6.6.143 6.12.93 6.18.35 7.0.12 7.1",
    "CVE-2026-64102": "5.10.258 5.15.209 6.1.175 6.6.142 6.12.92 6.18.34 7.0.11 7.1",
    "CVE-2026-64268": "5.10.261 5.15.212 6.1.178 6.6.145 6.12.96 6.18.39 7.1.4 7.2",
    "CVE-2026-64269": "5.10.266 5.15.212 6.1.178 6.6.145 6.12.96 6.18.39 7.1.4 7.2",
    "CVE-2026-64319": "6.1.191 6.6.145 6.12.96 6.18.39 7.1.4 7.2",
    "CVE-2026-64320": "6.1.191 6.6.160 6.12.96 6.18.39 7.1.4 7.2",
    "CVE-2026-64534": "5.10.261 5.15.212 6.1.178 6.6.145 6.12.97 6.18.40 7.1",
    "CVE-2026-64535": "5.10.265 5.15.216 6.1.178 6.6.145 6.12.97 6.18.40 7.1",
    "CVE-2026-72129": "5.10.261 5.15.212 6.1.178 6.6.145 6.12.97 6.18.40 7.1.5 7.2",
    "CVE-2026-72130": "6.1.191 6.6.160 6.12.101 6.18.40 7.1.5 7.2",
    "CVE-2026-72464": "6.1.178 6.6.145 6.12.97 6.18.40 7.1.5 7.2",
    "CVE-2026-72466": "5.15.212 6.1.178 6.6.145 6.12.97 6.18.40 7.1.5 7.2",
    "CVE-2026-74345": "6.1.191 6.6.160 6.12.97 6.18.40 7.1.5 7.2",
    "CVE-2026-74394": "5.10.261 5.15.212 6.1.178 6.6.145 6.12.97 6.18.40 7.1.5 7.2",
    "CVE-2026-80788": "5.10.267 5.15.218 6.1.185 6.6.154 6.12.106 6.18.47 7.1.11 7.2.1 7.3",
    "CVE-2026-80789": "5.10.269 5.15.220 6.1.187 6.6.156 6.12.106 6.18.47 7.1.11 7.2.1 7.3",
    "CVE-2026-80813": "6.18.47 7.1.11 7.2.1 7.3",
    "CVE-2026-80985": "6.18.50 7.2.4 7.3",
    "CVE-2026-80986": "6.18.50 7.2.4 7.3",
    "CVE-2026-89480": "5.10.273 5.15.221 6.1.188 6.6.157 6.12.109 6.18.50 7.2.4 7.3",
    "CVE-2026-89481": "5.10.273 5.15.224 6.1.188 6.6.157 6.12.109 6.18.50 7.2.4 7.3",
    "CVE-2026-89482": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.109 6.18.50 7.2.4 7.3",
    "CVE-2026-89526": "6.1.191 6.6.160 6.12.109 6.18.50 7.2.4 7.3",
    "CVE-2026-89528": "6.1.191 6.6.160 6.12.114 6.18.51 7.2.4 7.3",
    "CVE-2026-89529": "7.2.4 7.3",
    "CVE-2026-89530": "6.1.191 6.6.160 6.12.109 6.18.50 7.2.4 7.3",
    "CVE-2026-89533": "5.15.221 6.1.188 6.6.157 6.12.109 6.18.50 7.2.4 7.3",
    "CVE-2026-89968": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.110 6.18.51 7.2.5 7.3",
    "CVE-2026-89969": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.110 6.18.51 7.2.5 7.3",
    "CVE-2026-89973": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.110 6.18.51 7.2.5 7.3",
    "CVE-2026-90228": "5.15.221 6.1.188 6.6.157 6.12.110 6.18.52 7.2.6 7.3",
    "CVE-2026-90230": "6.6.157 6.12.110 6.18.52 7.2.6 7.3",
    "CVE-2026-90307": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.110 6.18.52 7.2.6 7.3",
    "CVE-2026-90413": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.110 6.18.52 7.2.6 7.3",
    "CVE-2026-90414": "5.10.270 5.15.221 6.1.188 6.6.157 6.12.110 6.18.52 7.2.6 7.3",
    "CVE-2026-93228": "6.1.191 6.6.160 6.12.111 6.18.50 7.2.4 7.3",
    "CVE-2026-97413": "5.15.222 6.1.189 6.6.158 6.12.111 6.18.53 7.2",
    "CVE-2026-97433": "6.18.53 7.2",
    "CVE-2026-98257": "5.10.271 5.15.222 6.1.189 6.6.158 6.12.112 6.18.54 7.2.8 7.3",
    "CVE-2026-98323": "5.10.271 5.15.222 6.1.189 6.6.158 6.12.112 6.18.54 7.2.8 7.3",
    "CVE-2026-98358": "5.10.271 5.15.222 6.1.189 6.6.158 6.12.112 6.18.54 7.2.8 7.3",
    "CVE-2026-98365": "6.6.158 6.12.112 6.18.54 7.2.8 7.3",
    "CVE-2026-98725": "6.1.191 6.6.160 6.12.113 6.18.56 7.2.10 7.3",
    "CVE-2026-99166": "5.10.273 5.15.224 6.1.191 6.6.161 6.12.115 6.18.59 7.2.13 7.3",
    "CVE-2026-99302": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.117 6.18.63 7.3.4 7.4",
    "CVE-2026-99388": "5.15.226 6.1.193 6.6.163 6.12.117 6.18.61 7.3.2 7.4",
    "CVE-2026-99563": "7.2.15 7.3.2 7.4",
    "CVE-2026-99675": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.119 6.18.64 7.3.5 7.4",
    "CVE-2026-99851": "6.1.193 6.6.163 6.12.117 6.18.63 7.3.4 7.4",
    "CVE-2026-99858": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.118 6.18.64 7.3.4 7.4",
    "CVE-2026-100051": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.118 6.18.64 7.3.4 7.4",
    "CVE-2026-100099": "6.18.63 7.3.4 7.4",
    "CVE-2026-100100": "6.18.63 7.3.4 7.4",
    "CVE-2026-138816": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.117 6.18.63 7.3.4 7.4",
    "CVE-2026-139113": "6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139114": "5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139149": "5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139155": "6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139231": "7.3.6 7.4",
    "CVE-2026-139288": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139401": "6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139573": "5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139574": "5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-139581": "5.10.275 5.15.226 6.1.193 6.6.163 6.12.119 6.18.65 7.3.6 7.4",
    "CVE-2026-143284": "5.15.227 6.1.194 6.6.164 6.12.120 6.18.66 7.3.7 7.4",
    "CVE-2026-143285": "5.15.227 6.1.194 6.6.164 6.12.120 6.18.66 7.3.7 7.4",
    "CVE-2026-143551": "6.1.194 6.6.164 6.12.121 6.18.67 7.3.8 7.4",
    "CVE-2026-143552": "6.1.194 6.6.164 6.12.121 6.18.67 7.3.8 7.4",
    "CVE-2026-143553": "6.1.194 6.6.164 6.12.121 6.18.67 7.3.8 7.4",
    "CVE-2026-146045": "6.18.68 7.3.9 7.4",
    "CVE-2026-146326": "6.1.196 6.6.166 6.12.123 6.18.69 7.3.10 7.4",
}
FIXED_NOTE = ("Linux versions are upstream stable releases; distro and vendor kernels (RHEL, Ubuntu, Proxmox, storage appliances) backport "
              "fixes under their own version numbers: check the distro or vendor advisory")


def code_band(code):
    """Numeric band: 0 posture, 1 RDMA CVE, 2 abuse, 3 NVMe over TCP and NVMe target CVE."""
    return int(code.split("-")[1]) // 100


# ---------------------------------------------------------------- constants
U16 = struct.Struct(">H").unpack_from
U32 = struct.Struct(">I").unpack_from
U64 = struct.Struct(">Q").unpack_from
L16 = struct.Struct("<H").unpack_from
L32 = struct.Struct("<I").unpack_from
L64 = struct.Struct("<Q").unpack_from
V4MAP = b"\0" * 10 + b"\xff\xff"
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
ETH_ROCE1, ROCE2_PORT = 0x8915, 4791
ETH_FCOE, ETH_FIP = 0x8906, 0x8914
V6_EXT = (0, 43, 60, 51, 44)
NVME_PORTS = (4420, 8009)
TCP_PORTS = (4420, 8009, 20049, 5445)      # always captured; other iWARP ports are learned from their handshake
PORTS = {4420: "nvme", 8009: "nvme", 3260: "iser", 20049: "nfs", 445: "smbd", 5445: "smbd",
         18634: "rds", 16385: "rds"}       # RDS uses 18634 on IPv4 and 16385 on IPv6
MPA_REQ, MPA_REP = b"MPA ID Req Frame", b"MPA ID Rep Frame"

# RoCE opcode -> header bytes after the 12-byte BTH (matches the Linux Soft-RoCE table)
EXT = {}
for _svc in (0x00, 0x20):                                                          # RC, UC
    for _op, _n in ((0, 0), (1, 0), (2, 0), (3, 4), (4, 0), (5, 4), (6, 16), (7, 0), (8, 0), (9, 4), (10, 16), (11, 20)):
        EXT[_svc | _op] = _n
EXT.update({0x0C: 16, 0x0D: 4, 0x0E: 0, 0x0F: 4, 0x10: 4, 0x11: 4, 0x12: 12, 0x13: 28, 0x14: 28, 0x16: 4, 0x17: 4,
            0x1C: 20, 0x1D: 16, 0x64: 8, 0x65: 12,
            0x40: 12, 0x41: 12, 0x42: 12, 0x43: 16, 0x44: 12, 0x45: 16, 0x46: 28, 0x47: 12, 0x48: 12, 0x49: 16,
            0x4A: 28, 0x4B: 32, 0x4C: 28, 0x4D: 8, 0x4E: 4, 0x4F: 8, 0x50: 8, 0x51: 8, 0x52: 16, 0x53: 40, 0x54: 40})
S_FIRST, S_MID, S_LAST, S_LAST_IMM, S_ONLY, S_ONLY_IMM, S_LAST_INV, S_ONLY_INV = 0, 1, 2, 3, 4, 5, 0x16, 0x17
SENDS = frozenset(range(6)) | {0x16, 0x17}
RETH_OPS = frozenset((0x06, 0x0A, 0x0B, 0x0C, 0x26, 0x2A, 0x2B, 0x1D))
CNP = 0x81

# iWARP: RDMAP opcode -> header length including the 2-byte MPA length
FPDU_HDR = {0: 16, 1: 46, 2: 16, 3: 20, 4: 20, 5: 20, 6: 20, 7: 22}
MPA_MARKERS, MPA_CRC, MPA_REJECT, MPA_ENHANCED = 0x8000, 0x4000, 0x2000, 0x1000

# NVMe/TCP: PDU type -> (header length, sent by the host)
NPDU = {0: (128, True), 1: (128, False), 2: (24, True), 3: (24, False), 4: (72, True), 5: (24, False),
        6: (24, True), 7: (24, False), 9: (24, False)}
NVME_OPS = frozenset((0, 1, 2, 4, 5, 6, 8, 9, 0x0A, 0x0C, 0x18, 0x7F))
KATO_MAX = 4294966296
PAGE = 4096
LATE = 8            # matching messages in a row needed to label a connection whose handshake was not seen
MAX_MSG = 65536
CLC_R, CLC_D = b"\xe2\xd4\xc3\xd9", b"\xe2\xd4\xc3\xc4"      # "SMCR" and "SMCD" in EBCDIC
CLC_MAX = 652       # the largest SMC handshake message Linux can build, or keep
SMC_LLC = frozenset((1, 2, 3, 4, 6, 7, 9, 0x21, 0x22, 0x24, 0x25, 0x26, 0x27, 0x29))
RTRS_MAGIC = b"\xbd\x1b"


def ntop(b):
    if len(b) == 6:
        return b.hex(":")
    if b[:12] == V4MAP:
        return socket.inet_ntoa(b[12:])
    return socket.inet_ntop(socket.AF_INET6, b)


_C32 = []
for _i in range(256):
    for _ in range(8):
        _i = (_i >> 1) ^ (0x82F63B78 if _i & 1 else 0)
    _C32.append(_i)


def crc32c(data, crc=0):
    crc ^= 0xFFFFFFFF
    t = _C32
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


# ---------------------------------------------------------------- link and network layer
def l3_from_frame(buf, linktype):
    """(ethertype, offset) or (None, None). Skips up to two VLAN tags."""
    if linktype == 1:
        if len(buf) < 14:
            return None, None
        et, off, tags = U16(buf, 12)[0], 14, 0
        while et in VLAN_TPIDS and tags < 2:
            if len(buf) < off + 4:
                return None, None
            et = U16(buf, off + 2)[0]
            off += 4
            tags += 1
        return et, off
    if linktype == 113:
        return (U16(buf, 14)[0], 16) if len(buf) >= 16 else (None, None)
    if linktype == 276:
        return (U16(buf, 0)[0], 20) if len(buf) >= 20 else (None, None)
    if linktype in (101, 12, 14, 228, 229) and buf:
        v = buf[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else None), 0
    return None, None


class Ctx:
    """One packet, and where it came from. Findings are attributed to it."""
    __slots__ = ("t", "raw", "src", "dst", "l3", "l4", "plen", "v6", "sport", "ver", "short", "op", "pad", "dqp", "psn",
                 "data", "pay", "crc", "via", "vlan")


def parse_l3(raw, linktype):
    """-> (Ctx, protocol) with l4 offset and transport-payload length, or (None, None)."""
    et, o = l3_from_frame(raw, linktype)
    c = Ctx()
    c.raw, c.l3, c.crc, c.via = raw, o, None, ""
    n = len(raw)
    if et == 0x0800:
        if n < o + 20 or raw[o] >> 4 != 4:
            return None, None
        ihl = (raw[o] & 15) * 4
        if ihl < 20 or U16(raw, o + 6)[0] & 0x3FFF:
            return None, None
        c.v6 = False
        c.src, c.dst = V4MAP + raw[o + 12:o + 16], V4MAP + raw[o + 16:o + 20]
        tl = U16(raw, o + 2)[0]
        c.l4 = o + ihl
        c.plen = tl - ihl if tl else n - c.l4        # 0 = segmentation offload on the capturing host
        return c, raw[o + 9]
    if et == 0x86DD:
        if n < o + 40 or raw[o] >> 4 != 6:
            return None, None
        nh, u, pl = raw[o + 6], o + 40, U16(raw, o + 4)[0]
        end = u + pl if pl else n
        for _ in range(16):
            if nh not in V6_EXT:
                break
            if n < u + 8:
                return None, None
            if nh == 44:
                if U16(raw, u + 2)[0] & 0xFFF9:      # a real fragment; an atomic one carries the whole packet
                    return None, None
                nh, u = raw[u], u + 8
                continue
            nh, u = raw[u], u + ((raw[u + 1] + 2) * 4 if nh == 51 else (raw[u + 1] + 1) * 8)
        c.v6 = True
        c.src, c.dst = raw[o + 8:o + 24], raw[o + 24:o + 40]
        c.l4, c.plen = u, end - u
        return c, nh
    if et in (ETH_FCOE, ETH_FIP) and linktype == 1:
        c.v6 = None
        c.src, c.dst, c.l4, c.plen = raw[6:12], raw[:6], o, n - o
        c.vlan = tuple(U16(raw, k)[0] & 0xFFF for k in range(14, o - 2, 4))
        return c, "fcoe" if et == ETH_FCOE else "fip"
    if et == ETH_ROCE1:
        if n < o + 40 or raw[o] >> 4 != 6 or raw[o + 6] != 0x1B:
            return None, None
        c.v6 = True
        c.src, c.dst = raw[o + 8:o + 24], raw[o + 24:o + 40]
        c.l4, c.plen = o + 40, U16(raw, o + 4)[0]
        return c, "roce1"
    return None, None


def decode_roce(c, ver):
    """Fill the RoCE fields of c. False if this is not a readable RoCE packet."""
    raw = c.raw
    c.ver, c.short, c.sport = ver, False, None
    if ver == 2:
        u = c.l4
        if len(raw) < u + 8 or U16(raw, u + 2)[0] != ROCE2_PORT:
            return False
        c.sport = U16(raw, u)[0]
        c.plen = min(U16(raw, u + 4)[0], c.plen) - 8
        c.l4 = u + 8
    pl = c.plen
    c.data = d = raw[c.l4:c.l4 + max(pl, 0)]
    if pl < 12:
        c.short, c.op = True, None
        return True
    if len(d) < 12:
        return False
    c.op, c.pad = d[0], d[1] >> 4 & 3
    c.dqp, c.psn = U32(d, 4)[0] & 0xFFFFFF, U32(d, 8)[0] & 0xFFFFFF
    ext = EXT.get(c.op)
    c.pay = d[12 + ext:max(pl - 4 - c.pad, 0)] if ext is not None else None
    return True


def icrc_ok(c):
    """RoCE invariant CRC, with the fields routers may change masked to ones. None = cannot be checked."""
    r, o, d = c.raw, c.l3, c.data
    if c.plen < 16 or len(d) < c.plen:
        return None
    h = bytearray(r[o:c.l4])
    if c.v6:
        h[0] |= 0x0F
        h[1] = h[2] = h[3] = h[7] = 0xFF
        if c.ver == 2:
            h[-2] = h[-1] = 0xFF
    else:
        h[1] = h[8] = h[10] = h[11] = 0xFF
        h[-2] = h[-1] = 0xFF
    b = bytearray(d[:c.plen - 4])
    b[4] = 0xFF
    v = zlib.crc32(bytes(b), zlib.crc32(bytes(h), zlib.crc32(b"\xff" * 8)))
    return v.to_bytes(4, "little") == d[c.plen - 4:c.plen]


# ---------------------------------------------------------------- service recognition without a handshake
def guess(m):
    """(service, direction) from one whole message, or None."""
    n = len(m)
    if n == 44 and (m[0] == 0xFE and m[1] == 44 and m[8:10] == m[16:18] == b"\0\0" and not any(m[26:]) or
                    m[0] in SMC_LLC and m[1:3] in (b"\x2c\0", b"\0\x2c")):
        return "smc", "c2s"
    if n >= 48 and sum(struct.unpack(">24H", m[:48])) % 0xFFFF == 0 and any(m[:48]) and n <= 48 + U32(m, 16)[0] and m[25] <= 128:
        return "rds", "c2s"
    if n >= 28 and m[4:8] == b"\0\0\0\1" and U32(m, 12)[0] <= 1 and 0 < U32(m, 8)[0] <= 4096:
        o = 16
        try:
            while U32(m, o)[0] == 1:
                o += 24
            o += 4
            while U32(m, o)[0] == 1:
                o += 8 + 16 * U32(m, o + 4)[0]
            o += 4
            o += 8 + 16 * U32(m, o + 4)[0] if U32(m, o)[0] == 1 else 4
            if o == n:
                return "nfs", "c2s" if U32(m, 12)[0] and U32(m, 16)[0] else "s2c"
            t = U32(m, o + 4)[0]
            if m[o:o + 4] == m[:4] and t in (0, 1):
                return "nfs", ("c2s", "s2c")[t]
        except struct.error:
            return None
        return None
    if n >= 76 and m[0] & 0xF3 == 0x10 and m[1:4] == b"\0\0\0" and m[28] & 0xBF in (
            0, 1, 2, 4, 5, 6, 0x10, 0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x31, 0x32, 0x3F):
        return "iser", "s2c" if m[28] & 0x20 else "c2s"
    if n >= 64 and m[1] & 0xC0 == 0x40 and m[39] in (0x01, 0x40, 0x4F) and m[0] in NVME_OPS and (n == 64 or m[39] == 1):
        return "nvme", "c2s"
    if n >= 48 and m[0] == 2 and m[2:5] == b"\0\0\0" and m[5] in (0, 1, 2, 0x10, 0x20, 0x30) and m[16:20] == b"\0" * 4:
        return "srp", "c2s"
    if n >= 36 and m[0] == 0xC1 and m[2:4] == b"\0\0" and m[16:18] == b"\0\0":
        return "srp", "s2c"
    if n >= 24 + 64 and L32(m, 12)[0] == 24 and m[24:28] == b"\xfeSMB":
        return "smbd", "s2c" if m[24 + 16] & 1 else "c2s"
    return None


def rnbd_bits(m, imm):
    """Upper bound for the buffer-number split, from one ordinary RNBD disk request. None = not one."""
    n = len(m)
    h = n - 24 if n == 56 else n - 4
    if n < 36 or imm >> 28 or L32(m, h)[0] != (0x200003 if n == 56 else 0x200002) or m[h - 32:h - 30] != b"\x04\0":
        return None
    size = L32(m, h - 12)[0]
    if not size or n == 56 and L32(m, n - 4)[0] != size:
        return None
    return next((b for b in range(27, 12, -1) if imm & (1 << b) - 1 == size + 32), None)


def sniff(m):
    """Service on an unknown port from its first message. Strict: a wrong label is worse than none."""
    if len(m) in (64, 1088) and m[0] == 0x7F and m[4] == 1 and m[1] & 0xC0 == 0x40 and m[39] in (0x01, 0x40, 0x4F):
        return "nvme"
    if len(m) >= 76 and m[0] & 0xF3 == 0x10 and m[1:4] == b"\0\0\0" and m[28] & 0xBF == 3:
        return "iser"
    if len(m) == 20 and m[:6] == b"\0\x01\0\x01\0\0":
        return "smbd"
    return None


def nfs_want(m, o):
    """Largest read size the NFS call at offset o asks for, or None."""
    def opaque(p):
        return p + 4 + (U32(m, p)[0] + 3 & ~3)
    try:
        if U32(m, o + 4)[0] != 0 or U32(m, o + 12)[0] != 100003:
            return None
        v, proc = U32(m, o + 16)[0], U32(m, o + 20)[0]
        o = opaque(opaque(o + 28) + 4)
        if v == 3:
            k = {6: 8, 16: 16, 17: 20}.get(proc)
            return U32(m, opaque(o) + k)[0] if k else None
        if v != 4 or proc != 1:
            return None
        o = opaque(o)
        n = U32(m, o + 4)[0]
        o += 8
        want = 0
        for _ in range(min(n, 32)):
            k = U32(m, o)[0]
            o += 4
            if k == 53:
                o += 32
            elif k == 22:
                o = opaque(o)
            elif k == 24:
                pass
            elif k == 9:
                o += 4 + 4 * U32(m, o)[0]
            elif k in (25, 68):
                want += U32(m, o + 24)[0]
                o += 28
            elif k == 26:
                want += U32(m, o + 20)[0]
                o += 24
                o += 4 + 4 * U32(m, o)[0]
            else:
                break
        return want
    except struct.error:
        return None


def nfs_range_underflow(call, chunks, order):
    """svc_rdma_read_chunk_range() before its fix: True if an unsigned length underflows."""
    st = [0]

    def one(off, length):
        for sl in call:
            if off > sl:
                off -= sl
                continue
            x = min(length, sl) - off
            if x < 0:
                return True
            st[0] += x
            length -= x
            off = 0
        return False
    start, ln = 0, order[0]
    if one(0, ln):
        return True
    for i, pos in enumerate(order):
        st[0] += chunks[pos]
        if i + 1 == len(order):
            break
        start += ln
        ln = order[i + 1] - st[0]
        if ln < 0:
            return False
        if one(start, ln):
            return True
    start += ln
    return start <= sum(call) and one(start, sum(call) - start)


# ---------------------------------------------------------------- state
class Conn:
    """One service connection, over RoCE, iWARP or plain TCP."""

    def __init__(self):
        self.svc = self.port = self.cli = self.srv = self.cqp = self.sqp = None
        self.req = self.rep = b""
        self.login, self.chap, self.neg, self.hs, self.tried, self.late = True, False, False, False, False, False
        self.cid, self.itt, self.logkeys, self.said = OrderedDict(), OrderedDict(), set(), set()
        self.numrec = self.immoff = self.inline = self.dreq = self.qid = self.connect = None
        self.t0, self.mtu, self.tcp = 0.0, 1024, False
        # NVMe authentication
        self.areq = self.aok = False
        self.asend, self.negs, self.step = 0, deque(), None
        self.srvt = 0.0                      # last message from the server
        self.nfs = set()                     # NFS versions the client has used
        self.fraglim = {"c2s": None, "s2c": None}   # SMB Direct: largest message each direction may carry
        self.cntlid = None                   # NVMe controller this admin queue opened
        self.clean = True                    # nothing lost since the connection opened
        self.path, self.cidn, self.bits = None, 0, 27     # RTRS: its path, its number, bits of a buffer offset (at most)
        self.psn = None                      # the packet number the client expects the server to start with


class Path:
    """One RTRS path: the group of RoCE connections that share a set of server buffers."""

    def __init__(self, num, group):
        self.num, self.seen, self.group = num, set(), group
        self.depth, self.chunk, self.bits, self.per, self.base = 0, None, 27, 0, None
        self.info = self.rsp = False

    def forget(self):
        """Packets were missed: what was opened and closed is no longer known."""
        self.group[0].clear()
        self.group[1].clear()


class Flow:
    """One direction of a RoCE connection."""
    __slots__ = ("conn", "dir", "next", "buf", "g", "gn", "w", "done")

    def __init__(self, conn, d):
        self.conn, self.dir, self.next, self.buf, self.g, self.gn = conn, d, None, None, None, 0
        self.w = self.done = None                                            # RTRS: the write in progress, the last one read


class Side:
    """One direction of a TCP connection."""

    def __init__(self):
        self.next = None                     # next byte expected
        self.buf = bytearray()
        self.skip = 0                        # bytes of bulk payload to pass over without buffering
        self.synced = False
        self.maxseg = 0
        self.ack = self.hack = 0             # the peer bytes acknowledged by the segment that started buf
        self.fin = False
        self.sent = self.run = 0             # payload bytes; frames read since the stream was joined
        self.g, self.gn = None, 0            # late-join service guess
        self.msg = None                      # iWARP SEND being reassembled
        self.pos = 0                         # iWARP stream offset, for markers
        self.end = self.first = 0
        self.check = self.flow = None
        self.markers = False


class Tcp:
    """One TCP connection that carries iWARP or NVMe/TCP."""

    def __init__(self, cli, srv, t):
        self.cli, self.srv = cli, srv        # (address, port)
        self.c2s, self.s2c = Side(), Side()
        self.t0 = self.last = t
        self.mode = None                     # None, "nvme", "mpa", "iwarp", "off"
        self.hold = []
        self.conn = Conn()
        self.conn.tcp = True
        self.syn = False
        self.isn = None                      # the client's first sequence number
        self.hd = self.dd = False            # NVMe/TCP digests
        self.ic = False
        self.r2t = OrderedDict()
        self.maxr2t = 1                      # requests for data the host allows at once, per command
        self.reads = deque()                 # iWARP Read Requests by the client, then by the server
        self.reads2 = deque()
        self.flags = None                    # MPA request flags
        self.p2p = False
        self.useful = self.closed = False
        self.p = self.key = None
        self.want = 0


def sdiff(a, b):
    """a - b in TCP sequence space, signed."""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def lru(d, k, v, cap):
    d[k] = v
    if len(d) > cap:
        d.popitem(last=False)


BEHAVIOUR = frozenset(("RDMA-153", "RDMA-170", "RDMA-175", "RDMA-177", "RDMA-179", "RDMA-201", "RDMA-202", "RDMA-203", "RDMA-205", "RDMA-206",
                       "RDMA-207", "RDMA-306",
                       "RDMA-308", "RDMA-326", "RDMA-331", "RDMA-332", "RDMA-335"))


class Cmd:
    """An NVMe command waiting for its completion."""
    __slots__ = ("op", "dir", "len", "got", "data", "sqe", "key", "inline", "nqn", "open", "ctl")

    def __init__(self, m):
        self.op, self.sqe, self.key, self.got, self.data, self.nqn = m[0], m[:64], None, 0, None, None
        self.dir = (m[4] if m[0] == 0x7F else m[0]) & 3          # 1 host to target, 2 target to host, 0 none
        self.len = L32(m, 32)[0]
        self.inline = m[39] == 0x01
        self.open, self.ctl = 0, None                            # requests for data not answered yet; controller asked for


def log_page(c, m, page):
    """Is this a Get Log Page for that page? On an I/O queue opcode 2 is Read, and the same byte is part of a block number."""
    return m[0] == 0x02 and m[40] == page and (c.qid == 0 or c.qid is None and L32(m, 4)[0] in (0, 0xFFFFFFFF))


# ---------------------------------------------------------------- engine
class Engine:
    def __init__(self, cooldown=60.0, max_read=4 << 20, max_xfer=32 << 20, smbd_fails=5, churn=50, silence=10.0,
                 digest_budget=1 << 20, verify=True, max_conns=16384,
                 max_buffer=64 << 20):
        self.cooldown, self.max_read, self.max_xfer = cooldown, max_read, max_xfer
        self.smbd_fails, self.churn, self.silence = smbd_fails, churn, silence
        self.digest_budget, self.verify, self.max_conns = digest_budget, verify, max_conns
        self.max_buffer, self._trim_t = max_buffer, 0.0
        self.findings = []
        self.stats = {}
        self.mpa_ports = set()               # iWARP server ports learned from handshakes
        self._last, self._exposure = OrderedDict(), set()
        self._pend, self._flows, self._tcp = OrderedDict(), OrderedDict(), OrderedDict()
        self._win = OrderedDict()
        self._waits = []
        self._els, self._fcfs, self._fipseen = OrderedDict(), OrderedDict(), OrderedDict()
        self._cleared, self._wwn, self._oldmac = OrderedDict(), OrderedDict(), OrderedDict()
        self._adm, self._ctype, self._ctl = OrderedDict(), OrderedDict(), OrderedDict()
        self._clcs, self._paths, self._groups = OrderedDict(), OrderedDict(), OrderedDict()
        self._bucket, self._bucket_t, self._tick_t = float(digest_budget), None, 0.0

    # ------------------------------------------------------------ emit
    def _n(self, k):
        self.stats[k] = self.stats.get(k, 0) + 1

    def hit(self, p, code, why, src=None, dst=None):
        sev, klass, cve, title = REGISTRY[code]
        src, dst = src or p.src, dst or p.dst
        k = (code, src, dst)
        if klass == E:
            if k in self._exposure:
                return
            self._exposure.add(k)
        else:
            last = self._last.get(k)
            if last is not None and p.t - last < self.cooldown:
                return
            lru(self._last, k, p.t, 65536)
        conf = "behavioural" if code in BEHAVIOUR else "observed" if klass == E else "confirmed-shape"
        ev = {"detail": why, "transport": p.via}
        if p.via.startswith("RoCE") and self.verify and not p.short:
            ok = icrc_ok(p)
            ev["icrc"] = "ok" if ok else "bad" if ok is False else "not-checked"
            if ok is False and klass == A:
                conf = "bad-checksum"        # a receiver that checks first drops it
        elif p.crc is not None:
            ev["crc32c" if p.via != "FCoE" else "fc_crc"] = "ok" if p.crc else "bad"
            if p.via == "FCoE" and not p.crc:
                conf = "bad-checksum"
        cves = cve.split()
        self.findings.append({
            "module": MODULE, "version": VERSION, "code": code, "severity": sev, "class": klass, "cve": cve,
            "title": title, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(p.t)),
            "src": ntop(src), "dst": ntop(dst), "confidence": conf,
            "fixed_in": "; ".join("%s: %s" % (x, FIXED[x]) if len(cves) > 1 else FIXED[x] for x in cves),
            "fixed_in_note": FIXED_NOTE if cves else "", "evidence": ev})

    def burst(self, kind, key, t, win, n):
        """True when the n-th event inside win seconds arrives."""
        q = self._win.setdefault((kind, key), deque())
        q.append(t)
        while q and t - q[0] > win:
            q.popleft()
        if len(q) > n:
            q.popleft()
        if len(self._win) > 65536:
            self._win.popitem(last=False)
        return len(q) >= n

    # ------------------------------------------------------------ dispatch
    def process(self, frame, ts, linktype=1):
        start = len(self.findings)
        if ts - self._tick_t >= 0.5 or ts < self._tick_t:
            self._tick(ts)
        try:
            self._dispatch(frame, ts, linktype)
        except (struct.error, IndexError):                                   # a shape no reader expected: count it, go on
            self._n("unreadable")
        return self.findings[start:]

    def _dispatch(self, frame, ts, linktype):
        p, proto = parse_l3(frame, linktype)
        if p is not None:
            p.t = ts
            if proto == 6:
                self._tcp_in(p)
            elif proto == 17:
                if decode_roce(p, 2):
                    p.via = "RoCEv2"
                    self._roce(p)
            elif proto == "fip":
                p.via = "FIP"
                if p.vlan not in self._fipseen:
                    lru(self._fipseen, p.vlan, ts, 4096)
                self._fip(p)
            elif proto == "fcoe":
                p.via = "FCoE"
                self._fcoe(p)
            elif proto == "roce1" and decode_roce(p, 1):
                p.via = "RoCEv1"
                self._roce(p)

    def tick(self, ts):
        """Run timers when no traffic arrives. Returns new findings."""
        start = len(self.findings)
        self._tick(ts)
        return self.findings[start:]

    def finish(self, ts):
        """End of a capture file: read what was still waiting for a missing packet."""
        start = len(self.findings)
        for t in list(self._tcp.values()):
            self._drain(t, ts + 10)
        return self.findings[start:]

    def _tick(self, ts):
        self._tick_t = ts
        if abs(ts - self._trim_t) >= 2:
            self._trim_t = ts
            self._trim()
        if self._waits and ts >= self._waits[0][0]:
            due = [w for w in self._waits if ts >= w[0]]
            self._waits = [w for w in self._waits if ts < w[0]]
            for _, fn in due:
                fn()

    def _trim(self):
        """Cap the bytes held for half-read messages: drop the connections idle longest."""
        size = {}
        for k, t in self._tcp.items():
            n = sum(len(x.buf) + len(x.msg or b"") for x in (t.c2s, t.s2c)) + sum(len(g[0].raw) for g in t.hold)
            if n:
                size[(0, k)] = n
        for k, f in self._flows.items():
            if f.buf:
                size[(1, k)] = len(f.buf)
        total = sum(size.values())
        for (kind, k), n in size.items():
            if total <= self.max_buffer:
                break
            (self._flows if kind else self._tcp).pop(k, None)
            total -= n
            self._n("evicted")

    def _later(self, t, fn):
        if len(self._waits) < 10000:
            self._waits.append((t, fn))
            self._waits.sort(key=lambda w: w[0])

    # ------------------------------------------------------------ RoCE packets
    def _roce(self, p):
        self._n("roce%d" % p.ver)
        v2 = p.ver == 2
        if p.short:
            if p.v6 and v2:
                self.hit(p, "RDMA-104", "%d-byte datagram, a transport header needs 12" % p.plen)
            return
        if not v2:
            self.hit(p, "RDMA-001", "RoCEv1 packet", dst=p.src)
        ext = EXT.get(p.op)
        if ext is None:
            if v2 and p.op != CNP:
                if p.op < 0xA0 or 0xB8 <= p.op < 0xC0:
                    self.hit(p, "RDMA-103", "undefined opcode %#x to QP %#x" % (p.op, p.dqp))
                elif p.dqp == 0xFFFFFF:
                    self.hit(p, "RDMA-103", "opcode %#x to the multicast QP" % p.op)
            return
        if p.plen < 12 + ext + p.pad + 4:
            if v2:
                self.hit(p, "RDMA-102", "opcode %#x in %d bytes, needs %d" % (p.op, p.plen, 12 + ext + p.pad + 4))
            return
        d = p.data
        if p.op in RETH_OPS:
            if len(d) < 28:
                return
            va, ln = U64(d, 12)[0], U32(d, 24)[0]
            if v2 and va + ln >= 1 << 64:
                self.hit(p, "RDMA-101", "address %#x + length %#x wraps" % (va, ln))
            if p.op == 0x1D and v2 and (ln != 8 or p.plen - 32 - p.pad != 8 or p.pad):
                self.hit(p, "RDMA-105", "atomic write of %d bytes, %d carried" % (ln, p.plen - 32 - p.pad))
        elif p.op in (0x13, 0x14) and len(d) >= 20:
            va = U64(d, 12)[0]
            if v2 and va + 8 >= 1 << 64:
                self.hit(p, "RDMA-101", "atomic at %#x wraps" % va)
        if p.op == 0x64 and p.dqp == 1:
            n = p.plen - 24 - p.pad
            if v2 and n > 256:
                self.hit(p, "RDMA-106", "%d bytes to the management queue, its receive buffers hold 256" % n)
            self._cm(p)
            return
        if p.op == 0x11 and len(d) > 12 and d[12] & 0x7F == 0x62 and self.burst("nak", (p.src, p.dst), p.t, 60, 3):
            self.hit(p, "RDMA-201", "3 remote access errors in 60 s between the same two hosts", p.dst, p.src)
        k = (p.dst, p.dqp)
        f = self._flows.get(k)
        if f is None and p.op in SENDS and p.dqp > 1:
            f = Flow(Conn(), None)
            f.conn.login, f.conn.late, f.conn.clean = False, True, False
            lru(self._flows, k, f, 65536)
        elif p.op in (0x09, 0x0B) and p.dqp > 1 and (f is None or f.conn.svc is None):
            f = self._rtrs_late(p, k, f)
        if f:
            self._flows.move_to_end(k)                                       # least recently used goes first
            self._flow(p, f)

    def _cm(self, p):
        """Connection manager messages on QP1."""
        m = p.pay
        if len(m) < 256 or m[1] != 7:
            return
        at, b = U16(m, 16)[0], m[24:]
        if at == 0x10:                                                       # connection request
            k = (p.src, p.dst, b[0:4])
            if k in self._pend:
                return
            c = Conn()
            c.cli, c.srv, c.t0, c.cqp = p.src, p.dst, p.t, U32(b, 31)[0] & 0xFFFFFF
            c.mtu = 128 << max(1, min(5, b[50] >> 4))
            pd, sid = b[140:232], b[8:16]
            if sid[:6] == b"\0\0\0\0\x01\x06":
                c.port, pd = U16(sid, 6)[0], pd[36:]
            c.req, c.svc = pd, PORTS.get(c.port)
            if len(pd) >= 56 and pd[2:4] == RTRS_MAGIC and pd[5] == 2:
                self._rtrs_req(c, pd)
                c.psn = U32(b, 43)[0] & 0xFFFFFF
            lru(self._pend, k, c, self.max_conns)
            if b[56:72] != p.src:
                self.hit(p, "RDMA-204", "handshake says %s, packet says %s" % (ntop(b[56:72]), ntop(p.src)))
            if c.svc == "rds":
                self._rds_version(p, c, pd)
        elif at == 0x13:                                                     # reply
            c = self._pend.get((p.dst, p.src, b[4:8]))
            if not c or c.rep:
                return
            c.sqp, c.rep, c.hs = U32(b, 11)[0] & 0xFFFFFF, b[36:232], True
            self._accepted(p, c)
            lru(self._flows, (c.srv, c.sqp), Flow(c, "c2s"), 65536)
            f = Flow(c, "s2c")
            if c.path:
                f.next = c.psn
            lru(self._flows, (c.cli, c.cqp), f, 65536)
        elif at in (0x15, 0x12):                                             # disconnect, reject
            for k in ((p.src, p.dst, b[0:4]), (p.dst, p.src, b[4:8])):
                c = self._pend.get(k)
                if not c:
                    continue
                if at == 0x15 and c.dreq is None:
                    c.dreq = (p.src, p.t)
                if at == 0x12 and p.src == c.srv and not c.hs and "rej" not in c.said:
                    c.said.add("rej")
                    self._refused(p, c)
                self._smbd_dead(p, c)
                break

    def _refused(self, p, c):
        if self.burst("rej", (c.cli, c.srv), p.t, 60, 20):
            self.hit(p, "RDMA-202", "20 refused handshakes in 60 s", c.cli, c.srv)

    def _smbd_dead(self, p, c):
        if c.svc == "smbd" and not c.neg and "dead" not in c.said:
            c.said.add("dead")
            if self.burst("smbd", (c.cli, c.srv), p.t, 3600, self.smbd_fails):
                self.hit(p, "RDMA-153", "%d connections closed before negotiating" % self.smbd_fails, c.cli, c.srv)

    def _accepted(self, p, c):
        """The server accepted; its private data identifies some services."""
        if c.rep[:1] == b"\xc0" and len(c.req) >= 56 and c.req[11] == 0 and c.rep[8:16] == c.req[0:8]:
            c.svc = "srp"
            c.immoff = U16(c.req, 48)[0] if c.req[10] & 0x80 else None
            self.hit(p, "RDMA-005", "SRP login accepted", c.srv, c.srv)
        if c.path:
            self._rtrs_rep(p, c)
        if c.svc == "rds":
            self._rds_version(p, c, c.rep)
        if c.svc == "nfs" and c.rep[:4] == b"\xf6\xab\x0e\x18" and len(c.rep) > 6:
            c.inline = (c.rep[6] + 1) << 10

    def _rds_version(self, p, c, pd):
        o = 32 if c.port == 16385 else 8                                     # the port decides the layout
        if len(pd) > o + 1 and pd[o] and (pd[o] << 8 | pd[o + 1]) < 0x0301:
            self.hit(p, "RDMA-161", "RDS version %d.%d" % (pd[o], pd[o + 1]))

    def _flow(self, p, f):
        """Rebuild messages from RC SEND packets."""
        op, c, d = p.op, f.conn, p.data
        if 0x0D <= op <= 0x12:                                               # responses use the peer's numbering
            return
        if op in (0x09, 0x0B) and c.svc == "smbd":
            self.hit(p, "RDMA-152", "RDMA Write with Immediate")
        if c.svc == "rtrs":
            self._rtrs_imm(p, c, f)
        if f.next is not None:
            gap = (p.psn - f.next) & 0xFFFFFF
            if gap >= 0x800000:                                              # retransmission
                return
            if gap:
                self._n("roce_gaps")
                c.clean = False
                c.cid.clear()
                c.itt.clear()
                f.buf = None
        if c.dreq and p.src == c.dreq[0] and p.t - c.dreq[1] > 0.25 and "fd" not in c.said:
            c.said.add("fd")
            self.hit(p, "RDMA-203", "still sending %.1f s after its disconnect request" % (p.t - c.dreq[1]))
        span = 1
        if op in RETH_OPS and op != 0x1D:
            span = max(1, -(-U32(d, 24)[0] // c.mtu))
        f.next = (p.psn + span) & 0xFFFFFF
        if op in (0x06, 0x0A) and f.dir == "s2c" and c.svc == "nvme" and c.numrec is None \
                and U32(d, 20)[0] in c.logkeys and len(p.pay) >= 16:
            c.numrec = L64(p.pay, 8)[0]
        if len(d) < p.plen and op in SENDS:                                  # truncated by the capture
            f.buf = None
            return
        if op == S_FIRST:
            f.buf = bytearray(p.pay)
            return
        if op in (S_MID, S_LAST, S_LAST_IMM, S_LAST_INV):
            if f.buf is None:
                return
            if len(f.buf) < MAX_MSG:
                f.buf += p.pay
            if op == S_MID:
                return
            msg, f.buf = bytes(f.buf), None
        elif op in (S_ONLY, S_ONLY_IMM, S_ONLY_INV):
            msg, f.buf = bytes(p.pay), None
        else:
            return
        self._deliver(p, c, f, msg, U32(d, 12)[0] if op in (S_LAST_INV, S_ONLY_INV) else None)

    # ------------------------------------------------------------ messages, whatever carried them
    def _deliver(self, p, c, f, msg, inv):
        if f.dir is None or c.svc is None and c.tried:
            self._learn(c, f, msg)
            return
        if c.svc is None:
            if f.dir != "c2s":
                return
            c.tried, c.svc = True, sniff(msg)
            if c.svc is None:
                self._learn(c, f, msg)
                return
        self._n("msg_" + c.svc)
        g = getattr(self, "_m_" + c.svc, None)
        if g and msg:
            try:
                g(p, c, f.dir, msg, inv)
            except (struct.error, IndexError):                               # shorter than a field we wanted
                self._n("short_msg")
        elif g and c.svc == "nfs" and f.dir == "s2c":
            self.hit(p, "RDMA-126", "empty reply, a header needs 16 bytes")

    def _learn(self, c, f, m):
        """Label a connection whose handshake was not seen: LATE matching messages in a row."""
        n = len(m)
        if n == 20 and m[4:6] == b"\0\0" and m[8:20] == b"\0" * 12 or \
                n >= 24 and L32(m, 12)[0] == 24 and n == 24 + L32(m, 16)[0] and m[24:28] != b"\xfeSMB":
            return                                                           # SMB Direct credit or fragment: no evidence
        g = guess(m)
        if g is None or g != f.g:
            f.g, f.gn = g, int(g is not None)
            return
        f.gn += 1
        if f.dir and g[1] != f.dir and g[0] != "rds":
            return
        if f.gn >= LATE:
            c.svc, f.dir = g[0], f.dir or g[1]
            self._n("late_%s" % g[0])

    # ------------------------------------------------------------ iSER
    def _m_iser(self, p, c, d, m, inv):
        n = len(m)
        if d == "c2s":
            if c.login:
                if n < 76:
                    self.hit(p, "RDMA-141", "login message of %d bytes, the headers need 76" % n)
                    return
                dl = int.from_bytes(m[33:36], "big")
                if dl > n - 76:
                    self.hit(p, "RDMA-142", "login declares %d data bytes, %d arrived" % (dl, n - 76))
                if b"CHAP_R=" in m[76:]:
                    c.chap = True
                return
            if m[0] & 0xF0 in (0x20, 0x30):                                  # iSER Hello
                return
            dl = int.from_bytes(m[33:36], "big") if n >= 36 else 0
            if n < 76 + dl:
                self.hit(p, "RDMA-143", "PDU declares %d data bytes, %d arrived" % (dl, max(n - 76, 0)))
                return
            if m[28] & 0x3F == 0x01:
                keys = []
                if m[0] & 8:
                    keys.append(U32(m, 4)[0])
                if m[0] & 4:
                    keys.append(U32(m, 16)[0])
                lru(c.itt, m[44:48], keys, 4096)
        elif n >= 76:
            op = m[28] & 0x3F
            if op == 0x23 and m[64] == 0 and m[29] & 0x83 == 0x83:
                c.login = False
                if not c.chap and not c.late:
                    self.hit(p, "RDMA-003", "login finished without CHAP", c.srv, c.srv)
            elif op == 0x21 and inv is not None:
                keys = c.itt.pop(m[44:48], None)
                if keys is not None and inv not in keys:
                    self.hit(p, "RDMA-144", "reply invalidates key %#x, the command gave %d keys" % (inv, len(keys)))

    # ------------------------------------------------------------ SRP
    def _m_srp(self, p, c, d, m, inv):
        n = len(m)
        if d == "c2s":
            if m[0] != 0x02 or n < 48:
                return
            off = 48 + (m[31] & ~3)
            fo, fi, cnt = m[5] >> 4, m[5] & 15, m[6] + m[7]
            if fo == 3 and n >= off + 4:
                ln = U32(m, off)[0]
                io = c.immoff if c.immoff is not None else off + 4
                if io + ln > 0xFFFFFFFF:
                    self.hit(p, "RDMA-131", "immediate length %#x + offset %d wraps" % (ln, io))
            elif 1 in (fo, fi) and n >= off + 16:
                if U32(m, off + 12)[0] == 0:
                    self.hit(p, "RDMA-132", "direct descriptor with zero length")
            elif 2 in (fo, fi) and n >= off + 20:
                nb = U32(m, off + 12)[0] // 16
                if cnt > 255:
                    self.hit(p, "RDMA-133", "%d descriptors in one command" % cnt)
                if nb and nb <= cnt and off + 20 + nb * 16 > n:
                    self.hit(p, "RDMA-134", "table of %d descriptors ends at byte %d, message is %d" % (nb, off + 20 + nb * 16, n))
                for i in range(min(nb, (n - off - 20) // 16)):
                    if U32(m, off + 20 + i * 16 + 12)[0] == 0:
                        self.hit(p, "RDMA-132", "indirect descriptor %d with zero length" % i)
                        break
        elif m[0] == 0xC1:
            if n < 36:
                self.hit(p, "RDMA-136", "response of %d bytes, needs 36" % n)
                return
            sl, rl = U32(m, 28)[0], U32(m, 32)[0]
            if m[18] & 2 and 36 + rl + sl > n:
                self.hit(p, "RDMA-135", "sense data ends at byte %d, message is %d" % (36 + rl + sl, n))
            elif m[8] & 0x80 and m[18] & 1 and rl >= 4 and n < 40:
                self.hit(p, "RDMA-136", "task response shorter than declared")
        elif m[0] == 0x81 and n < 16 or m[0] == 0x82 and n < 36:
            self.hit(p, "RDMA-136", "request %#x of %d bytes" % (m[0], n))

    # ------------------------------------------------------------ NVMe over RDMA
    def _m_nvme(self, p, c, d, m, inv):
        n = len(m)
        if d == "c2s":
            if n < 64:
                return
            cmd, ty = Cmd(m), m[39]
            off = 0
            if ty == 0x01:
                off, ln = L64(m, 24)[0], L32(m, 32)[0]
                if off + ln >= 1 << 64:
                    self.hit(p, "RDMA-111", "in-capsule offset %#x + length %#x wraps" % (off, ln))
                elif off > PAGE:
                    self.hit(p, "RDMA-112", "in-capsule offset %d is past the first page" % off)
            if ty in (0x40, 0x4F):
                cmd.key = L32(m, 35)[0]
                cmd.len = int.from_bytes(m[32:35], "little")
            lru(c.cid, m[2:4], cmd, 65536)
            if log_page(c, m, 0x70) and cmd.key is not None and L64(m, 48)[0] == 0:
                c.logkeys.add(cmd.key)
                c.logkeys.add(int.from_bytes(m[35:39], "big"))
            self._nvme_cmd(p, c, cmd, m[64 + off:] if off < n else b"")
        elif n >= 16:
            cmd = c.cid.pop(m[12:14], None)
            c.srvt = p.t
            if cmd is None:
                return
            if inv is not None and (cmd.key is None or inv != cmd.key
                                    and inv != int.from_bytes(cmd.key.to_bytes(4, "little"), "big")):
                self.hit(p, "RDMA-115", "reply invalidates key %#x, the command gave %s"
                         % (inv, "none" if cmd.key is None else "%#x" % cmd.key))
            self._nvme_done(p, c, cmd, L32(m, 0)[0], L16(m, 14)[0] >> 1)

    # ------------------------------------------------------------ NVMe commands, over any transport
    def _nvme_cmd(self, p, c, cmd, data):
        m = cmd.sqe
        op = m[0]
        if op == 0x7F:
            ft = m[4]
            if ft == 1:                                                      # Connect
                c.qid, c.connect = L16(m, 42)[0], m[2:4]
                if L16(m, 44)[0] == 0:
                    self.hit(p, "RDMA-113", "Connect for queue %d with size 0" % c.qid)
                if L32(m, 48)[0] > KATO_MAX:
                    self.hit(p, "RDMA-333", "Connect asks for a keep-alive of %d ms" % L32(m, 48)[0])
                if c.tcp and len(data) >= 512:
                    cmd.nqn = bytes(data[256:512]).split(b"\0")[0]
                    if c.qid:
                        self._io_login(p, c, cmd, L16(data, 16)[0])
            elif ft == 0:                                                    # Property Set
                ok = c.aok or not c.tcp and c.asend >= 2
                if c.qid == 0 and c.areq and c.clean and not ok and L32(m, 44)[0] == 0x14 and m[48] & 1:
                    self.hit(p, "RDMA-327", "controller enable after the target asked for authentication, %d "
                                            "authentication messages sent" % c.asend)
            elif ft == 5:
                self._auth_send(p, c, m, data)
            elif ft == 6:                                                    # Authentication Receive
                al = L32(m, 44)[0]
                first = c.step == "neg" if c.step else c.asend % 2 == 1
                need = 48 if first and c.clean else 16                       # challenge: 16 + the shortest hash
                if 0 < al < need:
                    self.hit(p, "RDMA-322", "buffer of %d bytes, the reply needs at least %d" % (al, need))
            return
        if log_page(c, m, 0x70):
            lpo = L64(m, 48)[0]
            size = 1024 * (1 + c.numrec) if c.numrec is not None else None
            if lpo and size is not None and lpo >= size or lpo >= 1 << 20:
                self.hit(p, "RDMA-114", "log offset %#x, the log is %s bytes" % (lpo, size or "an unknown number of"))
        elif op == 0x09 and c.qid == 0 and m[40] == 0x0F and L32(m, 44)[0] > KATO_MAX:
            self.hit(p, "RDMA-333", "Set Features asks for a keep-alive of %d ms" % L32(m, 44)[0])
        elif op == 0x06 and c.qid == 0 and (m[40] == 7 or m[40] == 5 and m[47] == 2):
            code = "RDMA-332" if m[40] == 7 else "RDMA-331"

            def silent(cmd=cmd, t=p.t, cid=m[2:4]):
                if c.clean and c.cid.get(cid) is cmd and c.srvt < t:
                    self.hit(p, code, "Identify CNS %#x, set %d for namespace %d, then no answer for 5 s"
                             % (m[40], m[47], L32(m, 4)[0]))
            self._later(p.t + 5, silent)

    def _io_login(self, p, c, cmd, ctl):
        """An I/O queue names the controller its admin queue opened. FreeBSD crashed on a number it did not know."""
        cmd.ctl = ctl
        if ctl >= 0xFFF0:
            self.hit(p, "RDMA-336", "I/O queue %d asks for controller %#x, a reserved number" % (c.qid, ctl))
            return

        def silent(t=p.t, q=c.qid):
            known = self._ctl.get((c.cli, c.srv))
            if c.clean and c.srvt < t and known is not None and ctl not in known:
                self.hit(p, "RDMA-336", "I/O queue %d asks for controller %d, which is not open, then no answer for 5 s" % (q, ctl), c.cli, c.srv)
        self._later(p.t + 5, silent)

    def _auth_send(self, p, c, m, data):
        tl = L32(m, 44)[0]
        c.asend += 1
        c.step = None
        if tl == 1:
            self.hit(p, "RDMA-325", "transfer length 1, the header needs 2")
            return
        if m[39] != 0x01 or len(data) < min(tl, 2) or tl < 2:               # contents not visible
            return
        d = data[:tl]
        if d[0] == 0 and d[1] == 0:                                          # negotiate
            c.step, c.aok = "neg", False
            if tl < 72 or len(d) > 11 and (d[10] > 30 or d[11] > 30):
                self.hit(p, "RDMA-323", "negotiate of %d bytes, %d hashes, %d groups"
                         % (tl, d[10] if tl > 10 else 0, d[11] if tl > 11 else 0))
            c.negs.append(p.t)
            while c.negs and p.t - c.negs[0] > 60:
                c.negs.popleft()
            if len(c.negs) >= 10:
                self.hit(p, "RDMA-326", "%d negotiations in 60 s on one connection" % len(c.negs))
                c.negs.clear()
        elif d[0] == 0 and d[1] != 0xF0:
            self.hit(p, "RDMA-324", "common message %#x, a host sends only negotiate or failure" % d[1])
        elif d[0] == 1 and d[1] == 2:                                        # reply
            c.step = "rep"
            hl, dh = (d[6] if tl > 6 else 0), (L16(d, 10)[0] if len(d) >= 12 else 0)
            if 16 + 2 * hl + dh > tl:
                self.hit(p, "RDMA-321", "reply of %d bytes declares a %d-byte hash and a %d-byte key, needing %d"
                         % (tl, hl, dh, 16 + 2 * hl + dh))

    def _nvme_done(self, p, c, cmd, result, status):
        m, op = cmd.sqe, cmd.op
        if op == 0x7F and m[4] == 1 and c.tcp and c.cli:
            if cmd.ctl is None and not status and not c.qid:                 # the controller this admin queue opened
                c.cntlid = result & 0xFFFF
                known = self._ctl.setdefault((c.cli, c.srv), {})
                known[c.cntlid] = known.get(c.cntlid, 0) + 1
                if len(self._ctl) > 4096:
                    self._ctl.popitem(last=False)
            elif cmd.ctl is not None and cmd.ctl < 0xFFF0 and status & 0x7FF == 0x182 and result & 0x1FFFF == 0x10010:
                self.hit(p, "RDMA-336", "target refused controller %d for I/O queue %d as unknown" % (cmd.ctl, c.qid), c.cli, c.srv)
        if op == 0x7F and m[4] == 1 and status == 0:
            k = (c.cli or p.dst, c.srv or p.src, cmd.nqn)
            if c.qid == 0:
                c.areq = bool(result & 0x60000)
                lru(self._adm, k, c.areq, 65536)
            elif not result & 0x60000 and self._adm.get(k) is False:
                self.hit(p, "RDMA-002", "I/O queue %d connected, and no authentication was asked for" % c.qid, k[1], k[1])
        elif op == 0x06 and c.qid == 0 and m[40] == 5 and m[47] == 2 and status:
            self.hit(p, "RDMA-331", "Identify CNS 5, set 2 for namespace %d, refused with status %#x"
                     % (L32(m, 4)[0], status), p.dst, p.src)
        d = cmd.data
        if status or not d:
            return
        if op == 0x7F and m[4] == 6 and len(d) >= 2 and d[0] == 1 and d[1] == 3:
            c.aok = True
        elif log_page(c, m, 0x70) and L64(m, 48)[0] == 0 and len(d) >= 16:
            c.numrec = L64(d, 8)[0]
        elif log_page(c, m, 0x20) and L64(m, 48)[0] == 0 and len(d) >= 8:
            self._fdp(p, d)
        elif op == 0x06 and m[40] == 1 and len(d) >= 1024:
            k = (p.src, bytes(d[768:1024]).split(b"\0")[0])
            old = self._ctype.get(k)
            if old and d[111] and d[111] != old:
                self.hit(p, "RDMA-335", "%s was controller type %d, now %d" % (k[1].decode("latin-1")[:80], old, d[111]))
            if d[111]:
                lru(self._ctype, k, d[111], 4096)

    def _fdp(self, p, d):
        num, size = L16(d, 0)[0] + 1, L32(d, 4)[0]
        if size < 16:
            self.hit(p, "RDMA-334", "log size %d, its header is 16" % size)
            return
        pos, end = 16, min(size, len(d))
        for i in range(num):
            if pos + 64 > size:
                self.hit(p, "RDMA-334", "descriptor %d of %d starts at byte %d of a %d-byte log" % (i + 1, num, pos, size))
                return
            if pos + 2 > end:                                                # the host read only the first part
                return
            ds = L16(d, pos)[0]
            if ds < 64 or pos + ds > size:
                self.hit(p, "RDMA-334", "descriptor %d has size %d at byte %d of a %d-byte log" % (i + 1, ds, pos, size))
                return
            pos += ds

    # ------------------------------------------------------------ NFS over RDMA
    def _m_nfs(self, p, c, d, m, inv):
        n = len(m)
        if d == "s2c":
            if n < 16:
                self.hit(p, "RDMA-126", "reply of %d bytes, a header needs 16" % n)
            elif U32(m, 4)[0] != 1:
                self.hit(p, "RDMA-126", "reply version %d" % U32(m, 4)[0])
            elif U32(m, 12)[0] == 0 and n < 36:
                self.hit(p, "RDMA-127", "inline reply of %d bytes, needs 36" % n)
            elif m[12:28] == b"\0" * 16 and m[28:32] == m[:4] and U32(m, 32)[0] == 0 and c.nfs == {3}:
                self.hit(p, "RDMA-120", "message type is a call, and this client uses NFSv3, which takes none")
            return
        if n < 28 or U32(m, 4)[0] != 1 or U32(m, 12)[0] not in (0, 1):
            return
        o, segs, wl, room = 16, [], 0, 0
        while U32(m, o)[0]:                                                  # Read list
            segs.append((U32(m, o + 4)[0], U32(m, o + 12)[0]))
            o += 24
        o += 4
        while U32(m, o)[0]:                                                  # Write list
            k = U32(m, o + 4)[0]
            wl += 1
            if k == 0:
                self.hit(p, "RDMA-122", "Write chunk with zero segments")
                return
            if k >= 1 << 28:
                self.hit(p, "RDMA-130", "Write chunk claims %d segments" % k)
                return
            if o + 8 + 16 * k > n:
                return
            room += sum(U32(m, o + 12 + 16 * i)[0] for i in range(k))
            o += 8 + 16 * k
        o += 4
        if U32(m, o)[0]:                                                     # Reply chunk
            k = U32(m, o + 4)[0]
            wl += 1
            if k == 0:
                self.hit(p, "RDMA-122", "Reply chunk with zero segments")
                return
            if k >= 1 << 28:
                self.hit(p, "RDMA-130", "Reply chunk claims %d segments" % k)
                return
            if o + 8 + 16 * k > n:
                return
            room += sum(U32(m, o + 12 + 16 * i)[0] for i in range(k))
            o += 8 + 16 * k
        else:
            o += 4
        if o > n:
            return
        body, tot = n - o, sum(x[1] for x in segs)
        if body >= 20 and U32(m, o + 4)[0] == 0 and U32(m, o + 12)[0] == 100003:
            c.nfs.add(U32(m, o + 16)[0])
        if tot > self.max_read:
            self.hit(p, "RDMA-123", "Read list asks for %d bytes" % tot)
            return
        call = [x[1] for x in segs if x[0] == 0]
        ch = OrderedDict()
        for pos, ln in segs:
            if pos:
                ch[pos] = ch.get(pos, 0) + ln
        base, ps = sum(call) if call else body, sorted(ch)
        if call and ps and nfs_range_underflow(call, ch, ps):
            self.hit(p, "RDMA-124", "chunk positions %s against call segments %s underflow" % (ps[:4], call[:4]))
            return
        rd = start = ln = 0
        for pos in ps:
            if pos > base and (len(ps) == 1 or call):
                self.hit(p, "RDMA-121", "chunk position %d is past the %d-byte message" % (pos, base))
                return
            if rd > pos:
                self.hit(p, "RDMA-121", "chunk at %d overlaps data up to %d" % (pos, rd))
                return
            start += ln
            ln = pos - rd
            if start + ln > base:
                self.hit(p, "RDMA-121", "inline range %d+%d is past the %d-byte message" % (start, ln, base))
                return
            rd = pos + ch[pos]
        if call:
            return
        if len(ps) > 1:
            self.hit(p, "RDMA-129", "Read chunks at positions %s" % ps[:4])
        want, lim = nfs_want(m, o), c.inline or 4096
        if wl:
            if want and want > room:
                self.hit(p, "RDMA-128", "asks for a %d-byte reply and offers %d bytes for it" % (want, room))
        else:
            if want and want > lim:
                self.hit(p, "RDMA-125", "asks for a %d-byte reply with nowhere to put it (inline limit %d)" % (want, lim))
        if body >= 28 and U32(m, o + 4)[0] == 0 and U32(m, o + 12)[0] == 100003 and U32(m, o + 24)[0] == 1:
            self.hit(p, "RDMA-004", "NFS call with AUTH_SYS", c.srv or p.dst, c.srv or p.dst)

    # ------------------------------------------------------------ SMB Direct
    def _m_smbd(self, p, c, d, m, inv):
        n = len(m)
        if d == "s2c" and n == 32 and m[:6] == b"\0\1" * 3:                  # negotiate reply; all zero if it failed
            c.fraglim["c2s"] = L32(m, 28)[0]
            return
        if (d == "s2c" or c.neg or c.late and m[:6] != b"\0\1\0\1\0\0") and 20 <= n < MAX_MSG:   # data, not a negotiate request
            left, off, ln = L32(m, 8)[0], L32(m, 12)[0], L32(m, 16)[0]
            lim, why = c.fraglim[d] or 1 << 24, None
            if off + ln > n:
                why = "%d bytes at offset %d of a %d-byte message" % (ln, off, n)
            elif left + ln > lim:
                why = "%d bytes here and %d to follow, the limit is %d" % (ln, left, lim)
            if why:
                self.hit(p, "RDMA-157" if d == "s2c" else "RDMA-155" if off + ln > n else "RDMA-156", why)
                return
        if d != "c2s":
            return
        if not c.neg and n == 20:
            c.neg = True
            c.fraglim["s2c"] = L32(m, 16)[0]
            a, b = L32(m, 8)[0], L32(m, 12)[0]
            if a >= 1 << 31 or b >= 1 << 31:
                self.hit(p, "RDMA-151", "preferred send size %#x, largest receive %#x" % (a, b))
            return
        if n < 24 + 64:
            return
        q = m[L32(m, 12)[0]:][:L32(m, 16)[0]]
        while len(q) >= 64 and q[:4] == b"\xfeSMB":
            cmd, nx, b = L16(q, 12)[0], L32(q, 20)[0], q[64:]
            if cmd in (8, 9) and len(b) >= 48:
                want = L32(b, 4)[0]
                if cmd == 9:
                    ch, co, cl = L32(b, 32)[0], L16(b, 40)[0], L16(b, 42)[0]
                    want = want or L32(b, 36)[0]
                else:
                    ch, co, cl = L32(b, 36)[0], L16(b, 44)[0], L16(b, 46)[0]
                if ch in (1, 2) and co >= 64 and cl >= 32 and co + cl <= len(q):
                    run = 0
                    for i in range(cl // 16 - 1):
                        run += L32(q, co + 16 * i + 12)[0]
                        if run > want:
                            self.hit(p, "RDMA-154", "descriptors reach %d bytes before the last one, the request is %d" % (run, want))
                            break
            if not nx:
                break
            q = q[nx:]

    # ------------------------------------------------------------ RDS
    def _m_rds(self, p, c, d, m, inv):
        if len(m) < 48 or (U16(m, 20)[0], U16(m, 22)[0]) not in ((1, 0), (0, 1)):
            return
        e, i = m[32:48], 0
        size = {1: 4, 2: 12, 3: 8, 4: 4, 5: 2, 6: 4, 8: 1}
        while i < 16 and e[i]:
            if e[i] in (5, 6):
                self.hit(p, "RDMA-162", "multipath header %d on an RDMA connection" % e[i])
                return
            i += 1 + size.get(e[i], 16)

    # ------------------------------------------------------------ FCoE and its setup protocol, FIP
    def _fip(self, p):
        """FIP: discovery of FCoE switches, fabric login, keep-alives and link clearing."""
        raw, o, v = p.raw, p.l4, p.vlan
        if len(raw) < o + 10 or raw[o] >> 4 != 1:
            return
        self._n("fip")
        op, sub = U16(raw, o + 2)[0], raw[o + 5] & 15
        pos, end, desc = o + 10, min(len(raw), o + 10 + 4 * U16(raw, o + 6)[0]), []
        while pos + 2 <= end:
            ty, n = raw[pos], raw[pos + 1] * 4
            if n == 0:
                if op == 3 and sub == 2 and ty >= 128:
                    self.hit(p, "RDMA-181", "descriptor type %d with length 0" % ty)
                break
            if pos + n > end:
                break
            desc.append((ty, raw[pos + 2:pos + n]))
            pos += n
        if op == 1 and sub == 2:
            self._fip_adv(p, v, desc)
        elif op == 3 and sub == 2:
            self._fip_clear(p, v, desc)
        elif op == 3 and sub == 1:                                           # keep-alive
            old = self._oldmac.get((v, p.src))
            if old and 1 < p.t - old[1] < 300:
                self.hit(p, "RDMA-207", "port name %s logged in from %s %.0f s ago, and this adapter is still active"
                         % (old[0].hex(":"), old[2].hex(":"), p.t - old[1]))
        elif op == 2:
            if sub == 2:                                                     # login answered
                self._forget_clear(v)
            for ty, d in desc:
                if ty == 7 and sub == 1 and len(d) >= 54 and d[26] == 4:     # fabric login request
                    self._fip_login(p, v, d[46:54])
                    break

    def _fip_adv(self, p, v, desc):
        """An FCoE switch announcing itself."""
        name = fab = vf = None
        for ty, d in desc:
            if ty == 4 and len(d) >= 10:
                name = d[2:10]
            elif ty == 5 and len(d) >= 14:
                vf, fab = U16(d, 0)[0], d[6:14]
        if name is None or fab is None:
            return
        tab = self._fcfs.get(v)
        if tab is None:
            tab = OrderedDict()
            lru(self._fcfs, v, tab, 4096)
        me = tab.get(p.src)
        if me is None or me[:3] != (name, fab, vf):
            for mac, (n2, f2, vf2, seen) in tab.items():
                if mac == p.src or p.t - seen > 60 or mac[:5] == p.src[:5]:  # neighbouring addresses: one switch, several ports
                    continue
                if n2 == name:
                    self.hit(p, "RDMA-206", "claims switch name %s, which %s already uses" % (name.hex(":"), mac.hex(":")))
                elif f2 != fab and vf2 == vf:
                    self.hit(p, "RDMA-206", "announces fabric %s on a network where %s runs fabric %s"
                             % (fab.hex(":"), mac.hex(":"), f2.hex(":")))
        lru(tab, p.src, (name, fab, vf, p.t), 64)

    def _fip_clear(self, p, v, desc):
        """Clear Virtual Link: orders hosts to drop their storage connection."""
        tab = self._fcfs.get(v) or {}
        me = tab.get(p.src)
        if me is None:
            live = [m for m, x in tab.items() if p.t - x[3] < 60]
            if live and p.t - self._fipseen.get(v, p.t) >= 30:
                self.hit(p, "RDMA-205", "sent by an address that never announced itself as a switch; the switch here is %s" % live[0].hex(":"))
            return
        for ty, d in desc:
            if ty == 4 and len(d) >= 10 and d[2:10] != me[0]:
                self.hit(p, "RDMA-205", "names switch %s, but this address belongs to %s" % (d[2:10].hex(":"), me[0].hex(":")))
            elif ty == 11 and len(d) >= 18:
                lru(self._cleared, (v, d[:6]), (p.t, p.src), 4096)

    def _forget_clear(self, v):
        """Hosts on this VLAN are logging in again, so frames to them are normal."""
        for k in [k for k in self._cleared if k[0] == v]:
            del self._cleared[k]

    def _fip_login(self, p, v, wwpn):
        self._forget_clear(v)
        now = self._wwn.get((v, wwpn))
        if now and now[0] != p.src:
            old = self._oldmac.get((v, p.src))
            if old and old[0] == wwpn and 1 < p.t - old[1] < 300:
                self.hit(p, "RDMA-207", "port name %s is being claimed in turn by %s and %s"
                         % (wwpn.hex(":"), now[0].hex(":"), p.src.hex(":")))
            lru(self._oldmac, (v, now[0]), (wwpn, p.t, p.src), 4096)
        self._oldmac.pop((v, p.src), None)
        lru(self._wwn, (v, wwpn), (p.src, p.t), 16384)

    def _fcoe(self, p):
        """One Fibre Channel frame inside Ethernet."""
        raw, o, v = p.raw, p.l4 + 14, p.vlan
        if len(raw) < o + 24 or raw[p.l4] >> 4:
            return
        self._n("fcoe")
        if len(raw) >= o + 32 and raw[-3:] == b"\0\0\0" and raw[-4] in (0x41, 0x42, 0x49, 0x50):
            p.crc = zlib.crc32(raw[o:-8]) == L32(raw, len(raw) - 8)[0]
        rctl, did, sid, sm = raw[o], raw[o + 1:o + 4], raw[o + 5:o + 8], p.src
        # a fabric-granted MAC ends in the sender's own FC address (0e:fc is a fabric, 0e:fd is host to host)
        if sm[0] == 0x0E and sm[1] in (0xFC, 0xFD) and sm[3] != 0xFF and sid != b"\0\0\0" and sm[3:] != sid:
            self.hit(p, "RDMA-208", "FC source %s from a MAC that was granted %s" % (sid.hex("."), sm[3:].hex(".")))
        c = self._cleared.get((v, p.dst))
        if c and c[1] == sm and raw[o + 8] in (1, 0x20):                     # login or name service: the host is coming back
            del self._cleared[(v, p.dst)]
        elif c and c[1] == sm and raw[o + 8] in (8, 0x28) and 0.25 < p.t - c[0] < 30:
            self.hit(p, "RDMA-205", "the switch is still serving this host %.1f s after clearing its link" % (p.t - c[0]), p.src, p.dst)
        if raw[o + 8] != 1 or raw[o + 13] or U16(raw, o + 14)[0]:            # link services only, first frame, no extra header
            return
        m, ox = raw[o + 24:], raw[o + 16:o + 18]
        if len(m) < 8:
            return
        if rctl == 0x22:
            lru(self._els, (v, sid, did, ox), (m[0], m[4] if m[0] == 0x20 else None), 16384)
            if m[0] == 0x16:
                self._fpin(p, m)
        elif rctl == 0x23:
            q = self._els.pop((v, did, sid, ox), None)
            if m[0] != 2 or q and q[0] != 0x20 or m[1] != 16 or U16(m, 2)[0] % 16 != 4 or U16(m, 2)[0] < 20:
                return                                                       # not an accepted process login
            ty, want = m[4], q[1] if q else 0x28                             # request not seen: allow NVMe, a real type
            if ty > 8 and ty != want and m[6] & 15 == 1:
                self.hit(p, "RDMA-182", "service type %#x accepted%s" % (ty, ", %#x was asked for" % q[1] if q else ""))

    def _fpin(self, p, m):
        """Fabric Performance Impact Notification: a list of descriptors, two of which carry a list of port names."""
        pos, end = 8, 8 + U32(m, 4)[0]
        while pos + 8 <= min(end, len(m)):
            tag, n = U32(m, pos)[0], U32(m, pos + 4)[0]
            at = {0x20001: 36, 0x20003: 32}.get(tag)
            if at and n + 8 >= at + 4 and pos + at + 4 <= len(m):
                cnt = U32(m, pos + at)[0]
                if cnt > (n + 8 - at - 4) // 8:
                    self.hit(p, "RDMA-183", "notice lists %d port names in room for %d" % (cnt, (n + 4 - at) // 8))
                    return
            pos += 8 + (n + 3 & ~3)

    # ------------------------------------------------------------ SMC-R
    def _clc(self, p, a, b, seq, m):
        """The SMC handshake, carried on the application's own TCP connection. One segment holds a whole message."""
        if len(m) < 8 or not 1 <= m[4] <= 4 or m[7] < 0x10:
            return
        kind, ln, v2, tv2, tv1 = m[4], U16(m, 5)[0], m[7] >= 0x20, m[7] >> 2 & 3, m[7] & 3
        self._n("smc_handshake")
        if ln > CLC_MAX:
            self.hit(p, "RDMA-195", "handshake message declares %d bytes, the largest valid one has %d" % (ln, CLC_MAX))
        if kind == 1:                                                        # proposal, from the client
            lru(self._clcs, (a, b), [U32(p.raw, p.l4 + 8)[0], None], self.max_conns)
            if len(m) < 40:
                return
            ip = U16(m, 38)[0]
            if ip > 40:
                self.hit(p, "RDMA-192", "address area at offset %d, the last valid one is 40" % ip)
            elif tv1 != 2 and len(m) > 47 + ip and m[47 + ip] > 8:
                self.hit(p, "RDMA-192", "%d IPv6 prefixes, the limit is 8" % m[47 + ip])
            if not v2 or tv2 == 2 or len(m) < 52:
                return
            o = U16(m, 50)[0]
            if o > 172:
                self.hit(p, "RDMA-193", "version 2 extension at offset %d, the last valid one is 172" % o)
            elif o and len(m) >= 60 + o:
                x = 52 + o
                if m[x] > 8 or tv2 & 1 and m[x + 1] > 8:
                    self.hit(p, "RDMA-193", "%d enterprise IDs and %d device IDs, the limits are 8 and 8" % (m[x], m[x + 1]))
                if tv2 & 1 and U16(m, x + 6)[0] > 288:
                    self.hit(p, "RDMA-194", "SMC-D extension at offset %d, the last valid one is 288" % U16(m, x + 6)[0])
            return
        st = self._clcs.get((b, a))
        if kind == 4:                                                        # decline
            if st and tv2 & 2 and seq == st[0]:                              # the server's very first bytes: nothing was accepted yet
                self.hit(p, "RDMA-196", "server declined with the out-of-sync flag before accepting anything")
        elif len(m) >= 41 and m[:4] == CLC_R:                                # accept from the server, confirm from the client
            if kind == 3:
                st = self._clcs.get((a, b))
            c = self._smc_link(m[16:32], U32(m, 37)[0] & 0xFFFFFF, "c2s" if kind == 2 else "s2c", st and st[1], bool(tv2 & 2))
            if st:
                st[1] = c

    def _smc_link(self, gid, qpn, d, c=None, new=True):
        """Label a queue pair the handshake named. Links are shared by many TCP connections, so most are known already."""
        k = (bytes(gid), qpn)
        f = self._flows.get(k)
        if qpn < 2 or f and (f.conn.svc == "smc" and not new or f.conn.svc not in (None, "smc") and not f.conn.dreq):
            return f and f.conn                                              # never take a live connection from another service
        if c is None:
            c = Conn()
            c.svc, c.login = "smc", False
        lru(self._flows, k, Flow(c, d), 65536)
        return c

    def _m_smc(self, p, c, d, m, inv):
        n = len(m)
        if n < 44:
            return
        t = m[0]
        if t == 0x29 and not m[3] & 0x80 and m[4] > (n - 8) // 4:
            self.hit(p, "RDMA-191", "key deletion declares %d keys, %d arrived" % (m[4], (n - 8) // 4))
        elif t in (0x02, 0x22) and not m[3] & 0x40:                          # a further link for the same group, not refused
            if t == 0x22 and n >= 72 and max(m[70], m[71]) > (n - 72) // 16:  # Linux writes the count in its own byte order
                self.hit(p, "RDMA-191", "link offer declares %d keys, %d arrived" % (max(m[70], m[71]), (n - 72) // 16))
            self._smc_link(m[12:28], U32(m, 27)[0] & 0xFFFFFF, d)

    # ------------------------------------------------------------ RTRS, and RNBD on top of it
    def _rtrs_req(self, c, pd):
        """A connection request names its path, its number, and how many connections the path will have."""
        num, k = L16(pd, 8)[0], (c.srv, pd[12:28], L16(pd, 10)[0])
        w = self._paths.get(k)
        if w is None:
            s = self._groups.get(pd[28:44])                                 # a server can have several addresses
            if s is None:
                s = [{}, OrderedDict()]                                      # open device names, closed device numbers
                lru(self._groups, pd[28:44], s, 4096)
            w = Path(num, s)
            lru(self._paths, k, w, 4096)
        c.svc, c.path, c.cidn = "rtrs", w, L16(pd, 6)[0]
        w.seen.add(c.cidn)

    def _rtrs_rep(self, p, c):
        r, w = c.rep, c.path
        if len(r) < 20 or r[:2] != RTRS_MAGIC or L16(r, 4)[0]:
            c.svc = c.path = None
            return
        self.hit(p, "RDMA-006", "RTRS connection accepted", c.srv, c.srv)
        depth, size = L16(r, 6)[0], L32(r, 8)[0] + L32(r, 12)[0]
        if not depth:
            if c.cidn == 0:
                self.hit(p, "RDMA-169", "server accepted with a queue depth of 0")
            return
        w.depth, w.bits = depth, 28 - (depth - 1).bit_length()               # the immediate value has 28 bits for buffer number and offset
        if size >= 8192 and not size & size - 1:
            w.chunk = size

    def _m_rtrs(self, p, c, d, m, inv):
        w = c.path
        if w is None or c.cidn or len(m) < 8:
            return
        t = L16(m, 0)[0]
        if d == "c2s" and t == 0 and not w.info:                             # the client says every connection is up
            w.info = True
            if len(w.seen) < w.num:
                def check():
                    if not w.rsp and len(w.seen) < w.num:                    # an answer means we missed a handshake, not the server
                        self.hit(p, "RDMA-165", "%d of %d connections were opened, and the server never answered" % (len(w.seen), w.num))
                self._later(p.t + 2.0, check)
        elif d == "s2c" and t == 1:
            w.rsp = True
            n = L16(m, 2)[0]
            if w.chunk and n and len(m) >= 8 + 16 * n:
                w.per = L32(m, 20)[0] // w.chunk
                w.base = [L64(m, 8 + 16 * i)[0] for i in range(n)]

    def _rtrs_imm(self, p, c, f):
        """RTRS requests are RDMA Writes; the immediate value says where in the buffer the header landed."""
        op, d, w = p.op, p.data, c.path
        if op in (0x07, 0x08) or len(d) < (32 if op == 0x0B else 16):
            return
        if w and w.info and f.dir == "s2c" and (op != 0x0B or p.psn != c.psn):
            w.rsp = True                                                     # the server went on after the session request
        gap = (p.psn - f.next) & 0xFFFFFF if f.next is not None else 0
        lost = 0 < gap < 0x800000
        if op == 0x06:
            if len(d) >= 28 and gap < 0x800000:
                lost = lost or f.w is not None
                f.w = (p.psn, U64(d, 12)[0], max(1, -(-U32(d, 24)[0] // c.mtu)))
        elif op in (0x03, 0x05, 0x09, 0x0B):
            if f.done is not None and (p.psn - f.done - 1) & 0xFFFFFF >= 0x800000:
                return                                                       # retransmitted
            f.done, va = p.psn, None
            if op == 0x09:
                if f.w and p.psn == (f.w[0] + f.w[2] - 1) & 0xFFFFFF:
                    va = f.w[1] + (f.w[2] - 1) * c.mtu
                else:
                    lost = True
                f.w = None
            elif op == 0x0B:
                va = U64(d, 12)[0]
            if lost and w:
                w.forget()
            imm = U32(d, 28 if op == 0x0B else 12)[0]
            if f.dir == "c2s":
                if op & 8 and imm < 1 << 28 and len(d) >= p.plen:
                    self._rtrs_request(p, c, w, imm, va)
            elif w:
                if op & 8 and w.info and not w.rsp and c.cidn == 0 and p.psn == c.psn:                # its very first packet
                    self.hit(p, "RDMA-169", "server sent an RDMA Write where its information reply belongs")
                if imm >> 28 in (1, 2) and w.depth and imm & 0x7FFFF >= w.depth:
                    self.hit(p, "RDMA-168", "completion for request %d, the queue holds %d" % (imm & 0x7FFFF, w.depth))
            return
        if lost and w:
            w.forget()

    def _rtrs_late(self, p, k, f):
        """Label an RTRS connection whose handshake was not seen, from LATE disk requests, and learn its buffer size."""
        if len(p.data) < 32:
            return f
        imm = U32(p.data, 28 if p.op == 0x0B else 12)[0]
        b = rnbd_bits(p.pay, imm)
        if b is None:
            return f
        if f is None:
            f = Flow(Conn(), None)
            f.conn.login, f.conn.late, f.conn.clean = False, True, False
            lru(self._flows, k, f, 65536)
        if f.g != "rtrs":
            f.g, f.gn, f.conn.bits = "rtrs", 0, 27
        f.conn.bits, f.gn = min(b, f.conn.bits), f.gn + 1
        if f.gn >= LATE:
            f.conn.svc, f.dir = "rtrs", "c2s"
            self._n("late_rtrs")
        return f

    def _rtrs_request(self, p, c, w, imm, va):
        m, bits = p.pay, w.bits if w else c.bits
        n, off, buf = len(m), imm & (1 << bits) - 1, imm >> bits
        h = None
        if w and w.base and va is not None:                                  # exact: where the header is inside this packet
            i = buf // w.per if w.per else 0
            if w.per and i < len(w.base):
                h = w.base[i] + buf % w.per * w.chunk + off - va
        if h is None:                                                        # otherwise it is the last thing written
            h = next((n - k for k, t in ((24, 3), (8, 3), (4, 2)) if n >= k and L16(m, n - k)[0] == t
                      and (t == 2 or L16(m, n - k + 6)[0] == k // 24)), None)
        if h is None or not 0 <= h <= n - 4:
            return
        t, ul = L16(m, h)[0], L16(m, h + 2)[0]
        if t not in (2, 3):
            return
        self._n("rtrs_requests")
        if ul > off:
            self.hit(p, "RDMA-163", "%d bytes of user header in front of offset %d" % (ul, off))
            return
        if t == 3 and h + 24 <= n and L16(m, h + 6)[0] == 1:
            ln, size = L32(m, h + 20)[0], w.chunk if w else 1 << bits
            if size and ln > size:
                self.hit(p, "RDMA-164", "read of %d bytes, the server's buffer has %d" % (ln, size))
        if not w or ul > h or ul < 8:
            return
        u = m[h - ul:h]                                                      # the RNBD message
        names, closed = w.group
        kind = L16(u, 0)[0]
        if kind == 2:
            name = u[6:261].split(b"\0")[0]
            real = b"/".join(x for x in name.split(b"/") if x not in (b"", b"."))
            if names.get(real, name) != name:
                self.hit(p, "RDMA-167", "%r opened, already open as %r" % (name.decode("latin1"), names[real].decode("latin1")))
            if len(names) < 1024:
                names[real] = name
            closed.clear()
        elif kind == 5:
            names.clear()
            i = L32(u, 4)[0]
            if closed.get(i) is w:
                self.hit(p, "RDMA-166", "device %d closed twice" % i)
            lru(closed, i, w, 1024)


    # ------------------------------------------------------------ TCP
    def _tcp_in(self, p):
        raw, u = p.raw, p.l4
        if len(raw) < u + 20 or p.plen < 20:
            return
        sp, dp = U16(raw, u)[0], U16(raw, u + 2)[0]
        doff, fl = (raw[u + 12] >> 4) * 4, raw[u + 13]
        n = p.plen - doff
        if doff < 20 or n < 0:
            return
        a, b = (p.src, sp), (p.dst, dp)
        key = (a, b) if a < b else (b, a)
        t = self._tcp.get(key)
        seq, ack = U32(raw, u + 4)[0], U32(raw, u + 8)[0] if fl & 0x10 else None
        pay = raw[u + doff:u + p.plen]
        if pay[:4] in (CLC_R, CLC_D):                                        # SMC uses the application's port
            p.via = "TCP"
            self._clc(p, a, b, seq, pay)
        if fl & 0x02:                                                        # SYN
            if fl & 0x10:
                if t is not None and t.srv == a and t.syn and t.s2c.next is None:
                    t.s2c.next, t.s2c.synced, t.s2c.first = (seq + 1) & 0xFFFFFFFF, True, (seq + 1) & 0xFFFFFFFF
                return
            if dp not in TCP_PORTS and dp not in self.mpa_ports:
                return
            if t is not None and t.syn and t.isn == seq:
                return                                                       # retransmitted
            t = Tcp(a, b, p.t)
            t.syn = t.c2s.synced = True
            t.isn, t.c2s.next = seq, (seq + 1) & 0xFFFFFFFF
            self._track(key, t)
            return
        if t is None or t.mode is None and not t.syn and pay[:16] == MPA_REQ:
            if pay[:16] == MPA_REQ:                                          # iWARP can use any port
                if len(self.mpa_ports) < 512:
                    self.mpa_ports.add(dp)
                t = Tcp(a, b, p.t)
                t.syn = t.c2s.synced = t.s2c.synced = True
                t.c2s.next, t.s2c.next = seq, ack
                self._track(key, t)
            elif dp in TCP_PORTS or sp in TCP_PORTS:
                if n == 0:
                    return
                t = Tcp(a, b, p.t) if dp in TCP_PORTS else Tcp(b, a, p.t)
                t.conn.clean, t.conn.late, t.conn.login = False, True, False
                self._track(key, t)
            else:
                return
        t.last = p.t
        self._tcp.move_to_end(key)                                           # least recently used goes first
        if t.mode == "off" and not fl & 0x05:
            return
        host = t.cli == a
        side, peer = (t.c2s, t.s2c) if host else (t.s2c, t.c2s)
        if n == 0 and not fl & 0x05:
            return
        p.via = {"mpa": "iWARP", "iwarp": "iWARP"}.get(t.mode, "TCP")
        seg = (p, host, seq, ack, n, pay, fl)
        if not t.hold and self._ready(seg, side, peer):
            self._segment(t, seg)
        else:
            t.hold.append(seg)
            self._drain(t, p.t)

    def _track(self, key, t):
        t.conn.cli, t.conn.srv, t.conn.port = t.cli[0], t.srv[0], t.srv[1]
        t.key = key
        self._tcp.pop(key, None)
        lru(self._tcp, key, t, self.max_conns)

    @staticmethod
    def _ready(seg, side, peer):
        """In order, and everything it acknowledges has been read. False = wait."""
        _, _, seq, ack, n, _, _ = seg
        if side.next is not None and sdiff(seq, side.next) > 0:
            return False
        return ack is None or peer.next is None or sdiff(ack, peer.next) <= 0

    def _drain(self, t, now):
        """Process waiting segments in causal order; after a second, or 512 waiting, accept the loss."""
        while t.hold:
            for i, seg in enumerate(t.hold):
                side, peer = (t.c2s, t.s2c) if seg[1] else (t.s2c, t.c2s)
                if self._ready(seg, side, peer):
                    del t.hold[i]
                    self._segment(t, seg)
                    break
            else:
                if len(t.hold) <= 512 and now - t.hold[0][0].t <= 1.0:
                    return
                best = None                                                  # the smallest hole, on either side
                for seg in t.hold:
                    side, peer = (t.c2s, t.s2c) if seg[1] else (t.s2c, t.c2s)
                    if side.next is not None and sdiff(seg[2], side.next) > 0:
                        g = (sdiff(seg[2], side.next), id(side), side)
                    else:
                        g = (sdiff(seg[3], peer.next), id(peer), peer)
                    if best is None or g < best:
                        best = g
                self._gap(t, best[2], best[0])

    def _gap(self, t, side, n):
        self._n("tcp_gaps")
        side.next = (side.next + n) & 0xFFFFFFFF
        side.pos += n
        if side.skip >= n and not side.markers:
            side.skip -= n                                                   # only bulk payload was missed
            return
        self._lose(t, side)

    def _lose(self, t, side):
        """Framing lost on one direction: forget everything that depended on it."""
        side.skip, side.synced, side.msg, side.check = 0, False, None, None
        side.buf.clear()
        t.conn.clean = False
        t.conn.cid.clear()
        t.conn.itt.clear()
        t.r2t.clear()
        t.reads.clear()
        t.reads2.clear()

    def _segment(self, t, seg):
        p, host, seq, ack, n, pay, fl = seg
        side = t.c2s if host else t.s2c
        if side.next is None:
            side.next = seq
        old = -sdiff(seq, side.next)                                         # bytes already seen
        if old > 0:
            if old > n or old == n and not fl & 0x05:
                return
            pay, n, seq = pay[old:], n - old, side.next
        side.ack, side.end = ack, (seq + n) & 0xFFFFFFFF
        t.p = p
        if n and t.mode != "off":
            side.sent += n
            if n > side.maxseg:
                side.maxseg = n
            if len(pay) < n and side.skip < n:                               # truncated by the capture
                self._feed(t, side, host, pay)
                side.next = side.end
                self._lose(t, side)
            else:
                if len(pay) < n:
                    side.skip -= n
                    pay = b""
                side.next = side.end
                self._feed(t, side, host, pay)
        else:
            side.next = side.end
        if fl & 0x01 and not side.fin:
            side.next = (side.next + 1) & 0xFFFFFFFF                         # a FIN takes one sequence number
        if fl & 0x05:
            self._close(t, p, host, ack, bool(fl & 0x04))

    def _feed(self, t, side, host, pay):
        k = side.skip
        if side.markers:
            pay = self._strip(side, pay)
        else:
            side.pos += len(pay)
        if k:
            if k >= len(pay):
                side.skip = k - len(pay)
                return
            pay, side.skip = pay[k:], 0
        if not side.buf:
            side.hack = side.ack
        side.buf += pay
        for _ in range(3):                                                   # the mode can change while reading
            mode = t.mode
            if mode is None:
                self._detect(t, side, host)
            elif mode == "nvme":
                self._nvme_pdus(t, side, host)
            elif mode == "mpa":
                self._mpa(t, side, host)
            elif mode == "iwarp":
                self._fpdus(t, side, host, len(pay))
            else:
                side.buf.clear()
            if t.mode == mode:
                return

    @staticmethod
    def _eat(side, total):
        """Consume total bytes, passing over whatever has not arrived yet."""
        k = min(total, len(side.buf))
        del side.buf[:k]
        side.skip = total - k
        side.hack = side.ack

    def _detect(self, t, side, host):
        b = side.buf
        if host and side.synced:                                             # the first bytes of the connection
            if len(b) < 8 and (MPA_REQ[:len(b)] == b or b[0] == 0):
                return
            if b[:8] == MPA_REQ[:8]:
                t.mode = "mpa"
                t.p.via = "iWARP"
            elif t.srv[1] in NVME_PORTS and b[0] == 0 and b[2] == 128 and L32(b, 4)[0] == 128:
                t.mode = "nvme"
            else:
                t.mode = "off"                                               # TLS, SMB over TCP, or anything else
                t.useful = True
            return
        if side.synced and t.syn:                                            # the server spoke first: wait for the host
            if len(b) > 256:
                b.clear()
            return
        if t.srv[1] in NVME_PORTS and self._npdu_ok(b, host):
            t.mode = "nvme"
            t.ic = True
            t.conn.svc = "nvme"
        elif self._fpdu_ok(b):
            t.mode = "iwarp"
            t.p.via = "iWARP"
            t.conn.svc, t.conn.tcp = PORTS.get(t.srv[1]), False
            self._n("late_iwarp")
        else:
            b.clear()

    def _close(self, t, p, host, ack, rst):
        side = t.c2s if host else t.s2c
        side.fin = True
        c = t.conn
        if host and not t.closed:
            if t.syn and t.srv[1] in NVME_PORTS and not t.useful and t.mode != "off" and t.mode in (None, "nvme"):
                early = ack is None or t.s2c.next is None or sdiff(ack, getattr(t.s2c, "first", ack)) <= 0
                if t.ic and early and self.burst("icreq", (t.cli[0], t.srv[0]), p.t, 60, 3):
                    self.hit(p, "RDMA-306", "3 connections in 60 s closed before the connection response was read")
                if self.burst("ntcp", (t.cli[0], t.srv[0]), p.t, 10, self.churn):
                    self.hit(p, "RDMA-308", "%d connections in 10 s closed without a command" % self.churn)
            if t.mode == "iwarp":
                self._smbd_dead(p, c)
        t.closed = True
        if c.cntlid is not None:                                             # the controller goes with its admin queue
            known = self._ctl.get((c.cli, c.srv))
            if known and known.get(c.cntlid):
                known[c.cntlid] -= 1
                if not known[c.cntlid]:
                    del known[c.cntlid]
            c.cntlid = None
        if rst or t.c2s.fin and t.s2c.fin:
            if self._tcp.get(t.key) is t:
                del self._tcp[t.key]
            t.mode = "off"

    # ------------------------------------------------------------ iWARP
    @staticmethod
    def _strip(side, data):
        """Remove the 4-byte markers that sit every 512 bytes of the stream."""
        out, pos, i = bytearray(), side.pos, 0
        while i < len(data):
            r = pos % 512
            k = min(4 - r if r < 4 else 512 - r, len(data) - i)
            if r >= 4:
                out += data[i:i + k]
            i += k
            pos += k
        side.pos = pos
        return bytes(out)

    def _mpa(self, t, side, host):
        """The MPA request and reply that open an iWARP connection."""
        b, p, c = side.buf, t.p, t.conn
        if host and t.flags is not None:                                     # request already read, reply not seen yet
            if t.s2c.sent == 0 and t.s2c.next is not None and c.clean:
                self.hit(p, "RDMA-174", "%d bytes sent after the request, before any reply" % len(b))
                t.mode = "off"
            return
        if not host and side.sent == len(b) and MPA_REP[:len(b)] == b[:16] and len(p.raw) >= p.l4 + p.plen \
                and (len(b) < 20 or len(b) < 20 + U16(b, 18)[0]):
            self.hit(p, "RDMA-170", "first segment holds %d bytes of the reply" % len(b))
        if len(b) < 20 or not host and b[:16] != MPA_REP:
            if len(b) >= 20:
                t.mode = "off"
            return
        bits, n = U16(b, 16)[0], U16(b, 18)[0]
        rev = bits & 0xFF
        if host:
            c.tcp = False
            why = "wrong key" if b[:16] != MPA_REQ else "revision %d" % rev if rev > 2 else \
                "%d bytes of private data, the limit is 256" % n if n > 256 else \
                "enhanced mode with %d bytes of private data, needs 4" % n if rev == 2 and bits & MPA_ENHANCED and n < 4 else None
            if why:
                self.hit(p, "RDMA-174", why)
                t.mode = "off"
                return
            if len(b) < 20 + n:
                return
            pd = bytes(b[20:20 + n])
            t.flags = bits
            v2 = rev == 2 and bits & MPA_ENHANCED
            t.p2p = bool(v2 and pd[0] & 0x80)
            c.req = pd[4:] if v2 else pd
            c.svc = PORTS.get(c.port)
            if c.svc == "nvme" and 0 < len(c.req) < 32:
                self.hit(p, "RDMA-176", "%d bytes of private data, NVMe needs 32" % len(c.req))
            if c.svc == "rds":
                self.hit(p, "RDMA-178", "connection request for RDS port %d" % c.port)
                self._rds_version(p, c, c.req)
            if self.burst("mpa", (c.cli, c.srv), p.t, 10, self.churn):
                self.hit(p, "RDMA-179", "%d connection requests in 10 s" % self.churn)
            self._eat(side, 20 + n)
            if side.buf:
                self._mpa(t, side, host)
            return
        if t.flags is None or len(b) < 20 + n:
            return
        if bits & MPA_REJECT:
            self._refused(p, c)
            t.mode = "off"
            return
        pd = bytes(b[20:20 + n])
        v2 = rev == 2 and bits & MPA_ENHANCED
        c.rep, c.hs = pd[4:] if v2 else pd, True
        self._accepted(p, c)
        self._eat(side, 20 + n)
        t.c2s.markers, t.s2c.markers = bool(bits & MPA_MARKERS), bool(t.flags & MPA_MARKERS)
        t.mode = "iwarp"
        for s in (t.c2s, t.s2c):
            s.pos, s.synced, s.run = 0, True, LATE                           # read from the first byte: trusted
            if s.markers and s.buf:
                s.buf = bytearray(self._strip(s, bytes(s.buf)))
        if t.p2p and v2 and pd[:1] and pd[0] & 0x80:
            base = t.c2s.sent

            def silent():
                if t.mode == "iwarp" and not t.closed and t.c2s.sent == base and not t.hold:
                    self.hit(p, "RDMA-177", "nothing sent in the %d s after the reply" % self.silence, c.cli, c.srv)
            self._later(p.t + self.silence, silent)

    @staticmethod
    def _fpdu_ok(b):
        """Can a stream be joined here? Yes on a whole frame with a valid CRC, or, when the peers run without one
        (the field is zero), on a frame that fills the segment exactly and has every fixed field right."""
        if len(b) < 24:
            return False
        ln, ctl = U16(b, 0)[0], U16(b, 2)[0]
        op, end = ctl & 15, 2 + ln + (-(2 + ln) % 4)
        if ctl & 0x3FF0 != 0x0140 or op > 7 or ln + 2 < FPDU_HDR[op] or end + 4 > len(b):
            return False
        if bool(ctl & 0x8000) != (op in (0, 2)):
            return False
        if op not in (0, 2) and U32(b, 8)[0] != {1: 1, 7: 2}.get(op, 0):     # queue number
            return False
        crc = L32(b, end)[0]
        if crc == 0:
            return end + 4 == len(b)
        return end <= 2048 and crc32c(b[:end]) == crc

    def _fpdus(self, t, side, host, seglen):
        b, p, c = side.buf, t.p, t.conn
        if not side.synced:
            if not self._fpdu_ok(b):
                b.clear()
                return
            side.synced, side.run = True, 0
        reqs, resps = (t.reads, t.reads2) if host else (t.reads2, t.reads)   # requests this side sent / must answer
        while len(b) >= 4 and not side.skip:
            ln, ctl = U16(b, 0)[0], U16(b, 2)[0]
            op, p.crc = ctl & 15, None
            hdr = FPDU_HDR.get(op, 0)
            if side.run < LATE and (ctl & 0x3FF0 != 0x0140 or not hdr or ln + 2 < hdr):
                self._lose(t, side)                                          # just rejoined: more likely our mistake
                return
            if ctl >> 8 & 3 != 1 or ctl >> 6 & 3 != 1 or op > 7:
                self.hit(p, "RDMA-172", "DDP version %d, RDMAP version %d, opcode %d" % (ctl >> 8 & 3, ctl >> 6 & 3, op))
                t.mode = "off"
                return
            if ln + 2 < hdr:
                self.hit(p, "RDMA-171", "length %d for opcode %d, the least is %d" % (ln, op, hdr - 2))
                t.mode = "off"
                return
            n, end = ln + 2 - hdr, 2 + ln + (-(2 + ln) % 4)
            peek = op == 0 and not host and c.svc == "nvme" and c.numrec is None and n >= 16
            if len(b) < (end + 4 if op in (3, 4, 5, 6, 7) else hdr + 16 if peek else hdr):
                break
            if len(b) >= end + 4 and end <= 512 and L32(b, end)[0] and self._spend(end, p.t):
                p.crc = crc32c(b[:end]) == L32(b, end)[0]
            last = ctl & 0x4000
            if op == 1:
                reqs.append([U32(b, 32)[0], 0])
                if len(reqs) > 4096:
                    reqs.popleft()
            elif op == 2 and resps:
                r = resps[0]
                r[1] += n
                if r[1] > r[0]:
                    if c.clean:
                        self.hit(p, "RDMA-173", "%d bytes answered, %d asked for" % (r[1], r[0]))
                    resps.popleft()
                elif last:
                    resps.popleft()
            elif peek and U32(b, 4)[0] in c.logkeys:
                c.numrec = L64(b, hdr + 8)[0]
            elif op == 7:
                if n + hdr >= 22 and b[20] in (0x01, 0x10, 0x11) and b[21] <= 4 and \
                        self.burst("nak", (p.src, p.dst), p.t, 60, 3):
                    self.hit(p, "RDMA-201", "3 connections ended by memory access errors in 60 s", p.dst, p.src)
            elif op >= 3 and U32(b, 8)[0] == 0:
                mo, data = U32(b, 16)[0], b[hdr:hdr + n]
                if mo == 0:
                    side.msg = bytearray(data)
                elif side.msg is not None and mo == len(side.msg) and mo < MAX_MSG:
                    side.msg += data
                else:
                    side.msg = None
                if last and side.msg is not None:
                    msg, side.msg = bytes(side.msg), None
                    inv = U32(b, 4)[0] if op in (4, 6) else None
                    if side.flow is None:
                        side.flow = Flow(c, "c2s" if host else "s2c")
                    if not host:
                        c.srvt = p.t
                    self._deliver(p, c, side.flow, msg, inv)
            self._eat(side, end + 4)
            side.run += 1
        if 16 < len(b) and side.synced and side.run >= LATE:
            ctl = U16(b, 2)[0]
            op = ctl & 15
            if op in FPDU_HDR and len(b) < FPDU_HDR[op] and seglen < 536:
                self.hit(p, "RDMA-175", "a %d-byte segment ends %d bytes into a %d-byte header" % (seglen, len(b), FPDU_HDR[op]))

    def _spend(self, n, t):
        """Digest checks run in Python, so they get a byte budget per second of traffic."""
        if self.digest_budget <= 0:
            return False
        if self._bucket_t is not None:
            self._bucket = min(self.digest_budget, self._bucket + max(0.0, t - self._bucket_t) * self.digest_budget)
        self._bucket_t = t
        if n > self._bucket:
            self._n("digest_skipped")
            return False
        self._bucket -= n
        return True

    # ------------------------------------------------------------ NVMe over TCP
    @staticmethod
    def _npdu_ok(b, host):
        """A plausible PDU header at the start of a segment."""
        if len(b) < 24:
            return False
        ty, fl, hl, pdo, pl = b[0], b[1], b[2], b[3], L32(b, 4)[0]
        if ty not in NPDU or NPDU[ty] != (hl, host) or fl & 0xF0 or pl < hl or pl > 16 << 20 or ty in (0, 1, 2, 3):
            return False
        if ty == 4:
            return len(b) >= 72 and b[9] & 0xC0 == 0x40 and b[8] in NVME_OPS and (pdo == 0 or pdo >= 72)
        if ty in (5, 9):
            return pl <= 28 and pdo == 0
        return pdo >= 24 and pl == pdo + L32(b, 16)[0] + (4 if fl & 2 else 0)

    def _nvme_pdus(self, t, side, host):
        b, p, c = side.buf, t.p, t.conn
        c.tcp, c.svc = True, "nvme"
        if not side.synced:
            if not self._npdu_ok(b, host):
                b.clear()
                return
            side.synced = True
        while len(b) >= 8 and not side.skip:
            ty, fl, hl, pdo, pl = b[0], b[1], b[2], b[3], L32(b, 4)[0]
            if not host and t.hd and c.clean and ty in (3, 5, 7, 9) and hl != 24:
                self.hit(p, "RDMA-317", "type %d with a header length of %d, it is always 24" % (ty, hl))
            if ty not in NPDU or NPDU[ty] != (hl, host) or pl < hl:
                self._lose(t, side)
                return
            hdg = 4 if ty > 3 and (fl & 1 or t.hd) else 0
            ddg = 4 if ty in (4, 6, 7) and (fl & 2 or t.dd) else 0
            if ty == 4 and pl == hl + hdg:
                ddg = 0
            need = hl + hdg
            if len(b) < 24:
                return
            cmd, cid = None, bytes(b[8:10])
            if ty == 4 and pl <= MAX_MSG:
                need = pl
            elif ty == 7:
                cmd = c.cid.get(cid)
                if cmd is not None and cmd.data is not None and pl <= MAX_MSG:
                    need = pl
            if ty in (6, 7) and ddg and pl <= 1 << 20:
                if side.check is None:
                    side.check = self._spend(pl, p.t)
                if side.check:
                    need = pl
            if len(b) < need:
                return
            d = bytes(b[:need])
            if not host and hdg and crc32c(d[:24]) != L32(d, 24)[0]:
                self.hit(p, "RDMA-316", "header digest of a type %d message" % ty)
            getattr(self, "_pdu_%d" % ty)(t, side, p, c, d, cid, (hdg, ddg, pdo, pl, fl))
            side.check = None
            self._eat(side, pl)
            if ty == 9:                                                      # where this request for data ended
                r = t.r2t.get((d[10:12], cid))
                if r is not None:
                    r[3] = (side.end - len(side.buf)) & 0xFFFFFFFF

    def _pdu_0(self, t, side, p, c, d, cid, h):
        if t.ic and t.hd:
            self.hit(p, "RDMA-304", "second request on a connection with header digests on")
        if not t.ic:
            t.ic = True
            t.want, t.maxr2t = d[11], L32(d, 12)[0] + 1
            if t.s2c.next is None:                                           # the answer cannot be seen: assume agreed
                t.hd, t.dd = bool(d[11] & 1), bool(d[11] & 2)

    def _pdu_1(self, t, side, p, c, d, cid, h):
        t.hd, t.dd = bool(d[11] & 1), bool(d[11] & 2)

    def _pdu_2(self, t, side, p, c, d, cid, h):
        t.useful = True

    def _pdu_3(self, t, side, p, c, d, cid, h):
        self._n("nvme_term")

    @staticmethod
    def _both(t):
        return t.conn.clean and t.c2s.next is not None and t.s2c.next is not None

    def _digest(self, p, why, data, want, code="RDMA-305"):
        p.crc = crc32c(data) == want
        if not p.crc:
            self.hit(p, code, why)
        p.crc = None

    def _pdu_4(self, t, side, p, c, d, cid, h):
        hdg, ddg, pdo, pl, _ = h
        self._n("msg_nvme_tcp")
        t.useful = True
        m = d[8:72]
        cmd = Cmd(m)
        cid = m[2:4]
        o = pdo if pdo >= 72 else 72 + hdg
        data = d[o:len(d) - ddg] if len(d) == pl else b""
        op = m[0]
        if op == 0x7F and m[4] == 6 or op == 0x06 and m[40] == 1 or log_page(c, m, 0x20) or log_page(c, m, 0x70):
            cmd.data = bytearray()
        lru(c.cid, cid, cmd, 65536)
        if cmd.dir and cmd.len > self.max_xfer:
            self.hit(p, "RDMA-307", "opcode %#x with a data length of %d bytes" % (op, cmd.len))
        self._nvme_cmd(p, c, cmd, data)
        if ddg and data and self._spend(len(data), p.t):
            self._digest(p, "%d bytes in a command" % len(data), data, L32(d, pl - 4)[0])

    def _pdu_5(self, t, side, p, c, d, cid, h):
        cqe = d[8:24]
        cmd = c.cid.pop(cqe[12:14], None)
        c.srvt = p.t
        if cmd is None:
            return
        self._complete(t, p, c, cmd, L32(cqe, 0)[0], L16(cqe, 14)[0] >> 1)

    def _complete(self, t, p, c, cmd, result, status):
        if cmd.op == 2 and c.qid and not status and cmd.got < cmd.len and self._both(t):
            self.hit(p, "RDMA-314", "read of %d bytes completed after %d" % (cmd.len, cmd.got))
        self._nvme_done(p, c, cmd, result, status)

    def _pdu_6(self, t, side, p, c, d, cid, h):                              # write data from the host
        hdg, ddg, pdo, pl, _ = h
        off, n, tag = L32(d, 12)[0], L32(d, 16)[0], d[10:12]
        r = t.r2t.get((tag, cid))
        if self._both(t):
            cmd = c.cid.get(cid)
            what = "%d bytes at offset %d for command %#x" % (n, off, L16(cid, 0)[0])
            if r is None and (cmd is None or cmd.dir != 1 or cmd.inline or not cmd.len):
                self.hit(p, "RDMA-301", what + (", which is not outstanding" if cmd is None else ", which is not a write that waits for data"))
            elif r is None:
                self.hit(p, "RDMA-302", what + ", never asked for")
            elif side.hack is not None and sdiff(r[3], side.hack) > 0:
                self.hit(p, "RDMA-302", what + ", sent before the request for it arrived")
            elif off != r[0] + r[2] or off + n > r[0] + r[1] or not n or pl != 24 + hdg + ddg + n and pl != pdo + n + ddg:
                self.hit(p, "RDMA-303", what + ", the target asked for %d at %d and had %d" % (r[1], r[0], r[2]))
        if r is not None:
            r[2] += n
            if r[2] >= r[1]:
                del t.r2t[(tag, cid)]
                cmd = c.cid.get(cid)
                if cmd is not None and cmd.open:
                    cmd.open -= 1
        if ddg and len(d) == pl:
            self._digest(p, "%d bytes of write data" % n, d[pdo if pdo >= 24 else 24 + hdg:pl - 4], L32(d, pl - 4)[0])

    def _pdu_7(self, t, side, p, c, d, cid, h):                              # read data from the target
        hdg, ddg, pdo, pl, fl = h
        cmd = c.cid.get(cid)
        c.srvt = p.t
        if side.check:
            self._digest(p, "data digest of a read", d[pdo if pdo >= 24 else 24 + hdg:pl - 4], L32(d, pl - 4)[0], "RDMA-316")
        if cmd is None:
            return
        off, n = L32(d, 12)[0], L32(d, 16)[0]
        if cmd.dir == 1:
            self.hit(p, "RDMA-312", "%d bytes for write opcode %#x" % (n, cmd.op))
        elif cmd.dir == 0 or not cmd.len:
            self.hit(p, "RDMA-313", "%d bytes for opcode %#x, which transfers no data" % (n, cmd.op))
        cmd.got += n
        if cmd.data is not None and len(d) == pl and off == len(cmd.data) and off + n <= MAX_MSG:
            o = pdo if pdo >= 24 else 24 + hdg
            cmd.data += d[o:o + n]
        if fl & 0x08:                                                        # success without a separate completion
            c.cid.pop(cid, None)
            self._complete(t, p, c, cmd, 0, 0)

    def _pdu_9(self, t, side, p, c, d, cid, h):                              # the target asks for write data
        off, n = L32(d, 12)[0], L32(d, 16)[0]
        cmd = c.cid.get(cid)
        c.srvt = p.t
        if cmd is not None:
            if cmd.dir != 1:
                self.hit(p, "RDMA-311", "asked for %d bytes of opcode %#x" % (n, cmd.op))
            elif off + n > cmd.len:
                self.hit(p, "RDMA-315", "asked for %d bytes at %d of a %d-byte write" % (n, off, cmd.len))
            elif cmd.open >= t.maxr2t and self._both(t):
                self.hit(p, "RDMA-318", "asked for %d bytes at %d with %d earlier requests unanswered, the host allows %d" % (n, off, cmd.open, t.maxr2t))
            cmd.open += 1
        lru(t.r2t, (d[10:12], cid), [off, n, 0, 0], 4096)


# ---------------------------------------------------------------- kernel filter
class _Asm:
    """Just enough of a classic BPF assembler: labels, and conditional jumps of any distance."""

    def __init__(self):
        self.code, self.labels = [], {}

    def op(self, code, k=0):
        self.code.append([code, 0, 0, k, None])

    def label(self, name):
        self.labels[name] = len(self.code)

    def go(self, name):
        self.code.append([0x05, 0, 0, 0, name])

    def when(self, code, k, name):                                           # jump to name if the test holds
        self.code.append([code, 0, 1, k, None])
        self.go(name)

    def done(self):
        return [(c, jt, jf, self.labels[n] - i - 1 if n else k & 0xFFFFFFFF)
                for i, (c, jt, jf, k, n) in enumerate(self.code)]


LDB, LDH, LDW, LDXH, LDXB, LDXW = 0x30, 0x28, 0x20, 0x48, 0x50, 0x40         # absolute, then relative to X
LDX_MSH, LDX_IMM, LD_MEM, ST = 0xB1, 0x01, 0x60, 0x02
JEQ, JGT, JGE, JSET, RET = 0x15, 0x25, 0x35, 0x45, 0x06
SUB, ADD, AND, RSH, ADDX, TAX, TXA = 0x14, 0x04, 0x54, 0x74, 0x0C, 0x07, 0x87
SNAP = 192


def build_filter(ports=()):
    """Classic BPF for an Ethernet interface: keep what the rules need, leave bulk payload in the kernel.
    Handles 0, 1 or 2 VLAN tags. IPv6 with extension headers is passed up whole, and read there."""
    a = _Asm()
    for depth in range(3):
        b = 14 + 4 * depth
        a.label("eth%d" % depth)
        a.op(LDH, b - 2)
        a.when(JEQ, 0x0800, "v4_%d" % depth)
        a.when(JEQ, 0x86DD, "v6_%d" % depth)
        a.when(JEQ, ETH_ROCE1, "r1_%d" % depth)
        a.when(JEQ, ETH_FIP, "keep")
        a.when(JEQ, ETH_FCOE, "fc_%d" % depth)
        if depth < 2:
            for tpid in VLAN_TPIDS:
                a.when(JEQ, tpid, "eth%d" % (depth + 1))
        a.go("drop")
        a.label("fc_%d" % depth)                                             # link services whole, commands cut, bulk data dropped
        a.op(LDB, b + 22)
        a.when(JEQ, 1, "keep")
        a.op(LDB, b + 14)
        a.when(JEQ, 1, "drop")
        a.go("snap")
        a.label("v4_%d" % depth)
        a.op(LDH, b + 6)
        a.when(JSET, 0x3FFF, "drop")
        a.op(LDX_MSH, b)
        a.op(LDB, b + 9)
        a.when(JEQ, 17, "u4_%d" % depth)
        a.when(JEQ, 6, "t4_%d" % depth)
        a.go("drop")
        a.label("u4_%d" % depth)
        a.op(LDXH, b + 2)
        a.when(JEQ, ROCE2_PORT, "q4_%d" % depth)
        a.go("drop")
        a.label("q4_%d" % depth)
        a.op(LDXH, b + 4)
        a.op(SUB, 8)
        a.op(ST, 0)
        a.op(TXA)
        a.op(ADD, b + 8)
        a.op(TAX)
        a.go("roce")
        a.label("t4_%d" % depth)
        a.op(TXA)
        a.op(ADD, b)
        a.op(TAX)
        a.go("tcp")
        a.label("v6_%d" % depth)
        a.op(LDB, b + 6)
        a.when(JEQ, 17, "u6_%d" % depth)
        a.when(JEQ, 6, "t6_%d" % depth)
        for nh in V6_EXT:
            a.when(JEQ, nh, "keep")
        a.go("drop")
        a.label("u6_%d" % depth)
        a.op(LDH, b + 42)
        a.when(JEQ, ROCE2_PORT, "q6_%d" % depth)
        a.go("drop")
        a.label("q6_%d" % depth)
        a.op(LDH, b + 44)
        a.op(SUB, 8)
        a.op(ST, 0)
        a.op(LDX_IMM, b + 48)
        a.go("roce")
        a.label("t6_%d" % depth)
        a.op(LDX_IMM, b + 40)
        a.go("tcp")
        a.label("r1_%d" % depth)
        a.op(LDH, b + 4)
        a.op(ST, 0)
        a.op(LDX_IMM, b + 40)
        a.go("roce")
    a.label("roce")                                                          # X = transport header, M[0] = its length
    a.op(LD_MEM, 0)
    a.op(JGE, 0x80000000)                                                    # shorter than its own UDP header
    a.code[-1][1:3] = [0, 1]
    a.go("keep")
    a.op(JGE, 12)
    a.code[-1][1:3] = [1, 0]
    a.go("keep")
    a.op(LDXB, 0)
    a.when(JEQ, 0x11, "ack")
    a.when(JEQ, 0x12, "aack")
    a.when(JEQ, CNP, "drop")
    a.op(ST, 1)
    a.op(LD_MEM, 0)
    a.op(JGE, 64)
    a.code[-1][1:3] = [1, 0]
    a.go("keep")
    a.op(LD_MEM, 1)
    for op in sorted(SENDS) + [0x64, 0x09, 0x0B]:                            # 9 and 0xB: RTRS puts its header last
        a.when(JEQ, op, "keep")
    for op in (0x07, 0x08, 0x0D, 0x0E, 0x0F, 0x10, 0x65) + tuple(range(0x20, 0x26)) + (0x27, 0x28, 0x29):
        a.when(JEQ, op, "drop")
    a.when(JGE, 0xC0, "vendor")
    a.when(JGE, 0xB8, "snap")
    a.when(JGE, 0xA0, "vendor")
    a.go("snap")
    a.label("vendor")                                                        # XRC and vendor opcodes: multicast QP only
    a.op(LDXW, 4)
    a.op(AND, 0xFFFFFF)
    a.when(JEQ, 0xFFFFFF, "snap")
    a.go("drop")
    a.label("ack")                                                           # keep only negative acknowledgements
    a.op(LD_MEM, 0)
    a.op(JEQ, 20)
    a.code[-1][1:3] = [1, 0]
    a.go("keep")
    a.op(LDXB, 12)
    a.op(AND, 0x60)
    a.when(JEQ, 0x60, "keep")
    a.go("drop")
    a.label("aack")
    a.op(LD_MEM, 0)
    a.when(JEQ, 28, "drop")
    a.go("keep")
    a.label("tcp")                                                           # X = TCP header
    allp = sorted(set(TCP_PORTS) | set(sorted(ports)[:256]))
    for o in (2, 0):
        a.op(LDXH, o)
        for q in allp:
            a.when(JEQ, q, "keep")
    a.op(LDXB, 12)                                                           # an iWARP handshake on any port
    a.op(AND, 0xF0)
    a.op(RSH, 2)
    a.op(ADDX)
    a.op(TAX)
    a.op(LDXW, 0)
    a.when(JEQ, 0x4D504120, "mpa")
    for word in (CLC_R, CLC_D):                                              # an SMC handshake on any port
        a.when(JEQ, U32(word)[0], "keep")
    a.go("drop")
    a.label("mpa")
    a.op(LDXW, 4)
    a.when(JEQ, 0x49442052, "keep")
    a.label("drop")
    a.op(RET, 0)
    a.label("snap")
    a.op(RET, SNAP)
    a.label("keep")
    a.op(RET, 0x40000)
    return a.done()


def attach_filter(sock, prog):
    """SO_ATTACH_FILTER. The program is copied by the kernel during the call."""
    code = array.array("B", b"".join(struct.pack("HBBI", *i) for i in prog))
    sock.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HP", len(prog), code.buffer_info()[0]))


def tcpdump_filter():
    """The same traffic as a tcpdump expression, for captures that are replayed later. No bulk trimming."""
    f = "udp dst port 4791 or ether proto 0x8915 or ether proto 0x8906 or ether proto 0x8914 or " + " or ".join("tcp port %d" % q for q in TCP_PORTS) + \
        "".join(" or tcp[((tcp[12]&0xf0)>>2):4]=%s or (ip6[6]=6 and ip6[(((ip6[52]&0xf0)>>2)+40):4]=%s)" % (w, w)
                for w in ("0x4d504120", "0xe2d4c3d9", "0xe2d4c3c4")) + \
        " or (ip6 and (ip6[6]=0 or ip6[6]=43 or ip6[6]=44 or ip6[6]=51 or ip6[6]=60))"
    return "(%s) or (vlan and (%s)) or (vlan and (%s))" % (f, f, f)


# ---------------------------------------------------------------- pcap I/O
def read_pcap(path):
    """Yield (ts, linktype, frame). Classic pcap (both byte orders, us/ns) and pcapng.
    A truncated file (e.g. still being written) ends cleanly at the last complete record."""
    with open(path, "rb") as fh:
        data = fh.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        if len(data) < 24:
            return
        le = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        ns = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        e = "<" if le else ">"
        lt = struct.unpack_from(e + "I", data, 20)[0] & 0x0FFFFFFF
        pos = 24
        while pos + 16 <= len(data):
            s, sub, incl, _ = struct.unpack_from(e + "IIII", data, pos)
            pos += 16
            if pos + incl > len(data):
                return
            yield s + sub / (1e9 if ns else 1e6), lt, data[pos: pos + incl]
            pos += incl
        return
    if magic == b"\x0a\x0d\x0d\x0a":
        pos, e, ifaces = 0, "<", []
        while pos + 12 <= len(data):
            btype = struct.unpack_from("<I", data, pos)[0]
            if btype == 0x0A0D0D0A:
                e = "<" if data[pos + 8: pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                ifaces = []
            btype, blen = struct.unpack_from(e + "II", data, pos)
            if blen < 12 or pos + blen > len(data):
                return
            body = data[pos + 8: pos + blen - 4]
            if btype == 1 and len(body) >= 2:
                ifaces.append(struct.unpack_from(e + "H", body, 0)[0])
            elif btype == 6 and len(body) >= 20:
                iid, th, tl, cap = struct.unpack_from(e + "IIII", body, 0)
                yield ((th << 32) | tl) / 1e6, ifaces[iid] if iid < len(ifaces) else 1, body[20: 20 + cap]
            elif btype == 3 and len(body) >= 4:
                yield 0.0, ifaces[0] if ifaces else 1, body[4:]
            pos += blen
        return
    if len(data) < 4:
        return
    raise ValueError("unsupported capture format")


# ---------------------------------------------------------------- live capture
ETH_P_ALL = 0x0003
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_STATISTICS, PACKET_MR_PROMISC, PACKET_AUXDATA = 263, 1, 6, 1, 8
# ARPHRD -> pcap linktype: Ethernet, loopback, and raw IP tunnels
ARPHRD_LINKTYPE = {1: 1, 772: 1, 0xFFFE: 101, 512: 101, 519: 101, 768: 101, 769: 101, 776: 101, 778: 101}


def sysfs_int(name, attr):
    try:
        with open("/sys/class/net/%s/%s" % (name, attr)) as fh:
            return int(fh.read())
    except (OSError, ValueError):
        return None


def open_iface(name, promisc, ports=(), use_filter=True):
    """Receive-only packet socket. Returns (socket, filtered)."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)                  # protocol 0: silent until bound
    try:
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 << 20)
        except OSError:
            pass
        filtered = use_filter and name != "any" and sysfs_int(name, "type") in (1, 772)
        if filtered:
            attach_filter(s, build_filter(ports))
        s.bind(("" if name == "any" else name, ETH_P_ALL))
        if promisc and name != "any":
            mreq = struct.pack("iHH8s", sysfs_int(name, "ifindex") or socket.if_nametoindex(name), PACKET_MR_PROMISC, 0, b"")
            try:
                s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass                                                         # tunnels have no promiscuous mode
        s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        s.setblocking(False)
    except OSError:
        s.close()
        raise
    return s, filtered


def retag(frame, anc):
    """The kernel moves the outer VLAN tag out of the frame. FCoE fabrics are told apart by VLAN, so put it back."""
    for level, kind, d in anc:
        if level == SOL_PACKET and kind == PACKET_AUXDATA and len(d) >= 20:
            st, _, _, _, _, tci, tpid = struct.unpack("IIIHHHH", d[:20])
            if st & 0x10:                                                    # TP_STATUS_VLAN_VALID
                return frame[:12] + struct.pack(">HH", tpid if st & 0x40 else 0x8100, tci) + frame[12:]
    return frame


def live(ifaces, engine, out, timeout=None, promisc=True, use_filter=True, reopen_every=5.0):
    """Capture on one or more interfaces, or "any". An interface that disappears is reopened by name when it
    returns; the others keep capturing. A permission fault is fatal rather than a silent dead sensor."""
    import errno
    import select
    retryable = (errno.ENODEV, errno.ENXIO, errno.ENETDOWN, errno.EADDRNOTAVAIL)
    socks, last_try, idx, filt = {}, {}, {}, {}
    seen = got = lost = 0
    warned, down, stop = set(), set(), []

    def say(msg):
        sys.stderr.write("%s: %s\n" % (MODULE, msg))

    def emit(found, iface):
        for f in found:
            f["iface"] = iface
            out.write(json.dumps(f) + "\n")
            out.flush()
        del engine.findings[:]

    def reopen(n):
        socks[n], last_try[n] = None, time.time()
        try:
            socks[n], filt[n] = open_iface(n, promisc, engine.mpa_ports, use_filter)
            idx[n] = sysfs_int(n, "ifindex")
            return True
        except OSError as e:
            if e.errno not in retryable:
                raise
            return e.strerror
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    for n in ifaces:
        r = reopen(n)
        if r is not True:
            say("%s unavailable (%s); will retry" % (n, r))
    t_end = time.time() + timeout if timeout else None
    while not stop and (t_end is None or time.time() < t_end):
        now = time.time()
        for n, sk in list(socks.items()):
            if sk is None and now - last_try[n] >= reopen_every and reopen(n) is True:
                say("%s is back; capturing" % n)
        if len(engine.mpa_ports) != seen:                                    # a new iWARP port: let it through
            seen = len(engine.mpa_ports)
            prog = build_filter(engine.mpa_ports)
            for n, sk in socks.items():
                if sk is not None and filt.get(n):
                    attach_filter(sk, prog)
        active = {sk: n for n, sk in socks.items() if sk is not None}
        if not active:
            time.sleep(0.5)
            continue
        ready, _, _ = select.select(list(active), [], [], 0.5)
        if not ready:
            emit(engine.tick(time.time()), "")
        for s in ready:
            name = active[s]
            for _ in range(64):
                try:
                    frame, anc, _, addr = s.recvmsg(262144, 64)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError as e:
                    cur = sysfs_int(name, "ifindex") if name != "any" else idx.get(name)
                    if e.errno == errno.ENETDOWN and cur is not None and cur == idx.get(name) or name == "any":
                        if name not in down:
                            down.add(name)
                            say("%s link down; still listening" % name)
                        break
                    s.close()
                    socks[name], last_try[name] = None, time.time()
                    say("%s went away (%s); will reopen when it returns" % (name, e.strerror))
                    break
                got += 1
                down.discard(name)
                lt = ARPHRD_LINKTYPE.get(addr[3])
                if lt is None:
                    if addr[3] not in warned:
                        warned.add(addr[3])
                        say("%s has unsupported link type ARPHRD %d; its frames are skipped" % (addr[0], addr[3]))
                    continue
                if lt == 1 and frame[12:14] in (b"\x89\x06", b"\x89\x14"):
                    frame = retag(frame, anc)
                f = engine.process(frame, time.time(), lt)
                if f:
                    emit(f, addr[0])
                if len(engine.mpa_ports) != seen:
                    break
    for sk in socks.values():
        if sk is not None:
            lost += struct.unpack("II", sk.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))[1]
            sk.close()
    say("%d packets read, %d dropped by the kernel for lack of buffer" % (got, lost))


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog=MODULE, description="Ragnar RDMA Watch - passive RDMA, NVMe over TCP and FCoE CVE, abuse and posture detector")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface", help="live capture interface(s), comma-separated, or 'any' (receive-only)")
    src.add_argument("--pcap", help="replay a pcap/pcapng file")
    src.add_argument("--self-test", action="store_true")
    src.add_argument("--list-codes", action="store_true")
    src.add_argument("--tcpdump-filter", action="store_true", help="print a capture filter for tcpdump")
    ap.add_argument("--out", help="append JSON-lines findings here (default stdout)")
    ap.add_argument("--timeout", type=float, help="stop live capture after N seconds")
    ap.add_argument("--no-promisc", action="store_true")
    ap.add_argument("--no-filter", action="store_true", help="read every packet instead of filtering in the kernel")
    ap.add_argument("--cooldown", type=float, default=60.0, help="seconds between repeats of one finding")
    ap.add_argument("--max-read", type=int, default=4 << 20, help="largest NFS over RDMA request to accept, bytes")
    ap.add_argument("--max-xfer", type=int, default=32 << 20, help="largest NVMe/TCP command to accept, bytes")
    ap.add_argument("--churn", type=int, default=50, help="unused connections in 10 s that count as churn")
    ap.add_argument("--digest-budget", type=int, default=1 << 20, help="bytes of checksums to verify per second (0 = none)")
    a = ap.parse_args(argv)
    if a.list_codes:
        print(json.dumps({c: {"severity": s, "class": k, "cve": v, "title": t}
                          for c, (s, k, v, t) in REGISTRY.items()}, indent=1))
        return 0
    if a.tcpdump_filter:
        print(tcpdump_filter())
        return 0
    if a.self_test:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import rdmawatch_selftest
        return rdmawatch_selftest.run()
    eng = Engine(cooldown=a.cooldown, max_read=a.max_read, max_xfer=a.max_xfer, churn=a.churn, digest_budget=a.digest_budget)
    out = open(a.out, "a") if a.out else sys.stdout
    try:
        if a.pcap:
            last = 0.0
            for ts, lt, frame in read_pcap(a.pcap):
                last = max(last, ts)
                for f in eng.process(frame, ts, lt):
                    out.write(json.dumps(f) + "\n")
            for f in eng.finish(last):
                out.write(json.dumps(f) + "\n")
        elif a.iface:
            live([i for i in a.iface.split(",") if i], eng, out, a.timeout, not a.no_promisc, not a.no_filter)
        else:
            ap.error("one of --iface, --pcap, --self-test, --list-codes, --tcpdump-filter is required")
    finally:
        if out is not sys.stdout:
            out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
