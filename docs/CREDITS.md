# Credits & Attribution

Ragnar is supported by people's work. This file records, in more detail than the
[README credits table](../README.md#-credits--attribution), the people whose research and
engineering make Ragnar possible.

## Solarflere — the CVE research behind the passive detection suite

Every CVE that Ragnar's passive watchers and vendor guards can detect was identified,
researched and curated by **[Solarflere](https://www.instagram.com/solarflere)**, who
co-authors the [Authority Verification](nettools.md) suite (Diagnostics, Switch &
L2/L3, Interfaces). Ragnar turns that research into detectors — the vulnerability corpus
behind them is Solarflere's work.

### By the numbers

- **590 CVEs detected from the wire**, out of **698** distinct CVE IDs named in Ragnar's
  code. The other 108 are named but not detected: 99 as context, 6 as **active** checks in
  the BLE Pentest action (which transmits, so it is not part of the passive suite) and 3 in
  detector card text. [Named, not detected](#named-not-detected) gives the reason for each
  group, and the generated **[CVE Index](CVE.md)** lists every ID with its detector and status.
- **76 of the detected CVEs are on CISA's Known Exploited Vulnerabilities (KEV) catalog**,
  21 of them with known ransomware use. 20 more KEV CVEs are named as context.
  [CISA KEV coverage](#cisa-kev-coverage) lists them by detector.
- **28 years of coverage**, from **CVE-1999-0113** (the rlogin `-froot` bypass) to
  **CVE-2026-157642** (BunkerBuster, the Linux IPv6 conntrack bug that lets a shaped first
  fragment show the firewall an allowed port while the stack delivers to another).
- **Weighted to the current threat wave:** well over half of the named IDs (419 of 698) are
  from 2023–2026: 65 from 2023, 80 from 2024, 67 from 2025 and 207 from 2026. Another 142 are
  from 2020–2022 (38 / 55 / 49).
- **About 50 passive watchers** from L2 to L7, including the timing- and forwarding-plane
  watchers (BFD, PTP, SR-MPLS) and the IPsec / IKE key-exchange posture detector, plus
  **eleven vendor CVE guards**: ten in-app (Cisco, Juniper, Arista, Comware, MikroTik,
  Aruba, APC, Liebert, Linux, Samba) and **Dell Guard** as a standalone daemon.
- **66 self-test suites** check every detector offline; see the end of this page.

_Counts, including KEV status, are taken from the [CVE Index](CVE.md) on 29 December 2026
(after Samba Guard and SMB & Kerberos Watch v8; KEV catalog 2026.12.29). The index is regenerated with every detector
change and checks each CVE against the latest KEV catalog, so if this page and the index ever
disagree, the index is the current one._

### CISA KEV coverage

The KEV CVEs each detector identifies on the wire. † marks known ransomware use. A CVE that
two watchers detect is listed under both, so the rows add up to more than 76. The generated
list is in the [CVE Index › CISA KEV](CVE.md#cisa-kev).

| Detector | KEV CVEs detected |
|---|---|
| HTTP Watch (37) | **Shellshock** CVE-2014-6271 / CVE-2014-6278 / CVE-2014-7169 · **MS15-034** CVE-2015-1635 · HTTP.sys Accept-Encoding CVE-2021-31166 · **NemesIIS** CVE-2026-142748† · IIS **path equivalence** CVE-2026-105519 · **IIS2Bleed** CVE-2026-145705 · **HTTP/2 Rapid Reset** CVE-2023-44487 · Struts S2-016 CVE-2013-2251, S2-032 CVE-2016-3081, S2-045 CVE-2017-5638† · **Drupalgeddon 2 / 3** CVE-2018-7600† / CVE-2018-7602† · **ProxyLogon** CVE-2021-26855† · **ProxyShell** CVE-2021-34473† · **ProxyNotShell** CVE-2022-41040† · **Log4Shell** CVE-2021-44228† / CVE-2021-45046† · **Spring4Shell** CVE-2022-22965 · **ToolShell** CVE-2025-49706† · **React2Shell** CVE-2025-55182† · Drupal placeholder-key SQL injection CVE-2026-9082 · Drupal **Fail2Install** CVE-2026-132165 and installer reopen CVE-2026-136716 · Drupal **JSON:API** access bypass CVE-2026-154269 · WordPress pagename traversal CVE-2026-87902, REST batch desync CVE-2026-63030, `author_exclude` CVE-2026-60137 and upgrade-staging race CVE-2026-119977 · vBulletin `widget_php` render CVE-2019-16759 · cPanel session-file injection CVE-2026-41940† · ScreenConnect SetupWizard bypass CVE-2024-1709† · Apache Axis SOAP Fault CVE-2026-90436 · **PHP2Shell** CVE-2026-109618 / CVE-2026-109619 · **Brotli** block-switch write CVE-2026-111497 |
| SNMP Watch (8) | Cisco IOS / IOS XE SNMP RCE CVE-2017-6736 / -6737 / -6738 / -6739 / -6740 / -6742 / -6743 / -6744 |
| RPC / NetLogon Watch (6) | **Zerologon** CVE-2020-1472† · **PrintNightmare** CVE-2021-1675† / CVE-2021-34527† · **PetitPotam** CVE-2021-36942† · LSA coercion CVE-2022-26925 · HTTP.sys Accept-Encoding CVE-2021-31166 |
| Juniper Guard (4) | Junos J-Web chain CVE-2023-36844 / CVE-2023-36845 / CVE-2023-36846 / CVE-2023-36847 |
| SMB / Kerberos Watch (3) | **EternalBlue** CVE-2017-0144† · **SMBGhost** CVE-2020-0796† · reflective relay CVE-2025-33073 |
| SMTP Watch (3) | Exim CVE-2019-10149, CVE-2019-16928 and CVE-2018-6789† |
| DHCP Guardian (3) | **Shellshock** via DHCP CVE-2014-6271 / CVE-2014-6278 / CVE-2014-7169 |
| Cisco Guard (3) | NX-OS command injection CVE-2024-20399 · IOS / IOS XE SNMP CVE-2025-20352 · Catalyst SD-WAN Manager CVE-2026-20133 |
| MikroTik Guard (3) | RouterOS SMB overflow CVE-2018-7445 · Winbox file read CVE-2018-14847 · **MikroTrick** CVE-2026-86060 |
| Relay / Coercion Watch (2) | **PetitPotam** CVE-2021-36942† · LSA coercion CVE-2022-26925 |
| LDAP Watch (2) | **Log4Shell** delivery CVE-2021-44228† / CVE-2021-45046† |
| One each | TLS Watch: **Heartbleed** CVE-2014-0160 · Cert Watch: **CurveBall** CVE-2020-0601 · DNS Watch: **SIGRed** CVE-2020-1350 · FTP Watch: ProFTPD mod_copy CVE-2015-3306 · Telnet Watch: inetutils telnetd auth bypass CVE-2026-24061 · CDP Watch: **CDPwn** CVE-2020-3118 · BFD Watch: Cisco BFD DoS CVE-2018-0155 · APC Guard: **Ripple20** CVE-2020-11899 · Arista Guard: EOS tunnel decapsulation CVE-2026-7473 · Samba Guard: **SambaCry** CVE-2017-7494† |

Of the 20 KEV CVEs named as context only, 19 are in HTTP Watch: the follow-on halves of chains
whose first half it detects (the ProxyLogon steps after its SSRF, CVE-2021-26857,
CVE-2021-26858 and CVE-2021-27065; the Exchange chain CVE-2021-31207,
CVE-2021-34523 and CVE-2022-41082, OWASSRF CVE-2022-41080, the ToolShell
deserialization CVE-2025-53770, and the ScreenConnect ZipSlip CVE-2024-1708†, reached
only through the CVE-2024-1709 bypass it flags), two more ScreenConnect CVEs with nothing
distinct on the wire (the ViewState deserialization CVE-2025-3935, signed with stolen
machine keys, and the client-side CVE-2026-84869 on the encrypted 8041 relay), three Struts OGNL bugs whose expression sits in a
free-form location (CVE-2017-9791, S2-057 CVE-2018-11776, S2-061 CVE-2020-17530), the
Confluence OGNL bug CVE-2022-26134, kept as the contrast that defines the Struts gate,
three N-central CVEs with no published mechanism (CVE-2026-18556, CVE-2026-18577,
CVE-2026-86218), and the vBulletin tab-panel bypass of the `widget_php` fix
(CVE-2020-17496): a tabbed container with a PHP module child is also a legitimate
site-builder setup, so the self-test asserts it stays silent. The 20th is in RMM Watch:
SimpleHelp's path traversal CVE-2024-57727†, named only to explain why SimpleHelp has no
session rule (every published SimpleHelp signature is that exploit, not a session).

### Coverage by plane

What each watcher detects today. Version history is in the [release log](releases.md); every
finding code is documented in [nettools.md](nettools.md).

#### Discovery and switching (L2)

- **LLDP Watch** covers 31 LLDP parser CVEs across fourteen families: lldpd and its
  Ruckus derivative (CVE-2015-8011 / CVE-2015-8012 / CVE-2020-27827), Cisco
  FXOS/NX-OS/IOS/ACI (CVE-2018-0395, CVE-2021-34703, CVE-2023-20089, CVE-2024-20294,
  CVE-2026-20010), Cisco SB220 (CVE-2021-34779 / CVE-2021-34780) and RV routers
  (CVE-2021-1309 / CVE-2021-1251 / CVE-2021-1308), Juniper l2cpd (CVE-2018-0007,
  CVE-2020-1641, CVE-2021-0277, CVE-2023-36849, CVE-2024-21618), Open vSwitch
  (CVE-2022-4337 / CVE-2022-4338), Aruba (CVE-2020-7121, CVE-2021-34618), Fortinet
  (CVE-2021-26111 and the FortiSwitchAX OUI-overflow RCE **CVE-2026-22627**), TRENDnet
  (CVE-2021-33315 / 33316 / 33317), QNAP QSS (CVE-2021-28801), PAN-OS (CVE-2025-0116),
  SonicWall SWS (CVE-2021-20024) and NVIDIA Cumulus Linux (**CVE-2026-24184**, a buffer
  overflow in its lldpd-derived daemon whose advert names Cumulus, not lldpd). It detects the malformed frame structurally, whichever
  stack it targets, and labels the advertised-version screen a note, not a verdict.
- **CDP Watch** screens 25 CDP-plane CVEs: the Armis **CDPwn** five (CVE-2020-3110 / 3111
  / 3118 / 3119 / 3120) widened by the **LCDPwn** successor and its cross-vendor arm — the
  Video Surveillance 7000/8000 camera set (CVE-2020-3505 / 3506 / 3507 / 3543 / 3544,
  CVE-2021-1131 / 1521 / 1563 / 1564), IP Phone 68xx/78xx/88xx (CVE-2021-1379,
  CVE-2022-20968), NX-OS/FXOS code execution (CVE-2022-20824), the Cisco ATA 190/191/192
  cluster (CVE-2022-20688 / 20689 / 20690 / 20691 / 20766), Unified CM (CVE-2022-20804),
  FortiSwitch (CVE-2021-26111) and lldpd (CVE-2023-41910). A byte-level TLV parser catches
  the exploit shapes directly — oversized DeviceID/PortID, format-string TLVs, malformed
  Power-Request and Addresses counts, and the per-address-record protocol_type/length and
  allocation/copy mismatches behind the lldpd out-of-bounds read — while the
  advertised-version match is a screening note, not a verdict (plain IOS/IOS-XE excluded,
  and an ATA guarded off the IP-Phone family by a negative lookahead). The same scan reads
  UDLD and screens its two CVEs (CVE-2021-1368, CVE-2021-34714), taking the OS family from
  the CDP identity of the same source.
- **LACP Watch** correlates a malformed LACPDU with a member flap into
  `LACP-MALFORMED-INDUCED-FLAP` (CVE-2024-30388 class, effect not signature).
- **ARP Watch** flags ARP request rate/breadth and gratuitous floods — the shared shape
  behind the Juniper ARP control-plane DoS family (CVE-2018-0063 / CVE-2019-0033 /
  CVE-2021-0216 / CVE-2021-0292), attached as related context, not a per-CVE
  identification.
- **CFM Watch** watches IEEE 802.1ag CFM / ITU-T Y.1731 on EVC trunks. It detects the Junos
  cfmd crash shape CVE-2020-1639 from CFM bounds violations and correlates the
  CVE-2025-52961 load pattern, labelled low confidence because its trigger is valid traffic.

#### First hop, DHCP and multicast

- **DHCP Guardian** scans DHCP options for **TunnelVision** (CVE-2024-3661, option 121/249
  covering the default route — VPN decloaking), **DynoRoot-class** command injection
  (CVE-2018-1111, shell metacharacters in a text option) and **Shellshock via DHCP**
  (CVE-2014-6271 and its function-import siblings CVE-2014-7169 / -6277 / -6278 / -7186 /
  -7187): the exact bash function-import prefix `() {` at the start of any field a DHCP hook
  exports to a shell, across DHCPv4 (option 52 overload into `sname`/`file`, option 82 / 125
  sub-options, decoded option 119 names) and DHCPv6 (every option through relay and IA
  nesting). The two Microsoft DHCP heap-overflow CVEs (CVE-2026-50518 / CVE-2026-56159) are
  deferred: no trigger has been published, so no passive signature exists yet.
- **ICMP Watch**'s ICMPv6 RA parser detects **Bad Neighbor** (CVE-2020-16898) and the
  DNSSL-option DoS (CVE-2020-16899 Windows / CVE-2020-25583 FreeBSD rtsold).
- **IGMP / MLD Watch** flags malformed multicast control — fragmented membership
  (CVE-2019-5608), invalid group-record type (CVE-2025-50681) and query source-count
  overrun (CVE-2026-53275) — in both address families.

#### Routing and forwarding

- **EIGRP Watch** names three CVEs on shapes it already detects: the K-value / Goodbye
  adjacency reset (CVE-2005-4436), weak or absent authentication (CVE-2005-4437) and an
  unauthenticated Update-class flood (CVE-2026-20222, Cisco ASA/FTD).
- **IS-IS Watch** reads two IOS XR feature exposures from the wire: multi-instance IS-IS via
  the Instance-Identifier TLV #7 (CVE-2026-20074) and SR/Flex-Algo signalling via
  Router-Capability TLV #242 sub-TLVs (CVE-2024-20406). CVE-2024-20312 is excluded (no
  passive signature).
- **SR-MPLS Watch** catches an **unvalidated Segment-Routing TLV-length overrun**
  (`SRM-SR-TLV-OVERRUN`) byte-level, over MPLS, SRv6, OSPFv2-SR and **OSPFv3 Segment
  Routing** (RFC 5340 / RFC 8362 extended LSAs / RFC 8666), and names the SR control-plane
  parser CVEs it catches on the wire: BGP Prefix-SID (CVE-2023-31490 / CVE-2024-31948) and
  OSPF SR opaque-LSA (CVE-2024-31950 / CVE-2024-31951). Its `CVE_REFERENCES` table records
  the SR-plane CVEs that are disputed, owned by the BGP / IS-IS / OSPF watchers, or
  reference-only — the FRR ospf6d crash CVEs CVE-2025-61101 / -61103 / -61106 / -61107,
  whose receiver-side `debug` precondition cannot be observed passively.
- **BGP Path Watch** and **OSPF Watch** name their malformed-attribute / opaque-LSA CVE
  corpora as **posture advisories** — FRR / GoBGP / Juniper byte-level parser bugs (BGP:
  CVE-2022-40302/43681, CVE-2023-41358/47234/47235, CVE-2024-30395,
  CVE-2026-37457/37458/37459/37461/37462; OSPF: CVE-2025-61099/61103/61104/61106) —
  because the text-based watchers cannot reconstruct the malformed bytes. SR-MPLS Watch
  detects the OSPF SR opaque-LSA overruns byte-level, and the standalone BGP tap does the
  byte-level BGP detection. OSPF Watch also flags an OSPFv3 **Instance-ID anomaly** (a rogue
  parallel instance or spoofing tell).
- **BFD Watch** detects an **auth-bypass teardown** (CVE-2026-73458, Arista EOS, CWE-303 —
  a Down whose auth type/key-id departs from the session's established profile) and a
  **micro-BFD flap storm** (CVE-2026-33800, Juniper MX PFEMAN/FPC crash), and names
  CVE-2018-0155 and CVE-2023-20049 (Cisco IOS XR BFD hardware-offload crash) on its
  malformed/truncated-header codes.

#### Time plane

- **NTP Watch**, over IPv4 and IPv6, names monlist amplification (CVE-2013-5211), spoofed
  Kiss-o'-Death (CVE-2015-7704/7705), loopback-source ACL bypass (CVE-2014-9298/9751), the
  zero-origin sync block (CVE-2020-11868), the ntpd oversize-datagram crash (CVE-2016-9312)
  and the ntpsec mode-6 `count` overrun (CVE-2019-6444 / CVE-2019-6443).
- **PTP Watch** covers linuxptp **forwarding over-read** (CVE-2021-3570) and **one-step Sync
  length abuse** (CVE-2021-3571), the gPTP **peer-delay requester flood** (CVE-2024-42861)
  and the Arista EOS **invalid-TLV agent restart** (CVE-2021-28510). It also reads
  **SyncE**'s ESMC control channel.

#### Management and discovery services

- **SNMP Watch** reads raw BER off the wire for **USM HMAC truncation** (CVE-2008-0960),
  **Cisco SNMP RCE** (CVE-2017-6736..6744), the **snmptrapd overflow** (CVE-2025-68615) and
  **net-snmp VACM malformed-OID** (CVE-2022-24805/24807/24809/24810).
- **SSDP / UPnP Watch** detects **CallStranger** (CVE-2020-12695), the lone spec-level GENA
  flaw: a `SUBSCRIBE` whose `CALLBACK` points off-link turns the device into a reflector /
  data-exfiltration relay, independent of device age. Its other codes cover discovery (SSDP
  over UDP/1900 + IPv6 FF0X::C), GENA eventing and IGD port-mapping control — reflection /
  amplifier posture, advert spoofing and WAN-side or third-party IGD pinholes — with full
  IPv4/IPv6 parity and no learning period. Vendor / implementation bugs (libupnp,
  MiniUPnPd, the Windows SSDP service) are deliberately out of scope.

#### DNS

**DNS Watch** reads DNS responses, all from the wire:

- **DNSSEC and resolver attacks:** **KeyTrap** (CVE-2023-50387), **NSEC3** DoS
  (CVE-2023-50868), **NXNSAttack** (CVE-2020-8616), **MaginotDNS** cache poisoning
  (CVE-2021-25220), **DNSBomb** (CVE-2024-33655) and **SAD DNS** (CVE-2020-25705). The active
  DNS Doctor adds KeyTrap / NSEC3 posture.
- **Malformed-record parser bugs:** compression-pointer loops (CVE-2026-81642 Unbound,
  CVE-2026-2291 / CVE-2026-5172 dnsmasq) and malformed DNSKEY rdata (CVE-2025-8677 BIND,
  CVE-2026-4890 / CVE-2026-4891 dnsmasq).
- **DNSSEC structural integrity:** RRSIG labels below the signer — cross-zone wildcard
  cache poisoning (CVE-2026-11721 BIND / CVE-2026-52688 PowerDNS Recursor / CVE-2026-44690
  Unbound) — and RRSIG label overrun,
  NSEC chain escape (CVE-2026-13321), NSEC3 apex-hash impersonation (CVE-2026-10723) and
  NSEC/NSEC3 coexistence (CVE-2026-13204).
- **Protocol abuse:** SVCB AliasMode fan-out (CVE-2026-81563 / CVE-2026-81736), duplicated
  EDNS options (CVE-2026-42944), duplicate-RR floods (CVE-2026-75029), TKEY queries
  (CVE-2026-76163) and an unsigned multi-message zone transfer (CVE-2026-19033). Three CVEs
  are named on existing detections: excessive key-tag matching (CVE-2026-19668),
  unsolicited-RR acceptance (CVE-2025-40778) and the weak source-port/query-ID PRNG
  (CVE-2025-40780).
- **Windows and BIND server bugs:** **SIGRed** (CVE-2020-1350, CVSS 10.0 — the oversized
  SIG/KEY record Windows DNS mis-sizes) and the BIND **IXFR SOA-owner-not-apex** assertion
  that deletes the zone's SOA and terminates named (CVE-2021-25214).
- **Dynamic updates (RFC 2136):** an unsigned or TSIG-**bypassed** update the zone
  *accepted* — a completed authentication bypass, not an attempt (CVE-2017-3143) — with
  the BIND GSS-TSIG SPNEGO overflows (CVE-2020-8622 / CVE-2020-8625 / CVE-2021-25216) folded
  into the TSIG/TKEY decode.
- **Name-resolution fallbacks:** the **MS16-077 WPAD** flaw exploited *via NetBIOS name
  responses* (CVE-2016-3213 / CVE-2016-3236), detected as the WPAD *query* over NBT-NS — the
  vulnerable state the host is in (the poisoned *answer* stays with SMB Watch).
- **mDNS scope (UDP/5353):** the RFC 6762 / CERT **VU#550620** family — a hop-limit ≠ 255
  violation, and off-link mDNS source / open-reflector detection (CVE-2015-2809 Avahi,
  CVE-2017-6520 eCos, CVE-2015-1892 OS X), armed from the capture interface's own subnets.
- **SPF / libspf2:** SPF records are the one piece of DNS content a mail server *compiles*,
  and these are the TXT-record shapes that reach libspf2's parser bugs: an uppercase macro
  letter that routes expansion through the `url_encode` `sprintf` (CVE-2021-33912) or its
  reversing variant (CVE-2021-33913), an `exp=` explanation TXT large enough to exhaust the
  511-byte compile budget (CVE-2021-20314), and a term packing ~127 macro variables to
  underflow the budget arithmetic (CVE-2023-42118).

#### TLS, certificates and cryptography

- **TLS Watch** detects **Heartbleed** (CVE-2014-0160, the cleartext heartbeat over-read
  shape), the **oversized DH prime** client DoS (CVE-2018-0732, read from the
  ServerKeyExchange), and two CVEs read off cleartext framing: **CVE-2026-52346** (MikroTik
  RouterOS `xt_tls` out-of-bounds read from an unvalidated SNI `host_name` length — pure
  arithmetic on the four RFC 6066 nested lengths, high when the declared length passes the
  handshake message, warn for an inner-container overrun, on TLS/DTLS/QUIC) and
  **CVE-2026-47291** (the `http.sys` per-request buffer-reference-array integer overflow,
  MSRC 9.8 — a run of client application_data records with no server response, the
  non-full ones the primary signal, reachable over TLS and HTTP/1.x only).
- **Cert Watch**, the passive X.509 triage daemon, reads six CVEs from the certificate's own
  bytes: **CurveBall** (CVE-2020-0601 — explicit EC parameters matching a standard curve
  except the base point, read from the original DER because `cryptography` normalizes it
  away), **CVE-2022-0778** (explicit EC parameters declaring a non-prime field — the OpenSSL
  `BN_mod_sqrt` infinite loop), **ROCA** (CVE-2017-15361 — the Infineon RSA key-generation
  fingerprint), **CVE-2025-58188** (a DSA public key that can panic Go programs validating the
  chain) and the eMudhra pair **CVE-2026-111943 / CVE-2026-111944** (intermediate CAs whose
  P-384 private keys were tiny integers, found by comparing the public point against the small
  multiples of the base point). The recoverable-key and DSA checks cover every certificate in
  the chain, and the same detectors run in the on-demand Cert Watch card. Handshake-level CVEs
  stay with TLS Watch.
- **The same cryptographic weakness is named everywhere it appears:** **SWEET32**
  (CVE-2016-2183) in TLS, SSH and IKE; **D(HE)at** (CVE-2002-20001 / CVE-2022-40735 /
  CVE-2024-41996) across TLS, SSH and IPsec; and **Logjam / weak DH** (CVE-2015-4000) in IKE.

#### HTTP, h2c and gRPC

**HTTP Watch** reads cleartext HTTP/1.x, h2c and gRPC. Attack-shaped requests are reported
as attempts, never as a claim that the target is vulnerable. It watches the cleartext hop
(often the TLS-offload hop in front of the server), so silence on a connection that is TLS
end to end is not evidence of safety.

- **Request smuggling** is one RFC 9112 grammar engine: a Content-Length framer and a
  Transfer-Encoding framer run side by side, and a desync is reported when they end a
  message at different offsets *and* the leftover parses as a request line. The smuggling
  CVEs ride on it as screening rows: Netty's HTTP/1.0 Content-Length guard
  (CVE-2026-42584), chunk-size overflow (CVE-2026-42580) and quoted chunk extensions
  (CVE-2026-42585), Jetty's "funky chunks" (CVE-2026-2332) and http4s Ember's
  case-sensitive Transfer-Encoding (CVE-2026-69205).
- **HTTP.sys:** **MS15-034** (CVE-2015-1635, a Range end at or beyond 2^63 parsed as an
  integer rather than string-matched), and the Accept-Encoding crash and trailer cases
  (CVE-2021-31166 / CVE-2022-21907), co-detected with RPC / NetLogon Watch.
- **IIS:** **NemesIIS** (CVE-2026-142748, CISA KEV), an ASP.NET cookieless session token and a
  dots-only path segment in one request target, high as the traversal probe and critical with a
  non-ASCII VB quote or line break (the compile breakout); the token grammar and the breakout
  characters are ported from `System.Web`'s and Roslyn's own source. **IIS2Bleed**
  (CVE-2026-145705, CISA KEV since 16 December 2026), a server's range response that ends before it starts, in its header or in
  any part of a multi-range answer: the HTTP.sys memory leak itself, named over h2c and reported
  without a CVE over HTTP/1.1. The leaked bytes are never kept. IIS **path equivalence**
  (CVE-2026-105519, CISA KEV), a cookieless token and a `..` segment right before the `?`, which
  returns a page's source: critical as sent, high when it only forms after one percent-decode,
  critical again on an Exchange server, where that spelling can crash the OWA or ECP worker.
- **Oracle Database:** **Oracle24Shell** (CVE-2026-127507), the pre-authentication underflow in
  Oracle XML DB's HTTP login parser: an `aws` or Basic Authorization header whose quoted user name
  reaches the `:` with no closing quote, read on any HTTP port (XDB's own included) and inside TNS
  on the Oracle listener. The credential is never kept. A TNS CONNECT asking the listener for XDB
  over HTTP is reported as posture, with no CVE claim.
- **h2c / gRPC:** **HTTP/2 Rapid Reset** (CVE-2023-44487, scaled to the server's own
  `MAX_CONCURRENT_STREAMS`), CONTINUATION and HPACK abuse (CVE-2023-32731 / CVE-2023-33953)
  and the gRPC te / `:scheme` header abort (CVE-2023-1428).
- **Credentials in the clear,** including the FS S3150-8T2F credential cookie
  (CVE-2025-25613). Every password, token and cookie value is replaced by an 8-hex SHA-256
  tag before it reaches a finding.
- **Injection and RCE payloads,** read from bodies decoded every way an affected server
  might: **Shellshock** in any header (CVE-2014-6271, with CVE-2014-7169 / -6277 / -6278 /
  -7186 / -7187); **Java4Shell** Base64 padding no encoder produces (CVE-2026-114938);
  **Spring4Shell** class-path binding (CVE-2022-22965, and the original CVE-2010-1622);
  **React2Shell** Flight property-path references (CVE-2025-55182 / Next.js
  CVE-2025-66478); **Log4Shell** on the injection side (CVE-2021-44228 / CVE-2021-45046) and
  **Text4Shell** (CVE-2022-42889) — a `jndi` / `script` / `url` / `dns` lookup in a header,
  cookie, URL or query, with the libraries' own substitution grammar evaluated by a walker
  held against the real engines, so `${${lower:j}ndi:…}`-style obfuscation cannot hide it.
- **PHP:** the **PHP2Shell** memory leak, read as an oversized PHP session cookie
  (CVE-2026-109618 / CVE-2026-109619, lengths only); **phpAfterShell** (CVE-2026-126714), a
  PHP serialized-object header in a multipart parameter that the upload-progress handler
  stores in the session, decoded exactly as PHP was measured to decode it; and the
  **Brotli** decoder block-switch out-of-bounds write (CVE-2026-111497), checked with the
  host's own libbrotli only after proving that library carries the fix.
- **Apache Struts,** each a parameter name or message structure tested against the target's
  own grammar: **S2-045 / S2-046** OGNL in a Content-Type meeting all three evaluation
  conditions or in a multipart filename (CVE-2017-5638), file-upload property overwrites
  (CVE-2024-53677 / CVE-2023-50164, S2-066 / S2-067), navigation-prefix OGNL
  (CVE-2013-2251, S2-016) and DMI `method:` OGNL (CVE-2016-3081, S2-032).
- **Other frameworks:** the Rack `_method` upcase overflow **Ruby2Shell** (CVE-2026-132825);
  an Apache Axis 1.x inbound SOAP Fault with an `exceptionName` (CVE-2026-90436); the
  N-central `;` path parameter + escaped `Forwarded` access-control bypass (CVE-2026-86206);
  and **Django4Shell** (CVE-2026-124827, and the spatial-lookup half CVE-2026-15307) — a
  GeoDjango raster definition carrying every key Django needs to create a raster with a
  file-backed driver, read with Django's own parsing and Django 6.1.4's patch inverted.
- **Exchange and SharePoint,** each rule the vendor's own check inverted: **ProxyLogon**
  (CVE-2021-26855, an `X-BEResource` host part that fails `Uri.CheckHostName`),
  **ProxyShell / ProxyNotShell** (CVE-2021-34473 / CVE-2022-41040, the explicit-logon strip
  that moves an autodiscover request onto another handler — keyed on the strip, so
  re-encoded targets cannot evade it) and **ToolShell** (CVE-2025-49706 and its
  trailing-slash patch bypass CVE-2025-53771, a sign-out Referer on a request to `ToolPane`).
- **Docker Engine API and BuildKit,** with the daemon recognised by the headers it sets on
  every response rather than by its port: runc **Leaky Vessels** (CVE-2024-21626), a
  container working directory inside a leaked runc descriptor, with the `..` walk
  deliberately left unresolved; the Docker **AuthZ plugin bypass** (CVE-2024-41110), the
  chunked-JSON and raw-`/auth` framings that kept the body away from a pre-fix plugin,
  checked against moby's own gate code; and the **BuildKit gateway entitlement bypass**
  (CVE-2024-23653, the third Leaky Vessels CVE), an interactive container asking for host
  networking or insecure mode its build was never granted, judged only against a build
  whose grants were actually seen.
- **Drupal,** for sites recognised from Drupal's own response headers, each decoded exactly
  as PHP and Drupal decode it: an installer reopened on an installed site (**Fail2Install**
  CVE-2026-132165, and CVE-2026-136716), the `.htaccess` PATH_INFO PHP-execution bypass,
  **Drupalgeddon** render-array keys (CVE-2018-7600, CVE-2018-7602) and SQL-placeholder key
  injection (CVE-2026-9082, and the original Drupageddon CVE-2014-3704). **httpoxy**
  (CVE-2016-5385) is caught on any site. On any site too, from the request alone: the
  **JSON:API access bypass** (CVE-2026-154269, SA-CORE-2026-020, which Drupal says is being
  exploited), a filter or sort path that goes on past `target_id` or `target_revision_id` and lets
  an anonymous caller infer fields it cannot read (critical when it reaches a user's mail or password
  hash; the filter value is never kept). A JSON:API response listing the resources it withheld is
  reported as posture, with no CVE claim.
- **WordPress core,** each rule WordPress's own fix inverted: a double-encoded `pagename`
  traversal into the page-template include (CVE-2026-87902), a REST batch member PHP cannot
  parse that shifts later requests onto the wrong handler (CVE-2026-63030), a non-integer
  `author_exclude` (CVE-2026-60137), requests under `wp-content/upgrade/` (CVE-2026-119977),
  and **Comment2Shell** (CVE-2026-93485), a raw line break inside a comment's blockquote
  `cite`.
- **vBulletin,** each value decoded as PHP builds `$_POST` and as vBulletin resolves the
  route: **vBulletin2Shell** (CVE-2026-137330), a settings value PHP's own `unserialize()`
  grammar would turn into an object, critical when the `[ATTACH=CONFIG]` tag that triggers
  it rides along, and the `widget_php` render (CVE-2019-16759, CISA KEV), PHP code handed to
  the widget template, always critical. The code itself is never logged.
- **cPanel and Basic auth,** from RFC 7617's rule that a decoded Basic credential carries no
  control characters: a CR or LF in a cPanel credential (a cPanel session cookie, or one of cPanel's
  ports) is the session-file line injection that forges a root session (CVE-2026-41940, CISA KEV,
  known ransomware use), and any control byte elsewhere is flagged without a CVE. Only the injected
  key names are reported, never the credential.
- **ProxyLogon write stage,** from Microsoft's own `Test-ProxyLogon.ps1`: a ProxyLogon finding
  whose redirected request resets an OAB virtual directory is marked as the web-shell write
  (CVE-2021-26858 / CVE-2021-27065, CISA KEV), separating a likely compromise from an attempt.
  The two stay context in the index, because the mark rides on the CVE-2021-26855 finding.
- **ConnectWise,** ScreenConnect and Automate as one stack, since they often share a server: a
  `SetupWizard.aspx` segment followed by a `/` is the fix for the ScreenConnect setup-wizard
  takeover inverted (CVE-2024-1709, CISA KEV, known ransomware use; high on the GET that opens
  the wizard, critical on the POST that creates the administrator), and Automate agent traffic
  under `/LabTech/` over plain HTTP is the enabling condition of CVE-2025-11492, reported as an
  exposure once per agent and server per day. A program or installer the agent downloads over
  plain HTTP gets its own finding, the leg CVE-2025-11493's file swap rides; that CVE stays
  context, because the finding is filed under CVE-2025-11492.

#### Windows and Active Directory

- **SMB / Kerberos Watch** names **SMBGhost** (CVE-2020-0796 — both the SMB 3.1.1
  compression-negotiation exposure and the compression-transform 32-bit-overflow exploit),
  the **EternalBlue** TRANS2 SESSION_SETUP primitive (CVE-2017-0144), **RC4-MD4** Kerberos
  downgrade injection (CVE-2022-33679 / CVE-2022-33647 — etype -128 offered, granted, or
  advertised in a KRB-ERROR PA-ETYPE-INFO2) and the **reflective-relay** primitive
  (CVE-2025-33073 — client == server, or a marshalled CREDENTIAL_TARGET_INFORMATION blob in
  a name/SPN). Its engine's v8 adds the **SMB session takeover** (CVE-2026-120972 in Samba and
  CVE-2026-69676 in Windows): one SMB2/3 session that signs in again as a different user, graded
  by the server's answer, critical when it accepted and high when it refused.
- **RPC / NetLogon Watch** grades off the cleartext RPC security trailer, interface UUID and
  opnum. It covers **Zerologon** (CVE-2020-1472); **PrintNightmare** (CVE-2021-1675 /
  CVE-2021-34527, spoolss RpcAddPrinterDriver over `\pipe\spoolss`); the **IRemoteWinSpool
  relay level** (CVE-2021-1678: MS-PAR bound below packet privacy is high posture, and the
  opnum-62 driver install on that session is critical); the **RPC-runtime bind_ack
  underflow** (CVE-2022-26809); **PetitPotam-class LSA anonymous coercion**
  (CVE-2022-26925); the **RemoteRegistry NTLM-relay fallback** (CVE-2024-43532);
  **MadLicense** and the rest of the July-2024 RD Licensing cluster (CVE-2024-38077 / -38074
  / -38076 / -38071 / -38072 / -38073 / -38099); the LSM container-interface pair
  (CVE-2022-37973 / CVE-2022-37998) and the RpcGetSessionIds LSM crash (CVE-2025-26651); the
  **Certighost** AD CS chase (CVE-2026-54121); and the **EventLogin** MS-EVEN backup-write
  cluster (CVE-2025-29969 / CVE-2026-50502). No-CVE surfaces sit alongside: ESC11, MS-DNSP
  ServerLevelPluginDll and the interface inventory.
- **Relay / Coercion Watch** attributes the original **PetitPotam** (CVE-2021-36942) when the
  coercion stream carries `EfsRpcOpenFileRaw` — the one method the August 2021 patch fixed.
- **LDAP Watch** detects the OpenLDAP nested-filter slapd crash (CVE-2020-12243,
  `filter-nest-dos`); **LongLogon** (CVE-2026-41089, the CLDAP netlogon DC-locator ping
  routed to the legacy BuildSamLogonResponse builder plus the DC's own-DNS-name overflow
  precondition); and the **Log4Shell** JNDI delivery leg (CVE-2021-44228 / CVE-2021-45046):
  a directory returning a remote `javaCodeBase` (compromise-class) or a serialized Java
  object (suspicious) to a client, also on the default rogue-JNDI port 1389.
- **RDP Watch** reads the cleartext X.224 Connection Request/Confirm for negotiation posture
  and connection abuse. It has no CVE codes of its own (BlueKeep is below the OS floor).

**AD CS and credential dumping** are split across five watchers, each owning the half of
the attack it can see on the wire. RPC / NetLogon Watch reads AD CS abuse from unsealed
certificate requests — ESC1 / ESC3 / ESC6 / ESC17 and **ESC15** (CVE-2024-49019) — plus
DCSync / DCShadow by host role, LSA secret access (the real DPAPI backup-key path) and the
registry hive save secretsdump uses. SMB Watch sees that hive read back over `ADMIN$` and
deleted, shadow-copy enumeration and direct credential-store reads (no CVE). LDAP Watch adds
the AD CS object writes (ESC4 / ESC5 / ESC10 / ESC13 / ESC14) and a Kerberos tier: AS-REP
roastable accounts decided on the reply, S4U2Self / S4U2Proxy, and the unkeyed S4U checksum
**CVE-2025-60704**. TLS Watch reads the client certificate in TLS 1.2 mutual authentication
for the ESC9 / ESC16 missing-SID condition, and HTTP Watch the ESC8 landing on the AD CS web
enrollment pages (no CVE).

#### Cleartext application protocols and remote login

- **FTP Watch** reads the FTP control channel for the ProFTPD CVEs that are actually visible
  there: **mod_copy** `SITE CPFR`/`CPTO` issued before authentication (CVE-2015-3306) or by
  an anonymous/ordinary session (CVE-2019-12815) — a server-side copy needing no data
  connection, with the server's own `350`/`250` replies confirming acceptance and completion
  — and the **quoted command verb** that drives `make_ftp_cmd` into a one-byte out-of-bounds
  read (CVE-2023-51713), ungated because no legitimate FTP verb opens with a quote. Banner
  version ranges are capped at low confidence and reported as "verify this server", never as
  a vulnerable verdict; vsftpd and Pure-FTPd are out of scope because nothing in them is
  passively detectable at the bar this suite sets.
- **SMTP Watch** does the same for **Exim**: the `${...}` string expansion in a
  `MAIL FROM` / `RCPT TO` address (CVE-2019-10149 — raised to *payload queued* when the
  server itself answers 2xx to the tainted recipient), a backslash or NUL in a TLS SNI or a
  TLS 1.2 client-certificate DN (CVE-2019-15846), an EHLO/HELO line past the RFC 5321
  512-octet cap — the `string_vformat` heap overflow (CVE-2019-16928), keyed on the
  non-conformant length rather than a proof-of-concept string — and an AUTH base64 token of
  length 4n+3, the `b64decode` over-consume (CVE-2018-6789). These rules are ungated and
  near-zero false-positive by construction, and Exim's three- and four-component version
  numbers are compared in full so a patched 4.90.1 is never read as 4.90.
- **Telnet Watch** covers GNU inetutils telnetd: the `USER="-f root"` NEW-ENVIRON argument
  injection that becomes `login -f root` (CVE-2026-24061) and the LINEMODE SLC
  out-of-bounds write (CVE-2026-32746). It also covers the **encrypt key-id heap overflow**
  (CVE-2011-4862, exploited in the wild in 2011), the pre-auth **EC/EL NULL dereference** and
  its inetd crash loop (CVE-2022-39028) and the Solaris `in.telnetd -f` twin
  (CVE-2007-0882). The **r-services** have their own engines: the rlogin/rsh **`-froot`**
  injection (CVE-1999-0113), the **ftp-data source-port trust bounce** (CVE-1999-0185) and
  netkit **rcp** abuse by a malicious server (CVE-2019-7282 / CVE-2019-7283), plus rexec
  cleartext credentials and `.rhosts` trust — the same `login -f` auth-bypass shape traced
  across twenty-seven years of Unix remote login.

#### Vendor guards

- **Arista Guard** tracks 17 EOS switch/router CVEs across posture / exposure / attack —
  BlastRADIUS (CVE-2024-3596, scoped to Arista hardware learned from LLDP), regreSSHion, the
  gNOI authorization bypass (CVE-2025-1260 / CVE-2025-0936), the actively exploited
  tunnel-decapsulation CVE-2026-7473, and the VLAN / OSPFv3 / CVX / IPsec dataplane shapes.
- **MikroTik Guard** reports the **MikroTrick** chain (CVE-2026-67276 forged-exponent SSH
  key + CVE-2026-86060 crafted-username escalation, exploited in the wild since 2 September
  2026) as an *exposure* finding: the attack runs inside encrypted SSH authentication and can
  never be seen on a tap, so the guard flags RouterOS devices inside the fix train (read
  from MNDP or the cleartext `ROSSSH` banner) that have SSH on the wire — and says plainly
  that silence is not evidence of safety. It also detects the pre-auth SMB1
  SessionSetupAndX crafted-`uniPwdLen` pair (CVE-2026-56719 + CVE-2026-89028, one code for
  both) and the unauthenticated web-management HTTP body-length underflow (CVE-2026-84411)
  — the latter a *structural class*, not a CVE-exact signature, because the malformation was
  withheld by the vendor and CISA, so it reports at medium confidence and raises a
  version-screen posture from MNDP. Two related CVEs are routed to the modules that already
  own the decoder — the `xt_tls` SNI over-read to TLS Watch and the labelled-VPN NLRI
  underflow to BGP Path Watch — rather than duplicated here.
- **APC Guard** watches APC / Schneider Network Management Cards (rack PDUs, ATS, UPS) for
  the **Ripple20** Treck TCP/IP stack bugs: SNMP sysDescr version gates for NMC1/NMC2/NMC3
  against Schneider's per-application table (reported as *version in range*, never
  *vulnerable*), fragmented and trimmed IP-in-IP tunnels (CVE-2020-11896), an ICMP reply
  that quotes memory the packet never carried — heap disclosure seen on the wire
  (CVE-2020-11898), the IPv6 out-of-bounds read (CVE-2020-11899), IPv6-in-IPv4 to a card
  (CVE-2020-11902) and malformed DNS answers (CVE-2020-11901).
- **Liebert Guard** covers Vertiv / Liebert power cards: RomPager **Misfortune Cookie**
  banners (CVE-2014-9222, Liebert MPH rack PDUs) and the oversized-HTTP-method request that
  overflows Liebert RDU101 / IS-UNITY cards (CVE-2025-41426).
- **Linux Guard** covers the Linux kernel's own network stack on every Linux host on the
  segment: the IPv4 TCP-options use-after-free (CVE-2026-98432 — options SYNs, fragmented SYNs,
  split TCP headers and the published options-plus-fragment trigger sequence, with hosts whose
  SYN-ACK echoes the options flagged as reachable), the IPv6 conntrack offset wrap
  (CVE-2026-139281, a pre-Fragment header past byte 255), the **BunkerBuster** conntrack port
  bypass (CVE-2026-157642, a first fragment whose pre-Fragment header shows conntrack an
  allowed port while the stack delivers to another) and the `ip4ip6_err` stack overflow
  (CVE-2026-43037, an ICMPv6 error into an ip4ip6 tunnel whose options-echo copy passes 40
  bytes). It reads wired, USB, Wi-Fi (managed or monitor mode), tunnel and modem interfaces,
  and its daemon watches a mixed set in one sensor.
- **Samba Guard** covers Samba's own code on file servers and Active Directory domain
  controllers, 11 CVEs across SMB, DCERPC, LDAP, Kerberos and DNS: the `svcctl` status reply
  that leaks server memory (CVE-2026-125632), pipe names with a path separator, which are
  **SambaCry** (CVE-2017-7494, CISA KEV with known ransomware use) and the private-socket escape
  (CVE-2023-3961), the
  `vfs_fruit` AppleDouble write (CVE-2021-44142), three LDAP parser bugs (an oversized message
  length CVE-2026-135113, a client-sent response PDU CVE-2026-125628 and the notifying netlogon
  search CVE-2026-142149), an oversized Kerberos TCP message (CVE-2026-120375), Heimdal's FAST
  armor decoder (CVE-2022-44640), an oversized DNS TSIG record (CVE-2026-6949) and the Spotlight
  query loop (CVE-2023-34966). Where the server's answer settles it, the finding says whether
  the server accepted or refused the attack.
- **Cisco Guard**, **Aruba Guard**, **Juniper Guard**, **Comware Guard** and the standalone
  **Dell Guard** (SmartFabric OS10 SSRF egress, CVE-2025-22474) are described in
  [nettools.md › Vendor CVE Guards](nettools.md#vendor-cve-guards); every CVE they track is
  in the [CVE Index](CVE.md).

#### OT / PLC

- **Modbus & LoRaWAN Watch** reads Modbus/TCP, a protocol with no authentication, for what is
  done to the PLCs: off-baseline writes, FC8 Force Listen Only, unit-ID sweeps and Schneider
  UMAS. It follows the **ModiPwn** read-then-reconfigure sequence (CVE-2021-22779) and flags
  the malformed MBAP/PDU framing that triggers the libmodbus out-of-bounds reads
  (CVE-2019-14462 / CVE-2019-14463) and over-length reply (CVE-2024-10918). The libmodbus
  findings are labelled as triggers: the packet is seen, but the PLC's code base is not
  confirmed. In the same scan it reads **EtherNet/IP + CIP** (a device census, sessions with a
  public address, CIP and PCCC writes and CPU mode changes from outside the learned engineering
  hosts — the TURNTAG moves, which need no CVE) and **CODESYS V3**, where it checks the channel
  block bound **PLC2SHELL** breaks (CVE-2026-127148: a block past the negotiated buffer, out of
  order), reporting the in-order overrun that the fix leaves open with no CVE named.

#### Storage and GPU fabrics (RDMA)

- **RDMA Watch** reads the storage and GPU fabric protocols that ride Ethernet: RoCEv2
  (UDP 4791, IPv4 and IPv6), RoCEv1 (EtherType 0x8915), iWARP on any TCP port, NVMe over TCP
  and FCoE with FIP, and on top of them NVMe-oF, NFS over RDMA, iSER, SRP, SMB Direct, RDS,
  SMC-R and RTRS / RNBD. It matches the packet shapes of **112 CVEs** in the Linux kernel's
  Soft-RoCE, Soft-iWARP, NVMe target, SMB Direct (ksmbd), SMC-R, RTRS and FCoE code and the
  FreeBSD NVMe target: bounds that wrap past 2^64 (**CVE-2026-98365**, **CVE-2026-99858**),
  NVMe/TCP write data outside the range the target asked for (**CVE-2023-52454**,
  **CVE-2026-23112**, **CVE-2026-52989**), SMB Direct sizes past what the server accepts
  (**CVE-2025-39943**). Every finding says how sure it is — the exact packet form the CVE
  needs, a behavioural count or timing, or the shape with a checksum most receivers drop — and
  lists the kernel versions with the fix. It also flags RDMA abuse (memory-key guessing,
  handshake floods, forged disconnects, a rogue FCoE switch, a stolen FCoE port name) and
  storage sessions accepted with no authentication.

#### Beyond the CVE corpus

Not every module needs a CVE to earn its place. These detections are not CVE detections
and add nothing to the detected count above:

- **OAM Watch** covers IEEE 802.3ah Link OAM, where no CVE clears the bar. It is still a
  one-frame link blackhole: a forged Loopback Control frame puts the peer into remote
  loopback and discards its traffic. It also flags failure-flag forgery that drives
  protection switches, peer substitution and cleartext MIB reads.
- **CFM Watch** covers forged APS protection switching (forced switch, lockout,
  uncorroborated Signal Fail), forged AIS / CCM, moved or duplicate MEPs, linktrace sweeps, a
  full **ERPS / G.8032 ring-protection** class (R-APS opcode 40, armed against an
  operator-declared ring), **Y.1731 measurement & maintenance** abuse (forged loss/delay,
  TST), **transport** anomalies (CFM tunnelled where it should not be, e.g. inside VXLAN)
  and an **E-LMI** cross-plane class (MEF 16, EtherType 0x88EE): the UNI's CE-VLAN→EVC
  status checked against CFM's continuity picture, armed against an operator-declared EVC.
- **LLDP Watch**'s **DCBX** class (`LLDP-060`..`069`) covers forged ETS bandwidth / PFC /
  application-priority negotiation on the lossless fabric.
- **Device and fabric census without a radio:** SSDP / UPnP Watch fingerprints devices from
  the `SERVER` token and any UPnP device description that crossed the wire (never fetched);
  DNS Watch inventories **Matter / Thread** and **Z-Wave** fabrics from mDNS (the Z/IP
  gateway's device type, home ID, endpoint, product ID and security-class hex, but never an
  on-wire device name); and Modbus & LoRaWAN Watch's **LoRaWAN gateway-backhaul** tier
  (Semtech GWMP, UDP/1700) adds a gateway census and fingerprint plus gateway impersonation,
  downlink injection, DevNonce replay, uplink frame-counter reset and a cleartext location
  leak.
- **DNS posture:** rDNS leaks (PTR lookups for private space sent to a public resolver, and
  `ip6.arpa` enumeration), unicast DNS-SD service enumeration, **LLMNR** (UDP/TCP 5355),
  **NBT-NS** (UDP 137), the **encrypted-DNS transport** census (DoT/DoQ on 853, DDR/DNR
  discovery, DoH-endpoint resolution), **TSIG / SIG(0)** posture (weak HMAC, excessive
  fudge), and TCP stream reassembly that catches a Ptacek-Newsham **segment-overlap
  mismatch** — a classic passive-tap evasion.
- **Name watch,** shared by DNS Watch and TLS Watch through one register: a
  `<correlation-id>.<oast-service>` callback in a DNS query or TLS SNI is the moment a blind
  SQL-injection / SSRF / XXE / command-injection payload executed, and PentAGI's default
  update hosts reveal an autonomous AI pentest agent. HTTP Watch adds **AI pentest-framework
  tool markers** (ARTEX and its AntiFox fork, norma, HexStrike, CyberStrikeAI, PentestCode,
  RedAmon, BugTraceAI and CyberStrike default User-Agents, HexStrike's XSS probe token,
  CyberStrikeAI's webshell-manager and C2 implant markers, PentestCode's injection-probe payloads,
  the Oktos agent's default-profile beacon, and the fixed test canaries of Pentest-Swarm-AI,
  RedAmon and BugTraceAI).
- **HTTP Watch** also flags an exposed Docker daemon and host-escape container
  configurations, and a DOCTYPE in a SOAP request (the XXE shape, never dereferenced).
- **RMM Watch** finds remote-access tools nobody sanctioned. A signed ScreenConnect,
  NetSupport or RustDesk client pointed at an attacker's relay exploits no CVE, so it names
  the tool, the internal host and the server it calls instead, for 23 tools (ScreenConnect,
  NetSupport Manager, RustDesk, MeshCentral, TeamViewer, Nezha, a ManageEngine agent enrolled to a
  self-hosted server, AnyDesk, LogMeIn / GoTo, Atera,
  Quick Assist, NinjaOne, Datto RMM, Kaseya VSA, Splashtop and eight more). A session to a server the
  tool's vendor does not run is a rogue destination; a vendor-cloud session is reported for
  the operator to allowlist. Its one CVE mention, SimpleHelp's, is context.

### Named, not detected

99 CVEs are named in detector code as context. The table adds up to 103 because four FRR
OSPF CVEs are named by both OSPF Watch and SR-MPLS Watch.

| Detector | Context CVEs | Why they are named |
|---|---|---|
| HTTP Watch | 41 | Deferred: no wire discriminator, below the 6.5 bar, or decided by host configuration. The gRPC accept-loop bug with no wire artifact, two gRPC HPACK / `-bin` bugs below the bar, a grpc-js local-API prototype pollution and Netty's `setUri()` library misuse (whose wire effect the generic smuggling rules already catch); Struts OGNL in a free-form location (CVE-2017-9791, S2-057 CVE-2018-11776, S2-061 CVE-2020-17530) and the REST-plugin / open-redirect siblings not walked (S2-017 CVE-2013-2248, S2-033 CVE-2016-3087, S2-037 CVE-2016-4438); the Confluence OGNL contrast (CVE-2022-26134); a PHP session-handler bug decided by host configuration (CVE-2026-115560); the Log4j recursion DoS below the bar (CVE-2021-45105) and the JDBC-appender bug that needs the logging configuration (CVE-2021-44832); the Exchange chain CVEs that arrive with free-form content (CVE-2021-31207, CVE-2021-34523, CVE-2022-41082) and the ProxyLogon steps after the SSRF (CVE-2021-26857, UM deserialization with no fixed grammar; CVE-2021-26858 / CVE-2021-27065, the post-auth file writes, whose OAB-reset stage HTTP-086 marks as an annotation without claiming them), OWASSRF (CVE-2022-41080, a different endpoint) and the ToolShell deserialization half (CVE-2025-53770); four N-central CVEs — the second stage reached only through the bypass HTTP Watch already detects (CVE-2026-86207) and three with no published mechanism (CVE-2026-18556, CVE-2026-18577, CVE-2026-86218); the two BuildKit Leaky Vessels siblings with no wire discriminator (CVE-2024-23651, a cache-mount race, and CVE-2024-23652, a teardown traversal); the GeoDjango VRT SSRF (CVE-2026-87890), which stays out on attacker latitude; the vBulletin tab-panel bypass (CVE-2020-17496), whose request is also a legitimate site-builder setup; and the ConnectWise CVEs walked and kept out — ScreenConnect's ZipSlip (CVE-2024-1708, post-auth behind the CVE-2024-1709 bypass HTTP Watch already flags), ViewState deserialization and forged tokens signed with stolen machine keys (CVE-2025-3935, CVE-2026-3564), the client bug on the encrypted relay (CVE-2026-84869), Automate's code download without an integrity check (CVE-2025-11493, whose cleartext leg HTTP-130 marks) and its sibling (CVE-2026-9089), the Solution Center advisory that names no host, port or path (CVE-2026-6066), and three ConnectWise Manage (PSA) bugs that are authenticated and travel under TLS (CVE-2026-0695, CVE-2026-0696, CVE-2025-7204). |
| BGP Path Watch | 14 | Malformed-attribute posture advisories: byte-level parser bugs the text-based watcher cannot reconstruct (the standalone BGP tap does byte-level detection). |
| OSPF Watch | 12 | Opaque-LSA and ospf6d posture advisories, for the same reason. |
| SR-MPLS Watch | 10 | `CVE_REFERENCES`: SR-plane CVEs that are disputed, owned by another watcher, or reference-only. |
| RADIUS Watch | 10 | Triaged and deferred: the FreeRADIUS DHCP-decoder set, the EAP-pwd side channels and a logrotate privilege escalation, all undetectable from a passive RADIUS vantage. |
| ARP Watch | 4 | The Juniper ARP control-plane DoS family, attached to a shared request-rate shape. |
| DNS Watch | 3 | Avahi mDNS crafted-packet bugs (CVE-2008-5081 / CVE-2010-2244 / CVE-2011-1002), named to document a deliberate gap: ~5.0 CVSS v2, under the bar, not in CISA KEV. |
| CFM Watch | 2 | CVE-2014-3223 (Huawei Y.1731 DoS) never published its trigger field; CVE-2023-20233 (Cisco IOS XR CFM) falls below the bar. |
| APC Guard | 1 | The Ripple20 IPv6 bug CVE-2020-11897, named only to say it does not apply to APC. |
| BFD Watch | 1 | CVE-2013-4796, named to record that it is not a BFD vulnerability, despite being cited as one. |
| LDAP Watch | 1 | CVE-2025-26647, named only to record that it does not make `X509SKI` a weak mapping. |
| LLDP Watch | 1 | CVE-2026-24185 (NVIDIA NVOS, an SSH configuration flaw in the same NVIDIA bulletin as the Cumulus LLDP overflow), named only to assert NVOS does not screen as Cumulus. |
| RDP Watch | 1 | CVE-2005-1794 (Standard RDP Security MITM), a posture reference on RDP-001 / RDP-002. |
| RMM Watch | 1 | CVE-2024-57727 (SimpleHelp path traversal, CISA KEV), named only to explain why SimpleHelp has no session rule: every published SimpleHelp signature is that exploit, not a session marker. |
| Telnet Watch | 1 | CVE-2019-6111 (OpenSSH scp file overwrite), named as the twin of the netkit rcp CVE it detects. |

The 3 card-text CVEs are named in a detector card's description as related context (NTP
Watch: CVE-2016-1547; Juniper Guard: CVE-2025-21595, CVE-2026-33781). The 6 active checks
belong to the BLE Pentest action (BlueBorne CVE-2017-0781 / CVE-2017-0782, CVE-2025-20700 /
-20701 / -20702 and CVE-2025-36911).

### What makes these detections different

- **100% passive — detection-only.** Ragnar never transmits, probes, scans or authenticates.
  Every CVE above is caught by observing traffic that is already on the wire. In the
  standalone daemons this is enforced twice over: an AST guard that rejects any
  transmit-shaped call in the module itself, and the kernel
  (`RestrictAddressFamilies` + `IPAddressDeny=any`), so the process cannot open an IP socket
  even if the code were changed.
- **Structural anomaly bounds, not exploit signatures.** Thresholds are measured against real
  traffic rather than copied from a published proof-of-concept, so variants and evasion
  attempts are still caught — and several detections are zero-false-positive by construction
  (a labelled MPLS frame on a customer port simply should not exist).
- **Three honest evidence classes.** Every finding is *posture* (a version/platform
  fingerprint screened against the catalog — always "verify **this** device," never a
  vulnerable/not-vulnerable verdict), *exposure* (an enabling condition visible on the wire)
  or *attack* (an exploitation primitive observed in transit).
- **Runs on a Raspberry Pi Zero 2 W.** Everything is built to a resource floor that cheap,
  low-power hardware can sustain.
- **Privacy by design.** Credential material is never logged — for example, RADIUS
  Proxy-State is compared by digest and the values are discarded.

Every classifier is validated offline by the 66-suite **Detector Self-Test**, which runs each
detector against crafted attack captures with no root and no live traffic.

Thank you, Solarflere. 🙏
