# CVE Index

Every CVE ID named anywhere in Ragnar's detector code, in one list: which detector
names it and whether it is **detected** from traffic on the wire or named as **context** only.
The research behind these detections is credited in [CREDITS.md](CREDITS.md); how each
detector works is in [nettools.md](nettools.md).

> **Generated file.** Regenerate after porting a module:
> `python3 scripts/gen_cve_list.py`. Do not edit by hand.

## Summary

- **698** distinct CVE IDs
- **590** detected: a passive detector identifies the CVE's signature, exposure or exploit shape from traffic already on the wire
- **99** context only: posture advisories and reference tables for byte-level parser bugs the text-based watchers cannot reconstruct, plus related CVEs attached to a shared attack shape (named for patch guidance, not identified per-CVE)
- **6** active check: probed by the BLE Pentest action, which transmits (not part of the passive suite)
- **3** card text only: named in a detector card's description as related context, not detected
- **76** detected CVEs are on CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog, **21** of them with known ransomware use; 20 more KEV CVEs are named but not detected (catalog version 2026.12.30)
- Range **CVE-1999-0113** → **CVE-2026-157642**

| Year | CVEs |
|---|---|
| 1999 | 2 |
| 2002 | 2 |
| 2003 | 1 |
| 2005 | 3 |
| 2006 | 3 |
| 2007 | 1 |
| 2008 | 3 |
| 2010 | 2 |
| 2011 | 3 |
| 2012 | 1 |
| 2013 | 8 |
| 2014 | 15 |
| 2015 | 14 |
| 2016 | 12 |
| 2017 | 30 |
| 2018 | 16 |
| 2019 | 21 |
| 2020 | 38 |
| 2021 | 55 |
| 2022 | 49 |
| 2023 | 65 |
| 2024 | 80 |
| 2025 | 67 |
| 2026 | 207 |

## By detector

*CVEs* counts every CVE the detector names, including context; *Detected* the ones it identifies on the wire; *KEV* the detected ones on the CISA KEV catalog.

| Detector | CVEs | Detected | KEV |
|---|---|---|---|
| APC Guard | 6 | 5 | 1 |
| Arista Guard | 24 | 23 | 1 |
| ARP Watch | 4 | 0 | 0 |
| Aruba Guard | 42 | 42 | 0 |
| BFD Watch | 5 | 4 | 1 |
| BGP Path Watch | 15 | 0 | 0 |
| BLE Pentest (active) | 6 | 0 | 0 |
| CDP Watch | 27 | 27 | 1 |
| Cert Watch | 6 | 6 | 1 |
| CFM Watch | 4 | 2 | 0 |
| Cisco Guard | 38 | 38 | 3 |
| Comware Guard | 2 | 2 | 0 |
| Dell Guard | 2 | 2 | 0 |
| DHCP Guardian | 8 | 8 | 3 |
| DNS Doctor (active) | 2 | 2 | 0 |
| DNS Watch | 45 | 42 | 1 |
| EIGRP Watch | 3 | 3 | 0 |
| FTP Watch | 3 | 3 | 1 |
| HTTP Watch | 114 | 71 | 37 |
| ICMP Watch | 3 | 3 | 0 |
| IGMP / MLD Watch | 3 | 3 | 0 |
| IPsec / IKE Watch | 5 | 5 | 0 |
| IS-IS Watch | 2 | 2 | 0 |
| Juniper Guard | 9 | 7 | 4 |
| LACP Watch | 1 | 1 | 0 |
| LDAP Watch | 8 | 7 | 2 |
| Liebert Guard | 2 | 2 | 0 |
| Linux Guard | 4 | 4 | 0 |
| LLDP Watch | 32 | 31 | 0 |
| MikroTik Guard | 19 | 19 | 3 |
| Modbus Watch | 5 | 5 | 0 |
| network_diagnostics | 1 | 1 | 0 |
| NTP Watch | 15 | 14 | 0 |
| OSPF Watch | 15 | 0 | 0 |
| PTP Watch | 4 | 4 | 0 |
| RADIUS Watch | 19 | 9 | 0 |
| RDMA Watch | 112 | 112 | 0 |
| RDP Watch | 1 | 0 | 0 |
| Relay / Coercion Watch | 2 | 2 | 2 |
| RIP Watch | 5 | 5 | 0 |
| RMM Watch | 1 | 0 | 0 |
| RPC / NetLogon Watch | 24 | 24 | 6 |
| Samba Guard | 11 | 11 | 1 |
| SMB / Kerberos Watch | 7 | 7 | 3 |
| SMTP Watch | 4 | 4 | 3 |
| SNMP Watch | 15 | 15 | 8 |
| SR-MPLS Watch | 17 | 5 | 0 |
| SSDP/UPnP Watch | 1 | 1 | 0 |
| SSH Watch | 11 | 10 | 0 |
| Telnet Watch | 10 | 9 | 1 |
| TLS Watch | 13 | 13 | 1 |
| Trailing-data / Etherleak | 1 | 1 | 0 |

## CISA KEV

Every CVE in this index that is on the [KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (catalog version 2026.12.30). *Ransomware* marks known use in ransomware campaigns.

| CVE | Name | Status | Ransomware | Detector(s) |
|---|---|---|---|---|
| [CVE-2013-2251](https://nvd.nist.gov/vuln/detail/CVE-2013-2251) |  | detected |  | HTTP Watch |
| [CVE-2014-0160](https://nvd.nist.gov/vuln/detail/CVE-2014-0160) | Heartbleed | detected |  | TLS Watch |
| [CVE-2014-6271](https://nvd.nist.gov/vuln/detail/CVE-2014-6271) |  | detected |  | DHCP Guardian, HTTP Watch |
| [CVE-2014-6278](https://nvd.nist.gov/vuln/detail/CVE-2014-6278) |  | detected |  | DHCP Guardian, HTTP Watch |
| [CVE-2014-7169](https://nvd.nist.gov/vuln/detail/CVE-2014-7169) |  | detected |  | DHCP Guardian, HTTP Watch |
| [CVE-2015-1635](https://nvd.nist.gov/vuln/detail/CVE-2015-1635) | MS15-034 HTTP.sys Range overflow | detected |  | HTTP Watch |
| [CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) | ProFTPD mod_copy pre-auth copy | detected |  | FTP Watch |
| [CVE-2016-3081](https://nvd.nist.gov/vuln/detail/CVE-2016-3081) |  | detected |  | HTTP Watch |
| [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | EternalBlue | detected | yes | SMB / Kerberos Watch |
| [CVE-2017-5638](https://nvd.nist.gov/vuln/detail/CVE-2017-5638) |  | detected | yes | HTTP Watch |
| [CVE-2017-6736](https://nvd.nist.gov/vuln/detail/CVE-2017-6736) |  | detected |  | SNMP Watch |
| [CVE-2017-6737](https://nvd.nist.gov/vuln/detail/CVE-2017-6737) |  | detected |  | SNMP Watch |
| [CVE-2017-6738](https://nvd.nist.gov/vuln/detail/CVE-2017-6738) |  | detected |  | SNMP Watch |
| [CVE-2017-6739](https://nvd.nist.gov/vuln/detail/CVE-2017-6739) |  | detected |  | SNMP Watch |
| [CVE-2017-6740](https://nvd.nist.gov/vuln/detail/CVE-2017-6740) |  | detected |  | SNMP Watch |
| [CVE-2017-6742](https://nvd.nist.gov/vuln/detail/CVE-2017-6742) |  | detected |  | SNMP Watch |
| [CVE-2017-6743](https://nvd.nist.gov/vuln/detail/CVE-2017-6743) |  | detected |  | SNMP Watch |
| [CVE-2017-6744](https://nvd.nist.gov/vuln/detail/CVE-2017-6744) |  | detected |  | SNMP Watch |
| [CVE-2017-7494](https://nvd.nist.gov/vuln/detail/CVE-2017-7494) |  | detected | yes | Samba Guard |
| [CVE-2017-9791](https://nvd.nist.gov/vuln/detail/CVE-2017-9791) |  | context only |  | HTTP Watch |
| [CVE-2018-0155](https://nvd.nist.gov/vuln/detail/CVE-2018-0155) |  | detected |  | BFD Watch |
| [CVE-2018-6789](https://nvd.nist.gov/vuln/detail/CVE-2018-6789) | Exim AUTH base64 overflow | detected | yes | SMTP Watch |
| [CVE-2018-7445](https://nvd.nist.gov/vuln/detail/CVE-2018-7445) |  | detected |  | MikroTik Guard |
| [CVE-2018-7600](https://nvd.nist.gov/vuln/detail/CVE-2018-7600) | Drupalgeddon 2 | detected | yes | HTTP Watch |
| [CVE-2018-7602](https://nvd.nist.gov/vuln/detail/CVE-2018-7602) | Drupalgeddon 3 | detected | yes | HTTP Watch |
| [CVE-2018-11776](https://nvd.nist.gov/vuln/detail/CVE-2018-11776) |  | context only |  | HTTP Watch |
| [CVE-2018-14847](https://nvd.nist.gov/vuln/detail/CVE-2018-14847) | Winbox arbitrary file read | detected |  | MikroTik Guard |
| [CVE-2019-10149](https://nvd.nist.gov/vuln/detail/CVE-2019-10149) | Exim ${...} expansion RCE | detected |  | SMTP Watch |
| [CVE-2019-16759](https://nvd.nist.gov/vuln/detail/CVE-2019-16759) | vBulletin widget_php RCE | detected |  | HTTP Watch |
| [CVE-2019-16928](https://nvd.nist.gov/vuln/detail/CVE-2019-16928) | Exim overlong EHLO overflow | detected |  | SMTP Watch |
| [CVE-2020-0601](https://nvd.nist.gov/vuln/detail/CVE-2020-0601) | CurveBall | detected |  | Cert Watch |
| [CVE-2020-0796](https://nvd.nist.gov/vuln/detail/CVE-2020-0796) | SMBGhost | detected | yes | SMB / Kerberos Watch |
| [CVE-2020-1350](https://nvd.nist.gov/vuln/detail/CVE-2020-1350) |  | detected |  | DNS Watch |
| [CVE-2020-1472](https://nvd.nist.gov/vuln/detail/CVE-2020-1472) | Zerologon | detected | yes | RPC / NetLogon Watch |
| [CVE-2020-3118](https://nvd.nist.gov/vuln/detail/CVE-2020-3118) | CDPwn | detected |  | CDP Watch |
| [CVE-2020-11899](https://nvd.nist.gov/vuln/detail/CVE-2020-11899) | Ripple20 IPv6 OOB read | detected |  | APC Guard |
| [CVE-2020-17496](https://nvd.nist.gov/vuln/detail/CVE-2020-17496) | vBulletin tab-panel bypass of the widget_php fix | context only |  | HTTP Watch |
| [CVE-2020-17530](https://nvd.nist.gov/vuln/detail/CVE-2020-17530) |  | context only |  | HTTP Watch |
| [CVE-2021-1675](https://nvd.nist.gov/vuln/detail/CVE-2021-1675) | PrintNightmare | detected | yes | RPC / NetLogon Watch |
| [CVE-2021-26855](https://nvd.nist.gov/vuln/detail/CVE-2021-26855) | ProxyLogon SSRF | detected | yes | HTTP Watch |
| [CVE-2021-26857](https://nvd.nist.gov/vuln/detail/CVE-2021-26857) | ProxyLogon UM deserialization | context only | yes | HTTP Watch |
| [CVE-2021-26858](https://nvd.nist.gov/vuln/detail/CVE-2021-26858) | ProxyLogon post-auth file write | context only | yes | HTTP Watch |
| [CVE-2021-27065](https://nvd.nist.gov/vuln/detail/CVE-2021-27065) | ProxyLogon post-auth file write (OAB reset) | context only | yes | HTTP Watch |
| [CVE-2021-31166](https://nvd.nist.gov/vuln/detail/CVE-2021-31166) | HTTP.sys Accept-Encoding | detected |  | HTTP Watch, RPC / NetLogon Watch |
| [CVE-2021-31207](https://nvd.nist.gov/vuln/detail/CVE-2021-31207) |  | context only | yes | HTTP Watch |
| [CVE-2021-34473](https://nvd.nist.gov/vuln/detail/CVE-2021-34473) |  | detected | yes | HTTP Watch |
| [CVE-2021-34523](https://nvd.nist.gov/vuln/detail/CVE-2021-34523) |  | context only | yes | HTTP Watch |
| [CVE-2021-34527](https://nvd.nist.gov/vuln/detail/CVE-2021-34527) | PrintNightmare | detected | yes | RPC / NetLogon Watch |
| [CVE-2021-36942](https://nvd.nist.gov/vuln/detail/CVE-2021-36942) | PetitPotam | detected | yes | RPC / NetLogon Watch, Relay / Coercion Watch |
| [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) |  | detected | yes | HTTP Watch, LDAP Watch |
| [CVE-2021-45046](https://nvd.nist.gov/vuln/detail/CVE-2021-45046) |  | detected | yes | HTTP Watch, LDAP Watch |
| [CVE-2022-22965](https://nvd.nist.gov/vuln/detail/CVE-2022-22965) |  | detected |  | HTTP Watch |
| [CVE-2022-26134](https://nvd.nist.gov/vuln/detail/CVE-2022-26134) |  | context only | yes | HTTP Watch |
| [CVE-2022-26925](https://nvd.nist.gov/vuln/detail/CVE-2022-26925) | PetitPotam-class LSA coercion | detected |  | RPC / NetLogon Watch, Relay / Coercion Watch |
| [CVE-2022-41040](https://nvd.nist.gov/vuln/detail/CVE-2022-41040) |  | detected | yes | HTTP Watch |
| [CVE-2022-41080](https://nvd.nist.gov/vuln/detail/CVE-2022-41080) |  | context only | yes | HTTP Watch |
| [CVE-2022-41082](https://nvd.nist.gov/vuln/detail/CVE-2022-41082) |  | context only | yes | HTTP Watch |
| [CVE-2023-36844](https://nvd.nist.gov/vuln/detail/CVE-2023-36844) |  | detected |  | Juniper Guard |
| [CVE-2023-36845](https://nvd.nist.gov/vuln/detail/CVE-2023-36845) |  | detected |  | Juniper Guard |
| [CVE-2023-36846](https://nvd.nist.gov/vuln/detail/CVE-2023-36846) |  | detected |  | Juniper Guard |
| [CVE-2023-36847](https://nvd.nist.gov/vuln/detail/CVE-2023-36847) |  | detected |  | Juniper Guard |
| [CVE-2023-44487](https://nvd.nist.gov/vuln/detail/CVE-2023-44487) | HTTP/2 Rapid Reset | detected |  | HTTP Watch |
| [CVE-2024-1708](https://nvd.nist.gov/vuln/detail/CVE-2024-1708) | ScreenConnect ZipSlip | context only | yes | HTTP Watch |
| [CVE-2024-1709](https://nvd.nist.gov/vuln/detail/CVE-2024-1709) | ScreenConnect SetupWizard auth bypass | detected | yes | HTTP Watch |
| [CVE-2024-20399](https://nvd.nist.gov/vuln/detail/CVE-2024-20399) |  | detected |  | Cisco Guard |
| [CVE-2024-57727](https://nvd.nist.gov/vuln/detail/CVE-2024-57727) | SimpleHelp path traversal | context only | yes | RMM Watch |
| [CVE-2025-3935](https://nvd.nist.gov/vuln/detail/CVE-2025-3935) | ScreenConnect ViewState deserialization | context only |  | HTTP Watch |
| [CVE-2025-20352](https://nvd.nist.gov/vuln/detail/CVE-2025-20352) |  | detected |  | Cisco Guard |
| [CVE-2025-33073](https://nvd.nist.gov/vuln/detail/CVE-2025-33073) | SMB reflective relay | detected |  | SMB / Kerberos Watch |
| [CVE-2025-49706](https://nvd.nist.gov/vuln/detail/CVE-2025-49706) |  | detected | yes | HTTP Watch |
| [CVE-2025-53770](https://nvd.nist.gov/vuln/detail/CVE-2025-53770) |  | context only | yes | HTTP Watch |
| [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182) |  | detected | yes | HTTP Watch |
| [CVE-2026-7473](https://nvd.nist.gov/vuln/detail/CVE-2026-7473) |  | detected |  | Arista Guard |
| [CVE-2026-9082](https://nvd.nist.gov/vuln/detail/CVE-2026-9082) | Drupal JSON:API placeholder-key SQLi | detected |  | HTTP Watch |
| [CVE-2026-18556](https://nvd.nist.gov/vuln/detail/CVE-2026-18556) |  | context only |  | HTTP Watch |
| [CVE-2026-18577](https://nvd.nist.gov/vuln/detail/CVE-2026-18577) |  | context only |  | HTTP Watch |
| [CVE-2026-20133](https://nvd.nist.gov/vuln/detail/CVE-2026-20133) | Catalyst SD-WAN Manager API flaw | detected |  | Cisco Guard |
| [CVE-2026-24061](https://nvd.nist.gov/vuln/detail/CVE-2026-24061) | inetutils telnetd auth bypass | detected |  | Telnet Watch |
| [CVE-2026-41940](https://nvd.nist.gov/vuln/detail/CVE-2026-41940) | cPanel Basic-auth session-file injection | detected | yes | HTTP Watch |
| [CVE-2026-60137](https://nvd.nist.gov/vuln/detail/CVE-2026-60137) | WordPress author_exclude SQLi (wp2shell chain) | detected |  | HTTP Watch |
| [CVE-2026-63030](https://nvd.nist.gov/vuln/detail/CVE-2026-63030) | WordPress REST batch desync (wp2shell) | detected |  | HTTP Watch |
| [CVE-2026-84869](https://nvd.nist.gov/vuln/detail/CVE-2026-84869) | ScreenConnect client (relay) | context only |  | HTTP Watch |
| [CVE-2026-86060](https://nvd.nist.gov/vuln/detail/CVE-2026-86060) | MikroTrick username escalation (RouterOS) | detected |  | MikroTik Guard |
| [CVE-2026-86218](https://nvd.nist.gov/vuln/detail/CVE-2026-86218) |  | context only |  | HTTP Watch |
| [CVE-2026-87902](https://nvd.nist.gov/vuln/detail/CVE-2026-87902) | WordPress pagename template traversal | detected |  | HTTP Watch |
| [CVE-2026-90436](https://nvd.nist.gov/vuln/detail/CVE-2026-90436) |  | detected |  | HTTP Watch |
| [CVE-2026-105519](https://nvd.nist.gov/vuln/detail/CVE-2026-105519) | IIS path equivalence (cookieless token + ".." before "?") | detected |  | HTTP Watch |
| [CVE-2026-109618](https://nvd.nist.gov/vuln/detail/CVE-2026-109618) |  | detected |  | HTTP Watch |
| [CVE-2026-109619](https://nvd.nist.gov/vuln/detail/CVE-2026-109619) |  | detected |  | HTTP Watch |
| [CVE-2026-111497](https://nvd.nist.gov/vuln/detail/CVE-2026-111497) |  | detected |  | HTTP Watch |
| [CVE-2026-119977](https://nvd.nist.gov/vuln/detail/CVE-2026-119977) | WordPress upgrade staging race | detected |  | HTTP Watch |
| [CVE-2026-132165](https://nvd.nist.gov/vuln/detail/CVE-2026-132165) | Drupal Fail2Install installer reopen | detected |  | HTTP Watch |
| [CVE-2026-136716](https://nvd.nist.gov/vuln/detail/CVE-2026-136716) | Drupal installer reopen (SA-CORE-2026-019) | detected |  | HTTP Watch |
| [CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) | NemesIIS ASP.NET cookieless compile breakout | detected | yes | HTTP Watch |
| [CVE-2026-145705](https://nvd.nist.gov/vuln/detail/CVE-2026-145705) | IIS2Bleed HTTP.sys range over-read | detected |  | HTTP Watch |
| [CVE-2026-154269](https://nvd.nist.gov/vuln/detail/CVE-2026-154269) | Drupal JSON:API access bypass (SA-CORE-2026-020; filter/sort past target_id) | detected |  | HTTP Watch |

## All CVEs

*Name* is the well-known attack or bug name where one exists. *Status* is the strongest evidence class across all detectors. *KEV* marks a CVE on the CISA KEV catalog.

| CVE | Name | Status | KEV | Detector(s) | Also named as context by |
|---|---|---|---|---|---|
| [CVE-1999-0113](https://nvd.nist.gov/vuln/detail/CVE-1999-0113) | rlogin -froot auth bypass | detected |  | Telnet Watch | — |
| [CVE-1999-0185](https://nvd.nist.gov/vuln/detail/CVE-1999-0185) | r-services ftp-data trust bounce | detected |  | Telnet Watch | — |
| [CVE-2002-1623](https://nvd.nist.gov/vuln/detail/CVE-2002-1623) |  | detected |  | IPsec / IKE Watch | — |
| [CVE-2002-20001](https://nvd.nist.gov/vuln/detail/CVE-2002-20001) | D(HE)at | detected |  | SSH Watch, TLS Watch | — |
| [CVE-2003-0001](https://nvd.nist.gov/vuln/detail/CVE-2003-0001) | Etherleak | detected |  | Trailing-data / Etherleak | — |
| [CVE-2005-1794](https://nvd.nist.gov/vuln/detail/CVE-2005-1794) |  | context only |  | RDP Watch | — |
| [CVE-2005-4436](https://nvd.nist.gov/vuln/detail/CVE-2005-4436) | EIGRP K-value / Goodbye reset | detected |  | EIGRP Watch | — |
| [CVE-2005-4437](https://nvd.nist.gov/vuln/detail/CVE-2005-4437) | EIGRP missing authentication | detected |  | EIGRP Watch | — |
| [CVE-2006-2223](https://nvd.nist.gov/vuln/detail/CVE-2006-2223) |  | detected |  | RIP Watch | — |
| [CVE-2006-2224](https://nvd.nist.gov/vuln/detail/CVE-2006-2224) |  | detected |  | RIP Watch | — |
| [CVE-2006-5051](https://nvd.nist.gov/vuln/detail/CVE-2006-5051) | OpenSSH signal-handler race | detected |  | Arista Guard, SSH Watch | — |
| [CVE-2007-0882](https://nvd.nist.gov/vuln/detail/CVE-2007-0882) | Solaris in.telnetd -f auth bypass | detected |  | Telnet Watch | — |
| [CVE-2008-0960](https://nvd.nist.gov/vuln/detail/CVE-2008-0960) | SNMPv3 USM HMAC truncation | detected |  | SNMP Watch | — |
| [CVE-2008-4109](https://nvd.nist.gov/vuln/detail/CVE-2008-4109) |  | detected |  | SSH Watch | — |
| [CVE-2008-5081](https://nvd.nist.gov/vuln/detail/CVE-2008-5081) |  | context only |  | DNS Watch | — |
| [CVE-2010-1622](https://nvd.nist.gov/vuln/detail/CVE-2010-1622) |  | detected |  | HTTP Watch | — |
| [CVE-2010-2244](https://nvd.nist.gov/vuln/detail/CVE-2010-2244) |  | context only |  | DNS Watch | — |
| [CVE-2011-1002](https://nvd.nist.gov/vuln/detail/CVE-2011-1002) |  | context only |  | DNS Watch | — |
| [CVE-2011-3323](https://nvd.nist.gov/vuln/detail/CVE-2011-3323) | Quagga ospf6d IPv6 prefix DoS | context only |  | OSPF Watch | — |
| [CVE-2011-4862](https://nvd.nist.gov/vuln/detail/CVE-2011-4862) | telnetd encrypt_keyid overflow | detected |  | Telnet Watch | — |
| [CVE-2012-4091](https://nvd.nist.gov/vuln/detail/CVE-2012-4091) |  | detected |  | RIP Watch | — |
| [CVE-2013-0149](https://nvd.nist.gov/vuln/detail/CVE-2013-0149) | Cisco IOS OSPF LSA manipulation | context only |  | OSPF Watch | — |
| [CVE-2013-2248](https://nvd.nist.gov/vuln/detail/CVE-2013-2248) |  | context only |  | HTTP Watch | — |
| [CVE-2013-2251](https://nvd.nist.gov/vuln/detail/CVE-2013-2251) |  | detected | yes | HTTP Watch | — |
| [CVE-2013-2566](https://nvd.nist.gov/vuln/detail/CVE-2013-2566) | RC4 biases | detected |  | TLS Watch | — |
| [CVE-2013-3470](https://nvd.nist.gov/vuln/detail/CVE-2013-3470) |  | detected |  | RIP Watch | — |
| [CVE-2013-4796](https://nvd.nist.gov/vuln/detail/CVE-2013-4796) |  | context only |  | BFD Watch | — |
| [CVE-2013-5211](https://nvd.nist.gov/vuln/detail/CVE-2013-5211) | NTP monlist amplification | detected |  | NTP Watch | — |
| [CVE-2013-5565](https://nvd.nist.gov/vuln/detail/CVE-2013-5565) | Cisco OSPFv3 DoS | context only |  | OSPF Watch | — |
| [CVE-2014-0160](https://nvd.nist.gov/vuln/detail/CVE-2014-0160) | Heartbleed | detected | yes | TLS Watch | — |
| [CVE-2014-3223](https://nvd.nist.gov/vuln/detail/CVE-2014-3223) |  | context only |  | CFM Watch | — |
| [CVE-2014-3704](https://nvd.nist.gov/vuln/detail/CVE-2014-3704) | Drupageddon (Drupal 7 expandArguments SQLi) | detected |  | HTTP Watch | — |
| [CVE-2014-6271](https://nvd.nist.gov/vuln/detail/CVE-2014-6271) |  | detected | yes | DHCP Guardian, HTTP Watch | — |
| [CVE-2014-6277](https://nvd.nist.gov/vuln/detail/CVE-2014-6277) |  | detected |  | DHCP Guardian, HTTP Watch | — |
| [CVE-2014-6278](https://nvd.nist.gov/vuln/detail/CVE-2014-6278) |  | detected | yes | DHCP Guardian, HTTP Watch | — |
| [CVE-2014-7169](https://nvd.nist.gov/vuln/detail/CVE-2014-7169) |  | detected | yes | DHCP Guardian, HTTP Watch | — |
| [CVE-2014-7186](https://nvd.nist.gov/vuln/detail/CVE-2014-7186) |  | detected |  | DHCP Guardian, HTTP Watch | — |
| [CVE-2014-7187](https://nvd.nist.gov/vuln/detail/CVE-2014-7187) |  | detected |  | DHCP Guardian, HTTP Watch | — |
| [CVE-2014-7271](https://nvd.nist.gov/vuln/detail/CVE-2014-7271) |  | detected |  | SR-MPLS Watch | — |
| [CVE-2014-9222](https://nvd.nist.gov/vuln/detail/CVE-2014-9222) | Misfortune Cookie | detected |  | Liebert Guard | — |
| [CVE-2014-9295](https://nvd.nist.gov/vuln/detail/CVE-2014-9295) | NTP Autokey crypto_recv overflow | detected |  | NTP Watch | — |
| [CVE-2014-9298](https://nvd.nist.gov/vuln/detail/CVE-2014-9298) |  | detected |  | NTP Watch | — |
| [CVE-2014-9750](https://nvd.nist.gov/vuln/detail/CVE-2014-9750) |  | detected |  | NTP Watch | — |
| [CVE-2014-9751](https://nvd.nist.gov/vuln/detail/CVE-2014-9751) |  | detected |  | NTP Watch | — |
| [CVE-2015-1635](https://nvd.nist.gov/vuln/detail/CVE-2015-1635) | MS15-034 HTTP.sys Range overflow | detected | yes | HTTP Watch | — |
| [CVE-2015-1892](https://nvd.nist.gov/vuln/detail/CVE-2015-1892) |  | detected |  | DNS Watch | — |
| [CVE-2015-2808](https://nvd.nist.gov/vuln/detail/CVE-2015-2808) | Bar Mitzvah (RC4) | detected |  | TLS Watch | — |
| [CVE-2015-2809](https://nvd.nist.gov/vuln/detail/CVE-2015-2809) |  | detected |  | DNS Watch | — |
| [CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) | ProFTPD mod_copy pre-auth copy | detected | yes | FTP Watch | — |
| [CVE-2015-4000](https://nvd.nist.gov/vuln/detail/CVE-2015-4000) | Logjam | detected |  | IPsec / IKE Watch | — |
| [CVE-2015-5434](https://nvd.nist.gov/vuln/detail/CVE-2015-5434) | MPLS VRF hopping (Comware) | detected |  | Comware Guard | SR-MPLS Watch, SSH Watch |
| [CVE-2015-7704](https://nvd.nist.gov/vuln/detail/CVE-2015-7704) | NTP Kiss-o'-Death spoof | detected |  | NTP Watch | — |
| [CVE-2015-7705](https://nvd.nist.gov/vuln/detail/CVE-2015-7705) | NTP Kiss-o'-Death spoof | detected |  | NTP Watch | — |
| [CVE-2015-7871](https://nvd.nist.gov/vuln/detail/CVE-2015-7871) | NTP crypto-NAK auth bypass | detected |  | NTP Watch | — |
| [CVE-2015-8011](https://nvd.nist.gov/vuln/detail/CVE-2015-8011) | lldpd lldp_decode Management Address overflow | detected |  | LLDP Watch | — |
| [CVE-2015-8012](https://nvd.nist.gov/vuln/detail/CVE-2015-8012) |  | detected |  | LLDP Watch | — |
| [CVE-2015-8087](https://nvd.nist.gov/vuln/detail/CVE-2015-8087) | MPLS VRF hopping (Huawei) | detected |  | Comware Guard | SR-MPLS Watch |
| [CVE-2015-8138](https://nvd.nist.gov/vuln/detail/CVE-2015-8138) |  | detected |  | NTP Watch | — |
| [CVE-2016-1547](https://nvd.nist.gov/vuln/detail/CVE-2016-1547) |  | card text only |  | NTP Watch | — |
| [CVE-2016-2108](https://nvd.nist.gov/vuln/detail/CVE-2016-2108) |  | detected |  | TLS Watch | — |
| [CVE-2016-2183](https://nvd.nist.gov/vuln/detail/CVE-2016-2183) | SWEET32 | detected |  | IPsec / IKE Watch, SSH Watch, TLS Watch | — |
| [CVE-2016-3081](https://nvd.nist.gov/vuln/detail/CVE-2016-3081) |  | detected | yes | HTTP Watch | — |
| [CVE-2016-3087](https://nvd.nist.gov/vuln/detail/CVE-2016-3087) |  | context only |  | HTTP Watch | — |
| [CVE-2016-3213](https://nvd.nist.gov/vuln/detail/CVE-2016-3213) |  | detected |  | DNS Watch | — |
| [CVE-2016-3236](https://nvd.nist.gov/vuln/detail/CVE-2016-3236) |  | detected |  | DNS Watch | — |
| [CVE-2016-4438](https://nvd.nist.gov/vuln/detail/CVE-2016-4438) |  | context only |  | HTTP Watch | — |
| [CVE-2016-5385](https://nvd.nist.gov/vuln/detail/CVE-2016-5385) | httpoxy | detected |  | HTTP Watch | — |
| [CVE-2016-7431](https://nvd.nist.gov/vuln/detail/CVE-2016-7431) |  | detected |  | NTP Watch | — |
| [CVE-2016-8610](https://nvd.nist.gov/vuln/detail/CVE-2016-8610) | SSL Death Alert | detected |  | TLS Watch | — |
| [CVE-2016-9312](https://nvd.nist.gov/vuln/detail/CVE-2016-9312) |  | detected |  | NTP Watch | — |
| [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | EternalBlue | detected | yes (ransomware) | SMB / Kerberos Watch | — |
| [CVE-2017-0781](https://nvd.nist.gov/vuln/detail/CVE-2017-0781) | BlueBorne | active check |  | BLE Pentest (active) | — |
| [CVE-2017-0782](https://nvd.nist.gov/vuln/detail/CVE-2017-0782) | BlueBorne | active check |  | BLE Pentest (active) | — |
| [CVE-2017-3143](https://nvd.nist.gov/vuln/detail/CVE-2017-3143) |  | detected |  | DNS Watch | — |
| [CVE-2017-3731](https://nvd.nist.gov/vuln/detail/CVE-2017-3731) |  | detected |  | TLS Watch | — |
| [CVE-2017-5638](https://nvd.nist.gov/vuln/detail/CVE-2017-5638) |  | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2017-6520](https://nvd.nist.gov/vuln/detail/CVE-2017-6520) |  | detected |  | DNS Watch | — |
| [CVE-2017-6736](https://nvd.nist.gov/vuln/detail/CVE-2017-6736) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6737](https://nvd.nist.gov/vuln/detail/CVE-2017-6737) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6738](https://nvd.nist.gov/vuln/detail/CVE-2017-6738) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6739](https://nvd.nist.gov/vuln/detail/CVE-2017-6739) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6740](https://nvd.nist.gov/vuln/detail/CVE-2017-6740) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6741](https://nvd.nist.gov/vuln/detail/CVE-2017-6741) |  | detected |  | SNMP Watch | — |
| [CVE-2017-6742](https://nvd.nist.gov/vuln/detail/CVE-2017-6742) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6743](https://nvd.nist.gov/vuln/detail/CVE-2017-6743) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-6744](https://nvd.nist.gov/vuln/detail/CVE-2017-6744) |  | detected | yes | SNMP Watch | — |
| [CVE-2017-7494](https://nvd.nist.gov/vuln/detail/CVE-2017-7494) |  | detected | yes (ransomware) | Samba Guard | — |
| [CVE-2017-9791](https://nvd.nist.gov/vuln/detail/CVE-2017-9791) |  | context only | yes | HTTP Watch | — |
| [CVE-2017-10978](https://nvd.nist.gov/vuln/detail/CVE-2017-10978) |  | detected |  | RADIUS Watch | — |
| [CVE-2017-10979](https://nvd.nist.gov/vuln/detail/CVE-2017-10979) |  | detected |  | RADIUS Watch | — |
| [CVE-2017-10980](https://nvd.nist.gov/vuln/detail/CVE-2017-10980) |  | context only |  | RADIUS Watch | — |
| [CVE-2017-10981](https://nvd.nist.gov/vuln/detail/CVE-2017-10981) |  | context only |  | RADIUS Watch | — |
| [CVE-2017-10982](https://nvd.nist.gov/vuln/detail/CVE-2017-10982) |  | context only |  | RADIUS Watch | — |
| [CVE-2017-10983](https://nvd.nist.gov/vuln/detail/CVE-2017-10983) |  | context only |  | RADIUS Watch | — |
| [CVE-2017-10984](https://nvd.nist.gov/vuln/detail/CVE-2017-10984) |  | detected |  | RADIUS Watch | — |
| [CVE-2017-10985](https://nvd.nist.gov/vuln/detail/CVE-2017-10985) |  | detected |  | RADIUS Watch | — |
| [CVE-2017-10986](https://nvd.nist.gov/vuln/detail/CVE-2017-10986) |  | context only |  | RADIUS Watch | — |
| [CVE-2017-10987](https://nvd.nist.gov/vuln/detail/CVE-2017-10987) |  | context only |  | RADIUS Watch | — |
| [CVE-2017-15361](https://nvd.nist.gov/vuln/detail/CVE-2017-15361) | ROCA | detected |  | Cert Watch | — |
| [CVE-2017-20149](https://nvd.nist.gov/vuln/detail/CVE-2017-20149) | Chimay-Red | detected |  | MikroTik Guard | — |
| [CVE-2018-0007](https://nvd.nist.gov/vuln/detail/CVE-2018-0007) |  | detected |  | LLDP Watch | — |
| [CVE-2018-0063](https://nvd.nist.gov/vuln/detail/CVE-2018-0063) |  | context only |  | ARP Watch | — |
| [CVE-2018-0155](https://nvd.nist.gov/vuln/detail/CVE-2018-0155) |  | detected | yes | BFD Watch | — |
| [CVE-2018-0395](https://nvd.nist.gov/vuln/detail/CVE-2018-0395) |  | detected |  | LLDP Watch | — |
| [CVE-2018-0466](https://nvd.nist.gov/vuln/detail/CVE-2018-0466) | Cisco IOS-XR OSPFv3 DoS | context only |  | OSPF Watch | — |
| [CVE-2018-0732](https://nvd.nist.gov/vuln/detail/CVE-2018-0732) | Oversized DH prime (client DoS) | detected |  | TLS Watch | HTTP Watch |
| [CVE-2018-1111](https://nvd.nist.gov/vuln/detail/CVE-2018-1111) | DynoRoot | detected |  | DHCP Guardian | — |
| [CVE-2018-5389](https://nvd.nist.gov/vuln/detail/CVE-2018-5389) |  | detected |  | IPsec / IKE Watch | — |
| [CVE-2018-6789](https://nvd.nist.gov/vuln/detail/CVE-2018-6789) | Exim AUTH base64 overflow | detected | yes (ransomware) | SMTP Watch | — |
| [CVE-2018-7445](https://nvd.nist.gov/vuln/detail/CVE-2018-7445) |  | detected | yes | MikroTik Guard | — |
| [CVE-2018-7600](https://nvd.nist.gov/vuln/detail/CVE-2018-7600) | Drupalgeddon 2 | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2018-7602](https://nvd.nist.gov/vuln/detail/CVE-2018-7602) | Drupalgeddon 3 | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2018-11776](https://nvd.nist.gov/vuln/detail/CVE-2018-11776) |  | context only | yes | HTTP Watch | — |
| [CVE-2018-14847](https://nvd.nist.gov/vuln/detail/CVE-2018-14847) | Winbox arbitrary file read | detected | yes | MikroTik Guard | — |
| [CVE-2018-14880](https://nvd.nist.gov/vuln/detail/CVE-2018-14880) | tcpdump OSPFv3 parser over-read | context only |  | OSPF Watch | — |
| [CVE-2018-15439](https://nvd.nist.gov/vuln/detail/CVE-2018-15439) | SB switch default privileged account re-enabled | detected |  | Cisco Guard | — |
| [CVE-2019-0033](https://nvd.nist.gov/vuln/detail/CVE-2019-0033) |  | context only |  | ARP Watch | — |
| [CVE-2019-3977](https://nvd.nist.gov/vuln/detail/CVE-2019-3977) |  | detected |  | MikroTik Guard | — |
| [CVE-2019-3979](https://nvd.nist.gov/vuln/detail/CVE-2019-3979) |  | detected |  | MikroTik Guard | — |
| [CVE-2019-5608](https://nvd.nist.gov/vuln/detail/CVE-2019-5608) | Fragmented IGMP/MLD membership | detected |  | IGMP / MLD Watch | — |
| [CVE-2019-6111](https://nvd.nist.gov/vuln/detail/CVE-2019-6111) | OpenSSH scp file overwrite | context only |  | Telnet Watch | — |
| [CVE-2019-6443](https://nvd.nist.gov/vuln/detail/CVE-2019-6443) |  | detected |  | NTP Watch | — |
| [CVE-2019-6444](https://nvd.nist.gov/vuln/detail/CVE-2019-6444) |  | detected |  | NTP Watch | — |
| [CVE-2019-7282](https://nvd.nist.gov/vuln/detail/CVE-2019-7282) | netkit rcp dot-name | detected |  | Telnet Watch | — |
| [CVE-2019-7283](https://nvd.nist.gov/vuln/detail/CVE-2019-7283) | netkit rcp unrequested file | detected |  | Telnet Watch | — |
| [CVE-2019-10143](https://nvd.nist.gov/vuln/detail/CVE-2019-10143) |  | context only |  | RADIUS Watch | — |
| [CVE-2019-10149](https://nvd.nist.gov/vuln/detail/CVE-2019-10149) | Exim ${...} expansion RCE | detected | yes | SMTP Watch | — |
| [CVE-2019-11234](https://nvd.nist.gov/vuln/detail/CVE-2019-11234) |  | detected |  | RADIUS Watch | — |
| [CVE-2019-11235](https://nvd.nist.gov/vuln/detail/CVE-2019-11235) |  | detected |  | RADIUS Watch | — |
| [CVE-2019-12815](https://nvd.nist.gov/vuln/detail/CVE-2019-12815) | ProFTPD mod_copy Limit bypass | detected |  | FTP Watch | — |
| [CVE-2019-13456](https://nvd.nist.gov/vuln/detail/CVE-2019-13456) |  | context only |  | RADIUS Watch | — |
| [CVE-2019-14462](https://nvd.nist.gov/vuln/detail/CVE-2019-14462) | libmodbus FC15/16 count OOB read | detected |  | Modbus Watch | — |
| [CVE-2019-14463](https://nvd.nist.gov/vuln/detail/CVE-2019-14463) | libmodbus FC15/16 count OOB read | detected |  | Modbus Watch | — |
| [CVE-2019-15846](https://nvd.nist.gov/vuln/detail/CVE-2019-15846) | Exim SNI/cert-DN RCE | detected |  | SMTP Watch | — |
| [CVE-2019-16759](https://nvd.nist.gov/vuln/detail/CVE-2019-16759) | vBulletin widget_php RCE | detected | yes | HTTP Watch | — |
| [CVE-2019-16928](https://nvd.nist.gov/vuln/detail/CVE-2019-16928) | Exim overlong EHLO overflow | detected | yes | SMTP Watch | — |
| [CVE-2019-17185](https://nvd.nist.gov/vuln/detail/CVE-2019-17185) |  | context only |  | RADIUS Watch | — |
| [CVE-2020-0601](https://nvd.nist.gov/vuln/detail/CVE-2020-0601) | CurveBall | detected | yes | Cert Watch | — |
| [CVE-2020-0796](https://nvd.nist.gov/vuln/detail/CVE-2020-0796) | SMBGhost | detected | yes (ransomware) | SMB / Kerberos Watch | — |
| [CVE-2020-1350](https://nvd.nist.gov/vuln/detail/CVE-2020-1350) |  | detected | yes | DNS Watch | — |
| [CVE-2020-1472](https://nvd.nist.gov/vuln/detail/CVE-2020-1472) | Zerologon | detected | yes (ransomware) | RPC / NetLogon Watch | — |
| [CVE-2020-1639](https://nvd.nist.gov/vuln/detail/CVE-2020-1639) |  | detected |  | CFM Watch | — |
| [CVE-2020-1641](https://nvd.nist.gov/vuln/detail/CVE-2020-1641) |  | detected |  | LLDP Watch | — |
| [CVE-2020-3110](https://nvd.nist.gov/vuln/detail/CVE-2020-3110) | CDPwn | detected |  | CDP Watch | — |
| [CVE-2020-3111](https://nvd.nist.gov/vuln/detail/CVE-2020-3111) | CDPwn | detected |  | CDP Watch | — |
| [CVE-2020-3118](https://nvd.nist.gov/vuln/detail/CVE-2020-3118) | CDPwn | detected | yes | CDP Watch | — |
| [CVE-2020-3119](https://nvd.nist.gov/vuln/detail/CVE-2020-3119) | CDPwn | detected |  | CDP Watch | — |
| [CVE-2020-3120](https://nvd.nist.gov/vuln/detail/CVE-2020-3120) | CDPwn | detected |  | CDP Watch | — |
| [CVE-2020-3505](https://nvd.nist.gov/vuln/detail/CVE-2020-3505) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2020-3506](https://nvd.nist.gov/vuln/detail/CVE-2020-3506) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2020-3507](https://nvd.nist.gov/vuln/detail/CVE-2020-3507) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2020-3543](https://nvd.nist.gov/vuln/detail/CVE-2020-3543) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2020-3544](https://nvd.nist.gov/vuln/detail/CVE-2020-3544) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2020-7121](https://nvd.nist.gov/vuln/detail/CVE-2020-7121) |  | detected |  | LLDP Watch | — |
| [CVE-2020-7768](https://nvd.nist.gov/vuln/detail/CVE-2020-7768) |  | context only |  | HTTP Watch | — |
| [CVE-2020-8616](https://nvd.nist.gov/vuln/detail/CVE-2020-8616) | NXNSAttack | detected |  | DNS Watch | — |
| [CVE-2020-8622](https://nvd.nist.gov/vuln/detail/CVE-2020-8622) |  | detected |  | DNS Watch | — |
| [CVE-2020-8625](https://nvd.nist.gov/vuln/detail/CVE-2020-8625) |  | detected |  | DNS Watch | — |
| [CVE-2020-11868](https://nvd.nist.gov/vuln/detail/CVE-2020-11868) | NTP zero-origin sync block | detected |  | NTP Watch | — |
| [CVE-2020-11896](https://nvd.nist.gov/vuln/detail/CVE-2020-11896) | Ripple20 IPv4 tunnelling RCE | detected |  | APC Guard | — |
| [CVE-2020-11897](https://nvd.nist.gov/vuln/detail/CVE-2020-11897) | Ripple20 IPv6 OOB write (not APC) | context only |  | APC Guard | — |
| [CVE-2020-11898](https://nvd.nist.gov/vuln/detail/CVE-2020-11898) | Ripple20 ICMPv4 heap leak | detected |  | APC Guard | — |
| [CVE-2020-11899](https://nvd.nist.gov/vuln/detail/CVE-2020-11899) | Ripple20 IPv6 OOB read | detected | yes | APC Guard | — |
| [CVE-2020-11901](https://nvd.nist.gov/vuln/detail/CVE-2020-11901) | Ripple20 DNS resolver RCE | detected |  | APC Guard | — |
| [CVE-2020-11902](https://nvd.nist.gov/vuln/detail/CVE-2020-11902) | Ripple20 IPv6-in-IPv4 OOB read | detected |  | APC Guard | — |
| [CVE-2020-12243](https://nvd.nist.gov/vuln/detail/CVE-2020-12243) | OpenLDAP nested-filter DoS | detected |  | LDAP Watch | — |
| [CVE-2020-12695](https://nvd.nist.gov/vuln/detail/CVE-2020-12695) | CallStranger | detected |  | SSDP/UPnP Watch | — |
| [CVE-2020-16898](https://nvd.nist.gov/vuln/detail/CVE-2020-16898) | Bad Neighbor | detected |  | ICMP Watch | — |
| [CVE-2020-16899](https://nvd.nist.gov/vuln/detail/CVE-2020-16899) | RA DNSSL DoS | detected |  | ICMP Watch | — |
| [CVE-2020-17496](https://nvd.nist.gov/vuln/detail/CVE-2020-17496) | vBulletin tab-panel bypass of the widget_php fix | context only | yes | HTTP Watch | — |
| [CVE-2020-17530](https://nvd.nist.gov/vuln/detail/CVE-2020-17530) |  | context only | yes | HTTP Watch | — |
| [CVE-2020-22845](https://nvd.nist.gov/vuln/detail/CVE-2020-22845) |  | detected |  | MikroTik Guard | — |
| [CVE-2020-25583](https://nvd.nist.gov/vuln/detail/CVE-2020-25583) | RA DNSSL DoS (rtsold) | detected |  | ICMP Watch | — |
| [CVE-2020-25705](https://nvd.nist.gov/vuln/detail/CVE-2020-25705) | SAD DNS | detected |  | DNS Watch | — |
| [CVE-2020-27827](https://nvd.nist.gov/vuln/detail/CVE-2020-27827) |  | detected |  | LLDP Watch | — |
| [CVE-2021-0216](https://nvd.nist.gov/vuln/detail/CVE-2021-0216) |  | context only |  | ARP Watch | — |
| [CVE-2021-0254](https://nvd.nist.gov/vuln/detail/CVE-2021-0254) | Junos overlayd VXLAN RCE | detected |  | Juniper Guard | — |
| [CVE-2021-0277](https://nvd.nist.gov/vuln/detail/CVE-2021-0277) |  | detected |  | LLDP Watch | — |
| [CVE-2021-0292](https://nvd.nist.gov/vuln/detail/CVE-2021-0292) |  | context only |  | ARP Watch | — |
| [CVE-2021-1131](https://nvd.nist.gov/vuln/detail/CVE-2021-1131) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2021-1251](https://nvd.nist.gov/vuln/detail/CVE-2021-1251) |  | detected |  | LLDP Watch | — |
| [CVE-2021-1308](https://nvd.nist.gov/vuln/detail/CVE-2021-1308) |  | detected |  | LLDP Watch | — |
| [CVE-2021-1309](https://nvd.nist.gov/vuln/detail/CVE-2021-1309) |  | detected |  | LLDP Watch | — |
| [CVE-2021-1368](https://nvd.nist.gov/vuln/detail/CVE-2021-1368) | UDLD port-channel RCE | detected |  | CDP Watch | — |
| [CVE-2021-1379](https://nvd.nist.gov/vuln/detail/CVE-2021-1379) | LCDPwn (IP Phone 68xx/78xx/88xx) | detected |  | CDP Watch | — |
| [CVE-2021-1521](https://nvd.nist.gov/vuln/detail/CVE-2021-1521) | LCDPwn (Video Surveillance 8000) | detected |  | CDP Watch | — |
| [CVE-2021-1563](https://nvd.nist.gov/vuln/detail/CVE-2021-1563) | LCDPwn (Video Surveillance 7000) | detected |  | CDP Watch | — |
| [CVE-2021-1564](https://nvd.nist.gov/vuln/detail/CVE-2021-1564) | LCDPwn (Video Surveillance 7000) | detected |  | CDP Watch | — |
| [CVE-2021-1587](https://nvd.nist.gov/vuln/detail/CVE-2021-1587) | NX-OS NGOAM DoS | detected |  | Cisco Guard | — |
| [CVE-2021-1675](https://nvd.nist.gov/vuln/detail/CVE-2021-1675) | PrintNightmare | detected | yes (ransomware) | RPC / NetLogon Watch | — |
| [CVE-2021-1678](https://nvd.nist.gov/vuln/detail/CVE-2021-1678) | Print spooler RPC relay (IRemoteWinSpool) | detected |  | RPC / NetLogon Watch | — |
| [CVE-2021-3570](https://nvd.nist.gov/vuln/detail/CVE-2021-3570) |  | detected |  | PTP Watch | — |
| [CVE-2021-3571](https://nvd.nist.gov/vuln/detail/CVE-2021-3571) |  | detected |  | PTP Watch | — |
| [CVE-2021-20024](https://nvd.nist.gov/vuln/detail/CVE-2021-20024) |  | detected |  | LLDP Watch | — |
| [CVE-2021-20314](https://nvd.nist.gov/vuln/detail/CVE-2021-20314) |  | detected |  | DNS Watch | — |
| [CVE-2021-22779](https://nvd.nist.gov/vuln/detail/CVE-2021-22779) | ModiPwn (Modicon UMAS auth bypass) | detected |  | Modbus Watch | — |
| [CVE-2021-25214](https://nvd.nist.gov/vuln/detail/CVE-2021-25214) |  | detected |  | DNS Watch | — |
| [CVE-2021-25216](https://nvd.nist.gov/vuln/detail/CVE-2021-25216) |  | detected |  | DNS Watch | — |
| [CVE-2021-25220](https://nvd.nist.gov/vuln/detail/CVE-2021-25220) | MaginotDNS | detected |  | DNS Watch | — |
| [CVE-2021-26111](https://nvd.nist.gov/vuln/detail/CVE-2021-26111) | FortiSwitch lldpmedd memory exhaustion | detected |  | CDP Watch, LLDP Watch | — |
| [CVE-2021-26855](https://nvd.nist.gov/vuln/detail/CVE-2021-26855) | ProxyLogon SSRF | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-26857](https://nvd.nist.gov/vuln/detail/CVE-2021-26857) | ProxyLogon UM deserialization | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-26858](https://nvd.nist.gov/vuln/detail/CVE-2021-26858) | ProxyLogon post-auth file write | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-27065](https://nvd.nist.gov/vuln/detail/CVE-2021-27065) | ProxyLogon post-auth file write (OAB reset) | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-28510](https://nvd.nist.gov/vuln/detail/CVE-2021-28510) |  | detected |  | PTP Watch | — |
| [CVE-2021-28801](https://nvd.nist.gov/vuln/detail/CVE-2021-28801) |  | detected |  | LLDP Watch | — |
| [CVE-2021-31166](https://nvd.nist.gov/vuln/detail/CVE-2021-31166) | HTTP.sys Accept-Encoding | detected | yes | HTTP Watch, RPC / NetLogon Watch | — |
| [CVE-2021-31207](https://nvd.nist.gov/vuln/detail/CVE-2021-31207) |  | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-33315](https://nvd.nist.gov/vuln/detail/CVE-2021-33315) |  | detected |  | LLDP Watch | — |
| [CVE-2021-33316](https://nvd.nist.gov/vuln/detail/CVE-2021-33316) |  | detected |  | LLDP Watch | — |
| [CVE-2021-33317](https://nvd.nist.gov/vuln/detail/CVE-2021-33317) |  | detected |  | LLDP Watch | — |
| [CVE-2021-33912](https://nvd.nist.gov/vuln/detail/CVE-2021-33912) |  | detected |  | DNS Watch | — |
| [CVE-2021-33913](https://nvd.nist.gov/vuln/detail/CVE-2021-33913) |  | detected |  | DNS Watch | — |
| [CVE-2021-34473](https://nvd.nist.gov/vuln/detail/CVE-2021-34473) |  | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-34523](https://nvd.nist.gov/vuln/detail/CVE-2021-34523) |  | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2021-34527](https://nvd.nist.gov/vuln/detail/CVE-2021-34527) | PrintNightmare | detected | yes (ransomware) | RPC / NetLogon Watch | — |
| [CVE-2021-34618](https://nvd.nist.gov/vuln/detail/CVE-2021-34618) |  | detected |  | LLDP Watch | — |
| [CVE-2021-34703](https://nvd.nist.gov/vuln/detail/CVE-2021-34703) |  | detected |  | LLDP Watch | — |
| [CVE-2021-34714](https://nvd.nist.gov/vuln/detail/CVE-2021-34714) | UDLD reload DoS | detected |  | CDP Watch | — |
| [CVE-2021-34720](https://nvd.nist.gov/vuln/detail/CVE-2021-34720) | IP SLA/TWAMP socket memory exhaustion | detected |  | Cisco Guard | — |
| [CVE-2021-34779](https://nvd.nist.gov/vuln/detail/CVE-2021-34779) |  | detected |  | LLDP Watch | — |
| [CVE-2021-34780](https://nvd.nist.gov/vuln/detail/CVE-2021-34780) |  | detected |  | LLDP Watch | — |
| [CVE-2021-36942](https://nvd.nist.gov/vuln/detail/CVE-2021-36942) | PetitPotam | detected | yes (ransomware) | RPC / NetLogon Watch, Relay / Coercion Watch | — |
| [CVE-2021-41987](https://nvd.nist.gov/vuln/detail/CVE-2021-41987) |  | detected |  | MikroTik Guard | — |
| [CVE-2021-44142](https://nvd.nist.gov/vuln/detail/CVE-2021-44142) |  | detected |  | Samba Guard | — |
| [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) |  | detected | yes (ransomware) | HTTP Watch, LDAP Watch | — |
| [CVE-2021-44832](https://nvd.nist.gov/vuln/detail/CVE-2021-44832) |  | context only |  | HTTP Watch | — |
| [CVE-2021-45046](https://nvd.nist.gov/vuln/detail/CVE-2021-45046) |  | detected | yes (ransomware) | HTTP Watch, LDAP Watch | — |
| [CVE-2021-45105](https://nvd.nist.gov/vuln/detail/CVE-2021-45105) |  | context only |  | HTTP Watch | — |
| [CVE-2021-47308](https://nvd.nist.gov/vuln/detail/CVE-2021-47308) |  | detected |  | RDMA Watch | — |
| [CVE-2022-0778](https://nvd.nist.gov/vuln/detail/CVE-2022-0778) |  | detected |  | Cert Watch | — |
| [CVE-2022-4337](https://nvd.nist.gov/vuln/detail/CVE-2022-4337) |  | detected |  | LLDP Watch | — |
| [CVE-2022-4338](https://nvd.nist.gov/vuln/detail/CVE-2022-4338) | Open vSwitch LLDP Auto Attach integer underflow | detected |  | LLDP Watch | — |
| [CVE-2022-20688](https://nvd.nist.gov/vuln/detail/CVE-2022-20688) | Cisco ATA 190 CDP OOB read | detected |  | CDP Watch | — |
| [CVE-2022-20689](https://nvd.nist.gov/vuln/detail/CVE-2022-20689) | Cisco ATA 190 CDP length validation | detected |  | CDP Watch | — |
| [CVE-2022-20690](https://nvd.nist.gov/vuln/detail/CVE-2022-20690) | Cisco ATA 190 CDP length validation | detected |  | CDP Watch | — |
| [CVE-2022-20691](https://nvd.nist.gov/vuln/detail/CVE-2022-20691) | Cisco ATA 190 CDP resource exhaustion | detected |  | CDP Watch | — |
| [CVE-2022-20766](https://nvd.nist.gov/vuln/detail/CVE-2022-20766) | Cisco ATA 190 CDP OOB read | detected |  | CDP Watch | — |
| [CVE-2022-20804](https://nvd.nist.gov/vuln/detail/CVE-2022-20804) | Cisco Unified CM CDP DoS | detected |  | CDP Watch | — |
| [CVE-2022-20824](https://nvd.nist.gov/vuln/detail/CVE-2022-20824) | Cisco NX-OS/FXOS CDP RCE | detected |  | CDP Watch | — |
| [CVE-2022-20968](https://nvd.nist.gov/vuln/detail/CVE-2022-20968) | Cisco IP Phone 7800/8800 CDP stack overflow | detected |  | CDP Watch | — |
| [CVE-2022-21907](https://nvd.nist.gov/vuln/detail/CVE-2022-21907) | HTTP.sys HTTP Trailer Support RCE | detected |  | HTTP Watch, RPC / NetLogon Watch | — |
| [CVE-2022-22965](https://nvd.nist.gov/vuln/detail/CVE-2022-22965) |  | detected | yes | HTTP Watch | — |
| [CVE-2022-24805](https://nvd.nist.gov/vuln/detail/CVE-2022-24805) |  | detected |  | SNMP Watch | — |
| [CVE-2022-24807](https://nvd.nist.gov/vuln/detail/CVE-2022-24807) |  | detected |  | SNMP Watch | — |
| [CVE-2022-24809](https://nvd.nist.gov/vuln/detail/CVE-2022-24809) |  | detected |  | SNMP Watch | — |
| [CVE-2022-24810](https://nvd.nist.gov/vuln/detail/CVE-2022-24810) |  | detected |  | SNMP Watch | — |
| [CVE-2022-26125](https://nvd.nist.gov/vuln/detail/CVE-2022-26125) |  | context only |  | SR-MPLS Watch | — |
| [CVE-2022-26126](https://nvd.nist.gov/vuln/detail/CVE-2022-26126) |  | context only |  | SR-MPLS Watch | — |
| [CVE-2022-26134](https://nvd.nist.gov/vuln/detail/CVE-2022-26134) |  | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2022-26809](https://nvd.nist.gov/vuln/detail/CVE-2022-26809) | RPC runtime bind_ack underflow | detected |  | RPC / NetLogon Watch | — |
| [CVE-2022-26925](https://nvd.nist.gov/vuln/detail/CVE-2022-26925) | PetitPotam-class LSA coercion | detected | yes | RPC / NetLogon Watch, Relay / Coercion Watch | — |
| [CVE-2022-33647](https://nvd.nist.gov/vuln/detail/CVE-2022-33647) | Kerberos RC4-MD4 downgrade | detected |  | SMB / Kerberos Watch | — |
| [CVE-2022-33679](https://nvd.nist.gov/vuln/detail/CVE-2022-33679) | Kerberos RC4-MD4 downgrade | detected |  | SMB / Kerberos Watch | — |
| [CVE-2022-37885](https://nvd.nist.gov/vuln/detail/CVE-2022-37885) |  | detected |  | Aruba Guard | — |
| [CVE-2022-37886](https://nvd.nist.gov/vuln/detail/CVE-2022-37886) |  | detected |  | Aruba Guard | — |
| [CVE-2022-37887](https://nvd.nist.gov/vuln/detail/CVE-2022-37887) |  | detected |  | Aruba Guard | — |
| [CVE-2022-37888](https://nvd.nist.gov/vuln/detail/CVE-2022-37888) |  | detected |  | Aruba Guard | — |
| [CVE-2022-37889](https://nvd.nist.gov/vuln/detail/CVE-2022-37889) |  | detected |  | Aruba Guard | — |
| [CVE-2022-37973](https://nvd.nist.gov/vuln/detail/CVE-2022-37973) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2022-37998](https://nvd.nist.gov/vuln/detail/CVE-2022-37998) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2022-39028](https://nvd.nist.gov/vuln/detail/CVE-2022-39028) | inetutils telnetd EC/EL crash | detected |  | Telnet Watch | — |
| [CVE-2022-40302](https://nvd.nist.gov/vuln/detail/CVE-2022-40302) |  | context only |  | BGP Path Watch | — |
| [CVE-2022-40735](https://nvd.nist.gov/vuln/detail/CVE-2022-40735) | D(HE)at | detected |  | IPsec / IKE Watch, SSH Watch, TLS Watch | — |
| [CVE-2022-41040](https://nvd.nist.gov/vuln/detail/CVE-2022-41040) |  | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2022-41080](https://nvd.nist.gov/vuln/detail/CVE-2022-41080) |  | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2022-41082](https://nvd.nist.gov/vuln/detail/CVE-2022-41082) |  | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2022-41859](https://nvd.nist.gov/vuln/detail/CVE-2022-41859) |  | context only |  | RADIUS Watch | — |
| [CVE-2022-41860](https://nvd.nist.gov/vuln/detail/CVE-2022-41860) |  | detected |  | RADIUS Watch | — |
| [CVE-2022-41861](https://nvd.nist.gov/vuln/detail/CVE-2022-41861) |  | detected |  | RADIUS Watch | — |
| [CVE-2022-42889](https://nvd.nist.gov/vuln/detail/CVE-2022-42889) |  | detected |  | HTTP Watch | — |
| [CVE-2022-43681](https://nvd.nist.gov/vuln/detail/CVE-2022-43681) |  | context only |  | BGP Path Watch | — |
| [CVE-2022-44640](https://nvd.nist.gov/vuln/detail/CVE-2022-44640) |  | detected |  | Samba Guard | — |
| [CVE-2022-45313](https://nvd.nist.gov/vuln/detail/CVE-2022-45313) |  | detected |  | MikroTik Guard | — |
| [CVE-2022-48686](https://nvd.nist.gov/vuln/detail/CVE-2022-48686) |  | detected |  | RDMA Watch | — |
| [CVE-2022-49321](https://nvd.nist.gov/vuln/detail/CVE-2022-49321) |  | detected |  | RDMA Watch | — |
| [CVE-2022-49356](https://nvd.nist.gov/vuln/detail/CVE-2022-49356) |  | detected |  | RDMA Watch | — |
| [CVE-2022-50136](https://nvd.nist.gov/vuln/detail/CVE-2022-50136) |  | detected |  | RDMA Watch | — |
| [CVE-2022-50717](https://nvd.nist.gov/vuln/detail/CVE-2022-50717) |  | detected |  | RDMA Watch | — |
| [CVE-2023-1428](https://nvd.nist.gov/vuln/detail/CVE-2023-1428) |  | detected |  | HTTP Watch | — |
| [CVE-2023-3961](https://nvd.nist.gov/vuln/detail/CVE-2023-3961) |  | detected |  | Samba Guard | — |
| [CVE-2023-4785](https://nvd.nist.gov/vuln/detail/CVE-2023-4785) |  | context only |  | HTTP Watch | — |
| [CVE-2023-5178](https://nvd.nist.gov/vuln/detail/CVE-2023-5178) |  | detected |  | RDMA Watch | — |
| [CVE-2023-6356](https://nvd.nist.gov/vuln/detail/CVE-2023-6356) |  | detected |  | RDMA Watch | — |
| [CVE-2023-6535](https://nvd.nist.gov/vuln/detail/CVE-2023-6535) |  | detected |  | RDMA Watch | — |
| [CVE-2023-6536](https://nvd.nist.gov/vuln/detail/CVE-2023-6536) |  | detected |  | RDMA Watch | — |
| [CVE-2023-20024](https://nvd.nist.gov/vuln/detail/CVE-2023-20024) | Cisco SB switch web-UI DoS | detected |  | Cisco Guard | — |
| [CVE-2023-20049](https://nvd.nist.gov/vuln/detail/CVE-2023-20049) |  | detected |  | BFD Watch | — |
| [CVE-2023-20089](https://nvd.nist.gov/vuln/detail/CVE-2023-20089) |  | detected |  | LLDP Watch | — |
| [CVE-2023-20156](https://nvd.nist.gov/vuln/detail/CVE-2023-20156) | Cisco SB switch web-UI DoS | detected |  | Cisco Guard | — |
| [CVE-2023-20157](https://nvd.nist.gov/vuln/detail/CVE-2023-20157) | Cisco SB switch web-UI DoS | detected |  | Cisco Guard | — |
| [CVE-2023-20158](https://nvd.nist.gov/vuln/detail/CVE-2023-20158) | Cisco SB switch web-UI DoS | detected |  | Cisco Guard | — |
| [CVE-2023-20159](https://nvd.nist.gov/vuln/detail/CVE-2023-20159) |  | detected |  | Cisco Guard | — |
| [CVE-2023-20160](https://nvd.nist.gov/vuln/detail/CVE-2023-20160) |  | detected |  | Cisco Guard | — |
| [CVE-2023-20161](https://nvd.nist.gov/vuln/detail/CVE-2023-20161) |  | detected |  | Cisco Guard | — |
| [CVE-2023-20162](https://nvd.nist.gov/vuln/detail/CVE-2023-20162) | Cisco SB switch web-UI info disclosure | detected |  | Cisco Guard | — |
| [CVE-2023-20189](https://nvd.nist.gov/vuln/detail/CVE-2023-20189) |  | detected |  | Cisco Guard | — |
| [CVE-2023-20233](https://nvd.nist.gov/vuln/detail/CVE-2023-20233) |  | context only |  | CFM Watch | — |
| [CVE-2023-22747](https://nvd.nist.gov/vuln/detail/CVE-2023-22747) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22748](https://nvd.nist.gov/vuln/detail/CVE-2023-22748) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22749](https://nvd.nist.gov/vuln/detail/CVE-2023-22749) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22750](https://nvd.nist.gov/vuln/detail/CVE-2023-22750) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22751](https://nvd.nist.gov/vuln/detail/CVE-2023-22751) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22752](https://nvd.nist.gov/vuln/detail/CVE-2023-22752) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22779](https://nvd.nist.gov/vuln/detail/CVE-2023-22779) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22780](https://nvd.nist.gov/vuln/detail/CVE-2023-22780) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22781](https://nvd.nist.gov/vuln/detail/CVE-2023-22781) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22782](https://nvd.nist.gov/vuln/detail/CVE-2023-22782) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22783](https://nvd.nist.gov/vuln/detail/CVE-2023-22783) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22784](https://nvd.nist.gov/vuln/detail/CVE-2023-22784) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22785](https://nvd.nist.gov/vuln/detail/CVE-2023-22785) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22786](https://nvd.nist.gov/vuln/detail/CVE-2023-22786) |  | detected |  | Aruba Guard | — |
| [CVE-2023-22787](https://nvd.nist.gov/vuln/detail/CVE-2023-22787) |  | detected |  | Aruba Guard | — |
| [CVE-2023-24509](https://nvd.nist.gov/vuln/detail/CVE-2023-24509) |  | detected |  | Arista Guard | — |
| [CVE-2023-24512](https://nvd.nist.gov/vuln/detail/CVE-2023-24512) |  | detected |  | Arista Guard | — |
| [CVE-2023-24513](https://nvd.nist.gov/vuln/detail/CVE-2023-24513) |  | detected |  | Arista Guard | — |
| [CVE-2023-24545](https://nvd.nist.gov/vuln/detail/CVE-2023-24545) |  | detected |  | Arista Guard | — |
| [CVE-2023-31490](https://nvd.nist.gov/vuln/detail/CVE-2023-31490) |  | detected |  | SR-MPLS Watch | — |
| [CVE-2023-32154](https://nvd.nist.gov/vuln/detail/CVE-2023-32154) |  | detected |  | MikroTik Guard | — |
| [CVE-2023-32731](https://nvd.nist.gov/vuln/detail/CVE-2023-32731) |  | detected |  | HTTP Watch | — |
| [CVE-2023-32732](https://nvd.nist.gov/vuln/detail/CVE-2023-32732) |  | context only |  | HTTP Watch | — |
| [CVE-2023-33953](https://nvd.nist.gov/vuln/detail/CVE-2023-33953) |  | detected |  | HTTP Watch | — |
| [CVE-2023-34966](https://nvd.nist.gov/vuln/detail/CVE-2023-34966) |  | detected |  | Samba Guard | — |
| [CVE-2023-36844](https://nvd.nist.gov/vuln/detail/CVE-2023-36844) |  | detected | yes | Juniper Guard | — |
| [CVE-2023-36845](https://nvd.nist.gov/vuln/detail/CVE-2023-36845) |  | detected | yes | Juniper Guard | — |
| [CVE-2023-36846](https://nvd.nist.gov/vuln/detail/CVE-2023-36846) |  | detected | yes | Juniper Guard | — |
| [CVE-2023-36847](https://nvd.nist.gov/vuln/detail/CVE-2023-36847) |  | detected | yes | Juniper Guard | — |
| [CVE-2023-36849](https://nvd.nist.gov/vuln/detail/CVE-2023-36849) |  | detected |  | LLDP Watch | — |
| [CVE-2023-38802](https://nvd.nist.gov/vuln/detail/CVE-2023-38802) |  | context only |  | BGP Path Watch | — |
| [CVE-2023-41358](https://nvd.nist.gov/vuln/detail/CVE-2023-41358) |  | context only |  | BGP Path Watch | — |
| [CVE-2023-41910](https://nvd.nist.gov/vuln/detail/CVE-2023-41910) | lldpd cdp_decode OOB read | detected |  | CDP Watch | — |
| [CVE-2023-42118](https://nvd.nist.gov/vuln/detail/CVE-2023-42118) |  | detected |  | DNS Watch | — |
| [CVE-2023-44204](https://nvd.nist.gov/vuln/detail/CVE-2023-44204) |  | context only |  | SR-MPLS Watch | — |
| [CVE-2023-44487](https://nvd.nist.gov/vuln/detail/CVE-2023-44487) | HTTP/2 Rapid Reset | detected | yes | HTTP Watch | — |
| [CVE-2023-47234](https://nvd.nist.gov/vuln/detail/CVE-2023-47234) |  | context only |  | BGP Path Watch | — |
| [CVE-2023-47235](https://nvd.nist.gov/vuln/detail/CVE-2023-47235) |  | context only |  | BGP Path Watch | — |
| [CVE-2023-47310](https://nvd.nist.gov/vuln/detail/CVE-2023-47310) |  | detected |  | MikroTik Guard | — |
| [CVE-2023-48795](https://nvd.nist.gov/vuln/detail/CVE-2023-48795) | Terrapin | detected |  | SSH Watch | — |
| [CVE-2023-50164](https://nvd.nist.gov/vuln/detail/CVE-2023-50164) |  | detected |  | HTTP Watch | — |
| [CVE-2023-50387](https://nvd.nist.gov/vuln/detail/CVE-2023-50387) | KeyTrap | detected |  | DNS Doctor (active), DNS Watch | — |
| [CVE-2023-50868](https://nvd.nist.gov/vuln/detail/CVE-2023-50868) | NSEC3 CPU exhaustion | detected |  | DNS Doctor (active), DNS Watch | — |
| [CVE-2023-51713](https://nvd.nist.gov/vuln/detail/CVE-2023-51713) | ProFTPD make_ftp_cmd OOB read | detected |  | FTP Watch | — |
| [CVE-2023-52454](https://nvd.nist.gov/vuln/detail/CVE-2023-52454) |  | detected |  | RDMA Watch | — |
| [CVE-2023-52513](https://nvd.nist.gov/vuln/detail/CVE-2023-52513) |  | detected |  | RDMA Watch | — |
| [CVE-2024-1708](https://nvd.nist.gov/vuln/detail/CVE-2024-1708) | ScreenConnect ZipSlip | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2024-1709](https://nvd.nist.gov/vuln/detail/CVE-2024-1709) | ScreenConnect SetupWizard auth bypass | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2024-3596](https://nvd.nist.gov/vuln/detail/CVE-2024-3596) | BlastRADIUS | detected |  | Arista Guard, RADIUS Watch, network_diagnostics | — |
| [CVE-2024-3661](https://nvd.nist.gov/vuln/detail/CVE-2024-3661) | TunnelVision | detected |  | DHCP Guardian | — |
| [CVE-2024-5872](https://nvd.nist.gov/vuln/detail/CVE-2024-5872) |  | detected |  | Arista Guard | — |
| [CVE-2024-6387](https://nvd.nist.gov/vuln/detail/CVE-2024-6387) | regreSSHion | detected |  | Arista Guard, SSH Watch | — |
| [CVE-2024-6409](https://nvd.nist.gov/vuln/detail/CVE-2024-6409) |  | detected |  | Arista Guard | — |
| [CVE-2024-6858](https://nvd.nist.gov/vuln/detail/CVE-2024-6858) |  | detected |  | Arista Guard | — |
| [CVE-2024-7246](https://nvd.nist.gov/vuln/detail/CVE-2024-7246) |  | context only |  | HTTP Watch | — |
| [CVE-2024-9448](https://nvd.nist.gov/vuln/detail/CVE-2024-9448) |  | detected |  | Arista Guard | — |
| [CVE-2024-10918](https://nvd.nist.gov/vuln/detail/CVE-2024-10918) | libmodbus over-length reply | detected |  | Modbus Watch | — |
| [CVE-2024-11185](https://nvd.nist.gov/vuln/detail/CVE-2024-11185) |  | detected |  | Arista Guard | — |
| [CVE-2024-20259](https://nvd.nist.gov/vuln/detail/CVE-2024-20259) |  | detected |  | Cisco Guard | — |
| [CVE-2024-20294](https://nvd.nist.gov/vuln/detail/CVE-2024-20294) |  | detected |  | LLDP Watch | — |
| [CVE-2024-20307](https://nvd.nist.gov/vuln/detail/CVE-2024-20307) |  | detected |  | Cisco Guard | — |
| [CVE-2024-20308](https://nvd.nist.gov/vuln/detail/CVE-2024-20308) |  | detected |  | Cisco Guard | — |
| [CVE-2024-20311](https://nvd.nist.gov/vuln/detail/CVE-2024-20311) | IOS/IOS-XE LISP crafted-packet DoS | detected |  | Cisco Guard | — |
| [CVE-2024-20399](https://nvd.nist.gov/vuln/detail/CVE-2024-20399) |  | detected | yes | Cisco Guard | Arista Guard |
| [CVE-2024-20406](https://nvd.nist.gov/vuln/detail/CVE-2024-20406) |  | detected |  | IS-IS Watch | — |
| [CVE-2024-20434](https://nvd.nist.gov/vuln/detail/CVE-2024-20434) |  | detected |  | Cisco Guard | — |
| [CVE-2024-21593](https://nvd.nist.gov/vuln/detail/CVE-2024-21593) |  | context only |  | SR-MPLS Watch | — |
| [CVE-2024-21618](https://nvd.nist.gov/vuln/detail/CVE-2024-21618) |  | detected |  | LLDP Watch | — |
| [CVE-2024-21626](https://nvd.nist.gov/vuln/detail/CVE-2024-21626) | runc Leaky Vessels | detected |  | HTTP Watch | — |
| [CVE-2024-23651](https://nvd.nist.gov/vuln/detail/CVE-2024-23651) |  | context only |  | HTTP Watch | — |
| [CVE-2024-23652](https://nvd.nist.gov/vuln/detail/CVE-2024-23652) |  | context only |  | HTTP Watch | — |
| [CVE-2024-23653](https://nvd.nist.gov/vuln/detail/CVE-2024-23653) | BuildKit gateway entitlement bypass (Leaky Vessels) | detected |  | HTTP Watch | — |
| [CVE-2024-26304](https://nvd.nist.gov/vuln/detail/CVE-2024-26304) |  | detected |  | Aruba Guard | — |
| [CVE-2024-26305](https://nvd.nist.gov/vuln/detail/CVE-2024-26305) |  | detected |  | Aruba Guard | — |
| [CVE-2024-27913](https://nvd.nist.gov/vuln/detail/CVE-2024-27913) |  | context only |  | OSPF Watch, SR-MPLS Watch | — |
| [CVE-2024-30388](https://nvd.nist.gov/vuln/detail/CVE-2024-30388) | LACP malformed-PDU flap | detected |  | LACP Watch | — |
| [CVE-2024-30395](https://nvd.nist.gov/vuln/detail/CVE-2024-30395) |  | context only |  | BGP Path Watch | — |
| [CVE-2024-31466](https://nvd.nist.gov/vuln/detail/CVE-2024-31466) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31467](https://nvd.nist.gov/vuln/detail/CVE-2024-31467) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31468](https://nvd.nist.gov/vuln/detail/CVE-2024-31468) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31469](https://nvd.nist.gov/vuln/detail/CVE-2024-31469) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31470](https://nvd.nist.gov/vuln/detail/CVE-2024-31470) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31471](https://nvd.nist.gov/vuln/detail/CVE-2024-31471) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31472](https://nvd.nist.gov/vuln/detail/CVE-2024-31472) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31473](https://nvd.nist.gov/vuln/detail/CVE-2024-31473) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31474](https://nvd.nist.gov/vuln/detail/CVE-2024-31474) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31475](https://nvd.nist.gov/vuln/detail/CVE-2024-31475) |  | detected |  | Aruba Guard | — |
| [CVE-2024-31948](https://nvd.nist.gov/vuln/detail/CVE-2024-31948) |  | detected |  | SR-MPLS Watch | BGP Path Watch |
| [CVE-2024-31949](https://nvd.nist.gov/vuln/detail/CVE-2024-31949) |  | context only |  | SR-MPLS Watch | — |
| [CVE-2024-31950](https://nvd.nist.gov/vuln/detail/CVE-2024-31950) |  | detected |  | SR-MPLS Watch | OSPF Watch |
| [CVE-2024-31951](https://nvd.nist.gov/vuln/detail/CVE-2024-31951) |  | detected |  | SR-MPLS Watch | OSPF Watch |
| [CVE-2024-33511](https://nvd.nist.gov/vuln/detail/CVE-2024-33511) |  | detected |  | Aruba Guard | — |
| [CVE-2024-33512](https://nvd.nist.gov/vuln/detail/CVE-2024-33512) |  | detected |  | Aruba Guard | — |
| [CVE-2024-33655](https://nvd.nist.gov/vuln/detail/CVE-2024-33655) | DNSBomb | detected |  | DNS Watch | — |
| [CVE-2024-38071](https://nvd.nist.gov/vuln/detail/CVE-2024-38071) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-38072](https://nvd.nist.gov/vuln/detail/CVE-2024-38072) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-38073](https://nvd.nist.gov/vuln/detail/CVE-2024-38073) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-38074](https://nvd.nist.gov/vuln/detail/CVE-2024-38074) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-38076](https://nvd.nist.gov/vuln/detail/CVE-2024-38076) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-38077](https://nvd.nist.gov/vuln/detail/CVE-2024-38077) | MadLicense | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-38099](https://nvd.nist.gov/vuln/detail/CVE-2024-38099) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-40992](https://nvd.nist.gov/vuln/detail/CVE-2024-40992) |  | detected |  | RDMA Watch | — |
| [CVE-2024-41110](https://nvd.nist.gov/vuln/detail/CVE-2024-41110) | Docker AuthZ plugin bypass | detected |  | HTTP Watch | — |
| [CVE-2024-41996](https://nvd.nist.gov/vuln/detail/CVE-2024-41996) | D(HE)at | detected |  | SSH Watch, TLS Watch | — |
| [CVE-2024-42393](https://nvd.nist.gov/vuln/detail/CVE-2024-42393) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42394](https://nvd.nist.gov/vuln/detail/CVE-2024-42394) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42395](https://nvd.nist.gov/vuln/detail/CVE-2024-42395) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42505](https://nvd.nist.gov/vuln/detail/CVE-2024-42505) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42506](https://nvd.nist.gov/vuln/detail/CVE-2024-42506) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42507](https://nvd.nist.gov/vuln/detail/CVE-2024-42507) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42509](https://nvd.nist.gov/vuln/detail/CVE-2024-42509) |  | detected |  | Aruba Guard | — |
| [CVE-2024-42861](https://nvd.nist.gov/vuln/detail/CVE-2024-42861) |  | detected |  | PTP Watch | — |
| [CVE-2024-43532](https://nvd.nist.gov/vuln/detail/CVE-2024-43532) | RemoteRegistry NTLM relay | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-44070](https://nvd.nist.gov/vuln/detail/CVE-2024-44070) | FRR bgp_attr_encap Tunnel-Encap crash | context only |  | BGP Path Watch | — |
| [CVE-2024-47408](https://nvd.nist.gov/vuln/detail/CVE-2024-47408) |  | detected |  | RDMA Watch | — |
| [CVE-2024-47460](https://nvd.nist.gov/vuln/detail/CVE-2024-47460) |  | detected |  | Aruba Guard | — |
| [CVE-2024-49019](https://nvd.nist.gov/vuln/detail/CVE-2024-49019) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2024-49112](https://nvd.nist.gov/vuln/detail/CVE-2024-49112) | LDAPNightmare | detected |  | LDAP Watch | — |
| [CVE-2024-49113](https://nvd.nist.gov/vuln/detail/CVE-2024-49113) | LDAPNightmare | detected |  | LDAP Watch | — |
| [CVE-2024-49568](https://nvd.nist.gov/vuln/detail/CVE-2024-49568) |  | detected |  | RDMA Watch | — |
| [CVE-2024-49571](https://nvd.nist.gov/vuln/detail/CVE-2024-49571) |  | detected |  | RDMA Watch | — |
| [CVE-2024-50062](https://nvd.nist.gov/vuln/detail/CVE-2024-50062) |  | detected |  | RDMA Watch | — |
| [CVE-2024-53151](https://nvd.nist.gov/vuln/detail/CVE-2024-53151) |  | detected |  | RDMA Watch | — |
| [CVE-2024-53677](https://nvd.nist.gov/vuln/detail/CVE-2024-53677) |  | detected |  | HTTP Watch | — |
| [CVE-2024-57727](https://nvd.nist.gov/vuln/detail/CVE-2024-57727) | SimpleHelp path traversal | context only | yes (ransomware) | RMM Watch | — |
| [CVE-2024-57791](https://nvd.nist.gov/vuln/detail/CVE-2024-57791) |  | detected |  | RDMA Watch | — |
| [CVE-2025-0116](https://nvd.nist.gov/vuln/detail/CVE-2025-0116) |  | detected |  | LLDP Watch | — |
| [CVE-2025-0936](https://nvd.nist.gov/vuln/detail/CVE-2025-0936) |  | detected |  | Arista Guard | — |
| [CVE-2025-1259](https://nvd.nist.gov/vuln/detail/CVE-2025-1259) |  | detected |  | Arista Guard | — |
| [CVE-2025-1260](https://nvd.nist.gov/vuln/detail/CVE-2025-1260) |  | detected |  | Arista Guard | — |
| [CVE-2025-3935](https://nvd.nist.gov/vuln/detail/CVE-2025-3935) | ScreenConnect ViewState deserialization | context only | yes | HTTP Watch | — |
| [CVE-2025-5089](https://nvd.nist.gov/vuln/detail/CVE-2025-5089) |  | detected |  | Arista Guard | — |
| [CVE-2025-7204](https://nvd.nist.gov/vuln/detail/CVE-2025-7204) | ConnectWise PSA information disclosure | context only |  | HTTP Watch | — |
| [CVE-2025-8677](https://nvd.nist.gov/vuln/detail/CVE-2025-8677) |  | detected |  | DNS Watch | — |
| [CVE-2025-8872](https://nvd.nist.gov/vuln/detail/CVE-2025-8872) | Arista EOS OSPFv3 DoS | detected |  | Arista Guard | OSPF Watch |
| [CVE-2025-8873](https://nvd.nist.gov/vuln/detail/CVE-2025-8873) |  | detected |  | Arista Guard | — |
| [CVE-2025-10948](https://nvd.nist.gov/vuln/detail/CVE-2025-10948) |  | detected |  | MikroTik Guard | — |
| [CVE-2025-11492](https://nvd.nist.gov/vuln/detail/CVE-2025-11492) | Automate agent traffic in cleartext | detected |  | HTTP Watch | — |
| [CVE-2025-11493](https://nvd.nist.gov/vuln/detail/CVE-2025-11493) | Automate agent code download without integrity check | context only |  | HTTP Watch | — |
| [CVE-2025-20111](https://nvd.nist.gov/vuln/detail/CVE-2025-20111) | NX-OS health-monitor frame DoS | detected |  | Cisco Guard | — |
| [CVE-2025-20154](https://nvd.nist.gov/vuln/detail/CVE-2025-20154) | TWAMP server OOB array-access reload | detected |  | Cisco Guard | — |
| [CVE-2025-20164](https://nvd.nist.gov/vuln/detail/CVE-2025-20164) |  | detected |  | Cisco Guard | — |
| [CVE-2025-20188](https://nvd.nist.gov/vuln/detail/CVE-2025-20188) | IOS-XE WLC OOB AP-image hardcoded-JWT upload (10.0) | detected |  | Cisco Guard | — |
| [CVE-2025-20241](https://nvd.nist.gov/vuln/detail/CVE-2025-20241) |  | detected |  | Cisco Guard | — |
| [CVE-2025-20311](https://nvd.nist.gov/vuln/detail/CVE-2025-20311) | Catalyst 9000 crafted-frame egress port block | detected |  | Cisco Guard | — |
| [CVE-2025-20312](https://nvd.nist.gov/vuln/detail/CVE-2025-20312) |  | detected |  | Cisco Guard | — |
| [CVE-2025-20313](https://nvd.nist.gov/vuln/detail/CVE-2025-20313) | IOS-XE secure boot bypass | detected |  | Cisco Guard | — |
| [CVE-2025-20314](https://nvd.nist.gov/vuln/detail/CVE-2025-20314) | IOS-XE secure boot bypass | detected |  | Cisco Guard | — |
| [CVE-2025-20315](https://nvd.nist.gov/vuln/detail/CVE-2025-20315) | CAPWAP malformed header | detected |  | Cisco Guard | — |
| [CVE-2025-20327](https://nvd.nist.gov/vuln/detail/CVE-2025-20327) | IE Switch Device Manager crafted-URL DoS | detected |  | Cisco Guard | — |
| [CVE-2025-20352](https://nvd.nist.gov/vuln/detail/CVE-2025-20352) |  | detected | yes | Cisco Guard | — |
| [CVE-2025-20700](https://nvd.nist.gov/vuln/detail/CVE-2025-20700) | Airoha RACE | active check |  | BLE Pentest (active) | — |
| [CVE-2025-20701](https://nvd.nist.gov/vuln/detail/CVE-2025-20701) | Airoha RACE | active check |  | BLE Pentest (active) | — |
| [CVE-2025-20702](https://nvd.nist.gov/vuln/detail/CVE-2025-20702) | Airoha RACE | active check |  | BLE Pentest (active) | — |
| [CVE-2025-21595](https://nvd.nist.gov/vuln/detail/CVE-2025-21595) |  | card text only |  | Juniper Guard | — |
| [CVE-2025-21927](https://nvd.nist.gov/vuln/detail/CVE-2025-21927) |  | detected |  | RDMA Watch | — |
| [CVE-2025-22474](https://nvd.nist.gov/vuln/detail/CVE-2025-22474) | Dell OS10 SSRF | detected |  | Dell Guard | — |
| [CVE-2025-25613](https://nvd.nist.gov/vuln/detail/CVE-2025-25613) |  | detected |  | HTTP Watch | — |
| [CVE-2025-26647](https://nvd.nist.gov/vuln/detail/CVE-2025-26647) |  | context only |  | LDAP Watch | — |
| [CVE-2025-26651](https://nvd.nist.gov/vuln/detail/CVE-2025-26651) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2025-29969](https://nvd.nist.gov/vuln/detail/CVE-2025-29969) | EventLogin | detected |  | RPC / NetLogon Watch | — |
| [CVE-2025-33073](https://nvd.nist.gov/vuln/detail/CVE-2025-33073) | SMB reflective relay | detected | yes | SMB / Kerberos Watch | — |
| [CVE-2025-36911](https://nvd.nist.gov/vuln/detail/CVE-2025-36911) | WhisperPair | active check |  | BLE Pentest (active) | — |
| [CVE-2025-38264](https://nvd.nist.gov/vuln/detail/CVE-2025-38264) |  | detected |  | RDMA Watch | — |
| [CVE-2025-38741](https://nvd.nist.gov/vuln/detail/CVE-2025-38741) | Duplicate SSH host key | detected |  | Dell Guard, SSH Watch | — |
| [CVE-2025-39933](https://nvd.nist.gov/vuln/detail/CVE-2025-39933) |  | detected |  | RDMA Watch | — |
| [CVE-2025-39942](https://nvd.nist.gov/vuln/detail/CVE-2025-39942) |  | detected |  | RDMA Watch | — |
| [CVE-2025-39943](https://nvd.nist.gov/vuln/detail/CVE-2025-39943) |  | detected |  | RDMA Watch | — |
| [CVE-2025-40778](https://nvd.nist.gov/vuln/detail/CVE-2025-40778) | Unsolicited-RR cache poisoning | detected |  | DNS Watch | — |
| [CVE-2025-40780](https://nvd.nist.gov/vuln/detail/CVE-2025-40780) | Weak port/ID PRNG | detected |  | DNS Watch | — |
| [CVE-2025-41426](https://nvd.nist.gov/vuln/detail/CVE-2025-41426) | Liebert RDU101 / IS-UNITY HTTP method overflow | detected |  | Liebert Guard | — |
| [CVE-2025-44954](https://nvd.nist.gov/vuln/detail/CVE-2025-44954) |  | detected |  | SSH Watch | — |
| [CVE-2025-49706](https://nvd.nist.gov/vuln/detail/CVE-2025-49706) |  | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2025-50681](https://nvd.nist.gov/vuln/detail/CVE-2025-50681) |  | detected |  | IGMP / MLD Watch | — |
| [CVE-2025-52961](https://nvd.nist.gov/vuln/detail/CVE-2025-52961) |  | detected |  | CFM Watch | — |
| [CVE-2025-53770](https://nvd.nist.gov/vuln/detail/CVE-2025-53770) |  | context only | yes (ransomware) | HTTP Watch | — |
| [CVE-2025-53771](https://nvd.nist.gov/vuln/detail/CVE-2025-53771) |  | detected |  | HTTP Watch | — |
| [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182) |  | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2025-58188](https://nvd.nist.gov/vuln/detail/CVE-2025-58188) |  | detected |  | Cert Watch | — |
| [CVE-2025-59978](https://nvd.nist.gov/vuln/detail/CVE-2025-59978) |  | detected |  | Juniper Guard | — |
| [CVE-2025-60704](https://nvd.nist.gov/vuln/detail/CVE-2025-60704) |  | detected |  | LDAP Watch | — |
| [CVE-2025-61099](https://nvd.nist.gov/vuln/detail/CVE-2025-61099) |  | context only |  | OSPF Watch | — |
| [CVE-2025-61101](https://nvd.nist.gov/vuln/detail/CVE-2025-61101) |  | context only |  | SR-MPLS Watch | — |
| [CVE-2025-61103](https://nvd.nist.gov/vuln/detail/CVE-2025-61103) |  | context only |  | OSPF Watch, SR-MPLS Watch | — |
| [CVE-2025-61104](https://nvd.nist.gov/vuln/detail/CVE-2025-61104) |  | context only |  | OSPF Watch | — |
| [CVE-2025-61105](https://nvd.nist.gov/vuln/detail/CVE-2025-61105) |  | context only |  | OSPF Watch | — |
| [CVE-2025-61106](https://nvd.nist.gov/vuln/detail/CVE-2025-61106) |  | context only |  | OSPF Watch, SR-MPLS Watch | — |
| [CVE-2025-61107](https://nvd.nist.gov/vuln/detail/CVE-2025-61107) |  | context only |  | OSPF Watch, SR-MPLS Watch | — |
| [CVE-2025-61481](https://nvd.nist.gov/vuln/detail/CVE-2025-61481) |  | detected |  | MikroTik Guard | — |
| [CVE-2025-66478](https://nvd.nist.gov/vuln/detail/CVE-2025-66478) |  | detected |  | HTTP Watch | — |
| [CVE-2025-68615](https://nvd.nist.gov/vuln/detail/CVE-2025-68615) | snmptrapd overflow | detected |  | SNMP Watch | — |
| [CVE-2025-68811](https://nvd.nist.gov/vuln/detail/CVE-2025-68811) |  | detected |  | RDMA Watch | — |
| [CVE-2025-71068](https://nvd.nist.gov/vuln/detail/CVE-2025-71068) |  | detected |  | RDMA Watch | — |
| [CVE-2026-0695](https://nvd.nist.gov/vuln/detail/CVE-2026-0695) | ConnectWise PSA stored XSS | context only |  | HTTP Watch | — |
| [CVE-2026-0696](https://nvd.nist.gov/vuln/detail/CVE-2026-0696) | ConnectWise PSA cookie without HttpOnly | context only |  | HTTP Watch | — |
| [CVE-2026-2291](https://nvd.nist.gov/vuln/detail/CVE-2026-2291) |  | detected |  | DNS Watch | — |
| [CVE-2026-2332](https://nvd.nist.gov/vuln/detail/CVE-2026-2332) |  | detected |  | HTTP Watch | — |
| [CVE-2026-3564](https://nvd.nist.gov/vuln/detail/CVE-2026-3564) | ScreenConnect forged token | context only |  | HTTP Watch | — |
| [CVE-2026-4652](https://nvd.nist.gov/vuln/detail/CVE-2026-4652) |  | detected |  | RDMA Watch | — |
| [CVE-2026-4890](https://nvd.nist.gov/vuln/detail/CVE-2026-4890) |  | detected |  | DNS Watch | — |
| [CVE-2026-4891](https://nvd.nist.gov/vuln/detail/CVE-2026-4891) |  | detected |  | DNS Watch | — |
| [CVE-2026-5172](https://nvd.nist.gov/vuln/detail/CVE-2026-5172) |  | detected |  | DNS Watch | — |
| [CVE-2026-6066](https://nvd.nist.gov/vuln/detail/CVE-2026-6066) | Automate Solution Center | context only |  | HTTP Watch | — |
| [CVE-2026-6949](https://nvd.nist.gov/vuln/detail/CVE-2026-6949) |  | detected |  | Samba Guard | — |
| [CVE-2026-7473](https://nvd.nist.gov/vuln/detail/CVE-2026-7473) |  | detected | yes | Arista Guard | — |
| [CVE-2026-7668](https://nvd.nist.gov/vuln/detail/CVE-2026-7668) |  | detected |  | MikroTik Guard | — |
| [CVE-2026-9082](https://nvd.nist.gov/vuln/detail/CVE-2026-9082) | Drupal JSON:API placeholder-key SQLi | detected | yes | HTTP Watch | — |
| [CVE-2026-9089](https://nvd.nist.gov/vuln/detail/CVE-2026-9089) | Automate agent component without integrity check | context only |  | HTTP Watch | — |
| [CVE-2026-10723](https://nvd.nist.gov/vuln/detail/CVE-2026-10723) |  | detected |  | DNS Watch | — |
| [CVE-2026-11705](https://nvd.nist.gov/vuln/detail/CVE-2026-11705) |  | detected |  | Arista Guard | — |
| [CVE-2026-11721](https://nvd.nist.gov/vuln/detail/CVE-2026-11721) |  | detected |  | DNS Watch | — |
| [CVE-2026-13204](https://nvd.nist.gov/vuln/detail/CVE-2026-13204) |  | detected |  | DNS Watch | — |
| [CVE-2026-13321](https://nvd.nist.gov/vuln/detail/CVE-2026-13321) |  | detected |  | DNS Watch | — |
| [CVE-2026-15307](https://nvd.nist.gov/vuln/detail/CVE-2026-15307) | GeoDjango raster lookup file write | detected |  | HTTP Watch | — |
| [CVE-2026-18556](https://nvd.nist.gov/vuln/detail/CVE-2026-18556) |  | context only | yes | HTTP Watch | — |
| [CVE-2026-18577](https://nvd.nist.gov/vuln/detail/CVE-2026-18577) |  | context only | yes | HTTP Watch | — |
| [CVE-2026-19033](https://nvd.nist.gov/vuln/detail/CVE-2026-19033) | Unsigned multi-message XFR | detected |  | DNS Watch | — |
| [CVE-2026-19668](https://nvd.nist.gov/vuln/detail/CVE-2026-19668) |  | detected |  | DNS Watch | — |
| [CVE-2026-20010](https://nvd.nist.gov/vuln/detail/CVE-2026-20010) |  | detected |  | LLDP Watch | — |
| [CVE-2026-20074](https://nvd.nist.gov/vuln/detail/CVE-2026-20074) | IS-IS multi-instance exposure | detected |  | IS-IS Watch | — |
| [CVE-2026-20133](https://nvd.nist.gov/vuln/detail/CVE-2026-20133) | Catalyst SD-WAN Manager API flaw | detected | yes | Cisco Guard | — |
| [CVE-2026-20222](https://nvd.nist.gov/vuln/detail/CVE-2026-20222) | EIGRP update flood | detected |  | EIGRP Watch | — |
| [CVE-2026-20267](https://nvd.nist.gov/vuln/detail/CVE-2026-20267) | IOS XE access control (Aug-2026 wave) | detected |  | Cisco Guard | — |
| [CVE-2026-20268](https://nvd.nist.gov/vuln/detail/CVE-2026-20268) | IOS XE buffer restriction (Aug-2026 wave) | detected |  | Cisco Guard | — |
| [CVE-2026-20269](https://nvd.nist.gov/vuln/detail/CVE-2026-20269) | IOS XE resource lifetime (Aug-2026 wave) | detected |  | Cisco Guard | — |
| [CVE-2026-20270](https://nvd.nist.gov/vuln/detail/CVE-2026-20270) | IOS XE calc error (Aug-2026 wave) | detected |  | Cisco Guard | — |
| [CVE-2026-20271](https://nvd.nist.gov/vuln/detail/CVE-2026-20271) | IOS XE input validation (Aug-2026 wave) | detected |  | Cisco Guard | — |
| [CVE-2026-20272](https://nvd.nist.gov/vuln/detail/CVE-2026-20272) | IOS XE RCE (Aug-2026 wave, 9.8) | detected |  | Cisco Guard | — |
| [CVE-2026-20273](https://nvd.nist.gov/vuln/detail/CVE-2026-20273) | IOS XE input validation (Aug-2026 wave) | detected |  | Cisco Guard | — |
| [CVE-2026-21902](https://nvd.nist.gov/vuln/detail/CVE-2026-21902) |  | detected |  | Juniper Guard | — |
| [CVE-2026-22627](https://nvd.nist.gov/vuln/detail/CVE-2026-22627) |  | detected |  | LLDP Watch | — |
| [CVE-2026-22998](https://nvd.nist.gov/vuln/detail/CVE-2026-22998) |  | detected |  | RDMA Watch | — |
| [CVE-2026-23112](https://nvd.nist.gov/vuln/detail/CVE-2026-23112) |  | detected |  | RDMA Watch | — |
| [CVE-2026-23242](https://nvd.nist.gov/vuln/detail/CVE-2026-23242) |  | detected |  | RDMA Watch | — |
| [CVE-2026-24061](https://nvd.nist.gov/vuln/detail/CVE-2026-24061) | inetutils telnetd auth bypass | detected | yes | Telnet Watch | — |
| [CVE-2026-24184](https://nvd.nist.gov/vuln/detail/CVE-2026-24184) |  | detected |  | LLDP Watch | — |
| [CVE-2026-24185](https://nvd.nist.gov/vuln/detail/CVE-2026-24185) |  | context only |  | LLDP Watch | — |
| [CVE-2026-32746](https://nvd.nist.gov/vuln/detail/CVE-2026-32746) |  | detected |  | Telnet Watch | — |
| [CVE-2026-33781](https://nvd.nist.gov/vuln/detail/CVE-2026-33781) |  | card text only |  | Juniper Guard | — |
| [CVE-2026-33800](https://nvd.nist.gov/vuln/detail/CVE-2026-33800) |  | detected |  | BFD Watch | — |
| [CVE-2026-37457](https://nvd.nist.gov/vuln/detail/CVE-2026-37457) |  | context only |  | BGP Path Watch | — |
| [CVE-2026-37458](https://nvd.nist.gov/vuln/detail/CVE-2026-37458) |  | context only |  | BGP Path Watch | — |
| [CVE-2026-37459](https://nvd.nist.gov/vuln/detail/CVE-2026-37459) |  | context only |  | BGP Path Watch | — |
| [CVE-2026-37461](https://nvd.nist.gov/vuln/detail/CVE-2026-37461) |  | context only |  | BGP Path Watch | — |
| [CVE-2026-37462](https://nvd.nist.gov/vuln/detail/CVE-2026-37462) |  | context only |  | BGP Path Watch | — |
| [CVE-2026-41089](https://nvd.nist.gov/vuln/detail/CVE-2026-41089) | LongLogon | detected |  | LDAP Watch | — |
| [CVE-2026-41417](https://nvd.nist.gov/vuln/detail/CVE-2026-41417) |  | context only |  | HTTP Watch | — |
| [CVE-2026-41940](https://nvd.nist.gov/vuln/detail/CVE-2026-41940) | cPanel Basic-auth session-file injection | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2026-42580](https://nvd.nist.gov/vuln/detail/CVE-2026-42580) |  | detected |  | HTTP Watch | — |
| [CVE-2026-42584](https://nvd.nist.gov/vuln/detail/CVE-2026-42584) |  | detected |  | HTTP Watch | — |
| [CVE-2026-42585](https://nvd.nist.gov/vuln/detail/CVE-2026-42585) |  | detected |  | HTTP Watch | — |
| [CVE-2026-42944](https://nvd.nist.gov/vuln/detail/CVE-2026-42944) |  | detected |  | DNS Watch | — |
| [CVE-2026-43037](https://nvd.nist.gov/vuln/detail/CVE-2026-43037) | Linux ip4ip6_err options-echo stack overflow | detected |  | Linux Guard | — |
| [CVE-2026-43185](https://nvd.nist.gov/vuln/detail/CVE-2026-43185) |  | detected |  | RDMA Watch | — |
| [CVE-2026-44690](https://nvd.nist.gov/vuln/detail/CVE-2026-44690) |  | detected |  | DNS Watch | — |
| [CVE-2026-45898](https://nvd.nist.gov/vuln/detail/CVE-2026-45898) |  | detected |  | RDMA Watch | — |
| [CVE-2026-46027](https://nvd.nist.gov/vuln/detail/CVE-2026-46027) |  | detected |  | RDMA Watch | — |
| [CVE-2026-46043](https://nvd.nist.gov/vuln/detail/CVE-2026-46043) |  | detected |  | RDMA Watch | — |
| [CVE-2026-46114](https://nvd.nist.gov/vuln/detail/CVE-2026-46114) |  | detected |  | RDMA Watch | — |
| [CVE-2026-46133](https://nvd.nist.gov/vuln/detail/CVE-2026-46133) |  | detected |  | RDMA Watch | — |
| [CVE-2026-46135](https://nvd.nist.gov/vuln/detail/CVE-2026-46135) |  | detected |  | RDMA Watch | — |
| [CVE-2026-47291](https://nvd.nist.gov/vuln/detail/CVE-2026-47291) |  | detected |  | TLS Watch | HTTP Watch |
| [CVE-2026-50502](https://nvd.nist.gov/vuln/detail/CVE-2026-50502) |  | detected |  | RPC / NetLogon Watch | — |
| [CVE-2026-52346](https://nvd.nist.gov/vuln/detail/CVE-2026-52346) |  | detected |  | TLS Watch | — |
| [CVE-2026-52688](https://nvd.nist.gov/vuln/detail/CVE-2026-52688) |  | detected |  | DNS Watch | — |
| [CVE-2026-52896](https://nvd.nist.gov/vuln/detail/CVE-2026-52896) |  | detected |  | Arista Guard | — |
| [CVE-2026-52897](https://nvd.nist.gov/vuln/detail/CVE-2026-52897) |  | detected |  | Arista Guard | — |
| [CVE-2026-52898](https://nvd.nist.gov/vuln/detail/CVE-2026-52898) |  | detected |  | Arista Guard | — |
| [CVE-2026-52989](https://nvd.nist.gov/vuln/detail/CVE-2026-52989) |  | detected |  | RDMA Watch | — |
| [CVE-2026-53176](https://nvd.nist.gov/vuln/detail/CVE-2026-53176) |  | detected |  | RDMA Watch | — |
| [CVE-2026-53186](https://nvd.nist.gov/vuln/detail/CVE-2026-53186) |  | detected |  | RDMA Watch | — |
| [CVE-2026-53275](https://nvd.nist.gov/vuln/detail/CVE-2026-53275) |  | detected |  | IGMP / MLD Watch | — |
| [CVE-2026-54121](https://nvd.nist.gov/vuln/detail/CVE-2026-54121) | Certighost | detected |  | RPC / NetLogon Watch | — |
| [CVE-2026-56719](https://nvd.nist.gov/vuln/detail/CVE-2026-56719) |  | detected |  | MikroTik Guard | — |
| [CVE-2026-60137](https://nvd.nist.gov/vuln/detail/CVE-2026-60137) | WordPress author_exclude SQLi (wp2shell chain) | detected | yes | HTTP Watch | — |
| [CVE-2026-63030](https://nvd.nist.gov/vuln/detail/CVE-2026-63030) | WordPress REST batch desync (wp2shell) | detected | yes | HTTP Watch | — |
| [CVE-2026-63889](https://nvd.nist.gov/vuln/detail/CVE-2026-63889) |  | detected |  | RDMA Watch | — |
| [CVE-2026-63890](https://nvd.nist.gov/vuln/detail/CVE-2026-63890) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64102](https://nvd.nist.gov/vuln/detail/CVE-2026-64102) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64268](https://nvd.nist.gov/vuln/detail/CVE-2026-64268) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64269](https://nvd.nist.gov/vuln/detail/CVE-2026-64269) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64319](https://nvd.nist.gov/vuln/detail/CVE-2026-64319) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64320](https://nvd.nist.gov/vuln/detail/CVE-2026-64320) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64534](https://nvd.nist.gov/vuln/detail/CVE-2026-64534) |  | detected |  | RDMA Watch | — |
| [CVE-2026-64535](https://nvd.nist.gov/vuln/detail/CVE-2026-64535) |  | detected |  | RDMA Watch | — |
| [CVE-2026-67276](https://nvd.nist.gov/vuln/detail/CVE-2026-67276) | MikroTrick SSH key forgery (RouterOS) | detected |  | MikroTik Guard | — |
| [CVE-2026-67281](https://nvd.nist.gov/vuln/detail/CVE-2026-67281) |  | detected |  | MikroTik Guard | — |
| [CVE-2026-69205](https://nvd.nist.gov/vuln/detail/CVE-2026-69205) |  | detected |  | HTTP Watch | — |
| [CVE-2026-69676](https://nvd.nist.gov/vuln/detail/CVE-2026-69676) |  | detected |  | SMB / Kerberos Watch | — |
| [CVE-2026-72129](https://nvd.nist.gov/vuln/detail/CVE-2026-72129) |  | detected |  | RDMA Watch | — |
| [CVE-2026-72130](https://nvd.nist.gov/vuln/detail/CVE-2026-72130) |  | detected |  | RDMA Watch | — |
| [CVE-2026-72464](https://nvd.nist.gov/vuln/detail/CVE-2026-72464) |  | detected |  | RDMA Watch | — |
| [CVE-2026-72466](https://nvd.nist.gov/vuln/detail/CVE-2026-72466) |  | detected |  | RDMA Watch | — |
| [CVE-2026-73458](https://nvd.nist.gov/vuln/detail/CVE-2026-73458) |  | detected |  | BFD Watch | — |
| [CVE-2026-74345](https://nvd.nist.gov/vuln/detail/CVE-2026-74345) |  | detected |  | RDMA Watch | — |
| [CVE-2026-74394](https://nvd.nist.gov/vuln/detail/CVE-2026-74394) |  | detected |  | RDMA Watch | — |
| [CVE-2026-75029](https://nvd.nist.gov/vuln/detail/CVE-2026-75029) |  | detected |  | DNS Watch | — |
| [CVE-2026-76163](https://nvd.nist.gov/vuln/detail/CVE-2026-76163) |  | detected |  | DNS Watch | — |
| [CVE-2026-80788](https://nvd.nist.gov/vuln/detail/CVE-2026-80788) |  | detected |  | RDMA Watch | — |
| [CVE-2026-80789](https://nvd.nist.gov/vuln/detail/CVE-2026-80789) |  | detected |  | RDMA Watch | — |
| [CVE-2026-80813](https://nvd.nist.gov/vuln/detail/CVE-2026-80813) |  | detected |  | RDMA Watch | — |
| [CVE-2026-80985](https://nvd.nist.gov/vuln/detail/CVE-2026-80985) |  | detected |  | RDMA Watch | — |
| [CVE-2026-80986](https://nvd.nist.gov/vuln/detail/CVE-2026-80986) |  | detected |  | RDMA Watch | — |
| [CVE-2026-81563](https://nvd.nist.gov/vuln/detail/CVE-2026-81563) |  | detected |  | DNS Watch | — |
| [CVE-2026-81642](https://nvd.nist.gov/vuln/detail/CVE-2026-81642) | DNS compression-pointer loop | detected |  | DNS Watch | — |
| [CVE-2026-81736](https://nvd.nist.gov/vuln/detail/CVE-2026-81736) |  | detected |  | DNS Watch | — |
| [CVE-2026-84411](https://nvd.nist.gov/vuln/detail/CVE-2026-84411) |  | detected |  | MikroTik Guard | — |
| [CVE-2026-84869](https://nvd.nist.gov/vuln/detail/CVE-2026-84869) | ScreenConnect client (relay) | context only | yes | HTTP Watch | — |
| [CVE-2026-86060](https://nvd.nist.gov/vuln/detail/CVE-2026-86060) | MikroTrick username escalation (RouterOS) | detected | yes | MikroTik Guard | — |
| [CVE-2026-86206](https://nvd.nist.gov/vuln/detail/CVE-2026-86206) |  | detected |  | HTTP Watch | — |
| [CVE-2026-86207](https://nvd.nist.gov/vuln/detail/CVE-2026-86207) |  | context only |  | HTTP Watch | — |
| [CVE-2026-86218](https://nvd.nist.gov/vuln/detail/CVE-2026-86218) |  | context only | yes | HTTP Watch | — |
| [CVE-2026-87890](https://nvd.nist.gov/vuln/detail/CVE-2026-87890) |  | context only |  | HTTP Watch | — |
| [CVE-2026-87902](https://nvd.nist.gov/vuln/detail/CVE-2026-87902) | WordPress pagename template traversal | detected | yes | HTTP Watch | — |
| [CVE-2026-89028](https://nvd.nist.gov/vuln/detail/CVE-2026-89028) |  | detected |  | MikroTik Guard | — |
| [CVE-2026-89480](https://nvd.nist.gov/vuln/detail/CVE-2026-89480) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89481](https://nvd.nist.gov/vuln/detail/CVE-2026-89481) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89482](https://nvd.nist.gov/vuln/detail/CVE-2026-89482) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89526](https://nvd.nist.gov/vuln/detail/CVE-2026-89526) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89528](https://nvd.nist.gov/vuln/detail/CVE-2026-89528) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89529](https://nvd.nist.gov/vuln/detail/CVE-2026-89529) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89530](https://nvd.nist.gov/vuln/detail/CVE-2026-89530) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89533](https://nvd.nist.gov/vuln/detail/CVE-2026-89533) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89968](https://nvd.nist.gov/vuln/detail/CVE-2026-89968) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89969](https://nvd.nist.gov/vuln/detail/CVE-2026-89969) |  | detected |  | RDMA Watch | — |
| [CVE-2026-89973](https://nvd.nist.gov/vuln/detail/CVE-2026-89973) |  | detected |  | RDMA Watch | — |
| [CVE-2026-90228](https://nvd.nist.gov/vuln/detail/CVE-2026-90228) |  | detected |  | RDMA Watch | — |
| [CVE-2026-90230](https://nvd.nist.gov/vuln/detail/CVE-2026-90230) |  | detected |  | RDMA Watch | — |
| [CVE-2026-90307](https://nvd.nist.gov/vuln/detail/CVE-2026-90307) |  | detected |  | RDMA Watch | — |
| [CVE-2026-90413](https://nvd.nist.gov/vuln/detail/CVE-2026-90413) |  | detected |  | RDMA Watch | — |
| [CVE-2026-90414](https://nvd.nist.gov/vuln/detail/CVE-2026-90414) |  | detected |  | RDMA Watch | — |
| [CVE-2026-90436](https://nvd.nist.gov/vuln/detail/CVE-2026-90436) |  | detected | yes | HTTP Watch | — |
| [CVE-2026-93228](https://nvd.nist.gov/vuln/detail/CVE-2026-93228) |  | detected |  | RDMA Watch | — |
| [CVE-2026-93345](https://nvd.nist.gov/vuln/detail/CVE-2026-93345) |  | context only |  | BGP Path Watch | — |
| [CVE-2026-93485](https://nvd.nist.gov/vuln/detail/CVE-2026-93485) | WordPress Comment2Shell stored XSS | detected |  | HTTP Watch | — |
| [CVE-2026-97413](https://nvd.nist.gov/vuln/detail/CVE-2026-97413) |  | detected |  | RDMA Watch | — |
| [CVE-2026-97433](https://nvd.nist.gov/vuln/detail/CVE-2026-97433) |  | detected |  | RDMA Watch | — |
| [CVE-2026-98257](https://nvd.nist.gov/vuln/detail/CVE-2026-98257) |  | detected |  | RDMA Watch | — |
| [CVE-2026-98323](https://nvd.nist.gov/vuln/detail/CVE-2026-98323) |  | detected |  | RDMA Watch | — |
| [CVE-2026-98358](https://nvd.nist.gov/vuln/detail/CVE-2026-98358) |  | detected |  | RDMA Watch | — |
| [CVE-2026-98365](https://nvd.nist.gov/vuln/detail/CVE-2026-98365) |  | detected |  | RDMA Watch | — |
| [CVE-2026-98432](https://nvd.nist.gov/vuln/detail/CVE-2026-98432) | Linux IPv4 TCP-options use-after-free (options SYN + fragmented SYN) | detected |  | Linux Guard | — |
| [CVE-2026-98725](https://nvd.nist.gov/vuln/detail/CVE-2026-98725) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99166](https://nvd.nist.gov/vuln/detail/CVE-2026-99166) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99302](https://nvd.nist.gov/vuln/detail/CVE-2026-99302) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99388](https://nvd.nist.gov/vuln/detail/CVE-2026-99388) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99563](https://nvd.nist.gov/vuln/detail/CVE-2026-99563) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99675](https://nvd.nist.gov/vuln/detail/CVE-2026-99675) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99851](https://nvd.nist.gov/vuln/detail/CVE-2026-99851) |  | detected |  | RDMA Watch | — |
| [CVE-2026-99858](https://nvd.nist.gov/vuln/detail/CVE-2026-99858) |  | detected |  | RDMA Watch | — |
| [CVE-2026-100051](https://nvd.nist.gov/vuln/detail/CVE-2026-100051) |  | detected |  | RDMA Watch | — |
| [CVE-2026-100099](https://nvd.nist.gov/vuln/detail/CVE-2026-100099) |  | detected |  | RDMA Watch | — |
| [CVE-2026-100100](https://nvd.nist.gov/vuln/detail/CVE-2026-100100) |  | detected |  | RDMA Watch | — |
| [CVE-2026-102019](https://nvd.nist.gov/vuln/detail/CVE-2026-102019) |  | detected |  | RIP Watch | — |
| [CVE-2026-105519](https://nvd.nist.gov/vuln/detail/CVE-2026-105519) | IIS path equivalence (cookieless token + ".." before "?") | detected | yes | HTTP Watch | — |
| [CVE-2026-109618](https://nvd.nist.gov/vuln/detail/CVE-2026-109618) |  | detected | yes | HTTP Watch | — |
| [CVE-2026-109619](https://nvd.nist.gov/vuln/detail/CVE-2026-109619) |  | detected | yes | HTTP Watch | — |
| [CVE-2026-111497](https://nvd.nist.gov/vuln/detail/CVE-2026-111497) |  | detected | yes | HTTP Watch | — |
| [CVE-2026-111943](https://nvd.nist.gov/vuln/detail/CVE-2026-111943) | eMudhra recoverable EC CA key | detected |  | Cert Watch | — |
| [CVE-2026-111944](https://nvd.nist.gov/vuln/detail/CVE-2026-111944) | eMudhra recoverable EC CA key | detected |  | Cert Watch | — |
| [CVE-2026-114938](https://nvd.nist.gov/vuln/detail/CVE-2026-114938) |  | detected |  | HTTP Watch | — |
| [CVE-2026-115560](https://nvd.nist.gov/vuln/detail/CVE-2026-115560) |  | context only |  | HTTP Watch | — |
| [CVE-2026-119977](https://nvd.nist.gov/vuln/detail/CVE-2026-119977) | WordPress upgrade staging race | detected | yes | HTTP Watch | — |
| [CVE-2026-120375](https://nvd.nist.gov/vuln/detail/CVE-2026-120375) |  | detected |  | Samba Guard | — |
| [CVE-2026-120972](https://nvd.nist.gov/vuln/detail/CVE-2026-120972) |  | detected |  | SMB / Kerberos Watch | — |
| [CVE-2026-124827](https://nvd.nist.gov/vuln/detail/CVE-2026-124827) | Django4Shell (GeoDjango RasterField file write) | detected |  | HTTP Watch | — |
| [CVE-2026-125628](https://nvd.nist.gov/vuln/detail/CVE-2026-125628) |  | detected |  | Samba Guard | — |
| [CVE-2026-125632](https://nvd.nist.gov/vuln/detail/CVE-2026-125632) |  | detected |  | Samba Guard | — |
| [CVE-2026-126714](https://nvd.nist.gov/vuln/detail/CVE-2026-126714) |  | detected |  | HTTP Watch | — |
| [CVE-2026-127148](https://nvd.nist.gov/vuln/detail/CVE-2026-127148) | PLC2SHELL CODESYS channel block overrun | detected |  | Modbus Watch | — |
| [CVE-2026-127507](https://nvd.nist.gov/vuln/detail/CVE-2026-127507) | Oracle24Shell (Oracle XML DB aws/Basic auth quoted-user underflow) | detected |  | HTTP Watch | — |
| [CVE-2026-132165](https://nvd.nist.gov/vuln/detail/CVE-2026-132165) | Drupal Fail2Install installer reopen | detected | yes | HTTP Watch | — |
| [CVE-2026-132825](https://nvd.nist.gov/vuln/detail/CVE-2026-132825) |  | detected |  | HTTP Watch | — |
| [CVE-2026-135113](https://nvd.nist.gov/vuln/detail/CVE-2026-135113) |  | detected |  | Samba Guard | — |
| [CVE-2026-136716](https://nvd.nist.gov/vuln/detail/CVE-2026-136716) | Drupal installer reopen (SA-CORE-2026-019) | detected | yes | HTTP Watch | — |
| [CVE-2026-137330](https://nvd.nist.gov/vuln/detail/CVE-2026-137330) | vBulletin2Shell (settings-object unserialize) | detected |  | HTTP Watch | — |
| [CVE-2026-138816](https://nvd.nist.gov/vuln/detail/CVE-2026-138816) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139113](https://nvd.nist.gov/vuln/detail/CVE-2026-139113) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139114](https://nvd.nist.gov/vuln/detail/CVE-2026-139114) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139149](https://nvd.nist.gov/vuln/detail/CVE-2026-139149) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139155](https://nvd.nist.gov/vuln/detail/CVE-2026-139155) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139231](https://nvd.nist.gov/vuln/detail/CVE-2026-139231) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139281](https://nvd.nist.gov/vuln/detail/CVE-2026-139281) | Linux IPv6 conntrack pre-Fragment offset wrap (u8) | detected |  | Linux Guard | — |
| [CVE-2026-139288](https://nvd.nist.gov/vuln/detail/CVE-2026-139288) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139401](https://nvd.nist.gov/vuln/detail/CVE-2026-139401) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139573](https://nvd.nist.gov/vuln/detail/CVE-2026-139573) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139574](https://nvd.nist.gov/vuln/detail/CVE-2026-139574) |  | detected |  | RDMA Watch | — |
| [CVE-2026-139581](https://nvd.nist.gov/vuln/detail/CVE-2026-139581) |  | detected |  | RDMA Watch | — |
| [CVE-2026-142149](https://nvd.nist.gov/vuln/detail/CVE-2026-142149) |  | detected |  | Samba Guard | — |
| [CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) | NemesIIS ASP.NET cookieless compile breakout | detected | yes (ransomware) | HTTP Watch | — |
| [CVE-2026-143284](https://nvd.nist.gov/vuln/detail/CVE-2026-143284) |  | detected |  | RDMA Watch | — |
| [CVE-2026-143285](https://nvd.nist.gov/vuln/detail/CVE-2026-143285) |  | detected |  | RDMA Watch | — |
| [CVE-2026-143551](https://nvd.nist.gov/vuln/detail/CVE-2026-143551) |  | detected |  | RDMA Watch | — |
| [CVE-2026-143552](https://nvd.nist.gov/vuln/detail/CVE-2026-143552) |  | detected |  | RDMA Watch | — |
| [CVE-2026-143553](https://nvd.nist.gov/vuln/detail/CVE-2026-143553) |  | detected |  | RDMA Watch | — |
| [CVE-2026-145705](https://nvd.nist.gov/vuln/detail/CVE-2026-145705) | IIS2Bleed HTTP.sys range over-read | detected | yes | HTTP Watch | — |
| [CVE-2026-146045](https://nvd.nist.gov/vuln/detail/CVE-2026-146045) |  | detected |  | RDMA Watch | — |
| [CVE-2026-146326](https://nvd.nist.gov/vuln/detail/CVE-2026-146326) |  | detected |  | RDMA Watch | — |
| [CVE-2026-154269](https://nvd.nist.gov/vuln/detail/CVE-2026-154269) | Drupal JSON:API access bypass (SA-CORE-2026-020; filter/sort past target_id) | detected | yes | HTTP Watch | — |
| [CVE-2026-157642](https://nvd.nist.gov/vuln/detail/CVE-2026-157642) | Linux IPv6 conntrack reassembly transport header: BunkerBuster port bypass | detected |  | Linux Guard | — |
