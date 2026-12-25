# certwatch — passive TLS certificate triage (Ragnar)

Finds the expired, self-signed, weak and misnamed certificates on your network
by watching TLS handshakes go past. Never sends a packet.

Built for the population that actually has broken certs: iDRAC/iLO, appliance
web UIs, legacy management planes, IoT and medical gear — the devices nobody
re-issues a cert for until something breaks.

- **Module:** `certwatch` · **Version:** 1.0
- **OSI placement:** L6 (presentation / X.509)
- **Self-test:** 151/151 · **README verifier:** see [Validation](#validation)
- **Dependencies:** `cryptography`, `scapy` (validated against cryptography 50.x)

---

## The one caveat that shapes everything

**Passive certificate extraction works only for TLS ≤1.2.**

In TLS 1.3 the Certificate message is sent *after* ServerHello under the
handshake keys — it is encrypted on the wire. No passive observer can read it.
Not certwatch, not anything else without the keys.

certwatch does not pretend otherwise. A 1.3 flow produces an **inventory**
record (server, SNI, negotiated version, `cert not observable`) rather than a
triage record. You still learn that the endpoint exists and speaks 1.3 — which
is itself the good news, because a 1.3 endpoint is not the one with a 2019
self-signed cert on it.

The limitation and the mission point the same way: the gear with broken certs
is overwhelmingly the gear still negotiating ≤1.2.

Version detection honours the `supported_versions` extension, so a handshake
with a legacy `0x0303` in the ServerHello body but 1.3 in the extension is
correctly classed as 1.3 rather than mis-triaged.

---

## Dual-stack

IPv4 and IPv6 at full parity, including **IPv6 extension headers**.

This is not a free claim. libpcap cannot walk an IPv6 next-header chain, so the
obvious capture filter `tcp port 443` silently misses any TLS handshake behind
a Hop-by-Hop, Destination Options or Fragment header. For Hop-by-Hop and
Destination Options even a bare `tcp` filter misses it, because the IPv6
next-header field reads 0 or 60, not 6. The packet is on the wire, the parser
would handle it, and the kernel never hands it over.

certwatch therefore captures IPv6 wholesale and makes the port decision in
userspace, where the header chain can actually be parsed:

```
(ip and (tcp port 443 or tcp port 8443 or ...)) or ip6
```

IPv4 keeps the cheap kernel-side port filter. `--no-v6-eh` reverts to the
narrow filter for taps where IPv6 volume makes userspace filtering too
expensive — it trades the blind spot back in, which is why it is not the
default.

The self-test asserts both directions: that the default filter captures each
extension-header case, **and** that the narrow filter is demonstrably blind to
it. If libpcap ever learns to walk the chain, that second assertion fails and
tells you the workaround is obsolete.

---

## What it flags

| Code | Severity | Meaning |
|---|---|---|
| `EXPIRED` | CRITICAL | `notAfter` is in the past |
| `NOT_YET_VALID` | CRITICAL | `notBefore` is in the future (usually a clock problem) |
| `NAME_MISMATCH` | CRITICAL | observed SNI is in neither CN nor any SAN |
| `WEAK_SIG_MD5` | CRITICAL | MD5 signature |
| `WEAK_SIG_SHA1` | CRITICAL | SHA-1 signature |
| `EXPIRING_SOON` | WARN | inside the `--warn-days` horizon (default 30) |
| `SELF_SIGNED` | WARN | issuer equals subject |
| `WEAK_KEY` | WARN | RSA/DSA < 2048, or EC < 256 |
| `MISSING_SAN` | WARN | no subjectAltName (CN-only; modern clients reject) |
| `LONG_VALIDITY` | INFO | validity window > 398d (CA/B ceiling) |
| `WILDCARD` | INFO | wildcard SAN present |
| `CA_CERT` | INFO | basicConstraints CA:TRUE in the served chain |
| `ROCA_KEY` | CRITICAL / WARN | RSA modulus carries the Infineon ROCA fingerprint (CVE-2017-15361); WARN outside the published factorable key sizes |
| `CURVEBALL_SUSPECT` | CRITICAL | explicit EC params matching a standard curve except the base point (CVE-2020-0601) |
| `EC_INVALID_FIELD` | CRITICAL | explicit EC params declare a non-prime field (CVE-2022-0778) |
| `EC_EXPLICIT_PARAMS` | WARN | EC key uses explicit curve parameters — rare, and the CurveBall precondition |
| `DSA_IN_CHAIN` | WARN | DSA key: panics Go crypto/x509 chain validation (CVE-2025-58188) |
| `KEY_UNPARSEABLE` | WARN | public key rejected by the X.509 parser |
| `LEAF_UNPARSEABLE` | WARN | the server's own certificate could not be read at all, and the damage is attributable to the server |
| `P256_CA_ISSUER` | CRITICAL / WARN / INFO | the CA that signed the server certificate has an ECDSA P-256 key, on a chain anchored in the Chrome Root Store |
| `P256_CA_UPPER` | WARN / INFO | a P-256 CA key higher up: root, cross-certificate or upper intermediate |
| `EC_KEY_RECOVERABLE` | CRITICAL | an EC private key computable from the public certificate (small private scalar) |

`NAME_MISMATCH` only fires when SNI was actually observed — no SNI means no
claim, rather than a guess.

A record's `status` is the highest severity among its findings, or `OK` when
there are none.

---

## CVE coverage

Four CVEs, all detected from the certificate's own bytes. Detection is
address-family agnostic by construction, so dual-stack parity is structural.

| CVE | What certwatch sees | Codes |
|---|---|---|
| CVE-2020-0601 "CurveBall" (CISA KEV) | explicit EC parameters whose field and coefficients match a standard curve but whose base point G does not | `CURVEBALL_SUSPECT`, `EC_EXPLICIT_PARAMS` |
| CVE-2022-0778 (CVSS 7.5) | explicit EC parameters declaring a non-prime field — infinite loop in OpenSSL `BN_mod_sqrt` on parse | `EC_INVALID_FIELD` |
| CVE-2017-15361 "ROCA" | RSA modulus carrying the Infineon key-generation fingerprint (17-prime test) | `ROCA_KEY` |
| CVE-2025-58188 (CVSS 7.5) | a DSA public key **anywhere in the presented chain**, which can panic Go programs that validate it | `DSA_IN_CHAIN` |
| CVE-2026-111943 / -111944 (eMudhra, Oct 2026) | an EC public point equal to a small multiple of the generator, i.e. a private key anyone can recompute | `EC_KEY_RECOVERABLE` |

Two implementation notes that are easy to get wrong:

**The `cryptography` library destroys the CurveBall signal.** Re-serializing
a public key normalizes explicit parameters back to a named curve, so a
detector built on the parsed object never fires. certwatch reads the explicit
parameters out of the **original certificate DER**.

**A CurveBall certificate cannot be fully parsed at all.** `public_key()`
raises `UnsupportedAlgorithm` for explicit parameters that do not map to a
supported named curve — which is exactly what a moved base point produces. If
that exception were fatal, the module would drop the flow on the one
certificate most worth reporting. The key is therefore optional: the DER-based
detectors run regardless and the cert is still reported, with
`KEY_UNPARSEABLE` alongside.

## The server certificate could not be read

`KEY_UNPARSEABLE` covers a certificate that parses but whose *key* does not.
`LEAF_UNPARSEABLE` is the harder case: certificate #1 — the server's own —
cannot be read at all. Previously that produced a debug log line and no
record, so the one certificate most worth hearing about produced silence.

The check deliberately touches `issuer`, `subject`, both validity dates and
`extensions` after loading. `cryptography` parses those lazily, so a
successful `load_der_x509_certificate()` only means the outer structure held
together; a certificate that raises on `.issuer` is still one this module
cannot report on.

### Why it fires only behind two gates

A damaged capture and a damaged certificate look identical at the parser. The
record is emitted only when both hold:

1. **TCP sequence numbers were contiguous** in that direction. A caller that
   supplies no sequence number counts as a gap — absent evidence that the
   stream was intact, the gate withholds blame rather than assigning it.
2. **The Certificate message's length fields tie out exactly.**
   `parse_certificate_msg()` is deliberately lenient so a partly-read chain
   still yields what it can; that leniency is wrong as *evidence*, so
   `cert_list_ok()` is the strict reading used to decide attribution.

Otherwise the module stays silent and counts `leaf_unproven`.

Measured over 3,000 randomly damaged streams of a known-good chain, per
damage type, identically for IPv4 and IPv6:

| damage | no gates | length gate only | both gates |
|---|---|---|---|
| duplicated segment | 635 | 0 | 0 |
| swapped segments | 638 | 83 | 0 |
| dropped segment | 357 | 0 | 0 |

The length gate alone disposes of duplication and loss entirely, but leaves
reordering leaking false alarms; closing that column is the whole job of gate
1. (Absolute counts depend on how many segments a stream is cut into — an
earlier run over a different distribution reported 943/947 ungated and 204
for the swap column — but every gated column measures 0.)

### Wording

The detail text says "could not be read" and never "malicious". Python's
X.509 parser is strict and rejects certificates that are merely odd. On this
host 6 of 116 system CA roots and 3 of 95 Chrome Root Store roots carry a
serial of zero or less and parse today only because `cryptography` still
permits it; when a release stops permitting it, those become readable-no-
longer and the wording has to survive that.

### Dedupe

These records have no `serial` — the serial is one of the fields that could
not be read — so the `(server, serial)` dedupe key falls back to
`(server, leaf_sha256)`. Without that, every repeat sighting would pass
through uncollapsed.

### The chain builder

`build_chain()` previously skipped an unreadable certificate #1 and carried
on, which silently promoted the *second* certificate to leaf: an
intermediate's dates, names and key then read as if they were the server's.
It now returns an empty chain instead. The on-demand Cert Watch tool shares
this function.

### Limits

- TLS 1.2 and older only; TLS 1.3 encrypts the Certificate message.
- A connection carrying loss, retransmission or reordering stays silent by
  design.

Rejected candidates and the reasoning are in `certwatch-cve-preflight.md`.
Handshake-level CVEs (SWEET32, Terrapin, the OpenSSL handshake cluster) belong
to tlswatch and are deliberately not duplicated here.

## Recoverable EC private keys (eMudhra, October 2026)

In October 2026 eight eMudhra intermediate CAs were found to carry ECDSA
**P-384 keys whose private scalar was a tiny integer** — all below 256, one of
them the number 4. The keys were never stolen: a key-generation ceremony in
April 2025 produced a weak set alongside the intended one and the weak set was
what reached the root stores. Anyone holding the public certificate could
recompute the private key in under a second and forge certificates for any
domain. Browsers blocked the intermediates within hours (Chrome CRLSets,
Mozilla OneCRL) and eMudhra revoked them.

certwatch detects this **generically, by the shape of the defect**: such a
key's public point is `k·G` for a small `k`, so the public point is compared
against a precomputed table of small multiples of the curve generator. A
fingerprint blocklist of the eight certificates would have caught nothing
before 17 October 2026 and would go stale; this catches any certificate with
the defect, including the next ceremony that repeats it.

- `EC_KEY_RECOVERABLE`, always **CRITICAL** — the private key is public.
- Runs on **every certificate the server presents**, leaf and CAs alike. A CA
  with this defect is the catastrophic case, and it was the actual one.
- **Never gated on reaching a Chrome root.** A private CA with a recoverable
  key is just as compromised for the PKI that trusts it.
- Survives `--no-chain`: it is a CVE, not posture.
- `--ec-scalar-bound` (default 1024, about 4× the largest scalar in the
  incident; 0 disables). The table is built once per curve, lazily on first
  sight of that curve — measured at ~240 µs per point here, so ~0.25 s for
  1024 points, once. That cost has not been measured on a Pi Zero 2W.

The on-demand tool runs the same check through the same function, so it covers
TLS 1.3 sites too, mapped to its `cert-cve` verdict.

**Nothing is needed for the eMudhra roots themselves.** The compromise was at
the intermediate layer and was handled by revocation and browser blocklists,
not root removal: Chrome Root Store v46 still carries `emSign Root CA - G1`.
Were a root to be withdrawn later, that is the "removed root" direction
described under gate 2, which the weekly refresh and `root_store_age_days`
already cover.

## Documentation verifier

`python/certwatch_readme_verify.py` asserts this file against the code. It is
separate from the self-test on purpose: the self-test answers "does the module
work", this answers "does the module do what this page says".

It is bidirectional. A finding code described here that the module does not
define fails, and a code the module defines that this page does not describe
fails too. One-directional checking is how an undocumented finding ships.

What it checks: the finding-code table and every severity against
`FINDING_CODES`; that each registered code has a call site, so the table never
promises a finding nothing can emit; the cutoff dates, default port set and
documented CLI defaults against the constants; the bundled store's version,
root count, P-256 count and non-positive-serial count, all recomputed from the
store rather than trusted; and every `python/...` file this page advertises.

The gate table is re-measured rather than asserted. Its absolute counts depend
on how a stream is cut into segments, so what the verifier pins is the
structure the gates are justified by: both gates together fire on nothing, and
the length gate alone still leaks on reordering. If that second check ever
passes trivially, gate 1 has stopped earning its place and this page should say
so.

Environment-dependent claims are not asserted as constants. The system-CA-root
figure above was measured on one host and is labelled as such; only the bundled
half is checked.

## P-256 CA distrust (Chrome 164 / Edge, 2027-03-15)

From 00:00 UTC on **2027-03-15**, Chrome 164 and Edge block a public site when
**any CA certificate in its chain** carries an ECDSA P-256 key. Windows
distrusts P-256 **roots** three weeks earlier, on **2027-02-23**. This is a
posture check, not a CVE: the fix is a reissue, which a NOC or a client's IT
staff can act on.

Four rules shape the detector, and three of them are about staying quiet:

- **The server's own key does not count.** A P-256 leaf under P-384 CAs is
  fine. Getting this wrong would flag a quarter of the internet, so it is the
  first thing the bite test breaks.
- **Private PKI is exempt.** The rule covers only chains reaching a root in
  Chrome's own store, so an appliance or internal CA stays silent.
- **Name chaining is not enough.** Each hop must verify by signature; a
  certificate that merely claims an issuer name is ignored.
- **The date can move.** Google may bring enforcement forward on short
  notice, so `--p256-cutoff` is configurable.

### How the chain is rebuilt

Wire order is ignored — servers send chains out of order often enough that
trusting the order would miss real findings. At each hop the detector takes
the certificate whose subject matches the current issuer **and** whose key
verifies the current signature, and the search **backtracks**: a presented
cross-certificate can lead to a dead end where a root in the bundled store
would have anchored the same chain. Measured against CCADB's real
intermediate list, a greedy walk anchored 36 of 408 P-256 intermediates where
349 have a verifying issuer in the store, so backtracking is the difference
between working and not.

Servers routinely omit the root. The last certificate they do send names its
issuer and carries that issuer's signature, so the bundled
**Chrome Root Store** (v46, 95 roots, exactly 3 of them P-256: Amazon Root
CA 3, GlobalSign ECC Root CA - R4, e-Szigno Root CA 2017) is enough to
identify and verify it.

If the store is missing, the P-256 checks are **inactive** and say so on
startup. A chain that cannot be anchored is unchecked, not clean.

### Keeping the store current (gate 2)

**Staleness is asymmetric**, and that decides the policy:

| Chrome changed | This copy is stale | Effect |
|---|---|---|
| a root was **added** | we lack it | chain reads as private → **a miss**, safe |
| a root was **removed** | we still hold it | dead chain reads as public → **a false alarm** |

So the goal is a *bounded, visible* age rather than perfect freshness.

**The policy:** a dated data file refreshed on a weekly timer, with its
version, date and age carried in **every record** — so a SIEM can alert on
`root_store_age_days` instead of anyone remembering to check.

- `data/root_store.json` is a dated manifest: source, version, date taken,
  SHA-256 and root count. certwatch verifies the digest, so a truncated or
  swapped file is caught rather than silently trusted
  (`root_store_integrity`).
- Added record fields: `root_store_date`, `root_store_age_days`,
  `root_store_integrity`.
- `--max-store-age` (default 90 days) warns at startup when the copy is older,
  naming the false-alarm direction. With no manifest the age is reported as
  **unknown** — never assumed fresh.
- A stale store still produces findings. Age is advisory; suppressing findings
  on age would trade a known false alarm for a silent miss.

**`ragnar_rootstore_update.py` is a separate program, and that is the point.**
certwatch holds `CAP_NET_RAW` and never transmits; the updater fetches over
the network and has an **empty capability set** — it cannot sniff, and the
unit verifier fails if either of those stops being true. Same split as
`ragnar_syslog`.

```bash
ragnar_rootstore_update.py --check                 # 0 current, 1 refresh due
ragnar_rootstore_update.py --dir /opt/ragnar/data  # fetch and install
ragnar_rootstore_update.py --offline store.certs   # air-gapped install
```

It refuses to install anything that is not plausibly a root store — no PEM
blocks, fewer than 60 certificates, more than 10% unparseable — and refuses a
**version downgrade** unless forced. Writes are atomic, because certwatch may
be reading the files. A failed fetch leaves the installed copy untouched and
exits 2: a network problem says nothing about the store.

`ragnar-rootstore-update.timer` runs it weekly with a randomised delay so a
fleet does not fetch in lockstep, and `Persistent=yes` catches up after
downtime.

### Severity

| Server certificate | `P256_CA_ISSUER` | `P256_CA_UPPER` |
|---|---|---|
| expires before the cutoff | INFO — renew from a CA without a P-256 key | INFO |
| still valid past the cutoff | WARN — will break in Chrome and Edge | WARN |
| seen on or after the cutoff | CRITICAL — blocked in Chrome and Edge now | WARN |

`P256_CA_UPPER` never reaches CRITICAL: a browser may find another path that
avoids an upper P-256 CA, so the finding is likely rather than certain. The
INFO row is what keeps this quiet — over 99% of affected certificates expire
before the cutoff and need a note at renewal, not an alert.

### Added record fields

`chain_anchor` (root name, or null for a private chain), `chain_complete`,
`p256_ca` (subject, position and depth of each P-256 CA) and
`root_store_version`.

### Validated against the real CA population

Gate 1 ran the classifier over **CCADB's 2,503 public intermediates**:

- key classification agreed with CCADB's own metadata on all 2,503
- **349** P-256 intermediates reach a Chrome root (366 when cross-certificates
  are available), against Google's published figure of about 330
- **0** non-P-256 intermediates were flagged

## Usage

```bash
# live, on a mirror/monitor interface, JSON lines to stdout
sudo python3 certwatch.py -i mon0 --json

# offline triage from a capture
python3 certwatch.py -r /captures/handshakes.pcap

# widen the port set (or 'any' for all TCP — heavier)
python3 certwatch.py -i eth0 --ports 443,8443,9443,10250 --warn-days 14

# batch-triage a directory of captures, collapsing repeat sightings
python3 certwatch.py --pcap-dir /captures --recursive --dedupe --min-status WARN

# self-test (no wire, no interface needed)
python3 certwatch.py --selftest
```

### Options

| Flag | Default | Notes |
|---|---|---|
| `-i`, `--iface` | — | capture interface (tap/SPAN/bridge) |
| `-r`, `--pcap` | — | read a single capture |
| `--pcap-dir` | — | batch-triage a directory |
| `--recursive` | off | with `--pcap-dir`: descend into subdirectories |
| `--dedupe` | off | collapse repeat sightings by server+serial |
| `--carry-state` | off | keep flow state across files (rotation sets only) |
| `--no-v6-eh` | off | narrow BPF; blind to IPv6 extension headers |
| `--ports` | common TLS set | comma list, or `any` |
| `--p256-cutoff` | 2027-03-15T00:00:00Z | when Chrome/Edge start blocking P-256 CA keys |
| `--root-store` | auto | bundled Chrome Root Store PEM |
| `--max-store-age` | 90 | warn when the bundled store is older than this (days) |
| `--ec-scalar-bound` | 1024 | detect EC keys whose private scalar is ≤ N (0 disables) |
| `--no-chain` | off | server certificate only; disables the P-256 CA check (DSA still runs) |
| `--warn-days` | 30 | expiring-soon horizon |
| `--min-status` | OK | report only at or above this severity |
| `--json` | off | JSON-lines output |
| `-q`, `--quiet` | off | suppress batch progress on stderr |
| `--selftest` | — | run the built-in harness and exit |
| `-v`, `--verbose` | off | debug logging |

Default port set: 443, 8443, 993, 995, 465, 587, 990, 636, 989, 992, 5061,
6697, 8883, 9443, 4433, 10443. Keep it tight on the Zero 2W.

---

## Records

JSON lines on stdout. Three `type` values: `cert`, `inventory`, `batch_summary`.

```json
{"ts":"2026-10-31T14:48:57+00:00","module":"certwatch","type":"cert",
 "status":"CRITICAL","server":"203.0.113.2:8443","server_ip":"203.0.113.2",
 "server_port":8443,"tls_version":"TLS1.2","sni":"idrac.example.com",
 "subject":"idrac.example.com","issuer":"Ragnar Test CA","serial":"653ecb…",
 "not_before":"2024-05-02T…","not_after":"2026-06-05T…","days_left":-40,
 "validity_days":760,"key":"RSA-2048","sig_hash":"sha256","chain_len":1,
 "findings":[{"code":"EXPIRED","severity":"CRITICAL","detail":"expired 40d ago (2026-06-05)"}]}
```

`days_left` is a signed integer, negative once expired, truncated toward zero
so it agrees with the detail text — a SIEM can alert on `days_left < 7` without
parsing strings. In batch mode records also carry `pcap` provenance and, with
`--dedupe`, `seen_count` and `seen_in`.

---

## Batch mode (`--pcap-dir`)

Triages every capture in a directory: `.pcap` / `.pcapng` / `.cap` / `.dmp`,
gzipped or not, **including tcpdump rotation suffixes** (`capture.pcap0`,
`capture.pcap1`, … — the number lands *after* the extension, which a naive
`endswith('.pcap')` silently skips). Files are processed in natural order, so
`.pcap2` precedes `.pcap10`.

- `--recursive` descends into subdirectories.
- `--dedupe` collapses repeat sightings of the same cert (keyed on
  server+serial) into one record carrying `seen_count` and `seen_in`. The same
  expired iDRAC across 40 rotated captures is one problem, not 40.
- `--carry-state` keeps flow state across files. **Use only on a genuine
  rotation set.** The default is a fresh tracker per file: carrying state
  across unrelated captures lets a 4-tuple in one file merge with a colliding
  4-tuple in another and fabricate a record. False data is worse than a false
  negative, and a handshake straddling a rotation boundary is all you lose.
- A corrupt or truncated capture is skipped with a note on stderr and never
  aborts the run. Progress goes to stderr, records to stdout, so
  `--json | ragnar_syslog.py` stays clean.

A `batch_summary` record (counts by status and finding code) is emitted at the
end in `--json` mode, and printed to stderr otherwise.

---

## Shipping findings off the box

`ragnar_syslog.py` forwards the JSON-lines to a SIEM as CEF/LEEF/RFC5424/
RFC3164. It is **suite-wide, not certwatch-specific** — it keys off the shared
record conventions (`module` / `type` / `status` / `findings[].code`), so the
same shim serves dnswatch, ospfwatch, isiswatch and the rest:

```bash
certwatch.py -i mon0 --json \
  | ragnar_syslog.py --transport udp --host siem --port 514 \
      --format cef --min-status WARN
```

See `ragnar_syslog.md`. Note the split: **certwatch never transmits**; the
forwarder transmits and never touches the wire. Separate processes keep the
passive guarantee a property of the scanner rather than a promise in a README,
and let the forwarder carry its own egress allowlist
(`certwatch-forward.service`).

---

## On-demand Cert Watch tool

The same classifier runs in the on-demand tool (`network_diagnostics.py`),
which fetches the chain itself and so **covers TLS 1.3 sites the passive
module cannot see**. Measured here against a real server: Python 3.13
returned both certificates on TLS 1.2 *and* TLS 1.3, and the classifier
flagged the P-256 intermediate on both.

- `get_unverified_chain()` is called on both connection paths. Measured on
  3.13.18 it returns raw DER **bytes**, not certificate objects; both shapes
  are accepted.
- On older Python the tool keeps today's server-certificate checks and
  reports "CA chain not checked". It never reports that case as clean.
- New verdict `ca-distrust`, ranked after `hostname-mismatch` and before
  `weak-crypto`, with a badge in `web/scripts/ragnar_modern.js`.
- INFO stays a note: a certificate expiring before the cutoff keeps its
  `valid` verdict with a renewal note attached.

### IPv6 (gate 3)

Two IPv6-only defects in the on-demand tool were found and fixed while
closing this gate:

- **A bracketed literal with no port kept its brackets.** `[2001:db8::1]` —
  the form you get by pasting from a browser's address bar — was not
  recognised as an IP, so it was sent as **SNI**, which is never valid for an
  IP literal, and would not resolve. `[2001:db8::1]:8443` was handled; the
  no-port form was not.
- **The displayed target was ambiguous.** `2001:db8::1:443` cannot be split
  back into address and port, and is itself a valid IPv6 address. Now RFC 3986
  bracket form, and the tier asserts it agrees with `certwatch.hostport()` so
  the two cannot drift.

`certwatch_ondemand_test.py` loads the tool's **actual** functions from
`network_diagnostics.py` and covers IPv6 literal handling, SNI suppression,
target rendering, chain fetch and classification, driving the IPv6 code path
over loopback transport. Findings, `chain_anchor`, `chain_complete` and
`p256_ca` are identical across families.

The one piece that needs a kernel rather than code — a real `AF_INET6` socket
— is covered three ways, in order:

1. **Host IPv6 enabled** — the check runs directly against the host.
2. **Host IPv6 disabled** — `certwatch_ipv6_vm.py` boots a *different* kernel:
   a distro kernel with `CONFIG_IPV6=y` under QEMU, pure emulation, no KVM
   required. A minimal initramfs carries the host's own Python interpreter, so
   the VM runs the same `ssl` module the tool does, serves a leaf under a
   P-256 intermediate over `::1`, and hands the fetched chain back for the host
   to classify. About 11 seconds.
3. **Neither available** — skip, with the reason named.

Route 2 is what closes the gate on a host where IPv6 is off at boot, and it
proves the part a loopback shim cannot: the socket's family really is
`AF_INET6`, the handshake crossed it, and `get_unverified_chain()` returned the
full chain from it. The returned certificates are then run through the same
classifier, and the findings must match the IPv4 result exactly.

Two details that cost time and are worth keeping written down:

- **`-cpu max` is load-bearing.** The host interpreter is built for this
  machine; QEMU's default emulated CPU lacks those instructions, and PID 1 dies
  with `exc_invalid_op` (SIGILL) before printing anything.
- **`lo` is brought up with `ioctl`, not the `ip` binary.** A missing shared
  library would fail silently, leave `lo` down, and present as "IPv6 does not
  work" when the kernel is fine.

Both upstream changes ship as patches against commit `3559713`:
`ondemand_network_diagnostics.patch` and `ondemand_ragnar_modern_js.patch`.

## Validation

| Tier | Count | Command | What it covers |
|---|---|---|---|
| Conformance self-test | 151 | `certwatch.py --selftest` | triage logic, wire parsers, reassembly, flow bounds, scapy packet path, IPv6 extension headers, CVE detectors, P-256 CA chain, dual-stack parity, root store manifest, recoverable EC keys |
| Cross-check vs OpenSSL | 94 | `certwatch_xcheck.py` | every parsed field compared against the OpenSSL CLI as an independent oracle, plus chain anchoring |
| Sealed namespace lab | 25 | `sudo certwatch_lab.py` | real TLS handshakes off a real veth in two isolated netns, no skips: live P-256 CA chain, a real DHE-DSS/DSA handshake, and the same topology over IPv6 |
| systemd unit verifier | 68 | `certwatch_unit_verify.py` | hardening directives, capability set, memory ceiling, passive split, updater has no capture capability |
| On-demand tool (gate 3) | 38 | `certwatch_ondemand_test.py` | IPv6 literals, SNI suppression, target rendering, chain fetch, classification, real AF_INET6 in a booted VM |
| README verifier | 76 | `certwatch_readme_verify.py` | every claim in this file, asserted against the code |
| Forwarder self-test | 65 | `ragnar_syslog.py --selftest` | CEF/LEEF/syslog encoding, transports, framing |

The counts in that table are measured by running the tiers, not enforced by
the README verifier — it asserts that every advertised tier exists and is
runnable, and checks this file's factual claims against the code, but it
cannot run a root-and-QEMU tier to count its assertions.

**Cross-check** exists because the conformance tier checks certwatch against
its own expectations: if parser and test share a misreading, both stay green.
The OpenSSL CLI is a different codebase in a different language, so a
disagreement means one of them is wrong.

**The sealed lab** fabricates nothing. Two network namespaces joined by a
veth, a real `openssl s_server` serving real certificates, certwatch sniffing
the interface as it would a tap. The namespaces have no route anywhere but
each other. It needs root, `ip` and `openssl`, and skips cleanly without them.

**The lab skips nothing.** It previously skipped its DSA case on the grounds
that "openssl would not negotiate a DSA ciphersuite." That was wrong, and
wrong at the first rung: this host's OpenSSL 3.0.13 has 14 DHE-DSS
ciphersuites compiled in. A DSA certificate reaches the wire once two things
are supplied that were missing:

- **An explicit cipher selection.** OpenSSL 3 keeps DSA out of the default
  list and Ubuntu's policy excludes it, so `DHE-DSS-AES128-SHA256:@SECLEVEL=0`
  has to be named.
- **DH parameters.** DHE has no shared cipher without them. Their absence
  presents as `NO_SHARED_CIPHER` on the server and a bare handshake failure on
  the client, which looks exactly like "DSA is not supported." Fixed
  parameters ship as `data/lab_dhparam.pem`, because generating 2048-bit
  parameters costs ~18 s on every run.

`DSA_IN_CHAIN` is proven on a real DHE-DSS TLS 1.2 handshake from
`openssl s_server`, not only in the conformance tier.

An intermediate verdict here — "the openssl CLI will not negotiate DHE-DSS,
cause unknown" — was also wrong, and worth recording because the mechanism is
a trap for any test harness driving `s_server`:

> **`-quiet` is load-bearing, not cosmetic.** Without it, `s_server` reads
> stdin and tears the connection down at EOF *before the handshake completes*.
> Run from a non-interactive shell it therefore fails with `ACCEPT` followed
> immediately by `DONE` and **zero `SSL_accept()` calls** — no error, no
> alert, nothing about ciphers. It presents exactly like a negotiation
> failure.

The isolating test was three runs:

| `-quiet` | stdin | result |
|---|---|---|
| no | open | works |
| no | EOF (`/dev/null`) | fails |
| yes | EOF | works |

Ciphers, sigalgs and SECLEVEL were innocent; the DH parameters were a real
second requirement. The counter that gives it away is
`0 server accepts (SSL_accept())` in the server log: a handshake that never
started cannot have failed on cipher selection, so any s_server diagnosis
should read that counter before touching cipher strings.

The lab's **IPv6 case takes the same three routes** as the on-demand tier, in
the same order of fidelity:

1. **Host IPv6 enabled** — the veth case runs on this host's kernel.
2. **Host IPv6 disabled** — `certwatch_ipv6_vm.py --lab` boots the guest
   kernel and rebuilds the *whole* topology inside it: two namespaces, a veth
   pair, IPv6 addressing, a real TLS 1.2 server, and certwatch itself sniffing
   the client side. The records that come back are certwatch's own JSON, and
   the host asserts against them with the same checks the host route uses —
   bracket rendering, `server_ip`, and `P256_CA_ISSUER` anchored. This is not
   a loopback shim or a replay: nothing about the capture is simulated, only
   the machine it happens on.
3. **Neither available** — skip, with the reason named.

Carrying certwatch into a guest needs more than the interpreter, and each
missing piece presents as something else entirely:

- **A library cache (`ldconfig -r`) in the guest root.** Host libraries can
  resolve from `/usr/local/lib` via the host's `ld.so.cache`, which the
  initramfs does not have. The file gets copied and the loader still reports
  `cannot open shared object file`.
- **`veth` is a module** (`CONFIG_VETH=m`) and an initramfs loads nothing by
  itself, so `ip link add type veth` fails with `Unknown device type` until
  it is inserted by hand.
- **Run-time `dlopen` is invisible to `ldd`.** `cryptography`'s `_rust.abi3.so`
  needs `libgcc_s.so.1`, which nothing in the dependency walk names; `cffi`
  and `_cffi_backend` sit beside the packages rather than inside them.
- **scapy compiles its BPF through libpcap**, which it locates via
  `ctypes.util.find_library` — and that shells out to a hardcoded
  `/sbin/ldconfig`, which on Debian is a `/bin/sh` wrapper around
  `ldconfig.real`. In a guest with no shell the library is present and still
  reported "not available". Debian's libpcap also links `libibverbs`.
- **The sniffer needs ~15 seconds to attach under emulation.** A fixed short
  wait produces a clean run, a successful handshake, and zero packets — a
  passing-looking failure. The client is gated on certwatch's own readiness
  line instead.

The `check` for a record is keyed on the *route* rather than on the records,
so a route that runs and returns nothing fails there instead of silently
skipping every assertion under it.

The self-test mints certs in memory (expired, not-yet-valid, self-signed,
weak-key, wildcard, no-SAN, long-validity, CA, name-match/mismatch), ships a
real openssl-minted SHA-1 cert as a fixture (the `cryptography` lib refuses to
*sign* SHA-1), and synthesizes TLS byte streams to exercise the reassembler:
SNI extraction, ServerHello version + `supported_versions`, single and chained
Certificate messages, handshake fragmented across TLS records, a cert spanning
multiple TCP segments, coalesced ServerHello+Certificate, the TLS 1.3 inventory
path, ApplicationData teardown, non-TLS garbage, flow eviction, per-flow buffer
cap, MAX_FLOWS LRU eviction, malformed-length safety and TTL sweep. Real scapy
IPv4 and IPv6 packets are driven through the capture handler.

The README verifier exists because this file makes checkable claims — finding
codes, severities, flags, defaults, test counts — and documentation drifts from
code silently. Run it after any change:

```bash
python3 certwatch_readme_verify.py
```

---

## Resource profile (Pi Zero 2W)

State is bounded, not best-effort:

| Bound | Value | Why |
|---|---|---|
| `MAX_FLOWS` | 512 | LRU eviction above this |
| `MAX_FLOW_BYTES` | 65536 | per-flow buffer cap |
| `FLOW_TTL` | 30s | idle sweep |

Flows are freed the instant a certificate or a 1.3 ServerHello is seen — the
common case never reaches the caps. Every parser is length-checked and wrapped;
malformed or hostile input drops one flow, never the daemon. `MemoryMax=128M`
in the unit file is the backstop.

---

## Deploy (systemd)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin certwatch
sudo install -m 0755 certwatch.py /opt/ragnar/certwatch.py
sudo install -d /opt/ragnar/data
sudo install -m 0644 data/root_store.certs data/root_store.json \
    data/root_store.md /opt/ragnar/data/
sudo install -m 0755 ragnar_rootstore_update.py /opt/ragnar/
sudo install -m 0644 ragnar-rootstore-update.service \
    ragnar-rootstore-update.timer /etc/systemd/system/
sudo systemctl enable --now ragnar-rootstore-update.timer
sudo install -m 0644 certwatch.service /etc/systemd/system/
# edit ExecStart's -i <iface> first
sudo systemctl enable --now certwatch
```

The unit runs unprivileged with only `CAP_NET_RAW` and `CAP_NET_ADMIN`, under
`ProtectSystem=strict`, a `@system-service` seccomp filter and `MemoryMax=128M`.
`certwatch-forward.service` runs the scanner-to-forwarder pipeline as one unit
with an optional egress allowlist pinning it to your collector.

---

## Limits

Stated once, as facts about the module:

- TLS 1.3 certificates are not observable passively. Inventory only.
- A resumed session (PSK) presents no certificate; nothing to triage.
- certwatch reports what the server *served*. It does not build or validate a
  trust path to a root store — `SELF_SIGNED` and `CA_CERT` describe the chain
  as presented, not a verdict on whether a given client would trust it.
- Encrypted ClientHello (ECH) hides SNI; `NAME_MISMATCH` cannot fire without it.
- Certificates are read, never stored. Serial and subject land in the record;
  the DER does not.

---

## In Ragnar

Where the files live in this repository, and what Ragnar adds or does differently.

| File | Role |
|---|---|
| `python/certwatch.py`, `python/certwatch_selftest.py` | the module and its self-test, vendored byte-identical |
| `python/certwatch_readme_verify.py` | the documentation verifier described above, vendored byte-identical. Run it from `python/`; it reads this file |
| `python/data/root_store.certs`, `python/data/root_store.json` | the bundled Chrome Root Store v46 and its dated manifest. certwatch finds them next to itself (`<script dir>/data`), so the on-demand card uses them with no setup, and they are refreshed with Ragnar updates |
| [certwatch-root-store.md](certwatch-root-store.md) | the upstream `root_store.md`: the list of the bundled roots (Ragnar keeps markdown under `docs/`; certwatch takes the version from the JSON manifest) |
| [certwatch-cve-preflight.md](certwatch-cve-preflight.md) | the CVE triage register referenced above |
| `python/ragnar_rootstore_update.py` | the separate store refresher (empty capability set) |
| `python/ragnar_syslog.py`, `python/ragnar_syslog_selftest.py` | the forwarder and its self-test tier (`ragnar_syslog.py --selftest` imports it) |
| `scripts/certwatch.service`, `scripts/certwatch-forward.service`, `scripts/ragnar-rootstore-update.service`, `scripts/ragnar-rootstore-update.timer` | the author's units, unchanged. They deploy the passive daemon, the updater and the store under `/opt/ragnar` as in [Deploy](#deploy-systemd): copy `python/certwatch.py`, `python/ragnar_rootstore_update.py` and `python/data/root_store.{certs,json}` there |

The weekly timer belongs to that `/opt/ragnar` deployment and writes only to
`/opt/ragnar/data`. Ragnar's own copy in `python/data` is not refreshed by the
timer: the web updater keeps the checkout clean, and a timer writing into it
would leave local changes on every box.

**On-demand Cert Watch card** (Diagnostics, `POST /api/net/cert-watch`). The
author's patch is applied as shipped: the chain fetch on both connection paths,
the `ca-distrust` verdict and badge, the corrected DSA wording, the
recoverable-key check on the server certificate, and the two IPv6 target fixes.
Ragnar adds five things on top:

- **Recoverable EC keys and DSA keys on every CA certificate of the fetched
  chain**, not only the server's own. The eMudhra keys of October 2026 were on
  intermediates, which the patch's server-certificate check alone would miss. A
  recoverable intermediate key is a `cert-cve` verdict naming the chain position;
  a DSA intermediate is `weak-crypto`.
- **One analyzer per process.** The patch built a new `ChainAnalyzer`, and so
  reloaded the root store, for every target; Ragnar keeps one (on the function,
  so the author's on-demand tier can still load it on its own). With no root
  store the result says "CA chain not checked (no Chrome Root Store found)"
  instead of reading every chain as private PKI.
- **Every reason is visible.** The results table shows the first reason and
  puts the rest, including the P-256 renewal note and "CA chain not checked",
  behind a "+N more" toggle.
- **Legacy servers are graded, not reported unreachable.** A default client
  refuses TLS 1.0/1.1 and the DHE-DSS suites, which are the only way a DSA
  certificate travels (the v7 lab's finding). The card then reported the target
  as unreachable, so neither `deprecated-tls` nor the DSA check could fire on
  such a server. After a failed default handshake the card retries once with a
  legacy context (`ALL:@SECLEVEL=0`, lowest protocol version), verifying the
  chain on that retry too. The result gets the note "legacy handshake only
  (protocol, cipher): current browsers and default TLS clients refuse this
  server". A server that works with the default context negotiates exactly as
  before.
- **A server whose own certificate cannot be read is graded, not reported
  unreachable.** This is the card's side of `LEAF_UNPARSEABLE`. The card used
  certwatch's classifiers but read the certificate itself first, so a
  certificate Python's reader refuses ended the grade with "certificate parse
  error" and the target counted as unreachable. A run whose other servers were
  fine then read *clean*. The card now runs the same `leaf_error()` on the
  server's certificate before grading it, so a certificate that loads but fails
  on its extensions counts too. A failure gives the verdict `cert-unreadable`
  ("certificate could not be read"), ranked after `hostname-mismatch` and before
  `ca-distrust`, with the reader's stage and reason. A second line says whether
  the TLS handshake's own verification accepted the certificate. The
  fingerprint baseline keeps working, because the fingerprint is still the
  SHA-256 of the certificate's bytes.

  The daemon's two gates are not needed here: on a live connection TCP
  delivered the bytes intact. OpenSSL serves and accepts certificates Python
  refuses, for example version 9 ("Version: Unknown (9)"), so such servers are
  reachable.

The small-scalar tables for the recoverable-key check take about 0.9 s on a
Raspberry Pi 5 for P-256 and P-384 together, once per process, on the first EC
certificate.

**Validation in Ragnar, v8 drop** (same box, IPv6 enabled):
- **Drop tiers:** self-test 198/198, documentation verifier 69/69 (also from the
  repository checkout), OpenSSL cross-check 94/94, forwarder 65/65, root-store
  check exit 0.
- **Unit verifier:** 68/68 once warnings about other unit files on the host are
  set aside; 65/68 as shipped (see the notes below).
- **IPv6 tiers:** the sealed lab and the on-demand tier fail as in v7 (24/25,
  30/33). With the same one-line changes they pass 25/25 and 33/33, the
  on-demand tier against both the drop's copy and Ragnar's
  `network_diagnostics.py`.
- **Padding, on real handshakes.** Ten TLS 1.2 handshakes to public servers
  were captured on this box's Wi-Fi with TCP timestamps briefly off. Bare ACKs
  are then 54 bytes, the size a wired tap pads to 60. The capture was then
  padded the way a wired tap records it, with zero and with non-zero filler.
  - v7 kept 2 of the 9 certificates on the default ports, and no SNI.
  - v8 kept all 9, byte-identical to the unpadded capture apart from timestamps.
  - Neither the Wi-Fi capture nor the lab's veth links pad, so neither shows this
    without the padded copy.
- **The card:** `openssl s_server` presenting a version-9 certificate on
  127.0.0.1 and `[::1]` grades `cert-unreadable` on both, and the run's verdict
  follows; before, both were unreachable. Ragnar's `cert` Detector Self-Test
  suite has 45 scenarios (37 before):
  - real handshakes on IPv4 and IPv6 for a certificate that fails to load, and
    one that loads but fails on its extensions;
  - the run's roll-up;
  - a control, the same server with the unmodified certificate, which grades
    normally.

  Ten deliberate breakages of the card change are all caught, including
  `leaf_error()` only loading the certificate, which fails exactly the two
  extensions legs.

**Validation in Ragnar** (Raspberry Pi 5, aarch64, Python 3.13.5,
cryptography 51.0.0, OpenSSL 3.5.9, IPv6 enabled), v7 drop: self-test 151/151,
OpenSSL cross-check 94/94, forwarder 65/65, README verifier 76/76, the four
units silent under `systemd-analyze verify` in isolation, `check_roots.py` on
the bundled store (95 roots). With IPv6 enabled both IPv6 tiers take the
host-kernel route, and each needed a one-line change (below):
- sealed lab 25/25 with nothing skipped (the DSA case ran a real DHE-DSS
  handshake here too); 24/25 unchanged;
- on-demand tier 33/33 against Ragnar's `network_diagnostics.py` (the real
  `AF_INET6` handshake ran); 30/33 unchanged.

The QEMU route reports "skip: qemu-system-x86_64 not installed". Ragnar's own
`cert` Detector Self-Test suite has 37 scenarios, including live DHE-DSS and
TLS 1.0-only servers. The public `tls-v1-0.badssl.com:1010` and
`tls-v1-1.badssl.com:1011` grade `deprecated-tls`; before the legacy retry
they were unreachable.

**Upstream notes.**
- `certwatch_ondemand_test.py` starts `openssl s_server -accept ::1:<port> -6`
  for the host-kernel IPv6 check. OpenSSL 3.5 rejects that as "malformed or
  ambiguous"; it needs `[::1]:<port>`. The check self-skips where IPv6 is off,
  so it fails only where it runs. With the bracket form it passes here.
- `certwatch_lab.py`'s host-kernel IPv6 route captures the `healthy` fixture,
  which has no P-256 chain and no root store, but the check "IPv6: chain
  anchored and classified" requires `P256_CA_ISSUER`. Only the QEMU route's
  fixture can satisfy it, so the lab fails on any host with IPv6 enabled.
  Serving the lab's P-256 chain and root store on the host route passes 25/25.
- `certwatch_ipv6_vm.py` boots `qemu-system-x86_64 -M pc` and copies the
  host's own interpreter into the guest, so it runs on x86-64 hosts only. On a
  Raspberry Pi with IPv6 disabled at boot it can only skip; an arm64 route
  would need `qemu-system-aarch64 -M virt` and an arm64 kernel image.
- The drop ships `data/network_diagnostics.py`, the on-demand test's default
  target: Ragnar's file from before v4, plus the on-demand patch. It is not
  vendored, since it lacks the SAN fix and the chain checks Ragnar added. The
  drop also ships a `__pycache__/` of compiled files, which are not vendored.
- The units' `Documentation=` lines carry a `https://github.com/<you>/...`
  placeholder.
- All of the notes above still apply to v8: the on-demand `::1` form, the lab's
  host-route fixture, the x86-64-only VM route, the shipped
  `data/network_diagnostics.py` and the placeholder.
- v8, `certwatch_unit_verify.py`: `systemd-analyze verify` loads every unit on
  the host, and the verifier counts their warnings against the unit under test.
  On this box an unrelated unit's "Unknown key 'StartLimitIntervalSec'" fails
  all three `systemd-analyze` checks, and a non-root run adds "Permission
  denied" for another. Run alone, each of the four units is silent. Keeping only
  lines that name the unit under test passes 68/68.
