# Samba Guard (`sambaguard`)

A passive Ragnar module for Samba's own vulnerabilities. It reads SMB, DCERPC, LDAP,
Kerberos and DNS traffic from a mirror port or tap and reports attack traffic aimed at
11 Samba CVEs. It never transmits.

Version 0.1.0-dev. Python 3 standard library only. 12 codes.

Samba Guard owns bugs in Samba's own code. A bug Windows shares rides the protocol
module instead: the SMB session takeover (CVE-2026-120972 with Microsoft's
CVE-2026-69676) belongs to [SMB & Kerberos Watch](nettools.md#smb-watch) (`smbwatch`), not here.

## What it reads

- SMB2 and SMB3 on TCP 445 and 139, including NBT framing, compounded chains and SMB1
  pipe opens
- DCERPC carried on SMB named pipes: `svcctl` and `mdssvc` (Spotlight)
- LDAP on TCP 389 and 3268
- Kerberos and kpasswd on TCP 88 and 464, and Kerberos on UDP 88
- DNS on TCP and UDP 53

Every rule works on IPv4 and IPv6, including IPv6 extension-header chains, and through
up to two VLAN tags. WINS is out of scope, so ports 42 and 137 are not read.

## Run it

```bash
python3 sambaguard.py --iface eth1                    # live
python3 sambaguard.py --iface eth1,eth2 --out f.jsonl # several ports
python3 sambaguard.py --pcap capture.pcap             # replay
python3 sambaguard.py --list-codes
python3 sambaguard.py --self-test
```

No BPF filter is ever compiled: a port filter cannot walk an IPv6 extension-header
chain, so the sensor reads every frame and decides in software.

As a service, see the header of `scripts/sambaguard@.service`. Create `/var/log/ragnar`
first: systemd opens the log before it creates the directory.

## Placement

- Use a mirror port or tap that sees both directions. Most rules read the client's
  request, but three read the server's answer to say whether the attack worked, and
  those need the return path.
- With only one direction visible those three still report the attempt, with the answer
  given as `not seen (no reply captured)`.
- A finding means the traffic was seen. It does not say the server is vulnerable, except
  for SMG-001, SMG-002 and SMG-003, where the server's own answer settles it.

## Codes

`fixed_in` in each finding lists the upstream Samba releases with the fix. Distributions
backport under their own version numbers, so check the vendor advisory rather than the
version string.

### Attack

| Code | Severity | CVE | What fires it |
| --- | --- | --- | --- |
| SMG-001 | CRITICAL | CVE-2026-125632 | A `QueryServiceStatusEx` reply with a non-zero byte after the 36-byte status |
| SMG-002 | CRITICAL / HIGH | CVE-2017-7494, CVE-2023-3961 | A pipe opened on IPC$ whose name holds `/`, or is `..` |
| SMG-003 | CRITICAL / HIGH | CVE-2021-44142 | A client writing the attribute `org.netatalk.Metadata` |
| SMG-004 | CRITICAL / HIGH | CVE-2026-135113 | An LDAP message declaring more than 256 MiB |
| SMG-005 | HIGH | CVE-2026-125628 | A client sending an LDAP ExtendedResponse (tag 0x78) |
| SMG-006 | HIGH | CVE-2026-142149 | A RootDSE `netlogon` search with a DomainGuid filter and the notification control `1.2.840.113556.1.4.528` |
| SMG-007 | HIGH | CVE-2026-120375 | A Kerberos or kpasswd TCP message declaring over 4 MiB |
| SMG-008 | HIGH | CVE-2022-44640 | A PA-FX-FAST armored request whose DER does not decode |
| SMG-009 | HIGH | CVE-2026-6949 | A TSIG record larger uncompressed than the whole DNS message |
| SMG-012 | HIGH | CVE-2023-34966 | A Spotlight query with a typed array whose count is below 1 |

SMG-001, SMG-002 and SMG-003 are CRITICAL when the server accepted the attack and HIGH
when it refused it. The others carry one severity, except SMG-004, which is CRITICAL
only inside the 32-bit wrap region near 4 GiB.

### Posture, reported once per server per run

| Code | Severity | CVE | What it means |
| --- | --- | --- | --- |
| SMG-050 | INFO | CVE-2026-125632 | This server answered the SMG-001 call with a correctly zeroed tail |
| SMG-051 | INFO | CVE-2023-34966 | Spotlight is in use here, so the SMG-012 surface is configured |

### Configuration the wire cannot show

SMG-003, SMG-012 and the refused half of SMG-002 carry `setup_visible: false`. Those
bugs need a configuration — `vfs_fruit`, Spotlight, a writable share — that no packet
reveals. The finding says the attack was attempted, not that it could have worked.

## What each marker is read from

Every marker comes from Samba's own fixing commit or advisory, not from a write-up.

| Code | Read from |
| --- | --- |
| SMG-001 | The fix copies only `SERVICE_STATUS_PROCESS` (36 bytes) into a zeroed buffer |
| SMG-002 | `srv_pipe.c` `strchr(pipename, '/')` and `local_np.c` `ISDOTDOT()` |
| SMG-003 | `AFPINFO_EA_NETATALK` added to the private attribute list in `vfs_fruit.c` |
| SMG-004 | The 256 MiB `LDAP_SERVER_MAX_REPLY_SIZE`-style cap added to `ldap_backend.c` |
| SMG-005 | `ldapsrv_do_call` changing `LDAP_TAG_ExtendedResponse` to `ExtendedRequest` |
| SMG-006 | The `talloc_free(val.data)` removed from `ldap_decode_ndr_GUID` |
| SMG-007 | The 4 MiB limit the KDC now applies before allocating |
| SMG-008 | Heimdal's generated CHOICE decoder, confirmed against the library itself |
| SMG-009 | `dns_crypto.c`, which subtracts the re-serialised TSIG from the packet length |
| SMG-012 | `subcount < 1` added to every array branch of `sl_unpack_loop` |

## Build gates

Each rule had to clear a gate before it shipped. Two rules from the preflight did not
and are not in the module.

| Code | Gate | Result |
| --- | --- | --- |
| SMG-008 | Malformed FAST requests told apart from valid ones, unknown extensions and truncated captures | Settled against the real Heimdal library: it accepts an unknown CHOICE tag, rejects the malformed lengths, and dies on the missing-member shape |
| SMG-002 | No ordinary pipe name fires, and the attack names fire against a vulnerable server | 13 real pipe names and a backslash path stay silent against patched 4.19.5; all three attack names fire against real vulnerable **4.3.8** (CVE-2017-7494 unpatched). The CRITICAL/"opened" branch is reachable only by completing the SambaCry RCE (staging and loading a shared object), which is out of scope, so without a staged module 4.3.8 answers `0xC0000034` just as a patched server does and the attempt is caught at HIGH |
| SMG-003 | Backup and copy tools never write the attribute, and a vulnerable server accepts the real write | Six neighbouring attribute names stay silent, including `org.netatalk.ResourceFork`; and real vulnerable **4.11.6** (CVE-2021-44142 unpatched) accepts the `org.netatalk.Metadata` write with `STATUS_SUCCESS`, driving the CRITICAL branch end to end on genuine traffic |
| SMG-006 | No real client combines all three parts | An ordinary `netlogon` lookup and a paged-results control stay silent |
| SMG-012 | A real Spotlight search never sends a count below 1 | Measured: three `mdsearch` queries against a Spotlight-enabled share stay silent, and Samba's own `rpc.mdssvc.mdscmd.mdssvc_sl_unpack_loop` buffer fires |
| SMG-001 | Windows servers also zero the tail | Not measured: no Windows server was available |

### Rules the preflight had that are not here

| Code | CVE | Why it is out |
| --- | --- | --- |
| SMG-010 | CVE-2026-4408 | The call that reaches the vulnerable code is refused unless the DCERPC session is encrypted, so the username never crosses the wire in the clear |
| SMG-011 | CVE-2026-4480 | The characters that reach the shell are the ones ordinary document names contain. Samba masked `$` `` ` `` `"` `'` `;` `%` before the fix too, so a marker built on them would have missed the real attack, and `|`, `&`, `<`, `>` appear in 302 of 20,000 real titles |

## Validation

| Tier | Result |
| --- | --- |
| Self-test | 183/183 |
| Cross-check | 42/42 |
| Replay | 15/15 |
| Lab | 26/26, 1 skipped |
| README and unit verifier | 62/62 (58/58 with `--fast`, which skips the cross-check and lab legs) |
| Bite | 27/27 caught |
| Vulnerable-server (opt-in) | 6/6 — real Samba 4.3.8 and 4.11.6 |

### The vulnerable-server tier (`sambaguard_vuln_lab.py`)

The sealed lab proves every rule against *patched* Samba 4.19.5, where every attack is
refused. Two rules whose severity turns on the server's answer are also run against the
real vulnerable servers, so the accepting path is measured rather than assumed:

| Server | From | CVE unpatched | What it shows |
| --- | --- | --- | --- |
| Samba 4.3.8 | Ubuntu xenial archive | CVE-2017-7494 | SMG-002 fires on all three attack names against a genuinely vulnerable build |
| Samba 4.11.6 | Ubuntu focal archive | CVE-2021-44142 | SMG-003's CRITICAL branch, driven by a real `STATUS_SUCCESS` from vulnerable `vfs_fruit` |

Each old `smbd` runs from an extracted `.deb` tree under a bind mount of its own private
`samba/` library directory, inside a loopback-only namespace. No exploit is performed:
no SambaCry module is uploaded or loaded, no AppleDouble corruption payload is sent -
only the attack-shaped request and the server's accept/refuse answer, which is all the
passive sensor reads.

One honest result came out of it. Without a module staged on a writable share, real
4.3.8 answers an attack pipe name with the same `0xC0000034` a patched server returns,
because reaching `STATUS_SUCCESS` means the shared object was actually loaded - the
SambaCry RCE itself. So SMG-002's attempt detection is validated against the real
vulnerable server, and its CRITICAL/"opened" branch stays validated by the synthetic
`STATUS_SUCCESS` in the self-test, which is the correct boundary for a passive detector.

The `.deb` trees are not in the repo. Fetch them into a working directory and point
`SAMBAGUARD_VULN_TREES` at it (it defaults to `/home/claude/vuln`); each tree is an
`xenial/root` and `focal/root` with a `libpath.txt` beside it. Then, as root:

```bash
SAMBAGUARD_VULN_TREES=/path/to/trees python3 sambaguard_vuln_lab.py
```

It is not part of `sambaguard_run_all.sh`, which stays reproducible from the repo alone.

### Rebuilding the oracles

The offline tiers need nothing. The cross-check and the lab need software written by
other people, and the cross-check needs one piece that no distribution ships, because
the whole point of that leg is to compare against the *unfixed* library:

```bash
apt-get install -y tshark tcpdump samba samba-testsuite smbclient iproute2
pip install impacket --break-system-packages

# Heimdal 7.7.0 - the version the Kerberos bug is in. Distributions ship the fixed
# one, so it is built from the upstream release and only the two libraries are kept.
curl -LO https://github.com/heimdal/heimdal/releases/download/heimdal-7.7.0/heimdal-7.7.0.tar.gz
tar xzf heimdal-7.7.0.tar.gz && cd heimdal-7.7.0
./configure --prefix=$PWD/../v/usr --libdir=$PWD/../v/usr/lib/x86_64-linux-gnu \
  --without-x --disable-otp --disable-pk-init --disable-kcm \
  --disable-heimdal-documentation
make -C include && make -C lib/roken && make -C lib/vers && make -C lib/com_err
make -C lib/asn1          # produces libasn1.so.8 and libroken.so.18
```

Point `SAMBAGUARD_HEIMDAL_LIB` at the directory holding those two files; it defaults to
`/home/claude/heim/v/usr/lib/x86_64-linux-gnu`. Without them the cross-check reports the
library as absent rather than passing quietly.

Run every tier in order with `./sambaguard_run_all.sh`. It stops at the first failure and skips the
lab when not run as root.

### Oracles

- **Heimdal 7.7.0 `libasn1`**, the library CVE-2022-44640 is in, called through ctypes in
  a child process. It agrees with SMG-008 on all five shapes, and segfaults on the
  missing-member one, which is the bug itself.
- **tshark 4.2.2** for SMB2, DCERPC, LDAP, Kerberos and DNS field offsets. It caught a
  real defect: an ASN.1 INTEGER is signed, so a padata type of 136 is encoded `00 88`
  and reading it unsigned would treat a negative type as PA-FX-FAST.
- **impacket** for SMB2 and DCERPC structures.
- **Samba's own `rpc.mdssvc` torture suite**, whose `mdssvc_sl_unpack_loop` case is the
  regression test for the function CVE-2023-34966 is in. It puts that buffer on the wire
  against a real server, and `mdsearch` supplies the ordinary-query baseline beside it.
- **Real Samba 4.19.5** in a sealed namespace, driven by Samba's own `smbtorture` and an
  impacket client.

### What the oracles do not cover

- tshark has no field for a TSIG record's uncompressed size, so SMG-009's measurement is
  checked against the record's own bytes instead: with both names written out in full the
  computed size equals the bytes on the wire exactly.
- No Windows server was available, so SMG-001's behaviour against Windows is unmeasured.

## Limits

- SMB3 encryption hides every file-server rule. The lab confirmed this: an impacket
  client negotiated encryption and the module saw only sealed messages, which it counts
  rather than guesses at. LDAPS on 636 and 3269 hides the LDAP rules the same way.
- CVE-2026-125632 has a second leak in `EnumServicesStatusW` with no clean marker. It is
  not covered.
- CVE-2026-120375 also has an LDAP path that needs a login, and a WINS path. Neither is
  covered.
- SMB1 pipe opens are reported from the request alone, because the SMB1 reply is not
  paired, so the answer field says so.
- A password change made over a direct RPC port rather than a named pipe is not read.
