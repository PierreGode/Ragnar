#!/usr/bin/env python3
"""Scope-gated, non-destructive service verification for Ulfberht.

Ported in spirit from the Heimdall lineage's exploit engine, but deliberately
scoped to the safe half: the parts that make active checking *useful and
accountable* without the parts that make it dangerous.

Design rules
------------
* **Declared scope is a hard boundary.** A host must fall inside one of the
  run's own targets. The Pi itself, its default gateway and loopback are always
  refused, even if a target range happens to cover them.
* **External addresses are refused** unless the operator listed that exact IP
  in the step's ``allowlist``. There is no global "allow everything" switch.
* **Only non-destructive template sets run.** ``dos``, ``fuzz``, ``bruteforce``
  and ``intrusive`` are excluded and a playbook cannot remove the exclusion.
* **Every verdict is explicit**: ``vulnerable`` / ``clean`` / ``incomplete`` /
  ``skipped`` / ``error`` with a reason. A timeout with no output is never
  reported as "clean".

This module holds the pure logic (scope decision, template routing, command
construction, result parsing, ledger rotation/dedupe). The engine owns the run
state and side effects, so all of the behaviour here is unit-testable off-box.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

#: Ports that speak HTTP(S) well enough to aim web templates at.
WEB_PORTS = (80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9090)

#: TLS-wrapped ports (nuclei's ``ssl/`` checks apply).
TLS_PORTS = (443, 8443, 465, 636, 989, 990, 993, 995, 5061)

#: Ports whose checks live under ``network/`` in the community corpus.
NETWORK_PORTS = (22, 445, 139, 3389, 9100, 2049, 111, 21, 23, 25, 110, 143,
                 389, 636, 1433, 3306, 5432, 5900, 6379, 27017, 161, 162)

#: Template tags that are never appropriate for a verification pass. Kept as a
#: constant, not a parameter, so an uploaded playbook cannot opt back in.
EXCLUDE_TAGS = "dos,fuzz,bruteforce,intrusive"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Host exclusions (the box we run on, and the network's edge)
# ---------------------------------------------------------------------------

def _run(argv: Sequence[str], timeout: int = 5) -> str:
    """Run a read-only command; return stdout or '' (never raises)."""
    try:
        proc = subprocess.run(list(argv), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout)
        return proc.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def local_ipv4_addresses(text: Optional[str] = None) -> set:
    """IPv4 addresses of this box (all interfaces, incl. Tailscale/usb)."""
    if text is None:
        text = _run(["ip", "-o", "-4", "addr", "show"])
    return {m.group(1) for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)", text)}


def default_gateway(text: Optional[str] = None) -> Optional[str]:
    """IPv4 default gateway, or None."""
    if text is None:
        text = _run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", text)
    return m.group(1) if m else None


def excluded_hosts(ip_text: Optional[str] = None,
                   route_text: Optional[str] = None) -> Dict[str, str]:
    """Map address -> refusal reason for hosts that are never valid targets."""
    out = {ip: "local_host" for ip in local_ipv4_addresses(ip_text)}
    gw = default_gateway(route_text)
    if gw:
        out[gw] = "gateway"
    return out


# ---------------------------------------------------------------------------
# Scope gate
# ---------------------------------------------------------------------------

def scope_decision(ip: str, targets: Iterable[str],
                   excluded: Optional[Dict[str, str]] = None,
                   allowlist: Iterable[str] = ()) -> Tuple[bool, str]:
    """Return ``(allowed, reason)`` for actively checking one host.

    Order matters: hard exclusions (self/gateway/loopback) are checked before
    the allowlist, so listing your own gateway can never re-enable it.
    """
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False, "not_an_ip"
    if addr.version != 4:
        return False, "ipv6_not_supported"
    if addr.is_loopback:
        return False, "loopback"
    if addr.is_multicast or addr.is_unspecified:
        return False, "not_a_host"
    ip_s = str(addr)
    reason = (excluded or {}).get(ip_s)
    if reason:
        return False, reason

    allow = {str(a).strip() for a in allowlist if str(a).strip()}
    if ip_s in allow:
        return True, "allowlisted"
    if not (addr.is_private or addr.is_link_local):
        return False, "external_blocked"
    for spec in targets or ():
        try:
            net = ipaddress.ip_network(str(spec).strip(), strict=False)
        except ValueError:
            continue
        if addr not in net:
            continue
        if addr == net.network_address or (
                net.num_addresses > 2 and addr == net.broadcast_address):
            return False, "network_or_broadcast"
        return True, "in_declared_scope"
    return False, "not_in_declared_scope"


# ---------------------------------------------------------------------------
# Nuclei template routing (service-aware, per-CVE when discovery names one)
# ---------------------------------------------------------------------------

def template_root(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Locate the nuclei-templates checkout (must be absolute for ``-t``)."""
    env = os.environ if env is None else env
    cands = []
    if env.get("NUCLEI_TEMPLATES"):
        cands.append(env["NUCLEI_TEMPLATES"])
    cands += [
        os.path.expanduser("~/nuclei-templates"),
        "/root/nuclei-templates",
        os.path.expanduser("~/.local/nuclei-templates"),
        "/root/.local/nuclei-templates",
        "/usr/share/nuclei-templates",
        "/opt/nuclei-templates",
    ]
    for cand in cands:
        if os.path.isdir(os.path.join(cand, "http", "cves")):
            return cand
    return None


def template_for_cve(cve: str, root: Optional[str],
                     cache: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Resolve one CVE to its template file, or None.

    Pointing ``-t`` at the single YAML file avoids loading the whole corpus
    (4300+ files) just to filter by template id.
    """
    cve = str(cve or "").upper().strip()
    if not _CVE_RE.match(cve):
        return None
    if cache is not None and cve in cache:
        return cache[cve] or None
    hit = None
    if root:
        for dirname in (root, os.path.join(root, "http", "cves")):
            if not os.path.isdir(dirname):
                continue
            for dirpath, _dirnames, filenames in os.walk(dirname):
                for fn in filenames:
                    if fn.upper().startswith(cve) and fn.endswith((".yaml", ".yml")):
                        hit = os.path.join(dirpath, fn)
                        break
                if hit:
                    break
            if hit:
                break
    if cache is not None:
        cache[cve] = hit or ""
    return hit


def is_http_port(port: int, service: str = "") -> bool:
    """True only when *this* port speaks HTTP.

    A whole-host port list like ``22/ssh,80/http`` is rejected: matching
    ``http`` inside it would send HTTP templates at SSH.
    """
    if port in WEB_PORTS:
        return True
    svc = (service or "").strip().lower()
    if not svc or "," in svc or "/" in svc or any(ch.isdigit() for ch in svc):
        return False
    return any(tok in svc for tok in ("http", "www", "nginx", "apache",
                                      "lighttpd", "iis", "caddy"))


def template_dirs_for(root: str, port: int, service: str = "") -> List[str]:
    """Pick template directories that match the real service on ``port``."""
    svc = (service or "").lower()
    wanted: List[str] = []
    if is_http_port(port, service):
        wanted.append("http/vulnerabilities")
        if port in TLS_PORTS or "https" in svc or "ssl" in svc:
            wanted.append("ssl")
    if port in TLS_PORTS or any(t in svc for t in ("ssl", "https", "tls")):
        if "ssl" not in wanted:
            wanted.append("ssl")
    if port in NETWORK_PORTS:
        wanted.append("network")
    if port == 53 or "dns" in svc:
        wanted.append("dns")
    if not wanted:
        wanted.append("network")

    out: List[str] = []
    for sub in wanted:
        path = os.path.join(root, sub)
        if os.path.isdir(path) and path not in out:
            out.append(path)
    return out


def target_url_for(ip: str, port: int, service: str = "") -> str:
    """Nuclei ``-u`` form for the protocol actually being probed."""
    svc = (service or "").lower()
    # TLS first: "https" contains "http", so the plain-HTTP test must not win.
    if port in TLS_PORTS or any(t in svc for t in ("https", "ssl", "tls")):
        return f"https://{ip}:{port}"
    if port in (80, 8080, 8000, 8888, 3000, 5000, 9090) or "http" in svc:
        return f"http://{ip}:{port}"
    return f"{ip}:{port}"


def build_nuclei_command(nuclei: str, url: str,
                         template_dirs: Sequence[str] = (),
                         template_files: Sequence[str] = (),
                         severity: str = "critical,high",
                         rate_limit: int = 20, concurrency: int = 5,
                         timeout: int = 6,
                         out_path: Optional[str] = None) -> List[str]:
    """argv-only nuclei command (never a shell string)."""
    cmd = [nuclei, "-u", url]
    for d in template_dirs:
        cmd += ["-t", d]
    for f in template_files:
        cmd += ["-t", f]
    cmd += [
        "-severity", severity,
        "-silent", "-no-color",
        "-timeout", str(int(timeout)), "-retries", "1",
        "-rate-limit", str(int(rate_limit)),
        "-c", str(int(concurrency)), "-bulk-size", str(int(concurrency)),
        "-exclude-tags", EXCLUDE_TAGS,
    ]
    if out_path:
        cmd += ["-jsonl", "-o", out_path]
    return cmd


# ---------------------------------------------------------------------------
# Result parsing
# ---------------------------------------------------------------------------

def _first_cve(info: Dict) -> str:
    for tag in ((info.get("classification") or {}).get("cve-id") or []):
        if _CVE_RE.match(str(tag)):
            return str(tag).upper()
    for tag in (info.get("tags") or []):
        if _CVE_RE.match(str(tag)):
            return str(tag).upper()
    return "-"


def parse_nuclei_jsonl(text: str) -> List[Dict]:
    """Parse nuclei ``-jsonl`` output into the small record the engine uses."""
    records: List[Dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        info = rec.get("info") or {}
        records.append({
            "template": str(rec.get("template-id") or rec.get("templateID") or "")[:80],
            "name": str(info.get("name") or "")[:160],
            "severity": str(info.get("severity") or "info").lower(),
            "cve": _first_cve(info),
            "matched": str(rec.get("matched-at") or rec.get("host") or "")[:200],
        })
    return records


def triage_cves(cve_ids: Iterable[str], max_per_host: int = 3,
                have_template=None) -> List[str]:
    """Filter, de-duplicate and cap CVE candidates for one host.

    Only well-formed IDs survive, and (when ``have_template`` is given) only
    CVEs we can actually check - trying a CVE with no template is noise.
    """
    out: List[str] = []
    seen = set()
    for cve in cve_ids or ():
        cve = str(cve).upper().strip()
        if not _CVE_RE.match(cve) or cve in seen:
            continue
        if have_template is not None and not have_template(cve):
            continue
        seen.add(cve)
        out.append(cve)
        if len(out) >= max(1, int(max_per_host)):
            break
    return out


def result(host: str, port: int, service: str, outcome: str,
           detail: str, hits: int = 0,
           templates: Sequence[str] = ()) -> Dict:
    """One ledger/report record for a host:port verification attempt."""
    return {
        "host": host, "port": int(port or 0), "service": service or "",
        "outcome": outcome, "detail": str(detail or "")[:300],
        "hits": int(hits or 0),
        "templates": [t for t in (templates or ()) if t],
    }


# ---------------------------------------------------------------------------
# Ledger: bounded, de-duplicated audit trail
# ---------------------------------------------------------------------------

def _suffixed(path: str, i: int) -> str:
    root, ext = os.path.splitext(path)
    return f"{root}.{i}{ext}"


def rotate_ledger(path: str, max_bytes: int = 8 * 1024 * 1024,
                  keep: int = 3) -> bool:
    """Rotate ``path`` when it exceeds ``max_bytes``; keep ``keep`` copies.

    The ledger is appended on every verification and read whole on every
    dashboard load, so an unbounded file is both a memory and an I/O cost.
    """
    try:
        if not os.path.exists(path) or os.path.getsize(path) < max_bytes:
            return False
        for i in range(keep - 1, 0, -1):
            src, dst = _suffixed(path, i), _suffixed(path, i + 1)
            if os.path.exists(src):
                os.replace(src, dst)
        os.replace(path, _suffixed(path, 1))
        with open(path, "a", encoding="utf-8"):
            pass
        return True
    except OSError:
        return False


def _record_key(rec: Dict) -> Tuple:
    return (rec.get("host"), rec.get("port"), rec.get("outcome"),
            rec.get("detail"), tuple(rec.get("templates") or ()))


def ledger_seen_keys(path: str, keep: int = 3) -> set:
    """Keys already written, read across the live file and its rotations."""
    seen = set()
    files = [path] + [_suffixed(path, i) for i in range(1, keep + 1)]
    for fn in files:
        try:
            with open(fn, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(rec, dict):
                        seen.add(_record_key(rec))
        except OSError:
            continue
    return seen


def append_ledger(path: str, records: Sequence[Dict],
                  max_bytes: int = 8 * 1024 * 1024, keep: int = 3) -> int:
    """Rotate if needed, drop exact repeats, append the rest. Returns written."""
    rotate_ledger(path, max_bytes, keep)
    seen = ledger_seen_keys(path, keep)
    written = 0
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            for rec in records or ():
                key = _record_key(rec)
                if key in seen:
                    continue
                seen.add(key)
                fh.write(json.dumps(rec) + "\n")
                written += 1
    except OSError:
        return written
    return written
