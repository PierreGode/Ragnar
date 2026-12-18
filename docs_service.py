"""Read-only access to Ragnar's offline documentation (``docs/*.md``).

Backs the dashboard's Guide / Wiki drawer via ``GET /api/docs`` and
``GET /api/docs/<slug>``. Pure stdlib, no writes, no network.

Security: slugs must match ``^[A-Za-z0-9._-]+$`` (no separators, no ``..``),
the resolved file must sit directly inside ``docs/`` and must not be a
symlink. Only ``.md`` files are listed or served.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_DOC_BYTES = 4 * 1024 * 1024
SUMMARY_LEN = 160

CATEGORIES = [
    "Getting Started",
    "Scanning & Recon",
    "Wi-Fi & RF",
    "Defense & Alerts",
    "Payloads & Hardware",
    "Reference",
]

# Explicit grouping by slug (filename without .md). Anything not listed falls
# back to keyword rules, then to "Reference".
_CATEGORY_MAP: Dict[str, str] = {
    # Getting Started
    "README": "Getting Started",
    "INSTALL": "Getting Started",
    "RagnarAP": "Getting Started",
    "DOCKER": "Getting Started",
    "ragnar-os": "Getting Started",
    "updates": "Getting Started",
    "uplink-stability": "Getting Started",
    "cellular-uplink": "Getting Started",
    "bluetooth": "Getting Started",
    "i18n": "Getting Started",
    "kiosk": "Getting Started",
    # Scanning & Recon
    "scanning-and-attacks": "Scanning & Recon",
    "adv-scan": "Scanning & Recon",
    "asset-inventory": "Scanning & Recon",
    "traffic-analysis": "Scanning & Recon",
    "wardriving": "Scanning & Recon",
    "wardrivecomparison": "Scanning & Recon",
    "diagnostics": "Scanning & Recon",
    "cell": "Scanning & Recon",
    "ip-intel": "Scanning & Recon",
    "rusense": "Scanning & Recon",
    "roomscan": "Scanning & Recon",
    "nettools": "Scanning & Recon",
    # Wi-Fi & RF
    "wifi-analyzer": "Wi-Fi & RF",
    "wifi-rtl8812au": "Wi-Fi & RF",
    "rf-waterfall": "Wi-Fi & RF",
    "rf-waterfall-guide": "Wi-Fi & RF",
    "rf-analyzer-roadmap": "Wi-Fi & RF",
    "rf-api": "Wi-Fi & RF",
    "sdr-subghz": "Wi-Fi & RF",
    "pager": "Wi-Fi & RF",
    # Defense & Alerts
    "watchtower": "Defense & Alerts",
    "incident-correlation": "Defense & Alerts",
    "siem": "Defense & Alerts",
    "ragnar_syslog": "Defense & Alerts",
    "NOTIFY_SINKS": "Defense & Alerts",
    "push-notifications": "Defense & Alerts",
    "arp_guard": "Defense & Alerts",
    "wifi-defense": "Defense & Alerts",
    # Payloads & Hardware
    "rubber-ducky": "Payloads & Hardware",
    "ragnarscripts": "Payloads & Hardware",
    "reverse-shell": "Payloads & Hardware",
    "ulfberht-workflows": "Payloads & Hardware",
    "ragnar-os-ulfberht": "Payloads & Hardware",
    "PWNAGOTCHI": "Payloads & Hardware",
    "hg-hat": "Payloads & Hardware",
    "KILL_SWITCH": "Payloads & Hardware",
    "serial-console": "Payloads & Hardware",
    "DISPLAY_CONTROLS": "Payloads & Hardware",
    "POWER_BUTTON": "Payloads & Hardware",
    "power": "Payloads & Hardware",
    "fan": "Payloads & Hardware",
    "UPS_INTEGRATION": "Payloads & Hardware",
    "ups-hat": "Payloads & Hardware",
    "hardware-gen2": "Payloads & Hardware",
    "CardputerZero-Caps": "Payloads & Hardware",
    "M5StackCardputerZero": "Payloads & Hardware",
    "flipper-one": "Payloads & Hardware",
    "cyd-firmware": "Payloads & Hardware",
    "cyd-hybrid-node": "Payloads & Hardware",
    "files": "Payloads & Hardware",
    "vault": "Payloads & Hardware",
    # Reference
    "mesh": "Reference",
    "mesh-share": "Reference",
    "SECURITY": "Reference",
    "AI_INTEGRATION": "Reference",
    "homeassistant": "Reference",
    "knowledgebase": "Reference",
    "CVE": "Reference",
    "spec": "Reference",
    "RELEASE_NOTES": "Reference",
    "releases": "Reference",
    "Upcoming": "Reference",
    "CREDITS": "Reference",
    "CONTRIBUTING": "Reference",
    "CODE_OF_CONDUCT": "Reference",
    "grade": "Reference",
    "testing-tiers": "Reference",
    "releasing-os-images": "Reference",
    "eigrp_lab": "Reference",
    "lab": "Reference",
}


class DocError(Exception):
    """Raised for a rejected slug. ``status`` is the HTTP status to return."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def default_docs_dir() -> Path:
    return Path(__file__).resolve().parent / "docs"


def categorize(slug: str) -> str:
    if slug in _CATEGORY_MAP:
        return _CATEGORY_MAP[slug]
    low = slug.lower()
    if low.endswith("watch") or "guard" in low or "defense" in low or "snitch" in low or "forseti" in low:
        return "Defense & Alerts"
    if low.startswith(("rf-", "wifi-", "sdr")):
        return "Wi-Fi & RF"
    if low.startswith(("scan", "wardriv")):
        return "Scanning & Recon"
    return "Reference"


def humanize(slug: str) -> str:
    text = re.sub(r"[-_]+", " ", slug).strip()
    if not text:
        return slug
    return text if text.isupper() else text[0].upper() + text[1:]


_MD_INLINE = [
    (re.compile(r"!\[([^\]]*)\]\([^)]*\)"), r"\1"),          # images
    (re.compile(r"\[([^\]]+)\]\([^)]*\)"), r"\1"),            # links
    (re.compile(r"`([^`]*)`"), r"\1"),
    (re.compile(r"(\*\*|__)(.+?)\1"), r"\2"),
    (re.compile(r"(\*|_)(?=\S)(.+?)(?<=\S)\1"), r"\2"),
    (re.compile(r"<[^>]+>"), ""),
]


def _plain(text: str) -> str:
    for rx, rep in _MD_INLINE:
        text = rx.sub(rep, text)
    return re.sub(r"\s+", " ", text).strip()


def extract_title(markdown: str, slug: str) -> str:
    in_fence = False
    for line in markdown.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^#\s+(.+?)\s*#*\s*$", line)
        if m:
            title = _plain(m.group(1))
            if title:
                return title
    # No top-level heading: fall back to the first heading of any level.
    in_fence = False
    for line in markdown.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^#{2,6}\s+(.+?)\s*#*\s*$", line)
        if m:
            title = _plain(m.group(1))
            if title:
                return title
    return humanize(slug)


def extract_summary(markdown: str, limit: int = SUMMARY_LEN) -> str:
    lines = markdown.splitlines()
    para: List[str] = []
    in_fence = False
    seen_title = False

    def flush() -> Optional[str]:
        if not para:
            return None
        text = _plain(" ".join(para))
        para.clear()
        return text or None

    for line in lines:
        s = line.strip()
        if s.startswith(("```", "~~~")):
            in_fence = not in_fence
            got = flush()
            if got:
                return _trim(got, limit)
            continue
        if in_fence:
            continue
        if not s:
            got = flush()
            if got:
                return _trim(got, limit)
            continue
        if re.match(r"^#\s+", s):
            seen_title = True
            got = flush()
            if got:
                return _trim(got, limit)
            continue
        # skip non-paragraph blocks
        if (re.match(r"^#{2,}\s", s) or s.startswith((">", "|", "<", "---", "***", "===", "[![", "[!["))
                or re.match(r"^[-*+]\s", s) or re.match(r"^\d+[.)]\s", s)
                or re.match(r"^\[[^\]]+\]:", s)):
            got = flush()
            if got:
                return _trim(got, limit)
            continue
        if s.startswith("!["):
            continue
        para.append(s)
    got = flush()
    return _trim(got, limit) if got else ""


def _trim(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    sp = cut.rfind(" ")
    if sp > limit * 0.6:
        cut = cut[:sp]
    return cut.rstrip(" ,;:.-—") + "…"


def _safe_file(docs_dir: Path, slug: str) -> Path:
    if not isinstance(slug, str) or not slug or not SLUG_RE.match(slug):
        raise DocError("Invalid document name", 400)
    if slug in (".", "..") or ".." in slug:
        raise DocError("Invalid document name", 400)
    if slug.lower().endswith(".md"):
        raise DocError("Invalid document name", 400)
    root = Path(docs_dir).resolve()
    candidate = root / f"{slug}.md"
    if candidate.is_symlink():
        raise DocError("Document not found", 404)
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise DocError("Document not found", 404)
    if resolved.parent != root or resolved.name != f"{slug}.md":
        raise DocError("Document not found", 404)
    if not resolved.is_file() or resolved.suffix.lower() != ".md":
        raise DocError("Document not found", 404)
    return resolved


def _read(path: Path) -> str:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_DOC_BYTES + 1)
    if len(raw) > MAX_DOC_BYTES:
        raw = raw[:MAX_DOC_BYTES]
    return raw.decode("utf-8", errors="replace")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def list_docs(docs_dir: Optional[Path] = None) -> List[dict]:
    root = Path(docs_dir or default_docs_dir())
    out: List[dict] = []
    if not root.is_dir():
        return out
    resolved_root = root.resolve()
    try:
        entries = sorted(os.scandir(resolved_root), key=lambda e: e.name.lower())
    except OSError:
        return out
    for entry in entries:
        name = entry.name
        if not name.endswith(".md") or name.startswith("."):
            continue
        slug = name[:-3]
        if not SLUG_RE.match(slug) or ".." in slug:
            continue
        try:
            path = _safe_file(resolved_root, slug)
            st = path.stat()
            text = _read(path)
        except (DocError, OSError):
            continue
        out.append({
            "slug": slug,
            "title": extract_title(text, slug),
            "summary": extract_summary(text),
            "category": categorize(slug),
            "size": st.st_size,
            "updated": _iso(st.st_mtime),
        })
    order = {c: i for i, c in enumerate(CATEGORIES)}
    out.sort(key=lambda d: (order.get(d["category"], 99), d["title"].lower()))
    return out


def get_doc(slug: str, docs_dir: Optional[Path] = None) -> dict:
    root = Path(docs_dir or default_docs_dir())
    path = _safe_file(root, slug)
    try:
        text = _read(path)
        st = path.stat()
    except OSError:
        raise DocError("Document not found", 404)
    return {
        "slug": slug,
        "title": extract_title(text, slug),
        "category": categorize(slug),
        "markdown": text,
        "size": st.st_size,
        "updated": _iso(st.st_mtime),
    }
