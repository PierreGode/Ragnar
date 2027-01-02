"""A glance at this unit: the small summary a phone shows without opening the app.

The iOS widgets (Home Screen, Lock Screen, Today View, StandBy) and the app's
background check read ``GET /api/glance``. It is one small JSON answer, cheap to
build, so a widget's few seconds of network time are enough. Everything comes
from numbers Ragnar already holds; a section whose source fails is left out
rather than failing the whole answer.

Widgets run outside the app, without its login session, so the app asks once
(while logged in) for a **glance token**: ``POST /api/glance/token``. The token
grants ``GET /api/glance`` and nothing else (checked in ``check_authentication``).
Ragnar keeps only each token's SHA-256, in ``data/glance_tokens.json``.
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time

VERSION = 1
SEVERITIES = ("critical", "high", "medium", "low", "info")
RECENT_ALERTS = 6            # newest alerts of medium or worse
RECENT_MESSAGES = 30         # newest received text messages...
MESSAGE_WINDOW = 48 * 3600   # ...of the last two days
MAX_TOKENS = 10
TEXT_MAX = 160


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _short(text, n=TEXT_MAX):
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _rank(sev):
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


# ---- sections ---------------------------------------------------------------------

def alerts_section(recent, summary):
    """Counts by severity and the newest alerts of medium or worse.

    ``recent`` is Watchtower's ring (newest first, as ``recent()`` gives it);
    ``summary`` its summary (``by_severity``, ``total``, ``worst``, ``newest_ts``)."""
    summary = summary or {}
    by = summary.get("by_severity") or {}
    picked = []
    for a in recent or []:
        sev = a.get("severity")
        if _rank(sev) > _rank("medium"):
            continue
        picked.append({
            "key": str(a.get("key") or ""),
            "ts": _num(a.get("ts")),
            "severity": sev,
            "title": _short(a.get("title") or a.get("message") or a.get("label") or "Alert"),
            "where": _short(a.get("src") or a.get("entity") or a.get("target") or "", 60),
            "source": _short(a.get("label") or a.get("source") or "", 40),
        })
    picked.sort(key=lambda a: -(a["ts"] or 0))
    return {
        "total": _int(summary.get("total")),
        "critical": _int(by.get("critical")),
        "high": _int(by.get("high")),
        "medium": _int(by.get("medium")),
        "worst": summary.get("worst") if summary.get("worst") in SEVERITIES else None,
        "newest_ts": _num(summary.get("newest_ts")),
        "recent": picked[:RECENT_ALERTS],
    }


def warnings_section(power=None, disk_percent=None, memory_percent=None, temp_c=None,
                     mesh=None, now=None):
    """What is wrong with the unit itself, worst first."""
    out = []
    power = power or {}
    if power.get("level") in ("warning", "critical") and power.get("headline"):
        out.append({"code": "power", "severity": "high" if power["level"] == "critical" else "medium",
                    "text": _short(power["headline"], 80)})
    if isinstance(disk_percent, (int, float)) and disk_percent >= 90:
        out.append({"code": "disk", "severity": "high" if disk_percent >= 97 else "medium",
                    "text": f"Disk {disk_percent:.0f} % full"})
    if isinstance(memory_percent, (int, float)) and memory_percent >= 92:
        out.append({"code": "memory", "severity": "medium", "text": f"Memory {memory_percent:.0f} % used"})
    if isinstance(temp_c, (int, float)) and temp_c >= 75:
        out.append({"code": "temperature", "severity": "high" if temp_c >= 82 else "medium",
                    "text": f"CPU at {temp_c:.0f} °C"})
    if mesh:
        bat = mesh.get("battery")
        if isinstance(bat, (int, float)) and 0 < bat < 20:
            out.append({"code": "lora_battery", "severity": "medium", "text": f"LoRa node battery {bat:.0f} %"})
        if mesh.get("wanted") and not mesh.get("running"):
            out.append({"code": "lora_link", "severity": "medium", "text": "LoRa node not connected"})
    out.sort(key=lambda w: _rank(w["severity"]))
    return out


def conv_key(m, my_id):
    """The app's conversation key for a message: 'ch:<index>' or 'dm:<node id>'
    (meshtastic.ts convKey)."""
    to = m.get("to")
    to = to if isinstance(to, str) else (f"!{to & 0xFFFFFFFF:08x}" if isinstance(to, int) else "")
    if not to or to == "^all" or to == "!ffffffff":
        return f"ch:{m.get('channel') or 0}"
    frm = m.get("from")
    frm = frm if isinstance(frm, str) else (f"!{frm & 0xFFFFFFFF:08x}" if isinstance(frm, int) else "")
    peer = to if (m.get("outbound") or frm == my_id) else frm
    return f"dm:{peer}"


def mesh_section(status, nodes, messages, now, wanted=False):
    """The LoRa node: link, its own battery and channel use, how many nodes it
    heard lately, and the newest text messages it received (for unread counts
    and notifications)."""
    status = status or {}
    nodes = nodes or []
    me = next((n for n in nodes if n.get("is_self")), None)
    my_id = (me or {}).get("id") or ""
    heard = [n.get("last_heard") for n in nodes if not n.get("is_self") and _num(n.get("last_heard"))]
    names = {n.get("id"): (n.get("long_name") or n.get("short_name") or n.get("id")) for n in nodes}
    msgs = []
    for m in messages or []:
        if m.get("outbound") or m.get("emoji") or not m.get("text"):
            continue
        ts = _num(m.get("ts"))
        if ts is None or now - ts > MESSAGE_WINDOW:
            continue
        frm = m.get("from")
        frm = frm if isinstance(frm, str) else (f"!{frm & 0xFFFFFFFF:08x}" if isinstance(frm, int) else "")
        conv = conv_key(m, my_id)
        pid = m.get("id")
        msgs.append({
            # Typed for the phone, which drops the whole answer on one wrong type.
            "id": pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
            "ts": ts,
            "from": frm,
            "from_name": _short(names.get(frm) or frm or "someone", 40),
            "text": _short(m.get("text")),
            "conv": conv,
            "dm": conv.startswith("dm:"),
        })
    msgs.sort(key=lambda m: -m["ts"])
    return {
        "running": bool(status.get("running")),
        "wanted": bool(wanted),
        "name": (me or {}).get("long_name") or (me or {}).get("short_name"),
        "short": (me or {}).get("short_name"),
        "battery": _num((me or {}).get("battery")),
        "channel_util": _num((me or {}).get("channel_utilization")),
        "nodes": len([n for n in nodes if not n.get("is_self")]),
        "heard_1h": sum(1 for t in heard if now - t < 3600),
        "last_heard": _num(status.get("last_packet")),
        "messages": msgs[:RECENT_MESSAGES],
    }


def build(now=None, unit=None, stats=None, alerts=None, warnings=None, mesh=None, drive=None):
    """The whole answer. Each section is a dict already (or None to leave it out)."""
    out = {"v": VERSION, "ts": now if now is not None else time.time()}
    for k, v in (("unit", unit), ("stats", stats), ("alerts", alerts),
                 ("warnings", warnings), ("mesh", mesh), ("drive", drive)):
        if v is not None:
            out[k] = v
    return out


def safe(fn, *a, **kw):
    """Run one section's source; a failure leaves that section out."""
    try:
        return fn(*a, **kw)
    except Exception:
        return None


# ---- tokens ---------------------------------------------------------------------

class TokenStore:
    """Glance tokens: each grants GET /api/glance only. Only the SHA-256 of a
    token is kept; the token itself is shown once, to the app that asked."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()

    @staticmethod
    def _hash(token):
        return hashlib.sha256(str(token).encode()).hexdigest()

    def _load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
            return [t for t in data.get("tokens", []) if isinstance(t, dict) and t.get("hash")]
        except (OSError, ValueError, AttributeError):
            return []

    def _save(self, tokens):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"tokens": tokens}, f)
        os.replace(tmp, self.path)

    def issue(self, label="Phone"):
        token = secrets.token_urlsafe(32)
        entry = {"id": secrets.token_hex(4), "label": _short(label or "Phone", 40),
                 "hash": self._hash(token), "created": time.time(), "used": None}
        with self._lock:
            tokens = self._load()
            tokens.append(entry)
            tokens = tokens[-MAX_TOKENS:]          # the oldest go first
            self._save(tokens)
        return entry["id"], token

    def valid(self, presented):
        if not presented or not isinstance(presented, str) or len(presented) > 200:
            return False
        h = self._hash(presented)
        with self._lock:
            tokens = self._load()
            hit = None
            for t in tokens:
                if hmac.compare_digest(str(t.get("hash")), h):
                    hit = t
            if not hit:
                return False
            # Note when it was last used, at most every 10 minutes.
            if not hit.get("used") or time.time() - hit["used"] > 600:
                hit["used"] = time.time()
                try:
                    self._save(tokens)
                except OSError:
                    pass
            return True

    def list(self):
        with self._lock:
            return [{k: t.get(k) for k in ("id", "label", "created", "used")} for t in self._load()]

    def revoke(self, token_id):
        with self._lock:
            tokens = self._load()
            kept = [t for t in tokens if t.get("id") != token_id]
            if len(kept) == len(tokens):
                return False
            self._save(kept)
            return True


# ---- small readers of the unit's own health ----------------------------------------

def cpu_temp_c(path="/sys/class/thermal/thermal_zone0/temp"):
    try:
        with open(path) as f:
            return int(f.read().strip()) / 1000.0
    except (OSError, ValueError):
        return None


def disk_percent(path="/"):
    import shutil
    u = shutil.disk_usage(path)
    return 100.0 * u.used / u.total if u.total else None


def memory_percent():
    import psutil
    return float(psutil.virtual_memory().percent)
