#!/usr/bin/env python3
"""
meshtastic_firmware.py — update the firmware of the Meshtastic node on
Ragnar's USB port, and put a node back from its backup.

ESP32 boards only (ESP32, -S2, -S3, -C3, -C6), flashed with esptool the way
Meshtastic's own device-update.sh does: only the app image is written, at
the app0 partition, so the node keeps its settings, channels and keys.

  1. The newest Meshtastic release that is not an alpha, draft or revoked
     (the GitHub API), and its warnings.
  2. The build for the node: the one the node says it runs (pio_env), never a
     guess, checked against its hardware model. Files come one by one from
     meshtastic.github.io (what the web flasher uses: ~2 MB, not the 243 MB
     release zip) and are checked against the release manifest's MD5.
  3. Before writing: the node's settings and keys (the CLI's --export-config
     YAML) and a full flash image, kept per board in data/meshtastic_firmware/
     (0700; they hold the node's private key). The port is reserved in
     serial_claims so GPS / CYD / wardriving probes stay off it, and no
     process may hold it when esptool starts.
  4. esptool checks the chip and reads the partition table; both must match
     what the release expects, or nothing is written.
  5. After writing: the node is reconnected and must report the new version,
     with the same region, preset and channels.

Restore writes the full image back (same board, by MAC), settings included.
"""
import hashlib
import importlib.util
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import meshtastic_node as mn

logger = logging.getLogger(__name__)

RELEASES_API = "https://api.github.com/repos/meshtastic/firmware/releases?per_page=20"
FILES_BASE = "https://raw.githubusercontent.com/meshtastic/meshtastic.github.io/master/firmware-%s/%s"
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "meshtastic_firmware")
CLAIM_OWNER = "meshtastic-firmware"
CHECK_TTL = 6 * 3600          # how long a release check stays fresh
KEEP_BACKUPS = 2              # per board
ESP_MCUS = ("esp32", "esp32s2", "esp32s3", "esp32c3", "esp32c6")
HTTP_TIMEOUT = 20
PORT_WAIT = 15                # s for every other holder to let go of the port

STAGES = {
    "download": "Downloading the firmware",
    "tool": "Installing esptool",
    "settings": "Saving the node's settings and keys",
    "release": "Taking the USB port",
    "layout": "Checking the board and its flash layout",
    "backup": "Backing up the whole flash",
    "flash": "Writing the firmware",
    "reconnect": "Waiting for the node to start",
    "verify": "Checking the node",
}
UPDATE_STAGES = ("download", "tool", "settings", "release", "layout", "backup", "flash", "reconnect", "verify")
RESTORE_STAGES = ("tool", "release", "layout", "flash", "reconnect", "verify")


# --------------------------------------------------------------------------
# Pure helpers
# --------------------------------------------------------------------------

def parse_version(v):
    """(major, minor, patch) from '2.8.4.f14ced3' or 'v2.8.4', else None."""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else None


def is_newer(latest, current):
    """Pure: should `latest` be offered to a node on `current`? A higher
    version, or the same one rebuilt (a re-release of a revoked build)."""
    a, b = parse_version(latest), parse_version(current)
    if not a:
        return False
    if not b:
        return True
    return a > b or (a == b and str(latest) != str(current).lstrip("v"))


def _plain(md):
    md = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", md)        # [text](url) -> text
    md = re.sub(r"\s*\((?:#\d+(?:,\s*)?)+\)", "", md)         # (#12345, #12346)
    return md.replace("**", "").replace("__", "").replace("`", "").rstrip()


_ALERT = re.compile(r"^>\s*\[!(WARNING|CAUTION|IMPORTANT)\]\s*$", re.I)


def release_warnings(body, limit=6):
    """Pure: the GitHub alert blocks (> [!WARNING] / CAUTION / IMPORTANT) of a
    release's notes, as plain text: [{kind, text}]."""
    blocks, cur = [], None
    for line in (body or "").splitlines():
        m = _ALERT.match(line.strip())
        if m:
            cur = {"kind": m.group(1).lower(), "lines": []}
            blocks.append(cur)
        elif cur is not None and line.startswith(">"):
            cur["lines"].append(_plain(line[1:].strip()))
        else:
            cur = None
    out = []
    for b in blocks[:limit]:
        text = re.sub(r"\n{3,}", "\n\n", "\n".join(b["lines"])).strip()
        if text:
            out.append({"kind": b["kind"], "text": text[:2000]})
    return out


def pick_release(releases):
    """Pure: the newest release to offer — not a draft, not an alpha
    (prerelease), not revoked — as {version, published, url, warnings}."""
    for r in releases or []:
        if not isinstance(r, dict) or r.get("draft") or r.get("prerelease"):
            continue
        if "revoked" in (r.get("name") or "").lower():
            continue
        m = re.fullmatch(r"v(\d+\.\d+\.\d+\.[0-9a-f]+)", r.get("tag_name") or "")
        if not m:
            continue
        return {"version": m.group(1), "published": r.get("published_at"),
                "url": r.get("html_url"), "name": r.get("name"),
                "warnings": release_warnings(r.get("body"))}
    return None


def parse_partitions(blob):
    """Pure: the ESP32 partition table at 0x8000 -> [{name, type, subtype, offset, size}]."""
    out = []
    for i in range(0, len(blob or b"") - 31, 32):
        e = blob[i:i + 32]
        if e[:2] != b"\xaa\x50":
            break
        kind, sub, off, size = struct.unpack("<BBII", e[2:12])
        out.append({"name": e[12:28].split(b"\0")[0].decode("ascii", "replace"),
                    "type": kind, "subtype": sub, "offset": off, "size": size})
    return out


def manifest_parts(manifest):
    """Pure: the partition table a release manifest (.mt.json) expects."""
    out = []
    for p in (manifest or {}).get("part") or []:
        try:
            out.append({"name": p["name"], "offset": int(str(p["offset"]), 0), "size": int(str(p["size"]), 0)})
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _mcu(manifest):
    return str((manifest or {}).get("mcu") or (manifest or {}).get("architecture") or "").lower().replace("-", "")


def chip_family(text):
    """Pure: 'esp32s3' (etc.) from esptool's output, or None."""
    m = re.search(r"(?:Chip type:|Chip is|Detecting chip type\.\.\.)\s*(ESP32(?:-[A-Z0-9]+)?)", text or "")
    if not m:
        return None
    v = m.group(1).upper()[6:]
    return "esp32" + v.lower() if v in ("S2", "S3", "C2", "C3", "C5", "C6", "H2", "P4") else "esp32"


def flash_size(text):
    """Pure: bytes from esptool's 'Detected flash size: 16MB', or None."""
    m = re.search(r"(?:Detected flash size|Flash size):\s*(\d+)\s*MB", text or "")
    return int(m.group(1)) * 1024 * 1024 if m else None


def chip_mac(text):
    m = re.search(r"MAC:\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", text or "")
    return m.group(1).lower() if m else None


def plan_update(manifest, node, partitions=None):
    """Pure: {ok, file, md5, bytes, offset, mcu, dfu} — the app image to write
    and where — or {ok: False, reason}. `partitions` is the table read off the
    board; until it has been read only the release and the node are checked."""
    if not manifest:
        return {"ok": False, "reason": "No release manifest for this board."}
    mcu = _mcu(manifest)
    if mcu not in ESP_MCUS:
        return {"ok": False, "reason": "Ragnar updates ESP32 boards; this one is %s." % (mcu or "another kind")}
    want_env = (node or {}).get("pio_env")
    if not want_env or manifest.get("platformioTarget") != want_env:
        return {"ok": False, "reason": "The release's build (%s) is not the one the node runs (%s)."
                % (manifest.get("platformioTarget"), want_env or "unknown")}
    slug, hw = manifest.get("hwModelSlug"), (node or {}).get("hw_model")
    if slug and hw and slug != hw:
        return {"ok": False, "reason": "The build is for %s but the node says it is %s." % (slug, hw)}
    app = next((f for f in manifest.get("files") or [] if f.get("part_name") == "app0"), None)
    parts = {p["name"]: p for p in manifest_parts(manifest)}
    if not app or not app.get("name") or not app.get("md5") or "app0" not in parts:
        return {"ok": False, "reason": "The release has no update image for this board."}
    if int(app.get("bytes") or 0) > parts["app0"]["size"]:
        return {"ok": False, "reason": "The update image is larger than the board's app partition."}
    if partitions is not None:
        have = {p["name"]: (p["offset"], p["size"]) for p in partitions}
        want = {n: (p["offset"], p["size"]) for n, p in parts.items()}
        if have != want:
            return {"ok": False, "reason": "The board's flash layout is not the one this release expects. "
                                           "It needs a full install, which erases the node's settings; "
                                           "Ragnar leaves that to the Meshtastic flasher."}
    return {"ok": True, "file": app["name"], "md5": app["md5"].lower(), "bytes": int(app.get("bytes") or 0),
            "offset": parts["app0"]["offset"], "mcu": mcu, "dfu": bool(manifest.get("requiresDfu"))}


def node_support(ident):
    """Pure: (supported, reason) for the node on the link, before any release
    is looked at."""
    if not ident:
        return False, "Connect the node first."
    if ident.get("owner") not in (None, "user"):
        return False, "A drive is using the node."
    if ident.get("host"):
        host = str(ident["host"]).split(":")[0]
        if host in ("127.0.0.1", "localhost", "::1"):
            return False, "This node is meshtasticd on Ragnar; it is updated with its package, not flashed."
        return False, "Ragnar updates a node on its USB port; this one is reached over the network."
    if not ident.get("port"):
        return False, "The node is not on a USB port."
    if not ident.get("pio_env"):
        return False, "The node does not say which build it runs, so Ragnar can't pick its firmware."
    return True, None


# --------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------

_lock = threading.Lock()
_check = {"at": 0.0, "checking": False, "error": None, "latest": None, "manifest": None, "env": None}
_job = None                     # dict while an update / restore has run since start-up
_last_ident = None              # the node as it was last seen connected


def _stamp_ident():
    global _last_ident
    ident = mn.link().firmware_identity()
    if ident:
        with _lock:
            _last_ident = dict(ident)
    return ident


def _http(url, accept=None):
    req = urllib.request.Request(url, headers={"User-Agent": "Ragnar-firmware-check",
                                               "Accept": accept or "*/*"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
        return r.read()


def _fetch_manifest(version, env):
    name = "firmware-%s-%s.mt.json" % (env, version)
    try:
        return json.loads(_http(FILES_BASE % (version, name)).decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def _run_check(env):
    try:
        rel = pick_release(json.loads(_http(RELEASES_API, "application/vnd.github+json").decode("utf-8")))
        manifest = _fetch_manifest(rel["version"], env) if rel and env else None
        with _lock:
            _check.update(at=time.time(), error=None, latest=rel, manifest=manifest, env=env)
    except Exception as exc:
        with _lock:
            _check.update(at=time.time(), error="Could not check for firmware: %s" % _short(exc))
    finally:
        with _lock:
            _check["checking"] = False


def _short(exc):
    text = str(getattr(exc, "reason", None) or exc)
    return text if len(text) < 160 else text[:157] + "..."


def check_async(refresh=False, ident=None):
    """Start a release check in the background when due (or asked)."""
    env = (ident or {}).get("pio_env")
    with _lock:
        stale = time.time() - _check["at"] > CHECK_TTL or env != _check.get("env")
        if _check["checking"] or not (refresh or stale):
            return False
        _check["checking"] = True
    threading.Thread(target=_run_check, args=(env,), name="mesh-fw-check", daemon=True).start()
    return True


def have_esptool():
    return _esptool_base() is not None


def status(refresh=False):
    """Everything the app's Firmware card shows."""
    ident = _stamp_ident()
    ok, reason = node_support(ident)
    if ok:
        check_async(refresh=refresh, ident=ident)
    with _lock:
        chk = dict(_check)
        job = dict(_job) if _job else None
    latest = chk.get("latest")
    node = None
    if ident:
        node = {"firmware": ident.get("firmware"), "pio_env": ident.get("pio_env"),
                "hw_model": ident.get("hw_model"), "port": ident.get("port"),
                "supported": ok, "reason": reason}
    offer = None
    if ok and latest and chk.get("env") == ident.get("pio_env"):
        plan = plan_update(chk.get("manifest"), ident)
        newer = is_newer(latest["version"], ident.get("firmware"))
        offer = dict(latest, newer=newer, supported=plan["ok"], reason=plan.get("reason"),
                     bytes=plan.get("bytes"))
        if not chk.get("manifest"):
            offer["reason"] = "No %s build of %s." % (ident.get("pio_env"), latest["version"])
    return {"ok": True, "node": node, "latest": offer, "checking": chk.get("checking"),
            "checked_at": chk.get("at") or None, "error": chk.get("error") if ok else None,
            "esptool": have_esptool(), "job": job, "restore": restore_info(ident)}


# --------------------------------------------------------------------------
# Backups
# --------------------------------------------------------------------------

def _private_dir(path):
    """``path`` and every folder between it and DATA_DIR, DATA_DIR included:
    0700 (makedirs' mode is cut by the umask, and only applies to the leaf)."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    top = os.path.abspath(DATA_DIR)
    d = os.path.abspath(path)
    while True:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        if d == top or not d.startswith(top + os.sep):
            break
        d = os.path.dirname(d)
    return path


def _write_private(path, data):
    mode = "wb" if isinstance(data, (bytes, bytearray)) else "w"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, mode) as fh:
        fh.write(data)


def backups(mac=None):
    """Backups on disk, newest first: [{dir, meta}]; only one board's with `mac`."""
    root = os.path.join(DATA_DIR, "backups")
    out = []
    try:
        boards = [mac.replace(":", "")] if mac else os.listdir(root)
    except OSError:
        return []
    for b in boards:
        bdir = os.path.join(root, b)
        try:
            names = os.listdir(bdir)
        except OSError:
            continue
        for n in names:
            try:
                with open(os.path.join(bdir, n, "meta.json"), encoding="utf-8") as fh:
                    meta = json.load(fh)
            except (OSError, ValueError):
                continue
            if os.path.exists(os.path.join(bdir, n, "flash.bin")):
                out.append({"dir": os.path.join(bdir, n), "meta": meta})
    out.sort(key=lambda b: b["meta"].get("taken") or 0, reverse=True)
    return out


def _backup_for(ident):
    """The newest full backup of the board the node (or the last one seen) is.
    With neither (a node that no longer starts, after a restart of Ragnar):
    the newest backup of a board that is on USB now."""
    usb = (ident or {}).get("usb") or {}
    if not ident:
        present = mn._all_identities()
        return next((b for b in backups() if b["meta"].get("usb")
                     and mn.match_identity(b["meta"]["usb"], present)), None)
    for b in backups():
        m = b["meta"]
        if usb and m.get("usb") and all(m["usb"].get(k) == usb.get(k) for k in ("vid", "pid", "serial")) \
                and usb.get("serial"):
            return b
        if not usb.get("serial") and m.get("pio_env") == (ident or {}).get("pio_env"):
            return b
    return None


def restore_info(ident=None):
    with _lock:
        ident = ident or _last_ident
    b = _backup_for(ident)
    if not b:
        return None
    m = b["meta"]
    return {"firmware": m.get("firmware"), "taken": m.get("taken"), "bytes": m.get("bytes")}


def _prune(mac):
    for old in backups(mac)[KEEP_BACKUPS:]:
        shutil.rmtree(old["dir"], ignore_errors=True)


# --------------------------------------------------------------------------
# esptool, the port
# --------------------------------------------------------------------------

_esptool_dash = None


def _esptool_base():
    if importlib.util.find_spec("esptool") is not None:
        return [sys.executable or "python3", "-m", "esptool"]
    exe = shutil.which("esptool") or shutil.which("esptool.py")
    return [exe] if exe else None


def _cmd(name):
    """esptool 5 spells its commands read-flash; older ones read_flash."""
    global _esptool_dash
    if _esptool_dash is None:
        base = _esptool_base() or ["esptool"]
        try:
            out = subprocess.run(base + ["-h"], capture_output=True, text=True, timeout=60).stdout
        except Exception:
            out = ""
        _esptool_dash = "write-flash" in out
    return name.replace("_", "-") if _esptool_dash else name


def install_esptool():
    pip, note = mn._pip_command()
    if pip is None:
        return False, "pip is missing: sudo apt install python3-pip"
    ok, out = mn._pip_install(pip, "esptool")
    importlib.invalidate_caches()
    if ok and have_esptool():
        return True, None
    return False, ("Ragnar can't reach pypi.org to install esptool" if mn.pip_offline(out)
                   else "pip could not install esptool: " + mn.pip_failure_summary(out))


def run_esptool(args, port, baud, on_progress=None, timeout=900):  # pragma: no cover - hardware path
    """Run esptool; -> (returncode, output). Progress percentages go to on_progress."""
    argv = (_esptool_base() or ["esptool"]) + ["--port", port, "--baud", str(baud)] + args
    logger.info("[mesh-fw] %s", " ".join(argv))
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out, buf, end = [], b"", time.time() + timeout
    while True:
        if time.time() > end:
            proc.kill()
            out.append("\nERROR: esptool did not finish in %d s" % timeout)
            break
        chunk = proc.stdout.read1(256) if hasattr(proc.stdout, "read1") else proc.stdout.read(256)
        if not chunk:
            break
        buf += chunk
        text = buf.decode("utf-8", "replace")
        if on_progress:
            pcts = re.findall(r"(\d{1,3}(?:\.\d+)?)\s?%", text[-120:])
            if pcts:
                on_progress(min(float(pcts[-1]), 100.0) / 100.0)
        if len(buf) > 65536:
            out.append(text)
            buf = b""
    proc.wait(timeout=30)
    out.append(buf.decode("utf-8", "replace"))
    return proc.returncode, "".join(out)


def port_holders(port):
    """[(pid, name)] of every process with `port` open (Ragnar runs as root)."""
    real = os.path.realpath(port)
    out = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        fd_dir = "/proc/%s/fd" % pid
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                if os.path.realpath(os.path.join(fd_dir, fd)) == real:
                    try:
                        with open("/proc/%s/comm" % pid) as fh:
                            name = fh.read().strip()
                    except OSError:
                        name = "?"
                    out.append((int(pid), name))
                    break
            except OSError:
                continue
    return out


def _find_port(usb, fallback):
    port = mn.match_identity(usb, mn._all_identities()) if usb else None
    if port:
        return port
    return fallback if fallback and os.path.exists(fallback) else None


def _baud(usb):
    # Native USB (Espressif 303A) ignores the baud rate; a USB-UART bridge
    # (CP210x, CH340, CH9102) reads a 4-16 MB flash far faster at 460800.
    return 115200 if (usb or {}).get("vid") == 0x303A else 460800


# --------------------------------------------------------------------------
# The job
# --------------------------------------------------------------------------

class JobError(Exception):
    pass


def _set(**kw):
    with _lock:
        if _job is not None:
            _job.update(kw)


def _stage(name, progress=0.0):
    _set(stage=name, message=STAGES[name], progress=progress)


def _progress(p):
    _set(progress=round(p, 3))


def job_status():
    with _lock:
        return dict(_job) if _job else None


def _begin(action, stages, **kw):
    global _job
    with _lock:
        if _job and _job.get("state") == "running":
            return False
        _job = {"state": "running", "action": action, "stages": list(stages), "stage": None,
                "message": None, "progress": 0.0, "error": None, "notes": [],
                "started": time.time(), "finished": None, "restore": False}
        _job.update(kw)
        return True


def start_update(version=None, confirm=False):
    """POST /api/net/mesh/firmware/update {version, confirm: true}."""
    if not confirm:
        return {"ok": False, "error": "confirm must be true"}
    ident = _stamp_ident()
    ok, reason = node_support(ident)
    if not ok:
        return {"ok": False, "error": reason}
    with _lock:
        chk = dict(_check)
    latest = chk.get("latest")
    if not latest or chk.get("env") != ident.get("pio_env") or not chk.get("manifest"):
        return {"ok": False, "error": "Check for firmware first."}
    if version and version != latest["version"]:
        return {"ok": False, "error": "%s is not the release on offer (%s)." % (version, latest["version"])}
    if not is_newer(latest["version"], ident.get("firmware")):
        return {"ok": False, "error": "The node already runs %s." % ident.get("firmware")}
    plan = plan_update(chk["manifest"], ident)
    if not plan["ok"]:
        return {"ok": False, "error": plan["reason"]}
    if not _begin("update", UPDATE_STAGES, **{"from": ident.get("firmware"), "to": latest["version"]}):
        return {"ok": False, "error": "An update is already running."}
    threading.Thread(target=_run, args=(_do_update, ident, latest["version"], chk["manifest"]),
                     name="mesh-fw-update", daemon=True).start()
    return {"ok": True, "job": job_status()}


def start_restore(confirm=False):
    """POST /api/net/mesh/firmware/restore {confirm: true}: the newest full
    backup of this board goes back on it, settings included."""
    if not confirm:
        return {"ok": False, "error": "confirm must be true"}
    ident = _stamp_ident()
    with _lock:
        last = dict(_last_ident) if _last_ident else None
    who = ident or last
    if ident:
        ok, reason = node_support(ident)
        if not ok and not reason.startswith("The node does not say"):
            return {"ok": False, "error": reason}
    b = _backup_for(who)
    if not b:
        return {"ok": False, "error": "There is no backup of this node on Ragnar."}
    if not _begin("restore", RESTORE_STAGES, **{"from": (ident or {}).get("firmware"), "to": b["meta"].get("firmware")}):
        return {"ok": False, "error": "An update is already running."}
    threading.Thread(target=_run, args=(_do_restore, who, b), name="mesh-fw-restore", daemon=True).start()
    return {"ok": True, "job": job_status()}


def _run(fn, *args):
    try:
        fn(*args)
        _set(state="done", finished=time.time(), progress=1.0, message="Done")
    except JobError as exc:
        _set(state="failed", finished=time.time(), error=str(exc))
    except Exception as exc:        # pragma: no cover - a bug, but say so
        logger.exception("[mesh-fw] job failed")
        _set(state="failed", finished=time.time(), error="Unexpected error: %s" % _short(exc))


def _ensure_tool():
    if have_esptool():
        return
    _stage("tool")
    ok, err = install_esptool()
    if not ok:
        raise JobError(err)


class _Port:
    """The node's USB port, taken from the link and from every probe."""

    def __init__(self, ident):
        self.usb, self.port = ident.get("usb"), ident.get("port")
        self.was_connected = bool(mn.link().firmware_identity())
        self.reserved = None

    def take(self):
        import serial_claims
        port = _find_port(self.usb, self.port)
        if not port:
            raise JobError("The node's USB port is gone. Is it plugged in?")
        self.port = port
        serial_claims.reserve(port, CLAIM_OWNER)     # probes skip a reserved port
        self.reserved = port
        mn.link().stop()
        end = time.time() + PORT_WAIT
        while True:
            held = port_holders(port)
            if not held:
                return port
            if time.time() > end:
                raise JobError("%s keeps the node's USB port open (%s)." % (
                    ", ".join("%s (pid %d)" % (n, p) for p, n in held), port))
            time.sleep(0.25)

    def _release(self):
        import serial_claims
        for port in {self.reserved, self.port} - {None}:
            serial_claims.release(port, CLAIM_OWNER)
        self.reserved = None

    def back(self, reconnect=True, wait=90):
        """Give the port back to the link; -> the identity once connected, or None.
        The port stays reserved until the link takes it: a board that was just
        reset comes back as a free port, and a probe would open it."""
        import serial_claims
        end = time.time() + wait
        try:
            if not reconnect:
                return None
            time.sleep(_RESET_SETTLE)
            while time.time() < end:
                port = _find_port(self.usb, self.port)
                if port:
                    self.port = port
                    self._release()
                    res = mn.start(port=port)
                    if res.get("ok") or res.get("connecting"):
                        t = min(end, time.time() + 30)
                        while time.time() < t:
                            ident = mn.link().firmware_identity()
                            if ident:
                                return ident
                            time.sleep(1)
                    if not mn.link().firmware_identity():
                        mn.link().stop()
                        serial_claims.reserve(port, CLAIM_OWNER)
                        self.reserved = port
                time.sleep(3)
            return None
        finally:
            self._release()


_RESET_SETTLE = 3.0     # s for a reset board to leave and come back on USB


def _esptool_ok(rc, out, what):
    if rc != 0:
        tail = [ln for ln in (out or "").strip().splitlines() if ln.strip()][-3:]
        raise JobError("esptool could not %s: %s" % (what, " / ".join(tail) or "exit %s" % rc))


def _board_info(port, baud, mcu=None):
    rc, out = run_esptool([_cmd("flash_id")], port, baud, timeout=120)
    _esptool_ok(rc, out, "talk to the board")
    fam, mac, size = chip_family(out), chip_mac(out), flash_size(out)
    if mcu and fam != mcu:
        raise JobError("The board is an %s, but this firmware is for %s." % (fam or "unknown chip", mcu))
    return {"chip": fam, "mac": mac, "flash": size}


def _read_partitions(port, baud, tmpdir):
    path = os.path.join(tmpdir, "partitions.bin")
    rc, out = run_esptool([_cmd("read_flash"), "0x8000", "0xc00", path], port, baud, timeout=120)
    _esptool_ok(rc, out, "read the partition table")
    with open(path, "rb") as fh:
        return parse_partitions(fh.read())


def _do_update(ident, version, manifest):
    _stage("download")
    plan = plan_update(manifest, ident)
    if not plan["ok"]:
        raise JobError(plan["reason"])
    cache = _private_dir(os.path.join(DATA_DIR, "cache"))
    image = os.path.join(cache, plan["file"])
    data = None
    if os.path.exists(image):
        with open(image, "rb") as fh:
            data = fh.read()
        if hashlib.md5(data).hexdigest() != plan["md5"]:
            data = None
    if data is None:
        try:
            data = _http(FILES_BASE % (version, plan["file"]))
        except Exception as exc:
            raise JobError("Could not download %s: %s" % (plan["file"], _short(exc)))
        if len(data) != plan["bytes"] or hashlib.md5(data).hexdigest() != plan["md5"]:
            raise JobError("The download of %s does not match the release (size or MD5)." % plan["file"])
        _write_private(image, data)

    _ensure_tool()

    _stage("settings")
    settings = mn.link().export_settings()
    before = mn.link().settings_fingerprint()
    notes = []
    if not settings:
        notes.append("The settings could not be exported as YAML; the full flash backup holds them.")

    _stage("release")
    port = _Port(ident)
    flashed = False
    try:
        p = port.take()
        baud = _baud(ident.get("usb"))
        _stage("layout")
        board = _board_info(p, baud, plan["mcu"])
        tmp = _private_dir(os.path.join(DATA_DIR, "tmp"))
        parts = _read_partitions(p, baud, tmp)
        plan = plan_update(manifest, ident, parts)
        if not plan["ok"]:
            raise JobError(plan["reason"])
        if not board.get("flash") or not board.get("mac"):
            raise JobError("esptool did not report the board's flash size and MAC.")

        _stage("backup")
        bdir = _private_dir(os.path.join(DATA_DIR, "backups", board["mac"].replace(":", ""),
                                         time.strftime("%Y%m%d-%H%M%S") + "-" + (ident.get("firmware") or "unknown")))
        flash_bin = os.path.join(bdir, "flash.bin")
        rc, out = run_esptool([_cmd("read_flash"), "0", str(board["flash"]), flash_bin], p, baud,
                              on_progress=_progress, timeout=1800)
        _esptool_ok(rc, out, "back up the flash")
        if not os.path.exists(flash_bin) or os.path.getsize(flash_bin) != board["flash"]:
            raise JobError("The flash backup is incomplete; nothing was written.")
        os.chmod(flash_bin, 0o600)
        with open(flash_bin, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        if settings:
            _write_private(os.path.join(bdir, "settings.yaml"), settings)
        _write_private(os.path.join(bdir, "meta.json"), json.dumps({
            "taken": time.time(), "firmware": ident.get("firmware"), "pio_env": ident.get("pio_env"),
            "hw_model": ident.get("hw_model"), "mac": board["mac"], "chip": board["chip"],
            "bytes": board["flash"], "sha256": sha, "usb": ident.get("usb"), "settings": before}, indent=1))
        _prune(board["mac"])

        _stage("flash")
        _set(restore=True)
        flashed = True
        rc, out = run_esptool([_cmd("write_flash"), hex(plan["offset"]), image], p, baud,
                              on_progress=_progress, timeout=900)
        _esptool_ok(rc, out, "write the firmware")
        if "Hash of data verified" not in out:
            raise JobError("esptool wrote the firmware but did not verify it.")
    finally:
        _stage("reconnect")
        try:
            after = port.back(reconnect=port.was_connected or flashed)
        except Exception:               # pragma: no cover - never hide the real error
            logger.exception("[mesh-fw] reconnect failed")
            after = None

    _verify(after, version, before, notes)


def _verify(after, version, before, notes):
    _stage("verify")
    if not after:
        raise JobError("The firmware was written, but the node did not come back within 90 s. "
                       "It may still be starting; if it does not, restore the backup.")
    if parse_version(after.get("firmware")) != parse_version(version) or \
            str(after.get("firmware")) != str(version):
        raise JobError("The node came back on %s, not %s." % (after.get("firmware"), version))
    now = mn.link().settings_fingerprint()
    notes = list(notes)
    if before and now and before != now:
        changed = [k for k in ("region", "preset", "use_preset", "channels") if before.get(k) != now.get(k)]
        notes.append("Changed by the update: %s." % ", ".join(changed))
    if after.get("my_num") is not None:
        notes.append("Node number now !%08x." % after["my_num"])
    _set(notes=notes)


def _do_restore(who, backup):
    meta = backup["meta"]
    flash_bin = os.path.join(backup["dir"], "flash.bin")
    with open(flash_bin, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != meta.get("sha256"):
            raise JobError("The backup file is damaged (checksum); nothing was written.")
    _ensure_tool()
    _stage("release")
    ident = dict(who or {})
    ident.setdefault("usb", meta.get("usb"))
    port = _Port(ident)
    flashed = False
    try:
        p = port.take()
        baud = _baud(ident.get("usb") or meta.get("usb"))
        _stage("layout")
        board = _board_info(p, baud)
        if board.get("mac") != meta.get("mac"):
            raise JobError("This board (%s) is not the one the backup came from (%s)." % (board.get("mac"), meta.get("mac")))
        if board.get("flash") != meta.get("bytes"):
            raise JobError("The board's flash size does not match the backup.")
        _stage("flash")
        flashed = True
        rc, out = run_esptool([_cmd("write_flash"), "0x0", flash_bin], p, baud, on_progress=_progress, timeout=1800)
        _esptool_ok(rc, out, "write the backup")
        if "Hash of data verified" not in out:
            raise JobError("esptool wrote the backup but did not verify it.")
    finally:
        _stage("reconnect")
        try:
            after = port.back(reconnect=True)
        except Exception:               # pragma: no cover
            logger.exception("[mesh-fw] reconnect failed")
            after = None
    _verify(after, meta.get("firmware"), meta.get("settings"), [])
