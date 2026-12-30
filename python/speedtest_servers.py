#!/usr/bin/env python3
"""Speed test servers: the list speedtest.net's own page uses, and the saved pick.

speedtest-cli reads an old, fixed list. It can hold as few as 10 servers in one
city a thousand kilometres away, and `--server <id>` only finds those. This list
is searchable by city or provider and sorted by distance.

The list is not a documented service, and it refuses clients that ask too often.
So answers are kept on disk, a refusal is respected for a while, and an old list
is better than none. Standard library only.

    python3 speedtest_servers.py [city or provider]
"""

import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

URL = "https://www.speedtest.net/api/js/servers"
CACHE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "data", "speedtest_servers.json")
NEAR_TTL = 6 * 3600          # a Pi moves: "nearest" has to be asked again
SEARCH_TTL = 7 * 86400
BACKOFF = 15 * 60            # after the list refused us
KEEP_SEARCHES = 40
_lock = threading.Lock()


def clean(raw):
    """One entry of the list -> what Ragnar keeps, or None if unusable."""
    try:
        host = str(raw.get("host") or urllib.parse.urlparse(raw["url"]).netloc)
        if not re.fullmatch(r"[A-Za-z0-9.-]+(:\d{1,5})?", host) or not re.fullmatch(r"\d{1,9}", str(raw["id"])):
            return None
        return {"id": str(raw["id"]), "sponsor": str(raw.get("sponsor") or host)[:80],
                "name": str(raw.get("name") or "")[:80], "country": str(raw.get("country") or "")[:60],
                "cc": str(raw.get("cc") or "")[:4], "lat": str(raw.get("lat") or "0"),
                "lon": str(raw.get("lon") or "0"), "d": float(raw.get("distance") or 0), "host": host,
                # The entry's own "url" answers with a redirect that speedtest-cli
                # does not follow; "host" answers directly.
                "url": "http://%s/speedtest/upload.php" % host}
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def _load():
    try:
        with open(CACHE, encoding="utf-8") as fh:
            c = json.load(fh)
        if isinstance(c, dict) and isinstance(c.get("lists", {}), dict):
            c.setdefault("lists", {})
            return c
    except (OSError, ValueError):
        pass
    return {"lists": {}}


def _save(c):
    try:
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        tmp = CACHE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(c, fh)
        os.replace(tmp, CACHE)
    except OSError:
        pass


def _fetch(search):
    q = {"engine": "js", "https_functional": "true", "limit": "60" if search else "30"}
    if search:
        q["search"] = search
    req = urllib.request.Request(URL + "?" + urllib.parse.urlencode(q), headers={"User-Agent": "Ragnar"})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.loads(r.read(2_000_000))
    if not isinstance(data, list):
        raise ValueError("unexpected answer")
    found = [s for s in map(clean, data) if s]
    return sorted(found, key=lambda s: s["d"])


def servers(search="", now=None):
    """{"servers": [...], "error": text or None, "stale": bool} for a city or
    provider; the nearest ones without a search."""
    key = " ".join((search or "").lower().split())[:60]
    now = time.time() if now is None else now
    with _lock:
        c = _load()
        have = c["lists"].get(key)
        age = now - have["at"] if have else None
        if have and 0 <= age < (SEARCH_TTL if key else NEAR_TTL):
            return {"servers": have["servers"], "error": None, "stale": False}
        error = "speedtest.net is refusing more requests for now; try again in a while."
        if not 0 < c.get("blocked_until", 0) - now <= BACKOFF:
            try:
                found = _fetch(key)
                c["lists"][key] = {"at": now, "servers": found}
                old = sorted((k for k in c["lists"] if k), key=lambda k: c["lists"][k]["at"])
                for k in old[:-KEEP_SEARCHES]:
                    del c["lists"][k]
                c.pop("blocked_until", None)
                _save(c)
                return {"servers": found, "error": None, "stale": False}
            except urllib.error.HTTPError as e:
                if e.code in (403, 429):
                    c["blocked_until"] = now + BACKOFF
                    _save(c)
                else:
                    error = "speedtest.net's server list answered with an error (%s)." % e.code
            except (OSError, ValueError):
                error = "Could not get the server list from speedtest.net."
        return {"servers": have["servers"] if have else [], "error": error, "stale": bool(have)}


def choice():
    """The saved server, or None for automatic."""
    c = _load().get("choice")
    return c if isinstance(c, dict) and clean(dict(c, distance=c.get("d"))) else None


def save_choice(server):
    with _lock:
        c = _load()
        if c.get("choice") == server:
            return
        c.pop("choice", None)
        if server:
            c["choice"] = server
        _save(c)


def find(server_id):
    """A server by id, among everything listed so far."""
    c = _load()
    pick = c.get("choice")
    for s in ([pick] if isinstance(pick, dict) else []) + [
            s for entry in c["lists"].values() for s in entry["servers"]]:
        if s["id"] == str(server_id):
            return s
    return None


if __name__ == "__main__":
    res = servers(" ".join(sys.argv[1:]))
    for s in res["servers"]:
        print("%6s  %-34s %s, %s  (%d km)" % (s["id"], s["sponsor"][:34], s["name"], s["country"], s["d"]))
    if res["error"]:
        sys.exit(res["error"])
