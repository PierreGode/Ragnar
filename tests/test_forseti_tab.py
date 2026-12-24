"""Network -> Forseti tab: forseti_tab.py (runs the `forseti` command), its routes, and the page in a browser.

The `forseti` command is replaced by a small fake that answers like forseti-rf 0.1.0a5. All BSSIDs here
are locally administered (02:...) test values.
"""

import html
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

import forseti_tab as ft  # noqa: E402

JS = os.path.join(ROOT, "web", "scripts", "forseti_tab.js")
CSS = os.path.join(ROOT, "web", "css", "forseti.css")
A, P, X, D = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"


def synthetic_snapshot(now=None):
    """A snapshot like `forseti snapshot` prints: an enrolled AP, a twin of it on another channel that
    shares its crystal with the attack device's own network, a network with a hostile name, and a
    registered router whose crystal has drifted past the registration (two captures so far, the newest
    beacons not yet drift-corrected). Two verdicts are older than the window: history, not current."""
    now = time.time() if now is None else now

    def radio(bssid, ssid, ch, ppm, enrolled=None, snr=18.0):
        hist = [[now - 86400 + i * 864, ppm + 0.004 * ((i * 7) % 5 - 2), 10] for i in range(100)]
        beacons = [[now - 3600 + c * 180 + b * 0.1, ppm + 0.001 * ((b * 3) % 5 - 2), snr] for c in range(20) for b in range(10)]
        carrier = (2407 + 5 * ch) * 1e6
        return {"bssid": bssid, "ssid": ssid, "channel": ch, "band": "2.4 GHz", "carrier_hz": carrier, "phy": ["dsss"],
                "protected": True, "frames": 1000, "captures": 100, "first_utc": None, "last_utc": None,
                "ppm": ppm, "offset_hz": round(ppm * carrier * 1e-6, 1), "noise_ppb": 1.1, "jitter_ppb": 4.2,
                "spread_ppb": 12.0, "snr_db": snr, "rssi_dbfs": -30.0, "uptime_s": 86400 * 3.0,
                "basis": {"corrected": 1000, "carried": 0, "raw": 0}, "recent_raw": 0,
                "enrolled": enrolled, "history": hist, "beacons": beacons}

    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    enr = lambda ppm: {"name": "home", "ppm": -4.21, "tol_ppm": 0.1, "at": iso, "ssid": "home-ap",  # noqa: E731
                       "delta_ppb": round((ppm + 4.21) * 1000, 1)}
    old = lambda days: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - days * 86400))  # noqa: E731
    drifted = radio(D, "router", 8, 2.0, {"name": "router", "ppm": 2.3, "tol_ppm": 0.1, "at": old(14), "ssid": "router",
                                          "delta_ppb": -300.0})
    drifted.update(frames=20, captures=2, jitter_ppb=None, spread_ppb=None, recent_raw=4,
                   basis={"corrected": 16, "carried": 0, "raw": 4},
                   history=[[now - 300, 2.0, 10], [now - 60, 2.0, 10]], beacons=drifted["beacons"][-20:])
    radios = [radio(P, "pager-own", 1, -9.8004), radio(A, "home-ap", 1, -9.8, enr(-9.8)),
              radio(A, "home-ap", 6, -4.2, enr(-4.2)), radio(X, "<img src=x onerror=alert(1)>", 11, 7.5, snr=6.0), drifted]
    return {"schema": "forseti.snapshot/1", "version": "0.1.0a5", "generated_utc": iso, "db": "/tmp/f.db",
            "window": {"hours": 24, "beacon_minutes": 60, "from_utc": old(1), "to_utc": iso},
            "receiver": {"serial": "abc123", "last_capture_utc": iso, "last_channel": 6, "stale_s": 10.0,
                         "period_s": 25.0, "rotation": [1, 6, 11]},
            "focus": None, "thresholds": {"split_ppm": 0.1, "history_tol_ppm": 0.1, "enrolled_tol_ppm": 0.25,
                                          "frame_sigma_ppm": 0.0022},
            "devices": [{"bssid": A, "name": "home", "ppm": -4.21, "tol_ppm": 0.1, "at": iso, "ssid": "home-ap"},
                        {"bssid": D, "name": "router", "ppm": 2.3, "tol_ppm": 0.1, "at": old(14), "ssid": "router"}],
            "radios": radios,
            "verdicts": [{"ts_utc": old(5), "bssid": X, "detector": "D1", "level": "likely", "summary": "likely D1: an old one"},
                         {"ts_utc": old(3), "bssid": D, "detector": "D3", "level": "possible", "summary": "possible D3: an old one"},
                         {"ts_utc": iso, "bssid": A, "detector": "D1+TSF-timelines", "level": "confirmed",
                          "summary": "confirmed D1+TSF-timelines: two TSF counters running at once"}]}


FAKE = r'''#!/usr/bin/env python3
import json, os, sys
log = os.environ["FAKE_FORSETI_LOG"]
with open(log, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
args = sys.argv[1:]
mode = os.environ.get("FAKE_FORSETI_MODE", "ok")
if args == ["--version"]:
    print("forseti-rf 0.1.0a5"); sys.exit(0)
cmd = args[0]
if mode == "old" and cmd in ("snapshot", "focus", "forget"):
    sys.stderr.write("Usage: forseti [OPTIONS] COMMAND [ARGS]...\nTry 'forseti --help' for help.\n"
                     "╭─ Error ─────────────╮\n│ No such command '%s'. │\n╰─────────────────────╯\n" % cmd)
    sys.exit(2)
if cmd == "snapshot":
    print(open(os.environ["FAKE_FORSETI_SNAP"]).read())
elif cmd == "focus":
    if "--clear" in args:
        print(json.dumps({"focus": None}))
    else:
        ch = int(args[args.index("--channel") + 1])
        print(json.dumps({"focus": {"channel": ch, "until": 2e9, "since": 1.0, "remaining_s": 300}}))
elif cmd == "enroll":
    if mode == "refuse":
        sys.stderr.write("Usage: forseti enroll [OPTIONS]\nTry 'forseti enroll --help' for help.\n"
                         "╭─ Error ──────────────────────────╮\n│ Invalid value: only 3 frames for x in the │\n"
                         "│ last 30 min; record more and run analyze  │\n╰──────────────────────────────────╯\n")
        sys.exit(2)
    print("enrolled %s '%s'" % (args[args.index("--bssid") + 1], args[args.index("--name") + 1]))
elif cmd == "forget":
    print("forgot " + args[args.index("--bssid") + 1])
'''


@pytest.fixture
def fake(tmp_path, monkeypatch):
    exe = tmp_path / "forseti"
    exe.write_text(FAKE)
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    snap = tmp_path / "snap.json"
    snap.write_text(json.dumps(synthetic_snapshot()))
    db = tmp_path / "forseti.db"
    db.write_bytes(b"")
    log = tmp_path / "calls.log"
    monkeypatch.setenv("FAKE_FORSETI_LOG", str(log))
    monkeypatch.setenv("FAKE_FORSETI_SNAP", str(snap))
    monkeypatch.setenv("FAKE_FORSETI_MODE", "ok")
    ft._snap_cache.clear()
    ft._version_cache.clear()
    cfg = {"forseti_bin": str(exe), "forseti_db": str(db)}

    def calls():
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    return cfg, calls, tmp_path


def test_validation():
    assert ft.norm_bssid(" 02-00-00-00-00-0A ") == "02:00:00:00:00:0a"
    for bad in ("", "02:00:00:00:00", "zz:00:00:00:00:00", "02:00:00:00:00:00; rm -rf /"):
        with pytest.raises(ft.ForsetiError):
            ft.norm_bssid(bad)
    assert ft.valid_channel("6") == 6 and ft.valid_channel(100) == 100
    for bad in (0, 14, 31, 178, "x", None):
        with pytest.raises(ft.ForsetiError):
            ft.valid_channel(bad)
    assert ft.clean_text("  ho\x00me\n ", 48) == "home"
    assert len(ft.clean_text("x" * 100, 48)) == 48
    with pytest.raises(ft.ForsetiError):
        ft.clean_text("  ", 48, required=True)


def test_not_installed(tmp_path):
    cfg = {"forseti_bin": str(tmp_path / "missing"), "forseti_db": str(tmp_path / "f.db")}
    st = ft.status(cfg)
    assert st["installed"] is False and st["version"] is None and st["db_exists"] is False
    with pytest.raises(ft.ForsetiError, match="not installed"):
        ft.focus(cfg, 6)


def test_status_and_snapshot_cache(fake):
    cfg, calls, _ = fake
    st = ft.status(cfg)
    assert st["installed"] and st["version"] == "0.1.0a5" and st["db_exists"]
    assert set(st["services"]) == {"forseti-monitor", "forseti-events"}
    s1 = ft.snapshot(cfg, 24, 60)
    s2 = ft.snapshot(cfg, 24, 60)
    assert s1 is s2 and len(s1["radios"]) == 5
    assert sum(1 for c in calls() if c[0] == "snapshot") == 1  # cached
    ft.snapshot(cfg, 24, 60, fresh=True)
    snaps = [c for c in calls() if c[0] == "snapshot"]
    assert len(snaps) == 2 and snaps[0] == ["snapshot", "--db", cfg["forseti_db"], "--hours", "24", "--beacon-minutes", "60"]
    ft.snapshot(cfg, 999, 0.1, fresh=True)  # clamped
    assert calls()[-1][-4:] == ["--hours", "24", "--beacon-minutes", "1"]


def test_snapshot_needs_the_database(fake, tmp_path):
    cfg, _, _ = fake
    cfg = dict(cfg, forseti_db=str(tmp_path / "nope.db"))
    with pytest.raises(ft.ForsetiError, match="no Forseti database"):
        ft.snapshot(cfg)


def test_an_old_forseti_is_named_as_such(fake, monkeypatch):
    cfg, _, _ = fake
    monkeypatch.setenv("FAKE_FORSETI_MODE", "old")
    with pytest.raises(ft.ForsetiError, match="0.1.0a5 or newer"):
        ft.snapshot(cfg, fresh=True)


def test_focus_enroll_forget_arguments(fake, monkeypatch):
    cfg, calls, _ = fake
    assert ft.focus(cfg, "6", 5)["focus"]["channel"] == 6
    assert calls()[-1] == ["focus", "--db", cfg["forseti_db"], "--channel", "6", "--minutes", "5"]
    assert ft.focus(cfg, clear=True) == {"focus": None}
    for bad in ((14, 5), (6, 0), (6, 31), (6, "x")):
        with pytest.raises(ft.ForsetiError):
            ft.focus(cfg, *bad)
    assert "enrolled" in ft.enroll(cfg, A.upper(), "  my AP\x07 ")
    assert calls()[-1] == ["enroll", "--db", cfg["forseti_db"], "--bssid", A, "--name", "my AP", "--minutes", "30"]
    assert ft.forget(cfg, A).startswith("forgot")
    with pytest.raises(ft.ForsetiError):
        ft.enroll(cfg, "not-a-mac", "x")
    # forseti's own refusal reaches the user as one readable line, without typer's box
    monkeypatch.setenv("FAKE_FORSETI_MODE", "refuse")
    with pytest.raises(ft.ForsetiError) as e:
        ft.enroll(cfg, A, "home")
    msg = str(e.value)
    assert "only 3 frames" in msg and "last 30 min" in msg and "╭" not in msg and "Usage" not in msg


def test_library_takes_values_from_the_snapshot_only(fake):
    cfg, _, tmp = fake
    path = ft.library_path(str(tmp))
    snap = ft.snapshot(cfg)
    e = ft.library_add(path, snap, A, 6, note="office\x00 AP")
    assert e["ppm"] == -4.2 and e["receiver"] == "abc123" and e["note"] == "office AP" and len(e["history"]) == 100
    assert "beacons" not in e
    with pytest.raises(ft.ForsetiError, match="not in the current"):
        ft.library_add(path, snap, A, 11)
    items = ft.library_load(path)
    assert [x["id"] for x in items] == [e["id"]]
    assert ft.library_delete(path, e["id"]) and not ft.library_delete(path, e["id"])
    assert ft.library_load(path) == []


def test_library_history_is_bounded_and_capped(fake):
    cfg, _, tmp = fake
    path = ft.library_path(str(tmp))
    snap = json.loads(json.dumps(ft.snapshot(cfg)))
    snap["radios"][2]["history"] = [[i, -4.2, 10] for i in range(1000)]
    e = ft.library_add(path, snap, A, 6)
    assert len(e["history"]) == ft.LIBRARY_HISTORY_POINTS
    for _ in range(ft.LIBRARY_MAX + 5):
        ft.library_add(path, snap, A, 6)
    assert len(ft.library_load(path)) == ft.LIBRARY_MAX
    (tmp / "forseti_library.json").write_text("{broken")
    assert ft.library_load(path) == []


def test_hackrf_detection(tmp_path):
    dev = tmp_path / "1-1"
    dev.mkdir()
    (dev / "idVendor").write_text("1d50\n")
    (dev / "idProduct").write_text("6089\n")
    assert ft.hackrf_present(str(tmp_path))
    (dev / "idProduct").write_text("6002\n")
    assert not ft.hackrf_present(str(tmp_path))


# ---------------------------------------------------------------------------------------------- routes

@pytest.fixture
def webapp(monkeypatch, fake):
    try:
        import webapp_modern as module
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"webapp_modern unimportable here: {exc}")
    cfg, calls, tmp = fake
    monkeypatch.setattr(module.auth_mgr, "is_configured", lambda: False)
    for k, v in cfg.items():
        monkeypatch.setitem(module.shared_data.config, k, v)
    monkeypatch.setattr(module.shared_data, "datadir", str(tmp))
    return module.app.test_client(), calls


def test_routes(webapp):
    client, calls = webapp
    st = client.get("/api/forseti/status").get_json()
    assert st["success"] and st["installed"] and st["version"] == "0.1.0a5"
    snap = client.get("/api/forseti/snapshot").get_json()
    assert snap["success"] and snap["snapshot"]["schema"] == "forseti.snapshot/1"
    assert client.get("/api/forseti/snapshot?hours=x").status_code == 400
    r = client.post("/api/forseti/focus", json={"channel": 1, "minutes": 5}).get_json()
    assert r["success"] and r["focus"]["channel"] == 1
    assert client.post("/api/forseti/focus", json={"channel": 200}).status_code == 400
    assert client.post("/api/forseti/enroll", json={"bssid": A, "name": "home"}).get_json()["success"]
    assert client.post("/api/forseti/enroll", json={"bssid": A, "name": ""}).status_code == 400
    assert client.post("/api/forseti/forget", json={"bssid": A}).get_json()["success"]
    saved = client.post("/api/forseti/library", json={"bssid": A, "channel": 6, "note": "n"}).get_json()
    assert saved["success"] and saved["item"]["ppm"] == -4.2
    assert len(client.get("/api/forseti/library").get_json()["items"]) == 1
    assert client.delete("/api/forseti/library/" + saved["item"]["id"]).status_code == 200
    assert client.delete("/api/forseti/library/nope").status_code == 404


def test_routes_need_login_when_auth_is_on(webapp, monkeypatch):
    import webapp_modern as module
    client, _ = webapp
    monkeypatch.setattr(module.auth_mgr, "is_configured", lambda: True)
    for method, url in (("get", "/api/forseti/snapshot"), ("post", "/api/forseti/enroll"), ("post", "/api/forseti/focus")):
        assert getattr(client, method)(url).status_code in (302, 401)


# ---------------------------------------------------------------------------------------------- browser

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_syntax():
    assert subprocess.run(["node", "--check", JS]).returncode == 0


def test_page_wiring():
    page = open(os.path.join(ROOT, "web", "index_modern.html")).read()
    assert "showNetworkSubtab('forseti')" in page and 'id="forseti-root"' in page
    assert "/web/scripts/forseti_tab.js" in page and "/css/forseti.css" in page
    js = open(os.path.join(ROOT, "web", "scripts", "ragnar_modern.js")).read()
    assert "forseti: 'net-sub-forseti'" in js and "ForsetiTab.show()" in js and "ForsetiTab.hide()" in js


def _chromium():
    return shutil.which("chromium") or shutil.which("chromium-browser")


@pytest.mark.skipif(_chromium() is None, reason="chromium not installed")
@pytest.mark.parametrize("size", ["1440,1800", "800,480", "390,844", "360,740"])
def test_tab_in_a_real_browser(tmp_path, size):
    """Roles (twin, copied), the shared crystal, no HTML from SSIDs, the canvases draw, and the buttons
    send the right requests, in headless Chromium."""
    shutil.copy(os.path.join(ROOT, "tests", "fixtures", "forseti_tab_harness.html"), tmp_path / "harness.html")
    shutil.copy(JS, tmp_path / "forseti_tab.js")
    shutil.copy(CSS, tmp_path / "forseti.css")
    (tmp_path / "snapshot.js").write_text("window.__SNAP = " + json.dumps(synthetic_snapshot()) + ";")
    width = int(size.split(",")[0])
    q = f"?w={width}" if width < 500 else ""   # narrower than headless Chromium's smallest window
    out = subprocess.run([_chromium(), "--headless=new", "--no-sandbox", "--disable-gpu", f"--window-size={max(width, 500)},{size.split(',')[1]}",
                          "--virtual-time-budget=8000", "--dump-dom", f"file://{tmp_path}/harness.html" + q],
                         capture_output=True, text=True, timeout=120).stdout
    m = re.search(r'<pre id="result">(.*?)</pre>', out, re.S)
    assert m, "harness did not report"
    result = html.unescape(m.group(1))
    assert result.startswith("ALL PASS"), result
