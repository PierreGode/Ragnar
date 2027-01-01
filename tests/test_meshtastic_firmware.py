"""Firmware for the Meshtastic node on the USB port: which release, which
build, the checks before writing, the update job and the restore.

The data in tests/fixtures/meshtastic_fw/ is real: the 2.8.4 release notes'
head, the Heltec V4 manifest of 2.8.4 and the partition table read off a
Heltec V4.3 on 2.7.26."""
import hashlib
import json
import os
import sys
import threading
import time
import types

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import meshtastic_firmware as mf  # noqa: E402
import meshtastic_node as mn  # noqa: E402
import serial_claims  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "meshtastic_fw")
MANIFEST = json.load(open(os.path.join(FIX, "firmware-heltec-v4-2.8.4.f14ced3.mt.json")))
PARTS = open(os.path.join(FIX, "heltec-v4-partitions.bin"), "rb").read()
NOTES = open(os.path.join(FIX, "release-2.8.4-notes-head.md"), encoding="utf-8").read()
USB = {"vid": 0x303A, "pid": 0x1001, "serial": "10:BD:A3:5B:3D:E8", "location": "1-1", "device": "/dev/ttyACM0"}
NODE = {"firmware": "2.7.26.54e0d8d", "pio_env": "heltec-v4", "hw_model": "HELTEC_V4", "region": "EU_868",
        "preset": "MEDIUM_FAST", "port": "/dev/ttyACM0", "host": None, "usb": USB, "owner": "user",
        "my_num": 0xa35b3de8}


# ---- versions and releases ----

def test_versions():
    assert mf.parse_version("2.8.4.f14ced3") == (2, 8, 4) and mf.parse_version("v2.7.26") == (2, 7, 26)
    assert mf.parse_version("junk") is None
    assert mf.is_newer("2.8.4.f14ced3", "2.7.26.54e0d8d")
    assert not mf.is_newer("2.8.4.f14ced3", "2.8.4.f14ced3")
    assert mf.is_newer("2.8.4.f14ced3", "2.8.4.518d1da")          # a re-release of a revoked build
    assert not mf.is_newer("2.8.4.f14ced3", "2.8.5.0000000")      # never down, e.g. from an alpha
    assert mf.is_newer("2.8.4.f14ced3", None)


def test_the_release_on_offer_is_no_alpha_draft_or_revoked():
    rel = [
        {"tag_name": "v2.8.5.aaaaaaa", "name": "Alpha", "prerelease": True},
        {"tag_name": "v2.8.4.518d1da", "name": "Meshtastic Firmware 2.8.4.518d1da Beta (Revoked)"},
        {"tag_name": "v2.8.4.f14ced3", "name": "Meshtastic Firmware 2.8.4.f14ced3 Beta", "draft": True},
        {"tag_name": "nightly", "name": "x"},
        {"tag_name": "v2.8.4.f14ced3", "name": "Meshtastic Firmware 2.8.4.f14ced3 Beta",
         "published_at": "2026-12-31T08:00:00Z", "html_url": "https://github.com/x", "body": NOTES},
    ]
    got = mf.pick_release(rel)
    assert got["version"] == "2.8.4.f14ced3" and got["published"].startswith("2026-12-31")
    assert mf.pick_release([]) is None and mf.pick_release(None) is None


def test_the_release_warnings_come_as_plain_text():
    w = mf.release_warnings(NOTES)
    assert [x["kind"] for x in w] == ["warning", "caution", "important"]
    caution = w[1]["text"]
    assert "Your node gets a new node number (ID)." in caution
    assert "Position and telemetry broadcasts are switched off on upgrade." in caution
    assert "**" not in caution and "](" not in caution and "(#" not in caution
    assert "Back up your keys and export" in caution                # the link's text stays
    assert "full erase and flash" in w[2]["text"]
    assert not any("Re-release" in x["text"] for x in w)            # a plain quote is no warning


# ---- which build, and the checks before writing ----

def test_the_partition_table_of_a_heltec_v4():
    parts = mf.parse_partitions(PARTS)
    assert [(p["name"], hex(p["offset"]), hex(p["size"])) for p in parts] == [
        ("nvs", "0x9000", "0x5000"), ("otadata", "0xe000", "0x2000"), ("app0", "0x10000", "0x640000"),
        ("app1", "0x650000", "0x640000"), ("spiffs", "0xc90000", "0x360000"), ("coredump", "0xff0000", "0x10000")]
    assert mf.parse_partitions(b"\xff" * 64) == [] and mf.parse_partitions(None) == []


def test_the_plan_for_a_heltec_v4():
    plan = mf.plan_update(MANIFEST, NODE, mf.parse_partitions(PARTS))
    assert plan == {"ok": True, "file": "firmware-heltec-v4-2.8.4.f14ced3.bin",
                    "md5": "c66ed7f78aad503d05ea01c68ffe05b5", "bytes": 2337664,
                    "offset": 0x10000, "mcu": "esp32s3", "dfu": True}
    assert mf.plan_update(MANIFEST, NODE)["ok"]                      # before the table is read


@pytest.mark.parametrize("change, why", [
    (lambda m, n, p: n.update(pio_env="heltec-v4-r8-oled"), "not the one the node runs"),
    (lambda m, n, p: n.update(pio_env=None), "not the one the node runs"),
    (lambda m, n, p: n.update(hw_model="HELTEC_V4_R8"), "the node says it is HELTEC_V4_R8"),
    (lambda m, n, p: m.update(mcu="nrf52840", architecture="nrf52840"), "Ragnar updates ESP32 boards"),
    (lambda m, n, p: m.update(files=[f for f in m["files"] if f.get("part_name") != "app0"]), "no update image"),
    (lambda m, n, p: m["files"][1].update(bytes=0x640001), "larger than the board's app partition"),
    (lambda m, n, p: p[4].update(offset=0xc80000), "needs a full install"),
    (lambda m, n, p: p.pop(), "needs a full install"),
])
def test_nothing_is_planned_for_the_wrong_board_or_layout(change, why):
    m, n, p = json.loads(json.dumps(MANIFEST)), dict(NODE), mf.parse_partitions(PARTS)
    change(m, n, p)
    plan = mf.plan_update(m, n, p)
    assert not plan["ok"] and why in plan["reason"]


def test_esptool_output():
    out5 = "Detecting chip type... ESP32-S3\nChip type:          ESP32-S3 (QFN56) (revision v0.2)\n" \
           "MAC:                10:bd:a3:5b:3d:e8\nDetected flash size: 16MB\n"
    assert mf.chip_family(out5) == "esp32s3" and mf.chip_mac(out5) == "10:bd:a3:5b:3d:e8"
    assert mf.flash_size(out5) == 16 * 1024 * 1024
    assert mf.chip_family("Chip is ESP32-D0WD-V3 (revision v3.0)") == "esp32"       # esptool 4, classic
    assert mf.chip_family("Chip is ESP32-C3 (QFN32)") == "esp32c3"
    assert mf.chip_family("nothing") is None and mf.flash_size("") is None


@pytest.mark.parametrize("ident, why", [
    (None, "Connect the node first"),
    (dict(NODE, owner="wardrift"), "A drive is using the node"),
    (dict(NODE, host="127.0.0.1", port=None), "meshtasticd on Ragnar"),
    (dict(NODE, host="192.168.1.50", port=None), "reached over the network"),
    (dict(NODE, pio_env=None), "does not say which build"),
])
def test_which_nodes_can_be_updated(ident, why):
    ok, reason = mf.node_support(ident)
    assert not ok and why in reason
    assert mf.node_support(NODE) == (True, None)


# ---- the job ----

class FakeLink:
    def __init__(self, box):
        self.box = box

    def firmware_identity(self):
        return dict(self.box.node) if self.box.connected else None

    def export_settings(self):
        return "owner: Ragnar\nsecurity:\n  privateKey: base64:secret\n" if self.box.connected else None

    def settings_fingerprint(self):
        return dict(self.box.settings) if self.box.connected else None

    def stop(self):
        self.box.events.append("stop")
        self.box.connected = False
        return {"ok": True}


class FakeEsptool:
    """A Heltec V4 on the end of esptool: answers flash_id, serves its flash
    and takes writes."""

    def __init__(self, box):
        self.box, self.calls = box, []
        self.flash = bytearray(b"\xff" * (16 * 1024 * 1024))
        self.flash[0x8000:0x8000 + len(PARTS)] = PARTS

    def __call__(self, args, port, baud, on_progress=None, timeout=900):
        self.calls.append([a.replace("-", "_") for a in args[:1]] + args[1:])
        cmd = args[0].replace("-", "_")
        self.box.events.append("esptool " + cmd)
        if self.box.port_busy_during == cmd:
            return 2, "A fatal error occurred: Could not exclusively lock port"
        if cmd == "flash_id":
            return 0, ("Chip type:          ESP32-S3 (QFN56) (revision v0.2)\nMAC:                %s\n"
                       "Detected flash size: 16MB\n" % self.box.mac)
        if cmd == "read_flash":
            off, size, path = int(args[1], 0), int(args[2], 0), args[3]
            with open(path, "wb") as fh:
                fh.write(bytes(self.flash[off:off + size]))
            if on_progress:
                on_progress(0.5)
            return 0, "Read %d bytes" % size
        if cmd == "write_flash":
            off, path = int(args[1], 0), args[2]
            data = open(path, "rb").read()
            self.flash[off:off + len(data)] = data
            self.box.written.append((off, len(data)))
            if self.box.write_fails:
                return 2, "A fatal error occurred: Packet content transfer stopped"
            self.box.after_write()
            return 0, "Wrote %d bytes\nHash of data verified.\nHard resetting via RTS pin..." % len(data)
        return 1, "unknown command"


IMAGE = bytes(range(256)) * 9131 + b"\x00" * 128            # stands in for the 2.3 MB app image


@pytest.fixture
def box(monkeypatch, tmp_path):
    b = types.SimpleNamespace(node=dict(NODE), connected=True, events=[], written=[], mac="10:bd:a3:5b:3d:e8",
                              settings={"region": "EU_868", "preset": "MEDIUM_FAST", "use_preset": True,
                                        "channels": [[0, "PRIMARY", "", "abc"], [1, "SECONDARY", "Pierre", "def"]]},
                              port_busy_during=None, write_fails=False, holders=[], downloads=[],
                              new_firmware="2.8.4.f14ced3", comes_back=True)
    manifest = json.loads(json.dumps(MANIFEST))
    app = next(f for f in manifest["files"] if f.get("part_name") == "app0")
    app.update(bytes=len(IMAGE), md5=hashlib.md5(IMAGE).hexdigest())
    b.manifest = manifest
    b.link = FakeLink(b)
    b.esptool = FakeEsptool(b)

    def after_write():
        b.node_after = dict(b.node, firmware=b.new_firmware, my_num=0x8412d5ed)
    b.after_write = after_write

    def start(port=None, **k):
        b.events.append("start %s" % port)
        if b.comes_back:
            b.connected = True
            if getattr(b, "node_after", None):
                b.node = b.node_after
        return {"ok": b.comes_back}

    def http(url, accept=None):
        b.downloads.append(url)
        if url.endswith(".bin"):
            return getattr(b, "served", IMAGE)
        raise AssertionError(url)

    monkeypatch.setattr(mf, "DATA_DIR", str(tmp_path / "fw"))
    monkeypatch.setattr(mf, "_http", http)
    monkeypatch.setattr(mf, "run_esptool", b.esptool)
    monkeypatch.setattr(mf, "_esptool_base", lambda: ["esptool"])
    monkeypatch.setattr(mf, "_cmd", lambda name: name)
    monkeypatch.setattr(mf, "port_holders", lambda port: list(b.holders))
    monkeypatch.setattr(mf, "_find_port", lambda usb, fallback: "/dev/ttyACM0")
    monkeypatch.setattr(mf, "_RESET_SETTLE", 0)
    monkeypatch.setattr(mn, "link", lambda: b.link)
    monkeypatch.setattr(mn, "start", start)
    monkeypatch.setattr(mn, "_all_identities", lambda: [dict(USB)])
    reserved = []
    monkeypatch.setattr(serial_claims, "reserve", lambda p, o: (reserved.append(p), b.events.append("reserve")))
    monkeypatch.setattr(serial_claims, "release", lambda p, o: (reserved.remove(p) if p in reserved else None,
                                                               b.events.append("release")))
    b.reserved = reserved
    monkeypatch.setattr(mf, "_job", None)
    monkeypatch.setattr(mf, "_last_ident", None)
    monkeypatch.setattr(mf, "_check", {"at": time.time(), "checking": False, "error": None,
                                       "latest": {"version": "2.8.4.f14ced3", "published": "2026-12-31",
                                                  "url": "u", "name": "n", "warnings": []},
                                       "manifest": manifest, "env": "heltec-v4"})
    return b


def _wait(secs=10):
    end = time.time() + secs
    while time.time() < end:
        j = mf.job_status()
        if j and j["state"] != "running":
            return j
        time.sleep(0.02)
    raise AssertionError("job still running: %s" % mf.job_status())


def test_an_update_backs_up_writes_the_app_image_and_checks_the_node(box):
    res = mf.start_update(version="2.8.4.f14ced3", confirm=True)
    assert res["ok"], res
    j = _wait()
    assert j["state"] == "done", j
    assert j["from"] == "2.7.26.54e0d8d" and j["to"] == "2.8.4.f14ced3" and j["restore"]
    assert "Node number now !8412d5ed." in j["notes"]
    ev = box.events
    # the port is reserved before the link lets go, and only given back to it
    assert ev.index("reserve") < ev.index("stop") < ev.index("esptool flash_id")
    assert ev.index("esptool write_flash") < ev.index("release") < ev.index("start /dev/ttyACM0")
    assert box.reserved == []
    # chip, table, full backup, then the app image at app0 — nothing else written
    assert [c[:3] for c in box.esptool.calls] == [
        ["flash_id"], ["read_flash", "0x8000", "0xc00"], ["read_flash", "0", str(16 * 1024 * 1024)],
        ["write_flash", "0x10000", box.esptool.calls[3][2]]]
    assert box.written == [(0x10000, len(IMAGE))]
    # the backup: private, the right board, whole, with the settings YAML
    (b,) = mf.backups()
    meta = b["meta"]
    assert meta["mac"] == "10:bd:a3:5b:3d:e8" and meta["firmware"] == "2.7.26.54e0d8d"
    assert meta["bytes"] == 16 * 1024 * 1024 and meta["settings"]["preset"] == "MEDIUM_FAST"
    d = b["dir"]                           # the backup and every folder above it, up to DATA_DIR
    while True:
        assert os.stat(d).st_mode & 0o777 == 0o700, d
        if os.path.abspath(d) == os.path.abspath(mf.DATA_DIR):
            break
        d = os.path.dirname(d)
    assert os.stat(os.path.join(mf.DATA_DIR, "cache")).st_mode & 0o777 == 0o700
    for name in ("flash.bin", "settings.yaml", "meta.json"):
        assert os.stat(os.path.join(b["dir"], name)).st_mode & 0o777 == 0o600
    assert "privateKey" in open(os.path.join(b["dir"], "settings.yaml")).read()
    assert mf.restore_info(NODE)["firmware"] == "2.7.26.54e0d8d"


def test_a_bad_download_never_reaches_the_node(box):
    box.served = IMAGE[:-1] + b"\x01"
    assert mf.start_update(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "does not match the release" in j["error"]
    assert not any(e.startswith("esptool") for e in box.events) and "stop" not in box.events
    assert box.connected


def test_a_port_someone_else_holds_stops_the_update_and_the_node_comes_back(box, monkeypatch):
    box.holders = [(4242, "gpsd")]
    monkeypatch.setattr(mf, "PORT_WAIT", 0.3)
    assert mf.start_update(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "gpsd (pid 4242) keeps the node's USB port open" in j["error"]
    assert not any(e.startswith("esptool") for e in box.events)
    assert box.events.index("release") < box.events.index("start /dev/ttyACM0")
    assert box.connected and box.reserved == []
    assert not j["restore"]


def test_a_different_layout_on_the_board_stops_before_any_write(box):
    box.esptool.flash[0x8000 + 4 * 32 + 4:0x8000 + 4 * 32 + 8] = (0xc80000).to_bytes(4, "little")
    assert mf.start_update(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "needs a full install" in j["error"]
    assert box.written == [] and mf.backups() == [] and box.connected


def test_another_chip_than_the_build_is_for_stops_before_any_write(box):
    real = box.esptool.__call__

    def c3(args, *a, **k):
        rc, out = real(args, *a, **k)
        return rc, out.replace("ESP32-S3 (QFN56)", "ESP32-C3 (QFN32)")
    mf.run_esptool = c3
    assert mf.start_update(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "The board is an esp32c3, but this firmware is for esp32s3." in j["error"]
    assert box.written == [] and mf.backups() == [] and box.connected


def test_a_failed_write_offers_the_restore(box):
    box.write_fails = True
    assert mf.start_update(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "could not write the firmware" in j["error"] and j["restore"]
    assert mf.restore_info(NODE) is not None


def test_a_node_that_comes_back_on_the_old_version_is_a_failure(box):
    box.new_firmware = "2.7.26.54e0d8d"
    assert mf.start_update(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "came back on 2.7.26.54e0d8d, not 2.8.4.f14ced3" in j["error"]


def test_what_an_update_needs_first(box):
    assert "confirm" in mf.start_update(version="2.8.4.f14ced3")["error"]
    assert "not the release on offer" in mf.start_update(version="2.8.3.x", confirm=True)["error"]
    box.node["firmware"] = "2.8.4.f14ced3"
    assert "already runs 2.8.4.f14ced3" in mf.start_update(confirm=True)["error"]
    box.node["firmware"] = "2.7.26.54e0d8d"
    box.node["host"], box.node["port"] = "192.168.1.50", None
    assert "over the network" in mf.start_update(confirm=True)["error"]
    box.node["host"], box.node["port"] = None, "/dev/ttyACM0"
    mf._check["env"] = "tbeam"
    assert "Check for firmware first" in mf.start_update(confirm=True)["error"]
    assert box.events == []


def test_one_job_at_a_time(box):
    gate = threading.Event()
    real = box.esptool.__call__

    def slow(args, *a, **k):
        gate.wait(5)
        return real(args, *a, **k)
    mf.run_esptool = slow
    assert mf.start_update(confirm=True)["ok"]
    assert "already running" in mf.start_update(confirm=True)["error"]
    assert "already running" in mf.start_restore(confirm=True)["error"] or mf.backups() == []
    fj = mn._link.status()["firmware_job"]          # the LoRa tab says why the node is away
    assert fj["action"] == "update" and fj["to"] == "2.8.4.f14ced3" and fj["message"]
    gate.set()
    assert _wait()["state"] == "done"
    assert mn._link.status()["firmware_job"] is None


def test_a_restore_puts_the_backup_back_on_the_same_board_only(box):
    assert mf.start_update(confirm=True)["ok"] and _wait()["state"] == "done"
    box.events.clear()
    box.new_firmware = "2.7.26.54e0d8d"            # what the node reports once the image is back
    assert mf.start_restore(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "done", j
    assert j["action"] == "restore" and j["to"] == "2.7.26.54e0d8d"
    assert box.written[-1] == (0, 16 * 1024 * 1024)
    assert box.events.index("reserve") < box.events.index("stop") < box.events.index("esptool write_flash")
    # another board on the port: nothing written
    box.mac = "aa:bb:cc:dd:ee:ff"
    n = len(box.written)
    assert mf.start_restore(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "not the one the backup came from" in j["error"]
    assert len(box.written) == n


def test_a_damaged_backup_is_not_written(box):
    assert mf.start_update(confirm=True)["ok"] and _wait()["state"] == "done"
    (b,) = mf.backups()
    with open(os.path.join(b["dir"], "flash.bin"), "r+b") as fh:
        fh.write(b"\x00")
    n = len(box.written)
    assert mf.start_restore(confirm=True)["ok"]
    j = _wait()
    assert j["state"] == "failed" and "damaged" in j["error"] and len(box.written) == n


def test_a_node_that_no_longer_starts_can_be_restored_after_a_restart(box):
    assert mf.start_update(confirm=True)["ok"] and _wait()["state"] == "done"
    box.connected = False                          # it bootloops: no link, and Ragnar restarted
    mf._last_ident = None
    assert mf.restore_info()["firmware"] == "2.7.26.54e0d8d"
    box.new_firmware = "2.7.26.54e0d8d"
    assert mf.start_restore(confirm=True)["ok"]
    assert _wait()["state"] == "done"


def test_old_backups_are_pruned(box, monkeypatch):
    for n in range(3):
        box.node["firmware"] = "2.7.%d.aaaaaaa" % (20 + n)
        box.node_after = None
        assert mf.start_update(confirm=True)["ok"] and _wait()["state"] == "done"
        box.connected, box.node = True, dict(NODE, firmware="2.7.%d.aaaaaaa" % (20 + n))
        time.sleep(1.05)                           # backup folders are named by the second
    assert [b["meta"]["firmware"] for b in mf.backups()] == ["2.7.22.aaaaaaa", "2.7.21.aaaaaaa"]


def test_status_for_the_app(box, monkeypatch):
    monkeypatch.setattr(mf, "check_async", lambda **k: False)
    st = mf.status()
    assert st["node"] == {"firmware": "2.7.26.54e0d8d", "pio_env": "heltec-v4", "hw_model": "HELTEC_V4",
                          "port": "/dev/ttyACM0", "supported": True, "reason": None}
    assert st["latest"]["version"] == "2.8.4.f14ced3" and st["latest"]["newer"] and st["latest"]["supported"]
    assert st["job"] is None and st["restore"] is None and st["esptool"] is True
    box.node["host"], box.node["port"] = "192.168.1.50", None
    st = mf.status()
    assert not st["node"]["supported"] and st["latest"] is None


def test_the_endpoints(box, monkeypatch):
    from flask import Flask
    import network_diagnostics
    monkeypatch.setattr(mf, "check_async", lambda **k: False)
    app = Flask(__name__)
    network_diagnostics.register_network_diagnostics(app)
    c = app.test_client()
    st = c.get("/api/net/mesh/firmware").get_json()
    assert st["latest"]["version"] == "2.8.4.f14ced3"
    r = c.post("/api/net/mesh/firmware/update", json={"version": "2.8.4.f14ced3"})
    assert r.status_code == 409 and "confirm" in r.get_json()["error"]
    r = c.post("/api/net/mesh/firmware/update", json={"version": "2.8.4.f14ced3", "confirm": True})
    assert r.status_code == 200 and r.get_json()["job"]["action"] == "update"
    assert _wait()["state"] == "done"
    r = c.post("/api/net/mesh/firmware/restore", json={})
    assert r.status_code == 409
