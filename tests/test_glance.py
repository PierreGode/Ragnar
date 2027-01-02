"""The glance: the small summary the phone's widgets and background check read
(glance.py, GET /api/glance), and the glance token that lets them read it
without the app's login session."""

import json
import os
import stat
import time

import pytest

import glance


NOW = 1_800_000_000.0


# ---- alerts -------------------------------------------------------------------------

def test_alerts_keep_the_newest_of_medium_or_worse_with_counts():
    recent = [
        {"key": "a", "ts": NOW - 50, "severity": "low", "title": "Asset offline"},
        {"key": "b", "ts": NOW - 40, "severity": "high", "title": "ARP spoof", "src": "192.168.1.9", "label": "ARP Guard"},
        {"key": "c", "ts": NOW - 10, "severity": "critical", "title": "Rogue DHCP  server\non the LAN"},
        {"key": "d", "ts": NOW - 20, "severity": "medium", "message": "Weak cipher", "entity": "ap-1"},
        {"key": "e", "ts": NOW - 5, "severity": "info", "title": "Back online"},
    ]
    summary = {"total": 85, "worst": "critical", "newest_ts": NOW - 5,
               "by_severity": {"critical": 1, "high": 1, "medium": 1, "low": 48, "info": 34}}
    out = glance.alerts_section(recent, summary)
    assert [a["key"] for a in out["recent"]] == ["c", "d", "b"]
    assert out["recent"][0]["title"] == "Rogue DHCP server on the LAN"      # one line
    assert out["recent"][1]["title"] == "Weak cipher" and out["recent"][1]["where"] == "ap-1"
    assert out["recent"][2]["source"] == "ARP Guard" and out["recent"][2]["where"] == "192.168.1.9"
    assert (out["total"], out["critical"], out["high"], out["medium"], out["worst"]) == (85, 1, 1, 1, "critical")


def test_alerts_from_nothing_and_a_cap():
    assert glance.alerts_section(None, None) == {"total": 0, "critical": 0, "high": 0, "medium": 0,
                                                "worst": None, "newest_ts": None, "recent": []}
    many = [{"key": str(i), "ts": NOW - i, "severity": "high", "title": "x" * 400} for i in range(20)]
    out = glance.alerts_section(many, {"worst": "bogus"})
    assert len(out["recent"]) == glance.RECENT_ALERTS and out["worst"] is None
    assert len(out["recent"][0]["title"]) == glance.TEXT_MAX and out["recent"][0]["title"].endswith("…")


# ---- warnings -----------------------------------------------------------------------

def test_warnings_are_what_is_wrong_worst_first():
    out = glance.warnings_section(
        power={"level": "warning", "headline": "Under-voltage since boot"},
        disk_percent=98.2, memory_percent=50, temp_c=83.4,
        mesh={"battery": 12, "wanted": True, "running": False})
    assert [w["code"] for w in out][:2] in (["disk", "temperature"], ["temperature", "disk"])
    assert {w["code"] for w in out} == {"power", "disk", "temperature", "lora_battery", "lora_link"}
    assert next(w for w in out if w["code"] == "disk")["text"] == "Disk 98 % full"
    assert next(w for w in out if w["code"] == "temperature")["text"] == "CPU at 83 °C"


def test_a_healthy_unit_has_no_warnings():
    assert glance.warnings_section(power={"level": "ok", "headline": None}, disk_percent=37,
                                   memory_percent=61, temp_c=52, mesh={"battery": 0, "running": True}) == []
    assert glance.warnings_section() == []


# ---- LoRa ---------------------------------------------------------------------------

ME = "!8412d5ed"
NODES = [
    {"id": ME, "is_self": True, "long_name": "Ragnar Cyber Viking", "short_name": "RCV",
     "battery": 101, "channel_utilization": 3.5},
    {"id": "!aaaa0001", "long_name": "Hilltop", "last_heard": NOW - 100},
    {"id": "!aaaa0002", "short_name": "bb", "last_heard": NOW - 7200},
    {"id": "!aaaa0003"},
]


def test_conversation_keys_match_the_app():
    assert glance.conv_key({"to": "^all", "channel": 2}, ME) == "ch:2"
    assert glance.conv_key({"to": None}, ME) == "ch:0"
    assert glance.conv_key({"to": 0xFFFFFFFF, "channel": 1}, ME) == "ch:1"
    assert glance.conv_key({"to": ME, "from": "!aaaa0001"}, ME) == "dm:!aaaa0001"
    assert glance.conv_key({"to": 0x8412d5ed, "from": 0xaaaa0001}, ME) == "dm:!aaaa0001"
    assert glance.conv_key({"to": "!aaaa0002", "from": ME, "outbound": True}, ME) == "dm:!aaaa0002"


def test_mesh_section_counts_and_keeps_received_text_newest_first():
    msgs = [
        {"id": 1, "ts": NOW - 300, "from": "!aaaa0001", "to": "^all", "channel": 0, "text": "hej"},
        {"id": 2, "ts": NOW - 200, "from": ME, "to": "^all", "text": "mine", "outbound": True},
        {"id": 3, "ts": NOW - 100, "from": "!aaaa0002", "to": ME, "text": "psst"},
        {"id": 4, "ts": NOW - 90, "from": "!aaaa0002", "to": ME, "text": "👍", "emoji": True},
        {"id": 5, "ts": NOW - 3 * 86400, "from": "!aaaa0001", "to": "^all", "text": "old"},
        {"id": 6, "ts": NOW - 50, "from": "!aaaa0003", "to": "^all", "text": ""},
    ]
    out = glance.mesh_section({"running": True, "last_packet": NOW - 100}, NODES, msgs, NOW, wanted=True)
    assert out["name"] == "Ragnar Cyber Viking" and out["short"] == "RCV"
    assert out["battery"] == 101 and out["channel_util"] == 3.5
    assert out["nodes"] == 3 and out["heard_1h"] == 1 and out["last_heard"] == NOW - 100
    assert [m["id"] for m in out["messages"]] == [3, 1]
    assert out["messages"][0] == {"id": 3, "ts": NOW - 100, "from": "!aaaa0002", "from_name": "bb",
                                  "text": "psst", "conv": f"dm:!aaaa0002", "dm": True}
    assert out["messages"][1]["conv"] == "ch:0" and out["messages"][1]["from_name"] == "Hilltop"


def test_mesh_section_without_a_node_list():
    out = glance.mesh_section({"running": False}, [], [{"ts": NOW, "from": 5, "to": "^all", "text": "x"}], NOW)
    assert out["name"] is None and out["nodes"] == 0 and out["running"] is False
    assert out["messages"][0]["from"] == "!00000005"


def test_fields_the_phone_decodes_have_one_type():
    # The iPhone's decoder drops the whole answer on one field of the wrong type.
    now = time.time()
    msgs = [{"id": "abc", "ts": now - 5, "from": "!00000001", "to": "^all", "text": "hi"},
            {"id": True, "ts": now - 4, "from": "!00000001", "to": "^all", "text": "yo"},
            {"id": 7, "ts": now - 3, "from": "!00000001", "to": "^all", "text": "ok"}]
    got = glance.mesh_section({"running": True}, [], msgs, now)
    assert [m["id"] for m in got["messages"]] == [7, None, None]
    al = glance.alerts_section([{"key": 1, "ts": now, "severity": "high", "title": "x", "label": 42}], {})
    assert al["recent"][0]["source"] == "42" and al["recent"][0]["key"] == "1"


def test_build_leaves_out_what_is_missing():
    out = glance.build(now=NOW, unit={"name": "Yrsa"}, stats=None, alerts=None, warnings=[], mesh=None)
    assert out == {"v": 1, "ts": NOW, "unit": {"name": "Yrsa"}, "warnings": []}
    assert glance.safe(lambda: 1 / 0) is None and glance.safe(lambda x: x + 1, 1) == 2


# ---- tokens -------------------------------------------------------------------------

def test_a_token_is_shown_once_and_only_its_hash_is_kept(tmp_path):
    store = glance.TokenStore(str(tmp_path / "glance_tokens.json"))
    tid, token = store.issue("Pierre's iPhone")
    assert store.valid(token) and not store.valid(token + "x") and not store.valid("") and not store.valid(None)
    raw = (tmp_path / "glance_tokens.json").read_text()
    assert token not in raw and json.loads(raw)["tokens"][0]["id"] == tid
    assert stat.S_IMODE(os.stat(tmp_path / "glance_tokens.json").st_mode) == 0o600
    listed = store.list()
    assert listed[0]["label"] == "Pierre's iPhone" and listed[0]["used"] and "hash" not in listed[0]
    assert store.revoke(tid) and not store.valid(token) and not store.revoke(tid)


def test_at_most_ten_tokens_the_oldest_go(tmp_path):
    store = glance.TokenStore(str(tmp_path / "t.json"))
    issued = [store.issue(f"p{i}")[1] for i in range(12)]
    assert len(store.list()) == glance.MAX_TOKENS
    assert not store.valid(issued[0]) and not store.valid(issued[1]) and store.valid(issued[2])


def test_a_damaged_token_file_is_no_tokens(tmp_path):
    p = tmp_path / "t.json"
    p.write_text("{not json")
    store = glance.TokenStore(str(p))
    assert store.list() == [] and not store.valid("abc")
    _, tok = store.issue()
    assert store.valid(tok)


# ---- the routes, through the real login check ---------------------------------------

try:
    import webapp_modern as webapp
except Exception as exc:  # pragma: no cover - environment-dependent
    webapp = None
    _why = str(exc)

needs_webapp = pytest.mark.skipif(webapp is None, reason="webapp_modern unimportable here")


@pytest.fixture
def app(monkeypatch, tmp_path):
    monkeypatch.setattr(webapp, "_glance_tokens", glance.TokenStore(str(tmp_path / "glance_tokens.json")))
    monkeypatch.setattr(webapp.auth_mgr, "is_configured", lambda: True)          # a unit with a login
    monkeypatch.setattr(webapp, "_mesh_viking_name", lambda: "Yrsa Wolfsbane")
    return webapp.app


@needs_webapp
def test_glance_needs_a_login_or_a_glance_token(app):
    c = app.test_client()
    assert c.get("/api/glance").status_code == 401
    assert c.get("/api/glance", headers={"X-Ragnar-Glance": "nope"}).status_code == 401
    assert c.post("/api/glance/token", json={"label": "x"}).status_code == 401      # issuing needs the login

    with c.session_transaction() as s:
        s["authenticated"] = True
    r = c.post("/api/glance/token", json={"label": "iPhone widgets"})
    token = r.get_json()["token"]

    fresh = app.test_client()                                                      # no session: a widget
    r = fresh.get("/api/glance", headers={"X-Ragnar-Glance": token})
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    body = r.get_json()
    assert body["v"] == 1 and body["unit"]["name"] == "Yrsa Wolfsbane"
    assert set(body["stats"]) == {"hosts", "ports", "vulns", "creds", "files"}
    assert "recent" in body["alerts"] and isinstance(body["warnings"], list)

    # The token reads the glance and nothing else.
    for path in ("/api/status", "/api/net/watchtower", "/api/glance/tokens", "/api/net/mesh/messages"):
        assert fresh.get(path, headers={"X-Ragnar-Glance": token}).status_code == 401, path
    assert fresh.post("/api/glance/token", headers={"X-Ragnar-Glance": token}).status_code == 401
    assert fresh.post("/api/glance", headers={"X-Ragnar-Glance": token}).status_code in (401, 405)

    # Revoked, it reads nothing.
    tid = c.get("/api/glance/tokens").get_json()["tokens"][0]["id"]
    assert c.post("/api/glance/token/revoke", json={"id": tid}).get_json()["success"]
    assert fresh.get("/api/glance", headers={"X-Ragnar-Glance": token}).status_code == 401


@needs_webapp
def test_a_failing_section_is_left_out(app, monkeypatch):
    monkeypatch.setattr(webapp, "_wt_get", lambda: (_ for _ in ()).throw(RuntimeError("down")))
    c = app.test_client()
    with c.session_transaction() as s:
        s["authenticated"] = True
    body = c.get("/api/glance").get_json()
    assert "alerts" not in body and body["unit"]["name"] == "Yrsa Wolfsbane"


def test_cpu_temp_and_disk_readers(tmp_path):
    t = tmp_path / "temp"
    t.write_text("51234\n")
    assert glance.cpu_temp_c(str(t)) == pytest.approx(51.234)
    assert glance.cpu_temp_c(str(tmp_path / "missing")) is None
    assert 0 <= glance.disk_percent(str(tmp_path)) <= 100
