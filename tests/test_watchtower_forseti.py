"""Forseti (forseti-rf) verdict events through Watchtower: severity, de-dup key, auto-discovery."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import watchtower as wt  # noqa: E402


def _event(level, severity, bssid="aa:bb:cc:dd:ee:ff", detector="D1+D2", typ="new"):
    # The shape `forseti events` writes (forseti-rf 0.1.0a1, schema 1).
    return {"source": "forseti-rf", "schema": 1, "version": "0.1.0a1", "id": "3f0c9a1e5b7d2c44",
            "type": typ, "ts": "2026-12-01T22:15:15.494839Z", "first_seen": "2026-12-01T22:00:23Z",
            "level": level, "severity": severity, "module": "forseti", "detector": detector,
            "target": bssid, "bssid": bssid, "ssid": "homenet", "channels": [10, 36],
            "summary": f"{level} {detector} {bssid} (homenet): two radios, one network",
            "evidence": {"D1": {"clusters": [{"mean_ppm": -4.64}, {"mean_ppm": 6.56}]}}}


def test_selftest_passes():
    assert wt._self_test() == 0


def test_levels_map_to_severities():
    for level, sev in (("possible", "medium"), ("likely", "high"), ("confirmed", "critical")):
        a = wt.normalize(_event(level, sev), "forseti")
        assert a["severity"] == sev and a["codes"] == ["D1+D2"] and a["target"] == "aa:bb:cc:dd:ee:ff"
        assert a["title"].startswith(level) and a["ts"] > 1_700_000_000


def test_dedup_key_per_network_not_per_detector():
    a = wt.normalize(_event("confirmed", "critical", bssid="aa:bb:cc:dd:ee:01"), "forseti")
    b = wt.normalize(_event("confirmed", "critical", bssid="aa:bb:cc:dd:ee:02"), "forseti")
    upd = wt.normalize(_event("confirmed", "critical", bssid="aa:bb:cc:dd:ee:01", typ="update"), "forseti")
    assert a["key"] != b["key"]       # two impersonated networks stay two alerts
    assert a["key"] == upd["key"]     # an update of the same episode is the same standing condition


def test_jsonl_is_auto_discovered_with_its_label(tmp_path):
    p = tmp_path / "forseti.jsonl"
    p.write_text("\n".join(json.dumps(_event(lv, sv)) for lv, sv in
                           (("likely", "high"), ("confirmed", "critical"))) + "\n")
    # The default labels, but none of the default absolute paths: on a box where Ragnar's watchers run,
    # those point at live logs in /var/log/ragnar and would be read too.
    sources = {name: dict(meta, paths=[]) for name, meta in wt.DEFAULT_SOURCES.items()}
    w = wt.Watchtower(sources=sources, dirs=[str(tmp_path)], tail_only=False)
    got = w.poll()
    assert [a["severity"] for a in got] == ["high", "critical"]
    assert all(a["source"] == "forseti" and a["label"].startswith("Forseti") for a in got)
