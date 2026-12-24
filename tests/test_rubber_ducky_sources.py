"""Tests for the multi-source DuckyScript payload libraries.

Covers flat ``.txt`` collections (UndedInside/DuckyScriptPayloads), nested
``payload.txt`` collections (dsymbol/ducky-payloads, my-flipper-shits) and the
Hak5 layout through the shared source registry, plus install path-safety and
best-effort git clone/pull sync. Dry-run only: synthetic temp repos, no network
and no HID device access.
"""

import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "python"),
             os.path.join(HERE, "..")):
    if os.path.exists(os.path.join(cand, "rubber_ducky.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

import rubber_ducky as rd  # noqa: E402


GOOD_PAYLOAD = "REM Title: Good Payload\nREM Description: works\nDELAY 500\nSTRINGLN hi\n"
BAD_PAYLOAD = "REM Title: Bad Payload\nIF ($x == 1)\nSTRING half\n"


def _touch(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class PayloadSourcesBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = rd.Path(self.tmp.name)
        self.scripts = self.root / "rubber-ducky"
        self.scripts.mkdir()
        self.bases = self.root / "bases"
        self.bases.mkdir()
        self.env = mock.patch.dict(os.environ, {
            "DUCKYSCRIPT_PAYLOADS_DIR": str(self.root / "missing-duckyscript"),
            "DSYMBOL_DUCKY_DIR": str(self.root / "missing-dsymbol"),
            "FLIPPER_PAYLOADS_DIR": str(self.root / "missing-flipper"),
            "HAK5_DUCKY_DIR": str(self.root / "missing-hak5"),
            "RAGNAR_PAYLOAD_SOURCES_DIR": str(self.bases),
        }, clear=False)
        self.env.start()
        self.dir = mock.patch.object(rd, "DEFAULT_SCRIPTS_DIR", self.scripts)
        self.dir.start()
        self.hak5_dirs = mock.patch.object(
            rd, "_hak5_candidate_dirs", lambda: [self.root / "missing-hak5"])
        self.hak5_dirs.start()
        # Pin discovery to the temp tree: on a real box the boot auto-sync may
        # have cloned the small libraries into $HOME, which must not leak in.
        self.bases_patch = mock.patch.object(
            rd, "_payload_source_bases", lambda: [self.bases])
        self.bases_patch.start()
        rd._hak5_compat_cache.clear()
        rd._payload_sync_last.clear()

    def tearDown(self):
        self.bases_patch.stop()
        self.hak5_dirs.stop()
        self.dir.stop()
        self.env.stop()
        rd._hak5_compat_cache.clear()
        rd._payload_sync_last.clear()
        self.tmp.cleanup()

    def set_env(self, key, value):
        os.environ[key] = str(value)


class FlatSource(PayloadSourcesBase):
    def setUp(self):
        super().setUp()
        repo = self.root / "DuckyScriptPayloads"
        _touch(repo / "linux" / "revshell.txt", GOOD_PAYLOAD)
        _touch(repo / "windows" / "demo.txt", BAD_PAYLOAD)
        _touch(repo / "root_note.txt", GOOD_PAYLOAD)
        _touch(repo / "README.md", "# readme\n")
        _touch(repo / "windows" / "README.txt", "not a payload\n")
        self.set_env("DUCKYSCRIPT_PAYLOADS_DIR", repo)
        self.repo = repo

    def test_lists_flat_payloads_with_category_labels_and_compat(self):
        data = rd.list_payload_source("duckyscript")
        self.assertTrue(data["available"])
        self.assertEqual(data["id"], "duckyscript")
        self.assertEqual(data["count"], 3)
        self.assertEqual(data["compatible"], 2)
        by_rel = {p["rel"]: p for p in data["payloads"]}
        self.assertEqual(set(by_rel), {
            "linux/revshell.txt", "windows/demo.txt", "root_note.txt"})
        linux = by_rel["linux/revshell.txt"]
        self.assertEqual(linux["category"], "linux")
        self.assertEqual(linux["label"], "revshell")
        self.assertEqual(linux["name"], "revshell")
        self.assertEqual(linux["description"], "Good Payload")
        self.assertEqual(linux["source"], "duckyscript")
        self.assertEqual(linux["install_name"], "duckyscript_revshell.ducky")
        self.assertEqual(linux["compat"], "ok")
        self.assertEqual(linux["extra_files"], [])
        bad = by_rel["windows/demo.txt"]
        self.assertEqual(bad["compat"], "unsupported")
        self.assertTrue(bad["first_error"])
        root = by_rel["root_note.txt"]
        self.assertEqual(root["category"], "general")
        self.assertEqual(root["label"], "root_note")
        self.assertEqual(root["install_name"], "duckyscript_root_note.ducky")

    def test_install_flat_payload_and_refuse_traversal(self):
        result = rd.install_payload_from_source("duckyscript", "linux/revshell.txt")
        self.assertTrue(result["success"], result)
        self.assertEqual(result["name"], "duckyscript_revshell.ducky")
        self.assertEqual(result["compat"], "ok")
        self.assertEqual(result["source"], "duckyscript")
        written = (self.scripts / "duckyscript_revshell.ducky").read_text(encoding="utf-8")
        self.assertTrue(written.startswith(
            "REM Installed from the DuckyScriptPayloads (UndedInside) payload library: "
            "linux/revshell.txt\n"))
        self.assertIn("STRINGLN hi", written)
        duck = rd.RubberDuckyScript()
        self.assertTrue(duck.parse_ducky_format(written), duck.errors)

        # Outside-the-root symlink is refused even though the path string is clean.
        outside = self.root / "outside.txt"
        _touch(outside, GOOD_PAYLOAD)
        (self.repo / "linux" / "escape.txt").symlink_to(outside)
        escaped = rd.install_payload_from_source("duckyscript", "linux/escape.txt")
        self.assertFalse(escaped["success"])
        self.assertEqual(escaped["error"], "Invalid payload path")

        for rel in ("../windows/demo.txt", str(self.repo / "linux" / "revshell.txt"),
                    "windows/README.txt", "linux/nope.txt", ""):
            refused = rd.install_payload_from_source("duckyscript", rel)
            self.assertFalse(refused["success"], rel)
        self.assertEqual(sorted(p.name for p in self.scripts.iterdir()),
                         ["duckyscript_revshell.ducky"])


class PayloadDirSources(PayloadSourcesBase):
    def test_dsymbol_layout_with_companions(self):
        repo = self.root / "ducky-payloads"
        _touch(repo / "payloads" / "CapsLocked" / "payload.txt", GOOD_PAYLOAD)
        _touch(repo / "payloads" / "CapsLocked" / "cl.ps1", "Write-Host hi\n")
        _touch(repo / "payloads" / "CapsLocked" / "README.md", "readme\n")
        _touch(repo / "payloads" / "Broken" / "payload.txt", BAD_PAYLOAD)
        _touch(repo / "payloads" / "README.md", "not a payload\n")
        self.set_env("DSYMBOL_DUCKY_DIR", repo)
        data = rd.list_payload_source("dsymbol")
        self.assertTrue(data["available"])
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["compatible"], 1)
        by_rel = {p["rel"]: p for p in data["payloads"]}
        cap = by_rel["CapsLocked"]
        self.assertEqual(cap["category"], "general")
        self.assertEqual(cap["label"], "CapsLocked")
        self.assertEqual(cap["name"], "CapsLocked")
        self.assertEqual(cap["install_name"], "dsymbol_CapsLocked.ducky")
        self.assertEqual(cap["extra_files"], ["cl.ps1"])
        self.assertEqual(cap["source_short"], "dsymbol")
        installed = rd.install_payload_from_source("dsymbol", "CapsLocked")
        self.assertTrue(installed["success"], installed)
        self.assertEqual(installed["name"], "dsymbol_CapsLocked.ducky")
        written = (self.scripts / "dsymbol_CapsLocked.ducky").read_text(encoding="utf-8")
        self.assertIn("CapsLocked", written.splitlines()[0])
        for rel in ("../escape", "NoSuch", "CapsLocked/payload.txt"):
            self.assertFalse(
                rd.install_payload_from_source("dsymbol", rel)["success"], rel)

    def test_flipper_nested_layout(self):
        repo = self.root / "my-flipper-shits"
        _touch(repo / "GNU-Linux" / "Execution" / "Foo" / "payload.txt", GOOD_PAYLOAD)
        _touch(repo / "GNU-Linux" / "Execution" / "Foo" / "README.md", "readme\n")
        _touch(repo / "Windows" / "Credentials" / "Bar" / "payload.txt", BAD_PAYLOAD)
        self.set_env("FLIPPER_PAYLOADS_DIR", repo)
        data = rd.list_payload_source("flipper")
        self.assertTrue(data["available"])
        self.assertEqual(data["count"], 2)
        by_rel = {p["rel"]: p for p in data["payloads"]}
        foo = by_rel["GNU-Linux/Execution/Foo"]
        self.assertEqual(foo["category"], "GNU-Linux")
        self.assertEqual(foo["label"], "Execution/Foo")
        self.assertEqual(foo["name"], "Foo")
        self.assertEqual(foo["install_name"], "flipper_Execution_Foo.ducky")
        self.assertEqual(foo["compat"], "ok")
        installed = rd.install_payload_from_source("flipper", "GNU-Linux/Execution/Foo")
        self.assertTrue(installed["success"], installed)
        self.assertEqual(installed["name"], "flipper_Execution_Foo.ducky")

    def test_long_labels_get_a_hash_suffix(self):
        long_name = "X" * 220
        repo = self.root / "my-flipper-shits"
        _touch(repo / "OS" / "Cat" / long_name / "payload.txt", GOOD_PAYLOAD)
        self.set_env("FLIPPER_PAYLOADS_DIR", repo)
        payload = rd.list_payload_source("flipper")["payloads"][0]
        self.assertLessEqual(len(payload["install_name"]), 180)
        self.assertTrue(payload["install_name"].startswith("flipper_Cat_"))
        self.assertRegex(payload["install_name"], r"_[0-9a-f]{8}\.ducky$")

    def test_target_os_tags_and_installed_modified_state(self):
        repo = self.root / "my-flipper-shits"
        _touch(repo / "GNU-Linux" / "Execution" / "Sudo" / "payload.txt",
               "REM sudo demo\nSTRINGLN sudo apt-get update\n")
        _touch(repo / "Windows" / "Recon" / "PS" / "payload.txt",
               "REM ps demo\nSTRINGLN powershell -enc abc\n")
        _touch(repo / "MacOS" / "Recon" / "Apple" / "payload.txt",
               "REM mac demo\nSTRINGLN osascript -e 'return 1'\n")
        _touch(repo / "Misc" / "Recon" / "Plain" / "payload.txt", GOOD_PAYLOAD)
        self.set_env("FLIPPER_PAYLOADS_DIR", repo)
        data = rd.list_payload_source("flipper")
        by_name = {p["name"]: p for p in data["payloads"]}
        self.assertEqual(by_name["Sudo"]["target_os"], ["linux"])
        self.assertEqual(by_name["PS"]["target_os"], ["windows"])
        self.assertEqual(by_name["Apple"]["target_os"], ["macos"])
        self.assertEqual(by_name["Plain"]["target_os"], [])
        self.assertFalse(by_name["Sudo"]["installed"])

        rd.install_payload_from_source("flipper", "GNU-Linux/Execution/Sudo")
        data = rd.list_payload_source("flipper")
        by_name = {p["name"]: p for p in data["payloads"]}
        installed = by_name["Sudo"]
        self.assertTrue(installed["installed"])
        self.assertFalse(installed["installed_modified"])

        # Local edits show up as Modified until reinstalled.
        (self.scripts / installed["install_name"]).write_text(
            "REM edited locally\nSTRINGLN changed\n", encoding="utf-8")
        data = rd.list_payload_source("flipper")
        by_name = {p["name"]: p for p in data["payloads"]}
        self.assertTrue(by_name["Sudo"]["installed_modified"])

    def test_payload_details_source_metadata_and_traversal(self):
        repo = self.root / "my-flipper-shits"
        body = "REM Title: Detail Demo\nREM Description: shows details\nSTRINGLN sudo id\n"
        _touch(repo / "GNU-Linux" / "Cat" / "Detail" / "payload.txt", body)
        _touch(repo / "GNU-Linux" / "Cat" / "Detail" / "helper.sh", "echo hi\n")
        self.set_env("FLIPPER_PAYLOADS_DIR", repo)
        detail = rd.get_payload_source_details("flipper", "GNU-Linux/Cat/Detail")
        self.assertTrue(detail["success"], detail)
        self.assertEqual(detail["source"], "flipper")
        self.assertEqual(detail["label"], "Cat/Detail")
        self.assertEqual(detail["category"], "GNU-Linux")
        self.assertEqual(detail["description"], "Detail Demo")
        self.assertEqual(detail["content"], body)
        self.assertEqual(detail["install_name"], "flipper_Cat_Detail.ducky")
        self.assertEqual(detail["extra_files"], ["helper.sh"])
        self.assertEqual(detail["target_os"], ["linux"])
        self.assertEqual(detail["compat"], "ok")
        self.assertFalse(detail["installed"])

        for rel in ("../escape", "NoSuch", "GNU-Linux/Cat/Detail/payload.txt", ""):
            refused = rd.get_payload_source_details("flipper", rel)
            self.assertFalse(refused["success"], rel)
            self.assertTrue(refused.get("error"))
        unknown = rd.get_payload_source_details("does-not-exist", "x")
        self.assertFalse(unknown["success"])
        self.assertIn("Unknown payload source", unknown["error"])


class AggregationAndSync(PayloadSourcesBase):
    def _build_all_sources(self):
        hak5 = self.root / "usbrubberducky-payloads"
        _touch(hak5 / "payloads" / "library" / "recon" / "GoodDuck" / "payload.txt",
               GOOD_PAYLOAD)
        self.set_env("HAK5_DUCKY_DIR", hak5)
        self.hak5_dirs.stop()
        self.hak5_dirs = mock.patch.object(
            rd, "_hak5_candidate_dirs", lambda: [hak5])
        self.hak5_dirs.start()
        dc = self.root / "DuckyScriptPayloads"
        _touch(dc / "linux" / "one.txt", GOOD_PAYLOAD)
        self.set_env("DUCKYSCRIPT_PAYLOADS_DIR", dc)
        ds = self.root / "ducky-payloads"
        _touch(ds / "payloads" / "Two" / "payload.txt", BAD_PAYLOAD)
        self.set_env("DSYMBOL_DUCKY_DIR", ds)
        fl = self.root / "my-flipper-shits"
        _touch(fl / "OS" / "Cat" / "Three" / "payload.txt", GOOD_PAYLOAD)
        self.set_env("FLIPPER_PAYLOADS_DIR", fl)

    def test_list_payload_sources_aggregates_all_libraries(self):
        self._build_all_sources()
        data = rd.list_payload_sources()
        self.assertEqual(data["available_sources"], 4)
        self.assertEqual([s["id"] for s in data["sources"]],
                         ["hak5", "duckyscript", "dsymbol", "flipper"])
        self.assertEqual(data["count"], 4)
        self.assertEqual(data["compatible"], 3)
        self.assertEqual({p["install_name"] for p in data["payloads"]}, {
            "hak5_GoodDuck.ducky", "duckyscript_one.ducky",
            "dsymbol_Two.ducky", "flipper_Cat_Three.ducky"})
        for p in data["payloads"]:
            self.assertIn("source", p)
            self.assertTrue(p["source_short"])
        installed = rd.install_payload_from_source("hak5", "recon/GoodDuck")
        self.assertTrue(installed["success"], installed)
        self.assertEqual(installed["name"], "hak5_GoodDuck.ducky")
        self.assertEqual(installed["source"], "hak5")

    def test_missing_sources_report_unavailable(self):
        data = rd.list_payload_sources()
        self.assertEqual(data["available_sources"], 0)
        self.assertEqual(data["payloads"], [])
        self.assertEqual(data["count"], 0)
        self.assertEqual(len(data["sources"]), 4)
        for s in data["sources"]:
            self.assertFalse(s["available"])
            self.assertEqual(s["payloads"], [])
            self.assertTrue(s["repo_url"].startswith("https://github.com/"))
        missing = rd.install_payload_from_source("duckyscript", "linux/one.txt")
        self.assertFalse(missing["success"])
        self.assertIn("not found", missing["error"])
        unknown = rd.install_payload_from_source("does-not-exist", "x")
        self.assertFalse(unknown["success"])
        self.assertIn("Unknown payload source", unknown["error"])
        null = rd.list_payload_source("nope")
        self.assertFalse(null["available"])
        self.assertIn("Unknown payload source", null["error"])

    def test_unknown_source_sync_is_reported_not_raised(self):
        result = rd.sync_payload_sources(source="nope")
        self.assertFalse(result["ok"])
        self.assertIn("Unknown payload source", result["error"])

    def test_sync_clones_missing_then_pulls_existing(self):
        target = self.root / "missing-duckyscript"
        calls = []

        def fake_git(args, cwd, timeout):
            calls.append((args, str(cwd), timeout))
            return types.SimpleNamespace(returncode=0, stdout="Already up to date.\n",
                                         stderr="")

        with mock.patch.object(rd, "_run_git", fake_git):
            first = rd.sync_payload_sources(source="duckyscript", timeout=12)
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["ok_count"], 1)
        res = first["results"][0]
        self.assertEqual(res["action"], "clone")
        self.assertEqual(res["dir"], str(target))
        self.assertEqual(calls[0][0],
                         ["clone", "--depth", "1",
                          "https://github.com/UndedInside/DuckyScriptPayloads.git",
                          str(target)])
        self.assertEqual(calls[0][1], str(target.parent))
        self.assertEqual(calls[0][2], 12)

        # Once cloned, the same source is updated with git pull --ff-only.
        _touch(target / "linux" / "one.txt", GOOD_PAYLOAD)
        (target / ".git").mkdir()
        calls.clear()
        with mock.patch.object(rd, "_run_git", fake_git):
            second = rd.sync_payload_sources(source="duckyscript", timeout=12)
        self.assertTrue(second["ok"], second)
        self.assertEqual(second["results"][0]["action"], "pull")
        self.assertFalse(second["results"][0]["changed"])
        self.assertEqual(calls[0][0], ["pull", "--ff-only"])
        self.assertEqual(calls[0][1], str(target.resolve()))

    def test_sync_reports_timeout_and_failure_without_raising(self):
        def timeout_git(args, cwd, timeout):
            raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)

        with mock.patch.object(rd, "_run_git", timeout_git):
            result = rd.sync_payload_sources(source="dsymbol", timeout=5)
        self.assertFalse(result["ok"])
        res = result["results"][0]
        self.assertEqual(res["source"], "dsymbol")
        self.assertIn("timed out", res["error"])

        def fail_git(args, cwd, timeout):
            return types.SimpleNamespace(returncode=128, stdout="",
                                         stderr="fatal: not a git repository")

        with mock.patch.object(rd, "_run_git", fail_git):
            result = rd.sync_payload_sources(source="duckyscript", timeout=5)
        self.assertFalse(result["ok"])
        self.assertEqual(result["results"][0]["action"], "clone")
        self.assertIn("fatal:", result["results"][0]["error"])

    def test_auto_sync_only_touches_small_or_existing_sources(self):
        calls = []

        def fake_git(args, cwd, timeout):
            calls.append((args, str(cwd)))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(rd, "_run_git", fake_git):
            result = rd.sync_payload_sources(auto=True, timeout=5)
        ids = [r["source"] for r in result["results"]]
        self.assertEqual(ids, ["duckyscript", "dsymbol"])
        self.assertNotIn("hak5", ids)
        self.assertNotIn("flipper", ids)
        # A second auto call inside the throttle window is served from cache.
        with mock.patch.object(rd, "_run_git", fake_git):
            again = rd.sync_payload_sources(auto=True, timeout=5)
        self.assertTrue(all(r.get("throttled") for r in again["results"]))
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
