"""Tests for wordlist_manager (Config -> Security wordlist card backend).

Covers validation/path safety, upload caps, select/delete protection,
preview, and rule-based mutation. Pure filesystem, no network.
"""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import wordlist_manager as wm  # noqa: E402


class FakeShared:
    def __init__(self, root):
        self.currentdir = root
        self.dictionarydir = os.path.join(root, "data", "input", "dictionary")
        self.config = {}
        self.usersfile = os.path.join(self.dictionarydir, "users.txt")
        self.passwordsfile = os.path.join(self.dictionarydir, "passwords.txt")
        self.refreshed = 0

    def _refresh_wordlist_paths(self):
        self.refreshed += 1
        active = wm.get_active_names(self)
        self.usersfile = os.path.join(self.dictionarydir, active["users"])
        self.passwordsfile = os.path.join(self.dictionarydir, active["passwords"])


class WordlistManagerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.shared = FakeShared(self.root)
        os.makedirs(self.shared.dictionarydir, exist_ok=True)
        wm._META_CACHE.clear()

    def tearDown(self):
        wm._META_CACHE.clear()
        self.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.shared.dictionarydir, name)

    def write(self, name, text):
        p = self.path(name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p


class NameAndPathSafety(WordlistManagerBase):
    def test_normalize_appends_txt_and_accepts_safe_names(self):
        self.assertEqual(wm.normalize_name("admins"), "admins.txt")
        self.assertEqual(wm.normalize_name("a-b_c.1.txt"), "a-b_c.1.txt")

    def test_normalize_rejects_traversal_and_separators(self):
        for bad in ("../evil.txt", "sub/dir.txt", "a\\b.txt", ".hidden.txt",
                    "", "  ", "has space.txt", "evil\x00.txt", "x" * 70 + ".txt"):
            with self.assertRaises(wm.WordlistError, msg=repr(bad)):
                wm.normalize_name(bad)

    def test_symlinked_wordlist_is_rejected(self):
        outside = os.path.join(self.root, "outside.txt")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("secret\n")
        os.symlink(outside, self.path("link.txt"))
        with self.assertRaises(wm.WordlistError):
            wm.read_wordlist_preview(self.shared, "link.txt")
        with self.assertRaises(wm.WordlistError):
            wm.save_uploaded_wordlist(self.shared, b"x\n", name="link.txt", overwrite=True)


class Upload(WordlistManagerBase):
    def test_upload_writes_lines_and_metadata(self):
        meta = wm.save_uploaded_wordlist(
            self.shared, b"alice\n\nbob\n", filename="team users.txt".replace(" ", "_"))
        self.assertEqual(meta["name"], "team_users.txt")
        self.assertEqual(meta["line_count"], 2)
        self.assertEqual(len(meta["sha256"]), 64)
        with open(self.path("team_users.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "alice\nbob\n")
        # 0600 on POSIX
        if os.name == "posix":
            self.assertEqual(oct(os.stat(self.path("team_users.txt")).st_mode)[-3:], "600")

    def test_upload_conflict_without_overwrite(self):
        wm.save_uploaded_wordlist(self.shared, b"a\n", name="dup.txt")
        with self.assertRaises(wm.WordlistConflict) as ctx:
            wm.save_uploaded_wordlist(self.shared, b"b\n", name="dup.txt")
        self.assertEqual(ctx.exception.status, 409)
        meta = wm.save_uploaded_wordlist(self.shared, b"b\n", name="dup.txt", overwrite=True)
        self.assertEqual(meta["line_count"], 1)

    def test_upload_rejects_binary_empty_and_non_utf8(self):
        for raw in (b"", b"a\x00b\n", b"\xff\xfe invalid\n"):
            with self.assertRaises(wm.WordlistError, msg=repr(raw[:8])):
                wm.save_uploaded_wordlist(self.shared, raw, name="bad.txt")
        self.assertFalse(os.path.exists(self.path("bad.txt")))

    def test_upload_caps_bytes_and_lines(self):
        big = b"a\n" * (wm.MAX_WORDLIST_BYTES // 2 + 10)
        with self.assertRaises(wm.WordlistError):
            wm.save_uploaded_wordlist(self.shared, big, name="big.txt")
        many = ("\n".join("u%d" % i for i in range(wm.MAX_WORDLIST_LINES + 1))).encode()
        # keep under byte cap by using short lines but still over line cap
        many = ("\n".join("x" for _ in range(wm.MAX_WORDLIST_LINES + 1))).encode("utf-8")
        with self.assertRaises(wm.WordlistError):
            wm.save_uploaded_wordlist(self.shared, many, name="many.txt")


class ListPreviewSelectDelete(WordlistManagerBase):
    def setUp(self):
        super().setUp()
        self.write("users.txt", "alice\nbob\n")
        self.write("passwords.txt", "pw1\npw2\npw3\n")
        self.write("extra.txt", "carol\n")

    def test_list_marks_active_and_counts(self):
        data = wm.list_wordlists(self.shared)
        names = {f["name"]: f for f in data["files"]}
        self.assertEqual(names["passwords.txt"]["line_count"], 3)
        self.assertTrue(names["passwords.txt"]["is_active_passwords"])
        self.assertTrue(names["users.txt"]["is_active_users"])
        self.assertFalse(names["extra.txt"]["is_active_users"])
        self.assertEqual(data["active"], {"users": "users.txt", "passwords": "passwords.txt"})

    def test_preview_truncates_and_404s(self):
        preview = wm.read_wordlist_preview(self.shared, "passwords.txt", limit=2)
        self.assertEqual(preview["lines"], ["pw1", "pw2"])
        self.assertTrue(preview["truncated"])
        with self.assertRaises(wm.WordlistNotFound) as ctx:
            wm.read_wordlist_preview(self.shared, "missing.txt")
        self.assertEqual(ctx.exception.status, 404)

    def test_select_updates_config_and_refreshes_paths(self):
        result = wm.select_wordlist(self.shared, "passwords", "extra.txt")
        self.assertEqual(result["active"]["passwords"], "extra.txt")
        self.assertEqual(self.shared.config[wm.PASSWORDS_CONFIG_KEY], "extra.txt")
        self.assertTrue(self.shared.passwordsfile.endswith("extra.txt"))
        self.assertGreaterEqual(self.shared.refreshed, 1)
        with self.assertRaises(wm.WordlistError):
            wm.select_wordlist(self.shared, "bogus", "extra.txt")
        with self.assertRaises(wm.WordlistNotFound):
            wm.select_wordlist(self.shared, "users", "nope.txt")

    def test_delete_protects_active_lists(self):
        with self.assertRaises(wm.WordlistConflict):
            wm.delete_wordlist(self.shared, "users.txt")
        result = wm.delete_wordlist(self.shared, "extra.txt")
        self.assertFalse(os.path.exists(self.path("extra.txt")))
        self.assertNotIn("extra.txt", {f["name"] for f in result["files"]})
        with self.assertRaises(wm.WordlistNotFound):
            wm.delete_wordlist(self.shared, "extra.txt")


class Mutate(WordlistManagerBase):
    def setUp(self):
        super().setUp()
        self.write("base.txt", "pass\n")

    def test_mutate_applies_rules_and_dedupes(self):
        meta = wm.mutate_wordlist(
            self.shared, "base.txt", "mutated.txt",
            {"capitalize": True, "append_digits": True, "suffixes": ["!"]})
        self.assertEqual(meta["name"], "mutated.txt")
        with open(self.path("mutated.txt"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertIn("pass", lines)
        self.assertIn("Pass", lines)
        self.assertIn("pass0", lines)
        self.assertIn("pass!", lines)
        self.assertEqual(len(lines), len(set(lines)))
        self.assertEqual(meta["source"], "base.txt")

    def test_mutate_requires_rule_and_distinct_name(self):
        with self.assertRaises(wm.WordlistError):
            wm.mutate_wordlist(self.shared, "base.txt", "out.txt", {})
        with self.assertRaises(wm.WordlistConflict):
            wm.mutate_wordlist(self.shared, "base.txt", "base.txt",
                               {"uppercase": True})
        with self.assertRaises(wm.WordlistError):
            wm.mutate_wordlist(self.shared, "base.txt", "out2.txt",
                               {"suffixes": ["x" * 17]})

    def test_mutate_leet_and_years(self):
        meta = wm.mutate_wordlist(
            self.shared, "base.txt", "leet.txt",
            {"leet": True, "append_years": True})
        with open(self.path("leet.txt"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertIn("p455", lines)
        self.assertIn("pass2026", lines)


if __name__ == "__main__":
    unittest.main()
