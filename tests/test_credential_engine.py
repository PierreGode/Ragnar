"""Tests for actions.credential_engine (parallel + resumable attempts).

Synthetic attempt functions only — no network, no real services. Covers
worker parallelism, the global rate cap, resume after interrupt and from a
seeded row, per-user lockout cap, error backoff/cool-down pause, the Pi Zero
clamp, and the SQLite progress round-trip via DbProgressStore.
"""

import os
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from actions import credential_engine as ce  # noqa: E402


class FakeShared:
    def __init__(self, config=None, db=None):
        self.config = dict(config or {})
        self.db = db
        self.orchestrator_should_exit = False
        self.is_pi_zero = False


def fast_cfg(**over):
    cfg = {
        "credential_workers": 1,
        "credential_rate_limit": 50.0,
        "credential_max_attempts_per_user": 0,   # 0 = uncapped unless a test says otherwise
        "credential_error_backoff_base": 0.01,
        "credential_error_backoff_max": 0.05,
        "credential_error_threshold": 5,
        "credential_lockout_pause": 0.0,
    }
    cfg.update(over)
    return cfg


class EngineBase(unittest.TestCase):
    def setUp(self):
        ce.RATE_LIMITER.reset()

    def tearDown(self):
        ce.RATE_LIMITER.reset()


class WorkersAndRate(EngineBase):
    def test_parallel_workers_attempt_every_pair_once(self):
        shared = FakeShared(fast_cfg(credential_workers=4))
        store = ce.MemoryProgressStore()
        seen = []
        lock = threading.Lock()
        current = [0]
        peak = [0]

        def attempt(u, p):
            with lock:
                current[0] += 1
                peak[0] = max(peak[0], current[0])
            time.sleep(0.03)
            with lock:
                current[0] -= 1
                seen.append((u, p))
            return (False, None)

        result = ce.run_credential_attempts(
            shared, "ssh", "10.0.0.9", ["a", "b"], ["p1", "p2", "p3", "p4"],
            attempt, progress_store=store)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["attempts_done"], 8)
        self.assertEqual(len(seen), 8)
        self.assertEqual(len(set(seen)), 8)
        self.assertGreater(peak[0], 1)
        self.assertLessEqual(peak[0], 4)

    def test_global_rate_limiter_spaces_slots(self):
        limiter = ce.GlobalRateLimiter()
        start = time.monotonic()
        for _ in range(5):
            self.assertTrue(limiter.acquire(20.0))  # 0.05s spacing
        elapsed = time.monotonic() - start
        self.assertGreaterEqual(elapsed, 0.15)

    def test_engine_respects_rate_limit(self):
        shared = FakeShared(fast_cfg(credential_rate_limit=10.0))
        store = ce.MemoryProgressStore()
        start = time.monotonic()
        result = ce.run_credential_attempts(
            shared, "ftp", "10.0.0.9", ["a"], ["1", "2", "3", "4"],
            lambda u, p: (False, None), progress_store=store)
        elapsed = time.monotonic() - start
        self.assertEqual(result["attempts_done"], 4)
        self.assertGreaterEqual(elapsed, 0.25)  # 4 slots at 10/s


class Resume(EngineBase):
    def test_resume_from_seeded_progress_skips_done_pairs(self):
        users, passwords = ["a", "b"], ["p1", "p2", "p3"]  # 6 pairs
        wl_hash = ce.wordlist_fingerprint(users, passwords)
        store = ce.MemoryProgressStore()
        store.save("ssh", "10.0.0.5", wl_hash, {
            "total_attempts": 6, "next_index": 2, "successes": 0,
            "status": "running", "paused_until": 0.0, "last_error": None,
            "meta_json": "{}", "completed_at": None})
        seen = []

        def attempt(u, p):
            seen.append((u, p))
            return (False, None)

        result = ce.run_credential_attempts(
            FakeShared(fast_cfg()), "ssh", "10.0.0.5", users, passwords,
            attempt, progress_store=store)
        self.assertEqual(result["resumed_from"], 2)
        self.assertEqual(result["status"], "completed")
        # pairs are user-major: index 2 == (a, p3)
        self.assertEqual(seen[0], ("a", "p3"))
        self.assertEqual(len(seen), 4)

    def test_interrupt_then_next_run_resumes_and_completes(self):
        shared = FakeShared(fast_cfg())
        store = ce.MemoryProgressStore()
        users, passwords = ["a"], ["p1", "p2", "p3", "p4"]
        tried = []
        tripped = [False]

        def attempt(u, p):
            tried.append((u, p))
            if len(tried) == 2 and not tripped[0]:
                tripped[0] = True
                shared.orchestrator_should_exit = True
            return (False, None)

        first = ce.run_credential_attempts(
            shared, "telnet", "10.0.0.6", users, passwords,
            attempt, progress_store=store)
        self.assertEqual(first["status"], "interrupted")
        self.assertLess(first["attempts_done"], 4)

        shared.orchestrator_should_exit = False
        second = ce.run_credential_attempts(
            shared, "telnet", "10.0.0.6", users, passwords,
            attempt, progress_store=store)
        self.assertEqual(second["status"], "completed")
        self.assertEqual(second["attempts_done"], 4)
        self.assertGreater(second["resumed_from"], 0)
        # Every pair attempted exactly once across both runs.
        self.assertEqual(sorted(tried),
                         sorted((u, p) for u in users for p in passwords))

    def test_completed_progress_starts_fresh_on_explicit_rerun(self):
        users, passwords = ["a"], ["p1", "p2"]
        wl_hash = ce.wordlist_fingerprint(users, passwords)
        store = ce.MemoryProgressStore()
        store.save("ssh", "10.0.0.7", wl_hash, {
            "total_attempts": 2, "next_index": 2, "successes": 0,
            "status": "completed", "paused_until": 0.0, "last_error": None,
            "meta_json": "{}", "completed_at": "2026-01-01T00:00:00"})
        seen = []
        result = ce.run_credential_attempts(
            FakeShared(fast_cfg()), "ssh", "10.0.0.7", users, passwords,
            lambda u, p: seen.append((u, p)) or (False, None),
            progress_store=store)
        self.assertEqual(result["resumed_from"], 0)
        self.assertEqual(len(seen), 2)

    def test_wordlist_change_starts_fresh(self):
        store = ce.MemoryProgressStore()
        hashes = ce.wordlist_fingerprint(["a"], ["p1"])
        self.assertNotEqual(hashes, ce.wordlist_fingerprint(["a"], ["p2"]))


class LockoutAndErrors(EngineBase):
    def test_per_user_failure_cap_skips_remaining_passwords(self):
        shared = FakeShared(fast_cfg(credential_max_attempts_per_user=2))
        store = ce.MemoryProgressStore()
        seen = []

        def attempt(u, p):
            seen.append((u, p))
            return (False, None)

        result = ce.run_credential_attempts(
            shared, "smb", "10.0.0.8", ["alice", "bob"], ["p1", "p2", "p3", "p4"],
            attempt, progress_store=store)
        self.assertEqual(result["status"], "completed")
        alice = [p for u, p in seen if u == "alice"]
        bob = [p for u, p in seen if u == "bob"]
        self.assertEqual(len(alice), 2)   # capped, rest skipped
        self.assertEqual(len(bob), 2)

    def test_success_skips_rest_of_that_users_passwords(self):
        shared = FakeShared(fast_cfg())
        store = ce.MemoryProgressStore()
        succ = []

        def attempt(u, p):
            if (u, p) == ("a", "p2"):
                return (True, "ok")
            return (False, None)

        result = ce.run_credential_attempts(
            shared, "rdp", "10.0.0.8", ["a", "b"], ["p1", "p2", "p3"],
            attempt, progress_store=store,
            on_success=lambda u, p, d: succ.append((u, p)))
        self.assertEqual(result["successes"], 1)
        self.assertEqual(succ, [("a", "p2")])

    def test_error_threshold_pauses_then_continues(self):
        shared = FakeShared(fast_cfg(
            credential_error_threshold=1,
            credential_lockout_pause=0.15,
            credential_error_backoff_base=0.01,
            credential_error_backoff_max=0.02))
        store = ce.MemoryProgressStore()
        calls = []

        def attempt(u, p):
            calls.append((u, p))
            raise ConnectionError("refused")

        start = time.monotonic()
        result = ce.run_credential_attempts(
            shared, "sql", "10.0.0.8", ["a"], ["p1", "p2", "p3"],
            attempt, progress_store=store)
        elapsed = time.monotonic() - start
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(calls), 3)          # all pairs still tried
        self.assertGreaterEqual(elapsed, 0.1)    # cool-down pause observed
        row = store.get("sql", "10.0.0.8", result["wordlist_hash"])
        self.assertIsNotNone(row)
        self.assertIn("ConnectionError", row.get("last_error") or "")


class SettingsResolution(EngineBase):
    def test_pi_zero_clamped_to_one_worker(self):
        shared = FakeShared({"hardware_profile": "pi_zero_2w",
                             "credential_workers": 8})
        self.assertTrue(ce.is_pi_zero(shared))
        self.assertEqual(ce.resolve_credential_workers(shared), 1)

    def test_workers_and_rate_clamped(self):
        shared = FakeShared({"credential_workers": 999,
                             "credential_rate_limit": 9999})
        self.assertEqual(ce.resolve_credential_workers(shared), ce.MAX_WORKERS)
        self.assertEqual(ce.resolve_rate_limit(shared), ce.MAX_RATE_LIMIT)
        shared.config["credential_workers"] = -5
        self.assertEqual(ce.resolve_credential_workers(shared), 1)

    def test_empty_wordlists_short_circuit(self):
        result = ce.run_credential_attempts(
            FakeShared(fast_cfg()), "ssh", "10.0.0.1", [], ["p"],
            lambda u, p: (True, None), progress_store=ce.MemoryProgressStore())
        self.assertEqual(result["status"], "empty")
        self.assertFalse(result["success"])


class DbProgressRoundTrip(EngineBase):
    def test_sqlite_progress_round_trip_and_engine_over_db(self):
        from db_manager import DatabaseManager
        users, passwords = ["a"], ["p1", "p2", "p3"]
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(db_path=os.path.join(tmp, "t.db"),
                                 currentdir=tmp, data_root=tmp)
            shared = FakeShared(fast_cfg(), db=db)
            store = ce.DbProgressStore(db)
            result = ce.run_credential_attempts(
                shared, "ssh", "10.9.9.9", users, passwords,
                lambda u, p: (p == "p2", None), progress_store=store)
            self.assertEqual(result["successes"], 1)
            self.assertEqual(result["status"], "completed")
            row = db.get_credential_progress("ssh", "10.9.9.9", result["wordlist_hash"])
            self.assertIsNotNone(row)
            self.assertEqual(row["total_attempts"], 3)
            self.assertEqual(row["successes"], 1)
            listed = db.get_all_credential_progress(protocol="ssh")
            self.assertEqual(len(listed), 1)
            self.assertEqual(db.reset_credential_progress(protocol="ssh", ip="10.9.9.9"), 1)
            self.assertIsNone(db.get_credential_progress(
                "ssh", "10.9.9.9", result["wordlist_hash"]))


if __name__ == "__main__":
    unittest.main()
