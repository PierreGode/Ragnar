"""credential_engine.py - Shared parallel, resumable credential-attempt engine.

Helper module used by the SSH/FTP/SMB/RDP/Telnet/SQL connectors. It is not
itself an action (``BYPASS_ACTION_MODULE`` keeps it out of actions.json).

Features:
- Bounded per-host worker pool (config ``credential_workers``; Pi Zero is
  always clamped to a single worker).
- Global attempt rate cap (``credential_rate_limit`` attempts/second) shared
  across all protocol runs in this process.
- Per-host progress persisted in SQLite (``credential_progress`` table in the
  active network database), keyed by protocol + IP + wordlist fingerprint, so
  an interrupted run resumes where it left off instead of starting over.
- Lockout protection: per-user failure cap (``credential_max_attempts_per_user``),
  skip remaining passwords for a user once one succeeds, exponential backoff on
  connection errors, and a persisted cool-down pause after repeated connection
  errors (``credential_error_threshold`` / ``credential_lockout_pause``).

Only attempts credentials the operator explicitly supplied via the active
wordlists. It does not bundle, generate, download or harvest credentials.
"""

import hashlib
import json
import logging
import os
import threading
import time
from datetime import datetime

from logger import Logger

# Helper modules should not be registered as runnable actions
BYPASS_ACTION_MODULE = True

logger = Logger(name="credential_engine.py", level=logging.DEBUG)

DEFAULT_WORKERS = 1
MAX_WORKERS = 16
DEFAULT_RATE_LIMIT = 1.0
MIN_RATE_LIMIT = 0.1
MAX_RATE_LIMIT = 50.0
DEFAULT_MAX_ATTEMPTS_PER_USER = 5
MAX_ATTEMPTS_PER_USER_CAP = 1000
DEFAULT_ERROR_BACKOFF_BASE = 1.0
DEFAULT_ERROR_BACKOFF_MAX = 30.0
DEFAULT_ERROR_THRESHOLD = 5
DEFAULT_LOCKOUT_PAUSE = 60.0
MAX_LOCKOUT_PAUSE = 3600.0

_DEVICE_MODEL_CACHE = None


def _device_model():
    """Read the Pi model string once (empty string when unavailable)."""
    global _DEVICE_MODEL_CACHE
    if _DEVICE_MODEL_CACHE is None:
        try:
            with open("/proc/device-tree/model", "rb") as fh:
                _DEVICE_MODEL_CACHE = fh.read().decode("utf-8", "ignore").strip("\x00")
        except OSError:
            _DEVICE_MODEL_CACHE = ""
    return _DEVICE_MODEL_CACHE


def is_pi_zero(shared_data):
    """True when the configured/detected hardware is a Pi Zero class board."""
    cfg = getattr(shared_data, "config", {}) or {}
    profile = str(cfg.get("hardware_profile") or "").strip().lower()
    if profile.startswith("pi_zero"):
        return True
    name = str(cfg.get("hardware_profile_name") or "").strip().lower()
    if "zero" in name:
        return True
    if bool(getattr(shared_data, "is_pi_zero", False)):
        return True
    return "zero" in _device_model().lower()


def _cfg_float(cfg, key, default):
    try:
        value = float(cfg.get(key, default))
    except (TypeError, ValueError):
        return float(default)
    if value != value:  # NaN
        return float(default)
    return value


def _cfg_int(cfg, key, default):
    try:
        return int(float(cfg.get(key, default)))
    except (TypeError, ValueError):
        return int(default)


def resolve_credential_workers(shared_data):
    """Effective worker count (1..MAX_WORKERS, always 1 on Pi Zero)."""
    if is_pi_zero(shared_data):
        return 1
    cfg = getattr(shared_data, "config", {}) or {}
    value = _cfg_int(cfg, "credential_workers", DEFAULT_WORKERS)
    return max(1, min(value, MAX_WORKERS))


def resolve_rate_limit(shared_data):
    """Effective global attempts/second cap."""
    cfg = getattr(shared_data, "config", {}) or {}
    value = _cfg_float(cfg, "credential_rate_limit", DEFAULT_RATE_LIMIT)
    return max(MIN_RATE_LIMIT, min(value, MAX_RATE_LIMIT))


def resolve_max_attempts_per_user(shared_data):
    cfg = getattr(shared_data, "config", {}) or {}
    value = _cfg_int(cfg, "credential_max_attempts_per_user", DEFAULT_MAX_ATTEMPTS_PER_USER)
    return max(0, min(value, MAX_ATTEMPTS_PER_USER_CAP))


def resolve_error_backoff(shared_data):
    cfg = getattr(shared_data, "config", {}) or {}
    base = max(0.0, min(_cfg_float(cfg, "credential_error_backoff_base", DEFAULT_ERROR_BACKOFF_BASE), 300.0))
    ceiling = max(base, min(_cfg_float(cfg, "credential_error_backoff_max", DEFAULT_ERROR_BACKOFF_MAX), 600.0))
    return base, ceiling


def resolve_error_threshold(shared_data):
    cfg = getattr(shared_data, "config", {}) or {}
    value = _cfg_int(cfg, "credential_error_threshold", DEFAULT_ERROR_THRESHOLD)
    return max(1, min(value, 100))


def resolve_lockout_pause(shared_data):
    cfg = getattr(shared_data, "config", {}) or {}
    value = _cfg_float(cfg, "credential_lockout_pause", DEFAULT_LOCKOUT_PAUSE)
    return max(0.0, min(value, MAX_LOCKOUT_PAUSE))


def describe_settings(shared_data):
    """Resolved credential-engine settings for the API/UI."""
    base, ceiling = resolve_error_backoff(shared_data)
    return {
        "workers": resolve_credential_workers(shared_data),
        "configured_workers": _cfg_int(getattr(shared_data, "config", {}) or {},
                                       "credential_workers", DEFAULT_WORKERS),
        "pi_zero_clamped": is_pi_zero(shared_data),
        "rate_limit": resolve_rate_limit(shared_data),
        "max_attempts_per_user": resolve_max_attempts_per_user(shared_data),
        "error_threshold": resolve_error_threshold(shared_data),
        "lockout_pause": resolve_lockout_pause(shared_data),
        "error_backoff_base": base,
        "error_backoff_max": ceiling,
    }


def load_active_wordlists(shared_data):
    """Read the active users/passwords wordlists fresh from disk.

    Returns ``(users, passwords)`` with blank lines dropped. Falls back to the
    built-in filenames only when the configured selection is unreadable, so
    changing the selection in the UI takes effect on the next run without a
    restart.
    """
    try:
        import wordlist_manager
        names = wordlist_manager.get_active_names(shared_data)
    except Exception:
        names = {"users": "users.txt", "passwords": "passwords.txt"}
    ddir = getattr(shared_data, "dictionarydir", None)
    if not ddir:
        current = getattr(shared_data, "currentdir", None) or os.getcwd()
        ddir = os.path.join(current, "data", "input", "dictionary")

    def _read(name):
        path = os.path.join(ddir, name)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return [line.rstrip("\r\n") for line in fh if line.rstrip("\r\n") != ""]
        except OSError:
            return []

    users = _read(names.get("users") or "users.txt")
    passwords = _read(names.get("passwords") or "passwords.txt")
    if not users:
        users = _read("users.txt")
    if not passwords:
        passwords = _read("passwords.txt")
    return users, passwords


class GlobalRateLimiter:
    """Process-wide pacing of credential attempts (strict spacing, no bursts)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next_slot = 0.0

    def reset(self):
        with self._lock:
            self._next_slot = 0.0

    def acquire(self, rate_per_sec, stop_check=None, sleep_fn=time.sleep, mono_fn=time.monotonic):
        """Wait for the next global attempt slot. Returns False if stopped."""
        if rate_per_sec <= 0:
            return True
        interval = 1.0 / rate_per_sec
        with self._lock:
            now = mono_fn()
            slot = max(now, self._next_slot)
            self._next_slot = slot + interval
        while True:
            if stop_check and stop_check():
                return False
            delay = slot - mono_fn()
            if delay <= 0:
                return True
            sleep_fn(min(delay, 0.1))


RATE_LIMITER = GlobalRateLimiter()


def wordlist_fingerprint(users, passwords):
    """Stable fingerprint of the exact credential pair space."""
    digest = hashlib.sha256()
    digest.update(b"ragnar-cred-v1\x00")
    for user in users:
        digest.update(b"u")
        digest.update(str(user).encode("utf-8", "surrogatepass"))
        digest.update(b"\x00")
    digest.update(b"p\x00")
    for password in passwords:
        digest.update(b"p")
        digest.update(str(password).encode("utf-8", "surrogatepass"))
        digest.update(b"\x00")
    return digest.hexdigest()[:32]


class MemoryProgressStore:
    """In-memory progress store (used in tests / when no DB is available)."""

    def __init__(self):
        self.rows = {}

    def get(self, protocol, ip, wordlist_hash):
        row = self.rows.get((protocol, ip, wordlist_hash))
        return dict(row) if row else None

    def save(self, protocol, ip, wordlist_hash, state):
        row = dict(state)
        row.update(protocol=protocol, ip=ip, wordlist_hash=wordlist_hash)
        self.rows[(protocol, ip, wordlist_hash)] = row


class DbProgressStore:
    """Persists progress through the active network DatabaseManager."""

    def __init__(self, db):
        self.db = db

    def get(self, protocol, ip, wordlist_hash):
        return self.db.get_credential_progress(protocol, ip, wordlist_hash)

    def save(self, protocol, ip, wordlist_hash, state):
        self.db.save_credential_progress(
            protocol, ip, wordlist_hash,
            total_attempts=state.get("total_attempts", 0),
            next_index=state.get("next_index", 0),
            successes=state.get("successes", 0),
            status=state.get("status", "pending"),
            paused_until=state.get("paused_until", 0.0) or 0.0,
            last_error=state.get("last_error"),
            meta_json=state.get("meta_json") or "{}",
            completed_at=state.get("completed_at"),
        )


def _default_store(shared_data):
    db = getattr(shared_data, "db", None)
    if db is not None and hasattr(db, "get_credential_progress") and hasattr(db, "save_credential_progress"):
        return DbProgressStore(db)
    return MemoryProgressStore()


def reset_credential_progress(shared_data, protocol=None, ip=None):
    """Clear persisted progress rows for a host/protocol (e.g. stale creds)."""
    db = getattr(shared_data, "db", None)
    if db is None or not hasattr(db, "reset_credential_progress"):
        return 0
    try:
        return db.reset_credential_progress(protocol=protocol, ip=ip)
    except Exception as exc:
        logger.warning(f"Could not reset credential progress ({protocol}/{ip}): {exc}")
        return 0


def _sleep_interruptible(seconds, stop_check, sleep_fn=time.sleep):
    """Sleep in short slices; returns False when stopped early."""
    remaining = max(0.0, float(seconds))
    while remaining > 0:
        if stop_check and stop_check():
            return False
        chunk = min(remaining, 0.1)
        sleep_fn(chunk)
        remaining -= chunk
    return not (stop_check and stop_check())


def run_credential_attempts(
    shared_data,
    protocol,
    ip,
    users,
    passwords,
    attempt_fn,
    *,
    on_success=None,
    stop_on_first_success=False,
    progress_store=None,
    log=None,
    sleep_fn=time.sleep,
    wall_clock=time.time,
):
    """Run credential pairs against *ip* with parallel workers and resume.

    *attempt_fn(user, password)* must return ``(ok, detail)`` (or a plain
    truthy/falsy value). Exceptions from it are treated as transient connection
    errors and trigger backoff/lockout protection instead of aborting the run.
    *on_success(user, password, detail)* is invoked once per accepted pair.
    """
    log = log or logger
    users = [str(u) for u in (users or []) if str(u) != ""]
    passwords = [str(p) for p in (passwords or []) if str(p) != ""]
    total = len(users) * len(passwords)
    cfg = getattr(shared_data, "config", {}) or {}
    workers = resolve_credential_workers(shared_data)
    rate_limit = resolve_rate_limit(shared_data)
    max_per_user = resolve_max_attempts_per_user(shared_data)
    backoff_base, backoff_max = resolve_error_backoff(shared_data)
    error_threshold = resolve_error_threshold(shared_data)
    lockout_pause = resolve_lockout_pause(shared_data)

    empty_result = {
        "success": False, "successes": 0, "new_successes": 0,
        "total_attempts": total, "attempts_done": 0, "resumed_from": 0,
        "wordlist_hash": None, "workers": workers, "rate_limit": rate_limit,
        "status": "empty", "stopped": False,
    }
    if total == 0:
        log.warning(
            f"[{protocol}] {ip}: no credential pairs to test "
            f"(users={len(users)}, passwords={len(passwords)})"
        )
        return empty_result

    wl_hash = wordlist_fingerprint(users, passwords)
    store = progress_store if progress_store is not None else _default_store(shared_data)
    saved = store.get(protocol, ip, wl_hash)
    if saved and str(saved.get("status") or "") == "completed":
        # An explicit new action run after a completed pass starts a fresh
        # pass; only unfinished/paused/interrupted runs are resumed.
        saved = None

    resumed_from = 0
    successes = 0
    pause_until = 0.0
    meta = {}
    if saved:
        try:
            resumed_from = int(saved.get("next_index") or 0)
        except (TypeError, ValueError):
            resumed_from = 0
        resumed_from = max(0, min(resumed_from, total))
        try:
            successes = max(0, int(saved.get("successes") or 0))
        except (TypeError, ValueError):
            successes = 0
        try:
            pause_until = float(saved.get("paused_until") or 0.0)
        except (TypeError, ValueError):
            pause_until = 0.0
        try:
            meta = json.loads(saved.get("meta_json") or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except (TypeError, ValueError):
            meta = {}

    user_failures = {}
    raw_failures = meta.get("user_failures")
    if isinstance(raw_failures, dict):
        for key, value in raw_failures.items():
            try:
                count = int(value)
            except (TypeError, ValueError):
                count = 0
            if count > 0:
                user_failures[str(key)] = count
    succeeded_users = set(str(u) for u in (meta.get("succeeded_users") or []))

    lock = threading.RLock()
    cond = threading.Condition(lock)
    stop_event = threading.Event()
    cursor = resumed_from
    claim_index = resumed_from
    window = max(workers * 2, 4)
    completed_ahead = set()
    in_flight = 0
    last_saved_cursor = resumed_from
    new_successes = 0
    last_error = saved.get("last_error") if saved else None

    def orchestrator_exit():
        return bool(getattr(shared_data, "orchestrator_should_exit", False))

    def should_stop():
        return stop_event.is_set() or orchestrator_exit()

    def meta_json():
        return json.dumps(
            {"user_failures": user_failures, "succeeded_users": sorted(succeeded_users)},
            separators=(",", ":"),
        )

    def persist_locked(status, *, force=True, completed=False):
        nonlocal last_saved_cursor
        if not force and cursor < total and (cursor - last_saved_cursor) < 50:
            return
        last_saved_cursor = cursor
        state = {
            "total_attempts": total,
            "next_index": cursor,
            "attempts_done": cursor,
            "successes": successes,
            "status": status,
            "paused_until": pause_until,
            "last_error": last_error,
            "meta_json": meta_json(),
            "completed_at": datetime.utcnow().isoformat() if completed else None,
        }
        try:
            store.save(protocol, ip, wl_hash, state)
        except Exception as exc:  # never let a persistence hiccup kill workers
            logger.error(
                f"[{protocol}] {ip}: failed to persist credential progress: {exc}"
            )

    def advance_locked(force=True):
        nonlocal cursor
        advanced = False
        while cursor in completed_ahead:
            completed_ahead.remove(cursor)
            cursor += 1
            advanced = True
        if advanced:
            persist_locked("running", force=force or cursor >= total)
        return advanced

    pair_cache = {}

    def pair_for_index(index):
        pair = pair_cache.get(index)
        if pair is None:
            pair = (users[index // len(passwords)], passwords[index % len(passwords)])
            pair_cache[index] = pair
        return pair

    with cond:
        if saved:
            log.info(
                f"[{protocol}] {ip}: resuming at attempt {resumed_from}/{total} "
                f"(workers={workers}, rate={rate_limit}/s)"
            )
        else:
            log.info(
                f"[{protocol}] {ip}: starting {total} attempts "
                f"(workers={workers}, rate={rate_limit}/s)"
            )
        if pause_until > wall_clock():
            log.info(
                f"[{protocol}] {ip}: honoring persisted cooldown for "
                f"{pause_until - wall_clock():.1f}s"
            )
        persist_locked("running", force=True)

    def worker():
        nonlocal cursor, claim_index, successes, pause_until, in_flight, new_successes, last_error
        consecutive_errors = 0
        while True:
            idx = None
            with cond:
                while True:
                    if should_stop():
                        stop_event.set()
                        cond.notify_all()
                        return
                    if claim_index >= total and in_flight == 0:
                        cond.notify_all()
                        return
                    now = wall_clock()
                    if now < pause_until:
                        cond.wait(timeout=min(pause_until - now, 0.25))
                        continue
                    if claim_index < total and claim_index < cursor + window:
                        idx = claim_index
                        claim_index += 1
                        in_flight += 1
                        break
                    # Claim window full or all indices claimed: wait for progress.
                    if claim_index >= total and in_flight == 0:
                        cond.notify_all()
                        return
                    cond.wait(timeout=0.05)
                if idx is None:
                    return
            user, password = pair_for_index(idx)

            skip_reason = None
            with cond:
                if user in succeeded_users:
                    skip_reason = "user already succeeded"
                elif max_per_user > 0 and user_failures.get(user, 0) >= max_per_user:
                    skip_reason = "user attempt cap reached"
            if skip_reason:
                with cond:
                    completed_ahead.add(idx)
                    advance_locked(force=False)
                    in_flight -= 1
                    if cursor >= total:
                        persist_locked("running", force=True)
                    cond.notify_all()
                continue

            if not RATE_LIMITER.acquire(rate_limit, stop_check=should_stop, sleep_fn=sleep_fn):
                with cond:
                    in_flight -= 1
                    stop_event.set()
                    cond.notify_all()
                return

            # Other workers may have entered a cool-down while we waited for
            # our rate slot; wait it out before touching the target.
            with cond:
                while wall_clock() < pause_until and not should_stop():
                    cond.wait(timeout=min(pause_until - wall_clock(), 0.25))
                if should_stop():
                    in_flight -= 1
                    cond.notify_all()
                    return

            ok = False
            detail = None
            error = None
            try:
                outcome = attempt_fn(user, password)
                if isinstance(outcome, tuple) and len(outcome) >= 2:
                    ok = bool(outcome[0])
                    detail = outcome[1]
                else:
                    ok = bool(outcome)
            except Exception as exc:  # transient connection/protocol error
                error = exc

            backoff_delay = 0.0
            pause_started = False
            with cond:
                if ok:
                    successes += 1
                    new_successes += 1
                    succeeded_users.add(user)
                    consecutive_errors = 0
                elif error is None:
                    user_failures[user] = user_failures.get(user, 0) + 1
                    consecutive_errors = 0
                    if max_per_user > 0 and user_failures[user] == max_per_user:
                        log.warning(
                            f"[{protocol}] {ip}: pausing further passwords for user "
                            f"{user!r} after {max_per_user} failed attempts (lockout protection)"
                        )
                else:
                    consecutive_errors += 1
                    last_error = f"{type(error).__name__}: {str(error)[:200]}"
                    backoff_delay = min(backoff_max, backoff_base * (2 ** min(consecutive_errors - 1, 16)))
                    if consecutive_errors >= error_threshold and lockout_pause > 0:
                        new_pause = wall_clock() + lockout_pause
                        if new_pause > pause_until:
                            pause_until = new_pause
                        pause_started = True
                        log.warning(
                            f"[{protocol}] {ip}: {consecutive_errors} consecutive connection "
                            f"errors ({last_error}); pausing attempts for {lockout_pause:.1f}s"
                        )
                        persist_locked("paused", force=True)
                if pause_started:
                    consecutive_errors = 0

            if ok:
                if on_success is not None:
                    try:
                        on_success(user, password, detail)
                    except Exception as cb_exc:
                        log.error(f"[{protocol}] {ip}: on_success callback failed for {user!r}: {cb_exc}")
                log.info(f"[{protocol}] {ip}: credential accepted for user {user!r}")
                if stop_on_first_success:
                    stop_event.set()

            if error is not None:
                log.debug(
                    f"[{protocol}] {ip}: attempt error for user {user!r}: "
                    f"{type(error).__name__}: {str(error)[:120]}"
                )
                if backoff_delay > 0:
                    if not _sleep_interruptible(backoff_delay, should_stop, sleep_fn=sleep_fn):
                        with cond:
                            in_flight -= 1
                            cond.notify_all()
                        return
                if pause_started:
                    with cond:
                        while wall_clock() < pause_until and not should_stop():
                            cond.wait(timeout=min(pause_until - wall_clock(), 0.25))
                        if should_stop():
                            in_flight -= 1
                            cond.notify_all()
                            return

            with cond:
                completed_ahead.add(idx)
                advance_locked(force=True)
                in_flight -= 1
                if stop_event.is_set():
                    cond.notify_all()
                else:
                    cond.notify_all()

    threads = [
        threading.Thread(target=worker, name=f"cred-{protocol}-{ip}-{n}", daemon=True)
        for n in range(workers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    with cond:
        if orchestrator_exit():
            stop_event.set()
        if cursor >= total:
            final_status = "completed"
        elif stop_on_first_success and successes > 0:
            final_status = "completed"
        elif orchestrator_exit():
            final_status = "interrupted"
        elif stop_event.is_set():
            final_status = "interrupted"
        else:
            final_status = "interrupted"
        completed = final_status == "completed"
        persist_locked(final_status, force=True, completed=completed)
        result = {
            "success": successes > 0,
            "successes": successes,
            "new_successes": new_successes,
            "total_attempts": total,
            "attempts_done": cursor,
            "resumed_from": resumed_from,
            "wordlist_hash": wl_hash,
            "workers": workers,
            "rate_limit": rate_limit,
            "status": final_status,
            "stopped": orchestrator_exit() or (stop_on_first_success and successes > 0 and cursor < total),
        }
    log.info(
        f"[{protocol}] {ip}: {final_status} — processed {cursor}/{total} attempts "
        f"({new_successes} new success(es), total {successes})"
    )
    return result
