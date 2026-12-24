"""wordlist_manager.py - Per-engagement wordlist management for authorized testing.

Wordlists are user-supplied files under ``data/input/dictionary`` (never bundled
or fetched). This module validates uploads (UTF-8 text, strict filename, size
and line caps), writes atomically without following symlinks, previews lines,
lets the operator choose the active users/passwords lists, and can derive a
new password list with explicit rule-based mutations.

It has no side effects on import and performs no network I/O.
"""

import hashlib
import os
import re
import tempfile
from datetime import datetime

DEFAULT_USERS_NAME = "users.txt"
DEFAULT_PASSWORDS_NAME = "passwords.txt"
USERS_CONFIG_KEY = "wordlist_users"
PASSWORDS_CONFIG_KEY = "wordlist_passwords"

MAX_WORDLIST_BYTES = 5 * 1024 * 1024
MAX_WORDLIST_LINES = 250_000
PREVIEW_DEFAULT_LIMIT = 50
PREVIEW_MAX_LIMIT = 200
MUTATION_MAX_SUFFIXES = 20
MUTATION_MAX_SUFFIX_LEN = 16

_WORDLIST_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.txt$")

# (path, mtime_ns, size) -> metadata. Small bounded cache; entries overwritten
# on upload/delete via invalidation.
_META_CACHE = {}


class WordlistError(ValueError):
    """Invalid wordlist request (maps to HTTP 400)."""
    status = 400


class WordlistNotFound(WordlistError):
    """Requested wordlist does not exist (maps to HTTP 404)."""
    status = 404


class WordlistConflict(WordlistError):
    """Wordlist already exists or is protected (maps to HTTP 409)."""
    status = 409


def dictionary_dir(shared_data):
    """Return the dictionary directory for *shared_data*."""
    ddir = getattr(shared_data, "dictionarydir", None)
    if not ddir:
        current = getattr(shared_data, "currentdir", None) or os.getcwd()
        ddir = os.path.join(current, "data", "input", "dictionary")
    return ddir


def normalize_name(name):
    """Validate *name* as a safe ``*.txt`` wordlist filename.

    A missing ``.txt`` suffix is appended for convenience. Path separators,
    traversal, leading dots, NUL bytes and over-long names are rejected.
    """
    if not isinstance(name, str):
        raise WordlistError("Wordlist name must be a string")
    candidate = name.strip()
    if not candidate:
        raise WordlistError("Wordlist name is required")
    if "\x00" in candidate or "/" in candidate or "\\" in candidate:
        raise WordlistError("Wordlist name may not contain path separators or NUL bytes")
    if candidate in (".", "..") or candidate.startswith("."):
        raise WordlistError("Wordlist name may not start with a dot")
    if not candidate.endswith(".txt"):
        candidate += ".txt"
    if len(candidate) > 68 or not _WORDLIST_NAME_RE.match(candidate):
        raise WordlistError(
            "Wordlist name must be 1-64 ASCII letters/digits/._- and end in .txt"
        )
    return candidate


def _safe_path(ddir, name, *, must_exist=False):
    """Resolve *name* inside *ddir*, rejecting symlinks and escapes."""
    name = normalize_name(name)
    if os.path.islink(ddir):
        raise WordlistError("Dictionary directory may not be a symlink")
    path = os.path.join(ddir, name)
    if os.path.islink(path):
        raise WordlistError("Symlinked wordlists are not allowed")
    try:
        base_real = os.path.realpath(ddir)
        path_real = os.path.realpath(path)
        if os.path.commonpath([base_real, path_real]) != base_real:
            raise WordlistError("Wordlist path escapes the dictionary directory")
    except ValueError:
        raise WordlistError("Invalid wordlist path")
    if must_exist:
        if not os.path.exists(path):
            raise WordlistNotFound(f"Wordlist '{name}' does not exist")
        if not os.path.isfile(path):
            raise WordlistError(f"Wordlist '{name}' is not a regular file")
    return path


def get_active_names(shared_data):
    """Return the currently selected users/passwords wordlist filenames.

    Invalid or missing selections fall back to the built-in filenames so a
    damaged config can never point the connectors outside the dictionary dir.
    """
    ddir = dictionary_dir(shared_data)
    cfg = getattr(shared_data, "config", {}) or {}
    active = {}
    for role, key, default in (
        ("users", USERS_CONFIG_KEY, DEFAULT_USERS_NAME),
        ("passwords", PASSWORDS_CONFIG_KEY, DEFAULT_PASSWORDS_NAME),
    ):
        raw = cfg.get(key, default)
        try:
            name = normalize_name(raw)
        except WordlistError:
            name = default
        candidate = os.path.join(ddir, name)
        if name != default and (os.path.islink(candidate) or not os.path.isfile(candidate)):
            fallback = os.path.join(ddir, default)
            if os.path.isfile(fallback) and not os.path.islink(fallback):
                name = default
        active[role] = name
    return active


def _invalidate_cache(name=None):
    if name is None:
        _META_CACHE.clear()
        return
    for key in [k for k in _META_CACHE if k[0].endswith(os.sep + name)]:
        _META_CACHE.pop(key, None)


def _compute_meta(path, name):
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    cached = _META_CACHE.get(key)
    if cached is not None:
        return dict(cached)
    line_count = 0
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for raw_line in fh:
            digest.update(raw_line)
            if raw_line.strip(b"\r\n"):
                line_count += 1
    meta = {
        "name": name,
        "size_bytes": st.st_size,
        "line_count": line_count,
        "sha256": digest.hexdigest(),
        "modified_at": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
    }
    _META_CACHE[key] = dict(meta)
    return meta


def list_wordlists(shared_data):
    """List regular ``*.txt`` wordlists with metadata and active selection."""
    ddir = dictionary_dir(shared_data)
    active = get_active_names(shared_data)
    files = []
    if os.path.isdir(ddir):
        for entry in sorted(os.listdir(ddir)):
            if not entry.endswith(".txt"):
                continue
            try:
                normalize_name(entry)
            except WordlistError:
                continue
            full = os.path.join(ddir, entry)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                meta = _compute_meta(full, entry)
            except OSError:
                continue
            meta["is_active_users"] = entry == active["users"]
            meta["is_active_passwords"] = entry == active["passwords"]
            files.append(meta)
    return {
        "files": files,
        "active": active,
        "limits": {
            "max_bytes": MAX_WORDLIST_BYTES,
            "max_lines": MAX_WORDLIST_LINES,
            "preview_max_lines": PREVIEW_MAX_LIMIT,
        },
        "directory": "data/input/dictionary",
    }


def _parse_upload_bytes(raw):
    """Decode and validate uploaded wordlist bytes into non-empty lines."""
    if not isinstance(raw, (bytes, bytearray)):
        raise WordlistError("Upload body must be bytes")
    raw = bytes(raw)
    if len(raw) == 0:
        raise WordlistError("Uploaded wordlist is empty")
    if len(raw) > MAX_WORDLIST_BYTES:
        raise WordlistError(
            f"Wordlist is too large ({len(raw)} bytes); limit is {MAX_WORDLIST_BYTES} bytes"
        )
    if b"\x00" in raw:
        raise WordlistError("Wordlist looks binary (contains NUL bytes); plain UTF-8 text only")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise WordlistError("Wordlist must be valid UTF-8 text")
    lines = []
    for line in text.splitlines():
        if line == "":
            continue
        lines.append(line)
        if len(lines) > MAX_WORDLIST_LINES:
            raise WordlistError(
                f"Wordlist has too many lines; limit is {MAX_WORDLIST_LINES}"
            )
    if not lines:
        raise WordlistError("Wordlist has no non-empty lines")
    return lines


def _atomic_write(ddir, name, text, *, overwrite=False):
    """Write *text* to ``ddir/name`` atomically with 0600 permissions."""
    path = _safe_path(ddir, name)
    if not overwrite and os.path.exists(path):
        raise WordlistConflict(f"Wordlist '{name}' already exists")
    os.makedirs(ddir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".wordlist-", suffix=".tmp", dir=ddir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        if not overwrite and os.path.exists(path):
            raise WordlistConflict(f"Wordlist '{name}' already exists")
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    _invalidate_cache(name)
    return path


def save_uploaded_wordlist(shared_data, raw, *, filename=None, name=None, overwrite=False):
    """Validate and store an uploaded wordlist. Returns file metadata."""
    ddir = dictionary_dir(shared_data)
    chosen = name or filename
    if filename and not name:
        # Browsers may include a client path; only the basename is meaningful.
        chosen = os.path.basename(str(filename).replace("\\", "/"))
    if not chosen:
        raise WordlistError("A wordlist name or uploaded filename is required")
    clean_name = normalize_name(chosen)
    lines = _parse_upload_bytes(raw)
    text = "\n".join(lines) + "\n"
    path = _atomic_write(ddir, clean_name, text, overwrite=overwrite)
    meta = _compute_meta(path, clean_name)
    active = get_active_names(shared_data)
    meta["is_active_users"] = clean_name == active["users"]
    meta["is_active_passwords"] = clean_name == active["passwords"]
    return meta


def read_wordlist_preview(shared_data, name, limit=PREVIEW_DEFAULT_LIMIT):
    """Return metadata and the first *limit* non-empty lines of a wordlist."""
    ddir = dictionary_dir(shared_data)
    clean_name = normalize_name(name)
    path = _safe_path(ddir, clean_name, must_exist=True)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = PREVIEW_DEFAULT_LIMIT
    limit = max(1, min(limit, PREVIEW_MAX_LIMIT))
    lines = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            if line == "":
                continue
            lines.append(line)
            if len(lines) >= limit:
                break
    meta = _compute_meta(path, clean_name)
    meta["lines"] = lines
    meta["truncated"] = meta["line_count"] > len(lines)
    return meta


def delete_wordlist(shared_data, name):
    """Delete an inactive wordlist. Active lists are protected."""
    ddir = dictionary_dir(shared_data)
    clean_name = normalize_name(name)
    active = get_active_names(shared_data)
    if clean_name in (active["users"], active["passwords"]):
        raise WordlistConflict(
            f"Wordlist '{clean_name}' is active; select another wordlist before deleting it"
        )
    path = _safe_path(ddir, clean_name, must_exist=True)
    if os.path.islink(path):
        raise WordlistError("Symlinked wordlists cannot be deleted")
    try:
        os.unlink(path)
    except FileNotFoundError:
        raise WordlistNotFound(f"Wordlist '{clean_name}' does not exist")
    _invalidate_cache(clean_name)
    return {"name": clean_name, **list_wordlists(shared_data)}


def select_wordlist(shared_data, role, name):
    """Select *name* as the active ``users`` or ``passwords`` wordlist."""
    role = (role or "").strip().lower()
    if role not in ("users", "passwords"):
        raise WordlistError("role must be 'users' or 'passwords'")
    ddir = dictionary_dir(shared_data)
    clean_name = normalize_name(name)
    _safe_path(ddir, clean_name, must_exist=True)
    key = USERS_CONFIG_KEY if role == "users" else PASSWORDS_CONFIG_KEY
    cfg = getattr(shared_data, "config", None)
    if cfg is None:
        raise WordlistError("Shared configuration is unavailable")
    cfg[key] = clean_name
    refresh = getattr(shared_data, "_refresh_wordlist_paths", None)
    if callable(refresh):
        refresh()
    else:
        setattr(
            shared_data,
            "usersfile" if role == "users" else "passwordsfile",
            os.path.join(ddir, clean_name),
        )
    active = get_active_names(shared_data)
    meta = _compute_meta(os.path.join(ddir, clean_name), clean_name)
    meta["is_active_users"] = clean_name == active["users"]
    meta["is_active_passwords"] = clean_name == active["passwords"]
    return {"role": role, "active": active, "file": meta}


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [part.strip() for part in re.split(r"[\s,]+", str(value)) if part.strip()]


def _leet(line):
    table = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})
    return line.translate(table)


def _validate_affix_list(values, label, max_items=10, max_len=8):
    out = []
    for value in values:
        value = str(value)
        if not value:
            continue
        if len(value) > max_len:
            raise WordlistError(f"Each {label} value must be at most {max_len} characters")
        out.append(value)
        if len(out) > max_items:
            raise WordlistError(f"At most {max_items} {label} values are allowed")
    return out


def mutate_wordlist(shared_data, source, new_name, rules=None, overwrite=False):
    """Create a new password wordlist from *source* using explicit rules."""
    ddir = dictionary_dir(shared_data)
    source_name = normalize_name(source)
    target_name = normalize_name(new_name)
    rules = rules if isinstance(rules, dict) else {}
    capitalize = bool(rules.get("capitalize"))
    uppercase = bool(rules.get("uppercase"))
    leet = bool(rules.get("leet"))
    append_digits = bool(rules.get("append_digits"))
    append_years = bool(rules.get("append_years"))
    suffixes = _as_list(rules.get("suffixes"))
    if len(suffixes) > MUTATION_MAX_SUFFIXES:
        raise WordlistError(f"At most {MUTATION_MAX_SUFFIXES} custom suffixes are allowed")
    for suffix in suffixes:
        if len(suffix) > MUTATION_MAX_SUFFIX_LEN:
            raise WordlistError(
                f"Each suffix must be at most {MUTATION_MAX_SUFFIX_LEN} characters"
            )
    if not any((capitalize, uppercase, leet, append_digits, append_years, suffixes)):
        raise WordlistError("Select at least one mutation rule")
    if target_name == source_name and not overwrite:
        raise WordlistConflict("Mutated wordlist must use a different name than its source")

    digits = [str(d) for d in range(10)]
    if rules.get("digits") not in (None, "", True):
        digits = _validate_affix_list(_as_list(rules.get("digits")), "digit suffix", 10, 4)
    years = ["2024", "2025", "2026"]
    if rules.get("years") not in (None, "", True):
        years = _validate_affix_list(_as_list(rules.get("years")), "year suffix", 10, 8)
    elif isinstance(rules.get("years"), list):
        years = _validate_affix_list(_as_list(rules.get("years")), "year suffix", 10, 8)

    src_path = _safe_path(ddir, source_name, must_exist=True)
    if os.path.getsize(src_path) > MAX_WORDLIST_BYTES:
        raise WordlistError(
            f"Source wordlist is larger than {MAX_WORDLIST_BYTES} bytes; cannot mutate"
        )
    with open(src_path, "r", encoding="utf-8", errors="strict") as fh:
        source_lines = [line.rstrip("\r\n") for line in fh]
    source_lines = [line for line in source_lines if line != ""]
    if not source_lines:
        raise WordlistError(f"Source wordlist '{source_name}' has no non-empty lines")
    if len(source_lines) > MAX_WORDLIST_LINES:
        raise WordlistError(
            f"Source wordlist has more than {MAX_WORDLIST_LINES} lines; cannot mutate"
        )

    affixes = []
    if append_digits:
        affixes.extend(digits)
    if append_years:
        affixes.extend(years)
    affixes.extend(suffixes)

    seen = set()
    output_lines = []

    def add(candidate):
        if candidate in seen:
            return
        seen.add(candidate)
        output_lines.append(candidate)
        if len(output_lines) > MAX_WORDLIST_LINES:
            raise WordlistError(
                f"Mutated wordlist would exceed {MAX_WORDLIST_LINES} lines; narrow the rules"
            )

    for line in source_lines:
        bases = [line]
        if capitalize:
            cap = line.capitalize()
            if cap not in bases:
                bases.append(cap)
        if uppercase:
            up = line.upper()
            if up not in bases:
                bases.append(up)
        if leet:
            lt = _leet(line)
            if lt not in bases:
                bases.append(lt)
        for base in bases:
            add(base)
            for affix in affixes:
                add(base + affix)

    text = "\n".join(output_lines) + "\n"
    if len(text.encode("utf-8")) > MAX_WORDLIST_BYTES:
        raise WordlistError(
            f"Mutated wordlist exceeds {MAX_WORDLIST_BYTES} bytes; narrow the rules"
        )
    path = _atomic_write(ddir, target_name, text, overwrite=overwrite)
    meta = _compute_meta(path, target_name)
    meta["source"] = source_name
    meta["generated_lines"] = len(output_lines)
    active = get_active_names(shared_data)
    meta["is_active_users"] = target_name == active["users"]
    meta["is_active_passwords"] = target_name == active["passwords"]
    return meta
