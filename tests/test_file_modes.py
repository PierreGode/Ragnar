"""Files the updater makes executable must be committed executable.

scripts/post_update.sh runs `chmod +x` on every top-level *.py and *.sh and on
scripts/*.sh after each update. A file committed 644 then shows as locally
modified on every box, and the next update has to take its stash path.
"""
import os
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _index():
    try:
        out = subprocess.run(["git", "-c", "safe.directory=*", "-C", ROOT, "ls-files", "-s"],
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    for line in out.splitlines():
        meta, path = line.split("\t", 1)
        yield meta.split()[0], path


def _chmodded_by_updater(path):
    top = "/" not in path and path.endswith((".py", ".sh"))
    script = path.startswith("scripts/") and path.count("/") == 1 and path.endswith(".sh")
    return top or script


def test_updater_chmod_targets_are_committed_executable():
    wrong = [p for mode, p in _index() if _chmodded_by_updater(p) and mode != "100755"]
    assert not wrong, ("commit these 755 (git update-index --chmod=+x): " + ", ".join(wrong))
