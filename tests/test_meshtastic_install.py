"""The Mesh Nodes page's "Install meshtastic" button: pip runs in the
background, its error reaches the page, and a package this process can't load
until Ragnar restarts is reported as such."""
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import meshtastic_node as mn  # noqa: E402

DEBIAN_RECORD = """Installing collected packages: packaging, meshtastic
  Attempting uninstall: packaging
    Found existing installation: packaging 23.0
error: uninstall-no-record-file

× Cannot uninstall packaging 23.0
╰─> The package's contents are unknown: no RECORD file was found for packaging.

hint: The package was installed by debian. You should check if it can uninstall the package.
"""
NO_NETWORK = """WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, status=None)) after connection broken by 'NewConnectionError'
ERROR: Could not find a version that satisfies the requirement meshtastic (from versions: none)
ERROR: No matching distribution found for meshtastic
"""
NO_VERSION = """ERROR: Could not find a version that satisfies the requirement meshtastic (from versions: 1.0, 2.0)
ERROR: No matching distribution found for meshtastic
"""


def test_summary_keeps_the_lines_that_say_why():
    assert mn.pip_failure_summary(NO_VERSION) == (
        "ERROR: Could not find a version that satisfies the requirement meshtastic "
        "(from versions: 1.0, 2.0) ERROR: No matching distribution found for meshtastic")
    s = mn.pip_failure_summary(DEBIAN_RECORD)
    assert s.startswith("error: uninstall-no-record-file × Cannot uninstall packaging 23.0")
    assert mn.pip_failure_summary("") == "pip gave no output"
    assert mn.pip_failure_summary("$ pip install x\nKilled\n") == "Killed"
    assert len(mn.pip_failure_summary("ERROR: " + "x" * 900)) == 320


def test_offline_is_told_apart_from_a_real_pip_error():
    assert mn.pip_offline(NO_NETWORK)
    assert not mn.pip_offline(NO_VERSION) and not mn.pip_offline(DEBIAN_RECORD)


def test_ignore_installed_only_for_an_apt_copy_in_the_way():
    assert mn.pip_needs_ignore_installed(DEBIAN_RECORD)
    assert not mn.pip_needs_ignore_installed(NO_NETWORK)
    assert not mn.pip_needs_ignore_installed("")


class FakeRun:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def __call__(self, args, timeout=6, env=None):
        self.calls.append(args)
        return self.replies.pop(0)


@pytest.mark.parametrize("replies,expect_ok,flags", [
    ([(0, "Successfully installed meshtastic", "")], True,
     [["--break-system-packages"]]),
    ([(2, "", "no such option: --break-system-packages"), (0, "ok", "")], True,
     [["--break-system-packages"], []]),
    ([(1, "", DEBIAN_RECORD), (0, "ok", "")], True,
     [["--break-system-packages"], ["--break-system-packages", "--ignore-installed"]]),
    ([(1, "", NO_NETWORK)], False, [["--break-system-packages"]]),
])
def test_pip_install_retries_only_what_can_help(monkeypatch, replies, expect_ok, flags):
    run = FakeRun(replies)
    monkeypatch.setattr(mn, "_run", run)
    ok, out = mn._pip_install(["/usr/bin/python3", "-m", "pip"], "meshtastic")
    assert ok is expect_ok
    assert [c[4:-1] for c in run.calls] == flags
    assert all(c[:4] == ["/usr/bin/python3", "-m", "pip", "install"] and c[-1] == "meshtastic"
               for c in run.calls)


def test_pip_timeout_is_spelled_out(monkeypatch):
    monkeypatch.setattr(mn, "_run", FakeRun([(124, "", "timed out")]))
    ok, out = mn._pip_install(["pip3"], "meshtastic")
    assert not ok and "did not finish within 30 minutes" in mn.pip_failure_summary(out)


@pytest.fixture
def quiet(monkeypatch, tmp_path):
    monkeypatch.setattr(mn, "INSTALL_LOG", str(tmp_path / "logs" / "meshtastic_install.log"))
    monkeypatch.setattr(mn, "detect", lambda: {"tools_installed": False})
    monkeypatch.setattr(mn, "_pip_command", lambda: (["py", "-m", "pip"], ""))
    monkeypatch.setattr(mn, "_refresh_imports", lambda: None)
    monkeypatch.setattr(mn, "_mqtt_client", object())       # paho already there
    return tmp_path


def test_install_reports_pips_error_and_logs_it(monkeypatch, quiet):
    monkeypatch.setattr(mn, "_meshtastic_import_error", lambda: "ModuleNotFoundError: no meshtastic")
    monkeypatch.setattr(mn, "_pip_install", lambda pip, pkg: (False, "$ pip\n" + DEBIAN_RECORD))
    monkeypatch.setattr(mn, "_installed_for_next_start", lambda: False)
    res = mn.install()
    assert res["ok"] is False and res["restart_needed"] is False
    assert res["error"].startswith("pip could not install meshtastic: error: uninstall-no-record-file")
    log = (quiet / "logs" / "meshtastic_install.log").read_text()
    assert "installed by debian" in log and "ERROR: pip could not install" in log


def test_install_without_internet_says_so(monkeypatch, quiet):
    monkeypatch.setattr(mn, "_meshtastic_import_error", lambda: "ModuleNotFoundError: no meshtastic")
    monkeypatch.setattr(mn, "_pip_install", lambda pip, pkg: (False, NO_NETWORK))
    monkeypatch.setattr(mn, "_installed_for_next_start", lambda: False)
    res = mn.install()
    assert res["ok"] is False and res["error"].startswith("Ragnar can't reach pypi.org")


def test_install_on_disk_but_not_loadable_here_asks_for_restart(monkeypatch, quiet):
    monkeypatch.setattr(mn, "_meshtastic_import_error", lambda: "ImportError: old typing_extensions loaded")
    monkeypatch.setattr(mn, "_pip_install", lambda pip, pkg: (True, "Successfully installed meshtastic"))
    monkeypatch.setattr(mn, "_installed_for_next_start", lambda: True)
    res = mn.install()
    assert res["ok"] is True and res["restart_needed"] is True and res["error"] is None


def test_install_loaded_in_place(monkeypatch, quiet):
    state = {"installed": False}

    def pip(_pip, pkg):
        state["installed"] = True
        return True, "Successfully installed meshtastic"
    monkeypatch.setattr(mn, "_meshtastic_import_error",
                        lambda: None if state["installed"] else "ModuleNotFoundError")
    monkeypatch.setattr(mn, "_pip_install", pip)
    res = mn.install()
    assert res == {**res, "ok": True, "restart_needed": False, "error": None}


def test_missing_paho_is_a_warning_not_a_failure(monkeypatch, quiet):
    monkeypatch.setattr(mn, "_mqtt_client", None)
    monkeypatch.setattr(mn, "_meshtastic_import_error", lambda: None)
    monkeypatch.setattr(mn, "_pip_install", lambda pip, pkg: (False, NO_NETWORK))
    res = mn.install()
    assert res["ok"] is True and res["warning"].startswith("paho-mqtt did not install")


def test_install_runs_in_the_background_once(monkeypatch):
    gate, calls = threading.Event(), []

    def slow_install():
        calls.append(1)
        mn._set_install(stage="Installing meshtastic with pip")
        gate.wait(5)
        return {"ok": False, "error": "pip could not install meshtastic: ERROR: x",
                "warning": None, "restart_needed": False, "output": "x"}
    monkeypatch.setattr(mn, "install", slow_install)
    first = mn.install_start()
    assert first["running"] is True
    again = mn.install_start()                  # a second press while it runs
    assert again["running"] is True
    for _ in range(100):
        if mn.install_status()["stage"].startswith("Installing"):
            break
        threading.Event().wait(0.01)
    assert mn.install_status()["stage"] == "Installing meshtastic with pip"
    gate.set()
    for _ in range(500):
        if not mn.install_status()["running"]:
            break
        threading.Event().wait(0.01)
    st = mn.install_status()
    assert calls == [1]
    assert st["running"] is False and st["ok"] is False and st["error"].endswith("ERROR: x")
    assert st["finished"] >= st["started"] > 0
