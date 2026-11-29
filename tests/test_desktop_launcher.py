"""Tests for the desktop launcher (Ragnar in the desktop menu, off at boot).

Three parts:
  * the control window's logic: reading ragnar.service's state, describing it,
    and running start / stop / enable / disable with the right privileges;
  * what the installer writes: the menu entry and the sudoers rule, checked by
    the same validators the installer and the desktop use;
  * the guards that keep "off at boot" from being undone: a re-install must not
    re-enable the service, an update must not start a Ragnar that was stopped,
    and the kiosk must not open full-screen on a dashboard that isn't running.
"""

import datetime
import importlib.util
import os
import re
import shutil
import socket
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(REPO, "scripts", "install_desktop_launcher.sh")
UNINSTALLER = os.path.join(REPO, "scripts", "uninstall_desktop_launcher.sh")
MARKER = "/usr/share/applications/ragnar-control.desktop"


def _load_control():
    spec = importlib.util.spec_from_file_location(
        "ragnar_desktop_control", os.path.join(REPO, "scripts", "ragnar_desktop_control.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ctl = _load_control()


def _read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read()


class FakeRun:
    """Stands in for subprocess.run; answers each call from a list of results."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def __call__(self, cmd, **_kw):
        self.calls.append(cmd)
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        rc, out, err = result
        return subprocess.CompletedProcess(cmd, rc, out, err)


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------

SHOW_RUNNING = """LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=disabled
ActiveEnterTimestamp=Sun 2026-11-29 14:02:11 CET
"""


def test_parse_show_reads_key_value_lines():
    props = ctl.parse_show(SHOW_RUNNING)
    assert props["ActiveState"] == "active"
    assert props["ActiveEnterTimestamp"] == "Sun 2026-11-29 14:02:11 CET"


def test_read_status_asks_systemctl_for_the_unit_properties():
    run = FakeRun((0, SHOW_RUNNING, ""))
    props = ctl.read_status(run=run)
    assert props["SubState"] == "running"
    cmd = run.calls[0]
    assert cmd[1:3] == ["show", "ragnar.service"]
    for prop in ("ActiveState", "UnitFileState", "LoadState", "Result"):
        assert prop in cmd


def test_read_status_reports_a_systemctl_failure():
    props = ctl.read_status(run=FakeRun((1, "", "Failed to connect to bus")))
    assert "bus" in props["error"]
    assert ctl.describe(props)[3] == "error"


NOW = datetime.datetime(2026, 11, 29, 18, 0, 0)


@pytest.mark.parametrize("active,expected_state,expected_headline", [
    ("active", "running", "Running"),
    ("reloading", "running", "Running"),
    ("activating", "starting", "Starting…"),
    ("deactivating", "stopping", "Stopping…"),
    ("failed", "failed", "Stopped after an error"),
    ("inactive", "stopped", "Stopped"),
])
def test_describe_maps_each_active_state(active, expected_state, expected_headline):
    headline, _colour, _detail, state = ctl.describe(
        {"LoadState": "loaded", "ActiveState": active, "UnitFileState": "disabled"}, NOW)
    assert state == expected_state
    assert headline == expected_headline


def test_running_today_shows_the_start_time_and_boot_setting():
    detail = ctl.describe(ctl.parse_show(SHOW_RUNNING), NOW)[2]
    assert detail == "Since 14:02 · Off at boot"


def test_running_since_an_earlier_day_shows_the_date():
    props = ctl.parse_show(SHOW_RUNNING.replace("2026-11-29", "2026-11-03"))
    assert ctl.describe(props, NOW)[2].startswith("Since 3 Nov 14:02")


@pytest.mark.parametrize("unit_file_state,text", [
    ("enabled", "Starts at boot"),
    ("disabled", "Off at boot"),
    ("masked", "Blocked (masked)"),
])
def test_boot_setting_is_reported(unit_file_state, text):
    detail = ctl.describe({"LoadState": "loaded", "ActiveState": "inactive",
                           "UnitFileState": unit_file_state})[2]
    assert detail == text


def test_a_stop_that_timed_out_is_an_ordinary_stop():
    """ragnar.service has TimeoutStopSec=5, so systemd SIGKILLs Ragnar's slow
    workers on every stop and marks the unit failed with result 'timeout'."""
    props = {"LoadState": "loaded", "ActiveState": "failed", "Result": "timeout",
             "UnitFileState": "disabled"}
    assert ctl.describe(props)[:1] == ("Stopped",)
    assert ctl.describe(props)[3] == "stopped"


@pytest.mark.parametrize("result", ["exit-code", "signal", "core-dump", "start-limit-hit"])
def test_a_real_failure_is_still_shown_as_one(result):
    props = {"LoadState": "loaded", "ActiveState": "failed", "Result": result}
    assert ctl.describe(props)[3] == "failed"


def test_missing_service_is_reported_as_not_installed():
    headline, _c, detail, state = ctl.describe({"LoadState": "not-found", "ActiveState": "inactive"})
    assert state == "missing"
    assert "ragnar.service" in detail


def test_dashboard_ready_follows_the_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        assert ctl.dashboard_ready("http://127.0.0.1:%d" % port) is True
    finally:
        srv.close()
    assert ctl.dashboard_ready("http://127.0.0.1:%d" % port) is False


def test_status_flag_prints_one_line(monkeypatch, capsys):
    monkeypatch.setattr(ctl, "read_status", lambda: ctl.parse_show(SHOW_RUNNING))
    assert ctl.main(["--status"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("Running - ")
    assert "\n" not in out


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

def test_action_uses_the_scoped_sudo_rule_first():
    run = FakeRun((0, "", ""))
    assert ctl.run_action("start", run=run, user="alice") == (True, "")
    assert run.calls == [["sudo", "-n", ctl.SYSTEMCTL, "start", "ragnar.service"]]


def test_action_falls_back_to_polkit_when_sudo_refuses():
    run = FakeRun((1, "", "sudo: a password is required"), (0, "", ""))
    ok, _msg = ctl.run_action("stop", run=run, user="alice")
    assert ok
    assert run.calls[1] == [ctl.SYSTEMCTL, "stop", "ragnar.service"]


def test_refused_action_says_how_to_allow_it():
    run = FakeRun((1, "", "sudo: a password is required"),
                  (1, "", "Interactive authentication required."))
    ok, msg = ctl.run_action("enable", run=run, user="alice")
    assert not ok
    assert "Interactive authentication required." in msg
    assert "install_desktop_launcher.sh --user alice" in msg


def test_action_timeout_is_reported_not_raised():
    run = FakeRun(subprocess.TimeoutExpired("systemctl", 180))
    ok, msg = ctl.run_action("stop", run=run, user="alice")
    assert not ok
    assert "180 seconds" in msg


def test_only_the_four_verbs_are_accepted():
    with pytest.raises(ValueError):
        ctl.run_action("restart; rm -rf /", run=FakeRun())


# --------------------------------------------------------------------------
# What the installer writes
# --------------------------------------------------------------------------

def _installer(*args):
    return subprocess.run(["bash", INSTALLER, *args], capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("script", [
    "scripts/install_desktop_launcher.sh", "scripts/uninstall_desktop_launcher.sh",
    "install_ragnar.sh", "update_ragnar.sh", "scripts/update_ragnar.sh",
    "scripts/post_update.sh", "scripts/ragnar_kiosk_run.sh", "uninstall_ragnar.sh",
])
def test_shell_syntax(script):
    proc = subprocess.run(["bash", "-n", os.path.join(REPO, script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_desktop_entry_is_valid(tmp_path):
    proc = _installer("--print-desktop-entry")
    assert proc.returncode == 0, proc.stderr
    entry = proc.stdout
    assert "Exec=env RAGNAR_REPO=" in entry
    assert entry.count("/usr/local/bin/ragnar-control") == 1
    assert "Icon=ragnar\n" in entry
    assert "Categories=Network;" in entry
    if not shutil.which("desktop-file-validate"):
        pytest.skip("desktop-file-validate not installed")
    path = tmp_path / "ragnar-control.desktop"
    path.write_text(entry)
    check = subprocess.run(["desktop-file-validate", str(path)], capture_output=True, text=True)
    assert check.returncode == 0, check.stdout + check.stderr


def test_sudoers_rule_allows_exactly_start_stop_enable_disable(tmp_path):
    proc = _installer("--print-sudoers", "alice")
    assert proc.returncode == 0, proc.stderr
    rules = [l for l in proc.stdout.splitlines() if l and not l.startswith("#")]
    assert len(rules) == 1
    user, _, rest = rules[0].partition(" ALL=(root) NOPASSWD: ")
    assert user == "alice"
    commands = {c.strip() for c in rest.split(",")}
    assert commands == {
        "%s %s ragnar.service" % (bin_, verb)
        for bin_ in ("/usr/bin/systemctl", "/bin/systemctl")
        for verb in ("start", "stop", "enable", "disable")
    }
    visudo = shutil.which("visudo") or ("/usr/sbin/visudo" if os.path.exists("/usr/sbin/visudo") else None)
    if not visudo:
        pytest.skip("visudo not installed")
    path = tmp_path / "rule"
    path.write_text(proc.stdout)
    check = subprocess.run([visudo, "-c", "-f", str(path)], capture_output=True, text=True)
    if check.returncode != 0 and "permission" in (check.stderr + check.stdout).lower():
        pytest.skip("visudo cannot run unprivileged here")
    assert check.returncode == 0, check.stdout + check.stderr


def test_real_install_needs_root():
    if os.geteuid() == 0:
        pytest.skip("running as root")
    # --check passes or fails depending on the host; either way a real install
    # without root must stop before touching anything.
    proc = _installer("--force")
    assert proc.returncode != 0
    assert "root" in proc.stderr


def test_unknown_argument_is_rejected():
    proc = _installer("--bogus")
    assert proc.returncode == 2


# --------------------------------------------------------------------------
# Guards that keep "off at boot" in place
# --------------------------------------------------------------------------

def _function_body(text, name):
    start = text.index("\n%s() {" % name)
    end = text.index("\n}\n", start)
    return text[start:end]


def test_reinstall_does_not_turn_start_at_boot_back_on():
    body = _function_body(_read("install_ragnar.sh"), "setup_services")
    guard = body.index("if [ -f %s ]; then" % MARKER)
    enable = body.index("systemctl enable ragnar.service")
    assert guard < body.index("    else\n", guard) < enable < body.index("    fi\n", guard)


def test_installer_offers_the_launcher_only_where_it_qualifies():
    body = _function_body(_read("install_ragnar.sh"), "setup_desktop_launcher")
    assert "--check" in body                     # desktop + 2GB gate
    assert 'IMAGE_BUILD" = true ] && return 0' in body
    assert "RAGNAR_DESKTOP_LAUNCHER:-n" in body  # unattended default: off
    assert "--refresh" in body                   # existing installs refreshed
    assert "setup_desktop_launcher\n" in _read("install_ragnar.sh").split("\nmain() {", 1)[1]


@pytest.mark.parametrize("script", ["update_ragnar.sh", "scripts/update_ragnar.sh"])
def test_update_leaves_a_stopped_ragnar_stopped(script):
    text = _read(script)
    stop = text.index("systemctl stop ragnar.service")
    # The running state is recorded BEFORE the update stops the service.
    assert text.index("RAGNAR_WAS_ACTIVE=true") < stop
    lines = text.splitlines()
    starts = [i for i, l in enumerate(lines) if "systemctl start ragnar.service" in l]
    assert len(starts) == 2
    for i in starts:
        window = "\n".join(lines[max(0, i - 5):i + 1])
        assert "ragnar_should_start" in window, "unguarded start at %s:%d" % (script, i + 1)
    assert "install_desktop_launcher.sh\" --refresh" in text


def test_should_start_rule():
    """Start after an update when Ragnar was running, or when the box has no launcher."""
    text = _read("update_ragnar.sh")
    fn = re.search(r"ragnar_should_start\(\) \{\n(.*?)\n\}", text, re.S).group(0)
    script = fn.replace(MARKER, "$MARKER") + '\nragnar_should_start && echo start || echo stay\n'

    def decide(was_active, launcher):
        # Stand-in for the menu entry: any file that exists / one that doesn't.
        marker = os.path.abspath(__file__) if launcher else "/nonexistent/ragnar-control.desktop"
        env = {"RAGNAR_WAS_ACTIVE": was_active, "PATH": os.environ["PATH"], "MARKER": marker}
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True,
                              text=True).stdout.strip()

    assert decide("true", True) == "start"
    assert decide("false", True) == "stay"
    assert decide("false", False) == "start"
    assert decide("true", False) == "start"


def test_web_updater_refreshes_but_never_changes_boot():
    text = _read("scripts/post_update.sh")
    block = text[text.index("# --- desktop launcher refresh"):text.index("# --- zram swap")]
    assert "install_desktop_launcher.sh\" --refresh" in block
    assert "systemctl enable" not in block and "systemctl disable" not in block


def test_kiosk_stays_closed_while_ragnar_is_off_in_launcher_mode():
    text = _read("scripts/ragnar_kiosk_run.sh")
    guard = text.index("if [[ -f %s ]]" % MARKER)
    block = text[guard:text.index("\nfi\n", guard)]
    # Off only when BOTH "not starting at boot" and "not running" hold.
    assert "! systemctl is-enabled --quiet ragnar.service" in block
    assert "! systemctl is-active --quiet ragnar.service" in block
    assert "exit 0" in block
    # It runs before the wrapper waits on the dashboard or launches a browser.
    assert guard < text.index("curl ")


def test_uninstalling_ragnar_removes_the_launcher():
    text = _read("uninstall_ragnar.sh")
    body = _function_body(text, "remove_service_files")
    assert "uninstall_desktop_launcher.sh\" --keep-boot" in body


def test_uninstaller_restores_start_at_boot_only_when_it_was_installed():
    text = _read("scripts/uninstall_desktop_launcher.sh")
    assert '[ "$WAS_INSTALLED" -eq 1 ]' in text
    assert 'systemctl enable "$UNIT"' in text
    assert "systemctl start" not in text.replace("sudo systemctl start $UNIT", "")
