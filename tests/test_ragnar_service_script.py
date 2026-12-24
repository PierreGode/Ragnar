"""ragnar_service.sh: start/stop/status of ragnar.service, run against a fake systemctl."""
import os
import stat
import subprocess
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ragnar_service.sh")

FAKE_SYSTEMCTL = r'''#!/usr/bin/env python3
import os, sys
d = os.environ["FAKE_DIR"]
state_path = os.path.join(d, "state")
args = [a for a in sys.argv[1:] if a != "-q"]
with open(os.path.join(d, "calls"), "a") as f:
    f.write(" ".join(args) + "\n")
state = dict(l.rstrip("\n").split("=", 1) for l in open(state_path) if "=" in l)
cmd = args[0]
if cmd == "show":
    for k, v in state.items():
        print(f"{k}={v}")
    sys.exit(0)
on_start = open(os.path.join(d, "on_start")).read().strip()
if cmd in ("start", "restart"):
    if on_start == "refuse":
        sys.exit(1)
    if on_start == "crash":
        state.update(ActiveState="activating", SubState="auto-restart", Result="exit-code")
    else:
        state.update(ActiveState="active", SubState="running", Result="success",
                     ActiveEnterTimestamp="Thu 2026-12-24 10:00:00 CET", MainPID="4242")
elif cmd == "stop":
    # ragnar.service has TimeoutStopSec=5: a forced stop leaves failed/timeout.
    state.update(ActiveState="failed", SubState="failed", Result="timeout", MainPID="0")
elif cmd == "reset-failed":
    state.update(ActiveState="inactive", SubState="dead", Result="success")
elif cmd == "enable":
    state["UnitFileState"] = "enabled"
elif cmd == "disable":
    state["UnitFileState"] = "disabled"
with open(state_path, "w") as f:
    f.writelines(f"{k}={v}\n" for k, v in state.items())
'''

FAKE_SS = r'''#!/usr/bin/env python3
import os, re, sys
d = os.environ["FAKE_DIR"]
state = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(d, "state")) if "=" in l)
port = re.search(r"RAGNAR_WEB_PORT=(\d+)", state.get("Environment", ""))
port = port.group(1) if port else "8000"
print("State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process")
web = open(os.path.join(d, "on_start")).read().strip() != "noweb"
if state["ActiveState"] == "active" and web and f"sport = :{port}" in " ".join(sys.argv):
    print(f"LISTEN 0      128          0.0.0.0:{port}      0.0.0.0:*")
'''

FAKE_IP = '''#!/bin/sh
echo "2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0\\\\       valid_lft forever"
echo "3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\\\       valid_lft forever"
'''


@pytest.fixture
def fake(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    tools = {
        "systemctl": FAKE_SYSTEMCTL,
        "ss": FAKE_SS,
        "ip": FAKE_IP,
        "sudo": '#!/bin/sh\nexec "$@"\n',
        "curl": "#!/bin/sh\nprintf 000\n",
        "journalctl": "#!/bin/sh\necho 'fake log line'\n",
    }
    for name, body in tools.items():
        p = bindir / name
        p.write_text(body)
        p.chmod(0o755)

    def setup(active="inactive", boot="enabled", load="loaded", result="success",
              sub=None, env="RAGNAR_HEADLESS=1", on_start="ok"):
        sub = sub or {"active": "running", "failed": "failed"}.get(active, "dead")
        (tmp_path / "state").write_text(textwrap.dedent(f"""\
            LoadState={load}
            ActiveState={active}
            SubState={sub}
            Result={result}
            UnitFileState={boot}
            ActiveEnterTimestamp=Thu 2026-12-24 09:00:00 CET
            MainPID={"4242" if active == "active" else "0"}
            Environment={env}
            """))
        (tmp_path / "on_start").write_text(on_start)
        (tmp_path / "calls").write_text("")

    def run(*args, stdin=None):
        env = dict(os.environ, FAKE_DIR=str(tmp_path),
                   PATH=f"{bindir}:/usr/bin:/bin")
        r = subprocess.run(["bash", SCRIPT, *args], env=env, input=stdin,
                           capture_output=True, text=True, timeout=30)
        r.calls = (tmp_path / "calls").read_text().split("\n")
        return r

    setup()
    return setup, run


def test_script_parses_and_is_executable():
    assert subprocess.run(["bash", "-n", SCRIPT]).returncode == 0
    assert os.stat(SCRIPT).st_mode & stat.S_IXUSR, "commit ragnar_service.sh as 755"


def test_help_lists_every_command(fake):
    _, run = fake
    r = run("--help")
    assert r.returncode == 0
    for cmd in ("start", "stop", "restart", "status", "logs", "enable", "disable", "menu"):
        assert f"  {cmd} " in r.stdout


def test_status_stopped_exits_3(fake):
    setup, run = fake
    r = run("status")
    assert r.returncode == 3
    assert "stopped" in r.stdout and "Start at boot: yes" in r.stdout


def test_status_forced_stop_is_not_a_failure(fake):
    setup, run = fake
    setup(active="failed", result="timeout")
    r = run("status")
    assert r.returncode == 3
    assert "stopped" in r.stdout and "failed" not in r.stdout


def test_status_real_failure_points_to_logs(fake):
    setup, run = fake
    setup(active="failed", result="exit-code")
    r = run("status")
    assert "failed" in r.stdout and "exit-code" in r.stdout and "logs" in r.stdout


def test_start_waits_for_web_and_skips_bridges(fake):
    setup, run = fake
    r = run("start")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "start ragnar.service" in r.calls
    assert "http://192.168.1.50:8000" in r.stdout
    assert "172.17.0.1" not in r.stdout


def test_start_uses_the_units_web_port(fake):
    setup, run = fake
    setup(env="RAGNAR_HEADLESS=1 RAGNAR_WEB_PORT=8443")
    r = run("start")
    assert r.returncode == 0
    assert "http://192.168.1.50:8443" in r.stdout


def test_start_reports_a_crash_with_the_log(fake):
    setup, run = fake
    setup(on_start="crash")
    r = run("start")
    assert r.returncode == 1
    assert "crashed" in r.stdout and "fake log line" in r.stdout


def test_start_refused_by_systemctl(fake):
    setup, run = fake
    setup(on_start="refuse")
    r = run("start")
    assert r.returncode == 1 and "could not start" in r.stdout


def test_start_gives_up_waiting_but_reports_running(fake):
    setup, run = fake
    setup(on_start="noweb")
    r = run("start", "--wait", "0")
    assert r.returncode == 0
    assert "not answering" in r.stdout


def test_start_when_running_does_not_start_again(fake):
    setup, run = fake
    setup(active="active")
    r = run("start")
    assert r.returncode == 0 and "already running" in r.stdout
    assert "start ragnar.service" not in r.calls


def test_stop_clears_the_forced_stop_mark(fake):
    setup, run = fake
    setup(active="active")
    r = run("stop")
    assert r.returncode == 0
    assert r.calls.index("stop ragnar.service") < r.calls.index("reset-failed ragnar.service")
    assert "Ragnar stopped" in r.stdout and "next boot" in r.stdout


def test_stop_when_stopped_does_nothing(fake):
    setup, run = fake
    setup(boot="disabled")
    r = run("stop")
    assert r.returncode == 0 and "already stopped" in r.stdout
    assert "stop ragnar.service" not in r.calls
    assert "next boot" not in r.stdout


def test_disable_while_running_says_it_still_runs(fake):
    setup, run = fake
    setup(active="active")
    r = run("disable")
    assert r.returncode == 0
    assert "disable ragnar.service" in r.calls
    assert "still running" in r.stdout


def test_not_installed(fake):
    setup, run = fake
    setup(load="not-found")
    r = run("status")
    assert r.returncode == 1 and "not installed" in r.stderr


def test_masked(fake):
    setup, run = fake
    setup(load="masked")
    r = run("start")
    assert r.returncode == 1 and "unmask" in r.stderr


def test_no_command_without_terminal_prints_usage(fake):
    _, run = fake
    r = run()
    assert r.returncode == 2 and "Usage:" in r.stderr


def test_one_command_at_a_time(fake):
    _, run = fake
    r = run("start", "stop")
    assert r.returncode == 1 and "One command at a time" in r.stderr


def test_menu_toggles_start_at_boot(fake):
    setup, run = fake
    r = run("menu", stdin="6\nq\n")
    assert r.returncode == 0
    assert "Keep Ragnar off at boot" in r.stdout
    assert "disable ragnar.service" in r.calls
