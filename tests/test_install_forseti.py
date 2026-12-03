"""Forseti (forseti-rf) is installed/upgraded by every update path, and can never break an update."""
import os
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "install_forseti.sh")


def test_script_parses():
    assert subprocess.run(["bash", "-n", SCRIPT]).returncode == 0


@pytest.mark.parametrize("updater", ["update_ragnar.sh", "scripts/update_ragnar.sh", "scripts/post_update.sh"])
def test_every_update_path_runs_it(updater):
    text = open(os.path.join(ROOT, updater)).read()
    assert "scripts/install_forseti.sh" in text, f"{updater} does not install/upgrade Forseti"


def test_opt_out_exits_zero():
    r = subprocess.run(["bash", SCRIPT], env=dict(os.environ, RAGNAR_SKIP_FORSETI="1"),
                       capture_output=True, text=True)
    assert r.returncode == 0 and "skipped" in r.stdout


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root path")
def test_non_root_never_fails_the_update(tmp_path):
    r = subprocess.run(["bash", SCRIPT], env=dict(os.environ, FORSETI_VENV=str(tmp_path / "v")),
                       capture_output=True, text=True)
    assert r.returncode == 0 and "needs root" in r.stdout
    assert not (tmp_path / "v").exists()


def test_installs_alpha_with_pre():
    # forseti-rf is 0.1.0aN: without --pre pip finds no installable version.
    assert 'PIP_PRE="--pre"' in open(SCRIPT).read()
