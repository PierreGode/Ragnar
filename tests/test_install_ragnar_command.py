"""The `ragnar` command: scripts/install_ragnar_command.sh and the paths that run it."""
import os
import shutil
import stat
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "install_ragnar_command.sh")
MARK = "ragnar-command: installed by Ragnar"


def run_installer(tmp_path, *args, script=SCRIPT, shadow=None):
    env = dict(os.environ,
               RAGNAR_COMMAND_PATH=str(tmp_path / "bin" / "ragnar"),
               RAGNAR_COMMAND_SHADOW_DIRS=str(shadow or tmp_path / "noshadow"))
    return subprocess.run(["bash", script, *args], env=env, capture_output=True, text=True)


def test_script_parses_and_is_executable():
    assert subprocess.run(["bash", "-n", SCRIPT]).returncode == 0
    assert os.stat(SCRIPT).st_mode & stat.S_IXUSR, "commit install_ragnar_command.sh as 755"


def test_installs_a_wrapper_for_this_checkout(tmp_path):
    r = run_installer(tmp_path)
    assert r.returncode == 0 and "installed" in r.stdout
    target = tmp_path / "bin" / "ragnar"
    text = target.read_text()
    assert MARK in text
    assert f"S='{ROOT}/ragnar_service.sh'" in text
    assert target.stat().st_mode & stat.S_IXOTH


def test_the_command_runs_ragnar_service_and_names_itself_ragnar(tmp_path):
    run_installer(tmp_path)
    env = dict(os.environ, PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin")
    r = subprocess.run(["ragnar", "--help"], env=env, capture_output=True, text=True)
    assert r.returncode == 0
    assert "Usage: ragnar [command]" in r.stdout


def test_hints_keep_the_script_name_when_ragnar_runs_another_copy(tmp_path):
    (tmp_path / "bin").mkdir()
    other = tmp_path / "bin" / "ragnar"
    other.write_text(f"#!/bin/sh\n# {MARK}\nS='/elsewhere/ragnar_service.sh'\n")
    other.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin")
    r = subprocess.run(["bash", os.path.join(ROOT, "ragnar_service.sh"), "--help"],
                       env=env, capture_output=True, text=True)
    assert "Usage: ./ragnar_service.sh [command]" in r.stdout


def test_second_run_changes_nothing(tmp_path):
    run_installer(tmp_path)
    r = run_installer(tmp_path)
    assert "already installed" in r.stdout
    assert run_installer(tmp_path, "--check").returncode == 0


def test_refreshes_a_wrapper_for_an_old_path(tmp_path):
    (tmp_path / "bin").mkdir()
    target = tmp_path / "bin" / "ragnar"
    target.write_text(f"#!/bin/sh\n# {MARK}\nS='/old/Ragnar/ragnar_service.sh'\n")
    assert run_installer(tmp_path, "--check").returncode == 1
    run_installer(tmp_path)
    assert f"S='{ROOT}/ragnar_service.sh'" in target.read_text()


def test_never_replaces_a_file_it_did_not_write(tmp_path):
    (tmp_path / "bin").mkdir()
    target = tmp_path / "bin" / "ragnar"
    target.write_text("#!/bin/sh\necho mine\n")
    r = run_installer(tmp_path)
    assert r.returncode == 0 and "left alone" in r.stdout
    assert target.read_text() == "#!/bin/sh\necho mine\n"
    r = run_installer(tmp_path, "--remove")
    assert target.exists()


def test_does_not_hide_another_ragnar_program(tmp_path):
    shadow = tmp_path / "usrbin"
    shadow.mkdir()
    (shadow / "ragnar").write_text("#!/bin/sh\n")
    r = run_installer(tmp_path, shadow=shadow)
    assert r.returncode == 0 and "another program" in r.stdout
    assert not (tmp_path / "bin" / "ragnar").exists()


def test_remove_takes_away_only_its_own(tmp_path):
    run_installer(tmp_path)
    r = run_installer(tmp_path, "--remove")
    assert r.returncode == 0 and "removed" in r.stdout
    assert not (tmp_path / "bin" / "ragnar").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_unwritable_folder_never_fails(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin").chmod(0o555)
    try:
        r = run_installer(tmp_path)
    finally:
        (tmp_path / "bin").chmod(0o755)
    assert r.returncode == 0 and "sudo" in r.stdout
    assert not (tmp_path / "bin" / "ragnar").exists()


def test_skips_a_checkout_without_ragnar_service(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, repo / "scripts")
    r = run_installer(tmp_path, script=str(repo / "scripts" / "install_ragnar_command.sh"))
    assert r.returncode == 0 and "missing" in r.stdout
    assert not (tmp_path / "bin" / "ragnar").exists()


def test_the_command_reports_a_missing_checkout(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, repo / "scripts")
    shutil.copy(os.path.join(ROOT, "ragnar_service.sh"), repo)
    run_installer(tmp_path, script=str(repo / "scripts" / "install_ragnar_command.sh"))
    (repo / "ragnar_service.sh").unlink()
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    (fakebin / "sudo").write_text("#!/bin/sh\nexit 1\n")
    (fakebin / "sudo").chmod(0o755)
    env = dict(os.environ, PATH=f"{fakebin}:/usr/bin:/bin")
    r = subprocess.run([str(tmp_path / "bin" / "ragnar"), "status"], env=env,
                       capture_output=True, text=True)
    assert r.returncode == 1 and "was not found" in r.stderr


@pytest.mark.parametrize("path", ["install_ragnar.sh", "update_ragnar.sh",
                                  "scripts/update_ragnar.sh", "scripts/post_update.sh"])
def test_every_install_and_update_path_runs_it(path):
    text = open(os.path.join(ROOT, path)).read()
    assert "scripts/install_ragnar_command.sh" in text, f"{path} does not install the ragnar command"


@pytest.mark.parametrize("path", ["uninstall_ragnar.sh", "scripts/uninstall_ragnar.sh"])
def test_uninstall_removes_only_its_own(path):
    text = open(os.path.join(ROOT, path)).read()
    assert f"grep -qF '{MARK}' /usr/local/bin/ragnar" in text
