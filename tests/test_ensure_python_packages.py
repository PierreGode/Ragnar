"""scripts/ensure_python_packages.sh: the packages whole features stop without,
the same list for the installer and both updaters."""
import os
import re
import stat
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "ensure_python_packages.sh")


def _read(*path):
    with open(os.path.join(REPO, *path)) as f:
        return f.read()


def _run(tmp_path, have=(), blocked=(), never=(), args=()):
    """Run it with a pretend python3 and pip3. `have` import from the start;
    `blocked` install only with --ignore-installed; `never` do not install."""
    box = tmp_path / "bin"
    box.mkdir(exist_ok=True)
    state = tmp_path / "have"
    state.write_text("".join(m + "\n" for m in have))
    log = tmp_path / "pip.log"
    (box / "python3").write_text(
        '#!/bin/bash\ngrep -qx "${2#import }" "%s"\n' % state)
    (box / "pip3").write_text("""#!/bin/bash
case "$*" in *--help*) echo "--break-system-packages"; exit 0;; esac
echo "$*" >> "%s"
pkg="${@: -1}"; name="${pkg%%%%>*}"
case " %s " in *" $name "*) exit 1;; esac
case " %s " in *" $name "*) case "$*" in *--ignore-installed*) ;; *) exit 1;; esac;; esac
[ "$name" = paho-mqtt ] && name=paho.mqtt.client
echo "$name" >> "%s"
""" % (log, " ".join(never), " ".join(blocked), state))
    for f in box.iterdir():
        f.chmod(0o755)
    r = subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=30,
                       env={"PATH": "%s:/usr/bin:/bin" % box})
    return r, log.read_text().splitlines() if log.exists() else []


def test_all_there_nothing_is_installed(tmp_path):
    r, pip = _run(tmp_path, have=("scapy", "paho.mqtt.client", "sslyze"))
    assert r.returncode == 0 and pip == [] and r.stdout == ""


def test_only_what_is_missing_is_installed(tmp_path):
    r, pip = _run(tmp_path, have=("sslyze",))
    assert r.returncode == 0
    assert [p.split()[-1] for p in pip] == ["scapy>=2.5.0", "paho-mqtt>=1.6.0"]
    assert all("--break-system-packages" in p for p in pip)


def test_a_package_from_apt_in_the_way_is_stepped_over(tmp_path):
    # 2027-01-01 images: "Cannot uninstall typing_extensions ... installed by debian".
    r, pip = _run(tmp_path, have=("scapy", "paho.mqtt.client"), blocked=("sslyze",))
    assert r.returncode == 0 and len(pip) == 2
    assert "--ignore-installed" not in pip[0] and "--ignore-installed" in pip[1]


def test_one_failure_does_not_stop_the_others_and_is_named(tmp_path):
    r, _pip = _run(tmp_path, never=("scapy",))
    assert r.returncode == 1
    assert "Not installed: scapy" in r.stdout and "WiFi Defense" in r.stdout
    assert "Installed paho-mqtt" in r.stdout and "Installed sslyze" in r.stdout


def test_only_build_mode_may_compile(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    _r, web = _run(tmp_path / "a", have=("scapy", "paho.mqtt.client"))
    _r, full = _run(tmp_path / "b", have=("scapy", "paho.mqtt.client"), args=("--build",))
    assert "--only-binary nassl" in web[0] and "--only-binary" not in full[0]


def test_the_installer_and_both_updaters_run_it():
    assert os.stat(SCRIPT).st_mode & stat.S_IXUSR
    for path in (("install_ragnar.sh",), ("update_ragnar.sh",), ("scripts", "post_update.sh")):
        assert "scripts/ensure_python_packages.sh" in _read(*path), path
    # In the installer, after the packages that come with newer typing-extensions.
    inst = _read("install_ragnar.sh")
    assert inst.index('"openai>=2.0.0,<3"') < inst.index("ensure_python_packages.sh\" --build")


def test_every_requirement_is_installed_by_the_installer():
    """scapy and paho-mqtt were in requirements.txt and nowhere in the installer."""
    sources = _read("install_ragnar.sh") + _read("scripts", "ensure_python_packages.sh")
    sources = "\n".join(ln for ln in sources.splitlines() if not ln.lstrip().startswith("#"))
    by_other_means = {
        "python-prctl", "pisugar",                            # optional, imported behind a guard
        "pynacl", "requests", "simple-websocket",             # come with paramiko and others
    }
    missing = []
    for line in _read("requirements.txt").splitlines():
        name = re.split(r"[=<>!~ ]", line.split("#")[0].strip())[0]
        if name and name not in by_other_means and name.lower() not in sources.lower():
            missing.append(name)
    assert missing == []
