"""ReverseServiceDiscovery = false in BlueZ's main.conf (ble_peripheral.bluez_setup).

With BlueZ's default an iPhone that connects to the Bluetooth link drops it
every few seconds (docs/bluetooth.md)."""

import os
import stat

import pytest

import ble_peripheral as bp

DEBIAN = """[General]

# Default adapter name
#Name = BlueZ

# Do reverse service discovery for previously unknown devices that connect to
# us.
# Defaults to 'true'.
#ReverseServiceDiscovery = true

# Enable name resolving after inquiry.
#NameResolving = true

[BR]
#PageScanType =

[LE]
#MinAdvertisementInterval =
"""


def general_lines(text):
    lines = text.splitlines()
    start, end = bp._general_span(lines)
    return lines[start + 1:end]


def test_the_packaged_file_gets_it_under_bluez_own_commented_default():
    new, changed = bp.reverse_discovery_off(DEBIAN)
    assert changed
    assert bp.reverse_discovery_setting(new) == 'false'
    lines = new.splitlines()
    i = lines.index('#ReverseServiceDiscovery = true')
    assert lines[i + 2] == 'ReverseServiceDiscovery = false'
    # Nothing else moved: only the note and the setting were added.
    assert [ln for ln in lines if not ln.startswith('# Set by Ragnar')
            and ln != 'ReverseServiceDiscovery = false'] == DEBIAN.splitlines()


def test_a_second_run_changes_nothing():
    once, _ = bp.reverse_discovery_off(DEBIAN)
    twice, changed = bp.reverse_discovery_off(once)
    assert not changed and twice == once


@pytest.mark.parametrize('value', ['true', 'True', ' yes'])
def test_an_explicit_other_value_is_replaced(value):
    text = f'[General]\nName = box\nReverseServiceDiscovery ={value}\n[LE]\n'
    new, changed = bp.reverse_discovery_off(text)
    assert changed
    assert general_lines(new) == ['Name = box', 'ReverseServiceDiscovery = false']


def test_every_copy_in_general_is_set_since_bluez_reads_the_last():
    text = '[General]\nReverseServiceDiscovery = false\nReverseServiceDiscovery = true\n'
    assert bp.reverse_discovery_setting(text) == 'true'
    new, changed = bp.reverse_discovery_off(text)
    assert changed and bp.reverse_discovery_setting(new) == 'false'
    assert 'true' not in new


def test_already_false_is_left_alone():
    text = '[General]\nReverseServiceDiscovery=false\n'
    assert bp.reverse_discovery_off(text) == (text, False)


def test_the_key_in_another_section_does_not_count():
    text = '[General]\nName = box\n\n[LE]\nReverseServiceDiscovery = false\n'
    assert bp.reverse_discovery_setting(text) == 'true'
    new, changed = bp.reverse_discovery_off(text)
    assert changed and bp.reverse_discovery_setting(new) == 'false'
    assert new.endswith('[LE]\nReverseServiceDiscovery = false\n')


def test_no_general_section_adds_one_at_the_top():
    text = '# comments\n[Policy]\nAutoEnable=true'
    new, changed = bp.reverse_discovery_off(text)
    assert changed
    assert new.startswith('[General]\n# Set by Ragnar')
    assert new.endswith('[Policy]\nAutoEnable=true\n')
    assert bp.reverse_discovery_setting(new) == 'false'


def test_an_empty_file():
    new, changed = bp.reverse_discovery_off('')
    assert changed and bp.reverse_discovery_setting(new) == 'false'


def test_the_default_is_true():
    assert bp.reverse_discovery_setting('') == 'true'
    assert bp.reverse_discovery_setting(DEBIAN) == 'true'


# ---- the command -------------------------------------------------------------------

@pytest.fixture
def conf(tmp_path, monkeypatch):
    monkeypatch.setattr(bp, 'BLUEZ_CONF_OPTOUT', str(tmp_path / 'optout'))
    restarts = []
    monkeypatch.setattr(bp, '_restart_bluetooth', lambda: restarts.append(1) or 'bluetooth restarted')
    p = tmp_path / 'bluetooth' / 'main.conf'
    p.parent.mkdir()
    p.write_text(DEBIAN)
    os.chmod(p, 0o640)
    return p, restarts


def test_setup_writes_keeps_a_backup_and_the_mode(conf):
    p, restarts = conf
    code, msg = bp.bluez_setup(str(p), restart=True)
    assert code == 0 and 'bluetooth restarted' in msg
    assert bp.reverse_discovery_setting(p.read_text()) == 'false'
    assert (p.parent / 'main.conf.ragnar-bak').read_text() == DEBIAN
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o640
    assert restarts == [1]
    assert not (p.parent / 'main.conf.ragnar-tmp').exists()


def test_setup_again_neither_writes_nor_restarts(conf):
    p, restarts = conf
    bp.bluez_setup(str(p), restart=True)
    p.parent.joinpath('main.conf.ragnar-bak').write_text('first original')
    code, msg = bp.bluez_setup(str(p), restart=True)
    assert code == 0 and 'already false' in msg
    assert restarts == [1]
    assert p.parent.joinpath('main.conf.ragnar-bak').read_text() == 'first original'


def test_the_backup_keeps_the_first_original(conf):
    # A BlueZ package upgrade can put a fresh main.conf back; the next run sets
    # it again but keeps the very first original as the backup.
    p, restarts = conf
    bp.bluez_setup(str(p))
    p.write_text(DEBIAN.replace('#Name = BlueZ', 'Name = upgraded'))
    code, msg = bp.bluez_setup(str(p))
    assert code == 0 and 'set ReverseServiceDiscovery' in msg
    assert bp.reverse_discovery_setting(p.read_text()) == 'false'
    assert (p.parent / 'main.conf.ragnar-bak').read_text() == DEBIAN


def test_setup_without_restart_only_writes(conf):
    p, restarts = conf
    code, msg = bp.bluez_setup(str(p), restart=False)
    assert code == 0 and 'applies when bluetooth restarts' in msg
    assert restarts == []


def test_setup_honours_the_opt_out(conf, tmp_path):
    p, restarts = conf
    (tmp_path / 'optout').write_text('')
    code, msg = bp.bluez_setup(str(p), restart=True)
    assert code == 0 and 'skipped' in msg
    assert p.read_text() == DEBIAN and restarts == []


def test_setup_without_bluez_does_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(bp, 'BLUEZ_CONF_OPTOUT', str(tmp_path / 'optout'))
    code, msg = bp.bluez_setup(str(tmp_path / 'nobluetooth' / 'main.conf'))
    assert code == 0 and 'BlueZ not installed' in msg
    assert not (tmp_path / 'nobluetooth').exists()


def test_setup_creates_a_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(bp, 'BLUEZ_CONF_OPTOUT', str(tmp_path / 'optout'))
    p = tmp_path / 'main.conf'
    code, _ = bp.bluez_setup(str(p))
    assert code == 0 and bp.reverse_discovery_setting(p.read_text()) == 'false'
    assert not (tmp_path / 'main.conf.ragnar-bak').exists()


def test_the_cli(conf, capsys):
    p, _ = conf
    assert bp.main(['bluez-setup', '--conf', str(p)]) == 0
    assert 'set ReverseServiceDiscovery = false' in capsys.readouterr().out


HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.parametrize('script', ['scripts/post_update.sh', 'update_ragnar.sh',
                                    'scripts/update_ragnar.sh', 'install_ragnar.sh'])
def test_every_install_and_update_path_runs_it(script):
    with open(os.path.join(HERE, script)) as f:
        assert 'ble_peripheral.py" bluez-setup' in f.read()
