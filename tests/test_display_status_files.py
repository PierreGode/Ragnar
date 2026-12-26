"""The screen's file reading works without pandas, which costs over 40 MB."""
import csv
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

display = pytest.importorskip('display')
HEADER = ['Total Open Ports', 'Alive Hosts Count', 'All Known Hosts Count', 'Vulnerabilities Count']


@pytest.fixture
def screen(tmp_path):
    scr = object.__new__(display.Display)
    scr.semaphore = threading.Semaphore(2)
    live, summary = tmp_path / 'live.csv', tmp_path / 'vuln.csv'

    def create():
        if not live.exists():
            live.write_text(','.join(HEADER) + '\n0,0,0,0\n')
    for name in ('crackedpwddir', 'datastolendir', 'zombiesdir', 'actions_dir'):
        (tmp_path / name).mkdir()
    scr.shared_data = SimpleNamespace(
        livestatusfile=str(live), vuln_summary_file=str(summary), vulnnbr=7,
        create_livestatusfile=create, update_stats=lambda: None,
        **{n: str(tmp_path / n) for n in ('crackedpwddir', 'datastolendir', 'zombiesdir', 'actions_dir')})
    for name, value in dict(is_manual_mode=False, is_wifi_connected=False, is_ap_mode_active=False,
                            is_usb_connected=False, get_wifi_status_text='', get_open_files=0).items():
        setattr(scr, name, lambda value=value: value)
    return SimpleNamespace(scr=scr, live=live, summary=summary, dir=tmp_path)


def _rows(path):
    with open(path, newline='') as fh:
        return list(csv.reader(fh))


def test_vulnerability_count_is_written_and_the_rest_kept(screen):
    screen.summary.write_text('IP\n')
    screen.live.write_text(','.join(HEADER) + '\n5,6,7,0\n')
    screen.scr.update_vuln_count()
    assert _rows(screen.live) == [HEADER, ['5', '6', '7', '7']]
    screen.live.write_text('Total Open Ports\n5\n')          # column missing
    screen.scr.update_vuln_count()
    assert _rows(screen.live) == [['Total Open Ports', 'Vulnerabilities Count'], ['5', '7']]


def test_missing_summary_is_created(screen):
    screen.scr.update_vuln_count()
    assert _rows(screen.summary)[0][0] == 'IP' and screen.scr.shared_data.vulnnbr == 0


def test_empty_status_file_is_replaced_and_passwords_counted(screen):
    screen.live.write_text('')
    pw = screen.dir / 'crackedpwddir'
    (pw / 'ssh.csv').write_text('MAC,IP\na,1\nb,"x\ny"\n')
    (pw / 'ftp.csv').write_text('MAC,IP\n')
    (pw / 'empty.csv').write_text('')
    screen.scr.update_shared_data()
    assert _rows(screen.live) == [HEADER, ['0', '0', '0', '0']]
    assert screen.scr.shared_data.crednbr == 2


def test_display_does_not_load_pandas():
    code = ("import os, sys; os.environ['RAGNAR_HEADLESS'] = '1'; import display; "
            "print('pandas' in sys.modules, 'numpy' in sys.modules)")
    out = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip().endswith('False False'), out.stdout + out.stderr[-500:]
