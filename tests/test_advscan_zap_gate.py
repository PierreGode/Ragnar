"""Tests for the Advanced Vulnerability Scanning / OWASP ZAP hardware tiers.

Advanced Vuln used to ride on full server mode (7.5GB RAM), which hid the whole
tab on smaller boards. That was too blunt: nuclei / nikto / sqlmap / nmap /
whatweb are light CLI tools that run fine on a 4GB Pi. OWASP ZAP gets a tuned
limited tier from ZAP_MIN_RAM_GB (3.5GB, so a 4GB Pi 4 qualifies) and full mode
from ZAP_FULL_RAM_GB (7.5GB). Parallel scanning likewise caps at two workers
below 7.5GB and uses up to eight on a server-class box. These tests pin that
split.
"""

import pytest

from server_capabilities import ServerCapabilities, SystemCapabilities


def caps_for(ram_gb, nmap=True, is_server_capable=False):
    """A ServerCapabilities describing a made-up board, no hardware detection."""
    sc = ServerCapabilities.__new__(ServerCapabilities)
    sc.shared_data = None
    sc.capabilities = SystemCapabilities(
        architecture='aarch64',
        total_ram_gb=ram_gb,
        cpu_cores=4,
        is_server_capable=is_server_capable,
        available_tools={'nmap': nmap},
    )
    return sc


def test_advanced_vuln_runs_on_a_4gb_board_with_nmap():
    """A 4GB Pi is not 'server capable' but should still get the Adv Scan tab:
    the light scanners cost almost nothing."""
    sc = caps_for(3.9, nmap=True, is_server_capable=False)
    sc._determine_feature_flags()
    assert sc.get_feature_status()['advanced_vuln_assessment'] is True


def test_advanced_vuln_needs_nmap():
    """No nmap, no Adv Scan — nmap is the one hard dependency."""
    sc = caps_for(15.0, nmap=False, is_server_capable=True)
    sc._determine_feature_flags()
    assert sc.get_feature_status()['advanced_vuln_assessment'] is False


@pytest.mark.parametrize("ram_gb,expected_zap,expected_limited", [
    (0.42, False, False),  # Pi Zero 2 W
    (1.9, False, False),   # 2GB Pi 4 (~1.9GB) — below the 3.5GB floor
    (3.49, False, False),  # just under the floor
    (3.7, True, True),     # 4GB Pi 4 (~3.7GB after reservations) — limited
    (3.9, True, True),     # 4GB Pi 5 — limited
    (7.4, True, True),     # just under the 7.5GB full-tier floor
    (7.87, True, False),   # Pi 5 8GB reports ~7.87GB after reservations
    (15.8, True, False),   # Pi 5 16GB
])
def test_zap_is_gated_on_ram_not_the_whole_tab(ram_gb, expected_zap, expected_limited):
    sc = caps_for(ram_gb, nmap=True, is_server_capable=(ram_gb >= 7.5))
    sc._determine_feature_flags()
    f = sc.get_feature_status()
    # The tab itself is available on every one of these boards...
    assert f['advanced_vuln_assessment'] is True
    # ...but ZAP only lights up once there is enough RAM, and is limited
    # below the full-tier floor.
    assert f['zap'] is expected_zap
    assert sc.capabilities.zap_enabled is expected_zap
    assert f['zap_limited'] is expected_limited
    assert sc.capabilities.zap_limited is expected_limited
    if expected_zap:
        assert f['zap_block_reason'] == ''
    else:
        assert '3.5GB' in f['zap_block_reason']


def test_remote_zap_unlocks_zap_without_limited_mode(monkeypatch):
    monkeypatch.setenv('RAGNAR_ZAP_REMOTE_URL', 'http://10.0.0.5:8090')
    sc = caps_for(0.42, nmap=True, is_server_capable=False)
    sc._determine_feature_flags()
    f = sc.get_feature_status()
    assert f['zap'] is True
    assert f['zap_limited'] is False
    assert f['zap_block_reason'] == ''


def test_zap_zero_ram_fails_closed_with_reason():
    sc = caps_for(0.0, nmap=True, is_server_capable=False)
    sc._determine_feature_flags()
    f = sc.get_feature_status()
    assert f['zap'] is False
    assert 'could not read' in f['zap_block_reason'].lower()


@pytest.mark.parametrize("ram_gb,cores,is_pi_zero,expected_enabled,expected_limited,expected_workers", [
    (0.42, 4, True, False, False, 0),   # Pi Zero 2 W
    (1.9, 4, False, False, False, 0),   # below the 3.5GB floor
    (3.7, 4, False, True, True, 2),     # 4GB Pi 4: limited to two workers
    (3.9, 8, False, True, True, 2),     # still capped at two below 7.5GB
    (3.7, 1, False, False, False, 0),   # needs at least two cores
    (7.87, 4, False, True, False, 4),   # server-class: one per core
    (15.8, 12, False, True, False, 8),  # server-class capped at eight
])
def test_parallel_scanning_tiers(ram_gb, cores, is_pi_zero,
                                 expected_enabled, expected_limited,
                                 expected_workers):
    sc = caps_for(ram_gb, nmap=True, is_server_capable=(ram_gb >= 7.5))
    sc.capabilities.cpu_cores = cores
    sc.capabilities.is_pi_zero = is_pi_zero
    sc._determine_feature_flags()
    f = sc.get_feature_status()
    assert f['parallel_scanning'] is expected_enabled
    assert f['parallel_scanning_limited'] is expected_limited
    assert f['parallel_scan_workers'] == expected_workers
    assert sc.capabilities.parallel_scan_workers == expected_workers


@pytest.mark.parametrize("ram_gb,expected_nuclei", [
    (0.42, False),   # Pi Zero 2 W (~430MB) — greyed out, steered to mesh
    (0.85, False),   # ~870MB, just under the 900MB floor
    (0.90, True),    # ~921MB, just over
    (1.0, True),     # 1GB Pi 3 — the board that already works
    (8.0, True),     # big board
])
def test_nuclei_is_gated_at_900mb(ram_gb, expected_nuclei):
    sc = caps_for(ram_gb, nmap=True, is_server_capable=(ram_gb >= 7.5))
    sc._determine_feature_flags()
    f = sc.get_feature_status()
    # The tab and the light scanners stay available on every board...
    assert f['advanced_vuln_assessment'] is True
    # ...but Nuclei greys out below ~900MB so a tiny board can't crash on it.
    assert f['nuclei'] is expected_nuclei
    assert sc.capabilities.nuclei_enabled is expected_nuclei
