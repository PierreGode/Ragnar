"""Cooling-fan helpers (fan_tools.py): presence verdict, curve rules, config.txt."""

import pytest

import fan_tools


@pytest.mark.parametrize('pwm, rpm, tach, state, expect', [
    (175, 7800, True, 3, True),      # turning
    (175, 0, True, 3, False),        # commanded on, tach silent: absent / stalled
    (0, 0, True, 0, None),           # idle: can't tell without a spin test
    (None, None, False, 1, None),    # gpio-fan: no tachometer at all
])
def test_presence(pwm, rpm, tach, state, expect):
    connected, why = fan_tools._presence(pwm, rpm, tach, state)
    assert connected is expect
    assert why


def test_curve_must_ascend_and_stay_in_range():
    assert fan_tools._validate_curve([50, 60, 67.5, 75]) == [50, 60, 67.5, 75]
    with pytest.raises(ValueError):
        fan_tools._validate_curve([60, 55, 65, 70])
    with pytest.raises(ValueError):
        fan_tools._validate_curve([20, 60, 65, 70])
    with pytest.raises(ValueError):
        fan_tools._validate_curve([50, 60, 70, 95])


def test_persist_curve_replaces_only_its_block(tmp_path, monkeypatch):
    cfg = tmp_path / 'config.txt'
    cfg.write_text('dtparam=audio=on\n[pi4]\narm_boost=1\n')
    monkeypatch.setattr(fan_tools, '_boot_cfg', lambda: str(cfg))
    monkeypatch.setattr(fan_tools, '_fan_header_present', lambda: True)

    res = fan_tools.persist_curve([45, 55, 65, 72], [5, 5, 5, 5])
    assert res['success']
    text = cfg.read_text()
    # Appended under an explicit [all], never inside the trailing [pi4] filter.
    assert text.index('[all]') > text.index('arm_boost=1')
    assert 'dtparam=fan_temp0=45000' in text
    assert 'dtparam=fan_temp3_hyst=5000' in text
    assert fan_tools.persisted_curve() == {
        'fan_temp0': 45.0, 'fan_temp1': 55.0, 'fan_temp2': 65.0, 'fan_temp3': 72.0}

    # Saving again doesn't pile up lines; removing restores the original.
    fan_tools.persist_curve([50, 60, 67.5, 75], [5, 5, 5, 5])
    assert cfg.read_text().count('fan_temp0=') == 1
    fan_tools.persist_curve(None)
    assert cfg.read_text() == 'dtparam=audio=on\n[pi4]\narm_boost=1\n'
    assert fan_tools.persisted_curve() is None


def test_persist_refused_without_pi5_header(monkeypatch):
    monkeypatch.setattr(fan_tools, '_fan_header_present', lambda: False)
    assert fan_tools.persist_curve([50, 60, 67.5, 75])['success'] is False


# --------------------------------------------------------------------------
# Manual mode stays manual: saved, restored at start, hot spells boost to 100 %
# --------------------------------------------------------------------------

@pytest.fixture
def fake_fan(tmp_path, monkeypatch):
    """A Pi 5-shaped pwm-fan + CPU thermal zone in a temp dir."""
    zone, hw, cdev = tmp_path / 'thermal_zone0', tmp_path / 'hwmon3', tmp_path / 'cooling_device0'
    for d in (zone, hw, cdev):
        d.mkdir()
    files = {
        zone / 'mode': 'enabled', zone / 'temp': '60000', zone / 'type': 'cpu-thermal',
        hw / 'name': 'pwmfan', hw / 'pwm1': '75', hw / 'fan1_input': '3000',
        cdev / 'type': 'pwm-fan', cdev / 'cur_state': '1', cdev / 'max_state': '4',
    }
    for i, t in enumerate((50000, 60000, 67500, 75000)):
        files[zone / f'trip_point_{i}_temp'] = str(t)
        files[zone / f'trip_point_{i}_type'] = 'active'
        files[zone / f'trip_point_{i}_hyst'] = '5000'
        (zone / f'cdev{i}').symlink_to(cdev)
        files[zone / f'cdev{i}_trip_point'] = str(i)
    for p, v in files.items():
        p.write_text(v)

    monkeypatch.setattr(fan_tools, '_hw', lambda: {
        'hwmon': str(hw), 'hwmon_name': 'pwmfan', 'cdev': str(cdev),
        'cdev_type': 'pwm-fan', 'zone': str(zone)})
    monkeypatch.setattr(fan_tools, '_cooling_levels', lambda: [0, 75, 125, 175, 250])
    monkeypatch.setattr(fan_tools, '_fan_header_present', lambda: True)
    monkeypatch.setattr(fan_tools, '_boot_cfg', lambda: None)
    monkeypatch.setattr(fan_tools, '_SAVED', str(tmp_path / 'data' / 'fan_manual.json'))
    monkeypatch.setattr(fan_tools, '_MARKER', str(tmp_path / 'ragnar-fan-manual'))
    monkeypatch.setattr(fan_tools, '_ensure_watchdog', lambda: None)   # ticks run by hand
    monkeypatch.setattr(fan_tools, '_state',
                        {'manual': None, 'failsafe': None, 'spin': None, 'max_rpm': None})

    class F:
        def read(self, p):
            return p.read_text().strip()

        def temp(self, c):
            (zone / 'temp').write_text(str(int(c * 1000)))

        def reboot(self):
            """Kernel back in charge and Ragnar's memory gone; the saved file stays."""
            (zone / 'mode').write_text('enabled')
            (hw / 'pwm1').write_text('75')
            fan_tools._state.update(manual=None, failsafe=None)

    f = F()
    f.zone, f.hw, f.cdev, f.saved = zone, hw, cdev, tmp_path / 'data' / 'fan_manual.json'
    return f


def test_manual_is_saved_and_restored_after_restart(fake_fan):
    res = fan_tools.set_manual(40)
    assert res['success'] and res['mode'] == 'manual'
    assert fake_fan.read(fake_fan.zone / 'mode') == 'disabled'
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '102'
    assert fake_fan.saved.exists()

    fake_fan.reboot()
    assert fan_tools.status()['mode'] == 'auto'
    res = fan_tools.recover()
    assert res['success'] and res['manual']['percent'] == 40
    assert fake_fan.read(fake_fan.zone / 'mode') == 'disabled'
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '102'


def test_hot_spell_boosts_then_returns_to_manual(fake_fan):
    fan_tools.set_manual(40)
    fake_fan.temp(fan_tools.FAILSAFE_C + 0.5)
    assert fan_tools._watch_tick() is True
    st = fan_tools.status()
    assert st['mode'] == 'manual' and st['manual']['boost']
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '255'
    assert st['last_failsafe']['reason']

    fake_fan.temp(fan_tools.FAILSAFE_CLEAR_C + 1)    # inside the hysteresis band
    fan_tools._watch_tick()
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '255'

    fake_fan.temp(fan_tools.FAILSAFE_CLEAR_C - 1)
    fan_tools._watch_tick()
    st = fan_tools.status()
    assert st['mode'] == 'manual' and not st['manual']['boost']
    assert st['manual']['percent'] == 40
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '102'
    assert fake_fan.read(fake_fan.zone / 'mode') == 'disabled'
    assert fake_fan.saved.exists()


def test_manual_accepted_while_hot_starts_boosted(fake_fan):
    fake_fan.temp(fan_tools.FAILSAFE_C + 2)
    res = fan_tools.set_manual(30)
    assert res['success'] and res['manual']['boost'] and res['manual']['percent'] == 30
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '255'


def test_watchdog_takes_the_zone_back(fake_fan):
    fan_tools.set_manual(40)
    (fake_fan.zone / 'mode').write_text('enabled')   # something else re-enabled it
    (fake_fan.hw / 'pwm1').write_text('175')
    assert fan_tools._watch_tick() is True
    assert fake_fan.read(fake_fan.zone / 'mode') == 'disabled'
    assert fake_fan.read(fake_fan.hw / 'pwm1') == '102'
    assert fan_tools.status()['mode'] == 'manual'


def test_auto_forgets_manual(fake_fan):
    fan_tools.set_manual(40)
    res = fan_tools.set_auto()
    assert res['success'] and res['mode'] == 'auto' and res['manual'] is None
    assert not fake_fan.saved.exists()
    assert fake_fan.read(fake_fan.zone / 'mode') == 'enabled'
    assert fan_tools._watch_tick() is False
    fake_fan.reboot()
    assert fan_tools.recover() is None
    assert fake_fan.read(fake_fan.zone / 'mode') == 'enabled'


def test_legacy_marker_without_saved_speed_goes_auto(fake_fan):
    (fake_fan.zone / 'mode').write_text('disabled')
    with open(fan_tools._MARKER, 'w') as f:
        f.write('40')
    assert fan_tools.recover() is None
    assert fake_fan.read(fake_fan.zone / 'mode') == 'enabled'
    assert not fake_fan.saved.exists()
