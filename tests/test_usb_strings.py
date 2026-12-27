"""USB texts read from /sys: every parent, nearest first."""

import pytest

gm = pytest.importorskip('gps_manager')


@pytest.fixture
def tree(monkeypatch):
    files = {
        '/sys/devices/soc/usb1/product': 'Host Controller',
        '/sys/devices/soc/usb1/1-1/manufacturer': 'Espressif\n',
        '/sys/devices/soc/usb1/1-1/product': 'USB JTAG/serial debug unit\n',
        '/sys/devices/soc/usb1/1-1/1-1:1.0/interface': 'if0\n',
    }
    links = {'/sys/class/tty/ttyACM0/device': '/sys/devices/soc/usb1/1-1/1-1:1.0',
             '/dev/serial/by-id/esp': '/dev/ttyACM0'}
    import io

    def fake_open(path, *a, **kw):
        if path not in files:
            raise FileNotFoundError(path)
        return io.StringIO(files[path])
    monkeypatch.setattr(gm, 'open', fake_open, raising=False)
    monkeypatch.setattr(gm.os.path, 'realpath', lambda p: links.get(p, p))
    return files


def test_nearest_first_and_all_parents(tree):
    assert gm.usb_strings('/sys/class/tty/ttyACM0/device') == [
        ('interface', 'if0'), ('manufacturer', 'Espressif'),
        ('product', 'USB JTAG/serial debug unit'), ('product', 'Host Controller')]


def test_espressif_by_text_and_through_a_by_id_link(tree):
    assert gm._port_is_espressif('/dev/ttyACM0') and gm._port_is_espressif('/dev/serial/by-id/esp')
    tree['/sys/devices/soc/usb1/1-1/manufacturer'] = 'Silicon Labs'
    assert not gm._port_is_espressif('/dev/ttyACM0')
    assert not gm._port_is_espressif('/dev/ttyUSB9')
