"""LCD frames: packed exactly as before, and not sent again when unchanged."""
import os
import random
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen

Image = pytest.importorskip('PIL.Image')

import epd_helper
from resources.waveshare_epd import rgb565


def picture(seed=1, size=(32, 24), mode='RGB'):
    rnd = random.Random(seed)
    return Image.frombytes('RGB', size, bytes(rnd.randrange(256) for _ in range(size[0] * size[1] * 3))).convert(mode)


@pytest.mark.parametrize('swap', [False, True])
def test_pack_equals_the_plain_loop(swap):
    # every value of every channel, plus noise
    ramp = Image.frombytes('RGB', (256, 3), bytes(
        v if c == row else 255 - v for row in range(3) for v in range(256) for c in range(3)))
    for img in (ramp, picture(), picture(mode='1').convert('RGB')):
        want = bytearray()
        raw = img.tobytes()
        for i in range(0, len(raw), 3):
            r, g, b = raw[i:i + 3]
            if swap:
                r, b = b, r
            value = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)
            want += bytes((value >> 8, value & 0xFF))
        assert rgb565.pack(img, swap_red_blue=swap) == bytes(want)


@pytest.mark.parametrize('name', ['st7735s', 'gc9a01', 'whisplay', 'ili9486'])
def test_every_lcd_driver_packs_a_full_frame(name):
    mod = __import__(f'resources.waveshare_epd.{name}', fromlist=['EPD'])
    epd = mod.EPD()
    size = epd.width, epd.height
    assert len(epd.getbuffer(Image.new('1', size, 1))) == size[0] * size[1] * getattr(epd, '_bpp', 2)
    if name == 'ili9486':
        epd._bpp = 3
        img = picture(size=size)
        assert epd.getbuffer(img) == bytes(v & 0xFC for v in img.tobytes())


@pytest.fixture
def helper(monkeypatch):
    from resources.waveshare_epd import st7735s
    epd = st7735s.EPD()
    epd._initialized = True
    epd.sent = []
    epd._set_window = lambda *a: None
    epd._write_data_bulk = lambda buf: epd.sent.append(bytes(buf))
    epd._write_cmd = lambda *_a: None
    monkeypatch.setattr(epd_helper.EPDHelper, '_load_epd_module', lambda self: epd)
    return epd_helper.EPDHelper('st7735s')


def test_an_unchanged_picture_is_sent_once(helper):
    a, b = picture(1, (128, 128)), picture(2, (128, 128))
    helper.display_partial(a)
    helper.display_partial(a.copy())
    assert len(helper.epd.sent) == 1
    helper.display_partial(b)
    helper.display_partial(a)
    assert len(helper.epd.sent) == 3 and helper.epd.sent[0] == helper.epd.sent[2]


def test_it_is_sent_again_after_anything_else_drew(helper):
    a = picture(1, (128, 128))
    for disturb in (lambda e: e.Clear(), lambda e: e.sleep(),
                    lambda e: e.display(e.getbuffer(picture(9, (128, 128))))):
        helper.display_partial(a)
        disturb(helper.epd)
        n = len(helper.epd.sent)
        helper.display_partial(a)
        assert len(helper.epd.sent) == n + 1


def test_it_is_sent_again_after_a_while_and_after_a_failure(helper, monkeypatch):
    a = picture(1, (128, 128))
    helper.display_partial(a)
    monkeypatch.setattr(epd_helper, 'LCD_RESEND_SECONDS', 0)
    helper.display_partial(a)
    assert len(helper.epd.sent) == 2
    monkeypatch.setattr(epd_helper, 'LCD_RESEND_SECONDS', 30)

    def fail(_buf):
        raise OSError('spi')
    good, helper.epd._write_data_bulk = helper.epd._write_data_bulk, fail
    with pytest.raises(OSError):
        helper.display_partial(picture(3, (128, 128)))
    helper.epd._write_data_bulk = good
    helper.display_partial(a)
    assert len(helper.epd.sent) == 3


def test_e_paper_still_gets_every_call(monkeypatch):
    calls = []
    epd = SimpleNamespace(width=8, height=8, getbuffer=lambda img: b'x', displayPartial=calls.append)
    monkeypatch.setattr(epd_helper.EPDHelper, '_load_epd_module', lambda self: epd)
    h = epd_helper.EPDHelper('epd2in13_V4')
    img = Image.new('1', (8, 8))
    h.display_partial(img)
    h.display_partial(img)
    assert len(calls) == 2


def test_the_web_preview_is_written_only_when_it_changed(tmp_path, monkeypatch):
    display = pytest.importorskip('display')
    d = object.__new__(display.Display)
    d.shared_data = SimpleNamespace(webdir=str(tmp_path))
    d.web_screen_reversed = 0
    path = tmp_path / 'screen.png'
    writes, real = [], os.replace
    monkeypatch.setattr(display.os, 'replace', lambda a, b: (writes.append(b), real(a, b)))
    a, b = picture(1), picture(2)
    d._save_web_frame(a)
    d._save_web_frame(a.copy())
    assert len(writes) == 1 and Image.open(path).tobytes() == a.tobytes()
    d._save_web_frame(b)
    assert len(writes) == 2 and Image.open(path).tobytes() == b.tobytes()
    b.save(path)                                    # another screen mode wrote it
    os.utime(path, (1, 1))
    d._save_web_frame(b)
    assert len(writes) == 3
    d._web_frame_at -= 60                           # unchanged for a while: new time only
    os.utime(path, ns=(5, d._web_frame_mtime))
    before = os.stat(path).st_ctime_ns
    d._save_web_frame(b)
    assert len(writes) == 3 and os.stat(path).st_ctime_ns > before
    assert os.listdir(tmp_path) == ['screen.png']


def test_process_check_matches_part_of_the_name():
    display = pytest.importorskip('display')
    with open('/proc/self/comm') as f:
        me = f.read().strip()
    assert display._process_running(me[:4])
    assert not display._process_running('no-such-process-name')


def test_the_access_point_is_noticed_when_the_network_changes(monkeypatch):
    display = pytest.importorskip('display')
    d = display.Display.__new__(display.Display)
    looked, up, gen = [], [False], [1]
    monkeypatch.setattr(display, '_process_running', lambda name: looked.append(name) or up[0])
    monkeypatch.setattr(display.netquery, 'generation', lambda: gen[0])
    assert [d._hostapd_running() for _ in range(5)] == [False] * 5 and len(looked) == 1
    up[0], gen[0] = True, 2                          # hostapd starts: its link changes
    assert d._hostapd_running() is True and len(looked) == 2
    d._hostapd_seen = (2, d._hostapd_seen[1] - 21, False)
    assert d._hostapd_running() is True and len(looked) == 3
