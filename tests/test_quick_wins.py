"""Page compression, plain service logging, log rotation, the csv live-status
counts and update_stats' dropped query."""
import gzip
import io
import logging
import os
import re
import sys
import uuid

import pytest

import logger as logger_mod
import nmap_logger
import webapp_modern
from actions.scanning import NetworkScanner
from shared import SharedData

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GZ = {'Accept-Encoding': 'gzip, br'}


def _get(name, headers=None, method='GET'):
    with webapp_modern.app.test_request_context('/' + name, headers=headers or {}, method=method):
        resp = webapp_modern._send_web(name)
        resp.direct_passthrough = False
        return resp, resp.get_data()


@pytest.mark.parametrize('name', ['index_modern.html', 'scripts/ragnar_modern.js', 'css/tailwind.css'])
def test_same_bytes_and_type_when_compressed(name):
    raw = open(os.path.join(ROOT, 'web', name), 'rb').read()
    plain, plain_body = _get(name)
    small, small_body = _get(name, GZ)
    assert plain_body == raw and 'Content-Encoding' not in plain.headers
    assert small.headers['Content-Encoding'] == 'gzip' and gzip.decompress(small_body) == raw
    assert len(small_body) < len(raw) / 3
    assert small.content_type == plain.content_type
    assert small.headers['Vary'] == 'Accept-Encoding'


def test_every_script_and_style_the_page_asks_for_arrives_compressed():
    page = open(os.path.join(ROOT, 'web', 'index_modern.html'), encoding='utf-8').read()
    urls = sorted(set(re.findall(r'(?:src|href)="(/[^"]+\.(?:js|css))(?:\?[^"]*)?"', page)))
    assert '/web/scripts/ragnar_modern.js' in urls and len(urls) > 10
    client, sent, full = webapp_modern.app.test_client(), 0, 0
    for url in urls:
        small, plain = client.get(url, headers=GZ), client.get(url)
        assert small.status_code == plain.status_code == 200, url
        body = small.get_data()
        if small.headers.get('Content-Encoding') == 'gzip':
            body = gzip.decompress(body)
        else:
            assert len(body) < 1024, url
        assert body == plain.get_data() and small.content_type == plain.content_type, url
        assert small.headers.get('Content-Security-Policy') == plain.headers.get('Content-Security-Policy')
        sent, full = sent + len(small.get_data()), full + len(body)
    assert sent < full / 3


def test_unchanged_file_is_304_and_changed_file_is_resent(tmp_path, monkeypatch):
    web = tmp_path / 'web'
    web.mkdir()
    (web / 'a.js').write_text('a' * 5000)
    monkeypatch.setattr(webapp_modern.app, 'root_path', str(tmp_path))
    first, _ = _get('a.js', GZ)
    tag = dict(GZ, **{'If-None-Match': first.headers['ETag']})
    assert _get('a.js', tag)[0].status_code == 304
    (web / 'a.js').write_text('b' * 6000)
    again, body = _get('a.js', tag)
    assert again.status_code == 200 and gzip.decompress(body) == b'b' * 6000


def test_range_requests_are_left_alone():
    assert 'Content-Encoding' not in _get('scripts/ragnar_modern.js', dict(GZ, Range='bytes=0-9'))[0].headers


@pytest.mark.parametrize('name', ['../shared.py', '../config/shared_config.json', 'no_such.js'])
def test_paths_outside_web_stay_404(name):
    from werkzeug.exceptions import NotFound
    with pytest.raises(NotFound):
        _get(name, GZ)


class _Out(io.StringIO):
    def __init__(self, tty):
        super().__init__()
        self.tty = tty

    def isatty(self):
        return self.tty


def test_service_log_line_is_plain_and_unwrapped(monkeypatch):
    out = _Out(False)
    monkeypatch.setattr(sys, 'stdout', out)
    logger_mod.Logger('t-' + uuid.uuid4().hex, enable_file_logging=False).info('x' * 300 + ' ⚡')
    assert len(out.getvalue().splitlines()) == 1 and ' - INFO - ' in out.getvalue()


def test_terminal_still_gets_rich(monkeypatch):
    rich_logging = pytest.importorskip('rich.logging')
    monkeypatch.setattr(sys, 'stdout', _Out(True))
    lg = logger_mod.Logger('t-' + uuid.uuid4().hex, enable_file_logging=False)
    assert isinstance(lg.logger.handlers[0], rich_logging.RichHandler)


def test_nmap_log_is_rotated(tmp_path):
    before = logging.getLogger('nmap_operations').handlers[:]
    try:
        nl = nmap_logger.NmapLogger(str(tmp_path / 'nmap.log'))
        handler = nl.logger.handlers[0]
        handler.maxBytes = 2000
        for i in range(100):
            nl.log_scan_operation('scan', 'x' * 80)
        assert sorted(os.listdir(tmp_path)) == ['nmap.log', 'nmap.log.1', 'nmap.log.2']
        handler.close()
    finally:
        logging.getLogger('nmap_operations').handlers[:] = before


@pytest.mark.parametrize('text,want', [
    ('MAC Address,IPs,Hostnames,Ports,Alive\n'
     'aa,10.0.0.1,a,22;80;,1\nbb,10.0.0.2,b,443,0\ncc,10.0.0.3,c,,1\nSTANDALONE,,,,0\n', (2, 2, 3)),
    ('MAC Address,IPs,Hostnames,Ports,Alive\naa,10.0.0.1,a,80,1\nbb,10.0.0.2\n', (1, 1, 2)),
    ('MAC Address,IPs,Hostnames,Ports,Alive\n', (0, 0, 0)),
    ('', (0, 0, 0)),
    (None, (0, 0, 0)),
])
def test_live_status_counts(tmp_path, text, want):
    src = tmp_path / 'netkb.csv'
    if text is not None:
        src.write_text(text)
    up = NetworkScanner.LiveStatusUpdater(str(src), str(tmp_path / 'out.csv'))
    up.read_csv()
    up.calculate_open_ports()
    up.calculate_hosts_counts()
    assert (up.total_open_ports, up.alive_hosts_count, up.all_known_hosts_count) == want


def test_update_stats_does_not_query_the_database():
    # It ran COUNT(*) over the whole scan history and ignored the answer.
    assert 'get_stats' not in SharedData.update_stats.__code__.co_names
