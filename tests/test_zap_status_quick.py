"""The ZAP status page must not wait when nothing listens on ZAP's port."""
import os
import http.server
import socket
import threading
from types import SimpleNamespace

import pytest

os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
avs = pytest.importorskip('advanced_vuln_scanner')


def scanner(port):
    s = object.__new__(avs.AdvancedVulnScanner)
    s._zap_base_url, s._zap_api_key, s._zap_port = f'http://127.0.0.1:{port}', 'k', port
    return s


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def test_refused_is_answered_at_once_for_the_page_only(monkeypatch):
    naps = []
    monkeypatch.setattr(avs, 'time', SimpleNamespace(sleep=naps.append))    # this module's only
    s = scanner(free_port())
    assert s._is_zap_running(wait_if_refused=False) is False and naps == []
    assert s._is_zap_running() is False and naps == [2]     # scans keep their second try


def test_a_running_zap_is_still_found():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_a):
            pass
    server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert scanner(server.server_port)._is_zap_running(wait_if_refused=False) is True
    finally:
        server.shutdown()
        server.server_close()
