"""A stop must not wait for the Wi-Fi monitor's sleep (systemd kills after 5 s)."""
import logging
import os
import subprocess
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault('RAGNAR_HEADLESS', '1')       # never look for a real screen
wifi_manager = pytest.importorskip('wifi_manager')


def test_the_monitor_loop_ends_at_once():
    m = object.__new__(wifi_manager.WiFiManager)
    m._stopping = threading.Event()
    m.logger = logging.getLogger('test')
    m.endless_loop_active = False
    assert m.should_exit is False
    loop = threading.Thread(target=m._endless_loop_monitoring, daemon=True)
    loop.start()
    time.sleep(0.2)
    assert loop.is_alive()
    start = time.monotonic()
    m.should_exit = True
    loop.join(4)
    assert not loop.is_alive() and time.monotonic() - start < 1
    m.should_exit = False
    assert m.should_exit is False


def test_stopping_during_the_wifi_checks_does_not_start_the_access_point():
    m = object.__new__(wifi_manager.WiFiManager)
    m._stopping = threading.Event()
    m._stopping.set()
    m.logger = logging.getLogger('test')
    m.wifi_validation_retries, m.wifi_validation_retry_interval = 5, 10
    m.check_wifi_connection = lambda: False
    done = []
    m.disconnect_wifi = lambda: done.append('disconnect')
    m._endless_loop_start_ap_mode = lambda: done.append('ap')
    m._perform_wifi_validation()
    assert done == []


def test_leaving_runs_the_exit_hooks_and_does_not_wait_for_threads():
    code = ("import atexit, threading, time, lazy_libs\n"
            "atexit.register(lambda: print('hook'))\n"
            "threading.Thread(target=time.sleep, args=(30,)).start()\n"
            "print('bye'); lazy_libs.end_process()")
    start = time.monotonic()
    done = subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, text=True, timeout=20)
    assert done.stdout.split() == ['bye', 'hook'] and done.returncode == 0, done.stderr
    assert time.monotonic() - start < 10
