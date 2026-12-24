"""Tests for host OS probing via HID NumLock LED reflection.

Uses a socketpair as a fake /dev/hidg0: the "host" end watches for the
NUMLOCK press report and answers with LED output reports, exactly like a
Windows/Linux keyboard would. No hardware, no network.
"""

import os
import socket
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "python"), os.path.join(HERE, "..")):
    if os.path.exists(os.path.join(cand, "rubber_ducky.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

import rubber_ducky as rd  # noqa: E402


class FakeHost(threading.Thread):
    """Fake USB host: toggles a virtual NumLock LED on each NUMLOCK press."""

    def __init__(self, sock, respond=True, baseline=0):
        super().__init__(daemon=True)
        self.sock = sock
        self.respond = respond
        self.led = baseline & rd.LED_NUMLOCK
        self.presses = 0

    def run(self):
        self.sock.settimeout(3)
        buf = b""
        try:
            while True:
                chunk = self.sock.recv(64)
                if not chunk:
                    return
                buf += chunk
                while len(buf) >= 8:
                    report, buf = buf[:8], buf[8:]
                    if report[2] == rd.HID_KEYCODES['NUMLOCK']:
                        self.presses += 1
                        if self.respond:
                            self.led ^= rd.LED_NUMLOCK
                            self.sock.sendall(rd._led_report_bytes(self.led))
        except (OSError, socket.timeout):
            return


class ProbeTest(unittest.TestCase):
    def _run_probe(self, respond=True, baseline=0):
        pi_end, host_end = socket.socketpair()
        host = FakeHost(host_end, respond=respond, baseline=baseline)
        host.start()
        try:
            result = rd.probe_lock_keys(pi_end.fileno(), timeout=0.4, settle=0.02)
        finally:
            host.join(timeout=3)
            pi_end.close()
            host_end.close()
        result['_host_presses'] = host.presses
        return result

    def test_windows_linux_host_reflects_toggle_and_restores(self):
        result = self._run_probe(respond=True, baseline=0)
        self.assertTrue(result['success'])
        self.assertTrue(result['responded'])
        self.assertTrue(result['toggled'])
        self.assertEqual(result['os'], 'windows_or_linux')
        self.assertFalse(result['likely_macos'])
        # press + restore press, back at the baseline LED state
        self.assertEqual(result['_host_presses'], 2)
        self.assertEqual(result['reports'], [rd.LED_NUMLOCK, 0])

    def test_baseline_on_host_also_toggles_back(self):
        result = self._run_probe(respond=True, baseline=rd.LED_NUMLOCK)
        self.assertEqual(result['os'], 'windows_or_linux')
        self.assertEqual(result['reports'], [0, rd.LED_NUMLOCK])

    def test_silent_host_is_unknown_likely_macos(self):
        result = self._run_probe(respond=False)
        self.assertTrue(result['success'])
        self.assertFalse(result['responded'])
        self.assertEqual(result['os'], 'unknown')
        self.assertTrue(result['likely_macos'])
        self.assertEqual(result['_host_presses'], 2)  # probe + restore still sent


class ClassifyTest(unittest.TestCase):
    def test_classification_matrix(self):
        cases = [
            ([0x01, 0x00], 'windows_or_linux', False, True),
            ([0x00], 'unknown', False, False),          # responded, no toggle
            ([], 'unknown', True, False),               # silent -> likely macOS
            ([0x02, 0x03], 'windows_or_linux', False, True),  # caps bit set too
        ]
        for reports, os_expected, macos, toggled in cases:
            got = rd._classify_led_reports(reports)
            self.assertEqual(got['os'], os_expected, reports)
            self.assertEqual(got['likely_macos'], macos, reports)
            self.assertEqual(got['toggled'], toggled, reports)
            self.assertTrue(got['evidence'])

    def test_missing_device_reports_failure_not_exception(self):
        result = rd.detect_host_os('/nonexistent/hidg-test-node')
        self.assertFalse(result['success'])
        self.assertEqual(result['os'], 'unknown')
        self.assertIn('not found', result['error'])


class ExecutorOpenMode(unittest.TestCase):
    def test_executor_opens_gadget_read_write(self):
        with open(rd.__file__, encoding='utf-8') as fh:
            src = fh.read()
        self.assertIn("open(device_path, 'r+b', buffering=0)", src)


if __name__ == '__main__':
    unittest.main()
