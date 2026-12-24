"""Tests for host lock-key feedback in the DuckyScript executor.

Covers parsing and dry-run of WAIT_FOR_* lock waits plus
SAVE/RESTORE_HOST_KEYBOARD_LOCK_STATE, the $_*LOCK* internal variables, and
real execution against PTY/socket fakes that emulate a host's LED output
reports. No HID hardware is touched.
"""

import os
import pty
import socket
import sys
import tempfile
import threading
import time
import tty
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "python"),
             os.path.join(HERE, "..")):
    if os.path.exists(os.path.join(cand, "rubber_ducky.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

import rubber_ducky as rd  # noqa: E402


WAIT_COMMANDS = (
    'WAIT_FOR_CAPS_ON', 'WAIT_FOR_CAPS_OFF', 'WAIT_FOR_CAPS_CHANGE',
    'WAIT_FOR_NUM_ON', 'WAIT_FOR_NUM_OFF', 'WAIT_FOR_NUM_CHANGE',
    'WAIT_FOR_SCROLL_ON', 'WAIT_FOR_SCROLL_OFF', 'WAIT_FOR_SCROLL_CHANGE',
)


class FakeFd:
    def __init__(self, fd):
        self.fd = fd

    def fileno(self):
        return self.fd


def _state(timeout=0.5):
    return {'executed': 0, 'start': time.time(), 'timeout': timeout,
            'depth': 0, 'iterations': 0}


class LockParseTests(unittest.TestCase):
    def test_wait_for_commands_parse_and_dry_run(self):
        for command in WAIT_COMMANDS:
            duck = rd.RubberDuckyScript()
            self.assertTrue(duck.parse_ducky_format(command), command)
            self.assertEqual(duck.errors, [], command)
            self.assertEqual(duck.commands[0]['type'], 'wait_lock')
            self.assertIn('Wait for', duck.get_preview())

            res = rd.check_script_source(
                f"STRINGLN before\n{command}\nSTRINGLN after\n")
            self.assertTrue(res['success'], (command, res))
            self.assertEqual(res['errors'], [], command)
            sim = res['simulation']
            self.assertIn('before', sim['typed_text'])
            self.assertIn('after', sim['typed_text'])
            waits = [e for e in sim['events'] if e['type'] == 'wait_lock']
            self.assertEqual(len(waits), 1, command)
            self.assertLess(sim['estimated_seconds'], 2)

    def test_save_and_restore_parse_without_warning(self):
        duck = rd.RubberDuckyScript()
        ok = duck.parse_ducky_format(
            "SAVE_HOST_KEYBOARD_LOCK_STATE\n"
            "RESTORE_HOST_KEYBOARD_LOCK_STATE\n")
        self.assertTrue(ok)
        self.assertEqual(duck.errors, [])
        self.assertEqual(duck.warnings, [])
        self.assertEqual([c['type'] for c in duck.commands],
                         ['save_lock', 'restore_lock'])
        preview = duck.get_preview()
        self.assertIn('Save host lock-key state', preview)
        self.assertIn('Restore host lock-key state', preview)
        sim = duck.simulate()
        self.assertTrue(sim['success'], sim)
        self.assertEqual([e['type'] for e in sim['events']],
                         ['save_lock', 'restore_lock'])

    def test_button_and_exfil_still_rejected(self):
        for command in ('WAIT_FOR_BUTTON_PRESS', 'EXFIL'):
            duck = rd.RubberDuckyScript()
            self.assertFalse(duck.parse_ducky_format(command))
            self.assertIn('not supported', duck.errors[0])

    def test_compat_marks_lock_key_payload_ok(self):
        with tempfile.TemporaryDirectory() as td:
            path = rd.Path(td) / 'payload.txt'
            path.write_text(
                "STRINGLN press caps lock\n"
                "WAIT_FOR_CAPS_CHANGE\n"
                "STRINGLN done\n", encoding='utf-8')
            info = rd._hak5_compat(path)
        self.assertEqual(info['compat'], 'ok', info)
        self.assertEqual(info['error_count'], 0)
        self.assertEqual(info['first_error'], '')


class LockVariableTests(unittest.TestCase):
    def test_defaults_are_off(self):
        duck = rd.RubberDuckyScript()
        for name in ('$_CAPSLOCK_ON', '$_NUMLOCK_ON', '$_SCROLLLOCK_ON',
                     '$_SAVED_CAPSLOCK_ON', '$_SAVED_NUMLOCK_ON',
                     '$_SAVED_SCROLLLOCK_ON', '$_RECEIVED_HOST_LOCK_LED_REPLY'):
            self.assertEqual(duck._internal(name), 0, name)

    def test_current_and_saved_bits_are_distinct(self):
        duck = rd.RubberDuckyScript()
        duck._dry_run = True  # do not poll a device
        duck._lock_state = rd.LED_CAPSLOCK | rd.LED_NUMLOCK
        duck._saved_lock_state = rd.LED_NUMLOCK | rd.LED_SCROLLLOCK
        duck._received_led_reply = True
        self.assertEqual(duck._internal('$_CAPSLOCK_ON'), 1)
        self.assertEqual(duck._internal('$_NUMLOCK_ON'), 1)
        self.assertEqual(duck._internal('$_SCROLLLOCK_ON'), 0)
        self.assertEqual(duck._internal('$_SAVED_CAPSLOCK_ON'), 0)
        self.assertEqual(duck._internal('$_SAVED_NUMLOCK_ON'), 1)
        self.assertEqual(duck._internal('$_SAVED_SCROLLLOCK_ON'), 1)
        self.assertEqual(duck._internal('$_RECEIVED_HOST_LOCK_LED_REPLY'), 1)

    def test_conditional_uses_lock_variable_in_dry_run(self):
        res = rd.check_script_source(
            "IF ($_CAPSLOCK_ON)\nSTRINGLN ON\nELSE\nSTRINGLN OFF\nEND_IF\n")
        self.assertTrue(res['success'], res)
        self.assertEqual(res['simulation']['typed_text'], 'OFF')


class LockRuntimeTests(unittest.TestCase):
    def _duck_with_socket(self):
        pi_end, host_end = socket.socketpair()
        self.addCleanup(pi_end.close)
        self.addCleanup(host_end.close)
        duck = rd.RubberDuckyScript()
        duck._dry_run = False
        duck._fh = FakeFd(pi_end.fileno())
        return duck, pi_end, host_end

    def test_wait_for_on_ignores_off_until_on_report(self):
        duck, pi_end, host_end = self._duck_with_socket()

        def host():
            time.sleep(0.03)
            host_end.sendall(bytes([0]))
            time.sleep(0.05)
            host_end.sendall(bytes([rd.LED_CAPSLOCK]))

        thread = threading.Thread(target=host, daemon=True)
        thread.start()
        start = time.time()
        duck._wait_for_lock(duck._fh, 'caps', 'on', _state(1.0))
        elapsed = time.time() - start
        thread.join(timeout=1)
        self.assertTrue(duck._received_led_reply)
        self.assertEqual(duck._lock_state & rd.LED_CAPSLOCK, rd.LED_CAPSLOCK)
        self.assertGreaterEqual(elapsed, 0.05)
        self.assertLess(elapsed, 0.8)

    def test_wait_for_off_returns_immediately_when_already_off(self):
        duck = rd.RubberDuckyScript()
        duck._dry_run = False
        duck._lock_state = rd.LED_NUMLOCK  # caps bit clear
        duck._fh = None
        start = time.time()
        duck._wait_for_lock(object(), 'caps', 'off', _state(0.2))
        self.assertLess(time.time() - start, 0.05)

    def test_wait_for_change_ignores_repeated_state_then_toggles(self):
        duck, pi_end, host_end = self._duck_with_socket()
        host_end.sendall(bytes([0]))  # baseline: caps off
        time.sleep(0.02)

        def host():
            time.sleep(0.03)
            host_end.sendall(bytes([0]))  # duplicate report: not a change
            time.sleep(0.06)
            host_end.sendall(bytes([rd.LED_CAPSLOCK]))

        thread = threading.Thread(target=host, daemon=True)
        thread.start()
        start = time.time()
        duck._wait_for_lock(duck._fh, 'caps', 'change', _state(1.0))
        elapsed = time.time() - start
        thread.join(timeout=1)
        self.assertEqual(duck._lock_state & rd.LED_CAPSLOCK, rd.LED_CAPSLOCK)
        self.assertGreaterEqual(elapsed, 0.07)
        self.assertLess(elapsed, 0.8)

    def test_wait_for_change_unknown_baseline_uses_first_report(self):
        duck, pi_end, host_end = self._duck_with_socket()

        def host():
            time.sleep(0.03)
            host_end.sendall(bytes([0]))                 # establishes baseline
            time.sleep(0.04)
            host_end.sendall(bytes([rd.LED_NUMLOCK]))    # caps still off

        thread = threading.Thread(target=host, daemon=True)
        thread.start()
        with self.assertRaises(rd._TimeoutSignal):
            duck._wait_for_lock(duck._fh, 'caps', 'change', _state(0.25))
        thread.join(timeout=1)

    def test_wait_timeout(self):
        duck, pi_end, host_end = self._duck_with_socket()
        start = time.time()
        with self.assertRaises(rd._TimeoutSignal):
            duck._wait_for_lock(duck._fh, 'scroll', 'on', _state(0.15))
        self.assertLess(time.time() - start, 0.8)

    def test_save_and_restore_toggle_only_difference(self):
        duck = rd.RubberDuckyScript()
        duck._dry_run = True  # avoid polling; _send_key is recorded instead
        duck._lock_state = rd.LED_CAPSLOCK
        duck._save_lock_state()
        self.assertEqual(duck._saved_lock_state, rd.LED_CAPSLOCK)
        duck._lock_state = None
        duck._save_lock_state()
        self.assertEqual(duck._saved_lock_state, 0)

        sent = []
        duck._send_key = lambda _fh, key: sent.append(key)
        duck._lock_state = rd.LED_CAPSLOCK | rd.LED_SCROLLLOCK
        duck._saved_lock_state = rd.LED_NUMLOCK
        duck._restore_lock_state(None)
        self.assertEqual(sent, ['CAPSLOCK', 'NUMLOCK', 'SCROLLLOCK'])
        self.assertEqual(duck._lock_state, rd.LED_NUMLOCK)
        sent.clear()
        duck._restore_lock_state(None)
        self.assertEqual(sent, [])
        duck._saved_lock_state = None
        duck._lock_state = rd.LED_CAPSLOCK
        duck._restore_lock_state(None)
        self.assertEqual(sent, [])


class ExecuteOnDeviceLockTests(unittest.TestCase):
    def _open_pty(self):
        master, slave = pty.openpty()
        tty.setraw(master)
        tty.setraw(slave)
        self.addCleanup(os.close, slave)
        self.addCleanup(os.close, master)
        return master, os.ttyname(slave)

    def test_execute_waits_for_host_toggle_and_saves_baseline(self):
        master, path = self._open_pty()
        # Host's initial LED state: caps lock already on.
        os.write(master, bytes([rd.LED_CAPSLOCK]))
        time.sleep(0.05)

        def host():
            time.sleep(0.25)
            try:
                os.write(master, bytes([0]))  # caps toggled off
            except OSError:
                pass

        thread = threading.Thread(target=host, daemon=True)
        thread.start()
        duck = rd.RubberDuckyScript()
        self.assertTrue(duck.parse_ducky_format(
            "STRINGLN before\nWAIT_FOR_CAPS_CHANGE\nSTRINGLN after\n"))
        result = duck.execute_on_device(path, timeout=2)
        thread.join(timeout=1)
        self.assertTrue(result['success'], result)
        self.assertEqual(result['executed'], 5)
        self.assertTrue(duck._received_led_reply)
        self.assertEqual(duck._lock_state, 0)
        # The baseline reported at open was remembered as the saved state.
        self.assertEqual(duck._saved_lock_state, rd.LED_CAPSLOCK)

    def test_execute_times_out_waiting_for_silent_host(self):
        _master, path = self._open_pty()
        duck = rd.RubberDuckyScript()
        self.assertTrue(duck.parse_ducky_format(
            "STRINGLN before\nWAIT_FOR_CAPS_ON\n"))
        start = time.time()
        # Long enough for STRINGLN + ENTER, so only the WAIT consumes the rest.
        result = duck.execute_on_device(path, timeout=0.7)
        self.assertFalse(result['success'])
        self.assertIn('Timeout', result['error'])
        # The STRINGLN and its Enter completed; the WAIT command never completed.
        self.assertEqual(result['executed'], 2)
        self.assertLess(time.time() - start, 1.5)


if __name__ == '__main__':
    unittest.main()
