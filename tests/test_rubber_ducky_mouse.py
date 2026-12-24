"""Tests for Rubber Ducky mouse HID support and HOLD/RELEASE compatibility.

Pins:
- Mouse commands parse, preview and dry-run with bounded delta/scroll values.
- Mouse reports are 4-byte boot-mouse reports written to the companion mouse
  gadget node, never to the keyboard node.
- HOLD/RELEASE keep DuckyScript's keyboard arrow meaning for bare LEFT/RIGHT;
  explicit MOUSE_LEFT / MOUSE_RIGHT / MOUSE_MIDDLE (and LMB/RMB/MMB) hold and
  release mouse buttons.
- Missing mouse hardware and unbounded movement fail loudly.
- Held mouse buttons are released when the payload ends.
- STRINGLN blocks emit ENTER for blank lines (each line ends with Enter).
"""

import os
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "python"),
             os.path.join(HERE, "..")):
    if os.path.exists(os.path.join(cand, "rubber_ducky.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

import rubber_ducky as rd  # noqa: E402


def parse(script):
    duck = rd.RubberDuckyScript()
    ok = duck.parse_ducky_format(textwrap.dedent(script).lstrip("\n"))
    return duck, ok


def execute(script, keyboard_path, mouse_path=None):
    """Parse and execute on temporary files, patching time.sleep."""
    duck, ok = parse(script)
    if not ok:
        return duck, {'success': False, 'error': '; '.join(duck.errors)}
    env = {'RAGNAR_HID_MOUSE_DEVICE': mouse_path} if mouse_path else {}
    with mock.patch.dict(os.environ, env, clear=False), \
            mock.patch.object(rd.time, 'sleep'):
        if not mouse_path:
            # Deterministic: tests without a mouse node must not discover a
            # real /dev/hidg1 on a developer machine.
            with mock.patch.object(rd.RubberDuckyScript, '_resolve_mouse_device',
                                   lambda self, _kd: None):
                result = duck.execute_on_device(keyboard_path, timeout=5)
        else:
            result = duck.execute_on_device(keyboard_path, timeout=5)
    return duck, result


def reports(path, size=4):
    with open(path, 'rb') as fh:
        data = fh.read()
    assert len(data) % size == 0, (path, data)
    return [data[i:i + size] for i in range(0, len(data), size)]


def keyboard_reports(path):
    return reports(path, size=8)


class MouseParseAndPreviewTests(unittest.TestCase):
    def test_mouse_commands_parse(self):
        duck, ok = parse("""
            MOUSE_MOVE 10 -5
            MOUSE_SCROLL -3
            MOUSE_CLICK RIGHT
            MOUSE_CLICK LMB
            MOUSE_PRESS MIDDLE
            MOUSE_RELEASE MIDDLE
        """)
        self.assertTrue(ok, duck.errors)
        self.assertEqual([c['type'] for c in duck.commands], [
            'mouse_move', 'mouse_scroll', 'mouse_click', 'mouse_click',
            'mouse_button', 'mouse_button',
        ])
        self.assertEqual(duck.commands[2]['button'], 'RIGHT')
        self.assertEqual(duck.commands[3]['button'], 'LEFT')
        self.assertEqual(duck.commands[4]['button'], 'MIDDLE')
        self.assertTrue(duck.commands[4]['down'])
        self.assertFalse(duck.commands[5]['down'])

    def test_preview_describes_mouse_actions(self):
        duck, ok = parse("""
            MOUSE_MOVE 10 20
            MOUSE_SCROLL 3
            MOUSE_CLICK LEFT
            MOUSE_PRESS RIGHT
        """)
        self.assertTrue(ok, duck.errors)
        preview = duck.get_preview()
        self.assertIn('Mouse move: 10, 20', preview)
        self.assertIn('Mouse scroll: 3', preview)
        self.assertIn('Mouse click: LEFT', preview)
        self.assertIn('Mouse press: RIGHT', preview)

    def test_mouse_commands_dry_run(self):
        res = rd.check_script_source(
            "MOUSE_MOVE 5 6\nMOUSE_CLICK LEFT\nMOUSE_SCROLL -2\n"
            "MOUSE_PRESS RIGHT\nMOUSE_RELEASE RIGHT\n")
        self.assertTrue(res['success'], res)
        self.assertEqual(res['errors'], [])
        types = [e['type'] for e in res['simulation']['events']]
        self.assertEqual(types, ['mouse_move', 'mouse_click', 'mouse_scroll',
                                 'mouse_button', 'mouse_button'])
        self.assertEqual(res['simulation']['typed_text'], '')

    def test_check_summary_separates_keyboard_and_mouse(self):
        res = rd.check_script_source(
            "STRING hi\nENTER\nMOUSE_MOVE 5 6\nMOUSE_CLICK LEFT\n"
            "MOUSE_SCROLL -2\n")
        self.assertTrue(res['success'], res)
        self.assertTrue(res['uses_mouse'])
        summary = res['summary']
        self.assertTrue(summary['uses_mouse'])
        self.assertTrue(summary['uses_keyboard'])
        self.assertEqual(summary['typed_chars'], 2)
        self.assertEqual(summary['mouse_events'], 3)
        self.assertEqual(summary['mouse_moves'], 1)
        self.assertEqual(summary['mouse_clicks'], 1)
        self.assertEqual(summary['mouse_scrolls'], 1)
        self.assertEqual(summary['mouse_buttons'], 0)
        # One merged `string` event for "hi" + one `key` event for ENTER.
        self.assertEqual(summary['keyboard_events'], 2)
        self.assertEqual(summary['keyboard_keys'], 1)

    def test_check_keyboard_only_summary_does_not_require_mouse(self):
        res = rd.check_script_source("STRING hello\nENTER\n")
        self.assertTrue(res['success'], res)
        self.assertFalse(res['uses_mouse'])
        self.assertFalse(res['summary']['uses_mouse'])
        self.assertEqual(res['summary']['mouse_events'], 0)
        self.assertEqual(res['summary']['typed_chars'], 5)
        self.assertTrue(res['summary']['uses_keyboard'])

    def test_mouse_expressions_parse(self):
        res = rd.check_script_source(
            "VAR $X = 4\nMOUSE_MOVE ($X + 1) (-$X)\n")
        self.assertTrue(res['success'], res)
        move = res['simulation']['events'][0]
        self.assertEqual((move['x'], move['y']), (5, -4))

    def test_malformed_mouse_commands_fail_loudly(self):
        cases = {
            "MOUSE_MOVE 10": 'requires x and y',
            "MOUSE_SCROLL": 'requires an amount',
            "MOUSE_CLICK BOGUS": 'unknown mouse button',
            "MOUSE_PRESS SIDEWAYS": 'unknown mouse button',
        }
        for source, expected in cases.items():
            duck, ok = parse(source)
            self.assertFalse(ok, source)
            self.assertTrue(any(expected in e for e in duck.errors),
                            (source, duck.errors))

    def test_unsupported_hardware_commands_fail_loudly(self):
        for command in ('WAIT_FOR_BUTTON_PRESS', 'EXFIL', 'SAVE_ATTACKMODE',
                        'RESTORE_ATTACKMODE', 'HIDE_PAYLOAD',
                        'RESTORE_PAYLOAD', 'RESET'):
            duck, ok = parse(command)
            self.assertFalse(ok, command)
            self.assertIn('not supported', duck.errors[0], command)


class StringLnBlockTests(unittest.TestCase):
    def test_blank_line_in_stringln_block_still_emits_enter(self):
        duck, ok = parse("""
            STRINGLN_BLOCK
            echo one

            echo two
            END_STRINGLN
        """)
        self.assertTrue(ok, duck.errors)
        self.assertEqual(duck.commands, [
            {'type': 'string', 'text': 'echo one'},
            {'type': 'key', 'key': 'ENTER'},
            {'type': 'key', 'key': 'ENTER'},
            {'type': 'string', 'text': 'echo two'},
            {'type': 'key', 'key': 'ENTER'},
        ])
        events = duck.simulate()['events']
        self.assertEqual(sum(1 for e in events
                             if e['type'] == 'key' and e['key'] == 'ENTER'), 3)

    def test_blank_line_in_string_block_is_ignored(self):
        duck, ok = parse("""
            STRING_BLOCK
            first

            second
            END_STRING
        """)
        self.assertTrue(ok, duck.errors)
        self.assertEqual([c.get('text', c.get('key')) for c in duck.commands],
                         ['first', 'second'])


class MouseExecutionTests(unittest.TestCase):
    def setUp(self):
        td1 = tempfile.NamedTemporaryFile(delete=False)
        td2 = tempfile.NamedTemporaryFile(delete=False)
        td1.close()
        td2.close()
        self.addCleanup(lambda: os.unlink(td1.name))
        self.addCleanup(lambda: os.unlink(td2.name))
        self.keyboard = td1.name
        self.mouse = td2.name

    def test_mouse_reports_go_to_mouse_node_not_keyboard(self):
        duck, result = execute("""
            MOUSE_MOVE 10 -5
            MOUSE_CLICK RIGHT
            MOUSE_SCROLL -3
            MOUSE_PRESS LEFT
            MOUSE_RELEASE LEFT
        """, self.keyboard, self.mouse)
        self.assertTrue(result['success'], result)
        self.assertEqual(reports(self.keyboard), [])
        self.assertEqual(reports(self.mouse), [
            bytes([0x00, 0x0A, 0xFB, 0x00]),   # move +10, -5
            bytes([0x02, 0x00, 0x00, 0x00]),   # right click down
            bytes([0x00, 0x00, 0x00, 0x00]),   # right click up
            bytes([0x00, 0x00, 0x00, 0xFD]),   # scroll -3
            bytes([0x01, 0x00, 0x00, 0x00]),   # left press
            bytes([0x00, 0x00, 0x00, 0x00]),   # left release
        ])

    def test_large_move_and_scroll_are_chunked(self):
        _duck, result = execute("MOUSE_MOVE 300 0\nMOUSE_SCROLL 300\n",
                                self.keyboard, self.mouse)
        self.assertTrue(result['success'], result)
        self.assertEqual(reports(self.mouse), [
            bytes([0x00, 0x7F, 0x00, 0x00]),
            bytes([0x00, 0x7F, 0x00, 0x00]),
            bytes([0x00, 0x2E, 0x00, 0x00]),
            bytes([0x00, 0x00, 0x00, 0x7F]),
            bytes([0x00, 0x00, 0x00, 0x7F]),
            bytes([0x00, 0x00, 0x00, 0x2E]),
        ])

    def test_hold_and_release_bare_left_is_keyboard_arrow(self):
        duck, result = execute("HOLD LEFT\nRELEASE LEFT\n",
                               self.keyboard, self.mouse)
        self.assertTrue(result['success'], result)
        kb = keyboard_reports(self.keyboard)
        self.assertEqual(len(kb), 2)
        # Boot keyboard report: [mods, 0, key1..key6]; LEFT arrow = 0x50.
        self.assertEqual(kb[0][2], rd.HID_KEYCODES['LEFT'])
        self.assertEqual(kb[1], bytes(8))
        self.assertEqual(reports(self.mouse), [])
        self.assertEqual(duck._held_mouse, 0)

    def test_hold_and_release_explicit_mouse_button(self):
        for token, bit in (('MOUSE_LEFT', 0x01), ('LMB', 0x01),
                           ('MOUSE_RIGHT', 0x02), ('RMB', 0x02),
                           ('MOUSE_MIDDLE', 0x04), ('MMB', 0x04)):
            open(self.mouse, 'wb').close()
            open(self.keyboard, 'wb').close()
            duck, result = execute(f"HOLD {token}\nRELEASE {token}\n",
                                   self.keyboard, self.mouse)
            self.assertTrue(result['success'], (token, result))
            self.assertEqual(reports(self.mouse), [
                bytes([bit, 0, 0, 0]), bytes([0, 0, 0, 0]),
            ], token)
            self.assertEqual(reports(self.keyboard), [], token)

    def test_held_mouse_button_is_released_at_payload_end(self):
        duck, result = execute("MOUSE_PRESS LEFT\n", self.keyboard, self.mouse)
        self.assertTrue(result['success'], result)
        self.assertEqual(reports(self.mouse), [
            bytes([0x01, 0, 0, 0]),
            bytes([0x00, 0, 0, 0]),   # _close_mouse release
        ])
        self.assertEqual(duck._held_mouse, 0)

    def test_missing_mouse_gadget_fails_loudly(self):
        duck, result = execute("MOUSE_CLICK LEFT\n", self.keyboard, None)
        self.assertFalse(result['success'])
        self.assertIn('mouse HID gadget', result['error'])

    def test_missing_configured_mouse_path_fails_loudly(self):
        duck, result = execute("MOUSE_CLICK LEFT\n", self.keyboard,
                               os.path.join(os.path.dirname(self.mouse),
                                            'does-not-exist-hidg1'))
        self.assertFalse(result['success'])
        self.assertIn('mouse HID gadget', result['error'])

    def test_unbounded_mouse_move_and_scroll_fail_loudly(self):
        for source, expected in (
                ("MOUSE_MOVE 100001 0\n", 'MOUSE_MOVE exceeds'),
                ("MOUSE_SCROLL -100001\n", 'MOUSE_SCROLL exceeds')):
            open(self.mouse, 'wb').close()
            duck, result = execute(source, self.keyboard, self.mouse)
            self.assertFalse(result['success'], source)
            self.assertIn(expected, result['error'])
            # Nothing should have been emitted for an over-limit command.
            self.assertEqual(reports(self.mouse), [])

    def test_close_mouse_releases_anything_still_held(self):
        duck = rd.RubberDuckyScript()
        written = []

        class FakeMouse:
            closed = False

            def write(self, data):
                written.append(bytes(data))

            def close(self):
                self.closed = True

        fh = FakeMouse()
        duck._mouse_fh = fh
        duck._held_mouse = 0x01 | 0x04
        duck._close_mouse()
        self.assertEqual(written, [bytes([0, 0, 0, 0])])
        self.assertTrue(fh.closed)
        self.assertEqual(duck._held_mouse, 0)
        self.assertIsNone(duck._mouse_fh)


if __name__ == '__main__':
    unittest.main()
