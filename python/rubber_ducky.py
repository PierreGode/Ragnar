#!/usr/bin/env python3
"""
Rubber Ducky Script Parser and HID Executor
Supports both official .ducky syntax and plain text instructions

WARNING: This module contains tools for hardware-level input emulation.
Only use on systems you own or have explicit permission to test.
"""

import os
import re
import json
import time
import logging
from typing import List, Dict, Optional, Tuple
from pathlib import Path

logger = logging.getLogger(__name__)

# HID key mappings (USB keycodes)
HID_KEYCODES = {
    'A': 0x04, 'B': 0x05, 'C': 0x06, 'D': 0x07, 'E': 0x08, 'F': 0x09,
    'G': 0x0A, 'H': 0x0B, 'I': 0x0C, 'J': 0x0D, 'K': 0x0E, 'L': 0x0F,
    'M': 0x10, 'N': 0x11, 'O': 0x12, 'P': 0x13, 'Q': 0x14, 'R': 0x15,
    'S': 0x16, 'T': 0x17, 'U': 0x18, 'V': 0x19, 'W': 0x1A, 'X': 0x1B,
    'Y': 0x1C, 'Z': 0x1D,
    '1': 0x1E, '2': 0x1F, '3': 0x20, '4': 0x21, '5': 0x22,
    '6': 0x23, '7': 0x24, '8': 0x25, '9': 0x26, '0': 0x27,
    'ENTER': 0x28, 'ESCAPE': 0x29, 'BACKSPACE': 0x2A, 'TAB': 0x2B,
    'SPACE': 0x2C, 'MINUS': 0x2D, 'EQUAL': 0x2E, 'LBRACKET': 0x2F,
    'RBRACKET': 0x30, 'BACKSLASH': 0x31, 'SEMICOLON': 0x33, 'QUOTE': 0x34,
    'BACKTICK': 0x35, 'COMMA': 0x36, 'PERIOD': 0x37, 'SLASH': 0x38,
    'F1': 0x3A, 'F2': 0x3B, 'F3': 0x3C, 'F4': 0x3D, 'F5': 0x3E,
    'F6': 0x3F, 'F7': 0x40, 'F8': 0x41, 'F9': 0x42, 'F10': 0x43,
    'F11': 0x44, 'F12': 0x45,
    'UP': 0x52, 'DOWN': 0x51, 'LEFT': 0x50, 'RIGHT': 0x4F,
    'HOME': 0x4A, 'END': 0x4D, 'DELETE': 0x4C, 'INSERT': 0x49,
    'PAGEUP': 0x4B, 'PAGEDOWN': 0x4E, 'CAPSLOCK': 0x39, 'NUMLOCK': 0x53,
    'SCROLLLOCK': 0x47, 'PRINTSCREEN': 0x46, 'PAUSE': 0x48, 'APP': 0x65,
}

# DuckyScript 3.0 key names that are spelled differently from the USB name, or
# that are the same key under a second name. Mapped to the HID_KEYCODES key.
KEY_ALIASES = {
    'ESC': 'ESCAPE',
    'RETURN': 'ENTER',
    'DOWNARROW': 'DOWN',
    'UPARROW': 'UP',
    'LEFTARROW': 'LEFT',
    'RIGHTARROW': 'RIGHT',
    'MENU': 'APP', 'APPLICATION': 'APP', 'CONTEXTMENU': 'APP',
}

# Modifier key mappings
MODIFIERS = {
    'CTRL': 0x01,
    'SHIFT': 0x02,
    'ALT': 0x04,
    'GUI': 0x08,  # Windows/Command key
}

# Characters produced by holding Shift. Each maps to the UNSHIFTED key whose
# keycode is sent together with the Shift modifier (US layout).
SHIFT_CHARS = {
    '!': '1', '@': '2', '#': '3', '$': '4', '%': '5',
    '^': '6', '&': '7', '*': '8', '(': '9', ')': '0',
    '_': '-', '+': '=', '{': '[', '}': ']', '|': '\\',
    ':': ';', '"': "'", '~': '`', '<': ',', '>': '.', '?': '/',
}

# Unshifted punctuation → the HID_KEYCODES name for that physical key.
SYMBOL_KEYS = {
    ' ': 'SPACE', '-': 'MINUS', '=': 'EQUAL', '[': 'LBRACKET',
    ']': 'RBRACKET', '\\': 'BACKSLASH', ';': 'SEMICOLON', "'": 'QUOTE',
    '`': 'BACKTICK', ',': 'COMMA', '.': 'PERIOD', '/': 'SLASH',
}


def resolve_char(char: str) -> Tuple[Optional[int], int]:
    """Map a single printable character to (keycode, modifiers).

    Returns (None, 0) if the character cannot be typed on a US layout.
    Handles letter case and Shift-produced symbols so the keystrokes a host
    receives match the script text (e.g. ``!`` and uppercase letters).
    """
    if char.isalpha():
        keycode = HID_KEYCODES[char.upper()]
        mods = MODIFIERS['SHIFT'] if char.isupper() else 0
        return keycode, mods

    if char.isdigit():
        return HID_KEYCODES[char], 0

    if char in SHIFT_CHARS:
        base = SHIFT_CHARS[char]
        keycode = HID_KEYCODES.get(base)
        if keycode is None:
            keycode = HID_KEYCODES[SYMBOL_KEYS[base]]
        return keycode, MODIFIERS['SHIFT']

    if char in SYMBOL_KEYS:
        return HID_KEYCODES[SYMBOL_KEYS[char]], 0

    return None, 0


def _skip_until(lines: List[str], start: int, terminators: Tuple[str, ...]) -> int:
    """Return the index just past the first terminator line at/after ``start``.

    A missing terminator consumes the rest of the file, which is what the Hak5
    compiler does for an unterminated block: the block extends to EOF.
    """
    i = start
    while i < len(lines):
        head = lines[i].strip().split(None, 1)[0].upper() if lines[i].strip() else ''
        i += 1
        if head in terminators:
            return i
    return i


def _take_until(lines: List[str], start: int,
                terminators: Tuple[str, ...]) -> Tuple[List[str], int]:
    """Like :func:`_skip_until`, but returns the block's lines instead."""
    block: List[str] = []
    i = start
    while i < len(lines):
        stripped = lines[i].strip()
        head = stripped.split(None, 1)[0].upper() if stripped else ''
        i += 1
        if head in terminators:
            return block, i
        block.append(lines[i - 1])
    return block, i


def _substitute_defines(line: str, defines: Dict[str, str]) -> str:
    """Textually expand ``DEFINE`` constants, the way the Hak5 compiler does.

    Longest names are replaced first so ``#FULL-PATH`` is not clipped by a
    shorter ``#FULL``, and matches must sit on word boundaries so a constant
    called ``SET`` cannot rewrite the word ``SETTINGS``.
    """
    for name in sorted(defines, key=len, reverse=True):
        pattern = re.compile(
            r'(?<![A-Za-z0-9_-])' + re.escape(name) + r'(?![A-Za-z0-9_-])')
        line = pattern.sub(lambda _m, v=defines[name]: v, line)
    return line


class RubberDuckyScript:
    """Parser and executor for Rubber Ducky scripts"""
    def __init__(self):
        self.commands = []
        self.errors = []
        # DuckyScript's DEFAULT_DELAY: milliseconds inserted between commands
        # when a payload does not specify its own DELAY after each step.
        self.default_delay = None

    def parse_ducky_format(self, content: str) -> bool:
        """Parse official Rubber Ducky .ducky syntax (1.0 and the 3.0 subset).

        Supports:
        - DELAY <milliseconds>, DEFAULT_DELAY <milliseconds>
        - STRING <text>, STRINGLN <text> (types the text, then ENTER)
        - STRING_BLOCK / STRINGLN_BLOCK ... END_STRING / END_STRINGLN
        - ENTER / SPACE / TAB / arrows / CAPSLOCK / etc.
        - Modifiers: CTRL, SHIFT, ALT, GUI, and hyphenated combos (CTRL-ALT t)
        - REM / leading-# comments, REM_BLOCK ... END_REM
        - DEFINE <name> <value> — substituted textually, `#NAME` form included
        - ATTACKMODE (declares a gadget mode; Ragnar's gadget is fixed → no-op)
        - EXTENSION ... END_EXTENSION (a declaration block, skipped at runtime)
        """
        lines = content.lstrip('\ufeff').splitlines()
        defines = self._collect_defines(lines)

        i = 0
        total = len(lines)
        while i < total:
            line_num = i + 1
            line = lines[i].strip()
            i += 1

            if not line:
                continue

            # Comment lines: a leading '#' or a REM directive. Inline '#' is
            # left intact — it is a legal character inside a STRING payload.
            if line.startswith('#'):
                continue

            if defines:
                line = _substitute_defines(line, defines)

            parts = line.split(None, 1)
            command = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else None

            if command == 'REM':
                continue

            # Block constructs: consume up to the matching terminator line.
            if command in ('REM_BLOCK', 'REM_BLOCK_DOCUMENTATION'):
                i = _skip_until(lines, i, ('END_REM',))
                continue
            if command == 'EXTENSION':
                i = _skip_until(lines, i, ('END_EXTENSION',))
                continue
            if command in ('STRING_BLOCK', 'STRINGLN_BLOCK'):
                terms = ('END_STRINGLN',) if command == 'STRINGLN_BLOCK' else ('END_STRING',)
                block, i = _take_until(lines, i, terms)
                tail = command == 'STRINGLN_BLOCK'
                for bline in block:
                    if defines:
                        bline = _substitute_defines(bline, defines)
                    if bline.strip():
                        self._append_string(bline.rstrip(), line_num)
                    if tail:
                        self.commands.append({'type': 'key', 'key': 'ENTER'})
                continue

            try:
                if command == 'DELAY':
                    if not arg or not arg.strip().isdigit():
                        self.errors.append(f"Line {line_num}: DELAY requires milliseconds")
                        continue
                    self.commands.append({
                        'type': 'delay',
                        'ms': int(arg.strip())
                    })

                elif command in ('DEFAULT_DELAY', 'DEFAULTDELAY'):
                    if not arg or not arg.strip().isdigit():
                        self.errors.append(
                            f"Line {line_num}: DEFAULT_DELAY requires milliseconds")
                        continue
                    self.default_delay = int(arg.strip())

                elif command in ('STRING', 'STRINGLN'):
                    if arg is None:
                        self.errors.append(f"Line {line_num}: {command} requires text")
                        continue
                    self._append_string(arg, line_num)
                    if command == 'STRINGLN':
                        self.commands.append({'type': 'key', 'key': 'ENTER'})

                elif command == 'DEFINE':
                    # Collected in pass 1 and expanded textually; the line
                    # itself emits nothing at runtime.
                    continue

                elif command == 'ATTACKMODE':
                    # Declares USB gadget modes (HID/STORAGE/NETWORK). Ragnar
                    # exposes one fixed composite gadget, so there is nothing to
                    # switch — the payload's keystrokes still run.
                    continue

                elif command == 'ENTER':
                    self.commands.append({'type': 'key', 'key': 'ENTER'})

                elif command == 'SPACE':
                    self.commands.append({'type': 'key', 'key': 'SPACE'})

                elif command == 'TAB':
                    self.commands.append({'type': 'key', 'key': 'TAB'})

                else:
                    self._parse_key_line(command, arg, line_num)

            except Exception as e:
                self.errors.append(f"Line {line_num}: {str(e)}")

        return len(self.errors) == 0

    def _append_string(self, text: str, line_num: int):
        """Append one string-typing command, honouring literal escapes."""
        self.commands.append({'type': 'string', 'text': text})

    def _parse_key_line(self, command: str, arg: Optional[str], line_num: int):
        """Handle a key press line: ``ENTER``, ``GUI r``, ``CTRL-ALT t``, ...

        Modifiers may arrive in the command (``CTRL-ALT``), in the argument
        (``CTRL ALT t``), or both, so the tokens are consumed left to right and
        the first non-modifier is the key.
        """
        mods = 0
        tokens: List[str] = []
        if '-' in command:
            pieces = command.split('-')
            # A hyphenated stack may end in the key itself
            # (``CTRL-ALT-DELETE``, ``GUI-r``), not just modifiers.
            if pieces[0] in MODIFIERS:
                tokens.extend(pieces)
            else:
                tokens.append(command)
        else:
            tokens.append(command)
        if arg:
            tokens.extend(arg.split())

        key = None
        for tok in tokens:
            upper = tok.upper()
            if upper in MODIFIERS:
                mods |= MODIFIERS[upper]
                continue
            key = KEY_ALIASES.get(upper, upper)
            if key not in HID_KEYCODES:
                what = 'command' if tok is tokens[0] else 'key'
                self.errors.append(f"Line {line_num}: Unknown {what} '{upper}'")
                return
            break

        if mods:
            self.commands.append({'type': 'key_with_modifier', 'key': key,
                                  'modifiers': mods})
        else:
            self.commands.append({'type': 'key', 'key': key})

    @staticmethod
    def _collect_defines(lines: List[str]) -> Dict[str, str]:
        """Gather ``DEFINE <name> <value>`` constants, in file order.

        DEFINE lines inside an EXTENSION block belong to that extension's own
        scope, and comment/string blocks contain example text rather than
        executable declarations. All three are skipped so a shared constant
        name cannot leak in.
        """
        defines: Dict[str, str] = {}
        skip_until: Optional[Tuple[str, ...]] = None
        for raw in lines:
            line = raw.strip()
            if skip_until is not None:
                head = line.split(None, 1)[0].upper() if line else ''
                if head in skip_until:
                    skip_until = None
                continue
            if not line or line.startswith('#'):
                continue
            parts = line.split(None, 2)
            cmd = parts[0].upper()
            if cmd == 'EXTENSION':
                skip_until = ('END_EXTENSION',)
                continue
            if cmd in ('REM_BLOCK', 'REM_BLOCK_DOCUMENTATION'):
                skip_until = ('END_REM',)
                continue
            if cmd in ('STRING_BLOCK', 'STRINGLN_BLOCK'):
                skip_until = ('END_STRINGLN',) if cmd == 'STRINGLN_BLOCK' else ('END_STRING',)
                continue
            if cmd != 'DEFINE' or len(parts) < 3:
                continue
            name = parts[1]
            value = parts[2].strip()
            if value.endswith('"') and value.startswith('"') and len(value) >= 2:
                value = value[1:-1]
            defines[name] = value
        return defines

    def parse_text_format(self, content: str) -> bool:
        """Parse plain text instructions

        Format: line-by-line commands like:
        - type: Hello World
        - press: enter
        - wait: 500
        - key: ctrl+c
        """
        lines = content.strip().split('\n')

        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            try:
                if line.lower().startswith('type:'):
                    text = line[5:].strip()
                    self.commands.append({
                        'type': 'string',
                        'text': text
                    })

                elif line.lower().startswith('press:'):
                    key = line[6:].strip().upper()
                    if key in HID_KEYCODES:
                        self.commands.append({'type': 'key', 'key': key})
                    else:
                        self.errors.append(f"Line {line_num}: Unknown key '{key}'")

                elif line.lower().startswith('wait:') or line.lower().startswith('delay:'):
                    ms = int(line.split(':', 1)[1].strip())
                    self.commands.append({'type': 'delay', 'ms': ms})

                elif line.lower().startswith('key:'):
                    key_combo = line[4:].strip()
                    self._parse_key_combo(key_combo)

                else:
                    self.errors.append(f"Line {line_num}: Invalid instruction '{line}'")

            except Exception as e:
                self.errors.append(f"Line {line_num}: {str(e)}")

        return len(self.errors) == 0

    def _parse_key_combo(self, combo: str):
        """Parse key combinations like 'CTRL+C' or 'ALT+F4'"""
        parts = combo.split('+')
        modifiers = 0
        key = None

        for part in parts:
            part = part.upper().strip()
            if part in MODIFIERS:
                modifiers |= MODIFIERS[part]
            elif part in HID_KEYCODES:
                key = part
            else:
                self.errors.append(f"Unknown key or modifier: {part}")

        if key:
            self.commands.append({
                'type': 'key_with_modifier',
                'key': key,
                'modifiers': modifiers
            })

    def get_preview(self) -> str:
        """Generate human-readable preview of the script"""
        preview = []

        for i, cmd in enumerate(self.commands, 1):
            if cmd['type'] == 'delay':
                preview.append(f"{i}. Wait {cmd['ms']}ms")

            elif cmd['type'] == 'string':
                text = cmd['text'][:50]
                if len(cmd['text']) > 50:
                    text += "..."
                preview.append(f"{i}. Type: {text}")

            elif cmd['type'] == 'key':
                preview.append(f"{i}. Press: {cmd['key']}")

            elif cmd['type'] == 'key_with_modifier':
                mods = [k for k, v in MODIFIERS.items() if cmd['modifiers'] & v]
                combo = '+'.join(mods + ([cmd['key']] if cmd.get('key') else []))
                preview.append(f"{i}. Press: {combo}")

        if self.errors:
            preview.append("\n⚠ Parsing Errors:")
            for err in self.errors:
                preview.append(f"  - {err}")

        return "\n".join(preview)

    def execute_on_device(self, device_path: str, timeout: int = 30) -> Dict:
        """Execute script on a USB HID keyboard gadget.

        Args:
            device_path: Path to the HID gadget node (``/dev/hidg0``) that
                emulates a keyboard to the connected host.
            timeout: Max execution time in seconds

        Returns:
            Dict with execution status and result
        """
        if not os.path.exists(device_path):
            return {'success': False, 'error': f"Device not found: {device_path}"}

        executed = 0
        start_time = time.time()

        try:
            # Open the gadget node once and stream every report through it.
            # Re-opening per keystroke would truncate/reset the endpoint; a
            # single unbuffered handle is both correct and faster.
            with open(device_path, 'wb', buffering=0) as fh:
                for cmd in self.commands:
                    if time.time() - start_time > timeout:
                        return {
                            'success': False,
                            'executed': executed,
                            'error': f'Timeout after {executed} commands'
                        }

                    try:
                        if cmd['type'] == 'delay':
                            time.sleep(cmd['ms'] / 1000.0)

                        elif cmd['type'] == 'string':
                            self._send_string(fh, cmd['text'])

                        elif cmd['type'] == 'key':
                            self._send_key(fh, cmd['key'])

                        elif cmd['type'] == 'key_with_modifier':
                            self._send_key_with_modifier(fh, cmd['key'], cmd['modifiers'])

                        executed += 1

                        # DEFAULT_DELAY is the breathing room between commands;
                        # an explicit DELAY already provided its own pause.
                        if self.default_delay and cmd['type'] != 'delay':
                            time.sleep(self.default_delay / 1000.0)

                    except Exception as e:
                        return {
                            'success': False,
                            'executed': executed,
                            'error': f"Command {executed} failed: {str(e)}"
                        }

            return {
                'success': True,
                'executed': executed,
                'total': len(self.commands)
            }

        except Exception as e:
            logger.error(f"Script execution error: {e}")
            return {'success': False, 'executed': executed, 'error': str(e)}

    def _send_string(self, fh, text: str):
        """Send string by typing each character"""
        for char in text:
            self._send_char(fh, char)
            time.sleep(0.02)  # Small delay between chars

    def _send_char(self, fh, char: str):
        """Send a single character, applying Shift for capitals and symbols."""
        keycode, modifiers = resolve_char(char)
        if keycode is None:
            logger.warning(f"Cannot map character: {char!r}")
            return
        self._write_report(fh, keycode, modifiers)

    def _send_key(self, fh, key: str):
        """Send key press"""
        if key in HID_KEYCODES:
            self._write_report(fh, HID_KEYCODES[key], 0)

    def _send_key_with_modifier(self, fh, key, modifiers: int):
        """Send a key plus modifier(s); key may be None for a modifier-only press."""
        if not key:
            self._write_report(fh, 0, modifiers)          # e.g. GUI alone
        elif key in HID_KEYCODES:
            self._write_report(fh, HID_KEYCODES[key], modifiers)
        else:
            logger.warning(f"Unmapped modifier-combo key: {key!r}")
            self._write_report(fh, 0, modifiers)

    def _write_report(self, fh, keycode: int, modifiers: int):
        """Write one press+release to an open HID gadget handle.

        Standard USB boot-keyboard report:
        [Modifier, Reserved, Key1..Key6]
        """
        fh.write(bytes([modifiers, 0, keycode, 0, 0, 0, 0, 0]))  # press
        time.sleep(0.01)
        fh.write(bytes([0, 0, 0, 0, 0, 0, 0, 0]))                # release


def hid_gadget_ready() -> bool:
    """True when a USB HID keyboard gadget node (/dev/hidg*) is present.

    The node only exists when the box is configured as a USB HID gadget and
    the gadget is bound to a UDC (plugged into a host). ``install_ragnar.sh``
    adds the ``hid.usb0`` function to the composite gadget.
    """
    try:
        return any(Path('/dev').glob('hidg*'))
    except Exception:
        return False


def list_hid_devices() -> List[Dict]:
    """List USB HID keyboard gadget nodes usable as injection targets.

    These are ``/dev/hidg*`` nodes — the keyboard the Pi presents to a host it
    is plugged into. (``/dev/hidraw*`` is the opposite direction — a peripheral
    attached to the Pi — so it is intentionally not listed here.)
    """
    devices = []
    try:
        for node in sorted(Path('/dev').glob('hidg*')):
            devices.append({
                'path': str(node),
                'name': f'USB HID keyboard gadget ({node.name})',
                'type': 'gadget',
            })
    except Exception as e:
        logger.error(f"Error listing HID gadget devices: {e}")

    return devices


# Scripts live in the repo's files/ tree so the Files tab can manage them.
# Resolve from this module's location so the executor and the web upload target
# always agree regardless of the process working directory.
DEFAULT_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / 'files' / 'rubber-ducky'

# ---------------------------------------------------------------------------
# Mesh HID control opt-in.
#
# By default a Ragnar's USB HID gadget is driven only from its OWN dashboard.
# When this unit is plugged into a host PC via USB-OTG its Ethernet/OTG port is
# taken, so it runs on Wi-Fi — and another Ragnar on the mesh can drive its HID
# over the tailnet. That cross-unit control is OFF until the operator ticks
# "Allow mesh units to run payloads" here, mirroring the Device Console's
# share/allow-write gate. The relayed request still has to clear the mesh
# secret (the web-server gateway), so this flag is a second, per-unit opt-in on
# top of that, never the only thing standing between a peer and the keyboard.
# ---------------------------------------------------------------------------
_CONFIG_PATH = Path(__file__).resolve().parent.parent / 'data' / 'rubber_ducky.json'


def _load_config() -> Dict:
    try:
        return json.loads(_CONFIG_PATH.read_text(encoding='utf-8'))
    except Exception:
        return {}


def _save_config(cfg: Dict) -> bool:
    try:
        _CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _CONFIG_PATH.write_text(json.dumps(cfg, indent=2) + '\n', encoding='utf-8')
        return True
    except Exception as e:
        logger.error(f"Error saving rubber ducky config: {e}")
        return False


def mesh_allowed() -> bool:
    """True when this unit lets mesh peers run payloads on its HID gadget."""
    return bool(_load_config().get('mesh_allow'))


def set_mesh_allowed(value) -> Dict:
    """Enable/disable mesh-driven HID control on this unit."""
    cfg = _load_config()
    cfg['mesh_allow'] = bool(value)
    ok = _save_config(cfg)
    return {'success': ok, 'mesh_allow': bool(value)}


def list_scripts(scripts_dir=None) -> List[Dict]:
    """List available rubber ducky scripts"""
    scripts = []
    scripts_path = Path(scripts_dir) if scripts_dir else DEFAULT_SCRIPTS_DIR

    if not scripts_path.exists():
        scripts_path.mkdir(parents=True, exist_ok=True)
        return scripts

    try:
        for script_file in scripts_path.glob('*'):
            if script_file.is_file() and script_file.suffix in ['.ducky', '.txt']:
                try:
                    size = script_file.stat().st_size
                    mtime = script_file.stat().st_mtime

                    scripts.append({
                        'name': script_file.name,
                        'path': str(script_file),
                        'size': size,
                        'modified': mtime,
                        'extension': script_file.suffix
                    })
                except Exception as e:
                    logger.error(f"Error reading script: {e}")

    except Exception as e:
        logger.error(f"Error listing scripts: {e}")

    return sorted(scripts, key=lambda x: x['name'])


# Bundled, read-only payload library shipped with the repo.
DEFAULT_LIBRARY_DIR = Path(__file__).resolve().parent.parent / 'resources' / 'ducky_payloads'

# External, user-cloned script library (github.com/PierreGode/RagnarScripts).
# Payloads live under its "rubber-ducky/" subfolder. The discovery heuristic is
# kept in sync with the copy in serial_console._ragnar_scripts_repo().
RAGNAR_SCRIPTS_SUBDIR = 'rubber-ducky'


def _ragnar_scripts_repo() -> Optional[Path]:
    """Locate a cloned RagnarScripts library repo, or return None.

    Delegates to :mod:`ragnar_scripts` (the canonical discovery + auto-sync
    module); the inline search below is a standalone fallback kept in sync with
    it. Search order: ``$RAGNAR_SCRIPTS_DIR``, a ``RagnarScripts`` folder beside
    the Ragnar repo, ``~/RagnarScripts``, then the common pi/ragnar clone paths.
    """
    try:
        import ragnar_scripts
        return ragnar_scripts.repo_dir()
    except Exception:
        pass
    ragnar_root = Path(__file__).resolve().parent.parent
    candidates = []
    env = os.environ.get('RAGNAR_SCRIPTS_DIR')
    if env:
        candidates.append(Path(env).expanduser())
    candidates += [
        ragnar_root.parent / 'RagnarScripts',
        Path.home() / 'RagnarScripts',
        Path('/home/pi/RagnarScripts'),
        Path('/home/ragnar/RagnarScripts'),
    ]
    seen = set()
    for c in candidates:
        try:
            rc = c.resolve()
        except Exception:
            continue
        if rc in seen:
            continue
        seen.add(rc)
        if c.is_dir():
            return c
    return None


def list_ragnar_scripts() -> Dict:
    """List ducky payloads available in the cloned RagnarScripts repo.

    Returns ``{available, repo, scripts}``. ``available`` is False when no repo
    is found; ``scripts`` carries name/description/size and an ``installed`` flag
    (True when a file of the same name already sits in the editable folder).
    """
    repo = _ragnar_scripts_repo()
    if not repo:
        return {'available': False, 'repo': None, 'scripts': []}
    lib = repo / RAGNAR_SCRIPTS_SUBDIR
    scripts = []
    if lib.is_dir():
        for p in sorted(lib.glob('*')):
            if p.is_file() and p.suffix in ('.ducky', '.txt'):
                try:
                    scripts.append({
                        'name': p.name,
                        'description': _first_comment(p),
                        'size': p.stat().st_size,
                        'installed': (DEFAULT_SCRIPTS_DIR / p.name).is_file(),
                    })
                except Exception as e:
                    logger.error(f"Error reading RagnarScripts payload {p}: {e}")
    return {'available': True, 'repo': str(lib), 'scripts': scripts}


def install_ragnar_script(name: str) -> Dict:
    """Copy a payload from the RagnarScripts repo into the editable folder."""
    base = _safe_script_name(name)
    if not base:
        return {'success': False, 'error': 'Invalid script name'}
    repo = _ragnar_scripts_repo()
    if not repo:
        return {'success': False, 'error': 'RagnarScripts repo not found'}
    src = repo / RAGNAR_SCRIPTS_SUBDIR / base
    if not src.is_file():
        return {'success': False, 'error': f'Not in RagnarScripts: {base}'}
    DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    dst = DEFAULT_SCRIPTS_DIR / base
    try:
        dst.write_text(src.read_text(encoding='utf-8', errors='replace'), encoding='utf-8')
        return {'success': True, 'name': base}
    except Exception as e:
        logger.error(f"Error installing RagnarScripts payload {base}: {e}")
        return {'success': False, 'error': str(e)}


def _first_comment(path: Path) -> str:
    """First REM / leading-# line of a payload, used as its description."""
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                s = line.strip()
                if s.upper().startswith('REM '):
                    return s[4:].strip()
                if s.startswith('#'):
                    return s.lstrip('#').strip()
                if s:
                    break
    except Exception:
        pass
    return ''


def list_library(library_dir=None) -> List[Dict]:
    """List the bundled payload library (name + description)."""
    out = []
    lib = Path(library_dir) if library_dir else DEFAULT_LIBRARY_DIR
    if not lib.exists():
        return out
    try:
        for p in sorted(lib.glob('*')):
            if p.is_file() and p.suffix in ['.ducky', '.txt']:
                out.append({'name': p.name, 'description': _first_comment(p),
                            'size': p.stat().st_size})
    except Exception as e:
        logger.error(f"Error listing payload library: {e}")
    return out


def _safe_script_name(name: str) -> Optional[str]:
    """Return a safe basename ending in .ducky/.txt, or None if invalid."""
    if not name:
        return None
    base = os.path.basename(name.strip())
    if base in ('', '.', '..') or '/' in name or '\\' in name:
        return None
    if not base.lower().endswith(('.ducky', '.txt')):
        return None
    return base


def install_payload(name: str) -> Dict:
    """Copy a bundled library payload into the editable scripts folder."""
    base = _safe_script_name(name)
    if not base:
        return {'success': False, 'error': 'Invalid payload name'}
    src = DEFAULT_LIBRARY_DIR / base
    if not src.is_file():
        return {'success': False, 'error': f'Not in library: {base}'}
    DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    dst = DEFAULT_SCRIPTS_DIR / base
    try:
        dst.write_text(src.read_text(encoding='utf-8', errors='replace'), encoding='utf-8')
        return {'success': True, 'name': base}
    except Exception as e:
        logger.error(f"Error installing payload {base}: {e}")
        return {'success': False, 'error': str(e)}


# ---------------------------------------------------------------------------
# Hak5 payload library (github.com/hak5/usbrubberducky-payloads).
#
# Layout is nested and cannot be listed by list_scripts(): every payload is a
# directory holding payload.txt —
#     payloads/library/<category>/<PayloadName>/payload.txt
# so this section walks the tree, keeps the category in the label, and reports
# per-payload DuckyScript compatibility, because the library is mostly
# DuckyScript 3.0 and this executor implements a subset of it.
# ---------------------------------------------------------------------------
HAK5_LIBRARY_SUBDIR = Path('payloads') / 'library'

# Installed Hak5 payloads are prefixed so they never overwrite a hand-written
# script in files/rubber-ducky/ that happens to share the payload's name.
HAK5_INSTALL_PREFIX = 'hak5_'

# path -> (mtime, compat dict). Compatibility costs a real parse (~1.6 ms per
# payload, 0.4 s across the library), so it is cached until the file changes.
_hak5_compat_cache: Dict[str, Tuple[float, Dict]] = {}


def _hak5_candidate_dirs() -> List[Path]:
    """Directories searched for a Hak5 clone, most specific first."""
    ragnar_root = Path(__file__).resolve().parent.parent
    candidates = []
    env = os.environ.get('HAK5_DUCKY_DIR')
    if env:
        candidates.append(Path(env).expanduser())
    candidates += [
        Path.home() / 'usbrubberducky-payloads',
        Path('/home/ragnar/usbrubberducky-payloads'),
        Path('/home/pi/usbrubberducky-payloads'),
        ragnar_root.parent / 'usbrubberducky-payloads',
    ]
    return candidates


def hak5_library_dir() -> Optional[Path]:
    """Locate a cloned Hak5 payload library, or return None.

    The clone lives outside the Ragnar checkout so ``git pull`` in Ragnar never
    collides with it; ``$HAK5_DUCKY_DIR`` overrides the search entirely.
    """
    for c in _hak5_candidate_dirs():
        try:
            if (c / HAK5_LIBRARY_SUBDIR).is_dir():
                return (c / HAK5_LIBRARY_SUBDIR).resolve()
        except Exception:
            continue
    return None


def _hak5_compat(path: Path) -> Dict:
    """Classify a payload by actually parsing it with this module's parser.

    Running the real parser (rather than matching a keyword list) is the only
    check that cannot drift from the executor: if ``parse_ducky_format`` would
    reject it, running it would be rejected too, and the UI must say so.
    """
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {'compat': 'unknown', 'error_count': 0, 'first_error': ''}
    cached = _hak5_compat_cache.get(str(path))
    if cached and cached[0] == mtime:
        return cached[1]
    try:
        content = path.read_text(encoding='utf-8', errors='replace')
    except OSError as e:
        logger.error(f"Error reading Hak5 payload {path}: {e}")
        return {'compat': 'unknown', 'error_count': 0, 'first_error': str(e)}
    duck = RubberDuckyScript()
    ok = duck.parse_ducky_format(content)
    info = {
        'compat': 'ok' if ok else 'unsupported',
        'error_count': len(duck.errors),
        'first_error': duck.errors[0] if duck.errors else '',
    }
    _hak5_compat_cache[str(path)] = (mtime, info)
    return info


def _hak5_install_name(parts) -> str:
    """Turn a payload's path segments into a safe, collision-free file name.

    ``("GoodDuck",)`` -> ``hak5_GoodDuck.ducky``; a versioned variant nested one
    level deeper (``("Browser-Passwords-Dropbox-Exfiltration", "Version 01")``)
    keeps its parent in the name so the two payloads cannot overwrite each
    other in the flat scripts folder.
    """
    joined = '_'.join(parts)
    cleaned = re.sub(r'[^A-Za-z0-9._-]+', '_', joined).strip('._-')
    return _safe_script_name(f"{HAK5_INSTALL_PREFIX}{cleaned or 'payload'}.ducky") or ''


def list_hak5_payloads() -> Dict:
    """List every payload in the cloned Hak5 library.

    The tree is walked rather than globbed at a fixed depth because the library
    nests some payloads one level deeper (``<cat>/<Name>/Version 01/payload.txt``).
    Returns ``{available, repo, payloads, count, compatible}``. Each payload
    carries ``category``, ``name``, ``label`` (path below the category),
    ``rel`` (install key), ``description``, ``compat`` (``ok`` |
    ``unsupported``), ``error_count`` and ``extra_files`` (companion files the
    payload expects beside payload.txt).
    """
    root = hak5_library_dir()
    if not root:
        return {'available': False, 'repo': None, 'payloads': [], 'count': 0,
                'compatible': 0}
    payloads = []
    for src in sorted(root.rglob('payload.txt')):
        try:
            rel_dir = src.parent.relative_to(root)
            parts = rel_dir.parts
            if len(parts) < 2:
                # A payload sitting directly in library/ has no category to
                # file it under, and the real tree never does this.
                continue
            category = parts[0]
            name_parts = parts[1:]
            info = _hak5_compat(src)
            description = _first_comment(src)
            if description.lower().startswith('title:'):
                description = description[6:].strip()
            payloads.append({
                'category': category,
                'name': parts[-1],
                'label': '/'.join(name_parts),
                'rel': rel_dir.as_posix(),
                'description': description,
                'size': src.stat().st_size,
                'extra_files': [p.name for p in src.parent.iterdir()
                                if p.is_file()
                                and p.name != 'payload.txt'
                                and p.name.lower() not in ('readme.md', 'readme.txt')],
                'install_name': _hak5_install_name(name_parts),
                **info,
            })
        except Exception as e:
            logger.error(f"Error reading Hak5 payload {src}: {e}")
    return {
        'available': True,
        'repo': str(root),
        'payloads': payloads,
        'count': len(payloads),
        'compatible': sum(1 for p in payloads if p['compat'] == 'ok'),
    }


def install_hak5_payload(rel: str) -> Dict:
    """Copy ``<category>/<PayloadName>[/<variant>]/payload.txt`` into the folder.

    The copy is prefixed ``hak5_`` and gains one REM line naming where it came
    from; nothing else in the payload is rewritten. Companion files are not
    copied — a payload that needs them reports them in the listing instead of
    silently installing a script that cannot finish.
    """
    root = hak5_library_dir()
    if not root:
        return {'success': False, 'error': 'Hak5 library not found'}
    try:
        src = (root / rel / 'payload.txt').resolve()
    except Exception:
        return {'success': False, 'error': 'Invalid payload path'}
    if root != src and root not in src.parents:
        return {'success': False, 'error': 'Invalid payload path'}
    if not src.is_file():
        return {'success': False, 'error': f'Not in Hak5 library: {rel}'}
    parts = src.parent.relative_to(root).parts
    dst_name = _hak5_install_name(parts[1:]) if len(parts) > 1 else ''
    if not dst_name:
        return {'success': False, 'error': 'Invalid payload name'}
    try:
        body = src.read_text(encoding='utf-8', errors='replace')
        header = (f"REM Installed from the Hak5 payload library: "
                  f"{'/'.join(parts)}\n")
        DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
        (DEFAULT_SCRIPTS_DIR / dst_name).write_text(header + body, encoding='utf-8')
        return {'success': True, 'name': dst_name,
                'compat': _hak5_compat(src)['compat']}
    except Exception as e:
        logger.error(f"Error installing Hak5 payload {rel}: {e}")
        return {'success': False, 'error': str(e)}


def save_script(name: str, content: str) -> Dict:
    """Create or overwrite a script in the editable scripts folder."""
    base = _safe_script_name(name)
    if not base:
        return {'success': False, 'error': 'Name must be a .ducky or .txt file'}
    DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        (DEFAULT_SCRIPTS_DIR / base).write_text(content or '', encoding='utf-8')
        return {'success': True, 'name': base}
    except Exception as e:
        logger.error(f"Error saving script {base}: {e}")
        return {'success': False, 'error': str(e)}
